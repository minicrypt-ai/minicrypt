//! The device's persistent state, and its encoding.
//!
//! `Device` is everything a device keeps: its policy, one association per centre, one pairing
//! per site (3.2), and whatever is outstanding. `to_bytes` writes all of it and `from_bytes`
//! reads it back. The encoding is this crate's own and is not part of the specification.
//!
//! The bytes hold every long-term secret of the device. The caller stores them where the
//! platform keeps secrets, replaces them atomically, and keeps them out of backups (6.7).
//!
//! Session keys are not here. A session lives in memory and is forgotten when its response is
//! lost (section 6.4 of the HTTP profile).

use minicrypt_core::prim::Key;
use minicrypt_core::structs::{ArLeg, ComponentRecord, LegClaim, Wire};
use minicrypt_core::wire::{range, Reader, Writer};
use zeroize::Zeroizing;

use crate::policy::{Component, DevicePolicy, Operators, Policy, PolicyTable};
use crate::Refused;

const MAGIC: &[u8; 4] = b"MCDS";
const VERSION: u8 = 7;
/// A stored request is at most an exchange at its limit: 1 MiB and its envelope (12.6).
const MAX_STORED: usize = (1 << 20) + 64;

/// 6.4: an activation that has been sent and not yet answered.
#[derive(Clone)]
pub(crate) struct Activation {
    pub centre_id: u16,
    pub enrol_id: [u8; 16],
    /// 6.8: a device stores "any seed the request depends on" with the request.
    pub seed: Key,
    pub observed: [u8; 3],
    /// 6.5: the revocation secret, shown to the owner once the account exists.
    pub r: Key,
    /// 6.7, step 4: what a transfer payload said its source supported, a level and its
    /// `kex_alts`. Kept beside the component's record once the account exists.
    pub source: Option<(u8, u16)>,
    /// The exact bytes sent, and sent again.
    pub request: Vec<u8>,
}

/// 6.6: what an add request depends on until its response is checked.
#[derive(Clone)]
pub(crate) struct AddContext {
    pub enrol_id: [u8; 16],
    pub seed: Key,
    pub observed: [u8; 3],
}

/// 6.8, device state "Sent": the exact request bytes and any seed the request depends on.
#[derive(Clone)]
pub(crate) struct Sent {
    pub req_type: u8,
    /// The request payload. An add response is checked against it (6.6).
    pub payload: Zeroizing<Vec<u8>>,
    pub add: Option<AddContext>,
    /// 6.5: the new revocation secret of a rotate request. "The old one stands" until the
    /// response opens.
    pub rotate: Option<Key>,
    pub request: Vec<u8>,
}

/// One association: a device's channel to one centre (6.8).
#[derive(Clone)]
pub(crate) struct Association {
    pub centre_id: u16,
    pub account_id: [u8; 16],
    /// The counter `n` of the next exchange.
    pub n: u64,
    /// `CK_n`.
    pub ck: Key,
    /// The claim of the latest response that opened: the centre's own summary of this leg.
    pub claim: LegClaim,
    /// 6.5: the revocation secret `r`. The device keeps it for as long as the account: 6.6 has
    /// the device close an account that a new enrolment replaced with a revoke request.
    pub revocation: Key,
    /// 6.5: "The app shows `account_id` and `r` once". The app has said that it did.
    pub revocation_shown: bool,
    pub components: Vec<Component>,
    /// 6.8: the request types this centre answered with status 6, in ascending order. "The
    /// device sends that centre no further request of that type."
    pub unserved: Vec<u8>,
    /// 6.5: a rotate request was answered by a response that opened and was not as listed.
    /// The device holds the old `r`, "and the centre may hold the new commitment".
    pub secret_in_doubt: bool,
    /// 6.6: an add was answered by a response that opened and was not as listed. "If the
    /// centre mixed the seed all the same, no later request opens there."
    pub account_in_doubt: bool,
    /// 6.7: the transfer this centre last accepted: its `enrol_id`, and the `t` it holds.
    pub transfer: Option<([u8; 16], Key)>,
    pub sent: Option<Sent>,
}

/// 6.6: an account that a new enrolment replaced. "The device then closes the old one with a
/// revoke request (section 6.5), which needs no channel." Kept until the caller says the
/// request was sent.
#[derive(Clone)]
pub(crate) struct Replaced {
    pub centre_id: u16,
    pub account_id: [u8; 16],
    pub r: Key,
}

/// 7.5: a first contact for a new pairing that has been sent and not yet answered.
#[derive(Clone)]
pub(crate) struct Attempt {
    pub site_id: [u8; 16],
    pub identity_hash: [u8; 32],
    pub bind: [u8; 32],
    pub profile: u8,
    pub mode: u8,
    /// The effective policy this device computed (7.1).
    pub policy: Policy,
    /// `K_c`. 7.4: deleted once `PK_0` is stored.
    pub k_c: Key,
    /// 5.6: the ephemeral secrets, deleted when the first contact completes.
    pub hybrid: Option<(Key, Zeroizing<[u8; 64]>)>,
    pub established_at: u64,
    pub legs: Vec<ArLeg>,
    /// The latest `expires_at` among the tickets. 7.7: the device resends until its tickets
    /// near expiry. Kept for the caller, who has the clock.
    pub latest_expiry: u64,
    pub request: Vec<u8>,
}

/// 8.4: a refresh that has been stored and may have been sent.
#[derive(Clone)]
pub(crate) struct PendingRefresh {
    /// The key the pairing moves to if the site commits this refresh.
    pub key: Key,
    pub policy: Policy,
    /// `AR'`.
    pub ar: Vec<u8>,
    /// `FirstContact'`, the payload of the refresh record.
    pub request: Vec<u8>,
}

/// 8.1: what a device stores per pairing.
#[derive(Clone)]
pub(crate) struct Pairing {
    pub site_id: [u8; 16],
    pub pairing_id: [u8; 16],
    pub identity_hash: [u8; 32],
    pub mode: u8,
    /// Generation `i`.
    pub gen: u64,
    /// `PK_i`.
    pub pk: Key,
    /// 7.5: a pairing is pending until this side first verifies a session record from the site.
    pub active: bool,
    pub policy: Policy,
    /// The assurance history: every record, oldest first (9.4).
    pub history: Vec<Vec<u8>>,
    pub pending: Option<PendingRefresh>,
}

/// The whole persistent state of one device.
#[derive(Clone, Default)]
pub struct Device {
    pub(crate) policy: DevicePolicy,
    pub(crate) table: PolicyTable,
    /// Who runs each centre, as the manifest held names them (9.5).
    pub(crate) operators: Operators,
    pub(crate) activations: Vec<Activation>,
    pub(crate) centres: Vec<Association>,
    /// 6.6: the accounts still to be closed with a revoke request, oldest first.
    pub(crate) replaced: Vec<Replaced>,
    /// 6.7: each transfer that is being shown: its `enrol_id`, and the time of its first
    /// request. "The old device shows the payload for 10 minutes at most, counted from its
    /// first request".
    pub(crate) transfers: Vec<([u8; 16], u64)>,
    pub(crate) attempts: Vec<Attempt>,
    pub(crate) pairings: Vec<Pairing>,
}

fn key32(r: &mut Reader) -> Result<Key, Refused> {
    Ok(Zeroizing::new(r.arr::<32>()?.0))
}

fn flag(r: &mut Reader) -> Result<bool, Refused> {
    match r.u8()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Refused::Stored("flag")),
    }
}

fn write_source(w: &mut Writer, source: &Option<(u8, u16)>) {
    w.u8(u8::from(source.is_some()));
    if let Some((level, kex_alts)) = source {
        w.u8(*level);
        w.u16(*kex_alts);
    }
}

fn read_source(r: &mut Reader) -> Result<Option<(u8, u16)>, Refused> {
    Ok(if flag(r)? { Some((range::level(r.u8()?)?, r.u16()?)) } else { None })
}

fn write_policy(w: &mut Writer, p: &Policy) {
    w.u8(p.profile);
    w.u8(p.min_centres);
    w.u8(p.tolerance);
    w.u8(p.min_assurance);
    w.u16(p.max_age_days);
}

fn read_policy(r: &mut Reader) -> Result<Policy, Refused> {
    Ok(Policy { profile: range::profile(r.u8()?)?, min_centres: r.u8()?, tolerance: r.u8()?, min_assurance: r.u8()?, max_age_days: r.u16()? })
}

pub(crate) fn write_leg(w: &mut Writer, l: &ArLeg) {
    w.u16(l.centre_id);
    w.u32(l.g);
    w.u32(l.e);
    w.u32(l.e_eff);
    l.device_claim.write(w);
    l.site_claim.write(w);
}

pub(crate) fn read_leg(r: &mut Reader) -> Result<ArLeg, Refused> {
    Ok(ArLeg { centre_id: r.u16()?, g: r.u32()?, e: r.u32()?, e_eff: r.u32()?, device_claim: LegClaim::read(r)?, site_claim: LegClaim::read(r)? })
}

impl Device {
    /// A device that holds nothing, with the default policy of 7.1.
    pub fn new() -> Self {
        Device::default()
    }

    /// The whole state. It holds secrets: see the note at the top of this file.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.put(MAGIC);
        w.u8(VERSION);

        let p = &self.policy;
        w.u8(p.profile_floor);
        w.u8(p.min_centres);
        w.u8(p.tolerance_f);
        w.u8(p.tolerance_t);
        w.u8(p.min_assurance);
        w.u16(p.max_age_days);

        w.u32(self.table.version);
        w.u16(self.table.trusted_kex);
        w.u8(u8::from(self.table.declared_break));
        w.u32(self.table.breaches.len() as u32);
        for (c, start, end) in &self.table.breaches {
            w.u16(*c);
            w.u64(*start);
            w.u64(*end);
        }
        w.u32(self.operators.pairs().len() as u32);
        for (c, o) in self.operators.pairs() {
            w.u16(*c);
            w.u16(*o);
        }
        w.u32(self.operators.not_active().len() as u32);
        for c in self.operators.not_active() {
            w.u16(*c);
        }

        w.u32(self.activations.len() as u32);
        for a in &self.activations {
            w.u16(a.centre_id);
            w.put(a.enrol_id);
            w.put(&a.seed[..]);
            w.put(a.observed);
            w.put(&a.r[..]);
            write_source(&mut w, &a.source);
            w.bytes32(&a.request);
        }

        w.u32(self.centres.len() as u32);
        for a in &self.centres {
            w.u16(a.centre_id);
            w.put(a.account_id);
            w.u64(a.n);
            w.put(&a.ck[..]);
            a.claim.write(&mut w);
            w.put(&a.revocation[..]);
            w.u8(u8::from(a.revocation_shown));
            w.u32(a.components.len() as u32);
            for c in &a.components {
                c.record.write(&mut w);
                w.put(c.commit);
                w.u8(u8::from(c.verified));
                write_source(&mut w, &c.source);
            }
            w.bytes8(&a.unserved);
            w.u8(u8::from(a.secret_in_doubt));
            w.u8(u8::from(a.account_in_doubt));
            w.u8(u8::from(a.transfer.is_some()));
            if let Some((enrol_id, t)) = &a.transfer {
                w.put(*enrol_id);
                w.put(&t[..]);
            }
            w.u8(u8::from(a.sent.is_some()));
            if let Some(s) = &a.sent {
                w.u8(s.req_type);
                w.bytes32(&s.payload);
                w.u8(u8::from(s.add.is_some()));
                if let Some(add) = &s.add {
                    w.put(add.enrol_id);
                    w.put(&add.seed[..]);
                    w.put(add.observed);
                }
                w.u8(u8::from(s.rotate.is_some()));
                if let Some(r) = &s.rotate {
                    w.put(&r[..]);
                }
                w.bytes32(&s.request);
            }
        }

        w.u32(self.replaced.len() as u32);
        for x in &self.replaced {
            w.u16(x.centre_id);
            w.put(x.account_id);
            w.put(&x.r[..]);
        }
        w.u32(self.transfers.len() as u32);
        for (enrol_id, first) in &self.transfers {
            w.put(*enrol_id);
            w.u64(*first);
        }

        w.u32(self.attempts.len() as u32);
        for a in &self.attempts {
            w.put(a.site_id);
            w.put(a.identity_hash);
            w.put(a.bind);
            w.u8(a.profile);
            w.u8(a.mode);
            write_policy(&mut w, &a.policy);
            w.put(&a.k_c[..]);
            w.u8(u8::from(a.hybrid.is_some()));
            if let Some((x, kem)) = &a.hybrid {
                w.put(&x[..]);
                w.put(&kem[..]);
            }
            w.u64(a.established_at);
            w.u8(a.legs.len() as u8);
            for l in &a.legs {
                write_leg(&mut w, l);
            }
            w.u64(a.latest_expiry);
            w.bytes32(&a.request);
        }

        w.u32(self.pairings.len() as u32);
        for p in &self.pairings {
            w.put(p.site_id);
            w.put(p.pairing_id);
            w.put(p.identity_hash);
            w.u8(p.mode);
            w.u64(p.gen);
            w.put(&p.pk[..]);
            w.u8(u8::from(p.active));
            write_policy(&mut w, &p.policy);
            w.u32(p.history.len() as u32);
            for ar in &p.history {
                w.bytes16(ar);
            }
            w.u8(u8::from(p.pending.is_some()));
            if let Some(x) = &p.pending {
                w.put(&x.key[..]);
                write_policy(&mut w, &x.policy);
                w.bytes16(&x.ar);
                w.bytes32(&x.request);
            }
        }
        w.0
    }

    /// Reads a stored state. Refuses anything `to_bytes` would not have written, and never
    /// panics: stored bytes are input like any other.
    pub fn from_bytes(b: &[u8]) -> Result<Self, Refused> {
        Self::read(b).map_err(|e| match e {
            Refused::Malformed(what) | Refused::Stored(what) => Refused::Stored(what),
            _ => Refused::Stored("state"),
        })
    }

    fn read(b: &[u8]) -> Result<Self, Refused> {
        let mut r = Reader::new(b);
        if r.take(4)? != MAGIC {
            return Err(Refused::Stored("not a device state"));
        }
        if r.u8()? != VERSION {
            return Err(Refused::Stored("version"));
        }
        let policy = DevicePolicy {
            profile_floor: range::profile(r.u8()?)?,
            min_centres: r.u8()?,
            tolerance_f: r.u8()?,
            tolerance_t: r.u8()?,
            min_assurance: r.u8()?,
            max_age_days: r.u16()?,
        };

        let mut table = PolicyTable { version: r.u32()?, trusted_kex: r.u16()?, declared_break: flag(&mut r)?, breaches: Vec::new() };
        for _ in 0..r.u32()? {
            table.breaches.push((r.u16()?, r.u64()?, r.u64()?));
        }
        let mut pairs = Vec::new();
        for _ in 0..r.u32()? {
            pairs.push((r.u16()?, r.u16()?));
        }
        // What `to_bytes` writes is in strictly ascending order of centre.
        if !pairs.is_sorted_by(|a, b| a.0 < b.0) {
            return Err(Refused::Stored("operators"));
        }
        // The centres that are not active: each is one of those named, in ascending order.
        let mut not_active = Vec::new();
        for _ in 0..r.u32()? {
            not_active.push(r.u16()?);
        }
        if !not_active.is_sorted_by(|a, b| a < b) || not_active.iter().any(|c| !pairs.iter().any(|(named, _)| named == c)) {
            return Err(Refused::Stored("operators"));
        }
        let operators = Operators::with_status(&pairs.iter().map(|(c, o)| (*c, *o, if not_active.contains(c) { 2 } else { 1 })).collect::<Vec<_>>());

        let mut activations = Vec::new();
        for _ in 0..r.u32()? {
            activations.push(Activation {
                centre_id: r.u16()?,
                enrol_id: r.arr()?.0,
                seed: key32(&mut r)?,
                observed: r.arr()?.0,
                r: key32(&mut r)?,
                source: read_source(&mut r)?,
                request: r.bytes32(MAX_STORED)?.0,
            });
        }

        let mut centres = Vec::new();
        for _ in 0..r.u32()? {
            let centre_id = r.u16()?;
            let account_id = r.arr()?.0;
            let n = r.u64()?;
            let ck = key32(&mut r)?;
            let claim = LegClaim::read(&mut r)?;
            let revocation = key32(&mut r)?;
            let revocation_shown = flag(&mut r)?;
            let mut components = Vec::new();
            for _ in 0..r.u32()? {
                components.push(Component { record: ComponentRecord::read(&mut r)?, commit: r.arr()?.0, verified: flag(&mut r)?, source: read_source(&mut r)? });
            }
            let unserved = r.bytes8()?.0;
            if !unserved.is_sorted_by(|a, b| a < b) {
                return Err(Refused::Stored("request types"));
            }
            let secret_in_doubt = flag(&mut r)?;
            let account_in_doubt = flag(&mut r)?;
            let transfer = if flag(&mut r)? { Some((r.arr()?.0, key32(&mut r)?)) } else { None };
            let sent = if flag(&mut r)? {
                let req_type = r.u8()?;
                let payload = Zeroizing::new(r.bytes32(MAX_STORED)?.0);
                let add = if flag(&mut r)? { Some(AddContext { enrol_id: r.arr()?.0, seed: key32(&mut r)?, observed: r.arr()?.0 }) } else { None };
                let rotate = if flag(&mut r)? { Some(key32(&mut r)?) } else { None };
                Some(Sent { req_type, payload, add, rotate, request: r.bytes32(MAX_STORED)?.0 })
            } else {
                None
            };
            centres.push(Association { centre_id, account_id, n, ck, claim, revocation, revocation_shown, components, unserved, secret_in_doubt, account_in_doubt, transfer, sent });
        }

        let mut replaced = Vec::new();
        for _ in 0..r.u32()? {
            replaced.push(Replaced { centre_id: r.u16()?, account_id: r.arr()?.0, r: key32(&mut r)? });
        }
        let mut transfers: Vec<([u8; 16], u64)> = Vec::new();
        for _ in 0..r.u32()? {
            transfers.push((r.arr()?.0, r.u64()?));
        }

        let mut attempts = Vec::new();
        for _ in 0..r.u32()? {
            let site_id = r.arr()?.0;
            let identity_hash = r.arr()?.0;
            let bind = r.arr()?.0;
            let profile = range::profile(r.u8()?)?;
            let mode = range::mode(r.u8()?)?;
            let policy = read_policy(&mut r)?;
            let k_c = key32(&mut r)?;
            let hybrid = if flag(&mut r)? { Some((key32(&mut r)?, Zeroizing::new(r.arr::<64>()?.0))) } else { None };
            let established_at = r.u64()?;
            let mut legs = Vec::new();
            for _ in 0..range::count(r.u8()?, 1, 4)? {
                legs.push(read_leg(&mut r)?);
            }
            attempts.push(Attempt {
                site_id,
                identity_hash,
                bind,
                profile,
                mode,
                policy,
                k_c,
                hybrid,
                established_at,
                legs,
                latest_expiry: r.u64()?,
                request: r.bytes32(MAX_STORED)?.0,
            });
        }

        let mut pairings = Vec::new();
        for _ in 0..r.u32()? {
            let site_id = r.arr()?.0;
            let pairing_id = r.arr()?.0;
            let identity_hash = r.arr()?.0;
            let mode = range::mode(r.u8()?)?;
            let gen = r.u64()?;
            let pk = key32(&mut r)?;
            let active = flag(&mut r)?;
            let policy = read_policy(&mut r)?;
            let mut history = Vec::new();
            for _ in 0..r.u32()? {
                history.push(r.bytes16(u16::MAX as usize)?.0);
            }
            let pending = if flag(&mut r)? {
                Some(PendingRefresh { key: key32(&mut r)?, policy: read_policy(&mut r)?, ar: r.bytes16(u16::MAX as usize)?.0, request: r.bytes32(MAX_STORED)?.0 })
            } else {
                None
            };
            pairings.push(Pairing { site_id, pairing_id, identity_hash, mode, gen, pk, active, policy, history, pending });
        }
        r.end()?;
        Ok(Device { policy, table, operators, activations, centres, replaced, transfers, attempts, pairings })
    }

    /// Runs `f` on a copy and keeps the copy only if `f` succeeds: all of an operation's steps
    /// take effect or none do (5.10, atomic steps).
    pub(crate) fn transact<T>(&mut self, f: impl FnOnce(&mut Device) -> Result<T, Refused>) -> Result<crate::Write<T>, Refused> {
        let mut next = self.clone();
        let out = f(&mut next)?;
        *self = next;
        Ok(crate::Write { state: self.to_bytes(), out })
    }

    // ---------------------------------------------------------------- settings and views

    pub fn policy(&self) -> DevicePolicy {
        self.policy
    }

    /// 7.1: device policy changes only when the device's owner changes it.
    pub fn set_policy(&mut self, policy: DevicePolicy) -> Result<crate::Write<()>, Refused> {
        if policy.profile_floor != crate::policy::FEDERATED && policy.profile_floor != crate::policy::TRUSTED {
            return Err(Refused::Input("profile"));
        }
        self.transact(|d| {
            d.policy = policy;
            Ok(())
        })
    }

    pub fn policy_table(&self) -> &PolicyTable {
        &self.table
    }

    /// What the device has learned of the policy table from layer 5. 9.5: every pairing is
    /// evaluated again with it, which `assurance` does whenever it is asked.
    pub fn set_policy_table(&mut self, table: PolicyTable) -> Result<crate::Write<()>, Refused> {
        self.transact(|d| {
            d.table = table;
            Ok(())
        })
    }

    pub fn operators(&self) -> &Operators {
        &self.operators
    }

    /// Who runs each centre, as the manifest the device now holds names them (10.3), and
    /// which of them it has as active. 9.5: "A stored record is scored under the manifest
    /// held now." The HTTP profile, 7.3: "A device refuses a link whose `c` is not an active
    /// centre of the manifest it holds."
    pub fn set_operators(&mut self, operators: Operators) -> Result<crate::Write<()>, Refused> {
        self.transact(|d| {
            d.operators = operators;
            Ok(())
        })
    }

    /// 6.5: a rotate request at this centre was answered by a response that opened and was not
    /// as listed. "Only a centre at fault answers so, and the device tells its owner that this
    /// account may not close on its secret, until a later rotate is answered as listed."
    pub fn revocation_in_doubt(&self, centre_id: u16) -> Result<bool, Refused> {
        Ok(self.centre(centre_id)?.secret_in_doubt)
    }

    /// 6.6: an add at this centre was answered by a response that opened and was not as listed,
    /// and no response has opened there since. "If the centre mixed the seed all the same, no
    /// later request opens there. Only a centre at fault answers so. The device tells its
    /// owner, and a new enrolment replaces the account." While this is true `activate_begin`
    /// takes a new component for this centre, and the account it makes takes this one's place.
    pub fn account_in_doubt(&self, centre_id: u16) -> Result<bool, Refused> {
        Ok(self.centre(centre_id)?.account_in_doubt)
    }

    /// 6.8: the request types a centre has answered with status 6.
    pub fn not_served(&self, centre_id: u16) -> Result<&[u8], Refused> {
        Ok(&self.centre(centre_id)?.unserved)
    }

    /// 6.8: "It MAY forget what it learned when it takes a new manifest or is itself updated."
    /// The caller says when.
    pub fn forget_not_served(&mut self, centre_id: u16) -> Result<crate::Write<()>, Refused> {
        self.transact(|d| {
            d.centre_mut(centre_id)?.unserved.clear();
            Ok(())
        })
    }

    /// What the device's own records support at a centre (9.3): a level and its `kex_alts`.
    pub fn supported(&self, centre_id: u16) -> Result<(u8, u16), Refused> {
        Ok(crate::policy::supported(&self.centre(centre_id)?.components))
    }

    pub(crate) fn centre(&self, centre_id: u16) -> Result<&Association, Refused> {
        self.centres.iter().find(|a| a.centre_id == centre_id).ok_or(Refused::State("no association with that centre"))
    }

    pub(crate) fn centre_mut(&mut self, centre_id: u16) -> Result<&mut Association, Refused> {
        self.centres.iter_mut().find(|a| a.centre_id == centre_id).ok_or(Refused::State("no association with that centre"))
    }

    pub(crate) fn pairing(&self, site_id: &[u8; 16]) -> Result<&Pairing, Refused> {
        self.pairings.iter().find(|p| &p.site_id == site_id).ok_or(Refused::State("no pairing with that site"))
    }

    pub(crate) fn pairing_mut(&mut self, site_id: &[u8; 16]) -> Result<&mut Pairing, Refused> {
        self.pairings.iter_mut().find(|p| &p.site_id == site_id).ok_or(Refused::State("no pairing with that site"))
    }

    /// The centres this device has an association with, in ascending order.
    pub fn centre_ids(&self) -> Vec<u16> {
        let mut ids: Vec<u16> = self.centres.iter().map(|a| a.centre_id).collect();
        ids.sort_unstable();
        ids
    }

    /// The centres with an activation sent and not yet answered.
    pub fn activating(&self) -> Vec<u16> {
        self.activations.iter().map(|a| a.centre_id).collect()
    }

    /// The sites this device holds a pairing with.
    pub fn site_ids(&self) -> Vec<[u8; 16]> {
        self.pairings.iter().map(|p| p.site_id).collect()
    }

    /// The sites with a first contact sent and not yet answered.
    pub fn contacting(&self) -> Vec<[u8; 16]> {
        self.attempts.iter().map(|a| a.site_id).collect()
    }

    /// `account_id` at a centre, and the counter of the next exchange.
    pub fn account(&self, centre_id: u16) -> Result<([u8; 16], u64), Refused> {
        let a = self.centre(centre_id)?;
        Ok((a.account_id, a.n))
    }

    /// The claim of the latest response from a centre that opened.
    pub fn claim(&self, centre_id: u16) -> Result<LegClaim, Refused> {
        Ok(self.centre(centre_id)?.claim.clone())
    }

    /// The component records of an association, with the flag of 6.1.
    pub fn components(&self, centre_id: u16) -> Result<&[Component], Refused> {
        Ok(&self.centre(centre_id)?.components)
    }

    /// 6.5: the revocation secret `r`, for the app to show once with `account_id`. `None` once
    /// the app has said that it was shown (`revocation_secret_shown`).
    pub fn revocation_secret(&self, centre_id: u16) -> Result<Option<[u8; 32]>, Refused> {
        let a = self.centre(centre_id)?;
        Ok((!a.revocation_shown).then(|| *a.revocation))
    }

    /// 6.5: "The app shows `account_id` and `r` once", and has done so. The device gives it out
    /// no more. It keeps `r` with the account: 6.6 has the device close an account that a new
    /// enrolment replaced, and that takes `r`.
    pub fn revocation_secret_shown(&mut self, centre_id: u16) -> Result<crate::Write<()>, Refused> {
        self.transact(|d| {
            d.centre_mut(centre_id)?.revocation_shown = true;
            Ok(())
        })
    }

    /// 6.1, 6.3: records that the caller has checked the introducer of a component: the issue
    /// record, its signature and the certificate chain, and that the signed record holds this
    /// `enrol_id` and the commitment the device kept. The chain is layer 5's, so the check is
    /// the caller's. Until it is made the component counts for nothing in assurance.
    pub fn set_verified(&mut self, centre_id: u16, enrol_id: &[u8; 16], verified: bool) -> Result<crate::Write<()>, Refused> {
        self.transact(|d| {
            let c = d.centre_mut(centre_id)?.components.iter_mut().find(|c| &c.record.enrol_id.0 == enrol_id);
            c.ok_or(Refused::State("no such component"))?.verified = verified;
            Ok(())
        })
    }

    /// What the app shows for a pairing (9.6), or `None` if the device holds none with the site.
    pub fn pairing_view(&self, site_id: &[u8; 16]) -> Option<PairingView> {
        let p = self.pairings.iter().find(|p| &p.site_id == site_id)?;
        Some(PairingView {
            site_id: p.site_id,
            pairing_id: p.pairing_id,
            identity_hash: p.identity_hash,
            mode: p.mode,
            generation: p.gen,
            active: p.active,
            policy: p.policy,
            records: p.history.len(),
            refresh_pending: p.pending.is_some(),
        })
    }

    /// 7.7: the latest `expires_at` among the tickets of a first contact that is outstanding.
    /// "A device resends a waiting request until the latest `expires_at` among its tickets, by
    /// its own clock." The caller has the clock.
    pub fn contact_expiry(&self, site_id: &[u8; 16]) -> Option<u64> {
        self.attempts.iter().find(|a| &a.site_id == site_id).map(|a| a.latest_expiry)
    }
}

/// What a device says of one pairing. No key is in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingView {
    pub site_id: [u8; 16],
    pub pairing_id: [u8; 16],
    pub identity_hash: [u8; 32],
    pub mode: u8,
    pub generation: u64,
    /// 7.5: false until the device has verified a session record from the site.
    pub active: bool,
    pub policy: Policy,
    /// How many assurance records the history holds.
    pub records: usize,
    pub refresh_pending: bool,
}

/// For tests only: the keys a `Device` holds, so that a test can compare them with the other
/// end's. Behind the feature `inspect`.
#[cfg(any(test, feature = "inspect"))]
pub mod inspect {
    use super::Device;

    pub fn chain_key(d: &Device, centre_id: u16) -> Option<[u8; 32]> {
        d.centres.iter().find(|a| a.centre_id == centre_id).map(|a| *a.ck)
    }
    pub fn pair_key(d: &Device, site_id: &[u8; 16]) -> Option<[u8; 32]> {
        d.pairings.iter().find(|p| &p.site_id == site_id).map(|p| *p.pk)
    }
    pub fn pending_key(d: &Device, site_id: &[u8; 16]) -> Option<[u8; 32]> {
        d.pairings.iter().find(|p| &p.site_id == site_id).and_then(|p| p.pending.as_ref().map(|x| *x.key))
    }
    pub fn history(d: &Device, site_id: &[u8; 16]) -> Vec<Vec<u8>> {
        d.pairings.iter().find(|p| &p.site_id == site_id).map(|p| p.history.clone()).unwrap_or_default()
    }
    pub fn pending_record(d: &Device, site_id: &[u8; 16]) -> Option<Vec<u8>> {
        d.pairings.iter().find(|p| &p.site_id == site_id).and_then(|p| p.pending.as_ref().map(|x| x.ar.clone()))
    }
    /// Puts a pairing with a given key into a device, to replay a derivation whose inputs are
    /// fixed by a vector. It has no assurance record, and nothing but a test may want one.
    pub fn put_pairing(d: &mut Device, site_id: [u8; 16], pairing_id: [u8; 16], pk: [u8; 32], gen: u64) {
        d.pairings.retain(|p| p.site_id != site_id);
        d.pairings.push(super::Pairing {
            site_id,
            pairing_id,
            identity_hash: [0; 32],
            mode: 2,
            gen,
            pk: zeroize::Zeroizing::new(pk),
            active: false,
            policy: d.policy.under(crate::policy::TRUSTED),
            history: Vec::new(),
            pending: None,
        });
    }
    /// Puts an account in the doubt of 6.6, as an add answered not as listed leaves it. For a
    /// test of a client that has no command to add a component.
    pub fn put_account_in_doubt(d: &mut Device, centre_id: u16) -> bool {
        d.centres.iter_mut().find(|a| a.centre_id == centre_id).map(|a| a.account_in_doubt = true).is_some()
    }
    pub fn sent_request(d: &Device, centre_id: u16) -> Option<Vec<u8>> {
        d.centres.iter().find(|a| a.centre_id == centre_id).and_then(|a| a.sent.as_ref().map(|s| s.request.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_step_that_fails_part_way_changes_nothing() {
        // 5.10, atomic steps.
        let mut d = Device::new();
        let before = d.to_bytes();
        let r = d.transact(|d| {
            d.policy.min_centres = 9;
            d.table.version = 9;
            Err::<(), Refused>(Refused::Open)
        });
        assert_eq!(r.err(), Some(Refused::Open));
        assert_eq!(d.to_bytes(), before);
        let w = d
            .transact(|d| {
                d.table.version = 9;
                Ok(7)
            })
            .unwrap();
        assert_eq!((w.out, d.table.version), (7, 9));
        assert_eq!(w.state, d.to_bytes());
    }
}
