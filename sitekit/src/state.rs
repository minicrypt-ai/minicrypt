//! What a site keeps across a crash, and its encoding.
//!
//! `Site` is everything durable: the site's name and identity key, the record it publishes, its
//! online keys, its key at each centre with whatever activation is under way (6.10), the replay
//! store and the response store (7.5), every pairing (8.1), and what it holds as a reader of
//! layer 5 (10.3). `to_bytes` writes all of it and `from_bytes` reads it back. The encoding is
//! this crate's own and is not part of the specification. It begins with a version.
//!
//! The bytes hold every long-term secret of the server: chain keys, component secrets, online
//! signing keys and pair keys. They never hold the identity key (10.8: "A site's identity key
//! stays offline"). The caller stores them where the platform keeps secrets, replaces them
//! atomically, and keeps them out of backups.
//!
//! Sessions are not here. A session lives in memory (`Sessions`), and a device whose session is
//! gone opens another (section 6.4 of the HTTP profile).

use std::collections::{BTreeMap, HashMap};

use minicrypt_core::kdf;
use minicrypt_core::prim::Key;
use minicrypt_core::wire::{Reader, Writer};
use zeroize::Zeroizing;

use crate::assurance::{Breach, Policy, SitePolicy, View};
use crate::{limits, site_name, Refused};

const MAGIC: &[u8; 4] = b"MCSS";
/// Version 2 added the readings at witnesses, after everything version 1 holds. A state of
/// version 1 is read, with no reading held, and is written back as version 2.
const VERSION: u8 = 2;
const VERSION_BEFORE_READINGS: u8 = 1;
/// No stored item is longer than a first-contact response, a certificate or a manifest.
const MAX_ITEM: usize = 1 << 20;

/// 6.10: the site's chain key at one centre.
#[derive(Clone)]
pub(crate) struct Chain {
    /// The generation in use.
    pub g: u32,
    /// The epoch of `sc`.
    pub e: u32,
    /// `SC_E`.
    pub sc: Key,
    /// The epoch in which the key took generation `g`, as the site checked it at activation.
    /// 7.5, step 8: "the site writes its own account of the epoch its key took that
    /// generation, and not the centre's."
    pub e_eff: u32,
}

/// 6.10: "The site deletes `SC_E` on stepping forward and `TK_E` 900 seconds after epoch E
/// ends." This is the `TK_E` of the epoch before the chain's.
#[derive(Clone)]
pub(crate) struct OldKey {
    pub g: u32,
    pub e: u32,
    pub tk: Key,
    pub e_eff: u32,
}

/// 6.10, the TLS path: a `SiteComponentRequest`, and when it was first built. "On the TLS path
/// the site keeps that time with each `SiteComponentRequest`."
#[derive(Clone)]
pub(crate) struct Asking {
    pub request: Vec<u8>,
    pub sent_at: u64,
}

/// 6.10: one activation request the site has sent for the component in hand.
#[derive(Clone)]
pub(crate) struct Built {
    pub bytes: Vec<u8>,
    /// The epoch the request names.
    pub e: u32,
    /// For a later component: "The site computes `m` when it builds the request."
    pub m: Option<Key>,
}

/// 6.10: a component in hand, not yet answered by a valid response.
#[derive(Clone)]
pub(crate) struct Pending {
    pub component_id: [u8; 16],
    pub sk: Key,
    pub path: u8,
    pub hop: u8,
    pub kex: u8,
    /// "Whoever asks for a component notes the time, by its own clock".
    pub asked_at: u64,
    /// "If the site's clock read `R` when the component came".
    pub came_at: u64,
    /// "A site MUST keep every request it has sent for a component". Two at most.
    pub requests: Vec<Built>,
}

/// 6.10: a change of generation that a checked response has scheduled. "Each side MUST delete
/// `m` and `sk` as soon as it has computed the new chain key. ... The site does it then [when
/// the change takes effect], or when the response arrives if that is later."
#[derive(Clone)]
pub(crate) struct Scheduled {
    pub g: u32,
    pub e_eff: u32,
    pub component_id: [u8; 16],
    /// `T`: the request the centre accepted, and its response without `tag2`.
    pub t: Vec<u8>,
    pub m: Key,
    pub sk: Key,
}

/// The site's association with one centre (6.10).
#[derive(Clone, Default)]
pub(crate) struct Leg {
    pub key: Option<Chain>,
    pub old: Option<OldKey>,
    /// Each request that waits for its reply, oldest first, with its own time.
    pub asking: Vec<Asking>,
    pub pending: Option<Pending>,
    pub scheduled: Option<Scheduled>,
    /// 6.1: "Both sides keep a permanent component record `R` for each." The 58 bytes of each
    /// `SiteComponentRecord` a checked response brought, oldest first.
    pub records: Vec<Vec<u8>>,
    /// The centre's claim for this leg, from the latest checked response (9.3).
    pub claim: [u8; 4],
}

/// An online key and the span of its certificate (10.8).
#[derive(Clone)]
pub(crate) struct OnlineKey {
    pub cert_id: [u8; 16],
    pub sig_alg: u8,
    pub sk: Zeroizing<Vec<u8>>,
    pub not_before: u64,
    pub not_after: u64,
}

/// The record the site publishes, with the identity key's signature and the certificates it
/// lists (12.11, `SignedRecord`).
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Held {
    pub record: Vec<u8>,
    pub signature: Vec<u8>,
    pub certs: Vec<Vec<u8>>,
}

/// What the site takes from its own record (7.1, 12.10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Config {
    pub record_version: u32,
    pub policy: SitePolicy,
    /// "bit 0 is set if the site makes new pairings in symmetric-only mode, bit 1 if in hybrid
    /// mode."
    pub modes: u8,
}

/// 8.1: what a site stores per pairing.
#[derive(Clone)]
pub(crate) struct Pairing {
    pub mode: u8,
    /// Generation `i`.
    pub gen: u64,
    /// `PK_i`. "The site never holds two pair keys for one pairing."
    pub pk: Key,
    /// 7.5: pending until the site first verifies a session record from the device.
    pub active: bool,
    /// The effective policy (7.1).
    pub policy: Policy,
    /// The assurance history: every record, oldest first (9.4).
    pub history: Vec<Vec<u8>>,
    pub created_at: u64,
    /// The day, since 1970, of the latest session record verified (8.8).
    pub used_day: u32,
}

/// The newest snapshot accepted from a centre, kept across a change of manifest (10.3: "It
/// keeps the highest number it has accepted from each centre, so that it is never walked
/// back"), with the centre's signature, which a proof of two histories needs.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Accepted {
    pub snapshot: Vec<u8>,
    pub signature: Vec<u8>,
}

/// What the site holds of one centre as a reader (10.3).
#[derive(Clone, Default)]
pub(crate) struct CentreView {
    pub highest: Option<Accepted>,
    /// Whether `highest` is held under the manifest held now. A new manifest drops every
    /// snapshot (10.3), and the number alone stays.
    pub held: bool,
    /// Whether a quorum of the witnesses of the manifest held signed it under that manifest.
    pub witnessed: bool,
    /// The site's own entry as proved under `highest`: 174 bytes, or empty for a proof that
    /// the site is absent. `None` until an answer is read under that snapshot.
    pub entry: Option<Vec<u8>>,
    /// 10.3: two snapshots that prove two histories, each with the centre's signature. The
    /// reader "MUST keep both with their signatures, stop using that centre, and tell its
    /// owner."
    pub evidence: Option<(Accepted, Accepted)>,
}

/// 10.7: the site's own entry as one witness serves it for one centre, read under that
/// witness's signature and the manifest held.
#[derive(Clone)]
pub(crate) struct Reading {
    /// The number and the time of the snapshot the witness signed.
    pub seq: u64,
    pub time: u64,
    /// 174 bytes, or empty for a proof that the site is absent.
    pub entry: Vec<u8>,
}

/// What the site holds as a reader of layer 5 (10.3).
#[derive(Clone, Default)]
pub(crate) struct Reader5 {
    /// The manifest held, as bytes.
    pub manifest: Option<Vec<u8>>,
    /// The governance keys and threshold of the manifest before the one held: what signed the
    /// one held, kept to recognise a second manifest under its number.
    pub before: Option<(u8, Vec<[u8; 64]>)>,
    /// The policy table held, as bytes.
    pub table: Option<Vec<u8>>,
    pub centres: BTreeMap<u16, CentreView>,
    /// 10.3: governance has signed twice. The number of the manifest, or of the table.
    pub twice_manifest: Option<u32>,
    pub twice_table: Option<u32>,
    /// 10.8: the identity key has signed two records under one number.
    pub twice_record: Option<u32>,
    /// 10.7: the readings that count, by `(centre_id, witness_id)`. Each was made under the
    /// manifest held: a new manifest drops them all.
    pub readings: BTreeMap<(u16, u16), Reading>,
}

/// The whole durable state of one site.
#[derive(Clone)]
pub struct Site {
    pub(crate) name: String,
    pub(crate) site_id: [u8; 16],
    /// The identity key: public, `sig_alg` 1 (12.10).
    pub(crate) identity: [u8; 64],
    pub(crate) identity_hash: [u8; 32],
    pub(crate) held: Option<Held>,
    pub(crate) config: Option<Config>,
    pub(crate) online: Vec<OnlineKey>,
    pub(crate) view: View,
    pub(crate) legs: BTreeMap<u16, Leg>,
    /// 7.5, step 5: `(centre_id, ticket_id)`, and the time until which the entry is kept.
    pub(crate) replay: BTreeMap<(u16, [u8; 16]), u64>,
    /// 7.5, step 1: `H(FirstContact)`, the time until which the entry is kept, the response.
    pub(crate) responses: BTreeMap<[u8; 64], (u64, Vec<u8>)>,
    pub(crate) pairings: BTreeMap<[u8; 16], Pairing>,
    pub(crate) reader: Reader5,
    pub(crate) pending_limit: u32,
    /// `sid` of each pairing's current key. Not stored: it derives from the keys.
    pub(crate) sids: HashMap<[u8; 16], [u8; 16]>,
}

/// What an application may know of a pairing. No key is here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingView {
    pub pairing_id: [u8; 16],
    pub mode: u8,
    pub generation: u64,
    pub active: bool,
    pub policy: Policy,
    /// How many assurance records the history holds.
    pub records: usize,
    pub created_at: u64,
}

impl Site {
    /// A site with no record, no key at any centre and no pairing.
    ///
    /// `name` is the canonical service name (6.9). `identity` is the public identity key,
    /// 64 bytes of `sig_alg` 1. The signing half never comes here.
    pub fn new(name: &str, identity: &[u8; 64]) -> Result<Site, Refused> {
        if !site_name(name) {
            return Err(Refused::Name);
        }
        Ok(Site {
            name: name.to_string(),
            site_id: kdf::site_id(name),
            identity: *identity,
            identity_hash: kdf::identity_hash(1, identity),
            held: None,
            config: None,
            online: Vec::new(),
            view: View::default(),
            legs: BTreeMap::new(),
            replay: BTreeMap::new(),
            responses: BTreeMap::new(),
            pairings: BTreeMap::new(),
            reader: Reader5::default(),
            pending_limit: limits::PENDING_PAIRINGS,
            sids: HashMap::new(),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn site_id(&self) -> [u8; 16] {
        self.site_id
    }
    pub fn identity(&self) -> [u8; 64] {
        self.identity
    }
    pub fn identity_hash(&self) -> [u8; 32] {
        self.identity_hash
    }
    /// What layer 5 supplies to layers 2 to 4, as held now.
    pub fn view(&self) -> &View {
        &self.view
    }

    /// 7.5: "A site SHOULD bound ... how many pending pairings it holds."
    pub fn set_pending_limit(&mut self, limit: u32) -> crate::Step<()> {
        self.pending_limit = limit;
        crate::Step { store: Some(self.to_bytes()), out: () }
    }

    /// Runs `f` on a copy, and replaces the state with the copy only if `f` succeeds. So an
    /// operation that refuses leaves the site as it was (7.5: "If any step fails, nothing is
    /// stored").
    pub(crate) fn commit<T>(&mut self, f: impl FnOnce(&mut Site) -> Result<T, Refused>) -> Result<crate::Step<T>, Refused> {
        let mut next = self.clone();
        let out = f(&mut next)?;
        let store = next.to_bytes();
        *self = next;
        Ok(crate::Step { store: Some(store), out })
    }

    // ---- the pairings and their index

    pub(crate) fn pairing_put(&mut self, pairing_id: [u8; 16], p: Pairing) {
        if let Some(old) = self.pairings.get(&pairing_id) {
            self.sids.remove(&kdf::sid(&old.pk));
        }
        self.sids.insert(kdf::sid(&p.pk), pairing_id);
        self.pairings.insert(pairing_id, p);
    }

    pub(crate) fn pairing_drop(&mut self, pairing_id: &[u8; 16]) -> bool {
        match self.pairings.remove(pairing_id) {
            Some(old) => {
                self.sids.remove(&kdf::sid(&old.pk));
                true
            }
            None => false,
        }
    }

    pub fn pairing(&self, pairing_id: &[u8; 16]) -> Option<PairingView> {
        self.pairings.get(pairing_id).map(|p| PairingView {
            pairing_id: *pairing_id,
            mode: p.mode,
            generation: p.gen,
            active: p.active,
            policy: p.policy,
            records: p.history.len(),
            created_at: p.created_at,
        })
    }

    pub fn pairing_ids(&self) -> Vec<[u8; 16]> {
        self.pairings.keys().copied().collect()
    }

    /// The assurance history of a pairing: every record, oldest first (9.4). A record holds
    /// no key.
    pub fn history(&self, pairing_id: &[u8; 16]) -> Option<Vec<Vec<u8>>> {
        self.pairings.get(pairing_id).map(|p| p.history.clone())
    }

    // ---- the encoding

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.put(MAGIC);
        w.u8(VERSION);
        w.bytes8(self.name.as_bytes());
        w.put(self.identity);
        opt(&mut w, &self.held, |w, h| {
            item(w, &h.record);
            item(w, &h.signature);
            list(w, &h.certs, |w, c| item(w, c));
        });
        opt(&mut w, &self.config, |w, c| {
            w.u32(c.record_version);
            w.u8(c.policy.tolerance_f);
            w.u8(c.policy.tolerance_t);
            w.u8(c.policy.min_centres);
            w.u8(c.policy.min_assurance);
            w.u16(c.policy.max_age_days);
            w.u8(c.modes);
        });
        list(&mut w, &self.online, |w, k| {
            w.put(k.cert_id);
            w.u8(k.sig_alg);
            item(w, &k.sk);
            w.u64(k.not_before);
            w.u64(k.not_after);
        });
        w.u32(self.view.policy_version);
        w.u16(self.view.kex_trusted);
        w.u8(self.view.flags);
        list(&mut w, &self.view.breaches, |w, b| {
            w.u16(b.centre_id);
            w.u64(b.start);
            w.u64(b.end);
        });
        list(&mut w, &self.view.operators, |w, (c, o)| {
            w.u16(*c);
            w.u16(*o);
        });
        list(&mut w, &self.view.stopped, |w, c| w.u16(*c));
        w.u32(self.legs.len() as u32);
        for (centre_id, leg) in &self.legs {
            w.u16(*centre_id);
            write_leg(&mut w, leg);
        }
        w.u32(self.replay.len() as u32);
        for ((centre_id, ticket_id), until) in &self.replay {
            w.u16(*centre_id);
            w.put(ticket_id);
            w.u64(*until);
        }
        w.u32(self.responses.len() as u32);
        for (hash, (until, response)) in &self.responses {
            w.put(hash);
            w.u64(*until);
            item(&mut w, response);
        }
        w.u32(self.pairings.len() as u32);
        for (pairing_id, p) in &self.pairings {
            w.put(pairing_id);
            w.u8(p.mode);
            w.u64(p.gen);
            w.put(&p.pk[..]);
            w.u8(u8::from(p.active));
            write_policy(&mut w, &p.policy);
            list(&mut w, &p.history, |w, ar| item(w, ar));
            w.u64(p.created_at);
            w.u32(p.used_day);
        }
        write_reader(&mut w, &self.reader);
        w.u32(self.pending_limit);
        w.u32(self.reader.readings.len() as u32);
        for ((centre_id, witness_id), reading) in &self.reader.readings {
            w.u16(*centre_id);
            w.u16(*witness_id);
            w.u64(reading.seq);
            w.u64(reading.time);
            item(&mut w, &reading.entry);
        }
        w.0
    }

    pub fn from_bytes(b: &[u8]) -> Result<Site, Refused> {
        read_site(b).map_err(|e| match e {
            Refused::Stored(what) => Refused::Stored(what),
            Refused::Malformed(what) => Refused::Stored(what),
            _ => Refused::Stored("stored state"),
        })
    }
}

fn item(w: &mut Writer, b: &[u8]) {
    w.bytes32(b);
}

fn opt<T>(w: &mut Writer, x: &Option<T>, f: impl FnOnce(&mut Writer, &T)) {
    w.u8(u8::from(x.is_some()));
    if let Some(x) = x {
        f(w, x);
    }
}

fn list<T>(w: &mut Writer, xs: &[T], f: impl Fn(&mut Writer, &T)) {
    w.u32(xs.len() as u32);
    for x in xs {
        f(w, x);
    }
}

fn write_policy(w: &mut Writer, p: &Policy) {
    w.u8(p.profile);
    w.u8(p.tolerance);
    w.u8(p.min_centres);
    w.u8(p.min_assurance);
    w.u16(p.max_age_days);
}

fn write_accepted(w: &mut Writer, a: &Accepted) {
    item(w, &a.snapshot);
    item(w, &a.signature);
}

fn write_leg(w: &mut Writer, leg: &Leg) {
    opt(w, &leg.key, |w, k| {
        w.u32(k.g);
        w.u32(k.e);
        w.put(&k.sc[..]);
        w.u32(k.e_eff);
    });
    opt(w, &leg.old, |w, k| {
        w.u32(k.g);
        w.u32(k.e);
        w.put(&k.tk[..]);
        w.u32(k.e_eff);
    });
    list(w, &leg.asking, |w, a| {
        item(w, &a.request);
        w.u64(a.sent_at);
    });
    opt(w, &leg.pending, |w, p| {
        w.put(p.component_id);
        w.put(&p.sk[..]);
        w.u8(p.path);
        w.u8(p.hop);
        w.u8(p.kex);
        w.u64(p.asked_at);
        w.u64(p.came_at);
        list(w, &p.requests, |w, b| {
            item(w, &b.bytes);
            w.u32(b.e);
            opt(w, &b.m, |w, m| w.put(&m[..]));
        });
    });
    opt(w, &leg.scheduled, |w, s| {
        w.u32(s.g);
        w.u32(s.e_eff);
        w.put(s.component_id);
        item(w, &s.t);
        w.put(&s.m[..]);
        w.put(&s.sk[..]);
    });
    list(w, &leg.records, |w, r| item(w, r));
    w.put(leg.claim);
}

fn write_reader(w: &mut Writer, r: &Reader5) {
    opt(w, &r.manifest, |w, m| item(w, m));
    opt(w, &r.before, |w, (threshold, keys)| {
        w.u8(*threshold);
        list(w, keys, |w, k| w.put(k));
    });
    opt(w, &r.table, |w, t| item(w, t));
    w.u32(r.centres.len() as u32);
    for (centre_id, c) in &r.centres {
        w.u16(*centre_id);
        opt(w, &c.highest, write_accepted);
        w.u8(u8::from(c.held));
        w.u8(u8::from(c.witnessed));
        opt(w, &c.entry, |w, e| item(w, e));
        opt(w, &c.evidence, |w, (a, b)| {
            write_accepted(w, a);
            write_accepted(w, b);
        });
    }
    opt(w, &r.twice_manifest, |w, v| w.u32(*v));
    opt(w, &r.twice_table, |w, v| w.u32(*v));
    opt(w, &r.twice_record, |w, v| w.u32(*v));
}

// ---- reading

fn flag(r: &mut Reader) -> Result<bool, Refused> {
    match r.u8()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Refused::Stored("flag")),
    }
}

fn key32(r: &mut Reader) -> Result<Key, Refused> {
    Ok(Zeroizing::new(r.arr::<32>()?.0))
}

fn ritem(r: &mut Reader) -> Result<Vec<u8>, Refused> {
    Ok(r.bytes32(MAX_ITEM)?.0)
}

fn ropt<T>(r: &mut Reader, f: impl FnOnce(&mut Reader) -> Result<T, Refused>) -> Result<Option<T>, Refused> {
    Ok(if flag(r)? { Some(f(r)?) } else { None })
}

fn rlist<T>(r: &mut Reader, f: impl Fn(&mut Reader) -> Result<T, Refused>) -> Result<Vec<T>, Refused> {
    let n = r.u32()? as usize;
    // A count is believed only as far as the bytes that are left.
    if n > r.remaining() {
        return Err(Refused::Stored("count"));
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(f(r)?);
    }
    Ok(out)
}

fn read_policy(r: &mut Reader) -> Result<Policy, Refused> {
    Ok(Policy { profile: r.u8()?, tolerance: r.u8()?, min_centres: r.u8()?, min_assurance: r.u8()?, max_age_days: r.u16()? })
}

fn read_accepted(r: &mut Reader) -> Result<Accepted, Refused> {
    Ok(Accepted { snapshot: ritem(r)?, signature: ritem(r)? })
}

fn read_leg(r: &mut Reader) -> Result<Leg, Refused> {
    let key = ropt(r, |r| Ok(Chain { g: r.u32()?, e: r.u32()?, sc: key32(r)?, e_eff: r.u32()? }))?;
    let old = ropt(r, |r| Ok(OldKey { g: r.u32()?, e: r.u32()?, tk: key32(r)?, e_eff: r.u32()? }))?;
    let asking = rlist(r, |r| Ok(Asking { request: ritem(r)?, sent_at: r.u64()? }))?;
    let pending = ropt(r, |r| {
        Ok(Pending {
            component_id: r.arr()?.0,
            sk: key32(r)?,
            path: r.u8()?,
            hop: r.u8()?,
            kex: r.u8()?,
            asked_at: r.u64()?,
            came_at: r.u64()?,
            requests: rlist(r, |r| Ok(Built { bytes: ritem(r)?, e: r.u32()?, m: ropt(r, key32)? }))?,
        })
    })?;
    let scheduled = ropt(r, |r| Ok(Scheduled { g: r.u32()?, e_eff: r.u32()?, component_id: r.arr()?.0, t: ritem(r)?, m: key32(r)?, sk: key32(r)? }))?;
    let records = rlist(r, ritem)?;
    let claim = r.arr::<4>()?.0;
    Ok(Leg { key, old, asking, pending, scheduled, records, claim })
}

fn read_reader(r: &mut Reader) -> Result<Reader5, Refused> {
    let manifest = ropt(r, ritem)?;
    let before = ropt(r, |r| Ok((r.u8()?, rlist(r, |r| Ok(r.arr::<64>()?.0))?)))?;
    let table = ropt(r, ritem)?;
    let n = r.u32()?;
    let mut centres = BTreeMap::new();
    for _ in 0..n {
        let centre_id = r.u16()?;
        let highest = ropt(r, read_accepted)?;
        let held = flag(r)?;
        let witnessed = flag(r)?;
        let entry = ropt(r, ritem)?;
        let evidence = ropt(r, |r| Ok((read_accepted(r)?, read_accepted(r)?)))?;
        centres.insert(centre_id, CentreView { highest, held, witnessed, entry, evidence });
    }
    Ok(Reader5 { manifest, before, table, centres, twice_manifest: ropt(r, |r| Ok(r.u32()?))?, twice_table: ropt(r, |r| Ok(r.u32()?))?, twice_record: ropt(r, |r| Ok(r.u32()?))?, readings: BTreeMap::new() })
}

fn read_site(b: &[u8]) -> Result<Site, Refused> {
    let mut r = Reader::new(b);
    if r.take(4)? != MAGIC {
        return Err(Refused::Stored("not a site's state"));
    }
    let version = r.u8()?;
    if version != VERSION && version != VERSION_BEFORE_READINGS {
        return Err(Refused::Stored("version"));
    }
    let name = String::from_utf8(r.bytes8()?.0).map_err(|_| Refused::Stored("name"))?;
    let identity = r.arr::<64>()?.0;
    let mut site = Site::new(&name, &identity).map_err(|_| Refused::Stored("name"))?;
    site.held = ropt(&mut r, |r| Ok(Held { record: ritem(r)?, signature: ritem(r)?, certs: rlist(r, ritem)? }))?;
    site.config = ropt(&mut r, |r| {
        Ok(Config {
            record_version: r.u32()?,
            policy: SitePolicy { tolerance_f: r.u8()?, tolerance_t: r.u8()?, min_centres: r.u8()?, min_assurance: r.u8()?, max_age_days: r.u16()? },
            modes: r.u8()?,
        })
    })?;
    site.online = rlist(&mut r, |r| Ok(OnlineKey { cert_id: r.arr()?.0, sig_alg: r.u8()?, sk: Zeroizing::new(ritem(r)?), not_before: r.u64()?, not_after: r.u64()? }))?;
    site.view = View {
        policy_version: r.u32()?,
        kex_trusted: r.u16()?,
        flags: r.u8()?,
        breaches: rlist(&mut r, |r| Ok(Breach { centre_id: r.u16()?, start: r.u64()?, end: r.u64()? }))?,
        operators: rlist(&mut r, |r| Ok((r.u16()?, r.u16()?)))?,
        stopped: rlist(&mut r, |r| Ok(r.u16()?))?,
    };
    for _ in 0..r.u32()? {
        let centre_id = r.u16()?;
        site.legs.insert(centre_id, read_leg(&mut r)?);
    }
    for _ in 0..r.u32()? {
        let key = (r.u16()?, r.arr::<16>()?.0);
        site.replay.insert(key, r.u64()?);
    }
    for _ in 0..r.u32()? {
        let hash = r.arr::<64>()?.0;
        let until = r.u64()?;
        site.responses.insert(hash, (until, ritem(&mut r)?));
    }
    for _ in 0..r.u32()? {
        let pairing_id = r.arr::<16>()?.0;
        let p = Pairing {
            mode: r.u8()?,
            gen: r.u64()?,
            pk: key32(&mut r)?,
            active: flag(&mut r)?,
            policy: read_policy(&mut r)?,
            history: rlist(&mut r, ritem)?,
            created_at: r.u64()?,
            used_day: r.u32()?,
        };
        site.pairing_put(pairing_id, p);
    }
    site.reader = read_reader(&mut r)?;
    site.pending_limit = r.u32()?;
    if version != VERSION_BEFORE_READINGS {
        for _ in 0..r.u32()? {
            let key = (r.u16()?, r.u16()?);
            site.reader.readings.insert(key, Reading { seq: r.u64()?, time: r.u64()?, entry: ritem(&mut r)? });
        }
    }
    r.end()?;
    Ok(site)
}

/// For tests only.
#[cfg(any(test, feature = "inspect"))]
pub mod inspect {
    use super::*;
    use crate::Step;

    /// The chain at a centre: `g`, `E`, `SC_E` and the epoch the generation took effect.
    pub fn chain(site: &Site, centre_id: u16) -> Option<(u32, u32, [u8; 32], u32)> {
        let k = site.legs.get(&centre_id)?.key.as_ref()?;
        Some((k.g, k.e, *k.sc, k.e_eff))
    }

    /// The ticket key kept for the epoch before the chain's: `g`, `E`, `TK_E`, its `E_eff`.
    pub fn old_ticket_key(site: &Site, centre_id: u16) -> Option<(u32, u32, [u8; 32], u32)> {
        let k = site.legs.get(&centre_id)?.old.as_ref()?;
        Some((k.g, k.e, *k.tk, k.e_eff))
    }

    /// The component in hand: its identifier, `sk`, and for each request sent its epoch and `m`.
    #[allow(clippy::type_complexity)]
    pub fn pending(site: &Site, centre_id: u16) -> Option<([u8; 16], [u8; 32], Vec<(u32, Option<[u8; 32]>)>)> {
        let p = site.legs.get(&centre_id)?.pending.as_ref()?;
        Some((p.component_id, *p.sk, p.requests.iter().map(|b| (b.e, b.m.as_ref().map(|m| **m))).collect()))
    }

    /// A scheduled change of generation: `g`, `E_eff`, `m`, `sk`.
    pub fn scheduled(site: &Site, centre_id: u16) -> Option<(u32, u32, [u8; 32], [u8; 32])> {
        let s = site.legs.get(&centre_id)?.scheduled.as_ref()?;
        Some((s.g, s.e_eff, *s.m, *s.sk))
    }

    /// `PK_i` of a pairing.
    pub fn pair_key(site: &Site, pairing_id: &[u8; 16]) -> Option<[u8; 32]> {
        site.pairings.get(pairing_id).map(|p| *p.pk)
    }

    pub fn replay_entries(site: &Site) -> Vec<(u16, [u8; 16], u64)> {
        site.replay.iter().map(|((c, t), until)| (*c, *t, *until)).collect()
    }

    pub fn stored_responses(site: &Site) -> Vec<([u8; 64], u64, Vec<u8>)> {
        site.responses.iter().map(|(h, (until, r))| (*h, *until, r.clone())).collect()
    }

    /// Sets what the site would take from its record, with no record and no signature.
    pub fn set_config(site: &mut Site, record_version: u32, policy: SitePolicy, modes: u8) -> Step<()> {
        site.config = Some(Config { record_version, policy, modes });
        Step { store: Some(site.to_bytes()), out: () }
    }

    /// Sets what layer 5 supplies, with no manifest and no table.
    pub fn set_view(site: &mut Site, view: View) -> Step<()> {
        site.view = view;
        Step { store: Some(site.to_bytes()), out: () }
    }

    /// Gives the site an online key with no certificate behind it.
    pub fn set_online_key(site: &mut Site, cert_id: [u8; 16], sig_alg: u8, sk: &[u8], not_before: u64, not_after: u64) -> Step<()> {
        site.online.retain(|k| k.cert_id != cert_id);
        site.online.push(OnlineKey { cert_id, sig_alg, sk: Zeroizing::new(sk.to_vec()), not_before, not_after });
        Step { store: Some(site.to_bytes()), out: () }
    }
}
