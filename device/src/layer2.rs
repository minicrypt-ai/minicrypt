//! Layer 2, the device's side: the checks of a ticket response (7.3), the pair root (7.4),
//! first contact (7.5), and building a refresh (8.4).

use minicrypt_core::kdf::{self, PairContext};
use minicrypt_core::pq;
use minicrypt_core::prim::{ct_eq, h, open, seal, Key, Z12};
use minicrypt_core::structs::{mode, ArLeg, AssuranceRecord, FcInner, FirstContact, FirstContactResponse, Wire, KEX_HYBRID, NO_KEX, SITE_SHARE_LEN};
use minicrypt_core::wire::{Blob, Bytes};
use zeroize::Zeroizing;

use crate::layer1::TicketGrant;
use crate::policy::{claim_supported, stricter, Policy, SitePolicy, FEDERATED, TICKET_LIFE, TRUSTED};
use crate::state::{Attempt, Device, Pairing, PendingRefresh};
use crate::{Refused, Write};

/// What a device needs to know of a site before it pairs (7.1, 7.2, 7.3). All of it is in the
/// site's record, which the caller fetches and checks under the pin (10.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SiteInput {
    pub site_id: [u8; 16],
    /// 12.9: the hash of the site's pinned identity key.
    pub identity_hash: [u8; 32],
    /// The site's published policy, from its record.
    pub policy: SitePolicy,
    /// The version of the site's record that the device holds, from which `policy` was taken.
    /// Zero if it holds none.
    pub record_version: u32,
}

/// The ephemeral secrets of the hybrid key exchange (5.6): 32 and 64 fresh random bytes.
pub struct HybridSecrets {
    pub x_secret: [u8; 32],
    pub kem_seed: [u8; 64],
}

/// An online key of a site, whose certificate the caller has verified against the pinned
/// identity key (7.2, 7.5). The certificate's layout is layer 5's, so the device is given the
/// result: this key, under this `cert_id`, signs for the site.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnlineKey {
    /// `cert_id = H("MC1 cert" || certificate bytes)[0..16]` (12.9).
    pub cert_id: [u8; 16],
    /// 2 or 3 (12.1).
    pub sig_alg: u8,
    pub public_key: Vec<u8>,
}

/// A request as built, before anything is stored.
struct Built {
    request: Vec<u8>,
    k_c: Key,
    policy: Policy,
    mode: u8,
    established_at: u64,
    legs: Vec<ArLeg>,
    latest_expiry: u64,
    /// `AR'`, for a refresh. For a new pairing, a record under a stand-in `pairing_id`.
    record: Vec<u8>,
}

fn record(pairing_id: [u8; 16], policy: &Policy, mode: u8, identity_hash: [u8; 32], established_at: u64, hybrid: bool, legs: &[ArLeg]) -> Result<Vec<u8>, Refused> {
    // 9.4: the record carries the pairing's whole effective policy.
    Ok(AssuranceRecord {
        pairing_id: Bytes(pairing_id),
        profile: policy.profile,
        mode,
        tolerance: policy.tolerance,
        min_centres: policy.min_centres,
        min_assurance: policy.min_assurance,
        max_age_days: policy.max_age_days,
        identity_hash: Bytes(identity_hash),
        established_at,
        hybrid_flag: u8::from(hybrid),
        kex_bit: if hybrid { KEX_HYBRID } else { NO_KEX },
        legs: legs.to_vec(),
    }
    .encode()?)
}

impl Device {
    /// Checks the ticket responses, works out the policy and builds a `FirstContact`.
    /// `refresh` is the pairing a refresh is for.
    #[allow(clippy::too_many_arguments)]
    fn build(&self, site: &SiteInput, profile: u8, hybrid: Option<&HybridSecrets>, bind: [u8; 32], device_nonce: [u8; 32], grants: &[TicketGrant], refresh: Option<&Pairing>) -> Result<Built, Refused> {
        if profile != FEDERATED && profile != TRUSTED {
            return Err(Refused::Input("profile"));
        }
        // 12.1: a `count` of tickets is 1 to 4.
        if grants.is_empty() || grants.len() > 4 {
            return Err(Refused::Input("between one and four tickets"));
        }
        // 9.4: the entries are in ascending order of `centre_id`, which is the order of the
        // tickets. 12.1: strictly, so no centre appears twice.
        let mut grants: Vec<&TicketGrant> = grants.iter().collect();
        grants.sort_by_key(|g| g.centre_id);
        if grants.windows(2).any(|w| matches!(w, [a, b] if a.centre_id == b.centre_id)) {
            return Err(Refused::Input("two tickets from one centre"));
        }

        // The caller's own mistakes, before any check of what a centre sent.
        for g in &grants {
            if g.site_id != site.site_id || g.bind != bind {
                return Err(Refused::Input("a ticket was asked for another site or bind"));
            }
            self.centre(g.centre_id)?;
            // 6.8: a device that has stored a retire request "builds nothing more on" the account.
            if self.retiring(g.centre_id) {
                return Err(Refused::Retired);
            }
        }

        // 7.1: the effective policy is the stricter of the device's own and the site's
        // published one. At a refresh it is the stricter of three, the stored one included.
        let mine = self.policy.under(profile);
        let mut policy = stricter(mine, site.policy.under(profile));
        if let Some(p) = refresh {
            policy = stricter(p.policy, policy);
        }
        // 7.5: "Before it builds a request, the device checks, under the effective policy it
        // computed". Check 1: "The profile is one its own policy allows."
        if profile > self.policy.profile_floor {
            return Err(Refused::ProfileFloor);
        }
        // Check 2: "The tickets come from at least `min_centres` distinct operators, and under
        // profile T there is exactly one ticket (section 4.2)." 7.1: "The device MUST NOT
        // continue with fewer."
        if self.operators.contributions(grants.iter().map(|g| g.centre_id)) < policy.min_centres as usize || (profile == TRUSTED && grants.len() != 1) {
            return Err(Refused::TicketCount);
        }

        // Check 3: "Each ticket response passes the checks of section 7.3."
        let mut legs = Vec::new();
        let (mut established_at, mut latest_expiry) = (u64::MAX, 0);
        for g in &grants {
            let t = &g.response;
            let a = self.centre(g.centre_id)?;
            // 7.3, check 1: the head of the ticket names the centre it asked
            if t.ticket.centre_id != g.centre_id {
                return Err(Refused::TicketCentre);
            }
            // and the `site_id` it asked for.
            if t.ticket.site_id.0 != site.site_id {
                return Err(Refused::TicketSite);
            }
            // 7.3, check 2: `policy_version` is not older than the one it holds.
            if t.policy_version < self.table.version {
                return Err(Refused::PolicyVersion);
            }
            // 7.3, check 3: `expires_at` is `issued_at` plus 600. It does not compare either
            // time with its own clock.
            if t.issued_at.checked_add(TICKET_LIFE) != Some(t.expires_at) {
                return Err(Refused::TicketLife);
            }
            // 7.3, check 4: `device_claim` is no higher than its own records support (9.3). "At
            // level 1 it names no key exchange that the device's own network components did
            // not ride on."
            if !claim_supported(&t.device_claim, &a.components) {
                return Err(Refused::DeviceClaim);
            }
            // 7.3, check 5: "`site_state` names no later version of the site's record than the
            // one the device holds. If it does, the device stops, fetches the record and starts
            // again with new tickets."
            if t.record_version > site.record_version {
                return Err(Refused::RecordVersion);
            }
            // 9.4: the device writes the `E_eff` the centre stated beside the ticket.
            legs.push(ArLeg { centre_id: g.centre_id, g: t.ticket.g, e: t.ticket.e, e_eff: t.e_eff, device_claim: t.device_claim.clone(), site_claim: t.site_claim.clone() });
            // 9.4: `established_at` is the earliest `issued_at` among the tickets.
            established_at = established_at.min(t.issued_at);
            latest_expiry = latest_expiry.max(t.expires_at);
        }

        // Check 4: "No breach touches the leg of any ticket (section 9.5). The site would
        // refuse the request, so the device leaves that centre out."
        if legs.iter().any(|l| self.table.touched(l, established_at)) {
            return Err(Refused::BreachedLeg);
        }

        // 7.5: the mode and the hybrid input go together. A refresh has no hybrid input and
        // names the mode the pairing was made in (8.4).
        let (mode, hybrid_flag, kex_bit) = match (refresh, hybrid) {
            (Some(_), Some(_)) => return Err(Refused::Input("a refresh has no hybrid input")),
            (Some(p), None) => (p.mode, 0, NO_KEX),
            (None, Some(_)) => (mode::HYBRID, 1, KEX_HYBRID),
            (None, None) => (mode::SYMMETRIC_ONLY, 0, NO_KEX),
        };

        // Check 5: "Assurance, as it evaluates it from the tickets' claims (section 9.5), is
        // not below `min_assurance`."
        if self.table.level(&legs, established_at, hybrid_flag, kex_bit, policy.tolerance, &self.operators) < policy.min_assurance {
            return Err(Refused::Assurance);
        }
        // Check 6: "Every ticket is from a centre that is active in the manifest the device
        // holds, and that the device has not stopped using (section 10.3)." The manifest may
        // have changed, or the centre been caught keeping two histories, since it was asked.
        if legs.iter().any(|l| !self.operators.active(l.centre_id)) {
            return Err(Refused::CentreNotInUse);
        }

        let mut fc = FirstContact {
            site_id: Bytes(site.site_id),
            bind: Bytes(bind),
            profile,
            mode,
            hybrid_flag,
            kex_bit,
            tickets: grants.iter().map(|g| g.response.ticket.clone()).collect(),
            device_nonce: Bytes(device_nonce),
            device_share: hybrid.map(|s| Blob(pq::device_start(s.x_secret, s.kem_seed).share)),
            sealed: Bytes([0; 78]),
        };
        // 7.4, stage 1: the contributions alone, in ascending order of centre.
        let ids = fc.centre_ids();
        let tickets = fc.tickets_bytes();
        let ctx = PairContext { site_id: &site.site_id, bind: &bind, profile, mode, identity_hash: &site.identity_hash, centre_ids: &ids, tickets: &tickets, hybrid_flag, kex_bit }.bytes();
        let contributions: Vec<(u16, &[u8; 32])> = grants.iter().map(|g| (g.centre_id, &g.response.k_c.0)).collect();
        let k_c = kdf::k_c(&ctx, &contributions)?;

        // The record this request leads to, under the pairing's own `pairing_id` for a refresh
        // and under a stand-in for a new pairing, whose `pairing_id` the site chooses.
        let stand_in = refresh.map(|p| p.pairing_id).unwrap_or([0xFF; 16]);
        let record_bytes = record(stand_in, &policy, mode, site.identity_hash, established_at, hybrid_flag == 1, &legs)?;
        let (mut refresh_of, mut base, mut ar_hash) = ([0; 16], 0, [0; 32]);
        if let Some(p) = refresh {
            // 8.4: `ar_hash` is the first 32 bytes of `H(AR')`, the record the device expects.
            (refresh_of, base, ar_hash) = (p.pairing_id, p.gen, kdf::half_hash(&record_bytes));
        }
        // 12.7: the sealed part carries the device's own policy. The record carries the
        // effective one.
        let inner = FcInner {
            profile: mine.profile,
            min_centres: mine.min_centres,
            tolerance: mine.tolerance,
            min_assurance: mine.min_assurance,
            max_age_days: mine.max_age_days,
            refresh_of: Bytes(refresh_of),
            base,
            ar_hash: Bytes(ar_hash),
        }
        .encode()?;
        let sealed = seal(&kdf::k_fc_req(&k_c), &Z12, &fc.head(), &inner);
        fc.sealed = Bytes(sealed.try_into().map_err(|_| Refused::State("sealed length"))?);
        Ok(Built { request: fc.encode()?, k_c, policy, mode, established_at, legs, latest_expiry, record: record_bytes })
    }

    /// 7.7: "A breach touches a centre's leg: The device leaves that centre out." The grants
    /// whose legs no breach touches, in a record made of those grants alone (9.5).
    ///
    /// 7.5, check 4: "It then asks again of the tickets that are left, until it leaves none
    /// out: `established_at` is the earliest `issued_at` among them, and it moves when the
    /// earliest ticket goes."
    pub fn untouched(&self, grants: &[TicketGrant]) -> Vec<TicketGrant> {
        let mut kept: Vec<TicketGrant> = grants.to_vec();
        loop {
            let established_at = kept.iter().map(|g| g.response.issued_at).min().unwrap_or(0);
            let before = kept.len();
            kept.retain(|g| {
                let t = &g.response;
                let leg = ArLeg { centre_id: g.centre_id, g: t.ticket.g, e: t.ticket.e, e_eff: t.e_eff, device_claim: t.device_claim.clone(), site_claim: t.site_claim.clone() };
                !self.table.touched(&leg, established_at)
            });
            if kept.len() == before {
                return kept;
            }
        }
    }

    // ---------------------------------------------------------------- 7.5: first contact

    /// Builds the `FirstContact` for a new pairing and stores it.
    ///
    /// `grants` holds one ticket response per centre, each asked with `bind`. `hybrid` is the
    /// key exchange's secrets in hybrid mode, and `None` in symmetric-only mode.
    ///
    /// 5.10, store before send: the returned state holds the request, `K_c` and the ephemeral
    /// secrets. 7.7: the device resends identical bytes (`contact_request`).
    ///
    /// 7.7: "A waiting request keeps its terms." While a request waits for this site, a call
    /// under the terms it was built on returns the stored bytes and changes nothing, and a call
    /// under any other terms refuses.
    pub fn first_contact_begin(&mut self, site: &SiteInput, profile: u8, hybrid: Option<HybridSecrets>, bind: [u8; 32], device_nonce: [u8; 32], grants: &[TicketGrant]) -> Result<Write<Vec<u8>>, Refused> {
        if let Some(at) = self.attempts.iter().find(|a| a.site_id == site.site_id) {
            // "The terms it was built on: the profile, the identity key, and for a new pairing
            // whether it is hybrid. Asked for anything else while one waits, it refuses."
            if at.profile != profile || at.identity_hash != site.identity_hash || at.hybrid.is_some() != hybrid.is_some() {
                return Err(Refused::Terms);
            }
            // "Asked again under the same terms, it hands back the stored request as it is,
            // and uses nothing of the tickets it was given."
            let request = at.request.clone();
            return self.transact(|_| Ok(request));
        }
        // 7.2: a different identity key blocks the pairing until the device's owner decides,
        // and accepting a new key deletes that site's pairings (`remove_pairing`).
        if self.pairings.iter().any(|p| p.site_id == site.site_id && p.identity_hash != site.identity_hash) {
            return Err(Refused::Pin);
        }
        // 7.5: "While the policy table it holds declares a break (section 11.1), a site MUST
        // refuse a new pairing in hybrid mode, and a device builds none." 11.3: "Existing
        // pairings go on", and a refresh has no hybrid input (8.4).
        if hybrid.is_some() && self.table.declared_break {
            return Err(Refused::DeclaredBreak);
        }
        let built = self.build(site, profile, hybrid.as_ref(), bind, device_nonce, grants, None)?;
        let hybrid = hybrid.map(|s| (Zeroizing::new(s.x_secret), Zeroizing::new(s.kem_seed)));
        let (site_id, identity_hash) = (site.site_id, site.identity_hash);
        self.transact(|d| {
            let request = built.request.clone();
            d.attempts.push(Attempt {
                site_id,
                identity_hash,
                bind,
                profile,
                mode: built.mode,
                policy: built.policy,
                k_c: built.k_c,
                hybrid,
                established_at: built.established_at,
                legs: built.legs,
                latest_expiry: built.latest_expiry,
                request: built.request,
            });
            Ok(request)
        })
    }

    /// The stored bytes of a first contact that is outstanding, to send again (7.7).
    pub fn contact_request(&self, site_id: &[u8; 16]) -> Option<&[u8]> {
        self.attempts.iter().find(|a| &a.site_id == site_id).map(|a| a.request.as_slice())
    }

    /// Gives a first contact up. Nothing was stored for the pairing, so nothing else changes.
    /// 7.7: the device then starts again with new tickets.
    pub fn first_contact_abandon(&mut self, site_id: &[u8; 16]) -> Result<Write<()>, Refused> {
        self.transact(|d| {
            let before = d.attempts.len();
            d.attempts.retain(|a| &a.site_id != site_id);
            if d.attempts.len() == before {
                return Err(Refused::State("no first contact outstanding"));
            }
            Ok(())
        })
    }

    /// Reads a `FirstContactResponse`: steps 1 to 6 of "The device then" in 7.5. On success
    /// the pairing is stored as pending, and step 7 is the caller's: open a session and
    /// advance at once.
    ///
    /// `online_keys` are the site's online keys whose certificates the caller has verified
    /// against the pinned identity key.
    ///
    /// 7.5: "Nothing is stored before step 6." A response that fails a check changes nothing.
    /// The request stays, to send again or to give up (section 7 of the HTTP profile).
    pub fn first_contact_finish(&mut self, site_id: &[u8; 16], response: &[u8], online_keys: &[OnlineKey]) -> Result<Write<[u8; 16]>, Refused> {
        let at = self.attempts.iter().find(|a| &a.site_id == site_id).ok_or(Refused::State("no first contact outstanding"))?;
        // 12.1: the response is read by the device that sent the request, which knows whether
        // it asked for a share.
        let resp = FirstContactResponse::decode(response, at.hybrid.is_some())?;
        let head_len = 134 + if at.hybrid.is_some() { SITE_SHARE_LEN } else { 0 };
        let head = response.get(..head_len).ok_or(Refused::Malformed("truncated"))?;

        // Step 1: the response names the hash of the request it stored.
        if resp.fc_hash.0 != h(&at.request) {
            return Err(Refused::RequestHash);
        }
        // Step 1: "and a `pairing_id` that is not zero." 7.5: zero in `refresh_of` is how a
        // request says it refreshes no pairing.
        if resp.pairing_id.is_zero() {
            return Err(Refused::PairingIdZero);
        }
        // Step 2: the record it expects, from the `pairing_id` of the response head, the
        // effective policy it computed, and its own tickets' claims, times and `E_eff` values.
        let ar = record(resp.pairing_id.0, &at.policy, at.mode, at.identity_hash, at.established_at, at.hybrid.is_some(), &at.legs)?;
        // Step 3: the certificate against the pinned identity key, which the caller has done,
        let key = online_keys.iter().find(|k| k.cert_id == resp.cert_id.0 && k.sig_alg == resp.sig_alg).ok_or(Refused::Certificate)?;
        // and the signature against the certificate, over the response head and the hash of
        // the record from step 2. It comes before the key exchange: the site's share is not
        // authenticated until the signature is checked.
        pq::verify(key.sig_alg, &key.public_key, &kdf::fc_sig_message(head, &ar), &resp.signature.0).map_err(|_| Refused::Signature)?;

        // Step 4: completes the key exchange if hybrid, and derives `K_0`.
        let k_0 = match (&at.hybrid, &resp.site_share) {
            (Some((x_secret, kem_seed)), Some(site_share)) => {
                let fc = FirstContact::decode(&at.request).map_err(|_| Refused::Stored("first contact"))?;
                let (ids, tickets) = (fc.centre_ids(), fc.tickets_bytes());
                let ctx = PairContext { site_id, bind: &at.bind, profile: at.profile, mode: at.mode, identity_hash: &at.identity_hash, centre_ids: &ids, tickets: &tickets, hybrid_flag: 1, kex_bit: KEX_HYBRID }.bytes();
                let kex = pq::device_start(**x_secret, **kem_seed);
                // 5.6: refuses an all-zero X25519 output.
                let out = pq::device_finish(&kex, &site_share.0)?;
                kdf::k_0_hybrid(&ctx, &kex.share, &site_share.0, &at.bind, &at.k_c, &out.y_x, &out.y_m)?
            }
            (None, None) => at.k_c.clone(),
            _ => return Err(Refused::Malformed("share")),
        };
        // Step 5: opens the sealed part and checks that it is byte for byte the record from
        // step 2.
        let sealed = open(&kdf::k_fc_resp(&k_0), &Z12, head, &resp.sealed_ar.0)?;
        if !ct_eq(&sealed, &ar) {
            return Err(Refused::RecordDiffers);
        }
        // Step 6: derives `PK_0` and stores the pairing as pending.
        let pairing = Pairing {
            site_id: *site_id,
            pairing_id: resp.pairing_id.0,
            identity_hash: at.identity_hash,
            mode: at.mode,
            gen: 0,
            pk: kdf::pk_0(&k_0, &resp.pairing_id.0, &ar),
            active: false,
            policy: at.policy,
            history: vec![ar],
            pending: None,
        };
        self.transact(|d| {
            // 7.4: `K_c`, both ephemeral secrets and `K_0` go once `PK_0` is stored. Dropping
            // the attempt erases the first three, and `k_0` is erased when this call returns.
            d.attempts.retain(|a| &a.site_id != site_id);
            // 3.2: a device holds one pairing for each site. A new one replaces the old when
            // it completes, and the old one's key is erased.
            d.pairings.retain(|p| &p.site_id != site_id);
            let id = pairing.pairing_id;
            d.pairings.push(pairing);
            Ok(id)
        })
    }

    /// 8.8: a device deletes a pairing when its owner removes the site. Also how an owner
    /// accepts a new identity key (7.2).
    pub fn remove_pairing(&mut self, site_id: &[u8; 16]) -> Result<Write<()>, Refused> {
        self.transact(|d| {
            let before = d.pairings.len();
            d.pairings.retain(|p| &p.site_id != site_id);
            if d.pairings.len() == before {
                return Err(Refused::State("no pairing with that site"));
            }
            Ok(())
        })
    }

    // ---------------------------------------------------------------- 8.4: refresh

    /// Builds the request of a refresh, computes the key it leads to and stores both as
    /// pending. Returns the `FirstContact'` bytes, which travel as a record inside a session
    /// (`refresh_record`).
    ///
    /// 8.4: "The device builds `AR'` from its ticket responses and that policy, computes the
    /// key above, and stores it as pending with the request and the policy, before sending. It
    /// MUST NOT start a refresh while another is pending."
    ///
    /// While one is pending, a call under the same profile returns the stored request and
    /// changes nothing, and a call under another refuses (7.7).
    pub fn refresh_begin(&mut self, site: &SiteInput, profile: u8, bind: [u8; 32], device_nonce: [u8; 32], grants: &[TicketGrant]) -> Result<Write<Vec<u8>>, Refused> {
        let p = self.pairing(&site.site_id)?;
        // 7.2: every refresh for that service is verified against the pin.
        if p.identity_hash != site.identity_hash {
            return Err(Refused::Pin);
        }
        if let Some(x) = &p.pending {
            // 7.7: "A waiting request keeps its terms": for a refresh, the profile and the
            // identity key, which is the pin.
            // 7.7: "A refresh that is pending is held to its profile in the same way (section
            // 8.4)": the same profile gets the stored request, and no second refresh starts.
            let stored = FirstContact::decode(&x.request).map_err(|_| Refused::Stored("refresh"))?;
            if stored.profile != profile {
                return Err(Refused::Terms);
            }
            let request = x.request.clone();
            return self.transact(|_| Ok(request));
        }
        let built = self.build(site, profile, None, bind, device_nonce, grants, Some(p))?;
        let next = p.gen.checked_add(1).ok_or(Refused::State("the generation is spent"))?;
        let root = kdf::refresh_root(&built.k_c);
        let key = kdf::refresh(&p.pairing_id, next, &built.request, &built.record, &p.pk, &root)?;
        let site_id = site.site_id;
        self.transact(|d| {
            let request = built.request.clone();
            d.pairing_mut(&site_id)?.pending = Some(PendingRefresh { key, policy: built.policy, ar: built.record, request: built.request });
            Ok(request)
        })
    }
}
