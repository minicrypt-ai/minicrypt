//! A centre and a site for the device to talk to, in the wire formats of section 12.
//!
//! They are test fixtures built on `minicrypt-core`, and they do what an honest centre and an
//! honest site do, as far as a device can tell. Where a test needs one that lies, it changes a
//! public field or builds the message from the parts here. The policy arithmetic is written
//! out again here and is not the device's.
#![allow(dead_code)]

pub mod layer5;

use std::collections::HashMap;

use minicrypt_core::kdf::{self, PairContext};
use minicrypt_core::pq;
use minicrypt_core::prim::{cat, ct_eq, h, open, seal, Z12};
use minicrypt_core::structs::*;
use minicrypt_core::wire::{ty, Blob, Bytes};
use minicrypt_device::policy::{DevicePolicy, Operators, SitePolicy};
use minicrypt_device::{Device, HybridSecrets, Observed, OnlineKey, Session, SiteInput, TicketGrant, Which};

pub const NOW: u64 = 1_800_000_000;

/// Repeatable random bytes: SHA-512 of a seed and a counter.
pub struct Rng {
    seed: Vec<u8>,
    ctr: u64,
}

impl Rng {
    pub fn new(seed: &str) -> Self {
        Rng { seed: seed.as_bytes().to_vec(), ctr: 0 }
    }
    pub fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = Vec::new();
        while out.len() < N {
            self.ctr += 1;
            out.extend_from_slice(&h(&cat(&[&self.seed, &self.ctr.to_be_bytes()])));
        }
        out[..N].try_into().unwrap()
    }
}

pub fn claim(level: u8) -> LegClaim {
    LegClaim { level, lineages: 0, kex_alts: 0 }
}

// ------------------------------------------------------------------ the centre

pub struct PendingComponent {
    pub seed: [u8; 32],
    pub record: ComponentRecord,
    pub level: u8,
    /// The `kex_alts` of the claim an activation gives, beside a network component's own.
    pub alts: u16,
}

pub struct Account {
    pub n: u64,
    pub ck: [u8; 32],
    pub claim: LegClaim,
    pub last: Option<([u8; 64], Vec<u8>)>,
    /// 6.5: the commitment to the revocation secret, as the activation or the last rotation
    /// left it.
    pub revoke_commit: Option<[u8; 32]>,
}

pub struct SiteKey {
    pub sc: [u8; 32],
    pub g: u32,
    pub e: u32,
    /// 6.10: the epoch in which the key took the generation `g`.
    pub e_eff: u32,
    pub claim: LegClaim,
}

/// The operator of centre `id` in a `world`: each centre has its own.
pub fn operator(id: u16) -> u16 {
    100 + id
}

/// What a lying centre changes in a ticket response. The default changes nothing.
#[derive(Clone, Default)]
pub struct TicketLie {
    pub head_centre: Option<u16>,
    pub head_site: Option<[u8; 16]>,
    pub life: Option<u64>,
    pub issued_at: Option<u64>,
    pub version: Option<u32>,
    pub device_level: Option<u8>,
    pub device_alts: Option<u16>,
    /// The `E_eff` stated beside the ticket (7.3). The site's own account is in its key.
    pub e_eff: Option<u32>,
}

pub struct Centre {
    pub id: u16,
    pub rng: Rng,
    pub now: u64,
    pub policy_version: u32,
    pub pending: HashMap<[u8; 16], PendingComponent>,
    pub accounts: HashMap<[u8; 16], Account>,
    pub act_cache: HashMap<[u8; 64], Vec<u8>>,
    pub sites: HashMap<[u8; 16], SiteKey>,
    pub lie: TicketLie,
    /// The version of the site's record that this centre holds (7.3).
    pub record_version: u32,
    /// 6.8: the request types this centre does not serve. Each is answered with status 6.
    pub unserved: Vec<u8>,
    /// The accounts a transfer made ready: `enrol_id` to the old account and `close_old`.
    pub transfers: Vec<([u8; 16], [u8; 16], bool)>,
    /// The accounts closed: by a retirement, by a transfer that closed the old one, or by a
    /// revoke request.
    pub closed: Vec<[u8; 16]>,
    /// The status a ticket request gets. Zero is success.
    pub ticket_status: u8,
    /// What a lying centre changes in the record of an activation response, under a tag that
    /// is right for the bytes sent: "enrol" or "observed".
    pub act_lie: Option<&'static str>,
    /// The same for an add response: "tag", "enrol", "observed" or "claims".
    pub add_lie: Option<&'static str>,
}

impl Centre {
    pub fn new(id: u16) -> Self {
        Centre {
            id,
            rng: Rng::new(&format!("centre {id}")),
            now: NOW,
            policy_version: 1,
            pending: HashMap::new(),
            accounts: HashMap::new(),
            act_cache: HashMap::new(),
            sites: HashMap::new(),
            lie: TicketLie::default(),
            record_version: 1,
            unserved: Vec::new(),
            transfers: Vec::new(),
            closed: Vec::new(),
            ticket_status: 0,
            act_lie: None,
            add_lie: None,
        }
    }

    /// Issues a component out of band, as an introducer would have.
    pub fn issue(&mut self, enrol_id: [u8; 16], seed: [u8; 32], observed: Observed, level: u8) {
        let no_introducer = observed.channel == channel::NETWORK || observed.channel == channel::TRANSFER;
        let record = ComponentRecord {
            enrol_id: Bytes(enrol_id),
            channel: observed.channel,
            subtype: observed.subtype,
            kex_bit: observed.kex,
            introducer_id: Bytes(if no_introducer { [0; 16] } else { [0x11; 16] }),
            root_id: Bytes(if no_introducer { [0; 16] } else { [0x22; 16] }),
            issued_at: self.now,
            activated_on: (self.now / 86_400) as u32,
        };
        self.pending.insert(enrol_id, PendingComponent { seed, record, level, alts: 0 });
    }

    pub fn handle_activate(&mut self, bytes: &[u8]) -> Option<Vec<u8>> {
        let hreq = h(bytes);
        if let Some(r) = self.act_cache.get(&hreq) {
            return Some(r.clone());
        }
        let req = ActivateRequest::decode(bytes).ok()?;
        let ent = self.pending.get(&req.enrol_id.0)?;
        let ak = kdf::activation_key(&ent.seed, self.id, &req.enrol_id.0);
        if req.centre_id != self.id || !ct_eq(&req.tag1.0, &kdf::act1(&ak, &req.before_tag())) {
            return None;
        }
        if [req.observed_channel, req.observed_subtype, req.observed_kex] != [ent.record.channel, ent.record.subtype, ent.record.kex_bit] {
            return None;
        }
        let account_id: [u8; 16] = self.rng.bytes();
        // 9.3: a claim at level 1 names the key exchange of its network component.
        let kex_alts = ent.alts | if ent.level == 1 && ent.record.kex_bit < 16 { 1u16 << ent.record.kex_bit } else { 0 };
        let mut resp = ActivateResponse { account_id: Bytes(account_id), centre_nonce: Bytes(self.rng.bytes()), r: ent.record.clone(), claim: LegClaim { level: ent.level, lineages: 0, kex_alts }, tag2: Bytes([0; 32]) };
        match self.act_lie {
            Some("enrol") => resp.r.enrol_id = Bytes([0xEE; 16]),
            Some("observed") => resp.r.subtype = 2,
            _ => {}
        }
        let t = cat(&[bytes, &resp.before_tag()]);
        resp.tag2 = Bytes(kdf::act2(&ak, &t));
        self.accounts.insert(account_id, Account { n: 0, ck: *kdf::chain_0(&ent.seed, &t), claim: resp.claim.clone(), last: None, revoke_commit: Some(req.revoke_commit.0) });
        self.pending.remove(&req.enrol_id.0);
        // 6.7: a transfer that asked for it closes the old account when the new one is made.
        for (enrol_id, old, close_old) in &self.transfers {
            if *enrol_id == req.enrol_id.0 && *close_old {
                self.closed.push(*old);
            }
        }
        let out = resp.encode().unwrap();
        self.act_cache.insert(hreq, out.clone());
        Some(out)
    }

    /// Seals a response body for exchange `n` of an account under `ck`.
    pub fn seal_response(&self, account_id: &[u8; 16], n: u64, ck: &[u8; 32], body: &[u8]) -> Vec<u8> {
        let head = exchange_head(ty::EXCHANGE_RESPONSE, self.id, &Bytes(*account_id), n);
        let sealed = seal(&kdf::k_resp(ck), &Z12, &head, body);
        ExchangeResponse { centre_id: self.id, account_id: Bytes(*account_id), n, sealed: Blob(sealed) }.encode().unwrap()
    }

    pub fn body(status: u8, claim: &LegClaim, req_type: u8, payload: Option<&Response>) -> Vec<u8> {
        let payload = payload.map(|p| p.to_payload(req_type).unwrap()).unwrap_or_default();
        ResponseBody { status, claim: claim.clone(), notices: vec![], payload: Blob(payload) }.encode().unwrap()
    }

    pub fn ticket_response(&mut self, account_claim: &LegClaim, site_id: [u8; 16], bind: [u8; 32]) -> Option<TicketResponse> {
        let st = self.sites.get(&site_id)?;
        let lie = self.lie.clone();
        let (ticket_id, k_c): ([u8; 16], [u8; 32]) = (self.rng.bytes(), self.rng.bytes());
        let issued_at = lie.issued_at.unwrap_or(self.now);
        let mut device_claim = account_claim.clone();
        if let Some(l) = lie.device_level {
            device_claim.level = l;
        }
        if let Some(k) = lie.device_alts {
            device_claim.kex_alts = k;
        }
        let body = TicketBody {
            k_c: Bytes(k_c),
            bind: Bytes(bind),
            device_claim: device_claim.clone(),
            site_claim: st.claim.clone(),
            policy_version: lie.version.unwrap_or(self.policy_version),
            issued_at,
            expires_at: issued_at.wrapping_add(lie.life.unwrap_or(600)),
        };
        let mut ticket = Ticket { centre_id: lie.head_centre.unwrap_or(self.id), site_id: Bytes(lie.head_site.unwrap_or(site_id)), g: st.g, e: st.e, ticket_id: Bytes(ticket_id), sealed: Bytes([0; 108]) };
        let tk = kdf::ticket_key(&st.sc, st.g);
        ticket.sealed = Bytes(seal(&kdf::k_tkt(&tk, &ticket_id), &Z12, &ticket.head(), &body.encode().unwrap()).try_into().unwrap());
        Some(TicketResponse {
            k_c: Bytes(k_c),
            ticket,
            device_claim,
            site_claim: st.claim.clone(),
            policy_version: body.policy_version,
            issued_at,
            expires_at: body.expires_at,
            record_version: self.record_version,
            e_eff: lie.e_eff.unwrap_or(st.e_eff),
        })
    }

    pub fn handle_exchange(&mut self, bytes: &[u8]) -> Option<Vec<u8>> {
        let req = ExchangeRequest::decode(bytes).ok()?;
        if req.centre_id != self.id {
            return None;
        }
        let acct = req.account_id.0;
        let (n, ck, account_claim) = {
            let a = self.accounts.get(&acct)?;
            if let Some((hash, resp)) = &a.last {
                if req.n.checked_add(1) == Some(a.n) && *hash == h(bytes) {
                    return Some(resp.clone());
                }
            }
            if req.n != a.n || self.closed.contains(&acct) {
                return None;
            }
            (a.n, a.ck, a.claim.clone())
        };
        let head = exchange_head(ty::EXCHANGE_REQUEST, self.id, &Bytes(acct), n);
        let body = open(&kdf::k_req(&ck), &Z12, &head, &req.sealed.0).ok()?;
        let request = Request::from_body(&body).ok()?;
        let mut next = *kdf::ratchet(&ck);
        let mut new_claim = account_claim.clone();
        let mut closes = false;
        let (status, payload) = match &request {
            // 6.8: status 6 is "not served": this centre does not serve the type.
            r if self.unserved.contains(&r.req_type()) => (6, None),
            Request::Ping => (0, Some(Response::Empty)),
            // 6.5: the centre keeps the new commitment in place of the old.
            Request::RotateRevocation { revoke_commit } => {
                self.accounts.get_mut(&acct)?.revoke_commit = Some(revoke_commit.0);
                (0, Some(Response::Empty))
            }
            // 6.7, step 2: "A request that names an `enrol_id` the centre already holds is
            // answered with status 4, and what is held stays."
            Request::Transfer { enrol_id, .. } if self.pending.contains_key(&enrol_id.0) => (4, None),
            // 6.7: the centre issues a transfer component under `enrol_id`, with the seed `T`.
            Request::Transfer { enrol_id, t, close_old } => {
                let observed = Observed::TRANSFER;
                self.issue(enrol_id.0, t.0, observed, account_claim.level);
                if let Some(p) = self.pending.get_mut(&enrol_id.0) {
                    p.alts = account_claim.kex_alts;
                }
                self.transfers.push((enrol_id.0, acct, *close_old == 1));
                (0, Some(Response::Empty))
            }
            // 6.8: the centre answers, and then closes the account.
            Request::Retire => {
                closes = true;
                (0, Some(Response::Empty))
            }
            Request::Ticket { site_id, bind } => {
                if self.ticket_status != 0 {
                    (self.ticket_status, None)
                } else {
                    match self.ticket_response(&account_claim, site_id.0, bind.0) {
                        Some(t) => (0, Some(Response::Ticket(t))),
                        None => (2, None),
                    }
                }
            }
            Request::AddComponent { enrol_id, tag1, observed_channel, observed_subtype, observed_kex, .. } => 'add: {
                let Some(ent) = self.pending.get(&enrol_id.0) else { break 'add (4, None) };
                let ak = kdf::activation_key(&ent.seed, self.id, &enrol_id.0);
                let pl = request.to_payload().unwrap();
                if !ct_eq(&tag1.0, &kdf::add1(&ak, self.id, &acct, n, &pl[..51])) {
                    break 'add (4, None);
                }
                if [*observed_channel, *observed_subtype, *observed_kex] != [ent.record.channel, ent.record.subtype, ent.record.kex_bit] {
                    break 'add (4, None);
                }
                new_claim = claim(account_claim.level.max(ent.level));
                let mut r = ent.record.clone();
                let mut inner_claim = new_claim.clone();
                match self.add_lie {
                    Some("enrol") => r.enrol_id = Bytes([0xEE; 16]),
                    Some("observed") => r.subtype = 2,
                    Some("claims") => inner_claim.level ^= 1,
                    _ => {}
                }
                let mut resp = Response::AddComponent { centre_nonce: Bytes(self.rng.bytes()), r, claim: inner_claim, tag2: Bytes([0; 32]) };
                let before = resp.to_payload(1).unwrap();
                let t_add = kdf::t_add(self.id, &acct, n, &pl, &before[..106]);
                if let Response::AddComponent { tag2, .. } = &mut resp {
                    *tag2 = Bytes(kdf::add2(&ak, &t_add));
                    if self.add_lie == Some("tag") {
                        tag2.0[0] ^= 1;
                    }
                }
                next = *kdf::chain_after_add(&t_add, &acct, &next, &enrol_id.0, &ent.seed).unwrap();
                self.pending.remove(&enrol_id.0);
                (0, Some(resp))
            }
            _ => (4, None),
        };
        let body = Self::body(status, &new_claim, request.req_type(), payload.as_ref());
        let resp = self.seal_response(&acct, n, &ck, &body);
        let a = self.accounts.get_mut(&acct)?;
        a.ck = next;
        a.n += 1;
        a.claim = new_claim;
        a.last = Some((h(bytes), resp.clone()));
        if closes {
            self.closed.push(acct);
        }
        Some(resp)
    }

    /// 6.5: "A revoke request (section 12.5) carrying `account_id` and `r`, over any
    /// transport, closes the account". "A centre answers every revoke request alike, with
    /// nothing."
    pub fn handle_revoke(&mut self, bytes: &[u8]) -> Option<Vec<u8>> {
        if let Ok(req) = RevokeRequest::decode(bytes) {
            let opens = self.accounts.get(&req.account_id.0).is_some_and(|a| a.revoke_commit == Some(kdf::revoke_commit(&req.r.0)));
            if req.centre_id == self.id && opens && !self.closed.contains(&req.account_id.0) {
                self.closed.push(req.account_id.0);
            }
        }
        None
    }

    /// Whatever arrives at the centre's one URL.
    pub fn handle(&mut self, bytes: &[u8]) -> Option<Vec<u8>> {
        match bytes.get(5) {
            Some(&ty::ACTIVATE_REQUEST) => self.handle_activate(bytes),
            Some(&ty::EXCHANGE_REQUEST) => self.handle_exchange(bytes),
            Some(&ty::REVOKE_REQUEST) => self.handle_revoke(bytes),
            _ => None,
        }
    }
}

// ------------------------------------------------------------------ the site

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pol {
    pub profile: u8,
    pub min_centres: u8,
    pub tolerance: u8,
    pub min_assurance: u8,
    pub max_age: u16,
}

fn stricter(a: Pol, b: Pol) -> Pol {
    let ages: Vec<u16> = [a.max_age, b.max_age].into_iter().filter(|x| *x != 0).collect();
    Pol {
        profile: a.profile.min(b.profile),
        min_centres: a.min_centres.max(b.min_centres),
        tolerance: a.tolerance.max(b.tolerance),
        min_assurance: a.min_assurance.max(b.min_assurance),
        max_age: ages.into_iter().min().unwrap_or(0),
    }
}

fn eval(c: &LegClaim, trusted: u16) -> u8 {
    match c.level {
        2 | 3 => c.level,
        1 if c.kex_alts & trusted != 0 => 1,
        _ => 0,
    }
}

pub struct SitePairing {
    pub gen: u64,
    pub pk: [u8; 32],
    pub mode: u8,
    pub policy: Pol,
    pub ars: Vec<Vec<u8>>,
    pub active: bool,
}

pub struct SiteSession {
    pub pairing_id: [u8; 16],
    pub rx: [u8; 32],
    pub tx: [u8; 32],
    pub rseq: u64,
    pub tseq: u64,
}

/// An honest first-contact response in parts, for a test to change before it is put together.
pub struct Forge {
    pub pairing_id: [u8; 16],
    pub site_nonce: [u8; 32],
    pub fc_hash: [u8; 64],
    pub cert_id: [u8; 16],
    pub site_share: Option<Vec<u8>>,
    /// The record whose hash is signed.
    pub signed_ar: Vec<u8>,
    /// The record that is sealed.
    pub sealed_ar: Vec<u8>,
    /// `K_0`.
    pub k_0: [u8; 32],
    pub sig_alg: u8,
    pub signing_key: Vec<u8>,
    /// Flip a bit of the signature after signing.
    pub spoil_signature: bool,
}

impl Forge {
    pub fn build(&self) -> Vec<u8> {
        let mut resp = FirstContactResponse {
            pairing_id: Bytes(self.pairing_id),
            site_nonce: Bytes(self.site_nonce),
            fc_hash: Bytes(self.fc_hash),
            cert_id: Bytes(self.cert_id),
            site_share: self.site_share.clone().map(Blob),
            sealed_ar: Blob(vec![]),
            sig_alg: self.sig_alg,
            signature: Blob(vec![]),
        };
        let head = resp.head();
        resp.sealed_ar = Blob(seal(&kdf::k_fc_resp(&self.k_0), &Z12, &head, &self.sealed_ar));
        let mut sig = pq::sign(self.sig_alg, &self.signing_key, &kdf::fc_sig_message(&head, &self.signed_ar), Some(&[7; 16])).unwrap();
        if self.spoil_signature {
            sig[100] ^= 1;
        }
        resp.signature = Blob(sig);
        resp.encode().unwrap()
    }
}

pub struct Site {
    pub site_id: [u8; 16],
    pub rng: Rng,
    pub now: u64,
    pub identity_hash: [u8; 32],
    pub sig_alg: u8,
    pub online_sk: Vec<u8>,
    pub online_pk: Vec<u8>,
    pub cert_id: [u8; 16],
    pub centres: HashMap<u16, SiteKey>,
    pub policy: SitePolicy,
    pub modes: Vec<u8>,
    pub trusted: u16,
    pub policy_version: u32,
    /// The version of this site's record (10.8).
    pub record_version: u32,
    /// Who runs each centre, as the manifest this site holds names them (10.3).
    pub operators: HashMap<u16, u16>,
    pub pairings: HashMap<[u8; 16], SitePairing>,
    pub sessions: HashMap<[u8; 16], SiteSession>,
    pub resp_store: HashMap<[u8; 64], Vec<u8>>,
    pub replay: Vec<(u16, [u8; 16])>,
    /// The record of the last request that got as far as building one.
    pub last_ar: Vec<u8>,
    /// The sealed part of the last request that opened: the device's own policy (12.7).
    pub last_inner: Option<FcInner>,
    /// A site that does not advance: it answers an advance with a state record, as 8.3 has
    /// it, and changes nothing.
    pub stuck: bool,
    /// A site that commits no refresh: it answers one with a state record, as 8.4 has it, and
    /// changes nothing.
    pub no_refresh: bool,
    /// Data the site has waiting for a session. It goes out with the next answer, after what
    /// the request is answered with (the HTTP profile, 6.1).
    pub waiting: Vec<Vec<u8>>,
}

struct Opened {
    fc: FirstContact,
    k_c: [u8; 32],
    ctx: Vec<u8>,
    inner: FcInner,
    rows: Vec<(ArLeg, u64)>,
    seen: Vec<(u16, [u8; 16])>,
}

impl Site {
    pub fn new(name: &str) -> Self {
        let mut rng = Rng::new(&format!("site {name}"));
        let identity_pk: [u8; 64] = rng.bytes();
        // sig_alg 3, the default for online keys (5.5).
        let (sk, pk) = pq::sig_keygen(3, &rng.bytes::<48>()).unwrap();
        let cert: [u8; 40] = rng.bytes();
        Site {
            site_id: kdf::site_id(name),
            rng,
            now: NOW,
            identity_hash: kdf::identity_hash(1, &identity_pk),
            sig_alg: 3,
            online_sk: sk.to_vec(),
            online_pk: pk,
            cert_id: kdf::cert_id(&cert),
            centres: HashMap::new(),
            policy: SitePolicy::default(),
            modes: vec![mode::HYBRID, mode::SYMMETRIC_ONLY],
            trusted: 0b10,
            policy_version: 1,
            record_version: 1,
            operators: HashMap::new(),
            pairings: HashMap::new(),
            sessions: HashMap::new(),
            resp_store: HashMap::new(),
            replay: Vec::new(),
            last_ar: Vec::new(),
            last_inner: None,
            stuck: false,
            no_refresh: false,
            waiting: Vec::new(),
        }
    }

    /// What layer 5 would tell a device of this site.
    pub fn input(&self) -> SiteInput {
        SiteInput { site_id: self.site_id, identity_hash: self.identity_hash, policy: self.policy, record_version: self.record_version }
    }

    pub fn online_keys(&self) -> Vec<OnlineKey> {
        vec![OnlineKey { cert_id: self.cert_id, sig_alg: self.sig_alg, public_key: self.online_pk.clone() }]
    }

    fn pol(&self, profile: u8) -> Pol {
        Pol {
            profile,
            min_centres: self.policy.min_centres.max(if profile == 1 { 2 } else { 1 }),
            tolerance: if profile == 1 { self.policy.tolerance_f } else { self.policy.tolerance_t },
            min_assurance: self.policy.min_assurance,
            max_age: self.policy.max_age_days,
        }
    }

    /// Steps 2 to 6 of 7.5.
    fn opens(&self, bytes: &[u8], refresh: Option<&SitePairing>) -> Option<Opened> {
        let fc = FirstContact::decode(bytes).ok()?;
        if fc.site_id.0 != self.site_id {
            return None;
        }
        match refresh {
            Some(p) => (fc.mode == p.mode && fc.hybrid_flag == 0).then_some(())?,
            None => (fc.hybrid_flag == u8::from(fc.mode == mode::HYBRID) && self.modes.contains(&fc.mode)).then_some(())?,
        }
        let (mut rows, mut seen, mut contributions) = (Vec::new(), Vec::new(), Vec::new());
        for t in &fc.tickets {
            if t.site_id.0 != self.site_id {
                return None;
            }
            let key = self.centres.get(&t.centre_id).filter(|k| (k.g, k.e) == (t.g, t.e))?;
            let tk = kdf::ticket_key(&key.sc, t.g);
            let body = TicketBody::decode(&open(&kdf::k_tkt(&tk, &t.ticket_id.0), &Z12, &t.head(), &t.sealed.0).ok()?).ok()?;
            if body.bind != fc.bind || body.policy_version < self.policy_version {
                return None;
            }
            if body.issued_at.checked_add(600) != Some(body.expires_at) || self.now > body.expires_at + 300 || self.now + 300 < body.issued_at {
                return None;
            }
            if self.replay.contains(&(t.centre_id, t.ticket_id.0)) {
                return None;
            }
            seen.push((t.centre_id, t.ticket_id.0));
            contributions.push((t.centre_id, body.k_c.0));
            // 7.5: the site writes its own account of `E_eff`, which it noted at activation.
            rows.push((ArLeg { centre_id: t.centre_id, g: t.g, e: t.e, e_eff: key.e_eff, device_claim: body.device_claim, site_claim: body.site_claim }, body.issued_at));
        }
        if seen.windows(2).any(|w| w[0].0 >= w[1].0) || (fc.profile == 2 && fc.tickets.len() != 1) {
            return None;
        }
        let ids = fc.centre_ids();
        let tickets = fc.tickets_bytes();
        let ctx = PairContext { site_id: &self.site_id, bind: &fc.bind.0, profile: fc.profile, mode: fc.mode, identity_hash: &self.identity_hash, centre_ids: &ids, tickets: &tickets, hybrid_flag: fc.hybrid_flag, kex_bit: fc.kex_bit }.bytes();
        let refs: Vec<(u16, &[u8; 32])> = contributions.iter().map(|(c, k)| (*c, k)).collect();
        let k_c = *kdf::k_c(&ctx, &refs).ok()?;
        let inner = FcInner::decode(&open(&kdf::k_fc_req(&k_c), &Z12, &fc.head(), &fc.sealed.0).ok()?).ok()?;
        if inner.profile != fc.profile {
            return None;
        }
        Some(Opened { fc, k_c, ctx, inner, rows, seen })
    }

    /// Step 7 of 7.5, and the record.
    fn decide(&self, o: &Opened, pairing_id: [u8; 16], stored: Option<Pol>) -> Option<(Pol, Vec<u8>)> {
        let device = Pol { profile: o.inner.profile, min_centres: o.inner.min_centres, tolerance: o.inner.tolerance, min_assurance: o.inner.min_assurance, max_age: o.inner.max_age_days };
        let mut policy = stricter(self.pol(o.fc.profile), device);
        if let Some(s) = stored {
            policy = stricter(s, policy);
        }
        // 9.5: centres under one operator count once, and score once, with their best leg.
        // All centres whose operator this site does not know count as one.
        let mut best: HashMap<u32, u8> = HashMap::new();
        for (l, _) in &o.rows {
            let operator = self.operators.get(&l.centre_id).map(|o| u32::from(*o)).unwrap_or(0x1_0000);
            let value = eval(&l.device_claim, self.trusted).min(eval(&l.site_claim, self.trusted));
            let slot = best.entry(operator).or_insert(0);
            *slot = (*slot).max(value);
        }
        if best.len() < policy.min_centres as usize {
            return None;
        }
        let established_at = o.rows.iter().map(|r| r.1).min()?;
        let mut values: Vec<u8> = best.into_values().collect();
        values.sort_unstable_by(|a, b| b.cmp(a));
        let a_centres = values.get(policy.tolerance as usize).copied().unwrap_or(0);
        let v_x = u8::from(o.fc.hybrid_flag == 1 && self.trusted & 2 != 0);
        if a_centres.max(v_x) < policy.min_assurance {
            return None;
        }
        let ar = AssuranceRecord {
            pairing_id: Bytes(pairing_id),
            profile: policy.profile,
            mode: o.fc.mode,
            tolerance: policy.tolerance,
            min_centres: policy.min_centres,
            min_assurance: policy.min_assurance,
            max_age_days: policy.max_age,
            identity_hash: Bytes(self.identity_hash),
            established_at,
            hybrid_flag: o.fc.hybrid_flag,
            kex_bit: o.fc.kex_bit,
            legs: o.rows.iter().map(|r| r.0.clone()).collect(),
        }
        .encode()
        .ok()?;
        Some((policy, ar))
    }

    /// An honest response to a first contact, in parts, with the pairing stored as pending.
    pub fn forge(&mut self, bytes: &[u8]) -> Option<Forge> {
        let o = self.opens(bytes, None)?;
        self.last_inner = Some(o.inner.clone());
        if !o.inner.refresh_of.is_zero() {
            return None;
        }
        let pairing_id: [u8; 16] = self.rng.bytes();
        let (policy, ar) = self.decide(&o, pairing_id, None)?;
        let (mut site_share, mut k_0) = (None, o.k_c);
        if let Some(share) = &o.fc.device_share {
            let (s, out) = pq::site_respond(&share.0, self.rng.bytes(), self.rng.bytes()).ok()?;
            k_0 = *kdf::k_0_hybrid(&o.ctx, &share.0, &s, &o.fc.bind.0, &o.k_c, &out.y_x, &out.y_m).ok()?;
            site_share = Some(s);
        }
        self.replay.extend(o.seen.iter().copied());
        self.pairings.insert(pairing_id, SitePairing { gen: 0, pk: *kdf::pk_0(&k_0, &pairing_id, &ar), mode: o.fc.mode, policy, ars: vec![ar.clone()], active: false });
        self.last_ar = ar.clone();
        Some(Forge {
            pairing_id,
            site_nonce: self.rng.bytes(),
            fc_hash: h(bytes),
            cert_id: self.cert_id,
            site_share,
            signed_ar: ar.clone(),
            sealed_ar: ar,
            k_0,
            sig_alg: self.sig_alg,
            signing_key: self.online_sk.clone(),
            spoil_signature: false,
        })
    }

    /// 7.5, as one transaction. A repeat of a request gets the stored response.
    pub fn first_contact(&mut self, bytes: &[u8]) -> Option<Vec<u8>> {
        let hfc = h(bytes);
        if let Some(r) = self.resp_store.get(&hfc) {
            return Some(r.clone());
        }
        let resp = self.forge(bytes)?.build();
        self.resp_store.insert(hfc, resp.clone());
        Some(resp)
    }

    /// 8.4: a refresh commits, or changes nothing.
    fn refresh(&mut self, pairing_id: [u8; 16], fc: &FirstContact) -> Option<()> {
        let bytes = fc.encode().ok()?;
        let p = self.pairings.get(&pairing_id)?;
        let o = self.opens(&bytes, Some(p))?;
        if o.inner.refresh_of.0 != pairing_id || o.inner.base != p.gen {
            return None;
        }
        let (policy, ar) = self.decide(&o, pairing_id, Some(p.policy))?;
        self.last_ar = ar.clone();
        if o.inner.ar_hash.0 != kdf::half_hash(&ar) {
            return None;
        }
        let root = kdf::refresh_root(&o.k_c);
        let pk = *kdf::refresh(&pairing_id, p.gen + 1, &bytes, &ar, &p.pk, &root).ok()?;
        self.replay.extend(o.seen.iter().copied());
        let p = self.pairings.get_mut(&pairing_id)?;
        p.pk = pk;
        p.gen += 1;
        p.ars.push(ar);
        p.policy = policy;
        Some(())
    }

    pub fn handle_open(&mut self, bytes: &[u8]) -> Option<Vec<u8>> {
        let open = SessionOpen::decode(bytes).ok()?;
        let (pairing_id, p) = self.pairings.iter().find(|(_, p)| kdf::sid(&p.pk) == open.sid.0)?;
        let nonce: [u8; 32] = self.rng.bytes();
        let keys = kdf::session(bytes, &nonce, pairing_id, &p.pk).ok()?;
        let tag = kdf::accept_tag(&keys.k_acc, bytes, &nonce);
        self.sessions.insert(keys.sess_id, SiteSession { pairing_id: *pairing_id, rx: *keys.k_d2s, tx: *keys.k_s2d, rseq: 0, tseq: 0 });
        Some(SessionAccept { site_nonce: Bytes(nonce), tag: Bytes(tag) }.encode().unwrap())
    }

    /// Seals one record from the site in a session.
    pub fn seal_record(&mut self, sess_id: &[u8; 16], content: &RecordContent) -> Vec<u8> {
        let s = self.sessions.get_mut(sess_id).unwrap();
        let mut rec = Record { sess_id: Bytes(*sess_id), seq: s.tseq, sealed: Blob(vec![]) };
        rec.sealed = Blob(seal(&s.tx, &kdf::record_nonce(s.tseq), &rec.head(), &content.to_bytes_unchecked()));
        s.tseq += 1;
        rec.encode().unwrap()
    }

    /// One record from a device. Returns the site's answer.
    pub fn handle_record(&mut self, bytes: &[u8]) -> Option<Vec<u8>> {
        let rec = Record::decode(bytes).ok()?;
        let sess_id = rec.sess_id.0;
        let s = self.sessions.get_mut(&sess_id)?;
        if rec.seq != s.rseq {
            return None;
        }
        let content = RecordContent::decode(&open(&s.rx, &kdf::record_nonce(rec.seq), &rec.head(), &rec.sealed.0).ok()?).ok()?;
        s.rseq += 1;
        let pairing_id = s.pairing_id;
        self.pairings.get_mut(&pairing_id)?.active = true;
        let answer = match content {
            RecordContent::Data(d) => RecordContent::Data(d),
            RecordContent::Advance { base } => {
                let p = self.pairings.get_mut(&pairing_id)?;
                if base == p.gen && !self.stuck {
                    p.pk = *kdf::advance(&p.pk, &pairing_id, p.gen + 1);
                    p.gen += 1;
                }
                RecordContent::State { generation: p.gen, sid: Bytes(kdf::sid(&p.pk)) }
            }
            RecordContent::Refresh(fc) => {
                if !self.no_refresh {
                    let _ = self.refresh(pairing_id, &fc);
                }
                let p = self.pairings.get(&pairing_id)?;
                RecordContent::State { generation: p.gen, sid: Bytes(kdf::sid(&p.pk)) }
            }
            _ => return None,
        };
        let mut out = self.seal_record(&sess_id, &answer);
        for data in std::mem::take(&mut self.waiting) {
            out.extend(self.seal_record(&sess_id, &RecordContent::Data(Blob(data))));
        }
        Some(out)
    }

    /// Whatever arrives at the site's one URL.
    pub fn handle(&mut self, bytes: &[u8]) -> Option<Vec<u8>> {
        match bytes.get(5) {
            Some(&ty::FIRST_CONTACT) => self.first_contact(bytes),
            Some(&ty::SESSION_OPEN) => self.handle_open(bytes),
            Some(&ty::RECORD) => self.handle_record(bytes),
            _ => None,
        }
    }
}

// ------------------------------------------------------------------ a world

pub struct World {
    pub centres: Vec<Centre>,
    pub site: Site,
    pub dev: Device,
    pub rng: Rng,
}

/// A device with an association at each of `n` centres, and a site with a key at each.
/// Each device leg is one verified optical component, level 2, and each site leg is level 2.
pub fn world(n: u16, name: &str) -> World {
    let mut rng = Rng::new(name);
    let mut site = Site::new("example.com");
    let mut dev = Device::new();
    let mut centres = Vec::new();
    for id in 1..=n {
        let mut c = Centre::new(id);
        let sc: [u8; 32] = rng.bytes();
        let e = (NOW / 3600) as u32;
        c.sites.insert(site.site_id, SiteKey { sc, g: 1, e, e_eff: e, claim: claim(2) });
        site.centres.insert(id, SiteKey { sc, g: 1, e, e_eff: e, claim: claim(2) });
        site.operators.insert(id, operator(id));
        enrol(&mut dev, &mut c, &mut rng, Observed::OPTICAL, 2);
        centres.push(c);
    }
    // Layer 5's input: the manifest held says who runs each centre.
    let pairs: Vec<(u16, u16)> = (1..=n).map(|id| (id, operator(id))).collect();
    let _ = dev.set_operators(Operators::new(&pairs)).unwrap();
    if n > 1 {
        site.policy.min_centres = n as u8;
    }
    World { centres, site, dev, rng }
}

/// Activates the device at a centre from a new component, and marks the component verified.
pub fn enrol(dev: &mut Device, c: &mut Centre, rng: &mut Rng, observed: Observed, level: u8) -> [u8; 16] {
    let (enrol_id, seed): ([u8; 16], [u8; 32]) = (rng.bytes(), rng.bytes());
    c.issue(enrol_id, seed, observed, level);
    let req = dev.activate_begin(c.id, enrol_id, seed, observed, rng.bytes(), rng.bytes()).unwrap().out;
    let resp = c.handle_activate(&req).unwrap();
    let _ = dev.activate_finish(c.id, &resp).unwrap();
    let _ = dev.set_verified(c.id, &enrol_id, true).unwrap();
    enrol_id
}

impl World {
    /// One ticket from every centre, all asked with one new `bind`.
    pub fn tickets(&mut self) -> ([u8; 32], Vec<TicketGrant>) {
        let bind: [u8; 32] = self.rng.bytes();
        let mut grants = Vec::new();
        for c in &mut self.centres {
            let req = self.dev.ticket_begin(c.id, self.site.site_id, bind).unwrap().out;
            let resp = c.handle_exchange(&req).unwrap();
            let done = self.dev.exchange_finish(c.id, &resp).unwrap().out;
            grants.push(done.ticket.expect("a ticket"));
        }
        (bind, grants)
    }

    pub fn profile(&self) -> u8 {
        if self.centres.len() > 1 {
            1
        } else {
            2
        }
    }

    pub fn hybrid(&mut self) -> HybridSecrets {
        HybridSecrets { x_secret: self.rng.bytes(), kem_seed: self.rng.bytes() }
    }

    /// The request of a first contact, stored and ready to send.
    pub fn contact(&mut self, hybrid: bool) -> Vec<u8> {
        let (bind, grants) = self.tickets();
        let secrets = hybrid.then(|| self.hybrid());
        self.dev.first_contact_begin(&self.site.input(), self.profile(), secrets, bind, self.rng.bytes(), &grants).unwrap().out
    }

    /// A whole first contact. Returns the `pairing_id`.
    pub fn pair(&mut self, hybrid: bool) -> [u8; 16] {
        let fc = self.contact(hybrid);
        let resp = self.site.first_contact(&fc).expect("the site accepts");
        self.dev.first_contact_finish(&self.site.site_id, &resp, &self.site.online_keys()).unwrap().out
    }

    /// Opens a session, trying each candidate in the order of 8.5.
    pub fn open(&mut self) -> Option<Session> {
        for which in [Which::Current, Which::Next, Which::Pending] {
            let Ok((msg, attempt)) = self.dev.session_open(&self.site.site_id, which, self.rng.bytes()) else { continue };
            if let Some(reply) = self.site.handle_open(&msg) {
                return Some(self.dev.session_accept(&attempt, &reply).unwrap().out);
            }
        }
        None
    }

    /// 8.3: one advance, sent and answered.
    pub fn advance(&mut self, s: &mut Session) {
        let rec = self.dev.advance_record(s).unwrap();
        let reply = self.site.handle_record(&rec).unwrap();
        let _ = self.dev.record_open(s, &reply).unwrap();
    }

    /// The request of a refresh, stored as pending.
    pub fn refresh_begin(&mut self) -> Vec<u8> {
        let (bind, grants) = self.tickets();
        self.dev.refresh_begin(&self.site.input(), self.profile(), bind, self.rng.bytes(), &grants).unwrap().out
    }

    /// Whether the device and the site hold the same key and generation for the pairing.
    pub fn in_sync(&self, pairing_id: &[u8; 16]) -> bool {
        let p = &self.site.pairings[pairing_id];
        let v = self.dev.pairing_view(&self.site.site_id).unwrap();
        minicrypt_device::inspect::pair_key(&self.dev, &self.site.site_id) == Some(p.pk) && v.generation == p.gen
    }
}

pub fn default_policy() -> DevicePolicy {
    DevicePolicy::default()
}
