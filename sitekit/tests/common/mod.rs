//! A centre and a device for the site to talk to, in the wire formats of section 12.
//!
//! They are test fixtures built on `minicrypt-core`. They do what an honest centre and an
//! honest device do, as far as a site can tell. Where a test needs one that lies, it changes a
//! public field, or builds the message from the parts here. The policy arithmetic of a test is
//! written out in the test and is not the site's.
#![allow(dead_code)]

use std::sync::OnceLock;

use minicrypt_core::kdf::{self, PairContext};
use minicrypt_core::layer5::{self, *};
use minicrypt_core::pq;
use minicrypt_core::prim::{cat, ct_eq, h, open, seal, Z12};
use minicrypt_core::structs::*;
use minicrypt_core::wire::{Blob, Bytes};
use minicrypt_sitekit::assurance::{SitePolicy, View};
use minicrypt_sitekit::offline::KeyFile;
use minicrypt_sitekit::{inspect, Component, ContactRandom, Refused, Sessions, Site, Step};

/// Ten minutes into epoch 500,000.
pub const E0: u32 = 500_000;
pub const T0: u64 = 1_800_000_600;
pub const HOUR: u64 = 3600;
pub const NAME: &str = "example.com";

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
    LegClaim { level, lineages: 1, kex_alts: 0 }
}

/// Stores what a step says to store, as a caller must, and gives the answer.
pub fn keep<T>(step: Step<T>) -> T {
    step.out
}

// ------------------------------------------------------------------ keys that are slow to make

/// The site's identity key. `sig_alg` 1 is slow to make and slower to sign with, so every test
/// shares one.
pub fn identity() -> &'static KeyFile {
    static KEY: OnceLock<KeyFile> = OnceLock::new();
    KEY.get_or_init(|| KeyFile::generate(1, &Rng::new("identity").bytes::<96>()).unwrap())
}

/// Another identity key: somebody else's.
pub fn other_identity() -> &'static KeyFile {
    static KEY: OnceLock<KeyFile> = OnceLock::new();
    KEY.get_or_init(|| KeyFile::generate(1, &Rng::new("other identity").bytes::<96>()).unwrap())
}

/// An online key, `sig_alg` 3.
pub fn online() -> &'static KeyFile {
    static KEY: OnceLock<KeyFile> = OnceLock::new();
    KEY.get_or_init(|| KeyFile::generate(3, &Rng::new("online").bytes::<48>()).unwrap())
}

pub const CERT_ID: [u8; 16] = [0xC1; 16];

// ------------------------------------------------------------------ the centre

/// A component the centre has issued and not yet seen used (6.10).
#[derive(Clone)]
pub struct Issued {
    pub component_id: [u8; 16],
    pub sk: [u8; 32],
    pub path: u8,
    pub kex: u8,
    pub issued_at: u64,
    pub failures: u8,
}

#[derive(Clone)]
pub struct Chain {
    pub g: u32,
    pub e: u32,
    pub sc: [u8; 32],
    pub e_eff: u32,
}

#[derive(Clone)]
pub struct Change {
    pub g: u32,
    pub e_eff: u32,
    pub t: Vec<u8>,
    pub m: [u8; 32],
    pub sk: [u8; 32],
    pub component_id: [u8; 16],
}

/// What a test makes a ticket lie about. `None` is the honest value.
#[derive(Clone, Default)]
pub struct TicketLie {
    pub head_centre: Option<u16>,
    pub head_site: Option<[u8; 16]>,
    pub g: Option<u32>,
    pub e: Option<u32>,
    pub bind: Option<[u8; 32]>,
    pub version: Option<u32>,
    pub issued_at: Option<u64>,
    pub life: Option<u64>,
    pub device_claim: Option<LegClaim>,
    pub site_claim: Option<LegClaim>,
    /// Seal under this key and not the ticket key.
    pub key: Option<[u8; 32]>,
    /// Seal these bytes and not a ticket body.
    pub body: Option<Vec<u8>>,
}

/// One ticket as the device holds it: the ticket, and the contribution it carries.
#[derive(Clone)]
pub struct Granted {
    pub ticket: Ticket,
    pub k_c: [u8; 32],
    pub body: TicketBody,
}

pub struct Centre {
    pub id: u16,
    pub now: u64,
    pub rng: Rng,
    pub site_id: [u8; 16],
    pub issued: Option<Issued>,
    pub chain: Option<Chain>,
    pub change: Option<Change>,
    /// The latest request accepted, and its response (6.10: "An identical request receives the
    /// identical response").
    pub last: Option<(Vec<u8>, Vec<u8>)>,
    /// The last activation accepted, as the site's entry shows it: `g`, `E_eff`, component.
    pub accepted: (u32, u32, [u8; 16]),
    pub site_claim: LegClaim,
    pub operator_level: u8,
    pub policy_version: u32,
    pub lie: TicketLie,
}

impl Centre {
    pub fn new(id: u16, name: &str) -> Self {
        Centre {
            id,
            now: T0,
            rng: Rng::new(&format!("centre {id}")),
            site_id: kdf::site_id(name),
            issued: None,
            chain: None,
            change: None,
            last: None,
            accepted: (0, 0, [0; 16]),
            site_claim: claim(2),
            operator_level: 2,
            policy_version: 0,
            lie: TicketLie::default(),
        }
    }

    pub fn epoch(&self) -> u32 {
        (self.now / HOUR) as u32
    }

    /// 6.10: "It MUST bring a site's chain to the present epoch before any step that reads it."
    pub fn step(&mut self) {
        let en = self.epoch();
        if let Some(c) = self.chain.as_mut() {
            while c.e < en {
                c.e += 1;
                match self.change.take() {
                    Some(ch) if ch.e_eff == c.e => {
                        c.sc = *kdf::site_chain_later(&ch.t, &self.site_id, &ch.m, &ch.component_id, &ch.sk).unwrap();
                        c.g = ch.g;
                        c.e_eff = ch.e_eff;
                    }
                    other => {
                        self.change = other;
                        c.sc = *kdf::site_epoch(&c.sc);
                    }
                }
            }
        }
    }

    /// The relay path: a component for an operator to carry.
    pub fn issue_relay(&mut self) -> Component {
        let (component_id, sk) = (self.rng.bytes(), self.rng.bytes());
        self.issued = Some(Issued { component_id, sk, path: path::RELAY, kex: NO_KEX, issued_at: self.now, failures: 0 });
        Component { component_id, sk, asked_at: self.now, hop: 1, kex: NO_KEX }
    }

    /// The TLS path: answers a `SiteComponentRequest` that came over an exchange `kex`. The
    /// signature is checked under `online_pk`.
    pub fn issue_tls(&mut self, request: &[u8], kex: u8, online_pk: &[u8]) -> Option<Vec<u8>> {
        let req = SiteComponentRequest::decode(request).ok()?;
        if req.centre_id != self.id || req.site_id.0 != self.site_id || req.sent_at.abs_diff(self.now) > 300 {
            return None;
        }
        pq::verify(req.sig_alg, online_pk, &kdf::site_comp_message(&req.before_signature()), &req.signature.0).ok()?;
        let (component_id, sk) = (self.rng.bytes(), self.rng.bytes());
        self.issued = Some(Issued { component_id, sk, path: path::TLS, kex, issued_at: self.now, failures: 0 });
        Some(SiteComponentReply { component_id: Bytes(component_id), sk: Bytes(sk) }.encode().unwrap())
    }

    /// A `SiteActivateResponse` with a good `tag2`, whatever its record says.
    pub fn respond(&mut self, request: &[u8], sk: &[u8; 32], record: SiteComponentRecord, claim: LegClaim) -> Vec<u8> {
        let ak = kdf::site_activation_key(sk, self.id, &self.site_id, &record.component_id.0);
        self.respond_under(request, &ak, record, claim)
    }

    pub fn respond_under(&mut self, request: &[u8], ak: &[u8; 32], record: SiteComponentRecord, claim: LegClaim) -> Vec<u8> {
        let mut resp = SiteActivateResponse { centre_nonce: Bytes(self.rng.bytes()), record, claim, tag2: Bytes([0; 32]) };
        resp.tag2 = Bytes(kdf::act2(ak, &cat(&[request, &resp.before_tag()])));
        resp.to_bytes_unchecked()
    }

    /// The record an honest centre would write for this request, were it to accept it now.
    pub fn record_for(&mut self, request: &[u8]) -> SiteComponentRecord {
        self.step();
        let req = SiteActivateRequest::decode(request).unwrap();
        let first = self.chain.is_none();
        SiteComponentRecord {
            component_id: req.component_id,
            site_id: req.site_id,
            path: req.observed_path,
            hop: req.observed_hop,
            kex_bit: req.observed_kex,
            operator_level: if req.observed_path == path::TLS { 0 } else { self.operator_level },
            issued_at: self.issued.as_ref().map_or(self.now, |i| i.issued_at),
            g: if first { 1 } else { self.chain.as_ref().unwrap().g + 1 },
            e_eff: if first { self.epoch() } else { self.epoch() + 2 },
        }
    }

    /// 6.10: an activation request, by the centre's four checks in their order.
    pub fn activate(&mut self, request: &[u8]) -> Option<Vec<u8>> {
        self.step();
        if let Some((req, resp)) = &self.last {
            if req == request {
                return Some(resp.clone());
            }
        }
        let req = SiteActivateRequest::decode(request).ok()?;
        let issued = self.issued.clone()?;
        if req.centre_id != self.id || req.site_id.0 != self.site_id || req.component_id.0 != issued.component_id {
            return None;
        }
        // "An unused component expires 3,600 seconds after it was issued."
        if self.now >= issued.issued_at + 3600 {
            self.issued = None;
            return None;
        }
        // 1. `tag1`.
        let ak = kdf::site_activation_key(&issued.sk, self.id, &self.site_id, &issued.component_id);
        if !ct_eq(&req.tag1.0, &kdf::act1(&ak, &req.before_tag())) {
            return None;
        }
        // 2. The observed path, and on the TLS path the exchange.
        if req.observed_path != issued.path || (issued.path == path::TLS && req.observed_kex != issued.kex) {
            return None;
        }
        // 3. `E` is the centre's own epoch or the next one.
        let ec = self.epoch();
        if req.e != ec && req.e != ec + 1 {
            return None;
        }
        // 4. `site_auth`, under the chain key of the epoch named.
        let record = self.record_for(request);
        match self.chain.clone() {
            None => {
                if !req.site_auth.is_zero() {
                    return None;
                }
            }
            Some(c) => {
                let sc = if req.e == c.e { c.sc } else { *kdf::site_epoch(&c.sc) };
                if !ct_eq(&req.site_auth.0, &kdf::site_auth(&sc, &req.before_site_auth())) {
                    return None;
                }
                let m = *kdf::site_mix(&sc, &issued.component_id);
                self.change = Some(Change { g: record.g, e_eff: record.e_eff, t: Vec::new(), m, sk: issued.sk, component_id: issued.component_id });
            }
        }
        let response = self.respond(request, &issued.sk, record.clone(), self.site_claim.clone());
        let t = cat(&[request, &response[..response.len() - 32]]);
        match self.change.as_mut() {
            Some(ch) => ch.t = t,
            None => self.chain = Some(Chain { g: 1, e: record.e_eff, sc: *kdf::site_chain_first(&issued.sk, &t), e_eff: record.e_eff }),
        }
        self.accepted = (record.g, record.e_eff, issued.component_id);
        self.issued = None;
        self.last = Some((request.to_vec(), response.clone()));
        Some(response)
    }

    /// A ticket for the site under the centre's present key, as the lie in force changes it.
    pub fn ticket(&mut self, bind: [u8; 32], device_claim: &LegClaim) -> Granted {
        self.step();
        let c = self.chain.clone().expect("the site has a key at this centre");
        let lie = self.lie.clone();
        let (ticket_id, k_c): ([u8; 16], [u8; 32]) = (self.rng.bytes(), self.rng.bytes());
        let issued_at = lie.issued_at.unwrap_or(self.now);
        let body = TicketBody {
            k_c: Bytes(k_c),
            bind: Bytes(lie.bind.unwrap_or(bind)),
            device_claim: lie.device_claim.unwrap_or_else(|| device_claim.clone()),
            site_claim: lie.site_claim.unwrap_or_else(|| self.site_claim.clone()),
            policy_version: lie.version.unwrap_or(self.policy_version),
            issued_at,
            expires_at: issued_at.wrapping_add(lie.life.unwrap_or(600)),
        };
        let mut ticket = Ticket { centre_id: lie.head_centre.unwrap_or(self.id), site_id: Bytes(lie.head_site.unwrap_or(self.site_id)), g: lie.g.unwrap_or(c.g), e: lie.e.unwrap_or(c.e), ticket_id: Bytes(ticket_id), sealed: Bytes([0; 108]) };
        let tk = lie.key.unwrap_or(*kdf::ticket_key(&c.sc, c.g));
        let plain = lie.body.unwrap_or_else(|| body.to_bytes_unchecked());
        ticket.sealed = Bytes(seal(&kdf::k_tkt(&tk, &ticket_id), &Z12, &ticket.head(), &plain).try_into().expect("a ticket body is 92 bytes"));
        Granted { ticket, k_c, body }
    }
}

// ------------------------------------------------------------------ the device

/// A first-contact request in the making. Every field is as an honest device would set it,
/// and a test changes what it wants to before `build`.
#[derive(Clone)]
pub struct Contact {
    pub site_id: [u8; 16],
    pub identity_hash: [u8; 32],
    pub bind: [u8; 32],
    pub profile: u8,
    pub mode: u8,
    pub hybrid_flag: u8,
    pub kex_bit: u8,
    pub grants: Vec<Granted>,
    pub device_nonce: [u8; 32],
    pub x_secret: [u8; 32],
    pub kem_seed: [u8; 64],
    pub inner: FcInner,
    /// Seal the inner part under this key and not `K_fc_req`.
    pub seal_key: Option<[u8; 32]>,
    /// Seal these bytes and not an `FcInner`.
    pub inner_bytes: Option<Vec<u8>>,
    /// Send this share and not the device's own.
    pub share: Option<Vec<u8>>,
}

/// What the device keeps of a request it has sent.
pub struct Sent {
    pub bytes: Vec<u8>,
    pub ctx: Vec<u8>,
    pub k_c: [u8; 32],
    pub kex: Option<pq::DeviceKex>,
    pub bind: [u8; 32],
}

impl Contact {
    pub fn share(&self) -> pq::DeviceKex {
        pq::device_start(self.x_secret, self.kem_seed)
    }

    pub fn build(&self) -> Sent {
        let kex = (self.hybrid_flag == 1).then(|| self.share());
        let mut fc = FirstContact {
            site_id: Bytes(self.site_id),
            bind: Bytes(self.bind),
            profile: self.profile,
            mode: self.mode,
            hybrid_flag: self.hybrid_flag,
            kex_bit: self.kex_bit,
            tickets: self.grants.iter().map(|g| g.ticket.clone()).collect(),
            device_nonce: Bytes(self.device_nonce),
            device_share: kex.as_ref().map(|k| Blob(self.share.clone().unwrap_or_else(|| k.share.clone()))),
            sealed: Bytes([0; 78]),
        };
        let centre_ids = fc.centre_ids();
        let ctx = PairContext {
            site_id: &self.site_id,
            bind: &self.bind,
            profile: self.profile,
            mode: self.mode,
            identity_hash: &self.identity_hash,
            centre_ids: &centre_ids,
            tickets: &fc.tickets_bytes(),
            hybrid_flag: self.hybrid_flag,
            kex_bit: self.kex_bit,
        }
        .bytes();
        // The combiner wants its inputs in order. A test that sends tickets out of order still
        // gets a request, sealed under a key the site never reaches.
        let mut sorted: Vec<(u16, [u8; 32])> = self.grants.iter().map(|g| (g.ticket.centre_id, g.k_c)).collect();
        sorted.sort_by_key(|(c, _)| *c);
        sorted.dedup_by_key(|(c, _)| *c);
        let borrowed: Vec<(u16, &[u8; 32])> = sorted.iter().map(|(c, k)| (*c, k)).collect();
        let k_c = *kdf::k_c(&ctx, &borrowed).unwrap();
        let key = self.seal_key.unwrap_or(*kdf::k_fc_req(&k_c));
        let plain = self.inner_bytes.clone().unwrap_or_else(|| self.inner.to_bytes_unchecked());
        fc.sealed = Bytes(seal(&key, &Z12, &fc.head(), &plain).try_into().expect("the sealed part is 78 bytes"));
        Sent { bytes: fc.to_bytes_unchecked(), ctx, k_c, kex, bind: self.bind }
    }
}

/// What the device holds of a pairing.
#[derive(Clone)]
pub struct Paired {
    pub pairing_id: [u8; 16],
    pub gen: u64,
    pub pk: [u8; 32],
    pub ar: Vec<u8>,
}

impl Sent {
    /// Reads a `FirstContactResponse` as a device does (7.5): the signature of the online key,
    /// the hash of the request, the key exchange, and the sealed record.
    pub fn finish(&self, response: &[u8], online_pk: &[u8]) -> Option<Paired> {
        let resp = FirstContactResponse::decode(response, self.kex.is_some()).ok()?;
        if resp.fc_hash.0 != h(&self.bytes) {
            return None;
        }
        let k_0 = match (&self.kex, &resp.site_share) {
            (Some(kex), Some(share)) => {
                let y = pq::device_finish(kex, &share.0).ok()?;
                *kdf::k_0_hybrid(&self.ctx, &kex.share, &share.0, &self.bind, &self.k_c, &y.y_x, &y.y_m).ok()?
            }
            (None, None) => self.k_c,
            _ => return None,
        };
        let ar = open(&kdf::k_fc_resp(&k_0), &Z12, &resp.head(), &resp.sealed_ar.0).ok()?;
        pq::verify(resp.sig_alg, online_pk, &kdf::fc_sig_message(&resp.head(), &ar), &resp.signature.0).ok()?;
        Some(Paired { pairing_id: resp.pairing_id.0, gen: 0, pk: *kdf::pk_0(&k_0, &resp.pairing_id.0, &ar), ar: ar.to_vec() })
    }
}

/// The device's end of a session (8.2).
pub struct Channel {
    pub sess_id: [u8; 16],
    pub k_d2s: [u8; 32],
    pub k_s2d: [u8; 32],
    pub cb: [u8; 32],
    pub sent: u64,
    pub recv: u64,
}

impl Paired {
    pub fn session_open(&self, device_nonce: [u8; 32]) -> Vec<u8> {
        SessionOpen { sid: Bytes(kdf::sid(&self.pk)), device_nonce: Bytes(device_nonce) }.encode().unwrap()
    }

    /// Reads a `SessionAccept`: "fresh proof that the site holds the key behind that `sid`".
    pub fn accept(&self, open_bytes: &[u8], accept: &[u8]) -> Option<Channel> {
        let acc = SessionAccept::decode(accept).ok()?;
        let keys = kdf::session(open_bytes, &acc.site_nonce.0, &self.pairing_id, &self.pk).ok()?;
        if !ct_eq(&acc.tag.0, &kdf::accept_tag(&keys.k_acc, open_bytes, &acc.site_nonce.0)) {
            return None;
        }
        Some(Channel { sess_id: keys.sess_id, k_d2s: *keys.k_d2s, k_s2d: *keys.k_s2d, cb: *keys.cb, sent: 0, recv: 0 })
    }

    /// The key an advance from this generation gives (8.3).
    pub fn advanced(&self) -> Paired {
        Paired { pairing_id: self.pairing_id, gen: self.gen + 1, pk: *kdf::advance(&self.pk, &self.pairing_id, self.gen + 1), ar: self.ar.clone() }
    }
}

impl Channel {
    /// Seals `content` as the record at `seq`, under `key`.
    pub fn seal_at(&self, seq: u64, key: &[u8; 32], content: &[u8]) -> Vec<u8> {
        let mut rec = Record { sess_id: Bytes(self.sess_id), seq, sealed: Blob(Vec::new()) };
        rec.sealed = Blob(seal(key, &kdf::record_nonce(seq), &rec.head(), content));
        rec.to_bytes_unchecked()
    }

    /// The next record from the device.
    pub fn record(&mut self, content: &RecordContent) -> Vec<u8> {
        let bytes = self.seal_at(self.sent, &self.k_d2s, &content.to_bytes_unchecked());
        self.sent += 1;
        bytes
    }

    /// The next record from the device, with any bytes as its content.
    pub fn raw(&mut self, content: &[u8]) -> Vec<u8> {
        let bytes = self.seal_at(self.sent, &self.k_d2s, content);
        self.sent += 1;
        bytes
    }

    /// A refresh record: type 2, then the request (8.4).
    pub fn refresh(&mut self, request: &[u8]) -> Vec<u8> {
        self.raw(&cat(&[&[2], request]))
    }

    /// Reads the next record from the site.
    pub fn read(&mut self, bytes: &[u8]) -> Option<RecordContent> {
        let rec = Record::decode(bytes).ok()?;
        if rec.sess_id.0 != self.sess_id || rec.seq != self.recv {
            return None;
        }
        let plain = open(&self.k_s2d, &kdf::record_nonce(rec.seq), &rec.head(), &rec.sealed.0).ok()?;
        self.recv += 1;
        RecordContent::decode(&plain).ok()
    }
}

// ------------------------------------------------------------------ a site with keys at some centres

pub struct World {
    pub site: Site,
    pub sessions: Sessions,
    pub centres: Vec<Centre>,
    pub rng: Rng,
    pub now: u64,
    pub device_claim: LegClaim,
}

pub fn default_policy() -> SitePolicy {
    SitePolicy { tolerance_f: 0, tolerance_t: 0, min_centres: 1, min_assurance: 0, max_age_days: 0 }
}

/// Each centre `c` is run by operator `100 + c`.
pub fn view(centres: &[u16]) -> View {
    View { operators: centres.iter().map(|c| (*c, 100 + *c)).collect(), ..View::default() }
}

/// A site with no key anywhere: a record's settings, a view of `n` centres with an operator
/// each, and an online key in date for ninety days around `T0`.
pub fn bare(n: u16) -> World {
    let mut site = Site::new(NAME, &identity().identity().unwrap()).unwrap();
    keep(inspect::set_config(&mut site, 1, default_policy(), 3));
    let ids: Vec<u16> = (1..=n).collect();
    keep(inspect::set_view(&mut site, view(&ids)));
    keep(inspect::set_online_key(&mut site, CERT_ID, 3, online().secret(), T0 - 86_400, T0 + 89 * 86_400));
    World { site, sessions: Sessions::new(), centres: ids.iter().map(|c| Centre::new(*c, NAME)).collect(), rng: Rng::new("world"), now: T0, device_claim: claim(2) }
}

/// A site with a first key, generation 1, at each of `n` centres, by the relay path.
pub fn world(n: u16) -> World {
    let mut w = bare(n);
    for i in 0..w.centres.len() {
        w.activate(i).unwrap();
    }
    w
}

impl World {
    /// Moves every clock.
    pub fn at(&mut self, now: u64) {
        self.now = now;
        for c in &mut self.centres {
            c.now = now;
        }
    }

    pub fn later(&mut self, seconds: u64) {
        self.at(self.now + seconds);
    }

    pub fn random(&mut self) -> ContactRandom {
        ContactRandom { pairing_id: self.rng.bytes(), site_nonce: self.rng.bytes(), x_secret: self.rng.bytes(), kem_m: self.rng.bytes(), sig_rand: self.rng.bytes() }
    }

    /// A component by relay, an activation request and its response, at centre `i`.
    pub fn activate(&mut self, i: usize) -> Result<minicrypt_sitekit::Activated, Refused> {
        let id = self.centres[i].id;
        let c = self.centres[i].issue_relay();
        keep(self.site.component_relayed(id, &c, self.now)?);
        let request = keep(self.site.activate_begin(id, self.now, self.rng.bytes())?);
        let response = self.centres[i].activate(&request).expect("the centre accepts");
        Ok(keep(self.site.activate_finish(id, &response, self.now)?))
    }

    /// One ticket from each centre named, for a new `bind`.
    pub fn grants(&mut self, centres: &[usize]) -> ([u8; 32], Vec<Granted>) {
        let bind: [u8; 32] = self.rng.bytes();
        let claim = self.device_claim.clone();
        (bind, centres.iter().map(|i| self.centres[*i].ticket(bind, &claim)).collect())
    }

    /// An honest request for a new pairing, with tickets from the centres named. The device
    /// asks for nothing of its own: a tolerance of zero, one centre, no minimum.
    pub fn contact(&mut self, centres: &[usize], profile: u8, hybrid: bool) -> Contact {
        let (bind, grants) = self.grants(centres);
        Contact {
            site_id: self.site.site_id(),
            identity_hash: self.site.identity_hash(),
            bind,
            profile,
            mode: if hybrid { mode::HYBRID } else { mode::SYMMETRIC_ONLY },
            hybrid_flag: u8::from(hybrid),
            kex_bit: if hybrid { KEX_HYBRID } else { NO_KEX },
            grants,
            device_nonce: self.rng.bytes(),
            x_secret: self.rng.bytes(),
            kem_seed: self.rng.bytes(),
            inner: FcInner { profile, min_centres: 0, tolerance: 0, min_assurance: 0, max_age_days: 0, refresh_of: Bytes([0; 16]), base: 0, ar_hash: Bytes([0; 32]) },
            seal_key: None,
            inner_bytes: None,
            share: None,
        }
    }

    pub fn first_contact(&mut self, sent: &Sent) -> Result<Vec<u8>, Refused> {
        let random = self.random();
        Ok(keep(self.site.first_contact(&sent.bytes, self.now, &random)?))
    }

    /// Pairs under profile T with centre 0, in symmetric-only mode.
    pub fn pair(&mut self) -> Paired {
        self.pair_with(&[0], 2, false)
    }

    pub fn pair_with(&mut self, centres: &[usize], profile: u8, hybrid: bool) -> Paired {
        let sent = self.contact(centres, profile, hybrid).build();
        let response = self.first_contact(&sent).expect("the site answers");
        sent.finish(&response, &online().public).expect("the device accepts the response")
    }

    /// Opens a session under the device's key.
    pub fn open(&mut self, p: &Paired) -> Result<Channel, Refused> {
        let open_bytes = p.session_open(self.rng.bytes());
        let opened = self.sessions.open(&self.site, &open_bytes, self.now, self.rng.bytes())?;
        let ch = p.accept(&open_bytes, &opened.accept).expect("the device accepts the session");
        assert_eq!(ch.sess_id, opened.sess_id);
        Ok(ch)
    }

    /// Sends one record and gives what the site made of it.
    pub fn send(&mut self, ch: &mut Channel, content: &RecordContent) -> Result<minicrypt_sitekit::Handled, Refused> {
        let bytes = ch.record(content);
        Ok(keep(self.sessions.record(&mut self.site, &bytes, self.now)?))
    }

    /// Pairs, opens a session and advances once, as a device does first (8.3).
    pub fn paired(&mut self) -> (Paired, Channel) {
        let p = self.pair();
        let mut ch = self.open(&p).unwrap();
        let handled = self.send(&mut ch, &RecordContent::Advance { base: 0 }).unwrap();
        let next = p.advanced();
        assert_eq!(ch.read(&handled.reply.unwrap()), Some(RecordContent::State { generation: 1, sid: Bytes(kdf::sid(&next.pk)) }));
        (next, ch)
    }

    /// The assurance record a device expects of a refresh with these tickets, under `policy`
    /// (profile, tolerance, min_centres, min_assurance, max_age_days). `e_eff` is what the
    /// device was told of each leg.
    pub fn expected_record(&self, p: &Paired, mode_: u8, policy: (u8, u8, u8, u8, u16), grants: &[Granted], e_effs: &[u32]) -> Vec<u8> {
        AssuranceRecord {
            pairing_id: Bytes(p.pairing_id),
            profile: policy.0,
            mode: mode_,
            tolerance: policy.1,
            min_centres: policy.2,
            min_assurance: policy.3,
            max_age_days: policy.4,
            identity_hash: Bytes(self.site.identity_hash()),
            established_at: grants.iter().map(|g| g.body.issued_at).min().unwrap(),
            hybrid_flag: 0,
            kex_bit: NO_KEX,
            legs: grants.iter().zip(e_effs).map(|(g, e_eff)| ArLeg { centre_id: g.ticket.centre_id, g: g.ticket.g, e: g.ticket.e, e_eff: *e_eff, device_claim: g.body.device_claim.clone(), site_claim: g.body.site_claim.clone() }).collect(),
        }
        .to_bytes_unchecked()
    }

    /// A refresh request for `p`: a first contact with `refresh_of`, `base` and `ar_hash` set
    /// (8.4), and the key the device stores as pending.
    pub fn refresh(&mut self, p: &Paired, centres: &[usize], profile: u8, policy: (u8, u8, u8, u8, u16)) -> (Contact, Vec<u8>) {
        let mut c = self.contact(centres, profile, false);
        let pairing_mode = AssuranceRecord::decode(&p.ar).unwrap().mode;
        c.mode = pairing_mode;
        let e_effs: Vec<u32> = centres.iter().map(|i| self.centres[*i].chain.as_ref().unwrap().e_eff).collect();
        let ar = self.expected_record(p, pairing_mode, policy, &c.grants, &e_effs);
        c.inner.refresh_of = Bytes(p.pairing_id);
        c.inner.base = p.gen;
        c.inner.ar_hash = Bytes(kdf::half_hash(&ar));
        (c, ar)
    }
}

/// The key a committed refresh gives (8.4).
pub fn refreshed(p: &Paired, sent: &Sent, ar: &[u8]) -> Paired {
    let root = kdf::refresh_root(&sent.k_c);
    let pk = kdf::refresh(&p.pairing_id, p.gen + 1, &sent.bytes, ar, &p.pk, &root).unwrap();
    Paired { pairing_id: p.pairing_id, gen: p.gen + 1, pk: *pk, ar: ar.to_vec() }
}

// ------------------------------------------------------------------ layer 5

/// Governance, a centre's snapshot key and four witnesses: every `sig_alg` 1 key a test of
/// layer 5 needs, made once.
pub struct Keys {
    pub gov: Vec<KeyFile>,
    pub snapshot: Vec<KeyFile>,
    pub witness: Vec<KeyFile>,
}

pub fn keys() -> &'static Keys {
    static KEYS: OnceLock<Keys> = OnceLock::new();
    KEYS.get_or_init(|| {
        let make = |what: &str, n: usize| (0..n).map(|i| KeyFile::generate(1, &Rng::new(&format!("{what} {i}")).bytes::<96>()).unwrap()).collect();
        Keys { gov: make("gov", 3), snapshot: make("snapshot", 2), witness: make("witness", 4) }
    })
}

/// A `sig_alg` 1 signature with no randomness, so that it is the same each time and is made
/// once: signing takes about a second.
pub fn sign1(key: &KeyFile, message: &[u8]) -> Blob {
    static MADE: OnceLock<std::sync::Mutex<std::collections::HashMap<[u8; 64], Blob>>> = OnceLock::new();
    let made = MADE.get_or_init(Default::default);
    let name = h(&cat(&[&key.public, message]));
    if let Some(sig) = made.lock().unwrap().get(&name) {
        return sig.clone();
    }
    let sig = layer5::sign(key.secret(), message, None).unwrap();
    made.lock().unwrap().insert(name, sig.clone());
    sig
}

/// The certificate of `online()`, from a day before `T0` for ninety days, and its `cert_id`.
pub fn cert() -> &'static (Vec<u8>, [u8; 16]) {
    static CERT: OnceLock<(Vec<u8>, [u8; 16])> = OnceLock::new();
    CERT.get_or_init(|| {
        let c = minicrypt_sitekit::offline::sign_certificate(identity(), NAME, online(), T0 - 86_400, T0 + 89 * 86_400, &[1; 32]).unwrap();
        let id = minicrypt_sitekit::offline::cert_id(&c).unwrap();
        (c, id)
    })
}

pub fn fields(version: u32) -> minicrypt_sitekit::offline::RecordFields {
    minicrypt_sitekit::offline::RecordFields { name: NAME.to_string(), version, issued_at: T0 - 100, policy: default_policy(), modes: 3, carriers: 1, grants_from: 0, cert_ids: vec![cert().1] }
}

/// The site's record at `version`, signed, with its one certificate: made once for each
/// version.
pub fn signed_record(version: u32) -> Vec<u8> {
    static MADE: OnceLock<std::sync::Mutex<std::collections::HashMap<u32, Vec<u8>>>> = OnceLock::new();
    let made = MADE.get_or_init(Default::default);
    if let Some(r) = made.lock().unwrap().get(&version) {
        return r.clone();
    }
    let r = minicrypt_sitekit::offline::sign_record(identity(), &fields(version), &[cert().0.clone()], &[2; 32]).unwrap();
    made.lock().unwrap().insert(version, r.clone());
    r
}

/// A site that holds manifest 1, pinned, and nothing else of layer 5.
pub fn reader(n: u16) -> World {
    let mut w = bare(n);
    keep(w.site.pin_manifest(&manifest(1, T0 - 5000, [0; 64]).to_bytes_unchecked()).unwrap());
    w
}

/// A manifest: three governance keys with a threshold of two, centres 1 and 2 run by
/// operators 101 and 102, and four witnesses with a quorum of three.
pub fn manifest(version: u32, issued_at: u64, prev: [u8; 64]) -> Manifest {
    let k = keys();
    Manifest {
        version,
        issued_at,
        prev: Bytes(prev),
        threshold: 2,
        gov_keys: k.gov.iter().map(|g| Bytes(g.identity().unwrap())).collect(),
        quorum: 3,
        witnesses: k.witness.iter().enumerate().map(|(i, w)| ManifestWitness { witness_id: i as u16 + 1, operator_id: 200 + i as u16, key: Bytes(w.identity().unwrap()) }).collect(),
        centres: k.snapshot.iter().enumerate().map(|(i, s)| ManifestCentre { centre_id: i as u16 + 1, operator_id: 101 + i as u16, status: 1, key: Bytes(s.identity().unwrap()) }).collect(),
    }
}

/// Governance signatures by the keys at these places.
pub fn gov_sign(message: &[u8], by: &[u8]) -> GovSignatures {
    GovSignatures(by.iter().map(|i| GovSignature { key_index: *i, signature: sign1(&keys().gov[*i as usize], message) }).collect())
}

pub fn manifest_message(m: &Manifest, by: &[u8]) -> Vec<u8> {
    ManifestMessage { manifest: m.clone(), signatures: gov_sign(&m.signed_message(), by) }.to_bytes_unchecked()
}

pub fn policy_message(t: &PolicyTable, by: &[u8]) -> Vec<u8> {
    PolicyMessage { table: t.clone(), signatures: gov_sign(&t.signed_message(), by) }.to_bytes_unchecked()
}

/// The registry of one centre: the leaves of its tree, in order.
pub fn leaves(entries: &[([u8; 16], SiteEntry)]) -> Leaves {
    let mut all = vec![Leaf::first()];
    let mut sorted = entries.to_vec();
    sorted.sort_by_key(|(k, _)| *k);
    all.extend(sorted.into_iter().map(|(key, e)| Leaf { registry: registry::SITES, key: Bytes(key), value: Blob(e.to_bytes_unchecked()) }));
    all.push(Leaf::last());
    Leaves(all)
}

pub fn entry(identity_hash: [u8; 32], g: u32, e_eff: u32, component_id: [u8; 16]) -> SiteEntry {
    SiteEntry { status: 1, record_version: 1, record_hash: Bytes([7; 64]), identity_hash: Bytes(identity_hash), validated_at: T0 - 1000, method: 1, g, e_eff, component_id: Bytes(component_id), pending: Bytes([0; 32]), pending_from: 0 }
}

/// A snapshot of centre `centre_id` (1 or 2) over `leaves`, under manifest `m` and table `t`.
pub fn snapshot(centre_id: u16, seq: u64, time: u64, prev: [u8; 64], leaves: &Leaves, m: &Manifest, t: Option<&PolicyTable>) -> Snapshot {
    Snapshot {
        centre_id,
        seq,
        time,
        prev: Bytes(prev),
        root: Bytes(leaves.root().unwrap()),
        n: leaves.0.len() as u32,
        manifest_version: m.version,
        manifest_hash: Bytes(m.hash()),
        policy_version: t.map_or(0, |t| t.version),
        policy_hash: Bytes(t.map_or([0; 64], |t| t.hash())),
    }
}

/// A `SnapshotMessage` with the centre's signature and those of the witnesses at these places
/// (0 to 3), made under manifest `m`.
pub fn snapshot_message(s: &Snapshot, m: &Manifest, witnesses: &[usize]) -> Vec<u8> {
    let k = keys();
    let signature = sign1(&k.snapshot[s.centre_id as usize - 1], &s.signed_message());
    let witness_signatures = witnesses.iter().map(|i| WitnessSignature { witness_id: *i as u16 + 1, signature: sign1(&k.witness[*i], &s.witness_message(&m.hash())) }).collect();
    SnapshotMessage { shown: ShownSnapshot { snapshot: s.clone(), flags: 1, signature: Some(signature), witness_signatures, leaves: None } }.to_bytes_unchecked()
}

/// A `SiteAnswer` for `site_id` under a snapshot over `leaves`: a proof that it is there, or
/// that it is not.
/// As a centre answers: `present` says what the proof shows, and the record comes with a site
/// that is held (12.11).
pub fn answer(centre_id: u16, seq: u64, leaves: &Leaves, site_id: &[u8; 16]) -> Vec<u8> {
    answer_from(centre_id, seq, leaves, site_id, true)
}

/// As a witness answers: "A witness sends the proof alone."
pub fn witness_answer(centre_id: u16, seq: u64, leaves: &Leaves, site_id: &[u8; 16]) -> Vec<u8> {
    answer_from(centre_id, seq, leaves, site_id, false)
}

fn answer_from(centre_id: u16, seq: u64, leaves: &Leaves, site_id: &[u8; 16], centre: bool) -> Vec<u8> {
    let at = leaves.0.iter().position(|l| l.registry == registry::SITES && l.key.0 == *site_id);
    let proof = match at {
        Some(i) => Proof { leaves: vec![leaves.proof_leaf(i as u32).unwrap()] },
        None => {
            let after = leaves.0.iter().position(|l| (l.registry, l.key.0) > (registry::SITES, *site_id)).unwrap();
            Proof { leaves: vec![leaves.proof_leaf(after as u32 - 1).unwrap(), leaves.proof_leaf(after as u32).unwrap()] }
        }
    };
    let signed = (centre && at.is_some()).then(|| SignedRecord::decode(&signed_record(1)).unwrap());
    SiteAnswer { centre_id, seq, present: u8::from(signed.is_some()), signed, proof }.to_bytes_unchecked()
}

/// Runs an operation that must refuse with `want`, and checks that nothing stored changed.
pub fn refuses<T>(w: &mut World, want: Refused, f: impl FnOnce(&mut World) -> Result<T, Refused>) {
    let before = w.site.to_bytes();
    match f(w) {
        Err(e) => assert_eq!(e, want),
        Ok(_) => panic!("accepted, where {want:?} was expected"),
    }
    assert!(w.site.to_bytes() == before, "a refusal changed the state");
}
