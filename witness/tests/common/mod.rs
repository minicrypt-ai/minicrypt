//! A governance, centres and site owners for a witness to hear from, in the wire formats of
//! section 12.
//!
//! They are test fixtures built on `minicrypt-core`, and they do what honest parties do. Where
//! a test needs one that lies, it changes a public field or builds the message from the parts
//! here. Every signature is of the stand-in scheme (`scheme::Standin`).
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};

use minicrypt_core::kdf;
use minicrypt_core::layer5::*;
use minicrypt_core::prim::h;
use minicrypt_core::structs::Wire;
use minicrypt_core::wire::{Blob, Bytes};
use minicrypt_witness::scheme::Standin;
use minicrypt_witness::{CentreView, Refusal, Refused, Scheme, Witness, Write};

pub const NOW: u64 = 1_800_000_000;
pub const HOUR: u64 = 3_600;
pub const DAY: u64 = 86_400;
pub const WEEK: u64 = 7 * DAY;

pub type W = Witness<Standin>;

/// A signing key, from a label.
pub fn key(label: &str) -> [u8; 32] {
    h(label.as_bytes())[..32].try_into().unwrap()
}

pub fn public(sk: &[u8; 32]) -> [u8; 64] {
    Standin::public(sk).unwrap()
}

pub fn signed_by(sk: &[u8; 32], message: &[u8]) -> Blob {
    Blob(Standin::sign(sk, message, None).unwrap())
}

/// The `identity_hash` of the public key of a signing key (12.9).
pub fn identity(sk: &[u8; 32]) -> [u8; 32] {
    kdf::identity_hash(1, &public(sk))
}

pub fn witness_key(id: u16) -> [u8; 32] {
    key(&format!("witness {id}"))
}

pub fn centre_key(id: u16) -> [u8; 32] {
    key(&format!("centre {id}"))
}

pub fn site_key(name: &str) -> [u8; 32] {
    key(&format!("site {name}"))
}

pub fn site_id(name: &str) -> [u8; 16] {
    kdf::site_id_of(name.as_bytes())
}

// ------------------------------------------------------------------ governance

/// The holders of the governance keys, and every manifest they have issued.
pub struct World {
    pub gov: Vec<[u8; 32]>,
    pub manifests: Vec<Manifest>,
}

impl World {
    /// A first manifest: three governance keys with a threshold of two, these witnesses with
    /// this quorum, and these centres, all active.
    pub fn new(witnesses: &[u16], quorum: u8, centres: &[u16]) -> World {
        let gov = vec![key("gov 0"), key("gov 1"), key("gov 2")];
        let m = Manifest {
            version: 1,
            issued_at: NOW - 30 * DAY,
            prev: Bytes([0; 64]),
            threshold: 2,
            gov_keys: gov.iter().map(|k| Bytes(public(k))).collect(),
            quorum,
            witnesses: witnesses.iter().map(|id| ManifestWitness { witness_id: *id, operator_id: 100 + id, key: Bytes(public(&witness_key(*id))) }).collect(),
            centres: centres.iter().map(|id| ManifestCentre { centre_id: *id, operator_id: *id, status: 1, key: Bytes(public(&centre_key(*id))) }).collect(),
        };
        World { gov, manifests: vec![m] }
    }
    pub fn held(&self) -> &Manifest {
        self.manifests.last().unwrap()
    }
    pub fn bytes(&self) -> Vec<u8> {
        self.held().encode().unwrap()
    }
    pub fn hash(&self) -> [u8; 64] {
        self.held().hash()
    }
    /// A `ManifestMessage` for `m`, signed by these governance keys, each under its index.
    pub fn message(&self, m: &Manifest, signers: &[usize]) -> Vec<u8> {
        let signatures = signers.iter().map(|i| GovSignature { key_index: *i as u8, signature: signed_by(&self.gov[*i], &m.signed_message()) }).collect();
        ManifestMessage { manifest: m.clone(), signatures: GovSignatures(signatures) }.to_bytes_unchecked()
    }
    /// The next manifest as governance would write it, changed by `edit`, and not issued.
    pub fn draft(&self, edit: impl FnOnce(&mut Manifest)) -> Manifest {
        let mut m = self.held().clone();
        m.version += 1;
        m.prev = Bytes(self.hash());
        m.issued_at += DAY;
        edit(&mut m);
        m
    }
    /// Issues the next manifest, signed by the first two governance keys.
    pub fn next(&mut self, edit: impl FnOnce(&mut Manifest)) -> Vec<u8> {
        let m = self.draft(edit);
        let msg = self.message(&m, &[0, 1]);
        self.manifests.push(m);
        msg
    }
    /// A `PolicyMessage` under the manifest held, signed by these governance keys.
    pub fn table_signed(&self, t: &PolicyTable, signers: &[usize]) -> Vec<u8> {
        let signatures = signers.iter().map(|i| GovSignature { key_index: *i as u8, signature: signed_by(&self.gov[*i], &t.signed_message()) }).collect();
        PolicyMessage { table: t.clone(), signatures: GovSignatures(signatures) }.to_bytes_unchecked()
    }
    pub fn table(&self, version: u32, issued_at: u64) -> PolicyTable {
        PolicyTable { version, issued_at, manifest_version: self.held().version, kex_trusted: 3, flags: 0, rows: Vec::new() }
    }
}

// ------------------------------------------------------------------ a witness under test

/// A witness, its number and its key. Every call checks what holds of every operation: a
/// refusal leaves the state as it was, and what is to be stored is the state held and reads
/// back.
pub struct Wit {
    pub id: u16,
    pub sk: [u8; 32],
    pub w: W,
}

impl Wit {
    /// A witness pinned to the first manifest.
    pub fn new(world: &World, id: u16) -> Wit {
        let sk = witness_key(id);
        Wit { id, sk, w: W::new(public(&sk), &world.manifests[0].encode().unwrap(), None).unwrap() }
    }
    /// A witness pinned to the manifest held, with the one before it.
    pub fn late(world: &World, id: u16) -> Wit {
        let sk = witness_key(id);
        let n = world.manifests.len();
        let before = (n > 1).then(|| world.manifests[n - 2].encode().unwrap());
        Wit { id, sk, w: W::new(public(&sk), &world.bytes(), before.as_deref()).unwrap() }
    }
    fn settle<T>(&self, before: Vec<u8>, done: Result<Write<T>, Refusal>) -> Result<T, Refused> {
        match done {
            Ok(written) => {
                assert_eq!(written.state, self.w.to_bytes(), "what is to be stored is not the state held");
                assert_eq!(W::from_bytes(&written.state).expect("the state reads back").to_bytes(), written.state);
                Ok(written.out)
            }
            Err(Refusal { why, state: None }) => {
                assert!(self.w.to_bytes() == before, "a refusal changed the state: {why:?}");
                Err(why)
            }
            Err(Refusal { why, state: Some(state) }) => {
                assert_eq!(why, Refused::TwoHistories);
                assert!(state == self.w.to_bytes() && state != before);
                Err(why)
            }
        }
    }
    /// A `WitnessRequest` with `ask` 1: the signature.
    pub fn sign(&mut self, request: &[u8], now: u64) -> Result<WitnessSignature, Refused> {
        let before = self.w.to_bytes();
        let done = self.w.request(request, now, &self.sk, None);
        let out = self.settle(before, done)?;
        Ok(WitnessSignature::decode(&out).expect("a WitnessSignature"))
    }
    /// The operator's word that the witness may catch up for a centre.
    pub fn allow(&mut self, centre: u16) -> Result<(), Refused> {
        let written = self.w.allow_catch_up(centre)?;
        assert_eq!(written.state, self.w.to_bytes(), "what is to be stored is not the state held");
        assert_eq!(W::from_bytes(&written.state).expect("the state reads back").to_bytes(), written.state);
        Ok(())
    }
    /// A `WitnessRequest` with `ask` 2, at the operator's word.
    pub fn catch_up(&mut self, request: &[u8], now: u64) -> Result<(), Refused> {
        if let Ok(req) = WitnessRequest::decode(request) {
            let _ = self.allow(req.snapshots.last().unwrap().snapshot.centre_id);
        }
        self.catch_up_unasked(request, now)
    }
    /// A `WitnessRequest` with `ask` 2, as it comes: the operator has said nothing more.
    pub fn catch_up_unasked(&mut self, request: &[u8], now: u64) -> Result<(), Refused> {
        let before = self.w.to_bytes();
        let done = self.w.request(request, now, &self.sk, None);
        let out = self.settle(before, done)?;
        assert!(out.is_empty(), "the answer to a catch-up is empty");
        Ok(())
    }
    /// A `WitnessStart`. A witness's start is held to no clock, and `_now` is not used.
    pub fn start(&mut self, message: &[u8], _now: u64) -> Result<(), Refused> {
        let before = self.w.to_bytes();
        let done = self.w.start(message);
        self.settle(before, done)
    }
    pub fn object(&mut self, message: &[u8]) -> Result<(), Refused> {
        let before = self.w.to_bytes();
        let done = self.w.withdrawal(message);
        self.settle(before, done)
    }
    pub fn manifest(&mut self, message: &[u8]) -> Result<Vec<u16>, Refused> {
        let before = self.w.to_bytes();
        let done = self.w.take_manifest(message, &self.sk, None);
        self.settle(before, done)
    }
    pub fn view(&self, centre: u16) -> CentreView {
        self.w.centre(centre).unwrap()
    }
    /// The time since which the witness counts an announcement for a site.
    pub fn since(&self, centre: u16, name: &str) -> Option<u64> {
        self.view(centre).notices.iter().find(|n| n.0 == site_id(name)).map(|n| n.3)
    }
    /// Whether an announcement for a site is settled for the witness, and which.
    pub fn settled(&self, centre: u16, name: &str) -> Option<([u8; 32], u64)> {
        self.view(centre).settled.iter().find(|n| n.0 == site_id(name)).map(|n| (n.1, n.2))
    }
    /// The objection the witness serves for a site (section 7.1 of the profile).
    pub fn objection(&self, centre: u16, name: &str) -> Option<Withdrawal> {
        let body = self.w.get(&format!("/witness/{centre}/objection/{}", minicrypt_core::wire::to_hex(&site_id(name))))?;
        let message = WitnessWithdrawal::decode(&body).expect("a WitnessWithdrawal");
        assert_eq!(message.centre_id, centre);
        Some(message.withdrawal)
    }
    /// The snapshot the witness serves for a centre.
    pub fn served(&self, centre: u16) -> Option<ShownSnapshot> {
        self.w.snapshot(centre).map(|b| SnapshotMessage::decode(&b).expect("a SnapshotMessage").shown)
    }
    /// A restart: the witness is read back from its stored bytes.
    pub fn restart(&mut self) {
        self.w = W::from_bytes(&self.w.to_bytes()).unwrap();
    }
    /// The witness's seal for a centre, addressed to the manifest it holds.
    pub fn seal(&self, centre: u16) -> Option<Vec<u8>> {
        self.w.seal_for(centre, self.w.manifest().0)
    }
}

// ------------------------------------------------------------------ a centre

/// A site's entry with nothing announced, under the key of `sk`.
pub fn entry(sk: &[u8; 32]) -> SiteEntry {
    SiteEntry {
        status: 1,
        record_version: 1,
        record_hash: Bytes([0x11; 64]),
        identity_hash: Bytes(identity(sk)),
        validated_at: NOW - 20 * DAY,
        method: 1,
        g: 0,
        e_eff: 0,
        component_id: Bytes([0; 16]),
        pending: Bytes([0; 32]),
        pending_from: 0,
    }
}

/// A centre: its key, its registry, and every snapshot it has published.
pub struct Centre {
    pub id: u16,
    pub sk: [u8; 32],
    pub sites: BTreeMap<[u8; 16], SiteEntry>,
    /// Each with the centre's signature and its leaves. `chain[i]` is number `i + 1`.
    pub chain: Vec<ShownSnapshot>,
    pub manifest: (u32, [u8; 64]),
    pub policy: (u32, [u8; 64]),
}

pub fn leaves_of(sites: &BTreeMap<[u8; 16], SiteEntry>) -> Leaves {
    let mut all = vec![Leaf::first()];
    all.extend(sites.iter().map(|(id, e)| Leaf { registry: registry::SITES, key: Bytes(*id), value: Blob(e.encode().unwrap()) }));
    all.push(Leaf::last());
    Leaves(all)
}

impl Centre {
    pub fn new(id: u16, world: &World) -> Centre {
        Centre { id, sk: centre_key(id), sites: BTreeMap::new(), chain: Vec::new(), manifest: (world.held().version, world.hash()), policy: (0, [0; 64]) }
    }
    pub fn leaves(&self) -> Leaves {
        leaves_of(&self.sites)
    }
    /// Signs a snapshot again after a test has changed it, and gives it both flags.
    pub fn resign(&self, shown: &mut ShownSnapshot) {
        shown.signature = Some(signed_by(&self.sk, &shown.snapshot.signed_message()));
        shown.flags |= 1;
    }
    /// The next snapshot of the registry as it stands, signed, with its leaves. Not published.
    pub fn draft(&self, time: u64) -> ShownSnapshot {
        self.draft_after(self.chain.last().map(|s| &s.snapshot), time)
    }
    /// The same, as the child of any snapshot.
    pub fn draft_after(&self, parent: Option<&Snapshot>, time: u64) -> ShownSnapshot {
        let leaves = self.leaves();
        let snapshot = Snapshot {
            centre_id: self.id,
            seq: parent.map_or(1, |p| p.seq + 1),
            time,
            prev: Bytes(parent.map_or([0; 64], |p| p.hash())),
            root: Bytes(leaves.root().unwrap()),
            n: leaves.0.len() as u32,
            manifest_version: self.manifest.0,
            manifest_hash: Bytes(self.manifest.1),
            policy_version: self.policy.0,
            policy_hash: Bytes(self.policy.1),
        };
        let mut shown = ShownSnapshot { snapshot, flags: 3, signature: None, witness_signatures: Vec::new(), leaves: Some(leaves) };
        self.resign(&mut shown);
        shown
    }
    pub fn publish(&mut self, time: u64) -> ShownSnapshot {
        let s = self.draft(time);
        self.chain.push(s.clone());
        s
    }
    pub fn last(&self) -> &ShownSnapshot {
        self.chain.last().unwrap()
    }
    /// A request to sign the newest snapshot, with every snapshot after number `after`.
    pub fn ask(&self, after: usize) -> Vec<u8> {
        request(1, &self.chain[after..])
    }
    /// A request to sign the newest snapshot, alone.
    pub fn ask_last(&self) -> Vec<u8> {
        request(1, &self.chain[self.chain.len() - 1..])
    }
    /// A request to catch up to the newest snapshot, with every snapshot after number `after`.
    pub fn ask_catch_up(&self, after: usize) -> Vec<u8> {
        request(2, &self.chain[after..])
    }
    /// A site under the key `site_key(name)`.
    pub fn add(&mut self, name: &str) -> [u8; 16] {
        self.sites.insert(site_id(name), entry(&site_key(name)));
        site_id(name)
    }
    pub fn site(&mut self, name: &str) -> &mut SiteEntry {
        self.sites.get_mut(&site_id(name)).unwrap()
    }
    /// Announces a new identity key for a site, due at `due`.
    pub fn announce(&mut self, name: &str, new: &[u8; 32], due: u64) {
        let e = self.site(name);
        e.pending = Bytes(identity(new));
        e.pending_from = due;
    }
    /// Drops what a site's entry announces.
    pub fn drop_announcement(&mut self, name: &str) {
        let e = self.site(name);
        e.pending = Bytes([0; 32]);
        e.pending_from = 0;
    }
    /// The announced key takes the place of the old.
    pub fn replace(&mut self, name: &str) {
        let e = self.site(name);
        e.identity_hash = e.pending;
        e.pending = Bytes([0; 32]);
        e.pending_from = 0;
    }
}

/// The `site_id` of the `i`-th site of `crowd`.
pub fn crowded(i: u32) -> [u8; 16] {
    let mut id = [7; 16];
    id[..4].copy_from_slice(&i.to_be_bytes());
    id
}

/// Replaces a centre's registry with `n` sites of one owner, `key("owner")`, each announcing
/// the key `key("new")` for `due`.
pub fn crowd(c: &mut Centre, n: u32, due: u64) {
    let mut e = entry(&key("owner"));
    e.pending = Bytes(identity(&key("new")));
    e.pending_from = due;
    c.sites = (0..n).map(|i| (crowded(i), e.clone())).collect();
}

/// A snapshot as it is shown without the centre's signature.
pub fn unsigned(mut shown: ShownSnapshot) -> ShownSnapshot {
    shown.flags &= 2;
    shown.signature = None;
    shown
}

/// A snapshot as it is shown without any witness's signature.
pub fn bare(mut shown: ShownSnapshot) -> ShownSnapshot {
    shown.witness_signatures.clear();
    shown
}

/// A seal by witness `id`, made with its key: it stopped at `head` and checked `checked`. With
/// objections it says more than a seal says (10.6).
pub fn seal_at(id: u16, head: &ShownSnapshot, checked: &ShownSnapshot, objections: Vec<Withdrawal>, to: &[u8; 64]) -> Vec<u8> {
    let more = SealMore { checked_seq: checked.snapshot.seq, checked_hash: Bytes(checked.snapshot.hash()), notices: Vec::new(), objections };
    sealed(&witness_key(id), WitnessSeal { witness_id: id, centre_id: head.snapshot.centre_id, seq: head.snapshot.seq, head: Bytes(head.snapshot.hash()), more, signature: Blob(Vec::new()) }, to)
}

/// A `WitnessRequest`. Written without the encoder's check, so that a test can send what an
/// honest centre would not.
pub fn request(ask: u8, snapshots: &[ShownSnapshot]) -> Vec<u8> {
    WitnessRequest { ask, snapshots: snapshots.to_vec() }.to_bytes_unchecked()
}

/// Gives a snapshot other leaves, with the count and the root they make. Not signed again.
pub fn set_leaves(shown: &mut ShownSnapshot, leaves: Leaves) {
    shown.snapshot.n = leaves.0.len() as u32;
    shown.snapshot.root = Bytes(leaves.root().unwrap());
    shown.leaves = Some(leaves);
}

/// A `Withdrawal` signed by `signer`, naming one announcement.
pub fn withdrawal(signer: &[u8; 32], site: [u8; 16], pending: [u8; 32], pending_from: u64) -> Withdrawal {
    let mut w = Withdrawal { site_id: Bytes(site), identity: Bytes(public(signer)), pending: Bytes(pending), pending_from, signature: Blob(vec![0; 29_792]) };
    w.signature = signed_by(signer, &w.signed_message());
    w
}

/// A `WitnessWithdrawal`.
pub fn objection(centre_id: u16, w: &Withdrawal) -> Vec<u8> {
    WitnessWithdrawal { centre_id, withdrawal: w.clone() }.encode().unwrap()
}

/// A `WitnessStart`.
pub fn start_message(centre_id: u16, seals: &[Vec<u8>], snapshots: &[ShownSnapshot]) -> Vec<u8> {
    WitnessStart { centre_id, seals: seals.iter().cloned().map(Blob).collect(), snapshots: snapshots.to_vec() }.to_bytes_unchecked()
}

/// Whether a witness's signature on a snapshot verifies under a manifest.
pub fn verifies(signature: &WitnessSignature, id: u16, snapshot: &Snapshot, manifest_hash: &[u8; 64]) -> bool {
    signature.witness_id == id && Standin::verify(&public(&witness_key(id)), &snapshot.witness_message(manifest_hash), &signature.signature.0)
}

// ------------------------------------------------------------------ a roster and one centre

pub const CENTRE: u16 = 7;

/// Four witnesses, numbered 1 to 4, with a quorum of three, and one centre, number 7.
pub struct Roster {
    pub world: World,
    pub wits: Vec<Wit>,
    pub centre: Centre,
}

pub fn roster() -> Roster {
    let world = World::new(&[1, 2, 3, 4], 3, &[CENTRE]);
    let wits = (1..=4).map(|id| Wit::new(&world, id)).collect();
    let centre = Centre::new(CENTRE, &world);
    Roster { world, wits, centre }
}

impl Roster {
    /// The centre publishes at `time`, and each of these witnesses signs it at that time,
    /// having missed nothing. The signatures are kept beside the snapshot.
    pub fn round_of(&mut self, time: u64, who: &[usize]) -> ShownSnapshot {
        self.centre.publish(time);
        let ask = self.centre.ask_last();
        let mut signatures: Vec<WitnessSignature> = who.iter().map(|i| self.wits[*i].sign(&ask, time).expect("an honest round is signed")).collect();
        signatures.sort_by_key(|s| s.witness_id);
        let last = self.centre.chain.last_mut().unwrap();
        last.witness_signatures = signatures;
        last.clone()
    }
    pub fn round(&mut self, time: u64) -> ShownSnapshot {
        self.round_of(time, &[0, 1, 2, 3])
    }
    /// Governance issues the next manifest, every witness takes it, and each seal for the
    /// centre is returned.
    pub fn hand_over(&mut self, edit: impl FnOnce(&mut Manifest)) -> Vec<Vec<u8>> {
        let msg = self.world.next(edit);
        let mut seals = Vec::new();
        for w in &mut self.wits {
            w.manifest(&msg).expect("the next manifest is taken");
            seals.extend(w.seal(CENTRE));
        }
        self.centre.manifest = (self.world.held().version, self.world.hash());
        seals
    }
}

// ------------------------------------------------------------------ seals and signatures by hand

/// Reads a seal.
pub fn open(seal: &[u8]) -> WitnessSeal {
    WitnessSeal::decode(seal).unwrap()
}

/// Signs a seal with any key, addressed to any manifest. Written without the encoder's check.
pub fn sealed(sk: &[u8; 32], mut seal: WitnessSeal, to: &[u8; 64]) -> Vec<u8> {
    seal.signature = signed_by(sk, &seal.signed_message(to));
    seal.to_bytes_unchecked()
}

/// A witness's signature on a snapshot under a manifest, made by any key.
pub fn witness_signature(id: u16, sk: &[u8; 32], snapshot: &Snapshot, manifest_hash: &[u8; 64]) -> WitnessSignature {
    WitnessSignature { witness_id: id, signature: signed_by(sk, &snapshot.witness_message(manifest_hash)) }
}

/// The second manifest of most tests: witness 5 joins, and the quorum is four of five.
pub fn add_five(m: &mut Manifest) {
    m.witnesses.push(ManifestWitness { witness_id: 5, operator_id: 105, key: Bytes(public(&witness_key(5))) });
    m.quorum = 4;
}

pub fn point(s: &ShownSnapshot) -> minicrypt_witness::Point {
    minicrypt_witness::Point { seq: s.snapshot.seq, hash: s.snapshot.hash() }
}

// ------------------------------------------------------------------ an HTTP client

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    /// Lower-case names. `Date` is left out.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
}

pub fn send(addr: SocketAddr, method: &str, path: &str, headers: &[(&str, &str)], body: Option<&[u8]>) -> Reply {
    let mut s = TcpStream::connect(addr).unwrap();
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: witness.example\r\nConnection: close\r\n");
    for (k, v) in headers {
        head += &format!("{k}: {v}\r\n");
    }
    if let Some(b) = body {
        head += &format!("Content-Length: {}\r\n", b.len());
    }
    head += "\r\n";
    s.write_all(head.as_bytes()).unwrap();
    if let Some(b) = body {
        s.write_all(b).unwrap();
    }
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").expect("a response");
    let head = String::from_utf8(raw[..split].to_vec()).unwrap();
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap().split(' ').nth(1).unwrap().parse().unwrap();
    let mut headers: Vec<(String, String)> = lines.map(|l| l.split_once(':').unwrap()).map(|(k, v)| (k.to_lowercase(), v.trim().to_string())).filter(|(k, _)| k != "date").collect();
    headers.sort();
    Reply { status, headers, body: raw[split + 4..].to_vec() }
}
