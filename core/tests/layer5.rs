//! Sections 12.10 and 12.11 of Draft 0.8, from this crate's side alone: every layout byte for
//! byte, the stated byte counts, round trips, every refusal the text gives to a decoder, the
//! hashes of the tree, the message each signature covers, and each signed object under a real
//! SLH-DSA signature. No second codec has written these structures yet, so each layout is
//! stated here in bytes: a writer and a reader that change together still fail.

use minicrypt_core::layer5::*;
use minicrypt_core::prim::h;
use minicrypt_core::structs::{Fetched, FetchedIssue, IssueEntry, IssueRecord, LegClaim, Request, Response, ResponseBody, Wire};
use minicrypt_core::wire::{from_hex, message_type, to_hex, ty, Blob, Bytes};
use minicrypt_core::{kdf, pq, Error};

const T: u64 = 1_800_000_000;
const SIG: usize = 29_792;

/// Deterministic filler: n bytes that depend on the tag.
fn fill(tag: &str, n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0u32;
    while out.len() < n {
        out.extend_from_slice(&h(&[tag.as_bytes(), &i.to_be_bytes()].concat()));
        i += 1;
    }
    out.truncate(n);
    out
}
fn b<const N: usize>(tag: &str) -> Bytes<N> {
    Bytes(fill(tag, N).try_into().unwrap())
}
fn blob(tag: &str, n: usize) -> Blob {
    Blob(fill(tag, n))
}
fn sig(tag: &str) -> Blob {
    blob(tag, SIG)
}
fn hdr(t: u8) -> Vec<u8> {
    vec![b'M', b'C', 8, 0, 1, t]
}

// ------------------------------------------------------------------ samples

fn witness(i: u16) -> ManifestWitness {
    ManifestWitness { witness_id: i, operator_id: 1_000 + i, key: b(&format!("witness key {i}")) }
}
fn centre(i: u16) -> ManifestCentre {
    ManifestCentre { centre_id: i, operator_id: i, status: 1, key: b(&format!("snapshot key {i}")) }
}
/// A manifest with this many governance keys, witnesses and centres.
fn manifest_of(gov: usize, threshold: u8, witnesses: u16, quorum: u8, centres: u16) -> Manifest {
    Manifest {
        version: 2,
        issued_at: T,
        prev: b("the manifest before"),
        threshold,
        gov_keys: (0..gov).map(|i| b(&format!("governance key {i}"))).collect(),
        quorum,
        witnesses: (1..=witnesses).map(witness).collect(),
        centres: (1..=centres).map(centre).collect(),
    }
}
/// 12.11: "three governance keys, a threshold of two, four witnesses and two centres".
fn manifest() -> Manifest {
    manifest_of(3, 2, 4, 3, 2)
}
fn policy_table() -> PolicyTable {
    PolicyTable {
        version: 5,
        issued_at: T,
        manifest_version: 2,
        kex_trusted: 0b10,
        flags: 0,
        rows: vec![
            PolicyRow { centre_id: 1, start: T - 9_000, end: T - 5_000 },
            PolicyRow { centre_id: 1, start: T - 100, end: u64::MAX },
            PolicyRow { centre_id: 2, start: T - 50, end: T },
        ],
    }
}
fn snapshot(seq: u64) -> Snapshot {
    Snapshot {
        centre_id: 1,
        seq,
        time: T + 3_600 * seq,
        prev: b(&format!("snapshot {}", seq - 1)),
        root: b("root"),
        n: 2,
        manifest_version: 2,
        manifest_hash: Bytes(manifest().hash()),
        policy_version: 5,
        policy_hash: Bytes(policy_table().hash()),
    }
}
fn site_record(name: &[u8], cert_ids: Vec<Bytes<16>>) -> SiteRecord {
    SiteRecord {
        site_id: Bytes(kdf::site_id_of(name)),
        version: 4,
        issued_at: T,
        name: Blob(name.to_vec()),
        sig_alg: 1,
        identity: b("identity key"),
        tolerance_f: 1,
        tolerance_t: 0,
        min_centres: 2,
        min_assurance: 1,
        max_age_days: 90,
        modes: 0b11,
        carriers: 0b0101,
        grants_from: T - 86_400,
        cert_ids,
    }
}
fn cert(tag: &str, sig_alg: u8) -> OnlineKeyCert {
    OnlineKeyCert { site_id: Bytes(kdf::site_id("example.com")), sig_alg, online_key: b(tag), not_before: T, not_after: T + 90 * 86_400, signature: sig(tag) }
}
/// The record of `example.com` with one certificate, which it lists.
fn example_record() -> SiteRecord {
    site_record(b"example.com", vec![Bytes(cert("online key", 3).cert_id())])
}
fn grant() -> OperatorGrant {
    OperatorGrant { site_id: Bytes(kdf::site_id("example.com")), centre_id: 1, account_id: b("account"), issued_at: T, not_after: T + 86_400, signature: sig("grant") }
}
/// A withdrawal for the site whose `site_id` is sixteen bytes of `site`.
fn withdrawal(site: u8) -> Withdrawal {
    Withdrawal { site_id: Bytes([site; 16]), identity: b("identity key"), pending: b("announced key"), pending_from: T + 7 * 86_400, signature: sig(&format!("withdrawal {site}")) }
}
fn witness_signature(witness_id: u16) -> WitnessSignature {
    WitnessSignature { witness_id, signature: sig(&format!("witness {witness_id}")) }
}
fn notice(site: u8) -> SealNotice {
    SealNotice { site_id: Bytes([site; 16]), pending: b("announced key"), pending_from: T + 7 * 86_400, since: T + 60 }
}
fn seal_more(notices: u8, objections: u8) -> SealMore {
    SealMore {
        checked_seq: 8,
        checked_hash: b("snapshot 8"),
        notices: (1..=notices).map(notice).collect(),
        objections: (1..=objections).map(withdrawal).collect(),
    }
}
fn seal(notices: u8, objections: u8) -> WitnessSeal {
    WitnessSeal { witness_id: 3, centre_id: 1, seq: 9, head: b("snapshot 9"), more: seal_more(notices, objections), signature: sig("seal") }
}
fn site_entry() -> SiteEntry {
    SiteEntry {
        status: 1,
        record_version: 4,
        record_hash: Bytes(example_record().hash()),
        identity_hash: Bytes(example_record().identity_hash()),
        validated_at: T - 1_000_000,
        method: 1,
        g: 2,
        e_eff: 500_002,
        component_id: b("component"),
        pending: Bytes([0; 32]),
        pending_from: 0,
    }
}
fn site_leaf(key: Bytes<16>) -> Leaf {
    Leaf { registry: 1, key, value: Blob(site_entry().encode().unwrap()) }
}
/// The leaves of a registry of this many sites: the two fixed leaves, and the sites between
/// them in order of `site_id`.
fn leaves(sites: usize) -> Leaves {
    let mut keys: Vec<[u8; 16]> = (0..sites).map(|i| b::<16>(&format!("site {i}")).0).collect();
    keys.sort();
    let mut all = vec![Leaf::first()];
    all.extend(keys.into_iter().map(|k| site_leaf(Bytes(k))));
    all.push(Leaf::last());
    Leaves(all)
}
/// A snapshot as it is shown: `flags` says whether the centre's signature and the leaves are
/// there.
fn shown(seq: u64, flags: u8, witnesses: u16, sites: usize) -> ShownSnapshot {
    let all = leaves(sites);
    ShownSnapshot {
        snapshot: Snapshot { root: Bytes(all.root().unwrap()), n: all.0.len() as u32, ..snapshot(seq) },
        flags,
        signature: (flags & 1 != 0).then(|| sig("centre")),
        witness_signatures: (1..=witnesses).map(witness_signature).collect(),
        leaves: (flags & 2 != 0).then_some(all),
    }
}
fn gov_signatures(indexes: &[u8]) -> GovSignatures {
    GovSignatures(indexes.iter().map(|i| GovSignature { key_index: *i, signature: sig(&format!("governance {i}")) }).collect())
}
fn signed_record(certs: Vec<OnlineKeyCert>) -> SignedRecord {
    SignedRecord { record: example_record(), signature: sig("record"), certificates: certs }
}
/// A proof that one site is present, in a registry of this many sites.
fn proof_present(sites: usize) -> Proof {
    Proof { leaves: vec![leaves(sites).proof_leaf(1).unwrap()] }
}
fn site_answer(present: bool) -> SiteAnswer {
    SiteAnswer { centre_id: 1, seq: 9, present: present as u8, signed: present.then(|| signed_record(vec![cert("online key", 3)])), proof: proof_present(3) }
}

/// One encoded sample: its name, its bytes, the length the draft states if it states one, and a
/// function that decodes and re-encodes.
struct Sample {
    name: String,
    bytes: Vec<u8>,
    stated: Option<usize>,
    recode: Box<dyn Fn(&[u8]) -> Result<Vec<u8>, Error>>,
}

fn sample<X: Wire + std::fmt::Debug + 'static>(name: &str, x: X, stated: Option<usize>) -> Sample {
    let bytes = x.encode().unwrap_or_else(|e| panic!("{name}: {e}"));
    assert_eq!(X::decode(&bytes).unwrap(), x, "{name} does not round-trip");
    Sample { name: name.into(), bytes, stated, recode: Box::new(|b| X::decode(b).map(|x| x.to_bytes_unchecked())) }
}

fn samples() -> Vec<Sample> {
    vec![
        // 12.10: 87 bytes, and 64 for each governance key, 68 for each witness, 69 for each centre
        sample("Manifest, one key and nothing else", manifest_of(1, 1, 0, 0, 0), Some(87 + 64)),
        // 12.11: "a `Manifest` is 689 bytes"
        sample("Manifest, 3 keys, 4 witnesses, 2 centres", manifest(), Some(689)),
        sample("Manifest, 3 of 3 witnesses, 5 centres", manifest_of(2, 2, 3, 3, 5), Some(87 + 2 * 64 + 3 * 68 + 5 * 69)),
        // 12.10: 26 + 18 * count
        sample("PolicyTable", policy_table(), Some(26 + 18 * 3)),
        sample("PolicyTable, no breach", PolicyTable { rows: vec![], flags: 1, ..policy_table() }, Some(26)),
        sample("Snapshot", snapshot(9), Some(292)),
        sample("Snapshot, the first", Snapshot { prev: Bytes([0; 64]), ..snapshot(1) }, Some(292)),
        // 12.10: 117 + name length + 16 * count. "With the name `example.com` and one
        // certificate a record is 144 bytes."
        sample("SiteRecord, example.com, one certificate", example_record(), Some(144)),
        sample("SiteRecord, no certificate", site_record(b"a.example", vec![]), Some(117 + 9)),
        sample("SiteRecord, eight certificates", site_record(b"shop.example.org", (1..=8).map(|i| Bytes([i; 16])).collect()), Some(117 + 16 + 16 * 8)),
        sample("OnlineKeyCert, sig_alg 3", cert("online key", 3), Some(29_863)),
        sample("OnlineKeyCert, sig_alg 2", cert("online key", 2), Some(29_863)),
        sample("OperatorGrant", grant(), Some(29_848)),
        sample("Withdrawal", withdrawal(1), Some(29_918)),
        sample("WitnessSignature", witness_signature(3), Some(29_800)),
        // 12.10: 76 + 64 * notices + 29,918 * objections, and a seal is 29,878 more
        sample("SealMore, nothing", seal_more(0, 0), Some(76)),
        sample("SealMore, 3 notices, 2 objections", seal_more(3, 2), Some(76 + 64 * 3 + 29_918 * 2)),
        sample("WitnessSeal, nothing more", seal(0, 0), Some(29_878 + 76)),
        sample("WitnessSeal, 2 notices, 1 objection", seal(2, 1), Some(29_878 + 76 + 64 * 2 + 29_918)),
        sample("SiteEntry", site_entry(), Some(174)),
        sample("SiteEntry, an announcement", SiteEntry { pending: b("announced key"), pending_from: T + 7 * 86_400, ..site_entry() }, Some(174)),
        sample("Leaf, the first", Leaf::first(), Some(1 + 16 + 2)),
        sample("Leaf, a site", site_leaf(b("site")), Some(1 + 16 + 2 + 174)),
        sample("Leaf, the last", Leaf::last(), Some(1 + 16 + 2)),
        sample("Leaves, an empty registry", leaves(0), Some(4 + 19 * 2)),
        sample("Leaves, 5 sites", leaves(5), Some(4 + 19 * 2 + 193 * 5)),
        sample("ProofLeaf", leaves(5).proof_leaf(3).unwrap(), Some(4 + 193 + 1 + 64 * 3)),
        sample("Proof, present", proof_present(5), None),
        sample("Proof, absent", Proof { leaves: vec![leaves(5).proof_leaf(0).unwrap(), leaves(5).proof_leaf(1).unwrap()] }, None),
        sample("ShownSnapshot, bare", shown(9, 0, 0, 0), Some(292 + 1 + 1)),
        // 12.11: "With the centre's signature and four witnesses' a `SnapshotMessage` is
        // 149,292 bytes."
        sample("SnapshotMessage, the centre's signature and four witnesses'", SnapshotMessage { shown: shown(9, 1, 4, 0) }, Some(149_292)),
        sample("SnapshotMessage, a witness's own signature alone", SnapshotMessage { shown: ShownSnapshot { witness_signatures: vec![witness_signature(3)], ..shown(9, 0, 0, 0) } }, Some(6 + 294 + 29_800)),
        sample("SnapshotMessage, with leaves", SnapshotMessage { shown: shown(9, 3, 1, 4) }, Some(6 + 294 + SIG + 29_800 + 4 + 38 + 193 * 4)),
        sample("WitnessRequest, sign this", WitnessRequest { ask: 1, snapshots: vec![shown(9, 3, 0, 2)] }, Some(6 + 1 + 2 + 294 + SIG + 4 + 38 + 193 * 2)),
        sample("WitnessRequest, two missed", WitnessRequest { ask: 1, snapshots: vec![shown(7, 2, 0, 1), shown(8, 3, 0, 1), shown(9, 3, 0, 2)] }, None),
        sample("WitnessRequest, start here", WitnessRequest { ask: 2, snapshots: vec![shown(9, 3, 3, 2)] }, None),
        sample("WitnessStart, nothing", WitnessStart { centre_id: 1, seals: vec![], snapshots: vec![] }, Some(6 + 2 + 1 + 2)),
        sample(
            "WitnessStart, two seals and a snapshot",
            WitnessStart { centre_id: 1, seals: vec![Blob(seal(1, 0).encode().unwrap()), blob("not a seal", 40)], snapshots: vec![shown(9, 2, 3, 2)] },
            None,
        ),
        sample("GovSignatures, one", gov_signatures(&[2]), Some(1 + 29_793)),
        sample("GovSignatures, three", gov_signatures(&[0, 1, 200]), Some(1 + 29_793 * 3)),
        // 12.11: "a `Manifest` is 689 bytes and its `ManifestMessage` 60,286"
        sample("ManifestMessage", ManifestMessage { manifest: manifest(), signatures: gov_signatures(&[0, 2]) }, Some(60_286)),
        sample("PolicyMessage", PolicyMessage { table: policy_table(), signatures: gov_signatures(&[1, 2]) }, Some(6 + 2 + 80 + 1 + 29_793 * 2)),
        sample("SignedRecord, no certificate", signed_record(vec![]), Some(6 + 2 + 144 + SIG + 1)),
        sample("SignedRecord, two certificates", signed_record(vec![cert("online key", 3), cert("another", 2)]), Some(6 + 2 + 144 + SIG + 1 + 29_863 * 2)),
        sample("SiteRegistration, a record", SiteRegistration { purpose: 1, signed: signed_record(vec![cert("online key", 3)]) }, Some(6 + 1 + 29_945 + 29_863)),
        sample("SiteRegistration, a new identity key", SiteRegistration { purpose: 2, signed: signed_record(vec![]) }, Some(6 + 1 + 29_945)),
        sample("SiteAnswer, from a centre", site_answer(true), None),
        sample("SiteAnswer, from a witness", site_answer(false), None),
        sample("WitnessWithdrawal", WitnessWithdrawal { centre_id: 1, withdrawal: withdrawal(1) }, Some(29_926)),
    ]
}

fn refused<X: Wire + std::fmt::Debug>(x: &X, why: &str) {
    assert!(matches!(x.encode(), Err(Error::Malformed(_))), "{why}: encoded");
    assert!(matches!(X::decode(&x.to_bytes_unchecked()), Err(Error::Malformed(_))), "{why}: decoded");
}

/// Encodes, and reads back as the same value.
fn accepted<X: Wire + std::fmt::Debug>(x: &X, why: &str) {
    let bytes = x.encode().unwrap_or_else(|e| panic!("{why}: {e}"));
    assert_eq!(&X::decode(&bytes).unwrap(), x, "{why}");
}

// ------------------------------------------------------------------ byte counts

#[test]
fn stated_byte_counts() {
    let mut stated = 0;
    for s in samples() {
        if let Some(n) = s.stated {
            assert_eq!(s.bytes.len(), n, "{}", s.name);
            stated += 1;
        }
    }
    assert!(stated >= 40);
    // 12.10: a manifest "is 87 bytes, and 64 for each governance key, 68 for each witness and
    // 69 for each centre"
    for (gov, witnesses, centres) in [(1usize, 0u16, 0u16), (1, 0, 9), (7, 3, 1), (2, 5, 5), (255, 255, 255)] {
        let quorum = if witnesses == 0 { 0 } else { witnesses as u8 };
        let m = manifest_of(gov, 1, witnesses, quorum, centres);
        assert_eq!(m.encode().unwrap().len(), 87 + 64 * gov + 68 * witnesses as usize + 69 * centres as usize);
    }
    // 12.10: a `PolicyTable` is 26 + 18 * count bytes
    for count in [0usize, 1, 2, 255] {
        let rows = (0..count).map(|i| PolicyRow { centre_id: 1, start: i as u64, end: u64::MAX }).collect();
        assert_eq!(PolicyTable { rows, ..policy_table() }.encode().unwrap().len(), 26 + 18 * count);
    }
    // 12.10: a `SiteRecord` is 117 + name length + 16 * count bytes
    for (name_len, count) in [(1usize, 0u8), (11, 1), (255, 8), (100, 3)] {
        let record = site_record(&fill("name", name_len), (1..=count).map(|i| Bytes([i; 16])).collect());
        assert_eq!(record.encode().unwrap().len(), 117 + name_len + 16 * count as usize);
    }
    // 12.10: the signature of an `OnlineKeyCert` covers its first 71 bytes, of an
    // `OperatorGrant` its first 56 and of a `Withdrawal` its first 126. Each is the structure
    // without its 29,792-byte signature.
    assert_eq!((cert("k", 3).before_signature().len(), grant().before_signature().len(), withdrawal(1).before_signature().len()), (71, 56, 126));
    assert_eq!((CERT_SIGNED_LEN + SIG, GRANT_SIGNED_LEN + SIG, WITHDRAWAL_SIGNED_LEN + SIG), (29_863, 29_848, 29_918));
    assert_eq!(cert("k", 3).encode().unwrap()[..71], cert("k", 3).before_signature()[..]);
    // 12.10: a `WitnessSeal` is 29,878 bytes and the length of its `SealMore`, which is
    // 76 + 64 * notices + 29,918 * objections
    for (notices, objections) in [(0u8, 0u8), (1, 0), (0, 1), (5, 3)] {
        let more = 76 + 64 * notices as usize + 29_918 * objections as usize;
        assert_eq!(seal_more(notices, objections).encode().unwrap().len(), more);
        assert_eq!(seal(notices, objections).encode().unwrap().len(), 29_878 + more);
    }
    // 12.6: the payload of request type 9 is `OperatorGrant(29848)`
    assert_eq!(Request::PresentGrant(Box::new(grant())).to_payload().unwrap().len(), 29_848);
}

/// 12.11: "In a registry of 1,000 sites a path is at most 10 hashes. A proof that a site is
/// present is at most 845 bytes, and a proof that one is absent at most 1,683."
#[test]
fn proofs_in_a_registry_of_1000_sites() {
    let all = leaves(1_000);
    assert_eq!(all.0.len(), 1_002, "12.10: both fixed leaves are counted");
    let hashes = all.hashes();
    let root = root(&hashes).unwrap();
    let (mut longest, mut present, mut absent) = (0, 0, 0);
    let mut before = 0;
    for index in 0..1_002u32 {
        let siblings: Vec<Bytes<64>> = path(&hashes, index as usize).unwrap().into_iter().map(Bytes).collect();
        assert_eq!(siblings.len(), path_len(index, 1_002).unwrap());
        longest = longest.max(siblings.len());
        let leaf = ProofLeaf { index, leaf: all.0[index as usize].clone(), siblings };
        assert_eq!(leaf.root(1_002), Ok(root), "leaf {index}");
        let size = leaf.encode().unwrap().len();
        if leaf.leaf.registry == 1 {
            present = present.max(6 + 1 + size);
        }
        if index > 0 {
            absent = absent.max(6 + 1 + before + size);
        }
        before = size;
    }
    assert_eq!((longest, present, absent), (10, 845, 1_683));
    // the same two figures from whole proofs
    let deepest = (1..1_000u32).find(|i| path_len(*i, 1_002).unwrap() == 10 && path_len(*i + 1, 1_002) == Ok(10)).unwrap();
    assert_eq!((all.0[deepest as usize].registry, all.0[deepest as usize + 1].registry), (1, 1), "two sites side by side");
    assert_eq!(Proof { leaves: vec![all.proof_leaf(deepest).unwrap()] }.encode().unwrap().len(), 845);
    assert_eq!(Proof { leaves: vec![all.proof_leaf(deepest).unwrap(), all.proof_leaf(deepest + 1).unwrap()] }.encode().unwrap().len(), 1_683);
}

/// 12.11: "From one centre, a snapshot with four witnesses and the answer for one site come to
/// about 210,000 bytes. Six signatures of 29,792 bytes and one certificate are nearly all of
/// it."
#[test]
fn a_snapshot_and_an_answer_are_about_210_000_bytes() {
    let snapshot = SnapshotMessage { shown: shown(9, 1, 4, 0) }.encode().unwrap();
    // the answer for one site of 1,000, from a centre: the record, one certificate, a proof
    let all = leaves(1_000);
    let deepest = (1..1_001u32).find(|i| path_len(*i, 1_002).unwrap() == 10).unwrap();
    let answer = SiteAnswer { centre_id: 1, seq: 9, present: 1, signed: Some(signed_record(vec![cert("online key", 3)])), proof: Proof { leaves: vec![all.proof_leaf(deepest).unwrap()] } };
    let answer = answer.encode().unwrap();
    assert_eq!((snapshot.len(), answer.len()), (149_292, 6 + 2 + 8 + 1 + (6 + 2 + 144 + SIG + 1 + 29_863) + 845));
    let total = snapshot.len() + answer.len();
    assert_eq!(total, 209_962);
    // the centre's signature, four witnesses' and the record's are six, and the certificate
    // holds a seventh
    assert!(total - (6 * SIG + 29_863) < 1_500, "the six signatures and the certificate are nearly all of it");
}

// ------------------------------------------------------------------ every layout, byte for byte

/// 12.10: the four bodies and the three objects that carry their signature, as the layouts
/// give them.
#[test]
fn layouts_of_the_signed_objects() {
    let (k1, k2, k3, k4, k5): (Bytes<64>, Bytes<64>, Bytes<64>, Bytes<64>, Bytes<64>) = (b("k1"), b("k2"), b("k3"), b("k4"), b("k5"));
    let prev: Bytes<64> = b("prev");

    // Manifest = header(6) || version u32 || issued_at u64 || prev(64)
    //     || threshold u8 || gov_count u8 || gov_count * { gov_key(64) }
    //     || quorum u8
    //     || witness_count u8 || witness_count * { witness_id u16 || operator_id u16 || key(64) }
    //     || centre_count u8  || centre_count  * { centre_id u16 || operator_id u16 || status u8 || key(64) }
    let m = Manifest {
        version: 0x0102_0304,
        issued_at: 0x0506_0708_090A_0B0C,
        prev,
        threshold: 1,
        gov_keys: vec![k1, k2],
        quorum: 2,
        witnesses: vec![ManifestWitness { witness_id: 0x1112, operator_id: 0x1314, key: k3 }, ManifestWitness { witness_id: 0x1113, operator_id: 0x1315, key: k4 }],
        centres: vec![ManifestCentre { centre_id: 0x2122, operator_id: 0x2324, status: 2, key: k5 }],
    };
    let want = [
        hdr(0x40),
        vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
        prev.0.to_vec(),
        vec![1, 2],
        k1.0.to_vec(),
        k2.0.to_vec(),
        vec![2, 2, 0x11, 0x12, 0x13, 0x14],
        k3.0.to_vec(),
        vec![0x11, 0x13, 0x13, 0x15],
        k4.0.to_vec(),
        vec![1, 0x21, 0x22, 0x23, 0x24, 2],
        k5.0.to_vec(),
    ]
    .concat();
    assert_eq!(to_hex(&m.encode().unwrap()), to_hex(&want));
    assert_eq!(Manifest::decode(&want), Ok(m));

    // PolicyTable = header(6) || version u32 || issued_at u64 || manifest_version u32
    //     || kex_trusted u16 || flags u8
    //     || count u8 || count * { centre_id u16 || start u64 || end u64 }
    let t = PolicyTable {
        version: 0x0102_0304,
        issued_at: 0x0506_0708_090A_0B0C,
        manifest_version: 0x0D0E_0F10,
        kex_trusted: 0x1112,
        flags: 0x13,
        rows: vec![PolicyRow { centre_id: 0x2122, start: 0x0000_0000_0000_3132, end: 0x0000_0000_0000_4142 }, PolicyRow { centre_id: 0x2123, start: 7, end: u64::MAX }],
    };
    let want = [
        hdr(0x41),
        (1..=0x13).collect(),
        vec![2, 0x21, 0x22, 0, 0, 0, 0, 0, 0, 0x31, 0x32, 0, 0, 0, 0, 0, 0, 0x41, 0x42],
        vec![0x21, 0x23, 0, 0, 0, 0, 0, 0, 0, 7, 255, 255, 255, 255, 255, 255, 255, 255],
    ]
    .concat();
    assert_eq!(to_hex(&t.encode().unwrap()), to_hex(&want));
    assert_eq!(PolicyTable::decode(&want), Ok(t));

    // Snapshot = header(6) || centre_id u16 || seq u64 || time u64 || prev(64) || root(64)
    //     || n u32 || manifest_version u32 || manifest_hash(64) || policy_version u32 || policy_hash(64)
    let (root, mh, ph): (Bytes<64>, Bytes<64>, Bytes<64>) = (b("root"), b("mh"), b("ph"));
    let s = Snapshot {
        centre_id: 0x0102,
        seq: 0x0304_0506_0708_090A,
        time: 0x0B0C_0D0E_0F10_1112,
        prev,
        root,
        n: 0x2122_2324,
        manifest_version: 0x3132_3334,
        manifest_hash: mh,
        policy_version: 0x4142_4344,
        policy_hash: ph,
    };
    let want = [
        hdr(0x42),
        (1..=0x12).collect(),
        prev.0.to_vec(),
        root.0.to_vec(),
        vec![0x21, 0x22, 0x23, 0x24, 0x31, 0x32, 0x33, 0x34],
        mh.0.to_vec(),
        vec![0x41, 0x42, 0x43, 0x44],
        ph.0.to_vec(),
    ]
    .concat();
    assert_eq!(to_hex(&s.encode().unwrap()), to_hex(&want));
    assert_eq!((want.len(), Snapshot::decode(&want)), (292, Ok(s)));

    // SiteRecord = header(6) || site_id(16) || version u32 || issued_at u64 || name bytes<u8>
    //     || sig_alg u8 (=1) || identity(64)
    //     || tolerance_f u8 || tolerance_t u8 || min_centres u8 || min_assurance u8 || max_age_days u16
    //     || modes u8 || carriers u8 || grants_from u64
    //     || count u8 (0..8) || count * { cert_id(16) }
    let site_id = from_hex("a3aeababe01aed258080ec840bac99cb").unwrap(); // SHA-512("\x08MC1 site" || "example.com")[0..16]
    let r = SiteRecord {
        site_id: Bytes(site_id.clone().try_into().unwrap()),
        version: 0x0102_0304,
        issued_at: 0x0506_0708_090A_0B0C,
        name: Blob(b"example.com".to_vec()),
        sig_alg: 1,
        identity: k1,
        tolerance_f: 0x11,
        tolerance_t: 0x12,
        min_centres: 0x13,
        min_assurance: 0x14,
        max_age_days: 0x1516,
        modes: 0x17,
        carriers: 0x18,
        grants_from: 0x2122_2324_2526_2728,
        cert_ids: vec![Bytes([0xC1; 16]), Bytes([0xC2; 16])],
    };
    let want = [
        hdr(0x43),
        site_id,
        (1..=12).collect(),
        vec![11],
        b"example.com".to_vec(),
        vec![1],
        k1.0.to_vec(),
        (0x11..=0x18).collect(),
        (0x21..=0x28).collect(),
        vec![2],
        vec![0xC1; 16],
        vec![0xC2; 16],
    ]
    .concat();
    assert_eq!(to_hex(&r.encode().unwrap()), to_hex(&want));
    assert_eq!((want.len(), SiteRecord::decode(&want)), (117 + 11 + 32, Ok(r)));

    // OnlineKeyCert = header(6) || site_id(16) || sig_alg u8 (2 or 3) || online_key(32)
    //     || not_before u64 || not_after u64 || signature(29792)
    let (site, key, signature): (Bytes<16>, Bytes<32>, Blob) = (b("site"), b("online"), sig("s"));
    let c = OnlineKeyCert { site_id: site, sig_alg: 3, online_key: key, not_before: 0x0102_0304_0506_0708, not_after: 0x1112_1314_1516_1718, signature: signature.clone() };
    let want = [hdr(0x44), site.0.to_vec(), vec![3], key.0.to_vec(), (1..=8).collect(), (0x11..=0x18).collect(), signature.0.clone()].concat();
    assert!(c.encode().unwrap() == want);
    assert_eq!(OnlineKeyCert::decode(&want), Ok(c));

    // OperatorGrant = header(6) || site_id(16) || centre_id u16 || account_id(16)
    //     || issued_at u64 || not_after u64 || signature(29792)
    let account: Bytes<16> = b("account");
    let g = OperatorGrant { site_id: site, centre_id: 0x2122, account_id: account, issued_at: 0x0102_0304_0506_0708, not_after: 0x1112_1314_1516_1718, signature: signature.clone() };
    let want = [hdr(0x45), site.0.to_vec(), vec![0x21, 0x22], account.0.to_vec(), (1..=8).collect(), (0x11..=0x18).collect(), signature.0.clone()].concat();
    assert!(g.encode().unwrap() == want);
    assert_eq!(OperatorGrant::decode(&want), Ok(g));

    // Withdrawal = header(6) || site_id(16) || identity(64) || pending(32) || pending_from u64
    //     || signature(29792)
    let pending: Bytes<32> = b("pending");
    let w = Withdrawal { site_id: site, identity: k1, pending, pending_from: 0x0102_0304_0506_0708, signature: signature.clone() };
    let want = [hdr(0x46), site.0.to_vec(), k1.0.to_vec(), pending.0.to_vec(), (1..=8).collect(), signature.0.clone()].concat();
    assert!(w.encode().unwrap() == want);
    assert_eq!(Withdrawal::decode(&want), Ok(w));
}

/// 12.10: a witness's signature, its seal, and a site's entry.
#[test]
fn layouts_of_a_witness_signature_a_seal_and_an_entry() {
    let signature = sig("s");
    // WitnessSignature = header(6) || witness_id u16 || signature(29792)
    let ws = WitnessSignature { witness_id: 0x0102, signature: signature.clone() };
    let want = [hdr(0x47), vec![1, 2], signature.0.clone()].concat();
    assert!(ws.encode().unwrap() == want);
    assert_eq!(WitnessSignature::decode(&want), Ok(ws));

    // SealMore = checked_seq u64 || checked_hash(64)
    //     || notices u16    || notices * { site_id(16) || pending(32) || pending_from u64 || since u64 }
    //     || objections u16 || objections * Withdrawal(29918)
    let (checked, pending): (Bytes<64>, Bytes<32>) = (b("checked"), b("pending"));
    let objection = withdrawal(7);
    let more = SealMore {
        checked_seq: 0x0102_0304_0506_0708,
        checked_hash: checked,
        notices: vec![SealNotice { site_id: Bytes([0xA1; 16]), pending, pending_from: 0x1112_1314_1516_1718, since: 0x2122_2324_2526_2728 }],
        objections: vec![objection.clone()],
    };
    let want_more = [
        (1..=8).collect(),
        checked.0.to_vec(),
        vec![0, 1],
        vec![0xA1; 16],
        pending.0.to_vec(),
        (0x11..=0x18).collect(),
        (0x21..=0x28).collect(),
        vec![0, 1],
        objection.encode().unwrap(),
    ]
    .concat();
    assert!(more.encode().unwrap() == want_more);
    assert_eq!(SealMore::decode(&want_more), Ok(more.clone()));

    // WitnessSeal = header(6) || witness_id u16 || centre_id u16 || seq u64 || head(64)
    //     || more bytes<u32> || signature(29792)
    let head: Bytes<64> = b("head");
    let s = WitnessSeal { witness_id: 0x0102, centre_id: 0x0304, seq: 0x0506_0708_090A_0B0C, head, more, signature: signature.clone() };
    let want = [hdr(0x48), (1..=12).collect(), head.0.to_vec(), (want_more.len() as u32).to_be_bytes().to_vec(), want_more, signature.0.clone()].concat();
    assert!(s.encode().unwrap() == want);
    assert_eq!(WitnessSeal::decode(&want), Ok(s));

    // SiteEntry = status u8 || record_version u32 || record_hash(64) || identity_hash(32)
    //     || validated_at u64 || method u8 || g u32 || E_eff u32 || component_id(16)
    //     || pending(32) || pending_from u64
    let (record_hash, identity_hash, component): (Bytes<64>, Bytes<32>, Bytes<16>) = (b("record"), b("identity"), b("component"));
    let e = SiteEntry {
        status: 0xF1,
        record_version: 0x0102_0304,
        record_hash,
        identity_hash,
        validated_at: 0x1112_1314_1516_1718,
        method: 0xF2,
        g: 0x2122_2324,
        e_eff: 0x3132_3334,
        component_id: component,
        pending,
        pending_from: 0x4142_4344_4546_4748,
    };
    let want = [
        vec![0xF1, 1, 2, 3, 4],
        record_hash.0.to_vec(),
        identity_hash.0.to_vec(),
        (0x11..=0x18).collect(),
        vec![0xF2, 0x21, 0x22, 0x23, 0x24, 0x31, 0x32, 0x33, 0x34],
        component.0.to_vec(),
        pending.0.to_vec(),
        (0x41..=0x48).collect(),
    ]
    .concat();
    assert_eq!(to_hex(&e.encode().unwrap()), to_hex(&want));
    assert_eq!((want.len(), SiteEntry::decode(&want)), (174, Ok(e)));
}

/// 12.11: the tree, a proof, and a snapshot as it is shown.
#[test]
fn layouts_of_the_tree_a_proof_and_a_shown_snapshot() {
    // Leaf = registry u8 || key(16) || value bytes<u16>
    assert_eq!(Leaf::first().encode().unwrap(), [vec![0], vec![0; 16], vec![0, 0]].concat());
    assert_eq!(Leaf::last().encode().unwrap(), [vec![255], vec![0xFF; 16], vec![0, 0]].concat());
    let entry = site_entry().encode().unwrap();
    let site = Leaf { registry: 1, key: Bytes([0xA1; 16]), value: Blob(entry.clone()) };
    let want_site = [vec![1], vec![0xA1; 16], vec![0, 174], entry].concat();
    assert_eq!(to_hex(&site.encode().unwrap()), to_hex(&want_site));

    // Leaves = count u32 || count * Leaf
    let all = Leaves(vec![Leaf::first(), site.clone(), Leaf::last()]);
    let want_leaves = [vec![0, 0, 0, 3], Leaf::first().encode().unwrap(), want_site.clone(), Leaf::last().encode().unwrap()].concat();
    assert_eq!(to_hex(&all.encode().unwrap()), to_hex(&want_leaves));
    assert_eq!(Leaves::decode(&want_leaves), Ok(all.clone()));

    // ProofLeaf = index u32 || Leaf || depth u8 (0..32) || depth * { sibling(64) }
    // Proof     = header(6) || count u8 (1 or 2) || count * ProofLeaf
    let (s1, s2): (Bytes<64>, Bytes<64>) = (b("s1"), b("s2"));
    let leaf = ProofLeaf { index: 0x0102_0304, leaf: site.clone(), siblings: vec![s1, s2] };
    let want_leaf = [vec![1, 2, 3, 4], want_site.clone(), vec![2], s1.0.to_vec(), s2.0.to_vec()].concat();
    assert_eq!(to_hex(&leaf.encode().unwrap()), to_hex(&want_leaf));
    let fixed = ProofLeaf { index: 0, leaf: Leaf::first(), siblings: vec![] };
    let proof = Proof { leaves: vec![fixed.clone(), leaf.clone()] };
    let want = [hdr(0x49), vec![2], vec![0, 0, 0, 0], Leaf::first().encode().unwrap(), vec![0], want_leaf].concat();
    assert_eq!(to_hex(&proof.encode().unwrap()), to_hex(&want));
    assert_eq!(Proof::decode(&want), Ok(proof));

    // ShownSnapshot = Snapshot(292) || flags u8 [ || signature(29792) ]
    //     || count u8 || count * WitnessSignature(29800) [ || Leaves ]
    let snap = snapshot(9);
    let (centre_sig, w1, w2) = (sig("centre"), witness_signature(1), witness_signature(4));
    let full = ShownSnapshot { snapshot: snap.clone(), flags: 3, signature: Some(centre_sig.clone()), witness_signatures: vec![w1.clone(), w2.clone()], leaves: Some(all.clone()) };
    let want = [snap.encode().unwrap(), vec![3], centre_sig.0.clone(), vec![2], w1.encode().unwrap(), w2.encode().unwrap(), want_leaves.clone()].concat();
    assert!(full.encode().unwrap() == want);
    assert_eq!(ShownSnapshot::decode(&want), Ok(full.clone()));
    let bare = ShownSnapshot { snapshot: snap.clone(), flags: 0, signature: None, witness_signatures: vec![], leaves: None };
    assert_eq!(bare.encode().unwrap(), [snap.encode().unwrap(), vec![0, 0]].concat());
    let leaves_only = ShownSnapshot { flags: 2, leaves: Some(all), ..bare.clone() };
    assert_eq!(leaves_only.encode().unwrap(), [snap.encode().unwrap(), vec![2, 0], want_leaves].concat());
    let signed_only = ShownSnapshot { flags: 1, signature: Some(centre_sig.clone()), ..bare.clone() };
    assert!(signed_only.encode().unwrap() == [snap.encode().unwrap(), vec![1], centre_sig.0, vec![0]].concat());

    // SnapshotMessage = header(6) || ShownSnapshot
    assert!(SnapshotMessage { shown: full.clone() }.encode().unwrap() == [hdr(0x4A), want.clone()].concat());
    // WitnessRequest = header(6) || ask u8 (1 or 2) || count u16 (1..65535) || count * ShownSnapshot
    let request = WitnessRequest { ask: 2, snapshots: vec![bare.clone(), full.clone()] };
    assert!(request.encode().unwrap() == [hdr(0x4B), vec![2, 0, 2], bare.encode().unwrap(), want.clone()].concat());
    // WitnessStart = header(6) || centre_id u16 || seals u8 || seals * { seal bytes<u32> }
    //     || count u16 || count * ShownSnapshot
    let start = WitnessStart { centre_id: 0x0102, seals: vec![Blob(vec![9, 8, 7]), Blob(vec![])], snapshots: vec![bare.clone()] };
    assert_eq!(start.encode().unwrap(), [hdr(0x4C), vec![1, 2, 2, 0, 0, 0, 3, 9, 8, 7, 0, 0, 0, 0, 0, 1], bare.encode().unwrap()].concat());
}

/// 12.11: the messages that carry a manifest, a policy table, a site's record and its answers.
#[test]
fn layouts_of_the_carriers() {
    // GovSignatures = count u8 (1..255) || count * { key_index u8 || signature(29792) }
    let (a, c) = (sig("a"), sig("c"));
    let gov = GovSignatures(vec![GovSignature { key_index: 0, signature: a.clone() }, GovSignature { key_index: 2, signature: c.clone() }]);
    let want_gov = [vec![2, 0], a.0.clone(), vec![2], c.0.clone()].concat();
    assert!(gov.encode().unwrap() == want_gov);

    // ManifestMessage = header(6) || Manifest bytes<u32> || GovSignatures
    let m = manifest().encode().unwrap();
    let message = ManifestMessage { manifest: manifest(), signatures: gov.clone() };
    assert!(message.encode().unwrap() == [hdr(0x50), vec![0, 0, 2, 0xB1], m, want_gov.clone()].concat());
    assert_eq!(0x2B1, 689);
    // PolicyMessage = header(6) || PolicyTable bytes<u16> || GovSignatures
    let t = policy_table().encode().unwrap();
    let message = PolicyMessage { table: policy_table(), signatures: gov };
    assert!(message.encode().unwrap() == [hdr(0x51), vec![0, 80], t, want_gov].concat());

    // SignedRecord = header(6) || SiteRecord bytes<u16> || signature(29792)
    //     || count u8 (0..8) || count * OnlineKeyCert(29863)
    let (record, signature, c1, c2) = (example_record(), sig("record"), cert("one", 3), cert("two", 2));
    let signed = SignedRecord { record: record.clone(), signature: signature.clone(), certificates: vec![c1.clone(), c2.clone()] };
    let want_signed = [hdr(0x4D), vec![0, 144], record.encode().unwrap(), signature.0.clone(), vec![2], c1.encode().unwrap(), c2.encode().unwrap()].concat();
    assert!(signed.encode().unwrap() == want_signed);

    // SiteRegistration = header(6) || purpose u8 (1 or 2) || SignedRecord
    assert!(SiteRegistration { purpose: 1, signed: signed.clone() }.encode().unwrap() == [hdr(0x4E), vec![1], want_signed.clone()].concat());

    // SiteAnswer = header(6) || centre_id u16 || seq u64 || present u8 (0 or 1) [ || SignedRecord ] || Proof
    let proof = proof_present(2);
    let answer = SiteAnswer { centre_id: 0x0102, seq: 0x0304_0506_0708_090A, present: 1, signed: Some(signed), proof: proof.clone() };
    assert!(answer.encode().unwrap() == [hdr(0x52), (1..=10).collect(), vec![1], want_signed, proof.encode().unwrap()].concat());
    let answer = SiteAnswer { present: 0, signed: None, ..answer };
    assert_eq!(answer.encode().unwrap(), [hdr(0x52), (1..=10).collect(), vec![0], proof.encode().unwrap()].concat());

    // WitnessWithdrawal = header(6) || centre_id u16 || Withdrawal(29918)
    let w = withdrawal(1);
    assert!(WitnessWithdrawal { centre_id: 0x0102, withdrawal: w.clone() }.encode().unwrap() == [hdr(0x53), vec![1, 2], w.encode().unwrap()].concat());
}

/// 12.2: each structure with a header writes its own type, and no one of them reads as another.
#[test]
fn every_message_has_its_type() {
    let typed: Vec<(u8, Vec<u8>)> = vec![
        (0x40, manifest().encode().unwrap()),
        (0x41, policy_table().encode().unwrap()),
        (0x42, snapshot(9).encode().unwrap()),
        (0x43, example_record().encode().unwrap()),
        (0x44, cert("k", 3).encode().unwrap()),
        (0x45, grant().encode().unwrap()),
        (0x46, withdrawal(1).encode().unwrap()),
        (0x47, witness_signature(1).encode().unwrap()),
        (0x48, seal(0, 0).encode().unwrap()),
        (0x49, proof_present(1).encode().unwrap()),
        (0x4A, SnapshotMessage { shown: shown(9, 0, 0, 0) }.encode().unwrap()),
        (0x4B, WitnessRequest { ask: 1, snapshots: vec![shown(9, 3, 0, 0)] }.encode().unwrap()),
        (0x4C, WitnessStart { centre_id: 1, seals: vec![], snapshots: vec![] }.encode().unwrap()),
        (0x4D, signed_record(vec![]).encode().unwrap()),
        (0x4E, SiteRegistration { purpose: 2, signed: signed_record(vec![]) }.encode().unwrap()),
        (0x50, ManifestMessage { manifest: manifest(), signatures: gov_signatures(&[0]) }.encode().unwrap()),
        (0x51, PolicyMessage { table: policy_table(), signatures: gov_signatures(&[0]) }.encode().unwrap()),
        (0x52, site_answer(false).encode().unwrap()),
        (0x53, WitnessWithdrawal { centre_id: 1, withdrawal: withdrawal(1) }.encode().unwrap()),
    ];
    assert_eq!(typed.len(), 19, "the nineteen types of the second table of 12.2");
    for (t, bytes) in &typed {
        assert_eq!(bytes[..6], hdr(*t)[..], "type {t:#04x}");
        assert_eq!(message_type(bytes), Ok(*t));
    }
    assert!(message_type(&hdr(0x4F)).is_err(), "0x4F is not assigned");
    assert_eq!(
        [ty::MANIFEST, ty::POLICY_TABLE, ty::SNAPSHOT, ty::SITE_RECORD, ty::ONLINE_KEY_CERT, ty::OPERATOR_GRANT, ty::WITHDRAWAL, ty::WITNESS_SIGNATURE, ty::WITNESS_SEAL, ty::PROOF],
        [0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49]
    );
    // each decoder refuses each of the others' messages, and its own under any other type
    type Decoder = Box<dyn Fn(&[u8]) -> bool>;
    fn dec<X: Wire + 'static>() -> Decoder {
        Box::new(|b| X::decode(b).is_ok())
    }
    let decoders: Vec<Decoder> = vec![
        dec::<Manifest>(), dec::<PolicyTable>(), dec::<Snapshot>(), dec::<SiteRecord>(), dec::<OnlineKeyCert>(), dec::<OperatorGrant>(), dec::<Withdrawal>(),
        dec::<WitnessSignature>(), dec::<WitnessSeal>(), dec::<Proof>(), dec::<SnapshotMessage>(), dec::<WitnessRequest>(), dec::<WitnessStart>(), dec::<SignedRecord>(),
        dec::<SiteRegistration>(), dec::<ManifestMessage>(), dec::<PolicyMessage>(), dec::<SiteAnswer>(), dec::<WitnessWithdrawal>(),
    ];
    for (i, decode) in decoders.iter().enumerate() {
        for (j, (_, bytes)) in typed.iter().enumerate() {
            assert_eq!(decode(bytes), i == j, "decoder {i} on message {j}");
        }
        for t in [0x01u8, 0x0F, 0x23, 0x3F, 0x4F, 0x54, 0xFF].into_iter().chain(typed.iter().map(|x| x.0)) {
            let mut m = typed[i].1.clone();
            if m[5] != t {
                m[5] = t;
                assert!(!decode(&m), "decoder {i} read its message under type {t:#04x}");
            }
        }
        for (at, v) in [(0, b'X'), (1, b'X'), (2, 7), (2, 9), (3, 1), (4, 2)] {
            let mut m = typed[i].1.clone();
            m[at] = v;
            assert!(!decode(&m), "decoder {i} read a header with byte {at} set to {v}");
        }
    }
    // 12.2: `SiteEntry`, `SealMore`, `Leaf`, `Leaves`, `ProofLeaf`, `ShownSnapshot` and
    // `GovSignatures` have no header and no type
    for bytes in [site_entry().encode().unwrap(), seal_more(0, 0).encode().unwrap(), Leaf::first().encode().unwrap(), leaves(0).encode().unwrap(), shown(9, 0, 0, 0).encode().unwrap()[292..].to_vec()] {
        assert_ne!(bytes[..2], *b"MC");
    }
    assert_eq!(shown(9, 0, 0, 0).encode().unwrap()[..6], hdr(0x42)[..], "a ShownSnapshot begins with the header of its Snapshot");
}

// ------------------------------------------------------------------ round trips and single changes

/// 12.1: a receiver rejects trailing bytes, and anything cut short.
#[test]
fn truncation_and_trailing_bytes_are_rejected() {
    for s in samples() {
        let mut longer = s.bytes.clone();
        longer.push(0);
        assert!((s.recode)(&longer).is_err(), "{}: a trailing byte was accepted", s.name);
        let cuts: Vec<usize> = if s.bytes.len() <= 400 {
            (0..s.bytes.len()).collect()
        } else {
            (0..200).chain((200..s.bytes.len() - 200).step_by(1_499)).chain(s.bytes.len() - 200..s.bytes.len()).collect()
        };
        for n in cuts {
            assert!((s.recode)(&s.bytes[..n]).is_err(), "{}: accepted when cut to {n} bytes", s.name);
        }
    }
}

/// Whatever a decoder accepts, it re-encodes to exactly the bytes it was given. So no two byte
/// strings decode to the same value, and no change to a byte goes unnoticed.
#[test]
fn every_accepted_change_is_canonical() {
    let (mut tried, mut refused) = (0u64, 0u64);
    for s in samples() {
        let positions: Vec<usize> = if s.bytes.len() <= 700 {
            (0..s.bytes.len()).collect()
        } else {
            (0..400).chain((400..s.bytes.len() - 100).step_by(1_997)).chain(s.bytes.len() - 100..s.bytes.len()).collect()
        };
        for i in positions {
            for v in [s.bytes[i] ^ 1, s.bytes[i] ^ 0x80, 0x00, 0xFF, s.bytes[i].wrapping_add(1)] {
                if v == s.bytes[i] {
                    continue;
                }
                let mut m = s.bytes.clone();
                m[i] = v;
                tried += 1;
                match (s.recode)(&m) {
                    Ok(again) => assert!(again == m, "{}: byte {i} set to {v:#04x} was accepted and changed", s.name),
                    Err(_) => refused += 1,
                }
            }
        }
    }
    println!("{tried} single-byte changes tried, {refused} refused, the rest read back exactly");
    assert!(tried > 40_000 && refused > 4_000);
}

// ------------------------------------------------------------------ 12.10: what a decoder refuses

/// 12.10: the six rules of the table under `Manifest`, and the two orders.
#[test]
fn a_manifest_is_held_to_its_six_rules() {
    let good = manifest();
    accepted(&good, "three keys, a threshold of two, three of four witnesses, two centres");

    // `threshold` is at least 1 and at most `gov_count`
    for (gov, threshold) in [(0usize, 0u8), (0, 1), (1, 0), (1, 1), (1, 2), (3, 0), (3, 1), (3, 3), (3, 4), (3, 255), (255, 255)] {
        let m = manifest_of(gov, threshold, 4, 3, 2);
        let fits = threshold >= 1 && threshold as usize <= gov;
        assert_eq!(m.encode().is_ok(), fits, "{gov} keys and a threshold of {threshold}");
        assert_eq!(Manifest::decode(&m.to_bytes_unchecked()).is_ok(), fits, "{gov} keys and a threshold of {threshold}");
    }
    // no two governance keys are equal
    for (i, j) in [(0, 1), (0, 2), (1, 2)] {
        let mut m = manifest();
        m.gov_keys[j] = m.gov_keys[i];
        refused(&m, "one governance key twice");
    }
    // no two witnesses have one `operator_id`, and no two have one `key`
    for (i, j) in [(0, 1), (0, 3), (2, 3)] {
        let mut m = manifest();
        m.witnesses[j].operator_id = m.witnesses[i].operator_id;
        refused(&m, "two witnesses of one operator");
        let mut m = manifest();
        m.witnesses[j].key = m.witnesses[i].key;
        refused(&m, "two witnesses with one key");
    }
    // no witness has the `operator_id` of a centre
    for (w, c) in [(0, 0), (3, 1), (1, 0)] {
        let mut m = manifest();
        m.witnesses[w].operator_id = m.centres[c].operator_id;
        refused(&m, "a witness run by a centre's operator");
        let mut m = manifest();
        m.centres[c].operator_id = m.witnesses[w].operator_id;
        refused(&m, "a centre run by a witness's operator");
    }
    // `quorum` is at most `witness_count`, and if `witness_count` is not zero,
    // `2 * quorum - witness_count` is at least 2
    for witnesses in 0..=7u16 {
        for quorum in 0..=9u8 {
            let fits = quorum as u16 <= witnesses && (witnesses == 0 || 2 * quorum as i32 - witnesses as i32 >= 2);
            let m = manifest_of(3, 2, witnesses, quorum, 2);
            assert_eq!(m.encode().is_ok(), fits, "{quorum} of {witnesses}");
            assert_eq!(Manifest::decode(&m.to_bytes_unchecked()).is_ok(), fits, "{quorum} of {witnesses}");
        }
    }
    // the table of 10.6
    refused(&manifest_of(3, 2, 4, 2, 2), "2 of 4");
    refused(&manifest_of(3, 2, 3, 2, 2), "2 of 3");
    for (quorum, witnesses) in [(3, 4), (4, 5), (3, 3), (4, 4), (2, 2)] {
        accepted(&manifest_of(3, 2, witnesses, quorum, 2), "a roster of 10.6");
    }
    // "A manifest with no witnesses has `quorum` zero"
    accepted(&manifest_of(3, 2, 0, 0, 2), "no witnesses and a quorum of zero");
    refused(&manifest_of(3, 2, 0, 1, 2), "no witnesses and a quorum of one");
    refused(&manifest_of(3, 2, 1, 1, 2), "one witness");
    // the largest roster: the difference is taken as a number, and does not wrap
    accepted(&manifest_of(3, 2, 255, 255, 2), "255 of 255");
    accepted(&manifest_of(3, 2, 255, 129, 2), "129 of 255");
    refused(&manifest_of(3, 2, 255, 128, 2), "128 of 255");
    refused(&manifest_of(3, 2, 200, 100, 2), "100 of 200");

    // witnesses are in strictly ascending order of `witness_id`, and centres of `centre_id`
    let mut m = manifest();
    m.witnesses.swap(1, 2);
    refused(&m, "witnesses out of order");
    let mut m = manifest();
    m.witnesses[3].witness_id = m.witnesses[2].witness_id;
    refused(&m, "one witness_id twice");
    let mut m = manifest();
    m.centres.swap(0, 1);
    refused(&m, "centres out of order");
    let mut m = manifest();
    m.centres[1].centre_id = m.centres[0].centre_id;
    refused(&m, "one centre_id twice");
    let mut m = manifest();
    (m.witnesses[0].witness_id, m.witnesses[3].witness_id, m.centres[0].centre_id, m.centres[1].centre_id) = (0, 0xFFFF, 0, 0xFFFF);
    accepted(&m, "the first and the last identifier");

    // a count that does not fit its byte has no encoding
    assert!(manifest_of(256, 1, 0, 0, 0).encode().is_err(), "256 governance keys");
    assert!(manifest_of(1, 1, 0, 0, 256).encode().is_err(), "256 centres");
}

/// What 12.10 leaves to processing in a manifest, or gives no rule for.
#[test]
fn what_a_manifest_may_hold() {
    // 12.1, fields that take any value: `version`, every time, and the `status` of a centre
    for (version, issued_at) in [(0u32, 0u64), (1, u64::MAX), (u32::MAX, 5)] {
        accepted(&Manifest { version, issued_at, ..manifest() }, "any version and any date");
    }
    // 12.10: "To a decoder `version`, `prev` and a centre's `status` take any value". So a
    // decoder reads a first manifest with a `prev` and a later one without.
    accepted(&Manifest { version: 1, ..manifest() }, "a first manifest that names one before it");
    accepted(&Manifest { version: 7, prev: Bytes([0; 64]), ..manifest() }, "a later manifest that names none");
    for status in [0u8, 1, 2, 3, 255] {
        let mut m = manifest();
        m.centres[0].status = status;
        accepted(&m, "any status");
    }
    // two centres of one operator are one operator (12.10), and nothing forbids one key twice
    let mut m = manifest();
    m.centres[1].operator_id = m.centres[0].operator_id;
    accepted(&m, "two centres of one operator");
    let mut m = manifest();
    m.centres[1].key = m.centres[0].key;
    accepted(&m, "two centres with one snapshot key");
    let mut m = manifest();
    m.witnesses[0].key = m.centres[0].key;
    accepted(&m, "a witness with a centre's key");
    let mut m = manifest();
    m.witnesses[0].key = m.gov_keys[0];
    accepted(&m, "a witness with a governance key");
    // 12.1: the 1 to 4 is of a `count` "in a structure of 12.3 to 12.7", and `centre_count`
    // may be zero
    accepted(&manifest_of(1, 1, 0, 0, 0), "no centres");
    accepted(&manifest_of(1, 1, 0, 0, 5), "five centres");
    accepted(&manifest_of(1, 1, 0, 0, 255), "255 centres");
}

/// 12.10: the two rules of a row of a `PolicyTable`, and the order of the rows.
#[test]
fn a_policy_table_is_held_to_its_rows() {
    let table = |rows: &[(u16, u64, u64)]| PolicyTable { rows: rows.iter().map(|r| PolicyRow { centre_id: r.0, start: r.1, end: r.2 }).collect(), ..policy_table() };
    let open = u64::MAX;
    // a row whose `end` is before its `start`
    refused(&table(&[(1, 100, 99)]), "a breach that ended before it began");
    accepted(&table(&[(1, 100, 100)]), "a breach of no length");
    refused(&table(&[(1, T, T - 1)]), "a breach that ended a second before it began");
    // a row whose `end` is neither 2^64 - 1 nor at most `issued_at`
    accepted(&table(&[(1, 100, T)]), "a breach that ended at the table's date");
    refused(&table(&[(1, 100, T + 1)]), "a breach that ends a second after the table's date");
    refused(&table(&[(1, 100, open - 1)]), "a breach that ends at 2^64 - 2");
    accepted(&table(&[(1, 100, open)]), "a breach that goes on");
    refused(&PolicyTable { issued_at: 0, ..table(&[(1, 0, 1)]) }, "a table of date zero and a breach that ended after it");
    accepted(&PolicyTable { issued_at: 0, ..table(&[(1, 0, 0), (1, 0, open)]) }, "a table of date zero");
    accepted(&PolicyTable { issued_at: open, ..table(&[(1, 0, open - 1), (1, 0, open)]) }, "a table of the last date");
    // only the end is held to the date: a table does not say when a breach will end
    accepted(&table(&[(1, T + 5, open)]), "a breach that begins after the table's date and goes on");
    refused(&table(&[(1, T + 5, T + 5)]), "a breach that begins and ends after the table's date");
    // the fault is found in any row
    refused(&table(&[(1, 5, 9), (2, 9, 8), (3, 1, 2)]), "the second row of three");
    refused(&table(&[(1, 5, 9), (2, 7, 8), (3, 1, T + 1)]), "the third row of three");

    // the rows are in strictly ascending order, each read as one string of 18 bytes: by
    // centre, then start, then end
    accepted(&table(&[(1, 5, 9), (1, 10, 20), (1, 10, open), (2, 0, 0), (0xFFFF, 0, 0)]), "ascending");
    refused(&table(&[(1, 5, 9), (1, 5, 9)]), "one row twice");
    refused(&table(&[(2, 5, 9), (1, 5, 9)]), "centres descending");
    refused(&table(&[(1, 6, 9), (1, 5, 9)]), "starts descending");
    refused(&table(&[(1, 5, 9), (1, 5, 8)]), "ends descending");
    refused(&table(&[(1, 5, 9), (2, 0, 0), (1, 10, 20)]), "a centre's breaches apart");
    accepted(&table(&[(1, 300, 400), (2, 100, 200)]), "a later centre with an earlier breach");
    // as strings of bytes: 0x0100 sorts above 0x00FF in a centre and in a time
    accepted(&table(&[(0x00FF, 5, 9), (0x0100, 5, 9)]), "centre 255 before centre 256");
    refused(&table(&[(0x0100, 5, 9), (0x00FF, 5, 9)]), "centre 256 before centre 255");
    accepted(&table(&[(1, 0x00FF, 0x1000), (1, 0x0100, 0x1000)]), "start 255 before start 256");
    refused(&table(&[(1, 0x0100, 0x1000), (1, 0x00FF, 0x1000)]), "start 256 before start 255");

    // 12.1, fields that take any value: `flags`, `kex_trusted`, the versions and the date.
    // The `count` of a `PolicyTable` may be zero, and has no limit below its field's.
    accepted(&PolicyTable { flags: 0xFF, kex_trusted: 0xFFFF, version: 0, manifest_version: 0, ..policy_table() }, "every bit, and version zero");
    accepted(&table(&[]), "no breach");
    accepted(&table(&(0..255u64).map(|i| (7u16, i, open)).collect::<Vec<_>>()), "255 breaches of one centre");
    assert!(table(&(0..256u64).map(|i| (7u16, i, open)).collect::<Vec<_>>()).encode().is_err(), "256 rows");
}

/// 12.10: "`seq` counts from 1. A decoder refuses zero." Everything else is processing.
#[test]
fn a_snapshot_has_a_number() {
    refused(&Snapshot { seq: 0, ..snapshot(1) }, "snapshot zero");
    accepted(&Snapshot { seq: 1, ..snapshot(1) }, "the first");
    accepted(&Snapshot { seq: u64::MAX, ..snapshot(1) }, "the last");
    // the chain, the times, and the manifest and table named are processing
    accepted(&snapshot(1), "a first snapshot that names one before it");
    accepted(&Snapshot { prev: Bytes([0; 64]), ..snapshot(9) }, "a later snapshot that names none");
    accepted(&Snapshot { n: 0, time: 0, manifest_version: 0, policy_version: 0, ..snapshot(9) }, "no leaves, no time, no manifest");
    accepted(&Snapshot { n: u32::MAX, time: u64::MAX, ..snapshot(9) }, "every leaf");
    // the snapshot inside a message is held to the same rule
    let zero = ShownSnapshot { snapshot: Snapshot { seq: 0, ..snapshot(1) }, ..shown(1, 0, 0, 0) };
    refused(&SnapshotMessage { shown: zero.clone() }, "snapshot zero in a SnapshotMessage");
    refused(&WitnessStart { centre_id: 1, seals: vec![], snapshots: vec![zero] }, "snapshot zero in a WitnessStart");
}

/// 12.10: a `SiteRecord`.
#[test]
fn a_site_record_is_held_to_its_name() {
    // "A decoder refuses a record whose `site_id` is not `H("MC1 site" || name)[0..16]`."
    let good = example_record();
    assert_eq!(to_hex(&good.site_id.0), "a3aeababe01aed258080ec840bac99cb");
    assert_eq!(good.site_id.0, kdf::site_id("example.com"));
    accepted(&good, "example.com");
    for bit in [0usize, 7, 64, 127] {
        let mut r = good.clone();
        r.site_id.0[bit / 8] ^= 1 << (bit % 8);
        refused(&r, "a site_id that is not the name's");
    }
    refused(&SiteRecord { name: Blob(b"example.org".to_vec()), ..good.clone() }, "the site_id of another name");
    refused(&SiteRecord { site_id: Bytes([0; 16]), ..good.clone() }, "a zero site_id");
    // the name is 1 to 255 bytes
    refused(&site_record(b"", vec![]), "no name");
    accepted(&site_record(b"a", vec![]), "a name of one byte");
    accepted(&site_record(&fill("long", 255), vec![]), "a name of 255 bytes");
    assert!(site_record(&fill("long", 256), vec![]).encode().is_err(), "a name of 256 bytes");
    // whether the name is canonical is the centre's to check (10.7): any bytes are read
    for name in [&b"EXAMPLE.com"[..], b"example.com.", b" ", b"\x00", b"\xFF\xFE", "ex\u{e4}mple.com".as_bytes()] {
        accepted(&site_record(name, vec![]), "a name that is not canonical");
    }
    // `sig_alg` is 1 in a `SiteRecord`
    for sig_alg in [0u8, 2, 3, 4, 255] {
        refused(&SiteRecord { sig_alg, ..good.clone() }, "an identity key of another algorithm");
    }
    // the count of certificates is 0 to 8, and the `cert_id` values strictly ascending
    for count in 0..=10u8 {
        let r = site_record(b"example.com", (1..=count).map(|i| Bytes([i; 16])).collect());
        assert_eq!(r.encode().is_ok(), count <= 8, "{count} certificates");
        assert_eq!(SiteRecord::decode(&r.to_bytes_unchecked()).is_ok(), count <= 8, "{count} certificates");
    }
    let ids = |v: &[u8]| site_record(b"example.com", v.iter().map(|i| Bytes([*i; 16])).collect());
    accepted(&ids(&[0, 1, 0xFF]), "ascending");
    refused(&ids(&[2, 1]), "descending");
    refused(&ids(&[1, 1]), "one cert_id twice");
    refused(&ids(&[1, 2, 3, 5, 4]), "out of order at the end");
    let (mut low, mut high) = ([0x10u8; 16], [0x10u8; 16]);
    (low[15], high[15]) = (1, 2);
    accepted(&site_record(b"example.com", vec![Bytes(low), Bytes(high)]), "two that differ in their last byte");
    refused(&site_record(b"example.com", vec![Bytes(high), Bytes(low)]), "the same two the other way round");
    // 12.1, fields that take any value: the five policy fields, `modes`, `carriers`, and
    // every time
    accepted(
        &SiteRecord { tolerance_f: 255, tolerance_t: 255, min_centres: 0, min_assurance: 255, max_age_days: 65_535, modes: 0xFF, carriers: 0xFF, grants_from: u64::MAX, issued_at: 0, version: 0, ..good.clone() },
        "a policy nothing can meet, every mode and carrier",
    );
    accepted(&SiteRecord { modes: 0, carriers: 0, ..good }, "no mode and no carrier");
}

/// 12.10: "A decoder checks the length, the header and `sig_alg`."
#[test]
fn certificates_grants_and_withdrawals() {
    // `sig_alg` is 2 or 3 in an `OnlineKeyCert`
    for sig_alg in 0..=5u8 {
        let c = cert("k", sig_alg);
        assert_eq!(c.encode().is_ok(), sig_alg == 2 || sig_alg == 3, "sig_alg {sig_alg}");
        assert_eq!(OnlineKeyCert::decode(&c.to_bytes_unchecked()).is_ok(), sig_alg == 2 || sig_alg == 3, "sig_alg {sig_alg}");
    }
    // a signature is 29,792 bytes, whatever the online key's algorithm: the identity key signs
    for len in [0usize, 7_856, 17_088, 29_791, 29_793] {
        refused(&OnlineKeyCert { signature: blob("s", len), ..cert("k", 3) }, "a certificate with a signature of another length");
        refused(&OnlineKeyCert { signature: blob("s", len), ..cert("k", 2) }, "a certificate with a signature of another length");
        refused(&OperatorGrant { signature: blob("s", len), ..grant() }, "a grant with a signature of another length");
        refused(&Withdrawal { signature: blob("s", len), ..withdrawal(1) }, "a withdrawal with a signature of another length");
        refused(&WitnessSignature { signature: blob("s", len), ..witness_signature(1) }, "a witness signature of another length");
        refused(&WitnessSeal { signature: blob("s", len), ..seal(0, 0) }, "a seal with a signature of another length");
    }
    // processing, and so read: a certificate that lives longer than 90 days, or runs
    // backwards; a grant that expired before it was issued; a withdrawal that names nothing
    accepted(&OnlineKeyCert { not_before: T, not_after: T + 91 * 86_400, ..cert("k", 3) }, "a certificate of 91 days");
    accepted(&OnlineKeyCert { not_before: T, not_after: T - 1, ..cert("k", 3) }, "a certificate that ends before it starts");
    accepted(&OnlineKeyCert { not_before: 0, not_after: u64::MAX, site_id: Bytes([0; 16]), ..cert("k", 3) }, "a certificate for ever, for site zero");
    accepted(&OperatorGrant { issued_at: T, not_after: 0, ..grant() }, "a grant that expired before it was issued");
    accepted(&OperatorGrant { centre_id: 0, account_id: Bytes([0; 16]), ..grant() }, "a grant for account zero at centre zero");
    accepted(&Withdrawal { pending: Bytes([0; 32]), pending_from: 0, ..withdrawal(1) }, "a withdrawal that names zero, and matches nothing");
    accepted(&WitnessSignature { witness_id: 0, ..witness_signature(1) }, "witness zero");
}

/// 12.10: a `SealMore` and the `WitnessSeal` around it.
#[test]
fn a_seal_names_a_site_once_and_an_objection_once() {
    accepted(&seal_more(4, 3), "four notices and three objections, in order");
    // the notices are in strictly ascending order of `site_id`
    let mut more = seal_more(4, 0);
    more.notices.swap(1, 2);
    refused(&more, "notices out of order");
    let mut more = seal_more(4, 0);
    more.notices[3].site_id = more.notices[2].site_id;
    refused(&more, "one site twice");
    let mut more = seal_more(4, 0);
    more.notices[3] = SealNotice { pending: b("another key"), pending_from: 5, since: 6, ..more.notices[2].clone() };
    refused(&more, "one site twice, with two announcements");
    let mut more = seal_more(2, 0);
    (more.notices[0].site_id, more.notices[1].site_id) = (Bytes([0; 16]), Bytes([0xFF; 16]));
    accepted(&more, "site zero and the last site");
    // 12.1, fields that take any value: `pending` and `pending_from`, every time, and what
    // the witness checked
    let mut more = seal_more(1, 0);
    more.notices[0] = SealNotice { pending: Bytes([0; 32]), pending_from: 0, since: 0, ..more.notices[0].clone() };
    accepted(&SealMore { checked_seq: 0, checked_hash: Bytes([0; 64]), ..more }, "a notice of nothing, by a witness that checked nothing");

    // the objections are in strictly ascending order, each read as one string of 29,918 bytes
    let mut more = seal_more(0, 3);
    more.objections.swap(0, 1);
    refused(&more, "objections out of order");
    let mut more = seal_more(0, 3);
    more.objections[2] = more.objections[1].clone();
    refused(&more, "one objection twice");
    // two objections for one site are two strings, and the order is of the whole string
    let (first, second) = (Withdrawal { pending_from: 5, ..withdrawal(1) }, Withdrawal { pending_from: 6, ..withdrawal(1) });
    accepted(&SealMore { objections: vec![first.clone(), second.clone()], ..seal_more(0, 0) }, "two objections of one site");
    refused(&SealMore { objections: vec![second.clone(), first.clone()], ..seal_more(0, 0) }, "the same two the other way round");
    let mut later = first.clone();
    *later.signature.0.last_mut().unwrap() ^= 1;
    let (low, high) = if first.signature.0 < later.signature.0 { (first, later) } else { (later, first) };
    accepted(&SealMore { objections: vec![low.clone(), high.clone()], ..seal_more(0, 0) }, "two that differ in the last byte of the signature");
    refused(&SealMore { objections: vec![high, low], ..seal_more(0, 0) }, "the same two the other way round");
    // 12.1: each `Withdrawal` of a `SealMore` is decoded by all of its own rules
    let good = seal_more(1, 2).encode().unwrap();
    let at = 76 + 64;
    assert_eq!(good[at..at + 6], hdr(0x46)[..]);
    for (i, v) in [(0, b'X'), (2, 7), (4, 2), (5, 0x44)] {
        for nth in 0..2 {
            let mut m = good.clone();
            m[at + nth * 29_918 + i] = v;
            assert!(SealMore::decode(&m).is_err(), "an objection with byte {i} of its header set to {v}");
        }
    }

    // 12.10: "`more` is one `SealMore`. A decoder refuses any other content, an empty `more`
    // included."
    let s = seal(1, 1);
    let good = s.encode().unwrap();
    let (prefix, more_len) = (6 + 2 + 2 + 8 + 64, 76 + 64 + 29_918);
    assert_eq!(good[prefix..prefix + 4], (more_len as u32).to_be_bytes());
    let with_more = |more: &[u8]| [&good[..prefix], &(more.len() as u32).to_be_bytes()[..], more, &good[prefix + 4 + more_len..]].concat();
    let more = &good[prefix + 4..prefix + 4 + more_len];
    assert_eq!(WitnessSeal::decode(&with_more(more)), Ok(s.clone()));
    assert!(WitnessSeal::decode(&with_more(&[])).is_err(), "an empty more");
    assert!(WitnessSeal::decode(&with_more(&more[..more_len - 1])).is_err(), "a SealMore cut short");
    assert!(WitnessSeal::decode(&with_more(&[more, &[0]].concat())).is_err(), "a SealMore and a byte");
    assert!(WitnessSeal::decode(&with_more(&[more, more].concat())).is_err(), "two of them");
    assert!(WitnessSeal::decode(&with_more(&fill("not a SealMore", 76))).is_err(), "76 bytes that are not one");
    assert_eq!(WitnessSeal::decode(&with_more(&seal_more(0, 0).encode().unwrap())).map(|x| x.more), Ok(seal_more(0, 0)));
    // the rules of the `SealMore` hold inside a seal
    let mut twice = s.clone();
    twice.more.notices = vec![notice(1), notice(1)];
    refused(&twice, "a seal that names one site twice");
    // 12.1, fields that take any value: `seq` in a `WitnessSeal`. A witness that signed nothing
    // seals zero.
    accepted(&WitnessSeal { seq: 0, head: Bytes([0; 64]), ..seal(0, 0) }, "a seal of a witness that signed nothing");
    accepted(&WitnessSeal { seq: 0, ..seal(0, 0) }, "a seal of snapshot zero with a head: a decoder does not compare them");
}

/// 12.10: a `SiteEntry` has no rule but its length.
#[test]
fn a_site_entry_is_174_bytes() {
    for bytes in [vec![0u8; 174], vec![0xFF; 174], fill("any", 174)] {
        let e = SiteEntry::decode(&bytes).unwrap();
        assert_eq!(e.encode().unwrap(), bytes);
    }
    for len in [0usize, 1, 173, 175, 348] {
        assert!(SiteEntry::decode(&fill("any", len)).is_err(), "{len} bytes");
    }
    // 12.1, fields that take any value: the `status` and the `method`
    for v in [0u8, 1, 2, 3, 255] {
        accepted(&SiteEntry { status: v, method: v, ..site_entry() }, "any status and any method");
    }
}

// ------------------------------------------------------------------ 12.11: what a decoder refuses

/// 12.11: "A decoder refuses a `Leaf` that is not a row of the table: a registry it does not
/// list, or a value of another length."
#[test]
fn a_leaf_is_a_row_of_the_table() {
    let entry = || Blob(site_entry().encode().unwrap());
    for registry in 0..=255u8 {
        for (key, key_name) in [([0u8; 16], "zero"), ([0xFF; 16], "all ones"), (b::<16>("site").0, "a site_id")] {
            for len in [0usize, 1, 173, 174, 175] {
                let leaf = Leaf { registry, key: Bytes(key), value: blob("value", len) };
                let fits = match registry {
                    0 => key == [0; 16] && len == 0,
                    1 => len == 174,
                    255 => key == [0xFF; 16] && len == 0,
                    _ => false,
                };
                let why = format!("registry {registry}, a key of {key_name}, a value of {len} bytes");
                assert_eq!(leaf.encode().is_ok(), fits, "{why}");
                assert_eq!(Leaf::decode(&leaf.to_bytes_unchecked()).is_ok(), fits, "{why}");
            }
        }
    }
    refused(&Leaf { registry: 2, key: b("introducer"), value: entry() }, "registry 2 is kept for introducers and refused until it is defined");
    // one bit of a key
    let mut first = Leaf::first();
    first.key.0[15] = 1;
    refused(&first, "a first leaf with one bit of a key");
    let mut last = Leaf::last();
    last.key.0[0] = 0xFE;
    refused(&last, "a last leaf with one bit of its key cleared");
    // 10.4: a leaf reads one way. One byte moved from the value to the key is not a leaf.
    let site = site_leaf(b("site"));
    let bytes = site.encode().unwrap();
    let moved = [&bytes[..17], &[0u8, 173][..], &bytes[19..]].concat();
    assert!(Leaf::decode(&moved).is_err(), "a value of 173 bytes and a byte left over");
    // the `SiteEntry` of a leaf has no rule but its length
    accepted(&Leaf { registry: 1, key: Bytes([0; 16]), value: Blob(vec![0; 174]) }, "site zero with an entry of zeros");
    accepted(&Leaf { registry: 1, key: Bytes([0xFF; 16]), value: Blob(vec![0xFF; 174]) }, "the last site_id");
}

/// 12.11: "Leaves are in strictly ascending order of `registry`, then `key`. The first is the
/// first leaf of the table and the last is the last, so `count` is at least 2. A decoder
/// refuses a `Leaves` that breaks any of this."
#[test]
fn leaves_are_in_order_between_the_two_fixed_leaves() {
    let site = |k: u8| site_leaf(Bytes([k; 16]));
    let (first, last) = (Leaf::first(), Leaf::last());
    accepted(&Leaves(vec![first.clone(), last.clone()]), "an empty registry");
    accepted(&Leaves(vec![first.clone(), site(0), site(1), site(0xFF), last.clone()]), "site zero and the last site between the two");
    refused(&Leaves(vec![]), "no leaves");
    refused(&Leaves(vec![first.clone()]), "the first leaf alone");
    refused(&Leaves(vec![last.clone()]), "the last leaf alone");
    refused(&Leaves(vec![site(1)]), "one site alone");
    refused(&Leaves(vec![site(1), last.clone()]), "no first leaf");
    refused(&Leaves(vec![first.clone(), site(1)]), "no last leaf");
    refused(&Leaves(vec![site(1), site(2), site(3)]), "sites alone");
    refused(&Leaves(vec![last.clone(), first.clone()]), "the two the wrong way round");
    refused(&Leaves(vec![first.clone(), first.clone(), last.clone()]), "the first leaf twice");
    refused(&Leaves(vec![first.clone(), last.clone(), last.clone()]), "the last leaf twice");
    refused(&Leaves(vec![first.clone(), site(2), site(1), last.clone()]), "sites out of order");
    refused(&Leaves(vec![first.clone(), site(1), site(1), last.clone()]), "one site twice");
    refused(&Leaves(vec![first.clone(), site(1), last.clone(), site(2), last.clone()]), "a site after the last leaf");
    refused(&Leaves(vec![first.clone(), site(1), first.clone(), site(2), last.clone()]), "the first leaf in the middle");
    // one site twice with two entries: the key decides, and not the value
    let mut other = site(1);
    other.value.0[0] = 2;
    refused(&Leaves(vec![first.clone(), site(1), other, last.clone()]), "one site with two entries");
    // the order is of the whole key
    let (mut low, mut high) = (site(7), site(7));
    (low.key.0[15], high.key.0[15]) = (1, 2);
    accepted(&Leaves(vec![first.clone(), low.clone(), high.clone(), last.clone()]), "two keys that differ in their last byte");
    refused(&Leaves(vec![first.clone(), high, low, last.clone()]), "the same two the other way round");
    // each leaf is held to the rules of `Leaf`
    refused(&Leaves(vec![first.clone(), Leaf { registry: 2, key: b("k"), value: Blob(vec![0; 174]) }, last.clone()]), "a leaf of registry 2");
    refused(&Leaves(vec![first.clone(), Leaf { registry: 1, key: b("k"), value: Blob(vec![0; 173]) }, last.clone()]), "an entry of 173 bytes");
    // the count is the number of leaves that follow
    let good = leaves(2).encode().unwrap();
    for count in [0u32, 1, 2, 3, 5, u32::MAX] {
        let mut m = good.clone();
        m[..4].copy_from_slice(&count.to_be_bytes());
        assert!(Leaves::decode(&m).is_err(), "four leaves under a count of {count}");
    }
}

/// 12.11: a `Proof`, and what its decoder leaves to whoever holds the snapshot.
#[test]
fn a_proof_is_one_leaf_or_two() {
    let all = leaves(6);
    let leaf = |i: u32| all.proof_leaf(i).unwrap();
    accepted(&Proof { leaves: vec![leaf(3)] }, "a key present");
    accepted(&Proof { leaves: vec![leaf(3), leaf(4)] }, "a key absent");
    refused(&Proof { leaves: vec![] }, "no leaf");
    refused(&Proof { leaves: vec![leaf(1), leaf(2), leaf(3)] }, "three leaves");
    // `depth` is 0 to 32
    for depth in [0usize, 1, 31, 32, 33, 34, 255] {
        let p = ProofLeaf { siblings: (0..depth).map(|i| b(&format!("sibling {i}"))).collect(), ..leaf(3) };
        assert_eq!(p.encode().is_ok(), depth <= 32, "a path of {depth} hashes");
        assert_eq!(ProofLeaf::decode(&p.to_bytes_unchecked()).is_ok(), depth <= 32, "a path of {depth} hashes");
        let p = Proof { leaves: vec![leaf(2), p] };
        assert_eq!(p.encode().is_ok(), depth <= 32, "a path of {depth} hashes, in a proof");
        assert_eq!(Proof::decode(&p.to_bytes_unchecked()).is_ok(), depth <= 32, "a path of {depth} hashes, in a proof");
    }
    assert!(ProofLeaf { siblings: (0..256).map(|i| b(&format!("sibling {i}"))).collect(), ..leaf(3) }.encode().is_err(), "256 hashes");
    // "A decoder applies the rules of `Leaf` to each leaf."
    for nth in 0..2 {
        let mut p = Proof { leaves: vec![leaf(3), leaf(4)] };
        p.leaves[nth].leaf.registry = 2;
        refused(&p, "a proof with a leaf of registry 2");
        let mut p = Proof { leaves: vec![leaf(3), leaf(4)] };
        p.leaves[nth].leaf.value.0.pop();
        refused(&p, "a proof with an entry of 173 bytes");
        let mut p = Proof { leaves: vec![leaf(0), leaf(7)] };
        p.leaves[nth].leaf.key.0[3] ^= 1;
        refused(&p, "a proof with a fixed leaf under another key");
    }
    // "It has no snapshot, so it does not check a path, that two leaves are neighbours, or
    // that they lie either side of anything."
    accepted(&Proof { leaves: vec![leaf(1), leaf(5)] }, "two leaves that are not neighbours");
    accepted(&Proof { leaves: vec![leaf(4), leaf(3)] }, "two leaves the wrong way round");
    accepted(&Proof { leaves: vec![leaf(3), leaf(3)] }, "one leaf twice");
    accepted(&Proof { leaves: vec![ProofLeaf { index: u32::MAX, ..leaf(3) }] }, "an index no tree has");
    accepted(&Proof { leaves: vec![ProofLeaf { siblings: vec![], ..leaf(3) }] }, "a path that reaches no root");
    accepted(&Proof { leaves: vec![ProofLeaf { siblings: vec![Bytes([0; 64]); 32], ..leaf(3) }] }, "a path of 32 zero hashes");
    // and whoever holds the snapshot refuses each of those
    let n = all.0.len() as u32;
    let root = all.root().unwrap();
    assert_eq!(leaf(3).root(n), Ok(root));
    assert!(matches!(ProofLeaf { index: u32::MAX, ..leaf(3) }.root(n), Err(Error::Tree(_))));
    assert!(matches!(ProofLeaf { siblings: vec![], ..leaf(3) }.root(n), Err(Error::Tree(_))));
    assert_ne!(ProofLeaf { index: 2, ..leaf(3) }.root(n), Ok(root));
}

/// 12.11: a snapshot as it is shown.
#[test]
fn a_shown_snapshot_says_what_it_carries() {
    // in `flags`, every bit but 0 and 1 is zero
    for flags in 0..=255u8 {
        let x = ShownSnapshot { flags, ..shown(9, flags & 3, 1, 1) };
        assert_eq!(x.encode().is_ok(), flags < 4, "flags {flags:#04x}");
        assert_eq!(ShownSnapshot::decode(&x.to_bytes_unchecked()).is_ok(), flags < 4, "flags {flags:#04x}");
    }
    // the centre's signature is present exactly when bit 0 is set, and the leaves exactly when
    // bit 1 is
    for flags in 0..4u8 {
        for carried in 0..4u8 {
            let x = ShownSnapshot { flags, ..shown(9, carried, 2, 1) };
            let why = format!("flags {flags} over what flags {carried} would carry");
            assert_eq!(x.encode().is_ok(), flags == carried, "{why}");
            assert_eq!(ShownSnapshot::decode(&x.to_bytes_unchecked()).is_ok(), flags == carried, "{why}");
            assert_eq!(SnapshotMessage { shown: x.clone() }.encode().is_ok(), flags == carried, "{why}, in a message");
        }
    }
    // the centre's signature is 29,792 bytes
    for len in [0usize, 29_791, 29_793] {
        refused(&ShownSnapshot { signature: Some(blob("s", len)), ..shown(9, 1, 0, 0) }, "a centre's signature of another length");
    }
    // the witness signatures are in strictly ascending order of `witness_id`
    let with = |ids: &[u16]| ShownSnapshot { witness_signatures: ids.iter().map(|i| witness_signature(*i)).collect(), ..shown(9, 1, 0, 0) };
    accepted(&with(&[]), "no witness");
    accepted(&with(&[0, 1, 0xFFFF]), "ascending");
    accepted(&with(&[0x00FF, 0x0100]), "255 before 256");
    refused(&with(&[2, 1]), "descending");
    refused(&with(&[0x0100, 0x00FF]), "256 before 255");
    refused(&with(&[1, 2, 2]), "one witness twice");
    // one witness twice with two signatures: the identifier decides
    let mut twice = with(&[1, 1]);
    twice.witness_signatures[1].signature = sig("another");
    refused(&twice, "one witness twice, with two signatures");
    // 12.1: the `Snapshot` and each `WitnessSignature` are decoded by all of their own rules,
    // and so are the leaves
    let good = shown(9, 3, 2, 1).encode().unwrap();
    for (at, what) in [(0, "the snapshot"), (292 + 1 + SIG + 1, "the first witness signature"), (292 + 1 + SIG + 1 + 29_800, "the second witness signature")] {
        assert_eq!(good[at..at + 2], *b"MC", "{what} is at {at}");
        for (i, v) in [(0, b'X'), (2, 7), (4, 2), (5, 0x0F)] {
            let mut m = good.clone();
            m[at + i] = v;
            assert!(ShownSnapshot::decode(&m).is_err(), "{what} with byte {i} of its header set to {v}");
        }
    }
    let mut x = shown(9, 3, 2, 3);
    x.leaves.as_mut().unwrap().0.swap(1, 2);
    refused(&x, "leaves out of order");
    let mut x = shown(9, 3, 2, 3);
    x.leaves.as_mut().unwrap().0.pop();
    refused(&x, "leaves without the last leaf");
    // That the leaves number `n` and make `root` is checked by whoever holds the snapshot
    // (12.11), and not by a decoder
    let mut x = shown(9, 3, 2, 3);
    (x.snapshot.n, x.snapshot.root) = (99, b("another root"));
    accepted(&x, "leaves that do not make the root");
}

/// 12.11: a `WitnessRequest` and a `WitnessStart`.
#[test]
fn a_witness_request_ends_with_the_snapshot_it_is_about() {
    let request = |ask: u8, flags: &[u8]| WitnessRequest { ask, snapshots: flags.iter().enumerate().map(|(i, f)| shown(5 + i as u64, *f, 0, 1)).collect() };
    // `ask` is 1 or 2
    for ask in 0..=4u8 {
        let x = request(ask, &[3]);
        assert_eq!(x.encode().is_ok(), ask == 1 || ask == 2, "ask {ask}");
        assert_eq!(WitnessRequest::decode(&x.to_bytes_unchecked()).is_ok(), ask == 1 || ask == 2, "ask {ask}");
    }
    refused(&request(255, &[3]), "ask 255");
    // the count is at least 1
    refused(&request(1, &[]), "no snapshot");
    refused(&request(2, &[]), "no snapshot");
    assert!(WitnessRequest::decode(&[hdr(0x4B), vec![1, 0, 0]].concat()).is_err(), "a count of zero and nothing after");
    // "a decoder refuses a request whose last snapshot lacks either flag"
    for last in 0..4u8 {
        for ask in 1..=2u8 {
            for before in [&[][..], &[0], &[3], &[1, 2], &[3, 3, 0]] {
                let flags = [before, &[last]].concat();
                let x = request(ask, &flags);
                assert_eq!(x.encode().is_ok(), last == 3, "ask {ask}, flags {flags:?}");
                assert_eq!(WitnessRequest::decode(&x.to_bytes_unchecked()).is_ok(), last == 3, "ask {ask}, flags {flags:?}");
            }
        }
    }
    // each snapshot is held to its own rules
    let mut x = request(1, &[3, 3]);
    x.snapshots[0].flags = 4;
    refused(&x, "a snapshot before the last with flags 4");
    let mut x = request(1, &[3, 3]);
    x.snapshots[0].snapshot.seq = 0;
    refused(&x, "a snapshot before the last numbered zero");
    // 12.11: "A decoder does not compare the `seq` values, and asks nothing of the snapshots
    // before the last: the witness checks the chain"
    let mut x = request(1, &[2, 2, 3]);
    (x.snapshots[0].snapshot.seq, x.snapshots[1].snapshot.seq, x.snapshots[2].snapshot.seq) = (9, 8, 7);
    accepted(&x, "snapshots in descending order of seq");
    (x.snapshots[0].snapshot.seq, x.snapshots[1].snapshot.seq, x.snapshots[2].snapshot.seq) = (7, 7, 7);
    accepted(&x, "one seq three times");
    x.snapshots[1].snapshot.centre_id = 2;
    accepted(&x, "snapshots of two centres");

    // a `WitnessStart`: any number of seals and of snapshots, none included, and each seal is
    // opaque to the decoder of the message
    let start = |seals: Vec<Blob>, flags: &[u8]| WitnessStart { centre_id: 1, seals, snapshots: flags.iter().map(|f| shown(9, *f, 0, 1)).collect() };
    accepted(&start(vec![], &[]), "nothing");
    accepted(&start(vec![], &[0, 1, 2, 3]), "snapshots with any flags, the last included");
    let good_seal = Blob(seal(1, 0).encode().unwrap());
    let mut bad_seal = good_seal.clone();
    bad_seal.0[0] = b'X';
    accepted(&start(vec![good_seal.clone(), bad_seal.clone(), Blob(vec![]), blob("noise", 500), good_seal.clone()], &[2]), "a good seal, a bad one, an empty one, noise, and the first again");
    assert!(WitnessSeal::decode(&good_seal.0).is_ok() && WitnessSeal::decode(&bad_seal.0).is_err() && WitnessSeal::decode(&[]).is_err(), "the witness decodes each, and sets aside one that fails");
    accepted(&start((0..255).map(|i| blob(&format!("seal {i}"), 3)).collect(), &[]), "255 seals");
    assert!(start((0..256).map(|i| blob(&format!("seal {i}"), 3)).collect(), &[]).encode().is_err(), "256 seals");
    // the snapshots are not opaque
    let mut x = start(vec![], &[2, 2]);
    x.snapshots[1].leaves.as_mut().unwrap().0.remove(0);
    refused(&x, "a start whose snapshot has leaves without the first leaf");
    let mut x = start(vec![], &[1]);
    x.snapshots[0].witness_signatures = vec![witness_signature(2), witness_signature(1)];
    refused(&x, "a start whose snapshot has witness signatures out of order");
}

/// 12.11: `GovSignatures`, and the two messages that carry them.
#[test]
fn governance_signatures_are_in_order_of_key() {
    accepted(&gov_signatures(&[0]), "one");
    accepted(&gov_signatures(&[0, 1, 2, 254, 255]), "ascending");
    refused(&gov_signatures(&[]), "none");
    refused(&gov_signatures(&[1, 0]), "descending");
    refused(&gov_signatures(&[0, 2, 1]), "out of order at the end");
    refused(&gov_signatures(&[3, 3]), "one key twice");
    let mut twice = gov_signatures(&[3, 3]);
    twice.0[1].signature = sig("another");
    refused(&twice, "one key twice, with two signatures");
    let mut short = gov_signatures(&[0, 1]);
    short.0[0].signature.0.pop();
    refused(&short, "a signature of 29,791 bytes");
    accepted(&GovSignatures((0..=254).map(|i| GovSignature { key_index: i, signature: Blob(vec![i; SIG]) }).collect()), "255 signatures");
    assert!(GovSignatures((0..=255).map(|i| GovSignature { key_index: i, signature: Blob(vec![i; SIG]) }).collect()).encode().is_err(), "256 signatures");

    // in a message: the same rules, and those of the manifest or the table inside
    let message = |m: Manifest, indexes: &[u8]| ManifestMessage { manifest: m, signatures: gov_signatures(indexes) };
    accepted(&message(manifest(), &[0, 2]), "a manifest with two signatures");
    // `key_index` names a key of the manifest before, which the decoder does not hold
    accepted(&message(manifest(), &[7, 200]), "signatures by keys the manifest inside does not have");
    refused(&message(manifest(), &[]), "a manifest with no signature");
    refused(&message(manifest(), &[2, 0]), "a manifest with its signatures out of order");
    refused(&message(manifest_of(3, 4, 4, 3, 2), &[0]), "a manifest whose threshold is over its keys");
    refused(&message(manifest_of(3, 2, 4, 2, 2), &[0]), "a manifest with a quorum of 2 of 4");
    let policy = |t: PolicyTable, indexes: &[u8]| PolicyMessage { table: t, signatures: gov_signatures(indexes) };
    accepted(&policy(policy_table(), &[1]), "a table with one signature");
    refused(&policy(policy_table(), &[]), "a table with no signature");
    refused(&policy(policy_table(), &[1, 1]), "a table with one key twice");
    let mut t = policy_table();
    t.rows.swap(0, 1);
    refused(&policy(t, &[1]), "a table with its rows out of order");
    let mut t = policy_table();
    t.rows[2].end = T + 1;
    refused(&policy(t, &[1]), "a table that says when a breach will end");

    // the length before the manifest and the table is that of the whole of it and no more
    let good = message(manifest(), &[0, 2]).encode().unwrap();
    assert_eq!(good[6..10], 689u32.to_be_bytes());
    for len in [0u32, 688, 690, 700] {
        let mut m = good.clone();
        m[6..10].copy_from_slice(&len.to_be_bytes());
        assert!(ManifestMessage::decode(&m).is_err(), "a manifest under a length of {len}");
    }
    let padded = [&good[..6], &690u32.to_be_bytes()[..], &good[10..699], &[0], &good[699..]].concat();
    assert!(ManifestMessage::decode(&padded).is_err(), "a manifest and a byte, under the length of both");
    let good = policy(policy_table(), &[1]).encode().unwrap();
    assert_eq!(good[6..8], 80u16.to_be_bytes());
    let padded = [&good[..6], &81u16.to_be_bytes()[..], &good[8..88], &[0], &good[88..]].concat();
    assert!(PolicyMessage::decode(&padded).is_err(), "a table and a byte, under the length of both");
}

/// 12.11: a `SignedRecord`, a `SiteRegistration`, a `SiteAnswer` and a `WitnessWithdrawal`.
#[test]
fn a_signed_record_and_what_carries_it() {
    // the count of certificates is 0 to 8
    for count in 0..=10usize {
        let x = signed_record((0..count).map(|i| cert(&format!("key {i}"), 3)).collect());
        assert_eq!(x.encode().is_ok(), count <= 8, "{count} certificates");
        assert_eq!(SignedRecord::decode(&x.to_bytes_unchecked()).is_ok(), count <= 8, "{count} certificates");
    }
    refused(&SignedRecord { signature: blob("s", SIG - 1), ..signed_record(vec![]) }, "a record's signature of 29,791 bytes");
    // the record and each certificate keep their own rules
    refused(&SignedRecord { record: SiteRecord { sig_alg: 2, ..example_record() }, ..signed_record(vec![]) }, "a record under an identity key of sig_alg 2");
    refused(&SignedRecord { record: SiteRecord { site_id: b("another"), ..example_record() }, ..signed_record(vec![]) }, "a record whose site_id is not its name's");
    refused(&signed_record(vec![cert("k", 3), cert("k", 1)]), "a certificate for an online key of sig_alg 1");
    // "A certificate the record does not list is ignored", which is processing.
    // 12.11: "The certificates are in any order, and one may be carried twice."
    let (one, two) = (cert("one", 3), cert("two", 2));
    accepted(&signed_record(vec![one.clone(), two.clone()]), "two certificates the record does not list");
    accepted(&signed_record(vec![two.clone(), one.clone()]), "the same two the other way round");
    accepted(&signed_record(vec![one.clone(), one.clone()]), "one certificate twice");
    accepted(&SignedRecord { record: site_record(b"example.com", vec![]), ..signed_record(vec![one.clone()]) }, "a certificate beside a record that lists none");
    accepted(&signed_record(vec![OnlineKeyCert { site_id: b("another site"), ..one.clone() }]), "a certificate for another site");
    // the length before the record is that of the whole of it and no more
    let good = signed_record(vec![one.clone()]).encode().unwrap();
    assert_eq!(good[6..8], 144u16.to_be_bytes());
    for len in [0u16, 143, 145] {
        let mut m = good.clone();
        m[6..8].copy_from_slice(&len.to_be_bytes());
        assert!(SignedRecord::decode(&m).is_err(), "a record under a length of {len}");
    }
    let padded = [&good[..6], &145u16.to_be_bytes()[..], &good[8..152], &[0], &good[152..]].concat();
    assert!(SignedRecord::decode(&padded).is_err(), "a record and a byte, under the length of both");

    // a `SiteRegistration`: `purpose` is 1 or 2, and with `purpose` 2 the `SignedRecord` has
    // a certificate count of zero
    for purpose in 0..=4u8 {
        for certs in 0..=2usize {
            let x = SiteRegistration { purpose, signed: signed_record((0..certs).map(|i| cert(&format!("key {i}"), 3)).collect()) };
            let fits = purpose == 1 || (purpose == 2 && certs == 0);
            assert_eq!(x.encode().is_ok(), fits, "purpose {purpose} with {certs} certificates");
            assert_eq!(SiteRegistration::decode(&x.to_bytes_unchecked()).is_ok(), fits, "purpose {purpose} with {certs} certificates");
        }
    }
    refused(&SiteRegistration { purpose: 255, signed: signed_record(vec![]) }, "purpose 255");
    // the count is of the certificates carried. The record inside lists one, and may.
    assert_eq!(example_record().cert_ids.len(), 1);
    accepted(&SiteRegistration { purpose: 2, signed: signed_record(vec![]) }, "an announcement whose record lists a certificate and carries none");
    refused(&SiteRegistration { purpose: 1, signed: SignedRecord { record: SiteRecord { sig_alg: 3, ..example_record() }, ..signed_record(vec![]) } }, "a registration of a record with sig_alg 3");

    // a `SiteAnswer`: `present` is 0 or 1, and a `SignedRecord` is present exactly when it is 1
    for present in 0..=3u8 {
        for carried in [false, true] {
            let x = SiteAnswer { present, ..site_answer(carried) };
            let fits = present == carried as u8;
            assert_eq!(x.encode().is_ok(), fits, "present {present}, a record carried: {carried}");
            assert_eq!(SiteAnswer::decode(&x.to_bytes_unchecked()).is_ok(), fits, "present {present}, a record carried: {carried}");
        }
    }
    // 12.1, fields that take any value: `seq` in a `SiteAnswer`
    accepted(&SiteAnswer { seq: 0, centre_id: 0, ..site_answer(true) }, "an answer under snapshot zero");
    // the record and the proof keep their own rules
    refused(&SiteAnswer { proof: Proof { leaves: vec![] }, ..site_answer(false) }, "an answer with a proof of no leaf");
    let mut x = site_answer(true);
    x.signed.as_mut().unwrap().certificates[0].sig_alg = 1;
    refused(&x, "an answer whose certificate is for a key of sig_alg 1");
    let mut x = site_answer(false);
    x.proof.leaves[0].leaf.registry = 2;
    refused(&x, "an answer whose proof shows a leaf of registry 2");
    // a decoder does not compare the record with the leaf of the proof: 10.8 does
    let mut x = site_answer(true);
    x.proof.leaves[0].leaf.key = b("another site");
    accepted(&x, "an answer whose proof is of another site's entry");

    // a `WitnessWithdrawal`
    accepted(&WitnessWithdrawal { centre_id: 0xFFFF, withdrawal: withdrawal(1) }, "a withdrawal on its way to a witness");
    refused(&WitnessWithdrawal { centre_id: 1, withdrawal: Withdrawal { signature: blob("s", 17_088), ..withdrawal(1) } }, "a withdrawal with a short signature");
}

/// 12.1: in layer 5 a structure inside another is decoded by all of its own rules, its header
/// included. Each place the sentence lists, with a fault in the header of the inner structure.
#[test]
fn a_structure_inside_another_keeps_its_own_rules() {
    fn header_faults(name: &str, good: &[u8], at: usize, decode: &dyn Fn(&[u8]) -> bool) {
        assert!(decode(good), "{name}: the sample is accepted");
        assert_eq!(good[at..at + 2], *b"MC", "{name}: the inner header is at {at}");
        for (i, v, why) in [(0, b'X', "magic"), (2, 7, "the version of Draft 0.7"), (4, 2, "another suite"), (5, 0x0F, "the type of a refusal"), (5, 0x4F, "a type not assigned")] {
            let mut m = good.to_vec();
            m[at + i] = v;
            assert!(!decode(&m), "{name}: {why} in the inner header");
        }
    }
    // the `Snapshot` and each `WitnessSignature` of a `ShownSnapshot`
    let message = SnapshotMessage { shown: shown(9, 1, 2, 0) }.encode().unwrap();
    header_faults("the snapshot of a SnapshotMessage", &message, 6, &|b| SnapshotMessage::decode(b).is_ok());
    header_faults("a witness signature of a SnapshotMessage", &message, 6 + 292 + 1 + SIG + 1, &|b| SnapshotMessage::decode(b).is_ok());
    header_faults("the second witness signature", &message, 6 + 292 + 1 + SIG + 1 + 29_800, &|b| SnapshotMessage::decode(b).is_ok());
    let request = WitnessRequest { ask: 1, snapshots: vec![shown(8, 0, 0, 0), shown(9, 3, 1, 0)] }.encode().unwrap();
    header_faults("the first snapshot of a WitnessRequest", &request, 9, &|b| WitnessRequest::decode(b).is_ok());
    header_faults("the last snapshot of a WitnessRequest", &request, 9 + 294, &|b| WitnessRequest::decode(b).is_ok());
    let start = WitnessStart { centre_id: 1, seals: vec![blob("seal", 10)], snapshots: vec![shown(9, 0, 1, 0)] }.encode().unwrap();
    header_faults("the snapshot of a WitnessStart", &start, 6 + 2 + 1 + 14 + 2, &|b| WitnessStart::decode(b).is_ok());
    header_faults("the witness signature of a WitnessStart", &start, 6 + 2 + 1 + 14 + 2 + 294, &|b| WitnessStart::decode(b).is_ok());
    // each `Withdrawal` of a `SealMore`
    let s = seal(1, 2).encode().unwrap();
    let at = 6 + 2 + 2 + 8 + 64 + 4 + 76 + 64;
    header_faults("the first objection of a seal", &s, at, &|b| WitnessSeal::decode(b).is_ok());
    header_faults("the second objection of a seal", &s, at + 29_918, &|b| WitnessSeal::decode(b).is_ok());
    // the `SiteRecord` and each `OnlineKeyCert` of a `SignedRecord`
    let signed = signed_record(vec![cert("one", 3), cert("two", 2)]).encode().unwrap();
    header_faults("the record of a SignedRecord", &signed, 8, &|b| SignedRecord::decode(b).is_ok());
    header_faults("the first certificate of a SignedRecord", &signed, 8 + 144 + SIG + 1, &|b| SignedRecord::decode(b).is_ok());
    header_faults("the second certificate of a SignedRecord", &signed, 8 + 144 + SIG + 1 + 29_863, &|b| SignedRecord::decode(b).is_ok());
    // the `SignedRecord` of a `SiteRegistration` and of a `SiteAnswer`, and what is inside it
    let registration = SiteRegistration { purpose: 1, signed: signed_record(vec![cert("one", 3)]) }.encode().unwrap();
    header_faults("the SignedRecord of a SiteRegistration", &registration, 7, &|b| SiteRegistration::decode(b).is_ok());
    header_faults("the record of the SignedRecord of a SiteRegistration", &registration, 7 + 8, &|b| SiteRegistration::decode(b).is_ok());
    header_faults("the certificate of the SignedRecord of a SiteRegistration", &registration, 7 + 8 + 144 + SIG + 1, &|b| SiteRegistration::decode(b).is_ok());
    let answer = site_answer(true).encode().unwrap();
    header_faults("the SignedRecord of a SiteAnswer", &answer, 17, &|b| SiteAnswer::decode(b).is_ok());
    header_faults("the record of the SignedRecord of a SiteAnswer", &answer, 17 + 8, &|b| SiteAnswer::decode(b).is_ok());
    // the `Proof` of a `SiteAnswer`
    header_faults("the Proof of a SiteAnswer, after a record", &answer, 17 + 8 + 144 + SIG + 1 + 29_863, &|b| SiteAnswer::decode(b).is_ok());
    header_faults("the Proof of a SiteAnswer, alone", &site_answer(false).encode().unwrap(), 17, &|b| SiteAnswer::decode(b).is_ok());
    // the `Manifest` of a `ManifestMessage`, the `PolicyTable` of a `PolicyMessage`
    let message = ManifestMessage { manifest: manifest(), signatures: gov_signatures(&[0]) }.encode().unwrap();
    header_faults("the Manifest of a ManifestMessage", &message, 10, &|b| ManifestMessage::decode(b).is_ok());
    let message = PolicyMessage { table: policy_table(), signatures: gov_signatures(&[0]) }.encode().unwrap();
    header_faults("the PolicyTable of a PolicyMessage", &message, 8, &|b| PolicyMessage::decode(b).is_ok());
    // the `Withdrawal` of a `WitnessWithdrawal`
    let w = WitnessWithdrawal { centre_id: 1, withdrawal: withdrawal(1) }.encode().unwrap();
    header_faults("the Withdrawal of a WitnessWithdrawal", &w, 8, &|b| WitnessWithdrawal::decode(b).is_ok());
    // the `OperatorGrant` that is the payload of request type 9, in a payload and in a whole body
    let request = Request::PresentGrant(Box::new(grant()));
    header_faults("the OperatorGrant of request type 9", &request.to_payload().unwrap(), 0, &|b| Request::from_payload(9, b).is_ok());
    header_faults("the OperatorGrant of request type 9, in a whole body", &request.to_body().unwrap(), 5, &|b| Request::from_body(b).is_ok());
    assert_eq!(Request::from_body(&request.to_body().unwrap()), Ok(request));
}

// ------------------------------------------------------------------ 12.6: fetches of layer 5

/// 12.6: fetch kinds 2 to 6 return layer 5 structures as their `data`. The decoder of the
/// response does not look inside. Whoever asked reads it by the `kind` it asked for, and
/// applies every rule of the structure it finds.
#[test]
fn what_a_fetch_returns() {
    let fetched = [
        (2u8, Fetched::OnlineKeyCert(Box::new(cert("online key", 3)))),
        (3, Fetched::SiteAnswer(Box::new(site_answer(true)))),
        (4, Fetched::Policy(Box::new(PolicyMessage { table: policy_table(), signatures: gov_signatures(&[0, 1]) }))),
        (5, Fetched::Snapshot(Box::new(SnapshotMessage { shown: shown(9, 1, 4, 0) }))),
        (6, Fetched::Manifest(Box::new(ManifestMessage { manifest: manifest(), signatures: gov_signatures(&[0, 2]) }))),
    ];
    let sizes = [29_863, 0, 0, 149_292, 60_286];
    for ((kind, x), size) in fetched.iter().zip(sizes) {
        let data = x.to_bytes_unchecked();
        if size != 0 {
            assert_eq!(data.len(), size, "kind {kind}");
        }
        assert_eq!(data[..5], hdr(0)[..5], "kind {kind}: the structure is whole, under its own header");
        assert_eq!(&Fetched::read(*kind, &data).unwrap(), x, "kind {kind}");
        // through the channel: `data bytes<u32>` in a response body, read with `req_type` 8
        let payload = Response::Fetch { data: Blob(data.clone()) }.to_payload(8).unwrap();
        assert_eq!(payload.len(), 4 + data.len());
        let body = ResponseBody { status: 0, claim: LegClaim { level: 1, lineages: 1, kex_alts: 0 }, notices: vec![], payload: Blob(payload) }.encode().unwrap();
        let (_, read) = Response::from_body(8, &body).unwrap();
        let Some(Response::Fetch { data: got }) = read else { panic!("not a fetch response") };
        assert_eq!(&Fetched::read(*kind, &got.0).unwrap(), x, "kind {kind}, through a body");
        // read as any other kind, it is refused
        for other in 1..=6u8 {
            assert_eq!(Fetched::read(other, &data).is_ok(), other == *kind, "what kind {kind} returns, read as kind {other}");
        }
        // a byte more, a byte less, and a fault in the header
        assert!(Fetched::read(*kind, &[&data[..], &[0]].concat()).is_err() && Fetched::read(*kind, &data[..data.len() - 1]).is_err());
        let mut m = data.clone();
        m[2] = 7;
        assert!(Fetched::read(*kind, &m).is_err(), "kind {kind} under the version of Draft 0.7");
    }
    for kind in [0u8, 7, 255] {
        assert!(Fetched::read(kind, &fetched[0].1.to_bytes_unchecked()).is_err(), "there is no kind {kind}");
    }
    // whoever asked applies every rule of the structure it finds
    assert!(Fetched::read(2, &cert("k", 1).to_bytes_unchecked()).is_err(), "a certificate of sig_alg 1");
    let mut t = policy_table();
    t.rows.swap(0, 1);
    assert!(Fetched::read(4, &PolicyMessage { table: t, signatures: gov_signatures(&[0]) }.to_bytes_unchecked()).is_err(), "a table with rows out of order");
    assert!(Fetched::read(5, &SnapshotMessage { shown: ShownSnapshot { flags: 4, ..shown(9, 0, 0, 0) } }.to_bytes_unchecked()).is_err(), "a snapshot with flags 4");
    assert!(Fetched::read(6, &ManifestMessage { manifest: manifest_of(3, 2, 4, 2, 2), signatures: gov_signatures(&[0]) }.to_bytes_unchecked()).is_err(), "a manifest with 2 of 4");
    assert!(Fetched::read(3, &SiteAnswer { present: 2, ..site_answer(true) }.to_bytes_unchecked()).is_err(), "an answer with present 2");
    // and the decoder of the response accepts all of those, whatever kind was asked (12.1)
    let payload = Response::Fetch { data: Blob(cert("k", 1).to_bytes_unchecked()) }.to_payload(8).unwrap();
    assert!(Response::from_payload(8, &payload).is_ok());
    // kind 1 is still the record and its signature
    let issue = FetchedIssue {
        record: IssueRecord { sig_alg: 2, introducer_id: b("intro"), channel: 1, subtype: 0, expires_at: T, centres: vec![1], entries: vec![IssueEntry { enrol_id: b("e"), c: vec![b("c")] }] },
        issue_sig: blob("sig", 7_856),
    };
    assert_eq!(Fetched::read(1, &issue.encode().unwrap()), Ok(Fetched::Issue(issue)));
    // the keys of the requests: 16 bytes for a `cert_id` and a `site_id`, none for the table
    // and the snapshot, and a `version u32` for a manifest
    for (kind, key) in [(2u8, 16usize), (3, 16), (4, 0), (5, 0), (6, 4)] {
        let request = Request::Fetch { kind, key: blob("key", key) };
        assert_eq!(request.to_payload().unwrap().len(), 1 + 2 + key);
        for other in [0usize, 4, 16] {
            assert_eq!(Request::Fetch { kind, key: blob("key", other) }.to_payload().is_ok(), other == key, "kind {kind} with a key of {other} bytes");
        }
    }
}

// ------------------------------------------------------------------ 12.11: the tree

/// `H("MC1 node" || left || right)`, written out.
fn node(left: &[u8; 64], right: &[u8; 64]) -> [u8; 64] {
    h(&[&b"\x08MC1 node"[..], left, right].concat())
}

/// The root of 12.11 by another way: whole subtrees are joined as soon as two of one size
/// stand side by side, and what is left is folded from the right.
fn root_by_stack(hashes: &[[u8; 64]]) -> [u8; 64] {
    let mut stack: Vec<([u8; 64], usize)> = Vec::new();
    for x in hashes {
        stack.push((*x, 1));
        while stack.len() >= 2 && stack[stack.len() - 1].1 == stack[stack.len() - 2].1 {
            let (right, size) = stack.pop().unwrap();
            let (left, _) = stack.pop().unwrap();
            stack.push((node(&left, &right), 2 * size));
        }
    }
    let (mut root, _) = stack.pop().unwrap();
    while let Some((left, _)) = stack.pop() {
        root = node(&left, &root);
    }
    root
}

/// The root one leaf gives with its path, by the loop of RFC 9162, section 2.1.3.2, which has
/// the same tree. `None` where that loop fails.
fn root_by_loop(leaf: &[u8; 64], index: u64, n: u64, path: &[[u8; 64]]) -> Option<[u8; 64]> {
    if index >= n {
        return None;
    }
    let (mut f, mut s, mut r) = (index, n - 1, *leaf);
    for p in path {
        if s == 0 {
            return None;
        }
        if f & 1 == 1 || f == s {
            r = node(p, &r);
            if f & 1 == 0 {
                while f & 1 == 0 && f != 0 {
                    f >>= 1;
                    s >>= 1;
                }
            }
        } else {
            r = node(&r, p);
        }
        f >>= 1;
        s >>= 1;
    }
    (s == 0).then_some(r)
}

/// 12.11: the two hashes, with values from another implementation of SHA-512.
#[test]
fn leaf_and_node_hashes() {
    // leaf hash = H("MC1 leaf" || registry || key || value), with no lengths
    let first = from_hex("5609d778a56714645c55f634190549598c5e993c7827bfc3786caf2f9f19d749d85f3c56212ef4c11ff60163e0b90fc8749fb2ad2f776dcf45051d64cde49573").unwrap();
    let last = from_hex("516d9f3996a7109a1301c88ef960e549ee67ecaec43e58b3a2f090e3d9d91b90b67d3fce6360219f0eb4dd94534ffb38bd2d22bd29aa8ca3cdc1ed7eaa5d3218").unwrap();
    let site = from_hex("64e36b8959c2240ddec0774d4f12524594ab82e92ed9b29f0a3951281adc4119146a3400740b80ccdd4df3ca7d24c831f7b7fcf4ff7a810ec7a68eead581e103").unwrap();
    assert_eq!(Leaf::first().hash().to_vec(), first);
    assert_eq!(Leaf::last().hash().to_vec(), last);
    let site_leaf = Leaf { registry: 1, key: Bytes([0x11; 16]), value: Blob(vec![0x22; 174]) };
    assert_eq!(site_leaf.hash().to_vec(), site);
    assert_eq!(leaf_hash(1, &[0x11; 16], &[0x22; 174]).to_vec(), site);
    assert_eq!(site_leaf.hash(), h(&[&b"\x08MC1 leaf"[..], &[1], &[0x11; 16], &[0x22; 174]].concat()));
    // the hash is of the three fields, and not of the leaf's bytes: the length of the value is
    // not in it
    assert_ne!(site_leaf.hash(), h(&[&b"\x08MC1 leaf"[..], &site_leaf.encode().unwrap()].concat()));
    // node hash = H("MC1 node" || left || right)
    let root2 = from_hex("172cb69cc2b241b12a6cca685fc6a9141c237e27faf4ad4199d0e0ae5137aefd8f85c524fb76fbf4331067b59410ed857aa3b784d3d4f3b0cf73ea28fb092648").unwrap();
    let (first, last, site): ([u8; 64], [u8; 64], [u8; 64]) = (first.try_into().unwrap(), last.try_into().unwrap(), site.try_into().unwrap());
    assert_eq!(node_hash(&first, &last).to_vec(), root2);
    assert_eq!(node_hash(&first, &last), node(&first, &last));
    assert_ne!(node_hash(&first, &last), node_hash(&last, &first), "left and right are not the same");
    // the root of an empty registry, and of a registry of one site
    assert_eq!(Leaves(vec![Leaf::first(), Leaf::last()]).root().unwrap().to_vec(), root2);
    let root3 = from_hex("1e982717ff29617f747cc50f0db17e9db5844da6ed5cc34442edeb7a410afa83bf1f60549880ec4187d7a241a6c7e3efa020badcbec448054ae4097277412af5").unwrap();
    assert_eq!(Leaves(vec![Leaf::first(), site_leaf, Leaf::last()]).root().unwrap().to_vec(), root3);
    assert_eq!(root3, node(&node(&first, &site), &last).to_vec(), "root(3) = node(root(first 2), root(the rest))");
    // a leaf and a node cannot be taken for each other: they are hashed under two labels
    assert_ne!(leaf_hash(0, &[0; 16], &[]), h(&[&b"\x08MC1 node"[..], &[0u8; 17][..]].concat()));
}

/// 12.11: `root(1 hash)` is that hash, and `root(n hashes)` is the node hash of the root of the
/// first `k` and the root of the rest, `k` the largest power of two below `n`.
#[test]
fn the_root_of_a_list_of_leaves() {
    let hashes: Vec<[u8; 64]> = (0..70).map(|i| b::<64>(&format!("leaf {i}")).0).collect();
    assert!(matches!(root(&[]), Err(Error::Tree(_))), "no root of no leaves");
    assert_eq!(root(&hashes[..1]), Ok(hashes[0]), "root(1 hash) = that hash");
    assert_eq!(root(&hashes[..2]), Ok(node(&hashes[0], &hashes[1])));
    assert_eq!(root(&hashes[..3]), Ok(node(&node(&hashes[0], &hashes[1]), &hashes[2])), "k = 2 for n = 3");
    assert_eq!(root(&hashes[..4]), Ok(node(&node(&hashes[0], &hashes[1]), &node(&hashes[2], &hashes[3]))), "k = 2 for n = 4: below n, and not n");
    let four = node(&node(&hashes[0], &hashes[1]), &node(&hashes[2], &hashes[3]));
    assert_eq!(root(&hashes[..5]), Ok(node(&four, &hashes[4])), "k = 4 for n = 5");
    assert_eq!(root(&hashes[..6]), Ok(node(&four, &node(&hashes[4], &hashes[5]))));
    assert_eq!(root(&hashes[..7]), Ok(node(&four, &node(&node(&hashes[4], &hashes[5]), &hashes[6]))));
    let mut roots = std::collections::BTreeSet::new();
    for n in 1..=hashes.len() {
        let r = root(&hashes[..n]).unwrap();
        assert_eq!(r, root_by_stack(&hashes[..n]), "{n} leaves");
        assert!(roots.insert(r), "{n} leaves give a root of their own");
        // the root follows the recursion of the text at every size
        if n >= 2 {
            let k = (0..32).map(|i| 1usize << i).filter(|k| *k < n).max().unwrap();
            assert_eq!(r, node(&root(&hashes[..k]).unwrap(), &root(&hashes[k..n]).unwrap()), "{n} leaves split at {k}");
        }
    }
    // the root covers every leaf and its place
    let r = root(&hashes[..9]).unwrap();
    for i in 0..9 {
        let mut changed = hashes[..9].to_vec();
        changed[i][0] ^= 1;
        assert_ne!(root(&changed).unwrap(), r, "leaf {i} changed");
        if i < 8 {
            let mut swapped = hashes[..9].to_vec();
            swapped.swap(i, i + 1);
            assert_ne!(root(&swapped).unwrap(), r, "leaves {i} and {} swapped", i + 1);
        }
    }
    // `Leaves::root` is the root of the hashes of its leaves, in their order
    let all = leaves(9);
    let hashed: Vec<[u8; 64]> = all.0.iter().map(|l| h(&[&b"\x08MC1 leaf"[..], &[l.registry], &l.key.0, &l.value.0].concat())).collect();
    assert_eq!(all.hashes(), hashed);
    assert_eq!(all.root(), Ok(root_by_stack(&hashed)));
}

/// 12.11: "A path is the sibling hashes from a leaf to the root, lowest first. The shape of the
/// tree follows from `n`, so the length of a leaf's path does too."
#[test]
fn the_root_from_one_leaf_its_index_n_and_its_path() {
    let hashes: Vec<[u8; 64]> = (0..41).map(|i| b::<64>(&format!("leaf {i}")).0).collect();
    for n in 1..=hashes.len() {
        let tree = &hashes[..n];
        let r = root(tree).unwrap();
        let mut lengths = std::collections::BTreeSet::new();
        for index in 0..n {
            let p = path(tree, index).unwrap();
            let (i, m) = (index as u32, n as u32);
            assert_eq!(path_len(i, m), Ok(p.len()), "leaf {index} of {n}");
            lengths.insert(p.len());
            assert_eq!(root_from_path(&tree[index], i, m, &p), Ok(r), "leaf {index} of {n}");
            assert_eq!(root_by_loop(&tree[index], index as u64, n as u64, &p), Some(r), "leaf {index} of {n}, by the loop of RFC 9162");
            // lowest first: the first hash is the leaf's own neighbour, where it has one
            if index % 2 == 1 {
                assert_eq!(p[0], tree[index - 1]);
            } else if index + 1 < n {
                assert_eq!(p[0], tree[index + 1]);
            }
            // a path of another length is refused, and so is the same path the other way up
            for wrong in [&p[..p.len().saturating_sub(1)], &[&p[..], &[[0u8; 64]]].concat()] {
                if wrong.len() != p.len() {
                    assert!(matches!(root_from_path(&tree[index], i, m, wrong), Err(Error::Tree(_))), "leaf {index} of {n} with a path of {}", wrong.len());
                    assert_eq!(root_by_loop(&tree[index], index as u64, n as u64, wrong), None);
                }
            }
            let reversed: Vec<[u8; 64]> = p.iter().rev().copied().collect();
            if reversed != p {
                assert_ne!(root_from_path(&tree[index], i, m, &reversed), Ok(r), "leaf {index} of {n}, highest first");
            }
            // another leaf, another index or another sibling gives another root, or none
            assert_ne!(root_from_path(&hashes[(index + 1) % 41], i, m, &p), Ok(r));
            for other in 0..n as u32 {
                if other != i {
                    assert_ne!(root_from_path(&tree[index], other, m, &p), Ok(r), "leaf {index} of {n} shown at {other}");
                }
            }
            for at in 0..p.len() {
                let mut changed = p.clone();
                changed[at][63] ^= 1;
                assert_ne!(root_from_path(&tree[index], i, m, &changed), Ok(r));
            }
        }
        // an index that is not below n
        for index in [n as u32, n as u32 + 1, u32::MAX] {
            assert!(matches!(root_from_path(&tree[0], index, n as u32, &[]), Err(Error::Tree(_))));
            assert!(matches!(path_len(index, n as u32), Err(Error::Tree(_))));
        }
        assert!(matches!(path(tree, n), Err(Error::Tree(_))));
        // a path is no longer than the tree is deep, and in a whole tree every path is as long
        let depth = (n as f64).log2().ceil() as usize;
        assert_eq!(lengths.iter().max(), Some(&depth), "{n} leaves");
        if n.is_power_of_two() {
            assert_eq!(lengths.len(), 1);
        }
    }
    assert!(matches!(root_from_path(&hashes[0], 0, 0, &[]), Err(Error::Tree(_))), "no leaf in a tree of none");
    // the lengths 12.11 gives: at most 10 for 1,002 leaves, and at most 32 for any count a
    // snapshot can state
    assert_eq!((0..1_002).map(|i| path_len(i, 1_002).unwrap()).max(), Some(10));
    assert_eq!(path_len(0, u32::MAX), Ok(32));
    assert_eq!(path_len((1 << 31) - 1, u32::MAX), Ok(32));
    assert_eq!(path_len(1 << 31, u32::MAX), Ok(32));
    assert_eq!(path_len(u32::MAX - 1, u32::MAX), Ok(31), "the last leaf of a tree one short of whole");
    assert_eq!((path_len(0, 1), path_len(0, 2), path_len(2, 3), path_len(0, 3), path_len(4, 5)), (Ok(0), Ok(1), Ok(1), Ok(2), Ok(1)));

    // a proof of a site's entry, and of a key that is not there (10.4)
    let all = leaves(12);
    let (n, r) = (all.0.len() as u32, all.root().unwrap());
    for index in 0..n {
        let leaf = all.proof_leaf(index).unwrap();
        assert_eq!((leaf.index, &leaf.leaf, leaf.root(n)), (index, &all.0[index as usize], Ok(r)));
        let proof = Proof::decode(&Proof { leaves: vec![leaf.clone()] }.encode().unwrap()).unwrap();
        assert_eq!(proof.leaves[0].root(n), Ok(r), "the proof as it arrives");
        // the entry is under the root: one bit of it gives another
        if leaf.leaf.registry == 1 {
            let mut other = leaf.clone();
            other.leaf.value.0[100] ^= 1;
            assert_ne!(other.root(n), Ok(r));
            let mut other = leaf.clone();
            other.leaf.key.0[0] ^= 1;
            assert_ne!(other.root(n), Ok(r));
        }
        // `n` gives the length of the path: under a count of leaves that gives this leaf
        // another length there is no root. (Where the length is the same the root may be too:
        // it is the snapshot's signature that holds `n`, and not the path.)
        for m in index + 1..=40 {
            if path_len(index, m) != Ok(leaf.siblings.len()) {
                assert!(matches!(leaf.root(m), Err(Error::Tree(_))), "leaf {index} of {n}, read as of {m}");
            }
        }
        assert!(matches!(leaf.root(index), Err(Error::Tree(_))), "a count of leaves that leaves no room for it");
    }
    assert!(all.proof_leaf(n).is_err());
}

// ------------------------------------------------------------------ 12.10: what is signed

/// 12.10: the label and the bytes of each signature, written out.
#[test]
fn the_message_each_signature_covers() {
    let lbl = |s: &str| [vec![s.len() as u8], s.as_bytes().to_vec()].concat();
    let m = manifest();
    assert_eq!(m.signed_message(), [lbl("MC1 manifest"), m.encode().unwrap()].concat(), "the whole Manifest");
    assert_eq!(manifest_signed(b"bytes"), b"\x0cMC1 manifestbytes");
    let t = policy_table();
    assert_eq!(t.signed_message(), [lbl("MC1 policy"), t.encode().unwrap()].concat(), "the whole PolicyTable");
    assert_eq!(policy_signed(b"bytes"), b"\x0aMC1 policybytes");
    let s = snapshot(9);
    assert_eq!(s.signed_message(), [lbl("MC1 snapshot"), s.encode().unwrap()].concat(), "the whole Snapshot");
    assert_eq!(s.signed_message().len(), 13 + 292, "292 bytes");
    assert_eq!(snapshot_signed(b"bytes"), b"\x0cMC1 snapshotbytes");
    let r = example_record();
    assert_eq!(r.signed_message(), [lbl("MC1 site record"), r.encode().unwrap()].concat(), "the whole SiteRecord");
    assert_eq!(site_record_signed(b"bytes"), b"\x0fMC1 site recordbytes");
    let c = cert("k", 3);
    assert_eq!(c.signed_message(), [lbl("MC1 online cert"), c.encode().unwrap()[..71].to_vec()].concat(), "its first 71 bytes");
    assert_eq!(online_cert_signed(b"bytes"), b"\x0fMC1 online certbytes");
    let g = grant();
    assert_eq!(g.signed_message(), [lbl("MC1 operator"), g.encode().unwrap()[..56].to_vec()].concat(), "its first 56 bytes");
    assert_eq!(operator_signed(b"bytes"), b"\x0cMC1 operatorbytes");
    let w = withdrawal(1);
    assert_eq!(w.signed_message(), [lbl("MC1 withdraw"), w.encode().unwrap()[..126].to_vec()].concat(), "its first 126 bytes");
    assert_eq!(withdraw_signed(b"bytes"), b"\x0cMC1 withdrawbytes");
    // each of the three ends where its signature begins: the signature is not under itself
    for (message, whole) in [(c.signed_message(), c.encode().unwrap()), (g.signed_message(), g.encode().unwrap()), (w.signed_message(), w.encode().unwrap())] {
        let label_len = message[0] as usize + 1;
        assert_eq!(message.len() - label_len + SIG, whole.len());
        assert_eq!(message[label_len..], whole[..whole.len() - SIG]);
    }
    // the signature of a certificate does not change what is signed, and does change `cert_id`
    let resigned = OnlineKeyCert { signature: sig("another"), ..c.clone() };
    assert_eq!(resigned.signed_message(), c.signed_message());
    assert_ne!(resigned.cert_id(), c.cert_id());

    // a `WitnessSignature`: `H(Manifest)` of the manifest the witness holds, then the `Snapshot`
    let mh = m.hash();
    assert_eq!(mh, h(&m.encode().unwrap()), "H of a structure is H over all of its bytes, header included");
    assert_eq!(s.witness_message(&mh), [lbl("MC1 witness"), mh.to_vec(), s.encode().unwrap()].concat());
    assert_eq!(s.witness_message(&mh).len(), 12 + 64 + 292);
    assert_eq!(witness_signed(&[7; 64], b"bytes"), [&b"\x0bMC1 witness"[..], &[7; 64], b"bytes"].concat());
    assert_ne!(s.witness_message(&mh), s.witness_message(&manifest_of(3, 2, 4, 4, 2).hash()), "under another manifest, another message");

    // a `WitnessSeal`: "MC1 seal" || H(Manifest it is addressed to) || centre_id || seq || head || H(more)
    let x = WitnessSeal { witness_id: 3, centre_id: 0x0102, seq: 0x0304_0506_0708_090A, head: b("head"), more: seal_more(2, 1), signature: sig("seal") };
    let more = x.more.encode().unwrap();
    let want = [lbl("MC1 seal"), mh.to_vec(), vec![1, 2], vec![3, 4, 5, 6, 7, 8, 9, 10], x.head.0.to_vec(), h(&more).to_vec()].concat();
    assert_eq!(x.signed_message(&mh), want);
    assert_eq!(want.len(), 9 + 64 + 2 + 8 + 64 + 64);
    assert_eq!(seal_signed(&mh, 0x0102, 0x0304_0506_0708_090A, &x.head.0, &more), want);
    // 12.10: "`H(more)` is over the bytes of that `SealMore`, without the length before them."
    let encoded = x.encode().unwrap();
    assert_eq!(encoded[86..86 + more.len()], more[..]);
    assert_ne!(x.signed_message(&mh)[147..], h(&encoded[82..86 + more.len()]), "the length prefix is not hashed");
    // every part of the second part is under the signature
    let mut other = x.clone();
    other.more.notices[1].since += 1;
    assert_ne!(other.signed_message(&mh), want);
    let mut other = x.clone();
    other.more.objections[0].signature.0[SIG - 1] ^= 1;
    assert_ne!(other.signed_message(&mh), want);
    assert_ne!(WitnessSeal { more: SealMore { checked_seq: 9, ..x.more.clone() }, ..x.clone() }.signed_message(&mh), want);
    // the `witness_id` is not in the formula
    assert_eq!(WitnessSeal { witness_id: 4, ..x.clone() }.signed_message(&mh), want);

    // the nine labels of 12.9 that label a signature, and no two alike
    let labels: std::collections::BTreeSet<Vec<u8>> = [
        manifest_signed(b""), policy_signed(b""), snapshot_signed(b""), site_record_signed(b""), online_cert_signed(b""), operator_signed(b""), withdraw_signed(b""),
    ]
    .into_iter()
    .chain([witness_signed(&[0; 64], b"")[..12].to_vec(), seal_signed(&[0; 64], 0, 0, &[0; 64], b"")[..9].to_vec()])
    .collect();
    assert_eq!(labels.len(), 9);
    for l in &labels {
        assert_eq!(l[0] as usize, l.len() - 1, "a label has a one-byte length prefix");
        assert_eq!(l[1..5], *b"MC1 ");
    }
}

/// 12.9 and 12.10: the identifiers and hashes that layer 5's objects carry.
#[test]
fn identifiers_of_layer_5() {
    // `cert_id` is taken over all 29,863 bytes, signature included
    let c = cert("k", 3);
    let bytes = c.encode().unwrap();
    assert_eq!(bytes.len(), 29_863);
    assert_eq!(c.cert_id(), h(&[&b"\x08MC1 cert"[..], &bytes].concat())[..16]);
    assert_eq!(c.cert_id(), kdf::cert_id(&bytes));
    assert_ne!(c.cert_id(), kdf::cert_id(&bytes[..71]), "the signature is part of it");
    // `identity_hash = H("MC1 identity" || sig_alg || public_key)[0..32]`, for the 64-byte key
    // of `sig_alg` 1 that a record carries and a withdrawal is signed by
    let r = example_record();
    assert_eq!(r.identity_hash(), h(&[&b"\x0cMC1 identity"[..], &[1], &r.identity.0].concat())[..32]);
    let w = Withdrawal { identity: r.identity, ..withdrawal(1) };
    assert_eq!(w.identity_hash(), r.identity_hash(), "a withdrawal is signed by the key the entry shows");
    assert_ne!(withdrawal(1).identity_hash(), Withdrawal { identity: b("another key"), ..withdrawal(1) }.identity_hash());
    // `site_id = H("MC1 site" || service_name)[0..16]`, over the bytes of the name
    assert_eq!(r.site_id.0, h(b"\x08MC1 siteexample.com")[..16]);
    assert_eq!(kdf::site_id_of(b"example.com"), kdf::site_id("example.com"));
    assert_eq!(kdf::site_id_of(b"\xFF\x00"), h(b"\x08MC1 site\xFF\x00")[..16]);
    // `record_hash` is `H(SiteRecord)`, and the hashes a snapshot names are those of the whole
    // manifest and the whole table
    assert_eq!(r.hash(), h(&r.encode().unwrap()));
    assert_eq!(site_entry().record_hash.0, r.hash());
    assert_eq!(snapshot(9).manifest_hash.0, h(&manifest().encode().unwrap()));
    assert_eq!(snapshot(9).policy_hash.0, h(&policy_table().encode().unwrap()));
    assert_eq!(snapshot(9).hash(), h(&snapshot(9).encode().unwrap()), "the `prev` of the next snapshot, and the `head` of a seal");
}

// ------------------------------------------------------------------ real signatures

fn seed<const N: usize>(tag: &str) -> [u8; N] {
    fill(tag, N).try_into().unwrap()
}

/// A key pair of `sig_alg` 1: the signing key, and the 64-byte key that a manifest, a record
/// or a withdrawal carries.
fn key_pair(tag: &str) -> (Vec<u8>, Bytes<64>) {
    let (sk, pk) = pq::sig_keygen(1, &seed::<96>(tag)).unwrap();
    (sk.to_vec(), Bytes(pk.try_into().unwrap()))
}

/// 5.5: signers use the hedged variant, with randomness the caller supplies.
fn signed(sk: &[u8], message: &[u8]) -> Blob {
    let s = sign(sk, message, Some(&seed::<32>("hedge"))).unwrap();
    assert_eq!(s.0.len(), 29_792, "12.10: a signature is always 29,792 bytes");
    s
}

fn fails(key: &Bytes<64>, message: &[u8], signature: &Blob, why: &str) {
    assert_eq!(verify(&key.0, message, &signature.0), Err(Error::Signature), "{why}");
}

/// 12.10: a `Manifest` and a `PolicyTable` under a governance key, carried in their messages.
/// Two signatures of `sig_alg` 1.
#[test]
fn governance_signs_a_manifest_and_a_policy_table() {
    let (sk, key) = key_pair("governance");
    // the first manifest is signed by its own keys (12.10)
    let first = Manifest { version: 1, prev: Bytes([0; 64]), threshold: 1, gov_keys: vec![key, b("a second key")], ..manifest() };
    let message = ManifestMessage { manifest: first.clone(), signatures: GovSignatures(vec![GovSignature { key_index: 0, signature: signed(&sk, &first.signed_message()) }]) };
    let bytes = message.encode().unwrap();
    let got = ManifestMessage::decode(&bytes).unwrap();
    let signer = got.manifest.gov_keys[got.signatures.0[0].key_index as usize];
    verify(&signer.0, &got.manifest.signed_message(), &got.signatures.0[0].signature.0).unwrap();
    let s = &got.signatures.0[0].signature;
    fails(&got.manifest.gov_keys[1], &got.manifest.signed_message(), s, "under the key at another index");
    fails(&signer, &got.manifest.encode().unwrap(), s, "the manifest without its label");
    fails(&signer, &policy_signed(&got.manifest.encode().unwrap()), s, "the manifest under the label of a table");
    fails(&signer, &Manifest { quorum: 4, ..got.manifest.clone() }.signed_message(), s, "another manifest");
    assert_eq!(pq::verify(2, &signer.0[..32], &got.manifest.signed_message(), &s.0), Err(Error::Signature), "read as sig_alg 2");

    // a policy table, signed by a key of the manifest it names
    let table = PolicyTable { manifest_version: first.version, ..policy_table() };
    let message = PolicyMessage { table: table.clone(), signatures: GovSignatures(vec![GovSignature { key_index: 0, signature: signed(&sk, &table.signed_message()) }]) };
    let got = PolicyMessage::decode(&message.encode().unwrap()).unwrap();
    verify(&key.0, &got.table.signed_message(), &got.signatures.0[0].signature.0).unwrap();
    let s = &got.signatures.0[0].signature;
    fails(&key, &manifest_signed(&got.table.encode().unwrap()), s, "the table under the label of a manifest");
    fails(&key, &PolicyTable { flags: 1, ..got.table.clone() }.signed_message(), s, "a table that declares a break");
    fails(&key, &first.signed_message(), s, "the signature of the table, on the manifest");
}

/// 12.10: a `Snapshot` under the centre's snapshot key, the same snapshot under a witness's
/// key, and a `WitnessSeal`. Three signatures of `sig_alg` 1.
#[test]
fn a_centre_and_a_witness_sign_a_snapshot_and_a_witness_seals() {
    let (centre_sk, centre_key) = key_pair("snapshot key");
    let (witness_sk, witness_key) = key_pair("witness");
    let mut m = manifest();
    (m.centres[0].key, m.witnesses[2].key) = (centre_key, witness_key);
    let mh = m.hash();
    let all = leaves(3);
    let snap = Snapshot { root: Bytes(all.root().unwrap()), n: all.0.len() as u32, manifest_hash: Bytes(mh), ..snapshot(9) };

    let shown = ShownSnapshot {
        snapshot: snap.clone(),
        flags: 3,
        signature: Some(signed(&centre_sk, &snap.signed_message())),
        witness_signatures: vec![WitnessSignature { witness_id: m.witnesses[2].witness_id, signature: signed(&witness_sk, &snap.witness_message(&mh)) }],
        leaves: Some(all),
    };
    let got = SnapshotMessage::decode(&SnapshotMessage { shown }.encode().unwrap()).unwrap().shown;
    // a reader: the centre's key and the witness's key, as its manifest gives them (10.3)
    let centre = m.centres.iter().find(|c| c.centre_id == got.snapshot.centre_id).unwrap();
    let centre_sig = got.signature.as_ref().unwrap();
    verify(&centre.key.0, &got.snapshot.signed_message(), &centre_sig.0).unwrap();
    let ws = &got.witness_signatures[0];
    let witness = m.witnesses.iter().find(|w| w.witness_id == ws.witness_id).unwrap();
    verify(&witness.key.0, &got.snapshot.witness_message(&m.hash()), &ws.signature.0).unwrap();
    // and whoever holds the snapshot checks that the leaves number `n` and make `root` (12.11)
    let got_leaves = got.leaves.as_ref().unwrap();
    assert_eq!((got_leaves.0.len() as u32, got_leaves.root()), (got.snapshot.n, Ok(got.snapshot.root.0)));

    // the two signatures are of two messages: neither serves as the other
    fails(&centre.key, &got.snapshot.witness_message(&mh), centre_sig, "the centre's signature as a witness's");
    fails(&witness.key, &got.snapshot.signed_message(), &ws.signature, "the witness's signature as the centre's");
    fails(&witness.key, &got.snapshot.signed_message(), centre_sig, "the centre's signature under the witness's key");
    // a witness signature verifies only under the manifest its witness held
    let later = Manifest { version: m.version + 1, prev: Bytes(mh), ..m.clone() };
    fails(&witness.key, &got.snapshot.witness_message(&later.hash()), &ws.signature, "under the next manifest");
    fails(&witness.key, &[&b"\x0bMC1 witness"[..], &got.snapshot.encode().unwrap()].concat(), &ws.signature, "the snapshot without the manifest's hash");
    fails(&witness.key, &Snapshot { seq: 10, ..got.snapshot.clone() }.witness_message(&mh), &ws.signature, "another snapshot");
    fails(&centre.key, &Snapshot { root: b("another root"), ..got.snapshot.clone() }.signed_message(), centre_sig, "another root");

    // a seal, addressed to the next manifest: where the witness stopped, and what it knows
    let mut seal = WitnessSeal { witness_id: witness.witness_id, centre_id: snap.centre_id, seq: snap.seq, head: Bytes(snap.hash()), more: seal_more(2, 1), signature: Blob(vec![]) };
    seal.signature = signed(&witness_sk, &seal.signed_message(&later.hash()));
    let got = WitnessSeal::decode(&seal.encode().unwrap()).unwrap();
    verify(&witness.key.0, &got.signed_message(&later.hash()), &got.signature.0).unwrap();
    fails(&witness.key, &got.signed_message(&mh), &got.signature, "addressed to another manifest");
    fails(&witness.key, &WitnessSeal { centre_id: 2, ..got.clone() }.signed_message(&later.hash()), &got.signature, "for another centre");
    fails(&witness.key, &WitnessSeal { seq: 10, ..got.clone() }.signed_message(&later.hash()), &got.signature, "stopped at another number");
    fails(&witness.key, &WitnessSeal { head: b("another head"), ..got.clone() }.signed_message(&later.hash()), &got.signature, "stopped at another snapshot");
    let mut other = got.clone();
    other.more.notices.pop();
    fails(&witness.key, &other.signed_message(&later.hash()), &got.signature, "with a notice taken out of the second part");
    let mut other = got.clone();
    other.more.objections.clear();
    fails(&witness.key, &other.signed_message(&later.hash()), &got.signature, "with the objection taken out");
    fails(&witness.key, &got.snapshot_like_message(&later.hash()), &got.signature, "the seal's fields under the label of a witness signature");
}

trait SealAsWitness {
    fn snapshot_like_message(&self, manifest_hash: &[u8; 64]) -> Vec<u8>;
}
impl SealAsWitness for WitnessSeal {
    /// The bytes a seal's signature covers, under the label of a `WitnessSignature`.
    fn snapshot_like_message(&self, manifest_hash: &[u8; 64]) -> Vec<u8> {
        let m = self.signed_message(manifest_hash);
        [&b"\x0bMC1 witness"[..], &m[9..]].concat()
    }
}

/// 12.10: a `SiteRecord`, an `OnlineKeyCert`, an `OperatorGrant` and a `Withdrawal` under a
/// site's identity key. Four signatures of `sig_alg` 1, and one of `sig_alg` 3 by the online
/// key the certificate is for.
#[test]
fn an_identity_key_signs_a_record_a_certificate_a_grant_and_a_withdrawal() {
    let (sk, identity) = key_pair("identity");
    let site_id = Bytes(kdf::site_id("example.com"));
    let (online_sk, online_pk) = pq::sig_keygen(3, &seed::<48>("online")).unwrap();

    // a certificate for an online key: the signature covers the first 71 bytes
    let mut cert = OnlineKeyCert { site_id, sig_alg: 3, online_key: Bytes(online_pk.clone().try_into().unwrap()), not_before: T, not_after: T + 30 * 86_400, signature: Blob(vec![]) };
    cert.signature = signed(&sk, &cert.signed_message());
    assert_eq!(cert.encode().unwrap().len(), 29_863);

    // the record lists the certificate by its `cert_id`, which covers the signature
    let record = SiteRecord { identity, cert_ids: vec![Bytes(cert.cert_id())], ..site_record(b"example.com", vec![]) };
    let signed_record = SignedRecord { signature: signed(&sk, &record.signed_message()), record, certificates: vec![cert] };
    let got = SignedRecord::decode(&signed_record.encode().unwrap()).unwrap();

    // 10.8, before the pin: the record is signed by the identity key it carries, and an entry
    // names that key by its hash
    verify(&got.record.identity.0, &got.record.signed_message(), &got.signature.0).unwrap();
    assert_eq!(got.record.identity_hash(), kdf::identity_hash(1, &identity.0));
    fails(&got.record.identity, &SiteRecord { version: got.record.version + 1, ..got.record.clone() }.signed_message(), &got.signature, "a later version");
    fails(&got.record.identity, &got.record.encode().unwrap(), &got.signature, "the record without its label");
    fails(&got.record.identity, &online_cert_signed(&got.record.encode().unwrap()), &got.signature, "the record under the label of a certificate");
    // 10.8, online keys: the record lists the certificate, it names this site, and the
    // identity key of that record signed it
    let c = &got.certificates[0];
    assert!(got.record.cert_ids.iter().any(|id| id.0 == c.cert_id()) && c.site_id == got.record.site_id);
    verify(&got.record.identity.0, &c.signed_message(), &c.signature.0).unwrap();
    fails(&got.record.identity, &OnlineKeyCert { not_after: c.not_after + 1, ..c.clone() }.signed_message(), &c.signature, "a certificate that lives a second longer");
    fails(&got.record.identity, &OnlineKeyCert { online_key: b("another key"), ..c.clone() }.signed_message(), &c.signature, "a certificate for another key");
    fails(&got.record.identity, &operator_signed(&c.before_signature()), &c.signature, "the certificate under the label of a grant");
    fails(&got.record.identity, &got.record.signed_message(), &c.signature, "the certificate's signature on the record");
    // and the online key it certifies signs as 6.10 and 7.5 have it sign
    let message = kdf::site_comp_message(b"a site's request");
    let s = pq::sign(c.sig_alg, &online_sk, &message, Some(&seed::<16>("hedge"))).unwrap();
    pq::verify(c.sig_alg, &c.online_key.0, &message, &s).unwrap();

    // an operator's grant, presented as the payload of request type 9
    let mut grant = OperatorGrant { site_id, centre_id: 1, account_id: b("account"), issued_at: T, not_after: T + 86_400, signature: Blob(vec![]) };
    grant.signature = signed(&sk, &grant.signed_message());
    let body = Request::PresentGrant(Box::new(grant)).to_body().unwrap();
    let Request::PresentGrant(g) = Request::from_body(&body).unwrap() else { panic!("not a grant") };
    verify(&got.record.identity.0, &g.signed_message(), &g.signature.0).unwrap();
    fails(&got.record.identity, &OperatorGrant { account_id: b("another account"), ..(*g).clone() }.signed_message(), &g.signature, "a grant for another account");
    fails(&got.record.identity, &OperatorGrant { centre_id: 2, ..(*g).clone() }.signed_message(), &g.signature, "a grant for another centre");
    fails(&got.record.identity, &OperatorGrant { not_after: g.not_after + 1, ..(*g).clone() }.signed_message(), &g.signature, "a grant that lasts a second longer");
    fails(&got.record.identity, &withdraw_signed(&g.before_signature()), &g.signature, "the grant under the label of a withdrawal");

    // a withdrawal: `identity` is the key that signs it, and it names the announcement
    let mut w = Withdrawal { site_id, identity, pending: Bytes(kdf::identity_hash(1, &b::<64>("a key the owner did not ask for").0)), pending_from: T + 7 * 86_400, signature: Blob(vec![]) };
    w.signature = signed(&sk, &w.signed_message());
    let got_w = WitnessWithdrawal::decode(&WitnessWithdrawal { centre_id: 1, withdrawal: w }.encode().unwrap()).unwrap().withdrawal;
    assert_eq!(got_w.identity_hash(), got.record.identity_hash(), "10.7: signed by the key the entry shows");
    verify(&got_w.identity.0, &got_w.signed_message(), &got_w.signature.0).unwrap();
    fails(&got_w.identity, &Withdrawal { pending_from: got_w.pending_from + 1, ..got_w.clone() }.signed_message(), &got_w.signature, "the same key announced for a second later");
    fails(&got_w.identity, &Withdrawal { pending: b("another key"), ..got_w.clone() }.signed_message(), &got_w.signature, "another announced key");
    fails(&got_w.identity, &operator_signed(&got_w.before_signature()), &got_w.signature, "the withdrawal under the label of a grant");
    // as an objection in a seal it is carried whole, and still verifies
    let more = SealMore { objections: vec![got_w.clone()], ..seal_more(0, 0) };
    let carried = &SealMore::decode(&more.encode().unwrap()).unwrap().objections[0];
    verify(&carried.identity.0, &carried.signed_message(), &carried.signature.0).unwrap();
}

// ------------------------------------------------------------------ the JSON form

/// The names of section 12 in the JSON form of each structure of 12.10 and 12.11, and a round
/// trip through it. A list has the name of what it holds, a nested structure the name of its
/// structure, and a count is the length of its list.
#[test]
fn json_keeps_the_names_of_section_12() {
    fn keys<X: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug>(x: &X) -> Vec<String> {
        let v = serde_json::to_value(x).unwrap();
        let back: X = serde_json::from_value(v.clone()).unwrap();
        assert_eq!(&back, x);
        let text = serde_json::to_string(x).unwrap();
        assert_eq!(&serde_json::from_str::<X>(&text).unwrap(), x);
        v.as_object().map(|o| o.keys().cloned().collect()).unwrap_or_default()
    }
    assert_eq!(keys(&manifest()), ["centres", "gov_keys", "issued_at", "prev", "quorum", "threshold", "version", "witnesses"]);
    assert_eq!(keys(&manifest().witnesses[0]), ["key", "operator_id", "witness_id"]);
    assert_eq!(keys(&manifest().centres[0]), ["centre_id", "key", "operator_id", "status"]);
    assert_eq!(keys(&policy_table()), ["flags", "issued_at", "kex_trusted", "manifest_version", "rows", "version"]);
    assert_eq!(keys(&policy_table().rows[0]), ["centre_id", "end", "start"]);
    assert_eq!(keys(&snapshot(9)), ["centre_id", "manifest_hash", "manifest_version", "n", "policy_hash", "policy_version", "prev", "root", "seq", "time"]);
    assert_eq!(
        keys(&example_record()),
        ["carriers", "cert_ids", "grants_from", "identity", "issued_at", "max_age_days", "min_assurance", "min_centres", "modes", "name", "sig_alg", "site_id", "tolerance_f", "tolerance_t", "version"]
    );
    assert_eq!(keys(&cert("k", 3)), ["not_after", "not_before", "online_key", "sig_alg", "signature", "site_id"]);
    assert_eq!(keys(&grant()), ["account_id", "centre_id", "issued_at", "not_after", "signature", "site_id"]);
    assert_eq!(keys(&withdrawal(1)), ["identity", "pending", "pending_from", "signature", "site_id"]);
    assert_eq!(keys(&witness_signature(1)), ["signature", "witness_id"]);
    assert_eq!(keys(&seal(1, 1)), ["centre_id", "head", "more", "seq", "signature", "witness_id"]);
    assert_eq!(keys(&seal_more(1, 1)), ["checked_hash", "checked_seq", "notices", "objections"]);
    assert_eq!(keys(&notice(1)), ["pending", "pending_from", "since", "site_id"]);
    assert_eq!(keys(&site_entry()), ["E_eff", "component_id", "g", "identity_hash", "method", "pending", "pending_from", "record_hash", "record_version", "status", "validated_at"]);
    assert_eq!(keys(&Leaf::first()), ["key", "registry", "value"]);
    assert_eq!(keys(&leaves(1).proof_leaf(1).unwrap()), ["Leaf", "index", "siblings"]);
    assert_eq!(keys(&proof_present(1)), ["leaves"]);
    assert_eq!(keys(&shown(9, 3, 1, 1)), ["Leaves", "Snapshot", "flags", "signature", "witness_signatures"]);
    assert_eq!(keys(&shown(9, 0, 0, 1)), ["Snapshot", "flags", "witness_signatures"], "what is not carried is not named");
    assert_eq!(keys(&SnapshotMessage { shown: shown(9, 0, 0, 0) }), ["ShownSnapshot"]);
    assert_eq!(keys(&WitnessRequest { ask: 1, snapshots: vec![shown(9, 3, 0, 0)] }), ["ask", "snapshots"]);
    assert_eq!(keys(&WitnessStart { centre_id: 1, seals: vec![blob("seal", 9)], snapshots: vec![] }), ["centre_id", "seals", "snapshots"]);
    assert_eq!(keys(&gov_signatures(&[0]).0[0]), ["key_index", "signature"]);
    assert_eq!(keys(&ManifestMessage { manifest: manifest(), signatures: gov_signatures(&[0]) }), ["GovSignatures", "Manifest"]);
    assert_eq!(keys(&PolicyMessage { table: policy_table(), signatures: gov_signatures(&[0]) }), ["GovSignatures", "PolicyTable"]);
    assert_eq!(keys(&signed_record(vec![cert("k", 3)])), ["SiteRecord", "certificates", "signature"]);
    assert_eq!(keys(&SiteRegistration { purpose: 1, signed: signed_record(vec![]) }), ["SignedRecord", "purpose"]);
    assert_eq!(keys(&site_answer(true)), ["Proof", "SignedRecord", "centre_id", "present", "seq"]);
    assert_eq!(keys(&site_answer(false)), ["Proof", "centre_id", "present", "seq"]);
    assert_eq!(keys(&WitnessWithdrawal { centre_id: 1, withdrawal: withdrawal(1) }), ["Withdrawal", "centre_id"]);

    // `Leaves` and `GovSignatures` are their lists
    assert!(keys(&leaves(1)).is_empty() && keys(&gov_signatures(&[0, 1])).is_empty());
    assert_eq!(serde_json::to_value(leaves(1)).unwrap().as_array().unwrap().len(), 3);
    assert_eq!(serde_json::to_value(gov_signatures(&[0, 1])).unwrap().as_array().unwrap().len(), 2);
    // bytes are lower-case hex and numbers are numbers: a name, a key, a list of keys
    let v = serde_json::to_value(example_record()).unwrap();
    assert_eq!(v["name"], "6578616d706c652e636f6d");
    assert_eq!((v["sig_alg"].as_u64(), v["site_id"].as_str()), (Some(1), Some("a3aeababe01aed258080ec840bac99cb")));
    assert_eq!(v["cert_ids"].as_array().unwrap()[0].as_str().unwrap().len(), 32);
    let v = serde_json::to_value(manifest()).unwrap();
    assert_eq!(v["gov_keys"].as_array().unwrap().iter().map(|k| k.as_str().unwrap().len()).collect::<Vec<_>>(), [128, 128, 128]);
    let v = serde_json::to_value(WitnessStart { centre_id: 1, seals: vec![Blob(vec![0xAB, 0xCD])], snapshots: vec![] }).unwrap();
    assert_eq!(v["seals"][0], "abcd");
    let v = serde_json::to_value(seal(1, 1)).unwrap();
    assert!(v["more"]["notices"].is_array() && v["more"]["objections"][0]["signature"].is_string());
}
