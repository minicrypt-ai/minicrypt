//! Layer 5 as a device reads it (`src/layer5.rs`): for each rule of 10.3, 10.4 and 10.8 of
//! Draft 0.8, a test in which that rule is what refuses.
//!
//! Each test shows the reader something that is right in every way but one, with real
//! signatures, and asserts the one refusal that fits and that the refusal changed nothing the
//! reader holds. Where 10.3 or 10.8 has the reader keep proof and tell its owner, the test
//! asserts what is kept.

mod common;

use common::layer5::*;
use common::{operator, Site, NOW};
use minicrypt_core::kdf;
use minicrypt_core::layer5 as l5;
use minicrypt_core::structs::Wire;
use minicrypt_core::wire::{Blob, Bytes};
use minicrypt_device::layer5::{Accepted, Alarm, Answer, Check, PinReport, Reader, CERT_LIFE, SNAPSHOT_AGE};
use minicrypt_device::policy::{SitePolicy, FEDERATED, TRUSTED};
use minicrypt_device::{OnlineKey, Refused, SiteInput};

/// The time of each centre's first snapshot in a `Layer5`.
const T0: u64 = NOW - 3600;

/// The policy the site publishes. It is not the default, so that a test sees where it came from.
const POLICY: SitePolicy = SitePolicy { min_centres: 2, tolerance_f: 1, tolerance_t: 0, min_assurance: 1, max_age_days: 30 };

fn no(check: Check) -> Refused {
    Refused::Layer5(check)
}

/// Asserts that a call refused with the check `$want`, and that the reader is what it was.
macro_rules! refused {
    ($reader:expr, $call:expr, $want:expr) => {{
        let before = $reader.to_bytes();
        match $call {
            Ok(_) => panic!("accepted, and should have refused with {:?}", $want),
            Err(e) => assert_eq!(e, Refused::Layer5($want)),
        }
        assert!($reader.to_bytes() == before, "a refusal changes nothing");
    }};
}

/// Two centres with an operator each, four witnesses with a quorum of three, and a site that
/// both centres hold.
fn five() -> Layer5 {
    Layer5::new(2, Published::new("example.com", &Site::new("example.com").online_pk, POLICY))
}

/// A reader that began with the first manifest.
fn began(w: &Layer5) -> Reader {
    Reader::new(&w.manifest_bytes()).unwrap()
}

/// And holds the first policy table.
fn tabled(w: &Layer5) -> Reader {
    let mut r = began(w);
    assert_eq!(r.accept_policy(&w.policy_message()), Ok(1));
    r
}

/// And each centre's snapshot, witnessed.
fn synced(w: &Layer5) -> Reader {
    let mut r = tabled(w);
    for c in [1, 2] {
        assert_eq!(r.accept_snapshot(&w.snapshot_message(c), NOW, true), Ok(Accepted { centre_id: c, seq: 1, time: T0, witnessed: true }));
    }
    r
}

/// A snapshot as its centre serves it before any witness has signed.
fn bare(w: &Layer5, s: &l5::Snapshot) -> Vec<u8> {
    message(&w.gov.shown(s, &[], &w.manifest))
}

/// The manifest after the first, as governance signs it.
fn second_manifest(w: &Layer5) -> (l5::Manifest, Vec<u8>) {
    let next = w.gov.next(&w.manifest);
    let message = w.gov.manifest_message(&next, &[0, 1]);
    (next, message)
}

/// A second policy table: identifier 0 trusted too, and an open breach of centre 2.
fn second_table(w: &Layer5) -> l5::PolicyTable {
    l5::PolicyTable { version: 2, issued_at: w.table.issued_at + 10, kex_trusted: 0b11, rows: vec![l5::PolicyRow { centre_id: 2, start: NOW - 950_000, end: u64::MAX }], ..w.table.clone() }
}

/// The answers of both centres for the site, as `Reader::pin` takes them.
fn answers(w: &Layer5) -> Vec<(u16, Vec<u8>)> {
    vec![(1, w.answer(1)), (2, w.answer(2))]
}

fn refs(answers: &[(u16, Vec<u8>)]) -> Vec<(u16, &[u8])> {
    answers.iter().map(|(c, bytes)| (*c, bytes.as_slice())).collect()
}

/// A reader that holds centre 1's snapshot as the world has it, and of centre 2 a snapshot
/// over a registry with these sites. Centre 2's is signed by the centre alone.
fn with_centre_2(w: &Layer5, entries: &[([u8; 16], l5::SiteEntry)]) -> (Reader, l5::Leaves) {
    let registry = leaves(entries);
    let mut r = tabled(w);
    r.accept_snapshot(&w.snapshot_message(1), NOW, true).unwrap();
    let s = snapshot(2, 1, T0, [0; 64], &registry, &w.manifest, Some(&w.table));
    assert_eq!(r.accept_snapshot(&bare(w, &s), NOW, false).map(|a| a.witnessed), Ok(false));
    (r, registry)
}

// ------------------------------------------------------------------ 10.3: where a reader begins

#[test]
fn a_reader_begins_with_the_manifest_pinned_in_its_software() {
    let w = five();
    let bytes = w.manifest_bytes();
    let r = Reader::with_hash(&bytes, &w.manifest.hash()).unwrap();
    assert_eq!(r.began_with(), w.manifest.hash());
    assert_eq!(r.manifest_hash(), w.manifest.hash());
    assert_eq!(r.manifest(), &w.manifest);
    assert_eq!(Reader::new(&bytes), Ok(r.clone()));

    // A hash that is not this manifest's, and a manifest that is not this hash's.
    let mut other = w.manifest.hash();
    other[63] ^= 1;
    assert_eq!(Reader::with_hash(&bytes, &other).err(), Some(no(Check::ManifestPinned)));
    let changed = l5::Manifest { issued_at: w.manifest.issued_at + 1, ..w.manifest.clone() }.to_bytes_unchecked();
    assert_eq!(Reader::with_hash(&changed, &w.manifest.hash()).err(), Some(no(Check::ManifestPinned)));
    // Bytes that are no manifest.
    assert!(Reader::new(&bytes[..bytes.len() - 1]).is_err());
    assert!(Reader::new(&w.policy_message()).is_err());

    // 10.3: "The first manifest is numbered 1 and names 64 zero bytes as the one before. A
    // reader refuses to begin from a manifest that is numbered 1 and names another, or that
    // is numbered higher and names none." Governance made neither. By its hash or by its
    // bytes, it is not begun from.
    assert_eq!((w.manifest.version, w.manifest.prev), (1, Bytes([0; 64])));
    let begins = |m: &l5::Manifest| {
        let bytes = m.to_bytes_unchecked();
        let by_bytes = Reader::new(&bytes).map(|r| r.manifest().version);
        assert_eq!(Reader::with_hash(&bytes, &m.hash()).map(|r| r.manifest().version), by_bytes);
        by_bytes
    };
    let names_another = l5::Manifest { prev: Bytes([7; 64]), ..w.manifest.clone() };
    assert_eq!(begins(&names_another), Err(no(Check::ManifestBegin)));
    let one_bit = l5::Manifest { prev: Bytes(std::array::from_fn(|i| u8::from(i == 63))), ..w.manifest.clone() };
    assert_eq!(begins(&one_bit), Err(no(Check::ManifestBegin)));
    for version in [2, 3, u32::MAX] {
        let names_none = l5::Manifest { version, ..w.manifest.clone() };
        assert_eq!(begins(&names_none), Err(no(Check::ManifestBegin)), "version {version}");
    }
    // A reader begins from a later manifest that names the one before it: the second of the
    // chain, and any after.
    let second = second_manifest(&w).0;
    assert_eq!((second.version, second.prev), (2, Bytes(w.manifest.hash())));
    assert_eq!(begins(&second), Ok(2));
    assert_eq!(begins(&l5::Manifest { version: 9, ..second.clone() }), Ok(9));
    // No manifest is numbered 0, whatever it names.
    assert_eq!(begins(&l5::Manifest { version: 0, ..w.manifest.clone() }), Err(no(Check::ManifestBegin)));
    assert_eq!(begins(&l5::Manifest { version: 0, ..second.clone() }), Err(no(Check::ManifestBegin)));

    // 10.3: "A reader that has taken no table holds number 0: no centre is compromised, no
    // break is declared, and of the key exchanges of section 5.9 only identifier 1 is trusted."
    let table = r.table();
    assert_eq!((table.version, table.trusted_kex, table.declared_break, table.breaches.len()), (0, 0b10, false, 0));
    assert_eq!(r.policy_table(), None);
    // 10.8: "From the manifest it takes who operates each centre".
    assert_eq!(r.operators().pairs(), &[(1, operator(1)), (2, operator(2))]);
    assert!(r.operators().active(1) && r.operators().active(2) && !r.operators().active(3));
    // It holds no snapshot, and has pinned nothing.
    assert_eq!((r.snapshot(1), r.newest(1), r.stopped(), r.pinned()), (None, None, vec![], vec![]));
    assert!(r.alarms().is_empty());
}

// ------------------------------------------------------------------ 10.3, 10.10: manifests

#[test]
fn only_the_next_manifest_is_accepted() {
    let w = five();
    let (next, message) = second_manifest(&w);
    let mut r = began(&w);
    // Each of these is the next manifest in every way but one, signed by two of the three
    // governance keys of the manifest held.
    let third = l5::Manifest { version: 3, ..next.clone() };
    refused!(r, r.accept_manifest(&w.gov.manifest_message(&third, &[0, 1])), Check::ManifestNumber);
    let same = l5::Manifest { version: 1, ..next.clone() };
    refused!(r, r.accept_manifest(&w.gov.manifest_message(&same, &[0, 1])), Check::ManifestNumber);
    // "A reader that holds only the manifest it began with has no keys to check a second
    // manifest of that number by. It refuses that one as not the next, and tells nobody."
    assert!(r.alarms().is_empty());
    let other_parent = l5::Manifest { prev: Bytes(next.hash()), ..next.clone() };
    refused!(r, r.accept_manifest(&w.gov.manifest_message(&other_parent, &[0, 1])), Check::ManifestPrev);
    let not_later = l5::Manifest { issued_at: w.manifest.issued_at, ..next.clone() };
    refused!(r, r.accept_manifest(&w.gov.manifest_message(&not_later, &[0, 1])), Check::ManifestDate);
    // 10.10: "It names every centre that the manifest before named."
    let fewer = l5::Manifest { centres: next.centres[..1].to_vec(), ..next.clone() };
    refused!(r, r.accept_manifest(&w.gov.manifest_message(&fewer, &[0, 1])), Check::ManifestCentres);
    // 10.10: "It names witnesses if the manifest before did."
    let unwatched = l5::Manifest { witnesses: Vec::new(), quorum: 0, ..next.clone() };
    refused!(r, r.accept_manifest(&w.gov.manifest_message(&unwatched, &[0, 1])), Check::ManifestWitnesses);

    assert_eq!(r.accept_manifest(&message), Ok(2));
    assert_eq!(r.manifest(), &next);
    assert_eq!(r.manifest_hash(), next.hash());
    assert_eq!(r.began_with(), w.manifest.hash(), "where it began does not change");
    assert_eq!(Reader::from_bytes(&r.to_bytes()), Ok(r.clone()));
    // A centre that a later manifest suspends is named, and not active.
    let mut third = w.gov.next(&next);
    third.centres[1].status = 2;
    assert_eq!(r.accept_manifest(&w.gov.manifest_message(&third, &[0, 1])), Ok(3));
    assert!(r.operators().active(1) && !r.operators().active(2));
    assert_eq!(r.operators().of(2), Some(operator(2)));
}

#[test]
fn a_manifest_needs_a_threshold_of_the_governance_keys_of_the_one_held() {
    let w = five();
    let (next, _) = second_manifest(&w);
    let good = w.gov.signatures(&[0, 1, 2], &next.signed_message()).0;
    let with = |manifest: &l5::Manifest, signatures: Vec<l5::GovSignature>| l5::ManifestMessage { manifest: manifest.clone(), signatures: l5::GovSignatures(signatures) }.to_bytes_unchecked();
    let mut r = began(&w);
    // One signature, where the threshold is two.
    refused!(r, r.accept_manifest(&with(&next, vec![good[0].clone()])), Check::ManifestSignatures);
    // "One that does not verify is not counted".
    let bad = l5::GovSignature { key_index: 1, signature: no_signature() };
    refused!(r, r.accept_manifest(&with(&next, vec![good[0].clone(), bad.clone()])), Check::ManifestSignatures);
    // A signature counts for the key whose place it names, and for no other.
    let misplaced = l5::GovSignature { key_index: 2, signature: good[1].signature.clone() };
    refused!(r, r.accept_manifest(&with(&next, vec![good[0].clone(), misplaced])), Check::ManifestSignatures);
    // 12.11: a place that names no key finds none.
    let nowhere = l5::GovSignature { key_index: 9, signature: good[1].signature.clone() };
    refused!(r, r.accept_manifest(&with(&next, vec![good[0].clone(), nowhere])), Check::ManifestSignatures);
    // The keys are those of the manifest held, not of the manifest that comes.
    let fresh: Vec<Key> = (0..3).map(|i| key(&format!("new governance {i}"))).collect();
    let rotated = l5::Manifest { gov_keys: fresh.iter().map(|k| Bytes(k.pk)).collect(), ..next.clone() };
    let own = (0..2u8).map(|i| l5::GovSignature { key_index: i, signature: sign(&fresh[usize::from(i)], &rotated.signed_message()) }).collect();
    refused!(r, r.accept_manifest(&with(&rotated, own)), Check::ManifestSignatures);
    // "One that does not verify is not counted and refuses nothing."
    assert_eq!(r.accept_manifest(&with(&next, vec![good[0].clone(), bad, good[2].clone()])), Ok(2));
}

#[test]
fn two_manifests_under_one_number_are_told_to_the_owner() {
    let w = five();
    let (next, message) = second_manifest(&w);
    let mut r = began(&w);
    r.accept_manifest(&message).unwrap();
    // The one held, shown again, is not the next, and there is nothing to tell.
    refused!(r, r.accept_manifest(&message), Check::ManifestNumber);
    assert!(r.alarms().is_empty());
    // Another under number 2 that governance did not sign proves nothing: no signature, one
    // signature, and the signatures of keys that are not those of manifest 1.
    let second = l5::Manifest { issued_at: next.issued_at + 5, ..next.clone() };
    let unsigned = l5::ManifestMessage { manifest: second.clone(), signatures: l5::GovSignatures((0..2).map(|i| l5::GovSignature { key_index: i, signature: no_signature() }).collect()) };
    refused!(r, r.accept_manifest(&unsigned.to_bytes_unchecked()), Check::ManifestNumber);
    refused!(r, r.accept_manifest(&w.gov.manifest_message(&second, &[0])), Check::ManifestNumber);
    assert!(r.alarms().is_empty());

    // "Two manifests under one number ... both validly signed, mean governance has signed
    // twice. The reader keeps what it holds and tells its owner."
    let before = r.clone();
    let both = w.gov.manifest_message(&second, &[0, 1]);
    assert_eq!(r.accept_manifest(&both), Err(no(Check::ManifestNumber)));
    assert_eq!(r.alarms(), &[Alarm::TwoManifests { version: 2 }]);
    assert_eq!(r.manifest(), &next);
    // Shown again, it is told once.
    assert_eq!(r.accept_manifest(&both), Err(no(Check::ManifestNumber)));
    assert_eq!(r.alarms().len(), 1);
    // What is to be told survives a restart, and is given once.
    let mut back = Reader::from_bytes(&r.to_bytes()).unwrap();
    assert_eq!(back, r);
    assert_eq!(back.take_alarms(), vec![Alarm::TwoManifests { version: 2 }]);
    assert!(back.alarms().is_empty());
    assert_eq!(back, before, "nothing else changed");
}

// ------------------------------------------------------------------ 10.3: the policy table

#[test]
fn a_policy_table_is_taken_under_the_manifest_held_and_only_a_newer_one() {
    let w = five();
    let mut r = began(&w);
    // "A reader that has taken no table holds number 0", and number 0 is not above it.
    let zero = l5::PolicyTable { version: 0, ..w.table.clone() };
    refused!(r, r.accept_policy(&w.gov.policy_message(&zero, &[0, 1])), Check::TableNumber);
    // "Only if it names the number of the manifest the reader holds".
    let elsewhere = l5::PolicyTable { manifest_version: 2, ..w.table.clone() };
    refused!(r, r.accept_policy(&w.gov.policy_message(&elsewhere, &[0, 1])), Check::TableManifest);
    // "And is signed by a threshold of that manifest's governance keys."
    refused!(r, r.accept_policy(&w.gov.policy_message(&w.table, &[1])), Check::TableSignatures);
    let mut one_bad = l5::PolicyMessage { table: w.table.clone(), signatures: w.gov.signatures(&[0, 1], &w.table.signed_message()) };
    one_bad.signatures.0[0].signature = no_signature();
    refused!(r, r.accept_policy(&one_bad.to_bytes_unchecked()), Check::TableSignatures);

    assert_eq!(r.accept_policy(&w.policy_message()), Ok(1));
    assert_eq!(r.policy_table(), Some(&w.table));
    assert_eq!(r.table().version, 1);
    // The table held, shown again, is not above itself, and there is nothing to tell.
    refused!(r, r.accept_policy(&w.policy_message()), Check::TableNumber);
    assert!(r.alarms().is_empty());
    // "It MUST be numbered above the table held, and dated later."
    let second = second_table(&w);
    let not_later = l5::PolicyTable { issued_at: w.table.issued_at, rows: Vec::new(), ..second.clone() };
    refused!(r, r.accept_policy(&w.gov.policy_message(&not_later, &[0, 1])), Check::TableDate);
    assert_eq!(r.accept_policy(&w.gov.policy_message(&second, &[0, 1])), Ok(2));
    // 10.8: "From the policy table it takes which key exchanges are trusted and which centres
    // were breached".
    let table = r.table();
    assert_eq!((table.version, table.trusted_kex, table.declared_break), (2, 0b11, false));
    assert_eq!(table.breaches, vec![(2, NOW - 950_000, u64::MAX)]);
    refused!(r, r.accept_policy(&w.policy_message()), Check::TableNumber);
    assert_eq!(Reader::from_bytes(&r.to_bytes()), Ok(r.clone()));
    // A number may be passed over.
    let fifth = l5::PolicyTable { version: 5, issued_at: second.issued_at + 1, flags: 1, ..w.table.clone() };
    assert_eq!(r.accept_policy(&w.gov.policy_message(&fifth, &[0, 1])), Ok(5));
    // 12.10: "`flags` bit 0 is set while a break is declared".
    assert!(r.table().declared_break);
}

#[test]
fn two_tables_under_one_number_are_told_to_the_owner() {
    let w = five();
    let mut r = tabled(&w);
    let twin = l5::PolicyTable { kex_trusted: 0b11, ..w.table.clone() };
    // One that governance did not sign proves nothing.
    refused!(r, r.accept_policy(&w.gov.policy_message(&twin, &[0])), Check::TableSignatures);
    assert!(r.alarms().is_empty());
    let before = r.clone();
    let both = w.gov.policy_message(&twin, &[0, 1]);
    assert_eq!(r.accept_policy(&both), Err(no(Check::TableNumber)));
    assert_eq!(r.alarms(), &[Alarm::TwoTables { version: 1 }]);
    assert_eq!(r.policy_table(), Some(&w.table), "the reader keeps what it holds");
    assert_eq!(r.accept_policy(&both), Err(no(Check::TableNumber)));
    assert_eq!(r.take_alarms(), vec![Alarm::TwoTables { version: 1 }]);
    assert_eq!(r, before);
}

#[test]
fn the_table_held_stays_in_force_under_a_new_manifest() {
    let w = five();
    let mut r = tabled(&w);
    let (next, message) = second_manifest(&w);
    r.accept_manifest(&message).unwrap();
    // "The table a reader holds stays in force when the reader takes a new manifest".
    assert_eq!(r.policy_table(), Some(&w.table));
    // A newer table that names manifest 1 is no longer taken, and one that names manifest 2 is.
    let second = second_table(&w);
    refused!(r, r.accept_policy(&w.gov.policy_message(&second, &[0, 1])), Check::TableManifest);
    let under_next = l5::PolicyTable { manifest_version: next.version, ..second };
    assert_eq!(r.accept_policy(&w.gov.policy_message(&under_next, &[0, 1])), Ok(2));
}

// ------------------------------------------------------------------ 10.3, 10.6: snapshots

#[test]
fn a_snapshot_is_witnessed_when_a_quorum_signed_it_under_the_manifest_held() {
    let w = five();
    let mut r = tabled(&w);
    let s = w.snapshot_of(1);
    assert_eq!(r.snapshot(1), None);
    assert_eq!(r.usable(1, NOW), Err(no(Check::NoSnapshot)));
    let all = w.gov.shown(s, &[100, 101, 102, 103], &w.manifest);
    let with = |signatures: Vec<l5::WitnessSignature>| message(&l5::ShownSnapshot { witness_signatures: signatures, ..all.clone() });
    let of = |places: &[usize]| -> Vec<l5::WitnessSignature> { places.iter().map(|i| all.witness_signatures[*i].clone()).collect() };
    let accepted = Accepted { centre_id: 1, seq: 1, time: T0, witnessed: true };
    assert_eq!(r.accept_snapshot(&message(&all), NOW, true), Ok(accepted));
    assert_eq!(r.snapshot(1), Some(accepted));
    assert_eq!(r.usable(1, NOW), Ok(accepted));
    assert_eq!(r.newest(1), Some((1, T0)));
    // The quorum is three of the four.
    assert_eq!(r.accept_snapshot(&with(of(&[0, 1, 3])), NOW, true), Ok(accepted));

    // Two signatures: a reader that needs a witnessed snapshot refuses it.
    refused!(r, r.accept_snapshot(&with(of(&[0, 1])), NOW, true), Check::NotWitnessed);
    // A signature that does not verify is not counted.
    let mut forged = of(&[0, 1, 2]);
    forged[2].signature = no_signature();
    refused!(r, r.accept_snapshot(&with(forged), NOW, true), Check::NotWitnessed);
    // A witness's signature counts for that witness, and under no other's number.
    let mut renamed = of(&[0, 1, 2]);
    renamed[2].witness_id = 103;
    refused!(r, r.accept_snapshot(&with(renamed), NOW, true), Check::NotWitnessed);
    // One whom the manifest does not name is no witness.
    let mut stranger = of(&[0, 1]);
    stranger.push(l5::WitnessSignature { witness_id: 104, signature: sign(&key("a witness of no roster"), &s.witness_message(&w.manifest.hash())) });
    refused!(r, r.accept_snapshot(&with(stranger), NOW, true), Check::NotWitnessed);
    // 10.3: "A signature made under any other manifest MUST NOT be counted."
    let (next, _) = second_manifest(&w);
    let under_next = w.gov.shown(s, &[100, 101, 102, 103], &next);
    refused!(r, r.accept_snapshot(&message(&under_next), NOW, true), Check::NotWitnessed);

    // A reader that does not need it takes the snapshot, and says that it is not witnessed.
    // It counts what it is shown, each time.
    assert_eq!(r.accept_snapshot(&with(of(&[0, 1])), NOW, false), Ok(Accepted { witnessed: false, ..accepted }));
    assert_eq!(r.snapshot(1).map(|a| a.witnessed), Some(false));
    assert_eq!(r.usable(1, NOW).map(|a| a.witnessed), Ok(false));
}

#[test]
fn under_a_manifest_that_names_no_witnesses_nothing_is_witnessed() {
    let w = five();
    let alone = l5::Manifest { witnesses: Vec::new(), quorum: 0, ..w.manifest.clone() };
    let mut r = Reader::new(&alone.to_bytes_unchecked()).unwrap();
    let s = snapshot(1, 1, T0, [0; 64], &w.leaves, &alone, None);
    let shown = message(&w.gov.shown(&s, &[], &alone));
    refused!(r, r.accept_snapshot(&shown, NOW, true), Check::NotWitnessed);
    assert_eq!(r.accept_snapshot(&shown, NOW, false).map(|a| a.witnessed), Ok(false));
}

#[test]
fn rule_1_the_centre_is_active_in_the_manifest_held() {
    let w = five();
    // A centre that the manifest does not name, with a key of its own.
    let mut r = tabled(&w);
    let s9 = l5::Snapshot { centre_id: 9, ..w.snapshot_of(1).clone() };
    let shown = l5::ShownSnapshot { snapshot: s9.clone(), flags: 1, signature: Some(sign(&key("centre 9"), &s9.signed_message())), witness_signatures: Vec::new(), leaves: None };
    refused!(r, r.accept_snapshot(&message(&shown), NOW, false), Check::CentreNotActive);
    assert_eq!(r.usable(9, NOW), Err(no(Check::CentreNotActive)));
    // 12.10: "`status` of a centre is 1 for active and 2 for suspended." 12.1: "A reader treats
    // every value but 1 as not active".
    for status in [2u8, 0, 3] {
        let mut manifest = w.manifest.clone();
        manifest.centres[1].status = status;
        let mut r = Reader::new(&manifest.to_bytes_unchecked()).unwrap();
        let s2 = snapshot(2, 1, T0, [0; 64], &w.leaves, &manifest, None);
        refused!(r, r.accept_snapshot(&message(&w.gov.shown(&s2, &[], &manifest)), NOW, false), Check::CentreNotActive);
        assert_eq!(r.usable(2, NOW), Err(no(Check::CentreNotActive)));
        // The state machine is told so, and who runs it all the same.
        assert!(!r.operators().active(2), "status {status}");
        assert_eq!(r.operators().of(2), Some(operator(2)));
        assert_eq!(r.operators().not_active(), &[2]);
        // The centre beside it is read.
        let s1 = snapshot(1, 1, T0, [0; 64], &w.leaves, &manifest, None);
        assert!(r.accept_snapshot(&message(&w.gov.shown(&s1, &[], &manifest)), NOW, false).is_ok());
    }
}

#[test]
fn rule_2_the_snapshot_names_the_manifest_held_or_an_older_one() {
    let w = five();
    let mut r = tabled(&w);
    let s = w.snapshot_of(1);
    // "It names no newer manifest than the reader holds."
    let ahead = l5::Snapshot { manifest_version: 2, ..s.clone() };
    refused!(r, r.accept_snapshot(&bare(&w, &ahead), NOW, false), Check::ManifestBehind);
    // "If it names the same number, it names the same hash."
    let other = l5::Snapshot { manifest_hash: Bytes([7; 64]), ..s.clone() };
    refused!(r, r.accept_snapshot(&bare(&w, &other), NOW, false), Check::SnapshotManifest);

    // The reader fetches the manifest, and tries again.
    let (next, message) = second_manifest(&w);
    r.accept_manifest(&message).unwrap();
    // Number 2 now is the same number, and `ahead` names another hash under it.
    refused!(r, r.accept_snapshot(&bare(&w, &ahead), NOW, false), Check::SnapshotManifest);
    // A snapshot that names the older manifest is taken under the newer one.
    let mut older = r.clone();
    assert!(older.accept_snapshot(&bare(&w, s), NOW, false).is_ok());
    let named = snapshot(1, 1, T0, [0; 64], &w.leaves, &next, Some(&w.table));
    assert!(r.accept_snapshot(&bare(&w, &named), NOW, false).is_ok());
}

#[test]
fn rule_3_the_centres_snapshot_key_signed_it() {
    let w = five();
    let mut r = tabled(&w);
    let s = w.snapshot_of(1);
    let good = w.gov.shown(s, &[100, 101, 102, 103], &w.manifest);
    // 12.11: a witness "leaves out the centre's where it has not checked it". Every witness
    // signed this one, and the reader has not seen that its centre did.
    let without = l5::ShownSnapshot { flags: 0, signature: None, ..good.clone() };
    refused!(r, r.accept_snapshot(&message(&without), NOW, false), Check::SnapshotSignature);
    // Signed by the key of another centre of the manifest.
    let by_another = l5::ShownSnapshot { signature: Some(sign(w.gov.centre_key(2), &s.signed_message())), ..good.clone() };
    refused!(r, r.accept_snapshot(&message(&by_another), NOW, false), Check::SnapshotSignature);
    // The centre's signature, over a snapshot that differs by a second.
    let moved = l5::ShownSnapshot { snapshot: l5::Snapshot { time: s.time + 1, ..s.clone() }, ..good.clone() };
    refused!(r, r.accept_snapshot(&message(&moved), NOW, false), Check::SnapshotSignature);
    let forged = l5::ShownSnapshot { signature: Some(no_signature()), ..good.clone() };
    refused!(r, r.accept_snapshot(&message(&forged), NOW, false), Check::SnapshotSignature);
    assert_eq!(r.snapshot(1), None);
    assert!(r.accept_snapshot(&message(&good), NOW, true).is_ok());
}

#[test]
fn rule_4_a_snapshot_is_no_more_than_a_day_old_and_no_more_than_300_seconds_ahead() {
    let w = five();
    let mut r = tabled(&w);
    let shown = w.snapshot_message(1);
    let id = w.site.site_id;
    refused!(r, r.accept_snapshot(&shown, T0 - 301, true), Check::SnapshotAhead);
    refused!(r, r.accept_snapshot(&shown, T0 + SNAPSHOT_AGE + 1, true), Check::SnapshotOld);
    let mut early = r.clone();
    assert!(early.accept_snapshot(&shown, T0 - 300, true).is_ok());
    assert!(r.accept_snapshot(&shown, T0 + SNAPSHOT_AGE, true).is_ok());

    // 10.3: "A reader MUST NOT act on a snapshot more than 24 hours old." What was accepted in
    // date is asked again at each use.
    let late = T0 + SNAPSHOT_AGE + 1;
    assert!(r.usable(1, late - 1).is_ok());
    assert_eq!(r.usable(1, late), Err(no(Check::SnapshotOld)));
    assert!(r.entry(1, &id, &proof(&w.leaves, &id), late - 1).is_ok());
    refused!(r, r.entry(1, &id, &proof(&w.leaves, &id), late), Check::SnapshotOld);
    assert!(r.read_answer(1, &id, &w.answer(1), late - 1).is_ok());
    refused!(r, r.read_answer(1, &id, &w.answer(1), late), Check::SnapshotOld);
    // It is held all the same, as a number below which the centre is not followed.
    assert_eq!(r.snapshot(1).map(|a| a.seq), Some(1));
}

#[test]
fn rule_5_a_reader_is_never_walked_back() {
    let w = five();
    let mut r = tabled(&w);
    let first = w.snapshot_of(1).clone();
    r.accept_snapshot(&w.snapshot_message(1), NOW, true).unwrap();
    // "If its number is higher, its time is later." Number 2, the child of number 1, with
    // number 1's time.
    let not_later = l5::Snapshot { seq: 2, prev: Bytes(first.hash()), ..first.clone() };
    refused!(r, r.accept_snapshot(&bare(&w, &not_later), NOW, false), Check::SnapshotTime);
    let second = l5::Snapshot { time: T0 + 600, ..not_later.clone() };
    assert_eq!(r.accept_snapshot(&bare(&w, &second), NOW, false), Ok(Accepted { centre_id: 1, seq: 2, time: T0 + 600, witnessed: false }));
    // "Its number is not below the highest the reader has accepted from that centre."
    refused!(r, r.accept_snapshot(&w.snapshot_message(1), NOW, true), Check::SnapshotNumber);
    // A reader need not see every number. Number 5 is not one above number 2, and its parent is
    // not asked.
    let fifth = l5::Snapshot { seq: 5, time: T0 + 1200, prev: Bytes([9; 64]), ..first.clone() };
    assert!(r.accept_snapshot(&bare(&w, &fifth), NOW, false).is_ok());
    let fourth = l5::Snapshot { seq: 4, time: T0 + 1800, prev: Bytes([8; 64]), ..first.clone() };
    refused!(r, r.accept_snapshot(&bare(&w, &fourth), NOW, false), Check::SnapshotNumber);
    assert_eq!(r.newest(1), Some((5, T0 + 1200)));

    // "For each centre it keeps the number and the time of the newest snapshot it has
    // accepted, so that it is never walked back": through a restart, and under a later manifest.
    let mut back = Reader::from_bytes(&r.to_bytes()).unwrap();
    refused!(back, back.accept_snapshot(&bare(&w, &fourth), NOW, false), Check::SnapshotNumber);
    back.accept_manifest(&second_manifest(&w).1).unwrap();
    assert_eq!((back.snapshot(1), back.newest(1)), (None, Some((5, T0 + 1200))));
    refused!(back, back.accept_snapshot(&bare(&w, &fourth), NOW, false), Check::SnapshotNumber);
    let later = l5::Snapshot { seq: 6, time: T0 + 1200, prev: Bytes(fifth.hash()), ..first.clone() };
    refused!(back, back.accept_snapshot(&bare(&w, &later), NOW, false), Check::SnapshotTime);
}

#[test]
fn rule_6_the_snapshot_names_the_table_held_or_an_older_one() {
    let w = five();
    let s = w.snapshot_of(1);
    // "It names no newer policy table than the reader holds." The reader fetches it first.
    let mut r = began(&w);
    refused!(r, r.accept_snapshot(&w.snapshot_message(1), NOW, true), Check::TableBehind);
    // "A snapshot that names table 0 is compared with no hash."
    let zero = l5::Snapshot { policy_version: 0, policy_hash: Bytes([3; 64]), ..s.clone() };
    let mut none = r.clone();
    assert!(none.accept_snapshot(&bare(&w, &zero), NOW, false).is_ok());
    r.accept_policy(&w.policy_message()).unwrap();
    // "If it names the same number, it names the same hash."
    let other = l5::Snapshot { policy_hash: Bytes([3; 64]), ..s.clone() };
    refused!(r, r.accept_snapshot(&bare(&w, &other), NOW, false), Check::SnapshotTable);
    assert!(r.accept_snapshot(&w.snapshot_message(1), NOW, true).is_ok());
    // A snapshot that names an older table than the one held is taken, and the one held of
    // centre 1 stays as it is.
    r.accept_policy(&w.gov.policy_message(&second_table(&w), &[0, 1])).unwrap();
    assert!(r.usable(1, NOW).is_ok());
    assert!(r.accept_snapshot(&w.snapshot_message(2), NOW, true).is_ok());
    let third = l5::Snapshot { seq: 2, time: T0 + 60, prev: Bytes(s.hash()), policy_version: 3, ..s.clone() };
    refused!(r, r.accept_snapshot(&bare(&w, &third), NOW, false), Check::TableBehind);
}

// ------------------------------------------------------------------ 10.3: proof of misbehaviour

#[test]
fn two_snapshots_under_one_number_stop_the_centre() {
    let w = five();
    let mut r = synced(&w);
    let id = w.site.site_id;
    let held = w.snapshot_of(1).clone();
    // The one held, shown again, is one snapshot.
    assert!(r.accept_snapshot(&w.snapshot_message(1), NOW, true).is_ok());
    assert!(r.stopped().is_empty());
    let twin = l5::Snapshot { root: Bytes([5; 64]), ..held.clone() };
    // One that the centre did not sign proves nothing.
    let forged = l5::ShownSnapshot { snapshot: twin.clone(), flags: 1, signature: Some(no_signature()), witness_signatures: Vec::new(), leaves: None };
    refused!(r, r.accept_snapshot(&message(&forged), NOW, false), Check::SnapshotSignature);
    assert!(r.stopped().is_empty() && r.alarms().is_empty());

    // "Two snapshots under one number ... both signed by the centre, are proof that the centre
    // keeps two histories." "Its date ... [is] not asked": the second is shown two days on.
    assert_eq!(r.accept_snapshot(&bare(&w, &twin), NOW + 2 * 86_400, false), Err(no(Check::TwoHistories)));
    // "A reader that sees them MUST keep both with their signatures, stop using that centre,
    // and tell its owner."
    assert_eq!(r.stopped(), vec![1]);
    assert_eq!(r.alarms(), &[Alarm::TwoHistories { centre_id: 1 }]);
    let (first, second) = r.two_histories(1).unwrap();
    for (kept, snapshot) in [(&first, &held), (&second, &twin)] {
        assert_eq!(kept[..292], snapshot.to_bytes_unchecked());
        assert!(l5::verify(&w.gov.centre_key(1).pk, &snapshot.signed_message(), &kept[292..]).is_ok());
    }
    // Nothing is read of it from then on.
    assert_eq!(r.snapshot(1), None);
    assert_eq!(r.usable(1, NOW), Err(no(Check::CentreStopped)));
    refused!(r, r.accept_snapshot(&w.snapshot_message(1), NOW, true), Check::CentreStopped);
    refused!(r, r.entry(1, &id, &proof(&w.leaves, &id), NOW), Check::CentreStopped);
    refused!(r, r.read_answer(1, &id, &w.answer(1), NOW), Check::CentreStopped);
    refused!(r, r.pin(&id, TRUSTED, &[(1, &w.answer(1))], None, NOW), Check::CentreStopped);
    // 7.5, check 6: the state machine takes no ticket of it. The centre beside it is as it was.
    assert!(!r.operators().active(1) && r.operators().active(2));
    assert_eq!(r.operators().of(1), Some(operator(1)));
    assert!(r.usable(2, NOW).is_ok());
    assert_eq!(r.two_histories(2), None);

    // "It stays stopped under every later manifest, whatever snapshot key the centre is then
    // given": through a restart, and with a new key.
    let mut back = Reader::from_bytes(&r.to_bytes()).unwrap();
    assert_eq!(back, r);
    let again = key("centre 1 again");
    let mut next = w.gov.next(&w.manifest);
    next.centres[0].key = Bytes(again.pk);
    back.accept_manifest(&w.gov.manifest_message(&next, &[0, 1])).unwrap();
    let s = snapshot(1, 7, NOW - 60, [0; 64], &w.leaves, &next, Some(&w.table));
    let shown = l5::ShownSnapshot { snapshot: s.clone(), flags: 1, signature: Some(sign(&again, &s.signed_message())), witness_signatures: Vec::new(), leaves: None };
    refused!(back, back.accept_snapshot(&message(&shown), NOW, false), Check::CentreStopped);
    assert_eq!(back.stopped(), vec![1]);
    assert!(!back.operators().active(1) && back.operators().active(2));
}

#[test]
fn a_snapshot_one_above_the_newest_that_names_another_parent_stops_the_centre() {
    let w = five();
    let mut r = synced(&w);
    let held = w.snapshot_of(2).clone();
    // "Its date, its table and the hash it names for the manifest are not asked."
    let fork = l5::Snapshot { seq: 2, time: 5, prev: Bytes([4; 64]), manifest_hash: Bytes([1; 64]), policy_version: 9, ..held.clone() };
    // The second is held to this: "it names no newer manifest than the reader holds".
    let ahead = l5::Snapshot { manifest_version: 2, ..fork.clone() };
    refused!(r, r.accept_snapshot(&bare(&w, &ahead), NOW, false), Check::ManifestBehind);
    assert!(r.stopped().is_empty());
    assert_eq!(r.accept_snapshot(&bare(&w, &fork), NOW, false), Err(no(Check::TwoHistories)));
    assert_eq!(r.stopped(), vec![2]);
    assert_eq!(r.take_alarms(), vec![Alarm::TwoHistories { centre_id: 2 }]);
    let (first, second) = r.two_histories(2).unwrap();
    assert_eq!((&first[..292], &second[..292]), (&held.to_bytes_unchecked()[..], &fork.to_bytes_unchecked()[..]));
    // The child of the one held is no proof of anything.
    let mut honest = synced(&w);
    let child = l5::Snapshot { seq: 2, time: T0 + 60, prev: Bytes(held.hash()), ..held.clone() };
    assert!(honest.accept_snapshot(&bare(&w, &child), NOW, false).is_ok());
    assert!(honest.stopped().is_empty() && honest.alarms().is_empty());
}

// ------------------------------------------------------------------ 10.4: an entry under a snapshot

#[test]
fn a_proof_shows_a_key_present_or_absent_under_the_snapshot_held() {
    let w = five();
    let r = synced(&w);
    let id = w.site.site_id;
    assert_eq!(r.entry(1, &id, &proof(&w.leaves, &id), NOW), Ok(Some(entry(&w.site.record))));
    let missing = kdf::site_id("nobody.example");
    assert_eq!(r.entry(2, &missing, &proof(&w.leaves, &missing), NOW), Ok(None));
    // Keys below every site and above every site lie beside the two fixed leaves.
    for edge in [[0u8; 16], [0xFF; 16]] {
        let mut key = edge;
        key[15] ^= 1;
        assert_eq!(r.entry(1, &key, &proof(&w.leaves, &key), NOW), Ok(None));
    }
    // A reader that holds no snapshot of the centre reads no proof.
    let none = tabled(&w);
    refused!(none, none.entry(1, &id, &proof(&w.leaves, &id), NOW), Check::NoSnapshot);
}

#[test]
fn a_leaf_with_its_position_and_its_path_makes_the_root_of_the_snapshot() {
    let w = five();
    let r = synced(&w);
    let id = w.site.site_id;
    let good = proof(&w.leaves, &id);
    let changed = |f: &dyn Fn(&mut l5::ProofLeaf)| {
        let mut p = good.clone();
        f(&mut p.leaves[0]);
        p
    };
    refused!(r, r.entry(1, &id, &changed(&|l| l.siblings[0].0[0] ^= 1), NOW), Check::Path);
    // The entry, with one bit of its status changed.
    refused!(r, r.entry(1, &id, &changed(&|l| l.leaf.value.0[0] ^= 3), NOW), Check::Path);
    refused!(r, r.entry(1, &id, &changed(&|l| l.index ^= 1), NOW), Check::Path);
    // 12.11: whoever checks "refuses a path that is not the length `n` and `index` give".
    refused!(r, r.entry(1, &id, &changed(&|l| l.siblings.truncate(l.siblings.len() - 1)), NOW), Check::Path);
    refused!(r, r.entry(1, &id, &changed(&|l| l.siblings.push(Bytes([0; 64]))), NOW), Check::Path);
    refused!(r, r.entry(1, &id, &changed(&|l| l.index = 600), NOW), Check::Path);
    // A proof under another tree: the same registry with one site more.
    let mut more = w.leaves.clone();
    more.0.insert(1, l5::Leaf { registry: 1, key: Bytes([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]), value: Blob(entry(&w.site.record).to_bytes_unchecked()) });
    refused!(r, r.entry(1, &id, &proof(&more, &id), NOW), Check::Path);

    // "A key that is present is proved by its leaf": by its own, and by no other.
    let other = kdf::site_id("one.example");
    refused!(r, r.entry(1, &id, &proof(&w.leaves, &other), NOW), Check::ProofKey);
    let first = l5::Proof { leaves: vec![w.leaves.proof_leaf(0).unwrap()] };
    refused!(r, r.entry(1, &id, &first, NOW), Check::ProofKey);
    // A proof has one leaf or two.
    let three = l5::Proof { leaves: (0..3).map(|i| w.leaves.proof_leaf(i).unwrap()).collect() };
    for p in [l5::Proof { leaves: Vec::new() }, three] {
        let before = r.to_bytes();
        assert!(matches!(r.entry(1, &id, &p, NOW), Err(Refused::Malformed(_))));
        assert!(r.to_bytes() == before);
    }
}

#[test]
fn a_key_is_absent_only_between_two_leaves_that_are_neighbours() {
    let w = five();
    let r = synced(&w);
    let id = w.site.site_id;
    let leaf = |i: usize| w.leaves.proof_leaf(i as u32).unwrap();
    let at = w.leaves.0.iter().position(|l| l.key.0 == id).unwrap();
    // The centre holds the site. The leaves either side of its leaf are each under the root,
    // and the key lies between them: "The two positions MUST be consecutive".
    refused!(r, r.entry(1, &id, &l5::Proof { leaves: vec![leaf(at - 1), leaf(at + 1)] }, NOW), Check::Neighbours);
    // "The key MUST lie strictly between the two leaves": its own leaf is not below it, or
    // above it.
    refused!(r, r.entry(1, &id, &l5::Proof { leaves: vec![leaf(at), leaf(at + 1)] }, NOW), Check::Between);
    refused!(r, r.entry(1, &id, &l5::Proof { leaves: vec![leaf(at - 1), leaf(at)] }, NOW), Check::Between);

    let missing = kdf::site_id("nobody.example");
    let good = proof(&w.leaves, &missing);
    let below = good.leaves[0].index as usize;
    assert_eq!(r.entry(1, &missing, &good, NOW), Ok(None));
    // The same two leaves the other way round, and one of them twice.
    refused!(r, r.entry(1, &missing, &l5::Proof { leaves: vec![leaf(below + 1), leaf(below)] }, NOW), Check::Neighbours);
    refused!(r, r.entry(1, &missing, &l5::Proof { leaves: vec![leaf(below), leaf(below)] }, NOW), Check::Neighbours);
    // Any two neighbours elsewhere in the tree.
    for i in (0..w.leaves.0.len() - 1).filter(|i| *i != below) {
        refused!(r, r.entry(1, &missing, &l5::Proof { leaves: vec![leaf(i), leaf(i + 1)] }, NOW), Check::Between);
    }
    // Each of the two is held to the root.
    for which in 0..2 {
        let mut p = good.clone();
        p.leaves[which].siblings[0].0[0] ^= 1;
        refused!(r, r.entry(1, &missing, &p, NOW), Check::Path);
    }
}

#[test]
fn a_leaf_that_does_not_read_one_way_is_refused() {
    // 10.4: "Every leaf anyone is shown MUST be one of the two fixed leaves, or have a 16-byte
    // key and a value of exactly the length its registry gives ... A leaf of a registry that
    // this version does not define MUST be refused." Each tree here is one a centre signed,
    // and each proof is right under it.
    let w = five();
    let asked = [0x80u8; 16];
    let first = l5::Leaf { registry: 0, key: Bytes([0; 16]), value: Blob(Vec::new()) };
    let last = l5::Leaf { registry: 255, key: Bytes([0xFF; 16]), value: Blob(Vec::new()) };
    let site = |key: [u8; 16], len: usize| l5::Leaf { registry: 1, key: Bytes(key), value: Blob(vec![1; len]) };
    let cases: Vec<(Vec<l5::Leaf>, Vec<u32>, bool)> = vec![
        // The control: a site's leaf of 174 bytes below the key, and the last leaf above it.
        (vec![first.clone(), site([0x10; 16], 174), last.clone()], vec![1, 2], true),
        // A registry this version does not define, above the key.
        (vec![first.clone(), l5::Leaf { registry: 2, key: Bytes([0x10; 16]), value: Blob(vec![1; 174]) }, last.clone()], vec![0, 1], false),
        // A site's leaf whose value is a byte short, or a byte long.
        (vec![first.clone(), site([0x10; 16], 173), last.clone()], vec![1, 2], false),
        (vec![first.clone(), site([0x10; 16], 175), last.clone()], vec![1, 2], false),
        // The key's own leaf, with such a value.
        (vec![first.clone(), site(asked, 100), last.clone()], vec![1], false),
        // A first leaf with a value or another key, and a last leaf with another key.
        (vec![l5::Leaf { value: Blob(vec![1]), ..first.clone() }, last.clone()], vec![0, 1], false),
        (vec![l5::Leaf { key: Bytes([1; 16]), ..first.clone() }, last.clone()], vec![0, 1], false),
        (vec![first.clone(), l5::Leaf { key: Bytes([0xFE; 16]), ..last.clone() }], vec![0, 1], false),
        (vec![first.clone(), l5::Leaf { value: Blob(vec![1]), ..last.clone() }], vec![0, 1], false),
    ];
    for (tree, shown, reads) in cases {
        let tree = l5::Leaves(tree);
        let mut r = began(&w);
        let s = snapshot(1, 1, T0, [0; 64], &tree, &w.manifest, None);
        r.accept_snapshot(&bare(&w, &s), NOW, false).unwrap();
        let p = l5::Proof { leaves: shown.iter().map(|i| tree.proof_leaf(*i).unwrap()).collect() };
        if reads {
            assert_eq!(r.entry(1, &asked, &p, NOW), Ok(None));
        } else {
            refused!(r, r.entry(1, &asked, &p, NOW), Check::Leaf);
        }
    }
}

// ------------------------------------------------------------------ 12.11: a centre's answer

#[test]
fn an_answer_names_the_centre_asked_and_the_snapshot_held_and_says_what_its_proof_shows() {
    let w = five();
    let r = synced(&w);
    let id = w.site.site_id;
    assert_eq!(r.read_answer(1, &id, &w.answer(1), NOW), Ok(Answer { entry: Some(entry(&w.site.record)), signed: Some(w.site.published()) }));
    // "It checks that the answer names the centre it asked".
    refused!(r, r.read_answer(1, &id, &w.answer(2), NOW), Check::AnswerCentre);
    // "And the snapshot it holds, fetching the snapshot again if not".
    let newer = answer(1, 2, &w.leaves, &id, Some(&w.site.published()));
    refused!(r, r.read_answer(1, &id, &newer, NOW), Check::AnswerSnapshot);
    // "That the proof shows the key present where `present` is 1 and absent where it is 0".
    let missing = kdf::site_id("nobody.example");
    let says_present = answer(1, 1, &w.leaves, &missing, Some(&w.site.published()));
    refused!(r, r.read_answer(1, &missing, &says_present, NOW), Check::AnswerPresent);
    let says_absent = answer(1, 1, &w.leaves, &id, None);
    refused!(r, r.read_answer(1, &id, &says_absent, NOW), Check::AnswerPresent);
    let absent = answer(1, 1, &w.leaves, &missing, None);
    assert_eq!(r.read_answer(1, &missing, &absent, NOW), Ok(Answer { entry: None, signed: None }));
    // The proof of an answer is held to all of 10.4.
    let mut wrong = l5::SiteAnswer::decode(&w.answer(1)).unwrap();
    wrong.proof.leaves[0].siblings[0].0[0] ^= 1;
    refused!(r, r.read_answer(1, &id, &wrong.to_bytes_unchecked(), NOW), Check::Path);
    // Bytes that are no answer.
    assert!(r.read_answer(1, &id, &w.snapshot_message(1), NOW).is_err());
}

// ------------------------------------------------------------------ 10.8: before the pin

#[test]
fn a_pin_under_profile_f_from_two_witnessed_centres() {
    let w = five();
    let id = w.site.site_id;
    let mut r = synced(&w);
    assert_eq!(r.site_input(&id), Err(no(Check::NotPinned)));
    assert_eq!(r.pin_allows(&id, TRUSTED), Err(no(Check::NotPinned)));
    assert!(r.online_keys(&id, NOW).is_empty());
    let a = answers(&w);
    let report = PinReport { profile: FEDERATED, centres: 2, site_asked: false, witnessed: true };
    assert_eq!(r.pin(&id, FEDERATED, &refs(&a), None, NOW), Ok(report));
    assert_eq!(r.pinned(), vec![id]);
    assert_eq!(r.pin_report(&id), Some(report));
    // "The device pins the identity key, and keeps the record".
    assert_eq!(r.record(&id), Some(&w.site.record));
    // 7.1: "The device takes the site's policy from it".
    assert_eq!(r.site_input(&id), Ok(SiteInput { site_id: id, identity_hash: kdf::identity_hash(1, &w.site.identity.pk), policy: POLICY, record_version: 1 }));
    // The certificate that came with the answers gives the online key.
    let online = OnlineKey { cert_id: w.site.cert.cert_id(), sig_alg: 3, public_key: w.site.online_pk.to_vec() };
    assert_eq!(r.online_keys(&id, NOW), vec![online]);
    assert!(r.certificates_missing(&id).is_empty());
    assert_eq!((r.pin_allows(&id, FEDERATED), r.pin_allows(&id, TRUSTED)), (Ok(()), Ok(())));
    assert_eq!(Reader::from_bytes(&r.to_bytes()), Ok(r.clone()));

    // Rule 5: "Where the device could ask the site itself over certificate-authenticated TLS,
    // that answer names the same key." The report says that it was asked.
    let mut asked = synced(&w);
    let own = w.site.published().to_bytes_unchecked();
    assert_eq!(asked.pin(&id, FEDERATED, &refs(&a), Some(&own), NOW), Ok(PinReport { site_asked: true, ..report }));
    assert_eq!(asked.pin_report(&id).map(|p| p.site_asked), Some(true));
    assert_eq!(Reader::from_bytes(&asked.to_bytes()), Ok(asked.clone()));
}

#[test]
fn what_a_pin_asks_before_any_answer_is_read() {
    let w = five();
    let id = w.site.site_id;
    let mut r = synced(&w);
    let a = answers(&w);
    // "The profile is fixed before any answer is read", and is F or T.
    for profile in [0u8, 3] {
        let before = r.clone();
        assert_eq!(r.pin(&id, profile, &refs(&a), None, NOW), Err(Refused::Input("profile")));
        assert_eq!(r, before);
    }
    // "From every centre it will use": one at least, and one answer from each.
    refused!(r, r.pin(&id, TRUSTED, &[], None, NOW), Check::PinCentres);
    refused!(r, r.pin(&id, TRUSTED, &[(1, &a[0].1), (2, &a[1].1), (1, &a[0].1)], None, NOW), Check::PinCentres);
    // A centre that the manifest does not name.
    refused!(r, r.pin(&id, TRUSTED, &[(9, &a[0].1)], None, NOW), Check::CentreNotActive);
    // "Under profile F the answers MUST come from two centres or more".
    refused!(r, r.pin(&id, FEDERATED, &refs(&a[..1]), None, NOW), Check::PinOperators);
    // Under profile T one centre is enough.
    assert_eq!(r.pin(&id, TRUSTED, &refs(&a[..1]), None, NOW), Ok(PinReport { profile: TRUSTED, centres: 1, site_asked: false, witnessed: true }));
    // "A first contact under profile F (section 7.5) needs a pin made on those terms."
    assert_eq!(r.pin_allows(&id, FEDERATED), Err(no(Check::PinProfile)));
    assert_eq!(r.pin_allows(&id, TRUSTED), Ok(()));
    assert_eq!(Reader::from_bytes(&r.to_bytes()).map(|back| back.pin_allows(&id, FEDERATED)), Ok(Err(no(Check::PinProfile))));
}

#[test]
fn profile_f_needs_two_centres_with_different_operators() {
    let w = five();
    let id = w.site.site_id;
    // Both centres are run by one operator.
    let mut manifest = w.manifest.clone();
    manifest.centres[1].operator_id = manifest.centres[0].operator_id;
    let mut r = Reader::new(&manifest.to_bytes_unchecked()).unwrap();
    for c in [1, 2] {
        let s = snapshot(c, 1, T0, [0; 64], &w.leaves, &manifest, None);
        assert_eq!(r.accept_snapshot(&w.gov.snapshot_message(&s, &manifest), NOW, true).map(|a| a.witnessed), Ok(true));
    }
    let a = answers(&w);
    refused!(r, r.pin(&id, FEDERATED, &refs(&a), None, NOW), Check::PinOperators);
    assert_eq!(r.pin(&id, TRUSTED, &refs(&a), None, NOW).map(|p| p.centres), Ok(2));
}

#[test]
fn profile_f_needs_every_snapshot_witnessed() {
    let w = five();
    let id = w.site.site_id;
    let mut r = tabled(&w);
    r.accept_snapshot(&w.snapshot_message(1), NOW, true).unwrap();
    // Centre 2's snapshot has two of the four signatures.
    let two = w.gov.shown(w.snapshot_of(2), &[100, 101], &w.manifest);
    assert_eq!(r.accept_snapshot(&message(&two), NOW, false).map(|a| a.witnessed), Ok(false));
    let a = answers(&w);
    refused!(r, r.pin(&id, FEDERATED, &refs(&a), None, NOW), Check::PinWitnessed);
    // Under profile T the pin is made, and "It shows its owner which checks the pin passed: how
    // many centres, whether the site itself was asked, and whether every snapshot was
    // witnessed."
    let mut trusted = r.clone();
    assert_eq!(trusted.pin(&id, TRUSTED, &refs(&a), None, NOW), Ok(PinReport { profile: TRUSTED, centres: 2, site_asked: false, witnessed: false }));
    // With a quorum on centre 2's snapshot too, the pin under profile F is made.
    r.accept_snapshot(&w.snapshot_message(2), NOW, true).unwrap();
    assert_eq!(r.pin(&id, FEDERATED, &refs(&a), None, NOW).map(|p| p.witnessed), Ok(true));
}

#[test]
fn a_pin_reads_under_what_is_held_at_the_moment_of_the_pin() {
    let w = five();
    let id = w.site.site_id;
    let a = answers(&w);
    let stored = synced(&w);

    // The clock. The snapshots were accepted in date, and the pin comes a day and a second
    // after they were made.
    let mut r = stored.clone();
    let late = T0 + SNAPSHOT_AGE + 1;
    assert_eq!((r.usable(1, late), r.usable(2, late)), (Err(no(Check::SnapshotOld)), Err(no(Check::SnapshotOld))));
    refused!(r, r.pin(&id, FEDERATED, &refs(&a), None, late), Check::SnapshotOld);
    refused!(r, r.pin(&id, TRUSTED, &refs(&a[1..]), None, late), Check::SnapshotOld);
    assert!(r.clone().pin(&id, FEDERATED, &refs(&a), None, late - 1).is_ok());

    // A manifest taken between. "When a reader takes a new manifest it MUST drop every
    // snapshot it holds, and fetch again."
    let (next, message) = second_manifest(&w);
    r.accept_manifest(&message).unwrap();
    for c in [1, 2] {
        assert_eq!((r.snapshot(c), r.usable(c, NOW)), (None, Err(no(Check::NoSnapshot))));
    }
    refused!(r, r.pin(&id, FEDERATED, &refs(&a), None, NOW), Check::NoSnapshot);
    refused!(r, r.entry(1, &id, &proof(&w.leaves, &id), NOW), Check::NoSnapshot);
    // The snapshots as they were stored, with the signatures the witnesses made under
    // manifest 1, are taken again and are not witnessed under manifest 2.
    for c in [1, 2] {
        refused!(r, r.accept_snapshot(&w.snapshot_message(c), NOW, true), Check::NotWitnessed);
        assert_eq!(r.accept_snapshot(&w.snapshot_message(c), NOW, false).map(|s| s.witnessed), Ok(false));
        assert_eq!(r.usable(c, NOW).map(|s| s.witnessed), Ok(false));
    }
    refused!(r, r.pin(&id, FEDERATED, &refs(&a), None, NOW), Check::PinWitnessed);
    // With the witnesses' signatures under manifest 2, the pin is made.
    for c in [1, 2] {
        assert_eq!(r.accept_snapshot(&w.gov.snapshot_message(w.snapshot_of(c), &next), NOW, true).map(|s| s.witnessed), Ok(true));
    }
    assert!(r.pin(&id, FEDERATED, &refs(&a), None, NOW).is_ok());

    // A manifest taken between that suspends a centre.
    let mut r = stored.clone();
    let mut suspends = w.gov.next(&w.manifest);
    suspends.centres[1].status = 2;
    r.accept_manifest(&w.gov.manifest_message(&suspends, &[0, 1])).unwrap();
    assert_eq!(r.usable(2, NOW), Err(no(Check::CentreNotActive)));
    refused!(r, r.pin(&id, TRUSTED, &refs(&a[1..]), None, NOW), Check::CentreNotActive);
    refused!(r, r.pin(&id, FEDERATED, &[(2, &a[1].1), (1, &a[0].1)], None, NOW), Check::CentreNotActive);

    // A centre that the reader stopped using between.
    let mut r = stored.clone();
    let twin = l5::Snapshot { root: Bytes([5; 64]), ..w.snapshot_of(1).clone() };
    assert_eq!(r.accept_snapshot(&bare(&w, &twin), NOW, false), Err(no(Check::TwoHistories)));
    assert_eq!(r.usable(1, NOW), Err(no(Check::CentreStopped)));
    refused!(r, r.pin(&id, FEDERATED, &refs(&a), None, NOW), Check::CentreStopped);

    // A table taken between unseats nothing: rule 6 lets a snapshot name an older table.
    let mut r = stored.clone();
    r.accept_policy(&w.gov.policy_message(&second_table(&w), &[0, 1])).unwrap();
    assert_eq!(r.usable(1, NOW).map(|s| s.witnessed), Ok(true));
    assert!(r.pin(&id, FEDERATED, &refs(&a), None, NOW).is_ok());
}

#[test]
fn rule_1_every_entry_is_present_and_active() {
    let w = five();
    let id = w.site.site_id;
    let a1 = w.answer(1);
    // Centre 2 holds no such site, and proves it.
    let (mut r, registry) = with_centre_2(&w, &[(kdf::site_id("one.example"), entry(&w.site.record))]);
    let a2 = answer(2, 1, &registry, &id, None);
    refused!(r, r.pin(&id, TRUSTED, &[(1, &a1), (2, &a2)], None, NOW), Check::EntryAbsent);
    // Centre 2 has the site as suspended (12.10), or with a status that is not 1.
    for status in [2u8, 0] {
        let mut suspended = entry(&w.site.record);
        suspended.status = status;
        let (mut r, registry) = with_centre_2(&w, &[(id, suspended)]);
        let a2 = answer(2, 1, &registry, &id, Some(&w.site.published()));
        refused!(r, r.pin(&id, TRUSTED, &[(1, &a1), (2, &a2)], None, NOW), Check::EntrySuspended);
        // From centre 1 alone the pin is made.
        assert!(r.pin(&id, TRUSTED, &[(1, &a1)], None, NOW).is_ok());
    }
}

#[test]
fn rule_2_every_record_is_for_this_site_and_signed_by_the_key_it_carries() {
    let w = five();
    let id = w.site.site_id;
    let mut r = synced(&w);
    let a1 = w.answer(1);
    let with = |signed: &l5::SignedRecord| answer(2, 1, &w.leaves, &id, Some(signed));
    // Another site's record, signed by that site's key.
    let other = Published::new("other.example", &w.site.online_pk, POLICY);
    refused!(r, r.pin(&id, TRUSTED, &[(1, &a1), (2, &with(&other.published()))], None, NOW), Check::RecordSite);
    // No signature, the signature of another key, and a record changed after it was signed.
    let mut unsigned = w.site.published();
    unsigned.signature = no_signature();
    refused!(r, r.pin(&id, TRUSTED, &[(1, &a1), (2, &with(&unsigned))], None, NOW), Check::RecordSignature);
    let mut by_another = w.site.published();
    by_another.signature = sign(&key("a stranger"), &w.site.record.signed_message());
    refused!(r, r.pin(&id, TRUSTED, &[(1, &a1), (2, &with(&by_another))], None, NOW), Check::RecordSignature);
    let mut changed = w.site.published();
    changed.record.min_centres = 1;
    refused!(r, r.pin(&id, TRUSTED, &[(1, &a1), (2, &with(&changed))], None, NOW), Check::RecordSignature);
    refused!(r, r.pin(&id, TRUSTED, &[(2, &with(&changed))], None, NOW), Check::RecordSignature);
    assert!(r.pinned().is_empty());
}

#[test]
fn rule_3_every_entry_names_the_identity_key_of_its_record() {
    let w = five();
    let id = w.site.site_id;
    let mut named = entry(&w.site.record);
    named.identity_hash = Bytes([9; 32]);
    let (mut r, registry) = with_centre_2(&w, &[(id, named)]);
    let a2 = answer(2, 1, &registry, &id, Some(&w.site.published()));
    refused!(r, r.pin(&id, TRUSTED, &[(1, &w.answer(1)), (2, &a2)], None, NOW), Check::EntryIdentity);
    refused!(r, r.pin(&id, TRUSTED, &[(2, &a2)], None, NOW), Check::EntryIdentity);
}

#[test]
fn rules_4_and_5_the_centres_and_the_site_name_one_identity_key() {
    let w = five();
    let id = w.site.site_id;
    let a1 = w.answer(1);
    // Centre 2 holds the site under another identity key. Its record and its entry agree with
    // each other, and alone they would be pinned.
    let other = w.site.rekeyed("another identity of example.com");
    let (mut r, registry) = with_centre_2(&w, &[(id, entry(&other.record))]);
    let a2 = answer(2, 1, &registry, &id, Some(&other.published()));
    refused!(r, r.pin(&id, TRUSTED, &[(1, &a1), (2, &a2)], None, NOW), Check::CentresDisagree);
    refused!(r, r.pin(&id, TRUSTED, &[(2, &a2), (1, &a1)], None, NOW), Check::CentresDisagree);
    assert!(r.clone().pin(&id, TRUSTED, &[(2, &a2)], None, NOW).is_ok());

    // Rule 5. The centres agree, and the site itself answers with another key.
    let mut r = synced(&w);
    let a = answers(&w);
    let own = other.published().to_bytes_unchecked();
    refused!(r, r.pin(&id, FEDERATED, &refs(&a), Some(&own), NOW), Check::SiteDisagrees);
    // The site's own answer is held to rule 2 as a centre's is.
    let elsewhere = Published::new("other.example", &w.site.online_pk, POLICY).published().to_bytes_unchecked();
    refused!(r, r.pin(&id, FEDERATED, &refs(&a), Some(&elsewhere), NOW), Check::RecordSite);
    let mut unsigned = w.site.published();
    unsigned.signature = no_signature();
    refused!(r, r.pin(&id, FEDERATED, &refs(&a), Some(&unsigned.to_bytes_unchecked()), NOW), Check::RecordSignature);
    let before = r.clone();
    assert!(r.pin(&id, FEDERATED, &refs(&a), Some(&a[0].1), NOW).is_err(), "an answer is not a record");
    assert_eq!(r, before);
}

#[test]
fn rule_6_each_record_is_the_one_its_entry_names_or_a_newer_one() {
    let w = five();
    let id = w.site.site_id;
    let a1 = w.answer(1);
    let second = l5::SiteRecord { version: 2, max_age_days: 60, ..w.site.record.clone() };
    let second_signed = w.site.signed(&second, std::slice::from_ref(&w.site.cert));
    // Centre 2's entry names version 2, and the centre serves version 1: "An older one ... is
    // not."
    let (mut r, registry) = with_centre_2(&w, &[(id, entry(&second))]);
    let a2 = answer(2, 1, &registry, &id, Some(&w.site.published()));
    refused!(r, r.pin(&id, TRUSTED, &[(1, &a1), (2, &a2)], None, NOW), Check::RecordStale);
    // Centre 2's entry names version 1 by another hash: "or another under the same number".
    let mut another = entry(&w.site.record);
    another.record_hash = Bytes([6; 64]);
    let (mut r, registry) = with_centre_2(&w, &[(id, another)]);
    let a2 = answer(2, 1, &registry, &id, Some(&w.site.published()));
    refused!(r, r.pin(&id, TRUSTED, &[(1, &a1), (2, &a2)], None, NOW), Check::RecordStale);

    // A record with "a higher version than the entry gives" is taken, and the device "keeps
    // the record with the highest version", whichever centre sent it.
    let a2 = answer(2, 1, &w.leaves, &id, Some(&second_signed));
    for order in [[(1u16, &a1), (2, &a2)], [(2, &a2), (1, &a1)]] {
        let mut r = synced(&w);
        let order: Vec<(u16, &[u8])> = order.iter().map(|(c, bytes)| (*c, bytes.as_slice())).collect();
        assert!(r.pin(&id, FEDERATED, &order, None, NOW).is_ok());
        assert_eq!(r.record(&id), Some(&second));
        assert_eq!(r.site_input(&id).map(|s| (s.record_version, s.policy.max_age_days)), Ok((2, 60)));
        assert_eq!(r.online_keys(&id, NOW).len(), 1);
    }
    // The site's own record may be the newest.
    let third = l5::SiteRecord { version: 3, max_age_days: 90, ..w.site.record.clone() };
    let own = w.site.signed(&third, &[]).to_bytes_unchecked();
    let mut r = synced(&w);
    assert!(r.pin(&id, FEDERATED, &[(1, &a1), (2, &a2)], Some(&own), NOW).is_ok());
    assert_eq!(r.record(&id), Some(&third));
    // Its certificate did not come with it, and the centres' did.
    assert_eq!(r.online_keys(&id, NOW).len(), 1);
}

#[test]
fn two_records_under_one_number_are_taken_by_no_one() {
    let w = five();
    let id = w.site.site_id;
    let a1 = w.answer(1);
    let twin = l5::SiteRecord { max_age_days: 7, ..w.site.record.clone() };
    let twin_signed = w.site.signed(&twin, std::slice::from_ref(&w.site.cert));
    // Centre 2 holds the twin, and its entry names it. Each centre alone would be pinned.
    let (mut r, registry) = with_centre_2(&w, &[(id, entry(&twin))]);
    let a2 = answer(2, 1, &registry, &id, Some(&twin_signed));
    assert!(r.clone().pin(&id, TRUSTED, &[(2, &a2)], None, NOW).is_ok());
    // "Two records under one number, both signed by the identity key ... A device that sees
    // both MUST take neither, and tells its owner."
    let before = r.clone();
    assert_eq!(r.pin(&id, TRUSTED, &[(1, &a1), (2, &a2)], None, NOW), Err(no(Check::TwoRecords)));
    assert_eq!(r.alarms(), &[Alarm::TwoRecords { site_id: id, version: 1 }]);
    assert!(r.pinned().is_empty());
    assert_eq!(r.pin(&id, TRUSTED, &[(2, &a2), (1, &a1)], None, NOW), Err(no(Check::TwoRecords)));
    assert_eq!(r.take_alarms().len(), 1, "told once");
    assert_eq!(r, before);

    // The site itself serves the twin of what the centres hold.
    let mut r = synced(&w);
    assert_eq!(r.pin(&id, FEDERATED, &refs(&answers(&w)), Some(&twin_signed.to_bytes_unchecked()), NOW), Err(no(Check::TwoRecords)));
    assert_eq!(r.take_alarms(), vec![Alarm::TwoRecords { site_id: id, version: 1 }]);
    assert!(r.pinned().is_empty());

    // After the pin: the twin of the record held.
    r.pin(&id, FEDERATED, &refs(&answers(&w)), None, NOW).unwrap();
    let before = r.clone();
    assert_eq!(r.update(&twin_signed.to_bytes_unchecked()), Err(no(Check::TwoRecords)));
    assert_eq!(r.take_alarms(), vec![Alarm::TwoRecords { site_id: id, version: 1 }]);
    assert_eq!(r, before, "the one it holds it took before it saw the other");
}

#[test]
fn a_second_pin_is_made_only_from_profile_t_to_profile_f_and_to_the_same_key() {
    let w = five();
    let id = w.site.site_id;
    let a = answers(&w);
    let mut r = synced(&w);
    r.pin(&id, TRUSTED, &refs(&a[..1]), None, NOW).unwrap();
    // "No other second pin is made."
    refused!(r, r.pin(&id, TRUSTED, &refs(&a), None, NOW), Check::Pinned);
    // "A site pinned under profile T MAY be pinned again under profile F, to the same key."
    // The second pin is held to everything a first is.
    refused!(r, r.pin(&id, FEDERATED, &refs(&a[..1]), None, NOW), Check::PinOperators);
    assert_eq!(r.pin(&id, FEDERATED, &refs(&a), None, NOW), Ok(PinReport { profile: FEDERATED, centres: 2, site_asked: false, witnessed: true }));
    assert_eq!(r.pin_allows(&id, FEDERATED), Ok(()));
    assert_eq!(r.pinned(), vec![id]);
    assert_eq!(r.online_keys(&id, NOW).len(), 1);
    refused!(r, r.pin(&id, FEDERATED, &refs(&a), None, NOW), Check::Pinned);
    refused!(r, r.pin(&id, TRUSTED, &refs(&a), None, NOW), Check::Pinned);

    // "If the centres then show another key, the device refuses and tells its owner." The
    // device pinned under profile T from centre 1. Both centres now hold the site under
    // another key, in witnessed snapshots.
    let other = w.site.rekeyed("another identity of example.com");
    let moved = leaves(&[(id, entry(&other.record))]);
    let mut r = tabled(&w);
    r.accept_snapshot(&w.snapshot_message(1), NOW, true).unwrap();
    r.pin(&id, TRUSTED, &refs(&a[..1]), None, NOW).unwrap();
    let s1 = snapshot(1, 2, T0 + 600, w.snapshot_of(1).hash(), &moved, &w.manifest, Some(&w.table));
    let s2 = snapshot(2, 1, T0 + 600, [0; 64], &moved, &w.manifest, Some(&w.table));
    for s in [&s1, &s2] {
        assert_eq!(r.accept_snapshot(&w.gov.snapshot_message(s, &w.manifest), NOW, true).map(|x| x.witnessed), Ok(true));
    }
    let shown = [(1u16, answer(1, 2, &moved, &id, Some(&other.published()))), (2, answer(2, 1, &moved, &id, Some(&other.published())))];
    let before = r.clone();
    assert_eq!(r.pin(&id, FEDERATED, &refs(&shown), None, NOW), Err(no(Check::PinnedKey)));
    assert_eq!(r.alarms(), &[Alarm::AnotherKey { site_id: id }]);
    assert_eq!(r.pin(&id, FEDERATED, &refs(&shown), None, NOW), Err(no(Check::PinnedKey)));
    assert_eq!(Reader::from_bytes(&r.to_bytes()), Ok(r.clone()));
    assert_eq!(r.take_alarms().len(), 1, "told once");
    // The pin is what it was: the first key, under profile T.
    assert_eq!(r, before);
    assert_eq!(r.site_input(&id).map(|s| s.identity_hash), Ok(kdf::identity_hash(1, &w.site.identity.pk)));
    assert_eq!(r.pin_allows(&id, FEDERATED), Err(no(Check::PinProfile)));

    // The second pin and the record held. The device pinned under T, and has since taken
    // record 2 from the site. The centres still show record 1. The pin is made again under
    // F, and the device "keeps the record with the highest version": the one it holds.
    let second = l5::SiteRecord { version: 2, max_age_days: 60, ..w.site.record.clone() };
    let mut r = synced(&w);
    r.pin(&id, TRUSTED, &refs(&a[..1]), None, NOW).unwrap();
    assert_eq!(r.update(&w.site.signed(&second, &[]).to_bytes_unchecked()), Ok(2));
    assert_eq!(r.pin(&id, FEDERATED, &refs(&a), None, NOW).map(|p| (p.profile, p.centres)), Ok((FEDERATED, 2)));
    assert_eq!(r.record(&id), Some(&second));
    assert_eq!(r.site_input(&id).map(|s| (s.record_version, s.policy.max_age_days)), Ok((2, 60)));
    assert_eq!(r.online_keys(&id, NOW).len(), 1);

    // Both centres now show another record under the number the device holds, signed by
    // the pinned key: "Two records under one number". The device takes neither, tells its
    // owner, and the pin is what it was.
    let twin = l5::SiteRecord { max_age_days: 7, ..w.site.record.clone() };
    let twin_signed = w.site.signed(&twin, std::slice::from_ref(&w.site.cert));
    let twinned = leaves(&[(id, entry(&twin))]);
    let mut r = tabled(&w);
    r.accept_snapshot(&w.snapshot_message(1), NOW, true).unwrap();
    r.pin(&id, TRUSTED, &refs(&a[..1]), None, NOW).unwrap();
    let s1 = snapshot(1, 2, T0 + 600, w.snapshot_of(1).hash(), &twinned, &w.manifest, Some(&w.table));
    let s2 = snapshot(2, 1, T0 + 600, [0; 64], &twinned, &w.manifest, Some(&w.table));
    for s in [&s1, &s2] {
        assert_eq!(r.accept_snapshot(&w.gov.snapshot_message(s, &w.manifest), NOW, true).map(|x| x.witnessed), Ok(true));
    }
    let shown = [(1u16, answer(1, 2, &twinned, &id, Some(&twin_signed))), (2, answer(2, 1, &twinned, &id, Some(&twin_signed)))];
    // A device that had pinned nothing would take the twin from these two.
    let mut fresh = tabled(&w);
    for s in [&s1, &s2] {
        fresh.accept_snapshot(&w.gov.snapshot_message(s, &w.manifest), NOW, true).unwrap();
    }
    assert!(fresh.pin(&id, FEDERATED, &refs(&shown), None, NOW).is_ok());
    let before = r.clone();
    assert_eq!(r.pin(&id, FEDERATED, &refs(&shown), None, NOW), Err(no(Check::TwoRecords)));
    assert_eq!(r.take_alarms(), vec![Alarm::TwoRecords { site_id: id, version: 1 }]);
    assert_eq!(r, before);
    assert_eq!((r.record(&id), r.pin_report(&id).map(|p| p.profile)), (Some(&w.site.record), Some(TRUSTED)));
}

#[test]
fn while_a_break_is_declared_the_sites_own_answer_is_compared_and_not_counted() {
    // 11.3: "First pinning of a site identity on the strength of a TLS check is suspended."
    let w = five();
    let id = w.site.site_id;
    let a = answers(&w);
    let mut r = synced(&w);
    let declared = l5::PolicyTable { version: 2, issued_at: w.table.issued_at + 10, flags: 1, ..w.table.clone() };
    r.accept_policy(&w.gov.policy_message(&declared, &[0, 1])).unwrap();
    assert!(r.table().declared_break);
    let other = w.site.rekeyed("another identity of example.com").published().to_bytes_unchecked();
    refused!(r, r.pin(&id, FEDERATED, &refs(&a), Some(&other), NOW), Check::SiteDisagrees);
    let own = w.site.published().to_bytes_unchecked();
    assert_eq!(r.pin(&id, FEDERATED, &refs(&a), Some(&own), NOW), Ok(PinReport { profile: FEDERATED, centres: 2, site_asked: false, witnessed: true }));
}

// ------------------------------------------------------------------ 10.8: after the pin

#[test]
fn after_the_pin_a_newer_record_under_the_pinned_key_is_taken_from_anywhere() {
    let w = five();
    let id = w.site.site_id;
    let mut r = synced(&w);
    // A device that has pinned nothing takes no record.
    refused!(r, r.update(&w.site.published().to_bytes_unchecked()), Check::NotPinned);
    r.pin(&id, FEDERATED, &refs(&answers(&w)), None, NOW).unwrap();
    let second = l5::SiteRecord { version: 2, min_centres: 1, max_age_days: 60, ..w.site.record.clone() };
    // The record of a site that is not pinned.
    let elsewhere = Published::new("other.example", &w.site.online_pk, POLICY);
    refused!(r, r.update(&elsewhere.published().to_bytes_unchecked()), Check::NotPinned);
    // "A record signed by the pinned key": one that carries another key, and that key signed.
    let other = w.site.rekeyed("another identity of example.com");
    let under_other = l5::SiteRecord { version: 2, ..other.record.clone() };
    refused!(r, r.update(&other.signed(&under_other, &[]).to_bytes_unchecked()), Check::RecordIdentity);
    // One that carries the pinned key, and another key signed.
    let mut forged = w.site.signed(&second, &[]);
    forged.signature = sign(&other.identity, &second.signed_message());
    refused!(r, r.update(&forged.to_bytes_unchecked()), Check::RecordSignature);
    // "A record that is not newer is refused": the one held.
    refused!(r, r.update(&w.site.published().to_bytes_unchecked()), Check::RecordNotNewer);

    // "Numbered above the one held is taken from anywhere, with no proof. The device takes
    // the site's policy from it".
    assert_eq!(r.update(&w.site.signed(&second, &[]).to_bytes_unchecked()), Ok(2));
    assert_eq!(r.record(&id), Some(&second));
    assert_eq!(r.site_input(&id).map(|s| (s.policy.min_centres, s.policy.max_age_days, s.record_version)), Ok((1, 60, 2)));
    // The certificate it still lists is still held.
    assert_eq!(r.online_keys(&id, NOW).len(), 1);
    refused!(r, r.update(&w.site.published().to_bytes_unchecked()), Check::RecordNotNewer);
    // The pin is what it was.
    assert_eq!(r.pin_report(&id).map(|p| (p.profile, p.centres)), Some((FEDERATED, 2)));
    assert_eq!(Reader::from_bytes(&r.to_bytes()), Ok(r.clone()));
    // 10.11: "A device does not check `issued_at` of a `SiteRecord`."
    let ninth = l5::SiteRecord { version: 9, issued_at: 1, ..second.clone() };
    assert_eq!(r.update(&w.site.signed(&ninth, &[]).to_bytes_unchecked()), Ok(9));
}

// ------------------------------------------------------------------ 10.8: online keys

#[test]
fn an_online_key_is_one_the_record_lists_and_the_identity_key_certified() {
    let w = five();
    let id = w.site.site_id;
    let site = &w.site;
    let made = |f: &dyn Fn(&mut l5::OnlineKeyCert)| {
        let mut cert = site.cert.clone();
        f(&mut cert);
        site.certificate(cert)
    };
    let good = site.cert.clone();
    let unlisted = made(&|c| c.online_key = Bytes([1; 32]));
    let elsewhere = made(&|c| c.site_id = Bytes(kdf::site_id("other.example")));
    let long = made(&|c| c.not_after = c.not_before + CERT_LIFE + 1);
    let longest = made(&|c| c.not_after = c.not_before + CERT_LIFE);
    let backwards = made(&|c| c.not_after = c.not_before);
    // The signature of `good`, on a certificate for another key.
    let mut unsigned = good.clone();
    unsigned.online_key = Bytes([2; 32]);
    // The record lists every one of them but `unlisted`.
    let mut listed: Vec<[u8; 16]> = [&good, &elsewhere, &long, &longest, &backwards, &unsigned].iter().map(|c| c.cert_id()).collect();
    listed.sort_unstable();
    let second = l5::SiteRecord { version: 2, cert_ids: listed.into_iter().map(Bytes).collect(), ..site.record.clone() };
    let mut r = synced(&w);
    r.pin(&id, FEDERATED, &refs(&answers(&w)), None, NOW).unwrap();
    r.update(&site.signed(&second, &[]).to_bytes_unchecked()).unwrap();

    let key_of = |r: &Reader, cert: &l5::OnlineKeyCert, now: u64| r.online_key(&id, &cert.to_bytes_unchecked(), now);
    assert_eq!(key_of(&r, &good, NOW), Ok(OnlineKey { cert_id: good.cert_id(), sig_alg: 3, public_key: site.online_pk.to_vec() }));
    // "The record it holds lists the certificate, by its `cert_id`."
    assert_eq!(key_of(&r, &unlisted, NOW), Err(no(Check::CertListed)));
    // "The certificate names this site, and the identity key of that record signed it."
    assert_eq!(key_of(&r, &elsewhere, NOW), Err(no(Check::CertSite)));
    assert_eq!(key_of(&r, &unsigned, NOW), Err(no(Check::CertSignature)));
    // "It runs from one time to a later one, at most 90 days apart."
    assert_eq!(key_of(&r, &long, NOW), Err(no(Check::CertSpan)));
    assert_eq!(key_of(&r, &backwards, NOW), Err(no(Check::CertSpan)));
    assert!(key_of(&r, &longest, NOW).is_ok());
    // "The holder's clock is no more than 300 seconds before its start, and not after its end."
    assert_eq!(key_of(&r, &good, good.not_before - 301), Err(no(Check::CertEarly)));
    assert!(key_of(&r, &good, good.not_before - 300).is_ok());
    assert!(key_of(&r, &good, good.not_after).is_ok());
    assert_eq!(key_of(&r, &good, good.not_after + 1), Err(no(Check::CertExpired)));
    // A site that is not pinned has no online key.
    assert_eq!(r.online_key(&kdf::site_id("other.example"), &good.to_bytes_unchecked(), NOW), Err(no(Check::NotPinned)));
    assert!(r.online_key(&id, &w.answer(1), NOW).is_err(), "bytes that are no certificate");

    // 5.5: "Certificates are referenced by `cert_id` and fetched once". A certificate is kept
    // under the same rules, and whether it is in date is asked when it is used.
    assert_eq!(r.certificates_missing(&id).len(), 5);
    refused!(r, r.certificate(&id, &unlisted.to_bytes_unchecked()), Check::CertListed);
    refused!(r, r.certificate(&id, &elsewhere.to_bytes_unchecked()), Check::CertSite);
    refused!(r, r.certificate(&id, &unsigned.to_bytes_unchecked()), Check::CertSignature);
    refused!(r, r.certificate(&id, &long.to_bytes_unchecked()), Check::CertSpan);
    refused!(r, r.certificate(&kdf::site_id("other.example"), &good.to_bytes_unchecked()), Check::NotPinned);
    assert_eq!(r.certificate(&id, &longest.to_bytes_unchecked()), Ok(longest.cert_id()));
    assert_eq!(r.certificate(&id, &longest.to_bytes_unchecked()), Ok(longest.cert_id()));
    assert_eq!(r.certificates_missing(&id).len(), 4);
    assert_eq!(r.online_keys(&id, NOW).len(), 2, "kept once");
    assert_eq!(Reader::from_bytes(&r.to_bytes()), Ok(r.clone()));
    // `good` ends 30 days on and `longest` 89 days on: both began a day ago.
    assert_eq!(r.online_keys(&id, good.not_after).len(), 2);
    assert_eq!(r.online_keys(&id, good.not_after + 1).iter().map(|k| k.cert_id).collect::<Vec<_>>(), vec![longest.cert_id()]);
    assert_eq!(r.online_keys(&id, longest.not_after + 1), vec![]);
    assert_eq!(r.online_keys(&id, good.not_before - 301), vec![]);
}

#[test]
fn a_record_that_no_longer_lists_a_certificate_retires_its_key() {
    let w = five();
    let id = w.site.site_id;
    let site = &w.site;
    let mut newer = site.cert.clone();
    newer.online_key = Bytes([3; 32]);
    let newer = site.certificate(newer);
    // 12.11: "A certificate the record does not list is ignored." The answers carry one.
    let with_both = site.signed(&site.record, &[newer.clone(), site.cert.clone()]);
    let a = [(1u16, answer(1, 1, &w.leaves, &id, Some(&with_both))), (2, w.answer(2))];
    let mut r = synced(&w);
    r.pin(&id, FEDERATED, &refs(&a), None, NOW).unwrap();
    assert_eq!(r.online_keys(&id, NOW).iter().map(|k| k.cert_id).collect::<Vec<_>>(), vec![site.cert.cert_id()]);

    // 10.8: "A site retires an online key by publishing a record that no longer lists its
    // certificate." The record comes with the new certificate, and with the old one.
    let second = l5::SiteRecord { version: 2, cert_ids: vec![Bytes(newer.cert_id())], ..site.record.clone() };
    assert_eq!(r.update(&site.signed(&second, &[site.cert.clone(), newer.clone()]).to_bytes_unchecked()), Ok(2));
    assert_eq!(r.online_keys(&id, NOW), vec![OnlineKey { cert_id: newer.cert_id(), sig_alg: 3, public_key: vec![3; 32] }]);
    assert_eq!(r.online_key(&id, &site.cert.to_bytes_unchecked(), NOW), Err(no(Check::CertListed)));
    refused!(r, r.certificate(&id, &site.cert.to_bytes_unchecked()), Check::CertListed);

    // A record that lists a certificate the device does not hold: it is fetched by its id.
    let third = l5::SiteRecord { version: 3, cert_ids: vec![Bytes(site.cert.cert_id())], ..site.record.clone() };
    assert_eq!(r.update(&site.signed(&third, &[]).to_bytes_unchecked()), Ok(3));
    assert_eq!(r.online_keys(&id, NOW), vec![]);
    assert_eq!(r.certificates_missing(&id), vec![site.cert.cert_id()]);
    assert_eq!(r.certificate(&id, &site.cert.to_bytes_unchecked()), Ok(site.cert.cert_id()));
    assert_eq!(r.online_keys(&id, NOW).len(), 1);
    assert!(r.certificates_missing(&id).is_empty());
}

// ------------------------------------------------------------------ the stored form

/// Where the first of `needle` is in `bytes`.
fn find(bytes: &[u8], needle: &[u8]) -> usize {
    bytes.windows(needle.len()).position(|x| x == needle).unwrap()
}

#[test]
fn the_stored_form_reads_back_and_refuses_anything_else() {
    let w = five();
    let id = w.site.site_id;
    // A reader that holds something of every kind: a second manifest, a table, snapshots, a
    // centre it stopped using with the proof, a pin with a certificate, and things to tell.
    let mut r = tabled(&w);
    r.accept_manifest(&second_manifest(&w).1).unwrap();
    for c in [1, 2] {
        r.accept_snapshot(&w.snapshot_message(c), NOW, false).unwrap();
    }
    r.pin(&id, TRUSTED, &refs(&answers(&w)), None, NOW).unwrap();
    let twin = l5::Snapshot { root: Bytes([5; 64]), ..w.snapshot_of(2).clone() };
    assert_eq!(r.accept_snapshot(&bare(&w, &twin), NOW, false), Err(no(Check::TwoHistories)));
    let bytes = r.to_bytes();
    let back = Reader::from_bytes(&bytes).unwrap();
    assert_eq!(back, r);
    assert_eq!(back.to_bytes(), bytes);
    assert_eq!((back.stopped(), back.two_histories(2)), (vec![2], r.two_histories(2)));

    let stored = |bytes: &[u8]| matches!(Reader::from_bytes(bytes), Err(Refused::Stored(_)));
    // More bytes, fewer bytes, another magic and another version.
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(stored(&longer));
    for cut in (0..bytes.len()).step_by(1009).chain([bytes.len() - 1]) {
        assert!(stored(&bytes[..cut]), "cut at {cut}");
    }
    for at in [0usize, 4] {
        let mut changed = bytes.clone();
        changed[at] ^= 1;
        assert!(stored(&changed), "byte {at}");
    }
    // The last thing to tell, with a kind that is not one.
    let mut changed = bytes.clone();
    let kind = bytes.len() - 3;
    assert_eq!(changed[kind], 1);
    changed[kind] = 9;
    assert_eq!(Reader::from_bytes(&changed).err(), Some(Refused::Stored("alarm")));
    // A pin whose record is not the site's, or is under another key than the one pinned, and
    // a profile that is not one.
    let identity = find(&bytes, &w.site.identity.pk);
    for (at, what) in [(identity - 16, "pins"), (identity, "pins"), (identity + 64, "profile")] {
        let mut changed = bytes.clone();
        changed[at] ^= 0x10;
        assert_eq!(Reader::from_bytes(&changed).err(), Some(Refused::Stored(what)), "byte {at}");
    }
    // One site pinned twice. The pin stands between the count of pins and the things to
    // tell, which are one count and one centre at the end.
    let (pin_at, pin_end) = (identity - 16, bytes.len() - 7);
    assert_eq!((&bytes[pin_at - 4..pin_at], &bytes[pin_end..pin_end + 4]), (&[0u8, 0, 0, 1][..], &[0u8, 0, 0, 1][..]));
    let mut twice = bytes[..pin_at - 4].to_vec();
    twice.extend_from_slice(&[0, 0, 0, 2]);
    twice.extend_from_slice(&bytes[pin_at..pin_end]);
    twice.extend_from_slice(&bytes[pin_at..pin_end]);
    twice.extend_from_slice(&bytes[pin_end..]);
    assert_eq!(Reader::from_bytes(&twice).err(), Some(Refused::Stored("pins")));
    // One changed byte anywhere is read or refused, and never panics.
    for at in (0..bytes.len()).step_by(211) {
        let mut changed = bytes.clone();
        changed[at] ^= 0x80;
        let _ = Reader::from_bytes(&changed);
    }

    // What is held of each centre. This reader holds the first manifest, no table, and of
    // each centre one snapshot, so each centre takes 2 + 1 + 292 + 29,792 + 3 bytes.
    let mut r = began(&w);
    for c in [1, 2] {
        let s = snapshot(c, 1, T0, [0; 64], &w.leaves, &w.manifest, None);
        r.accept_snapshot(&bare(&w, &s), NOW, false).unwrap();
    }
    let bytes = r.to_bytes();
    assert_eq!(Reader::from_bytes(&bytes), Ok(r.clone()));
    const CENTRE: usize = 2 + 1 + 292 + 29_792 + 3;
    let centres = 4 + 1 + 64 + 4 + w.manifest_bytes().len() + 1 + 1 + 4;
    assert_eq!(bytes.len(), centres + 2 * CENTRE + 4 + 4);
    let (held, witnessed, stopped) = (centres + CENTRE - 3, centres + CENTRE - 2, centres + CENTRE - 1);
    assert_eq!(bytes[held..=stopped], [1, 0, 0]);
    let with = |at: usize, value: u8| {
        let mut changed = bytes.clone();
        changed[at] = value;
        Reader::from_bytes(&changed).err()
    };
    // A flag that is neither 0 nor 1.
    assert_eq!(with(held, 2), Some(Refused::Stored("flag")));
    // Witnessed and not held.
    let mut changed = bytes.clone();
    (changed[held], changed[witnessed]) = (0, 1);
    assert_eq!(Reader::from_bytes(&changed).err(), Some(Refused::Stored("centres")));
    // A snapshot that is another centre's: the second centre is written as centre 3, which
    // is in order, and holds a snapshot of centre 2.
    assert_eq!((bytes[centres + CENTRE], bytes[centres + CENTRE + 1]), (0, 2));
    assert_eq!(with(centres + CENTRE + 1, 3), Some(Refused::Stored("centres")));
    // The centres out of order: the two exchanged, each whole.
    let mut changed = bytes.clone();
    changed[centres..centres + CENTRE].copy_from_slice(&bytes[centres + CENTRE..centres + 2 * CENTRE]);
    changed[centres + CENTRE..centres + 2 * CENTRE].copy_from_slice(&bytes[centres..centres + CENTRE]);
    assert_eq!(Reader::from_bytes(&changed).err(), Some(Refused::Stored("centres")));
    // One centre twice.
    let mut changed = bytes.clone();
    changed[centres + CENTRE..centres + 2 * CENTRE].copy_from_slice(&bytes[centres..centres + CENTRE]);
    assert_eq!(Reader::from_bytes(&changed).err(), Some(Refused::Stored("centres")));
    // Held with no snapshot: a centre of which nothing was ever accepted is not written, so
    // this is made by hand. The count says one centre, and it has no newest snapshot.
    let mut by_hand = bytes[..centres].to_vec();
    by_hand[centres - 1] = 1;
    by_hand.extend_from_slice(&[0, 1, 0, 1, 0, 0]);
    by_hand.extend_from_slice(&[0; 8]);
    assert_eq!(Reader::from_bytes(&by_hand).err(), Some(Refused::Stored("centres")));
    let at = by_hand.len() - 8 - 3;
    by_hand[at] = 0;
    assert!(Reader::from_bytes(&by_hand).is_ok(), "the same, not held");
}
