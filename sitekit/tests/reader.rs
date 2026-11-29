//! Layer 5, the online half: the site as a reader (10.3), its own entry (10.7), giving up an
//! activation on it (6.10), and its record and online keys (10.8). Every refusal, with the
//! nearest case that is not refused.

mod common;

use common::*;
use minicrypt_core::layer5::*;
use minicrypt_core::structs::Wire;
use minicrypt_core::wire::{Blob, Bytes};
use minicrypt_sitekit::assurance::Breach;
use minicrypt_sitekit::offline;
use minicrypt_sitekit::{Alert, GiveUp, Refused, Site, Taken};

fn m1() -> Manifest {
    manifest(1, T0 - 5000, [0; 64])
}

fn m2() -> Manifest {
    manifest(2, T0 - 4000, m1().hash())
}

fn table(version: u32, issued_at: u64, manifest_version: u32) -> PolicyTable {
    PolicyTable { version, issued_at, manifest_version, kex_trusted: 0b110, flags: 0, rows: vec![PolicyRow { centre_id: 2, start: 1000, end: 2000 }] }
}

/// The registry of a centre that holds this site, with entry `e`, and two others.
fn registry_with(w: &World, e: Option<SiteEntry>) -> Leaves {
    let mut entries = vec![([0x10; 16], entry([1; 32], 1, 5, [2; 16])), ([0xF0; 16], entry([3; 32], 1, 5, [4; 16]))];
    if let Some(e) = e {
        entries.push((w.site.site_id(), e));
    }
    leaves(&entries)
}

fn own(w: &World) -> SiteEntry {
    entry(w.site.identity_hash(), 0, 0, [0; 16])
}

/// Takes snapshot `seq` of centre 1 over `l`, dated `time`, with three witnesses, and the
/// answer for this site under it.
fn read(w: &mut World, seq: u64, time: u64, l: &Leaves) -> Result<minicrypt_sitekit::EntryView, Refused> {
    let s = snapshot(1, seq, time, [0; 64], l, &m1(), None);
    keep(w.site.take_snapshot(&snapshot_message(&s, &m1(), &[0, 1, 2]), w.now)?);
    Ok(keep(w.site.take_answer(1, &answer(1, seq, l, &w.site.site_id()), w.now)?))
}

// ------------------------------------------------------------------ 10.3: manifests

#[test]
fn a_reader_begins_from_the_first_manifest_or_from_one_that_names_the_one_before() {
    // 10.3: "The first manifest is numbered 1 and names 64 zero bytes as the one before. A
    // reader refuses to begin from a manifest that is numbered 1 and names another, or that
    // is numbered higher and names none."
    let begins = |m: &Manifest| {
        let mut w = bare_site();
        let out = w.site.pin_manifest(&m.to_bytes_unchecked());
        match out {
            Ok(step) => {
                keep(step);
                assert_eq!(w.site.manifest_version(), Some(m.version));
                Ok(())
            }
            Err(e) => {
                // Refused, nothing is held: the site can still be given the manifest it
                // should begin from.
                assert_eq!(w.site.manifest_version(), None);
                assert!(w.site.pin_manifest(&m1().to_bytes_unchecked()).is_ok());
                Err(e)
            }
        }
    };
    // Numbered 1, and names another as the one before.
    assert_eq!(begins(&manifest(1, T0 - 5000, m1().hash())), Err(Refused::ManifestFirst));
    let mut one_bit = [0; 64];
    one_bit[63] = 1;
    assert_eq!(begins(&manifest(1, T0 - 5000, one_bit)), Err(Refused::ManifestFirst));
    // Numbered higher, and names none.
    assert_eq!(begins(&manifest(2, T0 - 4000, [0; 64])), Err(Refused::ManifestFirst));
    assert_eq!(begins(&manifest(7, T0 - 4000, [0; 64])), Err(Refused::ManifestFirst));
    // The first, and a later one that names the one before: a reader may begin from either.
    assert_eq!(begins(&m1()), Ok(()));
    assert_eq!(begins(&m2()), Ok(()));
    assert_eq!(begins(&manifest(7, T0 - 4000, [9; 64])), Ok(()));
    // No manifest is numbered 0. As in the model, one that names none is refused with the
    // others that are not the first and name none.
    assert_eq!(begins(&manifest(0, T0 - 5000, [0; 64])), Err(Refused::ManifestFirst));
}

#[test]
fn a_reader_starts_from_a_pinned_manifest_and_takes_only_the_next() {
    let mut w = bare(2);
    refuses(&mut w, Refused::NoManifest, |w| w.site.take_manifest(&manifest_message(&m2(), &[0, 1])));
    keep(w.site.pin_manifest(&m1().to_bytes_unchecked()).unwrap());
    assert_eq!(w.site.manifest_version(), Some(1));
    // 7.1: who runs each centre is read from the manifest held.
    assert_eq!(w.site.view().operators, vec![(1, 101), (2, 102)]);
    refuses(&mut w, Refused::State("a manifest is held"), |w| w.site.pin_manifest(&m2().to_bytes_unchecked()));
    // Not the next: numbered two above, naming another hash, not dated later.
    let m3 = manifest(3, T0 - 4000, m1().hash());
    refuses(&mut w, Refused::ManifestNext, |w| w.site.take_manifest(&manifest_message(&m3, &[0, 1])));
    let other_parent = manifest(2, T0 - 4000, [9; 64]);
    refuses(&mut w, Refused::ManifestNext, |w| w.site.take_manifest(&manifest_message(&other_parent, &[0, 1])));
    let same_date = manifest(2, T0 - 5000, m1().hash());
    refuses(&mut w, Refused::ManifestNext, |w| w.site.take_manifest(&manifest_message(&same_date, &[0, 1])));
    // A second manifest under the number of the pinned one: there is nothing to check it by.
    let twin = manifest(1, T0 - 4999, [0; 64]);
    refuses(&mut w, Refused::ManifestNext, |w| w.site.take_manifest(&manifest_message(&twin, &[0, 1])));
    assert_eq!(keep(w.site.take_manifest(&manifest_message(&m2(), &[0, 1])).unwrap()), Taken::New);
    assert_eq!(w.site.manifest_version(), Some(2));
    // The same one again changes nothing.
    let again = w.site.take_manifest(&manifest_message(&m2(), &[0, 1])).unwrap();
    assert!(again.store.is_none() && again.out == Taken::Same);
}

#[test]
fn a_manifest_needs_a_threshold_of_the_governance_keys_of_the_one_held() {
    let mut w = reader(2);
    // One signature where two are needed.
    refuses(&mut w, Refused::Threshold, |w| w.site.take_manifest(&manifest_message(&m2(), &[1])));
    // Two entries, one of which does not verify: "is not counted and refuses nothing".
    let mut msg = ManifestMessage::decode(&manifest_message(&m2(), &[0, 2])).unwrap();
    msg.signatures.0[1].signature.0[100] ^= 1;
    refuses(&mut w, Refused::Threshold, |w| w.site.take_manifest(&msg.to_bytes_unchecked()));
    // A signature placed at a key that did not make it does not count.
    let mut msg = ManifestMessage::decode(&manifest_message(&m2(), &[0, 1])).unwrap();
    msg.signatures.0[1].key_index = 2;
    refuses(&mut w, Refused::Threshold, |w| w.site.take_manifest(&msg.to_bytes_unchecked()));
    // A place beyond the keys does not count either.
    msg.signatures.0[1].key_index = 9;
    refuses(&mut w, Refused::Threshold, |w| w.site.take_manifest(&msg.to_bytes_unchecked()));
    // Two good ones and a bad one: taken.
    let mut msg = ManifestMessage::decode(&manifest_message(&m2(), &[0, 1, 2])).unwrap();
    msg.signatures.0[0].signature.0[100] ^= 1;
    assert_eq!(keep(w.site.take_manifest(&msg.to_bytes_unchecked()).unwrap()), Taken::New);
}

#[test]
fn a_manifest_drops_no_centre_and_does_not_do_without_witnesses() {
    let mut w = reader(2);
    let mut fewer = m2();
    fewer.centres.pop();
    refuses(&mut w, Refused::ManifestDrops, |w| w.site.take_manifest(&manifest_message(&fewer, &[0, 1])));
    let mut bare_of_witnesses = m2();
    bare_of_witnesses.witnesses.clear();
    bare_of_witnesses.quorum = 0;
    refuses(&mut w, Refused::ManifestDrops, |w| w.site.take_manifest(&manifest_message(&bare_of_witnesses, &[0, 1])));
    // A centre that stops is suspended, and stays named. The site then uses it no more.
    let mut suspended = m2();
    suspended.centres[1].status = 2;
    assert_eq!(keep(w.site.take_manifest(&manifest_message(&suspended, &[0, 1])).unwrap()), Taken::New);
    assert_eq!(w.site.view().stopped, vec![2]);
}

/// Ten years, in seconds: far ahead of the clock of a test and of the machine that runs it.
const FAR: u64 = 10 * 365 * 86_400;

/// 10.3: "Neither a manifest nor a policy table is held to the reader's clock. Governance
/// signs both, and a reader that held one back would refuse every snapshot that names it."
#[test]
fn a_manifest_is_not_held_to_the_readers_clock() {
    let mut w = reader(2);
    let l = registry_with(&w, None);
    let m = manifest(2, T0 + FAR, m1().hash());
    // A snapshot that names it is refused until the manifest is taken, and taken after.
    let s = snapshot(1, 1, T0 - 10, [0; 64], &l, &m, None);
    refuses(&mut w, Refused::ManifestBehind, |w| w.site.take_snapshot(&snapshot_message(&s, &m, &[0, 1, 2]), w.now));
    assert_eq!(keep(w.site.take_manifest(&manifest_message(&m, &[0, 1])).unwrap()), Taken::New);
    assert_eq!(w.site.manifest_version(), Some(2));
    assert_eq!(keep(w.site.take_snapshot(&snapshot_message(&s, &m, &[0, 1, 2]), w.now).unwrap()), Taken::New);
}

#[test]
fn two_manifests_under_one_number_are_told_and_change_nothing() {
    let mut w = reader(2);
    keep(w.site.take_manifest(&manifest_message(&m2(), &[0, 1])).unwrap());
    let twin = manifest(2, T0 - 3999, m1().hash());
    // Not validly signed, it is only refused.
    refuses(&mut w, Refused::ManifestNext, |w| w.site.take_manifest(&manifest_message(&twin, &[0])));
    assert!(w.site.alerts(w.now).is_empty());
    // Signed by a threshold of the keys that signed the one held: governance has signed twice.
    assert_eq!(keep(w.site.take_manifest(&manifest_message(&twin, &[0, 1])).unwrap()), Taken::Twice);
    assert_eq!(w.site.alerts(w.now), vec![Alert::ManifestSignedTwice { version: 2 }]);
    // "The reader keeps what it holds".
    let again = w.site.take_manifest(&manifest_message(&m2(), &[0, 1])).unwrap();
    assert_eq!(again.out, Taken::Same);
    // The alert is in what is stored.
    assert_eq!(Site::from_bytes(&w.site.to_bytes()).unwrap().alerts(w.now), vec![Alert::ManifestSignedTwice { version: 2 }]);
}

// ------------------------------------------------------------------ 10.3: the policy table

#[test]
fn a_policy_table_is_signed_under_the_manifest_held_and_numbered_above_the_one_held() {
    let mut w = reader(2);
    let t3 = table(3, T0 - 3000, 1);
    // It names another manifest.
    refuses(&mut w, Refused::TableManifest, |w| w.site.take_policy(&policy_message(&table(3, T0 - 3000, 2), &[0, 1])));
    refuses(&mut w, Refused::Threshold, |w| w.site.take_policy(&policy_message(&t3, &[2])));
    // A reader that holds no table holds number zero.
    refuses(&mut w, Refused::TableNext, |w| w.site.take_policy(&policy_message(&table(0, T0 - 3000, 1), &[0, 1])));
    assert_eq!(keep(w.site.take_policy(&policy_message(&t3, &[0, 1])).unwrap()), Taken::New);
    // What layers 2 to 4 take from it.
    let v = w.site.view();
    assert_eq!((v.policy_version, v.kex_trusted, v.flags, v.breaches.clone()), (3, 0b110, 0, vec![Breach { centre_id: 2, start: 1000, end: 2000 }]));
    // Not numbered above, or not dated later.
    refuses(&mut w, Refused::TableNext, |w| w.site.take_policy(&policy_message(&table(2, T0 - 2000, 1), &[0, 1])));
    refuses(&mut w, Refused::TableNext, |w| w.site.take_policy(&policy_message(&table(4, T0 - 3000, 1), &[0, 1])));
    // "Neither a manifest nor a policy table is held to the reader's clock."
    assert_eq!(keep(w.site.take_policy(&policy_message(&table(4, T0 + FAR, 1), &[0, 1])).unwrap()), Taken::New);
    assert_eq!(w.site.view().policy_version, 4);
}

#[test]
fn two_tables_under_one_number_are_told_and_the_same_one_is_not() {
    let mut w = reader(2);
    let t = table(3, T0 - 3000, 1);
    keep(w.site.take_policy(&policy_message(&t, &[0, 1])).unwrap());
    let again = w.site.take_policy(&policy_message(&t, &[1, 2])).unwrap();
    assert!(again.store.is_none() && again.out == Taken::Same);
    let mut twin = t.clone();
    twin.kex_trusted = 0;
    refuses(&mut w, Refused::Threshold, |w| w.site.take_policy(&policy_message(&twin, &[0])));
    assert_eq!(keep(w.site.take_policy(&policy_message(&twin, &[0, 1])).unwrap()), Taken::Twice);
    assert_eq!(w.site.alerts(w.now), vec![Alert::TableSignedTwice { version: 3 }]);
    assert_eq!(w.site.view().kex_trusted, 0b110);
}

#[test]
fn the_table_stays_in_force_across_a_change_of_manifest() {
    let mut w = reader(2);
    keep(w.site.take_policy(&policy_message(&table(3, T0 - 3000, 1), &[0, 1])).unwrap());
    keep(w.site.take_manifest(&manifest_message(&m2(), &[0, 1])).unwrap());
    assert_eq!(w.site.view().policy_version, 3);
    assert_eq!(w.site.view().breaches.len(), 1);
    // One signed under the manifest before is refused. One under the new manifest replaces it.
    refuses(&mut w, Refused::TableManifest, |w| w.site.take_policy(&policy_message(&table(4, T0 - 2000, 1), &[0, 1])));
    assert_eq!(keep(w.site.take_policy(&policy_message(&table(4, T0 - 2000, 2), &[0, 1])).unwrap()), Taken::New);
}

// ------------------------------------------------------------------ 10.3: snapshots

#[test]
fn rule_1_the_centre_is_active_in_the_manifest_held() {
    let mut w = reader(2);
    let l = registry_with(&w, None);
    let mut s = snapshot(1, 1, T0 - 10, [0; 64], &l, &m1(), None);
    let good = snapshot_message(&s, &m1(), &[]);
    // A centre the manifest does not name. Its signature is another centre's, which is beside
    // the point.
    s.centre_id = 3;
    let mut msg = SnapshotMessage::decode(&good).unwrap();
    msg.shown.snapshot = s;
    refuses(&mut w, Refused::CentreInactive, |w| w.site.take_snapshot(&msg.to_bytes_unchecked(), w.now));
    assert_eq!(keep(w.site.take_snapshot(&good, w.now).unwrap()), Taken::New);
    // A centre the manifest suspends.
    let mut suspended = m2();
    suspended.centres[0].status = 2;
    keep(w.site.take_manifest(&manifest_message(&suspended, &[0, 1])).unwrap());
    let s = snapshot(1, 3, T0 - 5, [0; 64], &l, &suspended, None);
    refuses(&mut w, Refused::CentreInactive, |w| w.site.take_snapshot(&snapshot_message(&s, &suspended, &[]), w.now));
}

#[test]
fn rule_2_the_snapshot_names_no_newer_manifest_and_the_same_hash_for_the_same_number() {
    let mut w = reader(2);
    let l = registry_with(&w, None);
    let newer = snapshot(1, 1, T0 - 10, [0; 64], &l, &m2(), None);
    refuses(&mut w, Refused::ManifestBehind, |w| w.site.take_snapshot(&snapshot_message(&newer, &m2(), &[]), w.now));
    let mut other = snapshot(1, 1, T0 - 10, [0; 64], &l, &m1(), None);
    other.manifest_hash = Bytes([5; 64]);
    refuses(&mut w, Refused::ManifestHash, |w| w.site.take_snapshot(&snapshot_message(&other, &m1(), &[]), w.now));
    // "A reader that is behind on the manifest ... fetches it first, and tries again."
    keep(w.site.take_manifest(&manifest_message(&m2(), &[0, 1])).unwrap());
    assert_eq!(keep(w.site.take_snapshot(&snapshot_message(&newer, &m2(), &[]), w.now).unwrap()), Taken::New);
    // "A snapshot MAY name an older manifest than the reader holds."
    let older = snapshot(1, 3, T0 - 5, [0; 64], &l, &m1(), None);
    assert_eq!(keep(w.site.take_snapshot(&snapshot_message(&older, &m1(), &[]), w.now).unwrap()), Taken::New);
}

#[test]
fn rule_3_the_centres_snapshot_key_signed_it() {
    let mut w = reader(2);
    let l = registry_with(&w, None);
    let s = snapshot(1, 1, T0 - 10, [0; 64], &l, &m1(), None);
    let good = snapshot_message(&s, &m1(), &[]);
    // Signed by centre 2's key.
    let mut msg = SnapshotMessage::decode(&good).unwrap();
    msg.shown.signature = Some(sign1(&keys().snapshot[1], &s.signed_message()));
    refuses(&mut w, Refused::SnapshotSignature, |w| w.site.take_snapshot(&msg.to_bytes_unchecked(), w.now));
    // Carried with no signature of the centre, as a witness may serve it.
    msg.shown.signature = None;
    msg.shown.flags = 0;
    refuses(&mut w, Refused::SnapshotSignature, |w| w.site.take_snapshot(&msg.to_bytes_unchecked(), w.now));
    // One field changed after signing.
    let mut msg = SnapshotMessage::decode(&good).unwrap();
    msg.shown.snapshot.n += 1;
    refuses(&mut w, Refused::SnapshotSignature, |w| w.site.take_snapshot(&msg.to_bytes_unchecked(), w.now));
    assert!(w.site.take_snapshot(&good, w.now).is_ok());
}

#[test]
fn rule_4_the_snapshot_is_in_date() {
    let w0 = reader(2);
    let l = registry_with(&w0, None);
    let cases = [(T0 - 86_401, Some(Refused::SnapshotOld)), (T0 - 86_400, None), (T0 + 301, Some(Refused::SnapshotAhead)), (T0 + 300, None)];
    for (time, want) in cases {
        let mut w = reader(2);
        let msg = snapshot_message(&snapshot(1, 1, time, [0; 64], &l, &m1(), None), &m1(), &[]);
        match want {
            Some(r) => refuses(&mut w, r, |w| w.site.take_snapshot(&msg, w.now)),
            None => assert_eq!(keep(w.site.take_snapshot(&msg, w.now).unwrap()), Taken::New),
        }
    }
}

#[test]
fn rule_5_a_reader_is_never_walked_back() {
    let mut w = reader(2);
    let l = registry_with(&w, None);
    let s5 = snapshot(1, 5, T0 - 100, [0; 64], &l, &m1(), None);
    let m5 = snapshot_message(&s5, &m1(), &[]);
    keep(w.site.take_snapshot(&m5, w.now).unwrap());
    let s4 = snapshot(1, 4, T0 - 200, [0; 64], &l, &m1(), None);
    refuses(&mut w, Refused::SnapshotBelow, |w| w.site.take_snapshot(&snapshot_message(&s4, &m1(), &[]), w.now));
    // Numbered higher and not dated later.
    let s7 = snapshot(1, 7, T0 - 100, [0; 64], &l, &m1(), None);
    refuses(&mut w, Refused::SnapshotTime, |w| w.site.take_snapshot(&snapshot_message(&s7, &m1(), &[]), w.now));
    // The same one again is the one held.
    assert_eq!(keep(w.site.take_snapshot(&m5, w.now).unwrap()), Taken::Same);
    // A new manifest drops every snapshot, and keeps the highest number.
    keep(w.site.take_manifest(&manifest_message(&m2(), &[0, 1])).unwrap());
    refuses(&mut w, Refused::AnswerSnapshot, |w| w.site.take_answer(1, &answer(1, 5, &l, &w.site.site_id()), w.now));
    refuses(&mut w, Refused::SnapshotBelow, |w| w.site.take_snapshot(&snapshot_message(&s4, &m1(), &[]), w.now));
    let s7 = snapshot(1, 7, T0 - 50, [0; 64], &l, &m1(), None);
    assert_eq!(keep(w.site.take_snapshot(&snapshot_message(&s7, &m1(), &[]), w.now).unwrap()), Taken::New);
}

#[test]
fn rule_6_the_snapshot_names_no_newer_table_and_the_same_hash_for_the_same_number() {
    let mut w = reader(2);
    let l = registry_with(&w, None);
    let t = table(3, T0 - 3000, 1);
    // No table is held: a snapshot that names one is ahead of the reader.
    let with = snapshot(1, 1, T0 - 10, [0; 64], &l, &m1(), Some(&t));
    let msg = snapshot_message(&with, &m1(), &[]);
    refuses(&mut w, Refused::TableBehind, |w| w.site.take_snapshot(&msg, w.now));
    // "A snapshot that names table 0 is compared with no hash."
    let mut odd = snapshot(2, 1, T0 - 10, [0; 64], &l, &m1(), None);
    odd.policy_hash = Bytes([1; 64]);
    assert_eq!(keep(w.site.take_snapshot(&snapshot_message(&odd, &m1(), &[]), w.now).unwrap()), Taken::New);
    keep(w.site.take_policy(&policy_message(&t, &[0, 1])).unwrap());
    assert_eq!(keep(w.site.take_snapshot(&msg, w.now).unwrap()), Taken::New);
    let mut other = snapshot(1, 3, T0 - 5, [0; 64], &l, &m1(), Some(&t));
    other.policy_hash = Bytes([1; 64]);
    refuses(&mut w, Refused::TableHash, |w| w.site.take_snapshot(&snapshot_message(&other, &m1(), &[]), w.now));
    // A centre slow to take the table is still read, and table 0 has no hash to compare.
    let older = snapshot(1, 3, T0 - 5, [0; 64], &l, &m1(), None);
    assert_eq!(keep(w.site.take_snapshot(&snapshot_message(&older, &m1(), &[]), w.now).unwrap()), Taken::New);
    let mut odd = snapshot(2, 3, T0 - 5, [0; 64], &l, &m1(), None);
    odd.policy_hash = Bytes([1; 64]);
    assert_eq!(keep(w.site.take_snapshot(&snapshot_message(&odd, &m1(), &[]), w.now).unwrap()), Taken::New);
}

#[test]
fn a_reader_that_has_taken_no_table_holds_number_zero() {
    // 10.3: "no centre is compromised, no break is declared, and of the key exchanges of
    // section 5.9 only identifier 1 is trusted."
    let mut w = reader(2);
    let v = w.site.view().clone();
    assert_eq!((v.policy_version, v.kex_trusted, v.flags, v.breaches.len()), (0, 0b10, 0, 0));
    assert_eq!(v.trusted(), 0b10);
    // A table says otherwise from then on: this one trusts identifiers 1 and 2.
    let mut first = table(1, T0 - 3000, 1);
    first.flags = 1;
    keep(w.site.take_policy(&policy_message(&first, &[0, 1])).unwrap());
    assert_eq!(w.site.view().kex_trusted, 0b110);
    assert!(w.site.view().break_declared() && !v.break_declared());
    // Number 0 is held, so a table numbered 0 is not above it.
    let mut w = reader(2);
    refuses(&mut w, Refused::TableNext, |w| w.site.take_policy(&policy_message(&table(0, T0 - 3000, 1), &[0, 1])));
}

#[test]
fn a_snapshot_is_witnessed_by_a_quorum_under_the_manifest_held() {
    let mut w = reader(2);
    let l = registry_with(&w, Some(own(&w)));
    let id = w.site.site_id();
    let s = snapshot(1, 1, T0 - 10, [0; 64], &l, &m1(), None);
    // Two of four, where the quorum is three.
    keep(w.site.take_snapshot(&snapshot_message(&s, &m1(), &[0, 1]), w.now).unwrap());
    assert!(!keep(w.site.take_answer(1, &answer(1, 1, &l, &id), w.now).unwrap()).witnessed);
    // Three, of which one signed under another manifest: "MUST NOT be counted".
    let mut msg = SnapshotMessage::decode(&snapshot_message(&s, &m1(), &[0, 1])).unwrap();
    msg.shown.witness_signatures.push(WitnessSignature { witness_id: 3, signature: sign1(&keys().witness[2], &s.witness_message(&m2().hash())) });
    assert_eq!(keep(w.site.take_snapshot(&msg.to_bytes_unchecked(), w.now).unwrap()), Taken::Same);
    assert!(!w.site.entry(1).unwrap().witnessed);
    // One of three under a name the manifest does not have.
    let mut msg = SnapshotMessage::decode(&snapshot_message(&s, &m1(), &[0, 1, 2])).unwrap();
    msg.shown.witness_signatures[2].witness_id = 9;
    keep(w.site.take_snapshot(&msg.to_bytes_unchecked(), w.now).unwrap());
    assert!(!w.site.entry(1).unwrap().witnessed);
    // Three of four.
    assert_eq!(keep(w.site.take_snapshot(&snapshot_message(&s, &m1(), &[0, 1, 2]), w.now).unwrap()), Taken::Same);
    let e = w.site.entry(1).unwrap();
    // The entry read under it is kept when the same snapshot comes again.
    assert!(e.witnessed && e.entry == Some(own(&w)));
    // A quorum once seen on these bytes stands, when the snapshot is shown again with fewer.
    assert_eq!(keep(w.site.take_snapshot(&snapshot_message(&s, &m1(), &[0, 1]), w.now).unwrap()), Taken::Same);
    assert!(w.site.entry(1).unwrap().witnessed);
    // It is the quorum of that snapshot, and of no later one.
    let next = snapshot(1, 3, T0 - 5, [0; 64], &l, &m1(), None);
    assert_eq!(keep(w.site.take_snapshot(&snapshot_message(&next, &m1(), &[0, 1]), w.now).unwrap()), Taken::New);
    assert!(!keep(w.site.take_answer(1, &answer(1, 3, &l, &id), w.now).unwrap()).witnessed);
}

#[test]
fn witnesses_sign_under_the_manifest_the_reader_holds_whatever_the_snapshot_names() {
    // The reader holds manifest 2. The snapshot names manifest 1, which it may (10.3).
    let mut w = reader(2);
    keep(w.site.take_manifest(&manifest_message(&m2(), &[0, 1])).unwrap());
    let l = registry_with(&w, Some(own(&w)));
    let id = w.site.site_id();
    let s = snapshot(1, 1, T0 - 10, [0; 64], &l, &m1(), None);
    // Three signatures made under manifest 1: "A signature made under any other manifest MUST
    // NOT be counted."
    keep(w.site.take_snapshot(&snapshot_message(&s, &m1(), &[0, 1, 2]), w.now).unwrap());
    assert!(!keep(w.site.take_answer(1, &answer(1, 1, &l, &id), w.now).unwrap()).witnessed);
    // The same three, made under manifest 2.
    keep(w.site.take_snapshot(&snapshot_message(&s, &m2(), &[0, 1, 2]), w.now).unwrap());
    assert!(w.site.entry(1).unwrap().witnessed);
}

#[test]
fn two_snapshots_under_one_number_are_kept_and_the_centre_is_used_no_more() {
    let mut w = world(2);
    keep(w.site.pin_manifest(&m1().to_bytes_unchecked()).unwrap());
    let l = registry_with(&w, None);
    let a = snapshot(1, 4, T0 - 100, [0; 64], &l, &m1(), None);
    let ma = snapshot_message(&a, &m1(), &[]);
    keep(w.site.take_snapshot(&ma, w.now).unwrap());
    let mut b = a.clone();
    b.root = Bytes([8; 64]);
    // The second, with a signature that is not the centre's, proves nothing.
    let mut unsigned = SnapshotMessage::decode(&ma).unwrap();
    unsigned.shown.snapshot = b.clone();
    refuses(&mut w, Refused::SnapshotSignature, |w| w.site.take_snapshot(&unsigned.to_bytes_unchecked(), w.now));
    assert!(w.site.evidence(1).is_none());
    // Signed by the centre, it is proof, however old: this one is dated two days back.
    b.time = T0 - 2 * 86_400;
    let mb = snapshot_message(&b, &m1(), &[]);
    assert_eq!(keep(w.site.take_snapshot(&mb, w.now).unwrap()), Taken::Evidence);
    let ((s1, sig1), (s2, sig2)) = w.site.evidence(1).expect("both are kept, with their signatures");
    assert_eq!((s1, s2), (a.to_bytes_unchecked(), b.to_bytes_unchecked()));
    let key = keys().snapshot[0].identity().unwrap();
    assert!(verify(&key, &a.signed_message(), &sig1).is_ok() && verify(&key, &b.signed_message(), &sig2).is_ok());
    assert!(w.site.alerts(w.now).contains(&Alert::TwoHistories { centre_id: 1 }));
    // "stop using that centre": no snapshot of it is taken, and no ticket.
    let later = snapshot(1, 5, T0 - 50, a.hash(), &l, &m1(), None);
    refuses(&mut w, Refused::CentreInactive, |w| w.site.take_snapshot(&snapshot_message(&later, &m1(), &[]), w.now));
    assert_eq!(w.site.view().stopped, vec![1]);
    // The snapshot it held from that centre is held no more: no entry is read under it.
    let id = w.site.site_id();
    refuses(&mut w, Refused::AnswerSnapshot, |w| w.site.take_answer(1, &answer(1, 4, &l, &id), w.now));
    let sent = w.contact(&[0], 2, false).build();
    refuses(&mut w, Refused::CentreInactive, |w| w.first_contact(&sent));
    let sent = w.contact(&[1], 2, false).build();
    assert!(w.first_contact(&sent).is_ok());
    // "It stays stopped under every later manifest, whatever snapshot key the centre is then
    // given", and after a restart. Manifest 2 gives centre 1 the key that centre 2 had.
    let mut next = m2();
    next.centres[0].key = next.centres[1].key;
    keep(w.site.take_manifest(&manifest_message(&next, &[0, 1])).unwrap());
    assert_eq!(w.site.view().stopped, vec![1]);
    let fresh = snapshot(1, 9, T0 - 20, [0; 64], &l, &next, None);
    let mut shown = SnapshotMessage::decode(&snapshot_message(&fresh, &next, &[])).unwrap();
    shown.shown.signature = Some(common::sign1(&keys().snapshot[1], &fresh.signed_message()));
    refuses(&mut w, Refused::CentreInactive, |w| w.site.take_snapshot(&shown.to_bytes_unchecked(), w.now));
    let other = snapshot(2, 9, T0 - 20, [0; 64], &l, &next, None);
    assert_eq!(keep(w.site.take_snapshot(&snapshot_message(&other, &next, &[]), w.now).unwrap()), Taken::New);
    assert!(Site::from_bytes(&w.site.to_bytes()).unwrap().evidence(1).is_some());
}

#[test]
fn a_snapshot_one_above_that_names_another_parent_is_proof_too() {
    let mut w = reader(2);
    let l = registry_with(&w, None);
    let a = snapshot(1, 4, T0 - 100, [0; 64], &l, &m1(), None);
    keep(w.site.take_snapshot(&snapshot_message(&a, &m1(), &[]), w.now).unwrap());
    // One above, naming the one held: the next.
    let b = snapshot(1, 5, T0 - 50, a.hash(), &l, &m1(), None);
    assert_eq!(keep(w.site.take_snapshot(&snapshot_message(&b, &m1(), &[]), w.now).unwrap()), Taken::New);
    // One above that, naming something else.
    let c = snapshot(1, 6, T0 - 20, a.hash(), &l, &m1(), None);
    assert_eq!(keep(w.site.take_snapshot(&snapshot_message(&c, &m1(), &[]), w.now).unwrap()), Taken::Evidence);
    // Two above says nothing of the chain between.
    let mut w = reader(2);
    keep(w.site.take_snapshot(&snapshot_message(&a, &m1(), &[]), w.now).unwrap());
    assert_eq!(keep(w.site.take_snapshot(&snapshot_message(&c, &m1(), &[]), w.now).unwrap()), Taken::New);
}

#[test]
fn a_second_snapshot_is_proof_whatever_hash_it_names_for_the_manifest() {
    // Rule 2 refuses a snapshot that names the manifest's number with another hash. Signed by
    // the centre under a number the reader holds another snapshot for, it is proof first.
    let mut w = reader(2);
    let l = registry_with(&w, None);
    let a = snapshot(1, 4, T0 - 100, [0; 64], &l, &m1(), None);
    keep(w.site.take_snapshot(&snapshot_message(&a, &m1(), &[]), w.now).unwrap());
    let mut b = a.clone();
    b.manifest_hash = Bytes([5; 64]);
    // Not signed by the centre, it proves nothing and is refused for its signature.
    let mut unsigned = SnapshotMessage::decode(&snapshot_message(&a, &m1(), &[])).unwrap();
    unsigned.shown.snapshot = b.clone();
    refuses(&mut w, Refused::SnapshotSignature, |w| w.site.take_snapshot(&unsigned.to_bytes_unchecked(), w.now));
    assert_eq!(keep(w.site.take_snapshot(&snapshot_message(&b, &m1(), &[]), w.now).unwrap()), Taken::Evidence);
    assert!(w.site.evidence(1).is_some());
    // Under a number the reader holds nothing for, it is a snapshot that rule 2 refuses.
    let mut c = snapshot(2, 4, T0 - 100, [0; 64], &l, &m1(), None);
    c.manifest_hash = Bytes([5; 64]);
    refuses(&mut w, Refused::ManifestHash, |w| w.site.take_snapshot(&snapshot_message(&c, &m1(), &[]), w.now));
    // One that names a newer manifest is refused before its signature is looked at.
    let mut w = reader(2);
    keep(w.site.take_snapshot(&snapshot_message(&a, &m1(), &[]), w.now).unwrap());
    let mut d = a.clone();
    d.manifest_version = 2;
    refuses(&mut w, Refused::ManifestBehind, |w| w.site.take_snapshot(&snapshot_message(&d, &m1(), &[]), w.now));
    assert!(w.site.evidence(1).is_none());
}

// ------------------------------------------------------------------ 10.4, 10.7: the site's own entry

#[test]
fn the_site_reads_its_entry_by_a_proof_under_the_snapshot_held() {
    let mut w = reader(2);
    let e = own(&w);
    let l = registry_with(&w, Some(e.clone()));
    let id = w.site.site_id();
    refuses(&mut w, Refused::AnswerSnapshot, |w| w.site.take_answer(1, &answer(1, 1, &l, &id), w.now));
    let v = read(&mut w, 1, T0 - 10, &l).unwrap();
    assert_eq!((v.centre_id, v.seq, v.time, v.witnessed, v.entry.clone()), (1, 1, T0 - 10, true, Some(e)));
    assert_eq!(w.site.entry(1), Some(v));
    assert!(w.site.alerts(w.now).is_empty());
    // An answer under another snapshot than the one held, or for a centre not read.
    refuses(&mut w, Refused::AnswerSnapshot, |w| w.site.take_answer(1, &answer(1, 2, &l, &id), w.now));
    refuses(&mut w, Refused::AnswerSnapshot, |w| w.site.take_answer(2, &answer(2, 1, &l, &id), w.now));
    // 12.11: "it checks that the answer names the centre it asked". Centre 2 was asked, and
    // the answer is centre 1's, good under the snapshot held from centre 1.
    refuses(&mut w, Refused::AnswerSnapshot, |w| w.site.take_answer(2, &answer(1, 1, &l, &id), w.now));
    refuses(&mut w, Refused::AnswerSnapshot, |w| w.site.take_answer(1, &answer(2, 1, &l, &id), w.now));
    // "A reader MUST NOT act on a snapshot more than 24 hours old."
    let old = T0 - 10 + 86_400;
    assert!(w.site.take_answer(1, &answer(1, 1, &l, &id), old).is_ok());
    refuses(&mut w, Refused::SnapshotOld, |w| w.site.take_answer(1, &answer(1, 1, &l, &id), old + 1));
}

#[test]
fn a_proof_that_does_not_hold_is_refused() {
    let mut w = reader(2);
    let l = registry_with(&w, Some(own(&w)));
    let id = w.site.site_id();
    let s = snapshot(1, 1, T0 - 10, [0; 64], &l, &m1(), None);
    keep(w.site.take_snapshot(&snapshot_message(&s, &m1(), &[]), w.now).unwrap());
    let good = SiteAnswer::decode(&answer(1, 1, &l, &id)).unwrap();
    let mut bent = |change: &dyn Fn(&mut SiteAnswer)| {
        let mut a = good.clone();
        change(&mut a);
        refuses(&mut w, Refused::Proof, |w| w.site.take_answer(1, &a.to_bytes_unchecked(), w.now));
    };
    // Another site's leaf, proved well.
    bent(&|a| a.proof = SiteAnswer::decode(&answer(1, 1, &l, &[0x10; 16])).unwrap().proof);
    // A sibling changed, a path too short, a position that is another leaf's.
    bent(&|a| a.proof.leaves[0].siblings[0].0[0] ^= 1);
    bent(&|a| {
        a.proof.leaves[0].siblings.pop();
    });
    bent(&|a| a.proof.leaves[0].index += 1);
    // The entry changed by one bit.
    bent(&|a| a.proof.leaves[0].leaf.value.0[0] ^= 1);
    // Two leaves that are not neighbours, around the site: the first leaf and the last.
    bent(&|a| a.proof = Proof { leaves: vec![l.proof_leaf(0).unwrap(), l.proof_leaf(l.0.len() as u32 - 1).unwrap()] });
    // Two neighbours that the site does not lie between.
    bent(&|a| a.proof = Proof { leaves: vec![l.proof_leaf(0).unwrap(), l.proof_leaf(1).unwrap()] });
    // Two neighbours of which the site is one: it does not lie strictly between.
    let at = l.0.iter().position(|x| x.key.0 == id).unwrap() as u32;
    bent(&|a| a.proof = Proof { leaves: vec![l.proof_leaf(at).unwrap(), l.proof_leaf(at + 1).unwrap()] });
    bent(&|a| a.proof = Proof { leaves: vec![l.proof_leaf(at - 1).unwrap(), l.proof_leaf(at).unwrap()] });
    // The two leaves of a good proof of absence, in the other order.
    let without = registry_with(&w, None);
    assert!(w.site.take_answer(1, &good.to_bytes_unchecked(), w.now).is_ok());
    let s = snapshot(1, 3, T0 - 5, [0; 64], &without, &m1(), None);
    keep(w.site.take_snapshot(&snapshot_message(&s, &m1(), &[]), w.now).unwrap());
    let mut absent = SiteAnswer::decode(&answer(1, 3, &without, &id)).unwrap();
    assert_eq!(absent.proof.leaves.len(), 2);
    absent.proof.leaves.reverse();
    refuses(&mut w, Refused::Proof, |w| w.site.take_answer(1, &absent.to_bytes_unchecked(), w.now));
    absent.proof.leaves.reverse();
    // Each of the two is under the root: a path that fits no root spoils either.
    for i in [0, 1] {
        let mut off = absent.clone();
        off.proof.leaves[i].siblings[0].0[0] ^= 1;
        refuses(&mut w, Refused::Proof, |w| w.site.take_answer(1, &off.to_bytes_unchecked(), w.now));
    }
    let v = keep(w.site.take_answer(1, &absent.to_bytes_unchecked(), w.now).unwrap());
    assert_eq!(v.entry, None);
    assert_eq!(w.site.alerts(w.now), vec![Alert::Absent { centre_id: 1 }]);
}

#[test]
fn present_says_what_the_proof_shows() {
    // 12.11: the reader checks "that the proof shows the key present where `present` is 1 and
    // absent where it is 0".
    let mut w = reader(2);
    let id = w.site.site_id();
    let with = registry_with(&w, Some(own(&w)));
    let s = snapshot(1, 1, T0 - 10, [0; 64], &with, &m1(), None);
    keep(w.site.take_snapshot(&snapshot_message(&s, &m1(), &[]), w.now).unwrap());
    let good = SiteAnswer::decode(&answer(1, 1, &with, &id)).unwrap();
    assert_eq!((good.present, good.signed.is_some(), good.proof.leaves.len()), (1, true, 1));
    // The key is there, and the answer says it is not.
    let denied = SiteAnswer { present: 0, signed: None, ..good.clone() };
    refuses(&mut w, Refused::AnswerPresent, |w| w.site.take_answer(1, &denied.to_bytes_unchecked(), w.now));
    assert!(w.site.take_answer(1, &good.to_bytes_unchecked(), w.now).is_ok());
    // The key is not there, and the answer says it is.
    let without = registry_with(&w, None);
    let s = snapshot(1, 3, T0 - 5, [0; 64], &without, &m1(), None);
    keep(w.site.take_snapshot(&snapshot_message(&s, &m1(), &[]), w.now).unwrap());
    let absent = SiteAnswer::decode(&answer(1, 3, &without, &id)).unwrap();
    assert_eq!((absent.present, absent.signed.is_some(), absent.proof.leaves.len()), (0, false, 2));
    let claimed = SiteAnswer { present: 1, signed: good.signed.clone(), ..absent.clone() };
    refuses(&mut w, Refused::AnswerPresent, |w| w.site.take_answer(1, &claimed.to_bytes_unchecked(), w.now));
    assert!(w.site.take_answer(1, &absent.to_bytes_unchecked(), w.now).is_ok());
}

#[test]
fn the_site_tells_its_owner_what_its_entry_shows() {
    let mut w = world(1);
    keep(w.site.pin_manifest(&m1().to_bytes_unchecked()).unwrap());
    // "A site tells its operator of any centre from which it holds nothing in date".
    assert_eq!(of_centres(&w, w.now), vec![Alert::Unread { centre_id: 1 }]);
    let mut e = own(&w);
    let l = registry_with(&w, Some(e.clone()));
    // The snapshot alone is not a reading of the entry.
    let s = snapshot(1, 1, T0 - 10, [0; 64], &l, &m1(), None);
    keep(w.site.take_snapshot(&snapshot_message(&s, &m1(), &[]), w.now).unwrap());
    assert_eq!(of_centres(&w, w.now), vec![Alert::Unread { centre_id: 1 }]);
    read(&mut w, 1, T0 - 10, &l).unwrap();
    assert!(of_centres(&w, w.now).is_empty());
    // It is in date for 24 hours, to the second.
    assert!(of_centres(&w, T0 - 10 + 86_400).is_empty());
    assert_eq!(of_centres(&w, T0 - 10 + 86_401), vec![Alert::Unread { centre_id: 1 }]);
    // "It tells its owner at once if an entry names another identity key, or announces one."
    e.pending = Bytes([6; 32]);
    e.pending_from = T0 + 7 * 86_400;
    e.status = 2;
    let l = registry_with(&w, Some(e.clone()));
    read(&mut w, 3, T0 - 5, &l).unwrap();
    assert_eq!(of_centres(&w, w.now), vec![Alert::Announced { centre_id: 1, pending: [6; 32], pending_from: T0 + 7 * 86_400 }, Alert::Suspended { centre_id: 1 }]);
    let mut e = own(&w);
    e.identity_hash = Bytes([7; 32]);
    let l = registry_with(&w, Some(e));
    read(&mut w, 5, T0 - 2, &l).unwrap();
    assert_eq!(of_centres(&w, w.now), vec![Alert::OtherIdentity { centre_id: 1 }]);
}

/// What the witness at place `i` (0 to 3: its number is `i + 1`) serves for centre `c`: the
/// snapshot with the centre's signature and its own made under `m`, and the proof alone.
fn served(w: &World, c: u16, seq: u64, time: u64, l: &Leaves, m: &Manifest, i: usize) -> (Vec<u8>, Vec<u8>) {
    let s = snapshot(c, seq, time, [0; 64], l, m, None);
    (snapshot_message(&s, m, &[i]), witness_answer(c, seq, l, &w.site.site_id()))
}

/// The owner reads its entry for centre 1 at the witness at place `i`.
fn reading(w: &mut World, i: usize, seq: u64, l: &Leaves, m: &Manifest) -> Result<minicrypt_sitekit::WitnessView, Refused> {
    let (msg, ans) = served(w, 1, seq, T0 - 100, l, m, i);
    Ok(keep(w.site.read_witness(i as u16 + 1, 1, &msg, &ans)?))
}

/// What the owner is told of the witnesses.
fn of_witnesses(w: &World) -> Vec<Alert> {
    w.site.alerts(w.now).into_iter().filter(|a| matches!(a, Alert::WitnessUnread { .. } | Alert::WitnessAnnounced { .. } | Alert::WitnessOtherIdentity { .. })).collect()
}

fn unread_at(w: &World, centre: u16) -> Vec<u16> {
    let at = |a| match a {
        Alert::WitnessUnread { centre_id, witness_id } if centre_id == centre => Some(witness_id),
        _ => None,
    };
    w.site.alerts(w.now).into_iter().filter_map(at).collect()
}

/// What the owner is told of anything else.
fn of_centres(w: &World, now: u64) -> Vec<Alert> {
    w.site.alerts(now).into_iter().filter(|a| !of_witnesses(w).contains(a)).collect()
}

#[test]
fn a_reading_at_a_witness_counts_only_with_that_witnesss_signature_under_the_manifest_held() {
    // 10.7: "So the owner reads its entry at each witness, under that witness's signature,
    // and objects to every announcement it finds." "A reading counts only with the witness's
    // signature under the manifest the owner holds, and a witness serves nothing else."
    let mut w = reader(2);
    let mut e = own(&w);
    e.pending = Bytes([6; 32]);
    e.pending_from = 12345;
    let l = registry_with(&w, Some(e.clone()));
    let id = w.site.site_id();
    // A snapshot a month old: a witness serves the latest it has signed, whatever its age.
    let s = snapshot(1, 3, T0 - 30 * 86_400, [0; 64], &l, &m1(), None);
    let by_2 = snapshot_message(&s, &m1(), &[1]);
    let ans = witness_answer(1, 3, &l, &id);
    // Nothing is held of it until a reading counts.
    refuses(&mut w, Refused::WitnessSignature, |w| w.site.read_witness(1, 1, &by_2, &ans));
    // No witness's signature at all: what a centre serves, or anybody on the path.
    let by_none = snapshot_message(&s, &m1(), &[]);
    refuses(&mut w, Refused::WitnessSignature, |w| w.site.read_witness(2, 1, &by_none, &ans));
    // Witness 3's signature made under another manifest than the one held.
    let mut under_other = SnapshotMessage::decode(&by_none).unwrap();
    under_other.shown.witness_signatures.push(WitnessSignature { witness_id: 3, signature: sign1(&keys().witness[2], &s.witness_message(&m2().hash())) });
    refuses(&mut w, Refused::WitnessSignature, |w| w.site.read_witness(3, 1, &under_other.to_bytes_unchecked(), &ans));
    // Witness 2's signature under witness 3's number.
    let mut renamed = SnapshotMessage::decode(&by_2).unwrap();
    renamed.shown.witness_signatures[0].witness_id = 3;
    refuses(&mut w, Refused::WitnessSignature, |w| w.site.read_witness(3, 1, &renamed.to_bytes_unchecked(), &ans));
    // A witness that the manifest held does not name, whatever it signed.
    renamed.shown.witness_signatures[0].witness_id = 9;
    refuses(&mut w, Refused::WitnessUnknown, |w| w.site.read_witness(9, 1, &renamed.to_bytes_unchecked(), &ans));
    // Asked of witness 2, whose signature it carries, it counts.
    let step = w.site.read_witness(2, 1, &by_2, &ans).unwrap();
    assert!(step.store.is_some());
    let v = step.out;
    assert_eq!((v.witness_id, v.centre_id, v.seq, v.time, v.entry.clone()), (2, 1, 3, T0 - 30 * 86_400, Some(e)));
    // An answer for another snapshot, and a proof that does not hold under this one.
    refuses(&mut w, Refused::AnswerSnapshot, |w| w.site.read_witness(2, 1, &by_2, &witness_answer(1, 4, &l, &id)));
    refuses(&mut w, Refused::AnswerSnapshot, |w| w.site.read_witness(2, 1, &by_2, &witness_answer(2, 3, &l, &id)));
    let other = registry_with(&w, None);
    refuses(&mut w, Refused::Proof, |w| w.site.read_witness(2, 1, &by_2, &witness_answer(1, 3, &other, &id)));
    // The centre asked for is centre 1. What is served for centre 2 is not an answer.
    let s2 = snapshot(2, 3, T0 - 30 * 86_400, [0; 64], &l, &m1(), None);
    let msg2 = snapshot_message(&s2, &m1(), &[1]);
    assert!(w.site.read_witness(2, 2, &msg2, &witness_answer(2, 3, &l, &id)).is_ok());
    refuses(&mut w, Refused::AnswerSnapshot, |w| w.site.read_witness(2, 1, &msg2, &witness_answer(2, 3, &l, &id)));
    refuses(&mut w, Refused::AnswerSnapshot, |w| w.site.read_witness(2, 2, &by_2, &witness_answer(1, 3, &l, &id)));
    refuses(&mut w, Refused::AnswerSnapshot, |w| w.site.read_witness(2, 2, &by_2, &witness_answer(2, 3, &l, &id)));
    // The centre's own signature is not what makes a reading count: without it the witness's
    // signature is still the witness's.
    let mut bare = SnapshotMessage::decode(&by_2).unwrap();
    bare.shown.signature = None;
    bare.shown.flags = 0;
    assert!(w.site.read_witness(2, 1, &bare.to_bytes_unchecked(), &ans).is_ok());
    // 12.11: "A witness sends the proof alone, with `present` 0 whatever the proof shows."
    // `present` is 0 above, and the proof shows the entry. "Of a witness's answer the proof
    // alone says which": an answer that says 1 is read by its proof like any other.
    assert_eq!(SiteAnswer::decode(&ans).unwrap().present, 0);
    assert_eq!(keep(w.site.read_witness(2, 1, &by_2, &answer(1, 3, &l, &id)).unwrap()).entry, v.entry);
    assert!(v.entry.is_some());
    // Over a proof that the key is absent, the site is absent, whatever `present` says.
    let so = snapshot(1, 4, T0 - 30 * 86_400, [0; 64], &other, &m1(), None);
    let msgo = snapshot_message(&so, &m1(), &[1]);
    let absent = SiteAnswer::decode(&witness_answer(1, 4, &other, &id)).unwrap();
    assert_eq!(keep(w.site.read_witness(2, 1, &msgo, &absent.to_bytes_unchecked()).unwrap()).entry, None);
    let claimed = SiteAnswer { present: 1, signed: SiteAnswer::decode(&answer(1, 3, &l, &id)).unwrap().signed, ..absent };
    assert_eq!(keep(w.site.read_witness(2, 1, &msgo, &claimed.to_bytes_unchecked()).unwrap()).entry, None);
    // With no manifest there is no roster, and no reading.
    let mut none = bare_site();
    refuses(&mut none, Refused::NoManifest, |w| w.site.read_witness(2, 1, &by_2, &ans));
}

fn bare_site() -> World {
    bare(2)
}

#[test]
fn the_owner_reads_its_entry_at_each_witness_of_the_roster_it_holds() {
    // 10.7: "So the owner reads its entry at each witness, under that witness's signature,
    // and objects to every announcement it finds. An announcement that was dropped and made
    // again is a new one, and so is one that a centre gives a new date: the owner objects
    // again. After a change of manifest it reads its entry at the witnesses of the new roster."
    let mut w = world(1);
    // With no manifest there is no roster.
    assert!(of_witnesses(&w).is_empty());
    keep(w.site.pin_manifest(&m1().to_bytes_unchecked()).unwrap());
    // The site has a key at centre 1 and none at centre 2: the readings owed are those of
    // centre 1, one at each witness.
    assert_eq!((unread_at(&w, 1), unread_at(&w, 2)), (vec![1, 2, 3, 4], vec![]));
    let plain = registry_with(&w, Some(own(&w)));
    reading(&mut w, 1, 3, &plain, &m1()).unwrap();
    assert_eq!(of_witnesses(&w), vec![Alert::WitnessUnread { centre_id: 1, witness_id: 1 }, Alert::WitnessUnread { centre_id: 1, witness_id: 3 }, Alert::WitnessUnread { centre_id: 1, witness_id: 4 }]);
    // Witness 3 serves an entry that announces a key: the owner is told the key and the date,
    // which are what its objection to that witness names.
    let announced = |w: &World, from: u64| {
        let mut e = own(w);
        e.pending = Bytes([6; 32]);
        e.pending_from = from;
        registry_with(w, Some(e))
    };
    let week = T0 + 7 * 86_400;
    let l = announced(&w, week);
    reading(&mut w, 2, 4, &l, &m1()).unwrap();
    let first = Alert::WitnessAnnounced { centre_id: 1, witness_id: 3, pending: [6; 32], pending_from: week };
    assert_eq!(of_witnesses(&w), vec![Alert::WitnessUnread { centre_id: 1, witness_id: 1 }, first, Alert::WitnessUnread { centre_id: 1, witness_id: 4 }]);
    // The centre gives the request a new date. To the owner it is a new announcement: what it
    // is told names the new date, and the old one is told no more.
    let l = announced(&w, week + 3600);
    let v = reading(&mut w, 2, 5, &l, &m1()).unwrap();
    assert_eq!((v.witness_id, v.centre_id, v.seq, v.entry.map(|e| e.pending_from)), (3, 1, 5, Some(week + 3600)));
    let again = Alert::WitnessAnnounced { centre_id: 1, witness_id: 3, pending: [6; 32], pending_from: week + 3600 };
    assert!(of_witnesses(&w).contains(&again) && !of_witnesses(&w).contains(&first) && again != first);
    // A reading is not walked back: the snapshot before, which the same witness signed, is
    // no reading once a later one is held. The same one again is.
    refuses(&mut w, Refused::SnapshotBelow, |w| reading(w, 2, 4, &plain, &m1()));
    let l = announced(&w, week + 3600);
    reading(&mut w, 2, 5, &l, &m1()).unwrap();
    // The announcement is dropped where that witness serves it: the owner is told no more.
    reading(&mut w, 2, 6, &plain, &m1()).unwrap();
    assert_eq!(of_witnesses(&w), vec![Alert::WitnessUnread { centre_id: 1, witness_id: 1 }, Alert::WitnessUnread { centre_id: 1, witness_id: 4 }]);
    // Witness 4 serves an entry that names another identity key, and announces one.
    let mut theirs = own(&w);
    theirs.identity_hash = Bytes([7; 32]);
    theirs.pending = Bytes([8; 32]);
    theirs.pending_from = week;
    let l = registry_with(&w, Some(theirs));
    reading(&mut w, 3, 2, &l, &m1()).unwrap();
    let at_4 = vec![Alert::WitnessOtherIdentity { centre_id: 1, witness_id: 4 }, Alert::WitnessAnnounced { centre_id: 1, witness_id: 4, pending: [8; 32], pending_from: week }];
    assert_eq!(of_witnesses(&w), [vec![Alert::WitnessUnread { centre_id: 1, witness_id: 1 }], at_4.clone()].concat());
    // A reading of another centre's registry is that centre's.
    let (msg, ans) = served(&w, 2, 9, T0 - 100, &announced(&w, week), &m1(), 0);
    keep(w.site.read_witness(1, 2, &msg, &ans).unwrap());
    assert_eq!(unread_at(&w, 1), vec![1]);
    // The site has no key at centre 2, so no reading is owed there: what was read is told,
    // and the other witnesses are not named.
    assert_eq!(unread_at(&w, 2), vec![]);
    // The readings that count, in order of centre and witness, each as last read.
    let held: Vec<(u16, u16, u64)> = w.site.witness_readings().iter().map(|r| (r.centre_id, r.witness_id, r.seq)).collect();
    assert_eq!(held, vec![(1, 2, 3), (1, 3, 6), (1, 4, 2), (2, 1, 9)]);
    assert_eq!(Site::from_bytes(&w.site.to_bytes()).unwrap().witness_readings(), w.site.witness_readings());
    assert!(of_witnesses(&w).contains(&Alert::WitnessAnnounced { centre_id: 2, witness_id: 1, pending: [6; 32], pending_from: week }));
    // All of it is stored: a restart tells the owner the same.
    assert_eq!(Site::from_bytes(&w.site.to_bytes()).unwrap().alerts(w.now), w.site.alerts(w.now));

    // A change of manifest. The new roster is witnesses 1 to 3. No reading made under the
    // manifest before counts: every witness of the new roster is to be read, and nothing is
    // told from the old readings.
    let mut next = m2();
    next.witnesses.pop();
    assert_eq!(keep(w.site.take_manifest(&manifest_message(&next, &[0, 1])).unwrap()), Taken::New);
    assert_eq!(of_witnesses(&w), vec![Alert::WitnessUnread { centre_id: 1, witness_id: 1 }, Alert::WitnessUnread { centre_id: 1, witness_id: 2 }, Alert::WitnessUnread { centre_id: 1, witness_id: 3 }]);
    // A signature made under the manifest before is none under this one, and witness 4 is no
    // longer of the roster.
    refuses(&mut w, Refused::WitnessSignature, |w| reading(w, 1, 7, &plain, &m1()));
    refuses(&mut w, Refused::WitnessUnknown, |w| reading(w, 3, 7, &plain, &next));
    // Under the new manifest a reading counts, whatever number the old readings had reached.
    reading(&mut w, 1, 1, &plain, &next).unwrap();
    assert_eq!(unread_at(&w, 1), vec![1, 3]);
    assert_eq!(w.site.witness_readings().len(), 1);
    // A component in hand is owed its readings as a key is: what a witness serves of the
    // centre it came from is what the owner would object to.
    assert_eq!(unread_at(&w, 3), vec![]);
    let c = w.centres[0].issue_relay();
    keep(w.site.component_relayed(3, &c, w.now).unwrap());
    assert_eq!(unread_at(&w, 3), vec![1, 2, 3]);
}

#[test]
fn an_announcement_under_a_new_date_is_told_again() {
    // 10.7, of the centre's own snapshots: "It tells its owner at once if an entry names
    // another identity key, or announces one." "An announcement is a key and a date ... An
    // entry that changes either is a new announcement" (10.5).
    let mut w = world(1);
    keep(w.site.pin_manifest(&m1().to_bytes_unchecked()).unwrap());
    let announced = |w: &World, key: u8, from: u64| {
        let mut e = own(w);
        e.pending = Bytes([key; 32]);
        e.pending_from = from;
        registry_with(w, Some(e))
    };
    let told = |w: &World| -> Vec<Alert> { w.site.alerts(w.now).into_iter().filter(|a| matches!(a, Alert::Announced { .. })).collect() };
    let week = T0 + 7 * 86_400;
    let l = announced(&w, 6, week);
    read(&mut w, 1, T0 - 50, &l).unwrap();
    assert_eq!(told(&w), vec![Alert::Announced { centre_id: 1, pending: [6; 32], pending_from: week }]);
    // The same request under a new date, and then another key: each is another thing to tell.
    let l = announced(&w, 6, week + 3600);
    read(&mut w, 3, T0 - 40, &l).unwrap();
    assert_eq!(told(&w), vec![Alert::Announced { centre_id: 1, pending: [6; 32], pending_from: week + 3600 }]);
    let l = announced(&w, 7, week + 3600);
    read(&mut w, 5, T0 - 30, &l).unwrap();
    assert_eq!(told(&w), vec![Alert::Announced { centre_id: 1, pending: [7; 32], pending_from: week + 3600 }]);
    // An entry whose announced key is zero announces nothing, whatever its date.
    let l = announced(&w, 0, week);
    read(&mut w, 7, T0 - 20, &l).unwrap();
    assert!(told(&w).is_empty());
}

// ------------------------------------------------------------------ 6.10: giving up an activation

/// A site with a first key at centre 1 and a later component in hand, one request sent and
/// unanswered. The component came at `T0`.
fn waiting() -> (World, [u8; 16]) {
    let mut w = world(1);
    keep(w.site.pin_manifest(&m1().to_bytes_unchecked()).unwrap());
    // 6.10: "`R` is when the component came. It is not when the component was asked for,
    // which is earlier". This one was asked for 200 seconds before it came, at T0.
    let mut c = w.centres[0].issue_relay();
    c.asked_at = w.now - 200;
    keep(w.site.component_relayed(1, &c, w.now).unwrap());
    keep(w.site.activate_begin(1, w.now, w.rng.bytes()).unwrap());
    (w, c.component_id)
}

#[test]
fn giving_up_waits_for_a_snapshot_dated_after_the_component_expired() {
    let (mut w, _) = waiting();
    refuses(&mut w, Refused::NoCentre, |w| w.site.give_up(2, w.now));
    // Nothing read from the centre.
    refuses(&mut w, Refused::NoEntry, |w| w.site.give_up(1, w.now));
    let l = registry_with(&w, Some(entry(w.site.identity_hash(), 1, E0, [0xAA; 16])));
    // "One dated exactly then is too early." The wait is counted from when the component
    // came: counted from when it was asked for, it would have ended 200 seconds ago.
    w.at(T0 + 4000);
    read(&mut w, 1, T0 + 3900, &l).unwrap();
    refuses(&mut w, Refused::SnapshotEarly, |w| w.site.give_up(1, w.now));
    // A later snapshot, and no entry read under it yet.
    let s = snapshot(1, 3, T0 + 3901, [0; 64], &l, &m1(), None);
    keep(w.site.take_snapshot(&snapshot_message(&s, &m1(), &[]), w.now).unwrap());
    refuses(&mut w, Refused::NoEntry, |w| w.site.give_up(1, w.now));
    keep(w.site.take_answer(1, &answer(1, 3, &l, &w.site.site_id()), w.now).unwrap());
    // "which it has accepted and holds in date".
    refuses(&mut w, Refused::SnapshotOld, |w| w.site.give_up(1, T0 + 3901 + 86_401));
    assert_eq!(keep(w.site.give_up(1, T0 + 3901 + 86_400).unwrap()), GiveUp::Discarded);
    refuses(&mut w, Refused::State("no component in hand"), |w| w.site.give_up(1, w.now));
}

#[test]
fn giving_up_follows_the_table_of_6_10() {
    let (w0, in_hand) = waiting();
    let own_key = w0.site.identity_hash();
    let cases = [
        // "The component in hand": goes on resending.
        (Some(entry(own_key, 2, E0 + 2, in_hand)), GiveUp::Resend),
        // "Another component, and the newest generation the centre has confirmed to the site".
        (Some(entry(own_key, 1, E0, [0xAA; 16])), GiveUp::Discarded),
        // "A generation the site never confirmed".
        (Some(entry(own_key, 2, E0 + 2, [0xAA; 16])), GiveUp::Unconfirmed),
        (Some(entry(own_key, 0, 0, [0; 16])), GiveUp::Unconfirmed),
        // "Another identity key", whatever else the entry says.
        (Some(entry([7; 32], 1, E0, [0xAA; 16])), GiveUp::NotOwn),
        (Some(entry([7; 32], 2, E0 + 2, in_hand)), GiveUp::NotOwn),
        // The registry does not hold the site.
        (None, GiveUp::Absent),
    ];
    for (e, want) in cases {
        let (mut w, _) = waiting();
        let l = registry_with(&w, e);
        w.at(T0 + 4000);
        read(&mut w, 1, T0 + 3950, &l).unwrap();
        let before = w.site.to_bytes();
        let step = w.site.give_up(1, w.now).unwrap();
        assert_eq!(step.out, want);
        if want == GiveUp::Discarded {
            // `m`, `sk` and the requests are gone, and a new component is taken.
            assert!(step.store.is_some() && w.site.activation_requests(1).is_empty());
            assert_eq!(minicrypt_sitekit::inspect::pending(&w.site, 1), None);
            let c = w.centres[0].issue_relay();
            assert!(w.site.component_relayed(1, &c, w.now).is_ok());
        } else {
            // Everything is kept.
            assert!(step.store.is_none() && w.site.to_bytes() == before);
            assert_eq!(w.site.activation_requests(1).len(), 1);
        }
    }
}

#[test]
fn before_the_first_key_the_newest_generation_confirmed_is_zero() {
    for (g, want) in [(0u32, GiveUp::Discarded), (1, GiveUp::Unconfirmed)] {
        let mut w = reader(1);
        let c = w.centres[0].issue_relay();
        keep(w.site.component_relayed(1, &c, w.now).unwrap());
        keep(w.site.activate_begin(1, w.now, w.rng.bytes()).unwrap());
        let l = registry_with(&w, Some(entry(w.site.identity_hash(), g, 0, [0xAA; 16])));
        w.at(T0 + 4000);
        read(&mut w, 1, T0 + 3950, &l).unwrap();
        assert_eq!(keep(w.site.give_up(1, w.now).unwrap()), want);
    }
}

// ------------------------------------------------------------------ 10.7, 10.8: the record and the online keys

fn fresh() -> World {
    // A site with a key at centre 1, and its policy and online key set by hand.
    world(1)
}

#[test]
fn the_site_takes_its_policy_from_a_record_its_identity_key_signed() {
    let mut site = Site::new(NAME, &identity().identity().unwrap()).unwrap();
    assert_eq!((site.record_version(), site.signed_record(), site.registration()), (None, None, None));
    assert_eq!(keep(site.take_record(&signed_record(3), T0).unwrap()), Taken::New);
    assert_eq!(site.record_version(), Some(3));
    // What it serves at its own URL is the record with its certificate, and what it sends a
    // centre is that with `purpose` 1.
    let served = SignedRecord::decode(&site.signed_record().unwrap()).unwrap();
    assert_eq!((served.record.version, served.certificates.len(), served.record.cert_ids.clone()), (3, 1, vec![Bytes(cert().1)]));
    let reg = SiteRegistration::decode(&site.registration().unwrap()).unwrap();
    assert_eq!((reg.purpose, reg.signed), (1, served));
    // The same record again changes nothing. A lower number is refused.
    let again = site.take_record(&signed_record(3), T0).unwrap();
    assert!(again.store.is_none() && again.out == Taken::Same);
    assert_eq!(site.take_record(&signed_record(2), T0).err(), Some(Refused::RecordVersion));
    assert_eq!(keep(site.take_record(&signed_record(4), T0).unwrap()), Taken::New);
}

#[test]
fn a_record_that_is_not_this_sites_own_is_refused() {
    let mut w = fresh();
    // For another name.
    let mut f = fields(2);
    f.name = "other.example".into();
    f.cert_ids.clear();
    let other_name = offline::sign_record(identity(), &f, &[], &[3; 32]).unwrap();
    refuses(&mut w, Refused::RecordName, |w| w.site.take_record(&other_name, w.now));
    // Under another identity key.
    let mut f = fields(2);
    f.cert_ids.clear();
    let other_key = offline::sign_record(other_identity(), &f, &[], &[3; 32]).unwrap();
    refuses(&mut w, Refused::RecordIdentity, |w| w.site.take_record(&other_key, w.now));
    // Under this key by its own account, and signed by another.
    let mut forged = SignedRecord::decode(&other_key).unwrap();
    forged.record.identity = Bytes(identity().identity().unwrap());
    refuses(&mut w, Refused::RecordSignature, |w| w.site.take_record(&forged.to_bytes_unchecked(), w.now));
    // One field changed after signing.
    let mut bent = SignedRecord::decode(&signed_record(2)).unwrap();
    bent.record.min_assurance = 0xFF;
    refuses(&mut w, Refused::RecordSignature, |w| w.site.take_record(&bent.to_bytes_unchecked(), w.now));
    // Dated ahead of the clock by more than a centre allows.
    assert_eq!(fields(2).issued_at, T0 - 100);
    refuses(&mut w, Refused::DatedAhead, |w| w.site.take_record(&signed_record(2), T0 - 401));
    assert_eq!(keep(w.site.take_record(&signed_record(2), T0 - 400).unwrap()), Taken::New);
}

#[test]
fn a_record_is_numbered_above_the_policy_in_force() {
    // This site's policy was set under number 1, and it holds no record.
    let mut w = world(1);
    assert_eq!(w.site.record_version(), None);
    refuses(&mut w, Refused::RecordVersion, |w| w.site.take_record(&signed_record(1), w.now));
    assert_eq!(keep(w.site.take_record(&signed_record(2), w.now).unwrap()), Taken::New);
}

#[test]
fn two_records_under_one_number_are_told_and_the_one_held_stays() {
    let mut w = fresh();
    keep(w.site.take_record(&signed_record(2), w.now).unwrap());
    let mut f = fields(2);
    f.modes = 1;
    let twin = offline::sign_record(identity(), &f, &[], &[3; 32]).unwrap();
    assert_eq!(keep(w.site.take_record(&twin, w.now).unwrap()), Taken::Twice);
    assert_eq!(w.site.alerts(w.now).first(), Some(&Alert::RecordSignedTwice { version: 2 }));
    assert_eq!(SignedRecord::decode(&w.site.signed_record().unwrap()).unwrap().record.modes, 3);
}

#[test]
fn a_certificate_the_record_lists_is_checked_and_one_it_does_not_list_is_ignored() {
    let mut w = fresh();
    let good = SignedRecord::decode(&signed_record(2)).unwrap();
    let make = |site_id: [u8; 16], key: &offline::KeyFile, not_after: u64| {
        let mut c = OnlineKeyCert { site_id: Bytes(site_id), sig_alg: 3, online_key: Bytes(online().public.clone().try_into().unwrap()), not_before: T0, not_after, signature: Blob(vec![0; 29_792]) };
        c.signature = sign1(key, &c.signed_message());
        c
    };
    // Each of these is listed by a record made for it, and fails one check of 10.8.
    let cases = [
        (make([9; 16], identity(), T0 + 1000), Refused::CertSite),
        (make(w.site.site_id(), other_identity(), T0 + 1000), Refused::CertSignature),
        (make(w.site.site_id(), identity(), T0 + 90 * 86_400 + 1), Refused::CertSpan),
        (make(w.site.site_id(), identity(), T0), Refused::CertSpan),
    ];
    for (c, want) in cases {
        let mut f = fields(2);
        f.cert_ids = vec![c.cert_id()];
        let mut signed = SignedRecord::decode(&offline::sign_record(identity(), &f, &[], &[3; 32]).unwrap()).unwrap();
        signed.certificates.push(c);
        refuses(&mut w, want, |w| w.site.take_record(&signed.to_bytes_unchecked(), w.now));
    }
    // Ninety days exactly is a certificate.
    let c = make(w.site.site_id(), identity(), T0 + 90 * 86_400);
    let mut f = fields(2);
    f.cert_ids = vec![c.cert_id()];
    let mut signed = SignedRecord::decode(&offline::sign_record(identity(), &f, &[], &[3; 32]).unwrap()).unwrap();
    // Beside it, one the record does not list: ignored, whatever is wrong with it.
    signed.certificates.push(make([9; 16], other_identity(), T0));
    signed.certificates.push(c.clone());
    assert_eq!(keep(w.site.take_record(&signed.to_bytes_unchecked(), w.now).unwrap()), Taken::New);
    assert_eq!(SignedRecord::decode(&w.site.signed_record().unwrap()).unwrap().certificates, vec![c]);
    let _ = good;
}

#[test]
fn a_certificate_the_record_brings_is_in_date_by_the_sites_clock() {
    // 10.7: a centre checks "each certificate the record lists (10.8)". 10.8: "The holder's
    // clock is no more than 300 seconds before its start, and not after its end."
    let c = OnlineKeyCert::decode(&cert().0).unwrap();
    let (start, end) = (c.not_before, c.not_after);
    let mut f = fields(2);
    f.issued_at = start - 1000;
    let signed = offline::sign_record(identity(), &f, &[cert().0.clone()], &[3; 32]).unwrap();
    for (now, ok) in [(start - 301, false), (start - 300, true), (end, true), (end + 1, false)] {
        let mut w = fresh();
        if ok {
            assert_eq!(keep(w.site.take_record(&signed, now).unwrap()), Taken::New);
        } else {
            refuses(&mut w, Refused::CertDate, |w| w.site.take_record(&signed, now));
        }
    }
    // A later record lists the certificate still and does not bring it. The site brings the
    // one it holds, until that one has ended.
    let later = offline::sign_record(identity(), &fields(3), &[], &[3; 32]).unwrap();
    let brought = |now: u64| {
        let mut w = fresh();
        keep(w.site.take_record(&signed, T0).unwrap());
        assert_eq!(keep(w.site.take_record(&later, now).unwrap()), Taken::New);
        SignedRecord::decode(&w.site.signed_record().unwrap()).unwrap().certificates.len()
    };
    assert_eq!((brought(end), brought(end + 1)), (1, 0));
}

#[test]
fn a_certificate_installed_with_its_key_is_served_with_the_record() {
    // The record lists the certificate and does not bring it.
    let mut w = fresh();
    keep(w.site.take_record(&offline::sign_record(identity(), &fields(2), &[], &[3; 32]).unwrap(), w.now).unwrap());
    let served = |w: &World| SignedRecord::decode(&w.site.signed_record().unwrap()).unwrap().certificates;
    assert!(served(&w).is_empty());
    keep(w.site.install_online_key(&cert().0, online().secret(), w.now).unwrap());
    assert_eq!(served(&w), vec![OnlineKeyCert::decode(&cert().0).unwrap()]);
    // Installed again, it is there once.
    keep(w.site.install_online_key(&cert().0, online().secret(), w.now).unwrap());
    assert_eq!((served(&w).len(), w.site.online_keys().len()), (1, 1));
}

#[test]
fn an_online_key_is_installed_against_its_certificate_and_signs_first_contact() {
    let mut w = fresh();
    let (c, id) = cert().clone();
    // The world's online key was set by hand. A record retires it: it lists another.
    refuses(&mut w, Refused::NoRecord, |w| w.site.install_online_key(&c, online().secret(), w.now));
    keep(w.site.take_record(&signed_record(2), w.now).unwrap());
    assert!(w.site.online_keys().is_empty());
    let sent = w.contact(&[0], 2, false).build();
    refuses(&mut w, Refused::OnlineKey, |w| w.first_contact(&sent));
    // The signing key is not the certificate's.
    let other = offline::KeyFile::generate(3, &[5; 48]).unwrap();
    refuses(&mut w, Refused::OnlineKeyMatch, |w| w.site.install_online_key(&c, other.secret(), w.now));
    refuses(&mut w, Refused::OnlineKeyMatch, |w| w.site.install_online_key(&c, &[1, 2, 3], w.now));
    // "The holder's clock is no more than 300 seconds before its start, and not after its end."
    let (start, end) = (T0 - 86_400, T0 + 89 * 86_400);
    refuses(&mut w, Refused::CertDate, |w| w.site.install_online_key(&c, online().secret(), start - 301));
    refuses(&mut w, Refused::CertDate, |w| w.site.install_online_key(&c, online().secret(), end + 1));
    for now in [start - 300, end] {
        let mut w2 = fresh();
        keep(w2.site.take_record(&signed_record(2), T0).unwrap());
        assert_eq!(keep(w2.site.install_online_key(&c, online().secret(), now).unwrap()), id);
    }
    // A certificate the record does not list.
    let unlisted = offline::sign_certificate(identity(), NAME, &other, T0, T0 + 1000, &[4; 32]).unwrap();
    refuses(&mut w, Refused::CertListed, |w| w.site.install_online_key(&unlisted, other.secret(), w.now));
    assert_eq!(keep(w.site.install_online_key(&c, online().secret(), w.now).unwrap()), id);
    assert_eq!(w.site.online_keys(), vec![(id, start, end)]);
    // The response names the certificate, and verifies under the key it certifies.
    let response = w.first_contact(&sent).unwrap();
    assert!(sent.finish(&response, &online().public).is_some());
    assert_eq!(&response[6 + 16 + 32 + 64..6 + 16 + 32 + 64 + 16], &id);
    // "A site retires an online key by publishing a record that no longer lists its
    // certificate."
    let mut f = fields(3);
    f.cert_ids.clear();
    keep(w.site.take_record(&offline::sign_record(identity(), &f, &[], &[3; 32]).unwrap(), w.now).unwrap());
    assert!(w.site.online_keys().is_empty());
    let sent = w.contact(&[0], 2, false).build();
    refuses(&mut w, Refused::OnlineKey, |w| w.first_contact(&sent));
}
