//! Section 10.5: what a witness signs and what it refuses. For each refusal there is a case
//! that is refused by that rule, and the nearest case that is signed.

#![allow(unknown_lints, clippy::cloned_ref_to_slice_refs)]

mod common;

use common::*;
use minicrypt_core::layer5::ShownSnapshot;
use minicrypt_core::structs::Wire;
use minicrypt_core::wire::{Blob, Bytes};
use minicrypt_witness::Refused;

/// A manifest with four witnesses and a quorum of three, witness 1, and centre 7.
fn one() -> (World, Wit, Centre) {
    let world = World::new(&[1, 2, 3, 4], 3, &[CENTRE]);
    let w = Wit::new(&world, 1);
    let c = Centre::new(CENTRE, &world);
    (world, w, c)
}

/// The same, where the witness has signed the centre's first snapshot, dated `NOW`, with one
/// site in it.
fn signed_one() -> (World, Wit, Centre) {
    let (world, mut w, mut c) = one();
    c.add("a.example");
    c.publish(NOW);
    w.sign(&c.ask_last(), NOW).unwrap();
    (world, w, c)
}

// ------------------------------------------------------------------ what a signature is

#[test]
fn an_ordinary_round_is_signed_under_the_manifest_held() {
    let (world, mut w, mut c) = one();
    c.add("a.example");
    let s1 = c.publish(NOW);
    let sig = w.sign(&c.ask_last(), NOW).unwrap();
    // 10.5: "The signature covers the hash of the manifest the witness holds, followed by the
    // snapshot."
    assert!(verifies(&sig, 1, &s1.snapshot, &world.hash()));
    assert!(!verifies(&sig, 1, &s1.snapshot, &[9; 64]));
    assert_eq!(sig.encode().unwrap().len(), 29_800);
    let v = w.view(CENTRE);
    assert_eq!((v.signed, v.head, v.checked), (Some(point(&s1)), Some(point(&s1)), Some(point(&s1))));
    assert!(v.centre_signature && v.own_signature && v.started && !v.stopped);

    c.add("b.example");
    let s2 = c.publish(NOW + HOUR);
    let sig = w.sign(&c.ask_last(), NOW + HOUR).unwrap();
    assert!(verifies(&sig, 1, &s2.snapshot, &world.hash()));
    assert!(!verifies(&sig, 1, &s1.snapshot, &world.hash()));
    assert_eq!(w.view(CENTRE).signed, Some(point(&s2)));
}

#[test]
fn a_centres_first_snapshot_names_no_parent() {
    let (_, mut w, c) = one();
    // 10.2: "The first is number 1, and names 64 zero bytes as the hash before it."
    let mut s = c.draft(NOW);
    s.snapshot.prev = Bytes([1; 64]);
    c.resign(&mut s);
    assert_eq!(w.sign(&request(1, &[s]), NOW), Err(Refused::Join));
    // A first snapshot numbered 2 has nothing to join to.
    let mut s = c.draft(NOW);
    s.snapshot.seq = 2;
    c.resign(&mut s);
    assert_eq!(w.sign(&request(1, &[s]), NOW), Err(Refused::Join));
    assert!(w.sign(&request(1, &[c.draft(NOW)]), NOW).is_ok());
}

#[test]
fn asked_again_a_witness_gives_its_signature_again() {
    let (world, mut w, c) = signed_one();
    let state = w.w.to_bytes();
    let first = w.sign(&c.ask_last(), NOW).unwrap();
    let again = w.sign(&c.ask_last(), NOW + 300).unwrap();
    assert_eq!(first, again);
    assert!(verifies(&again, 1, &c.last().snapshot, &world.hash()));
    assert!(w.w.to_bytes() == state);
    w.restart();
    assert_eq!(w.sign(&c.ask_last(), NOW).unwrap(), first);
    // 10.5, "Signing again": "it may be days old. Rules 1 to 4 apply to it, and rules 5 to 12
    // do not."
    assert_eq!(w.sign(&c.ask_last(), NOW + 3 * DAY).unwrap(), first);
    assert!(w.w.to_bytes() == state);
    // "The witness reads its own copy of the registry, and not the leaves sent with the
    // request." Sent another registry's, which do not make the root, it gives the same
    // signature. A request whose last snapshot has no leaves does not decode (12.11).
    let mut other = c.last().clone();
    other.leaves = Some(leaves_of(&[(site_id("b.example"), entry(&site_key("b.example")))].into_iter().collect()));
    assert_eq!(w.sign(&request(1, &[other]), NOW).unwrap(), first);
    assert!(w.w.to_bytes() == state);
    // Rule 3 does.
    let mut forged = c.last().clone();
    forged.signature = Some(signed_by(&key("somebody else"), &forged.snapshot.signed_message()));
    assert_eq!(w.sign(&request(1, &[forged]), NOW), Err(Refused::CentreSignature));
    // Rule 5 holds for the snapshot after it.
    let next = request(1, &[c.draft(NOW + HOUR)]);
    assert_eq!(w.sign(&next, NOW + HOUR + 301), Err(Refused::Clock));
    assert!(w.sign(&next, NOW + HOUR + 300).is_ok());
}

#[test]
fn an_objection_heard_after_a_signature_does_not_take_the_signature_back() {
    // 10.5, "Signing again": "A witness's first signature on it under the manifest it holds is
    // a new signature: rules 13 and 14 are asked of it". Its first was given before the owner
    // objected, and asked again it gives the same.
    let (_, mut w, c, due) = announced(0, 0);
    let first = w.sign(&c.ask_last(), T + DAY).unwrap();
    w.object(&objection(CENTRE, &withdrawal(&site_key("a.example"), site_id("a.example"), identity(&key("new")), due))).unwrap();
    assert_eq!(w.sign(&c.ask_last(), T + DAY).unwrap(), first);
    assert_eq!(w.view(CENTRE).objections, 1);
    // Rule 13 is asked of the next snapshot it is to sign.
    assert_eq!(w.sign(&request(1, &[c.draft(T + DAY)]), T + DAY), Err(Refused::Withdrawn));
    assert_eq!(w.view(CENTRE).objections, 1);
}

// ------------------------------------------------------------------ rule 1

#[test]
fn rule_1_a_centre_that_is_not_active_is_not_signed_for() {
    for status in [0, 2, 3, 255] {
        let mut world = World::new(&[1, 2, 3, 4], 3, &[7, 8]);
        world.manifests[0].centres[1].status = status;
        let mut w = Wit::new(&world, 1);
        let (mut active, mut other) = (Centre::new(7, &world), Centre::new(8, &world));
        active.publish(NOW);
        other.publish(NOW);
        // 12.1: "A reader treats every value but 1 as not active".
        assert_eq!(w.sign(&other.ask_last(), NOW), Err(Refused::CentreNotActive));
        assert!(w.sign(&active.ask_last(), NOW).is_ok());
    }
}

#[test]
fn rule_1_a_centre_the_manifest_does_not_name_is_not_signed_for() {
    let (world, mut w, _) = one();
    let mut stranger = Centre::new(9, &world);
    stranger.publish(NOW);
    assert_eq!(w.sign(&stranger.ask_last(), NOW), Err(Refused::CentreNotActive));
}

#[test]
fn a_key_the_manifest_does_not_name_signs_nothing() {
    let world = World::new(&[1, 2, 3, 4], 3, &[CENTRE]);
    let mut c = Centre::new(CENTRE, &world);
    c.publish(NOW);
    // 10.5: "only while that manifest names its key".
    let mut outsider = Wit::new(&world, 5);
    assert_eq!(outsider.w.witness_id(), None);
    assert_eq!(outsider.sign(&c.ask_last(), NOW), Err(Refused::NotAWitness));
    // It is no witness, and has started no centre.
    assert!(!outsider.view(CENTRE).started);
    let mut named = Wit::new(&world, 4);
    assert_eq!(named.w.witness_id(), Some(4));
    assert!(named.view(CENTRE).started);
    assert_eq!(named.sign(&c.ask_last(), NOW).unwrap().witness_id, 4);
}

#[test]
fn a_signing_key_that_is_not_the_witnesss_is_refused() {
    let (_, mut w, mut c) = one();
    c.publish(NOW);
    let state = w.w.to_bytes();
    let done = w.w.request(&c.ask_last(), NOW, &witness_key(2), None);
    assert_eq!(done.unwrap_err().why, Refused::Key);
    assert!(w.w.to_bytes() == state);
}

// ------------------------------------------------------------------ rule 2

#[test]
fn rule_2_the_manifest_a_snapshot_names() {
    let (world, mut w, mut c) = one();
    // A newer manifest than the witness holds.
    c.manifest = (2, world.hash());
    assert_eq!(w.sign(&request(1, &[c.draft(NOW)]), NOW), Err(Refused::ManifestNamed));
    // The same number with another hash.
    c.manifest = (1, [5; 64]);
    assert_eq!(w.sign(&request(1, &[c.draft(NOW)]), NOW), Err(Refused::ManifestNamed));
    // 10.3: "A snapshot MAY name an older manifest than the reader holds."
    c.manifest = (0, [5; 64]);
    assert!(w.sign(&request(1, &[c.draft(NOW)]), NOW).is_ok());
    // The manifest held.
    let (world, mut w, mut c) = one();
    c.manifest = (1, world.hash());
    assert!(w.sign(&request(1, &[c.draft(NOW)]), NOW).is_ok());
}

#[test]
fn a_witness_signs_whatever_policy_table_a_snapshot_names() {
    // 10.3: "A witness holds no policy table and signs whatever table a snapshot names". 10.5
    // has no rule for it.
    for policy in [(0, [1; 64]), (4, [1; 64]), (u32::MAX, [0; 64]), (0, [0; 64])] {
        let (_, mut w, mut c) = one();
        c.policy = policy;
        assert!(w.sign(&request(1, &[c.draft(NOW)]), NOW).is_ok(), "{}", policy.0);
    }
}

// ------------------------------------------------------------------ rule 3

#[test]
fn rule_3_the_centres_snapshot_key_signed_it() {
    let world = World::new(&[1, 2, 3, 4], 3, &[7, 8]);
    let mut w = Wit::new(&world, 1);
    let c = Centre::new(7, &world);
    let good = c.draft(NOW);
    // Another key's signature.
    let mut s = good.clone();
    s.signature = Some(signed_by(&key("somebody else"), &s.snapshot.signed_message()));
    assert_eq!(w.sign(&request(1, &[s]), NOW), Err(Refused::CentreSignature));
    // The signature of another centre of the same manifest.
    let mut s = good.clone();
    s.signature = Some(signed_by(&centre_key(8), &s.snapshot.signed_message()));
    assert_eq!(w.sign(&request(1, &[s]), NOW), Err(Refused::CentreSignature));
    // The centre's signature on another snapshot.
    let mut s = good.clone();
    s.snapshot.time += 1;
    assert_eq!(w.sign(&request(1, &[s]), NOW), Err(Refused::CentreSignature));
    // The centre's signature on the same bytes under another label.
    let mut s = good.clone();
    s.signature = Some(signed_by(&c.sk, &s.snapshot.witness_message(&world.hash())));
    assert_eq!(w.sign(&request(1, &[s]), NOW), Err(Refused::CentreSignature));
    // One byte of it changed.
    let mut s = good.clone();
    s.signature.as_mut().unwrap().0[10] ^= 1;
    assert_eq!(w.sign(&request(1, &[s]), NOW), Err(Refused::CentreSignature));
    assert!(w.sign(&request(1, &[good]), NOW).is_ok());
}

#[test]
fn a_request_whose_last_snapshot_lacks_a_flag_does_not_decode() {
    let (_, mut w, c) = one();
    let mut s = c.draft(NOW);
    s.flags = 2;
    s.signature = None;
    assert!(matches!(w.sign(&request(1, &[s]), NOW), Err(Refused::Malformed(_))));
    let mut s = c.draft(NOW);
    s.flags = 1;
    s.leaves = None;
    assert!(matches!(w.sign(&request(1, &[s]), NOW), Err(Refused::Malformed(_))));
}

// ------------------------------------------------------------------ rule 4

#[test]
fn rule_4_a_snapshot_older_than_the_one_signed() {
    let (_, mut w, mut c) = signed_one();
    c.publish(NOW + 100);
    w.sign(&c.ask_last(), NOW + 100).unwrap();
    // Number 1 again, which the witness signed before number 2.
    assert_eq!(w.sign(&request(1, &c.chain[..1]), NOW + 100), Err(Refused::Descent));
    // Number 2 again is the snapshot it last signed.
    assert!(w.sign(&c.ask_last(), NOW + 100).is_ok());
}

#[test]
fn rule_4_and_6_a_second_history_is_not_joined() {
    let (_, mut w, mut c) = signed_one();
    // A second history from number 1: 2', 3' and 4', where the witness holds 1 and 2.
    let fork2 = c.draft(NOW + 50);
    let fork3 = c.draft_after(Some(&fork2.snapshot), NOW + 70);
    let fork4 = c.draft_after(Some(&fork3.snapshot), NOW + 100);
    c.publish(NOW + 60);
    w.sign(&c.ask_last(), NOW + 60).unwrap();
    assert_eq!(w.sign(&request(1, &[fork3.clone(), fork4.clone()]), NOW + 100), Err(Refused::Join));
    assert_eq!(w.sign(&request(1, &[fork2, fork3, fork4.clone()]), NOW + 100), Err(Refused::Join));
    assert_eq!(w.sign(&request(1, &[fork4]), NOW + 100), Err(Refused::Join));
    assert!(!w.view(CENTRE).stopped);
    c.publish(NOW + 70);
    c.publish(NOW + 100);
    assert!(w.sign(&c.ask(2), NOW + 100).is_ok());
}

// ------------------------------------------------------------------ rule 5

#[test]
fn rule_5_the_snapshot_is_dated_within_300_seconds_of_the_witnesss_clock() {
    let (_, mut w, c) = one();
    let s = request(1, &[c.draft(NOW)]);
    assert_eq!(w.sign(&s, NOW + 301), Err(Refused::Clock));
    assert_eq!(w.sign(&s, NOW - 301), Err(Refused::Clock));
    assert_eq!(w.sign(&s, 0), Err(Refused::Clock));
    assert_eq!(w.sign(&s, u64::MAX), Err(Refused::Clock));
    assert!(w.sign(&s, NOW + 300).is_ok());
    let (_, mut w, c) = one();
    assert!(w.sign(&request(1, &[c.draft(NOW)]), NOW - 300).is_ok());
}

// ------------------------------------------------------------------ rule 6

#[test]
fn rule_6_every_missed_snapshot_is_checked_and_none_is_signed() {
    let (world, mut w, mut c) = signed_one();
    for i in 1..4 {
        c.publish(NOW + i * HOUR);
    }
    let now = NOW + 3 * HOUR;
    // The newest alone cannot be joined to number 1.
    assert_eq!(w.sign(&c.ask_last(), now), Err(Refused::Join));
    // Nor with one of the two between left out, nor with the two in the wrong order.
    assert_eq!(w.sign(&request(1, &[c.chain[1].clone(), c.chain[3].clone()]), now), Err(Refused::Join));
    assert_eq!(w.sign(&request(1, &[c.chain[2].clone(), c.chain[3].clone()]), now), Err(Refused::Join));
    assert_eq!(w.sign(&request(1, &[c.chain[2].clone(), c.chain[1].clone(), c.chain[3].clone()]), now), Err(Refused::Join));
    let sig = w.sign(&c.ask(1), now).unwrap();
    // "It signs none of those": one signature, on the last.
    assert!(verifies(&sig, 1, &c.chain[3].snapshot, &world.hash()));
    assert!(!verifies(&sig, 1, &c.chain[2].snapshot, &world.hash()));
    assert_eq!(w.view(CENTRE).signed, Some(point(&c.chain[3])));
    // 12.11: the witness "ignores the rest". Snapshots it did not miss may come first.
    c.publish(NOW + 4 * HOUR);
    assert!(w.sign(&c.ask(0), NOW + 4 * HOUR).is_ok());
}

#[test]
fn rule_6_the_missed_snapshots_are_numbered_one_after_another() {
    // Number 1 is held. Its child gives itself a number, and the child of that says it is
    // number 3. Each names the hash of the one before it.
    let numbered = |c: &Centre, seq: u64| {
        let mut second = c.draft(NOW + HOUR);
        second.snapshot.seq = seq;
        c.resign(&mut second);
        let mut third = c.draft_after(Some(&second.snapshot), NOW + 2 * HOUR);
        third.snapshot.seq = 3;
        c.resign(&mut third);
        request(1, &[second, third])
    };
    for seq in [1, 3, 7] {
        let (_, mut w, c) = signed_one();
        assert_eq!(w.sign(&numbered(&c, seq), NOW + 2 * HOUR), Err(Refused::Join), "number {seq}");
    }
    // 12.10: no snapshot is numbered 0, and a request that shows one does not decode.
    let (_, mut w, c) = signed_one();
    assert!(matches!(w.sign(&numbered(&c, 0), NOW + 2 * HOUR), Err(Refused::Malformed(_))));
    let (_, mut w, c) = signed_one();
    assert!(w.sign(&numbered(&c, 2), NOW + 2 * HOUR).is_ok());
}

#[test]
fn rule_6_a_missed_snapshot_comes_with_its_leaves() {
    let (_, mut w, mut c) = signed_one();
    c.publish(NOW + HOUR);
    c.publish(NOW + 2 * HOUR);
    let mut bare = c.chain[1].clone();
    bare.flags = 1;
    bare.leaves = None;
    assert_eq!(w.sign(&request(1, &[bare, c.chain[2].clone()]), NOW + 2 * HOUR), Err(Refused::Leaves));
    // The centre's signature on a missed snapshot is not asked for: the last one names it.
    let mut unsigned = c.chain[1].clone();
    unsigned.flags = 2;
    unsigned.signature = None;
    assert!(w.sign(&request(1, &[unsigned, c.chain[2].clone()]), NOW + 2 * HOUR).is_ok());
}

// ------------------------------------------------------------------ rule 7

#[test]
fn rule_7_a_snapshot_is_dated_later_than_the_one_before() {
    let (_, mut w, c) = signed_one();
    assert_eq!(w.sign(&request(1, &[c.draft(NOW)]), NOW), Err(Refused::StepTime));
    assert_eq!(w.sign(&request(1, &[c.draft(NOW - 1)]), NOW), Err(Refused::StepTime));
    assert!(w.sign(&request(1, &[c.draft(NOW + 1)]), NOW).is_ok());
}

#[test]
fn rule_7_a_missed_snapshot_dated_ahead_of_the_witnesss_clock() {
    let now = NOW + HOUR;
    let (_, mut w, c) = signed_one();
    // The last is in date, and the one before it is dated 301 seconds ahead.
    let ahead = c.draft(now + 301);
    let last = c.draft_after(Some(&ahead.snapshot), now + 300);
    assert_eq!(w.sign(&request(1, &[ahead, last]), now), Err(Refused::StepAhead));
    let near = c.draft(now + 299);
    let last = c.draft_after(Some(&near.snapshot), now + 300);
    assert!(w.sign(&request(1, &[near, last]), now).is_ok());
}

#[test]
fn rule_7_a_missed_snapshot_of_another_centre() {
    let (_, mut w, c) = signed_one();
    let mut other = c.draft(NOW + HOUR);
    other.snapshot.centre_id = 8;
    let last = c.draft_after(Some(&other.snapshot), NOW + 2 * HOUR);
    assert_eq!(w.sign(&request(1, &[other, last]), NOW + 2 * HOUR), Err(Refused::StepCentre));
    let own = c.draft(NOW + HOUR);
    let last = c.draft_after(Some(&own.snapshot), NOW + 2 * HOUR);
    assert!(w.sign(&request(1, &[own, last]), NOW + 2 * HOUR).is_ok());
}

// ------------------------------------------------------------------ rule 8

#[test]
fn rule_8_the_number_of_the_manifest_does_not_go_back() {
    let (world, mut w, mut c) = signed_one();
    c.manifest = (0, world.hash());
    assert_eq!(w.sign(&request(1, &[c.draft(NOW + 1)]), NOW), Err(Refused::StepVersions));
    c.manifest = (1, world.hash());
    assert!(w.sign(&request(1, &[c.draft(NOW + 1)]), NOW).is_ok());
}

#[test]
fn rule_8_the_number_of_the_policy_table_does_not_go_back() {
    let (_, mut w, mut c) = one();
    c.policy = (3, [3; 64]);
    c.publish(NOW);
    w.sign(&c.ask_last(), NOW).unwrap();
    c.policy = (2, [2; 64]);
    assert_eq!(w.sign(&request(1, &[c.draft(NOW + 1)]), NOW), Err(Refused::StepVersions));
    c.policy = (3, [3; 64]);
    assert!(w.sign(&request(1, &[c.draft(NOW + 1)]), NOW).is_ok());
    c.publish(NOW + 1);
    c.policy = (4, [4; 64]);
    assert!(w.sign(&request(1, &[c.draft(NOW + 2)]), NOW).is_ok());
}

#[test]
fn rule_8_compares_the_numbers_and_nothing_else_of_either() {
    // "The numbers are compared, and nothing else of either." One number may come with two
    // hashes in two snapshots running: of the manifest, where the number is older than the one
    // the witness holds, and of the table.
    let (_, mut w, mut c) = one();
    c.manifest = (0, [1; 64]);
    c.policy = (3, [3; 64]);
    c.publish(NOW);
    w.sign(&c.ask_last(), NOW).unwrap();
    c.manifest = (0, [2; 64]);
    c.publish(NOW + 1);
    assert!(w.sign(&c.ask_last(), NOW).is_ok());
    c.policy = (3, [4; 64]);
    c.publish(NOW + 2);
    assert!(w.sign(&c.ask_last(), NOW).is_ok());
    // The number of either gone back is refused, whatever the hash.
    c.policy = (2, [4; 64]);
    assert_eq!(w.sign(&request(1, &[c.draft(NOW + 3)]), NOW), Err(Refused::StepVersions));
}

// ------------------------------------------------------------------ rule 9

#[test]
fn rule_9_the_leaves_are_as_many_as_the_snapshot_says_and_make_its_root() {
    let (_, mut w, mut c) = one();
    c.add("a.example");
    c.add("b.example");
    let good = c.draft(NOW);
    // One more leaf than there are.
    let mut s = good.clone();
    s.snapshot.n += 1;
    c.resign(&mut s);
    assert_eq!(w.sign(&request(1, &[s]), NOW), Err(Refused::Leaves));
    // Another root.
    let mut s = good.clone();
    s.snapshot.root = Bytes([3; 64]);
    c.resign(&mut s);
    assert_eq!(w.sign(&request(1, &[s]), NOW), Err(Refused::Leaves));
    // A leaf left out of the list, under the root of all of them.
    let mut s = good.clone();
    s.leaves.as_mut().unwrap().0.remove(1);
    assert_eq!(w.sign(&request(1, &[s]), NOW), Err(Refused::Leaves));
    // The right count, and one entry changed.
    let mut s = good.clone();
    s.leaves.as_mut().unwrap().0[1].value.0[0] ^= 1;
    assert_eq!(w.sign(&request(1, &[s]), NOW), Err(Refused::Leaves));
    // Out of order, twice, or of a registry this version does not define: a decoder's rules.
    let mut s = good.clone();
    s.leaves.as_mut().unwrap().0.swap(1, 2);
    assert!(matches!(w.sign(&request(1, &[s]), NOW), Err(Refused::Malformed(_))));
    let mut s = good.clone();
    let twice = s.leaves.as_ref().unwrap().0[1].clone();
    s.leaves.as_mut().unwrap().0.insert(1, twice);
    assert!(matches!(w.sign(&request(1, &[s]), NOW), Err(Refused::Malformed(_))));
    let mut s = good.clone();
    s.leaves.as_mut().unwrap().0[1].registry = 2;
    assert!(matches!(w.sign(&request(1, &[s]), NOW), Err(Refused::Malformed(_))));
    let mut s = good.clone();
    s.leaves.as_mut().unwrap().0[1].value = Blob(vec![0; 173]);
    assert!(matches!(w.sign(&request(1, &[s]), NOW), Err(Refused::Malformed(_))));
    assert!(w.sign(&request(1, &[good]), NOW).is_ok());
}

#[test]
fn rule_9_holds_for_a_missed_snapshot() {
    let (_, mut w, mut c) = signed_one();
    c.add("b.example");
    let mut missed = c.draft(NOW + HOUR);
    missed.snapshot.n += 1;
    let last = c.draft_after(Some(&missed.snapshot), NOW + 2 * HOUR);
    assert_eq!(w.sign(&request(1, &[missed, last]), NOW + 2 * HOUR), Err(Refused::Leaves));
    let mut missed = c.draft(NOW + HOUR);
    missed.snapshot.root = Bytes([3; 64]);
    let last = c.draft_after(Some(&missed.snapshot), NOW + 2 * HOUR);
    assert_eq!(w.sign(&request(1, &[missed, last]), NOW + 2 * HOUR), Err(Refused::Leaves));
}

// ------------------------------------------------------------------ rule 10

#[test]
fn rule_10_no_site_leaves_the_registry() {
    let names = ["a.example", "b.example", "c.example"];
    for gone in names {
        let (_, mut w, mut c) = one();
        for name in names {
            c.add(name);
        }
        c.publish(NOW);
        w.sign(&c.ask_last(), NOW).unwrap();
        let kept = c.sites.clone();
        c.sites.remove(&site_id(gone));
        assert_eq!(w.sign(&request(1, &[c.draft(NOW + HOUR)]), NOW + HOUR), Err(Refused::SiteGone));
        // Gone, with another in its place.
        c.add("d.example");
        assert_eq!(w.sign(&request(1, &[c.draft(NOW + HOUR)]), NOW + HOUR), Err(Refused::SiteGone));
        // All three kept, and one more.
        c.sites = kept;
        c.add("d.example");
        assert!(w.sign(&request(1, &[c.draft(NOW + HOUR)]), NOW + HOUR).is_ok());
    }
}

#[test]
fn rule_10_is_the_reason_where_a_site_goes_and_a_later_one_stays() {
    // Two sites. The later of the two in the registry's order has announced a key, and the
    // witness has taken that. The earlier one goes. The later entry is then still compared
    // with the entry it had, so the refusal is of the site that went, and of nothing else.
    let (_, mut w, mut c) = one();
    let mut ids = [("a.example", c.add("a.example")), ("b.example", c.add("b.example"))];
    ids.sort_by_key(|(_, id)| *id);
    let [(early, _), (late, _)] = ids;
    c.publish(NOW);
    w.sign(&c.ask_last(), NOW).unwrap();
    c.announce(late, &key("new"), NOW + HOUR + WEEK);
    c.publish(NOW + HOUR);
    w.sign(&c.ask_last(), NOW + HOUR).unwrap();
    let kept = c.sites.clone();
    c.sites.remove(&site_id(early));
    assert_eq!(w.sign(&request(1, &[c.draft(NOW + 2 * HOUR)]), NOW + 2 * HOUR), Err(Refused::SiteGone));
    c.sites = kept;
    assert!(w.sign(&request(1, &[c.draft(NOW + 2 * HOUR)]), NOW + 2 * HOUR).is_ok());
}

#[test]
fn rule_10_holds_across_a_missed_snapshot() {
    let (_, mut w, mut c) = signed_one();
    c.add("b.example");
    // The site is gone in a snapshot the witness missed, and back in the next.
    let kept = c.sites.clone();
    c.sites.remove(&site_id("a.example"));
    let missed = c.draft(NOW + HOUR);
    c.sites = kept;
    let last = c.draft_after(Some(&missed.snapshot), NOW + 2 * HOUR);
    assert_eq!(w.sign(&request(1, &[missed, last]), NOW + 2 * HOUR), Err(Refused::SiteGone));
}

// ------------------------------------------------------------------ rule 11

/// A witness that has signed two snapshots: the first with a site, the second, dated `T`,
/// with an announcement of a new key for it that is due at `T + 7 days + over`. The witness's
/// clock read `T + late` when it signed the second.
const T: u64 = NOW - 8 * DAY;

fn announced(over: u64, late: u64) -> (World, Wit, Centre, u64) {
    let (world, mut w, mut c) = one();
    c.add("a.example");
    c.add("b.example");
    c.publish(T - HOUR);
    w.sign(&c.ask_last(), T - HOUR).unwrap();
    let due = T + WEEK + over;
    c.announce("a.example", &key("new"), due);
    c.publish(T);
    w.sign(&c.ask_last(), T + late).unwrap();
    assert_eq!(w.since(CENTRE, "a.example"), Some(T + late));
    (world, w, c, due)
}

#[test]
fn rule_11_a_change_of_identity_key_after_seven_days_of_notice_is_signed() {
    let (world, mut w, mut c, due) = announced(0, 0);
    c.replace("a.example");
    let s = c.publish(due);
    let sig = w.sign(&c.ask_last(), due).unwrap();
    assert!(verifies(&sig, 1, &s.snapshot, &world.hash()));
    assert_eq!(w.since(CENTRE, "a.example"), None);
}

#[test]
fn rule_11_a_change_the_entry_before_did_not_announce() {
    // Nothing was announced.
    let (_, mut w, mut c) = signed_one();
    c.site("a.example").identity_hash = Bytes(identity(&key("new")));
    assert_eq!(w.sign(&request(1, &[c.draft(NOW + HOUR)]), NOW + HOUR), Err(Refused::KeyNotAnnounced));
    // Another key was.
    let (_, mut w, mut c, due) = announced(0, 0);
    c.site("a.example").identity_hash = Bytes(identity(&key("another")));
    c.drop_announcement("a.example");
    assert_eq!(w.sign(&request(1, &[c.draft(due)]), due), Err(Refused::KeyNotAnnounced));
    // The key was announced for another site.
    let (_, mut w, mut c, due) = announced(0, 0);
    c.site("b.example").identity_hash = Bytes(identity(&key("new")));
    assert_eq!(w.sign(&request(1, &[c.draft(due)]), due), Err(Refused::KeyNotAnnounced));
}

#[test]
fn rule_11_a_change_before_the_date_the_announcement_gave() {
    // The announcement gave more than seven days. The witness has counted seven, and the
    // snapshot is dated a second before the date.
    let (_, mut w, mut c, due) = announced(9, 0);
    c.replace("a.example");
    assert_eq!(w.sign(&request(1, &[c.draft(due - 1)]), due - 1), Err(Refused::KeyNotDue));
    assert!(w.sign(&request(1, &[c.draft(due)]), due).is_ok());
}

#[test]
fn rule_11_a_change_the_witness_has_not_counted_seven_days_for() {
    // The witness's clock read 300 seconds past the snapshot's time when it took the
    // announcement. Seven days later by its own clock is 300 seconds past the date.
    let (_, mut w, mut c, due) = announced(0, 300);
    c.replace("a.example");
    let change = request(1, &[c.draft(due)]);
    assert_eq!(w.sign(&change, due), Err(Refused::KeyNotCounted));
    assert_eq!(w.sign(&change, due + 299), Err(Refused::KeyNotCounted));
    assert!(w.sign(&change, due + 300).is_ok());
}

#[test]
fn rule_13_a_registry_that_shows_the_announced_key_in_place_of_the_key_that_objected() {
    // Rule 11 asks for no objection: "An objection is asked of what the witness signs: rule 13
    // refuses every registry that shows the announced key in place."
    let (_, mut w, mut c, due) = announced(0, 0);
    let site = site_id("a.example");
    let named = withdrawal(&site_key("a.example"), site, identity(&key("new")), due);
    w.object(&objection(CENTRE, &named)).unwrap();
    let old = c.site("a.example").identity_hash;
    c.replace("a.example");
    assert_eq!(w.sign(&request(1, &[c.draft(due)]), due), Err(Refused::Withdrawn));
    assert_eq!(w.view(CENTRE).objections, 1);
    // And every registry after it, whatever else it shows.
    c.announce("a.example", &key("third"), due + WEEK);
    assert_eq!(w.sign(&request(1, &[c.draft(due)]), due), Err(Refused::Withdrawn));
    // 10.7: "An objection is spent when the witness signs a registry that shows neither: the
    // centre gave way."
    c.drop_announcement("a.example");
    c.site("a.example").identity_hash = old;
    assert!(w.sign(&request(1, &[c.draft(due)]), due).is_ok());
    assert_eq!(w.view(CENTRE).objections, 0);

    // The nearest objection that does not stop the change: to the same key and the same date,
    // for another site, whose announcement the centre drops as it makes the change.
    let (_, mut w, mut c) = one();
    c.add("a.example");
    c.add("b.example");
    let due = T + WEEK;
    c.announce("a.example", &key("new"), due);
    c.announce("b.example", &key("new"), due);
    c.publish(T);
    w.sign(&c.ask_last(), T).unwrap();
    w.object(&objection(CENTRE, &withdrawal(&site_key("b.example"), site_id("b.example"), identity(&key("new")), due))).unwrap();
    c.replace("a.example");
    assert_eq!(w.sign(&request(1, &[c.draft(due)]), due), Err(Refused::Withdrawn));
    c.drop_announcement("b.example");
    assert!(w.sign(&request(1, &[c.draft(due)]), due).is_ok());
}

// ------------------------------------------------------------------ rule 12

#[test]
fn rule_12_a_new_announcement_is_due_seven_days_after_the_snapshot_that_shows_it() {
    let (_, mut w, mut c) = signed_one();
    let time = NOW + HOUR;
    c.announce("a.example", &key("new"), time + WEEK - 1);
    assert_eq!(w.sign(&request(1, &[c.draft(time)]), time), Err(Refused::NoticeShort));
    c.announce("a.example", &key("new"), time + WEEK);
    c.publish(time);
    assert!(w.sign(&c.ask_last(), time).is_ok());
    // Carried on with the same key and date, it is no new announcement.
    c.publish(time + HOUR);
    assert!(w.sign(&c.ask_last(), time + HOUR).is_ok());
    // 10.5: "An entry that changes either is a new announcement, with seven days of its own."
    let next = time + 2 * HOUR;
    c.announce("a.example", &key("new"), time + WEEK + 1);
    assert_eq!(w.sign(&request(1, &[c.draft(next)]), next), Err(Refused::NoticeShort));
    c.announce("a.example", &key("other"), time + WEEK);
    assert_eq!(w.sign(&request(1, &[c.draft(next)]), next), Err(Refused::NoticeShort));
    c.announce("a.example", &key("other"), next + WEEK - 1);
    assert_eq!(w.sign(&request(1, &[c.draft(next)]), next), Err(Refused::NoticeShort));
    c.announce("a.example", &key("other"), next + WEEK);
    assert!(w.sign(&request(1, &[c.draft(next)]), next).is_ok());
}

#[test]
fn rule_12_holds_for_a_site_that_enters_the_registry_with_an_announcement() {
    let (_, mut w, mut c) = signed_one();
    c.add("b.example");
    c.announce("b.example", &key("new"), NOW + HOUR + WEEK - 1);
    assert_eq!(w.sign(&request(1, &[c.draft(NOW + HOUR)]), NOW + HOUR), Err(Refused::NoticeShort));
    c.announce("b.example", &key("new"), NOW + HOUR + WEEK);
    assert!(w.sign(&request(1, &[c.draft(NOW + HOUR)]), NOW + HOUR).is_ok());
    // And in a centre's first snapshot.
    let (_, mut w, mut c) = one();
    c.add("b.example");
    c.announce("b.example", &key("new"), NOW + WEEK - 1);
    assert_eq!(w.sign(&request(1, &[c.draft(NOW)]), NOW), Err(Refused::NoticeShort));
}

#[test]
fn an_entry_whose_announced_key_is_zero_announces_nothing_whatever_its_date() {
    // A key and a date of zero is an announcement, due less than seven days away.
    let (_, mut w, mut c) = signed_one();
    c.site("a.example").pending = Bytes(identity(&key("new")));
    assert_eq!(w.sign(&request(1, &[c.draft(NOW + HOUR)]), NOW + HOUR), Err(Refused::NoticeShort));
    // 10.5: "An entry whose announced key is zero announces nothing, whatever its date." A date
    // a second ahead would be refused by rule 12 in an announcement.
    c.drop_announcement("a.example");
    c.site("a.example").pending_from = NOW + HOUR + 1;
    c.publish(NOW + HOUR);
    assert!(w.sign(&c.ask_last(), NOW + HOUR).is_ok());
    assert!(w.view(CENTRE).notices.is_empty());
    // The date changes, and lies in the past: neither rule 12 nor rule 14 has anything to ask.
    c.site("a.example").pending_from = 5;
    c.publish(NOW + 2 * HOUR);
    assert!(w.sign(&c.ask_last(), NOW + 2 * HOUR).is_ok());
    let v = w.view(CENTRE);
    assert!(v.notices.is_empty() && v.settled.is_empty());
    // An objection that names no key is to nothing.
    let to_nothing = withdrawal(&site_key("a.example"), site_id("a.example"), [0; 32], 5);
    assert_eq!(w.object(&objection(CENTRE, &to_nothing)), Err(Refused::ObjectionAnnouncement));
    // And an identity key of zero is not the key such an entry "announced" (rule 11).
    c.site("a.example").identity_hash = Bytes([0; 32]);
    assert_eq!(w.sign(&request(1, &[c.draft(NOW + 3 * HOUR)]), NOW + 3 * HOUR), Err(Refused::KeyNotAnnounced));
}

// ------------------------------------------------------------------ rule 13

#[test]
fn rule_13_an_announcement_its_owner_has_withdrawn_in_the_witnesss_hearing() {
    let (_, mut w, mut c, due) = announced(0, 0);
    let site = site_id("a.example");
    w.object(&objection(CENTRE, &withdrawal(&site_key("a.example"), site, identity(&key("new")), due))).unwrap();
    // The centre ignores the withdrawal, and goes on showing the announcement.
    assert_eq!(w.sign(&request(1, &[c.draft(T + HOUR)]), T + HOUR), Err(Refused::Withdrawn));
    // It drops it.
    c.drop_announcement("a.example");
    assert!(w.sign(&request(1, &[c.draft(T + HOUR)]), T + HOUR).is_ok());

    // 10.5: "An entry that changes either is a new announcement". An objection to the key
    // and the date of the old one stops nothing, and is dropped (10.7).
    for (new, moved) in [("new", 1), ("other", 0)] {
        let (_, mut w, mut c, due) = announced(DAY, 0);
        w.object(&objection(CENTRE, &withdrawal(&site_key("a.example"), site, identity(&key("new")), due))).unwrap();
        c.announce("a.example", &key(new), due + moved);
        assert!(w.sign(&request(1, &[c.draft(T + HOUR)]), T + HOUR).is_ok(), "{new} {moved}");
        assert_eq!(w.view(CENTRE).objections, 0);
    }
}

#[test]
fn an_objection_is_for_the_site_it_names() {
    // One owner, one identity key, two sites. Both entries announce the same new key for the
    // same date, and the owner withdraws it for one of them.
    let (_, mut w, mut c) = one();
    let (a, b) = (site_id("a.example"), site_id("b.example"));
    let due = NOW + WEEK;
    for site in [a, b] {
        let mut e = entry(&key("owner"));
        e.pending = Bytes(identity(&key("new")));
        e.pending_from = due;
        c.sites.insert(site, e);
    }
    c.publish(NOW);
    w.sign(&c.ask_last(), NOW).unwrap();
    w.object(&objection(CENTRE, &withdrawal(&key("owner"), a, identity(&key("new")), due))).unwrap();
    // The named site shows it.
    assert_eq!(w.sign(&request(1, &[c.draft(NOW + HOUR)]), NOW + HOUR), Err(Refused::Withdrawn));
    // The other site shows the announcement. Nobody withdrew that.
    c.sites.get_mut(&a).unwrap().pending = Bytes([0; 32]);
    c.sites.get_mut(&a).unwrap().pending_from = 0;
    assert!(w.sign(&request(1, &[c.draft(NOW + HOUR)]), NOW + HOUR).is_ok());
}

#[test]
fn rule_13_is_for_the_snapshot_to_be_signed_and_not_for_one_the_witness_missed() {
    // `late_concession`: a centre gives way one snapshot late.
    let (_, mut w, mut c, due) = announced(0, 0);
    w.object(&objection(CENTRE, &withdrawal(&site_key("a.example"), site_id("a.example"), identity(&key("new")), due))).unwrap();
    let shows = c.draft(T + HOUR);
    assert_eq!(w.sign(&request(1, &[shows.clone()]), T + HOUR), Err(Refused::Withdrawn));
    c.drop_announcement("a.example");
    let dropped = c.draft_after(Some(&shows.snapshot), T + 2 * HOUR);
    // "A snapshot it missed is not refused for this."
    assert!(w.sign(&request(1, &[shows.clone(), dropped]), T + 2 * HOUR).is_ok());
    assert_eq!(w.view(CENTRE).objections, 0);

    // The snapshot to be signed is, with one it missed before it.
    let (_, mut w, c, due) = announced(0, 0);
    w.object(&objection(CENTRE, &withdrawal(&site_key("a.example"), site_id("a.example"), identity(&key("new")), due))).unwrap();
    let still = c.draft_after(Some(&shows.snapshot), T + 2 * HOUR);
    assert_eq!(w.sign(&request(1, &[shows, still]), T + 2 * HOUR), Err(Refused::Withdrawn));
    assert_eq!(w.view(CENTRE).objections, 1);
}

#[test]
fn a_change_made_over_an_objection_in_a_snapshot_the_witness_missed_is_refused_in_what_it_signs() {
    // The change is made in a snapshot the witness is not asked to sign. Rule 11 passes it: the
    // witness served the announcement for seven days. Rule 13 refuses the snapshot it is asked
    // to sign, which shows the announced key in place.
    let (_, mut w, mut c, due) = announced(0, 0);
    w.object(&objection(CENTRE, &withdrawal(&site_key("a.example"), site_id("a.example"), identity(&key("new")), due))).unwrap();
    c.replace("a.example");
    let change = c.draft(due);
    let after = c.draft_after(Some(&change.snapshot), due + HOUR);
    assert_eq!(w.sign(&request(1, &[change.clone(), after.clone()]), due + HOUR), Err(Refused::Withdrawn));
    assert_eq!(w.view(CENTRE).objections, 1);
    // Without the objection the same two are signed.
    let (_, mut w, _, _) = announced(0, 0);
    assert!(w.sign(&request(1, &[change, after]), due + HOUR).is_ok());
}

#[test]
fn an_objection_is_spent_by_a_registry_the_witness_signs_and_by_none_it_missed() {
    // The announcement is dropped in one snapshot and made again in the next, and the witness
    // is shown neither until a third. Every registry any witness signed showed the
    // announcement throughout: the objection stands.
    let (_, mut w, mut c, _) = announced(2 * DAY, 0);
    let due = T + WEEK + 2 * DAY;
    w.object(&objection(CENTRE, &withdrawal(&site_key("a.example"), site_id("a.example"), identity(&key("new")), due))).unwrap();
    c.drop_announcement("a.example");
    let dropped = c.draft(T + HOUR);
    c.announce("a.example", &key("new"), due);
    let again = c.draft_after(Some(&dropped.snapshot), T + 2 * HOUR);
    let third = c.draft_after(Some(&again.snapshot), T + 3 * HOUR);
    assert_eq!(w.sign(&request(1, &[dropped.clone(), again.clone(), third]), T + 3 * HOUR), Err(Refused::Withdrawn));
    assert_eq!(w.view(CENTRE).objections, 1);
    // 10.7: "An objection is spent when the witness signs a registry that shows neither: the
    // centre gave way."
    assert!(w.sign(&request(1, &[dropped]), T + HOUR).is_ok());
    assert_eq!(w.view(CENTRE).objections, 0);
    // "An announcement that is made again is a new one": it is signed, counted from that
    // signature, and the owner objects again.
    assert!(w.sign(&request(1, &[again]), T + 2 * HOUR).is_ok());
    assert_eq!(w.since(CENTRE, "a.example"), Some(T + 2 * HOUR));
    assert_eq!(w.view(CENTRE).objections, 0);
}

// ------------------------------------------------------------------ rule 14 and the last call

#[test]
fn rule_14_a_snapshot_that_shows_an_announcement_past_its_date_is_signed_after_seven_days_served() {
    // The witness's clock read 300 seconds past the snapshot's time when it first signed a
    // registry that showed the announcement. Its seven days end 300 seconds past the date.
    let (_, mut w, mut c, due) = announced(0, 300);
    let new = identity(&key("new"));
    // 10.5: "A snapshot that is dated later than an announcement's date, and still shows the
    // announcement, is its last call." One dated at the date is none.
    c.publish(due);
    assert!(w.sign(&c.ask_last(), due).is_ok());
    assert_eq!(w.settled(CENTRE, "a.example"), None);
    // One dated a second later is.
    let call = request(1, &[c.draft(due + 1)]);
    assert_eq!(w.sign(&call, due + 1), Err(Refused::CallNotCounted));
    assert_eq!(w.sign(&call, due + 299), Err(Refused::CallNotCounted));
    assert_eq!(w.settled(CENTRE, "a.example"), None);
    assert!(w.sign(&call, due + 300).is_ok());
    // "From that signature the announcement is settled for the witness."
    assert_eq!(w.settled(CENTRE, "a.example"), Some((new, due)));
    assert_eq!(w.view(CENTRE).settled, vec![(site_id("a.example"), new, due)]);
    // An announcement before its date is asked nothing by rule 14, however short it was served.
    let (_, mut w, mut c, due) = announced(DAY, 300);
    c.publish(due - 1);
    assert!(w.sign(&c.ask_last(), due - 1).is_ok());
    assert!(w.view(CENTRE).settled.is_empty());
}

#[test]
fn rule_14_is_asked_of_each_announcement_the_snapshot_shows() {
    // Two sites announce for the same date. The witness has served one since `T`, and the other
    // since 300 seconds past a day later: its seven days end 300 seconds past the date.
    let due = T + DAY + WEEK;
    let two = || {
        let (_, mut w, mut c) = one();
        c.add("a.example");
        c.add("b.example");
        c.announce("a.example", &key("new"), due);
        c.publish(T);
        w.sign(&c.ask_last(), T).unwrap();
        c.announce("b.example", &key("newer"), due);
        c.publish(T + DAY);
        w.sign(&c.ask_last(), T + DAY + 300).unwrap();
        (w, c)
    };
    let (mut w, c) = two();
    let call = request(1, &[c.draft(due + 1)]);
    assert_eq!(w.sign(&call, due + 299), Err(Refused::CallNotCounted));
    // A refusal settles nothing: not the one it had served long enough either.
    assert!(w.view(CENTRE).settled.is_empty());
    assert!(w.sign(&call, due + 300).is_ok());
    assert_eq!(w.view(CENTRE).settled.len(), 2);
    // The nearest snapshot that is signed sooner shows the one announcement past its date.
    let (mut w, mut c) = two();
    c.drop_announcement("b.example");
    assert!(w.sign(&request(1, &[c.draft(due + 1)]), due + 1).is_ok());
    assert_eq!(w.view(CENTRE).settled, vec![(site_id("a.example"), identity(&key("new")), due)]);
}

#[test]
fn from_its_signature_on_a_last_call_a_witness_takes_no_objection_and_passes_the_change() {
    let named = |due: u64| objection(CENTRE, &withdrawal(&site_key("a.example"), site_id("a.example"), identity(&key("new")), due));
    let (_, mut w, mut c, due) = announced(0, 0);
    c.publish(due + 1);
    assert!(w.sign(&c.ask_last(), due + 1).is_ok());
    // 10.5: "From that signature the announcement is settled for the witness: it will sign the
    // change, and takes no objection to that announcement."
    assert_eq!(w.object(&named(due)), Err(Refused::ObjectionSettled));
    assert_eq!(w.view(CENTRE).objections, 0);
    c.replace("a.example");
    c.publish(due + 2);
    assert!(w.sign(&c.ask_last(), due + 2).is_ok());
    // The announcement is gone, and with it what was settled.
    assert!(w.view(CENTRE).settled.is_empty());

    // Before the call the objection is taken, and rule 13 then refuses the call.
    let (_, mut w, c, due) = announced(0, 0);
    assert_eq!(w.object(&named(due)), Ok(()));
    assert_eq!(w.sign(&request(1, &[c.draft(due + 1)]), due + 1), Err(Refused::Withdrawn));
    assert!(w.view(CENTRE).settled.is_empty());
}

#[test]
fn an_announcement_stays_settled_while_each_registry_shows_it_with_that_key_and_that_date() {
    let settled = || {
        let (_, mut w, mut c, due) = announced(0, 0);
        c.publish(due + 1);
        w.sign(&c.ask_last(), due + 1).unwrap();
        assert!(w.settled(CENTRE, "a.example").is_some());
        (w, c, due)
    };
    // Shown again, it stays settled, and the witness signs with no more asked.
    let (mut w, mut c, due) = settled();
    c.publish(due + HOUR);
    assert!(w.sign(&c.ask_last(), due + HOUR).is_ok());
    assert_eq!(w.settled(CENTRE, "a.example"), Some((identity(&key("new")), due)));
    // "One that changes either is a new announcement": another date, or another key. Rule 12
    // gives it seven days of its own, and nothing is settled for it.
    for (new, date) in [("new", due + HOUR + WEEK), ("other", due + HOUR + WEEK)] {
        let (mut w, mut c, due) = settled();
        c.announce("a.example", &key(new), date);
        c.publish(due + HOUR);
        assert!(w.sign(&c.ask_last(), due + HOUR).is_ok(), "{new}");
        assert_eq!(w.settled(CENTRE, "a.example"), None);
        assert_eq!(w.since(CENTRE, "a.example"), Some(due + HOUR));
    }
    // Dropped, it is settled no longer. Made again with the same key and date, it is a new
    // announcement due in the past, which rule 12 refuses.
    let (mut w, mut c, due) = settled();
    c.drop_announcement("a.example");
    c.publish(due + HOUR);
    assert!(w.sign(&c.ask_last(), due + HOUR).is_ok());
    assert!(w.view(CENTRE).settled.is_empty());
    c.announce("a.example", &key("new"), due);
    assert_eq!(w.sign(&request(1, &[c.draft(due + 2 * HOUR)]), due + 2 * HOUR), Err(Refused::NoticeShort));
    // In a snapshot the witness missed, the same: what the snapshot between dropped is not
    // settled in the one it signs.
    let (mut w, mut c, due) = settled();
    c.drop_announcement("a.example");
    let dropped = c.draft(due + HOUR);
    c.announce("a.example", &key("new"), due + 2 * HOUR + WEEK);
    let again = c.draft_after(Some(&dropped.snapshot), due + 2 * HOUR);
    assert!(w.sign(&request(1, &[dropped, again]), due + 2 * HOUR).is_ok());
    assert!(w.view(CENTRE).settled.is_empty());
}

#[test]
fn a_last_call_that_a_quorum_signed_settles_for_a_witness_that_meets_it_as_a_snapshot_it_missed() {
    // Witness 4 was away from before the announcement. The other three signed the snapshot
    // that announces, served it for seven days, signed the last call, and then the change.
    let away = || {
        let mut r = roster();
        r.centre.add("a.example");
        r.round(T - HOUR);
        r.centre.announce("a.example", &key("new"), T + WEEK);
        r.round_of(T, &[0, 1, 2]);
        r.round_of(T + WEEK + 1, &[0, 1, 2]);
        r.centre.replace("a.example");
        r.round_of(T + WEEK + 2, &[0, 1, 2]);
        r
    };
    let now = T + WEEK + 2;
    let hash = away().world.hash();
    let ask = |edit: fn(&mut ShownSnapshot, &[u8; 64])| {
        let mut r = away();
        let mut missed = r.centre.chain[1..].to_vec();
        edit(&mut missed[1], &hash);
        let done = r.wits[3].sign(&request(1, &missed), now);
        (done.map(|_| ()), r.wits.remove(3))
    };
    // 10.5: "A last call that carries the signatures of a quorum of the witness's roster, made
    // under the manifest it holds, settles the announcement for a witness that is shown it: as
    // a snapshot it missed". It passes the change (rule 11).
    assert_eq!(ask(|_, _| {}).0, Ok(()));
    // Without the signatures it has not served the announcement, and nothing settled it.
    assert_eq!(ask(|call, _| call.witness_signatures.clear()).0, Err(Refused::KeyNotCounted));
    // Two signatures are no quorum of three.
    assert_eq!(ask(|call, _| call.witness_signatures.truncate(2)).0, Err(Refused::KeyNotCounted));
    // 10.3: "A signature made under any other manifest MUST NOT be counted."
    assert_eq!(ask(|call, _| call.witness_signatures[2] = witness_signature(3, &witness_key(3), &call.snapshot, &[9; 64])).0, Err(Refused::KeyNotCounted));
    // One witness's signature given twice is one.
    assert_eq!(ask(|call, hash| call.witness_signatures[2] = witness_signature(3, &witness_key(2), &call.snapshot, hash)).0, Err(Refused::KeyNotCounted));
    // A snapshot before the date that a quorum signed is no call.
    let mut r = away();
    let mut missed = r.centre.chain[1..].to_vec();
    missed[1].witness_signatures.clear();
    assert_eq!(missed[0].witness_signatures.len(), 3);
    assert_eq!(r.wits[3].sign(&request(1, &missed), now), Err(Refused::KeyNotCounted));

    // Asked to sign the snapshot after the call, which still shows the announcement, it is
    // asked rule 14, and the call has settled it.
    let mut r = away();
    r.centre.chain.pop();
    r.centre.sites.get_mut(&site_id("a.example")).unwrap().identity_hash = Bytes(identity(&site_key("a.example")));
    r.centre.announce("a.example", &key("new"), T + WEEK);
    r.centre.publish(now);
    let missed = r.centre.chain[1..].to_vec();
    let mut cut = missed.clone();
    cut[1].witness_signatures.clear();
    assert_eq!(r.wits[3].sign(&request(1, &cut), now), Err(Refused::CallNotCounted));
    assert_eq!(r.wits[3].sign(&request(1, &missed), now).map(|_| ()), Ok(()));
    assert_eq!(r.wits[3].settled(CENTRE, "a.example"), Some((identity(&key("new")), T + WEEK)));
}

#[test]
fn a_witness_that_meets_a_quorums_last_call_drops_its_objection_to_it() {
    // Witness 4 signed the snapshot that announces, and heard the owner object. It then missed
    // the last call, which the other three signed: too few had heard the objection.
    let heard = || {
        let mut r = roster();
        r.centre.add("a.example");
        r.round(T - HOUR);
        r.centre.announce("a.example", &key("new"), T + WEEK);
        r.round(T);
        let named = withdrawal(&site_key("a.example"), site_id("a.example"), identity(&key("new")), T + WEEK);
        r.wits[3].object(&objection(CENTRE, &named)).unwrap();
        r.round_of(T + WEEK + 1, &[0, 1, 2]);
        r.centre.replace("a.example");
        r.round_of(T + WEEK + 2, &[0, 1, 2]);
        r
    };
    let now = T + WEEK + 2;
    // 10.5: "That witness drops every objection it holds to that key for that site, under
    // whatever date." The objection came after the call, or too few witnesses had heard it.
    let mut r = heard();
    let missed = r.centre.chain[2..].to_vec();
    assert_eq!(r.wits[3].sign(&request(1, &missed), now).map(|_| ()), Ok(()));
    assert_eq!(r.wits[3].view(CENTRE).objections, 0);
    // Shown the call without its signatures, it holds its objection, and rule 13 refuses the
    // registry that shows the announced key in place.
    let mut r = heard();
    let mut cut = r.centre.chain[2..].to_vec();
    cut[0].witness_signatures.clear();
    assert_eq!(r.wits[3].sign(&request(1, &cut), now), Err(Refused::Withdrawn));
    assert_eq!(r.wits[3].view(CENTRE).objections, 1);
}

#[test]
fn a_quorums_last_call_for_a_key_ends_every_objection_to_that_key_under_whatever_date() {
    // `honoured_objection` of the model. A key is announced, and the owner objects at witness
    // 3. The centre gives way, and that witness is away from then on. A key is asked for
    // again under another date, the other three serve it for seven days and sign the last
    // call. Returns the roster, and the time of the call.
    let honoured = |first: u64, again: &str| {
        let mut r = roster();
        r.centre.add("a.example");
        r.round(T - HOUR);
        r.centre.announce("a.example", &key("new"), first);
        r.round(T);
        let heard = withdrawal(&site_key("a.example"), site_id("a.example"), identity(&key("new")), first);
        r.wits[2].object(&objection(CENTRE, &heard)).unwrap();
        r.centre.drop_announcement("a.example");
        r.round_of(T + HOUR, &[0, 1, 3]);
        let second = T + 2 * HOUR + WEEK;
        r.centre.announce("a.example", &key(again), second);
        r.round_of(T + 2 * HOUR, &[0, 1, 3]);
        let call = r.round_of(second + 2 * HOUR, &[0, 1, 3]);
        assert_eq!(call.witness_signatures.len(), 3);
        (r, second + 2 * HOUR)
    };
    // 10.5: "That witness drops every objection it holds to that key for that site, under
    // whatever date." The objection it holds names an earlier date than the one called, or a
    // later one. The centre makes the change, and the witness that was away signs it, and
    // the snapshot after.
    for first in [T + WEEK, T + 3 * WEEK] {
        let (mut r, called) = honoured(first, "new");
        r.centre.replace("a.example");
        r.centre.publish(called + HOUR);
        let missed = r.centre.chain[2..].to_vec();
        assert_eq!(r.wits[2].sign(&request(1, &missed), called + HOUR).map(|_| ()), Ok(()));
        assert_eq!(r.wits[2].view(CENTRE).objections, 0);
        r.centre.publish(called + 2 * HOUR);
        assert!(r.wits[2].sign(&r.centre.ask_last(), called + 2 * HOUR).is_ok());
    }
    // "To that key": a quorum's call for another key ends no objection to this one. The centre
    // then announces the first key again under its first date, and rule 13 refuses it.
    let first = T + 3 * WEEK;
    let (mut r, called) = honoured(first, "other");
    r.centre.announce("a.example", &key("new"), first);
    r.centre.publish(called + HOUR);
    let missed = r.centre.chain[2..].to_vec();
    assert_eq!(r.wits[2].sign(&request(1, &missed), called + HOUR), Err(Refused::Withdrawn));
    assert_eq!(r.wits[2].view(CENTRE).objections, 1);
}

// ------------------------------------------------------------------ the bound

#[test]
fn a_registry_that_shows_more_than_32767_announcements_is_refused_on_every_step() {
    // 10.5, "A bound", and 10.7: "A registry shows at most 32,767 announcements."
    let (_, mut w, mut c) = one();
    crowd(&mut c, 32_768, NOW + WEEK);
    let over = c.draft(NOW);
    assert_eq!(w.sign(&request(1, &[over.clone()]), NOW), Err(Refused::Announced));
    // On a snapshot it missed as well.
    let last = c.sites.get_mut(&crowded(32_767)).unwrap();
    last.pending = Bytes([0; 32]);
    last.pending_from = 0;
    let within = c.draft_after(Some(&over.snapshot), NOW + HOUR);
    assert_eq!(w.sign(&request(1, &[over, within]), NOW + HOUR), Err(Refused::Announced));
    // 32,767 announcements, and one site more that announces nothing.
    let first = c.draft(NOW);
    assert_eq!(first.snapshot.n, 32_770);
    assert!(w.sign(&request(1, &[first]), NOW).is_ok());
    assert_eq!(w.view(CENTRE).notices.len(), 32_767);
}

// ------------------------------------------------------------------ counting

#[test]
fn a_witness_counts_from_when_it_takes_the_registry_and_stops_when_the_announcement_goes() {
    let (_, mut w, mut c) = signed_one();
    let t = NOW + HOUR;
    c.announce("a.example", &key("new"), t + WEEK + DAY);
    c.publish(t);
    w.sign(&c.ask_last(), t + 120).unwrap();
    assert_eq!(w.view(CENTRE).notices, vec![(site_id("a.example"), identity(&key("new")), t + WEEK + DAY, t + 120)]);
    // Shown again, it is counted from the first time.
    c.publish(t + HOUR);
    w.sign(&c.ask_last(), t + HOUR).unwrap();
    assert_eq!(w.since(CENTRE, "a.example"), Some(t + 120));
    // Gone, it is not counted.
    c.drop_announcement("a.example");
    c.publish(t + 2 * HOUR);
    w.sign(&c.ask_last(), t + 2 * HOUR).unwrap();
    assert_eq!(w.since(CENTRE, "a.example"), None);
    // Made again, with the same key and date, it is counted from the second time.
    c.announce("a.example", &key("new"), t + WEEK + DAY);
    c.publish(t + 3 * HOUR);
    w.sign(&c.ask_last(), t + 3 * HOUR).unwrap();
    assert_eq!(w.since(CENTRE, "a.example"), Some(t + 3 * HOUR));
    // With another date it is another announcement, counted from when it is shown.
    c.announce("a.example", &key("new"), t + WEEK + 2 * DAY);
    c.publish(t + 4 * HOUR);
    w.sign(&c.ask_last(), t + 4 * HOUR).unwrap();
    assert_eq!(w.since(CENTRE, "a.example"), Some(t + 4 * HOUR));
    // And with another key for the same date.
    c.announce("a.example", &key("another"), t + WEEK + 2 * DAY);
    c.publish(t + 5 * HOUR);
    w.sign(&c.ask_last(), t + 5 * HOUR).unwrap();
    assert_eq!(w.view(CENTRE).notices, vec![(site_id("a.example"), identity(&key("another")), t + WEEK + 2 * DAY, t + 5 * HOUR)]);
}

#[test]
fn backdated_notice_the_seven_days_run_on_the_witnesss_clock() {
    // The centre announced a key in a snapshot it showed to nobody, and a week later shows the
    // witness that snapshot and the next together.
    let (_, mut w, mut c) = one();
    c.add("a.example");
    c.publish(T - HOUR);
    w.sign(&c.ask_last(), T - HOUR).unwrap();
    c.announce("a.example", &key("new"), T + WEEK);
    c.publish(T);
    c.replace("a.example");
    c.publish(T + WEEK);
    assert_eq!(w.sign(&c.ask(1), T + WEEK), Err(Refused::KeyNotCounted));
    // A witness that was shown the announcement when it was made signs the same change.
    let (_, mut w, mut c, due) = announced(0, 0);
    c.replace("a.example");
    c.publish(due);
    assert!(w.sign(&c.ask_last(), due).is_ok());
}

#[test]
fn dark_witness_a_change_is_checked_against_every_step_and_not_across_a_gap() {
    // One snapshot shows an announcement, a later one shows it withdrawn, and a third shows
    // the new key. Seen from the first, the third is lawful.
    let (_, mut w, mut c, due) = announced(0, 0);
    let (pending, date) = (c.site("a.example").pending, c.site("a.example").pending_from);
    c.drop_announcement("a.example");
    c.publish(T + HOUR);
    c.site("a.example").identity_hash = pending;
    c.publish(due);
    assert_eq!(date, due);
    assert_eq!(w.sign(&c.ask_last(), due), Err(Refused::Join));
    assert_eq!(w.sign(&c.ask(2), due), Err(Refused::KeyNotAnnounced));
}

// ------------------------------------------------------------------ proof of two histories

#[test]
fn two_snapshots_under_one_number_stop_the_witness_for_good() {
    let (_, mut w, mut c) = signed_one();
    let held = c.last().clone();
    // A second number 1, signed by the centre.
    let mut second = held.clone();
    second.snapshot.time += 7;
    c.resign(&mut second);
    assert_eq!(w.sign(&request(1, &[second.clone()]), NOW), Err(Refused::TwoHistories));
    let v = w.view(CENTRE);
    assert!(v.stopped);
    assert_eq!(v.signed, Some(point(&held)));
    // 10.5: "it keeps both, tells its operator".
    let kept = w.w.evidence(CENTRE).unwrap();
    assert_eq!(kept[0], (held.snapshot.encode().unwrap(), held.signature.clone().unwrap().0));
    assert_eq!(kept[1], (second.snapshot.encode().unwrap(), second.signature.clone().unwrap().0));
    // It "signs nothing more for that centre", on either history, and takes no catch-up.
    c.publish(NOW + HOUR);
    assert_eq!(w.sign(&c.ask_last(), NOW + HOUR), Err(Refused::Stopped));
    assert_eq!(w.sign(&request(1, &[held.clone()]), NOW), Err(Refused::Stopped));
    assert_eq!(w.sign(&request(1, &[second]), NOW), Err(Refused::Stopped));
    // With its operator's word or without: the stop is said first.
    assert_eq!(w.catch_up_unasked(&c.ask_catch_up(1), NOW + HOUR), Err(Refused::Stopped));
    assert_eq!(w.catch_up(&c.ask_catch_up(1), NOW + HOUR), Err(Refused::Stopped));
    // "Nothing a centre sends starts it again." It holds what it held, across a restart.
    w.restart();
    assert_eq!(w.sign(&c.ask_last(), NOW + HOUR), Err(Refused::Stopped));
    assert!(w.view(CENTRE).stopped && w.w.evidence(CENTRE) == Some(kept));
    // "It goes on serving what it signed".
    assert_eq!(w.served(CENTRE).map(|s| s.snapshot), Some(held.snapshot));
}

#[test]
fn a_stopped_witness_goes_on_hearing_objections() {
    // 10.5: "It goes on serving what it signed, hearing objections, and sealing where it
    // stopped."
    let (_, mut w, c, due) = announced(0, 0);
    let mut second = c.last().clone();
    second.snapshot.time += 7;
    c.resign(&mut second);
    assert_eq!(w.sign(&request(1, &[second]), T), Err(Refused::TwoHistories));
    let heard = withdrawal(&site_key("a.example"), site_id("a.example"), identity(&key("new")), due);
    assert_eq!(w.object(&objection(CENTRE, &heard)), Ok(()));
    assert_eq!(w.objection(CENTRE, "a.example"), Some(heard));
    assert!(w.view(CENTRE).stopped);
}

#[test]
fn the_second_snapshot_of_two_histories_is_asked_for_the_centres_signature_and_not_for_the_manifests_hash() {
    type Edit = fn(&mut ShownSnapshot);
    let twin = |edit: Edit, signed: bool| {
        let (_, w, c) = signed_one();
        let mut second = c.last().clone();
        second.snapshot.time += 7;
        edit(&mut second);
        if signed {
            c.resign(&mut second);
        }
        (w, second)
    };
    // 10.3: "Its date, its table and the hash it names for the manifest are not asked." Not of
    // a manifest older than the one the witness holds, and not of the one it holds: a centre is
    // not let off for naming a manifest nobody holds.
    let stops: [Edit; 5] = [
        |s| s.snapshot.time += 30 * DAY,
        |s| s.snapshot.policy_version = 9,
        |s| s.snapshot.policy_hash = Bytes([5; 64]),
        |s| {
            s.snapshot.manifest_version = 0;
            s.snapshot.manifest_hash = Bytes([5; 64]);
        },
        |s| s.snapshot.manifest_hash = Bytes([5; 64]),
    ];
    for edit in stops {
        let (mut w, second) = twin(edit, true);
        assert_eq!(w.sign(&request(1, &[second]), NOW), Err(Refused::TwoHistories));
        assert!(w.view(CENTRE).stopped);
    }
    // The same of a snapshot numbered one above the one held that names another parent.
    let (_, mut w, c) = signed_one();
    let mut child = c.draft(NOW + HOUR);
    child.snapshot.prev = Bytes([9; 64]);
    child.snapshot.manifest_hash = Bytes([5; 64]);
    c.resign(&mut child);
    assert_eq!(w.sign(&request(1, &[child]), NOW + HOUR), Err(Refused::TwoHistories));
    assert!(w.view(CENTRE).stopped);
    // "It names no newer manifest than the reader holds" is asked first, and stops nobody.
    let (mut w, second) = twin(|s| s.snapshot.manifest_version += 1, true);
    assert_eq!(w.sign(&request(1, &[second]), NOW), Err(Refused::ManifestNamed));
    assert!(!w.view(CENTRE).stopped);
    // A snapshot that is no second history is asked rule 2 whole: the child of the one held,
    // naming the manifest held by another hash.
    let (_, mut w, c) = signed_one();
    let mut child = c.draft(NOW + HOUR);
    child.snapshot.manifest_hash = Bytes([5; 64]);
    c.resign(&mut child);
    assert_eq!(w.sign(&request(1, &[child]), NOW + HOUR), Err(Refused::ManifestNamed));
    assert!(!w.view(CENTRE).stopped);
    // "Shown two snapshots that the centre signed": one it did not sign stops nobody.
    let (mut w, second) = twin(|s| s.snapshot.policy_version = 9, false);
    assert_eq!(w.sign(&request(1, &[second]), NOW), Err(Refused::CentreSignature));
    assert!(!w.view(CENTRE).stopped);
}

#[test]
fn a_snapshot_one_above_the_newest_held_that_names_another_parent_stops_the_witness() {
    let (_, mut w, c) = signed_one();
    let mut other = c.draft(NOW + HOUR);
    other.snapshot.prev = Bytes([4; 64]);
    c.resign(&mut other);
    assert_eq!(w.sign(&request(1, &[other]), NOW + HOUR), Err(Refused::TwoHistories));
    assert!(w.view(CENTRE).stopped);
    // Two above is no proof: the snapshot between was not shown.
    let (_, mut w, c) = signed_one();
    let mut other = c.draft(NOW + HOUR);
    other.snapshot.seq = 3;
    c.resign(&mut other);
    assert_eq!(w.sign(&request(1, &[other]), NOW + HOUR), Err(Refused::Join));
    assert!(!w.view(CENTRE).stopped);
}

#[test]
fn a_second_history_the_centre_did_not_sign_stops_nobody() {
    let (_, mut w, mut c) = signed_one();
    let mut second = c.last().clone();
    second.snapshot.time += 7;
    assert_eq!(w.sign(&request(1, &[second.clone()]), NOW), Err(Refused::CentreSignature));
    second.signature = Some(signed_by(&key("somebody else"), &second.snapshot.signed_message()));
    assert_eq!(w.sign(&request(1, &[second]), NOW), Err(Refused::CentreSignature));
    assert!(!w.view(CENTRE).stopped);
    c.publish(NOW + HOUR);
    assert!(w.sign(&c.ask_last(), NOW + HOUR).is_ok());
}

#[test]
fn a_second_history_is_proof_whatever_its_date() {
    // The proof is the two signatures. Rule 5 is not asked first.
    let (_, mut w, c) = signed_one();
    let mut second = c.last().clone();
    second.snapshot.time += 7;
    c.resign(&mut second);
    assert_eq!(w.sign(&request(1, &[second]), NOW + DAY), Err(Refused::TwoHistories));
}
