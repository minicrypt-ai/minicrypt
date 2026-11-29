//! Section 10.6: a change of witnesses. A witness that takes a new manifest seals, and a
//! witness of the new roster starts a centre from the seals of the roster before.

#![allow(unknown_lints, clippy::cloned_ref_to_slice_refs)]

mod common;

use common::*;
use minicrypt_core::layer5::*;
use minicrypt_core::structs::Wire;
use minicrypt_core::wire::Bytes;
use minicrypt_witness::scheme::Standin;
use minicrypt_witness::{Refused, Scheme};

/// The time of the newest snapshot of `handed_over` and of `lagging`.
const AT: u64 = NOW + HOUR;

/// One site and two snapshots, each signed by all four witnesses. Then a second manifest, in
/// which witness 5 joins. Every witness has taken it. Returns the four seals.
fn handed_over() -> (Roster, Vec<Vec<u8>>) {
    let mut r = roster();
    r.centre.add("a.example");
    r.round(NOW);
    r.round(AT);
    let seals = r.hand_over(add_five);
    (r, seals)
}

/// The same, where witness 4 did not sign the second snapshot.
fn lagging() -> (Roster, Vec<Vec<u8>>) {
    let mut r = roster();
    r.centre.add("a.example");
    r.round(NOW);
    r.round_of(AT, &[0, 1, 2]);
    let seals = r.hand_over(add_five);
    (r, seals)
}

/// Three snapshots. All four signed the first two, and witnesses 1 and 2 the third.
fn uneven() -> (Roster, Vec<Vec<u8>>) {
    let mut r = roster();
    r.centre.add("a.example");
    r.round(NOW);
    r.round(AT);
    r.round_of(AT + HOUR, &[0, 1]);
    let seals = r.hand_over(add_five);
    (r, seals)
}

/// Two snapshots. All four signed the first, and witnesses 1 and 2 the second: no quorum stands
/// behind the second.
fn behind() -> (Roster, Vec<Vec<u8>>) {
    let mut r = roster();
    r.centre.add("a.example");
    r.round(NOW);
    r.round_of(AT, &[0, 1]);
    let seals = r.hand_over(add_five);
    (r, seals)
}

/// Three snapshots. All four signed the first two, and witness 1 alone the third.
fn alone() -> (Roster, Vec<Vec<u8>>) {
    let mut r = roster();
    r.centre.add("a.example");
    r.round(NOW);
    r.round(AT);
    r.round_of(AT + HOUR, &[0]);
    let seals = r.hand_over(add_five);
    (r, seals)
}

/// Witness 5 of the second manifest, with no history, is handed a `WitnessStart`.
fn start_five(r: &Roster, seals: &[Vec<u8>], snapshots: &[ShownSnapshot], now: u64) -> Result<Wit, Refused> {
    let mut five = Wit::late(&r.world, 5);
    five.start(&start_message(CENTRE, seals, snapshots), now).map(|_| five)
}

// ------------------------------------------------------------------ sealing

#[test]
fn a_witness_that_takes_a_manifest_seals_where_it_stopped() {
    let (r, seals) = handed_over();
    let last = r.centre.last();
    let (old, new) = (r.world.manifests[0].hash(), r.world.hash());
    assert_eq!(seals.len(), 4);
    for (w, bytes) in r.wits.iter().zip(&seals) {
        let seal = open(bytes);
        assert_eq!((seal.witness_id, seal.centre_id), (w.id, CENTRE));
        // "The number and hash of the last snapshot it signed".
        assert_eq!((seal.seq, seal.head.0), (2, last.snapshot.hash()));
        // "The number and hash of the snapshot it last checked in full."
        assert_eq!((seal.more.checked_seq, seal.more.checked_hash.0), (2, last.snapshot.hash()));
        assert!(seal.more.notices.is_empty() && seal.more.objections.is_empty());
        // It is addressed to the new manifest, and signed by the witness's key.
        let key = public(&witness_key(w.id));
        assert!(Standin::verify(&key, &seal.signed_message(&new), &seal.signature.0));
        assert!(!Standin::verify(&key, &seal.signed_message(&old), &seal.signature.0));
        // It is served to whoever asks.
        assert_eq!(w.w.get("/witness/7/seal/2").as_ref(), Some(bytes));
        assert_eq!(w.w.get("/witness/7/seal/1"), None);
        assert_eq!(w.w.get("/witness/7/seal/3"), None);
        assert_eq!(w.w.get("/witness/8/seal/2"), None);
    }
}

#[test]
fn a_seal_says_where_its_witness_stopped_and_what_it_checked_and_no_more() {
    let mut r = roster();
    let site = r.centre.add("a.example");
    r.centre.add("b.example");
    r.round(NOW);
    let due = AT + WEEK;
    r.centre.announce("a.example", &key("new"), due);
    let last = r.round(AT);
    let heard = withdrawal(&site_key("a.example"), site, identity(&key("new")), due);
    r.wits[1].object(&objection(CENTRE, &heard)).unwrap();
    assert_eq!(r.wits[1].since(CENTRE, "a.example"), Some(AT));
    let seals = r.hand_over(add_five);
    for seal in &seals {
        let seal = open(seal);
        // 10.6: "The two lists of that part are empty."
        assert!(seal.more.notices.is_empty() && seal.more.objections.is_empty());
        assert_eq!((seal.seq, seal.more.checked_seq), (2, 2));
    }
    // What it has heard stays with it. What it counted, it forgets: "A witness that takes a new
    // manifest serves no signature it made under the old one, and forgets every count."
    let w = &r.wits[1];
    let v = w.view(CENTRE);
    assert_eq!((v.objections, v.notices.len(), v.own_signature), (1, 0, false));
    assert_eq!(w.objection(CENTRE, "a.example"), Some(heard));
    assert_eq!(v.checked, Some(point(&last)));
}

#[test]
fn a_seal_names_the_head_the_witness_was_bound_to_follow_where_that_is_later_than_what_it_signed() {
    let (mut r, seals) = behind();
    let (first, second) = (r.centre.chain[0].clone(), r.centre.chain[1].clone());
    // Witness 4 signed the first snapshot, and starts bound to the second, which two of the
    // others sealed. Then the manifest changes again.
    r.wits[3].start(&start_message(CENTRE, &seals[..3], &[second.clone()]), AT).unwrap();
    let msg = r.world.next(|_| {});
    assert_eq!(r.wits[3].manifest(&msg), Ok(vec![CENTRE]));
    let seal = open(&r.wits[3].seal(CENTRE).unwrap());
    // 10.6: "the last snapshot it signed, or of the head it was bound to follow if that is
    // later".
    assert_eq!((seal.seq, seal.head.0), (2, second.snapshot.hash()));
    assert_eq!((seal.more.checked_seq, seal.more.checked_hash.0), (1, first.snapshot.hash()));
}

#[test]
fn a_witness_that_signed_nothing_seals_with_zeros() {
    let mut r = roster();
    let seals = r.hand_over(add_five);
    assert_eq!(seals.len(), 4);
    for bytes in &seals {
        let seal = open(bytes);
        assert_eq!((seal.seq, seal.head.0, seal.more.checked_seq, seal.more.checked_hash.0), (0, [0; 64], 0, [0; 64]));
    }
}

#[test]
fn a_witness_seals_only_the_centres_it_has_started() {
    // "A witness that never started a centre cannot say where it stopped."
    let (mut r, seals) = handed_over();
    assert_eq!(seals.len(), 4);
    // Witness 1 starts the centre under the second manifest, and witness 2 does not.
    r.wits[0].start(&start_message(CENTRE, &seals[1..], &[]), AT).unwrap();
    let third = r.world.next(|m| m.issued_at += 1);
    assert_eq!(r.wits[0].manifest(&third), Ok(vec![CENTRE]));
    assert_eq!(r.wits[1].manifest(&third), Ok(vec![]));
    assert!(r.wits[0].seal(CENTRE).is_some());
    assert!(r.wits[1].seal(CENTRE).is_none());
    // The seal to the second manifest is no longer served.
    assert_eq!(r.wits[1].w.get("/witness/7/seal/2"), None);
    assert_eq!(r.wits[1].w.get("/witness/7/seal/3"), None);
}

#[test]
fn a_key_the_manifest_before_did_not_name_seals_nothing() {
    let mut r = roster();
    r.round(NOW);
    let mut outsider = Wit::new(&r.world, 5);
    let msg = r.world.next(add_five);
    assert_eq!(outsider.manifest(&msg), Ok(vec![]));
    assert_eq!(outsider.w.witness_id(), Some(5));
    assert!(outsider.seal(CENTRE).is_none());
    // The new manifest names it. The manifest before named the centre and had witnesses, so it
    // waits for their seals.
    assert!(!outsider.view(CENTRE).started);
}

#[test]
fn after_a_new_manifest_nothing_is_signed_until_the_centre_is_started() {
    let (mut r, seals) = handed_over();
    let last = r.centre.last().clone();
    // "From then on it signs nothing under the old manifest."
    let v = r.wits[0].view(CENTRE);
    assert!(!v.started && !v.own_signature && v.centre_signature);
    assert_eq!(r.wits[0].sign(&request(1, &[last.clone()]), AT), Err(Refused::NotStarted));
    r.centre.publish(AT + HOUR);
    assert_eq!(r.wits[0].sign(&r.centre.ask_last(), AT + HOUR), Err(Refused::NotStarted));
    // A catch-up would start it late (10.6), on a quorum's signatures under the new manifest.
    // There are none.
    assert_eq!(r.wits[0].catch_up(&r.centre.ask_catch_up(1), AT + HOUR), Err(Refused::Quorum));
    // 10.5: "A snapshot it took on other witnesses' word, or signed under the manifest before,
    // is not served until it signs it again."
    assert_eq!(r.wits[0].w.snapshot(CENTRE), None);
    assert_eq!(r.wits[0].w.site(CENTRE, &site_id("a.example")), None);
    r.wits[0].start(&start_message(CENTRE, &seals[1..], &[]), AT + HOUR).unwrap();
    assert_eq!(r.wits[0].w.snapshot(CENTRE), None);
    assert!(r.wits[0].sign(&request(1, &[last.clone()]), AT + HOUR).is_ok());
    assert_eq!(r.wits[0].served(CENTRE).map(|s| s.snapshot), Some(last.snapshot));
    assert!(r.wits[0].sign(&r.centre.ask_last(), AT + HOUR).is_ok());
}

// ------------------------------------------------------------------ starting at once

#[test]
fn a_centre_the_manifest_before_did_not_name_is_started_at_once() {
    let mut r = roster();
    r.round(NOW);
    let msg = r.world.next(|m| m.centres.push(ManifestCentre { centre_id: 8, operator_id: 8, status: 1, key: Bytes(public(&centre_key(8))) }));
    let w = &mut r.wits[0];
    assert_eq!(w.manifest(&msg), Ok(vec![CENTRE]));
    assert!(w.view(8).started);
    assert!(!w.view(CENTRE).started);
    let mut eight = Centre::new(8, &r.world);
    eight.publish(NOW + HOUR);
    assert!(w.sign(&eight.ask_last(), NOW + HOUR).is_ok());
    // No roster before stopped anywhere for it, and a `WitnessStart` changes nothing.
    let mut again = Wit::late(&r.world, 3);
    assert_eq!(again.start(&start_message(8, &[], &[]), NOW + HOUR), Err(Refused::AlreadyStarted));
    // A witness pinned to the second manifest, with the first, does the same.
    let late = Wit::late(&r.world, 2);
    assert!(late.view(8).started && !late.view(CENTRE).started);
    // A key that neither manifest names is no witness, and starts nothing.
    let mut outsider = Wit::new(&r.world, 9);
    assert_eq!(outsider.manifest(&msg), Ok(vec![]));
    assert_eq!(outsider.w.witness_id(), None);
    assert!(!outsider.view(8).started && !outsider.view(CENTRE).started);
    assert!(!Wit::late(&r.world, 9).view(8).started);
}

#[test]
fn every_centre_is_started_at_once_where_the_manifest_before_named_no_witnesses() {
    let mut world = World::new(&[], 0, &[CENTRE]);
    let mut early = Wit::new(&world, 1);
    assert_eq!(early.w.witness_id(), None);
    let msg = world.next(|m| {
        m.witnesses = (1..=4).map(|id| ManifestWitness { witness_id: id, operator_id: 100 + id, key: Bytes(public(&witness_key(id))) }).collect();
        m.quorum = 3;
    });
    assert_eq!(early.manifest(&msg), Ok(vec![]));
    assert!(early.view(CENTRE).started);
    assert_eq!(early.start(&start_message(CENTRE, &[], &[]), NOW), Err(Refused::AlreadyStarted));
    let late = Wit::late(&world, 2);
    assert!(late.view(CENTRE).started);
    let mut c = Centre::new(CENTRE, &world);
    c.publish(NOW);
    assert!(early.sign(&c.ask_last(), NOW).is_ok());
}

#[test]
fn a_witness_pinned_to_a_later_manifest_waits_for_seals_and_needs_the_manifest_before() {
    let (r, seals) = handed_over();
    let last = [r.centre.last().clone()];
    // With the manifest before.
    let mut five = Wit::late(&r.world, 5);
    assert!(!five.view(CENTRE).started);
    assert_eq!(five.sign(&request(1, &last), AT), Err(Refused::NotStarted));
    assert!(five.start(&start_message(CENTRE, &seals[..3], &last), AT).is_ok());
    // Without it. "Otherwise it MUST hold the manifest before".
    let sk = witness_key(5);
    let mut alone = Wit { id: 5, sk, w: W::new(public(&sk), &r.world.bytes(), None).unwrap() };
    assert!(!alone.view(CENTRE).started);
    assert_eq!(alone.start(&start_message(CENTRE, &seals[..3], &last), AT), Err(Refused::NoManifestBefore));
}

// ------------------------------------------------------------------ starting from seals

#[test]
fn a_witness_with_a_history_starts_from_the_seals_and_signs_again_under_the_new_manifest() {
    let (mut r, seals) = handed_over();
    let last = r.centre.last().clone();
    let (old, new) = (r.world.manifests[0].hash(), r.world.hash());
    let w = &mut r.wits[0];
    w.start(&start_message(CENTRE, &seals[1..], &[]), AT).unwrap();
    let v = w.view(CENTRE);
    assert!(v.started && v.centre_signature && !v.own_signature);
    assert_eq!((v.signed, v.head, v.checked), (Some(point(&last)), Some(point(&last)), Some(point(&last))));
    // 10.5: "Asked again for the snapshot it last signed, a witness gives its signature on
    // that snapshot under the manifest it now holds."
    let sig = w.sign(&request(1, &[last.clone()]), AT).unwrap();
    assert!(verifies(&sig, 1, &last.snapshot, &new));
    assert!(!verifies(&sig, 1, &last.snapshot, &old));
    assert!(w.view(CENTRE).own_signature);
    assert_eq!(w.sign(&request(1, &[last.clone()]), AT).unwrap(), sig);
    let next = r.centre.publish(AT + HOUR);
    let sig = r.wits[0].sign(&r.centre.ask_last(), AT + HOUR).unwrap();
    assert!(verifies(&sig, 1, &next.snapshot, &new));
}

#[test]
fn a_new_witness_takes_its_starting_registry_on_the_old_rosters_word() {
    let (mut r, seals) = handed_over();
    let last = r.centre.last().clone();
    let mut five = start_five(&r, &seals[..3], &[last.clone()], AT + 60).unwrap();
    let v = five.view(CENTRE);
    assert!(v.started && !v.centre_signature && !v.own_signature);
    assert_eq!((v.signed, v.head, v.checked), (None, Some(point(&last)), Some(point(&last))));
    // 10.5: "A snapshot it took on other witnesses' word ... is not served until it signs it
    // again." It counts nothing either.
    assert_eq!(five.w.snapshot(CENTRE), None);
    assert_eq!(five.w.site(CENTRE, &site_id("a.example")), None);
    assert!(v.notices.is_empty());
    // Rule 3 holds when it is asked to sign it.
    let mut forged = last.clone();
    forged.signature = Some(signed_by(&key("somebody else"), &forged.snapshot.signed_message()));
    assert_eq!(five.sign(&request(1, &[forged]), AT + 60), Err(Refused::CentreSignature));
    let sig = five.sign(&request(1, &[last.clone()]), AT + 60).unwrap();
    assert!(verifies(&sig, 5, &last.snapshot, &r.world.hash()));
    let v = five.view(CENTRE);
    assert!(v.centre_signature && v.own_signature);
    assert_eq!(v.signed, Some(point(&last)));
    let served = SnapshotMessage::decode(&five.w.snapshot(CENTRE).unwrap()).unwrap().shown;
    assert_eq!((served.flags, served.signature, served.witness_signatures), (1, last.signature.clone(), vec![sig]));

    // A new witness that is first asked for the next snapshot checks it against the registry
    // it took.
    let mut five = start_five(&r, &seals[..3], &[last.clone()], AT + 60).unwrap();
    let kept = r.centre.sites.clone();
    r.centre.sites.clear();
    assert_eq!(five.sign(&request(1, &[r.centre.draft(AT + HOUR)]), AT + HOUR), Err(Refused::SiteGone));
    r.centre.sites = kept;
    assert!(five.sign(&request(1, &[r.centre.draft(AT + HOUR)]), AT + HOUR).is_ok());
}

#[test]
fn a_start_is_refused_to_a_key_that_is_no_witness_for_a_centre_not_named_and_after_a_signature() {
    let (r, seals) = handed_over();
    let last = [r.centre.last().clone()];
    let msg = start_message(CENTRE, &seals[..3], &last);
    let mut outsider = Wit::late(&r.world, 6);
    assert_eq!(outsider.start(&msg, AT), Err(Refused::NotAWitness));
    let mut five = Wit::late(&r.world, 5);
    assert_eq!(five.start(&start_message(8, &seals[..3], &last), AT), Err(Refused::NoSuchCentre));
    assert_eq!(five.start(&msg, AT), Ok(()));
    // 10.6, "Started more than once": it "takes a later `WitnessStart` as it took the first".
    assert!(!five.view(CENTRE).signed_here);
    assert_eq!(five.start(&msg, AT), Ok(()));
    // "Once it has signed for the centre under its manifest, a `WitnessStart` changes nothing."
    five.sign(&request(1, &last), AT).unwrap();
    assert!(five.view(CENTRE).signed_here);
    assert_eq!(five.start(&msg, AT), Err(Refused::AlreadyStarted));
}

#[test]
fn fewer_seals_than_the_quorum_of_the_roster_before_start_nothing() {
    let (r, seals) = handed_over();
    let last = [r.centre.last().clone()];
    assert_eq!(start_five(&r, &[], &last, AT).err(), Some(Refused::Seals));
    assert_eq!(start_five(&r, &seals[..2], &last, AT).err(), Some(Refused::Seals));
    assert_eq!(start_five(&r, &seals[2..], &last, AT).err(), Some(Refused::Seals));
    assert!(start_five(&r, &seals[..3], &last, AT).is_ok());
    assert!(start_five(&r, &seals[1..], &last, AT).is_ok());
    assert!(start_five(&r, &seals, &last, AT).is_ok());
    // A quorum here is the quorum of the manifest before, which is three, and not of the
    // manifest held, which is four.
    assert_eq!(r.world.held().quorum, 4);
}

#[test]
fn a_seal_that_does_not_count_is_a_seal_that_was_not_given() {
    let (r, seals) = handed_over();
    let last = [r.centre.last().clone()];
    let (old, new) = (r.world.manifests[0].hash(), r.world.hash());
    let good = open(&seals[2]);
    let k3 = witness_key(3);
    let whole = &seals[2];
    let mut flipped = whole.clone();
    let at = flipped.len() - 29_792;
    flipped[at] ^= 1;
    // Header, `witness_id`, `centre_id`, `seq` and `head` are 82 bytes. Then `more`, with a
    // length of zero, and the signature.
    let no_second_part = [&whole[..82], &[0u8; 4][..], &whole[at..]].concat();
    let mut more_no_hash = good.clone();
    more_no_hash.more.checked_hash = Bytes([0; 64]);
    let mut more_no_number = good.clone();
    more_no_number.more.checked_seq = 0;
    // 10.6: "has a list that is not empty". Each list reads, and says something true.
    let site = site_id("a.example");
    let mut with_a_count = good.clone();
    with_a_count.more.notices = vec![SealNotice { site_id: Bytes(site), pending: Bytes(identity(&key("new"))), pending_from: AT + WEEK, since: AT }];
    let mut with_an_objection = good.clone();
    with_an_objection.more.objections = vec![withdrawal(&site_key("a.example"), site, identity(&key("new")), AT + WEEK)];
    let not_counted: Vec<(&str, Vec<u8>)> = vec![
        ("three bytes", vec![1, 2, 3]),
        ("cut short", whole[..whole.len() - 1].to_vec()),
        ("one byte more", [whole.clone(), vec![0]].concat()),
        ("no second part", no_second_part),
        ("a signature that does not verify", flipped),
        ("another centre's", sealed(&k3, WitnessSeal { centre_id: 8, ..good.clone() }, &new)),
        ("addressed to the manifest before", sealed(&k3, good.clone(), &old)),
        ("addressed to no manifest", sealed(&k3, good.clone(), &[0; 64])),
        ("from a witness the roster before did not name", sealed(&witness_key(5), WitnessSeal { witness_id: 5, ..good.clone() }, &new)),
        ("signed by another witness's key", sealed(&witness_key(4), good.clone(), &new)),
        ("a number and no hash", sealed(&k3, WitnessSeal { head: Bytes([0; 64]), ..good.clone() }, &new)),
        ("a hash and no number", sealed(&k3, WitnessSeal { seq: 0, ..good.clone() }, &new)),
        ("checked: a number and no hash", sealed(&k3, more_no_hash, &new)),
        ("checked: a hash and no number", sealed(&k3, more_no_number, &new)),
        ("a list of counts that is not empty", sealed(&k3, with_a_count, &new)),
        ("a list of objections that is not empty", sealed(&k3, with_an_objection, &new)),
    ];
    // The seal as its witness made it, signed again by the same means, counts.
    assert!(start_five(&r, &[seals[0].clone(), seals[1].clone(), sealed(&k3, good.clone(), &new)], &last, AT).is_ok());
    for (what, seal) in not_counted {
        // "It is not counted".
        assert_eq!(start_five(&r, &[seals[0].clone(), seals[1].clone(), seal.clone()], &last, AT).err(), Some(Refused::Seals), "{what}");
        // "and it stops nobody."
        assert!(start_five(&r, &[seal, seals[0].clone(), seals[1].clone(), seals[3].clone()], &last, AT).is_ok(), "{what}");
    }
}

#[test]
fn one_seal_given_twice_is_one_and_two_seals_from_one_witness_are_none() {
    let (r, seals) = handed_over();
    let last = [r.centre.last().clone()];
    let s = |i: usize| seals[i].clone();
    assert_eq!(start_five(&r, &[s(0), s(0), s(1)], &last, AT).err(), Some(Refused::Seals));
    assert_eq!(start_five(&r, &[s(0), s(0), s(0)], &last, AT).err(), Some(Refused::Seals));
    assert!(start_five(&r, &[s(0), s(0), s(1), s(2)], &last, AT).is_ok());
    // Witness 1 has signed a second seal to the same manifest, which says something else.
    let first = &r.centre.chain[0].snapshot;
    let other = sealed(&witness_key(1), WitnessSeal { seq: 1, head: Bytes(first.hash()), ..open(&seals[0]) }, &r.world.hash());
    assert_eq!(start_five(&r, &[s(0), other.clone(), s(1), s(2)], &last, AT).err(), Some(Refused::Seals));
    assert_eq!(start_five(&r, &[other.clone(), s(1), s(2), s(0)], &last, AT).err(), Some(Refused::Seals));
    assert_eq!(start_five(&r, &[other.clone(), s(1), s(0), s(2), s(0)], &last, AT).err(), Some(Refused::Seals));
    assert!(start_five(&r, &[s(0), other.clone(), s(1), s(2), s(3)], &last, AT).is_ok());
    // Alone, the second seal is one witness's word.
    assert!(start_five(&r, &[other, s(1), s(2)], &r.centre.chain, AT).is_ok());
}

// ------------------------------------------------------------------ one history

#[test]
fn the_sealed_heads_and_the_snapshots_named_as_checked_lie_on_one_history() {
    let (r, seals) = lagging();
    let (first, second) = (r.centre.chain[0].clone(), r.centre.chain[1].clone());
    let new = r.world.hash();
    assert_eq!((open(&seals[3]).seq, open(&seals[0]).seq), (1, 2));
    let three = [seals[0].clone(), seals[1].clone(), seals[3].clone()];
    // "The witness is given whatever snapshots it needs to see that."
    assert_eq!(start_five(&r, &three, &[], AT).err(), Some(Refused::History));
    assert_eq!(start_five(&r, &three, &[first.clone()], AT).err(), Some(Refused::History));
    let five = start_five(&r, &three, &[second.clone()], AT).unwrap();
    assert_eq!(five.view(CENTRE).head, Some(point(&second)));
    // The snapshots need no order, and others may come with them.
    assert!(start_five(&r, &three, &[second.clone(), first.clone()], AT).is_ok());
    assert!(start_five(&r, &three, &[r.centre.draft(AT + 5), first.clone(), second.clone()], AT).is_ok());

    // Witness 4 names another snapshot under number 1: as its head, and as what it checked.
    let honest = open(&seals[3]);
    let k4 = witness_key(4);
    let mut checked_elsewhere = honest.clone();
    checked_elsewhere.more.checked_hash = Bytes([9; 64]);
    for off in [sealed(&k4, WitnessSeal { head: Bytes([9; 64]), ..honest.clone() }, &new), sealed(&k4, checked_elsewhere, &new)] {
        let seals = [seals[0].clone(), seals[1].clone(), off];
        assert_eq!(start_five(&r, &seals, &[second.clone(), first.clone()], AT).err(), Some(Refused::History));
    }
    assert!(start_five(&r, &[seals[0].clone(), seals[1].clone(), sealed(&k4, honest, &new)], &[second.clone()], AT).is_ok());
}

#[test]
fn the_witnesss_own_head_lies_on_the_sealed_history() {
    let (mut r, seals) = handed_over();
    let last = r.centre.last().clone();
    let new = r.world.hash();
    // Three of the roster before seal a head that is not the one witness 1 signed.
    let elsewhere: Vec<Vec<u8>> = (1..4)
        .map(|i| {
            let mut seal = open(&seals[i]);
            seal.head = Bytes([9; 64]);
            seal.more.checked_hash = Bytes([9; 64]);
            sealed(&witness_key(i as u16 + 1), seal, &new)
        })
        .collect();
    assert_eq!(r.wits[0].start(&start_message(CENTRE, &elsewhere, &[last.clone()]), AT), Err(Refused::History));
    assert_eq!(r.wits[0].start(&start_message(CENTRE, &elsewhere, &[]), AT), Err(Refused::History));
    assert!(!r.wits[0].view(CENTRE).started);
    assert_eq!(r.wits[0].start(&start_message(CENTRE, &seals[1..], &[last]), AT), Ok(()));
}

#[test]
fn a_witness_whose_own_head_is_past_every_sealed_head_stays_bound_to_its_own() {
    let mut r = roster();
    r.centre.add("a.example");
    r.round(NOW);
    r.round(AT);
    r.round_of(AT + HOUR, &[0]);
    let seals = r.hand_over(add_five);
    let third = r.centre.chain[2].clone();
    // The three others sealed the second snapshot. Witness 1 signed the third, and holds it:
    // the snapshot itself joins it to what they sealed.
    let w = &mut r.wits[0];
    w.start(&start_message(CENTRE, &seals[1..], &[]), AT + HOUR).unwrap();
    let v = w.view(CENTRE);
    assert_eq!((v.signed, v.head, v.checked), (Some(point(&third)), Some(point(&third)), Some(point(&third))));
    // What it stores reads back, and it signs the child of the third.
    w.restart();
    r.centre.publish(AT + 2 * HOUR);
    assert!(r.wits[0].sign(&r.centre.ask_last(), AT + 2 * HOUR).is_ok());
}

#[test]
fn whatever_a_witness_signs_descends_from_the_newest_sealed_head() {
    let (mut r, seals) = behind();
    let (first, second) = (r.centre.chain[0].clone(), r.centre.chain[1].clone());
    // Witness 4 signed the first snapshot. Two of the others sealed the second, and no quorum
    // stands behind it: witness 4 is not moved.
    let w = &mut r.wits[3];
    assert_eq!(w.start(&start_message(CENTRE, &seals[..3], &[]), AT), Err(Refused::History));
    w.start(&start_message(CENTRE, &seals[..3], &[second.clone()]), AT).unwrap();
    let v = w.view(CENTRE);
    assert_eq!((v.signed, v.head, v.checked), (Some(point(&first)), Some(point(&second)), Some(point(&first))));
    assert!(v.centre_signature);
    // Rule 4: "or from where the roster before stopped".
    assert_eq!(w.sign(&request(1, &[first.clone()]), NOW), Err(Refused::Descent));
    let fork2 = r.centre.draft_after(Some(&first.snapshot), AT + 10);
    let fork3 = r.centre.draft_after(Some(&fork2.snapshot), AT + 20);
    assert_eq!(w.sign(&request(1, &[fork2.clone()]), AT + 10), Err(Refused::Descent));
    assert_eq!(w.sign(&request(1, &[fork2, fork3]), AT + 20), Err(Refused::Descent));
    assert!(!w.view(CENTRE).stopped);
    // It checks the step it missed, and signs on the sealed history.
    let third = r.centre.publish(AT + HOUR);
    assert_eq!(r.wits[3].sign(&r.centre.ask_last(), AT + HOUR), Err(Refused::Join));
    let sig = r.wits[3].sign(&r.centre.ask(1), AT + HOUR).unwrap();
    assert!(verifies(&sig, 4, &third.snapshot, &r.world.hash()));
}

#[test]
fn a_new_witness_signs_no_other_snapshot_under_the_number_it_starts_from() {
    let (r, seals) = handed_over();
    let (first, last) = (r.centre.chain[0].clone(), r.centre.last().clone());
    let mut five = start_five(&r, &seals[..3], &[last.clone()], AT + 60).unwrap();
    // It holds the second snapshot on the old roster's word, without the centre's signature.
    // A second number 2 is therefore no proof to it. Rule 4 refuses it all the same.
    let mut second = last.clone();
    second.snapshot.time += 7;
    r.centre.resign(&mut second);
    assert_eq!(five.sign(&request(1, &[second]), AT + 60), Err(Refused::Descent));
    assert_eq!(five.sign(&request(1, &[first]), NOW), Err(Refused::Descent));
    let v = five.view(CENTRE);
    assert!(!v.stopped && v.signed.is_none() && !v.centre_signature);
    assert!(five.sign(&request(1, &[last]), AT + 60).is_ok());
}

#[test]
fn a_child_of_the_snapshot_held_that_names_another_parent_stops_the_witness_whatever_head_was_sealed() {
    let (mut r, seals) = behind();
    let (first, second) = (r.centre.chain[0].clone(), r.centre.chain[1].clone());
    // Witness 4 holds the first snapshot with the centre's signature. The head two of the
    // others sealed is the second, of which it holds a hash.
    let w = &mut r.wits[3];
    w.start(&start_message(CENTRE, &seals[..3], &[second.clone()]), AT).unwrap();
    assert_eq!((w.view(CENTRE).checked, w.view(CENTRE).head), (Some(point(&first)), Some(point(&second))));
    // 10.5: "or one numbered one above it that names another parent".
    let mut other = r.centre.draft_after(Some(&first.snapshot), AT + 10);
    other.snapshot.prev = Bytes([4; 64]);
    r.centre.resign(&mut other);
    assert_eq!(w.sign(&request(1, &[other.clone()]), AT + 10), Err(Refused::TwoHistories));
    assert!(w.view(CENTRE).stopped);
    let kept = w.w.evidence(CENTRE).unwrap();
    assert_eq!(kept[0].0, first.snapshot.encode().unwrap());
    assert_eq!(kept[1].0, other.snapshot.encode().unwrap());
}

// ------------------------------------------------------------------ what a new witness compares with

#[test]
fn the_base_is_the_newest_snapshot_a_quorum_of_the_roster_before_stands_behind() {
    // All four signed the first two snapshots, and witnesses 1 and 2 the third. The quorum of
    // the roster before is three.
    let (r, seals) = uneven();
    let (second, third) = (r.centre.chain[1].clone(), r.centre.chain[2].clone());
    let (old, new) = (r.world.manifests[0].hash(), r.world.hash());
    let now = AT + HOUR;
    assert_eq!((open(&seals[0]).more.checked_seq, open(&seals[2]).more.checked_seq), (3, 2));
    assert_eq!(third.witness_signatures.len(), 2);
    let checked = |seals: &[Vec<u8>], snapshots: &[ShownSnapshot]| {
        let v = start_five(&r, seals, snapshots, now).unwrap().view(CENTRE);
        assert_eq!(v.head.map(|p| p.seq), Some(3));
        assert!(v.signed.is_none() && !v.centre_signature && v.notices.is_empty());
        v.checked.map(|p| p.seq)
    };
    let bare = bare(third.clone());
    let (s1, s2, s3, s4) = (seals[0].clone(), seals[1].clone(), seals[2].clone(), seals[3].clone());
    let by = |id: u16, manifest: &[u8; 64]| witness_signature(id, &witness_key(id), &third.snapshot, manifest);

    // "The newest snapshot that a quorum of the counted seals name as checked, or name a later
    // one than." Two name the third, and two the second.
    assert_eq!(checked(&[s1.clone(), s2.clone(), s3.clone(), s4.clone()], &[second.clone(), bare.clone()]), Some(2));
    assert_eq!(checked(&[s1.clone(), s2.clone(), s3.clone()], &[second.clone(), bare.clone()]), Some(2));
    // Three name the third.
    let third_seal = seal_at(3, &third, &third, Vec::new(), &new);
    assert_eq!(checked(&[s1.clone(), s2.clone(), third_seal.clone(), s4.clone()], &[bare.clone()]), Some(3));
    // "A witness that needs the base and is not handed it does not start."
    let mut no_leaves = third.clone();
    no_leaves.flags = 1;
    no_leaves.leaves = None;
    assert_eq!(start_five(&r, &[s1.clone(), s2.clone(), third_seal, s4.clone()], &[second.clone(), no_leaves], now).err(), Some(Refused::StartingRegistry));

    // "The newest snapshot that carries the signatures of a quorum of the roster before, made
    // under the manifest before." The third carries two.
    let three = [s1, s3, s4];
    assert_eq!(checked(&three, &[second.clone(), third.clone()]), Some(2));
    let signed = |signatures: Vec<WitnessSignature>| {
        let mut shown = bare.clone();
        shown.witness_signatures = signatures;
        checked(&three, &[second.clone(), shown])
    };
    assert_eq!(signed(vec![by(1, &old), by(2, &old), by(3, &old)]), Some(3));
    assert_eq!(signed(vec![by(2, &old), by(3, &old), by(4, &old)]), Some(3));
    // 10.3: "A signature made under any other manifest MUST NOT be counted."
    assert_eq!(signed(vec![by(1, &old), by(2, &old), by(3, &new)]), Some(2));
    assert_eq!(signed(vec![by(1, &new), by(2, &new), by(3, &new), by(4, &new)]), Some(2));
    // A signature by a key the roster before did not name is not counted either.
    assert_eq!(signed(vec![by(1, &old), by(2, &old), by(5, &old)]), Some(2));
    // Nor one that names a witness and was made by another.
    assert_eq!(signed(vec![by(1, &old), by(2, &old), witness_signature(3, &witness_key(2), &third.snapshot, &old)]), Some(2));
    // Nor one on another snapshot.
    assert_eq!(signed(vec![by(1, &old), by(2, &old), witness_signature(3, &witness_key(3), &second.snapshot, &old)]), Some(2));
}

#[test]
fn a_witness_is_moved_to_the_base_only_if_its_own_last_snapshot_is_older() {
    // The announcement of `announcing` is still shown by a third snapshot, which witnesses 1, 2
    // and 3 signed: a quorum. Witness 4 holds the second.
    let mut r = announcing(&ALL);
    let second = r.centre.last().clone();
    let third = r.round_of(T1 + HOUR, &[0, 1, 2]);
    let seals = r.hand_over(add_five);
    let now = T1 + DAY;
    // 10.6: "Any other witness is moved to the base. It takes that snapshot by its hash, on
    // those witnesses' word".
    let w = &mut r.wits[3];
    assert_eq!(w.start(&start_message(CENTRE, &seals[..3], &[]), now), Err(Refused::History));
    // "With its leaves, which MUST pass rule 9 of 10.5 and the bound."
    let mut no_leaves = third.clone();
    no_leaves.flags = 1;
    no_leaves.leaves = None;
    assert_eq!(w.start(&start_message(CENTRE, &seals[..3], &[no_leaves]), now), Err(Refused::StartingRegistry));
    assert_eq!(w.view(CENTRE).checked, Some(point(&second)));
    assert_eq!(w.since(CENTRE, "a.example"), None);
    assert_eq!(w.start(&start_message(CENTRE, &seals[..3], &[unsigned(third.clone())]), now), Ok(()));
    let v = w.view(CENTRE);
    assert_eq!((v.signed, v.head, v.checked), (Some(point(&second)), Some(point(&third)), Some(point(&third))));
    // "It does not check the centre's signature on it". It has not signed it, and counts
    // nothing.
    assert!(!v.centre_signature && !v.own_signature && v.notices.is_empty());
    // "A witness whose own last snapshot for the centre is the base, or newer, compares
    // identity keys with its own, as always."
    let w = &mut r.wits[0];
    assert_eq!(w.start(&start_message(CENTRE, &seals[1..], &[]), now), Ok(()));
    let v = w.view(CENTRE);
    assert_eq!((v.signed, v.head, v.checked), (Some(point(&third)), Some(point(&third)), Some(point(&third))));
    assert!(v.centre_signature);
    // "If no snapshot has a quorum behind it, nobody is moved."
    let (mut r, seals) = behind();
    let (first, second) = (r.centre.chain[0].clone(), r.centre.chain[1].clone());
    r.wits[3].start(&start_message(CENTRE, &seals[..3], &[second.clone()]), AT).unwrap();
    assert_eq!((r.wits[3].view(CENTRE).head, r.wits[3].view(CENTRE).checked), (Some(point(&second)), Some(point(&first))));
}

#[test]
fn a_new_witness_that_starts_below_the_sealed_head_checks_the_steps_between() {
    let (mut r, seals) = uneven();
    let (second, third) = (r.centre.chain[1].clone(), r.centre.chain[2].clone());
    let now = AT + HOUR;
    let mut bare = third.clone();
    bare.witness_signatures.clear();
    let three = [seals[0].clone(), seals[2].clone(), seals[3].clone()];
    let mut five = start_five(&r, &three, &[second.clone(), bare.clone()], now).unwrap();
    assert_eq!((five.view(CENTRE).checked, five.view(CENTRE).head), (Some(point(&second)), Some(point(&third))));
    // The registry it took is not the head: it is not signed.
    assert_eq!(five.sign(&request(1, &[second.clone()]), AT), Err(Refused::Descent));
    // Another third snapshot is not on the sealed history.
    let other = r.centre.draft_after(Some(&second.snapshot), now + 5);
    assert_eq!(five.sign(&request(1, &[other]), now + 5), Err(Refused::Descent));
    // The step to the sealed head is checked by rules 7 to 12.
    let kept = r.centre.sites.clone();
    r.centre.sites.clear();
    let emptied = r.centre.draft_after(Some(&second.snapshot), now);
    r.centre.sites = kept;
    let mut gone = start_five(&r, &[seals[2].clone(), seals[3].clone(), sealed(&witness_key(1), WitnessSeal { head: Bytes(emptied.snapshot.hash()), more: open(&seals[2]).more, ..open(&seals[0]) }, &r.world.hash())], &[second.clone(), emptied.clone()], now).unwrap();
    assert_eq!(gone.view(CENTRE).head, Some(point(&emptied)));
    assert_eq!(gone.sign(&request(1, &[emptied]), now), Err(Refused::SiteGone));
    assert!(five.sign(&request(1, &[third]), now).is_ok());
}

#[test]
fn the_starting_registry_comes_with_its_leaves_and_they_pass_rule_9() {
    let (r, seals) = handed_over();
    let last = r.centre.last().clone();
    // Not given.
    assert_eq!(start_five(&r, &seals[..3], &[], AT).err(), Some(Refused::StartingRegistry));
    assert_eq!(start_five(&r, &seals[..3], &[r.centre.chain[0].clone()], AT).err(), Some(Refused::StartingRegistry));
    // Given without its leaves.
    let mut bare = last.clone();
    bare.flags = 1;
    bare.leaves = None;
    assert_eq!(start_five(&r, &seals[..3], &[bare], AT).err(), Some(Refused::StartingRegistry));
    // With leaves that are not its own.
    let mut fewer = last.clone();
    fewer.leaves.as_mut().unwrap().0.remove(1);
    assert_eq!(start_five(&r, &seals[..3], &[fewer], AT).err(), Some(Refused::StartingRegistry));
    let mut other = last.clone();
    other.leaves = r.centre.chain[0].leaves.clone();
    other.leaves.as_mut().unwrap().0[1].value.0[5] ^= 1;
    assert_eq!(start_five(&r, &seals[..3], &[other], AT).err(), Some(Refused::StartingRegistry));
    // "It does not check the centre's signature on it".
    let mut unsigned = last.clone();
    unsigned.flags = 2;
    unsigned.signature = None;
    assert!(start_five(&r, &seals[..3], &[unsigned], AT).is_ok());
    let mut forged = last.clone();
    forged.signature = Some(signed_by(&key("somebody else"), &forged.snapshot.signed_message()));
    assert!(start_five(&r, &seals[..3], &[forged], AT).is_ok());
}

#[test]
fn where_too_few_had_checked_anything_a_new_witness_starts_with_nothing() {
    // No witness of the roster before signed anything.
    let mut r = roster();
    r.centre.add("a.example");
    let seals = r.hand_over(add_five);
    let mut five = start_five(&r, &seals[..3], &[], NOW).unwrap();
    let v = five.view(CENTRE);
    assert!(v.started);
    assert_eq!((v.signed, v.head, v.checked), (None, None, None));
    r.centre.publish(NOW);
    assert!(five.sign(&r.centre.ask_last(), NOW).is_ok());

    // One did, and a quorum is three: "If no snapshot has a quorum behind it, nobody is moved."
    let mut r = roster();
    r.centre.add("a.example");
    let first = r.round_of(NOW, &[0]);
    let seals = r.hand_over(add_five);
    let mut five = start_five(&r, &seals[..3], &[first.clone()], NOW).unwrap();
    let v = five.view(CENTRE);
    assert_eq!((v.signed, v.head, v.checked), (None, Some(point(&first)), None));
    // "Checking every step from the centre's first snapshot", on the sealed history.
    let other = r.centre.draft_after(None, NOW + 5);
    assert_eq!(five.sign(&request(1, &[other]), NOW + 5), Err(Refused::Descent));
    let sig = five.sign(&request(1, &[first.clone()]), NOW).unwrap();
    assert!(verifies(&sig, 5, &first.snapshot, &r.world.hash()));
    assert!(five.view(CENTRE).centre_signature);
}

// ------------------------------------------------------------------ what comes over, and what does not

const T0: u64 = NOW - 9 * DAY;
const T1: u64 = T0 + HOUR;
const DUE: u64 = T1 + WEEK;

/// Two sites and two snapshots. The second, dated `T1`, announces a new key for one site, due
/// at `DUE`. Each of `who` signed it, with its clock so many seconds past `T1`.
fn announcing(who: &[(usize, u64)]) -> Roster {
    let mut r = roster();
    r.centre.add("a.example");
    r.centre.add("b.example");
    r.round(T0);
    r.centre.announce("a.example", &key("new"), DUE);
    r.centre.publish(T1);
    let ask = r.centre.ask_last();
    let signatures = who.iter().map(|(i, late)| r.wits[*i].sign(&ask, T1 + late).unwrap()).collect();
    r.centre.chain.last_mut().unwrap().witness_signatures = signatures;
    r
}

const ALL: [(usize, u64); 4] = [(0, 0), (1, 100), (2, 200), (3, 250)];

/// The owner's objection to the announcement of `announcing`.
fn owners() -> Withdrawal {
    withdrawal(&site_key("a.example"), site_id("a.example"), identity(&key("new")), DUE)
}

#[test]
fn a_new_roster_counts_for_itself() {
    // 10.6: "A new roster takes over no objections and no counts." 10.5: "It counts again from
    // its first signature under the new manifest."
    let mut r = announcing(&ALL);
    let seals = r.hand_over(add_five);
    let last = r.centre.last().clone();
    let started = T1 + DAY;
    // A witness of the new roster alone, and one of both.
    let mut five = start_five(&r, &seals[..3], &[last.clone()], started).unwrap();
    r.wits[0].start(&start_message(CENTRE, &seals[1..], &[]), started).unwrap();
    assert_eq!(r.wits[0].view(CENTRE).checked, Some(point(&last)));
    // A start starts no count.
    assert_eq!((five.since(CENTRE, "a.example"), r.wits[0].since(CENTRE, "a.example")), (None, None));
    // Each counts from its first signature under the new manifest.
    assert!(five.sign(&request(1, &[last.clone()]), started + 60).is_ok());
    assert!(r.wits[0].sign(&request(1, &[last.clone()]), started + 120).is_ok());
    assert_eq!((five.since(CENTRE, "a.example"), r.wits[0].since(CENTRE, "a.example")), (Some(started + 60), Some(started + 120)));
    // Asked again, each gives the same signature and counts as it did.
    assert!(five.sign(&request(1, &[last.clone()]), started + HOUR).is_ok());
    assert_eq!(five.since(CENTRE, "a.example"), Some(started + 60));
    // The new key takes the old one's place on the date. Neither has served the announcement
    // for seven days under the new manifest, whatever the roster before had counted.
    r.centre.replace("a.example");
    let change = request(1, &[r.centre.draft(DUE)]);
    assert_eq!(five.sign(&change, DUE), Err(Refused::KeyNotCounted));
    assert_eq!(r.wits[0].sign(&change, DUE), Err(Refused::KeyNotCounted));
    // Seven days from each one's own signature, to the second.
    let later = |now: u64| request(1, &[r.centre.draft(now)]);
    assert_eq!(five.sign(&later(started + 59 + WEEK), started + 59 + WEEK), Err(Refused::KeyNotCounted));
    assert!(five.sign(&later(started + 60 + WEEK), started + 60 + WEEK).is_ok());
    assert_eq!(r.wits[0].sign(&later(started + 119 + WEEK), started + 119 + WEEK), Err(Refused::KeyNotCounted));
    assert!(r.wits[0].sign(&later(started + 120 + WEEK), started + 120 + WEEK).is_ok());
}

#[test]
fn a_witnesss_first_signature_under_a_new_manifest_is_asked_rule_13() {
    // Witness 1 heard the owner object under the first manifest. The objection stays with it,
    // and no seal carries it.
    let mut r = announcing(&ALL);
    r.wits[0].object(&objection(CENTRE, &owners())).unwrap();
    let seals = r.hand_over(add_five);
    let last = r.centre.last().clone();
    let now = T1 + DAY;
    for w in &mut r.wits {
        w.start(&start_message(CENTRE, &seals, &[]), now).unwrap();
    }
    assert_eq!(r.wits.iter().map(|w| w.view(CENTRE).objections).collect::<Vec<_>>(), [1, 0, 0, 0]);
    let again = request(1, &[last.clone()]);
    // 10.5, "Signing again": "A witness's first signature on it under the manifest it holds is
    // a new signature: rules 13 and 14 are asked of it".
    assert_eq!(r.wits[0].sign(&again, now), Err(Refused::Withdrawn));
    // Refused, it has counted nothing, serves nothing, and holds the objection.
    let v = r.wits[0].view(CENTRE);
    assert_eq!((v.objections, v.notices.len(), v.own_signature, v.signed_here), (1, 0, false, false));
    assert_eq!(r.wits[0].w.snapshot(CENTRE), None);
    // The others, who had not heard it, sign.
    for w in &mut r.wits[1..] {
        assert!(w.sign(&again, now).is_ok());
    }
    // A new witness that hears it before its first signature is asked the same.
    let mut five = start_five(&r, &seals[..3], &[last.clone()], now).unwrap();
    assert_eq!(five.object(&objection(CENTRE, &owners())), Ok(()));
    assert_eq!(five.sign(&again, now), Err(Refused::Withdrawn));
    // The centre gives way, and each signs the registry that shows neither.
    r.centre.drop_announcement("a.example");
    let dropped = r.centre.publish(now + HOUR);
    assert!(r.wits[0].sign(&request(1, &[dropped.clone()]), now + HOUR).is_ok());
    assert!(five.sign(&request(1, &[dropped]), now + HOUR).is_ok());
    assert_eq!((r.wits[0].view(CENTRE).objections, five.view(CENTRE).objections), (0, 0));
}

#[test]
fn a_witness_that_is_moved_keeps_an_objection_only_if_the_base_shows_the_announcement() {
    // Witness 4 signed the snapshot that announces, and heard the owner. It missed the third
    // snapshot, which the other three signed.
    let moved = |gives_way: bool| {
        let mut r = announcing(&ALL);
        r.wits[3].object(&objection(CENTRE, &owners())).unwrap();
        if gives_way {
            r.centre.drop_announcement("a.example");
        }
        let third = r.round_of(T1 + HOUR, &[0, 1, 2]);
        let seals = r.hand_over(add_five);
        let mut w = r.wits.remove(3);
        w.start(&start_message(CENTRE, &seals[..3], &[third.clone()]), T1 + HOUR).unwrap();
        assert_eq!(w.view(CENTRE).checked, Some(point(&third)));
        (w, third)
    };
    // 10.6: "It keeps an objection only if the registry of the base shows the announcement."
    let (mut w, third) = moved(true);
    assert_eq!(w.view(CENTRE).objections, 0);
    assert!(w.sign(&request(1, &[third]), T1 + HOUR).is_ok());
    let (mut w, third) = moved(false);
    assert_eq!(w.view(CENTRE).objections, 1);
    assert_eq!(w.objection(CENTRE, "a.example"), Some(owners()));
    assert_eq!(w.sign(&request(1, &[third]), T1 + HOUR), Err(Refused::Withdrawn));
}

// ------------------------------------------------------------------ a last call is taken over

/// By then each witness of `announcing` has served the announcement for seven days.
const CALL: u64 = DUE + 300;

/// `announcing`, and a third snapshot dated past the date that still shows the announcement:
/// its last call. Each of `who` signed it. Then the second manifest.
fn called(who: &[usize]) -> (Roster, Vec<Vec<u8>>) {
    let mut r = announcing(&ALL);
    r.round_of(CALL, who);
    let seals = r.hand_over(add_five);
    (r, seals)
}

#[test]
fn a_last_call_that_a_quorum_of_the_roster_before_signed_is_taken_over() {
    // 10.6: "A last call (10.5) that a quorum of the roster before signed, under the manifest
    // before, settles its announcement for a witness of the new roster".
    let (mut r, seals) = called(&[0, 1, 2]);
    let call = r.centre.last().clone();
    let (old, new) = (r.world.manifests[0].hash(), r.world.hash());
    let named = (identity(&key("new")), DUE);
    let now = CALL + 60;
    let start = |shown: ShownSnapshot| start_five(&r, &seals[..3], &[shown], now).unwrap();
    let by = |id: u16, manifest: &[u8; 64]| witness_signature(id, &witness_key(id), &call.snapshot, manifest);
    let with = |signatures: Vec<WitnessSignature>| {
        let mut shown = call.clone();
        shown.witness_signatures = signatures;
        start(shown).settled(CENTRE, "a.example")
    };
    // The three seals name the call as checked, and the witness is moved to it either way.
    assert_eq!(start(bare(call.clone())).view(CENTRE).checked, Some(point(&call)));
    assert_eq!(with(vec![by(1, &old), by(2, &old), by(3, &old)]), Some(named));
    assert_eq!(with(vec![]), None);
    assert_eq!(with(vec![by(1, &old), by(2, &old)]), None);
    // "Under the manifest before", and by the roster before.
    assert_eq!(with(vec![by(1, &old), by(2, &old), by(3, &new)]), None);
    assert_eq!(with(vec![by(1, &new), by(2, &new), by(3, &new), by(4, &new)]), None);
    assert_eq!(with(vec![by(1, &old), by(2, &old), by(5, &old)]), None);
    assert_eq!(with(vec![by(1, &old), by(2, &old), witness_signature(3, &witness_key(2), &call.snapshot, &old)]), None);

    // A witness that took the call over signs it with nothing more asked: "That witness passes
    // the change". One that did not has served nothing, and rule 14 refuses its first signature.
    let mut took = start(call.clone());
    let mut did_not = start(bare(call.clone()));
    let again = request(1, &[call.clone()]);
    assert_eq!(did_not.sign(&again, now), Err(Refused::CallNotCounted));
    assert!(took.sign(&again, now).is_ok());
    // It takes no objection to the announcement, and the other does.
    assert_eq!(took.object(&objection(CENTRE, &owners())), Err(Refused::ObjectionSettled));
    assert_eq!(did_not.object(&objection(CENTRE, &owners())), Ok(()));
    // The centre makes the change a moment after the roster changed.
    r.centre.replace("a.example");
    let change = request(1, &[r.centre.draft(now)]);
    assert!(took.sign(&change, now).is_ok());
    assert_eq!(did_not.sign(&change, now), Err(Refused::KeyNotCounted));
}

#[test]
fn a_last_call_is_taken_over_only_while_the_registry_held_still_shows_the_announcement() {
    // "The registry the witness holds still shows the announcement." After the call the centre
    // gave the announcement another date, in a fourth snapshot that a quorum signed.
    let mut r = announcing(&ALL);
    let call = r.round_of(CALL, &[0, 1, 2]);
    r.centre.announce("a.example", &key("new"), CALL + HOUR + WEEK);
    let fourth = r.round_of(CALL + HOUR, &[0, 1, 2]);
    let seals = r.hand_over(add_five);
    let five = start_five(&r, &seals[..3], &[call.clone(), fourth.clone()], CALL + HOUR).unwrap();
    assert_eq!(five.view(CENTRE).checked, Some(point(&fourth)));
    assert!(five.view(CENTRE).settled.is_empty());
    // Where the fourth still shows it, the call settles it for a witness that holds the
    // fourth: "The call is the witness's own last snapshot, or an ancestor of it."
    let mut r = announcing(&ALL);
    let call = r.round_of(CALL, &[0, 1, 2]);
    let fourth = bare(r.round_of(CALL + HOUR, &[0, 1, 2]));
    let seals = r.hand_over(add_five);
    let five = start_five(&r, &seals[..3], &[call.clone(), fourth.clone()], CALL + HOUR).unwrap();
    assert_eq!(five.view(CENTRE).checked, Some(point(&fourth)));
    assert_eq!(five.settled(CENTRE, "a.example"), Some((identity(&key("new")), DUE)));
    // The call is not shown: the fourth, without its signatures, settles nothing.
    let five = start_five(&r, &seals[..3], &[fourth.clone()], CALL + HOUR).unwrap();
    assert!(five.view(CENTRE).settled.is_empty());
    // It is shown without its leaves, or with leaves that are not its own.
    let mut no_leaves = call.clone();
    no_leaves.flags = 1;
    no_leaves.leaves = None;
    let mut others = call.clone();
    others.leaves = r.centre.chain[0].leaves.clone();
    // Leaves that are not its own, and show the announcement all the same.
    r.centre.add("c.example");
    let mut grown = call.clone();
    grown.leaves = r.centre.draft(CALL + 2 * HOUR).leaves;
    assert!(grown.leaves != call.leaves && grown.leaves.is_some());
    for shown in [no_leaves, others, grown] {
        let five = start_five(&r, &seals[..3], &[shown, fourth.clone()], CALL + HOUR).unwrap();
        assert!(five.view(CENTRE).settled.is_empty());
    }
    // A snapshot dated before the date that a quorum signed is no call.
    let before = r.centre.chain[1].clone();
    assert_eq!(before.witness_signatures.len(), 4);
    let five = start_five(&r, &seals[..3], &[before, bare(call), fourth], CALL + HOUR).unwrap();
    assert!(five.view(CENTRE).settled.is_empty());
}

#[test]
fn a_witness_of_both_rosters_that_is_shown_the_call_drops_its_objection_to_it() {
    // Witness 4 signed the snapshot that announces and heard the owner object. It was away
    // for the call, which the other three signed.
    let heard = || {
        let mut r = announcing(&ALL);
        r.wits[3].object(&objection(CENTRE, &owners())).unwrap();
        let call = r.round_of(CALL, &[0, 1, 2]);
        let seals = r.hand_over(add_five);
        (r.wits.remove(3), seals, call)
    };
    // Moved to the call without its signatures, it keeps the objection: the call shows the
    // announcement.
    let (mut w, seals, call) = heard();
    w.start(&start_message(CENTRE, &seals[..3], &[bare(call.clone())]), CALL).unwrap();
    assert_eq!((w.view(CENTRE).checked, w.view(CENTRE).objections), (Some(point(&call)), 1));
    assert_eq!(w.sign(&request(1, &[call.clone()]), CALL), Err(Refused::Withdrawn));
    // With them: "That witness passes the change, and drops every objection it holds to that
    // key for that site (10.5)."
    let (mut w, seals, call) = heard();
    w.start(&start_message(CENTRE, &seals[..3], &[call.clone()]), CALL).unwrap();
    assert_eq!((w.view(CENTRE).checked, w.view(CENTRE).objections), (Some(point(&call)), 0));
    assert_eq!(w.settled(CENTRE, "a.example"), Some((identity(&key("new")), DUE)));
    assert!(w.sign(&request(1, &[call]), CALL).is_ok());
}

#[test]
fn what_a_witnesss_own_signature_settled_ends_with_the_manifest() {
    // 10.5: "A witness that takes a new manifest serves no signature it made under the old
    // one, and forgets every count and everything that was settled for it." "What a witness's
    // own signature settled ends with the manifest. Only a last call that a quorum signed
    // crosses to the next roster (10.6)."
    let named = Some((identity(&key("new")), DUE));
    // Witnesses 3 and 4 signed the call, and no others: it is settled for each, and it is no
    // quorum's call.
    let mut r = announcing(&ALL);
    let call = r.round_of(CALL, &[2, 3]);
    assert_eq!(r.wits[3].settled(CENTRE, "a.example"), named);
    let seals = r.hand_over(add_five);
    let w = &mut r.wits[3];
    assert!(w.view(CENTRE).settled.is_empty());
    // Shown the call with the two signatures, it takes nothing over. 10.6: "Nothing a witness
    // settled by its own signature is taken over, by a new witness or by itself."
    w.start(&start_message(CENTRE, &seals, &[call.clone()]), CALL).unwrap();
    assert_eq!(w.view(CENTRE).checked, Some(point(&call)));
    assert!(w.view(CENTRE).settled.is_empty());
    // It has served nothing under this manifest. Rule 14 refuses its signature on the call,
    // and rule 11 the change. It takes the owner's objection again.
    assert_eq!(w.sign(&request(1, &[call.clone()]), CALL + 60), Err(Refused::CallNotCounted));
    r.centre.replace("a.example");
    assert_eq!(w.sign(&request(1, &[r.centre.draft(CALL + 60)]), CALL + 60), Err(Refused::KeyNotCounted));
    assert_eq!(w.object(&objection(CENTRE, &owners())), Ok(()));

    // All four signed the call: a quorum's. It crosses for a witness that is shown it with
    // their signatures, and for none that is not.
    let (mut r, seals) = called(&[0, 1, 2, 3]);
    let call = r.centre.last().clone();
    let w = &mut r.wits[3];
    assert_eq!((w.view(CENTRE).settled.len(), w.since(CENTRE, "a.example")), (0, None));
    w.start(&start_message(CENTRE, &seals[..3], &[]), CALL).unwrap();
    assert!(w.view(CENTRE).settled.is_empty());
    w.start(&start_message(CENTRE, &seals[..3], &[bare(call.clone())]), CALL).unwrap();
    assert!(w.view(CENTRE).settled.is_empty());
    w.start(&start_message(CENTRE, &seals[..3], &[call]), CALL).unwrap();
    assert_eq!(w.settled(CENTRE, "a.example"), named);
    assert_eq!(w.object(&objection(CENTRE, &owners())), Err(Refused::ObjectionSettled));
    // It has counted nothing under the new manifest, and passes the change.
    r.centre.replace("a.example");
    r.centre.publish(CALL + 60);
    assert!(r.wits[3].sign(&r.centre.ask_last(), CALL + 60).is_ok());
    assert!(r.wits[3].view(CENTRE).settled.is_empty());
}

#[test]
fn a_smaller_roster_finds_no_quorum_in_witnesses_that_were_too_few() {
    // `shrunk_roster` of the model. Five honest witnesses, four a quorum. An announcement is
    // served for its seven days.
    let world = World::new(&[1, 2, 3, 4, 5], 4, &[CENTRE]);
    let wits = (1..=5).map(|id| Wit::new(&world, id)).collect();
    let centre = Centre::new(CENTRE, &world);
    let mut r = Roster { world, wits, centre };
    let all = [0, 1, 2, 3, 4];
    r.centre.add("a.example");
    r.round_of(T0, &all);
    r.centre.announce("a.example", &key("new"), DUE);
    r.round_of(T1, &all);
    // Past its date three witnesses sign: a call, and no quorum.
    r.round_of(CALL, &[0, 1, 2]);
    assert!(r.wits[..3].iter().all(|w| w.settled(CENTRE, "a.example").is_some()));
    // The owner's objection reaches the other two, which stops the change under this roster.
    for w in &mut r.wits[3..] {
        w.object(&objection(CENTRE, &owners())).unwrap();
    }
    // The next manifest names four of the five, three a quorum: the three that signed, and
    // one that objects.
    let seals = r.hand_over(|m| {
        m.witnesses.pop();
        m.quorum = 3;
    });
    assert_eq!(seals.len(), 5);
    let shown = r.centre.chain.clone();
    for w in &mut r.wits[..4] {
        w.start(&start_message(CENTRE, &seals, &shown), CALL).unwrap();
        assert!(w.view(CENTRE).started && w.view(CENTRE).settled.is_empty());
    }
    // Ten seconds into it the centre makes the change. Nobody signs it: three signatures on a
    // call that were no quorum of five are none of four.
    r.centre.replace("a.example");
    r.centre.publish(CALL + 10);
    let (change, with_the_call) = (r.centre.ask_last(), r.centre.ask(2));
    for w in &mut r.wits[..3] {
        assert_eq!(w.sign(&change, CALL + 10), Err(Refused::KeyNotCounted));
    }
    assert_eq!(r.wits[3].sign(&with_the_call, CALL + 10), Err(Refused::KeyNotCounted));
    assert_eq!(r.wits[3].view(CENTRE).objections, 1);
}

#[test]
fn rule_14_compares_the_date_with_the_snapshots_time_whatever_the_witnesss_clock() {
    // 10.5, rule 14: "The time compared with the date is the snapshot's, whatever the
    // witness's clock says." The snapshot that announces is dated before the date. A day past
    // the date a witness gives its first signature on it under the new manifest, having
    // served nothing: it is no call, and settles nothing.
    let mut r = announcing(&ALL);
    let seals = r.hand_over(add_five);
    let last = r.centre.last().clone();
    let w = &mut r.wits[0];
    w.start(&start_message(CENTRE, &seals[1..], &[]), DUE).unwrap();
    assert!(w.sign(&request(1, &[last]), DUE + DAY).is_ok());
    assert!(w.view(CENTRE).settled.is_empty());
    assert_eq!(w.since(CENTRE, "a.example"), Some(DUE + DAY));
}

#[test]
fn a_call_met_as_a_missed_snapshot_settles_only_on_signatures_made_under_the_manifest_held() {
    // 10.5: "A last call that carries the signatures of a quorum of the witness's roster, made
    // under the manifest it holds, settles the announcement for a witness that is shown it".
    let mut r = announcing(&ALL);
    let seals = r.hand_over(add_five);
    let (old, new) = (r.world.manifests[0].hash(), r.world.hash());
    // Witness 4 starts under the second manifest and signs the newest snapshot again, an hour
    // before the date. It counts from then.
    let started = DUE - HOUR;
    let last = r.centre.last().clone();
    r.wits[3].start(&start_message(CENTRE, &seals[..3], &[]), started).unwrap();
    r.wits[3].sign(&request(1, &[last]), started).unwrap();
    assert_eq!(r.wits[3].since(CENTRE, "a.example"), Some(started));
    // The call, which it misses, and the change.
    let call = r.centre.publish(CALL);
    r.centre.replace("a.example");
    let change = r.centre.publish(CALL + 60);
    let by = |id: u16, manifest: &[u8; 64]| witness_signature(id, &witness_key(id), &call.snapshot, manifest);
    let asked = |signatures: Vec<WitnessSignature>| {
        let mut shown = call.clone();
        shown.witness_signatures = signatures;
        let mut w = Wit { id: 4, sk: witness_key(4), w: W::from_bytes(&r.wits[3].w.to_bytes()).unwrap() };
        w.sign(&request(1, &[shown, change.clone()]), CALL + 60).map(|_| ())
    };
    // The quorum of the second manifest is four of five. A quorum of the roster before, under
    // the manifest before, is no quorum here.
    assert_eq!(asked(vec![]), Err(Refused::KeyNotCounted));
    assert_eq!(asked(vec![by(1, &old), by(2, &old), by(3, &old)]), Err(Refused::KeyNotCounted));
    assert_eq!(asked(vec![by(1, &old), by(2, &old), by(3, &old), by(5, &old)]), Err(Refused::KeyNotCounted));
    assert_eq!(asked(vec![by(1, &new), by(2, &new), by(3, &new)]), Err(Refused::KeyNotCounted));
    assert_eq!(asked(vec![by(1, &new), by(2, &new), by(3, &new), by(5, &old)]), Err(Refused::KeyNotCounted));
    assert_eq!(asked(vec![by(1, &new), by(2, &new), by(3, &new), by(5, &new)]), Ok(()));
}

#[test]
fn a_snapshot_off_the_heads_history_is_no_base_and_no_call_whoever_signed_it() {
    // 10.6: the base is "the newest snapshot on the head's history that a quorum of the roster
    // before stands behind", and a call that is taken over "is the witness's own last snapshot,
    // or an ancestor of it".
    let mut r = announcing(&ALL);
    let second = r.centre.last().clone();
    // Two of four signed the third snapshot. Beside it, a second child of the second: dated
    // past the date, showing the announcement, with the signatures of three of the four.
    let third = r.round_of(T1 + HOUR, &[0, 1]);
    let mut beside = r.centre.draft_after(Some(&second.snapshot), CALL);
    let seals = r.hand_over(add_five);
    let old = r.world.manifests[0].hash();
    beside.witness_signatures = (1..=3).map(|id| witness_signature(id, &witness_key(id), &beside.snapshot, &old)).collect();
    assert_eq!((beside.snapshot.seq, beside.snapshot.prev), (3, third.snapshot.prev));
    let five = start_five(&r, &seals, &[second.clone(), third.clone(), beside.clone()], CALL).unwrap();
    let v = five.view(CENTRE);
    // It goes on from the third, and is moved to the second: the newest on that history with a
    // quorum behind it. Nothing is settled for it.
    assert_eq!((v.head, v.checked), (Some(point(&third)), Some(point(&second))));
    assert!(v.settled.is_empty());
}

#[test]
fn a_witness_that_is_moved_keeps_nothing_settled_but_what_the_roster_before_called() {
    // Witness 4 signed the call, and the announcement is settled for it. The others went on:
    // the centre gave the announcement another key, and after seven more days made a second
    // call, which the three signed. Witness 4 is moved to it.
    let mut r = announcing(&ALL);
    r.round(CALL);
    assert!(r.wits[3].settled(CENTRE, "a.example").is_some());
    let again = CALL + HOUR;
    r.centre.announce("a.example", &key("other"), again + WEEK);
    let fourth = bare(r.round_of(again, &[0, 1, 2]));
    let second_call = r.round_of(again + WEEK + 1, &[0, 1, 2]);
    let seals = r.hand_over(add_five);
    let now = again + WEEK + 1;
    // Shown without the signatures of the roster before, it is moved, and nothing is settled:
    // not the first call, whose announcement the base no longer shows, and not the second.
    let mut bare_start = Wit { id: 4, sk: witness_key(4), w: W::from_bytes(&r.wits[3].w.to_bytes()).unwrap() };
    bare_start.start(&start_message(CENTRE, &seals[..3], &[fourth.clone(), bare(second_call.clone())]), now).unwrap();
    assert_eq!(bare_start.view(CENTRE).checked, Some(point(&second_call)));
    assert!(bare_start.view(CENTRE).settled.is_empty());
    // With them, the second call is taken over.
    let w = &mut r.wits[3];
    w.start(&start_message(CENTRE, &seals[..3], &[fourth, second_call.clone()]), now).unwrap();
    assert_eq!(w.view(CENTRE).checked, Some(point(&second_call)));
    assert_eq!(w.view(CENTRE).settled, vec![(site_id("a.example"), identity(&key("other")), again + WEEK)]);
}

// ------------------------------------------------------------------ the head to go on from

#[test]
fn the_head_to_go_on_from_is_one_the_centre_signed() {
    let (r, seals) = alone();
    let (second, third) = (r.centre.chain[1].clone(), r.centre.chain[2].clone());
    let head = |snapshots: &[ShownSnapshot]| start_five(&r, &seals, snapshots, AT + HOUR).map(|w| w.view(CENTRE).head.map(|p| p.seq));
    // One seal names the third snapshot, and the centre signed it.
    assert_eq!(head(&[second.clone(), third.clone()]), Ok(Some(3)));
    // It is not shown to have. The third is then one witness's word, and the newest head the
    // centre signed, with a quorum of seals under it, is the second.
    assert_eq!(head(&[second.clone(), unsigned(third.clone())]), Ok(Some(2)));
    let mut forged = third.clone();
    forged.signature = Some(signed_by(&key("somebody else"), &forged.snapshot.signed_message()));
    assert_eq!(head(&[second.clone(), forged]), Ok(Some(2)));
    assert_eq!(head(&[second.clone()]), Ok(Some(2)));
    // The seal that names the third is then not counted. With two others it is no quorum.
    assert_eq!(start_five(&r, &seals[..3], &[second.clone(), unsigned(third.clone())], AT + HOUR).err(), Some(Refused::History));
    assert!(start_five(&r, &seals[..3], &[second, third], AT + HOUR).is_ok());
    // Witness 2, of both rosters, holds the second snapshot with the centre's signature. That
    // signature says nothing of the third.
    let (mut r, seals) = alone();
    let (second, third) = (r.centre.chain[1].clone(), r.centre.chain[2].clone());
    let w = &mut r.wits[1];
    assert_eq!(w.view(CENTRE).checked, Some(point(&second)));
    w.start(&start_message(CENTRE, &seals, &[unsigned(third)]), AT + HOUR).unwrap();
    assert_eq!(w.view(CENTRE).head, Some(point(&second)));
}

#[test]
fn a_witness_needs_no_showing_of_the_snapshot_it_holds() {
    // Witness 1 signed the third snapshot, and no other seal names it. It holds the snapshot,
    // with the centre's signature, and the others stopped at its parent.
    for snapshots in [vec![], vec![unsigned(alone().0.centre.chain[2].clone())]] {
        let (mut r, seals) = alone();
        let third = r.centre.chain[2].clone();
        let w = &mut r.wits[0];
        assert_eq!(w.start(&start_message(CENTRE, &seals[1..], &snapshots), AT + HOUR), Ok(()));
        assert_eq!(w.view(CENTRE).head, Some(point(&third)));
    }
    // The centre's key changes with the next manifest, and the one after keeps it. The signature
    // the witness holds is then under neither key it knows the centre by, and no seal but its
    // own would name its head. 10.6, item 2: "The witness's own head needs neither: this was
    // asked when the witness took it."
    let (mut r, _) = alone();
    let (second, third) = (r.centre.chain[1].clone(), r.centre.chain[2].clone());
    let second_key = key("centre 7, its second key");
    for _ in 0..2 {
        let msg = r.world.next(|m| m.centres[0].key = Bytes(public(&second_key)));
        r.wits[0].manifest(&msg).unwrap();
    }
    let new = r.world.hash();
    let sealed: Vec<Vec<u8>> = (2..=5).map(|id| seal_at(id, &second, &second, Vec::new(), &new)).collect();
    assert_eq!(r.wits[0].start(&start_message(CENTRE, &sealed, &[]), AT + HOUR), Ok(()));
    assert_eq!(r.wits[0].view(CENTRE).head, Some(point(&third)));
}

#[test]
fn a_witness_that_alone_signed_the_newest_snapshot_starts_again_after_the_centres_key_changed_twice() {
    // The last block of the model's `test_a_centre_changes_its_key_with_the_roster`. One witness
    // signs a snapshot the others miss. The centre's key changes with the manifest, twice, and
    // nothing is published between. After the second change no key that witness holds verifies
    // its head, and no seal but its own names it.
    let mut r = roster();
    r.centre.add("a.example");
    let first = r.round(NOW);
    let alone = r.round_of(AT, &[0]);
    assert_eq!(alone.witness_signatures.len(), 1);
    for name in ["centre 7, its second key", "centre 7, its third key"] {
        let next = key(name);
        let seals = r.hand_over(|m| m.centres[0].key = Bytes(public(&next)));
        r.centre.sk = next;
        assert_eq!(seals.len(), 4);
        let shown = r.centre.chain.clone();
        // The other three start on their own seals, where they stopped.
        for w in &mut r.wits[1..] {
            w.start(&start_message(CENTRE, &seals[1..], &shown), AT + HOUR).unwrap();
            assert_eq!(w.view(CENTRE).head, Some(point(&first)));
        }
        // The first is handed all four, and goes on from its own head.
        let w = &mut r.wits[0];
        assert_eq!(w.start(&start_message(CENTRE, &seals, &shown), AT + HOUR), Ok(()));
        let v = w.view(CENTRE);
        assert!(v.started);
        assert_eq!((v.head, v.checked), (Some(point(&alone)), Some(point(&alone))));
    }
    // The centre publishes under its third key, and all four sign.
    let third = r.centre.publish(AT + 2 * HOUR);
    let new = r.world.hash();
    assert!(verifies(&r.wits[0].sign(&r.centre.ask_last(), AT + 2 * HOUR).unwrap(), 1, &third.snapshot, &new));
    for w in &mut r.wits[1..] {
        let id = w.id;
        assert!(verifies(&w.sign(&r.centre.ask(1), AT + 2 * HOUR).unwrap(), id, &third.snapshot, &new));
    }
}

#[test]
fn the_witnesss_own_head_needs_no_showing_again() {
    // Witness 5 starts under the second manifest, bound to the third snapshot, which one seal
    // named and the centre was shown to have signed. It holds the second.
    let (mut r, seals) = alone();
    let (second, third) = (r.centre.chain[1].clone(), r.centre.chain[2].clone());
    let mut five = start_five(&r, &seals, &[second.clone(), third.clone()], AT + HOUR).unwrap();
    let v = five.view(CENTRE);
    assert_eq!((v.head, v.checked), (Some(point(&third)), Some(point(&second))));
    // The third manifest. Four of its roster stopped at the second snapshot.
    let msg = r.world.next(|_| {});
    five.manifest(&msg).unwrap();
    let new = r.world.hash();
    let sealed: Vec<Vec<u8>> = (1..=4).map(|id| seal_at(id, &second, &second, Vec::new(), &new)).collect();
    // The witness has only the hash of the head it is bound to. Without the snapshot it cannot
    // see that the seals lie under that head.
    let mut blind = Wit { id: 5, sk: witness_key(5), w: W::from_bytes(&five.w.to_bytes()).unwrap() };
    assert_eq!(blind.start(&start_message(CENTRE, &sealed, &[]), AT + HOUR), Err(Refused::History));
    // With it, the centre's signature on it is not asked again, and no seal need name it.
    assert_eq!(five.start(&start_message(CENTRE, &sealed, &[unsigned(third.clone())]), AT + HOUR), Ok(()));
    assert_eq!(five.view(CENTRE).head, Some(point(&third)));
    // A sealed head that is not its own is asked as before: witness 2 holds the second, and
    // one seal's word for the third starts it at the second.
    let (mut r, seals) = alone();
    let (second, third) = (r.centre.chain[1].clone(), r.centre.chain[2].clone());
    let w = &mut r.wits[1];
    w.start(&start_message(CENTRE, &seals, &[unsigned(third)]), AT + HOUR).unwrap();
    assert_eq!(w.view(CENTRE).head, Some(point(&second)));
}

#[test]
fn where_the_centres_signature_is_not_shown_d_seals_at_the_head_or_after_it_stand_in() {
    // Two seals name the third snapshot, and `d` is two.
    let (r, seals) = uneven();
    let (second, third) = (r.centre.chain[1].clone(), unsigned(r.centre.chain[2].clone()));
    let head = |r: &Roster, seals: &[Vec<u8>], snapshots: &[ShownSnapshot]| start_five(r, seals, snapshots, AT + 2 * HOUR).map(|w| w.view(CENTRE).head.map(|p| p.seq));
    assert_eq!(head(&r, &seals, &[second.clone(), third.clone()]), Ok(Some(3)));
    // One of the two, with the two that stopped at the second.
    assert_eq!(head(&r, &[seals[0].clone(), seals[2].clone(), seals[3].clone()], &[second, third]), Err(Refused::History));

    // "Or a snapshot that descends from it": witness 1 stopped at the fourth, witness 2 at the
    // third, and the centre's signature is shown on neither.
    let mut r = roster();
    r.centre.add("a.example");
    r.round(NOW);
    r.round(AT);
    r.round_of(AT + HOUR, &[0, 1]);
    r.round_of(AT + 2 * HOUR, &[0]);
    let seals = r.hand_over(add_five);
    let (second, third, fourth) = (r.centre.chain[1].clone(), unsigned(r.centre.chain[2].clone()), unsigned(r.centre.chain[3].clone()));
    assert_eq!(head(&r, &seals, &[second.clone(), third.clone(), fourth.clone()]), Ok(Some(3)));
    // The fourth is not shown, and the seal that names it is not seen to descend from the third.
    assert_eq!(head(&r, &seals, &[second.clone(), third.clone()]), Err(Refused::History));
    // The centre's signature on the fourth is shown.
    assert_eq!(head(&r, &seals, &[second, third, r.centre.chain[3].clone()]), Ok(Some(4)));
}

#[test]
fn the_head_is_signed_under_the_centres_key_of_the_manifest_held_or_of_the_one_before() {
    let mut r = roster();
    r.centre.add("a.example");
    r.round(NOW);
    r.round(AT);
    r.round_of(AT + HOUR, &[0]);
    let second_key = key("centre 7, its second key");
    let seals = r.hand_over(|m| {
        add_five(m);
        m.centres[0].key = Bytes(public(&second_key));
    });
    let (second, third) = (r.centre.chain[1].clone(), r.centre.chain[2].clone());
    let head = |third: ShownSnapshot| start_five(&r, &seals, &[second.clone(), third], AT + HOUR).map(|w| w.view(CENTRE).head.map(|p| p.seq));
    // Under the key the manifest before gives the centre.
    assert_eq!(head(third.clone()), Ok(Some(3)));
    // Signed again, under the key of the manifest held.
    let mut again = third.clone();
    again.signature = Some(signed_by(&second_key, &again.snapshot.signed_message()));
    assert_eq!(head(again), Ok(Some(3)));
    let mut forged = third;
    forged.signature = Some(signed_by(&key("somebody else"), &forged.snapshot.signed_message()));
    assert_eq!(head(forged), Ok(Some(2)));
}

#[test]
fn one_seal_off_the_history_stops_nobody_and_counts_for_nothing() {
    let (r, seals) = handed_over();
    let last = [r.centre.last().clone()];
    let new = r.world.hash();
    let k4 = witness_key(4);
    // Witness 4 names a head of its own making. "Such a seal is not counted, and the quorum is
    // found without it."
    let off = sealed(&k4, WitnessSeal { seq: 3, head: Bytes([9; 64]), ..open(&seals[3]) }, &new);
    let five = start_five(&r, &[seals[0].clone(), seals[1].clone(), seals[2].clone(), off.clone()], &last, AT).unwrap();
    let v = five.view(CENTRE);
    assert_eq!((v.head, v.checked), (Some(point(&last[0])), Some(point(&last[0]))));
    // With two others it is no quorum.
    assert_eq!(start_five(&r, &[seals[0].clone(), seals[1].clone(), off], &last, AT).err(), Some(Refused::History));

    // What it names as checked does not move the base: "a quorum of the counted seals".
    let (r, seals) = uneven();
    let (second, third) = (r.centre.chain[1].clone(), bare(r.centre.chain[2].clone()));
    let new = r.world.hash();
    let third_seal = seal_at(3, &third, &third, Vec::new(), &new);
    let checked = |second_seal: Vec<u8>| start_five(&r, &[seals[0].clone(), second_seal, third_seal.clone(), seals[3].clone()], &[second.clone(), third.clone()], AT + HOUR).unwrap().view(CENTRE).checked.map(|p| p.seq);
    assert_eq!(checked(seals[1].clone()), Some(3));
    assert_eq!(checked(sealed(&witness_key(2), WitnessSeal { seq: 4, head: Bytes([9; 64]), ..open(&seals[1]) }, &new)), Some(2));
}

#[test]
fn an_uncounted_seal_that_names_another_snapshot_the_centre_signed_under_a_number_of_the_history_stops_the_start() {
    let (r, seals) = handed_over();
    let (first, last) = (r.centre.chain[0].clone(), r.centre.last().clone());
    let new = r.world.hash();
    let honest = open(&seals[3]);
    let k4 = witness_key(4);
    let with = |seal: Vec<u8>, snapshots: &[ShownSnapshot]| {
        let mut five = Wit::late(&r.world, 5);
        let done = five.start(&start_message(CENTRE, &[seals[0].clone(), seals[1].clone(), seals[2].clone(), seal], snapshots), AT);
        (done, five)
    };
    // The centre signed a second snapshot under number 2, and witness 4 seals it.
    let mut twin = last.clone();
    twin.snapshot.time += 7;
    r.centre.resign(&mut twin);
    let fork = sealed(&k4, WitnessSeal { head: Bytes(twin.snapshot.hash()), ..honest.clone() }, &new);
    // Both are shown with the centre's signature: "Two snapshots under one number, both signed
    // by the centre, are proof that it keeps two histories (10.3), and nothing starts."
    let (done, mut five) = with(fork.clone(), &[last.clone(), twin.clone()]);
    assert_eq!(done, Err(Refused::Forked));
    // The witness holds neither of the two, and is not stopped (10.5): it keeps nothing.
    let v = five.view(CENTRE);
    assert!(!v.stopped && !v.started && v.checked.is_none());
    assert!(five.w.evidence(CENTRE).is_none());
    // Started without that seal, it signs.
    assert_eq!(five.start(&start_message(CENTRE, &seals[..3], &[last.clone()]), AT), Ok(()));
    assert!(five.sign(&request(1, &[last.clone()]), AT).is_ok());

    // The one on the history came without the centre's signature. Nothing starts.
    let (done, five) = with(fork.clone(), &[unsigned(last.clone()), twin.clone()]);
    assert_eq!(done, Err(Refused::Forked));
    assert!(!five.view(CENTRE).stopped && !five.view(CENTRE).started);
    // Or with a signature that is not the centre's. Three seals name it, and that makes it the
    // head.
    let mut not_the_centres = last.clone();
    not_the_centres.signature = Some(signed_by(&key("somebody else"), &last.snapshot.signed_message()));
    let (done, five) = with(fork.clone(), &[not_the_centres, twin.clone()]);
    assert_eq!(done, Err(Refused::Forked));
    assert!(!five.view(CENTRE).stopped && !five.view(CENTRE).started);
    // The other is not shown to be the centre's: the seal is one witness's word.
    let mut forged = twin.clone();
    forged.signature = Some(signed_by(&key("somebody else"), &forged.snapshot.signed_message()));
    for shown in [vec![last.clone(), unsigned(twin.clone())], vec![last.clone(), forged], vec![last.clone()]] {
        let (done, five) = with(fork.clone(), &shown);
        assert_eq!(done, Ok(()));
        assert_eq!(five.view(CENTRE).head, Some(point(&last)));
    }
    // The same of the snapshot a seal names as checked.
    let mut elsewhere = honest.clone();
    elsewhere.more.checked_hash = Bytes(twin.snapshot.hash());
    assert_eq!(with(sealed(&k4, elsewhere, &new), &[last.clone(), twin.clone()]).0, Err(Refused::Forked));

    // A number below the head: another first snapshot.
    let mut twin = first.clone();
    twin.snapshot.time += 7;
    r.centre.resign(&mut twin);
    let below = seal_at(4, &twin, &twin, Vec::new(), &new);
    assert_eq!(with(below.clone(), &[last.clone(), twin.clone()]).0, Err(Refused::Forked));
    assert_eq!(with(below.clone(), &[last.clone(), first, twin.clone()]).0, Err(Refused::Forked));
    assert_eq!(with(below, &[last.clone(), unsigned(twin)]).0, Ok(()));

    // A snapshot the centre signed that descends from the head is no second history. It is
    // the head: "One witness can seal anything the centre has signed."
    let child = r.centre.draft(AT + 5);
    let (done, five) = with(seal_at(4, &child, &last, Vec::new(), &new), &[last.clone(), child.clone()]);
    assert_eq!(done, Ok(()));
    assert_eq!(five.view(CENTRE).head, Some(point(&child)));
}

#[test]
fn two_heads_under_one_number_start_nothing() {
    // Six witnesses and a quorum of four, so `d` is two. Two snapshots under number 3. Two
    // witnesses sealed each, and two stopped at the second.
    let mut world = World::new(&[1, 2, 3, 4, 5, 6], 4, &[CENTRE]);
    let mut centre = Centre::new(CENTRE, &world);
    centre.add("a.example");
    centre.publish(NOW);
    let second = centre.publish(AT);
    let (a, b) = (centre.draft(AT + HOUR), centre.draft(AT + HOUR + 7));
    world.next(|_| {});
    let new = world.hash();
    let heads = [&a, &a, &b, &b, &second, &second];
    let seals: Vec<Vec<u8>> = (1..=6).zip(heads).map(|(id, head)| seal_at(id, head, &second, Vec::new(), &new)).collect();
    let start = |snapshots: &[ShownSnapshot]| {
        let mut w = Wit::late(&world, 1);
        let done = w.start(&start_message(CENTRE, &seals, snapshots), AT + HOUR);
        (done, w)
    };
    // The centre's signature is shown on neither, and `d` seals stand in for each.
    let (done, w) = start(&[second.clone(), unsigned(a.clone()), unsigned(b.clone())]);
    assert_eq!(done, Err(Refused::History));
    assert!(!w.view(CENTRE).started);
    // One of them is not shown. The seals that stopped at the second are not seen to lie
    // under it.
    for (shown, other) in [(&a, &b), (&b, &a)] {
        let (done, w) = start(&[second.clone(), unsigned(shown.clone())]);
        assert_eq!(done, Ok(()));
        assert_eq!(w.view(CENTRE).head, Some(point(shown)));
        // The centre is shown to have signed the one and not the other: the other is two
        // witnesses' word, and so is a head.
        let (done, _) = start(&[second.clone(), shown.clone(), unsigned(other.clone())]);
        assert_eq!(done, Err(Refused::History));
    }
    // The centre is shown to have signed both. Nothing starts, and the witness, which holds
    // neither, is not stopped.
    let (done, w) = start(&[second.clone(), a.clone(), b.clone()]);
    assert_eq!(done, Err(Refused::History));
    assert!(!w.view(CENTRE).stopped && !w.view(CENTRE).started);
}

// ------------------------------------------------------------------ started more than once

#[test]
fn a_snapshot_a_witness_caught_up_to_is_its_own_at_a_later_start() {
    let (mut r, seals) = handed_over();
    let second = r.centre.last().clone();
    let (old, new) = (r.world.manifests[0].hash(), r.world.hash());
    let mut five = start_five(&r, &seals[..3], &[second.clone()], AT).unwrap();
    assert_eq!((five.view(CENTRE).checked, five.view(CENTRE).centre_signature), (Some(point(&second)), false));
    // Four of the new roster sign a third snapshot without it, and it catches up.
    let mut third = r.centre.publish(AT + HOUR);
    third.witness_signatures = (1..=4).map(|id| witness_signature(id, &witness_key(id), &third.snapshot, &new)).collect();
    five.catch_up(&request(2, &[third.clone()]), AT + HOUR).unwrap();
    assert_eq!((five.view(CENTRE).checked, five.view(CENTRE).signed_here), (Some(point(&third)), false));
    // A later `WitnessStart` shows a fourth snapshot. A witness of the old roster sealed it,
    // and two signed it under the manifest before.
    let mut fourth = r.centre.publish(AT + 2 * HOUR);
    fourth.witness_signatures = [1, 2].iter().map(|id| witness_signature(*id, &witness_key(*id), &fourth.snapshot, &old)).collect();
    let later = [seals[0].clone(), seals[1].clone(), seals[2].clone(), seal_at(4, &fourth, &second, Vec::new(), &new)];
    five.start(&start_message(CENTRE, &later, &[third.clone(), fourth.clone()]), AT + 2 * HOUR).unwrap();
    // 10.6: "A witness that holds a last snapshot for the centre compares identity keys with
    // it, as always: one it signed, one it caught up to, or one it took on an earlier
    // roster's word."
    let v = five.view(CENTRE);
    assert_eq!((v.head, v.checked), (Some(point(&fourth)), Some(point(&third))));
}

#[test]
fn a_snapshot_taken_on_an_earlier_rosters_word_gives_way_to_a_newer_base() {
    let (mut r, seals) = handed_over();
    let second = r.centre.last().clone();
    let mut five = start_five(&r, &seals[..3], &[second.clone()], AT).unwrap();
    // The third manifest comes before the witness has signed anything. Four of its roster
    // had signed a third snapshot, and seal it.
    let third = r.centre.publish(AT + HOUR);
    let msg = r.world.next(|_| {});
    five.manifest(&msg).unwrap();
    let new = r.world.hash();
    let sealed: Vec<Vec<u8>> = (1..=4).map(|id| seal_at(id, &third, &third, Vec::new(), &new)).collect();
    // Its own seal named the head it was bound to, and the snapshot it took.
    assert_eq!(open(&five.seal(CENTRE).unwrap()).more.checked_seq, 2);
    five.start(&start_message(CENTRE, &sealed, &[third.clone()]), AT + HOUR).unwrap();
    // 10.6: "A witness whose own last snapshot for the centre is the base, or newer, compares
    // identity keys with its own". Its own is older, and it is moved.
    let v = five.view(CENTRE);
    assert_eq!((v.head, v.checked), (Some(point(&third)), Some(point(&third))));
    assert!(five.sign(&request(1, &[third]), AT + HOUR).is_ok());
}

/// The two snapshots of `announcing`, and a third, dated 400 seconds past the date, in which
/// the announced key takes over. Witnesses 1, 2 and 3 signed it. Then the second manifest.
fn changed() -> (Roster, Vec<Vec<u8>>) {
    let mut r = announcing(&ALL);
    r.centre.replace("a.example");
    r.round_of(DUE + 400, &[0, 1, 2]);
    let seals = r.hand_over(add_five);
    (r, seals)
}

#[test]
fn a_witness_that_has_signed_nothing_is_started_again_from_a_newer_base() {
    let (r, seals) = changed();
    let (second, third) = (r.centre.chain[1].clone(), r.centre.chain[2].clone());
    let three = [seals[0].clone(), seals[1].clone(), seals[3].clone()];
    let now = DUE + 500;
    // Somebody reaches the new witness first, with the witness signatures cut off the
    // snapshots, and two seals that name the third as checked: it starts from the registry
    // before a lawful change of key.
    let mut five = start_five(&r, &three, &[second.clone(), bare(third.clone())], now).unwrap();
    let v = five.view(CENTRE);
    assert_eq!((v.head, v.checked), (Some(point(&third)), Some(point(&second))));
    assert_eq!(five.since(CENTRE, "a.example"), None);
    assert_eq!(five.sign(&request(1, &[third.clone()]), now), Err(Refused::KeyNotCounted));
    // The centre's `WitnessStart` comes after, with the signatures the roster before made.
    // 10.6, "Started more than once": "It moves on and never back".
    assert_eq!(five.start(&start_message(CENTRE, &three, &[second.clone(), third.clone()]), now + 60), Ok(()));
    let v = five.view(CENTRE);
    assert_eq!((v.head, v.checked), (Some(point(&third)), Some(point(&third))));
    assert!(!v.centre_signature && v.notices.is_empty());
    assert_eq!(five.start(&start_message(CENTRE, &three, &[second.clone(), bare(third.clone())]), now + 120), Ok(()));
    assert_eq!(five.view(CENTRE).checked, Some(point(&third)));
    five.restart();
    assert!(five.sign(&request(1, &[third.clone()]), now + 120).is_ok());
    // "Once it has signed for the centre under its manifest, a `WitnessStart` changes nothing."
    assert_eq!(five.start(&start_message(CENTRE, &three, &[second, third]), now + 180), Err(Refused::AlreadyStarted));
}

#[test]
fn a_later_start_moves_the_head_on_and_never_back() {
    let (r, seals) = alone();
    let (second, third) = (r.centre.chain[1].clone(), r.centre.chain[2].clone());
    // The seals of the three that stopped at the second snapshot.
    let mut five = start_five(&r, &seals[1..], &[second.clone()], AT + HOUR).unwrap();
    assert_eq!(five.view(CENTRE).head, Some(point(&second)));
    // All four, and the third with the centre's signature.
    five.start(&start_message(CENTRE, &seals, &[second.clone(), third.clone()]), AT + HOUR).unwrap();
    let v = five.view(CENTRE);
    assert_eq!((v.head, v.checked), (Some(point(&third)), Some(point(&second))));
    // The first message again. Its head is behind the one the witness goes on from.
    assert_eq!(five.start(&start_message(CENTRE, &seals[1..], &[second.clone()]), AT + HOUR), Err(Refused::History));
    assert_eq!(five.view(CENTRE).head, Some(point(&third)));
    // Rule 4 is of that head.
    let other = r.centre.draft_after(Some(&second.snapshot), AT + HOUR + 5);
    assert_eq!(five.sign(&request(1, &[other]), AT + HOUR + 5), Err(Refused::Descent));
    assert!(five.sign(&request(1, &[third.clone()]), AT + HOUR).is_ok());
    // It has signed, and a `WitnessStart` changes nothing.
    assert_eq!(five.start(&start_message(CENTRE, &seals, &[second, third]), AT + HOUR), Err(Refused::AlreadyStarted));
}

#[test]
fn a_new_witness_takes_no_registry_that_shows_more_than_32767_announcements() {
    let mut r = roster();
    r.centre.add("a.example");
    let first = r.centre.publish(NOW);
    crowd(&mut r.centre, 32_768, AT + WEEK);
    let over = r.centre.draft(AT);
    r.centre.sites.pop_last();
    let within = r.centre.draft(AT);
    // The snapshot after the crowded one shows one announcement fewer.
    let after = r.centre.draft_after(Some(&over.snapshot), AT + 1);
    r.world.next(add_five);
    let new = r.world.hash();
    let start = |head: &ShownSnapshot, checked: &ShownSnapshot| {
        let seals = [seal_at(1, head, checked, Vec::new(), &new), seal_at(2, head, checked, Vec::new(), &new), seal_at(3, head, checked, Vec::new(), &new)];
        let mut shown = vec![first.clone(), checked.clone(), head.clone()];
        shown.dedup();
        start_five(&r, &seals, &shown, AT)
    };
    // The base, "with its leaves, which MUST pass rule 9 of 10.5 and the bound".
    assert_eq!(start(&over, &over).err(), Some(Refused::Announced));
    // And where the head is a later snapshot, whose registry is within the bound.
    assert_eq!(start(&after, &over).err(), Some(Refused::Announced));
    let mut five = start(&within, &within).unwrap();
    assert_eq!(five.view(CENTRE).checked, Some(point(&within)));
    assert!(five.view(CENTRE).notices.is_empty());
    assert!(five.sign(&request(1, &[within]), AT).is_ok());
    assert_eq!(five.view(CENTRE).notices.len(), 32_767);
}

// ------------------------------------------------------------------ the centre in the new manifest

#[test]
fn a_centre_changes_its_key_with_the_roster() {
    let mut r = roster();
    r.centre.add("a.example");
    r.round(NOW);
    r.round(AT);
    let second_key = key("centre 7, its second key");
    let seals = r.hand_over(|m| {
        add_five(m);
        m.centres[0].key = Bytes(public(&second_key));
    });
    let last = r.centre.last().clone();
    let new = r.world.hash();
    let mut five = start_five(&r, &seals[..3], &[last.clone()], AT).unwrap();
    r.wits[0].start(&start_message(CENTRE, &seals[1..], &[]), AT).unwrap();
    // Rule 3 is of the key the manifest held gives the centre. The newest snapshot carries
    // the signature of the key before.
    assert_eq!(r.wits[0].sign(&request(1, &[last.clone()]), AT), Err(Refused::CentreSignature));
    assert_eq!(five.sign(&request(1, &[last.clone()]), AT), Err(Refused::CentreSignature));
    let old_key = std::mem::replace(&mut r.centre.sk, second_key);
    // Signed again by the new key, it is signed by both witnesses.
    let mut again = last.clone();
    r.centre.resign(&mut again);
    assert_ne!(again.signature, last.signature);
    assert!(verifies(&r.wits[0].sign(&request(1, &[again.clone()]), AT).unwrap(), 1, &last.snapshot, &new));
    assert!(verifies(&five.sign(&request(1, &[again]), AT).unwrap(), 5, &last.snapshot, &new));
    assert!(!r.wits[0].view(CENTRE).stopped);
    // The next snapshot under the key before, and under the new key.
    let mut next = r.centre.draft(AT + HOUR);
    next.signature = Some(signed_by(&old_key, &next.snapshot.signed_message()));
    assert_eq!(r.wits[0].sign(&request(1, &[next.clone()]), AT + HOUR), Err(Refused::CentreSignature));
    assert_eq!(five.sign(&request(1, &[next]), AT + HOUR), Err(Refused::CentreSignature));
    r.centre.publish(AT + HOUR);
    assert!(r.wits[0].sign(&r.centre.ask_last(), AT + HOUR).is_ok());
    assert!(five.sign(&r.centre.ask_last(), AT + HOUR).is_ok());
}

#[test]
fn a_witness_that_stopped_stays_stopped_under_the_next_manifest() {
    let mut r = roster();
    r.centre.add("a.example");
    r.round(NOW);
    let last = r.centre.last().clone();
    let mut second = last.clone();
    second.snapshot.time += 7;
    r.centre.resign(&mut second);
    assert_eq!(r.wits[0].sign(&request(1, &[second]), NOW), Err(Refused::TwoHistories));
    // 10.5: it "signs nothing more for that centre, under the manifest it holds or any later
    // one", whatever snapshot key the centre is then given.
    let second_key = key("centre 7, its second key");
    let seals = r.hand_over(|m| {
        add_five(m);
        m.centres[0].key = Bytes(public(&second_key));
    });
    let w = &mut r.wits[0];
    assert!(w.view(CENTRE).stopped && w.w.evidence(CENTRE).is_some());
    // "It goes on ... sealing where it stopped", and it is started as the others are.
    assert_eq!(seals.len(), 4);
    assert_eq!(open(&seals[0]).seq, 1);
    w.start(&start_message(CENTRE, &seals, &[last.clone()]), AT).unwrap();
    assert!(w.view(CENTRE).stopped);
    let mut again = last;
    again.signature = Some(signed_by(&second_key, &again.snapshot.signed_message()));
    assert_eq!(w.sign(&request(1, &[again]), AT), Err(Refused::Stopped));
}

#[test]
fn a_suspended_centre_is_started_and_is_not_signed_for() {
    let mut r = roster();
    r.centre.add("a.example");
    r.round(NOW);
    let seals = r.hand_over(|m| {
        add_five(m);
        m.centres[0].status = 2;
    });
    // 10.6: "A witness starts every centre its manifest names, a suspended one too."
    r.wits[0].start(&start_message(CENTRE, &seals[1..], &[]), NOW).unwrap();
    assert!(r.wits[0].view(CENTRE).started);
    r.centre.publish(AT);
    assert_eq!(r.wits[0].sign(&r.centre.ask_last(), AT), Err(Refused::CentreNotActive));
    // It seals for it at the next manifest, which makes the centre active again.
    let third = r.world.next(|m| m.centres[0].status = 1);
    assert_eq!(r.wits[0].manifest(&third), Ok(vec![CENTRE]));
    assert_eq!(open(&r.wits[0].seal(CENTRE).unwrap()).seq, 1);
}
