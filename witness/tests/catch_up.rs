//! Section 10.5, "Catching up": a witness that was away takes, as the last of its history, a
//! snapshot that a quorum of its own roster signed, at its operator's word. And 10.6, "Starting
//! late": a witness that has not started a centre starts it so.

#![allow(unknown_lints, clippy::cloned_ref_to_slice_refs)]

mod common;

use common::*;
use minicrypt_core::layer5::*;
use minicrypt_core::wire::Bytes;
use minicrypt_witness::Refused;

const T0: u64 = NOW - 9 * DAY;
const T1: u64 = T0 + HOUR;
const T2: u64 = T0 + 2 * HOUR;
const DUE: u64 = T0 + WEEK + DAY;

/// Three snapshots. All four witnesses signed the first, which announces a new key for a
/// site. Witness 4 was away for the second and the third.
fn away() -> Roster {
    let mut r = roster();
    r.centre.add("a.example");
    r.centre.add("b.example");
    r.centre.announce("a.example", &key("new"), DUE);
    r.round(T0);
    r.round_of(T1, &[0, 1, 2]);
    r.round_of(T2, &[0, 1, 2]);
    r
}

/// A snapshot signed by the centre and by these witnesses under the first manifest.
fn countersigned(r: &Roster, mut shown: ShownSnapshot, who: &[u16]) -> ShownSnapshot {
    r.centre.resign(&mut shown);
    shown.witness_signatures = who.iter().map(|id| witness_signature(*id, &witness_key(*id), &shown.snapshot, &r.world.hash())).collect();
    shown
}

#[test]
fn a_witness_that_was_away_takes_a_snapshot_a_quorum_of_its_roster_signed() {
    let mut r = away();
    let (first, third) = (r.centre.chain[0].clone(), r.centre.chain[2].clone());
    let now = T2 + 2 * DAY;
    let w = &mut r.wits[3];
    assert_eq!(w.since(CENTRE, "a.example"), Some(T0));
    assert!(w.served(CENTRE).is_some());
    assert_eq!(w.catch_up(&r.centre.ask_catch_up(1), now), Ok(()));
    let v = w.view(CENTRE);
    // It is the last of its history, and it has not signed it.
    assert_eq!((v.signed, v.head, v.checked), (Some(point(&first)), Some(point(&third)), Some(point(&third))));
    assert!(v.centre_signature && !v.own_signature);
    // "It has signed nothing of what it now holds: it serves nothing for that centre until it
    // signs, and it counts from that signature."
    assert!(v.notices.is_empty());
    assert_eq!(w.w.snapshot(CENTRE), None);
    assert_eq!(w.w.site(CENTRE, &site_id("a.example")), None);
    // A snapshot it already holds is not taken again.
    assert_eq!(w.catch_up(&r.centre.ask_catch_up(1), now + HOUR), Err(Refused::Descent));
    // Asked to sign it, it serves it, and counts from then.
    assert!(w.sign(&request(1, &[third.clone()]), now + HOUR).is_ok());
    assert_eq!(w.served(CENTRE).map(|s| s.snapshot), Some(third.snapshot.clone()));
    assert_eq!(w.view(CENTRE).notices, vec![(site_id("a.example"), identity(&key("new")), DUE, now + HOUR)]);
    // The witness signs what comes next, checked against the registry it took.
    r.centre.publish(now + HOUR);
    assert!(r.wits[3].sign(&r.centre.ask_last(), now + HOUR).is_ok());
}

#[test]
fn a_catch_up_drops_an_objection_its_registry_no_longer_shows_and_keeps_one_it_shows() {
    let mut r = away();
    let heard = withdrawal(&site_key("a.example"), site_id("a.example"), identity(&key("new")), DUE);
    r.wits[3].object(&objection(CENTRE, &heard)).unwrap();
    // The third snapshot still shows the announcement.
    r.wits[3].catch_up(&r.centre.ask_catch_up(1), T2).unwrap();
    assert_eq!(r.wits[3].view(CENTRE).objections, 1);
    // 10.7: "A witness that catches up, or is moved at a start, keeps an objection only if the
    // registry it lands on shows the announcement."
    r.centre.drop_announcement("a.example");
    r.round_of(T2 + HOUR, &[0, 1, 2]);
    r.wits[3].catch_up(&r.centre.ask_catch_up(3), T2 + HOUR).unwrap();
    assert_eq!(r.wits[3].view(CENTRE).objections, 0);
}

#[test]
fn a_catch_up_keeps_an_objection_only_under_the_key_that_signed_it() {
    // 10.7: an objection is to an announcement "that the registry it holds shows, under the key
    // that signed the objection".
    let mut r = away();
    let heard = withdrawal(&site_key("a.example"), site_id("a.example"), identity(&key("new")), DUE);
    r.wits[3].object(&objection(CENTRE, &heard)).unwrap();
    // A quorum signed a registry that shows the same announcement for the site, now under
    // another key. The witness has not checked what happened in between.
    r.centre.site("a.example").identity_hash = Bytes(identity(&key("another owner")));
    let (second, third) = (r.centre.chain[1].clone(), r.centre.chain[2].clone());
    let landed = countersigned(&r, r.centre.draft(T2 + HOUR), &[1, 2, 3]);
    r.wits[3].catch_up(&request(2, &[second, third, landed.clone()]), T2 + HOUR).unwrap();
    assert_eq!(r.wits[3].view(CENTRE).objections, 0);
    assert_eq!(r.wits[3].objection(CENTRE, "a.example"), None);
    // The objection is spent: the witness signs the registry it landed on.
    assert!(r.wits[3].sign(&request(1, &[landed]), T2 + HOUR).is_ok());
}

#[test]
fn a_catch_up_to_a_registry_that_shows_more_than_32767_announcements_is_refused() {
    let mut r = away();
    let (second, third) = (r.centre.chain[1].clone(), r.centre.chain[2].clone());
    crowd(&mut r.centre, 32_768, T2 + HOUR + WEEK);
    let over = countersigned(&r, r.centre.draft(T2 + HOUR), &[1, 2, 3]);
    assert_eq!(r.wits[3].catch_up(&request(2, &[second.clone(), third.clone(), over]), T2 + HOUR), Err(Refused::Announced));
    r.centre.sites.pop_last();
    let within = countersigned(&r, r.centre.draft(T2 + HOUR), &[1, 2, 3]);
    assert_eq!(r.wits[3].catch_up(&request(2, &[second, third, within.clone()]), T2 + HOUR), Ok(()));
    assert_eq!(r.wits[3].view(CENTRE).checked, Some(point(&within)));
    assert!(r.wits[3].sign(&request(1, &[within]), T2 + HOUR).is_ok());
    assert_eq!(r.wits[3].view(CENTRE).notices.len(), 32_767);
}

// 10.5, "Signing again": "The snapshot may be one it signed, one it caught up to, or one it
// took on the old roster's word (10.6), and it may be days old."
#[test]
fn a_snapshot_a_witness_caught_up_to_is_signed_when_it_is_asked_for() {
    let mut r = away();
    let (second, third) = (r.centre.chain[1].clone(), r.centre.chain[2].clone());
    let w = &mut r.wits[3];
    w.catch_up(&r.centre.ask_catch_up(1), T2).unwrap();
    // Rule 4 applies: the snapshot before it is not signed.
    assert_eq!(w.sign(&request(1, &[second]), T1), Err(Refused::Descent));
    // Rule 5 does not: it is three days old.
    let signature = w.sign(&request(1, &[third.clone()]), T2 + 3 * DAY).unwrap();
    assert!(verifies(&signature, 4, &third.snapshot, &r.world.hash()));
    let v = w.view(CENTRE);
    assert_eq!((v.signed, v.head, v.checked), (Some(point(&third)), Some(point(&third)), Some(point(&third))));
    assert!(v.own_signature && v.signed_here);
    // "It counts from that signature", and not from when it caught up.
    assert_eq!(w.since(CENTRE, "a.example"), Some(T2 + 3 * DAY));
}

#[test]
fn a_change_of_key_after_a_catch_up_waits_seven_days_from_the_witnesss_next_signature() {
    let mut r = away();
    let third = r.centre.chain[2].clone();
    let caught_up_at = T2 + 2 * DAY;
    r.wits[3].catch_up(&r.centre.ask_catch_up(1), caught_up_at).unwrap();
    r.centre.replace("a.example");
    r.centre.publish(DUE);
    let ask = r.centre.ask_last();
    // The witnesses that stayed have counted seven days.
    assert!(r.wits[0].sign(&ask, DUE).is_ok());
    // "A witness that catches up forgets what it was counting for that centre". It has signed
    // nothing since, and counts nothing.
    assert_eq!(r.wits[3].sign(&ask, DUE), Err(Refused::KeyNotCounted));
    // It signs what it caught up to, and counts from there: seven days from that signature.
    assert!(r.wits[3].sign(&request(1, &[third]), DUE).is_ok());
    assert_eq!(r.wits[3].since(CENTRE, "a.example"), Some(DUE));
    assert_eq!(r.wits[3].sign(&ask, DUE + 300), Err(Refused::KeyNotCounted));
    // Rule 5 keeps this snapshot from ever being signed by witness 4: by the time it has
    // counted seven days the snapshot is more than 300 seconds old.
    assert_eq!(r.wits[3].sign(&ask, DUE + WEEK), Err(Refused::Clock));
}

#[test]
fn after_a_change_of_roster_a_catch_up_counts_signatures_under_the_manifest_held_and_no_other() {
    let mut r = roster();
    r.centre.add("a.example");
    r.round(T0);
    let seals = r.hand_over(add_five);
    let (old, new) = (r.world.manifests[0].hash(), r.world.hash());
    r.wits[3].start(&start_message(CENTRE, &seals, &[]), T0 + 60).unwrap();
    r.centre.publish(T1);
    r.centre.publish(T2);
    let (second, third) = (r.centre.chain[1].clone(), r.centre.chain[2].clone());
    // Four of the five witnesses of the manifest held, which is its quorum.
    let signed_under = |manifest: &[u8; 64]| {
        let mut last = third.clone();
        last.witness_signatures = [1, 2, 3, 5].iter().map(|id| witness_signature(*id, &witness_key(*id), &third.snapshot, manifest)).collect();
        request(2, &[second.clone(), last])
    };
    // 10.3: "A signature made under any other manifest MUST NOT be counted." The witness
    // holds the manifest before, and that is another.
    assert_eq!(r.wits[3].catch_up(&signed_under(&old), T2), Err(Refused::Quorum));
    assert_eq!(r.wits[3].catch_up(&signed_under(&new), T2), Ok(()));
}

#[test]
fn a_catch_up_needs_a_quorum_of_the_witnesss_own_roster_under_the_manifest_held() {
    let r = away();
    let (second, third) = (r.centre.chain[1].clone(), r.centre.chain[2].clone());
    let held = r.world.hash();
    let try_with = |signatures: Vec<WitnessSignature>| {
        let mut w = Wit::new(&r.world, 4);
        w.sign(&request(1, &r.centre.chain[..1]), T0).unwrap();
        let mut last = third.clone();
        last.witness_signatures = signatures;
        w.catch_up(&request(2, &[second.clone(), last]), T2)
    };
    let by = |id: u16| witness_signature(id, &witness_key(id), &third.snapshot, &held);
    assert_eq!(try_with(vec![]), Err(Refused::Quorum));
    assert_eq!(try_with(vec![by(1), by(2)]), Err(Refused::Quorum));
    assert_eq!(try_with(vec![by(1), by(2), by(3)]), Ok(()));
    // The witness's own signature is one of its roster's.
    assert_eq!(try_with(vec![by(1), by(2), by(4)]), Ok(()));
    // A key the manifest does not name.
    assert_eq!(try_with(vec![by(1), by(2), by(5)]), Err(Refused::Quorum));
    // A signature under a witness's number made by another's key.
    assert_eq!(try_with(vec![by(1), by(2), witness_signature(3, &witness_key(2), &third.snapshot, &held)]), Err(Refused::Quorum));
    // 10.3: "A signature made under any other manifest MUST NOT be counted."
    assert_eq!(try_with(vec![by(1), by(2), witness_signature(3, &witness_key(3), &third.snapshot, &[7; 64])]), Err(Refused::Quorum));
    // A signature on another snapshot.
    assert_eq!(try_with(vec![by(1), by(2), witness_signature(3, &witness_key(3), &second.snapshot, &held)]), Err(Refused::Quorum));
    // The centre's signature under a witness's number.
    assert_eq!(try_with(vec![by(1), by(2), WitnessSignature { witness_id: 3, signature: third.signature.clone().unwrap() }]), Err(Refused::Quorum));
}

#[test]
fn a_catch_up_descends_from_the_last_snapshot_of_the_witnesss_history() {
    let mut r = away();
    let chain = r.centre.chain.clone();
    let w = &mut r.wits[3];
    // The newest alone does not show its descent.
    assert_eq!(w.catch_up(&request(2, &chain[2..]), T2), Err(Refused::Descent));
    // Nor with a snapshot before it that is not its parent.
    let stray = r.centre.draft_after(Some(&chain[0].snapshot), T1 + 5);
    assert_eq!(w.catch_up(&request(2, &[stray, chain[2].clone()]), T2), Err(Refused::Descent));
    // A snapshot the witness already holds, or an older one.
    let first = countersigned(&r, chain[0].clone(), &[1, 2, 3]);
    assert_eq!(r.wits[3].catch_up(&request(2, &[first]), T2), Err(Refused::Descent));
    assert_eq!(r.wits[3].catch_up(&request(2, &chain[1..]), T2), Ok(()));
    assert_eq!(r.wits[3].catch_up(&request(2, &chain[1..2]), T2), Err(Refused::Descent));
}

#[test]
fn a_catch_up_is_held_to_rules_1_2_and_3() {
    let mut r = away();
    let chain = r.centre.chain.clone();
    // Rule 3: the centre's signature on it verifies.
    let mut forged = chain[2].clone();
    forged.signature = Some(signed_by(&key("somebody else"), &forged.snapshot.signed_message()));
    assert_eq!(r.wits[3].catch_up(&request(2, &[chain[1].clone(), forged]), T2), Err(Refused::CentreSignature));
    // Rule 2, which a witness "MAY also apply": it names a manifest the witness does not hold,
    // or the number it holds with another hash.
    let mut newer = chain[2].clone();
    newer.snapshot.manifest_version = 2;
    let newer = countersigned(&r, newer, &[1, 2, 3]);
    assert_eq!(r.wits[3].catch_up(&request(2, &[chain[1].clone(), newer]), T2), Err(Refused::ManifestNamed));
    let mut another = chain[2].clone();
    another.snapshot.manifest_hash = Bytes([5; 64]);
    let another = countersigned(&r, another, &[1, 2, 3]);
    assert_eq!(r.wits[3].catch_up(&request(2, &[chain[1].clone(), another]), T2), Err(Refused::ManifestNamed));
    // Rule 1: a centre the manifest does not name, and a key it does not name.
    let mut other = chain[2].clone();
    other.snapshot.centre_id = 8;
    let other = countersigned(&r, other, &[1, 2, 3]);
    assert_eq!(r.wits[3].catch_up(&request(2, &[chain[1].clone(), other]), T2), Err(Refused::CentreNotActive));
    let mut outsider = Wit::new(&r.world, 5);
    assert_eq!(outsider.catch_up(&request(2, &chain[1..]), T2), Err(Refused::NotAWitness));
    assert_eq!(r.wits[3].catch_up(&request(2, &chain[1..]), T2), Ok(()));
    // The policy table it names is nothing to a witness (10.3).
    let mut r = away();
    let mut table = chain[2].clone();
    table.snapshot.policy_version = 9;
    table.snapshot.policy_hash = Bytes([9; 64]);
    let table = countersigned(&r, table, &[1, 2, 3]);
    assert_eq!(r.wits[3].catch_up(&request(2, &[chain[1].clone(), table]), T2), Ok(()));
}

#[test]
fn a_catch_up_is_taken_only_for_a_centre_that_is_active() {
    // A quorum signs only for an active centre (rule 1), and a catch-up is taken on a quorum's
    // signatures.
    let mut r = roster();
    r.centre.add("a.example");
    r.round(T0);
    let seals = r.hand_over(|m| m.centres[0].status = 2);
    r.wits[3].start(&start_message(CENTRE, &seals, &[]), T0).unwrap();
    let second = countersigned(&r, r.centre.draft(T1), &[1, 2, 3]);
    assert_eq!(r.wits[3].catch_up(&request(2, &[second.clone()]), T1), Err(Refused::CentreNotActive));
    assert_eq!(r.wits[3].view(CENTRE).checked.map(|p| p.seq), Some(1));
    // The same under a manifest in which it is active.
    let mut r = roster();
    r.centre.add("a.example");
    r.round(T0);
    let seals = r.hand_over(|_| {});
    r.wits[3].start(&start_message(CENTRE, &seals, &[]), T0).unwrap();
    let second = countersigned(&r, r.centre.draft(T1), &[1, 2, 3]);
    assert_eq!(r.wits[3].catch_up(&request(2, &[second]), T1), Ok(()));
}

#[test]
fn a_catch_up_is_not_held_to_rule_5_and_is_not_taken_from_the_future() {
    let r = away();
    let ask = r.centre.ask_catch_up(1);
    let try_at = |now: u64| {
        let mut w = Wit::new(&r.world, 4);
        w.sign(&request(1, &r.centre.chain[..1]), T0).unwrap();
        w.catch_up(&ask, now)
    };
    assert_eq!(try_at(T2 - 301), Err(Refused::StepAhead));
    assert_eq!(try_at(T2 - 300), Ok(()));
    assert_eq!(try_at(T2 + 30 * DAY), Ok(()));
}

#[test]
fn the_leaves_of_a_catch_up_pass_rule_9() {
    let mut r = away();
    let chain = r.centre.chain.clone();
    let mut wrong_root = chain[2].clone();
    wrong_root.snapshot.root = Bytes([3; 64]);
    let wrong_root = countersigned(&r, wrong_root, &[1, 2, 3]);
    assert_eq!(r.wits[3].catch_up(&request(2, &[chain[1].clone(), wrong_root]), T2), Err(Refused::Leaves));
    let mut wrong_count = chain[2].clone();
    wrong_count.snapshot.n += 1;
    let wrong_count = countersigned(&r, wrong_count, &[1, 2, 3]);
    assert_eq!(r.wits[3].catch_up(&request(2, &[chain[1].clone(), wrong_count]), T2), Err(Refused::Leaves));
    // The snapshots between need no leaves: nothing between is checked.
    let mut bare = chain[1].clone();
    bare.flags = 0;
    bare.signature = None;
    bare.leaves = None;
    assert_eq!(r.wits[3].catch_up(&request(2, &[bare, chain[2].clone()]), T2), Ok(()));
}

#[test]
fn a_witness_with_no_history_catches_up_as_any_other_does() {
    // 10.5: "A witness with no history for the centre may catch up as any other does." Every
    // history descends from its start, and no snapshot between is asked for.
    let mut r = roster();
    r.centre.add("a.example");
    r.round_of(NOW, &[0, 1, 2]);
    let second = r.round_of(NOW + HOUR, &[0, 1, 2]);
    assert_eq!(r.wits[3].catch_up(&r.centre.ask_catch_up(1), NOW + HOUR), Ok(()));
    let v = r.wits[3].view(CENTRE);
    assert_eq!((v.signed, v.head, v.checked), (None, Some(point(&second)), Some(point(&second))));
    // With the snapshots before it as well, which it ignores.
    let mut other = Wit::new(&r.world, 4);
    assert_eq!(other.catch_up(&r.centre.ask_catch_up(0), NOW + HOUR), Ok(()));
    assert_eq!(other.view(CENTRE).checked, Some(point(&second)));
    // What it signs from then on descends from that snapshot.
    let first = r.centre.chain[0].clone();
    assert_eq!(r.wits[3].sign(&request(1, &[first]), NOW), Err(Refused::Descent));
    assert!(r.wits[3].sign(&request(1, &[second]), NOW + HOUR).is_ok());
    // A witness that was not away checks every step from the centre's first snapshot.
    assert!(Wit::new(&r.world, 4).sign(&r.centre.ask(0), NOW + HOUR).is_ok());
}

#[test]
fn a_second_history_shown_in_a_catch_up_is_refused_and_does_not_stop_the_witness() {
    // The witness is asked to take a snapshot, and not to sign one. One under the number it
    // holds is one it does not need, whatever its hash: it is refused, and the witness goes on.
    let mut r = away();
    let mut second = r.centre.chain[0].clone();
    second.snapshot.time += 7;
    let second = countersigned(&r, second, &[1, 2, 3]);
    assert_eq!(r.wits[3].catch_up(&request(2, &[second]), T2), Err(Refused::Descent));
    assert!(!r.wits[3].view(CENTRE).stopped);
    // One numbered one above it that names another parent does not descend from it.
    let mut other = r.centre.chain[1].clone();
    other.snapshot.prev = Bytes([4; 64]);
    let other = countersigned(&r, other, &[1, 2, 3]);
    assert_eq!(r.wits[3].catch_up(&request(2, &[other]), T2), Err(Refused::Descent));
    assert!(!r.wits[3].view(CENTRE).stopped);
    assert_eq!(r.wits[3].catch_up(&r.centre.ask_catch_up(1), T2), Ok(()));
}

#[test]
fn a_catch_up_may_follow_a_catch_up_and_a_missed_step_is_then_checked_from_it() {
    let mut r = away();
    r.wits[3].catch_up(&r.centre.ask_catch_up(1), T2).unwrap();
    r.round_of(T2 + HOUR, &[0, 1, 2]);
    r.round_of(T2 + 2 * HOUR, &[0, 1, 2]);
    // From the snapshot it caught up to, and not from the last one it signed.
    assert_eq!(r.wits[3].catch_up(&r.centre.ask_catch_up(4), T2 + 2 * HOUR), Err(Refused::Descent));
    assert_eq!(r.wits[3].catch_up(&r.centre.ask_catch_up(3), T2 + 2 * HOUR), Ok(()));
    assert_eq!(r.wits[3].since(CENTRE, "a.example"), None);
    r.centre.publish(T2 + 3 * HOUR);
    assert!(r.wits[3].sign(&r.centre.ask_last(), T2 + 3 * HOUR).is_ok());
    assert_eq!(r.wits[3].since(CENTRE, "a.example"), Some(T2 + 3 * HOUR));
}

// ------------------------------------------------------------------ the operator's word

#[test]
fn a_catch_up_is_taken_only_at_the_operators_word() {
    // 10.5: "A witness MUST catch up only at its operator's word: one catch-up, for one
    // centre, for each word. No message gives the word. A catch-up that is refused spends
    // none, and a new manifest ends none."
    let mut r = away();
    let third = r.centre.chain[2].clone();
    let ask = r.centre.ask_catch_up(1);
    let w = &mut r.wits[3];
    assert!(!w.view(CENTRE).catch_up);
    assert_eq!(w.catch_up_unasked(&ask, T2), Err(Refused::CatchUpOff));
    assert_eq!(w.view(CENTRE).checked.map(|p| p.seq), Some(1));
    // It is refused before the witnesses' signatures are counted.
    assert_eq!(w.catch_up_unasked(&request(2, &[bare(r.centre.chain[1].clone()), bare(third.clone())]), T2), Err(Refused::CatchUpOff));
    // The word is for one centre, and for a centre the manifest names.
    assert_eq!(w.allow(8), Err(Refused::NoSuchCentre));
    assert_eq!(w.catch_up_unasked(&ask, T2), Err(Refused::CatchUpOff));
    assert_eq!(w.allow(CENTRE), Ok(()));
    assert!(w.view(CENTRE).catch_up);
    // It is kept across a restart, and a catch-up that is refused does not spend it.
    w.restart();
    assert!(w.view(CENTRE).catch_up);
    assert_eq!(w.catch_up_unasked(&request(2, &[third.clone()]), T2), Err(Refused::Descent));
    assert!(w.view(CENTRE).catch_up);
    assert_eq!(w.catch_up_unasked(&ask, T2), Ok(()));
    assert_eq!(w.view(CENTRE).checked, Some(point(&third)));
    // One catch-up spends it.
    assert!(!w.view(CENTRE).catch_up);
    r.round_of(T2 + HOUR, &[0, 1, 2]);
    let next = r.centre.ask_catch_up(3);
    assert_eq!(r.wits[3].catch_up_unasked(&next, T2 + HOUR), Err(Refused::CatchUpOff));
    assert_eq!(r.wits[3].view(CENTRE).checked, Some(point(&third)));
    // The word is for a catch-up. A request to sign is held to every rule as before, and
    // leaves the word as it is.
    r.round_of(T2 + 2 * HOUR, &[0, 1, 2]);
    r.wits[3].allow(CENTRE).unwrap();
    assert_eq!(r.wits[3].sign(&r.centre.ask_last(), T2 + 2 * HOUR), Err(Refused::Join));
    assert!(r.wits[3].view(CENTRE).catch_up);
}

#[test]
fn the_operators_word_is_for_one_centre_and_outlasts_a_manifest() {
    let mut world = World::new(&[1, 2, 3, 4], 3, &[7, 8]);
    let mut w = Wit::new(&world, 4);
    let (mut seven, mut eight) = (Centre::new(7, &world), Centre::new(8, &world));
    let signed = |c: &mut Centre, time: u64, hash: &[u8; 64]| {
        let mut s = c.publish(time);
        s.witness_signatures = (1..=3).map(|id| witness_signature(id, &witness_key(id), &s.snapshot, hash)).collect();
        s
    };
    let hash = world.hash();
    let (a, b) = (signed(&mut seven, T0, &hash), signed(&mut eight, T0, &hash));
    w.allow(7).unwrap();
    assert_eq!(w.catch_up_unasked(&request(2, &[b]), T0), Err(Refused::CatchUpOff));
    assert!(w.view(7).catch_up && !w.view(8).catch_up);
    // A new manifest leaves the word as it is.
    let msg = world.next(|_| {});
    w.manifest(&msg).unwrap();
    assert!(w.view(7).catch_up && !w.view(8).catch_up);
    // Under it the centres are not started, and the snapshot was signed under the manifest
    // before: the word is no quorum.
    assert_eq!(w.catch_up_unasked(&request(2, &[a]), T0), Err(Refused::Quorum));
}

// ------------------------------------------------------------------ what a catch-up keeps

#[test]
fn a_catch_up_keeps_only_what_the_snapshot_it_lands_on_settles() {
    // 10.5: "A witness that catches up forgets what it was counting for that centre, and keeps
    // only what the snapshot it lands on settles."
    const DATE: u64 = T0 + WEEK;
    let called = || {
        let mut r = roster();
        r.centre.add("a.example");
        r.centre.add("b.example");
        r.centre.announce("a.example", &key("new"), DATE);
        r.round(T0);
        // All four sign the last call for the first announcement: it is settled for each.
        r.round(DATE + 1);
        assert!(r.wits[3].settled(CENTRE, "a.example").is_some());
        r
    };
    // Witness 4 misses a snapshot that a quorum signed, which still shows the announcement
    // past its date: that snapshot is a last call itself, and settles it.
    let mut r = called();
    r.round_of(DATE + HOUR, &[0, 1, 2]);
    r.wits[3].catch_up(&r.centre.ask_catch_up(2), DATE + HOUR).unwrap();
    assert_eq!(r.wits[3].settled(CENTRE, "a.example"), Some((identity(&key("new")), DATE)));
    assert!(r.wits[3].view(CENTRE).notices.is_empty());
    // It lands on a snapshot in which the announcement has another date: nothing is settled.
    let mut r = called();
    r.centre.announce("a.example", &key("new"), DATE + HOUR + WEEK);
    r.round_of(DATE + HOUR, &[0, 1, 2]);
    r.wits[3].catch_up(&r.centre.ask_catch_up(2), DATE + HOUR).unwrap();
    assert!(r.wits[3].view(CENTRE).settled.is_empty());
    // It lands on a snapshot dated before another announcement's date: that one is not
    // settled, and what it counted for it is forgotten.
    let mut r = called();
    r.centre.announce("b.example", &key("newer"), DATE + 2 * WEEK);
    r.round(DATE + HOUR);
    assert_eq!(r.wits[3].since(CENTRE, "b.example"), Some(DATE + HOUR));
    r.round_of(DATE + 2 * HOUR, &[0, 1, 2]);
    r.wits[3].catch_up(&r.centre.ask_catch_up(3), DATE + 2 * HOUR).unwrap();
    let v = r.wits[3].view(CENTRE);
    assert_eq!(v.settled, vec![(site_id("a.example"), identity(&key("new")), DATE)]);
    assert!(v.notices.is_empty());
}

#[test]
fn a_catch_up_to_a_quorums_last_call_drops_the_objection_to_it() {
    // Witness 4 heard the owner object. The other three, who had not, signed the last call.
    let mut r = away();
    let heard = withdrawal(&site_key("a.example"), site_id("a.example"), identity(&key("new")), DUE);
    r.wits[3].object(&objection(CENTRE, &heard)).unwrap();
    // A snapshot before the date: the objection is kept.
    r.round_of(DUE, &[0, 1, 2]);
    r.wits[3].catch_up(&r.centre.ask_catch_up(1), DUE).unwrap();
    assert_eq!(r.wits[3].view(CENTRE).objections, 1);
    assert!(r.wits[3].view(CENTRE).settled.is_empty());
    // One past it: "That witness drops every objection it holds to that key for that site".
    r.round_of(DUE + 1, &[0, 1, 2]);
    r.wits[3].catch_up(&r.centre.ask_catch_up(4), DUE + 1).unwrap();
    assert_eq!(r.wits[3].view(CENTRE).objections, 0);
    assert_eq!(r.wits[3].settled(CENTRE, "a.example"), Some((identity(&key("new")), DUE)));
    // And takes none to it from then on.
    assert_eq!(r.wits[3].object(&objection(CENTRE, &heard)), Err(Refused::ObjectionSettled));
    // It signs the call it landed on with nothing more asked, and then the change.
    let call = r.centre.last().clone();
    assert!(r.wits[3].sign(&request(1, &[call]), DUE + 1).is_ok());
    r.centre.replace("a.example");
    r.centre.publish(DUE + 2);
    assert!(r.wits[3].sign(&r.centre.ask_last(), DUE + 2).is_ok());
}

// ------------------------------------------------------------------ starting late

#[test]
fn a_witness_that_has_not_started_a_centre_starts_it_by_catching_up() {
    // 10.6, "Starting late": "A witness that has not started a centre under its manifest when
    // a quorum of its roster has signed for it starts by catching up (10.5), on that quorum's
    // signatures." Witness 5 joins with the second manifest, and is handed no seals.
    let mut r = roster();
    r.centre.add("a.example");
    r.round(T0);
    let seals = r.hand_over(add_five);
    let new = r.world.hash();
    for w in &mut r.wits {
        w.start(&start_message(CENTRE, &seals, &[]), T0).unwrap();
    }
    // The four others sign the second and third snapshots under the second manifest.
    r.round(T1);
    let third = r.round(T2);
    assert_eq!(third.witness_signatures.len(), 4);
    assert!(verifies(&third.witness_signatures[0], 1, &third.snapshot, &new));
    let mut five = Wit::late(&r.world, 5);
    assert!(!five.view(CENTRE).started);
    assert_eq!(five.sign(&request(1, &[third.clone()]), T2), Err(Refused::NotStarted));
    // Three signatures are no quorum of the second manifest, which is four.
    let mut three = third.clone();
    three.witness_signatures.truncate(3);
    assert_eq!(five.catch_up(&request(2, &[three]), T2), Err(Refused::Quorum));
    assert!(!five.view(CENTRE).started);
    // Without the operator's word it starts nothing.
    let mut unasked = Wit::late(&r.world, 5);
    assert_eq!(unasked.catch_up_unasked(&request(2, &[third.clone()]), T2), Err(Refused::CatchUpOff));
    assert!(!unasked.view(CENTRE).started);
    // It needs no snapshot before the one it takes.
    assert_eq!(five.catch_up(&request(2, &[third.clone()]), T2), Ok(()));
    let v = five.view(CENTRE);
    assert!(v.started && v.centre_signature && !v.own_signature && !v.signed_here);
    assert_eq!((v.signed, v.head, v.checked), (None, Some(point(&third)), Some(point(&third))));
    assert_eq!(five.w.snapshot(CENTRE), None);
    five.restart();
    // "What it signs from then on descends from that snapshot."
    let second = r.centre.chain[1].clone();
    assert_eq!(five.sign(&request(1, &[second]), T1), Err(Refused::Descent));
    let sig = five.sign(&request(1, &[third.clone()]), T2).unwrap();
    assert!(verifies(&sig, 5, &third.snapshot, &new));
    r.centre.publish(T2 + HOUR);
    assert!(five.sign(&r.centre.ask_last(), T2 + HOUR).is_ok());
    // Once it has signed, a `WitnessStart` changes nothing (10.6).
    assert_eq!(five.start(&start_message(CENTRE, &seals, &[third]), T2 + HOUR), Err(Refused::AlreadyStarted));
}

#[test]
fn a_suspended_centre_is_not_started_late() {
    let mut r = roster();
    r.centre.add("a.example");
    r.round(T0);
    r.hand_over(|m| {
        add_five(m);
        m.centres[0].status = 2;
    });
    let new = r.world.hash();
    let mut second = r.centre.publish(T1);
    second.witness_signatures = (1..=4).map(|id| witness_signature(id, &witness_key(id), &second.snapshot, &new)).collect();
    let mut five = Wit::late(&r.world, 5);
    assert_eq!(five.catch_up(&request(2, &[second]), T1), Err(Refused::CentreNotActive));
    assert!(!five.view(CENTRE).started);
}
