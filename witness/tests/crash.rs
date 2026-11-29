//! The stored state: what is in it, that it reads back at every point, what a crash costs, and
//! that a state which is damaged, of another version, or does not hold together is refused
//! whole.

#![allow(unknown_lints, clippy::cloned_ref_to_slice_refs)]

mod common;

use common::*;
use minicrypt_core::prim::h;
use minicrypt_core::structs::Wire;
use minicrypt_witness::{Refused, SlhDsa, Witness};

const DUE: u64 = NOW + WEEK;

/// Witness 1 with one snapshot signed, two announcements counted, and an objection heard.
fn holding() -> (World, Wit, Centre) {
    let world = World::new(&[1, 2, 3, 4], 3, &[CENTRE]);
    let mut w = Wit::new(&world, 1);
    let mut c = Centre::new(CENTRE, &world);
    c.add("a.example");
    c.add("b.example");
    c.announce("a.example", &key("new"), DUE);
    c.announce("b.example", &key("thief"), DUE + HOUR);
    c.publish(NOW);
    w.sign(&c.ask_last(), NOW + 7).unwrap();
    let heard = withdrawal(&site_key("b.example"), site_id("b.example"), identity(&key("thief")), DUE + HOUR);
    w.object(&objection(CENTRE, &heard)).unwrap();
    (world, w, c)
}

/// The state with its body changed and its checksum made again: what a program that knew the
/// format could write.
fn rewritten(state: &[u8], edit: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut body = state[..state.len() - 32].to_vec();
    edit(&mut body);
    let check = h(&[b"minicrypt witness state".as_slice(), &body].concat());
    [body, check[..32].to_vec()].concat()
}

fn find(haystack: &[u8], needle: &[u8]) -> usize {
    let found: Vec<usize> = haystack.windows(needle.len()).enumerate().filter(|(_, w)| *w == needle).map(|(i, _)| i).collect();
    assert_eq!(found.len(), 1, "the pattern is in the state once");
    found[0]
}

fn stored(bytes: &[u8]) -> Refused {
    let Err(e) = W::from_bytes(bytes) else { panic!("a state that should be refused was read") };
    assert!(matches!(e, Refused::Stored(_)), "{e:?}");
    e
}

// ------------------------------------------------------------------ what a crash costs

#[test]
fn a_crash_after_the_state_is_stored_leaves_the_witness_bound_by_what_it_signed() {
    let (_, mut w, mut c) = holding();
    // The centre gives way to the objection.
    c.drop_announcement("b.example");
    let other = c.draft(NOW + HOUR + 5);
    c.publish(NOW + HOUR);
    let done = w.w.request(&c.ask_last(), NOW + HOUR, &w.sk, None).unwrap();
    // The state is on the disk, and the process dies before the signature is sent.
    let mut back = Wit { id: 1, sk: w.sk, w: W::from_bytes(&done.state).unwrap() };
    // Asked again, it gives the signature it made.
    assert_eq!(back.w.request(&c.ask_last(), NOW + HOUR, &back.sk, None).unwrap().out, done.out);
    // It does not sign a second snapshot under that number.
    assert_eq!(back.sign(&request(1, &[other]), NOW + HOUR + 5), Err(Refused::TwoHistories));
}

#[test]
fn a_crash_before_the_state_is_stored_leaves_the_witness_as_it_was() {
    let (world, mut w, mut c) = holding();
    let before = w.w.to_bytes();
    c.drop_announcement("b.example");
    let other = c.draft(NOW + HOUR + 5);
    c.publish(NOW + HOUR);
    // The witness decides to sign, and the process dies before the state is stored. Nothing
    // was sent: a signature leaves only after the store.
    let _lost = w.w.request(&c.ask_last(), NOW + HOUR, &w.sk, None).unwrap();
    let mut back = Wit { id: 1, sk: w.sk, w: W::from_bytes(&before).unwrap() };
    // It has signed nothing under that number, and may sign either snapshot. One of them.
    let sig = back.sign(&request(1, &[other.clone()]), NOW + HOUR + 5).unwrap();
    assert!(verifies(&sig, 1, &other.snapshot, &world.hash()));
    assert_eq!(back.sign(&c.ask_last(), NOW + HOUR), Err(Refused::TwoHistories));
}

#[test]
fn a_restart_forgets_no_count_and_no_objection() {
    let (_, mut w, mut c) = holding();
    w.restart();
    let v = w.view(CENTRE);
    assert_eq!((w.since(CENTRE, "a.example"), w.since(CENTRE, "b.example"), v.notices.len()), (Some(NOW + 7), Some(NOW + 7), 2));
    assert_eq!(v.objections, 1);
    // The count: the change is refused 7 seconds short of seven days, as before the restart.
    let kept = c.sites.clone();
    c.replace("a.example");
    c.drop_announcement("b.example");
    let change = request(1, &[c.draft(DUE)]);
    assert_eq!(w.sign(&change, DUE + 6), Err(Refused::KeyNotCounted));
    // The objection: an announcement its owner withdrew is refused.
    c.sites = kept;
    assert_eq!(w.sign(&request(1, &[c.draft(NOW + 60)]), NOW + 60), Err(Refused::Withdrawn));
    w.restart();
    assert!(w.sign(&change, DUE + 7).is_ok());
}

#[test]
fn a_restart_forgets_nothing_of_a_change_of_witnesses() {
    let mut r = roster();
    r.centre.add("a.example");
    r.round(NOW);
    r.round_of(NOW + HOUR, &[0, 1]);
    r.wits[3].allow(CENTRE).unwrap();
    let seals = r.hand_over(add_five);
    let (first, second) = (r.centre.chain[0].clone(), r.centre.chain[1].clone());
    let w = &mut r.wits[3];
    // Between the manifest and the start: the seal, the operator's word, and that nothing is
    // started.
    w.restart();
    assert_eq!(w.seal(CENTRE), Some(seals[3].clone()));
    assert_eq!((w.w.manifest().0, w.view(CENTRE).catch_up), (2, true));
    assert_eq!(w.sign(&request(1, &[first.clone()]), NOW), Err(Refused::NotStarted));
    // After the start: the head the roster before sealed, which no quorum stood behind.
    w.start(&start_message(CENTRE, &seals[..3], &[second.clone()]), NOW + HOUR).unwrap();
    w.restart();
    let v = w.view(CENTRE);
    assert!(v.started);
    assert_eq!((v.signed, v.head, v.checked), (Some(point(&first)), Some(point(&second)), Some(point(&first))));
    assert_eq!(w.sign(&request(1, &[first.clone()]), NOW), Err(Refused::Descent));
    // A new witness: the base it took on the old roster's word, and that it has not checked
    // the centre's signature on it.
    let mut five = Wit::late(&r.world, 5);
    five.start(&start_message(CENTRE, &seals[..3], &[first.clone(), second.clone()]), NOW + HOUR).unwrap();
    five.restart();
    let v = five.view(CENTRE);
    assert_eq!((v.signed, v.head, v.checked, v.centre_signature), (None, Some(point(&second)), Some(point(&first)), false));
}

#[test]
fn a_restart_forgets_nothing_a_last_call_settled() {
    let world = World::new(&[1, 2, 3, 4], 3, &[CENTRE]);
    let mut w = Wit::new(&world, 1);
    let mut c = Centre::new(CENTRE, &world);
    c.add("a.example");
    let date = NOW - DAY;
    c.announce("a.example", &key("new"), date);
    c.publish(date - WEEK);
    w.sign(&c.ask_last(), date - WEEK).unwrap();
    c.publish(date + 1);
    w.sign(&c.ask_last(), date + 1).unwrap();
    let settled = w.view(CENTRE).settled;
    assert_eq!(settled, vec![(site_id("a.example"), identity(&key("new")), date)]);
    w.restart();
    assert_eq!(w.view(CENTRE).settled, settled);
    // It takes no objection to it, and passes the change.
    let named = withdrawal(&site_key("a.example"), site_id("a.example"), identity(&key("new")), date);
    assert_eq!(w.object(&objection(CENTRE, &named)), Err(Refused::ObjectionSettled));
    c.replace("a.example");
    c.publish(date + 2);
    assert!(w.sign(&c.ask_last(), date + 2).is_ok());
}

#[test]
fn a_restart_does_not_start_a_stopped_witness() {
    let (_, mut w, mut c) = holding();
    let mut second = c.last().clone();
    second.snapshot.time += 7;
    c.resign(&mut second);
    assert_eq!(w.sign(&request(1, &[second]), NOW), Err(Refused::TwoHistories));
    let kept = w.w.evidence(CENTRE);
    w.restart();
    assert!(w.view(CENTRE).stopped);
    assert_eq!(w.w.evidence(CENTRE), kept);
    c.publish(NOW + HOUR);
    assert_eq!(w.sign(&c.ask_last(), NOW + HOUR), Err(Refused::Stopped));
}

#[test]
fn a_restart_does_not_bring_back_what_a_catch_up_forgot() {
    let mut r = roster();
    r.centre.add("a.example");
    r.centre.announce("a.example", &key("new"), DUE);
    r.round(NOW);
    r.round_of(NOW + HOUR, &[0, 1, 2]);
    let w = &mut r.wits[3];
    assert_eq!(w.since(CENTRE, "a.example"), Some(NOW));
    w.catch_up(&r.centre.ask_catch_up(1), NOW + DAY).unwrap();
    w.restart();
    // It counts nothing, serves nothing, and the operator's word is spent.
    assert_eq!(w.since(CENTRE, "a.example"), None);
    let v = w.view(CENTRE);
    assert_eq!((v.signed.map(|p| p.seq), v.head.map(|p| p.seq), v.own_signature, v.catch_up), (Some(1), Some(2), false, false));
    assert_eq!(w.w.snapshot(CENTRE), None);
    // It counts from its signature on what it caught up to.
    assert!(w.sign(&r.centre.ask_last(), NOW + 2 * DAY).is_ok());
    w.restart();
    assert_eq!(w.since(CENTRE, "a.example"), Some(NOW + 2 * DAY));
}

// ------------------------------------------------------------------ the stored form

#[test]
fn one_state_has_one_encoding_and_reads_back_as_itself() {
    let (_, w, _) = holding();
    let state = w.w.to_bytes();
    assert_eq!(&state[..6], b"MCWS\x02\xEE");
    let back = W::from_bytes(&state).unwrap();
    assert!(back.to_bytes() == state);
    assert_eq!(back.centre(CENTRE), w.w.centre(CENTRE));
    assert_eq!((back.key(), back.manifest(), back.witness_id()), (w.w.key(), w.w.manifest(), w.w.witness_id()));
    // The signing key is not in it.
    assert!(!state.windows(32).any(|x| x == w.sk));
}

#[test]
fn a_damaged_state_is_refused_whole() {
    let (_, w, _) = holding();
    let state = w.w.to_bytes();
    assert!(state.len() > 60_000);
    // One bit changed, anywhere.
    for at in (0..state.len()).step_by(211).chain(state.len() - 40..state.len()).chain(0..200) {
        let mut damaged = state.clone();
        damaged[at] ^= 1 << (at % 8);
        stored(&damaged);
    }
    // Cut short, anywhere, and with bytes after it.
    for len in (0..state.len()).step_by(509).chain(state.len() - 40..state.len()).chain(0..80) {
        stored(&state[..len]);
    }
    stored(&[state.clone(), vec![0]].concat());
    stored(&[state.clone(), state.clone()].concat());
    stored(&[]);
}

#[test]
fn a_state_of_another_version_or_another_scheme_is_refused() {
    let (_, w, _) = holding();
    let state = w.w.to_bytes();
    assert_eq!(stored(&rewritten(&state, |b| b[4] = 3)), Refused::Stored("a version this program does not read"));
    // The form before this one, which held a policy table and no last call, is not read either.
    assert_eq!(stored(&rewritten(&state, |b| b[4] = 1)), Refused::Stored("a version this program does not read"));
    assert_eq!(stored(&rewritten(&state, |b| b[4] = 0)), Refused::Stored("a version this program does not read"));
    assert_eq!(stored(&rewritten(&state, |b| b[5] = 1)), Refused::Stored("made under another signature scheme"));
    assert_eq!(stored(&rewritten(&state, |b| b[0] = b'm')), Refused::Stored("not a witness's state"));
    // A state made with the stand-in scheme is not read by the server, and the other way.
    assert_eq!(Witness::<SlhDsa>::from_bytes(&state).err(), Some(Refused::Stored("made under another signature scheme")));
    let real = Witness::<SlhDsa>::from_bytes(&rewritten(&state, |b| b[5] = 1)).unwrap();
    assert_eq!(stored(&real.to_bytes()), Refused::Stored("made under another signature scheme"));
    // The same bytes with their checksum made again are read.
    assert!(W::from_bytes(&rewritten(&state, |_| {})).is_ok());
}

#[test]
fn a_state_whose_parts_do_not_hold_together_is_refused() {
    let (world, w, c) = holding();
    let state = w.w.to_bytes();
    let last = c.last();
    // The last snapshot signed, and after it the head: a flag, a number and a hash each.
    let at = [vec![1], last.snapshot.seq.to_be_bytes().to_vec(), last.snapshot.hash().to_vec()].concat();
    let signed = find(&state, &[at.clone(), at.clone()].concat());
    // The witness has signed past the head it is bound to.
    assert_eq!(stored(&rewritten(&state, |b| b[signed + 8] = 2)), Refused::Stored("the last snapshot signed is past the head"));
    // It has signed something and has no head.
    assert_eq!(stored(&rewritten(&state, |b| drop(b.splice(signed + 73..signed + 146, [0])))), Refused::Stored("the last snapshot signed is past the head"));
    // A flag that is neither 0 nor 1: whether the centre is started.
    assert_eq!(stored(&rewritten(&state, |b| b[signed - 2] = 2)), Refused::Stored("a flag is 0 or 1"));
    // The registry is another centre's.
    assert_eq!(stored(&rewritten(&state, |b| b[signed - 3] = 8)), Refused::Stored("a registry is not its snapshot's"));
    // One entry of the registry is changed: the leaves no longer make the snapshot's root.
    let entry = find(&state, &c.sites[&site_id("b.example")].encode().unwrap());
    assert_eq!(stored(&rewritten(&state, |b| b[entry + 80] ^= 1)), Refused::Stored("a registry is not its snapshot's"));
    // A count the registry does not show: the date of the announcement is another.
    let notice = find(&state, &[site_id("a.example").to_vec(), identity(&key("new")).to_vec()].concat());
    assert_eq!(stored(&rewritten(&state, |b| b[notice + 16 + 32 + 7] ^= 1)), Refused::Stored("the notices are not those of a registry it serves"));
    // The time the count began is the witness's own, and any value reads.
    let moved = W::from_bytes(&rewritten(&state, |b| b[notice + 16 + 32 + 8 + 7] ^= 1)).unwrap();
    assert_eq!(moved.centre(CENTRE).unwrap().notices[0].3, (NOW + 7) ^ 1);
    // Bytes after the last part, inside the checksum.
    assert_eq!(stored(&rewritten(&state, |b| b.push(0))), Refused::Stored("a structure does not decode"));
    // The manifest is one the centres do not belong to.
    let other = World::new(&[1, 2, 3, 4], 3, &[CENTRE, 8]).bytes();
    let manifest = find(&state, &world.bytes());
    let swapped = rewritten(&state, |b| {
        let len = u32::from_be_bytes(b[manifest - 4..manifest].try_into().unwrap()) as usize;
        b.splice(manifest - 4..manifest + len, [(other.len() as u32).to_be_bytes().to_vec(), other.clone()].concat());
    });
    assert_eq!(stored(&swapped), Refused::Stored("the centres are not the manifest's"));
}

#[test]
fn damage_is_told_from_a_state_that_was_written_wrong() {
    // For the operator who reads the refusal. A changed byte is caught by the checksum, before
    // anything in the state is read.
    let (_, w, c) = holding();
    let state = w.w.to_bytes();
    let entry = find(&state, &c.sites[&site_id("b.example")].encode().unwrap());
    let mut damaged = state.clone();
    damaged[entry + 80] ^= 1;
    assert_eq!(stored(&damaged), Refused::Stored("the checksum does not match"));
    let mut damaged = state.clone();
    *damaged.last_mut().unwrap() ^= 1;
    assert_eq!(stored(&damaged), Refused::Stored("the checksum does not match"));
}

#[test]
fn a_state_that_is_not_in_the_stored_form_is_refused() {
    // Two centres the witness has signed nothing for, stored in the wrong order.
    let world = World::new(&[1, 2, 3, 4], 3, &[CENTRE, 8]);
    let state = Wit::new(&world, 1).w.to_bytes();
    // A centre's record: its number, then seven flags, of which the first says it is started,
    // then three counts of zero.
    let record = |id: u16| [id.to_be_bytes().to_vec(), vec![1, 0, 0, 0, 0, 0, 0], vec![0; 12]].concat();
    let at = find(&state, &[vec![0, 2], record(CENTRE), record(8)].concat());
    let swapped = rewritten(&state, |b| drop(b.splice(at + 2..at + 44, [record(8), record(CENTRE)].concat())));
    assert_eq!(stored(&swapped), Refused::Stored("not in the stored form"));
    // The fifth flag: the witness has signed under this manifest. It has signed nothing.
    assert_eq!(stored(&rewritten(&state, |b| b[at + 2 + 2 + 4] = 1)), Refused::Stored("signed under this manifest, and nothing signed"));
    // The seventh: its operator's word that it may catch up for the centre. Either value reads.
    let allowed = W::from_bytes(&rewritten(&state, |b| b[at + 2 + 2 + 6] = 1)).unwrap();
    assert!(allowed.centre(CENTRE).unwrap().catch_up && !allowed.centre(8).unwrap().catch_up);
    assert_eq!(stored(&rewritten(&state, |b| b[at + 2 + 2 + 6] = 2)), Refused::Stored("a flag is 0 or 1"));
    // The second count: one announcement is settled, and the witness holds no registry.
    let settled = at + 2 + 2 + 7 + 4;
    let one = [vec![0, 0, 0, 1], site_id("a.example").to_vec(), identity(&key("new")).to_vec(), DUE.to_be_bytes().to_vec()].concat();
    assert_eq!(stored(&rewritten(&state, |b| drop(b.splice(settled..settled + 4, one)))), Refused::Stored("a last call for nothing the registry shows"));
}

#[test]
fn what_is_settled_for_a_witness_is_held_to_the_registry_it_holds() {
    let (_, w, c) = holding();
    let state = w.w.to_bytes();
    let (a, b) = (site_id("a.example"), site_id("b.example"));
    let new = identity(&key("new"));
    // The operator's word comes after the snapshot held, and before the two counts. Either
    // value reads.
    let flag = find(&state, &[vec![0, 0, 0, 0, 2], a.min(b).to_vec()].concat());
    assert!(W::from_bytes(&rewritten(&state, |s| s[flag] = 1)).unwrap().centre(CENTRE).unwrap().catch_up);
    // After the two counts: how many announcements are settled, which is none, and how many
    // objections it holds, which is one.
    let settled = flag + 5 + 2 * 64;
    assert_eq!(&state[settled..settled + 8], &[0, 0, 0, 0, 0, 0, 0, 1]);
    let with = |entries: &[([u8; 16], [u8; 32], u64)]| {
        let mut list = (entries.len() as u32).to_be_bytes().to_vec();
        for (site, pending, date) in entries {
            list.extend([site.to_vec(), pending.to_vec(), date.to_be_bytes().to_vec()].concat());
        }
        rewritten(&state, |s| drop(s.splice(settled..settled + 4, list)))
    };
    // An announcement the registry shows reads, and is settled.
    let read = W::from_bytes(&with(&[(a, new, DUE)])).unwrap();
    assert_eq!(read.centre(CENTRE).unwrap().settled, vec![(a, new, DUE)]);
    // Another date, another key, and a site the registry does not hold.
    for named in [(a, new, DUE + 1), (a, identity(&key("other")), DUE), (site_id("c.example"), new, DUE)] {
        assert_eq!(stored(&with(&[named])), Refused::Stored("a last call for nothing the registry shows"));
    }
    // One announcement settled twice.
    assert_eq!(stored(&with(&[(a, new, DUE), (a, new, DUE)])), Refused::Stored("a last call for nothing the registry shows"));
    // The witness holds the owner's objection to the other announcement. One announcement is
    // not both settled and objected to.
    assert_eq!(stored(&with(&[(b, identity(&key("thief")), DUE + HOUR)])), Refused::Stored("an objection to an announcement that is settled"));
    // It holds its own signature on the snapshot: it has signed under this manifest.
    let last = c.last();
    let at = [vec![1], last.snapshot.seq.to_be_bytes().to_vec(), last.snapshot.hash().to_vec()].concat();
    let signed = find(&state, &[at.clone(), at].concat());
    assert_eq!(state[signed + 146], 1);
    assert_eq!(stored(&rewritten(&state, |s| s[signed + 146] = 0)), Refused::Stored("a signature of its own on a snapshot it has not signed under this manifest"));
}

#[test]
fn a_state_that_counts_without_a_signature_of_its_own_is_refused() {
    // 10.5: "What a witness serves, it counts", and nothing else. Under a new manifest the
    // witness has signed nothing: it counts nothing, and holds its objection.
    let (mut world, mut w, _) = holding();
    w.manifest(&world.next(|_| {})).unwrap();
    let v = w.view(CENTRE);
    assert_eq!((v.notices.len(), v.objections, v.own_signature), (0, 1, false));
    let state = w.w.to_bytes();
    // The three counts stand before the objection: no counts, nothing settled, one objection.
    let objection = find(&state, &[site_id("b.example").to_vec(), public(&site_key("b.example")).to_vec()].concat());
    let counts = [objection - 12, objection - 18].into_iter().find(|at| state[*at..*at + 12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]).expect("the three counts");
    // Every announcement the registry shows, each counted from a time: what it would count if
    // it had signed.
    let notice = |name: &str, new: &str, date: u64| [site_id(name).to_vec(), identity(&key(new)).to_vec(), date.to_be_bytes().to_vec(), NOW.to_be_bytes().to_vec()].concat();
    let mut both = [notice("a.example", "new", DUE), notice("b.example", "thief", DUE + HOUR)];
    both.sort();
    let counting = rewritten(&state, |s| drop(s.splice(counts..counts + 4, [vec![0, 0, 0, 2], both.concat()].concat())));
    assert_eq!(stored(&counting), Refused::Stored("the notices are not those of a registry it serves"));
    assert!(W::from_bytes(&rewritten(&state, |_| {})).is_ok());
}

#[test]
fn a_state_with_two_objections_for_one_site_is_refused() {
    // An objection is its signed part, and a witness holds one for a site. Two that differ in
    // the bytes of the signature alone are one objection held twice.
    let (_, w, _) = holding();
    let state = w.w.to_bytes();
    let heard = withdrawal(&site_key("b.example"), site_id("b.example"), identity(&key("thief")), DUE + HOUR);
    let first = heard.to_bytes_unchecked();
    let at = find(&state, &first);
    assert_eq!(&state[at - 4..at], &[0, 0, 0, 1]);
    let mut second = first.clone();
    *second.last_mut().unwrap() ^= 1;
    let mut both = [first.clone(), second];
    both.sort();
    let twice = rewritten(&state, |s| drop(s.splice(at - 4..at + first.len(), [vec![0, 0, 0, 2], both.concat()].concat())));
    assert_eq!(stored(&twice), Refused::Stored("two objections for one site"));
    // One of them alone, with the other signature, reads.
    let other = rewritten(&state, |s| drop(s.splice(at..at + first.len(), both[0].clone())));
    assert!(W::from_bytes(&other).is_ok());
    let other = rewritten(&state, |s| drop(s.splice(at..at + first.len(), both[1].clone())));
    assert!(W::from_bytes(&other).is_ok());
}

#[test]
fn an_objection_to_nothing_the_registry_shows_is_refused() {
    let (_, w, _) = holding();
    let state = w.w.to_bytes();
    // The objection: the site, the key that signed, the announced key and its date.
    let at = find(&state, &[site_id("b.example").to_vec(), public(&site_key("b.example")).to_vec(), identity(&key("thief")).to_vec()].concat());
    assert_eq!(&state[at + 112..at + 120], &(DUE + HOUR).to_be_bytes());
    let moved = rewritten(&state, |b| b[at + 119] ^= 1);
    assert_eq!(stored(&moved), Refused::Stored("an objection to nothing the registry shows"));
}

#[test]
fn a_state_with_another_manifest_as_the_one_before_is_refused() {
    let mut world = World::new(&[1, 2, 3, 4], 3, &[CENTRE]);
    let first = world.bytes();
    world.next(add_five);
    let state = Wit::late(&world, 1).w.to_bytes();
    // A first manifest of another roster. The manifest held does not name its hash.
    let other = World::new(&[1, 2, 3], 3, &[CENTRE]).bytes();
    let at = find(&state, &first);
    let swapped = rewritten(&state, |b| drop(b.splice(at - 4..at + first.len(), [(other.len() as u32).to_be_bytes().to_vec(), other.clone()].concat())));
    assert_eq!(stored(&swapped), Refused::Stored("the manifest before is not the one before"));
}

#[test]
fn a_seal_filed_under_another_centre_is_refused() {
    let mut r = roster();
    r.round(NOW);
    let seals = r.hand_over(add_five);
    let state = r.wits[0].w.to_bytes();
    // The number a seal is filed under, then its length, then the seal.
    let at = find(&state, &seals[0]);
    assert_eq!(&state[at - 6..at - 4], &CENTRE.to_be_bytes());
    assert_eq!(stored(&rewritten(&state, |b| b[at - 5] = 8)), Refused::Stored("a seal is not its centre's"));
}

#[test]
fn objections_out_of_order_and_one_objection_twice_are_refused() {
    let (_, mut w, _) = holding();
    let with_one = w.w.to_bytes().len();
    w.object(&objection(CENTRE, &withdrawal(&site_key("a.example"), site_id("a.example"), identity(&key("new")), DUE))).unwrap();
    let state = w.w.to_bytes();
    // The objections are the last of a centre's record, and each is as long as the other.
    // After them comes the count of the seals, which is zero, and the checksum.
    let len = state.len() - with_one;
    let end = state.len() - 32 - 2;
    let (first, second) = (state[end - 2 * len..end - len].to_vec(), state[end - len..end].to_vec());
    assert_ne!(first, second);
    let swapped = rewritten(&state, |b| drop(b.splice(end - 2 * len..end, [second.clone(), first.clone()].concat())));
    assert_eq!(stored(&swapped), Refused::Stored("the objections are not in order"));
    let twice = rewritten(&state, |b| drop(b.splice(end - len..end, first.clone())));
    assert_eq!(stored(&twice), Refused::Stored("the objections are not in order"));
}
