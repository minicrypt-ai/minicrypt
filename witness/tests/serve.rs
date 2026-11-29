//! What a witness hears and what it serves: objections (10.7), the answers to the
//! `GET`s of section 7 of the profile, and the one function that takes any request body.

mod common;

use common::*;
use minicrypt_core::layer5::*;
use minicrypt_core::structs::Wire;
use minicrypt_core::wire::{header, to_hex, ty};
use minicrypt_witness::Refused;

const DUE: u64 = NOW + WEEK;

/// Witness 1 has signed one snapshot, dated `NOW`. It holds two sites, and announces a new
/// key for the first, due at `DUE`.
fn holding() -> (World, Wit, Centre) {
    let world = World::new(&[1, 2, 3, 4], 3, &[CENTRE]);
    let mut w = Wit::new(&world, 1);
    let mut c = Centre::new(CENTRE, &world);
    c.add("a.example");
    c.add("b.example");
    c.announce("a.example", &key("new"), DUE);
    c.publish(NOW);
    w.sign(&c.ask_last(), NOW).unwrap();
    (world, w, c)
}

fn named() -> Withdrawal {
    withdrawal(&site_key("a.example"), site_id("a.example"), identity(&key("new")), DUE)
}

// ------------------------------------------------------------------ objections

#[test]
fn an_objection_is_taken_to_an_announcement_the_registry_held_shows_under_the_key_that_signed() {
    let (_, mut w, mut c) = holding();
    assert_eq!(w.object(&objection(CENTRE, &named())), Ok(()));
    assert_eq!(w.view(CENTRE).objections, 1);
    // Heard twice, it is one objection.
    let state = w.w.to_bytes();
    assert_eq!(w.object(&objection(CENTRE, &named())), Ok(()));
    assert!(w.w.to_bytes() == state);
    assert_eq!(w.view(CENTRE).objections, 1);
    // It is kept through a restart, and the witness holds the centre to it.
    w.restart();
    assert_eq!(w.view(CENTRE).objections, 1);
    assert_eq!(w.sign(&request(1, &[c.draft(NOW + HOUR)]), NOW + HOUR), Err(Refused::Withdrawn));
    c.drop_announcement("a.example");
    assert!(w.sign(&request(1, &[c.draft(NOW + HOUR)]), NOW + HOUR).is_ok());
}

#[test]
fn an_objection_is_refused_where_the_registry_held_does_not_show_its_signer() {
    let (world, mut w, _) = holding();
    let site = site_id("a.example");
    // A site the registry does not hold.
    let absent = withdrawal(&site_key("c.example"), site_id("c.example"), identity(&key("new")), DUE);
    assert_eq!(w.object(&objection(CENTRE, &absent)), Err(Refused::NoSuchSite));
    // Signed by the key that was announced, by a stranger's, and by another site's owner.
    for signer in [key("new"), key("a stranger"), site_key("b.example")] {
        assert_eq!(w.object(&objection(CENTRE, &withdrawal(&signer, site, identity(&key("new")), DUE))), Err(Refused::ObjectionKey));
    }
    // The owner's key, and a signature that does not verify.
    let mut flipped = named();
    flipped.signature.0[0] ^= 1;
    assert_eq!(w.object(&objection(CENTRE, &flipped)), Err(Refused::ObjectionSignature));
    // The owner's signature on another statement, written over to name the announcement.
    let mut moved = withdrawal(&site_key("a.example"), site, identity(&key("new")), DUE + 1);
    moved.pending_from = DUE;
    assert_eq!(w.object(&objection(CENTRE, &moved)), Err(Refused::ObjectionSignature));
    let mut other_site = withdrawal(&site_key("a.example"), site_id("b.example"), identity(&key("new")), DUE);
    other_site.site_id = minicrypt_core::wire::Bytes(site);
    assert_eq!(w.object(&objection(CENTRE, &other_site)), Err(Refused::ObjectionSignature));
    // The owner's signature on the same bytes under another label.
    let mut relabelled = named();
    relabelled.signature = signed_by(&site_key("a.example"), &snapshot_signed(&relabelled.before_signature()));
    assert_eq!(w.object(&objection(CENTRE, &relabelled)), Err(Refused::ObjectionSignature));
    // A centre the witness holds no registry of.
    assert_eq!(w.object(&objection(8, &named())), Err(Refused::NoRegistry));
    let mut fresh = Wit::new(&world, 2);
    assert_eq!(fresh.object(&objection(CENTRE, &named())), Err(Refused::NoRegistry));
    // Not a `WitnessWithdrawal`.
    let whole = objection(CENTRE, &named());
    assert!(matches!(w.object(&whole[..whole.len() - 1]), Err(Refused::Malformed(_))));
    assert!(matches!(w.object(&named().encode().unwrap()), Err(Refused::Malformed(_))));
    assert_eq!(w.view(CENTRE).objections, 0);
    assert_eq!(w.object(&whole), Ok(()));
}

#[test]
fn an_objection_to_an_announcement_the_registry_held_does_not_show_is_refused() {
    // 10.7: "A witness takes an objection only to an announcement that the registry it holds
    // shows, under the key that signed the objection. It refuses any other."
    let (_, mut w, mut c) = holding();
    let (a, b) = (site_id("a.example"), site_id("b.example"));
    let owner = site_key("a.example");
    // Another date, another key, and no key at all, each signed by the owner.
    for (pending, date) in [(identity(&key("new")), DUE + 1), (identity(&key("new")), DUE - 1), (identity(&key("other")), DUE), ([0; 32], DUE), ([0; 32], 0)] {
        assert_eq!(w.object(&objection(CENTRE, &withdrawal(&owner, a, pending, date))), Err(Refused::ObjectionAnnouncement));
    }
    // A site that announces nothing: the same announcement, and one that names no key.
    let later = withdrawal(&site_key("b.example"), b, identity(&key("thief")), NOW + HOUR + WEEK);
    assert_eq!(w.object(&objection(CENTRE, &later)), Err(Refused::ObjectionAnnouncement));
    assert_eq!(w.object(&objection(CENTRE, &withdrawal(&site_key("b.example"), b, [0; 32], 0))), Err(Refused::ObjectionAnnouncement));
    assert_eq!(w.view(CENTRE).objections, 0);
    // The witness takes a registry that shows it, and then the objection.
    c.announce("b.example", &key("thief"), NOW + HOUR + WEEK);
    c.publish(NOW + HOUR);
    w.sign(&c.ask_last(), NOW + HOUR).unwrap();
    assert_eq!(w.object(&objection(CENTRE, &later)), Ok(()));
    assert_eq!(w.view(CENTRE).objections, 1);
}

#[test]
fn an_objection_is_taken_for_a_centre_the_witness_has_not_started_under_its_manifest() {
    // 10.7: "It takes one for a centre it holds a registry for, whether or not it has started
    // that centre under its manifest."
    let (mut world, mut w, _) = holding();
    w.manifest(&world.next(add_five)).unwrap();
    assert!(!w.view(CENTRE).started);
    assert_eq!(w.object(&objection(CENTRE, &named())), Ok(()));
    assert_eq!(w.view(CENTRE).objections, 1);
}

#[test]
fn an_objection_is_spent_when_the_witness_signs_a_registry_that_shows_neither() {
    // 10.7: "An objection is spent when the witness signs a registry that shows neither: the
    // centre gave way."
    let (_, mut w, mut c) = holding();
    w.object(&objection(CENTRE, &named())).unwrap();
    // The centre drops the announcement, and an hour later makes it again.
    c.drop_announcement("a.example");
    c.publish(NOW + HOUR);
    w.sign(&c.ask_last(), NOW + HOUR).unwrap();
    assert_eq!(w.view(CENTRE).objections, 0);
    assert_eq!(w.objection(CENTRE, "a.example"), None);
    // "An announcement that is made again is a new one, and the owner objects again."
    let again = NOW + 2 * HOUR + WEEK;
    c.announce("a.example", &key("new"), again);
    c.publish(NOW + 2 * HOUR);
    assert!(w.sign(&c.ask_last(), NOW + 2 * HOUR).is_ok());
    assert_eq!(w.object(&objection(CENTRE, &named())), Err(Refused::ObjectionAnnouncement));
    let objects_again = withdrawal(&site_key("a.example"), site_id("a.example"), identity(&key("new")), again);
    assert_eq!(w.object(&objection(CENTRE, &objects_again)), Ok(()));
    w.restart();
    assert_eq!(w.sign(&request(1, &[c.draft(NOW + 3 * HOUR)]), NOW + 3 * HOUR), Err(Refused::Withdrawn));
    assert_eq!(w.view(CENTRE).objections, 1);
}

#[test]
fn a_witness_serves_the_objection_it_holds_for_a_site_to_whoever_asks() {
    let (mut world, mut w, mut c) = holding();
    let hex = to_hex(&site_id("a.example"));
    let path = format!("/witness/7/objection/{hex}");
    // Section 7.1 of the profile: "404 if it holds none".
    assert_eq!(w.w.get(&path), None);
    w.object(&objection(CENTRE, &named())).unwrap();
    // 10.7: "A witness holds an objection as the owner signed it: the `Withdrawal`, and nothing
    // of the message that brought it. It serves it to whoever asks." It is served as a
    // `WitnessWithdrawal` (12.11).
    let served = WitnessWithdrawal::decode(&w.w.get(&path).unwrap()).unwrap();
    assert_eq!((served.centre_id, &served.withdrawal), (CENTRE, &named()));
    assert_eq!(w.w.objection(CENTRE, &site_id("a.example")), Some(objection(CENTRE, &named())));
    // Serving is a read.
    let state = w.w.to_bytes();
    let _ = w.w.get(&path);
    assert!(w.w.to_bytes() == state);
    // For that site at that centre, at that path and no other.
    let other = to_hex(&site_id("b.example"));
    let upper = hex.to_uppercase();
    let bad = [
        format!("/witness/7/objection/{other}"),
        format!("/witness/8/objection/{hex}"),
        "/witness/7/objection".to_string(),
        "/witness/7/objection/".to_string(),
        format!("/witness/7/objections/{hex}"),
        format!("/witness/7/objection/{upper}"),
        format!("/witness/7/objection/{}", &hex[..31]),
        format!("/witness/7/objection/{}", &hex[..30]),
        format!("/witness/7/objection/{hex}0"),
        format!("/witness/7/objection/{hex}/"),
        format!("/witness/7/objection/{hex}/x"),
        format!("/witness/07/objection/{hex}"),
        format!("/witness/7/withdrawal/{hex}"),
    ];
    for path in bad {
        assert_eq!(w.w.get(&path), None, "{path}");
    }
    // It is served across a restart, and by a witness that serves no snapshot: under a new
    // manifest, before it has signed.
    w.restart();
    w.manifest(&world.next(|_| {})).unwrap();
    assert_eq!(w.w.snapshot(CENTRE), None);
    assert_eq!(w.w.get(&path), Some(objection(CENTRE, &named())));
    // Spent, it is served no longer.
    let seals: Vec<Vec<u8>> = (2..=4).map(|id| seal_at(id, c.last(), c.last(), Vec::new(), &world.hash())).collect();
    w.start(&start_message(CENTRE, &seals, &[]), NOW).unwrap();
    c.manifest = (2, world.hash());
    c.drop_announcement("a.example");
    c.publish(NOW + HOUR);
    w.sign(&c.ask_last(), NOW + HOUR).unwrap();
    assert_eq!(w.w.get(&path), None);
}

// ------------------------------------------------------------------ what a witness serves

#[test]
fn a_witness_serves_its_latest_snapshot_with_the_centres_signature_and_its_own() {
    let (world, mut w, mut c) = holding();
    let fresh = Wit::new(&world, 2);
    assert_eq!(fresh.w.snapshot(CENTRE), None);
    assert_eq!(fresh.w.get("/witness/7/snapshot"), None);
    let first = c.last().clone();
    let own = w.sign(&c.ask_last(), NOW).unwrap();
    let served = SnapshotMessage::decode(&w.w.get("/witness/7/snapshot").unwrap()).unwrap().shown;
    assert_eq!(served, ShownSnapshot { snapshot: first.snapshot.clone(), flags: 1, signature: first.signature.clone(), witness_signatures: vec![own], leaves: None });
    assert_eq!(w.w.snapshot(8), None);
    // "Serving is a read and makes no signature": it changes nothing.
    let state = w.w.to_bytes();
    let _ = w.w.get("/witness/7/snapshot");
    assert!(w.w.to_bytes() == state);
    // A refused snapshot is not served, and the one before it still is.
    let mut bad = c.draft(NOW + HOUR);
    bad.snapshot.n += 1;
    c.resign(&mut bad);
    assert_eq!(w.sign(&request(1, &[bad]), NOW + HOUR), Err(Refused::Leaves));
    assert_eq!(SnapshotMessage::decode(&w.w.snapshot(CENTRE).unwrap()).unwrap().shown.snapshot, first.snapshot);
    let second = c.publish(NOW + HOUR);
    w.sign(&c.ask_last(), NOW + HOUR).unwrap();
    assert_eq!(SnapshotMessage::decode(&w.w.snapshot(CENTRE).unwrap()).unwrap().shown.snapshot, second.snapshot);
}

#[test]
fn a_witness_serves_a_registry_only_over_its_own_signature_under_the_manifest_it_holds() {
    // 10.5: "A witness that has signed nothing for a centre under the manifest it holds serves
    // no snapshot and no proof for it." Anybody on the path could say what the snapshot says.
    let mut r = roster();
    let site = r.centre.add("a.example");
    let last = r.round(NOW);
    let proof = format!("/witness/7/site/{}", to_hex(&site));
    let absent = format!("/witness/7/site/{}", to_hex(&site_id("absent.example")));
    let serves = |w: &Wit| (w.w.get("/witness/7/snapshot").is_some(), w.w.get(&proof).is_some(), w.w.get(&absent).is_some());
    assert_eq!(serves(&r.wits[0]), (true, true, true));
    // "A witness that takes a new manifest serves no signature it made under the old one".
    let seals = r.hand_over(add_five);
    assert_eq!(serves(&r.wits[0]), (false, false, false));
    // Started, it has still signed nothing under the new manifest.
    r.wits[0].start(&start_message(CENTRE, &seals[1..], &[]), NOW).unwrap();
    assert_eq!(serves(&r.wits[0]), (false, false, false));
    // "A snapshot it took on other witnesses' word ... is not served until it signs it again."
    let mut five = Wit::late(&r.world, 5);
    five.start(&start_message(CENTRE, &seals[..3], std::slice::from_ref(&last)), NOW).unwrap();
    assert_eq!(five.view(CENTRE).checked, Some(point(&last)));
    assert_eq!(serves(&five), (false, false, false));
    for w in [&mut r.wits[0], &mut five] {
        let own = w.sign(&request(1, std::slice::from_ref(&last)), NOW).unwrap();
        assert_eq!(serves(w), (true, true, true));
        // With its signature under the manifest it now holds.
        let served = w.served(CENTRE).unwrap();
        assert_eq!((served.signature, served.witness_signatures), (last.signature.clone(), vec![own.clone()]));
        assert!(verifies(&own, w.id, &last.snapshot, &r.world.hash()));
    }
}

/// A `SiteAnswer` from a witness: a proof alone, under the snapshot it serves.
fn answer(w: &Wit, name: &str) -> (Snapshot, Vec<ProofLeaf>) {
    let snapshot = SnapshotMessage::decode(&w.w.snapshot(CENTRE).unwrap()).unwrap().shown.snapshot;
    let a = SiteAnswer::decode(&w.w.get(&format!("/witness/7/site/{}", to_hex(&site_id(name)))).unwrap()).unwrap();
    assert_eq!((a.centre_id, a.seq, a.present, &a.signed), (CENTRE, snapshot.seq, 0, &None));
    for leaf in &a.proof.leaves {
        assert_eq!(leaf.root(snapshot.n).unwrap(), snapshot.root.0, "a leaf of the proof does not make the root");
    }
    (snapshot, a.proof.leaves)
}

#[test]
fn a_witness_serves_a_proof_for_any_key() {
    let (_, w, c) = holding();
    // A key that is present: its leaf.
    for name in ["a.example", "b.example"] {
        let (_, leaves) = answer(&w, name);
        assert_eq!(leaves.len(), 1);
        assert_eq!((leaves[0].leaf.registry, leaves[0].leaf.key.0), (registry::SITES, site_id(name)));
        assert_eq!(leaves[0].leaf.value.0, c.sites[&site_id(name)].encode().unwrap());
    }
    // A key that is absent: the two leaves either side of where it would be.
    let mut seen = [false; 3];
    for i in 0..200 {
        let name = format!("absent-{i}.example");
        let id = site_id(&name);
        let (snapshot, leaves) = answer(&w, &name);
        assert_eq!(leaves.len(), 2);
        assert_eq!(leaves[0].index + 1, leaves[1].index);
        let below = (leaves[0].leaf.registry, leaves[0].leaf.key.0);
        let above = (leaves[1].leaf.registry, leaves[1].leaf.key.0);
        assert!(below < (registry::SITES, id) && (registry::SITES, id) < above);
        // Below every site, between the two, and above both.
        seen[leaves[0].index as usize] = true;
        assert_eq!(snapshot.n, 4);
    }
    assert_eq!(seen, [true; 3]);
}

#[test]
fn a_get_is_answered_only_at_the_paths_of_the_profile() {
    let mut r = roster();
    let site = r.centre.add("a.example");
    r.round(NOW);
    let last = r.round(NOW + 60);
    let seals = r.hand_over(add_five);
    // The witness serves what it has signed under the manifest it holds.
    r.wits[0].start(&start_message(CENTRE, &seals[1..], &[]), NOW + 60).unwrap();
    r.wits[0].sign(&request(1, &[last]), NOW + 60).unwrap();
    let w = &r.wits[0].w;
    let hex = to_hex(&site);
    for good in ["/witness/7/snapshot".to_string(), format!("/witness/7/site/{hex}"), "/witness/7/seal/2".to_string()] {
        assert!(w.get(&good).is_some(), "{good}");
    }
    assert_eq!(w.get("/witness/7/seal/2"), Some(seals[0].clone()));
    let upper = hex.to_uppercase();
    let bad = [
        "",
        "/",
        "/witness",
        "/witness/",
        "/witness/7",
        "/witness/7/",
        "/witness//snapshot",
        "witness/7/snapshot",
        "//witness/7/snapshot",
        "/witness/7/snapshot/",
        "/witness/7/snapshot/x",
        "/witness/7/snapshot?x=1",
        "/witness/7/Snapshot",
        "/witness/7/snapshots",
        // Section 7.1 of the profile: "A number in decimal has no leading zero."
        "/witness/07/snapshot",
        "/witness/+7/snapshot",
        "/witness/7 /snapshot",
        "/witness/0x7/snapshot",
        "/witness/8/snapshot",
        "/witness/65543/snapshot",
        "/witness/7/seal",
        "/witness/7/seal/",
        "/witness/7/seal/02",
        "/witness/7/seal/1",
        "/witness/7/seal/3",
        "/witness/7/seal/2/",
        "/witness/7/seal/2/x",
        "/witness/7/seal/4294967298",
        "/witness/8/seal/2",
        "/witness/7/site",
        "/witness/7/site/",
        // A centre's paths.
        "/centre/7/snapshot",
        "/manifest",
        "/policy",
    ];
    for path in bad {
        assert_eq!(w.get(path), None, "{path}");
    }
    // "Hex digits are lower-case", and a `site_id` is 16 bytes.
    for path in [format!("/witness/7/site/{upper}"), format!("/witness/7/site/{}", &hex[..31]), format!("/witness/7/site/{}", &hex[..30]), format!("/witness/7/site/{hex}0"), format!("/witness/7/site/{hex}00"), format!("/witness/7/site/{hex}/"), format!("/witness/7/site/{hex}/x"), format!("/witness/8/site/{hex}"), format!("/witness/7/site/{}g", &hex[..31])] {
        assert_eq!(w.get(&path), None, "{path}");
    }
}

// ------------------------------------------------------------------ one body, one answer

#[test]
fn a_request_to_sign_is_answered_with_a_witness_signature() {
    let (world, mut w, mut c) = holding();
    c.publish(NOW + HOUR);
    let h = w.w.handle(&c.ask_last(), NOW + HOUR, &w.sk, None);
    assert_eq!(h.refused, None);
    let sig = WitnessSignature::decode(&h.body).unwrap();
    assert!(verifies(&sig, 1, &c.last().snapshot, &world.hash()));
    assert_eq!(h.body.len(), 29_800);
    // What is to be stored is the state that signed.
    assert!(h.state == Some(w.w.to_bytes()));
}

#[test]
fn every_refusal_is_answered_with_the_same_six_bytes() {
    let (_, mut w, mut c) = holding();
    let refused = header(ty::REFUSED).to_vec();
    let before = w.w.to_bytes();
    c.publish(NOW + HOUR);
    let good = c.ask_last();
    let mut forged = c.last().clone();
    forged.signature = Some(signed_by(&key("somebody else"), &forged.snapshot.signed_message()));
    let cases: Vec<(Vec<u8>, u64, Refused)> = vec![
        (good.clone(), NOW + HOUR + 301, Refused::Clock),
        (request(1, &[forged]), NOW + HOUR, Refused::CentreSignature),
        (objection(CENTRE, &withdrawal(&key("a stranger"), site_id("a.example"), [1; 32], DUE)), NOW, Refused::ObjectionKey),
        (start_message(CENTRE, &[], &[]), NOW, Refused::AlreadyStarted),
        // A catch-up, at a witness whose operator has not said it may catch up.
        (c.ask_catch_up(1), NOW + HOUR, Refused::CatchUpOff),
    ];
    for (body, now, why) in cases {
        let h = w.w.handle(&body, now, &w.sk, None);
        assert_eq!((h.refused, &h.body, h.state.is_none()), (Some(why), &refused, true));
    }
    // Section 3 of the profile: "A party answers `Refused` to a type it does not serve."
    // A witness "holds no policy table (section 10.3), and is sent none" (section 7.2).
    let world = World::new(&[1, 2, 3, 4], 3, &[CENTRE]);
    let table = world.table_signed(&world.table(1, NOW), &[0, 1]);
    let not_served = [table, c.last().snapshot.encode().unwrap(), SnapshotMessage { shown: ShownSnapshot { flags: 0, signature: None, witness_signatures: vec![], leaves: None, snapshot: c.last().snapshot.clone() } }.encode().unwrap(), named().encode().unwrap(), refused.clone()];
    for body in not_served {
        let h = w.w.handle(&body, NOW, &w.sk, None);
        assert_eq!((h.refused, &h.body, h.state.is_none()), (Some(Refused::Type), &refused, true));
    }
    // And to what is no message at all.
    for body in [vec![], vec![0; 5], vec![0; 6], b"GET / HTTP/1.1".to_vec(), good[..good.len() - 1].to_vec(), [good.clone(), vec![0]].concat()] {
        let h = w.w.handle(&body, NOW + HOUR, &w.sk, None);
        assert!(matches!(h.refused, Some(Refused::Malformed(_))));
        assert_eq!((&h.body, h.state.is_none()), (&refused, true));
    }
    // A signing key that is not this witness's.
    let h = w.w.handle(&good, NOW + HOUR, &witness_key(2), None);
    assert_eq!((h.refused, &h.body, h.state.is_none()), (Some(Refused::Key), &refused, true));
    assert!(w.w.to_bytes() == before);
}

#[test]
fn the_refusal_that_stops_a_witness_carries_the_state_to_store() {
    let (_, mut w, c) = holding();
    let mut second = c.last().clone();
    second.snapshot.time += 7;
    c.resign(&mut second);
    let h = w.w.handle(&request(1, &[second]), NOW, &w.sk, None);
    assert_eq!((h.refused, h.body), (Some(Refused::TwoHistories), header(ty::REFUSED).to_vec()));
    assert!(h.state == Some(w.w.to_bytes()));
    assert!(w.view(CENTRE).stopped);
}

#[test]
fn a_catch_up_a_start_an_objection_and_a_manifest_are_answered_with_nothing() {
    let mut r = roster();
    r.centre.add("a.example");
    r.centre.announce("a.example", &key("new"), DUE);
    r.round(NOW);
    r.round_of(NOW + HOUR, &[0, 1, 2]);
    let sk = witness_key(4);
    let empty = |w: &mut W, body: &[u8], now: u64| {
        let h = w.handle(body, now, &sk, None);
        assert_eq!((h.refused, h.body.len()), (None, 0));
        assert!(h.state == Some(w.to_bytes()));
    };
    // The same catch-up is refused until the operator has said the witness may catch up, and
    // no message says that for the operator.
    let catch_up = r.centre.ask_catch_up(1);
    assert_eq!(r.wits[3].w.handle(&catch_up, NOW + HOUR, &sk, None).refused, Some(Refused::CatchUpOff));
    r.wits[3].allow(CENTRE).unwrap();
    empty(&mut r.wits[3].w, &catch_up, NOW + HOUR);
    assert_eq!(r.wits[3].view(CENTRE).checked.map(|p| p.seq), Some(2));
    empty(&mut r.wits[3].w, &objection(CENTRE, &named()), NOW + HOUR);
    let manifest = r.world.next(add_five);
    for i in 0..3 {
        r.wits[i].manifest(&manifest).unwrap();
    }
    empty(&mut r.wits[3].w, &manifest, NOW + HOUR);
    assert_eq!(r.wits[3].w.manifest().0, 2);
    let seals: Vec<Vec<u8>> = (0..3).map(|i| r.wits[i].seal(CENTRE).unwrap()).collect();
    let start = start_message(CENTRE, &seals, &r.centre.chain);
    empty(&mut r.wits[3].w, &start, NOW + HOUR);
    assert!(r.wits[3].view(CENTRE).started);
}
