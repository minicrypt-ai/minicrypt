//! Sections 10.3 and 10.10: a witness as a reader of manifests. It reads no policy table.

mod common;

use common::*;
use minicrypt_core::layer5::*;
use minicrypt_core::structs::Wire;
use minicrypt_core::wire::Bytes;
use minicrypt_witness::Refused;

fn world() -> (World, Wit) {
    let world = World::new(&[1, 2, 3, 4], 3, &[CENTRE]);
    let w = Wit::new(&world, 1);
    (world, w)
}

// ------------------------------------------------------------------ the pinned manifest

#[test]
fn a_witness_starts_from_a_manifest_it_was_given() {
    let (world, w) = world();
    assert_eq!(w.w.manifest(), (1, world.hash()));
    assert_eq!(w.w.key(), public(&witness_key(1)));
    assert_eq!((w.w.witness_id(), w.w.centre_ids()), (Some(1), vec![CENTRE]));
    let v = w.view(CENTRE);
    assert!(v.started && !v.stopped);
    assert_eq!((v.signed, v.head, v.checked, v.objections), (None, None, None, 0));
}

#[test]
fn a_pinned_manifest_is_the_first_only_if_its_number_and_its_parent_both_say_so() {
    let (mut world, _) = world();
    let key = public(&witness_key(1));
    let first = world.bytes();
    let mut orphan = world.held().clone();
    orphan.version = 2;
    assert!(matches!(W::new(key, &orphan.encode().unwrap(), None), Err(Refused::Input(_))));
    let mut child = world.held().clone();
    child.prev = Bytes(world.hash());
    assert!(matches!(W::new(key, &child.encode().unwrap(), None), Err(Refused::Input(_))));
    assert!(matches!(W::new(key, &first[..first.len() - 1], None), Err(Refused::Malformed(_))));
    assert!(W::new(key, &first, None).is_ok());
    // The first has no manifest before it.
    assert!(matches!(W::new(key, &first, Some(&first)), Err(Refused::Input(_))));

    world.next(|_| {});
    world.next(|_| {});
    let all: Vec<Vec<u8>> = world.manifests.iter().map(|m| m.encode().unwrap()).collect();
    // The manifest before is the one the pinned manifest names.
    assert!(W::new(key, &all[2], Some(&all[1])).is_ok());
    assert!(W::new(key, &all[2], None).is_ok());
    assert!(matches!(W::new(key, &all[2], Some(&all[0])), Err(Refused::Input(_))));
    assert!(matches!(W::new(key, &all[2], Some(&all[2])), Err(Refused::Input(_))));
    let mut other = world.manifests[1].clone();
    other.issued_at += 1;
    assert!(matches!(W::new(key, &all[2], Some(&other.encode().unwrap())), Err(Refused::Input(_))));
    assert!(matches!(W::new(key, &all[2], Some(&all[1][..40])), Err(Refused::Malformed(_))));
}

// ------------------------------------------------------------------ the next manifest

#[test]
fn a_witness_takes_the_next_manifest() {
    let (mut world, mut w) = world();
    let msg = world.next(|_| {});
    assert_eq!(w.manifest(&msg), Ok(vec![CENTRE]));
    assert_eq!(w.w.manifest(), (2, world.hash()));
    // The manifest held is not taken twice.
    assert_eq!(w.manifest(&msg), Err(Refused::ManifestHeld));
    // Nor is the one before taken again.
    let first = world.message(&world.manifests[0], &[0, 1]);
    assert_eq!(w.manifest(&first), Err(Refused::ManifestNotNext));
    let third = world.next(|_| {});
    assert_eq!(w.manifest(&third), Ok(vec![]));
    assert_eq!(w.w.manifest(), (3, world.hash()));
}

#[test]
fn the_signing_key_handed_in_with_a_manifest_is_the_witnesss() {
    let (mut world, mut w) = world();
    let msg = world.next(|_| {});
    let before = w.w.to_bytes();
    assert_eq!(w.w.take_manifest(&msg, &witness_key(2), None).unwrap_err().why, Refused::Key);
    assert_eq!(w.w.take_manifest(&msg, &[0; 31], None).unwrap_err().why, Refused::Key);
    assert!(w.w.to_bytes() == before);
    assert!(w.manifest(&msg).is_ok());
}

#[test]
fn only_the_next_manifest_is_taken() {
    let (world, mut w) = world();
    let good = world.draft(|_| {});
    // "Numbered one above the one it holds".
    for version in [0, 1, 3, u32::MAX] {
        let m = world.draft(|m| m.version = version);
        assert_eq!(w.manifest(&world.message(&m, &[0, 1])), Err(Refused::ManifestNotNext), "{version}");
    }
    // "Naming the hash of the one it holds".
    for prev in [[0; 64], [5; 64]] {
        let m = world.draft(|m| m.prev = Bytes(prev));
        assert_eq!(w.manifest(&world.message(&m, &[0, 1])), Err(Refused::ManifestPrev));
    }
    // "Dated later".
    let held = world.held().issued_at;
    for issued_at in [0, held - 1, held] {
        let m = world.draft(|m| m.issued_at = issued_at);
        assert_eq!(w.manifest(&world.message(&m, &[0, 1])), Err(Refused::ManifestDate));
    }
    let m = world.draft(|m| m.issued_at = held + 1);
    assert!(Wit::new(&world, 1).manifest(&world.message(&m, &[0, 1])).is_ok());
    assert!(w.manifest(&world.message(&good, &[0, 1])).is_ok());
}

#[test]
fn a_manifest_needs_a_threshold_of_the_governance_keys_of_the_manifest_held() {
    let (world, mut w) = world();
    let m = world.draft(|_| {});
    let signature = |i: usize, by: &[u8; 32], message: &[u8]| GovSignature { key_index: i as u8, signature: signed_by(by, message) };
    let message = |signatures: Vec<GovSignature>| ManifestMessage { manifest: m.clone(), signatures: GovSignatures(signatures) }.to_bytes_unchecked();
    let good = |i: usize| signature(i, &world.gov[i], &m.signed_message());
    // The threshold is two of three.
    assert_eq!(w.manifest(&message(vec![good(0)])), Err(Refused::ManifestSignatures));
    assert_eq!(w.manifest(&message(vec![good(2)])), Err(Refused::ManifestSignatures));
    // One key signs under two places.
    assert_eq!(w.manifest(&message(vec![good(0), signature(1, &world.gov[0], &m.signed_message())])), Err(Refused::ManifestSignatures));
    // A place the manifest held does not have.
    assert_eq!(w.manifest(&message(vec![good(0), signature(3, &world.gov[1], &m.signed_message())])), Err(Refused::ManifestSignatures));
    // A signature on another manifest, and one on these bytes under the label of a table.
    let other = world.draft(|m| m.issued_at += 1);
    assert_eq!(w.manifest(&message(vec![good(0), signature(1, &world.gov[1], &other.signed_message())])), Err(Refused::ManifestSignatures));
    assert_eq!(w.manifest(&message(vec![good(0), signature(1, &world.gov[1], &policy_signed(&m.to_bytes_unchecked()))])), Err(Refused::ManifestSignatures));
    // Keys that are not governance's.
    assert_eq!(w.manifest(&message(vec![signature(0, &key("a"), &m.signed_message()), signature(1, &key("b"), &m.signed_message())])), Err(Refused::ManifestSignatures));
    // 12.11: "One that does not verify is not counted and refuses nothing."
    let mut bad = good(1);
    bad.signature.0[0] ^= 1;
    assert_eq!(w.manifest(&message(vec![good(0), bad.clone()])), Err(Refused::ManifestSignatures));
    assert!(Wit::new(&world, 1).manifest(&message(vec![good(0), bad, good(2)])).is_ok());
    assert!(Wit::new(&world, 1).manifest(&message(vec![good(1), good(2)])).is_ok());
    assert!(w.manifest(&message(vec![good(0), good(1), good(2)])).is_ok());
}

#[test]
fn a_manifest_that_changes_the_governance_keys_is_signed_by_the_keys_before() {
    let (mut world, mut w) = world();
    let new_keys = [key("gov 3"), key("gov 4"), key("gov 5")];
    let m = world.draft(|m| m.gov_keys = new_keys.iter().map(|k| Bytes(public(k))).collect());
    let by_new = GovSignatures((0..2).map(|i| GovSignature { key_index: i as u8, signature: signed_by(&new_keys[i], &m.signed_message()) }).collect());
    assert_eq!(w.manifest(&ManifestMessage { manifest: m.clone(), signatures: by_new }.to_bytes_unchecked()), Err(Refused::ManifestSignatures));
    assert!(w.manifest(&world.message(&m, &[0, 1])).is_ok());
    // The one after is signed by the new keys.
    world.manifests.push(m);
    let next = world.draft(|_| {});
    assert_eq!(w.manifest(&world.message(&next, &[0, 1])), Err(Refused::ManifestSignatures));
    world.gov = new_keys.to_vec();
    assert!(w.manifest(&world.message(&next, &[0, 1])).is_ok());
}

#[test]
fn a_second_manifest_under_the_number_held_validly_signed_is_governance_signing_twice() {
    let (mut world, mut w) = world();
    let other = world.draft(|m| m.issued_at += 7);
    let msg = world.next(|_| {});
    w.manifest(&msg).unwrap();
    let held = w.w.manifest();
    // 10.3: "The reader keeps what it holds and tells its owner."
    let first = World { gov: world.gov.clone(), manifests: world.manifests[..1].to_vec() };
    assert_eq!(w.manifest(&first.message(&other, &[0, 1])), Err(Refused::GovernanceTwice));
    assert_eq!(w.w.manifest(), held);
    // Without a threshold of signatures it is a manifest that is not the next.
    assert_eq!(w.manifest(&first.message(&other, &[0])), Err(Refused::ManifestNotNext));
    // So is one that names another parent.
    let orphan = first.draft(|m| m.prev = Bytes([5; 64]));
    assert_eq!(w.manifest(&first.message(&orphan, &[0, 1])), Err(Refused::ManifestNotNext));
}

#[test]
fn a_manifest_never_drops_a_centre() {
    let world = World::new(&[1, 2, 3, 4], 3, &[7, 8]);
    let mut w = Wit::new(&world, 1);
    // 10.10: a centre that stops is given another status, and stays.
    let m = world.draft(|m| {
        m.centres.remove(0);
    });
    assert_eq!(w.manifest(&world.message(&m, &[0, 1])), Err(Refused::ManifestDropsCentre));
    let m = world.draft(|m| {
        m.centres.remove(1);
    });
    assert_eq!(w.manifest(&world.message(&m, &[0, 1])), Err(Refused::ManifestDropsCentre));
    let m = world.draft(|m| m.centres[1].centre_id = 9);
    assert_eq!(w.manifest(&world.message(&m, &[0, 1])), Err(Refused::ManifestDropsCentre));
    let m = world.draft(|m| {
        m.centres[1].status = 3;
        m.centres[0].key = Bytes(public(&key("another key")));
        m.centres.push(ManifestCentre { centre_id: 9, operator_id: 9, status: 1, key: Bytes(public(&centre_key(9))) });
    });
    assert_eq!(w.manifest(&world.message(&m, &[0, 1])), Ok(vec![7, 8]));
    assert_eq!(w.w.centre_ids(), vec![7, 8, 9]);
}

#[test]
fn a_manifest_never_drops_the_witnesses() {
    let (world, mut w) = world();
    let m = world.draft(|m| {
        m.witnesses.clear();
        m.quorum = 0;
    });
    assert_eq!(w.manifest(&world.message(&m, &[0, 1])), Err(Refused::ManifestDropsWitnesses));
    // Another roster is not none.
    let m = world.draft(|m| {
        m.witnesses = (5..=8).map(|id| ManifestWitness { witness_id: id, operator_id: 100 + id, key: Bytes(public(&witness_key(id))) }).collect();
    });
    assert_eq!(w.manifest(&world.message(&m, &[0, 1])), Ok(vec![CENTRE]));
    assert_eq!(w.w.witness_id(), None);
    // A manifest with no witnesses may be followed by another with none.
    let world = World::new(&[], 0, &[CENTRE]);
    let mut w = Wit::new(&world, 1);
    assert!(w.manifest(&world.message(&world.draft(|_| {}), &[0, 1])).is_ok());
}

#[test]
fn a_manifest_that_breaks_a_rule_of_its_layout_is_not_read() {
    let (world, mut w) = world();
    // 10.10 and 12.10: two witnesses of one operator.
    let m = world.draft(|m| m.witnesses[1].operator_id = m.witnesses[0].operator_id);
    assert!(matches!(w.manifest(&world.message(&m, &[0, 1])), Err(Refused::Malformed(_))));
    // A quorum that two quorums could share fewer than two of.
    let m = world.draft(|m| m.quorum = 2);
    assert!(matches!(w.manifest(&world.message(&m, &[0, 1])), Err(Refused::Malformed(_))));
    let m = world.draft(|_| {});
    let whole = world.message(&m, &[0, 1]);
    assert!(matches!(w.manifest(&whole[..whole.len() - 1]), Err(Refused::Malformed(_))));
    assert!(matches!(w.manifest(&[whole.clone(), vec![0]].concat()), Err(Refused::Malformed(_))));
    assert!(matches!(w.manifest(&m.encode().unwrap()), Err(Refused::Malformed(_))));
    assert!(w.manifest(&whole).is_ok());
}

// ------------------------------------------------------------------ the policy table

#[test]
fn a_witness_holds_no_policy_table_and_takes_none() {
    // 10.3: "A witness holds no policy table". Section 7.2 of the profile: it "is sent none".
    // A table that governance signed is a type the witness does not serve.
    let (world, mut w) = world();
    let before = w.w.to_bytes();
    let table = world.table_signed(&world.table(1, NOW), &[0, 1]);
    let handled = w.w.handle(&table, NOW, &w.sk, None);
    assert_eq!((handled.refused, handled.state.is_none()), (Some(Refused::Type), true));
    assert_eq!(handled.body, minicrypt_core::wire::header(minicrypt_core::wire::ty::REFUSED).to_vec());
    assert!(w.w.to_bytes() == before);
    // It is no manifest either.
    assert!(matches!(w.manifest(&table), Err(Refused::Malformed(_))));
}
