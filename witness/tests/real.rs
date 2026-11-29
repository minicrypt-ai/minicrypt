//! One flow under the scheme the server runs: `sig_alg` 1, SLH-DSA-SHA2-256s. Every other test
//! runs on the stand-in scheme. No rule looks inside a key or a signature, and this shows the
//! same machine signing and verifying with the real one.

use minicrypt_core::kdf;
use minicrypt_core::layer5::{self, *};
use minicrypt_core::pq;
use minicrypt_core::prim::h;
use minicrypt_core::structs::Wire;
use minicrypt_core::wire::{Blob, Bytes};
use minicrypt_witness::{Refused, Scheme, SlhDsa, Witness};

const NOW: u64 = 1_800_000_000;
const WEEK: u64 = 7 * 86_400;

fn keypair(label: &str) -> (Vec<u8>, [u8; 64]) {
    let seed = [h(label.as_bytes()).to_vec(), h(format!("{label}, more").as_bytes())[..32].to_vec()].concat();
    let (sk, pk) = pq::sig_keygen(1, &seed).unwrap();
    assert_eq!(SlhDsa::public(&sk).map(|k| k.to_vec()), Some(pk.clone()));
    (sk.to_vec(), pk.try_into().unwrap())
}

fn sign(sk: &[u8], message: &[u8]) -> Blob {
    layer5::sign(sk, message, None).unwrap()
}

#[test]
fn a_witness_signs_seals_and_hears_under_slh_dsa() {
    let (gov_sk, gov_pk) = keypair("governance");
    let (centre_sk, centre_pk) = keypair("centre");
    let (witness_sk, witness_pk) = keypair("witness");
    let (site_sk, site_pk) = keypair("site");
    let others: Vec<[u8; 64]> = (2u8..=4).map(|i| [i; 64]).collect();
    let mut witnesses = vec![ManifestWitness { witness_id: 1, operator_id: 101, key: Bytes(witness_pk) }];
    witnesses.extend(others.iter().enumerate().map(|(i, k)| ManifestWitness { witness_id: i as u16 + 2, operator_id: i as u16 + 102, key: Bytes(*k) }));
    let first = Manifest {
        version: 1,
        issued_at: NOW - 1000,
        prev: Bytes([0; 64]),
        threshold: 1,
        gov_keys: vec![Bytes(gov_pk)],
        quorum: 3,
        witnesses,
        centres: vec![ManifestCentre { centre_id: 7, operator_id: 7, status: 1, key: Bytes(centre_pk) }],
    };
    let mut w = Witness::<SlhDsa>::new(witness_pk, &first.encode().unwrap(), None).unwrap();
    assert_eq!(w.witness_id(), Some(1));
    assert_eq!(&w.to_bytes()[..6], b"MCWS\x02\x01");

    // A snapshot with one site, which announces a new key.
    let site = kdf::site_id_of(b"a.example");
    let entry = SiteEntry {
        status: 1,
        record_version: 1,
        record_hash: Bytes([0x11; 64]),
        identity_hash: Bytes(kdf::identity_hash(1, &site_pk)),
        validated_at: NOW - 500,
        method: 1,
        g: 0,
        e_eff: 0,
        component_id: Bytes([0; 16]),
        pending: Bytes([0x22; 32]),
        pending_from: NOW + WEEK,
    };
    let leaves = Leaves(vec![Leaf::first(), Leaf { registry: registry::SITES, key: Bytes(site), value: Blob(entry.encode().unwrap()) }, Leaf::last()]);
    let snapshot = Snapshot {
        centre_id: 7,
        seq: 1,
        time: NOW,
        prev: Bytes([0; 64]),
        root: Bytes(leaves.root().unwrap()),
        n: 3,
        manifest_version: 1,
        manifest_hash: Bytes(first.hash()),
        policy_version: 0,
        policy_hash: Bytes([0; 64]),
    };
    let mut shown = ShownSnapshot { snapshot: snapshot.clone(), flags: 3, signature: Some(sign(&centre_sk, &snapshot.signed_message())), witness_signatures: vec![], leaves: Some(leaves) };
    let ask = WitnessRequest { ask: 1, snapshots: vec![shown.clone()] }.encode().unwrap();

    // Rule 3, with a real signature that is not the centre's.
    shown.signature = Some(sign(&site_sk, &snapshot.signed_message()));
    let forged = WitnessRequest { ask: 1, snapshots: vec![shown] }.encode().unwrap();
    assert_eq!(w.request(&forged, NOW, &witness_sk, Some(&[1; 32])).unwrap_err().why, Refused::CentreSignature);
    // A signing key that is not the witness's.
    assert_eq!(w.request(&ask, NOW, &centre_sk, Some(&[1; 32])).unwrap_err().why, Refused::Key);

    // The witness signs, hedged, and the signature verifies under the manifest it holds.
    let done = w.request(&ask, NOW, &witness_sk, Some(&[1; 32])).unwrap();
    let sig = WitnessSignature::decode(&done.out).unwrap();
    assert_eq!((sig.witness_id, sig.signature.0.len()), (1, 29_792));
    assert!(layer5::verify(&witness_pk, &snapshot.witness_message(&first.hash()), &sig.signature.0).is_ok());
    assert!(layer5::verify(&witness_pk, &snapshot.witness_message(&[0; 64]), &sig.signature.0).is_err());
    assert!(layer5::verify(&witness_pk, &snapshot.signed_message(), &sig.signature.0).is_err());
    // It is not the deterministic signature: the randomness was used.
    assert_ne!(sig.signature, sign(&witness_sk, &snapshot.witness_message(&first.hash())));
    // The state reads back, and asked again the witness gives the signature it stored.
    let mut w = Witness::<SlhDsa>::from_bytes(&done.state).unwrap();
    assert_eq!(w.request(&ask, NOW, &witness_sk, Some(&[2; 32])).unwrap().out, done.out);

    // The owner objects, under a real identity key.
    let mut objection = Withdrawal { site_id: Bytes(site), identity: Bytes(site_pk), pending: Bytes([0x22; 32]), pending_from: NOW + WEEK, signature: Blob(vec![0; 29_792]) };
    assert_eq!(w.withdrawal(&WitnessWithdrawal { centre_id: 7, withdrawal: objection.clone() }.encode().unwrap()).unwrap_err().why, Refused::ObjectionSignature);
    objection.signature = sign(&site_sk, &objection.signed_message());
    let _ = w.withdrawal(&WitnessWithdrawal { centre_id: 7, withdrawal: objection.clone() }.encode().unwrap()).unwrap();

    // It serves the objection as the owner signed it. Signed a second time, with other
    // randomness, the same objection is held as it came last.
    let served = |w: &Witness<SlhDsa>| WitnessWithdrawal::decode(&w.objection(7, &site).unwrap()).unwrap().withdrawal;
    assert_eq!(served(&w), objection);
    let mut again = objection.clone();
    again.signature = Blob(SlhDsa::sign(&site_sk, &again.signed_message(), Some(&[5; 32])).unwrap());
    assert_ne!(again.signature, objection.signature);
    let _ = w.withdrawal(&WitnessWithdrawal { centre_id: 7, withdrawal: again.clone() }.encode().unwrap()).unwrap();
    assert_eq!(served(&w), again);
    assert_eq!(w.centre(7).unwrap().objections, 1);
    let objection = again;

    // A policy table is a type a witness does not serve (10.3). The next manifest, signed by
    // governance: the witness seals.
    let message = |signature: Blob| GovSignatures(vec![GovSignature { key_index: 0, signature }]);
    let table = PolicyTable { version: 1, issued_at: NOW, manifest_version: 1, kex_trusted: 3, flags: 0, rows: vec![] };
    let policy = PolicyMessage { table: table.clone(), signatures: message(sign(&gov_sk, &table.signed_message())) }.encode().unwrap();
    assert_eq!(w.handle(&policy, NOW, &witness_sk, Some(&[4; 32])).refused, Some(Refused::Type));
    let second = Manifest { version: 2, issued_at: NOW, prev: Bytes(first.hash()), ..first.clone() };
    let taken = w.take_manifest(&ManifestMessage { manifest: second.clone(), signatures: message(sign(&gov_sk, &second.signed_message())) }.encode().unwrap(), &witness_sk, Some(&[3; 32])).unwrap();
    assert_eq!(taken.out, vec![7]);
    let seal = WitnessSeal::decode(&w.seal_for(7, 2).unwrap()).unwrap();
    assert_eq!((seal.witness_id, seal.centre_id, seal.seq, seal.head.0), (1, 7, 1, snapshot.hash()));
    // 10.6: "The two lists of that part are empty." The objection stays with the witness.
    assert!(seal.more.notices.is_empty() && seal.more.objections.is_empty());
    assert_eq!(served(&w), objection);
    assert!(layer5::verify(&witness_pk, &seal.signed_message(&second.hash()), &seal.signature.0).is_ok());
    assert!(layer5::verify(&witness_pk, &seal.signed_message(&first.hash()), &seal.signature.0).is_err());
    assert!(Witness::<SlhDsa>::from_bytes(&taken.state).is_ok());
}
