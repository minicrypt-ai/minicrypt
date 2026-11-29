//! Layer 5 for the device to read: governance, centres that publish, witnesses and a site, in
//! the formats of 12.10 and 12.11, with real signatures.
//!
//! Like the centre and the site of `common`, these are fixtures on `minicrypt-core` that do
//! what honest parties do. A test that needs one that lies changes a public field, or builds
//! the message from the parts here. Nothing here is the device's: the tree, the hashes and the
//! messages that are signed are the core's.
//!
//! A signature of `sig_alg` 1 takes about a second to make. Signing is deterministic (no
//! randomness is added), so each signature is kept in a file named by its key and message, in
//! `$MC_SIG_CACHE` or `target/l5-signatures`, and made once. One read from a file is verified
//! before it is used.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

use minicrypt_core::layer5::{self as l5, registry};
use minicrypt_core::pq;
use minicrypt_core::prim::{cat, h};
use minicrypt_core::structs::Wire;
use minicrypt_core::wire::{to_hex, Blob, Bytes};
use minicrypt_device::policy::SitePolicy;

use super::{Rng, NOW};

/// A key pair of `sig_alg` 1.
#[derive(Clone)]
pub struct Key {
    pub sk: Vec<u8>,
    pub pk: [u8; 64],
}

/// The key pair that a name gives. The same name gives the same pair, in every test.
pub fn key(name: &str) -> Key {
    let (sk, pk) = pq::sig_keygen(1, &Rng::new(&format!("layer 5 key {name}")).bytes::<96>()).unwrap();
    Key { sk: sk.to_vec(), pk: pk.try_into().unwrap() }
}

fn cache() -> PathBuf {
    let dir = std::env::var_os("MC_SIG_CACHE").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target").join("l5-signatures"));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The signatures this process has made or read, so that two tests that want one signature
/// make it once.
static MADE: Mutex<Option<Made>> = Mutex::new(None);

type Made = HashMap<String, Arc<OnceLock<Vec<u8>>>>;

/// `Sign(sk, message)` of `sig_alg` 1, 29,792 bytes.
pub fn sign(key: &Key, message: &[u8]) -> Blob {
    let name = to_hex(&h(&cat(&[&key.pk, message]))[..24]);
    let cell = MADE.lock().unwrap().get_or_insert_with(HashMap::new).entry(name.clone()).or_default().clone();
    let made = cell.get_or_init(|| {
        let kept = cache().join(&name);
        if let Ok(sig) = std::fs::read(&kept) {
            if l5::verify(&key.pk, message, &sig).is_ok() {
                return sig;
            }
        }
        let sig = l5::sign(&key.sk, message, None).unwrap().0;
        let tmp = kept.with_extension(format!("{}-{:?}", std::process::id(), std::thread::current().id()));
        std::fs::write(&tmp, &sig).unwrap();
        std::fs::rename(&tmp, &kept).unwrap();
        sig
    });
    Blob(made.clone())
}

/// A signature of the right length that no key made.
pub fn no_signature() -> Blob {
    Blob(vec![0x5A; 29_792])
}

// ------------------------------------------------------------------ governance

/// Governance: three keys, and a threshold of two.
#[derive(Clone)]
pub struct Governance {
    pub keys: Vec<Key>,
    pub witnesses: Vec<(u16, u16, Key)>,
    /// `(centre_id, operator_id, the snapshot key)`.
    pub centres: Vec<(u16, u16, Key)>,
}

impl Governance {
    /// `n` centres, numbered from 1, each with an operator of its own (`operator(id)` of
    /// `common`), and four witnesses with operators of their own.
    pub fn new(n: u16) -> Governance {
        Governance {
            keys: (0..3).map(|i| key(&format!("governance {i}"))).collect(),
            witnesses: (0..4).map(|i| (100 + i, 500 + i, key(&format!("witness {i}")))).collect(),
            centres: (1..=n).map(|id| (id, super::operator(id), key(&format!("centre {id}")))).collect(),
        }
    }

    /// The first manifest: number 1, a quorum of three of the four witnesses, every centre
    /// active.
    pub fn first(&self) -> l5::Manifest {
        l5::Manifest {
            version: 1,
            issued_at: NOW - 1_000_000,
            prev: Bytes([0; 64]),
            threshold: 2,
            gov_keys: self.keys.iter().map(|k| Bytes(k.pk)).collect(),
            quorum: 3,
            witnesses: self.witnesses.iter().map(|(id, op, k)| l5::ManifestWitness { witness_id: *id, operator_id: *op, key: Bytes(k.pk) }).collect(),
            centres: self.centres.iter().map(|(id, op, k)| l5::ManifestCentre { centre_id: *id, operator_id: *op, status: 1, key: Bytes(k.pk) }).collect(),
        }
    }

    /// The manifest after `held`: one number on, naming its hash, dated a second later.
    pub fn next(&self, held: &l5::Manifest) -> l5::Manifest {
        l5::Manifest { version: held.version + 1, issued_at: held.issued_at + 1, prev: Bytes(held.hash()), ..held.clone() }
    }

    /// The governance signatures of these keys, by their place, over `message`.
    pub fn signatures(&self, signers: &[u8], message: &[u8]) -> l5::GovSignatures {
        l5::GovSignatures(signers.iter().map(|i| l5::GovSignature { key_index: *i, signature: sign(&self.keys[usize::from(*i)], message) }).collect())
    }

    /// A `ManifestMessage`: the manifest, signed by these keys of the manifest before it.
    pub fn manifest_message(&self, manifest: &l5::Manifest, signers: &[u8]) -> Vec<u8> {
        l5::ManifestMessage { manifest: manifest.clone(), signatures: self.signatures(signers, &manifest.signed_message()) }.to_bytes_unchecked()
    }

    /// The first policy table under a manifest: only identifier 1 trusted, no breach.
    pub fn table(&self, version: u32, manifest: &l5::Manifest) -> l5::PolicyTable {
        l5::PolicyTable { version, issued_at: NOW - 900_000 + u64::from(version), manifest_version: manifest.version, kex_trusted: 0b10, flags: 0, rows: Vec::new() }
    }

    pub fn policy_message(&self, table: &l5::PolicyTable, signers: &[u8]) -> Vec<u8> {
        l5::PolicyMessage { table: table.clone(), signatures: self.signatures(signers, &table.signed_message()) }.to_bytes_unchecked()
    }

    pub fn centre_key(&self, centre_id: u16) -> &Key {
        &self.centres.iter().find(|c| c.0 == centre_id).unwrap().2
    }

    /// A snapshot as a centre shows it: with the centre's signature, and those of these
    /// witnesses, each made under `manifest`.
    pub fn shown(&self, snapshot: &l5::Snapshot, witnesses: &[u16], manifest: &l5::Manifest) -> l5::ShownSnapshot {
        let signature = sign(self.centre_key(snapshot.centre_id), &snapshot.signed_message());
        let message = snapshot.witness_message(&manifest.hash());
        let witness_signatures = witnesses.iter().map(|id| l5::WitnessSignature { witness_id: *id, signature: sign(&self.witnesses.iter().find(|w| w.0 == *id).unwrap().2, &message) }).collect();
        l5::ShownSnapshot { snapshot: snapshot.clone(), flags: 1, signature: Some(signature), witness_signatures, leaves: None }
    }

    /// The bytes of a `SnapshotMessage`: the snapshot, signed by its centre and by every
    /// witness of the roster under `manifest`.
    pub fn snapshot_message(&self, snapshot: &l5::Snapshot, manifest: &l5::Manifest) -> Vec<u8> {
        let all: Vec<u16> = self.witnesses.iter().map(|w| w.0).collect();
        message(&self.shown(snapshot, &all, manifest))
    }
}

pub fn message(shown: &l5::ShownSnapshot) -> Vec<u8> {
    l5::SnapshotMessage { shown: shown.clone() }.to_bytes_unchecked()
}

// ------------------------------------------------------------------ a registry

/// The leaves of a registry that holds these sites: the first leaf, each site's entry in
/// ascending order of `site_id`, and the last leaf.
pub fn leaves(entries: &[([u8; 16], l5::SiteEntry)]) -> l5::Leaves {
    let mut sorted: Vec<&([u8; 16], l5::SiteEntry)> = entries.iter().collect();
    sorted.sort_by_key(|e| e.0);
    let mut out = vec![l5::Leaf { registry: registry::FIRST, key: Bytes([0; 16]), value: Blob(Vec::new()) }];
    out.extend(sorted.iter().map(|(site_id, entry)| l5::Leaf { registry: registry::SITES, key: Bytes(*site_id), value: Blob(entry.to_bytes_unchecked()) }));
    out.push(l5::Leaf { registry: registry::LAST, key: Bytes([0xFF; 16]), value: Blob(Vec::new()) });
    l5::Leaves(out)
}

/// The entry a centre holds for a record: active, validated over HTTPS, naming the record by
/// its hash and its identity key by its hash.
pub fn entry(record: &l5::SiteRecord) -> l5::SiteEntry {
    l5::SiteEntry {
        status: 1,
        record_version: record.version,
        record_hash: Bytes(record.hash()),
        identity_hash: Bytes(record.identity_hash()),
        validated_at: NOW - 500_000,
        method: 1,
        g: 1,
        e_eff: 1,
        component_id: Bytes([7; 16]),
        pending: Bytes([0; 32]),
        pending_from: 0,
    }
}

/// A centre's snapshot number `seq` over these leaves, dated `time`, naming this manifest and
/// this table (`None` is table 0).
pub fn snapshot(centre_id: u16, seq: u64, time: u64, prev: [u8; 64], leaves: &l5::Leaves, manifest: &l5::Manifest, table: Option<&l5::PolicyTable>) -> l5::Snapshot {
    l5::Snapshot {
        centre_id,
        seq,
        time,
        prev: Bytes(prev),
        root: Bytes(leaves.root().unwrap()),
        n: leaves.0.len() as u32,
        manifest_version: manifest.version,
        manifest_hash: Bytes(manifest.hash()),
        policy_version: table.map_or(0, |t| t.version),
        policy_hash: Bytes(table.map_or([0; 64], |t| t.hash())),
    }
}

/// The proof for `site_id` under these leaves: its own leaf where it is there, and otherwise
/// the two leaves either side of where it would be.
pub fn proof(leaves: &l5::Leaves, site_id: &[u8; 16]) -> l5::Proof {
    let asked = (registry::SITES, *site_id);
    let at = |l: &l5::Leaf| (l.registry, l.key.0);
    match leaves.0.iter().position(|l| at(l) == asked) {
        Some(i) => l5::Proof { leaves: vec![leaves.proof_leaf(i as u32).unwrap()] },
        None => {
            let above = leaves.0.iter().position(|l| at(l) > asked).unwrap() as u32;
            l5::Proof { leaves: vec![leaves.proof_leaf(above - 1).unwrap(), leaves.proof_leaf(above).unwrap()] }
        }
    }
}

/// A centre's `SiteAnswer` for a site under its snapshot number `seq`: the record where the
/// centre holds one, and the proof.
pub fn answer(centre_id: u16, seq: u64, leaves: &l5::Leaves, site_id: &[u8; 16], signed: Option<&l5::SignedRecord>) -> Vec<u8> {
    l5::SiteAnswer { centre_id, seq, present: u8::from(signed.is_some()), signed: signed.cloned(), proof: proof(leaves, site_id) }.to_bytes_unchecked()
}

// ------------------------------------------------------------------ a site

/// A site's identity key, its online key with a certificate, and its record.
#[derive(Clone)]
pub struct Published {
    pub name: String,
    pub site_id: [u8; 16],
    pub identity: Key,
    /// The online key: `sig_alg` 3, as `common::Site` has it.
    pub online_pk: [u8; 32],
    pub cert: l5::OnlineKeyCert,
    pub record: l5::SiteRecord,
}

impl Published {
    /// The site `name`, whose online key is `online_pk`, with the policy `policy`.
    pub fn new(name: &str, online_pk: &[u8], policy: SitePolicy) -> Published {
        let identity = key(&format!("identity of {name}"));
        let site_id = minicrypt_core::kdf::site_id(name);
        let online_pk: [u8; 32] = online_pk.try_into().unwrap();
        let mut p = Published { name: name.into(), site_id, identity, online_pk, cert: l5::OnlineKeyCert { site_id: Bytes(site_id), sig_alg: 3, online_key: Bytes(online_pk), not_before: NOW - 86_400, not_after: NOW + 30 * 86_400, signature: Blob(Vec::new()) }, record: l5::SiteRecord {
            site_id: Bytes(site_id),
            version: 1,
            issued_at: NOW - 600_000,
            name: Blob(name.as_bytes().to_vec()),
            sig_alg: 1,
            identity: Bytes([0; 64]),
            tolerance_f: policy.tolerance_f,
            tolerance_t: policy.tolerance_t,
            min_centres: policy.min_centres,
            min_assurance: policy.min_assurance,
            max_age_days: policy.max_age_days,
            modes: 3,
            carriers: 1,
            grants_from: 0,
            cert_ids: Vec::new(),
        } };
        p.record.identity = Bytes(p.identity.pk);
        p.cert = p.certificate(p.cert.clone());
        p.record.cert_ids = vec![Bytes(p.cert.cert_id())];
        p
    }

    /// This site as another identity key would publish it: the same record and certificate,
    /// under the key that `name` gives.
    pub fn rekeyed(&self, name: &str) -> Published {
        let mut p = self.clone();
        p.identity = key(name);
        p.record.identity = Bytes(p.identity.pk);
        p.cert = p.certificate(p.cert.clone());
        p.record.cert_ids = vec![Bytes(p.cert.cert_id())];
        p
    }

    /// The certificate, signed by the identity key.
    pub fn certificate(&self, mut cert: l5::OnlineKeyCert) -> l5::OnlineKeyCert {
        cert.signature = Blob(vec![0; 29_792]);
        cert.signature = sign(&self.identity, &cert.signed_message());
        cert
    }

    /// A record with its signature by the identity key, and these certificates.
    pub fn signed(&self, record: &l5::SiteRecord, certificates: &[l5::OnlineKeyCert]) -> l5::SignedRecord {
        l5::SignedRecord { record: record.clone(), signature: sign(&self.identity, &record.signed_message()), certificates: certificates.to_vec() }
    }

    /// The record the site publishes now, with its certificate.
    pub fn published(&self) -> l5::SignedRecord {
        self.signed(&self.record, std::slice::from_ref(&self.cert))
    }
}

// ------------------------------------------------------------------ a world

/// Governance, a site that every centre holds, and each centre's first snapshot: dated an
/// hour ago, under the first manifest and the first table, witnessed by the whole roster.
#[derive(Clone)]
pub struct Layer5 {
    pub gov: Governance,
    pub manifest: l5::Manifest,
    pub table: l5::PolicyTable,
    pub site: Published,
    pub leaves: l5::Leaves,
    /// The newest snapshot of each centre, in the order of the centres.
    pub snapshots: Vec<l5::Snapshot>,
}

impl Layer5 {
    pub fn new(n: u16, site: Published) -> Layer5 {
        let gov = Governance::new(n);
        let manifest = gov.first();
        let table = gov.table(1, &manifest);
        // Two other sites, so that the tree has a leaf on each side of most keys.
        let other = |name: &str| {
            let mut e = entry(&site.record);
            e.identity_hash = Bytes(Rng::new(name).bytes());
            (minicrypt_core::kdf::site_id(name), e)
        };
        let leaves = leaves(&[(site.site_id, entry(&site.record)), other("one.example"), other("two.example"), other("three.example")]);
        let snapshots = gov.centres.iter().map(|(id, _, _)| snapshot(*id, 1, NOW - 3600, [0; 64], &leaves, &manifest, Some(&table))).collect();
        Layer5 { gov, manifest, table, site, leaves, snapshots }
    }

    pub fn manifest_bytes(&self) -> Vec<u8> {
        self.manifest.to_bytes_unchecked()
    }

    pub fn policy_message(&self) -> Vec<u8> {
        self.gov.policy_message(&self.table, &[0, 1])
    }

    pub fn snapshot_of(&self, centre_id: u16) -> &l5::Snapshot {
        self.snapshots.iter().find(|s| s.centre_id == centre_id).unwrap()
    }

    /// The centre's snapshot as it serves it, with every witness's signature.
    pub fn snapshot_message(&self, centre_id: u16) -> Vec<u8> {
        self.gov.snapshot_message(self.snapshot_of(centre_id), &self.manifest)
    }

    /// The centre's answer for the site, with the record it publishes.
    pub fn answer(&self, centre_id: u16) -> Vec<u8> {
        answer(centre_id, self.snapshot_of(centre_id).seq, &self.leaves, &self.site.site_id, Some(&self.site.published()))
    }
}
