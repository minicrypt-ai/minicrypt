//! The functions of the core's `layer5.rs`: the tree of 12.11, the message each signature of
//! 12.10 covers, and signing and verifying. Each has the name it has in the core, with its
//! arguments in the same order. A method of a structure takes the structure as a map, or its
//! name and the map. The structures themselves are encoded and decoded in `codec.rs`.
//!
//! Five names of the core are taken by functions of `funcs.rs` and `codec.rs`. Here they begin
//! with `layer5_`: `sign`, `verify`, `before_signature`, `identity_hash` and `cert_id`.
//!
//! A function that takes a map reads the map and does not ask whether the structure would
//! encode. That is what the core's methods do.

use minicrypt_core::layer5::{self as l5, Leaf, Leaves, Manifest, OnlineKeyCert, OperatorGrant, PolicyTable, ProofLeaf, SiteRecord, Snapshot, Withdrawal, WitnessSeal};
use rustler::{Encoder, Env, Term};

use crate::arg::{self, arr, bytes, list, opt_bytes, take, uint};
use crate::codec::{self, bin, unknown, value};
use crate::term::{binary, from_term};
use crate::{Fail, Reply, R};

/// A list of hashes, each a binary of 64 bytes.
fn hashes(t: Term, what: &str) -> Result<Vec<[u8; 64]>, Fail> {
    list(t, what)?.into_iter().map(|hash| arr::<64>(hash, what).copied()).collect()
}

fn hash_list<'a>(env: Env<'a>, hashes: &[[u8; 64]]) -> R<'a> {
    let items: Vec<Term> = hashes.iter().map(|hash| binary(env, hash)).collect();
    Ok(Reply::Value(items.encode(env)))
}

pub fn call<'a>(env: Env<'a>, f: &str, a: &[Term<'a>]) -> R<'a> {
    match f {
        // ------------------------------------------------------------ 12.11: the tree
        "leaf_hash" => {
            let [registry, key, leaf_value] = take(a)?;
            bin(env, &l5::leaf_hash(uint(registry, "registry")?, arr(key, "key")?, bytes(leaf_value, "value")?))
        }
        "node_hash" => {
            let [left, right] = take(a)?;
            bin(env, &l5::node_hash(arr(left, "left")?, arr(right, "right")?))
        }
        "root" => {
            let [leaf_hashes] = take(a)?;
            bin(env, &l5::root(&hashes(leaf_hashes, "hashes")?)?)
        }
        "path" => {
            let [leaf_hashes, index] = take(a)?;
            hash_list(env, &l5::path(&hashes(leaf_hashes, "hashes")?, uint(index, "index")?)?)
        }
        "path_len" => {
            let [index, n] = take(a)?;
            Ok(Reply::Value((l5::path_len(uint(index, "index")?, uint(n, "n")?)? as u64).encode(env)))
        }
        "root_from_path" => {
            let [leaf, index, n, path] = take(a)?;
            bin(env, &l5::root_from_path(arr(leaf, "leaf")?, uint(index, "index")?, uint(n, "n")?, &hashes(path, "path")?)?)
        }

        // ------------------------------------------------------------ 12.11: leaves
        "first_leaf" => {
            let []: [Term; 0] = take(a)?;
            value(env, &Leaf::first())
        }
        "last_leaf" => {
            let []: [Term; 0] = take(a)?;
            value(env, &Leaf::last())
        }
        "leaves_hashes" => {
            let [leaves] = take(a)?;
            hash_list(env, &from_term::<Leaves>(leaves)?.hashes())
        }
        "leaves_root" => {
            let [leaves] = take(a)?;
            bin(env, &from_term::<Leaves>(leaves)?.root()?)
        }
        "proof_leaf" => {
            let [leaves, index] = take(a)?;
            value(env, &from_term::<Leaves>(leaves)?.proof_leaf(uint(index, "index")?)?)
        }
        "proof_leaf_root" => {
            let [proof_leaf, n] = take(a)?;
            bin(env, &from_term::<ProofLeaf>(proof_leaf)?.root(uint(n, "n")?)?)
        }

        // ------------------------------------------------------------ 12.10: hashes and identifiers
        "hash" => {
            let [name, fields] = take(a)?;
            match arg::atom(name, "the structure")?.as_str() {
                "manifest" => bin(env, &from_term::<Manifest>(fields)?.hash()),
                "policy_table" => bin(env, &from_term::<PolicyTable>(fields)?.hash()),
                "snapshot" => bin(env, &from_term::<Snapshot>(fields)?.hash()),
                "site_record" => bin(env, &from_term::<SiteRecord>(fields)?.hash()),
                "leaf" => bin(env, &from_term::<Leaf>(fields)?.hash()),
                other => unknown("a structure with a hash", other),
            }
        }
        "layer5_identity_hash" => {
            let [name, fields] = take(a)?;
            match arg::atom(name, "the structure")?.as_str() {
                "site_record" => bin(env, &from_term::<SiteRecord>(fields)?.identity_hash()),
                "withdrawal" => bin(env, &from_term::<Withdrawal>(fields)?.identity_hash()),
                other => unknown("a structure with an identity key", other),
            }
        }
        "layer5_cert_id" => {
            let [fields] = take(a)?;
            bin(env, &from_term::<OnlineKeyCert>(fields)?.cert_id())
        }

        // ------------------------------------------------------------ 12.10: what is signed, from bytes
        "manifest_signed" => {
            let [manifest] = take(a)?;
            bin(env, &l5::manifest_signed(bytes(manifest, "manifest")?))
        }
        "policy_signed" => {
            let [table] = take(a)?;
            bin(env, &l5::policy_signed(bytes(table, "table")?))
        }
        "snapshot_signed" => {
            let [snapshot] = take(a)?;
            bin(env, &l5::snapshot_signed(bytes(snapshot, "snapshot")?))
        }
        "site_record_signed" => {
            let [record] = take(a)?;
            bin(env, &l5::site_record_signed(bytes(record, "record")?))
        }
        "online_cert_signed" => {
            let [first_71] = take(a)?;
            bin(env, &l5::online_cert_signed(bytes(first_71, "first_71")?))
        }
        "operator_signed" => {
            let [first_56] = take(a)?;
            bin(env, &l5::operator_signed(bytes(first_56, "first_56")?))
        }
        "withdraw_signed" => {
            let [first_126] = take(a)?;
            bin(env, &l5::withdraw_signed(bytes(first_126, "first_126")?))
        }
        "witness_signed" => {
            let [manifest_hash, snapshot] = take(a)?;
            bin(env, &l5::witness_signed(arr(manifest_hash, "manifest_hash")?, bytes(snapshot, "snapshot")?))
        }
        "seal_signed" => {
            let [manifest_hash, centre_id, seq, head, more] = take(a)?;
            let message =
                l5::seal_signed(arr(manifest_hash, "manifest_hash")?, uint(centre_id, "centre_id")?, uint(seq, "seq")?, arr(head, "head")?, bytes(more, "more")?);
            bin(env, &message)
        }

        // ------------------------------------------------------------ 12.10: what is signed, from a structure
        "signed_message" if a.len() == 3 => {
            let [name, fields, manifest_hash] = take(a)?;
            match arg::atom(name, "the structure")?.as_str() {
                "witness_seal" => bin(env, &from_term::<WitnessSeal>(fields)?.signed_message(arr(manifest_hash, "manifest_hash")?)),
                other => unknown("a structure signed for a manifest", other),
            }
        }
        "signed_message" => {
            let [name, fields] = take(a)?;
            match arg::atom(name, "the structure")?.as_str() {
                "manifest" => bin(env, &from_term::<Manifest>(fields)?.signed_message()),
                "policy_table" => bin(env, &from_term::<PolicyTable>(fields)?.signed_message()),
                "snapshot" => bin(env, &from_term::<Snapshot>(fields)?.signed_message()),
                "site_record" => bin(env, &from_term::<SiteRecord>(fields)?.signed_message()),
                "online_key_cert" => bin(env, &from_term::<OnlineKeyCert>(fields)?.signed_message()),
                "operator_grant" => bin(env, &from_term::<OperatorGrant>(fields)?.signed_message()),
                "withdrawal" => bin(env, &from_term::<Withdrawal>(fields)?.signed_message()),
                other => unknown("a structure with a signed message", other),
            }
        }
        "witness_message" => {
            let [snapshot, manifest_hash] = take(a)?;
            bin(env, &from_term::<Snapshot>(snapshot)?.witness_message(arr(manifest_hash, "manifest_hash")?))
        }
        "layer5_before_signature" => {
            let [name, fields] = take(a)?;
            match arg::atom(name, "the structure")?.as_str() {
                "online_key_cert" => bin(env, &from_term::<OnlineKeyCert>(fields)?.before_signature()),
                "operator_grant" => bin(env, &from_term::<OperatorGrant>(fields)?.before_signature()),
                "withdrawal" => bin(env, &from_term::<Withdrawal>(fields)?.before_signature()),
                other => unknown("a structure that ends with its signature", other),
            }
        }

        // ------------------------------------------------------------ 12.10: signing and verifying
        "layer5_sign" => {
            let [sk, message, opt_rand] = take(a)?;
            bin(env, &l5::sign(bytes(sk, "sk")?, bytes(message, "message")?, opt_bytes(opt_rand, "opt_rand")?)?.0)
        }
        "layer5_verify" => {
            let [key, message, signature] = take(a)?;
            l5::verify(arr(key, "key")?, bytes(message, "message")?, bytes(signature, "signature")?)?;
            Ok(Reply::Done)
        }

        _ => codec::call(env, f, a),
    }
}
