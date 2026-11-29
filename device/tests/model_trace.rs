//! The device's side of `model/trace_vectors.json`, where it applies.
//!
//! The vectors are derivations the Python model made over its own messages, whose layouts are
//! not section 12's. A device that speaks section 12 never sees those bytes, so most of the
//! trace cannot be put through it: a tag over a transcript, a key from the hash of a request,
//! a sealed part with the model's head as associated data. `core/tests/model_trace.rs` replays
//! all of those at the level of the formulas, and the device calls the same functions.
//!
//! Three derivations take no message, and those the device is made to produce itself:
//!
//! - `revoke_commit` from `r` (6.5), read out of the `ActivateRequest` the device builds;
//! - `sid` from a pair key (8.2), read out of the device's candidates;
//! - the next pair key of an advance (8.3), by its `sid` among the candidates, and as the key
//!   the device holds after it adopts on a `SessionAccept` made under that key.

use minicrypt_core::kdf;
use minicrypt_core::structs::{ActivateRequest, SessionAccept, Wire};
use minicrypt_core::wire::{from_hex, Bytes};
use minicrypt_device::{inspect, Device, Observed, Which};
use serde_json::Value;

fn arr<const N: usize>(v: &Value) -> [u8; N] {
    from_hex(v.as_str().expect("a string")).expect("hex").try_into().expect("length")
}

fn trace() -> Vec<Value> {
    // The mutation script runs these tests in a copy of the crate, and says where the model is.
    let dir = std::env::var("MINICRYPT_MODEL").unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/../model").to_string());
    let text = std::fs::read_to_string(format!("{dir}/trace_vectors.json")).expect("model/trace_vectors.json");
    let doc: Value = serde_json::from_str(&text).unwrap();
    doc["trace"].as_array().unwrap().clone()
}

#[test]
fn the_devices_side_of_the_model_trace() {
    let site_id = [7u8; 16];
    let (mut commits, mut sids, mut advances) = (0, 0, 0);
    for e in trace() {
        let (a, out) = (&e["args"], &e["out"]);
        match e["fn"].as_str().unwrap() {
            "activation" => {
                // The model's centre_id is one byte here. The commitment does not depend on it.
                let mut d = Device::new();
                let centre_id = a["centre_id"].as_u64().unwrap() as u16;
                let req = d.activate_begin(centre_id, arr(&a["enrol_id"]), arr(&a["s"]), Observed::OPTICAL, [1; 32], arr(&a["r"])).unwrap().out;
                assert_eq!(ActivateRequest::decode(&req).unwrap().revoke_commit.0, arr::<32>(&out["revoke_commit"]));
                commits += 1;
            }
            "session" => {
                let mut d = Device::new();
                inspect::put_pairing(&mut d, site_id, arr(&a["pairing_id"]), arr(&a["pk"]), 0);
                assert_eq!(d.candidates(&site_id).unwrap()[0].sid, arr::<16>(&out["sid"]));
                sids += 1;
            }
            "advance" => {
                let next = a["next"].as_u64().unwrap();
                let (pairing_id, pk_next): ([u8; 16], [u8; 32]) = (arr(&a["pairing_id"]), arr(&out["pk_next"]));
                let mut d = Device::new();
                inspect::put_pairing(&mut d, site_id, pairing_id, arr(&a["pk"]), next - 1);
                assert_eq!(d.candidates(&site_id).unwrap()[1].sid, kdf::sid(&pk_next));
                // A site that holds the model's next key accepts, and the device adopts it.
                let (open, attempt) = d.session_open(&site_id, Which::Next, [2; 32]).unwrap();
                let keys = kdf::session(&open, &[3; 32], &pairing_id, &pk_next).unwrap();
                let accept = SessionAccept { site_nonce: Bytes([3; 32]), tag: Bytes(kdf::accept_tag(&keys.k_acc, &open, &[3; 32])) }.encode().unwrap();
                let _ = d.session_accept(&attempt, &accept).unwrap();
                assert_eq!(inspect::pair_key(&d, &site_id), Some(pk_next));
                assert_eq!(d.pairing_view(&site_id).unwrap().generation, next);
                advances += 1;
            }
            _ => {}
        }
    }
    // The counts are the trace's own: a vector file that lost entries fails here.
    assert_eq!((commits, sids, advances), (9, 4, 4));
}
