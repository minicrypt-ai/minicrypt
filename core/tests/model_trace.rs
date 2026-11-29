//! Every derivation the Python model made in one run of layers 1 to 3, recomputed here.
//!
//! The vectors are `model/trace_vectors.json`, written by `model/trace_vectors.py`. The bytes
//! are the model's messages, whose layouts are not section 12's. That does not matter to a
//! derivation: each formula takes bytes. Structure layouts are checked in `wire_vectors.rs`.

use minicrypt_core::kdf;
use minicrypt_core::prim::{self, cat, label, Input, Z12};
use minicrypt_core::wire::{from_hex, to_hex};
use serde_json::Value;

fn bytes(v: &Value) -> Vec<u8> {
    from_hex(v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))).expect("hex")
}
fn arr<const N: usize>(v: &Value) -> [u8; N] {
    bytes(v).try_into().unwrap_or_else(|b: Vec<u8>| panic!("expected {N} bytes, got {}", b.len()))
}
fn int(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a number: {v}"))
}

struct Check<'a> {
    entry: usize,
    fun: &'a str,
    out: &'a Value,
    compared: usize,
}

impl Check<'_> {
    fn eq(&mut self, name: &str, got: &[u8]) {
        let want = bytes(&self.out[name]);
        assert!(
            want == got,
            "entry {} ({}), {}: model {} here {}",
            self.entry,
            self.fun,
            name,
            to_hex(&want),
            to_hex(got)
        );
        self.compared += 1;
    }
}

#[test]
fn every_model_derivation_matches() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../model/trace_vectors.json"))
        .expect("run `python3 trace_vectors.py` in model/ first");
    let doc: Value = serde_json::from_str(&text).unwrap();
    let trace = doc["trace"].as_array().unwrap();
    let mut compared = 0;
    let mut seen = std::collections::BTreeMap::<String, usize>::new();
    let stub = label("STUB SIGNATURE");

    for (entry, e) in trace.iter().enumerate() {
        let fun = e["fn"].as_str().unwrap();
        let a = &e["args"];
        let mut c = Check { entry, fun, out: &e["out"], compared: 0 };
        match fun {
            "activation" => {
                let (s, cid, enrol) = (arr::<32>(&a["s"]), int(&a["centre_id"]) as u16, arr::<16>(&a["enrol_id"]));
                let (req, resp) = (bytes(&a["request_before_tag"]), bytes(&a["response_before_tag"]));
                let ak = kdf::activation_key(&s, cid, &enrol);
                let tag1 = kdf::act1(&ak, &req);
                let t = cat(&[&req, &tag1, &resp]);
                c.eq("ak", &ak[..]);
                c.eq("tag1", &tag1);
                c.eq("tag2", &kdf::act2(&ak, &t));
                c.eq("ck_0", &kdf::chain_0(&s, &t)[..]);
                c.eq("revoke_commit", &kdf::revoke_commit(&arr(&a["r"])));
            }
            "exchange" => {
                let ck = arr::<32>(&a["ck"]);
                let sealed = prim::seal(&kdf::k_req(&ck), &Z12, &bytes(&a["request_head"]), &bytes(&a["request_body"]));
                c.eq("request_sealed", &sealed);
                let body = prim::open(&kdf::k_resp(&ck), &Z12, &bytes(&a["response_head"]), &bytes(&a["response_sealed"]))
                    .expect("the model's response opens");
                c.eq("response_body", &body);
                c.eq("ck_next", &kdf::ratchet(&ck)[..]);
            }
            "add_component" => {
                let (s, cid, enrol) = (arr::<32>(&a["s"]), int(&a["centre_id"]) as u16, arr::<16>(&a["enrol_id"]));
                let (acct, n, ck) = (arr::<16>(&a["account_id"]), int(&a["n"]), arr::<32>(&a["ck"]));
                let (req, resp) = (bytes(&a["add_request"]), bytes(&a["add_response_before_tag"]));
                let ak = kdf::activation_key(&s, cid, &enrol);
                c.eq("tag1", &kdf::add1(&ak, cid, &acct, n, &req[..51]));
                let t_add = kdf::t_add(cid, &acct, n, &req, &resp);
                c.eq("tag2", &kdf::add2(&ak, &t_add));
                let next = kdf::chain_after_add(&t_add, &acct, &kdf::ratchet(&ck), &enrol, &s).unwrap();
                c.eq("ck_next", &next[..]);
            }
            "site_comp_signature" => {
                let m = cat(&[&stub, &kdf::site_comp_message(&bytes(&a["preceding"]))]);
                c.eq("stub_signature", &prim::mac(&bytes(&a["stub_key"]), &m));
            }
            "site_first" | "site_later" => {
                let (sk, cid) = (arr::<32>(&a["sk"]), int(&a["centre_id"]) as u16);
                let (site, comp) = (arr::<16>(&a["site_id"]), arr::<16>(&a["component_id"]));
                let (req, resp) = (bytes(&a["request_before_tag"]), bytes(&a["response_before_tag"]));
                let g = int(&a["g"]) as u32;
                let ak = kdf::site_activation_key(&sk, cid, &site, &comp);
                let tag1 = kdf::act1(&ak, &req);
                let t = cat(&[&req, &tag1, &resp]);
                c.eq("ak", &ak[..]);
                c.eq("tag1", &tag1);
                c.eq("tag2", &kdf::act2(&ak, &t));
                if fun == "site_first" {
                    c.eq("site_auth", &[0u8; 32]);
                    let sc = kdf::site_chain_first(&sk, &t);
                    c.eq("sc", &sc[..]);
                    c.eq("tk", &kdf::ticket_key(&sc, g)[..]);
                } else {
                    let sc_e = arr::<32>(&a["sc_e"]);
                    c.eq("site_auth", &kdf::site_auth(&sc_e, &bytes(&a["request_before_site_auth"])));
                    let m = kdf::site_mix(&sc_e, &comp);
                    c.eq("m", &m[..]);
                    c.eq("sc_next_epoch", &kdf::site_epoch(&sc_e)[..]);
                    let sc = kdf::site_chain_later(&t, &site, &m, &comp, &sk).unwrap();
                    c.eq("sc_at_e_eff", &sc[..]);
                    c.eq("tk", &kdf::ticket_key(&sc, g)[..]);
                }
            }
            "ticket" => {
                let k = kdf::k_tkt(&arr(&a["tk"]), &arr(&a["ticket_id"]));
                c.eq("sealed", &prim::seal(&k, &Z12, &bytes(&a["ticket_head"]), &bytes(&a["ticket_body"])));
            }
            "pair_context" => {
                let cids: Vec<u16> = a["centre_ids"].as_array().unwrap().iter().map(|v| int(v) as u16).collect();
                let ctx = kdf::PairContext {
                    site_id: &arr(&a["site_id"]),
                    bind: &arr(&a["bind"]),
                    profile: int(&a["profile"]) as u8,
                    mode: int(&a["mode"]) as u8,
                    identity_hash: &arr(&a["identity_hash"]),
                    centre_ids: &cids,
                    tickets: &bytes(&a["tickets"]),
                    hybrid_flag: int(&a["hybrid_flag"]) as u8,
                    kex_bit: int(&a["kex_bit"]) as u8,
                };
                c.eq("ctx_pair", &ctx.bytes());
            }
            "pair_root" => {
                let keys: Vec<(u16, [u8; 32])> = a["contributions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|p| (int(&p[0]) as u16, arr(&p[1])))
                    .collect();
                let refs: Vec<(u16, &[u8; 32])> = keys.iter().map(|(c, k)| (*c, k)).collect();
                let k_c = kdf::k_c(&bytes(&a["ctx_pair"]), &refs).unwrap();
                c.eq("k_c", &k_c[..]);
                let sealed = prim::seal(&kdf::k_fc_req(&k_c), &Z12, &bytes(&a["fc_head"]), &bytes(&a["fc_inner"]));
                c.eq("fc_sealed", &sealed);
            }
            "combine" => {
                let raw: Vec<(u16, [u8; 16], [u8; 32])> = a["inputs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|i| (int(&i[0]) as u16, arr(&i[1]), arr(&i[2])))
                    .collect();
                let inputs: Vec<Input> = raw.iter().map(|(kind, id, key)| Input { kind: *kind, id: *id, key }).collect();
                c.eq("out", &prim::combine(&bytes(&a["ctx"]), &inputs).unwrap()[..]);
            }
            "fc_response" => {
                let (k_0, head, ar) = (arr::<32>(&a["k_0"]), bytes(&a["fc_resp_head"]), bytes(&a["ar"]));
                c.eq("sealed_ar", &prim::seal(&kdf::k_fc_resp(&k_0), &Z12, &head, &ar));
                let m = cat(&[&stub, &kdf::fc_sig_message(&head, &ar)]);
                c.eq("stub_signature", &prim::mac(&bytes(&a["stub_key"]), &m));
                c.eq("pk_0", &kdf::pk_0(&k_0, &arr(&a["pairing_id"]), &ar)[..]);
            }
            "session" => {
                let (pk, pid) = (arr::<32>(&a["pk"]), arr::<16>(&a["pairing_id"]));
                let (open, nonce) = (bytes(&a["session_open"]), arr::<32>(&a["site_nonce"]));
                let s = kdf::session(&open, &nonce, &pid, &pk).unwrap();
                c.eq("sid", &kdf::sid(&pk));
                c.eq("accept_tag", &kdf::accept_tag(&s.k_acc, &open, &nonce));
                c.eq("k_d2s", &s.k_d2s[..]);
                c.eq("k_s2d", &s.k_s2d[..]);
                c.eq("sess_id", &s.sess_id);
                let sealed = prim::seal(
                    &s.k_d2s,
                    &kdf::record_nonce(int(&a["record_seq"])),
                    &bytes(&a["record_head"]),
                    &bytes(&a["record_content"]),
                );
                c.eq("record_sealed", &sealed);
            }
            "record" => {
                let sealed = prim::seal(
                    &arr(&a["k"]),
                    &kdf::record_nonce(int(&a["seq"])),
                    &bytes(&a["record_head"]),
                    &bytes(&a["record_content"]),
                );
                c.eq("record_sealed", &sealed);
            }
            "advance" => {
                c.eq("pk_next", &kdf::advance(&arr(&a["pk"]), &arr(&a["pairing_id"]), int(&a["next"]))[..]);
            }
            "refresh" => {
                let (fc, ar) = (bytes(&a["first_contact"]), bytes(&a["ar"]));
                let root = kdf::refresh_root(&arr(&a["k_c"]));
                let pk = kdf::refresh(&arr(&a["pairing_id"]), int(&a["next"]), &fc, &ar, &arr(&a["pk"]), &root).unwrap();
                c.eq("pk_next", &pk[..]);
                // 8.4: there is no cancel record, so nothing names the request by a hash of
                // its own. `ar_hash` is the one half hash left.
                c.eq("ar_hash", &kdf::half_hash(&ar));
            }
            "derive" => {
                let (k, info) = (bytes(&a["k"]), bytes(&a["info"]));
                match int(&a["length"]) {
                    16 => c.eq("out", &prim::derive::<16>(&k, &info)[..]),
                    32 => c.eq("out", &prim::derive::<32>(&k, &info)[..]),
                    64 => c.eq("out", &prim::derive::<64>(&k, &info)[..]),
                    n => panic!("no derive vector of length {n} is handled"),
                }
            }
            "mac" => c.eq("out", &prim::mac(&bytes(&a["k"]), &bytes(&a["x"]))),
            "h" => c.eq("out", &prim::h(&bytes(&a["x"]))),
            "seal" => {
                let (k, nonce) = (arr::<32>(&a["k"]), arr::<12>(&a["nonce"]));
                let ct = prim::seal(&k, &nonce, &bytes(&a["aad"]), &bytes(&a["pt"]));
                c.eq("out", &ct);
                assert_eq!(&prim::open(&k, &nonce, &bytes(&a["aad"]), &ct).unwrap()[..], &bytes(&a["pt"])[..]);
            }
            other => panic!("entry {entry}: no handler for {other}"),
        }
        // every value the model recorded for this entry was compared
        assert_eq!(c.compared, e["out"].as_object().unwrap().len(), "entry {entry} ({fun}): an output was not compared");
        compared += c.compared;
        *seen.entry(fun.to_string()).or_default() += 1;
    }
    println!("{} entries, {} values compared: {:?}", trace.len(), compared, seen);
    assert!(trace.len() >= 60 && compared >= 150);
}
