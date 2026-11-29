//! Section 12 against a second encoder written separately from the same text.
//!
//! `model/wire.py` was written from Draft 0.4 alone, by an author who saw neither this crate nor
//! the Python model, and brought to each later draft from its text alone while this crate was
//! brought there separately: last to Draft 0.8. Its `wire_vectors.json` gives, for every
//! structure, the field values and the bytes. Here the same fields are encoded and must give the
//! same bytes, and the bytes are decoded and must give the same fields. Where the two disagree,
//! the text is ambiguous.
//!
//! The file also lists inputs its decoder refuses and inputs it accepts on purpose. Every
//! difference between the two decoders is named in `DIFFERENCES` below, with the reason. A
//! difference that is not listed fails the test, and so does a listed one that has gone away.
//!
//! Nothing in the file is passed over. Every structure case, derivation, refused input and
//! accepted input is read, and each test fails on a name it has no handler for, on a count
//! field that does not match its list, and on a list written in a shape it does not expect.
//! Every case is run before a test fails, so that one run lists every difference.

use hmac::{Hmac, KeyInit, Mac};
use minicrypt_core::kdf::{self, PairContext};
use minicrypt_core::layer5::{self, *};
use minicrypt_core::prim::{self, cat, Input, Z12};
use minicrypt_core::structs::*;
use minicrypt_core::wire::{from_base64url, from_hex, to_hex, ty, Blob, Bytes, B16, B32, SIG1_LEN};
use minicrypt_core::Error;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;
use sha2::Sha512;
use std::collections::BTreeSet;
use std::fmt::Debug;

fn load() -> Value {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../model/wire_vectors.json"))
        .expect("run `python3 wire.py` in model/ first");
    let doc: Value = serde_json::from_str(&text).unwrap();
    let spec = doc["meta"]["specification"].as_str().unwrap();
    assert!(spec.contains("(Draft 0.8)"), "the vectors are those of another draft: {spec}");
    doc
}
fn bytes(v: &Value) -> Vec<u8> {
    from_hex(v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))).expect("hex")
}
fn arr<const N: usize>(v: &Value) -> [u8; N] {
    bytes(v).try_into().unwrap_or_else(|b: Vec<u8>| panic!("expected {N} bytes, got {}", b.len()))
}
fn int(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a number: {v}"))
}
fn get<T: DeserializeOwned + Serialize>(v: &Value, key: &str) -> T {
    mapped(key, normalise(v[key].clone())).unwrap_or_else(|e| panic!("{e}"))
}
/// The fields of a part that is put together here by name are these and no others.
fn only(v: &Value, keys: &[&str]) {
    let o = v.as_object().unwrap_or_else(|| panic!("not an object: {v}"));
    let (there, here): (BTreeSet<&str>, BTreeSet<&str>) = (o.keys().map(String::as_str).collect(), keys.iter().copied().collect());
    assert!(there == here, "the fields are {there:?}, and those read here are {here:?}");
}

/// One case, with a panic inside it turned into a failure of that case, so that the cases
/// after it are still run.
fn guarded<T>(f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or_else(|p| {
        Err(match (p.downcast_ref::<String>(), p.downcast_ref::<&str>()) {
            (Some(s), _) => format!("panic: {s}"),
            (_, Some(s)) => format!("panic: {s}"),
            _ => "panic".to_string(),
        })
    })
}

/// The other encoder writes a repeated group as a list of objects, each with the field names of
/// section 12, and gives each count beside its list. Here a list of single values is a list of
/// those values, and a count is the length of its list. This turns the first shape into the
/// second and changes no value. A list that is not in the shape expected is a failure.
fn normalise(mut v: Value) -> Value {
    type Map = serde_json::Map<String, Value>;
    /// `list: [{item: x}, ..]` becomes `list: [x, ..]`.
    fn unwrap_each(o: &mut Map, list: &str, item: &str) {
        if let Some(Value::Array(xs)) = o.get_mut(list) {
            for x in xs.iter_mut() {
                *x = match x.as_object() {
                    Some(m) if m.len() == 1 && m.contains_key(item) => m[item].clone(),
                    _ => panic!("{list}: expected objects with the one key {item}, got {x}"),
                };
            }
        }
    }
    /// `count: n, entries: [..]` becomes `count: [..]`: the text names the count, and the list
    /// has that name here.
    fn rename(o: &mut Map, count: &str, entries: &str) {
        if let Some(list) = o.remove(entries) {
            assert!(list.is_array() && o.get(count).is_some_and(Value::is_u64), "{entries} without the count {count}");
            o.insert(count.to_string(), list);
        }
    }
    fn walk(v: &mut Value) {
        match v {
            Value::Object(o) => {
                // an issue record: `centres: [{centre_id}]` and `commitments: [{C}]`
                if o.contains_key("entries") && o.contains_key("m") {
                    unwrap_each(o, "centres", "centre_id");
                    if let Some(Value::Array(es)) = o.get_mut("entries") {
                        for e in es.iter_mut() {
                            let e = e.as_object_mut().unwrap();
                            unwrap_each(e, "commitments", "C");
                            let list = e.remove("commitments").expect("commitments");
                            e.insert("C".to_string(), list);
                        }
                    }
                }
                // layer 5
                unwrap_each(o, "gov_keys", "gov_key");
                unwrap_each(o, "cert_ids", "cert_id");
                unwrap_each(o, "siblings", "sibling");
                unwrap_each(o, "seal_entries", "seal");
                rename(o, "seals", "seal_entries");
                rename(o, "notices", "notice_entries");
                rename(o, "objections", "objection_entries");
                // `Leaves` and `GovSignatures` are a count and a list, and nothing else
                for (key, inner) in [("Leaves", "leaves"), ("GovSignatures", "signatures")] {
                    if let Some(x) = o.get_mut(key) {
                        *x = only_list(x, inner);
                    }
                }
                for (_, x) in o.iter_mut() {
                    walk(x);
                }
            }
            Value::Array(a) => a.iter_mut().for_each(walk),
            _ => {}
        }
    }
    walk(&mut v);
    v
}

/// `{count, list: [..]}` as the list alone.
fn only_list(v: &Value, list: &str) -> Value {
    match v.as_object() {
        Some(o) if o.len() == 2 && o.contains_key("count") && o.get(list).is_some_and(Value::is_array) => o[list].clone(),
        _ => panic!("expected a count and {list}, got {v}"),
    }
}

/// Every count the other encoder writes out must equal the length of its list, at every depth.
/// A `count` with no list beside it, or with two, is a shape this harness does not know.
fn counts_agree(v: &Value) -> Result<(), String> {
    const COUNTED: [&str; 10] =
        ["centres", "tickets", "notices", "rows", "cert_ids", "leaves", "witness_signatures", "snapshots", "signatures", "certificates"];
    const NAMED: [(&str, &str); 8] = [
        ("m", "centres"),
        ("n", "entries"),
        ("gov_count", "gov_keys"),
        ("witness_count", "witnesses"),
        ("centre_count", "centres"),
        ("depth", "siblings"),
        ("notices", "notice_entries"),
        ("objections", "objection_entries"),
    ];
    match v {
        Value::Object(o) => {
            if let Some(c) = o.get("count") {
                let lists: Vec<&str> = COUNTED.iter().copied().filter(|l| o.get(*l).is_some_and(Value::is_array)).collect();
                match (c.as_u64(), lists.as_slice()) {
                    (Some(c), [l]) if o[*l].as_array().unwrap().len() as u64 == c => {}
                    (Some(c), [l]) => return Err(format!("count {c} beside {} {l}", o[*l].as_array().unwrap().len())),
                    _ => return Err(format!("a count {c} beside the lists {lists:?}")),
                }
            }
            for (count, list) in NAMED.into_iter().chain([("seals", "seal_entries")]) {
                match (o.get(count).and_then(Value::as_u64), o.get(list).and_then(Value::as_array)) {
                    (Some(c), Some(l)) if l.len() as u64 != c => return Err(format!("{count} {c} beside {} {list}", l.len())),
                    (None, Some(_)) if !matches!(list, "centres" | "entries") => return Err(format!("{list} without {count}")),
                    _ => {}
                }
            }
            o.values().try_for_each(counts_agree)
        }
        Value::Array(a) => a.iter().try_for_each(counts_agree),
        _ => Ok(()),
    }
}

/// Where two byte strings part, without printing 150,000 bytes of signature.
fn differ(what: &str, mine: &[u8], theirs: &[u8]) -> String {
    let at = mine.iter().zip(theirs).position(|(a, b)| a != b).unwrap_or(mine.len().min(theirs.len()));
    let show = |b: &[u8]| to_hex(&b[at.saturating_sub(8).min(b.len())..(at + 24).min(b.len())]);
    format!(
        "{what}: the bytes differ at byte {at} ({} bytes here, {} there)\n     here  ..{}\n     there ..{}",
        mine.len(),
        theirs.len(),
        show(mine),
        show(theirs)
    )
}

/// The fields were encoded here to `mine`, and the bytes of the other encoder decoded here to
/// `back`: the first must be those bytes and the second those fields.
fn same<T: PartialEq + Debug>(what: &str, x: &T, mine: Result<Vec<u8>, Error>, hex: &[u8], back: Result<T, Error>) -> Result<(), String> {
    let mine = mine.map_err(|e| format!("{what}: the fields are refused here: {e}"))?;
    if mine != hex {
        return Err(differ(what, &mine, hex));
    }
    match back {
        Err(e) => Err(format!("{what}: the bytes are refused here: {e}")),
        Ok(back) if back != *x => Err(format!("{what}: decoded fields differ")),
        Ok(_) => Ok(()),
    }
}

/// The fields of a case, already in the shape of this crate, as a value of this crate: and
/// every field of the case was read into it. Written back as JSON the value must be the case's
/// fields again, less the counts, the `check` of a QrPayload and the `depth` of a ProofLeaf,
/// which `counts_agree` and the bytes cover. A field this crate has no name for fails here.
fn mapped<T: DeserializeOwned + Serialize>(what: &str, fields: Value) -> Result<T, String> {
    fn strip(v: &mut Value) {
        match v {
            Value::Object(o) => {
                if o.contains_key("entries") && o.contains_key("m") {
                    o.remove("m");
                    o.remove("n");
                }
                for redundant in ["count", "check", "depth", "gov_count", "witness_count", "centre_count"] {
                    o.remove(redundant);
                }
                o.values_mut().for_each(strip);
            }
            Value::Array(a) => a.iter_mut().for_each(strip),
            _ => {}
        }
    }
    fn first_difference(here: &Value, there: &Value, at: &str) -> Option<String> {
        match (here, there) {
            (Value::Object(a), Value::Object(b)) => {
                let keys: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
                keys.into_iter().find_map(|k| match (a.get(k), b.get(k)) {
                    (Some(x), Some(y)) => first_difference(x, y, &format!("{at}.{k}")),
                    (Some(_), None) => Some(format!("{at}.{k} is a field here and not there")),
                    _ => Some(format!("{at}.{k} is a field there and not here")),
                })
            }
            (Value::Array(a), Value::Array(b)) if a.len() == b.len() => {
                a.iter().zip(b).enumerate().find_map(|(i, (x, y))| first_difference(x, y, &format!("{at}[{i}]")))
            }
            _ if here == there => None,
            _ => Some(format!("{at} differs")),
        }
    }
    let mut there = fields.clone();
    strip(&mut there);
    let x: T = serde_json::from_value(fields).map_err(|e| format!("{what}: the fields do not map: {e}"))?;
    match first_difference(&serde_json::to_value(&x).unwrap(), &there, "fields") {
        Some(d) => Err(format!("{what}: {d}")),
        None => Ok(x),
    }
}

fn via_value<T: Wire + DeserializeOwned + Serialize + Debug + PartialEq>(what: &str, fields: Value, hex: &[u8]) -> Result<(), String> {
    let x: T = mapped(what, fields)?;
    same(what, &x, x.encode(), hex, T::decode(hex))
}

fn via<T: Wire + DeserializeOwned + Serialize + Debug + PartialEq>(what: &str, fields: &Value, hex: &[u8]) -> Result<(), String> {
    via_value::<T>(what, normalise(fields.clone()), hex)
}

fn request_from(req_type: u8, f: &Value) -> Request {
    match req_type {
        0 | 7 => only(f, &[]),
        1 => only(f, &["enrol_id", "device_nonce", "observed_channel", "observed_subtype", "observed_kex", "tag1"]),
        2 => {
            only(f, &["IssueRecord", "issue_sig", "seeds"]);
            f["seeds"].as_array().unwrap().iter().for_each(|s| only(s, &["s"]));
        }
        3 => only(f, &["site_id", "bind"]),
        4 => only(f, &["site_id"]),
        5 => only(f, &["enrol_id", "t", "close_old"]),
        6 => only(f, &["revoke_commit"]),
        8 => only(f, &["kind", "key"]),
        _ => {}
    }
    match req_type {
        0 => Request::Ping,
        1 => Request::AddComponent {
            enrol_id: get(f, "enrol_id"),
            device_nonce: get(f, "device_nonce"),
            observed_channel: get(f, "observed_channel"),
            observed_subtype: get(f, "observed_subtype"),
            observed_kex: get(f, "observed_kex"),
            tag1: get(f, "tag1"),
        },
        2 => Request::Issue {
            record: get(f, "IssueRecord"),
            issue_sig: get(f, "issue_sig"),
            seeds: f["seeds"].as_array().unwrap().iter().map(|s| get(s, "s")).collect(),
        },
        3 => Request::Ticket { site_id: get(f, "site_id"), bind: get(f, "bind") },
        4 => Request::RelaySiteComponent { site_id: get(f, "site_id") },
        5 => Request::Transfer { enrol_id: get(f, "enrol_id"), t: get(f, "t"), close_old: get(f, "close_old") },
        6 => Request::RotateRevocation { revoke_commit: get(f, "revoke_commit") },
        7 => Request::Retire,
        8 => Request::Fetch { kind: get(f, "kind"), key: get(f, "key") },
        // 12.6: the payload is one OperatorGrant, and its fields are the payload's
        9 => Request::PresentGrant(Box::new(mapped("OperatorGrant", f.clone()).unwrap_or_else(|e| panic!("{e}")))),
        n => panic!("req_type {n}"),
    }
}

fn response_from(req_type: u8, f: &Value) -> Response {
    match req_type {
        0 | 5 | 6 | 7 | 9 => only(f, &[]),
        1 => only(f, &["centre_nonce", "R", "claim", "tag2"]),
        2 => only(f, &["accepted"]),
        4 => only(f, &["component_id", "sk"]),
        8 => only(f, &["data"]),
        _ => {}
    }
    match req_type {
        0 | 5 | 6 | 7 | 9 => Response::Empty,
        1 => Response::AddComponent { centre_nonce: get(f, "centre_nonce"), r: get(f, "R"), claim: get(f, "claim"), tag2: get(f, "tag2") },
        2 => Response::Issue { accepted: get(f, "accepted") },
        3 => Response::Ticket(mapped("TicketResponse", f.clone()).unwrap_or_else(|e| panic!("{e}"))),
        4 => Response::RelaySiteComponent { component_id: get(f, "component_id"), sk: get(f, "sk") },
        8 => Response::Fetch { data: get(f, "data") },
        n => panic!("req_type {n}"),
    }
}

fn content_from(f: &Value) -> RecordContent {
    only(f, &["type", "payload"]);
    let p = &f["payload"];
    match int(&f["type"]) {
        0 => RecordContent::Data(Blob(bytes(p))),
        1 => {
            only(p, &["base"]);
            RecordContent::Advance { base: get(p, "base") }
        }
        2 => RecordContent::Refresh(Box::new(mapped("Refresh", p.clone()).unwrap_or_else(|e| panic!("{e}")))),
        3 => {
            only(p, &["generation", "sid"]);
            RecordContent::State { generation: get(p, "generation"), sid: get(p, "sid") }
        }
        4 => {
            only(p, &[]);
            RecordContent::Close
        }
        n => panic!("record type {n}"),
    }
}

/// The text of a `QrPayloadText` entry, whose `hex` is the text's ASCII bytes.
fn qr_text(b: &[u8]) -> Result<&str, Error> {
    match std::str::from_utf8(b) {
        Ok(s) if s.is_ascii() => Ok(s),
        _ => Err(Error::Malformed("text that is not ASCII")),
    }
}

/// Encode the fields and compare, decode the bytes and compare.
fn check_structure(name: &str, case: &str, fields: &Value, context: &Value, hex: &[u8]) -> Result<(), String> {
    let what = format!("{name} / {case}");
    let w = what.as_str();
    counts_agree(fields).map_err(|e| format!("{w}: {e}"))?;
    match name {
        "LegClaim" => via::<LegClaim>(w, fields, hex),
        "ComponentRecord" => via::<ComponentRecord>(w, fields, hex),
        "SiteComponentRecord" => via::<SiteComponentRecord>(w, fields, hex),
        "QrPayload" => {
            via::<QrPayload>(w, fields, hex)?;
            if bytes(&fields["check"]) != hex[hex.len() - 4..] {
                return Err(format!("{w}: check"));
            }
            Ok(())
        }
        "QrPayloadText" => {
            // 12.4: the fields are those of the QrPayload the text carries
            let x: QrPayload = mapped(w, normalise(fields.clone()))?;
            let text = qr_text(hex).map_err(|e| format!("{w}: {e}"))?;
            same(w, &x, x.to_text().map(String::into_bytes), hex, QrPayload::from_text(text))?;
            let binary = from_base64url(text).ok_or(format!("{w}: not base64url"))?;
            if bytes(&fields["check"]) != binary[binary.len() - 4..] {
                return Err(format!("{w}: check"));
            }
            Ok(())
        }
        "IssueRecord" => via::<IssueRecord>(w, fields, hex),
        "ActivateRequest" => via::<ActivateRequest>(w, fields, hex),
        "ActivateResponse" => via::<ActivateResponse>(w, fields, hex),
        "RevokeRequest" => via::<RevokeRequest>(w, fields, hex),
        "SiteComponentRequest" => via::<SiteComponentRequest>(w, fields, hex),
        "SiteComponentReply" => via::<SiteComponentReply>(w, fields, hex),
        "ComponentRequest" => via::<ComponentRequest>(w, fields, hex),
        "ComponentReply" => via::<ComponentReply>(w, fields, hex),
        "Refused" => via::<Refused>(w, fields, hex),
        "SiteActivateRequest" => via::<SiteActivateRequest>(w, fields, hex),
        "SiteActivateResponse" => via::<SiteActivateResponse>(w, fields, hex),
        "ExchangeRequest" => via::<ExchangeRequest>(w, fields, hex),
        "ExchangeResponse" => via::<ExchangeResponse>(w, fields, hex),
        "response_body" => {
            via::<ResponseBody>(w, fields, hex)?;
            // 12.1: conformance is about the whole plaintext, read with the `req_type` asked.
            Response::from_body(int(&context["req_type"]) as u8, hex).map(|_| ()).map_err(|e| format!("{w}: {e}"))
        }
        "Ticket" => via::<Ticket>(w, fields, hex),
        "TicketBody" => via::<TicketBody>(w, fields, hex),
        "FirstContact" => via::<FirstContact>(w, fields, hex),
        "FcPlaintext" => via::<FcInner>(w, fields, hex),
        "AssuranceRecord" => via::<AssuranceRecord>(w, fields, hex),
        "SessionOpen" => via::<SessionOpen>(w, fields, hex),
        "SessionAccept" => via::<SessionAccept>(w, fields, hex),
        "Record" => via::<Record>(w, fields, hex),
        "PskIdentity" => via::<PskIdentity>(w, fields, hex),
        "FetchKind1Data" => via::<FetchedIssue>(w, fields, hex),
        "FirstContactResponse" => {
            let x: FirstContactResponse = mapped(w, fields.clone())?;
            let hybrid = int(&context["hybrid_flag"]) == 1;
            if x.site_share.is_some() != hybrid {
                return Err(format!("{w}: site_share against hybrid_flag"));
            }
            same(w, &x, x.encode(), hex, FirstContactResponse::decode(hex, hybrid))
        }
        "request_payload" => {
            let t = int(&context["req_type"]) as u8;
            let x = request_from(t, fields);
            same(w, &x, x.to_payload(), hex, Request::from_payload(t, hex))
        }
        "response_payload" => {
            let t = int(&context["req_type"]) as u8;
            let x = response_from(t, fields);
            same(w, &x, x.to_payload(t), hex, Response::from_payload(t, hex))?;
            // Where the case says which kind of fetch it answers, `data` is read as that kind.
            if let (Response::Fetch { data }, Some(kind)) = (&x, case.strip_prefix("8 Fetch kind ").and_then(|s| s[..1].parse::<u8>().ok())) {
                let fetched = Fetched::read(kind, &data.0).map_err(|e| format!("{w}: the data of a fetch of kind {kind}: {e}"))?;
                if fetched.to_bytes_unchecked() != data.0 {
                    return Err(format!("{w}: the data of a fetch of kind {kind} is written back differently"));
                }
            }
            Ok(())
        }
        "request_body" => {
            only(fields, &["req_type", "payload"]);
            let t = int(&fields["req_type"]) as u8;
            let x = request_from(t, &fields["payload"]);
            same(w, &x, x.to_body(), hex, Request::from_body(hex))
        }
        "record_content" => {
            let x = content_from(fields);
            same(w, &x, x.encode(), hex, RecordContent::decode(hex))
        }
        // 12.10
        "Manifest" => via::<Manifest>(w, fields, hex),
        "PolicyTable" => via::<PolicyTable>(w, fields, hex),
        "Snapshot" => via::<Snapshot>(w, fields, hex),
        "SiteRecord" => via::<SiteRecord>(w, fields, hex),
        "OnlineKeyCert" => via::<OnlineKeyCert>(w, fields, hex),
        "OperatorGrant" => via::<OperatorGrant>(w, fields, hex),
        "Withdrawal" => via::<Withdrawal>(w, fields, hex),
        "WitnessSignature" => via::<WitnessSignature>(w, fields, hex),
        "WitnessSeal" => via::<WitnessSeal>(w, fields, hex),
        "SealMore" => via::<SealMore>(w, fields, hex),
        // 12.11
        "SiteEntry" => via::<SiteEntry>(w, fields, hex),
        "Leaf" => via::<Leaf>(w, fields, hex),
        "Leaves" => via_value::<Leaves>(w, only_list(fields, "leaves"), hex),
        "ProofLeaf" => via::<ProofLeaf>(w, fields, hex),
        "Proof" => via::<Proof>(w, fields, hex),
        "ShownSnapshot" => via::<ShownSnapshot>(w, fields, hex),
        "SnapshotMessage" => via::<SnapshotMessage>(w, fields, hex),
        "WitnessRequest" => via::<WitnessRequest>(w, fields, hex),
        "WitnessStart" => via::<WitnessStart>(w, fields, hex),
        "GovSignatures" => via_value::<GovSignatures>(w, only_list(fields, "signatures"), hex),
        "ManifestMessage" => via::<ManifestMessage>(w, fields, hex),
        "PolicyMessage" => via::<PolicyMessage>(w, fields, hex),
        "SignedRecord" => via::<SignedRecord>(w, fields, hex),
        "SiteRegistration" => via::<SiteRegistration>(w, fields, hex),
        "SiteAnswer" => via::<SiteAnswer>(w, fields, hex),
        "WitnessWithdrawal" => via::<WitnessWithdrawal>(w, fields, hex),
        other => Err(format!("{w}: no encoder here for {other}")),
    }
}

/// Decode only: what a receiver does with bytes it is handed. A name with no decoder here is a
/// panic, which fails the test.
fn decodes(name: &str, context: &Value, b: &[u8]) -> Result<(), Error> {
    fn d<T: Wire>(b: &[u8]) -> Result<(), Error> {
        T::decode(b).map(|_| ())
    }
    match name {
        "LegClaim" => d::<LegClaim>(b),
        "ComponentRecord" => d::<ComponentRecord>(b),
        "SiteComponentRecord" => d::<SiteComponentRecord>(b),
        "QrPayload" => d::<QrPayload>(b),
        "QrPayloadText" => QrPayload::from_text(qr_text(b)?).map(|_| ()),
        "IssueRecord" => d::<IssueRecord>(b),
        "ActivateRequest" => d::<ActivateRequest>(b),
        "ActivateResponse" => d::<ActivateResponse>(b),
        "RevokeRequest" => d::<RevokeRequest>(b),
        "SiteComponentRequest" => d::<SiteComponentRequest>(b),
        "SiteComponentReply" => d::<SiteComponentReply>(b),
        "ComponentRequest" => d::<ComponentRequest>(b),
        "ComponentReply" => d::<ComponentReply>(b),
        "Refused" => d::<Refused>(b),
        "SiteActivateRequest" => d::<SiteActivateRequest>(b),
        "SiteActivateResponse" => d::<SiteActivateResponse>(b),
        "ExchangeRequest" => d::<ExchangeRequest>(b),
        "ExchangeResponse" => d::<ExchangeResponse>(b),
        "response_body" => Response::from_body(int(&context["req_type"]) as u8, b).map(|_| ()),
        "Ticket" => d::<Ticket>(b),
        "TicketBody" => d::<TicketBody>(b),
        "FirstContact" => d::<FirstContact>(b),
        "FcPlaintext" => d::<FcInner>(b),
        "AssuranceRecord" => d::<AssuranceRecord>(b),
        "SessionOpen" => d::<SessionOpen>(b),
        "SessionAccept" => d::<SessionAccept>(b),
        "Record" => d::<Record>(b),
        "PskIdentity" => d::<PskIdentity>(b),
        "FetchKind1Data" => d::<FetchedIssue>(b),
        "record_content" => d::<RecordContent>(b),
        "FirstContactResponse" => FirstContactResponse::decode(b, int(&context["hybrid_flag"]) == 1).map(|_| ()),
        "request_payload" => Request::from_payload(int(&context["req_type"]) as u8, b).map(|_| ()),
        "response_payload" => Response::from_payload(int(&context["req_type"]) as u8, b).map(|_| ()),
        "request_body" => Request::from_body(b).map(|_| ()),
        // 12.10
        "Manifest" => d::<Manifest>(b),
        "PolicyTable" => d::<PolicyTable>(b),
        "Snapshot" => d::<Snapshot>(b),
        "SiteRecord" => d::<SiteRecord>(b),
        "OnlineKeyCert" => d::<OnlineKeyCert>(b),
        "OperatorGrant" => d::<OperatorGrant>(b),
        "Withdrawal" => d::<Withdrawal>(b),
        "WitnessSignature" => d::<WitnessSignature>(b),
        "WitnessSeal" => d::<WitnessSeal>(b),
        "SealMore" => d::<SealMore>(b),
        // 12.11
        "SiteEntry" => d::<SiteEntry>(b),
        "Leaf" => d::<Leaf>(b),
        "Leaves" => d::<Leaves>(b),
        "ProofLeaf" => d::<ProofLeaf>(b),
        "Proof" => d::<Proof>(b),
        "ShownSnapshot" => d::<ShownSnapshot>(b),
        "SnapshotMessage" => d::<SnapshotMessage>(b),
        "WitnessRequest" => d::<WitnessRequest>(b),
        "WitnessStart" => d::<WitnessStart>(b),
        "GovSignatures" => d::<GovSignatures>(b),
        "ManifestMessage" => d::<ManifestMessage>(b),
        "PolicyMessage" => d::<PolicyMessage>(b),
        "SignedRecord" => d::<SignedRecord>(b),
        "SiteRegistration" => d::<SiteRegistration>(b),
        "SiteAnswer" => d::<SiteAnswer>(b),
        "WitnessWithdrawal" => d::<WitnessWithdrawal>(b),
        other => panic!("no decoder here for {other}"),
    }
}

#[test]
fn every_structure_encodes_and_decodes_the_same() {
    let doc = load();
    let list = doc["structures"].as_array().unwrap();
    let (mut names, mut failures) = (BTreeSet::new(), Vec::new());
    for s in list {
        let name = s["name"].as_str().unwrap();
        let case = s["case"].as_str().unwrap();
        if let Err(e) = guarded(|| check_structure(name, case, &s["fields"], &s["context"], &bytes(&s["hex"]))) {
            failures.push(e);
        }
        names.insert(name.to_string());
    }
    for f in &failures {
        println!("DIFFERENT  {f}");
    }
    println!("{} of {} cases over {} structures agree in both directions", list.len() - failures.len(), list.len(), names.len());
    assert!(failures.is_empty(), "{} structure cases differ", failures.len());
    assert!(list.len() >= 238 && names.len() == 60, "{names:?}");
}

/// What makes this file fail on a case it does not understand, tried on cases made up here: a
/// name with no encoder, a count that is not the length of its list, a list in another shape, a
/// field this crate has no name for, and bytes that differ. `no decoder` below is the same for
/// the refused and accepted inputs, and a derivation with no handler fails as these do.
#[test]
fn a_case_this_file_does_not_understand_fails() {
    let claim = serde_json::json!({"level": 3, "lineages": 2, "kex_alts": 0});
    let hex = LegClaim { level: 3, lineages: 2, kex_alts: 0 }.encode().unwrap();
    let run = |name: &str, fields: Value, hex: &[u8]| guarded(|| check_structure(name, "made up", &fields, &Value::Null, hex));
    assert_eq!(run("LegClaim", claim.clone(), &hex), Ok(()));
    assert!(run("LegClaimOfAnotherDraft", claim.clone(), &hex).unwrap_err().contains("no encoder here"));
    let mut wrong = hex.clone();
    wrong[hex.len() - 1] ^= 1;
    assert!(run("LegClaim", claim.clone(), &wrong).unwrap_err().contains("the bytes differ"));
    let mut more = claim.clone();
    more["a_field_of_another_draft"] = 1.into();
    assert!(run("LegClaim", more, &hex).unwrap_err().contains("a field there and not here"));
    let mut fewer = claim.clone();
    fewer.as_object_mut().unwrap().remove("lineages");
    assert!(run("LegClaim", fewer, &hex).unwrap_err().contains("do not map"));
    let signatures = serde_json::json!({"count": 2, "signatures": [{"key_index": 0, "signature": "00"}]});
    assert!(run("GovSignatures", signatures, &[]).unwrap_err().contains("count 2 beside 1 signatures"));
    let orphan = serde_json::json!({"count": 1, "a_list_of_another_draft": [1]});
    assert!(run("LegClaim", orphan, &hex).unwrap_err().contains("a count 1 beside the lists []"));
    let keys = serde_json::json!({"gov_count": 1, "gov_keys": ["00"]});
    assert!(run("Manifest", keys, &[]).unwrap_err().contains("expected objects with the one key gov_key"));
    let context_missing = guarded(|| check_structure("request_payload", "made up", &serde_json::json!({}), &Value::Null, &[]));
    assert!(context_missing.unwrap_err().contains("not a number"));
}

#[test]
#[should_panic(expected = "no decoder here for LegClaimOfAnotherDraft")]
fn an_input_for_a_name_with_no_decoder_fails() {
    let _ = decodes("LegClaimOfAnotherDraft", &Value::Null, &[]);
}

/// Every difference between the two decoders, as (structure, the other author's description,
/// what happens here). Each is a place where the draft does not settle the answer. Draft 0.4
/// left twelve. Drafts 0.5 and 0.6 decide each of them, and the list is empty. It stayed empty
/// at Draft 0.8: the first comparison of the two codecs of layer 5 found no difference. The
/// text was then revised, and its one new rule for a decoder (12.6: a response is refused when
/// read with a `req_type` that has no row, whatever its `status`) was the one difference at the
/// next comparison, until this crate followed the sentence.
const DIFFERENCES: &[(&str, &str, &str)] = &[];

#[test]
fn the_two_decoders_differ_only_where_listed() {
    let doc = load();
    let mut found = BTreeSet::new();
    let (mut refused, mut accepted, mut firm_accepted, mut left_to_the_asker) = (0, 0, 0, 0);
    let rejects = doc["rejects"].as_array().unwrap();
    let accepts = doc["accepts"].as_array().unwrap();
    for e in rejects {
        let (name, why) = (e["name"].as_str().unwrap(), e["why"].as_str().unwrap());
        let firm = e["firm"].as_bool().unwrap();
        match decodes(name, &e["context"], &bytes(&e["hex"])) {
            Err(_) => refused += 1,
            Ok(()) => {
                // A rule the other author calls stated, and not a reading, was not applied here.
                firm_accepted += usize::from(firm);
                println!("DIFFERENT  refused there (firm: {firm}), accepted here  {name} | {why}");
                assert!(found.insert((name.to_string(), why.to_string(), "accepted")), "two entries of one description: {name} | {why}");
            }
        }
    }
    for e in accepts {
        let (name, why) = (e["name"].as_str().unwrap(), e["why"].as_str().unwrap());
        // 12.1: the decoder of a fetch response accepts any `data`, and whoever asked reads it
        // by the kind it asked for. Where an entry says that reader refuses, it does here.
        if let Some(kind) = why.split("refused by whoever asked for kind ").nth(1).and_then(|k| k[..1].parse::<u8>().ok()) {
            let read = Response::from_body(int(&e["context"]["req_type"]) as u8, &bytes(&e["hex"]));
            let Ok((_, Some(Response::Fetch { data }))) = read else { panic!("{name} | {why}: no data") };
            assert!(Fetched::read(kind, &data.0).is_err(), "{name} | {why}: read here as what a fetch of kind {kind} returns");
            left_to_the_asker += 1;
        }
        match decodes(name, &e["context"], &bytes(&e["hex"])) {
            Ok(()) => accepted += 1,
            Err(err) => {
                println!("DIFFERENT  accepted there, refused here ({err})  {name} | {why}");
                assert!(found.insert((name.to_string(), why.to_string(), "refused")), "two entries of one description: {name} | {why}");
            }
        }
    }
    let listed: BTreeSet<(String, String, &str)> =
        DIFFERENCES.iter().map(|(n, w, r)| (n.to_string(), w.to_string(), if r.starts_with("refused") { "refused" } else { "accepted" })).collect();
    for d in found.difference(&listed) {
        println!("NOT LISTED  {} | {} | {} here", d.0, d.1, d.2);
    }
    for d in listed.difference(&found) {
        println!("LISTED BUT GONE  {} | {} | {} here", d.0, d.1, d.2);
    }
    println!(
        "{refused} of {} refused by both, {accepted} of {} accepted by both, {} differences ({firm_accepted} of them against a rule the other author calls firm)",
        rejects.len(),
        accepts.len(),
        found.len()
    );
    assert_eq!(refused + accepted + found.len(), rejects.len() + accepts.len());
    assert_eq!(found, listed);
    assert!(rejects.len() >= 913 && accepts.len() >= 328 && left_to_the_asker >= 1);
}

/// One call to `Combine` from a vector's inputs: its output, `B` of 5.3, and `prk`. The crate
/// returns neither `B` nor `prk`. With the `audit` feature it records the message of each
/// term, which is `"MC1 combine" || tag_i || B`, so `B` is what follows the first 12 + 18 bytes
/// of any of them; and `prk` is the XOR of HMAC-SHA-512 under each key of that key's message,
/// worked here from the messages the crate recorded.
fn combine_with_b(a: &Value) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let raw: Vec<(u16, [u8; 16], [u8; 32])> =
        a["inputs"].as_array().unwrap().iter().map(|x| (int(&x["kind"]) as u16, arr(&x["id"]), arr(&x["k"]))).collect();
    let inputs: Vec<Input> = raw.iter().map(|(kind, id, key)| Input { kind: *kind, id: *id, key }).collect();
    prim::audit::start();
    let out = prim::combine(&bytes(&a["ctx"]), &inputs).unwrap().to_vec();
    let terms = prim::audit::term_messages().pop().unwrap();
    assert_eq!(terms.len(), inputs.len());
    let b_all = terms[0][30..].to_vec();
    assert!(terms.iter().all(|m| m[30..] == b_all[..]), "every term covers the same B");
    let mut prk = vec![0u8; 64];
    for (input, message) in inputs.iter().zip(&terms) {
        let mut m = <Hmac<Sha512> as KeyInit>::new_from_slice(input.key).unwrap();
        m.update(message);
        prk.iter_mut().zip(m.finalize().into_bytes()).for_each(|(p, x)| *p ^= x);
    }
    assert_eq!(prim::derive::<32>(&prk, &prim::label("MC1 combine out")).to_vec(), out, "the output is Derive(prk)");
    (out, b_all, prk)
}

/// A value of layer 5 is worked two ways here: by the function that takes bytes, and by the
/// method of the structure, read from the same bytes, that a caller uses. Both must give what
/// the vector gives, so they must agree.
fn both<T: PartialEq + Debug>(by_function: T, by_method: T) -> T {
    assert_eq!(by_function, by_method, "the function and the structure's method differ");
    by_function
}

/// A signature of the length of 12.10 that no key made: the vectors give the bytes before a
/// signature, and a structure is not read without one.
fn filler() -> Vec<u8> {
    vec![0; SIG1_LEN]
}

#[test]
fn every_derivation_matches() {
    let doc = load();
    let list = doc["derivations"].as_array().unwrap();
    let (mut names, mut failures) = (BTreeSet::new(), Vec::new());
    // every list of leaf hashes whose root a `tree.root` entry gives, with that root
    let mut trees: Vec<(Vec<[u8; 64]>, Vec<u8>)> = Vec::new();
    let mut paths = 0;
    for (i, e) in list.iter().enumerate() {
        let name = e["name"].as_str().unwrap();
        let a = &e["inputs"];
        let want = bytes(&e["output"]);
        let k32 = |key: &str| arr::<32>(&a[key]);
        let id = |key: &str| arr::<16>(&a[key]);
        let b = |key: &str| bytes(&a[key]);
        let n = |key: &str| int(&a[key]);
        let got = guarded(|| {
            Ok(match name {
                "label" => prim::label(std::str::from_utf8(&b("ascii")).unwrap()),
                "H" => prim::h(&b("x")).to_vec(),
                "MAC" => prim::mac(&b("k"), &b("x")).to_vec(),
                "Derive" => match n("L") {
                    16 => prim::derive::<16>(&b("k"), &b("info")).to_vec(),
                    32 => prim::derive::<32>(&b("k"), &b("info")).to_vec(),
                    64 => prim::derive::<64>(&b("k"), &b("info")).to_vec(),
                    l => panic!("Derive of length {l}"),
                },
                "Seal" => prim::seal(&k32("k"), &arr(&a["n"]), &b("aad"), &b("pt")),
                "Combine" => combine_with_b(a).0,
                "Combine.B" => combine_with_b(a).1,
                // B = T || b_1 || ... || b_n, and T is 65 + 18 n bytes
                "Combine.T" => combine_with_b(a).1[..65 + 18 * a["inputs"].as_array().unwrap().len()].to_vec(),
                "Combine.prk" => combine_with_b(a).2,
                "introducer_id" => kdf::introducer_id(n("sig_alg") as u8, &b("public_key")).to_vec(),
                "identity_hash" => kdf::identity_hash(n("sig_alg") as u8, &b("public_key")).to_vec(),
                "cert_id" => both(kdf::cert_id(&b("certificate")), OnlineKeyCert::decode(&b("certificate")).unwrap().cert_id()).to_vec(),
                "site_id" => kdf::site_id(std::str::from_utf8(&b("service_name")).unwrap()).to_vec(),
                "check" => prim::h(&b("preceding"))[..4].to_vec(),
                "C" => kdf::commit(&k32("s"), n("centre_id") as u16, &id("enrol_id")).to_vec(),
                "AK" => kdf::activation_key(&k32("s"), n("centre_id") as u16, &id("enrol_id")).to_vec(),
                "revoke_commit" => kdf::revoke_commit(&k32("r")).to_vec(),
                "tag1" | "site.tag1" => kdf::act1(&k32("AK"), &b("preceding")).to_vec(),
                "tag2" | "site.tag2" => kdf::act2(&k32("AK"), &b("T")).to_vec(),
                "CK_0" => kdf::chain_0(&k32("s"), &b("T")).to_vec(),
                "K_req" => kdf::k_req(&k32("CK_n")).to_vec(),
                "K_resp" => kdf::k_resp(&k32("CK_n")).to_vec(),
                "ratchet" => kdf::ratchet(&k32("CK_n")).to_vec(),
                "add.tag1" => kdf::add1(&k32("AK"), n("centre_id") as u16, &id("account_id"), n("n"), &b("preceding")).to_vec(),
                "T_add" => kdf::t_add(n("centre_id") as u16, &id("account_id"), n("n"), &b("AddRequest"), &b("AddResponse_without_tag2")),
                "add.tag2" => kdf::add2(&k32("AK"), &b("T_add")).to_vec(),
                "add.CK" => kdf::chain_after_add(&b("T_add"), &id("account_id"), &k32("CK_r"), &id("enrol_id"), &k32("s")).unwrap().to_vec(),
                "ExchangeRequest.sealed" | "ExchangeResponse.sealed" => {
                    let (centre_id, account_id, counter, ck) = (n("centre_id") as u16, Bytes(id("account_id")), n("n"), k32("CK_n"));
                    if name == "ExchangeRequest.sealed" {
                        let head = exchange_head(ty::EXCHANGE_REQUEST, centre_id, &account_id, counter);
                        let sealed = Blob(prim::seal(&kdf::k_req(&ck), &Z12, &head, &b("body")));
                        ExchangeRequest { centre_id, account_id, n: counter, sealed }.encode().unwrap()
                    } else {
                        let head = exchange_head(ty::EXCHANGE_RESPONSE, centre_id, &account_id, counter);
                        let sealed = Blob(prim::seal(&kdf::k_resp(&ck), &Z12, &head, &b("body")));
                        ExchangeResponse { centre_id, account_id, n: counter, sealed }.encode().unwrap()
                    }
                }
                "site.comp_signed_message" => kdf::site_comp_message(&b("preceding")),
                "site.AK" => kdf::site_activation_key(&k32("sk"), n("centre_id") as u16, &id("site_id"), &id("component_id")).to_vec(),
                "site.SC_first" => kdf::site_chain_first(&k32("sk"), &b("T")).to_vec(),
                "site.SC_step" => kdf::site_epoch(&k32("SC_E")).to_vec(),
                "site.TK_E" => kdf::ticket_key(&k32("SC_E"), n("g") as u32).to_vec(),
                "site.m" => kdf::site_mix(&k32("SC_E"), &id("component_id")).to_vec(),
                "site.site_auth" => kdf::site_auth(&k32("SC_E"), &b("preceding")).to_vec(),
                "site.SC_later" => kdf::site_chain_later(&b("T"), &id("site_id"), &k32("m"), &id("component_id"), &k32("sk")).unwrap().to_vec(),
                "K_tkt" => kdf::k_tkt(&k32("TK_E"), &id("ticket_id")).to_vec(),
                "Ticket.sealed" => {
                    let head = b("TicketHead");
                    let k = kdf::k_tkt(&k32("TK_E"), &head[32..48].try_into().unwrap());
                    cat(&[&head, &prim::seal(&k, &Z12, &head, &b("TicketBody"))])
                }
                "ctx_pair" => {
                    let ids: Vec<u16> = a["centre_ids"].as_array().unwrap().iter().map(|v| int(v) as u16).collect();
                    PairContext {
                        site_id: &id("site_id"),
                        bind: &k32("bind"),
                        profile: n("profile") as u8,
                        mode: n("mode") as u8,
                        identity_hash: &k32("identity_hash"),
                        centre_ids: &ids,
                        tickets: &b("tickets"),
                        hybrid_flag: n("hybrid_flag") as u8,
                        kex_bit: n("kex_bit") as u8,
                    }
                    .bytes()
                }
                "K_c" => {
                    let keys: Vec<(u16, [u8; 32])> =
                        a["contributions"].as_array().unwrap().iter().map(|c| (int(&c["centre_id"]) as u16, arr(&c["k_c"]))).collect();
                    let refs: Vec<(u16, &[u8; 32])> = keys.iter().map(|(c, k)| (*c, k)).collect();
                    kdf::k_c(&b("ctx_pair"), &refs).unwrap().to_vec()
                }
                "K_fc_req" => kdf::k_fc_req(&k32("K_c")).to_vec(),
                "FirstContact.sealed" => {
                    let head = b("FcHead");
                    cat(&[&head, &prim::seal(&k32("K_fc_req"), &Z12, &head, &b("plaintext"))])
                }
                "K_0.hybrid" => {
                    kdf::k_0_hybrid(&b("ctx_pair"), &b("device_share"), &b("site_share"), &k32("bind"), &k32("K_c"), &k32("y_x"), &k32("y_m"))
                        .unwrap()
                        .to_vec()
                }
                "K_0.symmetric" => b("K_c"),
                "K_fc_resp" => kdf::k_fc_resp(&k32("K_0")).to_vec(),
                "PK_0" => kdf::pk_0(&k32("K_0"), &id("pairing_id"), &b("AR")).to_vec(),
                "sealed_AR" => prim::seal(&k32("K_fc_resp"), &Z12, &b("FcRespHead"), &b("AR")),
                "fc.signed_message" => kdf::fc_sig_message(&b("FcRespHead"), &b("AR")),
                "sid" => kdf::sid(&k32("PK")).to_vec(),
                "S" => kdf::session_secret(&b("SessionOpen"), &k32("site_nonce"), &id("pairing_id"), &k32("PK")).unwrap().to_vec(),
                "K_acc" => kdf::session_keys(&k32("S")).k_acc.to_vec(),
                "K_d2s" => kdf::session_keys(&k32("S")).k_d2s.to_vec(),
                "K_s2d" => kdf::session_keys(&k32("S")).k_s2d.to_vec(),
                "sess_id" => kdf::session_keys(&k32("S")).sess_id.to_vec(),
                "cb" => kdf::session_keys(&k32("S")).cb.to_vec(),
                "accept.tag" => kdf::accept_tag(&k32("K_acc"), &b("SessionOpen"), &k32("site_nonce")).to_vec(),
                "epsk" => kdf::tls_psk(&k32("PK")).to_vec(),
                "wg_psk" => kdf::wg_psk(&k32("PK")).to_vec(),
                "record.nonce" => kdf::record_nonce(n("seq")).to_vec(),
                "advance" => kdf::advance(&k32("PK"), &id("pairing_id"), n("i_next")).to_vec(),
                "Record.sealed" => {
                    let mut r = Record { sess_id: Bytes(id("sess_id")), seq: n("seq"), sealed: Blob(vec![]) };
                    r.sealed = Blob(prim::seal(&k32("K_dir"), &kdf::record_nonce(r.seq), &r.head(), &b("content")));
                    r.encode().unwrap()
                }
                "ar_hash" => kdf::half_hash(&b("AR")).to_vec(),
                "refresh.root" => kdf::refresh_root(&k32("K_c")).to_vec(),
                "refresh.PK" => kdf::refresh(&id("pairing_id"), n("i_next"), &b("FirstContact"), &b("AR"), &k32("PK"), &k32("R")).unwrap().to_vec(),
                // 12.10: what each signature of layer 5 covers
                "signed.Manifest" => both(layer5::manifest_signed(&b("Manifest")), Manifest::decode(&b("Manifest")).unwrap().signed_message()),
                "signed.PolicyTable" => {
                    both(layer5::policy_signed(&b("PolicyTable")), PolicyTable::decode(&b("PolicyTable")).unwrap().signed_message())
                }
                "signed.Snapshot" => both(layer5::snapshot_signed(&b("Snapshot")), Snapshot::decode(&b("Snapshot")).unwrap().signed_message()),
                "signed.SiteRecord" => {
                    both(layer5::site_record_signed(&b("SiteRecord")), SiteRecord::decode(&b("SiteRecord")).unwrap().signed_message())
                }
                "signed.OnlineKeyCert" => {
                    let cert = OnlineKeyCert::decode(&cat(&[&b("preceding"), &filler()])).unwrap();
                    assert_eq!(cert.before_signature(), b("preceding"));
                    both(layer5::online_cert_signed(&b("preceding")), cert.signed_message())
                }
                "signed.OperatorGrant" => {
                    let grant = OperatorGrant::decode(&cat(&[&b("preceding"), &filler()])).unwrap();
                    assert_eq!(grant.before_signature(), b("preceding"));
                    both(layer5::operator_signed(&b("preceding")), grant.signed_message())
                }
                "signed.Withdrawal" => {
                    let withdrawal = Withdrawal::decode(&cat(&[&b("preceding"), &filler()])).unwrap();
                    assert_eq!(withdrawal.before_signature(), b("preceding"));
                    both(layer5::withdraw_signed(&b("preceding")), withdrawal.signed_message())
                }
                "signed.WitnessSignature" => {
                    let manifest = Manifest::decode(&b("Manifest")).unwrap();
                    let snapshot = Snapshot::decode(&b("Snapshot")).unwrap();
                    both(layer5::witness_signed(&prim::h(&b("Manifest")), &b("Snapshot")), snapshot.witness_message(&manifest.hash()))
                }
                "signed.WitnessSeal" => {
                    let manifest = Manifest::decode(&b("Manifest")).unwrap();
                    let (centre_id, seq, head) = (n("centre_id") as u16, n("seq"), arr::<64>(&a["head"]));
                    // `more` is the SealMore without the length before it
                    let more = SealMore::decode(&b("more")).unwrap();
                    let seal = WitnessSeal { witness_id: 0, centre_id, seq, head: Bytes(head), more, signature: Blob(filler()) };
                    both(layer5::seal_signed(&prim::h(&b("Manifest")), centre_id, seq, &head, &b("more")), seal.signed_message(&manifest.hash()))
                }
                // 12.11: the tree
                "tree.leaf_hash" => layer5::leaf_hash(n("registry") as u8, &id("key"), &b("value")).to_vec(),
                "tree.node_hash" => layer5::node_hash(&arr(&a["left"]), &arr(&a["right"])).to_vec(),
                "tree.root" => {
                    let leaves: Vec<Leaf> = get(a, "leaves");
                    let hashes: Vec<[u8; 64]> = leaves.iter().map(Leaf::hash).collect();
                    let root = both(layer5::root(&hashes), Leaves(leaves).root()).unwrap().to_vec();
                    trees.push((hashes, root.clone()));
                    root
                }
                "tree.root_from_path" => {
                    let siblings: Vec<[u8; 64]> = a["siblings"].as_array().unwrap().iter().map(|s| arr(&s["sibling"])).collect();
                    let leaf = layer5::leaf_hash(n("registry") as u8, &id("key"), &b("value"));
                    let (index, count) = (n("index") as u32, n("n") as u32);
                    assert_eq!(layer5::path_len(index, count).unwrap(), siblings.len(), "the length of the path");
                    // Where the file gave every leaf of this tree, the path is worked here too.
                    if let Some((hashes, _)) = trees.iter().find(|(h, root)| h.len() == count as usize && *root == want) {
                        assert_eq!(layer5::path(hashes, index as usize).unwrap(), siblings, "the path of leaf {index} of {count}");
                        paths += 1;
                    }
                    let shown = ProofLeaf {
                        index,
                        leaf: Leaf { registry: n("registry") as u8, key: Bytes(id("key")), value: Blob(b("value")) },
                        siblings: siblings.iter().copied().map(Bytes).collect(),
                    };
                    both(layer5::root_from_path(&leaf, index, count, &siblings), shown.root(count)).unwrap().to_vec()
                }
                other => panic!("no handler for {other}"),
            })
        });
        match got {
            Ok(got) if got == want => {}
            Ok(got) => failures.push(differ(&format!("derivation {i}, {name} (section {})", e["section"]), &got, &want)),
            Err(e) => failures.push(format!("derivation {i}, {name}: {e}")),
        }
        names.insert(name.to_string());
    }
    for f in &failures {
        println!("DIFFERENT  {f}");
    }
    println!(
        "{} of {} derivations agree, {} distinct, and {paths} paths were worked from all the leaves of their tree",
        list.len() - failures.len(),
        list.len(),
        names.len()
    );
    assert!(failures.is_empty(), "{} derivations differ", failures.len());
    assert!(list.len() >= 205 && names.len() == 80 && paths >= 5);
    let _: (B16, B32) = (Bytes([0; 16]), Bytes([0; 32]));
}
