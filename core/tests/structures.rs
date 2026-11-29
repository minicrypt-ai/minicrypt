//! Sections 12.1 to 12.9 of Draft 0.8, from this crate's side alone: the stated byte counts,
//! round trips, and every refusal that 12.1 gives to a decoder. `layer5.rs` does the same for
//! 12.10 and 12.11. `wire_vectors.rs` compares the same structures with an encoder written
//! separately from the same text.

use minicrypt_core::layer5::OperatorGrant;
use minicrypt_core::prim::h;
use minicrypt_core::structs::*;
use minicrypt_core::wire::{from_base64url, message_type, sig_len, to_base64url, ty, Blob, Bytes};
use minicrypt_core::{kdf, Error};

/// Deterministic filler: n bytes that depend on the tag.
fn fill(tag: &str, n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0u32;
    while out.len() < n {
        out.extend_from_slice(&h(&[tag.as_bytes(), &i.to_be_bytes()].concat()));
        i += 1;
    }
    out.truncate(n);
    out
}
fn b<const N: usize>(tag: &str) -> Bytes<N> {
    Bytes(fill(tag, N).try_into().unwrap())
}
fn blob(tag: &str, n: usize) -> Blob {
    Blob(fill(tag, n))
}

fn claim(level: u8) -> LegClaim {
    LegClaim { level, lineages: 2, kex_alts: 0b10 }
}
fn component_record() -> ComponentRecord {
    ComponentRecord {
        enrol_id: b("enrol"),
        channel: 2,
        subtype: 1,
        kex_bit: 255,
        introducer_id: b("intro"),
        root_id: b("root"),
        issued_at: 1_800_000_000,
        activated_on: 20_833,
    }
}
/// A component that came over the network: no subtype, a key exchange, no introducer.
fn network_record() -> ComponentRecord {
    ComponentRecord { channel: 3, subtype: 0, kex_bit: 1, introducer_id: Bytes([0; 16]), root_id: Bytes([0; 16]), ..component_record() }
}
/// A site component that came over TLS: hop 3, a key exchange, no operator.
fn tls_site_record() -> SiteComponentRecord {
    SiteComponentRecord { path: 1, hop: 3, kex_bit: 1, operator_level: 0, ..site_component_record() }
}
fn site_component_record() -> SiteComponentRecord {
    SiteComponentRecord {
        component_id: b("comp"),
        site_id: b("site"),
        path: 2,
        hop: 1,
        kex_bit: 255,
        operator_level: 3,
        issued_at: 1_800_000_000,
        g: 2,
        e_eff: 500_002,
    }
}
fn ticket(centre_id: u16) -> Ticket {
    Ticket { centre_id, site_id: b("site"), g: 1, e: 500_000, ticket_id: b("tid"), sealed: b("ticket sealed") }
}
fn first_contact(count: u16, hybrid: bool) -> FirstContact {
    FirstContact {
        site_id: b("site"),
        bind: b("bind"),
        profile: if count > 1 { 1 } else { 2 },
        mode: if hybrid { 1 } else { 2 },
        hybrid_flag: hybrid as u8,
        kex_bit: if hybrid { 1 } else { 255 },
        tickets: (1..=count).map(ticket).collect(),
        device_nonce: b("dn"),
        device_share: hybrid.then(|| blob("device share", DEVICE_SHARE_LEN)),
        sealed: b("fc sealed"),
    }
}
fn assurance_record(count: u16) -> AssuranceRecord {
    AssuranceRecord {
        pairing_id: b("pid"),
        profile: 1,
        mode: 1,
        tolerance: 1,
        min_centres: 2,
        min_assurance: 1,
        max_age_days: 90,
        identity_hash: b("idh"),
        established_at: 1_800_000_000,
        hybrid_flag: 1,
        kex_bit: 1,
        legs: (1..=count)
            .map(|c| ArLeg { centre_id: c, g: 1, e: 500_000, e_eff: 499_998, device_claim: claim(2), site_claim: claim(3) })
            .collect(),
    }
}
fn fc_response(hybrid: bool, sig_alg: u8, count: usize) -> FirstContactResponse {
    FirstContactResponse {
        pairing_id: b("pid"),
        site_nonce: b("sn"),
        fc_hash: b("fch"),
        cert_id: b("cert"),
        site_share: hybrid.then(|| blob("site share", SITE_SHARE_LEN)),
        sealed_ar: blob("sealed ar", 72 + 22 * count + 16),
        sig_alg,
        signature: blob("sig", sig_len(sig_alg).unwrap()),
    }
}
fn activate_request() -> ActivateRequest {
    ActivateRequest {
        centre_id: 1,
        enrol_id: b("enrol"),
        device_nonce: b("dn"),
        observed_channel: 2,
        observed_subtype: 1,
        observed_kex: 255,
        revoke_commit: b("rc"),
        tag1: b("tag1"),
    }
}
fn site_activate_request() -> SiteActivateRequest {
    SiteActivateRequest {
        centre_id: 1,
        site_id: b("site"),
        component_id: b("comp"),
        site_nonce: b("sn"),
        observed_path: 1,
        observed_hop: 3,
        observed_kex: 1,
        e: 500_000,
        site_auth: b("auth"),
        tag1: b("tag1"),
    }
}
fn site_component_request(sig_alg: u8) -> SiteComponentRequest {
    SiteComponentRequest {
        centre_id: 1,
        site_id: b("site"),
        cert_id: b("cert"),
        nonce: b("nonce"),
        sent_at: 1_800_000_000,
        sig_alg,
        signature: blob("sig", sig_len(sig_alg).unwrap()),
    }
}
fn qr_payload(centres: &[u16]) -> QrPayload {
    QrPayload {
        flags: 0,
        introducer_id: b("intro"),
        enrol_id: b("enrol"),
        entries: QrEntries::Seeds(centres.iter().map(|c| QrSeed { centre_id: *c, s: b(&format!("s{c}")) }).collect()),
    }
}
/// 12.4: a transfer payload. A zero `introducer_id`, and for each centre its `t` and what the
/// old device's records support there.
fn transfer_payload(centres: &[u16]) -> QrPayload {
    QrPayload {
        flags: 1,
        introducer_id: Bytes([0; 16]),
        enrol_id: b("enrol"),
        entries: QrEntries::Transfer(centres.iter().map(|c| QrTransfer { centre_id: *c, t: b(&format!("t{c}")), level: 2, kex_alts: 0b10 }).collect()),
    }
}
fn ticket_response() -> TicketResponse {
    TicketResponse {
        k_c: b("kc"),
        ticket: ticket(1),
        device_claim: claim(2),
        site_claim: claim(1),
        policy_version: 3,
        issued_at: 1_800_000_000,
        expires_at: 1_800_000_600,
        record_version: 7,
        e_eff: 499_998,
    }
}
fn operator_grant() -> OperatorGrant {
    OperatorGrant { site_id: b("site"), centre_id: 1, account_id: b("acct"), issued_at: 1_800_000_000, not_after: 1_802_592_000, signature: blob("grant sig", 29_792) }
}
fn fc_inner() -> FcInner {
    FcInner { profile: 1, min_centres: 2, tolerance: 1, min_assurance: 1, max_age_days: 0, refresh_of: b("pid"), base: 4, ar_hash: b("arh") }
}
fn add_component(observed_channel: u8, observed_subtype: u8, observed_kex: u8) -> Request {
    Request::AddComponent { enrol_id: b("e"), device_nonce: b("n"), observed_channel, observed_subtype, observed_kex, tag1: b("t") }
}
fn issue_record(m: u16, n: usize, sig_alg: u8) -> IssueRecord {
    IssueRecord {
        sig_alg,
        introducer_id: b("intro"),
        channel: 2,
        subtype: 2,
        expires_at: 1_802_592_000,
        centres: (1..=m).collect(),
        entries: (0..n)
            .map(|i| IssueEntry { enrol_id: b(&format!("e{i}")), c: (0..m).map(|j| b(&format!("c{i}.{j}"))).collect() })
            .collect(),
    }
}

/// One encoded sample: its name, its bytes, the length the draft states if it states one, and a
/// function that decodes and re-encodes.
struct Sample {
    name: String,
    bytes: Vec<u8>,
    stated: Option<usize>,
    recode: Box<dyn Fn(&[u8]) -> Result<Vec<u8>, Error>>,
}

fn sample<T: Wire + std::fmt::Debug + 'static>(name: &str, x: T, stated: Option<usize>) -> Sample {
    let bytes = x.encode().unwrap_or_else(|e| panic!("{name}: {e}"));
    assert_eq!(T::decode(&bytes).unwrap(), x, "{name} does not round-trip");
    Sample { name: name.into(), bytes, stated, recode: Box::new(|b| T::decode(b).map(|x| x.to_bytes_unchecked())) }
}

fn samples() -> Vec<Sample> {
    let mut v = vec![
        sample("Refused", Refused {}, Some(6)),
        sample("LegClaim", claim(2), Some(4)),
        sample("LegClaim, every bit", LegClaim { level: 1, lineages: 255, kex_alts: 0xFFFF }, Some(4)),
        sample("ComponentRecord", component_record(), Some(70)),
        sample("ComponentRecord, network", network_record(), Some(70)),
        sample("ComponentRecord, network, an exchange 5.9 does not define", ComponentRecord { kex_bit: 9, ..network_record() }, Some(70)),
        sample("SiteComponentRecord", site_component_record(), Some(58)),
        sample("SiteComponentRecord, TLS", tls_site_record(), Some(58)),
        sample("SiteComponentRecord, TLS, an exchange 5.9 does not define", SiteComponentRecord { kex_bit: 14, ..tls_site_record() }, Some(58)),
        sample("QrPayload, 1 centre", qr_payload(&[1]), Some(44 + 34)),
        sample("QrPayload, 4 centres", qr_payload(&[1, 2, 3, 4]), Some(44 + 34 * 4)),
        // 12.4: a transfer payload is 44 + 37 * count bytes
        sample("QrPayload, 1 centre, transfer", transfer_payload(&[1]), Some(44 + 37)),
        sample("QrPayload, 4 centres, transfer", transfer_payload(&[1, 2, 3, 4]), Some(44 + 37 * 4)),
        // 12.4: 35 + 2 * m + n * (16 + 32 * m)
        sample("IssueRecord, 1 by 1", issue_record(1, 1, 2), Some(35 + 2 + (16 + 32))),
        sample("IssueRecord, 2 by 3", issue_record(2, 3, 3), Some(35 + 2 * 2 + 3 * (16 + 32 * 2))),
        sample("IssueRecord, 4 by 50", issue_record(4, 50, 1), Some(35 + 2 * 4 + 50 * (16 + 32 * 4))),
        sample("IssueRecord, direct", IssueRecord { channel: 1, subtype: 0, ..issue_record(1, 1, 1) }, Some(85)),
        sample("ComponentRequest", ComponentRequest { centre_id: 1 }, Some(8)),
        sample("ComponentReply", ComponentReply { enrol_id: b("enrol"), s: b("s") }, Some(54)),
        sample("ActivateRequest", activate_request(), Some(123)),
        sample(
            "ActivateRequest, network",
            ActivateRequest { observed_channel: 3, observed_subtype: 0, observed_kex: 1, ..activate_request() },
            Some(123),
        ),
        sample(
            "ActivateResponse",
            ActivateResponse { account_id: b("acct"), centre_nonce: b("cn"), r: component_record(), claim: claim(2), tag2: b("tag2") },
            Some(160),
        ),
        sample("RevokeRequest", RevokeRequest { centre_id: 1, account_id: b("acct"), r: b("r") }, Some(56)),
        // 12.5: 7,937 bytes with sig_alg 2 and 17,169 with sig_alg 3
        sample("SiteComponentRequest, sig_alg 2", site_component_request(2), Some(7_937)),
        sample("SiteComponentRequest, sig_alg 3", site_component_request(3), Some(17_169)),
        sample("SiteComponentReply", SiteComponentReply { component_id: b("comp"), sk: b("sk") }, Some(54)),
        sample("SiteActivateRequest", site_activate_request(), Some(143)),
        sample(
            "SiteActivateRequest, relay",
            SiteActivateRequest { observed_path: 2, observed_hop: 1, observed_kex: 255, ..site_activate_request() },
            Some(143),
        ),
        sample(
            "SiteActivateResponse",
            SiteActivateResponse { centre_nonce: b("cn"), record: site_component_record(), claim: claim(3), tag2: b("tag2") },
            Some(132),
        ),
        sample(
            "ExchangeRequest",
            ExchangeRequest { centre_id: 1, account_id: b("acct"), n: 7, sealed: blob("sealed", 272) },
            Some(6 + 2 + 16 + 8 + 4 + 272),
        ),
        sample(
            "ExchangeResponse",
            ExchangeResponse { centre_id: 1, account_id: b("acct"), n: 7, sealed: blob("sealed", 272) },
            Some(6 + 2 + 16 + 8 + 4 + 272),
        ),
        sample("RequestBody, ping", RequestBody { req_type: 0, payload: Blob(vec![]) }, Some(256)),
        sample("RequestBody, 251 bytes", RequestBody { req_type: 8, payload: blob("p", 251) }, Some(256)),
        sample("RequestBody, 252 bytes", RequestBody { req_type: 8, payload: blob("p", 252) }, Some(512)),
        sample(
            "ResponseBody",
            ResponseBody {
                status: 0,
                claim: claim(2),
                notices: vec![Notice { notice: 1, data: blob("n", 5) }, Notice { notice: 2, data: Blob(vec![]) }],
                payload: blob("p", 40),
            },
            Some(256),
        ),
        sample(
            "ResponseBody, refused",
            ResponseBody { status: 3, claim: claim(0), notices: vec![], payload: Blob(vec![]) },
            Some(256),
        ),
        sample("Ticket", ticket(1), Some(156)),
        sample(
            "TicketBody",
            TicketBody {
                k_c: b("kc"),
                bind: b("bind"),
                device_claim: claim(2),
                site_claim: claim(1),
                policy_version: 3,
                issued_at: 1_800_000_000,
                expires_at: 1_800_000_600,
            },
            Some(92),
        ),
        // 12.6: "A ticket response is 224 bytes."
        sample("TicketResponse", ticket_response(), Some(224)),
        sample("FirstContact, T, symmetric-only", first_contact(1, false), Some(91 + 156 + 78)),
        sample("FirstContact, F, 4 tickets, hybrid", first_contact(4, true), Some(91 + 4 * 156 + 1216 + 78)),
        sample("FirstContact, refresh of a hybrid pairing", FirstContact { mode: 1, ..first_contact(2, false) }, Some(91 + 2 * 156 + 78)),
        sample("FcInner, refresh", fc_inner(), Some(62)),
        sample(
            "FcInner, new pairing",
            FcInner { refresh_of: Bytes([0; 16]), base: 0, ar_hash: Bytes([0; 32]), ..fc_inner() },
            Some(62),
        ),
        // 12.7: 72 + 22 * count bytes
        sample("AssuranceRecord, 1 leg", assurance_record(1), Some(72 + 22)),
        sample("AssuranceRecord, 4 legs", assurance_record(4), Some(72 + 22 * 4)),
        sample(
            "AssuranceRecord, refresh of a hybrid pairing",
            AssuranceRecord { mode: 1, hybrid_flag: 0, kex_bit: 255, ..assurance_record(2) },
            Some(72 + 22 * 2),
        ),
        sample(
            "AssuranceRecord, symmetric-only",
            AssuranceRecord { mode: 2, hybrid_flag: 0, kex_bit: 255, ..assurance_record(2) },
            Some(72 + 22 * 2),
        ),
        sample("SessionOpen", SessionOpen { sid: b("sid"), device_nonce: b("dn") }, Some(54)),
        sample("SessionAccept", SessionAccept { site_nonce: b("sn"), tag: b("tag") }, Some(70)),
        sample("Record", Record { sess_id: b("sess"), seq: 9, sealed: blob("sealed", 17) }, Some(6 + 16 + 8 + 2 + 17)),
        sample("Record, largest", Record { sess_id: b("sess"), seq: (1 << 24) - 1, sealed: blob("sealed", 16_401) }, Some(32 + 16_401)),
        sample("PskIdentity", PskIdentity { sid: b("sid") }, Some(22)),
        sample("RecordContent, data", RecordContent::Data(blob("d", 100)), Some(101)),
        sample("RecordContent, empty data", RecordContent::Data(Blob(vec![])), Some(1)),
        sample("RecordContent, advance", RecordContent::Advance { base: 3 }, Some(9)),
        sample("RecordContent, refresh", RecordContent::Refresh(Box::new(first_contact(2, false))), Some(1 + 91 + 2 * 156 + 78)),
        sample("RecordContent, refresh of a hybrid pairing", RecordContent::Refresh(Box::new(FirstContact { mode: 1, ..first_contact(1, false) })), Some(1 + 91 + 156 + 78)),
        sample("RecordContent, state", RecordContent::State { generation: 4, sid: b("sid") }, Some(25)),
        sample("RecordContent, close", RecordContent::Close, Some(1)),
        sample(
            "FetchedIssue",
            FetchedIssue { record: issue_record(2, 3, 3), issue_sig: blob("sig", 17_088) },
            None,
        ),
    ];
    for (hybrid, alg, count) in [(false, 2, 1), (true, 2, 2), (true, 3, 4), (false, 3, 1)] {
        let x = fc_response(hybrid, alg, count);
        let bytes = x.encode().unwrap();
        assert_eq!(FirstContactResponse::decode(&bytes, hybrid).unwrap(), x);
        v.push(Sample {
            name: format!("FirstContactResponse, hybrid {hybrid}, sig_alg {alg}, {count} legs"),
            stated: Some(134 + if hybrid { 1120 } else { 0 } + 2 + 88 + 22 * count + 1 + sig_len(alg).unwrap()),
            bytes,
            recode: Box::new(move |b| FirstContactResponse::decode(b, hybrid).map(|x| x.to_bytes_unchecked())),
        });
    }
    v
}

#[test]
fn stated_byte_counts() {
    for s in samples() {
        if let Some(n) = s.stated {
            assert_eq!(s.bytes.len(), n, "{}", s.name);
        }
    }
}

/// 12.7: with one ticket and a share, a `FirstContactResponse` is 18,455 bytes with `sig_alg` 3
/// and 9,223 with `sig_alg` 2. 7.5 calls these about 18 KB and about 9 KB.
#[test]
fn first_contact_response_size() {
    assert_eq!(fc_response(true, 3, 1).encode().unwrap().len(), 18_455);
    assert_eq!(fc_response(true, 2, 1).encode().unwrap().len(), 9_223);
    // 12.7: `FcRespHead` is 134 bytes, and 1,120 more with a share
    assert_eq!(fc_response(false, 3, 1).head().len(), 134);
    assert_eq!(fc_response(true, 3, 1).head().len(), 134 + 1_120);
    // 12.7: `sealed_AR` is 88 + 22 * count bytes: 110, 132, 154 or 176
    for count in 1..=4 {
        let x = fc_response(false, 2, count);
        assert_eq!(x.sealed_ar.0.len(), 88 + 22 * count);
        assert_eq!(x.sealed_ar.0.len(), [110, 132, 154, 176][count - 1]);
        assert_eq!(x.sealed_ar.0.len(), assurance_record(count as u16).encode().unwrap().len() + TAG_LEN);
    }
}

/// The counts that 12.3 to 12.8 state for a part of a structure, and those of 6.6.
#[test]
fn stated_counts_of_heads_and_parts() {
    // 12.7: `FcHead` is 91 + 156 * count bytes, and 1,216 more with a share
    for count in 1..=4u16 {
        assert_eq!(first_contact(count, false).head().len(), 91 + 156 * count as usize);
        assert_eq!(first_contact(count, true).head().len(), 91 + 156 * count as usize + 1_216);
        assert_eq!(first_contact(count, true).tickets_bytes().len(), 156 * count as usize);
    }
    // 12.7: `TicketHead` is 48 bytes, the sealed part of a `FirstContact` 78
    assert_eq!(ticket(1).head().len(), 48);
    assert_eq!(fc_inner().encode().unwrap().len() + TAG_LEN, 78);
    // 12.6 and 12.8: the head is the first 32 bytes of an exchange and the first 30 of a record
    let x = ExchangeRequest { centre_id: 1, account_id: b("acct"), n: 7, sealed: blob("sealed", 272) };
    let head = exchange_head(ty::EXCHANGE_REQUEST, x.centre_id, &x.account_id, x.n);
    assert_eq!((head.len(), &x.encode().unwrap()[..32]), (32, &head[..]));
    let x = Record { sess_id: b("sess"), seq: 9, sealed: blob("sealed", 17) };
    assert_eq!((x.head().len(), &x.encode().unwrap()[..30]), (30, &x.head()[..]));
    // 12.5: `site_auth` covers the 79 bytes before it, and the signature of a
    // `SiteComponentRequest` the 81 before it
    assert_eq!((site_activate_request().before_site_auth().len(), site_activate_request().before_tag().len()), (79, 111));
    assert_eq!(site_component_request(3).before_signature().len(), 81);
    // 6.6: the request payload is 83 bytes and `tag1` covers the 51 before it. The response
    // payload is 138 bytes and `T_add` ends with the 106 before `tag2`.
    let req = add_component(2, 1, 255).to_payload().unwrap();
    assert_eq!((req.len(), req.len() - 32), (83, 51));
    let resp = Response::AddComponent { centre_nonce: b("n"), r: component_record(), claim: claim(2), tag2: b("t") }.to_payload(1).unwrap();
    assert_eq!((resp.len(), resp.len() - 32), (138, 106));
    // 12.6: the largest sealed part is 1 MiB + 16, and a body is a multiple of 256
    assert_eq!(MAX_BODY % 256, 0);
    let x = ExchangeRequest { centre_id: 1, account_id: b("acct"), n: 7, sealed: blob("sealed", MAX_BODY + 16) };
    assert_eq!(x.encode().unwrap().len(), 36 + (1 << 20) + 16);
}

/// 12.1: a receiver rejects trailing bytes, and anything cut short.
#[test]
fn truncation_and_trailing_bytes_are_rejected() {
    for s in samples() {
        // Application data in a record has no length of its own: it runs to the end of the content.
        let open_ended = s.name.starts_with("RecordContent, data") || s.name.starts_with("RecordContent, empty");
        let mut longer = s.bytes.clone();
        longer.push(0);
        if !open_ended {
            assert!((s.recode)(&longer).is_err(), "{}: a trailing byte was accepted", s.name);
        }
        let cuts: Vec<usize> = if s.bytes.len() <= 400 {
            (0..s.bytes.len()).collect()
        } else {
            (0..200).chain(s.bytes.len() - 200..s.bytes.len()).collect()
        };
        for n in cuts {
            if open_ended && n >= 1 {
                continue;
            }
            assert!((s.recode)(&s.bytes[..n]).is_err(), "{}: accepted when cut to {n} bytes", s.name);
        }
    }
}

/// Whatever a decoder accepts, it re-encodes to exactly the bytes it was given. So no two byte
/// strings decode to the same value, and no change to a byte goes unnoticed.
#[test]
fn every_accepted_change_is_canonical() {
    let (mut tried, mut refused) = (0u64, 0u64);
    for s in samples() {
        let positions: Vec<usize> = if s.bytes.len() <= 700 {
            (0..s.bytes.len()).collect()
        } else {
            (0..500).chain((500..s.bytes.len() - 100).step_by(997)).chain(s.bytes.len() - 100..s.bytes.len()).collect()
        };
        for i in positions {
            for v in [s.bytes[i] ^ 1, s.bytes[i] ^ 0x80, 0x00, 0xFF, s.bytes[i].wrapping_add(1)] {
                if v == s.bytes[i] {
                    continue;
                }
                let mut m = s.bytes.clone();
                m[i] = v;
                tried += 1;
                match (s.recode)(&m) {
                    Ok(again) => assert_eq!(again, m, "{}: byte {i} set to {v:#04x} was accepted and changed", s.name),
                    Err(_) => refused += 1,
                }
            }
        }
    }
    println!("{tried} single-byte changes tried, {refused} refused, the rest read back exactly");
    assert!(tried > 20_000 && refused > 2_000);
}

fn refused<T: Wire + std::fmt::Debug>(x: &T, why: &str) {
    assert!(matches!(x.encode(), Err(Error::Malformed(_))), "{why}: encoded");
    assert!(matches!(T::decode(&x.to_bytes_unchecked()), Err(Error::Malformed(_))), "{why}: decoded");
}

#[test]
fn header_fields_are_checked() {
    let good = SessionOpen { sid: b("sid"), device_nonce: b("dn") }.encode().unwrap();
    assert_eq!(good[..6], [b'M', b'C', 8, 0, 1, 0x30], "12.2: version 8, suite 0x0001");
    for (i, v, why) in [(0, b'X', "magic"), (1, b'X', "magic"), (2, 7, "version 7, of Draft 0.7"), (2, 9, "version 9"), (3, 1, "suite"), (4, 0xF0, "suite"), (5, 0x31, "another type"), (5, 0x99, "unknown type")] {
        let mut m = good.clone();
        m[i] = v;
        assert!(SessionOpen::decode(&m).is_err(), "{why}");
        if i < 5 {
            assert!(message_type(&m).is_err(), "{why}");
        }
    }
    // a nested structure must carry its own header
    let mut resp = ActivateResponse { account_id: b("a"), centre_nonce: b("n"), r: component_record(), claim: claim(1), tag2: b("t") }
        .encode()
        .unwrap();
    resp[6 + 16 + 32 + 5] = 0x08;
    assert!(ActivateResponse::decode(&resp).is_err(), "R with the header type of another record");
}

/// Encodes, and reads back as the same value.
fn accepted<T: Wire + std::fmt::Debug>(x: &T, why: &str) {
    let bytes = x.encode().unwrap_or_else(|e| panic!("{why}: {e}"));
    assert_eq!(&T::decode(&bytes).unwrap(), x, "{why}");
}

/// The table of values in 12.1, and the ranges that 12.4 to 12.8 give beside a layout.
#[test]
fn out_of_range_values_are_refused() {
    refused(&LegClaim { level: 4, lineages: 0, kex_alts: 0 }, "level 4");
    accepted(&LegClaim { level: 0, lineages: 255, kex_alts: 0 }, "lineages takes any value");
    refused(&ComponentRecord { channel: 0, ..component_record() }, "channel 0");
    refused(&ComponentRecord { channel: 5, subtype: 0, ..component_record() }, "channel 5");
    // The `kex_bit` of a record, and an `observed_kex`: 0 to 15, defined in 5.9 or not, or 255
    // for none. `records_name_any_key_exchange_from_0_to_15` tries every value.
    refused(&ComponentRecord { kex_bit: 16, ..network_record() }, "kex_bit 16 in a record");
    refused(&SiteComponentRecord { kex_bit: 16, ..site_component_record() }, "kex_bit 16 in a site record");
    refused(&SiteComponentRecord { kex_bit: 254, ..site_component_record() }, "kex_bit 254 in a site record");
    refused(&SiteComponentRecord { path: 0, ..site_component_record() }, "path 0");
    refused(&SiteComponentRecord { path: 3, ..site_component_record() }, "path 3");
    refused(&SiteComponentRecord { hop: 0, ..site_component_record() }, "hop 0");
    refused(&SiteComponentRecord { hop: 4, ..site_component_record() }, "hop 4");
    refused(&SiteComponentRecord { operator_level: 4, ..site_component_record() }, "operator_level 4");
    refused(&SiteActivateRequest { observed_path: 3, ..site_activate_request() }, "observed_path 3");
    refused(&SiteActivateRequest { observed_path: 2, observed_hop: 4, ..site_activate_request() }, "observed_hop 4");
    refused(&SiteActivateRequest { observed_kex: 16, ..site_activate_request() }, "observed_kex 16");
    refused(&ActivateRequest { observed_channel: 0, observed_subtype: 0, ..activate_request() }, "observed_channel 0");
    refused(&ActivateRequest { observed_channel: 5, observed_subtype: 0, ..activate_request() }, "observed_channel 5");
    refused(&ActivateRequest { observed_channel: 3, observed_subtype: 0, observed_kex: 16, ..activate_request() }, "observed_kex 16");
    refused(&issue_record(0, 1, 2), "no centres");
    refused(&issue_record(5, 1, 2), "five centres");
    refused(&issue_record(1, 0, 2), "no entries");
    refused(&issue_record(1, 51, 2), "51 entries");
    refused(&IssueRecord { sig_alg: 0, ..issue_record(1, 1, 2) }, "sig_alg 0");
    refused(&IssueRecord { sig_alg: 4, ..issue_record(1, 1, 2) }, "sig_alg 4");
    for sig_alg in 1..=3 {
        accepted(&issue_record(1, 1, sig_alg), "an introducer signs with any of the three");
    }
    let mut uneven = issue_record(2, 2, 2);
    uneven.entries[1].c.pop();
    refused(&uneven, "an entry with too few commitments");
    refused(&QrPayload { flags: 2, ..qr_payload(&[1]) }, "flags bit 1");
    refused(&QrPayload { flags: 0x80, ..qr_payload(&[1]) }, "flags bit 7");
    refused(&qr_payload(&[]), "no seeds");
    refused(&qr_payload(&[1, 2, 3, 4, 5]), "five seeds");
    refused(&FirstContact { profile: 0, ..first_contact(1, false) }, "profile 0");
    refused(&FirstContact { profile: 3, ..first_contact(1, false) }, "profile 3");
    refused(&FirstContact { mode: 0, ..first_contact(1, false) }, "mode 0");
    refused(&FirstContact { mode: 3, ..first_contact(1, false) }, "mode 3");
    refused(&FirstContact { hybrid_flag: 2, ..first_contact(1, false) }, "hybrid_flag 2");
    refused(&FirstContact { tickets: vec![], ..first_contact(1, false) }, "no tickets");
    refused(&FirstContact { tickets: (1..=5).map(ticket).collect(), ..first_contact(1, false) }, "five tickets");
    refused(&FirstContact { device_share: None, ..first_contact(1, true) }, "hybrid without a share");
    refused(&FirstContact { device_share: Some(blob("x", 1216)), ..first_contact(1, false) }, "a share without hybrid");
    refused(&FirstContact { device_share: Some(blob("x", 1215)), ..first_contact(1, true) }, "a short share");
    refused(&FcInner { profile: 0, ..fc_inner() }, "sealed profile 0");
    refused(&FcInner { profile: 3, ..fc_inner() }, "sealed profile 3");
    refused(&AssuranceRecord { profile: 0, ..assurance_record(1) }, "profile 0");
    refused(&AssuranceRecord { mode: 0, hybrid_flag: 0, kex_bit: 255, ..assurance_record(1) }, "mode 0");
    refused(&AssuranceRecord { mode: 3, hybrid_flag: 0, kex_bit: 255, ..assurance_record(1) }, "mode 3");
    refused(&AssuranceRecord { hybrid_flag: 2, ..assurance_record(1) }, "hybrid_flag 2");
    refused(&AssuranceRecord { legs: vec![], ..assurance_record(1) }, "no legs");
    refused(&assurance_record(5), "five legs");
    // 12.6: request types 0 to 9, and statuses 0 to 6
    accepted(&RequestBody { req_type: 9, payload: Blob(vec![]) }, "the frame of req_type 9");
    refused(&RequestBody { req_type: 10, payload: Blob(vec![]) }, "req_type 10");
    accepted(&ResponseBody { status: 6, claim: claim(0), notices: vec![], payload: Blob(vec![]) }, "status 6, not served");
    refused(&ResponseBody { status: 7, claim: claim(0), notices: vec![], payload: Blob(vec![]) }, "status 7");
    // 12.1: the `level` of an entry of a transfer payload is 0 to 3
    let mut transfer = transfer_payload(&[1, 2]);
    let QrEntries::Transfer(entries) = &mut transfer.entries else { panic!() };
    entries[1].level = 4;
    refused(&transfer, "a transfer payload whose source is at level 4");
    refused(&QrPayload { entries: QrEntries::Transfer(vec![]), ..transfer_payload(&[1]) }, "a transfer payload with no entries");
    refused(&transfer_payload(&[1, 2, 3, 4, 5]), "a transfer payload with five entries");
    refused(&RecordContent::Data(blob("d", 16_385)), "data over 16,384 bytes");
    accepted(&RecordContent::Data(blob("d", 16_384)), "data of 16,384 bytes");
    // 12.8: `seq` is below 2^24
    accepted(&Record { sess_id: b("s"), seq: (1 << 24) - 1, sealed: blob("s", 17) }, "the last seq");
    refused(&Record { sess_id: b("s"), seq: 1 << 24, sealed: blob("s", 17) }, "seq 2^24");
    refused(&Record { sess_id: b("s"), seq: u64::MAX, sealed: blob("s", 17) }, "the largest u64");
}

/// 12.1, values: a subtype is 1 to 4 when the channel beside it is optical, and zero otherwise.
/// In a record, an activation request, an add request and an issue record.
#[test]
fn subtype_goes_with_its_channel() {
    for channel in 1..=4u8 {
        for subtype in 0..=6u8 {
            let fits = if channel == 2 { (1..=4).contains(&subtype) } else { subtype == 0 };
            let kex = if channel == 3 { 1 } else { 255 };
            let zero = Bytes([0; 16]);
            let record = ComponentRecord { channel, subtype, kex_bit: kex, introducer_id: zero, root_id: zero, ..component_record() };
            let request = ActivateRequest { observed_channel: channel, observed_subtype: subtype, observed_kex: kex, ..activate_request() };
            let add = add_component(channel, subtype, kex);
            let why = format!("channel {channel}, subtype {subtype}");
            assert_eq!(record.encode().is_ok(), fits, "record: {why}");
            assert_eq!(ComponentRecord::decode(&record.to_bytes_unchecked()).is_ok(), fits, "record: {why}");
            assert_eq!(request.encode().is_ok(), fits, "activation: {why}");
            assert_eq!(add.to_payload().is_ok(), fits, "add: {why}");
            // 12.4: an issue record is for channel 1 or 2
            let issue = IssueRecord { channel, subtype, ..issue_record(1, 1, 2) };
            assert_eq!(issue.encode().is_ok(), fits && channel <= 2, "issue record: {why}");
            assert_eq!(IssueRecord::decode(&issue.to_bytes_unchecked()).is_ok(), fits && channel <= 2, "issue record: {why}");
        }
    }
    refused(&IssueRecord { channel: 0, subtype: 0, ..issue_record(1, 1, 2) }, "an issue record for channel 0");
}

/// 12.1, fields that go together, rows 2 and 3: the key exchange and the introducer of a
/// component follow its channel.
#[test]
fn a_component_names_a_key_exchange_only_for_the_network() {
    for channel in 1..=4u8 {
        let subtype = if channel == 2 { 1 } else { 0 };
        let zero = Bytes([0; 16]);
        for kex in 0..=255u8 {
            let fits = (kex <= 15 || kex == 255) && (channel == 3) != (kex == 255);
            let why = format!("channel {channel}, kex {kex}");
            let record = ComponentRecord { channel, subtype, kex_bit: kex, introducer_id: zero, root_id: zero, ..component_record() };
            assert_eq!(record.encode().is_ok(), fits, "record: {why}");
            assert_eq!(ComponentRecord::decode(&record.to_bytes_unchecked()).is_ok(), fits, "record: {why}");
            let request = ActivateRequest { observed_channel: channel, observed_subtype: subtype, observed_kex: kex, ..activate_request() };
            assert_eq!(request.encode().is_ok(), fits, "activation: {why}");
            assert_eq!(ActivateRequest::decode(&request.to_bytes_unchecked()).is_ok(), fits, "activation: {why}");
            let add = add_component(channel, subtype, kex);
            assert_eq!(add.to_payload().is_ok(), fits, "add: {why}");
            let mut raw = [fill("e", 16), fill("n", 32), vec![channel, subtype, kex], fill("t", 32)].concat();
            assert_eq!(Request::from_payload(1, &raw).is_ok(), fits, "add, decoded: {why}");
            raw.push(0);
            assert!(Request::from_payload(1, &raw).is_err());
        }
        // `introducer_id` and `root_id` are zero when the channel is network or transfer
        let kex_bit = if channel == 3 { 1 } else { 255 };
        let named = channel <= 2;
        let with_introducer = ComponentRecord { channel, subtype, kex_bit, introducer_id: b("intro"), root_id: zero, ..component_record() };
        let with_root = ComponentRecord { channel, subtype, kex_bit, introducer_id: zero, root_id: b("root"), ..component_record() };
        assert_eq!(with_introducer.encode().is_ok(), named, "channel {channel} with an introducer");
        assert_eq!(ComponentRecord::decode(&with_introducer.to_bytes_unchecked()).is_ok(), named, "channel {channel} with an introducer");
        assert_eq!(with_root.encode().is_ok(), named, "channel {channel} with a root");
        assert_eq!(ComponentRecord::decode(&with_root.to_bytes_unchecked()).is_ok(), named, "channel {channel} with a root");
    }
    // the record inside an activation response and an add response is held to the same rules
    let bad = ComponentRecord { kex_bit: 255, ..network_record() };
    refused(&ActivateResponse { account_id: b("a"), centre_nonce: b("n"), r: bad.clone(), claim: claim(1), tag2: b("t") }, "R inside a response");
    assert!(Response::AddComponent { centre_nonce: b("n"), r: bad, claim: claim(1), tag2: b("t") }.to_payload(1).is_err(), "R inside an add response");
}

/// 12.1, fields that go together, rows 4 and 5: on the TLS path `hop` is 3, `kex_bit` is not
/// 255 and `operator_level` is zero. On the relay path any listed value is accepted.
#[test]
fn a_site_component_on_the_tls_path() {
    for path in 1..=2u8 {
        for hop in 1..=3u8 {
            for kex in 0..=255u8 {
                let fits = (kex <= 15 || kex == 255) && (path == 2 || (hop == 3 && kex != 255));
                let why = format!("path {path}, hop {hop}, kex {kex}");
                let record = SiteComponentRecord { path, hop, kex_bit: kex, operator_level: 0, ..site_component_record() };
                assert_eq!(record.encode().is_ok(), fits, "record: {why}");
                assert_eq!(SiteComponentRecord::decode(&record.to_bytes_unchecked()).is_ok(), fits, "record: {why}");
                let request = SiteActivateRequest { observed_path: path, observed_hop: hop, observed_kex: kex, ..site_activate_request() };
                assert_eq!(request.encode().is_ok(), fits, "activation: {why}");
                assert_eq!(SiteActivateRequest::decode(&request.to_bytes_unchecked()).is_ok(), fits, "activation: {why}");
            }
        }
    }
    for operator_level in 0..=3u8 {
        accepted(&SiteComponentRecord { operator_level, ..site_component_record() }, "any level on the relay path");
        let x = SiteComponentRecord { operator_level, ..tls_site_record() };
        assert_eq!(x.encode().is_ok(), operator_level == 0, "operator_level {operator_level} on the TLS path");
        assert_eq!(SiteComponentRecord::decode(&x.to_bytes_unchecked()).is_ok(), operator_level == 0);
    }
    refused(
        &SiteActivateResponse { centre_nonce: b("cn"), record: SiteComponentRecord { hop: 1, ..tls_site_record() }, claim: claim(1), tag2: b("t") },
        "the record inside a response is held to the same rules",
    );
}

/// 12.1, fields that go together, row 1, which is the part of the table of 7.5 that a decoder
/// can apply. In an `FcHead` and in an `AssuranceRecord`.
///
/// 12.1, values, and 5.9: the exchange a pairing runs is closed. The `kex_bit` of an `FcHead`
/// or an `AssuranceRecord` is 1 or 255, and every other value is refused under either flag.
#[test]
fn the_mode_and_the_hybrid_input_go_together() {
    for mode in 1..=2u8 {
        for hybrid_flag in 0..=1u8 {
            for kex_bit in 0..=255u8 {
                let fits = match hybrid_flag {
                    1 => mode == 1 && kex_bit == 1,
                    _ => kex_bit == 255,
                };
                assert!(!fits || kex_bit == 1 || kex_bit == 255);
                let why = format!("mode {mode}, hybrid_flag {hybrid_flag}, kex_bit {kex_bit}");
                let fc = FirstContact { mode, hybrid_flag, kex_bit, ..first_contact(1, hybrid_flag == 1) };
                assert_eq!(fc.encode().is_ok(), fits, "request: {why}");
                assert_eq!(FirstContact::decode(&fc.to_bytes_unchecked()).is_ok(), fits, "request: {why}");
                let ar = AssuranceRecord { mode, hybrid_flag, kex_bit, ..assurance_record(1) };
                assert_eq!(ar.encode().is_ok(), fits, "record: {why}");
                assert_eq!(AssuranceRecord::decode(&ar.to_bytes_unchecked()).is_ok(), fits, "record: {why}");
            }
        }
    }
    // The three rows of 7.5. A decoder cannot tell the third from the second: whether a request
    // is a refresh is known only in processing.
    accepted(&first_contact(1, true), "a new pairing in hybrid mode: 1, 1, 1, a share");
    accepted(&first_contact(1, false), "a new pairing in symmetric-only mode: 2, 0, 255, no share");
    accepted(&FirstContact { mode: 1, ..first_contact(1, false) }, "a refresh of a pairing made in hybrid mode: 1, 0, 255, no share");
    refused(&FirstContact { mode: 2, ..first_contact(1, true) }, "symmetric-only with a hybrid input: no row");
    refused(&FirstContact { kex_bit: 1, ..first_contact(1, false) }, "a key exchange named without a hybrid input: no row");
    // 5.9: records are open and the exchange a pairing runs is closed. An identifier that a
    // record may name is refused here, defined in 5.9 or not.
    for kex_bit in [0u8, 2, 4, 5, 14, 15] {
        refused(&FirstContact { kex_bit, ..first_contact(1, true) }, "a pairing that runs another exchange");
        refused(&AssuranceRecord { kex_bit, ..assurance_record(1) }, "a record of a pairing that ran another exchange");
        assert!(RecordContent::Refresh(Box::new(FirstContact { kex_bit, ..first_contact(1, false) })).encode().is_err(), "a refresh that names an exchange");
    }
    // 12.8: the payload of a refresh record is a `FirstContact` with `hybrid_flag` zero
    refused(&RecordContent::Refresh(Box::new(first_contact(1, true))), "a refresh with a hybrid input");
    accepted(&RecordContent::Refresh(Box::new(FirstContact { mode: 1, ..first_contact(1, false) })), "a refresh names the pairing's mode, here hybrid");
    accepted(&RecordContent::Refresh(Box::new(first_contact(1, false))), "a refresh names the pairing's mode, here symmetric-only");
}

/// 12.1, fields that go together, rows 7 and 8.
#[test]
fn transfer_payloads_and_new_pairings_leave_fields_zero() {
    let transfer = transfer_payload(&[1, 2]);
    accepted(&transfer, "a transfer payload");
    // "each of its entries ends with the three bytes that say what the old device's records
    // support. No other payload has those bytes."
    refused(&QrPayload { flags: 0, ..transfer.clone() }, "the entries of a transfer in a payload that is not one");
    refused(&QrPayload { flags: 1, introducer_id: Bytes([0; 16]), ..qr_payload(&[1, 2]) }, "a transfer payload whose entries lack the three bytes");
    // the same bytes with the flag changed and the check made good: the length no longer fits
    for (x, flags) in [(transfer.clone(), 0u8), (QrPayload { introducer_id: Bytes([0; 16]), ..qr_payload(&[1, 2]) }, 1)] {
        let mut m = x.encode().unwrap();
        m[6] = flags;
        let n = m.len() - 4;
        let check = h(&m[..n]);
        m[n..].copy_from_slice(&check[..4]);
        assert!(QrPayload::decode(&m).is_err(), "flags {flags} over the entries of the other layout");
    }
    refused(&QrPayload { introducer_id: b("intro"), ..transfer.clone() }, "a transfer payload that names an introducer");
    let mut one_bit = transfer.clone();
    one_bit.introducer_id.0[15] = 1;
    refused(&one_bit, "a transfer payload with one bit of an introducer");

    let new = FcInner { refresh_of: Bytes([0; 16]), base: 0, ar_hash: Bytes([0; 32]), ..fc_inner() };
    accepted(&new, "a new pairing");
    refused(&FcInner { base: 1, ..new.clone() }, "a base without a pairing to refresh");
    refused(&FcInner { ar_hash: b("arh"), ..new.clone() }, "an ar_hash without a pairing to refresh");
    let mut one_bit = new.clone();
    one_bit.ar_hash.0[31] = 1;
    refused(&one_bit, "one bit of an ar_hash without a pairing to refresh");
    accepted(&FcInner { base: 0, ar_hash: Bytes([0; 32]), ..fc_inner() }, "a refresh at generation zero: the rule runs one way");
}

/// 12.1: a list of `centre_id` values is strictly ascending. 12.4 and 12.7 say which lists.
#[test]
fn centre_lists_are_strictly_ascending() {
    accepted(&qr_payload(&[1, 2, 9, 0xFFFF]), "ascending");
    accepted(&qr_payload(&[0, 1]), "centre 0 first");
    refused(&qr_payload(&[2, 1]), "QrPayload, descending");
    refused(&qr_payload(&[1, 1]), "QrPayload, one centre twice");
    refused(&qr_payload(&[1, 3, 2, 4]), "QrPayload, out of order in the middle");
    accepted(&transfer_payload(&[0, 7, 0xFFFF]), "a transfer payload, ascending");
    refused(&transfer_payload(&[2, 1]), "a transfer payload, descending");
    refused(&transfer_payload(&[3, 3]), "a transfer payload, one centre twice");
    refused(&IssueRecord { centres: vec![2, 1], ..issue_record(2, 1, 2) }, "IssueRecord, descending");
    refused(&IssueRecord { centres: vec![7, 7], ..issue_record(2, 1, 2) }, "IssueRecord, one centre twice");
    refused(&IssueRecord { centres: vec![1, 2, 4, 3], ..issue_record(4, 1, 2) }, "IssueRecord, out of order at the end");
    let mut ar = assurance_record(3);
    ar.legs.swap(0, 1);
    refused(&ar, "AssuranceRecord, descending");
    let mut ar = assurance_record(3);
    ar.legs[2].centre_id = 2;
    refused(&ar, "AssuranceRecord, one centre twice");

    // 12.7: a decoder does not check that the tickets of a `FirstContact` are in order or are
    // distinct. Step 3 of 7.5 does, and the combiner refuses them whatever happens (7.4).
    let unordered = FirstContact { tickets: vec![ticket(2), ticket(1)], ..first_contact(2, false) };
    let twice = FirstContact { tickets: vec![ticket(1), ticket(1)], ..first_contact(2, false) };
    accepted(&unordered, "tickets out of order");
    accepted(&twice, "one ticket twice");
    let k = [7u8; 32];
    assert!(matches!(kdf::k_c(b"ctx", &[(2, &k), (1, &k)]), Err(Error::Combine(_))));
    assert!(matches!(kdf::k_c(b"ctx", &[(1, &k), (1, &k)]), Err(Error::Combine(_))));
}

/// 12.1: `sig_alg` is 2 or 3 where an online key signs, and a signature has exactly the length
/// 5.5 gives for it.
#[test]
fn online_keys_sign_with_sig_alg_2_or_3() {
    for sig_alg in 0..=4u8 {
        let len = sig_len(sig_alg).unwrap_or(7_856);
        let request = SiteComponentRequest { sig_alg, signature: blob("sig", len), ..site_component_request(2) };
        let fits = sig_alg == 2 || sig_alg == 3;
        assert_eq!(request.encode().is_ok(), fits, "SiteComponentRequest, sig_alg {sig_alg}");
        assert_eq!(SiteComponentRequest::decode(&request.to_bytes_unchecked()).is_ok(), fits, "SiteComponentRequest, sig_alg {sig_alg}");
        let response = FirstContactResponse { sig_alg, signature: blob("sig", len), ..fc_response(false, 2, 1) };
        assert_eq!(response.encode().is_ok(), fits, "FirstContactResponse, sig_alg {sig_alg}");
        assert_eq!(FirstContactResponse::decode(&response.to_bytes_unchecked(), false).is_ok(), fits, "FirstContactResponse, sig_alg {sig_alg}");
    }
    for (sig_alg, len, why) in [(2u8, 7_855, "one byte short"), (2, 7_857, "one byte long"), (2, 17_088, "the length of sig_alg 3"), (3, 7_856, "the length of sig_alg 2"), (3, 17_087, "one byte short")] {
        refused(&SiteComponentRequest { sig_alg, signature: blob("sig", len), ..site_component_request(2) }, why);
        let x = FirstContactResponse { sig_alg, signature: blob("sig", len), ..fc_response(false, 2, 1) };
        assert!(x.encode().is_err(), "{why}");
        assert!(FirstContactResponse::decode(&x.to_bytes_unchecked(), false).is_err(), "{why}");
    }
}

/// 12.1: a sealed part shorter than its tag is malformed, and where the plaintext has a fixed
/// length any other length is.
#[test]
fn sealed_parts_have_their_lengths() {
    let exchange = |n: usize| ExchangeRequest { centre_id: 1, account_id: b("a"), n: 0, sealed: blob("s", n) };
    refused(&exchange(15), "sealed part shorter than a tag");
    refused(&exchange((1 << 20) + 17), "sealed part over 1 MiB + 16");
    accepted(&exchange((1 << 20) + 16), "the largest sealed part");
    refused(&ExchangeResponse { centre_id: 1, account_id: b("a"), n: 0, sealed: blob("s", 15) }, "a response shorter than a tag");
    refused(&Record { sess_id: b("s"), seq: 0, sealed: blob("s", 16) }, "a record with no room for a type");
    refused(&Record { sess_id: b("s"), seq: 0, sealed: blob("s", 16_402) }, "a record over its maximum");
    accepted(&Record { sess_id: b("s"), seq: 0, sealed: blob("s", 17) }, "the smallest record");
    // 12.7: a decoder accepts 110, 132, 154 or 176 bytes and no other length
    for n in 0..=220usize {
        let x = FirstContactResponse { sealed_ar: blob("x", n), ..fc_response(false, 2, 1) };
        let fits = [110, 132, 154, 176].contains(&n);
        assert_eq!(x.encode().is_ok(), fits, "a sealed record of {n} bytes");
        assert_eq!(FirstContactResponse::decode(&x.to_bytes_unchecked(), false).is_ok(), fits, "a sealed record of {n} bytes");
    }
    for (x, hybrid, why) in [
        (FirstContactResponse { site_share: Some(blob("x", 1119)), ..fc_response(true, 2, 1) }, true, "a short share"),
        (FirstContactResponse { site_share: Some(blob("x", 1121)), ..fc_response(true, 2, 1) }, true, "a long share"),
    ] {
        assert!(x.encode().is_err(), "{why}");
        assert!(FirstContactResponse::decode(&x.to_bytes_unchecked(), hybrid).is_err(), "{why}");
    }
    // 12.1: the response does not say whether it carries a share. Read with the wrong answer
    // to that, it fails.
    let r = fc_response(true, 2, 1).encode().unwrap();
    assert!(FirstContactResponse::decode(&r, false).is_err());
    let r = fc_response(false, 2, 1).encode().unwrap();
    assert!(FirstContactResponse::decode(&r, true).is_err());
}

/// 12.2, 12.4 and 12.5: the four messages Draft 0.5 adds, byte for byte.
#[test]
fn the_four_new_messages() {
    let hdr = |t: u8| vec![b'M', b'C', 8, 0, 1, t];
    let (id, secret): (Bytes<16>, Bytes<32>) = (b("id"), b("secret"));

    let refusal = Refused {}.encode().unwrap();
    assert_eq!(refusal, hdr(0x0F), "Refused is its header and nothing else");
    assert_eq!(Refused::decode(&refusal), Ok(Refused {}));
    assert!(Refused::decode(&[refusal.clone(), vec![0]].concat()).is_err(), "a refusal carries no reason");

    let request = ComponentRequest { centre_id: 0x0102 }.encode().unwrap();
    assert_eq!(request, [hdr(0x0C), vec![1, 2]].concat());

    let reply = ComponentReply { enrol_id: id, s: secret }.encode().unwrap();
    assert_eq!(reply, [hdr(0x0D), id.0.to_vec(), secret.0.to_vec()].concat());
    assert_eq!(reply.len(), 54);

    let site_reply = SiteComponentReply { component_id: id, sk: secret }.encode().unwrap();
    assert_eq!(site_reply, [hdr(0x0B), id.0.to_vec(), secret.0.to_vec()].concat());
    assert_eq!(site_reply.len(), 54);
    // the same two fields in the centre channel, for the relay path, have no header (12.6)
    let relayed = Response::RelaySiteComponent { component_id: id, sk: secret }.to_payload(4).unwrap();
    assert_eq!(relayed, site_reply[6..]);

    // no one of them reads as another
    assert!(ComponentReply::decode(&site_reply).is_err() && SiteComponentReply::decode(&reply).is_err());
    assert!(Refused::decode(&hdr(0x0D)).is_err() && ComponentRequest::decode(&refusal).is_err());

    // 12.2: a party that asked gets its reply or a `Refused`, and tells them apart by the type
    assert_eq!(message_type(&refusal), Ok(ty::REFUSED));
    assert_eq!(message_type(&reply), Ok(ty::COMPONENT_REPLY));
    assert_eq!(message_type(&site_reply), Ok(ty::SITE_COMPONENT_REPLY));
    assert_eq!(message_type(&request), Ok(ty::COMPONENT_REQUEST));
    assert!(ComponentReply::decode(&refusal).is_err(), "a refusal is not a reply");
}

/// 12.2: the two tables of types. A receiver refuses a type they do not list. 0x4F is not
/// assigned.
#[test]
fn unknown_types_are_refused() {
    let known = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0F, 0x10, 0x11, 0x20, 0x21, 0x22, 0x23, 0x30, 0x31, 0x32, 0x33,
        // layer 5
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x50, 0x51, 0x52, 0x53,
    ];
    assert_eq!(known.len(), 24 + 19);
    for t in 0..=255u8 {
        let got = message_type(&[b'M', b'C', 8, 0, 1, t]);
        if known.contains(&t) {
            assert_eq!(got, Ok(t), "type {t:#04x}");
        } else {
            assert!(matches!(got, Err(Error::Malformed(_))), "type {t:#04x} is in no table");
        }
    }
    assert!(message_type(b"MC\x08\x00\x01").is_err(), "five bytes are not a header");
    assert!(message_type(b"MC\x07\x00\x01\x30").is_err(), "a header of Draft 0.7");
    assert_eq!(message_type(b"MC\x08\x00\x01\x30"), Ok(0x30));
    // every constant of the table is the type its structure writes
    for (t, name) in [
        (ty::MANIFEST, 0x40), (ty::POLICY_TABLE, 0x41), (ty::SNAPSHOT, 0x42), (ty::SITE_RECORD, 0x43), (ty::ONLINE_KEY_CERT, 0x44),
        (ty::OPERATOR_GRANT, 0x45), (ty::WITHDRAWAL, 0x46), (ty::WITNESS_SIGNATURE, 0x47), (ty::WITNESS_SEAL, 0x48), (ty::PROOF, 0x49),
        (ty::SNAPSHOT_MESSAGE, 0x4A), (ty::WITNESS_REQUEST, 0x4B), (ty::WITNESS_START, 0x4C), (ty::SIGNED_RECORD, 0x4D),
        (ty::SITE_REGISTRATION, 0x4E), (ty::MANIFEST_MESSAGE, 0x50), (ty::POLICY_MESSAGE, 0x51), (ty::SITE_ANSWER, 0x52), (ty::WITNESS_WITHDRAWAL, 0x53),
    ] {
        assert_eq!(t, name);
    }
    assert_eq!(message_type(&ticket(1).encode().unwrap()), Ok(ty::TICKET));
}

/// The names of section 12 in the JSON form, for the fields and structures that are new.
#[test]
fn new_and_renamed_fields_keep_the_names_of_section_12() {
    let json = |x: serde_json::Value| -> Vec<String> { x.as_object().unwrap().keys().cloned().collect() };
    assert_eq!(serde_json::to_string(&Refused {}).unwrap(), "{}");
    assert_eq!(json(serde_json::to_value(ComponentRequest { centre_id: 1 }).unwrap()), ["centre_id"]);
    assert_eq!(json(serde_json::to_value(ComponentReply { enrol_id: b("e"), s: b("s") }).unwrap()), ["enrol_id", "s"]);
    assert_eq!(json(serde_json::to_value(SiteComponentReply { component_id: b("c"), sk: b("s") }).unwrap()), ["component_id", "sk"]);
    let request = serde_json::to_value(site_component_request(2)).unwrap();
    assert_eq!(json(request.clone()), ["centre_id", "cert_id", "nonce", "sent_at", "sig_alg", "signature", "site_id"]);
    let back: SiteComponentRequest = serde_json::from_value(request).unwrap();
    assert_eq!(back, site_component_request(2));
    let back: Refused = serde_json::from_str("{}").unwrap();
    assert_eq!(back, Refused {});
}

/// What 12.1 leaves to processing: each of these is accepted by the decoder. 12.1 closes the
/// list of what a decoder refuses, and the sentence named beside each case gives it to
/// processing or says that any value is accepted.
#[test]
fn what_the_decoder_does_not_refuse() {
    // 12.6: the sealed part of an exchange holds a padded body, which is never empty. The
    // envelope is held only to "not shorter than 16 bytes".
    accepted(&ExchangeResponse { centre_id: 1, account_id: b("acct"), n: 7, sealed: blob("sealed", 16) }, "an exchange with no body");
    accepted(&ExchangeRequest { centre_id: 1, account_id: b("acct"), n: 7, sealed: blob("sealed", 100) }, "a body of 84 bytes");
    // 12.6: `accepted` equals `n`, which the response does not carry
    for n in [0u8, 1, 50, 51, 255] {
        assert_eq!(Response::from_payload(2, &[n]), Ok(Response::Issue { accepted: n }));
    }
    // 12.6: a sender sets the count of notices to zero, and a receiver ignores any it is sent.
    let noticed = ResponseBody { status: 0, claim: claim(2), notices: vec![Notice { notice: 200, data: blob("n", 300) }], payload: Blob(vec![]) };
    accepted(&noticed, "a notice of an unknown number");
    assert_eq!(noticed.response(0), Ok(Some(Response::Empty)));
    // 12.1: a zero introducer is required of a transfer payload and of a network or transfer
    // record. On an optical or direct component `introducer_id` and `root_id` take any value.
    accepted(&QrPayload { introducer_id: Bytes([0; 16]), ..qr_payload(&[1]) }, "an optical payload with no introducer");
    accepted(&ComponentRecord { introducer_id: Bytes([0; 16]), root_id: Bytes([0; 16]), ..component_record() }, "an optical record with no introducer");
    accepted(&ComponentRecord { channel: 1, subtype: 0, introducer_id: Bytes([0; 16]), root_id: b("root"), ..component_record() }, "a direct record with a root and no introducer");
    // 12.1, fields that take any value: the four policy fields. Step 7 of 7.5 refuses what
    // cannot be met.
    accepted(&FcInner { min_centres: 255, tolerance: 255, min_assurance: 255, max_age_days: 65_535, ..fc_inner() }, "a policy nothing can meet");
    accepted(&AssuranceRecord { min_centres: 0, tolerance: 200, min_assurance: 9, ..assurance_record(1) }, "the same in a record");
    accepted(&AssuranceRecord { max_age_days: 65_535, ..assurance_record(1) }, "the longest age");
    // 12.1: a rule stated in sections 4 to 9 and not in section 12 is applied in processing.
    // One example it gives is that a request under profile T carries one ticket.
    accepted(&FirstContact { profile: 2, ..first_contact(4, false) }, "profile T with four tickets");
    accepted(&FirstContact { profile: 1, ..first_contact(1, false) }, "profile F with one ticket");
    accepted(&AssuranceRecord { profile: 2, ..assurance_record(4) }, "a record under profile T with four centres");
    // 12.7: a decoder does not compare a ticket's two times with each other, in a ticket body
    // or in a ticket response. That they are 600 seconds apart is checked in processing.
    let body = TicketBody { k_c: b("kc"), bind: b("bind"), device_claim: claim(2), site_claim: claim(1), policy_version: 3, issued_at: 1_800_000_000, expires_at: 1 };
    accepted(&body, "a ticket that expired before it was issued");
    accepted(&TicketBody { expires_at: body.issued_at + 601, ..body.clone() }, "a ticket that lives 601 seconds");
    accepted(&TicketBody { issued_at: u64::MAX, expires_at: 599, ..body.clone() }, "times that wrap");
    let tr = TicketResponse { expires_at: 1_800_000_601, ..ticket_response() };
    assert_eq!(Response::Ticket(tr.clone()).to_payload(3).map(|p| p.len()), Ok(224), "a ticket response whose ticket lives 601 seconds");
    // 7.3: the head of the ticket names the centre and the site the device asked. That is the
    // device's check, and the response is read with the `req_type` of its request alone.
    let other = Ticket { site_id: b("another site"), centre_id: 9, ..ticket(1) };
    assert!(Response::Ticket(TicketResponse { ticket: other, ..tr.clone() }).to_payload(3).is_ok(), "a ticket for another site");
    // 12.1, fields that take any value: `record_version` and `E_eff`. Zero is an epoch not
    // known (9.4), and a version the device does not hold is a prompt to fetch it (7.3).
    for (record_version, e_eff) in [(0, 0), (u32::MAX, u32::MAX), (0, 500_000), (9, 0)] {
        assert!(Response::Ticket(TicketResponse { record_version, e_eff, ..tr.clone() }).to_payload(3).is_ok());
    }
    let mut ar = assurance_record(2);
    (ar.legs[0].e_eff, ar.legs[1].e_eff) = (0, u32::MAX);
    accepted(&ar, "a record whose keys took effect in no known epoch and in the last");

    // 12.1, fields that take any value
    // `g`, `E` and `E_eff`
    accepted(&Ticket { g: 0, e: u32::MAX, ..ticket(1) }, "a ticket for no generation and the last epoch");
    accepted(&SiteComponentRecord { g: u32::MAX, e_eff: 0, ..site_component_record() }, "a site record for epoch 0");
    accepted(&SiteActivateRequest { e: 0, ..site_activate_request() }, "an activation for epoch 0");
    // the `enrol_id` values within one `IssueRecord`: a centre refuses a repeat, in processing
    let mut twice = issue_record(2, 3, 2);
    twice.entries[2].enrol_id = twice.entries[0].enrol_id;
    accepted(&twice, "an issue record that names one enrol_id twice");
    // `n` in an `IssueRecord`, whatever its `subtype`
    for subtype in 1..=4u8 {
        for n in [1usize, 2, 50] {
            accepted(&IssueRecord { subtype, ..issue_record(1, n, 2) }, "any count of entries under any optical subtype");
        }
    }
    accepted(&IssueRecord { channel: 1, subtype: 0, ..issue_record(1, 50, 2) }, "fifty entries for the direct channel");
    // `site_auth`: zero for a site's first component and a MAC for a later one, which only the
    // centre can tell apart. 12.5: a decoder accepts any 32 bytes.
    accepted(&SiteActivateRequest { site_auth: Bytes([0; 32]), ..site_activate_request() }, "a zero site_auth");
    accepted(&SiteActivateRequest { site_auth: Bytes([0xFF; 32]), ..site_activate_request() }, "a site_auth of any bytes");
    // every identifier: zero is an identifier like any other to a decoder
    let (z16, z32): (Bytes<16>, Bytes<32>) = (Bytes([0; 16]), Bytes([0; 32]));
    accepted(&AssuranceRecord { pairing_id: z16, identity_hash: z32, ..assurance_record(1) }, "a record of pairing zero");
    let zero_pairing = FirstContactResponse { pairing_id: z16, cert_id: z16, ..fc_response(false, 2, 1) };
    assert_eq!(FirstContactResponse::decode(&zero_pairing.encode().unwrap(), false), Ok(zero_pairing), "a response that issues pairing zero");
    accepted(&ExchangeRequest { centre_id: 0, account_id: z16, n: 0, sealed: blob("s", 272) }, "account zero at centre zero");
    accepted(&RevokeRequest { centre_id: 0, account_id: z16, r: z32 }, "a revocation for account zero");
    accepted(&ComponentRecord { enrol_id: z16, ..component_record() }, "enrol_id zero");
    accepted(&SiteComponentRecord { component_id: z16, site_id: z16, ..site_component_record() }, "component zero of site zero");
    accepted(&SessionOpen { sid: z16, device_nonce: z32 }, "sid zero");
    accepted(&RecordContent::State { generation: 0, sid: z16 }, "a state record of generation zero");
    accepted(&FirstContact { site_id: z16, bind: z32, ..first_contact(1, false) }, "a request to site zero");
    accepted(&QrPayload { enrol_id: z16, ..qr_payload(&[0]) }, "a payload for centre zero");

    // 12.1: a decoder has nothing of the request but whether a share was asked for. It does not
    // compare the `fc_hash` of a response with a request, which the device does (7.5).
    let no_request = FirstContactResponse { fc_hash: Bytes([0; 64]), ..fc_response(true, 3, 2) };
    assert_eq!(FirstContactResponse::decode(&no_request.encode().unwrap(), true), Ok(no_request), "a response that names no request");

    // 12.6, add component: the `claim` of the payload equals the `claim` of the body around
    // it. The device compares them (6.6). A decoder does not.
    let payload = Response::AddComponent { centre_nonce: b("n"), r: component_record(), claim: claim(3), tag2: b("t") }.to_payload(1).unwrap();
    let body = ResponseBody { status: 0, claim: claim(1), notices: vec![], payload: Blob(payload) }.encode().unwrap();
    let (rb, read) = Response::from_body(1, &body).unwrap();
    let Some(Response::AddComponent { claim: inner, .. }) = read else { panic!("not an add response") };
    assert_eq!((rb.claim.level, inner.level), (1, 3), "two claims that differ, read as they stand");
}

/// 5.9: records are open. A component record, a site's component record and a leg claim may
/// name an identifier the draft does not define. A receiver accepts it and keeps it as it
/// stands. 12.1: every identifier from 0 to 15 is accepted on every channel and path where a
/// `kex_bit` may differ from 255 at all.
#[test]
fn records_name_any_key_exchange_from_0_to_15() {
    for kex in 0..=255u8 {
        let fits = kex <= 15;
        let why = format!("kex {kex}");
        let record = ComponentRecord { kex_bit: kex, ..network_record() };
        assert_eq!(record.encode().is_ok(), fits, "a network record: {why}");
        assert_eq!(ComponentRecord::decode(&record.to_bytes_unchecked()).is_ok(), fits, "a network record: {why}");
        let request = ActivateRequest { observed_channel: 3, observed_subtype: 0, observed_kex: kex, ..activate_request() };
        assert_eq!(ActivateRequest::decode(&request.to_bytes_unchecked()).is_ok(), fits, "an activation: {why}");
        assert_eq!(add_component(3, 0, kex).to_payload().is_ok(), fits, "an add request: {why}");
        // the TLS path, and each hop of the relay path. 255 is none, which the relay path allows.
        let tls = SiteComponentRecord { kex_bit: kex, ..tls_site_record() };
        assert_eq!(SiteComponentRecord::decode(&tls.to_bytes_unchecked()).is_ok(), fits, "the TLS path: {why}");
        let activation = SiteActivateRequest { observed_kex: kex, ..site_activate_request() };
        assert_eq!(SiteActivateRequest::decode(&activation.to_bytes_unchecked()).is_ok(), fits, "a site activation: {why}");
        for hop in 1..=3u8 {
            let relay = SiteComponentRecord { hop, kex_bit: kex, ..site_component_record() };
            assert_eq!(SiteComponentRecord::decode(&relay.to_bytes_unchecked()).is_ok(), fits || kex == 255, "the relay path, hop {hop}: {why}");
        }
        if fits {
            // kept and hashed as it stands: the byte that came in is the byte that goes out
            let bytes = record.encode().unwrap();
            assert_eq!((bytes[6 + 16 + 2], ComponentRecord::decode(&bytes).unwrap().kex_bit), (kex, kex));
            let bytes = tls.encode().unwrap();
            assert_eq!((bytes[6 + 32 + 2], SiteComponentRecord::decode(&bytes).unwrap().kex_bit), (kex, kex));
        }
    }
    // 12.3: `LegClaim = level u8 || lineages u8 || kex_alts u16`, byte for byte
    assert_eq!(LegClaim { level: 3, lineages: 7, kex_alts: 0x0440 }.encode().unwrap(), [3, 7, 0x04, 0x40]);
    // 12.1 and 9.3: `kex_alts` takes any value. A bit that 5.9 does not define is kept.
    for kex_alts in (0..16).map(|bit| 1u16 << bit).chain([0, 0x0020, 0x7FE0, 0x801F, 0xFFFF]) {
        let x = LegClaim { level: 1, lineages: 0, kex_alts };
        let bytes = x.encode().unwrap();
        assert_eq!(bytes[2..], kex_alts.to_be_bytes());
        assert_eq!(LegClaim::decode(&bytes), Ok(x));
    }
    // and wherever a claim is carried
    let open = LegClaim { level: 1, lineages: 1, kex_alts: 0x0440 };
    let mut ar = assurance_record(2);
    ar.legs[1].site_claim = open.clone();
    accepted(&ar, "a record whose claim names exchanges 6 and 10");
    accepted(&ResponseBody { status: 0, claim: open.clone(), notices: vec![], payload: Blob(vec![]) }, "a response body");
    accepted(&ActivateResponse { account_id: b("a"), centre_nonce: b("n"), r: ComponentRecord { kex_bit: 7, ..network_record() }, claim: open.clone(), tag2: b("t") }, "an activation response");
    accepted(&SiteActivateResponse { centre_nonce: b("n"), record: SiteComponentRecord { kex_bit: 12, ..tls_site_record() }, claim: open, tag2: b("t") }, "a site's activation response");
}

/// 12.8: the table of record types, byte for byte. There is no cancel record. Types 3 and 4
/// were 4 and 6 in Draft 0.5, whose types 3 and 5 cancelled a refresh.
#[test]
fn record_types_are_those_of_draft_0_6() {
    let sid: Bytes<16> = b("sid");
    let state = RecordContent::State { generation: 0x0102_0304_0506_0708, sid }.encode().unwrap();
    assert_eq!(state, [vec![3, 1, 2, 3, 4, 5, 6, 7, 8], sid.0.to_vec()].concat(), "3 State: generation u64, sid(16)");
    assert_eq!(RecordContent::Close.encode().unwrap(), [4], "4 Close: empty");
    assert_eq!(RecordContent::Advance { base: 9 }.encode().unwrap(), [1, 0, 0, 0, 0, 0, 0, 0, 9], "1 Advance: base u64");
    assert_eq!(RecordContent::Data(Blob(vec![])).encode().unwrap(), [0], "0 Data: 0 bytes");
    let fc = first_contact(2, false);
    assert_eq!(RecordContent::Refresh(Box::new(fc.clone())).encode().unwrap(), [vec![2], fc.encode().unwrap()].concat(), "2 Refresh: a FirstContact");
    assert_eq!(RecordContent::decode(&[4]), Ok(RecordContent::Close));
    assert_eq!(RecordContent::decode(&state), Ok(RecordContent::State { generation: 0x0102_0304_0506_0708, sid }));

    // a record `type` takes the values of its table, and no other (12.1)
    for t in 5..=255u8 {
        for len in [0usize, 8, 24, 32, 40] {
            assert!(RecordContent::decode(&[vec![t], fill("p", len)].concat()).is_err(), "type {t} with {len} bytes");
        }
    }
    // a payload of any length but the one its type gives is malformed
    for len in 0..=48usize {
        let p = fill("p", len);
        assert_eq!(RecordContent::decode(&[vec![1], p.clone()].concat()).is_ok(), len == 8, "advance, {len} bytes");
        assert_eq!(RecordContent::decode(&[vec![3], p.clone()].concat()).is_ok(), len == 24, "state, {len} bytes");
        assert_eq!(RecordContent::decode(&[vec![4], p.clone()].concat()).is_ok(), len == 0, "close, {len} bytes");
        assert!(RecordContent::decode(&[vec![0], p].concat()).is_ok(), "data, {len} bytes");
    }
    assert!(RecordContent::decode(&[]).is_err(), "no type");
    // the records of Draft 0.5, as it wrote them
    let (req_hash, base) = (fill("rqh", 32), 3u64.to_be_bytes().to_vec());
    assert!(RecordContent::decode(&[vec![3], req_hash.clone(), base].concat()).is_err(), "a cancel of Draft 0.5");
    assert!(RecordContent::decode(&[vec![5], req_hash].concat()).is_err(), "a cancelled of Draft 0.5");
    assert!(RecordContent::decode(&[vec![4], state[1..].to_vec()].concat()).is_err(), "a state record of Draft 0.5");
    assert!(RecordContent::decode(&[6]).is_err(), "a close of Draft 0.5");
}

/// 12.1: a structure inside another is decoded by all of its own rules, its header included.
/// Each place the sentence lists, with a fault in the header of the inner structure and a
/// fault in one of its values.
#[test]
fn a_structure_inside_another_keeps_its_own_rules() {
    // Flips one byte at `at` and expects a refusal. `at` is the offset of the inner
    // structure, and bytes 2 and 5 of a header are its version and its type.
    fn header_faults(name: &str, good: &[u8], at: usize, decode: &dyn Fn(&[u8]) -> bool) {
        assert!(decode(good), "{name}: the sample is accepted");
        assert_eq!(good[at..at + 2], *b"MC", "{name}: the inner header is at {at}");
        for (i, v, why) in [(0, b'X', "magic"), (2, 7, "the version of Draft 0.7"), (4, 2, "another suite"), (5, 0x0F, "the type of a refusal")] {
            let mut m = good.to_vec();
            m[at + i] = v;
            assert!(!decode(&m), "{name}: {why} in the inner header");
        }
    }
    let issue = || issue_record(2, 3, 2);

    // each `Ticket` of a `FirstContact`
    let fc = first_contact(3, false).encode().unwrap();
    for i in 0..3 {
        header_faults("a ticket of a first contact", &fc, 59 + 156 * i, &|b| FirstContact::decode(b).is_ok());
    }
    // and of a ticket response
    let tr = ticket_response();
    let payload = Response::Ticket(tr.clone()).to_payload(3).unwrap();
    header_faults("the ticket of a ticket response", &payload, 32, &|b| Response::from_payload(3, b).is_ok());
    assert!(Response::Ticket(TicketResponse { device_claim: claim(4), ..tr.clone() }).to_payload(3).is_err(), "a claim of level 4 in a ticket response");
    assert!(Response::Ticket(TicketResponse { site_claim: claim(4), ..tr }).to_payload(3).is_err(), "a claim of level 4 in a ticket response");

    // the record in an `ActivateResponse`, a `SiteActivateResponse` and an add response
    let x = ActivateResponse { account_id: b("a"), centre_nonce: b("n"), r: component_record(), claim: claim(1), tag2: b("t") };
    header_faults("R of an activation response", &x.encode().unwrap(), 6 + 16 + 32, &|b| ActivateResponse::decode(b).is_ok());
    refused(&ActivateResponse { r: ComponentRecord { kex_bit: 16, ..network_record() }, ..x.clone() }, "R with kex_bit 16");
    refused(&ActivateResponse { claim: claim(4), ..x }, "a claim of level 4 beside R");
    let x = SiteActivateResponse { centre_nonce: b("cn"), record: site_component_record(), claim: claim(3), tag2: b("t") };
    header_faults("the record of a site's activation response", &x.encode().unwrap(), 6 + 32, &|b| SiteActivateResponse::decode(b).is_ok());
    refused(&SiteActivateResponse { record: SiteComponentRecord { operator_level: 1, ..tls_site_record() }, ..x.clone() }, "a TLS record with an operator");
    refused(&SiteActivateResponse { claim: claim(4), ..x }, "a claim of level 4 beside the record");
    let add = Response::AddComponent { centre_nonce: b("n"), r: component_record(), claim: claim(2), tag2: b("t") }.to_payload(1).unwrap();
    header_faults("R of an add response", &add, 32, &|b| Response::from_payload(1, b).is_ok());
    assert!(Response::AddComponent { centre_nonce: b("n"), r: ComponentRecord { subtype: 0, ..component_record() }, claim: claim(2), tag2: b("t") }.to_payload(1).is_err(), "an optical R with no subtype");
    assert!(Response::AddComponent { centre_nonce: b("n"), r: component_record(), claim: claim(4), tag2: b("t") }.to_payload(1).is_err(), "a claim of level 4 in an add response");

    // every claim: in a response body, a ticket body and an assurance record
    refused(&ResponseBody { status: 0, claim: claim(4), notices: vec![], payload: Blob(vec![]) }, "a claim of level 4 in a response body");
    let body = TicketBody { k_c: b("kc"), bind: b("bind"), device_claim: claim(2), site_claim: claim(1), policy_version: 3, issued_at: 1, expires_at: 601 };
    refused(&TicketBody { device_claim: claim(4), ..body.clone() }, "a device claim of level 4 in a ticket");
    refused(&TicketBody { site_claim: claim(4), ..body }, "a site claim of level 4 in a ticket");
    for (leg, device) in [(0, true), (1, false)] {
        let mut ar = assurance_record(2);
        if device { ar.legs[leg].device_claim = claim(4) } else { ar.legs[leg].site_claim = claim(4) }
        refused(&ar, "a claim of level 4 in a record");
    }

    // the `IssueRecord` of an issue request
    let request = Request::Issue { record: issue(), issue_sig: blob("sig", 7_856), seeds: vec![b("s0"), b("s1"), b("s2")] };
    let payload = request.to_payload().unwrap();
    header_faults("the record of an issue request", &payload, 4, &|b| Request::from_payload(2, b).is_ok());
    header_faults("the record of an issue request, in a whole body", &request.to_body().unwrap(), 1 + 4 + 4, &|b| Request::from_body(b).is_ok());
    for (record, why) in [
        (IssueRecord { centres: vec![2, 1], ..issue() }, "centres out of order"),
        (IssueRecord { channel: 3, subtype: 0, ..issue() }, "the network channel"),
        (IssueRecord { subtype: 5, ..issue() }, "subtype 5"),
    ] {
        assert!(Request::Issue { record, issue_sig: blob("sig", 7_856), seeds: vec![b("s0"), b("s1"), b("s2")] }.to_payload().is_err(), "an issue request: {why}");
    }

    // 12.1: what a fetch returns is decoded the same way by whoever asked for it, once it has
    // been taken out of `data`. 12.6: for kind 1, every rule of the `IssueRecord` and the
    // length of `issue_sig`.
    let fetched = FetchedIssue { record: issue(), issue_sig: blob("sig", 7_856) };
    header_faults("the record of a fetch of kind 1", &fetched.encode().unwrap(), 4, &|b| FetchedIssue::decode(b).is_ok());
    for (record, why) in [
        (IssueRecord { centres: vec![2, 1], ..issue() }, "centres out of order"),
        (IssueRecord { channel: 4, subtype: 0, ..issue() }, "the transfer channel"),
        (IssueRecord { subtype: 0, ..issue() }, "an optical record with no subtype"),
    ] {
        refused(&FetchedIssue { record, issue_sig: blob("sig", 7_856) }, why);
    }
    refused(&FetchedIssue { record: issue(), issue_sig: blob("sig", 17_088) }, "a signature of another algorithm's length");

    // the `AssuranceRecord` of a `FirstContactResponse`, decoded when the sealed part is opened
    header_faults("an assurance record", &assurance_record(2).encode().unwrap(), 0, &|b| AssuranceRecord::decode(b).is_ok());

    // the `FirstContact` of a refresh record, and each ticket inside that
    let refresh = RecordContent::Refresh(Box::new(first_contact(2, false))).encode().unwrap();
    header_faults("the first contact of a refresh record", &refresh, 1, &|b| RecordContent::decode(b).is_ok());
    header_faults("a ticket of the first contact of a refresh record", &refresh, 1 + 59 + 156, &|b| RecordContent::decode(b).is_ok());
    let mut m = refresh.clone();
    m[1 + 54] = 3;
    assert!(RecordContent::decode(&m).is_err(), "profile 3 in the first contact of a refresh record");
    let mut m = refresh;
    m[1 + 55] = 3;
    assert!(RecordContent::decode(&m).is_err(), "mode 3 in the first contact of a refresh record");
}

/// 12.1: conformance is about whole messages. Given the whole plaintext of one sealed part, the
/// implementation refuses it or reads all of it. A function that checks framing and leaves the
/// rest to a second one is half a decoder.
#[test]
fn a_body_is_read_whole() {
    // a request: a frame that is in order around a payload that is not
    let framed = RequestBody { req_type: 5, payload: blob("p", 48) }.encode().unwrap();
    assert!(RequestBody::decode(&framed).is_ok(), "the frame alone is in order");
    assert!(Request::from_body(&framed).is_err(), "a transfer payload one byte short, well padded");
    let framed = RequestBody { req_type: 1, payload: Blob([fill("e", 16), fill("n", 32), vec![2, 0, 255], fill("t", 32)].concat()) }.encode().unwrap();
    assert!(Request::from_body(&framed).is_err(), "an add request for an optical component with no subtype");

    // a response, read with the `req_type` of its request
    let good = ResponseBody { status: 0, claim: claim(2), notices: vec![], payload: Blob(vec![3]) }.encode().unwrap();
    let (rb, read) = Response::from_body(2, &good).unwrap();
    assert_eq!((rb.status, read), (0, Some(Response::Issue { accepted: 3 })));
    for req_type in [0u8, 1, 3, 4, 5, 6, 7, 8, 9] {
        assert!(ResponseBody::decode(&good).is_ok(), "the frame alone is in order");
        assert!(Response::from_body(req_type, &good).is_err(), "one byte is no payload for req_type {req_type}");
    }
    // the record inside an add response, held to its own rules through the whole body
    let payload = Response::AddComponent { centre_nonce: b("n"), r: component_record(), claim: claim(2), tag2: b("t") }.to_payload(1).unwrap();
    let mut bad_record = payload.clone();
    bad_record[32 + 6 + 16] = 9; // the channel of R
    for (payload, fits) in [(payload, true), (bad_record, false)] {
        let body = ResponseBody { status: 0, claim: claim(2), notices: vec![], payload: Blob(payload) }.encode().unwrap();
        assert!(ResponseBody::decode(&body).is_ok());
        assert_eq!(Response::from_body(1, &body).is_ok(), fits);
    }
    // a refusal has no payload, whatever was asked, and the frame's own rules still hold
    let refusal = ResponseBody { status: 4, claim: claim(0), notices: vec![], payload: Blob(vec![]) }.encode().unwrap();
    for req_type in 0..=9u8 {
        let (rb, read) = Response::from_body(req_type, &refusal).unwrap();
        assert_eq!((rb.status, read), (4, None));
    }
    // 12.6: "Its reader is given a `req_type` of the table above, and refuses when given any
    // other, whatever the `status`."
    assert!(Response::from_body(10, &refusal).is_err(), "a refusal read with a req_type that has no row");
    assert!(Response::from_body(255, &refusal).is_err(), "a refusal read with req_type 255");
    assert!(ResponseBody::decode(&refusal).unwrap().response(10).is_err(), "and so by the frame's own reader");
    let empty = ResponseBody { status: 0, claim: claim(0), notices: vec![], payload: Blob(vec![]) }.encode().unwrap();
    assert!(Response::from_body(10, &empty).is_err(), "no response is listed for req_type 10");
    let mut unpadded = refusal.clone();
    unpadded[255] = 1;
    assert!(Response::from_body(0, &unpadded).is_err(), "padding that is not zero");
    assert!(Response::from_body(0, &refusal[..255]).is_err(), "a body one byte short");

    // 12.1: opaque bytes are not looked into. The decoder of a fetch response accepts any
    // `data`, whatever kind was asked. Whoever asked reads it by the `kind` it asked for.
    let payload = Response::Fetch { data: blob("not an issue record", 77) }.to_payload(8).unwrap();
    let body = ResponseBody { status: 0, claim: claim(2), notices: vec![], payload: Blob(payload) }.encode().unwrap();
    let (_, read) = Response::from_body(8, &body).unwrap();
    let Some(Response::Fetch { data }) = read else { panic!("not a fetch response") };
    assert!(FetchedIssue::decode(&data.0).is_err(), "the reader of kind 1 refuses what the decoder passed");
    assert_eq!(Response::from_payload(8, &[0, 0, 0, 0]), Ok(Response::Fetch { data: Blob(vec![]) }), "no data at all");
    // the `data` of a notice and the payload of a data record are opaque too
    accepted(&ResponseBody { status: 0, claim: claim(2), notices: vec![Notice { notice: 0, data: blob("MC", 65_535) }], payload: Blob(vec![]) }, "a notice of any data");
    accepted(&RecordContent::Data(Blob(b"MC\x08\x00\x01\x21".to_vec())), "application data that looks like a header");
}

#[test]
fn reserved_and_padding_are_checked() {
    let mut r = component_record().encode().unwrap();
    r[6 + 16 + 3] = 1;
    assert!(ComponentRecord::decode(&r).is_err(), "reserved byte set");

    let body = RequestBody { req_type: 3, payload: blob("p", 48) }.encode().unwrap();
    assert_eq!(body.len(), 256);
    let mut m = body.clone();
    m[255] = 1;
    assert!(RequestBody::decode(&m).is_err(), "padding not zero");
    assert!(RequestBody::decode(&body[..53]).is_err(), "no padding at all");
    assert!(RequestBody::decode(&body[..255]).is_err(), "padding one byte short");
    let mut long = body.clone();
    long.extend_from_slice(&[0; 256]);
    assert!(RequestBody::decode(&long).is_err(), "256 bytes of padding too many");
    // 12.6: a body that already ends on a multiple of 256 is followed by no padding, and a
    // whole block of zeros after it is 256 bytes of padding, which is not shorter than 256
    let exact = RequestBody { req_type: 8, payload: blob("p", 251) }.encode().unwrap();
    assert_eq!(exact.len(), 256);
    assert_ne!(exact[255], 0, "the last byte is the payload's");
    let mut block = exact.clone();
    block.extend_from_slice(&[0; 256]);
    assert!(RequestBody::decode(&block).is_err(), "a whole block of padding");
    let exact = ResponseBody { status: 0, claim: claim(1), notices: vec![], payload: blob("p", 246) }.encode().unwrap();
    assert_eq!(exact.len(), 256);
    let mut block = exact.clone();
    block.extend_from_slice(&[0; 256]);
    assert!(ResponseBody::decode(&block).is_err(), "a whole block of padding after a response");
    // a length prefix that runs past the end, and one that stops short of the padding
    let mut m = body.clone();
    m[1..5].copy_from_slice(&300u32.to_be_bytes());
    assert!(RequestBody::decode(&m).is_err(), "payload length past the end");
    let mut m = body.clone();
    m[1..5].copy_from_slice(&47u32.to_be_bytes());
    assert!(RequestBody::decode(&m).is_err(), "a payload byte read as padding");
}

#[test]
fn qr_check_is_verified() {
    let q = QrPayload { flags: 0, introducer_id: b("i"), enrol_id: b("e"), entries: QrEntries::Seeds(vec![QrSeed { centre_id: 1, s: b("s") }]) };
    for good in [q.encode().unwrap(), transfer_payload(&[1, 2]).encode().unwrap()] {
        assert_eq!(&good[good.len() - 4..], &h(&good[..good.len() - 4])[..4]);
        for i in 0..good.len() {
            let mut m = good.clone();
            m[i] ^= 0x10;
            assert!(QrPayload::decode(&m).is_err(), "byte {i} changed and the check still passed");
        }
    }
}

/// 12.4: the two layouts of a `QrPayload`, byte for byte.
#[test]
fn qr_payload_layouts() {
    let (intro, enrol, s1, s2): (Bytes<16>, Bytes<16>, Bytes<32>, Bytes<32>) = (b("intro"), b("enrol"), b("s1"), b("s2"));
    let hdr = vec![b'M', b'C', 8, 0, 1, 0x01];
    let checked = |mut body: Vec<u8>| {
        let check = h(&body);
        body.extend_from_slice(&check[..4]);
        body
    };
    // header(6) || flags || introducer_id(16) || enrol_id(16) || count || count * { centre_id u16 || s(32) } || check(4)
    let plain = QrPayload { flags: 0, introducer_id: intro, enrol_id: enrol, entries: QrEntries::Seeds(vec![QrSeed { centre_id: 0x0102, s: s1 }, QrSeed { centre_id: 0x0304, s: s2 }]) };
    let want = checked([hdr.clone(), vec![0], intro.0.to_vec(), enrol.0.to_vec(), vec![2, 1, 2], s1.0.to_vec(), vec![3, 4], s2.0.to_vec()].concat());
    assert_eq!(plain.encode().unwrap(), want);
    assert_eq!(want.len(), 44 + 34 * 2);
    // transfer: ... count * { centre_id u16 || t(32) || level u8 || kex_alts u16 } || check(4)
    let entries = vec![QrTransfer { centre_id: 0x0102, t: s1, level: 3, kex_alts: 0x0A0B }, QrTransfer { centre_id: 0x0304, t: s2, level: 0, kex_alts: 0xFFFF }];
    let transfer = QrPayload { flags: 1, introducer_id: Bytes([0; 16]), enrol_id: enrol, entries: QrEntries::Transfer(entries) };
    let want = checked([hdr, vec![1], vec![0; 16], enrol.0.to_vec(), vec![2, 1, 2], s1.0.to_vec(), vec![3, 0x0A, 0x0B, 3, 4], s2.0.to_vec(), vec![0, 0xFF, 0xFF]].concat());
    assert_eq!(transfer.encode().unwrap(), want);
    assert_eq!(want.len(), 44 + 37 * 2);
    assert_eq!(QrPayload::decode(&want), Ok(transfer.clone()));
    // 12.1: `kex_alts` takes any value, here as everywhere
    accepted(&transfer, "a source that names every exchange, defined or not");

    // the JSON form keeps the names of 12.4: `s` in one layout, `t`, `level` and `kex_alts` in the other
    let json = serde_json::to_value(&transfer).unwrap();
    let keys: Vec<&String> = json["centres"][0].as_object().unwrap().keys().collect();
    assert_eq!(keys, ["centre_id", "kex_alts", "level", "t"]);
    assert_eq!(serde_json::from_value::<QrPayload>(json).unwrap(), transfer);
    let json = serde_json::to_value(&plain).unwrap();
    let keys: Vec<&String> = json["centres"][0].as_object().unwrap().keys().collect();
    assert_eq!(keys, ["centre_id", "s"]);
    assert_eq!(serde_json::from_value::<QrPayload>(json).unwrap(), plain);
}

/// 12.4: "As text, a `QrPayload` is the base64url encoding of its bytes (RFC 4648, section 5)
/// with no padding. A reader refuses any other character, and any text that does not decode to
/// a whole payload."
#[test]
fn qr_payload_as_text() {
    // RFC 4648, section 10, in the alphabet of section 5 and with the padding left off
    for (bytes, text) in [("", ""), ("f", "Zg"), ("fo", "Zm8"), ("foo", "Zm9v"), ("foob", "Zm9vYg"), ("fooba", "Zm9vYmE"), ("foobar", "Zm9vYmFy")] {
        assert_eq!(to_base64url(bytes.as_bytes()), text);
        assert_eq!(from_base64url(text).as_deref(), Some(bytes.as_bytes()));
    }
    // the two characters that differ from base64: 62 is `-` and 63 is `_`
    assert_eq!(to_base64url(&[0xFB, 0xFF, 0xBF]), "-_-_");
    assert_eq!(from_base64url("-_-_"), Some(vec![0xFB, 0xFF, 0xBF]));
    assert_eq!((from_base64url("+/+/"), from_base64url("-_-/")), (None, None));
    let all: Vec<u8> = (0..=255u8).collect();
    for n in 0..=256 {
        assert_eq!(from_base64url(&to_base64url(&all[..n])).as_deref(), Some(&all[..n]));
    }

    for payload in [qr_payload(&[1]), qr_payload(&[1, 2]), qr_payload(&[1, 2, 3]), transfer_payload(&[1]), transfer_payload(&[1, 2]), transfer_payload(&[1, 2, 3, 4])] {
        let (bytes, text) = (payload.encode().unwrap(), payload.to_text().unwrap());
        assert_eq!(text.len(), (bytes.len() * 4).div_ceil(3), "no padding");
        assert!(text.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'));
        assert_eq!(QrPayload::from_text(&text), Ok(payload.clone()));

        // any other character, wherever it is put: padding, the two of plain base64, white
        // space, and one that is not ASCII
        for other in ["=", "+", "/", " ", "\n", ".", "é"] {
            for at in [0, 1, text.len() / 2, text.len()] {
                let mut m = text.clone();
                m.insert_str(at, other);
                assert!(QrPayload::from_text(&m).is_err(), "{other:?} put in at {at}");
                if at < text.len() {
                    let mut m = text.clone();
                    m.replace_range(at..at + 1, other);
                    assert!(QrPayload::from_text(&m).is_err(), "{other:?} in place of character {at}");
                }
            }
        }
        let padded = format!("{text}{}", "=".repeat((4 - text.len() % 4) % 4));
        assert_eq!(QrPayload::from_text(&padded).is_ok(), padded == text, "the text with the padding of RFC 4648 section 4");

        // text that does not decode to a whole payload
        assert!(QrPayload::from_text("").is_err(), "no text");
        assert!(QrPayload::from_text(&text[..text.len() - 1]).is_err(), "one character short");
        assert!(QrPayload::from_text(&text[..text.len() - 4]).is_err(), "four characters short");
        assert!(QrPayload::from_text(&format!("{text}A")).is_err(), "one character more");
        assert!(QrPayload::from_text(&format!("{text}AAAA")).is_err(), "three zero bytes more");
        let mut changed = text.clone().into_bytes();
        changed[20] = if changed[20] == b'A' { b'B' } else { b'A' };
        assert!(QrPayload::from_text(std::str::from_utf8(&changed).unwrap()).is_err(), "the check covers the text too");

        // 12.4: "One payload has one text: a reader also refuses a last character whose
        // unused bits are not zero."
        let spare_bits = [0, 4, 2][bytes.len() % 3];
        let last = text.as_bytes()[text.len() - 1];
        let digits = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let digit = digits.iter().position(|d| *d == last).unwrap();
        assert_eq!(digit & ((1 << spare_bits) - 1), 0, "the writer leaves the spare bits zero");
        for bit in 0..spare_bits {
            let mut m = text.clone().into_bytes();
            *m.last_mut().unwrap() = digits[digit | 1 << bit];
            let m = String::from_utf8(m).unwrap();
            assert_ne!(m, text);
            assert!(from_base64url(&m).is_none() && QrPayload::from_text(&m).is_err(), "spare bit {bit} set in the last character");
        }
    }
    // the three lengths a text can have, and the one it cannot
    assert_eq!([qr_payload(&[1]), qr_payload(&[1, 2]), qr_payload(&[1, 2, 3])].map(|p| p.to_text().unwrap().len() % 4), [0, 2, 3]);
    assert_eq!((from_base64url("A"), from_base64url("AAAAA")), (None, None), "no bytes encode to 1 more than a multiple of 4");
    // a payload its own decoder refuses has no text
    assert!(qr_payload(&[2, 1]).to_text().is_err());
}

/// 12.6 and 12.7: the two layouts that Draft 0.8 lengthens, byte for byte.
#[test]
fn the_ticket_response_and_the_record_carry_the_epoch_a_key_took_effect() {
    // `k_c(32)`, `Ticket(156)`, `device_claim(4)`, `site_claim(4)`, `policy_version u32`,
    // `issued_at u64`, `expires_at u64`, `record_version u32`, `E_eff u32`
    let tr = TicketResponse { policy_version: 0x0102_0304, issued_at: 5, expires_at: 605, record_version: 0x0A0B_0C0D, e_eff: 0x0506_0708, ..ticket_response() };
    let payload = Response::Ticket(tr.clone()).to_payload(3).unwrap();
    assert_eq!(payload.len(), 224);
    assert_eq!(payload[..32], tr.k_c.0);
    assert_eq!(payload[32..188], tr.ticket.encode().unwrap()[..]);
    assert_eq!(payload[188..196], [2, 2, 0, 2, 1, 2, 0, 2], "the device's claim, then the site's");
    assert_eq!(payload[196..], [vec![1, 2, 3, 4], 5u64.to_be_bytes().to_vec(), 605u64.to_be_bytes().to_vec(), vec![0x0A, 0x0B, 0x0C, 0x0D, 5, 6, 7, 8]].concat());
    let json = serde_json::to_value(&tr).unwrap();
    assert_eq!((json["record_version"].as_u64(), json["E_eff"].as_u64()), (Some(0x0A0B_0C0D), Some(0x0506_0708)));
    assert_eq!(serde_json::from_value::<TicketResponse>(json).unwrap(), tr);
    // the layout of Draft 0.7, which ended with an empty `site_state bytes<u32>`, is 4 bytes short
    assert!(Response::from_payload(3, &payload[..220]).is_err());

    // an `AssuranceRecord`: ... `count * { centre_id u16 || g u32 || E u32 || E_eff u32 ||
    // device_claim(4) || site_claim(4) }`
    let mut ar = assurance_record(2);
    ar.legs[1] = ArLeg { centre_id: 0x0102, g: 0x0304_0506, e: 0x0708_090A, e_eff: 0x0B0C_0D0E, device_claim: LegClaim { level: 1, lineages: 2, kex_alts: 3 }, site_claim: LegClaim { level: 3, lineages: 4, kex_alts: 5 } };
    (ar.tolerance, ar.min_centres, ar.min_assurance, ar.max_age_days, ar.established_at) = (0x21, 0x22, 0x23, 0x2425, 0x3132_3334_3536_3738);
    let bytes = ar.encode().unwrap();
    assert_eq!(bytes.len(), 72 + 22 * 2);
    // header(6) || pairing_id(16) || profile u8 || mode u8 || tolerance u8 || min_centres u8
    // || min_assurance u8 || max_age_days u16 || identity_hash(32) || established_at u64
    // || hybrid_flag u8 || kex_bit u8 || count u8
    assert_eq!(bytes[..6], [b'M', b'C', 8, 0, 1, 0x23]);
    assert_eq!(bytes[6..22], ar.pairing_id.0);
    assert_eq!(bytes[22..29], [1, 1, 0x21, 0x22, 0x23, 0x24, 0x25], "profile, mode, tolerance, min_centres, min_assurance, max_age_days");
    assert_eq!(bytes[29..61], ar.identity_hash.0);
    assert_eq!(bytes[61..72], [0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 1, 1, 2], "established_at, hybrid_flag, kex_bit, count");
    assert_eq!(bytes[72 + 22..], [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 1, 2, 0, 3, 3, 4, 0, 5]);
    let json = serde_json::to_value(&ar).unwrap();
    assert_eq!((json["centres"][1]["E"].as_u64(), json["centres"][1]["E_eff"].as_u64()), (Some(0x0708_090A), Some(0x0B0C_0D0E)));
    assert_eq!(serde_json::from_value::<AssuranceRecord>(json).unwrap(), ar);
    // a record of Draft 0.7, with rows of 18 bytes, is not one of this draft
    let mut old = bytes[..72].to_vec();
    old.extend_from_slice(&fill("rows", 36));
    old[2] = 8;
    assert!(AssuranceRecord::decode(&old).is_err());
}

#[test]
fn typed_payloads_round_trip_and_refuse() {
    let requests = vec![
        Request::Ping,
        add_component(2, 1, 255),
        Request::Issue { record: issue_record(2, 3, 2), issue_sig: blob("sig", 7_856), seeds: vec![b("s0"), b("s1"), b("s2")] },
        Request::Ticket { site_id: b("s"), bind: b("b") },
        Request::RelaySiteComponent { site_id: b("s") },
        Request::Transfer { enrol_id: b("e"), t: b("t"), close_old: 1 },
        Request::RotateRevocation { revoke_commit: b("rc") },
        Request::Retire,
        Request::Fetch { kind: 1, key: blob("k", 16) },
        Request::Fetch { kind: 5, key: Blob(vec![]) },
        add_component(3, 0, 1),
        Request::Transfer { enrol_id: b("e"), t: b("t"), close_old: 0 },
        Request::Fetch { kind: 2, key: blob("cert", 16) },
        Request::Fetch { kind: 3, key: blob("site", 16) },
        Request::Fetch { kind: 4, key: Blob(vec![]) },
        Request::Fetch { kind: 6, key: Blob(9u32.to_be_bytes().to_vec()) },
        // 12.6: `OperatorGrant(29848)`
        Request::PresentGrant(Box::new(operator_grant())),
    ];
    let stated = [0, 83, 0, 48, 16, 49, 32, 0, 19, 3, 83, 49, 19, 19, 3, 7, 29_848];
    assert_eq!(requests.len(), stated.len());
    for (req, n) in requests.iter().zip(stated) {
        let p = req.to_payload().unwrap();
        if n != 0 || matches!(req, Request::Ping | Request::Retire) {
            assert_eq!(p.len(), n, "{req:?}");
        }
        assert_eq!(&Request::from_payload(req.req_type(), &p).unwrap(), req);
        let mut longer = p.clone();
        longer.push(0);
        assert!(Request::from_payload(req.req_type(), &longer).is_err(), "{req:?}: trailing byte");
        if !p.is_empty() {
            assert!(Request::from_payload(req.req_type(), &p[..p.len() - 1]).is_err(), "{req:?}: cut short");
        }
        let body = req.to_body().unwrap();
        assert_eq!(body.len() % 256, 0);
        let rb = RequestBody::decode(&body).unwrap();
        assert_eq!((rb.req_type, &rb.payload.0), (req.req_type(), &p));
        assert_eq!(&Request::from_body(&body).unwrap(), req);
    }
    // a body is read whole: a frame that is in order around a payload that is not is refused
    let framed = RequestBody { req_type: 5, payload: blob("p", 48) }.encode().unwrap();
    assert!(Request::from_body(&framed).is_err(), "a transfer payload one byte short, well padded");
    assert!(Request::Issue { record: issue_record(2, 3, 2), issue_sig: blob("sig", 7_856), seeds: vec![b("s0")] }.to_payload().is_err(), "one seed for three entries");
    assert!(Request::Issue { record: issue_record(1, 1, 2), issue_sig: blob("sig", 17_088), seeds: vec![b("s0")] }.to_payload().is_err(), "a signature of another algorithm's length");
    assert!(Request::Fetch { kind: 0, key: Blob(vec![]) }.to_payload().is_err(), "fetch kind 0");
    // 12.6: a key is 16 bytes for kinds 1 to 3, empty for kinds 4 and 5, and the 4 bytes of a
    // `version u32` for kind 6. Any other length is malformed, and there is no kind 7.
    for kind in 0..=8u8 {
        for len in [0usize, 1, 3, 4, 5, 15, 16, 17, 32, 64, 65] {
            let fits = match kind {
                1..=3 => len == 16,
                4 | 5 => len == 0,
                6 => len == 4,
                _ => false,
            };
            let req = Request::Fetch { kind, key: blob("k", len) };
            assert_eq!(req.to_payload().is_ok(), fits, "fetch kind {kind} with a key of {len} bytes");
            let mut raw = vec![kind];
            raw.extend_from_slice(&(len as u16).to_be_bytes());
            raw.extend_from_slice(&fill("k", len));
            assert_eq!(Request::from_payload(8, &raw).is_ok(), fits, "fetch kind {kind} with a key of {len} bytes, decoded");
        }
    }
    // 12.6: the lengths of what a fetch of kind 1 returns nest three deep
    let fetched = FetchedIssue { record: issue_record(2, 3, 2), issue_sig: blob("sig", 7_856) };
    let data = fetched.encode().unwrap();
    let record_len = 35 + 2 * 2 + 3 * (16 + 32 * 2);
    assert_eq!(data.len(), 4 + record_len + 2 + 7_856);
    assert_eq!(data[..4], (record_len as u32).to_be_bytes());
    let payload = Response::Fetch { data: Blob(data.clone()) }.to_payload(8).unwrap();
    assert_eq!(payload[..4], (data.len() as u32).to_be_bytes());
    let Response::Fetch { data: got } = Response::from_payload(8, &payload).unwrap() else { panic!() };
    assert_eq!(FetchedIssue::decode(&got.0).unwrap(), fetched);
    assert!(FetchedIssue { record: issue_record(2, 3, 2), issue_sig: blob("sig", 7_855) }.encode().is_err(), "a fetched signature one byte short");
    assert!(Request::Transfer { enrol_id: b("e"), t: b("t"), close_old: 2 }.to_payload().is_err(), "close_old 2");
    assert!(Request::from_payload(9, &[]).is_err(), "req_type 9 with no grant");
    assert!(Request::from_payload(10, &[]).is_err(), "req_type 10");

    // 12.6, request type 9: the payload is one `OperatorGrant`, whole. 12.1: it is decoded by
    // all of its own rules, its header included.
    let grant = operator_grant().encode().unwrap();
    assert_eq!(grant.len(), 29_848);
    assert_eq!(Request::PresentGrant(Box::new(operator_grant())).to_payload().unwrap(), grant, "the grant and nothing else");
    assert_eq!(Request::PresentGrant(Box::new(operator_grant())).to_body().unwrap().len(), 29_952, "padded to a multiple of 256");
    for (i, v, why) in [(0, b'X', "magic"), (2, 7, "the version of Draft 0.7"), (4, 2, "another suite"), (5, 0x44, "the type of a certificate"), (5, 0x0F, "the type of a refusal")] {
        let mut m = grant.clone();
        m[i] = v;
        assert!(Request::from_payload(9, &m).is_err(), "a grant with {why} in its header");
    }
    assert!(Request::PresentGrant(Box::new(OperatorGrant { signature: blob("sig", 29_791), ..operator_grant() })).to_payload().is_err(), "a grant whose signature is a byte short");
    assert!(Request::PresentGrant(Box::new(OperatorGrant { signature: blob("sig", 17_088), ..operator_grant() })).to_payload().is_err(), "a grant signed by an online key");

    let ticket_response = TicketResponse { issued_at: 1, expires_at: 601, ..ticket_response() };
    let responses = vec![
        (0, Response::Empty, 0),
        (1, Response::AddComponent { centre_nonce: b("n"), r: component_record(), claim: claim(2), tag2: b("t") }, 138),
        (2, Response::Issue { accepted: 3 }, 1),
        (3, Response::Ticket(ticket_response), 224),
        (4, Response::RelaySiteComponent { component_id: b("c"), sk: b("sk") }, 48),
        (5, Response::Empty, 0),
        (6, Response::Empty, 0),
        (7, Response::Empty, 0),
        (8, Response::Fetch { data: blob("d", 10) }, 14),
        (9, Response::Empty, 0),
    ];
    for (t, resp, n) in &responses {
        let p = resp.to_payload(*t).unwrap();
        assert_eq!(p.len(), *n, "{resp:?}");
        assert_eq!(&Response::from_payload(*t, &p).unwrap(), resp);
        // 12.6: a payload that is not exactly what its row lists is malformed
        let mut longer = p.clone();
        longer.push(0);
        assert!(Response::from_payload(*t, &longer).is_err(), "{resp:?}: trailing byte");
        if !p.is_empty() {
            assert!(Response::from_payload(*t, &p[..p.len() - 1]).is_err(), "{resp:?}: cut short");
        }
    }
    assert!(Response::Empty.to_payload(1).is_err(), "an empty reply to an add-component request");

    // 12.6: a response whose status is not zero has an empty payload, whatever was asked
    for status in 0..=6u8 {
        let full = ResponseBody { status, claim: claim(1), notices: vec![], payload: Blob(vec![3]) };
        let empty = ResponseBody { status, claim: claim(1), notices: vec![], payload: Blob(vec![]) };
        assert_eq!(full.encode().is_ok(), status == 0, "status {status} with a payload");
        assert_eq!(ResponseBody::decode(&full.to_bytes_unchecked()).is_ok(), status == 0, "status {status} with a payload");
        assert!(empty.encode().is_ok(), "status {status} with none");
        for (t, _, _) in &responses {
            match empty.response(*t) {
                Ok(None) => assert_ne!(status, 0, "a refusal has no payload to read"),
                Ok(Some(Response::Empty)) => assert!(status == 0 && [0, 5, 6, 7, 9].contains(t)),
                Ok(Some(other)) => panic!("status {status}, req_type {t}: {other:?} read from nothing"),
                Err(_) => assert!(status == 0 && [1, 2, 3, 4, 8].contains(t), "status {status}, req_type {t}"),
            }
        }
    }
    assert_eq!(ResponseBody { status: 0, claim: claim(1), notices: vec![], payload: Blob(vec![3]) }.response(2), Ok(Some(Response::Issue { accepted: 3 })));
}
