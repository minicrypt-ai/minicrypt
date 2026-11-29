//! One pass through layers 1 to 3 in the byte formats of section 12 of Draft 0.8,
//! symmetric-only, profile F.
//!
//! The Python model runs the protocol in simplified layouts. This runs the same steps in the
//! real ones: every message is encoded, decoded again by the other side, and every sealed part
//! is sealed and opened with the associated data the draft names. It shows that section 12 can
//! carry sections 6 to 8 as written. It is not a state machine and enforces no policy.
//!
//! Not here: the hybrid key exchange and real signatures, which are in `pq.rs`. Each signature
//! here is filler bytes of the right length.

use minicrypt_core::kdf::{self, PairContext};
use minicrypt_core::prim::{self, audit, ct_eq, h, Key, Z12};
use minicrypt_core::structs::*;
use minicrypt_core::wire::{message_type, sig_len, ty, Blob, Bytes};

struct Rng(u64);
impl Rng {
    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        let mut filled = 0;
        while filled < N {
            self.0 += 1;
            let block = h(&[b"walk".as_slice(), &self.0.to_be_bytes()].concat());
            let n = (N - filled).min(64);
            out[filled..filled + n].copy_from_slice(&block[..n]);
            filled += n;
        }
        out
    }
}

const NOW: u64 = 1_800_000_000;
const EPOCH: u32 = (NOW / 3600) as u32;
/// The version of the site's record that the device and both centres hold (7.3).
const RECORD_VERSION: u32 = 1;
/// The mode this pairing is made in, and so the mode its refresh names (7.5, 8.4).
const MODE: u8 = mode::SYMMETRIC_ONLY;

fn claim(level: u8) -> LegClaim {
    LegClaim { level, lineages: 1, kex_alts: 0 }
}

/// What a centre holds for one device account and one site.
struct CentreState {
    id: u16,
    account_id: [u8; 16],
    ck: Key,
    n: u64,
    site_chain: Key,
    g: u32,
}

/// 6.8: one exchange in the centre channel, in the formats of 12.6. `answer` is the centre's
/// work on the request it opened: a status, and a payload if the status is zero. Both sides
/// end on the ratcheted key. Returns the counter the exchange used, the claim of the response
/// body, and the payload the device read.
fn exchange(c: &mut CentreState, device_ck: &mut Key, request: &Request, answer: impl FnOnce(&Request, &CentreState) -> (u8, Option<Response>)) -> (u64, LegClaim, Option<Response>) {
    // device: build and seal the request
    let body = request.to_body().unwrap();
    assert_eq!(body.len() % 256, 0, "12.6: padding is required");
    let head = exchange_head(ty::EXCHANGE_REQUEST, c.id, &Bytes(c.account_id), c.n);
    let req = ExchangeRequest {
        centre_id: c.id,
        account_id: Bytes(c.account_id),
        n: c.n,
        sealed: Blob(prim::seal(&kdf::k_req(device_ck), &Z12, &head, &body)),
    }
    .encode()
    .unwrap();

    // centre: open, answer, seal the response
    let got = ExchangeRequest::decode(&req).unwrap();
    assert_eq!((got.centre_id, got.account_id.0, got.n), (c.id, c.account_id, c.n));
    let head = exchange_head(ty::EXCHANGE_REQUEST, got.centre_id, &got.account_id, got.n);
    assert_eq!(&req[..32], &head[..], "12.6: the head is the first 32 bytes on the wire");
    let plain = prim::open(&kdf::k_req(&c.ck), &Z12, &head, &got.sealed.0).unwrap();
    let asked = Request::from_body(&plain).unwrap();
    assert_eq!(&asked, request);
    let (status, response) = answer(&asked, c);
    assert_eq!(status == 0, response.is_some(), "12.6: a response whose status is not zero has an empty payload");
    let payload = response.map(|r| r.to_payload(asked.req_type()).unwrap()).unwrap_or_default();
    let body = ResponseBody { status, claim: claim(2), notices: vec![], payload: Blob(payload) }.encode().unwrap();
    let rhead = exchange_head(ty::EXCHANGE_RESPONSE, c.id, &Bytes(c.account_id), c.n);
    let resp = ExchangeResponse {
        centre_id: c.id,
        account_id: Bytes(c.account_id),
        n: c.n,
        sealed: Blob(prim::seal(&kdf::k_resp(&c.ck), &Z12, &rhead, &body)),
    }
    .encode()
    .unwrap();
    let n = c.n;
    c.ck = kdf::ratchet(&c.ck);
    c.n += 1;

    // device: open, read the payload with the request it sent, ratchet
    let got = ExchangeResponse::decode(&resp).unwrap();
    let rhead = exchange_head(ty::EXCHANGE_RESPONSE, got.centre_id, &got.account_id, got.n);
    let plain = prim::open(&kdf::k_resp(device_ck), &Z12, &rhead, &got.sealed.0).unwrap();
    // 12.1: the whole plaintext of the sealed part is read at once
    let (rb, read) = Response::from_body(request.req_type(), &plain).unwrap();
    assert_eq!(rb.status, status);
    *device_ck = kdf::ratchet(device_ck);
    assert_eq!(**device_ck, *c.ck);
    (n, rb.claim, read)
}

/// 7.3: the centre answers a ticket request inside the centre channel.
fn ticket_exchange(rng: &mut Rng, c: &mut CentreState, device_ck: &mut Key, site_id: [u8; 16], bind: [u8; 32]) -> TicketResponse {
    let request = Request::Ticket { site_id: Bytes(site_id), bind: Bytes(bind) };
    assert_eq!(request.to_body().unwrap().len(), 256);
    let asked_centre = c.id;
    let (_, _, read) = exchange(c, device_ck, &request, |asked, c| {
        let Request::Ticket { site_id: want_site, bind: want_bind } = asked else { panic!("not a ticket request") };
        let (k_c, ticket_id): ([u8; 32], [u8; 16]) = (rng.bytes(), rng.bytes());
        let tb = TicketBody {
            k_c: Bytes(k_c),
            bind: *want_bind,
            device_claim: claim(2),
            site_claim: claim(2),
            policy_version: 1,
            issued_at: NOW,
            expires_at: NOW + 600,
        };
        let mut ticket = Ticket { centre_id: c.id, site_id: *want_site, g: c.g, e: EPOCH, ticket_id: Bytes(ticket_id), sealed: Bytes([0; 108]) };
        let k = kdf::k_tkt(&kdf::ticket_key(&c.site_chain, c.g), &ticket_id);
        ticket.sealed = Bytes(prim::seal(&k, &Z12, &ticket.head(), &tb.encode().unwrap()).try_into().unwrap());
        let tr = TicketResponse {
            k_c: tb.k_c,
            ticket,
            device_claim: tb.device_claim.clone(),
            site_claim: tb.site_claim.clone(),
            policy_version: tb.policy_version,
            issued_at: tb.issued_at,
            expires_at: tb.expires_at,
            // 7.3: the `site_state`. The version of the site's record that the centre holds,
            // and the epoch in which the site's key took the generation the ticket names.
            record_version: RECORD_VERSION,
            e_eff: EPOCH,
        };
        (0, Some(Response::Ticket(tr)))
    });
    let Some(Response::Ticket(tr)) = read else { panic!("not a ticket response") };
    // 7.3: the device checks each ticket response before it builds a request on it. The head
    // of the ticket names the centre and the site it asked, and the ticket lives 600 seconds.
    // A decoder makes neither check (12.7).
    assert_eq!((tr.ticket.centre_id, tr.ticket.site_id.0), (asked_centre, site_id));
    assert_eq!(tr.expires_at, tr.issued_at + 600);
    // 7.3, check 5: `site_state` names no later version of the site's record than the device holds
    assert!(tr.record_version <= RECORD_VERSION);
    tr
}

/// 6.2: a device asks a centre for a network component over TLS. The request is not
/// authenticated, and the answer is a `ComponentReply` or a `Refused`.
fn network_component(rng: &mut Rng, centre_id: u16) -> ([u8; 16], [u8; 32]) {
    let request = ComponentRequest { centre_id }.encode().unwrap();
    assert_eq!(request.len(), 8);
    let got = ComponentRequest::decode(&request).unwrap();
    let reply = ComponentReply { enrol_id: Bytes(rng.bytes()), s: Bytes(rng.bytes()) }.encode().unwrap();
    assert_eq!(reply.len(), 54);
    assert_eq!((got.centre_id, message_type(&reply)), (centre_id, Ok(ty::COMPONENT_REPLY)));
    let reply = ComponentReply::decode(&reply).unwrap();
    (reply.enrol_id.0, reply.s.0)
}

/// 6.10: the activation of a site's component, and the chain key it gives. `chain` is the
/// site's chain key at the epoch named, or `None` for a first component.
#[allow(clippy::too_many_arguments)]
fn site_activation(rng: &mut Rng, centre_id: u16, site_id: [u8; 16], component_id: [u8; 16], sk: [u8; 32], observed: (u8, u8, u8), operator_level: u8, chain: Option<&Key>, g: u32) -> Key {
    let ak = kdf::site_activation_key(&sk, centre_id, &site_id, &component_id);
    let mut req = SiteActivateRequest {
        centre_id,
        site_id: Bytes(site_id),
        component_id: Bytes(component_id),
        site_nonce: Bytes(rng.bytes()),
        observed_path: observed.0,
        observed_hop: observed.1,
        observed_kex: observed.2,
        e: EPOCH,
        site_auth: Bytes([0; 32]),
        tag1: Bytes([0; 32]),
    };
    assert_eq!((req.before_site_auth().len(), req.before_tag().len()), (79, 111));
    if let Some(sc) = chain {
        req.site_auth = Bytes(kdf::site_auth(sc, &req.before_site_auth()));
    }
    req.tag1 = Bytes(kdf::act1(&ak, &req.before_tag()));
    // the site computes `m` when it builds the request, and keeps it until it holds the response
    let m_site = chain.map(|sc| kdf::site_mix(sc, &component_id));
    let req_bytes = req.encode().unwrap();
    assert_eq!(req_bytes.len(), 143);

    // centre: `tag1`, the observed values, then the proof of the chain key
    let got = SiteActivateRequest::decode(&req_bytes).unwrap();
    assert!(ct_eq(&got.tag1.0, &kdf::act1(&ak, &got.before_tag())));
    match chain {
        Some(sc) => assert!(ct_eq(&got.site_auth.0, &kdf::site_auth(sc, &got.before_site_auth()))),
        None => assert!(got.site_auth.is_zero(), "12.5: site_auth is zero for a site's first component"),
    }
    let record = SiteComponentRecord {
        component_id: got.component_id,
        site_id: got.site_id,
        path: got.observed_path,
        hop: got.observed_hop,
        kex_bit: got.observed_kex,
        operator_level,
        issued_at: NOW,
        g,
        e_eff: if chain.is_some() { EPOCH + 2 } else { EPOCH },
    };
    let mut resp = SiteActivateResponse { centre_nonce: Bytes(rng.bytes()), record, claim: claim(2), tag2: Bytes([0; 32]) };
    let t = [req_bytes.clone(), resp.before_tag()].concat();
    resp.tag2 = Bytes(kdf::act2(&ak, &t));
    let resp_bytes = resp.encode().unwrap();
    assert_eq!(resp_bytes.len(), 132);
    let at_centre = match chain {
        Some(sc) => kdf::site_chain_later(&t, &site_id, &kdf::site_mix(sc, &component_id), &component_id, &sk).unwrap(),
        None => kdf::site_chain_first(&sk, &t),
    };

    // site
    let got = SiteActivateResponse::decode(&resp_bytes).unwrap();
    let t_site = [req_bytes, got.before_tag()].concat();
    assert!(ct_eq(&got.tag2.0, &kdf::act2(&ak, &t_site)));
    assert_eq!((got.record.path, got.record.hop, got.record.kex_bit), observed);
    let at_site = match &m_site {
        Some(m) => kdf::site_chain_later(&t_site, &site_id, m, &component_id, &sk).unwrap(),
        None => kdf::site_chain_first(&sk, &t_site),
    };
    assert_eq!(*at_centre, *at_site);
    at_site
}

struct Policy {
    profile: u8,
    min_centres: u8,
    tolerance: u8,
    min_assurance: u8,
    max_age_days: u16,
}

fn record_from(pairing_id: [u8; 16], p: &Policy, mode: u8, identity_hash: [u8; 32], legs: Vec<(u16, u32, u32, u32, LegClaim, LegClaim, u64)>) -> AssuranceRecord {
    AssuranceRecord {
        pairing_id: Bytes(pairing_id),
        profile: p.profile,
        mode,
        tolerance: p.tolerance,
        min_centres: p.min_centres,
        min_assurance: p.min_assurance,
        max_age_days: p.max_age_days,
        identity_hash: Bytes(identity_hash),
        established_at: legs.iter().map(|l| l.6).min().unwrap(),
        hybrid_flag: 0,
        kex_bit: 255,
        legs: legs.into_iter().map(|(centre_id, g, e, e_eff, device_claim, site_claim, _)| ArLeg { centre_id, g, e, e_eff, device_claim, site_claim }).collect(),
    }
}

/// The device's half of 7.4 and 7.5: the request, `K_c`, and the rows of the record it expects.
#[allow(clippy::type_complexity)]
fn device_request(rng: &mut Rng, site_id: [u8; 16], bind: [u8; 32], identity_hash: [u8; 32], trs: &[TicketResponse], inner: FcInner) -> (Vec<u8>, Key, Vec<(u16, u32, u32, u32, LegClaim, LegClaim, u64)>) {
    let mut fc = FirstContact {
        site_id: Bytes(site_id),
        bind: Bytes(bind),
        profile: 1,
        mode: MODE,
        hybrid_flag: 0,
        kex_bit: NO_KEX,
        tickets: trs.iter().map(|t| t.ticket.clone()).collect(),
        device_nonce: Bytes(rng.bytes()),
        device_share: None,
        sealed: Bytes([0; 78]),
    };
    let (ids, tickets) = (fc.centre_ids(), fc.tickets_bytes());
    assert_eq!(tickets.len(), 156 * trs.len());
    let ctx = PairContext { site_id: &site_id, bind: &bind, profile: 1, mode: MODE, identity_hash: &identity_hash, centre_ids: &ids, tickets: &tickets, hybrid_flag: 0, kex_bit: NO_KEX }.bytes();
    let contributions: Vec<(u16, &[u8; 32])> = trs.iter().map(|t| (t.ticket.centre_id, &t.k_c.0)).collect();
    let k_c = kdf::k_c(&ctx, &contributions).unwrap();
    fc.sealed = Bytes(prim::seal(&kdf::k_fc_req(&k_c), &Z12, &fc.head(), &inner.encode().unwrap()).try_into().unwrap());
    // 9.4: the device writes the `E_eff` that the centre stated beside the ticket
    let rows = trs.iter().map(|t| (t.ticket.centre_id, t.ticket.g, t.ticket.e, t.e_eff, t.device_claim.clone(), t.site_claim.clone(), t.issued_at)).collect();
    (fc.encode().unwrap(), k_c, rows)
}

/// The site's half: open the tickets, derive `K_c`, open the sealed part.
#[allow(clippy::type_complexity)]
fn site_opens(fc_bytes: &[u8], site_id: [u8; 16], identity_hash: [u8; 32], chains: &[(u16, &Key, u32)]) -> (FirstContact, Key, FcInner, Vec<(u16, u32, u32, u32, LegClaim, LegClaim, u64)>) {
    let fc = FirstContact::decode(fc_bytes).unwrap();
    assert_eq!(fc.site_id.0, site_id);
    let mut bodies = Vec::new();
    for t in &fc.tickets {
        let (_, sc, g) = chains.iter().find(|c| c.0 == t.centre_id).expect("a centre this site knows");
        assert_eq!((t.g, t.e), (*g, EPOCH));
        let k = kdf::k_tkt(&kdf::ticket_key(sc, t.g), &t.ticket_id.0);
        let body = TicketBody::decode(&prim::open(&k, &Z12, &t.head(), &t.sealed.0).unwrap()).unwrap();
        assert_eq!(body.bind, fc.bind);
        bodies.push(body);
    }
    let (ids, tickets) = (fc.centre_ids(), fc.tickets_bytes());
    let ctx = PairContext { site_id: &site_id, bind: &fc.bind.0, profile: fc.profile, mode: fc.mode, identity_hash: &identity_hash, centre_ids: &ids, tickets: &tickets, hybrid_flag: fc.hybrid_flag, kex_bit: fc.kex_bit }.bytes();
    let contributions: Vec<(u16, &[u8; 32])> = fc.tickets.iter().zip(&bodies).map(|(t, b)| (t.centre_id, &b.k_c.0)).collect();
    let k_c = kdf::k_c(&ctx, &contributions).unwrap();
    let inner = FcInner::decode(&prim::open(&kdf::k_fc_req(&k_c), &Z12, &fc.head(), &fc.sealed.0).unwrap()).unwrap();
    // 9.4: the site writes the `E_eff` it checked at activation. Its first component at each
    // centre took effect in the epoch it was activated in (6.10).
    let rows = fc.tickets.iter().zip(&bodies).map(|(t, b)| (t.centre_id, t.g, t.e, EPOCH, b.device_claim.clone(), b.site_claim.clone(), b.issued_at)).collect();
    (fc, k_c, inner, rows)
}

fn sealed_record(key: &Key, sess_id: [u8; 16], seq: u64, content: &RecordContent) -> Vec<u8> {
    let mut r = Record { sess_id: Bytes(sess_id), seq, sealed: Blob(vec![]) };
    r.sealed = Blob(prim::seal(key, &kdf::record_nonce(seq), &r.head(), &content.encode().unwrap()));
    r.encode().unwrap()
}

fn opened_record(key: &Key, sess_id: [u8; 16], seq: u64, bytes: &[u8]) -> RecordContent {
    let r = Record::decode(bytes).unwrap();
    assert_eq!((r.sess_id.0, r.seq), (sess_id, seq));
    RecordContent::decode(&prim::open(key, &kdf::record_nonce(r.seq), &r.head(), &r.sealed.0).unwrap()).unwrap()
}

#[test]
fn layers_1_to_3_in_the_wire_formats() {
    audit::start();
    let mut rng = Rng(0);
    let site_id = kdf::site_id("example.com");
    let identity_pk: [u8; 64] = rng.bytes();
    let identity_hash = kdf::identity_hash(1, &identity_pk);

    // ---- 6.2, 6.4: a device activates at two centres. Its component at centre 1 came from a
    // QR code. The one at centre 2 came over TLS, in a `ComponentRequest` and a `ComponentReply`.
    let mut centres = Vec::new();
    let mut device_cks: Vec<Key> = Vec::new();
    for id in [1u16, 2] {
        let network = id == 2;
        let (enrol_id, s): ([u8; 16], [u8; 32]) = if network {
            network_component(&mut rng, id)
        } else {
            let seed = QrSeed { centre_id: id, s: Bytes(rng.bytes()) };
            // 12.4: a code is shown as text, the base64url of the payload with no padding
            let shown = QrPayload { flags: 0, introducer_id: Bytes(rng.bytes()), enrol_id: Bytes(rng.bytes()), entries: QrEntries::Seeds(vec![seed]) }.to_text().unwrap();
            let scanned = QrPayload::from_text(&shown).unwrap();
            let QrEntries::Seeds(seeds) = &scanned.entries else { panic!("not a transfer") };
            (scanned.enrol_id.0, seeds[0].s.0)
        };
        // 12.1: what the device observed. A subtype only for optical, a key exchange only for network.
        let observed = if network { (channel::NETWORK, 0, KEX_HYBRID) } else { (channel::OPTICAL, 1, NO_KEX) };
        let ak = kdf::activation_key(&s, id, &enrol_id);
        let mut req = ActivateRequest {
            centre_id: id,
            enrol_id: Bytes(enrol_id),
            device_nonce: Bytes(rng.bytes()),
            observed_channel: observed.0,
            observed_subtype: observed.1,
            observed_kex: observed.2,
            revoke_commit: Bytes(kdf::revoke_commit(&rng.bytes())),
            tag1: Bytes([0; 32]),
        };
        assert_eq!(req.before_tag().len(), 91);
        req.tag1 = Bytes(kdf::act1(&ak, &req.before_tag()));
        let req_bytes = req.encode().unwrap();

        let got = ActivateRequest::decode(&req_bytes).unwrap();
        assert!(ct_eq(&got.tag1.0, &kdf::act1(&ak, &got.before_tag())));
        // 6.1: a network component has no introducer
        let (introducer_id, root_id): ([u8; 16], [u8; 16]) = if network { ([0; 16], [0; 16]) } else { (rng.bytes(), rng.bytes()) };
        let record = ComponentRecord {
            enrol_id: got.enrol_id,
            channel: got.observed_channel,
            subtype: got.observed_subtype,
            kex_bit: got.observed_kex,
            introducer_id: Bytes(introducer_id),
            root_id: Bytes(root_id),
            issued_at: NOW - 60,
            activated_on: (NOW / 86_400) as u32,
        };
        let mut resp = ActivateResponse { account_id: Bytes(rng.bytes()), centre_nonce: Bytes(rng.bytes()), r: record, claim: claim(2), tag2: Bytes([0; 32]) };
        let t = [req_bytes.clone(), resp.before_tag()].concat();
        assert_eq!(t.len(), 123 + 128);
        resp.tag2 = Bytes(kdf::act2(&ak, &t));
        let resp_bytes = resp.encode().unwrap();

        // 12.2: the answer is the response or a `Refused`, told apart by the type
        assert_eq!(message_type(&resp_bytes), Ok(ty::ACTIVATE_RESPONSE));
        let got = ActivateResponse::decode(&resp_bytes).unwrap();
        assert_eq!((got.r.channel, got.r.subtype, got.r.kex_bit), observed, "6.4: the device checks R against what it observed");
        let t_dev = [req_bytes, got.before_tag()].concat();
        assert!(ct_eq(&got.tag2.0, &kdf::act2(&ak, &t_dev)));
        device_cks.push(kdf::chain_0(&s, &t_dev));
        centres.push(CentreState { id, account_id: got.account_id.0, ck: kdf::chain_0(&s, &t), n: 0, site_chain: Key::new([0; 32]), g: 1 });
    }

    // ---- 12.2: a centre that will not answer says `Refused`, which carries nothing. The device
    // changes no state because of one: nothing here is derived from it.
    let refusal = Refused {}.encode().unwrap();
    assert_eq!((refusal.len(), message_type(&refusal)), (6, Ok(ty::REFUSED)));
    assert!(ComponentReply::decode(&refusal).is_err() && ActivateResponse::decode(&refusal).is_err());
    assert_eq!(Refused::decode(&refusal), Ok(Refused {}));

    // ---- 6.6: the device adds a network component at centre 1, as the body of an exchange
    {
        let (c, device_ck) = (&mut centres[0], &mut device_cks[0]);
        let (enrol_id, s) = network_component(&mut rng, c.id);
        let ak = kdf::activation_key(&s, c.id, &enrol_id);
        let unsigned = Request::AddComponent {
            enrol_id: Bytes(enrol_id),
            device_nonce: Bytes(rng.bytes()),
            observed_channel: channel::NETWORK,
            observed_subtype: 0,
            observed_kex: KEX_HYBRID,
            tag1: Bytes([0; 32]),
        };
        let before_tag1 = unsigned.to_payload().unwrap()[..51].to_vec();
        let Request::AddComponent { device_nonce, .. } = unsigned else { panic!() };
        let request = Request::AddComponent {
            enrol_id: Bytes(enrol_id),
            device_nonce,
            observed_channel: channel::NETWORK,
            observed_subtype: 0,
            observed_kex: KEX_HYBRID,
            tag1: Bytes(kdf::add1(&ak, c.id, &c.account_id, c.n, &before_tag1)),
        };
        let add_request = request.to_payload().unwrap();
        assert_eq!((add_request.len(), &add_request[..51]), (83, &before_tag1[..]), "6.6: AddRequest is the 83-byte payload");
        let account_id = c.account_id;

        let (n, body_claim, read) = exchange(c, device_ck, &request, |asked, c| {
            let Request::AddComponent { enrol_id, tag1, observed_channel, observed_subtype, observed_kex, .. } = asked else { panic!() };
            let asked_payload = asked.to_payload().unwrap();
            assert!(ct_eq(&tag1.0, &kdf::add1(&ak, c.id, &c.account_id, c.n, &asked_payload[..51])));
            let r = ComponentRecord {
                enrol_id: *enrol_id,
                channel: *observed_channel,
                subtype: *observed_subtype,
                kex_bit: *observed_kex,
                introducer_id: Bytes([0; 16]),
                root_id: Bytes([0; 16]),
                issued_at: NOW - 30,
                activated_on: (NOW / 86_400) as u32,
            };
            let untagged = Response::AddComponent { centre_nonce: Bytes([0x5C; 32]), r: r.clone(), claim: claim(2), tag2: Bytes([0; 32]) }.to_payload(1).unwrap();
            let t_add = kdf::t_add(c.id, &c.account_id, c.n, &asked_payload, &untagged[..106]);
            (0, Some(Response::AddComponent { centre_nonce: Bytes([0x5C; 32]), r, claim: claim(2), tag2: Bytes(kdf::add2(&ak, &t_add)) }))
        });
        let add_response = read.clone().unwrap().to_payload(1).unwrap();
        assert_eq!(add_response.len(), 138, "6.6: AddResponse is the 138-byte payload");
        let Some(Response::AddComponent { tag2, r, claim: inner_claim, .. }) = read else { panic!("not an add response") };
        // 6.6: before it stores anything the device checks `tag2`, that `R` names the
        // `enrol_id` it sent and shows the three values it observed, and that the two claims
        // are equal. A decoder compares none of these (12.6).
        assert_eq!((r.enrol_id.0, r.channel, r.subtype, r.kex_bit), (enrol_id, channel::NETWORK, 0, KEX_HYBRID));
        assert_eq!(inner_claim, body_claim, "6.6: the claim under tag2 is the claim of the body");
        assert_eq!((r.introducer_id.is_zero(), r.root_id.is_zero()), (true, true));
        // `T_add` ends with the 106 bytes of the response payload before `tag2`
        let t_add = kdf::t_add(c.id, &account_id, n, &add_request, &add_response[..106]);
        assert!(ct_eq(&tag2.0, &kdf::add2(&ak, &t_add)));
        // 6.6: the next chain key is the combination, and not `CK_r` alone. `exchange` left both
        // sides on `CK_r`, the ratchet of 6.8.
        let ck_r = device_ck.clone();
        *device_ck = kdf::chain_after_add(&t_add, &account_id, &ck_r, &enrol_id, &s).unwrap();
        c.ck = kdf::chain_after_add(&t_add, &account_id, &c.ck.clone(), &enrol_id, &s).unwrap();
        assert_eq!(**device_ck, *c.ck);
        assert_ne!(**device_ck, *ck_r);
    }

    // ---- 6.8, 12.6: a refusal the device can authenticate is a status, with no payload
    {
        let unknown = Request::Ticket { site_id: Bytes(kdf::site_id("nowhere.example")), bind: Bytes(rng.bytes()) };
        let (_, _, read) = exchange(&mut centres[1], &mut device_cks[1], &unknown, |_, _| (2, None));
        assert_eq!(read, None, "status 2, unknown or inactive site: a final answer, and the exchange is complete");
    }

    // ---- 6.10: the site's first component at centre 1, over TLS. The request is signed by the
    // online key, and the centre answers with a `SiteComponentReply`.
    {
        let mut request = SiteComponentRequest {
            centre_id: 1,
            site_id: Bytes(site_id),
            cert_id: Bytes(rng.bytes()),
            nonce: Bytes(rng.bytes()),
            sent_at: NOW,
            sig_alg: 3,
            signature: Blob(vec![]),
        };
        let signed = kdf::site_comp_message(&request.before_signature());
        assert_eq!(signed.len(), 1 + 13 + 81, "the label, then the 81 bytes before the signature");
        request.signature = Blob(vec![0xAA; sig_len(3).unwrap()]);
        let request = request.encode().unwrap();
        assert_eq!(request.len(), 17_169);
        let got = SiteComponentRequest::decode(&request).unwrap();
        assert_eq!((got.sent_at, kdf::site_comp_message(&got.before_signature())), (NOW, signed));

        let reply = SiteComponentReply { component_id: Bytes(rng.bytes()), sk: Bytes(rng.bytes()) }.encode().unwrap();
        assert_eq!((reply.len(), message_type(&reply)), (54, Ok(ty::SITE_COMPONENT_REPLY)));
        let reply = SiteComponentReply::decode(&reply).unwrap();
        // 12.1: on the TLS path `hop` is 3, `kex_bit` is not 255 and `operator_level` is zero
        centres[0].site_chain = site_activation(&mut rng, 1, site_id, reply.component_id.0, reply.sk.0, (path::TLS, HOP_OTHER, KEX_HYBRID), 0, None, 1);
    }

    // ---- 6.10: the site's first component at centre 2, by operator relay. The operator's
    // device asks in its centre channel, and the payload that answers has no header.
    {
        let request = Request::RelaySiteComponent { site_id: Bytes(site_id) };
        let (component_id, sk): ([u8; 16], [u8; 32]) = (rng.bytes(), rng.bytes());
        let (_, _, read) = exchange(&mut centres[1], &mut device_cks[1], &request, |_, _| (0, Some(Response::RelaySiteComponent { component_id: Bytes(component_id), sk: Bytes(sk) })));
        let Some(Response::RelaySiteComponent { component_id, sk }) = read else { panic!("not a relayed component") };
        // the operator types it at the server's console: the site's own statement (12.1)
        centres[1].site_chain = site_activation(&mut rng, 2, site_id, component_id.0, sk.0, (path::RELAY, 1, NO_KEX), 2, None, 1);
    }

    // ---- 6.10: the site adds a later component at centre 1
    {
        let c = &centres[0];
        let (sk, component_id): ([u8; 32], [u8; 16]) = (rng.bytes(), rng.bytes());
        let next = site_activation(&mut rng, c.id, site_id, component_id, sk, (path::RELAY, 1, NO_KEX), 3, Some(&c.site_chain), c.g + 1);
        assert_ne!(*next, *c.site_chain);
        // The walk goes on in the old generation: the change takes effect two epochs later.
    }

    // ---- 7.3: tickets from both centres
    let bind: [u8; 32] = rng.bytes();
    let mut trs = Vec::new();
    for (c, ck) in centres.iter_mut().zip(device_cks.iter_mut()) {
        trs.push(ticket_exchange(&mut rng, c, ck, site_id, bind));
    }
    let chains: Vec<(u16, &Key, u32)> = centres.iter().map(|c| (c.id, &c.site_chain, c.g)).collect();

    // ---- 7.4, 7.5: first contact
    let device_policy = Policy { profile: 1, min_centres: 2, tolerance: 1, min_assurance: 1, max_age_days: 0 };
    let inner = FcInner { profile: 1, min_centres: 2, tolerance: 1, min_assurance: 1, max_age_days: 0, refresh_of: Bytes([0; 16]), base: 0, ar_hash: Bytes([0; 32]) };
    let (fc_bytes, k_c_dev, rows_dev) = device_request(&mut rng, site_id, bind, identity_hash, &trs, inner);
    assert_eq!(fc_bytes.len(), 91 + 2 * 156 + 78);

    let (fc, k_c_site, inner, rows_site) = site_opens(&fc_bytes, site_id, identity_hash, &chains);
    assert_eq!(*k_c_site, *k_c_dev);
    assert!(inner.refresh_of.is_zero());
    let pairing_id: [u8; 16] = rng.bytes();
    let site_policy = Policy { profile: inner.profile, min_centres: inner.min_centres.max(2), tolerance: inner.tolerance.max(1), min_assurance: inner.min_assurance.max(1), max_age_days: inner.max_age_days };
    assert_eq!(inner.profile, fc.profile, "7.5, step 6: the sealed profile is the profile in the head");
    assert_eq!((fc.mode, fc.hybrid_flag, fc.kex_bit, fc.device_share.is_none()), (MODE, 0, NO_KEX, true), "7.5: a new pairing in symmetric-only mode");
    let ar_site = record_from(pairing_id, &site_policy, fc.mode, identity_hash, rows_site).encode().unwrap();
    let mut resp = FirstContactResponse {
        pairing_id: Bytes(pairing_id),
        site_nonce: Bytes(rng.bytes()),
        fc_hash: Bytes(h(&fc_bytes)),
        cert_id: Bytes(rng.bytes()),
        site_share: None,
        sealed_ar: Blob(vec![]),
        sig_alg: 3, // 5.5: the default for online keys
        signature: Blob(vec![0xAA; sig_len(3).unwrap()]),
    };
    // symmetric-only mode: `K_0` is `K_c`
    resp.sealed_ar = Blob(prim::seal(&kdf::k_fc_resp(&k_c_site), &Z12, &resp.head(), &ar_site));
    let signed_by_site = kdf::fc_sig_message(&resp.head(), &ar_site);
    let resp_bytes = resp.encode().unwrap();
    assert_eq!(resp_bytes.len(), 134 + 2 + (88 + 22 * 2) + 1 + 17_088);
    assert_eq!(&resp_bytes[..134], &resp.head()[..], "12.1: the head is every byte before the length prefix of the sealed part");
    let pk_site = kdf::pk_0(&k_c_site, &pairing_id, &ar_site);

    let got = FirstContactResponse::decode(&resp_bytes, false).unwrap();
    assert_eq!(got.fc_hash.0, h(&fc_bytes));
    let ar_dev = record_from(got.pairing_id.0, &device_policy, MODE, identity_hash, rows_dev).encode().unwrap();
    assert_eq!(kdf::fc_sig_message(&got.head(), &ar_dev), signed_by_site, "both ends build the message the signature covers");
    let opened = prim::open(&kdf::k_fc_resp(&k_c_dev), &Z12, &got.head(), &got.sealed_ar.0).unwrap();
    assert_eq!(&opened[..], &ar_dev[..], "the record is byte for byte the one the device expects");
    assert_eq!(ar_dev.len(), 72 + 22 * 2);
    let mut pk_dev = kdf::pk_0(&k_c_dev, &got.pairing_id.0, &ar_dev);
    let mut pk_site = pk_site;
    assert_eq!(*pk_dev, *pk_site);

    // ---- 8.2: a session
    let open = SessionOpen { sid: Bytes(kdf::sid(&pk_dev)), device_nonce: Bytes(rng.bytes()) }.encode().unwrap();
    assert_eq!(SessionOpen::decode(&open).unwrap().sid.0, kdf::sid(&pk_site));
    let site_nonce: [u8; 32] = rng.bytes();
    let s_site = kdf::session(&open, &site_nonce, &pairing_id, &pk_site).unwrap();
    let accept = SessionAccept { site_nonce: Bytes(site_nonce), tag: Bytes(kdf::accept_tag(&s_site.k_acc, &open, &site_nonce)) }.encode().unwrap();
    let got = SessionAccept::decode(&accept).unwrap();
    let s_dev = kdf::session(&open, &got.site_nonce.0, &pairing_id, &pk_dev).unwrap();
    assert!(ct_eq(&got.tag.0, &kdf::accept_tag(&s_dev.k_acc, &open, &got.site_nonce.0)));
    assert_eq!((s_dev.sess_id, &*s_dev.cb), (s_site.sess_id, &*s_site.cb));
    assert_ne!(*s_dev.k_d2s, *s_dev.k_s2d);

    // ---- 8.3: advance, as the first act of the first session
    let rec = sealed_record(&s_dev.k_d2s, s_dev.sess_id, 0, &RecordContent::Advance { base: 0 });
    assert_eq!(opened_record(&s_site.k_d2s, s_site.sess_id, 0, &rec), RecordContent::Advance { base: 0 });
    pk_site = kdf::advance(&pk_site, &pairing_id, 1);
    let rec = sealed_record(&s_site.k_s2d, s_site.sess_id, 0, &RecordContent::State { generation: 1, sid: Bytes(kdf::sid(&pk_site)) });
    let RecordContent::State { generation, sid } = opened_record(&s_dev.k_s2d, s_dev.sess_id, 0, &rec) else { panic!() };
    let next = kdf::advance(&pk_dev, &pairing_id, 1);
    assert_eq!((generation, sid.0), (1, kdf::sid(&next)));
    pk_dev = next;

    // ---- 8.4: a refresh, sent as a record inside the session
    let bind2: [u8; 32] = rng.bytes();
    let mut trs2 = Vec::new();
    for (c, ck) in centres.iter_mut().zip(device_cks.iter_mut()) {
        trs2.push(ticket_exchange(&mut rng, c, ck, site_id, bind2));
    }
    let rows_expected: Vec<_> = trs2.iter().map(|t| (t.ticket.centre_id, t.ticket.g, t.ticket.e, t.e_eff, t.device_claim.clone(), t.site_claim.clone(), t.issued_at)).collect();
    let ar2_dev = record_from(pairing_id, &device_policy, MODE, identity_hash, rows_expected).encode().unwrap();
    let inner = FcInner { profile: 1, min_centres: 2, tolerance: 1, min_assurance: 1, max_age_days: 0, refresh_of: Bytes(pairing_id), base: 1, ar_hash: Bytes(kdf::half_hash(&ar2_dev)) };
    let (fc2, k_c2_dev, _) = device_request(&mut rng, site_id, bind2, identity_hash, &trs2, inner);
    let pending = kdf::refresh(&pairing_id, 2, &fc2, &ar2_dev, &pk_dev, &kdf::refresh_root(&k_c2_dev)).unwrap();
    let content = RecordContent::Refresh(Box::new(FirstContact::decode(&fc2).unwrap()));
    assert_eq!(content.encode().unwrap()[1..], fc2[..], "the payload is the request's exact bytes");
    let rec = sealed_record(&s_dev.k_d2s, s_dev.sess_id, 1, &content);

    let RecordContent::Refresh(fc_got) = opened_record(&s_site.k_d2s, s_site.sess_id, 1, &rec) else { panic!() };
    let fc_got_bytes = fc_got.encode().unwrap();
    let chains: Vec<(u16, &Key, u32)> = centres.iter().map(|c| (c.id, &c.site_chain, c.g)).collect();
    let (_, k_c2_site, inner, rows) = site_opens(&fc_got_bytes, site_id, identity_hash, &chains);
    assert_eq!((inner.refresh_of.0, inner.base), (pairing_id, 1));
    // 8.4: the request has no hybrid input and names the pairing's mode
    assert_eq!((fc_got.mode, fc_got.hybrid_flag, fc_got.kex_bit, fc_got.device_share.is_none()), (MODE, 0, NO_KEX, true));
    let ar2_site = record_from(pairing_id, &site_policy, fc_got.mode, identity_hash, rows).encode().unwrap();
    assert!(ct_eq(&inner.ar_hash.0, &kdf::half_hash(&ar2_site)), "the site builds the record the device expects");
    pk_site = kdf::refresh(&pairing_id, 2, &fc_got_bytes, &ar2_site, &pk_site, &kdf::refresh_root(&k_c2_site)).unwrap();
    let rec = sealed_record(&s_site.k_s2d, s_site.sess_id, 1, &RecordContent::State { generation: 2, sid: Bytes(kdf::sid(&pk_site)) });
    let RecordContent::State { generation, sid } = opened_record(&s_dev.k_s2d, s_dev.sess_id, 1, &rec) else { panic!() };
    assert_eq!((generation, sid.0), (2, kdf::sid(&pending)));
    assert_eq!(*pending, *pk_site);

    // ---- 8.4: a device gives up a refresh by advancing, and there is no record for it. Had
    // the state record above been lost, the device would advance from the generation it
    // holds, 1. The site has left that generation, so it changes nothing and names the key it
    // holds, which is the refresh key. The device adopts that: the refresh happened.
    let give_up = RecordContent::Advance { base: 1 };
    let rec = sealed_record(&s_dev.k_d2s, s_dev.sess_id, 2, &give_up);
    assert_eq!(opened_record(&s_site.k_d2s, s_site.sess_id, 2, &rec), give_up);
    let state = RecordContent::State { generation: 2, sid: Bytes(kdf::sid(&pk_site)) };
    let rec = sealed_record(&s_site.k_s2d, s_site.sess_id, 2, &state);
    assert_eq!(&rec[..30], &Record::decode(&rec).unwrap().head()[..], "12.8: the head is the first 30 bytes");
    let RecordContent::State { generation, sid } = opened_record(&s_dev.k_s2d, s_dev.sess_id, 2, &rec) else { panic!() };
    assert_eq!((generation, sid.0), (2, kdf::sid(&pending)));
    assert_ne!(sid.0, kdf::sid(&kdf::advance(&pk_dev, &pairing_id, 2)), "8.3: the reply names the key, since an advance also reaches generation 2");

    // ---- 8.6: the pre-shared key identity
    let psk = PskIdentity { sid: Bytes(kdf::sid(&pk_site)) }.encode().unwrap();
    assert_eq!(psk.len(), 22);
    assert_ne!(*kdf::tls_psk(&pk_site), *kdf::wg_psk(&pk_site));

    let (calls, seal_violations) = audit::report();
    assert_eq!(seal_violations, 0);
    assert!(calls >= 12, "{calls} combiner calls");
}
