//! For every check the device makes, a test in which that check is what refuses.
//!
//! Each test builds a message that is right in every way but one, and asserts the one refusal
//! that fits, and that the refusal changed nothing the device holds.

mod common;

use common::*;
use minicrypt_core::kdf;
use minicrypt_core::prim::{h, seal};
use minicrypt_core::structs::*;
use minicrypt_core::wire::{Blob, Bytes};
use minicrypt_device::policy::{DevicePolicy, Operators, PolicyTable, OPEN};
use minicrypt_device::{inspect, Device, Observed, OnlineKey, Received, Refused, SiteInput, TicketGrant, Which, Write, NOT_AS_LISTED, NOT_SERVED, TRANSFER_CENTRES, TRANSFER_SHOWN};

/// Asserts that a call refused with `$want`, and that the device's state is what it was.
macro_rules! refused {
    ($dev:expr, $call:expr, $want:expr) => {{
        let before = $dev.to_bytes();
        match $call {
            Ok(_) => panic!("accepted, and should have refused with {:?}", $want),
            Err(e) => assert_eq!(e, $want),
        }
        assert_eq!($dev.to_bytes(), before, "a refusal changes nothing");
    }};
}

fn flip(bytes: &[u8], at: usize) -> Vec<u8> {
    let mut b = bytes.to_vec();
    b[at] ^= 1;
    b
}

// ------------------------------------------------------------------ 6.4: activation

struct Act {
    c: Centre,
    dev: Device,
    request: Vec<u8>,
}

fn activation(name: &str, lie: Option<&'static str>) -> Act {
    let (mut c, mut dev, mut rng) = (Centre::new(1), Device::new(), Rng::new(name));
    let (enrol_id, seed): ([u8; 16], [u8; 32]) = (rng.bytes(), rng.bytes());
    c.issue(enrol_id, seed, Observed::OPTICAL, 2);
    c.act_lie = lie;
    let request = dev.activate_begin(1, enrol_id, seed, Observed::OPTICAL, rng.bytes(), rng.bytes()).unwrap().out;
    Act { c, dev, request }
}

#[test]
fn activation_refuses_a_centre_the_device_is_already_with() {
    let mut w = world(1, "act-twice");
    refused!(w.dev, w.dev.activate_begin(1, [1; 16], [2; 32], Observed::OPTICAL, [3; 32], [4; 32]), Refused::State("an association with that centre exists"));
}

#[test]
fn activation_refuses_a_second_request_while_one_is_outstanding() {
    let mut a = activation("act-outstanding", None);
    refused!(a.dev, a.dev.activate_begin(1, [1; 16], [2; 32], Observed::OPTICAL, [3; 32], [4; 32]), Refused::Outstanding);
}

#[test]
fn activation_refuses_observed_values_that_do_not_go_together() {
    let mut dev = Device::new();
    // 12.1: an optical channel has a subtype of 1 to 4.
    let wrong = Observed { channel: 2, subtype: 0, kex: 255 };
    refused!(dev, dev.activate_begin(1, [1; 16], [2; 32], wrong, [3; 32], [4; 32]), Refused::Input("observed values"));
}

#[test]
fn activation_response_without_a_request() {
    let mut a = activation("act-none", None);
    let resp = a.c.handle_activate(&a.request).unwrap();
    refused!(a.dev, a.dev.activate_finish(2, &resp), Refused::State("no activation outstanding"));
    let mut fresh = Device::new();
    refused!(fresh, fresh.activate_finish(1, &resp), Refused::State("no activation outstanding"));
}

#[test]
fn activation_response_malformed() {
    let mut a = activation("act-malformed", None);
    let resp = a.c.handle_activate(&a.request).unwrap();
    for cut in [0, 5, 6, resp.len() - 1] {
        let before = a.dev.to_bytes();
        assert!(matches!(a.dev.activate_finish(1, &resp[..cut]), Err(Refused::Malformed(_))));
        assert_eq!(a.dev.to_bytes(), before);
    }
    let mut long = resp.clone();
    long.push(0);
    assert!(matches!(a.dev.activate_finish(1, &long), Err(Refused::Malformed(_))));
    // The request itself is not a response.
    assert!(matches!(a.dev.activate_finish(1, &a.request), Err(Refused::Malformed(_))));
}

#[test]
fn activation_tag2_is_checked() {
    let mut a = activation("act-tag", None);
    let resp = a.c.handle_activate(&a.request).unwrap();
    // The tag covers the whole transcript: `account_id`, the nonce, the claim, the tag itself.
    // (A flip inside `R` may be malformed instead, and that is its own test.)
    let claim_at = resp.len() - 32 - 1;
    for at in [6, 21, 22, 53, claim_at, resp.len() - 32, resp.len() - 1] {
        refused!(a.dev, a.dev.activate_finish(1, &flip(&resp, at)), Refused::ActivationTag);
    }
    // And the honest response still completes the activation.
    assert!(a.dev.activate_finish(1, &resp).is_ok());
}

#[test]
fn activation_tag2_covers_the_request() {
    // Two devices hold the same code and send different nonces. The centre answers one. The
    // other's transcript differs, so the tag does not verify for it.
    let (mut c, mut rng) = (Centre::new(1), Rng::new("act-two"));
    let (enrol_id, seed): ([u8; 16], [u8; 32]) = (rng.bytes(), rng.bytes());
    c.issue(enrol_id, seed, Observed::OPTICAL, 2);
    let (mut one, mut two) = (Device::new(), Device::new());
    let r1 = one.activate_begin(1, enrol_id, seed, Observed::OPTICAL, rng.bytes(), rng.bytes()).unwrap().out;
    let _r2 = two.activate_begin(1, enrol_id, seed, Observed::OPTICAL, rng.bytes(), rng.bytes()).unwrap().out;
    let resp = c.handle_activate(&r1).unwrap();
    refused!(two, two.activate_finish(1, &resp), Refused::ActivationTag);
    assert!(one.activate_finish(1, &resp).is_ok());
}

#[test]
fn activation_record_names_another_enrol_id() {
    // The tag is right for the bytes sent. Only the check of `R` can refuse.
    let mut a = activation("act-enrol", Some("enrol"));
    let resp = a.c.handle_activate(&a.request).unwrap();
    refused!(a.dev, a.dev.activate_finish(1, &resp), Refused::RecordEnrol);
    assert_eq!(a.dev.activation_request(1), Some(a.request.as_slice()), "the request stays, to send again");
}

#[test]
fn activation_record_shows_other_observed_values() {
    let mut a = activation("act-observed", Some("observed"));
    let resp = a.c.handle_activate(&a.request).unwrap();
    refused!(a.dev, a.dev.activate_finish(1, &resp), Refused::RecordObserved);
}

#[test]
fn activation_given_up() {
    let mut a = activation("act-abandon", None);
    refused!(a.dev, a.dev.activate_abandon(2), Refused::State("no activation outstanding"));
    let _ = a.dev.activate_abandon(1).unwrap();
    assert_eq!(a.dev.to_bytes(), Device::new().to_bytes(), "the seed and r are gone");
}

// ------------------------------------------------------------------ 6.8: the centre channel

#[test]
fn a_request_to_a_centre_the_device_is_not_with() {
    let mut w = world(1, "no-centre");
    let none = Refused::State("no association with that centre");
    refused!(w.dev, w.dev.ping_begin(2), none);
    refused!(w.dev, w.dev.ticket_begin(2, [0; 16], [0; 32]), none);
    refused!(w.dev, w.dev.add_component_begin(2, [0; 16], [0; 32], Observed::OPTICAL, [0; 32]), none);
    refused!(w.dev, w.dev.exchange_finish(2, &[]), none);
}

#[test]
fn a_second_request_while_one_is_outstanding() {
    let mut w = world(1, "outstanding");
    let _ = w.dev.ping_begin(1).unwrap();
    // 6.8: "A device MUST NOT build a second request while one is outstanding."
    refused!(w.dev, w.dev.ping_begin(1), Refused::Outstanding);
    refused!(w.dev, w.dev.ticket_begin(1, [0; 16], [0; 32]), Refused::Outstanding);
    refused!(w.dev, w.dev.add_component_begin(1, [0; 16], [0; 32], Observed::OPTICAL, [0; 32]), Refused::Outstanding);
}

#[test]
fn a_response_with_nothing_outstanding() {
    let mut w = world(1, "nothing-out");
    let req = w.dev.ping_begin(1).unwrap().out;
    let resp = w.centres[0].handle_exchange(&req).unwrap();
    let _ = w.dev.exchange_finish(1, &resp).unwrap();
    refused!(w.dev, w.dev.exchange_finish(1, &resp), Refused::State("nothing outstanding"));
}

#[test]
fn a_response_that_is_malformed() {
    let mut w = world(1, "resp-malformed");
    let req = w.dev.ping_begin(1).unwrap().out;
    let resp = w.centres[0].handle_exchange(&req).unwrap();
    for bad in [&resp[..0], &resp[..10], &resp[..resp.len() - 1], &req[..]] {
        let before = w.dev.to_bytes();
        assert!(matches!(w.dev.exchange_finish(1, bad), Err(Refused::Malformed(_))));
        assert_eq!(w.dev.to_bytes(), before);
    }
}

#[test]
fn a_response_that_does_not_open() {
    let mut w = world(1, "resp-open");
    let (account_id, n) = w.dev.account(1).unwrap();
    let ck = inspect::chain_key(&w.dev, 1).unwrap();
    let req = w.dev.ping_begin(1).unwrap().out;
    let c = &w.centres[0];
    let body = Centre::body(0, &claim(2), 0, Some(&Response::Empty));
    let honest = c.seal_response(&account_id, n, &ck, &body);

    // One bit of the sealed part.
    refused!(w.dev, w.dev.exchange_finish(1, &flip(&honest, honest.len() - 1)), Refused::Open);
    // 6.8: "A response to anything else does not open." Sealed for the next counter,
    refused!(w.dev, w.dev.exchange_finish(1, &c.seal_response(&account_id, n + 1, &ck, &body)), Refused::Open);
    // for another account,
    refused!(w.dev, w.dev.exchange_finish(1, &c.seal_response(&[9; 16], n, &ck, &body)), Refused::Open);
    // under the next chain key,
    refused!(w.dev, w.dev.exchange_finish(1, &c.seal_response(&account_id, n, &kdf::ratchet(&ck), &body)), Refused::Open);
    // and under the request's key, with the request's head: a request turned around.
    let head = exchange_head(minicrypt_core::wire::ty::EXCHANGE_REQUEST, 1, &Bytes(account_id), n);
    let sealed = seal(&kdf::k_req(&ck), &minicrypt_core::prim::Z12, &head, &body);
    let turned = ExchangeResponse { centre_id: 1, account_id: Bytes(account_id), n, sealed: Blob(sealed) }.encode().unwrap();
    refused!(w.dev, w.dev.exchange_finish(1, &turned), Refused::Open);
    // Sealed, under the right key, with a head that names another centre.
    let head = exchange_head(minicrypt_core::wire::ty::EXCHANGE_RESPONSE, 9, &Bytes(account_id), n);
    let sealed = seal(&kdf::k_resp(&ck), &minicrypt_core::prim::Z12, &head, &body);
    let other = ExchangeResponse { centre_id: 9, account_id: Bytes(account_id), n, sealed: Blob(sealed) }.encode().unwrap();
    refused!(w.dev, w.dev.exchange_finish(1, &other), Refused::Open);

    assert_eq!(w.dev.outstanding(1), Some(req.as_slice()), "the request stays, to send again");
    // The response built by hand, unchanged, is accepted: the refusals above were the checks'.
    assert!(w.dev.exchange_finish(1, &honest).is_ok());
}

#[test]
fn an_old_response_does_not_answer_a_new_request() {
    let mut w = world(1, "resp-old");
    let req = w.dev.ping_begin(1).unwrap().out;
    let old = w.centres[0].handle_exchange(&req).unwrap();
    let _ = w.dev.exchange_finish(1, &old).unwrap();
    let _ = w.dev.ping_begin(1).unwrap();
    refused!(w.dev, w.dev.exchange_finish(1, &old), Refused::Open);
}

/// The centre's side of an exchange the test answered by hand: its chain moves as the device's did.
fn centre_moves(c: &mut Centre, account_id: &[u8; 16]) {
    let a = c.accounts.get_mut(account_id).unwrap();
    a.ck = *kdf::ratchet(&a.ck);
    a.n += 1;
    a.last = None;
}

/// Bodies that open and are not as listed (6.8), for a request of type `req_type`. Each holds
/// a claim of level 3, which the device must not take.
fn not_as_listed(req_type: u8) -> Vec<(&'static str, Vec<u8>)> {
    let frame = |status: u8, payload: Vec<u8>| ResponseBody { status, claim: claim(3), notices: vec![], payload: Blob(payload) }.to_bytes_unchecked();
    let mut out = vec![
        ("a status this draft does not define", frame(7, vec![])),
        ("status 255", frame(255, vec![])),
        ("a refusal with a payload", frame(2, vec![1, 2, 3])),
        ("a body that is no body at all", vec![0xFF; 5]),
        ("an empty body", vec![]),
    ];
    match req_type {
        // A ping's row has no payload.
        0 | 6 | 7 => out.push(("a success with a payload its row does not carry", frame(0, vec![1]))),
        _ => {
            out.push(("a success with a payload cut short", frame(0, vec![1, 2, 3])));
            out.push(("a success with no payload", frame(0, vec![])));
        }
    }
    out
}

#[test]
fn a_response_that_is_not_as_listed_completes_the_exchange_and_applies_nothing() {
    // 6.8: "A response that opens and is not as listed: The exchange is complete, and has
    // failed. Store `CK_{n+1}`, delete `CK_n` and the request. Apply nothing that the response
    // holds."
    for req_type in [0u8, 3] {
        for (why, body) in not_as_listed(req_type) {
            let mut w = world(1, "not-as-listed");
            let (account_id, n) = w.dev.account(1).unwrap();
            let ck = inspect::chain_key(&w.dev, 1).unwrap();
            let _ = if req_type == 0 { w.dev.ping_begin(1) } else { w.dev.ticket_begin(1, w.site.site_id, [7; 32]) }.unwrap();
            let resp = w.centres[0].seal_response(&account_id, n, &ck, &body);
            let done = w.dev.exchange_finish(1, &resp).unwrap_or_else(|e| panic!("{why}: {e:?}")).out;
            assert_eq!((done.as_listed, done.status, done.req_type, done.closed), (false, NOT_AS_LISTED, req_type, false), "{why}");
            assert!(done.response.is_none() && done.ticket.is_none(), "{why}");
            // The chain has moved, and the request is gone.
            assert_eq!(w.dev.account(1).unwrap(), (account_id, n + 1), "{why}");
            assert_eq!(inspect::chain_key(&w.dev, 1), Some(*kdf::ratchet(&ck)), "{why}");
            assert_eq!(w.dev.outstanding(1), None, "{why}");
            // "Of any other response it applies nothing: not the claim".
            assert_eq!((w.dev.claim(1).unwrap().level, done.claim.level), (2, 2), "{why}");
            // 6.5: only a rotate puts the revocation secret in doubt. 6.6: only an add, the
            // account.
            assert_eq!((w.dev.revocation_in_doubt(1), w.dev.account_in_doubt(1)), (Ok(false), Ok(false)), "{why}");
            // The account lives: the next exchange goes through.
            centre_moves(&mut w.centres[0], &account_id);
            let req = w.dev.ping_begin(1).unwrap().out;
            let resp = w.centres[0].handle_exchange(&req).unwrap();
            assert!(w.dev.exchange_finish(1, &resp).unwrap().out.as_listed, "{why}");
        }
    }
}

#[test]
fn a_success_is_read_only_by_the_row_of_the_request_sent() {
    // 6.8: "A device reads a success only by the row of the request it sent." The centre
    // answers a ping with what would be a good answer to a ticket request.
    let mut w = world(1, "other-row");
    let (account_id, n) = w.dev.account(1).unwrap();
    let ck = inspect::chain_key(&w.dev, 1).unwrap();
    let ticket = w.centres[0].ticket_response(&claim(2), w.site.site_id, [7; 32]).unwrap();
    let _ = w.dev.ping_begin(1).unwrap();
    let body = Centre::body(0, &claim(2), 3, Some(&Response::Ticket(ticket.clone())));
    let done = w.dev.exchange_finish(1, &w.centres[0].seal_response(&account_id, n, &ck, &body)).unwrap().out;
    assert_eq!((done.as_listed, done.status), (false, NOT_AS_LISTED));
    assert!(done.ticket.is_none() && done.response.is_none());
    // The same body answers a ticket request, and is as listed there.
    let mut w = world(1, "other-row");
    let _ = w.dev.ticket_begin(1, w.site.site_id, [7; 32]).unwrap();
    let done = w.dev.exchange_finish(1, &w.centres[0].seal_response(&account_id, n, &ck, &body)).unwrap().out;
    assert_eq!((done.as_listed, done.status), (true, 0));
    assert_eq!(done.ticket.map(|g| g.response.clone()), Some(ticket));
}

#[test]
fn every_status_of_12_6_is_as_listed() {
    // 6.8: "a `status` this draft defines". 12.6 defines 0 to 6. A refusal is a final answer,
    // and its claim is applied like any other.
    for status in 1..=6u8 {
        let mut w = world(1, "statuses");
        let (account_id, n) = w.dev.account(1).unwrap();
        let ck = inspect::chain_key(&w.dev, 1).unwrap();
        let _ = w.dev.ticket_begin(1, w.site.site_id, [7; 32]).unwrap();
        let body = Centre::body(status, &claim(1), 3, None);
        let done = w.dev.exchange_finish(1, &w.centres[0].seal_response(&account_id, n, &ck, &body)).unwrap().out;
        assert_eq!((done.as_listed, done.status, done.claim.level), (true, status, 1));
        assert!(done.ticket.is_none());
        assert_eq!((w.dev.claim(1).unwrap().level, w.dev.account(1).unwrap().1), (1, n + 1));
    }
}

#[test]
fn an_add_response_that_is_not_as_listed_adds_nothing() {
    // 6.8: "not an added component". The chain moves by the ratchet alone: the seed of the
    // component never enters it.
    let mut w = world(1, "add-odd");
    let (account_id, n) = w.dev.account(1).unwrap();
    let ck = inspect::chain_key(&w.dev, 1).unwrap();
    let (enrol_id, seed): ([u8; 16], [u8; 32]) = (w.rng.bytes(), w.rng.bytes());
    let _ = w.dev.add_component_begin(1, enrol_id, seed, Observed::OPTICAL, w.rng.bytes()).unwrap();
    let body = ResponseBody { status: 0, claim: claim(3), notices: vec![], payload: Blob(vec![0; 105]) }.to_bytes_unchecked();
    let done = w.dev.exchange_finish(1, &w.centres[0].seal_response(&account_id, n, &ck, &body)).unwrap().out;
    assert_eq!((done.as_listed, done.status), (false, NOT_AS_LISTED));
    assert_eq!(w.dev.components(1).unwrap().len(), 1);
    assert_eq!(w.dev.claim(1).unwrap().level, 2);
    assert_eq!(inspect::chain_key(&w.dev, 1), Some(*kdf::ratchet(&ck)));
    assert_eq!(w.dev.outstanding(1), None);
}

#[test]
fn an_add_that_is_not_as_listed_leaves_the_account_in_doubt_and_a_new_enrolment_replaces_it() {
    // 6.6: "A response that opens and is not as listed is not applied (section 6.8): if the
    // centre mixed the seed all the same, no later request opens there. Only a centre at
    // fault answers so. The device tells its owner, and a new enrolment replaces the account."
    let odd = ResponseBody { status: 0, claim: claim(3), notices: vec![], payload: Blob(vec![0; 105]) }.to_bytes_unchecked();
    let add_not_as_listed = |w: &mut World| {
        let (account_id, n) = w.dev.account(1).unwrap();
        let ck = inspect::chain_key(&w.dev, 1).unwrap();
        let (enrol_id, seed): ([u8; 16], [u8; 32]) = (w.rng.bytes(), w.rng.bytes());
        let _ = w.dev.add_component_begin(1, enrol_id, seed, Observed::OPTICAL, w.rng.bytes()).unwrap();
        assert_eq!(w.dev.account_in_doubt(1), Ok(false), "a request that is out is no doubt yet");
        let done = w.dev.exchange_finish(1, &w.centres[0].seal_response(&account_id, n, &ck, &odd)).unwrap().out;
        assert_eq!((done.as_listed, done.status), (false, NOT_AS_LISTED));
        account_id
    };

    // The account is whole until then, and a new enrolment at its centre is refused (3.2).
    let mut w = world(2, "add-doubt");
    let (e, s): ([u8; 16], [u8; 32]) = (w.rng.bytes(), w.rng.bytes());
    assert_eq!(w.dev.account_in_doubt(1), Ok(false));
    refused!(w.dev, w.dev.activate_begin(1, e, s, Observed::OPTICAL, [1; 32], [2; 32]), Refused::State("an association with that centre exists"));
    // 6.5: the owner is shown the secret once. The device keeps it with the account.
    let old_r = w.dev.revocation_secret(1).unwrap().expect("the secret of the activation");
    let _ = w.dev.revocation_secret_shown(1).unwrap();
    assert_eq!(w.dev.revocation_secret(1), Ok(None));
    let old = add_not_as_listed(&mut w);
    // The device says so, and after a restart. Its revocation secret is not in doubt.
    assert_eq!((w.dev.account_in_doubt(1), w.dev.revocation_in_doubt(1)), (Ok(true), Ok(false)));
    w.dev = Device::from_bytes(&w.dev.to_bytes()).unwrap();
    assert_eq!(w.dev.account_in_doubt(1), Ok(true));
    assert_eq!(w.dev.revocation_secret(1), Ok(None), "that the secret was shown is stored");
    // "A new enrolment replaces the account." The old one stands until the new one is made.
    w.centres[0].issue(e, s, Observed::OPTICAL, 2);
    let req = w.dev.activate_begin(1, e, s, Observed::OPTICAL, w.rng.bytes(), w.rng.bytes()).unwrap().out;
    assert_eq!((w.dev.account(1).unwrap().0, w.dev.account_in_doubt(1)), (old, Ok(true)));
    assert!(w.dev.revoke_requests().is_empty(), "nothing is closed before the new account is made");
    let resp = w.centres[0].handle_activate(&req).unwrap();
    let new = w.dev.activate_finish(1, &resp).unwrap().out.account_id;
    assert_ne!(new, old);
    // "Where a new enrolment does replace the account, the device then closes the old one
    // with a revoke request (section 6.5), which needs no channel. It sends that request once
    // the new account has completed its first exchange". Until then none is handed out, and
    // it is stored all the same.
    assert_eq!(w.dev.account(1).unwrap(), (new, 0));
    assert!(w.dev.revoke_requests().is_empty());
    assert!(Device::from_bytes(&w.dev.to_bytes()).unwrap().revoke_requests().is_empty());
    let req = w.dev.ping_begin(1).unwrap().out;
    assert!(w.dev.revoke_requests().is_empty(), "a request that is out is no exchange");
    let resp = w.centres[0].handle_exchange(&req).unwrap();
    assert!(w.dev.exchange_finish(1, &resp).unwrap().out.as_listed);
    // The request names the old account and holds its secret, which the owner was shown long
    // before. The account at centre 2 has completed no exchange, and that holds nothing up.
    assert_eq!((w.dev.account(1).unwrap(), w.dev.account(2).unwrap().1), ((new, 1), 0));
    let want = RevokeRequest { centre_id: 1, account_id: Bytes(old), r: Bytes(old_r) }.encode().unwrap();
    assert_eq!(w.dev.revoke_requests(), [(1, want.clone())]);
    assert_ne!(w.dev.revocation_secret(1).unwrap().expect("the new account has a secret to show"), old_r);
    // It is stored until the caller says it was sent, and can be sent again.
    w.dev = Device::from_bytes(&w.dev.to_bytes()).unwrap();
    assert_eq!(w.dev.revoke_requests(), [(1, want.clone())]);
    // The centre answers with nothing, and the old account is closed there. The new one is not.
    assert_eq!((w.centres[0].handle(&want), w.centres[0].handle(&want)), (None, None));
    assert_eq!(w.centres[0].closed, [old]);
    // What was sent is named by its bytes. Another request drops nothing.
    for (centre_id, account_id, r) in [(2, old, old_r), (1, new, old_r), (1, old, [9; 32])] {
        let other = RevokeRequest { centre_id, account_id: Bytes(account_id), r: Bytes(r) }.encode().unwrap();
        refused!(w.dev, w.dev.revoke_sent(&other), Refused::State("no such revoke request"));
    }
    refused!(w.dev, w.dev.revoke_sent(&want[..55]), Refused::Malformed("truncated"));
    let _ = w.dev.revoke_sent(&want).unwrap();
    assert!(w.dev.revoke_requests().is_empty());
    assert!(Device::from_bytes(&w.dev.to_bytes()).unwrap().revoke_requests().is_empty());
    refused!(w.dev, w.dev.revoke_sent(&want), Refused::State("no such revoke request"));
    // One association with that centre, the new one, with its one component and no doubt.
    assert_eq!(w.dev.centre_ids(), [1, 2]);
    assert_eq!((w.dev.account(1).unwrap(), w.dev.components(1).unwrap().len(), w.dev.account_in_doubt(1)), ((new, 1), 1, Ok(false)));
    let req = w.dev.ping_begin(1).unwrap().out;
    let resp = w.centres[0].handle_exchange(&req).unwrap();
    assert!(w.dev.exchange_finish(1, &resp).unwrap().out.as_listed);
    // And a second enrolment there is refused again.
    refused!(w.dev, w.dev.activate_begin(1, [3; 16], [4; 32], Observed::OPTICAL, [1; 32], [2; 32]), Refused::State("an association with that centre exists"));

    // A centre that did not mix the seed answers the next request, and a response that opens
    // ends the doubt: the two chain keys are the same.
    let mut w = world(1, "add-doubt-over");
    let account_id = add_not_as_listed(&mut w);
    assert_eq!(w.dev.account_in_doubt(1), Ok(true));
    centre_moves(&mut w.centres[0], &account_id);
    let req = w.dev.ping_begin(1).unwrap().out;
    assert_eq!(w.dev.account_in_doubt(1), Ok(true), "a request that is out ends nothing");
    let resp = w.centres[0].handle_exchange(&req).unwrap();
    assert!(w.dev.exchange_finish(1, &resp).unwrap().out.as_listed);
    assert_eq!(w.dev.account_in_doubt(1), Ok(false));
    refused!(w.dev, w.dev.activate_begin(1, e, s, Observed::OPTICAL, [1; 32], [2; 32]), Refused::State("an association with that centre exists"));
    // "A later response that opens shows that the centre did not mix the seed, and the
    // account stands." Nothing is closed.
    assert!(w.dev.revoke_requests().is_empty());

    // An add that the centre refuses, as listed, is no doubt: it says it mixed nothing.
    let mut w = world(1, "add-refused");
    w.centres[0].unserved = vec![1];
    let req = w.dev.add_component_begin(1, e, s, Observed::OPTICAL, w.rng.bytes()).unwrap().out;
    let resp = w.centres[0].handle_exchange(&req).unwrap();
    assert_eq!(w.dev.exchange_finish(1, &resp).unwrap().out.status, NOT_SERVED);
    assert_eq!(w.dev.account_in_doubt(1), Ok(false));
}

// ------------------------------------------------------------------ 6.8: a type a centre does not serve

#[test]
fn a_type_a_centre_does_not_serve_is_not_asked_again() {
    // 6.8: "A request type a centre does not serve is answered with status 6, not served, and
    // the exchange completes. ... The device sends that centre no further request of that type."
    let mut w = world(2, "not-served");
    w.centres[0].unserved = vec![3];
    let req = w.dev.ticket_begin(1, w.site.site_id, [7; 32]).unwrap().out;
    let resp = w.centres[0].handle_exchange(&req).unwrap();
    let done = w.dev.exchange_finish(1, &resp).unwrap().out;
    assert_eq!((done.as_listed, done.status, done.req_type), (true, NOT_SERVED, 3));
    assert_eq!(w.dev.not_served(1).unwrap(), [3]);
    refused!(w.dev, w.dev.ticket_begin(1, w.site.site_id, [7; 32]), Refused::NotServed);
    // Another type is still asked of that centre,
    let req = w.dev.ping_begin(1).unwrap().out;
    let resp = w.centres[0].handle_exchange(&req).unwrap();
    assert_eq!(w.dev.exchange_finish(1, &resp).unwrap().out.status, 0);
    // and "what one centre does not serve says nothing of another".
    assert_eq!(w.dev.not_served(2).unwrap(), [0u8; 0]);
    assert!(w.dev.ticket_begin(2, w.site.site_id, [7; 32]).is_ok());
    // What was learned is stored.
    let back = Device::from_bytes(&w.dev.to_bytes()).unwrap();
    assert_eq!(back.not_served(1).unwrap(), [3]);
    // A second type, learned later, and each is listed once.
    w.centres[0].unserved = vec![0, 3];
    let req = w.dev.ping_begin(1).unwrap().out;
    let resp = w.centres[0].handle_exchange(&req).unwrap();
    let _ = w.dev.exchange_finish(1, &resp).unwrap();
    assert_eq!(w.dev.not_served(1).unwrap(), [0, 3]);
    refused!(w.dev, w.dev.ping_begin(1), Refused::NotServed);
    // "It MAY forget what it learned when it takes a new manifest". The caller says when.
    let _ = w.dev.forget_not_served(1).unwrap();
    assert_eq!(w.dev.not_served(1).unwrap(), [0u8; 0]);
    assert!(w.dev.ticket_begin(1, w.site.site_id, [7; 32]).is_ok());
}

#[test]
fn only_status_6_says_not_served() {
    // "Status 4 says a request was malformed, and a device cannot tell that from a mistake of
    // its own." No other status stops a later request of the type.
    for status in [1u8, 2, 3, 4, 5] {
        let mut w = world(1, "served");
        w.centres[0].ticket_status = status;
        let req = w.dev.ticket_begin(1, w.site.site_id, [7; 32]).unwrap().out;
        let resp = w.centres[0].handle_exchange(&req).unwrap();
        assert_eq!(w.dev.exchange_finish(1, &resp).unwrap().out.status, status);
        assert_eq!(w.dev.not_served(1).unwrap(), [0u8; 0]);
        assert!(w.dev.ticket_begin(1, w.site.site_id, [7; 32]).is_ok());
    }
}

// ------------------------------------------------------------------ 6.5: rotating the revocation secret

#[test]
fn a_rotated_revocation_secret_stands_when_the_response_opens() {
    // 6.5: "The device shows the new `r` when the response opens, and the old one stands
    // until then."
    let mut w = world(1, "rotate");
    let old = w.dev.revocation_secret(1).unwrap().expect("the secret of the activation");
    let new: [u8; 32] = w.rng.bytes();
    let (account_id, _) = w.dev.account(1).unwrap();
    let req = w.dev.rotate_begin(1, new).unwrap().out;
    assert_eq!(w.dev.revocation_secret(1), Ok(Some(old)));
    // The request is stored with its secret, and both come back after a restart.
    w.dev = Device::from_bytes(&w.dev.to_bytes()).unwrap();
    assert_eq!((w.dev.outstanding(1), w.dev.revocation_secret(1)), (Some(req.as_slice()), Ok(Some(old))));
    let resp = w.centres[0].handle_exchange(&req).unwrap();
    // The centre holds the commitment to the new secret, and never the secret (6.5).
    assert_eq!(w.centres[0].accounts[&account_id].revoke_commit, Some(kdf::revoke_commit(&new)));
    let done = w.dev.exchange_finish(1, &resp).unwrap().out;
    assert_eq!((done.as_listed, done.status, done.req_type), (true, 0, 6));
    assert_eq!(w.dev.revocation_secret(1), Ok(Some(new)));
    // A secret that was shown is given out no more, and after a restart. "The device shows the
    // new `r` when the response opens": the next rotation brings one to show.
    let _ = w.dev.revocation_secret_shown(1).unwrap();
    w.dev = Device::from_bytes(&w.dev.to_bytes()).unwrap();
    assert_eq!(w.dev.revocation_secret(1), Ok(None));
    let req = w.dev.rotate_begin(1, [8; 32]).unwrap().out;
    assert_eq!(w.dev.revocation_secret(1), Ok(None), "the old one stands, and it was shown");
    let resp = w.centres[0].handle_exchange(&req).unwrap();
    assert!(w.dev.exchange_finish(1, &resp).unwrap().out.as_listed);
    assert_eq!(w.dev.revocation_secret(1), Ok(Some([8; 32])));
}

#[test]
fn a_rotation_that_is_refused_or_not_as_listed_changes_no_secret() {
    // 6.8: "Of any other response it applies nothing: ... not a new revocation secret." A
    // refusal carried no new commitment either.
    let mut w = world(1, "rotate-refused");
    let old = w.dev.revocation_secret(1).unwrap().unwrap();
    w.centres[0].unserved = vec![6];
    let req = w.dev.rotate_begin(1, [5; 32]).unwrap().out;
    let resp = w.centres[0].handle_exchange(&req).unwrap();
    assert_eq!(w.dev.exchange_finish(1, &resp).unwrap().out.status, NOT_SERVED);
    assert_eq!(w.dev.revocation_secret(1), Ok(Some(old)));
    // A refusal as listed is the centre's word that it took no commitment: nothing is in doubt.
    assert_eq!(w.dev.revocation_in_doubt(1), Ok(false));

    for (why, body) in not_as_listed(6) {
        let mut w = world(1, "rotate-odd");
        let old = w.dev.revocation_secret(1).unwrap().unwrap();
        let (account_id, n) = w.dev.account(1).unwrap();
        let ck = inspect::chain_key(&w.dev, 1).unwrap();
        assert_eq!(w.dev.revocation_in_doubt(1), Ok(false), "{why}");
        let _ = w.dev.rotate_begin(1, [5; 32]).unwrap();
        assert_eq!(w.dev.revocation_in_doubt(1), Ok(false), "{why}: a request that is out is no doubt yet");
        let done = w.dev.exchange_finish(1, &w.centres[0].seal_response(&account_id, n, &ck, &body)).unwrap().out;
        assert_eq!((done.as_listed, done.status), (false, NOT_AS_LISTED), "{why}");
        assert_eq!(w.dev.revocation_secret(1), Ok(Some(old)), "{why}");
        assert_eq!(w.dev.outstanding(1), None, "{why}");
        // 6.5: "the centre may hold the new commitment. Only a centre at fault answers so, and
        // the device tells its owner that this account may not close on its secret, until a
        // later rotate is answered as listed." The device says so from here on, and after a
        // restart.
        assert_eq!(w.dev.revocation_in_doubt(1), Ok(true), "{why}");
        w.dev = Device::from_bytes(&w.dev.to_bytes()).unwrap();
        assert_eq!(w.dev.revocation_in_doubt(1), Ok(true), "{why}");
        // A rotate that the centre refuses, as listed, settles nothing.
        centre_moves(&mut w.centres[0], &account_id);
        w.centres[0].unserved = vec![6];
        let req = w.dev.rotate_begin(1, [6; 32]).unwrap().out;
        let resp = w.centres[0].handle_exchange(&req).unwrap();
        assert_eq!(w.dev.exchange_finish(1, &resp).unwrap().out.status, NOT_SERVED, "{why}");
        assert_eq!(w.dev.revocation_in_doubt(1), Ok(true), "{why}");
        // A rotate that succeeds does: the centre holds the commitment to the secret the
        // device now holds.
        let _ = w.dev.forget_not_served(1).unwrap();
        w.centres[0].unserved.clear();
        let req = w.dev.rotate_begin(1, [7; 32]).unwrap().out;
        let resp = w.centres[0].handle_exchange(&req).unwrap();
        assert_eq!(w.dev.exchange_finish(1, &resp).unwrap().out.status, 0, "{why}");
        assert_eq!((w.dev.revocation_secret(1), w.dev.revocation_in_doubt(1)), (Ok(Some([7; 32])), Ok(false)), "{why}");
    }
    // A response that does not open leaves the request, and the old secret.
    let mut w = world(1, "rotate-silence");
    let old = w.dev.revocation_secret(1).unwrap().unwrap();
    let req = w.dev.rotate_begin(1, [5; 32]).unwrap().out;
    let before = w.dev.to_bytes();
    assert!(matches!(w.dev.exchange_finish(1, &req), Err(Refused::Malformed(_))));
    assert_eq!(w.dev.to_bytes(), before);
    assert_eq!((w.dev.outstanding(1), w.dev.revocation_secret(1)), (Some(req.as_slice()), Ok(Some(old))));
}

// ------------------------------------------------------------------ 6.8: retiring an account

#[test]
fn a_stored_retire_request_closes_the_account_to_the_device() {
    // 6.8: "A device that has stored a retire request treats the account as closed from then
    // on, whether or not the response ever arrives, and builds nothing more on it."
    let mut w = world(1, "retire");
    let (bind, grants) = w.tickets();
    assert!(!w.dev.retiring(1));
    let req = w.dev.retire_begin(1).unwrap().out;
    assert!(w.dev.retiring(1));
    assert_eq!(w.dev.outstanding(1), Some(req.as_slice()), "the request can be sent again");
    refused!(w.dev, w.dev.ping_begin(1), Refused::Retired);
    refused!(w.dev, w.dev.ticket_begin(1, w.site.site_id, [7; 32]), Refused::Retired);
    refused!(w.dev, w.dev.rotate_begin(1, [5; 32]), Refused::Retired);
    refused!(w.dev, w.dev.retire_begin(1), Refused::Retired);
    refused!(w.dev, w.dev.transfer_begin(1, [1; 16], [2; 32], false, NOW), Refused::Retired);
    refused!(w.dev, w.dev.add_component_begin(1, [1; 16], [2; 32], Observed::OPTICAL, [3; 32]), Refused::Retired);
    // A ticket the centre gave before is not built on either.
    refused!(w.dev, begin(&mut w, 2, true, bind, &grants), Refused::Retired);
    // A request of another kind is no retirement.
    let mut w = world(1, "retire-not");
    let _ = w.dev.ping_begin(1).unwrap();
    assert!(!w.dev.retiring(1));
    refused!(w.dev, w.dev.ticket_begin(1, w.site.site_id, [7; 32]), Refused::Outstanding);
}

#[test]
fn any_response_that_opens_deletes_a_retiring_account() {
    // 6.8: "A device that has stored a retire request deletes the account at any response
    // that opens, a refusal and one that is not as listed included."
    let mut answers = vec![("the centre's own answer", None), ("a refusal", Some(Centre::body(4, &claim(2), 7, None)))];
    answers.extend(not_as_listed(7).into_iter().map(|(why, body)| (why, Some(body))));
    for (why, body) in answers {
        let mut w = world(2, "retire-any");
        let (account_id, n) = w.dev.account(1).unwrap();
        let ck = inspect::chain_key(&w.dev, 1).unwrap();
        let req = w.dev.retire_begin(1).unwrap().out;
        // Silence, and a response that does not open, delete nothing.
        refused!(w.dev, w.dev.exchange_finish(1, &w.centres[0].seal_response(&account_id, n + 1, &ck, &Centre::body(0, &claim(2), 7, None))), Refused::Open);
        assert!(w.dev.retiring(1) && w.dev.centre_ids() == [1, 2], "{why}");
        let resp = match body {
            None => w.centres[0].handle_exchange(&req).unwrap(),
            Some(body) => w.centres[0].seal_response(&account_id, n, &ck, &body),
        };
        let done = w.dev.exchange_finish(1, &resp).unwrap_or_else(|e| panic!("{why}: {e:?}")).out;
        assert!(done.closed, "{why}");
        assert_eq!(w.dev.centre_ids(), [2], "{why}");
        assert_eq!(w.dev.account(1).err(), Some(Refused::State("no association with that centre")), "{why}");
        // The other association is as it was.
        assert!(w.dev.ping_begin(2).is_ok(), "{why}");
        // Nothing of the account comes back from the stored state.
        assert_eq!(Device::from_bytes(&w.dev.to_bytes()).unwrap().centre_ids(), [2], "{why}");
    }
    // No other request closes an account, whatever answers it.
    let mut w = world(1, "retire-other");
    let req = w.dev.ping_begin(1).unwrap().out;
    let resp = w.centres[0].handle_exchange(&req).unwrap();
    assert!(!w.dev.exchange_finish(1, &resp).unwrap().out.closed);
    assert_eq!(w.dev.centre_ids(), [1]);
}

// ------------------------------------------------------------------ 6.7: moving to a new device

/// The centres a transfer payload names, with the `t` of each.
fn named(qr: &QrPayload) -> Vec<(u16, [u8; 32])> {
    match &qr.entries {
        QrEntries::Transfer(entries) => entries.iter().map(|e| (e.centre_id, e.t.0)).collect(),
        QrEntries::Seeds(_) => panic!("not a transfer"),
    }
}

#[test]
fn a_transfer_payload_says_what_the_old_device_supports() {
    // 6.7, step 3: "a QR payload that names the centres that have accepted, with the transfer
    // flag set, that `enrol_id`, a zero `introducer_id`, and for each centre its `t` and what
    // the old device's own records support there: a level and its `kex_alts`".
    let mut w = world(2, "transfer-payload");
    // At centre 2 the device adds a network component, and its component there is unchecked:
    // its records then support level 1 with that exchange, whatever the centre claims.
    let enrol_id = w.dev.components(2).unwrap()[0].record.enrol_id.0;
    let _ = w.dev.set_verified(2, &enrol_id, false).unwrap();
    let (e2, s2): ([u8; 16], [u8; 32]) = (w.rng.bytes(), w.rng.bytes());
    let net = Observed { channel: channel::NETWORK, subtype: 0, kex: 1 };
    w.centres[1].issue(e2, s2, net, 1);
    let req = w.dev.add_component_begin(2, e2, s2, net, w.rng.bytes()).unwrap().out;
    let resp = w.centres[1].handle_exchange(&req).unwrap();
    let _ = w.dev.exchange_finish(2, &resp).unwrap();
    assert_eq!((w.dev.supported(1), w.dev.supported(2)), (Ok((2, 0)), Ok((1, 0b10))));

    let transfer: [u8; 16] = w.rng.bytes();
    let (t1, t2): ([u8; 32], [u8; 32]) = (w.rng.bytes(), w.rng.bytes());
    // The entries ascend by centre, in whatever order the centres accepted (12.4).
    for (id, t) in [(2u16, t2), (1, t1)] {
        let req = w.dev.transfer_begin(id, transfer, t, false, NOW).unwrap().out;
        let resp = w.centres[usize::from(id) - 1].handle_exchange(&req).unwrap();
        assert_eq!(w.dev.exchange_finish(id, &resp).unwrap().out.status, 0);
    }
    let qr = w.dev.transfer_payload(transfer, NOW).unwrap();
    let want = QrPayload {
        flags: 1,
        introducer_id: Bytes([0; 16]),
        enrol_id: Bytes(transfer),
        entries: QrEntries::Transfer(vec![QrTransfer { centre_id: 1, t: Bytes(t1), level: 2, kex_alts: 0 }, QrTransfer { centre_id: 2, t: Bytes(t2), level: 1, kex_alts: 0b10 }]),
    };
    assert_eq!(qr, want);
    assert_eq!(QrPayload::from_text(&qr.to_text().unwrap()).unwrap(), want);

    // 12.4: the entries ascend by centre, in whatever order the device came to its centres.
    let mut w = world(2, "transfer-order");
    let mut dev = Device::new();
    for id in [2u16, 1] {
        let _ = enrol(&mut dev, &mut w.centres[usize::from(id) - 1], &mut w.rng, Observed::OPTICAL, 2);
        let req = dev.transfer_begin(id, transfer, if id == 1 { t1 } else { t2 }, false, NOW).unwrap().out;
        let resp = w.centres[usize::from(id) - 1].handle_exchange(&req).unwrap();
        assert_eq!(dev.exchange_finish(id, &resp).unwrap().out.status, 0);
    }
    assert_eq!(named(&dev.transfer_payload(transfer, NOW).unwrap()), [(1, t1), (2, t2)]);

}

#[test]
fn a_transfer_names_at_most_four_centres() {
    // 6.7: "A transfer names at most four centres, as a payload holds (section 12.4). A device
    // with more makes another transfer, under another `enrol_id`." The fifth is refused when
    // it is asked for.
    let mut w = world(7, "transfer-five");
    let (transfer, later): ([u8; 16], [u8; 16]) = (w.rng.bytes(), w.rng.bytes());
    let t: [[u8; 32]; 8] = std::array::from_fn(|_| w.rng.bytes());
    let five = Refused::State("a transfer names at most four centres");
    assert_eq!(TRANSFER_CENTRES, 4);
    let answer = |w: &mut World, id: u16| {
        let req = w.dev.outstanding(id).unwrap().to_vec();
        let resp = w.centres[usize::from(id) - 1].handle_exchange(&req).unwrap();
        w.dev.exchange_finish(id, &resp).unwrap().out.status
    };
    // Another transfer is under way: centre 4 has accepted it, and centre 7 was asked. Neither
    // is named in this one.
    let _ = w.dev.transfer_begin(4, later, t[4], false, NOW).unwrap();
    assert_eq!(answer(&mut w, 4), 0);
    let _ = w.dev.transfer_begin(7, later, t[7], false, NOW).unwrap();
    // Centres 1 and 2 accept. Centres 3 and 5 are asked and have not answered. That is four.
    for id in [1u16, 2] {
        let _ = w.dev.transfer_begin(id, transfer, t[usize::from(id)], false, NOW).unwrap();
        assert_eq!(answer(&mut w, id), 0);
    }
    for id in [3u16, 5] {
        let _ = w.dev.transfer_begin(id, transfer, t[usize::from(id)], false, NOW).unwrap();
    }
    for id in [4u16, 6] {
        refused!(w.dev, w.dev.transfer_begin(id, transfer, t[usize::from(id)], false, NOW), five);
    }
    // One of the four may be asked again: it is no fifth. The centre holds that `enrol_id`,
    // and answers status 4.
    let _ = w.dev.transfer_begin(1, transfer, t[0], false, NOW).unwrap();
    refused!(w.dev, w.dev.transfer_begin(6, transfer, t[6], false, NOW), five);
    assert_eq!(answer(&mut w, 1), 4);
    refused!(w.dev, w.dev.transfer_begin(6, transfer, t[6], false, NOW), five);
    // A centre that refuses is not named, and leaves room for another.
    w.centres[2].unserved = vec![5];
    assert_eq!(answer(&mut w, 3), NOT_SERVED);
    let _ = w.dev.transfer_begin(6, transfer, t[6], false, NOW).unwrap();
    refused!(w.dev, w.dev.transfer_begin(4, transfer, t[4], false, NOW), five);
    assert_eq!((answer(&mut w, 5), answer(&mut w, 6)), (0, 0));
    refused!(w.dev, w.dev.transfer_begin(4, transfer, t[4], false, NOW), five);
    // The payload holds the four.
    let qr = w.dev.transfer_payload(transfer, NOW).unwrap();
    assert_eq!(named(&qr), [(1, t[1]), (2, t[2]), (5, t[5]), (6, t[6])]);
    assert!(qr.encode().is_ok());
    // "A device with more makes another transfer, under another `enrol_id`."
    assert_eq!(answer(&mut w, 7), 0);
    assert_eq!(named(&w.dev.transfer_payload(later, NOW).unwrap()), [(4, t[4]), (7, t[7])]);
    assert_eq!(named(&w.dev.transfer_payload(transfer, NOW).unwrap()).len(), 4);
}

#[test]
fn a_transfer_is_shown_for_ten_minutes_from_its_first_request() {
    // 6.7: "The old device shows the payload for 10 minutes at most, counted from its first
    // request, and then deletes each `t`."
    let mut w = world(3, "transfer-clock");
    let (transfer, other): ([u8; 16], [u8; 16]) = (w.rng.bytes(), w.rng.bytes());
    let t: [[u8; 32]; 5] = std::array::from_fn(|_| w.rng.bytes());
    let (over, none) = (Refused::State("the transfer is over"), Refused::State("no centre has accepted the transfer"));
    assert_eq!(TRANSFER_SHOWN, 600);
    let answer = |w: &mut World, id: u16| {
        let req = w.dev.outstanding(id).unwrap().to_vec();
        let resp = w.centres[usize::from(id) - 1].handle_exchange(&req).unwrap();
        w.dev.exchange_finish(id, &resp).unwrap().out.status
    };
    // The first request is at `NOW`, and the second two minutes later. The time is the first's.
    let _ = w.dev.transfer_begin(1, transfer, t[1], false, NOW).unwrap();
    assert_eq!(answer(&mut w, 1), 0);
    let _ = w.dev.transfer_begin(2, transfer, t[2], false, NOW + 120).unwrap();
    assert_eq!(answer(&mut w, 2), 0);
    for dev in [w.dev.clone(), Device::from_bytes(&w.dev.to_bytes()).unwrap()] {
        assert_eq!(named(&dev.transfer_payload(transfer, NOW).unwrap()), [(1, t[1]), (2, t[2])]);
        assert_eq!(named(&dev.transfer_payload(transfer, NOW + 599).unwrap()).len(), 2);
        assert_eq!(dev.transfer_payload(transfer, NOW + 600).err(), Some(over));
        assert_eq!(dev.transfer_payload(transfer, u64::MAX).err(), Some(over));
        // A clock that was set back shows no payload for longer than the device can tell.
        assert_eq!(named(&dev.transfer_payload(transfer, NOW - 1).unwrap()).len(), 2);
    }
    // Another transfer has its own time. Centre 3 is asked for it five minutes in.
    let _ = w.dev.transfer_begin(3, other, t[3], false, NOW + 300).unwrap();
    assert_eq!(answer(&mut w, 3), 0);
    assert_eq!(named(&w.dev.transfer_payload(other, NOW + 600).unwrap()), [(3, t[3])]);
    assert_eq!(w.dev.transfer_payload(transfer, NOW + 600).err(), Some(over));
    // Until the ten minutes are up nothing is deleted.
    let before = w.dev.to_bytes();
    assert_eq!(w.dev.transfer_expire(NOW + 599).unwrap().out, 0);
    assert_eq!(w.dev.to_bytes(), before);
    // Centre 3 is asked for the first transfer too, and has not answered when its time is up.
    let _ = w.dev.transfer_begin(3, transfer, t[4], false, NOW + 599).unwrap();
    // Then each `t` of that transfer is deleted, and of no other.
    let done = w.dev.transfer_expire(NOW + 600).unwrap();
    assert_eq!(done.out, 2);
    for dev in [w.dev.clone(), Device::from_bytes(&done.state).unwrap()] {
        assert_eq!(dev.transfer_payload(transfer, NOW).err(), Some(none), "the `t` are gone, whatever the time");
        assert_eq!(named(&dev.transfer_payload(other, NOW + 600).unwrap()), [(3, t[3])]);
        assert_eq!(dev.transfer_payload(other, NOW + 900).err(), Some(over));
    }
    // The answer that comes after the end brings no `t` back.
    assert_eq!(answer(&mut w, 3), 0);
    assert_eq!(w.dev.transfer_payload(transfer, NOW).err(), Some(none));
    assert_eq!(named(&w.dev.transfer_payload(other, NOW + 600).unwrap()), [(3, t[3])]);
    assert_eq!(w.dev.transfer_expire(NOW + 899).unwrap().out, 0);
    assert_eq!(w.dev.transfer_expire(NOW + 900).unwrap().out, 1);
    assert_eq!(w.dev.transfer_expire(u64::MAX).unwrap().out, 0);
    assert_eq!(w.dev.transfer_payload(other, NOW + 600).err(), Some(none));

    // A request under an `enrol_id` whose time is up ends that transfer first, and begins
    // another under the same `enrol_id`, with its own ten minutes.
    let mut w = world(2, "transfer-again");
    let _ = w.dev.transfer_begin(1, transfer, t[1], false, NOW).unwrap();
    assert_eq!(answer(&mut w, 1), 0);
    let _ = w.dev.transfer_begin(2, transfer, t[2], false, NOW + 600).unwrap();
    assert_eq!(w.dev.transfer_payload(transfer, NOW + 600).err(), Some(none), "centre 1's `t` was deleted, and centre 2 has not answered");
    assert_eq!(answer(&mut w, 2), 0);
    assert_eq!(named(&w.dev.transfer_payload(transfer, NOW + 1199).unwrap()), [(2, t[2])]);
    assert_eq!(w.dev.transfer_payload(transfer, NOW + 1200).err(), Some(over));
    // A refusal of the request leaves the first transfer as it was: nothing is deleted.
    let mut w = world(1, "transfer-kept");
    let _ = w.dev.transfer_begin(1, transfer, t[1], false, NOW).unwrap();
    assert_eq!(answer(&mut w, 1), 0);
    let _ = w.dev.ping_begin(1).unwrap();
    refused!(w.dev, w.dev.transfer_begin(1, transfer, t[2], false, NOW + 600), Refused::Outstanding);
    assert_eq!(named(&w.dev.transfer_payload(transfer, NOW).unwrap()), [(1, t[1])]);
}

#[test]
fn a_transfer_payload_names_the_centres_that_have_accepted() {
    // 6.7, step 3: "The old device shows a QR payload that names the centres that have
    // accepted". "A centre that has not accepted is left out of the payload. Its account
    // stays with the old device, and another transfer can move it later. With no centre
    // accepted there is no payload."
    let mut w = world(4, "transfer-accepted");
    let transfer: [u8; 16] = w.rng.bytes();
    let (t1, t2, t3): ([u8; 32], [u8; 32], [u8; 32]) = (w.rng.bytes(), w.rng.bytes(), w.rng.bytes());
    let none = Refused::State("no centre has accepted the transfer");
    // Nothing asked yet: no centre has accepted, and there is no payload.
    assert_eq!(w.dev.transfer_payload(transfer, NOW).err(), Some(none));
    // Centre 1 is asked and has not answered: still none.
    let req1 = w.dev.transfer_begin(1, transfer, t1, false, NOW).unwrap().out;
    assert_eq!(w.dev.transfer_payload(transfer, NOW).err(), Some(none));
    // Centre 1 accepts. Centre 2 is asked and has not answered. Centre 3 does not serve
    // transfers. Centre 4 is not asked. The payload names centre 1, and does not wait.
    let resp = w.centres[0].handle_exchange(&req1).unwrap();
    assert_eq!(w.dev.exchange_finish(1, &resp).unwrap().out.status, 0);
    let req2 = w.dev.transfer_begin(2, transfer, t2, false, NOW).unwrap().out;
    w.centres[2].unserved = vec![5];
    let req3 = w.dev.transfer_begin(3, transfer, t3, false, NOW).unwrap().out;
    let resp = w.centres[2].handle_exchange(&req3).unwrap();
    assert_eq!(w.dev.exchange_finish(3, &resp).unwrap().out.status, NOT_SERVED);
    assert_eq!(named(&w.dev.transfer_payload(transfer, NOW).unwrap()), [(1, t1)]);
    // Another transfer's `enrol_id` names nothing here.
    assert_eq!(w.dev.transfer_payload([9; 16], NOW).err(), Some(none));
    // What a centre accepted is stored, with its `t`.
    let back = Device::from_bytes(&w.dev.to_bytes()).unwrap();
    assert_eq!(named(&back.transfer_payload(transfer, NOW).unwrap()), [(1, t1)]);
    // Centre 2 answers, and is named from then on.
    let resp = w.centres[1].handle_exchange(&req2).unwrap();
    assert_eq!(w.dev.exchange_finish(2, &resp).unwrap().out.status, 0);
    assert_eq!(named(&w.dev.transfer_payload(transfer, NOW).unwrap()), [(1, t1), (2, t2)]);

    // 6.7, step 2: "A request that names an `enrol_id` the centre already holds is answered
    // with status 4, and what is held stays." The device keeps what was accepted too: the
    // payload carries the `t` the centre holds, and not the one it refused.
    let other: [u8; 32] = w.rng.bytes();
    let req = w.dev.transfer_begin(1, transfer, other, false, NOW).unwrap().out;
    let resp = w.centres[0].handle_exchange(&req).unwrap();
    let done = w.dev.exchange_finish(1, &resp).unwrap().out;
    assert_eq!((done.as_listed, done.status), (true, 4));
    assert_eq!(named(&w.dev.transfer_payload(transfer, NOW).unwrap()), [(1, t1), (2, t2)]);
    // Status 4 is not status 6: a transfer is still asked of that centre (6.8).
    assert_eq!(w.dev.not_served(1).unwrap(), [0u8; 0]);
    // "Another transfer can move it later": a new `enrol_id` at centre 1 takes the place of
    // the old acceptance there.
    let (later, t4): ([u8; 16], [u8; 32]) = (w.rng.bytes(), w.rng.bytes());
    let req = w.dev.transfer_begin(1, later, t4, false, NOW).unwrap().out;
    let resp = w.centres[0].handle_exchange(&req).unwrap();
    assert_eq!(w.dev.exchange_finish(1, &resp).unwrap().out.status, 0);
    assert_eq!(named(&w.dev.transfer_payload(later, NOW).unwrap()), [(1, t4)]);
    assert_eq!(named(&w.dev.transfer_payload(transfer, NOW).unwrap()), [(2, t2)]);
    // 6.8: nothing more is built on an account that is being retired. It is left out.
    let _ = w.dev.retire_begin(2).unwrap();
    assert_eq!(w.dev.transfer_payload(transfer, NOW).err(), Some(none));
    assert_eq!(named(&w.dev.transfer_payload(later, NOW).unwrap()), [(1, t4)]);

    // A transfer answered by a response that is not as listed was not accepted (6.8).
    let (_, body) = not_as_listed(5).into_iter().next().expect("a body not as listed");
    let mut w = world(1, "transfer-odd");
    let (account_id, n) = w.dev.account(1).unwrap();
    let ck = inspect::chain_key(&w.dev, 1).unwrap();
    let _ = w.dev.transfer_begin(1, transfer, t1, false, NOW).unwrap();
    let done = w.dev.exchange_finish(1, &w.centres[0].seal_response(&account_id, n, &ck, &body)).unwrap().out;
    assert_eq!((done.as_listed, done.status), (false, NOT_AS_LISTED));
    assert_eq!(w.dev.transfer_payload(transfer, NOW).err(), Some(none));
}

#[test]
fn a_new_device_keeps_what_its_source_supported() {
    // 6.7: the whole move. Step 4: the new device "keeps what the payload said its source
    // supported, beside the component's record."
    let mut w = world(1, "transfer");
    let transfer: [u8; 16] = w.rng.bytes();
    let t: [u8; 32] = w.rng.bytes();
    let (old_account, _) = w.dev.account(1).unwrap();
    let req = w.dev.transfer_begin(1, transfer, t, true, NOW).unwrap().out;
    let resp = w.centres[0].handle_exchange(&req).unwrap();
    let done = w.dev.exchange_finish(1, &resp).unwrap().out;
    assert_eq!((done.as_listed, done.status, done.req_type), (true, 0, 5));
    // The centre was asked to close the old account when the new one completes an exchange.
    assert_eq!(w.centres[0].transfers, [(transfer, old_account, true)]);
    let qr = w.dev.transfer_payload(transfer, NOW).unwrap();
    let QrEntries::Transfer(entries) = &qr.entries else { panic!() };
    let entry = &entries[0];

    let mut new = Device::new();
    // 7.5, check 6: a ticket is asked of a centre the manifest held has as active.
    let _ = new.set_operators(w.dev.operators().clone()).unwrap();
    let _ = new.set_operators(w.dev.operators().clone()).unwrap();
    let source = Some((entry.level, entry.kex_alts));
    let req = new.activate_begin_from(1, qr.enrol_id.0, entry.t.0, Observed::TRANSFER, source, w.rng.bytes(), w.rng.bytes()).unwrap().out;
    // The source is stored with the request, and survives a restart before the answer.
    let mut new = Device::from_bytes(&new.to_bytes()).unwrap();
    let resp = w.centres[0].handle_activate(&req).unwrap();
    let got = new.activate_finish(1, &resp).unwrap().out;
    assert_ne!(got.account_id, old_account);
    let comps = new.components(1).unwrap();
    assert_eq!((comps.len(), comps[0].record.channel, comps[0].source), (1, channel::TRANSFER, Some((2, 0))));
    assert_eq!(new.supported(1), Ok((2, 0)));
    // The claim the centre makes for the new account passes 7.3, check 4.
    let bind: [u8; 32] = w.rng.bytes();
    let req = new.ticket_begin(1, w.site.site_id, bind).unwrap().out;
    let resp = w.centres[0].handle_exchange(&req).unwrap();
    let grant = new.exchange_finish(1, &resp).unwrap().out.ticket.unwrap();
    assert!(new.first_contact_begin(&w.site.input(), 2, None, bind, [8; 32], std::slice::from_ref(&grant)).is_ok());
    assert_eq!(w.centres[0].closed, [old_account]);

    // "A new device that is told nothing supports nothing from the transfer."
    let mut w = world(1, "transfer-untold");
    let (transfer, t): ([u8; 16], [u8; 32]) = (w.rng.bytes(), w.rng.bytes());
    let req = w.dev.transfer_begin(1, transfer, t, false, NOW).unwrap().out;
    let resp = w.centres[0].handle_exchange(&req).unwrap();
    let _ = w.dev.exchange_finish(1, &resp).unwrap();
    // This one was asked to keep the old account.
    assert!(matches!(w.centres[0].transfers[..], [(_, _, false)]));
    let mut new = Device::new();
    // 7.5, check 6: a ticket is asked of a centre the manifest held has as active.
    let _ = new.set_operators(w.dev.operators().clone()).unwrap();
    let req = new.activate_begin(1, transfer, t, Observed::TRANSFER, w.rng.bytes(), w.rng.bytes()).unwrap().out;
    let resp = w.centres[0].handle_activate(&req).unwrap();
    let _ = new.activate_finish(1, &resp).unwrap();
    assert_eq!((new.components(1).unwrap()[0].source, new.supported(1)), (None, Ok((0, 0))));
    let bind: [u8; 32] = w.rng.bytes();
    let req = new.ticket_begin(1, w.site.site_id, bind).unwrap().out;
    let resp = w.centres[0].handle_exchange(&req).unwrap();
    let grant = new.exchange_finish(1, &resp).unwrap().out.ticket.unwrap();
    refused!(new, new.first_contact_begin(&w.site.input(), 2, None, bind, [8; 32], &[grant]), Refused::DeviceClaim);
    assert!(w.centres[0].closed.is_empty());
}

#[test]
fn a_source_belongs_to_a_transfer_component_and_is_a_level() {
    let mut dev = Device::new();
    let wrong = Refused::Input("a source for a component that is no transfer");
    refused!(dev, dev.activate_begin_from(1, [1; 16], [2; 32], Observed::OPTICAL, Some((2, 0)), [3; 32], [4; 32]), wrong);
    let net = Observed { channel: channel::NETWORK, subtype: 0, kex: 1 };
    refused!(dev, dev.activate_begin_from(1, [1; 16], [2; 32], net, Some((1, 2)), [3; 32], [4; 32]), wrong);
    // 9.3: a level is 0 to 3.
    refused!(dev, dev.activate_begin_from(1, [1; 16], [2; 32], Observed::TRANSFER, Some((4, 0)), [3; 32], [4; 32]), wrong);
    assert!(dev.activate_begin_from(1, [1; 16], [2; 32], Observed::TRANSFER, Some((3, 0xFFFF)), [3; 32], [4; 32]).is_ok());
}

// ------------------------------------------------------------------ 6.6: adding a component

fn add_refused(lie: &'static str, want: Refused) {
    let mut w = world(1, lie);
    let (enrol_id, seed): ([u8; 16], [u8; 32]) = (w.rng.bytes(), w.rng.bytes());
    let c = &mut w.centres[0];
    c.issue(enrol_id, seed, Observed::OPTICAL, 2);
    c.add_lie = Some(lie);
    let req = w.dev.add_component_begin(1, enrol_id, seed, Observed::OPTICAL, w.rng.bytes()).unwrap().out;
    let resp = c.handle_exchange(&req).unwrap();
    refused!(w.dev, w.dev.exchange_finish(1, &resp), want);
    // 6.6: "The device stores nothing from a response that fails a check, and its state does
    // not change."
    assert_eq!(w.dev.outstanding(1), Some(req.as_slice()));
    assert_eq!(w.dev.components(1).unwrap().len(), 1);
}

#[test]
fn add_response_tag2_is_checked() {
    add_refused("tag", Refused::AddTag);
}

#[test]
fn add_response_record_names_another_enrol_id() {
    add_refused("enrol", Refused::RecordEnrol);
}

#[test]
fn add_response_record_shows_other_observed_values() {
    add_refused("observed", Refused::RecordObserved);
}

#[test]
fn add_response_claims_differ() {
    add_refused("claims", Refused::AddClaims);
}

// ------------------------------------------------------------------ 7.3: ticket responses

/// A world whose one centre lies in its ticket response, and that ticket.
fn lying(name: &str, lie: TicketLie) -> (World, [u8; 32], Vec<TicketGrant>) {
    let mut w = world(1, name);
    w.centres[0].lie = lie;
    let (bind, grants) = w.tickets();
    (w, bind, grants)
}

fn begin(w: &mut World, profile: u8, hybrid: bool, bind: [u8; 32], grants: &[TicketGrant]) -> Result<Write<Vec<u8>>, Refused> {
    let secrets = hybrid.then(|| w.hybrid());
    w.dev.first_contact_begin(&w.site.input(), profile, secrets, bind, [8; 32], grants)
}

#[test]
fn ticket_head_names_another_centre() {
    let (mut w, bind, grants) = lying("t-centre", TicketLie { head_centre: Some(9), ..Default::default() });
    refused!(w.dev, begin(&mut w, 2, true, bind, &grants), Refused::TicketCentre);
}

#[test]
fn ticket_head_names_another_site() {
    let (mut w, bind, grants) = lying("t-site", TicketLie { head_site: Some([9; 16]), ..Default::default() });
    refused!(w.dev, begin(&mut w, 2, true, bind, &grants), Refused::TicketSite);
}

#[test]
fn ticket_made_under_an_older_policy_version() {
    let (mut w, bind, grants) = lying("t-version", TicketLie::default());
    // The centre's version is 1. A device that holds 2 refuses, one that holds 1 or 0 accepts.
    let _ = w.dev.set_policy_table(PolicyTable { version: 2, ..PolicyTable::default() }).unwrap();
    refused!(w.dev, begin(&mut w, 2, true, bind, &grants), Refused::PolicyVersion);
    let _ = w.dev.set_policy_table(PolicyTable { version: 1, ..PolicyTable::default() }).unwrap();
    assert!(begin(&mut w, 2, true, bind, &grants).is_ok());
}

#[test]
fn ticket_life_is_exactly_600_seconds() {
    for life in [0, 599, 601, 86_400] {
        let (mut w, bind, grants) = lying("t-life", TicketLie { life: Some(life), ..Default::default() });
        refused!(w.dev, begin(&mut w, 2, true, bind, &grants), Refused::TicketLife);
    }
    // An `issued_at` so late that adding 600 wraps: refused, and no overflow.
    let (mut w, bind, grants) = lying("t-life-wrap", TicketLie { issued_at: Some(u64::MAX - 10), ..Default::default() });
    refused!(w.dev, begin(&mut w, 2, true, bind, &grants), Refused::TicketLife);
    // 7.3: "It does not compare either time with its own clock": a ticket from long ago passes.
    let (mut w, bind, grants) = lying("t-life-old", TicketLie { issued_at: Some(5), ..Default::default() });
    assert!(begin(&mut w, 2, true, bind, &grants).is_ok());
}

#[test]
fn device_claim_higher_than_the_records_support() {
    // One verified optical component supports level 2 (9.3). The centre says 3.
    let (mut w, bind, grants) = lying("t-claim", TicketLie { device_level: Some(3), ..Default::default() });
    refused!(w.dev, begin(&mut w, 2, true, bind, &grants), Refused::DeviceClaim);
}

#[test]
fn device_claim_on_a_component_whose_introducer_is_not_checked() {
    // 6.3: until the check succeeds, a component counts for nothing in assurance.
    let (mut w, bind, grants) = lying("t-unverified", TicketLie::default());
    let enrol_id = w.dev.components(1).unwrap()[0].record.enrol_id.0;
    let _ = w.dev.set_verified(1, &enrol_id, false).unwrap();
    refused!(w.dev, begin(&mut w, 2, true, bind, &grants), Refused::DeviceClaim);
    let _ = w.dev.set_verified(1, &enrol_id, true).unwrap();
    assert!(begin(&mut w, 2, true, bind, &grants).is_ok());
}

fn comp(ch: u8, introducer: u8, root: u8, verified: bool) -> minicrypt_device::policy::Component {
    let none = ch == channel::NETWORK || ch == channel::TRANSFER;
    minicrypt_device::policy::Component {
        record: ComponentRecord {
            enrol_id: Bytes([ch; 16]),
            channel: ch,
            subtype: u8::from(ch == channel::OPTICAL),
            kex_bit: 255,
            introducer_id: Bytes(if none { [0; 16] } else { [introducer; 16] }),
            root_id: Bytes(if none { [0; 16] } else { [root; 16] }),
            issued_at: NOW,
            activated_on: 1,
        },
        commit: [0; 32],
        verified,
        source: None,
    }
}

#[test]
fn what_the_records_support() {
    use minicrypt_device::policy::supported;
    let level = |c: &[minicrypt_device::policy::Component]| supported(c).0;
    assert_eq!(supported(&[]), (0, 0));
    assert_eq!(level(&[comp(channel::DIRECT, 1, 1, true)]), 3);
    assert_eq!(level(&[comp(channel::DIRECT, 1, 1, false)]), 0);
    assert_eq!(level(&[comp(channel::OPTICAL, 1, 1, true)]), 2);
    assert_eq!(level(&[comp(channel::OPTICAL, 1, 1, false)]), 0);
    assert_eq!(level(&[comp(channel::NETWORK, 0, 0, false)]), 1);
    // 9.3: two optical components from different introducers under different roots.
    assert_eq!(level(&[comp(channel::OPTICAL, 1, 1, true), comp(channel::OPTICAL, 2, 2, true)]), 3);
    assert_eq!(level(&[comp(channel::OPTICAL, 1, 1, true), comp(channel::OPTICAL, 2, 1, true)]), 2, "one root");
    assert_eq!(level(&[comp(channel::OPTICAL, 1, 1, true), comp(channel::OPTICAL, 1, 2, true)]), 2, "one introducer");
    assert_eq!(level(&[comp(channel::OPTICAL, 1, 1, true), comp(channel::OPTICAL, 2, 2, false)]), 2, "one not checked");
    assert_eq!(level(&[comp(channel::NETWORK, 0, 0, false), comp(channel::OPTICAL, 1, 1, true)]), 2);
}

#[test]
fn a_network_component_supports_its_own_key_exchange() {
    // 9.3: "Network: Level 1, and the bit of `kex_alts` for the key exchange it rode on."
    use minicrypt_device::policy::supported;
    let net = |kex: u8| {
        let mut c = comp(channel::NETWORK, 0, 0, false);
        c.record.kex_bit = kex;
        c
    };
    assert_eq!(supported(&[net(1)]), (1, 0b10));
    assert_eq!(supported(&[net(1), net(4)]), (1, 0b1_0010));
    assert_eq!(supported(&[net(15)]), (1, 0x8000));
    // 255 is "no exchange", and names no bit.
    assert_eq!(supported(&[net(255)]), (1, 0));
    // The bits stay beside a higher level: they are what the network components rode on.
    assert_eq!(supported(&[net(2), comp(channel::OPTICAL, 1, 1, true)]), (2, 0b100));
    assert_eq!(supported(&[net(2), comp(channel::DIRECT, 1, 1, true)]), (3, 0b100));
}

#[test]
fn a_transfer_component_supports_what_its_source_said() {
    // 9.3: "Transfer: What the old device said its records supported. Nothing, if it said
    // nothing."
    use minicrypt_device::policy::supported;
    let transfer = |source: Option<(u8, u16)>| {
        let mut c = comp(channel::TRANSFER, 0, 0, true);
        c.source = source;
        c
    };
    assert_eq!(supported(&[transfer(None)]), (0, 0));
    assert_eq!(supported(&[transfer(Some((2, 0)))]), (2, 0));
    assert_eq!(supported(&[transfer(Some((3, 0)))]), (3, 0));
    assert_eq!(supported(&[transfer(Some((1, 0b10)))]), (1, 0b10));
    // What a source said adds to what the device's other records support.
    let mut net = comp(channel::NETWORK, 0, 0, false);
    net.record.kex_bit = 3;
    assert_eq!(supported(&[transfer(Some((1, 0b10))), net]), (1, 0b1010));
    assert_eq!(supported(&[transfer(Some((2, 0))), comp(channel::DIRECT, 1, 1, true)]), (3, 0));
    // A checked optical component adds to what the source supported, and takes nothing away.
    assert_eq!(supported(&[transfer(Some((3, 0))), comp(channel::OPTICAL, 1, 1, true)]), (3, 0));
    assert_eq!(supported(&[transfer(Some((1, 0b10))), comp(channel::OPTICAL, 1, 1, true)]), (2, 0b10));
    // A source is read on a transfer component and on no other.
    let mut optical = comp(channel::OPTICAL, 1, 1, false);
    optical.source = Some((3, 0xFFFF));
    assert_eq!(supported(&[optical]), (0, 0));
}

#[test]
fn a_claim_is_measured_against_the_records() {
    // 9.3: "A device MUST refuse a `device_claim` above the level its records support, and at
    // level 1 one that names a key exchange they do not."
    use minicrypt_device::policy::claim_supported;
    let net = |kex: u8| {
        let mut c = comp(channel::NETWORK, 0, 0, false);
        c.record.kex_bit = kex;
        c
    };
    let at = |level: u8, kex_alts: u16| LegClaim { level, lineages: 0, kex_alts };
    let records = [net(1)];
    assert!(claim_supported(&at(1, 0b10), &records));
    assert!(claim_supported(&at(1, 0), &records), "a claim may say less");
    assert!(claim_supported(&at(0, 0), &records));
    assert!(!claim_supported(&at(2, 0), &records), "above the level");
    assert!(!claim_supported(&at(1, 0b100), &records), "an exchange no record names");
    assert!(!claim_supported(&at(1, 0b110), &records), "one of two");
    // A claim at level 1 is measured so even when the records support more.
    let more = [net(1), comp(channel::OPTICAL, 1, 1, true)];
    assert!(claim_supported(&at(2, 0), &more));
    assert!(!claim_supported(&at(1, 0b100), &more));
}

// ------------------------------------------------------------------ 7.1, 7.5: what the device asks for

#[test]
fn the_callers_own_mistakes_are_refused() {
    let mut w = world(1, "input");
    let (bind, grants) = w.tickets();
    refused!(w.dev, begin(&mut w, 0, true, bind, &grants), Refused::Input("profile"));
    refused!(w.dev, begin(&mut w, 3, true, bind, &grants), Refused::Input("profile"));
    refused!(w.dev, begin(&mut w, 2, true, bind, &[]), Refused::Input("between one and four tickets"));
    // A ticket asked with another `bind`, and one asked for another site.
    refused!(w.dev, begin(&mut w, 2, true, [1; 32], &grants), Refused::Input("a ticket was asked for another site or bind"));
    let other = SiteInput { site_id: [5; 16], ..w.site.input() };
    refused!(w.dev, w.dev.first_contact_begin(&other, 2, None, bind, [8; 32], &grants), Refused::Input("a ticket was asked for another site or bind"));
    // Two tickets from one centre.
    let twice = vec![grants[0].clone(), grants[0].clone()];
    refused!(w.dev, begin(&mut w, 2, true, bind, &twice), Refused::Input("two tickets from one centre"));
    // A ticket from a centre the device is not with.
    let mut stray = grants[0].clone();
    stray.centre_id = 9;
    refused!(w.dev, begin(&mut w, 2, true, bind, &[stray]), Refused::State("no association with that centre"));
}

#[test]
fn more_than_four_tickets() {
    let mut w = world(5, "five");
    let (bind, grants) = w.tickets();
    refused!(w.dev, begin(&mut w, 1, true, bind, &grants), Refused::Input("between one and four tickets"));
    w.site.policy.min_centres = 4;
    assert!(begin(&mut w, 1, true, bind, &grants[..4]).is_ok());
}

#[test]
fn a_profile_weaker_than_the_device_allows() {
    // 4.5, I3. The owner demands profile F, and the caller asks for T.
    let mut w = world(1, "floor");
    let _ = w.dev.set_policy(DevicePolicy { profile_floor: 1, ..DevicePolicy::default() }).unwrap();
    let (bind, grants) = w.tickets();
    refused!(w.dev, begin(&mut w, 2, true, bind, &grants), Refused::ProfileFloor);
    refused!(w.dev, w.dev.set_policy(DevicePolicy { profile_floor: 0, ..DevicePolicy::default() }), Refused::Input("profile"));
    refused!(w.dev, w.dev.set_policy(DevicePolicy { profile_floor: 3, ..DevicePolicy::default() }), Refused::Input("profile"));
}

#[test]
fn too_few_tickets_for_the_policy() {
    // The site asks for two centres under profile F. 7.1: "The device MUST NOT continue with
    // fewer."
    let mut w = world(2, "few-site");
    let (bind, grants) = w.tickets();
    refused!(w.dev, begin(&mut w, 1, true, bind, &grants[..1]), Refused::TicketCount);
    assert!(begin(&mut w, 1, true, bind, &grants).is_ok());

    // 7.1: under F a `min_centres` below 2 is read as 2, whatever either side wrote.
    let mut w = world(2, "few-f");
    w.site.policy.min_centres = 1;
    let (bind, grants) = w.tickets();
    refused!(w.dev, begin(&mut w, 1, true, bind, &grants[..1]), Refused::TicketCount);

    // The device's own `min_centres` counts as the site's does.
    let mut w = world(1, "few-own");
    let _ = w.dev.set_policy(DevicePolicy { min_centres: 2, ..DevicePolicy::default() }).unwrap();
    let (bind, grants) = w.tickets();
    refused!(w.dev, begin(&mut w, 2, true, bind, &grants), Refused::TicketCount);
}

#[test]
fn profile_t_has_exactly_one_ticket() {
    let mut w = world(2, "t-two");
    w.site.policy.min_centres = 1;
    let (bind, grants) = w.tickets();
    refused!(w.dev, begin(&mut w, 2, true, bind, &grants), Refused::TicketCount);
    assert!(begin(&mut w, 2, true, bind, &grants[..1]).is_ok());
}

#[test]
fn assurance_below_the_floor() {
    // The site's leg is level 0 at the one centre, and there is no key exchange to rest on.
    let mut w = world(1, "low-sym");
    w.centres[0].sites.get_mut(&w.site.site_id).unwrap().claim = claim(0);
    let (bind, grants) = w.tickets();
    refused!(w.dev, begin(&mut w, 2, false, bind, &grants), Refused::Assurance);
    // 9.5: with the hybrid exchange trusted, the record is worth level 1, and that is the floor.
    assert!(begin(&mut w, 2, true, bind, &grants).is_ok());

    // The device's own floor: level 2 on both legs does not reach 3.
    let mut w = world(1, "low-own");
    let _ = w.dev.set_policy(DevicePolicy { min_assurance: 3, ..DevicePolicy::default() }).unwrap();
    let (bind, grants) = w.tickets();
    refused!(w.dev, begin(&mut w, 2, true, bind, &grants), Refused::Assurance);

    // The site's floor, as published.
    let mut w = world(1, "low-site");
    w.site.policy.min_assurance = 3;
    let (bind, grants) = w.tickets();
    refused!(w.dev, begin(&mut w, 2, true, bind, &grants), Refused::Assurance);

    // 9.5: an operator counts once, with its best centre. Three centres of two operators, and
    // the second operator's one centre is worth nothing. Under tolerance 1 the second largest
    // value among operators is 0. Among centres it would be 2.
    let mut w = world(3, "low-operator");
    w.site.policy.min_centres = 2;
    w.centres[2].sites.get_mut(&w.site.site_id).unwrap().claim = claim(0);
    let (bind, grants) = w.tickets();
    assert!(begin(&mut w, 1, false, bind, &grants).is_ok(), "three operators");
    let _ = w.dev.first_contact_abandon(&w.site.site_id).unwrap();
    let _ = w.dev.set_operators(Operators::new(&[(1, 7), (2, 7), (3, 8)])).unwrap();
    refused!(w.dev, begin(&mut w, 1, false, bind, &grants), Refused::Assurance);

    // Profile F, tolerance 1: the second largest of two. One centre at level 0 brings it to 0.
    let mut w = world(2, "low-f");
    w.centres[1].sites.get_mut(&w.site.site_id).unwrap().claim = claim(0);
    let (bind, grants) = w.tickets();
    refused!(w.dev, begin(&mut w, 1, false, bind, &grants), Refused::Assurance);
}

fn leg(centre_id: u16, d: LegClaim, s: LegClaim) -> ArLeg {
    ArLeg { centre_id, g: 1, e: 1, e_eff: 1, device_claim: d, site_claim: s }
}

#[test]
fn evaluation_of_a_record() {
    use minicrypt_device::policy::Operators;
    let net = |alts: u16| LegClaim { level: 1, lineages: 0, kex_alts: alts };
    let t = PolicyTable::default(); // trusts bit 1
    // Three centres, each with an operator of its own.
    let ops = Operators::new(&[(1, 11), (2, 12), (3, 13)]);
    assert_eq!((t.eval(&claim(0)), t.eval(&claim(2)), t.eval(&claim(3))), (0, 2, 3));
    // 9.3: level 1 counts only if a trusted exchange carried it.
    assert_eq!((t.eval(&net(0b10)), t.eval(&net(0b100)), t.eval(&net(0))), (1, 0, 0));
    // 5.9: bit 15 is always treated as broken, whatever the table says.
    let all = PolicyTable { trusted_kex: 0xFFFF, ..PolicyTable::default() };
    assert_eq!((all.eval(&net(0x8000)), all.eval(&net(0x4000))), (0, 1));
    // The weaker leg decides, and the (f+1)-th largest operator.
    let legs = [leg(1, claim(3), claim(2)), leg(2, claim(3), claim(3)), leg(3, claim(0), claim(3))];
    assert_eq!(t.level(&legs, NOW, 0, 255, 0, &ops), 3);
    assert_eq!(t.level(&legs, NOW, 0, 255, 1, &ops), 2);
    assert_eq!(t.level(&legs, NOW, 0, 255, 2, &ops), 0);
    assert_eq!(t.level(&legs, NOW, 0, 255, 3, &ops), 0, "fewer than f+1 operators");
    // v_x: a trusted exchange lifts a record to 1, and no higher.
    assert_eq!(t.level(&legs, NOW, 1, 1, 2, &ops), 1);
    assert_eq!(t.level(&legs, NOW, 1, 1, 1, &ops), 2);
    assert_eq!(t.level(&legs, NOW, 0, 1, 2, &ops), 0, "the flag is not set");
    assert_eq!(t.level(&legs, NOW, 1, 2, 2, &ops), 0, "an exchange policy does not trust");
    assert_eq!(all.level(&legs, NOW, 1, 15, 2, &ops), 0, "bit 15");
    // 11.1: "While it is set, no key exchange is trusted: a reader takes the trusted set of
    // such a table as empty, whatever its `kex_trusted` says." 11.3: network components and
    // hybrid inputs count for nothing. What was verified by hand counts as before.
    let broken = PolicyTable { declared_break: true, ..all.clone() };
    assert_eq!((all.trusted(), broken.trusted()), (0x7FFF, 0));
    assert_eq!((broken.eval(&net(0b10)), broken.eval(&net(0x4000)), broken.eval(&claim(2)), broken.eval(&claim(3))), (0, 0, 2, 3));
    assert_eq!((all.level(&legs, NOW, 1, 1, 2, &ops), broken.level(&legs, NOW, 1, 1, 2, &ops)), (1, 0), "a hybrid input under a declared break");
    assert_eq!(broken.level(&legs, NOW, 1, 1, 1, &ops), 2, "the legs count as they did");
    assert_eq!(t.level(&legs, NOW, 1, 255, 2, &ops), 0, "no exchange");
    // 9.5: the leg of a centre that a breach touches counts for zero.
    let b = PolicyTable { breaches: vec![(2, NOW - 10, NOW + 10)], ..PolicyTable::default() };
    assert_eq!(b.level(&legs, NOW, 0, 255, 0, &ops), 2, "centre 2 counts for zero");
    let other = PolicyTable { breaches: vec![(9, NOW - 10, NOW + 10)], ..PolicyTable::default() };
    assert_eq!(other.level(&legs, NOW, 0, 255, 0, &ops), 3, "a breach of another centre");
}

#[test]
fn a_record_is_scored_by_operator() {
    // 9.5: "v_o = the largest v_c among the centres of operator o", and A_centres is "the
    // (f+1)-th largest v_o", or 0 with fewer than f+1 operators.
    use minicrypt_device::policy::Operators;
    let t = PolicyTable::default();
    let legs = [leg(1, claim(3), claim(3)), leg(2, claim(3), claim(3)), leg(3, claim(2), claim(2))];
    // Centres 1 and 2 are one operator's. Its best leg counts once.
    let ops = Operators::new(&[(1, 11), (2, 11), (3, 13)]);
    assert_eq!(t.level(&legs, NOW, 0, 255, 0, &ops), 3);
    assert_eq!(t.level(&legs, NOW, 0, 255, 1, &ops), 2, "the second operator, not the second centre");
    assert_eq!(t.level(&legs, NOW, 0, 255, 2, &ops), 0, "two operators, and f + 1 is three");
    // The best of an operator's centres, wherever it stands in the list.
    let mixed = [leg(1, claim(0), claim(3)), leg(2, claim(3), claim(3)), leg(3, claim(2), claim(2))];
    assert_eq!(t.level(&mixed, NOW, 0, 255, 0, &ops), 3);
    assert_eq!(t.level(&mixed, NOW, 0, 255, 1, &ops), 2);
    let mixed = [leg(1, claim(3), claim(3)), leg(2, claim(0), claim(3)), leg(3, claim(2), claim(2))];
    assert_eq!(t.level(&mixed, NOW, 0, 255, 1, &ops), 2);
    // "A centre the manifest does not name has no operator known, and all such centres are
    // scored as one operator's."
    let none = Operators::default();
    assert_eq!(t.level(&legs, NOW, 0, 255, 0, &none), 3);
    assert_eq!(t.level(&legs, NOW, 0, 255, 1, &none), 0);
    let one = Operators::new(&[(3, 13)]);
    assert_eq!(t.level(&legs, NOW, 0, 255, 1, &one), 2, "the unnamed two are one, and centre 3 another");
    assert_eq!(t.level(&legs, NOW, 0, 255, 2, &one), 0);
    // Counting, for `min_centres` (7.1).
    assert_eq!(ops.contributions([1, 2, 3]), 2);
    assert_eq!(ops.contributions([1, 2]), 1);
    assert_eq!(none.contributions([1, 2, 3]), 1);
    assert_eq!(one.contributions([1, 2, 3]), 2);
    assert_eq!(Operators::new(&[(1, 11), (2, 12), (3, 13)]).contributions([1, 2, 3]), 3);
    assert_eq!(none.contributions([]), 0);
    // A centre named twice keeps its last operator.
    assert_eq!(Operators::new(&[(1, 11), (1, 12)]).of(1), Some(12));
    assert_eq!(none.of(1), None);
}

#[test]
fn the_manifest_held_says_which_centres_are_active() {
    // 12.10: "`status` of a centre is 1 for active and 2 for suspended." 12.1: "A reader
    // treats every value but 1 as not active". The HTTP profile, 7.3, needs it of a device:
    // "A device refuses a link whose `c` is not an active centre of the manifest it holds."
    let held = Operators::with_status(&[(4, 9, 0), (1, 7, 1), (2, 7, 2), (3, 8, 255)]);
    assert_eq!(held.pairs(), [(1, 7), (2, 7), (3, 8), (4, 9)]);
    assert_eq!(held.not_active(), [2, 3, 4]);
    assert_eq!([0u16, 1, 2, 3, 4, 5].map(|c| held.active(c)), [false, true, false, false, false, false]);
    // A centre that is not active has its operator all the same (9.5).
    assert_eq!((held.of(2), held.contributions([1, 2, 3])), (Some(7), 2));
    // From pairs, each centre is active. With no manifest held, none is.
    let pairs = Operators::new(&[(1, 7), (2, 7)]);
    assert!(pairs.active(1) && pairs.active(2) && !pairs.active(3) && pairs.not_active().is_empty());
    assert!(!Operators::default().active(1));
    // A centre named twice keeps its last entry, its status too.
    assert!(Operators::with_status(&[(1, 7, 2), (1, 8, 1)]).active(1));
    let last = Operators::with_status(&[(1, 7, 1), (1, 8, 2)]);
    assert_eq!((last.active(1), last.of(1), last.not_active()), (false, Some(8), &[1u16][..]));

    // From a manifest of layer 5, as the caller verified it (10.3).
    use minicrypt_core::layer5::{Manifest, ManifestCentre};
    let centre = |centre_id, operator_id, status| ManifestCentre { centre_id, operator_id, status, key: Bytes([0; 64]) };
    let manifest = Manifest { version: 2, issued_at: NOW, prev: Bytes([0; 64]), threshold: 1, gov_keys: vec![], quorum: 1, witnesses: vec![], centres: vec![centre(1, 7, 1), centre(2, 7, 2), centre(3, 8, 1)] };
    let from = Operators::from(&manifest);
    assert_eq!((from.pairs(), from.not_active()), (&[(1u16, 7u16), (2, 7), (3, 8)][..], &[2u16][..]));
    assert_eq!(from, Operators::with_status(&[(1, 7, 1), (2, 7, 2), (3, 8, 1)]));

    // The device stores it with the rest, and reads nothing else back.
    let mut w = world(1, "manifest-status");
    let _ = w.dev.set_operators(held.clone()).unwrap();
    let stored = w.dev.to_bytes();
    let back = Device::from_bytes(&stored).unwrap();
    assert_eq!((back.operators(), back.to_bytes()), (&held, stored));
    let _ = w.dev.set_operators(Operators::new(&[(1, 7), (2, 7), (3, 8), (4, 9)])).unwrap();
    assert_ne!(w.dev.to_bytes(), back.to_bytes());
    assert!(Device::from_bytes(&w.dev.to_bytes()).unwrap().operators().active(4));
}

#[test]
fn when_a_breach_touches_a_leg() {
    // 9.5, to the second and to the epoch.
    use minicrypt_device::policy::{renewed, touches, OPEN};
    // "A breach that began more than 1,200 seconds after `established_at` does not touch the leg."
    assert!(touches(NOW + 1_200, OPEN, NOW, 1, 0));
    assert!(!touches(NOW + 1_201, OPEN, NOW, 1, 0));
    assert!(!touches(NOW + 1_201, NOW + 9_000, NOW, 1, 0));
    // "A breach that has not ended touches it", whatever the key.
    assert!(touches(0, OPEN, NOW, 1, u32::MAX));
    assert!(touches(0, OPEN, NOW, 2, u32::MAX));
    // "A breach that has ended touches it unless the site's key at that centre has been
    // renewed since": asked_from = (E_eff - 1) * 3600 for generation 1, and renewed means
    // asked_from > end + 300.
    let end = 500 * 3_600;
    assert!(!renewed(end, 1, 501), "asked_from is end, and not 300 seconds past it");
    assert!(renewed(end, 1, 502));
    assert!(renewed(end - 301, 1, 501));
    assert!(!renewed(end - 300, 1, 501), "exactly 300 seconds is not past");
    // For a later generation, (E_eff - 3) * 3600.
    assert!(!renewed(end, 2, 503));
    assert!(renewed(end, 2, 504));
    assert!(renewed(end - 301, 2, 503));
    assert!(!renewed(end - 300, 2, 503));
    // "A `g` that is not 1 is a later generation, zero included."
    assert!(!renewed(end, 0, 503));
    assert!(renewed(end, 0, 504));
    assert!(!renewed(end, 7, 503));
    // "An `E_eff` of zero is not known", and such a key is never taken as renewed.
    assert!(!renewed(0, 1, 0));
    assert!(!renewed(0, 2, 0));
    // Small epochs do not wrap: (1 - 3) * 3600 is before every time.
    assert!(!renewed(0, 2, 1) && !renewed(0, 2, 3) && !renewed(0, 1, 1));
    assert!(renewed(0, 1, 2) && renewed(0, 2, 4));
    // And the two together.
    assert!(touches(NOW - 9_000, end, NOW, 1, 501));
    assert!(!touches(NOW - 9_000, end, NOW, 1, 502));
    assert!(touches(0, u64::MAX - 1, 0, 1, u32::MAX), "no overflow at the ends");
    assert!(touches(u64::MAX, OPEN, u64::MAX, 1, 1));
    // The table: a breach of the leg's own centre, and of no other.
    let b = PolicyTable { breaches: vec![(2, 0, end)], ..PolicyTable::default() };
    let at = |centre_id: u16, g: u32, e_eff: u32| ArLeg { centre_id, g, e: 1, e_eff, device_claim: claim(2), site_claim: claim(2) };
    assert!(b.touched(&at(2, 1, 501), NOW));
    assert!(!b.touched(&at(2, 1, 502), NOW));
    assert!(!b.touched(&at(1, 1, 501), NOW), "another centre");
    assert!(b.touched(&at(2, 2, 503), NOW) && !b.touched(&at(2, 2, 504), NOW));
}

#[test]
fn the_stricter_of_two_policies() {
    use minicrypt_device::policy::{stricter, Policy, SitePolicy};
    let a = Policy { profile: 2, min_centres: 1, tolerance: 0, min_assurance: 3, max_age_days: 0 };
    let b = Policy { profile: 1, min_centres: 3, tolerance: 1, min_assurance: 1, max_age_days: 30 };
    let want = Policy { profile: 1, min_centres: 3, tolerance: 1, min_assurance: 3, max_age_days: 30 };
    assert_eq!((stricter(a, b), stricter(b, a)), (want, want));
    // 7.1: the smaller of those that are not zero, and zero only if both are.
    let age = |x: u16, y: u16| stricter(Policy { max_age_days: x, ..a }, Policy { max_age_days: y, ..a }).max_age_days;
    assert_eq!((age(0, 0), age(0, 7), age(7, 0), age(7, 30), age(30, 7)), (0, 7, 7, 7, 7));
    // Under F a `min_centres` below 2 is read as 2, and the tolerance is the one for F.
    let d = DevicePolicy { tolerance_f: 2, tolerance_t: 1, ..DevicePolicy::default() };
    assert_eq!((d.under(1).min_centres, d.under(1).tolerance, d.under(2).min_centres, d.under(2).tolerance), (2, 2, 1, 1));
    let s = SitePolicy { min_centres: 3, tolerance_f: 2, tolerance_t: 1, ..SitePolicy::default() };
    assert_eq!((s.under(1).min_centres, s.under(1).tolerance, s.under(2).min_centres, s.under(2).tolerance), (3, 2, 3, 1));
}

#[test]
fn the_effective_policy_is_what_both_ends_record() {
    // The device's policy is the stricter in some settings and the site's in others. The site
    // builds the record from the device's sealed policy and its own, and both must agree.
    let mut w = world(2, "effective");
    w.site.policy.max_age_days = 90;
    w.site.policy.tolerance_f = 0;
    w.site.policy.min_assurance = 2;
    let _ = w.dev.set_policy(DevicePolicy { min_assurance: 1, max_age_days: 30, tolerance_f: 1, ..DevicePolicy::default() }).unwrap();
    let pairing_id = w.pair(true);
    // 12.7: the sealed part carries the device's own policy, and not the effective one.
    let inner = w.site.last_inner.clone().unwrap();
    assert_eq!((inner.profile, inner.min_centres, inner.tolerance, inner.min_assurance, inner.max_age_days), (1, 2, 1, 1, 30));
    let v = w.dev.pairing_view(&w.site.site_id).unwrap();
    assert_eq!((v.policy.profile, v.policy.min_centres, v.policy.tolerance, v.policy.min_assurance, v.policy.max_age_days), (1, 2, 1, 2, 30));
    assert!(w.in_sync(&pairing_id));
    let site = w.site.pairings[&pairing_id].policy;
    assert_eq!((site.profile, site.min_centres, site.tolerance, site.min_assurance, site.max_age), (1, 2, 1, 2, 30));
}

#[test]
fn a_waiting_first_contact_keeps_its_terms() {
    // 7.7: "A device sends a stored request again only under the terms it was built on: the
    // profile, the identity key, and for a new pairing whether it is hybrid. Asked for
    // anything else while one waits, it refuses."
    let mut w = world(2, "fc-terms");
    w.site.policy.min_centres = 1;
    let (bind, grants) = w.tickets();
    let stored = begin(&mut w, 1, true, bind, &grants).unwrap().out;
    let (bind2, grants2) = w.tickets();
    // Another profile. The tickets would do for it: only the terms refuse.
    refused!(w.dev, begin(&mut w, 2, true, bind2, &grants2[..1]), Refused::Terms);
    // Symmetric-only, where the stored request is hybrid.
    refused!(w.dev, begin(&mut w, 1, false, bind2, &grants2), Refused::Terms);
    // Another identity key.
    let mut other = w.site.input();
    other.identity_hash[0] ^= 1;
    let secrets = w.hybrid();
    refused!(w.dev, w.dev.first_contact_begin(&other, 1, Some(secrets), bind2, [9; 32], &grants2), Refused::Terms);
    // The same terms: "The stored request is what the site will answer." It comes back as it
    // was stored, the new tickets and nonce are not used, and nothing stored moves.
    let before = w.dev.to_bytes();
    let secrets = w.hybrid();
    let again = w.dev.first_contact_begin(&w.site.input(), 1, Some(secrets), bind2, [9; 32], &grants2).unwrap().out;
    assert_eq!(again, stored);
    assert_eq!(w.dev.to_bytes(), before);
    assert_eq!(w.dev.contact_request(&w.site.site_id), Some(stored.as_slice()));
    // The site answers the stored request, and the pairing is under the terms it was built on.
    let resp = w.site.first_contact(&again).unwrap();
    let _ = finish(&mut w, &resp).unwrap();
    assert_eq!(w.dev.pairing_view(&w.site.site_id).unwrap().policy.profile, 1);

    // A stored request that is symmetric-only refuses to become hybrid.
    let mut w = world(1, "fc-terms-sym");
    let (bind, grants) = w.tickets();
    let stored = begin(&mut w, 2, false, bind, &grants).unwrap().out;
    refused!(w.dev, begin(&mut w, 2, true, bind, &grants), Refused::Terms);
    assert_eq!(begin(&mut w, 2, false, bind, &grants).unwrap().out, stored);
    // Once the request is given up, other terms are taken.
    let _ = w.dev.first_contact_abandon(&w.site.site_id).unwrap();
    let (bind, grants) = w.tickets();
    assert!(begin(&mut w, 2, true, bind, &grants).is_ok());
}

// ------------------------------------------------------------------ 7.5: the checks before a request is built

#[test]
fn tickets_from_one_operator_are_one_contribution() {
    // 7.5, check 2: "The tickets come from at least `min_centres` distinct operators."
    let mut w = world(2, "one-operator");
    let (bind, grants) = w.tickets();
    assert!(begin(&mut w, 1, true, bind, &grants).is_ok());
    // The same two centres, which the manifest held now gives one operator.
    let mut w = world(2, "one-operator");
    let _ = w.dev.set_operators(Operators::new(&[(1, 7), (2, 7)])).unwrap();
    let (bind, grants) = w.tickets();
    refused!(w.dev, begin(&mut w, 1, true, bind, &grants), Refused::TicketCount);
    // 7.1: "A centre the manifest does not name has no operator known, and all such centres
    // count as one."
    let _ = w.dev.set_operators(Operators::default()).unwrap();
    refused!(w.dev, begin(&mut w, 1, true, bind, &grants), Refused::TicketCount);
    // One named and one not are two contributions, and check 2 passes. Check 6 then refuses
    // the ticket of the centre the manifest does not name.
    let _ = w.dev.set_operators(Operators::new(&[(2, 7)])).unwrap();
    refused!(w.dev, begin(&mut w, 1, true, bind, &grants), Refused::CentreNotInUse);

    // Three centres of two operators do not make three contributions.
    let mut w = world(3, "two-operators");
    let _ = w.dev.set_operators(Operators::new(&[(1, 7), (2, 7), (3, 8)])).unwrap();
    let (bind, grants) = w.tickets();
    refused!(w.dev, begin(&mut w, 1, true, bind, &grants), Refused::TicketCount);
    w.site.policy.min_centres = 2;
    assert!(begin(&mut w, 1, true, bind, &grants).is_ok());
    // The operators are stored with the rest.
    let back = Device::from_bytes(&w.dev.to_bytes()).unwrap();
    assert_eq!(back.operators().pairs(), [(1, 7), (2, 7), (3, 8)]);
}

#[test]
fn a_ticket_that_names_a_later_version_of_the_sites_record() {
    // 7.3, check 5: "`site_state` names no later version of the site's record than the one the
    // device holds. If it does, the device stops".
    let mut w = world(1, "record-version");
    w.centres[0].record_version = 2;
    let (bind, grants) = w.tickets();
    assert_eq!(w.site.input().record_version, 1);
    refused!(w.dev, begin(&mut w, 2, true, bind, &grants), Refused::RecordVersion);
    // The device fetches the record, and holds version 2.
    w.site.record_version = 2;
    assert!(begin(&mut w, 2, true, bind, &grants).is_ok());
    // A centre that is behind the device is no reason to stop.
    let mut w = world(1, "record-version-behind");
    w.site.record_version = 9;
    let (bind, grants) = w.tickets();
    assert!(begin(&mut w, 2, true, bind, &grants).is_ok());
    // A refresh makes the check too.
    let mut w = world(1, "record-version-refresh");
    let _ = w.pair(false);
    w.centres[0].record_version = 2;
    let (bind, grants) = w.tickets();
    refused!(w.dev, w.dev.refresh_begin(&w.site.input(), 2, bind, [8; 32], &grants), Refused::RecordVersion);
}

/// A device whose one association rests on a network component that rode on exchange 1.
fn network_world(name: &str, lie: TicketLie) -> (World, [u8; 32], Vec<TicketGrant>) {
    let mut w = world(1, name);
    w.dev = Device::new();
    let _ = w.dev.set_operators(Operators::new(&[(1, operator(1))])).unwrap();
    w.centres[0] = Centre::new(1);
    let (sc, site_id) = (w.site.centres[&1].sc, w.site.site_id);
    let e = (NOW / 3600) as u32;
    w.centres[0].sites.insert(site_id, SiteKey { sc, g: 1, e, e_eff: e, claim: claim(2) });
    let _ = enrol(&mut w.dev, &mut w.centres[0], &mut w.rng, Observed { channel: channel::NETWORK, subtype: 0, kex: 1 }, 1);
    w.centres[0].lie = lie;
    let (bind, grants) = w.tickets();
    (w, bind, grants)
}

#[test]
fn device_claim_names_a_key_exchange_the_records_do_not() {
    // 7.3, check 4: "At level 1 it names no key exchange that the device's own network
    // components did not ride on."
    let (mut w, bind, grants) = network_world("t-alts", TicketLie::default());
    assert_eq!((w.dev.supported(1), grants[0].response.device_claim.kex_alts), (Ok((1, 0b10)), 0b10));
    assert!(begin(&mut w, 2, true, bind, &grants).is_ok());
    for alts in [0b100u16, 0b110, 0x8000, 0xFFFF] {
        let (mut w, bind, grants) = network_world("t-alts", TicketLie { device_alts: Some(alts), ..Default::default() });
        refused!(w.dev, begin(&mut w, 2, true, bind, &grants), Refused::DeviceClaim);
    }
    // A claim that names none says less than the records support, and is taken.
    let (mut w, bind, grants) = network_world("t-alts", TicketLie { device_alts: Some(0), ..Default::default() });
    assert!(begin(&mut w, 2, true, bind, &grants).is_ok());
    // Above level 1 `kex_alts` is not measured: "`kex_alts` matters at level 1" (9.3).
    let (mut w, bind, grants) = lying("t-alts-2", TicketLie { device_alts: Some(0b100), ..Default::default() });
    assert!(begin(&mut w, 2, true, bind, &grants).is_ok());
    // A level above what a network component supports.
    let (mut w, bind, grants) = network_world("t-alts", TicketLie { device_level: Some(2), ..Default::default() });
    refused!(w.dev, begin(&mut w, 2, true, bind, &grants), Refused::DeviceClaim);
}

/// The epoch of a key that took effect well before the breach these tests end at `NOW - 40_000`.
fn old_epoch() -> u32 {
    ((NOW - 60_000) / 3_600) as u32
}

/// Sets the epoch in which the site's key at centre `id` took effect, at both ends.
fn key_from(w: &mut World, id: u16, e_eff: u32) {
    let site_id = w.site.site_id;
    w.centres[usize::from(id) - 1].sites.get_mut(&site_id).unwrap().e_eff = e_eff;
    w.site.centres.get_mut(&id).unwrap().e_eff = e_eff;
}

#[test]
fn a_ticket_whose_leg_a_breach_touches() {
    // 7.5, check 4: "No breach touches the leg of any ticket (section 9.5)."
    let table = |breaches: Vec<(u16, u64, u64)>| PolicyTable { version: 1, breaches, ..PolicyTable::default() };
    // A breach that has not ended.
    let mut w = world(1, "breach-open");
    let _ = w.dev.set_policy_table(table(vec![(1, NOW - 10, OPEN)])).unwrap();
    let (bind, grants) = w.tickets();
    refused!(w.dev, begin(&mut w, 2, true, bind, &grants), Refused::BreachedLeg);
    // A breach that has ended, and a key that has not been renewed since.
    let mut w = world(1, "breach-ended");
    key_from(&mut w, 1, old_epoch());
    let _ = w.dev.set_policy_table(table(vec![(1, NOW - 50_000, NOW - 40_000)])).unwrap();
    let (bind, grants) = w.tickets();
    refused!(w.dev, begin(&mut w, 2, true, bind, &grants), Refused::BreachedLeg);
    // The same breach, and a key renewed since: the leg is clean.
    let mut w = world(1, "breach-renewed");
    let _ = w.dev.set_policy_table(table(vec![(1, NOW - 50_000, NOW - 40_000)])).unwrap();
    let (bind, grants) = w.tickets();
    assert!(begin(&mut w, 2, true, bind, &grants).is_ok());
    // 9.4: "Zero means not known, and a key whose `E_eff` is not known is never taken as renewed."
    let mut w = world(1, "breach-unknown");
    key_from(&mut w, 1, 0);
    let _ = w.dev.set_policy_table(table(vec![(1, NOW - 50_000, NOW - 40_000)])).unwrap();
    let (bind, grants) = w.tickets();
    refused!(w.dev, begin(&mut w, 2, true, bind, &grants), Refused::BreachedLeg);
    // A breach of a centre that gave no ticket.
    let mut w = world(1, "breach-other");
    let _ = w.dev.set_policy_table(table(vec![(2, NOW - 10, OPEN)])).unwrap();
    let (bind, grants) = w.tickets();
    assert!(begin(&mut w, 2, true, bind, &grants).is_ok());
    // "A breach that began more than 1,200 seconds after `established_at` does not touch the leg."
    let mut w = world(1, "breach-later");
    let _ = w.dev.set_policy_table(table(vec![(1, NOW + 1_201, OPEN)])).unwrap();
    let (bind, grants) = w.tickets();
    assert!(begin(&mut w, 2, true, bind, &grants).is_ok());
    let _ = w.dev.first_contact_abandon(&w.site.site_id).unwrap();
    let _ = w.dev.set_policy_table(table(vec![(1, NOW + 1_200, OPEN)])).unwrap();
    refused!(w.dev, begin(&mut w, 2, true, bind, &grants), Refused::BreachedLeg);
    // One touched leg among several refuses the request: the caller leaves that centre out.
    let mut w = world(3, "breach-one-of-three");
    w.site.policy.min_centres = 2;
    let _ = w.dev.set_policy_table(table(vec![(2, NOW - 10, OPEN)])).unwrap();
    let (bind, grants) = w.tickets();
    refused!(w.dev, begin(&mut w, 1, true, bind, &grants), Refused::BreachedLeg);
    assert_eq!(w.dev.untouched(&grants).iter().map(|g| g.centre_id).collect::<Vec<_>>(), [1, 3]);
    let clean = w.dev.untouched(&grants);
    assert!(begin(&mut w, 1, true, bind, &clean).is_ok());
    // A refresh makes the check too.
    let mut w = world(1, "breach-refresh");
    let _ = w.pair(false);
    let _ = w.dev.set_policy_table(table(vec![(1, NOW - 10, OPEN)])).unwrap();
    let (bind, grants) = w.tickets();
    refused!(w.dev, w.dev.refresh_begin(&w.site.input(), 2, bind, [8; 32], &grants), Refused::BreachedLeg);
}

#[test]
fn leaving_a_centre_out_moves_the_time_of_the_record() {
    // 9.4: `established_at` is the earliest `issued_at` among the tickets. 9.5: a breach that
    // began more than 1,200 seconds after it does not touch a leg. So the ticket that is left
    // out may be the one that kept a later breach out of reach of the rest.
    let mut w = world(3, "breach-moves");
    w.site.policy.min_centres = 1;
    w.centres[1].now = NOW + 100;
    w.centres[2].now = NOW + 100;
    let (bind, grants) = w.tickets();
    let ids = |g: &[TicketGrant]| g.iter().map(|g| g.centre_id).collect::<Vec<_>>();
    // Centre 1's ticket is the earliest. A breach of centre 2 began 1,250 seconds after it.
    let later = (2, NOW + 1_250, OPEN);
    let _ = w.dev.set_policy_table(PolicyTable { version: 1, breaches: vec![later], ..PolicyTable::default() }).unwrap();
    assert_eq!(ids(&w.dev.untouched(&grants)), [1, 2, 3]);
    // A breach touches centre 1 too. Without its ticket the record's time is 100 seconds
    // later, and the breach of centre 2 began 1,150 seconds after that.
    let _ = w.dev.set_policy_table(PolicyTable { version: 1, breaches: vec![(1, NOW - 10, OPEN), later], ..PolicyTable::default() }).unwrap();
    let clean = w.dev.untouched(&grants);
    assert_eq!(ids(&clean), [3]);
    assert!(begin(&mut w, 2, true, bind, &clean).is_ok());
    // Leaving out centre 1 alone would not do.
    let _ = w.dev.first_contact_abandon(&w.site.site_id).unwrap();
    w.site.policy.min_centres = 2;
    refused!(w.dev, begin(&mut w, 1, true, bind, &grants[1..]), Refused::BreachedLeg);
    // Every leg touched: nothing is left.
    let _ = w.dev.set_policy_table(PolicyTable { version: 1, breaches: vec![(1, 0, OPEN), (2, 0, OPEN), (3, 0, OPEN)], ..PolicyTable::default() }).unwrap();
    assert!(w.dev.untouched(&grants).is_empty());
}

#[test]
fn the_checks_before_a_request_is_built_come_in_the_order_of_7_5() {
    // A request that fails all five is refused by the first, and so on down the list.
    let mut w = world(2, "order");
    key_from(&mut w, 1, old_epoch());
    w.centres[0].lie = TicketLie { life: Some(601), ..Default::default() };
    w.site.policy.min_assurance = 3;
    let (bind, grants) = w.tickets();
    let _ = w.dev.set_operators(Operators::new(&[(1, 7), (2, 7)])).unwrap();
    let _ = w.dev.set_policy(DevicePolicy { profile_floor: 1, min_centres: 3, ..DevicePolicy::default() }).unwrap();
    let _ = w.dev.set_policy_table(PolicyTable { version: 1, breaches: vec![(1, NOW - 50_000, NOW - 40_000)], ..PolicyTable::default() }).unwrap();
    // 1: the profile. 2: the operators. 3: a ticket's own checks. 4: a breach. 5: assurance.
    refused!(w.dev, begin(&mut w, 2, true, bind, &grants[..1]), Refused::ProfileFloor);
    refused!(w.dev, begin(&mut w, 1, true, bind, &grants), Refused::TicketCount);
    let _ = w.dev.set_operators(Operators::new(&[(1, 7), (2, 8)])).unwrap();
    let _ = w.dev.set_policy(DevicePolicy { profile_floor: 1, ..DevicePolicy::default() }).unwrap();
    refused!(w.dev, begin(&mut w, 1, true, bind, &grants), Refused::TicketLife);
    w.centres[0].lie = TicketLie::default();
    let (bind, grants) = w.tickets();
    refused!(w.dev, begin(&mut w, 1, true, bind, &grants), Refused::BreachedLeg);
    let _ = w.dev.set_policy_table(PolicyTable { version: 1, ..PolicyTable::default() }).unwrap();
    refused!(w.dev, begin(&mut w, 1, true, bind, &grants), Refused::Assurance);
    w.site.policy.min_assurance = 2;
    assert!(begin(&mut w, 1, true, bind, &grants).is_ok());
}

#[test]
fn a_centre_that_states_another_e_eff_gets_nothing_committed() {
    // 7.5: "The device builds its record before the site replies, from the value the centre
    // stated. The site builds its own from what it noted itself at activation. ... a centre
    // that states another value gets nothing committed."
    let mut w = world(1, "e-eff");
    let e = w.site.centres[&1].e_eff;
    w.centres[0].lie = TicketLie { e_eff: Some(e + 1), ..Default::default() };
    let fc = w.contact(true);
    let resp = w.site.first_contact(&fc).expect("the site cannot see what the centre told the device");
    refused!(w.dev, finish(&mut w, &resp), Refused::Signature);
    assert!(w.dev.pairing_view(&w.site.site_id).is_none());
    // With the value the site noted, the two records are one.
    let mut w = world(1, "e-eff");
    let _ = w.pair(true);
    let history = inspect::history(&w.dev, &w.site.site_id);
    let record = AssuranceRecord::decode(&history[0]).unwrap();
    assert_eq!((record.legs[0].e_eff, record.legs[0].g), (e, 1));
    assert_eq!(history[0], w.site.last_ar);
}

#[test]
fn an_identity_that_differs_from_the_pin() {
    let mut w = world(1, "pin");
    let _ = w.pair(false);
    let (bind, grants) = w.tickets();
    let other = SiteInput { identity_hash: [9; 32], ..w.site.input() };
    // 7.2: a different identity key blocks the pairing until the owner decides,
    refused!(w.dev, w.dev.first_contact_begin(&other, 2, None, bind, [8; 32], &grants), Refused::Pin);
    // and every refresh is verified against the pin.
    refused!(w.dev, w.dev.refresh_begin(&other, 2, bind, [8; 32], &grants), Refused::Pin);
    // Accepting the new key deletes that site's pairings.
    refused!(w.dev, w.dev.remove_pairing(&[5; 16]), Refused::State("no pairing with that site"));
    let _ = w.dev.remove_pairing(&w.site.site_id).unwrap();
    assert!(w.dev.pairing_view(&w.site.site_id).is_none() && w.dev.site_ids().is_empty());
    assert!(w.dev.first_contact_begin(&other, 2, None, bind, [8; 32], &grants).is_ok());
}

// ------------------------------------------------------------------ 7.5: the response

fn forged(hybrid: bool, name: &str) -> (World, Forge) {
    let mut w = world(1, name);
    let fc = w.contact(hybrid);
    let f = w.site.forge(&fc).unwrap();
    (w, f)
}

fn finish(w: &mut World, resp: &[u8]) -> Result<Write<[u8; 16]>, Refused> {
    w.dev.first_contact_finish(&w.site.site_id, resp, &w.site.online_keys())
}

#[test]
fn the_forge_unchanged_is_accepted() {
    // The refusals below are each the one change they make: without a change, it pairs.
    for hybrid in [false, true] {
        let (mut w, f) = forged(hybrid, "forge");
        let pairing_id = finish(&mut w, &f.build()).unwrap().out;
        assert!(w.in_sync(&pairing_id));
    }
}

#[test]
fn a_response_with_no_first_contact_outstanding() {
    let (mut w, f) = forged(false, "fc-none");
    let resp = f.build();
    refused!(w.dev, w.dev.first_contact_finish(&[5; 16], &resp, &w.site.online_keys()), Refused::State("no first contact outstanding"));
    refused!(w.dev, w.dev.first_contact_abandon(&[5; 16]), Refused::State("no first contact outstanding"));
    let _ = finish(&mut w, &resp).unwrap();
    refused!(w.dev, finish(&mut w, &resp), Refused::State("no first contact outstanding"));
}

#[test]
fn a_first_contact_response_that_is_malformed() {
    for hybrid in [false, true] {
        let (mut w, f) = forged(hybrid, "fc-malformed");
        let resp = f.build();
        let mut long = resp.clone();
        long.push(0);
        for bad in [&resp[..0], &resp[..133], &resp[..resp.len() - 1], &long[..]] {
            let before = w.dev.to_bytes();
            assert!(matches!(finish(&mut w, bad), Err(Refused::Malformed(_))));
            assert_eq!(w.dev.to_bytes(), before);
        }
    }
    // 12.1: the device knows whether it asked for a share. A response with a share to a
    // request without one, and the reverse, is malformed.
    let (mut sym, _) = forged(false, "fc-share-a");
    let (mut hyb, f) = forged(true, "fc-share-b");
    let with_share = f.build();
    assert!(matches!(finish(&mut sym, &with_share), Err(Refused::Malformed(_))));
    let mut without = f;
    without.site_share = None;
    assert!(matches!(finish(&mut hyb, &without.build()), Err(Refused::Malformed(_))));
}

#[test]
fn response_names_another_request() {
    // Step 1. Everything else is right: the signature covers the head as sent.
    let (mut w, mut f) = forged(true, "fc-hash");
    f.fc_hash = h(b"another request");
    refused!(w.dev, finish(&mut w, &f.build()), Refused::RequestHash);
}

#[test]
fn response_with_the_all_zero_pairing_id() {
    let (mut w, mut f) = forged(false, "fc-zero");
    let mut ar = AssuranceRecord::decode(&f.signed_ar).unwrap();
    ar.pairing_id = Bytes([0; 16]);
    f.pairing_id = [0; 16];
    f.signed_ar = ar.to_bytes_unchecked();
    f.sealed_ar = f.signed_ar.clone();
    refused!(w.dev, finish(&mut w, &f.build()), Refused::PairingIdZero);
}

#[test]
fn response_under_a_certificate_the_caller_has_not_verified() {
    let (mut w, mut f) = forged(true, "fc-cert");
    let honest = f.build();
    // No key at all.
    refused!(w.dev, w.dev.first_contact_finish(&w.site.site_id, &honest, &[]), Refused::Certificate);
    // The right `cert_id` for another `sig_alg`.
    let other_alg = vec![OnlineKey { sig_alg: 2, ..w.site.online_keys()[0].clone() }];
    refused!(w.dev, w.dev.first_contact_finish(&w.site.site_id, &honest, &other_alg), Refused::Certificate);
    // A response that names a certificate of its own, signed by the key the device trusts.
    f.cert_id = [9; 16];
    refused!(w.dev, finish(&mut w, &f.build()), Refused::Certificate);
}

#[test]
fn signature_is_checked() {
    let (mut w, mut f) = forged(true, "fc-sig");
    f.spoil_signature = true;
    refused!(w.dev, finish(&mut w, &f.build()), Refused::Signature);
    f.spoil_signature = false;
    assert!(finish(&mut w, &f.build()).is_ok());
}

#[test]
fn signature_by_another_key() {
    let (mut w, mut f) = forged(false, "fc-sig-key");
    let (sk, _) = minicrypt_core::pq::sig_keygen(3, &[3; 48]).unwrap();
    f.signing_key = sk.to_vec();
    refused!(w.dev, finish(&mut w, &f.build()), Refused::Signature);
}

#[test]
fn signature_covers_the_head() {
    let (mut w, f) = forged(false, "fc-sig-head");
    let resp = f.build();
    // `pairing_id` and `site_nonce`, changed after signing.
    for at in [6, 21, 22, 53] {
        refused!(w.dev, finish(&mut w, &flip(&resp, at)), Refused::Signature);
    }
    // The other fields of the head have checks that come first.
    refused!(w.dev, finish(&mut w, &flip(&resp, 54)), Refused::RequestHash);
    refused!(w.dev, finish(&mut w, &flip(&resp, 118)), Refused::Certificate);
}

#[test]
fn signature_covers_the_record_the_device_expects() {
    // The site signs a record that differs from the device's in one setting, and seals the
    // same. The device verifies over its own record, so the signature fails.
    let (mut w, mut f) = forged(false, "fc-sig-ar");
    let mut ar = AssuranceRecord::decode(&f.signed_ar).unwrap();
    ar.min_assurance = 0;
    f.signed_ar = ar.encode().unwrap();
    f.sealed_ar = f.signed_ar.clone();
    refused!(w.dev, finish(&mut w, &f.build()), Refused::Signature);
}

#[test]
fn a_site_whose_policy_is_not_the_one_published() {
    // An honest site, and a device that was told another policy: the records differ.
    let mut w = world(1, "fc-policy");
    let fc = w.contact(true);
    w.site.policy.max_age_days = 30;
    let resp = w.site.first_contact(&fc).unwrap();
    refused!(w.dev, finish(&mut w, &resp), Refused::Signature);
}

#[test]
fn signature_comes_before_the_key_exchange() {
    // 7.5, step 3: the site's share is not authenticated until the signature is checked. A
    // share swapped in the network, here for the all-zero point, must not reach X25519.
    let (mut w, f) = forged(true, "fc-order");
    let mut resp = f.build();
    resp[134..166].fill(0);
    refused!(w.dev, finish(&mut w, &resp), Refused::Signature);
    // One bit of the ML-KEM ciphertext, the same.
    refused!(w.dev, finish(&mut w, &flip(&f.build(), 200)), Refused::Signature);
}

#[test]
fn key_exchange_refuses_an_all_zero_output() {
    // 5.6. The site itself sends the all-zero point, under a valid signature.
    let (mut w, mut f) = forged(true, "fc-kex");
    f.site_share.as_mut().unwrap()[..32].fill(0);
    refused!(w.dev, finish(&mut w, &f.build()), Refused::Kex);
}

#[test]
fn sealed_record_that_does_not_open() {
    // A valid signature over the right record, and a sealed part under another key.
    let (mut w, mut f) = forged(true, "fc-open");
    let honest = f.build();
    f.k_0 = [9; 32];
    refused!(w.dev, finish(&mut w, &f.build()), Refused::Open);
    // One bit of the sealed part, which the signature does not cover.
    let at = 134 + SITE_SHARE_LEN + 2;
    refused!(w.dev, finish(&mut w, &flip(&honest, at)), Refused::Open);

    // A site that signs under its key and derives `K_0` from another ML-KEM ciphertext: the
    // device's `y_m` differs, so the sealed part does not open.
    let (mut w, mut f) = forged(true, "fc-open-kem");
    f.site_share.as_mut().unwrap()[100] ^= 1;
    refused!(w.dev, finish(&mut w, &f.build()), Refused::Open);

    // Symmetric-only: `K_0` is `K_c`. Another key does not open.
    let (mut w, mut f) = forged(false, "fc-open-sym");
    f.k_0[0] ^= 1;
    refused!(w.dev, finish(&mut w, &f.build()), Refused::Open);
}

#[test]
fn sealed_record_differs_from_the_one_signed() {
    // Step 5. The signature is over the record the device expects, the sealed part opens, and
    // it holds another record.
    for hybrid in [false, true] {
        let (mut w, mut f) = forged(hybrid, "fc-differs");
        let mut ar = AssuranceRecord::decode(&f.signed_ar).unwrap();
        ar.min_assurance = 0;
        f.sealed_ar = ar.encode().unwrap();
        refused!(w.dev, finish(&mut w, &f.build()), Refused::RecordDiffers);
        // 7.5: "Nothing is stored before step 6." The request stays, and the honest response
        // still pairs.
        f.sealed_ar = f.signed_ar.clone();
        assert!(finish(&mut w, &f.build()).is_ok());
    }
}

// ------------------------------------------------------------------ 8.4: a refresh

#[test]
fn a_refresh_while_another_is_pending() {
    // 8.4: "It MUST NOT start a refresh while another is pending." 7.7: a waiting request keeps
    // its terms. Asked again under the same profile, the device hands back the stored request
    // and starts nothing. Asked under another, it refuses.
    let mut w = world(2, "refresh-twice");
    w.site.policy.min_centres = 1;
    let _ = w.pair(false);
    let stored = w.refresh_begin();
    let (bind, grants) = w.tickets();
    let before = w.dev.to_bytes();
    assert_eq!(w.dev.refresh_begin(&w.site.input(), 1, bind, [8; 32], &grants).unwrap().out, stored);
    assert_eq!(w.dev.to_bytes(), before, "no second refresh is stored");
    assert_eq!(inspect::pending_record(&w.dev, &w.site.site_id).map(|r| r.len()), Some(w.site.last_ar.len()));
    refused!(w.dev, w.dev.refresh_begin(&w.site.input(), 2, bind, [8; 32], &grants[..1]), Refused::Terms);
}

#[test]
fn a_refresh_without_a_pairing() {
    let mut w = world(1, "refresh-none");
    let (bind, grants) = w.tickets();
    refused!(w.dev, w.dev.refresh_begin(&w.site.input(), 2, bind, [8; 32], &grants), Refused::State("no pairing with that site"));
}

#[test]
fn a_refresh_cannot_weaken_the_stored_policy() {
    // 8.4: the policy of a refresh is the stricter of three: the stored one included. The
    // pairing was made with a floor of 2. The owner then lowers the device's floor, and the
    // site its own, and the tickets reach only level 1.
    let mut w = world(1, "refresh-floor");
    w.site.policy.min_assurance = 2;
    let pairing_id = w.pair(false);
    w.site.policy.min_assurance = 1;
    w.centres[0].sites.get_mut(&w.site.site_id).unwrap().claim = LegClaim { level: 1, lineages: 0, kex_alts: 0b10 };
    let (bind, grants) = w.tickets();
    refused!(w.dev, w.dev.refresh_begin(&w.site.input(), 2, bind, [8; 32], &grants), Refused::Assurance);
    assert!(w.in_sync(&pairing_id));
}

#[test]
fn a_refresh_makes_the_ticket_checks_too() {
    let mut w = world(1, "refresh-checks");
    let _ = w.pair(false);
    w.centres[0].lie = TicketLie { life: Some(601), ..Default::default() };
    let (bind, grants) = w.tickets();
    refused!(w.dev, w.dev.refresh_begin(&w.site.input(), 2, bind, [8; 32], &grants), Refused::TicketLife);
}

// ------------------------------------------------------------------ 8.2: sessions

#[test]
fn a_session_without_a_pairing_or_a_candidate() {
    let mut w = world(1, "sess-none");
    assert_eq!(w.dev.session_open(&w.site.site_id, Which::Current, [1; 32]).err(), Some(Refused::State("no pairing with that site")));
    assert_eq!(w.dev.candidates(&w.site.site_id).err(), Some(Refused::State("no pairing with that site")));
    let _ = w.pair(false);
    assert_eq!(w.dev.session_open(&w.site.site_id, Which::Pending, [1; 32]).err(), Some(Refused::State("no such candidate")));
    // 8.5: stable, the device tries two keys. With a refresh pending, three.
    let two = w.dev.candidates(&w.site.site_id).unwrap();
    assert_eq!(two.iter().map(|c| c.which).collect::<Vec<_>>(), vec![Which::Current, Which::Next]);
    let _ = w.refresh_begin();
    let three = w.dev.candidates(&w.site.site_id).unwrap();
    assert_eq!(three.iter().map(|c| c.which).collect::<Vec<_>>(), vec![Which::Current, Which::Next, Which::Pending]);
    assert_eq!(three[..2], two[..]);
    assert_eq!(three[0].sid, kdf::sid(&inspect::pair_key(&w.dev, &w.site.site_id).unwrap()));
    assert_eq!(three[2].sid, kdf::sid(&inspect::pending_key(&w.dev, &w.site.site_id).unwrap()));
}

#[test]
fn session_accept_tag_is_checked() {
    let mut w = world(1, "accept");
    let _ = w.pair(false);
    let (msg, attempt) = w.dev.session_open(&w.site.site_id, Which::Current, w.rng.bytes()).unwrap();
    let reply = w.site.handle_open(&msg).unwrap();
    assert!(matches!(w.dev.session_accept(&attempt, &reply[..reply.len() - 1]), Err(Refused::Malformed(_))));
    assert!(matches!(w.dev.session_accept(&attempt, &msg), Err(Refused::Malformed(_))));
    // The tag, and the nonce it covers.
    for at in [6, 37, 38, reply.len() - 1] {
        refused!(w.dev, w.dev.session_accept(&attempt, &flip(&reply, at)), Refused::AcceptTag);
    }
    // 8.2: the tag covers the device's new nonce. An accept for another open proves nothing.
    let (other, _) = w.dev.session_open(&w.site.site_id, Which::Current, w.rng.bytes()).unwrap();
    let stale = w.site.handle_open(&other).unwrap();
    refused!(w.dev, w.dev.session_accept(&attempt, &stale), Refused::AcceptTag);
    assert!(w.dev.session_accept(&attempt, &reply).is_ok());
}

#[test]
fn an_accept_under_a_key_the_site_does_not_hold() {
    // A site, or anyone, that answers a `sid` without the key behind it.
    let mut w = world(1, "accept-key");
    let pairing_id = w.pair(false);
    let (msg, attempt) = w.dev.session_open(&w.site.site_id, Which::Next, w.rng.bytes()).unwrap();
    let keys = kdf::session(&msg, &[4; 32], &pairing_id, &[9; 32]).unwrap();
    let forged = SessionAccept { site_nonce: Bytes([4; 32]), tag: Bytes(kdf::accept_tag(&keys.k_acc, &msg, &[4; 32])) }.encode().unwrap();
    refused!(w.dev, w.dev.session_accept(&attempt, &forged), Refused::AcceptTag);
    assert_eq!(w.dev.pairing_view(&w.site.site_id).unwrap().generation, 0, "nothing adopted");
}

#[test]
fn a_late_accept_adopts_nothing() {
    // An open under the next key is answered late, after the device has moved on by another
    // session. The key it was built on is now the current one: there is nothing to adopt.
    let mut w = world(1, "accept-late");
    let pairing_id = w.pair(false);
    let mut s = w.open().unwrap();
    let rec = w.dev.advance_record(&mut s).unwrap();
    let state = w.site.handle_record(&rec).unwrap();
    let (msg, attempt) = w.dev.session_open(&w.site.site_id, Which::Next, w.rng.bytes()).unwrap();
    let reply = w.site.handle_open(&msg).unwrap();
    let _ = w.dev.record_open(&mut s, &state).unwrap(); // generation 1
    let before = w.dev.to_bytes();
    let _late = w.dev.session_accept(&attempt, &reply).unwrap();
    assert_eq!(w.dev.to_bytes(), before);
    assert_eq!(w.dev.pairing_view(&w.site.site_id).unwrap().generation, 1);
    assert!(w.in_sync(&pairing_id));
}

struct Sess {
    w: World,
    s: minicrypt_device::Session,
    pairing_id: [u8; 16],
}

fn session(name: &str) -> Sess {
    let mut w = world(1, name);
    let pairing_id = w.pair(false);
    let s = w.open().unwrap();
    Sess { w, s, pairing_id }
}

#[test]
fn a_record_that_is_malformed() {
    let mut x = session("rec-malformed");
    let rec = x.w.site.seal_record(&x.s.sess_id(), &RecordContent::Data(Blob(b"hi".to_vec())));
    for bad in [&rec[..0], &rec[..29], &rec[..rec.len() - 1]] {
        let before = x.w.dev.to_bytes();
        assert!(matches!(x.w.dev.record_open(&mut x.s, bad), Err(Refused::Malformed(_))));
        assert_eq!(x.w.dev.to_bytes(), before);
    }
    assert_eq!(inspect::session::seqs(&x.s), (0, 0));
    assert_eq!(x.w.dev.record_open(&mut x.s, &rec).unwrap().out, Received::Data(b"hi".to_vec()));
}

#[test]
fn a_record_of_another_session() {
    let mut x = session("rec-session");
    let other = x.w.open().unwrap();
    let rec = x.w.site.seal_record(&other.sess_id(), &RecordContent::Data(Blob(b"hi".to_vec())));
    refused!(x.w.dev, x.w.dev.record_open(&mut x.s, &rec), Refused::SessionId);
    assert_eq!(inspect::session::seqs(&x.s), (0, 0));
}

#[test]
fn a_record_out_of_sequence() {
    let mut x = session("rec-seq");
    let sess_id = x.s.sess_id();
    let first = x.w.site.seal_record(&sess_id, &RecordContent::Data(Blob(b"one".to_vec())));
    let second = x.w.site.seal_record(&sess_id, &RecordContent::Data(Blob(b"two".to_vec())));
    // 8.2: "A receiver MUST refuse any record that is not the next in sequence." Ahead,
    refused!(x.w.dev, x.w.dev.record_open(&mut x.s, &second), Refused::Sequence);
    assert_eq!(x.w.dev.record_open(&mut x.s, &first).unwrap().out, Received::Data(b"one".to_vec()));
    // and a replay.
    refused!(x.w.dev, x.w.dev.record_open(&mut x.s, &first), Refused::Sequence);
    assert_eq!(x.w.dev.record_open(&mut x.s, &second).unwrap().out, Received::Data(b"two".to_vec()));
    assert_eq!(inspect::session::seqs(&x.s), (0, 2));
}

#[test]
fn a_record_that_does_not_open() {
    let mut x = session("rec-open");
    let rec = x.w.site.seal_record(&x.s.sess_id(), &RecordContent::Data(Blob(b"hi".to_vec())));
    refused!(x.w.dev, x.w.dev.record_open(&mut x.s, &flip(&rec, rec.len() - 1)), Refused::Open);
    refused!(x.w.dev, x.w.dev.record_open(&mut x.s, &flip(&rec, 32)), Refused::Open);
    // The device's own record, turned around: the right session and sequence, and the key of
    // the other direction.
    let mine = x.s.data_record(b"hi").unwrap();
    refused!(x.w.dev, x.w.dev.record_open(&mut x.s, &mine), Refused::Open);
    // A record that did not open did not move the sequence.
    assert_eq!(inspect::session::seqs(&x.s), (1, 0));
    assert!(x.w.dev.record_open(&mut x.s, &rec).is_ok());
}

#[test]
fn a_record_of_a_type_a_site_does_not_send() {
    let mut x = session("rec-type");
    let sess_id = x.s.sess_id();
    let rec = x.w.site.seal_record(&sess_id, &RecordContent::Advance { base: 0 });
    refused!(x.w.dev, x.w.dev.record_open(&mut x.s, &rec), Refused::RecordType);
    // A refresh record from the site, carrying the device's own request back.
    let fc = FirstContact::decode(&x.w.refresh_begin()).unwrap();
    let rec = x.w.site.seal_record(&sess_id, &RecordContent::Refresh(Box::new(fc)));
    refused!(x.w.dev, x.w.dev.record_open(&mut x.s, &rec), Refused::RecordType);
    // Each was the site's record, so the sequence moved, and the session goes on.
    assert_eq!(inspect::session::seqs(&x.s), (0, 2));
    let rec = x.w.site.seal_record(&sess_id, &RecordContent::Close);
    assert_eq!(x.w.dev.record_open(&mut x.s, &rec).unwrap().out, Received::Close);
}

#[test]
fn a_record_whose_content_is_malformed() {
    let mut x = session("rec-content");
    let sess_id = x.s.sess_id();
    // An authentic record of a type 12.8 does not have. Sealed by hand, as the site would.
    let (k_s2d, seq) = (x.w.site.sessions[&sess_id].tx, x.w.site.sessions[&sess_id].tseq);
    let mut rec = Record { sess_id: Bytes(sess_id), seq, sealed: Blob(vec![]) };
    rec.sealed = Blob(seal(&k_s2d, &kdf::record_nonce(seq), &rec.head(), &[9, 1, 2, 3]));
    let before = x.w.dev.to_bytes();
    assert!(matches!(x.w.dev.record_open(&mut x.s, &rec.encode().unwrap()), Err(Refused::Malformed(_))));
    assert_eq!(x.w.dev.to_bytes(), before);
}

#[test]
fn a_state_record_moves_the_device_only_to_a_key_it_can_derive() {
    let mut x = session("state");
    let (site_id, sess_id) = (x.w.site.site_id, x.s.sess_id());
    let c = x.w.dev.candidates(&site_id).unwrap();
    let (current, next) = (c[0].sid, c[1].sid);
    let pk = inspect::pair_key(&x.w.dev, &site_id);
    let send = |x: &mut Sess, generation: u64, sid: [u8; 16]| {
        let rec = x.w.site.seal_record(&sess_id, &RecordContent::State { generation, sid: Bytes(sid) });
        x.w.dev.record_open(&mut x.s, &rec).unwrap().out
    };
    // 8.5: generation i changes nothing, whatever `sid` it names.
    assert_eq!(send(&mut x, 0, current), Received::State { generation: 0, adopted: None });
    assert_eq!(send(&mut x, 0, next), Received::State { generation: 0, adopted: None });
    // Generation i+1 with a `sid` the device cannot derive, or with the current key's.
    assert_eq!(send(&mut x, 1, [9; 16]), Received::State { generation: 1, adopted: None });
    assert_eq!(send(&mut x, 1, current), Received::State { generation: 1, adopted: None });
    // A generation further on, with the next key's `sid`.
    assert_eq!(send(&mut x, 2, next), Received::State { generation: 2, adopted: None });
    assert_eq!(send(&mut x, u64::MAX, next), Received::State { generation: u64::MAX, adopted: None });
    // The records were the site's, so the pairing is active. Nothing else moved.
    let v = x.w.dev.pairing_view(&site_id).unwrap();
    assert_eq!((v.active, v.generation), (true, 0));
    assert_eq!(inspect::pair_key(&x.w.dev, &site_id), pk);
    // And the right one moves it.
    assert_eq!(send(&mut x, 1, next), Received::State { generation: 1, adopted: Some(Which::Next) });
    assert_eq!(x.w.dev.pairing_view(&site_id).unwrap().generation, 1);
    assert_eq!(kdf::sid(&inspect::pair_key(&x.w.dev, &site_id).unwrap()), next);
}

#[test]
fn a_session_sends_no_more_than_its_limit() {
    let mut x = session("spent");
    // 5.4: 2^24 records per direction. The last sequence number is 2^24 - 1.
    inspect::session::set_tx_seq(&mut x.s, (1 << 24) - 1);
    assert!(x.s.data_record(b"last").is_ok());
    assert_eq!(x.s.data_record(b"one more").unwrap_err(), Refused::SessionSpent);
    assert_eq!(x.s.close_record().unwrap_err(), Refused::SessionSpent);
    assert_eq!(x.w.dev.advance_record(&mut x.s).unwrap_err(), Refused::SessionSpent);
    assert_eq!(inspect::session::seqs(&x.s).0, 1 << 24);
}

#[test]
fn a_session_whose_pairing_is_gone() {
    let mut x = session("gone");
    let _ = x.w.refresh_begin();
    let rec = x.w.site.seal_record(&x.s.sess_id(), &RecordContent::State { generation: 1, sid: Bytes(x.w.dev.candidates(&x.w.site.site_id).unwrap()[1].sid) });
    let _ = x.w.dev.remove_pairing(&x.w.site.site_id).unwrap();
    assert_eq!(x.w.dev.advance_record(&mut x.s).unwrap_err(), Refused::State("no pairing with that site"));
    assert_eq!(x.w.dev.refresh_record(&mut x.s).unwrap_err(), Refused::State("no pairing with that site"));
    // The session still reads records, and a state record brings no pairing back.
    assert_eq!(x.w.dev.record_open(&mut x.s, &rec).unwrap().out, Received::State { generation: 1, adopted: None });
    assert!(x.w.dev.pairing_view(&x.w.site.site_id).is_none());

    // The owner pairs again. The old session is for the old pairing, and moves nothing of
    // the new one.
    let new_id = x.w.pair(false);
    assert_ne!(new_id, x.pairing_id);
    assert_eq!(x.w.dev.advance_record(&mut x.s).unwrap_err(), Refused::State("the session is for a pairing that is gone"));
    assert_eq!(x.w.dev.refresh_record(&mut x.s).unwrap_err(), Refused::State("the session is for a pairing that is gone"));
    let sid = x.w.dev.candidates(&x.w.site.site_id).unwrap()[1].sid;
    let rec = x.w.site.seal_record(&x.s.sess_id(), &RecordContent::State { generation: 1, sid: Bytes(sid) });
    assert_eq!(x.w.dev.record_open(&mut x.s, &rec).unwrap().out, Received::State { generation: 1, adopted: None });
    let v = x.w.dev.pairing_view(&x.w.site.site_id).unwrap();
    assert_eq!((v.generation, v.active), (0, false));
}

#[test]
fn a_refresh_record_without_a_refresh() {
    let mut x = session("no-refresh");
    assert_eq!(x.w.dev.refresh_record(&mut x.s).unwrap_err(), Refused::State("no refresh is pending"));
    assert_eq!(inspect::session::seqs(&x.s), (0, 0), "nothing was sealed");
}

// ------------------------------------------------------------------ the stored state

/// A state with something of every kind in it.
fn full() -> Vec<u8> {
    let mut w = world(2, "full");
    let _ = w.pair(true);
    let _ = w.refresh_begin();
    let _ = w.dev.ping_begin(1).unwrap();
    // 6.6: the account at centre 2 was in doubt and a new enrolment replaced it. The old one
    // is still to be closed.
    assert!(inspect::put_account_in_doubt(&mut w.dev, 2));
    let _ = enrol(&mut w.dev, &mut w.centres[1], &mut w.rng, Observed::OPTICAL, 2);
    let req = w.dev.ping_begin(2).unwrap().out;
    let resp = w.centres[1].handle_exchange(&req).unwrap();
    let _ = w.dev.exchange_finish(2, &resp).unwrap();
    let (enrol_id, seed): ([u8; 16], [u8; 32]) = (w.rng.bytes(), w.rng.bytes());
    let _ = w.dev.add_component_begin(2, enrol_id, seed, Observed::OPTICAL, w.rng.bytes()).unwrap();
    let _ = w.dev.activate_begin(7, [1; 16], [2; 32], Observed::TRANSFER, [3; 32], [4; 32]).unwrap();
    // A second site, with a first contact outstanding.
    let mut other = Site::new("other.example");
    for c in &mut w.centres {
        let sc: [u8; 32] = w.rng.bytes();
        c.sites.insert(other.site_id, SiteKey { sc, g: 1, e: 1, e_eff: 1, claim: claim(2) });
        other.centres.insert(c.id, SiteKey { sc, g: 1, e: 1, e_eff: 1, claim: claim(2) });
    }
    let bind: [u8; 32] = w.rng.bytes();
    let _ = w.dev.exchange_finish(1, &{
        let r = w.dev.outstanding(1).unwrap().to_vec();
        w.centres[0].handle_exchange(&r).unwrap()
    });
    let req = w.dev.ticket_begin(1, other.site_id, bind).unwrap().out;
    let resp = w.centres[0].handle_exchange(&req).unwrap();
    let grant = w.dev.exchange_finish(1, &resp).unwrap().out.ticket.unwrap();
    let secrets = w.hybrid();
    let _ = w.dev.first_contact_begin(&other.input(), 2, Some(secrets), bind, w.rng.bytes(), &[grant]).unwrap();
    // 6.7: a transfer that centre 1 has accepted.
    let req = w.dev.transfer_begin(1, [5; 16], [6; 32], false, NOW).unwrap().out;
    let resp = w.centres[0].handle_exchange(&req).unwrap();
    let _ = w.dev.exchange_finish(1, &resp).unwrap();
    let _ = w.dev.ping_begin(1).unwrap();
    let _ = w.dev.set_policy_table(PolicyTable { version: 3, trusted_kex: 6, declared_break: true, breaches: vec![(1, 5, 9)] }).unwrap();
    // The manifest held names four centres, and has two of them as not active.
    let _ = w.dev.set_operators(Operators::with_status(&[(1, 7, 1), (2, 8, 2), (3, 9, 0), (7, 9, 1)])).unwrap();
    w.dev.to_bytes()
}

#[test]
fn stored_state_that_is_not_a_state() {
    let good = full();
    let d = Device::from_bytes(&good).unwrap();
    assert_eq!(d.to_bytes(), good);
    assert_eq!((d.centre_ids(), d.activating(), d.site_ids().len(), d.contacting().len()), (vec![1, 2], vec![7], 1, 1));
    assert_eq!(Device::from_bytes(b"").err(), Some(Refused::Stored("truncated")));
    assert_eq!(Device::from_bytes(&flip(&good, 0)).err(), Some(Refused::Stored("not a device state")));
    // Version 1 was the state of Draft 0.7, which is not read. Versions 2 and 3 did not say
    // which `t` a centre accepted in a transfer, nor that an account is in doubt. Version 4
    // did not keep the revocation secret, the accounts to close or the time of a transfer.
    // Version 5 did not say which centres of the manifest held are active. Version 6 did not
    // say whether the policy table held declares a break.
    assert!(d.revoke_requests().len() == 1 && d.transfer_payload([5; 16], NOW).is_ok());
    assert_eq!(d.operators().not_active(), [2, 3]);
    for other in [0u8, 1, 2, 3, 4, 5, 6, 8] {
        let mut v = good.clone();
        v[4] = other;
        assert_eq!(Device::from_bytes(&v).err(), Some(Refused::Stored("version")));
    }
    let mut long = good.clone();
    long.push(0);
    assert!(matches!(Device::from_bytes(&long), Err(Refused::Stored(_))), "bytes after the end");
    // Every cut refuses: nothing in the encoding is optional at the end.
    for cut in 0..good.len() {
        assert!(matches!(Device::from_bytes(&good[..cut]), Err(Refused::Stored(_))), "cut at {cut}");
    }
}

#[test]
fn stored_state_with_any_one_byte_changed_never_panics() {
    let good = full();
    let mut read_back = 0;
    for at in 0..good.len() {
        for mask in [0x01u8, 0x80, 0xFF] {
            let mut b = good.clone();
            b[at] ^= mask;
            match Device::from_bytes(&b) {
                // What reads back is a state: it writes out as the bytes it was read from.
                Ok(d) => {
                    assert_eq!(d.to_bytes(), b, "at {at}");
                    read_back += 1;
                }
                Err(e) => assert!(matches!(e, Refused::Stored(_)), "at {at}: {e:?}"),
            }
        }
    }
    assert!(read_back > 0);
}

#[test]
fn a_state_that_reads_back_changed_is_used_without_a_panic() {
    // Stored bytes are input. A state with one byte changed that still reads is driven
    // through every operation that takes a message, with messages that are honest for the
    // unchanged state. Every result is an answer or a refusal.
    let mut w = world(1, "driven");
    let pairing_id = w.pair(true);
    let mut s = w.open().unwrap();
    w.advance(&mut s);
    let _ = w.refresh_begin();
    let ping = w.dev.ping_begin(1).unwrap().out;
    let pong = w.centres[0].handle_exchange(&ping).unwrap();
    let (open, _attempt) = w.dev.session_open(&w.site.site_id, Which::Current, [1; 32]).unwrap();
    let accept = w.site.handle_open(&open).unwrap();
    let good = w.dev.to_bytes();
    let _ = pairing_id;
    let mut driven = 0;
    for at in 5..good.len() {
        let mut b = good.clone();
        b[at] ^= 0x01;
        let Ok(mut d) = Device::from_bytes(&b) else { continue };
        driven += 1;
        let _ = d.exchange_finish(1, &pong);
        let _ = d.ping_begin(1);
        let _ = d.candidates(&w.site.site_id);
        let _ = d.assurance(&w.site.site_id, NOW);
        for which in [Which::Current, Which::Next, Which::Pending] {
            if let Ok((_, attempt)) = d.session_open(&w.site.site_id, which, [1; 32]) {
                if let Ok(x) = d.session_accept(&attempt, &accept) {
                    let mut s = x.out;
                    let _ = d.advance_record(&mut s);
                    let _ = d.refresh_record(&mut s);
                }
            }
        }
        let _ = d.refresh_begin(&w.site.input(), 2, [0; 32], [0; 32], &[]);
    }
    assert!(driven > 100, "{driven}");
}

// ------------------------------------------------------------------ no input panics

#[test]
fn no_handler_panics_on_bytes_from_the_network() {
    // Every handler that takes a message is given every honest message of a whole run, cut at
    // every length and with bytes changed. Each call returns, and a refusal changes nothing.
    let mut w = world(1, "noise");
    let mut msgs: Vec<Vec<u8>> = Vec::new();
    let (mut c2, mut act) = (Centre::new(2), Device::new());
    c2.issue([1; 16], [2; 32], Observed::OPTICAL, 2);
    let areq = act.activate_begin(2, [1; 16], [2; 32], Observed::OPTICAL, [3; 32], [4; 32]).unwrap().out;
    msgs.push(c2.handle_activate(&areq).unwrap());
    msgs.push(areq);

    let fc = w.contact(true);
    let resp = w.site.first_contact(&fc).unwrap();
    msgs.push(fc);
    let mut paired = w.dev.clone();
    let _ = paired.first_contact_finish(&w.site.site_id, &resp, &w.site.online_keys()).unwrap();
    msgs.push(resp);
    let ping = paired.ping_begin(1).unwrap().out;
    msgs.push(w.centres[0].handle_exchange(&ping).unwrap());
    msgs.push(ping);
    let (open, attempt) = paired.session_open(&w.site.site_id, Which::Current, [1; 32]).unwrap();
    let accept = w.site.handle_open(&open).unwrap();
    msgs.push(open);
    let mut s = paired.session_accept(&attempt, &accept).unwrap().out;
    msgs.push(accept);
    let adv = paired.advance_record(&mut s).unwrap();
    msgs.push(w.site.handle_record(&adv).unwrap());
    msgs.push(adv);

    let mut rng = Rng::new("noise bytes");
    let mut inputs: Vec<Vec<u8>> = Vec::new();
    for m in &msgs {
        // Every cut of the short ones, and cuts around every boundary of the long ones.
        let cuts: Vec<usize> = if m.len() <= 400 { (0..=m.len()).collect() } else { (0..200).chain(m.len() - 200..=m.len()).collect() };
        for cut in cuts {
            inputs.push(m[..cut].to_vec());
        }
        for _ in 0..300 {
            let mut b = m.clone();
            let at = u32::from_be_bytes(rng.bytes::<4>()) as usize % b.len();
            b[at] ^= rng.bytes::<1>()[0] | 1;
            inputs.push(b);
        }
        let mut long = m.clone();
        long.extend_from_slice(&[0; 3]);
        inputs.push(long);
    }
    for _ in 0..200 {
        let n = u32::from_be_bytes(rng.bytes::<4>()) as usize % 300;
        inputs.push((0..n).map(|_| rng.bytes::<1>()[0]).collect());
    }

    let keys = w.site.online_keys();
    let (mut calls, mut refusals) = (0u32, 0u32);
    for input in &inputs {
        // Each handler starts from the state that waits for its message.
        let mut d = act.clone();
        let before = d.to_bytes();
        calls += 1;
        if d.activate_finish(2, input).is_err() {
            refusals += 1;
            assert_eq!(d.to_bytes(), before);
        }
        let mut d = w.dev.clone();
        let before = d.to_bytes();
        calls += 1;
        if d.first_contact_finish(&w.site.site_id, input, &keys).is_err() {
            refusals += 1;
            assert_eq!(d.to_bytes(), before);
        }
        let before = paired.to_bytes();
        let mut d = paired.clone();
        calls += 1;
        if d.exchange_finish(1, input).is_err() {
            refusals += 1;
            assert_eq!(d.to_bytes(), before);
        }
        let mut d = paired.clone();
        calls += 1;
        if d.session_accept(&attempt, input).is_err() {
            refusals += 1;
            assert_eq!(d.to_bytes(), before);
        }
        let mut d = paired.clone();
        calls += 1;
        if d.record_open(&mut s, input).is_err() {
            refusals += 1;
            assert_eq!(d.to_bytes(), before);
        }
        let _ = TicketGrant::from_bytes(input);
        let _ = Device::from_bytes(input);
    }
    // Nearly all of it is refused. What is accepted is an honest message at its full length.
    assert!(calls > 20_000 && refusals > calls - 200, "{calls} calls, {refusals} refusals");
}
