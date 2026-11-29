//! The device's side of each flow, against the honest centre and site of `common`.
//!
//! Each test ends by comparing what both ends hold.

mod common;

use common::*;
use minicrypt_core::structs::{mode, Response};
use minicrypt_device::inspect;
use minicrypt_device::policy::{Operators, OPEN};
use minicrypt_device::{Device, Observed, Received, Refused, Which};

// ------------------------------------------------------------------ (a) association

#[test]
fn activation_then_a_ping() {
    let (mut c, mut dev, mut rng) = (Centre::new(1), Device::new(), Rng::new("act"));
    let (enrol_id, seed): ([u8; 16], [u8; 32]) = (rng.bytes(), rng.bytes());
    c.issue(enrol_id, seed, Observed::OPTICAL, 2);

    let w = dev.activate_begin(1, enrol_id, seed, Observed::OPTICAL, rng.bytes(), rng.bytes()).unwrap();
    // 5.10: the state that was returned is the device's state, and holds the request.
    assert_eq!(w.state, dev.to_bytes());
    assert_eq!(dev.activation_request(1), Some(w.out.as_slice()));
    assert_eq!(dev.activating(), vec![1]);

    let resp = c.handle_activate(&w.out).unwrap();
    let done = dev.activate_finish(1, &resp).unwrap();
    assert_eq!(done.state, dev.to_bytes());
    let (account_id, n) = dev.account(1).unwrap();
    assert_eq!((done.out.account_id, n), (account_id, 0));
    assert_eq!(inspect::chain_key(&dev, 1), Some(c.accounts[&account_id].ck), "both ends hold CK_0");
    assert!(dev.activation_request(1).is_none() && dev.activating().is_empty());
    // 6.1: the record is kept. 6.3: it counts for nothing until the introducer is checked.
    let comps = dev.components(1).unwrap();
    assert_eq!((comps.len(), comps[0].record.enrol_id.0, comps[0].verified), (1, enrol_id, false));
    assert_eq!(comps[0].commit, minicrypt_core::kdf::commit(&seed, 1, &enrol_id));
    // 6.5: `r` is there to show once, and is given out no more.
    assert!(dev.revocation_secret(1).unwrap().is_some());
    let _ = dev.revocation_secret_shown(1).unwrap();
    assert!(dev.revocation_secret(1).unwrap().is_none());

    // 6.4: the account is pending until the device completes one exchange.
    let req = dev.ping_begin(1).unwrap().out;
    let done = dev.exchange_finish(1, &c.handle_exchange(&req).unwrap()).unwrap().out;
    assert_eq!((done.status, done.req_type, done.response), (0, 0, Some(Response::Empty)));
    assert_eq!(dev.account(1).unwrap().1, 1);
    assert_eq!(inspect::chain_key(&dev, 1), Some(c.accounts[&account_id].ck), "both ends ratcheted");
}

#[test]
fn activation_response_lost_then_the_same_bytes_again() {
    let (mut c, mut dev, mut rng) = (Centre::new(1), Device::new(), Rng::new("act-lost"));
    let (enrol_id, seed): ([u8; 16], [u8; 32]) = (rng.bytes(), rng.bytes());
    c.issue(enrol_id, seed, Observed::OPTICAL, 2);
    let req = dev.activate_begin(1, enrol_id, seed, Observed::OPTICAL, rng.bytes(), rng.bytes()).unwrap().out;
    let first = c.handle_activate(&req).unwrap(); // lost on the way back

    // The device restarts from its stored state and sends the stored bytes.
    let mut dev = Device::from_bytes(&dev.to_bytes()).unwrap();
    let again = dev.activation_request(1).unwrap().to_vec();
    assert_eq!(again, req);
    let second = c.handle_activate(&again).unwrap();
    assert_eq!(second, first, "6.4: an identical request receives the identical response");
    let account_id = dev.activate_finish(1, &second).unwrap().out.account_id;
    assert_eq!(inspect::chain_key(&dev, 1), Some(c.accounts[&account_id].ck));
}

#[test]
fn exchange_lost_request_and_lost_response() {
    let mut w = world(1, "loss");
    let c = &mut w.centres[0];
    let (account_id, _) = w.dev.account(1).unwrap();

    // A request that never arrives: the device holds the bytes and sends them again.
    let req = w.dev.ping_begin(1).unwrap().out;
    assert_eq!(w.dev.outstanding(1), Some(req.as_slice()));
    // 6.8: a device MUST NOT build a second request while one is outstanding.
    assert_eq!(w.dev.ping_begin(1).unwrap_err(), Refused::Outstanding);
    assert_eq!(w.dev.ticket_begin(1, [0; 16], [0; 32]).unwrap_err(), Refused::Outstanding);

    // A response that never arrives: the centre is one step ahead, and holds the response.
    let r1 = c.handle_exchange(&req).unwrap();
    assert_eq!((c.accounts[&account_id].n, w.dev.account(1).unwrap().1), (1, 0));
    // The device crashes, restarts, and resends the stored bytes.
    let mut dev = Device::from_bytes(&w.dev.to_bytes()).unwrap();
    let again = dev.outstanding(1).unwrap().to_vec();
    assert_eq!(again, req);
    let r2 = c.handle_exchange(&again).unwrap();
    assert_eq!(r1, r2, "6.8: the centre resends the stored response");
    let _ = dev.exchange_finish(1, &r2).unwrap();
    assert_eq!(dev.account(1).unwrap().1, 1);
    assert!(dev.outstanding(1).is_none());
    assert_eq!(inspect::chain_key(&dev, 1), Some(c.accounts[&account_id].ck));

    // The old response a second time: nothing is outstanding, and nothing changes.
    let before = dev.to_bytes();
    assert_eq!(dev.exchange_finish(1, &r2).unwrap_err(), Refused::State("nothing outstanding"));
    assert_eq!(dev.to_bytes(), before);
    // The channel goes on.
    let req = dev.ping_begin(1).unwrap().out;
    let _ = dev.exchange_finish(1, &c.handle_exchange(&req).unwrap()).unwrap();
    assert_eq!(inspect::chain_key(&dev, 1), Some(c.accounts[&account_id].ck));
}

#[test]
fn a_refusal_status_completes_the_exchange() {
    let mut w = world(1, "status");
    let c = &mut w.centres[0];
    c.ticket_status = 1; // refused by quota (12.6)
    let (account_id, _) = w.dev.account(1).unwrap();
    let req = w.dev.ticket_begin(1, w.site.site_id, [5; 32]).unwrap().out;
    let done = w.dev.exchange_finish(1, &c.handle_exchange(&req).unwrap()).unwrap().out;
    // 6.8: "A refusal status is a final answer." The exchange is complete and the key moved.
    assert_eq!((done.status, done.ticket.is_none(), done.response.is_none()), (1, true, true));
    assert_eq!(w.dev.account(1).unwrap().1, 1);
    assert_eq!(inspect::chain_key(&w.dev, 1), Some(c.accounts[&account_id].ck));
}

#[test]
fn add_component_mixes_the_seed() {
    let mut w = world(1, "add");
    let c = &mut w.centres[0];
    let (account_id, _) = w.dev.account(1).unwrap();
    let (enrol_id, seed): ([u8; 16], [u8; 32]) = (w.rng.bytes(), w.rng.bytes());
    let observed = Observed { channel: 1, subtype: 0, kex: 255 }; // direct
    c.issue(enrol_id, seed, observed, 3);
    let before = inspect::chain_key(&w.dev, 1).unwrap();
    let req = w.dev.add_component_begin(1, enrol_id, seed, observed, w.rng.bytes()).unwrap().out;
    let done = w.dev.exchange_finish(1, &c.handle_exchange(&req).unwrap()).unwrap().out;
    assert_eq!((done.status, done.claim.level), (0, 3));
    let ck = inspect::chain_key(&w.dev, 1).unwrap();
    assert_eq!(ck, c.accounts[&account_id].ck);
    // 6.6: the next chain key is the combination, and not the ratchet alone.
    assert_ne!(ck, *minicrypt_core::kdf::ratchet(&before));
    assert_eq!(w.dev.components(1).unwrap().len(), 2);

    // A wrong seed: an authenticated refusal. The exchange completes without mixing.
    let (enrol_id, seed): ([u8; 16], [u8; 32]) = (w.rng.bytes(), w.rng.bytes());
    c.issue(enrol_id, seed, Observed::OPTICAL, 2);
    let before = inspect::chain_key(&w.dev, 1).unwrap();
    let req = w.dev.add_component_begin(1, enrol_id, [9; 32], Observed::OPTICAL, w.rng.bytes()).unwrap().out;
    let done = w.dev.exchange_finish(1, &c.handle_exchange(&req).unwrap()).unwrap().out;
    assert_eq!(done.status, 4);
    assert_eq!(inspect::chain_key(&w.dev, 1), Some(*minicrypt_core::kdf::ratchet(&before)));
    assert_eq!(inspect::chain_key(&w.dev, 1), Some(c.accounts[&account_id].ck));
    assert_eq!(w.dev.components(1).unwrap().len(), 2);
}

// ------------------------------------------------------------------ (b) tickets

#[test]
fn a_ticket_request_returns_a_grant() {
    let mut w = world(1, "ticket");
    let (bind, grants) = w.tickets();
    let g = &grants[0];
    assert_eq!((g.centre_id, g.site_id, g.bind), (1, w.site.site_id, bind));
    assert_eq!((g.response.ticket.centre_id, g.response.ticket.site_id.0), (1, w.site.site_id));
    assert_eq!(g.response.expires_at, g.response.issued_at + 600);
    // A grant survives a restart of its holder.
    assert_eq!(minicrypt_device::TicketGrant::from_bytes(&g.to_bytes()).unwrap(), *g);
}

// ------------------------------------------------------------------ (c) first contact, profile T

fn pairs(n: u16, hybrid: bool, name: &str) {
    let mut w = world(n, name);
    let fc = w.contact(hybrid);
    assert_eq!(w.dev.contact_request(&w.site.site_id), Some(fc.as_slice()));
    assert_eq!(w.dev.contacting(), vec![w.site.site_id]);
    let resp = w.site.first_contact(&fc).unwrap();
    let pairing_id = w.dev.first_contact_finish(&w.site.site_id, &resp, &w.site.online_keys()).unwrap().out;

    let v = w.dev.pairing_view(&w.site.site_id).unwrap();
    assert_eq!((v.pairing_id, v.generation, v.active, v.records, v.refresh_pending), (pairing_id, 0, false, 1, false));
    assert_eq!(v.mode, if hybrid { mode::HYBRID } else { mode::SYMMETRIC_ONLY });
    assert_eq!(v.policy.profile, if n > 1 { 1 } else { 2 });
    assert!(w.in_sync(&pairing_id), "both ends hold PK_0");
    assert_eq!(inspect::history(&w.dev, &w.site.site_id), w.site.pairings[&pairing_id].ars, "both ends hold the same record");
    assert!(w.dev.contact_request(&w.site.site_id).is_none());

    // Step 7 of 7.5: open a session and advance at once.
    let mut s = w.open().unwrap();
    w.advance(&mut s);
    let v = w.dev.pairing_view(&w.site.site_id).unwrap();
    assert_eq!((v.generation, v.active), (1, true));
    assert!(w.in_sync(&pairing_id) && w.site.pairings[&pairing_id].active);
}

#[test]
fn first_contact_profile_t_symmetric_only() {
    pairs(1, false, "t-sym");
}

#[test]
fn first_contact_profile_t_hybrid() {
    pairs(1, true, "t-hyb");
}

#[test]
fn first_contact_response_lost_then_the_same_bytes_again() {
    let mut w = world(1, "fc-lost");
    let fc = w.contact(true);
    let first = w.site.first_contact(&fc).unwrap(); // lost on the way back
    let mut dev = Device::from_bytes(&w.dev.to_bytes()).unwrap(); // the device restarts
    let again = dev.contact_request(&w.site.site_id).unwrap().to_vec();
    assert_eq!(again, fc);
    let second = w.site.first_contact(&again).unwrap();
    assert_eq!(first, second, "7.5: a retry of the same request returns the same bytes");
    let pairing_id = dev.first_contact_finish(&w.site.site_id, &second, &w.site.online_keys()).unwrap().out;
    assert_eq!(inspect::pair_key(&dev, &w.site.site_id), Some(w.site.pairings[&pairing_id].pk));
}

#[test]
fn a_first_contact_given_up_leaves_nothing() {
    let mut w = world(1, "fc-abandon");
    let before = w.dev.to_bytes();
    let (bind, grants) = w.tickets();
    let after_tickets = w.dev.to_bytes();
    assert_ne!(before, after_tickets);
    let secrets = w.hybrid();
    let _ = w.dev.first_contact_begin(&w.site.input(), 2, Some(secrets), bind, w.rng.bytes(), &grants).unwrap();
    assert_eq!(w.dev.contact_expiry(&w.site.site_id), Some(NOW + 600));
    let _ = w.dev.first_contact_abandon(&w.site.site_id).unwrap();
    assert_eq!(w.dev.to_bytes(), after_tickets);
    assert!(w.dev.pairing_view(&w.site.site_id).is_none());
}

// ------------------------------------------------------------------ (d) sessions, advance, refresh

#[test]
fn a_session_carries_data_both_ways() {
    let mut w = world(1, "data");
    let _ = w.pair(false);
    let mut s = w.open().unwrap();
    for text in [&b"hello"[..], b"", b"again"] {
        let rec = s.data_record(text).unwrap();
        let reply = w.site.handle_record(&rec).unwrap();
        assert_eq!(w.dev.record_open(&mut s, &reply).unwrap().out, Received::Data(text.to_vec()));
    }
    assert_eq!(inspect::session::seqs(&s), (3, 3));
    let big = vec![7u8; 16_384];
    let reply = w.site.handle_record(&s.data_record(&big).unwrap()).unwrap();
    assert_eq!(w.dev.record_open(&mut s, &reply).unwrap().out, Received::Data(big));
    // 5.4: one more byte does not fit a record.
    assert_eq!(s.data_record(&vec![7u8; 16_385]).unwrap_err(), Refused::Input("record content"));
    // 8.7: both ends can compute the channel binding.
    assert_ne!(s.channel_binding(), [0; 32]);
    assert!(s.close_record().is_ok());
}

#[test]
fn two_sessions_at_once() {
    let mut w = world(1, "two");
    let _ = w.pair(false);
    let (mut a, mut b) = (w.open().unwrap(), w.open().unwrap());
    assert_ne!(a.sess_id(), b.sess_id());
    for (which, text) in [(0, "one"), (1, "two"), (1, "three"), (0, "four")] {
        let s = if which == 0 { &mut a } else { &mut b };
        let reply = w.site.handle_record(&s.data_record(text.as_bytes()).unwrap()).unwrap();
        assert_eq!(w.dev.record_open(s, &reply).unwrap().out, Received::Data(text.as_bytes().to_vec()));
    }
}

#[test]
fn advance_whose_reply_is_lost() {
    let mut w = world(1, "adv-lost");
    let pairing_id = w.pair(true);
    let mut s = w.open().unwrap();
    let rec = w.dev.advance_record(&mut s).unwrap();
    let _lost = w.site.handle_record(&rec).unwrap();
    assert!(!w.in_sync(&pairing_id), "the site is one generation ahead");
    // Section 6.4 of the HTTP profile: the session is abandoned, and a new one shows the
    // outcome. The site no longer knows the `sid` of PK_0, and accepts under the next key.
    let (msg, attempt) = w.dev.session_open(&w.site.site_id, Which::Current, w.rng.bytes()).unwrap();
    assert!(w.site.handle_open(&msg).is_none());
    drop(attempt);
    let before = w.dev.to_bytes();
    let (msg, attempt) = w.dev.session_open(&w.site.site_id, Which::Next, w.rng.bytes()).unwrap();
    assert_eq!(w.dev.to_bytes(), before, "opening a session stores nothing");
    let reply = w.site.handle_open(&msg).unwrap();
    let _s = w.dev.session_accept(&attempt, &reply).unwrap().out;
    assert!(w.in_sync(&pairing_id), "8.5: a session accepted under the next key: adopt it");
    assert_eq!(w.dev.pairing_view(&w.site.site_id).unwrap().generation, 1);
}

#[test]
fn a_state_record_naming_generation_i_changes_nothing() {
    let mut w = world(1, "adv-same");
    let pairing_id = w.pair(false);
    let mut s = w.open().unwrap();
    w.advance(&mut s);
    // A second advance from the old base, late: the site is already ahead and only reports.
    let stale = minicrypt_core::structs::RecordContent::State { generation: 1, sid: minicrypt_core::wire::Bytes(w.dev.candidates(&w.site.site_id).unwrap()[0].sid) };
    let rec = w.site.seal_record(&s.sess_id(), &stale);
    let before = w.dev.to_bytes();
    assert_eq!(w.dev.record_open(&mut s, &rec).unwrap().out, Received::State { generation: 1, adopted: None });
    assert_eq!(w.dev.to_bytes(), before);
    assert!(w.in_sync(&pairing_id));
}

#[test]
fn refresh_commits_and_the_device_adopts_it() {
    for n in [1u16, 2] {
        let mut w = world(n, "refresh");
        let pairing_id = w.pair(false);
        let mut s = w.open().unwrap();
        w.advance(&mut s);
        let before = inspect::pair_key(&w.dev, &w.site.site_id).unwrap();

        let fc2 = w.refresh_begin();
        let v = w.dev.pairing_view(&w.site.site_id).unwrap();
        assert_eq!((v.generation, v.refresh_pending, v.records), (1, true, 1));
        // 8.4: the pending key is stored before the request is sent, and PK_i is still there.
        assert_eq!(inspect::pair_key(&w.dev, &w.site.site_id), Some(before));
        assert!(inspect::pending_key(&w.dev, &w.site.site_id).is_some());
        // The record carries the stored request, byte for byte.
        let rec = w.dev.refresh_record(&mut s).unwrap();
        let reply = w.site.handle_record(&rec).unwrap();
        assert_eq!(w.dev.record_open(&mut s, &reply).unwrap().out, Received::State { generation: 2, adopted: Some(Which::Pending) });
        let v = w.dev.pairing_view(&w.site.site_id).unwrap();
        assert_eq!((v.generation, v.refresh_pending, v.records), (2, false, 2));
        assert!(w.in_sync(&pairing_id));
        assert_eq!(inspect::history(&w.dev, &w.site.site_id), w.site.pairings[&pairing_id].ars);
        assert_eq!(minicrypt_core::structs::FirstContact::decode(&fc2).unwrap().hybrid_flag, 0);
        assert!(w.open().is_some());
    }
}

use minicrypt_core::structs::Wire;

#[test]
fn refresh_whose_reply_is_lost_is_found_by_the_next_session() {
    let mut w = world(1, "refresh-lost");
    let pairing_id = w.pair(true);
    let mut s = w.open().unwrap();
    w.advance(&mut s);
    let _ = w.refresh_begin();
    let rec = w.dev.refresh_record(&mut s).unwrap();
    let _lost = w.site.handle_record(&rec).unwrap(); // commits; the state record is lost
    assert_eq!(w.site.pairings[&pairing_id].gen, 2);
    assert_eq!(w.dev.pairing_view(&w.site.site_id).unwrap().generation, 1);
    // 8.5: PK_i, then the next key, then the pending key. Only the last is the site's.
    let mut dev = Device::from_bytes(&w.dev.to_bytes()).unwrap(); // and the device restarted
    let mut accepted = Vec::new();
    for which in [Which::Current, Which::Next, Which::Pending] {
        let (msg, attempt) = dev.session_open(&w.site.site_id, which, w.rng.bytes()).unwrap();
        if let Some(reply) = w.site.handle_open(&msg) {
            let _ = dev.session_accept(&attempt, &reply).unwrap();
            accepted.push(which);
        }
    }
    assert_eq!(accepted, vec![Which::Pending]);
    let v = dev.pairing_view(&w.site.site_id).unwrap();
    assert_eq!((v.generation, v.refresh_pending, v.records), (2, false, 2));
    assert_eq!(inspect::pair_key(&dev, &w.site.site_id), Some(w.site.pairings[&pairing_id].pk));
}

#[test]
fn a_refresh_is_given_up_by_advancing() {
    let mut w = world(1, "give-up");
    let pairing_id = w.pair(false);
    let mut s = w.open().unwrap();
    w.advance(&mut s);
    let _ = w.refresh_begin();
    let held = w.dev.refresh_record(&mut s).unwrap(); // stays in the network
    let mut s2 = w.open().unwrap();
    let give_up = w.dev.advance_record(&mut s2).unwrap();
    // 8.4: sending alone drops nothing.
    assert!(w.dev.pairing_view(&w.site.site_id).unwrap().refresh_pending);
    let reply = w.site.handle_record(&give_up).unwrap();
    assert_eq!(w.dev.record_open(&mut s2, &reply).unwrap().out, Received::State { generation: 2, adopted: Some(Which::Next) });
    let v = w.dev.pairing_view(&w.site.site_id).unwrap();
    assert_eq!((v.generation, v.refresh_pending, v.records), (2, false, 1));
    assert!(inspect::pending_key(&w.dev, &w.site.site_id).is_none());
    // The refresh arrives late. It names a generation that is past and cannot commit.
    let reply = w.site.handle_record(&held).unwrap();
    assert_eq!(w.site.pairings[&pairing_id].gen, 2);
    assert_eq!(w.dev.record_open(&mut s, &reply).unwrap().out, Received::State { generation: 2, adopted: None });
    assert!(w.in_sync(&pairing_id));
    // And a new refresh may start.
    let _ = w.refresh_begin();
}

#[test]
fn an_advance_that_finds_the_refresh_committed_adopts_the_refresh() {
    let mut w = world(1, "adv-after-refresh");
    let pairing_id = w.pair(false);
    let mut s = w.open().unwrap();
    w.advance(&mut s);
    let _ = w.refresh_begin();
    let give_up = w.dev.advance_record(&mut s).unwrap();
    let mut s2 = w.open().unwrap();
    let rec = w.dev.refresh_record(&mut s2).unwrap();
    let _lost = w.site.handle_record(&rec).unwrap(); // commits; reply lost
    // 8.4, giving up, step 2: the state record names the refresh key, and the device adopts
    // that. The refresh happened.
    let reply = w.site.handle_record(&give_up).unwrap();
    assert_eq!(w.dev.record_open(&mut s, &reply).unwrap().out, Received::State { generation: 2, adopted: Some(Which::Pending) });
    assert!(w.in_sync(&pairing_id));
    assert_eq!(inspect::history(&w.dev, &w.site.site_id).len(), 2);
}

#[test]
fn a_refused_refresh_changes_nothing_and_is_given_up() {
    // The site's policy changed since the device learned it, so the two ends build different
    // records. 8.4: the site checks `ar_hash` before it commits, and commits nothing.
    let mut w = world(1, "refresh-refused");
    let pairing_id = w.pair(false);
    let stale = w.site.input(); // what the device still holds
    w.site.policy.max_age_days = 30;
    let mut s = w.open().unwrap();
    w.advance(&mut s);
    let (bind, grants) = w.tickets();
    let _ = w.dev.refresh_begin(&stale, 2, bind, w.rng.bytes(), &grants).unwrap();
    let rec = w.dev.refresh_record(&mut s).unwrap();
    let reply = w.site.handle_record(&rec).unwrap();
    assert_eq!(w.dev.record_open(&mut s, &reply).unwrap().out, Received::State { generation: 1, adopted: None });
    assert!(w.dev.pairing_view(&w.site.site_id).unwrap().refresh_pending);
    assert_ne!(Some(w.site.last_ar.clone()), inspect::pending_record(&w.dev, &w.site.site_id));
    w.advance(&mut s);
    let v = w.dev.pairing_view(&w.site.site_id).unwrap();
    assert_eq!((v.generation, v.refresh_pending, v.records), (2, false, 1));
    assert!(w.in_sync(&pairing_id));
    assert_eq!(w.site.pairings[&pairing_id].ars.len(), 1);
}

#[test]
fn a_refresh_raises_a_pairing_from_t_to_f() {
    let mut w = world(2, "t-to-f");
    w.site.policy.min_centres = 1;
    // Pair under profile T with the first centre alone.
    let bind: [u8; 32] = w.rng.bytes();
    let req = w.dev.ticket_begin(1, w.site.site_id, bind).unwrap().out;
    let resp = w.centres[0].handle_exchange(&req).unwrap();
    let grant = w.dev.exchange_finish(1, &resp).unwrap().out.ticket.unwrap();
    let fc = w.dev.first_contact_begin(&w.site.input(), 2, None, bind, w.rng.bytes(), &[grant]).unwrap().out;
    let resp = w.site.first_contact(&fc).unwrap();
    let pairing_id = w.dev.first_contact_finish(&w.site.site_id, &resp, &w.site.online_keys()).unwrap().out;
    assert_eq!(w.dev.pairing_view(&w.site.site_id).unwrap().policy.profile, 2);
    let mut s = w.open().unwrap();
    w.advance(&mut s);
    // 7.1: a refresh MAY raise a pairing from T to F.
    let _ = w.refresh_begin();
    // 8.4: the device replaces its stored policy when it adopts the refresh key, and not before.
    assert_eq!(w.dev.pairing_view(&w.site.site_id).unwrap().policy.profile, 2);
    let rec = w.dev.refresh_record(&mut s).unwrap();
    let reply = w.site.handle_record(&rec).unwrap();
    assert_eq!(w.dev.record_open(&mut s, &reply).unwrap().out, Received::State { generation: 2, adopted: Some(Which::Pending) });
    let v = w.dev.pairing_view(&w.site.site_id).unwrap();
    assert_eq!((v.policy.profile, v.policy.min_centres, v.policy.tolerance), (1, 2, 1));
    assert_eq!(v.mode, mode::SYMMETRIC_ONLY, "8.4: a refresh does not change the mode");
    assert!(w.in_sync(&pairing_id));
    // 7.1: nothing moves a pairing from F to T. With one ticket the stored policy refuses.
    let bind: [u8; 32] = w.rng.bytes();
    let req = w.dev.ticket_begin(1, w.site.site_id, bind).unwrap().out;
    let resp = w.centres[0].handle_exchange(&req).unwrap();
    let grant = w.dev.exchange_finish(1, &resp).unwrap().out.ticket.unwrap();
    assert_eq!(w.dev.refresh_begin(&w.site.input(), 2, bind, w.rng.bytes(), &[grant]).unwrap_err(), Refused::TicketCount);
}

// ------------------------------------------------------------------ (e) profile F

#[test]
fn first_contact_profile_f_symmetric_only() {
    pairs(2, false, "f-sym");
}

#[test]
fn first_contact_profile_f_hybrid() {
    pairs(2, true, "f-hyb");
}

#[test]
fn first_contact_profile_f_three_centres() {
    pairs(3, true, "f3-hyb");
}

// ------------------------------------------------------------------ the stored state

#[test]
fn the_state_reads_back_at_every_stage() {
    let mut w = world(2, "state");
    let round = |d: &Device| assert_eq!(Device::from_bytes(&d.to_bytes()).unwrap().to_bytes(), d.to_bytes());
    round(&Device::new());
    round(&w.dev);
    let _ = w.dev.ping_begin(1).unwrap();
    round(&w.dev); // a request outstanding
    let req = w.dev.outstanding(1).unwrap().to_vec();
    let _ = w.dev.exchange_finish(1, &w.centres[0].handle_exchange(&req).unwrap()).unwrap();
    let (enrol_id, seed): ([u8; 16], [u8; 32]) = (w.rng.bytes(), w.rng.bytes());
    let _ = w.dev.add_component_begin(1, enrol_id, seed, Observed::OPTICAL, w.rng.bytes()).unwrap();
    round(&w.dev); // an add request with its seed
    let req = w.dev.outstanding(1).unwrap().to_vec();
    let _ = w.dev.exchange_finish(1, &w.centres[0].handle_exchange(&req).unwrap()).unwrap();
    let _ = w.contact(true);
    round(&w.dev); // a first contact outstanding, with the key exchange's secrets
    let fc = w.dev.contact_request(&w.site.site_id).unwrap().to_vec();
    let resp = w.site.first_contact(&fc).unwrap();
    let _ = w.dev.first_contact_finish(&w.site.site_id, &resp, &w.site.online_keys()).unwrap();
    round(&w.dev); // a pairing
    let _ = w.refresh_begin();
    round(&w.dev); // a refresh pending
    let mut d = Device::new();
    let _ = d.activate_begin(7, [1; 16], [2; 32], Observed::TRANSFER, [3; 32], [4; 32]).unwrap();
    round(&d); // an activation outstanding
}

#[test]
fn assurance_follows_the_policy_table() {
    let mut w = world(1, "assurance");
    let _ = w.pair(true);
    let site_id = w.site.site_id;
    // Level 2 on both legs.
    assert_eq!(w.dev.assurance(&site_id, NOW).unwrap(), (2, false));
    // 9.5: a breach of the one centre within 1,200 seconds of the record: the centre counts
    // for nothing, and the record rests on the key exchange.
    let mut table = w.dev.policy_table().clone();
    table.breaches = vec![(1, NOW + 1_200, NOW + 5_000)];
    let _ = w.dev.set_policy_table(table.clone()).unwrap();
    assert_eq!(w.dev.assurance(&site_id, NOW).unwrap(), (1, false));
    // And once policy no longer trusts the exchange, on nothing: below `min_assurance` 1.
    table.trusted_kex = 0;
    let _ = w.dev.set_policy_table(table.clone()).unwrap();
    assert_eq!(w.dev.assurance(&site_id, NOW).unwrap(), (0, true));
    // A breach that began 1,201 seconds after does not touch the record.
    table.breaches = vec![(1, NOW + 1_201, NOW + 5_000)];
    let _ = w.dev.set_policy_table(table.clone()).unwrap();
    assert_eq!(w.dev.assurance(&site_id, NOW).unwrap(), (2, false));
    // 9.5: a breach that ended before the site's key at that centre took effect does not touch
    // the leg. The record holds the epoch, `E_eff`, and the device reads it from there.
    table.breaches = vec![(1, NOW - 50_000, NOW - 40_000)];
    let _ = w.dev.set_policy_table(table.clone()).unwrap();
    assert_eq!(w.dev.assurance(&site_id, NOW).unwrap(), (2, false));
    // One that has not ended touches it, whenever the key took effect.
    table.breaches = vec![(1, NOW - 50_000, OPEN)];
    let _ = w.dev.set_policy_table(table).unwrap();
    assert_eq!(w.dev.assurance(&site_id, NOW).unwrap(), (0, true));
}

#[test]
fn a_record_made_under_a_key_that_was_not_renewed_counts_for_nothing_once_the_breach_is_listed() {
    // The pairing is made while the table lists no breach. A later table lists one that ended
    // after the site's key at the centre took effect: the leg is touched (9.5).
    let mut w = world(1, "assurance-late-breach");
    let old = ((NOW - 60_000) / 3_600) as u32;
    let site_id = w.site.site_id;
    w.centres[0].sites.get_mut(&site_id).unwrap().e_eff = old;
    w.site.centres.get_mut(&1).unwrap().e_eff = old;
    let _ = w.pair(false);
    assert_eq!(w.dev.assurance(&site_id, NOW).unwrap(), (2, false));
    let mut table = w.dev.policy_table().clone();
    table.breaches = vec![(1, NOW - 50_000, NOW - 40_000)];
    let _ = w.dev.set_policy_table(table).unwrap();
    assert_eq!(w.dev.assurance(&site_id, NOW).unwrap(), (0, true));
}

#[test]
fn a_stored_record_is_scored_by_the_operators_held_now() {
    // 9.5: "Who runs a centre is read from the manifest held."
    let mut w = world(2, "assurance-operators");
    let _ = w.pair(false);
    let site_id = w.site.site_id;
    assert_eq!(w.dev.assurance(&site_id, NOW).unwrap(), (2, false));
    // A later manifest gives the two centres one operator. Under tolerance 1 there is no
    // second operator, and the record is worth nothing.
    let _ = w.dev.set_operators(Operators::new(&[(1, 7), (2, 7)])).unwrap();
    assert_eq!(w.dev.assurance(&site_id, NOW).unwrap(), (0, true));
    // A manifest that names neither: "all such centres are scored as one operator's".
    let _ = w.dev.set_operators(Operators::default()).unwrap();
    assert_eq!(w.dev.assurance(&site_id, NOW).unwrap(), (0, true));
    let _ = w.dev.set_operators(Operators::new(&[(1, 7), (2, 8)])).unwrap();
    assert_eq!(w.dev.assurance(&site_id, NOW).unwrap(), (2, false));
}

#[test]
fn records_older_than_the_policy_allows_count_for_nothing() {
    // 9.5: with `max_age_days` set, older records count for nothing. The pairing then stands
    // below its floor, and the device warns.
    let mut w = world(1, "age");
    w.site.policy.max_age_days = 30;
    let _ = w.pair(false);
    let site_id = w.site.site_id;
    let limit = NOW + 30 * 86_400;
    assert_eq!(w.dev.assurance(&site_id, limit - 1).unwrap(), (2, false));
    assert_eq!(w.dev.assurance(&site_id, limit).unwrap(), (0, true));
    // A refresh adds a record that counts again.
    for c in &mut w.centres {
        c.now = limit;
    }
    w.site.now = limit;
    let mut s = w.open().unwrap();
    w.advance(&mut s);
    let _ = w.refresh_begin();
    let rec = w.dev.refresh_record(&mut s).unwrap();
    let reply = w.site.handle_record(&rec).unwrap();
    assert_eq!(w.dev.record_open(&mut s, &reply).unwrap().out, Received::State { generation: 2, adopted: Some(Which::Pending) });
    assert_eq!(w.dev.assurance(&site_id, limit).unwrap(), (2, false));
    assert_eq!(w.dev.assurance(&[5; 16], limit).err(), Some(Refused::State("no pairing with that site")));
}

#[test]
fn pairing_again_replaces_the_old_pairing() {
    // 3.2: one pairing per site.
    let mut w = world(1, "again");
    let first = w.pair(false);
    let second = w.pair(true);
    assert_ne!(first, second);
    assert_eq!(w.dev.site_ids(), vec![w.site.site_id]);
    let v = w.dev.pairing_view(&w.site.site_id).unwrap();
    assert_eq!((v.pairing_id, v.generation, v.mode), (second, 0, mode::HYBRID));
    assert!(w.in_sync(&second));
}
