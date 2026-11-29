//! Section 6.10: the site's key at a centre. Every refusal, with the nearest case that is not
//! refused.

mod common;

use common::*;
use minicrypt_core::kdf;
use minicrypt_core::structs::{path, SiteActivateRequest, SiteComponentRecord, Wire, NO_KEX};
use minicrypt_core::wire::Bytes;
use minicrypt_sitekit::{inspect, Component, Refused, Site};

/// A site with a component in hand at centre 1 and one request built, and that request.
fn begun(n: u16) -> (World, Component, Vec<u8>) {
    let mut w = if n == 0 { bare(1) } else { world(1) };
    let c = w.centres[0].issue_relay();
    keep(w.site.component_relayed(1, &c, w.now).unwrap());
    let request = keep(w.site.activate_begin(1, w.now, w.rng.bytes()).unwrap());
    (w, c, request)
}

fn same_chain(w: &mut World) {
    w.centres[0].step();
    let c = w.centres[0].chain.clone().unwrap();
    assert_eq!(inspect::chain(&w.site, 1), Some((c.g, c.e, c.sc, c.e_eff)));
}

// ------------------------------------------------------------------ getting a component

#[test]
fn a_first_component_by_relay_gives_the_centres_key() {
    let mut w = bare(1);
    let done = w.activate(0).unwrap();
    assert_eq!((done.g, done.e_eff), (1, E0));
    same_chain(&mut w);
    assert_eq!(inspect::pending(&w.site, 1), None);
    // 6.1: the permanent record is kept, and the centre's claim for the leg.
    let leg = &w.site.legs()[0];
    assert_eq!((leg.g, leg.e, leg.e_eff, leg.claim), (1, E0, E0, [2, 1, 0, 0]));
    let records = w.site.component_records(1);
    assert_eq!(records.len(), 1);
    let r = SiteComponentRecord::decode(&records[0]).unwrap();
    assert_eq!((r.site_id.0, r.path, r.g, r.e_eff), (w.site.site_id(), path::RELAY, 1, E0));
    assert!(w.site.component_records(2).is_empty());
    // A later component adds its record, and the first stays: both read back from the state.
    w.later(HOUR);
    assert_eq!(w.activate(0).unwrap().g, 2);
    let site = Site::from_bytes(&w.site.to_bytes()).unwrap();
    let both: Vec<u32> = site.component_records(1).iter().map(|r| SiteComponentRecord::decode(r).unwrap().g).collect();
    assert_eq!(both, vec![1, 2]);
    assert_eq!(site.component_records(1)[0], records[0]);
}

#[test]
fn a_first_component_over_tls_is_asked_for_under_the_online_key() {
    let mut w = bare(1);
    let request = keep(w.site.component_request(1, w.now, w.rng.bytes(), w.rng.bytes()).unwrap());
    // The request is stored, to be sent again unchanged.
    assert_eq!(w.site.component_asking(1), Some(request.clone()));
    let reply = w.centres[0].issue_tls(&request, 1, &online().public).expect("the centre verifies the signature");
    let id = keep(w.site.component_reply(1, &request, &reply, 1, w.now).unwrap()).unwrap();
    assert_eq!(w.site.component_asking(1), None);
    assert!(w.site.component_requests(1).is_empty() && !w.site.legs()[0].asking);
    let request = keep(w.site.activate_begin(1, w.now, w.rng.bytes()).unwrap());
    let req = SiteActivateRequest::decode(&request).unwrap();
    // 12.1: on the TLS path the hop is 3, and the exchange is the connection's.
    assert_eq!((req.component_id.0, req.observed_path, req.observed_hop, req.observed_kex), (id, path::TLS, 3, 1));
    // "`site_auth` is zero for a site's first component."
    assert!(req.site_auth.is_zero());
    let response = w.centres[0].activate(&request).expect("the centre accepts");
    keep(w.site.activate_finish(1, &response, w.now).unwrap());
    same_chain(&mut w);
}

#[test]
fn a_component_request_needs_an_online_key_in_date() {
    let mut w = bare(1);
    // The certificate runs from a day before T0 to 89 days after.
    let (start, end) = (T0 - 86_400, T0 + 89 * 86_400);
    for now in [start - 1, end + 1] {
        refuses(&mut w, Refused::OnlineKey, |w| w.site.component_request(1, now, [1; 32], [2; 16]));
    }
    for now in [start, end] {
        let mut w = bare(1);
        assert!(w.site.component_request(1, now, [1; 32], [2; 16]).is_ok());
    }
}

#[test]
fn no_component_comes_over_an_exchange_the_site_cannot_name() {
    for (kex, ok) in [(15u8, true), (0, true), (16, false), (255, false)] {
        let mut w = bare(1);
        let request = keep(w.site.component_request(1, w.now, w.rng.bytes(), w.rng.bytes()).unwrap());
        let reply = w.centres[0].issue_tls(&request, 1, &online().public).unwrap();
        if ok {
            assert!(keep(w.site.component_reply(1, &request, &reply, kex, w.now).unwrap()).is_ok());
        } else {
            refuses(&mut w, Refused::KexUnknown, |w| w.site.component_reply(1, &request, &reply, kex, w.now));
        }
    }
}

#[test]
fn a_reply_nobody_asked_for_is_refused() {
    let mut w = bare(2);
    let request = keep(w.site.component_request(1, w.now, w.rng.bytes(), w.rng.bytes()).unwrap());
    let reply = w.centres[0].issue_tls(&request, 1, &online().public).unwrap();
    // Centre 2 was asked nothing.
    refuses(&mut w, Refused::NoCentre, |w| w.site.component_reply(2, &request, &reply, 1, w.now));
    refuses(&mut w, Refused::Malformed("not a Minicrypt structure"), |w| w.site.component_reply(1, &request, &reply[1..], 1, w.now));
    // A reply answers a request the site holds: these bytes, to the last one.
    let mut other = request.clone();
    *other.last_mut().unwrap() ^= 1;
    refuses(&mut w, Refused::State("no component was asked for"), |w| w.site.component_reply(1, &other, &reply, 1, w.now));
    refuses(&mut w, Refused::State("no component was asked for"), |w| w.site.component_reply(1, &request[1..], &reply, 1, w.now));
    // A request forgotten is no longer asked.
    let mut forgetful = bare(1);
    let asked = keep(forgetful.site.component_request(1, forgetful.now, [1; 32], [2; 16]).unwrap());
    keep(forgetful.site.component_request(1, forgetful.now, [3; 32], [4; 16]).unwrap());
    keep(forgetful.site.component_forget(1).unwrap());
    assert!(forgetful.site.component_requests(1).is_empty());
    refuses(&mut forgetful, Refused::State("no component was asked for"), |w| w.site.component_reply(1, &asked, &reply, 1, w.now));
    assert!(keep(w.site.component_reply(1, &request, &reply, 1, w.now).unwrap()).is_ok());
}

#[test]
fn a_component_was_asked_for_when_its_own_request_was_first_built() {
    // 6.10, "When it was asked for": "A component that comes back in answer to a request was
    // asked for at that request's time. A later request does not move the time of an earlier
    // one." The fault this closes is `overtaken`: the reply to a first request is held up,
    // the site asks again, and the old secret passes as asked for at the time of the second.
    let start = u64::from(E0) * HOUR;
    let arrive = |at: u64| {
        let mut w = bare(1);
        w.at(start + 10);
        let first = keep(w.site.component_request(1, w.now, w.rng.bytes(), w.rng.bytes()).unwrap());
        let held_up = w.centres[0].issue_tls(&first, 1, &online().public).unwrap();
        // An epoch later the site asks again.
        w.at(start + HOUR + 10);
        let second = keep(w.site.component_request(1, w.now, w.rng.bytes(), w.rng.bytes()).unwrap());
        assert_eq!(w.site.component_requests(1), vec![first.clone(), second.clone()]);
        assert_eq!(w.site.legs()[0].asked, vec![start + 10, start + HOUR + 10]);
        // "A request sent again keeps its time": what is sent again is what was stored.
        assert_eq!(w.site.component_asking(1), Some(second.clone()));
        w.at(at);
        (w, first, second, held_up)
    };
    // The held-up reply comes in the second epoch after the first request. Its component was
    // asked for in epoch E0, so no request can be built for it. As the answer to the second
    // request it would have been taken.
    let (mut w, first, second, held_up) = arrive(start + 2 * HOUR);
    assert_eq!(keep(w.site.component_reply(1, &first, &held_up, 1, w.now).unwrap()), Err(Refused::ActivationEpoch));
    assert!(keep(w.site.component_reply(1, &second, &held_up, 1, w.now).unwrap()).is_ok());
    // A second before, it is taken, and the one request that can be built names epoch E0 + 1.
    let (mut w, first, second, held_up) = arrive(start + 2 * HOUR - 1);
    keep(w.site.component_reply(1, &first, &held_up, 1, w.now).unwrap()).unwrap();
    // The request that was answered is gone. The other waits, with its own time.
    assert_eq!(w.site.component_requests(1), vec![second.clone()]);
    assert_eq!(w.site.legs()[0].asked, vec![start + HOUR + 10]);
    refuses(&mut w, Refused::State("no component was asked for"), |w| w.site.component_reply(1, &first, &held_up, 1, w.now));
    let request = keep(w.site.activate_begin(1, w.now, w.rng.bytes()).unwrap());
    assert_eq!(SiteActivateRequest::decode(&request).unwrap().e, E0 + 1);
    // In the epoch after, nothing is built for it: that epoch belongs to the second request.
    let (mut w, first, _, held_up) = arrive(start + 2 * HOUR - 1);
    keep(w.site.component_reply(1, &first, &held_up, 1, w.now).unwrap()).unwrap();
    w.later(1);
    refuses(&mut w, Refused::ActivationEpoch, |w| w.site.activate_begin(1, w.now, [5; 32]));
}

#[test]
fn a_request_is_dropped_when_its_reply_comes() {
    // 6.10: "A site drops a request when its reply comes." The model's site drops it before it
    // looks at the component: "whatever the site then makes of the component, no second reply
    // answers it."
    let start = u64::from(E0) * HOUR;
    let asked_twice = || {
        let mut w = bare(1);
        w.at(start + 10);
        let first = keep(w.site.component_request(1, w.now, w.rng.bytes(), w.rng.bytes()).unwrap());
        let reply = w.centres[0].issue_tls(&first, 1, &online().public).unwrap();
        w.at(start + HOUR + 10);
        let second = keep(w.site.component_request(1, w.now, w.rng.bytes(), w.rng.bytes()).unwrap());
        (w, first, second, reply)
    };
    // The reply comes after both of its epochs. The component is refused, and the request it
    // answered is gone: the store comes with the refusal, and holds the other request alone.
    let (mut w, first, second, reply) = asked_twice();
    w.at(start + 2 * HOUR);
    let step = w.site.component_reply(1, &first, &reply, 1, w.now).unwrap();
    assert_eq!(step.out, Err(Refused::ActivationEpoch));
    let stored = Site::from_bytes(&step.store.expect("the request that was dropped is stored as dropped")).unwrap();
    assert_eq!((stored.component_requests(1), w.site.component_requests(1)), (vec![second.clone()], vec![second.clone()]));
    assert!(w.site.legs()[0].pending.is_none());
    // The same reply again answers nothing.
    refuses(&mut w, Refused::State("no component was asked for"), |w| w.site.component_reply(1, &first, &reply, 1, w.now));
    // The same, for a reply that comes with the clock set back behind its request.
    let (mut w, _, second, reply) = asked_twice();
    w.now = start + HOUR + 10 - 301;
    let step = w.site.component_reply(1, &second, &reply, 1, w.now).unwrap();
    assert_eq!((step.out, step.store.is_some()), (Err(Refused::AskedAhead), true));
    assert_eq!(w.site.component_requests(1).len(), 1);
    // A reply that is taken drops its request and no other.
    let (mut w, first, second, reply) = asked_twice();
    assert!(keep(w.site.component_reply(1, &first, &reply, 1, w.now).unwrap()).is_ok());
    assert_eq!(w.site.component_requests(1), vec![second.clone()]);
    // "A site takes none then either, by either path." "A reply that comes while the site
    // holds a component or waits is refused, and its request is dropped as any is." The
    // component in hand stays as it was, and the store comes with the refusal.
    let in_hand = w.site.legs()[0].pending;
    assert!(in_hand.is_some());
    let step = w.site.component_reply(1, &second, &reply, 1, w.now).unwrap();
    assert_eq!(step.out, Err(Refused::ComponentHeld));
    let stored = Site::from_bytes(&step.store.expect("the request that was dropped is stored as dropped")).unwrap();
    assert!(stored.component_requests(1).is_empty() && w.site.component_requests(1).is_empty());
    assert_eq!((stored.legs()[0].pending, w.site.legs()[0].pending), (in_hand, in_hand));
    // Its request is gone, so the same reply again answers nothing.
    refuses(&mut w, Refused::State("no component was asked for"), |w| w.site.component_reply(1, &second, &reply, 1, w.now));
    // An operator who is refused loses nothing: the site holds nothing of what was carried.
    let carried = w.centres[0].issue_relay();
    refuses(&mut w, Refused::ComponentHeld, |w| w.site.component_relayed(1, &carried, w.now));
    // What is not a reply, or comes over an exchange the site cannot name, drops nothing.
    let (mut w, first, _, reply) = asked_twice();
    refuses(&mut w, Refused::Malformed("not a Minicrypt structure"), |w| w.site.component_reply(1, &first, &reply[1..], 1, w.now));
    refuses(&mut w, Refused::KexUnknown, |w| w.site.component_reply(1, &first, &reply, 16, w.now));
    assert_eq!(w.site.component_requests(1).len(), 2);
}

#[test]
fn a_change_that_has_come_is_not_waited_on() {
    // 6.10: "A site asks a centre for no component while it holds one from that centre unused,
    // or waits on a change of generation there." By the site's own clock the change has come
    // when its epoch begins, whether or not anything has stepped the chain since.
    let scheduled = || {
        let (mut w, _, request) = begun(1);
        let response = w.centres[0].activate(&request).unwrap();
        keep(w.site.activate_finish(1, &response, w.now).unwrap());
        let (g, e_eff, _, _) = inspect::scheduled(&w.site, 1).unwrap();
        assert_eq!(g, 2);
        (w, u64::from(e_eff) * HOUR)
    };
    let (mut w, comes) = scheduled();
    w.at(comes - 1);
    refuses(&mut w, Refused::ComponentHeld, |w| w.site.component_request(1, w.now, [1; 32], [2; 16]));
    w.at(comes);
    let request = keep(w.site.component_request(1, w.now, [1; 32], [2; 16]).unwrap());
    // The change was made on the way: the chain is of generation 2, and nothing is scheduled.
    assert!(inspect::scheduled(&w.site, 1).is_none());
    assert_eq!(inspect::chain(&w.site, 1).map(|c| c.0), Some(2));
    same_chain(&mut w);
    assert_eq!(w.site.component_requests(1), vec![request]);
    // The same for a component an operator carries.
    let (mut w, comes) = scheduled();
    let c = Component { asked_at: comes, ..w.centres[0].issue_relay() };
    w.at(comes - 1);
    refuses(&mut w, Refused::ComponentHeld, |w| w.site.component_relayed(1, &Component { asked_at: w.now, ..c }, w.now));
    w.at(comes);
    keep(w.site.component_relayed(1, &c, w.now).unwrap());
    assert!(inspect::scheduled(&w.site, 1).is_none() && inspect::pending(&w.site, 1).is_some());
    // And for a reply to a request that was built before the site waited. "A reply that comes
    // while the site holds a component or waits is refused, and its request is dropped as any
    // is." Once the change has come the site waits no more: the reply is the answer to its
    // request, which is dropped, and the component is taken or not on its age alone.
    let waiting = || {
        let mut w = world(1);
        let asked = keep(w.site.component_request(1, w.now, [1; 32], [2; 16]).unwrap());
        let reply = w.centres[0].issue_tls(&asked, 1, &online().public).unwrap();
        let c = w.centres[0].issue_relay();
        keep(w.site.component_relayed(1, &c, w.now).unwrap());
        let request = keep(w.site.activate_begin(1, w.now, w.rng.bytes()).unwrap());
        let response = w.centres[0].activate(&request).unwrap();
        keep(w.site.activate_finish(1, &response, w.now).unwrap());
        let comes = u64::from(inspect::scheduled(&w.site, 1).unwrap().1) * HOUR;
        (w, asked, reply, comes)
    };
    let (mut w, asked, reply, comes) = waiting();
    w.at(comes - 1);
    let step = w.site.component_reply(1, &asked, &reply, 1, w.now).unwrap();
    assert_eq!(step.out, Err(Refused::ComponentHeld));
    let stored = Site::from_bytes(&step.store.expect("the request that was dropped is stored as dropped")).unwrap();
    assert!(stored.component_requests(1).is_empty() && w.site.component_requests(1).is_empty());
    // The change is still waited on, and no component is in hand.
    assert!(inspect::scheduled(&w.site, 1).is_some() && inspect::pending(&w.site, 1).is_none());
    refuses(&mut w, Refused::State("no component was asked for"), |w| w.site.component_reply(1, &asked, &reply, 1, w.now));
    let (mut w, asked, reply, comes) = waiting();
    w.at(comes);
    let out = keep(w.site.component_reply(1, &asked, &reply, 1, w.now).unwrap());
    assert!(out.is_ok() || out == Err(Refused::ActivationEpoch), "{out:?}");
    assert!(inspect::scheduled(&w.site, 1).is_none() && w.site.component_requests(1).is_empty());
}

#[test]
fn a_site_keeps_at_most_eight_requests_for_a_centre() {
    let mut w = bare(2);
    for i in 0..8u8 {
        keep(w.site.component_request(1, w.now + u64::from(i), [i; 32], [i; 16]).unwrap());
    }
    refuses(&mut w, Refused::State("too many requests wait for a reply"), |w| w.site.component_request(1, w.now, [9; 32], [9; 16]));
    // The limit is for each centre, and forgetting makes room.
    assert!(w.site.component_request(2, w.now, [9; 32], [9; 16]).is_ok());
    keep(w.site.component_forget(1).unwrap());
    assert!(w.site.component_request(1, w.now, [9; 32], [9; 16]).is_ok());
}

#[test]
fn one_component_at_a_time() {
    // While a component is in hand, no other is taken or asked for.
    let (mut w, _, request) = begun(1);
    let other = Component { component_id: [9; 16], sk: [8; 32], asked_at: w.now, hop: 1, kex: NO_KEX };
    refuses(&mut w, Refused::ComponentHeld, |w| w.site.component_relayed(1, &other, w.now));
    refuses(&mut w, Refused::ComponentHeld, |w| w.site.component_request(1, w.now, [1; 32], [2; 16]));
    // While a change of generation is scheduled, the same.
    let response = w.centres[0].activate(&request).unwrap();
    keep(w.site.activate_finish(1, &response, w.now).unwrap());
    assert!(inspect::scheduled(&w.site, 1).is_some());
    refuses(&mut w, Refused::ComponentHeld, |w| w.site.component_relayed(1, &other, w.now));
    refuses(&mut w, Refused::ComponentHeld, |w| w.site.component_request(1, w.now, [1; 32], [2; 16]));
    // Once the change has taken effect, the next component is taken.
    w.later(2 * HOUR);
    keep(w.site.tick(w.now).unwrap());
    assert!(inspect::scheduled(&w.site, 1).is_none());
    let other = Component { asked_at: w.now, ..other };
    assert!(w.site.component_relayed(1, &other, w.now).is_ok());
}

#[test]
fn a_component_asked_for_ahead_of_the_clock_is_refused() {
    let mut w = bare(1);
    let mut c = w.centres[0].issue_relay();
    c.asked_at = w.now + 301;
    refuses(&mut w, Refused::AskedAhead, |w| w.site.component_relayed(1, &c, w.now));
    c.asked_at = w.now + 300;
    assert!(w.site.component_relayed(1, &c, w.now).is_ok());
}

#[test]
fn a_component_that_comes_after_its_last_epoch_is_refused() {
    // Asked for in epoch E0. The last epoch a request may be built in is E0 + 1.
    let mut w = bare(1);
    let c = w.centres[0].issue_relay();
    let after = (u64::from(E0) + 2) * HOUR;
    refuses(&mut w, Refused::ActivationEpoch, |w| w.site.component_relayed(1, &c, after));
    assert!(w.site.component_relayed(1, &c, after - 1).is_ok());
}

#[test]
fn observed_values_a_record_cannot_hold_are_refused() {
    let mut w = bare(1);
    let c = w.centres[0].issue_relay();
    for (hop, kex) in [(0u8, NO_KEX), (4, NO_KEX), (1, 16), (1, 254)] {
        refuses(&mut w, Refused::Input("observed values"), |w| w.site.component_relayed(1, &Component { hop, kex, ..Component { component_id: c.component_id, sk: c.sk, asked_at: c.asked_at, hop: 1, kex: NO_KEX } }, w.now));
    }
    for (hop, kex) in [(1u8, NO_KEX), (3, 15), (2, 0)] {
        let mut w = bare(1);
        assert!(w.site.component_relayed(1, &Component { component_id: c.component_id, sk: c.sk, asked_at: c.asked_at, hop, kex }, w.now).is_ok());
    }
}

// ------------------------------------------------------------------ building requests

#[test]
fn a_request_is_built_only_in_the_epoch_asked_or_the_next() {
    let mut w = bare(1);
    let c = w.centres[0].issue_relay();
    keep(w.site.component_relayed(1, &c, w.now).unwrap());
    let next = (u64::from(E0) + 1) * HOUR;
    refuses(&mut w, Refused::ActivationEpoch, |w| w.site.activate_begin(1, next + HOUR, [1; 32]));
    refuses(&mut w, Refused::NoCentre, |w| w.site.activate_begin(2, next, [1; 32]));
    let request = keep(w.site.activate_begin(1, next + HOUR - 1, [1; 32]).unwrap());
    assert_eq!(SiteActivateRequest::decode(&request).unwrap().e, E0 + 1);
}

#[test]
fn no_request_without_a_component() {
    let mut w = world(1);
    refuses(&mut w, Refused::State("no component in hand"), |w| w.site.activate_begin(1, w.now, [1; 32]));
    // A response that comes a second time finds nothing to answer.
    let (mut w, _, request) = begun(0);
    let response = w.centres[0].activate(&request).unwrap();
    keep(w.site.activate_finish(1, &response, w.now).unwrap());
    refuses(&mut w, Refused::State("no component in hand"), |w| w.site.activate_finish(1, &response, w.now));
}

#[test]
fn a_second_request_waits_for_a_later_epoch_and_there_is_no_third() {
    let (mut w, _, first) = begun(0);
    // In the epoch the first names: none.
    let end = (u64::from(E0) + 1) * HOUR;
    refuses(&mut w, Refused::SecondRequest, |w| w.site.activate_begin(1, end - 1, [2; 32]));
    // In the next: one.
    let second = keep(w.site.activate_begin(1, end, [2; 32]).unwrap());
    assert_eq!(SiteActivateRequest::decode(&second).unwrap().e, E0 + 1);
    // "A site MUST keep every request it has sent for a component, and MUST resend all".
    assert_eq!(w.site.activation_requests(1), vec![first, second]);
    refuses(&mut w, Refused::SecondRequest, |w| w.site.activate_begin(1, end + 1, [3; 32]));
}

#[test]
fn the_centre_may_answer_either_request() {
    for which in [0, 1] {
        let (mut w, _, _) = begun(1);
        w.at((u64::from(E0) + 1) * HOUR + 5);
        keep(w.site.activate_begin(1, w.now, w.rng.bytes()).unwrap());
        let requests = w.site.activation_requests(1);
        // The centre's clock is behind when it takes the first, and level when it takes the
        // second.
        w.centres[0].now = if which == 0 { T0 + 60 } else { w.now };
        let response = w.centres[0].activate(&requests[which]).expect("the centre accepts");
        let done = keep(w.site.activate_finish(1, &response, w.now).unwrap());
        assert_eq!((done.g, done.e_eff), (2, E0 + 2 + which as u32));
        // Both requests are done with.
        assert!(w.site.activation_requests(1).is_empty());
        w.at((u64::from(E0) + 4) * HOUR);
        keep(w.site.tick(w.now).unwrap());
        same_chain(&mut w);
        assert_eq!(inspect::chain(&w.site, 1).unwrap().0, 2);
    }
}

#[test]
fn a_later_request_proves_the_chain_key_and_carries_m() {
    let (w, c, request) = begun(1);
    let req = SiteActivateRequest::decode(&request).unwrap();
    let (_, e, sc, _) = inspect::chain(&w.site, 1).unwrap();
    assert_eq!(req.e, e);
    assert_eq!(req.site_auth.0, kdf::site_auth(&sc, &req.before_site_auth()));
    // "The site computes `m` when it builds the request."
    let m = *kdf::site_mix(&sc, &c.component_id);
    assert_eq!(inspect::pending(&w.site, 1), Some((c.component_id, c.sk, vec![(e, Some(m))])));
}

#[test]
fn a_clock_behind_the_chain_builds_nothing() {
    let (mut w, _, request) = begun(1);
    let response = w.centres[0].activate(&request).unwrap();
    keep(w.site.activate_finish(1, &response, w.now).unwrap());
    w.later(3 * HOUR);
    keep(w.site.tick(w.now).unwrap());
    let mut c = w.centres[0].issue_relay();
    c.asked_at = w.now - HOUR;
    keep(w.site.component_relayed(1, &c, w.now).unwrap());
    // The clock has gone back an hour. The chain has not.
    refuses(&mut w, Refused::State("the clock is behind the chain key"), |w| w.site.activate_begin(1, w.now - HOUR, [1; 32]));
    assert!(w.site.activate_begin(1, w.now, [1; 32]).is_ok());
}

#[test]
fn a_clock_a_century_ahead_is_refused() {
    let mut w = world(1);
    refuses(&mut w, Refused::Input("a clock a century ahead of the chain"), |w| w.site.tick(w.now + 1_000_001 * HOUR));
    // A million epochs exactly is stepped.
    let mut far = world(1);
    assert!(far.site.tick(far.now + 1_000_000 * HOUR).is_ok());
    assert_eq!(far.site.legs()[0].e, E0 + 1_000_000);
    refuses(&mut w, Refused::Input("a time beyond the last epoch"), |w| w.site.tick(u64::MAX));
    assert!(w.site.tick(w.now + 1000 * HOUR).is_ok());
}

// ------------------------------------------------------------------ checking the response

#[test]
fn a_response_whose_tag_fits_no_request_changes_nothing() {
    let (mut w, c, request) = begun(0);
    let good = w.centres[0].activate(&request).unwrap();
    // Under another key.
    let record = SiteComponentRecord::decode(&good[38..96]).unwrap();
    let forged = w.centres[0].respond_under(&request, &[7; 32], record.clone(), claim(2));
    refuses(&mut w, Refused::ActivationTag, |w| w.site.activate_finish(1, &forged, w.now));
    // For a request the site did not send.
    let mut other = request.clone();
    other[40] ^= 1;
    let forged = w.centres[0].respond(&other, &c.sk, record, claim(2));
    refuses(&mut w, Refused::ActivationTag, |w| w.site.activate_finish(1, &forged, w.now));
    // With one bit of the claim changed.
    let mut bent = good.clone();
    bent[97] ^= 1;
    refuses(&mut w, Refused::ActivationTag, |w| w.site.activate_finish(1, &bent, w.now));
    refuses(&mut w, Refused::Malformed("truncated"), |w| w.site.activate_finish(1, &good[..131], w.now));
    // "If a check fails it changes nothing and goes on resending."
    assert_eq!(w.site.activation_requests(1), vec![request]);
    assert!(w.site.activate_finish(1, &good, w.now).is_ok());
}

/// Forges a response with a good tag whose record `change` has altered.
fn forged(w: &mut World, c: &Component, request: &[u8], change: impl FnOnce(&mut SiteComponentRecord)) -> Vec<u8> {
    let mut record = w.centres[0].record_for(request);
    let ak = kdf::site_activation_key(&c.sk, 1, &w.site.site_id(), &c.component_id);
    change(&mut record);
    w.centres[0].respond_under(request, &ak, record, claim(2))
}

#[test]
fn the_record_names_this_component_and_this_site() {
    let (mut w, c, request) = begun(0);
    let r = forged(&mut w, &c, &request, |r| r.component_id = Bytes([5; 16]));
    refuses(&mut w, Refused::RecordComponent, |w| w.site.activate_finish(1, &r, w.now));
    let r = forged(&mut w, &c, &request, |r| r.site_id = Bytes([5; 16]));
    refuses(&mut w, Refused::RecordSite, |w| w.site.activate_finish(1, &r, w.now));
    let r = forged(&mut w, &c, &request, |_| {});
    assert!(w.site.activate_finish(1, &r, w.now).is_ok());
}

#[test]
fn the_record_shows_the_observed_values_of_the_request() {
    let changes: [fn(&mut SiteComponentRecord); 3] = [
        |r| r.hop = 2,
        |r| r.kex_bit = 1,
        |r| {
            r.path = path::TLS;
            r.hop = 3;
            r.kex_bit = 1;
            r.operator_level = 0;
        },
    ];
    for change in changes {
        let (mut w, c, request) = begun(0);
        let r = forged(&mut w, &c, &request, change);
        refuses(&mut w, Refused::RecordObserved, |w| w.site.activate_finish(1, &r, w.now));
    }
}

#[test]
fn the_epoch_of_a_first_key_follows_from_the_request() {
    // "`E_eff` is `E` or `E - 1` for a first component".
    for (e_eff, ok) in [(E0 + 1, false), (E0, true), (E0 - 1, true), (E0 - 2, false), (0, false)] {
        let (mut w, c, request) = begun(0);
        let r = forged(&mut w, &c, &request, |r| r.e_eff = e_eff);
        if ok {
            let done = keep(w.site.activate_finish(1, &r, w.now).unwrap());
            assert_eq!(done.e_eff, e_eff);
            // The chain stands at the present epoch, whichever epoch it began in.
            assert_eq!(inspect::chain(&w.site, 1).map(|c| (c.0, c.1, c.3)), Some((1, E0, e_eff)));
        } else {
            refuses(&mut w, Refused::RecordEpoch, |w| w.site.activate_finish(1, &r, w.now));
        }
    }
}

#[test]
fn the_epoch_of_a_later_key_follows_from_the_request() {
    // "and `E + 2` or `E + 1` for a later one. A site MUST refuse a response that holds any
    // other value."
    for (e_eff, ok) in [(E0 + 3, false), (E0 + 2, true), (E0 + 1, true), (E0, false)] {
        let (mut w, c, request) = begun(1);
        let r = forged(&mut w, &c, &request, |r| r.e_eff = e_eff);
        if ok {
            assert!(w.site.activate_finish(1, &r, w.now).is_ok());
            assert_eq!(inspect::scheduled(&w.site, 1).map(|s| (s.0, s.1)), Some((2, e_eff)));
        } else {
            refuses(&mut w, Refused::RecordEpoch, |w| w.site.activate_finish(1, &r, w.now));
        }
    }
}

#[test]
fn the_generation_is_one_for_a_first_key_and_one_more_for_a_later() {
    for (n, g, ok) in [(0u16, 0u32, false), (0, 2, false), (0, 1, true), (1, 1, false), (1, 3, false), (1, 2, true)] {
        let (mut w, c, request) = begun(n);
        let r = forged(&mut w, &c, &request, |r| r.g = g);
        if ok {
            assert_eq!(keep(w.site.activate_finish(1, &r, w.now).unwrap()).g, g);
        } else {
            refuses(&mut w, Refused::RecordGeneration, |w| w.site.activate_finish(1, &r, w.now));
        }
    }
}

// ------------------------------------------------------------------ generations and epochs

#[test]
fn the_old_generation_carries_on_until_the_new_takes_effect() {
    let mut w = world(1);
    let done = w.activate(0).unwrap();
    assert_eq!((done.g, done.e_eff), (2, E0 + 2));
    // `m` and `sk` are kept until the new chain key is computed.
    assert!(inspect::scheduled(&w.site, 1).is_some());
    same_chain(&mut w);
    w.later(HOUR);
    keep(w.site.tick(w.now).unwrap());
    same_chain(&mut w);
    assert_eq!(inspect::chain(&w.site, 1).map(|c| (c.0, c.1, c.3)), Some((1, E0 + 1, E0)));
    w.later(HOUR);
    keep(w.site.tick(w.now).unwrap());
    same_chain(&mut w);
    assert_eq!(inspect::chain(&w.site, 1).map(|c| (c.0, c.1, c.3)), Some((2, E0 + 2, E0 + 2)));
    // "Each side MUST delete `m` and `sk` as soon as it has computed the new chain key."
    assert!(inspect::scheduled(&w.site, 1).is_none());
    // The ticket key of the epoch before is the old generation's.
    assert_eq!(inspect::old_ticket_key(&w.site, 1).map(|o| (o.0, o.1, o.3)), Some((1, E0 + 1, E0)));
}

#[test]
fn a_response_that_arrives_after_its_epoch_is_still_good() {
    let (mut w, _, request) = begun(1);
    let response = w.centres[0].activate(&request).unwrap();
    // Five epochs pass before the response arrives. The site steps the old chain meanwhile.
    w.later(5 * HOUR);
    keep(w.site.tick(w.now).unwrap());
    assert_eq!(inspect::chain(&w.site, 1).map(|c| (c.0, c.1)), Some((1, E0 + 5)));
    let done = keep(w.site.activate_finish(1, &response, w.now).unwrap());
    assert_eq!((done.g, done.e_eff), (2, E0 + 2));
    // "The site computes the chain key at `E_eff` and steps forward to the present."
    same_chain(&mut w);
    assert_eq!(inspect::chain(&w.site, 1).map(|c| (c.0, c.1, c.3)), Some((2, E0 + 5, E0 + 2)));
    assert!(inspect::scheduled(&w.site, 1).is_none());
    // The ticket key kept for the epoch before is of the new generation.
    assert_eq!(inspect::old_ticket_key(&w.site, 1).map(|o| (o.0, o.1)), Some((2, E0 + 4)));
}

#[test]
fn a_clock_that_went_back_keeps_no_ticket_key_of_the_generation_before() {
    let (mut w, _, request) = begun(1);
    let response = w.centres[0].activate(&request).unwrap();
    // The change is for epoch E0 + 2. The site steps the old chain to E0 + 3 meanwhile, and
    // keeps the old generation's ticket key of E0 + 2.
    w.later(3 * HOUR);
    keep(w.site.tick(w.now).unwrap());
    assert_eq!(inspect::old_ticket_key(&w.site, 1).map(|o| (o.0, o.1)), Some((1, E0 + 2)));
    // The response arrives, and the clock reads an hour less. In epoch E0 + 2 the new
    // generation is in effect, so that key opens nothing and is not kept.
    let done = keep(w.site.activate_finish(1, &response, w.now - HOUR).unwrap());
    assert_eq!((done.g, done.e_eff), (2, E0 + 2));
    assert_eq!(inspect::chain(&w.site, 1).map(|c| (c.0, c.1, c.3)), Some((2, E0 + 2, E0 + 2)));
    assert!(inspect::old_ticket_key(&w.site, 1).is_none());
}

#[test]
fn a_response_that_arrives_in_its_epoch_keeps_the_old_key_of_the_epoch_before() {
    let (mut w, _, request) = begun(1);
    let response = w.centres[0].activate(&request).unwrap();
    w.at((u64::from(E0) + 2) * HOUR + 10);
    keep(w.site.tick(w.now).unwrap());
    keep(w.site.activate_finish(1, &response, w.now).unwrap());
    same_chain(&mut w);
    assert_eq!(inspect::old_ticket_key(&w.site, 1).map(|o| (o.0, o.1)), Some((1, E0 + 1)));
}

#[test]
fn the_chain_steps_by_the_clock_and_deletes_what_is_behind() {
    let mut w = world(1);
    let (_, _, sc0, _) = inspect::chain(&w.site, 1).unwrap();
    assert_eq!(inspect::old_ticket_key(&w.site, 1), None);
    let end = (u64::from(E0) + 1) * HOUR;
    // Nothing changes inside the epoch.
    assert!(w.site.tick(end - 1).unwrap().store.is_none());
    keep(w.site.tick(end).unwrap());
    assert_eq!(inspect::chain(&w.site, 1), Some((1, E0 + 1, *kdf::site_epoch(&sc0), E0)));
    // "`TK_E` 900 seconds after epoch E ends."
    assert_eq!(inspect::old_ticket_key(&w.site, 1), Some((1, E0, *kdf::ticket_key(&sc0, 1), E0)));
    keep(w.site.tick(end + 899).unwrap());
    assert!(inspect::old_ticket_key(&w.site, 1).is_some());
    keep(w.site.tick(end + 900).unwrap());
    assert_eq!(inspect::old_ticket_key(&w.site, 1), None);
}
