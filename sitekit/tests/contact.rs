//! Section 7.5: first contact as the site processes it, and the cases of 7.7. Every refusal,
//! with the nearest case that is not refused.

mod common;

use common::*;
use minicrypt_core::kdf;
use minicrypt_core::prim::h;
use minicrypt_core::structs::{mode, AssuranceRecord, FirstContactResponse, LegClaim, TicketBody, Wire, KEX_HYBRID, NO_KEX};
use minicrypt_core::wire::Bytes;
use minicrypt_sitekit::assurance::{Breach, SitePolicy, View, NOT_ENDED};
use minicrypt_sitekit::{inspect, ContactRandom, Refused, Site};

const F: u8 = 1;
const T: u8 = 2;

fn policy(w: &mut World, change: impl FnOnce(&mut SitePolicy)) {
    let mut p = default_policy();
    change(&mut p);
    keep(inspect::set_config(&mut w.site, 1, p, 3));
}

fn set_view(w: &mut World, change: impl FnOnce(&mut View)) {
    let mut v = w.site.view().clone();
    change(&mut v);
    keep(inspect::set_view(&mut w.site, v));
}

/// Sends a request, and expects the refusal named with nothing stored.
fn refused(w: &mut World, c: &Contact, want: Refused) {
    let sent = c.build();
    refuses(w, want, |w| w.first_contact(&sent));
}

fn accepted(w: &mut World, c: &Contact) -> Paired {
    let sent = c.build();
    let response = w.first_contact(&sent).expect("accepted");
    sent.finish(&response, &online().public).expect("the device accepts the response")
}

// ------------------------------------------------------------------ what a first contact makes

#[test]
fn tickets_issued_at_different_times_give_the_earliest_date_and_the_latest_expiry() {
    // 7.5: `established_at` is the earliest `issued_at`, and what is stored is kept until 600
    // seconds after the latest `expires_at`. One centre's clock is 50 seconds ahead here,
    // first the second centre's and then the first's.
    for late in [1, 0] {
        let mut w = world(2);
        w.centres[late].now = T0 + 50;
        // The device claims level 3 for each leg, and the centres claim 2 for the site.
        w.device_claim = claim(3);
        let sent = w.contact(&[0, 1], F, false).build();
        let response = w.first_contact(&sent).unwrap();
        let p = sent.finish(&response, &online().public).unwrap();
        let ar = AssuranceRecord::decode(&p.ar).unwrap();
        assert_eq!(ar.established_at, T0);
        // Step 7: each leg carries both claims, each as its ticket gave it.
        for leg in &ar.legs {
            assert_eq!((leg.device_claim.clone(), leg.site_claim.clone()), (claim(3), claim(2)));
        }
        let until = T0 + 50 + 600 + 600;
        let kept: Vec<u64> = inspect::replay_entries(&w.site).iter().map(|e| e.2).collect();
        assert_eq!(kept, vec![until, until]);
        assert_eq!(inspect::stored_responses(&w.site), vec![(h(&sent.bytes), until, response)]);
    }
}

#[test]
fn a_first_contact_clears_what_time_has_ended() {
    // No tick comes between the two requests. The second finds the first one's replay entry
    // and stored response past their time, and removes them before it stores its own.
    let mut w = world(1);
    let first = w.contact(&[0], T, false).build();
    w.first_contact(&first).unwrap();
    assert_eq!((inspect::replay_entries(&w.site).len(), inspect::stored_responses(&w.site).len()), (1, 1));
    w.later(1200);
    let c = w.contact(&[0], T, false);
    let second = c.build();
    let response = w.first_contact(&second).unwrap();
    assert_eq!(inspect::stored_responses(&w.site), vec![(h(&second.bytes), w.now + 1200, response)]);
    assert_eq!(inspect::replay_entries(&w.site), vec![(1, c.grants[0].ticket.ticket_id.0, w.now + 1200)]);
}

#[test]
fn a_pairing_under_profile_t_in_symmetric_only_mode() {
    let mut w = world(1);
    let c = w.contact(&[0], T, false);
    let sent = c.build();
    let response = w.first_contact(&sent).unwrap();
    let p = sent.finish(&response, &online().public).unwrap();
    // 7.6: never the all-zero value.
    assert_ne!(p.pairing_id, [0; 16]);
    let resp = FirstContactResponse::decode(&response, false).unwrap();
    assert_eq!((resp.fc_hash.0, resp.cert_id.0, resp.sig_alg), (h(&sent.bytes), CERT_ID, 3));
    // The site holds the key the device derives, as a pending pairing at generation 0.
    assert_eq!(inspect::pair_key(&w.site, &p.pairing_id), Some(p.pk));
    let view = w.site.pairing(&p.pairing_id).unwrap();
    assert_eq!((view.mode, view.generation, view.active, view.records), (mode::SYMMETRIC_ONLY, 0, false, 1));
    // The record: the effective policy, the earliest `issued_at`, and the site's own account of
    // each leg.
    let ar = AssuranceRecord::decode(&p.ar).unwrap();
    assert_eq!((ar.profile, ar.mode, ar.tolerance, ar.min_centres, ar.min_assurance, ar.max_age_days), (T, 2, 0, 1, 0, 0));
    assert_eq!((ar.established_at, ar.hybrid_flag, ar.kex_bit, ar.identity_hash.0), (T0, 0, NO_KEX, w.site.identity_hash()));
    // Step 8: the record names the pairing the response names.
    assert_eq!((ar.pairing_id.0, resp.pairing_id.0), (p.pairing_id, p.pairing_id));
    let leg = &ar.legs[0];
    assert_eq!((leg.centre_id, leg.g, leg.e, leg.e_eff, leg.device_claim.clone(), leg.site_claim.clone()), (1, 1, E0, E0, claim(2), claim(2)));
    assert_eq!(w.site.history(&p.pairing_id), Some(vec![p.ar.clone()]));
    // "Replay entries and stored responses are kept until 600 seconds after the latest ticket
    // expiry".
    assert_eq!(inspect::replay_entries(&w.site), vec![(1, c.grants[0].ticket.ticket_id.0, T0 + 1200)]);
    assert_eq!(inspect::stored_responses(&w.site), vec![(h(&sent.bytes), T0 + 1200, response)]);
}

#[test]
fn a_pairing_under_profile_f_in_hybrid_mode() {
    let mut w = world(2);
    let c = w.contact(&[0, 1], F, true);
    let sent = c.build();
    let response = w.first_contact(&sent).unwrap();
    let p = sent.finish(&response, &online().public).expect("the device completes the exchange");
    assert_eq!(inspect::pair_key(&w.site, &p.pairing_id), Some(p.pk));
    let ar = AssuranceRecord::decode(&p.ar).unwrap();
    // 7.1: "Under F a value below 2 is read as 2."
    assert_eq!((ar.profile, ar.mode, ar.min_centres, ar.hybrid_flag, ar.kex_bit, ar.legs.len()), (F, mode::HYBRID, 2, 1, KEX_HYBRID, 2));
    assert_eq!(inspect::replay_entries(&w.site).len(), 2);
}

#[test]
fn the_site_writes_its_own_account_of_the_epoch_its_key_began() {
    // The centre's clock is an epoch behind when it accepts the first component.
    let mut w = bare(1);
    w.centres[0].now = T0 - HOUR;
    let done = w.activate(0).unwrap();
    assert_eq!(done.e_eff, E0 - 1);
    w.at(T0);
    let p = w.pair();
    assert_eq!(AssuranceRecord::decode(&p.ar).unwrap().legs[0].e_eff, E0 - 1);
}

#[test]
fn a_retry_returns_the_stored_bytes_and_builds_nothing() {
    let mut w = world(1);
    let sent = w.contact(&[0], T, true).build();
    let first = w.first_contact(&sent).unwrap();
    let before = w.site.to_bytes();
    // Other random bytes, a later time: the same response, and nothing to store.
    w.later(300);
    let random = w.random();
    let again = w.site.first_contact(&sent.bytes, w.now, &random).unwrap();
    assert!(again.store.is_none());
    assert_eq!(again.out, first);
    assert!(w.site.to_bytes() == before);
    assert_eq!(w.site.pairing_ids().len(), 1);
    // Until 600 seconds after the latest expiry. Then the response is gone, and the request
    // is one whose tickets have expired.
    let until = T0 + 1200;
    let random = w.random();
    assert_eq!(w.site.first_contact(&sent.bytes, until - 1, &random).unwrap().out, first);
    refuses(&mut w, Refused::TicketLate, |w| w.site.first_contact(&sent.bytes, until, &random));
    keep(w.site.tick(until).unwrap());
    assert!(inspect::stored_responses(&w.site).is_empty() && inspect::replay_entries(&w.site).is_empty());
}

#[test]
fn a_pairing_still_pending_after_24_hours_is_deleted() {
    let mut w = world(1);
    let p = w.pair();
    keep(w.site.tick(T0 + 86_399).unwrap());
    assert!(w.site.pairing(&p.pairing_id).is_some());
    keep(w.site.tick(T0 + 86_400).unwrap());
    assert!(w.site.pairing(&p.pairing_id).is_none());
    // An active one stays.
    let mut w = world(1);
    let (p, _) = w.paired();
    keep(w.site.tick(T0 + 86_400).unwrap());
    assert!(w.site.pairing(&p.pairing_id).is_some());
}

// ------------------------------------------------------------------ before any step

#[test]
fn a_site_with_no_record_has_no_policy_and_pairs_nobody() {
    let mut w = world(1);
    let sent = w.contact(&[0], T, false).build();
    let mut site = Site::new(NAME, &identity().identity().unwrap()).unwrap();
    let random = w.random();
    assert_eq!(site.first_contact(&sent.bytes, T0, &random).err(), Some(Refused::NoRecord));
}

#[test]
fn a_request_that_does_not_decode_is_refused() {
    let mut w = world(1);
    let sent = w.contact(&[0], T, false).build();
    let random = w.random();
    refuses(&mut w, Refused::Malformed("truncated"), |w| w.site.first_contact(&sent.bytes[..sent.bytes.len() - 1], w.now, &random));
    // Mode 2 with a hybrid input is a row the decoder already refuses (12.1).
    let mut c = w.contact(&[0], T, true);
    c.mode = mode::SYMMETRIC_ONLY;
    refused(&mut w, &c, Refused::Malformed("hybrid_flag 1 goes with mode 1"));
}

// ------------------------------------------------------------------ step 2

#[test]
fn step_2_the_head_names_this_site() {
    let mut w = world(1);
    let mut c = w.contact(&[0], T, false);
    c.site_id[0] ^= 1;
    refused(&mut w, &c, Refused::SiteId);
    c.site_id[0] ^= 1;
    accepted(&mut w, &c);
}

/// Step 2: "the profile is 1 or 2". It is the decoder's check (12.8), made before any step.
#[test]
fn step_2_the_profile_of_the_head_is_1_or_2() {
    for profile in [0u8, 3, 255] {
        let mut w = world(1);
        let mut c = w.contact(&[0], T, false);
        c.profile = profile;
        c.inner.profile = profile;
        let stored = w.site.to_bytes();
        assert!(matches!(w.first_contact(&c.build()).err(), Some(Refused::Malformed(_))), "{profile}");
        assert!(w.site.to_bytes() == stored);
    }
}

#[test]
fn step_2_the_mode_and_the_hybrid_input_go_together() {
    let mut w = world(1);
    // Hybrid mode with no hybrid input fits no row for a new pairing.
    let mut c = w.contact(&[0], T, false);
    c.mode = mode::HYBRID;
    refused(&mut w, &c, Refused::ModeRow);
    c.mode = mode::SYMMETRIC_ONLY;
    accepted(&mut w, &c);
}

#[test]
fn step_2_a_site_refuses_a_mode_it_does_not_run() {
    for (modes, hybrid, ok) in [(1u8, true, false), (1, false, true), (2, false, false), (2, true, true), (0, false, false), (0, true, false)] {
        let mut w = world(1);
        keep(inspect::set_config(&mut w.site, 1, default_policy(), modes));
        let c = w.contact(&[0], T, hybrid);
        if ok {
            accepted(&mut w, &c);
        } else {
            refused(&mut w, &c, Refused::ModeNotRun);
        }
    }
}

#[test]
fn no_new_pairing_in_hybrid_mode_while_a_break_is_declared() {
    let mut w = world(1);
    set_view(&mut w, |v| v.flags = 1);
    let c = w.contact(&[0], T, true);
    refused(&mut w, &c, Refused::BreakDeclared);
    let c = w.contact(&[0], T, false);
    accepted(&mut w, &c);
    // Another bit of the table's flags declares nothing.
    set_view(&mut w, |v| v.flags = 2);
    let c = w.contact(&[0], T, true);
    accepted(&mut w, &c);
}

// ------------------------------------------------------------------ step 3

#[test]
fn step_3_each_ticket_names_this_site() {
    let mut w = world(1);
    w.centres[0].lie.head_site = Some([3; 16]);
    let c = w.contact(&[0], T, false);
    refused(&mut w, &c, Refused::TicketSite);
}

#[test]
fn step_3_tickets_are_in_strictly_ascending_order_of_centre() {
    let mut w = world(2);
    let mut c = w.contact(&[0, 1], F, false);
    c.grants.reverse();
    refused(&mut w, &c, Refused::TicketOrder);
    c.grants.reverse();
    // One centre twice.
    let mut twice = c.clone();
    twice.grants[1] = twice.grants[0].clone();
    refused(&mut w, &twice, Refused::TicketOrder);
    accepted(&mut w, &c);
}

#[test]
fn step_3_under_profile_t_there_is_exactly_one_ticket() {
    let mut w = world(2);
    let mut c = w.contact(&[0, 1], T, false);
    refused(&mut w, &c, Refused::TicketCount);
    c.grants.truncate(1);
    accepted(&mut w, &c);
}

// ------------------------------------------------------------------ step 4

#[test]
fn step_4_a_ticket_of_a_centre_the_site_does_not_use_is_refused() {
    let mut w = world(2);
    set_view(&mut w, |v| v.stopped = vec![2]);
    let c = w.contact(&[1], T, false);
    refused(&mut w, &c, Refused::CentreInactive);
    let c = w.contact(&[0], T, false);
    accepted(&mut w, &c);
}

#[test]
fn step_4_a_ticket_naming_another_generation_or_epoch_is_refused() {
    type Lie = fn(&mut TicketLie);
    let lies: [Lie; 5] = [
        |l| l.g = Some(2),
        |l| l.g = Some(0),
        // "A site whose clock is slow refuses tickets for the new epoch until its own clock
        // reaches it."
        |l| l.e = Some(E0 + 1),
        // No key of the epoch before is held: the key began in this one.
        |l| l.e = Some(E0 - 1),
        // A centre the site has no key at.
        |l| l.head_centre = Some(9),
    ];
    for lie in lies {
        let mut w = world(1);
        lie(&mut w.centres[0].lie);
        let c = w.contact(&[0], T, false);
        refused(&mut w, &c, Refused::TicketKey);
    }
}

#[test]
fn step_4_the_key_of_the_epoch_before_opens_tickets_for_900_seconds() {
    let end = (u64::from(E0) + 1) * HOUR;
    for (now, want) in [(end + 899, None), (end + 900, Some(Refused::TicketKey))] {
        let mut w = world(1);
        // A ticket of epoch E0, dated so that its own times allow both moments.
        w.centres[0].lie.issued_at = Some(end + 300);
        let c = w.contact(&[0], T, false);
        assert_eq!(c.grants[0].ticket.e, E0);
        w.at(now);
        match want {
            None => drop(accepted(&mut w, &c)),
            Some(r) => refused(&mut w, &c, r),
        }
    }
}

#[test]
fn step_4_after_a_change_of_generation_both_keys_open_tickets() {
    let mut w = world(1);
    w.activate(0).unwrap();
    let change = (u64::from(E0) + 2) * HOUR;
    // A ticket of the old generation, issued ten seconds before the change.
    w.at(change - 10);
    let old = w.contact(&[0], T, false);
    assert_eq!((old.grants[0].ticket.g, old.grants[0].ticket.e), (1, E0 + 1));
    // And one of the new, ten seconds after.
    w.at(change + 10);
    let new = w.contact(&[0], T, false);
    assert_eq!((new.grants[0].ticket.g, new.grants[0].ticket.e), (2, E0 + 2));
    let a = accepted(&mut w, &old);
    let b = accepted(&mut w, &new);
    // Each record names the generation of its ticket, and the epoch that generation began.
    let legs = |p: &Paired| AssuranceRecord::decode(&p.ar).unwrap().legs[0].clone();
    assert_eq!((legs(&a).g, legs(&a).e_eff, legs(&b).g, legs(&b).e_eff), (1, E0, 2, E0 + 2));
    // The old generation for the present epoch is refused.
    w.centres[0].lie.g = Some(1);
    let c = w.contact(&[0], T, false);
    refused(&mut w, &c, Refused::TicketKey);
}

#[test]
fn step_4_a_ticket_that_does_not_open_is_refused() {
    let mut w = world(1);
    w.centres[0].lie.key = Some([4; 32]);
    let c = w.contact(&[0], T, false);
    refused(&mut w, &c, Refused::TicketOpen);
    // One that opens to a body that is none: a level of 9.
    let mut w = world(1);
    let mut body = TicketBody { k_c: Bytes([1; 32]), bind: Bytes([2; 32]), device_claim: claim(2), site_claim: claim(2), policy_version: 0, issued_at: T0, expires_at: T0 + 600 }.to_bytes_unchecked();
    body[64] = 9;
    w.centres[0].lie.body = Some(body);
    let c = w.contact(&[0], T, false);
    refused(&mut w, &c, Refused::TicketOpen);
    // A ticket with one bit of its head changed opens under no key.
    let mut w = world(1);
    let mut c = w.contact(&[0], T, false);
    c.grants[0].ticket.ticket_id.0[0] ^= 1;
    refused(&mut w, &c, Refused::TicketOpen);
}

#[test]
fn step_4_the_ticket_is_bound_to_the_request() {
    let mut w = world(1);
    w.centres[0].lie.bind = Some([6; 32]);
    let c = w.contact(&[0], T, false);
    refused(&mut w, &c, Refused::TicketBind);
}

#[test]
fn step_4_a_ticket_under_an_older_policy_table_is_refused() {
    for (version, ok) in [(4u32, false), (5, true), (6, true)] {
        let mut w = world(1);
        set_view(&mut w, |v| v.policy_version = 5);
        w.centres[0].policy_version = version;
        let c = w.contact(&[0], T, false);
        if ok {
            accepted(&mut w, &c);
        } else {
            refused(&mut w, &c, Refused::PolicyVersion);
        }
    }
}

#[test]
fn step_4_a_ticket_lives_600_seconds_exactly() {
    for (life, ok) in [(599u64, false), (601, false), (0, false), (600, true)] {
        let mut w = world(1);
        w.centres[0].lie.life = Some(life);
        let c = w.contact(&[0], T, false);
        if ok {
            accepted(&mut w, &c);
        } else {
            refused(&mut w, &c, Refused::TicketLife);
        }
    }
    // An `issued_at` so large that the sum wraps is no ticket either.
    let mut w = world(1);
    w.centres[0].lie.issued_at = Some(u64::MAX - 100);
    let c = w.contact(&[0], T, false);
    refused(&mut w, &c, Refused::TicketLife);
}

#[test]
fn step_4_the_clock_is_within_300_seconds_of_the_tickets_times() {
    // "no more than 300 seconds before `issued_at`"
    for (ahead, want) in [(301u64, Some(Refused::TicketEarly)), (300, None)] {
        let mut w = world(1);
        w.centres[0].lie.issued_at = Some(T0 + ahead);
        let c = w.contact(&[0], T, false);
        match want {
            Some(r) => refused(&mut w, &c, r),
            None => drop(accepted(&mut w, &c)),
        }
    }
    // "and no more than 300 after `expires_at`."
    for (after, want) in [(901u64, Some(Refused::TicketLate)), (900, None)] {
        let mut w = world(1);
        let c = w.contact(&[0], T, false);
        w.at(T0 + after);
        match want {
            Some(r) => refused(&mut w, &c, r),
            None => drop(accepted(&mut w, &c)),
        }
    }
}

// ------------------------------------------------------------------ step 5

#[test]
fn step_5_a_ticket_is_spent_once() {
    let mut w = world(2);
    let c = w.contact(&[0, 1], F, false);
    accepted(&mut w, &c);
    // The same tickets in another request: another nonce, so another hash.
    let mut again = c.clone();
    again.device_nonce[0] ^= 1;
    refused(&mut w, &again, Refused::Replay);
    // One spent ticket beside a fresh one.
    let mut mixed = w.contact(&[0, 1], F, false);
    let fresh = mixed.clone();
    mixed.grants[1] = c.grants[1].clone();
    mixed.bind = c.bind;
    mixed.grants[0] = w.centres[0].ticket(c.bind, &claim(2));
    refused(&mut w, &mixed, Refused::Replay);
    accepted(&mut w, &fresh);
}

// ------------------------------------------------------------------ step 6

#[test]
fn step_6_the_sealed_part_opens_under_the_root_of_these_tickets() {
    let mut w = world(1);
    let mut c = w.contact(&[0], T, false);
    c.seal_key = Some([5; 32]);
    refused(&mut w, &c, Refused::SealedOpen);
    // It opens, to a policy that is none: a profile of 7.
    c.seal_key = None;
    let mut inner = c.inner.to_bytes_unchecked();
    inner[0] = 7;
    c.inner_bytes = Some(inner);
    refused(&mut w, &c, Refused::SealedOpen);
    // A device that does not hold the contribution cannot seal it: another `k_c`.
    c.inner_bytes = None;
    c.grants[0].k_c[0] ^= 1;
    refused(&mut w, &c, Refused::SealedOpen);
    c.grants[0].k_c[0] ^= 1;
    // The head is the associated data: another identity key in `ctx_pair` gives another root.
    c.identity_hash[0] ^= 1;
    refused(&mut w, &c, Refused::SealedOpen);
    c.identity_hash[0] ^= 1;
    accepted(&mut w, &c);
}

#[test]
fn step_6_the_sealed_profile_is_the_profile_of_the_head() {
    // "A device could ask under profile T with one ticket and seal a policy naming F."
    let mut w = world(1);
    let mut c = w.contact(&[0], T, false);
    c.inner.profile = F;
    refused(&mut w, &c, Refused::SealedProfile);
    let mut w = world(2);
    let mut c = w.contact(&[0, 1], F, false);
    c.inner.profile = T;
    refused(&mut w, &c, Refused::SealedProfile);
}

#[test]
fn step_6_a_refresh_outside_a_session_is_refused() {
    let mut w = world(1);
    let p = w.pair();
    let mut c = w.contact(&[0], T, false);
    c.inner.refresh_of = Bytes(p.pairing_id);
    refused(&mut w, &c, Refused::RefreshOutside);
    // With one bit set in `refresh_of`, whatever pairing that names.
    c.inner.refresh_of = Bytes([0; 16]);
    c.inner.refresh_of.0[15] = 1;
    refused(&mut w, &c, Refused::RefreshOutside);
    c.inner.refresh_of = Bytes([0; 16]);
    accepted(&mut w, &c);
}

// ------------------------------------------------------------------ step 7

#[test]
fn step_7_tickets_come_from_min_centres_distinct_operators() {
    // Under F, two centres of one operator are one contribution.
    let mut w = world(2);
    set_view(&mut w, |v| v.operators = vec![(1, 7), (2, 7)]);
    let c = w.contact(&[0, 1], F, false);
    refused(&mut w, &c, Refused::Operators);
    set_view(&mut w, |v| v.operators = vec![(1, 7), (2, 8)]);
    accepted(&mut w, &c);
    // "A centre the manifest does not name has no operator known, and all such centres count
    // as one."
    let mut w = world(2);
    set_view(&mut w, |v| v.operators = vec![]);
    let c = w.contact(&[0, 1], F, false);
    refused(&mut w, &c, Refused::Operators);
    set_view(&mut w, |v| v.operators = vec![(2, 8)]);
    accepted(&mut w, &c);
    // Under F one ticket is never enough, whatever either side asks.
    let mut w = world(1);
    let c = w.contact(&[0], F, false);
    refused(&mut w, &c, Refused::Operators);
}

#[test]
fn step_7_the_count_is_held_to_the_stricter_of_the_two_policies() {
    // The device seals `min_centres` 2 under profile T, beside one ticket.
    let mut w = world(1);
    let mut c = w.contact(&[0], T, false);
    c.inner.min_centres = 2;
    refused(&mut w, &c, Refused::Operators);
    c.inner.min_centres = 1;
    accepted(&mut w, &c);
    // The site asks for three under F, and gets two.
    let mut w = world(3);
    policy(&mut w, |p| p.min_centres = 3);
    let c = w.contact(&[0, 1], F, false);
    refused(&mut w, &c, Refused::Operators);
    let c = w.contact(&[0, 1, 2], F, false);
    let p = accepted(&mut w, &c);
    assert_eq!(AssuranceRecord::decode(&p.ar).unwrap().min_centres, 3);
}

#[test]
fn step_7_a_breach_that_touches_a_leg_refuses_the_request() {
    let breach = |start: u64, end: u64| Breach { centre_id: 2, start, end };
    // The key at centre 2 is generation 1 and began in E0, so it was asked for no earlier
    // than the start of E0 - 1.
    let asked_from = (u64::from(E0) - 1) * HOUR;
    let cases = [
        // A breach that has not ended touches the leg.
        (breach(T0 - 10, NOT_ENDED), false),
        // "A breach that began more than 1,200 seconds after `established_at` does not".
        (breach(T0 + 1200, NOT_ENDED), false),
        (breach(T0 + 1201, NOT_ENDED), true),
        // One that ended touches it unless the key was renewed since: asked for more than 300
        // seconds after the end.
        (breach(asked_from - 5000, asked_from - 300), false),
        (breach(asked_from - 5000, asked_from - 301), true),
    ];
    for (b, ok) in cases {
        let mut w = world(2);
        set_view(&mut w, |v| v.breaches = vec![b]);
        let c = w.contact(&[0, 1], F, false);
        if ok {
            accepted(&mut w, &c);
        } else {
            refused(&mut w, &c, Refused::BreachedLeg);
            // The other centre's ticket alone is no breach, and under T is enough.
            let c = w.contact(&[0], T, false);
            accepted(&mut w, &c);
        }
    }
}

#[test]
fn step_7_a_level_below_min_assurance_is_refused() {
    for (min, ok) in [(3u8, false), (2, true)] {
        let mut w = world(1);
        policy(&mut w, |p| p.min_assurance = min);
        let c = w.contact(&[0], T, false);
        if ok {
            let p = accepted(&mut w, &c);
            assert_eq!(AssuranceRecord::decode(&p.ar).unwrap().min_assurance, 2);
        } else {
            refused(&mut w, &c, Refused::Assurance);
        }
    }
    // The device's own minimum counts as much as the site's.
    let mut w = world(1);
    let mut c = w.contact(&[0], T, false);
    c.inner.min_assurance = 3;
    refused(&mut w, &c, Refused::Assurance);
    // A leg is worth the lower of its two claims.
    let mut w = world(1);
    policy(&mut w, |p| p.min_assurance = 2);
    w.device_claim = LegClaim { level: 1, lineages: 1, kex_alts: 2 };
    let c = w.contact(&[0], T, false);
    refused(&mut w, &c, Refused::Assurance);
}

// ------------------------------------------------------------------ steps 8 and 9

#[test]
fn a_bound_on_pending_pairings() {
    let mut w = world(1);
    keep(w.site.set_pending_limit(1));
    let p = w.pair();
    let c = w.contact(&[0], T, false);
    refused(&mut w, &c, Refused::PendingLimit);
    // The first becomes active, and there is room again.
    let mut ch = w.open(&p).unwrap();
    w.send(&mut ch, &minicrypt_core::structs::RecordContent::Advance { base: 0 }).unwrap();
    accepted(&mut w, &c);
}

#[test]
fn step_8_a_pairing_is_never_named_zero_and_no_name_is_issued_twice() {
    let mut w = world(1);
    let sent = w.contact(&[0], T, false).build();
    let mut random = w.random();
    random.pairing_id = [0; 16];
    refuses(&mut w, Refused::PairingId, |w| w.site.first_contact(&sent.bytes, w.now, &random));
    random.pairing_id[15] = 1;
    keep(w.site.first_contact(&sent.bytes, w.now, &random).unwrap());
    let other = w.contact(&[0], T, false).build();
    refuses(&mut w, Refused::PairingId, |w| w.site.first_contact(&other.bytes, w.now, &random));
}

#[test]
fn step_8_a_share_the_exchange_refuses_makes_no_pairing() {
    // An X25519 public key of zero gives an all-zero output.
    let mut w = world(1);
    let mut c = w.contact(&[0], T, true);
    let mut share = c.share().share;
    share[..32].fill(0);
    c.share = Some(share);
    refused(&mut w, &c, Refused::Kex);
    // An encapsulation key that fails the check of FIPS 203.
    let mut share = c.share().share;
    share[32..].fill(0xFF);
    c.share = Some(share);
    refused(&mut w, &c, Refused::Kex);
    c.share = None;
    accepted(&mut w, &c);
}

#[test]
fn step_9_no_response_without_an_online_key_in_date() {
    for (not_after, ok) in [(T0 - 1, false), (T0, true)] {
        let mut w = world(1);
        keep(inspect::set_online_key(&mut w.site, CERT_ID, 3, online().secret(), T0 - 100, not_after));
        let c = w.contact(&[0], T, false);
        if ok {
            accepted(&mut w, &c);
        } else {
            refused(&mut w, &c, Refused::OnlineKey);
        }
    }
    // Not yet in force.
    let mut w = world(1);
    keep(inspect::set_online_key(&mut w.site, CERT_ID, 3, online().secret(), T0 + 1, T0 + 100));
    let c = w.contact(&[0], T, false);
    refused(&mut w, &c, Refused::OnlineKey);
}

#[test]
fn the_random_bytes_of_a_first_contact_split_as_documented() {
    let mut b = [0u8; 128];
    for (i, x) in b.iter_mut().enumerate() {
        *x = i as u8;
    }
    let r = ContactRandom::from_bytes(&b);
    assert_eq!((r.pairing_id[0], r.site_nonce[0], r.x_secret[0], r.kem_m[0], r.sig_rand[0], r.sig_rand[15]), (0, 16, 48, 80, 112, 127));
    let _ = kdf::sid(&[0; 32]);
}
