//! Layer 4: policy (7.1), leg claims (9.3) and evaluation (9.5), and what a site does with a
//! pairing whose level has fallen (9.5, 8.6).

mod common;

use common::*;
use minicrypt_core::kdf;
use minicrypt_core::structs::{ArLeg, AssuranceRecord, LegClaim, RecordContent, NO_KEX};
use minicrypt_core::wire::{Blob, Bytes};
use minicrypt_sitekit::assurance::*;
use minicrypt_sitekit::{inspect, Refused};

fn leg(centre_id: u16, device: u8, site: u8) -> ArLeg {
    ArLeg { centre_id, g: 1, e: E0, e_eff: E0, device_claim: claim(device), site_claim: claim(site) }
}

fn record(tolerance: u8, legs: Vec<ArLeg>) -> AssuranceRecord {
    AssuranceRecord { pairing_id: Bytes([1; 16]), profile: 1, mode: 2, tolerance, min_centres: 1, min_assurance: 0, max_age_days: 0, identity_hash: Bytes([0; 32]), established_at: T0, hybrid_flag: 0, kex_bit: NO_KEX, legs }
}

fn hybrid(mut ar: AssuranceRecord) -> AssuranceRecord {
    ar.mode = 1;
    ar.hybrid_flag = 1;
    ar.kex_bit = 1;
    ar
}

// ------------------------------------------------------------------ 9.3

#[test]
fn eval_gives_a_level_of_two_or_more_as_it_stands_and_one_only_on_a_trusted_exchange() {
    let c = |level, kex_alts| LegClaim { level, lineages: 1, kex_alts };
    assert_eq!((eval(&c(3, 0), 0), eval(&c(2, 0), 0)), (3, 2));
    // Level 1 counts if `kex_alts` shares a bit with what is trusted.
    assert_eq!(eval(&c(1, 0b0110), 0b0010), 1);
    assert_eq!(eval(&c(1, 0b0100), 0b0010), 0);
    assert_eq!(eval(&c(1, 0), 0xFFFF), 0);
    assert_eq!(eval(&c(0, 0xFFFF), 0xFFFF), 0);
}

#[test]
fn bit_15_is_never_trusted() {
    let v = View { kex_trusted: 0x8002, ..View::default() };
    assert_eq!(v.trusted(), 0x0002);
    let ar = record(0, vec![ArLeg { device_claim: LegClaim { level: 1, lineages: 1, kex_alts: 0x8000 }, ..leg(1, 1, 2) }]);
    assert_eq!(score(&ar, &v), 0);
    let ar = record(0, vec![ArLeg { device_claim: LegClaim { level: 1, lineages: 1, kex_alts: 0x0002 }, ..leg(1, 1, 2) }]);
    assert_eq!(score(&ar, &v), 1);
}

#[test]
fn while_a_break_is_declared_no_exchange_is_trusted() {
    // 11.1: "A break is declared when the policy table sets bit 0 of its `flags`. While it is
    // set, no key exchange is trusted: a reader takes the trusted set of such a table as
    // empty, whatever its `kex_trusted` says."
    let whole = View { kex_trusted: 0b10, ..view(&[1]) };
    let broken = View { flags: 1, ..whole.clone() };
    assert_eq!((whole.trusted(), broken.trusted()), (0b10, 0));
    // 11.3: "Hybrid inputs count for nothing, in new and existing assurance records, from the
    // moment of the declaration."
    let ar = hybrid(record(0, vec![leg(1, 0, 0)]));
    assert_eq!((score(&ar, &whole), score(&ar, &broken)), (1, 0));
    // A level 1 claim rests on a trusted exchange (9.3), and under a break none is.
    let ar = record(0, vec![ArLeg { device_claim: LegClaim { level: 1, lineages: 1, kex_alts: 0b10 }, ..leg(1, 1, 2) }]);
    assert_eq!((score(&ar, &whole), score(&ar, &broken)), (1, 0));
    // A claim of level 2 or more stands as it did.
    assert_eq!(score(&record(0, vec![leg(1, 2, 3)]), &broken), 2);
    // Another bit of the table's flags declares nothing, and a table that stops trusting one
    // exchange and keeps another declares no break.
    assert_eq!(View { flags: 2, ..whole.clone() }.trusted(), 0b10);
    assert_eq!(View { flags: 0xFE, kex_trusted: 0b100, ..whole }.trusted(), 0b100);
}

// ------------------------------------------------------------------ 9.5

#[test]
fn a_leg_is_worth_the_lower_of_its_two_claims() {
    let v = view(&[1]);
    assert_eq!(score(&record(0, vec![leg(1, 3, 2)]), &v), 2);
    assert_eq!(score(&record(0, vec![leg(1, 2, 3)]), &v), 2);
    assert_eq!(score(&record(0, vec![leg(1, 3, 3)]), &v), 3);
    assert_eq!(score(&record(0, vec![leg(1, 0, 3)]), &v), 0);
}

#[test]
fn an_operator_is_worth_its_best_centre_and_the_record_the_f_plus_first_operator() {
    // Centres 1 and 2 are one operator's, centre 3 another's.
    let v = View { operators: vec![(1, 7), (2, 7), (3, 8)], ..View::default() };
    let legs = vec![leg(1, 3, 3), leg(2, 2, 2), leg(3, 2, 2)];
    // Tolerance 0: the best operator. Tolerance 1: the second best. Tolerance 2: there is no
    // third operator.
    assert_eq!(score(&record(0, legs.clone()), &v), 3);
    assert_eq!(score(&record(1, legs.clone()), &v), 2);
    assert_eq!(score(&record(2, legs.clone()), &v), 0);
    // With an operator each, the third best exists.
    assert_eq!(score(&record(2, legs.clone()), &view(&[1, 2, 3])), 2);
    // Centres the manifest does not name are scored as one operator's.
    let none = View::default();
    assert_eq!(score(&record(0, legs.clone()), &none), 3);
    assert_eq!(score(&record(1, legs), &none), 0);
    assert_eq!(v.contributions([1, 2, 3]), 2);
    assert_eq!(none.contributions([1, 2, 3]), 1);
    assert_eq!(View { operators: vec![(1, 7)], ..View::default() }.contributions([1, 2, 3]), 2);
}

#[test]
fn a_trusted_hybrid_exchange_is_worth_one() {
    let trusted = View { kex_trusted: 0b10, ..view(&[1]) };
    let untrusted = View { kex_trusted: 0b01, ..view(&[1]) };
    let ar = hybrid(record(0, vec![leg(1, 0, 0)]));
    assert_eq!(score(&ar, &trusted), 1);
    assert_eq!(score(&ar, &untrusted), 0);
    // It is a floor, and adds nothing to a better leg.
    assert_eq!(score(&hybrid(record(0, vec![leg(1, 2, 2)])), &trusted), 2);
    // Without the hybrid input, a trusted exchange is worth nothing, whatever the record
    // says the exchange was.
    assert_eq!(score(&record(0, vec![leg(1, 0, 0)]), &trusted), 0);
    let mut named = record(0, vec![leg(1, 0, 0)]);
    named.kex_bit = 1;
    assert_eq!(score(&named, &trusted), 0);
}

#[test]
fn a_key_is_renewed_if_it_was_asked_for_more_than_300_seconds_after_the_breach_ended() {
    let start = |e: u32| u64::from(e) * HOUR;
    // Generation 1: asked for no earlier than the start of the epoch before `E_eff`.
    assert!(renewed(1, E0, start(E0 - 1) - 301));
    assert!(!renewed(1, E0, start(E0 - 1) - 300));
    // A later generation: no earlier than three epochs before.
    assert!(renewed(2, E0, start(E0 - 3) - 301));
    assert!(!renewed(2, E0, start(E0 - 3) - 300));
    assert!(!renewed(2, E0, start(E0 - 1) - 301));
    // "A `g` that is not 1 is a later generation, zero included."
    assert!(!renewed(0, E0, start(E0 - 1) - 301));
    assert!(renewed(0, E0, start(E0 - 3) - 301));
    // "An `E_eff` of zero is not known."
    assert!(!renewed(1, 0, 0));
    // An epoch so early that the asking is before time began renews nothing.
    assert!(!renewed(2, 2, 0));
    assert!(!renewed(1, 1, 0));
    assert!(renewed(1, 2, 3299));
}

#[test]
fn a_breach_touches_a_leg_unless_it_began_late_or_the_key_was_renewed() {
    let with = |start, end| View { breaches: vec![Breach { centre_id: 1, start, end }], ..view(&[1, 2]) };
    assert!(with(0, NOT_ENDED).touches(1, T0, 1, E0));
    assert!(!with(0, NOT_ENDED).touches(2, T0, 1, E0));
    assert!(with(T0 + 1200, NOT_ENDED).touches(1, T0, 1, E0));
    assert!(!with(T0 + 1201, NOT_ENDED).touches(1, T0, 1, E0));
    let asked = (u64::from(E0) - 1) * HOUR;
    assert!(with(0, asked - 300).touches(1, T0, 1, E0));
    assert!(!with(0, asked - 301).touches(1, T0, 1, E0));
    // An `established_at` at the end of time does not wrap.
    assert!(with(5, NOT_ENDED).touches(1, u64::MAX, 1, E0));
    // A touched leg counts for nothing, and the other legs still count.
    let v = with(0, NOT_ENDED);
    assert_eq!(score(&record(0, vec![leg(1, 3, 3), leg(2, 2, 2)]), &v), 2);
    assert_eq!(score(&record(1, vec![leg(1, 3, 3), leg(2, 2, 2)]), &v), 0);
}

#[test]
fn a_record_counts_for_max_age_days_and_no_longer() {
    let ar = record(0, vec![leg(1, 2, 2)]);
    assert!(counts(&ar, 0, u64::MAX));
    assert!(counts(&ar, 30, T0 + 30 * 86_400 - 1));
    assert!(!counts(&ar, 30, T0 + 30 * 86_400));
}

// ------------------------------------------------------------------ 7.1

#[test]
fn the_effective_policy_is_the_stricter_in_every_setting() {
    let p = |profile, tolerance, min_centres, min_assurance, max_age_days| Policy { profile, tolerance, min_centres, min_assurance, max_age_days };
    // The larger tolerance, count and level. The smaller age that is not zero.
    assert_eq!(stricter(p(2, 0, 1, 2, 0), p(2, 1, 0, 1, 30)), p(2, 1, 1, 2, 30));
    assert_eq!(stricter(p(2, 1, 3, 0, 60), p(2, 0, 2, 3, 30)), p(2, 1, 3, 3, 30));
    assert_eq!(stricter(p(2, 0, 1, 0, 0), p(2, 0, 1, 0, 0)).max_age_days, 0);
    assert_eq!(stricter(p(2, 0, 1, 0, 45), p(2, 0, 1, 0, 0)).max_age_days, 45);
    // F is the stricter profile, and under F a count below 2 is read as 2.
    assert_eq!(stricter(p(2, 0, 1, 0, 0), p(1, 0, 0, 0, 0)), p(1, 0, 2, 0, 0));
    assert_eq!(stricter(p(1, 0, 3, 0, 0), p(1, 0, 1, 0, 0)).min_centres, 3);
    // Under T a count below 1 is read as 1, and one of 1 is not raised.
    assert_eq!(stricter(p(2, 0, 0, 0, 0), p(2, 0, 0, 0, 0)).min_centres, 1);
    assert_eq!(stricter(p(2, 0, 1, 0, 0), p(2, 0, 0, 0, 0)).min_centres, 1);
    // A site's record gives a tolerance for each profile.
    let site = SitePolicy { tolerance_f: 1, tolerance_t: 0, min_centres: 1, min_assurance: 2, max_age_days: 9 };
    assert_eq!(site.under(1), p(1, 1, 1, 2, 9));
    assert_eq!(site.under(2), p(2, 0, 1, 2, 9));
}

// ------------------------------------------------------------------ the level of a pairing

#[test]
fn a_pairing_below_its_min_assurance_is_unprotected_until_a_refresh_restores_it() {
    let mut w = world(2);
    keep(inspect::set_config(&mut w.site, 1, SitePolicy { min_assurance: 2, ..default_policy() }, 3));
    let (p, mut ch) = w.paired();
    assert_eq!((w.site.assurance(&p.pairing_id, w.now), w.site.protected(&p.pairing_id, w.now)), (Some(2), Some(true)));
    assert_eq!(w.site.wg_psk(&p.pairing_id, w.now).map(|k| *k), Ok(*kdf::wg_psk(&p.pk)));
    // Governance declares centre 1 breached, with no end. The leg counts for nothing.
    let mut v = w.site.view().clone();
    v.breaches = vec![Breach { centre_id: 1, start: T0 - 50, end: NOT_ENDED }];
    keep(inspect::set_view(&mut w.site, v));
    assert_eq!((w.site.assurance(&p.pairing_id, w.now), w.site.protected(&p.pairing_id, w.now)), (Some(0), Some(false)));
    // No key of 8.6 is handed out for it.
    assert_eq!(w.site.wg_psk(&p.pairing_id, w.now).err(), Some(Refused::Unprotected));
    assert_eq!(w.site.tls_psk(&p.pairing_id, w.now).err(), Some(Refused::Unprotected));
    // Its sessions still run, and a refresh through a centre that is not breached restores it.
    w.send(&mut ch, &RecordContent::Data(Blob(vec![1]))).unwrap();
    let (c, ar) = w.refresh(&p, &[1], 2, (2, 0, 1, 2, 0));
    let sent = c.build();
    let record = ch.refresh(&sent.bytes);
    keep(w.sessions.record(&mut w.site, &record, w.now).unwrap());
    let next = refreshed(&p, &sent, &ar);
    assert_eq!((w.site.assurance(&p.pairing_id, w.now), w.site.protected(&p.pairing_id, w.now)), (Some(2), Some(true)));
    assert_eq!(w.site.wg_psk(&p.pairing_id, w.now).map(|k| *k), Ok(*kdf::wg_psk(&next.pk)));
}

#[test]
fn the_level_of_a_pairing_is_its_best_record_that_still_counts() {
    let mut w = world(1);
    keep(inspect::set_config(&mut w.site, 1, SitePolicy { min_assurance: 2, max_age_days: 10, ..default_policy() }, 3));
    let (p, _) = w.paired();
    let day = 86_400;
    assert_eq!(w.site.assurance(&p.pairing_id, T0 + 10 * day - 1), Some(2));
    // "older records count for nothing".
    assert_eq!(w.site.assurance(&p.pairing_id, T0 + 10 * day), Some(0));
    assert_eq!(w.site.protected(&p.pairing_id, T0 + 10 * day), Some(false));
    assert_eq!(w.site.assurance(&[9; 16], T0), None);
}

#[test]
fn the_keys_of_8_6_are_those_of_the_text_and_follow_the_generation() {
    let mut w = world(1);
    let p = w.pair();
    // A pending pairing has proved nothing: no key.
    assert_eq!(w.site.wg_psk(&p.pairing_id, w.now).err(), Some(Refused::State("the pairing is pending")));
    assert_eq!(w.site.tls_psk(&p.pairing_id, w.now).err(), Some(Refused::State("the pairing is pending")));
    assert_eq!(w.site.wg_psk(&[9; 16], w.now).err(), Some(Refused::Pairing));
    let mut ch = w.open(&p).unwrap();
    w.send(&mut ch, &RecordContent::Data(Blob(vec![1]))).unwrap();
    assert_eq!(*w.site.wg_psk(&p.pairing_id, w.now).unwrap(), *kdf::wg_psk(&p.pk));
    let (epsk, identity) = w.site.tls_psk(&p.pairing_id, w.now).unwrap();
    assert_eq!(*epsk, *kdf::tls_psk(&p.pk));
    // "external identity = header || sid_i".
    assert_eq!(identity, [&[0x4D, 0x43, 8, 0, 1, 0x33][..], &kdf::sid(&p.pk)].concat());
    assert_eq!(w.site.pairing_of_sid(&kdf::sid(&p.pk)), Some(p.pairing_id));
    // "After an advance, new connections use the new `epsk`."
    w.send(&mut ch, &RecordContent::Advance { base: 0 }).unwrap();
    let next = p.advanced();
    assert_eq!(*w.site.wg_psk(&p.pairing_id, w.now).unwrap(), *kdf::wg_psk(&next.pk));
    assert_eq!(w.site.pairing_of_sid(&kdf::sid(&p.pk)), None);
    assert_eq!(w.site.pairing_of_sid(&kdf::sid(&next.pk)), Some(p.pairing_id));
}
