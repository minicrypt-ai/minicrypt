//! Section 8: sessions, advance and refresh. Every refusal, with the nearest case that is not
//! refused.

mod common;

use common::*;
use minicrypt_core::kdf;
use minicrypt_core::structs::{mode, AssuranceRecord, RecordContent, Wire, MAX_DATA};
use minicrypt_core::wire::{Blob, Bytes};
use minicrypt_sitekit::assurance::Policy;
use minicrypt_sitekit::{inspect, Handled, Outcome, Refused, Site};

const F: u8 = 1;
const T: u8 = 2;
const LIMIT: u64 = 1 << 24;

/// Hands the site a record, and expects the refusal named with nothing changed: not what is
/// stored, and not the session's counters.
fn refused(w: &mut World, sess_id: &[u8; 16], record: &[u8], want: Refused) {
    let counters = inspect::session_keys(&w.sessions, sess_id).map(|k| (k.3, k.4));
    refuses(w, want, |w| w.sessions.record(&mut w.site, record, w.now));
    assert_eq!(inspect::session_keys(&w.sessions, sess_id).map(|k| (k.3, k.4)), counters);
}

/// Hands the site a record that opens and that it cannot use (8.2). The answer is the
/// refusal named, with no state record. The record took its place in the sequence all the
/// same, and nothing was sent.
fn unusable(w: &mut World, sess_id: &[u8; 16], record: &[u8], want: Refused) -> (Handled, Option<Vec<u8>>) {
    let (recv, sent) = inspect::session_keys(&w.sessions, sess_id).map(|k| (k.3, k.4)).unwrap();
    let step = w.sessions.record(&mut w.site, record, w.now).unwrap();
    assert_eq!((step.out.outcome.clone(), step.out.reply.clone()), (Outcome::Unusable(want), None));
    assert_eq!(inspect::session_keys(&w.sessions, sess_id).map(|k| (k.3, k.4)), Some((recv + 1, sent)));
    // What it changed is stored before `Refused` is answered, and nothing else is.
    assert_eq!(step.store.is_some(), step.out.activated);
    assert!(step.store.as_ref().is_none_or(|s| *s == w.site.to_bytes()));
    (step.out, step.store)
}

/// The state record that answers an advance or a refresh: the generation and the `sid`.
fn state(ch: &mut Channel, h: &Handled) -> (u64, [u8; 16]) {
    match ch.read(h.reply.as_ref().expect("a state record")) {
        Some(RecordContent::State { generation, sid }) => (generation, sid.0),
        other => panic!("not a state record: {other:?}"),
    }
}

// ------------------------------------------------------------------ 8.2: sessions

#[test]
fn a_session_opens_under_the_current_key_and_no_other() {
    let mut w = world(1);
    let p = w.pair();
    let ch = w.open(&p).expect("under the key of generation 0");
    assert_eq!(w.sessions.pairing_of(&ch.sess_id), Some(p.pairing_id));
    // Both ends hold the same keys, and the same channel binding (8.7).
    assert_eq!(inspect::session_keys(&w.sessions, &ch.sess_id), Some((ch.k_d2s, ch.k_s2d, ch.cb, 0, 0)));
    assert_eq!(w.sessions.channel_binding(&ch.sess_id), Some(ch.cb));
    // A `sid` no pairing has.
    let stranger = Paired { pk: [9; 32], ..p.clone() };
    let open = stranger.session_open([1; 32]);
    assert_eq!(w.sessions.open(&w.site, &open, w.now, [2; 32]).err(), Some(Refused::Sid));
    assert_eq!(w.sessions.open(&w.site, &open[..37], w.now, [2; 32]).err(), Some(Refused::Malformed("truncated")));
    // After an advance, the `sid` of the generation left behind is refused.
    let (next, _) = {
        let mut ch = w.open(&p).unwrap();
        let h = w.send(&mut ch, &RecordContent::Advance { base: 0 }).unwrap();
        assert_eq!(h.outcome, Outcome::Advance { moved: true });
        (p.advanced(), ch)
    };
    let open = p.session_open([1; 32]);
    assert_eq!(w.sessions.open(&w.site, &open, w.now, [2; 32]).err(), Some(Refused::Sid));
    assert!(w.open(&next).is_ok());
}

#[test]
fn two_sessions_never_share_a_name() {
    let mut w = world(1);
    let p = w.pair();
    // The same request answered with the same nonce would be the same session, keys and all.
    let open = p.session_open([1; 32]);
    assert!(w.sessions.open(&w.site, &open, w.now, [2; 32]).is_ok());
    assert_eq!(w.sessions.open(&w.site, &open, w.now, [2; 32]).err(), Some(Refused::State("a session of that name is open")));
    assert_eq!(w.sessions.len(), 1);
    // With a nonce of its own, it is another session.
    assert!(w.sessions.open(&w.site, &open, w.now, [3; 32]).is_ok());
    assert_eq!(w.sessions.len(), 2);
}

#[test]
fn a_pairing_pending_for_24_hours_opens_no_session() {
    for (after, ok) in [(86_399u64, true), (86_400, false)] {
        let mut w = world(1);
        let p = w.pair();
        w.at(T0 + after);
        let open = p.session_open([1; 32]);
        let got = w.sessions.open(&w.site, &open, w.now, [2; 32]);
        assert_eq!(got.err(), if ok { None } else { Some(Refused::Sid) });
    }
    // A session opened in time does not carry a pending pairing past its day.
    let mut w = world(1);
    let p = w.pair();
    w.at(T0 + 86_390);
    let mut ch = w.open(&p).unwrap();
    w.at(T0 + 86_400);
    let record = ch.record(&RecordContent::Data(Blob(vec![1])));
    refuses(&mut w, Refused::Session, |w| w.sessions.record(&mut w.site, &record, w.now));
}

#[test]
fn sixteen_sessions_for_a_pairing_and_no_more() {
    let mut w = world(1);
    let p = w.pair();
    for _ in 0..16 {
        w.open(&p).unwrap();
    }
    let open = p.session_open([1; 32]);
    assert_eq!(w.sessions.open(&w.site, &open, w.now, [2; 32]).err(), Some(Refused::SessionLimit));
    // Another pairing has its own sixteen.
    let q = w.pair();
    assert!(w.open(&q).is_ok());
    // "A session opened but not yet used is discarded after 30 seconds."
    w.later(30);
    assert!(w.open(&p).is_ok());
    assert_eq!(w.sessions.len(), 1);
}

#[test]
fn a_session_nobody_used_is_gone_after_30_seconds() {
    for (after, ok) in [(29u64, true), (30, false)] {
        let mut w = world(1);
        let p = w.pair();
        let mut ch = w.open(&p).unwrap();
        w.later(after);
        let record = ch.record(&RecordContent::Data(Blob(vec![1])));
        if ok {
            assert!(w.sessions.record(&mut w.site, &record, w.now).is_ok());
        } else {
            refuses(&mut w, Refused::Session, |w| w.sessions.record(&mut w.site, &record, w.now));
            assert!(w.sessions.is_empty());
        }
    }
}

#[test]
fn a_session_lasts_24_hours() {
    for (after, ok) in [(86_399u64, true), (86_400, false)] {
        let mut w = world(1);
        let (_, mut ch) = w.paired();
        w.later(after);
        let record = ch.record(&RecordContent::Data(Blob(vec![1])));
        if ok {
            assert!(w.sessions.record(&mut w.site, &record, w.now).is_ok());
        } else {
            refuses(&mut w, Refused::Session, |w| w.sessions.record(&mut w.site, &record, w.now));
            assert_eq!(w.sessions.pairing_of(&ch.sess_id), None);
        }
    }
}

#[test]
fn the_first_record_verified_makes_the_pairing_active() {
    let mut w = world(1);
    let p = w.pair();
    let mut ch = w.open(&p).unwrap();
    assert!(!w.site.pairing(&p.pairing_id).unwrap().active);
    let record = ch.record(&RecordContent::Data(Blob(b"hello".to_vec())));
    let step = w.sessions.record(&mut w.site, &record, w.now).unwrap();
    // The change of status is stored before anything is answered.
    assert!(step.store.is_some());
    assert_eq!((step.out.outcome.clone(), step.out.activated, step.out.reply.clone()), (Outcome::Data(b"hello".to_vec()), true, None));
    assert!(w.site.pairing(&p.pairing_id).unwrap().active);
    // A second record changes nothing that is stored.
    let record = ch.record(&RecordContent::Data(Blob(Vec::new())));
    let step = w.sessions.record(&mut w.site, &record, w.now).unwrap();
    assert!(step.store.is_none() && !step.out.activated);
    assert_eq!(step.out.outcome, Outcome::Data(Vec::new()));
}

#[test]
fn a_record_that_does_not_open_changes_nothing() {
    let mut w = world(1);
    let p = w.pair();
    let mut ch = w.open(&p).unwrap();
    // Names no session the site holds.
    let mut other = Channel { sess_id: [7; 16], ..Channel { sess_id: ch.sess_id, k_d2s: ch.k_d2s, k_s2d: ch.k_s2d, cb: ch.cb, sent: 0, recv: 0 } };
    let record = other.record(&RecordContent::Close);
    refused(&mut w, &ch.sess_id, &record, Refused::Session);
    // Is not the next in sequence.
    let record = ch.seal_at(1, &ch.k_d2s, &[4]);
    refused(&mut w, &ch.sess_id, &record, Refused::Sequence);
    // Does not open: another key, the other direction's key, one bit changed.
    let record = ch.seal_at(0, &[3; 32], &[4]);
    refused(&mut w, &ch.sess_id, &record, Refused::Open);
    let record = ch.seal_at(0, &ch.k_s2d, &[4]);
    refused(&mut w, &ch.sess_id, &record, Refused::Open);
    let mut record = ch.seal_at(0, &ch.k_d2s, &[4]);
    let last = record.len() - 1;
    record[last] ^= 1;
    refused(&mut w, &ch.sess_id, &record, Refused::Open);
    // Is malformed.
    let record = ch.seal_at(0, &ch.k_d2s, &[4]);
    refused(&mut w, &ch.sess_id, &record[..record.len() - 1], Refused::Malformed("truncated"));
    // None of them made the pairing active, and none took the place of record 0.
    assert!(!w.site.pairing(&p.pairing_id).unwrap().active);
    let h = w.send(&mut ch, &RecordContent::Data(Blob(vec![1]))).unwrap();
    assert!(h.activated);
    // A record that was used is not used again.
    let record = ch.seal_at(0, &ch.k_d2s, &[0, 1]);
    refused(&mut w, &ch.sess_id, &record, Refused::Sequence);
}

/// 8.2: "A record that opens is the peer's, whatever its content. It takes its place in the
/// sequence, and it makes a pending pairing active (section 7.5), before its content is
/// refused."
#[test]
fn a_record_that_opens_takes_its_place_whatever_its_content() {
    let mut w = world(1);
    let p = w.pair();
    let mut ch = w.open(&p).unwrap();
    assert!(!w.site.pairing(&p.pairing_id).unwrap().active);
    // Content that is malformed, a type no table has, as the first record of a pending
    // pairing. The pairing is active, and that is stored.
    let record = ch.seal_at(0, &ch.k_d2s, &[9]);
    let (h, store) = unusable(&mut w, &ch.sess_id, &record, Refused::Malformed("record type"));
    assert!(h.activated && store.is_some());
    assert!(w.site.pairing(&p.pairing_id).unwrap().active);
    assert!(Site::from_bytes(&store.unwrap()).unwrap().pairing(&p.pairing_id).unwrap().active);
    // It took the place of record 0: the same bytes again are not the next.
    refused(&mut w, &ch.sess_id, &record, Refused::Sequence);
    // An advance with half a base, in the place of record 1. Nothing stored changes now.
    let record = ch.seal_at(1, &ch.k_d2s, &[1, 0, 0, 0]);
    let (h, store) = unusable(&mut w, &ch.sess_id, &record, Refused::Malformed("truncated"));
    assert!(!h.activated && store.is_none());
    // A state record, which a device does not send, in the place of record 2.
    let record = ch.seal_at(2, &ch.k_d2s, &RecordContent::State { generation: 0, sid: Bytes([0; 16]) }.to_bytes_unchecked());
    unusable(&mut w, &ch.sess_id, &record, Refused::RecordType);
    refused(&mut w, &ch.sess_id, &record, Refused::Sequence);
    // The next record is record 3, and the session is one that was used: it outlives the 30
    // seconds of one that was not.
    w.later(30);
    ch.sent = 3;
    let h = w.send(&mut ch, &RecordContent::Data(Blob(vec![1]))).unwrap();
    assert_eq!((h.outcome, h.activated), (Outcome::Data(vec![1]), false));
    assert_eq!(w.site.pairing(&p.pairing_id).unwrap().generation, 0);
}

#[test]
fn either_side_closes_a_session() {
    let mut w = world(1);
    let (_, mut ch) = w.paired();
    assert_eq!(w.send(&mut ch, &RecordContent::Close).unwrap().outcome, Outcome::Close);
    let record = ch.record(&RecordContent::Data(Blob(vec![1])));
    refused(&mut w, &ch.sess_id, &record, Refused::Session);
    // The site closes: the device reads a close record, and the session is gone.
    let (_, mut ch) = w.paired();
    let record = w.sessions.close(&ch.sess_id).unwrap();
    assert_eq!(ch.read(&record), Some(RecordContent::Close));
    assert_eq!(w.sessions.close(&ch.sess_id).err(), Some(Refused::Session));
    assert_eq!(w.sessions.pairing_of(&ch.sess_id), None);
}

#[test]
fn the_site_sends_data_in_sequence_up_to_the_limit_of_a_session() {
    let mut w = world(1);
    let (p, mut ch) = w.paired();
    let record = w.sessions.data(&ch.sess_id, b"one", w.now).unwrap();
    assert_eq!(ch.read(&record), Some(RecordContent::Data(Blob(b"one".to_vec()))));
    assert_eq!(w.sessions.data(&ch.sess_id, &vec![0; MAX_DATA + 1], w.now).err(), Some(Refused::Input("more than 16,384 bytes in one record")));
    assert!(w.sessions.data(&ch.sess_id, &vec![0; MAX_DATA], w.now).is_ok());
    assert_eq!(w.sessions.data(&[1; 16], b"x", w.now).err(), Some(Refused::Session));
    // 5.4: 2^24 records in each direction.
    inspect::set_counters(&mut w.sessions, &ch.sess_id, 1, LIMIT - 1);
    assert!(w.sessions.data(&ch.sess_id, b"last", w.now).is_ok());
    assert_eq!(w.sessions.data(&ch.sess_id, b"over", w.now).err(), Some(Refused::SessionSpent));
    // A session with no record left to send takes no advance: it could not answer it. The
    // record opened, so it has its place in the sequence, and the generation stands.
    assert_eq!(w.site.pairing(&p.pairing_id).unwrap().generation, 1);
    let record = ch.record(&RecordContent::Advance { base: 1 });
    let (_, store) = unusable(&mut w, &ch.sess_id, &record, Refused::SessionSpent);
    assert!(store.is_none());
    assert_eq!(w.site.pairing(&p.pairing_id).unwrap().generation, 1);
    // Data still comes in, as the next record.
    assert!(w.send(&mut ch, &RecordContent::Data(Blob(vec![1]))).is_ok());
    // The last record a session can send answers an advance.
    let (_, mut last) = w.paired();
    inspect::set_counters(&mut w.sessions, &last.sess_id, 1, LIMIT - 1);
    last.recv = LIMIT - 1;
    let h = w.send(&mut last, &RecordContent::Advance { base: 1 }).unwrap();
    assert_eq!((h.outcome.clone(), state(&mut last, &h).0), (Outcome::Advance { moved: true }, 2));
    // A session past its time sends nothing.
    let (_, ch) = w.paired();
    w.later(86_400);
    assert_eq!(w.sessions.data(&ch.sess_id, b"late", w.now).err(), Some(Refused::Session));
}

// ------------------------------------------------------------------ 8.3: advance

#[test]
fn an_advance_is_a_compare_and_swap_answered_either_way() {
    let mut w = world(1);
    let p = w.pair();
    let mut ch = w.open(&p).unwrap();
    let h = w.send(&mut ch, &RecordContent::Advance { base: 0 }).unwrap();
    let next = p.advanced();
    assert_eq!(h.outcome, Outcome::Advance { moved: true });
    // "The site's reply names the key and not only the generation".
    assert_eq!(state(&mut ch, &h), (1, kdf::sid(&next.pk)));
    assert_eq!(inspect::pair_key(&w.site, &p.pairing_id), Some(next.pk));
    assert_eq!(w.site.pairing(&p.pairing_id).unwrap().generation, 1);
    // "A repeated or delayed advance is harmless." The base is behind: nothing changes.
    let before = w.site.to_bytes();
    let h = w.send(&mut ch, &RecordContent::Advance { base: 0 }).unwrap();
    assert_eq!(h.outcome, Outcome::Advance { moved: false });
    assert_eq!(state(&mut ch, &h), (1, kdf::sid(&next.pk)));
    // The base is ahead: nothing changes.
    let h = w.send(&mut ch, &RecordContent::Advance { base: 2 }).unwrap();
    assert_eq!(h.outcome, Outcome::Advance { moved: false });
    assert_eq!(state(&mut ch, &h), (1, kdf::sid(&next.pk)));
    assert!(w.site.to_bytes() == before);
    // The session goes on under its own keys across the change of pair key.
    let h = w.send(&mut ch, &RecordContent::Advance { base: 1 }).unwrap();
    assert_eq!(state(&mut ch, &h), (2, kdf::sid(&next.advanced().pk)));
}

// ------------------------------------------------------------------ 8.4: refresh

/// Sends a refresh record and gives what the site made of it, with the state it answered.
fn send_refresh(w: &mut World, ch: &mut Channel, sent: &Sent) -> (Outcome, (u64, [u8; 16])) {
    let record = ch.refresh(&sent.bytes);
    let h = keep(w.sessions.record(&mut w.site, &record, w.now).unwrap());
    let st = state(ch, &h);
    (h.outcome, st)
}

/// A refresh the site refuses changes nothing, and is answered with the state as it stands.
fn refresh_refused(w: &mut World, p: &Paired, ch: &mut Channel, c: &Contact, want: Refused) {
    let sent = c.build();
    let before = w.site.to_bytes();
    let (outcome, st) = send_refresh(w, ch, &sent);
    assert_eq!(outcome, Outcome::Refresh(Err(want)));
    assert_eq!(st, (p.gen, kdf::sid(&p.pk)));
    assert!(w.site.to_bytes() == before, "a refused refresh changed the state");
}

#[test]
fn a_refresh_mixes_a_new_root_into_the_pair_key() {
    let mut w = world(1);
    let (p, mut ch) = w.paired();
    w.later(100);
    let (c, ar) = w.refresh(&p, &[0], T, (T, 0, 1, 0, 0));
    let sent = c.build();
    let responses = inspect::stored_responses(&w.site).len();
    let (outcome, st) = send_refresh(&mut w, &mut ch, &sent);
    assert_eq!(outcome, Outcome::Refresh(Ok(())));
    let next = refreshed(&p, &sent, &ar);
    assert_eq!(st, (2, kdf::sid(&next.pk)));
    assert_eq!(inspect::pair_key(&w.site, &p.pairing_id), Some(next.pk));
    // "appends `AR'` to the history". "No new pairing is created. No response is built or
    // stored".
    assert_eq!(w.site.history(&p.pairing_id).unwrap(), vec![p.ar.clone(), ar]);
    assert_eq!(w.site.pairing_ids().len(), 1);
    assert_eq!(inspect::stored_responses(&w.site).len(), responses);
    // "it reserves the tickets".
    assert!(inspect::replay_entries(&w.site).iter().any(|(c1, id, until)| (*c1, *id, *until) == (1, c.grants[0].ticket.ticket_id.0, w.now + 1200)));
    // The key of an advance from generation 1 is not the site's, and the refresh key is.
    let open = p.advanced().session_open([1; 32]);
    assert_eq!(w.sessions.open(&w.site, &open, w.now, [2; 32]).err(), Some(Refused::Sid));
    assert!(w.open(&next).is_ok());
}

#[test]
fn a_refresh_takes_the_stricter_of_three_policies() {
    let mut w = world(2);
    let (p, mut ch) = w.paired();
    // The pairing was made under T with nothing asked. Now the site asks for records no older
    // than 30 days, and the device for a level of 2 under profile F with a tolerance of 1.
    keep(inspect::set_config(&mut w.site, 2, minicrypt_sitekit::assurance::SitePolicy { tolerance_f: 0, tolerance_t: 0, min_centres: 1, min_assurance: 1, max_age_days: 30 }, 3));
    let (mut c, _) = w.refresh(&p, &[0, 1], F, (F, 1, 2, 2, 30));
    c.inner.min_assurance = 2;
    c.inner.tolerance = 1;
    c.inner.max_age_days = 45;
    let sent = c.build();
    let (outcome, st) = send_refresh(&mut w, &mut ch, &sent);
    assert_eq!(outcome, Outcome::Refresh(Ok(())));
    assert_eq!(st.0, 2);
    // "stores generation `i+1`, the new key and the new policy".
    assert_eq!(w.site.pairing(&p.pairing_id).unwrap().policy, Policy { profile: F, tolerance: 1, min_centres: 2, min_assurance: 2, max_age_days: 30 });
    let ar = AssuranceRecord::decode(&w.site.history(&p.pairing_id).unwrap()[1]).unwrap();
    assert_eq!((ar.profile, ar.tolerance, ar.min_centres, ar.min_assurance, ar.max_age_days, ar.mode), (F, 1, 2, 2, 30, mode::SYMMETRIC_ONLY));
}

#[test]
fn a_refresh_in_a_new_epoch_brings_the_chain_to_the_clock() {
    let mut w = world(1);
    let (p, mut ch) = w.paired();
    // An hour passes, and nothing has told the site the time. The tickets of the refresh are
    // of the new epoch.
    w.later(HOUR);
    let (c, _) = w.refresh(&p, &[0], T, (T, 0, 1, 0, 0));
    assert_eq!(send_refresh(&mut w, &mut ch, &c.build()).0, Outcome::Refresh(Ok(())));
    assert_eq!(inspect::chain(&w.site, 1).map(|c| c.1), Some(E0 + 1));
}

#[test]
fn a_refresh_keeps_what_the_stored_policy_asks() {
    // 7.1: "the effective policy is the stricter of three: the stored one, the device's
    // current one and the site's current one." Here only the stored one asks for anything.
    let mut w = world(1);
    let asking = minicrypt_sitekit::assurance::SitePolicy { tolerance_f: 0, tolerance_t: 0, min_centres: 1, min_assurance: 0, max_age_days: 30 };
    keep(inspect::set_config(&mut w.site, 2, asking, 3));
    let (p, mut ch) = w.paired();
    assert_eq!(w.site.pairing(&p.pairing_id).unwrap().policy.max_age_days, 30);
    // The site's record now asks for no limit on age, and the device asks for none.
    keep(inspect::set_config(&mut w.site, 3, default_policy(), 3));
    let (c, _) = w.refresh(&p, &[0], T, (T, 0, 1, 0, 30));
    assert_eq!(send_refresh(&mut w, &mut ch, &c.build()).0, Outcome::Refresh(Ok(())));
    assert_eq!(w.site.pairing(&p.pairing_id).unwrap().policy.max_age_days, 30);
}

#[test]
fn a_refresh_names_this_sessions_pairing_and_its_generation() {
    let mut w = world(1);
    let (p, mut ch) = w.paired();
    let other = w.pair();
    // `refresh_of` is another pairing of the site's.
    let (mut c, _) = w.refresh(&p, &[0], T, (T, 0, 1, 0, 0));
    c.inner.refresh_of = Bytes(other.pairing_id);
    refresh_refused(&mut w, &p, &mut ch, &c, Refused::RefreshOf);
    // `refresh_of` is zero: a request for a new pairing, inside a session.
    c.inner.refresh_of = Bytes([0; 16]);
    c.inner.base = 0;
    c.inner.ar_hash = Bytes([0; 32]);
    refresh_refused(&mut w, &p, &mut ch, &c, Refused::RefreshOf);
    // `base` is one behind, and one ahead.
    for base in [0, 2] {
        let (mut c, _) = w.refresh(&p, &[0], T, (T, 0, 1, 0, 0));
        c.inner.base = base;
        refresh_refused(&mut w, &p, &mut ch, &c, Refused::RefreshBase);
    }
    let (c, _) = w.refresh(&p, &[0], T, (T, 0, 1, 0, 0));
    assert_eq!(send_refresh(&mut w, &mut ch, &c.build()).0, Outcome::Refresh(Ok(())));
}

#[test]
fn a_refresh_names_the_mode_the_pairing_was_made_in() {
    let mut w = world(1);
    let (p, mut ch) = w.paired();
    let (mut c, _) = w.refresh(&p, &[0], T, (T, 0, 1, 0, 0));
    c.mode = mode::HYBRID;
    refresh_refused(&mut w, &p, &mut ch, &c, Refused::RefreshMode);
    // A refresh with a hybrid input is malformed content (12.8), and gets no state record.
    let mut c = w.contact(&[0], T, true);
    c.inner.refresh_of = Bytes(p.pairing_id);
    c.inner.base = 1;
    let record = ch.refresh(&c.build().bytes);
    let stored = w.site.to_bytes();
    unusable(&mut w, &ch.sess_id, &record, Refused::Malformed("a refresh has no hybrid input"));
    assert!(w.site.to_bytes() == stored);
}

#[test]
fn a_pairing_made_in_hybrid_mode_refreshes_whatever_the_site_now_runs() {
    let mut w = world(1);
    let p = w.pair_with(&[0], T, true);
    let mut ch = w.open(&p).unwrap();
    // The site has stopped running hybrid mode, and a break is declared (8.4, 11.4).
    keep(inspect::set_config(&mut w.site, 2, default_policy(), 1));
    let mut v = w.site.view().clone();
    v.flags = 1;
    keep(inspect::set_view(&mut w.site, v));
    let (c, ar) = w.refresh(&p, &[0], T, (T, 0, 1, 0, 0));
    assert_eq!((c.mode, c.hybrid_flag), (mode::HYBRID, 0));
    let sent = c.build();
    let (outcome, st) = send_refresh(&mut w, &mut ch, &sent);
    assert_eq!(outcome, Outcome::Refresh(Ok(())));
    assert_eq!(st, (1, kdf::sid(&refreshed(&p, &sent, &ar).pk)));
    // The other mode is not the pairing's.
    let p = refreshed(&p, &sent, &ar);
    let (mut c, _) = w.refresh(&p, &[0], T, (T, 0, 1, 0, 0));
    c.mode = mode::SYMMETRIC_ONLY;
    refresh_refused(&mut w, &p, &mut ch, &c, Refused::RefreshMode);
}

#[test]
fn a_refresh_does_not_lower_the_profile() {
    let mut w = world(2);
    let p = w.pair_with(&[0, 1], F, false);
    let mut ch = w.open(&p).unwrap();
    w.send(&mut ch, &RecordContent::Data(Blob(vec![1]))).unwrap();
    let (c, _) = w.refresh(&p, &[0], T, (F, 0, 2, 0, 0));
    refresh_refused(&mut w, &p, &mut ch, &c, Refused::RefreshProfile);
    // Naming F again, it is taken.
    let (c, _) = w.refresh(&p, &[0, 1], F, (F, 0, 2, 0, 0));
    assert_eq!(send_refresh(&mut w, &mut ch, &c.build()).0, Outcome::Refresh(Ok(())));
    assert_eq!(w.site.pairing(&p.pairing_id).unwrap().policy.profile, F);
    // From T to F is the way up, and is taken.
    let q = w.pair();
    let mut ch = w.open(&q).unwrap();
    let (c, _) = w.refresh(&q, &[0, 1], F, (F, 0, 2, 0, 0));
    assert_eq!(send_refresh(&mut w, &mut ch, &c.build()).0, Outcome::Refresh(Ok(())));
    assert_eq!(w.site.pairing(&q.pairing_id).unwrap().policy.profile, F);
}

#[test]
fn a_refresh_meets_its_policy_by_the_steps_of_first_contact() {
    let mut w = world(2);
    let (p, mut ch) = w.paired();
    // Step 3: under profile T there is one ticket.
    let (c, _) = w.refresh(&p, &[0, 1], T, (T, 0, 1, 0, 0));
    refresh_refused(&mut w, &p, &mut ch, &c, Refused::TicketCount);
    // Step 4: the ticket's life.
    w.centres[0].lie.life = Some(601);
    let (c, _) = w.refresh(&p, &[0], T, (T, 0, 1, 0, 0));
    refresh_refused(&mut w, &p, &mut ch, &c, Refused::TicketLife);
    w.centres[0].lie.life = None;
    // Step 7: the site's present policy asks for a level the tickets do not give.
    keep(inspect::set_config(&mut w.site, 2, minicrypt_sitekit::assurance::SitePolicy { min_assurance: 3, ..default_policy() }, 3));
    let (c, _) = w.refresh(&p, &[0], T, (T, 0, 1, 3, 0));
    refresh_refused(&mut w, &p, &mut ch, &c, Refused::Assurance);
    keep(inspect::set_config(&mut w.site, 3, default_policy(), 3));
    // Step 5: tickets that a committed refresh spent.
    let (c, ar) = w.refresh(&p, &[0], T, (T, 0, 1, 0, 0));
    let sent = c.build();
    assert_eq!(send_refresh(&mut w, &mut ch, &sent).0, Outcome::Refresh(Ok(())));
    let p = refreshed(&p, &sent, &ar);
    let mut again = c.clone();
    again.device_nonce[0] ^= 1;
    again.inner.base = 2;
    refresh_refused(&mut w, &p, &mut ch, &again, Refused::Replay);
}

#[test]
fn a_refresh_commits_only_on_the_record_the_device_expects() {
    let mut w = world(1);
    let (p, mut ch) = w.paired();
    // The device expects another policy than the two sides make.
    let (c, _) = w.refresh(&p, &[0], T, (T, 0, 1, 1, 0));
    refresh_refused(&mut w, &p, &mut ch, &c, Refused::ArHash);
    // The centre told the device another epoch for the site's key than the site noted.
    let (mut c, _) = w.refresh(&p, &[0], T, (T, 0, 1, 0, 0));
    let ar = w.expected_record(&p, mode::SYMMETRIC_ONLY, (T, 0, 1, 0, 0), &c.grants, &[E0 - 1]);
    c.inner.ar_hash = Bytes(kdf::half_hash(&ar));
    refresh_refused(&mut w, &p, &mut ch, &c, Refused::ArHash);
    let (c, _) = w.refresh(&p, &[0], T, (T, 0, 1, 0, 0));
    assert_eq!(send_refresh(&mut w, &mut ch, &c.build()).0, Outcome::Refresh(Ok(())));
}

#[test]
fn an_advance_gives_up_a_refresh_for_good() {
    let mut w = world(1);
    let (p, mut ch) = w.paired();
    // The device builds a refresh at generation 1 and stores it. Its request is delayed.
    let (c, _) = w.refresh(&p, &[0], T, (T, 0, 1, 0, 0));
    let sent = c.build();
    // "The device sends an advance record naming its generation `i`." The site had not
    // committed the refresh, so "the advance moves the site to generation `i+1` under the
    // advance key".
    let h = w.send(&mut ch, &RecordContent::Advance { base: 1 }).unwrap();
    let next = p.advanced();
    assert_eq!(state(&mut ch, &h), (2, kdf::sid(&next.pk)));
    // "From then on the refresh names a generation that is past. It cannot commit, whenever it
    // arrives and whatever its tickets say."
    let before = w.site.to_bytes();
    let (outcome, st) = send_refresh(&mut w, &mut ch, &sent);
    assert_eq!(outcome, Outcome::Refresh(Err(Refused::RefreshBase)));
    assert_eq!(st, (2, kdf::sid(&next.pk)));
    assert!(w.site.to_bytes() == before);
}

#[test]
fn an_advance_after_a_committed_refresh_names_the_refresh_key() {
    let mut w = world(1);
    let (p, mut ch) = w.paired();
    let (c, ar) = w.refresh(&p, &[0], T, (T, 0, 1, 0, 0));
    let sent = c.build();
    // The refresh commits, and its answer is lost. The device advances from generation 1.
    let record = ch.refresh(&sent.bytes);
    let h = keep(w.sessions.record(&mut w.site, &record, w.now).unwrap());
    ch.recv += 1;
    assert_eq!(h.outcome, Outcome::Refresh(Ok(())));
    let h = w.send(&mut ch, &RecordContent::Advance { base: 1 }).unwrap();
    // "If the site had already committed the refresh, its state record names the refresh key".
    assert_eq!(h.outcome, Outcome::Advance { moved: false });
    assert_eq!(state(&mut ch, &h), (2, kdf::sid(&refreshed(&p, &sent, &ar).pk)));
}

// ------------------------------------------------------------------ 8.8: ending a pairing

#[test]
fn a_deleted_pairing_has_no_key_and_no_session() {
    let mut w = world(1);
    let (p, mut ch) = w.paired();
    refuses(&mut w, Refused::Pairing, |w| w.site.delete_pairing(&[9; 16]));
    keep(w.site.delete_pairing(&p.pairing_id).unwrap());
    assert_eq!(inspect::pair_key(&w.site, &p.pairing_id), None);
    let record = ch.record(&RecordContent::Data(Blob(vec![1])));
    refuses(&mut w, Refused::Session, |w| w.sessions.record(&mut w.site, &record, w.now));
    let open = p.session_open([1; 32]);
    assert_eq!(w.sessions.open(&w.site, &open, w.now, [2; 32]).err(), Some(Refused::Sid));
}

#[test]
fn a_pairing_unused_for_400_days_may_be_deleted() {
    let mut w = world(1);
    let (p, _) = w.paired();
    let day = 86_400;
    // Used on the day of T0. Four hundred days later it is not yet unused for 400 days.
    assert!(keep(w.site.delete_unused(T0 + 400 * day).unwrap()).is_empty());
    assert_eq!(keep(w.site.delete_unused(T0 + 401 * day).unwrap()), vec![p.pairing_id]);
    assert!(w.site.pairing(&p.pairing_id).is_none());
    // A record on a later day counts as use.
    let mut w = world(1);
    let (p, _) = w.paired();
    w.later(day - 10);
    let mut ch = w.open(&p).unwrap();
    w.later(10);
    w.send(&mut ch, &RecordContent::Data(Blob(vec![1]))).unwrap();
    assert!(keep(w.site.delete_unused(T0 + 401 * day).unwrap()).is_empty());
    assert_eq!(keep(w.site.delete_unused(T0 + 402 * day).unwrap()), vec![p.pairing_id]);
}

#[test]
fn after_a_breach_every_pairing_goes() {
    let mut w = world(1);
    let (p, _) = w.paired();
    let q = w.pair();
    let spent = inspect::replay_entries(&w.site);
    assert_eq!(keep(w.site.delete_all_pairings().unwrap()), 2);
    assert!(w.site.pairing_ids().is_empty());
    for x in [&p, &q] {
        let open = x.session_open([1; 32]);
        assert_eq!(w.sessions.open(&w.site, &open, w.now, [2; 32]).err(), Some(Refused::Sid));
    }
    // A ticket spent is still spent.
    assert_eq!(inspect::replay_entries(&w.site), spent);
}
