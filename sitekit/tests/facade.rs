//! The facade: the one URL of the HTTP profile (sections 3, 5, 6 and 7.1), what an
//! application is told, and the keys it may have (8.6). Every refusal, with the nearest case
//! that is not refused.

mod common;

use common::*;
use minicrypt_core::kdf;
use minicrypt_core::structs::{Record, RecordContent, Wire, MAX_DATA};
use minicrypt_core::wire::{header, ty, Blob, Bytes, Reader};
use minicrypt_sitekit::assurance::{Breach, SitePolicy, NOT_ENDED};
use minicrypt_sitekit::facade::{Event, Http, Reply, Server, MAX_BODY, MEDIA_TYPE, PATH};
use minicrypt_sitekit::{inspect, Refused};

struct App {
    w: World,
    s: Server,
}

fn refused_body() -> Vec<u8> {
    header(ty::REFUSED).to_vec()
}

/// The records of a response body.
fn split(body: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut r = Reader::new(body);
    while r.remaining() > 0 {
        let before = r.consumed().len();
        Record::read(&mut r).expect("a run of records");
        out.push(body[before..r.consumed().len()].to_vec());
    }
    out
}

impl App {
    fn new(n: u16) -> App {
        let w = world(n);
        let s = Server::new(w.site.clone());
        App { w, s }
    }

    fn post(&mut self, body: &[u8]) -> Reply {
        let random: [u8; 128] = self.w.rng.bytes();
        self.s.post(body, self.w.now, &random)
    }

    fn http(&mut self, method: &str, path: &str, content_type: Option<&str>, coding: Option<&str>, body: &[u8]) -> Http {
        let random: [u8; 128] = self.w.rng.bytes();
        self.s.http(method, path, content_type, coding, body, self.w.now, &random)
    }

    fn pair(&mut self) -> Paired {
        let sent = self.w.contact(&[0], 2, false).build();
        let reply = self.post(&sent.bytes);
        sent.finish(&reply.body, &online().public).expect("the device accepts the response")
    }

    fn open(&mut self, p: &Paired) -> Channel {
        let open = p.session_open(self.w.rng.bytes());
        let reply = self.post(&open);
        p.accept(&open, &reply.body).expect("the device accepts the session")
    }

    /// Pairs, opens a session and advances once.
    fn active(&mut self) -> (Paired, Channel) {
        let p = self.pair();
        let mut ch = self.open(&p);
        let record = ch.record(&RecordContent::Advance { base: 0 });
        let reply = self.post(&record);
        assert!(reply.store.is_some());
        assert!(matches!(ch.read(&reply.body), Some(RecordContent::State { generation: 1, .. })));
        (p.advanced(), ch)
    }

    /// Sends the device's records in one body, and reads the records of the response.
    fn exchange(&mut self, ch: &mut Channel, contents: &[RecordContent]) -> (Reply, Vec<RecordContent>) {
        let body: Vec<u8> = contents.iter().flat_map(|c| ch.record(c)).collect();
        let reply = self.post(&body);
        let got = split(&reply.body).iter().map(|r| ch.read(r).expect("a record of the site, next in sequence")).collect();
        (reply, got)
    }
}

fn data(bytes: &[u8]) -> RecordContent {
    RecordContent::Data(Blob(bytes.to_vec()))
}

// ------------------------------------------------------------------ sections 3 and 7.1 of the profile

#[test]
fn the_site_serves_one_url_and_answers_other_requests_without_reading_them() {
    let mut a = App::new(1);
    let fc = a.w.contact(&[0], 2, false).build().bytes;
    let mt = Some(MEDIA_TYPE);
    let status = |h: &Http| (h.status, h.minicrypt, h.body.len(), h.store.is_some(), h.events.len());
    // Another path, for either method.
    assert_eq!(status(&a.http("POST", "/", mt, None, &fc)), (404, false, 0, false, 0));
    assert_eq!(status(&a.http("GET", "/.well-known/minicrypt/policy", None, None, &[])), (404, false, 0, false, 0));
    // "405 to another method".
    assert_eq!(status(&a.http("PUT", PATH, mt, None, &fc)), (405, false, 0, false, 0));
    // "415 to another media type or to a content coding."
    assert_eq!(status(&a.http("POST", PATH, Some("application/octet-stream"), None, &fc)), (415, false, 0, false, 0));
    assert_eq!(status(&a.http("POST", PATH, None, None, &fc)), (415, false, 0, false, 0));
    assert_eq!(status(&a.http("POST", PATH, Some("application/vnd.minicrypt2; v=1"), None, &fc)), (415, false, 0, false, 0));
    assert_eq!(status(&a.http("POST", PATH, Some("text/plain; application/vnd.minicrypt"), None, &fc)), (415, false, 0, false, 0));
    assert_eq!(status(&a.http("POST", PATH, Some("; application/vnd.minicrypt"), None, &fc)), (415, false, 0, false, 0));
    assert_eq!(status(&a.http("POST", PATH, mt, Some("gzip"), &fc)), (415, false, 0, false, 0));
    // "413 to a body larger than section 3.3 of this profile allows".
    assert_eq!(status(&a.http("POST", PATH, mt, None, &vec![0; MAX_BODY + 1])), (413, false, 0, false, 0));
    // None of those made a pairing.
    assert!(a.s.pairings().is_empty());
    // A body of 1 MiB is read. It does not decode: "the answer is status 200 with `Refused`".
    let h = a.http("POST", PATH, mt, None, &vec![0; MAX_BODY]);
    assert_eq!((h.status, h.minicrypt, h.body), (200, true, refused_body()));
    // `post` holds to the same limit by itself: one byte more is not read.
    assert!(matches!(a.post(&vec![0; MAX_BODY]).events.as_slice(), [Event::Refused(Refused::Malformed(_))]));
    assert_eq!(a.post(&vec![0; MAX_BODY + 1]).events, vec![Event::Refused(Refused::Input("a body over 1 MiB"))]);
    // "`identity` is not a coding." The media type is matched in any case.
    let h = a.http("POST", PATH, Some("Application/VND.Minicrypt"), Some("identity"), &fc);
    assert_eq!((h.status, h.minicrypt, h.store.is_some()), (200, true, true));
    assert!(matches!(h.events[..], [Event::Paired { .. }]));
    assert_eq!(a.s.pairings().len(), 1);
    // 3.1: "A parameter after it is ignored." The request is read as Minicrypt.
    for with in ["application/vnd.minicrypt; v=1", "application/vnd.minicrypt;charset=utf-8", " application/vnd.minicrypt ; v=1", "application/vnd.minicrypt;", "APPLICATION/vnd.minicrypt; a=1; b=2"] {
        let h = a.http("POST", PATH, Some(with), None, &[0]);
        assert_eq!((h.status, h.minicrypt, h.body), (200, true, refused_body()), "{with}");
    }
    let mut b = App::new(1);
    let fc = b.w.contact(&[0], 2, false).build().bytes;
    let h = b.http("POST", PATH, Some("application/vnd.minicrypt; v=1"), None, &fc);
    assert!(matches!(h.events[..], [Event::Paired { .. }]) && h.store.is_some());
}

#[test]
fn a_get_of_the_url_returns_the_signed_record_or_404() {
    let mut a = App::new(1);
    let h = a.http("GET", PATH, None, None, &[]);
    assert_eq!((h.status, h.minicrypt, h.body.len()), (404, false, 0));
    keep(a.s.site_mut().take_record(&signed_record(2), T0).unwrap());
    let h = a.http("GET", PATH, None, None, &[]);
    assert_eq!((h.status, h.minicrypt, h.store.is_none()), (200, true, true));
    assert_eq!(Some(h.body), a.s.site().signed_record());
}

#[test]
fn a_body_that_is_not_a_message_to_a_site_is_answered_with_refused_and_nothing_else() {
    let mut a = App::new(1);
    let p = a.pair();
    let stored = a.s.site().to_bytes();
    let accept = {
        let open = p.session_open([1; 32]);
        a.post(&open).body
    };
    // Nothing, a header alone of each type, a type a centre serves, a reply of the site's own.
    let mut bodies: Vec<Vec<u8>> = vec![Vec::new(), vec![0x4D], b"hello".to_vec(), accept];
    for t in 0..=255u8 {
        bodies.push(header(t).to_vec());
    }
    for body in bodies {
        let reply = a.post(&body);
        // 5.10: every refusal looks the same to the peer.
        assert_eq!(reply.body, refused_body(), "body {body:02x?}");
        assert!(reply.store.is_none() && matches!(reply.events[..], [Event::Refused(_)]));
    }
    assert!(a.s.site().to_bytes() == stored);
    // A message over 1 MiB is not read, whoever hands it over.
    let mut long = a.w.contact(&[0], 2, false).build().bytes;
    long.resize(MAX_BODY + 1, 0);
    let reply = a.post(&long);
    assert_eq!((reply.body, reply.events), (refused_body(), vec![Event::Refused(Refused::Input("a body over 1 MiB"))]));
}

// ------------------------------------------------------------------ section 5 of the profile

#[test]
fn a_first_contact_is_answered_and_a_repeat_gets_the_stored_bytes() {
    let mut a = App::new(1);
    let sent = a.w.contact(&[0], 2, true).build();
    let reply = a.post(&sent.bytes);
    let p = sent.finish(&reply.body, &online().public).unwrap();
    assert_eq!(reply.events, vec![Event::Paired { pairing_id: p.pairing_id }]);
    assert!(reply.store.as_deref() == Some(&a.s.site().to_bytes()[..]));
    a.w.later(5);
    let again = a.post(&sent.bytes);
    assert_eq!(again.body, reply.body);
    assert!(again.store.is_none() && again.events.is_empty());
    // One the site refuses: `Refused`, the reason for the log, and nothing stored.
    let mut c = a.w.contact(&[0], 2, false);
    c.site_id[0] ^= 1;
    let reply = a.post(&c.build().bytes);
    assert_eq!((reply.body, reply.store.is_none(), reply.events), (refused_body(), true, vec![Event::Refused(Refused::SiteId)]));
    // "A `FirstContact` that names a pairing to refresh and arrives on its own is refused".
    let q = a.pair();
    let (c, _) = a.w.refresh(&q, &[0], 2, (2, 0, 1, 0, 0));
    let reply = a.post(&c.build().bytes);
    assert_eq!((reply.body, reply.events), (refused_body(), vec![Event::Refused(Refused::RefreshOutside)]));
}

#[test]
fn a_session_opens_and_the_application_hears_of_each_thing_once() {
    let mut a = App::new(1);
    let p = a.pair();
    assert!(!a.s.pairings()[0].active);
    let open = p.session_open([1; 32]);
    let reply = a.post(&open);
    let mut ch = p.accept(&open, &reply.body).unwrap();
    assert_eq!(reply.events, vec![Event::SessionOpened { sess_id: ch.sess_id, pairing_id: p.pairing_id }]);
    assert!(reply.store.is_none());
    assert_eq!(a.s.channel_binding(&ch.sess_id), Some(ch.cb));
    // The first record makes the pairing active, and that is stored before the answer.
    let (reply, got) = a.exchange(&mut ch, &[data(b"one")]);
    assert_eq!(reply.events, vec![Event::Active { pairing_id: p.pairing_id }, Event::Data { sess_id: ch.sess_id, pairing_id: p.pairing_id, data: b"one".to_vec(), protected: true }]);
    assert!(reply.store.is_some() && got.is_empty() && reply.body.is_empty());
    let (reply, _) = a.exchange(&mut ch, &[data(b"two")]);
    assert_eq!(reply.events, vec![Event::Data { sess_id: ch.sess_id, pairing_id: p.pairing_id, data: b"two".to_vec(), protected: true }]);
    assert!(reply.store.is_none());
    // A `sid` no pairing has.
    let stranger = Paired { pk: [9; 32], ..p.clone() };
    let reply = a.post(&stranger.session_open([1; 32]));
    assert_eq!((reply.body, reply.events), (refused_body(), vec![Event::Refused(Refused::Sid)]));
}

// ------------------------------------------------------------------ section 6 of the profile

#[test]
fn a_run_of_records_is_processed_in_order_and_answered_in_one_body() {
    let mut a = App::new(1);
    let p = a.pair();
    let mut ch = a.open(&p);
    let (reply, got) = a.exchange(&mut ch, &[data(b"a"), RecordContent::Advance { base: 0 }, data(b"b"), RecordContent::Advance { base: 0 }]);
    let next = p.advanced();
    let id = p.pairing_id;
    assert_eq!(
        reply.events,
        vec![
            Event::Active { pairing_id: id },
            Event::Data { sess_id: ch.sess_id, pairing_id: id, data: b"a".to_vec(), protected: true },
            Event::Advanced { pairing_id: id, generation: 1 },
            Event::Data { sess_id: ch.sess_id, pairing_id: id, data: b"b".to_vec(), protected: true },
        ]
    );
    // "a state record for each advance or refresh among them": the second advance moved
    // nothing, and is answered all the same.
    let state = RecordContent::State { generation: 1, sid: Bytes(kdf::sid(&next.pk)) };
    assert_eq!(got, vec![state.clone(), state]);
    // What is stored is the state after the last record.
    assert!(reply.store.as_deref() == Some(&a.s.site().to_bytes()[..]));
    assert_eq!(a.s.pairings()[0].generation, 1);
}

#[test]
fn a_data_record_with_no_payload_asks_for_what_is_waiting() {
    let mut a = App::new(1);
    let (p, mut ch) = a.active();
    // "A site that has nothing to send answers with an empty body." The empty record "is not
    // handed to the application".
    let (reply, got) = a.exchange(&mut ch, &[data(b"")]);
    assert!(reply.body.is_empty() && reply.events.is_empty() && got.is_empty());
    // What the application sends waits for the device's next request, and leaves in order.
    a.s.send(&ch.sess_id, b"first").unwrap();
    a.s.send(&ch.sess_id, b"second").unwrap();
    assert_eq!(a.s.send(&ch.sess_id, b"").err(), Some(Refused::Input("1 to 16,384 bytes in one record")));
    assert_eq!(a.s.send(&ch.sess_id, &vec![0; MAX_DATA + 1]).err(), Some(Refused::Input("1 to 16,384 bytes in one record")));
    assert!(a.s.send(&ch.sess_id, &vec![7; MAX_DATA]).is_ok());
    assert_eq!(a.s.send(&[9; 16], b"x").err(), Some(Refused::Session));
    let (reply, got) = a.exchange(&mut ch, &[data(b"")]);
    assert_eq!(got, vec![data(b"first"), data(b"second"), data(&vec![7; MAX_DATA])]);
    assert!(reply.events.is_empty() && reply.store.is_none());
    // It left once.
    let (_, got) = a.exchange(&mut ch, &[data(b"")]);
    assert!(got.is_empty());
    // It follows what the request's own records are answered with.
    a.s.send(&ch.sess_id, b"after").unwrap();
    let (_, got) = a.exchange(&mut ch, &[RecordContent::Advance { base: 1 }]);
    assert_eq!(got, vec![RecordContent::State { generation: 2, sid: Bytes(kdf::sid(&p.advanced().pk)) }, data(b"after")]);
}

#[test]
fn a_response_is_at_most_1_mib_and_the_rest_waits() {
    let mut a = App::new(1);
    let (_, mut ch) = a.active();
    for i in 0..70u8 {
        a.s.send(&ch.sess_id, &vec![i; MAX_DATA]).unwrap();
    }
    let (reply, first) = a.exchange(&mut ch, &[data(b"")]);
    assert!(reply.body.len() <= MAX_BODY);
    // One more record would not have fitted.
    let one = reply.body.len() / first.len();
    assert!(reply.body.len() + one > MAX_BODY && first.len() < 70);
    let (reply, rest) = a.exchange(&mut ch, &[data(b"")]);
    assert!(reply.body.len() <= MAX_BODY);
    let all: Vec<RecordContent> = first.into_iter().chain(rest).collect();
    assert_eq!(all, (0..70u8).map(|i| data(&vec![i; MAX_DATA])).collect::<Vec<_>>());
}

#[test]
fn a_fault_in_a_run_keeps_the_effect_of_the_records_before_it() {
    let mut a = App::new(1);
    let p = a.pair();
    let mut ch = a.open(&p);
    // An advance, a data record, and a record that is not the next in sequence.
    let mut body = ch.record(&RecordContent::Advance { base: 0 });
    body.extend(ch.record(&data(b"kept")));
    body.extend(ch.seal_at(7, &ch.k_d2s, &[0, 1]));
    let reply = a.post(&body);
    assert_eq!(reply.body, refused_body());
    assert_eq!(
        reply.events,
        vec![
            Event::Active { pairing_id: p.pairing_id },
            Event::Advanced { pairing_id: p.pairing_id, generation: 1 },
            Event::Data { sess_id: ch.sess_id, pairing_id: p.pairing_id, data: b"kept".to_vec(), protected: true },
            Event::Refused(Refused::Sequence),
        ]
    );
    // "each was authenticated when it was processed": the advance is stored.
    assert!(reply.store.as_deref() == Some(&a.s.site().to_bytes()[..]));
    assert_eq!(a.s.pairings()[0].generation, 1);
    // A fault in the first record keeps nothing, because there is nothing before it.
    let mut ch = a.open(&p.advanced());
    let reply = a.post(&ch.seal_at(1, &ch.k_d2s, &[0, 1]));
    assert_eq!((reply.body, reply.store.is_none(), reply.events), (refused_body(), true, vec![Event::Refused(Refused::Sequence)]));
    let (reply, _) = a.exchange(&mut ch, &[data(b"x")]);
    assert_eq!(reply.events.len(), 1);
}

/// 8.2, and 6.1 of the profile: a record that "opens to content the site cannot use" is answered
/// `Refused`, after it took its place in the sequence and made a pending pairing active.
#[test]
fn a_record_that_opens_and_cannot_be_used_has_its_place_in_the_run() {
    let mut a = App::new(1);
    let p = a.pair();
    let mut ch = a.open(&p);
    // A state record, which a device does not send, and then a data record.
    let mut body = ch.seal_at(0, &ch.k_d2s, &RecordContent::State { generation: 0, sid: Bytes([0; 16]) }.to_bytes_unchecked());
    body.extend(ch.seal_at(1, &ch.k_d2s, &[0, 1]));
    let reply = a.post(&body);
    assert_eq!(reply.body, refused_body());
    assert_eq!(reply.events, vec![Event::Active { pairing_id: p.pairing_id }, Event::Refused(Refused::RecordType)]);
    // The pairing is active, and that is stored before `Refused` leaves.
    assert!(reply.store.as_deref() == Some(&a.s.site().to_bytes()[..]));
    assert!(a.s.pairings()[0].active);
    // The record after the faulty one was not processed, so record 1 is the next.
    ch.sent = 1;
    let (reply, _) = a.exchange(&mut ch, &[data(b"x")]);
    assert_eq!(reply.events, vec![Event::Data { sess_id: ch.sess_id, pairing_id: p.pairing_id, data: b"x".to_vec(), protected: true }]);
    assert!(reply.store.is_none());
}

#[test]
fn a_body_that_is_not_a_run_of_one_session_is_refused_whole() {
    let mut a = App::new(1);
    let p = a.pair();
    let ch = a.open(&p);
    let mut other = a.open(&p);
    let stored = a.s.site().to_bytes();
    // A good record, then one of another session.
    let good = ch.seal_at(0, &ch.k_d2s, &[0, 1]);
    let mut body = good.clone();
    body.extend(other.record(&data(b"x")));
    let reply = a.post(&body);
    assert_eq!((reply.body, reply.store.is_none(), reply.events), (refused_body(), true, vec![Event::Refused(Refused::Session)]));
    // A structure a site is never sent, whole and well formed: it is not read as records.
    let foreign = a.post(&header(ty::REFUSED));
    assert_eq!((foreign.body, foreign.events), (refused_body(), vec![Event::Refused(Refused::Malformed("a type a site does not serve"))]));
    // A good record, then bytes that are no record: one byte, a header, a record cut short.
    for tail in [vec![0u8], header(ty::RECORD).to_vec(), good[..good.len() - 1].to_vec(), header(ty::SESSION_OPEN).to_vec()] {
        let mut body = good.clone();
        body.extend(tail);
        let reply = a.post(&body);
        assert_eq!((reply.body, reply.store.is_none(), reply.events), (refused_body(), true, vec![Event::Refused(Refused::Malformed("a run of records"))]));
    }
    // Nothing was processed: the pairing is still pending, and record 0 is still the next.
    assert!(a.s.site().to_bytes() == stored && !a.s.pairings()[0].active);
    let reply = a.post(&good);
    assert_eq!(reply.events.len(), 2);
    assert!(a.s.pairings()[0].active);
}

#[test]
fn either_side_ends_a_session() {
    let mut a = App::new(1);
    let (p, mut ch) = a.active();
    // The device closes: the application is told, and the answer is an empty body. What the
    // application had waiting for the session goes with it.
    a.s.send(&ch.sess_id, b"never read").unwrap();
    assert_eq!(a.s.queued(&ch.sess_id), 1);
    let (reply, got) = a.exchange(&mut ch, &[RecordContent::Close]);
    assert!(got.is_empty() && reply.body.is_empty());
    assert_eq!(a.s.queued(&ch.sess_id), 0);
    assert_eq!(reply.events.last(), Some(&Event::Closed { sess_id: ch.sess_id, pairing_id: p.pairing_id }));
    assert_eq!(a.s.channel_binding(&ch.sess_id), None);
    assert_eq!(a.s.send(&ch.sess_id, b"x").err(), Some(Refused::Session));
    assert_eq!(a.s.close(&ch.sess_id).err(), Some(Refused::Session));
    let record = ch.record(&data(b"late"));
    assert_eq!(a.post(&record).events, vec![Event::Refused(Refused::Session)]);
    // The application closes: the close record leaves with the next response, after the data
    // that was waiting.
    let mut ch = a.open(&p);
    a.s.send(&ch.sess_id, b"last words").unwrap();
    a.s.close(&ch.sess_id).unwrap();
    let (reply, got) = a.exchange(&mut ch, &[data(b"")]);
    assert_eq!(got, vec![data(b"last words"), RecordContent::Close]);
    assert_eq!(reply.events, vec![Event::Closed { sess_id: ch.sess_id, pairing_id: p.pairing_id }]);
    let record = ch.record(&data(b"late"));
    assert_eq!(a.post(&record).events, vec![Event::Refused(Refused::Session)]);
}

#[test]
fn a_refresh_in_a_run_is_told_to_the_application_either_way() {
    let mut a = App::new(1);
    let (p, mut ch) = a.active();
    let (c, ar) = a.w.refresh(&p, &[0], 2, (2, 0, 1, 0, 0));
    let sent = c.build();
    let record = ch.refresh(&sent.bytes);
    let reply = a.post(&record);
    let next = refreshed(&p, &sent, &ar);
    assert_eq!(reply.events, vec![Event::Refreshed { pairing_id: p.pairing_id, generation: 2 }]);
    assert!(reply.store.is_some());
    assert_eq!(ch.read(&reply.body), Some(RecordContent::State { generation: 2, sid: Bytes(kdf::sid(&next.pk)) }));
    assert_eq!(*a.s.wg_psk(&p.pairing_id, a.w.now).unwrap(), *kdf::wg_psk(&next.pk));
    // One the site does not commit: the reason for the log, and the state record all the same.
    let (mut c, _) = a.w.refresh(&next, &[0], 2, (2, 0, 1, 0, 0));
    c.inner.base = 1;
    let record = ch.refresh(&c.build().bytes);
    let reply = a.post(&record);
    assert_eq!((reply.events, reply.store.is_none()), (vec![Event::Refused(Refused::RefreshBase)], true));
    assert_eq!(ch.read(&reply.body), Some(RecordContent::State { generation: 2, sid: Bytes(kdf::sid(&next.pk)) }));
}

// ------------------------------------------------------------------ 8.6, 9.5: what an application may have

#[test]
fn the_application_gets_the_keys_of_8_6_for_an_active_pairing_and_no_other() {
    let mut a = App::new(1);
    let p = a.pair();
    let now = a.w.now;
    // Pending: "has proved nothing". Unknown: no pairing.
    assert_eq!(a.s.wg_psk(&p.pairing_id, now).err(), Some(Refused::State("the pairing is pending")));
    assert!(a.s.tls_psk(&p.pairing_id, now).is_err());
    assert_eq!(a.s.wg_psk(&[9; 16], now).err(), Some(Refused::Pairing));
    let mut ch = a.open(&p);
    let _ = a.exchange(&mut ch, &[data(b"x")]);
    assert_eq!(*a.s.wg_psk(&p.pairing_id, now).unwrap(), *kdf::wg_psk(&p.pk));
    let tls = a.s.tls_psk(&p.pairing_id, now).unwrap();
    assert_eq!((*tls.epsk, tls.context), (*kdf::tls_psk(&p.pk), a.s.site().site_id()));
    assert_eq!(tls.identity[6..], kdf::sid(&p.pk));
    // A handshake names the pairing by the identity of its current generation.
    assert_eq!(a.s.tls_identity(&tls.identity), Some(p.pairing_id));
    assert_eq!(a.s.tls_identity(&tls.identity[1..]), None);
    let mut other = tls.identity.clone();
    other[10] ^= 1;
    assert_eq!(a.s.tls_identity(&other), None);
    // After an advance the keys are those of the new generation, and the old identity names
    // nothing.
    let (reply, _) = a.exchange(&mut ch, &[RecordContent::Advance { base: 0 }]);
    assert_eq!(reply.events, vec![Event::Advanced { pairing_id: p.pairing_id, generation: 1 }]);
    assert_eq!(*a.s.wg_psk(&p.pairing_id, now).unwrap(), *kdf::wg_psk(&p.advanced().pk));
    assert_eq!(a.s.tls_identity(&tls.identity), None);
}

#[test]
fn a_pairing_below_its_min_assurance_gets_no_key_and_its_data_is_marked() {
    let mut a = App::new(1);
    keep(inspect::set_config(a.s.site_mut(), 1, SitePolicy { min_assurance: 2, ..default_policy() }, 3));
    let (p, mut ch) = a.active();
    let now = a.w.now;
    assert_eq!(a.s.assurance(&p.pairing_id, now), Some((2, true)));
    assert!(a.s.wg_psk(&p.pairing_id, now).is_ok());
    let mut v = a.s.site().view().clone();
    v.breaches = vec![Breach { centre_id: 1, start: 0, end: NOT_ENDED }];
    keep(inspect::set_view(a.s.site_mut(), v));
    assert_eq!(a.s.assurance(&p.pairing_id, now), Some((0, false)));
    assert_eq!(a.s.wg_psk(&p.pairing_id, now).err(), Some(Refused::Unprotected));
    assert_eq!(a.s.tls_psk(&p.pairing_id, now).err(), Some(Refused::Unprotected));
    let (reply, _) = a.exchange(&mut ch, &[data(b"x")]);
    assert_eq!(reply.events, vec![Event::Data { sess_id: ch.sess_id, pairing_id: p.pairing_id, data: b"x".to_vec(), protected: false }]);
    assert_eq!(a.s.assurance(&[9; 16], now), None);
}

#[test]
fn deleting_a_pairing_ends_its_sessions() {
    let mut a = App::new(1);
    let (p, mut ch) = a.active();
    let (q, mut other) = a.active();
    let step = a.s.delete_pairing(&p.pairing_id).unwrap();
    assert!(step.store.is_some());
    assert_eq!(a.s.delete_pairing(&p.pairing_id).err(), Some(Refused::Pairing));
    assert_eq!(a.s.channel_binding(&ch.sess_id), None);
    let record = ch.record(&data(b"x"));
    assert_eq!(a.post(&record).events, vec![Event::Refused(Refused::Session)]);
    assert_eq!(a.s.wg_psk(&p.pairing_id, a.w.now).err(), Some(Refused::Pairing));
    // The other pairing goes on.
    let (reply, _) = a.exchange(&mut other, &[data(b"x")]);
    assert_eq!(reply.events.len(), 1);
    // Unused for 400 days.
    let late = a.w.now + 402 * 86_400;
    assert_eq!(keep(a.s.delete_unused(a.w.now).unwrap()), Vec::<[u8; 16]>::new());
    assert_eq!(keep(a.s.delete_unused(late).unwrap()), vec![q.pairing_id]);
    assert_eq!(a.s.channel_binding(&other.sess_id), None);
    // After a breach of the servers.
    let (_, ch) = a.active();
    a.s.send(&ch.sess_id, b"x").unwrap();
    assert_eq!(keep(a.s.delete_all().unwrap()), 1);
    assert!(a.s.pairings().is_empty() && a.s.channel_binding(&ch.sess_id).is_none());
}

#[test]
fn a_restart_keeps_the_pairings_and_loses_the_sessions() {
    let mut a = App::new(1);
    let (p, mut ch) = a.active();
    a.s.send(&ch.sess_id, b"waiting").unwrap();
    let stored = a.s.site().to_bytes();
    a.s = Server::open(&stored).unwrap();
    let record = ch.record(&data(b"x"));
    assert_eq!(a.post(&record).events, vec![Event::Refused(Refused::Session)]);
    // "It opens a new session" (6.4 of the profile). What waited for the old one is gone.
    let mut ch = a.open(&p);
    let (reply, got) = a.exchange(&mut ch, &[data(b"x")]);
    assert!(got.is_empty() && reply.events.len() == 1);
    assert!(Server::open(&stored[..stored.len() - 1]).is_err());
}

#[test]
fn a_decision_that_cannot_be_stored_is_answered_503_and_was_not_made() {
    // Section 3.2 of the profile: "A server that has decided on a request and cannot store
    // what it decided answers 503 with an empty body, whatever the message was. The failure
    // is the store's, and no check's. A client treats it as silence and sends again."
    let mut a = App::new(1);
    let (p, mut ch) = a.active();
    a.s.send(&ch.sess_id, b"waiting").unwrap();
    // What the store holds: the last state that was written.
    let held = a.s.site().to_bytes();
    // A first contact is decided. The caller cannot store the decision.
    let sent = a.w.contact(&[0], 2, true).build();
    let decided = a.http("POST", PATH, Some(MEDIA_TYPE), None, &sent.bytes);
    assert!(decided.status == 200 && decided.store.is_some() && a.s.site().to_bytes() != held);
    let h = a.s.not_stored(&held).unwrap();
    assert_eq!((h.status, h.minicrypt, h.body.len(), h.store.is_none(), h.events.len()), (503, false, 0, true, 0));
    // The machine goes on from what the store holds: the decision was not made.
    assert!(a.s.site().to_bytes() == held);
    assert_eq!(a.s.pairings().len(), 1);
    // "A client treats it as silence and sends again." The request is decided again, and is
    // not answered from a response store that no disk holds.
    let again = a.http("POST", PATH, Some(MEDIA_TYPE), None, &sent.bytes);
    assert!(again.status == 200 && again.store.is_some());
    assert!(matches!(again.events.as_slice(), [Event::Paired { .. }]));
    assert!(sent.finish(&again.body, &online().public).is_some());
    // As after a restart, the sessions are gone and so is what waited for them: a record of
    // one may have moved a pair key that the store never held.
    let record = ch.record(&data(b"x"));
    assert_eq!(a.post(&record).events, vec![Event::Refused(Refused::Session)]);
    assert_eq!(a.s.queued(&ch.sess_id), 0);
    let mut ch = a.open(&p);
    let (_, got) = a.exchange(&mut ch, &[data(b"x")]);
    assert!(got.is_empty());
    // What the store holds cannot be read: the machine is left as it was, and the caller
    // answers nothing from it.
    let now = a.s.site().to_bytes();
    assert!(a.s.not_stored(&held[..held.len() - 1]).is_err());
    assert!(a.s.site().to_bytes() == now);
}

#[test]
fn the_clock_ends_a_session_nobody_used_and_what_waited_for_it() {
    let mut a = App::new(1);
    let p = a.pair();
    let mut ch = a.open(&p);
    a.s.send(&ch.sess_id, b"waiting").unwrap();
    a.w.later(30);
    let _ = a.s.tick(a.w.now).unwrap();
    assert_eq!(a.s.channel_binding(&ch.sess_id), None);
    assert_eq!(a.s.send(&ch.sess_id, b"x").err(), Some(Refused::Session));
    let record = ch.record(&data(b"x"));
    assert_eq!(a.post(&record).events, vec![Event::Refused(Refused::Session)]);
    // One that was used lasts.
    let mut ch = a.open(&p);
    let _ = a.exchange(&mut ch, &[data(b"x")]);
    a.w.later(3600);
    let step = a.s.tick(a.w.now).unwrap();
    assert!(step.store.is_some(), "the hour moved the chain keys");
    assert!(a.s.channel_binding(&ch.sess_id).is_some());
}
