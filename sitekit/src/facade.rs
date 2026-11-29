//! What an application sees of a site: the one URL of *Minicrypt over HTTP* (Draft 0.2), the
//! data of its sessions, and the keys that section 8.6 allows.
//!
//! `Server` owns the machine. An application gives it each request of the URL and gets the
//! response, with what happened as a list of events. It never gets a pair key, a session key,
//! a chain key, a ticket key, a contribution or an online signing key. What it can get:
//!
//! | Method | What it returns | Section |
//! | --- | --- | --- |
//! | `wg_psk` | `Derive(PK_i, "MC1 wg psk", 32)` | 8.6 |
//! | `tls_psk` | `epsk`, its external identity and its context | 8.6 |
//! | `channel_binding` | `cb` of a session | 8.7 |
//!
//! The first two are given only for a pairing that is active and whose assurance meets its
//! stored `min_assurance` (9.5).
//!
//! 5.10, store before send: every answer comes with `store`. When it is `Some`, the caller
//! writes those bytes durably, and only then sends the body or acts on an event.

use std::collections::{HashMap, HashSet, VecDeque};

use minicrypt_core::prim::Key;
use minicrypt_core::structs::{FirstContactResponse, PskIdentity, Record, Wire, MAX_DATA};
use minicrypt_core::wire::{header, message_type, ty, Reader};

use crate::contact::ContactRandom;
use crate::pairing::{Handled, Outcome, Sessions};
use crate::state::PairingView;
use crate::{Refused, Site, Step};

/// Section 3.3 of the profile: the largest body of a request to a site, and of a response.
pub const MAX_BODY: usize = 1 << 20;
/// Section 3 of the profile.
pub const PATH: &str = "/.well-known/minicrypt";
pub const MEDIA_TYPE: &str = "application/vnd.minicrypt";

/// What happened, for the application. No event holds a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A first contact was answered and a pairing stored as pending (7.5).
    Paired { pairing_id: [u8; 16] },
    /// The first session record from the device was verified: the pairing is active (7.5).
    Active { pairing_id: [u8; 16] },
    SessionOpened { sess_id: [u8; 16], pairing_id: [u8; 16] },
    /// Application bytes from the device (8.2, type 0). `protected` is false while the
    /// pairing's assurance is below its stored `min_assurance` (9.5).
    Data { sess_id: [u8; 16], pairing_id: [u8; 16], data: Vec<u8>, protected: bool },
    /// The pair key moved to `generation` by an advance (8.3). Keys of 8.6 handed out before
    /// are those of the old generation.
    Advanced { pairing_id: [u8; 16], generation: u64 },
    /// The pair key moved to `generation` by a refresh (8.4).
    Refreshed { pairing_id: [u8; 16], generation: u64 },
    Closed { sess_id: [u8; 16], pairing_id: [u8; 16] },
    /// Something was refused. For the log of this machine only: 5.10, "a failed check MUST NOT
    /// reveal to a peer which check failed."
    Refused(Refused),
}

/// The answer to one message.
#[must_use = "store `store` durably before sending `body` (5.10)"]
#[derive(Debug)]
pub struct Reply {
    pub store: Option<Vec<u8>>,
    /// The reply, `Refused`, or nothing (section 3.2 of the profile).
    pub body: Vec<u8>,
    pub events: Vec<Event>,
}

/// The answer to one HTTP request.
#[must_use = "store `store` durably before sending the response (5.10)"]
#[derive(Debug)]
pub struct Http {
    pub status: u16,
    /// Whether the response has the media type `application/vnd.minicrypt`.
    pub minicrypt: bool,
    pub body: Vec<u8>,
    pub store: Option<Vec<u8>>,
    pub events: Vec<Event>,
}

impl Http {
    /// Section 3.2 of the profile: status 503 with an empty body, for a decision that could not
    /// be stored. It is the same whatever the message was and whatever was decided.
    pub fn not_stored() -> Http {
        Http { status: 503, minicrypt: false, body: Vec::new(), store: None, events: Vec::new() }
    }
}

/// 8.6: what a TLS 1.3 stack imports, following RFC 9258.
pub struct TlsPsk {
    pub epsk: Key,
    /// `header || sid_i`.
    pub identity: Vec<u8>,
    /// `site_id`.
    pub context: [u8; 16],
}

pub struct Server {
    site: Site,
    sessions: Sessions,
    /// Application data waiting for each session (section 6.1 of the profile: "any data the
    /// site has waiting for that session"). Not stored: it goes with the session.
    waiting: HashMap<[u8; 16], VecDeque<Vec<u8>>>,
    /// Sessions the application has closed. The close record leaves with the next response.
    closing: HashSet<[u8; 16]>,
}

fn refused() -> Vec<u8> {
    header(ty::REFUSED).to_vec()
}

impl Server {
    pub fn new(site: Site) -> Server {
        Server { site, sessions: Sessions::new(), waiting: HashMap::new(), closing: HashSet::new() }
    }

    /// Starts from stored state. Every session that was open is gone, and a device opens
    /// another (section 6.4 of the profile).
    pub fn open(stored: &[u8]) -> Result<Server, Refused> {
        Ok(Server::new(Site::from_bytes(stored)?))
    }

    /// The machine, for what an operator does: components and activation (6.10), the record
    /// and the online keys (10.8), manifests, tables, snapshots and entries (10.3, 10.7).
    pub fn site(&self) -> &Site {
        &self.site
    }

    pub fn site_mut(&mut self) -> &mut Site {
        &mut self.site
    }

    /// Replaces the machine with a newer stored state: another process changed it.
    pub fn reload(&mut self, stored: &[u8]) -> Result<(), Refused> {
        self.site = Site::from_bytes(stored)?;
        Ok(())
    }

    /// Section 3.2 of the profile: "A server that has decided on a request and cannot store
    /// what it decided answers 503 with an empty body, whatever the message was. The failure is
    /// the store's, and no check's. A client treats it as silence and sends again."
    ///
    /// The caller could not write the `store` of an answer. It gives what its store still
    /// holds, sends this answer in place of the one it had, and acts on none of that one's
    /// events. The machine goes on from `held`, as after a restart: the decision was not made,
    /// and every session is gone (section 6.4 of the profile), since a record of one may have
    /// moved a pair key that the store never held.
    ///
    /// If `held` does not read back, the machine is left as it was and is ahead of the store.
    /// The caller then answers nothing from it until it has a state that does.
    pub fn not_stored(&mut self, held: &[u8]) -> Result<Http, Refused> {
        *self = Server::open(held)?;
        Ok(Http::not_stored())
    }

    /// What the clock alone changes. Call it every minute or so.
    pub fn tick(&mut self, now: u64) -> Result<Step<()>, Refused> {
        let step = self.site.tick(now)?;
        self.sessions.sweep(now);
        let (sessions, site) = (&self.sessions, &self.site);
        self.waiting.retain(|id, _| sessions.pairing_of(id).is_some_and(|p| site.pairing(&p).is_some()));
        self.closing.retain(|id| sessions.pairing_of(id).is_some());
        Ok(step)
    }

    // ------------------------------------------------------------------ the one URL

    /// One HTTP request, by sections 3, 5, 6 and 7.1 of the profile. `path` is the request's
    /// path with no query. `random` is 128 fresh random bytes.
    #[allow(clippy::too_many_arguments)]
    pub fn http(&mut self, method: &str, path: &str, content_type: Option<&str>, content_encoding: Option<&str>, body: &[u8], now: u64, random: &[u8; 128]) -> Http {
        let plain = |status: u16| Http { status, minicrypt: false, body: Vec::new(), store: None, events: Vec::new() };
        // Section 3: "A site serves nothing below its URL: a request there gets 404."
        if path != PATH {
            return plain(404);
        }
        match method {
            // 7.1: "The answer is status 200 with the structure as the body, or status 404
            // with an empty body."
            "GET" => match self.site.signed_record() {
                Some(record) => Http { status: 200, minicrypt: true, body: record, store: None, events: Vec::new() },
                None => plain(404),
            },
            "POST" => {
                // 3.1: "A server MUST answer 415 to a request whose `Content-Encoding` names
                // one. `identity` is not a coding."
                if content_encoding.is_some_and(|c| !c.trim().eq_ignore_ascii_case("identity")) {
                    return plain(415);
                }
                // 3.1: "The media type is `application/vnd.minicrypt`. A parameter after it is
                // ignored." 3.2: "415 to another media type". The type is what stands before
                // the first `;`, in any case.
                let media_type = content_type.map(|c| c.split(';').next().unwrap_or_default().trim());
                if !media_type.is_some_and(|m| m.eq_ignore_ascii_case(MEDIA_TYPE)) {
                    return plain(415);
                }
                // 3.2, 3.3: "413 to a body larger than section 3.3 of this profile allows".
                if body.len() > MAX_BODY {
                    return plain(413);
                }
                let reply = self.post(body, now, random);
                Http { status: 200, minicrypt: true, body: reply.body, store: reply.store, events: reply.events }
            }
            // 3.2: "405 to another method".
            _ => plain(405),
        }
    }

    /// One message to the site (section 5 of the profile). "The server tells messages apart
    /// by the type byte of the header." "A party answers `Refused` to a type it does not
    /// serve."
    pub fn post(&mut self, body: &[u8], now: u64, random: &[u8; 128]) -> Reply {
        let random = ContactRandom::from_bytes(random);
        let fail = |e: Refused| Reply { store: None, body: refused(), events: vec![Event::Refused(e)] };
        if body.len() > MAX_BODY {
            return fail(Refused::Input("a body over 1 MiB"));
        }
        match message_type(body) {
            Ok(ty::FIRST_CONTACT) => match self.site.first_contact(body, now, &random) {
                Ok(step) => {
                    // A repeat is answered from the response store, and stores nothing.
                    let mut events = Vec::new();
                    if step.store.is_some() {
                        // The response's own decoder gives its `pairing_id`.
                        let hybrid = minicrypt_core::structs::FirstContact::decode(body).is_ok_and(|fc| fc.hybrid_flag == 1);
                        if let Ok(resp) = FirstContactResponse::decode(&step.out, hybrid) {
                            events.push(Event::Paired { pairing_id: resp.pairing_id.0 });
                        }
                    }
                    Reply { store: step.store, body: step.out, events }
                }
                Err(e) => fail(e),
            },
            Ok(ty::SESSION_OPEN) => match self.sessions.open(&self.site, body, now, random.site_nonce) {
                Ok(opened) => Reply { store: None, body: opened.accept, events: vec![Event::SessionOpened { sess_id: opened.sess_id, pairing_id: opened.pairing_id }] },
                Err(e) => fail(e),
            },
            Ok(ty::RECORD) => self.records(body, now),
            Ok(_) => fail(Refused::Malformed("a type a site does not serve")),
            Err(_) => fail(Refused::Malformed("header")),
        }
    }

    /// Section 6.1 of the profile: a run of records of one session.
    fn records(&mut self, body: &[u8], now: u64) -> Reply {
        let fail = |store: Option<Vec<u8>>, mut events: Vec<Event>, e: Refused| {
            events.push(Event::Refused(e));
            Reply { store, body: refused(), events }
        };
        // "A record gives its own length, so a run needs no framing." "A site first reads the
        // whole body as a run of records of one session. If the body does not decode as one,
        // or a record names another session than the first, the site answers `Refused` and no
        // record of the body has any effect."
        let mut run: Vec<&[u8]> = Vec::new();
        let mut r = Reader::new(body);
        let mut first: Option<[u8; 16]> = None;
        while r.remaining() > 0 {
            let before = r.consumed().len();
            let rec = match Record::read(&mut r) {
                Ok(rec) => rec,
                Err(_) => return fail(None, Vec::new(), Refused::Malformed("a run of records")),
            };
            // "Every record of a body belongs to one session".
            if *first.get_or_insert(rec.sess_id.0) != rec.sess_id.0 {
                return fail(None, Vec::new(), Refused::Session);
            }
            match body.get(before..r.consumed().len()) {
                Some(bytes) => run.push(bytes),
                None => return fail(None, Vec::new(), Refused::Malformed("a run of records")),
            }
        }
        let Some(sess_id) = first else {
            return fail(None, Vec::new(), Refused::Malformed("an empty run"));
        };

        // "It then processes the records in order. If one is not the next in sequence, does
        // not open, or opens to content the site cannot use, the site answers `Refused`. It
        // keeps the effect of the records before that one, because each was authenticated when
        // it was processed." One that opens has an effect of its own first (8.2): it took its
        // place in the sequence, and a pending pairing is active.
        let mut store = None;
        let mut events = Vec::new();
        let mut out: Vec<u8> = Vec::new();
        for bytes in run {
            let Handled { pairing_id, outcome, reply, activated, .. } = match self.sessions.record(&mut self.site, bytes, now) {
                Ok(step) => {
                    if step.store.is_some() {
                        store = step.store;
                    }
                    step.out
                }
                Err(e) => return fail(store, events, e),
            };
            if activated {
                events.push(Event::Active { pairing_id });
            }
            let generation = self.site.pairing(&pairing_id).map_or(0, |p| p.generation);
            match outcome {
                // 6.3 of the profile: "a data record with an empty payload is not handed to
                // the application".
                Outcome::Data(data) if data.is_empty() => {}
                Outcome::Data(data) => {
                    let protected = self.site.protected(&pairing_id, now) == Some(true);
                    events.push(Event::Data { sess_id, pairing_id, data, protected });
                }
                Outcome::Advance { moved: true } => events.push(Event::Advanced { pairing_id, generation }),
                Outcome::Advance { moved: false } => {}
                Outcome::Refresh(Ok(())) => events.push(Event::Refreshed { pairing_id, generation }),
                Outcome::Refresh(Err(e)) => events.push(Event::Refused(e)),
                Outcome::Unusable(e) => return fail(store, events, e),
                Outcome::Close => {
                    self.waiting.remove(&sess_id);
                    self.closing.remove(&sess_id);
                    events.push(Event::Closed { sess_id, pairing_id });
                }
            }
            if let Some(reply) = reply {
                out.extend_from_slice(&reply);
            }
        }

        // "Its response holds what those records are answered with ... and any data the site
        // has waiting for that session." "A body is at most 1 MiB. What does not fit waits for
        // the next exchange."
        while let Some(data) = self.waiting.get(&sess_id).and_then(|q| q.front()) {
            if out.len() + data.len() + 64 > MAX_BODY {
                break;
            }
            match self.sessions.data(&sess_id, data, now) {
                Ok(record) => out.extend_from_slice(&record),
                Err(_) => break,
            }
            if let Some(q) = self.waiting.get_mut(&sess_id) {
                q.pop_front();
            }
        }
        if self.closing.remove(&sess_id) {
            if let Some(pairing_id) = self.sessions.pairing_of(&sess_id) {
                if let Ok(record) = self.sessions.close(&sess_id) {
                    out.extend_from_slice(&record);
                    self.waiting.remove(&sess_id);
                    events.push(Event::Closed { sess_id, pairing_id });
                }
            }
        }
        Reply { store, body: out, events }
    }

    // ------------------------------------------------------------------ data

    /// Queues application bytes for a session. They leave in the response to the device's
    /// next request of that session (6.1, 6.3 of the profile): HTTP gives a site no way to
    /// speak first.
    pub fn send(&mut self, sess_id: &[u8; 16], data: &[u8]) -> Result<(), Refused> {
        if data.is_empty() || data.len() > MAX_DATA {
            return Err(Refused::Input("1 to 16,384 bytes in one record"));
        }
        if self.sessions.pairing_of(sess_id).is_none() {
            return Err(Refused::Session);
        }
        self.waiting.entry(*sess_id).or_default().push_back(data.to_vec());
        Ok(())
    }

    /// How many pieces of application data wait for a session's next request.
    pub fn queued(&self, sess_id: &[u8; 16]) -> usize {
        self.waiting.get(sess_id).map_or(0, |q| q.len())
    }

    /// Ends a session (6.5 of the profile). The close record leaves with the next response.
    pub fn close(&mut self, sess_id: &[u8; 16]) -> Result<(), Refused> {
        if self.sessions.pairing_of(sess_id).is_none() {
            return Err(Refused::Session);
        }
        self.closing.insert(*sess_id);
        Ok(())
    }

    /// 8.7: `cb` of a session, for a sign-in to sign or MAC.
    pub fn channel_binding(&self, sess_id: &[u8; 16]) -> Option<[u8; 32]> {
        self.sessions.channel_binding(sess_id)
    }

    // ------------------------------------------------------------------ 8.6: the keys an application may have

    /// 8.6, WireGuard: the 32-byte pre-shared key of a pairing's current generation. It
    /// changes at every `Advanced` and `Refreshed` event of the pairing.
    pub fn wg_psk(&self, pairing_id: &[u8; 16], now: u64) -> Result<Key, Refused> {
        self.site.wg_psk(pairing_id, now)
    }

    /// 8.6, TLS 1.3 with an external pre-shared key.
    pub fn tls_psk(&self, pairing_id: &[u8; 16], now: u64) -> Result<TlsPsk, Refused> {
        let (epsk, identity) = self.site.tls_psk(pairing_id, now)?;
        Ok(TlsPsk { epsk, identity, context: self.site.site_id() })
    }

    /// The pairing an external identity of a TLS handshake names (8.6: `header || sid_i`).
    pub fn tls_identity(&self, identity: &[u8]) -> Option<[u8; 16]> {
        self.site.pairing_of_sid(&PskIdentity::decode(identity).ok()?.sid.0)
    }

    // ------------------------------------------------------------------ pairings

    pub fn pairings(&self) -> Vec<PairingView> {
        self.site.pairing_ids().iter().filter_map(|id| self.site.pairing(id)).collect()
    }

    /// 9.5: `A(pairing)` now, and whether it meets the pairing's stored `min_assurance`.
    pub fn assurance(&self, pairing_id: &[u8; 16], now: u64) -> Option<(u8, bool)> {
        Some((self.site.assurance(pairing_id, now)?, self.site.protected(pairing_id, now)?))
    }

    /// 8.8: deletes a pairing, with its sessions.
    pub fn delete_pairing(&mut self, pairing_id: &[u8; 16]) -> Result<Step<()>, Refused> {
        let step = self.site.delete_pairing(pairing_id)?;
        self.sessions.drop_pairing(pairing_id);
        Ok(step)
    }

    /// 8.8: "A site MAY delete a pairing unused for 400 days."
    pub fn delete_unused(&mut self, now: u64) -> Result<Step<Vec<[u8; 16]>>, Refused> {
        let step = self.site.delete_unused(now)?;
        for id in &step.out {
            self.sessions.drop_pairing(id);
        }
        Ok(step)
    }

    /// 8.8: "After a breach of its servers, a site MUST delete every pairing".
    pub fn delete_all(&mut self) -> Result<Step<usize>, Refused> {
        let step = self.site.delete_all_pairings()?;
        self.sessions.clear();
        self.waiting.clear();
        self.closing.clear();
        Ok(step)
    }
}
