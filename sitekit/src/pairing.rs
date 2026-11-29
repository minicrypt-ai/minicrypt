//! Layer 3, section 8: sessions under the pair key, advance and refresh, and the level of a
//! pairing (9.5).
//!
//! `Sessions` holds what a crash loses: the keys and counters of open sessions. Nothing else in
//! the crate is volatile. A device whose session is gone opens another (section 6.4 of the HTTP
//! profile), and the pair key is in `Site`.

use std::collections::HashMap;

use minicrypt_core::kdf;
use minicrypt_core::prim::{ct_eq, open, seal, Key};
use minicrypt_core::structs::{AssuranceRecord, Record, RecordContent, SessionAccept, SessionOpen, Wire, MAX_DATA};
use minicrypt_core::wire::{range::SEQ_LIMIT, Blob, Bytes};

use crate::assurance::{counts, score};
use crate::limits::{PAIRING_UNUSED_DAYS, PENDING_PAIRING, SESSIONS_PER_PAIRING, SESSION_LIFE, SESSION_UNUSED};
use crate::state::Pairing;
use crate::{Refused, Site, Step};

/// The day, counted from 1970, that holds `now` (8.8).
pub(crate) fn day(now: u64) -> u32 {
    u32::try_from(now / 86_400).unwrap_or(u32::MAX)
}

struct Session {
    pairing_id: [u8; 16],
    k_d2s: Key,
    k_s2d: Key,
    cb: Key,
    /// The `seq` of the next record from the device, and of the next one to it.
    recv: u64,
    sent: u64,
    opened_at: u64,
    /// Whether a record from the device has been verified.
    used: bool,
}

impl Session {
    /// 5.4: "Session lifetime: 24 hours. Gone once 86,400 seconds have passed." "A session
    /// opened but not yet used: Discarded once 30 seconds have passed".
    fn gone(&self, now: u64) -> bool {
        let age = now.saturating_sub(self.opened_at);
        age >= SESSION_LIFE || (!self.used && age >= SESSION_UNUSED)
    }
}

/// The open sessions of one server (8.2). Not stored.
#[derive(Default)]
pub struct Sessions {
    map: HashMap<[u8; 16], Session>,
}

/// What a record from a device was.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Type 0: application bytes.
    Data(Vec<u8>),
    /// Type 1. `moved` says whether the site's generation was the one named, so that it moved.
    Advance { moved: bool },
    /// Type 2. `Ok` if the refresh committed, and otherwise the check that refused it. The
    /// device is told neither: it gets a state record in every case (8.4).
    Refresh(Result<(), Refused>),
    /// Type 4. The session is gone.
    Close,
    /// The record opened, and the site cannot use its content: it is malformed, or a state
    /// record, or an advance or a refresh in a session that has no record left to answer it
    /// with. The record took its place in the sequence all the same (8.2). The answer to it
    /// is `Refused`, and the value says which check that was.
    Unusable(Refused),
}

/// What `Sessions::open` returns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opened {
    /// The `SessionAccept` to send.
    pub accept: Vec<u8>,
    /// The name of the session, which the device derives too.
    pub sess_id: [u8; 16],
    pub pairing_id: [u8; 16],
}

/// What `Sessions::record` returns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Handled {
    pub sess_id: [u8; 16],
    pub pairing_id: [u8; 16],
    pub outcome: Outcome,
    /// The state record that answers an advance or a refresh (8.3, 8.4).
    pub reply: Option<Vec<u8>>,
    /// Whether this record made the pairing active (7.5).
    pub activated: bool,
}

impl Sessions {
    pub fn new() -> Sessions {
        Sessions::default()
    }

    /// How many sessions are open.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// The pairing a session belongs to.
    pub fn pairing_of(&self, sess_id: &[u8; 16]) -> Option<[u8; 16]> {
        self.map.get(sess_id).map(|s| s.pairing_id)
    }

    /// 8.7: `cb = Derive(S, "MC1 channel binding", 32)`. "A site's sign-in SHOULD sign or MAC
    /// it, so that a sign-in cannot be relayed into another channel."
    pub fn channel_binding(&self, sess_id: &[u8; 16]) -> Option<[u8; 32]> {
        self.map.get(sess_id).map(|s| *s.cb)
    }

    /// Discards the sessions whose time has passed (5.4).
    pub fn sweep(&mut self, now: u64) {
        self.map.retain(|_, s| !s.gone(now));
    }

    /// Discards every session of a pairing: the pairing was deleted.
    pub fn drop_pairing(&mut self, pairing_id: &[u8; 16]) {
        self.map.retain(|_, s| s.pairing_id != *pairing_id);
    }

    /// Discards every session.
    pub fn clear(&mut self) {
        self.map.clear();
    }

    /// 8.2: a `SessionOpen`. The answer is a `SessionAccept`.
    ///
    /// "A site accepts a `SessionOpen` only for the `sid` of its current generation." Nothing
    /// stored changes: "Sessions do not change the pair key".
    pub fn open(&mut self, site: &Site, bytes: &[u8], now: u64, site_nonce: [u8; 32]) -> Result<Opened, Refused> {
        let msg = SessionOpen::decode(bytes)?;
        let pairing_id = *site.sids.get(&msg.sid.0).ok_or(Refused::Sid)?;
        let p = site.pairings.get(&pairing_id).ok_or(Refused::Sid)?;
        // 7.5: "A site deletes a pairing still pending after 24 hours." By the clock, whether
        // or not `tick` has run.
        if lapsed(p, now) {
            return Err(Refused::Sid);
        }
        self.sweep(now);
        // 5.4: "Sessions open at once per pairing: 16".
        if self.map.values().filter(|s| s.pairing_id == pairing_id).count() >= SESSIONS_PER_PAIRING {
            return Err(Refused::SessionLimit);
        }
        let keys = kdf::session(bytes, &site_nonce, &pairing_id, &p.pk)?;
        if self.map.contains_key(&keys.sess_id) {
            return Err(Refused::State("a session of that name is open"));
        }
        let accept = SessionAccept { site_nonce: Bytes(site_nonce), tag: Bytes(kdf::accept_tag(&keys.k_acc, bytes, &site_nonce)) }.encode()?;
        let sess_id = keys.sess_id;
        self.map.insert(sess_id, Session { pairing_id, k_d2s: keys.k_d2s, k_s2d: keys.k_s2d, cb: keys.cb, recv: 0, sent: 0, opened_at: now, used: false });
        Ok(Opened { accept, sess_id, pairing_id })
    }

    /// 8.2: one `Record` from a device.
    ///
    /// "A site that cannot use a record replies `Refused`, or nothing: one that is malformed,
    /// names no session the site holds, is not the next in sequence, does not open, or opens
    /// to content that is malformed." A record that does not open changes nothing, the
    /// session's counter included, and is an `Err`.
    ///
    /// "A record that opens is the peer's, whatever its content. It takes its place in the
    /// sequence, and it makes a pending pairing active (section 7.5), before its content is
    /// refused." Such a record is `Outcome::Unusable`, with the store that makes the pairing
    /// active. The caller writes the store and then answers `Refused`.
    pub fn record(&mut self, site: &mut Site, bytes: &[u8], now: u64) -> Result<Step<Handled>, Refused> {
        let rec = Record::decode(bytes)?;
        let sess_id = rec.sess_id.0;
        let s = self.map.get(&sess_id).ok_or(Refused::Session)?;
        let pairing_id = s.pairing_id;
        let alive = site.pairings.get(&pairing_id).is_some_and(|p| !lapsed(p, now));
        if s.gone(now) || !alive {
            self.map.remove(&sess_id);
            return Err(Refused::Session);
        }
        // "A receiver MUST refuse any record that is not the next in sequence."
        if rec.seq != s.recv {
            return Err(Refused::Sequence);
        }
        let plain = open(&s.k_d2s, &kdf::record_nonce(rec.seq), &rec.head(), &rec.sealed.0).map_err(|_| Refused::Open)?;
        let spent = s.sent >= SEQ_LIMIT;

        // The record is verified: it "is the peer's, whatever its content". From here nothing
        // is an `Err`.
        let mut changed = false;
        let mut activated = false;
        if let Some(p) = site.pairings.get_mut(&pairing_id) {
            // 7.5: "A pairing is pending until the site first verifies a session record from
            // the device."
            if !p.active {
                p.active = true;
                activated = true;
                changed = true;
            }
            // 8.8: the day of its latest use.
            if p.used_day != day(now) {
                p.used_day = day(now);
                changed = true;
            }
        }
        // "It takes its place in the sequence".
        if let Some(s) = self.map.get_mut(&sess_id) {
            s.recv += 1;
            s.used = true;
        }

        // "before its content is refused": content that is malformed, and a state record,
        // which a device does not send.
        // 5.4: "An advance or a refresh that reaches a site with no record left to send in
        // that session meets one: the site applies nothing of it (sections 8.3 and 8.4)." The
        // record has its place, nothing moves, and the answer is `Refused`.
        let unusable = match RecordContent::decode(&plain) {
            Err(e) => Err(Refused::from(e)),
            Ok(RecordContent::State { .. }) => Err(Refused::RecordType),
            Ok(RecordContent::Advance { .. } | RecordContent::Refresh(_)) if spent => Err(Refused::SessionSpent),
            Ok(content) => Ok(content),
        };
        let content = match unusable {
            Ok(content) => content,
            Err(e) => {
                let out = Handled { sess_id, pairing_id, outcome: Outcome::Unusable(e), reply: None, activated };
                return Ok(Step { store: changed.then(|| site.to_bytes()), out });
            }
        };
        let answered = matches!(content, RecordContent::Advance { .. } | RecordContent::Refresh(_));

        let outcome = match content {
            RecordContent::Data(d) => Outcome::Data(d.0),
            RecordContent::Close => {
                self.map.remove(&sess_id);
                Outcome::Close
            }
            RecordContent::Advance { base } => {
                // 8.3: "The site, in one transaction: if its generation equals `i`, it stores
                // generation `i+1` and `PK_{i+1}` and deletes `PK_i`. Otherwise it changes
                // nothing."
                let next = site.pairings.get(&pairing_id).filter(|p| p.gen == base).and_then(|p| {
                    let gen = p.gen.checked_add(1)?;
                    Some(Pairing { gen, pk: kdf::advance(&p.pk, &pairing_id, gen), ..p.clone() })
                });
                let moved = next.is_some();
                if let Some(next) = next {
                    site.pairing_put(pairing_id, next);
                    changed = true;
                }
                Outcome::Advance { moved }
            }
            RecordContent::Refresh(fc) => {
                // 8.4: "The site runs steps 2 to 7 of section 7.5." On a copy, which replaces
                // the state only if the refresh commits.
                let mut next = site.clone();
                let done: Result<(), Refused> = (|| {
                    next.step_legs(now)?;
                    next.prune(now);
                    let p = next.pairings.get(&pairing_id).ok_or(Refused::Pairing)?.clone();
                    let adm = next.admit(&fc, now, Some((&pairing_id, &p)))?;
                    // "The assurance record the site builds hashes to `ar_hash`."
                    let ar = adm.record.encode()?;
                    if !ct_eq(&kdf::half_hash(&ar), &adm.inner.ar_hash.0) {
                        return Err(Refused::ArHash);
                    }
                    let gen = p.gen.checked_add(1).ok_or(Refused::State("the last generation"))?;
                    // `FirstContact'` is the payload of the record, as it was sent.
                    let request = plain.get(1..).unwrap_or_default();
                    let pk = kdf::refresh(&pairing_id, gen, request, &ar, &p.pk, &kdf::refresh_root(&adm.k_c))?;
                    // "On success, in one transaction, it reserves the tickets, stores
                    // generation `i+1`, the new key and the new policy, deletes `PK_i` and
                    // appends `AR'` to the history."
                    for t in adm.tickets {
                        next.replay.insert(t, adm.keep_until);
                    }
                    let mut history = p.history.clone();
                    history.push(ar);
                    next.pairing_put(pairing_id, Pairing { gen, pk, policy: adm.policy, history, ..p });
                    Ok(())
                })();
                if done.is_ok() {
                    *site = next;
                    changed = true;
                }
                Outcome::Refresh(done)
            }
            // Refused above.
            RecordContent::State { .. } => Outcome::Unusable(Refused::RecordType),
        };

        // 8.3: "Either way the site replies with a state record." 8.4: "It replies with a
        // state record in every case." It names "its generation and the `sid` of its current
        // key".
        let reply = match (answered, site.pairings.get(&pairing_id)) {
            (true, Some(p)) => Some(self.seal(&sess_id, &RecordContent::State { generation: p.gen, sid: Bytes(kdf::sid(&p.pk)) })?),
            _ => None,
        };
        Ok(Step { store: changed.then(|| site.to_bytes()), out: Handled { sess_id, pairing_id, outcome, reply, activated } })
    }

    /// A data record from the site to the device (8.2, type 0).
    pub fn data(&mut self, sess_id: &[u8; 16], data: &[u8], now: u64) -> Result<Vec<u8>, Refused> {
        if data.len() > MAX_DATA {
            return Err(Refused::Input("more than 16,384 bytes in one record"));
        }
        if self.map.get(sess_id).is_none_or(|s| s.gone(now)) {
            self.map.remove(sess_id);
            return Err(Refused::Session);
        }
        self.seal(sess_id, &RecordContent::Data(Blob(data.to_vec())))
    }

    /// A close record from the site (8.2, type 4). The session is gone.
    pub fn close(&mut self, sess_id: &[u8; 16]) -> Result<Vec<u8>, Refused> {
        let record = self.seal(sess_id, &RecordContent::Close)?;
        self.map.remove(sess_id);
        Ok(record)
    }

    fn seal(&mut self, sess_id: &[u8; 16], content: &RecordContent) -> Result<Vec<u8>, Refused> {
        let s = self.map.get_mut(sess_id).ok_or(Refused::Session)?;
        // 5.4: "Records per session, each direction: 2^24".
        if s.sent >= SEQ_LIMIT {
            return Err(Refused::SessionSpent);
        }
        let mut rec = Record { sess_id: Bytes(*sess_id), seq: s.sent, sealed: Blob(Vec::new()) };
        rec.sealed = Blob(seal(&s.k_s2d, &kdf::record_nonce(rec.seq), &rec.head(), &content.to_bytes_unchecked()));
        let bytes = rec.encode()?;
        s.sent += 1;
        Ok(bytes)
    }
}

/// 7.5: "A site deletes a pairing still pending after 24 hours."
fn lapsed(p: &Pairing, now: u64) -> bool {
    !p.active && now >= p.created_at.saturating_add(PENDING_PAIRING)
}

impl Site {
    /// 9.5: `A(pairing)` at `now`, under the policy held now: the largest `A(record)` among
    /// the records of the history that still count.
    pub fn assurance(&self, pairing_id: &[u8; 16], now: u64) -> Option<u8> {
        let p = self.pairings.get(pairing_id)?;
        let level = p.history.iter().filter_map(|ar| AssuranceRecord::decode(ar).ok()).filter(|ar| counts(ar, p.policy.max_age_days, now)).map(|ar| score(&ar, &self.view)).max();
        Some(level.unwrap_or(0))
    }

    /// 9.5: "If `A(pairing)` is below the stored `min_assurance`, a site MUST treat the pairing
    /// as unprotected". `false` is that case.
    ///
    /// "Unprotected means three things. Its sessions still run, since a refresh travels in
    /// one. The site gives its application no key of section 8.6 for it. And the site tells
    /// the application so with any data of the pairing." Nothing in `Sessions` asks this, so a
    /// session runs. `usable` gives no key. The facade marks each `Event::Data`.
    pub fn protected(&self, pairing_id: &[u8; 16], now: u64) -> Option<bool> {
        let p = self.pairings.get(pairing_id)?;
        Some(self.assurance(pairing_id, now)? >= p.policy.min_assurance)
    }

    /// 8.6: `Derive(PK_i, "MC1 wg psk", 32)`, for a pairing that is active and protected.
    /// "A Minicrypt client could set it ... and replace it after each advance."
    pub fn wg_psk(&self, pairing_id: &[u8; 16], now: u64) -> Result<Key, Refused> {
        Ok(kdf::wg_psk(&self.usable(pairing_id, now)?.pk))
    }

    /// 8.6: `epsk = Derive(PK_i, "MC1 tls psk", 32)`, with its external identity,
    /// `header || sid_i`. The context is `site_id`.
    pub fn tls_psk(&self, pairing_id: &[u8; 16], now: u64) -> Result<(Key, Vec<u8>), Refused> {
        let p = self.usable(pairing_id, now)?;
        let identity = minicrypt_core::structs::PskIdentity { sid: Bytes(kdf::sid(&p.pk)) }.encode()?;
        Ok((kdf::tls_psk(&p.pk), identity))
    }

    /// The pairing whose current key has this `sid` (8.6: the external identity of a TLS
    /// connection names it).
    pub fn pairing_of_sid(&self, sid: &[u8; 16]) -> Option<[u8; 16]> {
        self.sids.get(sid).copied()
    }

    // 8.6: "The keys of this section are given for an active pairing only: until a side has
    // verified a record from the other, its peer has proved nothing."
    fn usable(&self, pairing_id: &[u8; 16], now: u64) -> Result<&Pairing, Refused> {
        let p = self.pairings.get(pairing_id).ok_or(Refused::Pairing)?;
        if !p.active {
            return Err(Refused::State("the pairing is pending"));
        }
        if self.protected(pairing_id, now) != Some(true) {
            return Err(Refused::Unprotected);
        }
        Ok(p)
    }

    /// 8.8: deletes one pairing. Its key is erased.
    pub fn delete_pairing(&mut self, pairing_id: &[u8; 16]) -> Result<Step<()>, Refused> {
        self.commit(|s| if s.pairing_drop(pairing_id) { Ok(()) } else { Err(Refused::Pairing) })
    }

    /// 8.8: "A site MAY delete a pairing unused for 400 days." Returns those deleted.
    pub fn delete_unused(&mut self, now: u64) -> Result<Step<Vec<[u8; 16]>>, Refused> {
        self.commit(|s| {
            let today = u64::from(day(now));
            let old: Vec<[u8; 16]> = s.pairings.iter().filter(|(_, p)| today > u64::from(p.used_day) + PAIRING_UNUSED_DAYS).map(|(id, _)| *id).collect();
            for id in &old {
                s.pairing_drop(id);
            }
            Ok(old)
        })
    }

    /// 8.8: "After a breach of its servers, a site MUST delete every pairing". The replay
    /// store and the response store stay: a ticket spent is spent.
    pub fn delete_all_pairings(&mut self) -> Result<Step<usize>, Refused> {
        self.commit(|s| {
            let n = s.pairings.len();
            s.pairings.clear();
            s.sids.clear();
            Ok(n)
        })
    }
}

/// For tests only.
#[cfg(any(test, feature = "inspect"))]
pub mod inspect {
    use super::*;

    /// The keys of a session: `K_d2s`, `K_s2d`, `cb`, and the two counters.
    #[allow(clippy::type_complexity)]
    pub fn session_keys(sessions: &Sessions, sess_id: &[u8; 16]) -> Option<([u8; 32], [u8; 32], [u8; 32], u64, u64)> {
        sessions.map.get(sess_id).map(|s| (*s.k_d2s, *s.k_s2d, *s.cb, s.recv, s.sent))
    }

    /// The names of the open sessions.
    pub fn session_ids(sessions: &Sessions) -> Vec<[u8; 16]> {
        let mut ids: Vec<[u8; 16]> = sessions.map.keys().copied().collect();
        ids.sort_unstable();
        ids
    }

    /// Sets a session's counters, to reach the limit of 5.4 without 2^24 records.
    pub fn set_counters(sessions: &mut Sessions, sess_id: &[u8; 16], recv: u64, sent: u64) {
        if let Some(s) = sessions.map.get_mut(sess_id) {
            s.recv = recv;
            s.sent = sent;
        }
    }
}
