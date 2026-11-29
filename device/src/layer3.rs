//! Layer 3, the device's side: sessions (8.2), advance (8.3), the record of a refresh (8.4)
//! and the device's state machine (8.5).
//!
//! A session's keys live in a `Session`, in memory. They are not part of the stored state: a
//! session whose response is lost is abandoned and its keys forgotten (section 6.4 of the HTTP
//! profile).

use minicrypt_core::kdf;
use minicrypt_core::prim::{ct_eq, open, seal, Key};
use minicrypt_core::structs::{AssuranceRecord, FirstContact, Record, RecordContent, SessionAccept, SessionOpen, Wire};
use minicrypt_core::wire::{range, Blob, Bytes};

use crate::state::{Device, Pairing};
use crate::{Refused, Write};

/// A key a device will try when it opens a session (8.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Which {
    /// `PK_i`.
    Current,
    /// The next key derived from it: `PK_{i+1}` of an advance (8.3).
    Next,
    /// The key of the pending refresh (8.4).
    Pending,
}

/// One candidate, with the `sid` that names it. A `sid` is not secret: it travels in the clear.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub which: Which,
    pub sid: [u8; 16],
}

/// A `SessionOpen` that has been sent and not yet answered. In memory only.
pub struct OpenAttempt {
    site_id: [u8; 16],
    pairing_id: [u8; 16],
    key: Key,
    open: Vec<u8>,
}

/// One session (8.2), device side. In memory only. Its keys are erased when it is dropped.
pub struct Session {
    site_id: [u8; 16],
    pairing_id: [u8; 16],
    sess_id: [u8; 16],
    k_d2s: Key,
    k_s2d: Key,
    cb: Key,
    tx_seq: u64,
    rx_seq: u64,
}

/// What a record from the site held.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Received {
    /// Application bytes. An empty one is not for the application (section 6.3 of the HTTP
    /// profile).
    Data(Vec<u8>),
    /// The site's generation, and what the device adopted on its word, if anything (8.5).
    State { generation: u64, adopted: Option<Which> },
    Close,
}

fn keys_of(p: &Pairing) -> Result<Vec<(Which, Key)>, Refused> {
    // 8.5: stable, `PK_i` then the next key derived from it. With a refresh pending, the
    // pending key after those.
    let next = p.gen.checked_add(1).ok_or(Refused::State("the generation is spent"))?;
    let mut out = vec![(Which::Current, p.pk.clone()), (Which::Next, kdf::advance(&p.pk, &p.pairing_id, next))];
    if let Some(x) = &p.pending {
        out.push((Which::Pending, x.key.clone()));
    }
    Ok(out)
}

/// 8.5, the table of proofs: the device changes generation only on the site's word.
fn adopt(p: &mut Pairing, which: Which) -> Result<(), Refused> {
    let next = p.gen.checked_add(1).ok_or(Refused::State("the generation is spent"))?;
    match which {
        Which::Current => return Ok(()),
        // "Adopt it. Delete `PK_i` and any pending refresh."
        Which::Next => {
            p.pk = kdf::advance(&p.pk, &p.pairing_id, next);
            p.pending = None;
        }
        // "Adopt it. Delete `PK_i`. Append `AR'` to the history and store the refresh's
        // policy." 8.4: the device replaces its stored policy when it adopts the refresh key,
        // and not before.
        Which::Pending => {
            let x = p.pending.take().ok_or(Refused::State("no refresh is pending"))?;
            p.pk = x.key;
            p.history.push(x.ar);
            p.policy = x.policy;
        }
    }
    p.gen = next;
    Ok(())
}

impl Device {
    /// The keys the device will try for a site, in the order of 8.5, each by its `sid`.
    pub fn candidates(&self, site_id: &[u8; 16]) -> Result<Vec<Candidate>, Refused> {
        Ok(keys_of(self.pairing(site_id)?)?.iter().map(|(which, key)| Candidate { which: *which, sid: kdf::sid(key) }).collect())
    }

    /// Builds a `SessionOpen` under one candidate key. `device_nonce` is 32 fresh random
    /// bytes. Nothing is stored: a `SessionOpen` is not sent again, and a device that gets no
    /// `SessionAccept` builds a new one (section 5 of the HTTP profile).
    ///
    /// 8.5: a candidate the site does not answer is wrong for that attempt only. The device
    /// tries the next, and after the last it starts again from the first.
    pub fn session_open(&self, site_id: &[u8; 16], which: Which, device_nonce: [u8; 32]) -> Result<(Vec<u8>, OpenAttempt), Refused> {
        let p = self.pairing(site_id)?;
        let (_, key) = keys_of(p)?.into_iter().find(|(w, _)| *w == which).ok_or(Refused::State("no such candidate"))?;
        let open = SessionOpen { sid: Bytes(kdf::sid(&key)), device_nonce: Bytes(device_nonce) }.encode()?;
        Ok((open.clone(), OpenAttempt { site_id: *site_id, pairing_id: p.pairing_id, key, open }))
    }

    /// Reads a `SessionAccept`. A valid one is fresh proof that the site holds the key behind
    /// the `sid`, because the tag covers the device's new nonce (8.2).
    ///
    /// 8.5: accepted under `PK_i`, nothing changes. Accepted under the next key or the pending
    /// key, the device adopts it, and the returned state is stored before the session is used.
    pub fn session_accept(&mut self, attempt: &OpenAttempt, reply: &[u8]) -> Result<Write<Session>, Refused> {
        let accept = SessionAccept::decode(reply)?;
        let s = kdf::session_secret(&attempt.open, &accept.site_nonce.0, &attempt.pairing_id, &attempt.key)?;
        let keys = kdf::session_keys(&s);
        // 5.10: tags are compared in constant time.
        if !ct_eq(&accept.tag.0, &kdf::accept_tag(&keys.k_acc, &attempt.open, &accept.site_nonce.0)) {
            return Err(Refused::AcceptTag);
        }
        let session = Session {
            site_id: attempt.site_id,
            pairing_id: attempt.pairing_id,
            sess_id: keys.sess_id,
            k_d2s: keys.k_d2s,
            k_s2d: keys.k_s2d,
            cb: keys.cb,
            tx_seq: 0,
            rx_seq: 0,
        };
        self.transact(|d| {
            // The pairing may have gone, or moved on, since the open was built. A session
            // under a key the device has left is still a session: sessions do not change the
            // pair key (8.2). It proves nothing new, and nothing is adopted.
            let Some(p) = d.pairings.iter_mut().find(|p| p.site_id == attempt.site_id && p.pairing_id == attempt.pairing_id) else {
                return Ok(session);
            };
            let which = keys_of(p)?.into_iter().find(|(_, key)| ct_eq(&key[..], &attempt.key[..])).map(|(w, _)| w);
            if let Some(which) = which {
                adopt(p, which)?;
            }
            Ok(session)
        })
    }

    /// 8.3: an advance record naming the device's generation `i`. Also how a device gives up a
    /// refresh (8.4). Sending it drops nothing: the pending key goes only when the site has
    /// proved which key it holds.
    pub fn advance_record(&self, session: &mut Session) -> Result<Vec<u8>, Refused> {
        let p = self.pairing(&session.site_id)?;
        if p.pairing_id != session.pairing_id {
            return Err(Refused::State("the session is for a pairing that is gone"));
        }
        session.seal(&RecordContent::Advance { base: p.gen })
    }

    /// 8.4: the stored request of the pending refresh, as a record of this session. The key it
    /// leads to was stored before the request was built, so a lost reply loses nothing.
    pub fn refresh_record(&self, session: &mut Session) -> Result<Vec<u8>, Refused> {
        let p = self.pairing(&session.site_id)?;
        if p.pairing_id != session.pairing_id {
            return Err(Refused::State("the session is for a pairing that is gone"));
        }
        let x = p.pending.as_ref().ok_or(Refused::State("no refresh is pending"))?;
        let fc = FirstContact::decode(&x.request).map_err(|_| Refused::Stored("refresh request"))?;
        session.seal(&RecordContent::Refresh(Box::new(fc)))
    }

    /// Reads one record from the site.
    ///
    /// 8.2: a receiver MUST refuse any record that is not the next in sequence. A device does
    /// not reply to a record it cannot use, and a refused record changes nothing it holds
    /// about the pairing.
    ///
    /// 8.5: a state record that names generation `i+1` and the `sid` of a key the device can
    /// derive makes the device adopt that key. One that names generation `i` changes nothing.
    pub fn record_open(&mut self, session: &mut Session, record: &[u8]) -> Result<Write<Received>, Refused> {
        let rec = Record::decode(record)?;
        // 8.2: each session has its own `sess_id`, so a receiver knows which key opens a record.
        if rec.sess_id.0 != session.sess_id {
            return Err(Refused::SessionId);
        }
        if rec.seq != session.rx_seq {
            return Err(Refused::Sequence);
        }
        // 12.8: the head, and the associated data, is the first 30 bytes.
        let head = record.get(..30).ok_or(Refused::Malformed("truncated"))?;
        let content = open(&session.k_s2d, &kdf::record_nonce(rec.seq), head, &rec.sealed.0)?;
        // The record is the site's: the sequence moves, whatever the content turns out to be.
        session.rx_seq += 1;
        let content = RecordContent::decode(&content)?;
        let (site_id, pairing_id) = (session.site_id, session.pairing_id);
        self.transact(|d| {
            let p = d.pairings.iter_mut().find(|p| p.site_id == site_id && p.pairing_id == pairing_id);
            let received = match content {
                RecordContent::Data(b) => Received::Data(b.0),
                RecordContent::Close => Received::Close,
                RecordContent::State { generation, sid } => {
                    let mut adopted = None;
                    if let Some(p) = p {
                        // 8.5: "A state record that names generation i changes nothing." Only
                        // generation i+1 can move the device, and only to a key it can derive.
                        if Some(generation) == p.gen.checked_add(1) {
                            let found = keys_of(p)?.into_iter().find(|(w, key)| *w != Which::Current && ct_eq(&kdf::sid(key), &sid.0)).map(|(w, _)| w);
                            if let Some(which) = found {
                                adopt(p, which)?;
                                adopted = Some(which);
                            }
                        }
                    }
                    Received::State { generation, adopted }
                }
                // 8.2: an advance and a refresh are sent by the device.
                RecordContent::Advance { .. } | RecordContent::Refresh(_) => return Err(Refused::RecordType),
            };
            // 7.5: the pairing becomes active when this side first verifies a session record
            // from the other.
            if let Some(p) = d.pairings.iter_mut().find(|p| p.site_id == site_id && p.pairing_id == pairing_id) {
                p.active = true;
            }
            Ok(received)
        })
    }

    /// `A(pairing)` of 9.5 under the policy table and the operators the device holds, and whether it is below
    /// the stored `min_assurance`, in which case a device MUST warn before sending anything
    /// sensitive. `now` decides which records still count, where the policy sets an age.
    pub fn assurance(&self, site_id: &[u8; 16], now: u64) -> Result<(u8, bool), Refused> {
        let p = self.pairing(site_id)?;
        let mut level = 0;
        for bytes in &p.history {
            let ar = AssuranceRecord::decode(bytes).map_err(|_| Refused::Stored("assurance record"))?;
            // 9.5: with `max_age_days` set, older records count for nothing.
            let limit = u64::from(p.policy.max_age_days).saturating_mul(86_400);
            if p.policy.max_age_days != 0 && now >= ar.established_at.saturating_add(limit) {
                continue;
            }
            // 9.5: "A stored record is scored under the manifest held now."
            level = level.max(self.table.level(&ar.legs, ar.established_at, ar.hybrid_flag, ar.kex_bit, ar.tolerance, &self.operators));
        }
        Ok((level, level < p.policy.min_assurance))
    }
}

impl Device {
    /// `Derive(PK_i, "MC1 wg psk", 32)`, for the pre-shared key of a WireGuard peer, from the
    /// pair key of the generation the device is at.
    ///
    /// 8.6: "The keys of this section are given for an active pairing only: until a side has
    /// verified a record from the other, its peer has proved nothing."
    pub fn wg_psk(&self, site_id: &[u8; 16]) -> Result<Key, Refused> {
        let p = self.pairing(site_id)?;
        if !p.active {
            return Err(Refused::State("the pairing is not active"));
        }
        Ok(kdf::wg_psk(&p.pk))
    }
}

impl Session {
    pub fn site_id(&self) -> [u8; 16] {
        self.site_id
    }

    pub fn sess_id(&self) -> [u8; 16] {
        self.sess_id
    }

    /// 8.7: `cb`, which a site's sign-in SHOULD sign or MAC, so that a sign-in cannot be
    /// relayed into another channel.
    pub fn channel_binding(&self) -> [u8; 32] {
        *self.cb
    }

    fn seal(&mut self, content: &RecordContent) -> Result<Vec<u8>, Refused> {
        // 5.4: 2^24 records per direction in one session. 12.8: `seq` is below 2^24.
        if range::seq(self.tx_seq).is_err() {
            return Err(Refused::SessionSpent);
        }
        let plain = content.encode().map_err(|_| Refused::Input("record content"))?;
        let mut rec = Record { sess_id: Bytes(self.sess_id), seq: self.tx_seq, sealed: Blob(Vec::new()) };
        rec.sealed = Blob(seal(&self.k_d2s, &kdf::record_nonce(self.tx_seq), &rec.head(), &plain));
        let bytes = rec.encode().map_err(|_| Refused::Input("record content"))?;
        self.tx_seq += 1;
        Ok(bytes)
    }

    /// A data record. At most 16,384 bytes (5.4). An empty one asks the site for what is
    /// waiting (section 6.3 of the HTTP profile).
    pub fn data_record(&mut self, data: &[u8]) -> Result<Vec<u8>, Refused> {
        self.seal(&RecordContent::Data(Blob(data.to_vec())))
    }

    /// A close record (8.2).
    pub fn close_record(&mut self) -> Result<Vec<u8>, Refused> {
        self.seal(&RecordContent::Close)
    }
}

/// For tests only: a session's keys and counters. Behind the feature `inspect`.
#[cfg(any(test, feature = "inspect"))]
pub mod inspect {
    use super::Session;

    pub fn keys(s: &Session) -> ([u8; 32], [u8; 32]) {
        (*s.k_d2s, *s.k_s2d)
    }
    pub fn seqs(s: &Session) -> (u64, u64) {
        (s.tx_seq, s.rx_seq)
    }
    /// A session whose send counter stands at `tx_seq`, to reach the limit of 5.4 in a test.
    pub fn set_tx_seq(s: &mut Session, tx_seq: u64) {
        s.tx_seq = tx_seq;
    }
}
