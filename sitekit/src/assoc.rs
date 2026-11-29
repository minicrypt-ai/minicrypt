//! Layer 1, section 6.10: the site's key at each centre.
//!
//! A component arrives over TLS or by an operator. The site activates it, and from then on
//! holds a chain key that steps by the clock, in generations. This file has getting a
//! component, the activation with its retries, generations and epochs, the ticket keys that
//! first contact asks for, and giving up an activation on the site's own entry in a snapshot.

use minicrypt_core::kdf;
use minicrypt_core::layer5::{SiteEntry, Snapshot};
use minicrypt_core::pq;
use minicrypt_core::prim::{cat, ct_eq, Key};
use minicrypt_core::structs::{path, SiteActivateRequest, SiteActivateResponse, SiteComponentReply, SiteComponentRequest, Wire, HOP_OTHER, NO_KEX};
use minicrypt_core::wire::Bytes;
use zeroize::Zeroizing;

use crate::limits::{EPOCH, GIVE_UP_AFTER, SKEW, SNAPSHOT_AGE, TICKET_KEY_OVERLAP};
use crate::state::{Asking, Built, Chain, Leg, OldKey, OnlineKey, Pending, Scheduled};
use crate::{Refused, Site, Step};

/// More epochs than a chain is ever stepped at once: about a century. A clock further ahead
/// than that is refused, so that no caller's mistake makes a loop of four thousand million
/// steps.
const MAX_STEPS: u32 = 1_000_000;

/// The most `SiteComponentRequest`s kept for one centre while they wait for a reply. The
/// operator forgets them to ask again.
const MAX_ASKING: usize = 8;

/// 6.10: `E = floor(time / 3600)`. `E` is a `u32` on the wire.
pub(crate) fn epoch(time: u64) -> Result<u32, Refused> {
    u32::try_from(time / EPOCH).map_err(|_| Refused::Input("a time beyond the last epoch"))
}

/// A component as an operator carries it to the server (6.10): "An operator carries five
/// things to the server: the `component_id`, `sk`, that time, and the hop and the key exchange
/// the component came over, which the site states as `observed_hop` and `observed_kex`."
pub struct Component {
    pub component_id: [u8; 16],
    pub sk: [u8; 32],
    /// When the operator's device asked for it, by that device's clock.
    pub asked_at: u64,
    /// 12.1: 1 console, 2 SSH, 3 other. "`observed_hop` is the site's own statement."
    pub hop: u8,
    /// The key exchange it crossed on its way to the server, 0 to 15, or 255 for none.
    pub kex: u8,
}

/// What a checked activation response did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Activated {
    /// The generation the response names.
    pub g: u32,
    /// The epoch in which it takes effect.
    pub e_eff: u32,
}

/// 6.10, "Giving up": what the site's own entry showed, and what the site did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GiveUp {
    /// "Another component, and the newest generation the centre has confirmed to the site":
    /// `m`, `sk` and the requests are discarded. The site asks for a new component.
    Discarded,
    /// "The component in hand": the centre accepted it, and the response will come. The site
    /// goes on resending.
    Resend,
    /// "A generation the site never confirmed": everything is kept, and the operator is told.
    /// "The centre accepted a component for this site that the site did not send."
    Unconfirmed,
    /// "Another identity key": everything is kept, and the operator is told. "The entry is
    /// not this site's own."
    NotOwn,
    /// The snapshot proves that the centre's registry does not hold the site. Everything is
    /// kept, and the operator is told.
    Absent,
}

/// What the site holds at one centre. No key is here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegView {
    pub centre_id: u16,
    /// The generation in use, and zero before the first.
    pub g: u32,
    /// The epoch of the chain key.
    pub e: u32,
    pub e_eff: u32,
    /// Whether a `SiteComponentRequest` is waiting for its reply.
    pub asking: bool,
    /// When each request that waits was first built, oldest first.
    pub asked: Vec<u64>,
    /// The component in hand, and how many requests have been built for it.
    pub pending: Option<([u8; 16], usize)>,
    /// A scheduled change: its generation and the epoch it takes effect.
    pub scheduled: Option<(u32, u32)>,
    /// The centre's claim for this leg at the latest activation (9.3).
    pub claim: [u8; 4],
}

impl Leg {
    /// 6.10: "The newest generation confirmed is the one a checked activation response has
    /// scheduled, if one is waiting, and otherwise the one in use. Before the first it is
    /// zero."
    fn confirmed(&self) -> u32 {
        match (&self.scheduled, &self.key) {
            (Some(s), _) => s.g,
            (None, Some(k)) => k.g,
            (None, None) => 0,
        }
    }

    /// 6.10: whether the site "holds one from that centre unused, or waits on a change of
    /// generation there". A change whose epoch has come by the site's own clock is made first:
    /// it is not waited on, whether or not anything has stepped the chain since.
    fn held(&mut self, site_id: &[u8; 16], now: u64) -> Result<bool, Refused> {
        self.step(site_id, now)?;
        Ok(self.pending.is_some() || self.scheduled.is_some())
    }

    /// Brings the chain to the epoch of `now` (6.10).
    fn step(&mut self, site_id: &[u8; 16], now: u64) -> Result<(), Refused> {
        let en = epoch(now)?;
        if let Some(key) = self.key.as_mut() {
            // "A response that arrives after `E_eff` is still good. The site computes the
            // chain key at `E_eff` and steps forward to the present."
            if en > key.e && en - key.e > MAX_STEPS {
                return Err(Refused::Input("a clock a century ahead of the chain"));
            }
            if self.scheduled.as_ref().is_some_and(|s| key.e >= s.e_eff) {
                // "Each side MUST delete `m` and `sk` as soon as it has computed the new chain
                // key": taking the scheduled change out of the state erases both when it drops.
                if let Some(s) = self.scheduled.take() {
                    let sc = kdf::site_chain_later(&s.t, site_id, &s.m, &s.component_id, &s.sk)?;
                    // The ticket key kept is that of the epoch before the chain's. It is of
                    // the old generation, and still good, only if that epoch is the one before
                    // `E_eff`.
                    if self.old.as_ref().is_some_and(|o| o.e.checked_add(1) != Some(s.e_eff)) {
                        self.old = None;
                    }
                    *key = Chain { g: s.g, e: s.e_eff, sc, e_eff: s.e_eff };
                }
            }
            while key.e < en {
                // "The site deletes `SC_E` on stepping forward and `TK_E` 900 seconds after
                // epoch E ends."
                self.old = Some(OldKey { g: key.g, e: key.e, tk: kdf::ticket_key(&key.sc, key.g), e_eff: key.e_eff });
                let next = key.e + 1;
                if self.scheduled.as_ref().is_some_and(|s| s.e_eff == next) {
                    if let Some(s) = self.scheduled.take() {
                        key.sc = kdf::site_chain_later(&s.t, site_id, &s.m, &s.component_id, &s.sk)?;
                        key.g = s.g;
                        key.e_eff = s.e_eff;
                    }
                } else {
                    // "Until then the old generation carries on."
                    key.sc = kdf::site_epoch(&key.sc);
                }
                key.e = next;
            }
        }
        // 6.10: "The site deletes `SC_E` on stepping forward and `TK_E` 900 seconds after epoch E
        // ends: it opens a ticket in the 899th second and not in the 900th."
        if self.old.as_ref().is_some_and(|o| now >= (u64::from(o.e) + 1) * EPOCH + TICKET_KEY_OVERLAP) {
            self.old = None;
        }
        Ok(())
    }

    /// 6.10: the ticket key for a generation and an epoch, with the epoch in which the key
    /// took that generation. "For 900 seconds after a generation change takes effect, the site
    /// accepts tickets under the old generation for the previous epoch and the new generation
    /// for the current one." "A ticket naming any other generation or epoch is refused".
    ///
    /// The chain has been stepped to `now`. A site whose clock is slow "refuses tickets for the
    /// new epoch until its own clock reaches it": no key is given for an epoch the clock has
    /// not entered.
    fn ticket_key(&self, g: u32, e: u32, now: u64) -> Option<(Key, u32)> {
        let en = epoch(now).ok()?;
        if e > en {
            return None;
        }
        if let Some(k) = self.key.as_ref().filter(|k| k.g == g && k.e == e) {
            return Some((kdf::ticket_key(&k.sc, k.g), k.e_eff));
        }
        let o = self.old.as_ref().filter(|o| o.g == g && o.e == e)?;
        if now >= (u64::from(o.e) + 1) * EPOCH + TICKET_KEY_OVERLAP {
            return None;
        }
        Some((o.tk.clone(), o.e_eff))
    }
}

impl Site {
    /// Brings every chain to the epoch of `now`, on this copy.
    pub(crate) fn step_legs(&mut self, now: u64) -> Result<(), Refused> {
        let site_id = self.site_id;
        for leg in self.legs.values_mut() {
            leg.step(&site_id, now)?;
        }
        Ok(())
    }

    /// The ticket key for a ticket's centre, generation and epoch (step 4 of 7.5).
    pub(crate) fn ticket_key(&self, centre_id: u16, g: u32, e: u32, now: u64) -> Option<(Key, u32)> {
        self.legs.get(&centre_id)?.ticket_key(g, e, now)
    }

    /// The online key to sign with at `now`: one whose certificate is in date by the site's
    /// own clock.
    // 10.8: "A site signs under a certificate only inside its span, by its own clock. With no
    // online key in date it signs nothing." The 300 seconds a holder allows before a
    // certificate's start are the holder's, and not the site's.
    pub(crate) fn signing_key(&self, now: u64) -> Result<&OnlineKey, Refused> {
        self.online.iter().find(|k| k.not_before <= now && now <= k.not_after).ok_or(Refused::OnlineKey)
    }

    /// What the site holds at each centre.
    pub fn legs(&self) -> Vec<LegView> {
        self.legs
            .iter()
            .map(|(centre_id, leg)| LegView {
                centre_id: *centre_id,
                g: leg.key.as_ref().map_or(0, |k| k.g),
                e: leg.key.as_ref().map_or(0, |k| k.e),
                e_eff: leg.key.as_ref().map_or(0, |k| k.e_eff),
                asking: !leg.asking.is_empty(),
                asked: leg.asking.iter().map(|a| a.sent_at).collect(),
                pending: leg.pending.as_ref().map(|p| (p.component_id, p.requests.len())),
                scheduled: leg.scheduled.as_ref().map(|s| (s.g, s.e_eff)),
                claim: leg.claim,
            })
            .collect()
    }

    // ------------------------------------------------------------------ getting a component

    /// The TLS path: builds a `SiteComponentRequest`, signed with the online key (6.10, 12.5).
    /// "`sent_at` is the time the site built the request. It is also the time the site notes
    /// as when the component was asked for."
    ///
    /// The caller sends it over TLS only, and only on a connection whose key exchange it can
    /// learn (5.9). The request is stored: sent again unchanged over the same kind of
    /// connection, it gets the same reply while the component is unused.
    // 6.10: "A site asks a centre for no component while it holds one from that centre unused,
    // or waits on a change of generation there. The centre would refuse it (below), and a
    // second component would have the site discard an `sk` or an `m` that it may not discard."
    pub fn component_request(&mut self, centre_id: u16, now: u64, nonce: [u8; 32], sig_rand: [u8; 16]) -> Result<Step<Vec<u8>>, Refused> {
        self.commit(|s| {
            let key = s.signing_key(now)?;
            let mut req = SiteComponentRequest { centre_id, site_id: Bytes(s.site_id), cert_id: Bytes(key.cert_id), nonce: Bytes(nonce), sent_at: now, sig_alg: key.sig_alg, signature: Default::default() };
            let message = kdf::site_comp_message(&req.before_signature());
            req.signature.0 = pq::sign(key.sig_alg, &key.sk, &message, Some(&sig_rand)).map_err(|_| Refused::Signing)?;
            let request = req.encode()?;
            let site_id = s.site_id;
            let leg = s.legs.entry(centre_id).or_default();
            if leg.held(&site_id, now)? {
                return Err(Refused::ComponentHeld);
            }
            // This implementation's own limit: the requests that wait are part of the state.
            if leg.asking.len() >= MAX_ASKING {
                return Err(Refused::State("too many requests wait for a reply"));
            }
            // "A component was asked for when the request for it was first built". The time
            // is kept with this request, and no later request moves it.
            leg.asking.push(Asking { request: request.clone(), sent_at: now });
            Ok(request)
        })
    }

    /// The newest stored `SiteComponentRequest` for a centre, to send again. "A request sent
    /// again keeps its time": these are the bytes that were stored, and so is the time.
    pub fn component_asking(&self, centre_id: u16) -> Option<Vec<u8>> {
        Some(self.legs.get(&centre_id)?.asking.last()?.request.clone())
    }

    /// Every stored `SiteComponentRequest` for a centre that waits for its reply, oldest
    /// first.
    pub fn component_requests(&self, centre_id: u16) -> Vec<Vec<u8>> {
        self.legs.get(&centre_id).map_or(Vec::new(), |l| l.asking.iter().map(|a| a.request.clone()).collect())
    }

    /// The TLS path: the centre's `SiteComponentReply` to `request`, and the key-exchange
    /// identifier of the connection it came over (5.9), which the site reports at activation.
    ///
    /// 6.10: "A component that comes back in answer to a request was asked for at that
    /// request's time. A later request does not move the time of an earlier one."
    // 6.10: "A `SiteComponentReply` names no request. It answers the request on whose
    // connection it came, and a site refuses one that answers no request it holds." The caller
    // says which request that is: the one it sent on the connection the reply came back on.
    //
    // "A site drops a request when its reply comes." The answer is inside the step for that:
    // a reply that answers a request the site holds, and brings a component the site does not
    // take, still drops the request. The store comes first, and then the refusal. The model's
    // site does the same: "whatever the site then makes of the component, no second reply
    // answers it."
    //
    // "A site takes none then either, by either path. It first makes a change whose epoch has
    // come by its own clock: that one is not waited on. A reply that comes while the site
    // holds a component or waits is refused, and its request is dropped as any is."
    pub fn component_reply(&mut self, centre_id: u16, request: &[u8], reply: &[u8], kex: u8, now: u64) -> Result<Step<Result<[u8; 16], Refused>>, Refused> {
        self.commit(|s| {
            // 5.9: "A party that cannot learn the exchange of a connection records nothing for
            // it: it neither asks for a component there nor issues one".
            if kex > 15 {
                return Err(Refused::KexUnknown);
            }
            let reply = SiteComponentReply::decode(reply)?;
            let site_id = s.site_id;
            let leg = s.legs.get_mut(&centre_id).ok_or(Refused::NoCentre)?;
            let at = leg.asking.iter().position(|a| a.request == request).ok_or(Refused::State("no component was asked for"))?;
            // The other requests stay until the operator forgets them, so a reply that was held
            // back still finds its request and its time. ("It MAY drop any request 4,200 seconds
            // after building it: no centre answers it later.")
            let asked_at = leg.asking.remove(at).sent_at;
            // While a component is in hand, or a change is waited on, the component is not
            // taken. Its request is gone all the same.
            if leg.held(&site_id, now)? {
                return Ok(Err(Refused::ComponentHeld));
            }
            Ok(leg.take(reply.component_id.0, Zeroizing::new(reply.sk.0), path::TLS, HOP_OTHER, kex, asked_at, now).map(|()| reply.component_id.0))
        })
    }

    /// Forgets every `SiteComponentRequest` for a centre whose reply never came. Nothing
    /// secret was held.
    pub fn component_forget(&mut self, centre_id: u16) -> Result<Step<()>, Refused> {
        self.commit(|s| {
            s.legs.get_mut(&centre_id).ok_or(Refused::NoCentre)?.asking.clear();
            Ok(())
        })
    }

    /// The relay path: a component an operator's device fetched in its centre channel and
    /// carried to the server (6.10).
    pub fn component_relayed(&mut self, centre_id: u16, c: &Component, now: u64) -> Result<Step<()>, Refused> {
        self.commit(|s| {
            if !(1..=3).contains(&c.hop) || !(c.kex <= 15 || c.kex == NO_KEX) {
                return Err(Refused::Input("observed values"));
            }
            let site_id = s.site_id;
            let leg = s.legs.entry(centre_id).or_default();
            if leg.held(&site_id, now)? {
                return Err(Refused::ComponentHeld);
            }
            leg.take(c.component_id, Zeroizing::new(c.sk), path::RELAY, c.hop, c.kex, c.asked_at, now)
        })
    }

    // ------------------------------------------------------------------ activation

    /// Builds a `SiteActivateRequest` for the component in hand, and stores it (6.10).
    ///
    /// "A site builds an activation request only in the epoch its component was asked for, or
    /// the next." "A site MAY build a second request for the same component only when its own
    /// clock has entered a later epoch than its first request names. So a component has at
    /// most two requests."
    pub fn activate_begin(&mut self, centre_id: u16, now: u64, site_nonce: [u8; 32]) -> Result<Step<Vec<u8>>, Refused> {
        self.commit(|s| {
            let site_id = s.site_id;
            let leg = s.legs.get_mut(&centre_id).ok_or(Refused::NoCentre)?;
            // "The present epoch": the chain is brought to it before `site_auth` is made.
            leg.step(&site_id, now)?;
            let e = epoch(now)?;
            let Leg { key, pending, .. } = leg;
            let p = pending.as_mut().ok_or(Refused::State("no component in hand"))?;
            let asked = epoch(p.asked_at)?;
            if e != asked && Some(e) != asked.checked_add(1) {
                return Err(Refused::ActivationEpoch);
            }
            match p.requests.as_slice() {
                [] => {}
                [first] if e > first.e => {}
                _ => return Err(Refused::SecondRequest),
            }
            let mut req = SiteActivateRequest {
                centre_id,
                site_id: Bytes(site_id),
                component_id: Bytes(p.component_id),
                site_nonce: Bytes(site_nonce),
                observed_path: p.path,
                observed_hop: p.hop,
                observed_kex: p.kex,
                e,
                site_auth: Bytes([0; 32]),
                tag1: Bytes([0; 32]),
            };
            // "`site_auth` is zero for a site's first component. For every later one it proves
            // that the sender holds the site's current chain key".
            let mut m = None;
            if let Some(k) = key.as_ref() {
                if k.e != e {
                    return Err(Refused::State("the clock is behind the chain key"));
                }
                req.site_auth = Bytes(kdf::site_auth(&k.sc, &req.before_site_auth()));
                // "The site computes `m` when it builds the request."
                m = Some(kdf::site_mix(&k.sc, &p.component_id));
            }
            let ak = kdf::site_activation_key(&p.sk, centre_id, &site_id, &p.component_id);
            req.tag1 = Bytes(kdf::act1(&ak, &req.before_tag()));
            let bytes = req.encode().map_err(|_| Refused::Input("observed values"))?;
            // "A site stores each activation request before sending it, and resends it
            // unchanged."
            p.requests.push(Built { bytes: bytes.clone(), e, m });
            Ok(bytes)
        })
    }

    /// Every activation request stored for a centre. "A site MUST keep every request it has
    /// sent for a component, and MUST resend all of them, until one is answered by a valid
    /// response."
    pub fn activation_requests(&self, centre_id: u16) -> Vec<Vec<u8>> {
        self.legs.get(&centre_id).and_then(|l| l.pending.as_ref()).map(|p| p.requests.iter().map(|b| b.bytes.clone()).collect()).unwrap_or_default()
    }

    /// Reads a `SiteActivateResponse` (6.10, "The site checks the response"). "If a check
    /// fails it changes nothing and goes on resending."
    pub fn activate_finish(&mut self, centre_id: u16, response: &[u8], now: u64) -> Result<Step<Activated>, Refused> {
        self.commit(|s| {
            let resp = SiteActivateResponse::decode(response)?;
            let site_id = s.site_id;
            let leg = s.legs.get_mut(&centre_id).ok_or(Refused::NoCentre)?;
            let p = leg.pending.as_ref().ok_or(Refused::State("no component in hand"))?;
            // "`tag2`, against one of the requests it has sent."
            let ak = kdf::site_activation_key(&p.sk, centre_id, &site_id, &p.component_id);
            let before = resp.before_tag();
            let transcript = |b: &Built| cat(&[&b.bytes, &before]);
            let hit = p.requests.iter().find(|b| ct_eq(&resp.tag2.0, &kdf::act2(&ak, &transcript(b)))).ok_or(Refused::ActivationTag)?;
            // "That the record names this component and this site, and shows the observed
            // values of that request."
            if resp.record.component_id.0 != p.component_id {
                return Err(Refused::RecordComponent);
            }
            if resp.record.site_id.0 != site_id {
                return Err(Refused::RecordSite);
            }
            if [resp.record.path, resp.record.hop, resp.record.kex_bit] != [p.path, p.hop, p.kex] {
                return Err(Refused::RecordObserved);
            }
            // "That `E_eff` follows from that request": "`E_eff` is `E` or `E - 1` for a first
            // component, and `E + 2` or `E + 1` for a later one. A site MUST refuse a response
            // that holds any other value."
            let (e, e_eff, g) = (hit.e, resp.record.e_eff, resp.record.g);
            let follows = match leg.key {
                None => e_eff == e || Some(e_eff) == e.checked_sub(1),
                Some(_) => Some(e_eff) == e.checked_add(2) || Some(e_eff) == e.checked_add(1),
            };
            if !follows {
                return Err(Refused::RecordEpoch);
            }
            // "That `g` is 1 for a first component, and one more than its own for a later one."
            let expected = match &leg.key {
                None => Some(1),
                Some(k) => k.g.checked_add(1),
            };
            if Some(g) != expected {
                return Err(Refused::RecordGeneration);
            }
            let t = transcript(hit);
            match (&leg.key, &hit.m) {
                // "First component, g = 1: SC at E_eff = Derive(sk, "MC1 site chain" || H(T), 32)".
                (None, _) => {
                    leg.key = Some(Chain { g, e: e_eff, sc: kdf::site_chain_first(&p.sk, &t), e_eff });
                    leg.old = None;
                }
                // A later component: the change is scheduled, and `m` and `sk` are kept until
                // it takes effect.
                (Some(_), Some(m)) => leg.scheduled = Some(Scheduled { g, e_eff, component_id: p.component_id, t, m: m.clone(), sk: p.sk.clone() }),
                (Some(_), None) => return Err(Refused::State("a request built before the first key")),
            }
            leg.records.push(resp.record.to_bytes_unchecked());
            leg.claim = [resp.claim.level, resp.claim.lineages, (resp.claim.kex_alts >> 8) as u8, resp.claim.kex_alts as u8];
            // The requests are done with: one was answered by a valid response.
            leg.pending = None;
            leg.step(&site_id, now)?;
            Ok(Activated { g, e_eff })
        })
    }

    /// 6.1: "Both sides keep a permanent component record `R` for each." The records of every
    /// component activated at a centre, oldest first, each as the centre sent it. A record
    /// holds no secret.
    pub fn component_records(&self, centre_id: u16) -> Vec<Vec<u8>> {
        self.legs.get(&centre_id).map_or(Vec::new(), |l| l.records.clone())
    }

    // ------------------------------------------------------------------ giving up

    /// 6.10, "Giving up", and 10.7: reads the site's own entry, as proved under the snapshot
    /// held from that centre, and discards an unanswered activation only where the table of
    /// 6.10 says so.
    ///
    /// "A site MUST NOT discard `m`, `sk` or its requests for an unanswered activation except
    /// on its own entry in one such snapshot, which it has accepted and holds in date (section
    /// 10.3). The entry MUST name the site's own identity key."
    pub fn give_up(&mut self, centre_id: u16, now: u64) -> Result<Step<GiveUp>, Refused> {
        let leg = self.legs.get(&centre_id).ok_or(Refused::NoCentre)?;
        let p = leg.pending.as_ref().ok_or(Refused::State("no component in hand"))?;
        let cv = self.reader.centres.get(&centre_id).filter(|c| c.held).ok_or(Refused::NoEntry)?;
        let snapshot = Snapshot::decode(&cv.highest.as_ref().ok_or(Refused::NoEntry)?.snapshot)?;
        // 10.3: "A reader MUST NOT act on a snapshot more than 24 hours old."
        if now > snapshot.time.saturating_add(SNAPSHOT_AGE) {
            return Err(Refused::SnapshotOld);
        }
        // "The site waits for a snapshot dated later than that. One dated exactly then is too
        // early."
        if snapshot.time <= p.came_at.saturating_add(GIVE_UP_AFTER) {
            return Err(Refused::SnapshotEarly);
        }
        // "The snapshot need not be witnessed: the entry is the centre's own account of what it
        // accepted."
        let entry = cv.entry.as_ref().ok_or(Refused::NoEntry)?;
        // "Nothing: the snapshot proves the site absent. Keeps everything and tells its operator.
        // A centre that issued a component holds the site."
        if entry.is_empty() {
            return Ok(Step { store: None, out: GiveUp::Absent });
        }
        let entry = SiteEntry::decode(entry)?;
        let out = if entry.identity_hash.0 != self.identity_hash {
            GiveUp::NotOwn
        } else if entry.component_id.0 == p.component_id {
            GiveUp::Resend
        } else if entry.g == leg.confirmed() {
            GiveUp::Discarded
        } else {
            GiveUp::Unconfirmed
        };
        if out != GiveUp::Discarded {
            return Ok(Step { store: None, out });
        }
        self.commit(|s| {
            // Dropping the component erases `sk`, each `m` and the requests.
            s.legs.get_mut(&centre_id).ok_or(Refused::NoCentre)?.pending = None;
            Ok(out)
        })
    }
}

impl Leg {
    /// Takes a component in hand. The caller has asked `held` first.
    #[allow(clippy::too_many_arguments)]
    fn take(&mut self, component_id: [u8; 16], sk: Key, path: u8, hop: u8, kex: u8, asked_at: u64, now: u64) -> Result<(), Refused> {
        // "A site refuses a component said to have been asked for more than 300 seconds ahead
        // of its own clock."
        if asked_at > now.saturating_add(SKEW) {
            return Err(Refused::AskedAhead);
        }
        // "A site builds an activation request only in the epoch its component was asked for, or
        // the next." "It refuses one that arrives after both epochs, and holds nothing of it."
        if epoch(now)? > epoch(asked_at)?.saturating_add(1) {
            return Err(Refused::ActivationEpoch);
        }
        self.pending = Some(Pending { component_id, sk, path, hop, kex, asked_at, came_at: now, requests: Vec::new() });
        Ok(())
    }
}
