//! Layer 2, section 7.5: first contact, as the site processes it.
//!
//! `admit` is steps 2 to 7, which a refresh runs too (8.4). `first_contact` is the whole
//! transaction for a new pairing: step 1 before it, steps 8 and 9 after it.

use minicrypt_core::kdf::{self, PairContext};
use minicrypt_core::pq;
use minicrypt_core::prim::{h, open, seal, Key, Z12};
use minicrypt_core::structs::{mode, ArLeg, AssuranceRecord, FcInner, FirstContact, FirstContactResponse, TicketBody, Wire};
use minicrypt_core::wire::{Blob, Bytes};
use zeroize::Zeroizing;

use crate::assurance::{score, stricter, Policy, PROFILE_F, PROFILE_T};
use crate::limits::{PENDING_PAIRING, SKEW, STORE_AFTER_EXPIRY, TICKET_LIFE};
use crate::state::Pairing;
use crate::{Refused, Site, Step};

/// The random bytes one first contact uses, each drawn fresh (5.10).
pub struct ContactRandom {
    /// 7.5, step 8: "Choose `pairing_id = rand(16)`, which is never zero."
    pub pairing_id: [u8; 16],
    pub site_nonce: [u8; 32],
    /// 5.6: the site's X25519 secret, and the randomness of its ML-KEM encapsulation.
    pub x_secret: [u8; 32],
    pub kem_m: [u8; 32],
    /// 5.5: the randomness of the hedged signature.
    pub sig_rand: [u8; 16],
}

impl ContactRandom {
    pub const LEN: usize = 128;

    pub fn from_bytes(b: &[u8; Self::LEN]) -> ContactRandom {
        let mut r = minicrypt_core::wire::Reader::new(b);
        let mut take = |n: usize| r.take(n).unwrap_or(&[]);
        let mut out = ContactRandom { pairing_id: [0; 16], site_nonce: [0; 32], x_secret: [0; 32], kem_m: [0; 32], sig_rand: [0; 16] };
        out.pairing_id.copy_from_slice(take(16));
        out.site_nonce.copy_from_slice(take(32));
        out.x_secret.copy_from_slice(take(32));
        out.kem_m.copy_from_slice(take(32));
        out.sig_rand.copy_from_slice(take(16));
        out
    }
}

/// What steps 2 to 7 leave for the steps after them.
pub(crate) struct Admitted {
    /// The effective policy (7.1).
    pub policy: Policy,
    /// `K_c`, and the `ctx_pair` it was made under (7.4).
    pub k_c: Key,
    pub ctx: Vec<u8>,
    /// The assurance record, with every field but `pairing_id` in place for a new pairing.
    pub record: AssuranceRecord,
    /// The time until which the replay entries, and a stored response, are kept.
    pub keep_until: u64,
    pub tickets: Vec<(u16, [u8; 16])>,
    pub inner: FcInner,
}

impl Site {
    /// Removes what time has ended: replay entries and stored responses "600 seconds after
    /// the latest ticket expiry", and "a pairing still pending after 24 hours" (7.5).
    pub(crate) fn prune(&mut self, now: u64) {
        self.replay.retain(|_, until| *until > now);
        self.responses.retain(|_, (until, _)| *until > now);
        let stale: Vec<[u8; 16]> = self.pairings.iter().filter(|(_, p)| !p.active && now >= p.created_at.saturating_add(PENDING_PAIRING)).map(|(id, _)| *id).collect();
        for id in stale {
            self.pairing_drop(&id);
        }
    }

    /// What the clock alone changes: every chain steps to the present epoch, superseded keys
    /// are deleted, and what has expired leaves the stores. A server calls it every minute or
    /// so, whether or not anything arrives.
    pub fn tick(&mut self, now: u64) -> Result<Step<()>, Refused> {
        let before = self.to_bytes();
        let mut next = self.clone();
        next.step_legs(now)?;
        next.prune(now);
        let after = next.to_bytes();
        *self = next;
        Ok(Step { store: (after != before).then_some(after), out: () })
    }

    /// Steps 2 to 7 of 7.5, on a copy of the site whose chains are at `now`.
    ///
    /// `refresh` is the pairing of the session a refresh record came in (8.4), and `None` for
    /// a request that arrived on its own.
    pub(crate) fn admit(&self, fc: &FirstContact, now: u64, refresh: Option<(&[u8; 16], &Pairing)>) -> Result<Admitted, Refused> {
        let config = self.config.as_ref().ok_or(Refused::NoRecord)?;

        // Step 2: "Check the head: `site_id` is the site's own, the profile is 1 or 2, and the
        // mode passes the table above."
        // The decoder holds the profile to 1 or 2 (12.8), so a head that reaches here has passed
        // that check.
        if fc.site_id.0 != self.site_id {
            return Err(Refused::SiteId);
        }
        match refresh {
            None => {
                // "A site MUST refuse a request that fits no row": a new pairing in hybrid
                // mode has its hybrid input, and one in symmetric-only mode has none.
                if (fc.mode == mode::HYBRID) != (fc.hybrid_flag == 1) {
                    return Err(Refused::ModeRow);
                }
                // "A site MUST refuse a new pairing in a mode it does not run." 12.10: bit 0
                // is symmetric-only, bit 1 is hybrid.
                let bit = if fc.mode == mode::HYBRID { 2 } else { 1 };
                if config.modes & bit == 0 {
                    return Err(Refused::ModeNotRun);
                }
                // 7.5: "While the policy table it holds declares a break (section 11.1), a site
                // MUST refuse a new pairing in hybrid mode". 11.1: "A break is declared when the
                // policy table sets bit 0 of its `flags`", whatever its `kex_trusted` says.
                if fc.hybrid_flag == 1 && self.view.break_declared() {
                    return Err(Refused::BreakDeclared);
                }
            }
            Some((_, pairing)) => {
                // 8.4: "The request has no hybrid input." "The request names the pairing's
                // mode."
                if fc.hybrid_flag != 0 {
                    return Err(Refused::ModeRow);
                }
                if fc.mode != pairing.mode {
                    return Err(Refused::RefreshMode);
                }
            }
        }

        // Step 3: "Check the tickets as a set. The head of each names this site. They are in
        // strictly ascending order of centre, so no centre appears twice. Under profile T
        // there is exactly one."
        if fc.tickets.iter().any(|t| t.site_id.0 != self.site_id) {
            return Err(Refused::TicketSite);
        }
        if fc.tickets.iter().zip(fc.tickets.iter().skip(1)).any(|(a, b)| a.centre_id >= b.centre_id) {
            return Err(Refused::TicketOrder);
        }
        if fc.profile == PROFILE_T && fc.tickets.len() != 1 {
            return Err(Refused::TicketCount);
        }

        // Step 4: "For each ticket: resolve the ticket key for its `g` and `E` and open it."
        let mut contributions: Vec<(u16, Zeroizing<[u8; 32]>)> = Vec::new();
        let mut legs = Vec::new();
        let (mut established_at, mut latest_expiry) = (u64::MAX, 0u64);
        for t in &fc.tickets {
            // Step 3: "Each is from a centre that is active in the manifest the site holds,
            // and that the site has not stopped using (section 10.3)." The site may make the
            // checks of steps 2 to 7 in any order, and makes this one as it comes to each
            // ticket. As in the model, the centres refused are those the manifest held names
            // as not active and those caught with two histories: one the manifest does not
            // name at all, and any centre while no manifest is held, is not refused here.
            if self.view.stopped.contains(&t.centre_id) {
                return Err(Refused::CentreInactive);
            }
            // 6.10: "A ticket naming any other generation or epoch is refused silently".
            let (tk, e_eff) = self.ticket_key(t.centre_id, t.g, t.e, now).ok_or(Refused::TicketKey)?;
            let plain = open(&kdf::k_tkt(&tk, &t.ticket_id.0), &Z12, &t.head(), &t.sealed.0).map_err(|_| Refused::TicketOpen)?;
            let body = TicketBody::decode(&plain).map_err(|_| Refused::TicketOpen)?;
            // "Check that its `bind` is the request's".
            if body.bind != fc.bind {
                return Err(Refused::TicketBind);
            }
            // "that its `policy_version` is not older than the one the site holds".
            if body.policy_version < self.view.policy_version {
                return Err(Refused::PolicyVersion);
            }
            // "that `expires_at` is `issued_at` plus 600".
            if body.issued_at.checked_add(TICKET_LIFE) != Some(body.expires_at) {
                return Err(Refused::TicketLife);
            }
            // "and that the site's clock is no more than 300 seconds before `issued_at` and no
            // more than 300 after `expires_at`."
            if now.saturating_add(SKEW) < body.issued_at {
                return Err(Refused::TicketEarly);
            }
            if now > body.expires_at.saturating_add(SKEW) {
                return Err(Refused::TicketLate);
            }
            established_at = established_at.min(body.issued_at);
            latest_expiry = latest_expiry.max(body.expires_at);
            contributions.push((t.centre_id, Zeroizing::new(body.k_c.0)));
            // Step 8: "In each row of `AR` the site writes its own account of the epoch its
            // key took that generation, and not the centre's."
            legs.push(ArLeg { centre_id: t.centre_id, g: t.g, e: t.e, e_eff, device_claim: body.device_claim.clone(), site_claim: body.site_claim.clone() });
        }

        // Step 5: "Check that no `(centre_id, ticket_id)` pair is in the replay store."
        let tickets: Vec<(u16, [u8; 16])> = fc.tickets.iter().map(|t| (t.centre_id, t.ticket_id.0)).collect();
        if tickets.iter().any(|t| self.replay.contains_key(t)) {
            return Err(Refused::Replay);
        }

        // Step 6: "Derive `K_c` and open the sealed part."
        let centre_ids = fc.centre_ids();
        let ctx = PairContext {
            site_id: &self.site_id,
            bind: &fc.bind.0,
            profile: fc.profile,
            mode: fc.mode,
            identity_hash: &self.identity_hash,
            centre_ids: &centre_ids,
            tickets: &fc.tickets_bytes(),
            hybrid_flag: fc.hybrid_flag,
            kex_bit: fc.kex_bit,
        }
        .bytes();
        let borrowed: Vec<(u16, &[u8; 32])> = contributions.iter().map(|(c, k)| (*c, &**k)).collect();
        let k_c = kdf::k_c(&ctx, &borrowed)?;
        let plain = open(&kdf::k_fc_req(&k_c), &Z12, &fc.head(), &fc.sealed.0).map_err(|_| Refused::SealedOpen)?;
        let inner = FcInner::decode(&plain).map_err(|_| Refused::SealedOpen)?;
        // "Refuse a request whose sealed `profile` differs from the `profile` in its head."
        if inner.profile != fc.profile {
            return Err(Refused::SealedProfile);
        }
        let device = Policy { profile: inner.profile, tolerance: inner.tolerance, min_centres: inner.min_centres, min_assurance: inner.min_assurance, max_age_days: inner.max_age_days };

        // Step 7: "Work out the effective policy (section 7.1)."
        let (pairing_id, policy) = match refresh {
            None => {
                // "Outside a session, refuse a request whose `refresh_of` is not zero."
                if !inner.refresh_of.is_zero() {
                    return Err(Refused::RefreshOutside);
                }
                ([0; 16], stricter(config.policy.under(fc.profile), device))
            }
            Some((pairing_id, pairing)) => {
                // 8.4: "`refresh_of` is this session's pairing and `base` equals its generation."
                if inner.refresh_of.0 != *pairing_id {
                    return Err(Refused::RefreshOf);
                }
                if inner.base != pairing.gen {
                    return Err(Refused::RefreshBase);
                }
                // 8.4: "The request does not lower the stored profile." 7.1: "A refresh that
                // names profile T for a pairing stored as F is refused."
                if pairing.policy.profile == PROFILE_F && fc.profile != PROFILE_F {
                    return Err(Refused::RefreshProfile);
                }
                // 7.1: "the effective policy is the stricter of three: the stored one, the
                // device's current one and the site's current one."
                let two = stricter(pairing.policy, device);
                (*pairing_id, stricter(two, config.policy.under(two.profile)))
            }
        };
        // "Refuse unless the tickets come from at least `min_centres` distinct operators,
        // which under profile F is never fewer than two."
        if self.view.contributions(centre_ids.iter().copied()) < usize::from(policy.min_centres) {
            return Err(Refused::Operators);
        }
        // "Refuse a request with a ticket whose leg a breach touches (section 9.5)."
        if legs.iter().any(|l| self.view.touches(l.centre_id, established_at, l.g, l.e_eff)) {
            return Err(Refused::BreachedLeg);
        }
        let record = AssuranceRecord {
            pairing_id: Bytes(pairing_id),
            profile: policy.profile,
            mode: fc.mode,
            tolerance: policy.tolerance,
            min_centres: policy.min_centres,
            min_assurance: policy.min_assurance,
            max_age_days: policy.max_age_days,
            identity_hash: Bytes(self.identity_hash),
            established_at,
            hybrid_flag: fc.hybrid_flag,
            kex_bit: fc.kex_bit,
            legs,
        };
        // "Evaluate assurance (section 9.5), and refuse a level below `min_assurance`."
        if score(&record, &self.view) < policy.min_assurance {
            return Err(Refused::Assurance);
        }
        Ok(Admitted { policy, k_c, ctx, record, keep_until: latest_expiry.saturating_add(STORE_AFTER_EXPIRY), tickets, inner })
    }

    /// 7.5: "The site processes a first contact as one transaction". `bytes` is a
    /// `FirstContact` that arrived on its own, outside any session. The answer is a
    /// `FirstContactResponse`.
    ///
    /// "If any step fails, nothing is stored."
    pub fn first_contact(&mut self, bytes: &[u8], now: u64, random: &ContactRandom) -> Result<Step<Vec<u8>>, Refused> {
        // Step 1: "If `H(FirstContact)` is in its response store, return the stored response
        // and stop." "A retry of the same request returns the same bytes. The site never
        // builds a second response to one request."
        let hash = h(bytes);
        if let Some((_, response)) = self.responses.get(&hash).filter(|(until, _)| *until > now) {
            return Ok(Step { store: None, out: response.clone() });
        }
        self.commit(|s| {
            s.step_legs(now)?;
            s.prune(now);
            let fc = FirstContact::decode(bytes)?;
            let adm = s.admit(&fc, now, None)?;
            // "A site SHOULD bound how many requests it takes past step 7 at one time, and how
            // many pending pairings it holds."
            if s.pairings.values().filter(|p| !p.active).count() >= s.pending_limit as usize {
                return Err(Refused::PendingLimit);
            }

            // Step 8: "Choose `pairing_id = rand(16)`, which is never zero." 5.7: "Issuers of
            // identifiers MUST reject duplicates."
            let pairing_id = random.pairing_id;
            if pairing_id == [0; 16] || s.pairings.contains_key(&pairing_id) {
                return Err(Refused::PairingId);
            }
            let (cert_id, sig_alg, online_sk) = {
                let key = s.signing_key(now)?;
                (key.cert_id, key.sig_alg, key.sk.clone())
            };
            // "Complete the key exchange if hybrid, build `AR`, derive `K_0` and `PK_0`."
            let (site_share, k_0) = match &fc.device_share {
                Some(device_share) => {
                    let (site_share, y) = pq::site_respond(&device_share.0, random.x_secret, random.kem_m)?;
                    let k_0 = kdf::k_0_hybrid(&adm.ctx, &device_share.0, &site_share, &fc.bind.0, &adm.k_c, &y.y_x, &y.y_m)?;
                    (Some(Blob(site_share)), k_0)
                }
                None => (None, adm.k_c.clone()),
            };
            let mut record = adm.record;
            record.pairing_id = Bytes(pairing_id);
            let ar = record.encode()?;

            // Step 9: "Sign the response."
            let mut resp = FirstContactResponse {
                pairing_id: Bytes(pairing_id),
                site_nonce: Bytes(random.site_nonce),
                fc_hash: Bytes(hash),
                cert_id: Bytes(cert_id),
                site_share,
                sealed_ar: Blob(Vec::new()),
                sig_alg,
                signature: Blob(Vec::new()),
            };
            let head = resp.head();
            resp.sealed_ar = Blob(seal(&kdf::k_fc_resp(&k_0), &Z12, &head, &ar));
            resp.signature = Blob(pq::sign(sig_alg, &online_sk, &kdf::fc_sig_message(&head, &ar), Some(&random.sig_rand)).map_err(|_| Refused::Signing)?);
            let out = resp.encode()?;

            // "Then, together: reserve every ticket in the replay store, store the response
            // under `H(FirstContact)`, and store the pairing as pending."
            for t in adm.tickets {
                s.replay.insert(t, adm.keep_until);
            }
            s.responses.insert(hash, (adm.keep_until, out.clone()));
            // 7.4: "Both sides delete every `k_c`, both ephemeral private keys, `K_c` and
            // `K_0` once `PK_0` is stored." Each is erased when it drops, at the end of this
            // closure.
            let pk = kdf::pk_0(&k_0, &pairing_id, &ar);
            s.pairing_put(pairing_id, Pairing { mode: fc.mode, gen: 0, pk, active: false, policy: adm.policy, history: vec![ar], created_at: now, used_day: crate::pairing::day(now) });
            Ok(out)
        })
    }
}
