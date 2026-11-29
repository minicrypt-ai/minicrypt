//! Section 10.5: what a witness signs, what it refuses, what it counts, and catching up.
//!
//! A `WitnessRequest` (12.11) is what a centre sends. Its last snapshot is the one it is
//! about. With `ask` 1 the witness is asked to sign it, and with `ask` 2 to take it as the
//! last of its history after an absence, or as a late start.

use minicrypt_core::layer5::{Leaves, SealNotice, ShownSnapshot, Snapshot, WitnessRequest, WitnessSignature};
use minicrypt_core::structs::Wire;
use minicrypt_core::wire::Blob;

use crate::scheme::Scheme;
use crate::state::{announced, bounded, called, counted, rule_9, settle, sites, stands, still, Checked, Evidence, Held, Named, Point, Witness};
use crate::{Refusal, Refused, Write, NOTICE, SKEW};

/// What is the same for every step of one request.
struct Asked {
    centre_id: u16,
    /// The witness's own clock.
    now: u64,
}

/// Rules 7 to 12 of 10.5, for one snapshot against the one before it: the snapshot the witness
/// is asked to sign, or one it missed. `before` is `None` for a centre's first snapshot.
/// `notices` is what the witness counts as it stands at the snapshot before, and `settled`
/// what is settled for it there.
///
/// Rules 13 and 14 are not here: "Rules 13 and 14 are asked of the snapshot a witness signs. A
/// snapshot it missed is asked neither."
fn step(asked: &Asked, before: Option<(&Snapshot, &Leaves)>, next: &ShownSnapshot, notices: &[SealNotice], settled: &[Named]) -> Result<(), Refused> {
    let Asked { centre_id, now } = *asked;
    let s = &next.snapshot;
    // Rule 7: "A snapshot is not dated later than the one before it, is dated more than 300
    // seconds ahead of the witness's clock, or is another centre's."
    if s.centre_id != centre_id {
        return Err(Refused::StepCentre);
    }
    if before.is_some_and(|(b, _)| s.time <= b.time) {
        return Err(Refused::StepTime);
    }
    if s.time > now.saturating_add(SKEW) {
        return Err(Refused::StepAhead);
    }
    // Rule 8: "The number of its manifest or of its policy table is lower than in the one
    // before. The numbers are compared, and nothing else of either."
    if before.is_some_and(|(b, _)| s.manifest_version < b.manifest_version || s.policy_version < b.policy_version) {
        return Err(Refused::StepVersions);
    }
    // Rule 9: "Its leaves are not sorted, are not in their layout, are not as many as it says,
    // or do not make its root." 12.11: each snapshot the witness missed comes with its leaves,
    // and the witness checks that it did.
    let Some(leaves) = &next.leaves else {
        return Err(Refused::Leaves);
    };
    if !rule_9(s, leaves) {
        return Err(Refused::Leaves);
    }
    // 10.5, "A bound": "A witness refuses a snapshot whose registry shows more than 32,767
    // announcements, on every step."
    if !bounded(leaves) {
        return Err(Refused::Announced);
    }

    // Both registries are in order of `site_id`, so one pass reads them side by side.
    let mut old = before.map(|(_, l)| sites(l)).into_iter().flatten().peekable();
    for (site_id, e) in sites(leaves) {
        // Rule 10: "A site that was in the registry before is gone."
        if old.peek().is_some_and(|(id, _)| *id < site_id) {
            return Err(Refused::SiteGone);
        }
        let was = old.next_if(|(id, _)| *id == site_id).map(|(_, e)| e);
        let was_announced = was.as_ref().and_then(announced);
        if was.as_ref().is_some_and(|was| was.identity_hash != e.identity_hash) {
            // Rule 11, "A change of identity key". A witness refuses the snapshot, "whether it
            // is asked to sign that snapshot or missed it, unless both of these hold". "The
            // entry before announced that key, and the date it gave is not later than the
            // snapshot's time."
            let Some(a) = was_announced.filter(|(pending, _)| *pending == e.identity_hash.0) else {
                return Err(Refused::KeyNotAnnounced);
            };
            if a.1 > s.time {
                return Err(Refused::KeyNotDue);
            }
            // "The witness has served that announcement, with that key and that date, for at
            // least seven days by its own clock, or the announcement is settled for it by a
            // last call." No objection is asked here: "An objection is asked of what the
            // witness signs: rule 13 refuses every registry that shows the announced key in
            // place."
            let named = (site_id, a.0, a.1);
            if !settled.contains(&named) && !served(notices, &named, now) {
                return Err(Refused::KeyNotCounted);
            }
        }
        // Rule 12: "A new announcement is due less than seven days after the time of the
        // snapshot that first shows it." 10.5: "An entry that changes either is a new
        // announcement, with seven days of its own."
        if let Some(a) = announced(&e).filter(|a| was_announced != Some(*a)) {
            if !s.time.checked_add(NOTICE).is_some_and(|earliest| a.1 >= earliest) {
                return Err(Refused::NoticeShort);
            }
        }
    }
    if old.next().is_some() {
        return Err(Refused::SiteGone);
    }
    Ok(())
}

/// Whether the witness "has served that announcement, with that key and that date, for at
/// least seven days by its own clock". What it counts, it counts from its own signature.
fn served(notices: &[SealNotice], named: &Named, now: u64) -> bool {
    let since = notices.iter().find(|n| (n.site_id.0, n.pending.0, n.pending_from) == *named).map(|n| n.since);
    since.and_then(|t| t.checked_add(NOTICE)).is_some_and(|due| due <= now)
}

/// Rule 14 of 10.5, for the registry a witness is about to sign: "The snapshot it is asked to
/// sign is dated later than the date of an announcement it shows, and the witness has neither
/// served that announcement for seven days nor had it settled by a last call. The time
/// compared with the date is the snapshot's, whatever the witness's clock says." And what the
/// signature then does: "From that signature the announcement is settled for the witness."
fn last_call(snapshot: &Snapshot, leaves: &Leaves, notices: &[SealNotice], settled: &mut Vec<Named>, now: u64) -> Result<(), Refused> {
    for named in called(snapshot, leaves) {
        if settled.contains(&named) {
            continue;
        }
        if !served(notices, &named, now) {
            return Err(Refused::CallNotCounted);
        }
        settled.push(named);
    }
    settled.sort_unstable();
    Ok(())
}

impl<S: Scheme> Witness<S> {
    /// A `WitnessRequest` (12.11). The answer to `ask` 1 is a `WitnessSignature`, and to `ask`
    /// 2 nothing.
    ///
    /// `now` is the witness's own clock, in seconds. `random` is 32 fresh random bytes for the
    /// signature (5.5).
    pub fn request(&mut self, message: &[u8], now: u64, sk: &[u8], random: Option<&[u8; 32]>) -> Result<Write<Vec<u8>>, Refusal> {
        let req = WitnessRequest::decode(message)?;
        if S::public(sk) != Some(self.key) {
            return Err(Refused::Key.into());
        }
        match req.ask {
            1 => self.sign(&req, now, sk, random),
            _ => self.catch_up(&req, now),
        }
    }

    /// Rule 2 of 10.5, its first half: "The snapshot names a newer manifest than the witness
    /// holds". Of the policy table a snapshot names, nothing is asked: "A witness holds no
    /// policy table and signs whatever table a snapshot names" (10.3).
    fn names_newer(&self, s: &Snapshot) -> Result<(), Refused> {
        let held = &self.manifest;
        if s.manifest_version > held.m.version {
            return Err(Refused::ManifestNamed);
        }
        Ok(())
    }

    /// Rule 2 of 10.5, its second half: "or names the same number with another hash."
    fn names_other(&self, s: &Snapshot) -> Result<(), Refused> {
        let held = &self.manifest;
        if s.manifest_version == held.m.version && s.manifest_hash.0 != held.hash {
            return Err(Refused::ManifestNamed);
        }
        Ok(())
    }

    /// 10.5, "A witness shown two histories": "Shown two snapshots that the centre signed and
    /// that cannot both be its history, it keeps both, tells its operator, and signs nothing
    /// more for that centre, under the manifest it holds or any later one. The two are a
    /// snapshot under the number of the one it holds with another hash, or one numbered one
    /// above it that names another parent. The snapshot it holds counts for this only with a
    /// centre's signature that the witness has itself checked." "A witness is shown the second
    /// in a request to sign. It asks it for the centre's signature before it asks what hash the
    /// snapshot gives the manifest, as 10.3 has it."
    ///
    /// 10.3 holds the second to this much: "its centre is active and not stopped (rule 1), it
    /// names no newer manifest than the reader holds, and the centre's signature verifies under
    /// the key that manifest gives. Its date, its table and the hash it names for the manifest
    /// are not asked." `target` has passed those.
    fn two_histories(&mut self, target: &ShownSnapshot, signature: &[u8]) -> Result<(), Refusal> {
        let s = &target.snapshot;
        let Some(c) = self.centres.get(&s.centre_id) else { return Ok(()) };
        let Some((k, held_sig)) = c.checked.as_ref().and_then(|k| k.centre_sig.as_ref().map(|sig| (k, sig))) else {
            return Ok(());
        };
        let same_number = s.seq == k.snapshot.seq && s.hash() != k.hash;
        let other_parent = k.snapshot.seq.checked_add(1) == Some(s.seq) && s.prev.0 != k.hash;
        if !same_number && !other_parent {
            return Ok(());
        }
        let evidence = Evidence { held: k.snapshot.clone(), held_sig: held_sig.clone(), shown: s.clone(), shown_sig: signature.to_vec() };
        if let Some(c) = self.centres.get_mut(&s.centre_id) {
            c.stopped = Some(evidence);
        }
        Err(Refusal { why: Refused::TwoHistories, state: Some(self.to_bytes()) })
    }

    /// The snapshots of a request that join `from` to its last one: those numbered above
    /// `from`, each naming the hash of the one before. `None` if they do not join.
    ///
    /// 10.5: a centre "MAY send more snapshots than the witness missed. The witness takes what
    /// it needs and ignores the rest." The request may begin with snapshots the witness did
    /// not miss, and those are not looked at.
    fn joined(req: &WitnessRequest, from: Option<Point>) -> Option<Vec<(&ShownSnapshot, [u8; 64])>> {
        let target = req.snapshots.last()?;
        let (base, mut parent) = from.map_or((0, [0; 64]), |p| (p.seq, p.hash));
        let missed = usize::try_from(target.snapshot.seq.checked_sub(base)?).ok()?;
        let chain = req.snapshots.get(req.snapshots.len().checked_sub(missed)?..)?;
        let mut seq = base;
        let mut out = Vec::with_capacity(chain.len());
        for shown in chain {
            seq = seq.checked_add(1)?;
            // 12.10: "`prev` is `H` of the centre's snapshot before, and zero in its first."
            if shown.snapshot.seq != seq || shown.snapshot.prev.0 != parent {
                return None;
            }
            parent = shown.snapshot.hash();
            out.push((shown, parent));
        }
        Some(out)
    }

    /// How many witnesses of `roster` signed this snapshot under that roster's manifest. 10.3:
    /// "A signature made under any other manifest MUST NOT be counted."
    pub(crate) fn signers(shown: &ShownSnapshot, roster: &Held) -> usize {
        let message = shown.snapshot.witness_message(&roster.hash);
        let mut signers: Vec<u16> = Vec::new();
        for w in &shown.witness_signatures {
            let key = roster.witness_key(w.witness_id);
            if !signers.contains(&w.witness_id) && key.is_some_and(|k| S::verify(k, &message, &w.signature.0)) {
                signers.push(w.witness_id);
            }
        }
        signers.len()
    }

    /// Whether a quorum of `roster` signed this snapshot under that roster's manifest. "Under
    /// a manifest that names no witnesses, nothing is witnessed" (10.3).
    pub(crate) fn witnessed(shown: &ShownSnapshot, roster: &Held) -> bool {
        let quorum = usize::from(roster.m.quorum);
        quorum > 0 && Self::signers(shown, roster) >= quorum
    }

    /// 10.5: "The signature covers the hash of the manifest the witness holds, followed by the
    /// snapshot."
    fn signature(&self, snapshot: &Snapshot, sk: &[u8], random: Option<&[u8; 32]>) -> Result<Vec<u8>, Refused> {
        S::sign(sk, &snapshot.witness_message(&self.manifest.hash), random).ok_or(Refused::Signing)
    }

    fn sign(&mut self, req: &WitnessRequest, now: u64, sk: &[u8], random: Option<&[u8; 32]>) -> Result<Write<Vec<u8>>, Refusal> {
        let target = req.snapshots.last().ok_or(Refused::Malformed("no snapshot"))?;
        let s = &target.snapshot;
        // 10.5: "A witness signs only under the manifest it holds, and only while that
        // manifest names its key."
        let witness_id = self.witness_id().ok_or(Refused::NotAWitness)?;
        // Rule 1: "The centre is not active in the manifest the witness holds, or the witness
        // has not started that centre under it."
        let Some(centre) = self.manifest.centre(s.centre_id).filter(|c| c.status == 1) else {
            return Err(Refused::CentreNotActive.into());
        };
        if !self.centres.get(&s.centre_id).is_some_and(|c| c.started) {
            return Err(Refused::NotStarted.into());
        }
        // Rule 2, its first half. The second half is asked after the look for two histories.
        self.names_newer(s)?;
        // Rule 3: "The centre's snapshot key did not sign it." The key is the one the manifest
        // held gives. 10.5, "Signing again": "A centre whose snapshot key has changed signs the
        // snapshot again under its new key, or publishes a new one."
        let centre_sig = target.signature.as_ref().ok_or(Refused::CentreSignature)?;
        if !S::verify(&centre.key.0, &s.signed_message(), &centre_sig.0) {
            return Err(Refused::CentreSignature.into());
        }
        let centre_sig = &centre_sig.0;
        // 10.5, "A witness shown two histories": it "signs nothing more for that centre".
        if self.centres.get(&s.centre_id).is_some_and(|c| c.stopped.is_some()) {
            return Err(Refused::Stopped.into());
        }
        self.two_histories(target, centre_sig)?;
        // Rule 2, its second half.
        self.names_other(s)?;
        let c = self.centres.get(&s.centre_id).ok_or(Refused::NotStarted)?;
        let hash = s.hash();
        let target_point = Point { seq: s.seq, hash };
        let checked = c.checked.as_ref().map(Checked::point);

        if let Some(k) = c.checked.as_ref().filter(|k| k.snapshot.seq >= s.seq) {
            // Nothing lies between the snapshot the witness holds and this one.
            if k.point() != target_point {
                // Rule 4: it is older than the history the witness has signed, or beside it.
                return Err(Refused::Descent.into());
            }
            if c.head.is_some_and(|h| h.seq > s.seq) {
                // Rule 4: "or from where the roster before stopped". The roster before sealed
                // a newer head than the snapshot this witness holds.
                return Err(Refused::Descent.into());
            }
            // 10.5, "Signing again": "Asked again for the snapshot it holds as the last of its
            // history, a witness gives its signature on it under the manifest it now holds.
            // The snapshot may be one it signed under the manifest before, one it caught up
            // to, or one it took on the old roster's word (10.6), and it may be days old.
            // Rules 1 to 4 apply to it, and rules 5 to 12 do not."
            let mut next = self.clone();
            let own = match &k.own_sig {
                // "Asked once more under the same manifest, it gives the same signature and
                // asks nothing again: an objection that came after a signature does not unsay
                // it. The witness reads its own copy of the registry, and not the leaves sent
                // with the request."
                Some(own) => own.clone(),
                // "A witness's first signature on it under the manifest it holds is a new
                // signature: rules 13 and 14 are asked of it, and the witness counts from it."
                None => {
                    let notices = counted(&k.leaves, &c.notices, now);
                    let mut settled = c.settled.clone();
                    settled.retain(|n| still(&k.leaves, n));
                    // Rule 13.
                    if c.objections.iter().any(|o| stands(&k.leaves, o)) {
                        return Err(Refused::Withdrawn.into());
                    }
                    // Rule 14.
                    last_call(s, &k.leaves, &notices, &mut settled, now)?;
                    let own = self.signature(s, sk, random)?;
                    if let Some(n) = next.centres.get_mut(&s.centre_id) {
                        n.notices = notices;
                        n.settled = settled;
                        // 10.7: "An objection is spent when the witness signs a registry that
                        // shows neither: the centre gave way."
                        n.objections.clear();
                    }
                    own
                }
            };
            if let Some(n) = next.centres.get_mut(&s.centre_id) {
                n.signed = Some(target_point);
                n.signed_here = true;
                n.head = Some(target_point);
                if let Some(k) = &mut n.checked {
                    k.centre_sig = Some(centre_sig.clone());
                    k.own_sig = Some(own.clone());
                }
            }
            *self = next;
            return Ok(self.write(WitnessSignature { witness_id, signature: Blob(own) }.encode()?));
        }

        // Rule 5: "It is dated more than 300 seconds from the witness's own clock, either way."
        if s.time.abs_diff(now) > SKEW {
            return Err(Refused::Clock.into());
        }
        // Rule 6: "The witness cannot join it to the last snapshot it checked. A witness may
        // miss numbers. It signs none of those, and it MUST check every one of them, with its
        // leaves, each against the one before, by rules 7 to 12."
        let chain = Self::joined(req, checked).ok_or(Refused::Join)?;
        // Rule 4: "It does not descend from the last snapshot the witness signed for that
        // centre, or from where the roster before stopped." `head` is the later of the two.
        // The snapshot the witness checked last lies on the history of its head (10.6), so a
        // head past it must be one of the snapshots that join.
        if let Some(head) = c.head.filter(|h| checked.is_none_or(|k| h.seq > k.seq)) {
            if !chain.iter().any(|(shown, hash)| shown.snapshot.seq == head.seq && *hash == head.hash) {
                return Err(Refused::Descent.into());
            }
        }
        let mut notices = c.notices.clone();
        let mut settled = c.settled.clone();
        let mut objections = c.objections.clone();
        let mut before = c.checked.as_ref().map(|k| (&k.snapshot, &k.leaves));
        let asked = Asked { centre_id: s.centre_id, now };
        for (shown, _) in &chain {
            step(&asked, before, shown, &notices, &settled)?;
            let leaves = shown.leaves.as_ref().ok_or(Refused::Leaves)?;
            // 10.5: a witness "stops counting when a registry it takes no longer shows that
            // announcement", and "an announcement stays settled while each registry the
            // witness takes shows it, with that key and that date, and the witness holds the
            // same manifest". What a missed snapshot
            // first shows is counted from this request: from the signature that ends it.
            notices = counted(leaves, &notices, now);
            settled.retain(|n| still(leaves, n));
            if shown.snapshot.seq == s.seq {
                // Rule 13, of the snapshot to be signed and of no other.
                if objections.iter().any(|o| stands(leaves, o)) {
                    return Err(Refused::Withdrawn.into());
                }
                // 10.7: "An objection is spent when the witness signs a registry that shows
                // neither: the centre gave way."
                objections.clear();
                // Rule 14.
                last_call(s, leaves, &notices, &mut settled, now)?;
            } else if Self::witnessed(shown, &self.manifest) {
                // 10.5: "A last call that carries the signatures of a quorum of the witness's
                // roster, made under the manifest it holds, settles the announcement for a
                // witness that is shown it: as a snapshot it missed". "That witness drops
                // every objection it holds to that key for that site, under whatever date."
                settle(&shown.snapshot, leaves, leaves, &mut settled, &mut objections);
            }
            before = Some((&shown.snapshot, leaves));
        }
        let leaves = target.leaves.clone().ok_or(Refused::Leaves)?;
        let own = self.signature(s, sk, random)?;
        let mut next = self.clone();
        if let Some(c) = next.centres.get_mut(&s.centre_id) {
            c.signed = Some(target_point);
            c.signed_here = true;
            c.head = Some(target_point);
            c.checked = Some(Checked { snapshot: s.clone(), hash, leaves, centre_sig: Some(centre_sig.clone()), own_sig: Some(own.clone()) });
            c.notices = notices;
            c.settled = settled;
            c.objections = objections;
        }
        *self = next;
        Ok(self.write(WitnessSignature { witness_id, signature: Blob(own) }.encode()?))
    }

    /// 10.5, "Catching up": "A witness that was away MAY take, as the last of its history for
    /// a centre, a snapshot that a quorum of its own roster signed under the manifest it
    /// holds." And 10.6, "Starting late": a witness that has not started the centre under its
    /// manifest starts it so.
    fn catch_up(&mut self, req: &WitnessRequest, now: u64) -> Result<Write<Vec<u8>>, Refusal> {
        let target = req.snapshots.last().ok_or(Refused::Malformed("no snapshot"))?;
        let s = &target.snapshot;
        // A party the manifest held does not name is no witness of its roster, and takes no
        // history on that roster's word.
        if self.witness_id().is_none() {
            return Err(Refused::NotAWitness.into());
        }
        // "The centre MUST be one its manifest names as active." A quorum signs only for an
        // active centre (rule 1), and the snapshot is taken on a quorum's
        // signatures.
        let Some(centre) = self.manifest.centre(s.centre_id).filter(|c| c.status == 1) else {
            return Err(Refused::CentreNotActive.into());
        };
        let c = self.centres.get(&s.centre_id).ok_or(Refused::CentreNotActive)?;
        // 10.5, "A witness shown two histories": "Nothing a centre sends starts it again."
        // UNSAID: which refusal a stopped witness gives to a catch-up it has no word for.
        // The stop is said first, as the model says it: no word of the operator's undoes it.
        if c.stopped.is_some() {
            return Err(Refused::Stopped.into());
        }
        // "A witness MUST catch up only at its operator's word: one catch-up, for one centre,
        // for each word. No message gives the word. A catch-up that is refused spends none,
        // and a new manifest ends none." It is asked before the witnesses' signatures are
        // counted: "Anyone who holds a witnessed snapshot can offer one."
        if !c.catch_up {
            return Err(Refused::CatchUpOff.into());
        }
        // "A witness MAY also apply rule 2, and MAY refuse a snapshot dated more than 300
        // seconds ahead of its clock." It does both.
        self.names_newer(s)?;
        self.names_other(s)?;
        if s.time > now.saturating_add(SKEW) {
            return Err(Refused::StepAhead.into());
        }
        // "A snapshot that a quorum of its own roster signed under the manifest it holds."
        // 12.11: a centre sends "the witness signatures it holds on it that were made under
        // the manifest the witness holds". The witness's own is one of its roster's.
        if !Self::witnessed(target, &self.manifest) {
            return Err(Refused::Quorum.into());
        }
        // "The snapshot MUST be numbered above the last one the witness signed, and above
        // where the roster before stopped, and MUST descend from the later of the two: the
        // snapshots between show that, and their leaves are not needed." `head` is the later
        // of the two. "One whose own last snapshot is the newest the roster has signed starts
        // at the centre's next." "A witness with no history
        // for the centre may catch up as any other does": every history descends from its
        // start, and nothing between is asked.
        //
        // 10.5: "A catch-up or a start that brings a second history is refused, and the witness
        // does not stop on it: it signs nothing off the history it holds either way."
        if let Some(head) = c.head {
            // A snapshot the witness already holds is not taken again.
            if s.seq <= head.seq || Self::joined(req, Some(head)).is_none() {
                return Err(Refused::Descent.into());
            }
        }
        // "The centre's signature on it MUST verify, and its leaves MUST pass rule 9 and the
        // bound."
        let centre_sig = target.signature.as_ref().ok_or(Refused::CentreSignature)?;
        if !S::verify(&centre.key.0, &s.signed_message(), &centre_sig.0) {
            return Err(Refused::CentreSignature.into());
        }
        let leaves = target.leaves.clone().ok_or(Refused::Leaves)?;
        if !rule_9(s, &leaves) {
            return Err(Refused::Leaves.into());
        }
        if !bounded(&leaves) {
            return Err(Refused::Announced.into());
        }
        let hash = s.hash();
        let mut next = self.clone();
        if let Some(c) = next.centres.get_mut(&s.centre_id) {
            c.head = Some(Point { seq: s.seq, hash });
            // "The witness has not checked what happened in between. It has signed nothing of
            // what it now holds: it serves nothing for that centre until it signs, and it
            // counts from that signature." It "keeps only what the snapshot it lands on
            // settles", and an objection only to what that registry shows (10.7).
            c.land(Checked { snapshot: s.clone(), hash, leaves, centre_sig: Some(centre_sig.0.clone()), own_sig: None });
            // 10.5: a last call that a quorum of its roster signed settles the announcement
            // for a witness that is shown it "by catching up to it".
            if let Some(k) = &c.checked {
                settle(s, &k.leaves, &k.leaves, &mut c.settled, &mut c.objections);
            }
            // "A witness that has not started the centre under its manifest starts it by
            // catching up (10.6). What it signs from then on descends from that snapshot."
            c.started = true;
            // The operator's word was for this catch-up.
            c.catch_up = false;
        }
        *self = next;
        Ok(self.write(Vec::new()))
    }
}
