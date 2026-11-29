//! Section 10.6: starting a centre under a new manifest, from the seals of the roster before.
//!
//! A `WitnessStart` (12.11) "hands a witness of a new roster what it needs to start a centre:
//! the seals of the roster before, and the snapshots they name".

use std::collections::BTreeMap;

use minicrypt_core::layer5::{ShownSnapshot, WitnessSeal, WitnessStart};
use minicrypt_core::structs::Wire;
use minicrypt_core::wire::Blob;

use crate::scheme::Scheme;
use crate::state::{bounded, rule_9, settle, Checked, Held, Point, Witness};
use crate::{Refusal, Refused, Write};

/// 10.6: "A head numbered zero has a hash of zero bytes, and is the start of every history."
const ZERO: Point = Point { seq: 0, hash: [0; 64] };

/// The snapshots a `WitnessStart` gives, by number and hash.
type Given<'a> = BTreeMap<(u64, [u8; 64]), &'a ShownSnapshot>;

/// A history: for each number, the hash of the snapshot there, and the snapshot where it was
/// given.
type History<'a> = BTreeMap<u64, ([u8; 64], Option<&'a ShownSnapshot>)>;

/// The history of `top`, as far as it can be seen: each snapshot by the hash the one after it
/// gives as its parent, for as long as they are given.
fn history<'a>(given: &Given<'a>, top: Point) -> History<'a> {
    let mut out = History::new();
    let (mut seq, mut hash) = (top.seq, top.hash);
    while seq > 0 {
        let shown = given.get(&(seq, hash)).copied();
        out.insert(seq, (hash, shown));
        let Some(s) = shown else { break };
        hash = s.snapshot.prev.0;
        seq -= 1;
    }
    out
}

/// Whether a snapshot is seen to lie on a history: it is the top of it or an ancestor.
fn on(history: &History, p: Point) -> bool {
    p.seq == 0 || history.get(&p.seq).is_some_and(|(hash, _)| *hash == p.hash)
}

/// "Where the witness stopped."
fn head_of(seal: &WitnessSeal) -> Point {
    Point { seq: seal.seq, hash: seal.head.0 }
}

/// "What it checked."
fn checked_of(seal: &WitnessSeal) -> Point {
    Point { seq: seal.more.checked_seq, hash: seal.more.checked_hash.0 }
}

/// A snapshot as it is shown, by its number and its hash.
fn point_of(shown: &ShownSnapshot) -> Point {
    Point { seq: shown.snapshot.seq, hash: shown.snapshot.hash() }
}

/// The head a roster goes on from, with its history and the seals that count.
struct Found<'a> {
    head: Point,
    history: History<'a>,
    counted: Vec<&'a WitnessSeal>,
}

impl<S: Scheme> Witness<S> {
    /// The seals of a `WitnessStart` that were given: each reads as a `WitnessSeal`, names this
    /// centre, and is signed by a witness of the roster before, to the manifest held.
    ///
    /// 10.6: "A seal that cannot be read, has no second part, or has a list that is not empty
    /// MUST be treated as a seal that was not given. It is not counted, and it stops nobody."
    fn given_seals(&self, msg: &WitnessStart, before: &Held) -> Vec<WitnessSeal> {
        let mut seals: Vec<WitnessSeal> = Vec::new();
        let mut twice: Vec<u16> = Vec::new();
        for blob in &msg.seals {
            // 12.11: "The witness decodes each as a `WitnessSeal`, and sets aside one that
            // fails."
            let Ok(seal) = WitnessSeal::decode(&blob.0) else { continue };
            if seal.centre_id != msg.centre_id {
                continue;
            }
            // 10.6: "addressed to the manifest it holds, from a quorum of the roster before".
            let Some(key) = before.witness_key(seal.witness_id) else { continue };
            if !S::verify(key, &seal.signed_message(&self.manifest.hash), &seal.signature.0) {
                continue;
            }
            // UNSAID: 12.1 leaves "whoever acts on the structure" to check the fields the
            // text says are zero together. A seal with a number and no hash, or a hash and no
            // number, names no snapshot. It is set aside.
            if (seal.seq == 0) != seal.head.is_zero() || (seal.more.checked_seq == 0) != seal.more.checked_hash.is_zero() {
                continue;
            }
            // 10.6: "The two lists of that part are empty." A seal says where its witness
            // stopped and what it checked, and no more: "no objections or counts" come over.
            if !seal.more.notices.is_empty() || !seal.more.objections.is_empty() {
                continue;
            }
            match seals.iter().find(|s| s.witness_id == seal.witness_id) {
                // The same seal given twice is one seal.
                Some(s) if (s.seq, &s.head, &s.more) == (seal.seq, &seal.head, &seal.more) => {}
                // 10.6: "A witness stops once: where two seals of one witness for one centre
                // remain and differ, neither is counted. The same seal given twice is one seal."
                Some(_) => twice.push(seal.witness_id),
                None => seals.push(seal),
            }
        }
        seals.retain(|s| !twice.contains(&s.witness_id));
        seals
    }

    /// 10.6, item 2: whether the centre signed a snapshot, "under the snapshot key of the
    /// manifest the witness holds or of the one before".
    fn centre_signed(shown: &ShownSnapshot, keys: &[&[u8; 64]]) -> bool {
        let message = shown.snapshot.signed_message();
        shown.signature.as_ref().is_some_and(|sig| keys.iter().any(|key| S::verify(key, &message, &sig.0)))
    }

    /// 10.6, item 2, for one of "the sealed heads and its own": whether "all of these hold".
    /// `own` is the witness's own head.
    fn found<'a>(candidate: Point, own: Point, seals: &'a [WitnessSeal], given: &Given<'a>, keys: &[&[u8; 64]], quorum: usize, d: usize) -> Option<Found<'a>> {
        let hist = history(given, candidate);
        // "The witness's own head, if it has one, is that head or an ancestor of it."
        if !on(&hist, own) {
            return None;
        }
        // "A quorum of the seals lie under it: the head each names, and the snapshot each
        // names as checked, are that head or ancestors of it. These are the counted seals."
        let counted: Vec<&WitnessSeal> = seals.iter().filter(|s| on(&hist, head_of(s)) && on(&hist, checked_of(s))).collect();
        if counted.len() < quorum {
            return None;
        }
        // "The centre signed it, under the snapshot key of the manifest the witness holds or of
        // the one before." It is shown to have. "The witness's own head needs neither: this was
        // asked when the witness took it." A witness that alone signed the newest snapshot has,
        // after two changes of the centre's key with nothing published between, no key that
        // verifies its own head and no seal but its own that names it.
        let shown = hist.get(&candidate.seq).and_then(|(_, shown)| *shown);
        let signed = candidate == own || shown.is_some_and(|s| Self::centre_signed(s, keys));
        if !signed {
            // "Failing that, `d` of the seals name it or a snapshot that descends from it." The
            // start of every history is nobody's to sign, and every seal names it or a snapshot
            // that descends from it.
            //
            // UNSAID: whether a seal names a snapshot here by its head alone, or by what it
            // checked as well. The head is where its witness stopped, and that is what is
            // counted.
            let stand_in = seals.iter().filter(|s| head_of(s).seq >= candidate.seq && on(&history(given, head_of(s)), candidate)).count();
            if stand_in < d {
                return None;
            }
        }
        Some(Found { head: candidate, history: hist, counted })
    }

    /// A `WitnessStart` (12.11): starts a centre under the manifest held (10.6).
    pub fn start(&mut self, message: &[u8]) -> Result<Write<()>, Refusal> {
        let msg = WitnessStart::decode(message)?;
        let id = msg.centre_id;
        // UNSAID: a `WitnessStart` handed to a key the manifest held does not name. 10.6 says
        // what a witness of a new roster does, and this is none. It starts nothing and keeps
        // nothing.
        if self.witness_id().is_none() {
            return Err(Refused::NotAWitness.into());
        }
        // 10.6: "A witness starts every centre its manifest names, a suspended one too."
        let (Some(c), Some(centre)) = (self.centres.get(&id), self.manifest.centre(id)) else {
            return Err(Refused::NoSuchCentre.into());
        };
        // 10.6: "Otherwise it MUST hold the manifest before, and it starts the centre only
        // when all of these hold".
        let Some(before) = self.before.as_ref() else {
            return Err(if c.started { Refused::AlreadyStarted } else { Refused::NoManifestBefore }.into());
        };
        // UNSAID: a `WitnessStart` for a centre that was started at once. "A witness starts a
        // centre at once ... if the manifest before did not name that centre, or if the
        // manifest before named no witnesses." No roster before stopped anywhere, and there
        // is nothing to hand over.
        let Some(centre_before) = before.centre(id).filter(|_| !before.m.witnesses.is_empty()) else {
            return Err(Refused::AlreadyStarted.into());
        };
        // 10.6, "Started more than once": "Once it has signed for the centre under its
        // manifest, a `WitnessStart` changes nothing."
        if c.signed_here {
            return Err(Refused::AlreadyStarted.into());
        }
        // "A quorum here is the quorum of the manifest before, and `d` is its `2q - n`."
        let (quorum, d) = (usize::from(before.m.quorum), before.shared());

        // 1. "It holds seals for that centre, addressed to the manifest it holds, from a
        // quorum of the roster before."
        let seals = self.given_seals(&msg, before);
        if d == 0 || seals.len() < quorum {
            return Err(Refused::Seals.into());
        }

        // 2. "It finds the head to go on from: the newest of the sealed heads and its own for
        // which all of these hold."
        //
        // UNSAID: which head is the witness's own when it is started again. It is the head it
        // has gone on from since the start before: "It moves on and never back".
        //
        // "The witness is given whatever snapshots it needs to see this." The snapshot it holds
        // itself is one it need not be given: it stands among the snapshots given, with the
        // centre's signature where the witness checked one.
        let held = c.checked.as_ref().map(|k| {
            let signature = k.centre_sig.clone().map(Blob);
            ShownSnapshot { snapshot: k.snapshot.clone(), flags: u8::from(signature.is_some()), signature, witness_signatures: Vec::new(), leaves: None }
        });
        let mut given: Given = msg.snapshots.iter().filter(|s| s.snapshot.centre_id == id).map(|s| ((s.snapshot.seq, s.snapshot.hash()), s)).collect();
        if let Some(k) = &held {
            given.entry((k.snapshot.seq, k.snapshot.hash())).or_insert(k);
        }
        let keys = [&centre.key.0, &centre_before.key.0];
        let own = c.head.unwrap_or(ZERO);
        let mut candidates: Vec<Point> = seals.iter().map(head_of).chain([own]).collect();
        candidates.sort_by_key(|a| std::cmp::Reverse((a.seq, a.hash)));
        candidates.dedup();
        let mut all = candidates.iter().filter_map(|p| Self::found(*p, own, &seals, &given, &keys, quorum, d));
        let Some(found) = all.next() else {
            return Err(Refused::History.into());
        };
        // "Where all of that holds for two heads under one number, the witness MAY go on from
        // either, or start nothing." It starts nothing.
        if all.next().is_some_and(|other| other.head.seq == found.head.seq) {
            return Err(Refused::History.into());
        }
        let Found { head, history: hist, counted } = found;

        // 3. "No seal that is left uncounted names a snapshot that the centre is shown to have
        // signed, under a number that belongs to another snapshot on the head's history. Two
        // snapshots under one number, both signed by the centre, are proof that it keeps two
        // histories (10.3), and nothing starts."
        //
        // The witness does not stop here. 10.5: "A catch-up or a start that brings a second
        // history is refused, and the witness does not stop on it".
        for seal in seals.iter().filter(|s| !counted.iter().any(|k| k.witness_id == s.witness_id)) {
            for p in [head_of(seal), checked_of(seal)] {
                let signed = given.get(&(p.seq, p.hash)).is_some_and(|s| Self::centre_signed(s, &keys));
                if signed && hist.get(&p.seq).is_some_and(|(hash, _)| *hash != p.hash) {
                    return Err(Refused::Forked.into());
                }
            }
        }

        // 10.6, "What a witness compares with": "The base is the newest snapshot on the head's
        // history that a quorum of the roster before stands behind. It is the newer of these
        // two". "The newest snapshot that a quorum of the counted seals name as checked, or
        // name a later one than."
        let by_seals = counted.iter().map(|s| s.more.checked_seq).filter(|seq| *seq > 0 && counted.iter().filter(|s| s.more.checked_seq >= *seq).count() >= quorum).max();
        // "The newest snapshot that carries the signatures of a quorum of the roster before,
        // made under the manifest before."
        let by_signatures = msg.snapshots.iter().filter(|x| x.snapshot.centre_id == id && on(&hist, point_of(x)) && Self::witnessed(x, before)).map(|x| x.snapshot.seq).max();
        // "A witness whose own last snapshot for the centre is the base, or newer, compares
        // identity keys with its own, as always." "Any other witness is moved to the base."
        // "If no snapshot has a quorum behind it, nobody is moved."
        let base = by_seals.max(by_signatures).filter(|seq| c.checked.as_ref().is_none_or(|k| *seq > k.snapshot.seq));
        let mut next = self.clone();
        let Some(n) = next.centres.get_mut(&id) else {
            return Err(Refused::NoSuchCentre.into());
        };
        if let Some(seq) = base {
            // "It takes that snapshot by its hash, on those witnesses' word, with its leaves,
            // which MUST pass rule 9 of 10.5 and the bound. It does not check the centre's
            // signature on it". "A witness that needs the base and is not handed it does not
            // start."
            let at = hist.get(&seq).map(|(hash, _)| Point { seq, hash: *hash }).ok_or(Refused::StartingRegistry)?;
            let shown = msg.snapshots.iter().find(|x| x.snapshot.centre_id == id && point_of(x) == at).ok_or(Refused::StartingRegistry)?;
            let leaves = shown.leaves.clone().filter(|l| rule_9(&shown.snapshot, l)).ok_or(Refused::StartingRegistry)?;
            if !bounded(&leaves) {
                return Err(Refused::Announced.into());
            }
            // "A witness that is moved has left a gap, as one that catches up has. It keeps no
            // count for that centre. It keeps an objection only if the registry of the base
            // shows the announcement." Nothing is settled for it by then: that ended when it
            // took the manifest.
            n.land(Checked { snapshot: shown.snapshot.clone(), hash: at.hash, leaves, centre_sig: None, own_sig: None });
        }
        // 10.6, "A last call is taken over": "A last call (10.5) that a quorum of the roster
        // before signed, under the manifest before, settles its announcement for a witness of
        // the new roster if both of these hold: The call is the witness's own last snapshot,
        // or an ancestor of it. The registry the witness holds still shows the announcement."
        // "That witness passes the change, and drops every objection it holds to that key for
        // that site (10.5)." "Nothing a witness settled by its own signature is taken over,
        // by a new witness or by itself." 12.11: such a call comes "with its leaves and with
        // the witness signatures made under the manifest before", "whether it is that
        // snapshot or an ancestor of it. A call that comes without its leaves, or with leaves
        // that do not make its root, settles nothing, and the start is not refused for it."
        if let Some(k) = &n.checked {
            let mine = history(&given, k.point());
            for x in msg.snapshots.iter().filter(|x| x.snapshot.centre_id == id) {
                let Some(leaves) = x.leaves.as_ref().filter(|l| rule_9(&x.snapshot, l)) else { continue };
                if on(&mine, point_of(x)) && Self::witnessed(x, before) {
                    settle(&x.snapshot, leaves, &k.leaves, &mut n.settled, &mut n.objections);
                }
            }
        }
        n.started = true;
        // "From then on, whatever the witness signs for that centre descends from the head it
        // found."
        n.head = Some(head).filter(|h| h.seq > 0);
        *self = next;
        Ok(self.write(()))
    }
}
