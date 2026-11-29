//! What a witness holds, and its encoding.
//!
//! `Witness` is everything a witness keeps between two requests: the manifest it holds and the
//! one before, and for each centre its history, the registry it compares with, what it counts,
//! what a last call has settled for it, the objection it holds for each site, its operator's
//! word that it may catch up, and the seals it has made. `to_bytes`
//! writes all of it and `from_bytes` reads it back and checks it. The encoding is this crate's
//! own and is not part of the specification.
//!
//! The signing key is not here. The caller hands it to each operation that signs.
//!
//! 10.11: "A witness that forgets what it signed, after a restart or a restore, signs a second
//! history." So nothing a decision rests on lives outside these bytes: not the last snapshot
//! signed, not the head a seal bound the witness to, not the time a count began.

use std::collections::BTreeMap;
use std::marker::PhantomData;

use minicrypt_core::layer5::{registry, Leaves, Manifest, ManifestCentre, SealNotice, SiteEntry, Snapshot, Withdrawal, WitnessSeal};
use minicrypt_core::prim::{cat, h};
use minicrypt_core::structs::Wire;
use minicrypt_core::wire::{Bytes, Reader, Writer, SIG1_LEN};

use crate::scheme::Scheme;
use crate::{Refused, ANNOUNCED};

const MAGIC: &[u8; 4] = b"MCWS";
/// The version of the stored format. A state of another version is refused, never guessed at.
const VERSION: u8 = 2;
const CHECK_LABEL: &[u8] = b"minicrypt witness state";
const CHECK_LEN: usize = 32;

/// A snapshot by its number and its hash: where a history stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Point {
    pub seq: u64,
    pub hash: [u8; 64],
}

/// A manifest, with its bytes and its hash.
#[derive(Clone)]
pub(crate) struct Held {
    pub bytes: Vec<u8>,
    pub m: Manifest,
    pub hash: [u8; 64],
}

impl Held {
    pub fn read(bytes: &[u8]) -> Result<Held, minicrypt_core::Error> {
        let m = Manifest::decode(bytes)?;
        Ok(Held { bytes: bytes.to_vec(), m, hash: h(bytes) })
    }
    pub fn centre(&self, centre_id: u16) -> Option<&ManifestCentre> {
        self.m.centres.iter().find(|c| c.centre_id == centre_id)
    }
    /// The `witness_id` this manifest gives a key.
    pub fn witness_of(&self, key: &[u8; 64]) -> Option<u16> {
        self.m.witnesses.iter().find(|w| &w.key.0 == key).map(|w| w.witness_id)
    }
    pub fn witness_key(&self, witness_id: u16) -> Option<&[u8; 64]> {
        self.m.witnesses.iter().find(|w| w.witness_id == witness_id).map(|w| &w.key.0)
    }
    /// 10.6: `2q - n`, the number of witnesses any two quorums of this roster share.
    pub fn shared(&self) -> usize {
        (2 * usize::from(self.m.quorum)).saturating_sub(self.m.witnesses.len())
    }
}

/// An announcement, by the site it is for: the site, the announced key and its date (10.5).
pub(crate) type Named = ([u8; 16], [u8; 32], u64);

/// The snapshot a witness compares identity keys with (10.5): the last of its history, with
/// every leaf. It is served only with a signature of the witness's own.
#[derive(Clone)]
pub(crate) struct Checked {
    pub snapshot: Snapshot,
    pub hash: [u8; 64],
    pub leaves: Leaves,
    /// The centre's signature, where the witness has checked it. 10.6: a witness that is moved
    /// to the base "does not check the centre's signature on it".
    pub centre_sig: Option<Vec<u8>>,
    /// The witness's own signature on it, made under the manifest it holds. 10.5: "A witness
    /// serves a registry only over its own signature under the manifest it holds".
    pub own_sig: Option<Vec<u8>>,
}

impl Checked {
    pub fn point(&self) -> Point {
        Point { seq: self.snapshot.seq, hash: self.hash }
    }
}

/// 10.5, "A witness shown two histories": two snapshots, both signed by the centre, that
/// cannot both be its history.
#[derive(Clone)]
pub(crate) struct Evidence {
    pub held: Snapshot,
    pub held_sig: Vec<u8>,
    pub shown: Snapshot,
    pub shown_sig: Vec<u8>,
}

/// What a witness holds for one centre.
#[derive(Clone, Default)]
pub(crate) struct Centre {
    /// 10.6: whether the witness has started this centre under the manifest it holds.
    pub started: bool,
    /// 10.5: the witness signs nothing more for this centre, "under the manifest it holds or
    /// any later one", and why. Nothing clears this.
    pub stopped: Option<Evidence>,
    /// The last snapshot the witness signed.
    pub signed: Option<Point>,
    /// 10.6, "Started more than once": whether the witness has signed for this centre under
    /// the manifest it holds.
    pub signed_here: bool,
    /// The head the witness is bound to follow: the last snapshot it signed, or one it caught
    /// up to, or the newest head the roster before sealed, whichever is latest. It is where
    /// the witness stops when it seals (10.6).
    pub head: Option<Point>,
    pub checked: Option<Checked>,
    /// What the witness counts (10.5, "What a witness serves, it counts"): where it holds a
    /// signature of its own on the snapshot in `checked`, under the manifest it holds, the
    /// announcements that registry shows, one for a site, in ascending order of `site_id`,
    /// each with the time of its first such signature on a snapshot that showed it. Where it
    /// holds no such signature, nothing.
    pub notices: Vec<SealNotice>,
    /// 10.5, "The last call": the announcements that are settled for the witness, in ascending
    /// order. Each is one the registry held shows.
    pub settled: Vec<Named>,
    /// The objections the witness holds for this centre, whole, in ascending order of their
    /// bytes. 10.7: each is to an announcement that the registry held shows, under the key
    /// that signed it. So there is at most one for a site.
    pub objections: Vec<Withdrawal>,
    /// 10.5: "A witness MUST catch up only at its operator's word: one catch-up, for one
    /// centre, for each word." Whether the operator has said that the witness may catch up
    /// for this centre. One catch-up that is taken spends it.
    pub catch_up: bool,
}

/// A witness. See the crate's own documentation.
#[derive(Clone)]
pub struct Witness<S: Scheme> {
    /// This witness's public key.
    pub(crate) key: [u8; 64],
    pub(crate) manifest: Held,
    /// 10.6: "Otherwise it MUST hold the manifest before".
    pub(crate) before: Option<Held>,
    /// One for each centre the manifest held names.
    pub(crate) centres: BTreeMap<u16, Centre>,
    /// 10.6: the seals this witness made when it took the manifest it holds, by centre. Each
    /// is addressed to that manifest.
    pub(crate) seals: BTreeMap<u16, Vec<u8>>,
    pub(crate) scheme: PhantomData<S>,
}

/// One centre as a witness holds it, for tests and for the operator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CentreView {
    pub started: bool,
    pub stopped: bool,
    pub signed: Option<Point>,
    /// Whether it has signed for the centre under the manifest it holds.
    pub signed_here: bool,
    pub head: Option<Point>,
    pub checked: Option<Point>,
    /// Whether the witness has checked the centre's signature on the snapshot it holds.
    pub centre_signature: bool,
    /// Whether it holds a signature of its own on that snapshot, under the manifest it holds.
    /// Only then does it serve the snapshot, and count.
    pub own_signature: bool,
    /// `(site_id, pending, pending_from, since)` for each announcement it counts.
    pub notices: Vec<([u8; 16], [u8; 32], u64, u64)>,
    /// `(site_id, pending, pending_from)` for each announcement that is settled for it.
    pub settled: Vec<([u8; 16], [u8; 32], u64)>,
    pub objections: usize,
    /// Whether its operator has said that it may catch up for this centre.
    pub catch_up: bool,
}

/// An announcement: a key and a date (10.5). `None` where the entry shows none: "An entry
/// whose announced key is zero announces nothing, whatever its date."
pub(crate) fn announced(e: &SiteEntry) -> Option<([u8; 32], u64)> {
    if e.pending.is_zero() {
        None
    } else {
        Some((e.pending.0, e.pending_from))
    }
}

/// The sites of a registry, in order, each with its entry.
pub(crate) fn sites(leaves: &Leaves) -> impl Iterator<Item = ([u8; 16], SiteEntry)> + '_ {
    leaves.0.iter().filter(|l| l.registry == registry::SITES).filter_map(|l| SiteEntry::decode(&l.value.0).ok().map(|e| (l.key.0, e)))
}

/// A site's entry in a registry.
pub(crate) fn entry(leaves: &Leaves, site_id: &[u8; 16]) -> Option<SiteEntry> {
    let at = leaves.0.binary_search_by(|l| (l.registry, l.key.0).cmp(&(registry::SITES, *site_id))).ok()?;
    SiteEntry::decode(&leaves.0.get(at)?.value.0).ok()
}

/// Rule 9 of 10.5, for the half a decoder does not apply: the leaves are as many as the
/// snapshot says, and make its root. That they are sorted and in their layout is checked when
/// they are decoded (12.11: "A decoder refuses a `Leaves` that breaks any of this").
pub(crate) fn rule_9(snapshot: &Snapshot, leaves: &Leaves) -> bool {
    u32::try_from(leaves.0.len()).is_ok_and(|n| n == snapshot.n) && leaves.root().is_ok_and(|root| root == snapshot.root.0)
}

/// Every announcement a registry shows, each counted from `since`, but for those in `known`,
/// which keep the time they have (10.5: "It stops counting when a registry it takes no longer
/// shows that announcement").
pub(crate) fn counted(leaves: &Leaves, known: &[SealNotice], since: u64) -> Vec<SealNotice> {
    let mut out = Vec::new();
    for (site_id, e) in sites(leaves) {
        if let Some((pending, pending_from)) = announced(&e) {
            let kept = known.iter().find(|n| n.site_id.0 == site_id && n.pending.0 == pending && n.pending_from == pending_from);
            out.push(SealNotice { site_id: Bytes(site_id), pending: Bytes(pending), pending_from, since: kept.map_or(since, |n| n.since) });
        }
    }
    out
}

/// 10.5, "A bound": "A witness refuses a snapshot whose registry shows more than 32,767
/// announcements".
pub(crate) fn bounded(leaves: &Leaves) -> bool {
    sites(leaves).filter(|(_, e)| announced(e).is_some()).nth(ANNOUNCED).is_none()
}

/// Whether a registry shows the announcement an objection names, under the key that signed
/// the objection (10.7).
pub(crate) fn shows(leaves: &Leaves, o: &Withdrawal) -> bool {
    entry(leaves, &o.site_id.0).is_some_and(|e| e.identity_hash.0 == o.identity_hash() && announced(&e) == Some((o.pending.0, o.pending_from)))
}

/// Rule 13 of 10.5, for one objection: whether a registry "shows an announcement to which the
/// witness holds the owner's objection, or shows the announced key in place of the key that
/// objected".
pub(crate) fn stands(leaves: &Leaves, o: &Withdrawal) -> bool {
    shows(leaves, o) || entry(leaves, &o.site_id.0).is_some_and(|e| e.identity_hash.0 == o.pending.0)
}

/// Whether a registry shows an announcement for its site, "with that key and that date".
pub(crate) fn still(leaves: &Leaves, named: &Named) -> bool {
    entry(leaves, &named.0).is_some_and(|e| announced(&e) == Some((named.1, named.2)))
}

/// 10.5, "The last call": the announcements a snapshot shows past their date. "A snapshot that
/// is dated later than an announcement's date, and still shows the announcement, is its last
/// call."
pub(crate) fn called(snapshot: &Snapshot, leaves: &Leaves) -> Vec<Named> {
    sites(leaves).filter_map(|(site_id, e)| announced(&e).filter(|a| snapshot.time > a.1).map(|a| (site_id, a.0, a.1))).collect()
}

/// What a last call that a quorum signed does for a witness that is shown it (10.5 and 10.6):
/// it "settles the announcement", where "the registry the witness then holds", `held`, "must
/// still show the announcement", and "that witness drops every objection it holds to that key
/// for that site, under whatever date".
pub(crate) fn settle(call: &Snapshot, call_leaves: &Leaves, held: &Leaves, settled: &mut Vec<Named>, objections: &mut Vec<Withdrawal>) {
    for named in called(call, call_leaves) {
        if !still(held, &named) {
            continue;
        }
        if !settled.contains(&named) {
            settled.push(named);
        }
        objections.retain(|o| (o.site_id.0, o.pending.0) != (named.0, named.1));
    }
    settled.sort_unstable();
}

impl Centre {
    /// Files an objection. 10.7: "A witness holds an objection as the owner signed it". An
    /// objection is its signed part, and the witness holds one for a site: the registry it
    /// holds shows one announcement there, under one key. "Given the same objection again
    /// under another signature, it keeps the later."
    pub fn file(&mut self, w: &Withdrawal) {
        let signed = w.before_signature();
        self.objections.retain(|o| o.before_signature() != signed);
        self.objections.push(w.clone());
        self.objections.sort_by_cached_key(Wire::to_bytes_unchecked);
    }
}

impl Centre {
    /// 10.6: what a witness that "is moved forward at a start", or that "catches up", keeps.
    /// It "keeps no count for that centre. It keeps an objection only if the registry of the
    /// base shows the announcement." It "keeps only what the snapshot it lands on settles"
    /// (10.5), which the caller adds. The snapshot is one it has not signed.
    pub fn land(&mut self, checked: Checked) {
        self.notices.clear();
        self.settled.clear();
        self.objections.retain(|o| shows(&checked.leaves, o));
        self.checked = Some(checked);
    }
}

fn put_point(w: &mut Writer, p: &Option<Point>) {
    w.u8(u8::from(p.is_some()));
    if let Some(p) = p {
        w.u64(p.seq);
        w.put(p.hash);
    }
}

fn put_sig(w: &mut Writer, s: &Option<Vec<u8>>) {
    w.u8(u8::from(s.is_some()));
    if let Some(s) = s {
        w.put(s);
    }
}

fn flag(r: &mut Reader) -> Result<bool, Refused> {
    match r.u8()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Refused::Stored("a flag is 0 or 1")),
    }
}

fn point(r: &mut Reader) -> Result<Option<Point>, Refused> {
    Ok(if flag(r)? { Some(Point { seq: r.u64()?, hash: r.arr()?.0 }) } else { None })
}

fn sig(r: &mut Reader) -> Result<Option<Vec<u8>>, Refused> {
    Ok(if flag(r)? { Some(r.take(SIG1_LEN)?.to_vec()) } else { None })
}

fn check_of(body: &[u8]) -> [u8; 64] {
    h(&cat(&[CHECK_LABEL, body]))
}

impl<S: Scheme> Witness<S> {
    /// This witness's public key.
    pub fn key(&self) -> [u8; 64] {
        self.key
    }

    /// The number and the hash of the manifest held.
    pub fn manifest(&self) -> (u32, [u8; 64]) {
        (self.manifest.m.version, self.manifest.hash)
    }

    /// The `witness_id` the manifest held gives this witness. 10.5: a witness signs "only
    /// while that manifest names its key".
    pub fn witness_id(&self) -> Option<u16> {
        self.manifest.witness_of(&self.key)
    }

    /// The centres the manifest held names.
    pub fn centre_ids(&self) -> Vec<u16> {
        self.centres.keys().copied().collect()
    }

    /// What the witness holds for one centre.
    pub fn centre(&self, centre_id: u16) -> Option<CentreView> {
        let c = self.centres.get(&centre_id)?;
        Some(CentreView {
            started: c.started,
            stopped: c.stopped.is_some(),
            signed: c.signed,
            signed_here: c.signed_here,
            head: c.head,
            checked: c.checked.as_ref().map(Checked::point),
            centre_signature: c.checked.as_ref().is_some_and(|k| k.centre_sig.is_some()),
            own_signature: c.checked.as_ref().is_some_and(|k| k.own_sig.is_some()),
            notices: c.notices.iter().map(|n| (n.site_id.0, n.pending.0, n.pending_from, n.since)).collect(),
            settled: c.settled.clone(),
            objections: c.objections.len(),
            catch_up: c.catch_up,
        })
    }

    /// 10.5: the two snapshots that stopped the witness for a centre, each with the centre's
    /// signature, as two `ShownSnapshot`s would carry them: the one held, then the one shown.
    pub fn evidence(&self, centre_id: u16) -> Option<[(Vec<u8>, Vec<u8>); 2]> {
        let e = self.centres.get(&centre_id)?.stopped.as_ref()?;
        Some([(e.held.to_bytes_unchecked(), e.held_sig.clone()), (e.shown.to_bytes_unchecked(), e.shown_sig.clone())])
    }

    /// The whole state. The caller stores it durably before it answers.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.put(MAGIC);
        w.u8(VERSION);
        w.u8(S::TAG);
        w.put(self.key);
        w.bytes32(&self.manifest.bytes);
        w.u8(u8::from(self.before.is_some()));
        if let Some(b) = &self.before {
            w.bytes32(&b.bytes);
        }
        w.u16(self.centres.len() as u16);
        for (id, c) in &self.centres {
            w.u16(*id);
            w.u8(u8::from(c.started));
            w.u8(u8::from(c.stopped.is_some()));
            if let Some(e) = &c.stopped {
                e.held.write(&mut w);
                w.put(&e.held_sig);
                e.shown.write(&mut w);
                w.put(&e.shown_sig);
            }
            put_point(&mut w, &c.signed);
            put_point(&mut w, &c.head);
            w.u8(u8::from(c.signed_here));
            w.u8(u8::from(c.checked.is_some()));
            if let Some(k) = &c.checked {
                k.snapshot.write(&mut w);
                k.leaves.write(&mut w);
                put_sig(&mut w, &k.centre_sig);
                put_sig(&mut w, &k.own_sig);
            }
            w.u8(u8::from(c.catch_up));
            w.u32(c.notices.len() as u32);
            for n in &c.notices {
                w.put(n.site_id);
                w.put(n.pending);
                w.u64(n.pending_from);
                w.u64(n.since);
            }
            w.u32(c.settled.len() as u32);
            for (site_id, pending, pending_from) in &c.settled {
                w.put(site_id);
                w.put(pending);
                w.u64(*pending_from);
            }
            w.u32(c.objections.len() as u32);
            for o in &c.objections {
                o.write(&mut w);
            }
        }
        w.u16(self.seals.len() as u16);
        for (id, seal) in &self.seals {
            w.u16(*id);
            w.bytes32(seal);
        }
        let check = check_of(&w.0);
        w.put(check.get(..CHECK_LEN).unwrap_or_default());
        w.0
    }

    /// Reads a stored state back, and checks it: its version, its scheme, its checksum, every
    /// structure in it by the rules of section 12, and that the parts hold together. A state
    /// that fails any of these is refused whole. A witness that started from half a state
    /// would sign what it had refused.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Refused> {
        // Whatever a reader of section 12 says of a structure in it, the fault is the state's.
        Self::parse(bytes).map_err(|e| match e {
            Refused::Stored(_) => e,
            _ => Refused::Stored("a structure does not decode"),
        })
    }

    fn parse(bytes: &[u8]) -> Result<Self, Refused> {
        let Some((body, check)) = bytes.len().checked_sub(CHECK_LEN).and_then(|at| bytes.split_at_checked(at)) else {
            return Err(Refused::Stored("too short"));
        };
        let mut r = Reader::new(body);
        if r.take(MAGIC.len()).ok() != Some(MAGIC.as_slice()) {
            return Err(Refused::Stored("not a witness's state"));
        }
        if r.u8()? != VERSION {
            return Err(Refused::Stored("a version this program does not read"));
        }
        if r.u8()? != S::TAG {
            return Err(Refused::Stored("made under another signature scheme"));
        }
        if check_of(body).get(..CHECK_LEN) != Some(check) {
            return Err(Refused::Stored("the checksum does not match"));
        }
        let key: [u8; 64] = r.arr()?.0;
        let manifest = Held::read(&r.bytes32(u32::MAX as usize)?.0)?;
        let before = if flag(&mut r)? { Some(Held::read(&r.bytes32(u32::MAX as usize)?.0)?) } else { None };
        if let Some(b) = &before {
            if b.m.version.checked_add(1) != Some(manifest.m.version) || manifest.m.prev.0 != b.hash {
                return Err(Refused::Stored("the manifest before is not the one before"));
            }
        }
        let mut centres = BTreeMap::new();
        for _ in 0..r.u16()? {
            let id = r.u16()?;
            let started = flag(&mut r)?;
            let stopped = if flag(&mut r)? {
                let held = Snapshot::read(&mut r)?;
                let held_sig = r.take(SIG1_LEN)?.to_vec();
                let shown = Snapshot::read(&mut r)?;
                Some(Evidence { held, held_sig, shown, shown_sig: r.take(SIG1_LEN)?.to_vec() })
            } else {
                None
            };
            let signed = point(&mut r)?;
            let head = point(&mut r)?;
            let signed_here = flag(&mut r)?;
            let checked = if flag(&mut r)? {
                let snapshot = Snapshot::read(&mut r)?;
                let leaves = Leaves::read(&mut r)?;
                if snapshot.centre_id != id || !rule_9(&snapshot, &leaves) {
                    return Err(Refused::Stored("a registry is not its snapshot's"));
                }
                let hash = snapshot.hash();
                Some(Checked { snapshot, hash, leaves, centre_sig: sig(&mut r)?, own_sig: sig(&mut r)? })
            } else {
                None
            };
            let catch_up = flag(&mut r)?;
            let mut notices = Vec::new();
            for _ in 0..r.u32()? {
                notices.push(SealNotice { site_id: r.arr()?, pending: r.arr()?, pending_from: r.u64()?, since: r.u64()? });
            }
            let mut settled: Vec<Named> = Vec::new();
            for _ in 0..r.u32()? {
                settled.push((r.arr()?.0, r.arr()?.0, r.u64()?));
            }
            let mut objections = Vec::new();
            for _ in 0..r.u32()? {
                objections.push(Withdrawal::read(&mut r)?);
            }
            let c = Centre { started, stopped, signed, signed_here, head, checked, notices, settled, objections, catch_up };
            Self::holds_together(&c)?;
            if centres.insert(id, c).is_some() {
                return Err(Refused::Stored("a centre twice"));
            }
        }
        if !centres.keys().copied().eq(manifest.m.centres.iter().map(|c| c.centre_id)) {
            return Err(Refused::Stored("the centres are not the manifest's"));
        }
        let mut seals = BTreeMap::new();
        for _ in 0..r.u16()? {
            let id = r.u16()?;
            let seal = r.bytes32(u32::MAX as usize)?.0;
            if WitnessSeal::decode(&seal)?.centre_id != id || seals.insert(id, seal).is_some() {
                return Err(Refused::Stored("a seal is not its centre's"));
            }
        }
        r.end()?;
        let w = Witness { key, manifest, before, centres, seals, scheme: PhantomData };
        // One state has one encoding. What does not read back as it was written was not
        // written by this program.
        if w.to_bytes() != bytes {
            return Err(Refused::Stored("not in the stored form"));
        }
        Ok(w)
    }

    /// What every operation leaves true of a centre's state.
    fn holds_together(c: &Centre) -> Result<(), Refused> {
        match (c.signed, c.head) {
            (Some(s), Some(h)) if s.seq < h.seq || s == h => {}
            (None, _) => {}
            _ => return Err(Refused::Stored("the last snapshot signed is past the head")),
        }
        if c.signed_here && c.signed.is_none() {
            return Err(Refused::Stored("signed under this manifest, and nothing signed"));
        }
        // 10.5: a signature of its own on the snapshot held was made under the manifest held,
        // and that snapshot is then the last it signed.
        let own = c.checked.as_ref().filter(|k| k.own_sig.is_some());
        if own.is_some_and(|k| !c.signed_here || c.signed != Some(k.point()) || k.centre_sig.is_none()) {
            return Err(Refused::Stored("a signature of its own on a snapshot it has not signed under this manifest"));
        }
        // "What a witness serves, it counts": exactly the announcements of a registry it holds
        // its own signature on, and nothing of any other.
        let shown = own.map(|k| counted(&k.leaves, &c.notices, 0)).unwrap_or_default();
        if shown != c.notices {
            return Err(Refused::Stored("the notices are not those of a registry it serves"));
        }
        // "An announcement stays settled while each registry the witness takes shows it".
        let mut settled = c.settled.clone();
        settled.sort_unstable();
        settled.dedup();
        if settled != c.settled || !c.settled.iter().all(|n| c.checked.as_ref().is_some_and(|k| still(&k.leaves, n))) {
            return Err(Refused::Stored("a last call for nothing the registry shows"));
        }
        let mut sorted = c.objections.clone();
        sorted.sort_by_cached_key(Wire::to_bytes_unchecked);
        sorted.dedup();
        if sorted != c.objections {
            return Err(Refused::Stored("the objections are not in order"));
        }
        // 10.7: a witness holds an objection only to what its registry shows.
        if !c.objections.iter().all(|o| c.checked.as_ref().is_some_and(|k| shows(&k.leaves, o))) {
            return Err(Refused::Stored("an objection to nothing the registry shows"));
        }
        // So it holds one for a site. And it holds none to an announcement that is settled
        // for it: it "takes no objection to that announcement" (10.5).
        if c.objections.windows(2).any(|pair| matches!(pair, [a, b] if a.site_id == b.site_id)) {
            return Err(Refused::Stored("two objections for one site"));
        }
        if c.objections.iter().any(|o| c.settled.contains(&(o.site_id.0, o.pending.0, o.pending_from))) {
            return Err(Refused::Stored("an objection to an announcement that is settled"));
        }
        Ok(())
    }

    pub(crate) fn write<T>(&self, out: T) -> crate::Write<T> {
        crate::Write { state: self.to_bytes(), out }
    }
}
