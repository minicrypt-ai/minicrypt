//! Layer 5, the online half: the site as a reader (10.3), its own record and online keys
//! (10.7, 10.8), and its own entry in each centre's registry (10.7).
//!
//! Everything here is checked by signatures the site verifies. Nothing here signs with the
//! identity key: `offline` does, on another machine.

use minicrypt_core::layer5::{self, registry, Manifest, ManifestMessage, OnlineKeyCert, PolicyMessage, PolicyTable, Proof, SignedRecord, SiteAnswer, SiteEntry, SiteRegistration, Snapshot, SnapshotMessage};
use minicrypt_core::pq;
use minicrypt_core::structs::Wire;
use minicrypt_core::wire::Blob;
use zeroize::Zeroizing;

use crate::assurance::{Breach, SitePolicy};
use crate::limits::{CERT_SPAN, SKEW, SNAPSHOT_AGE};
use crate::state::{Accepted, Config, Held, OnlineKey, Reading};
use crate::{Refused, Site, Step};

/// What taking a manifest, a table, a snapshot or a record did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Taken {
    /// It is now the one held.
    New,
    /// It is the one already held. A snapshot is held again under the manifest held, with
    /// whatever witness signatures came with it.
    Same,
    /// 10.3, 10.8: a second manifest, table or record under the number of the one held, validly
    /// signed. "The reader keeps what it holds and tells its owner."
    Twice,
    /// 10.3: with the snapshot held, proof that the centre keeps two histories. Both are kept
    /// with their signatures, and the centre is no longer used.
    Evidence,
}

/// What the site tells its operator (10.3, 10.7, 10.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alert {
    /// 10.3: two snapshots, both signed by the centre, prove two histories.
    TwoHistories { centre_id: u16 },
    /// 10.3: "governance has signed twice".
    ManifestSignedTwice { version: u32 },
    TableSignedTwice { version: u32 },
    /// 10.8: two records under one number, both signed by the identity key.
    RecordSignedTwice { version: u32 },
    /// 10.7: the site's entry at this centre names another identity key.
    OtherIdentity { centre_id: u16 },
    /// 10.7: the entry announces a new identity key, and the date it takes over.
    Announced { centre_id: u16, pending: [u8; 32], pending_from: u64 },
    /// The snapshot held proves that the centre's registry does not hold the site.
    Absent { centre_id: u16 },
    /// The entry is suspended (10.7).
    Suspended { centre_id: u16 },
    /// 10.3: "A site tells its operator of any centre from which it holds nothing in date".
    Unread { centre_id: u16 },
    /// 10.7: "the owner reads its entry at each witness". No reading that counts is held from
    /// this witness for this centre under the manifest held.
    WitnessUnread { centre_id: u16, witness_id: u16 },
    /// 10.7: the entry this witness serves for this centre announces a new identity key. The
    /// owner "objects to every announcement it finds".
    WitnessAnnounced { centre_id: u16, witness_id: u16, pending: [u8; 32], pending_from: u64 },
    /// 10.7: the entry this witness serves for this centre names another identity key.
    WitnessOtherIdentity { centre_id: u16, witness_id: u16 },
}

/// The site's entry at a centre, as proved under the snapshot held from it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryView {
    pub centre_id: u16,
    /// The number and the time of the snapshot.
    pub seq: u64,
    pub time: u64,
    /// 10.3: whether a quorum of the witnesses of the manifest held signed the snapshot.
    pub witnessed: bool,
    /// `None`: the proof shows that the site is absent.
    pub entry: Option<SiteEntry>,
}

/// What a witness serves for the site (10.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessView {
    /// The witness that was asked, and whose signature the snapshot carries.
    pub witness_id: u16,
    pub centre_id: u16,
    pub seq: u64,
    pub time: u64,
    pub entry: Option<SiteEntry>,
}

/// How many of `signatures` verify under `keys`, each named by its place.
///
/// 12.11: "A reader counts the signatures that verify, and needs `threshold` of them. One that
/// does not verify is not counted and refuses nothing." The decoder holds the entries to a
/// strictly ascending `key_index`, so no key is counted twice.
fn threshold_met(threshold: u8, keys: &[[u8; 64]], message: &[u8], signatures: &layer5::GovSignatures) -> bool {
    let good = signatures.0.iter().filter(|s| keys.get(usize::from(s.key_index)).is_some_and(|k| layer5::verify(k, message, &s.signature.0).is_ok())).count();
    threshold >= 1 && good >= usize::from(threshold)
}

fn gov_keys(m: &Manifest) -> Vec<[u8; 64]> {
    m.gov_keys.iter().map(|k| k.0).collect()
}

/// 10.4: reads a proof for `site_id` under a snapshot. `Some` is the 174 bytes of the entry,
/// `None` a proof that the key is absent.
fn prove(proof: &Proof, snapshot: &Snapshot, site_id: &[u8; 16]) -> Result<Option<Vec<u8>>, Refused> {
    let under = |leaf: &layer5::ProofLeaf| matches!(leaf.root(snapshot.n), Ok(root) if root == snapshot.root.0);
    match proof.leaves.as_slice() {
        // "A key that is present is proved by its leaf, with its position and its path to the
        // root."
        [one] => {
            if one.leaf.registry != registry::SITES || one.leaf.key.0 != *site_id || !under(one) {
                return Err(Refused::Proof);
            }
            Ok(Some(one.leaf.value.0.clone()))
        }
        // "A key that is absent is proved by the two leaves either side of where it would be,
        // each with its position and path. The two positions MUST be consecutive, and the key
        // MUST lie strictly between the two leaves."
        [a, b] => {
            let key = (registry::SITES, *site_id);
            let between = (a.leaf.registry, a.leaf.key.0) < key && key < (b.leaf.registry, b.leaf.key.0);
            if a.index.checked_add(1) != Some(b.index) || !between || !under(a) || !under(b) {
                return Err(Refused::Proof);
            }
            Ok(None)
        }
        _ => Err(Refused::Proof),
    }
}

fn entry_of(bytes: &[u8]) -> Result<Option<SiteEntry>, Refused> {
    if bytes.is_empty() {
        return Ok(None);
    }
    Ok(Some(SiteEntry::decode(bytes)?))
}

impl Site {
    fn manifest(&self) -> Result<Manifest, Refused> {
        Ok(Manifest::decode(self.reader.manifest.as_ref().ok_or(Refused::NoManifest)?)?)
    }

    fn table(&self) -> Result<Option<PolicyTable>, Refused> {
        self.reader.table.as_ref().map(|t| PolicyTable::decode(t)).transpose().map_err(Refused::from)
    }

    /// Sets what layers 2 to 4 take from the manifest held: who runs each centre (7.1), and
    /// the centres the site does not use.
    fn view_from_manifest(&mut self, m: &Manifest) {
        self.view.operators = m.centres.iter().map(|c| (c.centre_id, c.operator_id)).collect();
        let mut stopped: Vec<u16> = m.centres.iter().filter(|c| c.status != 1).map(|c| c.centre_id).collect();
        stopped.extend(self.reader.centres.iter().filter(|(_, c)| c.evidence.is_some()).map(|(id, _)| *id));
        stopped.sort_unstable();
        stopped.dedup();
        self.view.stopped = stopped;
    }

    // ------------------------------------------------------------------ 10.3: manifests

    /// The manifest a reader starts from: "a manifest it was given out of band, pinned in its
    /// software." It carries no signature the site could check, and the caller answers for
    /// where it came from. Once a manifest is held, only `take_manifest` replaces it.
    pub fn pin_manifest(&mut self, manifest: &[u8]) -> Result<Step<()>, Refused> {
        self.commit(|s| {
            if s.reader.manifest.is_some() {
                return Err(Refused::State("a manifest is held"));
            }
            let m = Manifest::decode(manifest)?;
            // 10.3: "The first manifest is numbered 1 and names 64 zero bytes as the one
            // before. A reader refuses to begin from a manifest that is numbered 1 and names
            // another, or that is numbered higher and names none." The decoder takes any
            // `version` and `prev` (12.10), so the refusal is here. As in the model, a manifest
            // numbered 0 that names none is refused with those numbered higher.
            if (m.version == 1 && !m.prev.is_zero()) || (m.version != 1 && m.prev.is_zero()) {
                return Err(Refused::ManifestFirst);
            }
            s.reader.manifest = Some(manifest.to_vec());
            s.view_from_manifest(&m);
            Ok(())
        })
    }

    /// The version of the manifest held.
    pub fn manifest_version(&self) -> Option<u32> {
        self.manifest().ok().map(|m| m.version)
    }

    /// 10.3: a `ManifestMessage`. "A reader MUST accept only the next manifest: numbered one
    /// above the one it holds, naming the hash of the one it holds, dated later, and signed by
    /// a threshold of the governance keys of the one it holds."
    ///
    /// It takes no time: "Neither a manifest nor a policy table is held to the reader's clock.
    /// Governance signs both, and a reader that held one back would refuse every snapshot that
    /// names it."
    pub fn take_manifest(&mut self, message: &[u8]) -> Result<Step<Taken>, Refused> {
        let msg = ManifestMessage::decode(message)?;
        let held = self.manifest()?;
        let bytes = msg.manifest.to_bytes_unchecked();
        if msg.manifest.version == held.version {
            if Some(&bytes) == self.reader.manifest.as_ref() {
                return Ok(Step { store: None, out: Taken::Same });
            }
            // "Two manifests under one number ... both validly signed, mean governance has
            // signed twice. The reader keeps what it holds and tells its owner." The keys that
            // sign a manifest are those of the one before.
            return match &self.reader.before {
                Some((threshold, keys)) if threshold_met(*threshold, keys, &msg.manifest.signed_message(), &msg.signatures) => self.commit(|s| {
                    s.reader.twice_manifest = Some(held.version);
                    Ok(Taken::Twice)
                }),
                // "A reader that holds only the manifest it began with has no keys to check a
                // second manifest of that number by. It refuses that one as not the next, and
                // tells nobody." One that a threshold did not sign is refused the same way.
                _ => Err(Refused::ManifestNext),
            };
        }
        if held.version.checked_add(1) != Some(msg.manifest.version) || msg.manifest.prev.0 != held.hash() || msg.manifest.issued_at <= held.issued_at {
            return Err(Refused::ManifestNext);
        }
        if !threshold_met(held.threshold, &gov_keys(&held), &msg.manifest.signed_message(), &msg.signatures) {
            return Err(Refused::Threshold);
        }
        // "A reader MUST refuse a manifest that 10.10 does not allow." The rules that a
        // manifest meets on its own are the decoder's (12.10). Two compare it with the one
        // before: "It names every centre that the manifest before named", and "It names
        // witnesses if the manifest before did."
        let dropped = held.centres.iter().any(|c| !msg.manifest.centres.iter().any(|n| n.centre_id == c.centre_id));
        if dropped || (!held.witnesses.is_empty() && msg.manifest.witnesses.is_empty()) {
            return Err(Refused::ManifestDrops);
        }
        self.commit(|s| {
            // "When a reader takes a new manifest it MUST drop every snapshot it holds, and
            // fetch again. It keeps the highest number it has accepted from each centre, so
            // that it is never walked back."
            for c in s.reader.centres.values_mut() {
                c.held = false;
                c.witnessed = false;
                c.entry = None;
            }
            // 10.7: "After a change of manifest it reads its entry at the witnesses of the new
            // roster. A reading counts only with the witness's signature under the manifest
            // the owner holds". Every reading held was made under the manifest before.
            s.reader.readings.clear();
            s.reader.before = Some((held.threshold, gov_keys(&held)));
            s.reader.manifest = Some(bytes);
            // "The table a reader holds stays in force when the reader takes a new manifest".
            s.view_from_manifest(&msg.manifest);
            Ok(Taken::New)
        })
    }

    // ------------------------------------------------------------------ 10.3: the policy table

    /// 10.3: a `PolicyMessage`. "A reader MUST accept a table only if it names the number of
    /// the manifest the reader holds and is signed by a threshold of that manifest's
    /// governance keys. It MUST be numbered above the table held, and dated later."
    // "A reader that has taken no table holds number 0": any table numbered above zero is the
    // first. Number 0 has no date, so the first is held to no date before it. Like a manifest,
    // a table is not held to the reader's clock.
    pub fn take_policy(&mut self, message: &[u8]) -> Result<Step<Taken>, Refused> {
        let msg = PolicyMessage::decode(message)?;
        let manifest = self.manifest()?;
        let held = self.table()?;
        let bytes = msg.table.to_bytes_unchecked();
        if Some(&bytes) == self.reader.table.as_ref() {
            return Ok(Step { store: None, out: Taken::Same });
        }
        if msg.table.manifest_version != manifest.version {
            return Err(Refused::TableManifest);
        }
        if !threshold_met(manifest.threshold, &gov_keys(&manifest), &msg.table.signed_message(), &msg.signatures) {
            return Err(Refused::Threshold);
        }
        let (held_version, held_date) = held.as_ref().map_or((0, 0), |t| (t.version, t.issued_at));
        if held.is_some() && msg.table.version == held_version {
            // "two policy tables under one number, both validly signed".
            return self.commit(|s| {
                s.reader.twice_table = Some(held_version);
                Ok(Taken::Twice)
            });
        }
        if msg.table.version <= held_version || msg.table.issued_at <= held_date {
            return Err(Refused::TableNext);
        }
        self.commit(|s| {
            s.view.policy_version = msg.table.version;
            s.view.kex_trusted = msg.table.kex_trusted;
            s.view.flags = msg.table.flags;
            s.view.breaches = msg.table.rows.iter().map(|r| Breach { centre_id: r.centre_id, start: r.start, end: r.end }).collect();
            s.reader.table = Some(bytes);
            Ok(Taken::New)
        })
    }

    // ------------------------------------------------------------------ 10.3: snapshots

    /// 10.3: a `SnapshotMessage` from a centre. "A reader MUST refuse a snapshot unless all of
    /// these hold", the six rules.
    pub fn take_snapshot(&mut self, message: &[u8], now: u64) -> Result<Step<Taken>, Refused> {
        let shown = SnapshotMessage::decode(message)?.shown;
        let snap = &shown.snapshot;
        let manifest = self.manifest()?;
        let table = self.table()?;
        let bytes = snap.to_bytes_unchecked();
        let seen = self.reader.centres.get(&snap.centre_id);

        // 1. "Its centre is active in the manifest the reader holds, and the reader has not
        // stopped using that centre".
        let centre = manifest.centres.iter().find(|c| c.centre_id == snap.centre_id && c.status == 1).ok_or(Refused::CentreInactive)?;
        if seen.is_some_and(|c| c.evidence.is_some()) {
            return Err(Refused::CentreInactive);
        }
        // 2. "It names no newer manifest than the reader holds." A reader that is behind
        // fetches the manifest first: the centre's key may be another under it.
        if snap.manifest_version > manifest.version {
            return Err(Refused::ManifestBehind);
        }
        // 3. "The centre's snapshot key, as the reader's manifest gives it, signed it."
        let signature = shown.signature.as_ref().ok_or(Refused::SnapshotSignature)?;
        layer5::verify(&centre.key.0, &snap.signed_message(), &signature.0).map_err(|_| Refused::SnapshotSignature)?;
        let accepted = Accepted { snapshot: bytes.clone(), signature: signature.0.clone() };

        // "Two snapshots under one number, or a snapshot numbered one above the newest held
        // that names another parent, both signed by the centre, are proof that the centre
        // keeps two histories. A reader that sees them MUST keep both with their signatures,
        // stop using that centre, and tell its owner." Asked as soon as the signature is
        // known to be the centre's, before the rest of rule 2 and the rules about time: "The
        // second is held to this much: its centre is active and not stopped (rule 1), it names
        // no newer manifest than the reader holds, and the centre's signature verifies under
        // the key that manifest gives. Its date, its table and the hash it names for the
        // manifest are not asked."
        let highest = match seen.and_then(|c| c.highest.as_ref()) {
            Some(a) => Some((a, Snapshot::decode(&a.snapshot)?)),
            None => None,
        };
        if let Some((a, top)) = &highest {
            let same_number = snap.seq == top.seq && bytes != a.snapshot;
            let other_parent = top.seq.checked_add(1) == Some(snap.seq) && snap.prev.0 != top.hash();
            if same_number || other_parent {
                let pair = ((*a).clone(), accepted);
                return self.commit(|s| {
                    let c = s.reader.centres.entry(snap.centre_id).or_default();
                    c.evidence = Some(pair);
                    c.held = false;
                    c.witnessed = false;
                    c.entry = None;
                    s.view_from_manifest(&manifest);
                    Ok(Taken::Evidence)
                });
            }
        }

        // 2, the rest. "If it names the same number, it names the same hash."
        if snap.manifest_version == manifest.version && snap.manifest_hash.0 != manifest.hash() {
            return Err(Refused::ManifestHash);
        }
        // 4. "It is no more than 24 hours old, and is dated no more than 300 seconds ahead of
        // the reader's clock."
        if now > snap.time.saturating_add(SNAPSHOT_AGE) {
            return Err(Refused::SnapshotOld);
        }
        if snap.time > now.saturating_add(SKEW) {
            return Err(Refused::SnapshotAhead);
        }
        // 5. "Its number is not below the highest the reader has accepted from that centre.
        // If its number is higher, its time is later."
        let mut same = false;
        if let Some((_, top)) = &highest {
            if snap.seq < top.seq {
                return Err(Refused::SnapshotBelow);
            }
            if snap.seq > top.seq && snap.time <= top.time {
                return Err(Refused::SnapshotTime);
            }
            same = snap.seq == top.seq;
        }
        // 6. "It names no newer policy table than the reader holds. If it names the same
        // number, it names the same hash."
        // "A reader that has taken no table holds number 0 ... A snapshot that names table 0
        // is compared with no hash."
        if snap.policy_version > table.as_ref().map_or(0, |t| t.version) {
            return Err(Refused::TableBehind);
        }
        if table.as_ref().is_some_and(|t| snap.policy_version == t.version && snap.policy_hash.0 != t.hash()) {
            return Err(Refused::TableHash);
        }

        // "A snapshot is witnessed if a quorum of the witnesses of the reader's manifest
        // signed it under that manifest. A signature made under any other manifest MUST NOT be
        // counted. Under a manifest that names no witnesses, nothing is witnessed."
        let witness_message = snap.witness_message(&manifest.hash());
        let signed = shown.witness_signatures.iter().filter(|s| manifest.witnesses.iter().any(|w| w.witness_id == s.witness_id && layer5::verify(&w.key.0, &witness_message, &s.signature.0).is_ok())).count();
        let witnessed = !manifest.witnesses.is_empty() && manifest.quorum >= 1 && signed >= usize::from(manifest.quorum);

        self.commit(|s| {
            let c = s.reader.centres.entry(snap.centre_id).or_default();
            // The same snapshot again keeps the entry read under it, and a quorum once seen.
            let again = same && c.held;
            c.witnessed = witnessed || (again && c.witnessed);
            if !again {
                c.entry = None;
            }
            c.highest = Some(accepted);
            c.held = true;
            Ok(if same { Taken::Same } else { Taken::New })
        })
    }

    /// The two snapshots that prove a centre keeps two histories, each with the centre's
    /// signature (10.3).
    #[allow(clippy::type_complexity)]
    pub fn evidence(&self, centre_id: u16) -> Option<((Vec<u8>, Vec<u8>), (Vec<u8>, Vec<u8>))> {
        let (a, b) = self.reader.centres.get(&centre_id)?.evidence.as_ref()?;
        Some(((a.snapshot.clone(), a.signature.clone()), (b.snapshot.clone(), b.signature.clone())))
    }

    // ------------------------------------------------------------------ 10.7: the site's own entry

    /// 10.7, "Watching": a `SiteAnswer` from a centre, for this site, under the snapshot held
    /// from that centre. "A site MUST read its own entry in every snapshot of every centre
    /// that holds it."
    ///
    /// The proof decides what the entry is (10.4). 12.11: whoever reads the answer "checks
    /// that the answer names the centre it asked and the snapshot it holds, fetching the
    /// snapshot again if not, and, of a centre's answer, that the proof shows the key present
    /// where `present` is 1 and absent where it is 0". `centre_id` is the centre that was asked. The record that an
    /// answer carries decides nothing: the site knows its own.
    pub fn take_answer(&mut self, centre_id: u16, answer: &[u8], now: u64) -> Result<Step<EntryView>, Refused> {
        let answer = SiteAnswer::decode(answer)?;
        if answer.centre_id != centre_id {
            return Err(Refused::AnswerSnapshot);
        }
        let c = self.reader.centres.get(&answer.centre_id).filter(|c| c.held).ok_or(Refused::AnswerSnapshot)?;
        let snapshot = Snapshot::decode(&c.highest.as_ref().ok_or(Refused::AnswerSnapshot)?.snapshot)?;
        // 12.11: "`seq` names the snapshot of `centre_id` that the proof is under."
        if answer.seq != snapshot.seq {
            return Err(Refused::AnswerSnapshot);
        }
        // "A reader MUST NOT act on a snapshot more than 24 hours old."
        if now > snapshot.time.saturating_add(SNAPSHOT_AGE) {
            return Err(Refused::SnapshotOld);
        }
        let proved = prove(&answer.proof, &snapshot, &self.site_id)?;
        if (answer.present == 1) != proved.is_some() {
            return Err(Refused::AnswerPresent);
        }
        let entry = proved.unwrap_or_default();
        let view = EntryView { centre_id: answer.centre_id, seq: snapshot.seq, time: snapshot.time, witnessed: c.witnessed, entry: entry_of(&entry)? };
        self.commit(|s| {
            s.reader.centres.entry(answer.centre_id).or_default().entry = Some(entry);
            Ok(view)
        })
    }

    /// The site's entry at a centre, as last read under the snapshot held.
    pub fn entry(&self, centre_id: u16) -> Option<EntryView> {
        let c = self.reader.centres.get(&centre_id).filter(|c| c.held)?;
        let snapshot = Snapshot::decode(&c.highest.as_ref()?.snapshot).ok()?;
        Some(EntryView { centre_id, seq: snapshot.seq, time: snapshot.time, witnessed: c.witnessed, entry: entry_of(c.entry.as_ref()?).ok()? })
    }

    /// 10.7, "The owner objects to what the witnesses serve": the site's entry for centre
    /// `centre_id` as witness `witness_id` serves it. "So the owner reads its entry at each
    /// witness, under that witness's signature, and objects to every announcement it finds."
    ///
    /// "A reading counts only with the witness's signature under the manifest the owner holds,
    /// and a witness serves nothing else." The witness asked is one of the roster of the
    /// manifest held, the snapshot carries that witness's signature made under that manifest,
    /// and the proof holds under the snapshot. A reading that counts is stored, and `alerts`
    /// tells the owner what it shows and which witnesses are still to be read.
    ///
    /// 12.11: "A witness sends the proof alone, with `present` 0 whatever the proof shows."
    /// "Of a witness's answer the proof alone says which." So `present` is not read here.
    // The text says no more of what the owner checks. Three things are decided here, and are
    // in the README under "Findings":
    // - The centre's signature and the six rules of 10.3 are not asked. A witness serves the
    //   latest snapshot it signed, of whatever age, and the objection is to what that witness
    //   holds.
    // - A reading numbered below the one held from that witness for that centre is refused,
    //   as rule 5 of 10.3 has it for a centre: an old reading, shown again by anybody, would
    //   hide an announcement that a later one shows.
    // - A reading counts for as long as the manifest is held.
    pub fn read_witness(&mut self, witness_id: u16, centre_id: u16, snapshot_message: &[u8], answer: &[u8]) -> Result<Step<WitnessView>, Refused> {
        let shown = SnapshotMessage::decode(snapshot_message)?.shown;
        let answer = SiteAnswer::decode(answer)?;
        let snap = &shown.snapshot;
        let manifest = self.manifest()?;
        // "After a change of manifest it reads its entry at the witnesses of the new roster."
        let witness = manifest.witnesses.iter().find(|w| w.witness_id == witness_id).ok_or(Refused::WitnessUnknown)?;
        if snap.centre_id != centre_id || answer.centre_id != centre_id || answer.seq != snap.seq {
            return Err(Refused::AnswerSnapshot);
        }
        let message = snap.witness_message(&manifest.hash());
        let signed = shown.witness_signatures.iter().any(|s| s.witness_id == witness_id && layer5::verify(&witness.key.0, &message, &s.signature.0).is_ok());
        if !signed {
            return Err(Refused::WitnessSignature);
        }
        let entry = prove(&answer.proof, snap, &self.site_id)?.unwrap_or_default();
        let view = WitnessView { witness_id, centre_id, seq: snap.seq, time: snap.time, entry: entry_of(&entry)? };
        if self.reader.readings.get(&(centre_id, witness_id)).is_some_and(|held| snap.seq < held.seq) {
            return Err(Refused::SnapshotBelow);
        }
        self.commit(|s| {
            s.reader.readings.insert((centre_id, witness_id), Reading { seq: snap.seq, time: snap.time, entry });
            Ok(view)
        })
    }

    /// The readings that count, in order of centre and witness: what each witness of the
    /// roster serves for this site, as last read under the manifest held.
    pub fn witness_readings(&self) -> Vec<WitnessView> {
        let view = |((centre_id, witness_id), r): (&(u16, u16), &Reading)| Some(WitnessView { witness_id: *witness_id, centre_id: *centre_id, seq: r.seq, time: r.time, entry: entry_of(&r.entry).ok()? });
        self.reader.readings.iter().filter_map(view).collect()
    }

    /// Everything the site has to tell its operator at `now` (10.3, 10.7, 10.8). It is worked
    /// out from what is stored, so it is the same after a restart.
    pub fn alerts(&self, now: u64) -> Vec<Alert> {
        let mut out = Vec::new();
        if let Some(version) = self.reader.twice_manifest {
            out.push(Alert::ManifestSignedTwice { version });
        }
        if let Some(version) = self.reader.twice_table {
            out.push(Alert::TableSignedTwice { version });
        }
        if let Some(version) = self.reader.twice_record {
            out.push(Alert::RecordSignedTwice { version });
        }
        for (centre_id, c) in &self.reader.centres {
            let centre_id = *centre_id;
            if c.evidence.is_some() {
                out.push(Alert::TwoHistories { centre_id });
            }
            match c.entry.as_ref().filter(|_| c.held).map(|e| entry_of(e)) {
                Some(Ok(None)) => out.push(Alert::Absent { centre_id }),
                Some(Ok(Some(e))) => {
                    // "It tells its owner at once if an entry names another identity key, or
                    // announces one."
                    if e.identity_hash.0 != self.identity_hash {
                        out.push(Alert::OtherIdentity { centre_id });
                    }
                    if !e.pending.is_zero() {
                        out.push(Alert::Announced { centre_id, pending: e.pending.0, pending_from: e.pending_from });
                    }
                    if e.status != 1 {
                        out.push(Alert::Suspended { centre_id });
                    }
                }
                _ => {}
            }
        }
        // "A site tells its operator of any centre from which it holds nothing in date: a
        // centre it cannot read may be showing others something about it." The centres are
        // those the site has a key at, or a component for.
        for centre_id in self.legs.iter().filter(|(_, l)| l.key.is_some() || l.pending.is_some()).map(|(id, _)| *id) {
            let read = self.reader.centres.get(&centre_id).filter(|c| c.held && c.entry.is_some()).and_then(|c| c.highest.as_ref()).and_then(|a| Snapshot::decode(&a.snapshot).ok()).is_some_and(|s| now <= s.time.saturating_add(SNAPSHOT_AGE));
            if !read {
                out.push(Alert::Unread { centre_id });
            }
        }
        // 10.7: "So the owner reads its entry at each witness, under that witness's signature,
        // and objects to every announcement it finds." The readings owed are those of the
        // centres the site has a key at, or a component for, at each witness of the roster of
        // the manifest held. An announcement is told with its key and its date, so "one that a
        // centre gives a new date" is another thing to tell.
        if let Ok(manifest) = self.manifest() {
            let owed: Vec<u16> = self.legs.iter().filter(|(_, l)| l.key.is_some() || l.pending.is_some()).map(|(id, _)| *id).collect();
            let mut centres = owed.clone();
            centres.extend(self.reader.readings.keys().map(|(centre_id, _)| *centre_id));
            centres.sort_unstable();
            centres.dedup();
            for centre_id in centres {
                for witness_id in manifest.witnesses.iter().map(|w| w.witness_id) {
                    match self.reader.readings.get(&(centre_id, witness_id)).map(|r| entry_of(&r.entry)) {
                        Some(Ok(Some(e))) => {
                            if e.identity_hash.0 != self.identity_hash {
                                out.push(Alert::WitnessOtherIdentity { centre_id, witness_id });
                            }
                            if !e.pending.is_zero() {
                                out.push(Alert::WitnessAnnounced { centre_id, witness_id, pending: e.pending.0, pending_from: e.pending_from });
                            }
                        }
                        None if owed.contains(&centre_id) => out.push(Alert::WitnessUnread { centre_id, witness_id }),
                        _ => {}
                    }
                }
            }
        }
        out
    }

    // ------------------------------------------------------------------ 10.7, 10.8: the record and the online keys

    /// 10.8: "The holder's clock is no more than 300 seconds before its start, and not after
    /// its end."
    fn in_date(cert: &OnlineKeyCert, now: u64) -> bool {
        now.saturating_add(SKEW) >= cert.not_before && now <= cert.not_after
    }

    /// Checks a certificate against the record held, as 10.8 has any holder of the record do,
    /// but for the clock.
    fn check_cert(&self, cert: &OnlineKeyCert, listed: &[[u8; 16]]) -> Result<[u8; 16], Refused> {
        let cert_id = cert.cert_id();
        // "The record it holds lists the certificate, by its `cert_id`."
        if !listed.contains(&cert_id) {
            return Err(Refused::CertListed);
        }
        // "The certificate names this site, and the identity key of that record signed it."
        if cert.site_id.0 != self.site_id {
            return Err(Refused::CertSite);
        }
        layer5::verify(&self.identity, &cert.signed_message(), &cert.signature.0).map_err(|_| Refused::CertSignature)?;
        // "It runs from one time to a later one, at most 90 days apart."
        if cert.not_after <= cert.not_before || cert.not_after - cert.not_before > CERT_SPAN {
            return Err(Refused::CertSpan);
        }
        Ok(cert_id)
    }

    /// Installs the site's own record: a `SignedRecord`, made offline under the identity key
    /// (12.11). The site takes its policy and the modes it runs from the record (7.1), keeps
    /// the certificates it lists, and retires every online key whose certificate it no longer
    /// lists (10.8).
    ///
    /// The record is checked as a centre checks one (10.7), so that the site does not send a
    /// centre what the centre refuses: it is for this name, under this identity key, signed by
    /// it, numbered above the one held, and dated no more than 300 seconds ahead, and each
    /// certificate it lists and brings passes 10.8 by the site's clock. The same record again
    /// is taken, and may bring a certificate it lists.
    pub fn take_record(&mut self, signed: &[u8], now: u64) -> Result<Step<Taken>, Refused> {
        let msg = SignedRecord::decode(signed)?;
        let rec = &msg.record;
        if rec.name.0 != self.name.as_bytes() {
            return Err(Refused::RecordName);
        }
        if rec.identity.0 != self.identity {
            return Err(Refused::RecordIdentity);
        }
        layer5::verify(&self.identity, &rec.signed_message(), &msg.signature.0).map_err(|_| Refused::RecordSignature)?;
        let bytes = rec.to_bytes_unchecked();
        let same = self.held.as_ref().is_some_and(|h| h.record == bytes);
        if let Some(config) = self.config.as_ref().filter(|_| !same) {
            if rec.version == config.record_version && self.held.is_some() {
                // 10.8: "Two records under one number, both signed by the identity key, are
                // that key's holder showing different readers different things." The site
                // keeps the one it holds and tells its operator.
                return self.commit(|s| {
                    s.reader.twice_record = Some(rec.version);
                    Ok(Taken::Twice)
                });
            }
            if rec.version <= config.record_version {
                return Err(Refused::RecordVersion);
            }
        }
        // 10.7: the centre checks "that the record is dated no more than 300 seconds ahead",
        // and "A site holds its own record and certificates to the same checks before it
        // installs them: a centre would refuse what fails one."
        if rec.issued_at > now.saturating_add(SKEW) {
            return Err(Refused::DatedAhead);
        }
        // "A certificate the record does not list is ignored." One that it lists and brings,
        // and that fails a check, refuses the whole record, as it would at a centre.
        let listed: Vec<[u8; 16]> = rec.cert_ids.iter().map(|c| c.0).collect();
        let mut certs: Vec<Vec<u8>> = Vec::new();
        let mut have: Vec<[u8; 16]> = Vec::new();
        for cert in &msg.certificates {
            let cert_id = cert.cert_id();
            if !listed.contains(&cert_id) || have.contains(&cert_id) {
                continue;
            }
            self.check_cert(cert, &listed)?;
            // 10.7: the centre checks "each certificate that the record lists and the
            // registration brings (10.8)", and 10.8 holds a certificate to the holder's clock.
            if !Self::in_date(cert, now) {
                return Err(Refused::CertDate);
            }
            have.push(cert_id);
            certs.push(cert.to_bytes_unchecked());
        }
        // The certificates already held stay while the record lists them and they have not
        // ended. One that has ended certifies nothing, and a centre refuses a record that
        // brings it.
        for old in self.held.iter().flat_map(|h| h.certs.iter()) {
            if let Ok(cert) = OnlineKeyCert::decode(old) {
                let cert_id = cert.cert_id();
                if listed.contains(&cert_id) && !have.contains(&cert_id) && Self::in_date(&cert, now) {
                    have.push(cert_id);
                    certs.push(old.clone());
                }
            }
        }
        let config = Config {
            record_version: rec.version,
            policy: SitePolicy { tolerance_f: rec.tolerance_f, tolerance_t: rec.tolerance_t, min_centres: rec.min_centres, min_assurance: rec.min_assurance, max_age_days: rec.max_age_days },
            modes: rec.modes,
        };
        let held = Held { record: bytes, signature: msg.signature.0.clone(), certs };
        if same && self.held.as_ref() == Some(&held) {
            return Ok(Step { store: None, out: Taken::Same });
        }
        self.commit(|s| {
            s.held = Some(held);
            s.config = Some(config);
            // "A site retires an online key by publishing a record that no longer lists its
            // certificate."
            s.online.retain(|k| listed.contains(&k.cert_id));
            Ok(if same { Taken::Same } else { Taken::New })
        })
    }

    /// Gives the site an online key: its certificate, and the signing key the certificate is
    /// for (10.8). The key signs first-contact responses (7.5) and the site's requests to a
    /// centre (6.10).
    ///
    /// The certificate is checked as any holder of the record checks one, and the signing key
    /// is checked against it: it signs, and the certificate's key verifies.
    pub fn install_online_key(&mut self, certificate: &[u8], sk: &[u8], now: u64) -> Result<Step<[u8; 16]>, Refused> {
        let cert = OnlineKeyCert::decode(certificate)?;
        let held = self.held.as_ref().ok_or(Refused::NoRecord)?;
        let listed: Vec<[u8; 16]> = layer5::SiteRecord::decode(&held.record)?.cert_ids.iter().map(|c| c.0).collect();
        let cert_id = self.check_cert(&cert, &listed)?;
        // "The holder's clock is no more than 300 seconds before its start, and not after its
        // end."
        if !Self::in_date(&cert, now) {
            return Err(Refused::CertDate);
        }
        let probe = b"minicrypt-sitekit: the signing key is the certificate's";
        let signature = pq::sign(cert.sig_alg, sk, probe, None).map_err(|_| Refused::OnlineKeyMatch)?;
        pq::verify(cert.sig_alg, &cert.online_key.0, probe, &signature).map_err(|_| Refused::OnlineKeyMatch)?;
        self.commit(|s| {
            s.online.retain(|k| k.cert_id != cert_id);
            s.online.push(OnlineKey { cert_id, sig_alg: cert.sig_alg, sk: Zeroizing::new(sk.to_vec()), not_before: cert.not_before, not_after: cert.not_after });
            if let Some(h) = s.held.as_mut() {
                if !h.certs.iter().any(|c| c == certificate) {
                    h.certs.push(certificate.to_vec());
                }
            }
            Ok(cert_id)
        })
    }

    /// The `cert_id` of each online key held, with the span of its certificate.
    pub fn online_keys(&self) -> Vec<([u8; 16], u64, u64)> {
        self.online.iter().map(|k| (k.cert_id, k.not_before, k.not_after)).collect()
    }

    /// The version of the record held.
    pub fn record_version(&self) -> Option<u32> {
        self.config.as_ref().filter(|_| self.held.is_some()).map(|c| c.record_version)
    }

    /// The site's `SignedRecord`: what it serves to a `GET` of its URL (section 7.1 of the
    /// HTTP profile), with every certificate it holds that the record lists.
    pub fn signed_record(&self) -> Option<Vec<u8>> {
        let held = self.held.as_ref()?;
        let record = layer5::SiteRecord::decode(&held.record).ok()?;
        let certificates = held.certs.iter().filter_map(|c| OnlineKeyCert::decode(c).ok()).collect();
        SignedRecord { record, signature: Blob(held.signature.clone()), certificates }.encode().ok()
    }

    /// 10.7, "Registering": the `SiteRegistration` the site sends each centre, `purpose` 1.
    /// "A site sends each centre its `SiteRecord`, the identity key's signature on it, and its
    /// certificates." The centre's reply cannot be relied on: the site reads its entry in the
    /// next snapshot.
    pub fn registration(&self) -> Option<Vec<u8>> {
        let signed = SignedRecord::decode(&self.signed_record()?).ok()?;
        SiteRegistration { purpose: 1, signed }.encode().ok()
    }
}
