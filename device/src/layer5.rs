//! Layer 5, the device's side (section 10 of Draft 0.8): what a device accepts of what the
//! centres, the witnesses and governance publish, and what it then holds.
//!
//! `Reader` is a reader of 10.3 that is a device. It starts from a manifest it was given out of
//! band, the pin of its software, and takes from there:
//!
//! - the chain of manifests and the policy table (10.3, 10.10),
//! - each centre's snapshot, with the witness signatures on it (10.3, 10.6),
//! - a site's entry, proved under a snapshot (10.4),
//! - the pin of a site's identity key, the site's record and its online keys (10.8).
//!
//! Like the rest of the crate it has no socket, no clock and no randomness. The caller fetches
//! the bytes, as section 7 of "Minicrypt over HTTP" has them, and passes them in with the time.
//! Every signature is checked here, with the keys of the manifest held or of a pinned site.
//! The structures, the tree and the message each signature covers are `minicrypt-core`'s.
//!
//! A call that refuses changes nothing, with one exception that 10.3 makes: proof that a centre
//! keeps two histories, or that governance signed twice, is kept and the owner is told, though
//! the object that showed it is refused. Those are the `Alarm`s.
//!
//! What it gives the state machine: who runs each centre and which centres are in use
//! (`operators`), the policy table (`table`), and for a pinned site the hash of its identity
//! key, its policy, the version of its record and its online keys (`site_input`,
//! `online_keys`).
//!
//! Not here: operators' grants, which a centre checks and a device only carries, and
//! introducers, which have no formats (10.9).

use minicrypt_core::layer5 as l5;
use minicrypt_core::prim::h;
use minicrypt_core::structs::Wire;
use minicrypt_core::wire::{Reader as In, Writer, SIG1_LEN};

use crate::layer2::{OnlineKey, SiteInput};
use crate::policy::{Operators, PolicyTable, SitePolicy, FEDERATED, SKEW, TRUSTED};
use crate::Refused;

/// 10.3, rule 4: a snapshot is used for 24 hours.
pub const SNAPSHOT_AGE: u64 = 86_400;
/// 10.8: a certificate runs "from one time to a later one, at most 90 days apart".
pub const CERT_LIFE: u64 = 90 * 86_400;

const MAGIC: &[u8; 4] = b"MCL5";
const VERSION: u8 = 1;
/// A `Snapshot` is 292 bytes (12.10).
const SNAPSHOT_LEN: usize = 292;
/// An `OnlineKeyCert` is 29,863 bytes (12.10).
const CERT_LEN: usize = 29_863;

/// One check of section 10, as the reader makes it. `Refused::Layer5` carries it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    // ---- 10.3 and 10.10: manifests
    /// "Numbered one above the one it holds."
    ManifestNumber,
    /// "Naming the hash of the one it holds."
    ManifestPrev,
    /// "Dated later."
    ManifestDate,
    /// "Signed by a threshold of the governance keys of the one it holds."
    ManifestSignatures,
    /// 10.10: "It names every centre that the manifest before named."
    ManifestCentres,
    /// 10.10: "It names witnesses if the manifest before did."
    ManifestWitnesses,
    /// The manifest the reader is to begin with is not the one whose hash was pinned.
    ManifestPinned,
    /// 10.3: "A reader refuses to begin from a manifest that is numbered 1 and names another,
    /// or that is numbered higher and names none."
    ManifestBegin,

    // ---- 10.3: the policy table
    /// "Only if it names the number of the manifest the reader holds".
    TableManifest,
    /// "And is signed by a threshold of that manifest's governance keys."
    TableSignatures,
    /// "It MUST be numbered above the table held".
    TableNumber,
    /// "And dated later."
    TableDate,

    // ---- 10.3: snapshots
    /// Rule 1: "Its centre is active in the manifest the reader holds".
    CentreNotActive,
    /// Rule 1: "and the reader has not stopped using that centre".
    CentreStopped,
    /// Rule 2: "It names no newer manifest than the reader holds." The reader "fetches it
    /// first, and tries again".
    ManifestBehind,
    /// Rule 2: "If it names the same number, it names the same hash."
    SnapshotManifest,
    /// Rule 3: "The centre's snapshot key, as the reader's manifest gives it, signed it."
    SnapshotSignature,
    /// Rule 4: "It is no more than 24 hours old". Also: nothing is acted on that is older.
    SnapshotOld,
    /// Rule 4: "and is dated no more than 300 seconds ahead of the reader's clock."
    SnapshotAhead,
    /// Rule 5: "Its number is not below the highest the reader has accepted from that centre."
    SnapshotNumber,
    /// Rule 5: "If its number is higher, its time is later."
    SnapshotTime,
    /// Rule 6: "It names no newer policy table than the reader holds." The reader fetches it
    /// first, and tries again.
    TableBehind,
    /// Rule 6: "If it names the same number, it names the same hash."
    SnapshotTable,
    /// The caller asked for a witnessed snapshot, and a quorum of the witnesses of the
    /// manifest held did not sign this one under that manifest.
    NotWitnessed,
    /// "Two snapshots under one number, or a snapshot numbered one above the newest held that
    /// names another parent, both signed by the centre". The reader has stopped using it.
    TwoHistories,

    // ---- 10.4: an entry under a snapshot
    /// The reader holds no snapshot of that centre under the manifest it holds.
    NoSnapshot,
    /// "Every leaf anyone is shown MUST be one of the two fixed leaves, or have a 16-byte key
    /// and a value of exactly the length its registry gives".
    Leaf,
    /// A leaf with its position and its path does not make the root of the snapshot, or the
    /// path is not the length the count of leaves gives.
    Path,
    /// The one leaf of a proof that a key is present is not that key's.
    ProofKey,
    /// "The two positions MUST be consecutive".
    Neighbours,
    /// "And the key MUST lie strictly between the two leaves."
    Between,

    // ---- 12.11: a `SiteAnswer`
    /// "It checks that the answer names the centre it asked".
    AnswerCentre,
    /// "And the snapshot it holds, fetching the snapshot again if not".
    AnswerSnapshot,
    /// "That the proof shows the key present where `present` is 1 and absent where it is 0".
    AnswerPresent,

    // ---- 10.8: before the pin
    /// "From every centre it will use": no answer, or two from one centre.
    PinCentres,
    /// "Under profile F the answers MUST come from two centres or more with different
    /// operators".
    PinOperators,
    /// "And every snapshot MUST be witnessed."
    PinWitnessed,
    /// Rule 1: "Every entry is present".
    EntryAbsent,
    /// Rule 1: "and active."
    EntrySuspended,
    /// Rule 2: "Every record is for this site".
    RecordSite,
    /// Rule 2: "and is signed by the identity key it carries."
    RecordSignature,
    /// Rule 3: "Every entry names that identity key."
    EntryIdentity,
    /// Rule 4: "All the centres name one identity key."
    CentresDisagree,
    /// Rule 5: "Where the device could ask the site itself over certificate-authenticated
    /// TLS, that answer names the same key."
    SiteDisagrees,
    /// Rule 6: "Each record is the one its entry names, by its hash, or has a higher version
    /// than the entry gives."
    RecordStale,
    /// "Two records under one number, both signed by the identity key". The device takes
    /// neither.
    TwoRecords,
    /// "No other second pin is made."
    Pinned,
    /// "If the centres then show another key, the device refuses and tells its owner."
    PinnedKey,

    // ---- 10.8: after the pin
    /// The device has pinned no identity key for that site.
    NotPinned,
    /// "A record signed by the pinned key": the record carries another key.
    RecordIdentity,
    /// "A record that is not newer is refused."
    RecordNotNewer,

    // ---- 10.8: online keys
    /// "The record it holds lists the certificate, by its `cert_id`."
    CertListed,
    /// "The certificate names this site".
    CertSite,
    /// "And the identity key of that record signed it."
    CertSignature,
    /// "It runs from one time to a later one, at most 90 days apart."
    CertSpan,
    /// "The holder's clock is no more than 300 seconds before its start".
    CertEarly,
    /// "And not after its end."
    CertExpired,

    // ---- 10.8 and 7.2: a pin names its profile
    /// "A first contact under profile F (section 7.5) needs a pin made on those terms."
    PinProfile,
}

fn no(check: Check) -> Refused {
    Refused::Layer5(check)
}

/// What the owner must be told (10.3, 10.8). Each is kept until the caller takes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Alarm {
    /// A centre signed two snapshots that cannot both be its history. The reader has stopped
    /// using it, and keeps both (`Reader::two_histories`).
    TwoHistories { centre_id: u16 },
    /// Governance signed two manifests under this number. The reader keeps the one it holds.
    TwoManifests { version: u32 },
    /// Governance signed two policy tables under this number. The reader keeps what it holds.
    TwoTables { version: u32 },
    /// A site's identity key signed two records under one number. The device took neither.
    TwoRecords { site_id: [u8; 16], version: u32 },
    /// The centres show another identity key for a site than the one pinned.
    AnotherKey { site_id: [u8; 16] },
}

/// A snapshot with its centre's signature, as the reader keeps it (10.3).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Signed {
    snapshot: l5::Snapshot,
    signature: Vec<u8>,
}

impl Signed {
    fn bytes(&self) -> Vec<u8> {
        let mut out = self.snapshot.to_bytes_unchecked();
        out.extend_from_slice(&self.signature);
        out
    }
}

/// What the reader holds of one centre.
#[derive(Clone, Debug, PartialEq, Eq)]
struct CentreView {
    centre_id: u16,
    /// 10.3: "For each centre it keeps the number and the time of the newest snapshot it has
    /// accepted, so that it is never walked back, and that snapshot with the centre's
    /// signature, so that it can show two under one number".
    newest: Option<Signed>,
    /// `newest` was accepted under the manifest held. 10.3: "When a reader takes a new
    /// manifest it MUST drop every snapshot it holds, and fetch again."
    held: bool,
    /// A quorum of the witnesses of the manifest held signed `newest` under that manifest.
    witnessed: bool,
    /// 10.3: "A reader that sees them MUST keep both with their signatures, stop using that
    /// centre, and tell its owner."
    stopped: Option<(Signed, Signed)>,
}

/// Which checks a pin passed. 10.8: "It shows its owner which checks the pin passed: how many
/// centres, whether the site itself was asked, and whether every snapshot was witnessed."
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PinReport {
    /// The profile the pin was made under, fixed before any answer was read.
    pub profile: u8,
    pub centres: u8,
    /// The site itself was asked over certificate-authenticated TLS, and named the same key.
    pub site_asked: bool,
    pub witnessed: bool,
}

/// A pinned site: its identity key, and the newest record the device holds under it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Pin {
    site_id: [u8; 16],
    /// "The device pins the identity key".
    identity: [u8; 64],
    report: PinReport,
    /// "And keeps the record with the highest version."
    record: l5::SiteRecord,
    /// The certificates the record lists that the device has fetched: each names this site and
    /// carries the identity key's signature. Whether one is in date is asked when it is used.
    certificates: Vec<l5::OnlineKeyCert>,
}

/// A snapshot the reader accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Accepted {
    pub centre_id: u16,
    pub seq: u64,
    pub time: u64,
    /// 10.3: "A snapshot is witnessed if a quorum of the witnesses of the reader's manifest
    /// signed it under that manifest".
    pub witnessed: bool,
}

/// What a `SiteAnswer` showed (12.11).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    /// The site's entry, or `None` where the proof shows that the centre holds no such site.
    pub entry: Option<l5::SiteEntry>,
    /// The record the centre sent, with its signature and certificates. Nothing in it has
    /// been checked.
    pub signed: Option<l5::SignedRecord>,
}

/// A device's reader of layer 5.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reader {
    /// `H` of the manifest the reader began with: the pin of its software.
    began_with: [u8; 64],
    /// The manifest held, and its bytes: `H` of them is what the next manifest, a snapshot and
    /// a witness's signature name.
    manifest: l5::Manifest,
    manifest_bytes: Vec<u8>,
    /// The manifest before the one held. Its keys signed the one held, and would have signed
    /// a second manifest of that number.
    parent: Option<l5::Manifest>,
    /// The policy table held, and its bytes. `None` is table 0 (10.3).
    table: Option<(l5::PolicyTable, Vec<u8>)>,
    /// In ascending order of centre.
    centres: Vec<CentreView>,
    pins: Vec<Pin>,
    alarms: Vec<Alarm>,
}

/// 10.3: "A reader counts the signatures that verify, and needs `threshold` of them (section
/// 10.3). One that does not verify is not counted and refuses nothing." 12.11: `key_index`
/// names a governance key by its place in the manifest that signs, and one that names no key
/// finds none. The entries are in strictly ascending order, so no key is counted twice.
fn enough(signer: &l5::Manifest, message: &[u8], signatures: &l5::GovSignatures) -> bool {
    let good = signatures.0.iter().filter(|s| signer.gov_keys.get(usize::from(s.key_index)).is_some_and(|key| l5::verify(&key.0, message, &s.signature.0).is_ok())).count();
    good >= usize::from(signer.threshold)
}

/// 10.4: "Every leaf anyone is shown MUST be one of the two fixed leaves, or have a 16-byte
/// key and a value of exactly the length its registry gives: 174 bytes for a `SiteEntry`. A
/// witness holds its whole list to this, and a reader both leaves of a proof. A leaf of a
/// registry that this version does not define MUST be refused."
fn reads_one_way(leaf: &l5::Leaf) -> bool {
    match leaf.registry {
        l5::registry::FIRST => leaf.key.0 == [0; 16] && leaf.value.0.is_empty(),
        l5::registry::LAST => leaf.key.0 == [0xFF; 16] && leaf.value.0.is_empty(),
        l5::registry::SITES => leaf.value.0.len() == l5::SITE_ENTRY_LEN,
        _ => false,
    }
}

/// 10.4: what a proof shows of `(registry 1, site_id)` under a root over `n` leaves: the value
/// of the site's leaf, or `None` where the proof shows that there is none.
fn proved(root: &[u8; 64], n: u32, site_id: &[u8; 16], proof: &l5::Proof) -> Result<Option<Vec<u8>>, Refused> {
    // Each leaf reads one way, and with its position and its path makes the root. 12.11:
    // whoever checks "refuses a path that is not the length `n` and `index` give", which the
    // core's `root_from_path` does.
    let at = |leaf: &l5::ProofLeaf| -> Result<(u8, [u8; 16]), Refused> {
        if !reads_one_way(&leaf.leaf) {
            return Err(no(Check::Leaf));
        }
        if leaf.root(n).map_err(|_| no(Check::Path))? != *root {
            return Err(no(Check::Path));
        }
        Ok((leaf.leaf.registry, leaf.leaf.key.0))
    };
    let asked = (l5::registry::SITES, *site_id);
    match proof.leaves.as_slice() {
        // "A key that is present is proved by its leaf, with its position and its path to the
        // root."
        [one] => {
            if at(one)? != asked {
                return Err(no(Check::ProofKey));
            }
            Ok(Some(one.leaf.value.0.clone()))
        }
        // "A key that is absent is proved by the two leaves either side of where it would be,
        // each with its position and path. The two positions MUST be consecutive, and the key
        // MUST lie strictly between the two leaves."
        [below, above] => {
            let (low, high) = (at(below)?, at(above)?);
            if below.index.checked_add(1) != Some(above.index) {
                return Err(no(Check::Neighbours));
            }
            if !(low < asked && asked < high) {
                return Err(no(Check::Between));
            }
            Ok(None)
        }
        _ => Err(Refused::Malformed("a proof has one leaf or two")),
    }
}

/// The checks of an `OnlineKeyCert` that no clock enters (10.8).
fn certified(record: &l5::SiteRecord, cert: &l5::OnlineKeyCert) -> Result<[u8; 16], Refused> {
    // "The record it holds lists the certificate, by its `cert_id`."
    let cert_id = cert.cert_id();
    if !record.cert_ids.iter().any(|listed| listed.0 == cert_id) {
        return Err(no(Check::CertListed));
    }
    // "The certificate names this site, and the identity key of that record signed it."
    if cert.site_id != record.site_id {
        return Err(no(Check::CertSite));
    }
    if l5::verify(&record.identity.0, &cert.signed_message(), &cert.signature.0).is_err() {
        return Err(no(Check::CertSignature));
    }
    // "It names `sig_alg` 2 or 3." 12.10: an online key is `sig_alg` 2 or 3, and 32 bytes.
    if cert.sig_alg != 2 && cert.sig_alg != 3 {
        return Err(Refused::Malformed("sig_alg of an online key"));
    }
    // "It runs from one time to a later one, at most 90 days apart."
    if cert.not_after <= cert.not_before || cert.not_after - cert.not_before > CERT_LIFE {
        return Err(no(Check::CertSpan));
    }
    Ok(cert_id)
}

/// "The holder's clock is no more than 300 seconds before its start, and not after its end."
fn in_date(cert: &l5::OnlineKeyCert, now: u64) -> Result<(), Refused> {
    if now.saturating_add(SKEW) < cert.not_before {
        return Err(no(Check::CertEarly));
    }
    if now > cert.not_after {
        return Err(no(Check::CertExpired));
    }
    Ok(())
}

impl Reader {
    /// A reader that begins with `manifest`: the bytes of a `Manifest` (12.10). 10.3: "A reader
    /// starts from a manifest it was given out of band, pinned in its software." 12.10: "The
    /// first manifest is signed by its own keys, and is trusted because it is pinned." The
    /// decoder holds it to the rules a manifest can be held to alone.
    ///
    /// 10.3: "The first manifest is numbered 1 and names 64 zero bytes as the one before. A
    /// reader refuses to begin from a manifest that is numbered 1 and names another, or that
    /// is numbered higher and names none." No manifest is numbered 0, and a reader begins
    /// from none that is.
    pub fn new(manifest: &[u8]) -> Result<Reader, Refused> {
        let decoded = l5::Manifest::decode(manifest)?;
        let names_none = decoded.prev.0 == [0; 64];
        if decoded.version == 1 && !names_none {
            return Err(no(Check::ManifestBegin));
        }
        if decoded.version > 1 && names_none {
            return Err(no(Check::ManifestBegin));
        }
        if decoded.version == 0 {
            return Err(no(Check::ManifestBegin));
        }
        Ok(Reader { began_with: h(manifest), manifest: decoded, manifest_bytes: manifest.to_vec(), parent: None, table: None, centres: Vec::new(), pins: Vec::new(), alarms: Vec::new() })
    }

    /// As `new`, for a manifest that was pinned by its hash, `H` over all of its bytes (12.10).
    pub fn with_hash(manifest: &[u8], hash: &[u8; 64]) -> Result<Reader, Refused> {
        if h(manifest) != *hash {
            return Err(no(Check::ManifestPinned));
        }
        Reader::new(manifest)
    }

    // ---------------------------------------------------------------- 10.3: manifests

    /// Takes the next manifest, from the bytes of a `ManifestMessage` (12.11).
    ///
    /// 10.3: "A reader MUST accept only the next manifest: numbered one above the one it
    /// holds, naming the hash of the one it holds, dated later, and signed by a threshold of
    /// the governance keys of the one it holds", and "MUST refuse a manifest that 10.10 does
    /// not allow."
    pub fn accept_manifest(&mut self, message: &[u8]) -> Result<u32, Refused> {
        // The decoder makes the first four checks of "What a manifest may name" (10.10), and
        // the orders of 12.10.
        let msg = l5::ManifestMessage::decode(message)?;
        let (new, held) = (&msg.manifest, &self.manifest);
        let bytes = new.to_bytes_unchecked();
        let signed = new.signed_message();
        // 10.3: "Two manifests under one number ... both validly signed, mean governance has
        // signed twice. The reader keeps what it holds and tells its owner. A reader that
        // holds only the manifest it began with has no keys to check a second manifest of that
        // number by. It refuses that one as not the next, and tells nobody."
        if new.version == held.version && bytes != self.manifest_bytes && self.parent.as_ref().is_some_and(|parent| enough(parent, &signed, &msg.signatures)) {
            let alarm = Alarm::TwoManifests { version: held.version };
            if !self.alarms.contains(&alarm) {
                self.alarms.push(alarm);
            }
        }
        if held.version.checked_add(1) != Some(new.version) {
            return Err(no(Check::ManifestNumber));
        }
        if new.prev.0 != h(&self.manifest_bytes) {
            return Err(no(Check::ManifestPrev));
        }
        if new.issued_at <= held.issued_at {
            return Err(no(Check::ManifestDate));
        }
        if !enough(held, &signed, &msg.signatures) {
            return Err(no(Check::ManifestSignatures));
        }
        // 10.10: "It names every centre that the manifest before named. A centre that stops is
        // suspended, for good if need be, and never dropped."
        if held.centres.iter().any(|old| !new.centres.iter().any(|c| c.centre_id == old.centre_id)) {
            return Err(no(Check::ManifestCentres));
        }
        // 10.10: "It names witnesses if the manifest before did."
        if !held.witnesses.is_empty() && new.witnesses.is_empty() {
            return Err(no(Check::ManifestWitnesses));
        }
        let version = new.version;
        self.parent = Some(std::mem::replace(&mut self.manifest, msg.manifest));
        self.manifest_bytes = bytes;
        // "When a reader takes a new manifest it MUST drop every snapshot it holds, and fetch
        // again." The newest of each centre stays, as a number, a time and a proof to show:
        // nothing is read under it until it is accepted again. "The table a reader holds stays
        // in force when the reader takes a new manifest".
        for c in &mut self.centres {
            (c.held, c.witnessed) = (false, false);
        }
        Ok(version)
    }

    // ---------------------------------------------------------------- 10.3: the policy table

    /// Takes a newer policy table, from the bytes of a `PolicyMessage` (12.11).
    ///
    /// 10.3: "A reader MUST accept a table only if it names the number of the manifest the
    /// reader holds and is signed by a threshold of that manifest's governance keys. It MUST
    /// be numbered above the table held, and dated later." "Neither a manifest nor a policy
    /// table is held to the reader's clock."
    pub fn accept_policy(&mut self, message: &[u8]) -> Result<u32, Refused> {
        let msg = l5::PolicyMessage::decode(message)?;
        let new = &msg.table;
        let bytes = new.to_bytes_unchecked();
        if new.manifest_version != self.manifest.version {
            return Err(no(Check::TableManifest));
        }
        if !enough(&self.manifest, &new.signed_message(), &msg.signatures) {
            return Err(no(Check::TableSignatures));
        }
        match &self.table {
            Some((held, held_bytes)) => {
                // 10.3: "two policy tables under one number, both validly signed, mean
                // governance has signed twice. The reader keeps what it holds and tells its
                // owner."
                if new.version == held.version && bytes != *held_bytes {
                    let alarm = Alarm::TwoTables { version: held.version };
                    if !self.alarms.contains(&alarm) {
                        self.alarms.push(alarm);
                    }
                }
                if new.version <= held.version {
                    return Err(no(Check::TableNumber));
                }
                if new.issued_at <= held.issued_at {
                    return Err(no(Check::TableDate));
                }
            }
            // "A reader that has taken no table holds number 0". Number 0 is not above it.
            None => {
                if new.version == 0 {
                    return Err(no(Check::TableNumber));
                }
            }
        }
        let version = new.version;
        self.table = Some((msg.table, bytes));
        Ok(version)
    }

    // ---------------------------------------------------------------- 10.3: snapshots

    fn view(&self, centre_id: u16) -> Option<&CentreView> {
        self.centres.iter().find(|c| c.centre_id == centre_id)
    }

    /// Changes what is held of a centre, which is made if nothing was held.
    fn change(&mut self, centre_id: u16, f: impl FnOnce(&mut CentreView)) {
        let at = match self.centres.iter().position(|c| c.centre_id >= centre_id) {
            Some(i) if self.centres.get(i).is_some_and(|c| c.centre_id == centre_id) => i,
            Some(i) => {
                self.centres.insert(i, CentreView { centre_id, newest: None, held: false, witnessed: false, stopped: None });
                i
            }
            None => {
                self.centres.push(CentreView { centre_id, newest: None, held: false, witnessed: false, stopped: None });
                self.centres.len() - 1
            }
        };
        if let Some(view) = self.centres.get_mut(at) {
            f(view);
        }
    }

    /// Rule 1 of 10.3, for anything read of a centre: "Its centre is active in the manifest
    /// the reader holds, and the reader has not stopped using that centre". 12.1: "A reader
    /// treats every value but 1 as not active".
    fn in_use(&self, centre_id: u16) -> Result<&l5::ManifestCentre, Refused> {
        let centre = self.manifest.centres.iter().find(|c| c.centre_id == centre_id && c.status == 1).ok_or(no(Check::CentreNotActive))?;
        if self.view(centre_id).is_some_and(|c| c.stopped.is_some()) {
            return Err(no(Check::CentreStopped));
        }
        Ok(centre)
    }

    /// 10.3 and 10.6: whether a quorum of the witnesses of the manifest held signed this
    /// snapshot under that manifest. "A signature made under any other manifest MUST NOT be
    /// counted. Under a manifest that names no witnesses, nothing is witnessed." 12.11: the
    /// signatures are in strictly ascending order of `witness_id`, so no witness counts twice.
    fn witnessed(&self, snapshot: &l5::Snapshot, signatures: &[l5::WitnessSignature]) -> bool {
        let message = snapshot.witness_message(&h(&self.manifest_bytes));
        let good = signatures
            .iter()
            .filter(|s| self.manifest.witnesses.iter().find(|w| w.witness_id == s.witness_id).is_some_and(|w| l5::verify(&w.key.0, &message, &s.signature.0).is_ok()))
            .count();
        self.manifest.quorum >= 1 && good >= usize::from(self.manifest.quorum)
    }

    /// Takes a centre's snapshot, from the bytes of a `SnapshotMessage` (12.11), at the time
    /// `now` of the device's clock. 10.3: "A reader MUST refuse a snapshot unless all of these
    /// hold", the six rules.
    ///
    /// `need_witnesses`: the caller reads for profile F, which "needs witnessed snapshots"
    /// (10.3, 10.8), and takes no other. Without it a snapshot signed by the centre alone is
    /// taken, and `Accepted.witnessed` says which it was.
    ///
    /// 10.3 lets a reader that has counted a quorum on a snapshot go on counting it witnessed
    /// when it is shown again with fewer signatures. This reader does not: it counts what it
    /// is shown, each time.
    pub fn accept_snapshot(&mut self, message: &[u8], now: u64, need_witnesses: bool) -> Result<Accepted, Refused> {
        let shown = l5::SnapshotMessage::decode(message)?.shown;
        let s = &shown.snapshot;
        // Rule 1.
        let centre = self.in_use(s.centre_id)?;
        // Rule 2: "It names no newer manifest than the reader holds."
        if s.manifest_version > self.manifest.version {
            return Err(no(Check::ManifestBehind));
        }
        // Rule 3. 12.11: a witness "leaves out the centre's where it has not checked it", and
        // a snapshot that comes without it is not one the centre is shown to have signed.
        let signature = shown.signature.as_ref().ok_or(no(Check::SnapshotSignature))?;
        if l5::verify(&centre.key.0, &s.signed_message(), &signature.0).is_err() {
            return Err(no(Check::SnapshotSignature));
        }
        let signed = Signed { snapshot: s.clone(), signature: signature.0.clone() };
        let newest = self.view(s.centre_id).and_then(|c| c.newest.clone());
        // 10.3, proof of misbehaviour: "Two snapshots under one number, or a snapshot numbered
        // one above the newest held that names another parent, both signed by the centre, are
        // proof that the centre keeps two histories. The second is held to this much: its
        // centre is active and not stopped (rule 1), it names no newer manifest than the
        // reader holds, and the centre's signature verifies under the key that manifest gives.
        // Its date, its table and the hash it names for the manifest are not asked."
        if let Some(held) = &newest {
            let same_number = s.seq == held.snapshot.seq && *s != held.snapshot;
            let other_parent = held.snapshot.seq.checked_add(1) == Some(s.seq) && s.prev.0 != held.snapshot.hash();
            if same_number || other_parent {
                // "A reader that sees them MUST keep both with their signatures, stop using
                // that centre, and tell its owner."
                let (centre_id, held) = (s.centre_id, held.clone());
                self.change(centre_id, |view| {
                    view.stopped = Some((held, signed));
                    (view.held, view.witnessed) = (false, false);
                });
                self.alarms.push(Alarm::TwoHistories { centre_id });
                return Err(no(Check::TwoHistories));
            }
        }
        // Rule 2: "If it names the same number, it names the same hash."
        if s.manifest_version == self.manifest.version && s.manifest_hash.0 != h(&self.manifest_bytes) {
            return Err(no(Check::SnapshotManifest));
        }
        // Rule 4: "It is no more than 24 hours old, and is dated no more than 300 seconds
        // ahead of the reader's clock."
        if s.time > now.saturating_add(SKEW) {
            return Err(no(Check::SnapshotAhead));
        }
        if now > s.time.saturating_add(SNAPSHOT_AGE) {
            return Err(no(Check::SnapshotOld));
        }
        // Rule 5: "Its number is not below the highest the reader has accepted from that
        // centre. If its number is higher, its time is later."
        if let Some(held) = &newest {
            if s.seq < held.snapshot.seq {
                return Err(no(Check::SnapshotNumber));
            }
            if s.seq > held.snapshot.seq && s.time <= held.snapshot.time {
                return Err(no(Check::SnapshotTime));
            }
        }
        // Rule 6: "It names no newer policy table than the reader holds. If it names the same
        // number, it names the same hash." "A snapshot that names table 0 is compared with no
        // hash."
        let (table_version, table_hash) = self.table.as_ref().map_or((0, [0; 64]), |(t, bytes)| (t.version, h(bytes)));
        if s.policy_version > table_version {
            return Err(no(Check::TableBehind));
        }
        if s.policy_version == table_version && table_version != 0 && s.policy_hash.0 != table_hash {
            return Err(no(Check::SnapshotTable));
        }
        let witnessed = self.witnessed(s, &shown.witness_signatures);
        if need_witnesses && !witnessed {
            return Err(no(Check::NotWitnessed));
        }
        let accepted = Accepted { centre_id: s.centre_id, seq: s.seq, time: s.time, witnessed };
        self.change(accepted.centre_id, |view| (view.newest, view.held, view.witnessed) = (Some(signed), true, witnessed));
        Ok(accepted)
    }

    /// The snapshot of a centre that the reader may act on at `now`: one it accepted under the
    /// manifest it holds, from a centre that is active there and not stopped, and no more than
    /// 24 hours old. 10.3: "A reader MUST NOT act on a snapshot more than 24 hours old."
    fn acted_on(&self, centre_id: u16, now: u64) -> Result<(&l5::Snapshot, bool), Refused> {
        self.in_use(centre_id)?;
        let view = self.view(centre_id).filter(|c| c.held).ok_or(no(Check::NoSnapshot))?;
        let newest = view.newest.as_ref().ok_or(no(Check::NoSnapshot))?;
        if now > newest.snapshot.time.saturating_add(SNAPSHOT_AGE) {
            return Err(no(Check::SnapshotOld));
        }
        Ok((&newest.snapshot, view.witnessed))
    }

    /// The snapshot of a centre that the reader may act on at `now`, and whether a quorum of
    /// the witnesses of the manifest held signed it. Every condition is asked at `now`: the
    /// centre is active in the manifest held and not stopped, the snapshot was accepted under
    /// that manifest, and it is no more than 24 hours old by the caller's clock (10.3). A
    /// caller that holds this need not fetch the snapshot again before it reads a proof.
    pub fn usable(&self, centre_id: u16, now: u64) -> Result<Accepted, Refused> {
        let (snapshot, witnessed) = self.acted_on(centre_id, now)?;
        Ok(Accepted { centre_id, seq: snapshot.seq, time: snapshot.time, witnessed })
    }

    // ---------------------------------------------------------------- 10.4: an entry

    /// What a proof shows of a site's entry under the snapshot held of a centre (10.4): the
    /// entry, or `None` where the two leaves show that the centre holds no such site.
    pub fn entry(&self, centre_id: u16, site_id: &[u8; 16], proof: &l5::Proof, now: u64) -> Result<Option<l5::SiteEntry>, Refused> {
        let (snapshot, _) = self.acted_on(centre_id, now)?;
        // 12.11: "A proof carries no count of leaves. Whoever checks it takes `n` from the
        // snapshot whose signature it has checked".
        match proved(&snapshot.root.0, snapshot.n, site_id, proof)? {
            Some(value) => Ok(Some(l5::SiteEntry::decode(&value)?)),
            None => Ok(None),
        }
    }

    /// Reads a centre's `SiteAnswer` for `site_id` (12.11): "it checks that the answer names
    /// the centre it asked and the snapshot it holds, fetching the snapshot again if not, and,
    /// of a centre's answer, that the proof shows the key present where `present` is 1 and
    /// absent where it is 0 (section 10.4)."
    pub fn read_answer(&self, asked: u16, site_id: &[u8; 16], answer: &[u8], now: u64) -> Result<Answer, Refused> {
        let answer = l5::SiteAnswer::decode(answer)?;
        if answer.centre_id != asked {
            return Err(no(Check::AnswerCentre));
        }
        let (snapshot, _) = self.acted_on(asked, now)?;
        if answer.seq != snapshot.seq {
            return Err(no(Check::AnswerSnapshot));
        }
        let entry = self.entry(asked, site_id, &answer.proof, now)?;
        if entry.is_some() != (answer.present == 1) {
            return Err(no(Check::AnswerPresent));
        }
        Ok(Answer { entry, signed: answer.signed })
    }

    // ---------------------------------------------------------------- 10.8: the pin

    fn pin_of(&self, site_id: &[u8; 16]) -> Result<&Pin, Refused> {
        self.pins.iter().find(|p| &p.site_id == site_id).ok_or(no(Check::NotPinned))
    }

    fn two_records(&mut self, site_id: [u8; 16], version: u32) -> Refused {
        let alarm = Alarm::TwoRecords { site_id, version };
        if !self.alarms.contains(&alarm) {
            self.alarms.push(alarm);
        }
        no(Check::TwoRecords)
    }

    /// Pins a site's identity key (7.2, 10.8).
    ///
    /// `profile` is the profile the pin is made under: "The profile is fixed before any answer
    /// is read." `answers` holds, for each centre the device will use, the bytes of that
    /// centre's `SiteAnswer` for the site, under the snapshot the reader holds of it. `own` is
    /// the `SignedRecord` the site itself served at its own URL, where the caller fetched it
    /// over certificate-authenticated TLS, and `None` where it could not.
    ///
    /// 10.8: "It MUST refuse to pin unless all of these hold", the six rules. On success the
    /// device "pins the identity key, and keeps the record with the highest version", with
    /// the certificates that came with the answers and that the record lists.
    pub fn pin(&mut self, site_id: &[u8; 16], profile: u8, answers: &[(u16, &[u8])], own: Option<&[u8]>, now: u64) -> Result<PinReport, Refused> {
        if profile != FEDERATED && profile != TRUSTED {
            return Err(Refused::Input("profile"));
        }
        // "A site pinned under profile T MAY be pinned again under profile F, to the same
        // key." "No other second pin is made."
        let again = self.pins.iter().find(|p| &p.site_id == site_id).cloned();
        if again.as_ref().is_some_and(|p| !(profile == FEDERATED && p.report.profile == TRUSTED)) {
            return Err(no(Check::Pinned));
        }
        // "From every centre it will use": one answer from each, and at least one centre.
        if answers.is_empty() || answers.len() > 255 || answers.iter().enumerate().any(|(i, (c, _))| answers.iter().take(i).any(|(other, _)| other == c)) {
            return Err(no(Check::PinCentres));
        }
        let mut witnessed = true;
        let mut operators: Vec<u16> = Vec::new();
        for (centre_id, _) in answers {
            let operator = self.in_use(*centre_id)?.operator_id;
            if !operators.contains(&operator) {
                operators.push(operator);
            }
            witnessed &= self.acted_on(*centre_id, now)?.1;
        }
        if profile == FEDERATED {
            // "Under profile F the answers MUST come from two centres or more with different
            // operators, and every snapshot MUST be witnessed."
            if operators.len() < 2 {
                return Err(no(Check::PinOperators));
            }
            if !witnessed {
                return Err(no(Check::PinWitnessed));
            }
        }
        // The record with the highest version, and the certificates that came with any.
        let mut best: Option<l5::SiteRecord> = None;
        let mut carried: Vec<l5::OnlineKeyCert> = Vec::new();
        for (centre_id, bytes) in answers {
            let answer = self.read_answer(*centre_id, site_id, bytes, now)?;
            // Rule 1: "Every entry is present and active." A centre that shows the site sends
            // its record (12.11), and an answer without one gives nothing to pin.
            let (Some(entry), Some(signed)) = (answer.entry, answer.signed) else { return Err(no(Check::EntryAbsent)) };
            // 12.10: "`status` is 1 for active and 2 for suspended." 10.7: "a device pins no
            // site whose entry is suspended".
            if entry.status != 1 {
                return Err(no(Check::EntrySuspended));
            }
            let record = signed.record;
            // Rule 2: "Every record is for this site, and is signed by the identity key it
            // carries."
            if record.site_id.0 != *site_id {
                return Err(no(Check::RecordSite));
            }
            if l5::verify(&record.identity.0, &record.signed_message(), &signed.signature.0).is_err() {
                return Err(no(Check::RecordSignature));
            }
            // Rule 3: "Every entry names that identity key."
            if entry.identity_hash.0 != record.identity_hash() {
                return Err(no(Check::EntryIdentity));
            }
            // Rule 4: "All the centres name one identity key."
            if best.as_ref().is_some_and(|b| b.identity != record.identity) {
                return Err(no(Check::CentresDisagree));
            }
            // Rule 6: "Each record is the one its entry names, by its hash, or has a higher
            // version than the entry gives." "An older one, or another under the same number,
            // is not."
            if entry.record_hash.0 != record.hash() && record.version <= entry.record_version {
                return Err(no(Check::RecordStale));
            }
            // "Two records under one number, both signed by the identity key ... A device that
            // sees both MUST take neither, and tells its owner."
            if best.as_ref().is_some_and(|b| b.version == record.version && *b != record) {
                return Err(self.two_records(*site_id, record.version));
            }
            carried.extend(signed.certificates);
            if best.as_ref().is_none_or(|b| record.version > b.version) {
                best = Some(record);
            }
        }
        let mut best = best.ok_or(no(Check::PinCentres))?;
        // Rule 5: "Where the device could ask the site itself over certificate-authenticated
        // TLS, that answer names the same key." The answer is the site's record under its
        // identity key (the HTTP profile, 7.1), and is held to rule 2 as a centre's is.
        let mut site_asked = false;
        if let Some(bytes) = own {
            let signed = l5::SignedRecord::decode(bytes)?;
            let record = signed.record;
            if record.site_id.0 != *site_id {
                return Err(no(Check::RecordSite));
            }
            if l5::verify(&record.identity.0, &record.signed_message(), &signed.signature.0).is_err() {
                return Err(no(Check::RecordSignature));
            }
            if record.identity != best.identity {
                return Err(no(Check::SiteDisagrees));
            }
            if record.version == best.version && record != best {
                return Err(self.two_records(*site_id, record.version));
            }
            // "And keeps the record with the highest version": the site's own may be it.
            if record.version > best.version {
                carried.extend(signed.certificates);
                best = record;
            }
            // 11.3: while a break is declared, "First pinning of a site identity on the
            // strength of a TLS check is suspended." The answer was compared, and it is not
            // counted among the checks the pin passed.
            site_asked = !self.table().declared_break;
        }
        if let Some(pin) = &again {
            // "If the centres then show another key, the device refuses and tells its owner."
            if best.identity.0 != pin.identity {
                let alarm = Alarm::AnotherKey { site_id: *site_id };
                if !self.alarms.contains(&alarm) {
                    self.alarms.push(alarm);
                }
                return Err(no(Check::PinnedKey));
            }
            if best.version == pin.record.version && best != pin.record {
                return Err(self.two_records(*site_id, best.version));
            }
        }
        let report = PinReport { profile, centres: answers.len() as u8, site_asked, witnessed };
        // "The device pins the identity key, and keeps the record with the highest version."
        let (record, mut certificates) = match again {
            Some(pin) if pin.record.version >= best.version => (pin.record, pin.certificates),
            _ => (best, Vec::new()),
        };
        // 12.11: "A certificate the record does not list is ignored." So is one that the
        // identity key did not sign for this site: it is no certificate of the record's.
        for cert in carried {
            if let Ok(cert_id) = certified(&record, &cert) {
                if !certificates.iter().any(|held| held.cert_id() == cert_id) {
                    certificates.push(cert);
                }
            }
        }
        let identity = record.identity.0;
        self.pins.retain(|p| &p.site_id != site_id);
        self.pins.push(Pin { site_id: *site_id, identity, report, record, certificates });
        Ok(report)
    }

    // ---------------------------------------------------------------- 10.8: after the pin

    /// Takes a newer record of a pinned site, from the bytes of a `SignedRecord` (12.11),
    /// wherever it came from. Returns the version now held.
    ///
    /// 10.8: "A record signed by the pinned key and numbered above the one held is taken from
    /// anywhere, with no proof. The device takes the site's policy from it (section 7.1). A
    /// record that is not newer is refused." 10.11: "A device does not check `issued_at` of a
    /// `SiteRecord`."
    pub fn update(&mut self, signed: &[u8]) -> Result<u32, Refused> {
        let signed = l5::SignedRecord::decode(signed)?;
        let record = signed.record;
        let pin = self.pin_of(&record.site_id.0)?;
        if record.identity.0 != pin.identity {
            return Err(no(Check::RecordIdentity));
        }
        if l5::verify(&record.identity.0, &record.signed_message(), &signed.signature.0).is_err() {
            return Err(no(Check::RecordSignature));
        }
        // "Two records under one number, both signed by the identity key, are that key's
        // holder showing different readers different things. A device that sees both MUST take
        // neither, and tells its owner." The one it holds it took before it saw the other.
        if record.version == pin.record.version && record != pin.record {
            return Err(self.two_records(record.site_id.0, record.version));
        }
        if record.version <= pin.record.version {
            return Err(no(Check::RecordNotNewer));
        }
        let version = record.version;
        let site_id = record.site_id.0;
        let pin = self.pins.iter_mut().find(|p| p.site_id == site_id).ok_or(no(Check::NotPinned))?;
        // 10.8: "A site retires an online key by publishing a record that no longer lists its
        // certificate."
        pin.certificates.retain(|held| record.cert_ids.iter().any(|listed| listed.0 == held.cert_id()));
        for cert in signed.certificates {
            if let Ok(cert_id) = certified(&record, &cert) {
                if !pin.certificates.iter().any(|held| held.cert_id() == cert_id) {
                    pin.certificates.push(cert);
                }
            }
        }
        pin.record = record;
        Ok(version)
    }

    // ---------------------------------------------------------------- 10.8: online keys

    /// The online key a certificate gives for a pinned site at `now`, from the bytes of an
    /// `OnlineKeyCert` (12.10). 10.8: "A holder of the site's record MUST refuse an
    /// `OnlineKeyCert` unless" the five things hold.
    pub fn online_key(&self, site_id: &[u8; 16], certificate: &[u8], now: u64) -> Result<OnlineKey, Refused> {
        let cert = l5::OnlineKeyCert::decode(certificate)?;
        let cert_id = certified(&self.pin_of(site_id)?.record, &cert)?;
        in_date(&cert, now)?;
        Ok(OnlineKey { cert_id, sig_alg: cert.sig_alg, public_key: cert.online_key.0.to_vec() })
    }

    /// Keeps a certificate of a pinned site, fetched by its `cert_id` (5.5: "Certificates are
    /// referenced by `cert_id` and fetched once"). It is held to every rule of 10.8 that no
    /// clock enters. Whether it is in date is asked when it is used (`online_keys`).
    pub fn certificate(&mut self, site_id: &[u8; 16], certificate: &[u8]) -> Result<[u8; 16], Refused> {
        let cert = l5::OnlineKeyCert::decode(certificate)?;
        let cert_id = certified(&self.pin_of(site_id)?.record, &cert)?;
        let pin = self.pins.iter_mut().find(|p| &p.site_id == site_id).ok_or(no(Check::NotPinned))?;
        if !pin.certificates.iter().any(|held| held.cert_id() == cert_id) {
            pin.certificates.push(cert);
        }
        Ok(cert_id)
    }

    /// The online keys of a pinned site that are in date at `now`, from the certificates the
    /// device holds. These are what a first-contact response may be signed by (7.5).
    pub fn online_keys(&self, site_id: &[u8; 16], now: u64) -> Vec<OnlineKey> {
        let Ok(pin) = self.pin_of(site_id) else { return Vec::new() };
        let usable = pin.certificates.iter().filter(|cert| certified(&pin.record, cert).is_ok() && in_date(cert, now).is_ok());
        usable.map(|cert| OnlineKey { cert_id: cert.cert_id(), sig_alg: cert.sig_alg, public_key: cert.online_key.0.to_vec() }).collect()
    }

    /// The certificates the record of a pinned site lists and the device does not hold, by
    /// their `cert_id`.
    pub fn certificates_missing(&self, site_id: &[u8; 16]) -> Vec<[u8; 16]> {
        let Ok(pin) = self.pin_of(site_id) else { return Vec::new() };
        pin.record.cert_ids.iter().map(|listed| listed.0).filter(|id| !pin.certificates.iter().any(|held| held.cert_id() == *id)).collect()
    }

    // ---------------------------------------------------------------- what the device takes

    /// Who runs each centre, and which centres are in use (10.8: "From the manifest it takes
    /// who operates each centre"). 7.5, check 6: a ticket is from "a centre that is active in
    /// the manifest the device holds, and that the device has not stopped using". A centre the
    /// reader stopped using is given as not active, under every later manifest too (10.3: "It
    /// stays stopped under every later manifest, whatever snapshot key the centre is then
    /// given").
    pub fn operators(&self) -> Operators {
        let stopped = self.stopped();
        Operators::with_status(&self.manifest.centres.iter().map(|c| (c.centre_id, c.operator_id, if stopped.contains(&c.centre_id) { 2 } else { c.status })).collect::<Vec<_>>())
    }

    /// The policy table held, as the state machine takes it (10.8: "From the policy table it
    /// takes which key exchanges are trusted and which centres were breached"). 10.3: "A
    /// reader that has taken no table holds number 0: no centre is compromised, no break is
    /// declared, and of the key exchanges of section 5.9 only identifier 1 is trusted."
    pub fn table(&self) -> PolicyTable {
        match &self.table {
            Some((table, _)) => PolicyTable::from(table),
            None => PolicyTable { version: 0, trusted_kex: 0b10, declared_break: false, breaches: Vec::new() },
        }
    }

    /// What the state machine needs of a pinned site before it pairs (7.1, 7.2, 7.3): the
    /// hash of the pinned identity key, the policy of the record held and its version.
    pub fn site_input(&self, site_id: &[u8; 16]) -> Result<SiteInput, Refused> {
        let pin = self.pin_of(site_id)?;
        Ok(SiteInput { site_id: *site_id, identity_hash: pin.record.identity_hash(), policy: SitePolicy::from(&pin.record), record_version: pin.record.version })
    }

    /// 10.8: "A first contact under profile F (section 7.5) needs a pin made on those terms."
    /// Whether the pin of `site_id` allows a request under `profile`.
    pub fn pin_allows(&self, site_id: &[u8; 16], profile: u8) -> Result<(), Refused> {
        let pin = self.pin_of(site_id)?;
        if profile == FEDERATED && pin.report.profile != FEDERATED {
            return Err(no(Check::PinProfile));
        }
        Ok(())
    }

    // ---------------------------------------------------------------- views

    /// `H` of the manifest the reader began with.
    pub fn began_with(&self) -> [u8; 64] {
        self.began_with
    }

    /// The manifest held.
    pub fn manifest(&self) -> &l5::Manifest {
        &self.manifest
    }

    /// `H` of the manifest held (12.10).
    pub fn manifest_hash(&self) -> [u8; 64] {
        h(&self.manifest_bytes)
    }

    /// The policy table held, or `None` for table 0.
    pub fn policy_table(&self) -> Option<&l5::PolicyTable> {
        self.table.as_ref().map(|(table, _)| table)
    }

    /// The snapshot held of a centre under the manifest held, if any: its number, its time
    /// and whether it is witnessed. It may be out of date.
    pub fn snapshot(&self, centre_id: u16) -> Option<Accepted> {
        let view = self.view(centre_id).filter(|c| c.held)?;
        view.newest.as_ref().map(|n| Accepted { centre_id, seq: n.snapshot.seq, time: n.snapshot.time, witnessed: view.witnessed })
    }

    /// 10.3: the number and the time of the newest snapshot ever accepted from a centre, under
    /// this manifest or an earlier one.
    pub fn newest(&self, centre_id: u16) -> Option<(u64, u64)> {
        self.view(centre_id)?.newest.as_ref().map(|n| (n.snapshot.seq, n.snapshot.time))
    }

    /// The centres the reader has stopped using, in ascending order.
    pub fn stopped(&self) -> Vec<u16> {
        self.centres.iter().filter(|c| c.stopped.is_some()).map(|c| c.centre_id).collect()
    }

    /// 10.3: the two snapshots that show a centre keeps two histories, each as its 292 bytes
    /// and then its centre's signature. The first is the one the reader held.
    pub fn two_histories(&self, centre_id: u16) -> Option<(Vec<u8>, Vec<u8>)> {
        self.view(centre_id)?.stopped.as_ref().map(|(a, b)| (a.bytes(), b.bytes()))
    }

    /// What the owner has not been told yet.
    pub fn alarms(&self) -> &[Alarm] {
        &self.alarms
    }

    /// The owner has been told.
    pub fn take_alarms(&mut self) -> Vec<Alarm> {
        std::mem::take(&mut self.alarms)
    }

    /// The sites pinned, in the order they were pinned.
    pub fn pinned(&self) -> Vec<[u8; 16]> {
        self.pins.iter().map(|p| p.site_id).collect()
    }

    /// Which checks the pin of a site passed (10.8).
    pub fn pin_report(&self, site_id: &[u8; 16]) -> Option<PinReport> {
        self.pin_of(site_id).ok().map(|p| p.report)
    }

    /// The record held of a pinned site.
    pub fn record(&self, site_id: &[u8; 16]) -> Option<&l5::SiteRecord> {
        self.pin_of(site_id).ok().map(|p| &p.record)
    }

    // ---------------------------------------------------------------- the stored form

    /// Everything the reader holds. The encoding is this crate's own. Nothing in it is
    /// secret, and all of it must survive a restart: a reader that forgot the newest snapshot
    /// of a centre could be walked back, and one that forgot a centre it had stopped using
    /// would use it again.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.put(MAGIC);
        w.u8(VERSION);
        w.put(self.began_with);
        w.bytes32(&self.manifest_bytes);
        w.u8(u8::from(self.parent.is_some()));
        if let Some(parent) = &self.parent {
            w.bytes32(&parent.to_bytes_unchecked());
        }
        w.u8(u8::from(self.table.is_some()));
        if let Some((_, bytes)) = &self.table {
            w.bytes32(bytes);
        }
        w.u32(self.centres.len() as u32);
        for c in &self.centres {
            w.u16(c.centre_id);
            w.u8(u8::from(c.newest.is_some()));
            if let Some(newest) = &c.newest {
                w.put(newest.bytes());
            }
            w.u8(u8::from(c.held));
            w.u8(u8::from(c.witnessed));
            w.u8(u8::from(c.stopped.is_some()));
            if let Some((a, b)) = &c.stopped {
                w.put(a.bytes());
                w.put(b.bytes());
            }
        }
        w.u32(self.pins.len() as u32);
        for p in &self.pins {
            w.put(p.site_id);
            w.put(p.identity);
            w.u8(p.report.profile);
            w.u8(p.report.centres);
            w.u8(u8::from(p.report.site_asked));
            w.u8(u8::from(p.report.witnessed));
            w.bytes32(&p.record.to_bytes_unchecked());
            w.u8(p.certificates.len() as u8);
            for cert in &p.certificates {
                w.put(cert.to_bytes_unchecked());
            }
        }
        w.u32(self.alarms.len() as u32);
        for a in &self.alarms {
            match a {
                Alarm::TwoHistories { centre_id } => {
                    w.u8(1);
                    w.u16(*centre_id);
                }
                Alarm::TwoManifests { version } => {
                    w.u8(2);
                    w.u32(*version);
                }
                Alarm::TwoTables { version } => {
                    w.u8(3);
                    w.u32(*version);
                }
                Alarm::TwoRecords { site_id, version } => {
                    w.u8(4);
                    w.put(*site_id);
                    w.u32(*version);
                }
                Alarm::AnotherKey { site_id } => {
                    w.u8(5);
                    w.put(*site_id);
                }
            }
        }
        w.0
    }

    /// Reads a stored reader. Refuses anything `to_bytes` would not have written, and never
    /// panics.
    pub fn from_bytes(b: &[u8]) -> Result<Reader, Refused> {
        Self::read(b).map_err(|e| match e {
            Refused::Malformed(what) | Refused::Stored(what) => Refused::Stored(what),
            _ => Refused::Stored("layer 5"),
        })
    }

    fn read(b: &[u8]) -> Result<Reader, Refused> {
        const MAX: usize = 1 << 20;
        let flag = |r: &mut In| -> Result<bool, Refused> {
            match r.u8()? {
                0 => Ok(false),
                1 => Ok(true),
                _ => Err(Refused::Stored("flag")),
            }
        };
        let signed = |r: &mut In| -> Result<Signed, Refused> { Ok(Signed { snapshot: l5::Snapshot::decode(r.take(SNAPSHOT_LEN)?)?, signature: r.take(SIG1_LEN)?.to_vec() }) };
        let mut r = In::new(b);
        if r.take(4)? != MAGIC {
            return Err(Refused::Stored("not a reader of layer 5"));
        }
        if r.u8()? != VERSION {
            return Err(Refused::Stored("version"));
        }
        let began_with = r.arr::<64>()?.0;
        let manifest_bytes = r.bytes32(MAX)?.0;
        let manifest = l5::Manifest::decode(&manifest_bytes)?;
        let parent = if flag(&mut r)? { Some(l5::Manifest::decode(&r.bytes32(MAX)?.0)?) } else { None };
        let table = if flag(&mut r)? {
            let bytes = r.bytes32(MAX)?.0;
            Some((l5::PolicyTable::decode(&bytes)?, bytes))
        } else {
            None
        };
        let mut centres: Vec<CentreView> = Vec::new();
        for _ in 0..r.u32()? {
            let centre_id = r.u16()?;
            let newest = if flag(&mut r)? { Some(signed(&mut r)?) } else { None };
            let (held, witnessed) = (flag(&mut r)?, flag(&mut r)?);
            let stopped = if flag(&mut r)? { Some((signed(&mut r)?, signed(&mut r)?)) } else { None };
            // What `to_bytes` writes is in strictly ascending order of centre, a snapshot is
            // its own centre's, and nothing is held or witnessed where there is no snapshot.
            if centres.last().is_some_and(|last| last.centre_id >= centre_id) || newest.as_ref().is_some_and(|n| n.snapshot.centre_id != centre_id) || ((held || witnessed) && newest.is_none()) || (witnessed && !held) {
                return Err(Refused::Stored("centres"));
            }
            centres.push(CentreView { centre_id, newest, held, witnessed, stopped });
        }
        let mut pins: Vec<Pin> = Vec::new();
        for _ in 0..r.u32()? {
            let (site_id, identity) = (r.arr::<16>()?.0, r.arr::<64>()?.0);
            let profile = match r.u8()? {
                p @ (FEDERATED | TRUSTED) => p,
                _ => return Err(Refused::Stored("profile")),
            };
            let report = PinReport { profile, centres: r.u8()?, site_asked: flag(&mut r)?, witnessed: flag(&mut r)? };
            let record = l5::SiteRecord::decode(&r.bytes32(MAX)?.0)?;
            let mut certificates = Vec::new();
            for _ in 0..r.u8()? {
                certificates.push(l5::OnlineKeyCert::decode(r.take(CERT_LEN)?)?);
            }
            if record.site_id.0 != site_id || record.identity.0 != identity || pins.iter().any(|p| p.site_id == site_id) {
                return Err(Refused::Stored("pins"));
            }
            pins.push(Pin { site_id, identity, report, record, certificates });
        }
        let mut alarms = Vec::new();
        for _ in 0..r.u32()? {
            alarms.push(match r.u8()? {
                1 => Alarm::TwoHistories { centre_id: r.u16()? },
                2 => Alarm::TwoManifests { version: r.u32()? },
                3 => Alarm::TwoTables { version: r.u32()? },
                4 => Alarm::TwoRecords { site_id: r.arr::<16>()?.0, version: r.u32()? },
                5 => Alarm::AnotherKey { site_id: r.arr::<16>()?.0 },
                _ => return Err(Refused::Stored("alarm")),
            });
        }
        r.end()?;
        Ok(Reader { began_with, manifest, manifest_bytes, parent, table, centres, pins, alarms })
    }
}
