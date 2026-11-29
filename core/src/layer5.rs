//! Sections 12.10 and 12.11 of Draft 0.8: every object layer 5 signs, a site's entry in a
//! registry, the tree a snapshot commits to, proofs, and the messages that carry them. Section
//! 10 says what each is for.
//!
//! The rules are those of `structs.rs`. A decoder applies every rule section 12 states and no
//! other (12.1). It has the bytes, and no key, no clock and no other object. So it never asks
//! whether a signature verifies, whether a time is in date, or whether a hash is that of
//! something it was not handed (12.10: "Whether a signature verifies is never a decoder's
//! question"). `encode` refuses what its own decoder would not read back identically.
//!
//! 12.1: in layer 5 as elsewhere, a structure inside another is decoded by all of its own
//! rules, its header included. `SiteEntry`, `SealMore`, `Leaf`, `Leaves`, `ProofLeaf`,
//! `ShownSnapshot` and `GovSignatures` have no header and no type (12.2), and each is read only
//! inside a structure that has one.
//!
//! A signature of this module has no length prefix and no `sig_alg` byte: it is always made by
//! a `sig_alg` 1 key, and is always 29,792 bytes (12.10).
//!
//! The first text of Draft 0.8 left eight places open in this module, and each was marked
//! `UNSAID:`. The revised text settles every one as it was read here. The marks are gone, and
//! each comment now names the sentence that decides.

use crate::kdf;
use crate::prim::{cat, h, label};
use crate::structs::{bad, wire_types, Wire};
use crate::wire::{range, ty, Blob, Reader, Writer, B16, B32, B64, SIG1_LEN};
use crate::Error;

/// 12.10: a `SiteEntry`, the value of a site's leaf, is 174 bytes.
pub const SITE_ENTRY_LEN: usize = 174;
/// 12.11: `depth` is 0 to 32.
pub const MAX_DEPTH: u8 = 32;
/// 12.10: the bytes of an `OnlineKeyCert`, an `OperatorGrant` and a `Withdrawal` that the
/// signature at their end covers.
pub const CERT_SIGNED_LEN: usize = 71;
pub const GRANT_SIGNED_LEN: usize = 56;
pub const WITHDRAWAL_SIGNED_LEN: usize = 126;

/// `registry` (12.11).
pub mod registry {
    /// The first leaf: a key of sixteen zero bytes and an empty value.
    pub const FIRST: u8 = 0;
    /// Sites: a `site_id`, and a `SiteEntry` of 174 bytes.
    pub const SITES: u8 = 1;
    /// The last leaf: a key of sixteen `0xFF` bytes and an empty value.
    pub const LAST: u8 = 255;
}

wire_types! {
    /// One witness of a `Manifest`: 68 bytes. `key` is its signing key.
    pub struct ManifestWitness {
        pub witness_id: u16,
        pub operator_id: u16,
        pub key: B64,
    }

    /// One centre of a `Manifest`: 69 bytes. `key` is its snapshot key. `status` is 1 for
    /// active and 2 for suspended, and a decoder accepts any value (12.1).
    pub struct ManifestCentre {
        pub centre_id: u16,
        pub operator_id: u16,
        pub status: u8,
        pub key: B64,
    }

    /// 12.10, type 0x40. 87 bytes, and 64 for each governance key, 68 for each witness and 69
    /// for each centre.
    pub struct Manifest {
        pub version: u32,
        pub issued_at: u64,
        pub prev: B64,
        pub threshold: u8,
        pub gov_keys: Vec<B64>,
        pub quorum: u8,
        pub witnesses: Vec<ManifestWitness>,
        pub centres: Vec<ManifestCentre>,
    }

    /// One breach of one centre: 18 bytes. `end` is `2^64 - 1` while the breach goes on.
    pub struct PolicyRow {
        pub centre_id: u16,
        pub start: u64,
        pub end: u64,
    }

    /// 12.10, type 0x41. 26 + 18 * count bytes.
    pub struct PolicyTable {
        pub version: u32,
        pub issued_at: u64,
        pub manifest_version: u32,
        pub kex_trusted: u16,
        pub flags: u8,
        pub rows: Vec<PolicyRow>,
    }

    /// 12.10, type 0x42. 292 bytes.
    pub struct Snapshot {
        pub centre_id: u16,
        pub seq: u64,
        pub time: u64,
        pub prev: B64,
        pub root: B64,
        pub n: u32,
        pub manifest_version: u32,
        pub manifest_hash: B64,
        pub policy_version: u32,
        pub policy_hash: B64,
    }

    /// 12.10, type 0x43. 117 + name length + 16 * count bytes. `name` is the bytes of the
    /// site's canonical service name, 1 to 255 of them.
    pub struct SiteRecord {
        pub site_id: B16,
        pub version: u32,
        pub issued_at: u64,
        pub name: Blob,
        pub sig_alg: u8,
        pub identity: B64,
        pub tolerance_f: u8,
        pub tolerance_t: u8,
        pub min_centres: u8,
        pub min_assurance: u8,
        pub max_age_days: u16,
        pub modes: u8,
        pub carriers: u8,
        pub grants_from: u64,
        pub cert_ids: Vec<B16>,
    }

    /// 12.10, type 0x44. 29,863 bytes. The signature covers the first 71.
    pub struct OnlineKeyCert {
        pub site_id: B16,
        pub sig_alg: u8,
        pub online_key: B32,
        pub not_before: u64,
        pub not_after: u64,
        pub signature: Blob,
    }

    /// 12.10, type 0x45. 29,848 bytes. The signature covers the first 56.
    pub struct OperatorGrant {
        pub site_id: B16,
        pub centre_id: u16,
        pub account_id: B16,
        pub issued_at: u64,
        pub not_after: u64,
        pub signature: Blob,
    }

    /// 12.10, type 0x46. 29,918 bytes. The signature covers the first 126.
    pub struct Withdrawal {
        pub site_id: B16,
        pub identity: B64,
        pub pending: B32,
        pub pending_from: u64,
        pub signature: Blob,
    }

    /// 12.10, type 0x47. 29,800 bytes. It names neither the snapshot nor the manifest.
    pub struct WitnessSignature {
        pub witness_id: u16,
        pub signature: Blob,
    }

    /// One announcement a witness serves, in a `SealMore`: 64 bytes.
    pub struct SealNotice {
        pub site_id: B16,
        pub pending: B32,
        pub pending_from: u64,
        pub since: u64,
    }

    /// 12.10. 76 + 64 * notices + 29,918 * objections bytes. It has no header: it is the
    /// `more` of a `WitnessSeal`.
    pub struct SealMore {
        pub checked_seq: u64,
        pub checked_hash: B64,
        pub notices: Vec<SealNotice>,
        pub objections: Vec<Withdrawal>,
    }

    /// 12.10, type 0x48. 29,878 bytes and the length of its `SealMore`.
    pub struct WitnessSeal {
        pub witness_id: u16,
        pub centre_id: u16,
        pub seq: u64,
        pub head: B64,
        pub more: SealMore,
        pub signature: Blob,
    }

    /// 12.10. 174 bytes: the value of a site's leaf. It has no header and no signature of its
    /// own, and no rule but its length (12.1).
    pub struct SiteEntry {
        pub status: u8,
        pub record_version: u32,
        pub record_hash: B64,
        pub identity_hash: B32,
        pub validated_at: u64,
        pub method: u8,
        pub g: u32,
        #[cfg_attr(feature = "serde", serde(rename = "E_eff"))]
        pub e_eff: u32,
        pub component_id: B16,
        pub pending: B32,
        pub pending_from: u64,
    }

    /// 12.11. `registry u8 || key(16) || value bytes<u16>`.
    pub struct Leaf {
        pub registry: u8,
        pub key: B16,
        pub value: Blob,
    }

    /// 12.11. `count u32 || count * Leaf`: every leaf of a tree, in order.
    #[cfg_attr(feature = "serde", serde(transparent))]
    pub struct Leaves(pub Vec<Leaf>);

    /// 12.11. `index u32 || Leaf || depth u8 || depth * { sibling(64) }`. The siblings are
    /// the leaf's path: the sibling hashes from the leaf to the root, lowest first.
    pub struct ProofLeaf {
        pub index: u32,
        #[cfg_attr(feature = "serde", serde(rename = "Leaf"))]
        pub leaf: Leaf,
        pub siblings: Vec<B64>,
    }

    /// 12.11, type 0x49. One leaf shows a key present. Two show a key absent.
    pub struct Proof {
        pub leaves: Vec<ProofLeaf>,
    }

    /// 12.11: a snapshot as it is shown. It has no header. The centre's signature is present
    /// exactly when bit 0 of `flags` is set, and the leaves exactly when bit 1 is.
    pub struct ShownSnapshot {
        #[cfg_attr(feature = "serde", serde(rename = "Snapshot"))]
        pub snapshot: Snapshot,
        pub flags: u8,
        #[cfg_attr(feature = "serde", serde(default, skip_serializing_if = "Option::is_none"))]
        pub signature: Option<Blob>,
        pub witness_signatures: Vec<WitnessSignature>,
        #[cfg_attr(feature = "serde", serde(rename = "Leaves", default, skip_serializing_if = "Option::is_none"))]
        pub leaves: Option<Leaves>,
    }

    /// 12.11, type 0x4A. What a centre or a witness serves to a reader.
    pub struct SnapshotMessage {
        #[cfg_attr(feature = "serde", serde(rename = "ShownSnapshot"))]
        pub shown: ShownSnapshot,
    }

    /// 12.11, type 0x4B. What a centre sends a witness. The last snapshot is the one the
    /// request is about.
    pub struct WitnessRequest {
        pub ask: u8,
        pub snapshots: Vec<ShownSnapshot>,
    }

    /// 12.11, type 0x4C. Each seal is opaque to the decoder of the message (12.1). The
    /// witness decodes each as a `WitnessSeal`, and sets aside one that fails.
    pub struct WitnessStart {
        pub centre_id: u16,
        pub seals: Vec<Blob>,
        pub snapshots: Vec<ShownSnapshot>,
    }

    /// One governance signature: `key_index` names the key by its place in the manifest that
    /// signs, counted from 0.
    pub struct GovSignature {
        pub key_index: u8,
        pub signature: Blob,
    }

    /// 12.11. `count u8 (1..255) || count * { key_index u8 || signature(29792) }`.
    #[cfg_attr(feature = "serde", serde(transparent))]
    pub struct GovSignatures(pub Vec<GovSignature>);

    /// 12.11, type 0x50.
    pub struct ManifestMessage {
        #[cfg_attr(feature = "serde", serde(rename = "Manifest"))]
        pub manifest: Manifest,
        #[cfg_attr(feature = "serde", serde(rename = "GovSignatures"))]
        pub signatures: GovSignatures,
    }

    /// 12.11, type 0x51.
    pub struct PolicyMessage {
        #[cfg_attr(feature = "serde", serde(rename = "PolicyTable"))]
        pub table: PolicyTable,
        #[cfg_attr(feature = "serde", serde(rename = "GovSignatures"))]
        pub signatures: GovSignatures,
    }

    /// 12.11, type 0x4D. A site's record with the identity key's signature and any of its
    /// certificates.
    pub struct SignedRecord {
        #[cfg_attr(feature = "serde", serde(rename = "SiteRecord"))]
        pub record: SiteRecord,
        pub signature: Blob,
        pub certificates: Vec<OnlineKeyCert>,
    }

    /// 12.11, type 0x4E. What a site sends a centre.
    pub struct SiteRegistration {
        pub purpose: u8,
        #[cfg_attr(feature = "serde", serde(rename = "SignedRecord"))]
        pub signed: SignedRecord,
    }

    /// 12.11, type 0x52. What a centre or a witness answers when asked for a site. A
    /// `SignedRecord` is present exactly when `present` is 1.
    pub struct SiteAnswer {
        pub centre_id: u16,
        pub seq: u64,
        pub present: u8,
        #[cfg_attr(feature = "serde", serde(rename = "SignedRecord", default, skip_serializing_if = "Option::is_none"))]
        pub signed: Option<SignedRecord>,
        #[cfg_attr(feature = "serde", serde(rename = "Proof"))]
        pub proof: Proof,
    }

    /// 12.11, type 0x53. 29,926 bytes. A `Withdrawal` on its way to a witness, with the centre
    /// whose registry shows the announcement.
    pub struct WitnessWithdrawal {
        pub centre_id: u16,
        #[cfg_attr(feature = "serde", serde(rename = "Withdrawal"))]
        pub withdrawal: Withdrawal,
    }
}

/// 12.10: a signature is 29,792 bytes, with no length prefix and no `sig_alg` byte.
fn signature(r: &mut Reader) -> Result<Blob, Error> {
    r.blob(SIG1_LEN)
}

/// Whether two of `items` are equal.
fn repeats<T: PartialEq>(items: &[T]) -> bool {
    items.iter().enumerate().any(|(i, x)| items[..i].contains(x))
}

// ------------------------------------------------------------------ 12.10: Manifest

impl Wire for Manifest {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::MANIFEST));
        w.u32(self.version);
        w.u64(self.issued_at);
        w.put(self.prev);
        w.u8(self.threshold);
        w.u8(self.gov_keys.len() as u8);
        for k in &self.gov_keys {
            w.put(k);
        }
        w.u8(self.quorum);
        w.u8(self.witnesses.len() as u8);
        for x in &self.witnesses {
            w.u16(x.witness_id);
            w.u16(x.operator_id);
            w.put(x.key);
        }
        w.u8(self.centres.len() as u8);
        for c in &self.centres {
            w.u16(c.centre_id);
            w.u16(c.operator_id);
            w.u8(c.status);
            w.put(c.key);
        }
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::MANIFEST)?;
        // 12.1, fields that take any value: `version`, and every time in a layer 5 structure.
        // 12.10: "A decoder refuses a manifest unless the six rules of this table hold, and
        // the two orders above. ... To a decoder `version`, `prev` and a centre's `status`
        // take any value". So version 0, a first manifest with a `prev`, and a later one
        // without are all read. The chain of manifests is checked against the manifest held
        // (10.3).
        let version = r.u32()?;
        let issued_at = r.u64()?;
        let prev = r.arr()?;
        let threshold = r.u8()?;
        let gov_count = r.u8()?;
        let mut gov_keys: Vec<B64> = Vec::new();
        for _ in 0..gov_count {
            gov_keys.push(r.arr()?);
        }
        let quorum = r.u8()?;
        let witness_count = r.u8()?;
        let mut witnesses = Vec::new();
        for _ in 0..witness_count {
            witnesses.push(ManifestWitness { witness_id: r.u16()?, operator_id: r.u16()?, key: r.arr()? });
        }
        // 12.1 gives a "`count` of centres or of tickets, in a structure of 12.3 to 12.7" as
        // 1 to 4, which a manifest is not. 12.1, fields that take any value: `centre_count`
        // and `witness_count`. "Each may be zero".
        let centre_count = r.u8()?;
        let mut centres = Vec::new();
        for _ in 0..centre_count {
            // 12.1, fields that take any value: the `status` of a centre in a `Manifest`.
            centres.push(ManifestCentre { centre_id: r.u16()?, operator_id: r.u16()?, status: r.u8()?, key: r.arr()? });
        }

        // 12.10: "A decoder refuses a manifest unless all of these hold." The six rules of its
        // table, in its order.
        if threshold < 1 {
            return bad("threshold is at least 1");
        }
        if threshold > gov_count {
            return bad("threshold is at most gov_count");
        }
        if repeats(&gov_keys) {
            return bad("no two governance keys are equal");
        }
        let witness_operators: Vec<u16> = witnesses.iter().map(|x| x.operator_id).collect();
        if repeats(&witness_operators) {
            return bad("no two witnesses have one operator_id");
        }
        let witness_keys: Vec<B64> = witnesses.iter().map(|x| x.key).collect();
        if repeats(&witness_keys) {
            return bad("no two witnesses have one key");
        }
        if centres.iter().any(|c| witness_operators.contains(&c.operator_id)) {
            return bad("no witness has the operator_id of a centre");
        }
        if quorum > witness_count {
            return bad("quorum is at most witness_count");
        }
        if witness_count != 0 && 2 * i32::from(quorum) - i32::from(witness_count) < 2 {
            return bad("2 * quorum - witness_count is at least 2");
        }
        // 12.10: witnesses are in strictly ascending order of `witness_id`, and centres of
        // `centre_id`. Both are rows of 12.1's table of values.
        range::strictly_ascending(witnesses.iter().map(|x| x.witness_id), "witnesses not strictly ascending by witness_id")?;
        range::ascending(centres.iter().map(|c| c.centre_id))?;
        Ok(Manifest { version, issued_at, prev, threshold, gov_keys, quorum, witnesses, centres })
    }
}

// ------------------------------------------------------------------ 12.10: PolicyTable

impl Wire for PolicyTable {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::POLICY_TABLE));
        w.u32(self.version);
        w.u64(self.issued_at);
        w.u32(self.manifest_version);
        w.u16(self.kex_trusted);
        w.u8(self.flags);
        w.u8(self.rows.len() as u8);
        for row in &self.rows {
            w.u16(row.centre_id);
            w.u64(row.start);
            w.u64(row.end);
        }
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::POLICY_TABLE)?;
        let version = r.u32()?;
        let issued_at = r.u64()?;
        let manifest_version = r.u32()?;
        // 12.1, fields that take any value: `kex_trusted` and the `flags` of a `PolicyTable`.
        // A reader ignores a bit it does not know.
        let kex_trusted = r.u16()?;
        let flags = r.u8()?;
        // 12.1, fields that take any value: "the `count` of a `PolicyTable`". It may be zero.
        // The 1 to 4 of 12.1 is of a `count` "in a structure of 12.3 to 12.7".
        let count = r.u8()?;
        let mut rows = Vec::new();
        for _ in 0..count {
            let row = PolicyRow { centre_id: r.u16()?, start: r.u64()?, end: r.u64()? };
            // 12.10: a decoder refuses a row whose `end` is before its `start`, and one whose
            // `end` is neither `2^64 - 1` nor at most `issued_at`.
            if row.end < row.start {
                return bad("the end of a breach is not before its start");
            }
            if row.end != u64::MAX && row.end > issued_at {
                return bad("the end of a breach is 2^64 - 1 or at most issued_at");
            }
            rows.push(row);
        }
        // 12.10: the rows are in strictly ascending order, each read as one string of 18
        // bytes. Its three fields are big-endian and of fixed length, so the order of the
        // strings is the order of the fields taken in turn. 12.1's row for "a list of
        // `centre_id` values" is not applied to them: a centre's breaches are together, and
        // there may be several.
        range::strictly_ascending(rows.iter().map(|x| (x.centre_id, x.start, x.end)), "rows not strictly ascending")?;
        Ok(PolicyTable { version, issued_at, manifest_version, kex_trusted, flags, rows })
    }
}

// ------------------------------------------------------------------ 12.10: Snapshot

impl Wire for Snapshot {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::SNAPSHOT));
        w.u16(self.centre_id);
        w.u64(self.seq);
        w.u64(self.time);
        w.put(self.prev);
        w.put(self.root);
        w.u32(self.n);
        w.u32(self.manifest_version);
        w.put(self.manifest_hash);
        w.u32(self.policy_version);
        w.put(self.policy_hash);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::SNAPSHOT)?;
        let centre_id = r.u16()?;
        // 12.10: "`seq` counts from 1. A decoder refuses zero."
        let seq = r.u64()?;
        if seq == 0 {
            return bad("the seq of a snapshot is not zero");
        }
        // 12.10: "Everything else is processing: the chain, the times, and the manifest and
        // table named." So a first snapshot with a `prev`, and an `n` below 2, are read.
        Ok(Snapshot {
            centre_id,
            seq,
            time: r.u64()?,
            prev: r.arr()?,
            root: r.arr()?,
            n: r.u32()?,
            manifest_version: r.u32()?,
            manifest_hash: r.arr()?,
            policy_version: r.u32()?,
            policy_hash: r.arr()?,
        })
    }
}

// ------------------------------------------------------------------ 12.10: SiteRecord

impl Wire for SiteRecord {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::SITE_RECORD));
        w.put(self.site_id);
        w.u32(self.version);
        w.u64(self.issued_at);
        w.bytes8(&self.name.0);
        w.u8(self.sig_alg);
        w.put(self.identity);
        w.u8(self.tolerance_f);
        w.u8(self.tolerance_t);
        w.u8(self.min_centres);
        w.u8(self.min_assurance);
        w.u16(self.max_age_days);
        w.u8(self.modes);
        w.u8(self.carriers);
        w.u64(self.grants_from);
        w.u8(self.cert_ids.len() as u8);
        for c in &self.cert_ids {
            w.put(c);
        }
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::SITE_RECORD)?;
        let site_id: B16 = r.arr()?;
        let version = r.u32()?;
        let issued_at = r.u64()?;
        // 12.1 and 12.10: the `name` of a `SiteRecord` is 1 to 255 bytes. Whether it is in
        // canonical form is checked by the centre that registers it (10.7), so any bytes are
        // read.
        let name = r.bytes8()?;
        if name.0.is_empty() {
            return bad("the name of a SiteRecord is 1 to 255 bytes");
        }
        // 12.1: `sig_alg` is 1 in a `SiteRecord`.
        let sig_alg = r.u8()?;
        if sig_alg != 1 {
            return bad("the sig_alg of a SiteRecord is 1");
        }
        let identity = r.arr()?;
        // 12.1, fields that take any value: the five policy fields of a `SiteRecord`, `modes`
        // and `carriers`, and every time.
        let (tolerance_f, tolerance_t, min_centres, min_assurance) = (r.u8()?, r.u8()?, r.u8()?, r.u8()?);
        let max_age_days = r.u16()?;
        let (modes, carriers) = (r.u8()?, r.u8()?);
        let grants_from = r.u64()?;
        let count = range::count(r.u8()?, 0, 8)?; // 12.1: 0 to 8
        let mut cert_ids: Vec<B16> = Vec::new();
        for _ in 0..count {
            cert_ids.push(r.arr()?);
        }
        // 12.10: the `cert_id` values are in strictly ascending order.
        range::strictly_ascending(cert_ids.iter().map(|c| c.0), "cert_id values not strictly ascending")?;
        // 12.10: a decoder refuses a record whose `site_id` is not
        // `H("MC1 site" || name)[0..16]`.
        if site_id.0 != kdf::site_id_of(&name.0) {
            return bad("site_id is not that of the name");
        }
        Ok(SiteRecord {
            site_id,
            version,
            issued_at,
            name,
            sig_alg,
            identity,
            tolerance_f,
            tolerance_t,
            min_centres,
            min_assurance,
            max_age_days,
            modes,
            carriers,
            grants_from,
            cert_ids,
        })
    }
}

// ------------------------------------------------------------------ 12.10: OnlineKeyCert, OperatorGrant, Withdrawal

// 12.10: "A decoder checks the length, the header and `sig_alg`." That a certificate lives at
// most 90 days, is in date and is listed in the record, that a grant is in date, for this
// centre and this account and not voided, and that a withdrawal is signed by the key the entry
// shows, are processing (10.7 and 10.8).

impl Wire for OnlineKeyCert {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::ONLINE_KEY_CERT));
        w.put(self.site_id);
        w.u8(self.sig_alg);
        w.put(self.online_key);
        w.u64(self.not_before);
        w.u64(self.not_after);
        w.put(&self.signature);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::ONLINE_KEY_CERT)?;
        Ok(OnlineKeyCert {
            site_id: r.arr()?,
            // 12.1: 2 or 3 in an `OnlineKeyCert`. It is the online key's algorithm.
            sig_alg: range::online_sig_alg(r.u8()?)?,
            online_key: r.arr()?,
            not_before: r.u64()?,
            not_after: r.u64()?,
            signature: signature(r)?,
        })
    }
}

impl Wire for OperatorGrant {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::OPERATOR_GRANT));
        w.put(self.site_id);
        w.u16(self.centre_id);
        w.put(self.account_id);
        w.u64(self.issued_at);
        w.u64(self.not_after);
        w.put(&self.signature);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::OPERATOR_GRANT)?;
        Ok(OperatorGrant {
            site_id: r.arr()?,
            centre_id: r.u16()?,
            account_id: r.arr()?,
            issued_at: r.u64()?,
            not_after: r.u64()?,
            signature: signature(r)?,
        })
    }
}

impl Wire for Withdrawal {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::WITHDRAWAL));
        w.put(self.site_id);
        w.put(self.identity);
        w.put(self.pending);
        w.u64(self.pending_from);
        w.put(&self.signature);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::WITHDRAWAL)?;
        Ok(Withdrawal {
            site_id: r.arr()?,
            identity: r.arr()?,
            // 12.1, fields that take any value: `pending` and `pending_from`. A withdrawal
            // that names zero matches nothing.
            pending: r.arr()?,
            pending_from: r.u64()?,
            signature: signature(r)?,
        })
    }
}

// ------------------------------------------------------------------ 12.10: WitnessSignature and WitnessSeal

impl Wire for WitnessSignature {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::WITNESS_SIGNATURE));
        w.u16(self.witness_id);
        w.put(&self.signature);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::WITNESS_SIGNATURE)?;
        Ok(WitnessSignature { witness_id: r.u16()?, signature: signature(r)? })
    }
}

impl Wire for SealMore {
    fn write(&self, w: &mut Writer) {
        w.u64(self.checked_seq);
        w.put(self.checked_hash);
        w.u16(self.notices.len() as u16);
        for n in &self.notices {
            w.put(n.site_id);
            w.put(n.pending);
            w.u64(n.pending_from);
            w.u64(n.since);
        }
        w.u16(self.objections.len() as u16);
        for o in &self.objections {
            o.write(w);
        }
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        // 12.1, fields that take any value: `checked_seq`, and with it `checked_hash`.
        let checked_seq = r.u64()?;
        let checked_hash = r.arr()?;
        // 12.10: "Neither count has a limit below its field's."
        let count = r.u16()?;
        let mut notices = Vec::new();
        for _ in 0..count {
            notices.push(SealNotice { site_id: r.arr()?, pending: r.arr()?, pending_from: r.u64()?, since: r.u64()? });
        }
        // 12.10: the notices are in strictly ascending order of `site_id`, so a seal names a
        // site once.
        range::strictly_ascending(notices.iter().map(|n| n.site_id.0), "notices not strictly ascending by site_id")?;
        let count = r.u16()?;
        let mut objections = Vec::new();
        for _ in 0..count {
            // 12.1: each `Withdrawal` of a `SealMore` is decoded by all of its own rules.
            objections.push(Withdrawal::read(r)?);
        }
        // 12.10: the objections are in strictly ascending order, each read as one string of
        // 29,918 bytes, so none appears twice.
        let strings: Vec<Vec<u8>> = objections.iter().map(Wire::to_bytes_unchecked).collect();
        range::strictly_ascending(strings.iter(), "objections not strictly ascending")?;
        Ok(SealMore { checked_seq, checked_hash, notices, objections })
    }
}

impl Wire for WitnessSeal {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::WITNESS_SEAL));
        w.u16(self.witness_id);
        w.u16(self.centre_id);
        w.u64(self.seq);
        w.put(self.head);
        w.bytes32(&self.more.to_bytes_unchecked());
        w.put(&self.signature);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::WITNESS_SEAL)?;
        let witness_id = r.u16()?;
        let centre_id = r.u16()?;
        // 12.1, fields that take any value: `seq` in a `WitnessSeal`. Both it and `head` are zero if
        // the witness signed none, and a decoder does not compare them.
        let seq = r.u64()?;
        let head = r.arr()?;
        // 12.10: "`more` is one `SealMore`. A decoder refuses any other content, an empty
        // `more` included." 12.1: one whole `SealMore`, so nothing follows it inside `more`.
        let more = r.bytes32(u32::MAX as usize)?;
        let more = SealMore::decode(&more.0)?;
        Ok(WitnessSeal { witness_id, centre_id, seq, head, more, signature: signature(r)? })
    }
}

// ------------------------------------------------------------------ 12.10: SiteEntry

impl Wire for SiteEntry {
    fn write(&self, w: &mut Writer) {
        w.u8(self.status);
        w.u32(self.record_version);
        w.put(self.record_hash);
        w.put(self.identity_hash);
        w.u64(self.validated_at);
        w.u8(self.method);
        w.u32(self.g);
        w.u32(self.e_eff);
        w.put(self.component_id);
        w.put(self.pending);
        w.u64(self.pending_from);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        // 12.1: a `SiteEntry` has no rule but its length. Its `status` and its `method` take
        // any value: a reader treats every status but 1 as not active, and shows a method it
        // does not know as unknown.
        Ok(SiteEntry {
            status: r.u8()?,
            record_version: r.u32()?,
            record_hash: r.arr()?,
            identity_hash: r.arr()?,
            validated_at: r.u64()?,
            method: r.u8()?,
            g: r.u32()?,
            e_eff: r.u32()?,
            component_id: r.arr()?,
            pending: r.arr()?,
            pending_from: r.u64()?,
        })
    }
}

// ------------------------------------------------------------------ 12.11: the tree

impl Wire for Leaf {
    fn write(&self, w: &mut Writer) {
        w.u8(self.registry);
        w.put(self.key);
        w.bytes16(&self.value.0);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        let registry = r.u8()?;
        let key: B16 = r.arr()?;
        let value = r.bytes16(u16::MAX as usize)?;
        // 12.11: "A decoder refuses a `Leaf` that is not a row of the table: a registry it
        // does not list, or a value of another length." 12.1: registry 0 has a zero key and an
        // empty value, registry 255 a key of sixteen `0xFF` bytes and an empty value, and
        // registry 1 a value of 174 bytes. Registry 2 is kept for introducers and is refused
        // until it is defined.
        match registry {
            registry::FIRST => {
                if !key.is_zero() {
                    return bad("the first leaf has a key of sixteen zero bytes");
                }
                if !value.0.is_empty() {
                    return bad("the first leaf has an empty value");
                }
            }
            registry::SITES => {
                // 12.1: the `SiteEntry` of a `Leaf` is 174 bytes and has no rule but its
                // length. The key is a `site_id`, and any 16 bytes are one.
                if value.0.len() != SITE_ENTRY_LEN {
                    return bad("the value of a site's leaf is 174 bytes");
                }
            }
            registry::LAST => {
                if key.0 != [0xFF; 16] {
                    return bad("the last leaf has a key of sixteen 0xFF bytes");
                }
                if !value.0.is_empty() {
                    return bad("the last leaf has an empty value");
                }
            }
            _ => return bad("registry"),
        }
        Ok(Leaf { registry, key, value })
    }
}

impl Wire for Leaves {
    fn write(&self, w: &mut Writer) {
        w.u32(self.0.len() as u32);
        for leaf in &self.0 {
            leaf.write(w);
        }
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        let count = r.u32()?;
        let mut leaves: Vec<Leaf> = Vec::new();
        for _ in 0..count {
            leaves.push(Leaf::read(r)?);
        }
        // 12.11: "The first is the first leaf of the table and the last is the last, so
        // `count` is at least 2. A decoder refuses a `Leaves` that breaks any of this."
        if leaves.first().map(|l| l.registry) != Some(registry::FIRST) {
            return bad("the first leaf has registry 0");
        }
        if leaves.last().map(|l| l.registry) != Some(registry::LAST) {
            return bad("the last leaf has registry 255");
        }
        // 12.11: leaves are in strictly ascending order of `registry`, then `key`.
        range::strictly_ascending(leaves.iter().map(|l| (l.registry, l.key.0)), "leaves not strictly ascending by registry, then key")?;
        Ok(Leaves(leaves))
    }
}

/// `leaf hash = H("MC1 leaf" || registry || key || value)`. The three fields run together with
/// no lengths, which is why a leaf's bytes must read one way (12.11).
pub fn leaf_hash(registry: u8, key: &[u8; 16], value: &[u8]) -> [u8; 64] {
    h(&cat(&[&label("MC1 leaf"), &[registry], key, value]))
}

/// `node hash = H("MC1 node" || left || right)`.
pub fn node_hash(left: &[u8; 64], right: &[u8; 64]) -> [u8; 64] {
    h(&cat(&[&label("MC1 node"), left, right]))
}

/// `k`, the largest power of two below `n`, for `n` of 2 or more.
fn split(n: usize) -> usize {
    let mut k = 1;
    while k * 2 < n {
        k *= 2;
    }
    k
}

/// The root of a tree over these leaf hashes, in order:
///
/// ```text
/// root(1 hash)    = that hash
/// root(n hashes)  = node hash( root(first k), root(the rest) ),  k the largest power of two below n
/// ```
///
/// 12.11 gives no root for no hashes, and this refuses to give one.
pub fn root(hashes: &[[u8; 64]]) -> Result<[u8; 64], Error> {
    match hashes.len() {
        0 => Err(Error::Tree("no leaves")),
        1 => Ok(hashes[0]),
        n => {
            let k = split(n);
            Ok(node_hash(&root(&hashes[..k])?, &root(&hashes[k..])?))
        }
    }
}

/// The path of the leaf at `index`: the sibling hashes from that leaf to the root, lowest
/// first (12.11).
pub fn path(hashes: &[[u8; 64]], index: usize) -> Result<Vec<[u8; 64]>, Error> {
    if index >= hashes.len() {
        return Err(Error::Tree("no leaf at that index"));
    }
    if hashes.len() == 1 {
        return Ok(Vec::new());
    }
    let k = split(hashes.len());
    let (mut below, sibling) = if index < k {
        (path(&hashes[..k], index)?, root(&hashes[k..])?)
    } else {
        (path(&hashes[k..], index - k)?, root(&hashes[..k])?)
    };
    below.push(sibling);
    Ok(below)
}

/// The length of the path of the leaf at `index` in a tree of `n` leaves. 12.11: "The shape of
/// the tree follows from `n`, so the length of a leaf's path does too."
pub fn path_len(index: u32, n: u32) -> Result<usize, Error> {
    if index >= n {
        return Err(Error::Tree("no leaf at that index"));
    }
    let (mut index, mut n, mut len) = (index as usize, n as usize, 0);
    while n > 1 {
        let k = split(n);
        if index < k {
            n = k;
        } else {
            index -= k;
            n -= k;
        }
        len += 1;
    }
    Ok(len)
}

/// The root that one leaf gives with its index, the number of leaves `n` and its path. Refuses
/// an index that is not below `n`, and a path that is not of the length `n` gives that leaf.
///
/// Whoever holds a snapshot compares the result with its `root` (10.4). A decoder checks no
/// path (12.11).
pub fn root_from_path(leaf: &[u8; 64], index: u32, n: u32, path: &[[u8; 64]]) -> Result<[u8; 64], Error> {
    if index >= n {
        return Err(Error::Tree("no leaf at that index"));
    }
    fn climb(leaf: &[u8; 64], index: usize, n: usize, path: &[[u8; 64]]) -> Result<[u8; 64], Error> {
        if n == 1 {
            if !path.is_empty() {
                return Err(Error::Tree("a path longer than the tree is deep"));
            }
            return Ok(*leaf);
        }
        // The last hash of a path is the sibling nearest the root.
        let Some((sibling, below)) = path.split_last() else {
            return Err(Error::Tree("a path shorter than the tree is deep"));
        };
        let k = split(n);
        if index < k {
            Ok(node_hash(&climb(leaf, index, k, below)?, sibling))
        } else {
            Ok(node_hash(sibling, &climb(leaf, index - k, n - k, below)?))
        }
    }
    climb(leaf, index as usize, n as usize, path)
}

impl Leaf {
    /// The first leaf of every tree.
    pub fn first() -> Leaf {
        Leaf { registry: registry::FIRST, key: crate::wire::Bytes([0; 16]), value: Blob(Vec::new()) }
    }
    /// The last leaf of every tree.
    pub fn last() -> Leaf {
        Leaf { registry: registry::LAST, key: crate::wire::Bytes([0xFF; 16]), value: Blob(Vec::new()) }
    }
    /// `H("MC1 leaf" || registry || key || value)`.
    pub fn hash(&self) -> [u8; 64] {
        leaf_hash(self.registry, &self.key.0, &self.value.0)
    }
}

impl Leaves {
    /// The hash of each leaf, in order.
    pub fn hashes(&self) -> Vec<[u8; 64]> {
        self.0.iter().map(Leaf::hash).collect()
    }
    /// The root these leaves make: the `root` of a `Snapshot` whose `n` is their number.
    pub fn root(&self) -> Result<[u8; 64], Error> {
        root(&self.hashes())
    }
    /// The leaf at `index` with its path, as a proof carries it.
    pub fn proof_leaf(&self, index: u32) -> Result<ProofLeaf, Error> {
        let siblings = path(&self.hashes(), index as usize)?.into_iter().map(crate::wire::Bytes).collect();
        Ok(ProofLeaf { index, leaf: self.0[index as usize].clone(), siblings })
    }
}

// ------------------------------------------------------------------ 12.11: Proof

impl Wire for ProofLeaf {
    fn write(&self, w: &mut Writer) {
        w.u32(self.index);
        self.leaf.write(w);
        w.u8(self.siblings.len() as u8);
        for s in &self.siblings {
            w.put(s);
        }
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        // 12.1, fields that take any value: `index`.
        let index = r.u32()?;
        // 12.11: a decoder applies the rules of `Leaf` to each leaf.
        let leaf = Leaf::read(r)?;
        let depth = r.u8()?;
        if depth > MAX_DEPTH {
            return bad("depth is 0 to 32");
        }
        let mut siblings = Vec::new();
        for _ in 0..depth {
            siblings.push(r.arr()?);
        }
        Ok(ProofLeaf { index, leaf, siblings })
    }
}

impl ProofLeaf {
    /// The root this leaf gives in a tree of `n` leaves, the `n` of the snapshot the proof is
    /// under.
    pub fn root(&self, n: u32) -> Result<[u8; 64], Error> {
        let path: Vec<[u8; 64]> = self.siblings.iter().map(|s| s.0).collect();
        root_from_path(&self.leaf.hash(), self.index, n, &path)
    }
}

impl Wire for Proof {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::PROOF));
        w.u8(self.leaves.len() as u8);
        for l in &self.leaves {
            l.write(w);
        }
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::PROOF)?;
        let count = range::count(r.u8()?, 1, 2)?; // 12.1: 1 or 2
        let mut leaves = Vec::new();
        for _ in 0..count {
            leaves.push(ProofLeaf::read(r)?);
        }
        // 12.11: a decoder "has no snapshot, so it does not check a path, that two leaves are
        // neighbours, or that they lie either side of anything. Section 10.4 does."
        Ok(Proof { leaves })
    }
}

// ------------------------------------------------------------------ 12.11: a snapshot as it is shown

impl Wire for ShownSnapshot {
    fn write(&self, w: &mut Writer) {
        self.snapshot.write(w);
        w.u8(self.flags);
        if let Some(s) = &self.signature {
            w.put(s);
        }
        w.u8(self.witness_signatures.len() as u8);
        for s in &self.witness_signatures {
            s.write(w);
        }
        if let Some(l) = &self.leaves {
            l.write(w);
        }
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        // 12.1: the `Snapshot` and each `WitnessSignature` of a `ShownSnapshot` are decoded by
        // all of their own rules, their headers included.
        let snapshot = Snapshot::read(r)?;
        // 12.1: bits 0 and 1, and every other bit zero.
        let flags = r.u8()?;
        if flags & !3 != 0 {
            return bad("flags of a ShownSnapshot");
        }
        // 12.1: the centre's signature is present exactly when bit 0 of `flags` is set.
        let signature = if flags & 1 != 0 { Some(signature(r)?) } else { None };
        let count = r.u8()?;
        let mut witness_signatures = Vec::new();
        for _ in 0..count {
            witness_signatures.push(WitnessSignature::read(r)?);
        }
        // 12.11: the witness signatures are in strictly ascending order of `witness_id`.
        range::strictly_ascending(witness_signatures.iter().map(|s| s.witness_id), "witness signatures not strictly ascending by witness_id")?;
        // 12.1: the leaves are present exactly when bit 1 is set.
        let leaves = if flags & 2 != 0 { Some(Leaves::read(r)?) } else { None };
        Ok(ShownSnapshot { snapshot, flags, signature, witness_signatures, leaves })
    }
}

impl Wire for SnapshotMessage {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::SNAPSHOT_MESSAGE));
        self.shown.write(w);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::SNAPSHOT_MESSAGE)?;
        Ok(SnapshotMessage { shown: ShownSnapshot::read(r)? })
    }
}

impl Wire for WitnessRequest {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::WITNESS_REQUEST));
        w.u8(self.ask);
        w.u16(self.snapshots.len() as u16);
        for s in &self.snapshots {
            s.write(w);
        }
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::WITNESS_REQUEST)?;
        let ask = r.u8()?;
        if ask != 1 && ask != 2 {
            return bad("ask is 1 or 2");
        }
        // 12.1: the `count` of a `WitnessRequest` is at least 1.
        let count = r.u16()?;
        if count < 1 {
            return bad("a WitnessRequest has at least one snapshot");
        }
        let mut snapshots = Vec::new();
        for _ in 0..count {
            snapshots.push(ShownSnapshot::read(r)?);
        }
        // 12.11: "a decoder refuses a request whose last snapshot lacks either flag."
        if snapshots.last().is_some_and(|s| s.flags & 3 != 3) {
            return bad("the last snapshot of a WitnessRequest has both flags");
        }
        // 12.11: "A decoder does not compare the `seq` values, and asks nothing of the
        // snapshots before the last: the witness checks the chain, and that each snapshot it
        // missed came with its leaves (section 10.5)."
        Ok(WitnessRequest { ask, snapshots })
    }
}

impl Wire for WitnessStart {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::WITNESS_START));
        w.u16(self.centre_id);
        w.u8(self.seals.len() as u8);
        for s in &self.seals {
            w.bytes32(&s.0);
        }
        w.u16(self.snapshots.len() as u16);
        for s in &self.snapshots {
            s.write(w);
        }
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::WITNESS_START)?;
        let centre_id = r.u16()?;
        let count = r.u8()?;
        let mut seals = Vec::new();
        for _ in 0..count {
            // 12.1 and 12.11: a seal in a `WitnessStart` is opaque to the decoder of the
            // message. "One bad seal then stops nobody."
            seals.push(r.bytes32(u32::MAX as usize)?);
        }
        // 12.11: "to a decoder its `seals` and `count` may be zero, and its snapshots' flags
        // take either value." What a start should bring is the witness's to check.
        let count = r.u16()?;
        let mut snapshots = Vec::new();
        for _ in 0..count {
            snapshots.push(ShownSnapshot::read(r)?);
        }
        Ok(WitnessStart { centre_id, seals, snapshots })
    }
}

// ------------------------------------------------------------------ 12.11: manifests and policy tables

impl Wire for GovSignatures {
    fn write(&self, w: &mut Writer) {
        w.u8(self.0.len() as u8);
        for s in &self.0 {
            w.u8(s.key_index);
            w.put(&s.signature);
        }
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        // 12.1: the `count` of a `GovSignatures` is at least 1.
        let count = r.u8()?;
        if count < 1 {
            return bad("a GovSignatures has at least one signature");
        }
        let mut signatures = Vec::new();
        for _ in 0..count {
            // `key_index` names a key of a manifest the decoder does not hold, so any value
            // is read.
            signatures.push(GovSignature { key_index: r.u8()?, signature: signature(r)? });
        }
        // 12.11: the entries are in strictly ascending order of `key_index`.
        range::strictly_ascending(signatures.iter().map(|s| s.key_index), "signatures not strictly ascending by key_index")?;
        Ok(GovSignatures(signatures))
    }
}

impl Wire for ManifestMessage {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::MANIFEST_MESSAGE));
        w.bytes32(&self.manifest.to_bytes_unchecked());
        self.signatures.write(w);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::MANIFEST_MESSAGE)?;
        // 12.1: the `Manifest` of a `ManifestMessage` is decoded by all of its own rules.
        let inner = r.bytes32(u32::MAX as usize)?;
        let manifest = Manifest::decode(&inner.0)?;
        Ok(ManifestMessage { manifest, signatures: GovSignatures::read(r)? })
    }
}

impl Wire for PolicyMessage {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::POLICY_MESSAGE));
        w.bytes16(&self.table.to_bytes_unchecked());
        self.signatures.write(w);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::POLICY_MESSAGE)?;
        // 12.1: the `PolicyTable` of a `PolicyMessage` is decoded by all of its own rules.
        let inner = r.bytes16(u16::MAX as usize)?;
        let table = PolicyTable::decode(&inner.0)?;
        Ok(PolicyMessage { table, signatures: GovSignatures::read(r)? })
    }
}

// ------------------------------------------------------------------ 12.11: a site's record, registration and answers

impl Wire for SignedRecord {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::SIGNED_RECORD));
        w.bytes16(&self.record.to_bytes_unchecked());
        w.put(&self.signature);
        w.u8(self.certificates.len() as u8);
        for c in &self.certificates {
            c.write(w);
        }
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::SIGNED_RECORD)?;
        // 12.1: the `SiteRecord` and each `OnlineKeyCert` of a `SignedRecord` are decoded by
        // all of their own rules.
        let inner = r.bytes16(u16::MAX as usize)?;
        let record = SiteRecord::decode(&inner.0)?;
        let signature = signature(r)?;
        let count = range::count(r.u8()?, 0, 8)?; // 12.1: 0 to 8
        let mut certificates = Vec::new();
        for _ in 0..count {
            certificates.push(OnlineKeyCert::read(r)?);
        }
        // 12.11: "The certificates are in any order, and one may be carried twice. A decoder
        // compares neither their number nor their `cert_id` values with the record's list."
        // "A certificate the record does not list is ignored", which is processing.
        Ok(SignedRecord { record, signature, certificates })
    }
}

impl Wire for SiteRegistration {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::SITE_REGISTRATION));
        w.u8(self.purpose);
        self.signed.write(w);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::SITE_REGISTRATION)?;
        let purpose = r.u8()?;
        if purpose != 1 && purpose != 2 {
            return bad("purpose is 1 or 2");
        }
        // 12.1: the `SignedRecord` of a `SiteRegistration` is decoded by all of its own rules.
        let signed = SignedRecord::read(r)?;
        // 12.1: with `purpose` 2 the `SignedRecord` has a certificate count of zero. 12.11:
        // "The count that is zero is the `SignedRecord`'s own. The record inside lists what it
        // lists."
        if purpose == 2 && !signed.certificates.is_empty() {
            return bad("with purpose 2 the SignedRecord carries no certificates");
        }
        Ok(SiteRegistration { purpose, signed })
    }
}

impl Wire for SiteAnswer {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::SITE_ANSWER));
        w.u16(self.centre_id);
        w.u64(self.seq);
        w.u8(self.present);
        if let Some(s) = &self.signed {
            s.write(w);
        }
        self.proof.write(w);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::SITE_ANSWER)?;
        let centre_id = r.u16()?;
        // 12.1, fields that take any value: `seq` in a `SiteAnswer`.
        let seq = r.u64()?;
        let present = range::flag(r.u8()?)?; // 12.1: 0 or 1
        // 12.1: a `SignedRecord` is present exactly when `present` is 1. It and the `Proof`
        // are decoded by all of their own rules.
        let signed = if present == 1 { Some(SignedRecord::read(r)?) } else { None };
        Ok(SiteAnswer { centre_id, seq, present, signed, proof: Proof::read(r)? })
    }
}

impl Wire for WitnessWithdrawal {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::WITNESS_WITHDRAWAL));
        w.u16(self.centre_id);
        self.withdrawal.write(w);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::WITNESS_WITHDRAWAL)?;
        // 12.1: the `Withdrawal` of a `WitnessWithdrawal` is decoded by all of its own rules.
        Ok(WitnessWithdrawal { centre_id: r.u16()?, withdrawal: Withdrawal::read(r)? })
    }
}

// ------------------------------------------------------------------ 12.10: what is signed
//
// "Every signature is `Sign(sk, label || bytes)` as section 5.2 defines `Sign`, with the label
// length-prefixed (12.9)." One function for each row of the table of 12.10. Each returns the
// message: the `m` of `Sign(sk, m)`.

/// A `Manifest`: `"MC1 manifest"`, then the whole `Manifest`. A threshold of the governance
/// keys of the manifest before signs it, and the first manifest's own keys sign the first.
pub fn manifest_signed(manifest: &[u8]) -> Vec<u8> {
    cat(&[&label("MC1 manifest"), manifest])
}

/// A `PolicyTable`: `"MC1 policy"`, then the whole `PolicyTable`.
pub fn policy_signed(table: &[u8]) -> Vec<u8> {
    cat(&[&label("MC1 policy"), table])
}

/// A `Snapshot`, signed by the centre's snapshot key: `"MC1 snapshot"`, then the whole
/// `Snapshot`, 292 bytes.
pub fn snapshot_signed(snapshot: &[u8]) -> Vec<u8> {
    cat(&[&label("MC1 snapshot"), snapshot])
}

/// A `SiteRecord`: `"MC1 site record"`, then the whole `SiteRecord`.
pub fn site_record_signed(record: &[u8]) -> Vec<u8> {
    cat(&[&label("MC1 site record"), record])
}

/// An `OnlineKeyCert`: `"MC1 online cert"`, then its first 71 bytes.
pub fn online_cert_signed(first_71: &[u8]) -> Vec<u8> {
    cat(&[&label("MC1 online cert"), first_71])
}

/// An `OperatorGrant`: `"MC1 operator"`, then its first 56 bytes.
pub fn operator_signed(first_56: &[u8]) -> Vec<u8> {
    cat(&[&label("MC1 operator"), first_56])
}

/// A `Withdrawal`: `"MC1 withdraw"`, then its first 126 bytes.
pub fn withdraw_signed(first_126: &[u8]) -> Vec<u8> {
    cat(&[&label("MC1 withdraw"), first_126])
}

/// A `WitnessSignature`: `"MC1 witness"`, then `H(Manifest)` of the manifest the witness
/// holds, then the `Snapshot`. The `witness_id` beside the signature is not under it.
pub fn witness_signed(manifest_hash: &[u8; 64], snapshot: &[u8]) -> Vec<u8> {
    cat(&[&label("MC1 witness"), manifest_hash, snapshot])
}

/// A `WitnessSeal`:
///
/// ```text
/// "MC1 seal" || H(Manifest it is addressed to) || centre_id || seq || head || H(more)
/// ```
///
/// `more` is the bytes of the `SealMore`. 12.10: "`H(more)` is over the bytes of that
/// `SealMore`, without the length before them." The `witness_id` of the seal is not in the
/// formula, and is not under the signature.
///
/// The function has the name of its label, `MC1 seal`, as `witness_signed`, `operator_signed`
/// and `withdraw_signed` have theirs. The structure it serves is the `WitnessSeal`.
pub fn seal_signed(manifest_hash: &[u8; 64], centre_id: u16, seq: u64, head: &[u8; 64], more: &[u8]) -> Vec<u8> {
    cat(&[&label("MC1 seal"), manifest_hash, &centre_id.to_be_bytes(), &seq.to_be_bytes(), head, &h(more)])
}

/// 12.10: "`H(x)` of a structure is `H` over all of its bytes, header included." The
/// `manifest_hash`, `policy_hash`, `prev` and `head` of other structures are these, and so is
/// the `record_hash` of a `SiteEntry`.
macro_rules! hashed {
    ($($t:ty),*) => { $(
        impl $t {
            /// `H` over all of its bytes, header included (12.10).
            pub fn hash(&self) -> [u8; 64] {
                h(&self.to_bytes_unchecked())
            }
        }
    )* };
}
hashed!(Manifest, PolicyTable, Snapshot, SiteRecord);

impl Manifest {
    pub fn signed_message(&self) -> Vec<u8> {
        manifest_signed(&self.to_bytes_unchecked())
    }
}

impl PolicyTable {
    pub fn signed_message(&self) -> Vec<u8> {
        policy_signed(&self.to_bytes_unchecked())
    }
}

impl Snapshot {
    /// What the centre's snapshot key signs.
    pub fn signed_message(&self) -> Vec<u8> {
        snapshot_signed(&self.to_bytes_unchecked())
    }
    /// What a witness signs, under the manifest it holds.
    pub fn witness_message(&self, manifest_hash: &[u8; 64]) -> Vec<u8> {
        witness_signed(manifest_hash, &self.to_bytes_unchecked())
    }
}

impl SiteRecord {
    pub fn signed_message(&self) -> Vec<u8> {
        site_record_signed(&self.to_bytes_unchecked())
    }
    /// `identity_hash = H("MC1 identity" || sig_alg || public_key)[0..32]` of the identity key
    /// the record carries (12.9): what a `SiteEntry` names and a device pins.
    pub fn identity_hash(&self) -> [u8; 32] {
        kdf::identity_hash(self.sig_alg, &self.identity.0)
    }
}

impl OnlineKeyCert {
    /// The 71 bytes before the signature.
    pub fn before_signature(&self) -> Vec<u8> {
        self.to_bytes_unchecked()[..CERT_SIGNED_LEN].to_vec()
    }
    pub fn signed_message(&self) -> Vec<u8> {
        online_cert_signed(&self.before_signature())
    }
    /// `cert_id = H("MC1 cert" || certificate bytes)[0..16]`, over all 29,863 bytes, signature
    /// included (12.9 and 12.10).
    pub fn cert_id(&self) -> [u8; 16] {
        kdf::cert_id(&self.to_bytes_unchecked())
    }
}

impl OperatorGrant {
    /// The 56 bytes before the signature.
    pub fn before_signature(&self) -> Vec<u8> {
        self.to_bytes_unchecked()[..GRANT_SIGNED_LEN].to_vec()
    }
    pub fn signed_message(&self) -> Vec<u8> {
        operator_signed(&self.before_signature())
    }
}

impl Withdrawal {
    /// The 126 bytes before the signature.
    pub fn before_signature(&self) -> Vec<u8> {
        self.to_bytes_unchecked()[..WITHDRAWAL_SIGNED_LEN].to_vec()
    }
    pub fn signed_message(&self) -> Vec<u8> {
        withdraw_signed(&self.before_signature())
    }
    /// The `identity_hash` of `identity`, the key that signs it: what the entry it objects
    /// under shows. An identity key is `sig_alg` 1 (12.10).
    pub fn identity_hash(&self) -> [u8; 32] {
        kdf::identity_hash(1, &self.identity.0)
    }
}

impl WitnessSeal {
    /// What the witness signs, for the manifest the seal is addressed to.
    pub fn signed_message(&self, manifest_hash: &[u8; 64]) -> Vec<u8> {
        seal_signed(manifest_hash, self.centre_id, self.seq, &self.head.0, &self.more.to_bytes_unchecked())
    }
}

/// 12.10: a signature of layer 5 "is always made by a `sig_alg` 1 key, and is always 29,792
/// bytes". `sk` is the signing key of a governance key, a snapshot key, a witness's key or a
/// site's identity key, and `message` one of the messages above. 5.5: signers use the hedged
/// variant, with 32 fresh random bytes as `opt_rand`. `None` is for vectors.
#[cfg(feature = "pq")]
pub fn sign(sk: &[u8], message: &[u8], opt_rand: Option<&[u8]>) -> Result<Blob, Error> {
    crate::pq::sign(1, sk, message, opt_rand).map(Blob)
}

/// Verifies a signature of layer 5 under a 64-byte `sig_alg` 1 key.
#[cfg(feature = "pq")]
pub fn verify(key: &[u8; 64], message: &[u8], signature: &[u8]) -> Result<(), Error> {
    crate::pq::verify(1, key, message, signature)
}
