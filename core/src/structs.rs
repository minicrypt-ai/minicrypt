//! Section 12.2 to 12.8: every structure of layers 1 to 3, as Draft 0.8 gives them. Those of
//! layer 5 (12.10 and 12.11) are in `layer5.rs`.
//!
//! Field names are the draft's. A decoder applies every rule that section 12 states, and none
//! that needs more than the bytes: it has the message, and for the two structures read in
//! context, what the reader knows of the request. It has no account, no clock and no key (12.1).
//! `encode` refuses to produce anything its own decoder would not read back identically.
//!
//! 12.1: conformance is about whole messages. One whole message of 12.2 is read by `decode` on
//! its structure. The whole plaintext of one sealed part is read by `Request::from_body`,
//! `Response::from_body`, `TicketBody::decode`, `FcInner::decode`, `AssuranceRecord::decode`
//! and `RecordContent::decode`. `RequestBody` and `ResponseBody` alone read the frame of a body
//! and leave its payload: each is half a decoder.
//!
//! A comment that names a section says which sentence of the draft decides the point. 12.1
//! closes the list: a decoder applies the rules section 12 states and no other. Where the draft
//! is found silent, or saying two things, the code takes the reading the text most supports
//! and marks the place `UNSAID:` with the section. Draft 0.7 left none. Draft 0.8 changes four
//! layouts here (the transfer form of a `QrPayload`, the ticket response, the rows of an
//! `AssuranceRecord`, and with them the sealed record of a `FirstContactResponse`) and adds
//! request type 9, status 6, fetch kinds 2 to 6 and the text form of a `QrPayload`. Its first
//! text left ten places open, here, in `layer5.rs` and in `wire.rs`. Its revised text settles
//! each, and no place is marked now.

use crate::layer5::{ManifestMessage, OnlineKeyCert, OperatorGrant, PolicyMessage, SiteAnswer, SnapshotMessage};
use crate::prim::h;
use crate::wire::{from_base64url, range, sig_len, to_base64url, ty, Blob, Bytes, Reader, Writer, B16, B32, B64};
use crate::Error;

pub const MAX_BODY: usize = 1 << 20; // 5.4: body of one centre exchange, 1 MiB
pub const MAX_DATA: usize = 16_384; // 5.4: plaintext in one session record
pub const DEVICE_SHARE_LEN: usize = 32 + 1184;
pub const SITE_SHARE_LEN: usize = 32 + 1088;
pub const TAG_LEN: usize = 16;
/// 12.7: a sealed assurance record is 88 + 22 * count bytes, and count is 1 to 4.
pub const SEALED_AR_BASE: usize = 72 + TAG_LEN;
pub const AR_LEG_LEN: usize = 22;

/// `channel` (12.1).
pub mod channel {
    pub const DIRECT: u8 = 1;
    pub const OPTICAL: u8 = 2;
    pub const NETWORK: u8 = 3;
    pub const TRANSFER: u8 = 4;
}
/// `path` (12.1).
pub mod path {
    pub const TLS: u8 = 1;
    pub const RELAY: u8 = 2;
}
/// `mode` (12.1).
pub mod mode {
    pub const HYBRID: u8 = 1;
    pub const SYMMETRIC_ONLY: u8 = 2;
}
/// `kex_bit` for none (5.9).
pub const NO_KEX: u8 = 255;
/// `kex_bit` of the hybrid key exchange of 5.6.
pub const KEX_HYBRID: u8 = 1;
/// `hop` 3, other: the only hop of the TLS path (12.1).
pub const HOP_OTHER: u8 = 3;

pub(crate) fn bad<T>(what: &'static str) -> Result<T, Error> {
    Err(Error::Malformed(what))
}

// ------------------------------------------------------------------ 12.1: fields that go together

/// 12.1, values: a `subtype` is 1 to 4 when the channel beside it is optical. Zero otherwise.
fn subtype_fits(channel: u8, subtype: u8) -> Result<(), Error> {
    let fits = if channel == channel::OPTICAL { (1..=4).contains(&subtype) } else { subtype == 0 };
    if !fits {
        return bad("subtype is 1 to 4 for an optical channel and zero otherwise");
    }
    Ok(())
}

/// 12.1: a `ComponentRecord`, and the three observed bytes of an `ActivateRequest` or an add
/// request. `kex_bit` is 255 unless the channel is network. For network it is not 255.
///
/// 12.1, fields that go together: "Wherever a row above asks for a `kex_bit` other than 255,
/// every identifier from 0 to 15 meets it, an SSH identifier on a TLS path included." So which
/// identifier is named is not checked against the channel, here or in `path_fields`. "This row
/// removes no refusal: 255 is still required where a row above requires it."
fn channel_fields(channel: u8, subtype: u8, kex: u8) -> Result<(), Error> {
    range::channel(channel)?;
    subtype_fits(channel, subtype)?;
    range::kex_bit(kex)?;
    if channel != channel::NETWORK && kex != NO_KEX {
        return bad("kex_bit is 255 unless the channel is network");
    }
    if channel == channel::NETWORK && kex == NO_KEX {
        return bad("kex_bit is not 255 for a network channel");
    }
    Ok(())
}

/// 12.1: a `SiteComponentRecord`, and the three observed bytes of a `SiteActivateRequest`. On
/// the TLS path `hop` is 3 and `kex_bit` is not 255. On the relay path any listed value passes.
fn path_fields(path: u8, hop: u8, kex: u8) -> Result<(), Error> {
    range::path(path)?;
    range::hop(hop)?;
    range::kex_bit(kex)?;
    if path == path::TLS && hop != HOP_OTHER {
        return bad("hop is 3 on the TLS path");
    }
    if path == path::TLS && kex == NO_KEX {
        return bad("kex_bit is not 255 on the TLS path");
    }
    Ok(())
}

/// 12.1: an `FcHead` and an `AssuranceRecord`. `hybrid_flag` 1 goes with `mode` 1 and `kex_bit`
/// 1. `hybrid_flag` 0 goes with `kex_bit` 255. This is the part of the table of 7.5 that a
/// decoder can apply: whether a request is a refresh is known only in processing (12.7).
///
/// 12.1, values: the `kex_bit` of an `FcHead` or an `AssuranceRecord` is 1 or 255, because the
/// exchange a pairing runs is closed (5.9). `hybrid_flag` is 0 or 1, and the last two rules
/// below then leave 1 and 255 and no other value. So that row has no line of its own here: no
/// input could show whether the line was there, and no mutation could fail a test of it.
fn mode_fields(mode: u8, hybrid_flag: u8, kex_bit: u8) -> Result<(), Error> {
    range::mode(mode)?;
    range::flag(hybrid_flag)?;
    if hybrid_flag == 1 && mode != mode::HYBRID {
        return bad("hybrid_flag 1 goes with mode 1");
    }
    if hybrid_flag == 1 && kex_bit != KEX_HYBRID {
        return bad("hybrid_flag 1 goes with kex_bit 1");
    }
    if hybrid_flag == 0 && kex_bit != NO_KEX {
        return bad("hybrid_flag 0 goes with kex_bit 255");
    }
    Ok(())
}

/// A structure with one byte layout.
pub trait Wire: Sized + PartialEq {
    fn write(&self, w: &mut Writer);
    fn read(r: &mut Reader) -> Result<Self, Error>;

    fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        let x = Self::read(&mut r)?;
        r.end()?;
        Ok(x)
    }

    /// The bytes, without checking that they can be read back.
    fn to_bytes_unchecked(&self) -> Vec<u8> {
        let mut w = Writer::default();
        self.write(&mut w);
        w.0
    }

    /// The bytes. Fails if this value holds anything a receiver would reject.
    fn encode(&self) -> Result<Vec<u8>, Error> {
        let b = self.to_bytes_unchecked();
        match Self::decode(&b) {
            Ok(x) if x == *self => Ok(b),
            Ok(_) => bad("a field does not fit its encoding"),
            Err(e) => Err(e),
        }
    }
}

macro_rules! wire_types {
    ($($i:item)*) => { $(
        #[derive(Clone, Debug, PartialEq, Eq)]
        #[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
        $i
    )* };
}
pub(crate) use wire_types;

wire_types! {
    /// 12.3. `LegClaim = level u8 || lineages u8 || kex_alts u16`.
    pub struct LegClaim {
        pub level: u8,
        pub lineages: u8,
        pub kex_alts: u16,
    }

    /// 12.3, type 0x05. 70 bytes.
    pub struct ComponentRecord {
        pub enrol_id: B16,
        pub channel: u8,
        pub subtype: u8,
        pub kex_bit: u8,
        pub introducer_id: B16,
        pub root_id: B16,
        pub issued_at: u64,
        pub activated_on: u32,
    }

    /// 12.3, type 0x08. 58 bytes.
    pub struct SiteComponentRecord {
        pub component_id: B16,
        pub site_id: B16,
        pub path: u8,
        pub hop: u8,
        pub kex_bit: u8,
        pub operator_level: u8,
        pub issued_at: u64,
        pub g: u32,
        #[cfg_attr(feature = "serde", serde(rename = "E_eff"))]
        pub e_eff: u32,
    }

    /// 12.4: one centre's entry in a `QrPayload` that is not a transfer. 34 bytes.
    pub struct QrSeed {
        pub centre_id: u16,
        pub s: B32,
    }

    /// 12.4: one centre's entry in a transfer payload. 37 bytes: its `t`, then the three bytes
    /// that say what the old device's own records support at that centre (6.7 and 9.3).
    pub struct QrTransfer {
        pub centre_id: u16,
        pub t: B32,
        pub level: u8,
        pub kex_alts: u16,
    }

    /// The entries of a `QrPayload`, in one of its two layouts. Bit 0 of `flags` says which,
    /// and `encode` refuses a payload whose entries are not of the layout its `flags` name.
    #[cfg_attr(feature = "serde", serde(untagged))]
    pub enum QrEntries {
        Seeds(Vec<QrSeed>),
        Transfer(Vec<QrTransfer>),
    }

    /// 12.4, type 0x01. 44 + 34 * count bytes, and 44 + 37 * count for a transfer. `check` is
    /// computed, and verified on decoding.
    pub struct QrPayload {
        pub flags: u8,
        pub introducer_id: B16,
        pub enrol_id: B16,
        #[cfg_attr(feature = "serde", serde(rename = "centres"))]
        pub entries: QrEntries,
    }

    pub struct IssueEntry {
        pub enrol_id: B16,
        #[cfg_attr(feature = "serde", serde(rename = "C"))]
        pub c: Vec<B32>,
    }

    /// 12.4, type 0x02. 35 + 2 * m + n * (16 + 32 * m) bytes.
    pub struct IssueRecord {
        pub sig_alg: u8,
        pub introducer_id: B16,
        pub channel: u8,
        pub subtype: u8,
        pub expires_at: u64,
        pub centres: Vec<u16>,
        pub entries: Vec<IssueEntry>,
    }

    /// 12.2, type 0x0F. The six header bytes and nothing else: it carries no reason.
    pub struct Refused {}

    /// 12.4, type 0x0C. 8 bytes. Sent over TLS, for a network component (6.2).
    pub struct ComponentRequest {
        pub centre_id: u16,
    }

    /// 12.4, type 0x0D. 54 bytes.
    pub struct ComponentReply {
        pub enrol_id: B16,
        pub s: B32,
    }

    /// 12.5, type 0x03. 123 bytes.
    pub struct ActivateRequest {
        pub centre_id: u16,
        pub enrol_id: B16,
        pub device_nonce: B32,
        pub observed_channel: u8,
        pub observed_subtype: u8,
        pub observed_kex: u8,
        pub revoke_commit: B32,
        pub tag1: B32,
    }

    /// 12.5, type 0x04. 160 bytes.
    pub struct ActivateResponse {
        pub account_id: B16,
        pub centre_nonce: B32,
        #[cfg_attr(feature = "serde", serde(rename = "R"))]
        pub r: ComponentRecord,
        pub claim: LegClaim,
        pub tag2: B32,
    }

    /// 12.5, type 0x0A. 56 bytes. 12.2 and 12.5: it has no reply. A centre answers it with
    /// nothing, whether or not it closed an account (6.5).
    pub struct RevokeRequest {
        pub centre_id: u16,
        pub account_id: B16,
        pub r: B32,
    }

    /// 12.5, type 0x09. 81 bytes, then a signature whose length `sig_alg` fixes: 7,937 bytes
    /// with `sig_alg` 2 and 17,169 with `sig_alg` 3.
    pub struct SiteComponentRequest {
        pub centre_id: u16,
        pub site_id: B16,
        pub cert_id: B16,
        pub nonce: B32,
        pub sent_at: u64,
        pub sig_alg: u8,
        pub signature: Blob,
    }

    /// 12.5, type 0x0B. 54 bytes: the centre's answer on the TLS path of 6.10. On the relay
    /// path the same two fields are a response payload with no header (12.6).
    pub struct SiteComponentReply {
        pub component_id: B16,
        pub sk: B32,
    }

    /// 12.5, type 0x06. 143 bytes.
    pub struct SiteActivateRequest {
        pub centre_id: u16,
        pub site_id: B16,
        pub component_id: B16,
        pub site_nonce: B32,
        pub observed_path: u8,
        pub observed_hop: u8,
        pub observed_kex: u8,
        #[cfg_attr(feature = "serde", serde(rename = "E"))]
        pub e: u32,
        pub site_auth: B32,
        pub tag1: B32,
    }

    /// 12.5, type 0x07. 132 bytes.
    pub struct SiteActivateResponse {
        pub centre_nonce: B32,
        #[cfg_attr(feature = "serde", serde(rename = "SiteComponentRecord"))]
        pub record: SiteComponentRecord,
        pub claim: LegClaim,
        pub tag2: B32,
    }

    /// 12.6, type 0x10.
    pub struct ExchangeRequest {
        pub centre_id: u16,
        pub account_id: B16,
        pub n: u64,
        pub sealed: Blob,
    }

    /// 12.6, type 0x11.
    pub struct ExchangeResponse {
        pub centre_id: u16,
        pub account_id: B16,
        pub n: u64,
        pub sealed: Blob,
    }

    /// 12.6. `req_type u8 || payload bytes<u32> || padding`. The padding is not a field.
    pub struct RequestBody {
        pub req_type: u8,
        pub payload: Blob,
    }

    pub struct Notice {
        pub notice: u8,
        pub data: Blob,
    }

    /// 12.6. `status u8 || claim(4) || count u8 || count * { notice u8 || data bytes<u16> }
    /// || payload bytes<u32> || padding`.
    pub struct ResponseBody {
        pub status: u8,
        pub claim: LegClaim,
        pub notices: Vec<Notice>,
        pub payload: Blob,
    }

    /// 12.7, type 0x20. 156 bytes: a 48-byte head and the sealed 92-byte body.
    /// 12.1, fields that take any value: `g` and `E`.
    pub struct Ticket {
        pub centre_id: u16,
        pub site_id: B16,
        pub g: u32,
        #[cfg_attr(feature = "serde", serde(rename = "E"))]
        pub e: u32,
        pub ticket_id: B16,
        pub sealed: Bytes<108>,
    }

    /// 12.7. The 92 bytes sealed inside a ticket.
    pub struct TicketBody {
        pub k_c: B32,
        pub bind: B32,
        pub device_claim: LegClaim,
        pub site_claim: LegClaim,
        pub policy_version: u32,
        pub issued_at: u64,
        pub expires_at: u64,
    }

    /// 12.6, the response payload of `req_type` 3. 224 bytes. `record_version` and `E_eff`
    /// are the `site_state` of 7.3: the version of the site's record that the centre holds,
    /// and the epoch in which the site's key took the generation the ticket names.
    pub struct TicketResponse {
        pub k_c: B32,
        #[cfg_attr(feature = "serde", serde(rename = "Ticket"))]
        pub ticket: Ticket,
        pub device_claim: LegClaim,
        pub site_claim: LegClaim,
        pub policy_version: u32,
        pub issued_at: u64,
        pub expires_at: u64,
        pub record_version: u32,
        #[cfg_attr(feature = "serde", serde(rename = "E_eff"))]
        pub e_eff: u32,
    }

    /// 12.7, type 0x21. `FcHead`, 91 + 156 * count bytes and 1,216 more with a share, then the
    /// sealed 62-byte policy part.
    pub struct FirstContact {
        pub site_id: B16,
        pub bind: B32,
        pub profile: u8,
        pub mode: u8,
        pub hybrid_flag: u8,
        pub kex_bit: u8,
        pub tickets: Vec<Ticket>,
        pub device_nonce: B32,
        #[cfg_attr(feature = "serde", serde(default, skip_serializing_if = "Option::is_none"))]
        pub device_share: Option<Blob>,
        pub sealed: Bytes<78>,
    }

    /// 12.7. The 62 bytes sealed inside a `FirstContact`.
    pub struct FcInner {
        pub profile: u8,
        pub min_centres: u8,
        pub tolerance: u8,
        pub min_assurance: u8,
        pub max_age_days: u16,
        pub refresh_of: B16,
        pub base: u64,
        pub ar_hash: B32,
    }

    /// 12.7, type 0x22. 12.1: it is read by the device that sent the request, which knows
    /// whether it asked for a share, so the decoder has to be told.
    pub struct FirstContactResponse {
        pub pairing_id: B16,
        pub site_nonce: B32,
        pub fc_hash: B64,
        pub cert_id: B16,
        #[cfg_attr(feature = "serde", serde(default, skip_serializing_if = "Option::is_none"))]
        pub site_share: Option<Blob>,
        #[cfg_attr(feature = "serde", serde(rename = "sealed_AR"))]
        pub sealed_ar: Blob,
        pub sig_alg: u8,
        pub signature: Blob,
    }

    /// 12.7: one row of an `AssuranceRecord`, 22 bytes. `E_eff` is the epoch in which the
    /// site's key took the generation `g` (9.4).
    pub struct ArLeg {
        pub centre_id: u16,
        pub g: u32,
        #[cfg_attr(feature = "serde", serde(rename = "E"))]
        pub e: u32,
        #[cfg_attr(feature = "serde", serde(rename = "E_eff"))]
        pub e_eff: u32,
        pub device_claim: LegClaim,
        pub site_claim: LegClaim,
    }

    /// 12.7, type 0x23. 72 + 22 * count bytes.
    pub struct AssuranceRecord {
        pub pairing_id: B16,
        pub profile: u8,
        pub mode: u8,
        pub tolerance: u8,
        pub min_centres: u8,
        pub min_assurance: u8,
        pub max_age_days: u16,
        pub identity_hash: B32,
        pub established_at: u64,
        pub hybrid_flag: u8,
        pub kex_bit: u8,
        #[cfg_attr(feature = "serde", serde(rename = "centres"))]
        pub legs: Vec<ArLeg>,
    }

    /// 12.8, type 0x30. 54 bytes.
    pub struct SessionOpen {
        pub sid: B16,
        pub device_nonce: B32,
    }

    /// 12.8, type 0x31. 70 bytes.
    pub struct SessionAccept {
        pub site_nonce: B32,
        pub tag: B32,
    }

    /// 12.8, type 0x32. The sealed part is 17 to 16,401 bytes.
    pub struct Record {
        pub sess_id: B16,
        pub seq: u64,
        pub sealed: Blob,
    }

    /// 12.8, type 0x33. 22 bytes.
    pub struct PskIdentity {
        pub sid: B16,
    }
}

// ------------------------------------------------------------------ 12.3

impl Wire for LegClaim {
    fn write(&self, w: &mut Writer) {
        w.u8(self.level);
        w.u8(self.lineages);
        w.u16(self.kex_alts);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        // 12.3: `lineages` takes any value. 12.1: so does `kex_alts`. 5.9 and 9.3: a bit the
        // draft does not define is accepted and kept, and counts for nothing until policy
        // trusts it.
        Ok(LegClaim { level: range::level(r.u8()?)?, lineages: r.u8()?, kex_alts: r.u16()? })
    }
}

// ------------------------------------------------------------------ 12.2

impl Wire for Refused {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::REFUSED));
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::REFUSED)?;
        Ok(Refused {})
    }
}

impl Wire for ComponentRecord {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::COMPONENT_RECORD));
        w.put(self.enrol_id);
        w.u8(self.channel);
        w.u8(self.subtype);
        w.u8(self.kex_bit);
        w.u8(0);
        w.put(self.introducer_id);
        w.put(self.root_id);
        w.u64(self.issued_at);
        w.u32(self.activated_on);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::COMPONENT_RECORD)?;
        let enrol_id = r.arr()?;
        let channel = r.u8()?;
        let subtype = r.u8()?;
        let kex_bit = r.u8()?;
        channel_fields(channel, subtype, kex_bit)?;
        if r.u8()? != 0 {
            return bad("reserved");
        }
        let introducer_id: B16 = r.arr()?;
        let root_id: B16 = r.arr()?;
        // 12.1: `introducer_id` and `root_id` are zero when the channel is network or transfer.
        // 12.1, fields that take any value: on an optical or direct component both take any
        // value, zero included. Zero is no introducer's identifier, and 6.3 finds none.
        let no_introducer = channel == channel::NETWORK || channel == channel::TRANSFER;
        if no_introducer && !introducer_id.is_zero() {
            return bad("introducer_id is zero for a network or transfer component");
        }
        if no_introducer && !root_id.is_zero() {
            return bad("root_id is zero for a network or transfer component");
        }
        Ok(ComponentRecord {
            enrol_id,
            channel,
            subtype,
            kex_bit,
            introducer_id,
            root_id,
            issued_at: r.u64()?,
            activated_on: r.u32()?,
        })
    }
}

impl Wire for SiteComponentRecord {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::SITE_COMPONENT_RECORD));
        w.put(self.component_id);
        w.put(self.site_id);
        w.u8(self.path);
        w.u8(self.hop);
        w.u8(self.kex_bit);
        w.u8(self.operator_level);
        w.u64(self.issued_at);
        w.u32(self.g);
        w.u32(self.e_eff);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::SITE_COMPONENT_RECORD)?;
        let x = SiteComponentRecord {
            component_id: r.arr()?,
            site_id: r.arr()?,
            path: r.u8()?,
            hop: r.u8()?,
            kex_bit: r.u8()?,
            operator_level: range::level(r.u8()?)?,
            issued_at: r.u64()?,
            g: r.u32()?,
            e_eff: r.u32()?,
        };
        path_fields(x.path, x.hop, x.kex_bit)?;
        // 12.1: `operator_level` is zero on the TLS path.
        if x.path == path::TLS && x.operator_level != 0 {
            return bad("operator_level is zero on the TLS path");
        }
        Ok(x)
    }
}

// ------------------------------------------------------------------ 12.4

impl Wire for QrPayload {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::QR_PAYLOAD));
        w.u8(self.flags);
        w.put(self.introducer_id);
        w.put(self.enrol_id);
        w.u8(self.entries.len() as u8);
        match &self.entries {
            QrEntries::Seeds(seeds) => {
                for s in seeds {
                    w.u16(s.centre_id);
                    w.put(s.s);
                }
            }
            QrEntries::Transfer(entries) => {
                for e in entries {
                    w.u16(e.centre_id);
                    w.put(e.t);
                    w.u8(e.level);
                    w.u16(e.kex_alts);
                }
            }
        }
        let check = h(&w.0);
        w.put(&check[..4]);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::QR_PAYLOAD)?;
        let flags = r.u8()?;
        if flags & !1 != 0 {
            return bad("flags");
        }
        let introducer_id: B16 = r.arr()?;
        // 12.1: a transfer payload has a zero `introducer_id`.
        if flags & 1 == 1 && !introducer_id.is_zero() {
            return bad("a transfer payload has a zero introducer_id");
        }
        let enrol_id = r.arr()?;
        let count = range::count(r.u8()?, 1, 4)?;
        // 12.1: each entry of a transfer payload ends with the three bytes that say what the
        // old device's records support. "No other payload has those bytes."
        let entries = if flags & 1 == 1 {
            let mut entries = Vec::new();
            for _ in 0..count {
                // 12.1: "`level`, in a claim and in an entry of a transfer payload", is 0 to
                // 3. `kex_alts` takes any value, here as everywhere.
                entries.push(QrTransfer { centre_id: r.u16()?, t: r.arr()?, level: range::level(r.u8()?)?, kex_alts: r.u16()? });
            }
            QrEntries::Transfer(entries)
        } else {
            let mut seeds = Vec::new();
            for _ in 0..count {
                seeds.push(QrSeed { centre_id: r.u16()?, s: r.arr()? });
            }
            QrEntries::Seeds(seeds)
        };
        // 12.4: the centres are in ascending order of `centre_id`. 12.1: strictly.
        range::ascending(entries.centre_ids())?;
        // 12.4: a reader MUST verify `check`.
        let expect = h(r.consumed());
        if r.take(4)? != &expect[..4] {
            return bad("check");
        }
        Ok(QrPayload { flags, introducer_id, enrol_id, entries })
    }
}

impl QrEntries {
    pub fn len(&self) -> usize {
        match self {
            QrEntries::Seeds(v) => v.len(),
            QrEntries::Transfer(v) => v.len(),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// The centres named, in the order of the entries.
    pub fn centre_ids(&self) -> Vec<u16> {
        match self {
            QrEntries::Seeds(v) => v.iter().map(|s| s.centre_id).collect(),
            QrEntries::Transfer(v) => v.iter().map(|e| e.centre_id).collect(),
        }
    }
}

impl QrPayload {
    /// 12.4: as text, a `QrPayload` is the base64url encoding of its bytes (RFC 4648,
    /// section 5) with no padding.
    pub fn to_text(&self) -> Result<String, Error> {
        Ok(to_base64url(&self.encode()?))
    }

    /// 12.4: "A reader refuses any other character, and any text that does not decode to a
    /// whole payload." `from_base64url` says how the second half is read here.
    pub fn from_text(text: &str) -> Result<Self, Error> {
        let Some(bytes) = from_base64url(text) else {
            return bad("text that is not base64url without padding");
        };
        Self::decode(&bytes)
    }
}

impl Wire for IssueRecord {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::ISSUE_RECORD));
        w.u8(self.sig_alg);
        w.put(self.introducer_id);
        w.u8(self.channel);
        w.u8(self.subtype);
        w.u64(self.expires_at);
        w.u8(self.centres.len() as u8);
        for c in &self.centres {
            w.u16(*c);
        }
        w.u8(self.entries.len() as u8);
        for e in &self.entries {
            w.put(e.enrol_id);
            for c in &e.c {
                w.put(c);
            }
        }
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::ISSUE_RECORD)?;
        let sig_alg = range::sig_alg(r.u8()?)?;
        let introducer_id = r.arr()?;
        let channel = r.u8()?;
        // 12.4 and 6.2: an issue record is for channel 1 or 2.
        if channel != channel::DIRECT && channel != channel::OPTICAL {
            return bad("an issue record is for channel 1 or 2");
        }
        let subtype = r.u8()?;
        subtype_fits(channel, subtype)?;
        let expires_at = r.u64()?;
        let m = range::count(r.u8()?, 1, 4)?;
        let mut centres = Vec::new();
        for _ in 0..m {
            centres.push(r.u16()?);
        }
        // 12.4: the centres are in ascending order of `centre_id`. 12.1: strictly.
        range::ascending(centres.iter().copied())?;
        // 12.4: "`n` is 1 to 50 whatever the `subtype`."
        let n = range::count(r.u8()?, 1, 50)?;
        // 12.4: a decoder does not compare the `enrol_id` values of the entries. A centre
        // refuses a record that repeats one, in processing (6.2).
        let mut entries = Vec::new();
        for _ in 0..n {
            let enrol_id = r.arr()?;
            let mut c = Vec::new();
            for _ in 0..m {
                c.push(r.arr()?);
            }
            entries.push(IssueEntry { enrol_id, c });
        }
        Ok(IssueRecord { sig_alg, introducer_id, channel, subtype, expires_at, centres, entries })
    }
}

impl Wire for ComponentRequest {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::COMPONENT_REQUEST));
        w.u16(self.centre_id);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::COMPONENT_REQUEST)?;
        Ok(ComponentRequest { centre_id: r.u16()? })
    }
}

impl Wire for ComponentReply {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::COMPONENT_REPLY));
        w.put(self.enrol_id);
        w.put(self.s);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::COMPONENT_REPLY)?;
        Ok(ComponentReply { enrol_id: r.arr()?, s: r.arr()? })
    }
}

// ------------------------------------------------------------------ 12.5

impl Wire for ActivateRequest {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::ACTIVATE_REQUEST));
        w.u16(self.centre_id);
        w.put(self.enrol_id);
        w.put(self.device_nonce);
        w.u8(self.observed_channel);
        w.u8(self.observed_subtype);
        w.u8(self.observed_kex);
        w.put(self.revoke_commit);
        w.put(self.tag1);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::ACTIVATE_REQUEST)?;
        let x = ActivateRequest {
            centre_id: r.u16()?,
            enrol_id: r.arr()?,
            device_nonce: r.arr()?,
            observed_channel: r.u8()?,
            observed_subtype: r.u8()?,
            observed_kex: r.u8()?,
            revoke_commit: r.arr()?,
            tag1: r.arr()?,
        };
        channel_fields(x.observed_channel, x.observed_subtype, x.observed_kex)?;
        Ok(x)
    }
}

impl ActivateRequest {
    /// The 91 bytes `tag1` covers.
    pub fn before_tag(&self) -> Vec<u8> {
        let b = self.to_bytes_unchecked();
        b[..b.len() - 32].to_vec()
    }
}

impl Wire for ActivateResponse {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::ACTIVATE_RESPONSE));
        w.put(self.account_id);
        w.put(self.centre_nonce);
        self.r.write(w);
        self.claim.write(w);
        w.put(self.tag2);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::ACTIVATE_RESPONSE)?;
        Ok(ActivateResponse {
            account_id: r.arr()?,
            centre_nonce: r.arr()?,
            r: ComponentRecord::read(r)?,
            claim: LegClaim::read(r)?,
            tag2: r.arr()?,
        })
    }
}

impl ActivateResponse {
    /// The response without `tag2`: the second half of the transcript `T`.
    pub fn before_tag(&self) -> Vec<u8> {
        let b = self.to_bytes_unchecked();
        b[..b.len() - 32].to_vec()
    }
}

impl Wire for RevokeRequest {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::REVOKE_REQUEST));
        w.u16(self.centre_id);
        w.put(self.account_id);
        w.put(self.r);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::REVOKE_REQUEST)?;
        Ok(RevokeRequest { centre_id: r.u16()?, account_id: r.arr()?, r: r.arr()? })
    }
}

impl Wire for SiteComponentRequest {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::SITE_COMPONENT_REQUEST));
        w.u16(self.centre_id);
        w.put(self.site_id);
        w.put(self.cert_id);
        w.put(self.nonce);
        w.u64(self.sent_at);
        w.u8(self.sig_alg);
        w.put(&self.signature);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::SITE_COMPONENT_REQUEST)?;
        let centre_id = r.u16()?;
        let site_id = r.arr()?;
        let cert_id = r.arr()?;
        let nonce = r.arr()?;
        let sent_at = r.u64()?;
        // 12.1 and 12.5: 2 or 3, since an online key signs.
        let sig_alg = range::online_sig_alg(r.u8()?)?;
        // 12.5: a signature has no length prefix. Its length is the one 5.5 gives for the
        // `sig_alg` before it, and any other length is malformed.
        let signature = r.blob(sig_len(sig_alg)?)?;
        Ok(SiteComponentRequest { centre_id, site_id, cert_id, nonce, sent_at, sig_alg, signature })
    }
}

impl SiteComponentRequest {
    /// The 81 bytes before the signature. The online key signs `"MC1 site comp"` and these.
    pub fn before_signature(&self) -> Vec<u8> {
        let b = self.to_bytes_unchecked();
        b[..81].to_vec()
    }
}

impl Wire for SiteComponentReply {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::SITE_COMPONENT_REPLY));
        w.put(self.component_id);
        w.put(self.sk);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::SITE_COMPONENT_REPLY)?;
        Ok(SiteComponentReply { component_id: r.arr()?, sk: r.arr()? })
    }
}

impl Wire for SiteActivateRequest {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::SITE_ACTIVATE_REQUEST));
        w.u16(self.centre_id);
        w.put(self.site_id);
        w.put(self.component_id);
        w.put(self.site_nonce);
        w.u8(self.observed_path);
        w.u8(self.observed_hop);
        w.u8(self.observed_kex);
        w.u32(self.e);
        w.put(self.site_auth);
        w.put(self.tag1);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::SITE_ACTIVATE_REQUEST)?;
        let x = SiteActivateRequest {
            centre_id: r.u16()?,
            site_id: r.arr()?,
            component_id: r.arr()?,
            site_nonce: r.arr()?,
            observed_path: r.u8()?,
            observed_hop: r.u8()?,
            observed_kex: r.u8()?,
            e: r.u32()?,
            // 12.5: a decoder accepts any 32 bytes. Whether `site_auth` is zero depends on
            // whether the component is the site's first, which only the centre knows (12.1).
            site_auth: r.arr()?,
            tag1: r.arr()?,
        };
        path_fields(x.observed_path, x.observed_hop, x.observed_kex)?;
        Ok(x)
    }
}

impl SiteActivateRequest {
    /// The 79 bytes `site_auth` covers.
    pub fn before_site_auth(&self) -> Vec<u8> {
        self.to_bytes_unchecked()[..79].to_vec()
    }
    /// The 111 bytes `tag1` covers.
    pub fn before_tag(&self) -> Vec<u8> {
        self.to_bytes_unchecked()[..111].to_vec()
    }
}

impl Wire for SiteActivateResponse {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::SITE_ACTIVATE_RESPONSE));
        w.put(self.centre_nonce);
        self.record.write(w);
        self.claim.write(w);
        w.put(self.tag2);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::SITE_ACTIVATE_RESPONSE)?;
        Ok(SiteActivateResponse {
            centre_nonce: r.arr()?,
            record: SiteComponentRecord::read(r)?,
            claim: LegClaim::read(r)?,
            tag2: r.arr()?,
        })
    }
}

impl SiteActivateResponse {
    pub fn before_tag(&self) -> Vec<u8> {
        let b = self.to_bytes_unchecked();
        b[..b.len() - 32].to_vec()
    }
}

// ------------------------------------------------------------------ 12.6

fn write_exchange(w: &mut Writer, t: u8, centre_id: u16, account_id: &B16, n: u64, sealed: &Blob) {
    w.put(crate::wire::header(t));
    w.u16(centre_id);
    w.put(account_id);
    w.u64(n);
    w.bytes32(&sealed.0);
}

fn read_exchange(r: &mut Reader, t: u8) -> Result<(u16, B16, u64, Blob), Error> {
    r.header(t)?;
    let centre_id = r.u16()?;
    let account_id = r.arr()?;
    let n = r.u64()?;
    // 12.6: at most 1 MiB + 16. 12.1: a sealed part shorter than 16 bytes is malformed.
    // 12.6: padding is a rule of the body. The envelope is refused only for a sealed part
    // shorter than 16 bytes or longer than 1 MiB + 16, although an honest one is 16 more than a
    // multiple of 256. `RequestBody` and `ResponseBody` refuse the rest.
    let sealed = r.bytes32(MAX_BODY + TAG_LEN)?;
    if sealed.0.len() < TAG_LEN {
        return bad("sealed part shorter than its tag");
    }
    Ok((centre_id, account_id, n, sealed))
}

impl Wire for ExchangeRequest {
    fn write(&self, w: &mut Writer) {
        write_exchange(w, ty::EXCHANGE_REQUEST, self.centre_id, &self.account_id, self.n, &self.sealed);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        let (centre_id, account_id, n, sealed) = read_exchange(r, ty::EXCHANGE_REQUEST)?;
        Ok(ExchangeRequest { centre_id, account_id, n, sealed })
    }
}

impl Wire for ExchangeResponse {
    fn write(&self, w: &mut Writer) {
        write_exchange(w, ty::EXCHANGE_RESPONSE, self.centre_id, &self.account_id, self.n, &self.sealed);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        let (centre_id, account_id, n, sealed) = read_exchange(r, ty::EXCHANGE_RESPONSE)?;
        Ok(ExchangeResponse { centre_id, account_id, n, sealed })
    }
}

/// `head = header || centre_id || account_id || n` (6.8): the associated data of an exchange.
/// 12.1: the head is every byte before the length prefix of the sealed part, and the prefix is
/// not part of it. 12.6: it is the first 32 bytes.
pub fn exchange_head(t: u8, centre_id: u16, account_id: &B16, n: u64) -> Vec<u8> {
    let mut w = Writer::with_header(t);
    w.u16(centre_id);
    w.put(account_id);
    w.u64(n);
    w.0
}

/// 12.6: zero bytes up to the next multiple of 256, and none if the body already ends on one.
fn pad(w: &mut Writer) {
    while w.0.len() % 256 != 0 {
        w.0.push(0);
    }
}

/// 12.6: padding is required. The whole body is a multiple of 256 bytes, and the padding is all
/// zero and shorter than 256 bytes.
fn unpad(r: &mut Reader) -> Result<(), Error> {
    let total = r.consumed().len() + r.remaining();
    let p = r.rest();
    if p.len() >= 256 || total % 256 != 0 || p.iter().any(|b| *b != 0) {
        return bad("padding");
    }
    Ok(())
}

impl Wire for RequestBody {
    fn write(&self, w: &mut Writer) {
        w.u8(self.req_type);
        w.bytes32(&self.payload.0);
        pad(w);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        if r.remaining() > MAX_BODY {
            return bad("body over 1 MiB");
        }
        // 12.1: `req_type`, `status`, a fetch `kind` and a record `type` take the values of
        // their own tables in 12.6 and 12.8, and no other.
        let req_type = range::count(r.u8()?, 0, 9).map_err(|_| Error::Malformed("req_type"))?;
        let payload = r.bytes32(MAX_BODY)?;
        unpad(r)?;
        Ok(RequestBody { req_type, payload })
    }
}

impl Wire for ResponseBody {
    fn write(&self, w: &mut Writer) {
        w.u8(self.status);
        self.claim.write(w);
        w.u8(self.notices.len() as u8);
        for n in &self.notices {
            w.u8(n.notice);
            w.bytes16(&n.data.0);
        }
        w.bytes32(&self.payload.0);
        pad(w);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        if r.remaining() > MAX_BODY {
            return bad("body over 1 MiB");
        }
        let status = range::count(r.u8()?, 0, 6).map_err(|_| Error::Malformed("status"))?;
        let claim = LegClaim::read(r)?;
        let count = r.u8()?;
        let mut notices = Vec::new();
        for _ in 0..count {
            // 12.6: a receiver ignores a notice whose number it does not know, and none is
            // defined, so none is refused. They are kept, so that what was read can be written
            // back byte for byte.
            // 12.6: a sender sets `count` to zero, and a decoder accepts any number of notices
            // with any values. `encode` refuses what a receiver would refuse and nothing else,
            // so it will write a notice.
            notices.push(Notice { notice: r.u8()?, data: r.bytes16(u16::MAX as usize)? });
        }
        let payload = r.bytes32(MAX_BODY)?;
        // 12.6: a response whose `status` is not zero has an empty payload, whatever was asked,
        // and one with anything in it is malformed.
        if status != 0 && !payload.0.is_empty() {
            return bad("a response whose status is not zero has an empty payload");
        }
        unpad(r)?;
        Ok(ResponseBody { status, claim, notices, payload })
    }
}

impl ResponseBody {
    /// 12.6: a response is read with its request. The payload for the `req_type` that was
    /// asked, or `None` when `status` is not zero and there is no payload.
    ///
    /// 12.6: "Its reader is given a `req_type` of the table above, and refuses when given any
    /// other, whatever the `status`."
    pub fn response(&self, req_type: u8) -> Result<Option<Response>, Error> {
        if req_type > 9 {
            return bad("a response is read with a req_type of the table");
        }
        if self.status != 0 {
            return Ok(None);
        }
        Response::from_payload(req_type, &self.payload.0).map(Some)
    }
}

/// The request payload of each `req_type` (12.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    Ping,
    AddComponent {
        enrol_id: B16,
        device_nonce: B32,
        observed_channel: u8,
        observed_subtype: u8,
        observed_kex: u8,
        tag1: B32,
    },
    Issue { record: IssueRecord, issue_sig: Blob, seeds: Vec<B32> },
    Ticket { site_id: B16, bind: B32 },
    RelaySiteComponent { site_id: B16 },
    Transfer { enrol_id: B16, t: B32, close_old: u8 },
    RotateRevocation { revoke_commit: B32 },
    Retire,
    Fetch { kind: u8, key: Blob },
    /// 12.6, `req_type` 9: one `OperatorGrant`, whole (12.10).
    PresentGrant(Box<OperatorGrant>),
}

impl Request {
    pub fn req_type(&self) -> u8 {
        match self {
            Request::Ping => 0,
            Request::AddComponent { .. } => 1,
            Request::Issue { .. } => 2,
            Request::Ticket { .. } => 3,
            Request::RelaySiteComponent { .. } => 4,
            Request::Transfer { .. } => 5,
            Request::RotateRevocation { .. } => 6,
            Request::Retire => 7,
            Request::Fetch { .. } => 8,
            Request::PresentGrant(_) => 9,
        }
    }

    fn write(&self, w: &mut Writer) {
        match self {
            Request::Ping | Request::Retire => {}
            Request::AddComponent { enrol_id, device_nonce, observed_channel, observed_subtype, observed_kex, tag1 } => {
                w.put(enrol_id);
                w.put(device_nonce);
                w.u8(*observed_channel);
                w.u8(*observed_subtype);
                w.u8(*observed_kex);
                w.put(tag1);
            }
            Request::Issue { record, issue_sig, seeds } => {
                w.bytes32(&record.to_bytes_unchecked());
                w.bytes16(&issue_sig.0);
                for s in seeds {
                    w.put(s);
                }
            }
            Request::Ticket { site_id, bind } => {
                w.put(site_id);
                w.put(bind);
            }
            Request::RelaySiteComponent { site_id } => w.put(site_id),
            Request::Transfer { enrol_id, t, close_old } => {
                w.put(enrol_id);
                w.put(t);
                w.u8(*close_old);
            }
            Request::RotateRevocation { revoke_commit } => w.put(revoke_commit),
            Request::Fetch { kind, key } => {
                w.u8(*kind);
                w.bytes16(&key.0);
            }
            Request::PresentGrant(grant) => grant.write(w),
        }
    }

    fn read(req_type: u8, r: &mut Reader) -> Result<Self, Error> {
        Ok(match req_type {
            0 => Request::Ping,
            1 => {
                let (enrol_id, device_nonce) = (r.arr()?, r.arr()?);
                let (observed_channel, observed_subtype, observed_kex) = (r.u8()?, r.u8()?, r.u8()?);
                channel_fields(observed_channel, observed_subtype, observed_kex)?;
                Request::AddComponent { enrol_id, device_nonce, observed_channel, observed_subtype, observed_kex, tag1: r.arr()? }
            }
            2 => {
                let rec = r.bytes32(MAX_BODY)?;
                let record = IssueRecord::decode(&rec.0)?;
                // 12.6: `issue_sig` has the length 5.5 gives for the record's `sig_alg`.
                let issue_sig = r.bytes16(u16::MAX as usize)?;
                if issue_sig.0.len() != sig_len(record.sig_alg)? {
                    return bad("issue_sig length");
                }
                // 12.6: `n` seeds, where `n` is the record's own count of entries.
                let mut seeds = Vec::new();
                for _ in 0..record.entries.len() {
                    seeds.push(r.arr()?);
                }
                Request::Issue { record, issue_sig, seeds }
            }
            3 => Request::Ticket { site_id: r.arr()?, bind: r.arr()? },
            4 => Request::RelaySiteComponent { site_id: r.arr()? },
            5 => Request::Transfer {
                enrol_id: r.arr()?,
                t: r.arr()?,
                close_old: range::flag(r.u8()?)?, // 12.1: 0 or 1
            },
            6 => Request::RotateRevocation { revoke_commit: r.arr()? },
            7 => Request::Retire,
            8 => {
                let kind = range::count(r.u8()?, 1, 6).map_err(|_| Error::Malformed("fetch kind"))?;
                // 12.6: 16 bytes for kinds 1 to 3, empty for kinds 4 and 5, and the 4 bytes of
                // a `version u32` for kind 6. A key of any other length is malformed.
                let key = r.bytes16(u16::MAX as usize)?;
                let want = match kind {
                    1..=3 => 16,
                    6 => 4,
                    _ => 0,
                };
                if key.0.len() != want {
                    return bad("fetch key length");
                }
                Request::Fetch { kind, key }
            }
            // 12.1: the `OperatorGrant` that is the payload of request type 9 is decoded by
            // all of its own rules, its header included.
            9 => Request::PresentGrant(Box::new(OperatorGrant::read(r)?)),
            _ => return bad("req_type"),
        })
    }

    pub fn to_payload(&self) -> Result<Vec<u8>, Error> {
        let mut w = Writer::default();
        self.write(&mut w);
        match Self::from_payload(self.req_type(), &w.0) {
            Ok(x) if x == *self => Ok(w.0),
            Ok(_) => bad("a field does not fit its encoding"),
            Err(e) => Err(e),
        }
    }

    /// 12.6: a payload that is not exactly what its row lists is malformed.
    pub fn from_payload(req_type: u8, payload: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(payload);
        let x = Self::read(req_type, &mut r)?;
        r.end()?;
        Ok(x)
    }

    /// The whole padded plaintext body of an exchange request.
    pub fn to_body(&self) -> Result<Vec<u8>, Error> {
        RequestBody { req_type: self.req_type(), payload: Blob(self.to_payload()?) }.encode()
    }

    /// Reads a whole body: the frame and padding of `RequestBody`, then the payload its
    /// `req_type` names.
    pub fn from_body(body: &[u8]) -> Result<Self, Error> {
        let rb = RequestBody::decode(body)?;
        Self::from_payload(rb.req_type, &rb.payload.0)
    }
}

/// The response payload of each `req_type` (12.6), for status 0. 12.6: under any other status
/// the payload is empty, whatever was asked. `ResponseBody` refuses anything else, and
/// `ResponseBody::response` gives `None`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Response {
    /// Ping, transfer, rotate revocation, retire and present grant.
    Empty,
    AddComponent { centre_nonce: B32, r: ComponentRecord, claim: LegClaim, tag2: B32 },
    Issue { accepted: u8 },
    Ticket(TicketResponse),
    /// `component_id(16)`, `sk(32)`: the fields of a `SiteComponentReply`, with no header.
    RelaySiteComponent { component_id: B16, sk: B32 },
    Fetch { data: Blob },
}

impl Response {
    fn write(&self, w: &mut Writer) {
        match self {
            Response::Empty => {}
            Response::AddComponent { centre_nonce, r, claim, tag2 } => {
                w.put(centre_nonce);
                r.write(w);
                claim.write(w);
                w.put(tag2);
            }
            Response::Issue { accepted } => w.u8(*accepted),
            Response::Ticket(t) => t.write(w),
            Response::RelaySiteComponent { component_id, sk } => {
                w.put(component_id);
                w.put(sk);
            }
            Response::Fetch { data } => w.bytes32(&data.0),
        }
    }

    fn read(req_type: u8, r: &mut Reader) -> Result<Self, Error> {
        Ok(match req_type {
            0 | 5 | 6 | 7 | 9 => Response::Empty,
            // 12.6: the `claim` of this payload equals the `claim` of the body around it. The
            // device compares them (6.6). A decoder does not.
            1 => Response::AddComponent {
                centre_nonce: r.arr()?,
                r: ComponentRecord::read(r)?,
                claim: LegClaim::read(r)?,
                tag2: r.arr()?,
            },
            // 12.6: `accepted` equals `n`, the count of entries in the record of the request.
            // A decoder accepts any value, and the introducer that sent the request compares.
            2 => Response::Issue { accepted: r.u8()? },
            3 => Response::Ticket(TicketResponse::read(r)?),
            4 => Response::RelaySiteComponent { component_id: r.arr()?, sk: r.arr()? },
            // 12.1: opaque bytes are not looked into. "The decoder of a fetch response accepts
            // any `data`, whatever kind was asked." Whoever asked reads it by the `kind` it
            // asked for (12.6): see `Fetched`.
            8 => Response::Fetch { data: r.bytes32(MAX_BODY)? },
            _ => return bad("req_type"),
        })
    }

    pub fn to_payload(&self, req_type: u8) -> Result<Vec<u8>, Error> {
        let mut w = Writer::default();
        self.write(&mut w);
        match Self::from_payload(req_type, &w.0) {
            Ok(x) if x == *self => Ok(w.0),
            Ok(_) => bad("a field does not fit its encoding"),
            Err(e) => Err(e),
        }
    }

    /// 12.6: a payload that is not exactly what its row lists is malformed, in a response as
    /// in a request.
    pub fn from_payload(req_type: u8, payload: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(payload);
        let x = Self::read(req_type, &mut r)?;
        r.end()?;
        Ok(x)
    }

    /// Reads a whole body, the plaintext of the sealed part of an `ExchangeResponse`, with the
    /// `req_type` of its request: the frame and padding of `ResponseBody`, then the payload
    /// that `req_type` names. The payload is `None` when `status` is not zero. 12.1:
    /// conformance is about whole messages, so a frame that is in order around a payload that
    /// is not is refused here.
    pub fn from_body(req_type: u8, body: &[u8]) -> Result<(ResponseBody, Option<Self>), Error> {
        let rb = ResponseBody::decode(body)?;
        let payload = rb.response(req_type)?;
        Ok((rb, payload))
    }
}

wire_types! {
    /// 12.6: what a fetch of kind 1 returns, the `data` of the response payload. The lengths
    /// nest three deep: the payload, the `data` inside it, and the record inside that.
    ///
    /// This is the reader of whoever asked, and not part of the decoder of the response. 12.1:
    /// "The decoder of a fetch response accepts any `data`, whatever kind was asked", and "What
    /// a fetch returns is decoded the same way by whoever asked for it, once it has been taken
    /// out of `data`." 12.6: whoever asked "applies every rule of the structure it finds: for
    /// kind 1, those of the `IssueRecord` and the length of `issue_sig`."
    pub struct FetchedIssue {
        #[cfg_attr(feature = "serde", serde(rename = "IssueRecord"))]
        pub record: IssueRecord,
        pub issue_sig: Blob,
    }
}

impl Wire for FetchedIssue {
    fn write(&self, w: &mut Writer) {
        w.bytes32(&self.record.to_bytes_unchecked());
        w.bytes16(&self.issue_sig.0);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        let rec = r.bytes32(MAX_BODY)?;
        let record = IssueRecord::decode(&rec.0)?;
        // 12.6: wherever an `issue_sig` follows its record, in an upload and in a fetch, it
        // has the length 5.5 gives for the record's `sig_alg`.
        let issue_sig = r.bytes16(u16::MAX as usize)?;
        if issue_sig.0.len() != sig_len(record.sig_alg)? {
            return bad("fetched issue_sig length");
        }
        Ok(FetchedIssue { record, issue_sig })
    }
}

/// 12.6: what a fetch returns, read by whoever asked, by the `kind` it asked for. Kinds 2 to 6
/// return layer 5 structures, each whole and under its own header.
///
/// 12.1: "What a fetch returns is decoded the same way by whoever asked for it, once it has
/// been taken out of `data`", which is by all of its own rules. 12.6: whoever asked "applies
/// every rule of the structure it finds". The decoder of the response does not look (12.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fetched {
    /// Kind 1, keyed by `enrol_id`.
    Issue(FetchedIssue),
    /// Kind 2, keyed by `cert_id`.
    OnlineKeyCert(Box<OnlineKeyCert>),
    /// Kind 3, keyed by `site_id`: the site's record, and a proof of its entry.
    SiteAnswer(Box<SiteAnswer>),
    /// Kind 4: the policy table with its governance signatures.
    Policy(Box<PolicyMessage>),
    /// Kind 5: the centre's latest snapshot with its signatures.
    Snapshot(Box<SnapshotMessage>),
    /// Kind 6, keyed by `version u32`.
    Manifest(Box<ManifestMessage>),
}

impl Fetched {
    /// Reads the `data` of a fetch response as what a fetch of `kind` returns.
    pub fn read(kind: u8, data: &[u8]) -> Result<Self, Error> {
        Ok(match kind {
            1 => Fetched::Issue(FetchedIssue::decode(data)?),
            2 => Fetched::OnlineKeyCert(Box::new(OnlineKeyCert::decode(data)?)),
            3 => Fetched::SiteAnswer(Box::new(SiteAnswer::decode(data)?)),
            4 => Fetched::Policy(Box::new(PolicyMessage::decode(data)?)),
            5 => Fetched::Snapshot(Box::new(SnapshotMessage::decode(data)?)),
            6 => Fetched::Manifest(Box::new(ManifestMessage::decode(data)?)),
            _ => return bad("fetch kind"),
        })
    }

    /// The bytes of `data`, without checking that they can be read back.
    pub fn to_bytes_unchecked(&self) -> Vec<u8> {
        match self {
            Fetched::Issue(x) => x.to_bytes_unchecked(),
            Fetched::OnlineKeyCert(x) => x.to_bytes_unchecked(),
            Fetched::SiteAnswer(x) => x.to_bytes_unchecked(),
            Fetched::Policy(x) => x.to_bytes_unchecked(),
            Fetched::Snapshot(x) => x.to_bytes_unchecked(),
            Fetched::Manifest(x) => x.to_bytes_unchecked(),
        }
    }
}

// ------------------------------------------------------------------ 12.7

impl Ticket {
    /// `TicketHead`, 48 bytes: the associated data of the sealed body.
    pub fn head(&self) -> Vec<u8> {
        let mut w = Writer::with_header(ty::TICKET);
        w.u16(self.centre_id);
        w.put(self.site_id);
        w.u32(self.g);
        w.u32(self.e);
        w.put(self.ticket_id);
        w.0
    }
}

impl Wire for Ticket {
    fn write(&self, w: &mut Writer) {
        w.put(self.head());
        w.put(self.sealed);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::TICKET)?;
        Ok(Ticket {
            centre_id: r.u16()?,
            site_id: r.arr()?,
            g: r.u32()?,
            e: r.u32()?,
            ticket_id: r.arr()?,
            sealed: r.arr()?,
        })
    }
}

// 12.7: "A decoder does not compare a ticket's two times with each other, in a ticket body or in
// a ticket response." That they are 600 seconds apart is checked in processing, by the site on
// the ticket it opens (step 4 of 7.5).
impl Wire for TicketBody {
    fn write(&self, w: &mut Writer) {
        w.put(self.k_c);
        w.put(self.bind);
        self.device_claim.write(w);
        self.site_claim.write(w);
        w.u32(self.policy_version);
        w.u64(self.issued_at);
        w.u64(self.expires_at);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        Ok(TicketBody {
            k_c: r.arr()?,
            bind: r.arr()?,
            device_claim: LegClaim::read(r)?,
            site_claim: LegClaim::read(r)?,
            policy_version: r.u32()?,
            issued_at: r.u64()?,
            expires_at: r.u64()?,
        })
    }
}

impl Wire for TicketResponse {
    fn write(&self, w: &mut Writer) {
        w.put(self.k_c);
        self.ticket.write(w);
        self.device_claim.write(w);
        self.site_claim.write(w);
        w.u32(self.policy_version);
        w.u64(self.issued_at);
        w.u64(self.expires_at);
        w.u32(self.record_version);
        w.u32(self.e_eff);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        Ok(TicketResponse {
            k_c: r.arr()?,
            ticket: Ticket::read(r)?,
            device_claim: LegClaim::read(r)?,
            site_claim: LegClaim::read(r)?,
            policy_version: r.u32()?,
            // 12.7: a decoder does not compare the two times "in a ticket body or in a ticket
            // response". The device checks them in processing (7.3).
            issued_at: r.u64()?,
            expires_at: r.u64()?,
            // 12.1, fields that take any value: `record_version` is compared with something
            // the decoder does not hold, and so is `E_eff`. The device compares the first with
            // the record it holds (7.3) and writes the second into its record (9.4).
            record_version: r.u32()?,
            e_eff: r.u32()?,
        })
    }
}

impl FirstContact {
    fn write_head(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::FIRST_CONTACT));
        w.put(self.site_id);
        w.put(self.bind);
        w.u8(self.profile);
        w.u8(self.mode);
        w.u8(self.hybrid_flag);
        w.u8(self.kex_bit);
        w.u8(self.tickets.len() as u8);
        for t in &self.tickets {
            t.write(w);
        }
        w.put(self.device_nonce);
        if let Some(s) = &self.device_share {
            w.put(s);
        }
    }

    /// `FcHead`: the associated data of the sealed part.
    pub fn head(&self) -> Vec<u8> {
        let mut w = Writer::default();
        self.write_head(&mut w);
        w.0
    }

    /// The `count * 156` ticket bytes exactly as `FcHead` carries them: what `ctx_pair` hashes.
    pub fn tickets_bytes(&self) -> Vec<u8> {
        let mut w = Writer::default();
        for t in &self.tickets {
            t.write(&mut w);
        }
        w.0
    }

    pub fn centre_ids(&self) -> Vec<u16> {
        self.tickets.iter().map(|t| t.centre_id).collect()
    }
}

impl Wire for FirstContact {
    fn write(&self, w: &mut Writer) {
        self.write_head(w);
        w.put(self.sealed);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::FIRST_CONTACT)?;
        let site_id = r.arr()?;
        let bind = r.arr()?;
        let profile = range::profile(r.u8()?)?;
        let (mode, hybrid_flag, kex_bit) = (r.u8()?, r.u8()?, r.u8()?);
        mode_fields(mode, hybrid_flag, kex_bit)?;
        let count = range::count(r.u8()?, 1, 4)?;
        // 12.7: a decoder decodes each ticket by the ticket's own rules, its header included
        // (12.1). It does not check that they are in order, are distinct, or name this site.
        // Step 3 of 7.5 checks them.
        // 12.1: a rule stated in sections 4 to 9 and not in section 12 is applied in
        // processing. That a request under profile T carries one ticket (4.2 and 7.5) is one,
        // so any count of 1 to 4 passes here under either profile. Steps 3 and 7 of 7.5 refuse
        // the rest.
        let mut tickets = Vec::new();
        for _ in 0..count {
            tickets.push(Ticket::read(r)?);
        }
        let device_nonce = r.arr()?;
        // 12.7: the share is present when `hybrid_flag` is 1.
        let device_share = if hybrid_flag == 1 { Some(r.blob(DEVICE_SHARE_LEN)?) } else { None };
        let sealed = r.arr()?;
        Ok(FirstContact {
            site_id,
            bind,
            profile,
            mode,
            hybrid_flag,
            kex_bit,
            tickets,
            device_nonce,
            device_share,
            sealed,
        })
    }
}

impl Wire for FcInner {
    fn write(&self, w: &mut Writer) {
        w.u8(self.profile);
        w.u8(self.min_centres);
        w.u8(self.tolerance);
        w.u8(self.min_assurance);
        w.u16(self.max_age_days);
        w.put(self.refresh_of);
        w.u64(self.base);
        w.put(self.ar_hash);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        // 12.1, fields that take any value: `min_centres`, `tolerance`, `min_assurance` and
        // `max_age_days` are policy, here and in an `AssuranceRecord`. A request that asks for
        // what cannot be met is refused at step 7 of 7.5.
        let x = FcInner {
            profile: range::profile(r.u8()?)?,
            min_centres: r.u8()?,
            tolerance: r.u8()?,
            min_assurance: r.u8()?,
            max_age_days: r.u16()?,
            refresh_of: r.arr()?,
            base: r.u64()?,
            ar_hash: r.arr()?,
        };
        // 12.1: if `refresh_of` is zero, `base` and `ar_hash` are zero.
        if x.refresh_of.is_zero() && x.base != 0 {
            return bad("base is zero when refresh_of is zero");
        }
        if x.refresh_of.is_zero() && !x.ar_hash.is_zero() {
            return bad("ar_hash is zero when refresh_of is zero");
        }
        Ok(x)
    }
}

impl FirstContactResponse {
    fn write_head(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::FIRST_CONTACT_RESPONSE));
        w.put(self.pairing_id);
        w.put(self.site_nonce);
        w.put(self.fc_hash);
        w.put(self.cert_id);
        if let Some(s) = &self.site_share {
            w.put(s);
        }
    }

    /// `FcRespHead`: the associated data of the sealed record, and part of what is signed.
    pub fn head(&self) -> Vec<u8> {
        let mut w = Writer::default();
        self.write_head(&mut w);
        w.0
    }

    pub fn to_bytes_unchecked(&self) -> Vec<u8> {
        let mut w = Writer::default();
        self.write_head(&mut w);
        w.bytes16(&self.sealed_ar.0);
        w.u8(self.sig_alg);
        w.put(&self.signature);
        w.0
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let b = self.to_bytes_unchecked();
        match Self::decode(&b, self.site_share.is_some()) {
            Ok(x) if x == *self => Ok(b),
            Ok(_) => bad("a field does not fit its encoding"),
            Err(e) => Err(e),
        }
    }

    /// `hybrid` is the `hybrid_flag` of the request this answers.
    pub fn decode(b: &[u8], hybrid: bool) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        r.header(ty::FIRST_CONTACT_RESPONSE)?;
        let pairing_id = r.arr()?;
        let site_nonce = r.arr()?;
        // 12.1: of the request, a decoder has the one fact of whether a share was asked for,
        // and nothing else. "So it does not compare the `fc_hash` of a response with a request,
        // which the device does (section 7.5)." Any 64 bytes pass.
        let fc_hash = r.arr()?;
        let cert_id = r.arr()?;
        let site_share = if hybrid { Some(r.blob(SITE_SHARE_LEN)?) } else { None };
        // 12.7: `sealed_AR` is 88 + 22 * count bytes, for the `count` inside it.
        // 12.7: a decoder cannot see inside, and accepts 110, 132, 154 or 176 bytes and no
        // other length. The device opens the record and compares it with the one it
        // built (7.5).
        let sealed_ar = r.bytes16(u16::MAX as usize)?;
        let n = sealed_ar.0.len();
        if n < SEALED_AR_BASE + AR_LEG_LEN || n > SEALED_AR_BASE + 4 * AR_LEG_LEN || (n - SEALED_AR_BASE) % AR_LEG_LEN != 0 {
            return bad("sealed record length");
        }
        // 12.1 and 12.7: 2 or 3, since an online key signs.
        let sig_alg = range::online_sig_alg(r.u8()?)?;
        // 12.7: the signature has the length 5.5 gives for `sig_alg`.
        let signature = r.blob(sig_len(sig_alg)?)?;
        r.end()?;
        Ok(FirstContactResponse {
            pairing_id,
            site_nonce,
            fc_hash,
            cert_id,
            site_share,
            sealed_ar,
            sig_alg,
            signature,
        })
    }
}

impl Wire for AssuranceRecord {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::ASSURANCE_RECORD));
        w.put(self.pairing_id);
        w.u8(self.profile);
        w.u8(self.mode);
        w.u8(self.tolerance);
        w.u8(self.min_centres);
        w.u8(self.min_assurance);
        w.u16(self.max_age_days);
        w.put(self.identity_hash);
        w.u64(self.established_at);
        w.u8(self.hybrid_flag);
        w.u8(self.kex_bit);
        w.u8(self.legs.len() as u8);
        for l in &self.legs {
            w.u16(l.centre_id);
            w.u32(l.g);
            w.u32(l.e);
            w.u32(l.e_eff);
            l.device_claim.write(w);
            l.site_claim.write(w);
        }
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::ASSURANCE_RECORD)?;
        let pairing_id = r.arr()?;
        let profile = range::profile(r.u8()?)?;
        let mode = r.u8()?;
        let tolerance = r.u8()?;
        let min_centres = r.u8()?;
        let min_assurance = r.u8()?;
        let max_age_days = r.u16()?;
        let identity_hash = r.arr()?;
        let established_at = r.u64()?;
        let (hybrid_flag, kex_bit) = (r.u8()?, r.u8()?);
        mode_fields(mode, hybrid_flag, kex_bit)?;
        let count = range::count(r.u8()?, 1, 4)?; // 12.7: 1 to 4
        let mut legs = Vec::new();
        for _ in 0..count {
            legs.push(ArLeg {
                centre_id: r.u16()?,
                g: r.u32()?,
                e: r.u32()?,
                e_eff: r.u32()?,
                device_claim: LegClaim::read(r)?,
                site_claim: LegClaim::read(r)?,
            });
        }
        // 12.7: the entries are in ascending order of `centre_id`. 12.1: strictly.
        range::ascending(legs.iter().map(|l| l.centre_id))?;
        Ok(AssuranceRecord {
            pairing_id,
            profile,
            mode,
            tolerance,
            min_centres,
            min_assurance,
            max_age_days,
            identity_hash,
            established_at,
            hybrid_flag,
            kex_bit,
            legs,
        })
    }
}

// ------------------------------------------------------------------ 12.8

impl Wire for SessionOpen {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::SESSION_OPEN));
        w.put(self.sid);
        w.put(self.device_nonce);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::SESSION_OPEN)?;
        Ok(SessionOpen { sid: r.arr()?, device_nonce: r.arr()? })
    }
}

impl Wire for SessionAccept {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::SESSION_ACCEPT));
        w.put(self.site_nonce);
        w.put(self.tag);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::SESSION_ACCEPT)?;
        Ok(SessionAccept { site_nonce: r.arr()?, tag: r.arr()? })
    }
}

impl Record {
    /// `RecordHead = header || sess_id || seq`: the associated data of the sealed content.
    /// 12.1: the length prefix that follows is not part of it. 12.8: it is the first 30 bytes.
    pub fn head(&self) -> Vec<u8> {
        let mut w = Writer::with_header(ty::RECORD);
        w.put(self.sess_id);
        w.u64(self.seq);
        w.0
    }
}

impl Wire for Record {
    fn write(&self, w: &mut Writer) {
        w.put(self.head());
        w.bytes16(&self.sealed.0);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::RECORD)?;
        let sess_id = r.arr()?;
        let seq = range::seq(r.u64()?)?; // 12.8: below 2^24
        // 12.8: 17 to 16,401 bytes sealed.
        let sealed = r.bytes16(1 + MAX_DATA + TAG_LEN)?;
        if sealed.0.len() < 1 + TAG_LEN {
            return bad("sealed part shorter than a type and a tag");
        }
        Ok(Record { sess_id, seq, sealed })
    }
}

impl Wire for PskIdentity {
    fn write(&self, w: &mut Writer) {
        w.put(crate::wire::header(ty::PSK_IDENTITY));
        w.put(self.sid);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        r.header(ty::PSK_IDENTITY)?;
        Ok(PskIdentity { sid: r.arr()? })
    }
}

/// `sealed record content = type u8 || payload` (12.8). A payload of any length but the one its
/// type gives is malformed. There is no cancel record: a device gives up a refresh by advancing
/// (8.4). Types 3 and 4 were 4 and 6 in Draft 0.5, whose types 3 and 5 cancelled a refresh.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordContent {
    /// 0 to 16,384 bytes, which are not looked into (12.1).
    Data(Blob),
    Advance { base: u64 },
    /// A `FirstContact` with `hybrid_flag` zero, decoded by all of its own rules, its header
    /// included (12.1). Its `mode` is the pairing's (8.4), which only processing can check.
    Refresh(Box<FirstContact>),
    State { generation: u64, sid: B16 },
    Close,
}

impl Wire for RecordContent {
    fn write(&self, w: &mut Writer) {
        match self {
            RecordContent::Data(d) => {
                w.u8(0);
                w.put(d);
            }
            RecordContent::Advance { base } => {
                w.u8(1);
                w.u64(*base);
            }
            RecordContent::Refresh(fc) => {
                w.u8(2);
                fc.write(w);
            }
            RecordContent::State { generation, sid } => {
                w.u8(3);
                w.u64(*generation);
                w.put(sid);
            }
            RecordContent::Close => w.u8(4),
        }
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        // 12.8: a payload of any length but the one its type gives is malformed. `decode`
        // refuses what is left over, and `take` what is missing.
        Ok(match r.u8()? {
            0 => {
                if r.remaining() > MAX_DATA {
                    return bad("data over 16,384 bytes");
                }
                RecordContent::Data(Blob(r.rest().to_vec()))
            }
            1 => RecordContent::Advance { base: r.u64()? },
            2 => {
                // 12.8: a `FirstContact` with `hybrid_flag` zero.
                let fc = FirstContact::read(r)?;
                if fc.hybrid_flag != 0 {
                    return bad("a refresh has no hybrid input");
                }
                RecordContent::Refresh(Box::new(fc))
            }
            3 => RecordContent::State { generation: r.u64()?, sid: r.arr()? },
            4 => RecordContent::Close,
            // 12.1: a record `type` takes the values of its table in 12.8, and no other.
            _ => return bad("record type"),
        })
    }
}
