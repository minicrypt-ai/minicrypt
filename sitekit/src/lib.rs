//! The site side of Minicrypt, Draft 0.8 of the specification.
//!
//! `Site` is the state machine a service runs (section 3.2): its key at each centre (6.10),
//! first contact (7.5), the pair key with each device (8), the assurance of each pairing (9),
//! and the online half of layer 5 (10.3, 10.7, 10.8). It does no input or output: it has no
//! socket, no clock and no source of randomness. The caller passes the time, random bytes and
//! incoming message bytes, and gets back outgoing message bytes.
//!
//! Everything that survives a crash is one value, `Site`, which serialises to bytes. Every
//! operation that changes it returns a `Step` whose `store` holds the whole new state, to be
//! stored durably before anything the operation returned is sent (5.10, "store before send").
//! An operation that refuses changes nothing: each works on a copy that replaces the state only
//! on success.
//!
//! `Sessions` is what does not survive a crash: the keys and counters of open sessions (8.2).
//!
//! `offline` is the other half of layer 5: what the identity key signs. It shares no state with
//! `Site`, which never holds that key.
//!
//! `facade` wraps the machine in the shape an application uses, and hands out what section 8.6
//! allows and no other key.
//!
//! The formulas and the wire formats are `minicrypt-core`'s. Nothing here re-implements them.
//!
//! The specification has had no review by a human cryptographer. Nothing here may protect real
//! users.

#![forbid(unsafe_code)]
// No input from the network or from stored state may panic. These lints keep the usual ways of
// panicking out of everything but tests.
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing))]

mod assoc;
pub mod assurance;
mod contact;
pub mod facade;
pub mod offline;
mod pairing;
mod reader;
mod state;

pub use assoc::{Activated, Component, GiveUp, LegView};
pub use contact::ContactRandom;
pub use pairing::{Handled, Opened, Outcome, Sessions};
pub use reader::{Alert, EntryView, Taken, WitnessView};
pub use state::{PairingView, Site};

pub use minicrypt_core as core;

/// The numbers the text gives. Each is named where it is used.
pub mod limits {
    /// 6.10: an epoch is one hour.
    pub const EPOCH: u64 = 3600;
    /// 6.10: a ticket key is deleted 900 seconds after its epoch ends.
    pub const TICKET_KEY_OVERLAP: u64 = 900;
    /// 6.10, 7.5, 10.3: two clocks differ by no more than 300 seconds.
    pub const SKEW: u64 = 300;
    /// 7.3: `expires_at` is `issued_at` plus 600 seconds, exactly.
    pub const TICKET_LIFE: u64 = 600;
    /// 7.5: replay entries and stored responses are kept until 600 seconds after the latest
    /// ticket expiry.
    pub const STORE_AFTER_EXPIRY: u64 = 600;
    /// 7.5: a site deletes a pairing still pending after 24 hours.
    pub const PENDING_PAIRING: u64 = 86_400;
    /// 5.4: session lifetime.
    pub const SESSION_LIFE: u64 = 86_400;
    /// 5.4: a session opened but not yet used is discarded after 30 seconds.
    pub const SESSION_UNUSED: u64 = 30;
    /// 5.4: sessions open at once per pairing.
    pub const SESSIONS_PER_PAIRING: usize = 16;
    /// 8.8: a site MAY delete a pairing unused for 400 days.
    pub const PAIRING_UNUSED_DAYS: u64 = 400;
    /// 6.10: the centre accepts a component no later than 3,900 seconds after it came.
    pub const GIVE_UP_AFTER: u64 = 3900;
    /// 10.3: a reader acts on no snapshot more than 24 hours old.
    pub const SNAPSHOT_AGE: u64 = 86_400;
    /// 10.8: an online key's certificate runs at most 90 days.
    pub const CERT_SPAN: u64 = 90 * 86_400;
    /// 7.5: "A site SHOULD bound ... how many pending pairings it holds." The text gives no
    /// number. This one is the crate's own, and `Site::set_pending_limit` sets another.
    pub const PENDING_PAIRINGS: u32 = 4096;
}

/// Why an operation refused. For tests and for logs on this machine.
///
/// 5.10: a failed check MUST NOT reveal to a peer which check failed. What a peer is sent for
/// any of these is `Refused` of section 12.2, six bytes, or nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The caller asked for something this state does not allow. The text says what.
    State(&'static str),
    /// Stored state did not decode.
    Stored(&'static str),
    /// Something the caller supplied is not usable.
    Input(&'static str),
    /// A message broke a rule of section 12.
    Malformed(&'static str),
    /// A sealed part did not open.
    Open,
    /// 5.6: the key exchange refused the device's share or its output.
    Kex,
    /// 5.5: a signature could not be made.
    Signing,

    // ---- 6.9
    /// 6.9: a service name that is not in canonical form.
    Name,

    // ---- 6.10
    /// No key, and nothing pending, at the centre named.
    NoCentre,
    /// 6.10: a component is in hand at this centre, or a change of generation is scheduled.
    ComponentHeld,
    /// 6.10: a component "said to have been asked for more than 300 seconds ahead" of the clock.
    AskedAhead,
    /// 6.10: an activation request is built "only in the epoch its component was asked for, or
    /// the next".
    ActivationEpoch,
    /// 6.10: a second request only once the clock "has entered a later epoch than its first
    /// request names", and two at most.
    SecondRequest,
    /// 5.9, 6.2: no component is asked for on a connection whose key exchange is not known.
    KexUnknown,
    /// 6.10: `tag2` verifies against none of the requests sent.
    ActivationTag,
    /// 6.10: the record does not name this component.
    RecordComponent,
    /// 6.10: the record does not name this site.
    RecordSite,
    /// 6.10: the record does not show the observed values of the request.
    RecordObserved,
    /// 6.10: `E_eff` does not follow from the request.
    RecordEpoch,
    /// 6.10: `g` is not 1 for a first component, or one more than the site's own for a later one.
    RecordGeneration,
    /// 6.10: no snapshot of that centre is held in date, or no entry was read under it.
    NoEntry,
    /// 6.10: the snapshot is not dated later than 3,900 seconds after the component came.
    SnapshotEarly,

    // ---- 7.5
    /// The site holds no record, so it has no policy.
    NoRecord,
    /// Step 2: the request names another site.
    SiteId,
    /// Step 2, the table of 7.5: the request fits no row.
    ModeRow,
    /// Step 2: "A site MUST refuse a new pairing in a mode it does not run."
    ModeNotRun,
    /// 11.3: no new pairing in hybrid mode while a break is declared.
    BreakDeclared,
    /// Step 3: the head of a ticket names another site.
    TicketSite,
    /// Step 3: the tickets are not in strictly ascending order of centre.
    TicketOrder,
    /// Step 3: under profile T there is exactly one ticket.
    TicketCount,
    /// Step 4, 6.10: no ticket key for that centre, generation and epoch.
    TicketKey,
    /// Step 4: the ticket does not open, or its body is malformed.
    TicketOpen,
    /// Step 4: the ticket's `bind` is not the request's.
    TicketBind,
    /// Step 4: the ticket's `policy_version` is older than the one held.
    PolicyVersion,
    /// Step 4: `expires_at` is not `issued_at` plus 600.
    TicketLife,
    /// Step 4: the clock is more than 300 seconds before `issued_at`.
    TicketEarly,
    /// Step 4: the clock is more than 300 seconds after `expires_at`.
    TicketLate,
    /// Step 5: a `(centre_id, ticket_id)` pair is in the replay store.
    Replay,
    /// Step 6: the sealed part does not open, or is malformed.
    SealedOpen,
    /// Step 6: the sealed `profile` differs from the `profile` in the head.
    SealedProfile,
    /// Step 6: outside a session, a request whose `refresh_of` is not zero.
    RefreshOutside,
    /// Step 7: tickets from fewer than `min_centres` distinct operators.
    Operators,
    /// Step 7, 9.5: a breach touches the leg of a ticket.
    BreachedLeg,
    /// Step 7: the level is below `min_assurance`.
    Assurance,
    /// 7.5: the bound on pending pairings is reached.
    PendingLimit,
    /// Step 9: no online key whose certificate the record lists is in date.
    OnlineKey,
    /// Step 8, 5.7: the `pairing_id` drawn is zero, or one already issued.
    PairingId,

    // ---- 8
    /// 8.2: no pairing whose current key has that `sid`.
    Sid,
    /// 5.4: sixteen sessions are open for the pairing.
    SessionLimit,
    /// 8.2: a record names no session held.
    Session,
    /// 8.2: a record is not the next in sequence.
    Sequence,
    /// 8.2: a record of a type a device does not send. It opened, and has its place.
    RecordType,
    /// 5.4: the session has sent 2^24 records, and can answer no advance and no refresh.
    SessionSpent,
    /// No pairing of that name.
    Pairing,
    /// 8.4: `refresh_of` is not this session's pairing.
    RefreshOf,
    /// 8.4: `base` is not the pairing's generation.
    RefreshBase,
    /// 8.4: the request does not name the pairing's mode.
    RefreshMode,
    /// 8.4, 7.1: the request lowers the stored profile.
    RefreshProfile,
    /// 8.4: the record the site builds does not hash to `ar_hash`.
    ArHash,
    /// 9.5: the pairing's level is below its stored `min_assurance`. It is unprotected, and
    /// the facade hands out none of its keys.
    Unprotected,

    // ---- 10.3
    /// No manifest is held.
    NoManifest,
    /// 10.3: not the next manifest: its number, the hash it names, or its date.
    ManifestNext,
    /// 10.3: a manifest numbered 1 that names another as the one before, or one numbered
    /// otherwise that names none. A reader does not begin from it.
    ManifestFirst,
    /// 10.3: fewer than `threshold` governance signatures verify.
    Threshold,
    /// 10.10: the manifest drops a centre, or does without witnesses the one before had.
    ManifestDrops,
    /// 10.7: the site's own record, dated more than 300 seconds ahead of the clock.
    DatedAhead,
    /// 10.3: the table names another manifest than the one held.
    TableManifest,
    /// 10.3: the table is not numbered above the one held, or not dated later.
    TableNext,
    /// 10.3, rule 1: the centre is not active in the manifest held, or is no longer used.
    CentreInactive,
    /// 10.3, rule 2: the snapshot names a newer manifest. The caller fetches it and tries again.
    ManifestBehind,
    /// 10.3, rule 2: the same number and another hash.
    ManifestHash,
    /// 10.3, rule 3: the centre's snapshot key did not sign it.
    SnapshotSignature,
    /// 10.3, rule 4: more than 24 hours old.
    SnapshotOld,
    /// 10.3, rule 4: dated more than 300 seconds ahead.
    SnapshotAhead,
    /// 10.3, rule 5: numbered below the highest accepted from that centre.
    SnapshotBelow,
    /// 10.3, rule 5: numbered higher and not dated later.
    SnapshotTime,
    /// 10.3, rule 6: the snapshot names a newer policy table. The caller fetches it.
    TableBehind,
    /// 10.3, rule 6: the same number and another hash.
    TableHash,
    /// The answer names another centre than the one asked, or another snapshot than the one
    /// held.
    AnswerSnapshot,
    /// 12.11: in a centre's answer, `present` says one thing and the proof shows the other.
    AnswerPresent,
    /// 10.4: the proof is not a proof of this site's key under the snapshot held.
    Proof,
    /// 10.7: the reading was asked of a witness that the manifest held does not name.
    WitnessUnknown,
    /// 10.7: the snapshot does not carry that witness's signature under the manifest held.
    WitnessSignature,

    // ---- 10.7, 10.8
    /// The record is for another site.
    RecordName,
    /// The record is under another identity key than this site's.
    RecordIdentity,
    /// The identity key's signature on the record does not verify.
    RecordSignature,
    /// The record is not numbered above the one held.
    RecordVersion,
    /// 10.8: the record held does not list the certificate.
    CertListed,
    /// 10.8: the certificate names another site.
    CertSite,
    /// 10.8: the identity key did not sign the certificate.
    CertSignature,
    /// 10.8: it does not run from one time to a later one, at most 90 days apart.
    CertSpan,
    /// 10.8: the clock is more than 300 seconds before its start, or after its end.
    CertDate,
    /// The signing key is not the one the certificate names.
    OnlineKeyMatch,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Refused {}

impl From<minicrypt_core::Error> for Refused {
    fn from(e: minicrypt_core::Error) -> Self {
        use minicrypt_core::Error as E;
        match e {
            E::Malformed(what) => Refused::Malformed(what),
            E::Open => Refused::Open,
            // `Combine` refuses only what a caller got wrong: a count, a kind, a repeated tag.
            E::Combine(what) => Refused::State(what),
            E::Kex => Refused::Kex,
            E::Signature => Refused::Signing,
            E::Tree(_) => Refused::Proof,
        }
    }
}

/// What an operation returns.
///
/// 5.10, store before send: when `store` is `Some`, it is the whole new state. The caller
/// stores it durably, and only then sends or acts on `out`. `None` means the operation changed
/// nothing that is stored.
#[must_use = "store `store` durably before sending or acting on `out` (5.10)"]
#[derive(Debug)]
pub struct Step<T> {
    pub store: Option<Vec<u8>>,
    pub out: T,
}

/// 6.9: whether `name` is a canonical service name, `host [ ":" port ]`. "A receiver refuses
/// a name that is not already in this form. It converts nothing."
///
/// "`host` is lower-case ASCII ... It is one or more labels joined by single dots, 253 bytes
/// at most. A label is 1 to 63 of the letters `a` to `z`, the digits and the hyphen, and
/// neither begins nor ends with a hyphen. An IPv4 address has this form. An IPv6 address does
/// not, and names no service." "`port` is 1 to 65535 in decimal with no leading zero. It is
/// omitted when it is 443."
///
/// This is the grammar alone, as a centre checks it (10.7). The 255 bytes of a record's name
/// are `site_name`'s.
pub fn canonical_name(name: &str) -> bool {
    let (host, port) = match name.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (name, None),
    };
    if let Some(p) = port {
        let decimal = !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && !p.starts_with('0');
        if !decimal || !p.parse::<u16>().is_ok_and(|n| n != 443) {
            return false;
        }
    }
    if host.len() > MAX_HOST {
        return false;
    }
    // A host of no characters is one empty label.
    host.split('.').all(|label| {
        (1..=MAX_LABEL).contains(&label.len())
            && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

/// 6.9: "253 bytes at most".
const MAX_HOST: usize = 253;
/// 6.9: "A label is 1 to 63".
const MAX_LABEL: usize = 63;
/// 12.10: "`name` is the site's canonical service name (section 6.9), 1 to 255 bytes."
const MAX_NAME: usize = 255;

/// Whether a site can be made under `name`: a canonical service name (6.9) that a
/// `SiteRecord` can carry (12.10).
// 6.9: "A service name is at most 255 bytes, which is what a site's record holds (section
// 12.10). A longer one names no site." A host of 253 bytes and a port of three digits or more
// is in the form and is longer.
pub fn site_name(name: &str) -> bool {
    name.len() <= MAX_NAME && canonical_name(name)
}

/// For tests only: the keys a site and a session hold, and setters for what layer 5 supplies.
/// Behind the feature `inspect`.
#[cfg(any(test, feature = "inspect"))]
pub mod inspect {
    pub use crate::pairing::inspect::*;
    pub use crate::state::inspect::*;
}
