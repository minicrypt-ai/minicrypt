//! A witness of Minicrypt, for layer 5 of Draft 0.8 of the specification.
//!
//! A witness is an independent party that checks a centre's registry and countersigns its
//! snapshots (sections 10.5 and 10.6). `Witness` is the state machine one witness runs. It does
//! no input or output: it has no socket, no clock and no source of randomness. The caller
//! passes the time, random bytes and incoming message bytes, and gets back the bytes to answer
//! with.
//!
//! All persistent state is one value, `Witness`, which serialises to bytes. Every operation
//! that changes it returns a `Write`: the whole new state, to be stored durably before
//! anything the operation returned is sent (5.10, "store before send", and 10.11: "A witness
//! MUST store a decision before the signature leaves it").
//!
//! An operation that refuses changes nothing (10.5: "A witness learns nothing from a snapshot
//! it refuses"). Each works on a copy that replaces the state only on success. One refusal
//! carries a state to store: two snapshots that cannot both be a centre's history (10.5).
//!
//! `http` puts the machine behind the one URL of "Minicrypt over HTTP", Draft 0.2, and
//! `minicrypt-witness` is the server.
//!
//! The structures, the tree and what each signature covers are `minicrypt-core`'s. Nothing
//! here re-implements them.
//!
//! The specification has had no review by a human cryptographer. Nothing here may protect real
//! users.

#![deny(unsafe_code)]
// No input from the network or from stored state may panic. These lints keep the usual ways of
// panicking out of everything but tests.
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing))]

#[cfg(feature = "server")]
pub mod http;
mod reader;
pub mod scheme;
mod serve;
mod sign;
mod start;
mod state;

pub use minicrypt_core as core;
pub use scheme::{Scheme, SlhDsa};
pub use state::{CentreView, Point, Witness};

/// 10.3 and 10.5: two clocks may differ by this many seconds.
pub const SKEW: u64 = 300;
/// 10.5: an announcement is served for seven days before its change is signed.
pub const NOTICE: u64 = 7 * 86_400;
/// 10.7: "A registry shows at most 32,767 announcements."
pub const ANNOUNCED: usize = 32_767;

/// Why an operation refused. For tests and for logs on this machine.
///
/// 5.10: a failed check MUST NOT reveal to a peer which check failed. The answer to every
/// refusal is `Refused` (12.2), whatever the reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Stored state did not decode, or does not hold together.
    Stored(&'static str),
    /// Something the caller supplied is not usable: a pinned manifest, a key.
    Input(&'static str),
    /// A message broke a rule of section 12.
    Malformed(&'static str),
    /// A message of a type a witness does not serve (section 3 of the HTTP profile).
    Type,
    /// The signing key handed in is not the key this state was made for.
    Key,
    /// The signature scheme failed to sign.
    Signing,

    // ---- 10.3 and 10.10: manifests
    /// The manifest is the one held.
    ManifestHeld,
    /// 10.3: not numbered one above the manifest held.
    ManifestNotNext,
    /// 10.3: does not name the hash of the manifest held.
    ManifestPrev,
    /// 10.3: not dated later than the manifest held.
    ManifestDate,
    /// 10.3: not signed by a threshold of the governance keys of the manifest held.
    ManifestSignatures,
    /// 10.10: leaves out a centre that the manifest before named.
    ManifestDropsCentre,
    /// 10.10: names no witnesses where the manifest before did.
    ManifestDropsWitnesses,
    /// 10.3: a second manifest under the number of the one held, validly signed. Governance
    /// has signed twice. The witness keeps what it holds, and its owner is told.
    GovernanceTwice,

    // ---- 10.5: what a witness refuses to sign
    /// 10.5: the manifest held does not name this witness's key.
    NotAWitness,
    /// Rule 1: the centre is not active in the manifest held, or is not in it.
    CentreNotActive,
    /// Rule 1: the witness has not started that centre under the manifest held (10.6).
    NotStarted,
    /// 10.5, "A witness shown two histories": the witness was shown two snapshots that this
    /// centre signed and that cannot both be its history. It signs nothing more for it.
    Stopped,
    /// 10.5: this request shows the second of the two. The refusal carries the state to store.
    TwoHistories,
    /// Rule 2: the snapshot names a newer manifest than the one held, or the same number with
    /// another hash.
    ManifestNamed,
    /// Rule 3: the centre's snapshot key did not sign it.
    CentreSignature,
    /// Rule 4: it does not descend from the last snapshot signed, or from where the roster
    /// before stopped.
    Descent,
    /// Rule 5: dated more than 300 seconds from the witness's clock, either way.
    Clock,
    /// Rule 6: it cannot be joined to the last snapshot checked.
    Join,
    /// Rule 7: a snapshot is not dated later than the one before it.
    StepTime,
    /// Rule 7: a snapshot is dated more than 300 seconds ahead of the witness's clock.
    StepAhead,
    /// Rule 7: a snapshot is another centre's.
    StepCentre,
    /// Rule 8: the number of its manifest or of its policy table is lower than in the one
    /// before.
    StepVersions,
    /// Rule 9: its leaves are missing, are not as many as it says, or do not make its root.
    Leaves,
    /// Rule 10: a site that was in the registry before is gone.
    SiteGone,
    /// Rule 11: an identity key changed, and the entry before did not announce that key.
    KeyNotAnnounced,
    /// Rule 11: the date the entry before gave is later than the snapshot's time.
    KeyNotDue,
    /// Rule 11: the witness has not served that announcement for seven days, and no last call
    /// has settled it.
    KeyNotCounted,
    /// Rule 12: a new announcement is due less than seven days after the snapshot's time.
    NoticeShort,
    /// Rule 13: the snapshot to be signed shows an announcement to which the witness holds the
    /// owner's objection, or shows the announced key in place of the key that objected.
    Withdrawn,
    /// Rule 14: the snapshot to be signed shows an announcement past its date, and the witness
    /// has neither served that announcement for seven days nor had it settled by a last call.
    CallNotCounted,
    /// 10.5, "A bound": the registry shows more than 32,767 announcements.
    Announced,

    // ---- 10.5: catching up
    /// The witness's operator has not said that it may catch up for that centre.
    CatchUpOff,
    /// A quorum of the witness's own roster did not sign it under the manifest held.
    Quorum,

    // ---- 10.6: starting a centre under a new manifest
    /// The manifest held does not name that centre.
    NoSuchCentre,
    /// The centre was started at once, with no roster before it, or the witness has signed
    /// for it under the manifest held. A `WitnessStart` changes nothing.
    AlreadyStarted,
    /// The witness does not hold the manifest before.
    NoManifestBefore,
    /// Fewer seals than the quorum of the roster before.
    Seals,
    /// No head to go on from was found: none of the sealed heads and the witness's own is
    /// one the centre signed, or that enough seals stand in for, with the witness's own head
    /// and a quorum of the seals shown to lie under it.
    History,
    /// A seal left uncounted names a snapshot the centre signed, under a number the head's
    /// history gives to another. Nothing starts.
    Forked,
    /// The witness is to be moved to the base, and the base was not handed to it, or did not
    /// come with its leaves, or they fail rule 9.
    StartingRegistry,

    // ---- 10.7: an objection
    /// The witness holds no registry of that centre.
    NoRegistry,
    /// The registry held has no entry for that site.
    NoSuchSite,
    /// The entry in the registry held does not show the key that signed the objection.
    ObjectionKey,
    /// The entry in the registry held does not show the announcement the objection names.
    ObjectionAnnouncement,
    /// 10.7: the announcement is settled for the witness by a last call.
    ObjectionSettled,
    /// The objection's signature does not verify.
    ObjectionSignature,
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
            E::Malformed(what) | E::Tree(what) => Refused::Malformed(what),
            E::Open => Refused::Malformed("open"),
            E::Combine(what) => Refused::Malformed(what),
            E::Kex => Refused::Malformed("kex"),
            E::Signature => Refused::Signing,
        }
    }
}

/// A refusal. `state` is present in one case, `Refused::TwoHistories`: the witness has stopped
/// using a centre, and that is stored before the refusal is answered.
#[derive(Debug, PartialEq, Eq)]
pub struct Refusal {
    pub why: Refused,
    pub state: Option<Vec<u8>>,
}

impl From<Refused> for Refusal {
    fn from(why: Refused) -> Self {
        Refusal { why, state: None }
    }
}

impl From<minicrypt_core::Error> for Refusal {
    fn from(e: minicrypt_core::Error) -> Self {
        Refused::from(e).into()
    }
}

/// What an operation returns when it has changed the witness's state.
///
/// 5.10, store before send: `state` is the whole new state. The caller stores it durably, and
/// only then sends or acts on `out`.
#[must_use = "store `state` durably before sending or acting on `out` (5.10, 10.11)"]
#[derive(Debug)]
pub struct Write<T> {
    pub state: Vec<u8>,
    pub out: T,
}

/// What `Witness::handle` returns for one request body: what to store, then what to answer.
#[derive(Debug)]
pub struct Handled {
    /// The new state, where the request changed it. Stored before `body` is sent.
    pub state: Option<Vec<u8>>,
    /// The response body: the reply, `Refused`, or empty.
    pub body: Vec<u8>,
    /// Why the request was refused, for a log on this machine. Never sent.
    pub refused: Option<Refused>,
}
