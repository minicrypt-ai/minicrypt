//! The device side of Minicrypt, for layers 1 to 4 of Draft 0.8 of the specification.
//!
//! `Device` is the state machine one installation of the client runs (section 3.2). It does no
//! input or output: it has no socket, no clock and no source of randomness. The caller passes
//! the time, random bytes and incoming message bytes, and gets back outgoing message bytes.
//!
//! All persistent state is one value, `Device`, which serialises to bytes. Every operation that
//! changes it returns a `Write`: the whole new state, to be stored durably before anything the
//! operation returned is sent (5.10, "store before send").
//!
//! An operation that refuses changes nothing. Each one either checks before it writes, or works
//! on a copy that replaces the state only on success.
//!
//! `facade` wraps the machine in the shape the apps use. `mc` is a command-line client over it.
//!
//! The formulas and the wire formats are `minicrypt-core`'s. Nothing here re-implements them.
//!
//! `layer5` is the device's reader of layer 5 (section 10): the chain of manifests, the policy
//! table, snapshots and their witnesses, proofs under a snapshot, the pin of a site, its record
//! and its online keys. It fetches nothing. What it accepts feeds the inputs the state machine
//! takes, and the engine of `facade` does that.
//!
//! The specification has had no review by a human cryptographer. Nothing here may protect real
//! users.

#![deny(unsafe_code)]
// No input from the network or from stored state may panic. These lints keep the usual ways of
// panicking out of everything but tests.
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing))]

pub mod facade;
mod layer1;
mod layer2;
mod layer3;
pub mod layer5;
pub mod policy;
mod state;
/// TLS for the command-line client: the groups it offers, and the key exchange it records.
#[cfg(feature = "cli")]
pub mod tls;

pub use layer1::{Activated, Completed, Observed, TicketGrant, NOT_AS_LISTED, NOT_IN_USE, NOT_SERVED, TRANSFER_CENTRES, TRANSFER_SHOWN};
pub use layer2::{HybridSecrets, OnlineKey, SiteInput};
pub use layer3::{Candidate, OpenAttempt, Received, Session, Which};
pub use state::{Device, PairingView};

pub use minicrypt_core as core;

/// Why an operation refused. For tests and for logs on this machine.
///
/// 5.10: a failed check MUST NOT reveal to a peer which check failed. A device sends nothing in
/// reply to a message it refuses, so nothing here reaches a peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The caller asked for something this state does not allow. The text says what.
    State(&'static str),
    /// Stored state did not decode.
    Stored(&'static str),
    /// Something the caller supplied is not usable: an enrolment code, a policy, a length.
    Input(&'static str),
    /// A message broke a rule of section 12.
    Malformed(&'static str),
    /// 6.8, 8.2: a request is outstanding, and a second MUST NOT be built.
    Outstanding,
    /// A sealed part did not open.
    Open,
    /// 6.4: `tag2` of an activation response.
    ActivationTag,
    /// 6.4, 6.6: `R` does not name the `enrol_id` that was sent.
    RecordEnrol,
    /// 6.4, 6.6: `R` does not show the three values that were observed.
    RecordObserved,
    /// 6.6: `tag2` of an add response.
    AddTag,
    /// 6.6: the two claims of an add response differ.
    AddClaims,
    /// 7.3, check 1: the head of a ticket names another centre than the one asked.
    TicketCentre,
    /// 7.3, check 1: the head of a ticket names another site than the one asked for.
    TicketSite,
    /// 7.3, check 2: the ticket's `policy_version` is older than the one held.
    PolicyVersion,
    /// 7.3, check 3: `expires_at` is not `issued_at` plus 600.
    TicketLife,
    /// 7.3, check 4, and 9.3: `device_claim` is higher than this device's records support, or
    /// at level 1 names a key exchange that its own network components did not ride on.
    DeviceClaim,
    /// 7.3, check 5: the ticket response names a later version of the site's record than the
    /// one the device holds. The caller fetches the record and starts again with new tickets.
    RecordVersion,
    /// 7.5, check 4, and 9.5: a breach touches the leg of one of the tickets.
    BreachedLeg,
    /// 7.7: a request is waiting, and the device was asked for other terms.
    Terms,
    /// 6.8: the centre answered a request of this type with status 6, not served.
    NotServed,
    /// 6.8: a retire request is stored for the account, and nothing more is built on it.
    Retired,
    /// 4.5, I3: the request would run under a weaker profile than the device's policy allows.
    ProfileFloor,
    /// 7.1, 4.2: tickets from too few operators for the effective policy, or not exactly one
    /// ticket under profile T.
    TicketCount,
    /// 4.5, I3, and 9.5: the level the tickets support is below the effective `min_assurance`.
    Assurance,
    /// 7.2: the identity differs from the one pinned for this site. Blocked until the owner
    /// decides.
    Pin,
    /// 7.5, device step 1: the response does not name the hash of the stored request.
    RequestHash,
    /// 7.5, device step 1, and 7.6: the response names the all-zero `pairing_id`.
    PairingIdZero,
    /// 7.5, device step 3: the response names a certificate the caller has not pinned.
    Certificate,
    /// 7.5, device step 3: the signature.
    Signature,
    /// 5.6: the key exchange refused the site's share or its output.
    Kex,
    /// 7.5, device step 5: the sealed record is not byte for byte the one this device built.
    RecordDiffers,
    /// 8.2: the tag of a `SessionAccept`.
    AcceptTag,
    /// 8.2: a record names another session.
    SessionId,
    /// 8.2: a record is not the next in sequence.
    Sequence,
    /// 8.2: a record of a type a site does not send.
    RecordType,
    /// 5.4: a session has sent 2^24 records in one direction.
    SessionSpent,
    /// 7.5 and 11.3: the policy table held declares a break, and "a device builds none" of a
    /// new pairing in hybrid mode.
    DeclaredBreak,
    /// 7.5, check 6: a centre that is not active in the manifest the device holds, or that the
    /// device has stopped using (10.3). "It asks no other centre for a ticket."
    CentreNotInUse,
    /// A check of layer 5 (section 10), by the reader of `layer5`.
    Layer5(layer5::Check),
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
            E::Signature => Refused::Signature,
            // Layer 5's tree: an index or a path that the count of leaves does not give (12.11).
            E::Tree(_) => Refused::Layer5(layer5::Check::Path),
        }
    }
}

/// What an operation returns when it has changed the device's state.
///
/// 5.10, store before send: `state` is the whole new state. The caller stores it durably, and
/// only then sends or acts on `out`.
#[must_use = "store `state` durably before sending or acting on `out` (5.10)"]
#[derive(Debug)]
pub struct Write<T> {
    pub state: Vec<u8>,
    pub out: T,
}

/// For tests only: the keys a device and a session hold. Behind the feature `inspect`.
#[cfg(any(test, feature = "inspect"))]
pub mod inspect {
    pub use crate::state::inspect::*;
    /// A session's keys and counters.
    pub mod session {
        pub use crate::layer3::inspect::*;
    }
}
