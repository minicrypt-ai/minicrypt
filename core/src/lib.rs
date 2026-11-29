//! Minicrypt core, for Draft 0.8 of the specification.
//!
//! This crate is one of the two codecs that execute section 12. It holds the primitives and the combiner
//! (section 5), one function per derivation (sections 6 to 8), an encoder and decoder for every
//! structure of layers 1 to 3 and of layer 5 (section 12), and the hashes of layer 5's tree and
//! the message each of its signatures covers (12.10 and 12.11).
//!
//! It holds no protocol state machine. With the `pq` feature it also has SLH-DSA signatures and
//! the hybrid key exchange (5.5 and 5.6), on crates whose choice is not settled.
//!
//! The specification has had no review by a human cryptographer. Nothing here may protect real
//! users.

#![forbid(unsafe_code)]

pub mod kdf;
pub mod layer5;
#[cfg(feature = "pq")]
pub mod pq;
pub mod prim;
pub mod structs;
pub mod wire;

/// Why an input was refused. The reason is for tests and logs on the machine that refused it.
/// Section 5.10 forbids revealing to a peer which check failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A structure broke a rule of section 12.1.
    Malformed(&'static str),
    /// A sealed object did not open.
    Open,
    /// `Combine` was called with inputs section 5.3 forbids.
    Combine(&'static str),
    /// The hybrid key exchange refused a share or an output (5.6).
    Kex,
    /// A signature did not verify, or a key was not usable (5.5).
    Signature,
    /// A list of leaves, or a leaf with its index and path, does not make a tree (12.11).
    Tree(&'static str),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Error {}
