//! The signature scheme of layer 5, as a parameter of the witness.
//!
//! 12.10: governance keys, a centre's snapshot key, a witness's key and a site's identity key
//! are `sig_alg` 1. A key is 64 bytes and a signature 29,792. `SlhDsa` is that scheme, from
//! `minicrypt-core`, and it is what the server runs.
//!
//! The witness is generic over the scheme so that its tests can run on a second one. A
//! signature of `sig_alg` 1 takes about a second to make, and the tests make thousands.
//! `Standin` (the feature `standin`) is Ed25519 in the sizes of `sig_alg` 1. Every rule of
//! section 10 is the same under both: no rule looks inside a key or a signature.

use minicrypt_core::layer5;

/// A signature scheme with the sizes of `sig_alg` 1 (5.5): a public key of 64 bytes and a
/// signature of 29,792.
pub trait Scheme: Clone + 'static {
    /// One byte in the stored state, so that a state made under one scheme is not loaded
    /// under another.
    const TAG: u8;
    /// The public key of a signing key. `None` if the bytes are not a signing key.
    fn public(sk: &[u8]) -> Option<[u8; 64]>;
    /// `Sign(sk, m)` (5.2). `random` is 32 fresh random bytes: 5.5 has signers use the hedged
    /// variant. `None` gives the deterministic variant, for vectors and tests.
    fn sign(sk: &[u8], message: &[u8], random: Option<&[u8; 32]>) -> Option<Vec<u8>>;
    /// `Verify(pk, sig, m)`.
    fn verify(key: &[u8; 64], message: &[u8], signature: &[u8]) -> bool;
}

/// `sig_alg` 1: SLH-DSA-SHA2-256s (5.5).
#[derive(Clone, Debug)]
pub struct SlhDsa;

/// The length of a `sig_alg` 1 signing key: `SK.seed || SK.prf || PK.seed || PK.root`, each of
/// 32 bytes (FIPS 205, section 9.1).
pub const SLH_DSA_SK_LEN: usize = 128;

impl Scheme for SlhDsa {
    const TAG: u8 = 1;
    fn public(sk: &[u8]) -> Option<[u8; 64]> {
        if sk.len() != SLH_DSA_SK_LEN {
            return None;
        }
        // FIPS 205: the public key is the second half of the signing key.
        sk.get(64..)?.try_into().ok()
    }
    fn sign(sk: &[u8], message: &[u8], random: Option<&[u8; 32]>) -> Option<Vec<u8>> {
        // The core verifies each signature before it returns it (5.5).
        layer5::sign(sk, message, random.map(|r| r.as_slice())).ok().map(|b| b.0)
    }
    fn verify(key: &[u8; 64], message: &[u8], signature: &[u8]) -> bool {
        layer5::verify(key, message, signature).is_ok()
    }
}

/// For tests only: Ed25519 in the sizes of `sig_alg` 1.
///
/// | | |
/// | --- | --- |
/// | Signing key | The 32-byte seed of an Ed25519 key |
/// | Public key, 64 bytes | The Ed25519 public key, then 32 zero bytes |
/// | Signature, 29,792 bytes | The Ed25519 signature of the message, then 29,728 zero bytes |
///
/// Ed25519 is deterministic, so `random` is not used, and a second program that holds the same
/// key signs the same bytes. It protects nothing: it is here to make the rules testable.
#[cfg(feature = "standin")]
#[derive(Clone, Debug)]
pub struct Standin;

#[cfg(feature = "standin")]
impl Scheme for Standin {
    const TAG: u8 = 0xEE;
    fn public(sk: &[u8]) -> Option<[u8; 64]> {
        let seed: [u8; 32] = sk.try_into().ok()?;
        let mut key = [0u8; 64];
        key.get_mut(..32)?.copy_from_slice(&ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key().to_bytes());
        Some(key)
    }
    fn sign(sk: &[u8], message: &[u8], _random: Option<&[u8; 32]>) -> Option<Vec<u8>> {
        use ed25519_dalek::Signer as _;
        let seed: [u8; 32] = sk.try_into().ok()?;
        let mut out = ed25519_dalek::SigningKey::from_bytes(&seed).sign(message).to_bytes().to_vec();
        out.resize(minicrypt_core::wire::SIG1_LEN, 0);
        Some(out)
    }
    fn verify(key: &[u8; 64], message: &[u8], signature: &[u8]) -> bool {
        if signature.len() != minicrypt_core::wire::SIG1_LEN {
            return false;
        }
        let (Some((pk, key_rest)), Some((sig, sig_rest))) = (key.split_first_chunk::<32>(), signature.split_first_chunk::<64>()) else {
            return false;
        };
        // One key and one message have one signature: the filler is zero, and Ed25519 is
        // verified strictly.
        if key_rest.iter().chain(sig_rest).any(|b| *b != 0) {
            return false;
        }
        let Ok(pk) = ed25519_dalek::VerifyingKey::from_bytes(pk) else {
            return false;
        };
        pk.verify_strict(message, &ed25519_dalek::Signature::from_bytes(sig)).is_ok()
    }
}
