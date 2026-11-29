//! Sections 5.5 and 5.6: SLH-DSA signatures and the hybrid key exchange.
//!
//! Behind the `pq` feature, because the choice of crates is not settled. The two used here,
//! RustCrypto's `ml-kem` and `slh-dsa`, both say in their own documentation that they have
//! never been independently audited, and `slh-dsa` is a release candidate. They are here so
//! that this part of the draft has been executed at all.
//!
//! Nothing in this module draws randomness. The caller supplies it, from a hardware-seeded
//! source (5.10), which also makes every operation reproducible in a test.

use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::{DecapsulationKey768, EncapsulationKey768};
use slh_dsa::{ParameterSet, Sha2_128f, Sha2_128s, Sha2_256s, Signature, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::prim::Key;
use crate::Error;

/// The SLH-DSA context string: the three raw bytes `MC1` (5.2).
pub const SIG_CONTEXT: &[u8] = b"MC1";

pub const X25519_LEN: usize = 32;
pub const MLKEM_EK_LEN: usize = 1184;
pub const MLKEM_CT_LEN: usize = 1088;
const BASEPOINT: [u8; 32] = {
    let mut b = [0u8; 32];
    b[0] = 9;
    b
};

// ------------------------------------------------------------------ 5.6: the hybrid key exchange

/// What a device keeps between sending a first contact and reading the response.
/// Both secrets are erased when this is dropped.
pub struct DeviceKex {
    x_secret: Zeroizing<[u8; 32]>,
    kem_seed: Zeroizing<[u8; 64]>,
    /// X25519 public key, then ML-KEM-768 encapsulation key: 32 + 1,184 bytes.
    pub share: Vec<u8>,
}

/// The two outputs, which enter `Combine` as separate inputs of kinds 5 and 9.
pub struct KexOutput {
    pub y_x: Key,
    pub y_m: Key,
}

fn x25519_checked(secret: &[u8; 32], public: &[u8; 32]) -> Result<Key, Error> {
    let y = Zeroizing::new(x25519_dalek::x25519(*secret, *public));
    if y.iter().all(|b| *b == 0) {
        return Err(Error::Kex); // "A party MUST reject an all-zero X25519 output."
    }
    Ok(y)
}

/// The device's share. `x_secret` and `kem_seed` are 32 and 64 fresh random bytes.
pub fn device_start(x_secret: [u8; 32], kem_seed: [u8; 64]) -> DeviceKex {
    let dk = DecapsulationKey768::from_seed(kem_seed.into());
    let mut share = x25519_dalek::x25519(x_secret, BASEPOINT).to_vec();
    share.extend_from_slice(&dk.encapsulation_key().to_bytes());
    DeviceKex { x_secret: Zeroizing::new(x_secret), kem_seed: Zeroizing::new(kem_seed), share }
}

/// The site's half. `x_secret` and `m` are each 32 fresh random bytes.
/// Checks the device's encapsulation key as FIPS 203 section 7.2 requires before using it.
/// Returns the site's share (X25519 public key, then ML-KEM-768 ciphertext: 32 + 1,088 bytes).
pub fn site_respond(device_share: &[u8], x_secret: [u8; 32], m: [u8; 32]) -> Result<(Vec<u8>, KexOutput), Error> {
    if device_share.len() != X25519_LEN + MLKEM_EK_LEN {
        return Err(Error::Kex);
    }
    let their_x: [u8; 32] = device_share[..32].try_into().unwrap();
    let ek_bytes = device_share[32..].try_into().map_err(|_| Error::Kex)?;
    let ek = EncapsulationKey768::new(&ek_bytes).map_err(|_| Error::Kex)?;
    let x_secret = Zeroizing::new(x_secret);
    let y_x = x25519_checked(&x_secret, &their_x)?;
    let m = Zeroizing::new(m);
    let (ct, shared) = ek.encapsulate_deterministic(&(*m).into());
    let mut share = x25519_dalek::x25519(*x_secret, BASEPOINT).to_vec();
    share.extend_from_slice(&ct);
    let y_m = Zeroizing::new(<[u8; 32]>::from(shared));
    Ok((share, KexOutput { y_x, y_m }))
}

/// The device's second half, run only after the site's signature has been checked (7.5).
pub fn device_finish(kex: &DeviceKex, site_share: &[u8]) -> Result<KexOutput, Error> {
    if site_share.len() != X25519_LEN + MLKEM_CT_LEN {
        return Err(Error::Kex);
    }
    let their_x: [u8; 32] = site_share[..32].try_into().unwrap();
    let y_x = x25519_checked(&kex.x_secret, &their_x)?;
    let dk = DecapsulationKey768::from_seed((*kex.kem_seed).into());
    let shared = dk.decapsulate_slice(&site_share[32..]).map_err(|_| Error::Kex)?;
    Ok(KexOutput { y_x, y_m: Zeroizing::new(<[u8; 32]>::from(shared)) })
}

// ------------------------------------------------------------------ 5.5: signatures

fn keygen_with<P: ParameterSet>(seed: &[u8]) -> (Zeroizing<Vec<u8>>, Vec<u8>) {
    let n = seed.len() / 3;
    let sk = SigningKey::<P>::slh_keygen_internal(&seed[..n], &seed[n..2 * n], &seed[2 * n..]);
    let vk: &VerifyingKey<P> = sk.as_ref();
    (Zeroizing::new(sk.to_vec()), vk.to_vec())
}

fn sign_with<P: ParameterSet>(sk: &[u8], msg: &[u8], opt_rand: Option<&[u8]>) -> Result<Vec<u8>, Error> {
    let sk = SigningKey::<P>::try_from(sk).map_err(|_| Error::Signature)?;
    let sig = sk.try_sign_with_context(msg, SIG_CONTEXT, opt_rand).map_err(|_| Error::Signature)?;
    // 5.5: "A signer SHOULD verify its own signature before releasing it."
    let vk: &VerifyingKey<P> = sk.as_ref();
    vk.try_verify_with_context(msg, SIG_CONTEXT, &sig).map_err(|_| Error::Signature)?;
    Ok(sig.to_vec())
}

fn verify_with<P: ParameterSet>(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    let vk = VerifyingKey::<P>::try_from(pk).map_err(|_| Error::Signature)?;
    let sig = Signature::<P>::try_from(sig).map_err(|_| Error::Signature)?;
    vk.try_verify_with_context(msg, SIG_CONTEXT, &sig).map_err(|_| Error::Signature)
}

/// A key pair for `sig_alg`, from 3n random bytes: 96 for `sig_alg` 1, 48 for 2 and 3.
/// Returns the signing key and the public key.
pub fn sig_keygen(sig_alg: u8, seed: &[u8]) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), Error> {
    match (sig_alg, seed.len()) {
        (1, 96) => Ok(keygen_with::<Sha2_256s>(seed)),
        (2, 48) => Ok(keygen_with::<Sha2_128s>(seed)),
        (3, 48) => Ok(keygen_with::<Sha2_128f>(seed)),
        _ => Err(Error::Signature),
    }
}

/// `Sign(sk, m)`: SLH-DSA, pure mode, context string `MC1`. The signature is verified before
/// it is returned.
///
/// 5.5: signers MUST use the hedged variant of FIPS 205. That is `opt_rand` of `Some`, with n
/// fresh random bytes from the caller: 32 for `sig_alg` 1, 16 for 2 and 3. `None` gives the
/// deterministic variant, which 5.5 keeps for test vectors so that they repeat. Verification is
/// the same for both.
pub fn sign(sig_alg: u8, sk: &[u8], msg: &[u8], opt_rand: Option<&[u8]>) -> Result<Vec<u8>, Error> {
    // The crate underneath panics on randomness of another length.
    let n = if sig_alg == 1 { 32 } else { 16 };
    if opt_rand.is_some_and(|r| r.len() != n) {
        return Err(Error::Signature);
    }
    match sig_alg {
        1 => sign_with::<Sha2_256s>(sk, msg, opt_rand),
        2 => sign_with::<Sha2_128s>(sk, msg, opt_rand),
        3 => sign_with::<Sha2_128f>(sk, msg, opt_rand),
        _ => Err(Error::Signature),
    }
}

/// `Verify(pk, sig, m)`.
pub fn verify(sig_alg: u8, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    match sig_alg {
        1 => verify_with::<Sha2_256s>(pk, msg, sig),
        2 => verify_with::<Sha2_128s>(pk, msg, sig),
        3 => verify_with::<Sha2_128f>(pk, msg, sig),
        _ => Err(Error::Signature),
    }
}
