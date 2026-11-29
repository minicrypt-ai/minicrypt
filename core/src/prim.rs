//! Section 5: the functions of 5.2 and the combiner of 5.3.

use aes_gcm_siv::aead::{Aead, KeyInit, Payload};
use aes_gcm_siv::Aes256GcmSiv;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::Error;

/// A 32-byte secret, erased when dropped.
pub type Key = Zeroizing<[u8; 32]>;

pub const Z12: [u8; 12] = [0; 12];

/// `H(x) = SHA-512(x)`.
pub fn h(x: &[u8]) -> [u8; 64] {
    Sha512::digest(x).into()
}

/// A quoted label: one byte of length, then its ASCII bytes (5.1).
pub fn label(s: &str) -> Vec<u8> {
    assert!(s.is_ascii() && !s.is_empty() && s.len() <= 255);
    let mut out = Vec::with_capacity(1 + s.len());
    out.push(s.len() as u8);
    out.extend_from_slice(s.as_bytes());
    out
}

/// Concatenate byte strings.
pub fn cat(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(parts.iter().map(|p| p.len()).sum());
    for p in parts {
        out.extend_from_slice(p);
    }
    out
}

/// HMAC-SHA-512, always keyed by the secret. The message is given in parts.
fn hmac512(k: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
    let mut m = <Hmac<Sha512> as KeyInit>::new_from_slice(k).expect("HMAC accepts any key length");
    for p in parts {
        m.update(p);
    }
    let mut full: [u8; 64] = m.finalize().into_bytes().into();
    let out = Zeroizing::new(full);
    full.zeroize();
    out
}

/// `MAC(k, x) = HMAC-SHA-512(k, x)[0..32]`.
pub fn mac(k: &[u8], x: &[u8]) -> [u8; 32] {
    let full = hmac512(k, &[x]);
    let mut out = [0u8; 32];
    out.copy_from_slice(&full[..32]);
    out
}

/// `Derive(k, info, L) = HMAC-SHA-512(k, info || 0x01)[0..L]`, L at most 64.
pub fn derive<const L: usize>(k: &[u8], info: &[u8]) -> Zeroizing<[u8; L]> {
    assert!(L <= 64);
    let full = hmac512(k, &[info, &[0x01]]);
    let mut out = Zeroizing::new([0u8; L]);
    out.copy_from_slice(&full[..L]);
    out
}

/// Constant-time comparison of tags and keys (5.10).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

/// `Seal(k, n, aad, pt)`: AES-256-GCM-SIV, 12-byte nonce, 16-byte tag appended.
pub fn seal(k: &[u8; 32], nonce: &[u8; 12], aad: &[u8], pt: &[u8]) -> Vec<u8> {
    let c = Aes256GcmSiv::new(k.into());
    #[cfg(feature = "audit")]
    audit::record_seal(k, nonce, aad, pt);
    c.encrypt(nonce.into(), Payload { msg: pt, aad })
        .expect("AES-GCM-SIV encryption fails only on oversized input")
}

/// `Open(k, n, aad, ct)`, or failure.
pub fn open(k: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let c = Aes256GcmSiv::new(k.into());
    c.decrypt(nonce.into(), Payload { msg: ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| Error::Open)
}

/// The input kinds of section 5.3.
pub mod kind {
    pub const DEVICE_CHAIN: u16 = 1;
    pub const DEVICE_SEED: u16 = 2;
    pub const SITE_COMPONENT: u16 = 3;
    pub const CONTRIBUTION: u16 = 4;
    pub const X25519: u16 = 5;
    pub const PAIR_KEY: u16 = 6;
    pub const REFRESH_ROOT: u16 = 7;
    pub const CONTRIBUTION_ROOT: u16 = 8;
    pub const ML_KEM: u16 = 9;
    pub const SITE_MIX: u16 = 10;
}

/// One input to `Combine`: `tag = kind u16 || id(16)`, and a 32-byte key.
pub struct Input<'a> {
    pub kind: u16,
    pub id: [u8; 16],
    pub key: &'a [u8; 32],
}

impl Input<'_> {
    fn tag(&self) -> [u8; 18] {
        let mut t = [0u8; 18];
        t[..2].copy_from_slice(&self.kind.to_be_bytes());
        t[2..].copy_from_slice(&self.id);
        t
    }
}

/// A `centre_id`, right-aligned in 16 bytes: the `id` of a kind 4 input.
pub fn centre_id16(centre_id: u16) -> [u8; 16] {
    let mut id = [0u8; 16];
    id[14..].copy_from_slice(&centre_id.to_be_bytes());
    id
}

/// `Combine(ctx, inputs)` of section 5.3.
///
/// ```text
/// T    = H(ctx) || u8(n) || tag_1 || ... || tag_n
/// b_i  = HMAC-SHA-512(k_i, "MC1 combine bind" || tag_i || T)
/// B    = T || b_1 || ... || b_n
/// prk  = XOR over i of HMAC-SHA-512(k_i, "MC1 combine" || tag_i || B)
/// out  = Derive(prk, "MC1 combine out", 32)
/// ```
///
/// Refuses fewer than 1 or more than 8 inputs, an unknown kind, and repeated tags. Nothing else
/// is asked of a caller: every term's message holds a binding of every input, so two calls that
/// differ in any input differ in every term's message. Drafts 0.1 to 0.6 had no bindings, and
/// each use had to show that no two calls shared a key, its tag and the context while differing
/// in another input.
///
/// A binding is never returned, sent or stored. Each binding, `B`, which holds them all, every
/// term and `prk` are erased before the call returns.
/// With the `audit` feature, which is for tests, the message of every term is recorded.
pub fn combine(ctx: &[u8], inputs: &[Input]) -> Result<Key, Error> {
    if inputs.is_empty() || inputs.len() > 8 {
        return Err(Error::Combine("between 1 and 8 inputs"));
    }
    let tags: Vec<[u8; 18]> = inputs.iter().map(Input::tag).collect();
    for (i, t) in tags.iter().enumerate() {
        if !(1..=10).contains(&inputs[i].kind) {
            return Err(Error::Combine("unknown input kind"));
        }
        if tags[..i].contains(t) {
            return Err(Error::Combine("tags must be distinct"));
        }
    }
    let mut t_all = Vec::with_capacity(64 + 1 + 18 * tags.len());
    t_all.extend_from_slice(&h(ctx));
    t_all.push(inputs.len() as u8);
    for t in &tags {
        t_all.extend_from_slice(t);
    }

    // B = T || b_1 || ... || b_n, the bindings in the order of the inputs, each the whole 64
    // bytes: 65 + 82 n bytes. It is allocated at that length, so it never moves and leaves no
    // copy of a binding behind.
    let bind_lbl = label("MC1 combine bind");
    let mut b_all = Zeroizing::new(Vec::with_capacity(t_all.len() + 64 * inputs.len()));
    b_all.extend_from_slice(&t_all);
    for (input, tag) in inputs.iter().zip(&tags) {
        let binding = hmac512(input.key, &[&bind_lbl, tag, &t_all]);
        b_all.extend_from_slice(&binding[..]);
    }

    let term_lbl = label("MC1 combine");
    let mut prk = Zeroizing::new([0u8; 64]);
    #[cfg(feature = "audit")]
    audit::begin_combine();
    for (input, tag) in inputs.iter().zip(&tags) {
        let message: &[&[u8]] = &[&term_lbl, tag, &b_all];
        #[cfg(feature = "audit")]
        audit::record_term(message);
        let term = hmac512(input.key, message);
        for (p, x) in prk.iter_mut().zip(term.iter()) {
            *p ^= x;
        }
    }
    Ok(derive::<32>(&prk[..], &label("MC1 combine out")))
}

/// Records, on this thread, the message of every term of every `Combine` call and every `Seal`
/// call, as the model's `Env` does.
///
/// For tests only. The log keeps keys, and term messages hold bindings, which 5.3 says are never
/// stored: a build that handles real keys MUST NOT turn this feature on.
#[cfg(feature = "audit")]
pub mod audit {
    use super::{cat, h};
    use std::cell::RefCell;
    use std::collections::HashMap;

    #[derive(Default)]
    struct Log {
        combine: Vec<Vec<Vec<u8>>>,       // for each call, the message of each term, in the order of the inputs
        seal: HashMap<Vec<u8>, [u8; 64]>, // key || nonce  ->  hash of (aad, plaintext)
        seal_violations: usize,
    }

    thread_local! { static LOG: RefCell<Option<Log>> = const { RefCell::new(None) }; }

    /// Start recording on this thread, forgetting anything recorded before.
    pub fn start() {
        LOG.with(|l| *l.borrow_mut() = Some(Log::default()));
    }

    /// (combiner calls, key and nonce pairs that sealed two different messages) since `start`.
    pub fn report() -> (usize, usize) {
        LOG.with(|l| {
            let l = l.borrow();
            let l = l.as_ref().expect("audit::start was not called");
            (l.combine.len(), l.seal_violations)
        })
    }

    /// For each `Combine` call since `start`, in order, the message of each of its terms, in the
    /// order of its inputs: exactly the bytes that were given to HMAC under that input's key.
    pub fn term_messages() -> Vec<Vec<Vec<u8>>> {
        LOG.with(|l| l.borrow().as_ref().expect("audit::start was not called").combine.clone())
    }

    pub(super) fn begin_combine() {
        LOG.with(|l| {
            if let Some(log) = l.borrow_mut().as_mut() {
                log.combine.push(Vec::new());
            }
        });
    }

    pub(super) fn record_term(message: &[&[u8]]) {
        LOG.with(|l| {
            if let Some(log) = l.borrow_mut().as_mut() {
                log.combine.last_mut().expect("begin_combine comes first").push(cat(message));
            }
        });
    }

    pub(super) fn record_seal(k: &[u8; 32], nonce: &[u8; 12], aad: &[u8], pt: &[u8]) {
        LOG.with(|l| {
            let mut l = l.borrow_mut();
            let Some(log) = l.as_mut() else { return };
            let mut m = (aad.len() as u32).to_be_bytes().to_vec();
            m.extend_from_slice(aad);
            m.extend_from_slice(pt);
            let hm = h(&m);
            let mut key = k.to_vec();
            key.extend_from_slice(nonce);
            if *log.seal.entry(key).or_insert(hm) != hm {
                log.seal_violations += 1;
            }
        });
    }
}
