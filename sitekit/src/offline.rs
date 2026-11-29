//! Layer 5, the offline half: what a site's identity key signs (10.7, 10.8).
//!
//! 10.8: "A site's identity key stays offline. It certifies online keys". Nothing in this file
//! touches `Site`, and `Site` never holds what this file signs with. The identity key signs
//! four things: the site's record, the certificate of an online key, an operator's grant, and
//! a withdrawal. Each function takes the key, what to sign and the random bytes of the hedged
//! signature (5.5), and returns the bytes of the structure of 12.10 or 12.11.
//!
//! `KeyFile` is how a key rests on disk. It is this crate's own format.

use minicrypt_core::kdf;
use minicrypt_core::layer5::{self, OnlineKeyCert, OperatorGrant, SignedRecord, SiteRecord, SiteRegistration, Withdrawal, WitnessWithdrawal};
use minicrypt_core::pq;
use minicrypt_core::structs::Wire;
use minicrypt_core::wire::{Blob, Bytes, Reader, Writer, SIG1_LEN};
use zeroize::Zeroizing;

use crate::assurance::SitePolicy;
use crate::limits::CERT_SPAN;
use crate::{site_name, Refused};

const MAGIC: &[u8; 4] = b"MCKF";
const VERSION: u8 = 1;

/// A signing key with its public half: an identity key (`sig_alg` 1), or an online key
/// (`sig_alg` 2 or 3). It has no `Debug`, and nothing here prints it.
#[derive(Clone)]
pub struct KeyFile {
    pub sig_alg: u8,
    pub public: Vec<u8>,
    secret: Zeroizing<Vec<u8>>,
}

impl KeyFile {
    /// Makes a key from fresh random bytes: 96 for `sig_alg` 1, and 48 for 2 and 3 (5.5).
    pub fn generate(sig_alg: u8, seed: &[u8]) -> Result<KeyFile, Refused> {
        let (secret, public) = pq::sig_keygen(sig_alg, seed).map_err(|_| Refused::Input("the seed of a signing key"))?;
        Ok(KeyFile { sig_alg, public, secret })
    }

    /// How many random bytes `generate` takes for `sig_alg`.
    pub fn seed_len(sig_alg: u8) -> Option<usize> {
        match sig_alg {
            1 => Some(96),
            2 | 3 => Some(48),
            _ => None,
        }
    }

    pub fn secret(&self) -> &[u8] {
        &self.secret
    }

    /// The same key with no secret half: what leaves the machine that holds the secret. It
    /// names a key, to certify it or to start a site under it, and signs nothing.
    pub fn public_only(&self) -> KeyFile {
        KeyFile { sig_alg: self.sig_alg, public: self.public.clone(), secret: Zeroizing::new(Vec::new()) }
    }

    pub fn has_secret(&self) -> bool {
        !self.secret.is_empty()
    }

    /// The public half of an identity key.
    pub fn identity(&self) -> Result<[u8; 64], Refused> {
        if self.sig_alg != 1 {
            return Err(Refused::Input("not an identity key"));
        }
        <[u8; 64]>::try_from(self.public.as_slice()).map_err(|_| Refused::Input("not an identity key"))
    }

    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut w = Writer::default();
        w.put(MAGIC);
        w.u8(VERSION);
        w.u8(self.sig_alg);
        w.bytes16(&self.public);
        w.bytes16(&self.secret);
        Zeroizing::new(w.0)
    }

    pub fn from_bytes(b: &[u8]) -> Result<KeyFile, Refused> {
        let bad = |_| Refused::Stored("key file");
        let mut r = Reader::new(b);
        if r.take(4).map_err(bad)? != MAGIC || r.u8().map_err(bad)? != VERSION {
            return Err(Refused::Stored("not a key file of this version"));
        }
        let sig_alg = r.u8().map_err(bad)?;
        let public = r.bytes16(1024).map_err(bad)?.0;
        let secret = Zeroizing::new(r.bytes16(1024).map_err(bad)?.0);
        r.end().map_err(bad)?;
        let want = minicrypt_core::wire::sig_pk_len(sig_alg).map_err(bad)?;
        if public.len() != want {
            return Err(Refused::Stored("key file"));
        }
        Ok(KeyFile { sig_alg, public, secret })
    }
}

/// What a site's record says, apart from its name's identifier and its key (12.10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordFields {
    /// The canonical service name (6.9).
    pub name: String,
    /// Each record a site publishes is numbered above the one before (10.7).
    pub version: u32,
    pub issued_at: u64,
    pub policy: SitePolicy,
    /// Bit 0: new pairings in symmetric-only mode. Bit 1: in hybrid mode.
    pub modes: u8,
    /// Bit 0: sealed sessions inside TLS. Bit 1: over plain transport. Bit 2: TLS with an
    /// external pre-shared key and `psk_dhe_ke`. Bit 3: the same with `psk_ke`.
    pub carriers: u8,
    /// "the time before which every operator's grant is void" (10.8).
    pub grants_from: u64,
    /// The certificates the record lists: at most eight, and none twice (10.7).
    pub cert_ids: Vec<[u8; 16]>,
}

fn identity_sign(key: &KeyFile, message: &[u8], rand: &[u8; 32]) -> Result<Blob, Refused> {
    key.identity()?;
    let signature = layer5::sign(key.secret(), message, Some(rand)).map_err(|_| Refused::Signing)?;
    if signature.0.len() != SIG1_LEN {
        return Err(Refused::Signing);
    }
    Ok(signature)
}

/// Signs a site's record. The answer is a `SignedRecord` (12.11) that carries `certificates`:
/// what the site serves at its own URL, and what `Site::take_record` installs.
///
/// A certificate the record does not list is refused here, since nobody would keep it.
pub fn sign_record(key: &KeyFile, fields: &RecordFields, certificates: &[Vec<u8>], rand: &[u8; 32]) -> Result<Vec<u8>, Refused> {
    if !site_name(&fields.name) {
        return Err(Refused::Name);
    }
    let mut cert_ids: Vec<Bytes<16>> = fields.cert_ids.iter().map(|c| Bytes(*c)).collect();
    cert_ids.sort_unstable_by_key(|c| c.0);
    let record = SiteRecord {
        site_id: Bytes(kdf::site_id(&fields.name)),
        version: fields.version,
        issued_at: fields.issued_at,
        name: Blob(fields.name.as_bytes().to_vec()),
        sig_alg: 1,
        identity: Bytes(key.identity()?),
        tolerance_f: fields.policy.tolerance_f,
        tolerance_t: fields.policy.tolerance_t,
        min_centres: fields.policy.min_centres,
        min_assurance: fields.policy.min_assurance,
        max_age_days: fields.policy.max_age_days,
        modes: fields.modes,
        carriers: fields.carriers,
        grants_from: fields.grants_from,
        cert_ids,
    };
    // `encode` refuses what a decoder would: more than eight certificates, or one twice.
    record.encode()?;
    let mut carried = Vec::new();
    for c in certificates {
        let cert = OnlineKeyCert::decode(c)?;
        if !fields.cert_ids.contains(&cert.cert_id()) {
            return Err(Refused::CertListed);
        }
        carried.push(cert);
    }
    let signature = identity_sign(key, &record.signed_message(), rand)?;
    Ok(SignedRecord { record, signature, certificates: carried }.encode()?)
}

/// Signs the certificate of an online key (10.8): "An online key for this site, valid from
/// one time to another, at most 90 days apart". Returns the `OnlineKeyCert`. Its `cert_id`
/// goes into the next record.
pub fn sign_certificate(key: &KeyFile, name: &str, online: &KeyFile, not_before: u64, not_after: u64, rand: &[u8; 32]) -> Result<Vec<u8>, Refused> {
    if !site_name(name) {
        return Err(Refused::Name);
    }
    // 10.8: "It names `sig_alg` 2 or 3."
    let online_key = <[u8; 32]>::try_from(online.public.as_slice()).ok().filter(|_| online.sig_alg == 2 || online.sig_alg == 3).ok_or(Refused::Input("not an online key"))?;
    // "It runs from one time to a later one, at most 90 days apart."
    if not_after <= not_before || not_after - not_before > CERT_SPAN {
        return Err(Refused::CertSpan);
    }
    let mut cert = OnlineKeyCert { site_id: Bytes(kdf::site_id(name)), sig_alg: online.sig_alg, online_key: Bytes(online_key), not_before, not_after, signature: Blob(vec![0; SIG1_LEN]) };
    cert.signature = identity_sign(key, &cert.signed_message(), rand)?;
    Ok(cert.encode()?)
}

/// The `cert_id` of a certificate (12.9): what a record lists.
pub fn cert_id(certificate: &[u8]) -> Result<[u8; 16], Refused> {
    Ok(OnlineKeyCert::decode(certificate)?.cert_id())
}

/// Signs an operator's grant (10.8): "One account at one centre may fetch components for
/// this site, until a time". Returns the `OperatorGrant`, which the operator's device presents
/// in its centre channel.
pub fn sign_grant(key: &KeyFile, name: &str, centre_id: u16, account_id: [u8; 16], issued_at: u64, not_after: u64, rand: &[u8; 32]) -> Result<Vec<u8>, Refused> {
    if !site_name(name) {
        return Err(Refused::Name);
    }
    // A grant that has expired when it is issued is one every centre refuses.
    if not_after <= issued_at {
        return Err(Refused::Input("a grant that ends before it begins"));
    }
    let mut grant = OperatorGrant { site_id: Bytes(kdf::site_id(name)), centre_id, account_id: Bytes(account_id), issued_at, not_after, signature: Blob(vec![0; SIG1_LEN]) };
    grant.signature = identity_sign(key, &grant.signed_message(), rand)?;
    Ok(grant.encode()?)
}

/// Signs a withdrawal (10.7): "The owner objects to one announced replacement of that key:
/// the new key's hash and the date it was due". `pending` and `pending_from` are those of the
/// announcement, as the site's entry shows them. Returns the `Withdrawal`, which goes to the
/// centre as it stands.
pub fn sign_withdrawal(key: &KeyFile, name: &str, pending: [u8; 32], pending_from: u64, rand: &[u8; 32]) -> Result<Vec<u8>, Refused> {
    if !site_name(name) {
        return Err(Refused::Name);
    }
    // 12.10: "A withdrawal that names zero matches nothing."
    if pending == [0; 32] {
        return Err(Refused::Input("a withdrawal names an announcement"));
    }
    let mut w = Withdrawal { site_id: Bytes(kdf::site_id(name)), identity: Bytes(key.identity()?), pending: Bytes(pending), pending_from, signature: Blob(vec![0; SIG1_LEN]) };
    w.signature = identity_sign(key, &w.signed_message(), rand)?;
    Ok(w.encode()?)
}

/// 10.7: "A centre that ignores a withdrawal. The owner shows the statement to the witnesses."
/// Wraps a `Withdrawal` in the `WitnessWithdrawal` that names the centre whose registry shows
/// the announcement (12.11).
pub fn for_witness(centre_id: u16, withdrawal: &[u8]) -> Result<Vec<u8>, Refused> {
    Ok(WitnessWithdrawal { centre_id, withdrawal: Withdrawal::decode(withdrawal)? }.encode()?)
}

/// 10.7, "A new identity key": the `SiteRegistration` of `purpose` 2 that announces the key a
/// record is under. It carries no certificates (12.11).
pub fn announcement(signed_record: &[u8]) -> Result<Vec<u8>, Refused> {
    let mut signed = SignedRecord::decode(signed_record)?;
    signed.certificates.clear();
    Ok(SiteRegistration { purpose: 2, signed }.encode()?)
}
