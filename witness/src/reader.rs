//! Sections 10.3 and 10.10: a witness as a reader of manifests, and the seals it makes when it
//! takes a new manifest (10.6). It reads no policy table: "A witness holds no policy table"
//! (10.3).

use std::marker::PhantomData;

use minicrypt_core::layer5::{GovSignatures, ManifestMessage, SealMore, WitnessSeal};
use minicrypt_core::prim::{cat, h};
use minicrypt_core::structs::Wire;
use minicrypt_core::wire::{Blob, Bytes};

use crate::scheme::Scheme;
use crate::state::{Centre, Held, Witness};
use crate::{Refusal, Refused, Write};

/// 12.10: "`prev` is `H` of the manifest before, and zero in the first. `version` counts from
/// 1."
///
/// 10.3: "The first manifest is numbered 1 and names 64 zero bytes as the one before. A reader
/// refuses to begin from a manifest that is numbered 1 and names another, or that is numbered
/// higher and names none." 10.6 starts every centre at once "if the manifest it holds is the
/// first", so the answer decides whether a witness waits for seals.
fn first(m: &minicrypt_core::layer5::Manifest) -> Option<bool> {
    match (m.version == 1, m.prev.is_zero()) {
        (true, true) => Some(true),
        (false, false) => Some(false),
        _ => None,
    }
}

impl<S: Scheme> Witness<S> {
    /// A witness with the manifest it was given out of band (10.3: "A reader starts from a
    /// manifest it was given out of band, pinned in its software").
    ///
    /// `key` is its own public key. `manifest` is the bytes of the pinned `Manifest`. `before`
    /// is the manifest before it, where there is one: 10.6 has a witness hold it to start a
    /// centre that the roster before knew. It is taken on the pinned manifest's word, which
    /// names its hash.
    pub fn new(key: [u8; 64], manifest: &[u8], before: Option<&[u8]>) -> Result<Self, Refused> {
        let manifest = Held::read(manifest)?;
        let Some(first) = first(&manifest.m) else {
            return Err(Refused::Input("a manifest numbered 1 names no manifest before, and no other does without"));
        };
        let before = match before {
            Some(b) => {
                let b = Held::read(b)?;
                if first || b.m.version.checked_add(1) != Some(manifest.m.version) || manifest.m.prev.0 != b.hash {
                    return Err(Refused::Input("the manifest before is not the one the pinned manifest names"));
                }
                Some(b)
            }
            None => None,
        };
        let named = manifest.witness_of(&key).is_some();
        let mut centres = std::collections::BTreeMap::new();
        for c in &manifest.m.centres {
            // 10.6: "A witness starts a centre at once if the manifest it holds is the first,
            // if the manifest before did not name that centre, or if the manifest before named
            // no witnesses." Without the manifest before, only the first is known.
            let at_once = first || before.as_ref().is_some_and(|b| b.centre(c.centre_id).is_none() || b.m.witnesses.is_empty());
            centres.insert(c.centre_id, Centre { started: named && at_once, ..Centre::default() });
        }
        Ok(Witness { key, manifest, before, centres, seals: Default::default(), scheme: PhantomData })
    }

    /// 10.3: "A reader counts the signatures that verify, and needs `threshold` of them. One
    /// that does not verify is not counted and refuses nothing" (12.11). `key_index` names a
    /// governance key of `by` by its place.
    fn governed(by: &Held, message: &[u8], signatures: &GovSignatures) -> bool {
        let mut counted: Vec<u8> = Vec::new();
        for s in &signatures.0 {
            let key = by.m.gov_keys.get(usize::from(s.key_index));
            if !counted.contains(&s.key_index) && key.is_some_and(|k| S::verify(&k.0, message, &s.signature.0)) {
                counted.push(s.key_index);
            }
        }
        counted.len() >= usize::from(by.m.threshold)
    }

    /// 10.6: what a witness says of one centre when it takes a new manifest: "where the
    /// witness stopped" and "what it checked". "The two lists of that part are empty": what it
    /// has heard and what it counts stay with it.
    fn seal(c: &Centre, witness_id: u16, centre_id: u16, to: &[u8; 64], sk: &[u8], random: Option<&[u8; 32]>) -> Result<Vec<u8>, Refused> {
        // "The number and hash of the last snapshot it signed, or of the head it was bound to
        // follow if that is later": `head` is whichever is later. Zero if there is neither.
        let (seq, head) = c.head.map_or((0, [0; 64]), |p| (p.seq, p.hash));
        let (checked_seq, checked_hash) = c.checked.as_ref().map_or((0, [0; 64]), |k| (k.snapshot.seq, k.hash));
        let more = SealMore { checked_seq, checked_hash: Bytes(checked_hash), notices: Vec::new(), objections: Vec::new() };
        let mut seal = WitnessSeal { witness_id, centre_id, seq, head: Bytes(head), more, signature: Blob(Vec::new()) };
        // One seal for each centre, each with randomness of its own, from the 32 bytes given.
        let random = random.map(|r| h(&cat(&[b"minicrypt witness seal", r, &centre_id.to_be_bytes()])));
        let random: Option<&[u8; 32]> = random.as_ref().and_then(|r| r.first_chunk());
        seal.signature = Blob(S::sign(sk, &seal.signed_message(to), random).ok_or(Refused::Signing)?);
        Ok(seal.encode()?)
    }

    /// Takes the next manifest (10.3), and seals (10.6). `message` is a `ManifestMessage`.
    /// `random` is 32 fresh random bytes. Returns the centres it sealed.
    ///
    /// The seals are part of the state that is returned, and are served from it. So a seal
    /// leaves the witness only after the manifest it is addressed to has replaced the old one,
    /// and "from then on it signs nothing under the old manifest".
    pub fn take_manifest(&mut self, message: &[u8], sk: &[u8], random: Option<&[u8; 32]>) -> Result<Write<Vec<u16>>, Refusal> {
        let msg = ManifestMessage::decode(message)?;
        let bytes = msg.manifest.to_bytes_unchecked();
        let new = Held::read(&bytes)?;
        let held = &self.manifest;
        if S::public(sk) != Some(self.key) {
            return Err(Refused::Key.into());
        }
        if new.m.version == held.m.version {
            if new.bytes == held.bytes {
                return Err(Refused::ManifestHeld.into());
            }
            // 10.3: "Two manifests under one number ... both validly signed, mean governance
            // has signed twice. The reader keeps what it holds and tells its owner." Whether
            // the second is validly signed can be told only with the manifest before. "A
            // reader that holds only the manifest it began with has no keys to check a second
            // manifest of that number by. It refuses that one as not the next, and tells
            // nobody."
            if self.before.as_ref().is_some_and(|b| new.m.prev.0 == b.hash && Self::governed(b, &new.m.signed_message(), &msg.signatures)) {
                return Err(Refused::GovernanceTwice.into());
            }
        }
        // 10.3: "A reader MUST accept only the next manifest: numbered one above the one it
        // holds, naming the hash of the one it holds, dated later, and signed by a threshold
        // of the governance keys of the one it holds."
        if held.m.version.checked_add(1) != Some(new.m.version) {
            return Err(Refused::ManifestNotNext.into());
        }
        if new.m.prev.0 != held.hash {
            return Err(Refused::ManifestPrev.into());
        }
        // "Dated later" compares two manifests. 10.3: "Neither a manifest nor a policy table
        // is held to the reader's clock."
        if new.m.issued_at <= held.m.issued_at {
            return Err(Refused::ManifestDate.into());
        }
        if !Self::governed(held, &new.m.signed_message(), &msg.signatures) {
            return Err(Refused::ManifestSignatures.into());
        }
        // 10.10, "What a manifest may name". The first four rules can be seen in its bytes,
        // and the decoder has applied them (12.10). The last two need the manifest held.
        if held.m.centres.iter().any(|c| new.centre(c.centre_id).is_none()) {
            return Err(Refused::ManifestDropsCentre.into());
        }
        if !held.m.witnesses.is_empty() && new.m.witnesses.is_empty() {
            return Err(Refused::ManifestDropsWitnesses.into());
        }

        let mut next = self.clone();
        // 10.6: "A witness that takes a new manifest seals. For each centre it has started, it
        // signs a `WitnessSeal` addressed to the new manifest." "A witness that never started
        // a centre cannot say where it stopped."
        next.seals.clear();
        let mut sealed = Vec::new();
        if let Some(witness_id) = self.witness_id() {
            for (id, c) in self.centres.iter().filter(|(_, c)| c.started) {
                next.seals.insert(*id, Self::seal(c, witness_id, *id, &new.hash, sk, random)?);
                sealed.push(*id);
            }
        }
        let named = new.witness_of(&self.key).is_some();
        for centre in &new.m.centres {
            let c = next.centres.entry(centre.centre_id).or_default();
            // 10.6: "A witness starts a centre at once ... if the manifest before did not name
            // that centre, or if the manifest before named no witnesses." For every other
            // centre it waits for the seals of the roster before.
            c.started = named && (held.centre(centre.centre_id).is_none() || held.m.witnesses.is_empty());
            // 10.5: "A witness that takes a new manifest serves no signature it made under the
            // old one, and forgets every count and everything that was settled for it. It
            // counts again from its first signature under the new manifest." "What a witness's
            // own signature settled ends with the manifest. Only a last call that a quorum
            // signed crosses to the next roster (10.6)": that one is taken over at the start.
            // It keeps the snapshot and the registry: its history is what it seals (10.3). It
            // keeps its objections, its operator's word ("a new manifest ends none"), and a
            // stop: it signs nothing more "under the manifest it holds or any later one".
            if let Some(k) = &mut c.checked {
                k.own_sig = None;
            }
            c.notices.clear();
            c.settled.clear();
            // 10.6, "Started more than once", is said of one manifest.
            c.signed_here = false;
        }
        next.before = Some(self.manifest.clone());
        next.manifest = new;
        *self = next;
        Ok(self.write(sealed))
    }
}
