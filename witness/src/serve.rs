//! What a witness hears and what it serves: objections (10.7), its operator's word that it may
//! catch up (10.5), the answers to the `GET`s of section 7 of "Minicrypt over HTTP", and one
//! function that takes any request body.

use minicrypt_core::layer5::{registry, Proof, ShownSnapshot, SiteAnswer, SnapshotMessage, WitnessSignature, WitnessWithdrawal};
use minicrypt_core::structs::Wire;
use minicrypt_core::wire::{from_hex, header, message_type, ty, Blob};

use crate::scheme::Scheme;
use crate::state::{announced, entry, Checked, Witness};
use crate::{Handled, Refusal, Refused, Write};

impl<S: Scheme> Witness<S> {
    /// A `WitnessWithdrawal` (12.11): the owner of a site shows the witness an objection.
    ///
    /// 10.7: "A witness takes an objection only to an announcement that the registry it holds
    /// shows, under the key that signed the objection. It refuses any other, and it refuses
    /// one to an announcement that is settled for it (10.5). It takes one for a centre it
    /// holds a registry for, whether or not it has started that centre under its manifest."
    pub fn withdrawal(&mut self, message: &[u8]) -> Result<Write<()>, Refusal> {
        let msg = WitnessWithdrawal::decode(message)?;
        let w = &msg.withdrawal;
        let c = self.centres.get(&msg.centre_id).ok_or(Refused::NoRegistry)?;
        let k = c.checked.as_ref().ok_or(Refused::NoRegistry)?;
        let e = entry(&k.leaves, &w.site_id.0).ok_or(Refused::NoSuchSite)?;
        if e.identity_hash.0 != w.identity_hash() {
            return Err(Refused::ObjectionKey.into());
        }
        if announced(&e) != Some((w.pending.0, w.pending_from)) {
            return Err(Refused::ObjectionAnnouncement.into());
        }
        // 10.5, "The last call": the witness "takes no objection to that announcement".
        if c.settled.contains(&(w.site_id.0, w.pending.0, w.pending_from)) {
            return Err(Refused::ObjectionSettled.into());
        }
        if !S::verify(&w.identity.0, &w.signed_message(), &w.signature.0) {
            return Err(Refused::ObjectionSignature.into());
        }
        let mut next = self.clone();
        if let Some(c) = next.centres.get_mut(&msg.centre_id) {
            c.file(w);
        }
        *self = next;
        Ok(self.write(()))
    }

    /// The operator's word that the witness may catch up for a centre (10.5: "A witness SHOULD
    /// catch up only at its operator's word"). It is kept in the state, and the next catch-up
    /// the witness takes for that centre spends it. It is no message: nothing that comes to
    /// the URL gives it.
    pub fn allow_catch_up(&mut self, centre_id: u16) -> Result<Write<()>, Refused> {
        let c = self.centres.get_mut(&centre_id).ok_or(Refused::NoSuchCentre)?;
        c.catch_up = true;
        Ok(self.write(()))
    }

    /// The snapshot the witness serves for a centre, with its own signature on it. 10.5: "A
    /// witness that has signed nothing for a centre under the manifest it holds serves no
    /// snapshot and no proof for it. A snapshot it took on other witnesses' word, or signed
    /// under the manifest before, is not served until it signs it again."
    fn served(&self, centre_id: u16) -> Option<(&Checked, WitnessSignature, Blob)> {
        let k = self.centres.get(&centre_id)?.checked.as_ref()?;
        let own = WitnessSignature { witness_id: self.witness_id()?, signature: Blob(k.own_sig.clone()?) };
        Some((k, own, Blob(k.centre_sig.clone()?)))
    }

    /// `GET /witness/` + `centre_id` + `/snapshot`: a `SnapshotMessage`. 10.5: "For each
    /// centre it serves the latest snapshot it has signed under the manifest it holds, with the
    /// centre's signature and its own". "Serving is a read and makes no signature."
    pub fn snapshot(&self, centre_id: u16) -> Option<Vec<u8>> {
        let (k, own, signature) = self.served(centre_id)?;
        // 12.11: "it sets bit 0, and sends its own signature".
        let shown = ShownSnapshot { snapshot: k.snapshot.clone(), flags: 1, signature: Some(signature), witness_signatures: vec![own], leaves: None };
        SnapshotMessage { shown }.encode().ok()
    }

    /// `GET /witness/` + `centre_id` + `/site/` + `site_id`: a `SiteAnswer` under the snapshot
    /// the witness serves, with no record. 10.5: "and a proof for any key under it".
    pub fn site(&self, centre_id: u16, site_id: &[u8; 16]) -> Option<Vec<u8>> {
        let (k, _, _) = self.served(centre_id)?;
        let leaves = &k.leaves;
        let at = leaves.0.binary_search_by(|l| (l.registry, l.key.0).cmp(&(registry::SITES, *site_id)));
        let indexes = match at {
            // 10.4: "A key that is present is proved by its leaf, with its position and its
            // path to the root."
            Ok(i) => vec![i],
            // "A key that is absent is proved by the two leaves either side of where it would
            // be". The two fixed leaves lie either side of every site.
            Err(i) => vec![i.checked_sub(1)?, i],
        };
        let mut proof = Proof { leaves: Vec::new() };
        for i in indexes {
            proof.leaves.push(leaves.proof_leaf(u32::try_from(i).ok()?).ok()?);
        }
        // 12.11: "A witness sends the proof alone, with `present` 0 whatever the proof shows."
        SiteAnswer { centre_id, seq: k.snapshot.seq, present: 0, signed: None, proof }.encode().ok()
    }

    /// `GET /witness/` + `centre_id` + `/objection/` + `site_id`: a `WitnessWithdrawal`, "the
    /// objection it holds for that site at that centre" (section 7.1 of the profile). 10.7: "A
    /// witness holds an objection as the owner signed it: the `Withdrawal`, and nothing of the
    /// message that brought it. It serves it to whoever asks."
    pub fn objection(&self, centre_id: u16, site_id: &[u8; 16]) -> Option<Vec<u8>> {
        let held = self.centres.get(&centre_id)?.objections.iter().find(|o| o.site_id.0 == *site_id)?;
        WitnessWithdrawal { centre_id, withdrawal: held.clone() }.encode().ok()
    }

    /// `GET /witness/` + `centre_id` + `/seal/` + the new manifest's version: one
    /// `WitnessSeal`.
    ///
    /// UNSAID: how long a witness serves a seal. Here it serves those addressed to the
    /// manifest it holds, which it made when it took that manifest.
    pub fn seal_for(&self, centre_id: u16, version: u32) -> Option<Vec<u8>> {
        if version != self.manifest.m.version {
            return None;
        }
        self.seals.get(&centre_id).cloned()
    }

    /// The answer to a `GET` of `/.well-known/minicrypt` + `path`. `None` is status 404.
    ///
    /// Section 7.1 of the profile: "Hex digits are lower-case. A number in decimal has no
    /// leading zero." "A centre and a witness answer 404 to a `GET` of the URL itself".
    pub fn get(&self, path: &str) -> Option<Vec<u8>> {
        let mut parts = path.strip_prefix("/witness/")?.split('/');
        let centre_id: u16 = decimal(parts.next()?)?;
        let answer = match (parts.next()?, parts.next()) {
            ("snapshot", None) => return self.snapshot(centre_id),
            ("site", Some(site_id)) => self.site(centre_id, &site(site_id)?),
            ("objection", Some(site_id)) => self.objection(centre_id, &site(site_id)?),
            ("seal", Some(version)) => self.seal_for(centre_id, decimal(version)?),
            _ => None,
        };
        // Nothing follows the last part.
        parts.next().is_none().then_some(answer).flatten()
    }

    /// One request body, as it came to the one URL. The server tells messages apart by the
    /// type byte of the header (section 3 of the profile).
    ///
    /// Section 7.2 of the profile lists the messages a witness takes: a `WitnessRequest`, to
    /// sign or to catch up, a `WitnessStart`, a `WitnessWithdrawal` and a `ManifestMessage`. It
    /// "holds no policy table (section 10.3), and is sent none": a `PolicyMessage` is a type it
    /// does not serve. 10.10: "A witness holds no policy table, and is sent none."
    pub fn handle(&mut self, body: &[u8], now: u64, sk: &[u8], random: Option<&[u8; 32]>) -> Handled {
        let done = match message_type(body) {
            Ok(ty::WITNESS_REQUEST) => self.request(body, now, sk, random),
            Ok(ty::WITNESS_START) => self.start(body).map(|w| Write { state: w.state, out: Vec::new() }),
            Ok(ty::WITNESS_WITHDRAWAL) => self.withdrawal(body).map(|w| Write { state: w.state, out: Vec::new() }),
            Ok(ty::MANIFEST_MESSAGE) => self.take_manifest(body, sk, random).map(|w| Write { state: w.state, out: Vec::new() }),
            // Section 3 of the profile: "A party answers `Refused` to a type it does not
            // serve."
            Ok(_) => Err(Refused::Type.into()),
            Err(e) => Err(e.into()),
        };
        match done {
            Ok(w) => Handled { state: Some(w.state), body: w.out, refused: None },
            // 12.2: refused "with `Refused`, or with nothing". "It carries no reason."
            Err(Refusal { why, state }) => Handled { state, body: header(ty::REFUSED).to_vec(), refused: Some(why) },
        }
    }
}

/// A `site_id` as a path gives it: 32 hex digits (section 7.1 of the profile).
fn site(hex: &str) -> Option<[u8; 16]> {
    if hex.len() != 32 {
        return None;
    }
    from_hex(hex)?.try_into().ok()
}

/// A number in decimal with no leading zero (section 7.1 of the profile).
fn decimal<T: std::str::FromStr>(s: &str) -> Option<T> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0')) {
        return None;
    }
    s.parse().ok()
}
