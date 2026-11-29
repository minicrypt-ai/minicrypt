"""Layer 5, twice: each object as the model's `l5.py` has it, and as 12.10 and 12.11 lay it out.

`l5.py` (commit b23d1e9) signs with a MAC, holds 32-byte keys, and lays its structures out in
its own short form. A site that reads section 12 cannot be shown one of its objects. So every
object here is made twice from the same facts:

  model   the bytes `l5.py` builds, signed with its MAC, for `l5.Reader` and `l5.Publisher`
  wire    the structure of 12.10 or 12.11, signed with SLH-DSA-SHA2-256s by the `openssl`
          command, for the site under test

A key of the model (32 random bytes) stands for one SLH-DSA key, made from a seed derived from
those bytes. A hash inside an object (the manifest before, a snapshot's parent, the manifest
and the table a snapshot names, the record and the identity key an entry names) is the hash of
the twin: the model's object names the model's bytes, the wire object names the wire bytes.
The tree is the same in both (`l5.py` and 12.11 hash a leaf and a node alike), and a site's
entry has the same 174-byte layout in both, so a proof is the same path over the twin leaves.

No signature, hash or root of one form equals the other's, and none is compared. What the
driver compares is what each reader decides and holds.
"""

import hashlib

Z16, Z32, Z64 = bytes(16), bytes(32), bytes(64)


class Twin:
    def __init__(self, model, wire):
        self.model, self.wire = model, wire


class Federation:
    def __init__(self, mc, l5, wire, ossl):
        self.mc, self.l5, self.w, self.ossl = mc, l5, wire, ossl
        self.wire_of = {}          # model bytes of a manifest, table, snapshot or record -> its twin's bytes
        self.ident = {Z32: Z32}    # identity hash in the model -> identity hash on the wire
        self.certs = {}            # wire certificate -> the model's
        self.records = {}          # wire SiteRecord bytes -> (the model's record, its signature, the key that signed on the wire)

    # ---- keys
    def key(self, model_key):
        """The SLH-DSA key that stands for a key of the model."""
        seed = b"".join(hashlib.sha512(b"sitekit driver layer 5" + bytes([i]) + model_key).digest() for i in range(2))[:96]
        return self.ossl.sig_key(1, seed)

    def bind_identity(self, model_key, wire_public):
        """A site's identity key in the model, and the public key that stands for it."""
        self.ident[self.l5.identity_hash(model_key)] = self.w.identity_hash(1, wire_public)

    def twin_hash(self, model_hash, known):
        """The hash, on the wire, of the object whose model bytes hash to `model_hash`. A hash of
        nothing either side knows stays a hash of nothing either side knows."""
        if model_hash == Z64:
            return Z64
        for m, w in known.items():
            if self.mc.H(m) == model_hash:
                return self.w.H(w)
        return self.w.H(b"no object of the driver" + model_hash)

    # ---- governance (10.2, 10.10)
    def manifest(self, version, issued, prev, threshold, gov, quorum, witnesses, centres, signers, signing=None):
        """gov: the model's governance keys. witnesses: [(witness_id, operator, key)].
        centres: [(cid, operator, status, key)]. `prev`: the model bytes of the manifest
        before, or None. `signers`: indexes into `signing`, the keys that sign (the manifest
        before's, or its own for the first)."""
        l5, w = self.l5, self.w
        signing = gov if signing is None else signing
        body = l5.manifest_bytes(version, issued, self.mc.H(prev) if prev else Z64, threshold, gov, quorum, witnesses, centres)
        sigs = [(i, l5.sign(signing[i], "MC1 manifest", body)) for i in signers]
        fields = dict(version=version, issued_at=issued, prev=self.w.H(self.wire_of[prev]) if prev else Z64,
                      threshold=threshold, gov_count=len(gov), gov_keys=[dict(gov_key=self.key(k).public) for k in gov],
                      quorum=quorum, witness_count=len(witnesses),
                      witnesses=[dict(witness_id=wid, operator_id=op, key=self.key(k).public) for wid, op, k in witnesses],
                      centre_count=len(centres),
                      centres=[dict(centre_id=int.from_bytes(c, "big"), operator_id=op, status=st, key=self.key(k).public)
                               for c, op, st, k in centres])
        raw = w.Manifest.encode(fields)
        self.wire_of[body] = raw
        message = w.ManifestMessage.encode(dict(Manifest=fields, GovSignatures=self.gov_signatures(
            signing, signers, w.signed_Manifest(raw))))
        return Twin((body, sigs), message), raw

    def gov_signatures(self, keys, signers, message):
        return dict(count=len(signers), signatures=[dict(key_index=i, signature=self.ossl.sign(self.key(keys[i]), message))
                                                    for i in signers])

    def policy(self, version, issued, manifest_version, kex_trusted, flags, intervals, gov, signers):
        """intervals: [(cid, start, end)]."""
        l5, w = self.l5, self.w
        body = l5.policy_bytes(version, issued, manifest_version, kex_trusted, flags, list(intervals))
        sigs = [(i, l5.sign(gov[i], "MC1 policy", body)) for i in signers]
        fields = dict(version=version, issued_at=issued, manifest_version=manifest_version, kex_trusted=kex_trusted,
                      flags=flags, count=len(intervals),
                      rows=[dict(centre_id=int.from_bytes(c, "big"), start=s, end=e) for c, s, e in intervals])
        raw = w.PolicyTable.encode(fields)
        self.wire_of[body] = raw
        message = w.PolicyMessage.encode(dict(PolicyTable=fields, GovSignatures=self.gov_signatures(
            gov, signers, w.signed_PolicyTable(raw))))
        return Twin((body, sigs), message)

    # ---- a site's record and certificates (10.7, 10.8)
    def record(self, site, name, version, identity, wire_identity, certs=(), grants_from=0, carriers=1, issued=None,
               signer=None):
        """The record a site publishes. `identity`: the model's identity key. `wire_identity`: the
        SLH-DSA key that stands for it. certs: Twins of certificates. Returns the Twin
        (model: (record, signature); wire: the SignedRecord fields) ."""
        l5, w, mc = self.l5, self.w, self.mc
        issued = mc.Env.now if issued is None else issued
        modes = (1 if mc.SYM in site.modes else 0) | (2 if mc.HYBRID in site.modes else 0)
        body = l5.record_bytes(site.site_id, version, issued, name, identity, site.tol[mc.FED], site.tol[mc.TRUSTED],
                               site.min_centres, site.min_assurance, site.max_age, modes, carriers, grants_from,
                               [l5.cert_id_of(c.model) for c in certs])
        signer = (identity, wire_identity) if signer is None else signer
        sig = l5.sign(signer[0], "MC1 site record", body)
        ids = sorted(w.cert_id(c.wire) for c in certs)
        fields = dict(site_id=site.site_id, version=version, issued_at=issued, name=name, sig_alg=1,
                      identity=wire_identity.public, tolerance_f=site.tol[mc.FED], tolerance_t=site.tol[mc.TRUSTED],
                      min_centres=site.min_centres, min_assurance=site.min_assurance, max_age_days=site.max_age,
                      modes=modes, carriers=carriers, grants_from=grants_from, count=len(ids),
                      cert_ids=[dict(cert_id=i) for i in ids])
        raw = w.SiteRecord.encode(fields)
        self.wire_of[body] = raw
        self.bind_identity(identity, wire_identity.public)
        self.records[raw] = (body, sig, signer[1])
        return Twin((body, sig), dict(fields=fields, raw=raw, signer=signer[1], certs=[c.wire for c in certs]))

    def from_wire(self, signed):
        """A SignedRecord of 12.11 as the model's centre is handed one: (record, signature,
        certificates). The record and each certificate are the twins of what the bytes hold. The
        signature is the model's own if the one on the wire verifies, and nothing if it does not."""
        w = self.w
        f = w.SignedRecord.decode(signed)
        raw = w.SiteRecord.encode(f["SiteRecord"])
        body, sig, key = self.records[raw]
        if not self.ossl.verify(key, w.signed_SiteRecord(raw), f["signature"]):
            sig = bytes(32)
        return body, sig, [self.certs[w.OnlineKeyCert.encode(c)] for c in f["certificates"]]

    def signed_record(self, rec, rand=None, certs=None):
        """The SignedRecord of 12.11 for a record Twin, signed by `openssl`."""
        w, r = self.w, rec.wire
        certs = r["certs"] if certs is None else certs
        return w.SignedRecord.encode(dict(SiteRecord=r["fields"], signature=self.ossl.sign(r["signer"], w.signed_SiteRecord(r["raw"]), rand),
                                          count=len(certs), certificates=[w.OnlineKeyCert.decode(c) for c in certs]))

    def cert(self, identity, wire_identity, site_id, online_public, not_before, not_after, rand=None, sig_alg=3):
        """An OnlineKeyCert, signed by `identity` in the model and by `wire_identity` on the wire.
        The model's online key is 32 opaque bytes: the public key itself."""
        l5, w = self.l5, self.w
        model = l5.cert_bytes(identity, site_id, sig_alg, online_public, not_before, not_after)
        pre = (w.header(0x44) + site_id + bytes([sig_alg]) + online_public + w.u64(not_before) + w.u64(not_after))
        twin = Twin(model, pre + self.ossl.sign(wire_identity, w.signed_OnlineKeyCert(pre), rand))
        self.certs[twin.wire] = model
        return twin

    def grant(self, wire_identity, site_id, centre_id, account_id, issued_at, not_after, rand=None):
        """An OperatorGrant of 12.10, signed by `openssl`."""
        w = self.w
        pre = w.header(0x45) + site_id + w.u16(centre_id) + account_id + w.u64(issued_at) + w.u64(not_after)
        return pre + self.ossl.sign(wire_identity, w.signed_OperatorGrant(pre), rand)

    def withdrawal(self, wire_identity, site_id, pending, pending_from, rand=None):
        """A Withdrawal of 12.10, signed by `openssl`."""
        w = self.w
        pre = w.header(0x46) + site_id + wire_identity.public + pending + w.u64(pending_from)
        return pre + self.ossl.sign(wire_identity, w.signed_Withdrawal(pre), rand)

    # ---- a centre's registry and snapshots (10.3, 10.4)
    def entry(self, value):
        """A site's entry, on the wire. The layout is the model's. The two hashes are the twins'."""
        l5 = self.l5
        e = l5.parse_entry(value)
        return l5.entry_bytes(e["status"], e["version"], self.twin_hash(e["record_hash"], self.wire_of),
                              self.ident.get(e["identity_hash"], self.w.H(b"no key of the driver" + e["identity_hash"])[:32]),
                              e["validated"], e["method"], e["g"], e["e_eff"], e["component"],
                              self.ident.get(e["pending"], self.w.H(b"no key of the driver" + e["pending"])[:32]),
                              e["pending_from"])

    def leaves(self, leaves):
        return [(reg, key, self.entry(value) if reg == self.l5.SITES else value) for reg, key, value in leaves]

    def snapshot(self, key, cid, seq, time, prev, leaves, manifest, policy, witnesses=(), under=None,
                 manifest_version=None, policy_version=None, manifest_hash=None, policy_hash=None, signer=None):
        """A snapshot of centre `cid`, signed by its snapshot key `key` and by each witness of
        `witnesses` [(witness_id, key)] under the manifest `under` (the model bytes of the
        manifest the witness holds). `prev`: the Twin of the snapshot before, or None.
        `manifest`, `policy`: the model bytes the snapshot names. The keyword arguments write
        another value into the field, for a centre at fault."""
        l5, w, mc = self.l5, self.w, self.mc
        m = l5.parse_manifest(manifest)
        mv = m["version"] if manifest_version is None else manifest_version
        mh = mc.H(manifest) if manifest_hash is None else manifest_hash
        if policy is None:                           # 12.10: a centre that held no table writes 0 and zero bytes
            pv = 0 if policy_version is None else policy_version
            ph = Z64 if policy_hash is None else policy_hash
        else:
            pv = l5.parse_policy(policy)["version"] if policy_version is None else policy_version
            ph = mc.H(policy) if policy_hash is None else policy_hash
        wl = self.leaves(leaves)
        body = l5.snapshot_bytes(cid, seq, time, mc.H(prev.model["bytes"]) if prev else Z64,
                                 l5.tree_root([l5.leaf_hash(*leaf) for leaf in leaves]), len(leaves), mv, mh, pv, ph)
        fields = dict(centre_id=int.from_bytes(cid, "big"), seq=seq, time=time,
                      prev=w.H(prev.wire["raw"]) if prev else Z64,
                      root=w.tree_root([w.leaf_hash(*leaf) for leaf in wl]), n=len(wl),
                      manifest_version=mv, manifest_hash=self.twin_hash(mh, self.wire_of),
                      policy_version=pv, policy_hash=self.twin_hash(ph, self.wire_of))
        raw = w.Snapshot.encode(fields)
        self.wire_of[body] = raw
        signer = key if signer is None else signer
        under = manifest if under is None else under
        model = dict(bytes=body, sig=l5.sign(signer, "MC1 snapshot", body),
                     wsigs=[(wid, l5.sign(k, "MC1 witness", l5.witness_message(under, body))) for wid, k in witnesses],
                     leaves=leaves)
        wsigs = [dict(witness_id=wid, signature=self.ossl.sign(self.key(k), w.signed_WitnessSignature(self.wire_of.get(under, b"no manifest of the driver" + under), raw)))
                 for wid, k in sorted(witnesses)]
        shown = dict(Snapshot=fields, flags=1, signature=self.ossl.sign(self.key(signer), w.signed_Snapshot(raw)),
                     count=len(wsigs), witness_signatures=wsigs)
        return Twin(model, dict(raw=raw, fields=fields, leaves=wl, shown=shown,
                                message=w.SnapshotMessage.encode(dict(ShownSnapshot=shown))))

    def answer(self, snap, cid, site_id, signed_record=None, seq=None):
        """What a centre serves for a site under a snapshot (12.11): the proof of its entry, or
        of its absence. Returns the Twin (model: the proof of `l5.prove`; wire: a SiteAnswer)."""
        l5, w = self.l5, self.w
        proof = l5.prove(snap.model["leaves"], l5.SITES, site_id)
        wl = snap.wire["leaves"]
        hashes = [w.leaf_hash(*leaf) for leaf in wl]
        leaves = [dict(index=p["index"], Leaf=dict(registry=wl[p["index"]][0], key=wl[p["index"]][1], value=wl[p["index"]][2]),
                       depth=len(p["path"]), siblings=[dict(sibling=h) for h in w.tree_path(hashes, p["index"])])
                  for p in proof]
        fields = dict(centre_id=int.from_bytes(cid, "big"), seq=snap.wire["fields"]["seq"] if seq is None else seq,
                      present=1 if (len(proof) == 1 and signed_record is not None) else 0,
                      Proof=dict(count=len(leaves), leaves=leaves))
        if fields["present"]:
            fields["SignedRecord"] = w.SignedRecord.decode(signed_record)
        return Twin(proof, w.SiteAnswer.encode(fields))
