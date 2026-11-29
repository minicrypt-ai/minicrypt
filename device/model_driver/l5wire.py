"""Layer 5 of the model, written as section 12 of Draft 0.8 has it.

The model (model/l5.py) keeps layer 5 in layouts of its own: a key is 32 bytes, a signature
is a MAC under that key, and every hash is over the model's bytes. A device reads section 12:
keys of 64 bytes, signatures of SLH-DSA-SHA2-256s, hashes over the wire bytes. This file
turns one into the other, so that the model's governance, centres, witnesses and sites can be
read by the Rust reader (`device/src/layer5.rs`) and the two compared.

  - Every key of the model has a real key pair of `sig_alg` 1, made by the `openssl` command
    from a seed that the model's key gives.
  - A signature the model would verify becomes a real signature by that key pair over the wire
    message. One it would not verify becomes bytes no key signed.
  - A hash the model's bytes carry (`prev`, `manifest_hash`, `policy_hash`, `record_hash`, a
    tree's nodes, an identity hash, a `cert_id`) becomes the hash of the translated bytes. One
    that names nothing this file has translated becomes a hash that names nothing.

The structures are written by model/wire.py, the second codec, which refuses what a decoder
of section 12 would refuse. Signatures are kept in a directory of their own, by key and
message, so that a second run signs nothing again: signing is deterministic.
"""
import hashlib
import os
import pathlib
import struct
import subprocess
import tempfile

SIG_LEN = 29792
Z64, Z32 = bytes(64), bytes(32)


class Keys:
    """A real key pair of `sig_alg` 1 for each key of the model."""

    CONTEXT = b"MC1"

    def __init__(self, cache=None):
        self.dir = tempfile.mkdtemp(prefix="minicrypt-l5-")
        self.cache = pathlib.Path(cache or os.environ.get("MC_SIG_CACHE") or os.path.join(tempfile.gettempdir(), "minicrypt-l5-signatures"))
        self.cache.mkdir(parents=True, exist_ok=True)
        self.pairs = {}        # a model key -> (the file of the private key, the public key)
        self.signed = 0        # signatures made by the command, and not found in the cache

    def ossl(self, *args):
        r = subprocess.run([os.environ.get("OPENSSL", "openssl"), *args], capture_output=True)
        if r.returncode != 0:
            raise SystemExit(f"openssl {' '.join(args)}\n{r.stderr.decode()}")
        return r

    def pair(self, key):
        if key not in self.pairs:
            seed = hashlib.shake_256(b"l5wire key" + key).digest(96)
            priv = os.path.join(self.dir, hashlib.sha256(key).hexdigest()[:24] + ".pem")
            self.ossl("genpkey", "-algorithm", "SLH-DSA-SHA2-256s", "-pkeyopt", f"hexseed:{seed.hex()}", "-out", priv)
            self.pairs[key] = (priv, self.ossl("pkey", "-in", priv, "-pubout", "-outform", "DER").stdout[-64:])
        return self.pairs[key]

    def public(self, key):
        return self.pair(key)[1]

    def sign(self, key, message):
        priv, public = self.pair(key)
        kept = self.cache / hashlib.sha256(public + message).hexdigest()
        if kept.exists():
            sig = kept.read_bytes()
            if len(sig) == SIG_LEN:
                return sig
        m, s = os.path.join(self.dir, "msg"), os.path.join(self.dir, "sig")
        pathlib.Path(m).write_bytes(message)
        self.ossl("pkeyutl", "-sign", "-inkey", priv, "-rawin", "-in", m, "-pkeyopt", f"hexcontext-string:{self.CONTEXT.hex()}",
                  "-pkeyopt", "deterministic:1", "-out", s)
        sig = pathlib.Path(s).read_bytes()
        assert len(sig) == SIG_LEN
        tmp = kept.with_name(kept.name + f".{os.getpid()}")
        tmp.write_bytes(sig)
        os.replace(tmp, kept)
        self.signed += 1
        return sig


def no_signature(of):
    """Bytes of a signature's length that no key signed."""
    return hashlib.shake_256(b"l5wire no signature" + of).digest(SIG_LEN)


class Wire5:
    """The translation. `l5` and `wire` are the model's modules, `keys` a `Keys`."""

    def __init__(self, l5, wire, keys):
        self.l5, self.wire, self.keys = l5, wire, keys
        self.known = []        # the model's keys seen so far, in the order seen
        self.hashes = {}       # a hash over the model's bytes -> the hash over the wire bytes
        self.idents = {}       # an identity hash of the model -> the wire's
        self.certs = {}        # a cert_id of the model -> the wire's
        self.made = {}         # (kind, the model's bytes) -> the wire fields
        self.manifests = []    # the model's manifests seen, for what a witness signed under

    # ---- what a name of the model becomes
    def know(self, key):
        if key not in self.known:
            self.known.append(key)
            self.idents[self.l5.identity_hash(key)] = self.wire.identity_hash(1, self.keys.public(key))
        return self.keys.public(key)

    def hash(self, h):
        if h == Z64:
            return Z64
        return self.hashes.get(h) or hashlib.shake_256(b"l5wire names nothing" + h).digest(64)

    def ident(self, h):
        if h == Z32:
            return Z32
        return self.idents.get(h) or hashlib.shake_256(b"l5wire no identity" + h).digest(32)

    def cert_id(self, c):
        return self.certs.get(c) or hashlib.shake_256(b"l5wire no certificate" + c).digest(16)

    def signature(self, label, message, sig, wire_message):
        """The model's `sig` over `message` under `label`, as a signature over `wire_message`:
        by the real pair of whichever key of the model made it, or by nobody."""
        for key in self.known:
            if self.l5.verify(key, label, message, sig):
                return self.keys.sign(key, wire_message)
        return no_signature(sig + wire_message)

    # ---- governance
    def manifest(self, body):
        if ("manifest", body) not in self.made:
            m = self.l5.parse_manifest(body)
            f = {"version": m["version"], "issued_at": m["issued"], "prev": self.hash(m["prev"]), "threshold": m["threshold"],
                 "gov_count": len(m["gov"]), "gov_keys": [{"gov_key": self.know(k)} for k in m["gov"]],
                 "quorum": m["quorum"], "witness_count": len(m["witnesses"]),
                 "witnesses": [{"witness_id": wid, "operator_id": op, "key": self.know(k)} for wid, (op, k) in sorted(m["witnesses"].items())],
                 "centre_count": len(m["centres"]),
                 "centres": [{"centre_id": struct.unpack(">H", cid)[0], "operator_id": c["operator"], "status": c["status"], "key": self.know(c["key"])}
                             for cid, c in sorted(m["centres"].items())]}
            self.made[("manifest", body)] = f
            self.hashes[self.l5.H(body)] = self.wire.H(self.wire.encode_Manifest(f))
            self.manifests.append(body)
        return self.made[("manifest", body)]

    def manifest_bytes(self, body):
        return self.wire.encode_Manifest(self.manifest(body))

    def gov_signatures(self, label, body, signed, sigs):
        """`sigs` as the model has them: `(index of the key, signature)`. Section 12.11 has
        them in strictly ascending order of the index, each index once."""
        out = {}
        for i, sig in sigs:
            out.setdefault(i, self.signature(label, body, sig, signed))
        return {"count": len(out), "signatures": [{"key_index": i, "signature": s} for i, s in sorted(out.items())]}

    def manifest_message(self, body, sigs):
        f = self.manifest(body)
        signed = self.wire.signed_Manifest(self.wire.encode_Manifest(f))
        return self.wire.encode_ManifestMessage({"Manifest": f, "GovSignatures": self.gov_signatures("MC1 manifest", body, signed, sigs)})

    def policy(self, body):
        if ("policy", body) not in self.made:
            p = self.l5.parse_policy(body)
            rows = sorted((struct.unpack(">H", cid)[0], start, end) for cid, spans in p["intervals"].items() for start, end in spans)
            f = {"version": p["version"], "issued_at": p["issued"], "manifest_version": p["manifest_version"], "kex_trusted": p["kex_trusted"],
                 "flags": p["flags"], "count": len(rows), "rows": [{"centre_id": c, "start": s, "end": e} for c, s, e in rows]}
            self.made[("policy", body)] = f
            self.hashes[self.l5.H(body)] = self.wire.H(self.wire.encode_PolicyTable(f))
        return self.made[("policy", body)]

    def policy_message(self, body, sigs):
        f = self.policy(body)
        signed = self.wire.signed_PolicyTable(self.wire.encode_PolicyTable(f))
        return self.wire.encode_PolicyMessage({"PolicyTable": f, "GovSignatures": self.gov_signatures("MC1 policy", body, signed, sigs)})

    # ---- a site's record and its certificates
    def cert(self, cert):
        """An `OnlineKeyCert`, 29,863 bytes. The model's is 98: the same fields before a MAC.
        The identity key that signed it is one this file knows already (`know`), or the
        signature becomes one that nobody made."""
        if ("cert", cert) not in self.made:
            f = {"site_id": cert[1:17], "sig_alg": cert[17], "online_key": cert[18:50],
                 "not_before": struct.unpack(">Q", cert[50:58])[0], "not_after": struct.unpack(">Q", cert[58:66])[0], "signature": bytes(SIG_LEN)}
            before = self.wire.encode_OnlineKeyCert(f)[:71]
            f["signature"] = self.signature("MC1 online cert", cert[:66], cert[66:], self.wire.signed_OnlineKeyCert(before))
            self.made[("cert", cert)] = f
            self.certs[self.l5.cert_id_of(cert)] = self.wire.cert_id(self.wire.encode_OnlineKeyCert(f))
        return self.made[("cert", cert)]

    def cert_bytes(self, cert):
        return self.wire.encode_OnlineKeyCert(self.cert(cert))

    def record(self, record):
        """A `SiteRecord`. Its certificates are translated first, so that it lists them."""
        if ("record", record) not in self.made:
            r = self.l5.parse_record(record)
            ids = sorted(self.cert_id(c) for c in r["certs"])
            f = {"site_id": r["site_id"], "version": r["version"], "issued_at": r["issued"], "name": r["name"], "sig_alg": 1,
                 "identity": self.know(r["identity"]), "tolerance_f": r["tol"][1], "tolerance_t": r["tol"][2], "min_centres": r["min_centres"],
                 "min_assurance": r["min_assurance"], "max_age_days": r["max_age"], "modes": r["modes"], "carriers": r["carriers"],
                 "grants_from": r["grants_from"], "count": len(ids), "cert_ids": [{"cert_id": c} for c in ids]}
            self.made[("record", record)] = f
            self.hashes[self.l5.H(record)] = self.wire.H(self.wire.encode_SiteRecord(f))
        return self.made[("record", record)]

    def signed_record_fields(self, record, sig, certs=()):
        f = self.record(record)
        signed = self.wire.signed_SiteRecord(self.wire.encode_SiteRecord(f))
        certs = [self.cert(c) for c in certs]
        return {"SiteRecord": f, "signature": self.signature("MC1 site record", record, sig, signed), "count": len(certs), "certificates": certs}

    def signed_record(self, record, sig, certs=()):
        """The site's certificates are translated before its record: pass them here, or call
        `cert` first."""
        for c in certs:
            self.cert(c)
        return self.wire.encode_SignedRecord(self.signed_record_fields(record, sig, certs))

    # ---- the tree
    def entry(self, value):
        """A `SiteEntry` has the model's layout, 174 bytes. Three of its fields are hashes."""
        if len(value) != 174:
            return value
        return value[:5] + self.hash(value[5:69]) + self.ident(value[69:101]) + value[101:134] + self.ident(value[134:166]) + value[166:]

    def leaf(self, reg, key, value):
        return {"registry": reg, "key": key, "value": self.entry(value)}

    def leaves(self, leaves):
        """Takes the leaves of a snapshot, and learns what each node of their tree becomes."""
        out = [self.leaf(*x) for x in leaves]
        mh = [self.l5.leaf_hash(*x) for x in leaves]
        wh = [self.wire.leaf_hash(x["registry"], x["key"], x["value"]) for x in out]

        def link(m, w):
            if len(m) == 1:
                self.hashes[m[0]] = w[0]
                return m[0], w[0]
            k = self.l5._split(len(m))
            (ml, wl), (mr, wr) = link(m[:k], w[:k]), link(m[k:], w[k:])
            mn, wn = self.l5.node_hash(ml, mr), self.wire.node_hash(wl, wr)
            self.hashes[mn] = wn
            return mn, wn
        root_m, root_w = link(mh, wh)
        assert root_m == self.l5.tree_root(mh) and root_w == self.wire.tree_root(wh)
        return out

    def proof(self, proof):
        return {"count": len(proof), "leaves": [{"index": p["index"], "Leaf": self.leaf(p["reg"], p["key"], p["value"]), "depth": len(p["path"]),
                                               "siblings": [{"sibling": self.hash(x)} for x in p["path"]]} for p in proof]}

    # ---- snapshots
    def snapshot(self, body):
        """A `Snapshot`. Its leaves are taken first (`leaves`), so that its root is known."""
        if ("snapshot", body) not in self.made:
            s = self.l5.parse_snapshot(body)
            f = {"centre_id": struct.unpack(">H", s["cid"])[0], "seq": s["seq"], "time": s["time"], "prev": self.hash(s["prev"]),
                 "root": self.hash(s["root"]), "n": s["n"], "manifest_version": s["manifest_version"], "manifest_hash": self.hash(s["manifest_hash"]),
                 "policy_version": s["policy_version"], "policy_hash": self.hash(s["policy_hash"])}
            self.made[("snapshot", body)] = f
            self.hashes[s["hash"]] = self.wire.H(self.wire.encode_Snapshot(f))
        return self.made[("snapshot", body)]

    def published(self, publisher):
        """Takes everything a centre of the model has published: its leaves, then its snapshots."""
        for snap in publisher.snapshots:
            if ("snapshot", snap["bytes"]) not in self.made:
                self.leaves(snap["leaves"])
                self.snapshot(snap["bytes"])

    def witness_signature(self, body, wid, sig, snapshot_bytes):
        """What a witness signed names the manifest it held (10.6)."""
        for manifest in self.manifests:
            message = self.l5.witness_message(manifest, body)
            for key in self.known:
                if self.l5.verify(key, "MC1 witness", message, sig):
                    return self.keys.sign(key, self.wire.signed_WitnessSignature(self.manifest_bytes(manifest), snapshot_bytes))
        return no_signature(sig + snapshot_bytes)

    def shown(self, snap, under=None):
        """A `ShownSnapshot` from the model's `dict(bytes, sig, wsigs)`. Section 12.11 has one
        signature for each witness. Where the model holds two, made under two manifests, the
        one made under `under` is shown, and otherwise the last."""
        body = snap["bytes"]
        f = self.snapshot(body)
        encoded = self.wire.encode_Snapshot(f)
        chosen = {}
        for wid, sig in snap.get("wsigs", ()):
            mine = under is not None and any(self.l5.verify(k, "MC1 witness", self.l5.witness_message(under, body), sig) for k in self.known)
            if wid not in chosen or mine or not chosen[wid][1]:
                chosen[wid] = (sig, mine)
        ws = [{"witness_id": wid, "signature": self.witness_signature(body, wid, sig, encoded)} for wid, (sig, _) in sorted(chosen.items())]
        out = {"Snapshot": f, "flags": 0, "count": len(ws), "witness_signatures": ws}
        if snap.get("sig") is not None:
            out.update(flags=1, signature=self.signature("MC1 snapshot", body, snap["sig"], self.wire.signed_Snapshot(encoded)))
        return out

    def snapshot_message(self, snap, under=None):
        return self.wire.encode_SnapshotMessage({"ShownSnapshot": self.shown(snap, under)})

    # ---- what a centre answers of a site
    def site_answer(self, cid, seq, answer, certs=()):
        """`answer` is what the model's `Publisher.site` returns: the record, its signature and
        the proof."""
        record, sig, proof = answer
        f = {"centre_id": struct.unpack(">H", cid)[0] if isinstance(cid, bytes) else cid, "seq": seq, "present": 0 if record is None else 1,
             "Proof": self.proof(proof)}
        if record is not None:
            for c in certs:
                self.cert(c)
            f["SignedRecord"] = self.signed_record_fields(record, sig, certs)
        return self.wire.encode_SiteAnswer(f)
