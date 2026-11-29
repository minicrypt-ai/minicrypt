#!/usr/bin/env python3
"""Runs the Rust witness beside the model's witness, step by step, and compares them.

    PYTHONDONTWRITEBYTECODE=1 python3 model_driver/drive.py
    PYTHONDONTWRITEBYTECODE=1 python3 model_driver/drive.py --model DIR    # where there is no git
    PYTHONDONTWRITEBYTECODE=1 python3 model_driver/drive.py --list
    PYTHONDONTWRITEBYTECODE=1 python3 model_driver/drive.py roster         # flows whose name contains "roster"

The model is `model/mc.py`, `model/l5.py` and `model/wire.py` as they stood at commit 2ef0fe6,
read out of git into a temporary directory, or from the directory `--model` or MODEL_DIR names.
Either way each file is checked against the SHA-256 it had at that commit. Nothing of the model
is changed, and nothing in it is replaced while it runs. Every rule of `RULES5` is on.

Two worlds in step
------------------
The model's layer 5 (`l5.py`) lays its structures out in its own short form: one type byte
where section 12 has a six-byte header, keys of 32 bytes, and a MAC where section 12 has a
signature. A message of the model cannot be handed to a witness that reads section 12. So
there are two worlds:

  the model world   `l5.Governance`, `l5.Publisher` and `l5.Witness`, unchanged, in the model's
                    layout. They make every object: manifests, tables, registries, snapshots,
                    objections.
  the wire world    the Rust witness (`witness-harness`), and this file standing where
                    governance, the centre, a site's owner and the witness's operator stand.

Every object of the model world is translated, field by field, into section 12
(`Translator`). A hash of a model structure becomes the hash of its translation. A signature
the model made becomes a signature by the same key over the bytes section 12 says are signed,
and a signature that does not verify in the model becomes one that does not verify on the
wire. The inner structures are encoded by `model/wire.py`, the reference codec written from
the text of section 12, and every message is read back by it.

Each witness is a `Pair`: the model's `l5.Witness` and a witness in the harness, with one key.
The model's key is 32 bytes and stands for both halves of a pair. The Rust witness runs its
stand-in scheme, Ed25519 in the sizes of `sig_alg` 1, with the model's key as its seed. So this
file can make, with the `cryptography` package, the very bytes the Rust witness must return.

For every step both witnesses are handed the same thing, and these are compared:

  1. The decision: took it or refused. Where both refuse, the model's reason and the Rust
     witness's are compared through REASONS: each of the model's reasons stands for the rules
     of 10.5, 10.6 and 10.7 listed against it.
  2. Every signature. The model's is checked to be over the manifest it holds and the
     snapshot. The Rust witness's `WitnessSignature` is compared, byte for byte, with the one
     this file makes from the model's: the same key over `H(Manifest) || Snapshot` in the
     layout of section 12.
  3. Every seal. The model's seal is translated: where it stopped and what it checked, with
     two empty lists, signed by the same key and addressed to the same manifest. The seal the
     Rust witness serves is compared with it byte for byte.
  4. What each holds for every centre after the step: whether it has started the centre,
     whether it has stopped for it (two histories), whether it has signed for it under the
     manifest held, its head, the snapshot it compares with, whether it has checked the
     centre's signature and holds its own, every announcement it counts and since when, every
     announcement a last call has settled for it, and how many objections.
  5. What each serves after the step. The `SnapshotMessage` of every centre, byte for byte,
     and nothing (404) exactly where the model's `latest` refuses: a witness serves a snapshot
     only over its own signature under the manifest it holds. The objection it holds for each
     site, as a `WitnessWithdrawal`, byte for byte against the model's `objection`, and
     nothing where the model holds none. In one flow the proofs of a key that is present and
     of keys that are absent.

A witness catches up only at its operator's word, which no message gives: `allow_catch_up`
in the model, `allow` in the harness. This file gives both the word before each catch-up it
hands over, unless a flow says otherwise, and checks after each step that each holds it or
has spent it as the other has: one catch-up that is taken spends it, and nothing else does.

A difference is an error, with one exception: the differences listed in DIFFERENCES and in
HELD_APART. Each is a place where the text of Draft 0.8 lets a witness choose, does not say
what a witness does, or says it and the model does otherwise. A flow that reaches one says so
before the step, and the step must then differ exactly as listed. A listed difference that no
flow shows is an error too.

What this driver does not compare
---------------------------------
  - Durability. The model's witness is an object in memory. The Rust witness's stored state
    and what a crash costs are tested in `tests/crash.rs`. Here the harness reads every state
    back from its stored bytes after each change, and some flows restart a witness.
  - HTTP. The harness hands a request body to the same function the server calls
    (`Witness::handle`) and returns the response body. Status codes, headers and paths are
    tested in `tests/http.rs`.
  - The signature scheme of section 5.5. Both worlds sign with a stand-in. `tests/real.rs`
    runs one round with SLH-DSA.
  - Readers. A device's or a site's checks of what a witness signed are the model's own
    tests.
  - An objection shown twice under two signatures. Both stand-ins give one signature for one
    key and one statement, so there is no second signature to show.
"""
import argparse
import contextlib
import copy
import hashlib
import os
import pathlib
import subprocess
import sys
import tempfile
import traceback
from types import SimpleNamespace

sys.dont_write_bytecode = True

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
REPO = ROOT.parent
COMMIT = "2ef0fe6"
MODEL_FILES = {
    "mc.py": "3256ee3ec58c7a8f2aa0bd94c2c4c21fc13d48acb3c8f5567c12066075cb9866",
    "l5.py": "b4dc259fb511b6835809fadc050a31f99add4d1e834ac530ae4759baa37c5d04",
    "wire.py": "4b68d8bd9a253f82be3fd4c066725d2a61223e9b8543d7c4c2f7195fc308eccc",
}


def load_model():
    """The model at COMMIT: from the directory `--model` names, or MODEL_DIR, or out of git.
    It is loaded before the flows are defined, so the option is read here."""
    early = argparse.ArgumentParser(add_help=False)
    early.add_argument("--model")
    path = early.parse_known_args()[0].model or os.environ.get("MODEL_DIR")
    if not path:
        path = tempfile.mkdtemp(prefix="minicrypt-model-")
        for name in MODEL_FILES:
            data = subprocess.run(["git", "-C", str(REPO), "show", "%s:model/%s" % (COMMIT, name)],
                                  check=True, capture_output=True).stdout
            with open(os.path.join(path, name), "wb") as f:
                f.write(data)
    for name, want in MODEL_FILES.items():
        try:
            with open(os.path.join(path, name), "rb") as f:
                got = hashlib.sha256(f.read()).hexdigest()
        except OSError as e:
            sys.exit("the model: %s" % e)
        if got != want:
            sys.exit("%s in %s is not the file of commit %s" % (name, path, COMMIT))
    sys.path.insert(0, str(path))
    return path


MODEL_DIR = load_model()

import l5                                                                     # noqa: E402
import mc                                                                     # noqa: E402
import wire                                                                   # noqa: E402
from cryptography.hazmat.primitives import serialization                      # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey   # noqa: E402
from l5 import ACTIVE, DAY, HTTPS, SITES, WAIT, Z32, Z64               # noqa: E402
from mc import Env, H, Reject, rand                                           # noqa: E402
from wire import header, u8, u16, u32, u64                                    # noqa: E402

SIG_LEN = wire.L5_SIG_LEN


class Failure(Exception):
    """The two witnesses differ where nothing says they may."""


# ------------------------------------------------------------------ what the two may differ in
# name: (what the model's witness does, what the Rust witness does, whether the two hold the
# same afterwards, where the text stands). "takes" is a signature, or a message taken.
DIFFERENCES = {
    "catch-up-ahead": ("takes", "StepAhead", False,
                       "10.5, catching up: \"A witness MAY also apply rule 2, and MAY refuse a snapshot dated more "
                       "than 300 seconds ahead of its clock.\" The model's witness does neither. The Rust witness "
                       "refuses a catch-up to a snapshot dated more than 300 seconds ahead. The text allows both."),
    "catch-up-manifest": ("takes", "ManifestNamed", False,
                          "10.5, catching up: \"A witness MAY also apply rule 2, and MAY refuse a snapshot dated more "
                          "than 300 seconds ahead of its clock.\" Rule 2: \"The snapshot names a newer manifest than "
                          "the witness holds, or names the same number with another hash.\" The model's witness "
                          "catches up to such a snapshot, and the Rust witness applies rule 2. The text allows both."),
    "begin-unnamed": ("takes", "NotAWitness", False,
                      "10.6 says what \"a witness of a new roster\" does, and 10.5 that a witness catches up to what "
                      "\"a quorum of its own roster signed\". A party the manifest held does not name starts a centre "
                      "in the model, or catches up, and then signs nothing. The Rust witness does neither: it has no "
                      "roster. Nothing either signs differs."),
    "two-heads": ("takes", "History", False,
                  "10.6, item 2: \"Where all of that holds for two heads under one number, the witness MAY go on "
                  "from either, or start nothing.\" The model takes the one with the larger hash. The Rust witness "
                  "starts nothing. The text allows both."),
}

# Places where the two hold different things after a step that both took. name: (what the
# model's witness holds, what the Rust witness holds, where the text stands). There is none at
# this commit of the model.
HELD_APART = {
}

# The model's reason for a refusal, and the reasons of the Rust witness that stand for the same
# rule. Where both refuse, the Rust witness's reason must be one of these.
REASONS = {
    "not a centre of the manifest": {"CentreNotActive", "NoSuchCentre"},                         # rule 1
    "not a witness of the manifest held": {"NotAWitness"},                                        # 10.5
    "the roster before has not sealed this centre": {"NotStarted"},                               # rule 1
    "a newer manifest is needed first": {"ManifestNamed"},                                        # rule 2
    "the snapshot names another manifest": {"ManifestNamed"},                                     # rule 2
    "signature": {"CentreSignature", "ObjectionSignature"},                                       # rule 3, 10.7
    "this centre signed two snapshots under one number": {"TwoHistories", "Stopped"},             # 10.5, two histories
    "does not follow the last snapshot signed": {"Descent", "Join"},                              # rules 4 and 6
    "older than where the roster before stopped": {"Descent"},                                    # rule 4, signing again
    "time": {"Clock", "StepTime", "StepAhead"},                                                   # rules 5 and 7
    "the snapshots in between are needed, with their leaves": {"Join", "Leaves"},                 # rules 6 and 9
    "another centre's snapshot": {"StepCentre"},                                                  # rule 7
    "the manifest or the policy table went back": {"StepVersions"},                               # rule 8
    "the leaves are not sorted, or do not make the root": {"Leaves", "Malformed", "StartingRegistry"},   # rule 9
    "a registry shows too many announcements": {"Announced"},                                     # 10.5, a bound
    "a site left the registry": {"SiteGone"},                                                     # rule 10
    "an identity key changed without being announced": {"KeyNotAnnounced", "KeyNotDue"},          # rule 11
    "this witness has not seen the announcement for a waiting period": {"KeyNotCounted", "CallNotCounted"},   # rules 11 and 14
    "the owner withdrew this announcement": {"Withdrawn"},                                        # rule 13
    "a change of identity key must be announced a waiting period ahead": {"NoticeShort"},         # rule 12
    "too few witnesses": {"Quorum"},                                                              # 10.5, catching up
    "the operator of this witness has not said it may catch up": {"CatchUpOff"},                  # 10.5, catching up
    "the manifest before is needed to start": {"NoManifestBefore"},                               # 10.6
    "too few of the roster before have sealed this centre": {"Seals"},                            # 10.6, 1
    "the sealed heads are not one history": {"History", "Forked"},                                # 10.6, 2 and 3
    "a snapshot the roster before stands behind is needed to start": {"StartingRegistry"},        # 10.6, the base
    "not this site's identity key": {"NoRegistry", "NoSuchSite", "ObjectionKey"},                 # 10.7
    "the registry this witness holds does not show that announcement": {"ObjectionAnnouncement"}, # 10.7
    "that announcement has had its last call": {"ObjectionSettled"},                              # 10.7, 10.5
    "not the next manifest": {"ManifestNotNext", "ManifestHeld"},                                 # 10.3
    "does not follow the manifest held": {"ManifestPrev", "ManifestDate"},                        # 10.3
    "signatures": {"ManifestSignatures"},                                                         # 10.3
    "a centre is suspended, never dropped": {"ManifestDropsCentre"},                              # 10.10
    "a federation with witnesses does not go without": {"ManifestDropsWitnesses"},                # 10.10
    "not the manifest before the one pinned": {"Input"},                                          # 10.6
    "a reader does not begin from that manifest": {"Input"},                                      # 10.3
}


# ------------------------------------------------------------------ the stand-in signature
_ED = {}


def _ed(key):
    if key not in _ED:
        sk = Ed25519PrivateKey.from_private_bytes(key)
        _ED[key] = (sk, sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw) + bytes(32))
    return _ED[key]


def pk(key):
    """The public key of the stand-in scheme: the Ed25519 key, then 32 zero bytes."""
    return _ed(key)[1]


def sign(key, message):
    """Its signature: the Ed25519 signature, then zero bytes to the length of `sig_alg` 1."""
    return _ed(key)[0].sign(message) + bytes(SIG_LEN - 64)


def junk(sig):
    """What a signature that verifies under no key becomes: one that verifies under none."""
    return H(b"a signature that does not verify" + sig) + bytes(SIG_LEN - 64)


def cnum(cid):
    """The model names a centre by two bytes. Section 12 writes the same two bytes as a u16."""
    return int.from_bytes(cid, "big")


def raw_leaves(leaves):
    """12.11, `Leaves`, with no rule applied: a registry the model would refuse is sent as it is."""
    return u32(len(leaves)) + b"".join(bytes([r]) + k + u16(len(v)) + v for r, k, v in leaves)


def reads(decoder, data):
    """Whether the reference codec takes these bytes."""
    try:
        decoder(data)
        return True
    except wire.Malformed:
        return False


# ------------------------------------------------------------------ from the model's layout to section 12
class Translator:
    """Every structure of the model's layer 5, in the layout of section 12.

    Translation is by field. Three kinds of value change, and each changes the same way
    wherever it appears:

      a key         the model's 32 bytes become the stand-in public key of that seed
      a hash        of a manifest, a table, a snapshot or an identity key: the hash of the
                    translation. A root: the root of the translated leaves. A hash of
                    something this translator has not seen is carried as it is.
      a signature   the model's MAC by a key over a message becomes that key's signature over
                    the bytes 12.10 gives for the same object. One that verifies under no
                    key becomes one that verifies under none.
    """

    def __init__(self):
        self.keys = []            # every signing key seen. The model's key is both halves.
        self.manifests = {}       # H(model manifest) -> (model bytes, wire bytes)
        self.policies = {}        # H(model table) -> wire bytes
        self.snaps = {}           # model snapshot -> wire snapshot
        self.snap_hash = {}       # H(model snapshot) -> H(wire snapshot)
        self.roots = {}           # the model's root of a list of leaves -> the root of their translation
        self.idents = {}          # the model's identity hash -> section 12's

    # ---- keys and hashes
    def know(self, *keys):
        for k in keys:
            if k not in self.keys:
                self.keys.append(k)

    def identity(self, key):
        """A site's identity key. Entries name it by its hash, which is another hash in 12.9."""
        self.know(key)
        self.idents[l5.identity_hash(key)] = wire.identity_hash(1, pk(key))

    def ident(self, h):
        return self.idents.get(h, h)

    def signer(self, label, message, sig):
        """The key whose signature of the model this is, or None."""
        for k in self.keys:
            if l5.verify(k, label, message, sig):
                return k
        return None

    def mhash(self, h):
        return H(self.manifests[h][1]) if h in self.manifests else h

    def phash(self, h):
        return H(self.policies[h]) if h in self.policies else h

    def shash(self, h):
        return self.snap_hash.get(h, h)

    # ---- governance
    def manifest(self, body):
        key = H(body)
        if key not in self.manifests:
            p = l5.parse_manifest(body)
            self.know(*p["gov"], *(k for _, k in p["witnesses"].values()), *(c["key"] for c in p["centres"].values()))
            f = dict(version=p["version"], issued_at=p["issued"], prev=self.mhash(p["prev"]), threshold=p["threshold"],
                     gov_count=len(p["gov"]), gov_keys=[{"gov_key": pk(k)} for k in p["gov"]], quorum=p["quorum"],
                     witness_count=len(p["witnesses"]),
                     witnesses=[{"witness_id": wid, "operator_id": op, "key": pk(k)} for wid, (op, k) in p["witnesses"].items()],
                     centre_count=len(p["centres"]),
                     centres=[{"centre_id": cnum(cid), "operator_id": c["operator"], "status": c["status"], "key": pk(c["key"])}
                              for cid, c in p["centres"].items()])
            self.manifests[key] = (body, wire.encode_Manifest(f))
        return self.manifests[key][1]

    def _gov(self, label, body, signed, sigs):
        out = {}
        for i, s in sigs:
            k = self.signer(label, body, s)
            out.setdefault(i, sign(k, signed) if k else junk(s))
        return u8(len(out)) + b"".join(u8(i) + s for i, s in sorted(out.items()))

    def manifest_message(self, body, sigs):
        m = self.manifest(body)
        return header(0x50) + u32(len(m)) + m + self._gov("MC1 manifest", body, wire.signed_Manifest(m), sigs)

    def policy(self, body):
        key = H(body)
        if key not in self.policies:
            p = l5.parse_policy(body)
            rows = sorted(({"centre_id": cnum(cid), "start": s, "end": e} for cid, rs in p["intervals"].items() for s, e in rs),
                          key=lambda r: (r["centre_id"], r["start"], r["end"]))
            self.policies[key] = wire.encode_PolicyTable(dict(
                version=p["version"], issued_at=p["issued"], manifest_version=p["manifest_version"],
                kex_trusted=p["kex_trusted"], flags=p["flags"], count=len(rows), rows=rows))
        return self.policies[key]

    def policy_message(self, body, sigs):
        t = self.policy(body)
        return header(0x51) + u16(len(t)) + t + self._gov("MC1 policy", body, wire.signed_PolicyTable(t), sigs)

    # ---- registries and snapshots
    def entry(self, v):
        """A `SiteEntry`. The model's 174 bytes are section 12's, but for the two hashes of
        identity keys: `identity_hash` and `pending`."""
        if len(v) != 174:
            return v
        return v[:69] + self.ident(v[69:101]) + v[101:134] + self.ident(v[134:166]) + v[166:]

    def leaves(self, leaves):
        out = [(r, k, self.entry(v) if r == SITES else v) for r, k, v in leaves]
        if leaves:
            self.roots.setdefault(l5.tree_root([l5.leaf_hash(*x) for x in leaves]),
                                  wire.tree_root([H(wire.lbl("MC1 leaf") + bytes([r]) + k + v) for r, k, v in out]))
        return out

    def snapshot(self, body):
        if body not in self.snaps:
            s = l5.parse_snapshot(body)
            out = wire.encode_Snapshot(dict(
                centre_id=cnum(s["cid"]), seq=s["seq"], time=s["time"], prev=self.shash(s["prev"]),
                root=self.roots.get(s["root"], s["root"]), n=s["n"], manifest_version=s["manifest_version"],
                manifest_hash=self.mhash(s["manifest_hash"]), policy_version=s["policy_version"],
                policy_hash=self.phash(s["policy_hash"])))
            self.snaps[body], self.snap_hash[H(body)] = out, H(out)
        return self.snaps[body]

    def csig(self, body, sig):
        """The centre's signature on a snapshot."""
        k = self.signer("MC1 snapshot", body, sig)
        return sign(k, wire.signed_Snapshot(self.snapshot(body))) if k else junk(sig)

    def wsig(self, body, sig):
        """A witness's signature on a snapshot: the model manifest it was made under, and the
        same signature over `H(Manifest) || Snapshot` of section 12."""
        for mb, wb in self.manifests.values():
            k = self.signer("MC1 witness", l5.witness_message(mb, body), sig)
            if k:
                return mb, sign(k, wire.signed_WitnessSignature(wb, self.snapshot(body)))
        return None, junk(sig)

    def wsigs(self, body, wsigs, prefer):
        """12.11: a `ShownSnapshot` names a witness once. The model's list may hold two
        signatures of one witness, made under two manifests. The one under `prefer` is sent."""
        chosen = {}
        for wid, sig in wsigs:
            under, s = self.wsig(body, sig)
            if wid not in chosen or (under is not None and under == prefer):
                chosen[wid] = s
        return b"".join(wire.WitnessSignature.write({"witness_id": wid, "signature": s}) for wid, s in sorted(chosen.items())), len(chosen)

    def shown(self, x, prefer=None):
        """12.11, `ShownSnapshot`. `x` is the model's dict(bytes, sig, leaves, wsigs), any key
        but `bytes` missing, or the bytes alone."""
        if not isinstance(x, dict):
            x = dict(bytes=x)
        leaves = self.leaves(x["leaves"]) if x.get("leaves") is not None else None     # before the snapshot: its root
        body, sig = self.snapshot(x["bytes"]), x.get("sig")
        ws, count = self.wsigs(x["bytes"], x.get("wsigs") or (), prefer)
        flags = (1 if sig is not None else 0) | (2 if leaves is not None else 0)
        return (body + bytes([flags]) + (self.csig(x["bytes"], sig) if sig is not None else b"") + bytes([count]) + ws
                + (raw_leaves(leaves) if leaves is not None else b""))

    def request(self, ask, target, chain, above, prefer=None):
        """12.11, `WitnessRequest`. The model's witness is handed a pile of snapshots and takes
        the ones it needs, by their hashes. A centre sends a witness the snapshots it missed,
        oldest first, and the one it asks about last: here those of `chain` that lead to
        `target`, numbered above `above`. Each comes with the witness signatures the model's
        centre holds on it, and where one witness signed under two manifests, the one made
        under `prefer`: the manifest the witness holds (10.5, what comes with a missed
        snapshot)."""
        by_hash = {}
        for x in chain:
            h = H(x["bytes"] if isinstance(x, dict) else x)
            if h not in by_hash or isinstance(x, dict):
                by_hash[h] = x
        s = l5.parse_snapshot(target["bytes"])
        between, seq, h = [], s["seq"] - 1, s["prev"]
        while h in by_hash and seq > above:
            x = by_hash[h]
            b = l5.parse_snapshot(x["bytes"] if isinstance(x, dict) else x)
            if b["seq"] != seq:
                break
            between.insert(0, x)
            seq, h = seq - 1, b["prev"]
        shown = [self.shown(x, prefer) for x in between] + [self.shown(target, prefer)]
        return header(0x4B) + bytes([ask]) + u16(len(shown)) + b"".join(shown)

    # ---- objections and seals
    def withdrawal(self, w):
        """12.10, `Withdrawal`."""
        if len(w) != 121:
            return w
        identity, sig = w[17:49], w[89:]
        first = header(0x46) + w[1:17] + pk(identity) + self.ident(w[49:81]) + w[81:89]
        good = l5.verify(identity, "MC1 withdraw", w[:89], sig)
        return first + (sign(identity, wire.signed_Withdrawal(first)) if good else junk(sig))

    def seal_more(self, more):
        """12.10, `SealMore`. A seal of the model's witness has two empty lists. One that a flow
        makes with a notice or an objection in it is translated whole, so that the Rust
        witness is shown what the model's is. One the model cannot read is carried as it is,
        and section 12 cannot read it either: the lengths of the two layouts differ."""
        try:
            k = l5.parse_seal_more(more)
        except Reject:
            return more
        notices = sorted((site, self.ident(p), start, since) for site, p, start, since in k["notices"])
        objections = sorted(self.withdrawal(w) for w in k["withdrawals"])
        return (u64(k["checked"][0]) + self.shash(k["checked"][1]) + u16(len(notices))
                + b"".join(site + p + u64(start) + u64(since) for site, p, start, since in notices)
                + u16(len(objections)) + b"".join(objections))

    def seal(self, cid, seal):
        """12.10, `WitnessSeal`, from the model's (witness, number, hash, signature, more)."""
        wid, seq, h, sig = seal[:4]
        more = seal[4] if len(seal) > 4 else b""
        head, wm, made = self.shash(h), self.seal_more(more), junk(sig)
        for mb, wb in self.manifests.values():
            k = self.signer("MC1 seal", l5.Witness._sealed(mb, cid, seq, h, more), sig)
            if k:
                made = sign(k, wire.signed_WitnessSeal(wb, cnum(cid), seq, head, wm))
                break
        return header(0x48) + u16(wid) + u16(cnum(cid)) + u64(seq) + head + u32(len(wm)) + wm + made

    def start(self, cid, seals, snapshots, prefer):
        """12.11, `WitnessStart`."""
        shown = [self.shown(x, prefer) for x in snapshots]
        sealed = [self.seal(cid, s) for s in seals]
        return (header(0x4C) + u16(cnum(cid)) + u8(len(sealed)) + b"".join(u32(len(b)) + b for b in sealed)
                + u16(len(shown)) + b"".join(shown))


# ------------------------------------------------------------------ the Rust witness
class Harness:
    """`witness-harness`: one line in, one line out."""

    def __init__(self, exe):
        self.p = subprocess.Popen([str(exe)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def call(self, *words):
        self.p.stdin.write(" ".join(words) + "\n")
        self.p.stdin.flush()
        line = self.p.stdout.readline()
        if not line:
            raise Failure("the harness stopped at: %s" % " ".join(w[:60] for w in words))
        head, _, rest = line.rstrip("\n").partition(" ")
        return head == "ok", rest

    def close(self):
        self.p.stdin.close()
        self.p.wait(timeout=30)


def refusal(rest):
    """The name of the refusal in an `err` line, and whether a state was stored with it."""
    name = rest.split("(")[0].split(" ")[0]
    return name, rest.rsplit(" ", 1)[-1] if " " in rest else ""


class Driver:
    def __init__(self, exe):
        self.exe = exe
        self.h = None
        self.compared = 0
        self.seen = {name: 0 for name in DIFFERENCES}
        self.apart = {name: 0 for name in HELD_APART}
        self.expecting = None
        self.full = False                 # send a witness the whole chain, and not only what it missed

    def new_world(self):
        if self.h is not None:
            self.h.close()
        self.h, self.T, self.pubs, self.synced, self.pairs, self.expecting, self.full = Harness(self.exe), Translator(), [], {}, [], None, False

    def close(self):
        if self.h is not None:
            self.h.close()
            self.h = None

    def same(self, what, model, mine):
        self.compared += 1
        if model != mine:
            raise Failure("%s:\n    the model       %s\n    the witness     %s" % (what, brief(model), brief(mine)))

    def sync(self):
        """Translate every snapshot the centres have made, oldest first: a snapshot names the
        hash of the one before, and a hash is translated by what it is the hash of."""
        for p in self.pubs:
            for snap in p.snapshots[self.synced.get(id(p), 0):]:
                self.T.leaves(snap["leaves"])
                self.T.snapshot(snap["bytes"])
            self.synced[id(p)] = len(p.snapshots)

    @contextlib.contextmanager
    def differs(self, name):
        """The steps inside are expected to show the difference `name`, at least once."""
        before, self.expecting = self.seen[name], name
        try:
            yield
        finally:
            self.expecting = None
        if self.seen[name] == before:
            raise Failure("the difference '%s' was expected here, and the two witnesses agreed" % name)

    def decide(self, pair, what, model, ok, rest):
        """Compares two decisions. True if both took it, False if both refused, None where they
        differ as DIFFERENCES lists."""
        self.compared += 1
        took = model[0] == "ok"
        name = None if ok else refusal(rest)[0]
        if took and ok:
            return True
        if not took and not ok:
            if name not in REASONS.get(model[1], ()):
                raise Failure("%s, %s: the model refuses (%s) and the witness refuses (%s), and the two reasons are not listed as one rule"
                              % (pair.name, what, model[1], name))
            return False
        got = ("takes" if took else model[1], "takes" if ok else name)
        d = DIFFERENCES.get(self.expecting)
        if d is None or (d[0], d[1]) != got:
            raise Failure("%s, %s: the model %s, the witness %s%s" % (
                pair.name, what, "takes it" if took else "refuses (%s)" % model[1], "takes it" if ok else "refuses (%s)" % name,
                "" if d is None else ". The difference expected here was '%s'" % self.expecting))
        self.seen[self.expecting] += 1
        if not d[2]:
            pair.diverged = True
        return None

    def holds_apart(self, pair, name):
        """After the next step the two hold different things, as HELD_APART lists. The flow
        then shows what each holds."""
        self.apart[name] += 1
        pair.diverged = True

    def witness(self, wid):
        return Pair(self, wid)

    def table(self, policy):
        """A policy table governance issued. A witness holds none and is sent none (10.3). It is
        translated here so that a snapshot that names it names the hash of its translation."""
        self.T.policy(policy[0])
        return policy


def brief(v):
    s = v if isinstance(v, str) else repr(v)
    return s if len(s) <= 400 else "%s ... (%d characters) ... %s" % (s[:160], len(s), s[-80:])


def outcome(fn):
    try:
        return "ok", fn()
    except Reject as e:
        return "no", str(e)


VIEW = ("started", "stopped", "signed_here", "signed", "head", "checked", "centre_signature", "own_signature", "notices",
        "objections", "settled", "catch_up")
ASKED = 8                             # the sites of a registry whose objection is asked for after each step


class Pair:
    """One witness in both worlds: the model's `l5.Witness`, and a witness in the harness with
    the same key. It has the methods of the model's witness, so the model's `Publisher` asks it
    as it asks its own. Each hands the same thing to both, compares, and then answers as the
    model's witness does."""

    def __init__(self, D, wid):
        self.D, self.m = D, l5.Witness(wid)
        self.wid, self.key, self.op = wid, self.m.key, wid - 50
        self.name = "w%d" % wid
        self.born = False             # whether the harness holds this witness
        self.diverged = False         # after a listed difference: the two no longer hold the same
        self.holds = {}               # cid -> the number of the snapshot the Rust witness compares with
        D.T.know(self.key)
        D.pairs.append(self)

    reader = property(lambda self: self.m.reader)

    def named(self):
        return self.m.reader.manifest["witnesses"].get(self.wid, (None, None))[1] == self.key

    def post(self, message):
        return self.D.h.call("post", self.name, str(Env.now), message.hex())

    def above(self, cid):
        return 0 if self.D.full else self.holds.get(cid, 0)

    def view(self, cid):
        """`view`: what the Rust witness holds for a centre, as the harness prints it."""
        ok, rest = self.D.h.call("view", self.name, str(cnum(cid)))
        if not ok:
            raise Failure("%s holds nothing for centre %d: %s" % (self.name, cnum(cid), rest))
        fields = rest.split(" ")
        if len(fields) != len(VIEW):
            raise Failure("the harness prints %d fields for a centre, and this driver reads %d" % (len(fields), len(VIEW)))
        return dict(zip(VIEW, fields))

    # ---- what each holds
    def check(self):
        D, T, x = self.D, self.D.T, self.m
        if not self.born:
            return
        ok, rest = D.h.call("info", self.name)
        version, mhash, wid = rest.split(" ")
        named = self.named()
        for cid in x.reader.manifest["centres"]:
            v = self.view(cid)
            self.holds[cid] = int(v["checked"].split(":")[0]) if v["checked"] != "-" else 0
            if self.diverged:
                continue
            last = x.last.get(cid)
            point = lambda p: "-" if p == (0, Z64) else "%d:%s" % (p[0], T.shash(p[1]).hex())      # noqa: E731
            model = dict(
                started=cid in x.open and named,
                stopped=cid in x.reader.stopped,
                signed_here=cid in x.signed,
                head=point(x._head(cid)),
                checked=point((last["seq"], last["hash"]) if last else (0, Z64)),
                centre_signature=bool(last and last["sig"] is not None),
                own_signature=bool(last and "wsig" in last and named and l5.verify(
                    x.key, "MC1 witness", l5.witness_message(x.reader.manifest_bytes, last["bytes"]), last["wsig"][1])),
                notices=",".join("%s:%s:%d:%d" % (site.hex(), T.ident(p).hex(), date, since)
                                 for (c, site), (p, since, date) in sorted(x.noticed.items()) if c == cid) or "-",
                objections=sum(1 for k in x.withdrawn if k[0] == cid),
                settled=",".join("%s:%s:%d" % (site.hex(), p.hex(), date) for site, p, date in sorted(
                    (site, T.ident(p), date) for c, site, p, date in x.settled if c == cid)) or "-",
                catch_up=cid in x.word)
            mine = dict(started=v["started"] == "1", stopped=v["stopped"] == "1", signed_here=v["signed_here"] == "1", head=v["head"],
                        checked=v["checked"], centre_signature=v["centre_signature"] == "1", own_signature=v["own_signature"] == "1",
                        notices=v["notices"], objections=int(v["objections"]), settled=v["settled"], catch_up=v["catch_up"] == "1")
            D.same("%s, centre %d: what it holds" % (self.name, cnum(cid)), model, mine)
            self.served(cid, named)
        if not self.diverged:
            D.same("%s: the manifest it holds, and its number in it" % self.name,
                   (x.reader.manifest["version"], H(T.manifest(x.reader.manifest_bytes)).hex(), str(self.wid) if named else "-"),
                   (int(version), mhash, wid))

    def served(self, cid, named):
        """`GET /witness/{centre}/snapshot`, against the model's `latest`: the snapshot, or
        nothing where the model's witness refuses to serve. And `GET
        /witness/{centre}/objection/{site}` for the sites of the registry held, against the
        model's `objection`."""
        D, T, x = self.D, self.D.T, self.m
        ok, rest = D.h.call("get", self.name, "/witness/%d/snapshot" % cnum(cid))
        latest = outcome(lambda: x.latest(cid)) if cid in x.last else ("no", "nothing held")
        sites = sorted(x.last[cid]["sites"]) if cid in x.last else []
        if latest[0] == "no":
            D.same("%s serves no snapshot of centre %d" % (self.name, cnum(cid)), "404", rest if not ok else "a snapshot")
            proved = outcome(lambda: x.site(cid, sites[0])) if sites else ("no", "nothing held")
            ok, rest = D.h.call("get", self.name, "/witness/%d/site/%s" % (cnum(cid), (sites[0] if sites else bytes(16)).hex()))
            D.same("%s serves no proof under a snapshot it does not serve" % self.name, ("no", "404"), (proved[0], rest if not ok else "a proof"))
        else:
            latest, own = latest[1], b""
            for wid, sig in latest["wsigs"]:
                under, s = T.wsig(latest["bytes"], sig)
                if not (named and under == x.reader.manifest_bytes):
                    raise Failure("%s: the model serves a signature that was not made under the manifest it holds" % self.name)
                own = wire.WitnessSignature.write({"witness_id": wid, "signature": s})
            sig = latest["sig"]
            expected = (header(0x4A) + T.snapshot(latest["bytes"]) + bytes([1 if sig is not None else 0])
                        + (T.csig(latest["bytes"], sig) if sig is not None else b"") + bytes([1 if own else 0]) + own)
            if not reads(wire.decode_SnapshotMessage, expected):
                raise Failure("the reference codec refuses the SnapshotMessage this driver expects")
            D.same("%s: the snapshot of centre %d it serves" % (self.name, cnum(cid)), expected.hex(), rest if ok else "404")
        # The objections. A registry may hold tens of thousands of sites: every site it holds
        # an objection for is asked, and the first few of the others.
        holding = sorted({k[1] for k in x.withdrawn if k[0] == cid})
        for site_id in holding + [s for s in sites if s not in holding][:ASKED]:
            self.objection(cid, site_id)

    def objection(self, cid, site_id):
        """`GET /witness/{centre}/objection/{site}`, against the model's `objection`: the
        `WitnessWithdrawal` that carries the objection as the owner signed it, or nothing. The
        model's centre asks this of every witness before it publishes (`Publisher.hear`)."""
        D, T = self.D, self.D.T
        raw = self.m.objection(cid, site_id)
        if self.born and not self.diverged:
            ok, rest = D.h.call("get", self.name, "/witness/%d/objection/%s" % (cnum(cid), site_id.hex()))
            expected = "404"
            if raw is not None:
                message = header(0x53) + u16(cnum(cid)) + T.withdrawal(raw)
                if not reads(wire.decode_WitnessWithdrawal, message):
                    raise Failure("the reference codec refuses the WitnessWithdrawal this driver expects")
                expected = message.hex()
            D.same("%s: the objection it serves for site %s at centre %d" % (self.name, site_id.hex(), cnum(cid)), expected, rest if ok else "404")
        return raw

    def proofs(self, cid, site_ids):
        """`GET /witness/{centre}/site/{site}`, against the model's `site`: the same leaves at
        the same places, and each path makes the root of the snapshot served."""
        D, T, x = self.D, self.D.T, self.m
        snapshot = wire.decode_Snapshot(T.snapshot(x.last[cid]["bytes"]))
        for site_id in site_ids:
            ok, rest = D.h.call("get", self.name, "/witness/%d/site/%s" % (cnum(cid), site_id.hex()))
            if not ok:
                raise Failure("%s serves no proof: %s" % (self.name, rest))
            a = wire.decode_SiteAnswer(bytes.fromhex(rest))
            model = [(p["index"], p["reg"], p["key"], T.entry(p["value"]) if p["reg"] == SITES else p["value"]) for p in x.site(cid, site_id)]
            mine = [(p["index"], p["Leaf"]["registry"], p["Leaf"]["key"], p["Leaf"]["value"]) for p in a["Proof"]["leaves"]]
            D.same("%s: the proof for %s" % (self.name, site_id.hex()), (cnum(cid), x.last[cid]["seq"], 0, model),
                   (a["centre_id"], a["seq"], a["present"], mine))
            for p in a["Proof"]["leaves"]:
                root = wire.root_from_leaf(p["Leaf"], p["index"], snapshot["n"], [s["sibling"] for s in p["siblings"]])
                D.same("%s: the path makes the root" % self.name, snapshot["root"].hex(), root.hex())

    def mine(self, cid):
        """What the Rust witness holds for a centre: the number of the snapshot it compares
        with, the number of its head, the time since which it counts each site's
        announcement, how many objections, and whether it has stopped."""
        v = self.view(cid)
        seq = lambda p: 0 if p == "-" else int(p.split(":")[0])                             # noqa: E731
        since = {} if v["notices"] == "-" else {bytes.fromhex(n.split(":")[0]): int(n.split(":")[3]) for n in v["notices"].split(",")}
        return SimpleNamespace(checked=seq(v["checked"]), head=seq(v["head"]), since=since, objections=int(v["objections"]),
                               stopped=v["stopped"] == "1", settled=0 if v["settled"] == "-" else len(v["settled"].split(",")))

    def after(self, model):
        self.check()
        if model[0] == "no":
            raise Reject(model[1])
        return model[1]

    def stored(self, ok, rest):
        """10.5: a refusal changes nothing. One does, and stores it: the second of two
        snapshots that cannot both be a centre's history."""
        if ok:
            return
        name, stored = refusal(rest)
        self.D.same("%s: whether the refusal %s stored a state" % (self.name, name), "1" if name == "TwoHistories" else "0", stored)

    def malformed(self, decoder, message, ok, rest):
        """The reference codec and the Rust witness's decoder refuse the same messages."""
        self.D.same("%s: whether the message breaks a rule of section 12" % self.name, not reads(decoder, message),
                    not ok and refusal(rest)[0] == "Malformed")

    # ---- the methods of l5.Witness
    def start(self, pinned, parent=None):
        D, T = self.D, self.D.T
        args = [T.manifest(pinned).hex()] + ([T.manifest(parent).hex()] if parent is not None else [])
        model = outcome(lambda: self.m.start(pinned, parent))
        ok, rest = D.h.call("new", self.name, self.key.hex(), *args)
        if D.decide(self, "start", model, ok, rest) is True:
            D.same("%s: its public key" % self.name, pk(self.key).hex(), rest)
        self.born = ok
        return self.after(model)

    def take_manifest(self, body, sigs):
        D, T, old = self.D, self.D.T, self.m.reader.manifest
        message = T.manifest_message(body, sigs)
        model = outcome(lambda: self.m.take_manifest(body, sigs))
        ok, rest = self.post(message)
        self.malformed(wire.decode_ManifestMessage, message, ok, rest)
        self.stored(ok, rest)
        if D.decide(self, "a manifest", model, ok, rest) is True:
            D.same("%s: a manifest is answered with nothing" % self.name, "-", rest)
            version = l5.parse_manifest(body)["version"]
            for cid in old["centres"]:
                got, seal = D.h.call("get", self.name, "/witness/%d/seal/%d" % (cnum(cid), version))
                if cid not in model[1]:
                    D.same("%s seals nothing for centre %d" % (self.name, cnum(cid)), "404", seal if not got else "a seal")
                    continue
                k = l5.parse_seal_more(model[1][cid][4])
                D.same("%s: the model's seal says where it stopped and what it checked, and no more" % self.name, ([], []), (k["notices"], k["withdrawals"]))
                expected = T.seal(cid, model[1][cid])
                if not reads(wire.decode_WitnessSeal, expected):
                    raise Failure("the reference codec refuses the seal this driver expects")
                D.same("%s: its seal for centre %d, addressed to manifest %d" % (self.name, cnum(cid), version),
                       expected.hex(), seal if got else "404")
        return self.after(model)

    def begin(self, cid, seals, snapshots=()):
        D, T = self.D, self.D.T
        D.sync()
        message = T.start(cid, seals, list(snapshots), self.m.before)
        was_open, at_once = cid in self.m.open, self.m.reader is not None and cid in self.m._open_at_once()
        model = outcome(lambda: self.m.begin(cid, seals, snapshots))
        ok, rest = self.post(message)
        self.malformed(wire.decode_WitnessStart, message, ok, rest)
        self.stored(ok, rest)
        if model[0] == "ok" and was_open and (cid in self.m.signed or not self.named()):
            # The model returns without a word for a centre it has signed for under its
            # manifest. The Rust witness refuses. Neither changes anything.
            D.same("%s: a start of a centre already started changes nothing" % self.name, True,
                   not ok and refusal(rest)[0] in ("AlreadyStarted", "NotAWitness"))
        elif at_once and self.named():
            # A centre that was started at once: the manifest held is the first, or the manifest
            # before did not name the centre, and no roster stopped anywhere. The Rust witness
            # says so. The model looks for the manifest before, or for the seals of a roster
            # that never signed for the centre. Neither changes anything: what each holds is
            # compared below, as after every step.
            D.same("%s: a start of a centre that was started at once changes nothing" % self.name,
                   "AlreadyStarted", "takes" if ok else refusal(rest)[0])
        elif D.decide(self, "a start of centre %d" % cnum(cid), model, ok, rest) is True:
            D.same("%s: a start is answered with nothing" % self.name, "-", rest)
        return self.after(model)

    def allow(self, cid):
        """The operator's word that the witness may catch up for a centre, once: to both. The
        model keeps a word for any centre. The Rust witness takes one for a centre its
        manifest names, and for no other."""
        ok, rest = self.D.h.call("allow", self.name, str(cnum(cid)))
        known = self.m.reader is not None and cid in self.m.reader.manifest["centres"]
        self.D.same("%s: its operator's word is taken for a centre its manifest names, and for no other" % self.name,
                    (known, "" if known else "NoSuchCentre"), (ok, rest))
        self.m.allow_catch_up(cid)

    def catch_up(self, cid, snap, chain=(), word=True):
        """word: the operator of each witness says it may, before the catch-up comes."""
        D, T = self.D, self.D.T
        D.sync()
        if word:
            self.allow(cid)
        message = T.request(2, snap, chain, self.above(cid), self.m.reader.manifest_bytes)
        model = outcome(lambda: self.m.catch_up(cid, snap, chain))
        ok, rest = self.post(message)
        self.malformed(wire.decode_WitnessRequest, message, ok, rest)
        self.stored(ok, rest)
        if D.decide(self, "a catch-up to snapshot %d" % l5.parse_snapshot(snap["bytes"])["seq"], model, ok, rest) is True:
            D.same("%s: a catch-up is answered with nothing" % self.name, "-", rest)
        return self.after(model)

    def countersign(self, body, sig, leaves, chain=()):
        D, T = self.D, self.D.T
        D.sync()
        s = l5.parse_snapshot(body)
        held = self.m.reader.manifest_bytes
        message = T.request(1, dict(bytes=body, sig=sig, leaves=leaves), chain, self.above(s["cid"]), held)
        model = outcome(lambda: self.m.countersign(body, sig, leaves, chain))
        ok, rest = self.post(message)
        self.malformed(wire.decode_WitnessRequest, message, ok, rest)
        self.stored(ok, rest)
        if D.decide(self, "snapshot %d of centre %d" % (s["seq"], cnum(s["cid"])), model, ok, rest) is True:
            wid, made = model[1]
            D.same("%s: the model signed under the manifest it holds" % self.name, True,
                   l5.verify(self.key, "MC1 witness", l5.witness_message(held, body), made))
            expected = wire.encode_WitnessSignature(
                {"witness_id": wid, "signature": sign(self.key, wire.signed_WitnessSignature(T.manifest(held), T.snapshot(body)))})
            D.same("%s: its signature on snapshot %d" % (self.name, s["seq"]), expected.hex(), rest)
        return self.after(model)

    def hear_withdrawal(self, cid, w):
        D, T = self.D, self.D.T
        message = header(0x53) + u16(cnum(cid)) + T.withdrawal(w)
        model = outcome(lambda: self.m.hear_withdrawal(cid, w))
        ok, rest = self.post(message)
        self.malformed(wire.decode_WitnessWithdrawal, message, ok, rest)
        self.stored(ok, rest)
        if D.decide(self, "an objection", model, ok, rest) is True:
            D.same("%s: an objection is answered with nothing" % self.name, "-", rest)
        return self.after(model)

    # ---- what only the Rust witness is handed
    def alone(self, what, message):
        """A message for the Rust witness only, after a listed difference: the model's witness
        took it already. The Rust witness must take it now."""
        ok, rest = self.post(message)
        self.D.same("%s takes %s" % (self.name, what), "ok -", "ok %s" % rest if ok else "err %s" % rest)

    def catch_up_alone(self, cid, snap, chain=()):
        """The catch-up the model's witness took and the Rust witness refused, handed to the
        Rust witness again. It has its operator's word still: a catch-up that is refused
        spends none."""
        self.D.sync()
        self.alone("the catch-up", self.D.T.request(2, snap, chain, self.above(cid), self.m.reader.manifest_bytes))

    def refuses(self, what, message, why):
        """A message that only a witness on the wire can be sent. It is refused, and nothing is
        stored."""
        ok, rest = self.post(message)
        self.D.same("%s refuses %s" % (self.name, what), "err %s 0" % why, "ok %s" % rest if ok else "err %s" % rest)
        self.check()

    def restart(self):
        """The witness is read back from its stored bytes, and holds what it held."""
        ok, rest = self.D.h.call("restart", self.name)
        self.D.same("%s restarts" % self.name, True, ok)
        self.check()

    def rejoin(self):
        """After a listed difference, the two hold the same again. Says so, and checks it."""
        self.diverged = False
        self.check()


# ------------------------------------------------------------------ worlds, as model/test_l5.py builds them
def roster(wits):
    return [(x.wid, x.op, x.key) for x in wits]


def world(D, n=1, n_wit=4, quorum=3, seed=b"witness", heedless=True):
    """Governance, `n` centres with different operators, witnesses with operators of their own,
    a first manifest and a first policy table: `world5` of model/test_l5.py. heedless: the
    centres make a change of identity key at its date, whoever has signed. The flows of the
    last call build centres that wait."""
    mc.reset(seed)
    l5.RULES5.update(l5.AGREED5)
    D.new_world()
    gov = l5.Governance()
    centres = [mc.Centre(i + 1) for i in range(n)]
    pubs = [l5.Publisher(c, operator=i + 1) for i, c in enumerate(centres)]
    for p in pubs:
        p.heedless = heedless
    D.pubs.extend(pubs)
    wits = [D.witness(100 + i) for i in range(n_wit)]
    manifest = gov.issue_manifest(roster(wits), [(p.cid, p.operator, ACTIVE, p.key) for p in pubs], quorum)
    policy = D.table(gov.issue_policy())
    for x in wits:
        x.start(manifest[0])
    for p in pubs:
        p.learn(manifest, policy)
    return SimpleNamespace(D=D, gov=gov, centres=centres, pubs=pubs, wits=wits, manifest=manifest, policy=policy, quorum=quorum, seals={})


def publish(w, step=3600, wits=None):
    Env.now += step
    return [p.publish(w.wits if wits is None else wits) for p in w.pubs]


def signed_by(snap):
    """The witnesses whose signatures the model's centre holds for a snapshot, under any manifest."""
    return sorted({wid for wid, _ in snap["wsigs"]})


def args(s):
    return s["bytes"], s["sig"], s["leaves"]


def next_manifest(w, wits=None, quorum=None, centres=None, hear=None, begin=True, resign=True, orphans=()):
    """Governance issues the next manifest and a policy table under it. The witnesses in `hear`
    take it (all of the old roster and the new, unless given) and seal. Then each starts each
    centre from the seals, and signs the newest snapshot again under the new manifest:
    `next_manifest` of model/test_l5.py. `orphans` are new witnesses that are not given the
    manifest before."""
    D, old, wits = w.D, w.manifest, w.wits if wits is None else wits
    Env.now += 10
    m = w.gov.issue_manifest(roster(wits), centres or [(p.cid, p.operator, ACTIVE, p.key) for p in w.pubs],
                             w.quorum if quorum is None else quorum)
    hear = list(dict.fromkeys(w.wits + wits if hear is None else hear))
    seals = {}
    for x in hear:
        if x.reader is None:
            x.start(m[0], parent=None if x in orphans else old[0])
        else:
            for cid, seal in x.take_manifest(*m).items():
                seals.setdefault(cid, []).append(seal)
    Env.now += 10
    w.manifest, w.wits, w.seals, w.policy, w.heard = m, wits, seals, D.table(w.gov.issue_policy()), hear
    for p in w.pubs:
        p.learn(m, w.policy)
    if begin:
        begin_all(w)
        for p in w.pubs:
            for snap in p.snapshots[-1:] if resign else []:
                p.countersigned(snap, hear)
    return m


def begin_all(w, only=None):
    """Each witness that heard of the manifest is handed the seals for each centre. One that
    cannot start goes on without, as in the model's own `next_manifest`: what each of the two
    witnesses said of the start has been compared by then."""
    for x in w.heard if only is None else only:
        for p in w.pubs:
            try:
                if x.named():
                    x.begin(p.cid, w.seals.get(p.cid, []), p.snapshots)
                else:
                    with w.D.differs("begin-unnamed"):
                        x.begin(p.cid, w.seals.get(p.cid, []), p.snapshots)
            except Reject:
                pass


def seal_of(x, manifest, cid, head, checked=None, notices=(), withdrawals=()):
    """A seal by witness `x`, addressed to `manifest`, made by whoever holds its key."""
    more = b"" if checked is None else l5.seal_more(checked, list(notices), list(withdrawals))
    return (x.wid, head[0], head[1], l5.sign(x.key, "MC1 seal", l5.Witness._sealed(manifest, cid, *head, more)), more)


class Owner:
    """The holder of an identity key for a name. Its record is what the model's centre takes."""

    def __init__(self, D, name=b"example.com"):
        self.name, self.site_id, self.identity = name, l5.site_id_of(name), rand(32)
        D.T.identity(self.identity)

    def record(self, version=1):
        body = l5.record_bytes(self.site_id, version, Env.now, self.name, self.identity, 0, 0, 1, 0, 0, 1, 1, 0, [])
        return body, l5.sign(self.identity, "MC1 site record", body)

    def validates(self):
        """Stands for the centre's own look at the name (10.7)."""
        return lambda name, ih: HTTPS if (name, ih) == (self.name, l5.identity_hash(self.identity)) else None

    def register(self, w):
        for p in w.pubs:
            p.register(*self.record(), [], self.validates())

    def announce(self, p):
        """Asks the centre to make this key the replacement of the one it holds for the name."""
        p.replace_identity(*self.record(), self.validates())

    def objects(self, pending, pending_from, site_id=None):
        return l5.withdrawal_bytes(self.identity, site_id or self.site_id, l5.identity_hash(pending.identity), pending_from)


def ih(owner):
    return l5.identity_hash(owner.identity)


def edited(v, **fields):
    e = l5.parse_entry(v)
    e.update(fields)
    return l5.entry_bytes(e["status"], e["version"], e["record_hash"], e["identity_hash"], e["validated"], e["method"],
                          e["g"], e["e_eff"], e["component"], e["pending"], e["pending_from"])


def forge(p, base=None, edit=None, seq=None, time=None, prev=None, mv=None, mh=None, pv=None, ph=None, key=None, leaves=None):
    """A snapshot the centre's key signs and its `Publisher` did not make: the next after `base`,
    its newest by default, with the same registry unless `edit` changes the entries."""
    base = base or p.snapshots[-1]
    b = l5.parse_snapshot(base["bytes"])
    if leaves is None:
        entries = {(r, k): v for r, k, v in base["leaves"][1:-1]}
        if edit:
            edit(entries)
        leaves = l5.leaves_of(entries)
    root = l5.tree_root([l5.leaf_hash(*x) for x in leaves])
    pick = lambda v, default: default if v is None else v                               # noqa: E731
    body = l5.snapshot_bytes(p.cid, pick(seq, b["seq"] + 1), pick(time, Env.now), pick(prev, H(base["bytes"])), root, len(leaves),
                             pick(mv, b["manifest_version"]), pick(mh, b["manifest_hash"]),
                             pick(pv, b["policy_version"]), pick(ph, b["policy_hash"]))
    return dict(bytes=body, sig=l5.sign(key or p.key, "MC1 snapshot", body), leaves=leaves, wsigs=[])


def sibling(p, snap, dt=1):
    """A second snapshot under the number of `snap`, signed by the same centre: `sibling` of
    model/test_l5.py."""
    s = l5.parse_snapshot(snap["bytes"])
    body = l5.snapshot_bytes(p.cid, s["seq"], s["time"] + dt, s["prev"], s["root"], s["n"], s["manifest_version"],
                             s["manifest_hash"], s["policy_version"], s["policy_hash"])
    return dict(bytes=body, sig=l5.sign(p.key, "MC1 snapshot", body), wsigs=[], leaves=snap["leaves"])


def shows(snap, site_id):
    """What a snapshot shows for a site: its identity hash, and the key and date announced."""
    e = l5.parse_entry({k: v for r, k, v in snap["leaves"] if r == SITES}[site_id])
    return e["identity_hash"], e["pending"], e["pending_from"]


def head_of(snap):
    return l5.parse_snapshot(snap["bytes"])["seq"], H(snap["bytes"])


def new_roster(w, n=4, first=104, hear=None):
    """`new_roster` of model/test_l5.py: new witnesses, and the manifest that names them. The
    witnesses of `hear` seal (all of the old roster unless given), and nobody starts yet.
    Returns the old witnesses and the new."""
    old, new = list(w.wits), [w.D.witness(first + i) for i in range(n)]
    next_manifest(w, new, hear=None if hear is None else list(hear) + new, begin=False, resign=False)
    return old, new


def objected(D, holders, heedless=True):
    """`objected` of model/test_l5.py: an announcement, shown in a snapshot every witness
    signed, and the owner's objection heard by the first `holders` of the witnesses."""
    w = world(D, heedless=heedless)
    a, b = Owner(D), Owner(D)
    a.register(w)
    p = w.pubs[0]
    publish(w)
    b.announce(p)
    s = publish(w)[0]
    due = p.sites[a.site_id]["pending"]["start"]
    heard = a.objects(b, due)
    for x in w.wits[:holders]:
        x.hear_withdrawal(p.cid, heard)
    return SimpleNamespace(w=w, p=p, a=a, b=b, s=s, due=due, heard=heard, mine=ih(a), them=ih(b), site=a.site_id,
                           key=(p.cid, a.site_id, ih(b), due))


def kept_leaves(p, quorum=3):
    """A centre's snapshots as 10.5 has it keep them: every one, and the leaves of the last
    seven days and of the newest that a quorum signed. `kept_leaves` of model/test_l5.py, but
    that a snapshot whose leaves are gone is shown without leaves, as 12.11 sends it."""
    newest = [x for x in p.snapshots if len(signed_by(x)) >= quorum][-1]
    return [x if l5.parse_snapshot(x["bytes"])["time"] >= Env.now - 7 * DAY or x is newest else dict(x, leaves=None)
            for x in p.snapshots]


@contextlib.contextmanager
def clock(now):
    """The witnesses' clock reads `now` for the steps inside."""
    was, Env.now = Env.now, now
    try:
        yield
    finally:
        Env.now = was


def refused(fn):
    """The model's reason for refusing. The step is expected to be refused, by both."""
    try:
        fn()
    except Reject as e:
        return str(e)
    raise Failure("a step that was to be refused was taken")


def said(fn):
    """The model's reason for refusing a step, or None if both took it."""
    try:
        fn()
    except Reject as e:
        return str(e)
    return None


def expect(what, got, want):
    if got != want:
        raise Failure("%s: the flow expected %r and the model gave %r" % (what, want, got))


ALL = [100, 101, 102, 103]
NEW = [104, 105, 106, 107]
FEW = "too few of the roster before have sealed this centre"
GONE = "the leaves are not sorted, or do not make the root"
PROOF = "this centre signed two snapshots under one number"
UNSHOWN = "the registry this witness holds does not show that announcement"
UNSIGNED = "this witness has signed nothing for that centre under the manifest it holds"
NOT_SERVED = "this witness has not seen the announcement for a waiting period"
WITHDRAWN = "the owner withdrew this announcement"
CALLED = "that announcement has had its last call"
OFF = "does not follow the last snapshot signed"
UNSAID = "the operator of this witness has not said it may catch up"
ONE_HISTORY = "the sealed heads are not one history"
NO_BASE = "a snapshot the roster before stands behind is needed to start"


# ------------------------------------------------------------------ the flows
FLOWS = []


def flow(fn):
    FLOWS.append(fn)
    return fn


# ---- 10.5: what a witness signs and what it refuses
@flow
def ordinary_rounds(D):
    """Two centres, four witnesses, three rounds. Every witness signs every snapshot. Asked again,
    each gives the same signature. A witness restarted from its stored bytes goes on."""
    w = world(D, n=2)
    a = Owner(D)
    a.register(w)
    for _ in range(3):
        for snap in publish(w):
            expect("who signed", signed_by(snap), ALL)
    p = w.pubs[0]
    s = p.snapshots[-1]
    for x in w.wits:
        expect("asked again, the same signature", x.countersign(*args(s)) in s["wsigs"], True)
    # a second site comes, and a key that is absent is proved absent
    b = Owner(D, b"example.org")
    b.register(w)
    w.wits[0].restart()
    for snap in publish(w):
        expect("who signed", signed_by(snap), ALL)
    for x in w.wits[:2]:
        for q in w.pubs:
            x.proofs(q.cid, [a.site_id, b.site_id, l5.site_id_of(b"example.net"), bytes(16), b"\xff" * 16])
    # rule 3: a snapshot the centre's key did not sign
    Env.now += 3600
    s = p.publish()
    expect("another key's signature", refused(lambda: w.wits[0].countersign(s["bytes"], rand(32), s["leaves"])), "signature")
    k = rand(32)
    D.T.know(k)                                                # so that on the wire, too, it is a good signature by another key
    expect("another key's signature", refused(lambda: w.wits[0].countersign(*args(forge(p, base=p.snapshots[-2], key=k)))), "signature")
    p.countersigned(s, w.wits)
    expect("who signed", signed_by(s), ALL)
    # rule 1: a centre the manifest does not name. Nor does a witness catch up for one.
    stranger = l5.Publisher(mc.Centre(9), operator=9)
    D.pubs.append(stranger)
    stranger.learn(w.manifest, w.policy)
    Env.now += 3600
    s = stranger.publish()
    expect("a stranger", refused(lambda: w.wits[0].countersign(*args(s))), "not a centre of the manifest")
    s["wsigs"] = [x.m._signed(s["bytes"]) for x in w.wits[1:]]
    expect("a stranger, to catch up to", refused(lambda: w.wits[0].catch_up(stranger.cid, s, stranger.snapshots)), "not a centre of the manifest")


@flow
def a_missed_snapshot(D):
    """A witness misses two snapshots. It signs the next once it is shown what lies between, with
    the leaves, and checks every step (rule 6). The cases of `test_witness_rules`."""
    w = world(D)
    Owner(D).register(w)
    p, wit = w.pubs[0], w.wits[0]
    s1 = publish(w)[0]
    s2 = publish(w, wits=w.wits[1:])[0]
    s3 = publish(w, wits=w.wits[1:])[0]
    expect("no chain", refused(lambda: wit.countersign(*args(s3))), OFF)
    expect("the wrong chain", refused(lambda: wit.countersign(*args(s3), [s1["bytes"]])), OFF)
    expect("an hour old", refused(lambda: wit.countersign(*args(s2))), "time")
    expect("without leaves", refused(lambda: wit.countersign(*args(s3), [s2["bytes"]])),
           "the snapshots in between are needed, with their leaves")
    expect("leaves that do not make the root", refused(lambda: wit.countersign(*args(s3), [dict(s2, leaves=s2["leaves"][:1] + s2["leaves"][2:])])), GONE)
    expect("a list of leaves without its last", refused(lambda: wit.countersign(*args(s3), [dict(s2, leaves=s2["leaves"][:-1])])), GONE)
    D.full = True                                # the whole chain, with snapshots it did not miss: they are ignored
    wit.countersign(*args(s3), [s1, s2])
    D.full = False
    # what it has signed past, it does not sign: by the clock of the day it was made
    with clock(l5.parse_snapshot(s2["bytes"])["time"]):
        expect("older than the last", refused(lambda: wit.countersign(*args(s2))), OFF)
    h3, t3 = H(s3["bytes"]), l5.parse_snapshot(s3["bytes"])["time"]
    mk = lambda seq, time, prev, **kw: forge(p, seq=seq, time=time, prev=prev, **kw)                # noqa: E731
    # a later number with nothing to join it to the last
    expect("a number skipped", refused(lambda: wit.countersign(*args(mk(5, Env.now + 1, h3)))), OFF)
    # a snapshot it missed is held to the order of time as well (rule 7)
    back = mk(4, t3, h3)
    expect("a missed snapshot not dated later", refused(lambda: wit.countersign(*args(mk(5, Env.now + 1, H(back["bytes"]))), [back])), "time")
    ahead = mk(4, Env.now + 301, h3)
    expect("a missed snapshot dated ahead", refused(lambda: wit.countersign(*args(mk(5, Env.now + 1, H(ahead["bytes"]))), [ahead])), "time")
    # a history that does not reach the last snapshot it signed
    five = mk(5, Env.now + 1, Z64)
    expect("a history of its own", refused(lambda: w.wits[1].countersign(*args(mk(6, Env.now + 2, H(five["bytes"]))), [five])), OFF)
    expect("not later than the last", refused(lambda: wit.countersign(*args(mk(4, t3, h3)))), "time")
    expect("from the future", refused(lambda: wit.countersign(*args(mk(4, Env.now + 301, h3)))), "time")
    # rule 8, and rule 2
    expect("the table went back", refused(lambda: wit.countersign(*args(mk(4, Env.now + 1, h3, pv=0)))), "the manifest or the policy table went back")
    expect("the manifest went back", refused(lambda: wit.countersign(*args(mk(4, Env.now + 1, h3, mv=0)))), "the manifest or the policy table went back")
    expect("a newer manifest", refused(lambda: wit.countersign(*args(mk(4, Env.now + 1, h3, mv=2)))), "a newer manifest is needed first")
    expect("another manifest", refused(lambda: wit.countersign(*args(mk(4, Env.now + 1, h3, mh=H(b"another"))))), "the snapshot names another manifest")
    # rule 7: another centre's snapshot among those it missed
    other = l5.Publisher(mc.Centre(2), operator=2)
    stray = forge(p, key=p.key)
    stray_body = l5.snapshot_bytes(other.cid, *[l5.parse_snapshot(stray["bytes"])[k] for k in (
        "seq", "time", "prev", "root", "n", "manifest_version", "manifest_hash", "policy_version", "policy_hash")])
    stray = dict(bytes=stray_body, sig=l5.sign(p.key, "MC1 snapshot", stray_body), leaves=stray["leaves"])
    expect("another centre's snapshot in between", refused(lambda: wit.countersign(*args(mk(5, Env.now + 1, H(stray_body))), [stray])),
           "another centre's snapshot")
    # the honest next one, and all four sign it: the three, and the one that was away
    expect("who signed", signed_by(publish(w)[0]), ALL)


@flow
def a_snapshot_dated_back_or_ahead(D):
    """Rule 5: a witness signs what is dated within 300 seconds of its own clock, either way."""
    w = world(D)
    Owner(D).register(w)
    p = w.pubs[0]
    publish(w)
    Env.now += 3600
    s = p.publish()
    made = Env.now
    Env.now = made + 301
    p.countersigned(s, w.wits)
    expect("301 seconds old", signed_by(s), [])
    expect("301 seconds old", refused(lambda: w.wits[0].countersign(*args(s))), "time")
    Env.now = made + 300
    p.countersigned(s, w.wits[:2])
    expect("300 seconds old", signed_by(s), [100, 101])
    Env.now = made - 300                                       # a witness whose clock is behind
    p.countersigned(s, w.wits[2:])
    expect("300 seconds ahead", signed_by(s), ALL)
    Env.now = made + 3600
    s = p.publish()
    Env.now -= 301
    expect("301 seconds ahead", refused(lambda: w.wits[0].countersign(*args(s))), "time")
    Env.now += 1
    p.countersigned(s, w.wits)
    expect("300 seconds ahead", signed_by(s), ALL)
    Env.now += 300
    # a centre dates a snapshot a week back, to have served a notice it did not serve
    old = forge(p, time=Env.now - WAIT)
    expect("a week old", refused(lambda: w.wits[0].countersign(*args(old))), "time")
    expect("who signed", signed_by(publish(w)[0]), ALL)


@flow
def a_witness_holds_no_policy_table(D):
    """10.3: "A witness holds no policy table and signs whatever table a snapshot names". Rule 8:
    "The numbers are compared, and nothing else of either." A `PolicyMessage` is a type a
    witness does not serve (section 7.2 of the profile)."""
    w = world(D)
    p = w.pubs[0]
    publish(w)
    w.wits[0].refuses("a policy table", D.T.policy_message(*w.policy), "Type")
    # the centre names a table that no witness was sent
    Env.now += 60
    w.policy = D.table(w.gov.issue_policy())
    p.learn(w.manifest, w.policy)
    expect("a newer table", signed_by(publish(w)[0]), ALL)
    Env.now += 3600
    # the same number with another hash, a number governance never issued, and a lower number
    w.wits[0].countersign(*args(forge(p, ph=H(b"another table"))))
    w.wits[1].countersign(*args(forge(p, pv=9, ph=H(b"a table nobody issued"))))
    expect("the table went back", refused(lambda: w.wits[2].countersign(*args(forge(p, pv=1)))), "the manifest or the policy table went back")
    # one number of a manifest with two hashes is rule 2
    expect("another manifest", refused(lambda: w.wits[2].countersign(*args(forge(p, mh=H(b"another manifest"))))), "the snapshot names another manifest")


@flow
def asked_again_after_300_seconds(D):
    w = world(D)
    first = publish(w)[0]
    Owner(D).register(w)
    s = publish(w)[0]
    Env.now += 300
    for x in w.wits:
        expect("asked again, the same signature", x.countersign(*args(s)) in s["wsigs"], True)
    # 10.5: "The witness reads its own copy of the registry, and not the leaves sent with the request."
    for x in w.wits:
        expect("asked again with another registry's leaves, the same signature", x.countersign(s["bytes"], s["sig"], first["leaves"]) in s["wsigs"], True)
    # 10.5, signing again: "it may be days old"
    Env.now += 3 * DAY
    for x in w.wits:
        expect("asked again, the same signature", x.countersign(*args(s)) in s["wsigs"], True)
    w.wits[0].restart()
    expect("who signed", signed_by(publish(w)[0]), ALL)


@flow
def a_witness_shown_two_histories(D):
    """`forked` and `test_a_witness_that_is_shown_two_histories`. A centre signs two snapshots
    under one number, shows the first to witnesses 0, 1 and 2 and the second to 1, 2 and 3, and
    goes on from the first. A witness shown both stops for that centre: it signs nothing more,
    under this manifest or the next, and no catch-up starts it again. It goes on serving what
    it signed, hearing the owner and sealing where it stopped (10.5)."""
    w = world(D)
    a, b = Owner(D), Owner(D)
    a.register(w)
    p = w.pubs[0]
    publish(w)
    b.announce(p)
    expect("who signed", signed_by(publish(w)[0]), ALL)
    Env.now += 3600
    first = p.publish(w.wits[:3])
    second = sibling(p, first)
    p.countersigned(second, w.wits[1:])
    expect("who signed each", (signed_by(first), signed_by(second)), ([100, 101, 102], [103]))
    later = []
    for _ in range(2):
        Env.now += 3600
        later.append(signed_by(p.publish(w.wits)))
    # The fourth signed the second, and was then shown a snapshot numbered one above it on another parent.
    expect("who signed the two that follow", later, [[100], [100]])
    expect("which have stopped", [p.cid in x.reader.stopped for x in w.wits], [False, True, True, True])
    expect("the two the fourth keeps", [l5.parse_snapshot(y["bytes"])["seq"] for y in w.wits[3].reader.stopped[p.cid]], [3, 4])
    nxt = p.snapshots[-1]
    for x in w.wits[1:3]:
        expect("asked to sign", refused(lambda: x.countersign(*args(nxt), p.snapshots)), PROOF)
        expect("offered a catch-up without its operator's word", refused(lambda: x.catch_up(p.cid, dict(nxt), p.snapshots, word=False)), PROOF)
        expect("offered a catch-up", refused(lambda: x.catch_up(p.cid, dict(nxt), p.snapshots)), PROOF)
        expect("what it serves", (x.m.latest(p.cid)["bytes"], x.m.latest(p.cid)["wsigs"][0][0]), (first["bytes"], x.wid))
    # it hears the owner still
    w.wits[1].hear_withdrawal(p.cid, a.objects(b, p.sites[a.site_id]["pending"]["start"]))
    w.wits[1].restart()
    # a second snapshot the centre did not sign stops nobody
    forged = sibling(p, nxt)
    expect("a twin under another key", refused(lambda: w.wits[0].countersign(forged["bytes"], rand(32), forged["leaves"])), "signature")
    expect("not stopped", (p.cid in w.wits[0].reader.stopped, w.wits[0].mine(p.cid).stopped), (False, False))
    # 10.3: a second that names a newer manifest than the witness holds is refused for that, and
    # stops nobody.
    s = l5.parse_snapshot(nxt["bytes"])
    newer = forge(p, base=p.snapshots[-2], time=s["time"] + 1, mv=s["manifest_version"] + 1, mh=H(b"a manifest nobody holds"), leaves=nxt["leaves"])
    expect("a twin that names a newer manifest", refused(lambda: w.wits[0].countersign(*args(newer))), "a newer manifest is needed first")
    expect("not stopped", (p.cid in w.wits[0].reader.stopped, w.wits[0].mine(p.cid).stopped), (False, False))
    # each seals where it stopped, and stays stopped under the next manifest. The fourth has a
    # head of its own that no quorum lies under, and starts nothing.
    next_manifest(w, resign=False)
    by = {s[0]: s for s in w.seals[p.cid]}
    expect("where each stopped", [by[x.wid][1:3] for x in w.wits], [head_of(nxt), head_of(first), head_of(first), head_of(second)])
    expect("which have started", [p.cid in x.m.open for x in w.wits], [True, True, True, False])
    expect("which have stopped", [(p.cid in x.reader.stopped, x.mine(p.cid).stopped) for x in w.wits], [(False, False)] + [(True, True)] * 3)
    s = publish(w)[0]
    expect("who signed", signed_by(s), [100])
    expect("stopped under the next manifest too", refused(lambda: w.wits[1].countersign(*args(s), p.snapshots)), PROOF)
    expect("the fourth has not started", refused(lambda: w.wits[3].countersign(*args(s), p.snapshots)), "the roster before has not sealed this centre")
    # Nor does a second snapshot under the number of one a witness holds on the word of the
    # roster before stop it: it has checked no signature of the centre's on that one, and has
    # one snapshot to show, not two. It refuses the second as off its history.
    w = world(D)
    Owner(D).register(w)
    p = w.pubs[0]
    publish(w)
    old, new = new_roster(w)
    x = new[0]
    x.begin(p.cid, w.seals[p.cid], p.snapshots)
    expect("taken on their word", (x.m.last[p.cid]["sig"], x.m.last[p.cid]["hash"]), (None, H(p.snapshots[-1]["bytes"])))
    twin = sibling(p, p.snapshots[-1])
    expect("its twin", refused(lambda: x.countersign(*args(twin))), OFF)
    expect("not stopped", (p.cid in x.reader.stopped, x.mine(p.cid).stopped), (False, False))
    expect("who signed", signed_by(publish(w, wits=new[:1])[0]), [104])
    # 10.3 and 10.5: the second is asked for the centre's signature before it is asked what hash
    # it gives the manifest. A centre is not let off for naming a manifest nobody holds: a twin
    # of the snapshot held, and a child of it on another parent.
    w = world(D)
    Owner(D).register(w)
    p = w.pubs[0]
    publish(w)
    last = publish(w)[0]
    s = l5.parse_snapshot(last["bytes"])
    x, y, z = w.wits[:3]
    twin = forge(p, base=p.snapshots[-2], time=s["time"] + 1, mh=H(b"a manifest nobody holds"), leaves=last["leaves"])
    expect("a twin that names the manifest held by another hash", refused(lambda: x.countersign(*args(twin))), PROOF)
    expect("stopped", (p.cid in x.reader.stopped, x.mine(p.cid).stopped), (True, True))
    Env.now += 60
    child = forge(p, prev=H(b"another parent"), mh=H(b"a manifest nobody holds"))
    expect("a child on another parent that does the same", refused(lambda: y.countersign(*args(child))), PROOF)
    expect("stopped", (p.cid in y.reader.stopped, y.mine(p.cid).stopped), (True, True))
    # one that is no second history is asked rule 2 whole
    expect("a child that names the manifest held by another hash", refused(lambda: z.countersign(*args(forge(p, mh=H(b"a manifest nobody holds"))))), "the snapshot names another manifest")
    expect("not stopped", (p.cid in z.reader.stopped, z.mine(p.cid).stopped), (False, False))
    expect("who signed", signed_by(publish(w)[0]), [102, 103])


# ---- 10.5: catching up
@flow
def catching_up(D):
    """A witness that was away takes a snapshot a quorum of its roster signed as the last of its
    history, and signs the next (10.5, catching up)."""
    w = world(D)
    Owner(D).register(w)
    p, wit = w.pubs[0], w.wits[0]
    publish(w)
    publish(w, wits=w.wits[1:])
    s3 = publish(w, wits=w.wits[1:])[0]
    held = p.snapshots[0]
    expect("too few signatures", refused(lambda: wit.catch_up(p.cid, dict(s3, wsigs=s3["wsigs"][:2]), p.snapshots)), "too few witnesses")
    k = rand(32)
    D.T.know(k)
    expect("a signature by another key", refused(lambda: wit.catch_up(
        p.cid, dict(s3, wsigs=s3["wsigs"][:2] + [(103, l5.sign(k, "MC1 witness", l5.witness_message(w.manifest[0], s3["bytes"])))]),
        p.snapshots)), "too few witnesses")
    expect("the snapshot it holds", refused(lambda: wit.catch_up(p.cid, held, p.snapshots)), OFF)
    expect("nothing to join it", refused(lambda: wit.catch_up(p.cid, s3, [])), OFF)
    expect("another key's signature", refused(lambda: wit.catch_up(p.cid, dict(s3, sig=rand(32)), p.snapshots)), "signature")
    expect("leaves that do not make the root", refused(lambda: wit.catch_up(p.cid, dict(s3, leaves=s3["leaves"][:1] + s3["leaves"][2:]), p.snapshots)), GONE)
    expect("the word is not spent by a catch-up that is refused", (p.cid in wit.m.word, wit.view(p.cid)["catch_up"]), (True, "1"))
    wit.catch_up(p.cid, s3, p.snapshots)
    expect("and is spent by the one that is taken", (p.cid in wit.m.word, wit.view(p.cid)["catch_up"]), (False, "0"))
    expect("it serves nothing it has not signed", refused(lambda: wit.m.latest(p.cid)), UNSIGNED)
    expect("a second time", refused(lambda: wit.catch_up(p.cid, s3, p.snapshots)), OFF)
    expect("who signed", signed_by(publish(w)[0]), ALL)
    # a snapshot only two signed is not caught up to, and the next, which three signed, is
    s5 = publish(w, wits=w.wits[2:])[0]
    expect("signed by two", refused(lambda: wit.catch_up(p.cid, s5, p.snapshots)), "too few witnesses")
    s6 = publish(w, wits=w.wits[1:])[0]
    expect("who signed", signed_by(s6), [101, 102, 103])                               # 101 missed a number, and was shown it
    wit.catch_up(p.cid, s6, p.snapshots)
    expect("who signed", signed_by(publish(w)[0]), ALL)


@flow
def a_catch_up_is_at_the_operators_word(D):
    """`test_a_catch_up_is_at_the_operator_s_word`. 10.5: "A witness MUST catch up only at its
    operator's word: one catch-up, for one centre, for each word. No message gives the word. A
    catch-up that is refused spends none, and a new manifest ends none." """
    w = world(D, n=2)
    a, b = w.pubs
    x = w.wits[3]
    publish(w)
    Env.now += 3600
    snaps = {p.cid: p.publish(w.wits[:3]) for p in w.pubs}
    expect("without the word", refused(lambda: x.catch_up(a.cid, dict(snaps[a.cid]), a.snapshots, word=False)), UNSAID)
    # it is refused before the witnesses' signatures are counted
    expect("without the word, and with no signatures", refused(lambda: x.catch_up(a.cid, dict(snaps[a.cid], wsigs=[]), a.snapshots, word=False)), UNSAID)
    x.allow(a.cid)
    expect("the word is for one centre", refused(lambda: x.catch_up(b.cid, dict(snaps[b.cid]), b.snapshots, word=False)), UNSAID)
    expect("too few signatures", refused(lambda: x.catch_up(a.cid, dict(snaps[a.cid], wsigs=[]), a.snapshots, word=False)), "too few witnesses")
    expect("a catch-up refused spends nothing", (x.m.word, x.view(a.cid)["catch_up"], x.view(b.cid)["catch_up"]), ({a.cid}, "1", "0"))
    x.catch_up(a.cid, dict(snaps[a.cid]), a.snapshots, word=False)
    expect("one catch-up spends it", (x.m.last[a.cid]["seq"], x.mine(a.cid).checked, x.m.word, x.view(a.cid)["catch_up"]), (2, 2, set(), "0"))
    Env.now += 3600
    later = a.publish(w.wits[:3])
    expect("one word, one catch-up", refused(lambda: x.catch_up(a.cid, dict(later), a.snapshots, word=False)), UNSAID)
    # a word given, a catch-up refused for too few signatures, and a new manifest: the word stands
    x.allow(a.cid)
    expect("too few signatures", refused(lambda: x.catch_up(a.cid, dict(later, wsigs=later["wsigs"][:2]), a.snapshots, word=False)), "too few witnesses")
    next_manifest(w, begin=False, resign=False)
    begin_all(w, w.wits[:3])
    expect("the word outlives a manifest", (x.m.word, x.view(a.cid)["catch_up"], x.view(b.cid)["catch_up"]), ({a.cid}, "1", "0"))
    a.countersigned(later, w.wits[:3])                      # three sign it again, under the new manifest
    x.catch_up(a.cid, later, a.snapshots, word=False)       # and it starts the centre by catching up, on the word it had
    expect("where each compares from", (x.m.last[a.cid]["seq"], x.mine(a.cid).checked, x.m.word, x.view(a.cid)["catch_up"]), (3, 3, set(), "0"))
    Env.now += 3600
    expect("who signed", signed_by(a.publish(w.wits)), ALL)


@flow
def catch_ups_raced_before_each_call(D):
    """`raced_catch_ups` of model/test_l5.py. Nobody is dishonest. Somebody who holds the
    centre's snapshots sends two witnesses a catch-up each, just before an announcement's
    date: each to the snapshot the other three have just signed. Neither has its operator's
    word, each keeps its count, and all four sign the last call."""
    o = objected(D, holders=0, heedless=False)
    w, p = o.w, o.p
    w0, w1, w2, w3 = w.wits
    Env.now = o.due - 2 * 3600
    expect("sent to the fourth", refused(lambda: w3.catch_up(p.cid, dict(p.publish([w0, w1, w2])), p.snapshots, word=False)), UNSAID)
    Env.now += 3600
    expect("sent to the third", refused(lambda: w2.catch_up(p.cid, dict(p.publish([w0, w1, w3])), p.snapshots, word=False)), UNSAID)
    Env.now = o.due + 3600
    expect("who signs the call", signed_by(p.publish(w.wits)), ALL)
    Env.now += 3600
    last = p.publish(w.wits)
    expect("the change", (shows(last, o.site)[0], signed_by(last)), (o.them, ALL))


@flow
def a_catch_up_with_no_history(D):
    """10.5: "A witness with no history for the centre may catch up as any other does." Nothing
    is needed to join the snapshot to: every history descends from its start."""
    w = world(D)
    p, wit = w.pubs[0], w.wits[0]
    publish(w, wits=w.wits[1:])
    s = publish(w, wits=w.wits[1:])[0]
    wit.catch_up(p.cid, s, [])
    expect("where it stands", (wit.m.last[p.cid]["seq"], wit.m._head(p.cid)), (2, head_of(s)))
    expect("who signed", signed_by(publish(w)[0]), ALL)


@flow
def a_catch_up_dated_ahead(D):
    w = world(D)
    p, wit = w.pubs[0], w.wits[0]
    publish(w)
    s = publish(w, wits=w.wits[1:])[0]
    with D.differs("catch-up-ahead"):
        with clock(Env.now - 301):
            wit.catch_up(p.cid, s, p.snapshots)
    with clock(Env.now - 300):                              # 300 seconds ahead is taken
        wit.catch_up_alone(p.cid, s, p.snapshots)
    wit.rejoin()
    expect("who signed", signed_by(publish(w)[0]), ALL)


@flow
def a_catch_up_that_names_another_manifest(D):
    """10.5: a witness "MAY also apply rule 2" to a catch-up. The Rust witness does: a snapshot
    that names a newer manifest than it holds, or the same number with another hash. Three
    witnesses of its roster have signed each, which no honest witness would."""
    w = world(D)
    Owner(D).register(w)
    p = w.pubs[0]
    publish(w)
    Env.now += 3600
    for i, kw in enumerate((dict(mv=2), dict(mh=H(b"another manifest")))):
        wit = w.wits[i]
        s = forge(p, **kw)
        s["wsigs"] = [x.m._signed(s["bytes"]) for x in w.wits if x is not wit]
        with D.differs("catch-up-manifest"):
            wit.catch_up(p.cid, s, p.snapshots)
        expect("where each compares from", (wit.m.last[p.cid]["seq"], wit.mine(p.cid).checked), (2, 1))


@flow
def asked_to_sign_what_it_caught_up_to(D):
    w = world(D)
    p, wit = w.pubs[0], w.wits[0]
    publish(w)
    s = publish(w, wits=w.wits[1:])[0]
    wit.catch_up(p.cid, s, p.snapshots)
    # 10.5, signing again: the snapshot "may be one it signed under the manifest before, one it
    # caught up to, or one it took on the old roster's word"
    Env.now += DAY
    expect("its signature", wit.countersign(*args(s))[0], wit.wid)
    expect("who signed", signed_by(publish(w)[0]), ALL)


# ---- 10.5 and 10.7: a change of identity key, the owner's objection, the last call
@flow
def an_identity_key_is_replaced(D):
    """A replacement is announced, served for seven days and takes effect (rules 10 to 12). One
    witness misses the announcement and counts its own seven days. The centre here makes the
    change at its date, with no last call."""
    w = world(D)
    a, b, c = Owner(D), Owner(D), Owner(D)
    a.register(w)
    p, wit, late = w.pubs[0], w.wits[0], w.wits[3]
    publish(w)
    b.announce(p)
    t1 = publish(w, wits=w.wits[:3])[0]                       # the announcement. One witness is away.
    due = l5.parse_snapshot(t1["bytes"])["time"] + WAIT
    expect("the date announced", p.sites[a.site_id]["pending"]["start"], due)
    for _ in range(6):
        expect("who signed", signed_by(publish(w, step=DAY)[0]), ALL)
    Env.now += 3600
    change = lambda who, **kw: lambda entries: entries.update(                          # noqa: E731
        {(SITES, a.site_id): edited(entries[(SITES, a.site_id)], identity_hash=ih(who), **kw)})
    # rule 11: the change before its date, and a change to a key nobody announced
    expect("before its date", refused(lambda: wit.countersign(*args(forge(p, edit=change(b, pending=Z32, pending_from=0))))),
           "an identity key changed without being announced")
    expect("another key", refused(lambda: wit.countersign(*args(forge(p, edit=change(c, pending=Z32, pending_from=0))))),
           "an identity key changed without being announced")
    # rule 10: the site is gone
    expect("gone", refused(lambda: wit.countersign(*args(forge(p, edit=lambda e: e.pop((SITES, a.site_id)))))), "a site left the registry")
    # rule 12: a new announcement, a second short of seven days ahead, and one that is not
    announce = lambda date: lambda entries: entries.update(                             # noqa: E731
        {(SITES, a.site_id): edited(entries[(SITES, a.site_id)], pending=ih(c), pending_from=date)})
    expect("short notice", refused(lambda: wit.countersign(*args(forge(p, edit=announce(Env.now + WAIT - 1))))),
           "a change of identity key must be announced a waiting period ahead")
    expect("the date moved", refused(lambda: wit.countersign(*args(forge(p, edit=lambda entries: entries.update(
        {(SITES, a.site_id): edited(entries[(SITES, a.site_id)], pending_from=due - 1)}))))),
        "a change of identity key must be announced a waiting period ahead")
    # the day comes. Three have served the announcement for seven days. The fourth has not.
    Env.now = due
    # rule 11: on the day, and after seven days of the announcement, a key that was not the one announced
    expect("another key, on the day", refused(lambda: wit.countersign(*args(forge(p, edit=change(c, pending=Z32, pending_from=0))))),
           "an identity key changed without being announced")
    s = p.publish(w.wits)
    expect("the key changed", p.sites[a.site_id]["parsed"]["identity"], b.identity)
    expect("who signed", signed_by(s), [100, 101, 102])
    expect("the fourth", refused(lambda: late.countersign(*args(s), p.snapshots)), NOT_SERVED)
    # a day later it has, and signs the next: it checks the change on the way
    expect("who signed", signed_by(publish(w, step=DAY)[0]), ALL)


@flow
def a_date_with_no_key_announces_nothing(D):
    """10.5: "An entry whose announced key is zero announces nothing, whatever its date." Neither
    witness holds it to rule 12, counts it, takes an objection to it, or reads a last call in
    it."""
    w = world(D)
    a = Owner(D)
    a.register(w)
    p, x = w.pubs[0], w.wits[0]
    publish(w)
    Env.now += 3600
    due = Env.now + WAIT
    half = lambda date: lambda entries: entries.update(                                 # noqa: E731
        {(SITES, a.site_id): edited(entries[(SITES, a.site_id)], pending=Z32, pending_from=date)})
    w.wits[1].countersign(*args(forge(p, edit=half(5))))       # a date long past, which rule 12 would refuse of an announcement
    s = forge(p, edit=half(due))
    x.countersign(*args(s))
    expect("what each counts", (len(x.m.noticed), x.mine(p.cid).since), (0, {}))
    expect("an objection to it names nothing", refused(lambda: x.hear_withdrawal(p.cid, l5.withdrawal_bytes(a.identity, a.site_id, Z32, due))), UNSHOWN)
    Env.now = due + 3600                                       # past the date: no call, and the date may go
    s = forge(p, base=s)
    x.countersign(*args(s))
    Env.now += 3600
    x.countersign(*args(forge(p, base=s, edit=half(0))))
    expect("what each has settled", (x.m.settled, x.mine(p.cid).settled), (set(), 0))


@flow
def a_withdrawal_and_an_objection(D):
    """The owner withdraws an announcement at the centre, and the witnesses stop counting it. A
    centre goes on showing one the owner objected to, and the witnesses that heard refuse it
    (rule 13, and 10.7)."""
    w = world(D)
    a, b = Owner(D), Owner(D)
    a.register(w)
    p = w.pubs[0]
    publish(w)
    b.announce(p)
    publish(w)
    first = a.objects(b, p.sites[a.site_id]["pending"]["start"])
    p.withdraw(first)
    expect("who signed", signed_by(publish(w)[0]), ALL)
    # an objection to an announcement the registry no longer shows is refused (10.7)
    expect("an announcement the centre dropped", refused(lambda: w.wits[3].hear_withdrawal(p.cid, first)), UNSHOWN)
    # the same key is announced again, with a new date. The centre does not hear the owner.
    b.announce(p)
    publish(w)
    due = p.sites[a.site_id]["pending"]["start"]
    second = a.objects(b, due)
    for x in w.wits[:2]:
        x.hear_withdrawal(p.cid, second)
    x = w.wits[2]
    expect("signed by the announced key", refused(lambda: x.hear_withdrawal(p.cid, b.objects(b, due))), "not this site's identity key")
    expect("another date", refused(lambda: x.hear_withdrawal(p.cid, a.objects(b, due + 1))), UNSHOWN)
    expect("another key", refused(lambda: x.hear_withdrawal(p.cid, a.objects(Owner(D), due))), UNSHOWN)
    expect("no key", refused(lambda: x.hear_withdrawal(p.cid, l5.withdrawal_bytes(a.identity, a.site_id, Z32, 0))), UNSHOWN)
    expect("a signature that does not verify", refused(lambda: x.hear_withdrawal(p.cid, second[:-1] + bytes([second[-1] ^ 1]))), "signature")
    expect("a site the registry does not hold", refused(lambda: x.hear_withdrawal(p.cid, a.objects(b, due, l5.site_id_of(b"example.net")))),
           "not this site's identity key")
    expect("a centre it holds nothing of", refused(lambda: x.hear_withdrawal(mc.u16(9), second)), "not this site's identity key")
    s = publish(w, step=DAY)[0]
    expect("who signed", signed_by(s), [102, 103])
    expect("one that heard", refused(lambda: w.wits[0].countersign(*args(s), p.snapshots)), WITHDRAWN)
    # the others hear, and the centre makes the change on its day
    for x in w.wits[2:]:
        x.hear_withdrawal(p.cid, second)
    x.hear_withdrawal(p.cid, second)                           # heard twice, held once
    expect("held once", len(x.m.withdrawn), 1)
    Env.now = due
    s = p.publish(w.wits)
    expect("the key changed", p.sites[a.site_id]["parsed"]["identity"], b.identity)
    expect("who signed", signed_by(s), [])
    # rule 13: the announced key in place of the key that objected
    expect("one that signed the snapshot before", refused(lambda: w.wits[2].countersign(*args(s), p.snapshots)), WITHDRAWN)
    # rule 13 is not asked of the snapshot it missed, which shows the announcement. It is asked of this one.
    expect("past a snapshot it missed", refused(lambda: w.wits[0].countersign(*args(s), p.snapshots)), WITHDRAWN)


@flow
def an_objection_is_to_what_a_registry_shows(D):
    """10.7, and `flooded` by the owner: a witness takes an objection only to an announcement
    the registry it holds shows, and it is spent when the witness signs a registry that shows
    neither the announcement nor the announced key. An announcement made again is objected to
    again."""
    o = objected(D, holders=0)
    w, p, a, b, due = o.w, o.p, o.a, o.b, o.due
    x = w.wits[0]
    for i in range(1, 8):
        expect("another date", refused(lambda: x.hear_withdrawal(p.cid, a.objects(b, due + i))), UNSHOWN)
    for y in w.wits[:2]:
        y.hear_withdrawal(p.cid, o.heard)
    x.hear_withdrawal(p.cid, o.heard)
    expect("held once", len(x.m.withdrawn), 1)
    x.restart()
    # the centre gives way, and every witness signs: what stood is spent
    p.withdraw(o.heard)
    expect("who signed", signed_by(publish(w)[0]), ALL)
    expect("spent", [len(y.m.withdrawn) for y in w.wits], [0, 0, 0, 0])
    # the same key is announced again: a new announcement, with a new date
    b.announce(p)
    expect("who signed", signed_by(publish(w)[0]), ALL)
    again = p.sites[a.site_id]["pending"]["start"]
    expect("the old objection", refused(lambda: x.hear_withdrawal(p.cid, o.heard)), UNSHOWN)
    for y in w.wits[:2]:
        y.hear_withdrawal(p.cid, a.objects(b, again))
    expect("who signed", signed_by(publish(w)[0]), [102, 103])


@flow
def a_centre_gives_way_one_snapshot_late(D):
    """`late_concession`: every witness holds the owner's objection. The centre publishes once
    more with the announcement still shown, which nobody signs, and then gives way. Rule 13 is
    for the snapshot a witness is asked to sign, and not for one it missed."""
    o = objected(D, holders=4)
    w, p = o.w, o.p
    expect("who signed", signed_by(publish(w)[0]), [])
    p.withdraw(o.heard)
    for _ in range(3):
        expect("who signed", signed_by(publish(w)[0]), ALL)
    expect("spent", [len(y.m.withdrawn) for y in w.wits], [0, 0, 0, 0])
    # the change itself, made after a snapshot nobody signed, is refused: rule 13, of the
    # registry that shows the announced key in place
    o = objected(D, holders=4)
    w, p = o.w, o.p
    Env.now = o.due - 3600
    expect("who signed", signed_by(p.publish(w.wits)), [])
    Env.now = o.due
    for _ in range(2):
        s = p.publish(w.wits)
        expect("the key changed", p.sites[o.a.site_id]["parsed"]["identity"], o.b.identity)
        expect("who signed", signed_by(s), [])
        Env.now += 3600
    Env.now -= 3600
    expect("past a snapshot it missed", refused(lambda: w.wits[0].countersign(*args(s), p.snapshots)), WITHDRAWN)
    expect("still held", [len(y.m.withdrawn) for y in w.wits], [1, 1, 1, 1])


@flow
def a_snapshot_that_is_passed_over_spends_no_objection(D):
    """`unserved_step` and `test_an_objection_is_to_the_registry_signed`. All four hold the
    owner's objection. The centre drops the announcement in one snapshot and makes it again in
    the next, the same key and date, and shows the witnesses neither until the one after. No
    witness signs it, each still holds the objection, and none signs the change."""
    w = world(D)
    a, b = Owner(D), Owner(D)
    a.register(w)
    p = w.pubs[0]
    publish(w)
    b.announce(p)
    due = p.sites[a.site_id]["pending"]["start"] = Env.now + 3600 + 30 * DAY
    expect("who signed", signed_by(publish(w)[0]), ALL)
    for x in w.wits:
        x.hear_withdrawal(p.cid, a.objects(b, due))
    held = copy.deepcopy(p.sites[a.site_id]["pending"])
    expect("still shown: nobody signs", signed_by(publish(w)[0]), [])
    p.sites[a.site_id]["pending"] = None
    Env.now += 3600
    p.publish()
    p.sites[a.site_id]["pending"] = held
    Env.now += 3600
    p.publish()
    Env.now += 3600
    third = p.publish(w.wits)
    expect("who signs the third", signed_by(third), [])
    expect("why", said(lambda: w.wits[0].countersign(*args(third), p.snapshots)), WITHDRAWN)
    expect("still held", [len(x.m.withdrawn) for x in w.wits], [1, 1, 1, 1])
    Env.now = due
    expect("who signs the change", signed_by(p.publish(w.wits)), [])
    # the change is made over the objection of two: no registry that follows is signed by them
    o = objected(D, holders=2)
    w, p = o.w, o.p
    Env.now = o.due
    expect("who signed the change", signed_by(p.publish(w.wits)), [102, 103])
    s = publish(w)[0]
    expect("and what follows it", (signed_by(s), shows(s, o.site)[0]), ([102, 103], o.them))
    expect("one that heard", refused(lambda: w.wits[0].countersign(*args(s), p.snapshots)), WITHDRAWN)


@flow
def asked_again_after_an_objection(D):
    """10.5, signing again. A witness that holds its own signature on the snapshot, made under
    the manifest it holds, gives the same signature again, whatever it has heard since. "A
    witness's first signature on it under the manifest it holds is a new signature: rules 13
    and 14 are asked of it"."""
    o = objected(D, holders=1)
    w, p, x = o.w, o.p, o.w.wits[0]
    expect("the same signature again", x.countersign(*args(o.s)) in o.s["wsigs"], True)
    expect("and it holds the objection", len(x.m.withdrawn), 1)
    expect("who signed", signed_by(publish(w)[0]), [101, 102, 103])
    # under a new manifest it has no signature on it, and the objection is asked
    next_manifest(w, resign=False)
    s = p.snapshots[-1]                                        # where the start moved it: the others stand there
    expect("moved, with the objection its registry shows", (x.m.last[p.cid]["seq"], len(x.m.withdrawn)), (head_of(s)[0], 1))
    expect("its first signature under the new manifest", refused(lambda: x.countersign(*args(s))), WITHDRAWN)
    expect("refused: it counts nothing, and holds the objection", (x.m.noticed, len(x.m.withdrawn)), ({}, 1))
    # a new roster: an objection heard by a witness that has signed nothing yet
    o = objected(D, holders=0)
    w, p = o.w, o.p
    new = [D.witness(104 + i) for i in range(4)]
    next_manifest(w, new, resign=False)
    new[0].hear_withdrawal(p.cid, o.heard)
    expect("what each says", [said(lambda x=x: x.countersign(*args(o.s))) for x in new], [WITHDRAWN, None, None, None])
    expect("refused: it counts nothing, and holds the objection", (new[0].m.noticed, len(new[0].m.withdrawn)), ({}, 1))
    expect("the others count from that signature", [x.m.noticed[(p.cid, o.site)][1] for x in new[1:]], [Env.now] * 3)


@flow
def a_request_made_again_while_an_objection_is_held(D):
    """10.7: "A request for the key already announced changes nothing." And: "A second request
    for a site that has one announced takes its place if it brings another key." The registry
    then shows neither the announcement the witnesses hold an objection to nor its key in
    place, and the objection is spent when they sign."""
    o = objected(D, holders=4)
    w, p = o.w, o.p
    o.b.announce(p)
    s = publish(w)[0]
    expect("the date stands, and nobody signs", (shows(s, o.site)[1:], signed_by(s)), ((o.them, o.due), []))
    c = Owner(D)
    c.announce(p)
    s = publish(w)[0]
    expect("another key, a date of its own", (shows(s, o.site)[1:], signed_by(s)), ((ih(c), Env.now + WAIT), ALL))
    expect("spent", [len(y.m.withdrawn) for y in w.wits], [0, 0, 0, 0])


@flow
def a_witness_catches_up_past_a_withdrawal(D):
    """10.7: an objection "is spent when the witness catches up, or is moved at a start, to a
    registry that does not show the announcement"."""
    o = objected(D, holders=4)
    w, p, x = o.w, o.p, o.w.wits[0]
    p.withdraw(o.heard)
    s = publish(w, wits=w.wits[1:])[0]
    expect("who signed", signed_by(s), [101, 102, 103])
    x.catch_up(p.cid, s, p.snapshots)
    expect("dropped", len(x.m.withdrawn), 0)
    expect("who signed", signed_by(publish(w)[0]), ALL)
    # and it is kept across a catch-up to a registry that still shows the announcement
    o = objected(D, holders=1)
    w, p, x = o.w, o.p, o.w.wits[0]
    s = publish(w, wits=w.wits[1:])[0]
    expect("who signed", signed_by(s), [101, 102, 103])
    x.catch_up(p.cid, s, p.snapshots)
    expect("kept", (len(x.m.withdrawn), x.m.noticed), (1, {}))
    expect("who signed", signed_by(publish(w)[0]), [101, 102, 103])


@flow
def a_registry_shows_at_most_32767_announcements(D):
    """10.5, a bound. The model's own test lowers the bound to 1. Here it is the bound of the
    text, in both witnesses."""
    w = world(D)
    a = Owner(D)
    a.register(w)
    p, wit = w.pubs[0], w.wits[0]
    publish(w)
    Env.now += 3600
    due = Env.now + WAIT

    def crowd(n):
        def edit(entries):
            v = entries[(SITES, a.site_id)]
            for i in range(n):
                entries[(SITES, H(b"crowd" + u32(i))[:16])] = edited(v, pending=H(b"key" + u32(i))[:32], pending_from=due)
        return edit
    big = forge(p, edit=crowd(32768))
    expect("32,768 announcements", refused(lambda: wit.countersign(*args(big))), "a registry shows too many announcements")
    big["wsigs"] = [x.m._signed(big["bytes"]) for x in w.wits[1:]]
    expect("a catch-up to as many", refused(lambda: wit.catch_up(p.cid, big, p.snapshots)), "a registry shows too many announcements")
    wit.countersign(*args(forge(p, edit=crowd(32767))))
    expect("what it counts", len([k for k in wit.m.noticed if k[0] == p.cid]), 32767)


def last_call(D, objects):
    """`last_call` of model/test_l5.py: an honest centre, and an owner who shows its objection
    to two witnesses at the date: after the centre has asked the witnesses what they hold, and
    before it publishes. Returns who signs each of four snapshots from the date on, and whether
    the last shows the announced key."""
    o = objected(D, holders=0, heedless=False)
    w, p = o.w, o.p
    Env.now = o.due
    out = []
    for i in range(4):
        p.hear(w.wits)
        if i == 0 and objects:
            for x in w.wits[:2]:
                x.hear_withdrawal(p.cid, o.heard)
        out.append(signed_by(p.publish(w.wits)))
        Env.now += 3600
    return out, shows(p.snapshots[-1], o.site)[0] == o.them


@flow
def the_last_call(D):
    """`test_the_last_call` (10.5, rule 14, and 10.7). Past an announcement's date a centre
    shows it once more before it makes the change. A witness signs that snapshot only if it has
    served the announcement for seven days and holds no objection. From then the announcement
    is settled for it: it passes the change, and takes no objection. A witness tells the centre
    what objection it holds."""
    expect("the owner objects at two witnesses", last_call(D, objects=True), ([[102, 103], ALL, ALL, ALL], False))
    expect("nobody objects", last_call(D, objects=False), ([ALL, ALL, ALL, ALL], True))
    # after the last call an objection comes too late, and the change is witnessed
    o = objected(D, holders=0, heedless=False)
    w, p = o.w, o.p
    Env.now = o.due
    s = p.publish(w.wits)
    expect("dated at the date: not past it", (signed_by(s), shows(s, o.site)[1], [x.m.settled for x in w.wits]), (ALL, o.them, [set()] * 4))
    w.wits[3].hear_withdrawal(p.cid, o.heard)                  # still heard
    Env.now += 3600
    call = p.publish(w.wits)
    expect("the last call", (signed_by(call), shows(call, o.site)[:2]), ([100, 101, 102], (o.mine, o.them)))
    expect("the one that holds the objection", said(lambda: w.wits[3].countersign(*args(call), p.snapshots)), WITHDRAWN)
    for x in w.wits[:3]:
        expect("settled", o.key in x.m.settled, True)
        expect("too late", refused(lambda: x.hear_withdrawal(p.cid, o.heard)), CALLED)
        x.restart()
    Env.now += 3600
    s = p.publish(w.wits)
    # the fourth is shown the call with three signatures on the way to the change, and drops its objection
    expect("the change", (signed_by(s), shows(s, o.site)[0], w.wits[3].m.withdrawn), (ALL, o.them, {}))
    # a witness that has not shown the announcement for a week signs nothing past its date
    w = world(D, heedless=False)
    a, b = Owner(D), Owner(D)
    a.register(w)
    p = w.pubs[0]
    b.announce(p)
    Env.now += 3600
    p.publish(w.wits[:3])
    due = p.sites[a.site_id]["pending"]["start"]
    Env.now += 3 * DAY
    expect("the fourth sees it three days late", signed_by(p.publish(w.wits)), ALL)
    Env.now = due + 3600
    call = p.publish(w.wits[:3])
    slow = w.wits[3]
    expect("rule 14", refused(lambda: slow.countersign(*args(call), p.snapshots)), NOT_SERVED)
    slow.hear_withdrawal(p.cid, a.objects(b, due))             # and still hears the owner
    Env.now += 3600
    # The call had its quorum without it. It is shown the call with their signatures on the way
    # to the change, and stands where they stood: an objection that came after the call goes.
    s = p.publish(w.wits)
    expect("the change", (signed_by(s), shows(s, a.site_id)[0], slow.m.withdrawn), (ALL, ih(b), {}))
    # With fewer than a quorum at the call, the call does not stand. The centre announces again,
    # and the witnesses that could not answer sign that.
    o = objected(D, holders=0, heedless=False)
    w, p = o.w, o.p
    Env.now = o.due + 3600
    expect("two answer the call", signed_by(p.publish(w.wits[:2])), [100, 101])
    Env.now += 3600
    again = p.publish(w.wits)
    date = p.sites[o.site]["pending"]["start"]
    expect("announced again", (shows(again, o.site)[:2], date, signed_by(again)), ((o.mine, o.them), Env.now + WAIT, ALL))
    expect("the call the two signed is over", [x.m.settled for x in w.wits], [set()] * 4)
    Env.now = date + 3600
    s = p.publish(w.wits)
    expect("the call, answered by four", (shows(s, o.site)[0], signed_by(s)), (o.mine, ALL))
    Env.now += 3600
    s = p.publish(w.wits)
    expect("the change", (shows(s, o.site)[0], signed_by(s)), (o.them, ALL))


def late_objection(D, raced, objects):
    """`late_objection` of model/test_l5.py: an honest centre that asks the witnesses before
    every snapshot. Witness 2 signs up to the last call, and nothing after. Witness 3 is honest
    and misses the call. objects: the owner objects at witness 3 after the centre has asked,
    and before the change. raced: witness 3 is handed the call first, as a catch-up. Returns
    who signs each of five snapshots from the change on, over a hundred days."""
    o = objected(D, holders=0, heedless=False)
    w, p = o.w, o.p
    w0, w1, w2, w3 = w.wits
    Env.now = o.due + 3600
    p.hear(w.wits)
    call = p.publish([w0, w1, w2])
    expect("the call", (signed_by(call), shows(call, o.site)[:2]), ([100, 101, 102], (o.mine, o.them)))
    if raced:
        w3.catch_up(p.cid, call, p.snapshots)
        expect("the call it caught up to settles it", (w3.m.settled, w3.m.noticed), ({o.key}, {}))
    out = []
    for i in range(5):
        Env.now += 3600 if i < 2 else 2 * DAY if i < 4 else 100 * DAY
        p.hear(w.wits)
        if i == 0 and objects:
            expect("the objection", said(lambda: w3.hear_withdrawal(p.cid, o.heard)), CALLED if raced else None)
        snap = p.publish([w0, w1, w3])
        expect("the change is made", shows(snap, o.site)[0], o.them)
        out.append(signed_by(snap))
    return out


def forged_call(D):
    """A last call that three signed, and the fourth witness holding an objection made in time,
    at it alone. It is offered the call with one of the three signatures replaced."""
    o = objected(D, holders=0, heedless=False)
    w, p = o.w, o.p
    w0, w1, w2, w3 = w.wits
    w3.hear_withdrawal(p.cid, o.heard)
    Env.now = o.due + 3600
    call = p.publish([w0, w1, w2])
    forged = dict(call, wsigs=[call["wsigs"][0], call["wsigs"][1], (w2.wid, rand(32))])
    expect("two signatures and a forgery", refused(lambda: w3.catch_up(p.cid, forged, p.snapshots)), "too few witnesses")
    Env.now += 3600
    change = p.publish()
    expect("the change is made", shows(change, o.site)[0], o.them)
    expect("shown the call with two signatures", refused(lambda: w3.countersign(*args(change), p.snapshots[:-2] + [forged, change])), WITHDRAWN)
    expect("nothing settled, and the objection held", (w3.m.settled, len(w3.m.withdrawn)), (set(), 1))
    return o, w3, call, change


@flow
def a_call_binds_its_roster(D):
    """`test_a_call_binds_its_roster` (10.5): "A last call that carries the signatures of a
    quorum of the witness's roster, made under the manifest it holds, settles the announcement
    for a witness that is shown it: as a snapshot it missed, or by catching up to it." "That
    witness drops an objection it holds to it.\""""
    for raced in (False, True):
        for objects in (False, True):
            expect("who signs, raced %s, objects %s" % (raced, objects), late_objection(D, raced, objects), [[100, 101, 103]] * 5)
    # A snapshot that fewer than a quorum signed past the date settles nobody.
    o = objected(D, holders=0, heedless=False)
    w, p = o.w, o.p
    w0, w1, w2, w3 = w.wits
    Env.now = o.due + 3600
    expect("two sign past the date", signed_by(p.publish([w0, w1])), [100, 101])
    w3.hear_withdrawal(p.cid, o.heard)
    p.heedless = True
    Env.now += 3600
    change = p.publish()
    expect("the change is made", shows(change, o.site)[0], o.them)
    expect("rule 13", refused(lambda: w3.countersign(*args(change), p.snapshots)), WITHDRAWN)
    expect("nothing settled, and the objection held", (w3.m.settled, len(w3.m.withdrawn)), (set(), 1))
    # Nor do signatures that are not the roster's own, under the manifest it holds. Shown the
    # call with its three signatures on the way, the witness passes the change.
    o, w3, call, change = forged_call(D)
    w3.countersign(*args(change), o.p.snapshots)
    expect("the objection is dropped", w3.m.withdrawn, {})
    # A catch-up to a call settles what the call shows, and forgets every other count as it did.
    o, w3, call, change = forged_call(D)
    w3.catch_up(o.p.cid, call, o.p.snapshots)
    expect("what it holds", (w3.m.settled, w3.m.noticed, w3.m.withdrawn), ({o.key}, {}, {}))
    expect("too late", refused(lambda: w3.hear_withdrawal(o.p.cid, o.heard)), CALLED)
    expect("it signs the change", w3.countersign(*args(change), o.p.snapshots)[0], w3.wid)


def absent_at_the_call(D, back):
    """`absent_at_the_call` of model/test_l5.py: an honest centre. Two of four witnesses are
    away for the week an announcement waits, and two count it. A day past the date the others
    return: both, or with `back=3` one of them. Returns how many sign each of six snapshots
    from then on, over sixty days, and whose key the last shows."""
    w = world(D, heedless=False)
    a, b = Owner(D), Owner(D)
    a.register(w)
    p = w.pubs[0]
    publish(w)
    b.announce(p)
    here = w.wits[:2]
    Env.now += 3600
    p.publish(here)
    due = p.sites[a.site_id]["pending"]["start"]
    Env.now = due + 3600
    p.hear(w.wits)
    expect("the call: two answer", signed_by(p.publish(here)), [100, 101])
    out = []
    for i in range(6):
        Env.now += 3600 if i < 3 else 8 * DAY if i < 5 else 44 * DAY
        p.hear(w.wits)
        out.append(len(signed_by(p.publish(w.wits[:back]))))
    return out, "theirs" if shows(p.snapshots[-1], a.site_id)[0] == ih(b) else "the owner's"


@flow
def a_call_that_finds_no_quorum(D):
    """`test_a_call_that_finds_no_quorum` (10.5: "If that snapshot is past the date, the witness
    cannot sign it, and does not count: the centre announces again"). A witness that has not
    counted an announcement signs nothing that shows it past its date, and signs the snapshot
    that announces it again."""
    expect("both come back", absent_at_the_call(D, 4), ([4] * 6, "theirs"))
    expect("one comes back", absent_at_the_call(D, 3), ([3] * 6, "theirs"))
    # `rebased_past_the_date`: at the date two sign and the third is slow. A manifest comes for
    # the same witnesses. The fourth's seal says it checked the newest snapshot, which it never
    # signed. The slow witness is moved to it, and has counted nothing there.
    o = objected(D, holders=0, heedless=False)
    w, p = o.w, o.p
    w0, w1, w2, w3 = w.wits
    Env.now = o.due
    expect("who signed", signed_by(p.publish(w.wits)), ALL)
    Env.now += 3600
    c = p.publish([w0, w1])
    Env.now += 60
    m2 = w.gov.issue_manifest(roster(w.wits), [(p.cid, p.operator, ACTIVE, p.key)], 3)
    seals = [x.take_manifest(*m2)[p.cid] for x in (w0, w1, w2)]
    w3.take_manifest(*m2)
    seals.append(seal_of(w3, m2[0], p.cid, head_of(c), head_of(c)))
    w.manifest, w.policy = m2, D.table(w.gov.issue_policy())
    p.learn(m2, w.policy)
    for x in (w0, w1, w2):
        x.begin(p.cid, seals, p.snapshots)
    expect("the slow one is moved, and counts nothing", (w2.m.last[p.cid]["seq"], w2.m.noticed, w2.m.settled), (head_of(c)[0], {}, set()))
    # 10.5: "What a witness's own signature settled ends with the manifest."
    expect("the two that signed the call keep nothing of it", [x.m.settled for x in (w0, w1)], [set()] * 2)
    out = []
    for i in range(5):
        Env.now += DAY if i < 4 else 100 * DAY
        p.hear(w.wits)
        out.append(signed_by(p.publish([w0, w1, w2])))
    expect("who signs", out, [[]] + [[100, 101, 102]] * 4)
    # A snapshot dated at the date is no call, and nothing follows from its signatures.
    o = objected(D, holders=0, heedless=False)
    w, p = o.w, o.p
    pending = p.sites[o.site]["pending"]
    Env.now = o.due
    p.publish(w.wits[:1])
    expect("no call yet", ("call" in pending, w.wits[0].m.settled), (False, set()))
    Env.now += 3600
    p.publish(w.wits)                                          # the call, an hour on
    expect("the call", (pending["start"], pending["call"]), (o.due, len(p.snapshots) - 1))
    Env.now += 3600
    expect("the change", shows(p.publish(w.wits), o.site)[0], o.them)
    # A call is to one roster. Under a new manifest the centre calls again before it gives up.
    o = objected(D, holders=0, heedless=False)
    w, p = o.w, o.p
    pending = p.sites[o.site]["pending"]
    Env.now = o.due + 3600
    expect("no quorum", signed_by(p.publish(w.wits[:2])), [100, 101])
    next_manifest(w, w.wits, resign=False)
    expect("the centre keeps the date", ("call" in pending, "again" in pending), (False, False))
    Env.now += 3600
    s = p.publish(w.wits)
    # nobody has counted under this manifest, and what two of them had settled ended with the last
    expect("called again: nobody answers", (shows(s, o.site)[1:], signed_by(s)), ((o.them, o.due), []))
    Env.now += 3600
    s = p.publish(w.wits)
    expect("announced again", (shows(s, o.site)[1:], signed_by(s)), ((o.them, Env.now + WAIT), ALL))


def unserved(D, same=True, resigned=False):
    """`unserved` of model/test_l5.py. A replacement is announced and all four sign. Ten minutes
    later a new manifest comes: for the same four witnesses, or for three of them and a new
    one. The centre keeps the date, shows the witnesses nothing for a week, and then shows
    them the last call and what follows. resigned: it first has the newest snapshot signed
    again under the new manifest. Returns whether each witness serves the announcement in
    that week, the days each has counted a day before the date, and whether the change is
    made."""
    o = objected(D, holders=0, heedless=False)
    w, p = o.w, o.p
    Env.now += 600
    after = w.wits if same else w.wits[:3] + [D.witness(104)]
    next_manifest(w, after, resign=resigned)
    pending = p.sites[o.site]["pending"]
    pending["start"] = o.due                                   # this centre does not announce again
    pending.pop("again", None)
    Env.now = o.due - DAY
    serves = [said(lambda x=x: (x.m.latest(p.cid), x.m.site(p.cid, o.site))) is None for x in after]
    counted = [(Env.now - x.m.noticed[(p.cid, o.site)][1]) // DAY if (p.cid, o.site) in x.m.noticed else None for x in after]
    Env.now = o.due + 3600
    p.publish(after)
    Env.now += 3600
    change = p.publish(after)
    return serves, counted, shows(change, o.site)[0] == o.them and len(signed_by(change)) >= 3


@flow
def a_count_runs_while_a_witness_serves(D):
    """`test_a_count_runs_while_a_witness_serves` (10.5, what a witness serves, it counts). A
    witness counts an announcement from its first signature under the manifest it holds, on a
    snapshot that shows it. When it takes a manifest it has no signature to serve, and when it
    catches up it has signed nothing of what it now holds: both times it counts from nothing,
    at its next signature."""
    expect("the same four", unserved(D), ([False] * 4, [None] * 4, False))
    expect("three and a new one", unserved(D, same=False), ([False] * 4, [None] * 4, False))
    expect("signed again under the new manifest", unserved(D, resigned=True), ([True] * 4, [5] * 4, True))
    # `caught_up_and_quiet`: the same through a catch-up
    w = world(D, heedless=False)
    a, b = Owner(D), Owner(D)
    a.register(w)
    p = w.pubs[0]
    b.announce(p)
    Env.now += 3600
    first = p.publish(w.wits[:3])
    due = p.sites[a.site_id]["pending"]["start"]
    slow = w.wits[3]
    slow.catch_up(p.cid, first, p.snapshots)
    expect("it serves nothing", refused(lambda: slow.m.latest(p.cid)), UNSIGNED)
    expect("and counts nothing", slow.m.noticed, {})
    Env.now = due + 3600
    call = p.publish(w.wits)
    expect("who signs the call", signed_by(call), [100, 101, 102])
    expect("rule 14", refused(lambda: slow.countersign(*args(call), p.snapshots)), NOT_SERVED)
    # what a witness will not serve as a snapshot it will not prove an entry under
    o = objected(D, holders=0)
    w, p, x = o.w, o.p, o.w.wits[0]
    x.proofs(p.cid, [o.site])
    x.take_manifest(*w.gov.issue_manifest(roster(w.wits), [(q.cid, q.operator, ACTIVE, q.key) for q in w.pubs], w.quorum))
    expect("it counts nothing", x.m.noticed, {})
    expect("and serves nothing", (said(lambda: x.m.latest(p.cid)), said(lambda: x.m.site(p.cid, o.site))), (UNSIGNED, UNSIGNED))


# ---- 10.6: a change of roster
def handed_over(D):
    """A centre with one site and two snapshots that all four witnesses signed, and a whole new
    roster that has not started: the world of `one_seal` in model/test_l5.py."""
    w = world(D)
    Owner(D).register(w)
    p = w.pubs[0]
    publish(w)
    two = publish(w)[0]
    old, new = new_roster(w)
    return w, p, two, old, new


@flow
def a_roster_changes(D):
    """A manifest drops one witness and names a new one (10.6). The old roster seals: where each
    witness stopped, and the last snapshot it checked. The new witness starts from the seals.
    "A witness counts from its own first signature, and the owner objects to the new
    witnesses." The centre announces again what is not yet due."""
    w = world(D)
    a, b = Owner(D), Owner(D)
    a.register(w)
    p = w.pubs[0]
    publish(w)
    # an objection one witness heard, to an announcement the owner then withdrew at the centre:
    # the witness drops it when it signs the registry that no longer shows the announcement (10.7)
    b.announce(p)
    publish(w)
    first = a.objects(b, p.sites[a.site_id]["pending"]["start"])
    w.wits[0].hear_withdrawal(p.cid, first)
    p.withdraw(first)
    publish(w)
    expect("spent", len(w.wits[0].m.withdrawn), 0)
    # an announcement that stands at the change of roster
    b.announce(p)
    t = publish(w)[0]
    due = l5.parse_snapshot(t["bytes"])["time"] + WAIT
    publish(w)
    old, new, before = list(w.wits), D.witness(104), w.manifest[0]
    next_manifest(w, old[:3] + [new], begin=False, resign=False)
    seals, snaps = w.seals[p.cid], p.snapshots
    expect("seals", len(seals), 4)
    # 10.6, 1: a quorum of the roster before
    expect("two seals", refused(lambda: new.begin(p.cid, seals[:2], snaps)), FEW)
    expect("a seal twice", refused(lambda: new.begin(p.cid, seals[:2] + seals[:1], snaps)), FEW)
    stranger = SimpleNamespace(wid=103, key=rand(32))
    D.T.know(stranger.key)
    head = (len(snaps), H(snaps[-1]["bytes"]))
    expect("a seal by another key", refused(lambda: new.begin(p.cid, seals[:2] + [seal_of(stranger, w.manifest[0], p.cid, head, head)], snaps)), FEW)
    expect("a seal to another manifest", refused(lambda: new.begin(p.cid, seals[:2] + [seal_of(old[3], before, p.cid, head, head)], snaps)), FEW)
    expect("a seal with no second part", refused(lambda: new.begin(p.cid, seals[:2] + [seal_of(old[3], w.manifest[0], p.cid, head)], snaps)), FEW)
    # 10.6, 2 and 3: one history
    Env.now += 1
    twin = forge(p, base=snaps[-2])
    forked = seal_of(old[3], w.manifest[0], p.cid, (len(snaps), H(twin["bytes"])), head)
    expect("two heads", refused(lambda: new.begin(p.cid, seals[:2] + [forked], snaps + [twin])), ONE_HISTORY)
    expect("the snapshot to compare from is not given", refused(lambda: new.begin(p.cid, seals[:3], [])), NO_BASE)
    expect("its leaves do not make its root", refused(lambda: new.begin(
        p.cid, seals[:3], snaps[:-1] + [dict(snaps[-1], leaves=snaps[-1]["leaves"][:1] + snaps[-1]["leaves"][2:])])), GONE)
    expect("nothing started", (p.cid in new.m.open, p.cid in new.m.last, new.mine(p.cid).checked), (False, False, 0))
    begin_all(w)
    expect("it holds no count and no objection", (new.m.noticed, new.m.withdrawn, new.m.last[p.cid]["seq"]), ({}, {}, len(snaps)))
    expect("it serves nothing it has not signed", refused(lambda: new.m.latest(p.cid)), UNSIGNED)
    s = snaps[-1]
    p.countersigned(s, w.heard)                                 # under the new manifest: the four of the new roster
    expect("who signed", signed_by(s), [100, 101, 102, 103, 104])
    expect("under the new manifest", sum(1 for wid, sig in s["wsigs"] if D.T.wsig(s["bytes"], sig)[0] == w.manifest[0]), 4)
    expect("each counts from its first signature under the manifest", [x.m.noticed[(p.cid, a.site_id)] for x in w.wits], [(ih(b), Env.now, due)] * 4)
    expect("the witness that left", refused(lambda: old[3].countersign(*args(s), p.snapshots)), "not a witness of the manifest held")
    # the centre announces again, and the change is made at the new date
    s = publish(w)[0]
    date = p.sites[a.site_id]["pending"]["start"]
    expect("announced again", (shows(s, a.site_id)[1:], date, signed_by(s)), ((ih(b), Env.now + WAIT), Env.now + WAIT, [100, 101, 102, 104]))
    # a party the manifest does not name is handed a catch-up
    with D.differs("begin-unnamed"):
        old[3].catch_up(p.cid, s, p.snapshots)
    Env.now = due
    expect("at the old date, nothing", (signed_by(p.publish(w.wits)), shows(p.snapshots[-1], a.site_id)[0]), ([100, 101, 102, 104], ih(a)))
    Env.now = date
    s = p.publish(w.wits)
    expect("the change", (shows(s, a.site_id)[0], signed_by(s)), (ih(b), [100, 101, 102, 104]))


def counted_by_the_new_roster(D, objects, redated=True):
    """`handed_over` of model/test_l5.py. A replacement is announced, and three days on the
    roster changes. Returns how many of the new roster sign each snapshot the centre publishes
    at: the old date, seven days after the new witnesses first signed, an hour later, and an
    hour after that. And whose key the last one shows. objects: the owner objects at two of the
    new witnesses, and not at the centre. redated: the centre announces again under the new
    roster, as it should."""
    o = objected(D, holders=0, heedless=not redated)
    w, p = o.w, o.p
    Env.now += 3 * DAY
    new = [D.witness(104 + i) for i in range(4)]
    next_manifest(w, new)
    expect("counted from their first signature", [x.m.noticed[(p.cid, o.site)][1] for x in new], [Env.now] * 4)
    expect("the old roster signed it before its date: no call", [x.m.settled for x in new], [set()] * 4)
    first = Env.now
    expect("the centre is to announce again", (p.sites[o.site]["pending"]["start"], p.sites[o.site]["pending"].get("again")), (o.due, True))
    if not redated:
        del p.sites[o.site]["pending"]["again"]
    Env.now += 3600
    p.publish(new)
    date = p.sites[o.site]["pending"]["start"]
    expect("the date", date, Env.now + WAIT if redated else o.due)
    if objects:
        for x in new[:2]:
            x.hear_withdrawal(p.cid, o.a.objects(o.b, date))
    out = []
    for at in (o.due, max(first + WAIT, date), max(first + WAIT, date) + 3600, max(first + WAIT, date) + 7200):
        Env.now = at
        if redated:
            p.hear(new)
        out.append(len(signed_by(p.publish(new))))
    return out, {o.them: "theirs", o.mine: "the owner's"}[shows(p.snapshots[-1], o.site)[0]]


@flow
def a_new_roster_counts_for_itself(D):
    """`test_a_new_roster_counts_for_itself` (10.6): "A witness counts from its own first
    signature, and the owner objects to the new witnesses." 10.7: "A centre that takes a new
    manifest announces again, in its next snapshot, whatever is not yet due." The centre asks
    each witness what objection it holds before it publishes."""
    expect("at the new date a last call, an hour on the change", counted_by_the_new_roster(D, objects=False), ([4, 4, 4, 4], "theirs"))
    expect("the owner objects at two new witnesses, and the centre gives way", counted_by_the_new_roster(D, objects=True), ([4, 4, 4, 4], "the owner's"))
    expect("a centre that keeps the old date", counted_by_the_new_roster(D, objects=False, redated=False), ([0, 4, 4, 4], "theirs"))
    expect("and in that week the owner has objected", counted_by_the_new_roster(D, objects=True, redated=False), ([0, 2, 2, 2], "theirs"))
    # A manifest that names the same witnesses is a new manifest all the same.
    o = objected(D, holders=0, heedless=False)
    w, p = o.w, o.p
    Env.now += 3 * DAY
    p.learn(w.manifest, w.policy)                              # the manifest it holds, handed to it again, is no new one
    expect("no new manifest", "again" in p.sites[o.site]["pending"], False)
    next_manifest(w, w.wits)
    expect("each counts from its next signature", (p.sites[o.site]["pending"].get("again"), [x.m.noticed[(p.cid, o.site)][1] for x in w.wits]),
           (True, [Env.now] * 4))
    Env.now += 3600
    expect("who signed", signed_by(p.publish(w.wits)), ALL)
    date = p.sites[o.site]["pending"]["start"]
    expect("announced again", (date, p.sites[o.site]["pending"]["dates"]), (Env.now + WAIT, [o.due]))
    Env.now = date + 3600
    s = p.publish(w.wits)
    expect("the call", (signed_by(s), shows(s, o.site)[0]), (ALL, o.mine))
    Env.now += 3600
    s = p.publish(w.wits)
    expect("the change", (signed_by(s), shows(s, o.site)[0]), (ALL, o.them))


@flow
def a_new_witness_without_the_manifest_before(D):
    """10.6: a witness that does not hold the manifest before starts no centre the roster before
    knew. 10.5: "A witness that has not started the centre under its manifest starts it by
    catching up (10.6).\""""
    w = world(D)
    Owner(D).register(w)
    p = w.pubs[0]
    publish(w)
    old, new = list(w.wits), D.witness(104)
    next_manifest(w, old[:3] + [new], begin=False, resign=False, orphans=[new])
    expect("no manifest before", refused(lambda: new.begin(p.cid, w.seals[p.cid], p.snapshots)), "the manifest before is needed to start")
    expect("not started", refused(lambda: new.countersign(*args(p.snapshots[-1]))), "the roster before has not sealed this centre")
    begin_all(w, old)
    s = publish(w)[0]
    expect("who signed", signed_by(s), [100, 101, 102])
    new.catch_up(p.cid, s, p.snapshots)
    expect("started, on its own roster's signatures", (p.cid in new.m.open, new.m.floor[p.cid], new.mine(p.cid).checked), (True, head_of(s), 2))
    expect("who signed", signed_by(publish(w)[0]), [100, 101, 102, 104])


@flow
def what_a_seal_says(D):
    """`test_what_a_seal_says` (10.6): "A seal that cannot be read, has no second part, or has a
    list that is not empty MUST be treated as a seal that was not given. It is not counted, and
    it stops nobody." What a witness took on the old roster's word "it serves nothing for that
    centre until it signs, and it counts from that signature"."""
    o = objected(D, holders=2)
    w, p = o.w, o.p
    old, new = new_roster(w)
    head, m2, x = head_of(p.snapshots[-1]), w.manifest[0], new[0]
    for seal in w.seals[p.cid]:
        more = l5.parse_seal_more(seal[4])
        expect("what a seal says", (more["notices"], more["withdrawals"], more["checked"]), ([], [], head))
    loud = [seal_of(y, m2, p.cid, head, checked=head, withdrawals=[o.heard]) for y in old[:2]]
    noted = seal_of(old[2], m2, p.cid, head, checked=head, notices=[(o.site, o.them, o.due, 0)])
    plain = [s for s in w.seals[p.cid] if s[0] in (old[2].wid, old[3].wid)]
    expect("two seals that carry an objection", refused(lambda: x.begin(p.cid, loud + plain, p.snapshots)), FEW)
    expect("one that carries a count", refused(lambda: x.begin(p.cid, loud[:1] + [noted] + plain[1:], p.snapshots)), FEW)
    more = b"\x07" * 9
    unread = (old[0].wid, head[0], head[1], l5.sign(old[0].key, "MC1 seal", l5.Witness._sealed(m2, p.cid, head[0], head[1], more)), more)
    expect("one that cannot be read", refused(lambda: x.begin(p.cid, [unread] + plain, p.snapshots)), FEW)
    # the snapshot to compare from comes with the seals, or nothing starts
    expect("no snapshot", refused(lambda: x.begin(p.cid, w.seals[p.cid], [])), NO_BASE)
    expect("without its leaves", refused(lambda: x.begin(p.cid, w.seals[p.cid], [dict(s, leaves=None) for s in p.snapshots])), GONE)
    expect("nothing started", (p.cid in x.m.open, p.cid in x.m.last, x.mine(p.cid).checked), (False, False, 0))
    x.begin(p.cid, loud + w.seals[p.cid], p.snapshots)        # four that say no more: the two are not missed
    expect("what it holds", (x.m.withdrawn, x.m.noticed, x.m.last[p.cid]["seq"]), ({}, {}, head[0]))
    # what it took on the old roster's word it does not serve: it has signed nothing
    expect("it serves nothing", refused(lambda: x.m.latest(p.cid)), UNSIGNED)
    x.countersign(*args(p.snapshots[-1]))
    expect("it serves its signature", x.m.latest(p.cid)["wsigs"][0][0], x.wid)
    expect("and counts from that signature", x.m.noticed[(p.cid, o.site)], (o.them, Env.now, o.due))
    # a seal that says more names a head nobody ever saw: it stops nobody
    y = new[1]
    y.begin(p.cid, [seal_of(old[0], m2, p.cid, (9, rand(64)), checked=head, withdrawals=[o.heard])] + w.seals[p.cid], p.snapshots)
    expect("where it stands", (y.m._head(p.cid), y.m.withdrawn), (head, {}))


def lost_at_handover(D, sealer):
    """`lost_at_handover` of model/test_l5.py. Two honest witnesses of four hold the owner's
    objection, and refuse the change the centre makes at its date. One witness seals the
    changed snapshot as where it stopped: the dishonest one, or an honest one that never heard
    the objection and signed alone. Then the roster changes. Returns who of the new roster
    signs the next snapshot, and what the first of them says of it."""
    o = objected(D, holders=2)
    w, p = o.w, o.p
    w0, w1, w2, w3 = w.wits
    Env.now = o.due
    change = p.publish()
    expect("the two that heard", [said(lambda x=x: x.countersign(*args(change), p.snapshots)) for x in (w0, w1)], [WITHDRAWN] * 2)
    if sealer == "honest":
        change["wsigs"] = [w2.countersign(*args(change), p.snapshots)]
    old, new = new_roster(w)
    seals = list(w.seals[p.cid])
    if sealer == "dishonest":
        lie = seal_of(w3, w.manifest[0], p.cid, head_of(change), checked=head_of(p.snapshots[-2]))
        seals = [lie] + [s for s in seals if s[0] != w3.wid]
    for x in new:
        x.begin(p.cid, seals, p.snapshots)
    expect("where they compare from, and go on from", [(x.m.last[p.cid]["seq"], x.m._head(p.cid)) for x in new],
           [(head_of(change)[0] - 1, head_of(change))] * 4)
    Env.now += 3600
    nxt = p.publish(new)
    expect("the change is in it", shows(nxt, o.site)[0], o.them)
    return signed_by(nxt), said(lambda: new[0].countersign(*args(nxt), p.snapshots))


def stale_restart(D):
    """`stale_restart` of model/test_l5.py. A replacement is announced and all four sign. The
    roster changes, and the new witnesses are started from that registry. One old witness has
    not heard of the manifest and goes on signing. The centre withdraws the announcement,
    makes it again with the same key and date in a snapshot it shows nobody, and shows that to
    the lagging witness a minute before the date. That witness then seals, and the new
    witnesses, which have signed nothing, are started again. Returns who of them signs the
    change at its date."""
    w = world(D)
    a, b = Owner(D), Owner(D)
    a.register(w)
    p = w.pubs[0]
    late, w1, away, liar = w.wits
    publish(w)
    b.announce(p)
    due = p.sites[a.site_id]["pending"]["start"] = Env.now + 3600 + WAIT + 2 * 3600
    expect("who signed", signed_by(publish(w)[0]), ALL)
    held = copy.deepcopy(p.sites[a.site_id]["pending"])
    m1, pol1 = w.manifest, w.policy
    old, new = new_roster(w, hear=[w1, away, liar])
    m2 = w.manifest
    p.learn(m1, pol1)                                          # the centre goes on naming the first manifest, as it may
    first = list(w.seals[p.cid])
    for x in new:
        x.begin(p.cid, first, p.snapshots)
    expect("where they start", [x.m.last[p.cid]["seq"] for x in new], [2] * 4)
    p.sites[a.site_id]["pending"] = None
    Env.now += 3600
    expect("withdrawn", signed_by(p.publish([late])), [100])
    Env.now = due - WAIT
    p.sites[a.site_id]["pending"] = copy.deepcopy(held)
    p.publish()                                                # announced again: the same key, the same date
    Env.now = due - 60
    five = p.publish([late])
    expect("shown a minute before the date", (shows(five, a.site_id)[1:], signed_by(five)), ((ih(b), due), [100]))
    five["wsigs"].append(liar.m._signed(five["bytes"]))
    Env.now += 10
    lie = seal_of(liar, m2[0], p.cid, head_of(five), checked=head_of(five))
    second = [late.take_manifest(*m2)[p.cid], lie] + [s for s in first if s[0] == w1.wid]
    for x in new:
        x.begin(p.cid, second, p.snapshots)
    expect("started again: where they compare from, and go on from", [(x.m.last[p.cid]["seq"], x.m._head(p.cid)[0]) for x in new], [(2, 5)] * 4)
    Env.now = due
    p.learn(m2, w.policy)
    p.sites[a.site_id]["pending"] = copy.deepcopy(held)        # this centre keeps the date
    change = p.publish(new)
    expect("the change is made", shows(change, a.site_id)[0], ih(b))
    return signed_by(change), said(lambda: new[0].countersign(*args(change), p.snapshots))


def left_behind(D, how):
    """`left_behind` of model/test_l5.py. A witness of both rosters that was away. "pruned": for
    longer than the centre keeps leaves. "changed": while a replacement was announced and, a
    week on, made, witnessed by the other three. The fourth witness of the new roster signs
    nothing. Returns who signs each of the two snapshots after the hand-over."""
    w = world(D)
    a, b = Owner(D), Owner(D)
    a.register(w)
    p = w.pubs[0]
    publish(w)
    w0, w1, away, w3 = w.wits
    shown = None
    if how == "pruned":
        for _ in range(4):
            Env.now += 3 * DAY
            expect("who signed", signed_by(p.publish([w0, w1, w3])), [100, 101, 103])
        shown = [dict(x, leaves=None) for x in p.snapshots[:-1]] + p.snapshots[-1:]     # what a centre need not keep (10.5)
    else:
        b.announce(p)
        Env.now += 3600
        p.publish([w0, w1, w3])
        Env.now = p.sites[a.site_id]["pending"]["start"]
        s = p.publish([w0, w1, w3])
        expect("the change", (signed_by(s), shows(s, a.site_id)[0]), ([100, 101, 103], ih(b)))
    bad = D.witness(104)
    next_manifest(w, [w0, w1, away, bad], hear=[w0, w1, away, w3, bad], begin=False, resign=False)
    for x in (w0, w1, away):
        x.begin(p.cid, w.seals[p.cid], shown or p.snapshots)
    expect("moved to where the others stand", (away.m.last[p.cid]["seq"], away.mine(p.cid).checked), (len(p.snapshots),) * 2)
    out = []
    for _ in range(2):
        Env.now += 3600
        out.append(signed_by(p.publish([w0, w1, away])))
    return out


def raced(D, then, cut=True):
    """`raced` of model/test_l5.py. Two new witnesses are reached first by a dishonest witness of
    the old roster, with the witness signatures cut off the snapshots, and start from a
    registry older than a lawful change. then: "the centre" reaches them next with all the
    seals, or "a manifest" for the same roster is issued before it does. Returns who signs the
    centre's next snapshot. cut=False: the dishonest witness leaves the signatures on, and
    returns where the two start."""
    w = world(D)
    a, b = Owner(D), Owner(D)
    a.register(w)
    p, ws = w.pubs[0], w.wits
    s1 = publish(w)[0]
    b.announce(p)
    Env.now += 3600
    p.publish([ws[0], ws[1], ws[3]])
    Env.now = p.sites[a.site_id]["pending"]["start"]
    s3 = p.publish([ws[0], ws[1], ws[3]])
    expect("who signed the change", signed_by(s3), [100, 101, 103])
    old, new = new_roster(w)
    by = {s[0]: s for s in w.seals[p.cid]}
    lie = seal_of(ws[3], w.manifest[0], p.cid, head_of(s3), checked=head_of(s1))
    shown = [p.snapshots[0]] + [dict(x, wsigs=[]) for x in p.snapshots[1:]] if cut else p.snapshots
    for x in new[:2]:
        x.begin(p.cid, [by[100], by[102], lie], shown)
    if not cut:
        return [(x.m.last[p.cid]["seq"], x.mine(p.cid).checked) for x in new[:2]]
    for x in new[2:]:
        x.begin(p.cid, w.seals[p.cid], p.snapshots)
    expect("where each compares from", [x.m.last[p.cid]["seq"] for x in new], [1, 1, 3, 3])
    Env.now += 3600
    expect("who signed", signed_by(p.publish(new)), [106, 107])
    if then == "a manifest":
        next_manifest(w, new, begin=False, resign=False)
    for x in new:
        x.begin(p.cid, w.seals[p.cid], p.snapshots)
    Env.now += 3600
    return signed_by(p.publish(new))


def restarted(D):
    """`restarted` of model/test_l5.py. One owner asks for a new replacement each hour. After the
    hand-over a dishonest witness of the old roster starts a new witness six times, each time
    one snapshot further on, and the owner objects each time. Returns how many objections the
    witness then holds, and where each of the two compares from."""
    w = world(D)
    a = Owner(D)
    a.register(w)
    p = w.pubs[0]
    cur0, cur1, lag, liar = w.wits
    publish(w)
    shown = {}
    for i in range(7):
        b = Owner(D)
        b.announce(p)
        Env.now += 3600
        s = p.publish(w.wits if i == 0 else [cur0, cur1, liar])
        shown[l5.parse_snapshot(s["bytes"])["seq"]] = (b, p.sites[a.site_id]["pending"]["start"])
    old, new = new_roster(w)
    by = {s[0]: s for s in w.seals[p.cid]}
    head, x = head_of(p.snapshots[-1]), new[0]
    cut = [dict(s, wsigs=[]) for s in p.snapshots]
    for seq in range(2, 8):
        lie = seal_of(liar, w.manifest[0], p.cid, head, checked=head_of(p.snapshots[seq - 1]))
        x.begin(p.cid, [by[cur1.wid], lie, by[cur0.wid]], cut)
        at = x.m.last[p.cid]["seq"]
        expect("where it is moved to", at, seq)
        x.hear_withdrawal(p.cid, a.objects(*shown[at]))
        expect("the objection it holds is to what its registry shows", list(x.m.withdrawn), [(p.cid, a.site_id, ih(a), ih(shown[at][0]), shown[at][1])])
    return len(x.m.withdrawn), x.m.last[p.cid]["seq"], x.mine(p.cid).checked, x.mine(p.cid).objections


@flow
def a_roster_hands_over_where_it_stopped(D):
    """`test_a_roster_hands_over_where_it_stopped` (10.6): "The base is the newest snapshot on
    the head's history that a quorum of the roster before stands behind." "A witness that is
    moved has left a gap, as one that catches up has." No count and no objection comes in a
    seal."""
    # an objection that two honest witnesses hold, and a head that already makes the change
    expect("sealed by a dishonest witness", lost_at_handover(D, "dishonest"), ([], NOT_SERVED))
    expect("sealed by an honest one that signed alone", lost_at_handover(D, "honest"), ([], NOT_SERVED))
    # a count kept from a first start, across a withdrawal the witness never saw
    expect("started again", stale_restart(D), ([], NOT_SERVED))
    # a witness of both rosters that fell behind
    expect("pruned", left_behind(D, "pruned"), [[100, 101, 102]] * 2)
    expect("changed", left_behind(D, "changed"), [[100, 101, 102]] * 2)
    # objections, start after start
    expect("started six times", restarted(D), (1, 7, 7, 1))


@flow
def a_witness_is_started_twice(D):
    """`raced`, and the end of `test_a_witness_started_twice` (10.6): "A witness that has started
    a centre under its manifest, and has signed nothing for that centre since, takes a later
    `WitnessStart` as it took the first." "Once it has signed for the centre under its
    manifest, a `WitnessStart` changes nothing.\""""
    # a start that a dishonest old witness won the race for is put right by the centre's own
    expect("the centre reaches them next", raced(D, then="the centre"), NEW)
    expect("a quorum's signatures say more than three seals", raced(D, then=None, cut=False), [(3, 3)] * 2)
    # LIMIT (10.6). If the next manifest comes first, the roster before is these same
    # witnesses, and fewer than a quorum of them stand past the change.
    expect("a manifest comes first", raced(D, then="a manifest"), [106, 107])
    w, p, two, old, new = handed_over(D)
    x = new[0]
    x.begin(p.cid, w.seals[p.cid], p.snapshots)
    x.begin(p.cid, w.seals[p.cid], p.snapshots[:1] + [dict(two, wsigs=[])])
    expect("where it stands", (x.m.last[p.cid]["seq"], x.m._head(p.cid)), (2, head_of(two)))
    x.restart()
    Env.now += 3600
    expect("who signed", signed_by(p.publish([x])), [104])
    x.begin(p.cid, [], [])
    x.begin(p.cid, w.seals[p.cid], p.snapshots)
    expect("where it stands", (x.m.last[p.cid]["seq"], x.mine(p.cid).checked), (3, 3))


@flow
def a_centre_that_was_started_at_once(D):
    """10.6: "A witness starts a centre at once if the manifest it holds is the first, if the
    manifest before did not name that centre, or if the manifest before named no witnesses."
    A `WitnessStart` for such a centre changes nothing in either witness. The Rust witness
    says the centre is started. The model's looks for the manifest before or for the seals of
    a roster that never signed for the centre, and says what it lacks."""
    w = world(D)
    p, x = w.pubs[0], w.wits[0]
    expect("under the first manifest", refused(lambda: x.begin(p.cid, [], [])), "the manifest before is needed to start")
    publish(w)
    x.begin(p.cid, [], [])                                     # and once it has signed
    # the next manifest names a second centre
    q = l5.Publisher(mc.Centre(2), operator=2)
    q.heedless = True
    D.pubs.append(q)
    w.pubs.append(q)
    q.learn(w.manifest, w.policy)
    next_manifest(w, centres=[(z.cid, z.operator, ACTIVE, z.key) for z in w.pubs], resign=False)
    expect("which each has started", [sorted(y.m.open) == [p.cid, q.cid] for y in w.wits], [True] * 4)
    expect("a start for the new centre", refused(lambda: x.begin(q.cid, [], [])), FEW)
    for snap in publish(w):
        expect("who signed", signed_by(snap), ALL)
    x.begin(q.cid, [], [])


@flow
def two_seals_from_one_witness(D):
    """A new witness is handed two different seals from one witness of the roster before."""
    w = world(D)
    Owner(D).register(w)
    p = w.pubs[0]
    publish(w)
    publish(w)
    old, new = list(w.wits), D.witness(104)
    next_manifest(w, old[:3] + [new], begin=False, resign=False)
    seals, snaps = w.seals[p.cid], p.snapshots
    second = seal_of(old[0], w.manifest[0], p.cid, (1, H(snaps[0]["bytes"])), (1, H(snaps[0]["bytes"])))
    # 10.6: "where two seals of one witness for one centre remain and differ, neither is counted"
    for given in ([seals[0], seals[1], seals[2], second], [second, seals[0], seals[1], seals[2]]):
        expect("two seals that differ, and two more", refused(lambda: new.begin(p.cid, given, snaps)), FEW)
        expect("not started", (p.cid in new.m.open, new.view(p.cid)["started"]), (False, "0"))
    # "The same seal given twice is one seal."
    new.begin(p.cid, [seals[0], seals[1], seals[2], seals[0], seals[1]], snaps)
    expect("started", (p.cid in new.m.open, new.view(p.cid)["started"], new.m._head(p.cid)), (True, "1", head_of(snaps[-1])))


@flow
def a_sealed_head_past_the_registry_a_new_witness_starts_from(D):
    """One witness of the old roster signed a snapshot the others did not see. Its seal names
    that head. A new witness starts from the snapshot a quorum stands behind, and is bound to
    the later head (10.6, and rule 4)."""
    w = world(D)
    Owner(D).register(w)
    p = w.pubs[0]
    publish(w)
    s2 = publish(w)[0]
    s3 = publish(w, wits=w.wits[3:])[0]
    old, new = list(w.wits), D.witness(104)
    next_manifest(w, old[:3] + [new], begin=False, resign=False)
    begin_all(w)
    expect("where it starts", (new.m.last[p.cid]["seq"], new.m._head(p.cid)[0]), (2, 3))
    # `test_signing_again`: it is not signed if it is older than where the roster before stopped
    expect("the snapshot it starts from", refused(lambda: new.countersign(*args(s2))), "older than where the roster before stopped")
    p.countersigned(s3, w.wits)
    expect("under the new manifest", sum(1 for wid, sig in s3["wsigs"] if D.T.wsig(s3["bytes"], sig)[0] == w.manifest[0]), 4)
    expect("who signed", signed_by(publish(w)[0]), [100, 101, 102, 104])


@flow
def a_centre_changes_its_key_with_the_roster(D):
    """A manifest gives a centre a new snapshot key and the roster a new witness at once. The
    newest snapshot was signed by the old key. A witness signs it again, under the new manifest,
    once the new key has signed it (rule 3)."""
    w = world(D)
    Owner(D).register(w)
    p = w.pubs[0]
    publish(w)
    publish(w)
    old, new, key = list(w.wits), D.witness(104), rand(32)
    next_manifest(w, old[:3] + [new], centres=[(p.cid, p.operator, ACTIVE, key)], begin=False, resign=False)
    p.key = key
    begin_all(w)
    s = p.snapshots[-1]
    for x in w.wits:
        expect("signed by the old key", refused(lambda: x.countersign(*args(s))), "signature")
    s["sig"] = l5.sign(key, "MC1 snapshot", s["bytes"])
    p.countersigned(s, w.wits)
    expect("under the new manifest", sum(1 for wid, sig in s["wsigs"] if D.T.wsig(s["bytes"], sig)[0] == w.manifest[0]), 4)
    expect("who signed", signed_by(publish(w)[0]), [100, 101, 102, 104])
    # `test_a_centre_changes_its_key_with_the_roster`: a whole new roster, and a second one
    # before the centre has published under its new key
    w = world(D)
    p = w.pubs[0]
    publish(w)
    p.key = rand(32)
    next_manifest(w, [D.witness(104 + i) for i in range(4)], centres=[(p.cid, p.operator, ACTIVE, p.key)], resign=False)
    next_manifest(w, [D.witness(108 + i) for i in range(4)], resign=False)
    expect("who signed", signed_by(publish(w)[0]), [108, 109, 110, 111])


@flow
def one_seal_stops_nobody(D):
    """`one_seal`: three of four seal honestly, at the centre's second snapshot. The fourth seals
    a head nobody ever saw, and then a snapshot it made itself on top of the second. Neither
    seal is counted, and the roster goes on from the second (10.6, item 2)."""
    for kind in ("made up", "built"):
        w, p, two, old, new = handed_over(D)
        honest = [s for s in w.seals[p.cid] if s[0] != old[3].wid]
        first, extra = head_of(p.snapshots[0]), []
        if kind == "made up":
            head = (9, rand(64))
        else:
            Env.now += 60
            built = forge(p, key=rand(32))                     # on the real head, and not the centre's
            head, extra = head_of(built), [built]
        liar = seal_of(old[3], w.manifest[0], p.cid, head, first)
        for x in new:
            x.begin(p.cid, [liar] + honest, p.snapshots + extra)
        expect("where they go on from", [x.m._head(p.cid)[0] for x in new], [2, 2, 2, 2])
        expect("who signed", signed_by(publish(w)[0]), NEW)


@flow
def a_seal_names_a_second_snapshot_the_centre_signed(D):
    """`one_seal`, "fork": the fourth witness seals a second snapshot the centre signed under
    number 2, and nothing starts (10.6, item 3). A new witness has checked no snapshot of this
    centre's itself, and is not stopped: shown the seals of the others alone, it starts."""
    w, p, two, old, new = handed_over(D)
    honest = [s for s in w.seals[p.cid] if s[0] != old[3].wid]
    Env.now += 1
    twin = forge(p, base=p.snapshots[0])
    liar = seal_of(old[3], w.manifest[0], p.cid, head_of(twin), head_of(p.snapshots[0]))
    x = new[0]
    expect("a fork", refused(lambda: x.begin(p.cid, [liar] + honest, p.snapshots + [twin])), ONE_HISTORY)
    expect("neither has stopped", (p.cid in x.reader.stopped, x.mine(p.cid).stopped), (False, False))
    # the twin shown without the centre's signature is one witness's word
    y = new[1]
    y.begin(p.cid, [liar] + honest, p.snapshots + [dict(twin, sig=None)])
    expect("where it goes on from", y.m._head(p.cid), head_of(two))
    for z in [x] + new[2:]:
        z.begin(p.cid, honest, p.snapshots)
    expect("who signed", signed_by(publish(w)[0]), NEW)


@flow
def a_seal_names_a_second_first_snapshot(D):
    """10.6, item 3, "the head's own number or any below it": the fourth witness seals a second
    snapshot the centre signed under number 1. Nothing starts, and nobody is stopped. `one_seal`
    of model/test_l5.py, kind "fork below"."""
    w, p, two, old, new = handed_over(D)
    honest = [s for s in w.seals[p.cid] if s[0] != old[3].wid]
    one = l5.parse_snapshot(p.snapshots[0]["bytes"])
    twin = forge(p, base=p.snapshots[0], seq=1, prev=Z64, time=one["time"] + 1)
    liar = seal_of(old[3], w.manifest[0], p.cid, head_of(twin), head_of(twin))
    x, y = new[:2]
    expect("shown both", refused(lambda: x.begin(p.cid, [liar] + honest, p.snapshots + [twin])), ONE_HISTORY)
    expect("neither has stopped", (p.cid in x.reader.stopped, x.mine(p.cid).stopped), (False, False))
    expect("neither has started", (p.cid in x.m.open, x.view(p.cid)["started"]), (False, "0"))
    y.begin(p.cid, [liar] + honest, p.snapshots)               # the second is not shown: one witness's word
    expect("where it goes on from", y.m._head(p.cid), head_of(two))


@flow
def the_head_is_never_older_than_a_snapshot_a_quorum_signed(D):
    """The second half of `test_one_seal_stops_nobody`: three sign the second snapshot, one of
    them dishonest. Its seal names the first. A new witness shown that seal and two honest ones
    goes on from the second, and cannot be made to pass it over."""
    w = world(D)
    p = w.pubs[0]
    publish(w)
    Env.now += 3600
    two = p.publish([w.wits[0], w.wits[1], w.wits[3]])
    expect("who signed", signed_by(two), [100, 101, 103])
    old, new = new_roster(w)
    one = head_of(p.snapshots[0])
    by = {s[0]: s for s in w.seals[p.cid]}
    shown = [by[101], by[102], seal_of(old[3], w.manifest[0], p.cid, one, one)]
    new[0].begin(p.cid, shown, p.snapshots)
    expect("where it goes on from", new[0].m._head(p.cid), head_of(two))
    expect("kept from the second snapshot", refused(lambda: new[1].begin(p.cid, shown, p.snapshots[:1])), ONE_HISTORY)
    # with two dishonest it can, which is the limit of three of four
    both = [seal_of(old[1], w.manifest[0], p.cid, one, one), by[102], seal_of(old[3], w.manifest[0], p.cid, one, one)]
    for x in new[1:]:
        x.begin(p.cid, both, p.snapshots[:1])
        expect("where it goes on from", x.m._head(p.cid), one)
    Env.now += 3600
    twin = forge(p, base=p.snapshots[0])
    p.countersigned(twin, new[1:])
    expect("who signed the second history", signed_by(twin), [105, 106, 107])


@flow
def signing_again(D):
    """`test_signing_again` (10.5): "The snapshot may be one it signed under the manifest
    before, one it caught up to, or one it took on the old roster's word (10.6), and it may be
    days old." A signature made under one manifest is not served under the next."""
    w = world(D)
    Owner(D).register(w)
    p = w.pubs[0]
    one = publish(w)[0]
    old, new = new_roster(w)
    for x in new:
        x.begin(p.cid, w.seals[p.cid], p.snapshots)
    Env.now += 10 * DAY
    for x in new:
        expect("its signature", x.countersign(*args(one))[0], x.wid)
    expect("who signed", signed_by(publish(w)[0]), NEW)
    # what a witness serves after a change of manifest
    w = world(D)
    p = w.pubs[0]
    publish(w)
    x = w.wits[0]
    expect("it serves its signature", x.m.latest(p.cid)["wsigs"], [x.m._signed(p.snapshots[-1]["bytes"])])
    next_manifest(w, begin=False, resign=False)
    expect("not the one it made under the manifest before", refused(lambda: x.m.latest(p.cid)), UNSIGNED)
    x.begin(p.cid, w.seals[p.cid], p.snapshots)
    Env.now += 2 * DAY
    x.countersign(*args(p.snapshots[-1]))
    expect("the one it made under this manifest", x.m.latest(p.cid)["wsigs"], [x.m._signed(p.snapshots[-1]["bytes"])])


def called_then_handed_over(D, objector=False):
    """`called_then_handed_over` of model/test_l5.py. An honest centre and four honest witnesses.
    Three sign the last call, an hour past the date. The centre makes the change. Before any
    witness is shown it, the roster changes: to four new witnesses, or, with `objector`, to two
    of the old ones, the fourth, and a new one. Returns what each of the new roster says of the
    change. objector: the fourth witness holds the owner's objection, made in time, and is not
    shown the call."""
    o = objected(D, holders=0, heedless=False)
    w, p = o.w, o.p
    w0, w1, w2, w3 = w.wits
    Env.now = o.due + 3600
    if objector:
        w3.hear_withdrawal(p.cid, o.heard)
    call = p.publish([w0, w1, w2])
    expect("the call", (signed_by(call), shows(call, o.site)[:2]), ([100, 101, 102], (o.mine, o.them)))
    Env.now += 3600
    change = p.publish()                                       # made, and shown to nobody yet
    expect("the change is made", shows(change, o.site)[0], o.them)
    after = [w0, w1, w3, D.witness(104)] if objector else [D.witness(104 + i) for i in range(4)]
    next_manifest(w, after, hear=w.wits + [x for x in after if x not in w.wits], resign=False)
    expect("the call is the newest a quorum stands behind", [x.m.last[p.cid]["seq"] for x in after], [head_of(call)[0]] * 4)
    expect("settled for each, and no objection held", [(x.m.settled, x.m.withdrawn, x.mine(p.cid).settled) for x in after], [({o.key}, {}, 1)] * 4)
    # asked for the call it was moved to, a witness signs it for itself: rule 14 is asked, and the call is settled
    expect("its signature on the call", after[3].countersign(*args(call))[0], after[3].wid)
    Env.now += 60
    return [said(lambda x=x: x.countersign(*args(change), p.snapshots)) for x in after]


@flow
def a_call_outlives_its_roster(D):
    """`test_a_call_outlives_its_roster` (10.6). A last call that a quorum of the roster before
    signed, under their manifest, on the history a witness goes on from, settles the
    announcement for it if the registry it holds still shows it. No roster earlier than the
    one before is asked."""
    expect("four new witnesses", called_then_handed_over(D), [None] * 4)
    expect("one that held an objection", called_then_handed_over(D, objector=True), [None] * 4)
    # it takes a quorum's signatures: what the seals say they checked is no call
    o = objected(D, holders=0, heedless=False)
    w, p = o.w, o.p
    w0, w1, w2, w3 = w.wits
    Env.now = o.due + 3600
    call = p.publish([w0, w1])
    expect("two sign past the date", signed_by(call), [100, 101])
    Env.now += 3600
    p.heedless = True
    change = p.publish()                                       # a centre that does not wait for the third
    old, new = new_roster(w)
    lie = seal_of(w3, w.manifest[0], p.cid, head_of(change), checked=head_of(call))
    seals = [lie] + [s for s in w.seals[p.cid] if s[0] in (w0.wid, w1.wid)]
    for x in new:
        x.begin(p.cid, seals, p.snapshots)
    expect("where they stand", [(x.m.last[p.cid]["seq"], x.m.settled) for x in new], [(head_of(call)[0], set())] * 4)
    expect("the change", [said(lambda x=x: x.countersign(*args(change), p.snapshots)) for x in new], [NOT_SERVED] * 4)
    # Asked for the snapshot it was moved to, a witness makes its first signature under its
    # manifest, and rule 14 is asked of it: here of a call that two signed and a third says it checked.
    o = objected(D, holders=0, heedless=False)
    w, p = o.w, o.p
    w0, w1, w2, w3 = w.wits
    Env.now = o.due + 3600
    call = p.publish([w0, w1])
    old, new = new_roster(w)
    lie = seal_of(w2, w.manifest[0], p.cid, head_of(call), checked=head_of(call))
    x = new[0]
    x.begin(p.cid, [lie] + [s for s in w.seals[p.cid] if s[0] in (w0.wid, w1.wid)], p.snapshots)
    expect("where it stands", (x.m.last[p.cid]["seq"], x.m._head(p.cid), x.m.settled), (head_of(call)[0], head_of(call), set()))
    expect("asked to sign the call for itself", refused(lambda: x.countersign(*args(call))), NOT_SERVED)
    expect("refused: it counts nothing", (x.m.noticed, x.mine(p.cid).since), ({}, {}))
    # ... and of the roster before: a signature under any other manifest is not counted
    o = objected(D, holders=0, heedless=False)
    w, p = o.w, o.p
    Env.now = o.due + 3600
    p.publish(w.wits)
    new = [D.witness(104 + i) for i in range(4)]
    next_manifest(w, new, resign=False)
    expect("settled by the call of the roster before", [x.m.settled for x in new], [{o.key}] * 4)
    later = [D.witness(108 + i) for i in range(4)]
    next_manifest(w, later, resign=False)
    expect("the roster between signed nothing", [x.m.settled for x in later], [set()] * 4)
    # The centre counts a call under the manifest it holds, and has none. It calls again. No
    # witness of this roster can answer, and the centre announces again in its next snapshot.
    pending = p.sites[o.site]["pending"]
    expect("the centre has no call", (pending["start"], p._called(pending)), (o.due, False))
    for x in later:
        x.begin(p.cid, w.seals[p.cid], p.snapshots)
    Env.now += 3600
    s = p.publish(later)
    expect("called again", (signed_by(s), shows(s, o.site)[:2]), ([], (o.mine, o.them)))
    expect("rule 14", refused(lambda: later[0].countersign(*args(s), p.snapshots)), NOT_SERVED)
    Env.now += 3600
    again = p.publish(later)
    expect("announced again", (signed_by(again), shows(again, o.site)[:2]), ([108, 109, 110, 111], (o.mine, o.them)))
    expect("the new date", (pending["start"], pending["dates"]), (Env.now + WAIT, [o.due]))
    # a centre that had not yet made the change, and keeps the date: the new roster signs the
    # call for itself, on the old one's, and then the change
    o = objected(D, holders=0, heedless=False)
    w, p = o.w, o.p
    Env.now = o.due + 3600
    p.publish(w.wits)
    new = [D.witness(104 + i) for i in range(4)]
    next_manifest(w, new, resign=False)
    Env.now += 3600
    s = p.publish(new)
    expect("the call, again", (signed_by(s), shows(s, o.site)[:2]), (NEW, (o.mine, o.them)))
    expect("too late", refused(lambda: new[0].hear_withdrawal(p.cid, o.heard)), CALLED)
    Env.now += 3600
    s = p.publish(new)
    expect("the change", (signed_by(s), shows(s, o.site)[0]), (NEW, o.them))
    # a call on another history is no call on this one
    o = objected(D, holders=0, heedless=False)
    w, p = o.w, o.p
    w0, w1, w2, w3 = w.wits
    Env.now = o.due + 3600
    real = p.publish([w0, w1, w2])
    twin = sibling(p, real)
    twin["wsigs"] = [x.m._signed(twin["bytes"]) for x in (w0, w1, w2)]     # three witnesses that sign both: outside what layer 5 assumes
    real["wsigs"] = real["wsigs"][:2]
    old, new = new_roster(w)
    for x in new:
        x.begin(p.cid, w.seals[p.cid], [twin] + p.snapshots)
    expect("where they stand", [(x.m.last[p.cid]["hash"], x.m.settled, x.mine(p.cid).settled) for x in new], [(head_of(real)[1], set(), 0)] * 4)


def gap_at_handover(D):
    """`gap_at_handover` of model/test_l5.py. A witness of both rosters counts an announcement,
    and is then away. The centre withdraws the announcement and makes it again: the same key,
    the same date, a week ahead as it must be. Then the roster changes, and the witness is
    moved to where the others stand. Returns what it says of the change at its date."""
    w = world(D)
    a, b = Owner(D), Owner(D)
    a.register(w)
    p = w.pubs[0]
    w0, w1, away, w3 = w.wits
    publish(w)
    b.announce(p)
    due = p.sites[a.site_id]["pending"]["start"] = Env.now + 3600 + 3 * 3600 + WAIT
    expect("announced: all four count from here", signed_by(publish(w)[0]), ALL)
    held = copy.deepcopy(p.sites[a.site_id]["pending"])
    p.sites[a.site_id]["pending"] = None
    Env.now += 3600
    p.publish([w0, w1, w3])                                    # withdrawn
    p.sites[a.site_id]["pending"] = copy.deepcopy(held)
    Env.now = due - WAIT
    expect("made again", signed_by(p.publish([w0, w1, w3])), [100, 101, 103])
    bad = D.witness(104)
    next_manifest(w, [w0, w1, away, bad], hear=[w0, w1, away, w3, bad], resign=False)
    p.sites[a.site_id]["pending"] = copy.deepcopy(held)        # this centre keeps the date
    expect("moved, and counting nothing", (away.m.last[p.cid]["seq"], away.m.noticed, away.mine(p.cid).since), (4, {}, {}))
    Env.now += 3600
    expect("it signs, and counts from here", signed_by(p.publish([w0, w1, away])), [100, 101, 102])
    Env.now = due
    change = p.publish([w0, w1])
    # The two that stayed count from their first signature under the new manifest, as it does.
    expect("the change", (shows(change, a.site_id)[0], signed_by(change)), (ih(b), []))
    return said(lambda: away.countersign(*args(change), p.snapshots))


def a_call_the_centre_went_back_on(D):
    """All four sign a last call. The centre then gives way to the owner, and three sign the
    registry that shows the announcement no longer."""
    o = objected(D, holders=0, heedless=False)
    w, p = o.w, o.p
    Env.now = o.due + 3600
    p.publish(w.wits)
    expect("settled", [x.m.settled for x in w.wits], [{o.key}] * 4)
    p.withdraw(o.heard)                                        # the centre may still give way
    Env.now += 3600
    expect("who signed", signed_by(p.publish(w.wits[1:])), [101, 102, 103])
    expect("a registry that stops showing it ends the call", [x.m.settled for x in w.wits[1:]], [set()] * 3)
    return o


@flow
def what_a_start_keeps(D):
    """`test_what_a_start_keeps` (10.6): "A witness that is moved has left a gap, as one that
    catches up has." 10.5: "A witness that catches up, or is moved forward at a start, keeps
    only what the snapshot it lands on settles." 10.7: an objection "is spent when the witness
    catches up, or is moved at a start, to a registry that does not show the announcement\"."""
    expect("a count from before the gap", gap_at_handover(D), NOT_SERVED)
    # an objection one witness held, to an announcement the centre has since dropped
    o = objected(D, holders=1)
    w, p = o.w, o.p
    w0, w1, w2, w3 = w.wits
    p.sites[o.site]["pending"] = None
    Env.now += 3600
    expect("who signed", signed_by(p.publish([w1, w2, w3])), [101, 102, 103])
    bad = D.witness(104)
    next_manifest(w, [w0, w1, w2, bad], hear=w.wits + [bad], resign=False)
    expect("moved, and the objection spent", (w0.m.last[p.cid]["seq"], w0.m.withdrawn), (3, {}))
    # ... and to one it still shows
    o = objected(D, holders=1)
    w, p = o.w, o.p
    w0, w1, w2, w3 = w.wits
    Env.now += 3600
    expect("who signed", signed_by(p.publish([w1, w2, w3])), [101, 102, 103])
    bad = D.witness(104)
    next_manifest(w, [w0, w1, w2, bad], hear=w.wits + [bad], resign=False)
    expect("moved, and the objection kept", (w0.m.last[p.cid]["seq"], list(w0.m.withdrawn)), (3, [(p.cid, o.site, o.mine, o.them, o.due)]))
    expect("it does not sign what shows the announcement", refused(lambda: w0.countersign(*args(p.snapshots[-1]))), WITHDRAWN)
    # a last call it signed, for an announcement the centre then dropped: caught up across the gap
    o = a_call_the_centre_went_back_on(D)
    w, p, w0 = o.w, o.p, o.w.wits[0]
    w0.catch_up(p.cid, p.snapshots[-1], p.snapshots)
    expect("caught up across the gap", (w0.m.settled, w0.mine(p.cid).settled), (set(), 0))
    # ... and moved at a start
    o = a_call_the_centre_went_back_on(D)
    w, p, w0 = o.w, o.p, o.w.wits[0]
    new = [D.witness(104 + i) for i in range(3)]
    next_manifest(w, [w0] + new, hear=w.wits + new, resign=False)
    expect("moved at a start", (w0.m.last[p.cid]["seq"], w0.m.settled), (head_of(p.snapshots[-1])[0], set()))
    expect("and the call the old roster signed is over", [x.m.settled for x in new], [set()] * 3)


def late_starter(D, both):
    """`late_starter` of model/test_l5.py. A manifest comes while one witness of its roster is
    down: a new one, or with `both` one of the old roster that was a snapshot behind. Another
    of the roster is dishonest. It signs for nine days, so there is a quorum without the late
    one, and then stops. The centre keeps the leaves that 10.5 has it keep. Returns what the
    late witness says to a start from the seals, to a catch-up to the newest witnessed
    snapshot, and who signs after that."""
    w = world(D, heedless=False)
    Owner(D).register(w)
    p = w.pubs[0]
    publish(w)
    w0, w1, w2, w3 = w.wits
    Env.now += 3600
    p.publish([w0, w1, w2] if both else w.wits)
    after = [w0, w1, w3 if both else D.witness(104), D.witness(105)]
    late, bad = after[2], after[3]
    next_manifest(w, after, begin=False, resign=False)
    for x in after[:2] + [bad]:
        x.begin(p.cid, w.seals[p.cid], kept_leaves(p))
    p.countersigned(p.snapshots[-1], after[:2] + [bad])
    for _ in range(9):
        Env.now += DAY
        expect("who signed", signed_by(p.publish(after[:2] + [bad])), [100, 101, 105])
    chain = kept_leaves(p)
    start = said(lambda: late.begin(p.cid, w.seals[p.cid], chain))
    caught = said(lambda: late.catch_up(p.cid, chain[-1], chain))
    expect("it has started, and serves nothing yet", (p.cid in late.m.open, late.mine(p.cid).checked, said(lambda: late.m.latest(p.cid))),
           (True, len(p.snapshots), UNSIGNED))
    Env.now += 3600
    return start, caught, signed_by(p.publish(after[:3]))


@flow
def a_witness_that_starts_late(D):
    """`test_a_witness_that_starts_late` (10.5): "A witness that has not started the centre under
    its manifest starts it by catching up (10.6)." It takes the snapshot as a catch-up is
    taken: on the signatures of a quorum of its own roster, made under the manifest it holds,
    descending from its own last snapshot if it has one."""
    expect("a new witness", late_starter(D, both=False), (GONE, None, [100, 101, 104]))
    expect("a witness of both rosters", late_starter(D, both=True), (GONE, None, [100, 101, 103]))
    # It is its own roster's signatures under the manifest it holds that it starts on, a quorum of them.
    w = world(D)
    Owner(D).register(w)
    p = w.pubs[0]
    first = publish(w)[0]
    old, new = new_roster(w)
    late = new[3]
    expect("the old roster's signatures", refused(lambda: late.catch_up(p.cid, first, p.snapshots)), "too few witnesses")
    for x in new[:3]:
        x.begin(p.cid, w.seals[p.cid], p.snapshots)
    Env.now += 3600
    two = p.publish(new[:2])
    expect("two of its roster", refused(lambda: late.catch_up(p.cid, two, p.snapshots)), "too few witnesses")
    expect("not started", (p.cid in late.m.open, late.view(p.cid)["started"]), (False, "0"))
    expect("asked to sign", refused(lambda: late.countersign(*args(two), p.snapshots)), "the roster before has not sealed this centre")
    p.countersigned(two, new[2:3])
    expect("without its leaves", refused(lambda: late.catch_up(p.cid, dict(two, leaves=None), p.snapshots)), GONE)
    expect("not started", (p.cid in late.m.open, p.cid in late.m.floor, late.view(p.cid)["started"]), (False, False, "0"))
    late.catch_up(p.cid, two, p.snapshots)
    expect("started", (p.cid in late.m.open, late.m.floor[p.cid], late.m.last[p.cid]["seq"], late.view(p.cid)["started"]), (True, head_of(two), 2, "1"))
    # it has signed nothing yet: it serves nothing, and seals where it stands
    expect("it serves nothing", refused(lambda: late.m.latest(p.cid)), UNSIGNED)
    Env.now += 3600
    expect("who signed", signed_by(p.publish(new)), NEW)
    # A witness of both rosters starts late only on its own history.
    w = world(D)
    Owner(D).register(w)
    p = w.pubs[0]
    Env.now += 3600
    first = p.publish(w.wits[:3])
    off = w.wits[3]
    off.countersign(*args(sibling(p, first)))                  # the fourth signed another first snapshot
    next_manifest(w, w.wits, begin=False, resign=False)
    for x in w.wits[:3]:
        x.begin(p.cid, w.seals[p.cid], p.snapshots)
    Env.now += 3600
    later = p.publish(w.wits[:3])
    expect("who signed", signed_by(later), [100, 101, 102])
    expect("off its history", refused(lambda: off.catch_up(p.cid, later, p.snapshots)), OFF)
    expect("not started", (p.cid in off.m.open, off.view(p.cid)["started"]), (False, "0"))


@flow
def a_start_that_cannot_be_read(D):
    """`test_a_start_that_cannot_be_read`: a start that brings something a witness cannot read
    is refused whole. The witness is where it was."""
    o = objected(D, holders=0)
    w, p = o.w, o.p
    Env.now += 3600
    p.publish(w.wits[:3])
    lag = w.wits[3]
    next_manifest(w, w.wits, begin=False, resign=False)
    was = (lag.m.last[p.cid]["seq"], dict(lag.m.noticed), set(lag.m.settled), set(lag.m.open), dict(lag.m.floor))
    broken = [dict(x, leaves=None) for x in p.snapshots]
    expect("the base without its leaves", refused(lambda: lag.begin(p.cid, w.seals[p.cid], broken)), GONE)
    expect("where it was", (lag.m.last[p.cid]["seq"], lag.m.noticed, lag.m.settled, lag.m.open, lag.m.floor), was)
    lag.begin(p.cid, w.seals[p.cid], p.snapshots)
    expect("started", (lag.m.last[p.cid]["seq"], p.cid in lag.m.open, lag.mine(p.cid).checked), (3, True, 3))


@flow
def a_registry_taken_on_the_old_rosters_word(D):
    """10.6: "Any other witness is moved to the base." A new witness takes its registry on the
    old roster's word and signs nothing. The others sign one more snapshot, and the roster
    seals again. Under the next manifest it is moved to where a quorum of them stand."""
    w, p, two, old, new = handed_over(D)
    for y in new:
        y.begin(p.cid, w.seals[p.cid], p.snapshots)
    three = publish(w, wits=new[1:])[0]
    expect("who signed", signed_by(three), [105, 106, 107])
    next_manifest(w, new, begin=False, resign=False)
    x = new[0]
    x.begin(p.cid, w.seals[p.cid], p.snapshots)
    expect("started once: where each compares from", (x.m.last[p.cid]["seq"], x.mine(p.cid).checked), (3, 3))
    x.begin(p.cid, w.seals[p.cid], p.snapshots)
    expect("started twice: where each compares from", (x.m.last[p.cid]["seq"], x.mine(p.cid).checked), (3, 3))
    for y in new[1:]:
        y.begin(p.cid, w.seals[p.cid], p.snapshots)
    expect("who signed", signed_by(publish(w)[0]), NEW)


@flow
def an_objection_is_kept_until_the_witness_signs_past_it(D):
    """Three witnesses heard the owner. The centre gave way in a snapshot that only the fourth
    signed, and the roster was issued again. A witness that starts is not moved: a quorum
    stands behind the snapshot it holds. It keeps the objection its own registry shows. 10.7:
    "An objection is spent when the witness signs a registry that shows neither\"."""
    o = objected(D, holders=3)
    w, p, x = o.w, o.p, o.w.wits[0]
    p.withdraw(o.heard)
    three = publish(w, wits=w.wits[3:])[0]
    expect("who signed", signed_by(three), [103])
    next_manifest(w, begin=False, resign=False)
    x.begin(p.cid, w.seals[p.cid], p.snapshots)
    expect("behind its head, with the objection", (x.m.last[p.cid]["seq"], x.m._head(p.cid)[0], len(x.m.withdrawn)), (2, 3, 1))
    x.countersign(*args(three), p.snapshots)
    expect("at its head, without it", (x.m.last[p.cid]["seq"], len(x.m.withdrawn)), (3, 0))


@flow
def a_head_one_seal_names_and_a_centre_that_changed_its_key(D):
    """10.6, item 2: the centre signed the head "under the snapshot key of the manifest the
    witness holds or of the one before". One witness alone signed the third snapshot, and the
    centre's key changes with the roster."""
    for signed in ("under the key before", "again, under the new key", "by another key"):
        w = world(D)
        Owner(D).register(w)
        p = w.pubs[0]
        publish(w)
        publish(w)
        three = publish(w, wits=w.wits[3:])[0]
        key, new = rand(32), [D.witness(104 + i) for i in range(4)]
        next_manifest(w, new, centres=[(p.cid, p.operator, ACTIVE, key)], begin=False, resign=False)
        p.key = key
        if signed == "again, under the new key":
            three["sig"] = l5.sign(key, "MC1 snapshot", three["bytes"])
        shown = p.snapshots[:2] + [dict(three, sig=l5.sign(rand(32), "MC1 snapshot", three["bytes"])) if signed == "by another key" else three]
        for x in new:
            x.begin(p.cid, w.seals[p.cid], shown)
        expect("where they go on from, signed %s" % signed, [x.m._head(p.cid)[0] for x in new], [2 if signed == "by another key" else 3] * 4)


@flow
def seals_stand_in_for_the_centres_signature(D):
    """10.6, item 2: "Failing that, `d` of the seals name it or a snapshot that descends from
    it." Two snapshots follow the second, neither under the centre's key. One witness seals the
    first of them and one its child, and `d` is two."""
    w, p, two, old, new = handed_over(D)
    by = {s[0]: s for s in w.seals[p.cid]}
    k = rand(32)
    Env.now += 60
    three = forge(p, key=k)
    Env.now += 60
    four = forge(p, base=three, key=k)
    m, at = w.manifest[0], head_of(two)
    seals = [seal_of(old[0], m, p.cid, head_of(three), at), seal_of(old[1], m, p.cid, head_of(four), at), by[102], by[103]]
    new[0].begin(p.cid, seals, p.snapshots + [three, four])
    expect("where it goes on from", new[0].m._head(p.cid), head_of(three))
    # the child is not shown, and the seal at it is not seen to descend from the third
    expect("one seal at the third", refused(lambda: new[1].begin(p.cid, seals, p.snapshots + [three])), ONE_HISTORY)


@flow
def a_seal_that_says_more_after_one_that_does_not(D):
    """A new witness is handed a seal from a witness of the roster before, and then a second
    from the same witness with a list that is not empty. The snapshots come without the old
    roster's signatures, so the base is found by the seals alone."""
    w, p, two, old, new = handed_over(D)
    by = {s[0]: s for s in w.seals[p.cid]}
    head = head_of(two)
    loud = seal_of(old[0], w.manifest[0], p.cid, head, checked=head, notices=[(l5.site_id_of(b"example.com"), H(b"a key")[:32], Env.now + WAIT, 0)])
    cut = [dict(s, wsigs=[]) for s in p.snapshots]
    x, y = new[:2]
    # the second was not given: the first counts whole, with what it names as checked
    x.begin(p.cid, [by[100], by[101], by[102], loud], cut)
    expect("what each compares with, and goes on from", (x.m.last[p.cid]["seq"], x.m._head(p.cid), x.mine(p.cid).checked, x.mine(p.cid).head), (2, head, 2, 2))
    # the other way round, the same
    y.begin(p.cid, [loud, by[100], by[101], by[102]], cut)
    expect("what each compares with", (y.m.last[p.cid]["seq"], y.mine(p.cid).checked), (2, 2))
    # each signs the next snapshot
    Env.now += 3600
    expect("who signed", signed_by(p.publish(new[:2])), [104, 105])


@flow
def a_break_is_declared(D):
    """10.5: "A witness holds no policy table, and does not act on a declared break (10.3)."
    Governance declares a break while a replacement is announced. A centre that makes the
    change on its day is signed for as on any other day. An honest centre drops the
    announcement, and the witnesses sign that."""
    w = world(D)
    a, b = Owner(D), Owner(D)
    a.register(w)
    p = w.pubs[0]
    publish(w)
    b.announce(p)
    t = publish(w)[0]
    due = l5.parse_snapshot(t["bytes"])["time"] + WAIT
    for _ in range(3):
        publish(w, step=DAY)
    Env.now += 3600
    w.policy = D.table(w.gov.issue_policy(flags=l5.BREAK))
    for q in w.pubs:
        q.learn(w.manifest, w.policy)
    for _ in range(3):
        expect("who signed", signed_by(publish(w, step=DAY)[0]), ALL)
    Env.now = due
    change = forge(p, edit=lambda entries: entries.update({(SITES, a.site_id): edited(
        entries[(SITES, a.site_id)], identity_hash=ih(b), pending=Z32, pending_from=0)}))
    expect("its signature on the change", w.wits[0].countersign(*args(change))[0], 100)
    s = p.publish(w.wits[1:])
    expect("the centre drops the announcement, and the key stays", (p.sites[a.site_id]["pending"], p.sites[a.site_id]["parsed"]["identity"]), (None, a.identity))
    expect("who signed", signed_by(s), [101, 102, 103])
    expect("who signed", signed_by(publish(w, wits=w.wits[1:])[0]), [101, 102, 103])


@flow
def a_suspended_centre(D):
    """10.6: a witness starts every centre its manifest names, "a suspended one too. It signs
    nothing for a suspended centre, and still carries its history to the next roster." It
    catches up to nothing for it either (rule 1). It seals where it stopped, and goes on when
    a manifest names the centre active again."""
    w = world(D)
    Owner(D).register(w)
    p, x = w.pubs[0], w.wits[0]
    publish(w)
    next_manifest(w, centres=[(p.cid, p.operator, l5.SUSPENDED, p.key)], resign=False)
    expect("started", [(p.cid in y.m.open, y.view(p.cid)["started"]) for y in w.wits], [(True, "1")] * 4)
    Env.now += 3600
    s = p.publish()
    expect("asked to sign", refused(lambda: x.countersign(*args(s))), "not a centre of the manifest")
    s["wsigs"] = [y.m._signed(s["bytes"]) for y in w.wits[1:]]
    expect("offered a catch-up", refused(lambda: x.catch_up(p.cid, s, p.snapshots)), "not a centre of the manifest")
    s["wsigs"] = []
    next_manifest(w, resign=False)
    expect("where each stopped", [seal[1:3] for seal in w.seals[p.cid]], [head_of(p.snapshots[0])] * 4)
    expect("who signed", signed_by(publish(w)[0]), ALL)


@flow
def a_head_of_its_own_needs_no_showing_again(D):
    """10.6, item 2: "The witness's own head needs neither: this was asked when the witness took
    it." One new witness is bound to a third snapshot that one seal named, and the others to
    the second. The roster seals again before the first has reached its head, and it is started
    from the others' seals, with the third snapshot shown without the centre's signature."""
    w = world(D)
    Owner(D).register(w)
    p = w.pubs[0]
    publish(w)
    two = publish(w)[0]
    three = publish(w, wits=w.wits[3:])[0]
    old, new = new_roster(w)
    by = {s[0]: s for s in w.seals[p.cid]}
    x = new[0]
    x.begin(p.cid, w.seals[p.cid], p.snapshots)
    for y in new[1:]:
        y.begin(p.cid, [by[100], by[101], by[102]], p.snapshots)
    expect("where each goes on from", [y.m._head(p.cid)[0] for y in new], [3, 2, 2, 2])
    next_manifest(w, new, begin=False, resign=False)
    by = {s[0]: s for s in w.seals[p.cid]}
    others = [by[105], by[106], by[107]]
    # without the snapshot it cannot see that the seals lie under its head
    expect("not shown its head", refused(lambda: x.begin(p.cid, others, [p.snapshots[0], two])), ONE_HISTORY)
    x.begin(p.cid, others, [p.snapshots[0], two, dict(three, sig=None)])
    expect("where it goes on from", (p.cid in x.m.open, x.view(p.cid)["started"], x.m._head(p.cid)), (True, "1", head_of(three)))
    # shown the centre's signature, the same
    x.begin(p.cid, others, p.snapshots)
    expect("where it goes on from", x.m._head(p.cid), head_of(three))


@flow
def a_witness_that_alone_signed_the_newest_snapshot(D):
    """The last block of `test_a_centre_changes_its_key_with_the_roster`. One witness signs a
    snapshot the others miss. The centre's key changes with the manifest, twice, and nothing is
    published between. No key that witness then holds verifies its head, and no seal but its
    own names it: its own head needs no showing."""
    w = world(D)
    p = w.pubs[0]
    publish(w)
    Env.now += 3600
    alone = p.publish(w.wits[:1])
    expect("who signed", signed_by(alone), [100])
    first = w.wits[0]
    for _ in range(2):
        p.key = rand(32)
        next_manifest(w, centres=[(p.cid, p.operator, ACTIVE, p.key)], begin=False, resign=False)
        for x in w.wits[1:]:
            x.begin(p.cid, [seal for seal in w.seals[p.cid] if seal[0] != first.wid], p.snapshots)
            expect("where the others go on from", x.m._head(p.cid), head_of(p.snapshots[0]))
        first.begin(p.cid, w.seals[p.cid], p.snapshots)
        expect("where the first goes on from", (p.cid in first.m.open, first.view(p.cid)["started"], first.m._head(p.cid)), (True, "1", head_of(alone)))
    expect("who signed", signed_by(publish(w)[0]), ALL)


@flow
def signed_again_past_an_announcements_date(D):
    """10.5, rule 14: "The time compared with the date is the snapshot's, whatever the
    witness's clock says." A snapshot dated before an announcement's date is signed again, for
    the first time under a new manifest, a day past the date. It is no call: each signs it
    having served nothing, counts from then, and has nothing settled."""
    o = objected(D, holders=0, heedless=False)
    w, p = o.w, o.p
    next_manifest(w, resign=False)
    Env.now = o.due + DAY
    last = p.snapshots[-1]
    expect("dated before the date", l5.parse_snapshot(last["bytes"])["time"] < o.due, True)
    for x in w.wits:
        x.countersign(*args(last))
    expect("signed by all under the new manifest", [p.cid in x.m.signed for x in w.wits], [True] * 4)
    expect("counted from now, and settled for none", [(sorted(since for _, since, _ in x.m.noticed.values()), x.m.settled) for x in w.wits], [([Env.now], set())] * 4)


@flow
def a_smaller_roster_counts_for_itself(D):
    """`shrunk_roster` and `test_a_smaller_roster_counts_for_itself`. Five honest witnesses,
    four a quorum, and a centre that is not honest. Past an announcement's date three sign: a
    call, and no quorum. The owner's objection reaches the other two. The next manifest names
    four of the five, three a quorum, and ten seconds into it the centre makes the change.
    Nobody signs it: "What a witness's own signature settled ends with the manifest" (10.5)."""
    w = world(D, n_wit=5, quorum=4, heedless=False)
    a, b = Owner(D), Owner(D)
    a.register(w)
    p = w.pubs[0]
    publish(w)
    b.announce(p)
    publish(w)
    due = p.sites[a.site_id]["pending"]["start"]
    Env.now = due + 3600
    call = p.publish(w.wits[:3])
    expect("the call", (shows(call, a.site_id)[1:], signed_by(call)), ((ih(b), due), [100, 101, 102]))
    expect("settled for the three", [len(x.m.settled) for x in w.wits], [1, 1, 1, 0, 0])
    for x in w.wits[3:]:
        x.hear_withdrawal(p.cid, a.objects(b, due))
    p.heedless = True                                       # it asks no witness, and waits for no quorum
    next_manifest(w, w.wits[:4], quorum=3, resign=False)
    expect("settled for nobody", [x.m.settled for x in w.wits], [set()] * 4)
    p.sites[a.site_id]["pending"].update(start=due)
    p.sites[a.site_id]["pending"].pop("again", None)
    Env.now += 10
    change = p.publish(w.wits)
    expect("the change, and who signs it", (shows(change, a.site_id)[0], signed_by(change)), (ih(b), []))


@flow
def an_objection_the_centre_honoured(D):
    """`honoured_objection` and `test_an_objection_the_centre_honoured`. A key is announced,
    and the owner objects: at the centre, and at one witness. The centre gives way, and that
    witness is away from then on. The same key is asked for again under another date. The other
    three serve it for seven days and sign the last call, and the centre makes the change. The
    witness that was away comes back, and signs: "That witness drops every objection it holds
    to that key for that site, under whatever date" (10.5). The date it objected under is
    earlier than the one called, as in the model's test, or later."""
    for later in (False, True):
        w = world(D, heedless=False)
        a, b = Owner(D), Owner(D)
        a.register(w)
        p = w.pubs[0]
        publish(w)
        b.announce(p)
        if later:
            p.sites[a.site_id]["pending"]["start"] = Env.now + 3600 + 3 * WAIT
        publish(w)
        first = p.sites[a.site_id]["pending"]["start"]
        w0, w1, w2, w3 = w.wits
        heard = a.objects(b, first)
        w2.hear_withdrawal(p.cid, heard)
        p.withdraw(heard)
        Env.now += 3600
        expect("the centre gave way", shows(p.publish([w0, w1, w3]), a.site_id)[1], Z32)
        p.replace_identity(*b.record(2), b.validates())
        Env.now += 3600
        again = p.publish([w0, w1, w3])
        second = p.sites[a.site_id]["pending"]["start"]
        expect("asked for again", (shows(again, a.site_id)[1], second > first), (ih(b), not later))
        Env.now = second + 2 * 3600
        call = p.publish([w0, w1, w3])
        expect("the call", (shows(call, a.site_id)[1], signed_by(call)), (ih(b), [100, 101, 103]))
        expect("the objection the third holds", ([k[-1] for k in w2.m.withdrawn], w2.view(p.cid)["objections"]), ([first], "1"))
        for _ in range(2):
            Env.now += 3600
            snap = p.publish([w0, w1, w2])
            expect("the change, and who signs", (shows(snap, a.site_id)[0], signed_by(snap)), (ih(b), [100, 101, 102]))
        expect("its objection is gone", (w2.m.withdrawn, w2.view(p.cid)["objections"]), ({}, "0"))


@flow
def two_heads_under_one_number(D):
    """Six witnesses, a quorum of four, so `d` is two. Two witnesses seal one snapshot under
    number 3 and two another, neither shown with the centre's signature, and two stopped at
    the second."""
    w = world(D, n_wit=6, quorum=4)
    Owner(D).register(w)
    p = w.pubs[0]
    publish(w)
    two = publish(w)[0]
    old, new = new_roster(w, n=6, first=110)
    by = {s[0]: s for s in w.seals[p.cid]}
    Env.now += 60
    k = rand(32)
    one = forge(p, key=k)
    Env.now += 1
    other = forge(p, key=k)
    m, at = w.manifest[0], head_of(two)
    seals = [seal_of(old[0], m, p.cid, head_of(one), at), seal_of(old[1], m, p.cid, head_of(one), at),
             seal_of(old[2], m, p.cid, head_of(other), at), seal_of(old[3], m, p.cid, head_of(other), at), by[104], by[105]]
    with D.differs("two-heads"):
        new[0].begin(p.cid, seals, p.snapshots + [one, other])
    # one of the two is not shown, and the seals at the second are not seen to lie under it
    new[1].begin(p.cid, seals, p.snapshots + [one])
    expect("where it goes on from", new[1].m._head(p.cid), head_of(one))


# ------------------------------------------------------------------ running them
def main():
    ap = argparse.ArgumentParser(description="Runs the Rust witness beside the model's witness and compares them.")
    ap.add_argument("only", nargs="?", help="run the flows whose name contains this")
    ap.add_argument("--model", metavar="DIR", help="mc.py, l5.py and wire.py as at commit %s, where there is no git" % COMMIT)
    ap.add_argument("--harness", default=str(ROOT / "target" / "debug" / "witness-harness"),
                    help="the harness binary. Build it with: cargo build --features standin --bin witness-harness")
    ap.add_argument("--list", action="store_true", help="the flows, and nothing run")
    opt = ap.parse_args()
    flows = [f for f in FLOWS if not opt.only or opt.only in f.__name__]
    if opt.list:
        for f in flows:
            print(f.__name__)
        return 0
    if not os.path.isfile(opt.harness):
        sys.exit("no harness at %s. Build it with: cargo build --features standin --bin witness-harness" % opt.harness)
    print("model: commit %s, from %s" % (COMMIT, MODEL_DIR))
    D, failed = Driver(opt.harness), []
    for f in flows:
        before, seen = D.compared, dict(D.seen)
        try:
            f(D)
            shown = ["%s x%d" % (k, D.seen[k] - seen[k]) for k in D.seen if D.seen[k] != seen[k]]
            print("ok    %-58s %6d comparisons%s" % (f.__name__, D.compared - before, "   differs: " + ", ".join(shown) if shown else ""))
        except Failure as e:
            failed.append(f.__name__)
            print("FAIL  %s\n  %s" % (f.__name__, e))
        except Exception:                                                     # noqa: BLE001
            failed.append(f.__name__)
            print("FAIL  %s\n%s" % (f.__name__, traceback.format_exc()))
        sys.stdout.flush()
    D.close()
    unseen = [k for k, n in list(D.seen.items()) + list(D.apart.items()) if n == 0] if not opt.only else []
    print()
    print("%d flows, %d comparisons, %d failed" % (len(flows), D.compared, len(failed)))
    print("differences from the model, each listed in DIFFERENCES: %d kinds seen, %d times in all" % (
        sum(1 for n in D.seen.values() if n), sum(D.seen.values())))
    for name, n in D.seen.items():
        if n:
            model, mine, _, text = DIFFERENCES[name]
            print("  %-26s x%-3d the model %s, the witness %s" % (
                name, n, "takes" if model == "takes" else "refuses", "takes" if mine == "takes" else "refuses (%s)" % mine))
            print("      %s" % text)
    if HELD_APART:
        print("steps both took, after which the two hold different things, each listed in HELD_APART: %d kinds seen, %d times in all" % (
            sum(1 for n in D.apart.values() if n), sum(D.apart.values())))
    for name, n in D.apart.items():
        if n:
            model, mine, text = HELD_APART[name]
            print("  %-26s x%-3d the model holds %s, the witness %s" % (name, n, model, mine))
            print("      %s" % text)
    for name in unseen:
        print("FAIL  the difference '%s' is listed and no flow showed it" % name)
    return 1 if failed or unseen else 0


if __name__ == "__main__":
    sys.exit(main())
