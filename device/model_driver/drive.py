#!/usr/bin/env python3
"""Runs the Rust device beside the Python model, message by message, and compares them.

    PYTHONDONTWRITEBYTECODE=1 python3 model_driver/drive.py

What is compared, and why it is not a comparison of bytes
---------------------------------------------------------
The model (model/mc.py at commit b23d1e9, Draft 0.8) does not speak the wire format of section
12. Its messages have a one-byte type, eight-byte claims, no length prefixes and no padding, its
hybrid exchange is X25519 alone, and its signature is a MAC. Every key that covers a transcript
therefore differs between the model's bytes and the wire's bytes, and a model message cannot be
handed to a device that speaks section 12.

So two worlds run in step:

  the model world   the model's own Device, Centre and Site, unchanged
  the wire world    the Rust device, and this file standing where the centre and the site stand

The model's Centre and Site make every decision. For each step:

  1. The model's Device builds its message. The random bytes it draws are caught and handed
     to the Rust device, which builds the wire message.
  2. The wire message is decoded with model/wire.py, which is an independent codec written
     from the text of the draft. Its sealed parts are opened and its tags checked with keys
     this file derives through the formulas of wire.py, never with anything the Rust device
     reports. Every field is compared with the model's message.
  3. The model's Centre or Site handles the model's message.
  4. Its reply is translated field by field into section 12 and sealed, tagged or signed
     under the wire world's keys. A reply is translated once, so a retry gets identical bytes.
  5. Both devices read their reply. What each then holds is compared: counters, generations,
     whether anything is outstanding or pending, the policy, the mode, the assurance records.
     The Rust device's keys are compared with the keys this file derived on its own.

Loss is the same in both worlds: a message is dropped in both or in neither.

Two parts of the wire world have no counterpart in the model, and both are done by the
`openssl` command: ML-KEM-768, and the signature, SLH-DSA-SHA2-128f.
The Rust device is checked against those, and not against the model.

Every rule of the model is on: `mc.RULES` is `mc.AGREED`, and each run checks that it is.

Layer 5 is an input in both worlds. Who runs each centre, the breaches of the policy table and
the version of the site's record are set by this file, in the model's device and site and in
the Rust device, to the same values.

The reader of layer 5 (`src/layer5.rs`) is compared with the model's reader for a device
(`l5.DeviceView`, on `l5.Reader`, in model/l5.py) in flows of their own, the last ten. The
model's governance, centres, witnesses and sites make everything: manifests, policy tables,
snapshots, proofs, records, certificates. `l5wire.py` writes each as section 12 has it, with a
real signature of SLH-DSA-SHA2-256s wherever the model's would verify, and both readers are
given the same thing. After every one, what each holds is compared: the manifest and the table,
the snapshot held from each centre and the highest number seen, the centres stopped, the pins
with their profile and record, what the owner is told, and what the device's state machine is
given (who runs each centre and which are in use, the policy table, a pinned site's policy).
Where both refuse, the Rust reader's check must be one the model's reason stands for
(`REASON5`). The worlds are the ones the model's own tests build (model/test_l5.py).

Where both devices refuse to build a request, the model's reason and the Rust device's are
compared too: each of the model's reasons stands for one or more checks of 7.3 and 7.5, and
the Rust device must name one of them. So the order of two checks is compared wherever both
fail. Four such cases are run:

  - A `device_claim` at level 1 that names a key exchange the device's records do not, on a
    device whose records support level 2 (9.3). Both refuse, for the claim.
  - A request under profile T with two tickets (7.5, check 2). Both refuse to build it.
  - The same request where the device's policy demands profile F (7.5, checks 1 and 2). Both
    name the profile.
  - A ticket response that fails checks 4 and 5 of 7.3 at once. Both name check 4.

What this driver does not compare
---------------------------------
  - 6.5: after a rotate whose response is not as listed, the Rust device says its secret is
    in doubt. 6.6: after such an add, it says its account is. The model's device has neither
    state. The driver checks the Rust device alone.
  - A response to an add that opens and is not as listed (6.8). Both devices move by the
    ratchet alone and add nothing. The driver checks each against its own derivation, and
    does not run the exchange after it, which no centre would answer.
  - 6.6: the model's device does not keep an account that was replaced. The revoke request
    the Rust device hands over is compared with the one the model's device builds before
    the new enrolment, and the model's centre closes the account on that.
  - 6.7: the model's device shows no payload, so the ten minutes of one are checked on the
    Rust device alone, against the life the model gives a transfer component. That a
    transfer names at most four centres is not run here: the fixture's tests have it.
  - The engine (`facade`): how often a flow repeats, the one advance of a later session (8.3),
    which centre is left out of a pairing (7.7), the default profile (7.1), the enrolment
    code. The model has no engine.
  - Anything the model does with introducers: it has none, and the driver marks every direct
    or optical component of the Rust device as checked (6.3).
  - The transfer payload (12.4). The model's device has none. The driver reads the Rust
    device's payload with the second codec and compares its fields with what the model's
    device supports, after the model's centre accepted the transfer and after it refused a
    second one under the same `enrol_id` (6.7, steps 2 and 3).
"""
import argparse
import hashlib
import os
import pathlib
import struct
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent.parent
COMMIT = "b23d1e9"
sys.path.insert(0, str(HERE))
import l5wire                                             # noqa: E402  layer 5 of the model, as section 12 has it


def load_model(directory):
    """The model at COMMIT, from a directory that holds it or straight out of git."""
    if directory is None:
        directory = tempfile.mkdtemp(prefix="minicrypt-model-")
        for name in MODEL_FILES:
            text = subprocess.run(["git", "-C", str(REPO), "show", f"{COMMIT}:model/{name}"], check=True, capture_output=True).stdout
            pathlib.Path(directory, name).write_bytes(text)
    sys.path.insert(0, str(directory))
    import mc
    import wire
    return mc, wire


# Layer 5 of the model is l5.py. The worlds its own tests build (test_l5.py, on test_model.py)
# are the worlds the reader's flows start from: nothing in them is run as a test here.
MODEL_FILES = ("mc.py", "wire.py", "l5.py", "test_model.py", "test_l5.py")


mc = wire = None
SITE_ID = None
U64 = lambda b: struct.unpack(">Q", b)[0]
U32 = lambda b: struct.unpack(">I", b)[0]


class Counts:
    compared = 0     # single comparisons
    messages = 0     # messages from the Rust device that were decoded and compared
    replies = 0      # replies of the model that were translated and read by the Rust device
    states = 0       # comparisons of what the two devices hold


def show(x):
    return x.hex() if isinstance(x, (bytes, bytearray)) else repr(x)


def same(what, rust, model):
    Counts.compared += 1
    if rust != model:
        raise AssertionError(f"{what}: the wire world has {show(rust)}, the model world has {show(model)}")


class Refusal(Exception):
    pass


class Rust:
    """The harness: one command a line."""

    def __init__(self, path):
        self.p = subprocess.Popen([path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)

    def call(self, *args):
        words = []
        for a in args:
            if isinstance(a, (bytes, bytearray)):
                words.append(a.hex() if a else "-")
            else:
                words.append(str(a))
        self.p.stdin.write(" ".join(words) + "\n")
        self.p.stdin.flush()
        line = self.p.stdout.readline().split()
        if not line:
            raise RuntimeError("the harness died")
        if line[0] != "ok":
            raise Refusal(" ".join(line[1:]))
        return line[1:]

    def bytes(self, *args):
        out = self.call(*args)[0]
        return None if out == "none" else b"" if out == "-" else bytes.fromhex(out)

    def refuses(self, *args):
        try:
            self.call(*args)
        except Refusal as e:
            return str(e)
        return None


class Tap:
    """Catches what the model draws from its random stream while a block runs."""

    def __enter__(self):
        self.draws, self.orig = [], mc.rand

        def rand(n):
            out = self.orig(n)
            self.draws.append(out)
            return out
        mc.rand = rand
        return self

    def __exit__(self, *exc):
        mc.rand = self.orig


class Signer:
    """A site's online key, sig_alg 3, held by the `openssl` command (5.5)."""
    CONTEXT = b"MC1"

    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="minicrypt-signer-")
        self.priv = os.path.join(self.dir, "online.pem")
        seed = hashlib.sha512(b"model driver online key").digest()[:48]
        self.ossl("genpkey", "-algorithm", "SLH-DSA-SHA2-128f", "-pkeyopt", f"hexseed:{seed.hex()}", "-out", self.priv)
        self.pk = self.ossl("pkey", "-in", self.priv, "-pubout", "-outform", "DER").stdout[-32:]
        self.cert_id = wire.cert_id(b"a certificate, whose layout layer 5 will fix")
        self.n = 0

    def ossl(self, *args):
        r = subprocess.run([os.environ.get("OPENSSL", "openssl"), *args], capture_output=True)
        if r.returncode != 0:
            raise SystemExit(f"openssl {' '.join(args)}\n{r.stderr.decode()}")
        return r

    # ML-KEM-768 is done by the same command, so that nothing but X25519 is asked of the
    # `cryptography` package, whose older versions have no ML-KEM.
    KEM_SPKI = bytes.fromhex("308204b2300b0609608648016503040402038204a100")   # SubjectPublicKeyInfo, before the 1184 bytes

    def kem_public(self, seed):
        """The encapsulation key of the ML-KEM-768 key pair made from a 64-byte seed (FIPS 203)."""
        priv = os.path.join(self.dir, "kem.pem")
        self.ossl("genpkey", "-algorithm", "ML-KEM-768", "-pkeyopt", f"hexseed:{seed.hex()}", "-out", priv)
        return self.ossl("pkey", "-in", priv, "-pubout", "-outform", "DER").stdout[-1184:]

    def kem_encapsulate(self, ek):
        """Encapsulates to a raw encapsulation key. Returns the shared secret and the ciphertext."""
        assert len(ek) == 1184
        pub, secret, ct = (os.path.join(self.dir, n) for n in ("kem-pub.der", "kem-secret", "kem-ct"))
        pathlib.Path(pub).write_bytes(self.KEM_SPKI + ek)
        self.ossl("pkeyutl", "-encap", "-pubin", "-inkey", pub, "-keyform", "DER", "-secret", secret, "-out", ct)
        out = pathlib.Path(secret).read_bytes(), pathlib.Path(ct).read_bytes()
        assert (len(out[0]), len(out[1])) == (32, 1088)
        return out

    def sign(self, msg):
        self.n += 1
        m, s = os.path.join(self.dir, "msg"), os.path.join(self.dir, "sig")
        pathlib.Path(m).write_bytes(msg)
        self.ossl("pkeyutl", "-sign", "-inkey", self.priv, "-rawin", "-in", m, "-pkeyopt", f"hexcontext-string:{self.CONTEXT.hex()}",
                  "-pkeyopt", "deterministic:1", "-out", s)
        return pathlib.Path(s).read_bytes()


# ---------------------------------------------------------------- the model's layouts, as fields

def claim_w(c):
    level, lineages, alts, _version = struct.unpack(">BBHI", c)
    return {"level": level, "lineages": lineages, "kex_alts": alts}


def record_w(r):
    assert len(r) == 65 and r[0] == 5 and r[20] == 0
    return {"enrol_id": r[1:17], "channel": r[17], "subtype": r[18], "kex_bit": r[19], "introducer_id": r[21:37],
            "root_id": r[37:53], "issued_at": U64(r[53:61]), "activated_on": U32(r[61:65])}


def ar_w(ar):
    """The model's assurance record, written as section 12.9 has it."""
    assert ar[0] == 0x23
    count = ar[66]
    assert mc.AR_ROW == 30
    rows = [ar[67 + 30 * i:97 + 30 * i] for i in range(count)]
    assert len(ar) == 67 + 30 * count
    return wire.encode_AssuranceRecord({
        "pairing_id": ar[1:17], "profile": ar[17], "mode": ar[18], "tolerance": ar[19], "min_centres": ar[20],
        "min_assurance": ar[21], "max_age_days": struct.unpack(">H", ar[22:24])[0], "identity_hash": ar[24:56],
        "established_at": U64(ar[56:64]), "hybrid_flag": ar[64], "kex_bit": ar[65], "count": count,
        "centres": [{"centre_id": int.from_bytes(r[:2], "big"), "g": U32(r[2:6]), "E": U32(r[6:10]), "E_eff": U32(r[10:14]),
                     "device_claim": claim_w(r[14:22]), "site_claim": claim_w(r[22:30])} for r in rows]})


class Sess:
    """One session in both worlds, with the wire keys this file derived for it."""

    def __init__(self, pid, m, w_id, d2s, s2d):
        self.pid, self.m, self.id, self.d2s, self.s2d = pid, m, w_id, d2s, s2d


class Lockstep:
    def __init__(self, rust, n, f, min_centres, seed, signer, operators=None, record_version=1, beside=None):
        """`operators`: centre number -> operator number, as the manifest held names them.
        Default: each centre has its own. `beside`: another Lockstep, whose centres and site this
        one shares. It is the new device of a transfer (6.7)."""
        if beside is None:
            mc.reset(seed)
        same("every rule of the model is on", mc.RULES, mc.AGREED)
        self.rust, self.signer = rust, signer
        self.centres = beside.centres if beside else [mc.Centre(i + 1) for i in range(n)]
        self.site = beside.site if beside else mc.Site(SITE_ID, f=f, min_centres=min_centres)
        self.dev = mc.Device()
        if f is not None:
            self.dev.tol = {1: f, 2: f}
        self.dev.learn_site_policy(SITE_ID, self.site.published_policy(), version=record_version)
        rust.call("new")
        d = self.dev
        rust.call("set_policy", d.profile_floor, d.min_centres, d.tol[1], d.tol[2], d.min_assurance, d.max_age)
        self.cks = {}        # centre -> the wire centre's chain keys, by counter
        self.m_cks = {}      # centre -> the model centre's chain keys, by counter
        self.memo = {}       # a reply of the model -> its translation
        self.bodies = {}     # a reply of the model -> the plaintext body of its translation
        self.tickets = beside.tickets if beside else {}    # a ticket response of the model -> what the wire world made of it
        self.wp = {}         # pairing -> the wire site's keys by generation
        self.pending = {}    # pairing -> the refresh the wire device has stored
        self.lie = None      # what a lying centre changes in its next ticket response
        self.kem = 0
        if beside is None:
            for c in self.centres:
                sc = mc.rand(32)
                c.add_site(SITE_ID, sc)
                c.sites[SITE_ID]["record_version"] = record_version
                self.site.add_centre(c.cid, sc)
        self.set_operators(operators or {i + 1: 101 + i for i in range(len(self.centres))})
        self.set_table(1, 0b10, {})

    # ------------------------------------------------------------ what layer 5 supplies

    def set_operators(self, operators, unused=()):
        """The manifest held, in the model's device, the model's site and the Rust device.
        `unused`: centres the manifest names and does not have as active, or that the reader
        has stopped using. The Rust device is given those with a status that is not 1."""
        self.operators = dict(operators)
        named = {mc.u16(c): o for c, o in operators.items()}
        self.dev.operators = dict(named)
        self.site.operators = dict(named)
        self.dev.unused = self.site.unused = {mc.u16(c) for c in unused}
        self.rust.call("set_operators", *[f"{c}:{o}:2" if c in unused else f"{c}:{o}" for c, o in sorted(operators.items())])

    def set_table(self, version, trusted, breaches, broken=False):
        """The policy table held: breaches = {centre number: [(start, end)]}. `broken`: the
        table declares a break (11.1), and its trusted set is then empty, whatever `trusted`
        says: the model's device is told as its reader would tell it (`l5.trusted_of`)."""
        self.dev.policy_version, self.dev.trusted_bits = version, 0 if broken else trusted & 0x7FFF
        self.dev.broken = self.site.broken = broken
        self.site.trusted_bits = self.dev.trusted_bits
        self.dev.compromised = {mc.u16(c): list(v) for c, v in breaches.items()}
        self.site.compromised = {mc.u16(c): list(v) for c, v in breaches.items()}
        flat = [x for c, v in sorted(breaches.items()) for start, end in v for x in (c, start, end)]
        self.rust.call("set_table", version, trusted, int(broken), *flat)

    def supported(self, c):
        """9.3: what each device's own records support at a centre."""
        i = int.from_bytes(c.cid, "big")
        level, alts = self.rust.call("supported", i)
        same("what the device's own records support", (int(level), int(alts)), tuple(self.dev.supports(c.cid)))
        return int(level), int(alts)

    def score(self, pid, now=None):
        """9.5: the level of the stored records, under the table and the manifest held now. The
        model scores one record at a time, and the Rust device takes the best of its history."""
        p = self.dev.pairings[pid]
        level, _below = self.rust.call("assurance", SITE_ID, mc.Env.now if now is None else now)
        want = max(mc.record_level(ar, self.dev.trusted_bits, self.dev.compromised, self.dev.operators) for ar in p["ars"])
        same("the level of the stored records (9.5)", int(level), want)
        return want

    # ------------------------------------------------------------ 6.4: activation

    def activate(self, c, level=2, lose=0, spoil=False, obs=b"\x02\x01\xff", source=None, issued=None):
        """`issued`: (enrol_id, seed) of a component the centre has issued already (a transfer).
        `source`: what the old device said its records supported, for a transfer."""
        cid, i = c.cid, int.from_bytes(c.cid, "big")
        if issued is None:
            enrol, seed = mc.rand(16), mc.rand(32)
            c.issue(enrol, seed, channel=obs[0], subtype=obs[1], kex=obs[2], level=level)
        else:
            enrol, seed = issued
        with Tap() as t:
            req_m = self.dev.activate_begin(cid, enrol, seed, obs, source)
        r, nonce = t.draws
        extra = [f"{source[0]}:{source[1]}"] if source is not None else []
        req_w = self.rust.bytes("activate_begin", i, enrol, seed, obs[0], obs[1], obs[2], nonce, r, *extra)
        Counts.messages += 1
        f = wire.decode_ActivateRequest(req_w)
        same("activate centre_id", f["centre_id"], i)
        same("activate enrol_id", f["enrol_id"], req_m[3:19])
        same("activate device_nonce", f["device_nonce"], req_m[19:51])
        same("activate observed", bytes([f["observed_channel"], f["observed_subtype"], f["observed_kex"]]), req_m[51:54])
        same("activate revoke_commit", f["revoke_commit"], req_m[54:86])
        ak = wire.AK_device(seed, i, enrol)
        same("activate tag1, under the wire transcript", f["tag1"], wire.act_tag1(ak, req_w[:-32]))
        for attempt in range(lose + 1):
            # What each device sends, and sends again, is its stored request.
            same("activation request, as stored", self.rust.bytes("activation_request", i), req_w)
            same("the model's stored request", self.dev.activate_begin(cid, enrol, seed, obs, source), req_m)
            resp_m = c.handle_activate(req_m)
            if resp_m not in self.memo:
                fields = {"account_id": resp_m[1:17], "centre_nonce": resp_m[17:49], "R": record_w(resp_m[49:114]),
                          "claim": claim_w(resp_m[114:122]), "tag2": bytes(32)}
                transcript = wire.act_transcript(req_w, wire.encode_ActivateResponse(fields))
                fields["tag2"] = wire.act_tag2(ak, transcript)
                self.memo[resp_m] = wire.encode_ActivateResponse(fields)
                self.cks[cid] = [wire.CK_0(seed, transcript)]
                self.m_cks[cid] = [c.accounts[resp_m[1:17]]["CK"]]
            resp_w = self.memo[resp_m]
        if spoil:
            # One bit of the tag, in both worlds: both refuse, and nothing changes.
            bad_m, bad_w = resp_m[:-1] + bytes([resp_m[-1] ^ 1]), resp_w[:-1] + bytes([resp_w[-1] ^ 1])
            same("a spoiled activation response is refused", self.rust.refuses("activate_finish", i, bad_w) is not None, rejects(lambda: self.dev.activate_finish(cid, bad_m)))
            same("the request stays", self.rust.bytes("activation_request", i), req_w)
        self.dev.activate_finish(cid, resp_m)
        out = self.rust.call("activate_finish", i, resp_w)
        Counts.replies += 1
        same("account_id", bytes.fromhex(out[0]), self.dev.assoc[cid]["acct"])
        same("claim level", int(out[1]), self.dev.assoc[cid]["claim"][0])
        same("the activation is over", self.rust.bytes("activation_request", i), None)
        # 6.3: the model has no introducer to check. The caller of the Rust device says it has.
        if obs[0] in (1, 2):
            self.rust.call("set_verified", i, enrol, 1)
        self.account(c)
        return enrol

    def account(self, c):
        """What both devices hold of an association."""
        cid, i = c.cid, int.from_bytes(c.cid, "big")
        acct, n, ck, comps, level, alts = self.rust.call("account", i)
        a = self.dev.assoc[cid]
        Counts.states += 1
        same("account_id held", bytes.fromhex(acct), a["acct"])
        same("counter n", int(n), a["n"])
        same("claim held", (int(level), int(alts)), struct.unpack(">BxH", a["claim"][:4]))
        same("components held", int(comps), len(a["comps"]))
        same("chain key, against this file's own derivation", bytes.fromhex(ck), self.cks[cid][int(n)])
        same("the model's chain key, against the model centre's", a["CK"], self.m_cks[cid][a["n"]])
        same("a request is outstanding", self.rust.bytes("outstanding", i) is not None, a["sent"] is not None)
        same("the revocation secret held", self.rust.bytes("revocation", i), self.dev.revocation[cid])
        not_served = self.rust.call("not_served", i)[0]
        same("the request types not served", [] if not_served == "-" else [int(x) for x in not_served.split(",")], sorted(a.get("unserved", ())))
        self.supported(c)

    # ------------------------------------------------------------ 6.8: one exchange

    def exchange(self, c, rtype, payload=b"", add=None, lose_request=0, lose_response=0, spoil=False, odd=None, asked=None):
        """One exchange in both worlds. `odd`: the response that arrives opens and is not as
        listed (6.8): a function that changes the plaintext body, in either layout. `asked`:
        a check to make while the request is stored and the centre has not answered."""
        cid, i = c.cid, int.from_bytes(c.cid, "big")
        a = self.dev.assoc[cid]
        acct, n = a["acct"], a["n"]
        if add:
            enrol, seed, obs = add
            with Tap() as t:
                req_m = self.dev.add_component_request(cid, enrol, seed, obs)
            req_w = self.rust.bytes("add", i, enrol, seed, obs[0], obs[1], obs[2], t.draws[0])
        elif rtype == 6:
            # 6.5: a new revocation secret, which the model draws and the Rust device is handed.
            with Tap() as t:
                req_m = self.dev.rotate_request(cid)
            (r_new,) = t.draws
            payload = mc.H(mc.L("MC1 revoke") + r_new)[:32]
            req_w = self.rust.bytes("rotate", i, r_new)
        elif rtype == 7:
            req_m, req_w = self.dev.retire_request(cid), self.rust.bytes("retire", i)
        elif rtype == 5:
            req_m = self.dev.request(cid, 5, payload)
            # 6.7: the Rust device is handed the time, for the ten minutes of a payload.
            req_w = self.rust.bytes("transfer", i, payload[:16], payload[16:48], payload[48], mc.Env.now)
        else:
            req_m = self.dev.request(cid, rtype, payload)
            req_w = self.rust.bytes("ping", i) if rtype == 0 else self.rust.bytes("ticket", i, payload[:16], payload[16:])
        Counts.messages += 1
        f = wire.decode_ExchangeRequest(req_w)
        same("exchange centre_id", f["centre_id"], int.from_bytes(req_m[1:3], "big"))
        same("exchange account_id", f["account_id"], req_m[3:19])
        same("exchange n", f["n"], U64(req_m[19:27]))
        ck_w = self.cks[cid][n]
        body = wire.decode_request_body(wire.open_exchange(0x10, ck_w, req_w))
        plain = mc.unseal(mc.derive(self.m_cks[cid][n], mc.L("MC1 req")), mc.Z12, req_m[:27], req_m[27:])
        same("req_type", body["req_type"], plain[0])
        payload_w = wire.encode_request_payload(body["req_type"], body["payload"])
        if rtype == 3:
            same("ticket request", payload_w, plain[1:])
        elif rtype == 1:
            same("add request, before its tag", payload_w[:51], plain[1:52])
            ak = wire.AK_device(seed, i, enrol)
            same("add tag1, under the wire's counter and account", payload_w[51:], wire.add_tag1(ak, i, acct, n, payload_w[:51]))
        else:
            # A ping and a retirement carry nothing. A transfer carries its `enrol_id`, `t` and
            # `close_old`, and a rotation the new commitment: the same bytes in both layouts.
            same("request payload", payload_w, plain[1:])
            same("request payload, as this file expects it", payload_w, payload)

        resp_m = resp_w = None
        for attempt in range(lose_request + lose_response + 1):
            same("exchange request, as stored", self.rust.bytes("outstanding", i), req_w)
            same("the model's stored request", self.dev.request(cid, rtype, payload), req_m)
            # 6.8: "A device MUST NOT build a second request while one is outstanding", and
            # nothing more is built on an account whose retire request is stored.
            same("a second request is refused", self.rust.refuses("ping", i), "Retired" if rtype == 7 else "Outstanding")
            if rtype == 7:
                same("the account is closed to both devices", self.rust.call("retiring", i), ["1" if a.get("retired") else "0"])
            if asked is not None:
                asked()
            if attempt < lose_request:
                continue                                  # the request is lost
            resp_m = c.handle_exchange(req_m)
            resp_w = self.translate(c, acct, n, rtype, payload, payload_w, resp_m, add)
            # anything before the last pass is a response that is lost

        if spoil:
            bad_m, bad_w = resp_m[:-1] + bytes([resp_m[-1] ^ 1]), resp_w[:-1] + bytes([resp_w[-1] ^ 1])
            same("a spoiled response is refused", self.rust.refuses("exchange_finish", i, bad_w), "Open" if rejects(lambda: self.dev.response(cid, bad_m)) else None)
            self.account(c)
        if odd is not None:
            # The centre has answered, and its chain has moved. What arrives is another body
            # under the same key: it opens, and is not as listed.
            plain_m = mc.unseal(mc.derive(self.m_cks[cid][n], mc.L("MC1 resp")), mc.Z12, resp_m[:27], resp_m[27:])
            resp_m = resp_m[:27] + mc.seal(mc.derive(self.m_cks[cid][n], mc.L("MC1 resp")), mc.Z12, resp_m[:27], odd(plain_m))
            resp_w = wire.seal_exchange(0x11, ck_w, i, acct, n, odd(self.bodies[self.memo_key]))
            same("the model reads the response as not listed", mc.response_as_listed(rtype, odd(plain_m)), False)
            # Each device moves by the ratchet alone. For an add the centre has mixed the seed
            # in, and the account cannot continue there (6.6).
            self.cks[cid][n + 1] = wire.ratchet(ck_w)
            self.m_cks[cid][n + 1] = mc.derive(self.m_cks[cid][n], mc.L("MC1 ratchet"))
        status, out_m = self.dev.response(cid, resp_m)
        out = self.rust.call("exchange_finish", i, resp_w)
        Counts.replies += 1
        same("status", int(out[0]), status)
        same("req_type of the answer", int(out[1]), rtype)
        same("as listed", out[3], "0" if status == mc.UNREAD else "1")
        same("the account is deleted", out[4] == "1", cid not in self.dev.assoc)
        if cid not in self.dev.assoc:
            # 6.8: a retirement. Nothing of the account is kept, in either world.
            same("the association is gone", str(i) in (self.rust.call("centres") or [""])[0].split(","), False)
            return status, out_m
        if rtype == 3 and status == 0:
            self.tickets[out_m]["grant"] = int(out[6])
        else:
            same("no ticket is handed out", out[5] != "grant", True)
        if rtype == 1 and status == 0:
            same("the add was applied", out[5], "added")
            if obs[0] in (1, 2):
                self.rust.call("set_verified", i, enrol, 1)
        if odd is not None:
            same("an exchange whose response was not as listed is complete", self.dev.assoc[cid]["n"], n + 1)
        self.account(c)
        return status, out_m

    def translate(self, c, acct, n, rtype, payload, payload_w, resp_m, add):
        """The model centre's response, as section 12.6 has it, under the wire chain key."""
        self.memo_key = resp_m
        if resp_m in self.memo:
            return self.memo[resp_m]
        cid, i = c.cid, int.from_bytes(c.cid, "big")
        ck_w = self.cks[cid][n]
        plain = mc.unseal(mc.derive(self.m_cks[cid][n], mc.L("MC1 resp")), mc.Z12, resp_m[:27], resp_m[27:])
        status, claim, p = plain[0], plain[1:9], plain[9:]
        nxt, out = wire.ratchet(ck_w), b""
        if status == 0 and rtype == 3:
            same("the model's ticket response is 235 bytes", len(p), 235)
            k_c, t, dcl, scl = p[:32], p[32:191], p[191:199], p[199:207]
            version, issued, expires = struct.unpack(">IQQ", p[207:227])
            record_version, e_eff = struct.unpack(">II", p[227:235])
            head = {"centre_id": int.from_bytes(t[1:3], "big"), "site_id": t[3:19], "g": U32(t[19:23]), "E": U32(t[23:27]), "ticket_id": t[27:43]}
            lie = self.lie or {}
            if "life" in lie:
                expires = issued + lie["life"]
            if "centre" in lie:
                head["centre_id"] = lie["centre"]
            if "claim" in lie:
                dcl = bytes([lie["claim"]]) + dcl[1:]
            if "alts" in lie:
                dcl = dcl[:2] + struct.pack(">H", lie["alts"]) + dcl[4:]
            if "record" in lie:
                record_version = lie["record"]
            if "e_eff" in lie:
                e_eff = lie["e_eff"]
            tb = {"k_c": k_c, "bind": payload[16:48], "device_claim": claim_w(dcl), "site_claim": claim_w(scl),
                  "policy_version": version, "issued_at": issued, "expires_at": expires}
            # The ticket key is the site's and the centre's. The device cannot open a ticket,
            # so any key both use will do: this is the model's own.
            tk = c._site_tk(c.sites[payload[:16]])
            ticket = wire.seal_ticket(tk, head, tb)
            out = wire.encode_response_payload(3, {"k_c": k_c, "Ticket": wire.decode_Ticket(ticket), "device_claim": tb["device_claim"],
                                                   "site_claim": tb["site_claim"], "policy_version": version, "issued_at": issued,
                                                   "expires_at": expires, "record_version": record_version, "E_eff": e_eff})
            self.tickets[p] = dict(ticket=ticket, k_c=k_c, cid=i, tk=tk)
        elif status == 0 and rtype == 1:
            enrol, seed, _obs = add
            without = wire.AddResponse.encode({"centre_nonce": p[:32], "R": record_w(p[32:97]), "claim": claim_w(p[97:105]), "tag2": bytes(32)})[:-32]
            t_add = wire.T_add(i, acct, n, payload_w, without)
            out = without + wire.add_tag2(wire.AK_device(seed, i, enrol), t_add)
            nxt = wire.add_chain_key(t_add, acct, nxt, enrol, seed)
        else:
            assert p == b"", "a payload this driver does not translate"
        body = wire.encode_response_body({"status": status, "claim": claim_w(claim), "count": 0, "notices": [], "payload": out}, rtype)
        resp_w = wire.seal_exchange(0x11, ck_w, i, acct, n, body)
        self.cks[cid].append(nxt)
        self.m_cks[cid].append(c.accounts[acct]["CK"])
        self.memo[resp_m] = resp_w
        self.bodies[resp_m] = body
        return resp_w

    def get_tickets(self, centres=None, lose_response=0):
        bind = self.dev.new_bind()
        out = {}
        for k, c in enumerate(centres or self.centres):
            status, payload = self.exchange(c, 3, SITE_ID + bind, lose_response=lose_response if k == 0 else 0)
            assert status == 0
            out[c.cid] = payload
        return bind, out

    # ------------------------------------------------------------ 7.5: first contact

    def site_args(self):
        v = self.dev.site_policy[SITE_ID]
        return [SITE_ID, self.site.identity_hash, v["min_centres"], v["tol"][1], v["tol"][2], v["min_assurance"], v["max_age"],
                self.dev.site_version[SITE_ID]]

    def build(self, bind, tk, profile, hybrid, refresh=None):
        """Both devices build a FirstContact. Returns None if both refuse."""
        grants = ",".join(str(self.tickets[tk[cid]]["grant"]) for cid in sorted(tk))
        self.kem += 1
        kem_seed = hashlib.sha512(b"kem seed %d" % self.kem).digest()
        try:
            with Tap() as t:
                fc_m = self.dev.fc_build(SITE_ID, self.site.identity_hash, tk, profile=profile, hybrid=hybrid, refresh_pid=refresh)
        except mc.Reject as e:
            extra = [bytes(32), kem_seed] if hybrid and not refresh else []
            why = self.rust.refuses("refresh_begin" if refresh else "fc_begin", *self.site_args(), profile, bind, bytes(32), grants, *extra)
            same(f"the model refuses to build ({e}), and so does the wire device", why is not None, True)
            # The reason too. A reason of the model stands for one or more checks of the text.
            same(f"the wire device's reason, {why}, is one the model's stands for ({e})", why in MODEL_REASON[str(e)], True)
            self.model_reason = str(e)
            return why
        if hybrid and not refresh:
            priv, nonce = t.draws
            fc_w = self.rust.bytes("fc_begin", *self.site_args(), profile, bind, nonce, grants, priv, kem_seed)
        else:
            (nonce,) = t.draws
            fc_w = self.rust.bytes("refresh_begin" if refresh else "fc_begin", *self.site_args(), profile, bind, nonce, grants)
        Counts.messages += 1
        hybrid = 0 if refresh else hybrid
        f = wire.decode_FirstContact(fc_w)
        count = fc_m[53]
        same("fc site_id", f["site_id"], fc_m[1:17])
        same("fc bind", f["bind"], fc_m[17:49])
        same("fc profile, mode, hybrid_flag, kex_bit, count", bytes([f["profile"], f["mode"], f["hybrid_flag"], f["kex_bit"], f["count"]]), fc_m[49:54])
        pos = 54 + 159 * count
        same("fc device_nonce", f["device_nonce"], fc_m[pos:pos + 32])
        cids = sorted(tk)
        for k, cid in enumerate(cids):
            same("the model's ticket, in ascending order of centre", fc_m[54 + 159 * k:54 + 159 * (k + 1)], tk[cid][32:191])
            same("the wire ticket, as the centre issued it", wire.encode_Ticket(f["tickets"][k]), self.tickets[tk[cid]]["ticket"])
            # The ticket opens under the ticket key, and binds this request.
            same("the ticket's bind", wire.open_ticket(self.tickets[tk[cid]]["tk"], self.tickets[tk[cid]]["ticket"])["bind"], bind)
        if hybrid:
            same("X25519 share", f["device_share"][:32], fc_m[pos + 32:pos + 64])
            same("ML-KEM-768 encapsulation key, against openssl's from the same seed", f["device_share"][32:], self.signer.kem_public(kem_seed))
        ids = [int.from_bytes(cid, "big") for cid in cids]
        tickets = b"".join(self.tickets[tk[cid]]["ticket"] for cid in cids)
        ctx = wire.ctx_pair(SITE_ID, bind, f["profile"], f["mode"], self.site.identity_hash, ids, tickets, f["hybrid_flag"], f["kex_bit"])
        k_c = wire.K_c(ctx, [(self.tickets[tk[cid]]["cid"], self.tickets[tk[cid]]["k_c"]) for cid in cids])
        inner = wire.open_first_contact(wire.K_fc_req(k_c), fc_w)
        st = self.dev.fc[refresh or SITE_ID]
        inner_m = mc.unseal(mc.derive(st["k_c_root"], mc.L("MC1 fc req")), mc.Z12, fc_m[:-78], fc_m[-78:])
        same("sealed policy of the device", bytes([inner["profile"], inner["min_centres"], inner["tolerance"], inner["min_assurance"]]) + struct.pack(">H", inner["max_age_days"]), inner_m[:6])
        same("sealed refresh_of", inner["refresh_of"], inner_m[6:22])
        same("sealed base", inner["base"], U64(inner_m[22:30]))
        built = dict(fc_m=fc_m, fc_w=fc_w, ctx=ctx, k_c=k_c, f=f, bind=bind)
        if refresh:
            p = self.dev.pairings[refresh]
            want = ar_w(p["pending"]["ar"])
            same("ar_hash, of the model's record written as 12.9 has it", inner["ar_hash"], wire.ar_hash(want))
            same("the record the wire device stored", self.rust.bytes("pending_record", SITE_ID), want)
            keys = self.wp[refresh]["keys"]
            built["key"] = wire.refresh_key(refresh, len(keys), fc_w, want, keys[p["gen"]], wire.refresh_root(k_c))
            self.pending[refresh] = built
            self.pairing(refresh)
        else:
            same("sealed ar_hash", inner["ar_hash"], bytes(32))
            same("sealed ar_hash in the model", inner_m[30:62], bytes(32))
        return built

    def again(self, built, bind, tk, profile, hybrid, refresh=None):
        """7.7: a device asked again while a request waits. Under the same terms each hands
        back its stored request, and nothing of the new tickets enters. Under other terms both
        refuse. Returns the Rust device's refusal, or None."""
        grants = ",".join(str(self.tickets[tk[cid]]["grant"]) for cid in sorted(tk))
        extra = [bytes(32), hashlib.sha512(b"another kem seed").digest()] if hybrid and not refresh else []
        try:
            got, why = self.rust.bytes("refresh_begin" if refresh else "fc_begin", *self.site_args(), profile, bind, bytes(32), grants, *extra), None
        except Refusal as e:
            got, why = None, str(e)
        try:
            fc_m = self.dev.fc_build(SITE_ID, self.site.identity_hash, tk, profile=profile, hybrid=hybrid, refresh_pid=refresh)
        except mc.Reject:
            fc_m = None
        same("asked again: both refuse, or neither", why is None, fc_m is not None)
        if fc_m is not None:
            same("the model hands back its stored request", fc_m, built["fc_m"])
            same("the wire device hands back its stored request", got, built["fc_w"])
        return why

    def abandon(self):
        """Both devices drop a first contact that waits."""
        self.dev.fc.pop(SITE_ID, None)
        self.rust.call("fc_abandon", SITE_ID)
        same("no request waits", self.rust.bytes("contact_request", SITE_ID), None)

    def first_contact(self, built, lose=0, spoil=False, refused=False):
        fc_m, fc_w, f = built["fc_m"], built["fc_w"], built["f"]
        hybrid = f["hybrid_flag"]
        for attempt in range(lose + 1):
            same("first contact, as stored", self.rust.bytes("contact_request", SITE_ID), fc_w)
            same("the model's stored request", self.dev.fc[SITE_ID]["fc"], fc_m)
            with Tap() as t:
                resp_m = self.site.first_contact(fc_m)
            if resp_m in self.memo:
                continue
            pid, nonce = resp_m[1:17], resp_m[17:49]
            record = ar_w(self.site.pairings[pid]["ars"][0])
            fields = {"pairing_id": pid, "site_nonce": nonce, "fc_hash": wire.H(fc_w), "cert_id": self.signer.cert_id}
            k_0 = built["k_c"]
            if hybrid:
                from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
                priv = X25519PrivateKey.from_private_bytes(t.draws[1])
                same("the site's X25519 share is the model's", priv.public_key().public_bytes_raw(), resp_m[129:161])
                y_x = priv.exchange(X25519PublicKey.from_public_bytes(f["device_share"][:32]))
                y_m, ct = self.signer.kem_encapsulate(f["device_share"][32:])
                fields["site_share"] = resp_m[129:161] + ct
                k_0 = wire.K_0_hybrid(built["ctx"], f["device_share"], fields["site_share"], built["bind"], built["k_c"], y_x, y_m)
            head = wire.encode_FcRespHead(fields)
            fields.update(sealed_AR=wire.seal_AR(wire.K_fc_resp(k_0), head, record), sig_alg=3, signature=self.signer.sign(wire.fc_signed_message(head, record)))
            self.memo[resp_m] = wire.encode_FirstContactResponse(fields)
            self.wp[pid] = dict(keys=[wire.PK_0(k_0, pid, record)], m_keys=[self.site.pairings[pid]["PK"]])
        resp_w = self.memo[resp_m]
        key = [self.signer.cert_id, 3, self.signer.pk]
        if spoil:
            bad_m, bad_w = resp_m[:-1] + bytes([resp_m[-1] ^ 1]), resp_w[:-1] + bytes([resp_w[-1] ^ 1])
            same("a spoiled signature is refused", self.rust.refuses("fc_finish", SITE_ID, bad_w, *key), "Signature" if rejects(lambda: self.dev.fc_finish(SITE_ID, bad_m, self.site.identity)) else None)
            same("the request stays", self.rust.bytes("contact_request", SITE_ID), fc_w)
        if refused:
            # The site answered, and its record is not the one either device expects.
            why = self.rust.refuses("fc_finish", SITE_ID, resp_w, *key)
            same("the site's response is refused", why is not None, rejects(lambda: self.dev.fc_finish(SITE_ID, resp_m, self.site.identity)))
            same("the request stays", self.rust.bytes("contact_request", SITE_ID), fc_w)
            same("no pairing was made", self.rust.refuses("pairing", SITE_ID) is not None, not self.dev.pairings)
            return why
        pid = self.dev.fc_finish(SITE_ID, resp_m, self.site.identity)
        Counts.replies += 1
        same("pairing_id", self.rust.bytes("fc_finish", SITE_ID, resp_w, *key), pid)
        same("the first contact is over", self.rust.bytes("contact_request", SITE_ID), None)
        self.pairing(pid)
        return pid

    def pairing(self, pid):
        """What both devices hold of a pairing."""
        got = self.rust.call("pairing", SITE_ID)
        p, wp = self.dev.pairings[pid], self.wp[pid]
        gen = int(got[1])
        Counts.states += 1
        same("pairing_id held", bytes.fromhex(got[0]), pid)
        same("generation", gen, p["gen"])
        same("pair key, against this file's own derivation", bytes.fromhex(got[2]), wp["keys"][gen])
        same("the model's pair key, against the model site's at that generation", p["PK"], wp["m_keys"][gen])
        same("a refresh is pending", got[3] != "none", p["pending"] is not None)
        if p["pending"] is not None:
            same("pending key, against this file's own derivation", bytes.fromhex(got[3]), self.pending[pid]["key"])
        same("mode", int(got[5]), p["mode"])
        pol = p["policy"]
        same("stored policy", got[6], f'{pol["profile"]},{pol["min_centres"]},{pol["tolerance"]},{pol["min_assurance"]},{pol["max_age"]}')
        same("assurance history", [bytes.fromhex(x) for x in got[7].split(",")], [ar_w(a) for a in p["ars"]])

    def in_sync(self, pid):
        """The model's helper of the same name, and the same of the wire world."""
        p, s = self.dev.pairings[pid], self.site.pairings[pid]
        m = p["PK"] == s["PK"] and p["gen"] == s["gen"]
        got = self.rust.call("pairing", SITE_ID)
        keys = self.wp[pid]["keys"]
        w = bytes.fromhex(got[2]) == keys[-1] and int(got[1]) == len(keys) - 1
        same("in_sync", w, m)
        same("the wire site is at the model site's generation", len(keys) - 1, s["gen"])
        return m

    # ------------------------------------------------------------ 8.2, 8.5: sessions

    def open_session(self, pid, lose=lambda: False, spoil=False):
        names, state = ["current", "next", "pending"], dict(k=0, w=None)

        def send(msg_m):
            which = names[state["k"]]
            state["k"] += 1
            attempt, open_w = self.rust.call("session_open", SITE_ID, which, msg_m[17:49])
            open_w = bytes.fromhex(open_w)
            Counts.messages += 1
            fo = wire.decode_SessionOpen(open_w)
            same("open device_nonce", fo["device_nonce"], msg_m[17:49])
            site_pk = self.wp[pid]["keys"][-1]
            if lose():
                return None                               # the open is lost
            try:
                reply_m = self.site.handle_open(msg_m)
            except mc.Reject:
                reply_m = None
            same(f"the site knows the sid of the {which} key", fo["sid"] == wire.sid(site_pk), reply_m is not None)
            if reply_m is None:
                return None
            s = wire.session_S(open_w, reply_m[1:33], pid, site_pk)
            reply_w = wire.encode_SessionAccept({"site_nonce": reply_m[1:33], "tag": wire.accept_tag(wire.K_acc(s), open_w, reply_m[1:33])})
            if lose():
                return None                               # the accept is lost
            if spoil:
                bad_w = reply_w[:-1] + bytes([reply_w[-1] ^ 1])
                same("a spoiled accept is refused", self.rust.refuses("session_accept", attempt, bad_w), "AcceptTag")
            sess_id, d2s, s2d = self.rust.call("session_accept", attempt, reply_w)
            Counts.replies += 1
            same("sess_id", bytes.fromhex(sess_id), wire.sess_id(s))
            same("K_d2s", bytes.fromhex(d2s), wire.K_d2s(s))
            same("K_s2d", bytes.fromhex(s2d), wire.K_s2d(s))
            state["w"] = (sess_id, wire.K_d2s(s), wire.K_s2d(s))
            return reply_m

        m = self.dev.open_session(pid, send)
        same("a session was opened", state["w"] is not None, m is not None)
        self.pairing(pid)
        return Sess(pid, m, *state["w"]) if m else None

    def record(self, s, kind, data=None):
        """Both devices seal a record. Returns it in both forms."""
        if kind == "data":
            rec_m, rec_w = mc.make_record(s.m, mc.DATA, data), self.rust.bytes("data", s.id, data)
        elif kind == "advance":
            rec_m, rec_w = self.dev.advance_record(s.m), self.rust.bytes("advance", s.id)
        else:
            rec_m, rec_w = self.dev.refresh_record(s.m, self.pending[s.pid]["fc_m"]), self.rust.bytes("refresh", s.id)
        Counts.messages += 1
        f = wire.decode_Record(rec_w)
        same("record sess_id", f["sess_id"].hex(), s.id)
        same("record seq", f["seq"], U64(rec_m[17:25]))
        content = wire.decode_record_content(wire.open_record(s.d2s, rec_w))
        site_sess = self.site.sessions[s.m["id"]]
        plain = mc.unseal(site_sess["rx"], bytes(4) + rec_m[17:25], rec_m[:25], rec_m[25:])
        same("record type", content["type"], plain[0])
        if kind == "data":
            same("data", content["payload"], plain[1:])
        elif kind == "advance":
            same("advance base", content["payload"]["base"], U64(plain[1:9]))
        else:
            same("the refresh carries the model's stored request", plain[1:], self.pending[s.pid]["fc_m"])
            same("the refresh carries the wire device's stored request", wire.encode_FirstContact(content["payload"]), self.pending[s.pid]["fc_w"])
        return dict(m=rec_m, w=rec_w, kind=kind, s=s, refresh=self.pending.get(s.pid))

    def site_reads(self, rec):
        """The model site reads a record, and its answer is translated. None if it refuses."""
        s, pid = rec["s"], rec["s"].pid
        p, wp = self.site.pairings[pid], self.wp[pid]
        gen = p["gen"]
        try:
            out = self.site.handle_record(rec["m"])
        except mc.Reject:
            return None
        if p["gen"] == gen + 1:
            # The wire site makes the same move, with the wire's own formulas.
            if rec["kind"] == "advance":
                wp["keys"].append(wire.advance(wp["keys"][-1], pid, gen + 1))
            else:
                r = rec["refresh"]
                wp["keys"].append(wire.refresh_key(pid, gen + 1, r["fc_w"], ar_w(p["ars"][-1]), wp["keys"][-1], wire.refresh_root(r["k_c"])))
            wp["m_keys"].append(p["PK"])
        else:
            assert p["gen"] == gen
        reply_m = out[0]
        site_sess = self.site.sessions[s.m["id"]]
        plain = mc.unseal(site_sess["tx"], bytes(4) + reply_m[17:25], reply_m[:25], reply_m[25:])
        if plain[0] == mc.DATA:
            content = {"type": 0, "payload": plain[1:]}
        else:
            assert plain[0] == mc.STATE
            same("the model's state record names the model site's key", plain[9:25], mc.sid_of(p["PK"]))
            content = {"type": 3, "payload": {"generation": U64(plain[1:9]), "sid": wire.sid(wp["keys"][-1])}}
        reply_w = wire.seal_record(s.s2d, bytes.fromhex(s.id), U64(reply_m[17:25]), wire.encode_record_content(content))
        return dict(m=reply_m, w=reply_w)

    def device_reads(self, s, reply):
        p = self.dev.pairings[s.pid]
        gen, records = p["gen"], len(p["ars"])
        rtype, payload = self.dev.handle_record(s.m, reply["m"])
        out = self.rust.call("record_open", s.id, reply["w"])
        Counts.replies += 1
        if rtype == mc.DATA:
            same("data read", out, ["data", payload.hex() if payload else "-"])
        else:
            adopted = "none" if p["gen"] == gen else "pending" if len(p["ars"]) > records else "next"
            same("state record", out, ["state", str(U64(payload[:8])), adopted])
        self.pairing(s.pid)
        return out


def rejects(f):
    try:
        f()
    except mc.Reject:
        return True
    return False


# ---------------------------------------------------------------- the flows

def flow_whole(rust, signer, n, hybrid):
    """Everything in the scope, in one run, with losses. Profile T for one centre, F for more."""
    L = Lockstep(rust, n, f=1 if n > 1 else 0, min_centres=n, seed=b"whole %d %d" % (n, hybrid), signer=signer)
    profile = 1 if n > 1 else 2
    # (a) association: the first activation response is lost once, and one is spoiled first.
    for k, c in enumerate(L.centres):
        L.activate(c, lose=1 if k == 0 else 0, spoil=(k == 0))
    c0 = L.centres[0]
    # 6.4: the account is pending until one exchange completes. A request is lost, then a
    # response, then a response arrives spoiled, then the right one.
    assert L.exchange(c0, 0, lose_request=1, lose_response=1, spoil=True)[0] == 0
    for c in L.centres[1:]:
        assert L.exchange(c, 0)[0] == 0
    # 6.6: a second component, direct, whose response is lost once.
    enrol, seed = mc.rand(16), mc.rand(32)
    c0.issue(enrol, seed, channel=1, subtype=0, level=3)
    assert L.exchange(c0, 1, add=(enrol, seed, b"\x01\x00\xff"), lose_response=1)[0] == 0
    # An add with a wrong seed: an authenticated refusal, and the chain goes on without it.
    enrol2, seed2 = mc.rand(16), mc.rand(32)
    c0.issue(enrol2, seed2)
    assert L.exchange(c0, 1, add=(enrol2, bytes(32), b"\x02\x01\xff"))[0] == 4
    # A ticket for a site the centre does not know: status 2.
    assert L.exchange(c0, 3, bytes(16) + bytes(32))[0] == 2

    # (b), (c): tickets, one of whose responses is lost, and the first contact, whose
    # response is spoiled, then lost, then read.
    bind, tk = L.get_tickets(lose_response=1)
    built = L.build(bind, tk, profile, hybrid)
    pid = L.first_contact(built, lose=1, spoil=True)
    assert L.in_sync(pid)

    # (d) a session, data both ways, and the first advance (step 7 of 7.5).
    s = L.open_session(pid, spoil=True)
    for text in (b"hello", b""):
        L.device_reads(s, L.site_reads(L.record(s, "data", text)))
    L.device_reads(s, L.site_reads(L.record(s, "advance")))
    assert L.in_sync(pid) and L.dev.pairings[pid]["gen"] == 1

    # An advance whose reply is lost. The site is ahead.
    L.site_reads(L.record(s, "advance"))
    assert not L.in_sync(pid)
    # A new session whose accept under the next key is lost: no session, and nothing adopted.
    drops = iter([False, False, True])           # the open under the current key, the open under the next, its accept
    assert L.open_session(pid, lose=lambda: next(drops, False)) is None
    assert not L.in_sync(pid)
    # The device restarts from its stored state, and the next session shows the outcome.
    rust.call("restart")
    s = L.open_session(pid)
    assert s is not None and L.in_sync(pid) and L.dev.pairings[pid]["gen"] == 2

    # A refresh that commits.
    bind, tk = L.get_tickets()
    L.build(bind, tk, profile, 0, refresh=pid)
    L.device_reads(s, L.site_reads(L.record(s, "refresh")))
    assert L.in_sync(pid) and L.dev.pairings[pid]["gen"] == 3 and len(L.dev.pairings[pid]["ars"]) == 2

    # A refresh whose reply is lost, with an advance left in flight from the old base.
    s = L.open_session(pid)
    bind, tk = L.get_tickets()
    L.build(bind, tk, profile, 0, refresh=pid)
    stale = L.record(s, "advance")
    s2 = L.open_session(pid)
    L.site_reads(L.record(s2, "refresh"))               # commits; the reply is lost
    reply = L.site_reads(stale)                         # the late advance does not advance again
    assert L.site.pairings[pid]["gen"] == 4
    L.device_reads(s, reply)                            # and its reply names the refresh key
    assert L.in_sync(pid) and len(L.dev.pairings[pid]["ars"]) == 3

    # The same loss, found by the next session instead: the pending key is the third tried.
    bind, tk = L.get_tickets()
    L.build(bind, tk, profile, 0, refresh=pid)
    s = L.open_session(pid)
    L.site_reads(L.record(s, "refresh"))                # commits; the reply is lost
    rust.call("restart")
    s = L.open_session(pid)
    assert L.in_sync(pid) and L.dev.pairings[pid]["gen"] == 5 and len(L.dev.pairings[pid]["ars"]) == 4

    # A refresh that never arrives is given up by advancing, and can never commit.
    bind, tk = L.get_tickets()
    L.build(bind, tk, profile, 0, refresh=pid)
    held = L.record(s, "refresh")
    s2 = L.open_session(pid)
    give_up = L.record(s2, "advance")
    assert L.dev.pairings[pid]["pending"] is not None   # sending alone drops nothing
    L.device_reads(s2, L.site_reads(give_up))
    assert L.dev.pairings[pid]["pending"] is None and L.in_sync(pid)
    L.device_reads(s, L.site_reads(held))               # late: a generation that is past
    assert L.site.pairings[pid]["gen"] == 6 and L.in_sync(pid) and len(L.dev.pairings[pid]["ars"]) == 4

    # An advance that arrives after the refresh committed: the site names the refresh key.
    s = L.open_session(pid)
    bind, tk = L.get_tickets()
    L.build(bind, tk, profile, 0, refresh=pid)
    give_up = L.record(s, "advance")
    s2 = L.open_session(pid)
    L.site_reads(L.record(s2, "refresh"))               # commits; the reply is lost
    L.device_reads(s, L.site_reads(give_up))
    assert L.in_sync(pid) and L.dev.pairings[pid]["pending"] is None and len(L.dev.pairings[pid]["ars"]) == 5

    # Two sessions at once, and a record replayed to the site.
    a, b = L.open_session(pid), L.open_session(pid)
    for sess, text in ((a, b"one"), (b, b"two"), (b, b"three"), (a, b"four")):
        L.device_reads(sess, L.site_reads(L.record(sess, "data", text)))
    rec = L.record(a, "data", b"x")
    assert L.site_reads(rec) is not None and L.site_reads(rec) is None
    assert L.in_sync(pid)
    assert not mc.Env.violations and not mc.Env.combine_violations


def flow_refused_refresh(rust, signer):
    """The site's tolerance changed since pairing, so the two ends would build different
    records. The refresh is refused before anything is committed, and is then given up."""
    L = Lockstep(rust, 2, f=0, min_centres=2, seed=b"refused refresh", signer=signer)
    for c in L.centres:
        L.activate(c)
    bind, tk = L.get_tickets()
    pid = L.first_contact(L.build(bind, tk, 1, 1))
    L.site.tol[1] = 1                                   # the device still holds the old published policy
    s = L.open_session(pid)
    bind, tk = L.get_tickets()
    L.build(bind, tk, 1, 0, refresh=pid)
    out = L.device_reads(s, L.site_reads(L.record(s, "refresh")))
    assert out == ["state", "0", "none"] and L.site.pairings[pid]["gen"] == 0
    assert L.dev.pairings[pid]["pending"] is not None and len(L.site.pairings[pid]["ars"]) == 1
    L.device_reads(s, L.site_reads(L.record(s, "advance")))
    assert L.dev.pairings[pid]["pending"] is None and L.in_sync(pid) and len(L.dev.pairings[pid]["ars"]) == 1


def lied(p, lie):
    """A ticket response of the model, with the lie a centre tells in it."""
    t, issued = p[32:191], U64(p[211:219])
    if "life" in lie:
        p = p[:219] + struct.pack(">Q", issued + lie["life"]) + p[227:]
    if "centre" in lie:
        p = p[:32] + t[:1] + struct.pack(">H", lie["centre"]) + t[3:] + p[191:]
    if "claim" in lie:
        p = p[:191] + bytes([lie["claim"]]) + p[192:]
    if "alts" in lie:
        p = p[:193] + struct.pack(">H", lie["alts"]) + p[195:]
    if "record" in lie:
        p = p[:227] + struct.pack(">I", lie["record"]) + p[231:]
    if "e_eff" in lie:
        p = p[:231] + struct.pack(">I", lie["e_eff"])
    assert len(p) == 235
    return p


# What the model's device says when it refuses to build a request, and the checks of 7.3, 7.5
# and 7.7 that each of those stands for, by the name the Rust device gives them.
MODEL_REASON = {
    "a request is waiting under other terms": {"Terms"},
    "profile T takes one ticket": {"TicketCount"},
    "below the device's own policy": {"ProfileFloor", "TicketCount"},
    "the account is closed": {"Retired"},
    "the ticket names another centre or site": {"TicketCentre", "TicketSite"},
    "ticket": {"PolicyVersion", "TicketLife", "BreachedLeg"},
    "device claim higher than own records support": {"DeviceClaim"},
    "the site's record has changed": {"RecordVersion"},
    "assurance below the device's own policy": {"Assurance"},
    "a break is declared: no new pairing in hybrid mode": {"DeclaredBreak"},
    "a ticket of a centre that is not in use": {"CentreNotInUse"},
}


def lying_tickets(L, lie, centres=None):
    """Tickets from a centre that lies, in both worlds."""
    L.lie = lie
    bind, tk = L.get_tickets(centres)
    L.lie = None
    out = {}
    for cid, p in tk.items():
        out[cid] = lied(p, lie)
        L.tickets[out[cid]] = L.tickets[p]
    return bind, out


def flow_refusals(rust, signer):
    """A centre that lies in a ticket response, and requests the device's own policy forbids.
    Both devices refuse to build a request, at the same step."""
    # A device claim of level 3 where the device holds one optical component: each device
    # measures the claim against its own records (7.3, check 4). A ticket response that names
    # version 2 of the site's record, where both devices hold version 1 (7.3, check 5).
    for lie, want in (({"life": 601}, "TicketLife"), ({"life": 599}, "TicketLife"), ({"centre": 9}, "TicketCentre"), ({"claim": 3}, "DeviceClaim"),
                      ({"record": 2}, "RecordVersion")):
        L = Lockstep(rust, 1, f=0, min_centres=1, seed=b"lie " + want.encode(), signer=signer)
        L.activate(L.centres[0])
        bind, tk = lying_tickets(L, lie)
        same("refused for the lie", L.build(bind, tk, 2, 1), want)
        # Without the lie, both build.
        bind, tk = L.get_tickets()
        assert isinstance(L.build(bind, tk, 2, 1), dict)

    # 7.3 orders its checks: the device's own records are check 4, and the version of the
    # site's record is check 5. A ticket response that fails both is refused for the claim, in
    # both worlds.
    L = Lockstep(rust, 1, f=0, min_centres=1, seed=b"lie twice", signer=signer)
    L.activate(L.centres[0])
    bind, tk = lying_tickets(L, {"claim": 3, "record": 2})
    same("refused for the claim, which is checked first", L.build(bind, tk, 2, 1), "DeviceClaim")
    same("and the model names the same check", L.model_reason, "device claim higher than own records support")

    # The version of the site's record that the device holds, or an older one: both build.
    for version in (5, 4):
        L = Lockstep(rust, 1, f=0, min_centres=1, seed=b"record %d" % version, signer=signer, record_version=5)
        L.activate(L.centres[0])
        bind, tk = lying_tickets(L, {"record": version})
        assert isinstance(L.build(bind, tk, 2, 1), dict)

    # A centre that states another `E_eff` than the site noted. Each device writes the centre's
    # word in the record it expects, the site writes its own, and both refuse the site's answer.
    L = Lockstep(rust, 1, f=0, min_centres=1, seed=b"e_eff", signer=signer)
    L.activate(L.centres[0])
    bind, tk = lying_tickets(L, {"e_eff": mc.Env.now // mc.EPOCH + 1})
    assert L.first_contact(L.build(bind, tk, 2, 1), refused=True) is not None

    # The device's own policy: profile F demanded, and profile T asked for.
    L = Lockstep(rust, 1, f=0, min_centres=1, seed=b"floor", signer=signer)
    L.activate(L.centres[0])
    L.dev.profile_floor = 1
    rust.call("set_policy", 1, 1, 0, 0, 1, 0)
    bind, tk = L.get_tickets()
    same("refused for the profile", L.build(bind, tk, 2, 1), "ProfileFloor")

    # 7.5, check 2: "under profile T there is exactly one ticket". Two tickets of two
    # operators, asked under T: neither device builds. With one of them, both do.
    L = Lockstep(rust, 2, f=0, min_centres=1, seed=b"two under T", signer=signer)
    for c in L.centres:
        L.activate(c)
    bind, tk = L.get_tickets()
    same("refused: profile T takes one ticket", L.build(bind, tk, 2, 1), "TicketCount")
    same("and the model says so", L.model_reason, "profile T takes one ticket")
    bind, tk = L.get_tickets(centres=L.centres[:1])
    assert isinstance(L.build(bind, tk, 2, 1), dict)
    # 7.5 orders its checks: the profile is check 1, and the count of tickets check 2. Two
    # tickets under T on a device whose policy demands F fail both, and both devices name
    # the profile.
    L = Lockstep(rust, 2, f=0, min_centres=1, seed=b"two under T, floor F", signer=signer)
    for c in L.centres:
        L.activate(c)
    L.dev.profile_floor = 1
    rust.call("set_policy", 1, 1, 0, 0, 1, 0)
    bind, tk = L.get_tickets()
    same("refused for the profile, which is checked first", L.build(bind, tk, 2, 1), "ProfileFloor")
    same("and the model names the same check", L.model_reason, "below the device's own policy")

    # Fewer tickets than the site's policy asks for.
    L = Lockstep(rust, 2, f=0, min_centres=2, seed=b"few", signer=signer)
    for c in L.centres:
        L.activate(c)
    bind, tk = L.get_tickets(centres=L.centres[:1])
    same("refused for the count", L.build(bind, tk, 1, 1), "TicketCount")

    # A site leg at level 0 and no key exchange: below the floor of 1.
    L = Lockstep(rust, 1, f=0, min_centres=1, seed=b"low", signer=signer)
    L.centres[0].sites[SITE_ID]["claim"] = mc.claim(0)
    L.activate(L.centres[0])
    bind, tk = L.get_tickets()
    same("refused for assurance", L.build(bind, tk, 2, 0), "Assurance")
    bind, tk = L.get_tickets()
    pid = L.first_contact(L.build(bind, tk, 2, 1))      # with the hybrid exchange it reaches 1
    assert L.in_sync(pid)


def flow_exchanges(rust, signer):
    """6.5 and 6.8: a new revocation secret, a request a centre does not serve, responses that
    open and are not as listed, and a retirement."""
    L = Lockstep(rust, 4, f=0, min_centres=1, seed=b"exchanges", signer=signer)
    for c in L.centres:
        L.activate(c)
    c0, c1, c2, c3 = L.centres
    acct = L.dev.assoc[c0.cid]["acct"]
    commit = lambda r: mc.H(mc.L("MC1 revoke") + r)[:32]
    status9 = lambda body: b"\x09" + body[1:]          # a status no table lists
    refusal_with_payload = lambda body: b"\x02" + body[1:]

    # 6.5: the new secret stands when the response opens. It is lost once first.
    old = L.dev.revocation[c0.cid]
    assert L.exchange(c0, 6, lose_response=1)[0] == 0
    assert L.dev.revocation[c0.cid] != old
    same("the centre holds the commitment to the secret both devices hold", commit(rust.bytes("revocation", 1)), c0.accounts[acct]["revoke"])

    # 6.8: a response that opens and is not as listed. The exchange is complete, and nothing
    # in it is applied: no claim, no ticket, no new secret.
    assert L.exchange(c0, 0, odd=status9)[0] == mc.UNREAD
    bind = L.dev.new_bind()
    assert L.exchange(c0, 3, SITE_ID + bind, odd=refusal_with_payload)[0] == mc.UNREAD
    assert L.exchange(c0, 3, SITE_ID + bind, odd=status9)[0] == mc.UNREAD
    held = L.dev.revocation[c0.cid]
    same("no secret is in doubt before", rust.call("in_doubt", 1)[0], "0")
    assert L.exchange(c0, 6, odd=status9)[0] == mc.UNREAD
    assert L.dev.revocation[c0.cid] == held
    # 6.5: "the device tells its owner that this account may not close on its secret". The
    # model's device has no such state: this is the Rust device alone.
    same("the wire device says its secret is in doubt", rust.call("in_doubt", 1)[0], "1")
    # 6.5 beside 6.8: the centre took the new commitment, and neither device took the secret.
    same("the centre's commitment is no longer to the secret the devices hold", c0.accounts[acct]["revoke"] != commit(rust.bytes("revocation", 1)), True)
    # An add whose response is not as listed adds nothing, in either world. The centre has
    # mixed the seed in, so the account goes no further there, and nothing more is run on it.
    enrol, seed = mc.rand(16), mc.rand(32)
    c0.issue(enrol, seed, channel=1, subtype=0, level=3)
    before = L.supported(c0)
    same("no account is in doubt before", rust.call("account_in_doubt", 1)[0], "0")
    assert L.exchange(c0, 1, add=(enrol, seed, b"\x01\x00\xff"), odd=status9)[0] == mc.UNREAD
    assert L.supported(c0) == before and len(L.dev.assoc[c0.cid]["comps"]) == 1
    # 6.6: "The device tells its owner, and a new enrolment replaces the account." The model's
    # device has no such state: this is the Rust device alone.
    same("the wire device says its account is in doubt", rust.call("account_in_doubt", 1)[0], "1")

    # 6.6: "Where a new enrolment does replace the account, the device then closes the old one
    # with a revoke request (section 6.5), which needs no channel." At the fourth centre the
    # secret is not in doubt. The model's device builds the request from the account and the
    # secret it holds, and the model's centre closes the account on it.
    old_acct = L.dev.assoc[c3.cid]["acct"]
    enrol, seed = mc.rand(16), mc.rand(32)
    c3.issue(enrol, seed, channel=1, subtype=0, level=3)
    assert L.exchange(c3, 1, add=(enrol, seed, b"\x01\x00\xff"), odd=status9)[0] == mc.UNREAD
    same("the wire device says this account is in doubt too", rust.call("account_in_doubt", 4)[0], "1")
    revoke_m = L.dev.revoke_request(c3.cid)
    same("nothing is closed before the new account is made", rust.call("revoke_requests"), [])
    L.activate(c3)
    same("the account was replaced in both devices", L.dev.assoc[c3.cid]["acct"] != old_acct, True)
    same("the account that replaced it is in no doubt", rust.call("account_in_doubt", 4)[0], "0")
    # "It sends that request once the new account has completed its first exchange".
    same("no revoke request before the new account's first exchange", rust.call("revoke_requests"), [])
    assert L.exchange(c3, 0)[0] == 0
    (handed,) = rust.call("revoke_requests")
    to, revoke_w = handed.split(":")
    f = wire.decode_RevokeRequest(bytes.fromhex(revoke_w))
    same("the revoke request: its centre, the old account and that account's secret", (int(to), f["centre_id"], f["account_id"], f["r"]),
         (4, int.from_bytes(revoke_m[1:3], "big"), revoke_m[3:19], revoke_m[19:51]))
    same("the old account is open until the request arrives", c3.accounts[old_acct]["status"] != "closed", True)
    same("the model's centre answers a revoke request with nothing", c3.handle_revoke(revoke_m), b"")
    same("and has closed the old account", c3.accounts[old_acct]["status"], "closed")
    rust.call("revoke_sent", bytes.fromhex(revoke_w))
    same("the request that was sent is dropped", rust.call("revoke_requests"), [])
    assert L.exchange(c3, 0)[0] == 0                    # the new account goes on

    # 6.8: status 6. This centre serves no tickets. Neither device asks it for one again.
    serve = c1._execute
    c1._execute = lambda a, acct, m, rtype, pl: c1._not_served() if rtype == 3 else serve(a, acct, m, rtype, pl)
    assert L.exchange(c1, 3, SITE_ID + bind)[0] == mc.NOT_SERVED
    same("a type the centre does not serve is not asked again", rust.refuses("ticket", 2, SITE_ID, bind),
         "NotServed" if rejects(lambda: L.dev.request(c1.cid, 3, SITE_ID + bind)) else None)
    assert L.exchange(c1, 0)[0] == 0                    # every other request goes on
    # Another refusal teaches nothing: status 2, for a site the centre does not know, and the
    # next ticket request is built.
    assert L.exchange(c2, 3, bytes(16) + bind)[0] == 2
    assert L.exchange(c2, 3, SITE_ID + bind)[0] == 0

    # 6.8: a retirement. The account is closed to the device from the stored request on, and
    # any response that opens deletes it: one lost and then read, and one not as listed.
    assert L.exchange(c1, 7, lose_response=1)[0] == 0
    same("three associations are left", rust.call("centres"), ["1,3,4"])
    assert L.exchange(c2, 7, odd=status9)[0] == mc.UNREAD
    same("the account is gone all the same", rust.call("centres"), ["1,4"])


def flow_transfer(rust, rust2, signer):
    """6.7: an account moved to a new device. The new device supports what the old one said
    it did, and nothing where it was told nothing."""
    L = Lockstep(rust, 1, f=0, min_centres=1, seed=b"transfer", signer=signer)
    c = L.centres[0]
    L.activate(c)
    assert L.exchange(c, 0)[0] == 0
    level, alts = L.supported(c)
    assert (level, alts) == (2, 0)
    old = L.dev.assoc[c.cid]["acct"]

    def transfer(close_old):
        enrol, t = mc.rand(16), mc.rand(32)
        # 6.7, step 3: "With no centre accepted there is no payload."
        now = mc.Env.now
        same("no payload before the centre has accepted", rust.refuses("transfer_payload", enrol, now), 'State("no centre has accepted the transfer")')
        # 6.7: "A centre that has not accepted is left out of the payload", one that was asked
        # and has not answered among them. "With no centre accepted there is no payload."
        waiting = lambda: same("no payload while the centre has not answered", rust.refuses("transfer_payload", enrol, now), 'State("no centre has accepted the transfer")')
        assert L.exchange(c, 5, enrol + t + bytes([close_old]), asked=waiting)[0] == 0

        def payload(at=now):
            qr = wire.decode_QrPayloadText(rust.call("transfer_payload", enrol, at)[0])
            same("the transfer payload", (qr["flags"], qr["introducer_id"], qr["enrol_id"], qr["centres"]),
                 (1, bytes(16), enrol, [{"centre_id": 1, "t": t, "level": level, "kex_alts": alts}]))

        payload()
        # 6.7, step 2: "A request that names an `enrol_id` the centre already holds is answered
        # with status 4, and what is held stays." The payload still carries the first `t`.
        assert L.exchange(c, 5, enrol + mc.rand(32) + bytes([close_old]))[0] == 4
        same("the centre holds the first t", c.pending[enrol]["seed"], t)
        payload()
        # 6.7: "The old device shows the payload for 10 minutes at most, counted from its first
        # request, and then deletes each `t`. A centre drops its component 10 minutes after it
        # stored it." The life is the model's own number for a transfer component. The model's
        # device has no payload to show: the end is the Rust device alone.
        payload(now + mc.SHOWN_LIFE - 1)
        same("no payload when the ten minutes are up", rust.refuses("transfer_payload", enrol, now + mc.SHOWN_LIFE), 'State("the transfer is over")')
        same("nothing is deleted before then", rust.call("transfer_expire", now + mc.SHOWN_LIFE - 1), ["0"])
        payload()
        same("the device holds the t until then", t in rust.bytes("state"), True)
        same("the t is deleted then", rust.call("transfer_expire", now + mc.SHOWN_LIFE), ["1"])
        same("and is in the stored state no longer", t in rust.bytes("state"), False)
        same("and no payload is left, at any time", rust.refuses("transfer_payload", enrol, now), 'State("no centre has accepted the transfer")')
        return enrol, t

    # A new device that is told nothing of its source: its records support nothing, and both
    # devices refuse the centre's claim of level 2.
    issued = transfer(0)
    N = Lockstep(rust2, 1, f=0, min_centres=1, seed=b"", signer=signer, beside=L)
    N.activate(c, obs=b"\x04\x00\xff", issued=issued)
    assert N.exchange(c, 0)[0] == 0
    assert N.supported(c) == (0, 0)
    same("the old account stays open", c.accounts[old]["status"], "active")
    bind, tk = N.get_tickets()
    same("refused: the records support nothing", N.build(bind, tk, 2, 1), "DeviceClaim")

    # A new device that is told. The old account closes at the new one's first exchange.
    issued = transfer(1)
    N = Lockstep(rust2, 1, f=0, min_centres=1, seed=b"", signer=signer, beside=L)
    N.activate(c, obs=b"\x04\x00\xff", source=(level, alts), issued=issued)
    same("the old account is open until the new one's first exchange", c.accounts[old]["status"], "active")
    assert N.exchange(c, 0)[0] == 0
    same("and closed by it", c.accounts[old]["status"], "closed")
    assert N.supported(c) == (level, alts)
    bind, tk = N.get_tickets()
    pid = N.first_contact(N.build(bind, tk, 2, 1))
    assert N.in_sync(pid)


def flow_network(rust, signer):
    """9.3: a network component is worth the key exchange it rode on, and a claim at level 1
    names no other."""
    L = Lockstep(rust, 1, f=0, min_centres=1, seed=b"network", signer=signer)
    c = L.centres[0]
    L.activate(c, level=1, obs=b"\x03\x00\x01")
    assert L.supported(c) == (1, 0b10)
    bind, tk = lying_tickets(L, {"alts": 0b110})
    same("refused: the claim names an exchange no component rode on", L.build(bind, tk, 2, 0), "DeviceClaim")
    bind, tk = lying_tickets(L, {"claim": 2})
    same("refused: a level the records do not support", L.build(bind, tk, 2, 0), "DeviceClaim")
    bind, tk = L.get_tickets()
    pid = L.first_contact(L.build(bind, tk, 2, 0))      # level 1 by the exchange the table trusts
    assert L.in_sync(pid) and L.score(pid) == 1

    # 9.3: "A device MUST refuse a `device_claim` above the level its records support, and one
    # at level 1 that names a key exchange they do not. The second holds whatever level the
    # records support". The records now support level 2. A centre claims level 1 with an
    # exchange no record names, and both devices refuse.
    enrol, seed = mc.rand(16), mc.rand(32)
    c.issue(enrol, seed, channel=2, subtype=1, level=2)
    assert L.exchange(c, 1, add=(enrol, seed, b"\x02\x01\xff"))[0] == 0
    assert L.supported(c) == (2, 0b10)
    bind, tk = lying_tickets(L, {"claim": 1, "alts": 0b110})
    same("refused at level 2 too: the claim names an exchange no record does", L.build(bind, tk, 2, 0), "DeviceClaim")
    same("and the model names the same check", L.model_reason, "device claim higher than own records support")
    # "A centre may say less than the truth of a level": level 1 with the exchange the network
    # component rode on. Both build.
    bind, tk = lying_tickets(L, {"claim": 1, "alts": 0b10})
    assert isinstance(L.build(bind, tk, 2, 0), dict)


def flow_operators(rust, signer):
    """7.1, 9.5: centres are counted and scored by who runs them, under the manifest held."""
    L = Lockstep(rust, 2, f=0, min_centres=2, seed=b"one operator", signer=signer, operators={1: 7, 2: 7})
    for c in L.centres:
        L.activate(c)
    bind, tk = L.get_tickets()
    same("two centres of one operator are one contribution", L.build(bind, tk, 1, 1), "TicketCount")
    L.set_operators({})
    same("two centres the manifest does not name are one", L.build(bind, tk, 1, 1), "TicketCount")
    # One named and one not are two contributions (7.1), and the model's device builds. The
    # Rust device does not: 7.5, check 6, has every ticket from "a centre that is active in the
    # manifest the device holds", and a centre the manifest does not name is not one. The
    # model's set of centres not in use holds only centres the manifest names. See the README,
    # "Differences from the model".
    L.set_operators({1: 7})
    grants = ",".join(str(L.tickets[tk[cid]]["grant"]) for cid in sorted(tk))
    same("a ticket of a centre the manifest does not name", rust.refuses("fc_begin", *L.site_args(), 1, bind, bytes(32), grants, bytes(32), bytes(64)), "CentreNotInUse")
    L.set_operators({1: 7, 2: 9})
    pid = L.first_contact(L.build(bind, tk, 1, 1))
    assert L.in_sync(pid)

    # Scoring. Three centres and a tolerance of 1. The third centre's site leg is at level 1.
    # With one operator each the second best is 2. With the first two under one operator it is 1.
    L = Lockstep(rust, 3, f=1, min_centres=2, seed=b"scored by operator", signer=signer, operators={1: 7, 2: 7, 3: 8})
    L.centres[2].sites[SITE_ID]["claim"] = mc.claim(1, 0, 0b10)
    for c in L.centres:
        L.activate(c)
    L.dev.min_assurance = 2
    d = L.dev
    rust.call("set_policy", d.profile_floor, d.min_centres, d.tol[1], d.tol[2], d.min_assurance, d.max_age)
    bind, tk = L.get_tickets()
    same("the best leg of each operator, and the second of those", L.build(bind, tk, 1, 0), "Assurance")
    L.set_operators({1: 7, 2: 9, 3: 8})
    pid = L.first_contact(L.build(bind, tk, 1, 0))
    assert L.in_sync(pid) and L.score(pid) == 2
    # 9.5: "A stored record is scored under the manifest held now."
    L.set_operators({1: 7, 2: 7, 3: 8})
    assert L.score(pid) == 1
    L.set_operators({})
    assert L.score(pid) == 0                            # one operator, and a tolerance of one


def flow_breaches(rust, signer):
    """7.5 and 9.5: a breach that touches a leg. Before a request is built, and whenever the
    stored record is scored."""
    L = Lockstep(rust, 2, f=1, min_centres=2, seed=b"breaches", signer=signer)
    for c in L.centres:
        L.activate(c)
    now = mc.Env.now
    asked_from = (now // mc.EPOCH - 1) * mc.EPOCH       # the site's key is of generation 1, in effect this epoch
    past = now - 10 ** 6
    cases = (
        ("a breach that has not ended", (past, mc.OPEN), True),
        ("one that ended, and the site's key has not been renewed since", (past, now - 100), True),
        ("one that ended 300 seconds before the key could have been asked for", (past, asked_from - 300), True),
        ("one that ended a second earlier: the key was renewed", (past, asked_from - 301), False),
        ("one that began 1,200 seconds after the record's time", (now + 1200, mc.OPEN), True),
        ("one that began a second later: it does not touch the record", (now + 1201, mc.OPEN), False),
    )
    bind, tk = L.get_tickets()
    for what, interval, touches in cases:
        L.set_table(1, 0b10, {1: [interval]})
        built = L.build(bind, tk, 1, 0)
        if touches:
            same(what, built, "BreachedLeg")
        else:
            assert isinstance(built, dict), what
            L.abandon()
    # A breach of a centre that gave no ticket touches nothing.
    L.set_table(1, 0b10, {9: [(past, mc.OPEN)]})
    pid = L.first_contact(L.build(bind, tk, 1, 0))
    assert L.in_sync(pid) and L.score(pid) == 2
    # The stored record, scored under each table: a touched leg counts for nothing.
    for what, interval, touches in cases:
        L.set_table(1, 0b10, {1: [interval]})
        same(what + ", scored", L.score(pid), 0 if touches else 2)
    L.set_table(1, 0b10, {})
    assert L.score(pid) == 2


def flow_terms(rust, signer):
    """7.7: a waiting request keeps its terms."""
    L = Lockstep(rust, 2, f=0, min_centres=1, seed=b"terms", signer=signer)
    for c in L.centres:
        L.activate(c)
    bind, tk = L.get_tickets()
    built = L.build(bind, tk, 1, 1)
    bind2, tk2 = L.get_tickets()
    one = dict(list(tk2.items())[:1])
    assert L.again(built, bind2, tk2, 1, 1) is None
    same("another key exchange", L.again(built, bind2, tk2, 1, 0), "Terms")
    same("another profile", L.again(built, bind2, one, 2, 1), "Terms")
    pid = L.first_contact(built)
    s = L.open_session(pid)
    L.device_reads(s, L.site_reads(L.record(s, "advance")))
    # A refresh that waits.
    bind, tk = L.get_tickets()
    waiting = L.build(bind, tk, 1, 0, refresh=pid)
    bind2, tk2 = L.get_tickets()
    one = dict(list(tk2.items())[:1])
    assert L.again(waiting, bind2, tk2, 1, 0, refresh=pid) is None
    same("a refresh under another profile", L.again(waiting, bind2, one, 2, 0, refresh=pid), "Terms")
    L.device_reads(s, L.site_reads(L.record(s, "refresh")))
    assert L.in_sync(pid) and L.dev.pairings[pid]["gen"] == 2


# ---------------------------------------------------------------- layer 5: the device's reader
#
# The model's reader for a device (`l5.DeviceView`, on `l5.Reader`) and the Rust reader
# (`src/layer5.rs`) are given the same things in the same order, and after every one what each
# holds is compared. The worlds are the ones the model's own tests build (test_l5.py): its
# governance, its centres' registries, its witnesses, its sites. `l5wire` writes what they make
# as section 12 has it, with real signatures.

l5 = t5 = KEYS5 = None
U16 = lambda b: struct.unpack(">H", b)[0]

# Each reason of the model's reader, and the checks of the Rust reader it stands for.
REASON5 = {
    "a reader does not begin from that manifest": {"ManifestBegin"},
    "not the next manifest": {"ManifestNumber"},
    "does not follow the manifest held": {"ManifestPrev", "ManifestDate"},
    "signatures": {"ManifestSignatures", "TableSignatures"},
    "a centre is suspended, never dropped": {"ManifestCentres"},
    "a federation with witnesses does not go without": {"ManifestWitnesses"},
    "signed under another manifest": {"TableManifest"},
    "not newer than the table held": {"TableNumber", "TableDate"},
    "not a centre of the manifest": {"CentreNotActive"},
    "this centre signed two snapshots under one number": {"TwoHistories", "CentreStopped"},
    "a newer manifest is needed first": {"ManifestBehind"},
    "signature": {"SnapshotSignature", "RecordSignature"},
    "the snapshot names another manifest": {"SnapshotManifest"},
    "the snapshot is too old, or from the future": {"SnapshotOld", "SnapshotAhead"},
    "too few witnesses": {"NotWitnessed"},
    "older than the snapshot held": {"SnapshotNumber"},
    "a later snapshot with an earlier time": {"SnapshotTime"},
    "a newer policy table is needed first": {"TableBehind"},
    "the snapshot names another policy table": {"SnapshotTable"},
    "no snapshot in date from this centre": {"NoSnapshot", "SnapshotOld"},
    # The model reads a proof against the root it holds. A `SiteAnswer` of 12.11 also names the
    # snapshot it was made under, and the Rust reader refuses one made under another before it
    # reads the proof.
    "proof": {"Path", "ProofKey", "AnswerSnapshot"},
    "the two leaves are not neighbours": {"Neighbours"},
    "the two leaves are not either side of the key": {"Between"},
    "already pinned": {"Pinned"},
    "no centre vouches for this site": {"PinCentres"},
    "profile F rests on two centres with different operators": {"PinOperators"},
    # The model asks in one line whether a snapshot is held and whether it is witnessed.
    "profile F rests on witnessed snapshots": {"PinWitnessed", "NoSnapshot"},
    # 12.11: an answer says whether the site is there (`present`), and its proof must show the
    # same. The model's answer has no such field: a record that is missing, or a proof of
    # absence beside a record, is "does not hold".
    "this centre does not hold the site": {"EntryAbsent", "AnswerPresent"},
    "the site is not active at this centre": {"EntrySuspended", "RecordSite"},
    "the entry names another identity key": {"EntryIdentity"},
    "the centres do not agree on the identity key": {"CentresDisagree"},
    "the site itself shows another identity key": {"SiteDisagrees"},
    "the record is not the one the entry names, nor a newer one": {"RecordStale"},
    "the site signed two records with one number": {"TwoRecords"},
    "the centres show another identity key than the one pinned": {"PinnedKey"},
    "not signed by the pinned identity key": {"NotPinned", "RecordIdentity", "RecordSignature"},
    "not newer than the record held": {"RecordNotNewer"},
    "the site's record does not list this certificate": {"CertListed"},
    "certificate": {"CertSite", "CertSignature"},
    "a certificate lives at most 90 days": {"CertSpan"},
    "the certificate is out of date": {"CertEarly", "CertExpired"},
    "this site was pinned on one centre's word": {"PinProfile"},
}
ALARM5 = {
    "governance signed two manifests with one number": "manifests",
    "governance signed two policy tables with one number": "tables",
    "a centre signed two snapshots under one number": "histories",
    "a site signed two records with one number": "records",
    "the centres show another identity key than the one pinned": "key",
}
NAME5 = b"example.com"


def world5(seed, **kw):
    """A world of the model's own layer 5 tests, with what turns it into section 12."""
    mc.reset(seed)                                       # so that the audit of the world before has nothing to say
    w = t5.world5(seed=seed, **kw)
    w.w5 = l5wire.Wire5(l5, wire, KEYS5)
    w.w5.manifest(w.manifest[0])
    w.w5.policy(w.policy[0])
    w.certs = {}                                         # the model's cert_id -> the certificate
    w.readers = []
    return w


def site5(w, **kw):
    """A site registered at every centre (the model's `new_site`), with no association."""
    site = t5.new_site(w, associate=False, **kw)
    cert5(w, site, site.online[1])
    return site


def cert5(w, site, cert):
    w.w5.know(site.identity)                             # before its certificate: a signature is by a key the translator knows
    w.w5.cert(cert)
    w.certs[l5.cert_id_of(cert)] = cert
    return cert


def publish5(w, step=3600, pubs=None, wits=None):
    """Every centre states its registry and the witnesses sign (the model's `publish`)."""
    mc.Env.now += step
    out = [p.publish(w.wits if wits is None else wits) for p in (pubs or w.pubs)]
    learn5(w)
    return out


def learn5(w):
    """The translator takes what the centres have published. A record is taken before the
    leaves that name it by its hash, so that an entry names the record as section 12 has it."""
    for p in w.pubs:
        for cur in p.sites.values():
            w.w5.record(cur["record"])
        w.w5.published(p)


def next_manifest5(w, **kw):
    m = t5.next_manifest(w, **kw)
    w.w5.manifest(m[0])
    w.w5.policy(w.policy[0])
    return m


def held5(p, site_id=None):
    """What a centre answers of a site now: (record, signature, proof, the number of the
    snapshot the proof was made under)."""
    return (*p.site(SITE_ID if site_id is None else site_id), len(p.snapshots))


def close5(w):
    for r in w.readers:
        r.rust.p.stdin.close()
        r.rust.p.wait()
    l5.RULES5.update(l5.AGREED5)


class Read5:
    """The model's reader for a device and the Rust reader, side by side."""

    def __init__(self, harness, w, policy=True):
        self.w, self.w5, self.harness = w, w.w5, harness
        self.rust = Rust(harness)
        self.dev = mc.Device()
        self.m = l5.DeviceView(w.manifest[0], self.dev)
        self.rust.call("l5_new", self.w5.manifest_bytes(w.manifest[0]))
        self.given = []                                  # certificates the Rust reader was handed for a pinned site
        w.readers.append(self)
        self.view()
        if policy:
            self.policy(*w.policy, "the table of the world")

    # ---- one thing given to both
    def step(self, what, model, *rust, differs=None):
        """Both take it, or both refuse it and the Rust reader's check is one the model's reason
        stands for. `differs`: (the model's reason or None, the Rust reader's check or None),
        where the two are known to differ. Each such case is in the README."""
        try:
            got_m, why_m = model(), None
        except mc.Reject as e:
            got_m, why_m = None, str(e)
        try:
            got_r, why_r = self.rust.call(*rust), None
        except Refusal as e:
            got_r, why_r = None, str(e)
            if why_r.startswith("Layer5(") and why_r.endswith(")"):
                why_r = why_r[7:-1]
        Counts.replies += 1
        if differs is not None:
            same(f"{what}: a known difference, the model", why_m, differs[0])
            same(f"{what}: a known difference, the Rust reader", why_r, differs[1])
        else:
            same(f"{what}: refused by the model ({why_m}) and by the Rust reader ({why_r})", why_r is not None, why_m is not None)
            if why_m is not None:
                same(f"{what}: the Rust reader's check, {why_r}, is one the model's reason stands for ({why_m})", why_r in REASON5[why_m], True)
        self.last = (why_m, why_r)
        if differs is None or (why_m is None) == (why_r is None):
            self.view()
        return got_m, got_r, why_m

    def refused(self, why_r):
        """The check the Rust reader named for the last thing both refused."""
        assert self.last[1] == why_r, f"expected the Rust reader to name {why_r}: {self.last}"

    # ---- what each holds
    def view(self):
        m, w5, dev = self.m, self.w5, self.dev
        want = ["manifest", str(m.manifest["version"]), wire.H(w5.manifest_bytes(m.manifest_bytes)).hex(), "policy", str(m.policy["version"] if m.policy else 0)]
        for cid in sorted(m.manifest["centres"]):
            held, high = m.seen.get(cid), m.high.get(cid)
            want += ["centre", ":".join(str(x) for x in (U16(cid), held["seq"] if held else "-", int(held["witnessed"]) if held else 0,
                                                         high["seq"] if high else "-", high["time"] if high else "-"))]
        want.append("stopped")
        if m.stopped:
            want.append(",".join(str(U16(c)) for c in sorted(m.stopped)))
        for site in sorted(m.pins):
            want += ["pin", ":".join((site.hex(), w5.ident(l5.identity_hash(m.pins[site])).hex(), str(m.pinned_under[site]), str(m.records[site]["version"]),
                                      w5.hash(m.record_hash[site]).hex()))]
        same("what the reader holds: the manifest, the table, each centre's snapshot and its highest number, the centres stopped, the pins", self.rust.call("l5_view"), want)
        # What the owner must be told. The model adds an alarm every time; the Rust reader keeps
        # one of a kind until it is taken. Both are emptied here, after every step.
        told = []
        for text, x in m.alarms:
            one = f"{ALARM5[text]}:{U16(x) if ALARM5[text] == 'histories' else x.hex() if isinstance(x, bytes) else x}"
            if one not in told:
                told.append(one)
        m.alarms.clear()
        same("what the owner is told", self.rust.call("l5_alarms"), told)
        # What the device's state machine holds of layer 5.
        got = self.rust.call("l5_applied")
        same("who runs each centre, and which are in use", got[0], ",".join(f"{U16(c)}:{op}:{int(c not in dev.unused)}" for c, op in sorted(dev.operators.items())))
        if m.policy is not None:
            rows = sorted((U16(c), s, e) for c, spans in dev.compromised.items() for s, e in spans)
            same("the policy table the device holds: number, what is trusted, a declared break, the breaches", got[2:],
                 [str(dev.policy_version), str(dev.trusted_bits), str(int(dev.broken))] + ([",".join(f"{c}:{s}:{e}" for c, s, e in rows)] if rows else []))
        for site in sorted(m.pins):
            p = dev.site_policy[site]
            same("what the state machine is given of a pinned site: the identity hash, the site's policy, the number of its record", self.rust.call("l5_site", site),
                 [w5.ident(l5.identity_hash(m.pins[site])).hex(), str(p["min_centres"]), str(p["tol"][1]), str(p["tol"][2]), str(p["min_assurance"]), str(p["max_age"]),
                  str(dev.site_version[site])])
        Counts.states += 1

    # ---- governance
    def manifest(self, body, sigs, what):
        return self.step(what, lambda: self.m.accept_manifest(body, sigs), "l5_manifest", self.w5.manifest_message(body, sigs))[2]

    def policy(self, body, sigs, what, **kw):
        return self.step(what, lambda: self.m.learn_policy(body, sigs), "l5_policy", self.w5.policy_message(body, sigs), **kw)[2]

    # ---- snapshots
    def snapshot(self, snap, what, need=True, **kw):
        given = dict(bytes=snap["bytes"], sig=snap["sig"], wsigs=list(snap["wsigs"]))
        message = self.w5.snapshot_message(given, under=self.m.manifest_bytes)
        got_m, got_r, why = self.step(what, lambda: self.m.accept_snapshot(given, need_witnesses=need), "l5_snapshot", message, mc.Env.now, int(need), **kw)
        if got_m is not None and got_r is not None:
            same(f"{what}: the snapshot taken, its centre, number, time, and whether it is witnessed", got_r,
                 [str(U16(got_m["cid"])), str(got_m["seq"]), str(got_m["time"]), str(int(got_m["witnessed"]))])
        return why

    def fetch(self, pubs=None, need=True):
        for p in pubs or self.w.pubs:
            self.snapshot(p.latest(), f"the newest snapshot of centre {U16(p.cid)}", need=need)

    def entry(self, cid, key, proof, what):
        got_m, got_r, why = self.step(what, lambda: (self.m.entry(cid, l5.SITES, key, proof),), "l5_entry", U16(cid), key, wire.encode_Proof(self.w5.proof(proof)), mc.Env.now)
        if why is None:
            same(f"{what}: what the proof shows", got_r[0], "absent" if got_m[0] is None else self.w5.entry(got_m[0]).hex())
        return why

    def histories(self, cid):
        """The two snapshots a reader keeps of a centre it stopped using, with their signatures."""
        out = []
        for x in self.m.stopped[cid]:
            body = wire.encode_Snapshot(self.w5.snapshot(x["bytes"]))
            out.append((body + self.w5.signature("MC1 snapshot", x["bytes"], x["sig"], wire.signed_Snapshot(body))).hex())
        same("the two snapshots kept as proof, each with its centre's signature", self.rust.call("l5_proof", U16(cid)), out)

    # ---- a site
    def signed(self, record, sig, certs=None):
        """A `SignedRecord`, with the certificates of the record that this world knows."""
        if certs is None:
            certs = [self.w.certs[c] for c in l5.parse_record(record)["certs"] if c in self.w.certs]
        return self.w5.signed_record(record, sig, certs)

    def answer(self, cid, held):
        record, sig, proof, seq = held
        certs = [] if record is None else [self.w.certs[c] for c in l5.parse_record(record)["certs"] if c in self.w.certs]
        return self.w5.site_answer(cid, seq, (record, sig, proof), certs)

    def pin(self, answers, profile, what, site_id=None, own=None, **kw):
        """answers: {cid: (record, sig, proof, seq)}. own: (record, sig), what the site itself
        showed over certificate-authenticated TLS. The model takes the identity hash of that."""
        site_id = SITE_ID if site_id is None else site_id
        advertised = None if own is None else l5.identity_hash(l5.parse_record(own[0])["identity"])
        words = [f"{U16(cid)}:{self.answer(cid, a).hex()}" for cid, a in sorted(answers.items())]
        got_m, got_r, why = self.step(what, lambda: self.m.pin(site_id, {cid: a[:3] for cid, a in answers.items()}, profile, advertised=advertised),
                                      "l5_pin", site_id, profile, mc.Env.now, b"" if own is None else self.signed(*own), *words, **kw)
        if got_m is not None and got_r is not None:
            same(f"{what}: what the pin rests on, its profile, how many centres, whether the site was asked, whether every snapshot was witnessed", got_r,
                 [str(profile), str(got_m["centres"]), str(int(got_m["advertised"])), str(int(got_m["witnessed"]))])
        return why

    def pin_from(self, pubs, profile, what, **kw):
        """The model's `pin` of its tests: the newest snapshot of each centre, then its answer."""
        self.fetch(pubs, need=profile == mc.FED)
        return self.pin({p.cid: held5(p) for p in pubs}, profile, what, **kw)

    def update(self, record, sig, what, **kw):
        return self.step(what, lambda: self.m.update(record, sig), "l5_update", self.signed(record, sig, certs=[]), **kw)[2]

    def allows(self, profile, what, site_id=None):
        """7.5 with 10.8: a first contact under a profile needs a pin made under that profile's
        checks. The model asks in `fc_build`, before it hands the device's own `fc_build` the
        tickets. It is handed none here, so whatever that then says is not layer 5's."""
        site_id = SITE_ID if site_id is None else site_id

        def model():
            try:
                self.m.fc_build(site_id, {}, profile, 1)
            except mc.Reject as e:
                if str(e) == "this site was pinned on one centre's word":
                    raise
            except Exception:
                pass
        return self.step(what, model, "l5_allows", site_id, profile)[2]

    def online_key(self, cert, what, now=None, site_id=None):
        """A certificate shown for a pinned site at `now`."""
        site_id = SITE_ID if site_id is None else site_id
        was, now = mc.Env.now, mc.Env.now if now is None else now
        mc.Env.now = now
        try:
            got_m, got_r, why = self.step(what, lambda: self.m.online_key(site_id, cert), "l5_online_key", site_id, self.w5.cert_bytes(cert), now)
        finally:
            mc.Env.now = was
        if why is None:
            same(f"{what}: the certificate's identifier, the algorithm and the online key", got_r, [self.w5.cert_id(l5.cert_id_of(cert)).hex(), str(cert[17]), got_m.hex()])
        return why

    def keep(self, cert, site_id=None):
        """The Rust reader keeps a certificate it fetched, if the record lists it and the
        identity key signed it. The model keeps none."""
        if cert not in self.given:
            self.given.append(cert)
        self.rust.refuses("l5_certificate", SITE_ID if site_id is None else site_id, self.w5.cert_bytes(cert))

    def keys(self, what, now=None, site_id=None):
        """The online keys the Rust reader gives for a pinned site at `now`, from every
        certificate it was handed: those the model's `online_key` takes at `now`."""
        site_id = SITE_ID if site_id is None else site_id
        was, now = mc.Env.now, mc.Env.now if now is None else now
        mc.Env.now, want = now, set()
        for cert in self.given:
            try:
                want.add(f"{self.w5.cert_id(l5.cert_id_of(cert)).hex()}:{cert[17]}:{self.m.online_key(site_id, cert).hex()}")
            except mc.Reject:
                pass
        mc.Env.now = was
        same(f"{what}: the online keys in date", sorted(self.rust.call("l5_online_keys", site_id, now)), sorted(want))
        return len(want)


def signed_by(keys, label, body, signers=(0, 1)):
    return [(i, l5.sign(keys[i], label, body)) for i in signers]


def flow5_begins(harness):
    """10.3: the manifest a reader begins from."""
    w = world5(b"reader begins")
    first = w.manifest[0]
    assert l5.parse_manifest(first)["version"] == 1 and l5.parse_manifest(first)["prev"] == bytes(64)

    def begins(what, body):
        """Both readers are given `body` to begin from. Returns the model's reason, or None."""
        rust = Rust(harness)
        try:
            l5.DeviceView(body, mc.Device())
            why_m = None
        except mc.Reject as e:
            why_m = str(e)
        why_r = rust.refuses("l5_new", w.w5.manifest_bytes(body))
        rust.p.stdin.close()
        rust.p.wait()
        Counts.replies += 1
        if why_m is None:
            same(f"{what}: the Rust reader begins from it, as the model's does", why_r, None)
        else:
            same(f"{what}: the Rust reader refuses with a check the model's reason stands for", why_r is not None and why_r[7:-1] in REASON5[why_m], True)
        return why_m

    refused = "a reader does not begin from that manifest"
    assert begins("the first manifest", first) is None
    # The layout of the model's manifest: a type, the version, the date, and the one before.
    assert begins("numbered 1, and names another before it", first[:13] + mc.rand(64) + first[77:]) == refused
    for version in (2, 3, 2 ** 32 - 1):
        assert begins(f"numbered {version}, and names none before it", first[:1] + struct.pack(">I", version) + first[5:]) == refused
    # A reader begins from a later manifest that names the one before it, and goes on from there.
    R1 = Read5(harness, w, policy=False)
    m2 = next_manifest5(w)
    assert l5.parse_manifest(m2[0])["version"] == 2
    assert begins("the second manifest", m2[0]) is None
    R2 = Read5(harness, w, policy=False)
    assert R1.manifest(*m2, "2 on 1") is None
    assert R2.manifest(*m2, "2, given to a reader that began from 2") == "not the next manifest"
    mc.Env.now += 10
    m3 = next_manifest5(w)
    for R in (R1, R2):
        assert R.manifest(*m3, "3 on 2") is None
        assert R.policy(*w.policy, "the table under manifest 3") is None
    close5(w)


def flow5_manifests(harness):
    """10.3, 10.10: the chain of manifests."""
    w = world5(b"reader manifests")
    R = Read5(harness, w, policy=False)
    gov, old_keys, first = w.gov, list(w.gov.keys), w.manifest
    cs = [(p.cid, p.operator, l5.ACTIVE, p.key) for p in w.pubs]
    ws = t5.roster(w.wits)
    mc.Env.now += 10
    # The next manifest names new governance keys, and the old ones sign it.
    new_keys = [mc.rand(32) for _ in range(3)]
    m2 = gov.issue_manifest(ws, cs, 3, new_keys=new_keys)
    assert R.manifest(m2[0], m2[1][:1], "one signature of two")
    assert R.manifest(m2[0], [m2[1][0], m2[1][0]], "one signer twice")
    assert R.manifest(m2[0], [(i, l5.sign(k, "MC1 manifest", m2[0])) for i, k in enumerate(new_keys)], "signed by its own keys")
    assert R.manifest(m2[0], signed_by(old_keys, "MC1 policy", m2[0]), "signed for another purpose")
    assert R.manifest(*m2, "the next manifest") is None
    assert R.manifest(*m2, "the same again") == "not the next manifest"
    mc.Env.now += 10
    m3 = gov.issue_manifest(ws, cs, 3)
    fresh = Read5(harness, w, policy=False)
    assert fresh.manifest(*m3, "3 does not follow 1")
    assert fresh.manifest(m3[0], m3[1][:1], "3 on 1, with one signature: the number is asked first") == "not the next manifest"
    assert fresh.manifest(*m2, "2 on 1") is None and fresh.manifest(*m3, "3 on 2") is None
    now = mc.Env.now

    def made(version, issued, prev, centres=cs, witnesses=ws, quorum=3, signers=(0, 1)):
        body = l5.manifest_bytes(version, issued, mc.H(prev), 2, new_keys, quorum, witnesses, centres)
        return body, signed_by(new_keys, "MC1 manifest", body, signers)
    assert fresh.manifest(*made(4, now + 1, m2[0]), "a manifest that does not name the one held as its parent") == "does not follow the manifest held"
    fresh.refused("ManifestPrev")
    assert fresh.manifest(*made(4, now + 1, m2[0], signers=(0,)), "another parent, and one signature: the parent is asked first") == "does not follow the manifest held"
    assert fresh.manifest(*made(5, now + 1, m3[0]), "the parent held, under a number that is not the next") == "not the next manifest"
    assert fresh.manifest(*made(4, l5.parse_manifest(m3[0])["issued"], m3[0]), "dated no later than the one held") == "does not follow the manifest held"
    fresh.refused("ManifestDate")
    # Governance signs a second manifest 3: a holder of the first is told, and keeps what it has.
    twin = made(3, now + 5, m2[0])
    assert fresh.manifest(*twin, "a second manifest under the number held") == "not the next manifest"
    assert fresh.manifest(twin[0], twin[1][:1], "the same with one signature: nobody is told") == "not the next manifest"
    # 10.10: a manifest names every centre the one before named, and witnesses if that one did.
    assert fresh.manifest(*made(4, now + 6, m3[0], centres=cs[:1]), "a centre is dropped") == "a centre is suspended, never dropped"
    assert fresh.manifest(*made(4, now + 6, m3[0], witnesses=[], quorum=0), "no witnesses after a manifest that named some") == "a federation with witnesses does not go without"
    # A centre is suspended, and then two centres are one operator's: the device is told at once.
    a, b = w.pubs
    m4 = made(4, now + 6, m3[0], centres=[(a.cid, a.operator, l5.ACTIVE, a.key), (b.cid, b.operator, l5.SUSPENDED, b.key)])
    assert fresh.manifest(*m4, "a manifest that suspends a centre") is None and fresh.dev.unused == {b.cid}
    m5 = made(5, now + 7, m4[0], centres=[(a.cid, 7, l5.ACTIVE, a.key), (b.cid, 7, l5.ACTIVE, b.key)])
    assert fresh.manifest(*m5, "a manifest under which two centres are one operator's") is None and fresh.dev.operators == {a.cid: 7, b.cid: 7} and not fresh.dev.unused
    assert first is w.manifest
    close5(w)


def flow5_policy(harness):
    """10.3: the policy table."""
    w = world5(b"reader policy")
    R = Read5(harness, w)
    assert R.dev.policy_version == 1 and R.dev.trusted_bits == 0b10 and R.dev.compromised == {}
    cid, cid2 = w.centres[0].cid, w.centres[1].cid
    mc.Env.now += 100
    p2 = w.gov.issue_policy(kex_trusted=0, flags=l5.BREAK, intervals=[(cid, mc.Env.now - 50, l5.OPEN)])
    assert R.policy(p2[0], p2[1][:1], "one signature of two") == "signatures"
    assert R.policy(p2[0], [(i, l5.sign(k, "MC1 manifest", p2[0])) for i, k in enumerate(w.gov.keys)], "signed for another purpose") == "signatures"
    assert R.policy(*p2, "a table that declares a break and names a breach") is None
    assert R.dev.policy_version == 2 and R.dev.trusted_bits == 0 and R.dev.broken and R.dev.compromised == {cid: [(mc.Env.now - 50, l5.OPEN)]}
    assert R.policy(*p2, "the same again") == "not newer than the table held"
    assert R.policy(*w.policy, "an older one") == "not newer than the table held"
    # A second table with the number of the one held.
    twin = l5.policy_bytes(2, mc.Env.now + 1, 1, 0b10, 0, [])
    assert R.policy(twin, signed_by(w.gov.keys, "MC1 policy", twin), "a second table under the number held") == "not newer than the table held"
    assert R.policy(twin, signed_by(w.gov.keys, "MC1 policy", twin, (0,)), "the same with one signature: nobody is told") == "signatures"
    assert R.dev.trusted_bits == 0
    # A table is signed under the manifest its reader holds, and no other.
    mc.Env.now += 10
    cs = [(p.cid, p.operator, l5.ACTIVE, p.key) for p in w.pubs]
    ws = t5.roster(w.wits)
    old_keys = list(w.gov.keys)
    late = Read5(harness, w)
    m2 = w.gov.issue_manifest(ws, cs, 3, new_keys=[mc.rand(32) for _ in range(3)])
    mc.Env.now += 10
    assert late.manifest(*m2, "the next manifest") is None and late.dev.policy_version == 1          # the table held stays in force
    stolen = l5.policy_bytes(3, mc.Env.now, 1, 0b110, 0, [])                                         # by the keys just retired
    assert late.policy(stolen, signed_by(old_keys, "MC1 policy", stolen), "a table under the manifest before, by its keys") == "signed under another manifest"
    relabelled = l5.policy_bytes(3, mc.Env.now, 2, 0b110, 0, [])
    assert late.policy(relabelled, signed_by(old_keys, "MC1 policy", relabelled), "a table under the manifest held, by the keys before") == "signatures"
    p3 = w.gov.issue_policy()
    assert late.policy(*p3, "the table under the manifest held") is None and late.dev.policy_version == 3
    issued = l5.parse_policy(p3[0])["issued"]
    undated = l5.policy_bytes(4, issued, 2, 0b10, 0, [])
    assert late.policy(undated, signed_by(w.gov.keys, "MC1 policy", undated), "a later number, no later a date") == "not newer than the table held"
    late.refused("TableDate")
    unnumbered = l5.policy_bytes(2, issued + 5, 2, 0b10, 0, [])
    assert late.policy(unnumbered, signed_by(w.gov.keys, "MC1 policy", unnumbered), "a later date, a lower number") == "not newer than the table held"
    late.refused("TableNumber")
    # Breaches that have ended and one that has not, for two centres; two key exchanges trusted.
    mc.Env.now += 100
    now = mc.Env.now
    p4 = w.gov.issue_policy(kex_trusted=0b110, intervals=[(cid, now - 90, now - 60), (cid, now - 30, now), (cid2, now - 5, l5.OPEN)])
    assert late.policy(*p4, "a table with three breaches") is None
    assert late.dev.trusted_bits == 0b110 and late.dev.compromised == {cid: [(now - 90, now - 60), (now - 30, now)], cid2: [(now - 5, l5.OPEN)]}
    # 11.1: a table that declares a break trusts no key exchange, whatever it lists.
    mc.Env.now += 10
    p5 = w.gov.issue_policy(kex_trusted=0b110, flags=l5.BREAK)
    assert late.policy(*p5, "a table that declares a break and lists two key exchanges") is None and late.dev.trusted_bits == 0 and late.dev.broken
    close5(w)


def flow5_snapshots(harness):
    """10.3: the six rules of a snapshot, and what witnessed means."""
    w = world5(b"reader snapshots")
    site5(w)
    snaps = publish5(w)
    a, b = w.pubs
    cid = a.cid
    reader = lambda: Read5(harness, w)
    envelope = t5.envelope
    R = Read5(harness, w, policy=False)
    assert R.snapshot(a.latest(), "a snapshot that names a table the reader does not hold") == "a newer policy table is needed first"
    R.policy(*w.policy, "the table")
    assert R.snapshot(a.latest(), "a witnessed snapshot") is None and R.m.seen[cid]["witnessed"] and len(snaps[0]["wsigs"]) == 4
    assert R.snapshot(a.latest(), "the same again") is None
    # Rule 3: the centre's key signed it.
    assert R.snapshot(dict(a.latest(), sig=mc.rand(32)), "a signature nobody made") == "signature"
    assert reader().snapshot(dict(b.latest(), sig=a.latest()["sig"]), "another centre's signature") == "signature"
    # Witnessed: a quorum of the witnesses of the manifest held, each counted once.
    three, two = envelope(a.latest(), a.latest()["wsigs"][:3]), envelope(a.latest(), a.latest()["wsigs"][:2])
    assert reader().snapshot(three, "three witnesses of four, a quorum") is None
    # The model asks for the witnesses before the policy table, the Rust reader in the order of
    # the six rules and then for the witnesses (README, "Differences from the model").
    Read5(harness, w, policy=False).snapshot(two, "two witnesses, and a table the reader does not hold", differs=("too few witnesses", "TableBehind"))
    assert reader().snapshot(two, "two witnesses of four") == "too few witnesses"
    assert reader().snapshot(dict(two, wsigs=two["wsigs"] * 3), "two witnesses, each three times") == "too few witnesses"
    lone = reader()
    assert lone.snapshot(two, "two witnesses, where none are asked for", need=False) is None and not lone.m.seen[cid]["witnessed"]
    assert reader().snapshot(dict(a.latest(), wsigs=b.latest()["wsigs"]), "the witnesses' signatures on another snapshot") == "too few witnesses"
    stranger = t5.witness(109)
    stranger.start(w.manifest[0])
    forged = [(109, l5.sign(stranger.key, "MC1 witness", l5.witness_message(w.manifest[0], a.latest()["bytes"])))]
    assert reader().snapshot(dict(two, wsigs=two["wsigs"] + forged), "two witnesses and a key the manifest does not name") == "too few witnesses"
    # Rule 4: age, on the reader's clock.
    mc.Env.now += l5.DAY
    assert R.snapshot(a.latest(), "24 hours old: the last moment") is None
    mc.Env.now += 1
    assert R.snapshot(a.latest(), "24 hours and a second old") == "the snapshot is too old, or from the future"
    R.refused("SnapshotOld")
    proof = a.site(SITE_ID)[2]
    assert R.entry(cid, SITE_ID, proof, "an entry under a snapshot held that is out of date") == "no snapshot in date from this centre"
    R.refused("SnapshotOld")
    snaps2 = publish5(w, step=10)
    mc.Env.now -= 400
    assert R.snapshot(a.latest(), "dated 400 seconds ahead") == "the snapshot is too old, or from the future"
    R.refused("SnapshotAhead")
    mc.Env.now += 100
    assert R.snapshot(a.latest(), "dated 300 seconds ahead: within the allowance") is None and R.m.seen[cid]["seq"] == 2
    mc.Env.now += 300
    # Rule 5: nothing older than the newest accepted, and a later number has a later time.
    mc.Env.now -= l5.DAY
    assert R.snapshot(envelope(snaps[0]), "the snapshot before the one held") == "older than the snapshot held"
    mc.Env.now += l5.DAY
    assert snaps2[0]["bytes"] != snaps[0]["bytes"]
    s = l5.parse_snapshot(a.latest()["bytes"])

    def made(seq, time, prev, mh=None, ph=None, mv=1, pv=1):
        body = l5.snapshot_bytes(a.cid, seq, time, prev, s["root"], s["n"], mv, s["manifest_hash"] if mh is None else mh, pv, s["policy_hash"] if ph is None else ph)
        return dict(bytes=body, sig=l5.sign(a.key, "MC1 snapshot", body), wsigs=[])
    assert R.snapshot(made(3, s["time"], s["hash"]), "a later number with the same time", need=False) == "a later snapshot with an earlier time"
    # Rules 2 and 6: the manifest and the table it names are the ones held.
    assert R.snapshot(made(3, s["time"] + 1, s["hash"], ph=mc.H(b"x")), "the number of the table held, another hash", need=False) == "the snapshot names another policy table"
    assert R.snapshot(made(3, s["time"] + 1, s["hash"], mh=mc.H(b"x")), "the number of the manifest held, another hash", need=False) == "the snapshot names another manifest"
    assert R.snapshot(made(3, s["time"] + 1, s["hash"], mv=2), "a manifest newer than the one held", need=False) == "a newer manifest is needed first"
    assert R.snapshot(made(3, s["time"] + 1, s["hash"], pv=2), "a table newer than the one held", need=False) == "a newer policy table is needed first"
    # Rule 6 is about a newer table and the same number. A snapshot that names an older table
    # than the reader holds is taken by both (README, finding on rule 6).
    mc.Env.now += 5
    p2 = w.gov.issue_policy()
    assert R.policy(*p2, "the next table") is None
    assert R.snapshot(a.latest(), "a snapshot that names the table before the one held") is None
    # Rule 1: a centre the manifest does not name.
    body = l5.snapshot_bytes(b"\x00\x09", 1, s["time"], l5.Z64, s["root"], s["n"], 1, s["manifest_hash"], 1, s["policy_hash"])
    assert R.snapshot(dict(bytes=body, sig=l5.sign(a.key, "MC1 snapshot", body), wsigs=[]), "a centre the manifest does not name", need=False) == "not a centre of the manifest"
    close5(w)


def flow5_rosters(harness):
    """10.3: a snapshot is used under the manifest it was checked under, and a reader behind on
    the manifest or the table fetches it first."""
    w = world5(b"reader rosters")
    site5(w)
    publish5(w)
    publish5(w)
    a, b = w.pubs
    R, behind = Read5(harness, w), Read5(harness, w)
    for r in (R, behind):
        r.fetch()
    proof = b.site(SITE_ID)[2]
    assert R.entry(b.cid, SITE_ID, proof, "an entry under a snapshot held") is None
    old_policy = w.policy
    suspended = [(a.cid, a.operator, l5.ACTIVE, a.key), (b.cid, b.operator, l5.SUSPENDED, b.key)]
    m2 = next_manifest5(w, centres=suspended, resign=False)
    assert R.manifest(*m2, "the next manifest, which suspends a centre") is None
    # The centre is suspended: nothing held from it is used, in date or not.
    assert R.entry(b.cid, SITE_ID, proof, "an entry at the suspended centre") == "not a centre of the manifest"
    assert R.snapshot(b.latest(), "a snapshot of the suspended centre") == "not a centre of the manifest"
    # Nor is what is held from the other, until it is fetched again under the new manifest.
    assert R.entry(a.cid, SITE_ID, a.site(SITE_ID)[2], "an entry under a snapshot taken under the manifest before") == "no snapshot in date from this centre"
    R.refused("NoSnapshot")
    assert R.snapshot(a.latest(), "a snapshot the roster before signed") == "too few witnesses"
    # The numbers it had seen are kept: it is not walked back to an older snapshot.
    assert R.snapshot(t5.envelope(a.snapshots[0]), "an older snapshot, after the manifest changed", need=False) == "older than the snapshot held"
    for x in w.wits:
        a.countersigned(a.snapshots[-1], [x])
    assert R.snapshot(a.latest(), "the same snapshot, signed again under the new manifest") is None and R.m.seen[a.cid]["seq"] == 2
    publish5(w)
    assert behind.snapshot(a.latest(), "a snapshot under a manifest the reader does not hold") == "a newer manifest is needed first"
    assert R.snapshot(a.latest(), "a snapshot under a table the reader does not hold") == "a newer policy table is needed first"
    assert R.policy(*old_policy, "the table of the manifest before") == "signed under another manifest"
    assert R.policy(*w.policy, "the table of the manifest held") is None
    assert R.snapshot(a.latest(), "the snapshot, after the table") is None and R.m.seen[a.cid]["seq"] == 3
    assert behind.manifest(*m2, "the manifest") is None and behind.policy(*w.policy, "the table") is None
    assert behind.snapshot(a.latest(), "the snapshot, after both") is None
    close5(w)


def flow5_histories(harness):
    """10.3: a centre that signed two snapshots which cannot both be its history."""
    w = world5(b"reader histories")
    site5(w)
    publish5(w)
    a = w.pubs[0]
    envelope = t5.envelope
    R = Read5(harness, w)
    assert R.snapshot(a.latest(), "the first snapshot") is None
    mc.Env.now += 3600
    first = a.publish(w.wits[:3])                        # shown to witnesses 0, 1 and 2
    second = t5.sibling(a, first)
    a.countersigned(second, w.wits[1:])                  # shown to witnesses 1, 2 and 3
    learn5(w)
    assert len(first["wsigs"]) == 3 and [x for x, _ in second["wsigs"]] == [103]
    lone = Read5(harness, w)
    assert lone.snapshot(envelope(second), "the second of two, alone") == "too few witnesses"
    assert lone.snapshot(envelope(second), "the second of two, where no witnesses are asked for", need=False) is None
    proof = a.site(SITE_ID)[2]
    assert lone.entry(a.cid, SITE_ID, proof, "an entry under it") is None
    # It stops when it sees the other, and keeps both to show.
    assert lone.snapshot(a.latest(), "the first of the two") == "this centre signed two snapshots under one number"
    lone.refused("TwoHistories")
    lone.histories(a.cid)
    assert lone.dev.unused == {a.cid}
    assert lone.entry(a.cid, SITE_ID, proof, "an entry at a centre the reader stopped using") == "this centre signed two snapshots under one number"
    mc.Env.now += 3600
    a.publish(w.wits)
    mc.Env.now += 3600
    a.publish(w.wits)
    learn5(w)
    assert lone.snapshot(a.latest(), "a later snapshot of that centre") == "this centre signed two snapshots under one number"
    lone.refused("CentreStopped")
    assert lone.snapshot(w.pubs[1].latest(), "the other centre") is None
    # A manifest later, the centre is still not used.
    m2 = next_manifest5(w)
    assert lone.manifest(*m2, "the next manifest") is None and lone.dev.unused == {a.cid}
    assert lone.policy(*w.policy, "its table") is None
    assert lone.snapshot(a.latest(), "that centre under the next manifest") == "this centre signed two snapshots under one number"
    lone.histories(a.cid)
    close5(w)

    w = world5(b"reader histories, a parent")
    site5(w)
    publish5(w)
    a = w.pubs[0]
    mc.Env.now += 3600
    first = a.publish(w.wits[:3])
    second = t5.sibling(a, first)
    mc.Env.now += 3600
    a.publish(w.wits)
    learn5(w)
    w.w5.snapshot(second["bytes"])
    R = Read5(harness, w)
    assert R.snapshot(envelope(first), "the second snapshot of the centre") is None
    # A forged second snapshot stops nobody.
    assert R.snapshot(dict(envelope(second), sig=mc.rand(32)), "another under its number, which the centre did not sign") == "signature" and not R.m.stopped
    # The next number on a parent other than the one held is the same proof, a number later.
    s = l5.parse_snapshot(a.snapshots[2]["bytes"])
    body = l5.snapshot_bytes(a.cid, s["seq"], s["time"], mc.H(second["bytes"]), s["root"], s["n"], 1, s["manifest_hash"], 1, s["policy_hash"])
    child = dict(bytes=body, sig=l5.sign(a.key, "MC1 snapshot", body), wsigs=[])
    assert R.snapshot(child, "the next number, on another parent", need=False) == "this centre signed two snapshots under one number"
    R.histories(a.cid)
    # A reader that skipped a number cannot tell, and takes it.
    R = Read5(harness, w)
    assert R.snapshot(envelope(a.snapshots[0]), "the first snapshot") is None
    assert R.snapshot(child, "two numbers on, on a parent the reader never saw", need=False) is None and R.m.seen[a.cid]["seq"] == 3
    close5(w)


def flow5_entries(harness):
    """10.4: what a proof shows under the snapshot held."""
    w = world5(b"reader entries")
    site5(w)
    a = w.pubs[0]
    names = [b"a.example", b"b.example", b"c.example", b"d.example", b"e.example", b"f.example"]
    for name in names:
        other = mc.Site(l5.site_id_of(name))
        record, sig = l5.record_of(other, name, 1)
        a.register(record, sig, [], t5.validator(other, name))
    publish5(w)
    keys = sorted([SITE_ID] + [l5.site_id_of(name) for name in names])
    leaves = a.snapshots[-1]["leaves"]
    assert len(leaves) == 9
    R = Read5(harness, w)
    prove = lambda key: l5.prove(leaves, l5.SITES, key)
    assert R.entry(a.cid, SITE_ID, prove(SITE_ID), "an entry of a centre no snapshot is held from") == "no snapshot in date from this centre"
    R.refused("NoSnapshot")
    R.fetch([a])
    for k in keys:
        assert R.entry(a.cid, k, prove(k), "a key that is there") is None
    absent = [bytes(16), b"\xff" * 16] + [mc.rand(16) for _ in range(12)]
    for k in absent:
        assert k not in keys and R.entry(a.cid, k, prove(k), "a key that is not there") is None
    assert R.entry(a.cid, keys[0], prove(keys[1]), "a proof of one key, for another") == "proof"
    R.refused("ProofKey")
    far = [prove(keys[0])[0], prove(keys[-1])[0]]
    assert R.entry(a.cid, keys[3], far, "two leaves that are not neighbours") == "the two leaves are not neighbours"
    pair = [prove(keys[0])[0], prove(keys[1])[0]]
    assert R.entry(a.cid, keys[5], pair, "two neighbours the key does not lie between") == "the two leaves are not either side of the key"
    assert R.entry(a.cid, keys[0], pair, "two neighbours, for a key that is one of them") == "the two leaves are not either side of the key"
    assert R.entry(a.cid, absent[2], list(reversed(prove(absent[2]))), "the two neighbours, the upper one first") == "the two leaves are not neighbours"
    one = prove(keys[3])
    changed = lambda value: value[:5] + mc.rand(64) + value[69:]     # an entry that names another record
    assert R.entry(a.cid, keys[3], [dict(one[0], value=changed(one[0]["value"]))], "a changed value") == "proof"
    R.refused("Path")
    assert R.entry(a.cid, keys[3], [dict(one[0], index=one[0]["index"] ^ 1)], "a changed position") == "proof"
    assert R.entry(a.cid, keys[3], [dict(one[0], path=one[0]["path"][:-1])], "a path one short") == "proof"
    assert R.entry(a.cid, keys[3], [dict(one[0], path=one[0]["path"] + [mc.H(b"x")])], "a path one long") == "proof"
    assert R.entry(a.cid, keys[3], [dict(one[0], path=[mc.H(b"x")] + one[0]["path"][1:])], "a changed path") == "proof"
    between = next(k for k in absent if keys[0] < k < keys[-1])
    two = prove(between)
    assert R.entry(a.cid, between, [two[0], dict(two[1], value=changed(two[1]["value"]))], "absence, with one leaf changed") == "proof"
    # Under the other centre's snapshot the same proof shows nothing, unless the trees are one.
    b = w.pubs[1]
    R.fetch([b])
    assert R.entry(b.cid, SITE_ID, prove(SITE_ID), "a proof from one centre under another's snapshot") == "proof"
    mc.Env.now += l5.DAY
    assert R.entry(a.cid, SITE_ID, prove(SITE_ID), "24 hours after the snapshot's time") is None
    mc.Env.now += 1
    assert R.entry(a.cid, SITE_ID, prove(SITE_ID), "a second later") == "no snapshot in date from this centre"
    R.refused("SnapshotOld")
    close5(w)


def flow5_pinning(harness):
    """10.8, 7.2: before the pin."""
    w = world5(b"reader pinning")
    site = site5(w)
    publish5(w)
    a, b = w.pubs
    T, F = mc.TRUSTED, mc.FED
    own = lambda p=a: (p.sites[SITE_ID]["record"], p.sites[SITE_ID]["sig"])
    R = Read5(harness, w)
    assert R.pin({}, T, "no answer") == "no centre vouches for this site"
    assert R.pin({a.cid: held5(a)}, T, "an answer of a centre no snapshot is held from") == "no snapshot in date from this centre"
    assert R.pin_from(w.pubs, F, "two centres, witnessed, and the site itself", own=own()) is None
    assert R.m.pins[SITE_ID] == site.identity and R.dev.site_version[SITE_ID] == 1
    assert R.pin_from(w.pubs, F, "a second pin under F") == "already pinned"
    assert R.allows(F, "a first contact under F, on a pin under F") is None and R.allows(T, "and under T") is None
    # The site itself shows another key.
    forger = mc.Site(SITE_ID)
    forged = l5.record_of(forger, NAME5, 1)
    assert Read5(harness, w).pin_from(w.pubs, F, "the site itself shows another key", own=forged) == "the site itself shows another identity key"
    # A centre that does not hold the site: the proof says so, and the device does not pin.
    d3 = Read5(harness, w)
    d3.fetch()
    nowhere = l5.site_id_of(b"nowhere.example")
    gone = held5(a, nowhere)
    assert gone[0] is None and d3.entry(a.cid, nowhere, gone[2], "a site the centre does not hold") is None
    assert d3.pin({a.cid: gone}, T, "an answer that the site is not there", site_id=nowhere) == "this centre does not hold the site"
    d3.refused("EntryAbsent")
    here = held5(a)
    assert d3.pin({a.cid: (here[0], here[1], gone[2], here[3])}, T, "a record beside a proof of absence", site_id=nowhere) == "this centre does not hold the site"
    assert d3.pin({a.cid: (None, None, here[2], here[3])}, T, "a proof of presence and no record") == "this centre does not hold the site"
    # The same owner's record for another name, numbered higher, under this name's entry.
    sibling = l5.record_bytes(l5.site_id_of(b"other.example"), 9, mc.Env.now, b"other.example", site.identity, 0, 0, 1, 0, 0, 3, 1, 0, [])
    answer = (sibling, l5.sign(site.identity, "MC1 site record", sibling), here[2], here[3])
    assert d3.pin({a.cid: answer}, T, "the owner's record for another name") == "the site is not active at this centre"
    d3.refused("RecordSite")
    assert d3.pin({a.cid: (here[0], mc.rand(32), here[2], here[3])}, T, "a record the identity key did not sign") == "signature"
    other = mc.Site(l5.site_id_of(b"other.example"))
    orec, osig = l5.record_of(other, b"other.example", 1)
    assert d3.pin({a.cid: (orec, osig, here[2], here[3])}, T, "another site's record under this site's entry") == "the site is not active at this centre"
    twin = mc.Site(SITE_ID)
    trec, tsig = l5.record_of(twin, NAME5, 5)
    assert d3.pin({a.cid: (trec, tsig, here[2], here[3])}, T, "this site's name under another key") == "the entry names another identity key"
    # An older record than the entry names.
    mc.Env.now += 10
    site.min_centres = 2
    r2 = l5.record_of(site, NAME5, 2, certs=[site.online[1]])
    for p in w.pubs:
        p.register(*r2)
    publish5(w)
    d3.fetch()
    assert d3.pin({a.cid: (here[0], here[1], *held5(a)[2:])}, T, "the record before the one the entry names") == "the record is not the one the entry names, nor a newer one"
    # An answer made under a snapshot the reader does not hold.
    assert d3.pin({a.cid: here}, T, "an answer made under the snapshot before") == "proof"
    d3.refused("AnswerSnapshot")
    # A newer one than the snapshot is as good: the key the entry vouches for signed it.
    mc.Env.now += 10
    r3 = l5.record_of(site, NAME5, 3, certs=[site.online[1]])
    a.register(*r3)
    assert a.site(SITE_ID)[0] == r3[0]
    assert d3.pin({a.cid: held5(a), b.cid: held5(b)}, F, "one centre shows a record newer than its snapshot") is None and d3.dev.site_version[SITE_ID] == 3
    # Suspended at one centre.
    d4 = Read5(harness, w)
    a.sites[SITE_ID]["status"] = l5.SUSPENDED
    publish5(w)
    assert d4.pin_from(w.pubs, F, "the site is suspended at one centre") == "the site is not active at this centre"
    d4.refused("EntrySuspended")
    close5(w)

    # One centre of two shows its own key for the site.
    w = world5(b"reader pinning, centres disagree")
    site5(w)
    a, b = w.pubs
    forger = mc.Site(SITE_ID)
    frec, fsig = l5.record_of(forger, NAME5, 1)
    b.sites[SITE_ID].update(record=frec, sig=fsig, parsed=l5.parse_record(frec))
    l5.RULES5["announced_identity"] = False              # (the witnesses have nothing earlier to compare)
    publish5(w)
    R = Read5(harness, w)
    assert R.pin_from(w.pubs, F, "two centres that name two keys") == "the centres do not agree on the identity key"
    assert R.pin_from([b], T, "that one centre alone: this is profile T") is None and R.m.pins[SITE_ID] == forger.identity
    assert R.allows(F, "a first contact under F, on a pin under T") == "this site was pinned on one centre's word"
    assert R.allows(T, "a first contact under T") is None
    d2 = Read5(harness, w)
    assert d2.pin_from([b], T, "one centre, and the site itself shows another key", own=own(a)) == "the site itself shows another identity key"
    close5(w)


def flow5_profiles(harness):
    """10.8, 7.2: a pin names its profile, and a second pin is made only from T to F."""
    w = world5(b"reader profiles")
    site5(w)
    publish5(w)
    a, b = w.pubs
    T, F = mc.TRUSTED, mc.FED
    answers = lambda pubs: {p.cid: held5(p) for p in pubs}
    R = Read5(harness, w)
    assert R.snapshot(t5.envelope(a.snapshots[-1], []), "a snapshot with no witness", need=False) is None
    assert R.pin(answers([a]), F, "one centre, under F") == "profile F rests on two centres with different operators"
    assert R.snapshot(t5.envelope(b.snapshots[-1]), "the other centre, witnessed") is None
    assert R.pin(answers([a, b]), F, "two centres, one of them not witnessed") == "profile F rests on witnessed snapshots"
    assert R.pin(answers([b]), F, "the witnessed centre alone, under F") == "profile F rests on two centres with different operators"
    assert SITE_ID not in R.m.pins
    assert R.pin(answers([a]), T, "one centre, no witness, under T") is None and R.m.pinned_under[SITE_ID] == T
    assert R.allows(F, "a first contact under F") == "this site was pinned on one centre's word"
    assert R.allows(T, "a first contact under T") is None
    # It may pin again under F: to the same key, on F's terms.
    assert R.pin(answers([a]), T, "a second pin under T") == "already pinned"
    assert R.pin(answers([a, b]), F, "a second pin under F, one snapshot not witnessed") == "profile F rests on witnessed snapshots"
    assert R.snapshot(a.latest(), "the first centre, witnessed") is None
    assert R.pin(answers([a, b]), F, "a second pin under F") is None and R.m.pinned_under[SITE_ID] == F
    assert R.pin(answers([a, b]), F, "a third pin") == "already pinned"
    assert R.pin(answers([a]), T, "a pin under T after one under F") == "already pinned"
    assert R.allows(F, "a first contact under F, after the second pin") is None
    close5(w)

    # Two centres of one operator are one centre.
    w = world5(b"reader profiles, one operator")
    site5(w)
    w.pubs[1].operator = 1
    m = next_manifest5(w)
    publish5(w)
    R = Read5(harness, w)
    assert l5.parse_manifest(m[0])["version"] == 2
    assert R.pin_from(w.pubs, F, "two centres of one operator, under F") == "profile F rests on two centres with different operators"
    close5(w)

    # A pin made under T does not move to another key under F: the owner is told.
    w = world5(b"reader profiles, another key")
    site5(w)
    a, b = w.pubs
    forger = mc.Site(SITE_ID)
    frec, fsig = l5.record_of(forger, NAME5, 1)
    l5.RULES5["announced_identity"] = False
    a.sites[SITE_ID].update(record=frec, sig=fsig, parsed=l5.parse_record(frec))
    publish5(w)
    R = Read5(harness, w)
    assert R.pin_from([a], T, "one centre that shows its own key") is None and R.m.pins[SITE_ID] == forger.identity
    a.sites[SITE_ID].update(record=b.sites[SITE_ID]["record"], sig=b.sites[SITE_ID]["sig"], parsed=b.sites[SITE_ID]["parsed"])
    publish5(w)
    assert R.pin_from(w.pubs, F, "two centres that show another key than the one pinned") == "the centres show another identity key than the one pinned"
    assert R.m.pins[SITE_ID] == forger.identity and R.m.pinned_under[SITE_ID] == T
    close5(w)

    # What is held at the moment of the pin: the clock, and the manifest.
    w = world5(b"reader profiles, the moment of the pin")
    site5(w)
    publish5(w)
    a, b = w.pubs
    R = Read5(harness, w)
    R.fetch()
    held = answers([a, b])
    mc.Env.now += l5.DAY + 1
    assert R.pin(held, F, "a pin 24 hours and a second after the snapshots' time") == "no snapshot in date from this centre"
    R.refused("SnapshotOld")
    mc.Env.now -= 3600
    m2 = next_manifest5(w, resign=False)
    assert R.manifest(*m2, "a manifest taken between the snapshots and the pin") is None
    assert R.pin(held, T, "a pin under T from what was read under the manifest before") == "no snapshot in date from this centre"
    R.refused("NoSnapshot")
    assert R.pin(held, F, "a pin under F from what was read under the manifest before") == "profile F rests on witnessed snapshots"
    close5(w)


def flow5_records(harness):
    """10.8: two records under one number, and what a device takes after the pin."""
    w = world5(b"reader records")
    site = site5(w)
    a, b = w.pubs
    T, F = mc.TRUSTED, mc.FED
    r2 = l5.record_of(site, NAME5, 2, certs=[site.online[1]])
    site.min_assurance = 2
    other = l5.record_of(site, NAME5, 2, certs=[site.online[1]])
    assert r2[0] != other[0]
    a.register(*r2)
    b.register(*other)
    publish5(w)
    R = Read5(harness, w)
    assert R.pin_from(w.pubs, F, "two centres that show two records under one number") == "the site signed two records with one number" and SITE_ID not in R.m.pins
    # One centre alone shows one of them, and the other arrives later.
    assert R.pin_from([a], T, "one of the two, from one centre") is None and R.dev.site_version[SITE_ID] == 2
    assert R.update(*other, "the other record under that number") == "the site signed two records with one number"
    assert R.update(*r2, "the record held, again") == "not newer than the record held"
    # Pinned on one centre's word to one of them, then shown the other by two centres.
    d2 = Read5(harness, w)
    assert d2.pin_from([b], T, "the other of the two, from the other centre") is None
    d2.fetch()
    assert d2.pin({a.cid: held5(a), b.cid: held5(b)}, F, "a second pin, where one centre shows the other record") == "the site signed two records with one number"
    shown = held5(b)
    assert d2.pin({a.cid: held5(a), b.cid: (other[0], other[1], *shown[2:])}, F, "a second pin, as before") == "the site signed two records with one number"
    assert d2.m.pinned_under[SITE_ID] == T and d2.m.record_hash[SITE_ID] == mc.H(other[0])
    close5(w)

    w = world5(b"reader records, three centres", n=3)
    site = site5(w)
    one = l5.record_of(site, NAME5, 2, certs=[site.online[1]])
    site.min_assurance = 2
    two = l5.record_of(site, NAME5, 2, certs=[site.online[1]])
    for p, r in zip(w.pubs, (one, two, two)):
        p.register(*r)
    publish5(w)
    R = Read5(harness, w)
    assert R.pin_from(w.pubs[:1], T, "one record of two, from one centre") is None
    assert R.pin_from(w.pubs[1:], F, "a second pin from two centres that show the other") == "the site signed two records with one number"
    assert R.m.pinned_under[SITE_ID] == T and R.m.record_hash[SITE_ID] == mc.H(one[0])
    close5(w)

    # After the pin: a newer record under the pinned key, from anywhere, and nothing else.
    w = world5(b"reader records, after the pin")
    site = site5(w)
    publish5(w)
    R = Read5(harness, w)
    assert R.pin_from(w.pubs, F, "the pin") is None
    site.min_assurance = 2
    r2 = l5.record_of(site, NAME5, 2, certs=[site.online[1]])
    assert R.update(r2[0], mc.rand(32), "a record nobody signed") == "not signed by the pinned identity key"
    twin = mc.Site(SITE_ID)
    assert R.update(*l5.record_of(twin, NAME5, 9), "a record under another key") == "not signed by the pinned identity key"
    R.refused("RecordIdentity")
    assert R.update(*r2, "a newer record under the pinned key") is None
    assert R.dev.site_version[SITE_ID] == 2 and R.dev.site_policy[SITE_ID]["min_assurance"] == 2
    assert R.update(*r2, "the same again") == "not newer than the record held"
    assert R.update(*l5.record_of(site, NAME5, 1), "an older one") == "not newer than the record held"
    elsewhere = mc.Site(l5.site_id_of(b"other.example"))
    assert R.update(*l5.record_of(elsewhere, b"other.example", 3), "a record of a site with no pin") == "not signed by the pinned identity key"
    R.refused("NotPinned")
    site.max_age, site.min_centres = 30, 2
    r5 = l5.record_of(site, NAME5, 5, certs=[site.online[1]])
    assert R.update(*r5, "a record three numbers on") is None and R.dev.site_version[SITE_ID] == 5
    close5(w)


def flow5_online_keys(harness):
    """10.8: an online key is one the record held lists and the identity key certified."""
    w = world5(b"reader online keys", n=1)
    site = site5(w)
    publish5(w)
    p = w.pubs[0]
    R = Read5(harness, w)
    assert R.pin_from([p], mc.TRUSTED, "the pin") is None
    key, cert = site.online
    now, day = mc.Env.now, l5.DAY
    nb, na = struct.unpack(">QQ", cert[50:66])
    assert R.online_key(cert, "the certificate the record lists") is None
    R.given.append(cert)                                 # it came with the centre's answer
    assert R.keys("after the pin") == 1
    # In date, on the holder's clock.
    assert R.online_key(cert, "301 seconds before its start", now=nb - 301) == "the certificate is out of date"
    R.refused("CertEarly")
    assert R.online_key(cert, "300 seconds before its start", now=nb - 300) is None
    assert R.online_key(cert, "at its end", now=na) is None
    assert R.online_key(cert, "a second after its end", now=na + 1) == "the certificate is out of date"
    R.refused("CertExpired")
    assert R.keys("a second after its end", now=na + 1) == 0
    # A certificate the identity key signed and the record does not list.
    thief = mc.rand(32)
    extra = cert5(w, site, l5.cert_bytes(site.identity, SITE_ID, 3, thief, now, now + day))
    assert R.online_key(extra, "a certificate the record does not list") == "the site's record does not list this certificate"
    R.keep(extra)
    assert R.keys("with a certificate the record does not list") == 1
    # A record that lists more: another key signed one, one is for another site, one runs for
    # more than 90 days, one ends when it starts, one runs for 90 days, one is of `sig_alg` 2.
    forged = l5.cert_bytes(mc.rand(32), SITE_ID, 3, thief, now, now + day)
    w.w5.cert(forged)
    w.certs[l5.cert_id_of(forged)] = forged
    elsewhere = cert5(w, site, l5.cert_bytes(site.identity, l5.site_id_of(b"other.example"), 3, thief, now, now + day))
    long = cert5(w, site, l5.cert_bytes(site.identity, SITE_ID, 3, mc.rand(32), now, now + 90 * day + 1))
    empty = cert5(w, site, l5.cert_bytes(site.identity, SITE_ID, 3, mc.rand(32), now, now))
    whole = cert5(w, site, l5.cert_bytes(site.identity, SITE_ID, 3, mc.rand(32), now, now + 90 * day))
    slow = cert5(w, site, l5.cert_bytes(site.identity, SITE_ID, 2, mc.rand(32), now, now + day))
    listed = [cert, forged, elsewhere, long, empty, whole, slow]
    mc.Env.now += 10
    r2 = l5.record_of(site, NAME5, 2, certs=listed)
    assert R.update(*r2, "a record that lists seven certificates") is None
    assert R.online_key(forged, "a certificate another key signed") == "certificate"
    R.refused("CertSignature")
    assert R.online_key(elsewhere, "a certificate for another site") == "certificate"
    R.refused("CertSite")
    assert R.online_key(long, "a certificate for 90 days and a second") == "a certificate lives at most 90 days"
    assert R.online_key(empty, "a certificate that ends when it starts") == "a certificate lives at most 90 days"
    assert R.online_key(whole, "a certificate for 90 days") is None
    assert R.online_key(slow, "a certificate of sig_alg 2") is None
    assert R.online_key(extra, "the certificate the record still does not list") == "the site's record does not list this certificate"
    for c in listed:
        R.keep(c)
    assert R.keys("with every certificate the record lists") == 3
    assert R.keys("two days on", now=now + 2 * day) == 2
    assert R.keys("after 90 days", now=now + 90 * day + 1) == 0
    # The site's server is breached: a new online key, and a record that drops the old certificate.
    mc.Env.now += 3600
    fresh = cert5(w, site, l5.cert_bytes(site.identity, SITE_ID, 3, mc.rand(32), mc.Env.now, mc.Env.now + 30 * day))
    r3 = l5.record_of(site, NAME5, 3, certs=[fresh])
    assert R.update(*r3, "a record that lists one new certificate") is None
    assert R.online_key(cert, "the certificate the record dropped") == "the site's record does not list this certificate"
    assert R.online_key(whole, "another it dropped") == "the site's record does not list this certificate"
    assert R.keys("before the new certificate is fetched") == 0
    assert R.online_key(fresh, "the new certificate") is None
    R.keep(fresh)
    assert R.keys("with the new certificate") == 1
    close5(w)


READER_FLOWS = (
    ("the reader: the manifest a reader begins from (10.3)", flow5_begins),
    ("the reader: the chain of manifests (10.3, 10.10)", flow5_manifests),
    ("the reader: the policy table (10.3, 11.1)", flow5_policy),
    ("the reader: the six rules of a snapshot, and witnesses (10.3)", flow5_snapshots),
    ("the reader: a snapshot is used under the manifest it was checked under (10.3)", flow5_rosters),
    ("the reader: a centre with two histories (10.3)", flow5_histories),
    ("the reader: what a proof shows (10.4)", flow5_entries),
    ("the reader: before the pin (10.8, 7.2)", flow5_pinning),
    ("the reader: a pin names its profile (10.8, 7.2)", flow5_profiles),
    ("the reader: two records under one number, and after the pin (10.8)", flow5_records),
    ("the reader: online keys (10.8)", flow5_online_keys),
)


def main():
    global mc, wire, SITE_ID, l5, t5, KEYS5
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--model", help=f"a directory holding mc.py and wire.py of commit {COMMIT}. Default: read them from git.")
    ap.add_argument("--harness", default=str(HERE.parent / "target" / "debug" / "mc-harness"))
    args = ap.parse_args()
    mc, wire = load_model(args.model)
    import l5
    import test_l5 as t5
    KEYS5 = l5wire.Keys()
    SITE_ID = wire.site_id(b"example.com")
    assert SITE_ID == mc.H(mc.L("MC1 site") + b"example.com")[:16] == t5.SITE_ID
    if not os.path.exists(args.harness):
        sys.exit(f"{args.harness} is not built: cargo build --features inspect --bin mc-harness")
    rust, rust2, signer = Rust(args.harness), Rust(args.harness), Signer()
    flows = []
    for n in (1, 2, 3):
        for hybrid in (0, 1):
            name = f"whole run, {n} centre{'s' if n > 1 else ''}, profile {'F' if n > 1 else 'T'}, {'hybrid' if hybrid else 'symmetric-only'}"
            flows.append((name, lambda n=n, hybrid=hybrid: flow_whole(rust, signer, n, hybrid)))
    flows.append(("a refresh the site refuses, then given up", lambda: flow_refused_refresh(rust, signer)))
    flows.append(("requests both devices refuse to build", lambda: flow_refusals(rust, signer)))
    flows.append(("a rotation, a request not served, responses not as listed, a retirement (6.5, 6.8)", lambda: flow_exchanges(rust, signer)))
    flows.append(("a transfer to a new device (6.7)", lambda: flow_transfer(rust, rust2, signer)))
    flows.append(("a network component, and a claim at level 1 (9.3)", lambda: flow_network(rust, signer)))
    flows.append(("centres counted and scored by operator (7.1, 9.5)", lambda: flow_operators(rust, signer)))
    flows.append(("breaches that touch a leg (7.5, 9.5)", lambda: flow_breaches(rust, signer)))
    flows.append(("a waiting request keeps its terms (7.7)", lambda: flow_terms(rust, signer)))
    for name, fn in READER_FLOWS:
        flows.append((name, lambda fn=fn: fn(args.harness)))
    for name, run in flows:
        before = (Counts.messages, Counts.replies, Counts.states, Counts.compared)
        run()
        d = [a - b for a, b in zip((Counts.messages, Counts.replies, Counts.states, Counts.compared), before)]
        print(f"ok  {name}: {d[0]} device messages compared, {d[1]} replies read, {d[2]} states compared, {d[3]} comparisons")
    print(f"{len(flows)} flows, {Counts.messages} device messages, {Counts.replies} replies, {Counts.states} states, {Counts.compared} comparisons, "
          f"{signer.n} signatures by openssl, {KEYS5.signed} of layer 5 made now and the rest found kept. All equal.")


if __name__ == "__main__":
    main()
