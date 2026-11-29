"""Vectors for the signatures of section 5.5, from a second implementation.

`python3 sig_vectors.py` writes sig_vectors.json using the SLH-DSA of the `openssl` command
(3.5 or later). The Rust core must derive the same key pair from the same seed, and produce
the same signature, byte for byte, from the same key, message, context string and randomness.

FIPS 205 makes that possible. A key pair is a function of 3n seed bytes. A signature is a
function of the key, the message, the context string and n bytes of randomness, and the
deterministic variant uses part of the public key in their place. So nothing here is drawn,
and the file is the same each time it is written.

Three things are compared for each `sig_alg`:

  - the key pair from a seed, in the order SK.seed, SK.prf, PK.seed
  - a deterministic signature, the variant section 5.5 keeps for test vectors
  - a hedged signature with given randomness, the variant signers must use

Two signatures are there to be refused: one made under the context string `MC2`, and one made
under no context string. OpenSSL checks every signature before it is written.

Set OPENSSL to use a binary other than the first `openssl` on the path.
"""
import hashlib
import json
import os
import subprocess
import tempfile

OPENSSL = os.environ.get("OPENSSL", "openssl")
CONTEXT = b"MC1"                      # section 5.2: three raw bytes
ALGS = {1: ("SLH-DSA-SHA2-256s", 32, 29_792),
        2: ("SLH-DSA-SHA2-128s", 16, 7_856),
        3: ("SLH-DSA-SHA2-128f", 16, 17_088)}


def stream(tag, n):
    out, i = b"", 0
    while len(out) < n:
        out += hashlib.sha512(b"sig-vectors" + tag + bytes([i])).digest()
        i += 1
    return out[:n]


def ossl(*args, ok=True):
    r = subprocess.run([OPENSSL, *args], capture_output=True)
    if ok and r.returncode != 0:
        raise SystemExit(f"openssl {' '.join(args)}\n{r.stderr.decode()}")
    return r


class Key:
    """A key pair made by OpenSSL from 3n seed bytes, kept in files in a temporary folder."""

    def __init__(self, d, sig_alg, seed):
        self.d, self.name, self.n, self.sig_len = d, *ALGS[sig_alg]
        self.priv, self.pub = os.path.join(d, f"k{sig_alg}.pem"), os.path.join(d, f"p{sig_alg}.pem")
        ossl("genpkey", "-algorithm", self.name, "-pkeyopt", f"hexseed:{seed.hex()}", "-out", self.priv)
        ossl("pkey", "-in", self.priv, "-pubout", "-out", self.pub)
        # The encodings end with the raw key: 4n bytes of private key, 2n of public key.
        self.sk = ossl("pkey", "-in", self.priv, "-outform", "DER").stdout[-4 * self.n:]
        self.pk = ossl("pkey", "-in", self.priv, "-pubout", "-outform", "DER").stdout[-2 * self.n:]
        assert self.sk[:3 * self.n] == seed and self.sk[2 * self.n:] == self.pk, "not the layout of FIPS 205"

    def _msg(self, msg):
        path = os.path.join(self.d, "m.bin")
        open(path, "wb").write(msg)
        return path

    def sign(self, msg, context, opt_rand):
        out = os.path.join(self.d, "s.bin")
        how = ["-pkeyopt", "deterministic:1"] if opt_rand is None else ["-pkeyopt", f"hextest-entropy:{opt_rand.hex()}"]
        ctx = ["-pkeyopt", f"hexcontext-string:{context.hex()}"] if context else []
        ossl("pkeyutl", "-sign", "-inkey", self.priv, "-rawin", "-in", self._msg(msg), *ctx, *how, "-out", out)
        sig = open(out, "rb").read()
        assert len(sig) == self.sig_len, (self.name, len(sig))
        return sig

    def verifies(self, msg, context, sig):
        path = os.path.join(self.d, "v.bin")
        open(path, "wb").write(sig)
        ctx = ["-pkeyopt", f"hexcontext-string:{context.hex()}"] if context else []
        return ossl("pkeyutl", "-verify", "-pubin", "-inkey", self.pub, "-rawin", "-in", self._msg(msg),
                    "-sigfile", path, *ctx, ok=False).returncode == 0


def cases(d):
    out = []
    for sig_alg, (name, n, _) in ALGS.items():
        tag = bytes([sig_alg])
        seed = stream(b"seed" + tag, 3 * n)
        key = Key(d, sig_alg, seed)
        short, long_, opt_rand = b"Minicrypt signature vector", stream(b"msg" + tag, 3000), stream(b"rand" + tag, n)
        signatures = [dict(variant="deterministic", message=short.hex(), opt_rand=None,
                           signature=key.sign(short, CONTEXT, None)),
                      dict(variant="hedged", message=long_.hex(), opt_rand=opt_rand.hex(),
                           signature=key.sign(long_, CONTEXT, opt_rand))]
        for s in signatures:
            msg = bytes.fromhex(s["message"])
            assert key.verifies(msg, CONTEXT, s["signature"]), "OpenSSL refuses its own signature"
            assert not key.verifies(msg, b"MC2", s["signature"]), "the context string plays no part"
            assert not key.verifies(msg + b"\0", CONTEXT, s["signature"])
            s["signature"] = s["signature"].hex()
        refused = []
        if sig_alg == 2:                      # the smallest signatures, to keep the file small
            for context, why in [(b"MC2", "made under the context string MC2"), (b"", "made under no context string")]:
                sig = key.sign(short, context, None)
                assert key.verifies(short, context, sig) and not key.verifies(short, CONTEXT, sig)
                refused.append(dict(why=why, message=short.hex(), signature=sig.hex()))
        out.append(dict(sig_alg=sig_alg, parameter_set=name, seed=seed.hex(), signing_key=key.sk.hex(),
                        public_key=key.pk.hex(), signatures=signatures, refused=refused))
    return out


if __name__ == "__main__":
    version = ossl("version").stdout.decode().strip()
    with tempfile.TemporaryDirectory() as d:
        doc = dict(note="Section 5.5, as the openssl command computes it. Written by sig_vectors.py.",
                   openssl=version, context=CONTEXT.hex(), cases=cases(d))
    json.dump(doc, open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "sig_vectors.json"), "w"), indent=1)
    n = sum(len(c["signatures"]) for c in doc["cases"])
    print(f"wrote sig_vectors.json with {version}: {len(doc['cases'])} key pairs, {n} signatures to match, "
          f"{sum(len(c['refused']) for c in doc['cases'])} to refuse")
