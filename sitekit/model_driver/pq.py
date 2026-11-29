"""SLH-DSA and ML-KEM-768 for the driver, done by the `openssl` command (3.5 or later).

The model has neither algorithm: it signs with a MAC and its hybrid exchange is X25519 alone.
The Rust site has both, from the RustCrypto crates. So that a signature and a key-exchange
share of the site can be compared byte for byte, the model's site on the wire signs and
encapsulates here, with a second implementation and the same random bytes:

  5.5   Sign(sk, m): SLH-DSA, pure, context string "MC1", hedged with the n random bytes the
        caller supplies (openssl's `test-entropy`), or deterministic where none are given.
  5.6   ML-KEM-768 encapsulation with the 32 random bytes the caller supplies (`ikme`).

A key is made from its seed (3n bytes for SLH-DSA, 64 for ML-KEM), so the same seed gives the
same key here and in the Rust harness.
"""
import hashlib
import os
import pathlib
import subprocess
import tempfile

ALG = {1: "SLH-DSA-SHA2-256s", 2: "SLH-DSA-SHA2-128s", 3: "SLH-DSA-SHA2-128f"}
SEED_LEN = {1: 96, 2: 48, 3: 48}
PK_LEN = {1: 64, 2: 32, 3: 32}
RAND_LEN = {1: 32, 2: 16, 3: 16}
CONTEXT = b"MC1"
KEM_SPKI = bytes.fromhex("308204b2300b0609608648016503040402038204a100")   # SubjectPublicKeyInfo, before the 1184 bytes


class SigKey:
    def __init__(self, sig_alg, seed, pem, public):
        self.sig_alg, self.seed, self.pem, self.public = sig_alg, seed, pem, public


class Ossl:
    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="sitekit-driver-")
        self.binary = os.environ.get("OPENSSL", "openssl")
        self.keys, self.sigs, self.n = {}, {}, 0
        self.signed = self.verified = self.encapsulated = 0

    def run(self, *args, ok=True):
        r = subprocess.run([self.binary, *args], capture_output=True)
        if ok and r.returncode != 0:
            raise SystemExit("openssl %s\n%s" % (" ".join(args), r.stderr.decode()))
        return r

    def path(self, name):
        self.n += 1
        return os.path.join(self.dir, "%d-%s" % (self.n, name))

    # ---- 5.5
    def sig_key(self, sig_alg, seed):
        """The key pair of `sig_alg` from 3n bytes: SK.seed, SK.prf, PK.seed (FIPS 205)."""
        assert len(seed) == SEED_LEN[sig_alg]
        if (sig_alg, seed) not in self.keys:
            pem = self.path("sig.pem")
            self.run("genpkey", "-algorithm", ALG[sig_alg], "-pkeyopt", "hexseed:" + seed.hex(), "-out", pem)
            public = self.run("pkey", "-in", pem, "-pubout", "-outform", "DER").stdout[-PK_LEN[sig_alg]:]
            self.keys[(sig_alg, seed)] = SigKey(sig_alg, seed, pem, public)
        return self.keys[(sig_alg, seed)]

    def named_key(self, sig_alg, label):
        """A key whose seed is derived from a label: the same key in every run."""
        seed = b"".join(hashlib.sha512(b"sitekit model driver key" + bytes([i]) + label).digest() for i in range(2))
        return self.sig_key(sig_alg, seed[:SEED_LEN[sig_alg]])

    def sign(self, key, message, rand=None):
        """`rand` of None is the deterministic variant. Otherwise n bytes."""
        assert rand is None or len(rand) == RAND_LEN[key.sig_alg]
        at = (key.sig_alg, key.seed, hashlib.sha256(message).digest(), rand)
        if at not in self.sigs:
            m, s = self.path("msg"), self.path("sig")
            pathlib.Path(m).write_bytes(message)
            opt = "deterministic:1" if rand is None else "hextest-entropy:" + rand.hex()
            self.run("pkeyutl", "-sign", "-inkey", key.pem, "-rawin", "-in", m,
                     "-pkeyopt", "hexcontext-string:" + CONTEXT.hex(), "-pkeyopt", opt, "-out", s)
            self.sigs[at] = pathlib.Path(s).read_bytes()
            self.signed += 1
            os.unlink(m), os.unlink(s)
        return self.sigs[at]

    def verify(self, key, message, signature):
        m, s = self.path("msg"), self.path("sig")
        pathlib.Path(m).write_bytes(message)
        pathlib.Path(s).write_bytes(signature)
        r = self.run("pkeyutl", "-verify", "-inkey", key.pem, "-rawin", "-in", m, "-sigfile", s,
                     "-pkeyopt", "hexcontext-string:" + CONTEXT.hex(), ok=False)
        self.verified += 1
        os.unlink(m), os.unlink(s)
        return r.returncode == 0

    # ---- 5.6
    def kem_key(self, seed):
        """(private key file, encapsulation key) of the ML-KEM-768 pair made from 64 bytes: d, z."""
        assert len(seed) == 64
        pem = self.path("kem.pem")
        self.run("genpkey", "-algorithm", "ML-KEM-768", "-pkeyopt", "hexseed:" + seed.hex(), "-out", pem)
        return pem, self.run("pkey", "-in", pem, "-pubout", "-outform", "DER").stdout[-1184:]

    def kem_encapsulate(self, ek, m):
        """Encapsulates to a raw encapsulation key with the randomness `m`. Returns (ct, secret),
        or None where openssl refuses the key (FIPS 203, 7.2)."""
        pub, secret, ct = self.path("kem-pub.der"), self.path("kem-secret"), self.path("kem-ct")
        pathlib.Path(pub).write_bytes(KEM_SPKI + ek)
        r = self.run("pkeyutl", "-encap", "-pubin", "-inkey", pub, "-keyform", "DER", "-secret", secret, "-out", ct,
                     "-pkeyopt", "hexikme:" + m.hex(), ok=False)
        if r.returncode != 0:
            return None
        out = pathlib.Path(ct).read_bytes(), pathlib.Path(secret).read_bytes()
        assert (len(out[0]), len(out[1])) == (1088, 32)
        self.encapsulated += 1
        return out

    def kem_decapsulate(self, pem, ct):
        c, secret = self.path("kem-ct"), self.path("kem-secret")
        pathlib.Path(c).write_bytes(ct)
        self.run("pkeyutl", "-decap", "-inkey", pem, "-in", c, "-secret", secret)
        return pathlib.Path(secret).read_bytes()
