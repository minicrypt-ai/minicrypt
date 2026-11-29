"""Vectors for the hybrid key exchange of section 5.6, from a second implementation.

`python3 kex_vectors.py` writes kex_vectors.json using the ML-KEM-768 and X25519 of the Python
`cryptography` package (OpenSSL underneath). The Rust core must derive the same public values
from the same secrets, and the same outputs from the same ciphertexts.

The encapsulation draws its own randomness, so the file differs each time it is written. That
is fine: the check is that two implementations agree on whatever was drawn.

The same check for SLH-DSA is sig_vectors.py. It uses the `openssl` command, because this
package has no SLH-DSA.
"""
import hashlib
import json

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

RAW = (serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def stream(tag, n):
    return hashlib.sha512(b"kex-vectors" + tag).digest()[:n]


def case(i):
    tag = bytes([i])
    dev_x, site_x = stream(b"dx" + tag, 32), stream(b"sx" + tag, 32)
    kem_seed = stream(b"kem" + tag, 64)
    dk = mlkem.MLKEM768PrivateKey.from_seed_bytes(kem_seed)
    ek = dk.public_key().public_bytes_raw()
    y_m, ct = dk.public_key().encapsulate()
    assert dk.decapsulate(ct) == y_m
    dev_pub = X25519PrivateKey.from_private_bytes(dev_x).public_key().public_bytes(*RAW)
    site_pub = X25519PrivateKey.from_private_bytes(site_x).public_key().public_bytes(*RAW)
    y_x = X25519PrivateKey.from_private_bytes(dev_x).exchange(X25519PublicKey.from_public_bytes(site_pub))
    return dict(device_x_secret=dev_x.hex(), device_kem_seed=kem_seed.hex(), site_x_secret=site_x.hex(),
                device_share=(dev_pub + ek).hex(), site_share=(site_pub + ct).hex(), y_x=y_x.hex(), y_m=y_m.hex())


if __name__ == "__main__":
    cases = [case(i) for i in range(4)]
    assert all(len(c["device_share"]) == 2 * 1216 and len(c["site_share"]) == 2 * 1120 for c in cases)
    json.dump({"note": "Section 5.6, as the Python cryptography package computes it. Written by kex_vectors.py.",
               "cases": cases}, open("kex_vectors.json", "w"), indent=1)
    print(f"wrote kex_vectors.json: {len(cases)} cases")
