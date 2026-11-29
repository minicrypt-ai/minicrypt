"""Section 2.3 and claim 1's signing assumption. An ordinary read should serve
the attestation the witness issued. Take the signer offline after publication
and read once. The test cannot issue any further signature.
"""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import l5
from test_l5 import publish, world5


def check():
    world = world5(1)
    snapshot, = publish(world)
    witness = world.wits[0]
    issued = dict(snapshot["wsigs"])[witness.wid]
    # Model a read-only replica of an already signed head.
    class SignerOffline(Exception):
        pass

    with patch.object(l5, "sign", side_effect=SignerOffline) as signer:
        try:
            served = witness.latest(world.pubs[0].cid)
        except SignerOffline:
            served = None
    print(f"signing requests during one read: {signer.call_count}")
    assert served is not None and (witness.wid, issued) in served["wsigs"], (
        "serving the stored attestation required a signing key"
    )


if __name__ == "__main__":
    check()
