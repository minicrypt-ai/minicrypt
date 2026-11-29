"""Section 2.5 availability. Governance rotates a centre's snapshot key and
its witness roster together. The old roster signs and seals its final head.
Every body, signature and seal is delivered. No hostile action is needed.
"""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import l5
import mc
from test_l5 import next_manifest, publish, why, witness, world5


def check():
    world = world5(1)
    publisher = world.pubs[0]
    cid = publisher.cid
    previous, = publish(world)
    assert len(previous["wsigs"]) == 4
    incoming = [witness(i) for i in range(104, 108)]
    new_key = mc.rand(32)
    next_manifest(world, incoming, centres=[(cid, publisher.operator, l5.ACTIVE, new_key)],
                  begin=False)
    publisher.key = new_key
    seals = world.seals[cid]
    assert len(seals) == 4
    results = [why(lambda: w.begin(cid, seals, publisher.snapshots)) for w in incoming]
    current, = publish(world)
    print(f"handover results: {results}; witnesses on the next snapshot: {len(current['wsigs'])}")
    assert len(current["wsigs"]) >= world.quorum, "a fully evidenced key rotation stalled the centre"


if __name__ == "__main__":
    check()
