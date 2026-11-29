"""Section 2.5 availability. Two complete roster replacements occur between
publications. The middle roster starts the centre and seals it before leaving.
Governance supplies all the honest seals and published snapshots to each roster.
"""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from test_l5 import next_manifest, publish, why, witness, world5


def check():
    world = world5(1)
    publisher = world.pubs[0]
    cid = publisher.cid
    prior, = publish(world)
    assert len(prior["wsigs"]) == 4
    middle = [witness(i) for i in range(104, 108)]
    next_manifest(world, middle, resign=False)
    assert all(cid in w.open for w in middle)
    incoming = [witness(i) for i in range(108, 112)]
    next_manifest(world, incoming, begin=False)
    seals = world.seals[cid]
    assert len(seals) == 4
    results = [why(lambda: w.begin(cid, seals, publisher.snapshots)) for w in incoming]
    current, = publish(world)
    print(f"middle roster seals: {len(seals)}; final roster start results: {results}")
    print(f"witnesses on the next publication: {len(current['wsigs'])}")
    assert len(current["wsigs"]) >= world.quorum, "starting and sealing each centre was insufficient"


if __name__ == "__main__":
    check()
