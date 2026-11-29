"""Claim 9. Mutate only the operator's overdue-centres report. Use the newest
time in the cache in place of the time of the centre being reported. With two
honest centres on different publication schedules an operator needs both states.
"""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import l5
import mc
from test_l5 import publish, reader_of, world5
from _mutation_suite import caught_by_stock_tests, replacement


def check():
    mutant = replacement(l5.Reader.overdue, 'self.seen[cid]["time"]',
                         'max(s["time"] for s in self.seen.values())')
    caught = caught_by_stock_tests(__file__, l5.Reader, "overdue", mutant)
    world = world5()
    publish(world)
    reader = reader_of(world)
    paused, current = world.pubs
    for publisher in world.pubs:
        reader.accept_snapshot(publisher.latest())
    mc.Env.now += l5.SNAPSHOT_AGE + 1
    current.publish(world.wits)
    reader.accept_snapshot(current.latest())
    cids = [paused.cid, current.cid]
    original, mutated = reader.overdue(cids), mutant(reader, cids)
    assert original == [paused.cid] and mutated == []
    print(f"overdue centres reported: original {len(original)}, mutant {len(mutated)}")
    assert caught, "both existing suites passed when one punctual centre hid another's outage"


if __name__ == "__main__":
    check()
