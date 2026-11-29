"""Section 2.3 and 2.5 availability. An owner schedules a normal replacement.

Every witness receives every hourly snapshot. Governance replaces the roster
in the last hour of the notice period. Compare the next three publications
with a control in which governance keeps the same witnesses.
"""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import l5
import mc
from test_l5 import NAME, SITE_ID, new_site, next_manifest, publish, validator, witness, world5


def witnesses_at_cutover(replace_roster):
    world = world5(1)
    new_site(world, associate=False)
    publish(world)
    publisher = world.pubs[0]
    successor = mc.Site(SITE_ID)
    publisher.replace_identity(*l5.record_of(successor, NAME, 1), validator(successor))
    announcement, = publish(world)
    assert len(announcement["wsigs"]) == 4
    due = mc.Env.now + l5.WAIT
    while mc.Env.now < due - l5.SNAPSHOT_EVERY:
        snapshot, = publish(world, step=l5.SNAPSHOT_EVERY)
        assert len(snapshot["wsigs"]) == 4
    roster = [witness(i) for i in range(104, 108)] if replace_roster else world.wits
    next_manifest(world, roster)
    assert len(world.seals[publisher.cid]) == 4 and all(publisher.cid in w.open for w in roster)
    counts = []
    for timestamp in (due, due + l5.SNAPSHOT_EVERY, due + 2 * l5.SNAPSHOT_EVERY):
        snapshot, = publish(world, step=timestamp - mc.Env.now)
        counts.append(len(snapshot["wsigs"]))
    return counts


if __name__ == "__main__":
    retained = witnesses_at_cutover(False)
    rotated = witnesses_at_cutover(True)
    print(f"witnesses at cutover and the next two hours: retained {retained}, rotated {rotated}")
    assert retained == [4, 4, 4]
    assert rotated[-1] >= 3, "honest hourly publication did not recover after the roster change"
