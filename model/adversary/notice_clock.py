"""Claim 3. A centre spends 120 seconds of the owner's seven days in transit.

The centre publishes an ordinary replacement announcement, withholds it for two
minutes, then gives it to all four honest witnesses. At the announced time the
witnesses sign the replacement although they have served the notice for less
than seven days. No signing key is exposed.
"""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import l5
import mc
from test_l5 import NAME, SITE_ID, new_site, publish, reader_of, validator, world5


def check():
    world = world5(1)
    new_site(world, associate=False)
    publish(world)
    publisher = world.pubs[0]
    successor = mc.Site(SITE_ID)
    publisher.replace_identity(*l5.record_of(successor, NAME, 1), validator(successor))

    mc.Env.now += 3600
    announcement = publisher.publish()
    mc.Env.now += 120
    first_served = mc.Env.now
    publisher.countersigned(announcement, world.wits)
    assert len(announcement["wsigs"]) == len(world.wits)
    due = publisher.sites[SITE_ID]["pending"]["start"]
    assert due - first_served == l5.WAIT - 120

    mc.Env.now = due
    changed = publisher.publish(world.wits)
    reader = reader_of(world)
    accepted = reader.accept_snapshot(publisher.latest())
    entry = l5.parse_entry(reader.entry(
        publisher.cid, l5.SITES, SITE_ID, publisher.site(SITE_ID)[2]
    ))
    served_for = mc.Env.now - first_served
    print(f"honest signatures on changed key: {len(changed['wsigs'])}; notice served for: {served_for}")
    assert accepted["witnessed"] and entry["identity_hash"] == l5.identity_hash(successor.identity)
    assert served_for >= l5.WAIT, "a witnessed replacement received less than seven days' notice"


if __name__ == "__main__":
    check()
