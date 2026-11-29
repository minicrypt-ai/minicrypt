"""Claim 4. A complete roster change forgets the owner's withdrawal.

The owner shows its signed objection to two honest witnesses of four. All four
seal and an honest successor roster starts. The successor roster serves the
announcement for a week and then witnesses the forbidden replacement. No
witness is dishonest and no signing key is exposed.
"""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import l5
import mc
from test_l5 import NAME, SITE_ID, new_site, next_manifest, publish, reader_of, validator, witness, world5


def check():
    world = world5(1)
    owner = new_site(world, associate=False)
    publish(world)
    publisher = world.pubs[0]
    successor = mc.Site(SITE_ID)
    publisher.replace_identity(*l5.record_of(successor, NAME, 1), validator(successor))
    publish(world)
    owner.l5.accept_snapshot(publisher.latest())
    entry = l5.own_entry(owner.l5, publisher.cid, owner, publisher.site(SITE_ID)[2])
    key = publisher.cid, SITE_ID, entry["pending"], entry["pending_from"]
    objection = l5.withdrawal_bytes(owner.identity, *key[1:])
    outgoing = list(world.wits)
    for holder in outgoing[:2]:
        holder.hear_withdrawal(publisher.cid, objection)
    incoming = [witness(i) for i in range(104, 108)]
    next_manifest(world, incoming)
    assert all(publisher.cid in holder.open for holder in incoming)
    before = sum(key in holder.withdrawn for holder in outgoing)
    after = sum(key in holder.withdrawn for holder in incoming)
    assert before == 2

    # A fresh snapshot makes the incoming roster remember the announcement.
    still_pending, = publish(world, step=l5.SNAPSHOT_EVERY)
    assert len(still_pending["wsigs"]) == 4
    first_served = mc.Env.now
    changed, = publish(world, step=l5.WAIT)
    reader = reader_of(world)
    accepted = reader.accept_snapshot(publisher.latest())
    changed_entry = l5.parse_entry(reader.entry(
        publisher.cid, l5.SITES, SITE_ID, publisher.site(SITE_ID)[2]
    ))
    print(
        f"withdrawal copies: outgoing {before}/4, incoming {after}/4; "
        f"honest signatures after handover: {len(changed['wsigs'])}"
    )
    assert mc.Env.now - first_served == l5.WAIT
    assert accepted["witnessed"] and changed_entry["identity_hash"] == l5.identity_hash(successor.identity)
    assert False, "a witnessed snapshot shows the replacement that the owner stopped"


if __name__ == "__main__":
    check()
