"""A witness of both rosters that was away for longer than a centre keeps leaves. Under the
old manifest it would catch up to the newest witnessed snapshot. After a change of manifest
the signatures on that snapshot are another manifest's, it is not started from a vouched
registry because it holds a snapshot of its own, and the leaves of the first step it missed
are gone. With one witness of the new roster dishonest (it never signs), the three honest
ones are a quorum, and the centre gets two signatures for good.
The centre keeps exactly what 10.5 says it must (the rule of test_what_a_centre_keeps)."""
from common import *

w = world5(1)
new_site(w, associate=False)
a = w.pubs[0]
cid = a.cid
publish(w)
w0, w1, away, w3 = w.wits
for _ in range(4):
    Env.now += 3 * DAY
    assert len(a.publish([w0, w1, w3])["wsigs"]) == 3
parse = lambda x: l5.parse_snapshot(x["bytes"])
witnessed = lambda: [x for x in a.snapshots if len(x["wsigs"]) >= 3][-1]
kept = lambda: [x if parse(x)["time"] >= Env.now - 7 * DAY or x is witnessed() else dict(x, leaves=[]) for x in a.snapshots]
print("leaves kept, by snapshot:", [x["leaves"] != [] for x in kept()])
# under the old manifest the witness that was away could catch up:
probe = copy.deepcopy(away)
probe.catch_up(cid, witnessed(), kept())
print("under the old manifest it catches up to snapshot", probe.last[cid]["seq"])
# the manifest changes: w3 is replaced by a new witness, which is dishonest and signs nothing
bad = witness(104)
m2 = next_manifest(w, [w0, w1, away, bad], hear=[w0, w1, away, w3, bad], begin=False, resign=False)
for x in (w0, w1, away):
    x.begin(cid, w.seals[cid], kept())
print("started under the new manifest:", [cid in x.open for x in (w0, w1, away)], "| the lagging one compares from snapshot",
      away.last[cid]["seq"], "and goes on from", away._head(cid)[0], "| vouched:", away.last[cid].get("vouched", False))
out = []
for i in range(4):
    Env.now += 3600 if i < 3 else 30 * DAY
    s = a.publish([w0, w1])
    chain = kept()
    said = why(lambda: away.countersign(*args(s), chain))
    caught = why(lambda: away.catch_up(cid, dict(witnessed()), chain))
    newest = why(lambda: away.catch_up(cid, s, chain))
    again = why(lambda: away.begin(cid, w.seals[cid], chain))
    out.append(len(s["wsigs"]))
    if i in (0, 3):
        print(f"snapshot {parse(s)['seq']}: signing: {said!r} | catching up to the newest witnessed (old roster's): {caught!r} | "
              f"to the newest: {newest!r} | started again: {again!r}, still compares from {away.last[cid]['seq']}")
print("signatures on the snapshots after the hand-over:", out, "(quorum 3; honest witnesses of the new roster: 3)")
