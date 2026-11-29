"""The same witness of both rosters, with every leaf kept. While it was away a replacement
was announced and, a week on, made, witnessed by the other three. After the change of
manifest it checks those steps itself, counts the announcement from the moment it checks it,
and refuses the change: for good, since what it learns from a refused snapshot is rolled back.
A new witness in its place would be started from the registry after the change (dragged_back)."""
from common import *

def run(lagging_is_new):
    w = world5(1)
    new_site(w, associate=False)
    a = w.pubs[0]
    cid = a.cid
    publish(w)
    w0, w1, away, w3 = w.wits
    announce(w, a)
    Env.now += 3600
    a.publish([w0, w1, w3])
    Env.now = a.sites[SITE_ID]["pending"]["start"]
    assert len(a.publish([w0, w1, w3])["wsigs"]) == 3          # the lawful change
    bad = witness(104)                                         # replaces w3, dishonest: signs nothing
    third = witness(105) if lagging_is_new else away
    m2 = next_manifest(w, [w0, w1, third, bad], hear=[w0, w1, away, w3, third, bad], begin=False, resign=False)
    for x in (w0, w1, third):
        x.begin(cid, w.seals[cid], a.snapshots)
    out, said = [], None
    for i in range(3):
        Env.now += 3600 if i < 2 else 100 * DAY
        s = a.publish([w0, w1])
        said = why(lambda: third.countersign(*args(s), a.snapshots))
        if said is None:
            s["wsigs"].append(third.last[cid]["wsig"])
        out.append(len(s["wsigs"]))
    print(f"third honest witness is {'new' if lagging_is_new else 'the one that was away, of both rosters'}: compares from snapshot "
          f"{third.last[cid]['seq'] if said else 'the newest'} | signatures after the hand-over: {out} (quorum 3) | it says: {said!r}")

run(True)
run(False)
