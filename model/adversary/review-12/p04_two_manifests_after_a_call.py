"""L1. Nobody is dishonest. An honest centre makes a change on a last call that all four signed.
Before any witness is shown the change, the manifest changes; before the new roster has signed
anything for this centre, it changes again. The third roster asks the second for a call
(`_called_before` counts signatures of the roster before only), finds none, and refuses the change
for ever. This is the recorded limit (`raced(then="a manifest")`) with no raced start in it.

who: "new"  = each roster is four new witnesses.
     "same" = the same four witnesses throughout (governance changes something else twice); one of
              them (W3) was one snapshot behind at the first manifest, and is re-based.
signed_between: how many of the middle roster signed the change before the second manifest came.
"""
from common import *

def run(who, signed_between):
    w = world5(1, heedless=False)
    a = w.pubs[0]
    cid, _, mine, them, due = objected(w, holders=0)
    r1 = list(w.wits)
    Env.now = due + 3600
    a.hear(w.wits)
    call = a.publish(r1 if who == "new" else r1[:3])
    assert len(call["wsigs"]) >= 3 and shows(call)[:2] == (mine, them)
    Env.now += 3600
    a.hear(w.wits)
    change = a.publish()                                 # made on the call, shown to nobody yet
    assert shows(change)[0] == them
    def manifest(wits):
        if who == "new":
            return next_manifest(w, wits, resign=False)
        # the same witnesses: the centre's operator number changes, nothing else
        m = next_manifest(w, wits, centres=[(a.cid, a.operator + len(a.snapshots) + Env.now % 7, l5.ACTIVE, a.key)], resign=False)
        return m
    r2 = [witness(104 + i) for i in range(4)] if who == "new" else r1
    manifest(r2)
    s2 = {x.wid: (seq_of(x, cid), len(x.settled)) for x in r2}
    between = [why(lambda x=x: x.countersign(*args(change), a.snapshots)) for x in r2[:signed_between]]
    r3 = [witness(108 + i) for i in range(4)] if who == "new" else r1
    manifest(r3)
    s3 = {x.wid: (seq_of(x, cid), len(x.settled)) for x in r3}
    out, said = [], []
    for i in range(5):
        Env.now += 3600 if i < 3 else 60 * DAY
        a.hear(r3)
        s = a.publish(r3)
        out.append(len(s["wsigs"]))
    said = sorted({str(why(lambda x=x: x.countersign(*args(s), a.snapshots))) for x in r3})
    # the centre starts them again, with everything it has
    for x in r3:
        why(lambda: x.begin(cid, w.seals[cid], a.snapshots))
    Env.now += 3600
    again = len(a.publish(r3)["wsigs"])
    print(f"rosters: {who:4} | middle roster signed the change: {signed_between} {between}"
          f"\n    second roster (compares from, settled): {s2}\n    third roster  (compares from, settled): {s3}"
          f"\n    signatures on five snapshots over 120 days (quorum 3, four honest and reachable): {out} | they say: {said}"
          f"\n    after the centre starts them again: {again}")

for who in ("new", "same"):
    for k in (0, 2, 3):
        run(who, k)
