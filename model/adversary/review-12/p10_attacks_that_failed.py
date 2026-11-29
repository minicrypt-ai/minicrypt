"""Attacks that did not work against the copy. Each prints what happened."""
from common import *

def twin_of(a, snap, leaves=None):
    s = l5.parse_snapshot(snap["bytes"])
    leaves = snap["leaves"] if leaves is None else leaves
    body = l5.snapshot_bytes(a.cid, s["seq"], s["time"] + 1, s["prev"], l5.tree_root([l5.leaf_hash(*x) for x in leaves]), len(leaves),
                             s["manifest_version"], s["manifest_hash"], s["policy_version"], s["policy_hash"])
    return dict(bytes=body, sig=l5.sign(a.key, "MC1 snapshot", body), wsigs=[], leaves=leaves)

# 1. S2: a second history at the hand-over. Snapshot 2 is witnessed by W0, W1, W3 (W3 dishonest); W2 lags at 1.
#    The centre signs a twin of 2. W3 seals the twin. The new roster is started with W2's seal, W3's, and one more.
w = world5(1)
new_site(w, associate=False)
a = w.pubs[0]; cid = a.cid
w0, w1, w2, w3 = w.wits
one = publish(w)[0]
Env.now += 3600
two = a.publish([w0, w1, w3])
twin = twin_of(a, two)
new, m2 = new_roster(w)
by = {x[0]: x for x in w.seals[cid]}
lie = seal_of(w3, m2[0], cid, head_of(twin), checked=head_of(one))
out = []
for seals, snaps in (([by[w2.wid], lie, by[w0.wid]], [one, twin]), ([by[w2.wid], lie, by[w0.wid]], [one, two, twin]),
                     ([by[w2.wid], lie, by[w0.wid], by[w1.wid]], [one, twin]), ([by[w2.wid], lie], [one, twin])):
    x = witness(120)
    x.start(m2[0], parent=new[0].before)
    r = why(lambda: x.begin(cid, seals, snaps))
    out.append(r or f"starts, goes on from {x.floor[cid][0]} ({'the twin' if x.floor[cid] == head_of(twin) else 'the witnessed one'})")
print("1. twin of a witnessed snapshot sealed by the dishonest witness:", out)

# 2. S1: two honest witnesses of both rosters hold the objection. The dishonest W3 seals a later snapshot as checked,
#    to have them re-based past a snapshot where the announcement is gone (and back again, same key and date).
w = world5(1)
a = w.pubs[0]
cid, _, mine, them, due = objected(w, holders=0)
a.sites[SITE_ID]["pending"]["start"] = due = Env.now + 3600 + 40 * DAY      # a date far off, so that it can be made again
Env.now += 3600
s2 = a.publish(w.wits)
w0, w1, w2, w3 = w.wits
wd = l5.withdrawal_bytes(w.owner.identity, SITE_ID, them, due)
for x in (w0, w1):
    x.hear_withdrawal(cid, wd)
held = copy.deepcopy(a.sites[SITE_ID]["pending"])
a.sites[SITE_ID]["pending"] = None
Env.now += 3600; s3 = a.publish([w2])                    # gone: only W2 is shown it
a.sites[SITE_ID]["pending"] = copy.deepcopy(held)
Env.now += 3600; s4 = a.publish([w2])                    # back
m = next_manifest(w, w.wits, centres=[(a.cid, a.operator + 7, l5.ACTIVE, a.key)], begin=False, resign=False)
a.sites[SITE_ID]["pending"].pop("again", None)        # (after the repairs) this centre keeps the date
by = {x[0]: x for x in w.seals[cid]}
lie = seal_of(w3, m[0], cid, head_of(s4), checked=head_of(s4))
res = []
for seals in ([lie, by[w2.wid], by[w0.wid]], [lie, by[w2.wid], by[w0.wid], by[w1.wid]], [lie, by[w2.wid], by[w1.wid]]):
    for x in (w0, w1):
        why(lambda: x.begin(cid, seals, a.snapshots))
    res.append([(seq_of(x, cid), x.objection(cid, SITE_ID) is not None) for x in (w0, w1)])
w2.begin(cid, w.seals[cid], a.snapshots)
Env.now += 3600
s5 = a.publish([w0, w1, w2])
print(f"2. objectors after each start (compares from, objection held): {res} | signatures on the next snapshot, which shows it: {len(s5['wsigs'])} (W2 alone)")

# 3. S1: a call a quorum signed, then the announcement withdrawn and made again with the same key and date,
#    so that a new roster inherits a call for an announcement that was not shown all the way.
w = world5(1)
a = w.pubs[0]
cid, _, mine, them, due = objected(w, holders=0)
Env.now = due + 3600
a.heedless = False
call = a.publish(w.wits)
held = copy.deepcopy(a.sites[SITE_ID]["pending"])
a.sites[SITE_ID]["pending"] = None
Env.now += 3600; gone = a.publish()
a.sites[SITE_ID]["pending"] = dict(copy.deepcopy(held), first=10 ** 9)     # shown again, not made
a.sites[SITE_ID]["pending"].pop("call", None)            # (after the repairs) and not announced again
Env.now += 3600; back = a.publish()
assert shows(back)[:3] == (mine, them, due)
said = sorted({str(why(lambda x=x: x.countersign(*args(back), a.snapshots))) for x in w.wits})
new, m2 = new_roster(w)
lie = seal_of(w.old[3], m2[0], cid, head_of(back), checked=head_of(back))
for x in new:
    x.begin(cid, [lie] + [s for s in w.seals[cid] if s[0] != w.old[3].wid], a.snapshots)
a.heedless = True
a.sites[SITE_ID]["pending"]["start"] = due               # this centre does not announce again
a.sites[SITE_ID]["pending"].pop("again", None); a.sites[SITE_ID]["pending"]["first"] = 0
Env.now += 3600; change = a.publish()
assert shows(change)[0] == them
print(f"3. made again after its call: old roster says {said} | new roster compares from {[seq_of(x, cid) for x in new]}, settled {[len(x.settled) for x in new]}"
      f" | on the change: {sorted({str(why(lambda x=x: x.countersign(*args(change), a.snapshots))) for x in new})}")

# 4. S1: a call on a twin (not an ancestor of the base) offered at begin.
w = world5(1)
a = w.pubs[0]
cid, _, mine, them, due = objected(w, holders=0)
Env.now = due - 3600
pre = a.publish(w.wits)
Env.now = due + 3600
a.heedless = False
call = a.publish()                                       # shown to nobody
fake = twin_of(a, call)
fake["wsigs"] = [x._signed(fake["bytes"]) for x in w.wits[2:]]       # only two would sign a twin: say both are dishonest (one too many)
new, m2 = new_roster(w)
for x in new:
    x.begin(cid, w.seals[cid], a.snapshots + [fake])
print(f"4. a call that is not on the history (and has two signatures): new roster compares from {[seq_of(x, cid) for x in new]}, settled {[len(x.settled) for x in new]}")

# 5. S1: the centre makes the change and goes on showing the announcement (identity K, announced K).
#    `settled` stays. Can it be used for a second change?
w = world5(1, heedless=False)
a = w.pubs[0]
cid, _, mine, them, due = objected(w, holders=0)
Env.now = due + 3600
call = a.publish(w.wits)
cur = a.sites[SITE_ID]
p = cur["pending"]
cur.update(record=p["record"], sig=p["sig"], parsed=p["parsed"], certs={}, grants={})   # the change, made by hand ...
p["first"] = 10 ** 9                                     # ... and the announcement left standing
p.pop("call", None)                                      # (after the repairs) and not announced again
Env.now += 3600
kept = a.publish(w.wits)
assert shows(kept) == (them, them, due)
third = mc.Site(SITE_ID)
a.replace_identity(*l5.record_of(third, NAME, 2), lambda n, ih: l5.HTTPS)
cur["pending"].update(start=due, first=10 ** 9)          # a second key under the settled date
Env.now += 3600
again = a.publish()
assert shows(again)[1:] == (l5.identity_hash(third.identity), due)
said_again = sorted({str(why(lambda x=x: x.countersign(*args(again), a.snapshots))) for x in w.wits})
p3 = cur["pending"]
cur.update(record=p3["record"], sig=p3["sig"], parsed=p3["parsed"], pending=None)
Env.now += 3600
second = a.publish()
print(f"5. announcement kept after the change: {len(kept['wsigs'])} sign, settled entries {[len(x.settled) for x in w.wits]} | a second key under the same date: "
      f"{said_again}"
      f" | and the change to it: {sorted({str(why(lambda x=x: x.countersign(*args(second), a.snapshots))) for x in w.wits})}")

# 6. S1: a witness that holds the objection is shown the change as a step it missed, then a later snapshot.
w = world5(1)
a = w.pubs[0]
cid, _, mine, them, due = objected(w, holders=2)
Env.now = due
change = a.publish()
out = []
for i in range(3):
    Env.now += 3600
    s = a.publish()
    out.append(sorted({str(why(lambda x=x: x.countersign(*args(s), a.snapshots))) for x in w.wits[:2]}))
print(f"6. the change as a missed step, for a witness that holds the objection: {out}")

# 7. S2: below the floor, and backwards.
w = world5(1)
new_site(w, associate=False)
a = w.pubs[0]; cid = a.cid
one = publish(w)[0]
Env.now += 3600; two = a.publish(w.wits[:3])
Env.now += 3600; three = a.publish(w.wits[3:])           # one witness alone is shown the third
alone = w.wits[3]
new, m2 = new_roster(w)
x = new[0]
x.begin(cid, w.seals[cid], a.snapshots)
r1 = (seq_of(x, cid), x.floor[cid][0])
r2 = why(lambda: x.countersign(*args(two)))
r3 = why(lambda: x.catch_up(cid, dict(two, wsigs=[y._signed(two["bytes"]) for y in new]), a.snapshots))
r4 = why(lambda: x.begin(cid, [s for s in w.seals[cid] if s[0] != alone.wid], a.snapshots[:2]))     # a second start, from seals that stop earlier
r5 = why(lambda: x.begin(cid, [s for s in w.seals[cid] if s[0] != alone.wid], a.snapshots))
print(f"7. compares from {r1[0]}, floor {r1[1]} | asked to sign what it compares from: {r2!r} | to catch up to it: {r3!r}"
      f" | a second start from seals that stop earlier: {r4!r}, with every snapshot: {r5!r} -> {(seq_of(x, cid), x.floor[cid][0])}")
