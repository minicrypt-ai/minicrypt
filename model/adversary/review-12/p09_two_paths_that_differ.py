"""C. Places where two paths of the model that should agree do not.

1. A witness that takes a quorum-signed last call at `begin` (roster before) is settled and drops
   its objection (`_called_before`). One that takes the same call by `catch_up` (its own roster)
   is not settled, keeps the objection, and has its count started again.
2. `catch_up` starts a count for a snapshot the witness has not signed and does not serve
   (`latest` refuses); `_go_on` (re-base at begin) starts none until the first signature.
3. `latest` refuses a registry the witness has not signed under its manifest; `site` proves an
   entry from that same registry.
4. A snapshot handed to `begin` with leaves=None raises TypeError (not Reject) inside
   `_called_before`, after `_take_head` has already moved the witness: `last` is moved and its
   counts cleared, `floor` and `open` are not set.
"""
from common import *

# ---- 1
def taken(how):
    w = world5(1, heedless=False)
    a = w.pubs[0]
    cid, _, mine, them, due = objected(w, holders=0)
    w0, w1, w2, w3 = w.wits
    wd = l5.withdrawal_bytes(w.owner.identity, SITE_ID, them, due)
    Env.now = due
    a.publish(w.wits)
    w3.hear_withdrawal(cid, wd)                          # one objection, before the call
    Env.now += 3600
    call = a.publish([w0, w1, w2])
    assert len(call["wsigs"]) == 3
    if how == "catch_up":
        w3.catch_up(cid, call, a.snapshots)
    else:
        next_manifest(w, w.wits, centres=[(a.cid, a.operator + 7, l5.ACTIVE, a.key)], resign=False)
    k = (cid, SITE_ID, them, due)
    return (f"{how:8}: compares from {seq_of(w3, cid)} (the call) | settled: {k in w3.settled} | objection kept: {w3.objection(cid, SITE_ID) is not None}"
            f" | count restarted: {w3.noticed.get((cid, SITE_ID), (0, 0))[1] == Env.now} | signs the call: "
            f"{why(lambda: w3.countersign(*args(call), a.snapshots)) or 'yes'}")
print("1.", taken("catch_up")); print("  ", taken("begin"))

# ---- 2 and 3
w = world5(1)
a = w.pubs[0]
cid, _, mine, them, due = objected(w, holders=0)
w0, w1, w2, w3 = w.wits
Env.now += 3600
s = a.publish([w0, w1, w2])
w3.catch_up(cid, s, a.snapshots)
print(f"2. after catch_up: counts from now: {w3.noticed.get((cid, SITE_ID), (0, None))[1] == Env.now} | serves: {why(lambda: w3.latest(cid))!r}")
Env.now = due + 3600
call = a.publish([w3])
print(f"   a week on, having signed and served nothing in between, it signs the last call: {len(call['wsigs']) == 1}")
new, m2 = new_roster(w)
new[0].begin(cid, w.seals[cid], a.snapshots)
print(f"   after begin (re-base): holds a count: {(cid, SITE_ID) in new[0].noticed} | serves: {why(lambda: new[0].latest(cid))!r}")
said = why(lambda: new[0].site(cid, SITE_ID))             # (after the repairs) it refuses as `latest` does
print(f"3. latest: {why(lambda: new[0].latest(cid))!r} | site() from the same unsigned registry: {said!r}")

# ---- 4
w = world5(1)
a = w.pubs[0]
cid, _, mine, them, due = objected(w, holders=0)
Env.now += 3600
a.publish(w.wits)
x = w.wits[3]
old = {wid: s for wid, s in zip([y.wid for y in w.wits], [None] * 4)}
Env.now += 3600
a.publish(w.wits[:3])                                    # x is one behind
next_manifest(w, w.wits, centres=[(a.cid, a.operator + 7, l5.ACTIVE, a.key)], begin=False, resign=False)
before = (seq_of(x, cid), (cid, SITE_ID) in x.noticed)
snaps = [dict(a.snapshots[0], leaves=None)] + a.snapshots[1:]
try:
    x.begin(cid, w.seals[cid], snaps)
    said = "started"
except Reject as e:
    said = f"Reject: {e}"
except Exception as e:                                   # noqa: BLE001
    said = f"{type(e).__name__}: {e}"
print(f"4. begin with one snapshot's leaves None: {said} | last {before[0]} -> {seq_of(x, cid)}, count kept: {before[1]} -> {(cid, SITE_ID) in x.noticed}"
      f" | floor set: {cid in x.floor} | open: {cid in x.open}")
