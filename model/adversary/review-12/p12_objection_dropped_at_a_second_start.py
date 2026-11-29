"""The "in particular" clause of S1, read to the letter: n - q + 1 honest witnesses of the current
roster hold the owner's objection, and the announced key is then witnessed under that roster
without any of them having signed, or taken on a quorum's signatures, a registry that shows
neither. What they take is the old roster's last call, at a second start.

The old roster (all honest but W3) signed the last call. The new roster is first started by W3
with the witness signatures cut off: it compares from the call, and is not settled. The owner
objects at two of the new witnesses, and they take it. Then the centre starts them with the
signatures. By the first sentence of S1 this is in order (a quorum of ONE roster signed a last
call, before the owner objected). Recorded because the clause as worded does not allow for it.
"""
from common import *

w = world5(1, heedless=False)
a = w.pubs[0]
cid, _, mine, them, due = objected(w, holders=0)
Env.now = due + 3600
call = a.publish(w.wits)
wd = l5.withdrawal_bytes(w.owner.identity, SITE_ID, them, due)
Env.now += 3600
change = a.publish()                                     # made on the call, shown to nobody yet
new, m2 = new_roster(w)
a.sites[SITE_ID]                                         # (nothing pending: the change is made)
cut = [dict(x, wsigs=[]) for x in a.snapshots]
for x in new:
    x.begin(cid, w.seals[cid], cut)
first = [(seq_of(x, cid), len(x.settled)) for x in new]
took = [why(lambda x=x: x.hear_withdrawal(cid, wd)) or "taken" for x in new[:2]]
refuse = sorted({str(why(lambda x=x: x.countersign(*args(change), a.snapshots))) for x in new})
for x in new:
    x.begin(cid, w.seals[cid], a.snapshots)
second = [(seq_of(x, cid), len(x.settled), x.objection(cid, SITE_ID) is not None) for x in new]
Env.now += 60
n = sum(why(lambda x=x: x.countersign(*args(change), a.snapshots)) is None for x in new)
change["wsigs"] = [x.last[cid]["wsig"] for x in new if "wsig" in x.last[cid]]
print(f"first start (compares from, settled): {first} | the owner's objection at two of them: {took} | on the change: {refuse}"
      f"\nsecond start (compares from, settled, objection held): {second}"
      f"\nthe change: {n} signatures | a reader that needs witnesses: {accepted(w, change) or 'accepted'}, identity {'theirs' if shows(change)[0] == them else 'the owner`s'}")
