"""An owner's objection, held by two honest witnesses of a 3-of-4 roster (n - q + 1), does not
stop the change after a hand-over if the head the new roster starts under already makes the
change. One witness seals that head (dishonest here; variant "honest": an honest witness that
had not heard the objection signs the change alone, and seals it). The new witness judges the
objections in the seals against the registry of the head (spent_objection), which shows no
announcement any more, and drops them. It then checks the step that makes the change with no
objection in hand.  again=True: the owner reads its entry at two new witnesses after the
hand-over and objects there once more (10.7's last sentence), before the centre shows them anything."""
from common import *

def run(spent, sealer, again=False):
    w = world5(1, rules=dict(spent_objection=spent))
    a = w.pubs[0]
    key = objected(w, holders=2)                      # w0 and w1 hold the owner's objection; the centre ignores it
    cid, _, mine, them, due = key
    w0, w1, w2, w3 = w.wits
    assert len(a.snapshots[-1]["wsigs"]) == 4         # the announcement, signed before anyone objected
    Env.now = due                                     # the centre makes the change at its date
    change = a.publish()
    refused = [why(lambda x=x: x.countersign(*args(change), a.snapshots)) for x in (w0, w1)]
    assert refused == ["the owner withdrew this announcement"] * 2
    if sealer == "honest":
        w2.countersign(*args(change), a.snapshots)    # honest, never heard the objection: signs alone
        change["wsigs"] = [w2.last[cid]["wsig"]]
    assert len(change["wsigs"]) < 3                   # not witnessed under the old roster
    new, m2 = new_roster(w)
    seals = list(w.seals[cid])
    if sealer == "dishonest":
        base = head_of(a.snapshots[-2])
        since = w0.noticed[(cid, SITE_ID)][1]
        lie = seal_of(w3, m2[0], cid, head_of(change), checked=base, notices=[(SITE_ID, them, due, since)])
        seals = [lie] + [s for s in seals if s[0] != w3.wid]
    carried = sum(len(l5.parse_seal_more(s[4])["withdrawals"]) for s in seals)
    for x in new:
        x.begin(cid, seals, a.snapshots)
    held = sum(key in x.withdrawn for x in new)
    base, floor = [x.last[cid]["seq"] for x in new], [x._head(cid)[0] for x in new]
    if again:
        for x in new[:2]:
            x.hear_withdrawal(cid, l5.withdrawal_bytes(w.owner.identity, SITE_ID, them, due))
    Env.now += 3600
    nxt = a.publish(new)
    r = l5.Reader(m2[0]); r.accept_policy(*w.policy)
    took = why(lambda: r.accept_snapshot(envelope(nxt)))
    print(f"spent_objection={spent!s:5} sealer={sealer:9} owner objects again={again!s:5} | objections in the seals: {carried} | "
          f"new witnesses that took it: {held} | they compare from snapshot {base}, go on from {floor} | "
          f"snapshot 3 (after the change in 2): {len(nxt['wsigs'])} signatures, reader: {'WITNESSED, accepted' if took is None else took}, "
          f"shows {'the NEW key' if ident(nxt)[0] == them.hex()[:8] else 'the old key'}")

for spent in (False, True):
    for sealer in ("dishonest", "honest"):
        run(spent, sealer)
run(True, "dishonest", again=True)
print("all other switches:", {k: v for k, v in l5.AGREED5.items() if not v} or "on")
