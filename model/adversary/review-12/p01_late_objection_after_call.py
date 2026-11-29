"""L1. An honest centre (heedless=False, hear before every publish), four witnesses, quorum 3.
W2 is the one dishonest witness (d - 1 = 1): it signs like the others up to and including the last
call, then signs nothing more. W3 is honest and misses exactly one snapshot: the call.
After the centre has asked the witnesses what they hold (hear), and before it publishes, the
owner objects at W3 (not settled: it did not sign the call). The centre makes the change on the
call. W3 refuses every registry that shows the announced key in place; W0 and W1 sign; nothing
reaches a quorum again.

variant "raced": W3 misses nothing. W2 hands W3 the call with three signatures on it
(catch_up) before the centre reaches W3. catch_up clears `settled` and starts W3's count again.
"""
from common import *

def run(variant, owner_objects):
    w = world5(1, heedless=False)
    a = w.pubs[0]
    cid, _, mine, them, due = objected(w, holders=0)
    w0, w1, w2, w3 = w.wits
    honest = [w0, w1, w3]
    wd = l5.withdrawal_bytes(w.owner.identity, SITE_ID, them, due)
    Env.now = due
    a.hear(w.wits); assert len(a.publish(w.wits)["wsigs"]) == 4          # dated at the date: all four, counts complete
    Env.now += 3600
    a.hear(w.wits)
    call = a.publish([w0, w1, w2])                                       # the last call: a quorum, W3 not reached yet
    assert len(call["wsigs"]) == 3 and shows(call)[:2] == (mine, them)
    said_call = "missed"
    if variant == "raced":
        w3.catch_up(cid, call, a.snapshots)                              # the dishonest witness gets there first
        said_call = why(lambda: w3.countersign(*args(call), a.snapshots))
    out, heard, took = [], "-", []
    for i in range(11):
        Env.now += 3600 if i < 2 else DAY if i < 10 else 110 * DAY
        a.hear(w.wits)                                                   # the centre asks: nobody holds an objection
        if i == 0 and owner_objects:
            heard = why(lambda: w3.hear_withdrawal(cid, wd)) or "taken"  # the owner, a moment later
        s = a.publish(honest)                                            # W2 signs nothing from here on
        out.append(len(s["wsigs"]))
        last = why(lambda: w3.countersign(*args(s), a.snapshots))
        took.append(accepted(w, s) is None)
    print(f"variant={variant:6} owner objects at W3 between hear and publish={owner_objects!s:5} | W3 on the call: {said_call} | objection: {heard}"
          f"\n    change made: {shows(s)[0] == them} | signatures after the call: two hourly, eight daily, one 110 days on (quorum 3; honest and reachable: 3): {out}"
          f"\n    W3 on the newest: {last!r} | W3 catch_up to it: {why(lambda: w3.catch_up(cid, s, a.snapshots))!r}"
          f" | centre asks W3 for its objection and takes it: {why(lambda: a.withdraw(w3.objection(cid, SITE_ID))) if w3.objection(cid, SITE_ID) else 'none held'!r}"
          f"\n    snapshots a reader that needs witnesses took: {sum(took)} of {len(took)}")

run("missed", True)
run("missed", False)
run("raced", False)
run("raced", True)
