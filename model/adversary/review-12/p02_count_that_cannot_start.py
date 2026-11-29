"""L1. A witness that first meets an announcement after its date can never start its count:
`_sign_for` refuses the snapshot, and the refusal rolls back the `noticed` entry that `_count`
had just made. The honest centre shows the announcement until a quorum signs past the date
(`Publisher._called`), so it shows it for ever.

A. every witness honest. W2 and W3 are unreachable from just before the announcement until just
   after its date (a week). When they are back, all four are honest and reachable.
B. W3 is the one dishonest witness and signs nothing from the announcement on. W2 is honest and
   away for the same week. From W2's return three honest witnesses are reachable: a quorum.
C. as B, but the dishonest W3 signs everything up to and including the last call, so the centre
   makes the change. W2 then cannot pass the change, and cannot catch up to anything later: two
   signatures. Here there IS a way out, if somebody thinks of it: W2 catches up to the call itself
   (three signatures), which starts a count, and passes the change a week later. Printed last.
"""
from common import *

def run(case):
    w = world5(1, heedless=False)
    a = w.pubs[0]
    site = new_site(w, associate=False)
    w0, w1, w2, w3 = w.wits
    cid = a.cid
    publish(w)                                           # all four sign snapshot 1
    _, them = announce(w, a)
    here = {"A": [w0, w1], "B": [w0, w1], "C": [w0, w1, w3]}[case]
    Env.now += 3600
    a.hear(w.wits); first = a.publish(here)
    due = a.sites[SITE_ID]["pending"]["start"]
    during = [len(first["wsigs"])]
    while Env.now + DAY < due:
        Env.now += DAY
        a.hear(w.wits); during.append(len(a.publish(here)["wsigs"]))
    Env.now = due + 3600
    a.hear(w.wits); call = a.publish(here)               # past the date
    during.append(len(call["wsigs"]))
    back = {"A": [w0, w1, w2, w3], "B": [w0, w1, w2], "C": [w0, w1, w2]}[case]   # the honest and reachable, from now on
    out, said, took = [], None, []
    for i in range(8):
        Env.now += 3600 if i < 4 else 30 * DAY
        a.hear(w.wits)
        kept = [x if l5.parse_snapshot(x["bytes"])["seq"] >= 1 else x for x in a.snapshots]   # every leaf kept: the kindest case
        s = a.publish(back)
        out.append(len(s["wsigs"]))
        said = why(lambda: w2.countersign(*args(s), kept))
        took.append(accepted(w, s) is None)
    print(f"case {case}: signatures while two were away: {during} | from their return, over 120 days (quorum 3, honest and reachable: {len(back)}): {out}"
          f"\n    newest shows: identity {'theirs' if shows(s)[0] == them else 'the owner`s'}, announcement {'still shown' if shows(s)[1] == them else 'none'}, {(Env.now - due) // DAY} days past its date"
          f"\n    W2 on the newest: {said!r} | W2 holds a count: {(cid, SITE_ID) in w2.noticed} | W2 catch_up: {why(lambda: w2.catch_up(cid, s, a.snapshots))!r}"
          f"\n    a reader that needs witnesses took: {took}")

    if case == "C":
        Env.now = l5.parse_snapshot(a.snapshots[-1]["bytes"])["time"]
        old = why(lambda: w2.catch_up(cid, call, a.snapshots))
        Env.now += 3600
        a.hear(w.wits); s6 = a.publish(back)
        Env.now += WAIT
        a.hear(w.wits); s7 = a.publish(back)
        print(f"    C only: W2 catches up to the call (3 signatures): {old!r} | an hour on: {len(s6['wsigs'])} signatures | seven days on: {len(s7['wsigs'])}")

for case in "ABC":
    run(case)
