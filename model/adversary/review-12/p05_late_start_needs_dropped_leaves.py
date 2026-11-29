"""L1 against the rule "what a centre keeps" (test_what_a_centre_keeps: every snapshot and its
signatures; leaves for seven days, and from the newest witnessed snapshot onward).

Under bare_seal a witness starts from the newest snapshot a quorum of the roster BEFORE stands
behind, and needs its leaves (`_go_on` -> `_take_head`). That snapshot is fixed when the old
roster seals. Once the new roster has a witnessed snapshot of its own and a week has passed, the
centre has dropped those leaves. A witness of the new roster that starts later than that (it was
down when the manifest came: new, or of both rosters and behind) can never start this centre:
`begin` needs the leaves, and `catch_up` needs `begin`.

With one more witness silent (the one dishonest one), the centre is below a quorum for good,
with three honest witnesses reachable.
"""
from common import *

def kept(a, quorum=3):
    parse = lambda x: l5.parse_snapshot(x["bytes"])
    newest_witnessed = [x for x in a.snapshots if len({wid for wid, _ in x["wsigs"]}) >= quorum][-1]
    return [x if parse(x)["time"] >= Env.now - 7 * DAY or x is newest_witnessed else dict(x, leaves=[]) for x in a.snapshots]

def run(late_is):
    w = world5(1, heedless=False)
    new_site(w, associate=False)
    a = w.pubs[0]
    cid = a.cid
    publish(w)
    w0, w1, w2, w3 = w.wits
    Env.now += 3600
    a.publish([w0, w1, w2] if late_is == "of both rosters, one behind" else w.wits)   # snapshot 2: the newest a quorum signed
    if late_is == "new":
        after = [w0, w1, witness(104), witness(105)]
    else:
        after = [w0, w1, w3, witness(105)]
    late, bad = after[2], after[3]                       # `bad` signs nothing; `late` is down when the manifest comes
    next_manifest(w, after, hear=list(dict.fromkeys(w.wits + after)), begin=False, resign=False)
    seals = w.seals[cid]
    for x in after[:2] + [bad]:
        x.begin(cid, seals, kept(a))
    a.countersigned(a.snapshots[-1], after[:2] + [bad])  # the dishonest one signs for a while, so there is a quorum
    sigs = []
    for _ in range(9):
        Env.now += DAY
        sigs.append(len(a.publish(after[:2] + [bad])["wsigs"]))
    chain = kept(a)
    dropped = [x["leaves"] == [] for x in chain]
    said_begin = why(lambda: late.begin(cid, seals, chain))
    out = []
    for i in range(4):
        Env.now += 3600 if i < 3 else 60 * DAY
        s = a.publish(after[:3])                         # the dishonest one stops
        out.append(len(s["wsigs"]))
    chain = kept(a)
    print(f"the late witness is {late_is} | nine days under the new roster: {sigs}"
          f"\n    leaves dropped, by snapshot: {dropped[:4]}... | the late witness starts: {said_begin!r}"
          f"\n    it signs: {why(lambda: late.countersign(*args(s), chain))!r} | it catches up to the newest witnessed: "
          f"{why(lambda: late.catch_up(cid, [x for x in a.snapshots if len(x['wsigs']) >= 3][-1], chain))!r}"
          f"\n    signatures once the dishonest one stops (quorum 3; honest and reachable: 3), over 60 days: {out}"
          f"\n    given the leaves the rule lets the centre drop, it starts: {why(lambda: late.begin(cid, seals, a.snapshots))!r}")

run("new")
run("of both rosters, one behind")
