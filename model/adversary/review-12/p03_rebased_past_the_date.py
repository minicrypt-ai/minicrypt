"""L1. A witness of both rosters that is one snapshot behind when a manifest changes is re-based
(`_go_on`), and what it was counting is cleared. If the snapshot it is re-based on is past an
announcement's date, its count can never start again (p02), and the call is not inherited unless
a quorum SIGNED a snapshot past the date: a seal is enough to move the base, and not to carry
the call.

The manifest names the same four witnesses (governance adds a centre, changes a centre's key, or
rotates its own keys), so the honest centre does not announce again (`Publisher.learn` re-dates
only when the witnesses change). W3 is the one dishonest witness: it signs no call, and seals
the newest snapshot as checked. All three honest witnesses had counted the full week.

"before": the manifest arrives a day before the date instead. W2's count starts again at its first
signature under the new manifest, and the centre is short of a quorum from the date until then + 7 days.
"""
from common import *

def run(when):
    w = world5(1, heedless=False)
    a = w.pubs[0]
    cid, _, mine, them, due = objected(w, holders=0)
    w0, w1, w2, w3 = w.wits
    Env.now = due - DAY - 3600 if when == "before" else due
    a.hear(w.wits); assert len(a.publish(w.wits)["wsigs"]) == 4          # all four have counted since the first snapshot
    Env.now += 3600
    a.hear(w.wits); c = a.publish([w0, w1])                              # W2 is slow this hour; W3 signs nothing
    assert shows(c)[:2] == (mine, them)
    counted = {x.wid: (Env.now - x.noticed[(cid, SITE_ID)][1]) // DAY for x in (w0, w1, w2)}
    # the next manifest: the same witnesses, another centre added
    Env.now += 60
    other = mc.Centre(9); pub9 = l5.Publisher(other, operator=9)
    m2 = w.gov.issue_manifest(roster(w.wits), [(a.cid, a.operator, l5.ACTIVE, a.key), (pub9.cid, 9, l5.ACTIVE, pub9.key)], 3)
    seals = [x.take_manifest(*m2)[cid] for x in (w0, w1, w2)]
    w3.take_manifest(*m2)
    seals.append(seal_of(w3, m2[0], cid, head_of(c), checked=head_of(c)))   # it stands behind the newest, and signed none of it
    w.manifest, w.policy = m2, w.gov.issue_policy()
    was = a.sites[SITE_ID]["pending"]["start"]
    a.learn(m2, w.policy)
    assert a.sites[SITE_ID]["pending"]["start"] == was == due            # the same witnesses: not announced again
    for x in (w0, w1, w2):
        x.begin(cid, seals, a.snapshots)
    state = {x.wid: (seq_of(x, cid), (cid, SITE_ID) in x.noticed, len(x.settled)) for x in (w0, w1, w2)}
    a.countersigned(a.snapshots[-1], [w0, w1, w2])
    out, took, said = [], [], None
    days = [0]
    for i in range(10):
        Env.now += DAY if i < 9 else 100 * DAY
        a.hear(w.wits)
        s = a.publish([w0, w1, w2])
        out.append(len(s["wsigs"])); took.append(accepted(w, s) is None)
        said = why(lambda: w2.countersign(*args(s), a.snapshots))
    print(f"manifest {when} the date | days counted by W0, W1, W2 when it came: {counted}"
          f"\n    after begin (compares from, holds a count, settled): {state}"
          f"\n    signatures, a snapshot a day for 9 days and one 100 days on (quorum 3; honest and reachable: 3): {out}"
          f"\n    newest: identity {'theirs' if shows(s)[0] == them else 'the owner`s'}, announcement {'still shown' if shows(s)[1] == them else 'none'} | W2: {said!r}"
          f"\n    a reader that needs witnesses took: {took}")

run("after")
run("before")
