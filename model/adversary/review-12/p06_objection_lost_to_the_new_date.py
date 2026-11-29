"""S1 (the part "if n - q + 1 honest witnesses hold the owner's objection..."), in an all-honest
run. The letter of the claim holds: each objector signs a registry that shows neither the
announcement it objected to nor the key in place. But the registry shows the same key under a new
date, put there by the honest centre itself (`Publisher.learn` re-dates when the witnesses change),
and `Publisher.hear` cannot take the objection the witnesses hold: it names the old date, and the
centre's `start` is None or the new date. Signing spends it (`_sign_for`).

Everybody honest. The owner objects at W0 and W1 (n - q + 1 = 2), which stay in the next roster.
Nobody objects a second time. order: whether the centre asks the witnesses before it takes the
manifest ("hear first") or after ("learn first", as test_l5.next_manifest does it).
"""
from common import *

def run(order):
    w = world5(1, heedless=False)
    a = w.pubs[0]
    cid, _, mine, them, due = objected(w, holders=0)
    w0, w1, w2, w3 = w.wits
    wd = l5.withdrawal_bytes(w.owner.identity, SITE_ID, them, due)
    Env.now += 3 * DAY
    a.hear(w.wits); a.publish(w.wits)
    for x in (w0, w1):
        x.hear_withdrawal(cid, wd)                       # the owner goes to two witnesses, not to the centre
    holding = sum(x.objection(cid, SITE_ID) is not None for x in w.wits)
    if order == "hear first":
        a.hear(w.wits)
    after = [w0, w1, w2, witness(104)]
    Env.now += 10
    m = w.gov.issue_manifest(roster(after), [(a.cid, a.operator, l5.ACTIVE, a.key)], 3)
    seals = [x.take_manifest(*m)[cid] for x in w.wits]
    after[3].start(m[0], parent=w.manifest[0])
    w.manifest, w.wits, w.policy = m, after, w.gov.issue_policy()
    a.learn(m, w.policy)
    for x in after:
        x.begin(cid, seals, a.snapshots)
    out, kinds = [], []
    for at in (3600, 3600, WAIT, 3600, 3600):
        Env.now += at
        a.hear(after)
        s = a.publish(after)
        out.append(len(s["wsigs"]))
        kinds.append("change" if shows(s)[0] == them else "announced" if shows(s)[1] == them else "nothing")
    new_date = a.snapshots[-5 if order == "learn first" else -5]
    print(f"{order:11} | witnesses holding the owner's objection before the manifest: {holding}"
          f" | still holding after their first signature under it: {sum(x.objection(cid, SITE_ID) is not None for x in after)}"
          f"\n    snapshots: {list(zip(kinds, out))}"
          f"\n    a reader that needs witnesses, on the newest: {accepted(w, s) or 'accepted'}, identity {'THEIRS' if shows(s)[0] == them else 'the owner`s'}")

run("hear first")
run("learn first")
