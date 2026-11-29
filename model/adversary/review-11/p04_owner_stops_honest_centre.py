"""A dishonest site owner stops an honest centre. It registers a name, asks for its own key
to be replaced by a second key of its own, and a second before the date shows its Withdrawal
to two honest witnesses and not to the centre. The centre, which has seen no withdrawal, makes
the change at the date. Every witness is honest, the centre is honest. Returns the signatures
on each later snapshot, and what the centre can do with the Withdrawal once it is handed it."""
from common import *

w = world5(1)
a = w.pubs[0]
key = objected(w, holders=0)                    # announced, shown in snapshot 1, signed by all four; nobody has objected
cid, _, mine, them, due = key
assert len(a.snapshots[-1]["wsigs"]) == 4
other = mc.Site(l5.site_id_of(b"other.example"))   # an unrelated site at the same centre
a.register(*l5.record_of(other, b"other.example", 1), [], validator(other, b"other.example"))
Env.now = due - 3600
print("an hour before the date:", len(a.publish(w.wits)["wsigs"]), "signatures")
Env.now = due - 1
wd = l5.withdrawal_bytes(w.owner.identity, SITE_ID, them, due)
for x in w.wits[:2]:
    x.hear_withdrawal(cid, wd)                  # to two witnesses, and not to the centre
Env.now = due
out = []
for i in range(5):
    s = a.publish(w.wits)
    out.append(len(s["wsigs"]))
    if i == 0:
        print("the centre is handed the Withdrawal after the change:", why(lambda: a.withdraw(wd)))
        print("witness 0 on the change:", why(lambda: w.wits[0].countersign(*args(s), a.snapshots)))
    if i < 4:
        Env.now += 30 * DAY if i else 3600
print("signatures on the five snapshots from the date on, over 120 days:", out, "(quorum 3)")
r = reader_of(w)
print("a reader that needs witnesses, on the newest:", why(lambda: r.accept_snapshot(a.latest())))
print("the unrelated site's entry is in an unwitnessed registry:", ident(a.snapshots[-1], other.site_id) is not None)
# what gets it going again: a change of witnesses (and then the change the two objected to is witnessed, as in p01)
new, m2 = new_roster(w)
for x in new:
    x.begin(cid, w.seals[cid], a.snapshots)
Env.now += 3600
print("after a change of roster:", len(a.publish(new)["wsigs"]), "signatures; new witnesses holding the objection:", sum(key in x.withdrawn for x in new))
