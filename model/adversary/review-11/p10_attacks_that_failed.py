"""Attacks that did not work, each run with every rule on."""
from common import *

def setup():
    """Snapshot 2 is witnessed by w0, w1 and the dishonest w3. w2 lags at 1. The centre is dishonest."""
    w = world5(1)
    new_site(w, associate=False)
    a = w.pubs[0]
    publish(w)
    Env.now += 3600
    two = a.publish([w.wits[0], w.wits[1], w.wits[3]])
    assert len(two["wsigs"]) == 3
    old = list(w.wits)
    new, m2 = new_roster(w)
    return w, a, two, old, new, m2, {x[0]: x for x in w.seals[a.cid]}

# 1. a second history across the hand-over: the dishonest witness seals a twin of the witnessed snapshot
w, a, two, old, new, m2, by = setup()
twin = sibling(a, two)
one = head_of(a.snapshots[0])
lie = seal_of(old[3], m2[0], a.cid, head_of(twin), checked=one)
for shown in ([by[old[2].wid], lie, by[old[0].wid]], [by[old[2].wid], lie, by[old[0].wid], by[old[1].wid]]):
    print("1. twin of a witnessed snapshot sealed by one witness,", len(shown), "seals shown:",
          why(lambda: new[0].begin(a.cid, shown, a.snapshots + [twin])), "| twin withheld:",
          why(lambda: new[1].begin(a.cid, shown, a.snapshots)) or "starts, goes on from %d %s" % (new[1]._head(a.cid)[0], new[1]._head(a.cid) == head_of(two)))

# 2. lower the head below a witnessed snapshot: strip the centre's signature from it, and have the liar seal the first
w, a, two, old, new, m2, by = setup()
lie = seal_of(old[3], m2[0], a.cid, one := head_of(a.snapshots[0]), checked=one)
stripped = [a.snapshots[0], dict(two, sig=None)]
print("2. centre's signature cut off the witnessed head, seals of one signer, the lagging witness and the liar:",
      why(lambda: new[0].begin(a.cid, [by[old[0].wid], by[old[2].wid], lie], stripped)),
      "| its body withheld too:", why(lambda: new[0].begin(a.cid, [by[old[0].wid], by[old[2].wid], lie], stripped[:1])))

# 3. a second start that moves a witness onto a twin of the head it first started under
w, a, two, old, new, m2, by = setup()
x = new[0]
x.begin(a.cid, w.seals[a.cid], a.snapshots)
twin = sibling(a, two)
lie = seal_of(old[3], m2[0], a.cid, head_of(twin), checked=head_of(a.snapshots[0]))
lie2 = seal_of(old[3], m2[0], a.cid, (3, H(b"x")), checked=head_of(a.snapshots[0]))
print("3. started at the witnessed head, then started again with a seal on its twin:",
      why(lambda: x.begin(a.cid, [lie, by[old[2].wid], by[old[0].wid]], a.snapshots + [twin])), "| still goes on from the witnessed head:", x._head(a.cid) == head_of(two))
Env.now += 3600
tw3 = l5.snapshot_bytes(a.cid, 3, Env.now, H(twin["bytes"]), *[l5.parse_snapshot(twin["bytes"])[k] for k in ("root", "n", "manifest_version", "manifest_hash", "policy_version", "policy_hash")])
print("   asked to sign a child of the twin:", why(lambda: x.countersign(tw3, l5.sign(a.key, "MC1 snapshot", tw3), twin["leaves"], a.snapshots + [twin])))

# 4. the owner's objection is held by two; whoever asked asks again (a second request replaces the announcement)
w = world5(1)
key = objected(w, holders=2)
a = w.pubs[0]
them2, ih2 = announce(w, a)                               # second request: a new key, and a new date at the next snapshot
s = publish(w)[0]
due2 = a.sites[SITE_ID]["pending"]["start"]
print("4. second request while two hold an objection to the first: signatures", len(s["wsigs"]), "| objections still held:",
      sum(key in x.withdrawn for x in w.wits), "| new date is", (due2 - key[4]) // 3600, "h after the first")
Env.now = key[4]
a.sites[SITE_ID]["pending"]["start"] = key[4]             # the centre tries the change at the first date
print("   the change at the first announcement's date:", len(a.publish(w.wits)["wsigs"]), "signatures")

# 5. hand-over where the head (sealed by one) replaces the objected announcement by the same key a second later
w = world5(1)
key = objected(w, holders=2)
a = w.pubs[0]
cid, _, mine, them, due = key
a.sites[SITE_ID]["pending"]["start"] = due + 3600 + 1     # the same key, another date: a new announcement
Env.now += 3600
moved = a.publish()
new, m2 = new_roster(w)
lie = seal_of(w.old[3], m2[0], cid, head_of(moved), checked=head_of(a.snapshots[-2]),
              notices=[(SITE_ID, them, due + 3601, 0)])
for x in new:
    x.begin(cid, [lie] + [s for s in w.seals[cid] if s[0] != w.old[3].wid], a.snapshots)
Env.now = due + 3601
print("5. head sealed by one shows the announcement with a moved date; objections taken:", sum(len(x.withdrawn) for x in new),
      "| the change at the moved date:", len(a.publish(new)["wsigs"]), "signatures (the new witnesses count it from their start)")
