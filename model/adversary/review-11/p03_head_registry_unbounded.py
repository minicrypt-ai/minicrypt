"""The bound of 32,767 announcements is applied to every registry a witness takes as its own,
and not to the registry of the head a roster starts under, against which objections from
seals are judged. A dishonest centre signs a head that shows 131,070 announcements for names
it owns; it is never shown to an honest old witness. One dishonest old witness seals it, with
65,535 objections each signed by the key its entry shows (the most a seal's u16 holds). A new
witness keeps them all. Started again with a second seal by the same witness (start_again:
it has signed nothing), it keeps 65,535 more. Then the next manifest comes: it cannot seal."""
from common import *
import time

def raw_snapshot(a, prev, leaves, when, m, p):
    hs = [l5.leaf_hash(*leaf) for leaf in leaves]
    mm, pp = l5.parse_manifest(m[0]), l5.parse_policy(p[0])
    body = l5.snapshot_bytes(a.cid, l5.parse_snapshot(prev["bytes"])["seq"] + 1, when, H(prev["bytes"]),
                             l5.tree_root(hs), len(leaves), mm["version"], H(m[0]), pp["version"], H(p[0]))
    return dict(bytes=body, sig=l5.sign(a.key, "MC1 snapshot", body), wsigs=[], leaves=leaves)

t0 = time.time()
N = 2 * 0xFFFF
w = world5(2)
site = new_site(w, associate=False)
a, b = w.pubs                                           # a is dishonest, b is honest
publish(w)
_, them = announce(w, a)
one = publish(w)                                        # a's snapshot 2 shows one announcement; all four sign both centres
assert all(len(s["wsigs"]) == 4 for s in one)
base = a.snapshots[-1]
due = a.sites[SITE_ID]["pending"]["start"]
# the head: the same registry, and N more names of the centre's own, each with an announcement
keys = [rand(32) for _ in range(N)]
entries = {(SITES, SITE_ID): [v for r, k, v in base["leaves"] if r == SITES][0]}
objections = []
Env.now += 3600
for i, key in enumerate(keys):
    sid = H(b"adv11" + key)[:16]
    pend, start = H(b"p" + key)[:32], Env.now + WAIT
    entries[(SITES, sid)] = l5.entry_bytes(l5.ACTIVE, 1, bytes(64), l5.identity_hash(key), Env.now, l5.HTTPS, 0, 0, bytes(16), pend, start)
    objections.append(l5.withdrawal_bytes(key, sid, pend, start))
head = raw_snapshot(a, base, l5.leaves_of(entries), Env.now, w.manifest, w.policy)
print(f"the head shows {sum(1 for r, k, v in head['leaves'] if r == SITES and l5.parse_entry(v)['pending'] != l5.Z32)} announcements; MAX_ANNOUNCED = {l5.MAX_ANNOUNCED}")
old = list(w.wits)
new, m2 = new_roster(w)
honest = [s for s in w.seals[a.cid] if s[0] != old[3].wid]
objections.sort()
lies = [seal_of(old[3], m2[0], a.cid, head_of(head), checked=head_of(base), withdrawals=objections[i:i + 0xFFFF]) for i in (0, 0xFFFF)]
x = new[0]
for n, lie in enumerate(lies, 1):
    x.begin(a.cid, [lie] + honest[:2], a.snapshots + [head])
    print(f"start {n}: compares from snapshot {x.last[a.cid]['seq']}, goes on from {x._head(a.cid)[0]}, holds {len(x.withdrawn)} objections "
          f"(the text's bound for a centre: 65,534; a seal's count is a u16)")
x.hear_withdrawal(a.cid, l5.withdrawal_bytes(site.identity, SITE_ID, them, due))
print(f"one more, to the announcement its own registry shows: {len(x.withdrawn)}")
print("the step to the head:", why(lambda: x.countersign(*args(head), a.snapshots + [head])))
for y in new[1:]:
    y.begin(a.cid, [lies[0]] + honest[:2], a.snapshots + [head])
    y.hear_withdrawal(a.cid, l5.withdrawal_bytes(site.identity, SITE_ID, them, due))
    y.begin(b.cid, w.seals[b.cid], b.snapshots)
x.begin(b.cid, w.seals[b.cid], b.snapshots)
Env.now += 3600
print("the honest centre's next snapshot under the new roster:", len(b.publish(new)["wsigs"]), "signatures")
# the next manifest
Env.now += 10
m3 = w.gov.issue_manifest(roster(new), [(p.cid, p.operator, l5.ACTIVE, p.key) for p in w.pubs], 3)
for y in new:
    try:
        seals = y.take_manifest(*m3)
        print(f"witness {y.wid} seals", sorted(c.hex() for c in seals))
    except Exception as e:                                # noqa: BLE001
        print(f"witness {y.wid} take_manifest raises {type(e).__name__}: {e} | holds manifest {y.reader.manifest['version']}, "
              f"open under it without any seal: {sorted(c.hex() for c in y.open)}, held {len([k for k in y.withdrawn if k[0] == a.cid])} objections")
print(f"({time.time() - t0:.0f} s)")
# what the model's witnesses then do for the honest centre under manifest 3, having sealed nothing and started nothing
pol3 = w.gov.issue_policy()
b.learn(m3, pol3)
Env.now += 3600
s = b.publish(new)
print("aside (how the model's take_manifest leaves a witness when it raises): the honest centre's next snapshot, naming manifest 3, gets",
      len(s["wsigs"]), "signatures from witnesses that never started it under manifest 3; seals for it:", 0)
