"""raced_start, with one more manifest. Two new witnesses are reached first by the dishonest
old witness and start from a registry older than a lawful change. Before the centre's own
WitnessStart reaches them, the next manifest is issued (same roster). Under it each of the
two "holds a last snapshot ... one it took on an earlier roster's word" (10.6) and keeps it.
Model: the FIRST start under the new manifest leaves it there; an identical SECOND start
moves it (the `again and vouched` branch). Text ("takes a later WitnessStart as it took the
first"): it stays for good."""
from common import *

w = world5(1)
new_site(w, associate=False)
a, ws = w.pubs[0], w.wits
cid = a.cid
s1 = publish(w)[0]
announce(w, a)
Env.now += 3600
a.publish([ws[0], ws[1], ws[3]])
Env.now = a.sites[SITE_ID]["pending"]["start"]
s3 = a.publish([ws[0], ws[1], ws[3]])                    # the lawful change, witnessed by three
assert len(s3["wsigs"]) == 3
new, m2 = new_roster(w)
by = {x[0]: x for x in w.seals[cid]}
lie = seal_of(ws[3], m2[0], cid, head_of(s3), checked=head_of(s1))
cut = [a.snapshots[0]] + [dict(x, wsigs=[]) for x in a.snapshots[1:]]
for x in new[:2]:
    x.begin(cid, [by[ws[0].wid], by[ws[2].wid], lie], cut)   # the race
for x in new[2:]:
    x.begin(cid, w.seals[cid], a.snapshots)                  # the centre reaches the other two
print("under manifest 2 they compare from:", [x.last[cid]["seq"] for x in new], "vouched:", [bool(x.last[cid].get("vouched")) for x in new])
Env.now += 3600
print("signatures on snapshot 4 under manifest 2:", len(a.publish(new)["wsigs"]))
m3 = next_manifest(w, new, begin=False, resign=False)        # the same four witnesses, manifest 3
seals3 = w.seals[cid]
print("their seals name as checked:", sorted(l5.parse_seal_more(s[4])["checked"][0] for s in seals3))
for x in new:
    x.begin(cid, seals3, a.snapshots)
print("after ONE start under manifest 3 they compare from:", [x.last[cid]["seq"] for x in new])
Env.now += 3600
print("signatures on snapshot 5:", len(a.publish(new)["wsigs"]))
Env.now += 100 * DAY
print("signatures on snapshot 6, a hundred days on:", len(a.publish(new)["wsigs"]))
for x in new:
    x.begin(cid, seals3, a.snapshots)                        # the same message again
print("after the SAME start a second time they compare from:", [x.last[cid]["seq"] for x in new])
Env.now += 3600
print("signatures on snapshot 7:", len(a.publish(new)["wsigs"]))
