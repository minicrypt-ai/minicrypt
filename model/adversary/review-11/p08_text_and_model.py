"""Places where the text and the model part, or the text says two things. Each block is one."""
from common import *

print("(a) 10.7: 'A witness that holds an objection signs no snapshot of that centre that still shows the announcement'.")
print("    10.5 Signing again: 'Rules 1 to 4 apply to it, and rules 5 to 13 do not.'")
w = world5(1)
key = objected(w, holders=2)
a = w.pubs[0]
cid = key[0]
new, m2 = new_roster(w)
for x in new:
    x.begin(cid, w.seals[cid], a.snapshots)
s = a.snapshots[-1]
sigs = [why(lambda x=x: x.countersign(*args(s))) for x in new]
print("    new witnesses holding the objection:", sum(key in x.withdrawn for x in new), "| asked again for the snapshot that shows the announcement:",
      ["signs" if r is None else r for r in sigs])
Env.now += 3600
print("    the next snapshot, showing the same announcement:", len(a.publish(new)["wsigs"]), "signatures")

print("(b) 10.6 step 2: the head is 'the newest of the sealed heads and its own for which ... the centre signed it ... failing that, d of the seals name it'.")
w = world5(1)
new_site(w, associate=False)
a = w.pubs[0]
cid = a.cid
publish(w)
Env.now += 3600
two = a.publish(w.wits[:1])                                # one honest witness signs snapshot 2 alone
m2 = next_manifest(w, begin=False, resign=False)           # the same roster
x = w.wits[0]
stripped = [a.snapshots[0], dict(two, sig=None)]
said = why(lambda: x.begin(cid, w.seals[cid], stripped))
print("    own head with no centre signature shown and one seal that names it:", "started, goes on from %d" % x._head(cid)[0] if said is None else said)
y = w.wits[1]
said = why(lambda: y.begin(cid, w.seals[cid], stripped))
print("    another witness, same message:", "started, goes on from %d" % y._head(cid)[0] if said is None else said)

print("(c) 10.7: 'the owner reads its entry at each witness, however old the snapshot served there'. 10.5: what a witness behind the head serves.")
w = world5(1)
site = new_site(w, associate=False)
a = w.pubs[0]
cid = a.cid
one = publish(w)[0]
announce(w, a)
Env.now += 3600
a.publish(w.wits[3:])                                      # one witness of the old roster is shown one more
new, m2 = new_roster(w)
x = new[0]
x.begin(cid, w.seals[cid], a.snapshots)
served = x.latest(cid)
print("    compares from", x.last[cid]["seq"], "goes on from", x._head(cid)[0], "| serves: centre's signature:", served["sig"] is not None,
      "| witness signatures:", len(served["wsigs"]))
print("    asked to sign what it serves:", why(lambda: x.countersign(*args(one))))
r = l5.Reader(m2[0]); r.accept_policy(*w.policy)
try:
    print("    a reader of 10.3 given what it serves:", why(lambda: r.accept_snapshot(served, need_witnesses=False)))
except Exception as e:                                     # noqa: BLE001
    print("    a reader of 10.3 given what it serves:", type(e).__name__, e)

print("(d) 10.6: 'After a roster starts, the centre has its newest snapshot signed again under the new manifest.'")
Env.now += 1800
for y in new[1:]:
    y.begin(cid, w.seals[cid], a.snapshots)
newest = a.snapshots[-1]
print("    the newest, asked of the four new witnesses:", [why(lambda y=y: y.countersign(*args(newest), a.snapshots)) for y in new])
print("    the one they hold:", [why(lambda y=y: y.countersign(*args(one), a.snapshots)) for y in new])

print("(e) 6.10: 'A component that comes back in answer to a request was asked for at that request's time.' Model: with no request named, the newest.")
def overtaken(named):
    w = world5(1)
    site = new_site(w, associate=False)
    publish(w)
    c = w.centres[0]
    hour = (Env.now // 3600 + 3) * 3600
    Env.now = hour + 3289
    first = site.component_request(c.cid)
    reply = c.handle_site_component_request(first, kex=1)
    thief, end = copy.deepcopy(c), Env.now + 1
    Env.now = hour + 3600 + 5
    site.component_request(c.cid)
    Env.now = hour + 2 * 3600 + 10
    try:
        req = site.component_begin(c.cid, reply[:16], reply[16:], path=1, hop=3, kex=1, **(dict(request=first) if named else {}))
    except Reject as e:
        return str(e)
    resp = T.thief_answers(thief, req)
    Env.now += 10
    table = w.gov.issue_policy(intervals=[(c.cid, hour - 7200, end)])
    l5.apply_policy(site, site.l5.accept_policy(*table))
    site.component_finish(c.cid, resp)
    Env.now = max(Env.now, struct.unpack(">I", resp[82:86])[0] * 3600 + 60)
    ar = T.scored(site, T.forged(thief, site, version=2)[1])
    return None if ar is None else mc.record_level(ar, site.trusted_bits, site.compromised, site.operators)
print("    asked_request on, request named:", overtaken(True), "| asked_request on, no request named (the default of component_begin):", overtaken(False))
