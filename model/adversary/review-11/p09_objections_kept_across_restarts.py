"""An honest centre. One name's owner is dishonest and asks for a new replacement every hour,
so every snapshot shows another announcement (10.7: a second request takes the first's
place). One old witness lags at snapshot 2, one is dishonest. After the hand-over the
dishonest one starts a new witness again and again, each time naming the next snapshot as
checked (start_again: the witness has signed nothing), and the owner objects, at that
witness, to the announcement the registry it then holds shows. No seal carries an objection,
so `begin` never weighs what the witness holds, and behind the head nothing is spent.
Counts are per announcement shown in one registry: here 1, at most 32,767."""
from common import *

w = world5(1)
site = new_site(w, associate=False)
a = w.pubs[0]
cid = a.cid
cur0, cur1, lag, liar = w.wits
publish(w)
shown = {}
for i in range(7):                                         # snapshots 2 to 8, each with a new announcement
    _, them = announce(w, a)
    Env.now += 3600
    s = a.publish(w.wits if i == 0 else [cur0, cur1, liar])
    shown[l5.parse_snapshot(s["bytes"])["seq"]] = (them, a.sites[SITE_ID]["pending"]["start"])
new, m2 = new_roster(w)
by = {x[0]: x for x in w.seals[cid]}
head = head_of(a.snapshots[-1])
x = new[0]
cut = [dict(s, wsigs=[]) for s in a.snapshots]
for seq in range(2, 8):
    lie = seal_of(liar, m2[0], cid, head, checked=head_of(a.snapshots[seq - 1]))
    x.begin(cid, [by[lag.wid], lie, by[cur0.wid]], cut)
    assert x.last[cid]["seq"] == seq and x._head(cid) == head and cid not in x.signed
    x.hear_withdrawal(cid, l5.withdrawal_bytes(site.identity, SITE_ID, *shown[seq]))
    own = sum(e["pending"] != l5.Z32 for e in x.last[cid]["sites"].values())
    print(f"start {seq - 1}: compares from snapshot {seq}, goes on from {head[0]} | its registry shows {own} announcement, the head shows 1 | "
          f"objections held: {len(x.withdrawn)}")
more = l5.parse_seal_more(x._knows(cid))
print("its seal would carry", len(more["withdrawals"]), "objections; with 32,767 announcements in a registry, three starts hold",
      3 * l5.MAX_ANNOUNCED, "> 65,535, the most a seal's u16 counts")
Env.now += 3600
s = a.publish()
x.countersign(*args(s), a.snapshots)
print("once it signs:", len(x.withdrawn), "held")
