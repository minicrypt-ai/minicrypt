"""stale_catch_up, through a second start. A replacement is announced (key K, a date a little
over a week off) and all four witnesses sign. The roster changes: three of the old roster seal
(one dishonest), and the new witnesses are started from that registry. They count K from then.
The fourth old witness, honest, has not been reached by the new manifest and goes on signing
under the old one. The centre withdraws the announcement, then makes it again with the same
key and the same date in a snapshot it shows nobody, and shows that to the lagging old
witness a minute before the date. That witness then takes the manifest and seals. The new
witnesses, which have signed nothing, are started again: two of the old roster (the honest
one, the dishonest one) vouch for the newest registry. Their count of (K, date) is kept from
the first start. At the date the centre makes the change.
Returns how many of the new roster sign the change, and what a reader makes of it."""
from common import *

def run(start_again, liar_notice=False):
    w = world5(1, rules=dict(start_again=start_again))
    new_site(w, associate=False)
    a = w.pubs[0]
    cid = a.cid
    late, w1, away, liar = w.wits
    publish(w)
    _, them = announce(w, a)
    due = a.sites[SITE_ID]["pending"]["start"] = Env.now + 3600 + WAIT + 2 * 3600
    two = publish(w)[0]                                    # snapshot 2: announced. All four sign.
    assert len(two["wsigs"]) == 4
    held = copy.deepcopy(a.sites[SITE_ID]["pending"])
    m1, pol1 = w.manifest, w.policy
    new, m2 = new_roster(w, hear=[w1, away, liar])         # `late` does not hear of the manifest
    a.learn(m1, pol1)                                      # the centre goes on naming the first manifest, as it may
    first = list(w.seals[cid])
    for x in new:
        x.begin(cid, first, a.snapshots)                   # first start: from snapshot 2
    t_first = Env.now
    assert all(x.last[cid]["seq"] == 2 and x._head(cid)[0] == 2 for x in new)
    counted_from = new[0].noticed[(cid, SITE_ID)][1]
    a.sites[SITE_ID]["pending"] = None                     # the owner's withdrawal is honoured
    Env.now += 3600
    assert len(a.publish([late])["wsigs"]) == 1            # snapshot 3: withdrawn
    Env.now = due - WAIT
    a.sites[SITE_ID]["pending"] = held                     # the same key, the same date
    a.publish()                                            # snapshot 4: announced again, dated now, shown to nobody
    Env.now = due - 60
    five = a.publish([late])                               # snapshot 5: a minute before the date
    assert len(five["wsigs"]) == 1 and late.noticed[(cid, SITE_ID)][1] == Env.now
    five["wsigs"].append(liar._signed(five["bytes"]))      # the dishonest witness signs it under the old manifest too
    Env.now += 10
    seal_late = late.take_manifest(*m2)[cid]
    lie = seal_of(liar, m2[0], cid, head_of(five), checked=head_of(five),
                  notices=[(SITE_ID, them, due, 0)] if liar_notice else [])
    second = [seal_late, lie] + [s for s in first if s[0] == w1.wid]
    for x in new:
        x.begin(cid, second, a.snapshots)                  # second start
    at = [x.last[cid]["seq"] for x in new]
    counts = [x.noticed[(cid, SITE_ID)][1] for x in new]
    Env.now = due
    a.learn(m2, w.policy)
    theft = a.publish(new)                                 # snapshot 6: the change
    r = l5.Reader(m2[0]); r.accept_policy(*w.policy)
    took = why(lambda: r.accept_snapshot(envelope(theft)))
    print(f"start_again={start_again!s:5} liar sends a notice={liar_notice!s:5} | new witnesses compare from {at} | "
          f"they count the announcement from {[c - due for c in counts]} s before the date "
          f"(first start was {t_first - due} s, the second announcement was first shown to any witness at -60 s) | "
          f"the change: {len(theft['wsigs'])} signatures, reader: {'WITNESSED, accepted' if took is None else took}, "
          f"shows {'the NEW key' if ident(theft)[0] == them.hex()[:8] else 'the old key'}")

run(False)
run(True)
run(True, liar_notice=True)


def run_b(start_again):
    """The same without a manifest that is a week late: the roster changes fifty seconds before
    the date. Two honest old witnesses were shown nothing after the first announcement, and
    their seals carry their count of it. The first start takes that count over; the second
    start lifts the witness over the gap in which the announcement was withdrawn and made again."""
    w = world5(1, rules=dict(start_again=start_again))
    new_site(w, associate=False)
    a = w.pubs[0]
    cid = a.cid
    late, w1, away, liar = w.wits
    publish(w)
    _, them = announce(w, a)
    due = a.sites[SITE_ID]["pending"]["start"] = Env.now + 3600 + WAIT + 2 * 3600
    two = publish(w)[0]
    since = Env.now
    held = copy.deepcopy(a.sites[SITE_ID]["pending"])
    a.sites[SITE_ID]["pending"] = None
    Env.now += 3600
    assert len(a.publish([late, liar])["wsigs"]) == 2      # withdrawn: shown to two
    Env.now = due - WAIT
    a.sites[SITE_ID]["pending"] = held
    a.publish()                                            # announced again, shown to nobody
    Env.now = due - 60
    five = a.publish([late, liar])
    assert late.noticed[(cid, SITE_ID)][1] == Env.now
    Env.now += 5
    new, m2 = new_roster(w)                                # every old witness seals, 45 seconds before the date
    by = {x[0]: x for x in w.seals[cid]}
    lie1 = seal_of(liar, m2[0], cid, head_of(two), checked=head_of(two), notices=[(SITE_ID, them, due, since)])
    lie2 = seal_of(liar, m2[0], cid, head_of(five), checked=head_of(five))
    for x in new:
        x.begin(cid, [by[w1.wid], by[away.wid], lie1], a.snapshots[:2])
    first = [(x.last[cid]["seq"], x.noticed[(cid, SITE_ID)][1] - due) for x in new]
    for x in new:
        x.begin(cid, [by[late.wid], lie2, by[w1.wid]], a.snapshots)
    second = [(x.last[cid]["seq"], x.noticed[(cid, SITE_ID)][1] - due) for x in new]
    Env.now = due
    theft = a.publish(new)
    r = l5.Reader(m2[0]); r.accept_policy(*w.policy)
    took = why(lambda: r.accept_snapshot(envelope(theft)))
    print(f"B start_again={start_again!s:5} | after the first start (snapshot, count from): {first[0]} | after the second: {second[0]} | "
          f"the change: {len(theft['wsigs'])} signatures, reader: {'WITNESSED, accepted' if took is None else took}")

run_b(False)
run_b(True)
