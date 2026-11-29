"""All four witnesses hold the owner's objection to an announcement (key K, date D a month
off). The centre ignores the owner. It makes three snapshots and shows the witnesses only the
third, with the two before it as steps they missed: in the first the announcement is gone, in
the second it is back with the same key and the same date, the third is the same registry.
Every registry any witness ever served shows (K, D). The objection is spent on the step that
was never served, and nothing tells the owner. At D the centre makes the change.
`reobject`: the owner sends the same Withdrawal again after every snapshot it reads at a witness."""
from common import *

def run(spent, reobject=False):
    w = world5(1, rules=dict(spent_objection=spent))
    a = w.pubs[0]
    site = new_site(w, associate=False)
    publish(w)
    _, them = announce(w, a)
    due = a.sites[SITE_ID]["pending"]["start"] = Env.now + 3600 + 30 * DAY
    assert len(publish(w)[0]["wsigs"]) == 4
    wd = l5.withdrawal_bytes(site.identity, SITE_ID, them, due)
    for x in w.wits:
        x.hear_withdrawal(a.cid, wd)
    key = (a.cid, SITE_ID, l5.identity_hash(site.identity), them, due)
    held = copy.deepcopy(a.sites[SITE_ID]["pending"])
    served = [[ident(dict(leaves=x.last[a.cid]["leaves"]))[1:] for x in w.wits]]
    assert publish(w)[0]["wsigs"] == []                    # still shown: nobody signs
    a.sites[SITE_ID]["pending"] = None
    Env.now += 3600
    a.publish()                                            # gone, shown to no witness
    a.sites[SITE_ID]["pending"] = held
    Env.now += 3600
    a.publish()                                            # back: the same key, the same date
    Env.now += 3600
    third = a.publish(w.wits)
    served.append([ident(dict(leaves=x.last[a.cid]["leaves"]))[1:] for x in w.wits])
    same = all(v == (them.hex()[:8], due) for row in served for v in row)
    holding = sum(key in x.withdrawn for x in w.wits)
    if reobject:
        for x in w.wits[:2]:
            x.hear_withdrawal(a.cid, wd)
    Env.now = due
    change = a.publish(w.wits)
    r = reader_of(w)
    took = why(lambda: r.accept_snapshot(envelope(change)))
    print(f"spent_objection={spent!s:5} owner objects again={reobject!s:5} | every registry a witness served shows (K, D): {same} | "
          f"signatures on the third snapshot: {len(third['wsigs'])} | witnesses still holding the objection: {holding} | "
          f"the change at D: {len(change['wsigs'])} signatures, reader: {'WITNESSED, accepted' if took is None else took}")

run(False)
run(True)
run(True, reobject=True)
