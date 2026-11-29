"""S1: "each honest one of those had shown that announcement for seven days by its own clock".

Every witness is honest. The centre is not. It announces a replacement; all four sign that
snapshot. Ten minutes later a new manifest is taken (the same four witnesses: here the centre's
operator number changes; or three of them and one new). `take_manifest` drops the signature each
witness serves (`from_the_floor`), `begin` leaves a witness that keeps its own last snapshot with
its count (`_go_on`: no re-base, `noticed` kept), and `latest` serves nothing a witness has not
signed under the manifest it holds (`bare_seal`). The centre shows the witnesses nothing for a
week, and goes quiet towards the owner. A week on it shows them the last call and the change.

Each honest witness counted seven days on its own clock, and served the announcement for ten
minutes of them.
"""
from common import *

def run(roster_change, centre_resigns=False):
    w = world5(1, heedless=False)                        # it waits for the call like an honest one: it needs no shortcut
    a = w.pubs[0]
    cid, _, mine, them, due = objected(w, holders=0)     # snapshot 1 shows the announcement; all four signed it
    old = list(w.wits)
    served = lambda x: why(lambda: x.latest(cid)) or "the announcement" if why(lambda: x.latest(cid)) or shows(dict(leaves=x.last[cid]["leaves"]))[1] == them else "?"
    before = [served(x) for x in old]
    Env.now += 600
    if roster_change == "none":
        after = old
    elif roster_change == "same four":
        after = old
        next_manifest(w, old, centres=[(a.cid, a.operator + 7, l5.ACTIVE, a.key)], resign=centre_resigns)
    else:
        after = old[:3] + [witness(104)]
        next_manifest(w, after, hear=old + after[3:], resign=centre_resigns)
        a.sites[SITE_ID]["pending"]["start"] = due       # this centre does not announce again
    week = []
    for day in range(1, 7):
        Env.now = due - WAIT + day * DAY
        week.append(sorted({served(x) for x in after}))
    aside = why(lambda: after[0].site(cid, SITE_ID)) if roster_change != "none" and not centre_resigns else None
    counting = [(Env.now - x.noticed[(cid, SITE_ID)][1]) // DAY if (cid, SITE_ID) in x.noticed else None for x in after]
    Env.now = due + 3600
    call = a.publish(after)
    Env.now += 3600
    change = a.publish(after)
    print(f"manifest: {roster_change:12} centre has the newest signed again: {centre_resigns!s:5}"
          f"\n    each witness serves, before the manifest: {sorted(set(before))}"
          f"\n    on each of the six days after it: {week[0] if all(d == week[0] for d in week) else week}"
          f"\n    days each has counted on day six: {counting}"
          + (f" | (`site` still proves the entry from the registry `latest` will not serve: {aside} leaf)" if aside else "") +
          f"\n    the last call: {len(call['wsigs'])} signatures | the change: {len(change['wsigs'])} signatures, identity {'THEIRS' if shows(change)[0] == them else 'the owner`s'}"
          f" | a reader that needs witnesses: {accepted(w, change) or 'accepted'}")

run("none")
run("same four")
run("three of four")
run("same four", centre_resigns=True)
