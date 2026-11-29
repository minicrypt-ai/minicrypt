"""Exhaustive exploration of the Minicrypt state machines under an adversarial network.

Keys are symbols, not bytes. The network may lose, delay and (where the protocol
allows it) replay any message. Every reachable state is checked against an invariant.

Models:
  channel     the centre channel (section 6.8 of Draft 0.2)
  advance_02  the advance step exactly as written in Draft 0.2 (two variants of row 3)
  advance_03_cancel  Drafts 0.3 to 0.5: deterministic advance, one pending refresh, explicit cancel
  advance_06         Draft 0.6: the same with no cancel; a refresh is given up by advancing
  advance_03         a rejected alternative: a pending refresh forgotten by clock
"""
from collections import deque


def explore(init, step, invariant, limit=2_000_000):
    """Breadth-first search. Returns (states, bad_state, trace_to_bad)."""
    seen = {init: None}
    todo = deque([init])
    while todo:
        s = todo.popleft()
        if not invariant(s):
            trace, cur = [], s
            while seen[cur] is not None:
                prev, label = seen[cur]
                trace.append(label)
                cur = prev
            return len(seen), s, trace[::-1]
        for label, nxt in step(s):
            if nxt not in seen:
                seen[nxt] = (s, label)
                todo.append(nxt)
                if len(seen) > limit:
                    raise RuntimeError("state limit")
    return len(seen), None, None


def can_all_reach(init, step, goal):
    """True if the goal stays reachable from every reachable state (no dead ends)."""
    seen, edges, todo = {init}, {}, deque([init])
    while todo:
        s = todo.popleft()
        edges[s] = [n for _, n in step(s)]
        for n in edges[s]:
            if n not in seen:
                seen.add(n)
                todo.append(n)
    back = {}
    for s, ns in edges.items():
        for n in ns:
            back.setdefault(n, []).append(s)
    ok = {s for s in seen if goal(s)}
    todo = deque(ok)
    while todo:
        s = todo.popleft()
        for p in back.get(s, []):
            if p not in ok:
                ok.add(p)
                todo.append(p)
    stuck = seen - ok
    return len(seen), (next(iter(stuck)) if stuck else None)


# ------------------------------------------------------------------ centre channel
def channel(max_n=3):
    # state: (device n, device sent?, centre n, centre cached request n, requests, responses)
    init = (0, False, 0, None, frozenset(), frozenset())

    def step(s):
        dn, sent, cn, cached, reqs, resps = s
        if not sent and dn < max_n:
            yield "device sends", (dn, True, cn, cached, reqs | {dn}, resps)
        if sent:
            yield "device resends", (dn, True, cn, cached, reqs | {dn}, resps)
        for m in reqs:                       # delivery keeps the copy: replay is allowed
            yield f"lose request {m}", (dn, sent, cn, cached, reqs - {m}, resps)
            if m == cn:
                yield f"centre processes {m}", (dn, sent, cn + 1, m, reqs, resps | {m})
            elif m == cn - 1 and cached == m:
                yield f"centre resends {m}", (dn, sent, cn, cached, reqs, resps | {m})
        for m in resps:
            yield f"lose response {m}", (dn, sent, cn, cached, reqs, resps - {m})
            if sent and m == dn:
                yield f"device accepts {m}", (dn + 1, False, cn, cached, reqs, resps)

    def invariant(s):
        dn, sent, cn, cached, _, _ = s
        if cn == dn:
            return True
        return cn == dn + 1 and sent and cached == dn

    return init, step, invariant, (lambda s: s[0] == max_n and s[2] == max_n)


# ------------------------------------------------------------------ Draft 0.2 advance
def advance_02(variant, max_cand=3):
    # device: (gen, key, pending, volatile)   site: (gen, key)   net: messages
    init = ((0, "K0", None, None), (0, "K0"), frozenset(), 0)

    def step(s):
        (d, kd, pend, vol), (g, ks), net, used = s
        dev = (d, kd, pend, vol)
        if ks == kd and pend is None and used < max_cand:        # first advance
            c = f"C{used}"
            yield f"device proposes {c}", ((d, kd, c, None), (g, ks), net | {("adv", d, c)}, used + 1)
        if pend is not None and ks == pend:                        # sid_{i+1} accepted
            yield "session under pending accepted", ((d + 1, pend, None, None), (g, ks), net, used)
        if pend is not None and ks == kd and used < max_cand:      # row 3 of the table
            c = f"C{used}"
            if variant == "keep":
                nd = (d, kd, pend, c)
            else:
                nd = (d, kd, c, None)
            yield f"row 3: device proposes {c}", (nd, (g, ks), net | {("adv", d, c)}, used + 1)
        if vol is not None:
            yield "session ends or device crashes", ((d, kd, pend, None), (g, ks), net, used)
        for m in net:
            rest = net - {m}
            yield f"lose {m}", (dev, (g, ks), rest, used)
            if m[0] == "adv":
                _, base, c = m
                if base == g:
                    yield f"site commits {c}", (dev, (g + 1, c), rest | {("ack", g + 1, c)}, used)
                else:
                    yield f"site refuses {c}", (dev, (g, ks), rest, used)
            else:
                _, gen, c = m
                if gen == d + 1 and c in (pend, vol):
                    yield f"device confirms {c}", ((d + 1, c, None, None), (g, ks), rest, used)
                else:
                    yield f"device ignores ack {c}", (dev, (g, ks), rest, used)

    def invariant(s):
        (d, kd, pend, vol), (g, ks), _, _ = s
        return ks in (kd, pend, vol)

    return init, step, invariant


# ------------------------------------------------------------------ Draft 0.3 advance
def D(k):
    return ("D", k)


def advance_03(max_gen=3, max_refresh=2, weak_deadline=False):
    # device: (gen, key, pending refresh)   site: (gen, key)
    # passed: for each refresh, (site clock past its tickets, device clock past its deadline)
    init = ((0, "K0", None), (0, "K0"), frozenset(), ())

    def step(s):
        (d, kd, pend), (g, ks), net, passed = s
        dev, site = (d, kd, pend), (g, ks)

        def adopt(key):
            return (d + 1, key, None)

        # --- device opens a session; acceptance is a fresh proof of the site's key
        if ks == kd:
            if pend is not None and passed[pend[0]][1]:
                yield "session under current key, after deadline: drop refresh", \
                    ((d, kd, None), site, net, passed)
            if d < max_gen:
                yield "device sends advance", (dev, site, net | {("adv", d)}, passed)
            if pend is None and len(passed) < max_refresh and d < max_gen:
                j = len(passed)
                key = ("R", j)
                yield f"device starts refresh {j}", \
                    ((d, kd, (j, key)), site, net | {("ref", d, j, key)}, passed + ((False, False),))
        if ks == D(kd):
            yield "session under next key accepted", (adopt(D(kd)), site, net, passed)
        if pend is not None and ks == pend[1]:
            yield "session under refresh key accepted", (adopt(pend[1]), site, net, passed)

        # --- clocks
        for j, (sp, dp) in enumerate(passed):
            if not sp:
                yield f"site clock passes refresh {j}", \
                    (dev, site, net, passed[:j] + ((True, dp),) + passed[j + 1:])
            if not dp and (sp or weak_deadline):
                yield f"device clock passes deadline {j}", \
                    (dev, site, net, passed[:j] + ((sp, True),) + passed[j + 1:])

        # --- network: records inside a session cannot be replayed, only lost or delayed
        for m in net:
            rest = net - {m}
            yield f"lose {m[0]}", (dev, site, rest, passed)
            if m[0] == "adv":
                if m[1] == g:
                    yield "site advances", (dev, (g + 1, D(ks)), rest | {("ack", g + 1, D(ks))}, passed)
                else:
                    yield "site answers stale advance", (dev, site, rest | {("ack", g, ks)}, passed)
            elif m[0] == "ref":
                _, base, j, key = m
                if base == g and not passed[j][0]:
                    yield f"site commits refresh {j}", (dev, (g + 1, key), rest | {("ack", g + 1, key)}, passed)
                else:
                    yield f"site refuses refresh {j}", (dev, site, rest | {("ack", g, ks)}, passed)
            else:
                _, gen, key = m
                if gen == d + 1 and key == D(kd):
                    yield "ack: adopt next key", (adopt(key), site, rest, passed)
                elif gen == d + 1 and pend is not None and key == pend[1]:
                    yield "ack: adopt refresh key", (adopt(key), site, rest, passed)
                else:
                    yield "ack ignored", (dev, site, rest, passed)

    def invariant(s):
        (d, kd, pend), (g, ks), _, _ = s
        cands = {kd, D(kd)} | ({pend[1]} if pend else set())
        return ks in cands and g - d in (0, 1) and (g != d or ks == kd)

    return init, step, invariant


def advance_03_cancel(max_gen=3, max_refresh=2):
    """As advance_03, but a pending refresh is ended by an explicit cancel, with no clocks.

    The site may still refuse a refresh for its own reasons (expired tickets); that is
    modelled as the site being free to refuse at any time.
    """
    # device: (gen, key, pending)   site: (gen, key, cancelled, committed)
    init = ((0, "K0", None), (0, "K0", frozenset(), frozenset()), frozenset(), 0)

    def step(s):
        (d, kd, pend), (g, ks, canc, done), net, made = s
        dev, site = (d, kd, pend), (g, ks, canc, done)

        def adopt(key):
            return (d + 1, key, None)

        if ks == kd:
            if d < max_gen:
                yield "device sends advance", (dev, site, net | {("adv", d)}, made)
            if pend is None and made < max_refresh and d < max_gen:
                key = ("R", made)
                yield f"device starts refresh {made}", \
                    ((d, kd, (made, key)), site, net | {("ref", d, made, key)}, made + 1)
            if pend is not None:
                yield f"device asks to cancel refresh {pend[0]}", (dev, site, net | {("cancel", pend[0])}, made)
        if ks == D(kd):
            yield "session under next key accepted", (adopt(D(kd)), site, net, made)
        if pend is not None and ks == pend[1]:
            yield "session under refresh key accepted", (adopt(pend[1]), site, net, made)

        for m in net:
            rest = net - {m}
            yield f"lose {m[0]}", (dev, site, rest, made)
            if m[0] == "adv":
                if m[1] == g:
                    yield "site advances", (dev, (g + 1, D(ks), canc, done), rest | {("ack", g + 1, D(ks))}, made)
                else:
                    yield "site answers stale advance", (dev, site, rest | {("ack", g, ks)}, made)
            elif m[0] == "ref":
                _, base, j, key = m
                if base == g and j not in canc:
                    yield f"site commits refresh {j}", \
                        (dev, (g + 1, key, canc, done | {j}), rest | {("ack", g + 1, key)}, made)
                yield f"site refuses refresh {j}", (dev, site, rest | {("ack", g, ks)}, made)
            elif m[0] == "cancel":
                j = m[1]
                if j in done:
                    yield f"cancel {j} too late: site reports its key", (dev, site, rest | {("ack", g, ks)}, made)
                else:
                    yield f"site cancels refresh {j}", (dev, (g, ks, canc | {j}, done), rest | {("cack", j)}, made)
            elif m[0] == "cack":
                if pend is not None and pend[0] == m[1]:
                    yield f"device forgets refresh {m[1]}", ((d, kd, None), site, rest, made)
                else:
                    yield "cancel ack ignored", (dev, site, rest, made)
            else:
                _, gen, key = m
                if gen == d + 1 and key == D(kd):
                    yield "ack: adopt next key", (adopt(key), site, rest, made)
                elif gen == d + 1 and pend is not None and key == pend[1]:
                    yield "ack: adopt refresh key", (adopt(key), site, rest, made)
                else:
                    yield "ack ignored", (dev, site, rest, made)

    def invariant(s):
        (d, kd, pend), (g, ks, _, _), _, _ = s
        cands = {kd, D(kd)} | ({pend[1]} if pend else set())
        return ks in cands and g - d in (0, 1) and (g != d or ks == kd)

    return init, step, invariant


def advance_06(max_gen=3, max_refresh=2):
    """Draft 0.6: no cancel. A device gives up a pending refresh by advancing. The site keeps no
    list: a refresh commits only at the generation it names, and an advance moves the site past
    that generation for good. The device drops the pending key only when the site has proved
    which key it holds.

    The site may still refuse a refresh for its own reasons, at any time.
    """
    # device: (gen, key, pending)   site: (gen, key)
    init = ((0, "K0", None), (0, "K0"), frozenset(), 0)

    def step(s):
        (d, kd, pend), (g, ks), net, made = s
        dev, site = (d, kd, pend), (g, ks)

        def adopt(key):
            return (d + 1, key, None)

        if ks == kd:
            if d < max_gen:                              # an ordinary advance, or giving up a refresh
                yield "device sends advance", (dev, site, net | {("adv", d)}, made)
            if pend is None and made < max_refresh and d < max_gen:
                key = ("R", made)
                yield f"device starts refresh {made}", \
                    ((d, kd, (made, key)), site, net | {("ref", d, made, key)}, made + 1)
        if ks == D(kd):
            yield "session under next key accepted", (adopt(D(kd)), site, net, made)
        if pend is not None and ks == pend[1]:
            yield "session under refresh key accepted", (adopt(pend[1]), site, net, made)

        for m in net:
            rest = net - {m}
            yield f"lose {m[0]}", (dev, site, rest, made)
            if m[0] == "adv":
                if m[1] == g:
                    yield "site advances", (dev, (g + 1, D(ks)), rest | {("ack", g + 1, D(ks))}, made)
                else:
                    yield "site answers stale advance", (dev, site, rest | {("ack", g, ks)}, made)
            elif m[0] == "ref":
                _, base, j, key = m
                if base == g:
                    yield f"site commits refresh {j}", (dev, (g + 1, key), rest | {("ack", g + 1, key)}, made)
                yield f"site refuses refresh {j}", (dev, site, rest | {("ack", g, ks)}, made)
            else:
                _, gen, key = m
                if gen == d + 1 and key == D(kd):
                    yield "ack: adopt next key", (adopt(key), site, rest, made)
                elif gen == d + 1 and pend is not None and key == pend[1]:
                    yield "ack: adopt refresh key", (adopt(key), site, rest, made)
                else:
                    yield "ack ignored", (dev, site, rest, made)

    def invariant(s):
        (d, kd, pend), (g, ks), _, _ = s
        cands = {kd, D(kd)} | ({pend[1]} if pend else set())
        return ks in cands and g - d in (0, 1) and (g != d or ks == kd)

    return init, step, invariant


def show(name, states, bad, trace):
    if bad is None:
        print(f"{name:40s} {states:>8d} states   invariant holds")
    else:
        print(f"{name:40s} {states:>8d} states   VIOLATION after {len(trace)} steps:")
        for t in trace:
            print(f"      {t}")
        print(f"      -> {bad}")


if __name__ == "__main__":
    init, step, inv, goal = channel()
    show("centre channel", *explore(init, step, inv))
    n, stuck = can_all_reach(init, step, goal)
    print(f"{'centre channel, no dead ends':40s} {n:>8d} states   " + ("holds" if stuck is None else f"STUCK at {stuck}"))
    for v in ("keep", "replace"):
        init, step, inv = advance_02(v)
        show(f"Draft 0.2 advance, row 3 = {v}", *explore(init, step, inv))
    init, step, inv = advance_06()
    show("Draft 0.6 advance and refresh", *explore(init, step, inv))
    n, stuck = can_all_reach(init, step, lambda s: s[0][1] == s[1][1] and not s[2] and s[0][2] is None)
    print(f"{'   can always resync and clear':40s} {n:>8d} states   " + ("holds" if stuck is None else f"STUCK at {stuck}"))
    init, step, inv = advance_06(max_gen=4, max_refresh=3)
    show("   larger bounds", *explore(init, step, inv, limit=6_000_000))
    # Drafts 0.3 to 0.5 ended a refresh with a cancel record. In this machine the site never
    # forgets a cancellation. The site of those drafts forgot one after a time, which is where
    # the fault was (notes/review-5-assessment.md).
    init, step, inv = advance_03_cancel()
    show("Drafts 0.3 to 0.5: advance, refresh, cancel", *explore(init, step, inv))
    n, stuck = can_all_reach(init, step, lambda s: s[0][1] == s[1][1] and not s[2] and s[0][2] is None)
    print(f"{'   can always resync and clear':40s} {n:>8d} states   " + ("holds" if stuck is None else f"STUCK at {stuck}"))
    init, step, inv = advance_03_cancel(max_gen=4, max_refresh=3)
    show("   larger bounds", *explore(init, step, inv, limit=6_000_000))
    init, step, inv = advance_03()
    show("rejected: clock rule with a margin", *explore(init, step, inv))
    init, step, inv = advance_03(weak_deadline=True)
    show("rejected: clock rule, no margin", *explore(init, step, inv))
