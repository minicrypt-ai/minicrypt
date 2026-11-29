"""A random schedule against honest witnesses and a centre that does what it likes with its
announcements (one history, no fork). After every step:

  L2  a witness holds no more notices, objections or settled entries for the centre than the
      registry it holds shows announcements; each is for an announcement that registry shows.
  S2  a witness's head and last never go down; it signs nothing below its floor.
  S1a a witness signs no registry that shows an announcement it held an objection to when asked,
      nor the announced key in place.
  S1b a witness that checks a change of identity key step by step had counted the announcement
      for WAIT by an independent count kept here (from its first successful countersign or
      catch_up over an unbroken run of snapshots that show it; cleared when `begin` moves it),
      or the run holds a snapshot past the date that a quorum signed under one manifest.
  C   the witness's own `noticed` equals that independent count; no exception other than Reject.
  C2  every `settled` entry has a reason: the witness signed past the date in the unbroken run, or
      a quorum of one manifest did.

usage: p07_fuzz.py [seeds] [steps] [mixed|calls]
"""
import random, traceback
from common import *

NAMES = [NAME, b"second.example"]
SIDS = [l5.site_id_of(n) for n in NAMES]
Q = 3

COVER = {}
PROFILE = sys.argv[3] if len(sys.argv) > 3 else "mixed"

class Bad(Exception):
    pass

def reg(snap):
    out = {}
    for r, k, v in snap["leaves"]:
        if r == SITES:
            e = l5.parse_entry(v)
            out[k] = (e["identity_hash"], e["pending"], e["pending_from"])
    return out

def run(seed, steps, log=None):
    rnd = random.Random(seed)
    w = world5(1, heedless=True, seed=b"fz%d" % seed)
    a = w.pubs[0]
    cid = a.cid
    owners = {}
    for name, sid in zip(NAMES, SIDS):
        site = mc.Site(sid)
        a.register(*l5.record_of(site, name, 1), [], lambda n, ih: l5.HTTPS)
        owners[sid] = site
    manifests = {1: (w.manifest, w.policy)}
    rosters = {1: list(w.wits)}
    seals = {}                      # version -> [seal]
    holds = {x.wid: 1 for x in w.wits}      # manifest version each witness holds
    everyone = list(w.wits)
    centre_v = 1
    sigs = []                       # per snapshot index: set of (manifest version, wid)
    regs, times = [], []
    grave = {sid: [] for sid in SIDS}
    count = {}                      # (wid, sid) -> (K, D, since): the independent count
    signed_at = {}                  # wid -> set of snapshot indexes it signed (any manifest)
    heads = {}
    next_wid = [104]
    note = lambda *xs: log.append(" ".join(str(x) for x in xs)) if log is not None else None

    def publish():
        Env.now += rnd.choice([60, 600, 3600, 3600, 3600, DAY, 3 * DAY, WAIT, WAIT + 3600])
        a.heedless = rnd.random() < (0.3 if PROFILE == "calls" else 0.7)
        try:
            s = a.publish()
        except Reject as e:
            return
        sigs.append(set()); regs.append(reg(s)); times.append(Env.now)
        note("publish", len(a.snapshots), {k.hex()[:4]: (v[0].hex()[:4], v[1].hex()[:4], v[2] - Env.now) for k, v in regs[-1].items()})

    def centre_op():
        sid = rnd.choice(SIDS)
        cur = a.sites[sid]
        op = rnd.choice(["announce", "announce", "withdraw", "remake", "date", "learn", "nothing"])
        if op == "announce":
            them = mc.Site(sid)
            a.replace_identity(*l5.record_of(them, NAMES[SIDS.index(sid)], 1), lambda n, ih: l5.HTTPS)
            cur["pending"]["start"] = rnd.choice([None] * (8 if PROFILE == "calls" else 2) + [Env.now + WAIT + 30 * DAY, Env.now + 3600 + WAIT + 3600, Env.now + 3600])
        elif op == "withdraw" and cur["pending"]:
            grave[sid].append(copy.deepcopy(cur["pending"])); cur["pending"] = None
        elif op == "remake" and grave[sid]:
            cur["pending"] = copy.deepcopy(rnd.choice(grave[sid]))
        elif op == "date" and cur["pending"] and cur["pending"]["start"]:
            cur["pending"]["start"] += rnd.choice([-3600, 1, 3600, -WAIT])
        elif op == "learn":
            nonlocal centre_v
            if centre_v + 1 in manifests:
                centre_v += 1
                a.learn(*manifests[centre_v])
        note("centre", op, sid.hex()[:4])

    def pos(x):
        return x.last[cid]["seq"] if cid in x.last else 0

    def run_of(sid, upto):
        """Indexes (0-based) of the unbroken run of snapshots ending at `upto` that show the same
        announcement for sid as snapshot `upto` does."""
        ann = regs[upto][sid][1:]
        k = upto
        while k - 1 >= 0 and regs[k - 1].get(sid, (None, None, None))[1:] == ann:
            k -= 1
        return range(k, upto + 1)

    def called(sid, upto):
        K, D = regs[upto][sid][1:]
        for k in run_of(sid, upto):
            if times[k] > D:
                by = {}
                for mv, wid in sigs[k]:
                    by.setdefault(mv, set()).add(wid)
                if any(len(v & {y.wid for y in rosters[mv]}) >= Q for mv, v in by.items()):
                    return True
        return False

    def step_count(x, k):
        for sid, (ident, K, D) in regs[k].items():
            if K == Z32:
                count.pop((x.wid, sid), None)
            elif count.get((x.wid, sid), (None, None))[:2] != (K, D):
                count[(x.wid, sid)] = (K, D, Env.now)

    def sign(x, j=None):
        j = len(a.snapshots) - 1 if j is None else j
        s = a.snapshots[j]
        if x.reader is None:
            return
        before, objs = pos(x), set(x.withdrawn)
        if before == j + 1 and "wsig" in x.last[cid]:
            objs = set()                                 # asked again for what it signed under this manifest: the same signature
        try:
            sig = x.countersign(*args(s), a.snapshots)
        except Reject as e:
            note("sign", x.wid, j + 1, "refused:", e)
            return
        note("sign", x.wid, j + 1, "from", before)
        if j + 1 < x.floor.get(cid, (0,))[0]:
            raise Bad(f"S2: {x.wid} signed {j + 1} below its floor {x.floor[cid][0]}")
        def shown_a_call(key):
            # (after the repairs) a call a quorum of its roster signed under its manifest, on the way
            mine = {y.wid for y in rosters[holds[x.wid]]}
            return any(regs[k].get(key[1], (0, 0, 0))[1:] == key[3:] and times[k] > key[4]
                       and len({wid for mv, wid in sigs[k] if mv == holds[x.wid]} & mine) >= Q for k in range(before, j + 1))
        for key in objs:
            ident, K, D = regs[j].get(key[1], (None, None, None))
            if key[0] == cid and ((ident, K, D) == key[2:] or ident == key[3]):
                if shown_a_call(key):
                    COVER["an objection dropped on a quorum's call"] = COVER.get("an objection dropped on a quorum's call", 0) + 1
                    continue
                raise Bad(f"S1a: {x.wid} signed {j + 1} over an objection it held")
        for k in range(before, j + 1) if before <= j else []:        # steps before+1 .. j+1, 0-based k
            if k >= 1 or before == 0:
                prev = regs[k - 1] if k >= 1 else {}
                for sid, (ident, K, D) in regs[k].items():
                    old = prev.get(sid)
                    if old and old[0] != ident and k + 1 > before:
                        c = count.get((x.wid, sid))
                        COVER["a change passed"] = COVER.get("a change passed", 0) + 1
                        ok = c is not None and c[:2] == (ident, old[2]) and c[2] + WAIT <= Env.now
                        # (after the repairs) or it signed the announcement past its date itself, which S1c
                        # lets it do only with a complete count: a manifest taken since has cleared the count
                        ok = ok or any(i in signed_at.get(x.wid, ()) and times[i] > old[2] for i in run_of(sid, k - 1))
                        if not ok:
                            COVER["... on a call, with no count of its own"] = COVER.get("... on a call, with no count of its own", 0) + 1
                        if not ok and not called(sid, k - 1):
                            raise Bad(f"S1b: {x.wid} passed the change of {sid.hex()[:4]} at {k + 1} (signing {j + 1} from {before}); "
                                      f"independent count: {c and (c[0].hex()[:4], c[1] - Env.now, c[2] - Env.now)}; no call in the run")
            if k == j:
                # S1c: what it signs itself, past the date and still announced, it signs on a complete count,
                # on an earlier signature of its own past the date, or on a quorum's call
                for sid, (ident, K, D) in regs[k].items():
                    if K != Z32 and times[k] > D:
                        c = count.get((x.wid, sid))
                        mine = any(i in signed_at.get(x.wid, ()) and times[i] > D for i in run_of(sid, k))
                        if not (c is not None and c[:2] == (K, D) and c[2] + WAIT <= Env.now) and not mine and not called(sid, k):
                            raise Bad(f"S1c: {x.wid} signed {k + 1}, which shows {sid.hex()[:4]} announced past its date, with no complete count and no call")
                        COVER["signed past the date"] = COVER.get("signed past the date", 0) + 1
            if k + 1 > before or before == j + 1:
                step_count(x, k)
        if before == j + 1:
            step_count(x, j)
        if (x.wid, sig[1]) not in [(q, t) for q, t in s["wsigs"]]:
            s["wsigs"].append(sig)
        sigs[j].add((holds[x.wid], x.wid))
        signed_at.setdefault(x.wid, set()).add(j)

    def catch(x):
        if x.reader is None:
            return
        cands = [j for j in range(len(a.snapshots)) if j + 1 > pos(x)]
        if not cands:
            return
        j = rnd.choice(cands)
        try:
            x.catch_up(cid, a.snapshots[j], a.snapshots)
        except Reject as e:
            return
        note("catch_up", x.wid, j + 1)
        COVER["catch_up taken"] = COVER.get("catch_up taken", 0) + 1
        for key in [k for k in count if k[0] == x.wid]:
            del count[key]                               # (after the repairs) a catch-up starts no count: it has signed nothing

    def object_(x):
        if x.reader is None or cid not in x.last:
            return
        for sid, e in x.last[cid]["sites"].items():
            if e["pending"] != Z32 and rnd.random() < 0.5:
                keyholder = owners[sid]
                if l5.identity_hash(keyholder.identity) != e["identity_hash"]:
                    continue
                r = why(lambda: x.hear_withdrawal(cid, l5.withdrawal_bytes(keyholder.identity, sid, e["pending"], e["pending_from"])))
                note("object", x.wid, sid.hex()[:4], r)

    def manifest():
        v = max(manifests)
        cur = list(rosters[v])
        kind = rnd.choice(["same", "same", "one", "two", "back"])
        if kind in ("one", "two"):
            for _ in range(1 if kind == "one" else 2):
                cur.pop(rnd.randrange(len(cur)))
                cur.append(witness(next_wid[0])); next_wid[0] += 1
        elif kind == "back":
            gone = [y for y in everyone if y not in cur and y.reader is not None]
            if gone:
                cur.pop(rnd.randrange(len(cur))); cur.append(rnd.choice(gone))
        Env.now += 10
        m = w.gov.issue_manifest(roster(cur), [(a.cid, a.operator + (v if kind == "same" else 0), l5.ACTIVE, a.key)], Q)
        manifests[v + 1] = (m, w.gov.issue_policy())
        rosters[v + 1] = cur
        for y in cur:
            if y not in everyone:
                everyone.append(y)
        note("manifest", v + 1, kind, [y.wid for y in cur])

    def take(x):
        v = holds.get(x.wid)
        if v is None:
            v = max(manifests)
            if v == 1:
                return
            x.start(manifests[v][0][0], parent=manifests[v - 1][0][0])
            holds[x.wid] = v
            note("start", x.wid, v)
            return
        if v + 1 not in manifests:
            return
        out = x.take_manifest(*manifests[v + 1][0])
        holds[x.wid] = v + 1
        for key in [k for k in count if k[0] == x.wid]:
            del count[key]                               # (after the repairs) it serves nothing until it signs again
        if cid in out:
            more = l5.parse_seal_more(out[cid][4])
            if more["notices"] or more["withdrawals"]:
                raise Bad("L2: a seal that carries a list")
            seals.setdefault(v + 1, []).append(out[cid])
        note("take", x.wid, v + 1, "sealed" if cid in out else "no seal")

    def begin(x):
        v = holds.get(x.wid)
        if v is None or v == 1:
            return
        have = seals.get(v, [])
        if not have:
            return
        some = rnd.sample(have, rnd.randint(min(Q, len(have)), len(have)))
        snaps = a.snapshots if rnd.random() < 0.7 else [dict(s, wsigs=[]) for s in a.snapshots]
        before = pos(x)
        try:
            x.begin(cid, some, snaps)
        except Reject as e:
            note("begin", x.wid, "refused:", e)
            return
        note("begin", x.wid, "seals", len(some), "from", before, "to", pos(x))
        COVER["begin accepted"] = COVER.get("begin accepted", 0) + 1
        if pos(x) != before:
            COVER["... and moved the witness"] = COVER.get("... and moved the witness", 0) + 1
            for key in [k for k in count if k[0] == x.wid]:
                del count[key]

    def check():
        for x in everyone:
            if x.reader is None:
                continue
            head = x._head(cid)[0]
            if head < heads.get(x.wid, (0, 0))[0] or pos(x) < heads.get(x.wid, (0, 0))[1]:
                raise Bad(f"S2: {x.wid} went back: head {heads[x.wid][0]} -> {head}, last {heads[x.wid][1]} -> {pos(x)}")
            heads[x.wid] = (head, pos(x))
            shown = {}
            if cid in x.last:
                shown = {sid: (e["identity_hash"], e["pending"], e["pending_from"]) for sid, e in x.last[cid]["sites"].items() if e["pending"] != Z32}
            mine = {k[1]: v for k, v in x.noticed.items() if k[0] == cid}
            for sid, (K, since, D) in mine.items():
                if shown.get(sid, (0, 0, 0))[1:] != (K, D):
                    raise Bad(f"L2: {x.wid} holds a notice for {sid.hex()[:4]} that its registry does not show")
            for key in x.withdrawn:
                COVER["objections held (witness-steps)"] = COVER.get("objections held (witness-steps)", 0) + 1
                if shown.get(key[1]) != key[2:]:
                    raise Bad(f"L2: {x.wid} holds an objection to what its registry does not show")
            for key in x.settled:
                COVER["settled entries seen (witness-steps)"] = COVER.get("settled entries seen (witness-steps)", 0) + 1
                if shown.get(key[1], (0, 0, 0))[1:] != key[2:]:
                    raise Bad(f"L2: {x.wid} is settled for what its registry does not show")
                j = pos(x) - 1
                D = key[3]
                mineok = any(k in signed_at.get(x.wid, ()) and times[k] > D for k in run_of(key[1], j))
                if not mineok and not called(key[1], j):
                    raise Bad(f"C2: {x.wid} is settled for {key[1].hex()[:4]} with no signature past the date of its own and no quorum's")
            if len(x.withdrawn) > len(shown) or len(mine) > len(shown) or len(x.settled) > len(shown):
                raise Bad(f"L2: {x.wid} holds more than its registry shows")
            ind = {k[1]: v for k, v in count.items() if k[0] == x.wid}
            code = {sid: (K, D, since) for sid, (K, since, D) in mine.items()}
            if ind != code:
                raise Bad(f"C: {x.wid} noticed {[(s.hex()[:4], v[2] - Env.now) for s, v in code.items()]} "
                          f"but the independent count is {[(s.hex()[:4], v[2] - Env.now) for s, v in ind.items()]}")

    publish()
    for x in w.wits:
        sign(x)
    for _ in range(steps):
        r = rnd.random()
        try:
            if PROFILE == "calls":
                # few announcements, long waits, many signatures: changes, calls and hand-overs after them
                if r < 0.03:
                    centre_op()
                elif r < 0.15:
                    publish()
                elif r < 0.60:
                    sign(rnd.choice(everyone))
                elif r < 0.63:
                    sign(rnd.choice(everyone), rnd.randrange(len(a.snapshots)))
                elif r < 0.68:
                    catch(rnd.choice(everyone))
                elif r < 0.69:
                    object_(rnd.choice(everyone))
                elif r < 0.73:
                    manifest()
                elif r < 0.87:
                    take(rnd.choice(everyone))
                else:
                    begin(rnd.choice(everyone))
            elif r < 0.14:
                centre_op()
            elif r < 0.30:
                publish()
            elif r < 0.62:
                sign(rnd.choice(everyone))
            elif r < 0.67:
                sign(rnd.choice(everyone), rnd.randrange(len(a.snapshots)))
            elif r < 0.72:
                catch(rnd.choice(everyone))
            elif r < 0.80:
                object_(rnd.choice(everyone))
            elif r < 0.83:
                manifest()
            elif r < 0.91:
                take(rnd.choice(everyone))
            else:
                begin(rnd.choice(everyone))
        except Reject as e:
            note("refused:", e)
        check()

if __name__ == "__main__":
    seeds = int(sys.argv[1]) if len(sys.argv) > 1 else 300
    steps = int(sys.argv[2]) if len(sys.argv) > 2 else 250
    found = {}
    for seed in range(seeds):
        log = []
        try:
            run(seed, steps, log)
        except Bad as e:
            found.setdefault(str(e).split(":")[0], []).append((seed, str(e), log))
        except Exception as e:                           # noqa: BLE001
            found.setdefault("crash " + type(e).__name__, []).append((seed, traceback.format_exc(limit=-3), log))
    print(f"{seeds} seeds of {steps} steps")
    for kind, hits in found.items():
        seed, what, log = hits[0]
        print(f"--- {kind}: {len(hits)} seeds, first {seed}: {what}")
        print("    last steps:\n      " + "\n      ".join(log[-12:]))
    if not found:
        print("no invariant broken")
    print("reached:", COVER)
