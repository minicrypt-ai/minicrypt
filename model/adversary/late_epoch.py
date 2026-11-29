"""Claim 7. The epoch a generation took effect is the breached centre's own word, and the site
never checks it against its own clock.

`mc.leg_clean` spares a centre's leg only when the site's key there was renewed after the breach
ended, and it judges renewal from `e_eff`, the epoch the generation took effect. The site's
account of that epoch is whatever the centre put in the activation response (`record[45:53]`,
taken at `mc.Site.component_finish`), and nothing bounds it: the same request that carried the
site's date proved the two clocks within SKEW of each other, so an epoch hours late is a lie, not
a clock offset. The witnesses sign the entry that repeats it, and they have no second source
either. The shipped repair (`RULES["effect_epoch"]`) bounds it instead by the request the site
sent: the epoch the key takes effect must be one of two numbers the site can work out from the
epoch its own request named, and a centre that reports another is refused at `component_finish`.

Attacker: one centre's software during its own breach (claim 7's usual bearer), and the chain
key copied from it. No key of any other party, no dishonest witness.

Steps, 6 in all:
  1. A site joins the breached centre. The activation response reports the first generation's
     effect epoch six hours late; the centre's own state and its published entry move with the
     lie, so the site, the witnesses and the centre all agree on it.
  2. The attacker keeps the chain key (a copy of the centre's site state) and erases nothing else.
  3. Governance declares the breach begun and ended; the centre is honest from then on.
  4. The thief makes a whole ticket under the kept key and pairs at the site.
  5. The site's `leg_clean` sees the late epoch, believes the key was renewed five hours after
     the breach ended, and admits the pairing at level 3.
  6. The record keeps that level at every later scoring.

With an honest epoch the same thief is refused ("ticket"), so the lie is the operative step.
"""
from pathlib import Path
import copy
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import l5
import mc
from mc import Env
from test_l5 import SITE_ID, forged, new_site, publish, scored, world5

K = 6                       # how many epochs the breached centre reports late
LATE = K * mc.EPOCH         # six hours, against an allowance of mc.SKEW


def late_activation(c, site, req, k):
    """The breached centre activates the site's component and reports the generation's effect
    epoch k epochs late, in the response and in its own state alike. Everything else in the
    response is the centre's honest word, under the tag only it and the site can make."""
    st = c.sites[site.site_id]
    sk = st["pending"]["sk"]
    resp = c.handle_site_activate(req)                    # an honest activation, committed
    body = resp[:-32]
    rec = body[33:86]                                     # b"\x08" + comp + site + obs + level + issued + g + e_eff
    g, e_eff = struct.unpack(">II", rec[45:53])
    late = e_eff + k
    rec = rec[:49] + mc.u32(late)
    body = body[:33] + rec + body[86:]                    # the claim after the record is kept
    T = req + body
    ak = mc.derive(sk, mc.L("MC1 site activate") + c.cid + site.site_id + rec[1:17])
    resp = body + mc.MAC(ak, mc.L("MC1 act2") + T)
    st["accepted"] = (g, late, rec[1:17])                 # what the next snapshot says of this site
    if st["change"] is not None:
        st["change"]["E_eff"], st["change"]["T"] = late, T
    else:
        st["E"], st["since"] = late, {g: late}
        st["SC"] = mc.derive(sk, mc.L("MC1 site chain") + mc.H(T))
    st["last_act"] = (mc.H(req), resp, Env.now)
    return resp, g, e_eff, late


def run(k):
    """A site joins a centre while that centre is breached. Returns whether the site later
    admits a pairing to the key the breach kept, and at what level, at admission and a week on."""
    w = world5(1)
    site = new_site(w, associate=False)
    publish(w)
    c, p = w.centres[0], w.pubs[0]
    t0 = Env.now                                          # the breach begins: the centre is the attacker's
    reply = c.handle_site_component_request(site.component_request(c.cid), kex=1)
    req = site.component_begin(c.cid, reply[:16], reply[16:], path=1, hop=3, kex=1)
    resp, g, e_eff, late = late_activation(c, site, req, k)
    try:
        site.component_finish(c.cid, resp)                # the site writes the centre's epoch as its own
    except Reject:
        return False, None, None                          # the site bounds the epoch: the fault is fixed
    assert site.centres[c.cid]["since"][g] == e_eff + k
    thief = copy.deepcopy(c)                              # everything the centre held, at the breach
    Env.now += 120                                        # the breach ends two minutes after the join
    end = Env.now
    table = w.gov.issue_policy(intervals=[(c.cid, t0, end)])
    p.learn(policy=table)
    l5.apply_policy(site, site.l5.accept_policy(*table))
    Env.now += 60
    publish(w)                                            # the entry repeats the late epoch, witnessed
    held = w.wits[0].last[c.cid]["sites"][SITE_ID]
    assert held["g"] == g and held["e_eff"] == e_eff + k  # the public record carries the lie
    Env.now += 60
    crook, fc = forged(thief, site, version=2)            # a whole ticket under the kept key, best claims
    ar = scored(site, fc)
    if ar is None:
        return False, None, None
    level = mc.record_level(ar, site.trusted_bits, site.compromised)
    Env.now += 7 * l5.DAY
    return True, level, mc.record_level(ar, site.trusted_bits, site.compromised)


def check():
    assert run(0) == (False, None, None), (
        "the control does not hold: with a true epoch the site already admits a kept key")
    admitted, level, later = run(K)
    assert not admitted and level == 0 and later == 0, (
        f"claim 7: a chain key kept from a breach pairs at the site at level {level}, and the "
        f"record still scores {later} a week on, because the epoch the breached centre reported "
        f"for the generation's effect was never checked against the site's own clock")


if __name__ == "__main__":
    check()
