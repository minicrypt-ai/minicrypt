"""Probes used to assess the third review (reviews/neon_2.md), kept runnable.

Run: python3 probe_review3.py. Each line prints what the model does now. The same points are
asserted in test_model.py (test_policy_at_refresh, test_refresh_given_up).
"""
from test_model import *


def attempt(label, fn):
    try:
        print(f"{label}: {fn()}")
    except Reject as e:
        print(f"{label}: refused ({e})")


# C: raise a pairing from T to F by refresh
centres, site, dev = world(2, f=None)
pid = pair(dev, site, centres[:1])
print("T pairing: policy", site.pairings[pid]["policy"])
attempt("C  T to F by refresh commits", lambda: refresh(dev, site, centres, pid, profile=1))
print("   policy afterwards", site.pairings[pid]["policy"], "| same on the device:",
      dev.pairings[pid]["policy"] == site.pairings[pid]["policy"])

# F to T by refresh
one = tickets(dev, centres[:1])
attempt("F to T: the device builds the request",
        lambda: bool(dev.fc_build(SITE_ID, site.identity_hash, one, profile=2, refresh_pid=pid)))

# D: a refresh is given up by advancing. Draft 0.6 has no cancel record at all.
centres, site, dev = world(1)
pid = pair(dev, site, centres)
sess = dev.open_session(pid, opener(site))
fc = dev.fc_build(SITE_ID, site.identity_hash, tickets(dev, centres), profile=2, refresh_pid=pid)
lost = dev.refresh_record(sess, fc)
sess2 = dev.open_session(pid, opener(site))
dev.handle_record(sess2, site.handle_record(dev.advance_record(sess2))[0])   # Draft 0.6: no cancel record
Env.now += 500
site.handle_record(lost)
print("D  delayed refresh after a cancel: in sync", in_sync(dev, site, pid),
      "| device can open a session:", dev.open_session(pid, opener(site)) is not None)
