"""Probes used to assess the two fifth reviews (notes/review-reponse-5-astra.md and notes/review-5-reply.md), kept
runnable.

Run: python3 probe_review5.py. Each line prints what the model does now, and in brackets what it
did when the reviews arrived: see notes/review-5-assessment.md. The same points are asserted in
test_model.py (test_refresh_given_up, test_ticket_checks, test_add_response_checks,
test_compromised_centre, test_tolerance_above_the_count).
"""
from test_model import *


def attempt(label, fn):
    try:
        print(f"{label}: {fn()}")
    except Reject as e:
        print(f"{label}: refused ({e})")


def held_refresh(life, ahead, wait):
    """Profile T, hybrid. The device starts a refresh, the network holds the record back, and the
    device gives the refresh up. `wait` seconds later the held record is delivered."""
    centres, site, dev = world(1, seed=b"r5")
    c = centres[0]
    pid = pair(dev, site, centres)
    sess = dev.open_session(pid, opener(site))
    tk = {c.cid: lying_ticket(c, dev, dev.new_bind(), life=life, ahead=ahead)}
    fc = careless_of(dev).fc_build(SITE_ID, site.identity_hash, tk, profile=2, refresh_pid=pid)
    late = dev.refresh_record(sess, fc)
    sess2 = dev.open_session(pid, opener(site))
    dev.handle_record(sess2, site.handle_record(dev.advance_record(sess2))[0])
    assert dev.pairings[pid]["pending"] is None
    Env.now += wait
    gen = site.pairings[pid]["gen"]
    site.handle_record(late)
    return (f"site committed it: {site.pairings[pid]['gen'] != gen}, "
            f"device can still open a session: {dev.open_session(pid, opener(site)) is not None}")


# --- 1. a refresh the device gave up, held back by the network
print("a ticket with 7,200 s of life, delivered 1,900 s later ->", held_refresh(7200, 0, 1900), "(was True, False)")
print("a ticket of 600 s dated 2,000 s ahead, delivered 1,900 s later ->", held_refresh(600, 2000, 1900),
      "(was True, False)")
print("an ordinary ticket, delivered at once ->", held_refresh(600, 0, 0), "(the generation it names is past)")


def ten_years(build):
    centres, site, dev = world(1, seed=b"r5s")
    c = centres[0]
    bind = dev.new_bind()
    tr = lying_ticket(c, dev, bind, life=10 * 365 * 86400)
    return build(site, dev, c, bind, tr)


attempt("a ten-year ticket, at the device",
        lambda: ten_years(lambda site, dev, c, bind, tr: dev.fc_build(SITE_ID, site.identity_hash, {c.cid: tr}, hybrid=0)))
attempt("a ten-year ticket, at the site (was: reply and replay entries kept 3,650 days)",
        lambda: ten_years(lambda site, dev, c, bind, tr: site.first_contact(raw_fc(site, [(c.cid, tr)], bind, 2))))

# --- 2. the two claims of an add response
centres, _, dev = world(1, seed=b"r5a")
c = centres[0]
a = dev.assoc[c.cid]
enrol, seed = rand(16), rand(32)
c.issue(enrol, seed, level=3)
req = dev.add_component_request(c.cid, enrol, seed)
key = mc.derive(a["CK"], L("MC1 resp"))
resp = c.handle_exchange(req)
body = mc.unseal(key, mc.Z12, resp[:27], resp[27:])
lied = resp[:27] + mc.seal(key, mc.Z12, resp[:27], body[:1] + mc.claim(1) + body[9:])
attempt("add response with level 3 under tag2 and level 1 outside it (was: device stored level 1)",
        lambda: dev.response(c.cid, lied))
Env.violations.clear()        # the lying centre above sealed two bodies under one key, on purpose


# --- 3. a policy sealed by whoever holds every contribution (under profile T, the one centre)
def sealed_policy(tolerance=0, min_centres=1, hybrid=1):
    centres, site, dev = world(1, seed=b"r5p")
    tk = tickets(dev, centres)
    r = rogue_of(dev)
    r.policy = lambda profile: dict(profile=profile, min_centres=min_centres, tolerance=tolerance,
                                    min_assurance=0, max_age=0)
    r.effective_policy = lambda site_id, profile, stored=None: Rogue.policy(r, profile)
    site.first_contact(r.fc_build(SITE_ID, site.identity_hash, tk, profile=2, hybrid=hybrid))
    ar = next(iter(site.pairings.values()))["ars"][0]
    return (f"site stored a pairing with profile {ar[17]}, tolerance {ar[19]}, min_centres {ar[20]}, "
            f"one centre, level {mc.record_level(ar, site.trusted_bits, {})}")


attempt("profile T, hybrid, sealed tolerance 255 (unchanged, and kept)", lambda: sealed_policy(tolerance=255))
attempt("profile T, symmetric-only, sealed tolerance 255", lambda: sealed_policy(tolerance=255, hybrid=0))
attempt("profile T, hybrid, sealed min_centres 2", lambda: sealed_policy(min_centres=2))

# --- 4. what the model did not have at all
import inspect
src = inspect.getsource(mc)
print("the policy version of a ticket is compared with the one held:", "version_ok" in src, "(was False)")
print("a centre listed as compromised counts for nothing:", "compromised_near" in src, "(was False)")
