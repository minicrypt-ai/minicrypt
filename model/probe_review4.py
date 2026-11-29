"""Probes used to assess the fourth review (reviews/neon_3.md), kept runnable.

Run: python3 probe_review4.py. Each line prints what the model does now. Before the changes that
followed the review, every one of these showed a fault: see notes/review-4-assessment.md. The same
points are asserted in test_model.py (test_ticket_presented_twice, test_policy_agreement,
test_site_activation_rules).
"""
from test_model import *


def attempt(label, fn):
    try:
        print(f"{label}: {fn()}")
    except Reject as e:
        print(f"{label}: refused ({e})")


# --- the same contribution combined twice at the site, before anything is committed
centres, site, dev = world(2, f=1, min_centres=2)
c1, c2 = centres
bind = dev.new_bind()
_, p1 = exchange(dev, c1, 3, SITE_ID + bind)
ticket1 = p1[32:191]
rogue = user(c2)
def forged():
    _, p2 = exchange(rogue, c2, 3, SITE_ID + bind)
    head = (b"\x21" + SITE_ID + bind + mc.u8(1) + mc.u8(mc.SYM) + mc.u8(0) + mc.u8(255) + mc.u8(2)
            + ticket1 + p2[32:191] + rand(32))
    return head + rand(78)
for i in range(2):
    rejects(lambda: site.first_contact(forged()))
print("a ticket presented twice: combiner violations recorded:", len(Env.combine_violations), "(was 1)")
Env.combine_violations.clear()

# --- the two sides commit a refresh and hold different policies
centres, site, dev = world(2, f=1, min_centres=2)
pid = pair(dev, site, centres)
site.min_assurance = 2
print("refresh by a device with an old copy of the site's policy commits:",
      refresh(dev, site, centres, pid, profile=1), "(was True, leaving different policies)")
centres, site, dev = world(2, f=1, min_centres=2, seed=b"fc")
site.min_assurance = 2
attempt("first contact by such a device", lambda: bool(pair(dev, site, centres)))

# --- a site that resends only its newest activation request
c, site, ops = site_world()
add_site_component(c, site, ops[0])
boundary = (Env.now // mc.EPOCH + 1) * mc.EPOCH
Env.now = boundary - 5
comp, sk = fetch(c, ops[1])
req1 = site.component_begin(c.cid, comp, sk, path=2, hop=1)
c.handle_site_activate(req1)
Env.now = boundary + 5
req2 = site.component_begin(c.cid, comp, sk, path=2, hop=1, rebuild=True)
print("newest request alone is refused:", rejects(lambda: c.handle_site_activate(req2)),
      "| resending all of them finishes:", site.component_retry(c.cid, c.handle_site_activate))

# --- the component secret and expiry
c, site, ops = site_world(seed=b"q7")
r = site.component_request(c.cid)
reply = c.handle_site_component_request(r)
Env.now += 2 * mc.COMPONENT_LIFE
attempt("retry two hours later returns the secret", lambda: c.handle_site_component_request(r) == reply)
req = site.component_begin(c.cid, reply[:16], reply[16:], path=1, hop=3, kex=1)
attempt("activation two hours later", lambda: bool(c.handle_site_activate(req)))
print("secret still held by the centre:", holds(c.sites[SITE_ID], reply[16:]), "(was True)")
