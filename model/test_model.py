"""End-to-end, negative and randomized adversarial tests for the concrete model."""
import json
import random
import struct
import sys

import mc
from mc import Centre, Device, Env, H, L, Reject, Site, make_record, rand, reset

SITE_ID = H(L("MC1 site") + b"example.com")[:16]


def audit():
    """No key has sealed two different messages and no combiner input has been reused."""
    assert not Env.violations, Env.violations[:3]
    assert not Env.combine_violations, Env.combine_violations[:3]


def world(n=2, f=0, min_centres=1, dev_level=2, site_level=2, seed=b"t"):
    audit()                                             # of whatever world came before
    reset(seed)
    centres = [Centre(i + 1) for i in range(n)]
    site = Site(SITE_ID, f=f, min_centres=min_centres)
    dev = Device()
    if f is not None:
        dev.tol = {1: f, 2: f}
    dev.learn_site_policy(SITE_ID, site.published_policy())
    dev.operators = site.operators = {c.cid: i + 1 for i, c in enumerate(centres)}      # each centre, its own operator
    for c in centres:
        sc = rand(32)
        c.add_site(SITE_ID, sc, level=site_level)
        site.add_centre(c.cid, sc)
        enrol, seed_ = rand(16), rand(32)
        c.issue(enrol, seed_, level=dev_level)
        dev.activate_finish(c.cid, c.handle_activate(dev.activate_begin(c.cid, enrol, seed_)))
    return centres, site, dev


def exchange(dev, c, rtype=0, payload=b""):
    return dev.response(c.cid, c.handle_exchange(dev.request(c.cid, rtype, payload)))


def tickets(dev, centres):
    bind = dev.new_bind()
    out = {}
    for c in centres:
        status, payload = exchange(dev, c, 3, SITE_ID + bind)
        assert status == 0
        out[c.cid] = payload
    return out


def pair(dev, site, centres, hybrid=1):
    profile = 1 if len(centres) > 1 else 2
    fc = dev.fc_build(SITE_ID, site.identity_hash, tickets(dev, centres), profile=profile, hybrid=hybrid)
    return dev.fc_finish(SITE_ID, site.first_contact(fc), site.identity)


def opener(site, lose=lambda: False):
    def send(msg):
        if lose():
            return None
        try:
            reply = site.handle_open(msg)
        except Reject:
            return None
        return None if lose() else reply
    return send


def in_sync(dev, site, pid):
    return dev.pairings[pid]["PK"] == site.pairings[pid]["PK"] and \
        dev.pairings[pid]["gen"] == site.pairings[pid]["gen"]


class Rogue(Device):
    """A device that applies no policy of its own. It exists to show that the site applies its own."""
    def policy(self, profile):
        return dict(profile=profile, min_centres=1, tolerance=0, min_assurance=0, max_age=0)

    def effective_policy(self, site_id, profile, stored=None):
        return self.policy(profile)

    def count_fits(self, profile, count):
        return True


def rogue_of(dev):
    r = Rogue()
    r.assoc, r._bind, r.operators = dev.assoc, dev._bind, dev.operators
    return r


class Careless(Device):
    """A device that keeps its own policy and checks nothing about a ticket. It exists to show
    that the site checks tickets for itself."""
    def check_ticket(self, *a):
        pass


def careless_of(dev):
    """The same device, with the checks of 7.3 switched off for the next request."""
    d = Careless()
    d.__dict__ = dev.__dict__
    return d


def lying_ticket(c, dev, bind, life=mc.TICKET_LIFE, ahead=0, version=1, head_site=None, head_cid=None,
                 body_bind=None, e_eff=None):
    """A ticket response from a centre that lies. The centre holds the site's ticket key, so its
    ticket opens. Everything it does not lie about is as `Centre._execute` writes it. `e_eff` is
    the epoch it says the site's generation took effect in, where it lies about that."""
    st, a = c.sites[SITE_ID], c.accounts[dev.assoc[c.cid]["acct"]]
    tid, k_c, issued = rand(16), rand(32), Env.now + ahead
    thead = b"\x20" + (head_cid or c.cid) + (head_site or SITE_ID) + mc.u32(st["g"]) + mc.u32(st["E"]) + tid
    rest = a["claim"] + st["claim"] + mc.u32(version) + mc.u64(issued) + mc.u64(issued + life)
    state = mc.u32(0) + mc.u32(st["since"][st["g"]] if e_eff is None else e_eff)
    return k_c + thead + mc.seal(mc.derive(c._site_tk(st), L("MC1 tkt") + tid), mc.Z12, thead,
                                 k_c + (body_bind or bind) + rest) + rest + state


def raw_fc(site, trs, bind, profile, policy=None, refresh_of=mc.Z16, base=0, ar_hash=bytes(32)):
    """A symmetric-only first contact built by hand, with no check made: the ticket responses
    `trs`, a list of (centre, response), go in exactly the order given."""
    cids, blob = [cid for cid, _ in trs], b"".join(tr[32:191] for _, tr in trs)
    policy = policy or dict(profile=profile, min_centres=1, tolerance=0, min_assurance=0, max_age=0)
    ctx = mc.pair_context(site.site_id, bind, profile, mc.SYM, site.identity_hash, cids, blob, 0, 255)
    k = (mc.combine(ctx, [(4, mc.cid16(cid), tr[:32]) for cid, tr in trs])
         if len(set(cids)) == len(cids) else rand(32))  # the combiner itself refuses a centre twice
    head = (b"\x21" + site.site_id + bind + mc.u8(profile) + mc.u8(mc.SYM) + mc.u8(0) + mc.u8(255)
            + mc.u8(len(trs)) + blob + rand(32))
    inner = (mc.u8(policy["profile"]) + mc.u8(policy["min_centres"]) + mc.u8(policy["tolerance"])
             + mc.u8(policy["min_assurance"]) + mc.u16(policy["max_age"]) + refresh_of + mc.u64(base) + ar_hash)
    return head + mc.seal(mc.derive(k, L("MC1 fc req")), mc.Z12, head, inner)


def rejects(fn):
    try:
        fn()
    except Reject:
        return True
    return False


# ------------------------------------------------------------------ tests
def test_end_to_end():
    for n in (1, 2, 3):
        for hybrid in (0, 1):
            centres, site, dev = world(n, f=1 if n > 1 else 0, min_centres=n)
            pid = pair(dev, site, centres, hybrid)
            assert in_sync(dev, site, pid)
            sess = dev.open_session(pid, opener(site))
            out = site.handle_record(make_record(sess, 0, b"hello"))
            assert dev.handle_record(sess, out[0]) == (0, b"hello")
            dev.handle_record(sess, site.handle_record(dev.advance_record(sess))[0])
            assert in_sync(dev, site, pid) and dev.pairings[pid]["gen"] == 1
            sess = dev.open_session(pid, opener(site))
            fc = dev.fc_build(SITE_ID, site.identity_hash, tickets(dev, centres),
                              profile=1 if n > 1 else 2, refresh_pid=pid)
            dev.handle_record(sess, site.handle_record(dev.refresh_record(sess, fc))[0])
            assert in_sync(dev, site, pid) and dev.pairings[pid]["gen"] == 2
            assert len(dev.pairings[pid]["ars"]) == 2 == len(site.pairings[pid]["ars"])
            assert dev.open_session(pid, opener(site)) is not None
    assert not Env.violations


def test_activation():
    reset(b"act")
    c, dev = Centre(1), Device()
    enrol, seed = rand(16), rand(32)
    c.issue(enrol, seed)
    req = dev.activate_begin(c.cid, enrol, seed)
    bad = req[:-1] + bytes([req[-1] ^ 1])
    assert rejects(lambda: c.handle_activate(bad))
    r1 = c.handle_activate(req)
    assert c.handle_activate(req) == r1                 # identical retry, identical response
    assert rejects(lambda: dev.activate_finish(c.cid, r1[:-1] + bytes([r1[-1] ^ 1])))
    dev.activate_finish(c.cid, r1)
    assert exchange(dev, c)[0] == 0
    other = Device()                                    # a second claimant for a used entry
    assert rejects(lambda: c.handle_activate(other.activate_begin(c.cid, enrol, seed)))
    c.issue(b"e" * 16, seed)                            # three bad tags void an entry
    for _ in range(3):
        assert rejects(lambda: c.handle_activate(b"\x03" + c.cid + b"e" * 16 + bytes(99)))
    assert b"e" * 16 not in c.pending


def test_an_account_before_its_first_exchange():
    """6.1 and 6.4. A record's `activated_on` is the day of activation, not of issue. While an
    account is pending, the identical activation request gets the identical response. At the
    first exchange the centre deletes that response, and a repeat is refused. A pending account
    is deleted after 24 hours, and the component is spent."""
    reset(b"pend")
    c, dev = Centre(1), Device()
    enrol, seed = rand(16), rand(32)
    c.issue(enrol, seed, channel=2, subtype=2)          # from a batch: it may wait
    Env.now += 86400                                    # issued one day, activated the next
    req = dev.activate_begin(c.cid, enrol, seed, obs=b"\x02\x02\xff")
    resp = c.handle_activate(req)
    record = resp[49:114]
    assert struct.unpack(">QI", record[53:65]) == (Env.now - 86400, Env.now // 86400)
    Env.now += 86400
    assert c.handle_activate(req) == resp               # a day on, still pending: the same bytes
    dev.activate_finish(c.cid, resp)
    assert exchange(dev, c)[0] == 0
    assert rejects(lambda: c.handle_activate(req))      # the account is active: nothing is kept
    assert not c.act_cache and exchange(dev, c)[0] == 0
    # A response lost for more than a day.
    late, enrol = Device(), rand(16)
    c.issue(enrol, seed)
    req = late.activate_begin(c.cid, enrol, seed)
    resp = c.handle_activate(req)
    acct = resp[1:17]
    Env.now += 86400 + 1
    assert rejects(lambda: c.handle_activate(req))
    assert acct not in c.accounts and not c.act_cache and enrol not in c.pending
    late.activate_finish(c.cid, resp)                   # the device still holds the response
    assert rejects(lambda: c.handle_exchange(late.request(c.cid, 0)))
    # The same, where the first thing the centre sees after the day is the exchange.
    late, enrol = Device(), rand(16)
    c.issue(enrol, seed)
    resp = c.handle_activate(late.activate_begin(c.cid, enrol, seed))
    late.activate_finish(c.cid, resp)
    Env.now += 86400                                    # 24 hours exactly: not yet
    assert rejects(lambda: c.handle_exchange(b"")) and resp[1:17] in c.accounts
    Env.now += 1
    assert rejects(lambda: c.handle_exchange(late.request(c.cid, 0))) and resp[1:17] not in c.accounts
    # An account that made its exchange in time is kept.
    assert exchange(dev, c)[0] == 0


def test_a_scheduled_change_ends_by_the_clock():
    """6.10. A centre issues no component while a change of generation is scheduled. The change
    takes effect at an epoch, and the centre's clock says when it has: not whether a ticket
    happened to be issued since."""
    for tls in (False, True):
        c, site, ops = site_world(seed=b"clock")
        add_site_component(c, site, ops[0])             # generation 1, at once
        add_site_component(c, site, ops[1])             # generation 2, two epochs on
        st = c.sites[SITE_ID]
        assert st["change"] is not None and st["g"] == 1
        assert fetch(c, ops[0]) == 5                    # scheduled: refused
        assert rejects(lambda: c.handle_site_component_request(site.component_request(c.cid)))
        Env.now = st["change"]["E_eff"] * mc.EPOCH - 1  # the last second of the epoch before
        assert fetch(c, ops[0]) == 5 and st["change"] is not None
        Env.now += 1
        if tls:
            c.handle_site_component_request(site.component_request(c.cid))
        else:
            assert fetch(c, ops[0]) != 5
        assert st["change"] is None and st["g"] == 2 and st["pending"] is not None


def test_a_component_waits_only_so_long():
    """6.2, 6.4 and 6.7. An unused component expires: ten minutes for a network component, one
    shown just in time, and a transfer; thirty days at most for a batch or a printed sheet. The
    centre erases the seed then. Expiry comes first among its checks of a component, so nothing
    is counted against one that could no longer be used."""
    for channel, subtype, kex, life in ((3, 0, 1, 600), (2, 1, 255, 600), (2, 4, 255, 600), (1, 0, 255, 600),
                                        (2, 2, 255, 30 * 86400), (2, 3, 255, 30 * 86400)):
        for late in (0, 1):
            reset(b"life")
            c, dev = Centre(1), Device()
            enrol, seed = rand(16), rand(32)
            c.issue(enrol, seed, channel=channel, subtype=subtype, kex=kex)
            Env.now += life + late
            req = dev.activate_begin(c.cid, enrol, seed, obs=bytes((channel, subtype, kex)))
            if late:
                assert rejects(lambda: c.handle_activate(req)) and enrol not in c.pending, (channel, subtype)
            else:
                dev.activate_finish(c.cid, c.handle_activate(req))
    # A transfer waits ten minutes.
    centres, _, old = world(1, seed=b"life-t")
    c = centres[0]
    enrol, t = rand(16), rand(32)
    assert exchange(old, c, 5, enrol + t + b"\x00")[0] == 0 and enrol in c.pending
    Env.now += 601
    assert rejects(lambda: c.handle_activate(Device().activate_begin(c.cid, enrol, t, obs=b"\x04\x00\xff")))
    assert enrol not in c.pending
    # The same for a component added to an account.
    enrol, seed = rand(16), rand(32)
    c.issue(enrol, seed)
    Env.now += 601
    status, _ = old.response(c.cid, c.handle_exchange(old.add_component_request(c.cid, enrol, seed)))
    assert status == 4 and enrol not in c.pending
    # Expired, the seed is gone whoever asks: a wrong tag finds nothing to count against.
    enrol, seed = rand(16), rand(32)
    c.issue(enrol, seed)
    Env.now += 601
    assert rejects(lambda: c.handle_activate(b"\x03" + c.cid + enrol + bytes(99))) and enrol not in c.pending
    # A batch lives as long as its issue record says, and no longer than thirty days.
    enrol, seed = rand(16), rand(32)
    c.issue(enrol, seed, channel=2, subtype=2, life=86400)
    Env.now += 86401
    assert rejects(lambda: c.handle_activate(Device().activate_begin(c.cid, enrol, seed, obs=b"\x02\x02\xff")))
    assert rejects(lambda: c.issue(rand(16), seed, channel=2, subtype=2, life=31 * 86400))
    assert rejects(lambda: c.issue(rand(16), seed, channel=3, subtype=0, kex=1, life=601))


def closing_world(seed):
    centres, site, dev = world(1, seed=seed)
    c = centres[0]
    exchange(dev, c)                                    # the account is in use
    return c, site, dev, dev.assoc[c.cid]["acct"]


def test_closing_an_account():
    """6.5, 6.7 and 6.8. An account closes by its revocation secret, by a retire request, or
    when the account it was moved to makes its first exchange. The chain key is erased at
    once. A retired account keeps its final response for 24 hours, and no other kept thing
    answers anything."""
    # Revocation: the holder of r, over any transport. The answer is the same whatever happened.
    c, site, dev, acct = closing_world(b"close-r")
    r = dev.revocation[c.cid]
    waiting = dev.request(c.cid, 0)                     # a request on its way when the account closes
    for wrong in (mc.revoke_request(c.cid, acct, rand(32)), mc.revoke_request(c.cid, rand(16), r),
                  mc.revoke_request(mc.u16(9), acct, r), mc.revoke_request(c.cid, acct, r)[:-1], b""):
        assert c.handle_revoke(wrong) == b"" and c.accounts[acct]["status"] == "active"
    assert c.handle_revoke(dev.revoke_request(c.cid)) == b""
    a = c.accounts[acct]
    assert (a["status"], a["CK"], a["last_h"], a["last_resp"]) == ("closed", None, None, None)
    assert rejects(lambda: c.handle_exchange(waiting))
    assert c.handle_revoke(dev.revoke_request(c.cid)) == b""       # sent again: the same nothing
    # A revoked account cannot be asked for a ticket, so nothing more is built on it.
    # A new commitment replaces the old: the old secret then closes nothing.
    c, site, dev, acct = closing_world(b"close-rot")
    old_r = dev.revocation[c.cid]
    assert dev.response(c.cid, c.handle_exchange(dev.rotate_request(c.cid)))[0] == 0
    assert dev.revocation[c.cid] != old_r
    c.handle_revoke(mc.revoke_request(c.cid, acct, old_r))
    assert c.accounts[acct]["status"] == "active" and exchange(dev, c)[0] == 0
    assert exchange(dev, c, 6, b"short")[0] == 4
    new_r = dev.revocation[c.cid]
    # A retire request the centre finds malformed closes nothing there. The device has stored
    # a retire request, and to it the account is closed all the same.
    assert exchange(dev, c, 7, b"x")[0] == 4 and c.accounts[acct]["status"] == "active" and c.cid not in dev.assoc
    c.handle_revoke(mc.revoke_request(c.cid, acct, new_r))
    assert c.accounts[acct]["status"] == "closed"
    # An account not yet used can be revoked too, and its kept activation response goes.
    reset(b"close-p")
    c, dev = Centre(1), Device()
    enrol, seed = rand(16), rand(32)
    c.issue(enrol, seed)
    req = dev.activate_begin(c.cid, enrol, seed)
    dev.activate_finish(c.cid, c.handle_activate(req))
    c.handle_revoke(dev.revoke_request(c.cid))
    assert not c.act_cache and rejects(lambda: c.handle_activate(req))
    assert rejects(lambda: c.handle_exchange(dev.request(c.cid, 0)))
    # Retirement: in the channel. The device treats the account as closed from the moment it
    # stores the request, whether or not the answer comes.
    c, site, dev, acct = closing_world(b"close-t")
    tk = tickets(dev, [c])
    req = dev.retire_request(c.cid)
    assert dev.retire_request(c.cid) == req and dev.request(c.cid, 0) == req    # only the stored bytes
    assert rejects(lambda: dev.fc_build(SITE_ID, site.identity_hash, tk, profile=2, hybrid=0))
    resp = c.handle_exchange(req)
    a = c.accounts[acct]
    assert a["status"] == "closed" and a["CK"] is None
    assert c.handle_exchange(req) == resp               # the final response, for a day
    Env.now += 86400
    assert c.handle_exchange(req) == resp
    Env.now += 1
    assert rejects(lambda: c.handle_exchange(req)) and a["last_resp"] is None
    assert dev.response(c.cid, resp) == (0, b"") and c.cid not in dev.assoc
    assert rejects(lambda: dev.fc_build(SITE_ID, site.identity_hash, tk, profile=2, hybrid=0))
    # A retired account's secret has nothing left to close, and its answer is the same.
    assert c.handle_revoke(mc.revoke_request(c.cid, acct, rand(32))) == b""
    # Moving to a new device. The old account closes when the new one makes its first exchange,
    # if that was asked for, and not before.
    for close_old in (0, 1):
        c, site, old, acct = closing_world(b"close-m")
        enrol, t = rand(16), rand(32)
        assert exchange(old, c, 5, enrol + t + bytes([close_old]))[0] == 0
        new = Device()
        new.activate_finish(c.cid, c.handle_activate(new.activate_begin(c.cid, enrol, t, obs=b"\x04\x00\xff")))
        assert c.accounts[acct]["status"] == "active" and exchange(old, c)[0] == 0
        assert exchange(new, c)[0] == 0
        assert c.accounts[acct]["status"] == ("closed" if close_old else "active")
        assert rejects(lambda: c.handle_exchange(old.request(c.cid, 0))) == bool(close_old)
        assert exchange(new, c)[0] == 0
    assert exchange(new, c, 5, rand(16) + t + b"\x02")[0] == 4       # the flag is 0 or 1
    # A transfer nobody has finished dies with the account it came from: the component, and
    # an account made from it that has made no exchange.
    for activated in (False, True):
        c, site, old, acct = closing_world(b"close-v")
        enrol, t = rand(16), rand(32)
        assert exchange(old, c, 5, enrol + t + b"\x01")[0] == 0
        new = Device()
        req = new.activate_begin(c.cid, enrol, t, obs=b"\x04\x00\xff")
        if activated:
            new.activate_finish(c.cid, c.handle_activate(req))
        c.handle_revoke(old.revoke_request(c.cid))
        assert enrol not in c.pending and rejects(lambda: c.handle_activate(req))
        if activated:
            assert rejects(lambda: c.handle_exchange(new.request(c.cid, 0)))
    # One that is finished stands: the new account has a secret of its own.
    c, site, old, acct = closing_world(b"close-s")
    enrol, t = rand(16), rand(32)
    assert exchange(old, c, 5, enrol + t + b"\x00")[0] == 0
    new = Device()
    new.activate_finish(c.cid, c.handle_activate(new.activate_begin(c.cid, enrol, t, obs=b"\x04\x00\xff")))
    assert exchange(new, c)[0] == 0
    c.handle_revoke(old.revoke_request(c.cid))
    assert c.accounts[acct]["status"] == "closed" and exchange(new, c)[0] == 0
    c.handle_revoke(new.revoke_request(c.cid))
    assert rejects(lambda: c.handle_exchange(new.request(c.cid, 0)))


def test_centre_channel():
    centres, _, dev = world(1)
    c = centres[0]
    a, acct = dev.assoc[c.cid], dev.assoc[centres[0].cid]["acct"]
    req = dev.request(c.cid, 0)
    snap = dict(c.accounts[acct])
    assert rejects(lambda: c.handle_exchange(req[:-1] + bytes([req[-1] ^ 1])))
    assert c.accounts[acct] == snap                     # a forged request changes nothing
    r1 = c.handle_exchange(req)
    assert c.handle_exchange(req) == r1                 # lost response: same bytes again
    assert dev.request(c.cid, 3, b"x") == req           # the device cannot build a second request
    assert rejects(lambda: dev.response(c.cid, r1[:-1] + bytes([r1[-1] ^ 1])))
    assert a["n"] == 0
    dev.response(c.cid, r1)
    assert a["n"] == 1 and a["CK"] == c.accounts[acct]["CK"]
    exchange(dev, c)
    assert rejects(lambda: c.handle_exchange(req))      # an old request is refused
    assert a["CK"] == c.accounts[acct]["CK"]


def test_add_component():
    centres, _, dev = world(1)
    c = centres[0]
    acct = dev.assoc[c.cid]["acct"]
    enrol, seed = rand(16), rand(32)
    c.issue(enrol, seed, level=3)
    before = dev.assoc[c.cid]["CK"]
    status, _ = dev.response(c.cid, c.handle_exchange(dev.add_component_request(c.cid, enrol, seed)))
    assert status == 0 and dev.assoc[c.cid]["CK"] == c.accounts[acct]["CK"] != before
    assert dev.assoc[c.cid]["claim"][0] == 3
    c.issue(b"z" * 16, seed)                            # wrong seed: authenticated refusal, still in sync
    status, _ = dev.response(c.cid, c.handle_exchange(dev.add_component_request(c.cid, b"z" * 16, rand(32))))
    assert status == 4 and dev.assoc[c.cid]["CK"] == c.accounts[acct]["CK"]
    assert exchange(dev, c)[0] == 0


# ------------------------------------------------------------------ section 6.10
BOTH = (mc.DRAFT, mc.AGREED)      # the draft as written, and the rules agreed since


def site_world(n_ops=2, op_level=3, seed=b"s", **rules):
    """One centre, a registered site with no association yet, and operators with accounts at the
    centre. With no `rules` the agreed rules apply; pass **mc.DRAFT for the draft as written."""
    audit()
    reset(seed)
    mc.RULES.update(rules)
    c, site, ops = Centre(1), Site(SITE_ID), []
    for _ in range(n_ops):
        ops.append(user(c, op_level))
    c.register_site(SITE_ID, site.identity, operators=[op.assoc[c.cid]["acct"] for op in ops])
    return c, site, ops


def user(c, level=2):
    """A device with one component at the centre: a direct one for level 3, an optical one below."""
    dev = Device()
    enrol, seed_ = rand(16), rand(32)
    channel, subtype = (1, 0) if level == 3 else (2, 1)
    c.issue(enrol, seed_, channel=channel, subtype=subtype, level=level)
    dev.activate_finish(c.cid, c.handle_activate(
        dev.activate_begin(c.cid, enrol, seed_, obs=bytes((channel, subtype, 255)))))
    return dev


def fetch(c, op):
    """An operator asks for a site component in the centre channel. Returns (id, secret) or the status."""
    status, payload = exchange(op, c, 4, SITE_ID)
    return (payload[:16], payload[16:]) if status == 0 else status


def add_site_component(c, site, op, hop=1):
    comp, sk = fetch(c, op)
    site.component_finish(c.cid, c.handle_site_activate(site.component_begin(c.cid, comp, sk, path=2, hop=hop)))


def can_pair(c, site):
    """A new user of centre c tries a first contact with the site."""
    dev = user(c)
    dev.learn_site_policy(SITE_ID, site.published_policy())
    status, payload = exchange(dev, c, 3, SITE_ID + dev.new_bind())
    if status != 0:
        return False
    try:
        fc = dev.fc_build(SITE_ID, site.identity_hash, {c.cid: payload}, profile=2)
        pid = dev.fc_finish(SITE_ID, site.first_contact(fc), site.identity)
    except Reject:
        return False
    return in_sync(dev, site, pid)


def chains_agree(c, site):
    mc.step_site_chain(c.sites[SITE_ID], SITE_ID, Env.now // mc.EPOCH)
    st = site.centres[c.cid]
    mc.step_site_chain(st, SITE_ID, site.now() // mc.EPOCH, keep_prev=True)
    return (c.sites[SITE_ID]["g"], c.sites[SITE_ID]["SC"]) == (st["g"], st["SC"])


def test_site_first_component():
    for rules in BOTH:
        c, site, ops = site_world(**rules)
        assert not can_pair(c, site)                    # no association yet: the centre issues no ticket
        comp, sk = fetch(c, ops[0])
        req = site.component_begin(c.cid, comp, sk, path=2, hop=1)
        resp = c.handle_site_activate(req)
        assert c.handle_site_activate(req) == resp      # a lost response: the same request, the same reply
        assert site.component_begin(c.cid, comp, sk, path=2, hop=1) == req
        site.component_finish(c.cid, resp)
        assert c.sites[SITE_ID]["g"] == 1 and chains_agree(c, site)
        assert c.sites[SITE_ID]["claim"][0] == 2        # one console component: level 2 at most
        assert can_pair(c, site)
        assert fetch(c, user(c)) == 3                   # an account that is not this site's operator
        # a component relayed over SSH counts as a network component
        c, site, ops = site_world(seed=b"ssh", **rules)
        add_site_component(c, site, ops[0], hop=2)
        assert c.sites[SITE_ID]["claim"][0] == 1
        # three wrong tags void a component
        c, site, ops = site_world(seed=b"void", **rules)
        comp, sk = fetch(c, ops[0])
        req = site.component_begin(c.cid, comp, sk, path=2, hop=1)
        bad = req[:-1] + bytes([req[-1] ^ 1])
        for _ in range(3):
            assert rejects(lambda: c.handle_site_activate(bad))
        assert rejects(lambda: c.handle_site_activate(req)) and c.sites[SITE_ID]["pending"] is None


def test_site_generation_change():
    for rules in BOTH:
        c, site, ops = site_world(**rules)
        add_site_component(c, site, ops[0])
        e0 = Env.now // mc.EPOCH
        add_site_component(c, site, ops[1])             # a second operator, at a console
        st = c.sites[SITE_ID]
        assert st["g"] == 1 and st["change"]["E_eff"] == e0 + 2 and st["claim"][0] == 2
        assert fetch(c, ops[0]) == 5                    # no third component while a change is scheduled
        assert can_pair(c, site)                        # generation 1 carries on meanwhile
        Env.now = (e0 + 2) * mc.EPOCH - 10              # ten seconds before the change
        late = user(c)
        late.learn_site_policy(SITE_ID, site.published_policy())
        _, old_ticket = exchange(late, c, 3, SITE_ID + late.new_bind())
        assert struct.unpack(">II", old_ticket[32:][19:27]) == (1, e0 + 1)
        Env.now = (e0 + 2) * mc.EPOCH + 5               # five seconds after
        assert can_pair(c, site) and chains_agree(c, site)
        st = c.sites[SITE_ID]
        assert (st["g"], st["change"], st["claim"][0]) == (2, None, 3)   # two level-3 operators: level 3
        assert site.centres[c.cid]["change"] is None                     # the component secret is gone
        # a ticket issued under the old generation just before the change is still good
        fc = late.fc_build(SITE_ID, site.identity_hash, {c.cid: old_ticket}, profile=2)
        assert in_sync(late, site, late.fc_finish(SITE_ID, site.first_contact(fc), site.identity))
        # the old generation's key is kept for 900 seconds and no longer
        Env.now = (e0 + 2) * mc.EPOCH + 899
        assert site._tk(c.cid, 1, e0 + 1)
        Env.now += 2
        assert rejects(lambda: site._tk(c.cid, 1, e0 + 1))
        assert rejects(lambda: site._tk(c.cid, 1, e0 + 2)) and site._tk(c.cid, 2, e0 + 2)
        assert fetch(c, ops[0]) != 5                    # and a further component may now be requested
        # the same operator twice does not make level 3
        c, site, ops = site_world(seed=b"one-op", **rules)
        add_site_component(c, site, ops[0])
        add_site_component(c, site, ops[0])
        Env.now += 2 * mc.EPOCH
        assert chains_agree(c, site) and c.sites[SITE_ID]["g"] == 2 and c.sites[SITE_ID]["claim"][0] == 2
        # nor do two operators whose own legs are level 2
        c, site, ops = site_world(op_level=2, seed=b"level-2", **rules)
        add_site_component(c, site, ops[0])
        add_site_component(c, site, ops[1])
        Env.now += 2 * mc.EPOCH
        assert chains_agree(c, site) and c.sites[SITE_ID]["claim"][0] == 2
        # three components in a row, each taking effect in its turn
        c, site, ops = site_world(seed=b"three", **rules)
        for i, op in enumerate((ops[0], ops[1], ops[0])):
            add_site_component(c, site, op)
            Env.now += 2 * mc.EPOCH + 7
            assert chains_agree(c, site) and c.sites[SITE_ID]["g"] == i + 1 and can_pair(c, site)


def test_site_component_needs_chain_key():
    """Someone who intercepts a later component cannot activate it without the site's chain key."""
    for rules in BOTH:
        c, site, ops = site_world(**rules)
        add_site_component(c, site, ops[0])
        comp, sk = fetch(c, ops[1])                     # intercepted on its way to the server
        thief = Site(SITE_ID)
        thief.centres[c.cid] = dict(site.centres[c.cid], SC=rand(32), act=None)
        assert rejects(lambda: c.handle_site_activate(thief.component_begin(c.cid, comp, sk, path=2, hop=1)))
        fresh = Site(SITE_ID)                           # or posing as a site with no association
        assert rejects(lambda: c.handle_site_activate(fresh.component_begin(c.cid, comp, sk, path=2, hop=1)))
        # the real site still can, and the thief gained nothing
        site.component_finish(c.cid, c.handle_site_activate(site.component_begin(c.cid, comp, sk, path=2, hop=1)))
        Env.now += 2 * mc.EPOCH
        assert chains_agree(c, site) and can_pair(c, site)


def test_site_new_chain_depends_on_both():
    """The key a later component produces cannot be rebuilt from the component alone, nor from
    the old chain alone. A necessary condition for "secret if either is", not a proof of it."""
    for rules in BOTH:
        c, site, ops = site_world(**rules)
        add_site_component(c, site, ops[0])
        old, e_req = site.centres[c.cid]["SC"], Env.now // mc.EPOCH
        comp, sk = fetch(c, ops[1])
        site.component_finish(c.cid, c.handle_site_activate(site.component_begin(c.cid, comp, sk, path=2, hop=1)))
        ch = dict(c.sites[SITE_ID]["change"])           # the transcript and the two secret inputs
        Env.now = ch["E_eff"] * mc.EPOCH + 1
        assert chains_agree(c, site)
        real = c.sites[SITE_ID]["SC"]

        def rebuild(chain_at_request, secret):
            guess = dict(ch, sk=secret)
            if rules["mix_value"]:
                guess["mix"] = mc.site_mix(chain_at_request, comp)
                return mc.changed_chain(guess, SITE_ID, None)
            nxt = chain_at_request
            for _ in range(ch["E_eff"] - e_req):
                nxt = mc.derive(nxt, L("MC1 site epoch"))
            return mc.changed_chain(guess, SITE_ID, nxt)

        log = dict(Env.combine_log)                     # these are an attacker's computations,
        assert rebuild(old, sk) == real                 # not uses of the combiner by the protocol
        assert rebuild(rand(32), sk) != real            # the component alone is not enough
        assert rebuild(old, rand(32)) != real           # nor is the old chain alone
        Env.combine_log = log
        Env.combine_violations.clear()


def test_site_epoch_boundary():
    """Review 3, item B1. A later component's activation request that straddles an hour boundary."""
    def setup(**rules):
        c, site, ops = site_world(**rules)
        add_site_component(c, site, ops[0])
        boundary = (Env.now // mc.EPOCH + 1) * mc.EPOCH
        return c, site, ops, boundary
    # --- the draft as written
    c, site, ops, boundary = setup(**mc.DRAFT)
    Env.now = boundary - 1
    comp, sk = fetch(c, ops[1])
    req = site.component_begin(c.cid, comp, sk, path=2, hop=1)      # sent at xx:59:59
    Env.now = boundary + 1                                          # arrives at xx:00:01
    for _ in range(3):                                              # the stored request is resent unchanged
        assert rejects(lambda: c.handle_site_activate(req))
    assert c.sites[SITE_ID]["pending"] is None                      # FAULT: the component is void
    c, site, ops, boundary = setup(**mc.DRAFT)
    site.skew = 2                                                   # the site's clock is two seconds fast
    Env.now = boundary - 1
    comp, sk = fetch(c, ops[1])
    assert rejects(lambda: c.handle_site_activate(site.component_begin(c.cid, comp, sk, path=2, hop=1)))  # FAULT
    # --- agreed: the request names its epoch, the centre accepts its own or the next
    c, site, ops, boundary = setup()
    Env.now = boundary - 1
    comp, sk = fetch(c, ops[1])
    req = site.component_begin(c.cid, comp, sk, path=2, hop=1)
    Env.now = boundary + 1
    assert rejects(lambda: c.handle_site_activate(req))
    assert c.sites[SITE_ID]["pending"]["fails"] == 0                # refused, and not counted against it
    req2 = site.component_begin(c.cid, comp, sk, path=2, hop=1, rebuild=True)   # its clock has moved on: a new request
    assert req2 != req and site.component_requests(c.cid) == [req, req2]        # and the old one is kept
    site.component_finish(c.cid, c.handle_site_activate(req2))
    Env.now += 2 * mc.EPOCH
    assert chains_agree(c, site) and c.sites[SITE_ID]["g"] == 2 and can_pair(c, site)
    c, site, ops, boundary = setup()
    site.skew = 2                                                   # the request names the centre's next epoch
    Env.now = boundary - 1
    comp, sk = fetch(c, ops[1])
    site.component_finish(c.cid, c.handle_site_activate(site.component_begin(c.cid, comp, sk, path=2, hop=1)))
    Env.now += 3 * mc.EPOCH + 60                                    # a moment when both clocks are in one hour
    assert chains_agree(c, site) and c.sites[SITE_ID]["g"] == 2 and can_pair(c, site)


def test_site_rebuilt_request():
    """Found while checking the agreed rules. A site that builds a second activation request
    must keep the first: the centre may accept either."""
    c, site, ops = site_world()
    add_site_component(c, site, ops[0])
    boundary = (Env.now // mc.EPOCH + 1) * mc.EPOCH
    site.skew = 5                                                   # the site's clock is five seconds fast
    Env.now = boundary - 10
    comp, sk = fetch(c, ops[1])
    req1 = site.component_begin(c.cid, comp, sk, path=2, hop=1)     # built in the old hour, and delayed
    assert site.component_begin(c.cid, comp, sk, path=2, hop=1, rebuild=True) == req1   # too soon to rebuild
    Env.now = boundary - 3                                          # the site's clock crosses the hour
    req2 = site.component_begin(c.cid, comp, sk, path=2, hop=1, rebuild=True)
    assert req2 != req1
    c.handle_site_activate(req1)                                    # the delayed one arrives first: accepted
    assert rejects(lambda: c.handle_site_activate(req2))            # the new one is too late
    assert site.component_retry(c.cid, c.handle_site_activate)      # the site resends all it has sent
    Env.now += 3 * mc.EPOCH + 60                                    # a moment when both clocks are in one hour
    assert chains_agree(c, site) and c.sites[SITE_ID]["g"] == 2 and can_pair(c, site)


def holds(obj, secret):
    """Does this piece of stored state contain the secret anywhere?"""
    if isinstance(obj, (bytes, bytearray)):
        return secret in obj
    if isinstance(obj, dict):
        return any(holds(v, secret) for v in obj.values())
    if isinstance(obj, (list, tuple, set)):
        return any(holds(v, secret) for v in obj)
    return False


def test_site_activation_rules():
    """Review 4: the rules around retrying, keeping and forgetting."""
    # --- the centre accepted the first request and its response was lost; the site has since
    #     built a second. Resending only the newest gets nowhere. Resending all of them works.
    c, site, ops = site_world()
    add_site_component(c, site, ops[0])
    boundary = (Env.now // mc.EPOCH + 1) * mc.EPOCH
    Env.now = boundary - 5
    comp, sk = fetch(c, ops[1])
    req1 = site.component_begin(c.cid, comp, sk, path=2, hop=1)
    c.handle_site_activate(req1)
    Env.now = boundary + 5
    req2 = site.component_begin(c.cid, comp, sk, path=2, hop=1, rebuild=True)
    assert rejects(lambda: c.handle_site_activate(req2))
    assert site.component_retry(c.cid, c.handle_site_activate)
    assert site.centres[c.cid]["act"] is None                       # the secret and the derived value are gone
    assert holds(c.sites[SITE_ID]["change"], sk) and not holds(site.centres[c.cid]["act"], sk)
    Env.now += 2 * mc.EPOCH
    assert chains_agree(c, site) and can_pair(c, site)
    assert not holds(c.sites[SITE_ID], sk) and not holds(site.centres[c.cid], sk)   # nor does either end keep it
    # --- the centre keeps its response until this site activates a later component
    assert c.handle_site_activate(req1)                             # still there, hours later
    add_site_component(c, site, ops[0])
    assert rejects(lambda: c.handle_site_activate(req1))            # replaced by the next one
    # --- a site stops building new requests once the centre has dropped the component
    c, site, ops = site_world(seed=b"limit")
    add_site_component(c, site, ops[0])
    comp, sk = fetch(c, ops[1])
    req = site.component_begin(c.cid, comp, sk, path=2, hop=1)
    Env.now += mc.EPOCH
    assert site.component_begin(c.cid, comp, sk, path=2, hop=1, rebuild=True) != req
    Env.now += mc.COMPONENT_LIFE + mc.EPOCH
    assert len(site.component_requests(c.cid)) == 2
    site.component_begin(c.cid, comp, sk, path=2, hop=1, rebuild=True)
    assert len(site.component_requests(c.cid)) == 2                 # no third
    # --- an unused component expires, whichever message looks at it next
    c, site, ops = site_world(seed=b"expiry")
    r = site.component_request(c.cid)
    reply = c.handle_site_component_request(r)
    Env.now += mc.COMPONENT_LIFE + 1
    assert rejects(lambda: c.handle_site_component_request(r))      # a retry no longer returns the secret
    assert not holds(c.sites[SITE_ID], reply[16:])
    c, site, ops = site_world(seed=b"expiry-2")
    comp, sk = fetch(c, ops[0])
    req = site.component_begin(c.cid, comp, sk, path=2, hop=1)
    Env.now += mc.COMPONENT_LIFE + 1
    assert rejects(lambda: c.handle_site_activate(req)) and c.sites[SITE_ID]["pending"] is None
    # --- the stored reply does not outlive the component
    c, site, ops = site_world(seed=b"cleanup")
    r = site.component_request(c.cid)
    reply = c.handle_site_component_request(r)
    assert holds(c.sites[SITE_ID], reply[16:])
    site.component_finish(c.cid, c.handle_site_activate(site.component_begin(c.cid, reply[:16], reply[16:], path=1, hop=3, kex=1)))
    assert not holds(c.sites[SITE_ID], reply[16:])                  # used: neither the reply nor the secret remains
    # --- a retry must arrive over the key exchange the first attempt used
    c, site, ops = site_world(seed=b"kex")
    r = site.component_request(c.cid)
    reply = c.handle_site_component_request(r, kex=1)
    assert rejects(lambda: c.handle_site_component_request(r, kex=0))
    assert c.handle_site_component_request(r, kex=1) == reply
    lied = site.component_begin(c.cid, reply[:16], reply[16:], path=1, hop=3, kex=0)   # and the site must report it truly
    assert rejects(lambda: c.handle_site_activate(lied)) and c.sites[SITE_ID]["pending"]["fails"] == 0
    # --- the order of checks. Without the component secret: stopped at the tag, and counted.
    c, site, ops = site_world(seed=b"order")
    add_site_component(c, site, ops[0])
    boundary = (Env.now // mc.EPOCH + 1) * mc.EPOCH
    Env.now = boundary - 1
    comp, sk = fetch(c, ops[1])
    req = site.component_begin(c.cid, comp, sk, path=2, hop=1)
    Env.now = boundary + 1                                          # the request now names a past epoch
    forged = req[:-1] + bytes([req[-1] ^ 1])
    assert rejects(lambda: c.handle_site_activate(forged)) and c.sites[SITE_ID]["pending"]["fails"] == 1
    for _ in range(5):                                              # with the secret and a stale epoch: refused,
        assert rejects(lambda: c.handle_site_activate(req))         # as often as you like, and never counted
    assert c.sites[SITE_ID]["pending"]["fails"] == 1
    # With the secret and no chain key: three tries at the proof, then the component is void.
    c, site, ops = site_world(seed=b"order-2")
    add_site_component(c, site, ops[0])
    comp, sk = fetch(c, ops[1])
    for _ in range(3):
        thief = Site(SITE_ID)
        thief.centres[c.cid] = dict(site.centres[c.cid], SC=rand(32), act=None)
        assert rejects(lambda: c.handle_site_activate(thief.component_begin(c.cid, comp, sk, path=2, hop=1)))
    assert c.sites[SITE_ID]["pending"] is None


def test_site_component_request_replay():
    """Review 3, item B3, and the same fault without an attacker: a lost reply on the TLS path."""
    # --- the draft as written
    c, site, ops = site_world(**mc.DRAFT)
    r = site.component_request(c.cid)
    c.handle_site_component_request(r)                              # the reply is lost
    assert rejects(lambda: c.handle_site_component_request(r))      # FAULT: the retry is refused
    assert fetch(c, ops[0]) == 5                                    # FAULT: and operators are locked out
    Env.now += 10 * 86400
    assert fetch(c, ops[0]) == 5                                    # FAULT: for good
    c, site, ops = site_world(seed=b"replay", **mc.DRAFT)
    r = site.component_request(c.cid)
    reply = c.handle_site_component_request(r)
    site.component_finish(c.cid, c.handle_site_activate(site.component_begin(c.cid, reply[:16], reply[16:], path=1, hop=3, kex=1)))
    assert c.sites[SITE_ID]["claim"][0] == 1 and can_pair(c, site)  # a TLS component: level 1
    exchange(ops[0], c)                                             # the operator's account is in use
    Env.now += 30 * 86400
    c.handle_site_component_request(r)                              # FAULT: a month-old request, replayed
    assert fetch(c, ops[0]) == 5                                    # FAULT: locks the operators out
    # --- agreed: dated, labelled, single use, and answered identically on retry
    c, site, ops = site_world()
    r = site.component_request(c.cid)
    reply = c.handle_site_component_request(r)                      # the reply is lost
    assert c.handle_site_component_request(r) == reply              # the retry gets the same reply
    site.component_finish(c.cid, c.handle_site_activate(site.component_begin(c.cid, reply[:16], reply[16:], path=1, hop=3, kex=1)))
    assert rejects(lambda: c.handle_site_component_request(r))      # replayed after use
    exchange(ops[0], c)                                             # the operator's account is in use
    Env.now += 30 * 86400
    assert rejects(lambda: c.handle_site_component_request(r))      # and a month later
    assert fetch(c, ops[0]) != 5 and can_pair(c, site)
    # a component nobody activates stops blocking after an hour
    c, site, ops = site_world(seed=b"expire")
    c.handle_site_component_request(site.component_request(c.cid))
    assert fetch(c, ops[0]) == 5
    Env.now += mc.COMPONENT_LIFE + 1
    assert fetch(c, ops[0]) != 5


def test_site_late_activation_response():
    """Found while modelling. The response to a later component arrives after it took effect."""
    def run(hours, **rules):
        c, site, ops = site_world(**rules)
        add_site_component(c, site, ops[0])
        comp, sk = fetch(c, ops[1])
        held = site.centres[c.cid]["SC"]                            # the chain key at the time of asking
        req = site.component_begin(c.cid, comp, sk, path=2, hop=1)
        c.handle_site_activate(req)                                 # the response is lost
        Env.now += hours * mc.EPOCH                                 # the server is out of reach
        assert not can_pair(c, site)                                # the centre has moved to generation 2
        return c, site, ops, req, held
    # --- the draft as written
    c, site, ops, req, _ = run(3, **mc.DRAFT)
    resp = c.handle_site_activate(req)                              # the retry gets the stored response
    assert rejects(lambda: site.component_finish(c.cid, resp))      # FAULT: the site cannot use it
    assert not can_pair(c, site)
    site.component_abandon(c.cid)                                   # and it cannot add another component,
    comp, sk = fetch(c, ops[0])                                     # because the centre's chain has moved on
    assert rejects(lambda: c.handle_site_activate(site.component_begin(c.cid, comp, sk, path=2, hop=1)))
    assert not can_pair(c, site)                                    # FAULT: the association is dead
    # --- rejected alternative: the site keeps the chain key it held when it asked
    c, site, ops, req, held = run(3, **dict(mc.DRAFT, keep_chain_base=True))
    assert site.centres[c.cid]["act"]["tries"][0]["base"][1] == held
    site.component_finish(c.cid, c.handle_site_activate(req))       # it works, at the price of holding that key
    assert chains_agree(c, site) and c.sites[SITE_ID]["g"] == 2 and can_pair(c, site)
    # --- agreed: the change is mixed with a value derived from that chain key, and the site holds
    #     only the derived value. It recovers however late the response is.
    for hours in (2, 3, 50):
        c, site, ops, req, held = run(hours)
        kept = site.centres[c.cid]["act"]["tries"][0]
        assert held not in kept.values() and kept["base"] is None   # no chain key is being held
        assert held not in site.centres[c.cid]["act"].values()
        assert kept["mix"] not in (held, mc.derive(held, L("MC1 site epoch")),
                                   mc.derive(held, L("MC1 ticket") + mc.u32(1)))
        site.component_finish(c.cid, c.handle_site_activate(req))
        assert chains_agree(c, site) and c.sites[SITE_ID]["g"] == 2 and can_pair(c, site)
        assert site.centres[c.cid]["act"] is None and site.centres[c.cid]["change"] is None
    # the response arrives in the very hour the change took effect: a ticket from just before
    # the change is still good, and so is a new one
    c, site, ops = site_world(seed=b"same-hour")
    add_site_component(c, site, ops[0])
    e0 = Env.now // mc.EPOCH
    comp, sk = fetch(c, ops[1])
    req = site.component_begin(c.cid, comp, sk, path=2, hop=1)
    c.handle_site_activate(req)                                     # the response is lost
    Env.now = (e0 + 2) * mc.EPOCH - 10
    early = user(c)
    early.learn_site_policy(SITE_ID, site.published_policy())
    _, old_ticket = exchange(early, c, 3, SITE_ID + early.new_bind())
    Env.now = (e0 + 2) * mc.EPOCH + 30
    site.component_finish(c.cid, c.handle_site_activate(req))
    fc = early.fc_build(SITE_ID, site.identity_hash, {c.cid: old_ticket}, profile=2)
    assert in_sync(early, site, early.fc_finish(SITE_ID, site.first_contact(fc), site.identity))
    assert chains_agree(c, site) and can_pair(c, site)


def test_site_clock_behind():
    """Found while modelling. Not fixed: a site whose clock is slow refuses new-epoch tickets."""
    c, site, ops = site_world()
    add_site_component(c, site, ops[0])
    site.skew = -5
    Env.now = (Env.now // mc.EPOCH + 1) * mc.EPOCH + 1              # one second into the centre's new hour
    assert not can_pair(c, site)                                    # the ticket names an epoch the site is not in yet
    Env.now += 5
    assert can_pair(c, site)


def test_transfer():
    centres, _, old = world(1)
    c = centres[0]
    enrol, t = rand(16), rand(32)
    assert exchange(old, c, 5, enrol + t + b"\x01")[0] == 0
    new = Device()
    new.activate_finish(c.cid, c.handle_activate(new.activate_begin(c.cid, enrol, t, obs=b"\x04\x00\xff")))
    assert exchange(new, c)[0] == 0
    # 6.7: a transfer makes an entry of its own. It does not write over one the centre holds,
    # another device's transfer or a component an introducer issued.
    centres, _, old = world(1, seed=b"transfer twice")
    c = centres[0]
    other = user(c, 2)
    enrol, t = rand(16), rand(32)
    assert exchange(old, c, 5, enrol + t + b"\x00")[0] == 0
    held = dict(c.pending[enrol])
    assert exchange(other, c, 5, enrol + rand(32) + b"\x00")[0] == 4 and c.pending[enrol] == held
    assert exchange(old, c, 5, enrol + rand(32) + b"\x01")[0] == 4 and c.pending[enrol] == held
    new = Device()
    new.activate_finish(c.cid, c.handle_activate(new.activate_begin(c.cid, enrol, t, obs=b"\x04\x00\xff")))
    assert exchange(new, c)[0] == 0 and old.assoc[c.cid]["acct"] in c.accounts     # and it was not asked to close


def test_first_contact_rules():
    centres, site, dev = world(2, f=1, min_centres=2)
    tk = tickets(dev, centres)
    fc = dev.fc_build(SITE_ID, site.identity_hash, tk, profile=1)
    r1 = site.first_contact(fc)
    assert site.first_contact(fc) == r1                 # retry returns the stored bytes
    assert len(site.pairings) == 1
    # a different request reusing a ticket is refused
    dev2 = Device(); dev2.assoc, dev2.tol, dev2._bind, dev2.operators = dev.assoc, {1: 1, 2: 1}, dev._bind, dev.operators
    dev2.learn_site_policy(SITE_ID, site.published_policy())
    fc2 = dev2.fc_build(SITE_ID, site.identity_hash, tk, profile=1)
    assert fc2 != fc and rejects(lambda: site.first_contact(fc2))
    # That second request was sealed under the first one's key, which an honest device never does:
    # it stores a request before sending and only ever resends those bytes. The audit saw it.
    assert len(Env.violations) == 1
    Env.violations.clear()
    # no downgrade: profile F with one ticket, or a flipped profile byte
    centres, site, dev = world(2, f=1, min_centres=2)
    tk = tickets(dev, centres)
    one = {centres[0].cid: tk[centres[0].cid]}
    assert rejects(lambda: dev.fc_build(SITE_ID, site.identity_hash, one, profile=1))    # the device will not
    bad = rogue_of(dev).fc_build(SITE_ID, site.identity_hash, one, profile=1)
    assert rejects(lambda: site.first_contact(bad))                                      # nor will the site
    dev.fc.clear()
    fc = dev.fc_build(SITE_ID, site.identity_hash, tk, profile=1)
    flipped = fc[:49] + b"\x02" + fc[50:]
    assert rejects(lambda: site.first_contact(flipped))
    # a forged generation number is silently refused and the site keeps working
    forged = fc[:54 + 19] + struct.pack(">I", 999) + fc[54 + 23:]
    assert rejects(lambda: site.first_contact(forged))
    pid = dev.fc_finish(SITE_ID, site.first_contact(fc), site.identity)
    assert in_sync(dev, site, pid)
    # a site that requires two centres refuses a single-centre request, whatever profile it names
    centres, site, dev = world(2, f=1, min_centres=2)
    tk = tickets(dev, centres)
    one = {centres[0].cid: tk[centres[0].cid]}
    bad = rogue_of(dev).fc_build(SITE_ID, site.identity_hash, one, profile=2)
    assert rejects(lambda: site.first_contact(bad))
    # a device that knows the site's policy does not even ask
    assert rejects(lambda: dev.fc_build(SITE_ID, site.identity_hash, one, profile=2))
    # a device whose own policy is federated will not build a single-centre request
    dev.fc.clear()
    dev.profile_floor, dev.min_centres = 1, 2
    assert rejects(lambda: dev.fc_build(SITE_ID, site.identity_hash, one, profile=2))
    assert rejects(lambda: dev.fc_build(SITE_ID, site.identity_hash, one, profile=1))
    # a wrong identity key is caught by the device
    centres, site, dev = world(1)
    fc = dev.fc_build(SITE_ID, site.identity_hash, tickets(dev, centres))
    assert rejects(lambda: dev.fc_finish(SITE_ID, site.first_contact(fc), rand(32)))


def asked_again(with_rule, **other):
    """A device has built a request for a pairing under profile T, in hybrid mode, and waits for
    the answer. Its application asks again with one thing changed. Returns the profile and the
    mode of the pairing made, or the reason nothing is built."""
    centres, site, dev = world(2, seed=b"again")
    mc.RULES["retry_terms"] = with_rule
    terms = dict(dict(identity_hash=site.identity_hash, profile=2, hybrid=1), **other)
    first = dev.fc_build(SITE_ID, site.identity_hash, tickets(dev, centres[:1]), profile=2, hybrid=1)
    try:
        again = dev.fc_build(SITE_ID, terms["identity_hash"], tickets(dev, centres), profile=terms["profile"],
                             hybrid=terms["hybrid"])
    except Reject as e:
        return str(e)
    assert again == first
    pid = dev.fc_finish(SITE_ID, site.first_contact(again), site.identity)
    return dev.pairings[pid]["policy"]["profile"], dev.pairings[pid]["mode"]


def test_a_request_asked_for_again():
    """7.5: a request is stored before it is sent, and sent again unchanged. The one stored is
    the one the site answers, so asking again under other terms gets the old terms."""
    waiting = "a request is waiting under other terms"
    assert asked_again(with_rule=False, profile=1) == (2, mc.HYBRID)        # FAULT: asked for F, and paired under T
    assert asked_again(with_rule=True, profile=1) == waiting
    assert asked_again(with_rule=False, hybrid=0) == (2, mc.HYBRID)         # FAULT: asked for no key exchange, and one is made
    assert asked_again(with_rule=True, hybrid=0) == waiting
    assert asked_again(with_rule=True, identity_hash=rand(32)) == waiting
    assert asked_again(with_rule=True) == (2, mc.HYBRID)                    # the same terms: the same request


def test_ticket_presented_twice():
    """Review 4. A dishonest centre presents an honest centre's ticket twice, each time beside a
    different ticket of its own. The site must never combine one contribution twice under one
    context with different companions."""
    centres, site, dev = world(2, f=1, min_centres=2)
    c1, c2 = centres
    bind = dev.new_bind()
    _, p1 = exchange(dev, c1, 3, SITE_ID + bind)        # the honest centre's ticket, later seen on the wire
    ticket1 = p1[32:191]
    rogue = user(c2)                                    # the dishonest centre mints as many as it likes

    def forged():
        _, p2 = exchange(rogue, c2, 3, SITE_ID + bind)
        head = (b"\x21" + SITE_ID + bind + mc.u8(1) + mc.u8(mc.SYM) + mc.u8(0) + mc.u8(255) + mc.u8(2)
                + ticket1 + p2[32:191] + rand(32))
        return head + rand(78)                          # a sealed part it cannot make valid

    for _ in range(3):
        assert rejects(lambda: site.first_contact(forged()))
    assert not site.replay                              # nothing was committed, so nothing is marked used
    audit()                                             # and the combiner's condition still holds
    # 7.4: the context names the tickets. Since Draft 0.7 the combiner does not depend on that
    # (5.3). The context keeps it, so that the root stays tied to the tickets as they were sent.
    args = (SITE_ID, bind, 1, mc.SYM, site.identity_hash, [c1.cid, c2.cid])
    assert mc.pair_context(*args, ticket1 + b"a", 0, 255) != mc.pair_context(*args, ticket1 + b"b", 0, 255)
    # the honest device's own request, with the same ticket, still goes through
    _, p2 = exchange(dev, c2, 3, SITE_ID + bind)
    fc = dev.fc_build(SITE_ID, site.identity_hash, {c1.cid: p1, c2.cid: p2}, profile=1)
    assert in_sync(dev, site, dev.fc_finish(SITE_ID, site.first_contact(fc), site.identity))


def test_lying_centre():
    centres, site, dev = world(2, f=1, min_centres=2, dev_level=2, site_level=2)
    centres[1].sites[SITE_ID]["claim"] = mc.claim(0)    # honest centre: nothing counts
    centres[0].sites[SITE_ID]["claim"] = mc.claim(3)    # lying centre: claims the best
    tk = tickets(dev, centres)                          # the device evaluates for itself and stops
    assert rejects(lambda: dev.fc_build(SITE_ID, site.identity_hash, tk, profile=1, hybrid=0))
    dev.min_assurance = 0                               # a device with no floor of its own, holding
    dev.site_policy[SITE_ID]["min_assurance"] = 0       # a wrong copy of the site's policy, still sends
    fc = dev.fc_build(SITE_ID, site.identity_hash, tk, profile=1, hybrid=0)
    assert rejects(lambda: site.first_contact(fc))      # (f+1)-th best is 0, below the site's floor
    assert mc.evaluate([(mc.claim(3), mc.claim(3)), (mc.claim(0), mc.claim(0))], 0, 1, 2, 0, (), (1, 2)) == 3
    assert mc.evaluate([(mc.claim(3), mc.claim(3)), (mc.claim(0), mc.claim(0))], 0, 1, 2, 1, (), (1, 2)) == 0
    assert mc.evaluate([(mc.claim(1, 0, 2), mc.claim(2))], 0, 1, 2, 0, (), (1,)) == 1
    assert mc.evaluate([(mc.claim(1, 0, 2), mc.claim(2))], 0, 1, 0, 0, (), (1,)) == 0   # after a break
    # a device refuses a claim above what it knows about itself
    centres, site, dev = world(1)
    centres[0].accounts[dev.assoc[centres[0].cid]["acct"]]["claim"] = mc.claim(3)
    tk = tickets(dev, centres)
    dev.assoc[centres[0].cid]["claim"] = mc.claim(2)
    assert rejects(lambda: dev.fc_build(SITE_ID, site.identity_hash, tk))


def test_active_single_centre():
    """A lone centre that knows the contribution tries to sit in the middle of first contact."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
    centres, site, dev = world(1)
    fc = dev.fc_build(SITE_ID, site.identity_hash, tickets(dev, centres), profile=2, hybrid=1)
    st = dev.fc[SITE_ID]
    # The centre knows k_c and every public field, so it can compute the request key.
    k_req = mc.derive(st["k_c_root"], L("MC1 fc req"))
    head, sealed = fc[:-78], fc[-78:]
    inner = mc.unseal(k_req, mc.Z12, head, sealed)
    evil = X25519PrivateKey.from_private_bytes(rand(32))
    evil_pub = evil.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    forged_head = head[:-32] + evil_pub                  # swap in the centre's own share
    forged = forged_head + mc.AESGCMSIV(k_req).encrypt(mc.Z12, inner, forged_head)
    resp = site.first_contact(forged)                    # the site cannot tell
    assert rejects(lambda: dev.fc_finish(SITE_ID, resp, site.identity))   # the device can
    assert not dev.pairings
    # The centre goes all the way: it opens the site's response with the key it shares with the
    # site, then builds a response for the device around a second share of its own, naming the
    # device's real request. It can do everything except sign.
    rhead_s, n = resp[:161], struct.unpack(">H", resp[161:163])[0]
    pid, site_eph, sig = rhead_s[1:17], rhead_s[129:], resp[163 + n:]
    bind16 = st["bind"][:16]
    k0_site = mc.combine(st["ctx"] + evil_pub + site_eph,
                         [(8, bind16, st["k_c_root"]), (5, mc.Z16, evil.exchange(X25519PublicKey.from_public_bytes(site_eph)))])
    ar = mc.unseal(mc.derive(k0_site, L("MC1 fc resp")), mc.Z12, rhead_s, resp[163:163 + n])
    evil2 = X25519PrivateKey.from_private_bytes(rand(32))
    evil2_pub = evil2.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    rhead_d = rhead_s[:49] + H(fc) + rhead_s[113:129] + evil2_pub
    k0_dev = mc.combine(st["ctx"] + st["dev_eph"] + evil2_pub,
                        [(8, bind16, st["k_c_root"]), (5, mc.Z16, evil2.exchange(X25519PublicKey.from_public_bytes(st["dev_eph"])))])
    body = rhead_d + mc.u16(len(ar) + 16) + mc.AESGCMSIV(mc.derive(k0_dev, L("MC1 fc resp"))).encrypt(mc.Z12, ar, rhead_d)
    assert rejects(lambda: dev.fc_finish(SITE_ID, body + sig, site.identity))    # the site's signature is for another head
    assert not dev.pairings
    # The signature is the only thing in the way: with the site's signing key the same response
    # is accepted, and the centre holds the pair key.
    stolen = mc.sig_stub(site.identity, mc.fc_sig_message(rhead_d, ar))
    pid2 = dev.fc_finish(SITE_ID, body + stolen, site.identity)
    assert dev.pairings[pid2]["PK"] == mc.derive(k0_dev, L("MC1 pair chain") + pid + H(ar))
    # The fourth review's trace. Suppose the key exchange is broken as well, so the centre also
    # learns the device's ephemeral secret. It keeps the site's own share, which the signature
    # covers, and seals a response under the key the device will compute. The response names the
    # device's request, but the site signed for the centre's altered one. The signature covers the
    # hash of the request, so the device still refuses.
    centres, site, dev = world(1, seed=b"kex-broken")
    fc = dev.fc_build(SITE_ID, site.identity_hash, tickets(dev, centres), profile=2, hybrid=1)
    st = dev.fc[SITE_ID]
    k_req = mc.derive(st["k_c_root"], L("MC1 fc req"))
    head, inner = fc[:-78], mc.unseal(k_req, mc.Z12, fc[:-78], fc[-78:])
    evil = X25519PrivateKey.from_private_bytes(rand(32))
    evil_pub = evil.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    other_head = head[:-64] + rand(32) + evil_pub        # a different request built on the same ticket
    other = other_head + mc.AESGCMSIV(k_req).encrypt(mc.Z12, inner, other_head)
    resp = site.first_contact(other)
    rhead_s, n = resp[:161], struct.unpack(">H", resp[161:163])[0]
    pid, site_eph, sig = rhead_s[1:17], rhead_s[129:], resp[163 + n:]
    k0_site = mc.combine(st["ctx"] + evil_pub + site_eph,
                         [(8, st["bind"][:16], st["k_c_root"]), (5, mc.Z16, evil.exchange(X25519PublicKey.from_public_bytes(site_eph)))])
    ar = mc.unseal(mc.derive(k0_site, L("MC1 fc resp")), mc.Z12, rhead_s, resp[163:163 + n])
    broken = X25519PrivateKey.from_private_bytes(st["priv"]).exchange(X25519PublicKey.from_public_bytes(site_eph))
    k0_dev = mc.combine(st["ctx"] + st["dev_eph"] + site_eph, [(8, st["bind"][:16], st["k_c_root"]), (5, mc.Z16, broken)])
    rhead_d = rhead_s[:49] + H(fc) + rhead_s[113:]       # the site's share is kept; only the request hash changes
    body = rhead_d + mc.u16(len(ar) + 16) + mc.AESGCMSIV(mc.derive(k0_dev, L("MC1 fc resp"))).encrypt(mc.Z12, ar, rhead_d)
    assert rejects(lambda: dev.fc_finish(SITE_ID, body + sig, site.identity))
    assert not dev.pairings
    Env.combine_violations.clear()                       # the attacker's own combiner calls are not the protocol's
    # Passive case: the honest exchange completes, and the pair key is not what the
    # centre could derive from the contribution alone.
    centres, site, dev = world(1, seed=b"passive")
    fc = dev.fc_build(SITE_ID, site.identity_hash, tickets(dev, centres), profile=2, hybrid=1)
    k_c_root = dev.fc[SITE_ID]["k_c_root"]
    resp = site.first_contact(fc)
    pid = dev.fc_finish(SITE_ID, resp, site.identity)
    ar = dev.pairings[pid]["ars"][0]
    centre_guess = mc.derive(k_c_root, L("MC1 pair chain") + pid + H(ar))
    assert dev.pairings[pid]["PK"] != centre_guess
    # Without the hybrid input the centre's guess is exactly right.
    centres, site, dev = world(1, seed=b"symmetric")
    fc = dev.fc_build(SITE_ID, site.identity_hash, tickets(dev, centres), profile=2, hybrid=0)
    k_c_root = dev.fc[SITE_ID]["k_c_root"]
    pid = dev.fc_finish(SITE_ID, site.first_contact(fc), site.identity)
    ar = dev.pairings[pid]["ars"][0]
    assert dev.pairings[pid]["PK"] == mc.derive(k_c_root, L("MC1 pair chain") + pid + H(ar))


def test_kex_bit_without_hybrid():
    """7.5, 8.4, 9.4 and 12.7 each say that kex_bit is 255 whenever hybrid_flag is zero. Until the
    wire formats of section 12 were first run, the model's device sent 1 and its site accepted
    it: the model wrote the two fields but had no rule for them."""
    centres, site, dev = world(2)
    fc = dev.fc_build(SITE_ID, site.identity_hash, tickets(dev, centres), profile=1, hybrid=0)
    assert (fc[51], fc[52]) == (0, 255)
    pid = dev.fc_finish(SITE_ID, site.first_contact(fc), site.identity)
    assert dev.pairings[pid]["ars"][0][64:66] == b"\x00\xff"      # and so does the record
    # a refresh has no hybrid input, whatever the pairing began with
    centres, site, dev = world(1, seed=b"refresh")
    pid = pair(dev, site, centres)
    sess = dev.open_session(pid, opener(site))
    fc = dev.fc_build(SITE_ID, site.identity_hash, tickets(dev, centres), profile=2, refresh_pid=pid)
    assert (fc[51], fc[52]) == (0, 255)
    dev.handle_record(sess, site.handle_record(dev.refresh_record(sess, fc))[0])
    assert in_sync(dev, site, pid) and dev.pairings[pid]["ars"][-1][64:66] == b"\x00\xff"
    # a device that names an exchange it did not run is refused, although its request is
    # otherwise well formed and sealed under the right key
    centres, site, dev = world(2, seed=b"lax")
    keep, mc.kex_bit_sent = mc.kex_bit_sent, lambda hybrid, kex_bit: kex_bit
    try:
        fc = dev.fc_build(SITE_ID, site.identity_hash, tickets(dev, centres), profile=1, hybrid=0)
    finally:
        mc.kex_bit_sent = keep
    assert (fc[51], fc[52]) == (0, 1) and rejects(lambda: site.first_contact(fc))


def test_mode():
    """12.1 gives `mode` two values, and Draft 0.4 never said how it relates to `hybrid_flag`.
    The model sent 1 every time and never read it. The rule, agreed on 28 November 2026:
    a new pairing in hybrid mode carries a share and one in symmetric-only mode does not; a
    refresh carries no share and names the mode the pairing was made in; a site refuses a new
    pairing in a mode it does not run."""
    def attempt(seed, hybrid, mode=None, modes=(1, 2)):
        centres, site, dev = world(2, seed=seed)
        site.modes = set(modes)
        fc = dev.fc_build(SITE_ID, site.identity_hash, tickets(dev, centres), profile=1,
                          hybrid=hybrid, mode=mode)
        return site, dev, fc

    # what an honest device sends, and what both ends then record
    for seed, hybrid, mode in ((b"m-sym", 0, 2), (b"m-hyb", 1, 1)):
        site, dev, fc = attempt(seed, hybrid)
        assert (fc[50], fc[51]) == (mode, hybrid)
        pid = dev.fc_finish(SITE_ID, site.first_contact(fc), site.identity)
        assert dev.pairings[pid]["ars"][0][18] == mode
        assert dev.pairings[pid]["mode"] == site.pairings[pid]["mode"] == mode
    # a device that names a mode its request does not match is refused
    for seed, hybrid, mode in ((b"m1", 1, 2), (b"m2", 0, 1), (b"m3", 0, 3), (b"m4", 1, 0)):
        site, dev, fc = attempt(seed, hybrid, mode)
        assert (fc[50], fc[51]) == (mode, hybrid) and rejects(lambda: site.first_contact(fc))
    # a site refuses a new pairing in a mode it does not run, and accepts the one it does
    for seed, hybrid, modes, refused in ((b"m5", 1, (2,), True), (b"m6", 0, (2,), False),
                                         (b"m7", 0, (1,), True), (b"m8", 1, (1,), False)):
        site, dev, fc = attempt(seed, hybrid, modes=modes)
        if refused:
            assert rejects(lambda: site.first_contact(fc))
        else:
            dev.fc_finish(SITE_ID, site.first_contact(fc), site.identity)
    # a refresh names the pairing's mode, in either mode, and has no share
    for seed, hybrid, mode in ((b"m-r1", 1, 1), (b"m-r2", 0, 2)):
        centres, site, dev = world(1, seed=seed)
        pid = pair(dev, site, centres, hybrid=hybrid)
        site.modes = {3 - mode}        # what the site runs now does not bear on a pairing it has
        sess = dev.open_session(pid, opener(site))
        fc = dev.fc_build(SITE_ID, site.identity_hash, tickets(dev, centres), profile=2, refresh_pid=pid)
        assert (fc[50], fc[51]) == (mode, 0)
        dev.handle_record(sess, site.handle_record(dev.refresh_record(sess, fc))[0])
        assert in_sync(dev, site, pid) and site.pairings[pid]["gen"] == 1
        assert dev.pairings[pid]["ars"][-1][18] == mode
    # a refresh that names the other mode commits nothing
    for seed, hybrid, mode in ((b"m-r3", 1, 2), (b"m-r4", 0, 1)):
        centres, site, dev = world(1, seed=seed)
        pid = pair(dev, site, centres, hybrid=hybrid)
        sess = dev.open_session(pid, opener(site))
        fc = dev.fc_build(SITE_ID, site.identity_hash, tickets(dev, centres), profile=2,
                          refresh_pid=pid, mode=mode)
        assert fc[50] == mode
        dev.handle_record(sess, site.handle_record(dev.refresh_record(sess, fc))[0])
        assert site.pairings[pid]["gen"] == 0 and len(site.pairings[pid]["ars"]) == 1


def test_sealed_profile():
    """A first contact names its profile twice: in the head, and sealed with the device's policy.
    The model always refused a request where they differ. The steps of 7.5 in Draft 0.4 did not
    say to, and no test or mutation covered it. Without the check, a device that asks under
    profile T with one centre and seals a policy naming F leaves the site holding a record that
    says federated for a pairing made through one centre."""
    class TwoFaced(Rogue):
        def policy(self, profile):
            return dict(profile=mc.FED, min_centres=1, tolerance=0, min_assurance=0, max_age=0)

    centres, site, dev = world(1)
    tk = tickets(dev, centres)
    liar = TwoFaced()
    liar.assoc, liar._bind = dev.assoc, dev._bind
    fc = liar.fc_build(SITE_ID, site.identity_hash, tk, profile=2, hybrid=0)
    assert fc[49] == mc.TRUSTED and rejects(lambda: site.first_contact(fc))
    assert not site.pairings and not site.replay
    # the same request from a device whose two statements agree goes through
    centres, site, dev = world(1, seed=b"agree")
    tk = tickets(dev, centres)
    fc = rogue_of(dev).fc_build(SITE_ID, site.identity_hash, tk, profile=2, hybrid=0)
    site.first_contact(fc)
    assert [p["ars"][0][17] for p in site.pairings.values()] == [mc.TRUSTED]


def test_profile_t_has_one_centre():
    """4.2: a pairing under profile T has exactly one contributing centre. The model refused a
    request under T with two tickets, and no test covered the line. Step 3 of 7.5 in Draft 0.4
    said only "the profile"."""
    centres, site, dev = world(2)
    tk = tickets(dev, centres)
    fc = rogue_of(dev).fc_build(SITE_ID, site.identity_hash, tk, profile=2, hybrid=0)
    assert (fc[49], fc[53]) == (mc.TRUSTED, 2) and rejects(lambda: site.first_contact(fc))
    assert not site.pairings and not site.replay
    # An honest device does not build it. A request the site is sure to refuse, once stored,
    # is what the device would be handed again when it asked with one ticket (7.7).
    centres, site, dev = world(2, seed=b"one of two")
    tk = tickets(dev, centres)
    assert rejects(lambda: dev.fc_build(SITE_ID, site.identity_hash, tk, profile=2, hybrid=0)) and not dev.fc
    one = {centres[0].cid: tk[centres[0].cid]}
    site.first_contact(dev.fc_build(SITE_ID, site.identity_hash, one, profile=2, hybrid=0))
    assert [p["ars"][0][17] for p in site.pairings.values()] == [mc.TRUSTED]
    # under F the same two tickets make a pairing, and under F one ticket never does
    centres, site, dev = world(2, seed=b"two")
    pid = pair(dev, site, centres, hybrid=0)
    assert site.pairings[pid]["ars"][0][17] == mc.FED
    centres, site, dev = world(2, seed=b"one")
    tk = tickets(dev, centres[:1])
    fc = rogue_of(dev).fc_build(SITE_ID, site.identity_hash, tk, profile=1, hybrid=0)
    assert rejects(lambda: site.first_contact(fc))


def test_ticket_checks():
    """What each end checks of a ticket (7.3, and steps 3 and 4 of 7.5). The centre writes a
    ticket's head, its times and its policy version. Draft 0.5 had no check of its life, and the
    model no check of the version or of the site and bind it names that a test would miss."""
    def fresh(seed):
        centres, site, dev = world(1, seed=seed)
        site.policy_version = dev.policy_version = centres[0].policy_version = 2
        return centres[0], site, dev

    def site_takes(seed, **lie):
        c, site, dev = fresh(seed)
        bind = dev.new_bind()
        fc = raw_fc(site, [(c.cid, lying_ticket(c, dev, bind, **dict(dict(version=2), **lie)))], bind, 2)
        if rejects(lambda: site.first_contact(fc)):
            assert not site.pairings and not site.replay and not site.resp_store
            return False
        return len(site.pairings) == 1

    def device_takes(seed, **lie):
        c, site, dev = fresh(seed)
        tk = {c.cid: lying_ticket(c, dev, dev.new_bind(), **dict(dict(version=2), **lie))}
        return not rejects(lambda: dev.fc_build(SITE_ID, site.identity_hash, tk, profile=2, hybrid=0))

    assert site_takes(b"t0") and device_takes(b"t0")    # no lie: the hand-built request is a good one
    for i, lie in enumerate((dict(life=7200), dict(life=599), dict(version=1),
                             dict(head_site=b"some other site."))):
        assert not site_takes(b"tb%d" % i, **lie), lie
        assert not device_takes(b"tb%d" % i, **lie), lie
    # what only the site can see: the bind inside the ticket, and the times against its own clock
    for i, lie in enumerate((dict(body_bind=bytes(32)), dict(ahead=mc.SKEW + 1),
                             dict(ahead=-(mc.TICKET_LIFE + mc.SKEW + 1)))):
        assert not site_takes(b"ts%d" % i, **lie), lie
    assert site_takes(b"te1", ahead=mc.SKEW) and site_takes(b"te2", ahead=-(mc.TICKET_LIFE + mc.SKEW))
    assert site_takes(b"te3", version=3) and device_takes(b"te3", version=3)    # newer than held is fine
    # what only the device checks: a head naming another centre. The site would look for that
    # centre's key and fail to open the ticket.
    assert not device_takes(b"td", head_cid=mc.u16(9))
    c, site, dev = fresh(b"tu")                         # a ticket from a centre this site does not use
    bind = dev.new_bind()
    assert rejects(lambda: site.first_contact(raw_fc(
        site, [(mc.u16(9), lying_ticket(c, dev, bind, version=2, head_cid=mc.u16(9)))], bind, 2)))
    # a long life is what kept a reply and a replay entry in a site's store: ten years of it
    c, site, dev = fresh(b"tl")
    bind = dev.new_bind()
    site.first_contact(raw_fc(site, [(c.cid, lying_ticket(c, dev, bind, version=2))], bind, 2))
    assert max(site.replay.values()) == Env.now + mc.TICKET_LIFE + 600 == max(k for _, k in site.resp_store.values())
    # With a ticket the centre tells the device the epoch in which the site's generation took
    # effect, for the record the device will build. The site writes its own. A centre that says
    # another makes the two records differ: no pairing is made, and no refresh commits.
    c, site, dev = fresh(b"tf")
    since = site.centres[c.cid]["since"][1]
    pid = pair(dev, site, [c], hybrid=0)
    row = site.pairings[pid]["ars"][0][67:]
    assert len(row) == mc.AR_ROW and row[:2] == c.cid and row[2:6] == mc.u32(1) and row[10:14] == mc.u32(since)
    assert dev.pairings[pid]["ars"] == site.pairings[pid]["ars"]
    sess = dev.open_session(pid, opener(site))
    lie = lying_ticket(c, dev, dev.new_bind(), version=2, e_eff=since + 1)
    fc = dev.fc_build(SITE_ID, site.identity_hash, {c.cid: lie}, profile=2, refresh_pid=pid)
    site.handle_record(dev.refresh_record(sess, fc))
    assert site.pairings[pid]["gen"] == 0 and len(site.pairings[pid]["ars"]) == 1
    c, site, dev = fresh(b"tg")
    lie = lying_ticket(c, dev, dev.new_bind(), version=2, e_eff=since + 1)
    resp = site.first_contact(dev.fc_build(SITE_ID, site.identity_hash, {c.cid: lie}, profile=2, hybrid=0))
    assert rejects(lambda: dev.fc_finish(SITE_ID, resp, site.identity)) and not dev.pairings


def test_ticket_order():
    """12.1 and step 3 of 7.5: the tickets of a request ascend strictly by centre."""
    centres, site, dev = world(2, seed=b"ord")
    bind = dev.new_bind()
    trs = [(c.cid, lying_ticket(c, dev, bind)) for c in centres]
    pol = dict(profile=1, min_centres=2, tolerance=0, min_assurance=0, max_age=0)
    twice = [trs[0], (centres[0].cid, lying_ticket(centres[0], dev, bind))]
    for bad in (trs[::-1], twice):
        assert rejects(lambda: site.first_contact(raw_fc(site, bad, bind, 1, pol)))
        assert not site.pairings and not site.replay
    site.first_contact(raw_fc(site, trs, bind, 1, pol))
    assert len(site.pairings) == 1
    assert mc.strictly_ascending([b"\0\1", b"\0\2", b"\1\0"]) and mc.strictly_ascending([b"\0\1"])
    assert not mc.strictly_ascending([b"\0\2", b"\0\1"]) and not mc.strictly_ascending([b"\0\1", b"\0\1"])


def recorded_level(site, pid):
    """The device's level in the one row of a pairing's assurance record: a row is 30 bytes,
    and the device's claim follows the centre, the generation and the two epochs."""
    return site.pairings[pid]["ars"][-1][-30:][14]


def said_of(with_rule, says, components, checked=True, alts=None, seed=b"own"):
    """One centre and one device. `components` are what the device holds there, each (channel,
    subtype, kex, introducer, root, source). The centre says the leg is level `says`, and
    with `alts`, that it rode on those key exchanges. Returns the device level in the record
    of the pairing made, or the device's refusal."""
    reset(seed)
    mc.RULES["own_records"] = with_rule
    c, site, dev = Centre(1), Site(SITE_ID, f=0), Device()
    sc = rand(32)
    c.add_site(SITE_ID, sc)
    site.add_centre(c.cid, sc)
    dev.learn_site_policy(SITE_ID, site.published_policy())
    dev.introducer_check = lambda record: checked
    for i, (channel, subtype, kex, introducer, root, source) in enumerate(components):
        enrol, seed_ = rand(16), rand(32)
        c.issue(enrol, seed_, channel=channel, subtype=subtype, kex=kex, level=says, introducer=introducer, root=root)
        obs = bytes((channel, subtype, kex))
        if i == 0:
            dev.activate_finish(c.cid, c.handle_activate(dev.activate_begin(c.cid, enrol, seed_, obs=obs, source=source)))
        else:
            req = dev.add_component_request(c.cid, enrol, seed_, obs=obs, source=source)
            assert dev.response(c.cid, c.handle_exchange(req))[0] == 0
    acct = c.accounts[dev.assoc[c.cid]["acct"]]
    if alts is not None:
        acct["claim"] = mc.claim(says, 0, alts)
    try:
        pid = pair(dev, site, [c], hybrid=0)
    except Reject as e:
        return str(e)
    return recorded_level(site, pid)


OPTICAL, DIRECT, REFUSED = (2, 1, 255, mc.Z16, mc.Z16, None), (1, 0, 255, mc.Z16, mc.Z16, None), \
    "device claim higher than own records support"
def network(kex): return (3, 0, kex, mc.Z16, mc.Z16, None)
def issued_by(introducer, root): return (2, 1, 255, introducer * 16, root * 16, None)


def test_what_a_device_s_own_records_support():
    """Check 4 of 7.3, and 9.3. A device refuses a claim for its own leg that is higher than its
    component records support. The model had it compare with the claim the centre last sent,
    which is the centre's word against itself."""
    # A centre that says too much, of a component whose check of 6.3 has not succeeded.
    assert said_of(False, 3, [OPTICAL], checked=False) == 3     # FAULT: believed, and written into the record
    assert said_of(True, 3, [OPTICAL], checked=False) == REFUSED
    assert said_of(True, 1, [OPTICAL], checked=False) == REFUSED    # it counts for nothing until checked
    # What the old comparison did catch: a centre that says more in a ticket than it last said.
    centres, site, dev = world(1, seed=b"own-old")
    mc.RULES["own_records"] = False
    centres[0].accounts[dev.assoc[centres[0].cid]["acct"]]["claim"] = mc.claim(3)
    tk = tickets(dev, centres)
    dev.assoc[centres[0].cid]["claim"] = mc.claim(2)
    assert rejects(lambda: dev.fc_build(SITE_ID, site.identity_hash, tk))
    # Level by level, with the rule.
    assert said_of(True, 2, [OPTICAL]) == 2 and said_of(True, 3, [OPTICAL]) == REFUSED
    assert said_of(True, 3, [DIRECT]) == 3 and said_of(True, 3, [DIRECT], checked=False) == REFUSED
    assert said_of(True, 1, [network(1)]) == 1 and said_of(True, 2, [network(1)]) == REFUSED
    # Two optical components make level 3 only from two introducers under two roots.
    assert said_of(True, 3, [issued_by(b"a", b"r"), issued_by(b"b", b"s")]) == 3
    assert said_of(True, 3, [issued_by(b"a", b"r"), issued_by(b"b", b"r")]) == REFUSED
    assert said_of(True, 3, [issued_by(b"a", b"r"), issued_by(b"a", b"s")]) == REFUSED
    assert said_of(True, 2, [issued_by(b"a", b"r"), issued_by(b"b", b"r")]) == 2
    # A better component beside a network one: the leg is worth the better.
    assert said_of(True, 2, [network(1), OPTICAL]) == 2
    # At level 1 a claim is worth the key exchanges it names. The centre writes a bit for each
    # exchange a network component rode on (9.3), and names no other.
    reset(b"alts")
    c, dev = Centre(1), Device()
    for i, kex in enumerate((1, 2)):
        enrol, seed = rand(16), rand(32)
        c.issue(enrol, seed, channel=3, subtype=0, kex=kex, level=1)
        if i == 0:
            dev.activate_finish(c.cid, c.handle_activate(dev.activate_begin(c.cid, enrol, seed, obs=bytes((3, 0, kex)))))
        else:
            dev.response(c.cid, c.handle_exchange(dev.add_component_request(c.cid, enrol, seed, obs=bytes((3, 0, kex)))))
        assert dev.assoc[c.cid]["claim"][:4] == mc.claim(1, 0, (2, 6)[i])[:4]
    assert dev.supports(c.cid) == (1, 6)
    assert said_of(False, 1, [network(15)], alts=1 << 1) == 1   # FAULT: an exchange the device never saw
    assert said_of(True, 1, [network(15)], alts=1 << 1) == REFUSED
    assert said_of(True, 1, [network(1)], alts=1 << 1 | 1 << 2) == REFUSED
    assert said_of(True, 1, [network(1), network(2)], alts=1 << 1) == 1    # fewer than it could name: no harm
    # The same holds when the records support more than level 1. A centre may say less than
    # the truth of a level. It may not name an exchange that no record of the device does.
    assert said_of(True, 1, [network(1), OPTICAL], alts=1 << 1) == 1
    assert said_of(True, 1, [network(1), OPTICAL], alts=1 << 2) == REFUSED
    assert said_of(True, 1, [OPTICAL], alts=1 << 1) == REFUSED
    # A level 1 claim that names none passes this check, and is then worth nothing (9.5).
    assert said_of(True, 1, [OPTICAL], alts=0) == "assurance below the device's own policy"
    # Check 4 comes before check 5: a claim the records do not support is what refuses, though
    # the record's version is ahead as well.
    reset(b"order")
    centres, site, dev = world(1, seed=b"order")
    c = centres[0]
    c.accounts[dev.assoc[c.cid]["acct"]]["claim"] = mc.claim(3, 0, 0)
    dev.assoc[c.cid]["comps"] = []
    c.sites[SITE_ID]["record_version"] = dev.site_version.get(SITE_ID, 0) + 1
    try:
        dev.fc_build(SITE_ID, site.identity_hash, tickets(dev, centres), hybrid=0)
        assert False
    except Reject as e:
        assert str(e) == REFUSED, str(e)
    # A transfer is resolved through its source: what the old device's records supported. The
    # old device says, with the component. Without its word the component supports nothing.
    for old_holds, says, expect in (([DIRECT], 3, 3), ([OPTICAL], 3, REFUSED), ([OPTICAL], 2, 2),
                                    ([network(1)], 1, 1), ([network(1)], 2, REFUSED)):
        centres, site, old = world(1, seed=b"move")
        c = centres[0]
        was = mc.device_leg([(bytes(17) + bytes(h[:3]) + b"\0" + h[3] + h[4], True, None) for h in old_holds])
        enrol, seed = rand(16), rand(32)
        c.issue(enrol, seed, channel=4, subtype=0, level=says, alts=was[1])
        new = Device()
        new.learn_site_policy(SITE_ID, site.published_policy())
        new.activate_finish(c.cid, c.handle_activate(new.activate_begin(c.cid, enrol, seed, obs=b"\x04\x00\xff", source=was)))
        assert new.supports(c.cid) == was
        try:
            got = recorded_level(site, pair(new, site, centres, hybrid=0))
        except Reject as e:
            got = str(e)
        assert got == expect, (old_holds, says, got)
    alone = Device()
    enrol, seed = rand(16), rand(32)
    c.issue(enrol, seed, channel=4, subtype=0, level=3)
    alone.activate_finish(c.cid, c.handle_activate(alone.activate_begin(c.cid, enrol, seed, obs=b"\x04\x00\xff")))
    assert alone.supports(c.cid) == (0, 0)
    # The whole path: the old device asks for the transfer, and tells the new one what it held.
    centres, site, old = world(1, seed=b"move-2")
    c = centres[0]
    enrol, seed = rand(16), rand(32)
    assert exchange(old, c, 5, enrol + seed + b"\x01")[0] == 0
    new = Device()
    new.learn_site_policy(SITE_ID, site.published_policy())
    new.activate_finish(c.cid, c.handle_activate(
        new.activate_begin(c.cid, enrol, seed, obs=b"\x04\x00\xff", source=old.supports(c.cid))))
    assert new.supports(c.cid) == old.supports(c.cid) == (2, 0) and pair(new, site, centres, hybrid=0)
    # The centre carries the key exchanges of the old account into the new one's claim.
    reset(b"move-3")
    c, old, new = Centre(1), Device(), Device()
    enrol, seed = rand(16), rand(32)
    c.issue(enrol, seed, channel=3, subtype=0, kex=1, level=1)
    old.activate_finish(c.cid, c.handle_activate(old.activate_begin(c.cid, enrol, seed, obs=b"\x03\x00\x01")))
    enrol, seed = rand(16), rand(32)
    assert exchange(old, c, 5, enrol + seed + b"\x01")[0] == 0
    new.activate_finish(c.cid, c.handle_activate(
        new.activate_begin(c.cid, enrol, seed, obs=b"\x04\x00\xff", source=old.supports(c.cid))))
    assert new.assoc[c.cid]["claim"][:4] == mc.claim(1, 0, 1 << 1)[:4] and new.supports(c.cid) == (1, 1 << 1)


def test_one_pairing_for_each_site():
    """3.2. A device holds one pairing for each site. A new one replaces the old when it
    completes, and the old key is erased. Until then the old one stands."""
    centres, site, dev = world(1, seed=b"one")
    old = pair(dev, site, centres, hybrid=0)
    fc = dev.fc_build(SITE_ID, site.identity_hash, tickets(dev, centres), profile=2, hybrid=0)
    assert list(dev.pairings) == [old]                  # asked for, not made: the old one stands
    assert dev.open_session(old, opener(site)) is not None
    new = dev.fc_finish(SITE_ID, site.first_contact(fc), site.identity)
    assert list(dev.pairings) == [new] and new != old
    assert dev.open_session(new, opener(site)) is not None
    assert old in site.pairings                         # the site learns nothing of it: its copy ages out
    # A pairing with another site is another matter.
    c, elsewhere = centres[0], H(L("MC1 site") + b"example.org")[:16]
    site2, sc = Site(elsewhere, f=0), rand(32)
    c.add_site(elsewhere, sc)
    site2.add_centre(c.cid, sc)
    dev.learn_site_policy(elsewhere, site2.published_policy())
    status, ticket = exchange(dev, c, 3, elsewhere + dev.new_bind())
    assert status == 0
    fc = dev.fc_build(elsewhere, site2.identity_hash, {c.cid: ticket}, profile=2, hybrid=0)
    there = dev.fc_finish(elsewhere, site2.first_contact(fc), site2.identity)
    assert set(dev.pairings) == {new, there}
    again = pair(dev, site, centres, hybrid=0)
    assert set(dev.pairings) == {again, there}


def test_operators_are_counted():
    """7.1 and step 7 of 7.5. Two centres with one operator are one contribution. That operator
    holds both keys and writes both pairs of claims, so counting its centres apart would let
    one operator be the two that profile F asks for, or outvote the tolerance."""
    def one_operator(with_rule, device_knows=True, site_knows=True):
        centres, site, dev = world(2, f=0, seed=b"op")
        mc.RULES["count_operators"] = with_rule
        same = {c.cid: 7 for c in centres}
        dev.operators, site.operators = (same if device_knows else dev.operators), (same if site_knows else site.operators)
        try:
            fc = dev.fc_build(SITE_ID, site.identity_hash, tickets(dev, centres), profile=1, hybrid=0)
            dev.fc_finish(SITE_ID, site.first_contact(fc), site.identity)
        except Reject as e:
            return str(e)
        return "paired under profile F"
    assert one_operator(with_rule=False) == "paired under profile F"                    # FAULT: one operator made the key
    assert one_operator(with_rule=True) == "below the device's own policy"
    assert one_operator(with_rule=True, device_knows=False) == "policy"                 # the site counts for itself
    assert one_operator(with_rule=True, site_knows=False) == "below the device's own policy"
    assert one_operator(with_rule=True, device_knows=False, site_knows=False) == "paired under profile F"

    def outvoted(with_rule, operators=(7, 7, 8), floor=None, device_knows=True):
        """Three centres and a tolerance of one. Two of the centres are one operator's, and it
        lies with a device of its own: both say that device is at level 3. The third centre is
        honest, and knows the device at level 2."""
        centres, site, dev = world(3, f=1, dev_level=2, site_level=3, seed=b"ov")
        mc.RULES["count_operators"] = with_rule
        site.operators = {c.cid: op for c, op in zip(centres, operators)}
        dev.operators = site.operators if device_knows else dev.operators
        if floor:                                                   # the site asks for a level, and publishes that
            site.min_assurance = floor
            dev.learn_site_policy(SITE_ID, site.published_policy())
        for c in centres[:2]:
            c.accounts[dev.assoc[c.cid]["acct"]]["claim"] = mc.claim(3)
        dev.supports = lambda cid: (3, 0xFFFF)                      # the device is the operator's own, and checks nothing
        try:
            fc = dev.fc_build(SITE_ID, site.identity_hash, tickets(dev, centres), profile=1, hybrid=0)
            pid = dev.fc_finish(SITE_ID, site.first_contact(fc), site.identity)
        except Reject as e:
            return str(e)
        ar = site.pairings[pid]["ars"][0]
        return mc.record_level(ar, site.trusted_bits, site.compromised, site.operators)
    assert outvoted(with_rule=False) == 3                           # FAULT: one operator's word, at a tolerance of one
    assert outvoted(with_rule=True) == 2
    assert outvoted(with_rule=True, operators=(7, 8, 9)) == 3       # two operators who lie are more than the tolerance
    assert outvoted(with_rule=True, operators=(7, 8, 8)) == 3       # and so are these: a centre that lies makes its operator one who does
    # where a site asks for level 3, each end refuses for itself
    assert outvoted(with_rule=False, floor=3) == 3                  # FAULT
    assert outvoted(with_rule=True, floor=3) == "assurance below the device's own policy"
    assert outvoted(with_rule=True, floor=3, device_knows=False) == "assurance"

    # A stored record is scored under the manifest held now: a centre that changes hands counts again.
    centres, site, dev = world(2, f=1, seed=b"op2")
    pid = pair(dev, site, centres, hybrid=0)
    ar = site.pairings[pid]["ars"][0]
    assert mc.record_level(ar, site.trusted_bits, site.compromised, site.operators) == 2
    assert mc.record_level(ar, site.trusted_bits, site.compromised, {c.cid: 7 for c in centres}) == 0
    # a centre the manifest does not name has no operator known, and two such centres count once
    assert mc.record_level(ar, site.trusted_bits, site.compromised, {}) == 0
    assert mc.contributions([c.cid for c in centres], {}) == 1
    assert mc.contributions([c.cid for c in centres], {centres[0].cid: 7}) == 2
    # one operator's best centre stands for it
    pairs = [(mc.claim(2), mc.claim(2)), (mc.claim(3), mc.claim(3)), (mc.claim(2), mc.claim(2))]
    assert mc.evaluate(pairs, 0, 255, 0, 1, (), (7, 7, 8)) == 2 and mc.evaluate(pairs, 0, 255, 0, 0, (), (7, 7, 8)) == 3
    assert mc.evaluate(pairs, 0, 255, 0, 0, (1,), (7, 7, 8)) == 2   # its better leg is one a breach touches
    assert mc.evaluate(pairs, 0, 255, 0, 2, (), (7, 7, 8)) == 0     # three centres are two contributions


def test_a_pairing_has_a_name():
    """Zero is how a request says it refreshes no pairing (step 6 of 7.5). A site never names a
    pairing zero, and a device refuses one that does: asked to refresh it, the device would send
    a request that reads as one for a new pairing."""
    def zero_named(with_rule):
        centres, site, dev = world(1, seed=b"zn")
        mc.RULES["named_pairing"] = with_rule
        fc = dev.fc_build(SITE_ID, site.identity_hash, tickets(dev, centres), profile=2, hybrid=0)
        real = mc.rand
        mc.rand = lambda n: bytes(16) if n == 16 else real(n)       # a site that names its pairings zero
        try:
            resp = site.first_contact(fc)
        finally:
            mc.rand = real
        try:
            pid = dev.fc_finish(SITE_ID, resp, site.identity)
        except Reject as e:
            return str(e)
        # The device asks to refresh the pairing, and the request reaches the site outside a session.
        again = dev.fc_build(SITE_ID, site.identity_hash, tickets(dev, centres), profile=2, hybrid=0, refresh_pid=pid)
        made = len(site.pairings)
        site.first_contact(again)
        return pid, len(site.pairings) - made
    assert zero_named(with_rule=False) == (bytes(16), 1)            # FAULT: a refresh that the site takes as a new pairing
    assert zero_named(with_rule=True) == "a pairing is not named zero"
    # a refresh of a pairing with a name is refused outside its session
    centres, site, dev = world(1, seed=b"zn2")
    pid = pair(dev, site, centres, hybrid=0)
    again = dev.fc_build(SITE_ID, site.identity_hash, tickets(dev, centres), profile=2, hybrid=0, refresh_pid=pid)
    assert rejects(lambda: site.first_contact(again))


def why(fn):
    """The reason a call was refused, or None if it was not."""
    try:
        fn()
    except Reject as e:
        return str(e)
    return None


u8 = mc.u8


def says(c, dev, rtype, body, payload=b"", req=None):
    """A device sends a request, and the centre answers with a body of the test's choosing,
    sealed as a response is. The centre's chain moves, as it does for any request it answers.
    Returns what the device makes of it."""
    req = req or dev.request(c.cid, rtype, payload)
    a = c.accounts[dev.assoc[c.cid]["acct"]]
    rhead = b"\x11" + req[1:27]
    resp = rhead + mc.seal(mc.derive(a["CK"], L("MC1 resp")), mc.Z12, rhead, body)
    a["CK"], a["n"] = mc.derive(a["CK"], L("MC1 ratchet")), a["n"] + 1
    a["last_h"], a["last_resp"] = H(req), resp
    return dev.response(c.cid, resp)


def test_a_response_that_is_not_as_listed():
    """6.8 against 12.1. A response that opens came from the centre, and the centre's chain has
    moved. So the exchange is complete whatever the response holds. If it is not one of the rows
    listed for the request, nothing in it is applied: the device reports a failure, and its
    next request is a new one."""
    def odd(with_rule, rtype, body, payload=b"", not_served=True):
        centres, site, dev = world(1, seed=b"odd")
        mc.RULES.update(read_response=with_rule, not_served=not_served)
        c = centres[0]
        before = dev.assoc[c.cid]["claim"]
        got = says(c, dev, rtype, body, payload)
        after = dev.assoc[c.cid]
        assert after["sent"] is None and after["CK"] == c.accounts[after["acct"]]["CK"]     # complete, either way
        claim = "kept" if after["claim"] == before else "replaced"
        assert exchange(dev, c)[0] == 0                             # and the account lives
        return got[0], claim
    high = mc.claim(3, 0, 0xffff)
    for body in (u8(0) + high + b"short", u8(9) + high, u8(4) + high + b"x", u8(0) + high[:5]):
        assert odd(False, 3, body, SITE_ID + rand(32)) == (body[0], "replaced")      # FAULT: applied, unread
        assert odd(True, 3, body, SITE_ID + rand(32)) == (mc.UNREAD, "kept")
    assert odd(True, 6, u8(0) + high + b"x", rand(32)) == (mc.UNREAD, "kept")
    assert odd(True, 0, u8(0) + high[:5]) == (mc.UNREAD, "kept")    # too short to hold a claim
    assert odd(True, 0, u8(0) + high) == (0, "replaced")            # as listed: a claim is the centre's to state
    assert odd(True, 3, u8(1) + high, SITE_ID + rand(32)) == (1, "replaced")    # every status of 12.6 is read, the quota's too
    assert odd(True, 3, u8(7) + high, SITE_ID + rand(32)) == (mc.UNREAD, "kept")
    assert odd(True, 8, u8(mc.NOT_SERVED) + high) == (mc.NOT_SERVED, "replaced")
    # a status of a later draft, to a device of this one: one request lost, and not the account
    assert odd(True, 8, u8(mc.NOT_SERVED) + high, not_served=False) == (mc.UNREAD, "kept")
    assert odd(True, 8, u8(0) + high + b"anything") == (mc.UNREAD, "kept")  # a success with no row to read it by
    assert odd(True, 8, u8(0) + high) == (mc.UNREAD, "kept")
    assert odd(True, 8, u8(4) + high) == (4, "replaced")            # a refusal reads the same for every request
    # every row the centre sends is one the device reads
    centres, site, dev = world(1, seed=b"rows")
    c = centres[0]
    assert exchange(dev, c, 3, SITE_ID + dev.new_bind())[0] == 0
    assert exchange(dev, c, 3, rand(16) + dev.new_bind())[0] == 2
    assert exchange(dev, c, 4, SITE_ID)[0] == 3 and exchange(dev, c, 6, b"short")[0] == 4
    c.sites[SITE_ID]["operators"].add(dev.assoc[c.cid]["acct"])
    assert fetch(c, dev) != mc.UNREAD and exchange(dev, c, 4, SITE_ID)[0] == 5
    enrol, seed = rand(16), rand(32)
    c.issue(enrol, seed, level=2)
    assert dev.response(c.cid, c.handle_exchange(dev.add_component_request(c.cid, enrol, seed)))[0] == 0
    assert dev.response(c.cid, c.handle_exchange(dev.rotate_request(c.cid)))[0] == 0
    # An added component is not taken from one either. The exchange is over, and the chain moves
    # as it does for a refusal: if the centre did add the component, the two chains have parted,
    # as they would have had the device kept its request.
    enrol, seed = rand(16), rand(32)
    c.issue(enrol, seed, level=2)
    held = list(dev.assoc[c.cid]["comps"])
    req = dev.add_component_request(c.cid, enrol, seed)
    assert says(c, dev, 1, u8(9) + high, req=req) == (mc.UNREAD, b"") and dev.assoc[c.cid]["comps"] == held
    assert says(c, dev, 1, u8(0) + high + rand(136), req=dev.add_component_request(c.cid, enrol, seed)) == (mc.UNREAD, b"")
    assert dev.assoc[c.cid]["comps"] == held and exchange(dev, c)[0] == 0     # the centre did not mix: the account stands
    # A centre at fault that did add the component: no later request opens there. A new enrolment
    # replaces the account, and its revocation secret closes the old one, with no channel (6.5, 6.6).
    centres, _, lost = world(1, seed=b"parted")
    p = centres[0]
    acct = lost.assoc[p.cid]["acct"]
    enrol, seed = rand(16), rand(32)
    p.issue(enrol, seed, level=2)
    req = lost.add_component_request(p.cid, enrol, seed)
    key = mc.derive(p.accounts[acct]["CK"], L("MC1 resp"))
    p.handle_exchange(req)
    rhead = b"\x11" + req[1:27]
    assert lost.response(p.cid, rhead + mc.seal(key, mc.Z12, rhead, u8(0) + high + rand(136))) == (mc.UNREAD, b"")
    assert rejects(lambda: p.handle_exchange(lost.request(p.cid, 0)))
    assert p.handle_revoke(lost.revoke_request(p.cid)) == b"" and p.accounts[acct]["status"] == "closed"
    # This centre sealed two responses under one key, its own and the odd one. The audit saw it.
    assert len(Env.violations) == 1
    Env.violations.clear()
    # a revocation secret is not taken from a response that is not as listed
    secret = dev.revocation.get(c.cid)
    req = dev.rotate_request(c.cid)
    assert says(c, dev, 6, u8(0) + high + b"x") == (mc.UNREAD, b"") and dev.revocation.get(c.cid) == secret
    # a retirement ends at any response that opens
    assert says(c, dev, 7, u8(77) + high) == (mc.UNREAD, b"") and c.cid not in dev.assoc


def careless_request(dev, c, rtype):
    """The status a centre gives a request type, asked for by a device that would send anything."""
    return dev.response(c.cid, c.handle_exchange(dev.request(c.cid, rtype, b"")))[0]


def test_a_request_a_centre_does_not_serve():
    """A centre that lacks a request type says so, with a status of its own. Status 4 says the
    request was malformed, and a device cannot tell that from its own mistake."""
    def unknown(with_rule):
        centres, site, dev = world(1, seed=b"ns")
        mc.RULES["not_served"] = with_rule
        c = centres[0]
        first = exchange(dev, c, 8, b"whatever")[0]
        return first, why(lambda: dev.request(c.cid, 8, b"whatever"))
    assert unknown(with_rule=False) == (4, None)                    # FAULT: "malformed", and the device asks again
    assert unknown(with_rule=True) == (mc.NOT_SERVED, "this centre does not serve that request")
    # the exchange is complete, the account goes on, and other requests are served as before
    centres, site, dev = world(2, seed=b"ns2")
    c, d = centres
    assert exchange(dev, c, 8)[0] == mc.NOT_SERVED and exchange(dev, c, 9, b"grant")[0] == mc.NOT_SERVED    # no layer 5 here
    assert exchange(dev, c)[0] == 0 and exchange(dev, c, 3, SITE_ID + dev.new_bind())[0] == 0
    assert dev.assoc[c.cid]["unserved"] == {8, 9}
    assert why(lambda: dev.request(d.cid, 8)) is None               # one centre's answer says nothing of another
    assert exchange(dev, c, 6, b"short")[0] == 4                    # a malformed request of a type it serves
    # 12.1: a type outside the table of 12.6 is malformed. "Not served" is for a type of the table.
    assert careless_request(dev, c, 10) == 4 and careless_request(dev, c, 255) == 4
    assert dev.assoc[c.cid]["unserved"] == {8, 9}


def test_refresh_names_its_pairing():
    """Step 6 of 7.5 and 8.4. A request outside a session names no pairing. One inside a session
    names that session's pairing and its generation."""
    centres, site, dev = world(1, seed=b"rn")
    c = centres[0]
    other = pair(dev, site, centres, hybrid=0)            # the device replaces it. The site still holds it
    pid = pair(dev, site, centres, hybrid=0)
    sess = dev.open_session(pid, opener(site))
    bind = dev.new_bind()
    tr = lying_ticket(c, dev, bind)
    row = (c.cid, *struct.unpack(">II", tr[32:191][19:27]), site.centres[c.cid]["since"][1], tr[191:199], tr[199:207])
    stored = site.pairings[pid]
    ar = mc.build_ar(pid, stored["policy"], mc.SYM, site.identity_hash, Env.now, 0, 255, [row])
    made = lambda **kw: raw_fc(site, [(c.cid, tr)], bind, 2, **dict(dict(refresh_of=pid, base=stored["gen"],
                                                                         ar_hash=H(ar)[:32]), **kw))
    before = (len(site.pairings), stored["gen"], site.pairings[other]["gen"], len(site.replay))
    assert rejects(lambda: site.first_contact(made()))                  # outside a session
    site.handle_record(make_record(sess, mc.REFRESH, made(refresh_of=other)))
    site.handle_record(make_record(sess, mc.REFRESH, made(base=stored["gen"] + 1)))
    assert before == (len(site.pairings), stored["gen"], site.pairings[other]["gen"], len(site.replay))
    good, stored_replies = made(), len(site.resp_store)
    site.handle_record(make_record(sess, mc.REFRESH, good))             # the same request, as it should be
    assert stored["gen"] == before[1] + 1 and len(stored["ars"]) == 2 and stored["ars"][1] == ar
    assert len(site.resp_store) == stored_replies                       # 8.4: a refresh has no stored reply
    Env.violations.clear()                              # four requests were sealed here under one key
    # a device does not start a second refresh while one is pending: it resends the first
    centres, site, dev = world(1, seed=b"rn2")
    pid = pair(dev, site, centres)
    fc = dev.fc_build(SITE_ID, site.identity_hash, tickets(dev, centres), profile=2, refresh_pid=pid)
    pend = dict(dev.pairings[pid]["pending"])
    assert dev.fc_build(SITE_ID, site.identity_hash, tickets(dev, centres), profile=2, refresh_pid=pid) == fc
    assert dev.pairings[pid]["pending"] == pend


def test_add_response_checks():
    """6.6 (the fifth reviews). A successful add response is checked before anything is stored:
    `tag2`, the record against what was sent, and the two claims against each other. The model's
    device stored the claim outside `tag2` and never compared the two, and no test ran `tag2`."""
    centres, _, dev = world(1, seed=b"arc")
    c = centres[0]
    a, acct = dev.assoc[c.cid], dev.assoc[c.cid]["acct"]
    enrol, seed = rand(16), rand(32)
    c.issue(enrol, seed, level=3)
    req = dev.add_component_request(c.cid, enrol, seed)
    key, ak = mc.derive(a["CK"], L("MC1 resp")), mc.derive(seed, L("MC1 activate") + c.cid + enrol)
    genuine = c.handle_exchange(req)
    head = genuine[:27]
    body = mc.unseal(key, mc.Z12, head, genuine[27:])
    status, outer, pay = body[:1], body[1:9], body[9:]
    assert pay[97:105] == outer == mc.claim(3)          # an honest centre writes the two claims equal

    def retag(pay):
        t_add = L("MC1 add") + c.cid + acct + mc.u64(a["n"]) + a["sent"]["payload"] + pay[:-32]
        return pay[:-32] + mc.MAC(ak, L("MC1 add2") + t_add)

    lies = dict(
        outer_claim_lower=status + mc.claim(1) + pay,
        inner_claim_higher=status + mc.claim(2) + retag(pay[:97] + mc.claim(3) + pay[105:]),
        bad_tag2=status + outer + pay[:-1] + bytes([pay[-1] ^ 1]),
        record_for_another_component=status + outer + retag(pay[:33] + bytes(16) + pay[49:]),
        record_of_another_channel=status + outer + retag(pay[:49] + b"\x01\x00\xff" + pay[52:]))
    snap = (a["n"], a["CK"], a["claim"], a["sent"]["req"])
    for name, lie in lies.items():
        assert rejects(lambda: dev.response(c.cid, head + mc.seal(key, mc.Z12, head, lie))), name
        assert snap == (a["n"], a["CK"], a["claim"], a["sent"]["req"]), name
    Env.violations.clear()                              # the lying centre sealed several bodies under one key
    assert dev.request(c.cid, 0) == req                 # the device resends, and the stored reply completes
    assert dev.response(c.cid, c.handle_exchange(req))[0] == 0
    assert a["claim"] == mc.claim(3) and a["CK"] == c.accounts[acct]["CK"] and exchange(dev, c)[0] == 0
    # the centre: an unknown component, one seen on another channel, and three wrong seeds
    add = lambda e, s_, **kw: dev.response(c.cid, c.handle_exchange(dev.add_component_request(c.cid, e, s_, **kw)))[0]
    assert add(rand(16), rand(32)) == 4
    e2, s2 = rand(16), rand(32)
    c.issue(e2, s2)
    assert add(e2, s2, obs=b"\x01\x00\xff") == 4 and e2 in c.pending
    for _ in range(3):
        assert e2 in c.pending and add(e2, rand(32)) == 4
    assert e2 not in c.pending and add(e2, s2) == 4     # voided, as three wrong activations would
    assert a["CK"] == c.accounts[acct]["CK"] and exchange(dev, c)[0] == 0


def test_activation_checks():
    """6.4. The centre refuses an activation that observed another channel than its record
    shows. The device refuses a response whose record is not for what it sent and observed."""
    reset(b"actc")
    c, dev = Centre(1), Device()
    enrol, seed = rand(16), rand(32)
    c.issue(enrol, seed)
    assert rejects(lambda: c.handle_activate(Device().activate_begin(c.cid, enrol, seed, obs=b"\x01\x00\xff")))
    assert enrol in c.pending and c.pending[enrol]["fails"] == 0
    req = dev.activate_begin(c.cid, enrol, seed)
    resp = c.handle_activate(req)
    ak = mc.derive(seed, L("MC1 activate") + c.cid + enrol)
    retag = lambda body: body + mc.MAC(ak, L("MC1 act2") + req + body)
    body = resp[:-32]
    assert retag(body) == resp
    for lie in (body[:50] + bytes(16) + body[66:], body[:66] + b"\x01\x00\xff" + body[69:]):
        assert rejects(lambda: dev.activate_finish(c.cid, retag(lie))) and c.cid not in dev.assoc
    dev.activate_finish(c.cid, resp)
    assert exchange(dev, c)[0] == 0


def test_unknown_names():
    """A name nobody holds is refused like any other bad input, and changes nothing."""
    centres, site, dev = world(1, seed=b"un")
    c = centres[0]
    a = dev.assoc[c.cid]
    assert rejects(lambda: c.handle_exchange(b"\x10" + c.cid + rand(16) + mc.u64(0) + rand(40)))
    unasked = b"\x11" + c.cid + a["acct"] + mc.u64(a["n"])               # a reply nobody asked for, sealed
    unasked += mc.seal(mc.derive(a["CK"], L("MC1 resp")), mc.Z12, unasked, b"\x00" + a["claim"])  # as the centre would
    assert rejects(lambda: dev.response(c.cid, unasked)) and a["n"] == 0 and a["sent"] is None
    assert exchange(dev, c, 3, rand(16) + rand(32))[0] == 2             # a ticket for a site nobody registered
    assert exchange(dev, c, 4, rand(16))[0] == 3                        # a component for one, likewise
    assert rejects(lambda: site.handle_record(b"\x32" + rand(16) + mc.u64(0) + rand(40)))
    stranger = Device()                                                 # holds no copy of the site's policy
    stranger.assoc, stranger._bind = dev.assoc, dev.new_bind()
    tk = tickets(dev, centres)
    assert rejects(lambda: stranger.fc_build(SITE_ID, site.identity_hash, tk))
    # a request sealed correctly under the current key, naming a counter that is not the current one
    head = b"\x10" + c.cid + a["acct"] + mc.u64(a["n"] + 1)
    snap = dict(c.accounts[a["acct"]])
    assert rejects(lambda: c.handle_exchange(head + mc.seal(mc.derive(a["CK"], L("MC1 req")), mc.Z12, head, b"\x00")))
    assert c.accounts[a["acct"]] == snap
    Env.violations.clear() if exchange(dev, c)[0] == 0 else None        # the forgery above used the key first
    # a device whose owner allows only profile F builds no request under T
    centres, site, dev = world(1, seed=b"un2")
    dev.profile_floor = 1
    assert rejects(lambda: dev.fc_build(SITE_ID, site.identity_hash, tickets(dev, centres), profile=2))
    # a site and its request for a component: a site the centre has no key for, and a wrong signature
    for rules in BOTH:
        c, site, ops = site_world(seed=b"un3", **rules)
        req = site.component_request(c.cid)
        assert rejects(lambda: c.handle_site_component_request(req[:3] + rand(16) + req[19:]))
        assert rejects(lambda: c.handle_site_component_request(req[:-1] + bytes([req[-1] ^ 1])))
        c.sites[SITE_ID]["key"] = None
        assert rejects(lambda: c.handle_site_component_request(req)) and c.sites[SITE_ID]["pending"] is None


def test_site_activation_checks():
    """6.10. What the centre checks of an activation request beyond its tags, and what the site
    checks of the response beyond its tag. The model made every one of these checks, and no
    test would have noticed any of them missing."""
    c, site, ops = site_world(seed=b"sac")
    comp, sk = fetch(c, ops[0])
    st = c.sites[SITE_ID]
    req = site.component_begin(c.cid, comp, sk, path=2, hop=1)
    ak = site.centres[c.cid]["act"]["ak"]
    assert rejects(lambda: c.handle_site_activate(req[:3] + rand(16) + req[19:]))       # a site nobody registered
    assert rejects(lambda: c.handle_site_activate(req[:19] + rand(16) + req[35:]))      # not the pending component
    pre = req[:67] + b"\x01" + req[68:-64]                                              # observed on the other path
    assert rejects(lambda: c.handle_site_activate(pre + bytes(32) + mc.MAC(ak, L("MC1 act1") + pre + bytes(32))))
    auth = b"\x01" * 32                                                                 # a first component proves
    assert rejects(lambda: c.handle_site_activate(                                      # no chain key
        req[:-64] + auth + mc.MAC(ak, L("MC1 act1") + req[:-64] + auth)))
    assert st["pending"] is not None and st["pending"]["fails"] == 0 and st["SC"] is None
    # until the first component is finished, the site holds no key for this centre's tickets
    tk_dev = user(c)
    bind = tk_dev.new_bind()
    forged = b"\x20" + c.cid + SITE_ID + mc.u32(1) + mc.u32(Env.now // mc.EPOCH) + rand(16) + rand(116)
    fc = b"\x21" + SITE_ID + bind + mc.u8(2) + mc.u8(mc.SYM) + mc.u8(0) + mc.u8(255) + mc.u8(1) + forged + rand(32) + rand(78)
    assert rejects(lambda: site.first_contact(fc))
    # the response: a record for another component, another site, another path, and then the real one
    resp = c.handle_site_activate(req)
    body = resp[:-32]
    retag = lambda b: b + mc.MAC(ak, L("MC1 act2") + req + b)
    assert retag(body) == resp
    for lie in (body[:34] + bytes(16) + body[50:], body[:50] + bytes(16) + body[66:],
                body[:66] + b"\x01" + body[67:]):
        assert rejects(lambda: site.component_finish(c.cid, retag(lie)))
        assert site.centres[c.cid]["SC"] is None and site.centres[c.cid]["act"] is not None
    site.component_finish(c.cid, resp)
    assert chains_agree(c, site)
    # a later component: the record must name the next generation
    comp, sk = fetch(c, ops[1])
    req = site.component_begin(c.cid, comp, sk, path=2, hop=1)
    ak = site.centres[c.cid]["act"]["ak"]
    resp = c.handle_site_activate(req)
    body = resp[:-32]
    lie = body[:78] + mc.u32(3) + body[82:]
    assert body[78:82] == mc.u32(2) and rejects(lambda: site.component_finish(c.cid, retag(lie)))
    assert site.centres[c.cid]["change"] is None and site.centres[c.cid]["act"] is not None
    site.component_finish(c.cid, resp)
    Env.now += 3 * mc.EPOCH + 60
    assert chains_agree(c, site) and c.sites[SITE_ID]["g"] == 2 and can_pair(c, site)


def test_response_names_its_request():
    """Steps 1 and 5 of the device's side of 7.5, in symmetric-only mode under profile T, where
    the one centre can compute `K_0`. It asks the site a second request of its own, takes the
    signed reply, and seals it again as the answer to the device's request. The signature is
    genuine and covers the very record the device expects."""
    centres, site, dev = world(1, seed=b"rr")
    c = centres[0]
    bind = dev.new_bind()
    one, two = lying_ticket(c, dev, bind), lying_ticket(c, dev, bind)   # the same claims and times
    fc = dev.fc_build(SITE_ID, site.identity_hash, {c.cid: one}, profile=2, hybrid=0)
    k0 = dev.fc[SITE_ID]["k_c_root"]                    # the centre can compute this: it made the ticket
    centre_as_device = rogue_of(dev)
    centre_as_device.policy = dev.policy
    centre_as_device.effective_policy = dev.effective_policy
    fc2 = centre_as_device.fc_build(SITE_ID, site.identity_hash, {c.cid: two}, profile=2, hybrid=0)
    resp2 = site.first_contact(fc2)
    k0_2 = centre_as_device.fc[SITE_ID]["k_c_root"]
    rhead, n = resp2[:129], struct.unpack(">H", resp2[129:131])[0]
    ar = mc.unseal(mc.derive(k0_2, L("MC1 fc resp")), mc.Z12, rhead, resp2[131:131 + n])
    moved = rhead + resp2[129:131] + mc.seal(mc.derive(k0, L("MC1 fc resp")), mc.Z12, rhead, ar) + resp2[131 + n:]
    assert rhead[49:113] == H(fc2) != H(fc)
    assert rejects(lambda: dev.fc_finish(SITE_ID, moved, site.identity)) and not dev.pairings
    # the reply to its own request, with another record sealed inside: the signature still holds
    resp = site.first_contact(fc)
    rhead = resp[:129]
    other = ar[:1] + bytes(16) + ar[17:]
    swapped = rhead + resp[129:131] + mc.seal(mc.derive(k0, L("MC1 fc resp")), mc.Z12, rhead, other) + resp[131 + n:]
    assert rejects(lambda: dev.fc_finish(SITE_ID, swapped, site.identity)) and not dev.pairings
    Env.violations.clear()                              # the centre sealed a second body under the reply key
    assert in_sync(dev, site, dev.fc_finish(SITE_ID, resp, site.identity))


def test_compromised_centre():
    """9.5 (the fifth reviews). A record holds one time, the earliest among its tickets. A centre
    whose breach began after that time and before it issued its own ticket must still count for
    nothing. Draft 0.5 looked the centre up at the record's one time.

    The reviews of layer 5 then found what Draft 0.7's rule let through. It counted a centre for
    nothing only if a breach came within SPREAD of the record's time. A breach that ended longer
    before leaves the site's key at that centre with whoever took it, until the site renews it.
    A breach now touches every record made on a key not renewed since (`mc.leg_clean`), and an
    end that knows of the breach refuses the ticket, where Draft 0.7 counted it for nothing and
    kept its claims in the record."""
    centres, site, dev = world(2, f=1, min_centres=2, seed=b"cc")
    a, b = centres
    bind, t0 = dev.new_bind(), Env.now
    _, pa = exchange(dev, a, 3, SITE_ID + bind)
    Env.now = t0 + 120                                  # B issues two minutes after A
    _, pb = exchange(dev, b, 3, SITE_ID + bind)
    fc = dev.fc_build(SITE_ID, site.identity_hash, {a.cid: pa, b.cid: pb}, profile=1, hybrid=0)
    pid = dev.fc_finish(SITE_ID, site.first_contact(fc), site.identity)
    ar = site.pairings[pid]["ars"][0]

    def level(table, **rules):
        mc.RULES.update(rules)
        try:
            return mc.record_level(ar, site.trusted_bits, table, site.operators)
        finally:
            mc.RULES.update(mc.AGREED)
    assert struct.unpack(">Q", ar[56:64])[0] == t0 and level({}) == 2
    between = {b.cid: [(t0 + 60, t0 + 86400)]}              # the breach began between the two tickets
    assert level(between) == 0 and level({b.cid: [(t0 + 60, mc.OPEN)]}) == 0
    assert level({a.cid: [(t0 - 86400, t0 - 60)]}) == 0     # one that ended a minute before, likewise
    # one that began after every ticket of the record had been issued does not touch it
    assert level({b.cid: [(t0 + mc.SPREAD, t0 + 86400)]}) == 0
    assert level({b.cid: [(t0 + mc.SPREAD + 1, t0 + 86400)]}) == 2 == level({b.cid: [(t0 + mc.SPREAD + 1, mc.OPEN)]})
    # one that ended long before the record: the site's key at that centre is still the key it
    # had during the breach, and whoever took it then can make tickets under it now
    long_ago = {b.cid: [(t0 - 86400, t0 - mc.SPREAD - 1)]}
    assert level(long_ago, clean_leg=False) == 2            # FAULT: Draft 0.7 asked only how near it came
    assert level(long_ago) == 0
    # ... unless the site's key there dates from after it. Here the key is of generation 1, in
    # effect since the hour of the record, so its component was issued within the hour before.
    hour = mc.EPOCH + mc.SKEW
    assert level({b.cid: [(t0 - 86400, t0 - hour - 1)]}) == 2 and level({b.cid: [(t0 - 86400, t0 - hour)]}) == 0
    # wherever Draft 0.7's rule counted a leg for nothing, this one does
    for table in (between, {a.cid: [(t0 - 86400, t0 - 60)]}, {b.cid: [(t0 - 86400, t0 - mc.SPREAD)]},
                  {b.cid: [(t0 + mc.SPREAD, t0 + 86400)]}):
        assert level(table, clean_leg=False) == 0 == level(table)
    assert level({b.cid: [(t0 + mc.SPREAD + 1, t0 + 86400)]}, clean_leg=False) == 2
    assert level({mc.u16(9): [(0, 2 ** 62)]}) == 2          # another centre's breach is not this record's
    # an end that already holds the table refuses to make the pairing at all
    for who in ("site", "device"):
        centres, site, dev = world(2, f=1, min_centres=2, seed=b"cc2")
        tk = tickets(dev, centres)
        table = {centres[1].cid: [(Env.now - 10, Env.now + 86400)]}
        if who == "site":
            site.compromised = table
            fc = dev.fc_build(SITE_ID, site.identity_hash, tk, profile=1, hybrid=0)
            assert rejects(lambda: site.first_contact(fc)) and not site.pairings
        else:
            dev.compromised = table
            assert rejects(lambda: dev.fc_build(SITE_ID, site.identity_hash, tk, profile=1, hybrid=0))

    # ... whatever its policy would have let through. Under profile T in hybrid mode a centre that
    # counts for nothing still leaves the key exchange, and that is level 1. Draft 0.7 made the
    # pairing, and its record kept the claims of a ticket from a centre under a breach.
    def made(who, **rules):
        centres, site, dev = world(1, seed=b"cc3")
        mc.RULES.update(rules)
        tk = tickets(dev, centres)
        (site if who == "site" else dev).compromised = {centres[0].cid: [(Env.now - 10, mc.OPEN)]}
        try:
            site.first_contact(dev.fc_build(SITE_ID, site.identity_hash, tk, profile=2, hybrid=1))
        except Reject:
            return False
        return len(site.pairings) == 1
    for who in ("site", "device"):
        assert made(who, clean_leg=False)                   # FAULT
        assert not made(who)


def test_tolerance_above_the_count():
    """7.1 and 9.5. A tolerance at or above the number of centres is a policy like any other: it
    says the centres count for nothing, and the pairing rests on the key exchange alone. A
    review asked for it to be refused. It is kept, and this is what it does."""
    def asked(hybrid):
        centres, site, dev = world(1, seed=b"tol")
        dev.tol = {1: 3, 2: 3}
        return site, dev, dev.fc_build(SITE_ID, site.identity_hash, tickets(dev, centres), profile=2, hybrid=hybrid)
    assert rejects(lambda: asked(0))                    # nothing would support the pairing
    site, dev, fc = asked(1)
    pid = dev.fc_finish(SITE_ID, site.first_contact(fc), site.identity)
    ar = site.pairings[pid]["ars"][0]
    assert ar[19] == 3 and ar[66] == 1 and mc.record_level(ar, site.trusted_bits, {}, site.operators) == 1
    assert mc.record_level(ar, 0, {}, site.operators) == 0              # and after a declared break, nothing does


def test_advance_and_refresh_loss():
    centres, site, dev = world(1)
    pid = pair(dev, site, centres)
    sess = dev.open_session(pid, opener(site))
    site.handle_record(dev.advance_record(sess))        # the acknowledgement is lost
    assert not in_sync(dev, site, pid)
    assert dev.open_session(pid, opener(site)) is not None and in_sync(dev, site, pid)
    # refresh whose response is lost
    sess = dev.open_session(pid, opener(site))
    fc = dev.fc_build(SITE_ID, site.identity_hash, tickets(dev, centres), profile=2, refresh_pid=pid)
    stale = dev.advance_record(sess)                    # an advance left in flight
    sess2 = dev.open_session(pid, opener(site))
    site.handle_record(dev.refresh_record(sess2, fc))   # commits; response lost
    reply = site.handle_record(stale)                   # late advance from the old base
    assert site.pairings[pid]["gen"] == 2               # it did not advance again
    dev.handle_record(sess, reply[0])                   # the stale reply names the refresh key
    assert in_sync(dev, site, pid)
    # refresh that never arrives: the device keeps the pending key until the site has moved on
    sess = dev.open_session(pid, opener(site))
    fc = dev.fc_build(SITE_ID, site.identity_hash, tickets(dev, centres), profile=2, refresh_pid=pid)
    lost = dev.refresh_record(sess, fc)                 # stays in the network
    Env.now += 5000                                     # time alone never clears it
    sess2 = dev.open_session(pid, opener(site))
    assert dev.pairings[pid]["pending"] is not None
    give_up = dev.advance_record(sess2)                 # the device gives the refresh up by advancing
    assert dev.pairings[pid]["pending"] is not None     # sending alone drops nothing
    dev.handle_record(sess2, site.handle_record(give_up)[0])
    assert dev.pairings[pid]["pending"] is None
    gen = site.pairings[pid]["gen"]
    Env.now -= 5000                                     # even with valid tickets, the refresh names a
    site.handle_record(lost)                            # generation that is past, and cannot commit
    assert site.pairings[pid]["gen"] == gen and in_sync(dev, site, pid)
    # an advance that arrives after the refresh committed: the site names its key instead
    sess = dev.open_session(pid, opener(site))
    fc = dev.fc_build(SITE_ID, site.identity_hash, tickets(dev, centres), profile=2, refresh_pid=pid)
    give_up = dev.advance_record(sess)
    sess2 = dev.open_session(pid, opener(site))
    site.handle_record(dev.refresh_record(sess2, fc))   # commits; reply lost
    dev.handle_record(sess, site.handle_record(give_up)[0])
    assert in_sync(dev, site, pid) and dev.pairings[pid]["pending"] is None
    assert len(dev.pairings[pid]["ars"]) == len(site.pairings[pid]["ars"])    # it adopted the refresh
    # the site's tolerance changed since pairing, so the two sides would build different
    # assurance records: the refresh is refused before anything is committed
    centres, site, dev = world(2, f=0, min_centres=2)
    pid = pair(dev, site, centres)
    site.tol[1] = 1                                     # the device still holds the old published policy
    sess = dev.open_session(pid, opener(site))
    fc = dev.fc_build(SITE_ID, site.identity_hash, tickets(dev, centres), profile=1, refresh_pid=pid)
    gen = site.pairings[pid]["gen"]
    dev.handle_record(sess, site.handle_record(dev.refresh_record(sess, fc))[0])
    assert site.pairings[pid]["gen"] == gen and dev.pairings[pid]["pending"] is not None
    dev.handle_record(sess, site.handle_record(dev.advance_record(sess))[0])
    assert dev.pairings[pid]["pending"] is None and in_sync(dev, site, pid)
    assert len(site.pairings[pid]["ars"]) == 1          # the refused refresh left no record


def refresh(dev, site, centres, pid, profile):
    """Run a refresh inside a new session. True if the site committed it. A refused refresh is
    given up by advancing, as the device must."""
    sess = dev.open_session(pid, opener(site))
    fc = dev.fc_build(SITE_ID, site.identity_hash, tickets(dev, centres), profile=profile, refresh_pid=pid)
    gen = site.pairings[pid]["gen"]
    dev.handle_record(sess, site.handle_record(dev.refresh_record(sess, fc))[0])
    if site.pairings[pid]["gen"] != gen:
        return True
    dev.handle_record(sess, site.handle_record(dev.advance_record(sess))[0])
    assert dev.pairings[pid]["pending"] is None and in_sync(dev, site, pid)
    return False


def test_policy_at_refresh():
    """A refresh may raise a pairing's policy and never lowers it (review 3, item C)."""
    # T to F: the pairing takes profile F's settings on both sides
    centres, site, dev = world(2, f=None)               # defaults: tolerance 1 under F, 0 under T
    pid = pair(dev, site, centres[:1])
    assert dev.pairings[pid]["policy"] == site.pairings[pid]["policy"]
    assert (site.pairings[pid]["policy"]["profile"], site.pairings[pid]["policy"]["tolerance"]) == (2, 0)
    assert refresh(dev, site, centres, pid, profile=1) and in_sync(dev, site, pid)
    for side in (dev, site):
        pol = side.pairings[pid]["policy"]
        assert (pol["profile"], pol["tolerance"], pol["min_centres"]) == (1, 1, 2)
        assert side.pairings[pid]["ars"][-1][17] == 1 and side.pairings[pid]["ars"][-1][19] == 1
    honest = dict(site.pairings[pid]["policy"])
    # F to T: the device will not ask
    one = tickets(dev, centres[:1])
    assert rejects(lambda: dev.fc_build(SITE_ID, site.identity_hash, one, profile=2, refresh_pid=pid))
    # ... and the site refuses a device that asks anyway (its stored policy altered)
    dev.pairings[pid]["policy"] = dict(profile=2, min_centres=1, tolerance=0, min_assurance=1, max_age=0)
    assert not refresh(dev, site, centres[:1], pid, profile=2)
    assert site.pairings[pid]["policy"] == honest and in_sync(dev, site, pid)
    dev.pairings[pid]["policy"] = dict(honest)
    # lowering the settings afterwards changes nothing
    dev.tol[1], site.tol[1] = 0, 0
    dev.learn_site_policy(SITE_ID, site.published_policy())
    assert refresh(dev, site, centres, pid, profile=1)
    assert dev.pairings[pid]["policy"] == site.pairings[pid]["policy"] == honest
    # the owner raises the device's tolerance: the next refresh carries it to both sides
    centres, site, dev = world(3, f=0, min_centres=2)
    pid = pair(dev, site, centres)
    assert site.pairings[pid]["policy"]["tolerance"] == 0
    dev.tol[1] = 1
    assert refresh(dev, site, centres, pid, profile=1)
    assert dev.pairings[pid]["policy"]["tolerance"] == site.pairings[pid]["policy"]["tolerance"] == 1
    # the site raises its published tolerance: a device holding the old copy is refused, and
    # succeeds once it has the new one
    site.tol[1] = 2
    assert not refresh(dev, site, centres, pid, profile=1)
    dev.learn_site_policy(SITE_ID, site.published_policy())
    assert refresh(dev, site, centres, pid, profile=1) and in_sync(dev, site, pid)
    assert dev.pairings[pid]["policy"] == site.pairings[pid]["policy"]
    assert site.pairings[pid]["policy"]["tolerance"] == 2
    # a refresh with fewer centres than the stored minimum is refused
    two = tickets(dev, centres[:1])
    assert rejects(lambda: dev.fc_build(SITE_ID, site.identity_hash, two, profile=1, refresh_pid=pid))


def test_policy_agreement():
    """Review 4. The two ends never commit while holding different policies: the assurance record
    carries every setting, so a device with an old copy of the site's policy is refused."""
    assert [mc.stricter_age(*a) for a in ((0, 0), (0, 90), (30, 90), (90, 0, 30))] == [0, 90, 30, 30]

    def same(pid):
        return dev.pairings[pid]["policy"] == site.pairings[pid]["policy"]
    # --- at a refresh, for each setting the record did not carry in Draft 0.3
    centres, site, dev = world(3, f=0, min_centres=2)
    pid = pair(dev, site, centres)
    assert same(pid) and site.pairings[pid]["policy"]["max_age"] == 0
    for change, field, value in ((lambda: setattr(site, "min_assurance", 2), "min_assurance", 2),
                                 (lambda: setattr(site, "min_centres", 3), "min_centres", 3),
                                 (lambda: setattr(site, "max_age", 90), "max_age", 90)):
        change()                                        # the site raises a setting and publishes it
        assert not refresh(dev, site, centres, pid, profile=1)      # the device's copy is old: refused
        assert same(pid) and in_sync(dev, site, pid)                # and nothing changed on either side
        dev.learn_site_policy(SITE_ID, site.published_policy())
        assert refresh(dev, site, centres, pid, profile=1)
        assert same(pid) and site.pairings[pid]["policy"][field] == value
    # the stricter maximum age is the smaller one that is not zero, and it is never relaxed
    dev.max_age = 30
    assert refresh(dev, site, centres, pid, profile=1) and same(pid)
    assert site.pairings[pid]["policy"]["max_age"] == 30
    dev.max_age, site.max_age = 0, 0
    dev.learn_site_policy(SITE_ID, site.published_policy())
    assert refresh(dev, site, centres, pid, profile=1) and same(pid)
    assert site.pairings[pid]["policy"]["max_age"] == 30
    # --- at first contact
    centres, site, dev = world(2, f=1, min_centres=2, seed=b"first")
    site.min_assurance = 2                              # raised after the device took its copy
    fc = dev.fc_build(SITE_ID, site.identity_hash, tickets(dev, centres), profile=1)
    resp = site.first_contact(fc)                       # the site is satisfied, by its own policy
    assert rejects(lambda: dev.fc_finish(SITE_ID, resp, site.identity))   # the device is not: the records differ
    assert not dev.pairings
    dev.fc.clear()
    dev.learn_site_policy(SITE_ID, site.published_policy())
    pid = pair(dev, site, centres)
    assert same(pid) and site.pairings[pid]["policy"]["min_assurance"] == 2


def test_signature_before_key_exchange():
    """The device checks the signature before it uses the site's share (review 3, item A)."""
    centres, site, dev = world(1)
    fc = dev.fc_build(SITE_ID, site.identity_hash, tickets(dev, centres), profile=2, hybrid=1)
    resp = site.first_contact(fc)
    forged = resp[:-1] + bytes([resp[-1] ^ 1])
    before = Env.kex_ops
    assert rejects(lambda: dev.fc_finish(SITE_ID, forged, site.identity))
    assert Env.kex_ops == before                         # nothing was computed on an unsigned share
    pid = dev.fc_finish(SITE_ID, resp, site.identity)
    assert Env.kex_ops == before + 1 and pid in dev.pairings
    # the device computes the pairing's start time itself, from its tickets
    assert dev.pairings[pid]["ars"][0] == site.pairings[pid]["ars"][0]


def test_refresh_given_up():
    """A refresh the device has given up can never commit, however long the network holds it and
    whatever its tickets say (the fifth reviews, first finding).

    Draft 0.5 ended a refresh with a cancel record, and the site kept the cancellation for 1,800
    seconds. That was sound only while no ticket could be accepted later than that. A centre
    decides a ticket's times, and no receiver checked them: a ticket with a long life, or one
    dated ahead, let the held refresh commit after the site had forgotten the cancellation and
    the device had dropped the key. Nothing here depends on a time."""
    for life, ahead, wait in ((mc.TICKET_LIFE, 0, 0), (7200, 0, 1900), (mc.TICKET_LIFE, 2000, 1900)):
        centres, site, dev = world(1, seed=b"gu%d" % wait)
        c = centres[0]
        pid = pair(dev, site, centres)
        sess = dev.open_session(pid, opener(site))
        tk = {c.cid: lying_ticket(c, dev, dev.new_bind(), life=life, ahead=ahead)}
        fc = careless_of(dev).fc_build(SITE_ID, site.identity_hash, tk, profile=2, refresh_pid=pid)
        held = dev.refresh_record(sess, fc)             # held back by the network
        sess2 = dev.open_session(pid, opener(site))
        dev.handle_record(sess2, site.handle_record(dev.advance_record(sess2))[0])
        assert dev.pairings[pid]["pending"] is None and in_sync(dev, site, pid)
        Env.now += wait
        gen = site.pairings[pid]["gen"]
        site.handle_record(held)
        assert site.pairings[pid]["gen"] == gen and in_sync(dev, site, pid)
        assert dev.open_session(pid, opener(site)) is not None


def test_concurrent_sessions():
    centres, site, dev = world(1)
    pid = pair(dev, site, centres)
    a, b = dev.open_session(pid, opener(site)), dev.open_session(pid, opener(site))
    assert a["id"] != b["id"]
    for sess, text in ((a, b"one"), (b, b"two"), (b, b"three"), (a, b"four")):
        assert dev.handle_record(sess, site.handle_record(make_record(sess, 0, text))[0])[1] == text
    rec = make_record(a, 0, b"x")
    site.handle_record(rec)
    assert rejects(lambda: site.handle_record(rec))     # a replayed record is refused


def test_epochs():
    centres, site, dev = world(1)
    Env.now = (Env.now // 3600 + 1) * 3600 - 10         # ten seconds before an epoch ends
    tk = tickets(dev, centres)
    Env.now += 20                                       # the site sees it in the next epoch
    fc = dev.fc_build(SITE_ID, site.identity_hash, tk)
    assert in_sync(dev, site, dev.fc_finish(SITE_ID, site.first_contact(fc), site.identity))
    Env.now += 3 * 3600                                 # both sides hash forward
    assert in_sync(dev, site, pair(dev, site, centres))
    tk = tickets(dev, centres)
    Env.now += 1500                                     # too late
    assert rejects(lambda: site.first_contact(dev.fc_build(SITE_ID, site.identity_hash, tk)))


STATS = {}


def test_fuzz(runs=400, steps=60):
    """Random schedules with loss, replay, delay and clock movement. Then check recovery."""
    STATS.clear()
    bump = lambda k: STATS.__setitem__(k, STATS.get(k, 0) + 1)
    for run in range(runs):
        rnd = random.Random(run)
        n = rnd.choice((1, 2, 3))
        centres, site, dev = world(n, f=1 if n > 1 else 0, min_centres=n, seed=b"fuzz%d" % run)
        lose = lambda p=0.3: rnd.random() < p
        log = {c.cid: [] for c in centres}
        held = []                                       # in-session records delayed in the network
        pid, sess, tk, tk_at = None, None, None, 0

        def ex(c, rtype=0, payload=b"", reliable=False):
            req = dev.request(c.cid, rtype, payload)
            log[c.cid].append(req)
            if not reliable and lose():
                return None
            try:
                resp = c.handle_exchange(req)
            except Reject:
                return None
            if not reliable and lose():
                return None
            return dev.response(c.cid, resp)

        def flush(c):
            for _ in range(3):
                if dev.assoc[c.cid]["sent"] is None:
                    return
                ex(c, reliable=True)
            assert dev.assoc[c.cid]["sent"] is None, f"run {run}: centre channel stuck"

        def get_tickets():
            bind, out = dev.new_bind(), {}
            for c in centres:
                flush(c)
                out[c.cid] = ex(c, 3, SITE_ID + bind, reliable=True)[1]
            return out

        for _ in range(steps):
            Env.now += rnd.choice((0, 0, 1, 30, 400, 900))
            act = rnd.random()
            c = rnd.choice(centres)
            if act < 0.15:
                ex(c)
            elif act < 0.25 and log[c.cid]:             # replay an old request at a centre
                try:
                    c.handle_exchange(rnd.choice(log[c.cid]))
                except Reject:
                    pass
            elif act < 0.30:                            # garbage at a centre
                try:
                    c.handle_exchange(b"\x10" + c.cid + dev.assoc[c.cid]["acct"]
                                      + struct.pack(">Q", dev.assoc[c.cid]["n"]) + rand(40))
                except Reject:
                    pass
            elif pid is None:
                if SITE_ID not in dev.fc or Env.now > dev.fc[SITE_ID]["deadline"] - 900:
                    dev.fc.pop(SITE_ID, None)
                    tk = get_tickets()
                hybrid = rnd.choice((0, 1))
                if SITE_ID in dev.fc:                   # a request that waits is asked for again as it was built
                    hybrid = dev.fc[SITE_ID]["hybrid"]
                fc = dev.fc_build(SITE_ID, site.identity_hash, tk, profile=1 if n > 1 else 2, hybrid=hybrid)
                if lose():
                    continue
                try:
                    resp = site.first_contact(fc)
                except Reject:
                    dev.fc.pop(SITE_ID, None)
                    continue
                if not lose():
                    pid = dev.fc_finish(SITE_ID, resp, site.identity)
                    bump("pairings made")
                else:
                    bump("first-contact responses lost")
            elif act < 0.45 or sess is None:
                sess = dev.open_session(pid, opener(site, lose)) or sess
            elif act < 0.60:
                held.append((sess, dev.advance_record(sess)))
            elif act < 0.70 and dev.pairings[pid]["pending"] is None:
                fresh = dev.open_session(pid, opener(site))
                if fresh is None:
                    continue
                sess = fresh
                fc = dev.fc_build(SITE_ID, site.identity_hash, get_tickets(),
                                  profile=1 if n > 1 else 2, refresh_pid=pid)
                held.append((sess, dev.refresh_record(sess, fc)))
            elif held:                                  # deliver, delay further, or lose a record
                s, rec = held.pop(rnd.randrange(len(held)))
                if lose(0.25):
                    continue
                before = site.pairings[pid]["gen"]
                try:
                    replies = site.handle_record(rec)
                except Reject:
                    continue
                if site.pairings[pid]["gen"] > before:
                    bump("site commits (advance or refresh)")
                if len(site.pairings[pid]["ars"]) > len(dev.pairings[pid]["ars"]):
                    bump("refresh committed before device knew")
                if not lose():
                    try:
                        dev.handle_record(s, replies[0])
                    except Reject:
                        pass
            if pid is not None:
                p, q = dev.pairings[pid], site.pairings[pid]
                keys = [k for _, k in dev.candidates(pid)]
                assert q["PK"] in keys, f"run {run}: site key unknown to device"
                assert q["gen"] - p["gen"] in (0, 1)
                if q["gen"] != p["gen"]:
                    bump("steps with device one generation behind")
        # ---- recovery on a reliable network
        for c in centres:
            flush(c)
            assert ex(c, reliable=True)[0] == 0, f"run {run}: centre channel dead"
            assert dev.assoc[c.cid]["CK"] == c.accounts[dev.assoc[c.cid]["acct"]]["CK"]
        if pid is not None:
            sess = dev.open_session(pid, opener(site))
            assert sess is not None and in_sync(dev, site, pid), f"run {run}: pairing dead"
            out = site.handle_record(make_record(sess, 0, b"ping"))
            assert dev.handle_record(sess, out[0]) == (0, b"ping")
        assert not Env.violations, f"run {run}: a key sealed two different messages"
        assert not Env.combine_violations, f"run {run}: a key was combined twice under one context"
        bump("combiner calls audited") if False else STATS.__setitem__(
            "combiner calls audited", STATS.get("combiner calls audited", 0) + len(Env.combine_log))
        STATS["sealed objects audited"] = STATS.get("sealed objects audited", 0) + len(Env.seal_log)


def vectors():
    """Deterministic derivation vectors. PROVISIONAL: tied to this model, not to a final spec."""
    k1, k2, k3 = bytes(range(32)), bytes(range(32, 64)), bytes(range(64, 96))
    pid = bytes(range(16))
    hx = lambda b: b.hex()
    return {
        "note": "Provisional vectors from the Draft 0.3 design model. Labels are length-prefixed.",
        "derive(k1, 'MC1 ratchet')": hx(mc.derive(k1, L("MC1 ratchet"))),
        "derive(k1, 'MC1 chain' || H('T'))": hx(mc.derive(k1, L("MC1 chain") + H(b"T"))),
        "combine('ctx', [(1, 0..15, k1)])": hx(mc.combine(b"ctx", [(1, pid, k1)])),
        "combine('ctx', [(1, 0..15, k1), (2, 0..15, k2)])": hx(mc.combine(b"ctx", [(1, pid, k1), (2, pid, k2)])),
        "combine('ctx', [(4, cid 1, k1), (4, cid 2, k2), (5, zero, k3)])": hx(mc.combine(
            b"ctx", [(4, mc.cid16(mc.u16(1)), k1), (4, mc.cid16(mc.u16(2)), k2), (5, mc.Z16, k3)])),
        "session id of k1": hx(mc.sid_of(k1)),
        "advance_key(k1, pid 0..15, gen 1)": hx(mc.advance_key(k1, pid, 1)),
        "seal(k1, zero nonce, aad 'a', 'hello')": hx(mc.AESGCMSIV(k1).encrypt(mc.Z12, b"hello", b"a")),
    }


def _attacker(fn):
    """Run something an attacker does. The audit of sealing is for honest parties, so what an
    attacker seals with a stolen key is kept out of it."""
    log, seen = dict(Env.seal_log), list(Env.violations)
    out = fn()
    Env.seal_log, Env.violations = log, seen
    return out


def _reseal(msg, old_ck, new_ck, label):
    """Carry the body of a centre-channel message from one chain key to another, as someone who
    holds both can."""
    head = msg[:27]
    body = mc.unseal(mc.derive(old_ck, L(label)), mc.Z12, head, msg[27:])
    return _attacker(lambda: head + mc.seal(mc.derive(new_ck, L(label)), mc.Z12, head, body))


def add_with_a_forked_chain(bound):
    """6.6. An attacker who holds a device's chain key makes the device and the centre hold
    different chain keys at one counter, then carries an honest add between them. Returns
    whether the device accepted the response, the breaches of 5.3 recorded, and whether the two
    ends finished with different keys."""
    centres, site, dev = world(1)
    mc.RULES["bound_combiner"] = bound
    c = centres[0]
    a = dev.assoc[c.cid]
    acct, stolen = a["acct"], a["CK"]
    # The fork. To the centre the attacker adds a network component of its own, as the device.
    enrol_x, seed_x = rand(16), rand(32)
    c.issue(enrol_x, seed_x, channel=3, subtype=0, kex=1, level=1)
    thief = Device()
    thief.assoc = {c.cid: dict(acct=acct, n=a["n"], CK=stolen, sent=None, claim=a["claim"], comps=[])}
    forged = _attacker(lambda: thief.add_component_request(c.cid, enrol_x, seed_x, obs=b"\x03\x00\x01"))
    log = dict(Env.combine_log)
    thief.response(c.cid, c.handle_exchange(forged))
    centre_ck = thief.assoc[c.cid]["CK"]                # the attacker now knows the centre's chain key
    assert centre_ck == c.accounts[acct]["CK"]
    # To the device it answers a ping itself, so the device ratchets and mixes nothing.
    req = dev.request(c.cid, 0)
    rhead = b"\x11" + req[1:27]
    dev.response(c.cid, _attacker(
        lambda: rhead + mc.seal(mc.derive(stolen, L("MC1 resp")), mc.Z12, rhead, mc.u8(0) + a["claim"])))
    device_ck = dev.assoc[c.cid]["CK"]
    assert dev.assoc[c.cid]["n"] == c.accounts[acct]["n"] and device_ck != centre_ck
    assert not Env.combine_violations
    # The device adds an honest component, whose seed the attacker has never seen.
    enrol, seed = rand(16), rand(32)
    c.issue(enrol, seed, level=3)
    req = dev.add_component_request(c.cid, enrol, seed)
    resp = c.handle_exchange(_reseal(req, device_ck, centre_ck, "MC1 req"))
    status, _ = dev.response(c.cid, _reseal(resp, centre_ck, device_ck, "MC1 resp"))
    assert not Env.violations                           # no honest party sealed twice under one key
    out = status == 0, len(Env.combine_violations), dev.assoc[c.cid]["CK"] != c.accounts[acct]["CK"]
    Env.combine_violations.clear()
    return out


def first_contact_with_a_centre_that_says_two_things(bound):
    """7.4. One centre of two seals one contribution in its ticket and hands the device another.
    Returns why the site refused, and the breaches of 5.3 recorded."""
    centres, site, dev = world(2, f=0, min_centres=2)
    mc.RULES["bound_combiner"] = bound
    honest, liar = centres
    bind = dev.new_bind()
    got = {}
    for c in centres:
        status, payload = exchange(dev, c, 3, SITE_ID + bind)
        assert status == 0
        got[c.cid] = payload
    got[liar.cid] = rand(32) + got[liar.cid][32:]       # the ticket itself is untouched
    fc = dev.fc_build(SITE_ID, site.identity_hash, got, profile=1)
    try:
        site.first_contact(fc)
        why = None
    except Reject as e:
        why = str(e)
    out = why, len(Env.combine_violations)
    Env.combine_violations.clear()
    return out


def refresh_with_a_forked_pair_key(bound):
    """8.4. An attacker who holds a pair key makes the device and the site hold different keys
    at one generation, then carries an honest refresh between them. Returns whether the site
    committed the refresh, the breaches of 5.3 recorded, and whether the two ends still share
    a key."""
    import copy
    centres, site, dev = world(1)
    mc.RULES["bound_combiner"] = bound
    c = centres[0]
    pid = pair(dev, site, centres)
    sess = dev.open_session(pid, opener(site))
    dev.handle_record(sess, site.handle_record(dev.advance_record(sess))[0])
    assert in_sync(dev, site, pid)
    # The attacker holds the pair key. It has accounts of its own at the centre, and it can run
    # the site's side of a session, since that needs the pair key and nothing else.
    thief = copy.deepcopy(dev)
    thief.assoc, thief.fc, thief.act = {}, {}, {}
    enrol, seed = rand(16), rand(32)
    c.issue(enrol, seed, level=2)
    thief.activate_finish(c.cid, c.handle_activate(thief.activate_begin(c.cid, enrol, seed)))
    shadow = copy.deepcopy(site)
    # The fork. At the site the attacker refreshes the pairing with tickets of its own.
    s_t = thief.open_session(pid, opener(site))
    fc_t = thief.fc_build(SITE_ID, site.identity_hash, tickets(thief, centres), profile=2, refresh_pid=pid)
    thief.handle_record(s_t, site.handle_record(thief.refresh_record(s_t, fc_t))[0])
    assert in_sync(thief, site, pid)
    # At the device it answers an ordinary advance, so the device moves to the advance key.
    sess = dev.open_session(pid, opener(shadow))
    dev.handle_record(sess, shadow.handle_record(dev.advance_record(sess))[0])
    assert dev.pairings[pid]["gen"] == site.pairings[pid]["gen"] and not in_sync(dev, site, pid)
    assert not Env.combine_violations
    # The device refreshes, with tickets whose contributions the attacker has never seen. The
    # attacker reads the request out of the session it is answering and sends it on in its own.
    sess = dev.open_session(pid, opener(shadow))
    fc = dev.fc_build(SITE_ID, site.identity_hash, tickets(dev, centres), profile=2, refresh_pid=pid)
    dev.refresh_record(sess, fc)
    gen = site.pairings[pid]["gen"]
    s_t = thief.open_session(pid, opener(site))
    site.handle_record(thief.refresh_record(s_t, fc))
    committed = site.pairings[pid]["gen"] == gen + 1
    shared = any(key == site.pairings[pid]["PK"] for _, key in dev.candidates(pid))
    out = committed, len(Env.combine_violations), shared
    Env.combine_violations.clear()
    assert not Env.violations                           # nobody sealed twice under one key
    return out


def test_combiner_binds_its_inputs():
    """5.3 asks that no key is combined twice under one tag and context beside different other
    inputs, in any call an honest party makes. Three uses did not meet it. With the binding in the
    combiner, all three do, and so does any use."""
    # As Drafts 0.1 to 0.6 have it: each schedule makes honest parties break the condition once.
    accepted, breaches, differ = add_with_a_forked_chain(bound=False)
    assert accepted and differ and breaches == 1
    why, breaches = first_contact_with_a_centre_that_says_two_things(bound=False)
    assert why is not None and breaches == 1
    committed, breaches, shared = refresh_with_a_forked_pair_key(bound=False)
    assert committed and not shared and breaches == 1
    # With every input bound into every term: the same schedules, the same outcomes, no breach.
    accepted, breaches, differ = add_with_a_forked_chain(bound=True)
    assert accepted and differ and breaches == 0
    why, breaches = first_contact_with_a_centre_that_says_two_things(bound=True)
    assert why is not None and breaches == 0
    committed, breaches, shared = refresh_with_a_forked_pair_key(bound=True)
    assert committed and not shared and breaches == 0
    # The function alone. One key, tag and context beside two different companions.
    k, a, b, ident = rand(32), rand(32), rand(32), rand(16)
    for bound, expected in [(False, 1), (True, 0)]:
        reset(b"combiner")
        mc.RULES["bound_combiner"] = bound
        one = mc.combine(b"ctx", [(1, ident, k), (2, ident, a)])
        assert mc.combine(b"ctx", [(1, ident, k), (2, ident, a)]) == one      # a repeat is not a breach
        assert mc.combine(b"ctx", [(1, ident, k), (2, ident, b)]) != one
        assert len(Env.combine_violations) == expected, (bound, Env.combine_violations)
        Env.combine_violations.clear()
    # The whole protocol runs under the bound combiner: both profiles and both modes pair, open a
    # session, advance and refresh.
    for n, hybrid in [(1, 1), (1, 0), (2, 1), (2, 0)]:
        centres, site, dev = world(n, f=0, min_centres=n)
        mc.RULES["bound_combiner"] = True
        pid = pair(dev, site, centres, hybrid=hybrid)
        sess = dev.open_session(pid, opener(site))
        dev.handle_record(sess, site.handle_record(dev.advance_record(sess))[0])
        assert in_sync(dev, site, pid)
        assert refresh(dev, site, centres, pid, profile=1 if n > 1 else 2) and in_sync(dev, site, pid)
        audit()
    reset()


def _audited(fn):
    """Run a test, then check that no key sealed two messages and no combiner input was reused."""
    def run():
        fn()
        audit()
    run.__name__ = fn.__name__
    return run


for _name in ('test_site_activation_rules', 'test_policy_agreement', 'test_ticket_presented_twice', 'test_site_rebuilt_request', 'test_site_new_chain_depends_on_both', 'test_site_first_component', 'test_site_generation_change', 'test_site_component_needs_chain_key', 'test_site_epoch_boundary', 'test_site_component_request_replay', 'test_site_late_activation_response', 'test_site_clock_behind', 'test_policy_at_refresh', 'test_refresh_given_up', 'test_signature_before_key_exchange'):
    globals()[_name] = _audited(globals()[_name])


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    failed = 0
    for t in tests:
        try:
            t()
            print(f"ok    {t.__name__}")
        except Exception as e:                          # noqa: BLE001
            failed += 1
            import traceback
            print(f"FAIL  {t.__name__}: {type(e).__name__}: {e}")
            traceback.print_exc(limit=4)
    for k, v in sorted(STATS.items()):
        print(f"      fuzz: {v:6d}  {k}")
    json.dump(vectors(), open("vectors.json", "w"), indent=2)
    print("wrote vectors.json")
    sys.exit(1 if failed else 0)
