"""Tests for layer 5 (l5.py), and for what it changes in layers 1 to 4 (mc.py).

Run: python3 test_l5.py
"""
import copy
import struct
from types import SimpleNamespace

import l5
import mc
import test_model as t
from l5 import DAY, HTTPS, SITES, SKEW, WAIT
from mc import Env, Reject, rand
from test_model import SITE_ID, exchange, rejects, user

NAME = b"example.com"


def why(fn):
    """The reason a call was refused, or None if it was not."""
    try:
        fn()
    except Reject as e:
        return str(e)
    return None


def validator(site, name=NAME):
    """Stands for the centre's own look at the name, over HTTPS: section 10.3."""
    return lambda n, ih: HTTPS if (n, ih) == (name, l5.identity_hash(site.identity)) else None


# The rules of the eleventh review replace how a roster hands over. A test of what they replace
# runs as the tenth review left the model: with them off.
TENTH = dict(bare_seal=False, signed_registry=False, last_call=False,
             served_count=False, quorum_call=False, late_start=False, call_again=False, settled_ends=False)
# The twelfth review found what those rules had left open. A test of that runs with these off.
ELEVENTH = dict(served_count=False, quorum_call=False, late_start=False, call_again=False, settled_ends=False)
BASE = {}


def as_the_tenth_review_left_it(fn):
    def test():
        BASE.update(TENTH)
        try:
            fn()
        finally:
            BASE.clear()
    test.__name__, test.__doc__ = fn.__name__, fn.__doc__
    return test


def world5(n=2, n_wit=4, quorum=3, seed=b"l5", rules=(), heedless=True):
    """Governance, `n` centres with different operators, witnesses with operators of their own,
    a first manifest and a first policy table. heedless: the centres make a change of identity
    key at its date, whoever has signed. The tests of the last call build centres that wait."""
    t.audit()
    mc.reset(seed)
    l5.RULES5.update(l5.AGREED5)
    l5.RULES5.update(BASE)
    l5.RULES5.update(rules)
    gov = l5.Governance()
    centres = [mc.Centre(i + 1) for i in range(n)]
    pubs = [l5.Publisher(c, operator=i + 1) for i, c in enumerate(centres)]
    for p in pubs:
        p.heedless = heedless
    wits = [witness(100 + i) for i in range(n_wit)]
    manifest = gov.issue_manifest(roster(wits), [(p.cid, p.operator, l5.ACTIVE, p.key) for p in pubs], quorum)
    policy = gov.issue_policy()
    for w in wits:
        w.start(manifest[0])
    for p in pubs:
        p.learn(manifest, policy)
    return SimpleNamespace(gov=gov, centres=centres, pubs=pubs, wits=wits, manifest=manifest, policy=policy,
                           quorum=quorum, seals={})


def witness(wid):
    """A witness with an operator of its own: 50 and up, where centres' operators are 1 and up."""
    x = l5.Witness(wid)
    x.op = wid - 50
    return x


def word(x, cid):
    """Witness `x`, whose operator has just said it may catch up for centre `cid`."""
    x.allow_catch_up(cid)
    return x


def roster(wits):
    return [(x.wid, x.op, x.key) for x in wits]


def next_manifest(w, wits=None, quorum=None, centres=None, hear=None, begin=True, resign=True):
    """Governance issues the next manifest and a policy table under it. The witnesses in `hear`
    take it (all of the old roster and the new, unless given) and seal. Then each of them that
    is in the new roster starts each centre from the head the old roster sealed, and signs the
    snapshot it starts from again, under the new manifest."""
    old, wits = w.manifest, w.wits if wits is None else wits
    Env.now += 10
    m = w.gov.issue_manifest(roster(wits), centres or [(p.cid, p.operator, l5.ACTIVE, p.key) for p in w.pubs],
                             w.quorum if quorum is None else quorum)
    hear = list(dict.fromkeys(w.wits + wits if hear is None else hear))
    seals = {}
    for x in hear:
        if x.reader is None:
            x.start(m[0], parent=old[0])
        else:
            for cid, seal in x.take_manifest(*m).items():
                seals.setdefault(cid, []).append(seal)
    Env.now += 10
    w.manifest, w.wits, w.seals, w.policy = m, wits, seals, w.gov.issue_policy()
    for p in w.pubs:
        p.learn(m, w.policy)
    if begin:
        for x in hear:
            for p in w.pubs:
                try:
                    x.begin(p.cid, seals.get(p.cid, []), p.snapshots)
                except Reject:
                    pass
        for p in w.pubs:
            for snap in p.snapshots[-1:] if resign else []:
                p.countersigned(snap, hear)
    return m


def seal_of(x, manifest, cid, head, checked=None, notices=(), withdrawals=()):
    """A seal by witness `x`, addressed to `manifest`: it stopped at `head`, and compares with
    `checked`. Both are (number, hash). With no `checked` it says only where it stopped."""
    more = b"" if checked is None else l5.seal_more(checked, list(notices), list(withdrawals))
    return (x.wid, head[0], head[1], l5.sign(x.key, "MC1 seal", l5.Witness._sealed(manifest, cid, *head, more)), more)


def publish(w, step=3600):
    Env.now += step
    return [p.publish(w.wits) for p in w.pubs]


def new_site(w, f=0, min_centres=1, associate=True):
    """A site with an online key, registered at every centre, with a first component at each
    over the TLS path. Its reader of layer 5 is `site.l5`."""
    site = mc.Site(SITE_ID, f=f, min_centres=min_centres)
    key = rand(32)
    site.online = (key, l5.cert_bytes(site.identity, SITE_ID, 3, key, Env.now, Env.now + 30 * DAY))
    site.record_version = 1
    site.l5 = l5.Reader(w.manifest[0])
    l5.apply_manifest(site, site.l5.manifest)
    l5.apply_policy(site, site.l5.accept_policy(*w.policy))
    record, sig = l5.record_of(site, NAME, 1, certs=[site.online[1]])
    for p in w.pubs:
        p.register(record, sig, [site.online[1]], validator(site))
    if associate:
        for c in w.centres:
            tls_component(c, site)
    return site


def tls_component(c, site):
    reply = c.handle_site_component_request(site.component_request(c.cid), kex=1)
    req = site.component_begin(c.cid, reply[:16], reply[16:], path=1, hop=3, kex=1)
    site.component_finish(c.cid, c.handle_site_activate(req))


def new_device(w, centres=None):
    """A device with an association at each centre and a reader of layer 5, `dev.l5`."""
    dev = mc.Device()
    for c in centres or w.centres:
        enrol, seed = rand(16), rand(32)
        c.issue(enrol, seed)
        dev.activate_finish(c.cid, c.handle_activate(dev.activate_begin(c.cid, enrol, seed)))
    dev.l5 = l5.DeviceView(w.manifest[0], dev)
    dev.l5.learn_policy(*w.policy)
    return dev


def pin(w, dev, pubs=None, profile=None, **kw):
    """Pin under profile F with every centre, or under T with the one named."""
    pubs = pubs or w.pubs
    profile = profile or (mc.FED if len(pubs) > 1 else mc.TRUSTED)
    answers = {}
    for p in pubs:
        dev.l5.accept_snapshot(p.latest(), need_witnesses=profile == mc.FED)
        answers[p.cid] = p.site(SITE_ID)
    return dev.l5.pin(SITE_ID, answers, profile, **kw)


def pair5(w, dev, site, centres=None, hybrid=1):
    """First contact as a device with layer 5 does it: the site's policy is the pinned record's,
    and the response is checked under the online key of a certificate the record lists."""
    centres = centres or w.centres
    bind, tk = dev.new_bind(), {}
    for c in centres:
        status, tk[c.cid] = exchange(dev, c, 3, SITE_ID + bind)
        assert status == 0, status
    fc = dev.l5.fc_build(SITE_ID, tk, mc.FED if len(centres) > 1 else mc.TRUSTED, hybrid)
    resp = site.first_contact(fc)
    cert = centres[0].l5.cert(resp[113:129])
    return dev.fc_finish(SITE_ID, resp, dev.l5.online_key(SITE_ID, cert))


# ------------------------------------------------------------------ the tree
def test_tree():
    """Every leaf of every size of tree has a path, and nothing but that leaf at that index, in a
    tree of that size, fits it."""
    for n in range(1, 34):
        hs = [mc.H(bytes([i])) for i in range(n)]
        root = l5.tree_root(hs)
        for i in range(n):
            path = l5.tree_path(hs, i)
            assert l5.root_from_path(hs[i], i, n, path) == root
            assert n == 1 or l5.root_from_path(hs[i - 1], i, n, path) != root        # another leaf
            for j in (i - 1, i + 1):                                                  # another index
                if 0 <= j < n:
                    try:
                        assert l5.root_from_path(hs[i], j, n, path) != root
                    except Reject:
                        pass
            assert n == 1 or rejects(lambda: l5.root_from_path(hs[i], i, n, path[:-1]))
            assert rejects(lambda: l5.root_from_path(hs[i], i, n, path + [hs[0]])) \
                or l5.root_from_path(hs[i], i, n, path + [hs[0]]) != root
        assert rejects(lambda: l5.root_from_path(hs[0], n, n, []))
    # a leaf is not a node: the two are hashed under different labels
    a, b = mc.H(b"a"), mc.H(b"b")
    assert l5.node_hash(a, b) != l5.leaf_hash(a[0], a[1:17], a[17:] + b)


def test_presence_and_absence():
    keys = sorted(rand(16) for _ in range(9))
    entries = {(SITES, k): rand(l5.ENTRY_LEN) for k in keys}
    leaves = l5.leaves_of(entries)
    root, n = l5.tree_root([l5.leaf_hash(*leaf) for leaf in leaves]), len(leaves)
    assert l5.sorted_leaves(leaves) and n == 11
    for k in keys:
        proof = l5.prove(leaves, SITES, k)
        assert len(proof) == 1 and l5.check_proof(root, n, SITES, k, proof) == entries[(SITES, k)]
    for k in [bytes(16), b"\xff" * 16] + [rand(16) for _ in range(20)]:
        if k in keys:
            continue
        proof = l5.prove(leaves, SITES, k)
        assert len(proof) == 2 and l5.check_proof(root, n, SITES, k, proof) is None
    absent = rand(16)
    proof = l5.prove(leaves, SITES, absent)
    # a proof of one key does not serve for another
    assert rejects(lambda: l5.check_proof(root, n, SITES, keys[0], l5.prove(leaves, SITES, keys[1])))
    # two leaves that are not neighbours prove nothing
    far = [l5.prove(leaves, SITES, keys[0])[0], l5.prove(leaves, SITES, keys[-1])[0]]
    middle = keys[4]
    assert why(lambda: l5.check_proof(root, n, SITES, middle, far)) == "the two leaves are not neighbours"
    # nor do two neighbours that the key does not lie between
    pair = [l5.prove(leaves, SITES, keys[0])[0], l5.prove(leaves, SITES, keys[1])[0]]
    assert why(lambda: l5.check_proof(root, n, SITES, keys[5], pair)) \
        == "the two leaves are not either side of the key"
    assert rejects(lambda: l5.check_proof(root, n, SITES, keys[0], pair))             # a key that is there
    # a changed value, a changed index, another root, another count
    one = l5.prove(leaves, SITES, keys[3])
    assert rejects(lambda: l5.check_proof(root, n, SITES, keys[3], [dict(one[0], value=rand(l5.ENTRY_LEN))]))
    assert rejects(lambda: l5.check_proof(root, n, SITES, keys[3], [dict(one[0], index=one[0]["index"] ^ 1)]))
    assert rejects(lambda: l5.check_proof(mc.H(root), n, SITES, keys[3], one))
    assert rejects(lambda: l5.check_proof(root, n, SITES, absent, []))
    assert rejects(lambda: l5.check_proof(root, n, SITES, absent, proof + proof[:1]))
    # the two fixed leaves cannot be asked for
    assert rejects(lambda: l5.check_proof(root, n, 0, bytes(16), l5.prove(leaves, 0, bytes(16))))
    assert rejects(lambda: l5.check_proof(root, n, 255, b"\xff" * 16, l5.prove(leaves, 255, b"\xff" * 16)))


def unsorted_centre(with_rule):
    """A centre builds its tree out of order. Under one root it can then show a site to one
    reader and prove to another that there is no such site. Returns (shown, proved absent,
    witnesses that signed)."""
    w = world5(1)
    l5.RULES5["witness_sees_leaves"] = with_rule
    site = new_site(w, associate=False)
    p = w.pubs[0]
    others = sorted(l5.site_id_of(b"site%d.example" % i) for i in range(6))
    below, above = [k for k in others if k < SITE_ID], [k for k in others if k > SITE_ID]
    entry = p._entry(SITE_ID)
    honest = [(SITES, k, entry) for k in below] + [(SITES, k, entry) for k in above]
    # the site's own leaf goes last, out of order, after the leaves that bracket where it belongs
    leaves = [l5.FIRST] + honest + [(SITES, SITE_ID, entry), l5.LAST]
    Env.now += 3600
    hs = [l5.leaf_hash(*leaf) for leaf in leaves]
    body = l5.snapshot_bytes(p.cid, 1, Env.now, l5.Z64, l5.tree_root(hs), len(leaves), 1,
                             mc.H(w.manifest[0]), 1, mc.H(w.policy[0]))
    snap = dict(bytes=body, sig=l5.sign(p.key, "MC1 snapshot", body), wsigs=[], leaves=leaves)
    p.countersigned(snap, w.wits)
    one = lambda i: dict(index=i, reg=leaves[i][0], key=leaves[i][1], value=leaves[i][2],
                         path=l5.tree_path(hs, i))
    s = l5.parse_snapshot(body)
    shown = l5.check_proof(s["root"], s["n"], SITES, SITE_ID, [one(len(leaves) - 2)]) == entry
    i = len(below)                                       # the last leaf below where the site belongs
    absent = l5.check_proof(s["root"], s["n"], SITES, SITE_ID, [one(i), one(i + 1)]) is None
    assert site.site_id == SITE_ID
    return shown, absent, len(snap["wsigs"])


def test_a_witness_checks_the_tree():
    """A proof of absence is worth what the order of the leaves is worth, and a reader sees two
    leaves, not the order. So a witness is given every leaf and checks the order itself."""
    assert unsorted_centre(with_rule=False) == (True, True, 4)       # FAULT: both, and all four sign
    assert unsorted_centre(with_rule=True) == (True, True, 0)        # the proofs still verify. Nobody signs.
    assert not l5.sorted_leaves([l5.FIRST, l5.LAST][:1])
    v = bytes(l5.ENTRY_LEN)
    assert l5.sorted_leaves([l5.FIRST, (SITES, b"a" * 16, v), (SITES, b"b" * 16, v), l5.LAST])
    assert not l5.sorted_leaves([l5.FIRST, (SITES, b"b" * 16, v), (SITES, b"a" * 16, v), l5.LAST])
    assert not l5.sorted_leaves([l5.FIRST, (SITES, b"a" * 16, v), (SITES, b"a" * 16, rand(l5.ENTRY_LEN)), l5.LAST])
    assert not l5.sorted_leaves([(SITES, b"a" * 16, v), l5.LAST])
    assert not l5.sorted_leaves([l5.FIRST, (SITES, b"a" * 16, v)])
    # the count and the root are checked too
    w = world5(1)
    new_site(w, associate=False)
    Env.now += 3600
    p = w.pubs[0]
    leaves = p.leaves()
    def head(n, root):
        body = l5.snapshot_bytes(p.cid, 1, Env.now, l5.Z64, root, n, 1, mc.H(w.manifest[0]), 1, mc.H(w.policy[0]))
        return body, l5.sign(p.key, "MC1 snapshot", body)
    root = l5.tree_root([l5.leaf_hash(*leaf) for leaf in leaves])
    assert rejects(lambda: w.wits[0].countersign(*head(len(leaves) + 1, root), leaves))
    assert rejects(lambda: w.wits[0].countersign(*head(len(leaves), mc.H(root)), leaves))
    assert w.wits[0].countersign(*head(len(leaves), root), leaves)[0] == 100


def resplit_neighbour(with_rule):
    """A centre's tree is in order and its witnesses have checked every leaf. The centre then
    shows a reader the site's own leaf with the first byte of the value moved into the key. The
    hash is the same. The key is now 17 bytes, and sorts after the one asked for. Returns
    (witnesses that signed, the site is shown present, the site is shown absent)."""
    w = world5(1, rules=dict(canonical_leaves=with_rule))
    new_site(w, associate=False)
    a = w.pubs[0]
    publish(w)
    snap = a.snapshots[-1]
    s = l5.parse_snapshot(snap["bytes"])
    real = l5.prove(snap["leaves"], SITES, SITE_ID)
    below = l5.prove(snap["leaves"], 0, bytes(16))[0]                     # the fixed first leaf, its neighbour
    moved = dict(real[0], key=real[0]["key"] + real[0]["value"][:1], value=real[0]["value"][1:])
    present = l5.check_proof(s["root"], s["n"], SITES, SITE_ID, real) is not None
    absent = why(lambda: l5.check_proof(s["root"], s["n"], SITES, SITE_ID, [below, moved]))
    return len(snap["wsigs"]), present, absent is None or absent


def long_key(with_rule):
    """A registry whose values have no fixed length. A centre files a 17-byte key in it: the
    list is in order, and the leaf reads two ways. Returns (a witness would sign the list, the
    value shown for the 16-byte key, what a proof of its absence gives)."""
    world5(1, rules=dict(canonical_leaves=with_rule))
    k = rand(16)
    leaves = [l5.FIRST, (2, k + b"X", b"value"), l5.LAST]
    hs = [l5.leaf_hash(*x) for x in leaves]
    root = l5.tree_root(hs)
    one = lambda i, key, value: dict(index=i, reg=leaves[i][0], key=key, value=value, path=l5.tree_path(hs, i))
    def result(proof):
        try:
            return l5.check_proof(root, 3, 2, k, proof)
        except Reject:
            return "refused"
    return (l5.sorted_leaves(leaves), result([one(1, k, b"Xvalue")]),
            result([one(0, bytes(16), b""), one(1, k + b"X", b"value")]))


def test_a_leaf_reads_one_way():
    """A leaf is hashed as registry, key and value run together. Whoever is shown a leaf holds
    it to its layout: 16 bytes of key, and the value length of its registry."""
    assert resplit_neighbour(with_rule=False) == (4, True, True)     # FAULT: present and absent under one witnessed root
    assert resplit_neighbour(with_rule=True) == (4, True, "a leaf whose bytes could be read two ways")
    assert long_key(with_rule=False) == (True, b"Xvalue", None)      # FAULT: the same, in a registry of loose values
    assert long_key(with_rule=True) == (False, "refused", "refused")
    v, k = bytes(l5.ENTRY_LEN), rand(16)
    assert l5.canonical(SITES, k, v) and l5.canonical(*l5.FIRST) and l5.canonical(*l5.LAST)
    assert not l5.canonical(SITES, k, v + b"\0") and not l5.canonical(SITES, k, v[1:])
    assert not l5.canonical(SITES, k + b"\0", v[1:]) and not l5.canonical(SITES, k[1:], v + b"\0")
    assert not l5.canonical(2, k, v) and not l5.canonical(0, k, v) and not l5.canonical(255, k, v)
    assert not l5.canonical(0, bytes(16), b"\0") and not l5.canonical(255, b"\xff" * 15, b"")
    # a path made of anything but whole hashes fits no root: the half the checker computes is 64 bytes
    leaves = l5.leaves_of({(SITES, x): rand(l5.ENTRY_LEN) for x in (rand(16) for _ in range(5))})
    hs = [l5.leaf_hash(*leaf) for leaf in leaves]
    root, proof = l5.tree_root(hs), l5.prove(leaves, SITES, leaves[2][1])
    assert l5.check_proof(root, len(leaves), SITES, leaves[2][1], proof) == leaves[2][2]
    for cut in (proof[0]["path"][0][:-1], proof[0]["path"][0] + b"\0", b""):
        bad = dict(proof[0], path=[cut] + proof[0]["path"][1:])
        assert why(lambda: l5.check_proof(root, len(leaves), SITES, leaves[2][1], [bad])) == "proof"


# ------------------------------------------------------------------ governance
def test_manifest_chain():
    w = world5()
    r = l5.Reader(w.manifest[0])
    gov, old_keys = w.gov, list(w.gov.keys)
    cs = [(p.cid, p.operator, l5.ACTIVE, p.key) for p in w.pubs]
    ws = [(x.wid, 50 + i, x.key) for i, x in enumerate(w.wits)]
    Env.now += 10
    # the next manifest names new governance keys, and the old ones sign it
    new_keys = [rand(32) for _ in range(3)]
    m2 = gov.issue_manifest(ws, cs, 3, new_keys=new_keys)
    assert rejects(lambda: r.accept_manifest(m2[0], m2[1][:1]))                       # one signature of two
    assert rejects(lambda: r.accept_manifest(m2[0], [m2[1][0], m2[1][0]]))            # one signer twice
    forged = [(i, l5.sign(k, "MC1 manifest", m2[0])) for i, k in enumerate(new_keys)]
    assert rejects(lambda: r.accept_manifest(m2[0], forged))                          # signed by its own keys
    wrong = [(i, l5.sign(old_keys[i], "MC1 policy", m2[0])) for i in range(2)]
    assert rejects(lambda: r.accept_manifest(m2[0], wrong))                           # signed for another purpose
    r.accept_manifest(*m2)
    assert r.manifest["version"] == 2 and r.manifest["gov"] == new_keys
    assert rejects(lambda: r.accept_manifest(*m2))                                    # again: not the next
    Env.now += 10
    m3 = gov.issue_manifest(ws, cs, 3)
    fresh = l5.Reader(w.manifest[0])
    assert rejects(lambda: fresh.accept_manifest(*m3))                                # 3 does not follow 1
    fresh.accept_manifest(*m2)
    fresh.accept_manifest(*m3)
    # a manifest that does not name the one held as its parent
    body = l5.manifest_bytes(4, Env.now + 1, mc.H(m2[0]), 2, new_keys, 3, ws, cs)
    sigs = [(i, l5.sign(new_keys[i], "MC1 manifest", body)) for i in range(2)]
    assert rejects(lambda: fresh.accept_manifest(body, sigs))
    # one that names the manifest held as its parent, under a number that is not the next
    body = l5.manifest_bytes(5, Env.now + 1, mc.H(m3[0]), 2, new_keys, 3, ws, cs)
    sigs = [(i, l5.sign(new_keys[i], "MC1 manifest", body)) for i in range(2)]
    assert why(lambda: fresh.accept_manifest(body, sigs)) == "not the next manifest"
    # one dated no later than the one held
    body = l5.manifest_bytes(4, l5.parse_manifest(m3[0])["issued"], mc.H(m3[0]), 2, new_keys, 3, ws, cs)
    sigs = [(i, l5.sign(new_keys[i], "MC1 manifest", body)) for i in range(2)]
    assert rejects(lambda: fresh.accept_manifest(body, sigs))
    # governance signs a second manifest 3: a holder of the first is told, and keeps what it has
    twin = l5.manifest_bytes(3, Env.now + 5, mc.H(m2[0]), 2, new_keys, 3, ws, cs)
    twin_sigs = [(i, l5.sign(new_keys[i], "MC1 manifest", twin)) for i in range(2)]
    assert rejects(lambda: fresh.accept_manifest(twin, twin_sigs))
    assert fresh.alarms == [("governance signed two manifests with one number", 3)]
    assert fresh.manifest_bytes == m3[0]
    assert rejects(lambda: fresh.accept_manifest(twin, twin_sigs[:1])) and len(fresh.alarms) == 1
    # manifests nobody could use
    assert rejects(lambda: l5.parse_manifest(l5.manifest_bytes(1, 0, l5.Z64, 4, new_keys, 3, ws, cs)))
    assert rejects(lambda: l5.parse_manifest(l5.manifest_bytes(1, 0, l5.Z64, 0, new_keys, 3, ws, cs)))
    assert rejects(lambda: l5.parse_manifest(l5.manifest_bytes(1, 0, l5.Z64, 2, new_keys, 5, ws, cs)))
    same_op = [(x.wid, 50, x.key) for x in w.wits]
    assert rejects(lambda: l5.parse_manifest(l5.manifest_bytes(1, 0, l5.Z64, 2, new_keys, 3, same_op, cs)))
    assert rejects(lambda: l5.parse_manifest(l5.manifest_bytes(1, 0, l5.Z64, 2, new_keys[:1] * 2, 3, ws, cs)))
    assert rejects(lambda: l5.parse_manifest(m3[0] + b"\0")) and rejects(lambda: l5.parse_manifest(m3[0][:-1]))


def test_policy_table():
    w = world5()
    dev = new_device(w)
    assert dev.policy_version == 1 and dev.trusted_bits == 0b10 and dev.compromised == {}
    cid = w.centres[0].cid
    Env.now += 100
    p2 = w.gov.issue_policy(kex_trusted=0, flags=l5.BREAK, intervals=[(cid, Env.now - 50, l5.OPEN)])
    assert rejects(lambda: dev.l5.learn_policy(p2[0], p2[1][:1]))
    assert rejects(lambda: dev.l5.learn_policy(p2[0], [(i, l5.sign(k, "MC1 manifest", p2[0]))
                                                       for i, k in enumerate(w.gov.keys)]))
    dev.l5.learn_policy(*p2)
    assert dev.policy_version == 2 and dev.trusted_bits == 0
    assert dev.compromised == {cid: [(Env.now - 50, l5.OPEN)]}
    assert rejects(lambda: dev.l5.learn_policy(*p2)) and not dev.l5.alarms            # the same again
    assert rejects(lambda: dev.l5.learn_policy(*w.policy))                            # an older one
    # a second table with the number of the one held
    twin = l5.policy_bytes(2, Env.now + 1, 1, 0b10, 0, [])
    sigs = [(i, l5.sign(w.gov.keys[i], "MC1 policy", twin)) for i in range(2)]
    assert rejects(lambda: dev.l5.learn_policy(twin, sigs))
    assert dev.l5.alarms == [("governance signed two policy tables with one number", 2)]
    assert dev.trusted_bits == 0
    # a table is signed under the manifest its reader holds, and no other
    Env.now += 10
    cs = [(p.cid, p.operator, l5.ACTIVE, p.key) for p in w.pubs]
    ws = [(x.wid, 50 + i, x.key) for i, x in enumerate(w.wits)]
    old_keys = list(w.gov.keys)
    m2 = w.gov.issue_manifest(ws, cs, 3, new_keys=[rand(32) for _ in range(3)])
    Env.now += 10
    stolen = l5.policy_bytes(3, Env.now, 1, 0xffff, 0, [])                            # by the keys just retired
    sigs = [(i, l5.sign(old_keys[i], "MC1 policy", stolen)) for i in range(2)]
    late = new_device(w)
    late.l5.accept_manifest(*m2)
    assert why(lambda: late.l5.learn_policy(stolen, sigs)) == "signed under another manifest"
    relabelled = l5.policy_bytes(3, Env.now, 2, 0xffff, 0, [])
    sigs = [(i, l5.sign(old_keys[i], "MC1 policy", relabelled)) for i in range(2)]
    assert why(lambda: late.l5.learn_policy(relabelled, sigs)) == "signatures"
    p3 = w.gov.issue_policy()
    late.l5.learn_policy(*p3)
    assert late.policy_version == 3
    undated = l5.policy_bytes(4, l5.parse_policy(p3[0])["issued"], 2, 0b10, 0, [])     # a later number, no later a date
    sigs = [(i, l5.sign(w.gov.keys[i], "MC1 policy", undated)) for i in range(2)]
    assert why(lambda: late.l5.learn_policy(undated, sigs)) == "not newer than the table held"
    # shape
    assert rejects(lambda: l5.parse_policy(p3[0] + b"\0"))
    assert rejects(lambda: l5.parse_policy(l5.policy_bytes(1, 5, 1, 0, 0, [(cid, 3, 2)])))     # ends before it starts
    assert rejects(lambda: l5.parse_policy(l5.policy_bytes(1, 5, 1, 0, 0, [(cid, 1, 6)])))     # ends after the table
    assert l5.parse_policy(l5.policy_bytes(1, 5, 1, 0, 0, [(cid, 1, 5), (cid, 2, l5.OPEN)]))["intervals"] \
        == {cid: [(1, 5), (2, l5.OPEN)]}


# ------------------------------------------------------------------ snapshots
def reader_of(w):
    r = l5.Reader(w.manifest[0])
    r.accept_policy(*w.policy)
    return r


def envelope(snap, wsigs=None):
    return dict(bytes=snap["bytes"], sig=snap["sig"], wsigs=snap["wsigs"] if wsigs is None else wsigs)


def sibling(p, snap, dt=1):
    """A second snapshot under the number of `snap`, signed by the same centre."""
    s = l5.parse_snapshot(snap["bytes"])
    body = l5.snapshot_bytes(p.cid, s["seq"], s["time"] + dt, s["prev"], s["root"], s["n"], s["manifest_version"],
                             s["manifest_hash"], s["policy_version"], s["policy_hash"])
    return dict(bytes=body, sig=l5.sign(p.key, "MC1 snapshot", body), wsigs=[], leaves=snap["leaves"])


def forked(with_rule):
    """A centre signs two snapshots under one number. It shows the first to witnesses 0, 1 and 2
    and the second to 1, 2 and 3, and then goes on from the first. Returns the world, the two
    snapshots, and the signatures on each of its next two."""
    w = world5(1, rules=dict(witness_stops=with_rule))
    new_site(w, associate=False)
    publish(w)
    a = w.pubs[0]
    Env.now += 3600
    first = a.publish(w.wits[:3])
    second = sibling(a, first)
    a.countersigned(second, w.wits[1:])
    later = []
    for _ in range(2):
        Env.now += 3600
        later.append(len(a.publish(w.wits)["wsigs"]))
    return w, first, second, later


def test_a_witness_that_is_shown_two_histories():
    """A witness is a reader (10.3). Shown two snapshots that a centre signed and that cannot
    both be its history, it keeps both, tells its owner, and signs nothing more for that centre.
    It goes on serving what it signed and sealing where it stopped. Before, it refused the
    second and went on signing the first: a centre that was caught lost nothing by it."""
    proof = "this centre signed two snapshots under one number"
    w, first, second, later = forked(with_rule=False)
    assert (len(first["wsigs"]), len(second["wsigs"]), later) == (3, 1, [3, 3])       # FAULT
    assert not any(x.reader.stopped for x in w.wits)
    w, first, second, later = forked(with_rule=True)
    a = w.pubs[0]
    # Two witnesses saw both. With them stopped the centre has no quorum on either history.
    assert (len(first["wsigs"]), len(second["wsigs"]), later) == (3, 1, [1, 1])
    assert why(lambda: reader_of(w).accept_snapshot(a.latest())) == "too few witnesses"
    # The fourth signed the second, and was then shown a snapshot numbered one above it on another parent.
    assert [x.wid for x in w.wits if x.reader.stopped] == [101, 102, 103]
    assert [l5.parse_snapshot(y["bytes"])["seq"] for y in w.wits[3].reader.stopped[a.cid]] == [2, 3]
    nxt = a.snapshots[-1]
    for x in w.wits[1:3]:
        assert x.reader.stopped[a.cid] == (dict(bytes=first["bytes"], sig=first["sig"]), dict(bytes=second["bytes"], sig=second["sig"]))
        assert all(l5.verify(a.key, "MC1 snapshot", y["bytes"], y["sig"]) for y in x.reader.stopped[a.cid])
        assert x.reader.alarms == [("a centre signed two snapshots under one number", a.cid)]     # told once
        assert why(lambda: x.countersign(nxt["bytes"], nxt["sig"], nxt["leaves"], a.snapshots)) == proof
        assert why(lambda: word(x, a.cid).catch_up(a.cid, dict(nxt), a.snapshots)) == proof
        # it serves what it signed, hears the owner, and says where it stopped
        served = x.latest(a.cid)
        assert served["bytes"] == first["bytes"] and served["wsigs"][0][0] == x.wid
    x = w.wits[1]
    m = w.gov.issue_manifest(roster(w.wits), [(p.cid, p.operator, l5.ACTIVE, p.key) for p in w.pubs], w.quorum)
    seal = x.take_manifest(*m)[a.cid]
    assert seal[1:3] == head_of(first) and a.cid in x.reader.stopped                  # and stays stopped under the next
    # A second snapshot the centre did not sign stops nobody.
    w, first, second, later = forked(with_rule=True)
    a, x = w.pubs[0], w.wits[0]
    last = a.snapshots[-1]
    forged = sibling(a, last)
    assert why(lambda: x.countersign(forged["bytes"], rand(32), forged["leaves"])) == "signature" and not x.reader.stopped
    # The second is asked for the centre's signature, and not for the hash it gives the
    # manifest: a centre is not let off for naming a manifest nobody holds.
    named = l5.parse_snapshot(last["bytes"])
    body = l5.snapshot_bytes(a.cid, named["seq"], named["time"] + 1, named["prev"], named["root"], named["n"],
                             named["manifest_version"], rand(64), named["policy_version"], named["policy_hash"])
    shown = copy.deepcopy(x)
    assert why(lambda: shown.countersign(body, l5.sign(a.key, "MC1 snapshot", body), last["leaves"])) == proof
    assert a.cid in shown.reader.stopped
    newer = body[:0] + l5.snapshot_bytes(a.cid, named["seq"], named["time"] + 1, named["prev"], named["root"], named["n"],
                                         named["manifest_version"] + 1, rand(64), named["policy_version"], named["policy_hash"])
    shown = copy.deepcopy(x)
    assert why(lambda: shown.countersign(newer, l5.sign(a.key, "MC1 snapshot", newer), last["leaves"])) == "a newer manifest is needed first"
    assert not shown.reader.stopped
    # Nor does a second snapshot under the number of one this witness holds on the word of the
    # roster before: it has checked no signature of the centre's on that one, and has one
    # snapshot to show, not two. It refuses the second as off its history.
    w = world5(1)
    new_site(w, associate=False)
    publish(w)
    a = w.pubs[0]
    new, m2 = new_roster(w)
    x = new[0]
    x.begin(a.cid, w.seals[a.cid], a.snapshots)
    assert x.last[a.cid]["sig"] is None and x.last[a.cid]["hash"] == mc.H(a.snapshots[-1]["bytes"])
    twin = sibling(a, a.snapshots[-1])
    assert why(lambda: x.countersign(twin["bytes"], twin["sig"], twin["leaves"])) == "does not follow the last snapshot signed"
    assert not x.reader.stopped


def test_snapshot_rules():
    w = world5()
    new_site(w, associate=False)
    snaps = publish(w)
    a, cid = w.pubs[0], w.pubs[0].cid
    r = l5.Reader(w.manifest[0])
    assert why(lambda: r.accept_snapshot(a.latest())) == "a newer policy table is needed first"
    r.accept_policy(*w.policy)
    s = r.accept_snapshot(a.latest())
    assert s["seq"] == 1 and s["witnessed"] and len(snaps[0]["wsigs"]) == 4
    r.accept_snapshot(a.latest())                                                     # the same again
    # signature
    assert why(lambda: r.accept_snapshot(dict(a.latest(), sig=rand(32)))) == "signature"
    b = w.pubs[1]
    assert why(lambda: reader_of(w).accept_snapshot(dict(b.latest(), sig=a.latest()["sig"]))) == "signature"
    # witnesses: a quorum of them, each counted once
    three, two = envelope(a.latest(), a.latest()["wsigs"][:3]), envelope(a.latest(), a.latest()["wsigs"][:2])
    assert reader_of(w).accept_snapshot(three)["witnessed"]
    assert why(lambda: l5.Reader(w.manifest[0]).accept_snapshot(two)) is not None
    assert why(lambda: reader_of(w).accept_snapshot(two)) == "too few witnesses"
    assert why(lambda: reader_of(w).accept_snapshot(dict(two, wsigs=two["wsigs"] * 3))) == "too few witnesses"
    assert not reader_of(w).accept_snapshot(two, need_witnesses=False)["witnessed"]   # profile T may
    # ... a witness's signature on another snapshot does not count
    assert why(lambda: reader_of(w).accept_snapshot(dict(a.latest(), wsigs=b.latest()["wsigs"]))) == "too few witnesses"
    # ... nor one from a key the manifest does not name
    stranger = witness(109)
    stranger.start(w.manifest[0])
    forged = [(109, l5.sign(stranger.key, "MC1 witness", l5.witness_message(w.manifest[0], a.latest()["bytes"])))]
    assert why(lambda: reader_of(w).accept_snapshot(dict(two, wsigs=two["wsigs"] + forged))) == "too few witnesses"
    # age
    Env.now += DAY
    assert r.accept_snapshot(a.latest())["seq"] == 1                                  # 24 hours old: the last moment
    Env.now += 1
    assert why(lambda: r.accept_snapshot(a.latest())) == "the snapshot is too old, or from the future"
    assert rejects(lambda: r.entry(cid, SITES, SITE_ID, a.site(SITE_ID)[2]))          # nor act on the one held
    assert r.overdue([cid, b.cid]) == [cid, b.cid]                                    # a site tells its operator
    snaps2 = publish(w, step=10)
    Env.now -= 400
    assert why(lambda: r.accept_snapshot(a.latest())) == "the snapshot is too old, or from the future"
    Env.now += 100                                                                    # 300 ahead is within the allowance
    assert r.accept_snapshot(a.latest())["seq"] == 2 and r.overdue([cid, b.cid]) == [b.cid]
    Env.now += 300
    # going back
    Env.now -= DAY                                                                    # so that age is not the reason
    assert why(lambda: r.accept_snapshot(envelope(snaps[0]))) == "older than the snapshot held"
    Env.now += DAY
    assert snaps2[0]["bytes"] != snaps[0]["bytes"]
    # a later number with an earlier time
    s = l5.parse_snapshot(a.latest()["bytes"])
    body = l5.snapshot_bytes(a.cid, 3, s["time"], s["hash"], s["root"], s["n"], 1, s["manifest_hash"], 1, s["policy_hash"])
    assert why(lambda: r.accept_snapshot(dict(bytes=body, sig=l5.sign(a.key, "MC1 snapshot", body), wsigs=[]),
                                         need_witnesses=False)) == "a later snapshot with an earlier time"
    body = l5.snapshot_bytes(a.cid, 3, s["time"] + 1, s["hash"], s["root"], s["n"], 1, s["manifest_hash"], 1, mc.H(b"x"))
    assert why(lambda: r.accept_snapshot(dict(bytes=body, sig=l5.sign(a.key, "MC1 snapshot", body), wsigs=[]),
                                         need_witnesses=False)) == "the snapshot names another policy table"
    body = l5.snapshot_bytes(a.cid, 3, s["time"] + 1, s["hash"], s["root"], s["n"], 1, mc.H(b"x"), 1, s["policy_hash"])
    assert why(lambda: r.accept_snapshot(dict(bytes=body, sig=l5.sign(a.key, "MC1 snapshot", body), wsigs=[]),
                                         need_witnesses=False)) == "the snapshot names another manifest"


def test_what_a_manifest_may_name():
    """One witness for each operator, no two with one key, none run by a centre's operator, and a
    quorum that two dishonest witnesses are needed to split. Or no witnesses at all."""
    w = world5(1)
    p, keys = w.pubs[0], w.gov.keys
    cs = [(p.cid, 1, l5.ACTIVE, p.key)]
    parse = lambda ws, q, centres=cs: why(lambda: l5.parse_manifest(l5.manifest_bytes(1, 0, l5.Z64, 2, keys, q, ws, centres)))
    ws = roster(w.wits)
    assert parse(ws, 3) is None and parse(ws, 4) is None
    assert parse(ws, 5) == "a quorum no set of witnesses could meet"
    assert parse(ws, 2) == "one dishonest witness could sign two snapshots"
    assert parse(ws[:3], 2) == "one dishonest witness could sign two snapshots"       # two of three
    assert parse(ws[:3], 3) is None and parse(ws[:2], 2) is None
    assert parse(ws[:1], 1) == "one dishonest witness could sign two snapshots"
    assert parse(ws, 0) == "one dishonest witness could sign two snapshots"
    assert parse([(100, 50, ws[0][2]), (101, 50, ws[1][2])] + ws[2:], 3) == "an operator runs one witness"
    assert parse([ws[0], (101, 51, ws[0][2])] + ws[2:], 3) == "two witnesses share a key"
    assert parse([(100, 1, ws[0][2])] + ws[1:], 3) == "a witness is run by a centre's operator"
    assert parse(ws, 3, cs + [(mc.u16(2), 52, l5.ACTIVE, rand(32))]) == "a witness is run by a centre's operator"
    # a deployment with no witnesses has a manifest too. Nothing under it is witnessed.
    mc.reset(b"none")
    gov, c = l5.Governance(), mc.Centre(1)
    p = l5.Publisher(c, operator=1)
    cs = [(p.cid, 1, l5.ACTIVE, p.key)]
    manifest, policy = gov.issue_manifest([], cs, 0), gov.issue_policy()
    p.learn(manifest, policy)
    Env.now += 3600
    p.publish()
    def reader():
        r = l5.Reader(manifest[0])
        r.accept_policy(*policy)
        return r
    assert why(lambda: reader().accept_snapshot(p.latest())) == "too few witnesses"
    assert not reader().accept_snapshot(p.latest(), need_witnesses=False)["witnessed"]
    assert rejects(lambda: l5.parse_manifest(l5.manifest_bytes(1, 0, l5.Z64, 2, gov.keys, 1, [], cs)))


def split_quorum(with_rule, n_wit, quorum, dishonest=0):
    """A centre signs two snapshots under one number and shows each to as few witnesses as it
    can. `dishonest` of the witnesses it must show both to will sign both. Returns whether a
    reader accepts the first as witnessed, and whether another accepts the second."""
    try:
        w = world5(1, n_wit=n_wit, quorum=quorum, rules=dict(quorums_overlap=with_rule))
    except Reject as e:
        return str(e)
    new_site(w, associate=False)
    a = w.pubs[0]
    Env.now += 3600
    first = a.publish(w.wits[:quorum])
    second = sibling(a, first)
    a.countersigned(second, w.wits[n_wit - quorum:])     # those that signed the first refuse
    for x in w.wits[n_wit - quorum:quorum][:dishonest]:  # unless they are the centre's friends
        second["wsigs"].append(x._signed(second["bytes"]))
    accepts = lambda snap: why(lambda: reader_of(w).accept_snapshot(envelope(snap))) is None
    return accepts(first), accepts(second)


def test_two_quorums_share_two_witnesses():
    """What a quorum is worth. Two snapshots under one number are both witnessed only if some
    witness signs both. With n witnesses and a quorum of q, 2q - n of them must. A manifest asks
    for that to be two, so that one dishonest witness is not enough."""
    assert split_quorum(False, 4, 2) == (True, True)                 # FAULT: two of four, and every witness honest
    assert split_quorum(False, 3, 2) == (True, False)                # two of three holds while all are honest ...
    assert split_quorum(False, 3, 2, dishonest=1) == (True, True)    # FAULT: ... and falls to one that is not
    assert split_quorum(True, 4, 2) == "one dishonest witness could sign two snapshots"
    assert split_quorum(True, 3, 2) == "one dishonest witness could sign two snapshots"
    assert split_quorum(True, 4, 3) == (True, False)
    assert split_quorum(True, 4, 3, dishonest=1) == (True, False)
    assert split_quorum(True, 4, 3, dishonest=2) == (True, True)     # the limit, as stated
    assert split_quorum(True, 5, 4, dishonest=2) == (True, False)
    assert split_quorum(True, 3, 3, dishonest=2) == (True, False)    # three of three: nothing splits it, and one absence stops it


def test_two_snapshots_under_one_number():
    """A centre shows one snapshot to some and another to others. Whoever sees both stops using
    that centre, and holds the proof: both carry its signature. No two can both be witnessed."""
    w = world5()
    new_site(w, associate=False)
    publish(w)
    a = w.pubs[0]
    r = reader_of(w)
    r.accept_snapshot(a.latest())
    Env.now += 3600
    first = a.publish(w.wits[:3])                        # shown to witnesses 0, 1 and 2
    second = sibling(a, first)
    a.countersigned(second, w.wits[1:])                  # shown to witnesses 1, 2 and 3
    assert len(first["wsigs"]) == 3 and [x for x, _ in second["wsigs"]] == [103]
    # a reader given the second alone refuses it for want of witnesses
    lone = reader_of(w)
    assert why(lambda: lone.accept_snapshot(envelope(second))) == "too few witnesses"
    # a reader that takes snapshots without witnesses, as profile T may, can be shown either
    lone.accept_snapshot(envelope(second), need_witnesses=False)
    proof = a.site(SITE_ID)[2]
    assert lone.entry(a.cid, SITES, SITE_ID, proof) is not None
    # and stops when it sees the other. It keeps both, signatures and all, to show.
    assert why(lambda: lone.accept_snapshot(a.latest())) == "this centre signed two snapshots under one number"
    one, two = lone.stopped[a.cid]
    assert (one, two) == (dict(bytes=second["bytes"], sig=second["sig"]), dict(bytes=first["bytes"], sig=first["sig"]))
    assert all(l5.verify(a.key, "MC1 snapshot", x["bytes"], x["sig"]) for x in (one, two)) and len(lone.alarms) == 1
    assert why(lambda: lone.entry(a.cid, SITES, SITE_ID, proof)) == "this centre signed two snapshots under one number"
    Env.now += 3600
    a.publish(w.wits)
    Env.now += 3600
    a.publish(w.wits)                                    # two numbers on: nothing about it conflicts with what is held
    assert why(lambda: lone.accept_snapshot(a.latest())) == "this centre signed two snapshots under one number"
    assert len(lone.alarms) == 1
    assert lone.accept_snapshot(w.pubs[1].latest())["seq"] == 1                       # the other centre is untouched
    # a forged second snapshot stops nobody
    r.accept_snapshot(envelope(first))
    assert why(lambda: r.accept_snapshot(dict(envelope(second), sig=rand(32)))) == "signature" and not r.stopped
    # the next number on a parent other than the one held is the same proof, a number later
    r = reader_of(w)
    r.accept_snapshot(envelope(first))
    s = l5.parse_snapshot(a.snapshots[2]["bytes"])
    body = l5.snapshot_bytes(a.cid, s["seq"], s["time"], mc.H(second["bytes"]), s["root"], s["n"], 1,
                             s["manifest_hash"], 1, s["policy_hash"])
    child = dict(bytes=body, sig=l5.sign(a.key, "MC1 snapshot", body), wsigs=[])
    assert why(lambda: r.accept_snapshot(child, need_witnesses=False)) == "this centre signed two snapshots under one number"
    assert r.stopped[a.cid][1] == dict(bytes=body, sig=child["sig"])
    # a reader that skipped a number cannot tell, and takes it
    r = reader_of(w)
    Env.now -= 3600
    r.accept_snapshot(envelope(a.snapshots[0]))
    Env.now += 3600
    assert r.accept_snapshot(child, need_witnesses=False)["seq"] == 3


def test_witness_rules():
    w = world5(1)
    new_site(w, associate=False)
    p, wit = w.pubs[0], w.wits[0]
    Env.now += 3600
    s1 = p.publish()
    args = lambda s: (s["bytes"], s["sig"], s["leaves"])
    assert rejects(lambda: wit.countersign(s1["bytes"], rand(32), s1["leaves"]))
    assert why(lambda: p.publish()) == "a snapshot is later than the one before"       # two in one second
    wid, sig = wit.countersign(*args(s1))
    assert l5.verify(wit.key, "MC1 witness", mc.H(w.manifest[0]) + s1["bytes"], sig)   # under the manifest it holds
    assert wit.countersign(*args(s1)) == (wid, sig)                                    # asked again
    Env.now += 3600
    s2 = p.publish()
    Env.now += 3600
    s3 = p.publish()
    # a witness that missed a number signs the next if it is shown what lies between
    assert why(lambda: wit.countersign(*args(s3))) == "does not follow the last snapshot signed"
    assert why(lambda: wit.countersign(*args(s3), [s1["bytes"]])) == "does not follow the last snapshot signed"
    assert why(lambda: wit.countersign(*args(s2))) == "time"                           # an hour old: it signs what is dated now
    # it signs none of what it missed, and checks all of it: each is needed with its leaves
    assert why(lambda: wit.countersign(*args(s3), [s2["bytes"]])) == "the snapshots in between are needed, with their leaves"
    assert why(lambda: wit.countersign(*args(s3), [dict(s2, leaves=s2["leaves"][:-1])])) \
        == "the leaves are not sorted, or do not make the root"
    wit.countersign(*args(s3), [s2])
    assert why(lambda: wit.countersign(*args(s2))) == "does not follow the last snapshot signed"
    assert why(lambda: wit.countersign(*args(s1))) == "does not follow the last snapshot signed"
    root, n = l5.parse_snapshot(s3["bytes"])["root"], len(s3["leaves"])
    def mk(seq, time, prev, mv=1, pv=1, mh=None):
        b = l5.snapshot_bytes(p.cid, seq, time, prev, root, n, mv, mh or mc.H(w.manifest[0]), pv, mc.H(w.policy[0]))
        return b, l5.sign(p.key, "MC1 snapshot", b), s3["leaves"]
    h3 = mc.H(s3["bytes"])
    # The next number on another parent: the centre signed it, and it signed the one this witness
    # holds. That is two histories, and a witness shown it stops (below). This one is not shown.
    shown = copy.deepcopy(wit)
    assert why(lambda: shown.countersign(*mk(4, Env.now + 1, mc.H(s2["bytes"])))) \
        == "this centre signed two snapshots under one number"
    assert p.cid in shown.reader.stopped and not wit.reader.stopped
    # a later number with nothing to join it to the last
    assert why(lambda: wit.countersign(*mk(5, Env.now + 1, h3))) == "does not follow the last snapshot signed"
    four = mk(4, Env.now + 1, h3)
    # a snapshot it missed is held to the order of time as well
    back = mk(4, l5.parse_snapshot(s3["bytes"])["time"], h3)
    assert why(lambda: wit.countersign(*mk(5, Env.now + 1, mc.H(back[0])), [dict(bytes=back[0], leaves=back[2])])) == "time"
    ahead = mk(4, Env.now + 301, h3)
    assert why(lambda: wit.countersign(*mk(5, Env.now + 1, mc.H(ahead[0])), [dict(bytes=ahead[0], leaves=ahead[2])])) == "time"
    # and to its number: a witness that has signed nothing is not started on a history numbered out of order
    five = mk(5, Env.now + 1, l5.Z64)
    assert why(lambda: w.wits[1].countersign(*mk(2, Env.now + 2, mc.H(five[0])), [dict(bytes=five[0], leaves=five[2])])) \
        == "the snapshots in between are needed, with their leaves"
    assert why(lambda: wit.countersign(*mk(5, Env.now + 2, mc.H(mk(4, Env.now + 1, mc.H(s2["bytes"]))[0])),
                                       [mk(4, Env.now + 1, mc.H(s2["bytes"]))[0]])) == "does not follow the last snapshot signed"
    assert why(lambda: wit.countersign(*mk(4, Env.now, h3))) == "time"                # not later than the last
    assert why(lambda: wit.countersign(*mk(4, Env.now + 301, h3))) == "time"          # from the future
    assert why(lambda: wit.countersign(*mk(4, Env.now + 1, h3, pv=0))) == "the manifest or the policy table went back"
    assert why(lambda: wit.countersign(*mk(4, Env.now + 1, h3, mv=0))) == "the manifest or the policy table went back"
    assert why(lambda: wit.countersign(*mk(4, Env.now + 1, h3, mv=2))) == "a newer manifest is needed first"
    assert why(lambda: wit.countersign(*mk(4, Env.now + 1, h3, mh=mc.H(b"another")))) == "the snapshot names another manifest"
    Env.now += 302
    assert why(lambda: wit.countersign(*four)) == "time"                              # 301 seconds old
    Env.now -= 1
    assert wit.countersign(*four)[0] == wid                                           # 300
    assert wit.countersign(*mk(5, Env.now + 300, mc.H(four[0])))[0] == wid
    # a centre the manifest does not name
    stranger = l5.Publisher(mc.Centre(9), operator=9)
    stranger.learn(w.manifest, w.policy)
    Env.now += 3600
    s = stranger.publish()
    assert why(lambda: wit.countersign(*args(s))) == "not a centre of the manifest"
    assert why(lambda: reader_of(w).accept_snapshot(stranger.latest(), need_witnesses=False)) == "not a centre of the manifest"
    # a witness serves what it signed: the snapshot, and a proof for any key
    r = reader_of(w)
    Env.now -= 3600
    held = r.accept_snapshot(wit.latest(p.cid), need_witnesses=False)
    assert held["seq"] == 5 and not held["witnessed"] and r.entry(p.cid, SITES, SITE_ID, wit.site(p.cid, SITE_ID)) is not None


def backdated_notice(with_rule):
    """A centre announces a new identity key for a site in a snapshot it shows to nobody. A week
    later it shows the witnesses that snapshot and one in which the key has changed. Returns how
    many witnesses sign each."""
    w = world5(1, rules=dict(witness_clock=with_rule))
    new_site(w)
    publish(w)
    a = w.pubs[0]
    thief = mc.Site(SITE_ID)
    trec = l5.record_of(thief, NAME, 1)
    a.replace_identity(trec[0], trec[1], validator(thief))
    now = Env.now + WAIT + 2 * 3600
    Env.now += 3600
    a.publish()                                          # the announcement, dated when it was made
    Env.now = now - 60
    a.publish()                                          # the change
    assert a.sites[SITE_ID]["parsed"]["identity"] == thief.identity
    Env.now = now
    for snap in a.snapshots[-2:]:
        a.countersigned(snap, w.wits)
    return [len(snap["wsigs"]) for snap in a.snapshots[-2:]]


def test_a_witness_signs_what_is_dated_now():
    """A waiting period is worth the time somebody could have seen the announcement. A witness's
    signature says a snapshot was shown at its time, so a witness signs nothing dated in the
    past, and counts a waiting period from the announcement it signed itself."""
    assert backdated_notice(with_rule=False) == [4, 4]   # FAULT: a week's notice, given in a second
    assert backdated_notice(with_rule=True) == [0, 0]
    # (the first rule asked for the next number on the last one signed, and nothing of the date)
    w = world5(1, rules=dict(witness_clock=False, witness_stops=False))
    new_site(w, associate=False)
    a, wit = w.pubs[0], w.wits[0]
    snaps = []
    for _ in range(3):
        Env.now += 3600
        snaps.append(a.publish())
    args = lambda s: (s["bytes"], s["sig"], s["leaves"], [x["bytes"] for x in snaps])
    wit.countersign(*args(snaps[0]))
    assert why(lambda: wit.countersign(*args(snaps[2]))) == "does not follow the last snapshot signed"
    twin = sibling(a, snaps[0])
    s2 = l5.parse_snapshot(snaps[1]["bytes"])
    body = l5.snapshot_bytes(a.cid, 2, s2["time"], mc.H(twin["bytes"]), s2["root"], s2["n"], 1, s2["manifest_hash"], 1, s2["policy_hash"])
    assert why(lambda: wit.countersign(body, l5.sign(a.key, "MC1 snapshot", body), snaps[1]["leaves"])) \
        == "does not follow the last snapshot signed"
    body = l5.snapshot_bytes(a.cid, 3, s2["time"], mc.H(snaps[0]["bytes"]), s2["root"], s2["n"], 1, s2["manifest_hash"], 1, s2["policy_hash"])
    assert why(lambda: wit.countersign(body, l5.sign(a.key, "MC1 snapshot", body), snaps[1]["leaves"])) \
        == "does not follow the last snapshot signed"                                  # the right parent, a number skipped
    assert wit.countersign(*args(snaps[1]))[0] == 100 and wit.countersign(*args(snaps[2]))[0] == 100
    # One witness misses the announcement. It signs the next snapshot, and the change a waiting
    # period after that, not before. The other three are a quorum without it.
    w = world5(1)
    site = new_site(w)
    publish(w)
    a, late = w.pubs[0], w.wits[3]
    heir = mc.Site(SITE_ID)
    hrec = l5.record_of(heir, NAME, 1)
    a.replace_identity(hrec[0], hrec[1], validator(heir))
    Env.now += 3600
    assert len(a.publish(w.wits[:3])["wsigs"]) == 3
    due = Env.now + WAIT
    Env.now += 3600
    assert len(a.publish(w.wits)["wsigs"]) == 4          # the late one takes the gap, and sees the announcement now
    assert late.noticed[(a.cid, SITE_ID)][1] == Env.now and w.wits[0].noticed[(a.cid, SITE_ID)][1] == Env.now - 3600
    Env.now = due
    change = a.publish(w.wits)
    assert a.sites[SITE_ID]["parsed"]["identity"] == heir.identity
    assert [x for x, _ in change["wsigs"]] == [100, 101, 102]
    assert why(lambda: late.countersign(change["bytes"], change["sig"], change["leaves"], a.snapshots)) \
        == "this witness has not seen the announcement for a waiting period"
    Env.now = due + 3599
    assert [x for x, _ in a.publish(w.wits)["wsigs"]] == [100, 101, 102]
    Env.now = due + 3600
    assert len(a.publish(w.wits)["wsigs"]) == 4          # its own week is up
    # An announcement may give more notice than it must. The change waits for the date it gave.
    w = world5(1)
    site = new_site(w)
    publish(w)
    a = w.pubs[0]
    a.replace_identity(hrec[0], hrec[1], validator(heir))
    a.sites[SITE_ID]["pending"]["start"] = Env.now + 3600 + 2 * WAIT
    publish(w)
    Env.now += WAIT + 3600                               # every witness has had its week
    held, p = dict(a.sites[SITE_ID]), a.sites[SITE_ID]["pending"]
    a.sites[SITE_ID].update(record=p["record"], sig=p["sig"], parsed=p["parsed"], pending=None)
    early = a.publish(w.wits)
    assert a.sites[SITE_ID]["parsed"]["identity"] == heir.identity and early["wsigs"] == []
    assert why(lambda: w.wits[0].countersign(early["bytes"], early["sig"], early["leaves"], a.snapshots)) \
        == "an identity key changed without being announced"
    a.snapshots.pop()
    a.sites[SITE_ID] = held
    Env.now += WAIT
    assert len(a.publish(w.wits)["wsigs"]) == 4 and a.sites[SITE_ID]["parsed"]["identity"] == heir.identity
    # A witness that was away for all of it has not served the announcement, and takes the change on a quorum's word.
    w = world5(1)
    site = new_site(w)
    publish(w)
    a, away = w.pubs[0], w.wits[3]
    a.replace_identity(hrec[0], hrec[1], validator(heir))
    Env.now += 3600
    a.publish(w.wits[:3])
    Env.now += WAIT
    a.publish(w.wits[:3])
    assert a.sites[SITE_ID]["parsed"]["identity"] == heir.identity
    Env.now += 3600
    snap = a.publish(w.wits)
    assert len(snap["wsigs"]) == 3
    chain = list(a.snapshots)
    assert why(lambda: away.countersign(snap["bytes"], snap["sig"], snap["leaves"], chain)) \
        == "this witness has not seen the announcement for a waiting period"
    assert (a.cid, SITE_ID) not in away.noticed                           # and learns nothing from what it refused
    assert why(lambda: word(away, a.cid).catch_up(a.cid, dict(snap, wsigs=snap["wsigs"][:2]), chain)) == "too few witnesses"
    assert why(lambda: word(away, a.cid).catch_up(a.cid, snap, chain[:-2])) == "does not follow the last snapshot signed"
    assert why(lambda: word(away, a.cid).catch_up(a.cid, dict(snap, leaves=snap["leaves"][:-1]), chain)) \
        == "the leaves are not sorted, or do not make the root"
    assert why(lambda: word(away, a.cid).catch_up(a.cid, dict(snap, sig=rand(32)), chain)) == "signature"
    word(away, a.cid).catch_up(a.cid, snap, chain)
    assert why(lambda: word(away, a.cid).catch_up(a.cid, snap, chain)) == "does not follow the last snapshot signed"
    Env.now += 3600
    assert len(a.publish(w.wits)["wsigs"]) == 4
    assert site.site_id == SITE_ID


def forked_roster(with_rule):
    """Two witnesses of four are replaced, one at a time. Witness 0 never hears of the second
    manifest, and witness 1 never hears of the third. Every witness is honest. The centre then
    signs two snapshots under one number, and shows one to witnesses 0, 1 and 2 and the other to
    3, 4 and 5. Returns which of the two a reader at each of the three manifests accepts."""
    w = world5(1, rules=dict(sealed_roster=with_rule))
    new_site(w, associate=False)
    publish(w)
    a = w.pubs[0]
    old, first_manifest, first_policy = list(w.wits), w.manifest, w.policy
    readers = [reader_of(w)]
    new = [witness(104), witness(105)]
    next_manifest(w, old[1:] + new[:1], hear=old[1:] + new[:1])
    readers.append(reader_of(w))
    next_manifest(w, old[2:] + new, hear=old[2:] + new)
    readers.append(reader_of(w))
    a.learn(first_manifest, first_policy)                # the centre goes on naming the first manifest, as it may
    Env.now += 3600
    first = a.publish(old[:3])
    second = sibling(a, first)
    a.countersigned(second, old[3:] + new)
    took = lambda r, snap: why(lambda: r.accept_snapshot(envelope(snap))) is None
    return ["".join(name for name, snap in (("A", first), ("B", second)) if took(copy.deepcopy(r), snap)) for r in readers]


@as_the_tenth_review_left_it
def test_a_roster_changes():
    """A quorum of one roster and a quorum of another need share nobody. So a witness signs under
    the manifest it holds, a reader counts the signatures made under the manifest it holds, and
    a new roster starts from the head that a quorum of the old one sealed."""
    assert forked_roster(with_rule=False) == ["A", "", "B"]          # FAULT: two histories, both witnessed, nobody lying
    assert forked_roster(with_rule=True) == ["", "", "B"]
    w = world5()
    new_site(w, associate=False)
    publish(w)
    a, b = w.pubs
    old, joiner = list(w.wits), witness(104)
    lagging = reader_of(w)
    Env.now += 3600
    two = a.publish(old[:1])                             # witness 0 has signed number 2. The others stopped at 1.
    b.publish(old)
    one = a.snapshots[0]
    m2 = next_manifest(w, old[1:] + [joiner], begin=False)
    seals = w.seals[a.cid]
    assert sorted((x[0], x[1]) for x in seals) == [(100, 2), (101, 1), (102, 1), (103, 1)]
    args = lambda s: (s["bytes"], s["sig"], s["leaves"])
    Env.now += 3600
    three = a.publish()
    # nobody signs until the roster before has sealed, and the witness left out never signs again
    assert why(lambda: old[1].countersign(*args(three), [two["bytes"]])) == "the roster before has not sealed this centre"
    assert why(lambda: old[0].countersign(*args(three))) == "not a witness of the manifest held"
    # too few seals, seals of another centre, and seals addressed to another manifest
    assert why(lambda: joiner.begin(a.cid, seals[:2], a.snapshots)) == "too few of the roster before have sealed this centre"
    assert why(lambda: joiner.begin(a.cid, seals[:2] * 2, a.snapshots)) == "too few of the roster before have sealed this centre"
    assert why(lambda: joiner.begin(a.cid, w.seals[b.cid], a.snapshots)) == "too few of the roster before have sealed this centre"
    stale = [(x.wid, 1, one and mc.H(one["bytes"]), l5.sign(x.key, "MC1 seal", mc.H(w.manifest[0][:-1]) + a.cid + mc.u64(1) + mc.H(one["bytes"])))
             for x in old[1:]]
    assert why(lambda: joiner.begin(a.cid, stale, a.snapshots)) == "too few of the roster before have sealed this centre"
    forged = [(109, 1, mc.H(one["bytes"]), rand(32))]
    assert why(lambda: joiner.begin(a.cid, seals[1:3] + forged, a.snapshots)) == "too few of the roster before have sealed this centre"
    # The heads sealed are 1, 1, 1 and 2. A witness shown number 1 alone goes on from there: a
    # quorum of seals lies under it, and nothing it was shown says the centre signed number 2.
    # Shown number 2 before it has signed anything, it moves on to it.
    short = witness(105)
    short.start(m2[0], parent=lagging.manifest_bytes)
    short.begin(a.cid, seals, [one])
    assert short._head(a.cid) == (1, mc.H(one["bytes"]))
    short.begin(a.cid, seals, a.snapshots)
    assert short._head(a.cid) == (2, mc.H(two["bytes"])) and short.last[a.cid]["seq"] == 1
    l5.RULES5["counted_history"] = False                 # as it stood: one head it could not place stopped the witness
    assert why(lambda: joiner.begin(a.cid, seals, [one])) == "the sealed heads are not one history"
    l5.RULES5["counted_history"] = True
    assert why(lambda: joiner.begin(a.cid, seals, [two, dict(one, leaves=one["leaves"][:-1])])) \
        == "the leaves are not sorted, or do not make the root"
    assert why(lambda: joiner.begin(a.cid, seals, [two])) == "a snapshot the roster before checked is needed to start"
    # a seal that says only where its witness stopped is not counted: every witness says what it checked
    bare_seals = [seal_of(x, m2[0], a.cid, (1, mc.H(one["bytes"]))) for x in old[1:]]
    assert why(lambda: joiner.begin(a.cid, [seals[0]] + bare_seals, a.snapshots)) \
        == "too few of the roster before have sealed this centre"
    l5.RULES5.update(weighed_seals=False, signed_base=False)    # as it stood: counted, and saying nothing of what was checked
    assert why(lambda: joiner.begin(a.cid, [seals[0]] + bare_seals, a.snapshots)) \
        == "a snapshot the roster before checked is needed to start"
    l5.RULES5.update(weighed_seals=True, signed_base=True)
    # what a witness knows is under its signature: it cannot be cut off a seal, or changed
    for cut in ([x[:4] for x in seals], [x[:4] + (x[4][:-1],) for x in seals]):
        assert why(lambda: joiner.begin(a.cid, cut, a.snapshots)) == "too few of the roster before have sealed this centre"
    joiner.begin(a.cid, seals, a.snapshots)
    # It will sign what descends from number 2. It compares with number 1: three say they
    # checked that, and only the witness that has left checked number 2.
    assert joiner._head(a.cid) == (2, mc.H(two["bytes"])) and joiner.last[a.cid]["seq"] == 1
    # three seals are a quorum, and these three stopped at 1: a witness may start from there
    other = witness(106)
    other.start(m2[0], parent=lagging.manifest_bytes)
    other.begin(a.cid, seals[1:], a.snapshots)
    assert other._head(a.cid) == (1, mc.H(one["bytes"]))
    bare = witness(110)
    bare.start(m2[0], parent=lagging.manifest_bytes)
    assert why(lambda: bare.begin(a.cid, seals[1:], [])) == "a snapshot the roster before checked is needed to start"
    assert why(lambda: word(bare, a.cid).catch_up(a.cid, dict(two, wsigs=[]), [])) == "the roster before has not sealed this centre"
    # A new witness checks the head it starts from as it would check one it was asked to sign,
    # whatever the roster before sealed. (Here three of the old roster seal what the centre likes.)
    def sealed_by_three(snap):
        s = l5.parse_snapshot(snap["bytes"])
        return [seal_of(x, m2[0], a.cid, (s["seq"], s["hash"]), checked=(s["seq"], s["hash"])) for x in old[1:]]
    def head(leaves, cid=a.cid, key=a.key):
        body = l5.snapshot_bytes(cid, 2, Env.now, mc.H(one["bytes"]), l5.tree_root([l5.leaf_hash(*x) for x in leaves]),
                                 len(leaves), 1, mc.H(lagging.manifest_bytes), 1, mc.H(lagging.policy_bytes))
        return dict(bytes=body, sig=l5.sign(key, "MC1 snapshot", body), leaves=leaves,
                    wsigs=[(x.wid, l5.sign(x.key, "MC1 witness", mc.H(lagging.manifest_bytes) + body)) for x in old[1:]])
    good = two["leaves"]
    swapped = [good[0], (SITES, b"\xfe" * 16, bytes(l5.ENTRY_LEN))] + good[1:]
    cases = [(head(swapped), "the leaves are not sorted, or do not make the root"),
             (dict(head(good), leaves=[good[0], (SITES, good[1][1], rand(l5.ENTRY_LEN)), good[2]]),
              "the leaves are not sorted, or do not make the root"),
             (head(good, cid=b.cid), "signature")]
    for h, reason in cases:
        assert why(lambda: bare.begin(a.cid, sealed_by_three(h), [h, one])) == reason, reason
    assert a.cid not in bare.open
    # The centre's signature on it is not checked again. The seals name it by its hash, and the
    # witnesses that checked it checked the signature then, under the key the centre had then.
    h = dict(head(good), sig=rand(32))
    bare.begin(a.cid, sealed_by_three(h), [h, one])
    assert bare._head(a.cid)[0] == 2 and bare.last[a.cid]["seq"] == 2
    # heads that are not one history: the centre is caught, and nothing starts
    twin = sibling(a, two)
    fork = seal_of(old[1], m2[0], a.cid, (2, mc.H(twin["bytes"])), checked=(1, mc.H(one["bytes"])))
    third = witness(107)
    third.start(m2[0], parent=lagging.manifest_bytes)
    assert why(lambda: third.begin(a.cid, [seals[0], fork] + seals[2:], a.snapshots + [twin])) \
        == "the sealed heads are not one history"
    assert a.cid not in third.open
    # a witness that joins without the manifest before has nothing to check a seal against
    blind = witness(108)
    blind.start(m2[0])
    assert why(lambda: blind.begin(a.cid, seals, a.snapshots)) == "the manifest before is needed to start"
    assert rejects(lambda: blind.start(m2[0], parent=m2[0]))
    # the roster starts: each from the sealed head, and then they sign as one
    for x in w.wits:
        x.begin(a.cid, seals, a.snapshots)
        x.begin(b.cid, w.seals[b.cid], b.snapshots)
    assert all(x._head(a.cid)[0] == 2 for x in w.wits)
    a.countersigned(three, w.wits)
    assert len(three["wsigs"]) == 4
    # a reader on the old manifest counts none of these signatures, and is told nothing false
    assert why(lambda: lagging.accept_snapshot(envelope(three))) == "a newer manifest is needed first"
    Env.now += 3600
    b.manifest = lagging.manifest_bytes, None            # centre B still names the old manifest
    late_b = b.publish(w.wits)
    assert len(late_b["wsigs"]) == 4 and l5.parse_snapshot(late_b["bytes"])["manifest_version"] == 1
    reader = reader_of(w)
    assert reader.accept_snapshot(envelope(three))["witnessed"]
    assert reader.accept_snapshot(envelope(late_b))["witnessed"]
    # a signature made under the old manifest is worth nothing under the new, by the same witness
    old_sig = [(x.wid, l5.sign(x.key, "MC1 witness", l5.witness_message(lagging.manifest_bytes, three["bytes"]))) for x in w.wits[:3]]
    assert why(lambda: reader_of(w).accept_snapshot(envelope(three, old_sig))) == "too few witnesses"
    assert joiner.op == 54


def poisoned_handover(dishonest):
    """Three of four witnesses are replaced at once. The centre has signed a snapshot in which a
    site's identity key is swapped, unannounced, and shown it to `dishonest` of the old
    witnesses. Each of them seals it as where it stopped and as what it checked. Returns how many
    of the new roster then sign the next snapshot, which shows the swapped key."""
    w = world5(1)
    new_site(w)
    publish(w)
    a, old = w.pubs[0], list(w.wits)
    forger = mc.Site(SITE_ID)
    frec = l5.record_of(forger, NAME, 2)
    a.sites[SITE_ID].update(record=frec[0], sig=frec[1], parsed=l5.parse_record(frec[0]))
    Env.now += 3600
    swapped = a.publish()
    new = [witness(104), witness(105), witness(106)]
    m2 = next_manifest(w, old[:1] + new, begin=False)
    s = l5.parse_snapshot(swapped["bytes"])
    liars = old[4 - dishonest:]
    lies = [seal_of(x, m2[0], a.cid, (s["seq"], s["hash"]), checked=(s["seq"], s["hash"])) for x in liars]
    seals = [x for x in w.seals[a.cid] if x[0] not in [y.wid for y in liars]] + lies
    for x in w.wits:
        x.begin(a.cid, seals, a.snapshots)
        assert x._head(a.cid) == (s["seq"], s["hash"])   # what they sign next descends from the swap, or they sign nothing
    Env.now += 3600
    return len(a.publish(w.wits)["wsigs"])


@as_the_tenth_review_left_it
def test_a_new_witness_starts_from_what_was_checked():
    """One witness can seal whatever the centre has signed, as where it stopped and as what it
    checked. A new witness compares with the newest snapshot that two of the old roster say they
    checked, so that one of them was honest."""
    assert poisoned_handover(dishonest=1) == 0
    assert poisoned_handover(dishonest=2) == 3           # the limit, as stated: two dishonest witnesses of four


def second_history(w, p):
    """The centre behind publisher `p` starts again from nothing, with a key of its own for the
    site, and asks the witnesses of the world as it now is. Returns whether a reader holding the
    newest manifest takes its first snapshot as witnessed."""
    twin = l5.Publisher(mc.Centre(int.from_bytes(p.cid, "big")), operator=p.operator)
    twin.key = p.key
    twin.learn(w.manifest, w.policy)
    forger = mc.Site(SITE_ID)
    twin.register(*l5.record_of(forger, NAME, 1), validate=validator(forger))
    Env.now += 3600
    snap = twin.publish(w.wits)
    return why(lambda: reader_of(w).accept_snapshot(envelope(snap))) is None


def returning_centre(with_rule):
    """A manifest drops a centre, and three of four witnesses change. The next manifest names the
    centre again. To the three new witnesses it is a centre with no history. Returns whether a
    second history of it is then witnessed, beside the one a reader of the first manifest holds."""
    w = world5(rules=dict(unbroken_chain=with_rule))
    new_site(w, associate=False)
    publish(w)
    a, b = w.pubs
    assert reader_of(w).accept_snapshot(b.latest())["witnessed"]
    try:
        next_manifest(w, w.wits[:1] + [witness(104), witness(105), witness(106)],
                      centres=[(a.cid, a.operator, l5.ACTIVE, a.key)])
        next_manifest(w, resign=False)      # the centre does not show the new witnesses what it has
    except Reject as e:
        return str(e)
    return second_history(w, b)


def witnesses_dropped(with_rule):
    """A manifest names no witnesses. The next names four new ones. Nothing was sealed, because
    there was nobody to start. Returns whether a second history of the centre is then witnessed."""
    w = world5(1, rules=dict(unbroken_chain=with_rule))
    new_site(w, associate=False)
    publish(w)
    assert reader_of(w).accept_snapshot(w.pubs[0].latest())["witnessed"]
    try:
        next_manifest(w, [], quorum=0)
        next_manifest(w, [witness(104 + i) for i in range(4)], quorum=3, resign=False)
    except Reject as e:
        return str(e)
    return second_history(w, w.pubs[0])


def unstarted_roster(with_rule):
    """Three of four witnesses change, and the three new ones are never shown the old roster's
    seals. So they never start the centre. At the next manifest each seals where it stopped,
    which is nowhere, and three such seals are a quorum. Returns whether a second history of the
    centre is then witnessed."""
    w = world5(rules=dict(unbroken_chain=with_rule))
    new_site(w, associate=False)
    publish(w)
    assert reader_of(w).accept_snapshot(w.pubs[1].latest())["witnessed"]
    next_manifest(w, w.wits[:1] + [witness(104), witness(105), witness(106)], begin=False)
    next_manifest(w, hear=w.wits[1:], resign=False)      # the one witness that knows is kept away
    return second_history(w, w.pubs[1])


def suspended_across(with_rule):
    """The same, with nothing withheld. The centre is suspended when three witnesses change, so
    under that manifest nobody may start it, and it is active again in the next."""
    w = world5(rules=dict(unbroken_chain=with_rule))
    new_site(w, associate=False)
    publish(w)
    a, b = w.pubs
    rows = lambda status: [(a.cid, a.operator, l5.ACTIVE, a.key), (b.cid, b.operator, status, b.key)]
    next_manifest(w, w.wits[:1] + [witness(104), witness(105), witness(106)], centres=rows(l5.SUSPENDED))
    next_manifest(w, centres=rows(l5.ACTIVE), hear=w.wits[1:], resign=False)
    forked = second_history(w, b)
    Env.now += 3600
    return forked, len(b.publish(w.wits)["wsigs"])


def test_the_chain_of_rosters_is_unbroken():
    """A roster starts each centre from where the one before stopped. So there is always one
    before, and it always knows: no manifest drops a centre, none goes from witnesses to none,
    and a witness seals only a centre it has started."""
    assert returning_centre(with_rule=False) is True                 # FAULT: two histories, both witnessed
    assert returning_centre(with_rule=True) == "a centre is suspended, never dropped"
    assert witnesses_dropped(with_rule=False) is True                # FAULT: the same
    assert witnesses_dropped(with_rule=True) == "a federation with witnesses does not go without"
    assert unstarted_roster(with_rule=False) is True                 # FAULT: the same
    assert unstarted_roster(with_rule=True) is False
    assert suspended_across(with_rule=False)[0] is True              # FAULT: the same
    assert suspended_across(with_rule=True) == (False, 3)            # its one history goes on
    # a witness signs nothing for a suspended centre, though it has started it
    w = world5()
    new_site(w, associate=False)
    publish(w)
    a, b = w.pubs
    next_manifest(w, centres=[(a.cid, a.operator, l5.ACTIVE, a.key), (b.cid, b.operator, l5.SUSPENDED, b.key)],
                  resign=False)
    assert all(b.cid in x.open for x in w.wits)
    Env.now += 3600
    assert b.publish(w.wits)["wsigs"] == []
    # a witness that never started a centre has no seal to give, and one that did has
    w = world5()
    publish(w)
    late = witness(104)
    Env.now += 10
    m = w.gov.issue_manifest(roster(w.wits[:3] + [late]), [(p.cid, p.operator, l5.ACTIVE, p.key) for p in w.pubs], 3)
    late.start(m[0], parent=w.manifest[0])
    Env.now += 10
    m3 = w.gov.issue_manifest(roster(w.wits[:3] + [late]), [(p.cid, p.operator, l5.ACTIVE, p.key) for p in w.pubs], 3)
    assert w.wits[0].take_manifest(*m) and late.take_manifest(*m3) == {}
    # a federation that never had witnesses may gain them
    w = world5(1, n_wit=0, quorum=0)
    new_site(w, associate=False)
    publish(w)
    next_manifest(w, [witness(104 + i) for i in range(4)], quorum=3)
    Env.now += 3600
    assert len(w.pubs[0].publish(w.wits)["wsigs"]) == 4


def announce(w, a):
    """Somebody whose key the name answers for asks centre `a` for the name. Returns their site
    and the hash of their key."""
    them = mc.Site(SITE_ID)
    a.replace_identity(*l5.record_of(them, NAME, 1), validator(them))
    return them, l5.identity_hash(them.identity)


def held_back_notice(with_rule):
    """A centre dates the snapshot that announces a new key, and shows it to the witnesses two
    minutes later. Returns how many sign the change at the date announced, and how many sign
    the snapshot an hour after."""
    w = world5(1, rules=dict(served_notice=with_rule))
    new_site(w, associate=False)
    publish(w)
    a = w.pubs[0]
    announce(w, a)
    Env.now += 3600
    said = a.publish()
    Env.now += 120
    a.countersigned(said, w.wits)
    assert len(said["wsigs"]) == 4
    Env.now = a.sites[SITE_ID]["pending"]["start"]
    at_the_date = len(a.publish(w.wits)["wsigs"])
    Env.now += 3600
    return at_the_date, len(a.publish(w.wits)["wsigs"])


def moved_date(with_rule, fresh_clock=True):
    """Every witness has heard the owner's objection to an announcement. The centre moves the
    announcement's date by a second. Returns how many witnesses sign that, and how many sign the
    change when the moved date comes. Under the rule the first is no fault: what they sign is a
    new announcement, which they serve for a week of its own and the owner may object to.
    `fresh_clock` off: a new announcement may be due a week after the last snapshot signed."""
    w = world5(1, rules=dict(dated_announcement=with_rule, fresh_clock=fresh_clock))
    site = new_site(w, associate=False)
    a = w.pubs[0]
    _, them = announce(w, a)
    publish(w)
    due = a.sites[SITE_ID]["pending"]["start"]
    for x in w.wits:
        x.hear_withdrawal(a.cid, l5.withdrawal_bytes(site.identity, SITE_ID, them, due))
    a.sites[SITE_ID]["pending"]["start"] = due + 1
    moved = len(publish(w)[0]["wsigs"])
    Env.now = due + 1 - 3600
    return moved, len(publish(w)[0]["wsigs"])


def two_dates(forked, objects_at_witnesses):
    """A centre shows the witnesses an announcement, and shows the owner the same key under
    another date, in a snapshot no witness is given. The owner objects to what the centre showed
    it, and every witness hears. With `objects_at_witnesses` it also reads its entry at a
    witness, and objects to what is served there. `forked`: the centre drops the snapshot it
    showed the owner, and goes on from the one before. Returns how many witnesses sign the change."""
    w = world5(1)
    site = new_site(w, associate=False)
    a = w.pubs[0]
    _, them = announce(w, a)
    publish(w)
    due = a.sites[SITE_ID]["pending"]["start"]
    a.sites[SITE_ID]["pending"]["start"] = due + 1
    Env.now += 3600
    shown = a.publish()                                                   # to the owner alone
    e = l5.parse_entry(dict((k, v) for r, k, v in shown["leaves"] if r == SITES)[SITE_ID])
    objections = [(e["pending"], e["pending_from"])]
    if objects_at_witnesses:
        head = l5.parse_snapshot(w.wits[0].latest(a.cid)["bytes"])
        served = l5.parse_entry(l5.check_proof(head["root"], head["n"], SITES, SITE_ID, w.wits[0].site(a.cid, SITE_ID)))
        objections.append((served["pending"], served["pending_from"]))
    assert len(set(objections)) == len(objections)
    for x in w.wits:
        for i, (pending, start) in enumerate(objections):
            # a witness takes an objection to what it serves, and it does not serve what the owner was shown
            assert why(lambda: x.hear_withdrawal(a.cid, l5.withdrawal_bytes(site.identity, SITE_ID, pending, start))) \
                == (None if i else "the registry this witness holds does not show that announcement")
    if forked:
        a.snapshots.pop()
        a.sites[SITE_ID]["pending"]["start"] = due
    Env.now = due + 1
    return len(a.publish(w.wits)["wsigs"])


def brought_forward(with_rule):
    """A centre moves an announcement's date a second earlier. Returns why a witness refuses."""
    w = world5(1, rules=dict(dated_announcement=with_rule))
    new_site(w, associate=False)
    a = w.pubs[0]
    announce(w, a)
    publish(w)
    a.sites[SITE_ID]["pending"]["start"] -= 1
    Env.now += 3600
    s = a.publish()
    return why(lambda: w.wits[0].countersign(s["bytes"], s["sig"], s["leaves"]))


def objected(w, holders):
    """An announcement at the world's first centre, shown in a snapshot, and the owner's
    objection heard by `holders` of the witnesses. Returns the key a witness files it under.
    The owner is kept as `w.owner`, and the witnesses as `w.old`."""
    site = new_site(w, associate=False)
    a = w.pubs[0]
    _, them = announce(w, a)
    publish(w)
    due = a.sites[SITE_ID]["pending"]["start"]
    for x in w.wits[:holders]:
        x.hear_withdrawal(a.cid, l5.withdrawal_bytes(site.identity, SITE_ID, them, due))
    w.owner, w.old = site, list(w.wits)
    return a.cid, SITE_ID, l5.identity_hash(site.identity), them, due


def forgotten_objection(with_rule):
    """Two of four witnesses have heard the owner's objection, and the centre ignores it. The
    whole roster changes. Returns how many of the new roster have heard the objection, and how
    many sign the next snapshot, which still shows the announcement."""
    w = world5(1, rules=dict(seal_carries=with_rule))
    key = objected(w, holders=2)
    new = [witness(104 + i) for i in range(4)]
    next_manifest(w, new)
    return sum(key in x.withdrawn for x in new), len(publish(w)[0]["wsigs"])


def notice_across(with_rule):
    """A replacement is announced, and the witnesses serve it for all but the last hour of its
    week. Then the whole roster changes. Returns how many of the new roster sign at the date
    announced, and in each of the two hours after."""
    w = world5(1, rules=dict(seal_carries=with_rule))
    new_site(w, associate=False)
    a = w.pubs[0]
    announce(w, a)
    publish(w)
    due = a.sites[SITE_ID]["pending"]["start"]
    Env.now = due - 2 * 3600
    assert len(publish(w)[0]["wsigs"]) == 4
    next_manifest(w, [witness(104 + i) for i in range(4)])
    return [len(publish(w, step=at - Env.now)[0]["wsigs"]) for at in (due, due + 3600, due + 7200)]


def two_handovers(with_rule):
    """The roster changes twice with no snapshot between, and nothing is signed again in
    between. Returns how many of the third roster sign the next snapshot."""
    w = world5(1, rules=dict(seal_carries=with_rule))
    publish(w)
    next_manifest(w, [witness(104 + i) for i in range(4)], resign=False)
    next_manifest(w, [witness(108 + i) for i in range(4)], resign=False)
    return len(publish(w)[0]["wsigs"])


def dark_witness(with_rule):
    """A replacement is announced, and all four witnesses sign that. The owner objects, the
    centre complies, and three witnesses sign the registry without the announcement. The fourth
    is shown nothing. At the date first announced the centre makes the change after all. One of
    the three is dishonest, and seals that snapshot as where it stopped and what it checked.
    Then the roster changes. Returns what the fourth witness says of the change, how many of
    the new roster sign the snapshot after it, and whose key a reader then holds for the name."""
    w = world5(1, rules=dict(every_step=with_rule))
    site = new_site(w, associate=False)
    a = w.pubs[0]
    thief, them = announce(w, a)
    publish(w)
    due = a.sites[SITE_ID]["pending"]["start"]
    liar, b, c, dark = w.wits
    held = copy.deepcopy(a.sites[SITE_ID]["pending"])
    a.withdraw(l5.withdrawal_bytes(site.identity, SITE_ID, them, due))
    for _ in range(2):
        Env.now += 3600
        assert len(a.publish([liar, b, c])["wsigs"]) == 3
    r = reader_of(w)
    r.accept_snapshot(a.latest())
    assert l5.parse_entry(r.entry(a.cid, SITES, SITE_ID, a.site(SITE_ID)[2]))["pending"] == l5.Z32   # withdrawn, and witnessed
    Env.now = due
    a.sites[SITE_ID]["pending"] = held
    theft = a.publish()
    said = why(lambda: dark.countersign(theft["bytes"], theft["sig"], theft["leaves"], a.snapshots))
    for x in (b, c):
        assert why(lambda: x.countersign(theft["bytes"], theft["sig"], theft["leaves"], a.snapshots)) \
            == "an identity key changed without being announced"
    new = [witness(104 + i) for i in range(4)]
    m2 = next_manifest(w, new, hear=[liar, b, c, dark] + new, begin=False)
    head = (l5.parse_snapshot(theft["bytes"])["seq"], mc.H(theft["bytes"]))
    seals = [x for x in w.seals[a.cid] if x[0] in (b.wid, dark.wid)] + [seal_of(liar, m2[0], a.cid, head, checked=head)]
    for x in new:
        x.begin(a.cid, seals, a.snapshots)
    Env.now += 3600
    signed = len(a.publish(new)["wsigs"])
    r = reader_of(w)
    if why(lambda: r.accept_snapshot(a.latest())):
        return said, signed, None
    e = l5.parse_entry(r.entry(a.cid, SITES, SITE_ID, a.site(SITE_ID)[2]))
    return said, signed, {them: "the thief's", l5.identity_hash(site.identity): "the site's"}[e["identity_hash"]]


@as_the_tenth_review_left_it
def test_a_witness_checks_every_step():
    """A witness may miss snapshots, and signs none of those. It checks every one of them before
    it signs the next: each against the one before. Compared across a gap, a registry can look
    like the lawful next step of one that was changed in between."""
    assert dark_witness(with_rule=False) == (None, 4, "the thief's")     # FAULT: a withdrawn replacement, witnessed
    assert dark_witness(with_rule=True) == ("an identity key changed without being announced", 0, None)


def test_a_week_on_the_witness_s_own_clock():
    """The seven days are the owner's time to see an announcement. A witness counts them from
    when it first signed one, by its own clock: a centre dates a snapshot as it likes, within
    300 seconds, and shows it when it likes."""
    assert held_back_notice(with_rule=False) == (4, 4)               # FAULT: two minutes of the week spent in transit
    assert held_back_notice(with_rule=True) == (0, 4)


def test_an_announcement_is_a_key_and_a_date():
    """An objection names an announcement by its key and its date. So does a witness: with
    either changed it is a new announcement, due a waiting period after the last snapshot the
    witness signed, and served from nothing."""
    assert moved_date(with_rule=False) == (4, 4)                     # FAULT: a second's move, and the objection names nothing
    assert moved_date(with_rule=True, fresh_clock=False) == (4, 0)
    # ... and now it is not signed at all: a new announcement is due a week after the snapshot that makes it
    assert moved_date(with_rule=True) == (0, 0)
    # the rule before stopped a date from moving earlier, and that only
    assert brought_forward(with_rule=False) == "an announced change was brought forward"
    assert brought_forward(with_rule=True) == "a change of identity key must be announced a waiting period ahead"
    # moved a waiting period on, it is a new announcement: signed, counted from now, and open to a new objection
    w = world5(1)
    site = new_site(w, associate=False)
    a = w.pubs[0]
    _, them = announce(w, a)
    publish(w)
    due = a.sites[SITE_ID]["pending"]["start"]
    first = w.wits[0].noticed[(a.cid, SITE_ID)]
    assert first == (them, Env.now, due)
    # The owner objects to it at two witnesses. The objection is to that key under that date.
    for x in w.wits[:2]:
        x.hear_withdrawal(a.cid, l5.withdrawal_bytes(site.identity, SITE_ID, them, due))
    later = Env.now + 3600 + WAIT                                         # a week after the snapshot that will show it
    a.sites[SITE_ID]["pending"]["start"] = later
    again = l5.withdrawal_bytes(site.identity, SITE_ID, them, later)
    # an objection is to what a witness serves, and no witness serves the new date yet
    assert why(lambda: w.wits[0].hear_withdrawal(a.cid, again)) == "the registry this witness holds does not show that announcement"
    # A new announcement: all four sign it, the two that objected to the old one among them.
    # They hold nothing against the key under its new date until the owner says so.
    assert len(publish(w)[0]["wsigs"]) == 4
    assert not w.wits[0].withdrawn and not w.wits[1].withdrawn
    assert w.wits[1].noticed[(a.cid, SITE_ID)] == (them, Env.now, later)
    assert why(lambda: w.wits[0].hear_withdrawal(a.cid, again)) is None   # the owner reads it there, and objects
    Env.now = later - 2 * 3600
    assert len(publish(w)[0]["wsigs"]) == 3                               # the witness that heard refuses, and three sign
    # The new date comes, and the three have served the new announcement a week to the second.
    # The fourth checks the snapshot it would not sign, and the objection it heard stops the change.
    assert len(publish(w)[0]["wsigs"]) == 3
    assert l5.parse_entry(dict((k, v) for r, k, v in a.snapshots[-1]["leaves"])[SITE_ID])["identity_hash"] == them
    # A snapshot shown to the owner alone is part of the history every witness checks.
    assert two_dates(forked=False, objects_at_witnesses=False) == 0
    # The limit: one the centre then leaves out of its history is not. The owner reads at the witnesses too.
    assert two_dates(forked=True, objects_at_witnesses=False) == 4
    assert two_dates(forked=True, objects_at_witnesses=True) == 0


@as_the_tenth_review_left_it
def test_what_a_seal_carries():
    """A change of witnesses must not lose what the old ones knew. A seal says where its witness
    stopped, which registry it checked, which announcements it serves and since when, and which
    objections it has heard."""
    assert forgotten_objection(with_rule=False) == (0, 4)            # FAULT: an honest roster forgets the owner's objection
    assert forgotten_objection(with_rule=True) == (4, 0)
    assert notice_across(with_rule=False) == [0, 0, 0]               # FAULT: an honest hand-over stops the centre for a week
    assert notice_across(with_rule=True) == [0, 4, 4]                # 300 seconds for the old roster's clocks, so the hour after
    assert two_handovers(with_rule=False) == 0                       # FAULT: a roster that signed nothing leaves nothing to start from
    assert two_handovers(with_rule=True) == 4
    # Any three seals are a quorum, and whoever shows them picks. Two holders of an objection are in every three.
    w = world5(1)
    a = w.pubs[0]
    key = objected(w, holders=2)
    m1 = w.manifest[0]
    m2 = next_manifest(w, [witness(104 + i) for i in range(4)], begin=False)
    for left_out in range(4):
        x = witness(110 + left_out)
        x.start(m2[0], parent=m1)
        x.begin(a.cid, [s for s in w.seals[a.cid] if s[0] != 100 + left_out], a.snapshots)
        assert key in x.withdrawn and x.noticed[(a.cid, SITE_ID)][0] == key[3]
    # one holder is not: the three others' seals start a witness that has not heard
    w = world5(1)
    a = w.pubs[0]
    key = objected(w, holders=1)
    m1 = w.manifest[0]
    m2 = next_manifest(w, [witness(104 + i) for i in range(4)], begin=False)
    x = witness(110)
    x.start(m2[0], parent=m1)
    x.begin(a.cid, w.seals[a.cid][1:], a.snapshots)
    assert key not in x.withdrawn
    # An announcement counts from the time two of the old roster say they first signed it. One
    # witness that names an early time moves nothing, and an objection nobody signed is not heard.
    w = world5(1)
    a, old = w.pubs[0], list(w.wits)
    key = objected(w, holders=0)
    since, m1 = old[0].noticed[(a.cid, SITE_ID)][1], w.manifest[0]
    Env.now += 3600
    m2 = next_manifest(w, [witness(104 + i) for i in range(4)], begin=False)
    head = old[0]._head(a.cid)
    forged = l5.withdrawal_bytes(rand(32), SITE_ID, key[3], key[4])
    early = seal_of(old[3], m2[0], a.cid, head, checked=head, notices=[(SITE_ID, key[3], key[4], 0)], withdrawals=[forged])
    x = w.wits[0]
    x.begin(a.cid, w.seals[a.cid][:3] + [early], a.snapshots)
    assert x.noticed[(a.cid, SITE_ID)] == (key[3], since + SKEW, key[4])
    # the objection another key signed is to nothing the registry shows under that key: it is not kept
    assert not x.withdrawn and not x._objected(a.cid, SITE_ID, x.last[a.cid]["sites"][SITE_ID])
    l5.RULES5["spent_objection"] = False                 # as it stood: kept, with no force, and carried on for good
    y = witness(112)
    y.start(m2[0], parent=m1)
    y.begin(a.cid, w.seals[a.cid][:3] + [early], a.snapshots)
    assert list(y.withdrawn.values()) == [forged] and not y._objected(a.cid, SITE_ID, y.last[a.cid]["sites"][SITE_ID])
    l5.RULES5["spent_objection"] = True
    Env.now += 3600
    s = a.publish()
    assert x.countersign(s["bytes"], s["sig"], s["leaves"])[0] == 104
    a.snapshots.pop()
    Env.now -= 3600
    y = witness(111)
    y.start(m2[0], parent=m1)
    y.begin(a.cid, w.seals[a.cid][:2] + [early], a.snapshots)             # two honest seals and the liar's
    assert y.noticed[(a.cid, SITE_ID)] == (key[3], since + SKEW, key[4])
    for bad in (early[4][:-1], early[4][:75], early[4][:72] + b"\xff\xff" + early[4][74:], b"\0" * 10):
        cut = (103, head[0], head[1], l5.sign(old[3].key, "MC1 seal", l5.Witness._sealed(m2[0], a.cid, *head, bad)), bad)
        z = witness(112)
        z.start(m2[0], parent=m1)
        # a seal that cannot be read is a seal that was not given
        assert why(lambda: z.begin(a.cid, w.seals[a.cid][:2] + [cut], a.snapshots)) \
            == "too few of the roster before have sealed this centre"
        l5.RULES5["weighed_seals"] = False               # FAULT: one witness's seal, and nobody starts
        assert why(lambda: z.begin(a.cid, [cut] + w.seals[a.cid][:3], a.snapshots)) == "malformed"
        l5.RULES5["weighed_seals"] = True
        assert why(lambda: z.begin(a.cid, [cut] + w.seals[a.cid][:3], a.snapshots)) is None


def late_registration(w):
    """A centre's first snapshot is signed by all four witnesses. Then a site registers, a
    replacement is announced, and one witness signs that. The owner objects to it. The roster
    changes, and a new witness is shown the seals of two that lag and of the one that heard: it
    starts from the first snapshot, which does not hold the site. Returns the centre, the new
    witness, and what the objection is filed under."""
    a = w.pubs[0]
    publish(w)
    site = new_site(w, associate=False)
    _, them = announce(w, a)
    Env.now += 3600
    assert len(a.publish(w.wits[3:])["wsigs"]) == 1
    due = a.sites[SITE_ID]["pending"]["start"]
    w.wits[3].hear_withdrawal(a.cid, l5.withdrawal_bytes(site.identity, SITE_ID, them, due))
    next_manifest(w, [witness(104 + i) for i in range(4)], begin=False)
    x = w.wits[0]
    x.begin(a.cid, w.seals[a.cid][:2] + w.seals[a.cid][3:], a.snapshots)
    assert x.last[a.cid]["seq"] == 1 and SITE_ID not in x.last[a.cid]["sites"] and x._head(a.cid)[0] == 2
    return a, x, (a.cid, SITE_ID, l5.identity_hash(site.identity), them, due)


@as_the_tenth_review_left_it
def test_an_objection_outlives_the_registry_it_was_checked_against():
    """A witness checks an objection against the registry it holds. A new witness may start
    from an older registry than the one the objection was checked against. It keeps the
    objection, and holds it against the announcement when it meets it."""
    a, x, key = late_registration(world5(1))
    assert key in x.withdrawn
    Env.now += 3600
    s = a.publish()
    assert why(lambda: x.countersign(s["bytes"], s["sig"], s["leaves"], a.snapshots)) == "the owner withdrew this announcement"


# ------------------------------------------------------------------ the second review of the repairs (review 9)
def head_of(snap):
    return l5.parse_snapshot(snap["bytes"])["seq"], mc.H(snap["bytes"])


def new_roster(w, hear=None):
    """Four new witnesses and the manifest that names them. The witnesses of `hear` seal (all
    of the old roster unless given). Nobody starts yet. Returns the witnesses and the manifest."""
    new = [witness(104 + i) for i in range(4)]
    m = next_manifest(w, new, hear=None if hear is None else list(hear) + new, begin=False, resign=False)
    return new, m


def shadowed_objection(with_rule):
    """Three of four witnesses have heard the owner's objection, and the centre ignores it. The
    fourth is dishonest. Its seal carries an objection to the same announcement, signed under a
    key of its own. The whole roster changes, and the dishonest seal is read first. Returns how
    many of the new roster sign the change at the date announced."""
    w = world5(1, rules=dict(owned_objection=with_rule))
    cid, _, _, them, due = objected(w, holders=3)
    a, liar = w.pubs[0], w.wits[3]
    own = l5.withdrawal_bytes(rand(32), SITE_ID, them, due)
    since = w.wits[0].noticed[(cid, SITE_ID)][1]
    new, m2 = new_roster(w)
    head = head_of(a.snapshots[-1])
    seals = [seal_of(liar, m2[0], cid, head, checked=head, notices=[(SITE_ID, them, due, since)], withdrawals=[own])] \
        + [x for x in w.seals[cid] if x[0] != liar.wid]
    for x in new:
        x.begin(cid, seals, a.snapshots)
    Env.now = due + SKEW
    return len(a.publish(new)["wsigs"])


def stuffed_seal(with_rule):
    """A centre announces a replacement in a snapshot it shows to one witness, a dishonest one.
    That witness's seal names the announcement twice, as served since the beginning of time.
    The whole roster changes. At the date announced the centre shows the new roster the
    announcement and the change together. Returns how many sign."""
    w = world5(1, rules=dict(weighed_seals=with_rule))
    new_site(w, associate=False)
    a, liar = w.pubs[0], w.wits[3]
    before = publish(w)[0]
    _, them = announce(w, a)
    Env.now += 3600
    shown = a.publish([liar])
    due = a.sites[SITE_ID]["pending"]["start"]
    new, m2 = new_roster(w)
    lie = seal_of(liar, m2[0], a.cid, head_of(shown), checked=head_of(before), notices=[(SITE_ID, them, due, 0)] * 2)
    for x in new:
        x.begin(a.cid, [lie] + [x for x in w.seals[a.cid] if x[0] != liar.wid], a.snapshots)
    Env.now = due
    return len(a.publish(new)["wsigs"])


def crowded_out(with_rule):
    """An announcement is served by all four witnesses for six days. One is dishonest: its seal
    names another announcement for the site twice, and is read first. The whole roster changes.
    Returns how many of the new roster sign the change when it is due."""
    w = world5(1, rules=dict(weighed_seals=with_rule, fresh_clock=with_rule))
    new_site(w, associate=False)
    a, liar = w.pubs[0], w.wits[3]
    _, them = announce(w, a)
    shown = publish(w)[0]
    due = a.sites[SITE_ID]["pending"]["start"]
    Env.now = due - DAY
    new, m2 = new_roster(w)
    lie = seal_of(liar, m2[0], a.cid, head_of(shown), checked=head_of(shown), notices=[(SITE_ID, rand(32), 0, 0)] * 2)
    for x in new:
        x.begin(a.cid, [lie] + [x for x in w.seals[a.cid] if x[0] != liar.wid], a.snapshots)
    Env.now = due + SKEW
    return len(a.publish(new)["wsigs"])


def stale_notice(with_rule, fresh_clock=True):
    """A replacement is announced for a date a month off, and all four witnesses sign that. An
    hour on it is withdrawn, and three sign: the fourth is away. A week before the date the
    centre announces it again, in a snapshot it holds back. A minute before the date it shows
    that to one honest witness. Then the roster changes, and the centre picks the seals: the
    witness that was away, which still counts the first announcement, the one that has served
    the second for a minute, and a dishonest one. Returns how many of the new roster sign the
    change at the date."""
    w = world5(1, rules=dict(weighed_seals=with_rule, fresh_clock=fresh_clock))
    new_site(w, associate=False)
    a = w.pubs[0]
    current, other, away, liar = w.wits
    publish(w)
    _, them = announce(w, a)
    due = a.sites[SITE_ID]["pending"]["start"] = Env.now + 30 * DAY
    assert len(publish(w)[0]["wsigs"]) == 4
    held = copy.deepcopy(a.sites[SITE_ID]["pending"])
    a.sites[SITE_ID]["pending"] = None
    Env.now += 3600
    assert len(a.publish([current, other, liar])["wsigs"]) == 3
    Env.now = due - WAIT
    a.sites[SITE_ID]["pending"] = held
    a.publish()                                          # dated now, and shown to nobody
    Env.now = due - 60
    shown = a.publish([current])
    assert len(shown["wsigs"]) == 1 and current.noticed[(a.cid, SITE_ID)][1] == Env.now
    new, m2 = new_roster(w, hear=[current, away, liar])
    lie = seal_of(liar, m2[0], a.cid, head_of(shown), checked=head_of(shown), notices=[(SITE_ID, them, due, 0)])
    for x in new:
        x.begin(a.cid, [lie] + [x for x in w.seals[a.cid] if x[0] != liar.wid], a.snapshots)
    Env.now = due
    return len(a.publish(new)["wsigs"])


@as_the_tenth_review_left_it
def test_what_a_seal_cannot_do():
    """A seal is one witness's word. It moves a new witness only as far as one witness may:
    it cannot stand in for the owner, count twice, speak of a registry its witness had not
    checked, or stop the others' seals from being read."""
    assert shadowed_objection(with_rule=False) == 4                  # FAULT: a stranger's objection in the owner's place
    assert shadowed_objection(with_rule=True) == 0
    assert stuffed_seal(with_rule=False) == 4                        # FAULT: one witness counted as two
    assert stuffed_seal(with_rule=True) == 0
    assert crowded_out(with_rule=False) == 0                         # FAULT: the notice three honest witnesses sent is lost
    assert crowded_out(with_rule=True) == 4
    assert stale_notice(with_rule=False, fresh_clock=False) == 4     # FAULT: a notice of an announcement since withdrawn
    assert stale_notice(with_rule=True, fresh_clock=False) == 0
    assert stale_notice(with_rule=True) == 0
    # the second part of a seal: each list in order, nothing twice
    w = world5(1)
    a = w.pubs[0]
    cid, _, mine, them, due = objected(w, holders=4)
    one, two = sorted(l5.withdrawal_bytes(rand(32), SITE_ID, them, due) for _ in range(2))
    head = head_of(a.snapshots[-1])
    more = lambda notices, withdrawals: l5.seal_more(head, [], []) [:72] + struct.pack(">H", len(notices)) + b"".join(
        site + key + mc.u64(start) + mc.u64(since) for site, key, start, since in notices) \
        + struct.pack(">H", len(withdrawals)) + b"".join(withdrawals)
    low, high = (b"\x01" * 16, them, due, 5), (b"\x02" * 16, them, due, 5)
    assert l5.parse_seal_more(more([low, high], [one, two]))["notices"] == [low, high]
    assert l5.parse_seal_more(l5.seal_more(head, [high, low], [two, one])) == l5.parse_seal_more(more([low, high], [one, two]))
    assert why(lambda: l5.parse_seal_more(more([high, low], []))) == "a seal names a site once, in order"
    assert why(lambda: l5.parse_seal_more(more([low, low], []))) == "a seal names a site once, in order"
    assert why(lambda: l5.parse_seal_more(more([], [two, one]))) == "a seal carries an objection once, in order"
    assert why(lambda: l5.parse_seal_more(more([], [one, one]))) == "a seal carries an objection once, in order"
    # An objection is filed under the key that signed it: the owner's, and a stranger's beside it.
    x = w.wits[0]
    assert (cid, SITE_ID, mine, them, due) in x.withdrawn and len(x.withdrawn) == 1
    x._keep_objection(cid, one)
    assert len(x.withdrawn) == 2 and x._objected(cid, SITE_ID, x.last[cid]["sites"][SITE_ID])
    l5.RULES5["owned_objection"] = False
    assert l5.Witness._filed(cid, l5.parse_withdrawal(one)) == (cid, SITE_ID, them, due)
    l5.RULES5["owned_objection"] = True
    # A new witness that starts within 300 seconds of the announcement counts from its own
    # clock: the old roster's time, with the allowance for its clocks, is later than now.
    w = world5(1)
    new_site(w, associate=False)
    a = w.pubs[0]
    announce(w, a)
    publish(w)
    since = w.wits[0].noticed[(a.cid, SITE_ID)][1]
    new, m2 = new_roster(w)
    new[0].begin(a.cid, w.seals[a.cid], a.snapshots)
    assert new[0].noticed[(a.cid, SITE_ID)][1] == Env.now < since + SKEW


def dragged_back(completed, seals=3, rules=()):
    """Three of four witnesses sign a centre's snapshots: two honest ones and a dishonest one.
    The fourth is honest, and stopped at the first. A site's identity key is replaced: announced
    and, with `completed`, done, all before the roster changes. Otherwise the change is due an
    hour after. The dishonest witness's seal names the first snapshot as the one it checked.
    seals: 3, the centre shows a new witness that seal, the lagging witness's and one other. 4,
    it shows all. Returns how many of the new roster sign the first snapshot after the change
    is due, and how many sign one a week and an hour after the roster changed."""
    w = world5(1, rules=rules)
    new_site(w, associate=False)
    a = w.pubs[0]
    w0, w1, lag, liar = w.wits
    first = publish(w)[0]
    Env.now += 3600
    a.publish([w0, w1, liar])                            # nothing announced yet
    _, them = announce(w, a)
    Env.now += 3600
    a.publish([w0, w1, liar])
    due, since = a.sites[SITE_ID]["pending"]["start"], Env.now
    Env.now = due + 400 if completed else due - 3600
    if completed:
        assert len(a.publish([w0, w1, liar])["wsigs"]) == 3
    new, m2 = new_roster(w)
    began = Env.now
    lie = seal_of(liar, m2[0], a.cid, head_of(a.snapshots[-1]), checked=head_of(first),
                  notices=[] if completed else [(SITE_ID, them, due, since)])
    shown = [lie] + [x for x in w.seals[a.cid] if x[0] in ((w0.wid, lag.wid) if seals == 3 else (w0.wid, w1.wid, lag.wid))]
    for x in new:
        x.begin(a.cid, shown, a.snapshots)
    Env.now = max(Env.now + 3600, due + 400)
    soon = len(a.publish(new)["wsigs"])
    Env.now = began + WAIT + 3600
    return soon, len(a.publish(new)["wsigs"])


def first_snapshot_handover(with_rule):
    """A centre publishes its first snapshot, and one witness has signed it when the roster
    changes. Every witness is honest. Returns why a new witness does not start, and how many of
    the new roster sign the next snapshot."""
    w = world5(1, rules=dict(signed_base=with_rule))
    a = w.pubs[0]
    Env.now += 3600
    a.publish(w.wits[:1])
    new, _ = new_roster(w, hear=w.wits[:3])
    said = [why(lambda: x.begin(a.cid, w.seals[a.cid], a.snapshots)) for x in new]
    Env.now += 3600
    return said[0], len(a.publish(new)["wsigs"])


@as_the_tenth_review_left_it
def test_where_a_new_witness_starts():
    """A new witness checks every step from the registry it starts from. Steps the old roster
    witnessed long ago are then judged by witnesses who were not there: a replacement made in
    good order looks like one made without notice. So it starts from the newest snapshot the
    roster before is known to have checked: one enough of them name, or one enough of them
    signed. A seal can name an older registry than its witness checked. A signature cannot be
    unsaid."""
    off = dict(signed_base=False)
    assert dragged_back(completed=True, rules=off) == (0, 0)         # FAULT: one seal, and the centre is stopped for good
    assert dragged_back(completed=True) == (4, 4)
    assert dragged_back(completed=False, rules=off) == (0, 0)        # FAULT: the same, for a change still to come
    assert dragged_back(completed=False, seals=4) == (4, 4)
    # Shown three seals, a new witness has one honest witness's word for the notice. That is
    # not enough to take over a time. It serves the announcement from when it started.
    assert dragged_back(completed=False) == (0, 4)
    # a centre whose first snapshot few had signed
    refused = "a snapshot the roster before checked is needed to start"
    assert first_snapshot_handover(with_rule=False) == (refused, 0)  # FAULT: four honest witnesses, and none can start
    assert first_snapshot_handover(with_rule=True) == (None, 4)
    # A snapshot counts as signed only on the history the seals end on. Here the centre forks at
    # number 2. One honest witness signs one side. Another signs the other, and a dishonest one with it.
    w = world5(1)
    a = w.pubs[0]
    w0, w1, w2, liar = w.wits
    one = publish(w)[0]
    Env.now += 3600
    two = a.publish([w0])
    twin = sibling(a, two)
    twin["wsigs"] = [x._signed(twin["bytes"]) for x in (w2, liar)]
    new, m2 = new_roster(w, hear=[w0, w1])
    shown = w.seals[a.cid] + [seal_of(liar, m2[0], a.cid, head_of(one), checked=head_of(one))]
    new[0].begin(a.cid, shown, a.snapshots + [twin])
    assert (new[0].last[a.cid]["seq"], new[0].last[a.cid]["hash"]) == head_of(one) and new[0]._head(a.cid) == head_of(two)
    # one signature of the roster before is one witness's word
    two["wsigs"] = two["wsigs"][:1]
    new[1].begin(a.cid, shown, a.snapshots)
    assert new[1].last[a.cid]["seq"] == 1
    two["wsigs"].append(liar._signed(two["bytes"]))
    new[2].begin(a.cid, shown, a.snapshots)
    assert new[2].last[a.cid]["seq"] == 2


def stale_catch_up(with_rule):
    """A replacement is announced for a date a month off, and all four witnesses sign that. An
    hour on it is withdrawn, and three sign: the fourth is away. A week before the date the
    centre announces it again, and shows that to the three a minute before the date. The fourth
    comes back and catches up. At the date the centre makes the change. One of the three is
    dishonest and signs it. Then the roster changes. Returns what the witness that caught up
    says of the change, and how many of the new roster sign the snapshot after it."""
    w = world5(1, rules=dict(fresh_clock=with_rule))
    new_site(w, associate=False)
    a = w.pubs[0]
    w0, w1, away, liar = w.wits
    publish(w)
    _, them = announce(w, a)
    due = a.sites[SITE_ID]["pending"]["start"] = Env.now + 30 * DAY
    assert len(publish(w)[0]["wsigs"]) == 4
    held = copy.deepcopy(a.sites[SITE_ID]["pending"])
    a.sites[SITE_ID]["pending"] = None
    Env.now += 3600
    assert len(a.publish([w0, w1, liar])["wsigs"]) == 3
    Env.now = due - WAIT
    a.sites[SITE_ID]["pending"] = held
    a.publish()
    Env.now = due - 60
    assert len(a.publish([w0, w1, liar])["wsigs"]) == 3
    kept = dict(away.noticed)
    assert why(lambda: word(away, a.cid).catch_up(a.cid, dict(a.snapshots[-1], leaves=[]), a.snapshots)) \
        == "the leaves are not sorted, or do not make the root"
    assert away.noticed == kept                          # a catch-up that fails changes nothing
    word(away, a.cid).catch_up(a.cid, a.snapshots[-1], a.snapshots)
    Env.now = due
    theft = a.publish()
    said = why(lambda: away.countersign(theft["bytes"], theft["sig"], theft["leaves"], a.snapshots))
    a.countersigned(theft, [w0, w1, away])
    theft["wsigs"].append(liar._signed(theft["bytes"]))
    new, m2 = new_roster(w, hear=[w0, away, liar])
    lie = seal_of(liar, m2[0], a.cid, head_of(theft), checked=head_of(theft), notices=[(SITE_ID, them, due, 0)])
    for x in new:
        x.begin(a.cid, [lie] + [x for x in w.seals[a.cid] if x[0] != liar.wid], a.snapshots)
    Env.now += 3600
    return said, len(a.publish(new)["wsigs"])


def sudden_date(with_rule, quiet, ahead):
    """A centre publishes nothing for `quiet` seconds, and then announces a replacement due
    `ahead` seconds on. Returns how many witnesses sign that."""
    w = world5(1, rules=dict(fresh_clock=with_rule))
    new_site(w, associate=False)
    a = w.pubs[0]
    publish(w)
    Env.now += quiet
    announce(w, a)
    a.sites[SITE_ID]["pending"]["start"] = Env.now + ahead
    return len(a.publish(w.wits)["wsigs"])


@as_the_tenth_review_left_it
def test_a_clock_that_starts_again():
    """A witness counts a waiting period for an announcement it has seen in every snapshot
    since. One that catches up across a gap has not: the announcement may have been withdrawn
    and made again there. And the period an announcement must run is counted from the snapshot
    that first shows it, which a witness that checks every step has in hand."""
    unserved = "this witness has not seen the announcement for a waiting period"
    assert stale_catch_up(with_rule=False) == (None, 4)              # FAULT: a minute's notice, and a new roster signs on
    assert stale_catch_up(with_rule=True) == (unserved, 0)
    assert sudden_date(with_rule=False, quiet=WAIT, ahead=1) == 4    # FAULT: a week's silence, and a change due the next second
    assert sudden_date(with_rule=True, quiet=WAIT, ahead=1) == 0
    assert sudden_date(with_rule=False, quiet=23 * 3600, ahead=WAIT - 23 * 3600 + 1) == 4     # FAULT: 23 hours off the week
    assert sudden_date(with_rule=True, quiet=23 * 3600, ahead=WAIT - 1) == 0
    assert sudden_date(with_rule=True, quiet=23 * 3600, ahead=WAIT) == 4
    # A new witness counts from when it starts, for what it starts with and was told nothing
    # of. Without that it would count from the first snapshot it signed, and a centre whose
    # next snapshot makes the change would never get one signed.
    assert dragged_back(completed=False, rules=dict(fresh_clock=False)) == (0, 0)             # FAULT
    assert dragged_back(completed=False) == (0, 4)


def test_a_missed_snapshot_is_this_centre_s():
    """A witness checks a snapshot it missed as it checks one it signs, as far as that goes:
    it is this centre's. The hash chain says the centre put it in its history, and no more."""
    w = world5(2)
    a, b = w.pubs
    x = w.wits[0]
    Env.now += 3600
    other = b.publish()
    Env.now += 10
    leaves = other["leaves"]
    body = l5.snapshot_bytes(a.cid, 2, Env.now, mc.H(other["bytes"]), l5.tree_root([l5.leaf_hash(*leaf) for leaf in leaves]),
                             len(leaves), 1, mc.H(w.manifest[0]), 1, mc.H(w.policy[0]))
    assert why(lambda: x.countersign(body, l5.sign(a.key, "MC1 snapshot", body), leaves, [other])) == "another centre's snapshot"
    assert a.cid not in x.last


def test_a_centre_changes_its_key_with_the_roster():
    """A manifest may give a centre a new snapshot key and new witnesses at once. The snapshot a
    new witness starts from was signed under the old key. It is taken on the word of the seals
    that name it: the witnesses that checked it held that key."""
    w = world5(1)
    a = w.pubs[0]
    publish(w)
    new_key = rand(32)
    next_manifest(w, [witness(104 + i) for i in range(4)], centres=[(a.cid, a.operator, l5.ACTIVE, new_key)], begin=False)
    a.key = new_key
    for x in w.wits:
        x.begin(a.cid, w.seals[a.cid], a.snapshots)
    assert len(publish(w)[0]["wsigs"]) == 4
    # and with a second change of roster before the centre has published under its new key
    w = world5(1)
    a = w.pubs[0]
    publish(w)
    a.key = rand(32)
    next_manifest(w, [witness(104 + i) for i in range(4)], centres=[(a.cid, a.operator, l5.ACTIVE, a.key)], resign=False)
    next_manifest(w, [witness(108 + i) for i in range(4)], resign=False)
    assert len(publish(w)[0]["wsigs"]) == 4
    # A witness's own head needs no showing: it asked for the centre's signature when it took
    # it. One witness signs a snapshot the others miss. The key changes with the manifest,
    # twice, and nothing is published between. No key that witness now holds verifies its
    # head, and no seal but its own names it.
    w = world5(1)
    a = w.pubs[0]
    publish(w)
    Env.now += 3600
    alone = a.publish(w.wits[:1])
    assert len(alone["wsigs"]) == 1
    first = w.wits[0]
    for _ in range(2):
        a.key = rand(32)
        next_manifest(w, centres=[(a.cid, a.operator, l5.ACTIVE, a.key)], begin=False, resign=False)
        for x in w.wits[1:]:
            x.begin(a.cid, [seal for seal in w.seals[a.cid] if seal[0] != first.wid], a.snapshots)
            assert x._head(a.cid) == head_of(a.snapshots[0])
        first.begin(a.cid, w.seals[a.cid], a.snapshots)
        assert a.cid in first.open and first._head(a.cid) == head_of(alone)
    assert len(publish(w)[0]["wsigs"]) == 4


@as_the_tenth_review_left_it
def test_a_witness_serves_what_it_signed():
    """Serving a snapshot is a read. It gives out the signature the witness made, and makes none."""
    w = world5(1)
    a = w.pubs[0]
    snap, = publish(w)
    x = w.wits[0]
    made, real = dict(snap["wsigs"])[x.wid], l5.sign
    def no_signing(*args):
        raise AssertionError("a read asked for a signature")
    l5.sign = no_signing
    try:
        assert x.latest(a.cid)["wsigs"] == [(x.wid, made)]
    finally:
        l5.sign = real
    # a snapshot it took from the roster before, and has not signed, it serves without a signature
    new = [witness(104 + i) for i in range(4)]
    next_manifest(w, new, resign=False)
    assert new[0].latest(a.cid)["bytes"] == snap["bytes"] and new[0].latest(a.cid)["wsigs"] == []
    # ... and without the centre's signature: it took the snapshot on the old roster's word, and checked none
    assert new[0].latest(a.cid)["sig"] is None
    a.countersigned(snap, new)
    assert len(new[0].latest(a.cid)["wsigs"]) == 1                        # its own, under the new manifest
    assert new[0].latest(a.cid)["sig"] == snap["sig"]                     # checked when it signed
    assert why(lambda: reader_of(w).accept_snapshot(new[0].latest(a.cid))) == "too few witnesses"
    assert reader_of(w).accept_snapshot(a.latest())["witnessed"]


def test_small_limits():
    """Two limits the first tests passed over."""
    # a record lists at most eight certificates
    site = mc.Site(SITE_ID)
    certs = [l5.cert_bytes(site.identity, SITE_ID, 3, rand(32), Env.now, Env.now + DAY) for _ in range(9)]
    assert l5.parse_record(l5.record_of(site, NAME, 1, certs=certs[:8])[0])["version"] == 1
    assert rejects(lambda: l5.parse_record(l5.record_of(site, NAME, 1, certs=certs)[0]))
    # a centre that has gone quiet is overdue, however punctual another is
    w = world5()
    new_site(w, associate=False)
    publish(w)
    a, b = w.pubs
    reader = reader_of(w)
    reader.accept_snapshot(a.latest())
    reader.accept_snapshot(b.latest())
    Env.now += l5.SNAPSHOT_AGE
    reader.accept_snapshot(envelope(a.publish(w.wits)))
    Env.now += 1
    assert reader.overdue([a.cid, b.cid]) == [b.cid]
    # a key that is there is not proved absent by its own leaf, shown as the neighbour above
    keys = sorted(rand(16) for _ in range(9))
    entries = {(SITES, k): rand(l5.ENTRY_LEN) for k in keys}
    leaves = l5.leaves_of(entries)
    root, n = l5.tree_root([l5.leaf_hash(*leaf) for leaf in leaves]), len(leaves)
    leaf = lambda i: l5.prove(leaves, SITES, keys[i])[0]
    assert l5.check_proof(root, n, SITES, keys[4], [leaf(4)]) == entries[(SITES, keys[4])]
    for pair in ([leaf(3), leaf(4)], [leaf(4), leaf(5)]):
        assert why(lambda: l5.check_proof(root, n, SITES, keys[4], pair)) == "the two leaves are not either side of the key"
    # one answer, with another record of the number the entry names: not the record the entry vouches for
    w = world5(1)
    site = new_site(w)
    publish(w)
    p = w.pubs[0]
    Env.now += 1
    twin = l5.record_of(site, NAME, 1, certs=[site.online[1]])
    assert twin[0] != p.sites[SITE_ID]["record"] and l5.parse_record(twin[0])["version"] == 1
    dev = new_device(w)
    dev.l5.accept_snapshot(p.latest())
    assert why(lambda: dev.l5.pin(SITE_ID, {p.cid: (twin[0], twin[1], p.site(SITE_ID)[2])}, mc.TRUSTED)) \
        == "the record is not the one the entry names, nor a newer one"
    assert SITE_ID not in dev.l5.pins and not dev.l5.alarms
    dev.l5.pin(SITE_ID, {p.cid: p.site(SITE_ID)}, mc.TRUSTED)
    assert dev.l5.pins[SITE_ID] == site.identity


def test_manifest_and_snapshots():
    """A snapshot names the manifest and the policy table its centre holds. A reader behind on
    either fetches it first. What a reader holds was checked under the manifest it then held,
    and is not used under the next."""
    w = world5()
    new_site(w, associate=False)
    publish(w)
    publish(w)
    a, b = w.pubs
    r = reader_of(w)
    r.accept_snapshot(a.latest())
    r.accept_snapshot(b.latest())
    proof = b.site(SITE_ID)[2]
    assert r.entry(b.cid, SITES, SITE_ID, proof) is not None
    old_policy = w.policy
    suspended = [(a.cid, a.operator, l5.ACTIVE, a.key), (b.cid, b.operator, l5.SUSPENDED, b.key)]
    m2 = next_manifest(w, centres=suspended, resign=False)
    # the centre is suspended: nothing held from it is used, in date or not
    behind = copy.deepcopy(r)
    r.accept_manifest(*m2)
    assert why(lambda: r.entry(b.cid, SITES, SITE_ID, proof)) == "not a centre of the manifest"
    assert why(lambda: r.accept_snapshot(b.latest())) == "not a centre of the manifest"
    # nor is what is held from the other, until it is fetched again under the new manifest
    assert why(lambda: r.entry(a.cid, SITES, SITE_ID, a.site(SITE_ID)[2])) == "no snapshot in date from this centre"
    assert why(lambda: r.accept_snapshot(a.latest())) == "too few witnesses"           # signed under the old roster
    # the numbers it had seen are kept: it is not walked back to an older snapshot
    assert why(lambda: r.accept_snapshot(envelope(a.snapshots[0]), need_witnesses=False)) == "older than the snapshot held"
    for x in w.wits:
        a.countersigned(a.snapshots[-1], [x])
    assert [x for x, _ in a.snapshots[-1]["wsigs"]] == [100, 101, 102, 103] * 2       # each has signed it twice over
    assert r.accept_snapshot(a.latest())["seq"] == 2
    publish(w)
    assert why(lambda: behind.accept_snapshot(a.latest())) == "a newer manifest is needed first"
    assert why(lambda: r.accept_snapshot(a.latest())) == "a newer policy table is needed first"
    assert why(lambda: r.accept_policy(*old_policy)) == "signed under another manifest"
    r.accept_policy(*w.policy)
    assert r.accept_snapshot(a.latest())["seq"] == 3


# ------------------------------------------------------------------ sites
def test_registration():
    w = world5()
    site = mc.Site(SITE_ID)
    p = w.pubs[0]
    record, sig = l5.record_of(site, NAME, 1)
    ok = validator(site)
    assert why(lambda: p.register(record, sig)) == "the name does not answer for this identity key"
    assert rejects(lambda: p.register(record, sig, validate=lambda n, ih: None))
    assert rejects(lambda: p.register(record, sig, validate=lambda n, ih: 7))
    assert why(lambda: p.register(record, rand(32), validate=ok)) == "signature"
    # a record whose identifier is not that of its name
    bad = l5.record_bytes(SITE_ID, 1, Env.now, b"example.org", site.identity, 1, 0, 1, 1, 0, 3, 1, 0, [])
    assert rejects(lambda: p.register(bad, l5.sign(site.identity, "MC1 site record", bad), validate=lambda n, ih: HTTPS))
    Env.now -= 400
    early = l5.record_of(site, NAME, 1)
    Env.now += 400
    future = l5.record_bytes(SITE_ID, 1, Env.now + 301, NAME, site.identity, 1, 0, 1, 1, 0, 3, 1, 0, [])
    assert why(lambda: p.register(future, l5.sign(site.identity, "MC1 site record", future), validate=ok)) \
        == "dated in the future"
    p.register(*early, validate=ok)
    assert SITE_ID in p.sites and w.centres[0].sites[SITE_ID]["record_version"] == 1
    p.register(*early)                                                                # the same again
    # a change is signed by the identity key the centre holds, and numbered above the last
    site.min_assurance = 2
    assert why(lambda: p.register(*l5.record_of(site, NAME, 1))) == "not newer than the record held"
    thief = mc.Site(SITE_ID)
    assert rejects(lambda: p.register(*l5.record_of(thief, NAME, 2), validate=validator(thief)))
    p.register(*l5.record_of(site, NAME, 2))
    assert p.sites[SITE_ID]["parsed"]["min_assurance"] == 2 and w.centres[0].sites[SITE_ID]["record_version"] == 2
    # while a break is declared no site is enrolled by its name (11.3). A known one still changes its record.
    Env.now += 10
    p.learn(policy=w.gov.issue_policy(kex_trusted=0, flags=l5.BREAK))
    other = mc.Site(l5.site_id_of(b"late.example"))
    assert why(lambda: p.register(*l5.record_of(other, b"late.example", 1), validate=validator(other, b"late.example"))) \
        == "no new site is enrolled by its name while a break is declared"
    p.register(*l5.record_of(site, NAME, 3))
    # shape
    assert rejects(lambda: l5.parse_record(record + b"\0")) and rejects(lambda: l5.parse_record(record[:-1]))
    c9 = [rand(16)] * 2
    assert rejects(lambda: l5.parse_record(l5.record_bytes(SITE_ID, 1, 0, NAME, site.identity, 1, 0, 1, 1, 0, 3, 1, 0, c9)))


def test_pinning():
    """7.2. Every centre the device will use shows the site under a snapshot in date, and all
    name one identity key. After that the pinned key speaks for itself."""
    w = world5()
    site = new_site(w)
    publish(w)
    dev = new_device(w)
    assert why(lambda: dev.l5.pin(SITE_ID, {}, mc.TRUSTED)) == "no centre vouches for this site"
    a, b = w.pubs
    assert why(lambda: dev.l5.pin(SITE_ID, {a.cid: a.site(SITE_ID)}, mc.TRUSTED)) == "no snapshot in date from this centre"
    checks = pin(w, dev, advertised=site.identity_hash)
    assert checks == dict(centres=2, advertised=True, witnessed=True)
    assert dev.l5.pins[SITE_ID] == site.identity and dev.site_version[SITE_ID] == 1
    assert dev.site_policy[SITE_ID]["min_assurance"] == site.min_assurance
    assert rejects(lambda: pin(w, dev))                                               # already pinned
    pid = pair5(w, dev, site)
    assert t.in_sync(dev, site, pid)
    # the site itself shows another key
    d2 = new_device(w)
    assert why(lambda: pin(w, d2, advertised=rand(32))) == "the site itself shows another identity key"
    # a centre that does not hold the site: the proof says so, and the device does not pin
    d3 = new_device(w)
    for p in w.pubs:
        d3.l5.accept_snapshot(p.latest())
    nowhere = l5.site_id_of(b"nowhere.example")
    rec, sig, proof = a.site(nowhere)
    assert rec is None and d3.l5.entry(a.cid, SITES, nowhere, proof) is None
    assert why(lambda: d3.l5.pin(nowhere, {a.cid: (rec, sig, proof)}, mc.TRUSTED)) == "this centre does not hold the site"
    arec, asig, aproof = a.site(SITE_ID)
    assert why(lambda: d3.l5.pin(nowhere, {a.cid: (arec, asig, proof)}, mc.TRUSTED)) == "this centre does not hold the site"
    assert why(lambda: d3.l5.pin(SITE_ID, {a.cid: (None, None, aproof)}, mc.TRUSTED)) == "this centre does not hold the site"
    # the same owner's record for another name, numbered higher, under this name's entry
    sibling = l5.record_bytes(l5.site_id_of(b"other.example"), 9, Env.now, b"other.example", site.identity,
                              0, 0, 1, 0, 0, 3, 1, 0, [])
    assert why(lambda: d3.l5.pin(SITE_ID, {a.cid: (sibling, l5.sign(site.identity, "MC1 site record", sibling), aproof)}, mc.TRUSTED)) \
        == "the site is not active at this centre"
    # a proof from one centre does not serve under another's snapshot
    assert rejects(lambda: d3.l5.pin(SITE_ID, {a.cid: a.site(SITE_ID), b.cid: a.site(SITE_ID)}, mc.TRUSTED)) \
        or a.snapshots[-1]["leaves"] == b.snapshots[-1]["leaves"]
    # a record the identity key did not sign
    rec, sig, proof = a.site(SITE_ID)
    assert why(lambda: d3.l5.pin(SITE_ID, {a.cid: (rec, rand(32), proof)}, mc.TRUSTED)) == "signature"
    # another site's record under this site's entry
    other = mc.Site(l5.site_id_of(b"other.example"))
    orec, osig = l5.record_of(other, b"other.example", 1)
    assert rejects(lambda: d3.l5.pin(SITE_ID, {a.cid: (orec, osig, proof)}, mc.TRUSTED))
    # this site's name, another key: the entry does not name that key
    twin = mc.Site(SITE_ID)
    trec, tsig = l5.record_of(twin, NAME, 5)
    assert why(lambda: d3.l5.pin(SITE_ID, {a.cid: (trec, tsig, proof)}, mc.TRUSTED)) == "the entry names another identity key"
    # an older record than the entry names
    Env.now += 10
    site.min_centres = 2
    r2 = l5.record_of(site, NAME, 2, certs=[site.online[1]])
    for p in w.pubs:
        p.register(*r2)
    publish(w)
    for p in w.pubs:
        d3.l5.accept_snapshot(p.latest())
    assert why(lambda: d3.l5.pin(SITE_ID, {a.cid: (rec, sig, a.site(SITE_ID)[2])}, mc.TRUSTED)) \
        == "the record is not the one the entry names, nor a newer one"
    # a newer one than the snapshot is as good: the key the entry vouches for signed it
    Env.now += 10
    r3 = l5.record_of(site, NAME, 3, certs=[site.online[1]])
    a.register(*r3)
    assert a.site(SITE_ID)[0] == r3[0]
    d3.l5.pin(SITE_ID, {a.cid: a.site(SITE_ID), b.cid: b.site(SITE_ID)}, mc.FED)
    assert d3.site_version[SITE_ID] == 3                                              # the newest of those shown
    # suspended at one centre
    d4 = new_device(w)
    a.sites[SITE_ID]["status"] = l5.SUSPENDED
    publish(w)
    assert why(lambda: pin(w, d4)) == "the site is not active at this centre"


def test_centres_must_agree():
    """One centre of two shows its own key for the site. The device does not pin."""
    w = world5()
    new_site(w)
    a, b = w.pubs
    forger = mc.Site(SITE_ID)                            # centre B's own key pair for the name
    frec, fsig = l5.record_of(forger, NAME, 1)
    b.sites[SITE_ID].update(record=frec, sig=fsig, parsed=l5.parse_record(frec))
    l5.RULES5["announced_identity"] = False              # (the witnesses have nothing earlier to compare)
    publish(w)
    dev = new_device(w)
    assert why(lambda: pin(w, dev)) == "the centres do not agree on the identity key"
    # with that one centre alone the device would pin the forger's key: this is profile T
    assert pin(w, dev, pubs=[b])["centres"] == 1 and dev.l5.pins[SITE_ID] == forger.identity
    # unless it could ask the site itself
    d2 = new_device(w)
    assert rejects(lambda: pin(w, d2, pubs=[b], advertised=l5.identity_hash(w.pubs[0].sites[SITE_ID]["parsed"]["identity"])))


def test_record_updates():
    """A device with a pin takes a newer record from anywhere, and nothing else."""
    w = world5()
    site = new_site(w)
    publish(w)
    dev = new_device(w)
    pin(w, dev)
    site.min_assurance = 2
    r2 = l5.record_of(site, NAME, 2, certs=[site.online[1]])
    assert why(lambda: dev.l5.update(r2[0], rand(32))) == "not signed by the pinned identity key"
    twin = mc.Site(SITE_ID)
    assert rejects(lambda: dev.l5.update(*l5.record_of(twin, NAME, 9)))
    dev.l5.update(*r2)
    assert dev.site_version[SITE_ID] == 2 and dev.site_policy[SITE_ID]["min_assurance"] == 2
    assert why(lambda: dev.l5.update(*r2)) == "not newer than the record held"
    assert rejects(lambda: dev.l5.update(*l5.record_of(site, NAME, 1)))
    other = mc.Site(l5.site_id_of(b"other.example"))
    assert rejects(lambda: dev.l5.update(*l5.record_of(other, b"other.example", 3)))  # a site with no pin


def identity_swap(announced_rule):
    """A centre replaces a site's identity key with one of its own, with no announcement.
    Returns how many witnesses sign the snapshot that shows it."""
    w = world5()
    l5.RULES5["announced_identity"] = announced_rule
    new_site(w)
    publish(w)
    b = w.pubs[1]
    forger = mc.Site(SITE_ID)
    frec, fsig = l5.record_of(forger, NAME, 2)
    b.sites[SITE_ID].update(record=frec, sig=fsig, parsed=l5.parse_record(frec))
    Env.now += 3600
    return len(b.publish(w.wits)["wsigs"])


def test_identity_replacement():
    """10.3. A new identity key for a name is announced a waiting period ahead, in every snapshot
    until it happens. A witness signs no snapshot in which a key changed any other way."""
    assert identity_swap(announced_rule=False) == 4      # FAULT: witnessed, and new devices would pin it
    assert identity_swap(announced_rule=True) == 0
    w = world5()
    site = new_site(w)
    publish(w)
    a = w.pubs[0]
    heir = mc.Site(SITE_ID)                              # the same name, a new identity key
    hrec = l5.record_of(heir, NAME, 1)
    assert rejects(lambda: a.replace_identity(hrec[0], hrec[1], validator(site)))     # the name does not answer for it
    assert rejects(lambda: a.replace_identity(hrec[0], rand(32), validator(heir)))
    stranger = mc.Site(l5.site_id_of(b"stranger.example"))
    srec = l5.record_of(stranger, b"stranger.example", 1)
    assert rejects(lambda: a.replace_identity(srec[0], srec[1], validator(stranger, b"stranger.example")))
    assert rejects(lambda: a.register(*hrec, validate=validator(heir)))               # not by the ordinary door
    # an announcement is of another key, and is dated as any record is
    again = l5.record_of(site, NAME, 2)
    assert why(lambda: a.replace_identity(again[0], again[1], validator(site))) == "that is the identity key already held"
    Env.now += SKEW + 1
    late = l5.record_of(heir, NAME, 1)
    Env.now -= SKEW + 1
    assert why(lambda: a.replace_identity(late[0], late[1], validator(heir))) == "dated in the future"
    assert a.sites[SITE_ID]["pending"] is None
    a.replace_identity(hrec[0], hrec[1], validator(heir))
    Env.now += 3600
    start = Env.now + WAIT                               # the wait runs from the first snapshot that shows it
    s = a.publish(w.wits)
    assert len(s["wsigs"]) == 4
    site.l5.accept_snapshot(a.latest())
    e = l5.own_entry(site.l5, a.cid, site, a.site(SITE_ID)[2])
    assert e["pending"] == l5.identity_hash(heir.identity) and e["pending_from"] == start
    assert site.l5.alarms == [("a change of identity key is announced for this site", a.cid)]   # the owner hears
    # until it falls due, the old key stands and a device still pins it
    dev = new_device(w)
    pin(w, dev, pubs=[a])
    assert dev.l5.pins[SITE_ID] == site.identity
    # it cannot be brought forward, nor swapped for another, without a new wait
    a.sites[SITE_ID]["pending"]["start"] -= 1
    Env.now += 3600
    assert len(a.publish(w.wits)["wsigs"]) == 0
    a.snapshots.pop()
    a.sites[SITE_ID]["pending"]["start"] += 1
    other = mc.Site(SITE_ID)
    orec = l5.record_of(other, NAME, 1)
    keep = a.sites[SITE_ID]["pending"]
    a.sites[SITE_ID]["pending"] = dict(record=orec[0], sig=orec[1], parsed=l5.parse_record(orec[0]), start=start)
    Env.now += 1
    assert len(a.publish(w.wits)["wsigs"]) == 0          # another key, on the first one's date
    a.snapshots.pop()
    a.sites[SITE_ID]["pending"] = keep
    # nor does the new key take over a day early
    held = dict(a.sites[SITE_ID])
    a.sites[SITE_ID].update(record=hrec[0], sig=hrec[1], parsed=l5.parse_record(hrec[0]))
    Env.now += 1
    assert len(a.publish(w.wits)["wsigs"]) == 0
    a.snapshots.pop()
    a.sites[SITE_ID] = held
    # a site never leaves the registry
    gone = a.sites.pop(SITE_ID)
    Env.now += 1
    assert len(a.publish(w.wits)["wsigs"]) == 0
    a.snapshots.pop()
    a.sites[SITE_ID] = gone
    # the day comes
    Env.now = start - 10
    assert len(a.publish(w.wits)["wsigs"]) == 4 and a.sites[SITE_ID]["parsed"]["identity"] == site.identity
    Env.now = start + 10
    assert len(a.publish(w.wits)["wsigs"]) == 4 and a.sites[SITE_ID]["parsed"]["identity"] == heir.identity
    late = new_device(w)
    pin(w, late, pubs=[a])
    assert late.l5.pins[SITE_ID] == heir.identity
    assert dev.l5.pins[SITE_ID] == site.identity         # a device that pinned the old key is not moved
    assert rejects(lambda: dev.l5.update(*hrec))
    # the old site sees it in its own entry
    site.l5.alarms.clear()
    site.l5.accept_snapshot(a.latest())
    l5.own_entry(site.l5, a.cid, site, a.site(SITE_ID)[2])
    assert site.l5.alarms == [("a centre shows another identity key for this site", a.cid)]
    # while a break is declared a name cannot vouch for a new key
    p = w.pubs[1]
    p.learn(policy=w.gov.issue_policy(kex_trusted=0, flags=l5.BREAK))
    assert rejects(lambda: p.replace_identity(hrec[0], hrec[1], validator(heir)))


def hijacked_name(with_rule):
    """Someone who can make a site's name answer for a key of theirs, at every centre, asks for
    the site's identity key to be replaced. The site holds its key, sees the announcement in its
    own entry, and objects: it signs a withdrawal that names the announcement. Returns whose key
    a new device pins once the waiting period has passed."""
    w = world5(rules=dict(owner_withdraws=with_rule))
    site = new_site(w)
    publish(w)
    thief = mc.Site(SITE_ID)
    trec = l5.record_of(thief, NAME, 1)
    for p in w.pubs:
        p.replace_identity(trec[0], trec[1], validator(thief))
    publish(w)
    seen = []
    for p in w.pubs:
        site.l5.accept_snapshot(p.latest())
        seen.append(l5.own_entry(site.l5, p.cid, site, p.site(SITE_ID)[2]))
    assert [e["pending"] for e in seen] == [l5.identity_hash(thief.identity)] * 2 and len(site.l5.alarms) == 2
    Env.now += DAY
    for p, e in zip(w.pubs, seen):
        try:
            p.withdraw(l5.withdrawal_bytes(site.identity, SITE_ID, e["pending"], e["pending_from"]))
        except Reject:
            pass
    Env.now += WAIT
    publish(w)
    assert all(len(p.snapshots[-1]["wsigs"]) == 4 for p in w.pubs)       # the witnesses are content either way
    dev = new_device(w)
    pin(w, dev)
    return {site.identity: "the site's", thief.identity: "the thief's"}[dev.l5.pins[SITE_ID]]


def replayed_record(with_rule):
    """A site has lost its identity key, and asks one centre for a replacement. Another centre
    holds a record the lost key signed last month, newer than the one this centre holds. That
    record is public. Anybody hands it in. Returns whether the replacement is still announced."""
    w = world5(rules=dict(named_withdrawal=with_rule))
    site = new_site(w)
    a, b = w.pubs
    b.register(*l5.record_of(site, NAME, 2, certs=[site.online[1]]))     # centre B has number 2, centre A number 1
    heir = mc.Site(SITE_ID)                                              # the owner's new key
    hrec = l5.record_of(heir, NAME, 1)
    a.replace_identity(hrec[0], hrec[1], validator(heir))
    publish(w)
    a.register(*b.site(SITE_ID)[:2])
    assert a.sites[SITE_ID]["parsed"]["version"] == 2                     # the record itself is taken either way
    return a.sites[SITE_ID]["pending"] is not None


def test_the_owner_withdraws_a_replacement():
    """10.3: a visible waiting period. Seeing is not enough. The holder of the current identity
    key shows that the key is not lost, by a statement that names the announcement."""
    assert hijacked_name(with_rule=False) == "the thief's"               # FAULT: seven days' notice of a theft
    assert hijacked_name(with_rule=True) == "the site's"
    # The first rule let any newer record withdraw. A record says nothing about an announcement
    # made after it was signed, and anybody can hold one.
    assert replayed_record(with_rule=False) is False                     # FAULT: a lost key's old signature blocks its recovery
    assert replayed_record(with_rule=True) is True
    w = world5()
    site = new_site(w)
    a, b = w.pubs
    thief = mc.Site(SITE_ID)
    trec = l5.record_of(thief, NAME, 1)
    a.replace_identity(trec[0], trec[1], validator(thief))
    publish(w)
    due = a.sites[SITE_ID]["pending"]["start"]
    them = l5.identity_hash(thief.identity)
    wd = lambda key=site.identity, pending=them, start=due: l5.withdrawal_bytes(key, SITE_ID, pending, start)
    assert why(lambda: a.withdraw(wd(key=thief.identity))) == "not this site's identity key"
    assert why(lambda: a.withdraw(wd(pending=rand(32)))) == "no such announcement"
    assert why(lambda: a.withdraw(wd(start=due + 1))) == "no such announcement"
    assert why(lambda: b.withdraw(wd())) == "no such announcement"                     # centre B announced nothing
    assert why(lambda: a.withdraw(wd()[:-1] + b"\0")) == "signature"
    assert rejects(lambda: a.withdraw(wd()[:-1])) and rejects(lambda: a.withdraw(b"\x45" + wd()[1:]))
    other = mc.Site(l5.site_id_of(b"other.example"))
    assert why(lambda: a.withdraw(l5.withdrawal_bytes(other.identity, other.site_id, them, due))) \
        == "not this site's identity key"
    a.withdraw(wd())
    assert a.sites[SITE_ID]["pending"] is None
    assert why(lambda: a.withdraw(wd())) == "no such announcement"                     # there is none now
    publish(w)
    assert len(a.snapshots[-1]["wsigs"]) == 4                             # a withdrawal needs no notice
    # the thief may ask again, and waits again. The withdrawal of the first announcement does not serve.
    a.replace_identity(trec[0], trec[1], validator(thief))
    publish(w)
    assert a.sites[SITE_ID]["pending"]["start"] == Env.now + WAIT > due
    assert len(a.snapshots[-1]["wsigs"]) == 4
    assert why(lambda: a.withdraw(wd())) == "no such announcement"
    a.withdraw(wd(start=Env.now + WAIT))
    assert site.site_id == SITE_ID


def test_a_centre_that_hides_or_ignores():
    """The owner's seven days are worth what it can see and what its objection can reach. A
    witness serves what it signed, and hears a withdrawal the centre will not."""
    w = world5(1)
    site = new_site(w)
    publish(w)
    a = w.pubs[0]
    thief = mc.Site(SITE_ID)
    trec = l5.record_of(thief, NAME, 1)
    a.replace_identity(trec[0], trec[1], validator(thief))
    publish(w)
    # The centre shows the site last hour's snapshot, and then nothing. The witnesses show it this hour's.
    stale = a.snapshots[-2]
    site.l5.accept_snapshot(envelope(stale))
    assert l5.own_entry(site.l5, a.cid, site, l5.prove(stale["leaves"], SITES, SITE_ID))["pending"] == l5.Z32
    served = [x.latest(a.cid) for x in w.wits[:3]]
    assert len({x["bytes"] for x in served}) == 1
    snap = dict(served[0], wsigs=[sig for x in served for sig in x["wsigs"]])
    assert site.l5.accept_snapshot(snap)["witnessed"]
    e = l5.own_entry(site.l5, a.cid, site, w.wits[0].site(a.cid, SITE_ID))
    assert e["pending"] == l5.identity_hash(thief.identity) and e["pending_from"] == Env.now + WAIT
    assert site.l5.alarms == [("a change of identity key is announced for this site", a.cid)]
    # The site objects. The centre does nothing with it. The site shows the witnesses.
    wd = l5.withdrawal_bytes(site.identity, SITE_ID, e["pending"], e["pending_from"])
    assert why(lambda: w.wits[0].hear_withdrawal(a.cid, l5.withdrawal_bytes(thief.identity, SITE_ID, e["pending"], e["pending_from"]))) \
        == "not this site's identity key"
    assert why(lambda: w.wits[0].hear_withdrawal(a.cid, wd[:-1] + b"\0")) == "signature"
    unknown = mc.Site(l5.site_id_of(b"unknown.example"))
    assert why(lambda: w.wits[0].hear_withdrawal(a.cid, l5.withdrawal_bytes(unknown.identity, unknown.site_id, e["pending"], e["pending_from"]))) \
        == "not this site's identity key"
    assert not w.wits[0].withdrawn
    for x in w.wits[:2]:
        x.hear_withdrawal(a.cid, wd)
    Env.now += 3600
    snap = a.publish(w.wits)
    assert [x for x, _ in snap["wsigs"]] == [102, 103]                    # two have heard: no quorum
    assert why(lambda: w.wits[0].countersign(snap["bytes"], snap["sig"], snap["leaves"])) == "the owner withdrew this announcement"
    # The same key announced again is a new announcement with a new date, and the owner objects again.
    assert why(lambda: reader_of(w).accept_snapshot(envelope(snap))) == "too few witnesses"
    # The centre waits the week out and makes the change. The two that heard do not sign that either.
    Env.now += WAIT + 3600
    snap = a.publish(w.wits)
    assert a.sites[SITE_ID]["parsed"]["identity"] == thief.identity and [x for x, _ in snap["wsigs"]] == [102, 103]
    assert why(lambda: w.wits[1].countersign(snap["bytes"], snap["sig"], snap["leaves"], a.snapshots)) \
        == "the owner withdrew this announcement"
    assert why(lambda: reader_of(w).accept_snapshot(envelope(snap))) == "too few witnesses"
    # A centre that honours the withdrawal is signed again by all of them.
    w = world5(1)
    site = new_site(w)
    publish(w)
    a = w.pubs[0]
    a.replace_identity(trec[0], trec[1], validator(thief))
    publish(w)
    wd = l5.withdrawal_bytes(site.identity, SITE_ID, l5.identity_hash(thief.identity), Env.now + WAIT)
    for x in w.wits:
        x.hear_withdrawal(a.cid, wd)
    Env.now += 3600
    assert len(a.publish(w.wits)["wsigs"]) == 0
    a.snapshots.pop()
    a.withdraw(wd)
    Env.now += 1
    assert len(a.publish(w.wits)["wsigs"]) == 4
    # What they heard was about that announcement. The same key announced again, on a new date, is
    # a new one: they sign it, and the owner objects again if it is not the owner's doing.
    a.replace_identity(trec[0], trec[1], validator(thief))
    Env.now += 3600
    assert len(a.publish(w.wits)["wsigs"]) == 4 and a.sites[SITE_ID]["pending"]["start"] == Env.now + WAIT


def test_a_new_identity_starts_afresh():
    """When an announced replacement falls due, nothing of the old owner's carries over at the
    centre: not its chain, not its record number, not its operators. And none falls due while a
    break is declared."""
    w = world5(1)
    site = new_site(w)
    publish(w)
    a, c = w.pubs[0], w.centres[0]
    op = user(c, 3)
    acct = op.assoc[c.cid]["acct"]
    exchange(op, c, 9, l5.grant_bytes(site.identity, SITE_ID, c.cid, acct, Env.now, Env.now + 30 * DAY))
    before = c.sites[SITE_ID]
    assert before["g"] == 1 and before["SC"] is not None and a.may_relay(SITE_ID, acct)
    heir = mc.Site(SITE_ID)
    hrec = l5.record_of(heir, NAME, 7)
    told, first = Env.now, a.sites[SITE_ID]["validated"]
    a.replace_identity(hrec[0], hrec[1], lambda name, ih: l5.DNS if ih == l5.identity_hash(heir.identity) else None)
    publish(w)
    Env.now += WAIT
    assert len(a.publish(w.wits)["wsigs"]) == 4 and a.sites[SITE_ID]["parsed"]["identity"] == heir.identity
    # the entry says when and how the name was validated for the key it now shows: when it was
    # announced, a week before it took the name
    assert first < told < Env.now - WAIT
    assert (a.sites[SITE_ID]["validated"], a.sites[SITE_ID]["method"]) == (told, l5.DNS)
    st = c.sites[SITE_ID]
    assert (st["g"], st["SC"], st["comps"], st["record_version"]) == (0, None, [], 7)
    assert not a.may_relay(SITE_ID, acct) and a.sites[SITE_ID]["certs"] == {}
    e = l5.parse_entry(l5.check_proof(*(lambda s: (s["root"], s["n"]))(l5.parse_snapshot(a.latest()["bytes"])),
                                      SITES, SITE_ID, a.site(SITE_ID)[2]))
    assert (e["g"], e["component"], e["version"], e["pending"]) == (0, l5.Z16, 7, l5.Z32)
    assert (e["validated"], e["method"]) == (told, l5.DNS)
    # the old owner's tickets are worth nothing there: the centre no longer holds its key
    dev = new_device(w)
    assert exchange(dev, c, 3, SITE_ID + dev.new_bind())[0] != 0
    # a break declared during the wait: the name vouches for nothing on the day
    w = world5(1)
    site = new_site(w)
    publish(w)
    a = w.pubs[0]
    a.replace_identity(hrec[0], hrec[1], validator(heir))
    publish(w)
    assert a.sites[SITE_ID]["pending"] is not None
    Env.now += WAIT - 3600
    a.learn(policy=w.gov.issue_policy(kex_trusted=0, flags=l5.BREAK))
    for x in w.wits:
        x.reader.accept_policy(*a.policy)
    Env.now += 3600
    snap = a.publish(w.wits)
    assert a.sites[SITE_ID]["parsed"]["identity"] == site.identity and a.sites[SITE_ID]["pending"] is None
    assert len(snap["wsigs"]) == 4


def test_a_suspended_site():
    """10.7 and status 2 of 12.6. While a centre holds a site suspended it issues no ticket for
    it and no component, serves none of its online keys and takes no grant. A reader treats the
    entry as not active. The site's record is taken as before, and the suspension can end."""
    w = world5(1)
    site = new_site(w)
    publish(w)
    a, c = w.pubs[0], w.centres[0]
    dev, op = new_device(w), user(c, 3)
    acct = op.assoc[c.cid]["acct"]
    grant = l5.grant_bytes(site.identity, SITE_ID, c.cid, acct, Env.now, Env.now + 30 * DAY)
    cert_id = l5.cert_id_of(site.online[1])
    assert exchange(dev, c, 3, SITE_ID + dev.new_bind())[0] == 0 and not rejects(lambda: a.site_key(SITE_ID, cert_id))
    first = site.component_request(c.cid)
    asked = c.handle_site_component_request(first, kex=1)
    a.suspend(SITE_ID)
    assert exchange(dev, c, 3, SITE_ID + dev.new_bind())[0] == 2
    assert rejects(lambda: a.site_key(SITE_ID, cert_id)) and exchange(op, c, 9, grant)[0] == 3
    assert rejects(lambda: tls_component(c, site))
    # a component issued before the suspension is activated as before, and a certificate is
    # public: the centre hands it over as it did
    req = site.component_begin(c.cid, asked[:16], asked[16:], path=1, hop=3, kex=1, request=first)
    site.component_finish(c.cid, c.handle_site_activate(req))
    assert len(c.sites[SITE_ID]["comps"]) == 2 and c.sites[SITE_ID]["change"] is not None      # accepted: the change is scheduled
    assert a.cert(cert_id) == site.online[1]
    publish(w)
    e = l5.parse_entry(l5.check_proof(*(lambda s: (s["root"], s["n"]))(l5.parse_snapshot(a.latest()["bytes"])),
                                      SITES, SITE_ID, a.site(SITE_ID)[2]))
    assert e["status"] == l5.SUSPENDED
    assert rejects(lambda: pin(w, new_device(w), pubs=[a]))
    newer = l5.record_of(site, NAME, 2, certs=[site.online[1]])
    a.register(newer[0], newer[1], [site.online[1]], validator(site))
    assert a.sites[SITE_ID]["parsed"]["version"] == 2
    # another site at the same centre is served as before
    assert not a.suspended(l5.site_id_of(b"other.example"))
    a.suspend(SITE_ID, False)
    assert exchange(dev, c, 3, SITE_ID + dev.new_bind())[0] == 0 and exchange(op, c, 9, grant)[0] == 0


def test_a_pin_names_its_profile():
    """What a pin rests on is fixed before the answers are read. Under profile F that is two
    centres with different operators and witnessed snapshots, and a first contact under F asks
    for such a pin."""
    w = world5()
    site = new_site(w)
    publish(w)
    a, b = w.pubs
    answers = lambda pubs: {p.cid: p.site(SITE_ID) for p in pubs}
    # one centre, no witness: that is profile T, whatever the caller meant
    dev = new_device(w)
    dev.l5.accept_snapshot(envelope(a.snapshots[-1], []), need_witnesses=False)
    assert why(lambda: dev.l5.pin(SITE_ID, answers([a]), mc.FED)) == "profile F rests on two centres with different operators"
    dev.l5.accept_snapshot(envelope(b.snapshots[-1]))
    assert why(lambda: dev.l5.pin(SITE_ID, answers([a, b]), mc.FED)) == "profile F rests on witnessed snapshots"
    assert why(lambda: dev.l5.pin(SITE_ID, {b.cid: b.site(SITE_ID)}, mc.FED)) \
        == "profile F rests on two centres with different operators"
    assert SITE_ID not in dev.l5.pins
    assert dev.l5.pin(SITE_ID, answers([a]), mc.TRUSTED) == dict(centres=1, advertised=False, witnessed=False)
    assert dev.l5.pinned_under[SITE_ID] == mc.TRUSTED
    # under that pin the device pairs under T, and not under F
    tk = {}
    for c in w.centres:
        status, tk[c.cid] = exchange(dev, c, 3, SITE_ID + dev.new_bind())
        assert status == 0
    assert why(lambda: dev.l5.fc_build(SITE_ID, tk, mc.FED, 1)) == "this site was pinned on one centre's word"
    # it may pin again under F: to the same key, on F's terms
    assert why(lambda: dev.l5.pin(SITE_ID, answers([a]), mc.TRUSTED)) == "already pinned"
    assert why(lambda: dev.l5.pin(SITE_ID, answers([a, b]), mc.FED)) == "profile F rests on witnessed snapshots"
    dev.l5.accept_snapshot(a.latest())
    assert dev.l5.pin(SITE_ID, answers([a, b]), mc.FED)["witnessed"] and dev.l5.pinned_under[SITE_ID] == mc.FED
    assert why(lambda: dev.l5.pin(SITE_ID, answers([a, b]), mc.FED)) == "already pinned"
    assert why(lambda: dev.l5.pin(SITE_ID, answers([a]), mc.TRUSTED)) == "already pinned"
    pid = pair5(w, dev, site)
    assert t.in_sync(dev, site, pid)
    # two centres of one operator are one centre
    w = world5()
    site = new_site(w)
    w.pubs[1].operator = 1
    m = next_manifest(w)
    publish(w)
    dev = new_device(w)
    for p in w.pubs:
        dev.l5.accept_snapshot(p.latest())
    assert why(lambda: dev.l5.pin(SITE_ID, {p.cid: p.site(SITE_ID) for p in w.pubs}, mc.FED)) \
        == "profile F rests on two centres with different operators"
    assert l5.parse_manifest(m[0])["version"] == 2
    # a pin made under T does not move to another key under F: the device is told
    w = world5()
    site = new_site(w)
    a, b = w.pubs
    forger = mc.Site(SITE_ID)
    frec, fsig = l5.record_of(forger, NAME, 1)
    l5.RULES5["announced_identity"] = False              # (the witnesses have nothing earlier to compare)
    a.sites[SITE_ID].update(record=frec, sig=fsig, parsed=l5.parse_record(frec))
    publish(w)
    dev = new_device(w)
    pin(w, dev, pubs=[a])
    assert dev.l5.pins[SITE_ID] == forger.identity
    a.sites[SITE_ID].update(record=b.sites[SITE_ID]["record"], sig=b.sites[SITE_ID]["sig"], parsed=b.sites[SITE_ID]["parsed"])
    publish(w)
    assert why(lambda: pin(w, dev)) == "the centres show another identity key than the one pinned"
    assert dev.l5.pins[SITE_ID] == forger.identity and dev.l5.pinned_under[SITE_ID] == mc.TRUSTED
    assert dev.l5.alarms == [("the centres show another identity key than the one pinned", SITE_ID)]


def test_two_records_under_one_number():
    """A record's number orders it. Two records with one number, both signed by the identity
    key, are shown to different readers by whoever holds that key. A device that sees both says
    so, and takes neither."""
    w = world5()
    site = new_site(w)
    a, b = w.pubs
    r2 = l5.record_of(site, NAME, 2, certs=[site.online[1]])
    site.min_assurance = 2
    other = l5.record_of(site, NAME, 2, certs=[site.online[1]])
    assert r2[0] != other[0]
    a.register(*r2)
    b.register(*other)
    publish(w)
    dev = new_device(w)
    assert why(lambda: pin(w, dev)) == "the site signed two records with one number"
    assert dev.l5.alarms == [("a site signed two records with one number", SITE_ID)] and SITE_ID not in dev.l5.pins
    # one centre alone shows one of them, and the other arrives later
    pin(w, dev, pubs=[a])
    assert dev.site_version[SITE_ID] == 2
    assert why(lambda: dev.l5.update(*other)) == "the site signed two records with one number"
    assert why(lambda: dev.l5.update(*r2)) == "not newer than the record held"         # the same one again is nothing
    assert len(dev.l5.alarms) == 2
    # pinned on one centre's word to one of them, then shown the other by two centres
    w3 = world5(3)
    site3 = new_site(w3)
    one, two = l5.record_of(site3, NAME, 2, certs=[site3.online[1]]), None
    site3.min_assurance = 2
    two = l5.record_of(site3, NAME, 2, certs=[site3.online[1]])
    for p, r in zip(w3.pubs, (one, two, two)):
        p.register(*r)
    publish(w3)
    d3 = new_device(w3)
    pin(w3, d3, pubs=w3.pubs[:1])
    assert why(lambda: pin(w3, d3, pubs=w3.pubs[1:])) == "the site signed two records with one number"
    assert d3.l5.pinned_under[SITE_ID] == mc.TRUSTED and d3.l5.record_hash[SITE_ID] == mc.H(one[0])
    d2 = new_device(w)
    pin(w, d2, pubs=[b])
    for p in w.pubs:
        d2.l5.accept_snapshot(p.latest())
    assert why(lambda: d2.l5.pin(SITE_ID, {a.cid: a.site(SITE_ID), b.cid: b.site(SITE_ID)}, mc.FED)) \
        == "the site signed two records with one number"
    assert why(lambda: d2.l5.pin(SITE_ID, {a.cid: a.site(SITE_ID), b.cid: (other[0], other[1], b.site(SITE_ID)[2])}, mc.FED)) \
        == "the site signed two records with one number"


# ------------------------------------------------------------------ online keys
def test_online_keys():
    """10.3. An online key signs what a site's servers sign. The identity key certifies it for at
    most 90 days, and the site's record lists the certificates that still count."""
    w = world5(1)
    site = new_site(w)
    publish(w)
    c, p = w.centres[0], w.pubs[0]
    dev = new_device(w)
    pin(w, dev, pubs=[p])
    pid = pair5(w, dev, site)
    assert t.in_sync(dev, site, pid)
    key, cert = site.online
    record = dev.l5.records[SITE_ID]
    assert l5.online_key(record, cert, Env.now) == key
    # a certificate another key signed, or for another site, or changed
    thief_key = rand(32)
    forged = l5.cert_bytes(rand(32), SITE_ID, 3, thief_key, Env.now, Env.now + DAY)
    assert rejects(lambda: l5.check_cert(forged, site.identity, SITE_ID, Env.now))
    assert rejects(lambda: l5.check_cert(cert, site.identity, l5.site_id_of(b"other.example"), Env.now))
    assert rejects(lambda: l5.check_cert(cert[:18] + thief_key + cert[50:], site.identity, SITE_ID, Env.now))
    assert rejects(lambda: l5.check_cert(cert[:17] + b"\x01" + cert[18:], site.identity, SITE_ID, Env.now))
    # in date, and for no more than 90 days
    nb = struct.unpack(">Q", cert[50:58])[0]
    assert rejects(lambda: l5.check_cert(cert, site.identity, SITE_ID, nb - 301))
    assert l5.check_cert(cert, site.identity, SITE_ID, nb - 300) == key
    assert l5.check_cert(cert, site.identity, SITE_ID, nb + 30 * DAY) == key
    assert rejects(lambda: l5.check_cert(cert, site.identity, SITE_ID, nb + 30 * DAY + 1))
    long = l5.cert_bytes(site.identity, SITE_ID, 3, key, nb, nb + 90 * DAY + 1)
    assert rejects(lambda: l5.check_cert(long, site.identity, SITE_ID, nb + 5))
    assert l5.check_cert(l5.cert_bytes(site.identity, SITE_ID, 2, key, nb, nb + 90 * DAY), site.identity, SITE_ID, nb + 5) == key
    assert rejects(lambda: l5.check_cert(l5.cert_bytes(site.identity, SITE_ID, 3, key, nb, nb), site.identity, SITE_ID, nb))
    # a certificate the identity key signed and the record does not list
    extra = l5.cert_bytes(site.identity, SITE_ID, 3, thief_key, Env.now, Env.now + DAY)
    assert why(lambda: l5.online_key(record, extra, Env.now)) == "the site's record does not list this certificate"
    # the site's server is breached: a new online key, a new record that drops the old certificate
    Env.now += 3600
    old = site.online
    new_key = rand(32)
    site.online = (new_key, l5.cert_bytes(site.identity, SITE_ID, 3, new_key, Env.now, Env.now + 30 * DAY))
    r2 = l5.record_of(site, NAME, 2, certs=[site.online[1]])
    p.register(*r2, certs=[site.online[1]])
    assert rejects(lambda: p.cert(l5.cert_id_of(old[1])))                             # the centre drops it too
    # the thief, with the old online key, asks the centre for a site component
    site.online = old
    assert why(lambda: c.handle_site_component_request(site.component_request(c.cid), kex=1)) \
        == "unknown site, or certificate"
    # a device that holds the new record refuses the old certificate
    d2 = new_device(w)
    publish(w)
    pin(w, d2, pubs=[p])
    assert d2.l5.records[SITE_ID]["version"] == 2
    assert why(lambda: d2.l5.online_key(SITE_ID, old[1])) == "the site's record does not list this certificate"
    # and the device that pinned earlier is told by its next ticket that the record changed
    assert why(lambda: pair5(w, dev, site)) == "the site's record has changed"
    # a site the centre has suspended gets no component
    site.online = (new_key, p.cert(l5.parse_record(r2[0])["certs"][0]))
    p.sites[SITE_ID]["status"] = l5.SUSPENDED
    assert why(lambda: c.handle_site_component_request(site.component_request(c.cid), kex=1)) \
        == "unknown site, or certificate"
    p.sites[SITE_ID]["status"] = l5.ACTIVE
    assert rejects(lambda: p.site_key(l5.site_id_of(b"nowhere.example"), l5.cert_id_of(site.online[1])))
    assert why(lambda: l5.own_entry(d2.l5, c.cid, mc.Site(l5.site_id_of(b"nowhere.example")),
                                    p.site(l5.site_id_of(b"nowhere.example"))[2])) == "this centre does not hold the site"
    # a request signed by a key with no certificate at the centre
    site.online = (rand(32), l5.cert_bytes(site.identity, SITE_ID, 3, rand(32), Env.now, Env.now + DAY))
    assert rejects(lambda: c.handle_site_component_request(site.component_request(c.cid), kex=1))


# ------------------------------------------------------------------ operators
def test_operator_grant():
    """6.10: how an operator is authorised. The identity key signs a grant for one account at one
    centre. A later record can void every grant made before a time."""
    w = world5(1)
    site = new_site(w, associate=False)
    c, p = w.centres[0], w.pubs[0]
    op, other = user(c, 3), user(c, 3)
    acct = op.assoc[c.cid]["acct"]
    grant = lambda account=acct, cid=c.cid, key=None, issued=None, life=DAY: l5.grant_bytes(
        key or site.identity, SITE_ID, cid, account, Env.now if issued is None else issued, Env.now + life)
    assert t.fetch(c, op) == 3                                                        # not eligible
    assert exchange(op, c, 9, grant(key=rand(32)))[0] == 3                            # not the identity key
    assert exchange(other, c, 9, grant())[0] == 3                                     # another account's grant
    assert exchange(op, c, 9, grant(cid=mc.u16(2)))[0] == 3                           # another centre's
    assert exchange(op, c, 9, grant(life=-1))[0] == 3                                 # out of date
    assert exchange(op, c, 9, grant(issued=Env.now + 301))[0] == 3                    # from the future
    assert exchange(op, c, 9, grant()[:-1])[0] == 3
    assert t.fetch(c, op) == 3
    assert exchange(op, c, 9, grant())[0] == 0
    comp, sk = t.fetch(c, op)
    assert t.fetch(c, other) == 3
    site.component_finish(c.cid, c.handle_site_activate(site.component_begin(c.cid, comp, sk, path=2, hop=1)))
    assert c.sites[SITE_ID]["claim"][0] == 2                                          # a console component: level 2
    # the grant runs out
    Env.now += DAY + 1
    assert t.fetch(c, op) == 3
    assert exchange(op, c, 9, grant())[0] == 0 and t.fetch(c, op) != 3
    # the site voids every grant made so far
    Env.now += 3 * 3600
    c.sites[SITE_ID]["pending"] = None
    p.register(*l5.record_of(site, NAME, 2, certs=[site.online[1]], grants_from=Env.now))
    assert t.fetch(c, op) == 3
    assert exchange(op, c, 9, grant(issued=Env.now - 1))[0] == 3 and t.fetch(c, op) == 3   # an old grant, presented again
    assert exchange(op, c, 9, grant())[0] == 0 and t.fetch(c, op) != 3
    assert exchange(op, c, 9, grant(issued=Env.now - 1))[0] == 3 and t.fetch(c, op) != 3   # a voided grant does not displace a good one
    # a grant for a site the centre does not hold, and for one it has suspended
    stranger = mc.Site(l5.site_id_of(b"stranger.example"))
    g = l5.grant_bytes(stranger.identity, stranger.site_id, c.cid, acct, Env.now, Env.now + DAY)
    assert exchange(op, c, 9, g)[0] == 3
    Env.now += DAY + 1
    p.sites[SITE_ID]["status"] = l5.SUSPENDED
    assert exchange(op, c, 9, grant())[0] == 3
    p.sites[SITE_ID]["status"] = l5.ACTIVE
    assert exchange(op, c, 9, grant())[0] == 0
    # a centre with no layer 5 has no such request
    bare = mc.Centre(7)
    assert exchange(user(bare), bare, 9, grant())[0] == mc.NOT_SERVED


# ------------------------------------------------------------------ who runs a centre
def test_a_manifest_names_who_runs_a_centre():
    """Section 7.1 of the specification: two centres with one operator are one contribution. A
    device and a site take who runs a centre from the manifest they hold. When a manifest moves
    a centre to another operator, what is counted and what is scored change with it."""
    w = world5(2)
    site = new_site(w, f=1)
    publish(w)
    dev, late = new_device(w), new_device(w)
    pin(w, dev), pin(w, late)
    named = {p.cid: p.operator for p in w.pubs}
    assert dev.operators == site.operators == named and len(set(named.values())) == 2
    pid = pair5(w, dev, site, hybrid=0)
    ar = site.pairings[pid]["ars"][0]
    assert ar[19] == 1 and mc.record_level(ar, site.trusted_bits, site.compromised, site.operators) == 1
    # the second centre passes to the operator of the first
    m = next_manifest(w, centres=[(p.cid, 1, l5.ACTIVE, p.key) for p in w.pubs])
    publish(w)
    dev.l5.accept_manifest(*m)
    dev.l5.learn_policy(*w.policy)
    assert dev.operators == {p.cid: 1 for p in w.pubs} and late.operators == named
    assert why(lambda: pair5(w, dev, site, hybrid=0)) == "below the device's own policy"
    # A device that has not heard asks, and the site, which has, counts for itself.
    site.l5.accept_manifest(*m)
    l5.apply_manifest(site, site.l5.manifest)
    l5.apply_policy(site, site.l5.accept_policy(*w.policy))
    assert why(lambda: pair5(w, late, site, hybrid=0)) == "policy"
    # the record made before is one operator's word now, at a tolerance of one
    assert mc.record_level(ar, site.trusted_bits, site.compromised, site.operators) == 0
    assert mc.record_level(dev.pairings[pid]["ars"][0], dev.trusted_bits, dev.compromised, dev.operators) == 0
    assert mc.record_level(ar, late.trusted_bits, late.compromised, late.operators) == 1
    # and a pin under profile F is not made on that operator's two centres
    fresh = new_device(w)
    assert why(lambda: pin(w, fresh)) == "profile F rests on two centres with different operators"


# ------------------------------------------------------------------ a changed site policy (open issue 6)
def changed_policy(with_rule):
    """A site raises its policy. A device holds the old record. Returns how its next first
    contact ends."""
    w = world5(1)
    mc.RULES["site_state"] = with_rule
    site = new_site(w)
    publish(w)
    c, p = w.centres[0], w.pubs[0]
    dev = new_device(w)
    pin(w, dev, pubs=[p])
    site.max_age = 30                                    # the site now asks for a refresh every 30 days
    r2 = l5.record_of(site, NAME, 2, certs=[site.online[1]])
    p.register(*r2, certs=[site.online[1]])
    first = why(lambda: pair5(w, dev, site))
    if first != "the site's record has changed":
        return first, None
    dev.l5.update(*p.site(SITE_ID)[:2])                  # the record is signed by the pinned key: no proof needed
    pid = pair5(w, dev, site)
    return first, dev.pairings[pid]["policy"]["max_age"]


def test_a_changed_site_policy():
    """7.7 and open issue 6 of Draft 0.7. A device with an old copy of a site's policy ended
    first contact with a signature error it could not tell from a forgery. A ticket response now
    names the version of the site's record, and the device fetches a newer one before it builds."""
    assert changed_policy(with_rule=False) == ("signature", None)                     # FAULT
    assert changed_policy(with_rule=True) == ("the site's record has changed", 30)


# ------------------------------------------------------------------ giving up an activation (open issue 5)
def give_up(site, p):
    """A site takes the centre's newest snapshot and tries to give up on what it has outstanding
    there. Returns the reason it may not, or None if it has."""
    site.l5.accept_snapshot(p.latest())
    return why(lambda: l5.give_up_activation(site, site.l5, p.cid, p.site(SITE_ID)[2]))


def stuck_activation(arrived, wait, skew=0, first=False):
    """A site sends an activation and hears nothing. `arrived` says whether the centre got it.
    The site reads its entry in a snapshot made `wait` seconds after the component came.
    Returns what happens when it tries to give up, and whether the site still works after.
    `first`: the component is the site's first at that centre, where it has no key yet."""
    w = world5(1)
    site = new_site(w, associate=not first)
    publish(w)
    c, p = w.centres[0], w.pubs[0]
    Env.now += 3 * 3600
    site.skew = skew
    reply = c.handle_site_component_request(site.component_request(c.cid), kex=1)
    req = site.component_begin(c.cid, reply[:16], reply[16:], path=1, hop=3, kex=1)
    if arrived:
        c.handle_site_activate(req)                      # accepted. The response is lost.
    Env.now += wait
    p.publish(w.wits)
    gave_up = give_up(site, p)
    assert (site.centres[c.cid]["act"] is None) == (gave_up is None)                  # refused: the secret stays
    if gave_up is not None and arrived:
        assert site.component_retry(c.cid, c.handle_site_activate)                    # so it finishes instead
    site.skew = 0
    if gave_up is None:
        tls_component(c, site)                           # it takes a new component, and that one arrives
    Env.now += 4 * 3600                                  # past the change of generation, if there was one
    dev = new_device(w)
    publish(w)
    pin(w, dev, pubs=[p])
    return gave_up, why(lambda: pair5(w, dev, site))


def test_giving_up_an_activation():
    """6.10 and open issue 5 of Draft 0.7. A site could not tell an activation that never arrived
    from one that was accepted while the replies were lost, so it could never safely discard the
    component. The centre's next snapshot after the component has expired says which."""
    late = mc.COMPONENT_LIFE + mc.SKEW + 1
    assert stuck_activation(arrived=False, wait=late) == (None, None)
    assert stuck_activation(arrived=True, wait=late) == ("the centre accepted this component: finish it", None)
    # the same for a site's first component at a centre, where its entry shows no activation yet
    assert stuck_activation(arrived=False, wait=late, first=True) == (None, None)
    assert stuck_activation(arrived=True, wait=late, first=True) \
        == ("the centre accepted this component: finish it", None)
    # a snapshot made while the centre could still accept the component says nothing yet
    early = "the snapshot is not late enough to speak for this component"
    assert stuck_activation(arrived=False, wait=late - 1) == (early, None)
    assert stuck_activation(arrived=False, wait=600)[0] == early
    # the site's clock may be 300 seconds off the centre's either way
    assert stuck_activation(arrived=False, wait=late + 300, skew=300)[0] is None
    assert stuck_activation(arrived=False, wait=late + 299, skew=300)[0] == early
    assert stuck_activation(arrived=False, wait=late, skew=-300)[0] is None
    # ... and a slow one must not let it give up while the centre would still accept
    assert stuck_activation(arrived=False, wait=mc.COMPONENT_LIFE - 100, skew=-300)[0] == early
    # what the rule prevents: giving up on a component the centre accepted leaves the site dead there
    w = world5(1)
    site = new_site(w)
    c = w.centres[0]
    Env.now += 3 * 3600
    reply = c.handle_site_component_request(site.component_request(c.cid), kex=1)
    c.handle_site_activate(site.component_begin(c.cid, reply[:16], reply[16:], path=1, hop=3, kex=1))
    site.component_abandon(c.cid)                        # the unsafe way
    Env.now += 4 * 3600
    publish(w)
    dev = new_device(w)
    pin(w, dev, pubs=[w.pubs[0]])
    assert why(lambda: pair5(w, dev, site)) == "generation or epoch"                  # FAULT: for good
    assert rejects(lambda: site.component_give_up(c.cid, None, 0))                    # nothing to give up


def foreign_generation(with_rule):
    """While a site waits for word of an activation that never arrived, someone with a copy of
    its server, which holds its key at the centre and its online key, takes a component of their
    own and activates it. The centre's entry for the site now shows a generation the site never
    confirmed. Returns what the site is told when it tries to give up, and whether it still
    holds the secret of its component."""
    w = world5(1)
    mc.RULES["give_up_evidence"] = with_rule
    site = new_site(w)
    publish(w)
    c, p = w.centres[0], w.pubs[0]
    Env.now += 3 * 3600
    thief = copy.deepcopy(site)
    reply = c.handle_site_component_request(site.component_request(c.cid), kex=1)
    site.component_begin(c.cid, reply[:16], reply[16:], path=1, hop=3, kex=1)         # it never arrives
    Env.now += mc.COMPONENT_LIFE + 1                     # the centre drops the component, and issues another
    tls_component(c, thief)
    Env.now += mc.SKEW
    p.publish(w.wits)
    e = l5.parse_entry(p._entry(SITE_ID))
    assert (e["g"], mc.confirmed_generation(site.centres[c.cid])) == (2, 1) and e["component"] != reply[:16]
    return give_up(site, p), site.centres[c.cid]["act"] is not None


def replaced_identity(with_rule):
    """A replacement of a site's identity key is announced and, a week on, falls due while the
    site has an activation outstanding. The entry under the site's name is now another owner's.
    Returns what the site is told when it tries to give up on the word of that entry, whether it
    still holds the secret of its component, and whether its owner was told."""
    w = world5(1)
    mc.RULES["give_up_evidence"] = with_rule
    site = new_site(w)
    publish(w)
    c, p = w.centres[0], w.pubs[0]
    heir = mc.Site(SITE_ID)
    p.replace_identity(*l5.record_of(heir, NAME, 1), validator(heir))
    publish(w)                                           # announced. The site does not object.
    Env.now += WAIT - 1800
    reply = c.handle_site_component_request(site.component_request(c.cid), kex=1)
    site.component_begin(c.cid, reply[:16], reply[16:], path=1, hop=3, kex=1)         # it never arrives
    Env.now += mc.COMPONENT_LIFE + mc.SKEW + 1
    assert len(p.publish(w.wits)["wsigs"]) == 4          # the new key has taken over, and the witnesses sign
    told = give_up(site, p)
    return (told, site.centres[c.cid]["act"] is not None,
            ("a centre shows another identity key for this site", c.cid) in site.l5.alarms)


def test_what_a_site_gives_up_on():
    """6.10, open issue 5 of Draft 0.7, and the reviews of layer 5. A site deletes the secret of
    a component on the word of one thing: its own entry in one snapshot it has accepted. The
    first version took an entry and a time as two values, from a function that returned the
    entry even when it named another identity key, and asked nothing of the generation it showed."""
    alien = "the entry shows a generation this site never confirmed"
    assert foreign_generation(with_rule=False) == (None, False)                       # FAULT
    assert foreign_generation(with_rule=True) == (alien, True)
    assert replaced_identity(with_rule=False) == (None, False, True)                  # FAULT: told, and it gave up
    assert replaced_identity(with_rule=True) == ("the entry is not this site's own", True, True)
    # The generation a site last confirmed may be one that is scheduled and not yet in use. A
    # site whose clock is behind the centre's can hold a new component while the change before
    # it is, by its own clock, still to come.
    w = world5(1)
    site = new_site(w)
    c, p = w.centres[0], w.pubs[0]
    Env.now = (Env.now // 3600 + 1) * 3600 + 10
    tls_component(c, site)                               # a second component: generation 2, two epochs on
    st = site.centres[c.cid]
    Env.now = st["change"]["E_eff"] * 3600 + 100         # the centre is in the hour of the change
    site.skew = -mc.SKEW                                 # the site, by its own clock, is not
    c._site_tk(c.sites[SITE_ID])                         # the centre has made the change
    assert why(lambda: site.component_request(c.cid)) == "this site holds a component from that centre, or waits on a change there"
    op = user(c, 3)                                      # the site asks for none: an operator brings it one
    assert exchange(op, c, 9, l5.grant_bytes(site.identity, SITE_ID, c.cid, op.assoc[c.cid]["acct"], Env.now, Env.now + DAY))[0] == 0
    status, payload = op.response(c.cid, c.handle_exchange(op.request(c.cid, 4, SITE_ID)))
    assert status == 0
    carried = lambda who: who.component_begin(c.cid, payload[:16], payload[16:], path=2, hop=1, asked=op.asked[c.cid])
    # The site takes none either, by whatever path it comes. Nothing is lost: when the site's
    # clock has reached the change, the operator comes again with the same component.
    assert why(lambda: carried(site)) == "this site holds a component from that centre, or waits on a change there"
    assert st["act"] is None and st["change"] is not None and st["g"] == 1
    later, c2, now = copy.deepcopy(site), copy.deepcopy(c), Env.now
    Env.now += 200                                       # the site's clock is at the hour of the change
    later.component_finish(c.cid, c2.handle_site_activate(carried(later)))
    assert later.centres[c.cid]["g"] == 2 and later.centres[c.cid]["change"]["g"] == 3
    Env.now = now
    mc.RULES["held_request"] = False                     # as it stood: the site took it
    req = carried(site)
    assert st["act"] is not None and st["change"] is not None and st["g"] == 1
    assert mc.confirmed_generation(st) == 2
    assert why(lambda: c.handle_site_activate(req)) == "epoch"                        # and it was never accepted
    Env.now += mc.COMPONENT_LIFE + 2 * mc.SKEW + 1
    p.publish(w.wits)
    assert l5.parse_entry(p._entry(SITE_ID))["g"] == 2 and st["change"] is not None
    assert give_up(site, p) is None and st["act"] is None
    mc.RULES["held_request"] = True
    # a site with no key at the centre has confirmed none, and one with a key in use has that one
    assert mc.confirmed_generation(dict(g=0, change=None)) == 0 and mc.confirmed_generation(dict(g=3, change=None)) == 3
    # The time is the time of the snapshot the entry came from. A snapshot made too early says
    # nothing, however late it is read.
    w = world5(1)
    site = new_site(w, associate=False)
    c, p = w.centres[0], w.pubs[0]
    assert why(lambda: l5.give_up_activation(site, site.l5, c.cid, None)) == "no snapshot in date from this centre"
    Env.now += 3600
    reply = c.handle_site_component_request(site.component_request(c.cid), kex=1)
    site.component_begin(c.cid, reply[:16], reply[16:], path=1, hop=3, kex=1)
    Env.now += 600
    p.publish(w.wits)
    early = "the snapshot is not late enough to speak for this component"
    assert give_up(site, p) == early
    Env.now += 2 * 3600
    proof = p.site(SITE_ID)[2]
    assert why(lambda: l5.give_up_activation(site, site.l5, c.cid, proof)) == early
    # nor does one the site would no longer act on
    Env.now += DAY
    assert why(lambda: l5.give_up_activation(site, site.l5, c.cid, proof)) == "no snapshot in date from this centre"
    p.publish(w.wits)
    assert give_up(site, p) is None
    # a centre that does not hold the site says nothing about it
    stranger = mc.Site(l5.site_id_of(b"stranger.example"))
    assert why(lambda: l5.give_up_activation(stranger, site.l5, c.cid, p.site(stranger.site_id)[2])) \
        == "this centre does not hold the site"


def gives_up_at(wait, skew=-mc.SKEW, operator=False):
    """The margin of 3.2 at its edge. A site takes its first component at a centre. Its clock
    differs from the centre's by `skew`. Its activation requests are held up on the way: the
    first, and the one it builds when its clock reaches the next epoch (a centre accepts a
    request only in the epoch it names, mc.RULES["effect_epoch"]). `wait` seconds after the
    centre issued the component, by the centre's clock, the centre publishes, the site reads its
    entry and tries to give up, and only then does the newest request arrive.
    Returns what the site was told, and whether the centre then accepted the request.

    (None, True) is what the rule exists to prevent: a secret deleted, and its component in use."""
    w = world5(1)
    site = new_site(w, associate=False)
    publish(w)
    c, p = w.centres[0], w.pubs[0]
    Env.now = (Env.now // 3600 + 1) * 3600 + 1000        # so that no clock here crosses an hour but once
    site.skew = skew
    if operator:
        op = user(c, 3)
        grant = l5.grant_bytes(site.identity, SITE_ID, c.cid, op.assoc[c.cid]["acct"], Env.now, Env.now + DAY)
        assert exchange(op, c, 9, grant)[0] == 0
        comp, sk = t.fetch(c, op)
        again = lambda: site.component_begin(c.cid, comp, sk, path=2, hop=1, rebuild=True)
    else:
        reply = c.handle_site_component_request(site.component_request(c.cid), kex=1)
        again = lambda: site.component_begin(c.cid, reply[:16], reply[16:], path=1, hop=3, kex=1, rebuild=True)
    first = again()
    Env.now += wait
    req = again()
    assert req != first and rejects(lambda: copy.deepcopy(c).handle_site_activate(first))
    p.publish(w.wits)
    told = give_up(site, p)
    return told, not rejects(lambda: c.handle_site_activate(req))


def test_the_margin_for_giving_up():
    """3.2 of the layer 5 note, and the two reviews of it. The site waits for a snapshot dated
    more than COMPONENT_LIFE + SKEW after its own clock's reading when the component came.

    Why that is enough. Say the site's clock read R then. Any two clocks differ by at most SKEW,
    so the centre's read at most R + SKEW when it issued the component, and the centre accepts
    an activation no later than COMPONENT_LIFE after that by its own clock: R + SKEW +
    COMPONENT_LIFE. Snapshots are dated by the centre's clock. One dated later holds everything
    the centre will ever accept for that component. One dated exactly then may not.

    One review asked for twice SKEW, from a trace with the site 300 seconds slow and the centre
    300 fast against a third clock. That is 600 between the two, which the model does not
    allow anywhere. The bound is between the pair, and on the TLS path the centre enforces it:
    the site's request for a component is dated, and refused if it is more than SKEW from the
    centre's time. On an operator's path nothing checks it. There the bound is an assumption,
    and the last line shows what a site outside it risks."""
    life, early = mc.COMPONENT_LIFE, "the snapshot is not late enough to speak for this component"
    # the worst case inside the bound: the site's clock is SKEW behind the centre's
    assert gives_up_at(life) == (early, True)            # the last second the centre accepts in
    assert gives_up_at(life + 1) == (None, False)        # the first in which it does not
    assert gives_up_at(life, operator=True) == (early, True) and gives_up_at(life + 1, operator=True) == (None, False)
    # with the clocks agreeing, or the site's ahead, the site only waits longer than it need
    assert gives_up_at(life + mc.SKEW, skew=0) == (early, False)
    assert gives_up_at(life + mc.SKEW + 1, skew=0) == (None, False)
    assert gives_up_at(life + 2 * mc.SKEW, skew=mc.SKEW) == (early, False)
    assert gives_up_at(life + 2 * mc.SKEW + 1, skew=mc.SKEW) == (None, False)
    # on the TLS path the centre holds the site to the bound
    assert why(lambda: gives_up_at(life, skew=-mc.SKEW - 1)) == "stale or repeated request"
    # on an operator's path nothing does. Outside the bound, and only there, the rule fails:
    assert gives_up_at(life - mc.SKEW + 1, skew=-2 * mc.SKEW, operator=True) == (None, True)


# ------------------------------------------------------------------ after a breach (open issue 18)
def forged(thief, site, version=1, hybrid=0, crook=None, refresh_pid=None):
    """A request on a ticket a thief makes with the chain key it kept, claiming the best of both
    legs. `thief` is a copy of the centre as it was during the breach. Returns the thief's
    device and the request."""
    crook = crook or user(thief, 3)
    thief.sites[SITE_ID]["claim"] = mc.claim(3)
    crook.learn_site_policy(SITE_ID, site.published_policy())
    crook.policy_version = version
    thief._site_tk(thief.sites[SITE_ID])                 # it steps the chain it kept to the present hour
    tr = t.lying_ticket(thief, crook, crook.new_bind(), version=version)
    return crook, crook.fc_build(SITE_ID, site.identity_hash, {thief.cid: tr}, profile=2, hybrid=hybrid,
                                 refresh_pid=refresh_pid)


def scored(site, fc):
    """The site is sent a first contact. Returns the record it stores, or None if it refuses."""
    try:
        return site.pairings[site.first_contact(fc)[1:17]]["ars"][0]
    except Reject:
        return None


def after_a_breach(with_rule, one_rule=True):
    """A centre is breached and reset. The thief kept the site's chain key there. Returns the
    level of the pairing the thief gets from the site afterwards (None if refused), then whether
    an honest device can pair before the site has renewed its key, and after.
    `one_rule` off: the rule as it first stood, asked at admission and nowhere else."""
    w = world5(1)
    mc.RULES["renewed_leg"] = with_rule
    mc.RULES["clean_leg"] = one_rule
    site = new_site(w)
    publish(w)
    c, p = w.centres[0], w.pubs[0]
    thief = copy.deepcopy(c)                             # everything the centre held, at the breach
    t0 = Env.now
    Env.now += 7200
    t1 = Env.now                                         # the centre has been reset. Governance says so.
    Env.now += 60
    table = w.gov.issue_policy(intervals=[(c.cid, t0, t1)])
    p.learn(policy=table)
    l5.apply_policy(site, site.l5.accept_policy(*table))
    Env.now += mc.SPREAD + 1                             # 9.5 counts the centre for nothing until then
    # the thief makes a ticket with the key it kept, claiming the best of both legs
    crook = user(thief, 3)
    thief.sites[SITE_ID]["claim"] = mc.claim(3)
    crook.learn_site_policy(SITE_ID, site.published_policy())
    crook.policy_version = 2
    bind = crook.new_bind()
    thief._site_tk(thief.sites[SITE_ID])                 # it steps the chain it kept to the present hour
    tr = t.lying_ticket(thief, crook, bind, version=2)
    fc = crook.fc_build(SITE_ID, site.identity_hash, {c.cid: tr}, profile=2, hybrid=0)
    try:
        resp = site.first_contact(fc)
        pid = resp[1:17]
        got = mc.record_level(site.pairings[pid]["ars"][0], site.trusted_bits, site.compromised, site.operators)
    except Reject:
        got = None
    # an honest device, before the site has renewed
    publish(w, step=10)
    dev = new_device(w)
    dev.l5.learn_policy(*table)
    pin(w, dev, pubs=[p])
    before = why(lambda: pair5(w, dev, site))
    # the site adds a component. Two epochs on its key there is one the thief never saw.
    Env.now += 2 * 3600
    tls_component(c, site)
    Env.now += 3 * 3600
    dev.fc.clear()                                       # the device starts again, with a new ticket
    after = why(lambda: pair5(w, dev, site))
    # the thief's key opens nothing now
    thief._site_tk(thief.sites[SITE_ID])
    tr = t.lying_ticket(thief, crook, crook.new_bind(), version=2)
    crook.fc.clear()
    fc = crook.fc_build(SITE_ID, site.identity_hash, {c.cid: tr}, profile=2, hybrid=0)
    assert rejects(lambda: site.first_contact(fc))
    return got, before, after


def joined_after(hours, before=mc.SKEW + 1):
    """A site takes its first component at a centre `hours` after a breach of that centre ended.
    The thief never saw that component. Returns how an honest device's first contact ends.
    The breach ended `before` seconds before an hour began, as governance's clock read it. The
    centre's may have read up to SKEW more."""
    w = world5(1)
    c, p = w.centres[0], w.pubs[0]
    Env.now = (Env.now // 3600 + 1) * 3600               # on the hour, so that the hours below are exact
    t1 = Env.now - before
    table = w.gov.issue_policy(intervals=[(c.cid, t1 - 7200, t1)])
    p.learn(policy=table)
    Env.now += hours * 3600
    site = new_site(w)
    l5.apply_policy(site, site.l5.accept_policy(*table))
    Env.now += max(0, mc.SPREAD + 1 - hours * 3600)      # past the time Draft 0.7 counted the centre for nothing
    publish(w, step=10)
    dev = new_device(w)
    dev.l5.learn_policy(*table)
    pin(w, dev, pubs=[p])
    return why(lambda: pair5(w, dev, site))


def test_after_a_breach():
    """9.5 and open issue 18 of Draft 0.7. The end of a breach was the centre's word, and bound
    only the tickets the centre made. A thief with a site's chain key makes its own. The site
    now refuses a centre's tickets from the end of a breach until its own key there has changed
    generation on a component issued since."""
    assert after_a_breach(with_rule=False) == (3, None, None)                         # FAULT: level A, on a thief's ticket
    assert after_a_breach(with_rule=True) == (None, "ticket", None)
    assert after_a_breach(with_rule=True, one_rule=False) == (None, "ticket", None)   # and so it was as the rule first stood
    # a site that joined after the breach ended has nothing to renew
    assert [joined_after(h) for h in (0, 1, 2, 5)] == ["ticket", None, None, None]
    # ... once the breach had ended by the centre's clock too, which may run SKEW ahead of
    # governance's. One second nearer the hour, and the centre may have issued the site's first
    # component while the thief was still there.
    assert joined_after(1, before=mc.SKEW) == "ticket" and joined_after(2, before=mc.SKEW) is None
    # the end of a breach is a time on governance's clock
    assert late_component(with_rule=False) == 3                                       # FAULT
    assert late_component(with_rule=True) is None
    # the rule itself
    first = lambda end, e_eff: mc.leg_renewed([(0, end)], e_eff, 1)
    ok = lambda end, e_eff: mc.leg_renewed([(0, end)], e_eff, 2)
    hour, s = (Env.now // 3600) * 3600, mc.SKEW
    e = hour // 3600
    assert first(hour - s - 1, e + 1) and not first(hour - s, e + 1) and not first(hour - s - 1, e)
    assert not ok(hour - s, e) and not ok(hour - s, e + 3)
    assert ok(hour - s - 1, e + 3) and ok(hour - s, e + 4)
    assert mc.leg_renewed([], e) and not mc.leg_renewed([(0, 5)], None)
    assert mc.leg_renewed([(0, l5.OPEN)], e)             # a breach still open: `leg_clean` never passes one
    assert not mc.leg_renewed([(0, 5), (0, hour - s)], e + 3)
    mc.RULES["breach_clock"] = False                     # the comparison as it first stood, on one clock
    assert first(hour - 1, e + 1) and not first(hour, e + 1) and ok(hour - 1, e + 3) and not ok(hour, e + 3)
    mc.RULES["breach_clock"] = True


def late_component(with_rule):
    """The edge both reviews of 3.3 describe. A centre's clock runs SKEW ahead of governance's.
    At the last moment of its breach the centre issues the site a component, and the thief sees
    it. The site activates it an hour later, as late as the centre allows. Governance writes
    down the end of the breach by its own clock. Returns the level of the pairing the thief
    then gets from the site under the new generation, or None if the site refuses."""
    w = world5(1)
    mc.RULES["breach_clock"] = with_rule
    site = new_site(w)
    publish(w)
    c, p = w.centres[0], w.pubs[0]
    Env.now = (Env.now // 3600 + 3) * 3600 + 100         # the centre's clock: 100 seconds into an hour
    reply = c.handle_site_component_request(site.component_request(c.cid), kex=1)
    thief = copy.deepcopy(c)                             # the last thing the thief sees: the chain key, the component
    end = Env.now - mc.SKEW                              # the same moment on governance's clock, in the hour before
    Env.now += mc.COMPONENT_LIFE
    req = site.component_begin(c.cid, reply[:16], reply[16:], path=1, hop=3, kex=1)
    resp = c.handle_site_activate(req)
    site.component_finish(c.cid, resp)
    g, e_eff = struct.unpack(">II", resp[78:86])
    assert (g, e_eff) == (2, end // 3600 + 4)            # four epochs after the end, as governance counts
    # The thief works out the new chain key: from the chain key it kept, the component's secret,
    # which it saw, and the activation exchange, which crossed the network.
    th = thief.sites[SITE_ID]
    thief._site_tk(th)
    th["change"] = dict(g=g, E_eff=e_eff, sk=th["pending"]["sk"], T=req + resp[:-32], component_id=reply[:16],
                        claim=mc.claim(3), mix=mc.site_mix(th["SC"], reply[:16]))
    th["pending"] = None
    table = w.gov.issue_policy(intervals=[(c.cid, end - 7200, end)])
    l5.apply_policy(site, site.l5.accept_policy(*table))
    Env.now = e_eff * 3600 + 60                          # the new generation is in use
    ar = scored(site, forged(thief, site, version=2)[1])
    assert thief.sites[SITE_ID]["g"] == 2 and thief.sites[SITE_ID]["SC"] == site.centres[c.cid]["SC"]
    return None if ar is None else mc.record_level(ar, site.trusted_bits, site.compromised, site.operators)


# ------------------------------------------------------------------ the epoch a key took effect (the adversarial round)
def shifted_activation(c, site, req, shift):
    """A breached centre activates a site's first component, and reports the epoch the key takes
    effect `shift` epochs off: in its answer, under the tag only it and the site can make, and
    in its own state, so that its entry says the same. Returns the answer."""
    st = c.sites[site.site_id]
    sk = st["pending"]["sk"]
    resp = c.handle_site_activate(req)
    body = resp[:-32]
    rec = body[33:86]
    g, e_eff = struct.unpack(">II", rec[45:53])
    rec = rec[:49] + mc.u32(e_eff + shift)
    body = body[:33] + rec + body[86:]
    T = req + body
    ak = mc.derive(sk, mc.L("MC1 site activate") + c.cid + site.site_id + rec[1:17])
    resp = body + mc.MAC(ak, mc.L("MC1 act2") + T)
    st["accepted"] = (g, e_eff + shift, rec[1:17])
    st["E"], st["since"] = e_eff + shift, {g: e_eff + shift}
    st["SC"] = mc.derive(sk, mc.L("MC1 site chain") + mc.H(T))
    st["last_act"] = (mc.H(req), resp, Env.now)
    return resp


def late_epoch(with_rule, shift=6, held=0):
    """A site joins a centre while that centre is breached. The centre says the site's first key
    takes effect `shift` epochs later than it does. The thief keeps the key. The breach ends two
    minutes on, and governance says so. The answer reaches the site `held` seconds after that.
    Returns why the site refuses the answer, or else the level of the pairing the thief then
    gets from the site with the key it kept (None if the site refuses the thief)."""
    w = world5(1)
    mc.RULES["effect_epoch"] = with_rule
    site = new_site(w, associate=False)
    publish(w)
    c, p = w.centres[0], w.pubs[0]
    Env.now = (Env.now // 3600 + 1) * 3600 + 600
    t0 = Env.now
    reply = c.handle_site_component_request(site.component_request(c.cid), kex=1)
    req = site.component_begin(c.cid, reply[:16], reply[16:], path=1, hop=3, kex=1)
    resp = shifted_activation(c, site, req, shift)
    thief = copy.deepcopy(c)
    Env.now += 120
    table = w.gov.issue_policy(intervals=[(c.cid, t0, Env.now)])
    p.learn(policy=table)
    l5.apply_policy(site, site.l5.accept_policy(*table))
    Env.now += held
    refused = why(lambda: site.component_finish(c.cid, resp))
    if refused:
        assert site.centres[c.cid]["SC"] is None
        return refused
    Env.now += 120
    ar = scored(site, forged(thief, site, version=2)[1])
    return None if ar is None else mc.record_level(ar, site.trusted_bits, site.compromised, site.operators)


def test_the_epoch_a_key_took_effect():
    """Whether a breach touches a key is judged from the epoch its generation took effect, and
    the site's account of that epoch was the centre's word. A centre accepts a request in the
    epoch the request names or the one before. The site wrote that epoch from its own clock, so
    it knows the two numbers an honest answer can hold."""
    other = "the epoch the centre reports is not this request's"
    assert late_epoch(with_rule=False, shift=0) is None                   # a true epoch: the kept key is refused
    assert late_epoch(with_rule=False) == 3                               # FAULT: a key kept from a breach, as good as new
    assert late_epoch(with_rule=True) == other
    assert late_epoch(with_rule=True, shift=0) is None
    # Held back until the site's clock reaches the epoch it names, the answer is no better: the
    # request it answers is as old as it was.
    assert late_epoch(with_rule=False, held=6 * 3600) == 3
    assert late_epoch(with_rule=True, held=6 * 3600) == other
    for shift in (-2, 1, 2):
        assert late_epoch(with_rule=True, shift=shift) == other, shift
    # A centre takes a first request as it takes a later one: in the epoch it names, or with
    # its own clock an epoch behind. Otherwise the site builds another when its clock moves on.
    def first_request(site_skew, into_the_hour):
        w = world5(1)
        site = new_site(w, associate=False)
        c = w.centres[0]
        Env.now = (Env.now // 3600 + 1) * 3600 + into_the_hour
        site.skew = site_skew
        reply = c.handle_site_component_request(site.component_request(c.cid), kex=1)
        again = lambda: site.component_begin(c.cid, reply[:16], reply[16:], path=1, hop=3, kex=1, rebuild=True)
        return w, site, c, again
    w, site, c, again = first_request(mc.SKEW, -100)                      # the site's clock is in the next hour already
    resp = c.handle_site_activate(again())
    assert struct.unpack(">I", resp[82:86])[0] == site.now() // 3600 - 1 == Env.now // 3600
    site.component_finish(c.cid, resp)
    w, site, c, again = first_request(-mc.SKEW, 100)                      # the site's clock is still in the hour before
    stale = again()
    assert why(lambda: c.handle_site_activate(stale)) == "epoch"
    Env.now += 200
    fresh = again()
    assert fresh != stale and why(lambda: c.handle_site_activate(stale)) == "epoch"
    site.component_finish(c.cid, c.handle_site_activate(fresh))
    assert site.centres[c.cid]["since"] == {1: Env.now // 3600}
    # a later generation: the delay is counted from the same two numbers
    w = world5(1)
    site = new_site(w)
    c = w.centres[0]
    Env.now = (Env.now // 3600 + 1) * 3600 + 600
    reply = c.handle_site_component_request(site.component_request(c.cid), kex=1)
    req = site.component_begin(c.cid, reply[:16], reply[16:], path=1, hop=3, kex=1)
    resp = c.handle_site_activate(req)
    for shift in (-2, 1, 6):
        rec = resp[33:86][:49] + mc.u32(struct.unpack(">I", resp[82:86])[0] + shift)
        body = resp[:33] + rec + resp[86:-32]
        ak = site.centres[c.cid]["act"]["ak"]
        assert why(lambda: site.component_finish(c.cid, body + mc.MAC(ak, mc.L("MC1 act2") + req + body))) == other, shift
    site.component_finish(c.cid, resp)
    assert site.centres[c.cid]["change"]["E_eff"] == Env.now // 3600 + mc.GEN_DELAY


# ------------------------------------------------------------------ when a component was asked for (the second review of the repairs)
def thief_answers(thief, req):
    """A thief answers an activation request with the component secret it kept, as the centre
    would have in the epoch the request names. It keeps no deadline. `thief` is a copy of the
    centre as it was when the component was issued."""
    now, pend = Env.now, thief.sites[SITE_ID]["pending"]
    Env.now = max(struct.unpack(">I", req[70:74])[0] * 3600, pend["created"])
    pend["created"] = Env.now
    try:
        resp = thief.handle_site_activate(req)
    finally:
        Env.now = now
    if thief.sites[SITE_ID]["change"] is not None:
        thief.sites[SITE_ID]["change"]["claim"] = mc.claim(3)             # and claims what it likes for the new key
    return resp


def kept_secret(with_rule, g=1, waits=0, carried=None, into=3289, skew=0, breach_clock=True):
    """A centre issues a site a component one second before its breach ends, `into` seconds into
    an hour. The thief keeps the secret. From then on it stands between the site and the centre:
    it lets no request through, and when the site's clock has moved on `waits` epochs it answers
    the newest request itself. g: the generation the component makes. carried: an operator's
    device asked for the component, and brings it that many seconds later. skew: the site's
    clock error. Returns why the site will not use the component, or else the level of the
    pairing the thief then gets with the key (None if the site refuses the thief)."""
    w = world5(1)
    mc.RULES.update(asked_epoch=with_rule, breach_clock=breach_clock)
    site = new_site(w, associate=g == 2)
    publish(w)
    c = w.centres[0]
    hour = (Env.now // 3600 + 3) * 3600
    Env.now, site.skew = hour + into, skew
    begin = lambda **kw: site.component_begin(c.cid, comp, sk, path=1 if carried is None else 2, hop=3, kex=1, **kw)
    try:
        if carried is None:
            reply = c.handle_site_component_request(site.component_request(c.cid), kex=1)
            comp, sk = reply[:16], reply[16:]
            thief, end = copy.deepcopy(c), Env.now + 1
            req = begin()
        else:
            reply = c._new_component(c.sites[SITE_ID], path=2, operator=rand(16), operator_level=2)
            comp, sk, asked = reply[:16], reply[16:], Env.now
            thief, end = copy.deepcopy(c), Env.now + 1
            Env.now += carried
            req = begin(asked=asked)
        for k in range(1, waits + 1):
            Env.now = max(Env.now, hour + k * 3600 - skew)
            req = begin(rebuild=True)
    except Reject as e:
        return str(e)
    resp = thief_answers(thief, req)
    Env.now += 10
    table = w.gov.issue_policy(intervals=[(c.cid, hour - 7200, end)])
    l5.apply_policy(site, site.l5.accept_policy(*table))
    site.component_finish(c.cid, resp)
    Env.now = max(Env.now, struct.unpack(">I", resp[82:86])[0] * 3600 + 60)       # the generation is in use
    ar = scored(site, forged(thief, site, version=2)[1])
    assert thief.sites[SITE_ID]["g"] == g and thief.sites[SITE_ID]["SC"] == site.centres[c.cid]["SC"]
    return None if ar is None else mc.record_level(ar, site.trusted_bits, site.compromised, site.operators)


def test_when_a_component_was_asked_for():
    """What says a breach did not touch a key is the epoch its generation took effect: a key
    whose component was issued after the breach ended is one the thief never saw. That step,
    from the epoch to the time of issue, rested on a centre dropping a component an hour after
    issuing it. A thief who kept the secret drops nothing, and answers a request as late as the
    site still sends one. A site now sends one only in the epoch the component was asked for,
    or the next, by the clock of whoever asked."""
    late = "the component was asked for too long ago"
    for g in (1, 2):
        # The site went on building requests for two hours, and the thief answered the last.
        assert kept_secret(with_rule=False, g=g, waits=2) == 3, g                 # FAULT: a key kept from a breach
        assert kept_secret(with_rule=True, g=g, waits=2) is None, g
        assert kept_secret(with_rule=False, g=g, waits=1) is None, g              # one hour was always safe
        assert kept_secret(with_rule=True, g=g) is None, g
        # An operator's device asked during the breach, and brought the component two hours on.
        assert kept_secret(with_rule=False, g=g, carried=7200) == 3, g            # FAULT
        assert kept_secret(with_rule=True, g=g, carried=7200) == late, g
        assert kept_secret(with_rule=True, g=g, carried=600) is None, g           # into the next hour: used, not renewed
    # The asker's clock is the one that counts. A site SKEW ahead of governance asks, as it
    # reads the time, in the hour after the breach. The allowance for the end of a breach is
    # what covers that, and it is the asker's now where it was the centre's.
    assert kept_secret(with_rule=True, into=3301, skew=mc.SKEW, waits=2) is None
    assert kept_secret(with_rule=True, into=3301, skew=mc.SKEW, waits=2, breach_clock=False) == 3     # FAULT
    mc.RULES["breach_clock"] = True
    # An honest centre, and nobody in between.
    w = world5(1)
    site = new_site(w, associate=False)
    c = w.centres[0]
    Env.now = (Env.now // 3600 + 1) * 3600 + 3590
    reply = c.handle_site_component_request(site.component_request(c.cid), kex=1)
    comp, sk = reply[:16], reply[16:]
    begin = lambda **kw: site.component_begin(c.cid, comp, sk, path=1, hop=3, kex=1, **kw)
    Env.now += 5
    first = begin()
    assert site.centres[c.cid]["act"]["asked"] == Env.now - 5            # the site asked, and knows when
    Env.now += 20
    second = begin(rebuild=True)                                         # the next hour: a new request
    assert second != first
    Env.now += 3600
    assert begin(rebuild=True) == second                                 # the hour after that: no more
    Env.now -= 3600
    resp = c.handle_site_activate(second)
    # a first answer names generation 1
    body = resp[:33] + resp[33:78] + mc.u32(2) + resp[82:-32]
    ak = site.centres[c.cid]["act"]["ak"]
    assert why(lambda: site.component_finish(c.cid, body + mc.MAC(ak, mc.L("MC1 act2") + second + body))) == "generation"
    site.component_finish(c.cid, resp)
    # What an operator says is checked against the site's own clock, as far as it can be.
    w = world5(1)
    site = new_site(w, associate=False)
    c = w.centres[0]
    carried = lambda asked: why(lambda: mc.Site(SITE_ID).component_begin(c.cid, rand(16), rand(32), path=2, hop=1, asked=asked))
    hour = (Env.now // 3600) * 3600
    assert carried(Env.now + mc.SKEW) is None and carried(Env.now + mc.SKEW + 1) == "the component was asked for in the future"
    assert carried(hour - 3600) is None and carried(hour - 3601) == late
    assert carried(None) is None                                         # brought at once
    mc.RULES["asked_epoch"] = False
    assert carried(hour - 3601) is None and carried(Env.now + mc.SKEW + 1) is None


# ------------------------------------------------------------------ one rule for a breach (the reviews of layer 5)
def closed_later(with_rule):
    """A site knows a centre is under a breach, and not yet when it ended. The thief, with the
    chain key it kept, asks for a pairing in hybrid mode, which the site's policy allows on the
    key exchange alone. Later the table says the breach ended, some time before that pairing.
    Returns the level of the thief's record when it was made (None if the site refused), and
    after the table closed the breach."""
    w = world5(1)
    mc.RULES["clean_leg"] = with_rule
    site = new_site(w)
    publish(w)
    c, p = w.centres[0], w.pubs[0]
    thief = copy.deepcopy(c)
    t0 = Env.now
    Env.now += 3600
    table = w.gov.issue_policy(intervals=[(c.cid, t0, l5.OPEN)])
    l5.apply_policy(site, site.l5.accept_policy(*table))
    Env.now += 3600
    t1 = Env.now                                         # the centre is reset. The table does not say so yet.
    Env.now += mc.SPREAD + 1
    ar = scored(site, forged(thief, site, version=2, hybrid=1)[1])
    if ar is None:
        return None, None
    first = mc.record_level(ar, site.trusted_bits, site.compromised, site.operators)
    Env.now += 3600
    table = w.gov.issue_policy(intervals=[(c.cid, t0, t1)])
    l5.apply_policy(site, site.l5.accept_policy(*table))
    return first, mc.record_level(ar, site.trusted_bits, site.compromised, site.operators)


def late_table(with_rule):
    """A centre is breached and reset, and nobody has been told. Three hours on the thief, with
    the chain key it kept, gets a pairing from the site, and an honest device gets one through
    the centre itself, on the same key. Then a table says when the breach began and ended.
    Returns what the thief's record is worth to the site after that, and the honest one to the
    site and to the device."""
    w = world5(1)
    mc.RULES["clean_leg"] = with_rule
    site = new_site(w)
    publish(w)
    c, p = w.centres[0], w.pubs[0]
    thief = copy.deepcopy(c)
    t0 = Env.now
    Env.now += 7200
    t1 = Env.now
    Env.now += 3 * 3600
    stolen = scored(site, forged(thief, site)[1])
    publish(w, step=10)
    dev = new_device(w)
    pin(w, dev, pubs=[p])
    pid = pair5(w, dev, site, hybrid=0)
    levels = lambda: (mc.record_level(stolen, site.trusted_bits, site.compromised, site.operators),
                      mc.record_level(site.pairings[pid]["ars"][0], site.trusted_bits, site.compromised, site.operators),
                      mc.record_level(dev.pairings[pid]["ars"][0], dev.trusted_bits, dev.compromised, dev.operators))
    assert levels() == (3, 1, 1)                         # nobody could have known
    Env.now += 3600
    table = w.gov.issue_policy(intervals=[(c.cid, t0, t1)])
    l5.apply_policy(site, site.l5.accept_policy(*table))
    dev.l5.learn_policy(*table)
    return levels()


def refreshed_after_a_breach(with_rule, one_rule=True):
    """The thief of `late_table` holds a pairing made before anyone knew of the breach. Once the
    table says when the breach ended, it refreshes that pairing on another ticket of its own.
    Returns whether the site commits the refresh: a new record, with the thief's claims in it,
    made well after the breach."""
    w = world5(1)
    mc.RULES["renewed_leg"], mc.RULES["clean_leg"] = with_rule, one_rule
    site = new_site(w)
    publish(w)
    c, p = w.centres[0], w.pubs[0]
    thief = copy.deepcopy(c)
    t0 = Env.now
    Env.now += 7200
    t1 = Env.now
    Env.now += 3 * 3600
    crook, fc = forged(thief, site)
    pid = crook.fc_finish(SITE_ID, site.first_contact(fc), site.online[0])
    Env.now += 3600
    table = w.gov.issue_policy(intervals=[(c.cid, t0, t1)])
    l5.apply_policy(site, site.l5.accept_policy(*table))
    sess = crook.open_session(pid, t.opener(site))
    _, fc = forged(thief, site, version=2, crook=crook, refresh_pid=pid)
    site.handle_record(crook.refresh_record(sess, fc))
    return site.pairings[pid]["gen"] == 1 and len(site.pairings[pid]["ars"]) == 2


def test_one_rule_for_a_breach():
    """9.5, open issue 18 of Draft 0.7, and the reviews of layer 5. Two rules stood side by side.
    A site admitting a ticket asked whether its key at the centre had been renewed since a
    breach ended. Anyone scoring a stored record asked only whether a breach came within SPREAD
    of the record's time. A record made on the thief's ticket more than SPREAD after the end
    passed the second, if the site had not known of the end when it admitted it.

    There is now one rule, `mc.leg_clean`, asked in both places, and the record holds what it
    needs: the epoch in which the generation of the site's key took effect."""
    # the site knew of the breach and not of its end
    assert closed_later(with_rule=False) == (1, 3)                                    # FAULT: full credit, later
    assert closed_later(with_rule=True) == (None, None)
    # nobody knew of the breach at all
    assert late_table(with_rule=False) == (3, 1, 1)                                   # FAULT
    assert late_table(with_rule=True) == (0, 0, 0)
    # A refresh makes a record too. It is admitted by the code that admits a first contact, so
    # the rule of 3.3 ran there from the day it was written.
    assert refreshed_after_a_breach(with_rule=False)                                  # FAULT: as Draft 0.7 has it
    assert not refreshed_after_a_breach(with_rule=True, one_rule=False)
    assert not refreshed_after_a_breach(with_rule=True)
    # a device that holds the table does not build a request on such a ticket
    for rule in (False, True):
        w = world5(1)
        mc.RULES["clean_leg"] = rule
        site = new_site(w)
        publish(w)
        c, p = w.centres[0], w.pubs[0]
        dev = new_device(w)
        pin(w, dev, pubs=[p])
        Env.now += 100
        table = w.gov.issue_policy(intervals=[(c.cid, Env.now - 50, l5.OPEN)])
        p.learn(policy=table)
        dev.l5.learn_policy(*table)                      # the device has heard. The site has not.
        if rule:
            assert why(lambda: pair5(w, dev, site)) == "ticket" and not dev.fc and not site.pairings
        else:
            pair5(w, dev, site)                          # FAULT: made, on the key exchange alone
    # the rule itself
    S, OPEN, e = mc.SPREAD, mc.OPEN, 500000
    est = e * 3600 + 1800
    clean = lambda start, end, e_eff=e, g=1: mc.leg_clean([(start, end)], est, e_eff, g)
    assert OPEN == l5.OPEN and mc.leg_clean([], est, e, 1) and mc.leg_clean([], est, 0, 2)
    # a breach that began after every ticket of the record was issued does not touch it
    assert clean(est + S + 1, OPEN) and not clean(est + S, OPEN)
    assert clean(est + S + 1, est + DAY) and not clean(est + S, est + DAY)
    # one that has not ended touches it, whatever the key
    assert not clean(0, OPEN, e + 1000) and not clean(est, OPEN, e + 1000)
    # one that has ended touches it unless the key was renewed since: `leg_renewed`, tested above
    end = (e - 1) * 3600 - mc.SKEW                       # a first generation in effect from epoch e
    assert clean(0, end - 1) and not clean(0, end)
    assert clean(0, end - 2 * 3600 - 1, g=2) and not clean(0, end - 2 * 3600, g=2)
    assert not clean(0, 5, e_eff=0)                      # the record does not say when: never renewed
    assert not mc.leg_clean([(0, end - 1), (0, end)], est, e, 1) and not mc.leg_clean([(0, end), (0, end - 1)], est, e, 1)
    # Draft 0.7's rule is taken in whole. A ticket is made under a generation that took effect
    # no later than the ticket's own epoch, and it was issued within SPREAD of the record's
    # time. Wherever the old rule counted such a leg for nothing, the new one does.
    near = 0
    for g in (1, 2):
        for into in (0, 1, 3599):                        # how far into its hour the ticket was issued
            issued = e * 3600 + into
            for at in (issued, issued - S):              # it was the first ticket of its request, or the last
                for end in (at - S - 1, at - S, at, at + S, at + 10 ** 6, OPEN):
                    for start in (0, at - S, at + S, at + S + 1):
                        if start <= end and mc.compromised_near([(start, end)], at):
                            near += 1
                            assert not mc.leg_clean([(start, end)], at, e, g), (g, into, at, start, end)
    assert near == 2 * 3 * 2 * 13


# ------------------------------------------------------------------ the whole of it
def test_federated_end_to_end():
    """Two centres, four witnesses, one site, one device: registration, snapshots, the pin, a
    first contact under profile F, a session, and a change of policy table that both ends hear."""
    w = world5()
    site = new_site(w, f=1, min_centres=2)
    publish(w)
    for p in w.pubs:                                     # the site watches its own entry at each centre
        site.l5.accept_snapshot(p.latest())
        e = l5.own_entry(site.l5, p.cid, site, p.site(SITE_ID)[2])
        assert e["g"] == 1 and e["component"] != l5.Z16 and e["method"] == HTTPS
    assert not site.l5.alarms
    dev = new_device(w)
    dev.tol = {1: 1, 2: 0}
    assert pin(w, dev, advertised=site.identity_hash) == dict(centres=2, advertised=True, witnessed=True)
    pid = pair5(w, dev, site)
    assert t.in_sync(dev, site, pid) and dev.pairings[pid]["policy"]["profile"] == mc.FED
    ar = site.pairings[pid]["ars"][0]
    assert mc.record_level(ar, site.trusted_bits, site.compromised, site.operators) == 1              # two TLS legs, a trusted exchange
    # a break is declared: both ends hear, and the record counts for nothing
    Env.now += 100
    table = w.gov.issue_policy(kex_trusted=0, flags=l5.BREAK)
    dev.l5.learn_policy(*table)
    l5.apply_policy(site, site.l5.accept_policy(*table))
    assert mc.record_level(ar, site.trusted_bits, site.compromised, site.operators) == 0
    assert mc.record_level(dev.pairings[pid]["ars"][0], dev.trusted_bits, dev.compromised, dev.operators) == 0
    t.audit()


# ------------------------------------------------------------------ the tenth review
def flooded(with_rule, by):
    """How many objections a witness ends up holding. by "owner": a site's owner sends seventy
    of its own, each naming another date. by "seal": one witness of the old roster seals fifty
    that it signed itself, and a new witness is started. by "over": every witness holds the
    owner's objection, the centre gives way, and the roster changes: what a seal then carries."""
    w = world5(1, rules=dict(spent_objection=with_rule))
    a = w.pubs[0]
    key = objected(w, holders=4 if by == "over" else 0)
    if by == "owner":
        owner = w.owner
        for i in range(70):
            try:
                w.wits[0].hear_withdrawal(a.cid, l5.withdrawal_bytes(owner.identity, SITE_ID, key[3], key[4] + i))
            except Reject:
                pass
        return len(w.wits[0].withdrawn)
    if by == "seal":
        m2 = next_manifest(w, [witness(104 + i) for i in range(4)], begin=False)
        head = head_of(a.snapshots[-1])
        junk = [l5.withdrawal_bytes(rand(32), SITE_ID, key[3], key[4] + i) for i in range(50)]
        liar = seal_of(w.old[3], m2[0], a.cid, head, checked=head, withdrawals=junk)
        x = w.wits[0]
        x.begin(a.cid, w.seals[a.cid][:3] + [liar], a.snapshots)
        return len(x.withdrawn)
    a.sites[SITE_ID]["pending"] = None                   # the centre gives way
    assert len(publish(w)[0]["wsigs"]) == 4
    return len(l5.parse_seal_more(w.wits[0]._knows(a.cid))["withdrawals"])



@as_the_tenth_review_left_it
def test_an_objection_is_to_what_a_registry_shows():
    """A witness kept every objection that carried a good signature, for good, and a seal
    carried them all to the next roster. An objection has force against one announcement. So a
    witness takes one only if a registry shows that announcement, under the key that signed:
    its own registry, or the head a roster starts under. It drops one when the registry it
    takes no longer shows it. A registry shows a bounded number, so what a witness holds is
    bounded, and a seal can always say it."""
    assert flooded(with_rule=False, by="owner") == 70                    # FAULT: one owner fills a witness
    assert flooded(with_rule=True, by="owner") == 1
    assert flooded(with_rule=False, by="seal") == 50                     # FAULT: one witness fills the next roster
    assert flooded(with_rule=True, by="seal") == 0
    assert flooded(with_rule=False, by="over") == 1                      # FAULT: carried for ever
    assert flooded(with_rule=True, by="over") == 0
    # What stood is spent, and an announcement made again is objected to again.
    w = world5(1)
    a = w.pubs[0]
    key = objected(w, holders=2)
    held = copy.deepcopy(a.sites[SITE_ID]["pending"])
    a.sites[SITE_ID]["pending"] = None
    assert len(publish(w)[0]["wsigs"]) == 4 and not any(x.withdrawn for x in w.wits)
    a.sites[SITE_ID]["pending"] = dict(held, start=None)
    assert len(publish(w)[0]["wsigs"]) == 4                              # nobody holds an objection to this one
    due = a.sites[SITE_ID]["pending"]["start"]
    assert due != key[4]
    assert why(lambda: w.wits[0].hear_withdrawal(a.cid, l5.withdrawal_bytes(w.owner.identity, SITE_ID, key[3], key[4]))) \
        == "the registry this witness holds does not show that announcement"
    for x in w.wits[:2]:
        x.hear_withdrawal(a.cid, l5.withdrawal_bytes(w.owner.identity, SITE_ID, key[3], due))
    assert len(publish(w)[0]["wsigs"]) == 2
    # an entry with nothing announced shows nothing to object to, whatever the statement names
    w = world5(1)
    site = new_site(w, associate=False)
    publish(w)
    assert why(lambda: w.wits[0].hear_withdrawal(w.pubs[0].cid, l5.withdrawal_bytes(site.identity, SITE_ID, bytes(32), 0))) \
        == "the registry this witness holds does not show that announcement"
    # A seal carries the owner's objection to a new witness that starts behind the head, and it
    # is judged against the head: the registry of the head is needed for that.
    a, x, key = late_registration(world5(1))
    assert key in x.withdrawn
    w = world5(1)
    a = w.pubs[0]
    publish(w)
    site = new_site(w, associate=False)
    _, them = announce(w, a)
    Env.now += 3600
    two = a.publish(w.wits[3:])
    due = a.sites[SITE_ID]["pending"]["start"]
    w.wits[3].hear_withdrawal(a.cid, l5.withdrawal_bytes(site.identity, SITE_ID, them, due))
    old = list(w.wits)
    m2 = next_manifest(w, [witness(104 + i) for i in range(4)], begin=False)
    seals = w.seals[a.cid][:2] + w.seals[a.cid][3:]
    assert why(lambda: w.wits[0].begin(a.cid, seals, [a.snapshots[0], dict(two, leaves=None)])) \
        == "the registry of the newest sealed head is needed to weigh the objections"
    assert why(lambda: w.wits[0].begin(a.cid, seals, [a.snapshots[0], dict(two, leaves=two["leaves"][:-1])])) \
        == "the leaves are not sorted, or do not make the root"
    assert a.cid not in w.wits[0].open and a.cid not in w.wits[0].last
    # while it is behind the head it keeps what the head shows, and nothing else a seal brings
    junk = [l5.withdrawal_bytes(rand(32), SITE_ID, them, due + i) for i in range(5)]
    one = head_of(a.snapshots[0])
    x = w.wits[0]
    x.begin(a.cid, [seals[0], seal_of(old[1], m2[0], a.cid, one, checked=one, withdrawals=junk), seals[2]], a.snapshots)
    assert x.last[a.cid]["seq"] == 1 and x._head(a.cid) == head_of(two)
    assert list(x.withdrawn) == [(a.cid, SITE_ID, l5.identity_hash(site.identity), them, due)]
    # A registry shows a bounded number of announcements: a centre takes no more, and a witness signs no more.
    l5.MAX_ANNOUNCED = 1
    try:
        w = world5(1)
        a = w.pubs[0]
        new_site(w, associate=False)
        other = mc.Site(l5.site_id_of(b"other.example"))
        a.register(*l5.record_of(other, b"other.example", 1), [], validator(other, b"other.example"))
        publish(w)
        announce(w, a)
        assert len(publish(w)[0]["wsigs"]) == 4                          # as many as a registry may show
        heir = mc.Site(other.site_id)
        second = lambda: a.replace_identity(*l5.record_of(heir, b"other.example", 1), validator(heir, b"other.example"))
        assert why(second) == "this centre shows as many announcements as a registry may"
        again = mc.Site(SITE_ID)
        a.replace_identity(*l5.record_of(again, NAME, 1), validator(again))    # another for the same site takes its place
        l5.MAX_ANNOUNCED = 2
        second()
        l5.MAX_ANNOUNCED = 1
        assert publish(w)[0]["wsigs"] == []
        s = a.snapshots[-1]
        assert why(lambda: w.wits[0].countersign(s["bytes"], s["sig"], s["leaves"])) == "a registry shows too many announcements"
    finally:
        l5.MAX_ANNOUNCED = 0x7FFF


def late_concession(with_rule, changed=False):
    """Every witness holds the owner's objection. The centre publishes once more with the
    announcement still shown, which nobody signs, and then gives way. With `changed` it makes
    the change in that unsigned snapshot instead, a week on. Returns how many witnesses sign
    each of the next three snapshots."""
    w = world5(1, rules=dict(passed_over=with_rule))
    a = w.pubs[0]
    key = objected(w, holders=4)
    if changed:
        Env.now = key[4] - 3600
    assert publish(w)[0]["wsigs"] == []
    if not changed:
        a.sites[SITE_ID]["pending"] = None
    return tuple(len(publish(w)[0]["wsigs"]) for _ in range(3))


@as_the_tenth_review_left_it
def test_a_snapshot_nobody_signed():
    """A witness signs nothing that shows an announcement its owner objects to. It applied that
    to every snapshot it checked on the way, the ones it does not sign too. So a centre that
    gave way one snapshot late had left a step no witness could pass, and it stood still for
    good. On a step it does not sign, a witness holds an objection against the change alone."""
    assert late_concession(with_rule=False) == (0, 0, 0)                 # FAULT: an honest centre stopped for ever
    assert late_concession(with_rule=True) == (4, 4, 4)
    assert late_concession(with_rule=True, changed=True) == (0, 0, 0)    # the change itself is still refused


def one_seal(with_rule, kind):
    """A roster of four changes. Three seal honestly, at the centre's second snapshot. The
    fourth seals: "made up", a head nobody ever saw; "built", a snapshot it made itself on top
    of the second; "fork", a second snapshot the centre signed under number 2; "fork below", the
    same when the honest three stopped at the centre's third. Returns why a
    new witness does not start, or else where it goes on from and how many of the new roster
    sign the centre's next snapshot."""
    w = world5(1, rules=dict(counted_history=with_rule))
    a = w.pubs[0]
    new_site(w, associate=False)
    publish(w)
    two = publish(w)[0]
    if kind == "fork below":
        publish(w)
    old = list(w.wits)
    new, m2 = new_roster(w)
    s = l5.parse_snapshot(two["bytes"])
    extra = []
    if kind == "made up":
        head = (9, rand(64))
    elif kind == "built":
        body = l5.snapshot_bytes(a.cid, 3, Env.now, mc.H(two["bytes"]), s["root"], s["n"], s["manifest_version"],
                                 s["manifest_hash"], s["policy_version"], s["policy_hash"])
        head, extra = (3, mc.H(body)), [dict(bytes=body, sig=rand(32), wsigs=[], leaves=two["leaves"])]
    else:
        twin = sibling(a, two)
        head, extra = head_of(twin), [twin]
    liar = seal_of(old[3], m2[0], a.cid, head, checked=head_of(a.snapshots[0]))
    seals = [liar] + [x for x in w.seals[a.cid] if x[0] != old[3].wid]
    for x in new:
        try:
            x.begin(a.cid, seals, a.snapshots + extra)
        except Reject as e:
            return str(e)
    return new[0]._head(a.cid)[0], len(publish(w)[0]["wsigs"])


def test_one_seal_stops_nobody():
    """Every sealed head had to lie on one history, so one witness that sealed a head of its own
    making stopped every new witness. A roster now goes on from the newest head the centre
    signed that a quorum of seals lies under. A seal that names anything else is not counted."""
    apart = "the sealed heads are not one history"
    assert one_seal(with_rule=False, kind="made up") == apart            # FAULT: one witness stops a centre
    assert one_seal(with_rule=True, kind="made up") == (2, 4)
    # A head the dishonest witness built on the real one. Taken as where the roster goes on
    # from, nothing the centre signs would ever descend from it.
    assert one_seal(with_rule=False, kind="built") == (3, 0)             # FAULT
    assert one_seal(with_rule=True, kind="built") == (2, 4)
    # Two snapshots the centre signed under one number are the centre's doing: nothing starts.
    assert one_seal(with_rule=False, kind="fork") == apart
    assert one_seal(with_rule=True, kind="fork") == apart
    assert one_seal(with_rule=True, kind="fork below") == apart          # under any number of the head's history
    # The head is never older than a snapshot a quorum signed. Three sign the second snapshot,
    # one of them dishonest. A new witness is shown the seals of one that signed, of the one
    # that did not, and of the dishonest one, which names the first.
    w = world5(1)
    a = w.pubs[0]
    publish(w)
    Env.now += 3600
    two = a.publish([w.wits[0], w.wits[1], w.wits[3]])
    assert len(two["wsigs"]) == 3
    old = list(w.wits)
    new, m2 = new_roster(w)
    one = head_of(a.snapshots[0])
    by = {x[0]: x for x in w.seals[a.cid]}
    shown = [by[old[1].wid], by[old[2].wid], seal_of(old[3], m2[0], a.cid, one, checked=one)]
    new[0].begin(a.cid, shown, a.snapshots)
    assert new[0]._head(a.cid) == head_of(two)
    # kept from it, the second snapshot cannot be passed over: two seals lie under the first, and three are needed
    assert why(lambda: new[1].begin(a.cid, shown, a.snapshots[:1])) == apart
    assert a.cid not in new[1].open
    # With two dishonest it can, which is the limit of three of four: the roster goes on from
    # the first snapshot, and a second history beside the one a quorum signed is then witnessed.
    both = [seal_of(old[1], m2[0], a.cid, one, checked=one), by[old[2].wid], seal_of(old[3], m2[0], a.cid, one, checked=one)]
    for x in new[1:]:
        x.begin(a.cid, both, a.snapshots[:1])
        assert x._head(a.cid) == one
    Env.now += 3600
    twin = sibling(a, two, dt=3600)
    a.countersigned(twin, new[1:])
    assert len(twin["wsigs"]) == 3


def test_what_a_centre_keeps():
    """A centre keeps every snapshot it signed, and the signatures on it. Leaves it keeps for
    seven days, and from the newest witnessed snapshot onward. That is enough for a witness
    that was away for less than the seven days to check every step, for one away for longer to
    catch up, and for a new roster to start."""
    w = world5(1)
    new_site(w, associate=False)
    a = w.pubs[0]
    publish(w)
    away = w.wits[3]
    for _ in range(4):
        Env.now += 3 * DAY
        assert len(a.publish(w.wits[:3])["wsigs"]) == 3
    kept = lambda: [x if parse(x)["time"] >= Env.now - 7 * DAY or x is witnessed() else dict(x, leaves=[]) for x in a.snapshots]
    parse = lambda x: l5.parse_snapshot(x["bytes"])
    witnessed = lambda: [x for x in a.snapshots if len(x["wsigs"]) >= 3][-1]
    assert [x["leaves"] == [] for x in kept()] == [True, True, False, False, False]
    # twelve days away: the leaves of the first step it missed are gone, and it catches up to the newest witnessed
    Env.now += 3600
    s = a.publish()
    chain = kept()
    assert why(lambda: away.countersign(s["bytes"], s["sig"], s["leaves"], chain)) == "the leaves are not sorted, or do not make the root"
    word(away, a.cid).catch_up(a.cid, witnessed(), chain)
    assert away.countersign(s["bytes"], s["sig"], s["leaves"], chain)[0] == away.wid
    # a new roster starts from what is kept
    a.countersigned(s, w.wits[:3])
    Env.now += 10 * DAY
    new, m2 = new_roster(w)
    chain = kept()
    assert [x["leaves"] == [] for x in chain] == [True, True, True, True, True, False]
    for x in new:
        x.begin(a.cid, w.seals[a.cid], chain)
    assert len(publish(w)[0]["wsigs"]) == 4


def raced_start(with_rule, first=True):
    """A replacement is announced and made in good order, signed by three of four: the fourth
    lags at the first snapshot. The roster changes. One old witness is dishonest. It seals the
    newest head, says it checked the first snapshot, and reaches two of the new witnesses
    before the centre does, with the witness signatures cut off the snapshots. Then the centre
    starts all four. Without `first`, it reaches them after the centre has. Returns where those
    two compare from, and how many sign the centre's next snapshot and the one a hundred days on."""
    w = world5(1, rules=dict(start_again=with_rule))
    new_site(w, associate=False)
    a, ws = w.pubs[0], w.wits
    s1 = publish(w)[0]
    announce(w, a)
    Env.now += 3600
    a.publish([ws[0], ws[1], ws[3]])
    Env.now = a.sites[SITE_ID]["pending"]["start"]
    s3 = a.publish([ws[0], ws[1], ws[3]])
    assert len(s3["wsigs"]) == 3
    new, m2 = new_roster(w)
    by = {x[0]: x for x in w.seals[a.cid]}
    lie = seal_of(ws[3], m2[0], a.cid, head_of(s3), checked=head_of(s1))
    cut = [a.snapshots[0]] + [dict(x, wsigs=[]) for x in a.snapshots[1:]]
    def race():
        for x in new[:2]:
            x.begin(a.cid, [by[ws[0].wid], by[ws[2].wid], lie], cut)
    if first:
        race()
        assert [x.last[a.cid]["seq"] for x in new[:2]] == [1, 1]
    for x in new:
        x.begin(a.cid, w.seals[a.cid], a.snapshots)
    if not first:
        race()
    at = [x.last[a.cid]["seq"] for x in new[:2]]
    Env.now += 3600
    first = len(a.publish(new)["wsigs"])
    Env.now += 100 * DAY
    return at, first, len(a.publish(new)["wsigs"])


def test_a_witness_started_twice():
    """A witness started a centre once, and ignored every later start. Whoever reached it first
    chose where it compared from: one dishonest witness of the old roster could start two new
    witnesses from a registry older than a lawful change, and those two then refused that
    change for good. A witness that has signed nothing for a centre under its manifest can be
    started again, from further on."""
    assert raced_start(with_rule=False) == ([1, 1], 2, 2)                # FAULT: an honest centre stopped for ever
    assert raced_start(with_rule=True) == ([3, 3], 4, 4)
    assert raced_start(with_rule=True, first=False) == ([3, 3], 4, 4)    # it moves on, and never back
    # It moves on, and never back. Once it has signed, a start changes nothing.
    w = world5(1)
    new_site(w, associate=False)
    a = w.pubs[0]
    publish(w)
    two = publish(w)[0]
    new, m2 = new_roster(w)
    x = new[0]
    x.begin(a.cid, w.seals[a.cid], a.snapshots)
    assert x.last[a.cid]["seq"] == 2 and x.last[a.cid]["vouched"]
    x.begin(a.cid, w.seals[a.cid], a.snapshots[:1] + [dict(two, wsigs=[])])
    assert x.last[a.cid]["seq"] == 2 and x._head(a.cid) == head_of(two)
    Env.now += 3600
    three = a.publish([x])
    assert len(three["wsigs"]) == 1 and a.cid in x.signed
    held = copy.deepcopy((x.last, x.floor, x.noticed, x.withdrawn))
    x.begin(a.cid, [], [])                               # not even looked at
    assert (x.last, x.floor, x.noticed, x.withdrawn) == held


@as_the_tenth_review_left_it
def test_signing_again():
    """Asked again for the snapshot it holds as its last, a witness signs it under the manifest
    it now holds: that is how a new roster's signatures reach a reader. The snapshot may be one
    it took on the old roster's word, and may be days old. It is not signed if it is older than
    where the roster before stopped, and a signature made under one manifest is not served
    under the next."""
    w = world5(1)
    new_site(w, associate=False)
    a = w.pubs[0]
    one = publish(w)[0]
    new, m2 = new_roster(w)
    for x in new:
        x.begin(a.cid, w.seals[a.cid], a.snapshots)
    Env.now += 10 * DAY
    args = lambda s: (s["bytes"], s["sig"], s["leaves"])
    assert all(x.countersign(*args(one))[0] == x.wid for x in new)       # taken on the old roster's word, ten days old
    # the snapshot it starts from is older than the head: one witness of the old roster was shown one more
    for rule, said in ((False, None), (True, "older than where the roster before stopped")):
        w = world5(1, rules=dict(from_the_floor=rule))
        new_site(w, associate=False)
        a = w.pubs[0]
        one = publish(w)[0]
        Env.now += 3600
        a.publish(w.wits[3:])
        new, m2 = new_roster(w)
        x = new[0]
        x.begin(a.cid, w.seals[a.cid], a.snapshots)
        assert x.last[a.cid]["seq"] == 1 and x._head(a.cid)[0] == 2
        assert why(lambda: x.countersign(*args(one))) == said, rule      # FAULT without: behind where the roster stopped
    # what a witness serves after a change of manifest
    for rule in (False, True):
        w = world5(1, rules=dict(from_the_floor=rule))
        a = w.pubs[0]
        publish(w)
        x = w.wits[0]
        assert len(x.latest(a.cid)["wsigs"]) == 1
        next_manifest(w, begin=False)
        assert len(x.latest(a.cid)["wsigs"]) == (0 if rule else 1), rule # FAULT without: it verifies under no manifest held
        x.begin(a.cid, w.seals[a.cid], a.snapshots)
        x.countersign(*args(a.snapshots[-1]))
        assert x.latest(a.cid)["wsigs"] == [x._signed(a.snapshots[-1]["bytes"])]


def overtaken(with_rule, operator=False, named=True, held=None):
    """A centre issues a site a component one second before its breach ends, and the thief keeps
    the secret. The reply is held up. An hour on the site asks again, and gets no answer. Then
    the first reply arrives, the site builds its activation request, and the thief answers it.
    With `operator`, an operator's device asked in the centre channel, lost the response, and
    sent its request again two hours on: the centre answers a request sent again with the
    response it gave the first time. Returns why the site will not use the component, or else
    the level of the pairing the thief then gets with the key.
    named=False: the site does not say which request the reply answers. held: the rule that a
    reply answers a request the site holds (with_rule, unless given)."""
    w = world5(1)
    mc.RULES.update(asked_request=with_rule, held_request=with_rule if held is None else held)
    site = new_site(w, associate=False)
    publish(w)
    c = w.centres[0]
    hour = (Env.now // 3600 + 3) * 3600
    Env.now = hour + 3289
    try:
        if operator:
            op = user(c, 3)
            assert exchange(op, c, 9, l5.grant_bytes(site.identity, SITE_ID, c.cid, op.assoc[c.cid]["acct"], Env.now, Env.now + DAY))[0] == 0
            fetch = op.request(c.cid, 4, SITE_ID)
            c.handle_exchange(fetch)                     # the response is lost
            thief, end = copy.deepcopy(c), Env.now + 1
            Env.now = hour + 2 * 3600 + 10
            assert op.request(c.cid, 4, SITE_ID) == fetch
            status, payload = op.response(c.cid, c.handle_exchange(fetch))
            assert status == 0
            req = site.component_begin(c.cid, payload[:16], payload[16:], path=2, hop=1, asked=op.asked[c.cid])
        else:
            first = site.component_request(c.cid)
            reply = c.handle_site_component_request(first, kex=1)
            thief, end = copy.deepcopy(c), Env.now + 1
            Env.now = hour + 3600 + 5
            site.component_request(c.cid)
            Env.now = hour + 2 * 3600 + 10
            req = site.component_begin(c.cid, reply[:16], reply[16:], path=1, hop=3, kex=1, request=first if named else None)
    except Reject as e:
        return str(e)
    resp = thief_answers(thief, req)
    Env.now += 10
    table = w.gov.issue_policy(intervals=[(c.cid, hour - 7200, end)])
    l5.apply_policy(site, site.l5.accept_policy(*table))
    site.component_finish(c.cid, resp)
    Env.now = max(Env.now, struct.unpack(">I", resp[82:86])[0] * 3600 + 60)
    ar = scored(site, forged(thief, site, version=2)[1])
    return None if ar is None else mc.record_level(ar, site.trusted_bits, site.compromised, site.operators)


def test_the_time_of_a_request():
    """A component was asked for when its request was first built. A site kept one time for a
    centre, and a second request moved it: the reply to the first, an hour old, then passed for
    new. And nothing said which time an operator's device names when it sends a request again
    and is answered with the response to the first."""
    late = "the component was asked for too long ago"
    assert overtaken(with_rule=False) == 3                               # FAULT: a key kept from a breach
    assert overtaken(with_rule=True) == late
    assert overtaken(with_rule=False, operator=True) == 3                # FAULT
    assert overtaken(with_rule=True, operator=True) == late
    mc.RULES.update(asked_request=True, held_request=True)
    # a reply is the answer to a request this site made
    w = world5(1)
    site = new_site(w, associate=False)
    c = w.centres[0]
    reply = c.handle_site_component_request(site.component_request(c.cid), kex=1)
    assert why(lambda: site.component_begin(c.cid, reply[:16], reply[16:], path=1, hop=3, kex=1, request=rand(108))) \
        == "no request of this site's asked for that component"


def test_one_request_one_reply():
    """A reply answers the request on whose connection it came, and a site takes one only for a
    request it holds. It drops the request when the reply comes. It asks a centre for no
    component while it holds one from that centre, or waits on a change there."""
    nobody = "no request of this site's asked for that component"
    holds = "this site holds a component from that centre, or waits on a change there"
    # two requests held, and a reply that names neither: it was dated by the newer
    assert overtaken(with_rule=True, named=False, held=False) == 3       # FAULT: a key kept from a breach
    assert overtaken(with_rule=True, named=False, held=True) == nobody
    mc.RULES.update(asked_request=True, held_request=True)
    w = world5(1)
    site = new_site(w, associate=False)
    c = w.centres[0]
    Env.now = (Env.now // 3600 + 1) * 3600 + 10
    # no request, and a component arrives
    assert why(lambda: site.component_begin(c.cid, rand(16), rand(32), path=1, hop=3, kex=1)) == nobody
    first = site.component_request(c.cid)
    reply = c.handle_site_component_request(first, kex=1)
    req = site.component_begin(c.cid, reply[:16], reply[16:], path=1, hop=3, kex=1, request=first)
    assert site.asked[c.cid] == {}                                       # dropped when its reply came
    assert why(lambda: site.component_request(c.cid)) == holds           # one in hand
    mc.RULES["held_request"] = False
    kept = copy.deepcopy(site)
    assert kept.component_request(c.cid) and why(lambda: c.handle_site_component_request(kept.component_request(c.cid))) is not None
    mc.RULES["held_request"] = True                                      # (as it stood: the site asked, and the centre refused)
    site.component_finish(c.cid, c.handle_site_activate(req))
    # the same reply again answers nothing
    assert why(lambda: site.component_begin(c.cid, reply[:16], reply[16:], path=1, hop=3, kex=1, request=first)) == nobody
    # a second component: the change is two epochs on, and until then the site asks for none
    tls_component(c, site)
    st = site.centres[c.cid]
    assert site.asked[c.cid] == {}                                       # the one request it held, dropped as any is
    assert st["change"] is not None and why(lambda: site.component_request(c.cid)) == holds
    Env.now = st["change"]["E_eff"] * 3600 - 1
    assert why(lambda: site.component_request(c.cid)) == holds
    Env.now += 1
    assert site.component_request(c.cid) and st["change"] is None        # by its own clock the change has come
    # A reply that comes while the site holds a component, or waits on a change, is refused,
    # and its request is dropped as any is: no second reply answers it.
    w = world5(1)
    site = new_site(w, associate=False)
    c = w.centres[0]
    Env.now = (Env.now // 3600 + 1) * 3600 + 10
    tls_component(c, site)
    one, two, three = (site.component_request(c.cid) for _ in range(3))
    reply = c.handle_site_component_request(one, kex=1)
    req = site.component_begin(c.cid, reply[:16], reply[16:], path=1, hop=3, kex=1, request=one)
    held = site.centres[c.cid]["act"]
    assert why(lambda: site.component_begin(c.cid, rand(16), rand(32), path=1, hop=3, kex=1, request=two)) == holds
    assert set(site.asked[c.cid]) == {mc.H(three)} and site.centres[c.cid]["act"] is held and len(held["tries"]) == 1
    assert site.component_begin(c.cid, reply[:16], reply[16:], path=1, hop=3, kex=1) == req     # the one in hand, sent again
    site.component_finish(c.cid, c.handle_site_activate(req))
    st = site.centres[c.cid]
    assert st["change"] is not None and st["act"] is None
    assert why(lambda: site.component_begin(c.cid, rand(16), rand(32), path=1, hop=3, kex=1, request=three)) == holds
    assert site.asked[c.cid] == {} and st["act"] is None
    # a component that comes too late is refused, and its request is gone with it
    w = world5(1)
    site = new_site(w, associate=False)
    c = w.centres[0]
    Env.now = (Env.now // 3600 + 1) * 3600 + 10
    first = site.component_request(c.cid)
    reply = c.handle_site_component_request(first, kex=1)
    Env.now += 2 * 3600
    assert why(lambda: site.component_begin(c.cid, reply[:16], reply[16:], path=1, hop=3, kex=1, request=first)) \
        == "the component was asked for too long ago"
    assert site.asked[c.cid] == {} and site.centres[c.cid]["act"] is None


def asked_again(with_rule, by="anybody"):
    """A replacement is announced. Each day for six days the request is sent again: by anybody,
    with the record as it was announced, or by whoever holds the announced key, with a newer
    record. Returns how many days after the first date the announcement then falls due."""
    w = world5(1, rules=dict(same_request=with_rule))
    new_site(w, associate=False)
    a = w.pubs[0]
    them = mc.Site(SITE_ID)
    record = l5.record_of(them, NAME, 1)
    a.replace_identity(*record, validator(them))
    publish(w)
    due = a.sites[SITE_ID]["pending"]["start"]
    for day in range(6):
        Env.now += DAY
        a.replace_identity(*(record if by == "anybody" else l5.record_of(them, NAME, 2 + day)), validator(them))
        a.publish(w.wits)
    return (a.sites[SITE_ID]["pending"]["start"] - due) // DAY


def test_a_request_made_again():
    """A request for the key already announced changes nothing: not the date, and not the record
    announced. The announced record is public, at the name's own address."""
    assert asked_again(with_rule=False) == 6                             # FAULT: held off a day at a time, by anybody
    assert asked_again(with_rule=True) == 0
    assert asked_again(with_rule=True, by="the new key") == 0
    # a request for another key still takes its place, with a date of its own
    w = world5(1)
    new_site(w, associate=False)
    a = w.pubs[0]
    _, first = announce(w, a)
    publish(w)
    due = a.sites[SITE_ID]["pending"]["start"]
    Env.now += DAY
    _, second = announce(w, a)
    snap, = publish(w)
    assert shows(snap)[1:] == (second, due + DAY + 3600) and len(snap["wsigs"]) == 4


def broken_table(with_rule, kex_trusted=0b10, flags=None):
    """A device and a site pair in hybrid mode at level 1. Then a policy table comes. Returns
    the key exchanges the site then trusts, the level of the pairing, and whether a new device
    can still pair in hybrid mode, and in symmetric-only mode."""
    w = world5()
    mc.RULES["declared_break"] = with_rule
    site = new_site(w)
    publish(w)
    dev = new_device(w)
    pin(w, dev)
    pid = pair5(w, dev, site)
    Env.now += 100
    table = w.gov.issue_policy(kex_trusted=kex_trusted, flags=l5.BREAK if flags is None else flags)
    l5.apply_policy(site, site.l5.accept_policy(*table))
    for p in w.pubs:
        p.learn(policy=table)
    level = mc.record_level(site.pairings[pid]["ars"][0], site.trusted_bits, site.compromised, site.operators)
    out = []
    for hybrid in (1, 0):
        late = new_device(w)
        pin(w, late)
        late.l5.learn_policy(*table)
        late.broken, late.trusted_bits = False, 0b10     # a device that goes on as before: what the site says is asked here
        out.append(why(lambda: pair5(w, late, site, hybrid=hybrid)))
    return site.trusted_bits, level, out[0], out[1]


def test_a_declared_break():
    """While a policy table declares a break no key exchange is trusted, whatever the table says
    it trusts: a site takes no new pairing in hybrid mode, and a device builds none. A table
    that stops trusting one exchange and keeps another declares no break. Bit 15 is never
    trusted."""
    # a table that declares a break and still names an exchange as trusted
    assert broken_table(with_rule=False) == (0b10, 1, None, None)            # FAULT: a new pairing on a broken exchange
    assert broken_table(with_rule=True) == (0, 0, "break", "assurance")
    # with no break declared, the table's word is the rule
    assert broken_table(with_rule=True, flags=0) == (0b10, 1, None, None)
    assert broken_table(with_rule=True, kex_trusted=0, flags=0)[:3] == (0, 0, "assurance")
    # bit 15
    assert broken_table(with_rule=False, kex_trusted=0x8002, flags=0)[0] == 0x8002    # FAULT
    assert broken_table(with_rule=True, kex_trusted=0x8002, flags=0)[0] == 0b10
    mc.RULES["declared_break"] = True
    # a device that holds the table builds no request in hybrid mode, and still refreshes
    w = world5()
    site = new_site(w)
    publish(w)
    dev = new_device(w)
    pin(w, dev)
    Env.now += 100
    table = w.gov.issue_policy(kex_trusted=0b10, flags=l5.BREAK)
    dev.l5.learn_policy(*table)
    assert dev.broken and dev.trusted_bits == 0
    assert why(lambda: pair5(w, dev, site)) == "a break is declared: no new pairing in hybrid mode"
    assert SITE_ID not in dev.fc                                         # nothing was stored


def unused_centre(with_rule, how):
    """A site with a key at two centres. One of them is then suspended in the manifest, or signs
    two snapshots under one number. Returns what the site says of a first contact on tickets of
    both, and of the other alone, from a device that still holds the old manifest."""
    w = world5()
    mc.RULES["standing_centre"] = with_rule
    site = new_site(w, min_centres=1)
    snaps = publish(w)
    dev = new_device(w)
    pin(w, dev)
    a, b = w.pubs
    if how == "suspended":
        cs = [(a.cid, a.operator, l5.ACTIVE, a.key), (b.cid, b.operator, l5.SUSPENDED, b.key)]
        Env.now += 10
        m = w.gov.issue_manifest(roster(w.wits), cs, w.quorum)
        site.l5.accept_manifest(*m)
        l5.apply_manifest(site, site.l5.manifest, site.l5.stopped)
    else:
        site.l5.accept_snapshot(b.latest())
        assert why(lambda: site.l5.accept_snapshot(envelope(sibling(b, snaps[1])))) == "this centre signed two snapshots under one number"
        l5.apply_manifest(site, site.l5.manifest, site.l5.stopped)
    both = why(lambda: pair5(w, dev, site, hybrid=0))
    other = new_device(w)
    pin(w, other)
    return both, why(lambda: pair5(w, other, site, centres=w.centres[:1], hybrid=0))


def test_a_centre_not_in_use():
    """A site takes no ticket of a centre that the manifest it holds does not name as active, or
    that it has stopped using. A device builds no request with one."""
    assert unused_centre(False, "suspended")[0] is None                  # FAULT: a pairing that rests on a suspended centre
    assert unused_centre(True, "suspended")[0] == "centre"
    assert unused_centre(False, "two histories")[0] is None              # FAULT: and on one caught with two histories
    assert unused_centre(True, "two histories")[0] == "centre"
    mc.RULES["standing_centre"] = True
    # the device: its own reader stops using a centre, and it builds nothing with that centre's ticket
    w = world5()
    site = new_site(w)
    snaps = publish(w)
    dev = new_device(w)
    pin(w, dev)
    b = w.pubs[1]
    assert dev.unused == set()
    dev.l5.accept_snapshot(b.latest())
    assert why(lambda: dev.l5.accept_snapshot(envelope(sibling(b, snaps[1])))) == "this centre signed two snapshots under one number"
    assert dev.unused == {b.cid}
    assert why(lambda: pair5(w, dev, site)) == "a ticket of a centre that is not in use"
    cs = [(p.cid, p.operator, l5.SUSPENDED if p is w.pubs[0] else l5.ACTIVE, p.key) for p in w.pubs]
    Env.now += 10
    dev.l5.accept_manifest(*w.gov.issue_manifest(roster(w.wits), cs, w.quorum))
    assert dev.unused == {p.cid for p in w.pubs}                         # one suspended, one stopped: a new manifest forgets neither


# ---------------------------------------------------------------- the eleventh review
def args(s):
    return s["bytes"], s["sig"], s["leaves"]


def shows(snap, site_id=SITE_ID):
    """What a snapshot shows for a site: its identity hash, and the key and date announced."""
    e = l5.parse_entry({k: v for r, k, v in snap["leaves"] if r == SITES}[site_id])
    return e["identity_hash"], e["pending"], e["pending_from"]


def lost_at_handover(with_rule, sealer):
    """Two honest witnesses of four hold the owner's objection, and refuse the change the centre
    makes at its date. One witness seals the changed snapshot as where it stopped: the
    dishonest one, or an honest one that never heard the objection and signed alone. Then the
    roster changes. Returns how many of the new roster sign the next snapshot, and whether a
    reader then takes the new key as witnessed."""
    w = world5(1, rules=dict(bare_seal=with_rule))
    a = w.pubs[0]
    cid, _, _, them, due = objected(w, holders=2)
    w0, w1, w2, w3 = w.wits
    since = w0.noticed[(cid, SITE_ID)][1]
    Env.now = due
    change = a.publish()
    assert [why(lambda x=x: x.countersign(*args(change), a.snapshots)) for x in (w0, w1)] \
        == ["the owner withdrew this announcement"] * 2
    if sealer == "honest":
        change["wsigs"] = [w2.countersign(*args(change), a.snapshots)]
    new, m2 = new_roster(w)
    seals = list(w.seals[cid])
    if sealer == "dishonest":
        lie = seal_of(w3, m2[0], cid, head_of(change), checked=head_of(a.snapshots[-2]),
                      notices=[] if with_rule else [(SITE_ID, them, due, since)])
        seals = [lie] + [x for x in seals if x[0] != w3.wid]
    for x in new:
        x.begin(cid, seals, a.snapshots)
    Env.now += 3600
    nxt = a.publish(new)
    took = why(lambda: reader_of(w).accept_snapshot(envelope(nxt))) is None
    return len(nxt["wsigs"]), took and shows(nxt)[0] == them


def stale_restart(with_rule):
    """A replacement is announced and all four sign. The roster changes, and the new witnesses
    are started from that registry. One old witness has not heard of the manifest and goes on
    signing. The centre withdraws the announcement, makes it again with the same key and date
    in a snapshot it shows nobody, and shows that to the lagging witness a minute before the
    date. That witness then seals, and the new witnesses, which have signed nothing, are
    started again. Returns how many of them sign the change at its date."""
    w = world5(1, rules=dict(bare_seal=with_rule))
    new_site(w, associate=False)
    a = w.pubs[0]
    cid = a.cid
    late, w1, away, liar = w.wits
    publish(w)
    _, them = announce(w, a)
    due = a.sites[SITE_ID]["pending"]["start"] = Env.now + 3600 + WAIT + 2 * 3600
    assert len(publish(w)[0]["wsigs"]) == 4
    held = copy.deepcopy(a.sites[SITE_ID]["pending"])
    m1, pol1 = w.manifest, w.policy
    new, m2 = new_roster(w, hear=[w1, away, liar])
    a.learn(m1, pol1)                                    # the centre goes on naming the first manifest, as it may
    first = list(w.seals[cid])
    for x in new:
        x.begin(cid, first, a.snapshots)
    assert all(x.last[cid]["seq"] == 2 for x in new)
    a.sites[SITE_ID]["pending"] = None
    Env.now += 3600
    assert len(a.publish([late])["wsigs"]) == 1          # withdrawn
    Env.now = due - WAIT
    a.sites[SITE_ID]["pending"] = copy.deepcopy(held)
    a.publish()                                          # announced again: the same key, the same date
    Env.now = due - 60
    five = a.publish([late])
    assert shows(five)[1:] == (them, due)
    five["wsigs"].append(liar._signed(five["bytes"]))
    Env.now += 10
    lie = seal_of(liar, m2[0], cid, head_of(five), checked=head_of(five))
    second = [late.take_manifest(*m2)[cid], lie] + [x for x in first if x[0] == w1.wid]
    for x in new:
        x.begin(cid, second, a.snapshots)
    Env.now = due
    a.learn(m2, w.policy)
    a.sites[SITE_ID]["pending"] = copy.deepcopy(held)    # this centre keeps the date
    change = a.publish(new)
    assert shows(change)[0] == them
    return len(change["wsigs"])


def unserved_step(with_rule):
    """All four witnesses hold the owner's objection. The centre makes three snapshots and shows
    the witnesses the third, with the two before it as steps they missed: in the first the
    announcement is gone, in the second it is back with the same key and date. Returns how
    many sign the third, how many still hold the objection, and how many sign the change."""
    w = world5(1, rules=dict(signed_registry=with_rule))
    a = w.pubs[0]
    site = new_site(w, associate=False)
    publish(w)
    _, them = announce(w, a)
    due = a.sites[SITE_ID]["pending"]["start"] = Env.now + 3600 + 30 * DAY
    assert len(publish(w)[0]["wsigs"]) == 4
    for x in w.wits:
        x.hear_withdrawal(a.cid, l5.withdrawal_bytes(site.identity, SITE_ID, them, due))
    key = (a.cid, SITE_ID, l5.identity_hash(site.identity), them, due)
    held = copy.deepcopy(a.sites[SITE_ID]["pending"])
    assert publish(w)[0]["wsigs"] == []                  # still shown: nobody signs
    a.sites[SITE_ID]["pending"] = None
    Env.now += 3600
    a.publish()
    a.sites[SITE_ID]["pending"] = held
    Env.now += 3600
    a.publish()
    Env.now += 3600
    third = len(a.publish(w.wits)["wsigs"])
    holding = sum(key in x.withdrawn for x in w.wits)
    Env.now = due
    return third, holding, len(a.publish(w.wits)["wsigs"])


def test_an_objection_is_to_the_registry_signed():
    """A witness weighs an objection against the registry it is asked to sign: it signs none
    that shows the announcement, and none that shows the announced key in place. Signing a
    registry that shows neither spends the objection. A snapshot it passes over does neither.

    Why. Spent by a snapshot it missed, an objection could be cleared by a centre alone: the
    announcement is dropped in one snapshot, made again in the next, and no witness is shown
    either. Every registry any witness served showed the announcement throughout."""
    assert unserved_step(with_rule=False) == (4, 0, 4)                   # FAULT: cleared where nobody looked
    assert unserved_step(with_rule=True) == (0, 4, 0)
    # the centre gives way one snapshot late, and nothing is left that a witness cannot pass
    w = world5(1)
    a = w.pubs[0]
    cid, _, mine, them, due = key = objected(w, holders=4)
    assert publish(w)[0]["wsigs"] == []
    a.sites[SITE_ID]["pending"] = None
    assert len(publish(w)[0]["wsigs"]) == 4 and not any(key in x.withdrawn for x in w.wits)
    # the change is made over the objection: no registry that follows is signed
    w = world5(1)
    a = w.pubs[0]
    cid, _, mine, them, due = objected(w, holders=2)
    Env.now = due
    assert len(a.publish(w.wits)["wsigs"]) == 2
    assert len(publish(w)[0]["wsigs"]) == 2 and shows(a.snapshots[-1])[0] == them
    assert why(lambda: w.wits[0].countersign(*args(a.snapshots[-1]), a.snapshots)) == "the owner withdrew this announcement"
    # a first signature under a new manifest is a signature: the objection is asked of it too
    w = world5(1)
    a = w.pubs[0]
    cid, _, mine, them, due = objected(w, holders=0)
    new = [witness(104 + i) for i in range(4)]
    next_manifest(w, new, resign=False)
    wd = l5.withdrawal_bytes(w.owner.identity, SITE_ID, them, due)
    new[0].hear_withdrawal(cid, wd)
    snap = a.snapshots[-1]
    said = [why(lambda x=x: x.countersign(*args(snap))) for x in new]
    assert said == ["the owner withdrew this announcement", None, None, None]
    assert new[0].noticed == {} and len(new[0].withdrawn) == 1           # refused: it has counted nothing, and holds the objection
    l5.RULES5["signed_registry"] = False                 # as it stood: the snapshot held was signed whatever was heard
    new[1].last[cid].pop("wsig")
    new[1].hear_withdrawal(cid, wd)
    assert why(lambda: new[1].countersign(*args(snap))) is None
    l5.RULES5["signed_registry"] = True


def left_behind(with_rule, how):
    """A witness of both rosters that was away. "pruned": for longer than the centre keeps
    leaves. "changed": while a replacement was announced and, a week on, made, witnessed by
    the other three. The fourth witness of the new roster signs nothing. Returns how many sign
    each of the two snapshots after the hand-over. Three honest witnesses are a quorum."""
    w = world5(1, rules=dict(bare_seal=with_rule))
    new_site(w, associate=False)
    a = w.pubs[0]
    publish(w)
    w0, w1, away, w3 = w.wits
    if how == "pruned":
        for _ in range(4):
            Env.now += 3 * DAY
            assert len(a.publish([w0, w1, w3])["wsigs"]) == 3
        for x in a.snapshots[:-1]:
            x["leaves"] = []                             # what a centre need not keep (10.5)
    else:
        announce(w, a)
        Env.now += 3600
        a.publish([w0, w1, w3])
        Env.now = a.sites[SITE_ID]["pending"]["start"]
        assert len(a.publish([w0, w1, w3])["wsigs"]) == 3
    bad = witness(104)
    next_manifest(w, [w0, w1, away, bad], hear=[w0, w1, away, w3, bad], begin=False, resign=False)
    for x in (w0, w1, away):
        x.begin(a.cid, w.seals[a.cid], a.snapshots)
    out = []
    for _ in range(2):
        Env.now += 3600
        out.append(len(a.publish([w0, w1, away])["wsigs"]))
    return out


def raced(then, cut=True):
    """Two new witnesses are reached first by a dishonest witness of the old roster, with the
    witness signatures cut off the snapshots, and start from a registry older than a lawful
    change. then: "the centre" reaches them next with all the seals, or "a manifest" for the
    same roster is issued before it does. Returns how many sign the centre's next snapshot.
    cut=False: the dishonest witness leaves the signatures on, and returns where the two start."""
    w = world5(1)
    new_site(w, associate=False)
    a, ws = w.pubs[0], w.wits
    cid = a.cid
    s1 = publish(w)[0]
    announce(w, a)
    Env.now += 3600
    a.publish([ws[0], ws[1], ws[3]])
    Env.now = a.sites[SITE_ID]["pending"]["start"]
    s3 = a.publish([ws[0], ws[1], ws[3]])
    assert len(s3["wsigs"]) == 3
    m1 = w.manifest
    new, m2 = new_roster(w)
    by = {x[0]: x for x in w.seals[cid]}
    lie = seal_of(ws[3], m2[0], cid, head_of(s3), checked=head_of(s1))
    shown = [a.snapshots[0]] + [dict(x, wsigs=[]) for x in a.snapshots[1:]] if cut else a.snapshots
    for x in new[:2]:
        x.begin(cid, [by[ws[0].wid], by[ws[2].wid], lie], shown)
    if not cut:
        return [x.last[cid]["seq"] for x in new[:2]]
    for x in new[2:]:
        x.begin(cid, w.seals[cid], a.snapshots)
    assert [x.last[cid]["seq"] for x in new] == [1, 1, 3, 3]
    Env.now += 3600
    assert len(a.publish(new)["wsigs"]) == 2
    if then == "a manifest":
        next_manifest(w, new, begin=False, resign=False)
    for x in new:
        x.begin(cid, w.seals[cid], a.snapshots)
    Env.now += 3600
    return len(a.publish(new)["wsigs"])


def restarted(with_rule):
    """One owner asks for a new replacement each hour. After the hand-over a dishonest witness of
    the old roster starts a new witness six times, each time one snapshot further on, and the
    owner objects each time. Returns how many objections the witness then holds, and where it
    compares from."""
    w = world5(1, rules=dict(bare_seal=with_rule))
    site = new_site(w, associate=False)
    a = w.pubs[0]
    cid = a.cid
    cur0, cur1, lag, liar = w.wits
    publish(w)
    shown = {}
    for i in range(7):
        _, them = announce(w, a)
        Env.now += 3600
        s = a.publish(w.wits if i == 0 else [cur0, cur1, liar])
        shown[l5.parse_snapshot(s["bytes"])["seq"]] = (them, a.sites[SITE_ID]["pending"]["start"])
    new, m2 = new_roster(w)
    by = {x[0]: x for x in w.seals[cid]}
    head, x = head_of(a.snapshots[-1]), new[0]
    cut = [dict(s, wsigs=[]) for s in a.snapshots]
    for seq in range(2, 8):
        lie = seal_of(liar, m2[0], cid, head, checked=head_of(a.snapshots[seq - 1]))
        x.begin(cid, [by[(cur1 if with_rule else lag).wid], lie, by[cur0.wid]], cut)
        at = x.last[cid]["seq"]
        assert at == seq
        why(lambda: x.hear_withdrawal(cid, l5.withdrawal_bytes(site.identity, SITE_ID, *shown[at])))
    return len(x.withdrawn), x.last[cid]["seq"]


def test_a_roster_hands_over_where_it_stopped():
    """A change of roster carries one thing from the old witnesses to the new: where each of them
    stopped. A new witness compares from the newest snapshot that a quorum of the roster
    before stands behind. No earlier roster is asked. It counts every waiting period from the
    first snapshot it signs, and hears objections for itself.

    Why. What the old roster had heard and counted was carried in its seals, and weighed by the
    new one against a registry. Whichever registry was chosen, some schedule fell outside it."""
    # an objection that two honest witnesses hold, and a head that already makes the change
    assert lost_at_handover(False, "dishonest") == (4, True)             # FAULT: witnessed over the objection
    assert lost_at_handover(False, "honest") == (4, True)                # FAULT: and with every witness honest
    assert lost_at_handover(True, "dishonest") == (0, False)
    assert lost_at_handover(True, "honest") == (0, False)
    # a count kept from a first start, across a withdrawal the witness never saw
    assert stale_restart(with_rule=False) == 4                           # FAULT: a week's notice, shown for a minute
    assert stale_restart(with_rule=True) == 0
    # a witness of both rosters that fell behind
    assert left_behind(False, "pruned") == [2, 2]                        # FAULT: three honest witnesses, two signatures
    assert left_behind(True, "pruned") == [3, 3]
    assert left_behind(False, "changed") == [2, 2]                       # FAULT
    assert left_behind(True, "changed") == [3, 3]
    # a start that a dishonest old witness won the race for is put right by the centre's own
    assert raced(then="the centre") == 4
    assert raced(then=None, cut=False) == [3, 3]                         # a quorum's signatures say more than three seals
    # LIMIT. If the next manifest comes first, the roster before is these same witnesses, and
    # fewer than a quorum of them stand past the change. No earlier roster is asked. So the
    # next manifest waits until this one's witnesses have signed for every centre (10.6).
    assert raced(then="a manifest") == 2
    # objections, start after start
    assert restarted(with_rule=False) == (6, 7)                          # FAULT: one more with every start
    assert restarted(with_rule=True) == (1, 7)


def test_what_a_seal_says():
    """A seal names where its witness stopped and the last snapshot it checked. One that says
    more is set aside: it is not counted, and it stops nobody."""
    w = world5(1)
    a = w.pubs[0]
    cid, _, mine, them, due = objected(w, holders=2)
    new, m2 = new_roster(w)
    for seal in w.seals[cid]:
        more = l5.parse_seal_more(seal[4])
        assert more["notices"] == [] and more["withdrawals"] == [] and more["checked"] == head_of(a.snapshots[-1])
    wd = l5.withdrawal_bytes(w.owner.identity, SITE_ID, them, due)
    head = head_of(a.snapshots[-1])
    loud = [seal_of(x, m2[0], cid, head, checked=head, withdrawals=[wd]) for x in w.old[:2]]
    noted = seal_of(w.old[2], m2[0], cid, head, checked=head, notices=[(SITE_ID, them, due, 0)])
    plain = [x for x in w.seals[cid] if x[0] in (w.old[2].wid, w.old[3].wid)]
    assert why(lambda: new[0].begin(cid, loud + plain, a.snapshots)) == "too few of the roster before have sealed this centre"
    assert why(lambda: new[0].begin(cid, loud[:1] + [noted] + plain[1:], a.snapshots)) \
        == "too few of the roster before have sealed this centre"
    # the snapshot to compare from comes with the seals, or nothing starts
    assert why(lambda: new[0].begin(cid, w.seals[cid], [])) == "a snapshot the roster before stands behind is needed to start"
    assert cid not in new[0].open and cid not in new[0].last
    # A seal that says more, given after one from the same witness that does not, was not
    # given: the first counts whole, with what it names as checked. (The snapshots are shown
    # without the old roster's signatures, so that only the seals say what it checked.)
    bare = [dict(x, wsigs=[]) for x in a.snapshots]
    three = [x for x in w.seals[cid] if x[0] != w.old[0].wid]
    later = copy.deepcopy(new[1])
    later.begin(cid, three + [noted], bare)
    assert later.last[cid]["seq"] == head[0]
    # Two seals of one witness that differ: neither counts. The same seal twice is one seal.
    other = seal_of(w.old[2], m2[0], cid, head, checked=(0, l5.Z64))  # the same head, and nothing checked
    for seals in (three + [other], [other] + three):
        assert why(lambda: copy.deepcopy(new[1]).begin(cid, seals, a.snapshots)) == "too few of the roster before have sealed this centre"
    copy.deepcopy(new[1]).begin(cid, three + three, a.snapshots)
    new[0].begin(cid, loud + w.seals[cid], a.snapshots)                  # four that say no more: the two are not missed
    assert new[0].withdrawn == {} and new[0].noticed == {} and new[0].last[cid]["seq"] == head[0]
    # what it took on the old roster's word it does not serve: it has signed nothing
    assert why(lambda: new[0].latest(cid)) == "this witness has signed nothing for that centre under the manifest it holds"
    new[0].countersign(*args(a.snapshots[-1]))
    assert new[0].latest(cid)["wsigs"][0][0] == new[0].wid
    assert new[0].noticed[(cid, SITE_ID)] == (them, Env.now, due)        # and it counts from that signature


def called_then_handed_over(with_rule, objector=False):
    """An honest centre and four honest witnesses. Three sign the last snapshot before the
    change: with the rule that is the last call, an hour past the date. The centre makes the
    change. Before any witness is shown it, the roster changes: to four new witnesses, or, with
    `objector`, to two of the old ones, the fourth, and a new one. Returns how many of the new
    roster sign the change.
    objector: the fourth witness holds the owner's objection, made in time, and is not shown the call."""
    w = world5(1, heedless=not with_rule, rules=dict(last_call=with_rule))
    a = w.pubs[0]
    cid, _, mine, them, due = objected(w, holders=0)
    w0, w1, w2, w3 = w.wits
    Env.now = due + 3600 if with_rule else due - 3600
    if objector:
        w3.hear_withdrawal(cid, l5.withdrawal_bytes(w.owner.identity, SITE_ID, them, due))
    call = a.publish([w0, w1, w2])
    assert len(call["wsigs"]) == 3 and shows(call)[:2] == (mine, them)
    Env.now += 3600
    change = a.publish()                                 # made, and shown to nobody yet
    assert shows(change)[0] == them
    after = [w0, w1, w3, witness(104)] if objector else [witness(104 + i) for i in range(4)]
    next_manifest(w, after, hear=w.wits + [x for x in after if x not in w.wits], resign=False)
    assert all(x.last[cid]["seq"] == head_of(call)[0] for x in after)   # the call is the newest a quorum stands behind
    Env.now += 60
    return sum(why(lambda x=x: x.countersign(*args(change), a.snapshots)) is None for x in after)


def handed_over(objects, redated=True):
    """A replacement is announced, and three days on the roster changes. Returns how many of the
    new roster sign each snapshot the centre publishes at: the old date, seven days after the
    new witnesses first signed, an hour later, and an hour after that. And whose key the last
    one shows. objects: the owner objects at two of the new witnesses, and not at the centre.
    redated: the centre announces again under the new roster, as it should."""
    w = world5(1, heedless=not redated)
    a = w.pubs[0]
    cid, _, mine, them, due = objected(w, holders=0)
    Env.now += 3 * DAY
    new = [witness(104 + i) for i in range(4)]
    next_manifest(w, new)
    assert all(x.noticed[(cid, SITE_ID)][1] == Env.now for x in new)     # counted from their first signature
    assert all(x.settled == set() for x in new)                          # the old roster signed it before its date: no call
    first = Env.now
    assert a.sites[SITE_ID]["pending"]["start"] == due and a.sites[SITE_ID]["pending"]["again"]
    if not redated:
        del a.sites[SITE_ID]["pending"]["again"]
    Env.now += 3600
    a.publish(new)
    date = a.sites[SITE_ID]["pending"]["start"]
    assert date == (Env.now + WAIT if redated else due)
    if objects:
        for x in new[:2]:
            x.hear_withdrawal(cid, l5.withdrawal_bytes(w.owner.identity, SITE_ID, them, date))
    out = []
    for at in (due, max(first + WAIT, date), max(first + WAIT, date) + 3600, max(first + WAIT, date) + 7200):
        Env.now = at
        if redated:
            a.hear(new)
        out.append(len(a.publish(new)["wsigs"]))
    return out, {them: "theirs", mine: "the owner's"}[shows(a.snapshots[-1])[0]]


def test_a_new_roster_counts_for_itself():
    """Under a new roster a waiting period runs from the first snapshot each witness signs that
    shows the announcement. A centre announces again whatever was announced, with a date
    seven days on. An owner who objected to the old witnesses objects to the new ones."""
    # at the new date a last call, an hour on the change
    assert handed_over(objects=False) == ([4, 4, 4, 4], "theirs")
    # the owner objects to two new witnesses. The centre asks them before it publishes, and gives way
    assert handed_over(objects=True) == ([4, 4, 4, 4], "the owner's")
    # a centre that keeps the old date makes a change no new witness will sign for a week
    out, whose = handed_over(objects=False, redated=False)
    assert out[0] == 0 and whose == "theirs"
    assert out[1:] == [4, 4, 4]                                          # a week from their first signature, they pass it
    # ... and in that week the owner has objected, to witnesses that had heard nothing of it
    assert handed_over(objects=True, redated=False) == ([0, 2, 2, 2], "theirs")
    # A manifest that names the same witnesses is a new manifest all the same. Each witness has
    # dropped the signature it served, and counts from its next. The centre announces again.
    w = world5(1, heedless=False)
    a = w.pubs[0]
    cid, _, mine, them, due = objected(w, holders=0)
    Env.now += 3 * DAY
    a.learn(w.manifest, w.policy)                        # the manifest it holds, handed to it again, is no new one
    assert "again" not in a.sites[SITE_ID]["pending"]
    next_manifest(w, w.wits)
    assert a.sites[SITE_ID]["pending"]["again"] and all(x.noticed[(cid, SITE_ID)][1] == Env.now for x in w.wits)
    Env.now += 3600
    assert len(a.publish(w.wits)["wsigs"]) == 4
    date = a.sites[SITE_ID]["pending"]["start"]
    assert date == Env.now + WAIT and a.sites[SITE_ID]["pending"]["dates"] == [due]
    Env.now = date + 3600
    assert len(a.publish(w.wits)["wsigs"]) == 4 and shows(a.snapshots[-1])[0] == mine    # the call
    Env.now += 3600
    assert len(a.publish(w.wits)["wsigs"]) == 4 and shows(a.snapshots[-1])[0] == them


def last_call(with_rule, objects=True):
    """An honest centre, and an owner who shows its objection to two witnesses at the date:
    after the centre has asked the witnesses what they hold, and before it publishes. Returns
    how many sign each of four snapshots from the date on, and whether the last shows the
    announced key."""
    w = world5(1, heedless=False, rules=dict(last_call=with_rule))
    a = w.pubs[0]
    cid, _, mine, them, due = objected(w, holders=0)
    wd = l5.withdrawal_bytes(w.owner.identity, SITE_ID, them, due)
    Env.now = due
    out = []
    for i in range(4):
        a.hear(w.wits)
        if i == 0 and objects:
            for x in w.wits[:2]:
                x.hear_withdrawal(cid, wd)
        out.append(len(a.publish(w.wits)["wsigs"]))
        Env.now += 3600
    return out, shows(a.snapshots[-1])[0] == them


def test_a_call_outlives_its_roster():
    """A snapshot that shows an announcement past its date, signed by a quorum, is the last call.
    A witness that starts under the next roster at or after it, and still sees the
    announcement, passes the change as they would have, and takes no objection to it.

    Why. A centre makes the change on the call. The roster can change in the moment before
    any witness is shown that snapshot. The new roster has counted nothing, and a count that
    a refused snapshot started is forgotten: no witness would ever pass it."""
    assert called_then_handed_over(with_rule=False) == 0                 # FAULT: an honest centre, stopped for good
    assert called_then_handed_over(with_rule=True) == 4
    assert called_then_handed_over(with_rule=True, objector=True) == 4   # one objection, and a quorum signed past it
    # it takes a quorum's signatures: what the seals say they checked is no call
    w = world5(1, heedless=False)
    a = w.pubs[0]
    cid, _, mine, them, due = objected(w, holders=0)
    w0, w1, w2, w3 = w.wits
    Env.now = due + 3600
    call = a.publish([w0, w1])                           # two sign past the date
    assert len(call["wsigs"]) == 2
    Env.now += 3600
    a.heedless = True
    change = a.publish()                                 # a centre that does not wait for the third
    new = [witness(104 + i) for i in range(4)]
    m2 = next_manifest(w, new, hear=w.wits + new, begin=False, resign=False)
    lie = seal_of(w3, m2[0], cid, head_of(change), checked=head_of(call))
    seals = [lie] + [x for x in w.seals[cid] if x[0] in (w0.wid, w1.wid)]
    for x in new:
        x.begin(cid, seals, a.snapshots)
    assert all(x.last[cid]["seq"] == head_of(call)[0] and x.settled == set() for x in new)
    assert [why(lambda x=x: x.countersign(*args(change), a.snapshots)) for x in new] \
        == ["this witness has not seen the announcement for a waiting period"] * 4
    # ... and of the roster before: a signature under any other manifest is not counted
    w = world5(1, heedless=False)
    a = w.pubs[0]
    cid, _, mine, them, due = objected(w, holders=0)
    Env.now = due + 3600
    call = a.publish(w.wits)
    new = [witness(104 + i) for i in range(4)]
    next_manifest(w, new, resign=False)
    assert all((cid, SITE_ID, them, due) in x.settled for x in new)
    later = [witness(108 + i) for i in range(4)]
    next_manifest(w, later, resign=False)
    assert all(x.settled == set() for x in later)        # the roster between signed nothing
    # The centre counts a call under the manifest it holds, and has none. It calls again. No
    # witness of this roster can answer, and the centre announces again in its next snapshot.
    assert a.sites[SITE_ID]["pending"]["start"] == due and not a._called(a.sites[SITE_ID]["pending"])
    for x in later:
        x.begin(cid, w.seals[cid], a.snapshots)
    Env.now += 3600
    assert len(a.publish(later)["wsigs"]) == 0 and shows(a.snapshots[-1])[:2] == (mine, them)
    Env.now += 3600
    again = a.publish(later)
    assert len(again["wsigs"]) == 4 and shows(again)[:2] == (mine, them)
    assert a.sites[SITE_ID]["pending"]["start"] == Env.now + WAIT and a.sites[SITE_ID]["pending"]["dates"] == [due]
    # a centre that had not yet made the change, and keeps the date: the new roster signs the
    # call for itself, on the old one's, and then the change
    w = world5(1, heedless=False)
    a = w.pubs[0]
    cid, _, mine, them, due = objected(w, holders=0)
    Env.now = due + 3600
    a.publish(w.wits)
    new = [witness(104 + i) for i in range(4)]
    next_manifest(w, new, resign=False)
    a.sites[SITE_ID]["pending"]["start"] = due
    Env.now += 3600
    assert len(a.publish(new)["wsigs"]) == 4 and shows(a.snapshots[-1])[:2] == (mine, them)
    wd = l5.withdrawal_bytes(w.owner.identity, SITE_ID, them, due)
    assert why(lambda: new[0].hear_withdrawal(cid, wd)) == "that announcement has had its last call"
    Env.now += 3600
    assert len(a.publish(new)["wsigs"]) == 4 and shows(a.snapshots[-1])[0] == them
    # a call on another history is no call on this one
    w = world5(1, heedless=False)
    a = w.pubs[0]
    cid, _, mine, them, due = objected(w, holders=0)
    w0, w1, w2, w3 = w.wits
    Env.now = due + 3600
    real = a.publish([w0, w1, w2])
    twin = sibling(a, real)
    twin["wsigs"] = [x._signed(twin["bytes"]) for x in (w0, w1, w2)]     # three witnesses that sign both: outside what layer 5 assumes
    real["wsigs"] = real["wsigs"][:2]
    new = [witness(104 + i) for i in range(4)]
    next_manifest(w, new, begin=False, resign=False)
    for x in new:
        x.begin(cid, w.seals[cid], [twin] + a.snapshots)
    assert all(x.last[cid]["hash"] == head_of(real)[1] and x.settled == set() for x in new)


def gap_at_handover():
    """A witness of both rosters counts an announcement, and is then away. The centre withdraws
    the announcement and makes it again: the same key, the same date, a week ahead as it must
    be. Then the roster changes, and the witness is moved to where the others stand. Returns
    what it says of the change at its date."""
    w = world5(1)
    new_site(w, associate=False)
    a = w.pubs[0]
    cid = a.cid
    w0, w1, away, w3 = w.wits
    publish(w)
    _, them = announce(w, a)
    due = a.sites[SITE_ID]["pending"]["start"] = Env.now + 3600 + 3 * 3600 + WAIT
    assert len(publish(w)[0]["wsigs"]) == 4               # announced: all four count from here
    held = copy.deepcopy(a.sites[SITE_ID]["pending"])
    a.sites[SITE_ID]["pending"] = None
    Env.now += 3600
    a.publish([w0, w1, w3])                              # withdrawn
    a.sites[SITE_ID]["pending"] = copy.deepcopy(held)
    Env.now = due - WAIT
    assert len(a.publish([w0, w1, w3])["wsigs"]) == 3    # made again
    bad = witness(104)
    next_manifest(w, [w0, w1, away, bad], hear=[w0, w1, away, w3, bad], resign=False)
    a.sites[SITE_ID]["pending"] = copy.deepcopy(held)    # this centre keeps the date
    assert away.last[cid]["seq"] == 4 and away.noticed == {}
    Env.now += 3600
    assert len(a.publish([w0, w1, away])["wsigs"]) == 3  # it signs, and counts from here
    Env.now = due
    change = a.publish([w0, w1])
    # The two that stayed count from their first signature under the new manifest, as it does.
    assert shows(change)[0] == them and len(change["wsigs"]) == 0
    return why(lambda: away.countersign(*args(change), a.snapshots))


def test_what_a_start_keeps():
    """A witness that is moved forward at a start has left a gap, as one that catches up has. It
    keeps no count from before the gap and no last call. It keeps an objection only while the
    registry it now holds shows the announcement."""
    assert gap_at_handover() == "this witness has not seen the announcement for a waiting period"
    # an objection one witness held, to an announcement the centre has since dropped
    w = world5(1)
    a = w.pubs[0]
    cid, _, mine, them, due = key = objected(w, holders=1)
    w0, w1, w2, w3 = w.wits
    a.sites[SITE_ID]["pending"] = None
    Env.now += 3600
    assert len(a.publish([w1, w2, w3])["wsigs"]) == 3
    bad = witness(104)
    next_manifest(w, [w0, w1, w2, bad], hear=w.wits + [bad], resign=False)
    assert w0.last[cid]["seq"] == 2 and w0.withdrawn == {}
    # ... and to one it still shows
    w = world5(1)
    a = w.pubs[0]
    cid, _, mine, them, due = key = objected(w, holders=1)
    w0, w1, w2, w3 = w.wits
    Env.now += 3600
    assert len(a.publish([w1, w2, w3])["wsigs"]) == 3
    bad = witness(104)
    next_manifest(w, [w0, w1, w2, bad], hear=w.wits + [bad], resign=False)
    assert w0.last[cid]["seq"] == 2 and key in w0.withdrawn
    # a last call it signed, for an announcement the centre then dropped: under the rule that ends what is settled
    # with the manifest, and as it stood before
    for ends in (True, False):
        w = world5(1, heedless=False, rules=dict(settled_ends=ends))
        a = w.pubs[0]
        cid, _, mine, them, due = objected(w, holders=0)
        w0, w1, w2, w3 = w.wits
        Env.now = due + 3600
        call = a.publish(w.wits)
        assert all((cid, SITE_ID, them, due) in x.settled for x in w.wits)
        a.withdraw(l5.withdrawal_bytes(w.owner.identity, SITE_ID, them, due))     # the centre may still give way
        Env.now += 3600
        assert len(a.publish([w1, w2, w3])["wsigs"]) == 3
        assert all(x.settled == set() for x in (w1, w2, w3))                 # a registry that stops showing it ends the call
        probe = copy.deepcopy(w0)
        word(probe, cid).catch_up(cid, a.snapshots[-1], a.snapshots)
        assert probe.settled == set()                                        # caught up across the gap
        new = [witness(104 + i) for i in range(3)]
        next_manifest(w, [w0] + new, hear=w.wits + new, resign=False)
        assert w0.last[cid]["seq"] == head_of(a.snapshots[-1])[0] and w0.settled == set()    # moved at a start
        assert all(x.settled == set() for x in new)                          # and the call the old roster signed is over


def test_the_last_call():
    """Past an announcement's date a centre shows it once more before it makes the change. A
    witness signs that snapshot only if it would sign the change: it has shown the
    announcement for a waiting period and holds no objection. From then it takes no objection
    to it. The centre makes the change when a quorum has signed. A witness tells the centre
    what objection it holds, and the centre takes it as the owner's withdrawal.

    Why. An owner could object to two witnesses and not to the centre, a moment before the
    date. The centre made the change, the two refused it, and nothing the centre could then
    publish was signed again: for every site it serves, until the roster changed."""
    assert last_call(with_rule=False) == ([2, 2, 2, 2], True)            # FAULT: one site's owner, and a centre stopped
    assert last_call(with_rule=True) == ([2, 4, 4, 4], False)            # the centre hears of it, and gives way
    assert last_call(with_rule=True, objects=False) == ([4, 4, 4, 4], True)
    # after the last call an objection comes too late, and the change is witnessed
    w = world5(1, heedless=False)
    a = w.pubs[0]
    cid, _, mine, them, due = objected(w, holders=0)
    wd = l5.withdrawal_bytes(w.owner.identity, SITE_ID, them, due)
    Env.now = due
    assert len(a.publish(w.wits)["wsigs"]) == 4 and shows(a.snapshots[-1])[1] == them    # dated at the date: not past it
    w.wits[3].hear_withdrawal(cid, wd)                                   # still heard
    w.wits[3].withdrawn.clear()
    Env.now += 3600
    call = a.publish(w.wits)
    assert len(call["wsigs"]) == 4 and shows(call)[:2] == (mine, them)   # the last call
    for x in w.wits:
        assert why(lambda: x.hear_withdrawal(cid, wd)) == "that announcement has had its last call"
    Env.now += 3600
    assert len(a.publish(w.wits)["wsigs"]) == 4 and shows(a.snapshots[-1])[0] == them
    # a witness that has not shown the announcement for a week signs nothing past its date
    w = world5(1, heedless=False)
    a = w.pubs[0]
    site = new_site(w, associate=False)
    _, them = announce(w, a)
    Env.now += 3600
    a.publish(w.wits[:3])
    due = a.sites[SITE_ID]["pending"]["start"]
    Env.now += 3 * DAY
    assert len(a.publish(w.wits)["wsigs"]) == 4                          # the fourth sees it three days late
    Env.now = due + 3600
    call = a.publish(w.wits[:3])
    slow = w.wits[3]
    assert why(lambda: slow.countersign(*args(call), a.snapshots)) == "this witness has not seen the announcement for a waiting period"
    slow.hear_withdrawal(a.cid, l5.withdrawal_bytes(site.identity, SITE_ID, them, due))     # and still hears the owner
    Env.now += 3600
    # The call had its quorum without it. It is shown the call with their signatures on the way
    # to the change, and stands where they stood: an objection that came after the call goes.
    assert len(a.publish(w.wits)["wsigs"]) == 4
    assert shows(a.snapshots[-1])[0] == them and slow.withdrawn == {}
    # With fewer than a quorum at the call, the call does not stand. The centre announces again,
    # and the witnesses that could not answer sign that.
    w = world5(1, heedless=False)
    a = w.pubs[0]
    cid, _, mine, them, due = objected(w, holders=0)
    Env.now = due + 3600
    assert len(a.publish(w.wits[:2])["wsigs"]) == 2
    Env.now += 3600
    again = a.publish(w.wits)
    date = a.sites[SITE_ID]["pending"]["start"]
    assert shows(again)[:2] == (mine, them) and date == Env.now + WAIT and len(again["wsigs"]) == 4
    Env.now = date + 3600
    assert shows(a.publish(w.wits))[0] == mine and len(a.snapshots[-1]["wsigs"]) == 4     # the call, answered by four
    Env.now += 3600
    assert shows(a.publish(w.wits))[0] == them


# ---- the twelfth review: what the rules of the eleventh had left open
def on_or(with_rule):
    return {} if with_rule else ELEVENTH


def witnessed(w, snap):
    return why(lambda: reader_of(w).accept_snapshot(envelope(snap))) is None


def unserved(with_rule, same=True, resigned=False):
    """Every witness is honest, and the centre is not. It announces a replacement and all four
    sign. Ten minutes later a new manifest comes: for the same four witnesses, or for three of
    them and a new one. The centre keeps the date, shows the witnesses nothing for a week, and
    then shows them the last call and the change. resigned: it first has the newest snapshot
    signed again under the new manifest. Returns whether each witness serves the announcement
    in that week, the days each has counted a day before the date, and whether the change is
    made and witnessed."""
    w = world5(1, heedless=False, rules=on_or(with_rule))
    a = w.pubs[0]
    cid, _, mine, them, due = objected(w, holders=0)
    Env.now += 600
    after = w.wits if same else w.wits[:3] + [witness(104)]
    next_manifest(w, after, resign=resigned)
    p = a.sites[SITE_ID]["pending"]
    p["start"] = due                                     # this centre does not announce again
    p.pop("again", None)
    Env.now = due - DAY
    serves = [why(lambda x=x: (x.latest(cid), x.site(cid, SITE_ID))) is None for x in after]
    counted = [(Env.now - x.noticed[(cid, SITE_ID)][1]) // DAY if (cid, SITE_ID) in x.noticed else None for x in after]
    Env.now = due + 3600
    a.publish(after)
    Env.now += 3600
    change = a.publish(after)
    return serves, counted, shows(change)[0] == them and witnessed(w, change)


def caught_up_and_quiet(with_rule):
    """A witness is away when a replacement is announced. It catches up to the snapshot that
    shows it, on the signatures of the other three, and is shown nothing for a week. Returns
    whether it serves the announcement in that week, and whether it signs the last call."""
    w = world5(1, heedless=False, rules=on_or(with_rule))
    a = w.pubs[0]
    new_site(w, associate=False)
    announce(w, a)
    Env.now += 3600
    first = a.publish(w.wits[:3])
    due = a.sites[SITE_ID]["pending"]["start"]
    slow = w.wits[3]
    word(slow, a.cid).catch_up(a.cid, first, a.snapshots)
    serves = why(lambda: slow.latest(a.cid)) is None
    Env.now = due + 3600
    call = a.publish(w.wits)
    return serves, slow.wid in [wid for wid, _ in call["wsigs"]]


def test_a_count_runs_while_a_witness_serves():
    """A witness counts an announcement only while it serves it, under a signature of its own
    made under the manifest it holds. It counts from its first such signature. When it takes a
    manifest it has no signature to serve, and when it catches up it has signed nothing of
    what it now holds: both times it counts from nothing, at its next signature.

    Why. The seven days are the owner's, to read its entry at the witnesses and object. A count
    that ran while the witness served nothing gave the owner ten minutes of them."""
    # FAULT: honest witnesses, seven days on each of their clocks, and nothing served
    assert unserved(with_rule=False) == ([False] * 4, [6] * 4, True)
    assert unserved(with_rule=False, same=False) == ([False] * 4, [6, 6, 6, None], True)
    # nothing served, nothing counted: no witness answers the call, and the change is not made
    assert unserved(with_rule=True) == ([False] * 4, [None] * 4, False)
    assert unserved(with_rule=True, same=False) == ([False] * 4, [None] * 4, False)
    # a centre that has them sign again is served all week, and they count from that signature
    assert unserved(with_rule=True, resigned=True) == ([True] * 4, [5] * 4, True)
    # the same through a catch-up
    assert caught_up_and_quiet(with_rule=False) == (False, True)         # FAULT
    assert caught_up_and_quiet(with_rule=True) == (False, False)
    # what a witness will not serve as a snapshot it will not prove an entry under
    w = world5(1)
    cid = objected(w, holders=0)[0]
    x = w.wits[0]
    assert len(x.site(cid, SITE_ID)) > 0
    x.take_manifest(*w.gov.issue_manifest(roster(w.wits), [(p.cid, p.operator, l5.ACTIVE, p.key) for p in w.pubs], w.quorum))
    assert x.noticed == {}
    unsigned = "this witness has signed nothing for that centre under the manifest it holds"
    assert why(lambda: x.latest(cid)) == unsigned and why(lambda: x.site(cid, SITE_ID)) == unsigned


def late_objection(with_rule, raced, objects):
    """An honest centre that asks the witnesses before every snapshot. Witness 2 is dishonest:
    it signs up to the last call, and nothing after. Witness 3 is honest and misses the call.
    objects: the owner objects at witness 3 after the centre has asked, and before the change.
    raced: the dishonest witness hands witness 3 the call first, as a catch-up. Returns how
    many sign each of five snapshots from the change on, over a hundred days, and how many of
    them a reader that needs witnesses takes."""
    w = world5(1, heedless=False, rules=on_or(with_rule))
    a = w.pubs[0]
    cid, _, mine, them, due = objected(w, holders=0)
    w0, w1, w2, w3 = w.wits
    wd = l5.withdrawal_bytes(w.owner.identity, SITE_ID, them, due)
    Env.now = due + 3600
    a.hear(w.wits)
    call = a.publish([w0, w1, w2])
    assert len(call["wsigs"]) == 3 and shows(call)[:2] == (mine, them)
    if raced:
        word(w3, cid).catch_up(cid, call, a.snapshots)
    out, took = [], 0
    for i in range(5):
        Env.now += 3600 if i < 2 else 2 * DAY if i < 4 else 100 * DAY
        a.hear(w.wits)
        if i == 0 and objects:
            why(lambda: w3.hear_withdrawal(cid, wd))
        snap = a.publish([w0, w1, w3])
        assert shows(snap)[0] == them
        out.append(len(snap["wsigs"]))
        took += witnessed(w, snap)
    return out, took


def test_a_call_binds_its_roster():
    """A last call that a quorum signed settles the announcement for every witness of that
    roster that is shown it: one that missed the call and meets it on the way to the change,
    and one that catches up to it. That witness passes the change and holds no objection to it.

    Why. A centre makes the change on the call, and cannot unmake it. Of the quorum that
    signed, one fewer than `d` may be dishonest and sign nothing more. Then the honest ones
    that signed are too few, and the rest must be able to follow."""
    # FAULT: one late objection at one witness, and one dishonest witness: stopped for good
    assert late_objection(with_rule=False, raced=False, objects=True) == ([2] * 5, 0)
    # FAULT: or no owner at all, and the centre stopped for the seven days of a count begun again
    assert late_objection(with_rule=False, raced=True, objects=False) == ([2, 2, 2, 2, 3], 1)
    for raced in (False, True):
        for objects in (False, True):
            assert late_objection(with_rule=True, raced=raced, objects=objects) == ([3] * 5, 5)
    # A snapshot that fewer than a quorum signed past the date settles nobody.
    w = world5(1, heedless=False)
    a = w.pubs[0]
    cid, _, mine, them, due = objected(w, holders=0)
    w0, w1, w2, w3 = w.wits
    wd = l5.withdrawal_bytes(w.owner.identity, SITE_ID, them, due)
    Env.now = due + 3600
    short = a.publish([w0, w1])
    w3.hear_withdrawal(cid, wd)
    a.heedless = True
    Env.now += 3600
    change = a.publish()
    assert shows(change)[0] == them
    assert why(lambda: w3.countersign(*args(change), a.snapshots)) == "the owner withdrew this announcement"
    assert w3.settled == set() and len(w3.withdrawn) == 1
    # Nor do signatures that are not the roster's own, under the manifest it holds. Here the
    # fourth witness holds an objection made in time, at it alone.
    w = world5(1, heedless=False)
    a = w.pubs[0]
    cid, _, mine, them, due = objected(w, holders=0)
    w0, w1, w2, w3 = w.wits
    w3.hear_withdrawal(cid, l5.withdrawal_bytes(w.owner.identity, SITE_ID, them, due))
    Env.now = due + 3600
    call = a.publish([w0, w1, w2])
    forged = dict(call, wsigs=[call["wsigs"][0], call["wsigs"][1], (w2.wid, rand(32))])
    assert why(lambda: word(w3, cid).catch_up(cid, forged, a.snapshots)) == "too few witnesses"
    Env.now += 3600
    change = a.publish()
    assert shows(change)[0] == them
    shown = copy.deepcopy(w3)
    assert why(lambda: shown.countersign(*args(change), a.snapshots[:-2] + [forged, change])) == "the owner withdrew this announcement"
    assert shown.settled == set() and len(shown.withdrawn) == 1
    shown = copy.deepcopy(w3)
    assert why(lambda: shown.countersign(*args(change), a.snapshots)) is None and shown.withdrawn == {}
    # A catch-up to a call settles what the call shows, and forgets every other count as it did.
    assert why(lambda: word(w3, cid).catch_up(cid, call, a.snapshots)) is None
    assert w3.settled == {(cid, SITE_ID, them, due)} and w3.noticed == {} and w3.withdrawn == {}
    assert why(lambda: w3.hear_withdrawal(cid, l5.withdrawal_bytes(w.owner.identity, SITE_ID, them, due))) \
        == "that announcement has had its last call"


def absent_at_the_call(with_rule, back=4):
    """An honest centre. Two of four witnesses are away for the week an announcement waits, and
    two count it. A day past the date the others return: both, or with `back=3` one of them,
    the fourth being dishonest and silent. Returns how many sign each of six snapshots from
    then on, over sixty days, and whose key the last shows."""
    w = world5(1, heedless=False, rules=on_or(with_rule))
    a = w.pubs[0]
    site = new_site(w, associate=False)
    publish(w)
    _, them = announce(w, a)
    here = w.wits[:2]
    Env.now += 3600
    a.publish(here)
    due = a.sites[SITE_ID]["pending"]["start"]
    Env.now = due + 3600
    a.hear(w.wits)
    assert len(a.publish(here)["wsigs"]) == 2            # the call: two answer
    out = []
    for i in range(6):
        Env.now += 3600 if i < 3 else 8 * DAY if i < 5 else 44 * DAY
        a.hear(w.wits)
        out.append(len(a.publish(w.wits[:back])["wsigs"]))
    return out, "theirs" if shows(a.snapshots[-1])[0] == them else "the owner's"


def rebased_past_the_date(with_rule):
    """All three honest witnesses have counted an announcement for its seven days. At the date
    two of them sign and the third is slow. A manifest comes that names the same witnesses.
    The fourth is dishonest: its seal says it checked the newest snapshot, which it never
    signed. The slow witness is moved to it, and has counted nothing there. Returns how many
    sign each of five snapshots after, over a hundred days."""
    w = world5(1, heedless=False, rules=on_or(with_rule))
    a = w.pubs[0]
    cid, _, mine, them, due = objected(w, holders=0)
    w0, w1, w2, w3 = w.wits
    Env.now = due
    assert len(a.publish(w.wits)["wsigs"]) == 4
    Env.now += 3600
    c = a.publish([w0, w1])
    Env.now += 60
    m2 = w.gov.issue_manifest(roster(w.wits), [(a.cid, a.operator, l5.ACTIVE, a.key)], 3)
    seals = [x.take_manifest(*m2)[cid] for x in (w0, w1, w2)]
    w3.take_manifest(*m2)
    seals.append(seal_of(w3, m2[0], cid, head_of(c), checked=head_of(c)))
    w.manifest, w.policy = m2, w.gov.issue_policy()
    a.learn(m2, w.policy)
    for x in (w0, w1, w2):
        x.begin(cid, seals, a.snapshots)
    assert w2.last[cid]["seq"] == head_of(c)[0] and (cid, SITE_ID) not in w2.noticed
    out = []
    for i in range(5):
        Env.now += DAY if i < 4 else 100 * DAY
        a.hear(w.wits)
        out.append(len(a.publish([w0, w1, w2])["wsigs"]))
    return out


def test_a_call_that_finds_no_quorum():
    """A witness that has not counted an announcement signs nothing that shows it past its
    date. While such a call stands, that witness signs nothing of the centre's at all. So a
    centre whose call finds no quorum announces again in its next snapshot: the same request,
    a date seven days on. Every witness signs that, and counts from it.

    A centre that takes a new manifest does the same for whatever is not yet due, before any
    call fails: every witness counts from nothing under a new manifest.

    Why. A witness cannot begin a count on a snapshot it refuses, and it learns nothing from
    what it refuses. Two witnesses away for the week of the wait left an honest centre with two
    signatures for good, every one of the four honest and back."""
    assert absent_at_the_call(with_rule=False) == ([2] * 6, "the owner's")           # FAULT
    assert absent_at_the_call(with_rule=False, back=3) == ([2] * 6, "the owner's")   # FAULT
    # announced again in the first snapshot, called eight days on, made in the last
    assert absent_at_the_call(with_rule=True) == ([4] * 6, "theirs")
    assert absent_at_the_call(with_rule=True, back=3) == ([3] * 6, "theirs")
    assert rebased_past_the_date(with_rule=False) == [2] * 5                         # FAULT: one lying seal
    # (the two that signed the call under the manifest before count again from nothing, as all do)
    assert rebased_past_the_date(with_rule=True) == [0, 3, 3, 3, 3]
    # A snapshot dated at the date is no call, and nothing follows from its signatures.
    w = world5(1, heedless=False)
    a = w.pubs[0]
    cid, _, mine, them, due = objected(w, holders=0)
    Env.now = due
    a.publish(w.wits[:1])
    assert "call" not in a.sites[SITE_ID]["pending"]
    Env.now += 3600
    a.publish(w.wits)                                    # the call, an hour on
    assert a.sites[SITE_ID]["pending"]["start"] == due and a.sites[SITE_ID]["pending"]["call"] == len(a.snapshots) - 1
    Env.now += 3600
    assert shows(a.publish(w.wits))[0] == them
    # A call is to one roster. Under a new manifest the centre calls again before it gives up.
    w = world5(1, heedless=False)
    a = w.pubs[0]
    cid, _, mine, them, due = objected(w, holders=0)
    Env.now = due + 3600
    assert len(a.publish(w.wits[:2])["wsigs"]) == 2      # no quorum
    next_manifest(w, w.wits, resign=False)
    assert "call" not in a.sites[SITE_ID]["pending"] and "again" not in a.sites[SITE_ID]["pending"]
    Env.now += 3600
    assert shows(a.publish(w.wits))[1:] == (them, due)   # called again: nobody has counted under this manifest,
    assert len(a.snapshots[-1]["wsigs"]) == 0            # and what two of them had settled ended with the last
    Env.now += 3600
    assert shows(a.publish(w.wits))[1:] == (them, Env.now + WAIT) and len(a.snapshots[-1]["wsigs"]) == 4


def objection_and_new_date(with_rule, hears_first):
    """Nobody is dishonest. The owner objects at two witnesses and not at the centre. A new
    manifest comes, and those two are in its roster. hears_first: the centre asks the witnesses
    before it takes the manifest, and not only before it publishes. Returns whose key the
    registry shows nine days on, and whether anything is still announced."""
    w = world5(1, heedless=False, rules=on_or(with_rule))
    a = w.pubs[0]
    cid, _, mine, them, due = objected(w, holders=0)
    Env.now += 3 * DAY
    a.hear(w.wits)
    a.publish(w.wits)
    for x in w.wits[:2]:
        x.hear_withdrawal(cid, l5.withdrawal_bytes(w.owner.identity, SITE_ID, them, due))
    if hears_first:
        a.hear(w.wits)
    after = w.wits[:3] + [witness(104)]
    next_manifest(w, after, resign=False)
    for step in (3600, 3600, WAIT, 3600, 3600):
        Env.now += step
        a.hear(after)
        snap = a.publish(after)
    return "theirs" if shows(snap)[0] == them else "the owner's", shows(snap)[1] != l5.Z32


def test_an_objection_outlives_a_new_date():
    """A centre that announces again of its own accord has not been asked again. The owner's
    objection to the announcement under a date the centre gave before still says the key is
    not lost, and the centre takes it. It asks the witnesses what they hold before it gives
    the new date, and not after."""
    # FAULT: every party honest, two witnesses holding the objection, and the key replaced
    assert objection_and_new_date(with_rule=False, hears_first=False) == ("theirs", False)
    assert objection_and_new_date(with_rule=False, hears_first=True) == ("the owner's", False)
    for hears_first in (False, True):
        assert objection_and_new_date(with_rule=True, hears_first=hears_first) == ("the owner's", False)
    # an objection to an earlier date of the same request, heard after the new date is shown
    w = world5(1, heedless=False)
    a = w.pubs[0]
    cid, _, mine, them, due = objected(w, holders=1)
    Env.now += 3 * DAY
    next_manifest(w, w.wits, resign=False)
    Env.now += 3600
    a.publish(w.wits[1:])                                # the witness that holds it was not reached
    p = a.sites[SITE_ID]["pending"]
    assert p["dates"] == [due] and p["start"] == Env.now + WAIT
    other = l5.withdrawal_bytes(w.owner.identity, SITE_ID, them, due + 1)
    assert why(lambda: a.withdraw(other)) == "no such announcement"      # a date it never gave
    a.hear(w.wits)
    assert a.sites[SITE_ID]["pending"] is None
    # a second request, for another key, is another request: the old objection is not to it
    w = world5(1, heedless=False)
    a = w.pubs[0]
    cid, _, mine, them, due = objected(w, holders=0)
    thief = mc.Site(SITE_ID)
    rec = l5.record_of(thief, NAME, 1)
    a.replace_identity(rec[0], rec[1], validator(thief))
    assert "dates" not in a.sites[SITE_ID]["pending"]
    publish(w)
    assert why(lambda: a.withdraw(l5.withdrawal_bytes(w.owner.identity, SITE_ID, l5.identity_hash(thief.identity), due))) \
        == "no such announcement"


def kept_leaves(a, quorum=3):
    """A centre's snapshots as 10.5 has it keep them: every one, and the leaves of the last
    seven days and of the newest that a quorum signed."""
    newest = [x for x in a.snapshots if len({wid for wid, _ in x["wsigs"]}) >= quorum][-1]
    return [x if l5.parse_snapshot(x["bytes"])["time"] >= Env.now - 7 * DAY or x is newest else dict(x, leaves=[])
            for x in a.snapshots]


def late_starter(with_rule, both):
    """A manifest comes while one witness of its roster is down: a new one, or with `both` one
    of the old roster that was a snapshot behind. Another of the roster is dishonest. It signs
    for nine days, so there is a quorum without the late one, and then stops. The centre keeps
    the leaves that 10.5 has it keep. Returns what the late witness says to a start from the
    seals, to a catch-up to the newest witnessed snapshot, and how many sign after that."""
    w = world5(1, heedless=False, rules=on_or(with_rule))
    new_site(w, associate=False)
    a = w.pubs[0]
    cid = a.cid
    publish(w)
    w0, w1, w2, w3 = w.wits
    Env.now += 3600
    a.publish([w0, w1, w2] if both else w.wits)
    after = [w0, w1, w3 if both else witness(104), witness(105)]
    late, bad = after[2], after[3]
    next_manifest(w, after, begin=False, resign=False)
    for x in after[:2] + [bad]:
        x.begin(cid, w.seals[cid], kept_leaves(a))
    a.countersigned(a.snapshots[-1], after[:2] + [bad])
    for _ in range(9):
        Env.now += DAY
        assert len(a.publish(after[:2] + [bad])["wsigs"]) == 3
    chain = kept_leaves(a)
    start = why(lambda: late.begin(cid, w.seals[cid], chain))
    caught = why(lambda: word(late, cid).catch_up(cid, chain[-1], chain))
    Env.now += 3600
    return start, caught, len(a.publish(after[:3])["wsigs"])


def test_a_witness_that_starts_late():
    """A witness that has not started a centre under its manifest may start from a snapshot
    that a quorum of its own roster signed under that manifest. It takes it as a catch-up is
    taken: on their signatures, descending from its own last snapshot if it has one.

    Why. The snapshot a roster starts from is fixed by the seals of the roster before, and a
    centre keeps its leaves for seven days. A witness that came up later could not start, and
    could not catch up before it had started."""
    gone = "the leaves are not sorted, or do not make the root"
    for both in (False, True):
        assert late_starter(with_rule=False, both=both) == (gone, "the roster before has not sealed this centre", 2)   # FAULT
        assert late_starter(with_rule=True, both=both) == (gone, None, 3)
    # It is its own roster's signatures under the manifest it holds that it starts on, a quorum of them.
    w = world5(1)
    new_site(w, associate=False)
    a = w.pubs[0]
    cid = a.cid
    old = publish(w)[0]
    new, m2 = new_roster(w)
    late = new[3]
    assert why(lambda: word(late, cid).catch_up(cid, old, a.snapshots)) == "too few witnesses"        # the old roster's
    for x in new[:3]:
        x.begin(cid, w.seals[cid], a.snapshots)
    Env.now += 3600
    two = a.publish(new[:2])
    assert why(lambda: word(late, cid).catch_up(cid, two, a.snapshots)) == "too few witnesses" and cid not in late.open
    assert why(lambda: late.countersign(*args(two), a.snapshots)) == "the roster before has not sealed this centre"
    a.countersigned(two, new[2:3])
    assert why(lambda: word(late, cid).catch_up(cid, dict(two, leaves=[]), a.snapshots)) == gone and cid not in late.open and cid not in late.floor
    word(late, cid).catch_up(cid, two, a.snapshots)
    assert cid in late.open and late.floor[cid] == head_of(two) and late.last[cid]["seq"] == 2
    # it has signed nothing yet: it serves nothing, and seals where it stands
    assert why(lambda: late.latest(cid)) == "this witness has signed nothing for that centre under the manifest it holds"
    Env.now += 3600
    assert len(a.publish(new)["wsigs"]) == 4
    # A witness of both rosters starts late only on its own history.
    w = world5(1)
    new_site(w, associate=False)
    a = w.pubs[0]
    cid = a.cid
    first = publish(w)[0]
    mine = w.wits[3]
    after = w.wits[:3] + [witness(104)]
    twin = sibling(a, first)
    off = l5.Witness(mine.wid)                           # the same witness, had it signed the other snapshot
    off.key, off.op = mine.key, mine.op
    off.start(w.manifest[0])
    off.countersign(*args(twin))
    next_manifest(w, w.wits, begin=False, resign=False)
    m3 = w.manifest
    off.take_manifest(*m3)
    for x in w.wits[:3]:
        x.begin(cid, w.seals[cid], a.snapshots)
    Env.now += 3600
    later = a.publish(w.wits[:3])
    assert len(later["wsigs"]) == 3
    assert why(lambda: word(off, cid).catch_up(cid, later, a.snapshots)) == "does not follow the last snapshot signed"
    assert cid not in off.open
    # and not for a centre its manifest does not name
    assert why(lambda: word(w.wits[3], b"\x00\x09").catch_up(b"\x00\x09", later, a.snapshots)) == "not a centre of the manifest"


def two_manifests(signed_between):
    """A change is made on a call, and shown to nobody. The roster changes to four new
    witnesses, and `signed_between` of them sign the change. Then it changes again, to four
    more. Returns how many of the third roster sign the centre's next snapshot."""
    w = world5(1, heedless=False)
    a = w.pubs[0]
    cid, _, mine, them, due = objected(w, holders=0)
    Env.now = due + 3600
    a.publish(w.wits)
    Env.now += 3600
    change = a.publish()
    assert shows(change)[0] == them
    second = [witness(104 + i) for i in range(4)]
    next_manifest(w, second, resign=False)
    a.countersigned(change, second[:signed_between])
    third = [witness(108 + i) for i in range(4)]
    next_manifest(w, third, resign=False)
    Env.now += 3600
    return len(a.publish(third)["wsigs"])


def test_a_manifest_follows_a_quorum():
    """THE LIMIT, as it stands after the twelfth review. A roster takes a call over from the
    roster before it, and from no earlier one. If a manifest is followed by another before a
    quorum of its roster has signed a snapshot of a centre, a change that centre made on the
    earlier roster's call is one the third roster cannot pass, and the centre stands still
    for good. No party need be dishonest.

    Governance keeps the rule that prevents it: no manifest is issued until a quorum of the
    roster of the one before has signed, under it, a snapshot of every active centre."""
    assert two_manifests(signed_between=0) == 0          # LIMIT
    assert two_manifests(signed_between=2) == 0          # LIMIT
    assert two_manifests(signed_between=3) == 4          # the rule kept: the third roster starts past the change


def test_a_start_that_cannot_be_read():
    """A start that brings something a witness cannot read is refused whole. The witness is
    where it was."""
    w = world5(1)
    cid = objected(w, holders=0)[0]
    a = w.pubs[0]
    Env.now += 3600
    a.publish(w.wits[:3])
    lag = w.wits[3]
    next_manifest(w, w.wits, begin=False, resign=False)
    was = (lag.last[cid]["seq"], dict(lag.noticed), set(lag.settled), set(lag.open), dict(lag.floor))
    broken = [dict(x, leaves=None) for x in a.snapshots]
    assert why(lambda: lag.begin(cid, w.seals[cid], broken)) == "the leaves are not sorted, or do not make the root"
    assert (lag.last[cid]["seq"], lag.noticed, lag.settled, lag.open, lag.floor) == was
    lag.begin(cid, w.seals[cid], a.snapshots)
    assert lag.last[cid]["seq"] == 2 and cid in lag.open


def test_where_a_reader_begins():
    """10.3. The first manifest is numbered 1 and names none before it. A reader begins from no
    manifest that is numbered 1 and names another, or that is numbered higher and names none.
    Governance made neither, and a witness given the first kind would sign for every centre at
    once, with no seal from the roster before."""
    refused = "a reader does not begin from that manifest"
    w = world5(1)
    first = w.manifest[0]
    assert l5.parse_manifest(first)["version"] == 1 and l5.Reader(first).manifest_bytes == first
    names_another = first[:13] + rand(64) + first[77:]
    names_none = first[:1] + struct.pack(">I", 2) + first[5:]
    for bad in (names_another, names_none):
        assert why(lambda: l5.Reader(bad)) == refused
        wit = l5.Witness(9)
        assert why(lambda: wit.start(bad)) == refused and wit.reader is None
    next_manifest(w)
    second = w.manifest[0]
    assert l5.parse_manifest(second)["version"] == 2 and l5.Reader(second).manifest_bytes == second


def shrunk_roster(with_rule):
    """Five honest witnesses, four a quorum, and a centre that is not honest. An announcement
    is served for its seven days. Past its date three witnesses sign: a call, and no quorum.
    The owner's objection reaches the other two, which is enough to stop the change under this
    roster. The next manifest names four of the five, three a quorum: the three that signed,
    and one that objects. Ten seconds into it the centre makes the change. Returns how many
    signed the call, how many sign the change, and whether a reader takes it as witnessed."""
    w = world5(1, n_wit=5, quorum=4, heedless=False, rules=dict(settled_ends=with_rule))
    a = w.pubs[0]
    site = new_site(w, associate=False)
    _, them = announce(w, a)
    publish(w)
    due = a.sites[SITE_ID]["pending"]["start"]
    Env.now = due + 3600
    call = a.publish(w.wits[:3])
    assert shows(call)[1:] == (them, due)
    for x in w.wits[3:]:
        x.hear_withdrawal(a.cid, l5.withdrawal_bytes(site.identity, SITE_ID, them, due))
    a.heedless = True                                    # it asks no witness, and waits for no quorum
    next_manifest(w, w.wits[:4], quorum=3, resign=False)
    a.sites[SITE_ID]["pending"].update(start=due)
    a.sites[SITE_ID]["pending"].pop("again", None)
    Env.now += 10
    change = a.publish(w.wits)
    assert shows(change)[0] == them
    return len(call["wsigs"]), len(change["wsigs"]), reader_of(w).witnessed(a.cid, change["bytes"], change["wsigs"])


def test_a_smaller_roster_counts_for_itself():
    """What a witness's own signature settled ends with its manifest. A last call that a quorum
    signed crosses to the next roster (`test_a_call_outlives_its_roster`), and nothing less
    does. Kept, three witnesses that were no quorum of five were a quorum of four: the change
    was witnessed ten seconds into a manifest, over an objection that two of five had heard in
    time, with every witness honest. Found by the outside review of the rebuilt hand-over."""
    assert shrunk_roster(with_rule=False) == (3, 3, True)                # FAULT: witnessed, with no notice under this roster
    assert shrunk_roster(with_rule=True) == (3, 0, False)


def honoured_objection(with_rule):
    """A key is announced, and the owner objects: at the centre, and at one witness. The centre
    gives way. That witness is away from then on. The same key is asked for again, lawfully,
    under a new date. Nobody objects, the other three serve it for seven days and sign the
    last call, and the centre makes the change. Then one of the three falls silent and the
    one that was away comes back. Returns how many sign the change, and the snapshot after."""
    w = world5(1, heedless=False, rules=dict(called_key=with_rule))
    a = w.pubs[0]
    site = new_site(w, associate=False)
    them = mc.Site(SITE_ID)
    a.replace_identity(*l5.record_of(them, NAME, 1), validator(them))
    key = l5.identity_hash(them.identity)
    publish(w)
    first = a.sites[SITE_ID]["pending"]["start"]
    w0, w1, w2, w3 = w.wits
    objection = l5.withdrawal_bytes(site.identity, SITE_ID, key, first)
    w2.hear_withdrawal(a.cid, objection)
    a.withdraw(objection)
    Env.now += 3600
    assert shows(a.publish([w0, w1, w3]))[1] == l5.Z32                    # the centre gave way
    a.replace_identity(*l5.record_of(them, NAME, 2), validator(them))
    Env.now += 3600
    again = a.publish([w0, w1, w3])
    second = a.sites[SITE_ID]["pending"]["start"]
    assert shows(again)[1:] == (key, second) and second > first
    Env.now = second + 2 * 3600
    call = a.publish([w0, w1, w3])
    assert shows(call)[1] == key and len(call["wsigs"]) == 3
    out = []
    for _ in range(2):
        Env.now += 3600
        snap = a.publish([w0, w1, w2])
        assert shows(snap)[0] == key
        out.append(len(snap["wsigs"]))
    return out


def test_an_objection_the_centre_honoured():
    """A quorum's last call for a key ends every objection a witness holds to that key for that
    site, under whatever date. The objection was to an announcement that cannot come again:
    no witness signs one dated less than seven days on. Held on, it kept a witness that was
    away from ever signing for a centre that had honoured it. Found by the outside review."""
    assert honoured_objection(with_rule=False) == [2, 2]                 # FAULT: three honest witnesses, and no quorum
    assert honoured_objection(with_rule=True) == [3, 3]


def raced_catch_ups(with_rule):
    """Nobody is dishonest. Somebody who holds the centre's snapshots sends two witnesses a
    catch-up each, just before an announcement's date: each to the snapshot the other three
    have just signed. Returns how many sign the last call, twice over, and whether the key is
    then replaced."""
    w = world5(1, heedless=False, rules=dict(operators_word=with_rule))
    a = w.pubs[0]
    new_site(w, associate=False)
    _, them = announce(w, a)
    publish(w)
    w0, w1, w2, w3 = w.wits
    calls = []
    for _ in range(2):
        p = a.sites[SITE_ID]["pending"]
        if p is None:
            break
        due = p["start"]
        Env.now = due - 2 * 3600
        why(lambda: w3.catch_up(a.cid, dict(a.publish([w0, w1, w2])), a.snapshots))
        Env.now += 3600
        why(lambda: w2.catch_up(a.cid, dict(a.publish([w0, w1, w3])), a.snapshots))
        Env.now = due + 3600
        calls.append(len(a.publish(w.wits)["wsigs"]))
        Env.now += 3600
        last = a.publish(w.wits)
    return calls, shows(last)[0] == them


def test_a_catch_up_is_at_the_operator_s_word():
    """A witness catches up only when its operator has said so: once for each word, for one
    centre. A catch-up ends a witness's counts, and anybody who holds a witnessed snapshot
    can send one. Sent to two witnesses before each last call, it kept an honest centre
    announcing again for good. Found by the outside review."""
    unsaid = "the operator of this witness has not said it may catch up"
    assert raced_catch_ups(with_rule=False) == ([2, 2], False)                     # FAULT: and so on, week after week
    assert raced_catch_ups(with_rule=True) == ([4], True)
    w = world5(2)
    a, b = w.pubs
    x = w.wits[3]
    publish(w)
    Env.now += 3600
    snaps = {p.cid: p.publish(w.wits[:3]) for p in w.pubs}
    held = copy.deepcopy(x.last)
    assert why(lambda: x.catch_up(a.cid, dict(snaps[a.cid]), a.snapshots)) == unsaid
    x.allow_catch_up(a.cid)
    assert why(lambda: x.catch_up(b.cid, dict(snaps[b.cid]), b.snapshots)) == unsaid       # the word is for one centre
    assert why(lambda: x.catch_up(a.cid, dict(snaps[a.cid], wsigs=[]), a.snapshots)) == "too few witnesses"
    assert x.last == held and a.cid in x.word                                              # a catch-up refused spends nothing
    m = w.gov.issue_manifest(roster(w.wits), [(p.cid, p.operator, l5.ACTIVE, p.key) for p in w.pubs], w.quorum)
    kept = copy.deepcopy(x)
    kept.take_manifest(*m)
    assert a.cid in kept.word                                                              # and it outlives a manifest
    x.catch_up(a.cid, dict(snaps[a.cid]), a.snapshots)
    assert x.last[a.cid]["seq"] == 2 and x.word == set()
    Env.now += 3600
    later = a.publish(w.wits[:3])
    assert why(lambda: x.catch_up(a.cid, dict(later), a.snapshots)) == unsaid              # one word, one catch-up


def quick_centre(with_rule):
    """A centre that publishes every fifteen seconds. Every witness has served an announcement
    for its seven days, and each takes a minute to answer. Returns what the centre does
    within five minutes of its call: "replaced", or "announced again"."""
    w = world5(1, heedless=False, rules=dict(standing_call=with_rule))
    a = w.pubs[0]
    cid, _, mine, them, due = objected(w, holders=0)
    Env.now = due + 3600
    shown = []
    for _ in range(20):
        shown.append(a.publish())
        if len(shown) > 4:                               # the answers to the snapshot of a minute ago
            a.countersigned(shown[-5], w.wits)
        if shows(shown[-1])[0] == them:
            return "replaced"
        if shows(shown[-1])[2] != due:
            return "announced again"
        Env.now += 15
    return None


def test_a_call_stands_for_an_hour():
    """A centre publishes at least once an hour, and may publish far more often. It gives up on
    a last call only in a snapshot dated an hour or more after it. Giving up in its next
    snapshot, a centre that publishes every fifteen seconds announced again before any witness
    had answered, and again a week later. Found by the outside review."""
    assert quick_centre(with_rule=False) == "announced again"            # FAULT: every witness honest and ready, and a week lost each time
    assert quick_centre(with_rule=True) == "replaced"
    # an hourly centre is as it was: the call, and an hour on the announcement again
    w = world5(1, heedless=False)
    a = w.pubs[0]
    cid, _, mine, them, due = objected(w, holders=0)
    Env.now = due + 3600
    a.publish(w.wits[:2])
    Env.now += l5.CALL_STANDS - 1
    assert shows(a.publish(w.wits[:2]))[2] == due                        # a second short of the hour, it stands
    Env.now += 1
    assert shows(a.publish(w.wits))[2] == Env.now + WAIT


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    failed = 0
    for fn in tests:
        try:
            fn()
            print(f"ok    {fn.__name__}")
        except Exception as e:                           # noqa: BLE001
            failed += 1
            import traceback
            print(f"FAIL  {fn.__name__}: {type(e).__name__}: {e}")
            traceback.print_exc(limit=5)
    mc.reset()
    l5.RULES5.update(l5.AGREED5)
    raise SystemExit(1 if failed else 0)
