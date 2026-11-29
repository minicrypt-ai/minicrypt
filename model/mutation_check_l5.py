"""Do the tests of layer 5 have teeth? Put faults back one at a time and confirm a test fails.

Run: python3 mutation_check_l5.py

sweep.py removes every refusal in l5.py in turn. These are the faults that are not a refusal
removed: a value computed wrongly, a count taken of the wrong thing, a fact left out of a
snapshot. See mutation_check.py for layers 1 to 3.
"""
import atexit
import os
import struct
import sys

import l5
import mc
import test_l5 as t


def run(names):
    for name in names:
        mc.reset()
        l5.RULES5.update(l5.AGREED5)
        test = getattr(t, name)                         # a test that does not exist catches nothing
        try:
            test()
        except Exception as e:                          # noqa: BLE001
            if isinstance(e, (TypeError, NameError)) and any(k in str(e) for k in (
                    "positional argument", "unexpected keyword", "is not defined")):
                # The fault was called in a way it does not take, or names what is not there.
                # It did not run, so nothing it does was caught.
                return f"BROKEN: the fault does not run ({e})"
            return f"caught by {name} ({type(e).__name__})"
    return "NOT CAUGHT"


TALLY = {"caught": 0, "NOT CAUGHT": 0, "BROKEN": 0}


def _tally():
    """Printed when the file has run to its end, wherever new faults are added. A fault that got
    through, or one that did not run, makes the exit status 1."""
    bad = TALLY["NOT CAUGHT"] + TALLY["BROKEN"]
    print(f"{sum(TALLY.values())} faults: {TALLY['caught']} caught, {TALLY['NOT CAUGHT']} not caught, {TALLY['BROKEN']} broken")
    sys.stdout.flush()
    if bad:
        os._exit(1)


atexit.register(_tally)


def mutate(label, patch, names):
    saved = {}
    for obj, attr, new in patch:
        saved[(obj, attr)] = vars(obj)[attr]            # as stored: a staticmethod stays one when put back
        setattr(obj, attr, new)
    try:
        result = run(names)
    finally:
        for (obj, attr), old in saved.items():
            setattr(obj, attr, old)
        mc.reset()
        l5.RULES5.update(l5.AGREED5)
    if run(names) != "NOT CAUGHT":                      # put back, the same tests pass: the fault is what failed them
        result = "BROKEN: the tests fail without the fault"
    TALLY["caught" if result.startswith("caught") else result.split(":")[0]] += 1
    print(f"{label:70s} {result}")


# 1. a leaf and a node are hashed alike, so a node can be passed off as a leaf
mutate("leaves and nodes share a label",
       [(l5, "leaf_hash", lambda reg, key, value: mc.H(mc.L("MC1 node") + mc.u8(reg) + key + value))], ["test_tree"])

# 2. a path is folded with the sides swapped
def swapped(h, i, n, path):
    if not 0 <= i < n:
        raise mc.Reject("proof")
    if n == 1:
        return h
    k = l5._split(n)
    if i < k:
        return l5.node_hash(path[-1], swapped(h, i, k, path[:-1]))
    return l5.node_hash(swapped(h, i - k, n - k, path[:-1]), path[-1])
mutate("a path is folded with left and right swapped", [(l5, "root_from_path", swapped)], ["test_tree"])

# 3. a path longer than the tree is deep is accepted
orig_rfp = l5.root_from_path
def lax(h, i, n, path):
    if n == 1:
        return h
    return orig_rfp(h, i, n, path)
mutate("a path may run on past the root", [(l5, "root_from_path", lax)], ["test_tree"])

# 4. a signature a witness made under one manifest is counted under the next
orig_witnessed = l5.Reader.witnessed
def any_roster(self, cid, body, wsigs):
    if orig_witnessed(self, cid, body, wsigs):
        return True
    held, self.manifest_bytes = self.manifest_bytes, body[155:219]      # (stands for: any manifest hash will do)
    try:
        good = {wid for wid, sig in wsigs if wid in self.manifest["witnesses"] and any(
            l5.verify(self.manifest["witnesses"][wid][1], "MC1 witness", mc.H(m) + body, sig) for m in self.chain)}
    finally:
        self.manifest_bytes = held
    return 1 <= self.manifest["quorum"] <= len(good)
orig_reader_init, orig_am = l5.Reader.__init__, l5.Reader.accept_manifest
def remembering_init(self, pinned, *a, **kw):
    orig_reader_init(self, pinned, *a, **kw)
    self.chain = [pinned]
def remembering_am(self, body, sigs):
    orig_am(self, body, sigs)
    self.chain = getattr(self, "chain", []) + [body]
mutate("a signature made under one manifest counts under the next",
       [(l5.Reader, "__init__", remembering_init), (l5.Reader, "accept_manifest", remembering_am),
        (l5.Reader, "witnessed", any_roster)], ["test_a_roster_changes", "test_manifest_and_snapshots"])

# 4a. a manifest with no witnesses makes every snapshot witnessed
mutate("under a manifest with no witnesses every snapshot is witnessed",
       [(l5.Reader, "witnessed", lambda self, cid, body, wsigs:
         self.manifest["quorum"] == 0 or orig_witnessed(self, cid, body, wsigs))], ["test_what_a_manifest_may_name"])

# 4b. any quorum of more than half will do: two of three
orig_pm = l5.parse_manifest
def bare_majority(b):
    l5.RULES5["quorums_overlap"] = False
    try:
        m = orig_pm(b)
    finally:
        l5.RULES5["quorums_overlap"] = True
    if 2 * m["quorum"] <= len(m["witnesses"]) and m["witnesses"]:
        raise mc.Reject("one dishonest witness could sign two snapshots")
    return m
mutate("a quorum may be any number over half the witnesses", [(l5, "parse_manifest", bare_majority)],
       ["test_two_quorums_share_two_witnesses"])

# 5. every signature is counted, the same one twice
def by_signature(self, cid, body, wsigs):
    m = l5.witness_message(self.manifest_bytes, body)
    n = sum(1 for wid, sig in wsigs
            if wid in self.manifest["witnesses"] and l5.verify(self.manifest["witnesses"][wid][1], "MC1 witness", m, sig))
    return n >= self.manifest["quorum"]
mutate("a quorum counts signatures, one witness twice", [(l5.Reader, "witnessed", by_signature)], ["test_snapshot_rules"])

# 6. a witness asked again signs whatever carries the number it last signed
orig_cs = l5.Witness.countersign
def careless(self, body, sig, leaves, chain=()):
    s = l5.parse_snapshot(body)
    last = self.last.get(s["cid"])
    if last and s["seq"] == last["seq"]:
        return self._signed(body)
    return orig_cs(self, body, sig, leaves, chain)
mutate("a witness signs a second snapshot under one number",
       [(l5.Witness, "countersign", careless)], ["test_two_snapshots_under_one_number"])

# 6a. a witness takes any later number for a descendant of the last one it signed
mutate("a witness takes any later number for a descendant",
       [(l5.Witness, "_ancestors", staticmethod(lambda top, heads, bodies: all(n <= top[0] for n, _ in heads)))],
       ["test_witness_rules"])

# 7. a witness forgets the registry between snapshots, so it has nothing to compare identities with
def forgetful(self, body, sig, leaves, chain=()):
    out = orig_cs(self, body, sig, leaves, chain)
    self.last[l5.parse_snapshot(body)["cid"]]["sites"] = {}
    return out
mutate("a witness keeps no registry to compare the next with",
       [(l5.Witness, "countersign", forgetful)], ["test_identity_replacement"])

# 7a. a witness counts the waiting period from the date the announcement gives, not from when it signed one
def trusting(self, body, sig, leaves, chain=()):
    out = orig_cs(self, body, sig, leaves, chain)
    cid = l5.parse_snapshot(body)["cid"]
    for site_id, e in self.last[cid]["sites"].items():
        if e["pending"] != l5.Z32:
            self.noticed[(cid, site_id)] = (e["pending"], e["pending_from"] - l5.WAIT, e["pending_from"])
    return out
mutate("a witness counts the wait from the date the centre gives",
       [(l5.Witness, "countersign", trusting)], ["test_a_witness_signs_what_is_dated_now"])

# 7b. a witness that takes a new manifest goes on signing for every centre without waiting for seals
orig_take = l5.Witness.take_manifest
def eager(self, body, sigs):
    seals = orig_take(self, body, sigs)
    self.open = set(self.reader.manifest["centres"])
    return seals
mutate("a witness signs under a new manifest before the old roster has sealed",
       [(l5.Witness, "take_manifest", eager)], ["test_a_roster_changes"])

# 7c. a new roster starts from the oldest head sealed, not the newest
orig_begin, builtin_max = l5.Witness.begin, max
def from_the_oldest(self, cid, seals, snapshots=()):
    l5.max = min
    try:
        return orig_begin(self, cid, seals, snapshots)
    finally:
        del l5.max
mutate("a new roster starts from the oldest head sealed",
       [(l5.Witness, "begin", from_the_oldest)], ["test_a_roster_changes"])

# 7c'. a new witness takes the newest registry that any one seal says was checked
builtin_sorted = sorted
def credulous(self, cid, seals, snapshots=()):
    l5.sorted = lambda xs, reverse=False: builtin_sorted(xs, reverse=reverse)[:1] * 9 if reverse else builtin_sorted(xs)
    try:
        return orig_begin(self, cid, seals, snapshots)
    finally:
        del l5.sorted
mutate("a new witness takes what any one seal says was checked",
       [(l5.Witness, "begin", credulous)], ["test_a_new_witness_starts_from_what_was_checked"])

# 7c''. an announcement counts from the earliest time any one seal names
def flattered(self, cid, seals, snapshots=()):
    l5.sorted = lambda xs, reverse=False: builtin_sorted(xs, reverse=reverse) if reverse else builtin_sorted(xs)[:1] * 9
    try:
        return orig_begin(self, cid, seals, snapshots)
    finally:
        del l5.sorted
mutate("an announcement counts from the earliest time one seal names",
       [(l5.Witness, "begin", flattered)], ["test_what_a_seal_carries"])

# 7d. a seal is not addressed to a manifest, so one made for another hand-over serves
seal_free = lambda label, m: m[64:] if label == "MC1 seal" else m
plain_sign, plain_verify = l5.sign, l5.verify
mutate("a seal does not name the manifest it hands over to",
       [(l5, "sign", lambda key, label, m: plain_sign(key, label, seal_free(label, m))),
        (l5, "verify", lambda key, label, m, sig: plain_verify(key, label, seal_free(label, m), sig))],
       ["test_a_roster_changes"])

# 7e. a witness holds a withdrawal against the key, whatever date a later announcement gives
orig_hear, orig_ident = l5.Witness.hear_withdrawal, l5.Witness._identities
def grudge(self, cid, last, now, time, signing=True):
    for site_id, new in now.items():
        if any((w[0], w[1], w[-2]) == (cid, site_id, new["pending"]) for w in self.withdrawn):
            raise mc.Reject("the owner withdrew this announcement")
    return orig_ident(self, cid, last, now, time, signing)
mutate("a witness holds a withdrawal against every later announcement",
       [(l5.Witness, "_identities", grudge)], ["test_an_announcement_is_a_key_and_a_date"])

# 8. the wait for a new identity key runs from when the centre was asked, not from the first snapshot
orig_replace = l5.Publisher.replace_identity
def backdated(self, record, sig, validate):
    orig_replace(self, record, sig, validate)
    self.sites[l5.parse_record(record)["site_id"]]["pending"]["start"] = mc.Env.now + l5.WAIT - 7200
mutate("the wait for a new identity key is shorter than a waiting period",
       [(l5.Publisher, "replace_identity", backdated)], ["test_identity_replacement"])

# 9. a snapshot leaves out the last activation a centre accepted
orig_entry = l5.Publisher._entry
def silent(self, site_id):
    e = orig_entry(self, site_id)
    return e[:102] + bytes(24) + e[126:]
mutate("an entry does not say which activation the centre accepted",
       [(l5.Publisher, "_entry", silent)], ["test_giving_up_an_activation"])

# 10. a site gives up on its own clock, with no allowance for the centre's
orig_give = mc.Site.component_give_up
def hasty(self, cid, entry, snapshot_time):
    return orig_give(self, cid, entry, snapshot_time + mc.SKEW)
mutate("a site gives up with no allowance for the two clocks",
       [(mc.Site, "component_give_up", hasty)], ["test_giving_up_an_activation"])
mutate("   ... the same, at the edge of the margin",
       [(mc.Site, "component_give_up", hasty)], ["test_the_margin_for_giving_up"])

# 10a. a snapshot dated exactly when the component expires, by the site's reckoning, is taken as late enough
def on_the_dot(self, cid, entry, snapshot_time):
    return orig_give(self, cid, entry, snapshot_time + 1)
mutate("a snapshot made in the last second of a component speaks for it",
       [(mc.Site, "component_give_up", on_the_dot)], ["test_the_margin_for_giving_up"])

# 10b. the entry and the time are two loose values again: the entry is whatever `own_entry` returns,
# which tells the owner of another identity key and returns the entry all the same
def loose(site, reader, cid, proof):
    e = l5.own_entry(reader, cid, site, proof)
    site.component_give_up(cid, e, reader.seen[cid]["time"])
mutate("a site gives up on an entry under another identity key",
       [(l5, "give_up_activation", loose)], ["test_what_a_site_gives_up_on"])

# 10c. the time is the site's clock when it reads the entry, not the time of the snapshot it came from
def by_the_clock(self, cid, entry, snapshot_time):
    return orig_give(self, cid, entry, mc.Env.now)
mutate("an old snapshot, read late, lets a site give up",
       [(mc.Site, "component_give_up", by_the_clock)], ["test_what_a_site_gives_up_on"])

# 10d. a generation above the site's own is taken for news of the component in hand
def any_later(self, cid, entry, snapshot_time):
    mine = mc.confirmed_generation(self.centres[cid])
    return orig_give(self, cid, dict(entry, g=mine) if entry["g"] > mine else entry, snapshot_time)
mutate("an entry of a generation the site never confirmed lets it give up",
       [(mc.Site, "component_give_up", any_later)], ["test_what_a_site_gives_up_on"])

# 10e. the generation a site has confirmed is the one in use, and a scheduled one does not count
mutate("a change that is scheduled is not a generation the site has confirmed",
       [(mc, "confirmed_generation", lambda st: st["g"])], ["test_what_a_site_gives_up_on"])

# 11. a renewed key is one whose generation began after the breach ended, however old its component
after = lambda issued_after: lambda intervals, e_eff, g=2: e_eff is not None and all(
    end >= l5.OPEN or issued_after(e_eff, g) > end + mc.SKEW for _, end in intervals)
mutate("a key counts as renewed from the hour its generation began",
       [(mc, "leg_renewed", after(lambda e_eff, g: e_eff * mc.EPOCH))], ["test_after_a_breach"])

# 11a. a later generation is given the allowance of a first, which takes effect at once
mutate("a later generation counts as renewed two epochs early",
       [(mc, "leg_renewed", after(lambda e_eff, g: (e_eff - 1) * mc.EPOCH))], ["test_after_a_breach"])

# 11b. a first generation waits as a later one does, and a site that joined after a breach never passes
mutate("a first generation is held to the delay of a later one",
       [(mc, "leg_renewed", after(lambda e_eff, g: (e_eff - mc.GEN_DELAY - 1) * mc.EPOCH))], ["test_after_a_breach"])

# 11c. the end of a breach is read as if on the centre's clock: the formula itself, without the allowance
mutate("the end of a breach is taken to be on the centre's clock",
       [(mc, "leg_renewed", lambda intervals, e_eff, g=2: e_eff is not None and all(
           end >= l5.OPEN or (e_eff - (0 if g == 1 else mc.GEN_DELAY) - 1) * mc.EPOCH > end
           for _, end in intervals))], ["test_after_a_breach"])

# 11d. the allowance is given the wrong way: a key issued up to SKEW before the end counts as renewed
mutate("the allowance for governance's clock is taken off, not added",
       [(mc, "leg_renewed", lambda intervals, e_eff, g=2: e_eff is not None and all(
           end >= l5.OPEN or (e_eff - (0 if g == 1 else mc.GEN_DELAY) - 1) * mc.EPOCH > end - mc.SKEW
           for _, end in intervals))], ["test_after_a_breach"])

# 11e. a stored record is scored as Draft 0.7 scored it: by how near in time a breach came
orig_level = mc.record_level
def by_distance(ar, trusted_bits, compromised, operators):
    held = mc.RULES["clean_leg"]
    mc.RULES["clean_leg"] = False
    try:
        return orig_level(ar, trusted_bits, compromised, operators)
    finally:
        mc.RULES["clean_leg"] = held
mutate("a stored record is scored by how near the breach came",
       [(mc, "record_level", by_distance)], ["test_one_rule_for_a_breach"])

# 11f. a breach that has not ended is passed on to the rule for one that has, which has nothing to say of it
mutate("a breach that has not ended leaves a leg clean",
       [(mc, "leg_clean", lambda intervals, established, e_eff, g: all(
           start > established + mc.SPREAD or mc.leg_renewed([(start, end)], e_eff, g)
           for start, end in intervals))], ["test_one_rule_for_a_breach"])

# 11g. a breach touches a record only if it began before the record's one time
orig_clean = mc.leg_clean
mutate("a breach that began while the tickets were being issued is missed",
       [(mc, "leg_clean", lambda intervals, established, e_eff, g: orig_clean(
           [(start, end) for start, end in intervals if start <= established], established, e_eff, g))],
       ["test_one_rule_for_a_breach"])

# 11h. one breach the key has been renewed since is enough, whatever the others
mutate("a leg is clean if any one breach has been answered",
       [(mc, "leg_clean", lambda intervals, established, e_eff, g: not intervals or any(
           orig_clean([i], established, e_eff, g) for i in intervals))], ["test_one_rule_for_a_breach"])

# 11i. the record holds the epoch of its ticket, where it should hold the epoch the generation took effect
orig_ar = mc.build_ar
mutate("a record dates a key from the hour of its ticket",
       [(mc, "build_ar", lambda pid, policy, mode, ih, established, hybrid, kex_bit, rows: orig_ar(
           pid, policy, mode, ih, established, hybrid, kex_bit, [(c, g, e, e, d, s) for c, g, e, _, d, s in rows]))],
       ["test_one_rule_for_a_breach"])

# 12. a centre does not tell devices the version of a site's record
orig_register = l5.Publisher.register
def quiet(self, record, sig, certs=(), validate=None):
    orig_register(self, record, sig, certs, validate)
    self.centre.sites[l5.parse_record(record)["site_id"]]["record_version"] = 0
mutate("a ticket response does not name the version of the site's record",
       [(l5.Publisher, "register", quiet)], ["test_a_changed_site_policy"])

# 12a. a withdrawal withdraws whatever is announced, whichever announcement it names
def loose(self, w):
    d = l5.parse_withdrawal(w)
    cur = self.sites.get(d["site_id"])
    if cur and cur["pending"] and d["identity"] == cur["parsed"]["identity"]:
        cur["pending"] = None
        return
    raise mc.Reject("no such announcement")
mutate("a withdrawal serves against any announcement",
       [(l5.Publisher, "withdraw", loose)], ["test_the_owner_withdraws_a_replacement"])

# 12b. a newer record under the current key withdraws one too
def jumpy(self, record, sig, certs=(), validate=None):
    cur = self.sites.get(l5.parse_record(record)["site_id"])
    before = cur and cur["parsed"]["version"]
    orig_register(self, record, sig, certs, validate)
    if cur and cur["parsed"]["version"] != before:
        cur["pending"] = None
mutate("a newer record withdraws a replacement",
       [(l5.Publisher, "register", jumpy)], ["test_the_owner_withdraws_a_replacement"])

# 12c. when a replacement falls due the centre keeps the old owner's association
orig_publish = l5.Publisher.publish
def inherited(self, witnesses=()):
    kept = dict(self.centre.sites)
    try:
        return orig_publish(self, witnesses)
    finally:
        for site_id, st in kept.items():
            st["record_version"] = self.centre.sites[site_id].get("record_version")
            self.centre.sites[site_id] = st
mutate("a new identity key inherits the old owner's chain at the centre",
       [(l5.Publisher, "publish", inherited)], ["test_a_new_identity_starts_afresh"])

# 12d. a replacement falls due although a break has been declared since it was announced
def regardless(self, witnesses=()):
    self.broken = lambda: False
    try:
        return orig_publish(self, witnesses)
    finally:
        del self.broken
mutate("a replacement falls due while a break is declared",
       [(l5.Publisher, "publish", regardless)], ["test_a_new_identity_starts_afresh"])

# 13. a certificate is checked against the identity key and not against the record's list
mutate("a certificate the record no longer lists still counts",
       [(l5, "online_key", lambda record, cert, now: l5.check_cert(cert, record["identity"], record["site_id"], now))],
       ["test_online_keys"])

# 14. a certificate may live any length of time
orig_cc = l5.check_cert
def long_lived(cert, identity, site_id, now):
    nb, na = struct.unpack(">QQ", cert[50:66])
    if na > nb + l5.CERT_LIFE and l5.verify(identity, "MC1 online cert", cert[:66], cert[66:]) and nb - 300 <= now <= na:
        return cert[18:50]
    return orig_cc(cert, identity, site_id, now)
mutate("a certificate may live longer than 90 days", [(l5, "check_cert", long_lived)], ["test_online_keys"])

# 15. a grant made before the record's floor still counts
def lenient(self, site_id, account):
    cur = self.sites.get(site_id)
    g = cur and cur["grants"].get(account)
    return bool(g and cur["status"] == l5.ACTIVE and mc.Env.now <= g[1])
mutate("a grant the site has voided still counts", [(l5.Publisher, "may_relay", lenient)], ["test_operator_grant"])

# 16. a device takes the policy of the last record it is shown, not the newest
orig_pin = l5.DeviceView.pin
def last_shown(self, site_id, answers, profile, advertised=None):
    out = orig_pin(self, site_id, answers, profile, advertised)
    record = answers[sorted(answers)[-1]][0]
    self._take(l5.parse_record(record), record)
    return out
mutate("a device pins with the record of the last centre, not the newest",
       [(l5.DeviceView, "pin", last_shown)], ["test_pinning"])

# 16a. profile F counts centres, not the operators behind them
orig_centre = l5.Reader._centre
mutate("two centres of one operator pass for two under profile F",
       [(l5.Reader, "_centre", lambda self, cid: dict(orig_centre(self, cid), operator=cid))],
       ["test_a_pin_names_its_profile"])

# 16b. a device that sees two records under one number takes the one it is shown
mutate("two records under one number raise nothing",
       [(l5.DeviceView, "_two_records", lambda self, site_id: None)], ["test_two_records_under_one_number"])

# 16c. a leaf's value may be any length
mutate("a leaf of the site registry may hold a value of any length",
       [(l5, "canonical", lambda reg, key, value: (reg, key, value) in (l5.FIRST, l5.LAST) or reg == l5.SITES and len(key) == 16)],
       ["test_a_leaf_reads_one_way"])

# 17. the policy table reaches the reader and not the endpoint it serves
mutate("a new policy table changes nothing at the device",
       [(l5, "apply_policy", lambda endpoint, table: None)], ["test_policy_table"])

# 18. a manifest is signed by its own keys
def self_signed(self, body, sigs):
    new = l5.parse_manifest(body)
    if new["version"] == self.manifest["version"] + 1 and new["prev"] == mc.H(self.manifest_bytes) \
            and new["issued"] > self.manifest["issued"] and l5.enough(new["gov"], new["threshold"], "MC1 manifest", body, sigs):
        self.parent, self.manifest_bytes, self.manifest = self.manifest, body, new
        return
    return orig_am(self, body, sigs)
mutate("a manifest may be signed by the keys it names", [(l5.Reader, "accept_manifest", self_signed)], ["test_manifest_chain"])

# 19. manifests and policy tables are signed under one label
orig_sign, orig_verify = l5.sign, l5.verify
relabel = lambda label: "MC1 manifest" if label == "MC1 policy" else label
mutate("a manifest and a policy table are signed under one label",
       [(l5, "sign", lambda key, label, m: orig_sign(key, relabel(label), m)),
        (l5, "verify", lambda key, label, m, sig: orig_verify(key, relabel(label), m, sig))],
       ["test_manifest_chain", "test_policy_table"])

# 20. a reader that has seen two snapshots under one number goes on using the centre
orig_as = l5.Reader.accept_snapshot
def forgiving(self, snap, need_witnesses=True):
    try:
        return orig_as(self, snap, need_witnesses)
    finally:
        self.stopped.clear()
mutate("a reader forgets that a centre signed two snapshots",
       [(l5.Reader, "accept_snapshot", forgiving)], ["test_two_snapshots_under_one_number"])

# 21. a reader goes on using what it holds from a centre across a change of manifest
def keeping(self, body, sigs):
    seen = dict(self.seen)
    orig_am(self, body, sigs)
    self.seen = seen
mutate("a reader keeps its snapshots across a change of manifest",
       [(l5.Reader, "accept_manifest", keeping)], ["test_manifest_and_snapshots"])

# 22. a reader that takes a new manifest forgets how far each centre had got
def amnesiac(self, body, sigs):
    orig_am(self, body, sigs)
    self.high = {}
mutate("a reader forgets the numbers it has seen when the manifest changes",
       [(l5.Reader, "accept_manifest", amnesiac)], ["test_manifest_and_snapshots"])


# a witness that never started a centre seals it at nothing, and three such seals start a second history
def seals_all(self, body, sigs):
    old, old_bytes = self.reader.manifest, self.reader.manifest_bytes
    self.reader.accept_manifest(body, sigs)
    self.before = old_bytes
    seals = {}
    for cid in old["centres"]:
        seq, h = self._head(cid)
        seals[cid] = (self.wid, seq, h, l5.sign(self.key, "MC1 seal", mc.H(body) + cid + mc.u64(seq) + h))
    self.open = self._open_at_once()
    return seals
mutate("a witness seals a centre it never started", [(l5.Witness, "take_manifest", seals_all)],
       ["test_the_chain_of_rosters_is_unbroken"])

# a witness drops a centre while it is suspended, so nobody carries its history across a change of roster
mutate("a witness does not start a suspended centre",
       [(l5.Witness, "_named", lambda self, cid: self.reader._centre(cid))], ["test_the_chain_of_rosters_is_unbroken"])


# ---- after the adversarial round (review 8)
# a seal's objections do not reach the new roster
orig_more = l5.parse_seal_more
mutate("the objections in a seal are not heard",
       [(l5, "parse_seal_more", lambda b: dict(orig_more(b), withdrawals=[]))], ["test_what_a_seal_carries"])

# the announcements a seal names are not taken up, so a new roster serves each from nothing
mutate("the announcements in a seal are not taken up",
       [(l5, "parse_seal_more", lambda b: dict(orig_more(b), notices=[]))], ["test_what_a_seal_carries"])

# a witness counts its week from the time the centre wrote on the snapshot
def by_the_centre_s_clock(self, body, sig, leaves, chain=()):
    out = orig_cs(self, body, sig, leaves, chain)
    s = l5.parse_snapshot(body)
    for (cid, site_id), (pending, since, start) in list(self.noticed.items()):
        if cid == s["cid"] and since == mc.Env.now:
            self.noticed[(cid, site_id)] = (pending, s["time"], start)
    return out
mutate("a witness counts its week from the time on the snapshot",
       [(l5.Witness, "countersign", by_the_centre_s_clock)], ["test_a_week_on_the_witness_s_own_clock"])

# a witness knows an announcement by its key alone, so a moved date is the same announcement
mutate("a witness knows an announcement by its key alone",
       [(l5.Witness, "_announcement", staticmethod(lambda e: (e["pending"],))),
        (l5.Witness, "_announced", lambda self, cid, site_id: (lambda seen: seen and (seen[0],))(self.noticed.get((cid, site_id))))],
       ["test_an_announcement_is_a_key_and_a_date"])

# a witness signs again in order to serve what it signed
mutate("a witness signs again to serve a snapshot",
       [(l5.Witness, "latest", lambda self, cid: dict(bytes=self.last[cid]["bytes"], sig=self.last[cid]["sig"],
                                                         wsigs=[self._signed(self.last[cid]["bytes"])]))],
       ["test_a_witness_serves_what_it_signed"])

# a snapshot taken from the roster before is checked under the centre's key in the manifest held
orig_take_head = l5.Witness._take_head
mutate("an inherited snapshot is checked under the centre's new key",
       [(l5.Witness, "_take_head", lambda self, cid, head, vouched=False, counting=True: orig_take_head(self, cid, head, counting=counting))],
       ["test_a_centre_changes_its_key_with_the_roster"])

# a witness that catches up takes a snapshot whatever signature the centre's place holds
mutate("a witness catches up without the centre's signature",
       [(l5.Witness, "_take_head", lambda self, cid, head, vouched=False, counting=True: orig_take_head(self, cid, head, True, counting=counting))],
       ["test_a_witness_signs_what_is_dated_now"])

# one punctual centre hides another's silence
mutate("a centre is overdue only if every centre is",
       [(l5.Reader, "overdue", lambda self, cids: [cid for cid in cids if cid not in self.seen or mc.Env.now > builtin_max(
           x["time"] for x in self.seen.values()) + l5.SNAPSHOT_AGE])], ["test_small_limits"])

# a record may list nine certificates
import inspect
nine = {}
exec(inspect.getsource(l5.parse_record).replace("nc > 8", "nc > 9"), vars(l5), nine)
mutate("a record may list nine certificates", [(l5, "parse_record", nine["parse_record"])], ["test_small_limits"])

# a key that is there is proved absent by its own leaf, shown as the neighbour above
import textwrap
def rewritten(module, fn, old, new):
    """`fn` of `module` with one piece of its source changed."""
    src = textwrap.dedent(inspect.getsource(fn))
    assert src.count(old) == 1, old
    out = {}
    exec(src.replace(old, new), vars(module), out)
    return out[fn.__name__]
mutate("a proof of absence may end on the key itself",
       [(l5, "check_proof", rewritten(l5, l5.check_proof, "if not below < (reg, key) < above:",
                                      "if not below < (reg, key) <= above:"))], ["test_small_limits"])

# one answer with another record of the entry's own number is taken
mutate("a device takes another record of the entry's number",
       [(l5.DeviceView, "pin", rewritten(l5, l5.DeviceView.pin, 'r["version"] <= e["version"]', 'r["version"] < e["version"]'))],
       ["test_small_limits"])

# a site takes whatever epoch a centre reports that its own clock has reached when the answer comes
finish = "if accepted not in (attempt[\"epoch\"] - 1, attempt[\"epoch\"]):"
mutate("a site bounds the epoch by its clock when the answer comes",
       [(mc.Site, "component_finish", rewritten(mc, mc.Site.component_finish, finish,
                                                "if accepted > self.now() // EPOCH + 1:"))],
       ["test_the_epoch_a_key_took_effect"])

# a site allows the epoch after the one its request names
mutate("a site allows the epoch after its request's",
       [(mc.Site, "component_finish", rewritten(mc, mc.Site.component_finish, finish,
                                                "if accepted not in (attempt[\"epoch\"] - 1, attempt[\"epoch\"], attempt[\"epoch\"] + 1):"))],
       ["test_the_epoch_a_key_took_effect"])

# a later generation is checked as a first one is, without the delay
mutate("a site forgets the delay of a later generation",
       [(mc.Site, "component_finish", rewritten(mc, mc.Site.component_finish,
                                                'accepted = e_eff - (0 if st["SC"] is None else GEN_DELAY)', "accepted = e_eff"))],
       ["test_the_epoch_a_key_took_effect"])

# a centre takes a first request whatever epoch it names
mutate("a centre takes a first request in any epoch",
       [(mc.Centre, "handle_site_activate", rewritten(mc, mc.Centre.handle_site_activate,
                                                      "and struct.unpack(\">I\", req[70:74])[0] not in (e_now, e_now + 1):", "and False:"))],
       ["test_the_epoch_a_key_took_effect"])

# a witness compares the snapshot it signs with the last it checked, across whatever lies between
mutate("a witness compares across a gap",
       [(l5.Witness, "_between", lambda self, cid, last, s, chain: [])], ["test_a_witness_checks_every_step"])

# a witness keeps the notice it took from a snapshot it went on to refuse
mutate("a witness learns from a snapshot it refused",
       [(l5.Witness, "countersign", rewritten(l5, l5.Witness.countersign, "self.noticed, self.withdrawn, self.settled = noticed, objections, settled   #",
                                                    "self.withdrawn = objections   #"))],
       ["test_a_witness_signs_what_is_dated_now"])

# an objection that came in a seal is dropped unless the registry the new witness starts from shows its signer
def checked_at_once(self, cid, w, shown=None):
    try:
        self.hear_withdrawal(cid, w)
    except mc.Reject:
        pass
mutate("an objection in a seal is checked against the starting registry",
       [(l5.Witness, "_keep_objection", checked_at_once)], ["test_an_objection_outlives_the_registry_it_was_checked_against"])

# an objection has force whoever signed it
mutate("an objection has force whoever signed it",
       [(l5.Witness, "_objected", lambda self, cid, site_id, e: (cid, site_id, e["pending"], e["pending_from"]) in self.withdrawn)],
       ["test_what_a_seal_carries"])

# ---- after the second review of the repairs (review 9)
# an objection is filed under its announcement alone, and the first one filed is the one consulted
def consulted(self, cid, site_id, e):
    w = self.withdrawn.get((cid, site_id, e["pending"], e["pending_from"]))
    return w is not None and l5.identity_hash(l5.parse_withdrawal(w)["identity"]) == e["identity_hash"]
mutate("an objection is filed without the key that signed it",
       [(l5.Witness, "_filed", staticmethod(lambda cid, d: (cid, d["site_id"], d["pending"], d["pending_from"]))),
        (l5.Witness, "_objected", consulted)], ["test_what_a_seal_cannot_do"])

# a seal may name a site twice, and is counted as often
mutate("a seal may name a site twice",
       [(l5, "parse_seal_more", rewritten(l5, l5.parse_seal_more, "if named != sorted(set(named)):", "if named != sorted(named):"))],
       ["test_what_a_seal_cannot_do"])

# a seal may carry one objection twice
mutate("a seal may carry an objection twice",
       [(l5, "parse_seal_more", rewritten(l5, l5.parse_seal_more, "if withdrawals != sorted(set(withdrawals)):",
                                          "if withdrawals != sorted(withdrawals):"))], ["test_what_a_seal_cannot_do"])

# a notice counts whatever registry the witness that sent it had checked
mutate("a notice counts from a witness that had not checked the registry",
       [(l5.Witness, "begin", rewritten(l5, l5.Witness.begin, 'if k["checked"][0] >= at[0]', "if True"))],
       ["test_what_a_seal_cannot_do"])

# a notice counts from the earliest time any one seal names
mutate("a notice counts from the earliest time a seal names",
       [(l5.Witness, "begin", rewritten(l5, l5.Witness.begin, "min(Env.now, times[need - 1] + SKEW)",
                                        "min(Env.now, times[0] + SKEW)"))], ["test_what_a_seal_carries"])

# a new witness takes a time for a notice that lies ahead of its own clock
mutate("a notice may start after the witness that takes it over",
       [(l5.Witness, "begin", rewritten(l5, l5.Witness.begin, "min(Env.now, times[need - 1] + SKEW)",
                                        "times[need - 1] + SKEW"))], ["test_what_a_seal_cannot_do"])

# a seal that cannot be read is counted among the seals all the same
mutate("a seal that cannot be read is counted",
       [(l5.Witness, "begin", rewritten(l5, l5.Witness.begin, "except Reject:\n" + " " * 16 + "continue",
                                        "except Reject:\n" + " " * 16 + "pass"))], ["test_what_a_seal_carries"])

# a new witness starts from what the seals name, whatever the roster before signed
mutate("a new witness ignores what the roster before signed",
       [(l5.Witness, "begin", rewritten(l5, l5.Witness.begin,
                                        "at = max(at, self._signed_before(parent, need, top, snapshots, bodies))", "pass"))],
       ["test_where_a_new_witness_starts"])

# one signature of the roster before is enough to start from
mutate("one old signature is enough to start from",
       [(l5.Witness, "_signed_before", rewritten(l5, l5.Witness._signed_before, "if need <= len(signed) and", "if 1 <= len(signed) and"))],
       ["test_where_a_new_witness_starts"])

# a snapshot off the history the seals end on counts as signed
mutate("a signed snapshot off the sealed history is started from",
       [(l5.Witness, "_signed_before", rewritten(l5, l5.Witness._signed_before,
                                                 'and self._ancestors(top, [(b["seq"], b["hash"])], bodies):', ":"))],
       ["test_where_a_new_witness_starts"])

# a witness that catches up goes on counting what it counted before the gap
mutate("a witness that catches up keeps its count",
       [(l5.Witness, "catch_up", rewritten(l5, l5.Witness.catch_up,
                                           "self.noticed = {k: v for k, v in self.noticed.items() if k[0] != cid}", "pass"))],
       ["test_a_clock_that_starts_again"])

# a catch-up that is refused has already forgotten
mutate("a refused catch-up forgets what was counted",
       [(l5.Witness, "catch_up", rewritten(l5, l5.Witness.catch_up, "self.noticed, self.withdrawn, self.settled = noticed, objections, settled",
                                               "self.withdrawn = objections"))],
       ["test_a_clock_that_starts_again"])

# a witness counts what it starts with from the beginning of time
mutate("a registry taken over is counted from the beginning of time",
       [(l5.Witness, "_take_head", rewritten(l5, l5.Witness._take_head,
                                             'self.noticed[(cid, site_id)] = (e["pending"], Env.now, e["pending_from"])',
                                             'self.noticed[(cid, site_id)] = (e["pending"], 0, e["pending_from"])'))],
       ["test_a_clock_that_starts_again"])

# an announcement may be due a second short of a waiting period after the snapshot that shows it
mutate("an announcement may be due a second short of a week",
       [(l5.Witness, "_identities", rewritten(l5, l5.Witness._identities, "floor = time + WAIT", "floor = time + WAIT - 1"))],
       ["test_a_clock_that_starts_again"])

# the period an announcement must run is counted from the last snapshot the witness signed
mutate("a week is counted from the last snapshot signed",
       [(l5.Witness, "_identities", rewritten(l5, l5.Witness._identities,
                                              'if RULES5["witness_clock"] and not (RULES5["fresh_clock"] and RULES5["every_step"]):',
                                              'if RULES5["witness_clock"]:'))], ["test_a_clock_that_starts_again"])

# a witness serves the centre's signature as it was handed it, unchecked
mutate("a witness serves a signature it did not check",
       [(l5.Witness, "_take_head", rewritten(l5, l5.Witness._take_head, 'sig=None if vouched else head["sig"]', 'sig=head["sig"]'))],
       ["test_a_witness_serves_what_it_signed"])

# asked to sign again, a witness keeps the signature it held and not the one it has just checked
mutate("a witness asked again keeps the signature it held",
       [(l5.Witness, "countersign", rewritten(l5, l5.Witness.countersign, 'self.last[cid]["sig"] = sig', "pass"))],
       ["test_a_witness_serves_what_it_signed"])

# a site goes on building requests for two hours after a component arrives
begin = mc.Site.component_begin
mutate("a site builds requests for two hours after a component arrives",
       [(mc.Site, "component_begin", rewritten(mc, begin, 'live = self.now() // EPOCH <= act["asked"] // EPOCH + 1',
                                               'live = self.now() <= act["since"] + COMPONENT_LIFE + EPOCH'))],
       ["test_when_a_component_was_asked_for"])

# a site builds a request two epochs after the one its component was asked for in
mutate("a site builds a request two epochs after the asking",
       [(mc.Site, "component_begin", rewritten(mc, begin, 'live = self.now() // EPOCH <= act["asked"] // EPOCH + 1',
                                               'live = self.now() // EPOCH <= act["asked"] // EPOCH + 2'))],
       ["test_when_a_component_was_asked_for"])

# a component may arrive two epochs after it was asked for
mutate("a component may arrive two epochs after the asking",
       [(mc.Site, "component_begin", rewritten(mc, begin, "if self.now() // EPOCH > asked // EPOCH + 1:",
                                               "if self.now() // EPOCH > asked // EPOCH + 2:"))],
       ["test_when_a_component_was_asked_for"])

# a site counts from when a component arrived, whatever the operator says of when it was asked for
mutate("a site counts from when a component arrived",
       [(mc.Site, "component_begin", rewritten(mc, begin, "if asked is None:", "if True:"))],
       ["test_when_a_component_was_asked_for"])

# on the TLS path a site counts from when the reply came, and not from when it asked
mutate("a site counts from the centre's reply, not from its own request",
       [(mc.Site, "component_begin", rewritten(mc, begin, "asked = self._asked(cid, request) if path == 1 else self.now()",
                                               "asked = self.now()"))], ["test_when_a_component_was_asked_for"])

# a site takes an operator's time up to a waiting period ahead of its own clock
mutate("a site takes a time of asking far ahead of its clock",
       [(mc.Site, "component_begin", rewritten(mc, begin, "if asked > self.now() + SKEW:", "if asked > self.now() + 7 * 86400:"))],
       ["test_when_a_component_was_asked_for"])

# ---- who runs a centre comes from the manifest held (D12 of the implementations' findings)
RUNS = ["test_a_manifest_names_who_runs_a_centre"]
mutate("a device is not told who runs a centre", [(l5, "apply_manifest", lambda endpoint, manifest: None)], RUNS)
mutate("a device keeps the operators of the manifest it started from",
       [(l5.DeviceView, "accept_manifest", lambda self, body, sigs: l5.Reader.accept_manifest(self, body, sigs))], RUNS)
mutate("every centre is its own operator's",
       [(l5, "apply_manifest", lambda endpoint, manifest: setattr(endpoint, "operators", {cid: cid for cid in manifest["centres"]}))], RUNS)

# What the key centre found in Draft 0.8.
mutate("an announcement may name the identity key already held",
       [(l5.Publisher, "replace_identity", rewritten(l5, l5.Publisher.replace_identity,
                                                    'if r["identity"] == cur["parsed"]["identity"]:', "if False:"))],
       ["test_identity_replacement"])
mutate("an announcement may be dated ahead",
       [(l5.Publisher, "replace_identity", rewritten(l5, l5.Publisher.replace_identity,
                                                    'if r["issued"] > Env.now + SKEW:', "if False:"))],
       ["test_identity_replacement"])
mutate("an entry dates the validation of a new key from the day it took the name",
       [(l5.Publisher, "publish", rewritten(l5, l5.Publisher.publish, 'validated=p.get("validated", Env.now)', "validated=Env.now"))],
       ["test_a_new_identity_starts_afresh"])
mutate("an entry keeps the method by which the old key was validated",
       [(l5.Publisher, "publish", rewritten(l5, l5.Publisher.publish, 'method=p.get("method", cur["method"])', 'method=cur["method"]'))],
       ["test_a_new_identity_starts_afresh"])
mutate("a centre issues a ticket for a site it holds suspended",
       [(l5.Publisher, "suspended", lambda self, site_id: False)], ["test_a_suspended_site"])


# ------------------------------------------------------------------ the tenth review
W = l5.Witness
mutate("an objection is never spent",
       [(W, "_spend", lambda self, cid, registry: None)], ["test_an_objection_is_to_what_a_registry_shows"])
mutate("an objection is spent before the witness reaches the head it started under",
       [(W, "_spend", rewritten(l5, W._spend, 'if registry["seq"] < self.floor.get(cid, (0, Z64))[0] and not RULES5["bare_seal"]:', "if False:"))],
       ["test_an_objection_outlives_the_registry_it_was_checked_against"])
mutate("an objection in a seal is kept whatever the head shows",
       [(W, "_keep_objection", rewritten(l5, W._keep_objection, "if shown is not None:", "if False:"))],
       ["test_an_objection_is_to_what_a_registry_shows"])
mutate("an objection is matched to an announcement whoever signed it",
       [(W, "_shows", staticmethod(lambda sites, key: sites.get(key[1]) is not None and (
           sites[key[1]]["pending"], sites[key[1]]["pending_from"]) == key[3:]))],
       ["test_an_objection_is_to_what_a_registry_shows"])
mutate("a witness takes an objection to the key announced, under any date",
       [(W, "hear_withdrawal", rewritten(l5, W.hear_withdrawal,
                                         'not self._shows(self.last[cid]["sites"], named)',
                                         'e["pending"] != d["pending"]'))], ["test_an_objection_is_to_what_a_registry_shows"])
mutate("an objection that names no key is taken for a site with nothing announced",
       [(W, "_shows", staticmethod(rewritten(l5, W._shows, 'e["pending"] != Z32 and ', "")))],
       ["test_an_objection_is_to_what_a_registry_shows"])
mutate("a witness signs a registry that shows one announcement too many",
       [(W, "_bounded", staticmethod(rewritten(l5, W._bounded, "> MAX_ANNOUNCED", "> MAX_ANNOUNCED + 1")))],
       ["test_an_objection_is_to_what_a_registry_shows"])
mutate("a witness refuses a registry that shows as many announcements as it may",
       [(W, "_bounded", staticmethod(rewritten(l5, W._bounded, "> MAX_ANNOUNCED", ">= MAX_ANNOUNCED")))],
       ["test_an_objection_is_to_what_a_registry_shows"])
mutate("a centre counts a second announcement for one site as one more",
       [(l5.Publisher, "replace_identity", rewritten(l5, l5.Publisher.replace_identity,
                                                    'if RULES5["spent_objection"] and cur["pending"] is None \\',
                                                    'if RULES5["spent_objection"] and True \\'))],
       ["test_an_objection_is_to_what_a_registry_shows"])
mutate("an objection stops no change on a step the witness does not sign",
       [(W, "_take", rewritten(l5, W._take, 'self._identities(cid, last, sites, s["time"], signing)',
                               'self._identities(cid, last, sites, s["time"], signing) if signing else None'))],
       ["test_a_snapshot_nobody_signed", "test_a_witness_checks_every_step"])
mutate("a roster goes on from a head the centre is not shown to have signed",
       [(W, "_counted", rewritten(l5, W._counted, "if top not in (mine, (0, Z64)) and not signed(top):", "if False:"))],
       ["test_one_seal_stops_nobody"])
mutate("one seal at a head is enough where the centre's signature cannot be checked",
       [(W, "_counted", rewritten(l5, W._counted, "for head in good.values()) < need:", "for head in good.values()) < 1:"))],
       ["test_one_seal_stops_nobody"])
mutate("a head whose signature cannot be checked is never taken",
       [(W, "_counted", rewritten(l5, W._counted, "for head in good.values()) < need:", "for head in good.values()) < 99:"))],
       ["test_a_centre_changes_its_key_with_the_roster"])
mutate("a seal that lies after the head is counted under it",
       [(W, "_counted", rewritten(l5, W._counted, "counted = {wid for wid in good if self._ancestors(top, named(wid), bodies)}",
                                  "counted = set(good)"))], ["test_one_seal_stops_nobody"])
mutate("a centre that signed two histories is started on one of them",
       [(W, "_counted", rewritten(l5, W._counted, "if any(signed(head) and history.get(head[0], head[1]) != head[1]", "if any(False"))],
       ["test_one_seal_stops_nobody", "test_a_roster_changes"])
mutate("a witness that has signed can be started again",
       [(W, "begin", rewritten(l5, W.begin, 'RULES5["start_again"] and cid not in self.signed', 'RULES5["start_again"]'))],
       ["test_a_witness_started_twice"])
mutate("a second start moves a witness back",
       [(W, "_go_on", rewritten(l5, W._go_on, "if at[0] > held:", "if at[0] != held:"))], ["test_a_witness_started_twice"])
mutate("a witness signs again a snapshot one older than where the roster stopped",
       [(W, "countersign", rewritten(l5, W.countersign, 's["seq"] < self.floor.get(cid, (0, Z64))[0]',
                                     's["seq"] < self.floor.get(cid, (0, Z64))[0] - 1'))], ["test_signing_again"])
mutate("an operator's device names the time its request was answered",
       [(mc.Device, "response", rewritten(mc, mc.Device.response, 's["built"] if RULES["asked_request"] else Env.now', "Env.now"))],
       ["test_the_time_of_a_request"])
mutate("a site takes the time of its newest request for any reply",
       [(mc.Site, "_asked", rewritten(mc, mc.Site._asked, 'if request is not None and RULES["asked_request"]:', "if False:"))],
       ["test_the_time_of_a_request"])

# ---- the eleventh review: a seal that says where its witness stopped, the registry signed, the last call
P5 = l5.Publisher
mutate("a seal carries what its witness heard and counted",
       [(W, "_knows", rewritten(l5, W._knows, 'if RULES5["bare_seal"]:', "if False:"))], ["test_what_a_seal_says"])
mutate("a seal that says more is counted",
       [(W, "begin", rewritten(l5, W.begin, 'if k is not None and (k["notices"] or k["withdrawals"]):',
                               "if False:"))], ["test_what_a_seal_says"])
mutate("a new witness compares from the newest snapshot one seal names",
       [(W, "_go_on", rewritten(l5, W._go_on, "at = checked[q - 1] if 0 < q <= len(checked) else (0, Z64)",
                                "at = checked[0] if checked else (0, Z64)"))], ["test_a_roster_hands_over_where_it_stopped"])
mutate("a new witness compares from the snapshot one fewer than a quorum name",
       [(W, "_go_on", rewritten(l5, W._go_on, "at = checked[q - 1] if 0 < q <= len(checked) else (0, Z64)",
                                "at = checked[q - 2] if 1 < q <= len(checked) else (0, Z64)"))], ["test_a_roster_hands_over_where_it_stopped"])
mutate("a quorum's signatures on a snapshot move no witness to it",
       [(W, "_go_on", rewritten(l5, W._go_on, "at = max(at, self._signed_before(parent, max(q, 1), top, snapshots, bodies))", "pass"))],
       ["test_a_roster_hands_over_where_it_stopped"])
mutate("one signature of the roster before moves a witness",
       [(W, "_go_on", rewritten(l5, W._go_on, "self._signed_before(parent, max(q, 1), top, snapshots, bodies)",
                                "self._signed_before(parent, 1, top, snapshots, bodies)"))], ["test_a_call_outlives_its_roster", "test_a_roster_hands_over_where_it_stopped"])
mutate("a witness that signed before is never moved at a start",
       [(W, "_go_on", rewritten(l5, W._go_on, "if at[0] > held:", "if at[0] > held and cid not in self.last:"))], ["test_a_roster_hands_over_where_it_stopped"])
mutate("a witness moved at a start keeps the count it had",
       [(W, "_go_on", rewritten(l5, W._go_on, "self.noticed = {k: v for k, v in self.noticed.items() if k[0] != cid}", "pass"))],
       ["test_a_call_that_finds_no_quorum"])           # (as the eleventh review left it: now a new manifest has cleared it already)
mutate("a witness moved at a start keeps the last call it had signed",
       [(W, "_go_on", rewritten(l5, W._go_on, "self.settled = {k for k in self.settled if k[0] != cid}", "pass"))], ["test_what_a_start_keeps"])
mutate("a witness counts from the start, and not from its first signature",
       [(W, "_go_on", rewritten(l5, W._go_on, "self._take_head(cid, base[0], vouched=True, counting=False)",
                                "self._take_head(cid, base[0], vouched=True)"))], ["test_what_a_seal_says"])
mutate("a witness that caught up keeps the last call it had signed",
       [(W, "catch_up", rewritten(l5, W.catch_up, "self.settled = {k for k in self.settled if k[0] != cid}", "pass"))], ["test_what_a_start_keeps"])
mutate("an objection is kept by a witness moved to a registry that does not show it",
       [(W, "_spend", rewritten(l5, W._spend, ' and not RULES5["bare_seal"]:', ":"))], ["test_a_roster_hands_over_where_it_stopped", "test_what_a_start_keeps"])
mutate("a witness serves a snapshot it has not signed",
       [(W, "latest", rewritten(l5, W.latest, 'if RULES5["bare_seal"] and "wsig" not in last:', "if False:"))], ["test_what_a_seal_says"])
mutate("a centre keeps its dates under a new manifest",
       [(P5, "learn", rewritten(l5, P5.learn, 'p["again"] = True', "pass"))], ["test_a_new_roster_counts_for_itself"])
mutate("a centre announces again what has already had its date",
       [(P5, "learn", rewritten(l5, P5.learn, 'and Env.now < p["start"]:', ":"))], ["test_a_call_that_finds_no_quorum"])
mutate("a centre takes a call to the roster before for a call to this one",
       [(P5, "learn", rewritten(l5, P5.learn, 'p.pop("call", None)', "pass"))], ["test_a_call_that_finds_no_quorum"])
mutate("a centre announces again when it is handed the manifest it holds",
       [(P5, "learn", rewritten(l5, P5.learn, "if manifest[0] != self.manifest[0]:", "if True:"))], ["test_a_new_roster_counts_for_itself"])

mutate("a witness signs a registry that shows what its owner objected to",
       [(W, "_sign_for", rewritten(l5, W._sign_for, "self._stands(cid, sites)", "pass"))], ["test_an_objection_is_to_the_registry_signed"])
mutate("an objection stops only a registry that still shows the announcement",
       [(W, "_stands", rewritten(l5, W._stands, ' or e["identity_hash"] == key[-2])', ")"))], ["test_an_objection_is_to_the_registry_signed"])
mutate("an objection stops only a registry that shows the key in place",
       [(W, "_stands", rewritten(l5, W._stands, "(self._shows(sites, key) or ", "(False or "))], ["test_an_objection_is_to_the_registry_signed"])
mutate("an objection is kept when the centre has given way",
       [(W, "_sign_for", rewritten(l5, W._sign_for, "del self.withdrawn[key]", "pass"))], ["test_an_objection_is_to_the_registry_signed"])
mutate("an objection is spent by a snapshot the witness passed over",
       [(W, "_take", rewritten(l5, W._take, 'if not RULES5["signed_registry"]:\n', "if True:\n"))], ["test_an_objection_is_to_the_registry_signed"])
mutate("a first signature under a new manifest is asked nothing",
       [(W, "countersign", rewritten(l5, W.countersign,
                                     'if "wsig" not in self.last[cid] and (RULES5["signed_registry"] or RULES5["last_call"]):', "if False:"))],
       ["test_an_objection_is_to_the_registry_signed"])
mutate("a first signature under a new manifest starts no count",
       [(W, "countersign", rewritten(l5, W.countersign, 'self._count(cid, self.last[cid]["sites"])', "pass"))], ["test_what_a_seal_says"])
mutate("a refused first signature leaves its count behind",
       [(W, "countersign", rewritten(l5, W.countersign, """            except Reject:
                self.noticed, self.withdrawn, self.settled = noticed, objections, settled
                raise
        self.last""", """            except Reject:
                raise
        self.last"""))], ["test_an_objection_is_to_the_registry_signed"])

mutate("a witness signs past an announcement's date before it has counted a week",
       [(W, "_sign_for", rewritten(l5, W._sign_for, 'raise Reject("this witness has not seen the announcement for a waiting period")', "pass"))],
       ["test_the_last_call"])
mutate("a snapshot dated at the date is a last call",
       [(W, "_sign_for", rewritten(l5, W._sign_for, 'time <= e["pending_from"]', 'time < e["pending_from"]'))], ["test_the_last_call"])
mutate("a witness that signed the last call still takes an objection",
       [(W, "_sign_for", rewritten(l5, W._sign_for, 'self.settled.add((cid, site_id, e["pending"], e["pending_from"]))', "pass"))], ["test_the_last_call"])
mutate("an objection is taken after the last call",
       [(W, "hear_withdrawal", rewritten(l5, W.hear_withdrawal,
                                         'if RULES5["last_call"] and (cid, d["site_id"], d["pending"], d["pending_from"]) in self.settled:',
                                         "if False:"))], ["test_the_last_call"])
mutate("a last call stands after the registry stops showing the announcement",
       [(W, "_count", rewritten(l5, W._count, 'self.settled -= {k for k in self.settled if k[:2] == (cid, site_id) and k[2:] != (e["pending"], e["pending_from"])}',
                                "pass"))], ["test_what_a_start_keeps"])
mutate("a witness that took over a call counts again before it signs one",
       [(W, "_sign_for", rewritten(l5, W._sign_for, '(cid, site_id, e["pending"], e["pending_from"]) not in self.settled and not (', "True and not ("))],
       ["test_a_call_outlives_its_roster"])
mutate("a witness tells a centre of no objection it holds",
       [(W, "objection", lambda self, cid, site_id: None)], ["test_the_last_call"])
mutate("a centre makes a change without a last call",
       [(P5, "publish", rewritten(l5, P5.publish, 'elif p and Env.now >= p["start"] and not self._called(p):', "elif False:"))], ["test_the_last_call"])
mutate("a centre takes a snapshot dated at the date for a last call",
       [(P5, "_called", rewritten(l5, P5._called, 'parse_snapshot(x["bytes"])["time"] > p["start"]', 'parse_snapshot(x["bytes"])["time"] >= p["start"]'))],
       ["test_the_last_call"])
mutate("a centre takes fewer than a quorum for a last call",
       [(P5, "_called", rewritten(l5, P5._called, 'signed(x) >= m["quorum"]', 'signed(x) >= m["quorum"] - 1'))], ["test_the_last_call"])
mutate("a centre counts a call the roster before signed",
       [(P5, "_called", rewritten(l5, P5._called, "witness_message(self.manifest[0], x[\"bytes\"]), sig)", "witness_message(self.manifest[0], x[\"bytes\"]), sig) or True"))],
       ["test_a_call_outlives_its_roster"])

mutate("a witness that starts after a last call does not pass the change",
       [(W, "_identities", rewritten(l5, W._identities, 'called = RULES5["last_call"] and ', "called = False and "))], ["test_a_call_outlives_its_roster"])
mutate("a call is taken over on one signature",
       [(W, "_called_by", rewritten(l5, W._called_by, 'not 0 < roster["quorum"] <= len(signed)', "not 0 < len(signed)"))], ["test_a_call_outlives_its_roster"])
mutate("a snapshot before the date is taken over as a call",
       [(W, "_called_by", rewritten(l5, W._called_by, 'or b["time"] <= e["pending_from"]', "or False"))], ["test_a_new_roster_counts_for_itself"])
mutate("a call on another history is taken over",
       [(W, "_called_before", rewritten(l5, W._called_before, 'and self._ancestors(mine, [(b["seq"], b["hash"])], bodies):', ":"))],
       ["test_a_call_outlives_its_roster"])
mutate("a call is taken over for an announcement the registry no longer shows",
       [(W, "_called_by", rewritten(l5, W._called_by, "or now is None or self._announcement(now) != self._announcement(e):", "or False:"))],
       ["test_what_a_start_keeps"])
mutate("a witness that takes over a call keeps its objection to it",
       [(W, "_called_by", rewritten(l5, W._called_by, "del self.withdrawn[key]", "pass"))], ["test_a_call_outlives_its_roster"])
mutate("a call is taken over from signatures under the manifest held",
       [(W, "_called_before", rewritten(l5, W._called_before, "self._called_by(cid, x, parent, self.before)", "self._called_by(cid, x, parent, self.reader.manifest_bytes)"))],
       ["test_a_call_outlives_its_roster"])

# ---- one request for one reply, a declared break, a centre not in use, a request made again
ONE, BROKEN, UNUSED, AGAIN = "test_one_request_one_reply", "test_a_declared_break", "test_a_centre_not_in_use", "test_a_request_made_again"
mutate("a site keeps a request after its reply has come",
       [(mc.Site, "_asked", rewritten(mc, mc.Site._asked, 'return times.pop(H(request)) if RULES["held_request"] else times[H(request)]',
                                      "return times[H(request)]"))], [ONE])
mutate("a site keeps the one request it held after its reply has come",
       [(mc.Site, "_asked", rewritten(mc, mc.Site._asked, "return times.pop(next(iter(times)))", "return times[next(iter(times))]"))], [ONE])
mutate("a site waits on a change that its own clock says has come",
       [(mc.Site, "component_request", rewritten(mc, mc.Site.component_request,
                                                 "step_site_chain(st, self.site_id, self.now() // EPOCH, keep_prev=True)", "pass"))], [ONE])
STOPS, SAYS, KEYS = "test_one_seal_stops_nobody", "test_what_a_seal_says", "test_a_centre_changes_its_key_with_the_roster"
mutate("a second snapshot the centre signed is looked for under the head's own number only",
       [(l5.Witness, "_counted", rewritten(l5, l5.Witness._counted, "while (seq, h) in by and seq > 0:", "while False:"))], [STOPS])
mutate("a witness's own head needs the centre's signature shown again",
       [(l5.Witness, "_counted", rewritten(l5, l5.Witness._counted, "if top not in (mine, (0, Z64)) and not signed(top):",
                                           "if top != (0, Z64) and not signed(top):"))], [KEYS])
mutate("of two seals of one witness that differ, the later counts",
       [(l5.Witness, "begin", rewritten(l5, l5.Witness.begin, "twice.add(wid) ", "pass "))], [SAYS])
mutate("a seal that says more unseats the one its witness gave before",
       [(l5.Witness, "begin", rewritten(l5, l5.Witness.begin, "continue                             # a seal says where its witness stopped, and no more: this one was not given",
                                        "knows.pop(wid, None); continue"))], [SAYS])
mutate("a witness asks the second of two histories for the hash it gives the manifest",
       [(l5.Witness, "countersign", rewritten(l5, l5.Witness.countersign, 'if not verify(c["key"], "MC1 snapshot", body, sig):',
                                              'if s["manifest_hash"] != H(self.reader.manifest_bytes) and s["manifest_version"] == m["version"] or not verify(c["key"], "MC1 snapshot", body, sig):'))],
       ["test_a_witness_that_is_shown_two_histories"])
# the outside review of the rebuilt hand-over
SMALLER, HONOURED, WORD = "test_a_smaller_roster_counts_for_itself", "test_an_objection_the_centre_honoured", "test_a_catch_up_is_at_the_operator_s_word"
mutate("a witness keeps what its own signature settled across a manifest",
       [(l5.Witness, "take_manifest", rewritten(l5, l5.Witness.take_manifest, "self.settled = set()", "pass"))], [SMALLER])
mutate("a quorum's call ends an objection only under the date called",
       [(l5.Witness, "_called_by", rewritten(l5, l5.Witness._called_by, '(lambda k: True) if RULES5["called_key"] else (lambda k: k[-1] == e["pending_from"])',
                                             '(lambda k: k[-1] == e["pending_from"])'))], [HONOURED])
mutate("a witness catches up at anybody's sending",
       [(l5.Witness, "catch_up", rewritten(l5, l5.Witness.catch_up, 'if RULES5["operators_word"] and cid not in self.word:', "if False:"))], [WORD])
mutate("the operator's word for one centre serves another",
       [(l5.Witness, "catch_up", rewritten(l5, l5.Witness.catch_up, 'if RULES5["operators_word"] and cid not in self.word:',
                                           'if RULES5["operators_word"] and not self.word:'))], [WORD])
mutate("the operator's word is good for every catch-up after",
       [(l5.Witness, "catch_up", rewritten(l5, l5.Witness.catch_up, "self.word.discard(cid)", "pass"))], [WORD])
mutate("a catch-up that is refused spends the operator's word",
       [(l5.Witness, "catch_up", rewritten(l5, l5.Witness.catch_up, 'raise Reject("too few witnesses")',
                                           'raise [self.word.discard(cid), Reject("too few witnesses")][1]'))], [WORD])
mutate("the operator's word ends with the manifest",
       [(l5.Witness, "take_manifest", rewritten(l5, l5.Witness.take_manifest, "self.settled = set()", "self.settled = set(); self.word = set()"))], [WORD])
STANDS = "test_a_call_stands_for_an_hour"
mutate("a centre gives up on a call in its next snapshot, however soon",
       [(l5.Publisher, "publish", rewritten(l5, l5.Publisher.publish, 'if not RULES5["standing_call"] or Env.now >= called + CALL_STANDS:', "if True:"))], [STANDS])
mutate("a centre leaves a call standing a second longer than the hour",
       [(l5.Publisher, "publish", rewritten(l5, l5.Publisher.publish, "Env.now >= called + CALL_STANDS:", "Env.now > called + CALL_STANDS:"))], [STANDS])
mutate("a centre never gives up on a call",
       [(l5.Publisher, "publish", rewritten(l5, l5.Publisher.publish, 'if not RULES5["standing_call"] or Env.now >= called + CALL_STANDS:', "if False:"))],
       [STANDS, "test_a_call_that_finds_no_quorum"])
BEGINS = "test_where_a_reader_begins"
mutate("a reader begins from a manifest numbered 1 that names another",
       [(l5.Reader, "__init__", rewritten(l5, l5.Reader.__init__, 'self.manifest["version"] == 1 and self.manifest["prev"] != Z64', "False"))], [BEGINS])
mutate("a reader begins from a later manifest that names none",
       [(l5.Reader, "__init__", rewritten(l5, l5.Reader.__init__, 'self.manifest["version"] != 1 and self.manifest["prev"] == Z64', "False"))], [BEGINS])
GIVES = "test_what_a_site_gives_up_on"
BEGIN = mc.Site.component_begin
mutate("a site takes the reply to another request for the component it has in hand",
       [(mc.Site, "component_begin", rewritten(mc, BEGIN, 'if RULES["held_request"] and act is not None and request is not None and H(request) in self.asked.get(cid, {}):',
                                               "if False:"))], [ONE])
mutate("a site keeps the request of a reply it refused with a component in hand",
       [(mc.Site, "component_begin", rewritten(mc, BEGIN, "del self.asked[cid][H(request)]", "pass"))], [ONE])
mutate("a site takes a component while it waits on a change",
       [(mc.Site, "component_begin", rewritten(mc, BEGIN, 'if st["change"] is not None:', "if False:"))], [ONE, GIVES])
mutate("a site takes an operator's component while it waits on a change",
       [(mc.Site, "component_begin", rewritten(mc, BEGIN, 'if st["change"] is not None:', 'if st["change"] is not None and path == 1:'))], [GIVES])
mutate("a site refuses a component for a change that its own clock says has come",
       [(mc.Site, "component_begin", rewritten(mc, BEGIN, "step_site_chain(st, self.site_id, self.now() // EPOCH, keep_prev=True)    # a change that has come is not waited on",
                                               "pass"))], [GIVES])
mutate("bit 15 is trusted where a table sets it",
       [(l5, "trusted_of", rewritten(l5, l5.trusted_of, '& 0x7FFF', '& 0xFFFF'))], [BROKEN])
mutate("a table that declares a break is taken at its word for what it trusts",
       [(l5, "trusted_of", rewritten(l5, l5.trusted_of, 'return 0 if table["flags"] & BREAK else', "return"))], [BROKEN])
mutate("a site is not told that a break is declared",
       [(l5, "apply_policy", rewritten(l5, l5.apply_policy, 'endpoint.broken = bool(table["flags"] & BREAK)', "endpoint.broken = False"))], [BROKEN])
mutate("a suspended centre is one a site still uses",
       [(l5, "apply_manifest", rewritten(l5, l5.apply_manifest, 'if c["status"] != ACTIVE}', "if False}"))], [UNUSED])
mutate("a centre a reader stopped using is one its site still uses",
       [(l5, "apply_manifest", rewritten(l5, l5.apply_manifest, " | set(stopped)", ""))], [UNUSED])
mutate("a device goes on using a centre its reader has stopped",
       [(l5.DeviceView, "_stop_using", lambda self, cid: None)], [UNUSED])
mutate("a new manifest forgets the centres a device's reader has stopped using",
       [(l5.DeviceView, "accept_manifest", lambda self, body, sigs: (l5.Reader.accept_manifest(self, body, sigs),
                                                                     l5.apply_manifest(self.dev, self.manifest))[0])], [UNUSED])
mutate("a request made again moves the date",
       [(P5, "replace_identity", rewritten(l5, P5.replace_identity, 'if RULES5["same_request"] and cur["pending"] is not None', "if False"))],
       [AGAIN])
mutate("a request for another key is taken for the one announced",
       [(P5, "replace_identity", rewritten(l5, P5.replace_identity, ' and cur["pending"]["parsed"]["identity"] == r["identity"]:', ":"))], [AGAIN])

# ---- a witness that is shown two histories stops
TWO = "test_a_witness_that_is_shown_two_histories"
mutate("a witness shown two histories goes on signing the first",
       [(W, "_two_histories", lambda self, cid, s, body, sig: None)], [TWO])
mutate("a witness that has the proof signs the next snapshot all the same",
       [(W, "_two_histories", rewritten(l5, W._two_histories, """    if cid in self.reader.stopped:
        raise Reject("this centre signed two snapshots under one number")
""", ""))], [TWO])
mutate("a snapshot held on the word of others is half of a proof",
       [(W, "_two_histories", rewritten(l5, W._two_histories, 'if held is None or not held.get("sig") or not held.get("bytes"):',
                                        'if held is None or not held.get("bytes"):'))], [TWO])
mutate("the next number on another parent is no proof to a witness",
       [(W, "_two_histories", rewritten(l5, W._two_histories, ' or s["seq"] == held["seq"] + 1 and s["prev"] != held["hash"]:', ":"))],
       ["test_witness_rules", TWO])
mutate("a second snapshot under one number is no proof to a witness",
       [(W, "_two_histories", rewritten(l5, W._two_histories, 'if s["seq"] == held["seq"] and s["hash"] != held["hash"] or ', "if "))], [TWO])
mutate("a witness that stopped catches up",
       [(W, "catch_up", rewritten(l5, W.catch_up, 'if RULES5["witness_stops"] and cid in self.reader.stopped:', "if False:"))], [TWO])
mutate("a witness keeps one of the two snapshots",
       [(W, "_two_histories", rewritten(l5, W._two_histories, "dict(bytes=body, sig=sig))", 'dict(bytes=held["bytes"], sig=held["sig"]))'))], [TWO])
mutate("a witness tells its owner nothing",
       [(W, "_two_histories", rewritten(l5, W._two_histories, 'self.reader.alarms.append(("a centre signed two snapshots under one number", cid))',
                                        "pass"))], [TWO])

# ---- the twelfth review: a count runs while a witness serves, a call binds its roster, a call
# that finds no quorum, an objection and a new date, a late start
SERVES, BINDS, NOQ = "test_a_count_runs_while_a_witness_serves", "test_a_call_binds_its_roster", "test_a_call_that_finds_no_quorum"
DATE, LATE = "test_an_objection_outlives_a_new_date", "test_a_witness_that_starts_late"
mutate("a witness goes on counting when it takes a manifest",
       [(W, "take_manifest", rewritten(l5, W.take_manifest, "self.noticed = {}", "pass"))], [SERVES])
mutate("a witness counts from a catch-up, and not from its next signature",
       [(W, "catch_up", rewritten(l5, W.catch_up, 'counting=not RULES5["served_count"]', "counting=True"))], [SERVES])
mutate("a witness proves an entry under a snapshot it has not signed",
       [(W, "site", rewritten(l5, W.site, 'if RULES5["served_count"] and "wsig" not in self.last[cid]:', "if False:"))], [SERVES])
mutate("a witness that catches up to a call stands where it stood",
       [(W, "catch_up", rewritten(l5, W.catch_up, "self._called_by(cid, snap, self.reader.manifest, self.reader.manifest_bytes)", "pass"))], [BINDS])
mutate("a witness that meets a call on the way stands where it stood",
       [(W, "countersign", rewritten(l5, W.countersign, "self._called_by(cid, x, m, self.reader.manifest_bytes)", "pass"))], [BINDS])
mutate("a call counts with a signature short of a quorum",
       [(W, "_called_by", rewritten(l5, W._called_by, 'not 0 < roster["quorum"] <= len(signed)', 'not 0 < roster["quorum"] - 1 <= len(signed)'))],
       [BINDS])
mutate("a call counts whoever is named as having signed it",
       [(W, "_called_by", rewritten(l5, W._called_by, """ and verify(
        roster["witnesses"][wid][1], "MC1 witness", witness_message(manifest_bytes, x["bytes"]), sig)}""", "}"))], [BINDS])
mutate("a witness that starts late is not started",
       [(W, "catch_up", rewritten(l5, W.catch_up, "self.open.add(cid)", "pass"))], [LATE])
mutate("a witness that starts late goes on from wherever it was",
       [(W, "catch_up", rewritten(l5, W.catch_up, 'self.floor[cid] = (s["seq"], s["hash"])', "pass"))], [LATE])
mutate("a call that finds no quorum stands",
       [(P5, "publish", rewritten(l5, P5.publish, 'if RULES5["call_again"] and p.get("call") is not None:', "if False:"))], [NOQ])
mutate("a snapshot dated at the date is taken for the call",
       [(P5, "publish", rewritten(l5, P5.publish, 'elif Env.now > p["start"]:', "else:"))], [NOQ])
mutate("a centre that announces again forgets that it called",
       [(P5, "_announce_again", rewritten(l5, P5._announce_again, 'p.pop("call", None)', "pass"))], [NOQ])
mutate("a centre that announces again does so in every snapshot after",
       [(P5, "_announce_again", rewritten(l5, P5._announce_again, 'p.pop("again", None)', "pass"))], ["test_a_new_roster_counts_for_itself"])
mutate("a centre forgets the dates it gave",
       [(P5, "_announce_again", rewritten(l5, P5._announce_again, 'p.setdefault("dates", []).append(p["start"])', "pass"))], [DATE])
mutate("a centre takes an objection to the newest date only",
       [(P5, "withdraw", rewritten(l5, P5.withdraw, '(p.get("dates", []) if RULES5["call_again"] else [])', "[]"))], [DATE])
mutate("a centre takes an objection under any date",
       [(P5, "withdraw", rewritten(l5, P5.withdraw, ' or d["pending_from"] not in dates:', ":"))], [DATE, "test_the_owner_withdraws_a_replacement"])
mutate("a start with leaves that cannot be read moves a witness",
       [(W, "_registry", rewritten(l5, W._registry, "if not isinstance(leaves, (list, tuple)) or not sorted_leaves(leaves)", "if not sorted_leaves(leaves)"))],
       ["test_a_start_that_cannot_be_read"])
