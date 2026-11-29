"""Do the tests have teeth? Re-introduce known bugs one at a time and confirm a test fails."""
import atexit
import os
import struct
import sys
import mc
import test_model as t


def run(names):
    for name in names:
        mc.reset()                                      # so that nothing is left over from the last mutation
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
    if result != "NOT CAUGHT" and "test_fuzz" not in names and run(names) != "NOT CAUGHT":
        result = "BROKEN: the tests fail without the fault"   # (the fuzz test is slow, and is run clean by test_model.py)
    TALLY["caught" if result.startswith("caught") else result.split(":")[0]] += 1
    print(f"{label:62s} {result}")


# 1. device forgets a pending refresh as soon as it advances to give it up, without the site's reply
orig_advance = mc.Device.advance_record
def careless_advance(self, sess):
    rec = orig_advance(self, sess)
    self.pairings[sess["pid"]]["pending"] = None
    return rec
mutate("forget a pending refresh without the site's reply",
       [(mc.Device, "advance_record", careless_advance)], ["test_advance_and_refresh_loss", "test_fuzz"])
mutate("   ... the same, fuzz only", [(mc.Device, "advance_record", careless_advance)], ["test_fuzz"])

# 2. device trusts any acknowledgement's generation without checking which key it names
def blind_handle(self, sess, rec):
    rtype, payload = mc.open_record(sess, rec)
    p = self.pairings[sess["pid"]]
    if rtype == mc.STATE and struct.unpack(">Q", payload[:8])[0] == p["gen"] + 1:
        self._adopt(p, "next")
    return rtype, payload
mutate("adopt the next key on any acknowledgement",
       [(mc.Device, "handle_record", blind_handle)], ["test_advance_and_refresh_loss", "test_fuzz"])
mutate("   ... the same, fuzz only", [(mc.Device, "handle_record", blind_handle)], ["test_fuzz"])

# 3. advance derived from the session, as in Draft 0.2 (not deterministic)
mutate("advance key depends on fresh randomness",
       [(mc, "advance_key", lambda pk, pid, gen: mc.derive(pk + mc.rand(8), mc.L("MC1 advance")))],
       ["test_end_to_end", "test_fuzz"])
mutate("   ... the same, fuzz only",
       [(mc, "advance_key", lambda pk, pid, gen: mc.derive(pk + mc.rand(8), mc.L("MC1 advance")))], ["test_fuzz"])

# 4. centre re-seals a fresh response on retry instead of resending the stored one
orig_ex = mc.Centre.handle_exchange
def reseal(self, req):
    acct = req[3:19]
    a = self.accounts.get(acct)
    if a and a["last_h"] == mc.H(req):
        a["last_h"] = None
        a["n"] -= 1
        a["CK"] = a["_old"]
    if a:
        a["_old"] = a["CK"]
    return orig_ex(self, req)
mutate("centre re-processes a retried request",
       [(mc.Centre, "handle_exchange", reseal)], ["test_centre_channel", "test_fuzz"])
mutate("   ... the same, fuzz only", [(mc.Centre, "handle_exchange", reseal)], ["test_fuzz"])

# 5. site forgets its replay store
orig_fc = mc.Site.first_contact
def no_replay(self, fc, refresh=None):
    self.replay.clear(); self.resp_store.clear()
    return orig_fc(self, fc, refresh)
mutate("site keeps no replay or response store",
       [(mc.Site, "first_contact", no_replay)], ["test_first_contact_rules"])

# 6. records carry no per-session identifier (all sessions of a pairing share one)
orig_derive = mc.derive
def shared_id(k, info, n=32):
    return bytes(16) if info == mc.L("MC1 sess id") else orig_derive(k, info, n)
mutate("sessions share one record identifier",
       [(mc, "derive", shared_id)], ["test_concurrent_sessions"])

# 7. evaluation trusts the best centre
orig_eval = mc.evaluate
mutate("assurance takes the best centre's word",
       [(mc, "evaluate", lambda p, h, k, tb, f, dead, by: orig_eval(p, h, k, tb, 0, dead, by))], ["test_lying_centre"])

# 8. site ignores the profile rule
def any_profile(self, fc, refresh=None):
    self.min_centres = 1
    fc2 = fc
    return orig_fc(self, fc2, refresh)
mutate("site lowers its own centre minimum",
       [(mc.Site, "first_contact", any_profile)], ["test_first_contact_rules"])

# 9. site commits a refresh without comparing assurance records
orig_eq = mc.eq
def lax_first_contact(self, fc, refresh=None):
    mc.eq = (lambda a, b: True) if refresh is not None else orig_eq
    try:
        return orig_fc(self, fc, refresh)
    finally:
        mc.eq = orig_eq
mutate("site commits a refresh whose assurance record differs",
       [(mc.Site, "first_contact", lax_first_contact)], ["test_advance_and_refresh_loss"])

# 10. a refresh ignores the pairing's stored policy
mutate("a refresh ignores the stored policy",
       [(mc, "refresh_policy", lambda stored, current: current)], ["test_policy_at_refresh"])

# 11. a refresh keeps the stored tolerance, as section 9.4 of Draft 0.3 says
orig_rp = mc.refresh_policy
mutate("a refresh keeps the stored tolerance",
       [(mc, "refresh_policy", lambda stored, current: dict(orig_rp(stored, current), tolerance=stored["tolerance"]))],
       ["test_policy_at_refresh"])

# 12. a ticket may live as long as its centre says (the fifth reviews)
mutate("a ticket's life is not checked",
       [(mc, "ticket_life_ok", lambda issued, expires: True)], ["test_ticket_checks"])

# 13. the signature stand-in always verifies
mutate("the site's signature is not checked",
       [(mc, "sig_stub", lambda sk, msg: bytes(32))], ["test_active_single_centre", "test_signature_before_key_exchange"])

# 14. the device uses the site's share before checking the signature
orig_finish = mc.Device.fc_finish
def kex_first(self, site_id, resp, key):
    if self.fc[site_id]["hybrid"]:
        mc.Env.kex_ops += 1                              # a computation on an unauthenticated share
    return orig_finish(self, site_id, resp, key)
mutate("key exchange computed before the signature is checked",
       [(mc.Device, "fc_finish", kex_first)], ["test_signature_before_key_exchange"])

# 15. section 6.10: the proof of the current chain key on a later site component is not checked
mutate("a later site component needs no proof of the chain key",
       [(mc, "site_auth_tag", lambda sc, pre: bytes(32))], ["test_site_component_needs_chain_key"])

# 16. a later site component takes effect at once
mutate("a site generation change takes effect immediately",
       [(mc, "GEN_DELAY", 0)], ["test_site_generation_change"])

# 17. the site keeps the previous ticket key indefinitely
mutate("the previous ticket key is never deleted",
       [(mc, "PREV_KEEP", 10 ** 9)], ["test_site_generation_change"])

# 18. site level 3 is granted for any two console components
orig_level = mc.site_level
mutate("site level 3 without two level-3 operators",
       [(mc, "site_level", lambda comps: 3 if len(comps) >= 2 else orig_level(comps))], ["test_site_generation_change"])

# 19. the value a site holds while an activation is outstanding is the chain key itself
mutate("the mixing value is the chain key",
       [(mc, "site_mix", lambda sc, component_id: sc)], ["test_site_late_activation_response"])

# 20. the mixing value does not depend on the chain key at all
mutate("the mixing value ignores the chain key",
       [(mc, "site_mix", lambda sc, component_id: mc.H(component_id)[:32])], ["test_site_component_needs_chain_key", "test_site_new_chain_depends_on_both"])

# 21. a site that builds a second activation request forgets the first
orig_begin = mc.Site.component_begin
def forgetful(self, cid, *a, **k):
    req = orig_begin(self, cid, *a, **k)
    act = self.centres[cid]["act"]
    act["tries"] = act["tries"][-1:]
    return req
mutate("a rebuilt activation request replaces the earlier one",
       [(mc.Site, "component_begin", forgetful)], ["test_site_rebuilt_request"])

# 22. the site's signature leaves out the hash of the request (the fourth review's question 9)
mutate("the signature does not cover the request hash",
       [(mc, "fc_sig_message", lambda rhead, ar: mc.L("MC1 fc sig") + rhead[:49] + rhead[113:] + mc.H(ar))],
       ["test_active_single_centre"])

# 23. the pair context does not name the tickets (Draft 0.3, section 7.4)
def bare_context(site_id, bind, profile, mode, identity_hash, cids, tickets, hybrid, kex_bit):
    return (mc.L("MC1 pair") + site_id + bind + mc.u8(profile) + mc.u8(mode) + identity_hash
            + mc.u8(len(cids)) + b"".join(cids) + mc.u8(hybrid) + mc.u8(kex_bit))
mutate("the pair context does not name the tickets",
       [(mc, "pair_context", bare_context)], ["test_ticket_presented_twice"])

# 24. the assurance record carries only the profile and the tolerance (Draft 0.3, section 9.4)
mutate("the assurance record leaves out part of the policy",
       [(mc, "policy_rest", lambda policy: bytes(4))], ["test_policy_agreement"])

# 25. the stricter of two maximum ages is taken to be the smaller, although zero means never
mutate("a maximum age of zero counts as the strictest",
       [(mc, "stricter_age", lambda *ages: min(ages))], ["test_policy_agreement"])

# 26. a site resends only its newest activation request
orig_reqs = mc.Site.component_requests
mutate("a site resends only its newest activation request",
       [(mc.Site, "component_requests", lambda self, cid: orig_reqs(self, cid)[-1:])],
       ["test_site_activation_rules", "test_site_rebuilt_request"])

# 27. the centre forgets its activation response after an hour
mutate("the centre forgets its activation response after an hour",
       [(mc, "ACT_KEEP", 3600)], ["test_site_late_activation_response"])

# 28. the stored reply, with the component secret in it, is kept after the component is used
def keep_reply(self, st):
    st["pending"] = None
mutate("the stored reply outlives the component",
       [(mc.Centre, "_drop_pending", keep_reply)], ["test_site_activation_rules"])

# 29. an unused component never expires
mutate("an unused component never expires",
       [(mc.Centre, "_expire", lambda self, st: None)], ["test_site_activation_rules"])

# 30. a retried component request is answered over any key exchange
orig_tls = mc.Centre.handle_site_component_request
def any_kex(self, req, kex=1):
    st = self.sites.get(req[3:19])
    if st and st["pending"]:
        kex = st["pending"]["kex"]
    return orig_tls(self, req, kex)
mutate("a retried component request is answered over any key exchange",
       [(mc.Centre, "handle_site_component_request", any_kex)], ["test_site_activation_rules"])

# 31. a device names a key exchange in a request that has none (7.5, 8.4, 9.4, 12.7)
mutate("a request without a hybrid share still names a key exchange",
       [(mc, "kex_bit_sent", lambda hybrid, kex_bit: kex_bit)], ["test_kex_bit_without_hybrid"])

# 32. a site accepts kex_bit other than 255 when hybrid_flag is zero
mutate("a site accepts a key exchange named without a share",
       [(mc, "kex_fields_ok", lambda hybrid, kex_bit: True)], ["test_kex_bit_without_hybrid"])

# 33. a device names hybrid mode in a request that has no share (4.4, 7.5, 12.1)
mutate("a symmetric-only request says it is hybrid",
       [(mc, "mode_sent", lambda hybrid, stored: stored if stored is not None else mc.HYBRID)],
       ["test_mode"])

# 34. a refresh names its mode by its own share, which it never has, and not by the pairing
mutate("a refresh of a hybrid pairing says it is symmetric-only",
       [(mc, "mode_sent", lambda hybrid, stored: mc.HYBRID if hybrid else mc.SYM)], ["test_mode"])

# 35. a site reads the mode and does not compare it with the share
def mode_unrelated(mode, hybrid, stored, runs):
    if stored is not None:
        return mode == stored and hybrid == 0
    return mode in runs
mutate("a site does not compare the mode with the share",
       [(mc, "mode_ok", mode_unrelated)], ["test_mode"])

# 36. a site accepts a new pairing in a mode it does not run
def mode_any_run(mode, hybrid, stored, runs):
    if stored is not None:
        return mode == stored and hybrid == 0
    return mode in (mc.HYBRID, mc.SYM) and hybrid == (1 if mode == mc.HYBRID else 0)
mutate("a site accepts a new pairing in a mode it does not run",
       [(mc, "mode_ok", mode_any_run)], ["test_mode"])

# 37. a refresh may name a mode other than the pairing's
def mode_refresh_free(mode, hybrid, stored, runs):
    if stored is not None:
        return mode in (mc.HYBRID, mc.SYM) and hybrid == 0
    return hybrid == (1 if mode == mc.HYBRID else 0) and mode in runs
mutate("a refresh may name a mode other than the pairing's",
       [(mc, "mode_ok", mode_refresh_free)], ["test_mode"])

# 38. a site applies to a refresh the modes it runs for new pairings (11.4: refreshes continue)
def mode_refresh_runs(mode, hybrid, stored, runs):
    if stored is not None:
        return mode == stored and hybrid == 0 and mode in runs
    return hybrid == (1 if mode == mc.HYBRID else 0) and mode in runs
mutate("a site refuses to refresh a pairing in a mode it has stopped running",
       [(mc, "mode_ok", mode_refresh_runs)], ["test_mode"])

# 39. a site does not compare the sealed profile with the one in the head (7.5 step 6)
mutate("a site ignores the profile sealed with the device's policy",
       [(mc, "sealed_profile_ok", lambda sealed, head: True)], ["test_sealed_profile"])

# 40. a site accepts several tickets under profile T (4.2, 7.5 step 3)
mutate("a pairing under profile T may have several centres",
       [(mc, "ticket_count_ok", lambda profile, count: True)], ["test_profile_t_has_one_centre"])
mutate("a device builds a request under profile T with several tickets",
       [(mc.Device, "count_fits", lambda self, profile, count: True)], ["test_profile_t_has_one_centre"])

# 41-46. the checks the fifth reviews and the sweep led to (sweep.py removes every inline refusal;
# these are the named ones, changed and not only removed)
mutate("a ticket from an older policy table is accepted",
       [(mc, "version_ok", lambda version, held: True)], ["test_ticket_checks"])
mutate("a ticket must be from a newer table than the one held",
       [(mc, "version_ok", lambda version, held: version > held)], ["test_ticket_checks"])
mutate("the device does not look at a ticket's head",
       [(mc, "ticket_head_ok", lambda ticket, cid, site_id: True)], ["test_ticket_checks"])
mutate("tickets may repeat a centre",
       [(mc, "strictly_ascending", lambda cids: cids == sorted(cids))], ["test_ticket_order"])
mutate("an add response's claims and record are not compared",
       [(mc, "add_response_ok", lambda payload, outer, enrol, observed: True)], ["test_add_response_checks"])
# The same fault in both rules that ask the question: the one in force (`leg_clean`, since the
# reviews of layer 5) and Draft 0.7's (`compromised_near`), which the test still runs to show
# what it let through. mutation_check_l5.py has the faults that only the new rule can have.
orig_clean = mc.leg_clean
mutate("a compromised centre is looked up at the record's one time",
       [(mc, "compromised_near", lambda intervals, est: any(a <= est <= b for a, b in intervals)),
        (mc, "leg_clean", lambda intervals, est, e_eff, g: orig_clean(
            [(a, b) for a, b in intervals if a <= est], est, e_eff, g))],
       ["test_compromised_centre"])

# The combiner proposed after Draft 0.6 (notes/combiner-reduction.md). Its terms must see a
# binding of every input, and each binding must depend on its input's key.
mutate("the combiner's terms leave the bindings out",
       [(mc, "combine_bindings", lambda T, tags, inputs: b"")], ["test_combiner_binds_its_inputs"])
mutate("a binding does not depend on its key",
       [(mc, "combine_bindings", lambda T, tags, inputs: b"".join(mc.H(tag + T) for tag in tags))],
       ["test_combiner_binds_its_inputs"])

# After the adversarial round: a request that waits is asked for again only under its own terms.
import inspect
import textwrap
def rewritten(fn, old, new):
    """`fn` of mc with one piece of its source changed."""
    src = textwrap.dedent(inspect.getsource(fn))
    assert src.count(old) == 1, old
    out = {}
    exec(src.replace(old, new), vars(mc), out)
    return out[fn.__name__]
terms = '(st["profile"], st["identity_hash"]) != (profile, identity_hash)'
mutate("a waiting request is asked for again under another profile",
       [(mc.Device, "fc_build", rewritten(mc.Device.fc_build, terms, 'st["identity_hash"] != identity_hash'))],
       ["test_a_request_asked_for_again"])
mutate("a waiting request is asked for again under another identity key",
       [(mc.Device, "fc_build", rewritten(mc.Device.fc_build, terms, 'st["profile"] != profile'))],
       ["test_a_request_asked_for_again"])
mutate("a waiting request is asked for again with another key exchange",
       [(mc.Device, "fc_build", rewritten(mc.Device.fc_build, 'or not refresh_pid and st["hybrid"] != hybrid', ""))],
       ["test_a_request_asked_for_again"])
mutate("a refresh asked for again must name its key exchange",
       [(mc.Device, "fc_build", rewritten(mc.Device.fc_build, "or not refresh_pid and st", "or st"))],
       ["test_refresh_names_its_pairing"])

# The findings of the first implementations (notes/implementation-findings-assessment.md): the
# places where the model had left Draft 0.7.
ACCOUNT = ["test_an_account_before_its_first_exchange"]
mutate("a record's day of activation is its day of issue",
       [(mc.Centre, "_activated", staticmethod(lambda ent: ent["R"][:-4] + mc.u32(
           struct.unpack(">Q", ent["R"][-12:-4])[0] // 86400)))], ACCOUNT)
mutate("an activation response is kept after the first exchange",
       [(mc.Centre, "handle_exchange", rewritten(mc.Centre.handle_exchange, 'self.act_cache.pop(a.pop("act"), None)', "pass"))],
       ACCOUNT)
mutate("a pending account is never deleted", [(mc.Centre, "_lapse", lambda self: None)], ACCOUNT)
mutate("a pending account is deleted at 24 hours, not after",
       [(mc.Centre, "_lapse", rewritten(mc.Centre._lapse, 'Env.now > a["created"]', 'Env.now >= a["created"]'))], ACCOUNT)
mutate("an account in use is deleted after a day",
       [(mc.Centre, "_lapse", rewritten(mc.Centre._lapse, 'a["status"] == "pending" and ', ""))], ACCOUNT)
mutate("an exchange is answered for an account that has lapsed",
       [(mc.Centre, "handle_exchange", rewritten(mc.Centre.handle_exchange, "self._lapse()", "pass"))], ACCOUNT)
mutate("a lapsed account's activation is answered again",
       [(mc.Centre, "handle_activate", rewritten(mc.Centre.handle_activate, "self._lapse()", "pass"))], ACCOUNT)
mutate("a lapsed account's response is kept",
       [(mc.Centre, "_lapse", rewritten(mc.Centre._lapse, 'self.act_cache.pop(self.accounts.pop(acct)["act"], None)',
                                        "self.accounts.pop(acct)"))], ACCOUNT)
mutate("a scheduled change waits for a ticket to end",
       [(mc.Centre, "_new_component", rewritten(mc.Centre._new_component,
                                                'step_site_chain(st, st["site_id"], Env.now // EPOCH)', "pass"))],
       ["test_a_scheduled_change_ends_by_the_clock"])
ONE = ["test_one_pairing_for_each_site"]
mutate("a device keeps the pairing a new one replaced",
       [(mc.Device, "fc_finish", rewritten(mc.Device.fc_finish, "del self.pairings[other]", "pass"))], ONE)
mutate("a new pairing replaces the pairings of every site",
       [(mc.Device, "fc_finish", rewritten(mc.Device.fc_finish, 'if p["site_id"] == site_id]', "]"))],
       ONE)

# A device's own records (check 4 of 7.3, and 9.3), and the key exchanges in a device leg's claim.
OWN = ["test_what_a_device_s_own_records_support"]
def leg(old, new): return [(mc, "device_leg", rewritten(mc.device_leg, old, new))]
mutate("a device takes the centre's word for its own leg",
       [(mc.Device, "supports", lambda self, cid: (self.assoc[cid]["claim"][0], 0xFFFF))], OWN)
mutate("a component counts before its check of 6.3 succeeds",
       [(mc.Device, "_component", rewritten(mc.Device._component, "record[17] in (1, 2) and self.introducer_check(record)", "True"))], OWN)
mutate("a device forgets the record of a component it added",
       [(mc.Device, "response", rewritten(mc.Device.response, 'a["comps"] + [self._component(payload[32:97], c["source"])]', 'a["comps"]'))], OWN)
mutate("a network component supports level 2", leg("max(level, 1), alts", "max(level, 2), alts"), OWN)
mutate("one optical component supports level 3", leg("level = max(level, 2)", "level = 3"), OWN)
mutate("two introducers under one root support level 3", leg("a[0] != b[0] and a[1] != b[1]", "a[0] != b[0]"), OWN)
mutate("one introducer under two roots supports level 3", leg("a[0] != b[0] and a[1] != b[1]", "a[1] != b[1]"), OWN)
mutate("a transfer supports level 3 whatever its source held", leg("max(level, source[0])", "3"), OWN)
mutate("a transfer drops the key exchanges of its source", leg("alts | source[1]", "alts"), OWN)
mutate("a claim at level 1 may name any key exchange",
       [(mc.Device, "fc_build", rewritten(mc.Device.fc_build,
                                          ' or dcl[0] == 1 and struct.unpack(">H", dcl[2:4])[0] & ~alts', ""))], OWN)
mutate("a claim at level 1 may name any key exchange once the records support more",
       [(mc.Device, "fc_build", rewritten(mc.Device.fc_build, " or dcl[0] == 1 and", " or dcl[0] == level == 1 and"))], OWN)
mutate("a device compares the record's version before its own records",
       [(mc.Device, "fc_build", rewritten(mc.Device.fc_build, 'if RULES["own_records"]:',
                                          'if struct.unpack(">I", tr[227:231])[0] > self.site_version.get(site_id, 0):\n'
                                          '            raise Reject("the site\'s record has changed")\n'
                                          '        if RULES["own_records"]:'))], OWN)
mutate("a device leg's claim names no key exchange",
       [(mc.Centre, "handle_activate", rewritten(mc.Centre.handle_activate, 'claim(ent["level"], 0, ent["alts"])', 'claim(ent["level"])'))], OWN)
mutate("an added network component adds no key exchange to the claim",
       [(mc.Centre, "_execute", rewritten(mc.Centre._execute, ' | ent["alts"])', ")"))], OWN)
mutate("a transfer forgets the key exchanges of the old account",
       [(mc.Centre, "_execute", rewritten(mc.Centre._execute, 'alts=struct.unpack(">H", a["claim"][2:4])[0],', "alts=0,"))], OWN)

# A component's life, and the three ways an account closes (6.2, 6.5, 6.7, 6.8).
LIFE, CLOSE = ["test_a_component_waits_only_so_long"], ["test_closing_an_account"]
def centre(fn, old, new): return [(mc.Centre, fn, rewritten(getattr(mc.Centre, fn), old, new))]
def device(fn, old, new): return [(mc.Device, fn, rewritten(getattr(mc.Device, fn), old, new))]
mutate("an unused component never expires", centre("_lapse", "del self.pending[enrol]", "pass"), LIFE)
mutate("a component expires at its limit, not after", centre("_lapse", 'Env.now > e["expires"]', 'Env.now >= e["expires"]'), LIFE)
mutate("a batch waits no longer than a code shown just in time", [(mc, "component_life", lambda channel, subtype: mc.SHOWN_LIFE)], LIFE)
mutate("every component may wait thirty days", [(mc, "component_life", lambda channel, subtype: mc.BATCH_LIFE)], LIFE)
mutate("a printed sheet waits ten minutes",
       [(mc, "component_life", rewritten(mc.component_life, "subtype in (2, 3)", "subtype == 2"))], LIFE)
mutate("an issue record may ask for longer than the limit", centre("issue", "if life > longest:", "if False:"), LIFE)
mutate("an issue record's shorter life is ignored", centre("issue", "life = longest if life is None else life", "life = longest"), LIFE)
mutate("a closed account keeps its chain key", centre("_close", "CK=None, ", ""), CLOSE)
mutate("a closed account is asked as an open one", centre("handle_exchange", 'if a["status"] == "closed":', "if False:"), CLOSE)
mutate("any secret revokes", centre("handle_revoke", ' and eq(a["revoke"], H(L("MC1 revoke") + req[19:])[:32])', ""), CLOSE)
mutate("a revoke request for another centre is taken", centre("handle_revoke", " and req[1:3] == self.cid", ""), CLOSE)
mutate("the old secret still revokes after a new commitment", centre("_execute", 'a["revoke"] = pl', "pass"), CLOSE)
mutate("a device shows the old secret after a new commitment", device("response", 'self.revocation[cid] = s["ctx"]["r"]', "pass"), CLOSE)
mutate("a retire request closes nothing", centre("handle_exchange", "if body[0] == 7 and status == 0:", "if False:"), CLOSE)
mutate("a retired account's final response is not kept",
       centre("handle_exchange", "self._close(acct, final=(H(req), resp))", "self._close(acct)"), CLOSE)
mutate("a retired account's final response is kept for good",
       centre("_lapse", 'a["last_h"], a["last_resp"] = None, None', "pass"), CLOSE)
mutate("a device builds a pairing on an account it has retired",
       device("fc_build", ' or self.assoc[cid].get("retired")', ""), CLOSE)
mutate("a device keeps an account whose retirement was answered", device("response", 'if s["rtype"] == 7:\n        del self.assoc[cid]', 'if False:\n        del self.assoc[cid]'), CLOSE)
mutate("the old account never closes after a move", centre("handle_exchange", 'if a["closes"] is not None and', "if False and"), CLOSE)
mutate("the old account closes after a move that did not ask",
       centre("handle_activate", 'closes=ent["source"] if ent["close_old"] else None', 'closes=ent["source"]'), CLOSE)
mutate("a transfer flag other than 0 or 1 is taken", centre("_execute", " or pl[48] > 1", ""), CLOSE)
mutate("an unused transfer outlives the account it came from", centre("_close", "del self.pending[enrol]", "pass"), CLOSE)
mutate("an account from an unfinished transfer outlives its source",
       centre("_close", 'self.act_cache.pop(self.accounts.pop(other)["act"], None)', "pass"), CLOSE)
mutate("a revoked account that was never used keeps its activation response",
       centre("_close", 'self.act_cache.pop(a.pop("act", None), None)', "pass"), CLOSE)

# ---- the four findings left from the two implementations (D7, C12, D4)
READ, SERVED = ["test_a_response_that_is_not_as_listed"], ["test_a_request_a_centre_does_not_serve"]
mutate("a request type outside the table is called not served",
       [(mc.Centre, "_execute", rewritten(mc.Centre._execute, "if rtype not in REQ_TYPES:", "if False:"))], SERVED)
mutate("a transfer writes over an entry the centre holds",
       [(mc.Centre, "_execute", rewritten(mc.Centre._execute, "if pl[:16] in self.pending:", "if False:"))], ["test_transfer"])
def listed(old, new): return [(mc, "response_as_listed", rewritten(mc.response_as_listed, old, new))]
mutate("a device takes a pairing named zero when it asked for a new one",
       device("fc_finish", 'if RULES["named_pairing"] and pid == Z16:', "if False:"), ["test_a_pairing_has_a_name"])
mutate("a response with a status the device does not know is applied",
       listed('if status not in STATUSES + ((NOT_SERVED,) if RULES["not_served"] else ()):', "if False:"), READ)
mutate("a device does not know the status for a quota",
       [(mc, "STATUSES", (0, 2, 3, 4, 5))], READ)
mutate("a failure may carry a payload", listed('return payload == b""', "return True"), READ)
mutate("a success may carry any payload", listed("return len(payload) == ROWS.get(rtype, -1)", "return True"), READ)
mutate("a response too short to hold a claim is read", listed("if len(body) < 9:", "if False:"), READ)
mutate("a success with no row is read as an empty one", listed("ROWS.get(rtype, -1)", "ROWS.get(rtype, 0)"), READ)
mutate("a success with no row is read whatever it holds",
       listed("return len(payload) == ROWS.get(rtype, -1)", "return rtype not in ROWS or len(payload) == ROWS[rtype]"), READ)
mutate("a device keeps its request when the response is not as listed",
       device("response", 'a["CK"], a["n"], a["sent"] = nxt, a["n"] + 1, None', "pass"), READ)
mutate("a retirement waits for a response the device can read",
       device("response", 'if s["rtype"] == 7:\n            del self.assoc[cid]\n        else:', "if True:"), READ)
mutate("a ticket's row is a byte short", [(mc, "ROWS", {**mc.ROWS, 3: 234})], READ)
mutate("an add's row is a byte short", [(mc, "ROWS", {**mc.ROWS, 1: 136})], READ)
mutate("a relayed component's row is a byte short", [(mc, "ROWS", {**mc.ROWS, 4: 47})], READ)
mutate("a new commitment's row holds a byte", [(mc, "ROWS", {**mc.ROWS, 6: 1})], READ)
mutate("a centre calls a request it does not serve malformed",
       [(mc.Centre, "_not_served", staticmethod(lambda: (4, b"", None)))], SERVED)
mutate("a device asks again for what a centre does not serve",
       device("request", 'if rtype in a.get("unserved", ()):', "if False:"), SERVED)
mutate("a device forgets that a centre does not serve a request",
       device("response", 'a.setdefault("unserved", set()).add(s["rtype"])', "pass"), SERVED)
mutate("what one centre does not serve, no centre is asked for",
       device("response", 'a.setdefault("unserved", set()).add(s["rtype"])',
              '[x.setdefault("unserved", set()).add(s["rtype"]) for x in self.assoc.values()]'), SERVED)

# ---- operators are counted, not centres (D12)
OPS = ["test_operators_are_counted"]
def site(fn, old, new): return [(mc.Site, fn, rewritten(getattr(mc.Site, fn), old, new))]
mutate("a site counts centres, not operators",
       site("first_contact", "contributions([r[0] for r in rows], self.operators)", "len(rows)"), OPS)
mutate("a device counts centres, not operators",
       device("fc_build", "contributions(cids, self.operators)", "len(cids)"), OPS)
mutate("a site scores each centre apart",
       site("first_contact", "run_by([r[0] for r in rows], self.operators)", "list(range(len(rows)))"), OPS)
mutate("a device scores each centre apart",
       device("fc_build", "run_by(cids, self.operators)", "list(range(len(cids)))"), OPS)
mutate("a stored record is scored centre by centre",
       [(mc, "record_level", rewritten(mc.record_level, "run_by([r[:2] for r in rows], operators)", "list(range(len(rows)))"))], OPS)
mutate("an operator is worth its worst centre",
       [(mc, "evaluate", rewritten(mc.evaluate, "best[who] = max(best.get(who, 0), v)", "best[who] = min(best.get(who, 3), v)"))], OPS)
mutate("an operator is worth its last centre",
       [(mc, "evaluate", rewritten(mc.evaluate, "best[who] = max(best.get(who, 0), v)", "best[who] = v"))], OPS)
mutate("a centre with no operator known counts apart",
       [(mc, "run_by", lambda cids, operators: [operators.get(cid, cid) for cid in cids])], OPS)
mutate("contributions are counted centre by centre",
       [(mc, "contributions", lambda cids, operators: len(cids))], OPS)
