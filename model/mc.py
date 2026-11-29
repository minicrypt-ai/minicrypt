"""Minicrypt executable model: layers 1 to 3, with the decisions agreed for Draft 0.3.

This is a model, not an implementation. It uses real primitives so that derivations
can become test vectors, but:
  * signatures are a keyed-MAC stand-in (SLH-DSA is not modelled),
  * the hybrid input is X25519 only (ML-KEM is not modelled),
  * message layouts are simplified and are NOT the final wire format,
  * layer 5 is not modelled. Where another layer needs it (a site's verification key, which
    operators act for a site, a site's published policy) the model sets it up directly.

Section 6.10 (site components, generations, epochs) runs under the rules agreed since Draft
0.3 (AGREED). DRAFT switches back to the draft as written, so that a test can show each fault.
"""
import hashlib
import hmac
import struct

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV

Z12, Z16 = bytes(12), bytes(16)
EPOCH = 3600
TICKET_LIFE = 600
SKEW = 300
SPREAD = TICKET_LIFE + 2 * SKEW   # every ticket of one request was issued within this of the earliest
DATA, ADVANCE, REFRESH, STATE, CLOSE = 0, 1, 2, 3, 4     # record types (8.2)
FED, TRUSTED = 1, 2    # profile numbers: federated (F) and trusted intermediary (T)
HYBRID, SYM = 1, 2     # mode numbers: hybrid and symmetric-only
GEN_DELAY = 2          # a later site component takes effect this many epochs after the centre accepts it
PREV_KEEP = 900        # a site keeps the previous epoch's ticket key this long into the next epoch
SHOWN_LIFE = 600       # an unused network component, one shown just in time, and a transfer (6.2, 6.7)
BATCH_LIFE = 30 * 86400    # the most an offline batch or a printed sheet may wait (6.2)
FINAL_LIFE = 86400     # how long a retired account's final response is kept (6.8)
PENDING_LIFE = 86400   # how long an account waits for its first exchange (6.4)
COMPONENT_LIFE = 3600  # how long an unactivated site component stays pending (not in Draft 0.3)
OPEN = 2 ** 64 - 1     # the end of a breach that has not ended, as a policy table writes it
ACT_KEEP = None        # how long a centre keeps its latest activation response for a site: None = until
                       # the site activates a later component

# Changes to section 6.10 of Draft 0.3. AGREED is what the model runs by default; DRAFT is the
# draft as written, kept so that each fault can still be reproduced.
AGREED = dict(
    epoch_field=True,       # the site's activation request names its epoch; the centre accepts its own or the next
    fresh_requests=True,    # a TLS component request is dated, labelled, single-use, and answered identically on retry
    mix_value=True,         # a later component is mixed with a value derived from the chain key at the request's
                            # epoch, which the site can hold safely until the response arrives
    keep_chain_base=False,  # rejected alternative: the site keeps that chain key itself
    site_state=True,        # after Draft 0.7: a ticket response names the version of the site's record, and a
                            # device that holds an older one fetches the new one before it builds a request
    renewed_leg=True,       # after Draft 0.7: once a centre's breach has ended, a site refuses its tickets
                            # until the site's own key there has changed generation (open issue 18)
    bound_combiner=True,    # Draft 0.7: Combine binds every input into every term, so that the condition
                            # Drafts 0.1 to 0.6 asked of every caller holds by construction. Off is the
                            # combiner of those drafts. See notes/combiner-reduction.md.
    breach_clock=True,      # after the reviews of layer 5: the end of a breach is a time on governance's clock
                            # and a centre counts its epochs on its own, so a renewed key clears the end by SKEW
    clean_leg=True,         # after the reviews of layer 5: one rule says whether a breach touches a centre's leg.
                            # A site refuses a ticket whose leg it touches, and a stored record is scored by the
                            # same rule, from the epoch its key's generation took effect, which the record holds
    give_up_evidence=True,  # after the reviews of layer 5: a site gives up an activation only on its own entry in
                            # one snapshot, and only if that entry shows the generation the site last confirmed
    retry_terms=True,       # after the adversarial round: a request that waits for its answer is sent again only
                            # under the terms it was built on: the profile, the identity key, the key exchange
    effect_epoch=True,      # after the adversarial round: the epoch a generation takes effect follows from the
                            # request the centre answers. A centre accepts a request in the epoch it names or
                            # the one before, a first request too, and a site takes no other epoch from it.
    own_records=True,       # a device computes what its own component records support (9.3), and refuses a
                            # claim above that. Before, it compared with the claim the centre last sent it.
    count_operators=True,   # 7.1 and step 7 of 7.5: two centres with one operator are one contribution, where
                            # contributions are counted and where they are scored. Before: centres were counted
    named_pairing=True,     # a device refuses a pairing named zero: zero is how a request says "no pairing"
    not_served=True,        # a centre answers a request type it does not serve with status 6, and the device
                            # does not ask that centre for it again. Before: status 4, as for a malformed request
    read_response=True,     # a response that opens and is not what its row of 6.8 lists completes the exchange
                            # and has no other effect. Before: whatever came was stored as the centre's claim
    asked_epoch=True,       # after the second review of layer 5's repairs: a site sends an activation request
                            # only in the epoch its component was asked for, or the next. That a key was renewed
                            # after a breach then follows from the asker's clock, and from no centre's.
    asked_request=True,     # after the tenth review: the time a component was asked for is the time its request
                            # was first built, and is kept with that request. Before: the time of the site's
                            # newest request, and on an operator's path whatever time the device named
    held_request=True,      # after the eleventh review: a site asks a centre for no component while it holds one
                            # from it or waits on a change there. A reply answers a request the site holds,
                            # and the request is dropped when its reply comes. Before: a reply with no request
                            # named took the time of the newest, and requests were kept for good
    declared_break=True,    # after the site role's findings: while a policy table declares a break, a site
                            # takes no new pairing in hybrid mode and a device builds none, whatever the
                            # table's kex_trusted says. Before: only what kex_trusted said
    standing_centre=True,   # after the site role's findings: a site takes no ticket of a centre that the
                            # manifest it holds does not name as active, or that it has stopped using, and a
                            # device builds no request with one. Before: no step of 7.5 asked
)
DRAFT = dict.fromkeys(AGREED, False)
RULES = dict(AGREED)


class Reject(Exception):
    """A message was refused. No state may have changed."""


# ---------------------------------------------------------------- environment
class Env:
    now = 1_800_000_000
    seed = b"minicrypt-model"
    ctr = 0
    seal_log = {}        # (key, nonce) -> hash of (aad, plaintext)
    violations = []      # key/nonce pairs that sealed two different messages
    combine_log = {}     # (key, tag, T) -> hash of the whole input list
    combine_violations = []
    kex_ops = 0          # key-exchange computations performed by devices


def reset(seed=b"minicrypt-model", now=1_800_000_000):
    Env.now, Env.seed, Env.ctr = now, seed, 0
    Env.seal_log, Env.violations = {}, []
    Env.combine_log, Env.combine_violations = {}, []
    Env.kex_ops = 0
    RULES.update(AGREED)


def rand(n):
    out = b""
    while len(out) < n:
        Env.ctr += 1
        out += hashlib.sha512(Env.seed + struct.pack(">Q", Env.ctr)).digest()
    return out[:n]


# ---------------------------------------------------------------- primitives
def u8(x): return struct.pack(">B", x)
def u16(x): return struct.pack(">H", x)
def u32(x): return struct.pack(">I", x)
def u64(x): return struct.pack(">Q", x)
def L(label): b = label.encode(); return u8(len(b)) + b
def H(x): return hashlib.sha512(x).digest()
def MAC(k, x): return hmac.new(k, x, hashlib.sha512).digest()[:32]
def eq(a, b): return hmac.compare_digest(a, b)


def derive(k, info, n=32):
    """HMAC keyed by the secret. For outputs up to 64 bytes this is HKDF-Expand with k as the
    pseudorandom key (RFC 5869 section 3.3 allows skipping Extract for a uniform key)."""
    assert n <= 64
    return hmac.new(k, info + b"\x01", hashlib.sha512).digest()[:n]


def combine_bindings(T, tags, inputs):
    """One value for each input, keyed by that input: 64 bytes that stand for the key without
    revealing it. Two different keys give two different values unless SHA-512 collides."""
    return b"".join(hmac.new(k, L("MC1 combine bind") + tag + T, hashlib.sha512).digest()
                    for tag, (_, _, k) in zip(tags, inputs))


def combine(ctx, inputs):
    """XOR-of-PRFs combiner. inputs = [(kind, id16, key32), ...].

    As Drafts 0.1 to 0.6 have it: sound if HMAC is a PRF, PROVIDED the same honest key is never
    combined twice under the same ctx with different other inputs. That is a duty on every use,
    and the audit below records each breach of it.

    With RULES["bound_combiner"], each term's message also holds a binding of every input. Two
    calls that differ in any input then differ in every term's message, so the proviso holds
    whatever the caller does. The audit stays, over the message the terms actually see.
    """
    assert 1 <= len(inputs) <= 8
    tags = [u16(kind) + ident for kind, ident, _ in inputs]
    assert all(len(t) == 18 for t in tags) and len(set(tags)) == len(tags)
    assert all(len(k) == 32 for _, _, k in inputs)
    T = H(ctx) + u8(len(inputs)) + b"".join(tags)
    B = T + combine_bindings(T, tags, inputs) if RULES["bound_combiner"] else T
    whole = H(b"".join(t + k for t, (_, _, k) in zip(tags, inputs)))
    for tag, (_, _, k) in zip(tags, inputs):          # audit the uniqueness rule
        if Env.combine_log.setdefault((k, tag, B), whole) != whole:
            Env.combine_violations.append((tag.hex(), T.hex()[:16]))
    prk = bytes(64)
    for tag, (_, _, k) in zip(tags, inputs):
        term = hmac.new(k, L("MC1 combine") + tag + B, hashlib.sha512).digest()
        prk = bytes(a ^ b for a, b in zip(prk, term))
    return derive(prk, L("MC1 combine out"))


def seal(k, nonce, aad, pt):
    h = H(u32(len(aad)) + aad + pt)
    prev = Env.seal_log.setdefault((k, nonce), h)
    if prev != h:
        Env.violations.append((k.hex()[:16], nonce.hex()))
    return AESGCMSIV(k).encrypt(nonce, pt, aad)


def unseal(k, nonce, aad, ct):
    try:
        return AESGCMSIV(k).decrypt(nonce, ct, aad)
    except Exception:
        raise Reject("open failed")


def sig_stub(sk, m): return MAC(sk, L("STUB SIGNATURE") + m)


def fc_sig_message(rhead, ar):
    """What the site signs in a first-contact response: the whole response head, which carries the
    pairing identifier, the hash of the request and the site's share, and the hash of the record."""
    return L("MC1 fc sig") + rhead + H(ar)
def claim(level, lineages=0, kex_alts=0, pv=1): return u8(level) + u8(lineages) + u16(kex_alts) + u32(pv)
def cid16(cid): return bytes(14) + cid
def sid_of(pk): return derive(pk, L("MC1 session id"), 16)
def advance_key(pk, pid, gen): return derive(pk, L("MC1 advance") + pid + u64(gen))


def run_by(cids, operators):
    """Who runs each of these centres. `operators` maps a centre to its operator, as the manifest
    an endpoint holds names them. A centre the manifest does not name has no operator known,
    and all such centres are taken as one operator's: two of them never count as two."""
    return [operators.get(cid) for cid in cids]


def contributions(cids, operators):
    """7.1: how many contributions these centres make. Two centres with one operator make one:
    that operator holds both keys and writes both pairs of claims."""
    return len(set(run_by(cids, operators))) if RULES["count_operators"] else len(cids)


def evaluate(pairs, hybrid, kex_bit, trusted_bits, f, dead, by):
    """pairs = [(device_claim, site_claim)]. `dead` holds the positions of contributions from
    centres the policy lists as compromised. `by` names who runs each centre, in the same order
    (`run_by`). Returns the assurance level 0..3.

    The tolerance `f` is a number of operators who may be lying, so the centres of one operator
    are scored as one contribution: the best of them. An honest operator's best leg is honest.
    A dishonest one's legs are all its own word, and count once between them."""
    def ev(c):
        level, _, alts, _ = struct.unpack(">BBHI", c)
        if level >= 2:
            return level
        return 1 if level == 1 and (alts & trusted_bits) else 0
    vals = [0 if i in dead else min(ev(d), ev(s)) for i, (d, s) in enumerate(pairs)]
    if RULES["count_operators"]:
        best = {}
        for who, v in zip(by, vals):
            best[who] = max(best.get(who, 0), v)
        vals = list(best.values())
    vals.sort(reverse=True)
    a_centres = vals[f] if len(vals) > f else 0
    v_x = 1 if hybrid and ((1 << kex_bit) & trusted_bits) else 0
    return max(a_centres, v_x)


def compromised_near(intervals, established):
    """9.5: does a centre's compromise touch the time a record was made? The record holds one
    time, the earliest `issued_at` among its tickets. Every ticket lives 600 seconds and the
    site allows 300 either way, so each ticket was issued, and the request accepted, within
    SPREAD of that time. A centre counts for nothing if any of its intervals comes that close."""
    return any(start <= established + SPREAD and end >= established - SPREAD for start, end in intervals)


def leg_clean(intervals, established, e_eff, g):
    """Is a centre's leg in a record clean of every breach of that centre? One rule, asked when a
    ticket is admitted and again whenever the stored record is scored. `established` is the
    record's one time, `g` the generation of the site's key that the ticket was made under, and
    `e_eff` the epoch that generation took effect, as the site itself noted it. Zero stands for
    "not known", and is never a renewed key.

    A breach that began more than SPREAD after the record's time began after every ticket of
    the record was issued, and does not touch it. Any other touches it, however long before the
    record it ended, unless it has ended and the site's key has been renewed since (`leg_renewed`):
    whoever kept the old key can make tickets under it for as long as it stands. A breach that
    has not ended is never clean.

    With RULES["renewed_leg"] off, a breach that has ended touches only a record made within
    SPREAD of it, as Draft 0.7 has it."""
    for start, end in intervals:
        if start > established + SPREAD:
            continue
        if end >= OPEN:
            return False
        if RULES["renewed_leg"]:
            if not leg_renewed([(start, end)], e_eff, g):
                return False
        elif compromised_near([(start, end)], established):
            return False
    return True


def dead_legs(legs, compromised, established):
    """The positions of the legs a breach touches. legs = [(centre, g, e_eff)], and `compromised`
    maps a centre to its intervals (start, end), as the policy table lists them. The one place
    that decides it: for a site admitting tickets, for a device building a request, and for
    either end scoring a stored record.

    With RULES["clean_leg"] off it is the rule of Draft 0.7, which looks only at how near in
    time a breach came. Kept so that the tests can show what that rule let through."""
    if not RULES["clean_leg"]:
        return {i for i, (cid, _, _) in enumerate(legs) if compromised_near(compromised.get(cid, ()), established)}
    return {i for i, (cid, g, e_eff) in enumerate(legs)
            if not leg_clean(compromised.get(cid, ()), established, e_eff, g)}


AR_ROW = 30    # bytes of a record's row for one centre: cid, g, E, E_eff, and the two claims


def record_level(ar, trusted_bits, compromised, operators):
    """A(record) of 9.5 for a stored assurance record, under what the holder knows now.
    `compromised` maps a centre to its intervals (start, end), as the policy table lists them.
    `operators` maps a centre to its operator, as the manifest held names them.
    A leg that a breach touches counts for nothing, and the record alone says whether one does:
    each row holds the generation of the site's key and the epoch it took effect."""
    established, hybrid, kex_bit, count = struct.unpack(">Q", ar[56:64])[0], ar[64], ar[65], ar[66]
    rows = [ar[67 + AR_ROW * i:67 + AR_ROW * (i + 1)] for i in range(count)]
    legs = [(r[:2], struct.unpack(">I", r[2:6])[0], struct.unpack(">I", r[10:14])[0]) for r in rows]
    dead = dead_legs(legs, compromised, established)
    return evaluate([(r[14:22], r[22:30]) for r in rows], hybrid, kex_bit, trusted_bits, ar[19], dead,
                    run_by([r[:2] for r in rows], operators))


def site_level(comps):
    """The level of a site's leg (section 9.3), from the components that make up its key."""
    consoles = [c for c in comps if c["path"] == 2 and c["hop"] == 1]
    if len({c["operator"] for c in consoles if c["operator_level"] >= 3}) >= 2:
        return 3
    if any(c["operator_level"] >= 2 for c in consoles):
        return 2
    return 1 if comps else 0


def component_life(channel, subtype):
    """The longest an unused device component may wait. A batch and a printed sheet are the two
    that wait outside the centre, for as long as their issue record says and thirty days at most."""
    return BATCH_LIFE if channel == 2 and subtype in (2, 3) else SHOWN_LIFE


def revoke_request(cid, acct, r):
    """6.5. Whoever holds `r` can send it, over any transport. It has no reply that says anything."""
    return b"\x0a" + cid + acct + r


def kex_alt(kex):
    """The bit of `kex_alts` for a key-exchange identifier. 255, no exchange, has none."""
    return 1 << kex if kex < 16 else 0


def device_leg(comps):
    """9.3: the level a device's component records support, and the key exchanges its network
    components rode on. comps: [(record, verified, source)]. `verified` is the check of 6.3, on
    a direct or an optical component. `source` is what the old device's records supported, for
    a transfer: 9.3 resolves a transfer through its source, and the old device is the one
    party besides the centre that can say what that was."""
    level, alts, optical = 0, 0, []
    for record, verified, source in comps:
        channel, kex = record[17], record[19]
        if channel == 3:
            level, alts = max(level, 1), alts | kex_alt(kex)
        elif channel == 4 and source is not None:
            level, alts = max(level, source[0]), alts | source[1]
        elif verified and channel == 1:
            level = 3
        elif verified and channel == 2:
            level = max(level, 2)
            optical.append((record[21:37], record[37:53]))       # its introducer and that introducer's root
    if any(a[0] != b[0] and a[1] != b[1] for a in optical for b in optical):
        level = 3                                        # two introducers under two roots
    return level, alts


def site_claim(comps):
    alts = 0
    for c in comps:
        if c["kex"] != 255:
            alts |= 1 << c["kex"]
    return claim(site_level(comps), 0, alts)


def site_auth_tag(sc, pre):
    """Proof, on every site component after the first, that the sender holds the current chain key."""
    return MAC(derive(sc, L("MC1 site auth")), pre)


def site_mix(sc, component_id):
    """A value derived from a site chain key for one component change. It cannot open a ticket
    and yields no other chain key, so a site may hold it while an activation is outstanding."""
    return derive(sc, L("MC1 site mix") + component_id)


def changed_chain(ch, site_id, old_next):
    """The chain key a later component produces at the epoch it takes effect."""
    if ch.get("mix") is not None:
        return combine(ch["T"], [(10, site_id, ch["mix"]), (3, ch["component_id"], ch["sk"])])
    return combine(ch["T"], [(1, site_id, old_next), (3, ch["component_id"], ch["sk"])])


def step_site_chain(st, site_id, e_now, keep_prev=False):
    """Advance a site chain key to epoch e_now, applying a scheduled generation change on the way.
    The same code runs at the centre and at the site."""
    while st["E"] < e_now:
        if keep_prev:
            st["prev"] = (st["g"], st["E"], derive(st["SC"], L("MC1 ticket") + u32(st["g"])))
        nxt = derive(st["SC"], L("MC1 site epoch"))
        ch = st["change"]
        if ch is not None and ch["E_eff"] == st["E"] + 1:
            nxt = changed_chain(ch, site_id, nxt)
            st["g"], st["change"] = ch["g"], None        # the component secret is deleted here
            st.setdefault("since", {})[ch["g"]] = ch["E_eff"]
            if "claim" in ch:
                st["claim"] = ch["claim"]
        st["SC"], st["E"] = nxt, st["E"] + 1


def confirmed_generation(st):
    """The newest generation of a site's key at a centre that the centre has confirmed to the
    site: the one a checked activation response has scheduled, if one is waiting to take effect,
    and otherwise the one in use. Zero before the first. `st` is the site's state for the centre.
    A site steps its chain only when it needs a key, so a change whose epoch has come may still
    be waiting here. It counts either way."""
    return st["change"]["g"] if st["change"] is not None else st["g"]


def leg_renewed(intervals, e_eff, g=2):
    """Open issue 18 of Draft 0.7. A breach of a centre exposes a site's chain key there. After
    the breach ends, whoever kept that key can still make tickets, with any claim in them, until
    the site's key changes generation with a component the thief never saw.

    A first component takes effect in the epoch it is activated, a later one GEN_DELAY epochs
    on. A site sends an activation request only in the epoch the component was asked for, or the
    next (RULES["asked_epoch"]), and takes an answer only for the epoch a request names or the
    one before (RULES["effect_epoch"]). A component is issued after it is asked for. So
    generation g, which took effect in epoch e_eff, rests on a component issued no earlier than
    (e_eff - GEN_DELAY - 1) * EPOCH, or (e_eff - 1) * EPOCH if it is the first. That must be
    later than the end of every breach.

    Who asked knows when: the site on the TLS path, the operator's device on an operator's. No
    centre's word enters. Before `asked_epoch` the step from the epoch to the time of issue
    rested on a centre dropping a component COMPONENT_LIFE after issuing it. A thief who kept
    a component's secret from a breach drops nothing.

    The two sides of the comparison are read on two clocks. Epochs are counted on the clock of
    whoever asked, and the end of a breach is a time governance states. An asker whose clock is
    SKEW ahead of governance's asks at the last moment of a breach at a time that reads as SKEW
    after the end. So the component must have been asked for more than SKEW after the end
    (RULES["breach_clock"]).

    A breach that has not ended is not this rule's business: `leg_clean` never passes one."""
    if e_eff is None:
        return False
    issued_after = (e_eff - (0 if g == 1 else GEN_DELAY) - 1) * EPOCH
    allowance = SKEW if RULES["breach_clock"] else 0
    return all(end >= OPEN or issued_after > end + allowance for _, end in intervals)


def stricter_age(*ages):
    """The stricter of several maximum ages. Zero means "never expires", which is the weakest, so
    the stricter value is the smallest that is not zero."""
    limited = [a for a in ages if a]
    return min(limited) if limited else 0


def stricter(*policies):
    """The stricter of several policies in every setting. Profile 1 (federated) is the stricter."""
    return dict(profile=min(p["profile"] for p in policies),
                min_centres=max(p["min_centres"] for p in policies),
                tolerance=max(p["tolerance"] for p in policies),
                min_assurance=max(p["min_assurance"] for p in policies),
                max_age=stricter_age(*(p["max_age"] for p in policies)))


def policy_rest(policy):
    """The policy settings an assurance record carries beside the profile and the tolerance. With
    these in the record, two ends that disagree on any setting build different records, and the
    disagreement stops a first contact or refuses a refresh (found by the fourth review)."""
    return u8(policy["min_centres"]) + u8(policy["min_assurance"]) + u16(policy["max_age"])


def refresh_policy(stored, current):
    """The policy a refresh runs under and leaves behind: it may raise the stored one, never
    lower it. A request that names profile T for a pairing stored as F is refused without a
    rule of its own: the stored policy asks for two centres, and a request under T has one."""
    return stricter(stored, current)


# ---------------------------------------------------------------- layer 1: centre
class Centre:
    def __init__(self, cid):
        self.cid = u16(cid)
        self.pending = {}      # enrol_id -> dict(seed, R, level)
        self.accounts = {}
        self.act_cache = {}    # H(ActivateRequest) -> response
        self.sites = {}        # site_id -> dict(g, E, SC, claim)
        self.trusted_bits = 0b10
        self.policy_version = 1                  # the policy table this centre evaluates claims under
        self.l5 = None                           # its layer 5 (l5.Publisher), where a test gives it one

    # issuing is done out of band in this model
    def issue(self, enrol_id, seed, channel=2, subtype=1, kex=255, level=2, introducer=Z16, root=Z16, alts=0,
              life=None, source=None, close_old=False):
        """`level` is what this centre will say the component is worth: the model has no
        introducers to derive it from, and a test may make a centre say too much. `alts` is the
        key exchanges a transferred account's network components rode on. `life`: how long the
        component may wait unused, where an issue record says less than the most allowed.
        `source` and `close_old`: the account a transfer comes from, and whether it closes."""
        longest = component_life(channel, subtype)
        life = longest if life is None else life
        if life > longest:
            raise Reject("expiry")
        R = (b"\x05" + enrol_id + u8(channel) + u8(subtype) + u8(kex) + u8(0)
             + introducer + root + u64(Env.now) + u32(0))
        self.pending[enrol_id] = dict(seed=seed, R=R, level=level, fails=0,
                                      alts=kex_alt(kex) if channel == 3 else alts,
                                      expires=Env.now + life, source=source, close_old=close_old)

    @staticmethod
    def _activated(ent):
        """The record as the device gets it. `activated_on` is the day of activation (6.1): the
        component may have been issued on an earlier one."""
        return ent["R"][:-4] + u32(Env.now // 86400)

    def _lapse(self):
        """What time alone removes, done before anything is looked up. 6.4: a pending account is
        deleted after 24 hours, and the response kept for it. 6.2: an unused component expires,
        and its seed is erased. 6.8: a retired account's final response is kept for 24 hours.

        Expiry so comes first among the checks of a component: a wrong tag is counted against
        nothing that could no longer be used."""
        for acct in [k for k, a in self.accounts.items()
                     if a["status"] == "pending" and Env.now > a["created"] + PENDING_LIFE]:
            self.act_cache.pop(self.accounts.pop(acct)["act"], None)
        for enrol in [k for k, e in self.pending.items() if Env.now > e["expires"]]:
            del self.pending[enrol]
        for a in self.accounts.values():
            if a["status"] == "closed" and a["last_resp"] is not None and Env.now > a["closed"] + FINAL_LIFE:
                a["last_h"], a["last_resp"] = None, None

    def _close(self, acct, final=(None, None)):
        """Close an account: by its revocation secret, by a retire request, or because the
        account it was moved to has made its first exchange. The chain key is erased at once,
        with everything a request could be answered from. `final` is the retire request's hash
        and its response, which 6.8 keeps for 24 hours.

        A transfer the account began and nobody has finished dies with it: the component, and
        an account made from it that has made no exchange. Past that first exchange the new
        account stands on its own, with its own revocation secret."""
        a = self.accounts[acct]
        self.act_cache.pop(a.pop("act", None), None)
        a.update(status="closed", CK=None, closed=Env.now, last_h=final[0], last_resp=final[1])
        for enrol in [k for k, e in self.pending.items() if e["source"] == acct]:
            del self.pending[enrol]
        for other in [k for k, b in self.accounts.items() if b["status"] == "pending" and b["source"] == acct]:
            self.act_cache.pop(self.accounts.pop(other)["act"], None)

    def handle_revoke(self, req):
        """6.5. A revoke request closes the account whose commitment its `r` opens. The answer
        is nothing, whatever happened: `r` is no secret once it has been sent, so no reply
        could be authenticated, and one that differed would say whether an account exists."""
        if len(req) == 51 and req[:1] == b"\x0a" and req[1:3] == self.cid:
            a = self.accounts.get(req[3:19])
            if a is not None and a["status"] != "closed" and eq(a["revoke"], H(L("MC1 revoke") + req[19:])[:32]):
                self._close(req[3:19])
        return b""

    def _new_site(self, site_id, **kw):
        st = dict(site_id=site_id, g=0, E=None, SC=None, claim=claim(0), comps=[], pending=None,
                  change=None, key=None, operators=set(), last_act=None, seen={}, last_tls=None, since={})
        st.update(kw)
        return st

    def add_site(self, site_id, sc, level=2):
        """A shortcut used by most tests: an association already in place at generation 1."""
        self.sites[site_id] = self._new_site(site_id, g=1, E=Env.now // EPOCH, SC=sc, claim=claim(level),
                                             since={1: Env.now // EPOCH})

    def register_site(self, site_id, verify_key, operators=()):
        """Stands for layer 5: the centre knows the site's verification key and which accounts
        may relay components for it. Draft 0.3 does not yet say how an operator is authorised."""
        self.sites[site_id] = self._new_site(site_id, key=verify_key, operators=set(operators))

    def _site_tk(self, st):
        step_site_chain(st, st["site_id"], Env.now // EPOCH)
        return derive(st["SC"], L("MC1 ticket") + u32(st["g"]))

    # ---- section 6.10: site components
    def _drop_pending(self, st):
        """Forget a component that was used, voided or left to expire, and with it the stored
        reply that still holds its secret."""
        st["pending"], st["last_tls"] = None, None

    def _expire(self, st):
        """An unused component stops counting after COMPONENT_LIFE. Checked wherever a pending
        component is looked at, not only when another one is asked for."""
        if RULES["fresh_requests"] and st["pending"] and Env.now > st["pending"]["created"] + COMPONENT_LIFE:
            self._drop_pending(st)

    def _new_component(self, st, path, operator=None, operator_level=0, kex=255):
        self._expire(st)
        if st["SC"] is not None:
            # A change is scheduled until its epoch, by this centre's clock. A chain that is
            # stepped only when a ticket is asked for would say so for longer.
            step_site_chain(st, st["site_id"], Env.now // EPOCH)
        if st["pending"] is not None or st["change"] is not None:
            raise Reject("a component is pending")
        st["pending"] = dict(component_id=rand(16), sk=rand(32), path=path, operator=operator,
                             operator_level=operator_level, fails=0, created=Env.now, kex=kex)
        return st["pending"]["component_id"] + st["pending"]["sk"]

    def handle_site_component_request(self, req, kex=1):
        """The TLS path. The reply travels inside TLS, which the model does not represent beyond
        `kex`, the key exchange of the connection this request arrived on."""
        n = 108 if RULES["fresh_requests"] else 100
        if len(req) != n or req[:1] != b"\x09" or req[1:3] != self.cid:
            raise Reject("malformed")
        st = self.sites.get(req[3:19])
        if st is None or (st["key"] is None and self.l5 is None):
            raise Reject("unknown site")
        # The online key that signs. With layer 5 it is the key of the certificate the request
        # names, which the site's record must list. Without, the model is told the key.
        key = st["key"] if st["key"] is not None else self.l5.site_key(req[3:19], req[19:35])
        self._expire(st)
        if RULES["fresh_requests"]:
            if not eq(req[-32:], sig_stub(key, L("MC1 site comp") + req[:-32])):
                raise Reject("signature")
            if st["last_tls"] and st["last_tls"][0] == H(req) and st["pending"] \
                    and st["pending"]["component_id"] == st["last_tls"][1][:16]:
                if kex != st["pending"]["kex"]:          # the secret would cross a second key exchange
                    raise Reject("a retry must use the key exchange of the first attempt")
                return st["last_tls"][1]                 # a retry of the same request: the same reply
            nonce, issued = req[35:67], struct.unpack(">Q", req[67:75])[0]
            st["seen"] = {k: v for k, v in st["seen"].items() if v > Env.now}
            if abs(Env.now - issued) > SKEW or nonce in st["seen"]:
                raise Reject("stale or repeated request")
            reply = self._new_component(st, path=1, kex=kex)
            st["seen"][nonce] = issued + 2 * SKEW
            st["last_tls"] = (H(req), reply)
            return reply
        if not eq(req[-32:], sig_stub(key, req[:-32])):
            raise Reject("signature")
        return self._new_component(st, path=1, kex=kex)

    def handle_site_activate(self, req):
        """Checks run in this order, and the order matters: the tag (which needs the component
        secret, and counts against it), the observed values, the epoch (not counted), then the
        proof of the chain key (counted). Someone without the secret is stopped at the first.
        Someone with only the secret gets three tries at the last."""
        n = 138 if RULES["epoch_field"] else 134
        if len(req) != n or req[:1] != b"\x06" or req[1:3] != self.cid:
            raise Reject("malformed")
        site_id, comp_id = req[3:19], req[19:35]
        st = self.sites.get(site_id)
        if st is None:
            raise Reject("unknown site")
        hreq = H(req)
        last = st["last_act"]
        if last is not None and ACT_KEEP is not None and Env.now > last[2] + ACT_KEEP:
            last = st["last_act"] = None
        if last is not None and last[0] == hreq:
            return last[1]                               # an identical request: the identical response
        self._expire(st)
        pend = st["pending"]
        if pend is None or pend["component_id"] != comp_id:
            raise Reject("no such component")
        if st["change"] is not None:
            # Cannot happen: no component is issued while a change is scheduled. It is checked
            # because the epoch rule below relies on it. Deriving the next epoch's chain key from
            # the current one is right only if no change takes effect in between.
            raise Reject("a change is scheduled")
        ak = derive(pend["sk"], L("MC1 site activate") + self.cid + site_id + comp_id)
        pre, site_auth, tag1 = req[:-64], req[-64:-32], req[-32:]
        if not eq(tag1, MAC(ak, L("MC1 act1") + pre + site_auth)):
            pend["fails"] += 1
            if pend["fails"] >= 3:
                self._drop_pending(st)
            raise Reject("bad tag")
        obs = req[67:70]
        if obs[0] != pend["path"] or (pend["path"] == 1 and obs[2] != pend["kex"]):
            raise Reject("observed values differ from the record")
        first = st["SC"] is None
        mix = None
        if first:
            if site_auth != bytes(32):
                raise Reject("site auth")
            e_now = Env.now // EPOCH
            if RULES["effect_epoch"] and RULES["epoch_field"] \
                    and struct.unpack(">I", req[70:74])[0] not in (e_now, e_now + 1):
                raise Reject("epoch")                    # the site builds a new request in its present epoch
        else:
            step_site_chain(st, site_id, Env.now // EPOCH)
            e_now, sc = st["E"], st["SC"]
            if RULES["epoch_field"]:
                e_req = struct.unpack(">I", req[70:74])[0]
                if e_req == e_now + 1:
                    sc = derive(sc, L("MC1 site epoch"))     # computed for this check only
                elif e_req != e_now:
                    raise Reject("epoch")                # not counted as a failed attempt
            if not eq(site_auth, site_auth_tag(sc, pre)):
                pend["fails"] += 1
                if pend["fails"] >= 3:
                    self._drop_pending(st)
                raise Reject("site auth")
            mix = site_mix(sc, comp_id) if RULES["mix_value"] else None
        comp = dict(component_id=comp_id, path=obs[0], hop=obs[1], kex=obs[2],
                    operator=pend["operator"], operator_level=pend["operator_level"])
        comps = st["comps"] + [comp]
        g_new, e_eff = (1, e_now) if first else (st["g"] + 1, e_now + GEN_DELAY)
        cl = site_claim(comps)
        record = (b"\x08" + comp_id + site_id + obs + u8(pend["operator_level"]) + u64(Env.now)
                  + u32(g_new) + u32(e_eff))
        body = b"\x07" + rand(32) + record + cl
        T = req + body
        resp = body + MAC(ak, L("MC1 act2") + T)
        # ---- commit (one transaction) ----
        if first:
            st.update(g=1, E=e_now, SC=derive(pend["sk"], L("MC1 site chain") + H(T)), claim=cl,
                      since={1: e_now})
        else:
            st["change"] = dict(g=g_new, E_eff=e_eff, sk=pend["sk"], T=T, component_id=comp_id, claim=cl,
                                mix=mix)
        st["comps"] = comps
        st["accepted"] = (g_new, e_eff, comp_id)         # what the centre's next snapshot says of this site
        self._drop_pending(st)
        # The response is kept until this site activates a later component, which it can only do
        # once it holds the key this response leads to. A site that is out of reach for a long
        # time can still fetch it.
        st["last_act"] = (hreq, resp, Env.now)
        return resp

    def handle_activate(self, req):
        self._lapse()
        hreq = H(req)
        if hreq in self.act_cache:
            return self.act_cache[hreq]
        if len(req) != 118 or req[:1] != b"\x03" or req[1:3] != self.cid:
            raise Reject("malformed")
        enrol, obs, tag1 = req[3:19], req[51:54], req[86:118]
        ent = self.pending.get(enrol)
        if ent is None:
            raise Reject("unknown entry")
        ak = derive(ent["seed"], L("MC1 activate") + self.cid + enrol)
        if not eq(tag1, MAC(ak, L("MC1 act1") + req[:86])):
            ent["fails"] += 1
            if ent["fails"] >= 3:
                del self.pending[enrol]
            raise Reject("bad tag")
        if obs != ent["R"][17:20]:
            raise Reject("observed channel differs")
        acct = rand(16)
        cl = claim(ent["level"], 0, ent["alts"])         # 9.3: a bit for each exchange a network component rode on
        body = b"\x04" + acct + rand(32) + self._activated(ent) + cl
        T = req + body
        resp = body + MAC(ak, L("MC1 act2") + T)
        self.accounts[acct] = dict(n=0, CK=derive(ent["seed"], L("MC1 chain") + H(T)), last_h=None,
                                   last_resp=None, claim=cl, revoke=req[54:86], status="pending",
                                   created=Env.now, act=hreq, source=ent["source"],
                                   closes=ent["source"] if ent["close_old"] else None)
        del self.pending[enrol]
        self.act_cache[hreq] = resp
        return resp

    def handle_exchange(self, req):
        if len(req) < 27 + 16 or req[:1] != b"\x10" or req[1:3] != self.cid:
            raise Reject("malformed")
        self._lapse()
        acct, m = req[3:19], struct.unpack(">Q", req[19:27])[0]
        a = self.accounts.get(acct)
        if a is None:
            raise Reject("no account")
        if m == a["n"] - 1 and a["last_h"] == H(req):
            return a["last_resp"]
        if a["status"] == "closed":
            raise Reject("no account")                   # as for an account this centre never held
        if m != a["n"]:
            raise Reject("counter")
        head = req[:27]
        body = unseal(derive(a["CK"], L("MC1 req")), Z12, head, req[27:])
        status, payload, mix = self._execute(a, acct, m, body[0], body[1:])
        rhead = b"\x11" + head[1:]
        resp = rhead + seal(derive(a["CK"], L("MC1 resp")), Z12, rhead, u8(status) + a["claim"] + payload)
        nxt = derive(a["CK"], L("MC1 ratchet"))
        # ---- commit (one transaction) ----
        a["CK"] = mix(nxt) if mix else nxt
        a["n"] += 1
        a["last_h"], a["last_resp"] = H(req), resp
        if a["status"] == "pending":
            # The first exchange shows the device has the activation response. 6.4 keeps it
            # for a repeat only while the account is pending.
            self.act_cache.pop(a.pop("act"), None)
            a["status"] = "active"
            if a["closes"] is not None and self.accounts[a["closes"]]["status"] != "closed":
                self._close(a["closes"])                 # 6.7, step 5
        if body[0] == 7 and status == 0:
            self._close(acct, final=(H(req), resp))      # 6.8: retired, and the final response kept
        return resp

    def _execute(self, a, acct, m, rtype, pl):
        if rtype == 0:
            return 0, b"", None
        if rtype == 1:                                   # add component
            if len(pl) != 83:
                return 4, b"", None
            enrol, tag1 = pl[:16], pl[51:]
            ent = self.pending.get(enrol)
            if ent is None:
                return 4, b"", None
            ak = derive(ent["seed"], L("MC1 activate") + self.cid + enrol)
            if not eq(tag1, MAC(ak, L("MC1 add1") + self.cid + acct + u64(m) + pl[:51])):
                ent["fails"] += 1                        # the limit of 6.4, whichever way the seed is tried
                if ent["fails"] >= 3:
                    del self.pending[enrol]
                return 4, b"", None
            if pl[48:51] != ent["R"][17:20]:
                return 4, b"", None
            level = max(a["claim"][0], ent["level"])
            cl = claim(level, 0, struct.unpack(">H", a["claim"][2:4])[0] | ent["alts"])
            body = rand(32) + self._activated(ent) + cl
            t_add = L("MC1 add") + self.cid + acct + u64(m) + pl + body
            seed = ent["seed"]
            del self.pending[enrol]
            a["claim"] = cl
            return 0, body + MAC(ak, L("MC1 add2") + t_add), \
                (lambda ck: combine(t_add, [(1, acct, ck), (2, enrol, seed)]))
        if rtype == 3:                                   # ticket
            if len(pl) != 48:
                return 4, b"", None
            site_id, bind = pl[:16], pl[16:]
            st = self.sites.get(site_id)
            if st is None or st["SC"] is None:
                return 2, b"", None
            if self.l5 is not None and self.l5.suspended(site_id):
                return 2, b"", None                      # 12.6: "unknown or inactive site"
            tk = self._site_tk(st)
            tid, k_c = rand(16), rand(32)
            thead = b"\x20" + self.cid + site_id + u32(st["g"]) + u32(st["E"]) + tid
            issued = Env.now
            rest = (a["claim"] + st["claim"] + u32(self.policy_version)
                    + u64(issued) + u64(issued + TICKET_LIFE))
            ticket = thead + seal(derive(tk, L("MC1 tkt") + tid), Z12, thead, k_c + bind + rest)
            # `site_state`: the version of the site's record that this centre holds (layer 5), and
            # the epoch in which the generation of this ticket took effect. The device cannot open
            # the ticket, and needs that epoch for the record it will build (see `build_ar`).
            return 0, k_c + ticket + rest + u32(st.get("record_version", 0)) + u32(st["since"][st["g"]]), None
        if rtype == 4:                                   # relay a site component to its operator
            if len(pl) != 16:
                return 4, b"", None
            st = self.sites.get(pl)
            granted = self.l5 is not None and self.l5.may_relay(pl, acct)
            if st is None or not (acct in st["operators"] or granted):
                return 3, b"", None
            try:
                return 0, self._new_component(st, path=2, operator=acct, operator_level=a["claim"][0]), None
            except Reject:
                return 5, b"", None
        if rtype == 9:                                   # an operator presents a site's grant (layer 5)
            if self.l5 is None:
                return self._not_served()
            try:
                self.l5.authorise(acct, pl)
            except Reject:
                return 3, b"", None
            return 0, b"", None
        if rtype == 5:                                   # transfer
            if len(pl) != 49 or pl[48] > 1:
                return 4, b"", None
            if pl[:16] in self.pending:
                # 6.7: a transfer makes a pending component. It does not write over one that is
                # held, whoever it was issued to.
                return 4, b"", None
            self.issue(pl[:16], pl[16:48], channel=4, subtype=0, level=a["claim"][0],
                       alts=struct.unpack(">H", a["claim"][2:4])[0], source=acct, close_old=pl[48] == 1)
            return 0, b"", None
        if rtype == 6:                                   # a new revocation commitment (6.5)
            if len(pl) != 32:
                return 4, b"", None
            a["revoke"] = pl
            return 0, b"", None
        if rtype == 7:                                   # retire: `handle_exchange` closes the account
            return (0 if pl == b"" else 4), b"", None
        if rtype not in REQ_TYPES:
            return 4, b"", None                          # 12.1: a value outside the table is malformed
        return self._not_served()

    @staticmethod
    def _not_served():
        """A request type of the table of 12.6 that this centre does not serve: here Issue and
        Fetch, and a grant where there is no layer 5. The request was well formed, and status 4
        would say it was not: a device cannot tell a centre that lacks a feature from its own
        mistake, and asks again."""
        return (NOT_SERVED if RULES["not_served"] else 4), b"", None


# ---------------------------------------------------------------- layers 2 and 3: site
class Site:
    def __init__(self, site_id, f=None, min_centres=1, min_assurance=1):
        self.site_id = site_id
        self.tol = {FED: 1, TRUSTED: 0} if f is None else {FED: f, TRUSTED: f}
        self.identity = rand(32)                 # stand-in for an SLH-DSA identity key
        self.identity_hash = H(self.identity)[:32]
        self.operators = {}                      # cid -> who runs that centre, as the manifest held names them
        self.centres = {}                        # cid -> dict(g, E, SC, prev=(E, TK))
        self.min_centres, self.min_assurance = min_centres, min_assurance
        self.max_age = 0                         # days an assurance record counts for; 0 = never expires
        self.trusted_bits = 0b10
        self.broken = False                      # the policy table held declares a break (section 11.1)
        self.unused = set()                      # centres not active in the manifest held, or no longer used
        self.pairings = {}                       # pid -> dict(gen, PK, status, ars, created, policy, mode)
        self.modes = {HYBRID, SYM}               # the modes in which this site accepts a new pairing
        self.resp_store = {}                     # H(fc) -> (response, keep_until)
        self.replay = {}                         # (cid, ticket_id) -> keep_until
        self.sessions = {}                       # sess_id -> dict
        self.skew = 0                            # this site's clock error, in seconds
        self.policy_version = 1                  # the newest policy table this site holds, from layer 5
        self.compromised = {}                    # cid -> [(start, end)], from that table
        self.online = None                       # (online key, its certificate), where a test gives it one
        self.asked = {}                          # cid -> {H(request): when this site first built it}, oldest first

    def now(self):
        return Env.now + self.skew

    def add_centre(self, cid, sc):
        """The shortcut that matches Centre.add_site."""
        self.centres[cid] = dict(g=1, E=self.now() // EPOCH, SC=sc, prev=None, change=None, act=None,
                                 since={1: self.now() // EPOCH})

    # ---- section 6.10: site components
    def signer(self):
        """(key, cert_id) for what an online key signs. A site that has been given an online key
        signs with it and names its certificate. Otherwise the model signs with the identity key
        and names none, which is the short cut most tests take."""
        if self.online is None:
            return self.identity, Z16
        return self.online[0], H(L("MC1 cert") + self.online[1])[:16]

    def component_request(self, cid, cert_id=None):
        """The TLS path: ask the centre for a component, signed with the online key."""
        st = self.centres.get(cid)
        if RULES["held_request"] and st is not None:
            if st["SC"] is not None:
                step_site_chain(st, self.site_id, self.now() // EPOCH, keep_prev=True)    # a change that has come is not waited on
            if st["act"] is not None or st["change"] is not None:
                # The centre would refuse it. And a second component would have the site discard
                # a secret, or a value derived for the first, that it may not discard.
                raise Reject("this site holds a component from that centre, or waits on a change there")
        key, named = self.signer()
        body = b"\x09" + cid + self.site_id + (named if cert_id is None else cert_id) + rand(32)
        if RULES["fresh_requests"]:
            body += u64(self.now()) + u8(2)
            req = body + sig_stub(key, L("MC1 site comp") + body)
        else:
            body += u8(2)
            req = body + sig_stub(key, body)
        self.asked.setdefault(cid, {})[H(req)] = self.now()      # kept with the request, and sent again unchanged
        return req

    def _asked(self, cid, request):
        """When the component that answers `request` was asked for. A second request does not
        move the time of the first: the reply to the first may still be on its way, and its
        secret is as old as that request. A reply comes on the connection of its request, so a
        site knows which it answers. A request is dropped when its reply comes: whatever the
        site then makes of the component, no second reply answers it."""
        times = self.asked.get(cid, {})
        if request is not None and RULES["asked_request"]:
            if H(request) not in times:
                raise Reject("no request of this site's asked for that component")
            return times.pop(H(request)) if RULES["held_request"] else times[H(request)]
        if RULES["held_request"]:
            if len(times) != 1:
                # (The model's caller names no connection. With one request held it can only be
                # that one. With none, or with two, the reply answers nothing the site can name.)
                raise Reject("no request of this site's asked for that component")
            return times.pop(next(iter(times)))
        return list(times.values())[-1] if times else self.now()

    def component_begin(self, cid, component_id, sk, path, hop, kex=255, rebuild=False, asked=None, request=None):
        """Build the activation request for a component that has arrived. Stored before it is
        sent, and resent unchanged.

        Under the agreed rules a request names the site's epoch, so once the site's clock has
        moved to a later epoch it may build a new one (rebuild=True). It keeps every request it
        has sent until one of them is answered: an earlier one may be the one the centre accepted.

        asked: when the component was asked for, by the clock of whoever asked. On the TLS path
        that is this site, and it knows. On an operator's path the operator's device asked, and
        says when: the site takes its word for that as it takes the secret from its hands. With
        none given, the component arrived the moment it was asked for. request: on the TLS path,
        the request this component answers. The time is that request's (RULES["asked_request"]).

        A request is built only in the epoch the component was asked for, or the next
        (RULES["asked_epoch"]). The epoch a key takes effect is what later says a breach did not
        touch it, and it means that only if it is tied to when the component was issued. A
        component is issued after it is asked for, so the asker's clock ties it. A centre drops
        a component an hour after issuing it. A thief who kept the secret does not."""
        st = self.centres.setdefault(cid, dict(g=0, E=None, SC=None, prev=None, change=None, act=None))
        act = st["act"]
        holds = "this site holds a component from that centre, or waits on a change there"
        if RULES["held_request"] and act is not None and request is not None and H(request) in self.asked.get(cid, {}):
            # The reply to another request, while a component is in hand. Its request is dropped
            # as any is. The component is not taken: the one in hand may not be discarded.
            del self.asked[cid][H(request)]
            raise Reject(holds)
        if act is not None:
            stale = RULES["epoch_field"] and self.now() // EPOCH > act["tries"][-1]["epoch"]
            if RULES["asked_epoch"]:
                live = self.now() // EPOCH <= act["asked"] // EPOCH + 1
            else:
                live = self.now() <= act["since"] + COMPONENT_LIFE + EPOCH    # after that the centre has dropped it
            if not (rebuild and stale and live):
                return act["tries"][-1]["req"]
        else:
            if asked is None:
                asked = self._asked(cid, request) if path == 1 else self.now()
            if RULES["held_request"] and st["SC"] is not None:
                step_site_chain(st, self.site_id, self.now() // EPOCH, keep_prev=True)    # a change that has come is not waited on
                if st["change"] is not None:
                    # By either path. The request, if there was one, is dropped already. An
                    # operator who carried the component loses nothing and comes again.
                    raise Reject(holds)
            if RULES["asked_epoch"] and RULES["epoch_field"]:
                if asked > self.now() + SKEW:
                    raise Reject("the component was asked for in the future")
                if self.now() // EPOCH > asked // EPOCH + 1:
                    raise Reject("the component was asked for too long ago")
        ak = derive(sk, L("MC1 site activate") + cid + self.site_id + component_id)
        pre = b"\x06" + cid + self.site_id + component_id + rand(32) + u8(path) + u8(hop) + u8(kex)
        site_auth, base, mix = bytes(32), None, None
        if st["SC"] is not None:
            step_site_chain(st, self.site_id, self.now() // EPOCH, keep_prev=True)
        if RULES["epoch_field"]:
            pre += u32(self.now() // EPOCH)              # the epoch this site is in, by its own clock
        if st["SC"] is not None:                         # every component after the first
            site_auth = site_auth_tag(st["SC"], pre)
            base = (st["E"], st["SC"]) if RULES["keep_chain_base"] else None
            mix = site_mix(st["SC"], component_id) if RULES["mix_value"] else None
        req = pre + site_auth + MAC(ak, L("MC1 act1") + pre + site_auth)
        attempt = dict(req=req, obs=pre[67:70], base=base, mix=mix, epoch=self.now() // EPOCH)
        if act is None:
            st["act"] = dict(ak=ak, sk=sk, component_id=component_id, tries=[attempt], since=self.now(),
                             asked=asked)
        else:
            act["tries"].append(attempt)
        return req

    def component_requests(self, cid):
        """Every activation request still outstanding for the component in hand, oldest first."""
        act = self.centres[cid]["act"]
        return [t["req"] for t in act["tries"]] if act else []

    def component_retry(self, cid, send):
        """Resend EVERY request still outstanding, oldest first, and finish on the first valid
        response. `send(req)` returns the centre's response or raises Reject. Resending only the
        newest is not enough: the centre may have accepted an earlier one. True if finished."""
        for req in self.component_requests(cid):
            try:
                self.component_finish(cid, send(req))
                return True
            except Reject:
                continue
        return False

    def component_abandon(self, cid):
        """Give up on a component altogether, deleting its secret and the value derived for it.
        NOT SAFE unless the site knows the centre did not accept any request for it. Nothing in
        the protocol yet tells a site that: see notes/review-4-assessment.md, item 6."""
        self.centres[cid]["act"] = None

    def component_give_up(self, cid, entry, snapshot_time):
        """Give up on a component, safely. `entry` is this site's own entry in a snapshot of the
        centre and `snapshot_time` is that snapshot's. `l5.give_up_activation` takes both from
        one snapshot the site has accepted, and checks that the entry is this site's. Nothing
        else should call this.

        A centre accepts an activation only while the component is unexpired, by its own clock,
        and a snapshot states everything the centre had accepted when it was made. So a snapshot
        made after the component expired says for good whether it was used. The site does not
        know the centre's clock at issue, only its own when the component arrived, and the two
        may differ by SKEW. If the site's clock read R then, the centre issued the component no
        later than R + SKEW by its own, and accepts it no later than R + SKEW + COMPONENT_LIFE.
        A snapshot dated later than that, by the centre's clock, is late enough, and one dated
        exactly then is not.

        That the two clocks differ by no more than SKEW is checked on the TLS path: the site's
        request for the component is dated, and the centre refuses one more than SKEW from its
        own time. On an operator's path nothing checks it. There it is an assumption.

        The entry shows the last activation the centre accepted: a generation, and a component.
        If the component is the one in hand, the centre accepted it, and the site finishes. If it
        is another, the entry must show the generation this site last confirmed (zero before the
        first). One it never confirmed means the centre accepted a component for this site that
        the site did not send. The site keeps what it has and tells its owner."""
        st = self.centres[cid]
        act = st["act"]
        if act is None:
            raise Reject("nothing to give up")
        if snapshot_time <= act["since"] + COMPONENT_LIFE + SKEW:
            raise Reject("the snapshot is not late enough to speak for this component")
        if entry["component"] == act["component_id"]:
            raise Reject("the centre accepted this component: finish it")
        if RULES["give_up_evidence"] and entry["g"] != confirmed_generation(st):
            raise Reject("the entry shows a generation this site never confirmed")
        st["act"] = None

    def component_finish(self, cid, resp):
        st = self.centres[cid]
        act = st["act"]
        if act is None or len(resp) != 126 or resp[:1] != b"\x07":
            raise Reject("malformed")
        for attempt in act["tries"]:                     # the response answers one of the requests sent
            T = attempt["req"] + resp[:-32]
            if eq(resp[-32:], MAC(act["ak"], L("MC1 act2") + T)):
                break
        else:
            raise Reject("bad tag")
        record = resp[33:86]
        if record[:1] != b"\x08" or record[1:17] != act["component_id"] or record[17:33] != self.site_id \
                or record[33:36] != attempt["obs"]:
            raise Reject("record differs from what was observed")
        g, e_eff = struct.unpack(">II", record[45:53])
        if RULES["effect_epoch"] and RULES["epoch_field"]:
            # The centre accepted this request in the epoch the request names, or the one before.
            # The site wrote that epoch from its own clock. So the epoch the key takes effect is
            # one of two numbers the site can work out, and a centre that reports another is not
            # believed: the site's record of it is what later says whether a breach touched the key.
            accepted = e_eff - (0 if st["SC"] is None else GEN_DELAY)
            if accepted not in (attempt["epoch"] - 1, attempt["epoch"]):
                raise Reject("the epoch the centre reports is not this request's")
        if st["SC"] is None:
            if g != 1:
                raise Reject("generation")
            st.update(g=1, E=e_eff, SC=derive(act["sk"], L("MC1 site chain") + H(T)), prev=None,
                      since={1: e_eff})
        else:
            if g != st["g"] + 1:
                raise Reject("generation")
            change = dict(g=g, E_eff=e_eff, sk=act["sk"], T=T, component_id=act["component_id"],
                          mix=attempt["mix"])
            step_site_chain(st, self.site_id, min(self.now() // EPOCH, e_eff - 1), keep_prev=True)
            if st["E"] >= e_eff and attempt["mix"] is not None:
                # The response came after the change took effect. The new key needs nothing from
                # the old chain beyond the value kept since the request was built.
                st.update(g=g, E=e_eff, SC=changed_chain(change, self.site_id, None))
                st.setdefault("since", {})[g] = e_eff
                change = None
            elif st["E"] >= e_eff:
                # The same, under the draft: the new key builds on the old chain at e_eff - 1,
                # which this site has stepped past.
                if attempt["base"] is None:
                    raise Reject("too late: the chain key this change builds on has been deleted")
                e0, sc = attempt["base"]
                if e0 > e_eff - 1:
                    raise Reject("too late")
                for _ in range(e_eff - 1 - e0):
                    sc = derive(sc, L("MC1 site epoch"))
                st.update(E=e_eff - 1, SC=sc, prev=None)
            st["change"] = change
        st["act"] = None
        step_site_chain(st, self.site_id, self.now() // EPOCH, keep_prev=True)

    def policy(self, profile):
        return dict(profile=profile, min_centres=max(self.min_centres, 2 if profile == FED else 1),
                    tolerance=self.tol[profile], min_assurance=self.min_assurance, max_age=self.max_age)

    def published_policy(self):
        """What layer 5 would publish, signed by the identity key. A device takes it from there."""
        return dict(tol=dict(self.tol), min_centres=self.min_centres, min_assurance=self.min_assurance,
                    max_age=self.max_age)

    def _tk(self, cid, g, e):
        st = self.centres.get(cid)
        if st is None or st["SC"] is None:
            raise Reject("centre")
        step_site_chain(st, self.site_id, self.now() // EPOCH, keep_prev=True)
        if (g, e) == (st["g"], st["E"]):
            return derive(st["SC"], L("MC1 ticket") + u32(g))
        # For 900 seconds into an epoch the previous epoch's key is still held. Across a
        # generation change that is the old generation's key.
        if st["prev"] and (g, e) == st["prev"][:2] and self.now() < st["E"] * EPOCH + PREV_KEEP:
            return st["prev"][2]
        raise Reject("generation or epoch")      # a silent rejection, never a kill switch

    def _sweep(self):
        self.resp_store = {k: v for k, v in self.resp_store.items() if v[1] > self.now()}
        self.replay = {k: v for k, v in self.replay.items() if v > self.now()}

    def first_contact(self, fc, refresh=None):
        """One transaction. `refresh` is the pairing when called from inside a session."""
        self._sweep()
        hfc = H(fc)
        if refresh is None and hfc in self.resp_store:
            return self.resp_store[hfc][0]
        if len(fc) < 55 or fc[:1] != b"\x21" or fc[1:17] != self.site_id:
            raise Reject("malformed")
        bind, profile, mode, hybrid, kex_bit, count = fc[17:49], fc[49], fc[50], fc[51], fc[52], fc[53]
        need = 54 + count * 159 + 32 + (32 if hybrid else 0) + 78
        if not 1 <= count <= 4 or len(fc) != need or hybrid not in (0, 1) or profile not in (1, 2):
            raise Reject("malformed")
        if not kex_fields_ok(hybrid, kex_bit):
            raise Reject("malformed")
        if not mode_ok(mode, hybrid, refresh["mode"] if refresh is not None else None, self.modes):
            raise Reject("mode")
        if RULES["declared_break"] and self.broken and hybrid:
            raise Reject("break")                        # 11.3: no new pairing in hybrid mode
        pos, contribs, rows, seen, keep = 54, [], [], [], 0
        for _ in range(count):
            t = fc[pos:pos + 159]
            pos += 159
            cid, g, e, tid = t[1:3], *struct.unpack(">II", t[19:27]), t[27:43]
            if t[:1] != b"\x20":
                raise Reject("malformed")
            if RULES["standing_centre"] and cid in self.unused:
                raise Reject("centre")                   # not active in the manifest held, or no longer used
            if t[3:19] != self.site_id:
                raise Reject("ticket")
            body = unseal(derive(self._tk(cid, g, e), L("MC1 tkt") + tid), Z12, t[:43], t[43:])
            k_c, tbind, dcl, scl = body[:32], body[32:64], body[64:72], body[72:80]
            version, issued, expires = struct.unpack(">IQQ", body[80:100])
            if tbind != bind or not version_ok(version, self.policy_version):
                raise Reject("ticket")
            e_eff = self.centres[cid].get("since", {}).get(g)    # when this site's key there took this generation
            if RULES["renewed_leg"] and not RULES["clean_leg"] \
                    and not leg_renewed(self.compromised.get(cid, ()), e_eff, g):
                # The rule as it stood before `clean_leg`: asked here of a breach that has ended,
                # with one that has not left to the scoring below.
                raise Reject("ticket")
            if not ticket_life_ok(issued, expires) or self.now() > expires + SKEW or self.now() < issued - SKEW:
                raise Reject("ticket")
            if (cid, tid) in self.replay:
                raise Reject("replay")
            seen.append((cid, tid))
            contribs.append((cid, k_c))
            rows.append((cid, g, e, e_eff or 0, dcl, scl, issued))
            keep = max(keep, expires + 600)
        if not strictly_ascending([c for c, _ in seen]):
            raise Reject("order")
        if not ticket_count_ok(profile, count):
            raise Reject("policy")
        dev_eph = fc[pos + 32:pos + 64] if hybrid else b""
        fchead = fc[:need - 78]
        ctx = pair_context(self.site_id, bind, profile, mode, self.identity_hash,
                           [c for c, _ in contribs], fc[54:54 + count * 159], hybrid, kex_bit)
        k_c_root = combine(ctx, [(4, cid16(c), k) for c, k in contribs])
        sealed = unseal(derive(k_c_root, L("MC1 fc req")), Z12, fchead, fc[need - 78:])
        refresh_of, base = sealed[6:22], struct.unpack(">Q", sealed[22:30])[0]
        if not sealed_profile_ok(sealed[0], profile):
            raise Reject("policy")
        device_policy = dict(profile=sealed[0], min_centres=sealed[1], tolerance=sealed[2],
                             min_assurance=sealed[3], max_age=struct.unpack(">H", sealed[4:6])[0])
        policy = stricter(self.policy(profile), device_policy)
        if refresh is not None:
            policy = refresh_policy(refresh["policy"], policy)
        f = policy["tolerance"]
        if contributions([r[0] for r in rows], self.operators) < policy["min_centres"]:
            raise Reject("policy")
        established = min(r[6] for r in rows)
        dead = dead_legs([(r[0], r[1], r[3]) for r in rows], self.compromised, established)
        if RULES["clean_leg"] and dead:
            # A breach touches this leg: it has not ended, or this site's key at that centre may
            # still be a thief's. Refused, and not merely counted for nothing: the record would
            # keep the ticket's claims, and whoever made the ticket chose them.
            raise Reject("ticket")
        level = evaluate([(r[4], r[5]) for r in rows], hybrid, kex_bit, self.trusted_bits, f, dead,
                         run_by([r[0] for r in rows], self.operators))
        if level < policy["min_assurance"]:
            raise Reject("assurance")
        if refresh is None:
            if refresh_of != Z16:
                raise Reject("refresh outside a session")
            pid = rand(16)
        else:
            if refresh_of != refresh["pid"] or base != refresh["gen"]:
                raise Reject("refresh base")
            pid = refresh["pid"]
        site_eph = b""
        k0 = k_c_root
        if hybrid:
            priv = X25519PrivateKey.from_private_bytes(rand(32))
            site_eph = priv.public_key().public_bytes(serialization.Encoding.Raw,
                                                      serialization.PublicFormat.Raw)
            y = priv.exchange(X25519PublicKey.from_public_bytes(dev_eph))
            k0 = combine(ctx + dev_eph + site_eph, [(8, bind[:16], k_c_root), (5, Z16, y)])
        ar = build_ar(pid, policy, mode, self.identity_hash, established,
                      hybrid, kex_bit, [r[:6] for r in rows])
        if refresh is not None:
            # 8.4: no response and no signature. The session authenticates both sides, and the
            # site answers with a state record.
            if not eq(sealed[30:62], H(ar)[:32]):
                raise Reject("the two sides would build different assurance records")
            resp = None
        else:
            key, cert_id = self.signer()
            rhead = b"\x22" + pid + rand(32) + hfc + cert_id + site_eph
            body = rhead + u16(len(ar) + 16) + seal(derive(k0, L("MC1 fc resp")), Z12, rhead, ar)
            resp = body + sig_stub(key, fc_sig_message(rhead, ar))
        # ---- commit (one transaction) ----
        for key in seen:
            self.replay[key] = keep
        if refresh is None:
            self.resp_store[hfc] = (resp, keep)
            self.pairings[pid] = dict(pid=pid, gen=0, status="pending", ars=[ar], created=self.now(),
                                      policy=policy, mode=mode, PK=derive(k0, L("MC1 pair chain") + pid + H(ar)))
        else:
            root = derive(k0, L("MC1 refresh root"))
            rctx = L("MC1 refresh") + pid + u64(base + 1) + hfc + H(ar)
            refresh["PK"] = combine(rctx, [(6, pid, refresh["PK"]), (7, pid, root)])
            refresh["gen"] += 1
            refresh["ars"].append(ar)
            refresh["policy"] = policy
        return resp

    # ---- sessions
    def handle_open(self, msg):
        if len(msg) != 49 or msg[:1] != b"\x30":
            raise Reject("malformed")
        p = next((p for p in self.pairings.values() if eq(sid_of(p["PK"]), msg[1:17])), None)
        if p is None:
            raise Reject("unknown session id")
        nonce = rand(32)
        s = combine(msg + nonce, [(6, p["pid"], p["PK"])])
        sess = dict(pid=p["pid"], rx=derive(s, L("MC1 d2s")), tx=derive(s, L("MC1 s2d")),
                    rseq=0, tseq=0, id=derive(s, L("MC1 sess id"), 16))
        self.sessions[sess["id"]] = sess
        return b"\x31" + nonce + MAC(derive(s, L("MC1 accept key")), L("MC1 accept") + msg + nonce)

    def handle_record(self, rec):
        if len(rec) < 25 or rec[:1] != b"\x32":
            raise Reject("malformed")
        sess = self.sessions.get(rec[1:17])
        if sess is None:
            raise Reject("no session")
        rtype, payload = open_record(sess, rec)
        p = self.pairings[sess["pid"]]
        p["status"] = "active"
        state = lambda: u64(p["gen"]) + sid_of(p["PK"])
        if rtype == DATA:
            return [make_record(sess, DATA, payload)]
        if rtype == ADVANCE:                             # compare-and-swap, idempotent
            if struct.unpack(">Q", payload)[0] == p["gen"]:
                p["PK"] = advance_key(p["PK"], p["pid"], p["gen"] + 1)
                p["gen"] += 1
            return [make_record(sess, STATE, state())]
        if rtype == REFRESH:                             # commits, or changes nothing
            try:
                self.first_contact(payload, refresh=p)
            except Reject:
                pass
            return [make_record(sess, STATE, state())]
        raise Reject("type")


def kex_bit_sent(hybrid, kex_bit):
    """7.5, 8.4, 9.4, 12.7: `kex_bit` is 255 whenever `hybrid_flag` is zero."""
    return kex_bit if hybrid else 255


def kex_fields_ok(hybrid, kex_bit):
    """What a site checks of the two fields before it uses them."""
    return hybrid in (0, 1) and (hybrid == 1 or kex_bit == 255)


def strictly_ascending(cids):
    """12.1: a list of centres ascends strictly, so none appears twice."""
    return all(a < b for a, b in zip(cids, cids[1:]))


def ticket_life_ok(issued, expires):
    """7.3: a ticket lives exactly TICKET_LIFE seconds. Both ends check it. The times a site
    keeps a reply and a replay entry for, and the window of 9.5, are counted from it."""
    return expires == issued + TICKET_LIFE


def version_ok(version, held):
    """7.3: refuse a ticket made under a policy table older than the one this endpoint holds."""
    return version >= held


def ticket_head_ok(ticket, cid, site_id):
    """7.3: the device cannot open a ticket. It can see that the head names the centre it asked
    and the site it asked about, and it refuses one that does not."""
    return ticket[:1] == b"\x20" and ticket[1:3] == cid and ticket[3:19] == site_id


NOT_SERVED = 6          # a status: this centre does not serve that request type
REQ_TYPES = range(10)       # 12.6: the request types of the centre channel, 0 to 9
UNREAD = 255            # not a status. What a device reports for a response that opened and was not as listed
STATUSES = (0, 1, 2, 3, 4, 5)    # 12.6. The model's centre sets no quota and never sends 1: a device reads it all the same
# The payload a centre sends with status 0, by request type: its length. Every other status
# comes with none. (The model's layouts, which are simpler than section 12's.)
ROWS = {0: 0, 1: 137, 3: 235, 4: 48, 5: 0, 6: 0, 7: 0, 9: 0}


def response_as_listed(rtype, body):
    """6.8: is the body of a response one of the rows listed for the request it answers? A
    status the device knows, a claim, and the payload that status and request type carry. A
    refusal reads the same for every request. A success is read only by its own row."""
    if len(body) < 9:
        return False
    status, payload = body[0], body[9:]
    if status not in STATUSES + ((NOT_SERVED,) if RULES["not_served"] else ()):
        return False
    if status != 0:
        return payload == b""
    return len(payload) == ROWS.get(rtype, -1)


def add_response_ok(payload, outer_claim, enrol, observed):
    """6.6: what a device checks of a successful add response once `tag2` has verified. The record
    is for the component it sent and shows what it observed. The claim under `tag2` equals the
    claim of the response body: both describe the account after the exchange."""
    record, inner_claim = payload[32:97], payload[97:105]
    return record[1:17] == enrol and record[17:20] == observed and inner_claim == outer_claim


def ticket_count_ok(profile, count):
    """4.2 and step 3 of 7.5: profile T has exactly one contributing centre. Profile F needs at
    least two, and the effective policy's `min_centres` refuses fewer at step 7."""
    return profile != TRUSTED or count == 1


def sealed_profile_ok(sealed, head):
    """7.5 step 6. The profile is sent twice: in the head, where the site reads it before it
    can open anything, and sealed, as part of the device's policy. The two must agree."""
    return sealed == head


def mode_sent(hybrid, stored):
    """4.4, 7.5, 8.4: the mode a device names. A new pairing is hybrid if it carries a share.
    A refresh carries none, and names the mode the pairing was made in."""
    if stored is not None:
        return stored
    return HYBRID if hybrid else SYM


def mode_ok(mode, hybrid, stored, runs):
    """What a site checks of `mode`. `stored` is the pairing's mode in a refresh, else None.
    `runs` is the set of modes in which the site accepts a new pairing, a subset of the two
    that exist, so a mode outside them is refused on either path."""
    if stored is not None:
        return mode == stored and hybrid == 0
    return hybrid == (1 if mode == HYBRID else 0) and mode in runs


def pair_context(site_id, bind, profile, mode, identity_hash, cids, tickets, hybrid, kex_bit):
    """The context of the pair root. It names the tickets by a hash of their bytes, so that it
    fixes every contribution: a different contribution means a different ticket and a different
    context. Without that, a site could be made to combine one contribution twice under one
    context, beside two different companions (found by the fourth review)."""
    return (L("MC1 pair") + site_id + bind + u8(profile) + u8(mode) + identity_hash
            + u8(len(cids)) + b"".join(cids) + H(tickets) + u8(hybrid) + u8(kex_bit))


def build_ar(pid, policy, mode, identity_hash, established, hybrid, kex_bit, rows):
    """The assurance record. It carries the pairing's whole effective policy.

    A row holds, for one centre, the generation `g` of the site's key that the ticket was made
    under, the ticket's epoch, and `e_eff`, the epoch in which that generation took effect. With
    `e_eff` a holder of the record can ask later, of a breach it has only now heard of, whether
    the site's key had been renewed since (`leg_clean`). The site writes it from its own notes.
    The device has it from the centre, with the ticket, and the two records must be equal for a
    pairing to be made or refreshed, so what both ends keep is the site's own account."""
    out = (b"\x23" + pid + u8(policy["profile"]) + u8(mode) + u8(policy["tolerance"]) + policy_rest(policy)
           + identity_hash + u64(established) + u8(hybrid) + u8(kex_bit) + u8(len(rows)))
    for cid, g, e, e_eff, dcl, scl in rows:
        out += cid + u32(g) + u32(e) + u32(e_eff) + dcl + scl
    return out


def make_record(sess, rtype, payload):
    head = b"\x32" + sess["id"] + u64(sess["tseq"])
    ct = seal(sess["tx"], bytes(4) + u64(sess["tseq"]), head, u8(rtype) + payload)
    sess["tseq"] += 1
    return head + ct


def open_record(sess, rec):
    head, seq = rec[:25], struct.unpack(">Q", rec[17:25])[0]
    if seq != sess["rseq"]:                              # the head is associated data, so a record
        raise Reject("sequence")                         # of another session fails to open below
    pt = unseal(sess["rx"], bytes(4) + u64(seq), head, rec[25:])
    sess["rseq"] += 1
    return pt[0], pt[1:]


# ---------------------------------------------------------------- device
class Device:
    def __init__(self):
        self.assoc = {}       # cid -> dict(acct, n, CK, sent, claim)
        self.operators = {}   # cid -> who runs that centre, as the manifest held names them (layer 5)
        self.revocation = {}  # cid -> r, the revocation secret. A person keeps it offline: the model keeps it here
        self.asked = {}       # cid -> when the request that brought the last site component was first built
        self.act = {}         # cid -> dict(req, seed, ak, enrol)   durable until activation ends
        self.fc = {}          # site_id -> durable first-contact state
        self.pairings = {}    # pid -> dict(site_id, gen, PK, pending, ars, policy, mode)
        self.tol, self.min_assurance, self.max_age = {FED: 1, TRUSTED: 0}, 1, 0
        self.profile_floor, self.min_centres = 2, 1      # 1 = federated, 2 = trusted intermediary
        self.trusted_bits = 0b10
        self.broken = False                      # the policy table held declares a break (section 11.1)
        self.unused = set()                      # centres not active in the manifest held, or no longer used
        self.site_policy = {}  # site_id -> the site's published policy, taken from layer 5
        self.site_version = {} # site_id -> the version of the site's record that policy came from
        self.policy_version = 1                  # the newest policy table this device holds
        self.compromised = {}                    # cid -> [(start, end)], from that table

    def learn_site_policy(self, site_id, published, version=0):
        self.site_policy[site_id] = dict(published, tol=dict(published["tol"]))
        self.site_version[site_id] = version

    def policy(self, profile):
        return dict(profile=profile, min_centres=max(self.min_centres, 2 if profile == FED else 1),
                    tolerance=self.tol[profile], min_assurance=self.min_assurance, max_age=self.max_age)

    def count_fits(self, profile, count):
        """The device's own check of 4.2, before it builds a request."""
        return ticket_count_ok(profile, count)

    def effective_policy(self, site_id, profile, stored=None):
        """The stricter of this device's policy and the site's published one. For a refresh, also
        the pairing's stored policy, which may be raised and never lowered."""
        view = self.site_policy.get(site_id)
        if view is None:
            raise Reject("the site's published policy is not known")
        policy = stricter(self.policy(profile),
                          dict(profile=profile, tolerance=view["tol"][profile],
                               min_centres=max(view["min_centres"], 2 if profile == FED else 1),
                               min_assurance=view["min_assurance"], max_age=view["max_age"]))
        return policy if stored is None else refresh_policy(stored, policy)

    # ---- layer 1
    def introducer_check(self, record):
        """Stands for the check of 6.3 on a direct or an optical component: the issue record,
        its signature and the introducer's certificate chain. Introducers are not modelled, so
        it passes. A test replaces it to model a component whose check has not succeeded."""
        return True

    def _component(self, record, source):
        return (record, record[17] in (1, 2) and self.introducer_check(record), source)

    def supports(self, cid):
        """What this device's own records support at a centre: (level, kex_alts)."""
        return device_leg(self.assoc[cid]["comps"])

    def activate_begin(self, cid, enrol, seed, obs=b"\x02\x01\xff", source=None):
        """`source`: for a transfer component, what the old device's records supported. The old
        device tells the new one, with the component."""
        if cid in self.act:
            return self.act[cid]["req"]
        ak = derive(seed, L("MC1 activate") + cid + enrol)
        self.revocation[cid] = rand(32)                  # shown once, with the account, for its owner to keep
        body = b"\x03" + cid + enrol + rand(32) + obs + H(L("MC1 revoke") + self.revocation[cid])[:32]
        req = body + MAC(ak, L("MC1 act1") + body)
        self.act[cid] = dict(req=req, seed=seed, ak=ak, enrol=enrol, source=source)   # store before send
        return req

    def activate_finish(self, cid, resp):
        st = self.act[cid]
        if len(resp) != 154 or resp[:1] != b"\x04":
            raise Reject("malformed")
        T = st["req"] + resp[:-32]
        if not eq(resp[-32:], MAC(st["ak"], L("MC1 act2") + T)):
            raise Reject("bad tag")
        if resp[49 + 1:49 + 17] != st["enrol"] or resp[49 + 17:49 + 20] != st["req"][51:54]:
            raise Reject("record differs from what was sent and observed")
        self.assoc[cid] = dict(acct=resp[1:17], n=0, CK=derive(st["seed"], L("MC1 chain") + H(T)),
                               sent=None, claim=resp[114:122],
                               comps=[self._component(resp[49:114], st["source"])])
        del self.act[cid]

    def request(self, cid, rtype, payload=b"", ctx=None):
        a = self.assoc[cid]
        if a["sent"] is not None:
            return a["sent"]["req"]                       # only ever resend the stored bytes
        if rtype in a.get("unserved", ()):
            raise Reject("this centre does not serve that request")
        head = b"\x10" + cid + a["acct"] + u64(a["n"])
        req = head + seal(derive(a["CK"], L("MC1 req")), Z12, head, u8(rtype) + payload)
        a["sent"] = dict(req=req, rtype=rtype, payload=payload, ctx=ctx, built=Env.now)   # store before send
        return req

    def revoke_request(self, cid):
        """What the owner sends from the account and the secret kept offline."""
        return revoke_request(cid, self.assoc[cid]["acct"], self.revocation[cid])

    def rotate_request(self, cid):
        """6.5: a new revocation secret. The old one stands until the answer comes."""
        if self.assoc[cid]["sent"] is not None:
            return self.assoc[cid]["sent"]["req"]
        r = rand(32)
        return self.request(cid, 6, H(L("MC1 revoke") + r)[:32], ctx=dict(r=r))

    def retire_request(self, cid):
        """6.8: from the moment the request is stored the account is closed to this device,
        whether or not the answer ever comes. Nothing more is built on it."""
        req = self.request(cid, 7)
        if self.assoc[cid]["sent"]["rtype"] == 7:
            self.assoc[cid]["retired"] = True
        return req

    def add_component_request(self, cid, enrol, seed, obs=b"\x02\x01\xff", source=None):
        a = self.assoc[cid]
        if a["sent"] is not None:
            return a["sent"]["req"]
        ak = derive(seed, L("MC1 activate") + cid + enrol)
        pre = enrol + rand(32) + obs
        pl = pre + MAC(ak, L("MC1 add1") + cid + a["acct"] + u64(a["n"]) + pre)
        return self.request(cid, 1, pl, ctx=dict(enrol=enrol, seed=seed, ak=ak, source=source))

    def response(self, cid, resp):
        a = self.assoc[cid]
        s = a["sent"]
        if s is None:
            raise Reject("nothing outstanding")
        # The head this device expects is the associated data. A response naming another centre,
        # account or counter does not open.
        head = b"\x11" + cid + a["acct"] + u64(a["n"])
        body = unseal(derive(a["CK"], L("MC1 resp")), Z12, head, resp[27:])
        nxt = derive(a["CK"], L("MC1 ratchet"))
        if RULES["read_response"] and not response_as_listed(s["rtype"], body):
            # 6.8: it opened, so the centre sent it and the centre's chain has moved. The
            # exchange is complete. Nothing in it is applied: not the claim, not a component.
            # A device that kept its request instead would be sent this response for ever.
            if s["rtype"] == 7:
                del self.assoc[cid]
            else:
                a["CK"], a["n"], a["sent"] = nxt, a["n"] + 1, None
            return UNREAD, b""
        status, cl, payload = body[0], body[1:9], body[9:]
        if s["rtype"] == 1 and status == 0:
            c = s["ctx"]
            t_add = L("MC1 add") + cid + a["acct"] + u64(a["n"]) + s["payload"] + payload[:-32]
            if not eq(payload[-32:], MAC(c["ak"], L("MC1 add2") + t_add)):
                raise Reject("bad add tag")              # no state change: the device resends
            if not add_response_ok(payload, cl, c["enrol"], s["payload"][48:51]):
                raise Reject("the add response contradicts itself or the request")
            nxt = combine(t_add, [(1, a["acct"], nxt), (2, c["enrol"], c["seed"])])
            a["comps"] = a["comps"] + [self._component(payload[32:97], c["source"])]
        if s["rtype"] == 7:
            del self.assoc[cid]                          # the answer came: nothing of the account is kept
            return status, payload
        if s["rtype"] == 6 and status == 0:
            self.revocation[cid] = s["ctx"]["r"]
        if s["rtype"] == 4 and status == 0:
            # A site component. The operator's device tells the site when it asked: when it first
            # built the request. The answer to a request sent again is the answer to the first,
            # and the secret in it is as old.
            self.asked[cid] = s["built"] if RULES["asked_request"] else Env.now
        if status == NOT_SERVED and RULES["not_served"]:
            a.setdefault("unserved", set()).add(s["rtype"])
        a["CK"], a["n"], a["sent"], a["claim"] = nxt, a["n"] + 1, None, cl
        return status, payload

    # ---- layer 2
    def fc_build(self, site_id, identity_hash, tickets, profile=2, mode=None, hybrid=1, kex_bit=1,
                 refresh_pid=None):
        """tickets = {cid: ticket-response payload}. Returns the FirstContact bytes.
        `mode` is for tests that need a device which names the wrong one."""
        key = refresh_pid or site_id
        if key in self.fc:
            st = self.fc[key]
            # The stored request is what the site will answer. Whoever asks again is promised
            # what that request says, and nothing the new arguments say.
            if RULES["retry_terms"] and ((st["profile"], st["identity_hash"]) != (profile, identity_hash)
                                         or not refresh_pid and st["hybrid"] != hybrid):
                raise Reject("a request is waiting under other terms")
            return st["fc"]
        cids = sorted(tickets)
        if RULES["declared_break"] and self.broken and hybrid and not refresh_pid:
            raise Reject("a break is declared: no new pairing in hybrid mode")
        if RULES["standing_centre"] and any(c in self.unused for c in cids):
            raise Reject("a ticket of a centre that is not in use")    # the site would refuse it: leave that centre out
        mine = self.policy(profile)
        p = self.pairings.get(refresh_pid) if refresh_pid else None
        policy = self.effective_policy(site_id, profile, p["policy"] if p else None)
        if profile > self.profile_floor or contributions(cids, self.operators) < policy["min_centres"]:
            raise Reject("below the device's own policy")
        if not self.count_fits(profile, len(cids)):
            # 4.2: the site refuses it at step 3 of 7.5. Stored, it would stand in the way of the
            # request the device should have built.
            raise Reject("profile T takes one ticket")
        bind = self._bind
        rows, contribs, expires = [], [], 0
        blob = b""
        for cid in cids:
            if cid not in self.assoc or self.assoc[cid].get("retired"):
                raise Reject("the account is closed")    # 6.8: nothing more is built on it
            tr = tickets[cid]                             # this centre's ticket response
            k_c, t = tr[:32], tr[32:191]
            dcl, scl = tr[191:199], tr[199:207]
            version, issued, exp = struct.unpack(">IQQ", tr[207:227])
            self.check_ticket(t, cid, site_id, version, issued, exp)
            if RULES["own_records"]:
                # Check 4 of 7.3. At level 1 a claim is worth the key exchanges it names, so it
                # names none that this device's records do not: its network components, and what
                # the source of a transfer said. That holds whatever level the records support.
                # A centre that names another says something false of this device, though it
                # says less than the truth of its level.
                level, alts = self.supports(cid)
                if dcl[0] > level or dcl[0] == 1 and struct.unpack(">H", dcl[2:4])[0] & ~alts:
                    raise Reject("device claim higher than own records support")
            elif dcl[0] > self.assoc[cid]["claim"][0]:
                raise Reject("device claim higher than own records support")
            if RULES["site_state"] and struct.unpack(">I", tr[227:231])[0] > self.site_version.get(site_id, 0):
                # Check 5 of 7.3, and 7.7: built on the old record, the request would end in a
                # signature this device could not tell from a forgery. It fetches the record and
                # starts again.
                raise Reject("the site's record has changed")
            g, e = struct.unpack(">II", t[19:27])
            e_eff = struct.unpack(">I", tr[231:235])[0]   # the centre's word. The site writes its own.
            rows.append((cid, g, e, e_eff, dcl, scl, issued))
            contribs.append((cid, k_c))
            expires = max(expires, exp)
            blob += t
        if refresh_pid:
            hybrid = 0
        kex_bit = kex_bit_sent(hybrid, kex_bit)
        if mode is None:
            mode = mode_sent(hybrid, p["mode"] if p else None)
        priv = rand(32) if hybrid else b""
        dev_eph = (X25519PrivateKey.from_private_bytes(priv).public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw) if hybrid else b"")
        ctx = pair_context(site_id, bind, profile, mode, identity_hash, cids, blob, hybrid, kex_bit)
        k_c_root = combine(ctx, [(4, cid16(c), k) for c, k in contribs])
        established = min(r[6] for r in rows)
        dead = dead_legs([(r[0], r[1], r[3]) for r in rows], self.compromised, established)
        if RULES["clean_leg"] and dead:
            raise Reject("ticket")                        # the site would refuse it: leave that centre out
        if evaluate([(r[4], r[5]) for r in rows], hybrid, kex_bit, self.trusted_bits,
                    policy["tolerance"], dead, run_by(cids, self.operators)) < policy["min_assurance"]:
            raise Reject("assurance below the device's own policy")
        ar = b""
        if p is not None:
            # No refresh is pending here: one that was has returned its stored request above.
            ar = build_ar(refresh_pid, policy, mode, identity_hash,
                          established, 0, kex_bit, [r[:6] for r in rows])
        fchead = (b"\x21" + site_id + bind + u8(profile) + u8(mode) + u8(hybrid) + u8(kex_bit)
                  + u8(len(cids)) + blob + rand(32) + dev_eph)
        inner = (u8(mine["profile"]) + u8(mine["min_centres"]) + u8(mine["tolerance"]) + u8(mine["min_assurance"])
                 + u16(mine["max_age"])
                 + (refresh_pid or Z16) + u64(p["gen"] if p else 0)
                 + (H(ar)[:32] if p else bytes(32)))
        fc = fchead + seal(derive(k_c_root, L("MC1 fc req")), Z12, fchead, inner)
        st = dict(fc=fc, ctx=ctx, k_c_root=k_c_root, priv=priv, dev_eph=dev_eph, rows=rows,
                  profile=profile, mode=mode, hybrid=hybrid, kex_bit=kex_bit, bind=bind,
                  identity_hash=identity_hash, site_id=site_id, deadline=expires + 600, policy=policy)
        if p is not None:                                 # refresh: the key is known in advance
            root = derive(k_c_root, L("MC1 refresh root"))
            rctx = L("MC1 refresh") + refresh_pid + u64(p["gen"] + 1) + H(fc) + H(ar)
            p["pending"] = dict(key=combine(rctx, [(6, refresh_pid, p["PK"]), (7, refresh_pid, root)]),
                                ar=ar, policy=policy)
        self.fc[key] = st                                 # store before send
        return fc

    def check_ticket(self, t, cid, site_id, version, issued, exp):
        """7.3: what a device checks of a ticket response before it builds a request on it."""
        if not ticket_head_ok(t, cid, site_id):
            raise Reject("the ticket names another centre or site")
        if not version_ok(version, self.policy_version) or not ticket_life_ok(issued, exp):
            raise Reject("ticket")

    def new_bind(self):
        self._bind = rand(32)
        return self._bind

    def fc_finish(self, site_id, resp, site_identity_key):
        st = self.fc[site_id]
        n_eph = 32 if st["hybrid"] else 0
        rhead = resp[:129 + n_eph]
        if resp[:1] != b"\x22" or rhead[49:113] != H(st["fc"]):
            raise Reject("not a response to this request")
        pid, site_eph = rhead[1:17], rhead[129:]
        if RULES["named_pairing"] and pid == Z16:
            # Zero is what a request carries to say it refreshes no pairing (step 6 of 7.5). A
            # pairing named zero could never be refreshed: the request would read as a new one.
            raise Reject("a pairing is not named zero")
        # the record this device expects, built from its own tickets and the published site policy
        mine = build_ar(pid, st["policy"], st["mode"], st["identity_hash"],
                        min(r[6] for r in st["rows"]), st["hybrid"], st["kex_bit"],
                        [r[:6] for r in st["rows"]])
        n = struct.unpack(">H", resp[len(rhead):len(rhead) + 2])[0]
        # the signature is checked before the unauthenticated share is used
        if not eq(resp[len(rhead) + 2 + n:], sig_stub(site_identity_key, fc_sig_message(rhead, mine))):
            raise Reject("signature")
        k0 = st["k_c_root"]
        if st["hybrid"]:
            Env.kex_ops += 1
            y = X25519PrivateKey.from_private_bytes(st["priv"]).exchange(
                X25519PublicKey.from_public_bytes(site_eph))
            k0 = combine(st["ctx"] + st["dev_eph"] + site_eph,
                         [(8, st["bind"][:16], st["k_c_root"]), (5, Z16, y)])
        ar = unseal(derive(k0, L("MC1 fc resp")), Z12, rhead, resp[len(rhead) + 2:len(rhead) + 2 + n])
        if not eq(mine, ar):
            raise Reject("assurance records differ")
        # 3.2: one pairing for each site. The new one replaces the old in the step that stores
        # it, and the old keys go with it.
        for other in [k for k, p in self.pairings.items() if p["site_id"] == site_id]:
            del self.pairings[other]
        self.pairings[pid] = dict(pid=pid, site_id=site_id, gen=0, pending=None, ars=[ar],
                                  policy=st["policy"], mode=st["mode"], PK=derive(k0, L("MC1 pair chain") + pid + H(ar)))
        del self.fc[site_id]
        return pid

    # ---- layer 3
    def candidates(self, pid):
        p = self.pairings[pid]
        out = [("cur", p["PK"]), ("next", advance_key(p["PK"], pid, p["gen"] + 1))]
        if p["pending"]:
            out.append(("refresh", p["pending"]["key"]))
        return out

    def _adopt(self, p, which):
        if which == "next":
            p["PK"] = advance_key(p["PK"], p["pid"], p["gen"] + 1)
        else:
            p["PK"] = p["pending"]["key"]
            p["ars"].append(p["pending"]["ar"])
            p["policy"] = p["pending"]["policy"]
        p["gen"] += 1
        p["pending"] = None
        self.fc.pop(p["pid"], None)

    def open_session(self, pid, send):
        """Try each candidate key. `send(msg)` returns the site's reply, or None if lost."""
        p = self.pairings[pid]
        for which, key in self.candidates(pid):
            msg = b"\x30" + sid_of(key) + rand(32)
            reply = send(msg)
            if reply is None or len(reply) != 65 or reply[:1] != b"\x31":
                continue
            s = combine(msg + reply[1:33], [(6, pid, key)])
            if not eq(reply[33:], MAC(derive(s, L("MC1 accept key")), L("MC1 accept") + msg + reply[1:33])):
                continue
            if which != "cur":
                self._adopt(p, which)                     # the site proved it holds this key
            return dict(pid=pid, tx=derive(s, L("MC1 d2s")), rx=derive(s, L("MC1 s2d")),
                        rseq=0, tseq=0, id=derive(s, L("MC1 sess id"), 16))
        return None

    def advance_record(self, sess):
        """8.3. Also how a device gives up a refresh it no longer wants (8.4): once the site has
        advanced, the refresh names a generation that is past, and can never commit. The pending
        key is dropped when the site proves it has moved (`_adopt`), and not before."""
        return make_record(sess, ADVANCE, u64(self.pairings[sess["pid"]]["gen"]))

    def refresh_record(self, sess, fc):
        return make_record(sess, REFRESH, fc)

    def handle_record(self, sess, rec):
        rtype, payload = open_record(sess, rec)
        p = self.pairings[sess["pid"]]
        if rtype == STATE:                                # the site states its generation and key
            gen, sid = struct.unpack(">Q", payload[:8])[0], payload[8:24]
            if gen == p["gen"] + 1:
                for which, key in self.candidates(p["pid"])[1:]:
                    if eq(sid, sid_of(key)):
                        self._adopt(p, which)
                        break
        return rtype, payload
