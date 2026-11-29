"""The model's Site and Device for layers 2 and 3, on the layouts of 12.7 and 12.8.

`wire_endpoints.py` puts section 6.10 and the centre channel on the wire. This file does the
same for what a site does after it has a key at a centre: first contact (7.5), sessions (8.2),
advance (8.3) and refresh (8.4). Each method below is the model's method of the same name
(`model/mc.py` at commit b23d1e9), followed line for line, with every layout taken from
`model/wire.py`. What the model decides stays the model's: the order of the checks, what is
stored and when, what a retry returns, what a record does to the pairing. The key schedule is
called through `wire.py`, whose formulas are the model's own (`mc.derive`, `mc.combine` and
`mc.seal` are `wire.Derive`, `wire.Combine` and `wire.Seal`).

Three things have no counterpart in the model, and are added as 5.5, 5.6 and 12.7 have them:

  - the hybrid exchange is X25519 and ML-KEM-768 (the model: X25519 alone). The site
    encapsulates through `kem(ek, m)`, which the driver gives it;
  - the response is signed with the online key through `sign(message, rand)` (the model: a
    MAC under a stand-in key);
  - the decoders of 12.7 and 12.8 refuse what those sections call malformed. The model's own
    length checks stand in the same places.

The random bytes a method uses are handed in by the driver, drawn from the model's stream in
the order the model draws them, so that the site under test can be given the same bytes.
"""

import mc
import wire
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from mc import SKEW, Reject, eq, rand
from wire_endpoints import WireDevice, WireSite, cnum, decode

Z16, Z32 = bytes(16), bytes(32)
RAW = (serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def claim8(c):
    """A claim of 12.3 as the eight bytes the model's `evaluate` reads."""
    return mc.claim(c["level"], c["lineages"], c["kex_alts"])


def x25519_public(secret):
    return X25519PrivateKey.from_private_bytes(secret).public_key().public_bytes(*RAW)


def x25519(secret, public):
    try:
        y = X25519PrivateKey.from_private_bytes(secret).exchange(X25519PublicKey.from_public_bytes(public))
    except ValueError:
        raise Reject("key exchange") from None       # 5.6: "A party MUST reject an all-zero X25519 output."
    return y


def build_ar(pid, policy, mode, identity_hash, established, hybrid, kex_bit, rows):
    """mc.build_ar, as 12.7 lays an AssuranceRecord out. rows: (cid, g, e, e_eff, dcl, scl)."""
    return wire.encode_AssuranceRecord(dict(
        pairing_id=pid, profile=policy["profile"], mode=mode, tolerance=policy["tolerance"],
        min_centres=policy["min_centres"], min_assurance=policy["min_assurance"], max_age_days=policy["max_age"],
        identity_hash=identity_hash, established_at=established, hybrid_flag=hybrid, kex_bit=kex_bit,
        count=len(rows), centres=[dict(centre_id=cnum(cid), g=g, E=e, E_eff=e_eff, device_claim=dcl, site_claim=scl)
                                  for cid, g, e, e_eff, dcl, scl in rows]))


def record_level(ar, trusted_bits, compromised, operators):
    """mc.record_level for an AssuranceRecord of 12.7: A(record) of 9.5 under what the holder
    knows now. The scoring is the model's `dead_legs` and `evaluate`, unchanged."""
    f = wire.decode_AssuranceRecord(ar)
    legs = [(mc.u16(r["centre_id"]), r["g"], r["E_eff"]) for r in f["centres"]]
    dead = mc.dead_legs(legs, compromised, f["established_at"])
    return mc.evaluate([(claim8(r["device_claim"]), claim8(r["site_claim"])) for r in f["centres"]],
                       f["hybrid_flag"], f["kex_bit"], trusted_bits, f["tolerance"], dead,
                       mc.run_by([leg[0] for leg in legs], operators))


# ------------------------------------------------------------------------------ site

class Site(WireSite):
    """mc.Site, sections 7.5 and 8, on the layouts of 12.7 and 12.8."""

    def __init__(self, site_id, identity_hash, cert_id, sign, kem):
        super().__init__(site_id, cert_id, sign)
        self.identity_hash = identity_hash          # 12.9, of the site's real identity key
        self.kem = kem
        self.refused_refresh = None                 # why the last refresh record changed nothing, for the driver

    def first_contact(self, fc, refresh=None, draw=None):
        """One transaction. `refresh` is the pairing when called from inside a session.
        draw: pairing_id, x_secret, site_nonce, kem_m, sig_rand."""
        self._sweep()
        hfc = mc.H(fc)
        if refresh is None and hfc in self.resp_store:
            return self.resp_store[hfc][0]
        f = decode(wire.decode_FirstContact, fc)
        if f["site_id"] != self.site_id:
            raise Reject("malformed")
        bind, profile, mode, hybrid, kex_bit, count = (f[k] for k in ("bind", "profile", "mode", "hybrid_flag", "kex_bit", "count"))
        if not mc.kex_fields_ok(hybrid, kex_bit):
            raise Reject("malformed")
        if not mc.mode_ok(mode, hybrid, refresh["mode"] if refresh is not None else None, self.modes):
            raise Reject("mode")
        if mc.RULES["declared_break"] and self.broken and hybrid:
            raise Reject("break")                        # 11.3: no new pairing in hybrid mode
        contribs, rows, seen, keep = [], [], [], 0
        for t in f["tickets"]:
            cid, g, e, tid = mc.u16(t["centre_id"]), t["g"], t["E"], t["ticket_id"]
            if mc.RULES["standing_centre"] and cid in self.unused:
                raise Reject("centre")                   # not active in the manifest held, or no longer used
            if t["site_id"] != self.site_id:
                raise Reject("ticket")
            try:
                body = wire.open_ticket(self._tk(cid, g, e), wire.Ticket.encode(t))
            except (wire.OpenFailed, wire.Malformed):
                raise Reject("open failed") from None
            k_c, tbind, dcl, scl = body["k_c"], body["bind"], body["device_claim"], body["site_claim"]
            version, issued, expires = body["policy_version"], body["issued_at"], body["expires_at"]
            if tbind != bind or not mc.version_ok(version, self.policy_version):
                raise Reject("ticket")
            e_eff = self.centres[cid].get("since", {}).get(g)    # when this site's key there took this generation
            if not mc.ticket_life_ok(issued, expires) or self.now() > expires + SKEW or self.now() < issued - SKEW:
                raise Reject("ticket")
            if (cid, tid) in self.replay:
                raise Reject("replay")
            seen.append((cid, tid))
            contribs.append((cid, k_c))
            rows.append((cid, g, e, e_eff or 0, dcl, scl, issued))
            keep = max(keep, expires + 600)
        if not mc.strictly_ascending([c for c, _ in seen]):
            raise Reject("order")
        if not mc.ticket_count_ok(profile, count):
            raise Reject("policy")
        tickets = fc[59:59 + 156 * count]                # as the request carries them (12.7)
        ctx = wire.ctx_pair(self.site_id, bind, profile, mode, self.identity_hash,
                            [cnum(c) for c, _ in contribs], tickets, hybrid, kex_bit)
        k_c_root = wire.K_c(ctx, [(cnum(c), k) for c, k in contribs])
        try:
            sealed = wire.open_first_contact(wire.K_fc_req(k_c_root), fc)
        except wire.OpenFailed:
            raise Reject("open failed") from None
        except wire.Malformed:
            raise Reject("malformed") from None          # 12.7: with `refresh_of` zero, `base` and `ar_hash` are zero
        refresh_of, base = sealed["refresh_of"], sealed["base"]
        if not mc.sealed_profile_ok(sealed["profile"], profile):
            raise Reject("policy")
        device_policy = dict(profile=sealed["profile"], min_centres=sealed["min_centres"], tolerance=sealed["tolerance"],
                             min_assurance=sealed["min_assurance"], max_age=sealed["max_age_days"])
        policy = mc.stricter(self.policy(profile), device_policy)
        if refresh is not None:
            policy = mc.refresh_policy(refresh["policy"], policy)
        tolerance = policy["tolerance"]
        if mc.contributions([r[0] for r in rows], self.operators) < policy["min_centres"]:
            raise Reject("policy")
        established = min(r[6] for r in rows)
        dead = mc.dead_legs([(r[0], r[1], r[3]) for r in rows], self.compromised, established)
        if mc.RULES["clean_leg"] and dead:
            raise Reject("ticket")
        level = mc.evaluate([(claim8(r[4]), claim8(r[5])) for r in rows], hybrid, kex_bit, self.trusted_bits,
                            tolerance, dead, mc.run_by([r[0] for r in rows], self.operators))
        if level < policy["min_assurance"]:
            raise Reject("assurance")
        if refresh is None:
            if refresh_of != Z16:
                raise Reject("refresh outside a session")
            pid = draw["pairing_id"]
        else:
            if refresh_of != refresh["pid"] or base != refresh["gen"]:
                raise Reject("refresh base")
            pid = refresh["pid"]
        site_share = None
        k0 = k_c_root
        if hybrid:
            device_share = f["device_share"]
            y_x = x25519(draw["x_secret"], device_share[:32])
            made = self.kem(device_share[32:], draw["kem_m"])
            if made is None:
                raise Reject("key exchange")             # FIPS 203, 7.2: not an encapsulation key
            site_share = x25519_public(draw["x_secret"]) + made[0]
            k0 = wire.K_0_hybrid(ctx, device_share, site_share, bind, k_c_root, y_x, made[1])
        ar = build_ar(pid, policy, mode, self.identity_hash, established, hybrid, kex_bit, [r[:6] for r in rows])
        if refresh is not None:
            # 8.4: no response and no signature. The session authenticates both sides, and the
            # site answers with a state record.
            if not eq(sealed["ar_hash"], wire.ar_hash(ar)):
                raise Reject("the two sides would build different assurance records")
            resp = None
        else:
            head = dict(pairing_id=pid, site_nonce=draw["site_nonce"], fc_hash=hfc, cert_id=self.cert_id)
            if site_share is not None:
                head["site_share"] = site_share
            rhead = wire.encode_FcRespHead(head)
            resp = wire.encode_FirstContactResponse(dict(
                head, sealed_AR=wire.seal_AR(wire.K_fc_resp(k0), rhead, ar), sig_alg=3,
                signature=self.sign(wire.fc_signed_message(rhead, ar), draw["sig_rand"])))
        # ---- commit (one transaction) ----
        for key in seen:
            self.replay[key] = keep
        if refresh is None:
            self.resp_store[hfc] = (resp, keep)
            self.pairings[pid] = dict(pid=pid, gen=0, status="pending", ars=[ar], created=self.now(),
                                      policy=policy, mode=mode, PK=wire.PK_0(k0, pid, ar))
        else:
            refresh["PK"] = wire.refresh_key(pid, base + 1, fc, ar, refresh["PK"], wire.refresh_root(k_c_root))
            refresh["gen"] += 1
            refresh["ars"].append(ar)
            refresh["policy"] = policy
        return resp

    # ---- sessions
    def handle_open(self, msg, nonce):
        f = decode(wire.SessionOpen.decode, msg)
        p = next((p for p in self.pairings.values() if eq(wire.sid(p["PK"]), f["sid"])), None)
        if p is None:
            raise Reject("unknown session id")
        s = wire.session_S(msg, nonce, p["pid"], p["PK"])
        sess = dict(pid=p["pid"], rx=wire.K_d2s(s), tx=wire.K_s2d(s), rseq=0, tseq=0, id=wire.sess_id(s), cb=wire.cb(s))
        self.sessions[sess["id"]] = sess
        return wire.SessionAccept.encode(dict(site_nonce=nonce, tag=wire.accept_tag(wire.K_acc(s), msg, nonce)))

    def make_record(self, sess, content):
        rec = wire.seal_record(sess["tx"], sess["id"], sess["tseq"], wire.encode_record_content(content))
        sess["tseq"] += 1
        return rec

    def handle_record(self, rec):
        f = decode(wire.decode_Record, rec)
        sess = self.sessions.get(f["sess_id"])
        if sess is None:
            raise Reject("no session")
        # mc.open_record: the sequence, then the seal. A record that opens takes its place.
        if f["seq"] != sess["rseq"]:
            raise Reject("sequence")
        try:
            pt = wire.open_record(sess["rx"], rec)
        except wire.OpenFailed:
            raise Reject("open failed") from None
        sess["rseq"] += 1
        p = self.pairings[sess["pid"]]
        p["status"] = "active"
        state = lambda: dict(type=mc.STATE, payload=dict(generation=p["gen"], sid=wire.sid(p["PK"])))
        try:
            c = wire.decode_record_content(pt)
        except wire.Malformed:
            raise Reject("type") from None               # the model reads a payload it cannot use as no type it knows
        rtype, payload = c["type"], c["payload"]
        if rtype == mc.DATA:
            return [self.make_record(sess, dict(type=mc.DATA, payload=payload))]
        if rtype == mc.ADVANCE:                          # compare-and-swap, idempotent
            if payload["base"] == p["gen"]:
                p["PK"] = wire.advance(p["PK"], p["pid"], p["gen"] + 1)
                p["gen"] += 1
            return [self.make_record(sess, state())]
        if rtype == mc.REFRESH:                          # commits, or changes nothing
            self.refused_refresh = None
            try:
                self.first_contact(pt[1:], refresh=p)
            except Reject as e:
                self.refused_refresh = str(e)
            return [self.make_record(sess, state())]
        raise Reject("type")


# ------------------------------------------------------------------------------ device

class Device(WireDevice):
    """mc.Device, sections 7.3 to 7.5 and 8, on the layouts of 12.7 and 12.8.

    `verify(message, signature)` checks the site's online key, and `kem` is the driver's
    ML-KEM-768: `kem.key(seed)` and `kem.decapsulate(key, ct)`.
    """

    def __init__(self, verify, kem):
        super().__init__()
        self.verify, self.kem = verify, kem

    def ticket_request(self, cid, site_id):
        return self.request(cid, 3, site_id + self._bind)

    def ticket_response(self, cid, resp):
        """The centre's answer to a ticket request: its status, and the fields of 12.6."""
        status, payload = self.response(cid, resp)
        return status, (wire.decode_response_payload(3, payload) if status == 0 else None)

    def fc_build(self, site_id, identity_hash, tickets, profile=2, mode=None, hybrid=1, kex_bit=1,
                 refresh_pid=None, honest=True, tweak=None, order=None, patch=None):
        """tickets = {cid: the fields of a ticket response}. Returns the FirstContact bytes.

        `honest=False` leaves out the device's own refusals, `tweak(head, inner)` changes the
        fields before they are sealed, `order` puts the tickets in another order, and `patch`
        ({offset: byte}) writes over bytes of the head that the encoder would not write: for
        a device that sends what the site must refuse."""
        key = refresh_pid or site_id
        if key in self.fc and honest:
            st = self.fc[key]
            if mc.RULES["retry_terms"] and ((st["profile"], st["identity_hash"]) != (profile, identity_hash)
                                            or not refresh_pid and st["hybrid"] != hybrid):
                raise Reject("a request is waiting under other terms")
            return st["fc"]
        cids = sorted(tickets) if order is None else list(order)
        if honest:
            if mc.RULES["declared_break"] and self.broken and hybrid and not refresh_pid:
                raise Reject("a break is declared: no new pairing in hybrid mode")
            if mc.RULES["standing_centre"] and any(c in self.unused for c in cids):
                raise Reject("a ticket of a centre that is not in use")    # the site would refuse it: leave that centre out
        mine = self.policy(profile)
        p = self.pairings.get(refresh_pid) if refresh_pid else None
        policy = self.effective_policy(site_id, profile, p["policy"] if p else None)
        if honest:
            if profile > self.profile_floor or mc.contributions(cids, self.operators) < policy["min_centres"]:
                raise Reject("below the device's own policy")
            if not self.count_fits(profile, len(cids)):
                raise Reject("profile T takes one ticket")
        bind = self._bind
        rows, contribs, expires, listed = [], [], 0, []
        for cid in cids:
            tr = tickets[cid]
            t, dcl, scl = tr["Ticket"], tr["device_claim"], tr["site_claim"]
            version, issued, exp = tr["policy_version"], tr["issued_at"], tr["expires_at"]
            if honest:
                if cid not in self.assoc or self.assoc[cid].get("retired"):
                    raise Reject("the account is closed")
                if (t["centre_id"], t["site_id"]) != (cnum(cid), site_id):
                    raise Reject("the ticket names another centre or site")
                if not mc.version_ok(version, self.policy_version) or not mc.ticket_life_ok(issued, exp):
                    raise Reject("ticket")
                level, alts = self.supports(cid)
                if dcl["level"] > level or dcl["level"] == 1 and dcl["kex_alts"] & ~alts:
                    raise Reject("device claim higher than own records support")
                if tr["record_version"] > self.site_version.get(site_id, 0):
                    raise Reject("the site's record has changed")
            rows.append((cid, t["g"], t["E"], tr["E_eff"], dcl, scl, issued))
            contribs.append((cid, tr["k_c"]))
            expires = max(expires, exp)
            listed.append(t)
        if refresh_pid:
            hybrid = 0
        kex_bit = mc.kex_bit_sent(hybrid, kex_bit)
        if mode is None:
            mode = mc.mode_sent(hybrid, p["mode"] if p else None)
        priv = rand(32) if hybrid else b""
        established = min(r[6] for r in rows)
        dead = mc.dead_legs([(r[0], r[1], r[3]) for r in rows], self.compromised, established)
        if honest:
            if mc.RULES["clean_leg"] and dead:
                raise Reject("ticket")
            if mc.evaluate([(claim8(r[4]), claim8(r[5])) for r in rows], hybrid, kex_bit, self.trusted_bits,
                           policy["tolerance"], dead, mc.run_by(cids, self.operators)) < policy["min_assurance"]:
                raise Reject("assurance below the device's own policy")
        head = dict(site_id=site_id, bind=bind, profile=profile, mode=mode, hybrid_flag=hybrid, kex_bit=kex_bit,
                    count=len(listed), tickets=listed, device_nonce=rand(32))
        kem_key = None
        if hybrid:
            kem_key, ek = self.kem.key(rand(64))
            head["device_share"] = x25519_public(priv) + ek
        ar = b""
        if p is not None:
            ar = build_ar(refresh_pid, policy, mode, identity_hash, established, 0, kex_bit, [r[:6] for r in rows])
        inner = dict(profile=mine["profile"], min_centres=mine["min_centres"], tolerance=mine["tolerance"],
                     min_assurance=mine["min_assurance"], max_age_days=mine["max_age"],
                     refresh_of=refresh_pid or Z16, base=p["gen"] if p else 0,
                     ar_hash=wire.ar_hash(ar) if p else Z32)
        if tweak is not None:
            tweak(head, inner)
        fchead = wire.encode_FcHead(head)
        for at, byte in (patch or {}).items():
            fchead = fchead[:at] + bytes([byte]) + fchead[at + 1:]
        tickets_bytes = b"".join(wire.Ticket.encode(t) for t in head["tickets"])
        ctx = (wire.lbl("MC1 pair") + head["site_id"] + head["bind"] + bytes([head["profile"], head["mode"]])
               + identity_hash + bytes([head["count"]]) + b"".join(wire.u16(t["centre_id"]) for t in head["tickets"])
               + wire.H(tickets_bytes) + bytes([head["hybrid_flag"], head["kex_bit"]]))
        k_c_root = wire.K_c(ctx, [(cnum(c), k) for c, k in contribs])
        fc = wire.seal_first_contact(wire.K_fc_req(k_c_root), fchead, wire.FcPlaintext.encode(inner) if tweak is None
                                     else self._inner_bytes(inner))
        st = dict(fc=fc, ctx=ctx, k_c_root=k_c_root, priv=priv, kem_key=kem_key, share=head.get("device_share"),
                  rows=rows, profile=profile, mode=mode, hybrid=hybrid, kex_bit=kex_bit, bind=bind,
                  identity_hash=identity_hash, site_id=site_id, deadline=expires + 600, policy=policy)
        if p is not None:
            p["pending"] = dict(key=wire.refresh_key(refresh_pid, p["gen"] + 1, fc, ar, p["PK"], wire.refresh_root(k_c_root)),
                                ar=ar, policy=policy)
        if honest:
            self.fc[key] = st                             # store before send
        self.built = st
        return fc

    @staticmethod
    def _inner_bytes(inner):
        """The 62 sealed bytes, written without the encoder's checks: a tweak may break them."""
        return (bytes([inner["profile"], inner["min_centres"], inner["tolerance"], inner["min_assurance"]])
                + wire.u16(inner["max_age_days"]) + inner["refresh_of"] + wire.u64(inner["base"]) + inner["ar_hash"])

    def fc_finish(self, site_id, resp, st=None):
        st = self.fc[site_id] if st is None else st
        f = decode(lambda b: wire.decode_FirstContactResponse(b, st["hybrid"]), resp)
        head = {k: f[k] for k in ("pairing_id", "site_nonce", "fc_hash", "cert_id", "site_share") if k in f}
        rhead = wire.encode_FcRespHead(head)
        if f["fc_hash"] != mc.H(st["fc"]):
            raise Reject("not a response to this request")
        pid = f["pairing_id"]
        if mc.RULES["named_pairing"] and pid == Z16:
            raise Reject("a pairing is not named zero")
        mine = build_ar(pid, st["policy"], st["mode"], st["identity_hash"], min(r[6] for r in st["rows"]),
                        st["hybrid"], st["kex_bit"], [r[:6] for r in st["rows"]])
        # the signature is checked before the unauthenticated share is used
        if not self.verify(wire.fc_signed_message(rhead, mine), f["signature"]):
            raise Reject("signature")
        k0 = st["k_c_root"]
        if st["hybrid"]:
            mc.Env.kex_ops += 1
            y_x = x25519(st["priv"], f["site_share"][:32])
            y_m = self.kem.decapsulate(st["kem_key"], f["site_share"][32:])
            k0 = wire.K_0_hybrid(st["ctx"], st["share"], f["site_share"], st["bind"], st["k_c_root"], y_x, y_m)
        try:
            ar = wire.open_AR(wire.K_fc_resp(k0), rhead, f["sealed_AR"])
        except wire.OpenFailed:
            raise Reject("open failed") from None
        if not eq(mine, ar):
            raise Reject("assurance records differ")
        for other in [k for k, p in self.pairings.items() if p["site_id"] == site_id]:
            del self.pairings[other]
        self.pairings[pid] = dict(pid=pid, site_id=site_id, gen=0, pending=None, ars=[ar], policy=st["policy"],
                                  mode=st["mode"], PK=wire.PK_0(k0, pid, ar))
        self.fc.pop(site_id, None)
        return pid

    # ---- layer 3
    def candidates(self, pid):
        p = self.pairings[pid]
        out = [("cur", p["PK"]), ("next", wire.advance(p["PK"], pid, p["gen"] + 1))]
        if p["pending"]:
            out.append(("refresh", p["pending"]["key"]))
        return out

    def _adopt(self, p, which):
        if which == "next":
            p["PK"] = wire.advance(p["PK"], p["pid"], p["gen"] + 1)
        else:
            p["PK"] = p["pending"]["key"]
            p["ars"].append(p["pending"]["ar"])
            p["policy"] = p["pending"]["policy"]
        p["gen"] += 1
        p["pending"] = None
        self.fc.pop(p["pid"], None)

    def open_message(self, pid, which="cur"):
        """A SessionOpen under one of the keys this device may hold with the site."""
        key = dict(self.candidates(pid))[which]
        return wire.SessionOpen.encode(dict(sid=wire.sid(key), device_nonce=rand(32)))

    def open_accept(self, pid, which, msg, reply):
        """mc.Device.open_session, for one candidate: the session, or None."""
        p = self.pairings[pid]
        key = dict(self.candidates(pid))[which]
        try:
            f = wire.SessionAccept.decode(reply)
        except wire.Malformed:
            return None
        s = wire.session_S(msg, f["site_nonce"], pid, key)
        if not eq(f["tag"], wire.accept_tag(wire.K_acc(s), msg, f["site_nonce"])):
            return None
        if which != "cur":
            self._adopt(p, which)                         # the site proved it holds this key
        return dict(pid=pid, tx=wire.K_d2s(s), rx=wire.K_s2d(s), rseq=0, tseq=0, id=wire.sess_id(s), cb=wire.cb(s))

    def make_record(self, sess, content, raw=None):
        body = wire.encode_record_content(content) if raw is None else raw
        rec = wire.seal_record(sess["tx"], sess["id"], sess["tseq"], body)
        sess["tseq"] += 1
        return rec

    def advance_record(self, sess):
        return self.make_record(sess, dict(type=mc.ADVANCE, payload=dict(base=self.pairings[sess["pid"]]["gen"])))

    def refresh_record(self, sess, fc):
        return self.make_record(sess, None, raw=bytes([mc.REFRESH]) + fc)

    def handle_record(self, sess, rec):
        """What the site sent: (type, payload). A state record moves the device as the model's does."""
        f = decode(wire.decode_Record, rec)
        if f["seq"] != sess["rseq"]:
            raise Reject("sequence")
        try:
            c = wire.decode_record_content(wire.open_record(sess["rx"], rec))
        except wire.OpenFailed:
            raise Reject("open failed") from None
        sess["rseq"] += 1
        p = self.pairings[sess["pid"]]
        if c["type"] == mc.STATE:
            gen, sid = c["payload"]["generation"], c["payload"]["sid"]
            if gen == p["gen"] + 1:
                for which, key in self.candidates(p["pid"])[1:]:
                    if eq(sid, wire.sid(key)):
                        self._adopt(p, which)
                        break
        return c["type"], c["payload"]
