"""The model's Device, Site and Centre, speaking the wire format of section 12.

This file is `centre/model_driver/wire_endpoints.py` as the centre's driver has it, copied
here so that the site's driver imports nothing from `centre/`. That driver was written
against the model at commit 6ef01ae. This copy follows the model at commit b23d1e9: `wire.py`
is the same file there, and `mc.py` differs in two rules of 6.10 (`asked_request` and
`held_request`, below). Four things are changed, and nothing else:

  - the random bytes of a `SiteComponentRequest` and of a `SiteActivateRequest` may be handed
    in, so that the site under test can be given the same ones. Left out, they are drawn from
    the model's stream as before;
  - `sign` takes the randomness of the hedged signature (5.5) beside the message;
  - 6.10, "When it was asked for", as `mc.py` has it from commit 7f7a80d: the site keeps the
    time with each `SiteComponentRequest`, `component_begin` takes the request a reply
    answers, and an operator's device notes when it first built the request that fetched a
    component (`WireDevice.request`, `WireDevice.response`);
  - 6.10, "Getting a component", as `mc.py` has it from commit be93469 (`held_request`):
    `WireSite.component_request` builds no request while the site holds a component from
    that centre or waits on a change there, after it has made a change that has come. The
    request a reply answers is dropped by `mc.Site._asked`, which is the model's own. From
    commit b23d1e9, `WireSite.component_begin` takes no component then either, by either
    path, and drops the request of a reply it refuses for that.

`wire_site.py` adds what the centre's driver had no use for: first contact, sessions, advance
and refresh, as the model's site and device do them, on the layouts of 12.7 and 12.8.

The model (`model/mc.py` at commit b23d1e9) lays its messages out in its own short form: a
one-byte type where section 12 has a six-byte header, an eight-byte claim where section 12 has
four. A message of the model cannot be sent to a centre that reads section 12, and a tag made
over one layout does not verify over the other.

What the model fixes, and what this file keeps, is everything else: which party stores what,
in which order values are drawn and checks are made, what is retried and with which bytes,
when a chain steps and when a generation changes, what time removes, and what closing an
account takes with it. Each class below is a subclass of the model's class. It overrides only
the methods that build or read a message, and each override follows the model's method line
for line with the layout taken from `model/wire.py`, the reference codec written from section
12. The chain stepping, the change of generation, the retry rules, `_lapse` and `_close` are
the model's own code, called unchanged.

The overrides are written for the model's agreed rules, every one of them on, as `mc.reset`
sets them. A rule that is switched off in `mc.RULES` is not switched off here.

`WireCentre` is the reference the centre under test is compared with, byte for byte. It
draws its random values from a stream of its own, so that a centre in another process, seeded
alike, draws the same values.
"""

import hashlib
import struct

import mc
import wire
from mc import EPOCH, GEN_DELAY, SKEW, TICKET_LIFE, Env, Reject, eq, rand

Z16, Z32 = bytes(16), bytes(32)


def cnum(cid):
    """The model names a centre by two bytes. Section 12 writes the same two bytes as a u16."""
    return int.from_bytes(cid, "big")


def decode(codec, data):
    try:
        return codec(data)
    except wire.Malformed as e:
        raise Reject("malformed: %s" % e) from None


def model_record(R):
    """A component record of 12.3 in the model's layout. `mc.device_leg` reads a record by
    position, so a device on the wire keeps its records in the form the model's code reads."""
    return (b"\x05" + R["enrol_id"] + bytes([R["channel"], R["subtype"], R["kex_bit"], 0])
            + R["introducer_id"] + R["root_id"] + mc.u64(R["issued_at"]) + mc.u32(R["activated_on"]))


def observed(R):
    return bytes([R["channel"], R["subtype"], R["kex_bit"]])


class CentreStream:
    """`mc.rand` with a seed and a counter of its own."""

    def __init__(self, seed):
        self.seed, self.ctr = seed, 0

    def __call__(self, n):
        out = b""
        while len(out) < n:
            self.ctr += 1
            out += hashlib.sha512(self.seed + struct.pack(">Q", self.ctr)).digest()
        return out[:n]


# ------------------------------------------------------------------------------ device

class WireDevice(mc.Device):
    """mc.Device, layer 1, on the layouts of 12.5 and 12.6."""

    def activate_begin(self, cid, enrol, seed, obs=b"\x02\x01\xff", source=None):
        if cid in self.act:
            return self.act[cid]["req"]
        ak = wire.AK_device(seed, cnum(cid), enrol)
        self.revocation[cid] = rand(32)                  # shown once, with the account, for its owner to keep
        f = dict(centre_id=cnum(cid), enrol_id=enrol, device_nonce=rand(32),
                 observed_channel=obs[0], observed_subtype=obs[1], observed_kex=obs[2],
                 revoke_commit=wire.revoke_commit(self.revocation[cid]), tag1=Z32)
        body = wire.ActivateRequest.encode(f)[:-32]
        req = body + wire.act_tag1(ak, body)
        self.act[cid] = dict(req=req, seed=seed, ak=ak, enrol=enrol, source=source, obs=bytes(obs))   # store before send
        return req

    def activate_finish(self, cid, resp):
        st = self.act[cid]
        f = decode(wire.ActivateResponse.decode, resp)
        T = wire.act_transcript(st["req"], resp)
        if not eq(f["tag2"], wire.act_tag2(st["ak"], T)):
            raise Reject("bad tag")
        R = f["R"]
        if R["enrol_id"] != st["enrol"] or observed(R) != st["obs"]:
            raise Reject("record differs from what was sent and observed")
        self.assoc[cid] = dict(acct=f["account_id"], n=0, CK=wire.CK_0(st["seed"], T), sent=None,
                               claim=wire.LegClaim.encode(f["claim"]),
                               comps=[self._component(model_record(R), st["source"])])
        del self.act[cid]

    def request(self, cid, rtype, payload=b"", ctx=None):
        a = self.assoc[cid]
        if a["sent"] is not None:
            return a["sent"]["req"]                       # only ever resend the stored bytes
        if rtype in a.get("unserved", ()):
            raise Reject("this centre does not serve that request")
        # request_body = req_type u8 || payload bytes<u32> || padding (12.6)
        body = wire._pad(wire.u8(rtype) + wire.u32(len(payload)) + payload)
        req = wire.seal_exchange(0x10, a["CK"], cnum(cid), a["acct"], a["n"], body)
        a["sent"] = dict(req=req, rtype=rtype, payload=payload, ctx=ctx, built=Env.now)   # store before send
        return req

    def revoke_request(self, cid):
        """What the owner sends from the account and the secret kept offline (6.5, 12.5)."""
        return wire.RevokeRequest.encode(dict(centre_id=cnum(cid), account_id=self.assoc[cid]["acct"],
                                              r=self.revocation[cid]))

    def rotate_request(self, cid):
        """6.5: a new revocation secret. The old one stands until the answer comes."""
        if self.assoc[cid]["sent"] is not None:
            return self.assoc[cid]["sent"]["req"]
        r = rand(32)
        return self.request(cid, 6, wire.revoke_commit(r), ctx=dict(r=r))

    def add_component_request(self, cid, enrol, seed, obs=b"\x02\x01\xff", source=None):
        a = self.assoc[cid]
        if a["sent"] is not None:
            return a["sent"]["req"]
        ak = wire.AK_device(seed, cnum(cid), enrol)
        pre = enrol + rand(32) + obs
        pl = pre + wire.add_tag1(ak, cnum(cid), a["acct"], a["n"], pre)
        return self.request(cid, 1, pl, ctx=dict(enrol=enrol, seed=seed, ak=ak, source=source))

    def response(self, cid, resp):
        a = self.assoc[cid]
        s = a["sent"]
        if s is None:
            raise Reject("nothing outstanding")
        # The head this device expects is the associated data. A response naming another centre,
        # account or counter does not open.
        f = decode(wire.decode_ExchangeResponse, resp)
        if (f["centre_id"], f["account_id"], f["n"]) != (cnum(cid), a["acct"], a["n"]):
            raise Reject("open failed")
        try:
            body = wire.open_exchange(0x11, a["CK"], resp)
        except wire.OpenFailed:
            raise Reject("open failed") from None
        nxt = wire.ratchet(a["CK"])
        # The payload is read with the req_type of the request. A request the centre could
        # not decode is answered as a response to nothing in particular: status 4, no payload.
        try:
            b = wire.decode_response_body(body, s["rtype"] if s["rtype"] in wire.REQ_TYPES else 0)
        except wire.Malformed:
            # 6.8: it opened, so the centre sent it and the centre's chain has moved. The
            # exchange is complete. Nothing in it is applied: not the claim, not a component.
            if s["rtype"] == 7:
                del self.assoc[cid]
            else:
                a["CK"], a["n"], a["sent"] = nxt, a["n"] + 1, None
            return mc.UNREAD, b""
        status, cl, payload = b["status"], wire.LegClaim.encode(b["claim"]), b["payload"]
        if s["rtype"] == 1 and status == 0:
            c = s["ctx"]
            t_add = wire.T_add(cnum(cid), a["acct"], a["n"], s["payload"], payload[:-32])
            if not eq(payload[-32:], wire.add_tag2(c["ak"], t_add)):
                raise Reject("bad add tag")              # no state change: the device resends
            p = wire.AddResponse.decode(payload)
            R = p["R"]
            if R["enrol_id"] != c["enrol"] or observed(R) != s["payload"][48:51] \
                    or wire.LegClaim.encode(p["claim"]) != cl:
                raise Reject("the add response contradicts itself or the request")
            nxt = wire.add_chain_key(t_add, a["acct"], nxt, c["enrol"], c["seed"])
            a["comps"] = a["comps"] + [self._component(model_record(R), c["source"])]
        if s["rtype"] == 7:
            del self.assoc[cid]                          # the answer came: nothing of the account is kept
            return status, payload
        if s["rtype"] == 6 and status == 0:
            self.revocation[cid] = s["ctx"]["r"]
        if s["rtype"] == 4 and status == 0:
            # A site component. The operator's device tells the site when it asked: when it first
            # built the request.
            self.asked[cid] = s["built"]
        if status == mc.NOT_SERVED:
            a.setdefault("unserved", set()).add(s["rtype"])
        a["CK"], a["n"], a["sent"], a["claim"] = nxt, a["n"] + 1, None, cl
        return status, payload


# ------------------------------------------------------------------------------ site

class WireSite(mc.Site):
    """mc.Site, section 6.10, on the layouts of 12.5.

    `sign(message, rand)` is the site's online key: SLH-DSA, which the model stubs and Python
    does not have. `cert_id` names the certificate of that key in the centre's record of the
    site.
    """

    def __init__(self, site_id, cert_id, sign):
        super().__init__(site_id)
        self.cert_id, self.sign = cert_id, sign

    def component_request(self, cid, cert_id=None, nonce=None, sig_rand=None):
        st = self.centres.get(cid)
        if mc.RULES["held_request"] and st is not None:
            if st["SC"] is not None:
                mc.step_site_chain(st, self.site_id, self.now() // EPOCH, keep_prev=True)    # a change that has come is not waited on
            if st["act"] is not None or st["change"] is not None:
                raise Reject("this site holds a component from that centre, or waits on a change there")
        f = dict(centre_id=cnum(cid), site_id=self.site_id,
                 cert_id=self.cert_id if cert_id is None else cert_id,
                 nonce=rand(32) if nonce is None else nonce,
                 sent_at=self.now(), sig_alg=3)
        body = wire.site_component_request_preceding(f)
        req = body + self.sign(wire.site_comp_signed_message(body), sig_rand)
        self.asked.setdefault(cid, {})[mc.H(req)] = self.now()   # kept with the request, and sent again unchanged
        return req

    def component_begin(self, cid, component_id, sk, path, hop, kex=255, rebuild=False, asked=None, nonce=None, request=None):
        st = self.centres.setdefault(cid, dict(g=0, E=None, SC=None, prev=None, change=None, act=None))
        act = st["act"]
        holds = "this site holds a component from that centre, or waits on a change there"
        if mc.RULES["held_request"] and act is not None and request is not None and mc.H(request) in self.asked.get(cid, {}):
            # The reply to another request, while a component is in hand. Its request is dropped
            # as any is. The component is not taken: the one in hand may not be discarded.
            del self.asked[cid][mc.H(request)]
            raise Reject(holds)
        if act is not None:
            stale = self.now() // EPOCH > act["tries"][-1]["epoch"]
            live = self.now() // EPOCH <= act["asked"] // EPOCH + 1
            if not (rebuild and stale and live):
                return act["tries"][-1]["req"]
        else:
            if asked is None:
                asked = self._asked(cid, request) if path == 1 else self.now()
            if mc.RULES["held_request"] and st["SC"] is not None:
                mc.step_site_chain(st, self.site_id, self.now() // EPOCH, keep_prev=True)    # a change that has come is not waited on
                if st["change"] is not None:
                    # By either path. The request, if there was one, is dropped already. An
                    # operator who carried the component loses nothing and comes again.
                    raise Reject(holds)
            if asked > self.now() + SKEW:
                raise Reject("the component was asked for in the future")
            if self.now() // EPOCH > asked // EPOCH + 1:
                raise Reject("the component was asked for too long ago")
        ak = wire.AK_site(sk, cnum(cid), self.site_id, component_id)
        pre = (wire.header(0x06) + wire.u16(cnum(cid)) + self.site_id + component_id
               + (rand(32) if nonce is None else nonce)
               + wire.u8(path) + wire.u8(hop) + wire.u8(kex))
        site_auth, mix = Z32, None
        if st["SC"] is not None:
            mc.step_site_chain(st, self.site_id, self.now() // EPOCH, keep_prev=True)
        pre += wire.u32(self.now() // EPOCH)             # the epoch this site is in, by its own clock
        if st["SC"] is not None:                         # every component after the first
            site_auth = wire.site_auth(st["SC"], pre)
            mix = wire.site_mix(st["SC"], component_id)
        req = pre + site_auth + wire.act_tag1(ak, pre + site_auth)
        wire.SiteActivateRequest.decode(req)             # what was built is what section 12 lays out
        attempt = dict(req=req, obs=bytes([path, hop, kex]), base=None, mix=mix, epoch=self.now() // EPOCH)
        if act is None:
            st["act"] = dict(ak=ak, sk=sk, component_id=component_id, tries=[attempt], since=self.now(),
                             asked=asked)
        else:
            act["tries"].append(attempt)
        return req

    def component_finish(self, cid, resp):
        st = self.centres[cid]
        act = st["act"]
        if act is None:
            raise Reject("malformed")
        f = decode(wire.SiteActivateResponse.decode, resp)
        for attempt in act["tries"]:                     # the response answers one of the requests sent
            T = attempt["req"] + resp[:-32]
            if eq(f["tag2"], wire.act_tag2(act["ak"], T)):
                break
        else:
            raise Reject("bad tag")
        record = f["SiteComponentRecord"]
        if record["component_id"] != act["component_id"] or record["site_id"] != self.site_id \
                or bytes([record["path"], record["hop"], record["kex_bit"]]) != attempt["obs"]:
            raise Reject("record differs from what was observed")
        g, e_eff = record["g"], record["E_eff"]
        # The centre accepted this request in the epoch the request names, or the one before.
        accepted = e_eff - (0 if st["SC"] is None else GEN_DELAY)
        if accepted not in (attempt["epoch"] - 1, attempt["epoch"]):
            raise Reject("the epoch the centre reports is not this request's")
        if st["SC"] is None:
            if g != 1:
                raise Reject("generation")
            st.update(g=1, E=e_eff, SC=wire.SC_first(act["sk"], T), prev=None, since={1: e_eff})
        else:
            if g != st["g"] + 1:
                raise Reject("generation")
            change = dict(g=g, E_eff=e_eff, sk=act["sk"], T=T, component_id=act["component_id"],
                          mix=attempt["mix"])
            mc.step_site_chain(st, self.site_id, min(self.now() // EPOCH, e_eff - 1), keep_prev=True)
            if st["E"] >= e_eff:
                # The response came after the change took effect. The new key needs nothing from
                # the old chain beyond the value kept since the request was built.
                st.update(g=g, E=e_eff, SC=mc.changed_chain(change, self.site_id, None))
                st.setdefault("since", {})[g] = e_eff
                change = None
            st["change"] = change
        st["act"] = None
        self.claim = wire.LegClaim.encode(f["claim"])
        mc.step_site_chain(st, self.site_id, self.now() // EPOCH, keep_prev=True)


# ------------------------------------------------------------------------------ centre

def wclaim(level, lineages=0, kex_alts=0):
    return dict(level=level, lineages=lineages, kex_alts=kex_alts)


def site_wclaim(comps):
    """mc.site_claim, as the four bytes of 12.3."""
    alts = 0
    for c in comps:
        if c["kex"] != 255:
            alts |= 1 << c["kex"]
    return wclaim(mc.site_level(comps), 0, alts)


class WireCentre(mc.Centre):
    """mc.Centre on the layouts of section 12: the reference for the centre under test.

    `verify(key, message, signature)` checks a site's signature. `crand` is this centre's own
    random stream.
    """

    def __init__(self, cid, crand, verify):
        super().__init__(cid)
        self.crand, self.verify = crand, verify

    def issue(self, enrol_id, seed, channel=2, subtype=1, kex=255, level=2, introducer=Z16, root=Z16, alts=0,
              life=None, source=None, close_old=False):
        longest = mc.component_life(channel, subtype)
        life = longest if life is None else life
        if life > longest:
            raise Reject("expiry")
        R = dict(enrol_id=enrol_id, channel=channel, subtype=subtype, kex_bit=kex,
                 introducer_id=introducer, root_id=root, issued_at=Env.now, activated_on=0)
        self.pending[enrol_id] = dict(seed=seed, R=R, level=level, fails=0,
                                      alts=mc.kex_alt(kex) if channel == 3 else alts,
                                      expires=Env.now + life, source=source, close_old=close_old)

    @staticmethod
    def _activated(ent):
        """The record as the device gets it. `activated_on` is the day of activation (6.1)."""
        return dict(ent["R"], activated_on=Env.now // 86400)

    def handle_revoke(self, req):
        """6.5. The answer is nothing, whatever happened."""
        try:
            f = wire.RevokeRequest.decode(req)
        except wire.Malformed:
            return b""
        if f["centre_id"] == cnum(self.cid):
            a = self.accounts.get(f["account_id"])
            if a is not None and a["status"] != "closed" and eq(a["revoke"], wire.revoke_commit(f["r"])):
                self._close(f["account_id"])
        return b""

    def _site_tk(self, st):
        mc.step_site_chain(st, st["site_id"], Env.now // EPOCH)
        return wire.TK(st["SC"], st["g"])

    def _new_site(self, site_id, **kw):
        st = super()._new_site(site_id, **kw)
        st["claim"] = wclaim(0)
        return st

    def _new_component(self, st, path, operator=None, operator_level=0, kex=255):
        self._expire(st)
        if st["SC"] is not None:
            # A change is scheduled until its epoch, by this centre's clock.
            mc.step_site_chain(st, st["site_id"], Env.now // EPOCH)
        if st["pending"] is not None or st["change"] is not None:
            raise Reject("a component is pending")
        st["pending"] = dict(component_id=self.crand(16), sk=self.crand(32), path=path, operator=operator,
                             operator_level=operator_level, fails=0, created=Env.now, kex=kex)
        return st["pending"]["component_id"] + st["pending"]["sk"]

    # ---- section 6.10
    def handle_site_component_request(self, req, kex=1):
        f = decode(wire.decode_SiteComponentRequest, req)
        if f["centre_id"] != cnum(self.cid):
            raise Reject("malformed")
        st = self.sites.get(f["site_id"])
        if st is None or st["key"] is None:
            raise Reject("unknown site")
        # The online key that signs is the key of the certificate the request names, which the
        # site's record must list. The reference holds one certificate for a site.
        key, cert_id = st["key"]
        if f["cert_id"] != cert_id:
            raise Reject("certificate")
        self._expire(st)
        pre = wire.site_component_request_preceding(f)
        if not self.verify(key, wire.site_comp_signed_message(pre), f["signature"]):
            raise Reject("signature")
        if st["last_tls"] and st["last_tls"][0] == mc.H(req) and st["pending"] \
                and st["pending"]["component_id"] == st["last_tls"][2]:
            if kex != st["pending"]["kex"]:          # the secret would cross a second key exchange
                raise Reject("a retry must use the key exchange of the first attempt")
            return st["last_tls"][1]                 # a retry of the same request: the same reply
        nonce, issued = f["nonce"], f["sent_at"]
        st["seen"] = {k: v for k, v in st["seen"].items() if v > Env.now}
        if abs(Env.now - issued) > SKEW or nonce in st["seen"]:
            raise Reject("stale or repeated request")
        both = self._new_component(st, path=1, kex=kex)
        reply = wire.SiteComponentReply.encode(dict(component_id=both[:16], sk=both[16:]))
        st["seen"][nonce] = issued + 2 * SKEW
        st["last_tls"] = (mc.H(req), reply, both[:16])
        return reply

    def _drop_pending(self, st):
        st["pending"], st["last_tls"] = None, None

    def handle_site_activate(self, req):
        f = decode(wire.SiteActivateRequest.decode, req)
        if f["centre_id"] != cnum(self.cid):
            raise Reject("malformed")
        site_id, comp_id = f["site_id"], f["component_id"]
        st = self.sites.get(site_id)
        if st is None:
            raise Reject("unknown site")
        hreq = mc.H(req)
        last = st["last_act"]
        if last is not None and mc.ACT_KEEP is not None and Env.now > last[2] + mc.ACT_KEEP:
            last = st["last_act"] = None
        if last is not None and last[0] == hreq:
            return last[1]                               # an identical request: the identical response
        self._expire(st)
        pend = st["pending"]
        if pend is None or pend["component_id"] != comp_id:
            raise Reject("no such component")
        if st["change"] is not None:
            raise Reject("a change is scheduled")
        ak = wire.AK_site(pend["sk"], cnum(self.cid), site_id, comp_id)
        pre, site_auth, tag1 = req[:-64], f["site_auth"], f["tag1"]
        if not eq(tag1, wire.act_tag1(ak, pre + site_auth)):
            pend["fails"] += 1
            if pend["fails"] >= 3:
                self._drop_pending(st)
            raise Reject("bad tag")
        obs = (f["observed_path"], f["observed_hop"], f["observed_kex"])
        if obs[0] != pend["path"] or (pend["path"] == 1 and obs[2] != pend["kex"]):
            raise Reject("observed values differ from the record")
        first = st["SC"] is None
        mix = None
        if first:
            if site_auth != Z32:
                raise Reject("site auth")
            e_now = Env.now // EPOCH
            if f["E"] not in (e_now, e_now + 1):
                raise Reject("epoch")                    # the site builds a new request in its present epoch
        else:
            mc.step_site_chain(st, site_id, Env.now // EPOCH)
            e_now, sc = st["E"], st["SC"]
            e_req = f["E"]
            if e_req == e_now + 1:
                sc = wire.SC_step(sc)                    # computed for this check only
            elif e_req != e_now:
                raise Reject("epoch")                    # not counted as a failed attempt
            if not eq(site_auth, wire.site_auth(sc, pre)):
                pend["fails"] += 1
                if pend["fails"] >= 3:
                    self._drop_pending(st)
                raise Reject("site auth")
            mix = wire.site_mix(sc, comp_id)
        comp = dict(component_id=comp_id, path=obs[0], hop=obs[1], kex=obs[2],
                    operator=pend["operator"], operator_level=pend["operator_level"])
        comps = st["comps"] + [comp]
        g_new, e_eff = (1, e_now) if first else (st["g"] + 1, e_now + GEN_DELAY)
        cl = site_wclaim(comps)
        record = dict(component_id=comp_id, site_id=site_id, path=obs[0], hop=obs[1], kex_bit=obs[2],
                      operator_level=pend["operator_level"], issued_at=Env.now, g=g_new, E_eff=e_eff)
        body = wire.SiteActivateResponse.encode(dict(
            centre_nonce=self.crand(32), SiteComponentRecord=record, claim=cl, tag2=Z32))[:-32]
        T = req + body
        resp = body + wire.act_tag2(ak, T)
        # ---- commit (one transaction) ----
        if first:
            st.update(g=1, E=e_now, SC=wire.SC_first(pend["sk"], T), claim=cl, since={1: e_now})
        else:
            st["change"] = dict(g=g_new, E_eff=e_eff, sk=pend["sk"], T=T, component_id=comp_id, claim=cl,
                                mix=mix)
        st["comps"] = comps
        st["accepted"] = (g_new, e_eff, comp_id)         # what the centre's next snapshot says of this site
        self._drop_pending(st)
        st["last_act"] = (hreq, resp, Env.now)
        return resp

    # ---- sections 6.4, 6.6, 6.8
    def handle_activate(self, req):
        self._lapse()
        hreq = mc.H(req)
        if hreq in self.act_cache:
            return self.act_cache[hreq]
        f = decode(wire.ActivateRequest.decode, req)
        if f["centre_id"] != cnum(self.cid):
            raise Reject("malformed")
        enrol = f["enrol_id"]
        ent = self.pending.get(enrol)
        if ent is None:
            raise Reject("unknown entry")
        ak = wire.AK_device(ent["seed"], cnum(self.cid), enrol)
        if not eq(f["tag1"], wire.act_tag1(ak, req[:-32])):
            ent["fails"] += 1
            if ent["fails"] >= 3:
                del self.pending[enrol]
            raise Reject("bad tag")
        if bytes([f["observed_channel"], f["observed_subtype"], f["observed_kex"]]) != observed(ent["R"]):
            raise Reject("observed channel differs")
        acct = self.crand(16)
        cl = wclaim(ent["level"], 0, ent["alts"])        # 9.3: a bit for each exchange a network component rode on
        body = wire.ActivateResponse.encode(dict(
            account_id=acct, centre_nonce=self.crand(32), R=self._activated(ent), claim=cl, tag2=Z32))[:-32]
        T = req + body
        resp = body + wire.act_tag2(ak, T)
        self.accounts[acct] = dict(n=0, CK=wire.CK_0(ent["seed"], T), last_h=None, last_resp=None,
                                   claim=cl, revoke=f["revoke_commit"], status="pending",
                                   created=Env.now, act=hreq, source=ent["source"],
                                   closes=ent["source"] if ent["close_old"] else None)
        del self.pending[enrol]
        self.act_cache[hreq] = resp
        return resp

    def handle_exchange(self, req):
        f = decode(wire.decode_ExchangeRequest, req)
        if f["centre_id"] != cnum(self.cid):
            raise Reject("malformed")
        self._lapse()
        acct, m = f["account_id"], f["n"]
        a = self.accounts.get(acct)
        if a is None:
            raise Reject("no account")
        if m == a["n"] - 1 and a["last_h"] == mc.H(req):
            return a["last_resp"]
        if a["status"] == "closed":
            raise Reject("no account")                   # as for an account this centre never held
        if m != a["n"]:
            raise Reject("counter")
        try:
            body = wire.open_exchange(0x10, a["CK"], req)
        except wire.OpenFailed:
            raise Reject("open failed") from None
        # 12.2: once a request opens, the answer is a response with a status. A body that is
        # not a request_body is answered with status 4, as the model answers a payload of the
        # wrong length. A `req_type` outside the table of 12.6 is such a body (12.1), and the
        # model answers it with status 4 too.
        try:
            b = wire.decode_request_body(body)
            rtype, pl = b["req_type"], wire.encode_request_payload(b["req_type"], b["payload"])
            status, payload, mix = self._execute(a, acct, m, rtype, pl)
        except wire.Malformed:
            rtype, status, payload, mix = 0, 4, b"", None
        rbody = wire.encode_response_body(dict(status=status, claim=a["claim"], count=0, notices=[],
                                               payload=payload), rtype)
        resp = wire.seal_exchange(0x11, a["CK"], cnum(self.cid), acct, m, rbody)
        nxt = wire.ratchet(a["CK"])
        # ---- commit (one transaction) ----
        a["CK"] = mix(nxt) if mix else nxt
        a["n"] += 1
        a["last_h"], a["last_resp"] = mc.H(req), resp
        if a["status"] == "pending":
            # The first exchange shows the device has the activation response. 6.4 keeps it
            # for a repeat only while the account is pending.
            self.act_cache.pop(a.pop("act"), None)
            a["status"] = "active"
            if a["closes"] is not None and self.accounts[a["closes"]]["status"] != "closed":
                self._close(a["closes"])                 # 6.7, step 5
        if rtype == 7 and status == 0:
            self._close(acct, final=(mc.H(req), resp))   # 6.8: retired, and the final response kept
        return resp

    def _execute(self, a, acct, m, rtype, pl):
        c = cnum(self.cid)
        if rtype == 0:
            return 0, b"", None
        if rtype == 1:                                   # add component
            enrol, tag1 = pl[:16], pl[51:]
            ent = self.pending.get(enrol)
            if ent is None:
                return 4, b"", None
            ak = wire.AK_device(ent["seed"], c, enrol)
            if not eq(tag1, wire.add_tag1(ak, c, acct, m, pl[:51])):
                ent["fails"] += 1                        # the limit of 6.4, whichever way the seed is tried
                if ent["fails"] >= 3:
                    del self.pending[enrol]
                return 4, b"", None
            if pl[48:51] != observed(ent["R"]):
                return 4, b"", None
            cl = wclaim(max(a["claim"]["level"], ent["level"]), 0, a["claim"]["kex_alts"] | ent["alts"])
            body = (self.crand(32) + wire.ComponentRecord.encode(self._activated(ent))
                    + wire.LegClaim.encode(cl))
            t_add = wire.T_add(c, acct, m, pl, body)
            seed = ent["seed"]
            del self.pending[enrol]
            a["claim"] = cl
            return 0, body + wire.add_tag2(ak, t_add), \
                (lambda ck: wire.add_chain_key(t_add, acct, ck, enrol, seed))
        if rtype == 3:                                   # ticket
            site_id, bind = pl[:16], pl[16:]
            st = self.sites.get(site_id)
            if st is None or st["SC"] is None:
                return 2, b"", None
            if self.l5 is not None and self.l5.suspended(site_id):
                return 2, b"", None                      # 12.6: "unknown or inactive site"
            tk = self._site_tk(st)
            tid, k_c = self.crand(16), self.crand(32)
            head = dict(centre_id=c, site_id=site_id, g=st["g"], E=st["E"], ticket_id=tid)
            issued = Env.now
            rest = dict(device_claim=a["claim"], site_claim=st["claim"],
                        policy_version=self.policy_version, issued_at=issued,
                        expires_at=issued + TICKET_LIFE)
            ticket = wire.seal_ticket(tk, head, dict(k_c=k_c, bind=bind, **rest))
            # `site_state` (7.3): the version of the site's record that this centre holds, and
            # the epoch in which the generation of this ticket took effect.
            return 0, wire.encode_response_payload(3, dict(
                k_c=k_c, Ticket=wire.Ticket.decode(ticket), record_version=st.get("record_version", 0),
                E_eff=st["since"][st["g"]], **rest)), None
        if rtype == 4:                                   # relay a site component to its operator
            st = self.sites.get(pl)
            granted = self.l5 is not None and self.l5.may_relay(pl, acct)
            if st is None or not (acct in st["operators"] or granted):
                return 3, b"", None
            try:
                return 0, self._new_component(st, path=2, operator=acct,
                                              operator_level=a["claim"]["level"]), None
            except Reject:
                return 5, b"", None
        if rtype == 5:                                   # transfer
            if pl[:16] in self.pending:
                # 6.7: a transfer makes a pending component. It does not write over one that is
                # held, whoever it was issued to.
                return 4, b"", None
            self.issue(pl[:16], pl[16:48], channel=4, subtype=0, level=a["claim"]["level"],
                       alts=a["claim"]["kex_alts"], source=acct, close_old=pl[48] == 1)
            return 0, b"", None
        if rtype == 6:                                   # a new revocation commitment (6.5)
            a["revoke"] = pl
            return 0, b"", None
        if rtype == 7:                                   # retire: `handle_exchange` closes the account
            return 0, b"", None
        # 2, an issue record: this reference is no introducer's centre. 8 and 9, a fetch and a
        # grant, are layer 5, which `mc.Centre` has only where a test gives it a publisher: the
        # reference has none, and the flows of layer 5 run against `l5.Publisher` itself.
        return self._not_served()
