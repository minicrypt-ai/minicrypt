#!/usr/bin/env python3
"""Runs the command-line client `mc` over HTTP against the Python model.

    cargo build --features cli,inspect --bin mc
    PYTHONDONTWRITEBYTECODE=1 python3 model_driver/shim.py

The model (model/mc.py and model/l5.py at commit b23d1e9, Draft 0.8, with every rule on) does not speak
section 12, so the model's Centre and Site cannot be put behind a URL as they are. This file
puts a translator in front of them:

  1. A request arrives as section 12 has it, over HTTP as "Minicrypt over HTTP" has it. It is
     decoded with model/wire.py, and its tag or seal is checked with keys this file derives
     through the formulas of wire.py.
  2. The same request is built in the model's own layout: by the model's Device for the
     centre channel and the first contact, by the model's record functions for a session.
  3. The model's Centre or Site handles it. Every decision is the model's: whether a counter
     is the next, whether a ticket was seen, whether a key is the current one, what an advance
     does.
  4. Its reply is written as section 12 has it and sealed, tagged or signed under the wire
     keys. A reply is translated once, so a request sent again gets identical bytes.

What it shows: `mc` completes an enrolment, a pairing and sign-ins over real HTTP against a
peer whose codec and key schedule were written apart from the Rust code, and whose state
machine is the model's. Every MAC, seal and signature verified at both ends, which they do
only if both derived the same keys.

Layer 5 is the model's too (model/l5.py): its governance, its centres' registries, its
witnesses and its site's record, written as section 12 has them by l5wire.py and served at the
paths of "Minicrypt over HTTP", section 7. `mc sync` and `mc pin` fetch and check them, `mc
pair` then needs neither `--identity` nor `--key`, `mc refresh` renews the pairing in a
session, and `mc wg-psk` writes the key that the site's own derivation gives. Each answer
`mc` fetched is counted, with its size. A pin after a sync asks for the site's entries alone;
with the clock moved past 24 hours, or a manifest taken since, it reads layer 5 again first.

It also shows, through `mc` and against the model's centres and site: what layer 5 supplies
decides the pairing (two centres of one operator make one contribution, a centre under an
open breach is left out, a ticket that names a later record of the site is refused); a centre
that serves no tickets is left out and not asked again (6.8); and each answer that
"Minicrypt over HTTP" (Draft 0.2, sections 3.1 and 3.2) calls silence is silence to `mc`.

And one centre is put behind TLS, with a certificate made by the `openssl` command, to show
that `mc` opens a link that names a centre (section 7.3 of the profile): it asks for a network
component over TLS and reports the key exchange its own TLS library saw, which the model's
centre compares with what this file's server allows. With `--development`, the setting of
section 4.1 of the profile, the same is done over a plain connection on the loopback address,
and both ends record key exchange 15.

A link is opened under the three guards of 7.3. `mc` refuses one whose centre is no active
centre of the manifest it was given. It prints the origin and the centre's number and asks,
and goes on only when this file answers yes. Where it has an account at the centre, it asks
for the component at the origin it has, whatever the link names.

And an enrolment that replaces an account in doubt (6.6) is followed by a revoke request,
which the model's centre closes the old account on. The doubt is put into the state file by a
command of `mc` that exists for tests only: the client has no command that adds a component.

What it does not show: TLS anywhere else (the rest is plain HTTP on the loopback address), a
hybrid key exchange in TLS (the client offers X25519MLKEM768 first; this file's server allows
one classical group, so each connection here is key exchange 0, and `tests/tls.rs` has the
connection that negotiates the hybrid group), a centre or site that anybody else wrote, an add
of a component and the response that leaves an account in doubt, a rotate, a retire, a
transfer, a site that does not advance, or profile F with centres on different hosts'
certificates: `mc` has no command for the first four. In the scenarios before layer 5 is read
over HTTP its inputs are passed on the command line (`mc operators`, `mc policy-table`).
ML-KEM-768 and SLH-DSA are the `openssl` command's: the model has neither.
"""
import argparse
import gzip
import http.server
import os
import pathlib
import shutil
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import drive                                              # noqa: E402  the translations are shared
from drive import U32, U64, Signer, Tap, ar_w, claim_w, record_w   # noqa: E402
import l5wire                                             # noqa: E402  layer 5 of the model, as section 12 has it

mc = wire = l5 = None
KEYS = None                                               # l5wire.Keys: a real key pair for each key of the model's layer 5
MEDIA_TYPE = "application/vnd.minicrypt"


class Refuse(Exception):
    """The party answers `Refused` (12.2). Which check failed is not said (5.10)."""


class World:
    """The model's centres and site, a model device that shadows the client, and the wire
    keys of every association and pairing."""

    def __init__(self, n, signer, operators=None, min_centres=None, f=None, record_version=1, layer5=None):
        """`operators`: centre number -> operator number, as the manifest held names them.
        Default: each centre has its own. `record_version`: the version of the site's record
        that each centre and the device hold (7.3). `layer5`: the settings of a `Layer5`, for
        a world whose centres publish layer 5 and whose client reads it. The model's clock is
        then the real one: a reader holds a snapshot to its own clock (10.3)."""
        if layer5 is None:
            mc.reset(b"shim %d" % n)
        else:
            mc.reset(b"shim %d layer 5" % n, now=int(time.time()))
        assert mc.RULES == mc.AGREED, "every rule of the model is on"
        self.n, self.signer, self.lock = n, signer, threading.Lock()
        self.operators = operators or {i: 100 + i for i in range(1, n + 1)}
        self.min_centres = n if min_centres is None else min_centres
        self.f = (1 if n > 1 else 0) if f is None else f
        self.record_version = record_version
        self.odd = []          # the next answers over HTTP are these, and not the profile's
        self.centres = {i: mc.Centre(i) for i in range(1, n + 1)}
        self.dev = mc.Device()
        self.site = None
        self.components = {}   # (centre, enrol_id) -> (seed, observed)
        self.accounts = {}     # account_id -> dict(i, cks, m_cks)
        self.memo = {}         # a request, as it came -> the response it got
        self.model_memo = {}   # a reply of the model -> its translation
        self.tickets = {}      # a wire ticket -> dict(k_c, i, cid, payload_m, tk)
        self.pairings = {}     # pairing_id -> dict(keys, m_keys)
        self.sessions = {}     # wire sess_id -> dict(pid, m, d2s, s2d)
        self.count = {}        # what was handled, by name
        self.lose = {}         # (kind, type byte) -> how many more to lose
        self.mismatch = []
        self.say_kex = None    # a centre at fault records this key exchange, whatever the connection had
        self.development = False   # the HTTP profile, 4.1: the setting for development, off by default
        self.l5 = Layer5(self, **layer5) if layer5 is not None else None

    def tally(self, what):
        self.count[what] = self.count.get(what, 0) + 1

    def same(self, what, wire_value, model_value):
        self.tally("comparisons")
        if wire_value != model_value:
            self.mismatch.append(f"{what}: wire {drive.show(wire_value)}, model {drive.show(model_value)}")
            raise Refuse(what)

    def open_site(self, name):
        """The site, once its port and so its service name are known (6.9)."""
        self.site_name = name
        self.site_id = wire.site_id(name.encode())
        self.site = mc.Site(self.site_id, f=self.f, min_centres=self.min_centres)
        self.dev.learn_site_policy(self.site_id, self.site.published_policy(), version=self.record_version)
        for c in self.centres.values():
            sc = mc.rand(32)
            c.add_site(self.site_id, sc)
            c.sites[self.site_id]["record_version"] = self.record_version
            self.site.add_centre(c.cid, sc)
        self.set_operators(self.operators)
        if self.l5:
            self.l5.register()

    def set_operators(self, operators):
        """The manifest held, in the model's device and the model's site (layer 5)."""
        self.operators = dict(operators)
        named = {mc.u16(c): o for c, o in operators.items()}
        self.dev.operators, self.site.operators = dict(named), dict(named)

    def set_breaches(self, breaches):
        """The policy table held: breaches = {centre number: [(start, end)]}."""
        named = {mc.u16(c): list(v) for c, v in breaches.items()}
        self.dev.compromised, self.site.compromised = dict(named), dict(named)

    def code(self, i):
        """A new optical component at centre `i`, and the code that carries it: the payload as
        text (12.4), and nothing around it."""
        enrol, seed, obs = os.urandom(16), os.urandom(32), (2, 1, 255)
        self.centres[i].issue(enrol, seed, channel=obs[0], subtype=obs[1], kex=obs[2], level=2)
        self.components[(i, enrol)] = (seed, bytes(obs))
        f = {"flags": 0, "introducer_id": b"\x11" * 16, "enrol_id": enrol, "count": 1, "centres": [{"centre_id": i, "s": seed}]}
        f["check"] = wire.qr_check(wire.qr_preceding(f))
        return wire.encode_QrPayloadText(f).decode()

    def component(self, i, body, kex):
        """6.2: a `ComponentRequest`, and the network component the centre makes for it. `kex`
        is the key exchange of the connection it came over, or None for a plain connection."""
        with self.lock:
            try:
                f = wire.decode_ComponentRequest(body)
            except wire.Malformed:
                f = None
            # The HTTP profile, section 4: "A centre MUST answer `Refused` to either request on
            # a plain connection". 4.1: a setting, off by default, "takes a plain connection
            # from the loopback address as if it were TLS and records identifier 15 for it".
            # Every connection to this file's servers is from the loopback address.
            how = "TLS"
            if kex is None and self.development:
                kex, how = 15, "a plain connection, under the development setting"
            if f is None or f["centre_id"] != i or kex is None:
                self.tally("ComponentRequest refused")
                return wire.encode_Refused({})
            enrol, seed = os.urandom(16), os.urandom(32)
            obs = (3, 0, kex if self.say_kex is None else self.say_kex)
            self.centres[i].issue(enrol, seed, channel=obs[0], subtype=obs[1], kex=obs[2], level=1)
            self.components[(i, enrol)] = (seed, bytes(obs))
            self.tally(f"ComponentRequest over {how}, key exchange {kex}")
            return wire.encode_ComponentReply({"enrol_id": enrol, "s": seed})

    # ------------------------------------------------------------ one request

    def handle(self, party, body):
        """What `party` (a centre's number, or "site") answers to `body`. Returns the body
        of the response, and whether HTTP should lose it."""
        kind = body[5] if len(body) > 5 else 0
        with self.lock:
            if self.lose.get(("request", kind), 0) > 0:
                self.lose[("request", kind)] -= 1
                self.tally("requests lost")
                return None
            if body in self.memo:
                self.tally("requests answered again with the same bytes")
                out = self.memo[body]
            else:
                try:
                    out = self.centre(party, kind, body) if party != "site" else self.site_handle(kind, body)
                except (Refuse, mc.Reject, wire.Malformed, wire.OpenFailed, KeyError) as e:
                    self.tally(f"refused ({type(e).__name__}: {e})")
                    out = wire.encode_Refused({})
                # 6.8, 7.5: a centre answers a repeat from its cache, a site from its store.
                # A session message is never sent again, and a `Refused` is not kept.
                if kind in (0x03, 0x10, 0x21) and out[5:6] != b"\x0f":
                    self.memo[body] = out
            if self.lose.get(("response", kind), 0) > 0:
                self.lose[("response", kind)] -= 1
                self.tally("responses lost")
                return None
            return out

    # ------------------------------------------------------------ a centre

    def centre(self, i, kind, body):
        c = self.centres[i]
        if kind == 0x03:
            return self.activate(c, i, body)
        if kind == 0x10:
            return self.exchange(body)
        if kind == 0x0A:
            return self.revoke(c, i, body)
        raise Refuse("a type this centre does not serve")

    def revoke(self, c, i, body):
        """6.5: a revoke request. "A centre answers every revoke request alike, with nothing."
        The wire request holds the secret the client drew, and the model's centre holds the
        commitment of the model's device. So this file checks the wire secret against the
        commitment the wire activation carried, and hands the model's centre the request the
        model's device would send for that account."""
        self.tally("RevokeRequest")
        try:
            f = wire.decode_RevokeRequest(body)
        except wire.Malformed:
            return b""
        a = self.accounts.get(f["account_id"])
        if a is not None and a["i"] == i == f["centre_id"] and wire.revoke_commit(f["r"]) == a["revoke_commit"]:
            self.same("a revoke request is answered with nothing", c.handle_revoke(mc.revoke_request(c.cid, f["account_id"], a["r_m"])), b"")
            self.tally("RevokeRequest that opens the account's commitment")
        return b""

    def activate(self, c, i, body):
        f = wire.decode_ActivateRequest(body)
        if f["centre_id"] != i:
            raise Refuse("another centre")
        enrol = f["enrol_id"]
        seed, _recorded = self.components[(i, enrol)]
        ak = wire.AK_device(seed, i, enrol)
        if f["tag1"] != wire.act_tag1(ak, body[:-32]):
            raise Refuse("tag1")
        obs = bytes([f["observed_channel"], f["observed_subtype"], f["observed_kex"]])
        # The model's device builds the same request, and the model's centre decides. It
        # compares the observed values with its own.
        req_m = self.dev.activate_begin(c.cid, enrol, seed, obs)
        try:
            resp_m = c.handle_activate(req_m)
        except mc.Reject:
            del self.dev.act[c.cid]
            raise
        acct = resp_m[1:17]
        fields = {"account_id": acct, "centre_nonce": resp_m[17:49], "R": record_w(resp_m[49:114]), "claim": claim_w(resp_m[114:122]), "tag2": bytes(32)}
        transcript = wire.act_transcript(body, wire.encode_ActivateResponse(fields))
        fields["tag2"] = wire.act_tag2(ak, transcript)
        self.accounts[acct] = dict(i=i, cks=[wire.CK_0(seed, transcript)], m_cks=[c.accounts[acct]["CK"]],
                                   revoke_commit=f["revoke_commit"], r_m=self.dev.revocation[c.cid])
        self.dev.activate_finish(c.cid, resp_m)
        self.tally("ActivateRequest")
        return wire.encode_ActivateResponse(fields)

    def exchange(self, body):
        f = wire.decode_ExchangeRequest(body)
        a = self.accounts[f["account_id"]]
        i, n = a["i"], f["n"]
        c = self.centres[i]
        if f["centre_id"] != i or n != len(a["cks"]) - 1:
            # A counter that is past was answered from the memo, if these are its bytes.
            raise Refuse("counter")
        ck_w = a["cks"][n]
        rb = wire.decode_request_body(wire.open_exchange(0x10, ck_w, body))
        rtype = rb["req_type"]
        payload = wire.encode_request_payload(rtype, rb["payload"])
        if rtype not in (0, 3):
            raise Refuse("a request type this shim does not translate")
        # Ping carries nothing, and a ticket request is the same bytes in both layouts.
        req_m = self.dev.request(c.cid, rtype, payload)
        resp_m = c.handle_exchange(req_m)
        plain = mc.unseal(mc.derive(a["m_cks"][n], mc.L("MC1 resp")), mc.Z12, resp_m[:27], resp_m[27:])
        status, claim, p = plain[0], plain[1:9], plain[9:]
        out = b""
        if status == 0 and rtype == 3:
            k_c, t, dcl, scl = p[:32], p[32:191], p[191:199], p[199:207]
            version, issued, expires = struct.unpack(">IQQ", p[207:227])
            record_version, e_eff = struct.unpack(">II", p[227:235])
            head = {"centre_id": int.from_bytes(t[1:3], "big"), "site_id": t[3:19], "g": U32(t[19:23]), "E": U32(t[23:27]), "ticket_id": t[27:43]}
            tb = {"k_c": k_c, "bind": payload[16:48], "device_claim": claim_w(dcl), "site_claim": claim_w(scl),
                  "policy_version": version, "issued_at": issued, "expires_at": expires}
            # The ticket key is the site's and the centre's. The device cannot open a ticket,
            # so any key both use will do: this is the model's own.
            tk = c._site_tk(c.sites[payload[:16]])
            ticket = wire.seal_ticket(tk, head, tb)
            out = wire.encode_response_payload(3, {"k_c": k_c, "Ticket": wire.decode_Ticket(ticket), "device_claim": tb["device_claim"],
                                                   "site_claim": tb["site_claim"], "policy_version": version, "issued_at": issued,
                                                   "expires_at": expires, "record_version": record_version, "E_eff": e_eff})
            self.tickets[ticket] = dict(k_c=k_c, i=i, cid=c.cid, payload_m=p, tk=tk, bind=payload[16:48])
        elif p != b"":
            raise Refuse("a payload this shim does not translate")
        resp_w = wire.seal_exchange(0x11, ck_w, i, f["account_id"], n, wire.encode_response_body(
            {"status": status, "claim": claim_w(claim), "count": 0, "notices": [], "payload": out}, rtype))
        a["cks"].append(wire.ratchet(ck_w))
        a["m_cks"].append(c.accounts[f["account_id"]]["CK"])
        self.dev.response(c.cid, resp_m)
        self.tally(f"ExchangeRequest, req_type {rtype}, status {status}")
        return resp_w

    # ------------------------------------------------------------ the site

    def site_handle(self, kind, body):
        if kind == 0x21:
            return self.first_contact(body)
        if kind == 0x30:
            return self.session_open(body)
        if kind == 0x32:
            return self.records(body)
        raise Refuse("a type this site does not serve")

    def first_contact(self, body):
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
        f = wire.decode_FirstContact(body)
        held = [self.tickets[wire.encode_Ticket(t)] for t in f["tickets"]]
        bind, hybrid = f["bind"], f["hybrid_flag"]
        if any(t["bind"] != bind for t in held):
            raise Refuse("a ticket for another request")
        ids = [t["i"] for t in held]
        blob = b"".join(wire.encode_Ticket(t) for t in f["tickets"])
        ctx = wire.ctx_pair(f["site_id"], bind, f["profile"], f["mode"], self.site.identity_hash, ids, blob, hybrid, f["kex_bit"])
        k_c = wire.K_c(ctx, [(t["i"], t["k_c"]) for t in held])
        inner = wire.open_first_contact(wire.K_fc_req(k_c), body)
        # The model's device builds the same request from the model's tickets.
        self.dev.fc.pop(self.site_id, None)
        self.dev._bind = bind
        fc_m = self.dev.fc_build(f["site_id"], self.site.identity_hash, {t["cid"]: t["payload_m"] for t in held}, profile=f["profile"], hybrid=hybrid)
        st = self.dev.fc[self.site_id]
        inner_m = mc.unseal(mc.derive(st["k_c_root"], mc.L("MC1 fc req")), mc.Z12, fc_m[:-78], fc_m[-78:])
        self.same("profile, mode, hybrid_flag, kex_bit, count", bytes([f["profile"], f["mode"], hybrid, f["kex_bit"], f["count"]]), fc_m[49:54])
        self.same("the device's policy", bytes([inner["profile"], inner["min_centres"], inner["tolerance"], inner["min_assurance"]]) + struct.pack(">H", inner["max_age_days"]), inner_m[:6])
        self.same("refresh_of, base, ar_hash", inner["refresh_of"] + struct.pack(">Q", inner["base"]) + inner["ar_hash"], inner_m[6:62])
        with Tap() as t:
            resp_m = self.site.first_contact(fc_m)       # the model's site decides
        pid = resp_m[1:17]
        record = ar_w(self.site.pairings[pid]["ars"][0])
        fields = {"pairing_id": pid, "site_nonce": resp_m[17:49], "fc_hash": wire.H(body), "cert_id": self.l5.cert_id(resp_m[113:129]) if self.l5 else self.signer.cert_id}
        k_0 = k_c
        if hybrid:
            priv = X25519PrivateKey.from_private_bytes(t.draws[1])
            y_x = priv.exchange(X25519PublicKey.from_public_bytes(f["device_share"][:32]))
            y_m, ct = self.signer.kem_encapsulate(f["device_share"][32:])
            fields["site_share"] = resp_m[129:161] + ct
            k_0 = wire.K_0_hybrid(ctx, f["device_share"], fields["site_share"], bind, k_c, y_x, y_m)
        head = wire.encode_FcRespHead(fields)
        fields.update(sealed_AR=wire.seal_AR(wire.K_fc_resp(k_0), head, record), sig_alg=3, signature=self.signer.sign(wire.fc_signed_message(head, record)))
        self.pairings[pid] = dict(keys=[wire.PK_0(k_0, pid, record)], m_keys=[self.site.pairings[pid]["PK"]])
        self.same("the model's device accepts the model's response", self.dev.fc_finish(self.site_id, resp_m, self.site.signer()[0]), pid)
        self.tally(f"FirstContact, profile {f['profile']}, mode {f['mode']}, {f['count']} ticket(s)")
        return wire.encode_FirstContactResponse(fields)

    def session_open(self, body):
        f = wire.decode_SessionOpen(body)
        # Which key the `sid` names, among those a device may hold: one the site held, or the
        # one after its last. The model's site is then asked with the model's `sid` of it.
        for pid, p in self.pairings.items():
            gen = len(p["keys"])
            keys = list(zip(p["keys"], p["m_keys"])) + [(wire.advance(p["keys"][-1], pid, gen), mc.advance_key(p["m_keys"][-1], pid, gen))]
            for key_w, key_m in keys:
                if wire.sid(key_w) == f["sid"]:
                    msg_m = b"\x30" + mc.sid_of(key_m) + f["device_nonce"]
                    reply_m = self.site.handle_open(msg_m)   # refuses any key but its current one
                    nonce = reply_m[1:33]
                    s = wire.session_S(body, nonce, pid, key_w)
                    s_m = mc.combine(msg_m + nonce, [(6, pid, key_m)])
                    # The device's end of the model's session, as the model's device makes it.
                    m = dict(pid=pid, tx=mc.derive(s_m, mc.L("MC1 d2s")), rx=mc.derive(s_m, mc.L("MC1 s2d")), rseq=0, tseq=0, id=mc.derive(s_m, mc.L("MC1 sess id"), 16))
                    self.sessions[wire.sess_id(s)] = dict(pid=pid, m=m, d2s=wire.K_d2s(s), s2d=wire.K_s2d(s))
                    self.tally("SessionOpen accepted")
                    return wire.encode_SessionAccept({"site_nonce": nonce, "tag": wire.accept_tag(wire.K_acc(s), body, nonce)})
        raise Refuse("unknown sid")

    def records(self, body):
        out, rest, first = b"", body, None
        while rest:
            if len(rest) < 32:
                raise Refuse("not a run of records")
            size = 32 + struct.unpack(">H", rest[30:32])[0]
            rec, rest = rest[:size], rest[size:]
            f = wire.decode_Record(rec)
            first = first or f["sess_id"]
            if f["sess_id"] != first:
                raise Refuse("a record of another session")
            s = self.sessions[f["sess_id"]]
            if f["seq"] != s["m"]["tseq"]:
                raise Refuse("sequence")
            content = wire.decode_record_content(wire.open_record(s["d2s"], rec))
            kind = content["type"]
            if kind == 4:
                del self.sessions[f["sess_id"]]              # 8.2: a close ends the session
                self.tally("Record, close")
                break
            refresh = None
            if kind == 0:
                rec_m = mc.make_record(s["m"], mc.DATA, content["payload"])
            elif kind == 1:
                rec_m = mc.make_record(s["m"], mc.ADVANCE, struct.pack(">Q", content["payload"]["base"]))
            elif kind == 2:
                rec_m, refresh = self.refresh(s, content["payload"])
            else:
                raise Refuse("a record type this shim does not translate")
            p, wp = self.site.pairings[s["pid"]], self.pairings[s["pid"]]
            gen = p["gen"]
            replies = self.site.handle_record(rec_m)         # the model's site decides
            if p["gen"] == gen + 1 and refresh:
                # 8.4: the site committed. The wire site makes the same move with the wire's
                # own formula, and the model's device adopts the key it stored as pending.
                dp = self.dev.pairings[s["pid"]]
                wp["keys"].append(wire.refresh_key(s["pid"], gen + 1, refresh["fc_w"], ar_w(p["ars"][-1]), wp["keys"][-1], wire.refresh_root(refresh["k_c"])))
                wp["m_keys"].append(p["PK"])
                self.same("the model's device stored the key the model's site moved to", dp["pending"]["key"], p["PK"])
                self.dev._adopt(dp, "pending")
            elif p["gen"] == gen + 1:
                wp["keys"].append(wire.advance(wp["keys"][-1], s["pid"], gen + 1))
                wp["m_keys"].append(p["PK"])
            for reply_m in replies:
                seq = U64(reply_m[17:25])
                rtype, payload = mc.open_record(s["m"], reply_m)
                if rtype == mc.DATA:
                    c = {"type": 0, "payload": payload}
                else:
                    self.same("the model's state record names the model site's key", payload[8:24], mc.sid_of(p["PK"]))
                    c = {"type": 3, "payload": {"generation": U64(payload[:8]), "sid": wire.sid(wp["keys"][-1])}}
                out += wire.seal_record(s["s2d"], f["sess_id"], seq, wire.encode_record_content(c))
            moved = p["gen"] == gen + 1
            self.tally("Record, " + ("data" if kind == 0 else f"refresh, the site {'committed' if moved else 'did not commit'}" if kind == 2 else f"advance, the site {'advanced' if moved else 'did not advance'}"))
        return out

    def refresh(self, s, f):
        """8.4: the `FirstContact` of a refresh record. The model's device builds the same
        request from the model's tickets, and the record that carries it. Returns that record,
        and what the wire site needs to make the key if the model's site commits."""
        pid = s["pid"]
        fc_w = wire.encode_FirstContact(f)
        held = [self.tickets[wire.encode_Ticket(t)] for t in f["tickets"]]
        bind = f["bind"]
        if any(t["bind"] != bind for t in held):
            raise Refuse("a ticket for another request")
        ids = [t["i"] for t in held]
        blob = b"".join(wire.encode_Ticket(t) for t in f["tickets"])
        ctx = wire.ctx_pair(f["site_id"], bind, f["profile"], f["mode"], self.site.identity_hash, ids, blob, 0, f["kex_bit"])
        k_c = wire.K_c(ctx, [(t["i"], t["k_c"]) for t in held])
        inner = wire.open_first_contact(wire.K_fc_req(k_c), fc_w)
        wp, dp = self.pairings[pid], self.dev.pairings[pid]
        base = inner["base"]
        if inner["refresh_of"] != pid or base >= len(wp["keys"]):
            raise Refuse("a refresh of another pairing, or from a generation no one has reached")
        # The model's device shadows the client, and is put where the client says it is: at
        # the generation its request names, with the model's key of that generation.
        dp["gen"], dp["PK"], dp["pending"] = base, wp["m_keys"][base], None
        self.dev.fc.pop(pid, None)
        self.dev._bind = bind
        fc_m = self.dev.fc_build(f["site_id"], self.site.identity_hash, {t["cid"]: t["payload_m"] for t in held}, profile=f["profile"], refresh_pid=pid)
        st = self.dev.fc[pid]
        inner_m = mc.unseal(mc.derive(st["k_c_root"], mc.L("MC1 fc req")), mc.Z12, fc_m[:-78], fc_m[-78:])
        self.same("refresh: profile, mode, hybrid_flag, kex_bit, count", bytes([f["profile"], f["mode"], f["hybrid_flag"], f["kex_bit"], f["count"]]), fc_m[49:54])
        self.same("refresh: the device's policy", bytes([inner["profile"], inner["min_centres"], inner["tolerance"], inner["min_assurance"]]) + struct.pack(">H", inner["max_age_days"]), inner_m[:6])
        self.same("refresh: refresh_of and base", inner["refresh_of"] + struct.pack(">Q", inner["base"]), inner_m[6:30])
        self.same("refresh: ar_hash, of the model's record written as 12.9 has it", inner["ar_hash"], wire.ar_hash(ar_w(dp["pending"]["ar"])))
        return self.dev.refresh_record(s["m"], fc_m), dict(fc_w=fc_w, k_c=k_c)

    def get(self, party, path):
        """What `party` answers to a GET of `path`: the bytes, or None for status 404."""
        with self.lock:
            out = self.l5.get(party, path) if self.l5 else None
            self.tally(f"GET answered with {'a structure' if out is not None else 'status 404'}")
            return out


class Layer5:
    """Layer 5 of the model behind the world's URLs: governance, a publisher for each centre,
    witnesses with operators of their own, and the site's record with a certificate for its
    online key. Everything is the model's (model/l5.py), written as section 12 has it by
    `l5wire`, with real signatures, and served as section 7.1 of the HTTP profile has it.

    The model's device (`world.dev`) gets the model's reader for a device (`l5.DeviceView`),
    which pins as the client does. What each reports of the pin is compared."""

    BASE = "/.well-known/minicrypt"

    def __init__(self, world, witnesses=4, quorum=3, certs_with_answer=True):
        self.world, self.certs_with_answer = world, certs_with_answer
        self.w5 = l5wire.Wire5(l5, wire, KEYS)
        l5.RULES5.update(l5.AGREED5)
        self.gov = l5.Governance()
        self.pubs = {i: l5.Publisher(c, operator=world.operators[i]) for i, c in world.centres.items()}
        self.wits = []
        for k in range(witnesses):
            x = l5.Witness(100 + k)
            x.op = 50 + k
            self.wits.append(x)
        self.quorum = quorum
        self.manifests = [self.gov.issue_manifest([(x.wid, x.op, x.key) for x in self.wits], [(p.cid, p.operator, l5.ACTIVE, p.key) for p in self.pubs.values()], quorum)]
        self.policy = self.gov.issue_policy()
        self.w5.manifest(self.manifests[0][0])
        self.w5.policy(self.policy[0])
        for x in self.wits:
            x.start(self.manifests[0][0])
        for p in self.pubs.values():
            p.heedless = True
            p.learn(self.manifests[0], self.policy)
        dev = world.dev
        dev.l5 = l5.DeviceView(self.manifests[0][0], dev)
        dev.l5.learn_policy(*self.policy)
        self.served = []       # (party, path, bytes) of every GET answered with a structure

    def manifest_hash(self):
        """The hash a device pins: of the first manifest, as section 12 has it."""
        return wire.H(self.w5.manifest_bytes(self.manifests[0][0]))

    def register(self):
        """The site, once it has its name: an online key (the signer's, `sig_alg` 3) with a
        certificate, and a record that every centre takes."""
        w, site, now = self.world, self.world.site, mc.Env.now
        cert = l5.cert_bytes(site.identity, site.site_id, 3, w.signer.pk, now - 60, now + 30 * l5.DAY)
        site.online = (w.signer.pk, cert)
        site.record_version = w.record_version
        # Layers 2 to 4 of the model take the identity hash as 32 bytes they are given. The
        # wire's is of the real key, and both ends of the model are given that one.
        site.identity_hash = wire.identity_hash(1, KEYS.public(site.identity))
        l5.apply_manifest(site, l5.parse_manifest(self.manifests[-1][0]))
        l5.apply_policy(site, l5.parse_policy(self.policy[0]))
        self.record = l5.record_of(site, w.site_name.encode(), w.record_version, certs=[cert])
        self.w5.know(site.identity)                      # before its certificate: a signature is by a key this file knows
        self.w5.cert(cert)
        self.w5.record(self.record[0])
        name, ident = w.site_name.encode(), l5.identity_hash(site.identity)
        for p in self.pubs.values():
            p.register(*self.record, [cert], lambda n, ih: l5.HTTPS if (n, ih) == (name, ident) else None)
        self.publish()

    def publish(self):
        """Every centre states its registry, dated now, and the witnesses sign."""
        mc.Env.now = max(mc.Env.now + 1, int(time.time()))
        for p in self.pubs.values():
            p.publish(self.wits)
            self.w5.published(p)

    def next_manifest(self):
        """Governance issues the next manifest, with the same roster and centres, and a policy
        table under it. Every witness takes it and seals, starts each centre from the head
        the roster sealed, and signs each centre's last snapshot again under the new manifest
        (10.6, 10.10: as the model's own tests hand a roster over)."""
        mc.Env.now = max(mc.Env.now + 10, int(time.time()))
        m = self.gov.issue_manifest([(x.wid, x.op, x.key) for x in self.wits], [(p.cid, p.operator, l5.ACTIVE, p.key) for p in self.pubs.values()], self.quorum)
        seals = {}
        for x in self.wits:
            for cid, seal in x.take_manifest(*m).items():
                seals.setdefault(cid, []).append(seal)
        mc.Env.now += 10
        self.manifests.append(m)
        self.policy = self.gov.issue_policy()
        self.w5.manifest(m[0])
        self.w5.policy(self.policy[0])
        for p in self.pubs.values():
            p.learn(m, self.policy)
        for x in self.wits:
            for p in self.pubs.values():
                try:
                    x.begin(p.cid, seals.get(p.cid, []), p.snapshots)
                except mc.Reject:
                    pass
        for p in self.pubs.values():
            p.countersigned(p.snapshots[-1], self.wits)
        dev, site = self.world.dev, self.world.site
        dev.l5.accept_manifest(*m)
        dev.l5.learn_policy(*self.policy)
        l5.apply_manifest(site, l5.parse_manifest(m[0]))
        l5.apply_policy(site, l5.parse_policy(self.policy[0]))

    def cert_id(self, model_id):
        return self.w5.cert_id(model_id)

    def model_pin(self, profile, centres=None):
        """The model's device pins the site, from what the model's centres hold now."""
        dev, answers = self.world.dev, {}
        for i, p in self.pubs.items():
            if centres is None or i in centres:
                dev.l5.accept_snapshot(p.latest(), need_witnesses=profile == mc.FED)
                answers[p.cid] = p.site(self.world.site_id)
        return dev.l5.pin(self.world.site_id, answers, profile)

    def get(self, party, path):
        if not path.startswith(self.BASE):
            return None
        rest = path[len(self.BASE):]
        if party == "site":
            # 7.1: the site's own URL answers with its `SignedRecord`.
            out = self.w5.signed_record(*self.record, [self.world.site.online[1]]) if rest == "" else None
        else:
            out = self.centre(self.pubs[party], rest)
        if out is not None:
            self.served.append((party, path, len(out)))
        return out

    def centre(self, p, rest):
        if rest.startswith("/manifest/"):
            number = rest[len("/manifest/"):]
            if not number.isdigit() or number != str(int(number)) or not 1 <= int(number) <= len(self.manifests):
                return None
            return self.w5.manifest_message(*self.manifests[int(number) - 1])
        if rest == "/policy":
            return self.w5.policy_message(*p.policy)
        if rest == "/snapshot":
            self.w5.published(p)
            return self.w5.snapshot_message(p.snapshots[-1], under=p.manifest[0])
        if rest.startswith("/site/"):
            try:
                site_id = bytes.fromhex(rest[len("/site/"):])
            except ValueError:
                return None
            if len(site_id) != 16 or rest != "/site/" + site_id.hex():
                return None
            self.w5.published(p)
            seq = l5.parse_snapshot(p.snapshots[-1]["bytes"])["seq"]
            answer = p.site(site_id)
            certs = list(p.sites[site_id]["certs"].values()) if self.certs_with_answer and answer[0] is not None else []
            return self.w5.site_answer(p.cid, seq, answer, certs)
        if rest.startswith("/cert/"):
            for model_id, wire_id in self.w5.certs.items():
                if rest == "/cert/" + wire_id.hex():
                    try:
                        return self.w5.cert_bytes(p.cert(model_id))
                    except mc.Reject:
                        return None
        return None


class Tls:
    """An authority and a certificate for the loopback address, made by the `openssl` command,
    and a server context that allows one group: secp256r1, a classical group alone, which is
    key exchange 0 (the HTTP profile, 4.1). So the server knows the exchange of each of its
    connections from its own configuration."""
    KEX = 0

    def __init__(self):
        d = tempfile.mkdtemp(prefix="minicrypt-tls-")
        path = lambda name: os.path.join(d, name)
        self.ca = path("ca.pem")
        pathlib.Path(path("ca.cnf")).write_text(
            "[req]\ndistinguished_name = dn\nx509_extensions = ca\nprompt = no\n[dn]\nCN = minicrypt shim authority\n"
            "[ca]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign\nsubjectKeyIdentifier = hash\n")
        pathlib.Path(path("leaf.cnf")).write_text(
            "[req]\ndistinguished_name = dn\nprompt = no\n[dn]\nCN = localhost\n"
            "[leaf]\nbasicConstraints = critical,CA:FALSE\nkeyUsage = critical,digitalSignature\nextendedKeyUsage = serverAuth\n"
            "subjectAltName = DNS:localhost,IP:127.0.0.1\n")
        ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
        for args in (["req", "-x509", *ec, "-config", path("ca.cnf"), "-keyout", path("ca.key"), "-out", self.ca, "-days", "2"],
                     ["req", *ec, "-config", path("leaf.cnf"), "-keyout", path("leaf.key"), "-out", path("leaf.csr")],
                     ["x509", "-req", "-in", path("leaf.csr"), "-CA", self.ca, "-CAkey", path("ca.key"), "-CAcreateserial",
                      "-extfile", path("leaf.cnf"), "-extensions", "leaf", "-out", path("leaf.pem"), "-days", "2"]):
            r = subprocess.run([os.environ.get("OPENSSL", "openssl"), *args], capture_output=True)
            if r.returncode != 0:
                raise SystemExit(f"openssl {' '.join(args)}\n{r.stderr.decode()}")
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(path("leaf.pem"), path("leaf.key"))
        self.context.set_ecdh_curve("prime256v1")


def serve(world, party, tls=None):
    """One URL for one party, as section 3 of the HTTP profile has it. `tls`: a `Tls`, for a
    server that is reached over TLS."""

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def answer(self, status, body=b"", media_type=MEDIA_TYPE, **headers):
            self.send_response(status)
            self.send_header("Content-Type", media_type)
            self.send_header("Cache-Control", "no-store")
            for name, value in headers.items():
                self.send_header(name.replace("_", "-"), value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            # The HTTP profile, 7.1: "status 200 with the structure as the body, or status 404
            # with an empty body".
            out = world.get(party, self.path)
            if out is None:
                return self.answer(404)
            self.answer(200, out)

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            if self.path == "/elsewhere":
                # Where a redirect points. A client of the profile never comes here (3.1). One
                # that did would get the true answer, and the run would say so.
                world.tally("requests that followed a redirect")
                return self.answer(200, world.handle(party, body) or b"")
            if self.path != "/.well-known/minicrypt":
                return self.answer(404)
            if self.headers.get("Content-Type") != MEDIA_TYPE or self.headers.get("Content-Encoding"):
                return self.answer(415)
            # 3.1: no cookie, no credential. A client that sent one is not this profile's.
            if self.headers.get("Cookie") or self.headers.get("Authorization"):
                world.mismatch.append("the client sent a cookie or a credential")
            if body[5:6] == b"\x0c":
                # 6.2: a `ComponentRequest` is answered by what the connection was.
                return self.answer(200, world.component(party, body, tls.KEX if tls else None))
            out = world.handle(party, body)
            if out is None:
                return self.answer(503)                   # lost: a status the client treats as silence
            if world.odd:
                # The request was handled, and the true answer goes out in a way the profile
                # calls silence (3.1, 3.2). A client that took it would not send again.
                how = world.odd.pop(0)
                world.tally(f"answers the profile calls silence ({how})")
                if how == "a content coding":
                    return self.answer(200, gzip.compress(out), Content_Encoding="gzip")
                if how == "another media type":
                    return self.answer(200, out, media_type="application/octet-stream")
                if how == "status 201":
                    return self.answer(201, out)
                if how == "a redirect":
                    return self.answer(307, Location=f"http://127.0.0.1:{self.server.server_address[1]}/elsewhere")
                if how == "an empty body":
                    return self.answer(200)
                raise AssertionError(how)
            self.answer(200, out)

        def log_message(self, *args):
            pass

    class Server(http.server.ThreadingHTTPServer):
        def handle_error(self, request, client_address):
            # A client that closes a connection whose answer it will not use is no fault here.
            # Nor is one that ends a TLS handshake because it does not trust the certificate.
            if not isinstance(sys.exc_info()[1], (ConnectionResetError, BrokenPipeError, ssl.SSLError)):
                super().handle_error(request, client_address)

    server = Server(("127.0.0.1", 0), Handler)
    if tls:
        # The handshake is made on the connection's own thread, at its first read.
        server.socket = tls.context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"{'https' if tls else 'http'}://127.0.0.1:{server.server_address[1]}"


class Client:
    """The `mc` binary, with a state file of its own."""

    def __init__(self, binary):
        self.binary, self.dir = binary, tempfile.mkdtemp(prefix="minicrypt-mc-")
        self.state = os.path.join(self.dir, "mc.state")
        self.runs = 0

    def run(self, *args, expect=0, answer=""):
        """`answer` is what the owner types when `mc` asks. With none, `mc` reads the end of
        its input, which is no."""
        self.runs += 1
        r = subprocess.run([self.binary, "--state", self.state, "--tries", "8", "--timeout", "20", *args], capture_output=True, text=True, input=answer)
        if r.returncode != expect:
            raise SystemExit(f"mc {' '.join(args)}: exit {r.returncode}, expected {expect}\n{r.stdout}{r.stderr}")
        return r.stdout, r.stderr

    def status(self):
        """`mc status` as a list of dicts, one for each line."""
        out = []
        for line in self.run("status")[0].splitlines():
            w = line.split()
            out.append(dict(kind=w[0], id=w[1], **dict(zip(w[2::2], w[3::2]))))
        return out


def pair_args(world, site_url, signer, record_version=None):
    """`mc pair` with what layer 5 says of the site: its keys, its policy and its record's version."""
    pol = world.site.published_policy()
    return ["pair", site_url, "--identity", world.site.identity_hash.hex(), "--key", f"{signer.cert_id.hex()}:3:{signer.pk.hex()}",
            "--min-centres", str(pol["min_centres"]), "--tolerance-f", str(pol["tol"][1]), "--tolerance-t", str(pol["tol"][2]),
            "--min-assurance", str(pol["min_assurance"]), "--max-age-days", str(pol["max_age"]),
            "--record-version", str(world.record_version if record_version is None else record_version)]


def layer5(world, mcli, breaches=()):
    """The client is told what layer 5 holds: who runs each centre, and the policy table. The
    table is the model's own: version 1, key exchange 1 trusted."""
    mcli.run("operators", *[f"{c}:{o}" for c, o in sorted(world.operators.items())])
    mcli.run("policy-table", str(world.dev.policy_version), str(world.dev.trusted_bits), *[f"{c}:{start}:{'open' if end == mc.OPEN else end}" for c, start, end in breaches])
    by = {}
    for c, start, end in breaches:
        by.setdefault(c, []).append((start, end))
    world.set_breaches(by)
    held = next(s for s in mcli.status() if s["kind"] == "layer5")
    assert (int(held["policy_version"]), int(held["trusted_kex"]), int(held["breaches"])) == (world.dev.policy_version, world.dev.trusted_bits, len(breaches)), held
    assert held["operators"] == ",".join(f"{c}:{o}" for c, o in sorted(world.operators.items())), held


def begin(binary, signer, n, **settings):
    """The model's world behind its URLs, and a client enrolled at every centre."""
    world = World(n, signer, **settings)
    servers = {i: serve(world, i) for i in world.centres}
    site_server, site_url = serve(world, "site")
    world.open_site(site_url[len("http://"):])
    mcli = Client(binary)
    for i in world.centres:
        out, _ = mcli.run("enrol", world.code(i), "--centre-url", servers[i][1], "--checked")
        assert out.startswith(f"enrolled centre {i} account "), out

    def end():
        assert not world.mismatch, world.mismatch
        assert not mc.Env.violations and not mc.Env.combine_violations
        for server, _ in list(servers.values()) + [(site_server, None)]:
            server.shutdown()
    return world, mcli, site_url, end


def refused_pair(world, mcli, args, word):
    """A pairing the device refuses before anything reaches the site. Nothing is left of it."""
    before = sum(v for k, v in world.count.items() if k.startswith("FirstContact"))
    _, err = mcli.run(*args, expect=1)
    assert word in err, err
    assert sum(v for k, v in world.count.items() if k.startswith("FirstContact")) == before, "nothing was sent to the site"
    status = mcli.status()
    assert not any(s["kind"] == "site" for s in status) and status[-1] == dict(kind="flow", id="none"), status


def paired(world, mcli, args, profile, centres):
    """A pairing that completes, under this profile, from the tickets of these centres."""
    out, _ = mcli.run(*args)
    w = out.split()
    assert w[:2] == ["paired", "site"] and w[5:7] == ["profile", profile], out
    ar = world.site.pairings[bytes.fromhex(w[4])]["ars"][0]
    rows = [ar[67 + mc.AR_ROW * k:67 + mc.AR_ROW * (k + 1)] for k in range((len(ar) - 67) // mc.AR_ROW)]
    assert [r[:2] for r in rows] == [mc.u16(c) for c in centres], "the legs of the model site's record"
    return bytes.fromhex(w[4])


def layer5_decides(binary, signer):
    """What layer 5 supplies decides the pairing, through `mc`, against the model."""
    checks = 0

    # 7.1: two centres of one operator make one contribution. The default profile is T, with
    # one ticket.
    world, mcli, site_url, end = begin(binary, signer, 2, operators={1: 7, 2: 7}, min_centres=1, f=0)
    layer5(world, mcli)
    paired(world, mcli, pair_args(world, site_url, signer), "T", [1])
    end()
    # And a site that wants two contributions is not paired with: 7.5, check 2.
    world, mcli, site_url, end = begin(binary, signer, 2, operators={1: 7, 2: 7}, min_centres=2, f=0)
    layer5(world, mcli)
    refused_pair(world, mcli, pair_args(world, site_url, signer), "TicketCount")
    # The same two centres, once the manifest held names two operators.
    world.set_operators({1: 7, 2: 8})
    layer5(world, mcli)
    paired(world, mcli, pair_args(world, site_url, signer), "F", [1, 2])
    end()
    checks += 3

    # 9.5, 7.5: a centre under an open breach is left out. 7.7: "Too few centres reachable:
    # First contact fails. No downgrade." Two operators make the default F, and one is left.
    world, mcli, site_url, end = begin(binary, signer, 2, min_centres=1, f=0)
    layer5(world, mcli, breaches=[(2, 0, mc.OPEN)])
    refused_pair(world, mcli, pair_args(world, site_url, signer), "TicketCount")
    # The owner names T, and the centre is left out all the same.
    paired(world, mcli, pair_args(world, site_url, signer) + ["--profile", "t"], "T", [1])
    mcli.run("remove-site", site_url)
    # Both under a breach: nothing to leave out, and the device builds on neither (check 4).
    layer5(world, mcli, breaches=[(1, 0, mc.OPEN), (2, 0, mc.OPEN)])
    refused_pair(world, mcli, pair_args(world, site_url, signer), "BreachedLeg")
    # A breach that ended long ago, of a key renewed since, touches nothing.
    layer5(world, mcli, breaches=[(1, 0, 1), (2, 0, 1)])
    paired(world, mcli, pair_args(world, site_url, signer), "F", [1, 2])
    end()
    checks += 4

    # 7.3, check 5: a ticket that names a later version of the site's record than the device holds.
    world, mcli, site_url, end = begin(binary, signer, 1, record_version=5)
    layer5(world, mcli)
    refused_pair(world, mcli, pair_args(world, site_url, signer, record_version=4), "RecordVersion")
    paired(world, mcli, pair_args(world, site_url, signer), "T", [1])
    end()
    checks += 2

    # 6.8: a centre that does not serve tickets answers status 6, and is not asked again.
    # With two operators the default is F, and one ticket is too few: no downgrade.
    world, mcli, site_url, end = begin(binary, signer, 2, min_centres=1, f=0)
    layer5(world, mcli)
    c2 = world.centres[2]
    serve_all = c2._execute
    c2._execute = lambda a, acct, m, rtype, pl: c2._not_served() if rtype == 3 else serve_all(a, acct, m, rtype, pl)
    tickets = lambda status: world.count.get(f"ExchangeRequest, req_type 3, status {status}", 0)
    refused_pair(world, mcli, pair_args(world, site_url, signer), "TicketCount")
    assert (tickets(0), tickets(6)) == (1, 1), world.count
    # The owner names T. The pairing is made with the other centre's ticket.
    paired(world, mcli, pair_args(world, site_url, signer) + ["--profile", "t"], "T", [1])
    assert (tickets(0), tickets(6)) == (2, 1), "the centre that serves no tickets was not asked again"
    mcli.run("remove-site", site_url)
    paired(world, mcli, pair_args(world, site_url, signer) + ["--profile", "t"], "T", [1])
    assert (tickets(0), tickets(6)) == (3, 1), "nor the time after"
    out, _ = mcli.run("sign-in", site_url)
    assert "generation 1 " in out, out
    end()
    checks += 4
    return checks


def http_silence(binary, signer):
    """"Minicrypt over HTTP", Draft 0.2, 3.1 and 3.2: what is not status 200 with the media type
    and a body is silence. Each answer here carries the true response, or points to it, so a
    client that took it would not send its request again."""
    world = World(1, signer)
    centre, centre_url = serve(world, 1)
    site_server, site_url = serve(world, "site")
    world.open_site(site_url[len("http://"):])
    mcli = Client(binary)
    again = lambda: world.count.get("requests answered again with the same bytes", 0)
    odd = ["a content coding", "another media type", "status 201", "a redirect", "an empty body"]
    # The activation is answered in each of these ways, and then as the profile has it.
    world.odd = list(odd)
    out, _ = mcli.run("enrol", world.code(1), "--centre-url", centre_url, "--checked")
    assert out.startswith("enrolled centre 1 "), out
    assert world.odd == [] and again() == len(odd), world.count
    # The same for the ticket request and for the first contact.
    layer5(world, mcli)
    world.odd = list(odd)
    out, _ = mcli.run(*pair_args(world, site_url, signer))
    assert out.startswith("paired site "), out
    assert world.odd == [] and again() == 2 * len(odd), world.count
    assert "requests that followed a redirect" not in world.count, world.count
    assert not world.mismatch, world.mismatch
    for server in (centre, site_server):
        server.shutdown()
    return 2 * len(odd)


def scenario(binary, signer, n, hybrid, lose):
    """One client from nothing to a pairing and three sign-ins, against the model."""
    world = World(n, signer)
    servers = {i: serve(world, i) for i in world.centres}
    site_server, site_url = serve(world, "site")
    world.open_site(site_url[len("http://"):])
    mcli = Client(binary)
    # The first message of each of these types is lost, or the first answer to one.
    arm = lambda *kinds: world.lose.update({(lose, k): 1 for k in kinds}) if lose else None

    # --- enrolment at each centre
    for i in world.centres:
        arm(0x03, 0x10)
        out, _ = mcli.run("enrol", world.code(i), "--centre-url", servers[i][1], "--checked")
        acct = bytes.fromhex(out.split()[4])
        c = world.centres[i]
        assert out.startswith(f"enrolled centre {i} account ") and " level 2" in out, out
        assert "revocation_secret " in out
        assert c.accounts[acct]["n"] == 1, "6.4: one exchange has completed at the model's centre"
        assert world.dev.assoc[c.cid]["acct"] == acct

    # --- pairing. The client is told who runs each centre: without that, 9.5 takes two
    # centres for one operator's, and they make one contribution.
    layer5(world, mcli)
    args = pair_args(world, site_url, signer)
    arm(0x10, 0x21, 0x30, 0x32)
    out, _ = mcli.run(*args, *([] if hybrid else ["--symmetric"]))
    w = out.split()
    pid = bytes.fromhex(w[4])
    p = world.site.pairings[pid]
    assert w[:2] == ["paired", "site"] and bytes.fromhex(w[2]) == world.site_id, out
    assert w[5:9] == ["profile", "F" if n > 1 else "T", "mode", "hybrid" if hybrid else "symmetric-only"], out
    assert p["gen"] == 1, "step 7 of 7.5: the model's site has advanced once"
    assert p["mode"] == (1 if hybrid else 2) and len(p["ars"][0]) == 67 + mc.AR_ROW * n

    # --- sign-in, data both ways
    arm(0x30)                                             # the loss of a record is the next case
    out, _ = mcli.run("sign-in", site_url, "--send", "hello", "--send", "")
    assert f"generation 1 " in out and "received hello" in out and "channel_binding " in out, out

    # --- sign-in and advance
    if lose:
        # The advance, or its reply, is lost. The client abandons the session and says so.
        world.lose[(lose, 0x32)] = 1
        _, err = mcli.run("sign-in", world.site_name, "--advance", expect=1)
        assert "the session is abandoned" in err, err
        # If the reply was lost, the site advanced and the client did not. The next sign-in
        # finds the site under the next key (8.5) and adopts it.
        assert p["gen"] == (2 if lose == "response" else 1)
        out, _ = mcli.run("sign-in", world.site_id.hex(), *([] if lose == "response" else ["--advance"]))
        assert ("generation 2 " in out) if lose == "response" else ("advanced generation 2" in out), out
    else:
        out, _ = mcli.run("sign-in", world.site_name, "--advance")
        assert "generation 1 " in out and "advanced generation 2" in out, out
    assert p["gen"] == 2

    # --- what both ends hold at the end
    status = mcli.status()
    site = next(s for s in status if s["kind"] == "site")
    assert (bytes.fromhex(site["pairing"]), int(site["generation"]), site["active"], site["name"]) == (pid, 2, "true", world.site_name), site
    assert int(site["level"]) == 2 and site["below_floor"] == "false"
    for s in status:
        if s["kind"] == "centre":
            c = world.centres[int(s["id"])]
            acct = bytes.fromhex(s["account"])
            assert int(s["exchanges"]) == c.accounts[acct]["n"] == world.dev.assoc[c.cid]["n"], s
            assert (int(s["components"]), int(s["checked"])) == (1, 1)
    # The model's device, which shadowed the client through layer 2, holds the model site's first key.
    assert world.dev.pairings[pid]["PK"] == world.pairings[pid]["m_keys"][0]
    assert mc.sid_of(p["PK"]) == mc.sid_of(world.pairings[pid]["m_keys"][2])
    # One more sign-in: the key the client holds is the key this file derived for generation 2.
    out, _ = mcli.run("sign-in", site_url)
    assert "generation 2 " in out
    assert next(s for s in status if s["kind"] == "flow")["id"] == "none"
    assert not world.mismatch, world.mismatch
    assert not any(v for v in world.lose.values()), f"a loss that was armed did not happen: {world.lose}"
    assert not mc.Env.violations and not mc.Env.combine_violations
    # The state file is private and was replaced, not left beside a temporary one.
    assert os.listdir(mcli.dir) == ["mc.state"] and os.stat(mcli.state).st_mode & 0o777 == 0o600
    for server, _ in list(servers.values()) + [(site_server, None)]:
        server.shutdown()
    return world, mcli


def refusals(binary, signer):
    """What the client does when the other end is wrong or absent."""
    world = World(1, signer)
    centre, centre_url = serve(world, 1)
    site_server, site_url = serve(world, "site")
    world.open_site(site_url[len("http://"):])
    mcli = Client(binary)
    checks = 0

    # A code whose check fails, and a code this client cannot place.
    code = world.code(1)
    _, err = mcli.run("enrol", code[:-30] + ("A" if code[-30] != "A" else "B") + code[-29:], "--centre-url", centre_url, expect=2)
    assert "damaged" in err, err
    _, err = mcli.run("enrol", "00", "--centre-url", centre_url, expect=2)
    assert "damaged" in err, err
    # The HTTP profile, 7.3: a code is the payload "and nothing around it", and it does not say
    # where its centre is.
    _, err = mcli.run("enrol", f"minicrypt:enrol?v=1&u={urllib.parse.quote(centre_url, safe='')}&q={code}&o=2.1.255", expect=2)
    assert "not a link that names a centre" in err, err
    _, err = mcli.run("enrol", code, expect=2)
    assert "--centre-url is needed" in err, err
    assert not os.path.exists(mcli.state), "a refusal before anything was sent stores nothing"
    checks += 5

    # A centre that never answers: the client gives up, the flow stays, and `resume` ends it.
    world.lose[("request", 0x03)] = 100
    r = subprocess.run([binary, "--state", mcli.state, "--tries", "1", "enrol", code, "--centre-url", centre_url, "--checked"], capture_output=True, text=True)
    assert r.returncode == 1 and "The flow is stored" in r.stderr, r.stderr
    assert mcli.status()[-1] == dict(kind="flow", id="in"), mcli.status()
    _, err = mcli.run("pair", site_url, "--identity", "00" * 32, expect=1)
    assert "a flow is in progress" in err
    world.lose.clear()
    out, _ = mcli.run("resume")
    assert out.startswith("enrolled centre 1 "), out
    checks += 4

    # 7.5, check 6: a device that holds no manifest asks no centre for a ticket, and nothing is
    # sent. Then it is told who runs the centre.
    r = subprocess.run([binary, "--state", mcli.state, "--tries", "1", *pair_args(world, site_url, signer)], capture_output=True, text=True)
    assert r.returncode == 1 and "no centre gave a ticket: [(1, 254)]" in r.stderr, r.stderr
    assert mcli.status()[-1] == dict(kind="flow", id="none")
    mcli.run("operators", *[f"{c}:{o}" for c, o in sorted(world.operators.items())])
    checks += 2

    # A site whose response is signed by a key the client was not given: never accepted.
    wrong = bytes(32)
    r = subprocess.run([binary, "--state", mcli.state, "--tries", "1", "pair", site_url, "--identity", world.site.identity_hash.hex(),
                        "--key", f"{signer.cert_id.hex()}:3:{wrong.hex()}", "--record-version", str(world.record_version)], capture_output=True, text=True)
    assert r.returncode == 1 and "The flow is stored" in r.stderr, r.stderr
    assert not any(s["kind"] == "site" for s in mcli.status())
    assert len(world.site.pairings) == 1, "the model's site made a pairing the client does not hold: it stays pending there (7.5)"
    mcli.run("cancel")
    assert mcli.status()[-1] == dict(kind="flow", id="none")
    checks += 4

    # A site the client is not paired with, and a host where nothing listens.
    _, err = mcli.run("sign-in", site_url, expect=1)
    assert "no pairing" in err
    out, _ = mcli.run(*pair_args(world, site_url, signer))
    assert out.startswith("paired site "), out
    site_server.shutdown()
    site_server.server_close()
    r = subprocess.run([binary, "--state", mcli.state, "--tries", "1", "sign-in", site_url], capture_output=True, text=True)
    assert r.returncode == 1 and "no usable answer" in r.stderr, r.stderr
    assert mcli.status()[-1] == dict(kind="flow", id="none"), "a sign-in leaves no flow behind"
    # 7.2: the same site under another identity key is refused until the owner removes it.
    _, err = mcli.run("pair", site_url, "--identity", "11" * 32, expect=1)
    assert "Pin" in err, err
    mcli.run("remove-site", site_url)
    assert not any(s["kind"] == "site" for s in mcli.status())
    checks += 6
    centre.shutdown()
    assert not world.mismatch, world.mismatch
    return checks


def a_link(binary, signer):
    """The HTTP profile, 7.3: a link that names a centre. `mc` opens it by asking that centre
    for a network component over TLS (6.2)."""
    world = World(1, signer)
    tls = Tls()
    centre, centre_url = serve(world, 1, tls=tls)
    plain, plain_url = serve(world, 1)                  # the same centre on a plain connection
    link = lambda origin, c=1: f"minicrypt:centre?v=1&u={urllib.parse.quote(origin, safe='')}&c={c}"
    asked = lambda: sum(v for k, v in world.count.items() if k.startswith("ComponentRequest"))
    mcli, checks = Client(binary), 0

    # A link to a plain origin is no link (7.3). Section 4: "a client MUST NOT send one" there.
    _, err = mcli.run("enrol", link(plain_url), expect=2)
    assert "not a link that names a centre" in err and asked() == 0, (err, world.count)
    # Links this client does not read: another version, a centre given twice, a leading zero,
    # and an option beside a link.
    for bad in (link(centre_url).replace("v=1", "v=2"), link(centre_url) + "&c=1", link(centre_url, "01")):
        mcli.run("--ca", tls.ca, "enrol", bad, expect=2)
    mcli.run("--ca", tls.ca, "enrol", link(centre_url), "--checked", expect=2)
    assert asked() == 0 and not os.path.exists(mcli.state), world.count
    checks += 6

    # The HTTP profile, 7.3, the first guard: "A device refuses a link whose `c` is not an
    # active centre of the manifest it holds." With no manifest held, with one that has the
    # centre as suspended, and with one that does not name it. A yes changes nothing.
    centres = lambda client: [s for s in client.status() if s["kind"] == "centre"]
    _, err = mcli.run("--ca", tls.ca, "enrol", link(centre_url), expect=2, answer="y\n")
    assert "no active centre of the manifest held" in err and "Enrol at" not in err and not os.path.exists(mcli.state), err
    for held in ("1:7:2", "2:7"):
        mcli.run("operators", held)
        _, err = mcli.run("--ca", tls.ca, "enrol", link(centre_url), expect=2, answer="y\n")
        assert "no active centre of the manifest held" in err and "Enrol at" not in err, err
    assert next(s for s in mcli.status() if s["kind"] == "layer5")["operators"] == "2:7"
    mcli.run("operators", "1:7", "2:7:2")
    assert next(s for s in mcli.status() if s["kind"] == "layer5")["operators"] == "1:7,2:7:2"
    assert asked() == 0 and not centres(mcli), world.count
    checks += 3

    # The third guard: "before it enrols, the device shows its owner the origin and the
    # centre's number, and goes on only if the owner agrees." The client prints both and asks.
    # Any answer but yes ends it there, and so does no answer: nothing is asked of the centre.
    for answer in ("n\n", "\n", "", "yes please\n"):
        _, err = mcli.run("--ca", tls.ca, "enrol", link(centre_url), expect=1, answer=answer)
        assert f"Enrol at centre 1 at {centre_url}?" in err and "the owner did not agree" in err, err
    assert asked() == 0 and not centres(mcli) and mcli.status()[-1] == dict(kind="flow", id="none"), world.count
    checks += 4

    # A server whose certificate the client does not trust: no handshake ends, and nothing is
    # asked on the connection.
    r = subprocess.run([binary, "--state", mcli.state, "--tries", "1", "--timeout", "20", "enrol", link(centre_url)], capture_output=True, text=True, input="y\n")
    assert r.returncode == 1 and "gave no network component" in r.stderr, r.stderr
    assert asked() == 0 and not centres(mcli), world.count
    checks += 2

    # A centre that recorded another key exchange than the connection had. The client reports
    # what its own TLS library saw (4.1), the model's centre finds the two differ (6.4), and
    # the activation is never accepted.
    other = Client(binary)
    other.run("operators", "1:7")
    world.say_kex = 1
    r = subprocess.run([binary, "--state", other.state, "--tries", "1", "--timeout", "20", "--ca", tls.ca, "enrol", link(centre_url)], capture_output=True, text=True, input="y\n")
    assert r.returncode == 1 and "The flow is stored" in r.stderr, r.stderr
    assert asked() == 1 and not world.centres[1].accounts, world.count
    world.say_kex = None
    checks += 2

    # With the authority trusted: one component is asked for over TLS, and the client enrols
    # with it. The activation and the ping go over TLS too.
    out, err = mcli.run("--ca", tls.ca, "enrol", link(centre_url), answer="Y\n")
    assert out.startswith("enrolled centre 1 account ") and " level 1" in out and "revocation_secret " in out, out
    assert f"The link names centre 1. This device would reach it at {centre_url}" in err and "keeps" not in err, err
    acct = bytes.fromhex(out.split()[4])
    assert world.count.get(f"ComponentRequest over TLS, key exchange {Tls.KEX}") == 2 and asked() == 2, world.count
    c = world.centres[1]
    assert c.accounts[acct]["n"] == 1, "6.4: one exchange has completed at the model's centre"
    (line,) = [s for s in mcli.status() if s["kind"] == "centre"]
    assert (line["url"], line["level"], line["components"], line["checked"]) == (centre_url + "/.well-known/minicrypt", "1", "1", "0"), line
    checks += 4

    # A second link to the same centre: the client holds an account there, and asks for nothing.
    _, err = mcli.run("--ca", tls.ca, "enrol", link(centre_url), expect=1, answer="y\n")
    assert "an association with that centre exists" in err and "Enrol at" not in err and asked() == 2, (err, world.count)
    # The same centre on a plain connection answers `Refused` to a `ComponentRequest` (section
    # 4). That is this file's server, shown here so that the count above means what it says.
    assert world.component(1, wire.encode_ComponentRequest({"centre_id": 1}), None) == wire.encode_Refused({})
    checks += 2

    # The second guard: "A link never changes where the device reaches a centre it already has
    # an account at: the device keeps the origin it has." The account is put in doubt, so that
    # a new enrolment may replace it (6.6). The link names the centre at a host that does not
    # exist. The client says which origin it keeps, asks for the component there, and enrols.
    mcli.run("inspect-doubt", "1")
    elsewhere, had = "https://elsewhere.invalid:8443", asked()
    _, err = mcli.run("--ca", tls.ca, "enrol", link(elsewhere), expect=1, answer="no\n")
    assert f"would reach it at {centre_url}" in err and "which it keeps. The link names another" in err and elsewhere not in err, err
    assert asked() == had and [bytes.fromhex(s["account"]) for s in centres(mcli)] == [acct]
    out, err = mcli.run("--ca", tls.ca, "enrol", link(elsewhere), answer="yes\n")
    assert out.startswith("enrolled centre 1 account ") and "sent the revoke request" in out and f"Enrol at centre 1 at {centre_url}?" in err, (out, err)
    assert asked() == had + 1 and world.count.get(f"ComponentRequest over TLS, key exchange {Tls.KEX}") == 3, world.count
    (line,) = centres(mcli)
    assert line["url"] == centre_url + "/.well-known/minicrypt" and bytes.fromhex(line["account"]) != acct, line
    # The old account is closed at the model's centre, where the device had it.
    assert c.accounts[acct]["status"] == "closed" and c.accounts[bytes.fromhex(line["account"])]["status"] != "closed"
    checks += 4

    # The HTTP profile, 4.1 and 7.3: the setting for development, off by default. With it a
    # link may name `http` at the loopback address, written as an address. The component is
    # asked for over the plain connection, and both ends record key exchange 15.
    dev = Client(binary)
    plain_asked = lambda: world.count.get("ComponentRequest over a plain connection, under the development setting, key exchange 15", 0)
    before = asked()
    # A name is not an address, and the setting takes no plain origin elsewhere.
    for origin in (plain_url.replace("127.0.0.1", "localhost"), plain_url.replace("127.0.0.1", "192.0.2.1")):
        _, err = dev.run("--development", "enrol", link(origin), expect=2)
        assert "not a link that names a centre" in err, err
    # The client has the setting and the centre has not: the centre answers `Refused`.
    # The guards are the same with the setting on: no manifest held, no link opened.
    _, err = dev.run("--development", "enrol", link(plain_url), expect=2, answer="y\n")
    assert "no active centre of the manifest held" in err and asked() == before, err
    dev.run("operators", "1:7")
    r = subprocess.run([binary, "--state", dev.state, "--tries", "1", "--timeout", "20", "--development", "enrol", link(plain_url)], capture_output=True, text=True, input="y\n")
    assert r.returncode == 1 and "gave no network component" in r.stderr, r.stderr
    assert world.count.get("ComponentRequest refused") == 2 and asked() == before + 1 and not centres(dev), world.count
    # Both have it.
    world.development = True
    out, err = dev.run("--development", "enrol", link(plain_url), answer="y\n")
    assert out.startswith("enrolled centre 1 account ") and " level 1" in out, out
    assert f"Enrol at centre 1 at {plain_url}?" in err, err
    assert plain_asked() == 1, world.count
    (seed, obs), = [v for (i, e), v in world.components.items() if v[1] == bytes([3, 0, 15])]
    (line,) = [s for s in dev.status() if s["kind"] == "centre"]
    assert (line["url"], line["level"], line["components"]) == (plain_url + "/.well-known/minicrypt", "1", "1"), line
    # The centre has the setting and the client has not: the link is not read, and nothing is asked.
    other = Client(binary)
    _, err = other.run("enrol", link(plain_url), expect=2)
    assert "not a link that names a centre" in err and plain_asked() == 1, (err, world.count)
    # With the setting on, a link to a centre over TLS is opened as it is without.
    other.run("operators", "1:7")
    out, _ = other.run("--development", "--ca", tls.ca, "enrol", link(centre_url), answer="y\n")
    assert out.startswith("enrolled centre 1 account ") and world.count.get(f"ComponentRequest over TLS, key exchange {Tls.KEX}") == 4, (out, world.count)
    world.development = False
    checks += 9
    assert not world.mismatch, world.mismatch
    assert not mc.Env.violations and not mc.Env.combine_violations
    for server in (centre, plain):
        server.shutdown()
    return checks


def a_replaced_account(binary, signer):
    """6.6: "Where a new enrolment does replace the account, the device then closes the old
    one with a revoke request (section 6.5), which needs no channel." `mc` sends it when the
    enrolment ends, and `mc resume` sends it again."""
    world = World(1, signer)
    centre, centre_url = serve(world, 1)
    mcli, c, checks = Client(binary), world.centres[1], 0
    enrol = lambda *more, expect=0: mcli.run(*more, "enrol", world.code(1), "--centre-url", centre_url, "--checked", expect=expect)
    revokes = lambda: [s for s in mcli.status() if s["kind"] == "revoke"]
    account = lambda: [bytes.fromhex(s["account"]) for s in mcli.status() if s["kind"] == "centre"]

    out, _ = enrol()
    old = bytes.fromhex(out.split()[4])
    # While the account is whole, a second enrolment at its centre is refused.
    _, err = enrol(expect=1)
    assert "an association with that centre exists" in err, err
    # The doubt of 6.6, as an add answered not as listed leaves it. A command for tests.
    mcli.run("inspect-doubt", "1")
    (line,) = [s for s in mcli.status() if s["kind"] == "centre"]
    assert line["account_in_doubt"] == "true" and not revokes(), line
    checks += 3

    # The new enrolment replaces the account. The revoke request gets no answer: the client
    # says so, keeps the request, and has sent it twice.
    world.lose[("request", 0x0A)] = 100
    r = subprocess.run([binary, "--state", mcli.state, "--tries", "2", "--timeout", "20", "enrol", world.code(1), "--centre-url", centre_url, "--checked"], capture_output=True, text=True)
    assert r.returncode == 1 and r.stdout.startswith("enrolled centre 1 account ") and "got no answer" in r.stderr, (r.stdout, r.stderr)
    new = bytes.fromhex(r.stdout.split()[4])
    assert new != old and account() == [new] and world.lose[("request", 0x0A)] == 98, world.lose
    assert c.accounts[old]["status"] != "closed", "the old account is open at the model's centre until the request arrives"
    (line,) = revokes()
    assert (line["id"], line["to_send"]) == (old.hex(), centre_url + "/.well-known/minicrypt"), line
    assert r.stdout.count("revocation_secret ") == 1 and old.hex() not in r.stdout
    checks += 5

    # `mc resume` sends it again. The model's centre closes the old account, and no other.
    world.lose.clear()
    out, _ = mcli.run("resume")
    assert "sent the revoke request" in out, out
    assert c.accounts[old]["status"] == "closed" and c.accounts[new]["status"] != "closed"
    assert world.count.get("RevokeRequest that opens the account's commitment") == 1 and not revokes()
    _, err = mcli.run("resume", expect=1)
    assert "no flow is in progress" in err, err
    # The new account is whole: a second enrolment there is refused again.
    _, err = enrol(expect=1)
    assert "an association with that centre exists" in err, err
    checks += 5

    # With nothing lost, the request goes out when the enrolment ends. Its answer is lost
    # once: the centre has closed the account, and the same request is sent again.
    mcli.run("inspect-doubt", "1")
    world.lose[("response", 0x0A)] = 1
    out, _ = enrol()
    newer = bytes.fromhex(out.split()[4])
    assert "sent the revoke request" in out and account() == [newer] and not revokes(), out
    assert c.accounts[new]["status"] == "closed" and c.accounts[newer]["status"] != "closed"
    # Three requests arrived in all, and each held the secret of the account it named.
    assert world.count.get("RevokeRequest that opens the account's commitment") == 3 and world.count.get("RevokeRequest") == 3, world.count
    checks += 3
    assert not world.mismatch, world.mismatch
    assert not mc.Env.violations and not mc.Env.combine_violations
    assert os.listdir(mcli.dir) == ["mc.state"]
    centre.shutdown()
    return checks


def layer5_read(binary, signer, tls_site):
    """A client that reads layer 5 over HTTP (the HTTP profile, 7.1), against the model's
    governance, two centres, four witnesses and a site: it pins the site from witnessed
    snapshots, pairs with what the pinned record says and nothing from the command line,
    refreshes the pairing, and writes the WireGuard pre-shared key (8.6).

    `tls_site`: the site is at `https`, so the client asks the site itself for its record
    (10.8, rule 5), the centres send no certificate with their answers, and the client pins in
    one command, with no `mc sync` before it. Otherwise the site is at plain `http` and is not
    asked, and the pin uses what `mc sync` stored."""
    world = World(2, signer, layer5=dict(witnesses=4, quorum=3, certs_with_answer=not tls_site))
    servers = {i: serve(world, i) for i in world.centres}
    tls = Tls() if tls_site else None
    site_server, site_url = serve(world, "site", tls=tls)
    world.open_site(site_url.split("://")[1])
    mcli, five, checks = Client(binary), world.l5, 0
    run = lambda *args, **kw: mcli.run(*(["--ca", tls.ca] if tls else []), *args, **kw)
    status = lambda kind: [x for x in (dict(kind=w[0], id=w[1], **dict(zip(w[2::2], w[3::2]))) for w in (line.split() for line in run("status")[0].splitlines())) if x["kind"] == kind]
    site_hex, pinned = world.site_id.hex(), five.manifest_hash().hex()
    sizes = lambda out: [(int(w[1]), w[3]) for w in (line.split() for line in out.splitlines()) if w[:1] == ["fetched"] and w[1] != "total"]
    total = lambda out: next(int(w[2]) for w in (line.split() for line in out.splitlines()) if w[:2] == ["fetched", "total"])
    for i in world.centres:
        out, _ = run("enrol", world.code(i), "--centre-url", servers[i][1], "--checked")
        assert out.startswith(f"enrolled centre {i} account "), out

    # A site that is not pinned is paired with only by what the command line says of it.
    _, err = run("pair", site_url, expect=2)
    assert "is not pinned" in err, err
    # With no manifest held, no centre is in use: the device asks none for a ticket (7.5, check 6).
    _, err = run(*pair_args(world, site_url, signer)[:4], expect=1)
    assert not any(k.startswith("ExchangeRequest, req_type 3") for k in world.count), world.count
    # A reader begins with a manifest the owner names. One no centre serves is not begun with.
    _, err = run("pin", site_url, "--manifest", "00" * 64, expect=1)
    assert "no centre asked serves the manifest with that hash" in err, err
    assert not status("manifest")
    # 10.3: "A reader refuses to begin from a manifest that is numbered 1 and names another,
    # or that is numbered higher and names none." Given to the client as a file, neither is
    # begun with, and no centre is asked for anything.
    first, before = five.manifests[0][0], len(five.served)
    for bad in (first[:13] + bytes([7]) * 64 + first[77:], first[:1] + struct.pack(">I", 2) + first[5:]):
        path = os.path.join(tempfile.mkdtemp(prefix="minicrypt-manifest-"), "manifest")
        pathlib.Path(path).write_bytes(five.w5.manifest_bytes(bad))
        _, err = run("sync", "--manifest-file", path, expect=1)
        assert "ManifestBegin" in err and not status("manifest") and len(five.served) == before, err
    checks += 5

    measured = {}
    if not tls_site:
        # --- mc sync: the manifest by its hash, the table, each centre's snapshot.
        before = len(five.served)
        out, _ = run("sync", "--manifest", pinned, "--sizes")
        got = sizes(out)
        assert [u.split("/.well-known/minicrypt")[1] for _, u in got] == ["/manifest/1", "/policy", "/snapshot", "/snapshot"], got
        # What the client says it fetched is what this file's servers sent.
        assert total(out) == sum(n for n, _ in got) == sum(n for _, _, n in five.served[before:]), (out, five.served)
        measured["sync"] = got
        m = status("manifest")[0]
        assert (m["id"], m["hash"], m["threshold"], m["gov_keys"], m["quorum"], m["witnesses"], m["policy_table"], m["trusted_kex"], m["break"]) == ("1", pinned, "2", "3", "3", "4", "1", "2", "false"), m
        for c in status("manifest-centre"):
            assert (c["operator"], c["state"], c["snapshot"], c["witnessed"]) == (str(world.operators[int(c["id"])]), "in-use", "1", "true"), c
        # A reader begins once: another manifest is refused, and nothing is fetched for it.
        before = len(five.served)
        _, err = run("sync", "--manifest", "11" * 64, expect=1)
        assert "began with another manifest" in err and len(five.served) == before, err
        # --- mc pin, with what sync stored. Each case is a copy of the client as sync left it.
        paths = lambda out: [u.split("/.well-known/minicrypt")[1] for _, u in sizes(out)]

        def copy():
            other = Client(binary)
            shutil.copy(mcli.state, other.state)
            return other
        # (a) The stored snapshots are in date and witnessed under the manifest held: the pin
        # fetches the site's entry at each centre, and no more.
        out, _ = copy().run("pin", site_url, "--sizes")
        assert paths(out) == [f"/site/{site_hex}"] * 2 and " profile F centres 2 site_asked false witnessed true " in out, out
        measured["pin after sync"] = sizes(out)
        # (b) The same with the device's clock 80,000 seconds on: still within 24 hours.
        out, _ = copy().run("--inspect-clock", "80000", "pin", site_url, "--sizes")
        assert paths(out) == [f"/site/{site_hex}"] * 2 and "pinned site " in out, out
        # (c) With the clock 90,000 seconds on, the stored snapshots are more than 24 hours
        # old (10.3). The client fetches them again, they are as old, and nothing is pinned.
        other = copy()
        out, err = other.run("--inspect-clock", "90000", "pin", site_url, "--sizes", expect=1)
        assert paths(out) == ["/policy", "/snapshot", "/snapshot"] and "pinned site" not in out, (out, err)
        assert "24 hours" in err and not [x for x in other.status() if x["kind"] == "pin"], err
        # (d) A manifest taken between the sync and the pin. Governance issues manifest 2, and
        # the client takes it from centre 1, with that centre's snapshot. What it stored of
        # centre 2 was accepted under manifest 1, and is not acted on under manifest 2: the
        # pin fetches the snapshots again, and rests on what the new roster signed.
        five.next_manifest()
        out, _ = run("sync", "--from", servers[1][1], "--sizes")
        assert paths(out) == ["/manifest/2", "/policy", "/snapshot"], out
        assert status("manifest")[0]["id"] == "2" and status("manifest")[0]["policy_table"] == "2"
        assert [(c["id"], c["snapshot"]) for c in status("manifest-centre")] == [("1", "1"), ("2", "none")], status("manifest-centre")
        out, _ = run("pin", site_url, "--sizes")
        assert paths(out) == ["/policy", "/snapshot", "/snapshot"] + [f"/site/{site_hex}"] * 2, out
        measured["pin after a manifest taken since the sync"] = sizes(out)
        checks += 8
    else:
        # --- mc pin from nothing: the manifest, the table, the snapshots, the site's own
        # record over TLS, the entry at each centre, and then the certificate by its id.
        out, _ = run("pin", site_url, "--manifest", pinned, "--sizes")
        paths = [u.split("/.well-known/minicrypt")[1] for _, u in sizes(out)]
        assert paths == ["/manifest/1", "/policy", "/snapshot", "/snapshot", "", f"/site/{site_hex}", f"/site/{site_hex}", f"/cert/{five.cert_id(world.site.signer()[1]).hex()}"], paths
        assert "(after the pin)" in out.splitlines()[[i for i, l in enumerate(out.splitlines()) if l.startswith("fetched")][-1]], out
        measured["pin"] = sizes(out)
        checks += 2
    w = next(line.split() for line in out.splitlines() if line.startswith("pinned site "))
    told = dict(zip(w[1::2], w[2::2]))
    # The model's device pins from what the model's centres hold, and reports the same.
    report = five.model_pin(mc.FED)
    assert (told["site"], told["name"], told["identity"], told["profile"]) == (site_hex, world.site_name, world.site.identity_hash.hex(), "F"), told
    assert (int(told["centres"]), told["witnessed"] == "true") == (report["centres"], report["witnessed"]) == (2, True), (told, report)
    assert told["site_asked"] == ("true" if tls_site else "false") and (told["record"], told["online_keys"]) == ("1", "1"), told
    assert world.dev.site_version[world.site_id] == 1
    pin = status("pin")[0]
    assert (pin["id"], pin["identity"], pin["profile"], pin["online_keys"]) == (site_hex, told["identity"], "F", "1"), pin
    # What the reader holds is what the device now scores by: who runs each centre, and the table.
    held = status("layer5")[0]
    assert held["operators"] == ",".join(f"{c}:{o}" for c, o in sorted(world.operators.items())) and (held["policy_version"], held["trusted_kex"]) == (str(len(five.manifests)), "2"), held
    # A reader's inputs are not set by hand once it has begun.
    _, err = run("operators", "1:7", expect=1)
    assert "reads layer 5 itself" in err, err
    # A second pin of the same site under the same profile changes nothing (10.8).
    _, err = run("pin", site_url, expect=1)
    assert "Pinned" in err or "pinned" in err, err
    # A site no centre holds is not pinned: each centre proves that it has no such entry.
    _, err = run("pin", "http://127.0.0.1:9", "--no-site", expect=1)
    assert len(status("pin")) == 1, err
    checks += 6

    # --- mc pair, with nothing of the site on the command line.
    out, _ = run("pair", site_url)
    w = out.split()
    pid = bytes.fromhex(w[4])
    p = world.site.pairings[pid]
    assert w[:2] == ["paired", "site"] and w[5:9] == ["profile", "F", "mode", "hybrid"], out
    assert p["gen"] == 1 and len(p["ars"]) == 1 and world.count["FirstContact, profile 1, mode 1, 2 ticket(s)"] == 1
    out, _ = run("sign-in", site_url, "--send", "hello")
    assert "generation 1 " in out and "received hello" in out, out
    checks += 2

    # --- mc refresh (8.4): two new tickets, the request as a record of a session, and the
    # model's site commits. Both ends hold the key this file derived by the wire's formula.
    out, _ = run("refresh", site_url)
    assert out.split()[:8] == ["refreshed", "site", site_hex, "generation", "2", "profile", "F", "level"], out
    assert p["gen"] == 2 and len(p["ars"]) == 2 and world.count["Record, refresh, the site committed"] == 1, world.count
    assert world.dev.pairings[pid]["PK"] == p["PK"] and len(world.dev.pairings[pid]["ars"]) == 2
    site = status("site")[0]
    assert (site["generation"], site["records"], site["refresh_pending"], site["active"]) == ("2", "2", "false", "true"), site
    checks += 2

    # --- mc wg-psk (8.6): Derive(PK_i, "MC1 wg psk", 32) of the current generation, in a
    # file only its owner reads, and nowhere else.
    import base64
    path = os.path.join(mcli.dir, "wg.psk")
    out, err = run("wg-psk", site_url, "--out", path)
    key = base64.b64encode(wire.wg_psk(world.pairings[pid]["keys"][2])).decode()
    assert pathlib.Path(path).read_text() == key + "\n" and os.stat(path).st_mode & 0o777 == 0o600
    assert out.split() == ["wg-psk", "site", site_hex, "generation", "2", "written", "to", path] and key not in out + err
    assert sorted(os.listdir(mcli.dir)) == ["mc.state", "wg.psk"]
    _, err = run("wg-psk", site_url, expect=2)
    assert "--out" in err
    # The session after the refresh opens under the refreshed key, and an advance moves both.
    out, _ = run("sign-in", site_url, "--advance")
    assert "generation 2 " in out and "advanced generation 3" in out and p["gen"] == 3, out
    out, _ = run("wg-psk", site_hex, "--out", path)
    assert pathlib.Path(path).read_text() == base64.b64encode(wire.wg_psk(world.pairings[pid]["keys"][3])).decode() + "\n" and "generation 3" in out
    checks += 4

    # --- a centre publishes again: the next pin of anything fetches its snapshot again.
    five.publish()
    out, _ = run("sync")
    assert all(c["snapshot"] == "2" for c in status("manifest-centre")), out
    checks += 1

    assert not world.mismatch, world.mismatch
    assert not mc.Env.violations and not mc.Env.combine_violations
    for server, _ in list(servers.values()) + [(site_server, None)]:
        server.shutdown()
    return world, mcli, checks, measured


def main():
    global mc, wire, l5, KEYS
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--model", help=f"a directory holding mc.py and wire.py of commit {drive.COMMIT}. Default: read them from git.")
    ap.add_argument("--mc", default=str(HERE.parent / "target" / "debug" / "mc"))
    ap.add_argument("--only-layer5", action="store_true", help="run the layer 5 scenarios only")
    args = ap.parse_args()
    mc, wire = drive.load_model(args.model)
    drive.mc, drive.wire = mc, wire
    import l5 as model_l5
    l5, KEYS = model_l5, l5wire.Keys()
    if not os.path.exists(args.mc):
        sys.exit(f"{args.mc} is not built: cargo build --features cli,inspect --bin mc")
    signer = Signer()
    runs = total = 0
    for tls_site in (False, True):
        world, mcli, checks, measured = layer5_read(args.mc, signer, tls_site)
        runs += 1
        total += mcli.runs
        print(f"ok  layer 5 read over HTTP, the site at {'https, asked itself' if tls_site else 'plain http, not asked'}: pin under F from 2 centres and 4 witnesses (quorum 3), pair, refresh, wg-psk: {mcli.runs} runs of mc, {checks} checks")
        for what in sorted(world.count):
            print(f"      {world.count[what]:3}  {what}")
        for name, got in measured.items():
            print(f"      fetched by mc {name}: {sum(n for n, _ in got)} bytes in {len(got)} answers")
            for n, url in got:
                print(f"        {n:7}  {url.split('/.well-known/minicrypt')[1] or '(the site itself)'}")
    if args.only_layer5:
        print(f"{runs} layer 5 scenarios, {total} runs of mc, {KEYS.signed} signatures made by openssl for layer 5. All as expected.")
        return
    for n in (1, 2):
        for hybrid in (1, 0):
            for lose in (None, "request", "response"):
                world, mcli = scenario(args.mc, signer, n, hybrid, lose)
                runs += 1
                total += mcli.runs
                name = f"{n} centre{'s' if n > 1 else ''}, {'hybrid' if hybrid else 'symmetric-only'}, " + (f"the first {lose} of each type lost" if lose else "nothing lost")
                print(f"ok  {name}: {mcli.runs} runs of mc")
                for what in sorted(world.count):
                    print(f"      {world.count[what]:3}  {what}")
    checks = refusals(args.mc, signer)
    print(f"ok  what the client refuses or gives up: {checks} checks")
    decided = layer5_decides(args.mc, signer)
    print(f"ok  what layer 5 supplies decides the pairing, and a centre that serves no tickets: {decided} checks")
    silent = http_silence(args.mc, signer)
    print(f"ok  answers the HTTP profile calls silence: {silent}, each followed by the same request again")
    opened = a_link(args.mc, signer)
    print(f"ok  a link that names a centre, its three guards, opened over TLS, and under the development setting: {opened} checks")
    replaced = a_replaced_account(args.mc, signer)
    print(f"ok  an enrolment that replaces an account in doubt, and the revoke request that closes the old one: {replaced} checks")
    print(f"{runs} scenarios, the refusals, layer 5, HTTP, the link and the replaced account, {total} runs of mc in the scenarios. All as expected.")


if __name__ == "__main__":
    main()
