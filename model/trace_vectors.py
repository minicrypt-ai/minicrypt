"""Derivation vectors taken from a run of the model.

`python3 trace_vectors.py` drives mc.py through one scenario of layers 1 to 3 and writes
trace_vectors.json. Each entry names a derivation, the exact bytes that went into it, and the
value the model's own state then held. Another implementation recomputes each one.

The model's message layouts are not the wire format of section 12, so its messages cannot be
compared as structures. Its derivations can: every formula takes bytes, and the bytes here are
the model's. What this file checks is that the formulas of sections 5 to 8 give the same
values in both implementations. Structure layouts are checked by wire_vectors.json.

Not covered, because the model does not have it: ML-KEM (input kind 9 appears only in the
generic combiner entry), real signatures, and the labels the model never uses (commit, tls psk,
wg psk, channel binding, introducer, cert).
"""
import json
import struct

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

import mc
from mc import Centre, Device, Env, H, L, Site, rand, reset

SITE_ID = H(L("MC1 site") + b"example.com")[:16]
OUT = []


def hx(v):
    if isinstance(v, (bytes, bytearray)):
        return bytes(v).hex()
    if isinstance(v, (list, tuple)):
        return [hx(x) for x in v]
    if isinstance(v, dict):
        return {k: hx(x) for k, x in v.items()}
    return v


def emit(fn, args, out):
    OUT.append({"fn": fn, "args": hx(args), "out": hx(out)})


def cut(msg, *widths):
    """A message of the model, cut into its fields. The widths are read off the line of mc.py
    that builds the message, and must account for every byte of it."""
    assert sum(widths) == len(msg), (len(msg), widths)
    out, pos = [], 0
    for w in widths:
        out.append(msg[pos:pos + w])
        pos += w
    return out


def exchange(dev, c, rtype=0, payload=b""):
    return dev.response(c.cid, c.handle_exchange(dev.request(c.cid, rtype, payload)))


def cid_int(cid):
    return struct.unpack(">H", cid)[0]


def activate(c, dev, level=2):
    """Section 6.4. A direct component for level 3 and an optical one below, so that the level the
    centre claims is the level the device's own component record supports (9.3)."""
    enrol, seed = rand(16), rand(32)
    channel, subtype = (1, 0) if level == 3 else (2, 1)
    c.issue(enrol, seed, channel=channel, subtype=subtype, level=level)
    req = dev.activate_begin(c.cid, enrol, seed, obs=bytes((channel, subtype, 255)))
    ak = dev.act[c.cid]["ak"]
    r = dev.revocation[c.cid]                            # the revocation secret, one for each account
    resp = c.handle_activate(req)
    dev.activate_finish(c.cid, resp)
    t = req + resp[:-32]
    # Device.activate_begin: type, centre, enrol_id, nonce, observed values, revocation commitment, tag1
    mtype, rcid, renrol, _, obs, commit, tag1 = cut(req, 1, 2, 16, 32, 3, 32, 32)
    assert (mtype, rcid, renrol, obs) == (b"\x03", c.cid, enrol, bytes((channel, subtype, 255)))
    assert ak == mc.derive(seed, L("MC1 activate") + c.cid + enrol)
    assert commit == H(L("MC1 revoke") + r)[:32]
    assert tag1 == mc.MAC(ak, L("MC1 act1") + req[:-32])
    # Centre.handle_activate: type, account, nonce, component record, claim, tag2
    mtype, acct, _, record, cl, tag2 = cut(resp, 1, 16, 32, 65, 8, 32)
    assert (mtype, acct, record[1:17]) == (b"\x04", dev.assoc[c.cid]["acct"], enrol)
    assert tag2 == mc.MAC(ak, L("MC1 act2") + t)
    assert dev.assoc[c.cid]["CK"] == mc.derive(seed, L("MC1 chain") + H(t))
    assert cl[0] == level == dev.supports(c.cid)[0]      # the centre's claim, and what the device's records support
    emit("activation", dict(s=seed, centre_id=cid_int(c.cid), enrol_id=enrol, request_before_tag=req[:-32],
                            response_before_tag=resp[:-32], r=r),
         dict(ak=ak, tag1=tag1, tag2=tag2, ck_0=dev.assoc[c.cid]["CK"], revoke_commit=commit))
    assert c.accounts[dev.assoc[c.cid]["acct"]]["CK"] == dev.assoc[c.cid]["CK"]
    return t


def layer1():
    reset(b"trace-1")
    c, dev = Centre(1), Device()
    activate(c, dev)
    a = dev.assoc[c.cid]

    # 6.8: one exchange, a ping
    ck, n = a["CK"], a["n"]
    req = dev.request(c.cid, 0)
    resp = c.handle_exchange(req)
    # Device.request and Centre.handle_exchange: a head of type, centre, account, counter, then the sealed body
    head, sealed = req[:27], req[27:]
    rhead, rsealed = resp[:27], resp[27:]
    assert cut(head, 1, 2, 16, 8) == [b"\x10", c.cid, a["acct"], mc.u64(n)]
    assert cut(rhead, 1, 2, 16, 8) == [b"\x11", c.cid, a["acct"], mc.u64(n)]
    assert mc.unseal(mc.derive(ck, L("MC1 req")), mc.Z12, head, sealed) == b"\x00"    # request type 0, no payload
    body = mc.unseal(mc.derive(ck, L("MC1 resp")), mc.Z12, rhead, rsealed)
    assert body == b"\x00" + a["claim"]                  # status 0, the claim, no payload
    dev.response(c.cid, resp)
    assert a["CK"] == mc.derive(ck, L("MC1 ratchet"))
    emit("exchange", dict(ck=ck, request_head=head, request_body=b"\x00", response_head=rhead,
                          response_sealed=rsealed),
         dict(request_sealed=sealed, response_body=body, ck_next=a["CK"]))

    # 6.6: add a component
    enrol, seed = rand(16), rand(32)
    c.issue(enrol, seed)
    ck, n = a["CK"], a["n"]
    req = dev.add_component_request(c.cid, enrol, seed)
    pl, ak = a["sent"]["payload"], a["sent"]["ctx"]["ak"]
    status, payload = dev.response(c.cid, c.handle_exchange(req))
    assert status == 0
    # Device.add_component_request: enrol_id, nonce, observed values, tag1. tag1 covers the 51 bytes before it
    penrol, _, obs, tag1 = cut(pl, 16, 32, 3, 32)
    assert (penrol, obs) == (enrol, b"\x02\x01\xff") and pl[51:] == tag1
    assert ak == mc.derive(seed, L("MC1 activate") + c.cid + enrol)
    assert tag1 == mc.MAC(ak, L("MC1 add1") + c.cid + a["acct"] + mc.u64(n) + pl[:51])
    # Centre._execute, request type 1: nonce, component record, claim, tag2
    _, record, cl, tag2 = cut(payload, 32, 65, 8, 32)
    assert record[1:17] == enrol and cl == a["claim"] and cl[0] == dev.supports(c.cid)[0]
    t_add = L("MC1 add") + c.cid + a["acct"] + mc.u64(n) + pl + payload[:-32]
    assert tag2 == mc.MAC(ak, L("MC1 add2") + t_add)
    emit("add_component", dict(s=seed, centre_id=cid_int(c.cid), account_id=a["acct"], n=n, enrol_id=enrol, ck=ck,
                               add_request=pl, add_response_before_tag=payload[:-32]),
         dict(tag1=tag1, tag2=tag2, ck_next=a["CK"]))
    assert c.accounts[a["acct"]]["CK"] == a["CK"]


def site_activation(c, req, resp, comp, sk, ak):
    """The fields of a site's activation request and of the centre's response (6.10), each
    checked against what went into it."""
    # Site.component_begin: type, centre, site, component, nonce, observed values, epoch, site_auth, tag1
    names = ("type", "centre", "site", "component", "nonce", "obs", "epoch", "site_auth", "tag1")
    rq = dict(zip(names, cut(req, 1, 2, 16, 16, 32, 3, 4, 32, 32)))
    assert (rq["type"], rq["centre"], rq["site"], rq["component"]) == (b"\x06", c.cid, SITE_ID, comp)
    assert ak == mc.derive(sk, L("MC1 site activate") + c.cid + SITE_ID + comp)
    assert rq["site_auth"] == req[-64:-32] and rq["tag1"] == mc.MAC(ak, L("MC1 act1") + req[:-32])
    # Centre.handle_site_activate: type, nonce, component record, claim, tag2
    mtype, _, record, _, tag2 = cut(resp, 1, 32, 53, 8, 32)
    # the record: type, component, site, observed values, the operator's level, time, generation, epoch of effect
    names = ("type", "component", "site", "obs", "operator_level", "time", "g", "e_eff")
    rs = dict(zip(names, cut(record, 1, 16, 16, 3, 1, 8, 4, 4)), tag2=tag2)
    assert (mtype, rs["type"], rs["component"], rs["site"], rs["obs"]) == (b"\x07", b"\x08", comp, SITE_ID, rq["obs"])
    assert tag2 == mc.MAC(ak, L("MC1 act2") + req + resp[:-32])
    return rq, rs


def site_components():
    """Section 6.10: a first component over TLS, then a later one relayed by an operator."""
    reset(b"trace-site")
    c, site, op = Centre(1), Site(SITE_ID), Device()
    activate(c, op, level=3)
    # Stands for layer 5: the registration that lets this operator's account relay a component.
    c.register_site(SITE_ID, site.identity, operators=[op.assoc[c.cid]["acct"]])

    creq = site.component_request(c.cid)                 # the site notes when it asked
    reply = c.handle_site_component_request(creq, kex=1)
    comp, sk = cut(reply, 16, 32)
    key, cert_id = site.signer()
    # Site.component_request: type, centre, site, certificate, nonce, the time it asked, a byte, signature
    mtype, rcid, rsite, rcert, _, when, _, sig = cut(creq, 1, 2, 16, 16, 32, 8, 1, 32)
    assert (mtype, rcid, rsite, rcert, when) == (b"\x09", c.cid, SITE_ID, cert_id, mc.u64(site.asked[c.cid][mc.H(creq)]))
    assert key == site.identity and sig == mc.MAC(key, L("STUB SIGNATURE") + L("MC1 site comp") + creq[:-32])
    emit("site_comp_signature", dict(stub_key=key, preceding=creq[:-32]), dict(stub_signature=sig))
    req = site.component_begin(c.cid, comp, sk, path=1, hop=3, kex=1)
    ak = site.centres[c.cid]["act"]["ak"]
    resp = c.handle_site_activate(req)
    site.component_finish(c.cid, resp)
    st = site.centres[c.cid]
    rq, rs = site_activation(c, req, resp, comp, sk, ak)
    e_now = site.now() // mc.EPOCH
    assert rq["site_auth"] == bytes(32) and rq["epoch"] == mc.u32(e_now)     # built in the epoch it was asked for
    assert (rs["g"], rs["e_eff"]) == (mc.u32(1), mc.u32(e_now)) and (st["g"], st["E"]) == (1, e_now)
    assert st["SC"] == mc.derive(sk, L("MC1 site chain") + H(req + resp[:-32]))
    tk = c._site_tk(c.sites[SITE_ID])
    assert tk == mc.derive(st["SC"], L("MC1 ticket") + mc.u32(st["g"]))
    emit("site_first", dict(sk=sk, centre_id=cid_int(c.cid), site_id=SITE_ID, component_id=comp,
                            request_before_tag=req[:-32], response_before_tag=resp[:-32], g=st["g"]),
         dict(ak=ak, site_auth=rq["site_auth"], tag1=rq["tag1"], tag2=rs["tag2"], sc=st["SC"], tk=tk))
    assert c.sites[SITE_ID]["SC"] == st["SC"]

    # a later component, relayed by the operator; it takes effect two epochs on
    status, payload = exchange(op, c, 4, SITE_ID)
    assert status == 0
    comp, sk = cut(payload, 16, 32)                      # Centre._new_component: component, secret
    sc_e, e_req = st["SC"], st["E"]
    assert e_req == site.now() // mc.EPOCH               # the chain key of the epoch the request will name
    req = site.component_begin(c.cid, comp, sk, path=2, hop=1)      # asked for now, and sent in the same epoch
    ak, mix = st["act"]["ak"], st["act"]["tries"][-1]["mix"]
    resp = c.handle_site_activate(req)
    site.component_finish(c.cid, resp)
    rq, rs = site_activation(c, req, resp, comp, sk, ak)
    assert rq["epoch"] == mc.u32(e_req) and rs["operator_level"] == b"\x03"
    assert rq["site_auth"] == mc.site_auth_tag(sc_e, req[:-64]) and mix == mc.site_mix(sc_e, comp)
    e_eff = struct.unpack(">I", rs["e_eff"])[0]
    assert e_eff == e_req + 2 == e_req + mc.GEN_DELAY and rs["g"] == mc.u32(2)
    Env.now += 3600
    mc.step_site_chain(st, SITE_ID, site.now() // mc.EPOCH, keep_prev=True)
    sc_e1 = st["SC"]
    assert sc_e1 == mc.derive(sc_e, L("MC1 site epoch")) and st["g"] == 1
    Env.now += 3600
    mc.step_site_chain(st, SITE_ID, site.now() // mc.EPOCH, keep_prev=True)
    assert st["E"] == e_eff and st["g"] == 2
    assert st["SC"] == mc.combine(req + resp[:-32], [(10, SITE_ID, mix), (3, comp, sk)])
    tk = c._site_tk(c.sites[SITE_ID])
    assert tk == mc.derive(st["SC"], L("MC1 ticket") + mc.u32(st["g"]))
    emit("site_later", dict(sk=sk, centre_id=cid_int(c.cid), site_id=SITE_ID, component_id=comp, sc_e=sc_e,
                            request_before_site_auth=req[:-64], request_before_tag=req[:-32],
                            response_before_tag=resp[:-32], g=st["g"]),
         dict(ak=ak, site_auth=rq["site_auth"], tag1=rq["tag1"], tag2=rs["tag2"], m=mix, sc_next_epoch=sc_e1,
              sc_at_e_eff=st["SC"], tk=tk))
    assert c.sites[SITE_ID]["SC"] == st["SC"] and c.sites[SITE_ID]["g"] == 2


def world(n, seed):
    reset(seed)
    centres = [Centre(i + 1) for i in range(n)]
    site = Site(SITE_ID, f=1 if n > 1 else 0, min_centres=n)
    dev = Device()
    dev.learn_site_policy(SITE_ID, site.published_policy())
    # Stands for layer 5's manifest: each centre has its own operator, so n centres make n contributions.
    dev.operators = site.operators = {c.cid: i + 1 for i, c in enumerate(centres)}
    for c in centres:
        sc = rand(32)
        c.add_site(SITE_ID, sc)
        site.add_centre(c.cid, sc)
        activate(c, dev)
    return centres, site, dev


def ticket_response(payload):
    """Centre._execute, request type 3: the contribution, the ticket, the two claims, the policy
    version and the ticket's two times, then (`site_state`) the version of the site's record and
    the epoch in which the site's key took the ticket's generation."""
    names = ("k_c", "ticket", "device_claim", "site_claim", "version", "issued", "expires", "record_version", "e_eff")
    return dict(zip(names, cut(payload, 32, 159, 8, 8, 4, 8, 8, 4, 4)))


def get_tickets(dev, centres, emit_them=True):
    bind = dev.new_bind()
    out = {}
    for c in centres:
        st = c.sites[SITE_ID]
        tk = c._site_tk(st)
        status, payload = exchange(dev, c, 3, SITE_ID + bind)
        assert status == 0
        tr = ticket_response(payload)
        # the ticket: a head of type, centre, site, generation, epoch and ticket id, then the sealed body
        thead = tr["ticket"][:43]
        mtype, tcid, tsite, g, e, tid, sealed = cut(tr["ticket"], 1, 2, 16, 4, 4, 16, 116)
        assert (mtype, tcid, tsite, g, e) == (b"\x20", c.cid, SITE_ID, mc.u32(st["g"]), mc.u32(st["E"]))
        body = mc.unseal(mc.derive(tk, L("MC1 tkt") + tid), mc.Z12, thead, sealed)
        assert body[:32] == payload[:32] and body[32:64] == bind
        # the body: the contribution, the bind, and what the response repeats in the clear after the ticket
        assert body == (tr["k_c"] + bind + tr["device_claim"] + tr["site_claim"] + tr["version"]
                        + tr["issued"] + tr["expires"])
        assert tr["e_eff"] == mc.u32(st["since"][st["g"]])
        if emit_them:
            emit("ticket", dict(tk=tk, ticket_id=tid, ticket_head=thead, ticket_body=body), dict(sealed=sealed))
        out[c.cid] = payload
    return out


def first_contact_request(fc, count, hybrid):
    """Device.fc_build: type, site, bind, profile, mode, hybrid flag, kex bit, count, the tickets,
    a nonce, the device's share if hybrid, then the sealed part. The head is all but the last."""
    names = ("type", "site", "bind", "profile", "mode", "hybrid", "kex_bit", "count", "tickets", "nonce",
             "dev_eph", "sealed")
    f = dict(zip(names, cut(fc, 1, 16, 32, 1, 1, 1, 1, 1, 159 * count, 32, 32 if hybrid else 0, 78)))
    assert (f["type"], f["site"], f["count"][0], f["hybrid"][0]) == (b"\x21", SITE_ID, count, hybrid)
    f["head"] = fc[:-78]
    return f


def first_contact_inner(inner):
    """What a first-contact request seals: the device's policy (profile, min_centres, tolerance,
    min_assurance, max_age), the pairing a refresh names, the generation it builds on, and half
    the hash of the assurance record the device expects."""
    names = ("profile", "min_centres", "tolerance", "min_assurance", "max_age", "refresh_of", "base", "ar_hash")
    return dict(zip(names, cut(inner, 1, 1, 1, 1, 2, 16, 8, 32)))


def first_contact(n, hybrid, seed):
    """Sections 7.4 and 7.5, then 8.2 to 8.4 on the pairing it makes."""
    centres, site, dev = world(n, seed)
    profile = 1 if n > 1 else 2
    tks = get_tickets(dev, centres)
    fc = dev.fc_build(SITE_ID, site.identity_hash, tks, profile=profile, hybrid=hybrid)
    st = dict(dev.fc[SITE_ID])
    cids = sorted(tks)
    trs = {c: ticket_response(tks[c]) for c in cids}
    blob = b"".join(trs[c]["ticket"] for c in cids)
    f = first_contact_request(fc, n, hybrid)
    assert (f["bind"], f["tickets"], f["dev_eph"]) == (st["bind"], blob, st["dev_eph"])
    assert (f["profile"][0], f["mode"][0]) == (profile, mc.HYBRID if hybrid else mc.SYM)
    assert f["kex_bit"][0] == (1 if hybrid else 255)
    # profile, mode, hybrid flag and kex bit as the request carries them
    emit("pair_context", dict(site_id=SITE_ID, bind=st["bind"], profile=f["profile"][0], mode=f["mode"][0],
                              identity_hash=site.identity_hash, centre_ids=[cid_int(c) for c in cids],
                              tickets=blob, hybrid_flag=f["hybrid"][0], kex_bit=f["kex_bit"][0]),
         dict(ctx_pair=st["ctx"]))
    inner = mc.unseal(mc.derive(st["k_c_root"], L("MC1 fc req")), mc.Z12, f["head"], f["sealed"])
    inside = first_contact_inner(inner)
    assert (inside["profile"][0], inside["refresh_of"], inside["base"]) == (profile, mc.Z16, mc.u64(0))
    assert inside["ar_hash"] == bytes(32)                # no record is named before the site has made one
    emit("pair_root", dict(ctx_pair=st["ctx"], contributions=[[cid_int(c), trs[c]["k_c"]] for c in cids],
                           fc_head=f["head"], fc_inner=inner),
         dict(k_c=st["k_c_root"], fc_sealed=f["sealed"]))

    resp = site.first_contact(fc)
    n_eph = 32 if hybrid else 0
    key, cert_id = site.signer()
    # Site.first_contact: a head of type, pairing, nonce, the hash of the request, the certificate named
    # and the site's share if hybrid; then a length, the sealed assurance record, and the signature
    rhead = resp[:129 + n_eph]
    mtype, rpid, _, hfc, rcert, site_eph = cut(rhead, 1, 16, 32, 64, 16, n_eph)
    alen = struct.unpack(">H", resp[len(rhead):len(rhead) + 2])[0]
    sealed_ar, sig = resp[len(rhead) + 2:len(rhead) + 2 + alen], resp[len(rhead) + 2 + alen:]
    assert (mtype, hfc, rcert, len(sig)) == (b"\x22", H(fc), cert_id, 32) and key == site.identity
    pid = dev.fc_finish(SITE_ID, resp, site.identity)
    p = dev.pairings[pid]
    ar = p["ars"][0]
    assert rpid == pid and alen == len(ar) + 16 and len(ar) == 67 + mc.AR_ROW * n
    for pos, cid in enumerate(cids):                     # a row: centre, generation, epoch, epoch of effect, two claims
        row = cut(ar[67 + mc.AR_ROW * pos:67 + mc.AR_ROW * (pos + 1)], 2, 4, 4, 4, 8, 8)
        t = trs[cid]
        assert row == [cid, t["ticket"][19:23], t["ticket"][23:27], t["e_eff"], t["device_claim"], t["site_claim"]]
    k0 = st["k_c_root"]
    if hybrid:
        y = X25519PrivateKey.from_private_bytes(st["priv"]).exchange(X25519PublicKey.from_public_bytes(site_eph))
        ctx2 = st["ctx"] + st["dev_eph"] + site_eph
        inputs = [(8, st["bind"][:16], st["k_c_root"]), (5, mc.Z16, y)]
        k0 = mc.combine(ctx2, inputs)
        emit("combine", dict(ctx=ctx2, inputs=[[k, i, key] for k, i, key in inputs]), dict(out=k0))
    assert mc.unseal(mc.derive(k0, L("MC1 fc resp")), mc.Z12, rhead, sealed_ar) == ar
    assert sig == mc.MAC(site.identity, L("STUB SIGNATURE") + mc.fc_sig_message(rhead, ar))
    assert p["PK"] == mc.derive(k0, L("MC1 pair chain") + pid + H(ar))
    emit("fc_response", dict(k_0=k0, fc_resp_head=rhead, ar=ar, pairing_id=pid, stub_key=site.identity),
         dict(sealed_ar=sealed_ar, stub_signature=sig, pk_0=p["PK"]))
    assert site.pairings[pid]["PK"] == p["PK"]

    # 8.2: a session
    seen = {}

    def send(msg):
        seen["open"], seen["accept"] = msg, site.handle_open(msg)
        return seen["accept"]

    sess = dev.open_session(pid, send)
    # Device.open_session: type, session id, nonce. Site.handle_open: type, nonce, tag
    mtype, sid, _ = cut(seen["open"], 1, 16, 32)
    atype, site_nonce, accept_tag = cut(seen["accept"], 1, 32, 32)
    assert (mtype, atype, sid) == (b"\x30", b"\x31", mc.sid_of(p["PK"]))
    s = mc.combine(seen["open"] + site_nonce, [(6, pid, p["PK"])])
    assert accept_tag == mc.MAC(mc.derive(s, L("MC1 accept key")), L("MC1 accept") + seen["open"] + site_nonce)
    assert (sess["tx"], sess["rx"]) == (mc.derive(s, L("MC1 d2s")), mc.derive(s, L("MC1 s2d")))
    rec = mc.make_record(sess, 0, b"hello")
    # make_record: a head of type, session and sequence number, then the sealed content
    head, sealed = rec[:25], rec[25:]
    assert cut(head, 1, 16, 8) == [b"\x32", sess["id"], mc.u64(0)]
    assert mc.unseal(sess["tx"], bytes(4) + mc.u64(0), head, sealed) == b"\x00hello"
    emit("session", dict(pk=p["PK"], pairing_id=pid, session_open=seen["open"], site_nonce=site_nonce,
                         record_head=head, record_seq=0, record_content=b"\x00hello"),
         dict(sid=sid, accept_tag=accept_tag, k_d2s=sess["tx"], k_s2d=sess["rx"],
              sess_id=sess["id"], record_sealed=sealed))
    assert dev.handle_record(sess, site.handle_record(rec)[0]) == (0, b"hello")
    # a second record, so that the sequence number in the nonce is not zero
    rec = mc.make_record(sess, 0, b"again")
    head, sealed = rec[:25], rec[25:]
    assert cut(head, 1, 16, 8) == [b"\x32", sess["id"], mc.u64(1)]
    assert mc.unseal(sess["tx"], bytes(4) + mc.u64(1), head, sealed) == b"\x00again"
    emit("record", dict(k=sess["tx"], seq=1, record_head=head, record_content=b"\x00again"),
         dict(record_sealed=sealed))
    assert rec[17:25] == mc.u64(1)
    assert dev.handle_record(sess, site.handle_record(rec)[0]) == (0, b"again")

    # 8.3: advance
    before = p["PK"]
    dev.handle_record(sess, site.handle_record(dev.advance_record(sess))[0])
    assert p["gen"] == 1 and site.pairings[pid]["PK"] == p["PK"]
    assert p["PK"] == mc.advance_key(before, pid, 1)
    emit("advance", dict(pk=before, pairing_id=pid, next=1), dict(pk_next=p["PK"]))

    # 8.4: refresh
    sess = dev.open_session(pid, send)
    tks = get_tickets(dev, centres, emit_them=False)
    before = p["PK"]
    fc2 = dev.fc_build(SITE_ID, site.identity_hash, tks, profile=profile, refresh_pid=pid)
    pend, k_c2 = dict(p["pending"]), dev.fc[pid]["k_c_root"]
    f2 = first_contact_request(fc2, n, 0)                # a refresh carries no share
    inner = mc.unseal(mc.derive(k_c2, L("MC1 fc req")), mc.Z12, f2["head"], f2["sealed"])
    inside = first_contact_inner(inner)
    assert (inside["refresh_of"], inside["base"], inside["ar_hash"]) == (pid, mc.u64(1), H(pend["ar"])[:32])
    dev.handle_record(sess, site.handle_record(dev.refresh_record(sess, fc2))[0])
    assert p["gen"] == 2 and site.pairings[pid]["PK"] == p["PK"] == pend["key"]
    emit("refresh", dict(pk=before, pairing_id=pid, next=2, k_c=k_c2, first_contact=fc2, ar=pend["ar"]),
         dict(pk_next=p["PK"], ar_hash=inside["ar_hash"]))


def generic():
    """The combiner with every input kind, three inputs and eight, and the smallest calls."""
    reset(b"trace-combine")
    cases = [
        (b"ctx", [(k, rand(16), rand(32))]) for k in range(1, 11)
    ] + [
        (rand(40), [(8, rand(16), rand(32)), (5, mc.Z16, rand(32)), (9, mc.Z16, rand(32))]),
        (b"", [(4, mc.cid16(mc.u16(i)), rand(32)) for i in range(1, 9)]),
    ]
    for ctx, inputs in cases:
        emit("combine", dict(ctx=ctx, inputs=[[k, i, key] for k, i, key in inputs]), dict(out=mc.combine(ctx, inputs)))
    k = rand(32)
    emit("derive", dict(k=k, info=L("MC1 ratchet"), length=32), dict(out=mc.derive(k, L("MC1 ratchet"))))
    emit("derive", dict(k=k, info=b"", length=64), dict(out=mc.derive(k, b"", 64)))
    info = rand(200)
    emit("derive", dict(k=k, info=info, length=16), dict(out=mc.derive(k, info, 16)))
    emit("mac", dict(k=k, x=info), dict(out=mc.MAC(k, info)))
    emit("h", dict(x=info), dict(out=H(info)))
    emit("seal", dict(k=k, nonce=bytes(4) + mc.u64(7), aad=b"a", pt=b"hello"),
         dict(out=mc.AESGCMSIV(k).encrypt(bytes(4) + mc.u64(7), b"hello", b"a")))
    emit("seal", dict(k=k, nonce=mc.Z12, aad=b"", pt=b""), dict(out=mc.AESGCMSIV(k).encrypt(mc.Z12, b"", b"")))


if __name__ == "__main__":
    layer1()
    site_components()
    first_contact(1, 0, b"trace-t-sym")
    first_contact(2, 0, b"trace-f-sym")
    first_contact(1, 1, b"trace-t-hyb")
    first_contact(3, 1, b"trace-f-hyb")
    generic()
    assert not Env.violations and not Env.combine_violations
    doc = {"note": "Derivations as the model (mc.py) computes them. Written by trace_vectors.py. "
                   "Bytes are hex. Message layouts are the model's, not section 12's.",
           "trace": OUT}
    json.dump(doc, open("trace_vectors.json", "w"), indent=1)
    kinds = sorted({i[0] for e in OUT if e["fn"] == "combine" for i in e["args"]["inputs"]})
    print(f"wrote trace_vectors.json: {len(OUT)} entries, combine kinds {kinds}")
