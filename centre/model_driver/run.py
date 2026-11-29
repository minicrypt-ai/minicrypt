#!/usr/bin/env python3
"""Runs the Python model's Device and Site against the centre, over HTTP, and the model's
layer 5 beside the centre's.

    python3 model_driver/run.py                 # from centre/; starts and stops the centre itself
    python3 model_driver/run.py -v              # every flow, with its counts
    python3 model_driver/run.py --model DIR     # the model from a directory, where there is no git

The model is `model/mc.py`, `model/l5.py` and `model/wire.py` as they stood at commit 2ef0fe6,
read out of git into a temporary directory. `--model DIR`, or MODEL_DIR in the environment,
names a directory that already holds those three files as they stood at that commit. Nothing
under `model/` is touched, and no bytecode is written. The model runs with every agreed rule
on, as `mc.reset` sets them.

Layers 1 to 4. Each flow is one function, written once against a small interface, and run in
three worlds:

    pure   mc.Device, mc.Site and mc.Centre, unmodified, in this process
    ref    WireDevice, WireSite and WireCentre (wire_endpoints.py): the model on the layouts
           of section 12, in this process
    http   WireDevice and WireSite against the centre under test, every message a POST to
           /.well-known/minicrypt

What is compared, for every flow:

    1. ref and http, byte for byte: every request sent and every response received, in order.
       A refusal is one value. The endpoints draw from the model's random stream with one
       seed, and both centres draw from a second stream with another, so the bytes can be
       equal and are required to be.
    2. ref and http: the final state of every device and site (accounts, counters, chain
       keys, claims, the site's generation, epoch and chain key, what is still outstanding).
    3. ref and http: the final state of the centre itself, the reference's dictionaries
       against the rows of the centre under test, each site's chain stepped to the present
       and what time has removed taken away.
    4. http alone: every device's chain key and counter equal the centre's row for its
       account, and every site's generation, epoch and chain key equal the centre's row.
    5. pure, ref and http: the facts each flow returns, which do not depend on a layout:
       which messages were refused, each status, whether a retry got the same bytes, each
       ticket's generation and epoch and whether it opens under the site's key, each claim's
       level.

The pure world cannot be compared byte for byte with the others. Its messages are laid out
differently, so its tags, transcripts and keys differ. Comparison 5 is what ties the centre
to the unmodified model, and comparisons 1 to 3 tie it to the model's logic on the wire.

Layer 5. Each flow is run in two worlds:

    model  mc.Centre with l5.Publisher, mc.Device and mc.Site, unmodified, in this process
    http   the centre under test: registrations, withdrawals and grants as messages, a
           snapshot when the driver says, and what it publishes read with GET

`l5.py` signs with a MAC in place of ML-DSA and SLH-DSA, and lays its structures out in its
own short form. So no signature, no record hash and no root of the model equals the centre's,
and none is compared. What is compared is every decision (taken or refused, each status) and,
after every snapshot, its number, time, count of leaves, manifest and policy versions and
whether it chains to the one before, and each site's entry field by field. The tree is the
same in both: `l5.py` and section 12.11 hash a leaf and a node alike, and a site's identifier
is the same hash of its name. So the centre's proofs are checked by the model's own
`l5.check_proof`, against the root of the centre's snapshot, and its entries are read by the
model's own `l5.parse_entry`. The driver also checks, of the centre alone, that an entry's
`record_hash` and `identity_hash` are those of the record served beside it, and that a
snapshot names the manifest and the policy table the centre serves.

Layer 5 with witnesses (10.7: the last call, asking the witnesses, announcing again). Each
flow is run in the same two worlds, under a manifest of four witnesses and a quorum of three:

    model  l5.Publisher and four of the model's own `l5.Witness`, unmodified. The witnesses
           decide what they sign, what objection they take and what they hold. Which of them
           signed each snapshot, and what each held each time the centre asked, is written
           down as the flow runs.
    http   the centre under test. Each snapshot is signed by the witnesses that signed it in
           the model, with test keys, under the manifest the centre holds. What a witness
           held is served by a small HTTP server in this process, as a witness serves it
           (section 7.1 of the profile), and the centre asks with a GET of its own before
           each snapshot. A new manifest is the next one of the test governance.

So the witnesses of the second world do what the model's witnesses did, and the centre decides
for itself: when it calls, when it makes the change, when it announces again and under which
date, which withdrawal it takes. Those decisions are compared: each snapshot, each entry, and
the centre's own note of each announcement (its date, the dates it gave before, whether it is
marked to be announced again, whether it has called).

No flow is pinned as a difference. Where the centre and the model once differed, the draft
and the model were changed, and those flows are compared like the rest.

Not compared, because Python has neither algorithm and the model stubs both: any signature of
layer 5. Not driven: a seal, a `WitnessStart` and a request to a witness. The model's seals
are signed with its MAC and laid out in its own form, and its witnesses are handed the
centre's snapshots as Python values. The centre's side of a change of witnesses is tested in
`test/centre/layer5_test.exs`, against stubs that speak the wire format.
"""

import argparse
import atexit
import copy
import http.client
import http.server
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
CENTRE = os.path.dirname(HERE)
REPO = os.path.dirname(CENTRE)
MODEL_COMMIT = "2ef0fe6"
MODEL_FILES = ("mc.py", "l5.py", "wire.py")


def load_model():
    """The model at MODEL_COMMIT: from the directory `--model` names, or MODEL_DIR, or out of
    git. It is loaded before the flows are defined, so the option is read here."""
    early = argparse.ArgumentParser(add_help=False)
    early.add_argument("--model")
    path = early.parse_known_args()[0].model or os.environ.get("MODEL_DIR")
    if path:
        path = os.path.abspath(path)
        for name in MODEL_FILES:
            if not os.path.isfile(os.path.join(path, name)):
                sys.exit("no %s in %s" % (name, path))
    else:
        path = tempfile.mkdtemp(prefix="minicrypt-model-")
        for name in MODEL_FILES:
            data = subprocess.run(["git", "-C", REPO, "show", "%s:model/%s" % (MODEL_COMMIT, name)],
                                  check=True, capture_output=True).stdout
            with open(os.path.join(path, name), "wb") as f:
                f.write(data)
    sys.path.insert(0, path)
    sys.path.insert(0, HERE)


load_model()
import mc                                   # noqa: E402
import l5                                   # noqa: E402
import wire                                 # noqa: E402
from mc import EPOCH, COMPONENT_LIFE, Env, Reject, rand   # noqa: E402
from wire_endpoints import CentreStream, WireCentre, WireDevice, WireSite   # noqa: E402

SITE_NAME = "example.com"
SITE_ID = wire.site_id(SITE_NAME.encode())
REFUSED = wire.Refused.encode({})
MEDIA = "application/vnd.minicrypt"
# A group for each identifier of 5.9 that a flow has a connection record: `x25519`,
# `X25519MLKEM768`, `MLKEM768`, and `MLKEM512`, which is any other.
GROUP_OF = {0: 29, 1: 4588, 2: 513, 15: 512}


# ------------------------------------------------------------------------------ the server

class Server:
    def __init__(self, port, start):
        self.port, self.proc = port, None
        if start:
            env = dict(os.environ, MIX_ENV="test", MODEL_PORT=str(port))
            # The centre's output goes to a file, so that a full pipe can never stop it.
            self.out = tempfile.NamedTemporaryFile(prefix="minicrypt-centre-", suffix=".log", delete=False)
            self.proc = subprocess.Popen(["mix", "run", "--no-start", "model_driver/server.exs"],
                                         cwd=CENTRE, env=env, stdout=self.out, stderr=subprocess.STDOUT,
                                         start_new_session=True)
            atexit.register(self.stop)
            while True:
                with open(self.out.name) as f:
                    if "model server ready" in f.read():
                        break
                if self.proc.poll() is not None:
                    raise SystemExit("the centre did not start: see %s" % self.out.name)
                time.sleep(0.2)
        self.conn = http.client.HTTPConnection("127.0.0.1", port, timeout=120)
        self.signatures, self.verdicts = {}, {}

    def stop(self):
        if self.proc and self.proc.poll() is None:
            os.killpg(self.proc.pid, signal.SIGTERM)
            self.proc.wait()

    def control(self, operation, **args):
        self.conn.request("POST", "/__model__/" + operation, json.dumps(args),
                          {"content-type": "application/json"})
        r = self.conn.getresponse()
        body = r.read()
        if r.status != 200:
            raise SystemExit("control %s: HTTP %d" % (operation, r.status))
        return json.loads(body)

    def post(self, message, kex=None):
        """One message to the HTTP endpoint of the binding. Returns the body."""
        headers = {"content-type": MEDIA}
        if kex is not None:
            # The centre's proxy names the group of the connection by its code point, and the
            # centre places it by the table of the profile (4.1).
            headers["x-minicrypt-kex"] = str(GROUP_OF[kex])
        self.conn.request("POST", "/.well-known/minicrypt", message, headers)
        r = self.conn.getresponse()
        body = r.read()
        # Section 3.2 of the HTTP profile: 200, the media type, and no-store, for every reply.
        assert r.status == 200, r.status
        assert r.getheader("content-type") == MEDIA, r.getheader("content-type")
        assert r.getheader("cache-control") == "no-store", r.getheader("cache-control")
        return body

    def get(self, path):
        """What layer 5 publishes, below the URL (section 7.1 of the profile): the body, or
        `None` for 404."""
        self.conn.request("GET", "/.well-known/minicrypt" + path)
        r = self.conn.getresponse()
        body = r.read()
        assert r.status in (200, 404), r.status
        if r.status == 404:
            assert body == b"", "a 404 has an empty body"
            return None
        assert r.getheader("content-type") == MEDIA, r.getheader("content-type")
        return body

    # SLH-DSA, which Python does not have. One signature for one message, in every world.
    def sign(self, message):
        if message not in self.signatures:
            out = self.control("sign", name=SITE_NAME, message=message.hex())
            self.signatures[message] = bytes.fromhex(out["signature"])
        return self.signatures[message]

    def verify(self, _key, message, signature):
        k = (message, signature)
        if k not in self.verdicts:
            self.verdicts[k] = self.control("verify", name=SITE_NAME, message=message.hex(),
                                            signature=signature.hex())["ok"]
        return self.verdicts[k]


# ------------------------------------------------------------------------------ worlds

class World:
    """What a flow may do. `log` is every message sent and what came back."""
    cid = mc.u16(1)
    wire = True

    def __init__(self, seed):
        mc.reset(seed)
        self.seed, self.log, self.devices, self.sites = seed, [], [], []

    def device(self):
        d = WireDevice() if self.wire else mc.Device()
        self.devices.append(d)
        return d

    def site(self):
        s = WireSite(SITE_ID, self.cert_id, self.server.sign) if self.wire else mc.Site(SITE_ID)
        self.sites.append(s)
        return s

    def send(self, kind, message, kex=None):
        try:
            out = self.deliver(kind, message, kex)
        except Reject:
            self.log.append((kind, message, kex, None))
            raise
        self.log.append((kind, message, kex, out))
        return out

    def refused(self, kind, message, kex=None):
        try:
            self.send(kind, message, kex)
        except Reject:
            return True
        return False

    # ---- what differs by layout
    def forge(self, req, acct=None, n=None):
        """An exchange request with its account or its counter rewritten, as an attacker on
        the path could. The sealed part is left as it was."""
        at = 8 if self.wire else 3                      # after the header, and the centre_id
        if acct is not None:
            req = req[:at] + acct + req[at + 16:]
        if n is not None:
            req = req[:at + 16] + n.to_bytes(8, "big") + req[at + 24:]
        return req

    def reply(self, reply):
        """(component_id, sk) of a reply on the TLS path."""
        if not self.wire:
            return reply[:16], reply[16:]
        f = wire.SiteComponentReply.decode(reply)
        return f["component_id"], f["sk"]

    def open_ticket(self, site, payload, bind):
        """The site opens a ticket with the key of its own chain (7.3). Returns the facts."""
        if not self.wire:
            k_c, ticket, rest = payload[:32], payload[32:191], payload[191:227]
            head = ticket[:43]
            g, e = int.from_bytes(head[19:23], "big"), int.from_bytes(head[23:27], "big")
            tk = site._tk(self.cid, g, e)
            body = mc.unseal(mc.derive(tk, mc.L("MC1 tkt") + head[27:43]), mc.Z12, head, ticket[43:])
            return dict(g=g, e=e, k_c=body[:32] == k_c, bind=body[32:64] == bind, same=body[64:] == rest,
                        since=int.from_bytes(payload[231:235], "big"),
                        device_level=rest[0], site_level=rest[8],
                        site_alts=int.from_bytes(rest[10:12], "big"),
                        life=int.from_bytes(rest[28:36], "big") - int.from_bytes(rest[20:28], "big"),
                        issued=int.from_bytes(rest[20:28], "big"))
        p = wire.decode_response_payload(3, payload)
        t = p["Ticket"]
        tk = site._tk(self.cid, t["g"], t["E"])
        body = wire.open_ticket(tk, wire.Ticket.encode(t))
        assert (t["centre_id"], t["site_id"]) == (1, site.site_id)
        # The centre holds a record for every site it serves, so a ticket names its version
        # (7.3). The unmodified model has no record without layer 5 and writes zero: the
        # version is compared between ref and http, and in the flows of layer 5.
        assert p["record_version"] == 1
        fields = ("device_claim", "site_claim", "policy_version", "issued_at", "expires_at")
        return dict(g=t["g"], e=t["E"], k_c=body["k_c"] == p["k_c"], bind=body["bind"] == bind,
                    same=all(body[k] == p[k] for k in fields), since=p["E_eff"],
                    device_level=p["device_claim"]["level"], site_level=p["site_claim"]["level"],
                    site_alts=p["site_claim"]["kex_alts"], life=p["expires_at"] - p["issued_at"],
                    issued=p["issued_at"])


class Local(World):
    """A centre in this process: the model's own, or the model on the wire."""

    def issue(self, enrol, seed, channel=2, subtype=1, kex=255, level=2, life=None):
        self.c.issue(enrol, seed, channel=channel, subtype=subtype, kex=kex, level=level, life=life)

    def issue_request(self):
        """The payload of an issue request (`req_type` 2), whole enough to be read."""
        if not self.wire:
            return b""
        record = dict(sig_alg=3, introducer_id=rand(16), channel=2, subtype=1, expires_at=Env.now + 600,
                      m=1, centres=[dict(centre_id=1)], n=1,
                      entries=[dict(enrol_id=rand(16), commitments=[dict(C=rand(32))])])
        return wire.encode_request_payload(2, dict(IssueRecord=record, issue_sig=bytes(wire.SIG_LEN[3]),
                                                   seeds=[dict(s=rand(32))]))

    def deliver(self, kind, message, kex):
        if kind == "revoke":
            return self.c.handle_revoke(message)
        if kind == "activate":
            return self.c.handle_activate(message)
        if kind == "exchange":
            return self.c.handle_exchange(message)
        if kind == "site_activate":
            return self.c.handle_site_activate(message)
        return self.c.handle_site_component_request(message, kex=kex)


class Pure(Local):
    name, wire = "pure", False

    def __init__(self, seed, server):
        super().__init__(seed)
        self.c = mc.Centre(1)

    def register(self, site, operators):
        self.c.register_site(site.site_id, site.identity, operators=operators)


class Ref(Local):
    name = "ref"

    def __init__(self, seed, server):
        super().__init__(seed)
        self.server, self.cert_id = server, server.cert_id
        self.c = WireCentre(1, CentreStream(seed + b"/centre"), server.verify)

    def register(self, site, operators):
        self.c.register_site(site.site_id, (SITE_NAME, self.cert_id), operators=operators)
        self.c.sites[site.site_id]["record_version"] = 1     # the record the centre under test is given

    def centre_state(self):
        self.c._lapse()                                  # what time alone removes (6.2, 6.4, 6.8)
        accounts = {}
        for acct, a in self.c.accounts.items():
            if a["status"] == "closed":
                accounts[acct.hex()] = dict(status="closed", ck=None)    # the chain key is erased (6.5)
            else:
                accounts[acct.hex()] = dict(n=a["n"], ck=a["CK"].hex(), status=a["status"], claim=a["claim"])
        sites = {}
        for sid, st in self.c.sites.items():
            st = copy.deepcopy(st)
            if st["SC"] is not None:
                mc.step_site_chain(st, sid, Env.now // EPOCH)
            ch = st["change"]
            sites[sid.hex()] = dict(
                g=st["g"], epoch=st["E"], sc=st["SC"].hex() if st["SC"] else None, claim=st["claim"],
                comps=len(st["comps"]), pending=st["pending"] is not None,
                fails=st["pending"]["fails"] if st["pending"] else None,
                change=dict(g=ch["g"], e_eff=ch["E_eff"], claim=ch["claim"]) if ch else None,
                since=st["since"].get(st["g"]),
                accepted=dict(g=st["accepted"][0], e_eff=st["accepted"][1], component=st["accepted"][2].hex())
                if st.get("accepted") else None)
        return dict(accounts=accounts, sites=sites)


class Http(World):
    name = "http"
    issue_request = Local.issue_request

    def __init__(self, seed, server):
        super().__init__(seed)
        self.server, self.cert_id = server, server.cert_id
        server.control("reset", seed=(seed + b"/centre").hex(), now=Env.now)
        self.clock = Env.now

    def sync(self):
        if self.clock != Env.now:
            self.server.control("clock", now=Env.now)
            self.clock = Env.now

    def issue(self, enrol, seed, channel=2, subtype=1, kex=255, level=2, life=None):
        # The centre works the level out from the channel (9.3). `level` is the model's.
        self.sync()
        out = self.server.control("issue", enrol_id=enrol.hex(), seed=seed.hex(), channel=channel,
                                  subtype=subtype, kex=kex, life=life)
        if out.get("refused"):
            raise Reject("expiry")

    def register(self, site, operators):
        self.sync()
        assert self.server.control("site", name=SITE_NAME)["site_id"] == site.site_id.hex()
        self.server.control("operators", site_id=site.site_id.hex(), accounts=[a.hex() for a in operators])

    def deliver(self, kind, message, kex):
        self.sync()
        body = self.server.post(message, kex)
        if body == REFUSED:
            raise Reject("refused")
        return body

    def centre_state(self):
        self.sync()
        state = self.server.control("state")
        for row in state["accounts"].values():
            if row["status"] == "closed":
                for k in ("n", "claim"):
                    del row[k]
        return state


# ------------------------------------------------------------------------------ helpers of a flow

CHANNEL = {3: (1, 0, 255), 2: (2, 1, 255), 1: (3, 0, 1)}     # the channel that earns each level (9.3)


def flip(message):
    return message[:-1] + bytes([message[-1] ^ 1])


def new_component(w, level=2):
    enrol, seed = rand(16), rand(32)
    channel, subtype, kex = CHANNEL[level]
    w.issue(enrol, seed, channel=channel, subtype=subtype, kex=kex, level=level)
    return enrol, seed, bytes([channel, subtype, kex])


def user(w, level=2):
    dev = w.device()
    enrol, seed, obs = new_component(w, level)
    dev.activate_finish(w.cid, w.send("activate", dev.activate_begin(w.cid, enrol, seed, obs)))
    return dev


def exchange(w, dev, rtype=0, payload=b""):
    return dev.response(w.cid, w.send("exchange", dev.request(w.cid, rtype, payload)))


def add(w, dev, enrol, seed, obs):
    return dev.response(w.cid, w.send("exchange", dev.add_component_request(w.cid, enrol, seed, obs)))[0]


def level(dev):
    return dev.assoc[World.cid]["claim"][0]


def alts(dev):
    """`kex_alts` of the claim the centre last sent: the same two bytes in both layouts."""
    return int.from_bytes(dev.assoc[World.cid]["claim"][2:4], "big")


def activated_on(dev):
    """The day the device's newest component record names."""
    return int.from_bytes(dev.assoc[World.cid]["comps"][-1][0][-4:], "big")


TRANSFER = b"\x04\x00\xff"                      # what a new device observes of a transfer (6.7)


def transfer(w, old, close_old):
    """The old device asks its centre for a transfer component: the status, and the component."""
    enrol, t = rand(16), rand(32)
    status = exchange(w, old, 5, enrol + t + bytes([close_old]))[0]
    return status, enrol, t


def claim(w, old, enrol, t):
    """A new device activates a transfer component. The old one tells it what its records
    supported (9.3)."""
    new = w.device()
    req = new.activate_begin(w.cid, enrol, t, TRANSFER, source=old.supports(w.cid))
    new.activate_finish(w.cid, w.send("activate", req))
    return new


def site_world(w, n_ops=2, op_level=3):
    ops = [user(w, op_level) for _ in range(n_ops)]
    site = w.site()
    w.register(site, [op.assoc[w.cid]["acct"] for op in ops])
    return site, ops


def fetch(w, op, site):
    """An operator asks for a site component in the centre channel: (id, secret), or the status."""
    status, payload = exchange(w, op, 4, site.site_id)
    return (payload[:16], payload[16:48]) if status == 0 else status


def status_of(fetched):
    return 0 if isinstance(fetched, tuple) else fetched


def activate_site(w, site, comp, sk, path=2, hop=1, kex=255):
    site.component_finish(w.cid, w.send("site_activate",
                                        site.component_begin(w.cid, comp, sk, path=path, hop=hop, kex=kex)))


def add_site_component(w, site, op, hop=1, kex=255):
    comp, sk = fetch(w, op, site)
    activate_site(w, site, comp, sk, hop=hop, kex=kex)


def tls_component(w, site, kex=1):
    return w.reply(w.send("site_component", site.component_request(w.cid), kex=kex))


def ticket(w, dev, site):
    """A ticket for the site, opened by the site: the status, or the facts of the ticket."""
    bind = rand(32)
    status, payload = exchange(w, dev, 3, site.site_id + bind)
    if status != 0:
        return status
    t = w.open_ticket(site, payload, bind)
    assert t.pop("issued") == Env.now
    return t


# ------------------------------------------------------------------------------ flows

def f_activate_and_ratchet(w):
    """6.4, 6.8: activate, then three exchanges."""
    d = user(w)
    return [exchange(w, d)[0] for _ in range(3)] + [level(d)]


def f_activation_levels(w):
    """6.4, 9.3: a direct component is level 3, an optical one level 2."""
    return [level(user(w, 3)), level(user(w, 2))]


def f_activation_response_lost(w):
    """6.4: the response is lost. The stored request is resent and gets the same response."""
    d = w.device()
    enrol, seed, obs = new_component(w)
    r1 = w.send("activate", d.activate_begin(w.cid, enrol, seed, obs))
    Env.now += 3600
    r2 = w.send("activate", d.activate_begin(w.cid, enrol, seed, obs))
    r3 = w.send("activate", d.activate_begin(w.cid, enrol, seed, obs))
    d.activate_finish(w.cid, r3)
    return [r1 == r2 == r3, exchange(w, d)[0]]


def f_activation_two_wrong_tags(w):
    """6.4: two failed attempts leave the entry usable."""
    d = w.device()
    enrol, seed, obs = new_component(w)
    req = d.activate_begin(w.cid, enrol, seed, obs)
    facts = [w.refused("activate", flip(req)), w.refused("activate", flip(req))]
    d.activate_finish(w.cid, w.send("activate", req))
    return facts + [exchange(w, d)[0]]


def f_activation_three_wrong_tags(w):
    """6.4: the third failed attempt voids the entry."""
    d = w.device()
    enrol, seed, obs = new_component(w)
    req = d.activate_begin(w.cid, enrol, seed, obs)
    return [w.refused("activate", flip(req)) for _ in range(3)] + [w.refused("activate", req)]


def f_activation_wrong_seed(w):
    """6.4: a tag made with another seed. Three of them void the entry for its owner."""
    enrol, seed, obs = new_component(w)
    facts = []
    for _ in range(3):
        facts.append(w.refused("activate", w.device().activate_begin(w.cid, enrol, rand(32), obs)))
    return facts + [w.refused("activate", w.device().activate_begin(w.cid, enrol, seed, obs))]


def f_activation_observed(w):
    """6.4: observed values that differ from the record are refused, and not counted."""
    enrol, seed, obs = new_component(w)
    facts = []
    for lie in (b"\x02\x02\xff", b"\x01\x00\xff", b"\x03\x00\x01", b"\x02\x03\xff"):
        facts.append(w.refused("activate", w.device().activate_begin(w.cid, enrol, seed, lie)))
    d = w.device()
    d.activate_finish(w.cid, w.send("activate", d.activate_begin(w.cid, enrol, seed, obs)))
    return facts + [exchange(w, d)[0]]


def f_activation_unknown_and_used(w):
    """6.4: an entry the centre does not hold, and a second claimant for a used one."""
    stranger = w.device()
    facts = [w.refused("activate", stranger.activate_begin(w.cid, rand(16), rand(32)))]
    d = w.device()
    enrol, seed, obs = new_component(w)
    d.activate_finish(w.cid, w.send("activate", d.activate_begin(w.cid, enrol, seed, obs)))
    facts.append(w.refused("activate", w.device().activate_begin(w.cid, enrol, seed, obs)))
    return facts + [exchange(w, d)[0]]


def f_exchange_response_lost(w):
    """6.8: a lost response. The same request gets the same bytes, and nothing moves twice."""
    d = user(w)
    r1 = w.send("exchange", d.request(w.cid, 0))
    r2 = w.send("exchange", d.request(w.cid, 0))
    Env.now += 5000
    r3 = w.send("exchange", d.request(w.cid, 0))
    status = d.response(w.cid, r3)[0]
    return [r1 == r2 == r3, status, exchange(w, d)[0], d.assoc[w.cid]["n"]]


def f_exchange_counters(w):
    """6.8: a counter that is neither the centre's nor the one before is refused."""
    d = user(w)
    old = d.request(w.cid, 0)
    d.response(w.cid, w.send("exchange", old))
    exchange(w, d)
    facts = [w.refused("exchange", old)]
    a = d.assoc[w.cid]
    req = d.request(w.cid, 0)
    facts.append(w.refused("exchange", w.forge(req, n=a["n"] + 1)))
    facts.append(w.refused("exchange", w.forge(req, n=a["n"] + 2 ** 40)))
    return facts + [d.response(w.cid, w.send("exchange", req))[0], exchange(w, d)[0], a["n"]]


def f_exchange_does_not_open(w):
    """6.8: a request that does not open, and one for an account the centre does not hold."""
    d = user(w)
    req = d.request(w.cid, 0)
    facts = [w.refused("exchange", flip(req))]
    facts.append(d.response(w.cid, w.send("exchange", req))[0])
    req = d.request(w.cid, 0)
    facts.append(w.refused("exchange", w.forge(req, acct=rand(16))))
    return facts + [d.response(w.cid, w.send("exchange", req))[0], exchange(w, d)[0]]


def f_exchange_malformed_payload(w):
    """12.2, 12.6: a request that opens and is not what its row lists gets status 4."""
    d = user(w)
    return [exchange(w, d, 3, b"short")[0], exchange(w, d, 4, b"")[0], exchange(w, d, 1, bytes(82))[0],
            exchange(w, d)[0], d.assoc[w.cid]["n"]]


def f_add_component(w):
    """6.6: a second optical component, then a direct one. The chain key is the combination."""
    d = user(w, 2)
    facts = [add(w, d, *new_component(w, 2)), level(d)]
    facts += [add(w, d, *new_component(w, 3)), level(d)]
    return facts + [exchange(w, d)[0], d.assoc[w.cid]["n"]]


def f_add_wrong_tag(w):
    """6.6: a wrong tag is an authenticated refusal, status 4, counted against the component."""
    d = user(w)
    enrol, seed, obs = new_component(w)
    facts = [add(w, d, enrol, rand(32), obs) for _ in range(3)]
    return facts + [add(w, d, enrol, seed, obs), exchange(w, d)[0], level(d)]


def f_add_two_wrong_tags(w):
    """6.6: two wrong tags, and the component can still be added."""
    d = user(w)
    enrol, seed, obs = new_component(w, 3)
    facts = [add(w, d, enrol, rand(32), obs) for _ in range(2)]
    return facts + [add(w, d, enrol, seed, obs), level(d), exchange(w, d)[0]]


def f_add_response_lost(w):
    """6.6, 6.8: the response to an add is lost and asked for again."""
    d = user(w)
    enrol, seed, obs = new_component(w, 3)
    r1 = w.send("exchange", d.add_component_request(w.cid, enrol, seed, obs))
    r2 = w.send("exchange", d.add_component_request(w.cid, enrol, seed, obs))
    status = d.response(w.cid, r2)[0]
    return [r1 == r2, status, level(d), exchange(w, d)[0]]


def f_add_observed_and_unknown(w):
    """6.6: observed values that differ, an unknown component and a used one are each status 4."""
    d = user(w)
    enrol, seed, obs = new_component(w)
    facts = [add(w, d, enrol, seed, b"\x02\x02\xff") for _ in range(4)]
    facts.append(add(w, d, rand(16), rand(32), obs))
    facts.append(add(w, d, enrol, seed, obs))
    facts.append(add(w, d, enrol, seed, obs))
    return facts + [exchange(w, d)[0], level(d)]


def f_site_first_over_tls(w):
    """6.10: a first component over TLS, and tickets before and after."""
    site, _ = site_world(w, 0)
    d = user(w)
    facts = [ticket(w, d, site)]
    comp, sk = tls_component(w, site, kex=1)
    activate_site(w, site, comp, sk, path=1, hop=3, kex=1)
    facts.append(ticket(w, d, site))
    Env.now += 3 * EPOCH + 17
    return facts + [ticket(w, d, site)]


def f_site_tls_reply_lost(w):
    """6.10: the reply on the TLS path is lost. A retry gets it again, over the same exchange."""
    site, _ = site_world(w, 0)
    req = site.component_request(w.cid)
    r1 = w.send("site_component", req, kex=1)
    facts = [w.refused("site_component", req, kex=0)]
    Env.now += 900
    r2 = w.send("site_component", req, kex=1)
    comp, sk = w.reply(r2)
    activate_site(w, site, comp, sk, path=1, hop=3, kex=1)
    facts += [r1 == r2, w.refused("site_component", req, kex=1)]
    Env.now += 30 * 86400
    return facts + [w.refused("site_component", req, kex=1), ticket(w, user(w), site)]


def f_site_tls_refusals(w):
    """6.10: a request too old, too new, or badly signed. Then one at a time, and expiry."""
    site, ops = site_world(w, 1)
    facts = []
    for skew in (-301, 301):
        site.skew = skew
        facts.append(w.refused("site_component", site.component_request(w.cid), kex=1))
    site.skew = 0
    good = site.component_request(w.cid)
    facts.append(w.refused("site_component", flip(good), kex=1))
    w.send("site_component", good, kex=1)
    facts.append(w.refused("site_component", site.component_request(w.cid), kex=1))
    facts.append(fetch(w, ops[0], site))
    Env.now += COMPONENT_LIFE + 1
    facts.append(w.refused("site_component", good, kex=1))
    comp, sk = fetch(w, ops[0], site)
    activate_site(w, site, comp, sk)
    return facts + [ticket(w, ops[0], site)]


def f_site_tls_expired_component(w):
    """6.10: an unused component expires after 3,600 seconds, wherever it is looked at."""
    site, _ = site_world(w, 0)
    comp, sk = tls_component(w, site)
    req = site.component_begin(w.cid, comp, sk, path=1, hop=3, kex=1)
    Env.now += COMPONENT_LIFE + 1
    facts = [w.refused("site_activate", req)]
    site.component_abandon(w.cid)
    comp, sk = tls_component(w, site, kex=0)
    activate_site(w, site, comp, sk, path=1, hop=3, kex=0)
    return facts + [ticket(w, user(w), site)]


def f_site_activation_wrong_tag(w):
    """6.10: three wrong tags void a site component."""
    site, ops = site_world(w, 1)
    comp, sk = fetch(w, ops[0], site)
    req = site.component_begin(w.cid, comp, sk, path=2, hop=1)
    facts = [w.refused("site_activate", flip(req)) for _ in range(3)]
    facts.append(w.refused("site_activate", req))
    site.component_abandon(w.cid)
    add_site_component(w, site, ops[0])
    return facts + [ticket(w, ops[0], site)]


def f_site_activation_response_lost(w):
    """6.10: an identical activation request gets the identical response, however late."""
    site, ops = site_world(w, 1)
    comp, sk = fetch(w, ops[0], site)
    r1 = w.send("site_activate", site.component_begin(w.cid, comp, sk, path=2, hop=1))
    Env.now += 30 * 86400
    r2 = w.send("site_activate", site.component_begin(w.cid, comp, sk, path=2, hop=1))
    site.component_finish(w.cid, r2)
    return [r1 == r2, ticket(w, ops[0], site)]


def f_site_observed(w):
    """6.10: on the TLS path the site must report the key exchange truly. Not counted."""
    site, _ = site_world(w, 0)
    comp, sk = tls_component(w, site, kex=1)
    facts = []
    for path, hop, kex in ((1, 3, 0), (2, 1, 255), (1, 3, 15), (2, 2, 1)):
        # The report is made by a site that holds no request of its own for the component, so
        # it is told when the component was asked for (`held_request`).
        liar = w.site()
        facts.append(w.refused("site_activate", liar.component_begin(w.cid, comp, sk, path=path, hop=hop, kex=kex,
                                                                     asked=Env.now)))
    w.sites = [site]
    activate_site(w, site, comp, sk, path=1, hop=3, kex=1)
    return facts + [ticket(w, user(w), site)]


def f_relay_first_component(w):
    """6.10, 12.6: an operator carries a first component to a console."""
    site, ops = site_world(w, 2, 3)
    stranger = user(w, 3)
    facts = [fetch(w, stranger, site), exchange(w, stranger, 4, bytes(16))[0]]
    comp, sk = fetch(w, ops[0], site)
    facts.append(fetch(w, ops[1], site))
    activate_site(w, site, comp, sk)
    return facts + [ticket(w, stranger, site)]


def f_relay_operator_levels(w):
    """9.3: an operator whose own leg is level 2 makes the site level 2. Two do not make 3."""
    site, ops = site_world(w, 2, 2)
    add_site_component(w, site, ops[0])
    facts = [ticket(w, ops[0], site)]
    add_site_component(w, site, ops[1])
    Env.now += 2 * EPOCH
    return facts + [ticket(w, ops[0], site)]


def f_relay_over_ssh(w):
    """9.3: a component relayed over SSH is level 1, and its key exchange is recorded."""
    site, ops = site_world(w, 1, 3)
    add_site_component(w, site, ops[0], hop=2, kex=4)
    return [ticket(w, ops[0], site)]


def f_generation_change(w):
    """6.10: a later component takes effect two epochs on. Two level 3 operators make level 3."""
    site, ops = site_world(w)
    add_site_component(w, site, ops[0])
    d = user(w)
    e0 = Env.now // EPOCH
    add_site_component(w, site, ops[1])
    facts = [fetch(w, ops[0], site)]
    Env.now = (e0 + 2) * EPOCH - 10
    facts.append(ticket(w, d, site))
    Env.now = (e0 + 2) * EPOCH + 5
    facts.append(ticket(w, d, site))
    return facts + [status_of(fetch(w, ops[0], site))]


def f_three_generations(w):
    """6.10: three later components, each taking effect in its turn."""
    site, ops = site_world(w)
    add_site_component(w, site, ops[0])
    d, facts = user(w), []
    for i in range(3):
        add_site_component(w, site, ops[i % 2], hop=1 + i % 2, kex=255 if i % 2 == 0 else 3)
        Env.now += 2 * EPOCH + 7
        facts.append(ticket(w, d, site))
    return facts


def f_same_operator_twice(w):
    """9.3: the same operator twice does not make level 3."""
    site, ops = site_world(w, 1, 3)
    add_site_component(w, site, ops[0])
    add_site_component(w, site, ops[0])
    Env.now += 2 * EPOCH
    return [ticket(w, ops[0], site)]


def f_site_auth(w):
    """6.10: a later component needs the chain key. Two failures, and the site still can."""
    site, ops = site_world(w)
    add_site_component(w, site, ops[0])
    comp, sk = fetch(w, ops[1], site)
    facts = []
    thief = w.site()
    thief.centres[w.cid] = dict(site.centres[w.cid], SC=rand(32), act=None)
    facts.append(w.refused("site_activate", thief.component_begin(w.cid, comp, sk, path=2, hop=1)))
    fresh = w.site()                                  # or posing as a site with no association
    facts.append(w.refused("site_activate", fresh.component_begin(w.cid, comp, sk, path=2, hop=1)))
    w.sites = [site]
    activate_site(w, site, comp, sk)
    Env.now += 2 * EPOCH
    return facts + [ticket(w, ops[0], site)]


def f_site_auth_three_failures(w):
    """6.10: three failures of site_auth void the component."""
    site, ops = site_world(w)
    add_site_component(w, site, ops[0])
    comp, sk = fetch(w, ops[1], site)
    facts = []
    for _ in range(3):
        thief = w.site()
        thief.centres[w.cid] = dict(site.centres[w.cid], SC=rand(32), act=None)
        facts.append(w.refused("site_activate", thief.component_begin(w.cid, comp, sk, path=2, hop=1)))
    w.sites = [site]
    facts.append(w.refused("site_activate", site.component_begin(w.cid, comp, sk, path=2, hop=1)))
    site.component_abandon(w.cid)
    return facts + [status_of(fetch(w, ops[0], site)), ticket(w, ops[1], site)]


def f_epoch_boundary(w):
    """6.10: a request that names a past epoch is refused and never counted. A rebuilt one works."""
    site, ops = site_world(w)
    add_site_component(w, site, ops[0])
    boundary = (Env.now // EPOCH + 1) * EPOCH
    Env.now = boundary - 1
    comp, sk = fetch(w, ops[1], site)
    req = site.component_begin(w.cid, comp, sk, path=2, hop=1)
    Env.now = boundary + 1
    facts = [w.refused("site_activate", req) for _ in range(5)]
    req2 = site.component_begin(w.cid, comp, sk, path=2, hop=1, rebuild=True)
    facts.append(req2 != req)
    site.component_finish(w.cid, w.send("site_activate", req2))
    Env.now += 2 * EPOCH
    return facts + [ticket(w, ops[0], site)]


def f_epoch_order_of_checks(w):
    """6.10: a forged tag is counted, a stale epoch with the right secret is not."""
    site, ops = site_world(w)
    add_site_component(w, site, ops[0])
    boundary = (Env.now // EPOCH + 1) * EPOCH
    Env.now = boundary - 1
    comp, sk = fetch(w, ops[1], site)
    req = site.component_begin(w.cid, comp, sk, path=2, hop=1)
    Env.now = boundary + 1
    facts = [w.refused("site_activate", flip(req))]
    facts += [w.refused("site_activate", req) for _ in range(5)]
    return facts


def f_epoch_next(w):
    """6.10: a site whose clock is ahead names the centre's next epoch, and is accepted."""
    site, ops = site_world(w)
    add_site_component(w, site, ops[0])
    boundary = (Env.now // EPOCH + 1) * EPOCH
    site.skew = 2
    Env.now = boundary - 1
    comp, sk = fetch(w, ops[1], site)
    activate_site(w, site, comp, sk)
    Env.now += 3 * EPOCH + 60
    return [ticket(w, ops[0], site)]


def f_rebuilt_request(w):
    """6.10: a site that builds a second request keeps the first. The centre may accept either."""
    site, ops = site_world(w)
    add_site_component(w, site, ops[0])
    boundary = (Env.now // EPOCH + 1) * EPOCH
    site.skew = 5
    Env.now = boundary - 10
    comp, sk = fetch(w, ops[1], site)
    req1 = site.component_begin(w.cid, comp, sk, path=2, hop=1)
    facts = [site.component_begin(w.cid, comp, sk, path=2, hop=1, rebuild=True) == req1]
    Env.now = boundary - 3
    req2 = site.component_begin(w.cid, comp, sk, path=2, hop=1, rebuild=True)
    facts.append(req2 != req1)
    w.send("site_activate", req1)                      # the delayed one arrives first, and is lost
    facts.append(w.refused("site_activate", req2))
    facts.append(site.component_retry(w.cid, lambda r: w.send("site_activate", r)))
    Env.now += 3 * EPOCH + 60
    return facts + [ticket(w, ops[0], site)]


def late_response(hours):
    def flow(w):
        site, ops = site_world(w)
        add_site_component(w, site, ops[0])
        d = user(w)
        exchange(w, d)                                 # a pending account lasts 24 hours (6.4)
        comp, sk = fetch(w, ops[1], site)
        req = site.component_begin(w.cid, comp, sk, path=2, hop=1)
        w.send("site_activate", req)                   # the response is lost
        Env.now += hours * EPOCH
        bind = rand(32)
        status, payload = exchange(w, d, 3, site.site_id + bind)
        try:
            w.open_ticket(site, payload, bind)         # the centre has moved on, the site has not
            facts = [status, "the site opens it"]
        except Reject:
            facts = [status, "the site cannot open it"]
        site.component_finish(w.cid, w.send("site_activate", req))
        return facts + [ticket(w, d, site)]
    flow.__name__ = "f_late_activation_response_%dh" % hours
    flow.__doc__ = "6.10: the response to a later component arrives %d hours on, after it took effect." % hours
    return flow


def f_ticket_no_association(w):
    """7.3: an unknown site, and a site with no association yet, are status 2."""
    site, _ = site_world(w, 0)
    d = user(w)
    return [exchange(w, d, 3, rand(16) + rand(32))[0], ticket(w, d, site), exchange(w, d)[0]]


def f_two_devices_one_site(w):
    """7.3: tickets for two devices of different levels, across an epoch."""
    site, ops = site_world(w, 1, 3)
    add_site_component(w, site, ops[0])
    a, b = user(w, 2), user(w, 3)
    facts = [ticket(w, a, site), ticket(w, b, site)]
    Env.now += EPOCH
    return facts + [ticket(w, a, site), ticket(w, b, site), ticket(w, a, site)]


def f_activation_repeat_ends_at_first_exchange(w):
    """6.4: an identical request gets the identical response only while the account is pending."""
    d = w.device()
    enrol, seed, obs = new_component(w)
    req = d.activate_begin(w.cid, enrol, seed, obs)
    first = w.send("activate", req)
    facts = [w.send("activate", req) == first]
    d.activate_finish(w.cid, first)
    exchange(w, d)
    return facts + [w.refused("activate", req), exchange(w, d)[0]]


def f_pending_account_lapses(w):
    """6.4: a pending account is deleted after 24 hours, and the response kept for it."""
    d = w.device()
    enrol, seed, obs = new_component(w)
    req = d.activate_begin(w.cid, enrol, seed, obs)
    first = w.send("activate", req)
    d.activate_finish(w.cid, first)
    Env.now += 86400
    facts = [w.send("activate", req) == first]         # its last second
    Env.now += 1
    return facts + [w.refused("activate", req), w.refused("exchange", d.request(w.cid, 0))]


def f_network_component(w):
    """9.3: a network component is level 1, and the claim has the bit of the exchange it rode on."""
    d = user(w, 1)
    facts = [level(d), alts(d), exchange(w, d)[0]]
    facts += [add(w, d, *new_component(w, 2)), level(d), alts(d)]
    e = user(w, 2)
    return facts + [add(w, e, *new_component(w, 1)), level(e), alts(e)]


def f_activated_on(w):
    """6.1: `activated_on` is the day of activation, which may be after the day of issue."""
    Env.now = 20834 * 86400 - 10
    d = w.device()
    enrol, seed, obs = new_component(w)
    Env.now += 20
    d.activate_finish(w.cid, w.send("activate", d.activate_begin(w.cid, enrol, seed, obs)))
    return [activated_on(d), exchange(w, d)[0]]


def f_component_lives(w):
    """6.2: a component shown just in time waits 600 seconds. A batch waits as its record says."""
    facts = []
    for subtype, life in ((1, 601), (2, 30 * 86400 + 1), (3, 30 * 86400 + 1)):
        try:
            w.issue(rand(16), rand(32), channel=2, subtype=subtype, life=life)
            facts.append("issued")
        except Reject:
            facts.append("refused")
    shown, late = new_component(w), new_component(w)
    batch, short = (rand(16), rand(32)), (rand(16), rand(32))
    w.issue(*batch, channel=2, subtype=2)
    w.issue(*short, channel=2, subtype=2, life=3 * 86400)
    Env.now += 600
    d = w.device()
    d.activate_finish(w.cid, w.send("activate", d.activate_begin(w.cid, *shown)))    # its last second
    Env.now += 1
    facts.append(w.refused("activate", w.device().activate_begin(w.cid, *late)))
    facts.append(add(w, d, *late))                    # nor can it be added
    Env.now += 3 * 86400 - 601
    e = w.device()
    e.activate_finish(w.cid, w.send("activate", e.activate_begin(w.cid, *short, b"\x02\x02\xff")))
    facts.append(exchange(w, e)[0])
    Env.now += 27 * 86400
    facts.append(add(w, e, *batch, b"\x02\x02\xff"))  # thirty days, to the second
    late_batch = (rand(16), rand(32))
    w.issue(*late_batch, channel=2, subtype=2)
    Env.now += 30 * 86400 + 1
    facts.append(add(w, e, *late_batch, b"\x02\x02\xff"))
    return facts + [exchange(w, e)[0], level(e)]


def f_transfer_closes_old(w):
    """6.7: a new device takes the account over. Its first exchange closes the old one."""
    old = user(w, 3)
    status, enrol, t = transfer(w, old, 1)
    new = claim(w, old, enrol, t)
    facts = [status, level(new), exchange(w, old)[0]]  # the old one answers until then
    facts.append(exchange(w, new)[0])
    facts.append(w.refused("exchange", old.request(w.cid, 0)))
    return facts + [exchange(w, new)[0], level(new)]


def f_transfer_keeps_old(w):
    """6.7: a transfer that was not asked to close the old account leaves it. A second move."""
    old = user(w, 1)
    status, enrol, t = transfer(w, old, 0)
    new = claim(w, old, enrol, t)
    facts = [status, exchange(w, new)[0], exchange(w, old)[0], level(new), alts(new)]
    status, enrol, t = transfer(w, new, 1)             # and on to a third device
    third = claim(w, new, enrol, t)
    facts += [status, exchange(w, third)[0], level(third), alts(third)]
    return facts + [w.refused("exchange", new.request(w.cid, 0)), exchange(w, old)[0]]


def f_transfer_expires(w):
    """6.2, 6.7: a transfer waits 600 seconds. Three wrong tags void it."""
    old = user(w)
    _, enrol, t = transfer(w, old, 1)
    Env.now += 601
    facts = [w.refused("activate", w.device().activate_begin(w.cid, enrol, t, TRANSFER))]
    _, enrol, t = transfer(w, old, 1)
    for _ in range(3):
        facts.append(w.refused("activate", w.device().activate_begin(w.cid, enrol, rand(32), TRANSFER)))
    facts.append(w.refused("activate", w.device().activate_begin(w.cid, enrol, t, TRANSFER)))
    _, enrol, t = transfer(w, old, 1)
    facts.append(w.refused("activate", w.device().activate_begin(w.cid, enrol, t, b"\x02\x01\xff")))
    return facts + [exchange(w, old)[0]]


def f_transfer_dies_with_source(w):
    """6.7: closing an account ends a transfer nobody has finished. A finished one stands alone."""
    old = user(w)
    _, enrol, t = transfer(w, old, 0)
    done = claim(w, old, enrol, t)
    exchange(w, done)                                  # past its first exchange
    _, enrol_a, t_a = transfer(w, old, 1)              # never claimed
    _, enrol_b, t_b = transfer(w, old, 1)
    half = claim(w, old, enrol_b, t_b)                 # claimed, and no exchange yet
    bystander = w.device()
    late, seed, obs = new_component(w)
    bystander.activate_finish(w.cid, w.send("activate", bystander.activate_begin(w.cid, late, seed, obs)))
    w.send("revoke", old.revoke_request(w.cid))
    facts = [w.refused("activate", w.device().activate_begin(w.cid, enrol_a, t_a, TRANSFER))]
    facts.append(w.refused("exchange", half.request(w.cid, 0)))
    facts.append(w.refused("exchange", old.request(w.cid, 0)))
    return facts + [exchange(w, done)[0], exchange(w, bystander)[0]]


def f_revoke(w):
    """6.5: the revocation secret closes the account. Every revoke request is answered with nothing."""
    d, other = user(w), user(w)
    exchange(w, d)
    good = d.revoke_request(w.cid)
    facts = [w.send("revoke", flip(good)) == b"", exchange(w, d)[0]]      # another secret
    facts.append(w.send("revoke", w.forge(good, acct=rand(16))) == b"")   # an account nobody holds
    facts.append(w.send("revoke", good[:-1]) == b"")                      # not a revoke request at all
    facts.append(exchange(w, d)[0])
    facts.append(w.send("revoke", good) == b"")
    facts.append(w.refused("exchange", d.request(w.cid, 0)))
    facts.append(w.send("revoke", good) == b"")                           # again: the same nothing
    return facts + [exchange(w, other)[0]]


def f_rotate(w):
    """6.5: a new revocation commitment. The old secret closes nothing once the answer came."""
    d = user(w)
    old = d.revoke_request(w.cid)
    facts = [d.response(w.cid, w.send("exchange", d.rotate_request(w.cid)))[0]]
    w.send("revoke", old)
    facts.append(exchange(w, d)[0])
    facts.append(exchange(w, d, 6, b"short")[0])       # not a commitment
    w.send("revoke", d.revoke_request(w.cid))
    return facts + [w.refused("exchange", d.request(w.cid, 0))]


def f_retire(w):
    """6.8: a retire request closes the account. Its final response is kept for 24 hours."""
    d, other = user(w), user(w)
    exchange(w, d)
    facts = [exchange(w, other, 7, b"x")[0]]           # a retire request carries nothing
    req = d.retire_request(w.cid)
    r1 = w.send("exchange", req)
    Env.now += 86400
    r2 = w.send("exchange", req)
    Env.now += 1
    facts += [r1 == r2, w.refused("exchange", req)]
    facts.append(d.response(w.cid, r1)[0])
    return facts + [w.cid in d.assoc]


def f_not_served(w):
    """6.8: a request type the centre does not serve is status 6, and the device asks no more."""
    d = user(w)
    facts = [exchange(w, d, 2, w.issue_request())[0]]
    try:
        d.request(w.cid, 2, w.issue_request())
        facts.append("asked again")
    except Reject:
        facts.append("not asked again")
    return facts + [exchange(w, d)[0], d.assoc[w.cid]["n"]]


def f_transfer_onto_a_component_held(w):
    """6.7: a transfer that names an `enrol_id` the centre already holds is status 4, and what is held stays."""
    d = user(w)
    enrol, seed, obs = new_component(w)
    facts = [exchange(w, d, 5, enrol + rand(32) + b"\x00")[0]]
    e = w.device()
    e.activate_finish(w.cid, w.send("activate", e.activate_begin(w.cid, enrol, seed, obs)))
    facts += [level(e), exchange(w, e)[0]]
    # The same again for a transfer the centre holds: a second one does not take its place.
    status, new, t = transfer(w, d, 0)
    facts += [status, exchange(w, d, 5, new + rand(32) + b"\x01")[0]]
    n = claim(w, d, new, t)
    return facts + [level(n), exchange(w, n)[0], exchange(w, d)[0]]


def f_request_type_outside_the_table(w):
    """12.1, 6.8: a request type outside the table of 12.6 is malformed, status 4. Status 6 is for a type of the table."""
    d = user(w)
    facts = [exchange(w, d, 10)[0], exchange(w, d, 255)[0], exchange(w, d)[0]]
    facts.append(exchange(w, d, 10)[0])                # the device may ask again: nothing was "not served"
    return facts + [exchange(w, d, 2, w.issue_request())[0], d.assoc[w.cid]["n"]]


def f_first_component_epoch(w):
    """6.10: a first activation is accepted in the epoch it names or the one before. Not counted."""
    site, ops = site_world(w, 1)
    site.skew = -EPOCH
    comp, sk = fetch(w, ops[0], site)
    req = site.component_begin(w.cid, comp, sk, path=2, hop=1)
    facts = [w.refused("site_activate", req) for _ in range(4)]
    site.skew = 0
    req2 = site.component_begin(w.cid, comp, sk, path=2, hop=1, rebuild=True)
    facts.append(req2 != req)
    site.component_finish(w.cid, w.send("site_activate", req2))
    return facts + [ticket(w, ops[0], site)]


def f_first_component_next_epoch(w):
    """6.10: a site whose clock is ahead names the centre's next epoch in a first activation."""
    site, ops = site_world(w, 1)
    Env.now = (Env.now // EPOCH + 1) * EPOCH - 2
    site.skew = 5
    comp, sk = fetch(w, ops[0], site)
    activate_site(w, site, comp, sk)
    Env.now += 3
    facts = [ticket(w, ops[0], site)]
    comp, sk = fetch(w, ops[0], site)                  # and a later one that names an epoch too far on
    liar = w.site()
    liar.centres[w.cid] = dict(site.centres[w.cid], act=None)
    liar.skew = 2 * EPOCH
    facts.append(w.refused("site_activate", liar.component_begin(w.cid, comp, sk, path=2, hop=1)))
    w.sites = [site]
    site.skew = 0
    activate_site(w, site, comp, sk)
    Env.now += 2 * EPOCH
    return facts + [ticket(w, ops[0], site)]


def f_time_of_a_request(w):
    """6.10: a component was asked for when its request was first built. A second request does not move that."""
    site, _ = site_world(w, 0)
    Env.now = (Env.now // EPOCH + 1) * EPOCH + 3289
    first = site.component_request(w.cid)
    held = w.send("site_component", first, kex=1)         # the reply is held up on its way back
    Env.now += EPOCH
    facts = [w.refused("site_component", site.component_request(w.cid), kex=1)]   # the site asks again
    Env.now += EPOCH
    comp, sk = w.reply(held)
    try:
        site.component_begin(w.cid, comp, sk, path=1, hop=3, kex=1, request=first)
        facts.append(None)
    except Reject as e:
        facts.append(str(e))                              # two epochs after the request it answers
    again = site.component_request(w.cid)
    comp, sk = w.reply(w.send("site_component", again, kex=1))
    Env.now += 20
    site.component_request(w.cid)                         # a later request of the site's own, never sent
    req = site.component_begin(w.cid, comp, sk, path=1, hop=3, kex=1, request=again)
    site.component_finish(w.cid, w.send("site_activate", req))
    return facts + [ticket(w, user(w), site)]


def f_component_after_change_took_effect(w):
    """6.10: a new component is refused only while a change is scheduled, by the centre's clock."""
    site, ops = site_world(w)
    add_site_component(w, site, ops[0])
    add_site_component(w, site, ops[1])
    facts = [fetch(w, ops[0], site)]
    Env.now += 2 * EPOCH + 30
    return facts + [status_of(fetch(w, ops[0], site))]


FLOWS = [
    f_activate_and_ratchet, f_activation_levels, f_activation_response_lost, f_activation_two_wrong_tags,
    f_activation_three_wrong_tags, f_activation_wrong_seed, f_activation_observed,
    f_activation_unknown_and_used, f_exchange_response_lost, f_exchange_counters,
    f_exchange_does_not_open, f_exchange_malformed_payload, f_add_component, f_add_wrong_tag,
    f_add_two_wrong_tags, f_add_response_lost, f_add_observed_and_unknown,
    f_site_first_over_tls, f_site_tls_reply_lost, f_site_tls_refusals, f_site_tls_expired_component,
    f_site_activation_wrong_tag, f_site_activation_response_lost, f_site_observed,
    f_relay_first_component, f_relay_operator_levels, f_relay_over_ssh, f_generation_change,
    f_three_generations, f_same_operator_twice, f_site_auth, f_site_auth_three_failures,
    f_epoch_boundary, f_epoch_order_of_checks, f_epoch_next, f_rebuilt_request,
    late_response(2), late_response(3), late_response(50),
    f_ticket_no_association, f_two_devices_one_site,
    f_activation_repeat_ends_at_first_exchange, f_pending_account_lapses, f_network_component,
    f_activated_on, f_component_lives, f_transfer_closes_old, f_transfer_keeps_old, f_transfer_expires,
    f_transfer_dies_with_source, f_transfer_onto_a_component_held, f_revoke, f_rotate, f_retire,
    f_not_served, f_request_type_outside_the_table,
    f_first_component_epoch, f_first_component_next_epoch, f_component_after_change_took_effect,
    f_time_of_a_request,
]


# ------------------------------------------------------------------------------ layer 5

N = SITE_NAME
DAY = 86400
Z64 = bytes(64)


def entry_facts(value, who):
    """A site's entry (10.2), as the model's `l5.parse_entry` reads its 174 bytes. `who` names
    the holder of an identity hash. The two hashes and the component are the centre's own
    values and the model's own, and are not compared as bytes."""
    if value is None:
        return None
    e = l5.parse_entry(value)
    return dict(status=e["status"], version=e["version"], identity=who(e["identity_hash"]),
                validated=e["validated"], method=e["method"], g=e["g"], e_eff=e["e_eff"],
                component=e["component"] != bytes(16),
                pending=None if e["pending"] == bytes(32) else who(e["pending"]),
                pending_from=e["pending_from"])


class Model5:
    """mc.Centre with l5.Publisher, mc.Device and mc.Site: the model, unmodified."""
    name, cid = "model", mc.u16(1)

    def __init__(self, seed, server):
        mc.reset(seed)
        self.c = mc.Centre(1)
        self.pub = l5.Publisher(self.c)
        self.gov = l5.Governance()
        self.pub.learn(self.gov.issue_manifest([], [(self.cid, 1, l5.ACTIVE, self.pub.key)], 0),
                       self.gov.issue_policy())
        self.keys, self.online, self.certs, self.answers, self.requests = {}, {}, {}, {}, {}
        l5.MAX_ANNOUNCED = 0x7FFF

    def allowance(self, most):
        """How many announcements the registry may show. The model's is a constant of its
        module, read when a request arrives, and a flow lowers it to reach it."""
        l5.MAX_ANNOUNCED = most

    def key(self, label):
        return self.keys.setdefault(label, rand(32))

    def who(self, identity_hash):
        return next(label for label, k in self.keys.items() if l5.identity_hash(k) == identity_hash)

    def answer(self, name, key):
        self.answers[name.encode()] = None if key is None else l5.identity_hash(self.key(key))

    def _validate(self, name, identity_hash):
        return l5.HTTPS if self.answers.get(name) == identity_hash else None

    def policy(self, flags):
        self.pub.learn(policy=self.gov.issue_policy(flags=flags))

    def register(self, name, key=None, version=1, purpose=1, certs=False, grants_from=0, issued=None):
        identity, sid = self.key(key or name), l5.site_id_of(name.encode())
        held = []
        if certs:
            online = self.online.setdefault(name, rand(32))
            held = [l5.cert_bytes(identity, sid, 3, online, Env.now - 60, Env.now + 30 * DAY)]
            self.certs[name] = held[0]
        record = l5.record_bytes(sid, version, Env.now if issued is None else issued, name.encode(), identity,
                                 1, 0, 1, 1, 0, 3, 1, grants_from, [l5.cert_id_of(c) for c in held])
        sig = l5.sign(identity, "MC1 site record", record)
        try:
            if purpose == 1:
                self.pub.register(record, sig, held, self._validate)
            else:
                self.pub.replace_identity(record, sig, self._validate)
        except Reject:
            return False
        return True

    def withdraw(self, name, key, pending, pending_from):
        w = l5.withdrawal_bytes(self.key(key), l5.site_id_of(name.encode()),
                                l5.identity_hash(self.key(pending)), pending_from)
        try:
            self.pub.withdraw(w)
        except Reject:
            return False
        return True

    def publish(self, witnesses=()):
        try:
            snap = self.pub.publish(witnesses)
        except Reject:
            return None
        s = l5.parse_snapshot(snap["bytes"])
        before = self.pub.snapshots[-2]["bytes"] if len(self.pub.snapshots) > 1 else None
        return dict(seq=s["seq"], time=s["time"], n=s["n"], manifest=s["manifest_version"],
                    policy=s["policy_version"], chained=s["prev"] == (l5.H(before) if before else Z64))

    def suspend(self, name, suspended=True):
        self.pub.suspend(l5.site_id_of(name.encode()), suspended)

    def entry(self, name):
        sid = l5.site_id_of(name.encode())
        s = l5.parse_snapshot(self.pub.snapshots[-1]["bytes"])
        record, _sig, proof = self.pub.site(sid)
        value = l5.check_proof(s["root"], s["n"], l5.SITES, sid, proof)
        assert (value is None) == (record is None)
        return entry_facts(value, self.who)

    def cert(self, name):
        try:
            return self.pub.cert(l5.cert_id_of(self.certs[name])) == self.certs[name]
        except Reject:
            return False

    # ---- layers 1 to 4, as far as layer 5 touches them
    def device(self):
        d = mc.Device()
        enrol, seed = rand(16), rand(32)
        self.c.issue(enrol, seed, channel=1, subtype=0, kex=255, level=3)
        d.activate_finish(self.cid, self.c.handle_activate(d.activate_begin(self.cid, enrol, seed, b"\x01\x00\xff")))
        return d

    def exchange(self, d, rtype, payload=b""):
        return d.response(self.cid, self.c.handle_exchange(d.request(self.cid, rtype, payload)))

    def grant(self, d, name, key=None, issued=None, not_after=None, centre=1, account=None):
        issued = Env.now if issued is None else issued
        g = l5.grant_bytes(self.key(key or name), l5.site_id_of(name.encode()), mc.u16(centre),
                           (account or d).assoc[self.cid]["acct"], issued,
                           issued + DAY if not_after is None else not_after)
        return self.exchange(d, 9, g)[0]

    def relay(self, d, name):
        status, payload = self.exchange(d, 4, l5.site_id_of(name.encode()))
        return status, ((payload[:16], payload[16:48]) if status == 0 else None)

    def site(self, name):
        s = mc.Site(l5.site_id_of(name.encode()))
        s.identity = self.key(name)
        if name in self.online:
            s.online = (self.online[name], self.certs[name])
        return s

    def tls(self, site, cert=None):
        asked = site.component_request(self.cid, cert_id=cert)       # the site's own refusal to ask is no fact here
        try:
            reply = self.c.handle_site_component_request(asked, kex=1)
        except Reject:
            return None
        self.requests[reply[:16]] = asked                # a reply comes on the connection of its request
        return reply[:16], reply[16:]

    def activate(self, site, comp, path=2, hop=1, kex=255):
        req = site.component_begin(self.cid, comp[0], comp[1], path=path, hop=hop, kex=kex,
                                   request=self.requests.get(comp[0]) if path == 1 else None)
        site.component_finish(self.cid, self.c.handle_site_activate(req))

    def ticket(self, d, name):
        status, payload = self.exchange(d, 3, l5.site_id_of(name.encode()) + rand(32))
        if status != 0:
            return status
        return dict(g=int.from_bytes(payload[51:55], "big"), record_version=int.from_bytes(payload[227:231], "big"),
                    since=int.from_bytes(payload[231:235], "big"))


class Http5:
    """The centre under test, with a governance of test keys and no witnesses."""
    name, cid = "http", mc.u16(1)

    def __init__(self, seed, server, witnesses=()):
        mc.reset(seed)
        self.server, self.clock, self.posts = server, Env.now, 0
        server.control("reset", seed=(seed + b"/centre").hex(), now=Env.now)
        server.control("governance", witnesses=list(witnesses))
        self.hashes, self.cert_ids, self.snaps, self.latest, self.table, self.requests = {}, {}, {}, None, 1, {}

    def sync(self):
        if self.clock != Env.now:
            self.server.control("clock", now=Env.now)
            self.clock = Env.now

    def control(self, operation, **args):
        self.sync()
        return self.server.control(operation, **args)

    def post(self, message, kex=None):
        self.sync()
        self.posts += 1
        return self.server.post(message, kex)

    def get(self, path):
        self.sync()
        return self.server.get(path)

    def key(self, label):
        """Makes the holder of a test identity key known by its hash."""
        self.hashes[bytes.fromhex(self.control("identity", key=label)["identity_hash"])] = label
        return label

    def who(self, identity_hash):
        return self.hashes[identity_hash]

    def answer(self, name, key):
        self.control("answers", name=name, key=key and self.key(key))

    def policy(self, flags):
        self.table += 1
        assert self.control("policy", version=self.table, flags=flags) == {}

    def allowance(self, most):
        assert self.control("allowance", max_announced=most) == {}

    def register(self, name, key=None, version=1, purpose=1, certs=False, grants_from=0, issued=None):
        out = self.control("registration", name=name, key=self.key(key or name), version=version, purpose=purpose,
                           certs=certs, grants_from=grants_from, issued=Env.now if issued is None else issued)
        assert out["site_id"] == wire.site_id(name.encode()).hex()
        if certs:
            self.cert_ids[name] = bytes.fromhex(out["cert_id"])
        reply = self.post(bytes.fromhex(out["message"]))
        assert reply in (b"", REFUSED)                   # 12.11: the reply says nothing that can be relied on
        return reply == b""

    def withdraw(self, name, key, pending, pending_from):
        self.key(pending)
        pending_hash = next(h for h, label in self.hashes.items() if label == pending)
        out = self.control("withdrawal", name=name, key=self.key(key), pending=pending_hash.hex(),
                           pending_from=pending_from)
        reply = self.post(bytes.fromhex(out["message"]))
        assert reply in (b"", REFUSED)
        return reply == b""

    def publish(self, signers=()):
        """A snapshot, and the test witnesses in `signers` sign it under the manifest held.
        `signers` may be a function, called once the centre has published."""
        out = self.control("publish")
        if "refused" in out:
            return None
        signers = signers() if callable(signers) else signers
        for witness_id in signers:
            assert self.control("witness", witness_id=witness_id, seq=out["seq"]) == {}
        shown = wire.SnapshotMessage.decode(self.get("/snapshot"))["ShownSnapshot"]
        s = shown["Snapshot"]
        assert (s["centre_id"], s["seq"]) == (1, out["seq"]) and shown["flags"] == 1
        # 12.11: the signatures a centre shows ascend by witness, and are the ones it was given.
        assert [x["witness_id"] for x in shown["witness_signatures"]] == sorted(signers)
        # The manifest and the table a snapshot names are the ones the centre serves.
        manifest = wire.ManifestMessage.decode(self.get("/manifest/%d" % s["manifest_version"]))["Manifest"]
        table = wire.PolicyMessage.decode(self.get("/policy"))["PolicyTable"]
        assert wire.H(wire.Manifest.encode(manifest)) == s["manifest_hash"]
        assert wire.H(wire.PolicyTable.encode(table)) == s["policy_hash"] and table["version"] == s["policy_version"]
        before = self.snaps.get(s["seq"] - 1)
        self.snaps[s["seq"]], self.latest = wire.Snapshot.encode(s), s
        return dict(seq=s["seq"], time=s["time"], n=s["n"], manifest=s["manifest_version"],
                    policy=s["policy_version"], chained=s["prev"] == (wire.H(before) if before else Z64))

    def suspend(self, name, suspended=True):
        assert self.control("suspend", name=name, suspended=suspended) == {}

    def answer_for(self, sid):
        return wire.SiteAnswer.decode(self.get("/site/" + sid.hex()))

    def entry(self, name):
        sid, s = wire.site_id(name.encode()), self.latest
        a = self.answer_for(sid)
        assert (a["centre_id"], a["seq"]) == (1, s["seq"])
        proof = [dict(index=x["index"], reg=x["Leaf"]["registry"], key=x["Leaf"]["key"], value=x["Leaf"]["value"],
                      path=[y["sibling"] for y in x["siblings"]]) for x in a["Proof"]["leaves"]]
        # The model's own check of a proof, on the centre's bytes and under the centre's root.
        value = l5.check_proof(s["root"], s["n"], l5.SITES, sid, proof)
        assert (value is not None) == (a["present"] == 1)
        if value is not None:
            e, record = wire.SiteEntry.decode(value), a["SignedRecord"]["SiteRecord"]
            assert record["site_id"] == sid and record["name"] == name.encode()
            assert e["record_hash"] == wire.H(wire.SiteRecord.encode(record))
            assert e["identity_hash"] == wire.identity_hash(1, record["identity"])
            assert e["record_version"] == record["version"]
        return entry_facts(value, self.who)

    def cert(self, name):
        raw = self.get("/cert/" + self.cert_ids[name].hex())
        if raw is None:
            return False
        c = wire.OnlineKeyCert.decode(raw)
        return wire.cert_id(raw) == self.cert_ids[name] and c["site_id"] == wire.site_id(name.encode())

    # ---- layers 1 to 4, as far as layer 5 touches them
    def device(self):
        d = WireDevice()
        enrol, seed = rand(16), rand(32)
        assert self.control("issue", enrol_id=enrol.hex(), seed=seed.hex(), channel=1, subtype=0, kex=255) == {}
        d.activate_finish(self.cid, self.post(d.activate_begin(self.cid, enrol, seed, b"\x01\x00\xff")))
        return d

    def exchange(self, d, rtype, payload=b""):
        return d.response(self.cid, self.post(d.request(self.cid, rtype, payload)))

    def grant(self, d, name, key=None, issued=None, not_after=None, centre=1, account=None):
        issued = Env.now if issued is None else issued
        out = self.control("grant", name=name, key=key or name, centre=centre,
                           account=(account or d).assoc[self.cid]["acct"].hex(), issued=issued,
                           not_after=issued + DAY if not_after is None else not_after)
        return self.exchange(d, 9, bytes.fromhex(out["grant"]))[0]

    def relay(self, d, name):
        status, payload = self.exchange(d, 4, wire.site_id(name.encode()))
        return status, ((payload[:16], payload[16:48]) if status == 0 else None)

    def site(self, name):
        def sign(message):
            return bytes.fromhex(self.control("sign_online", name=name, online=name,
                                              message=message.hex())["signature"])
        return WireSite(wire.site_id(name.encode()), self.cert_ids.get(name, bytes(16)), sign)

    def tls(self, site, cert=None):
        asked = site.component_request(self.cid, cert_id=cert)
        reply = self.post(asked, kex=1)
        if reply == REFUSED:
            return None
        f = wire.SiteComponentReply.decode(reply)
        self.requests[f["component_id"]] = asked         # a reply comes on the connection of its request
        return f["component_id"], f["sk"]

    def activate(self, site, comp, path=2, hop=1, kex=255):
        req = site.component_begin(self.cid, comp[0], comp[1], path=path, hop=hop, kex=kex,
                                   request=self.requests.get(comp[0]) if path == 1 else None)
        site.component_finish(self.cid, self.post(req))

    def ticket(self, d, name):
        status, payload = self.exchange(d, 3, wire.site_id(name.encode()) + rand(32))
        if status != 0:
            return status
        p = wire.decode_response_payload(3, payload)
        return dict(g=p["Ticket"]["g"], record_version=p["record_version"], since=p["E_eff"])

    def fetch(self, d, kind, key=b""):
        """A fetch in the centre channel (12.6, `req_type` 8): the status, and the data."""
        status, payload = self.exchange(d, 8, bytes([kind]) + len(key).to_bytes(2, "big") + key)
        return status, (wire.decode_response_payload(8, payload)["data"] if status == 0 else None)


def l_register_and_publish(w):
    """10.7, 10.2, 10.4: a name that answers for its key is taken, and the next snapshot shows it."""
    w.answer(N, N)
    facts = [w.register(N)]
    facts.append(w.register("other.example"))             # this name answers for no key
    w.answer("wrong.example", "somebody-else")
    facts.append(w.register("wrong.example"))             # and this one for another key
    facts.append(w.publish())
    facts += [w.entry(N), w.entry("other.example"), w.entry("aaa.example"), w.entry("wrong.example")]
    facts.append(w.publish())                             # a snapshot is later than the one before
    Env.now += 3600
    w.answer("other.example", "other.example")
    facts.append(w.register("other.example"))
    facts.append(w.entry("other.example"))                # not under the snapshot already published
    facts.append(w.publish())
    return facts + [w.entry(N), w.entry("other.example"), w.entry("wrong.example")]


def l_newer_record(w):
    """10.7: a known name takes a newer record under the identity key held, and no other record."""
    w.answer(N, N)
    t = Env.now
    facts = [w.register(N, version=3, issued=t)]
    facts.append(w.register(N, version=3, issued=t + 1))  # another record of the version held
    facts.append(w.register(N, version=2, issued=t))
    facts.append(w.register(N, key="thief", version=9, issued=t))
    w.answer(N, "thief")
    facts.append(w.register(N, key="thief", version=9, issued=t))     # even when the name answers for it
    facts.append(w.register(N, version=4, issued=t + 301))            # dated ahead of the allowance
    facts.append(w.publish())
    facts.append(w.entry(N))
    facts.append(w.register(N, version=4, issued=t + 300))
    Env.now += 3600
    return facts + [w.publish(), w.entry(N)]


def l_identity_change(w):
    """10.7: a new identity key is announced, shown with its date for seven days, and takes over."""
    w.answer(N, N)
    w.register(N)
    d = w.device()
    facts = [w.grant(d, N)]
    status, comp = w.relay(d, N)
    site = w.site(N)
    w.activate(site, comp)
    facts += [status, w.ticket(d, N), w.publish(), w.entry(N)]
    Env.now += 100
    facts.append(w.register(N, key="new", version=2, purpose=2))      # the name answers for the key held
    facts.append(w.register("unknown.example", key="new", purpose=2))
    w.answer(N, "new")
    facts.append(w.register(N, key="new", version=2, purpose=2))
    Env.now += 3600
    shown = Env.now
    facts += [w.publish(), w.entry(N)]                    # announced, from seven days after this snapshot
    Env.now += 3 * DAY
    facts += [w.publish(), w.entry(N)]                    # the same date
    Env.now = shown + 7 * DAY - 1
    facts += [w.publish(), w.entry(N), w.ticket(d, N)]
    Env.now += 1
    facts.append(w.publish())
    # The entry says when the name was validated for the key it shows: at the announcement.
    facts.append(w.entry(N))
    # Nothing of the old owner's carries over: not its key here, and not its operators.
    return facts + [w.relay(d, N)[0], w.ticket(d, N)]


def l_withdrawal(w):
    """10.7: the holder of the key in use withdraws an announcement, by naming it."""
    w.answer(N, N)
    w.register(N)
    w.answer(N, "new")
    facts = [w.register(N, key="new", version=2, purpose=2)]
    facts.append(w.withdraw(N, N, "new", 0))              # no snapshot has shown it: it has no date yet
    Env.now += 3600
    facts.append(w.publish())
    due = Env.now + 7 * DAY
    facts.append(w.withdraw(N, N, "new", due + 1))        # another date
    facts.append(w.withdraw(N, N, "other", due))          # another key
    facts.append(w.withdraw(N, "new", "new", due))        # signed by the key announced
    facts.append(w.withdraw("unknown.example", N, "new", due))
    facts.append(w.entry(N))
    facts.append(w.withdraw(N, N, "new", due))
    facts.append(w.withdraw(N, N, "new", due))            # nothing is left to withdraw
    Env.now += 3600
    facts += [w.publish(), w.entry(N)]
    Env.now = due
    return facts + [w.publish(), w.entry(N)]


def l_break(w):
    """11.3, 10.7: while a break is declared, no name vouches for a key."""
    w.answer(N, N)
    w.register(N)
    w.answer(N, "new")
    facts = [w.register(N, key="new", version=2, purpose=2)]
    Env.now += 3600
    shown = Env.now
    facts.append(w.publish())
    w.policy(flags=1)
    w.answer("late.example", "late.example")
    facts.append(w.register("late.example"))              # no new name
    facts.append(w.register(N, version=2))                # a newer record under the key held is taken
    Env.now += 3600
    facts += [w.publish(), w.entry(N)]                    # the announcement is still shown
    Env.now = shown + 7 * DAY
    facts += [w.publish(), w.entry(N)]                    # it falls due in the break, and is dropped
    w.answer(N, "newer")
    facts.append(w.register(N, key="newer", version=3, purpose=2))    # and no new one is taken
    w.policy(flags=0)
    facts.append(w.register("late.example"))
    Env.now += 3600
    return facts + [w.publish(), w.entry(N), w.entry("late.example")]


def l_grants(w):
    """10.8, 6.10: an operator's grant, what it must say, and how a site voids it."""
    w.answer(N, N)
    t = Env.now
    w.register(N, issued=t)
    d, e = w.device(), w.device()
    facts = [w.relay(d, N)[0]]                            # no grant
    facts.append(w.grant(d, N, key="thief"))              # not signed by the site's identity key
    facts.append(w.grant(d, N, centre=2))                 # for another centre
    facts.append(w.grant(d, N, account=e))                # for another account
    facts.append(w.grant(d, "unknown.example", key=N))
    facts.append(w.grant(d, N, issued=t - 1000, not_after=t - 1))
    facts.append(w.grant(d, N, issued=t + 301))           # dated ahead of the allowance
    facts.append(w.relay(d, N)[0])
    facts.append(w.grant(d, N, issued=t + 300))
    facts.append(w.relay(e, N)[0])
    status, comp = w.relay(d, N)
    facts += [status, w.relay(d, N)[0]]                   # one component at a time
    site = w.site(N)
    w.activate(site, comp)
    facts.append(w.ticket(e, N))
    Env.now += 2 * EPOCH
    facts.append(w.register(N, version=2, grants_from=t + 301))       # the site voids what it granted before
    facts.append(w.relay(d, N)[0])
    facts.append(w.grant(d, N, issued=t + 300, not_after=Env.now + DAY))
    facts.append(w.grant(d, N, issued=Env.now, not_after=Env.now + 10))
    status, comp = w.relay(d, N)
    w.activate(site, comp)
    facts += [status, w.ticket(e, N)]
    Env.now += 10
    facts.append(w.grant(e, N, issued=Env.now - 5, not_after=Env.now))    # its last second
    Env.now += 2 * EPOCH
    facts += [w.relay(d, N)[0], w.relay(e, N)[0], w.ticket(e, N)]     # each grant has ended
    return facts + [w.publish(), w.entry(N)]


def l_online_certificate(w):
    """10.8, 6.10: a request of the TLS path is signed by an online key the site's record lists."""
    w.answer(N, N)
    w.register(N, certs=True)
    site = w.site(N)
    facts = [w.tls(site, cert=rand(16)) is None]          # a certificate the centre does not hold
    comp = w.tls(site)
    facts.append(comp is not None)
    w.activate(site, comp, path=1, hop=3, kex=1)
    d = w.device()
    facts += [w.ticket(d, N), w.cert(N)]
    Env.now += 3600
    facts += [w.publish(), w.entry(N)]
    facts.append(w.register(N, version=2))                # the site lists no certificate any more
    Env.now += 2 * EPOCH
    return facts + [w.tls(site) is None, w.cert(N), w.publish(), w.entry(N)]


def l_announcement_refused(w):
    """10.7: an announcement is checked as any record is, and one under the key already held is refused."""
    w.answer(N, N)
    w.register(N)
    facts = [w.register(N, version=2, purpose=2)]         # under the key the centre holds
    w.answer(N, "new")
    t = Env.now
    facts.append(w.register(N, key="new", version=2, purpose=2, issued=t + 301))      # dated ahead
    Env.now += 3600
    facts += [w.publish(), w.entry(N)]                    # nothing is announced
    facts.append(w.register(N, key="new", version=2, purpose=2, issued=Env.now + 300))
    Env.now += 3600
    return facts + [w.publish(), w.entry(N)]


def l_suspension(w):
    """10.7: a suspended site gets no ticket, no component and no grant. Its record is taken as before."""
    other = "other.example"
    for name in (N, other):
        w.answer(name, name)
    w.register(N, certs=True)
    w.register(other)
    d, op = w.device(), w.device()
    site, site2 = w.site(N), w.site(other)
    w.activate(site, w.tls(site), path=1, hop=3, kex=1)
    facts = [w.grant(op, N), w.grant(op, other)]
    status, comp = w.relay(op, other)
    w.activate(site2, comp)
    facts += [status, w.ticket(d, N), w.ticket(d, other), w.publish(), w.entry(N)]

    w.suspend(N)
    facts += [w.ticket(d, N),                             # status 2
              w.tls(site) is None,                        # no component over TLS
              w.relay(op, N)[0],                          # and none for an operator whose grant is held
              w.grant(d, N),                              # no grant is taken
              w.cert(N),                                  # its certificate is handed over as before
              w.ticket(d, other), w.relay(op, other)[0]]  # another site is served as before
    # The record, an announcement and a withdrawal are taken as before. The clock has not
    # moved, so the newer record lists the certificate the first one did.
    facts.append(w.register(N, version=2, certs=True))
    Env.now += 3600
    facts += [w.publish(), w.entry(N), w.entry(other)]
    w.answer(N, "new")
    facts.append(w.register(N, key="new", version=3, purpose=2))
    Env.now += 3600
    due = Env.now + 7 * DAY
    facts += [w.publish(), w.entry(N), w.withdraw(N, N, "new", due)]
    Env.now += 3600
    facts += [w.publish(), w.entry(N), w.ticket(d, N)]

    w.suspend(N, False)
    comp = w.tls(site)
    facts += [w.ticket(d, N), comp is not None, w.grant(d, N), w.relay(op, N)[0]]
    Env.now += 3600
    return facts + [w.publish(), w.entry(N)]


def l_second_request(w):
    """10.7: a second request takes the place of the first if it brings another key, and waits seven days of its own."""
    w.answer(N, N)
    t = Env.now
    w.register(N, version=5)
    w.answer(N, "new")
    facts = [w.register(N, key="new", version=1, purpose=2)]          # a version of its own, below the old record's
    Env.now += 3600
    first = Env.now + 7 * DAY
    facts += [w.publish(), w.entry(N)]
    Env.now += 2 * DAY
    w.answer(N, "other")
    facts.append(w.register(N, key="other", version=1, purpose=2, issued=t))   # another key takes its place
    facts.append(w.withdraw(N, N, "other", first))        # no snapshot has shown it: it has no date
    Env.now += 3600
    second = Env.now + 7 * DAY
    facts += [w.publish(), w.entry(N)]
    facts.append(w.withdraw(N, N, "new", first))          # the first announcement is no longer there to name
    Env.now = first
    facts += [w.publish(), w.entry(N)]                    # its date comes, and nothing changes hands
    # A request for the key already announced changes nothing: the same record again, byte for
    # byte, by anybody who has seen it, or a newer record under the announced key.
    facts.append(w.register(N, key="other", version=1, purpose=2, issued=t))
    facts.append(w.register(N, key="other", version=2, purpose=2))
    Env.now += 3600
    facts += [w.publish(), w.entry(N)]                    # the date stands
    w.answer(N, "new")
    facts.append(w.register(N, key="other", version=1, purpose=2, issued=t))   # the name answers for another key now
    w.answer(N, "other")
    Env.now = second - 1
    facts += [w.publish(), w.entry(N)]
    Env.now = second
    return facts + [w.publish(), w.entry(N)]              # and the record announced first is the one that takes over


def l_suspended_replacement(w):
    """10.7: a replacement that falls due leaves the entry suspended."""
    w.answer(N, N)
    w.register(N, version=3, certs=True)
    Env.now += 3600
    facts = [w.publish(), w.entry(N)]
    w.suspend(N)
    w.answer(N, "new")
    facts.append(w.register(N, key="new", version=1, purpose=2))      # taken as before
    Env.now += 3600
    due = Env.now + 7 * DAY
    facts += [w.publish(), w.entry(N)]
    Env.now = due
    facts += [w.publish(), w.entry(N)]                    # the new key's entry, and suspended still
    facts.append(w.cert(N))                               # nothing of the old owner's is kept
    w.suspend(N, False)
    Env.now += 3600
    return facts + [w.publish(), w.entry(N)]


def l_bound_on_announcements(w):
    """10.7: a registry shows so many announcements and no more: here two, of 32,767."""
    names = (N, "b.example", "c.example")
    w.allowance(2)
    for name in names:
        w.answer(name, name)
        w.register(name)
    facts = []
    for name in names:
        w.answer(name, "new-" + name)
        facts.append(w.register(name, key="new-" + name, purpose=2))  # the third is one too many
    w.answer("b.example", "other")
    facts.append(w.register("b.example", key="other", purpose=2))     # for a site that has one, it is taken
    Env.now += 3600
    due = Env.now + 7 * DAY
    facts.append(w.publish())
    facts += [w.entry(name) for name in names]
    facts.append(w.register("c.example", key="new-c.example", purpose=2))    # full still
    facts.append(w.withdraw(N, N, "new-" + N, due))
    facts.append(w.register("c.example", key="new-c.example", purpose=2))    # one fewer, and there is room
    facts.append(w.register(N, key="new-" + N, purpose=2))                    # and then none
    Env.now += 3600
    facts.append(w.publish())
    facts += [w.entry(name) for name in names]
    Env.now = due                                         # one takes effect, and leaves room for one
    facts.append(w.publish())
    facts.append(w.register(N, key="new-" + N, purpose=2))
    w.answer("b.example", "third")
    facts.append(w.register("b.example", key="third", purpose=2))     # full again
    Env.now += 3600
    facts.append(w.publish())
    w.allowance(0x7FFF)
    facts.append(w.register("b.example", key="third", purpose=2))     # the allowance of the draft
    Env.now += 3600
    facts.append(w.publish())
    return facts + [w.entry(name) for name in names]


FLOWS5 = [l_register_and_publish, l_newer_record, l_identity_change, l_announcement_refused, l_withdrawal,
          l_break, l_grants, l_online_certificate, l_suspension, l_second_request, l_suspended_replacement,
          l_bound_on_announcements]


# ------------------------------------------------------------------------------ layer 5, with witnesses

ROSTER = (100, 101, 102, 103)
STRANGER = 199                                       # a witness the centre has an address for, and no manifest names


class Objections:
    """What each witness holds, served as a witness serves it (section 7.1 of the profile): a
    GET of `/witness/` + centre + `/objection/` + site below the witness's endpoint returns a
    `WitnessWithdrawal`, or 404 and nothing. One server stands for every witness: the endpoint
    of witness 100 is `/w/100` here."""

    def __init__(self):
        self.held, self.asked = {}, []                   # (witness, centre, site as hex) -> the body
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                outer.asked.append(self.path)
                at, body = self.path.strip("/").split("/"), None
                if len(at) == 6 and (at[0], at[2], at[4]) == ("w", "witness", "objection"):
                    body = outer.held.get((int(at[1]), int(at[3]), at[5]))
                self.send_response(404 if body is None else 200)
                if body is not None:
                    self.send_header("content-type", MEDIA)
                self.send_header("cache-control", "no-cache")
                self.send_header("content-length", str(len(body or b"")))
                self.end_headers()
                self.wfile.write(body or b"")

            def log_message(self, *_):
                pass

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def url(self, witness_id):
        return "http://127.0.0.1:%d/w/%d" % (self.httpd.server_address[1], witness_id)


class Model5W(Model5):
    """l5.Publisher with four of the model's witnesses and a quorum of three: a centre that
    waits for its last call, and witnesses that decide for themselves. `trace` is what the
    witnesses did, in order, for the second world to do again."""

    def __init__(self, seed, server):
        mc.reset(seed)
        self.c = mc.Centre(1)
        self.pub = l5.Publisher(self.c)
        self.gov = l5.Governance()
        self.wits = [self._witness(wid) for wid in ROSTER]
        self.man = self.gov.issue_manifest(self._roster(self.wits), self._centres(), 3)
        for x in self.wits:
            x.start(self.man[0])
        self.pub.learn(self.man, self.gov.issue_policy())
        self.keys, self.online, self.certs, self.answers, self.requests = {}, {}, {}, {}, {}
        self.trace = []
        l5.MAX_ANNOUNCED = 0x7FFF

    @staticmethod
    def _witness(wid):
        x = l5.Witness(wid)
        x.op = wid - 50                                  # an operator of its own
        return x

    @staticmethod
    def _roster(wits):
        return [(x.wid, x.op, x.key) for x in wits]

    def _centres(self):
        return [(self.cid, 1, l5.ACTIVE, self.pub.key)]

    def _under(self, snap):
        """The witnesses whose signatures on a snapshot were made under the manifest held."""
        m = l5.parse_manifest(self.man[0])
        message = l5.witness_message(self.man[0], snap["bytes"])
        return sorted(wid for wid, sig in snap["wsigs"]
                      if wid in m["witnesses"] and l5.verify(m["witnesses"][wid][1], "MC1 witness", message, sig))

    def publish(self, show=None):
        """A snapshot, shown to the witnesses numbered in `show` by their place in the roster:
        to all of them, unless given."""
        facts = super().publish(self.wits if show is None else [self.wits[i] for i in show])
        if facts is not None:
            signed = self._under(self.pub.snapshots[-1])
            self.trace.append(("publish", signed))
            facts["signed"] = len(signed)
        return facts

    def hear(self):
        """The centre asks every witness of the roster what it holds, before a snapshot."""
        held = {}
        for site_id, cur in self.pub.sites.items():
            for x in self.wits:
                raw = x.objection(self.cid, site_id) if cur["pending"] else None
                if raw is not None:
                    d = l5.parse_withdrawal(raw)
                    held.setdefault(x.wid, []).append((site_id, self.who(d["pending"]), d["pending_from"]))
        self.trace.append(("hear", held))
        self.pub.hear(self.wits)

    def objects(self, holders, name, key, pending, pending_from):
        """The owner shows its objection to the witnesses numbered in `holders`, and not to the
        centre. Each witness takes it or does not, as the model's witness decides."""
        raw = l5.withdrawal_bytes(self.key(key), l5.site_id_of(name.encode()),
                                  l5.identity_hash(self.key(pending)), pending_from)
        for i in holders:
            try:
                self.wits[i].hear_withdrawal(self.cid, raw)
            except Reject:
                pass

    def announced(self, name):
        """The centre's own note of what it announces for a name."""
        p = self.pub.sites[l5.site_id_of(name.encode())]["pending"]
        if p is None:
            return None
        return dict(date=p["start"], dates=list(p.get("dates", [])), again=bool(p.get("again")),
                    called=p.get("call") is not None)

    def manifest(self, fresh=False, resign=True):
        """Governance issues the next manifest and a policy table under it: for the same four
        witnesses or, with `fresh`, for four new ones. The roster before seals, the new one
        starts from what it sealed and, with `resign`, signs the newest snapshot again."""
        old, before = self.man, self.wits
        wits = [self._witness(before[-1].wid + 1 + i) for i in range(4)] if fresh else before
        Env.now += 10
        m = self.gov.issue_manifest(self._roster(wits), self._centres(), 3)
        both, seals = list(dict.fromkeys(before + wits)), []
        for x in both:
            if x.reader is None:
                x.start(m[0], parent=old[0])
            else:
                seals += [seal for cid, seal in x.take_manifest(*m).items() if cid == self.cid]
        Env.now += 10
        self.man, self.wits = m, wits
        self.pub.learn(m, self.gov.issue_policy())
        for x in both:
            try:
                x.begin(self.cid, seals, self.pub.snapshots)
            except Reject:
                pass
        if resign:
            self.pub.countersigned(self.pub.snapshots[-1], wits)
        signed = self._under(self.pub.snapshots[-1])
        self.trace.append(("manifest", [x.wid for x in wits], signed))
        return dict(manifest=l5.parse_manifest(m[0])["version"], signed=len(signed))


class Http5W(Http5):
    """The centre under test, under a manifest of four test witnesses and a quorum of three.
    The witnesses do what the model's did (`trace`), and the centre decides for itself."""

    served = None

    def __init__(self, seed, server, trace):
        super().__init__(seed, server, witnesses=ROSTER)
        if Http5W.served is None:
            Http5W.served = Objections()
        self.trace, self.roster, self.objections, self.version = list(trace), list(ROSTER), {}, 1
        self.known = {STRANGER}
        self.endpoints()

    def endpoints(self):
        """Where the centre finds each witness: of the roster, of every roster before it, and
        one that no manifest names. 10.7: it asks those of the manifest it holds, and no other."""
        self.served.held, self.served.asked = {}, []
        self.known |= set(self.roster)
        assert self.control("witnesses", urls={str(wid): self.served.url(wid) for wid in sorted(self.known)}) == {}

    def did(self, what):
        event = self.trace.pop(0)
        assert event[0] == what, (event[0], what)
        return event[1:]

    def publish(self, show=None):
        signed = []

        def signers():
            signed.extend(self.did("publish")[0])         # the witnesses that signed it in the model
            assert show is None or set(signed) <= {self.roster[i] for i in show}
            return signed

        facts = super().publish(signers)
        if facts is not None:
            facts["signed"] = len(signed)
        return facts

    def hear(self):
        held, = self.did("hear")
        self.served.held = {(wid, 1, site_id.hex()): self.objections[(site_id, pending, pending_from)]
                            for wid, sites in held.items() for site_id, pending, pending_from in sites}
        self.served.asked = []
        heard = self.control("hear")["heard"]
        # Of the centre alone: it reached every witness of the manifest it holds, each one about
        # every site it announces, asked no witness of an earlier roster or of none, and dropped
        # an announcement for no more objections than were held.
        assert all(x["reached"] for x in heard), heard
        assert heard == [] or [x["witness_id"] for x in heard] == sorted(self.roster)
        assert {int(path.split("/")[2]) for path in self.served.asked} <= set(self.roster), self.served.asked
        assert len(self.served.asked) % len(self.roster) == 0 and (heard == []) == (self.served.asked == [])
        assert sum(x["taken"] for x in heard) <= len(self.served.held)

    def objects(self, holders, name, key, pending, pending_from):
        self.key(pending)
        pending_hash = next(h for h, label in self.hashes.items() if label == pending)
        out = self.control("withdrawal", name=name, key=self.key(key), pending=pending_hash.hex(),
                           pending_from=pending_from)
        # 12.11: a witness hands over the owner's statement as it was signed, beside the centre it is for.
        statement = wire.Withdrawal.decode(bytes.fromhex(out["message"]))
        self.objections[(wire.site_id(name.encode()), pending, pending_from)] = \
            wire.WitnessWithdrawal.encode(dict(centre_id=1, Withdrawal=statement))

    def announced(self, name):
        out = self.control("announced", name=name)
        return dict(date=out["date"], dates=out["dates"], again=out["again"], called=out["called"]) if out else None

    def manifest(self, fresh=False, resign=True):
        roster, signed = self.did("manifest")
        Env.now += 10
        assert self.control("manifest", witnesses=roster) == {}
        Env.now += 10
        self.policy(flags=0)
        self.roster, self.version = roster, self.version + 1
        self.endpoints()
        for witness_id in signed:
            assert self.control("witness", witness_id=witness_id, seq=self.latest["seq"]) == {}
        version = wire.ManifestMessage.decode(self.get("/manifest/%d" % self.version))
        assert self.get("/manifest/%d" % (self.version + 1)) is None
        shown = wire.SnapshotMessage.decode(self.get("/snapshot"))["ShownSnapshot"]
        # The newest snapshot is the one it was, and is shown with the signatures made under the
        # manifest the centre holds now.
        assert wire.Snapshot.encode(shown["Snapshot"]) == wire.Snapshot.encode(self.latest)
        assert [x["witness_id"] for x in shown["witness_signatures"]] == sorted(signed)
        return dict(manifest=version["Manifest"]["version"], signed=len(signed))


def announce(w):
    """A site, and a new key announced for its name in a snapshot that all four witnesses are
    shown. Returns what that showed, and the announcement's date."""
    w.answer(N, N)
    w.register(N)
    w.answer(N, "new")
    took = w.register(N, key="new", version=2, purpose=2)
    Env.now += 3600
    return [took, w.publish(), w.entry(N), w.announced(N)], Env.now + 7 * DAY


def step(w, show=None):
    """The centre asks the witnesses and publishes: the snapshot, the entry, and its own note."""
    w.hear()
    return [w.publish(show), w.entry(N), w.announced(N)]


def w_last_call(w):
    """10.7: past its date an announcement is shown once more, and the change is made when a quorum has signed that."""
    facts, due = announce(w)
    Env.now = due - 1
    facts += step(w)
    Env.now = due
    facts += step(w)                                      # dated at the date, and not past it: no call
    Env.now += 3600
    facts += step(w, show=[0, 1, 2])                      # the last call, and three answer it
    facts.append(w.withdraw(N, N, "other", due))          # an objection to another key's announcement is to nothing
    Env.now += 3600
    facts += step(w)                                      # the change
    Env.now += 3600
    return facts + step(w)


def w_objection_at_the_witnesses(w):
    """10.7: an owner objects to two witnesses and not to the centre. The centre asks before each snapshot, and gives way."""
    facts, due = announce(w)
    Env.now = due
    w.hear()                                              # nobody holds anything yet
    w.objects([0, 1], N, N, "new", due)
    facts += [w.publish(), w.entry(N), w.announced(N)]    # the two that hold it sign nothing that shows the announcement
    Env.now += 3600
    facts += step(w)                                      # the centre hears of it before the call, and drops the announcement
    Env.now += 3600
    return facts + step(w)


def w_call_without_quorum(w):
    """10.7: a last call that finds no quorum is announced again, and the centre keeps every date it gave."""
    facts, due = announce(w)
    Env.now = due + 3600
    facts += step(w, show=[0, 1])                         # the call: two are shown it
    Env.now += 3600
    facts += step(w)                                      # no quorum an hour on: announced again, seven days on
    again = Env.now + 7 * DAY
    facts.append(w.withdraw(N, N, "new", due + 1))        # a date the centre never gave
    Env.now = again
    facts += step(w)
    Env.now += 3600
    facts += step(w)                                      # the call, and all four answer
    Env.now += 3600
    return facts + step(w)                                # the change


def w_objection_to_an_earlier_date(w):
    """10.7: a withdrawal that names the announced key and a date the centre gave before is taken."""
    facts, due = announce(w)
    w.objects([0], N, N, "new", due)                      # one witness holds the owner's objection
    Env.now += 3 * DAY
    facts += [w.manifest(resign=False), w.announced(N)]   # a new manifest: what is not yet due is marked
    Env.now += 3600
    facts += [w.publish(show=[1, 2, 3]), w.entry(N), w.announced(N)]   # announced again, the witness that holds it not asked
    facts.append(w.withdraw(N, N, "new", due + 1))        # a date the centre never gave
    w.hear()                                              # the objection names the date before
    facts.append(w.announced(N))
    Env.now += 3600
    return facts + step(w)


def w_new_roster(w):
    """10.7: after a new manifest whatever is not yet due is announced again in the next snapshot, seven days on."""
    facts, due = announce(w)
    Env.now += 3 * DAY
    facts += [w.manifest(fresh=True), w.announced(N)]     # four new witnesses, who sign the newest snapshot again
    Env.now += 3600
    facts += step(w)
    date = Env.now + 7 * DAY
    for at in (due, date, date + 3600, date + 7200):      # the old date, the new one, the call, the change
        Env.now = at
        facts += step(w)
    return facts


def w_same_roster_new_manifest(w):
    """10.7: a manifest that names the same witnesses is a new manifest all the same."""
    facts, due = announce(w)
    Env.now += 3 * DAY
    facts += [w.manifest(), w.announced(N)]
    Env.now += 3600
    facts += step(w)
    date = Env.now + 7 * DAY
    Env.now = date + 3600
    facts += step(w)                                      # the call
    Env.now += 3600
    return facts + step(w)                                # the change


def w_call_to_one_roster(w):
    """10.7: a call is to one roster. Under a new manifest, what is past its date is called once more."""
    facts, due = announce(w)
    Env.now = due + 3600
    facts += step(w, show=[0, 1])                         # a call with no quorum
    facts += [w.manifest(resign=False), w.announced(N)]   # the date stands, and this roster has had no call
    Env.now += 3600
    facts += step(w)                                      # called once more
    Env.now += 3600
    return facts + step(w)                                # and then announced again


def w_call_outlives_its_roster(w):
    """10.7: signatures under any other manifest do not count. A call the roster before answered is made again."""
    facts, due = announce(w)
    Env.now = due + 3600
    facts += step(w)                                      # the call, and all four answer
    facts += [w.manifest(fresh=True, resign=False), w.announced(N)]
    Env.now += 3600
    facts += step(w)                                      # not the change: the call, to the roster that now signs
    Env.now += 3600
    return facts + step(w)                                # the change


def w_call_stands_for_an_hour(w):
    """10.7: a call stands for 3,600 seconds. A snapshot made sooner shows the announcement as it was."""
    facts, due = announce(w)
    Env.now = due + 3600
    facts += step(w, show=[0, 1])                         # the call: two answer
    Env.now += 15
    facts += step(w, show=[0, 1])                         # fifteen seconds on it stands
    Env.now += 3584
    facts += step(w, show=[0, 1])                         # and a second short of the hour
    Env.now += 1
    facts += step(w)                                      # the first snapshot dated an hour after the call announces again
    return facts


def w_quorum_while_the_call_stands(w):
    """10.7: a quorum on a snapshot made while the call stands serves as well as one on the call."""
    facts, due = announce(w)
    Env.now = due + 3600
    facts += step(w, show=[0, 1])                         # the call: two answer
    Env.now += 15
    facts += step(w, show=[1, 2, 3])                      # shown as it was, and three sign that
    Env.now += 15
    return facts + step(w)                                # the change


def w_dates_go_with_the_request(w):
    """10.7: when an announcement gives way to another its dates go with it."""
    facts, due = announce(w)
    Env.now = due + 3600
    facts += step(w, show=[0, 1])
    Env.now += 3600
    facts += step(w)                                      # announced again: the centre keeps two dates
    again = Env.now + 7 * DAY
    w.answer(N, "other")
    facts += [w.register(N, key="other", version=3, purpose=2), w.announced(N)]   # another key takes its place
    Env.now += 3600
    facts += step(w)
    for key, date in (("new", due), ("new", again), ("other", due), ("other", again)):
        facts.append(w.withdraw(N, N, key, date))         # no date of the first request names this one
    return facts + [w.announced(N)]


FLOWS5W = [w_last_call, w_objection_at_the_witnesses, w_call_without_quorum, w_objection_to_an_earlier_date,
           w_new_roster, w_same_roster_new_manifest, w_call_to_one_roster, w_call_outlives_its_roster,
           w_call_stands_for_an_hour, w_quorum_while_the_call_stands, w_dates_go_with_the_request]


def h_fetch_equals_get(w):
    """12.6 and section 7.1 of the profile: a fetch in the centre channel and a GET return the
    same bytes, for kinds 2 to 6."""
    w.answer(N, N)
    w.register(N, certs=True)
    d = w.device()
    assert w.fetch(d, 5) == (5, None) and w.get("/snapshot") is None      # no snapshot yet
    Env.now += 3600
    s = w.publish()
    sid, cert_id = wire.site_id(N.encode()), w.cert_ids[N]
    pairs = [(2, cert_id, "/cert/" + cert_id.hex()), (3, sid, "/site/" + sid.hex()),
             (3, bytes(16), "/site/" + bytes(16).hex()), (4, b"", "/policy"), (5, b"", "/snapshot"),
             (6, (1).to_bytes(4, "big"), "/manifest/1")]
    for kind, key, path in pairs:
        status, data = w.fetch(d, kind, key)
        assert status == 0 and data == w.get(path), (kind, path)
        wire.decode_fetch_data(kind, data)                # each is the structure 12.6 names
    assert w.fetch(d, 2, bytes(16))[0] == 4 and w.get("/cert/" + bytes(16).hex()) is None
    assert w.fetch(d, 6, (7).to_bytes(4, "big"))[0] == 4 and w.get("/manifest/7") is None
    assert w.fetch(d, 1, bytes(16))[0] == 4               # an issue record: this centre holds none
    # 10.7: a suspended site's certificates are handed over as before, by either way.
    before = [w.get(path) for _, _, path in pairs[:2]]
    w.suspend(N)
    for (kind, key, path), same in zip(pairs[:2], before):
        assert w.fetch(d, kind, key) == (0, same) and w.get(path) == same, path
    w.suspend(N, False)
    return "kinds 2 to 6: %d fetches equal to their GET, under snapshot %d" % (len(pairs), s["seq"])


def h_witness_signatures(w):
    """10.3, 12.11: the centre takes a signature of a witness its manifest names, and shows the
    ones it holds with the snapshot, in ascending order."""
    w.server.control("reset", seed="00", now=Env.now)
    w.server.control("governance", witnesses=[3, 5, 7])
    w.answer(N, N)
    w.register(N)
    Env.now += 3600
    seq = w.control("publish")["seq"]
    assert w.control("witness", witness_id=5, seq=seq) == {}
    assert w.control("witness", witness_id=3, seq=seq) == {}
    assert "refused" in w.control("witness", witness_id=9, seq=seq)       # no witness of the manifest
    shown = wire.SnapshotMessage.decode(w.get("/snapshot"))["ShownSnapshot"]
    assert [x["witness_id"] for x in shown["witness_signatures"]] == [3, 5]
    return "two test witnesses' signatures taken and shown, one from outside the manifest refused"


CHECKS5 = [h_fetch_equals_get, h_witness_signatures]


# ------------------------------------------------------------------------------ the comparison

def endpoint_state(w):
    devices = [(d.assoc, d.act) for d in w.devices]
    sites = [s.centres for s in w.sites]
    return devices, sites


def outline(w):
    """What is true of the endpoints in any layout."""
    devices = [(a["n"], a["claim"][0], a["sent"] is None)
               for d in w.devices for a in d.assoc.values()]
    sites = []
    for s in w.sites:
        st = s.centres.get(w.cid)
        if st is not None and st["SC"] is not None:
            mc.step_site_chain(st, s.site_id, s.now() // EPOCH, keep_prev=True)
        sites.append(None if st is None else (st["g"], st["E"], st["act"] is None, st["change"] is None))
    return devices, sites


def run_flow(flow, server, verbose):
    seed = flow.__name__.encode()
    worlds, facts, outlines = {}, {}, {}
    for cls in (Pure, Ref, Http):
        w = cls(seed, server)
        facts[w.name] = flow(w)
        outlines[w.name] = outline(w)
        worlds[w.name] = w
        assert not Env.violations and not Env.combine_violations, "a key sealed or combined twice"
    ref, http = worlds["ref"], worlds["http"]

    # 1. Every message and every reply, byte for byte.
    assert len(ref.log) == len(http.log), (len(ref.log), len(http.log))
    for i, (a, b) in enumerate(zip(ref.log, http.log)):
        assert a[:3] == b[:3], "message %d: the request differs" % i
        assert a[3] == b[3], "message %d (%s): the reply differs" % (i, a[0])
    # 2. The endpoints.
    assert endpoint_state(ref) == endpoint_state(http), "the endpoints' final state differs"
    # 3. The centre.
    state = http.centre_state()
    assert ref.centre_state() == state, "the centre's final state differs"
    # 4. Each endpoint and the centre's row for it.
    for d in http.devices:
        for a in d.assoc.values():
            # An account the centre has deleted or closed is one the device still remembers.
            row = state["accounts"].get(a["acct"].hex())
            if row is not None and row["status"] != "closed":
                assert (row["n"], row["ck"]) == (a["n"], a["CK"].hex()), "a device and the centre differ"
    for s in http.sites:
        st = s.centres.get(http.cid)
        if st is not None and st["SC"] is not None and s.skew == 0:
            row = state["sites"][s.site_id.hex()]
            assert (row["g"], row["epoch"], row["sc"]) == (st["g"], st["E"], st["SC"].hex()), \
                "a site and the centre differ"
    # 5. The model, unmodified.
    assert facts["pure"] == facts["ref"] == facts["http"], facts
    assert outlines["pure"] == outlines["ref"] == outlines["http"], outlines

    refused = sum(1 for m in http.log if m[3] is None)
    if verbose:
        print("  ok  %-38s %3d messages, %2d refused   %s" % (flow.__name__[2:], len(http.log), refused,
                                                             flow.__doc__.split("\n")[0]))
    return len(http.log), refused


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--facts", action="store_true", help="print what each flow of layer 5 returned")
    ap.add_argument("--port", type=int, default=4010)
    ap.add_argument("--no-server", action="store_true", help="the centre is already running on --port")
    ap.add_argument("--model", metavar="DIR", help="mc.py, l5.py and wire.py as at commit %s, where there is no git"
                    % MODEL_COMMIT)
    args = ap.parse_args()

    server = Server(args.port, not args.no_server)
    server.control("reset", seed="00", now=1_800_000_000)
    server.cert_id = bytes.fromhex(server.control("site", name=SITE_NAME)["cert_id"])

    messages = refusals = 0
    for flow in FLOWS:
        try:
            m, r = run_flow(flow, server, args.verbose)
        except Exception:
            print("FAILED: %s" % flow.__name__)
            raise
        messages, refusals = messages + m, refusals + r

    posts = 0
    for flow in FLOWS5:
        seed = flow.__name__.encode()
        try:
            model = flow(Model5(seed, server))
            http = Http5(seed, server)
            centre = flow(http)
            assert model == centre, "\n".join("%d: %r\n   %r" % (i, a, b)
                                              for i, (a, b) in enumerate(zip(model, centre)) if a != b)
        except Exception:
            print("FAILED: %s" % flow.__name__)
            raise
        posts += http.posts
        if args.verbose:
            print("  ok  %-38s %3d facts, %3d messages   %s" % (flow.__name__[2:], len(model), http.posts,
                                                             flow.__doc__.split("\n")[0]))
        if args.facts:
            for fact in centre:
                print("        %r" % (fact,))

    posts5w = 0
    for flow in FLOWS5W:
        seed = flow.__name__.encode()
        try:
            world = Model5W(seed, server)
            model = flow(world)
            http = Http5W(seed, server, world.trace)
            centre = flow(http)
            assert http.trace == [], "the witnesses of the model did more than the centre was shown"
            assert model == centre, "\n".join("%d: %r\n   %r" % (i, a, b)
                                              for i, (a, b) in enumerate(zip(model, centre)) if a != b)
        except Exception:
            print("FAILED: %s" % flow.__name__)
            raise
        posts5w += http.posts
        if args.verbose:
            print("  ok  %-38s %3d facts, %3d messages   %s" % (flow.__name__[2:], len(model), http.posts,
                                                             flow.__doc__.split("\n")[0]))
        if args.facts:
            for fact in centre:
                print("        %r" % (fact,))

    for check in CHECKS5:
        try:
            what = check(Http5(check.__name__.encode(), server))
        except Exception:
            print("FAILED: %s" % check.__name__)
            raise
        if args.verbose:
            print("  ok  %-38s %s" % (check.__name__[2:], what))

    server.control("reset", seed="00", now=1_800_000_000)
    print("%d flows, each in three worlds: %d messages to the centre over HTTP, %d of them refused. "
          "Every reply equal to the reference's, byte for byte." % (len(FLOWS), messages, refusals))
    print("%d flows of layer 5, each in two worlds: %d messages to the centre over HTTP. Every decision, "
          "snapshot and entry equal to the model's." % (len(FLOWS5), posts))
    print("%d flows of layer 5 with the model's witnesses, each in two worlds: %d messages to the centre over "
          "HTTP. Every decision, snapshot, entry and date equal to the model's." % (len(FLOWS5W), posts5w))
    print("No flow is pinned as a difference from the model.")
    print("%d checks of the centre alone." % len(CHECKS5))


if __name__ == "__main__":
    main()
