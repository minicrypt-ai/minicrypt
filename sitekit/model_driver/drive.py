#!/usr/bin/env python3
"""Runs the Rust site beside the Python model's site, step by step, and compares them.

    PYTHONDONTWRITEBYTECODE=1 python3 model_driver/drive.py --harness target/debug/site-harness
    ... --model DIR        the model from a directory, where there is no git
    ... --only NAME        the flows whose name contains NAME
    ... -v                 every step as it is compared
    ... --spoil N          the driver's own test: the Rust site's reply to the N-th command is
                           altered by one character, and the run must end in DIFFERENCES

The model is `model/mc.py`, `model/l5.py` and `model/wire.py` as they stood at commit b23d1e9,
read out of git into a temporary directory, or from the directory `--model` names. Nothing
under `model/` is touched. Every agreed rule of the model is on, and each flow checks that.

Two sites, one of everything else
---------------------------------
The model does not speak the wire format of section 12: its messages have a one-byte type and
eight-byte claims, its signature is a MAC and its hybrid exchange is X25519 alone. So the
model's site is put on the layouts of section 12 first (`wire_endpoints.py` for 6.10, from the
centre's driver, and `wire_site.py` for 7.5 and section 8): each method is the model's own,
line for line, with the layouts and the key schedule of `model/wire.py`. Then, for each flow:

    the model's centres and devices (on the wire, in this process) make every message a site
    receives: components, activation responses, tickets, first contacts, session records.

    the model's site and the Rust site (through `src/bin/harness.rs`) are each given the same
    bytes, the same clock and the same random bytes, in the same order.

After every step the driver compares, byte for byte: what each site sent or answered, and
what each then holds (the chain key of each centre with its generation and epoch, the ticket
key of the epoch before, a component in hand with each request built and its `m`, a scheduled
change, each pairing's key, generation, policy and history of assurance records, the replay
store, the response store, each session's keys and counters). A refusal is compared as a
refusal, and the reason each side gives is compared with the pair the flow expects: the
model's sentence and the Rust check. So the order of two checks is compared wherever a flow
fails one of them.

Signatures and ML-KEM are done for the model's site by the `openssl` command (`pq.py`), with
the same random bytes, so the site's signature and its key-exchange share are compared byte
for byte with a second implementation.

Layer 5
-------
`l5.py` has its own layouts and signs with a MAC, and nothing in it speaks section 12. Each
object of layer 5 is therefore made twice from the same facts (`layer5.py`): the model's bytes
for `l5.Reader`, and the structure of 12.10 or 12.11, signed with SLH-DSA by `openssl`, for
the Rust site. No hash or signature of one equals the other's. What is compared is what does
not depend on a layout: whether each reader took the object, what it then holds (the number of
its manifest and table, the number and time of each snapshot, whether it is witnessed, which
centres it has stopped using), each field of the site's own entry, and what it tells its
owner. The Rust tool for the identity key (`offline`) is compared byte for byte with the
structures `model/wire.py` writes and `openssl` signs.

Differences
-----------
A difference is a finding. One that has been read against the text is listed by name in
`KNOWN` below, with the sentence of the text and the side it supports. A flow that meets it
says so, the driver checks that each side did what the table says, and the difference is
counted as known. Any other difference is unexplained, is printed, and makes the exit status
nonzero. So does a known difference that does not appear.

What is not compared, because the model has no such thing
---------------------------------------------------------
  - a close record (type 4): the model's site answers it as a type it does not know;
  - how long a session lives (5.4: 24 hours, 30 seconds unused, 16 at once);
  - `A(pairing)` as the largest over a history, and `max_age_days` as a time (9.5): the model
    scores one record. The driver takes the largest itself, over the model's score of each;
  - the keys of 8.6 and deleting a pairing (8.8);
  - a bound on pending pairings, and a `pairing_id` that is zero or taken (7.5, steps 7 and 8);
  - an owner that reads what a witness serves (10.7, `read_witness`): the model has witnesses
    that serve and no owner that reads them. Each reading is held to the model's primitives
    (`flow_witness`). That a reading is not walked back is the Rust site's own rule;
  - the `present` byte of a `SiteAnswer` and the centre it names (12.11): the model's proof has
    neither. Every answer the driver makes sets `present` as the proof shows and carries a record;
  - a suspended entry, and the rules a decoder makes of a manifest or a table (12.10): the
    model's reader has no word for the first, and `model/wire.py` builds nothing that breaks
    the second;
  - the facade and the HTTP server: the model has no engine and no transport.
"""
import argparse
import os
import pathlib
import subprocess
import sys
import tempfile
import traceback

sys.dont_write_bytecode = True
HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent.parent
COMMIT = "b23d1e9"
MODEL_FILES = ("mc.py", "l5.py", "wire.py")


def load_model():
    """The model at COMMIT: from the directory `--model` names, or straight out of git."""
    early = argparse.ArgumentParser(add_help=False)
    early.add_argument("--model")
    path = early.parse_known_args()[0].model
    if path:
        path = os.path.abspath(path)
        for name in MODEL_FILES:
            if not os.path.isfile(os.path.join(path, name)):
                sys.exit("no %s in %s" % (name, path))
    else:
        path = tempfile.mkdtemp(prefix="minicrypt-model-")
        for name in MODEL_FILES:
            data = subprocess.run(["git", "-C", str(REPO), "show", "%s:model/%s" % (COMMIT, name)],
                                  check=True, capture_output=True).stdout
            pathlib.Path(path, name).write_bytes(data)
    sys.path.insert(0, path)
    sys.path.insert(0, str(HERE))


load_model()
import mc                                   # noqa: E402
import l5                                   # noqa: E402
import wire                                 # noqa: E402
from mc import EPOCH, PREV_KEEP, Env, Reject, rand   # noqa: E402
from layer5 import Federation, Twin          # noqa: E402
from pq import Ossl                          # noqa: E402
from wire_endpoints import CentreStream, WireCentre   # noqa: E402
from wire_site import Device, Site, record_level       # noqa: E402

T0 = 1_800_000_000            # the first second of epoch 500,000
E0 = T0 // EPOCH
NAME = b"example.com"
OPEN = mc.OPEN
F, T = mc.FED, mc.TRUSTED
Z16, Z32, Z64 = bytes(16), bytes(32), bytes(64)

HOLDS = "this site holds a component from that centre, or waits on a change there"

# ------------------------------------------------------------------ known differences

KNOWN = {
    "check-order": dict(
        where="7.5, steps 3 to 7",
        text="3. Check the tickets as a set. [...] 4. For each ticket: resolve the ticket key for its `g` and `E` "
             "(section 6.10) and open it. [...] 5. Check that no `(centre_id, ticket_id)` pair is in the replay store. "
             "6. [...] Outside a session, refuse a request whose `refresh_of` is not zero. 7. Work out the effective "
             "policy (section 7.1). [...] A site MAY make the checks of steps 2 to 7 in any order. It answers `Refused` "
             "whichever fails, and stores nothing until every one has passed.",
        model="opens each ticket and looks it up in the replay store before it checks the order and the count of the "
              "set, and asks about `refresh_of` after the assurance level. Where a request fails two checks it names "
              "the other one.",
        rust="makes the checks in the order of the nine steps.",
        supports="both: the text allows any order. Both refuse, and nothing is stored by either, so no device can "
                 "tell the two apart."),
    "pending-24h": dict(
        where="7.5",
        text="A site deletes a pairing still pending after 24 hours: it is gone once 86,400 seconds have passed since "
             "the site stored it.",
        model="keeps a pending pairing for ever: `mc.Site` notes when it was made and never looks.",
        rust="deletes it once 86,400 seconds have passed, and from then refuses a `SessionOpen` for it.",
        supports="the Rust site."),
    "signing-before-start": dict(
        where="10.8",
        text="A site signs under a certificate only inside its span, by its own clock. With no online key in date it "
             "signs nothing.",
        model="has no rule of its own for the site. A holder of the record (`l5.check_cert`) takes a certificate "
              "from 300 seconds before its start.",
        rust="installs the key in those 300 seconds and signs nothing with it until the start itself "
             "(`Refused::OnlineKey`).",
        supports="the Rust site."),
    "quorum-once-seen": dict(
        where="10.3",
        text="A reader that has counted a quorum on a snapshot MAY go on counting that snapshot witnessed under that "
             "manifest when it is shown again with fewer signatures.",
        model="`l5.Reader` holds the snapshot as it was last shown: shown again with fewer witness signatures, it is "
              "no longer held as witnessed.",
        rust="keeps a quorum once seen for the snapshot it holds.",
        supports="both: the text allows either."),
    "give-up-order": dict(
        where="6.10, Giving up",
        text="The site waits for a snapshot dated later than that. One dated exactly then is too early. [...] The "
             "entry MUST name the site's own identity key.",
        model="`l5.give_up_activation` looks at whose entry it is first, and tells the owner of an entry that names "
              "another identity key even where the snapshot is too early to speak for the component.",
        rust="asks first whether the snapshot is late enough, and says only that it is too early. Its alerts name "
             "the other identity key all the same, from the entry it read.",
        supports="neither: both keep everything, and both tell the operator."),
}


class Counts:
    flows = steps = compared = 0
    known = {}          # name -> times met
    differences = []    # (flow, step, what, rust, model)
    aborted = []        # (flow, traceback)
    flow = step = ""


VERBOSE = False


def show(x):
    if isinstance(x, (bytes, bytearray)):
        return x.hex() if len(x) <= 48 else "%s... (%d bytes)" % (x[:24].hex(), len(x))
    return repr(x)


def step(what):
    Counts.steps += 1
    Counts.step = what
    if VERBOSE:
        print("    %s" % what)


def differ(what, rust, model):
    Counts.differences.append((Counts.flow, Counts.step, what, show(rust), show(model)))
    print("  DIFFERENCE in %s, at \"%s\": %s\n    the Rust site: %s\n    the model:     %s"
          % (Counts.flow, Counts.step, what, show(rust), show(model)))


def same(what, rust, model):
    Counts.compared += 1
    if rust != model:
        differ(what, rust, model)
        return False
    return True


def known(name, what, rust, model, rust_expected, model_expected):
    """A difference the table explains. Each side must do what the table says of it."""
    assert name in KNOWN
    Counts.compared += 1
    if (rust, model) == (rust_expected, model_expected):
        Counts.known[name] = Counts.known.get(name, 0) + 1
        if VERBOSE:
            print("      known difference %s: %s" % (name, what))
        return True
    differ("%s (the known difference \"%s\" was expected here: the Rust site %s, the model %s)"
           % (what, name, show(rust_expected), show(model_expected)), rust, model)
    return False


# ------------------------------------------------------------------ the Rust site

class Refusal(Exception):
    pass


class Rust:
    """The harness: one command a line."""

    spoil = 0                                    # --spoil N: the reply to the N-th command is altered

    def __init__(self, path):
        self.p = subprocess.Popen([path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
        self.calls = 0

    def call(self, *args):
        words = []
        for a in args:
            if isinstance(a, (bytes, bytearray)):
                words.append(a.hex() if a else "-")
            else:
                words.append(str(a))
        self.p.stdin.write(" ".join(words) + "\n")
        self.p.stdin.flush()
        self.calls += 1
        line = self.p.stdout.readline().split()
        if not line:
            raise RuntimeError("the harness died at: %s" % " ".join(words)[:200])
        if self.calls == self.spoil:
            # The driver's own test: one reply of the Rust site is made wrong, and the run must say so.
            if line[0] != "ok":
                line = ["ok"]                        # a refusal becomes consent
            elif len(line) == 1:
                line = ["err", "Spoiled"]            # consent becomes a refusal
            else:
                line[-1] = line[-1][:-1] + ("1" if line[-1][-1] == "0" else "0")
            print("  (spoiled: the reply to command %d, `%s`, at \"%s\")" % (self.calls, words[0], Counts.step))
        if line[0] != "ok":
            raise Refusal(" ".join(line[1:]))
        return line[1:]

    def bytes(self, *args):
        return unhex(self.call(*args)[0])

    def attempt(self, *args):
        """("ok", words) or ("no", the name of the check that refused)."""
        try:
            return "ok", self.call(*args)
        except Refusal as e:
            return "no", str(e).split("(")[0].split()[0] if str(e) else ""


def unhex(word):
    return b"" if word == "-" else bytes.fromhex(word)


def attempt(fn):
    try:
        return "ok", fn()
    except Reject as e:
        return "no", str(e).split(":")[0]


def outcome(what, r, m, expect=None):
    """Both took it, or both refused it for the reasons the flow expects: (the model's, the
    Rust check). Returns True if both took it."""
    if expect is None:
        if not same(what + ": taken or refused", (r[0], r[1] if r[0] == "no" else ""), (m[0], m[1] if m[0] == "no" else "")):
            return False
        return True
    same(what + ": refused, and why", (r[0], r[1] if r[0] == "no" else "taken"), ("no", expect[1]))
    same(what + ": the model refuses, and why", (m[0], m[1] if m[0] == "no" else "taken"), ("no", expect[0]))
    return False


# ------------------------------------------------------------------ a world

class Kem:
    def __init__(self, ossl):
        self.ossl = ossl

    def key(self, seed):
        return self.ossl.kem_key(seed)

    def decapsulate(self, key, ct):
        return self.ossl.kem_decapsulate(key, ct)


class Env5:
    """What every flow shares: the harness, `openssl`, and the keys made once."""

    def __init__(self, harness):
        self.rust, self.ossl = Rust(harness), Ossl()
        self.identity = self.ossl.named_key(1, b"identity")
        self.online = self.ossl.named_key(3, b"online")
        self.keyfiles = {}

    def keyfile(self, key):
        """The Rust tool's key file for a key, from the same seed. The public keys are compared."""
        if key.seed not in self.keyfiles:
            out = self.rust.call("off_keygen", key.sig_alg, key.seed)
            same("the public key of sig_alg %d from one seed, by openssl and by the Rust tool" % key.sig_alg, unhex(out[1]), key.public)
            self.keyfiles[key.seed] = (unhex(out[0]), self.rust.bytes("off_secret", unhex(out[0])))
        return self.keyfiles[key.seed]


class World:
    """One site, twice, with the centres and devices of one flow."""

    def __init__(self, env, name, start=T0 + 600, bare=False):
        self.env, self.R, self.ossl = env, env.rust, env.ossl
        mc.reset(seed=b"sitekit driver: " + name.encode(), now=start)
        assert mc.RULES == mc.AGREED and l5.RULES5 == l5.AGREED5
        self.site_id = wire.site_id(NAME)
        self.identity, self.online = env.identity, env.online
        self.cert_id = wire.H(b"the certificate of the online key, which layer 5 lays out")[:16]
        self.site = Site(self.site_id, wire.identity_hash(1, self.identity.public), self.cert_id,
                         lambda m, r: self.ossl.sign(self.online, m, r), self.ossl.kem_encapsulate)
        out = self.R.call("new", NAME.decode(), self.identity.public)
        same("site_id of the name (6.9)", unhex(out[0]), self.site_id)
        same("identity_hash (12.9)", unhex(out[1]), self.site.identity_hash)
        self.centres, self.devices, self.record_version, self.device_record_version = {}, [], 1, 0
        self.request = {}                        # centre -> the last SiteComponentRequest built for it
        self.built, self.answered = {}, []       # centre -> every request both built, and those whose reply came
        self.only_model = set()                  # the hash of each request the model's site built and the Rust site did not
        self.stopped, self.flags, self.kex = [], 0, self.site.trusted_bits
        if bare:                                 # layer 5 itself supplies the record, the key and the view
            return
        self.R.call("online", self.cert_id, 3, env.keyfile(self.online)[1], 0, 2 ** 62)
        self.config()
        self.view()

    # ---- the clock
    @property
    def now(self):
        return self.site.now()

    def at(self, time):
        """The world's clock. The site's own differs from it by `site.skew`."""
        assert time >= Env.now, "the clock does not run back"
        Env.now = time

    def wait(self, seconds):
        self.at(Env.now + seconds)

    # ---- what the site's record and layer 5 supply, set directly in both
    def config(self, tol_f=1, tol_t=0, min_centres=1, min_assurance=1, max_age=0, modes=(mc.HYBRID, mc.SYM)):
        s = self.site
        s.tol, s.min_centres, s.min_assurance, s.max_age, s.modes = {F: tol_f, T: tol_t}, min_centres, min_assurance, max_age, set(modes)
        bits = (1 if mc.SYM in modes else 0) | (2 if mc.HYBRID in modes else 0)
        self.R.call("config", self.record_version, tol_f, tol_t, min_centres, min_assurance, max_age, bits)
        for d in self.devices:
            d.learn_site_policy(self.site_id, s.published_policy(), version=self.device_record_version)

    def view(self, policy_version=None, kex_trusted=None, breaches=None, operators=None, stopped=None, flags=None, devices=True):
        """The policy table and who runs each centre, as the site holds them. `devices`: the
        devices and the centres hold the same."""
        s = self.site
        if policy_version is not None:
            s.policy_version = policy_version
        if kex_trusted is not None:
            self.kex = kex_trusted
        if breaches is not None:
            s.compromised = {mc.u16(c): list(rows) for c, rows in breaches.items()}
        if operators is not None:
            s.operators = {mc.u16(c): o for c, o in operators.items()}
        if stopped is not None:
            self.stopped = list(stopped)
        if flags is not None:
            self.flags = flags
        # As `l5.apply_policy` and `l5.apply_manifest` give them to the model's site: the trusted
        # set of the table (empty under a declared break, and never bit 15), whether a break is
        # declared, and the centres the site takes nothing from.
        s.trusted_bits = l5.trusted_of(dict(kex_trusted=self.kex, flags=self.flags))
        s.broken = bool(self.flags & l5.BREAK)
        s.unused = {mc.u16(c) for c in self.stopped}
        rows = ",".join("%d:%d:%d" % (int.from_bytes(c, "big"), a, b) for c, ivs in sorted(s.compromised.items()) for a, b in ivs) or "-"
        ops = ",".join("%d:%d" % (int.from_bytes(c, "big"), o) for c, o in sorted(s.operators.items())) or "-"
        self.R.call("view", s.policy_version, self.kex, self.flags, rows, ops, ",".join(map(str, self.stopped)) or "-")
        if devices:
            for d in self.devices:
                d.policy_version, d.trusted_bits = s.policy_version, s.trusted_bits
                d.compromised, d.operators = dict(s.compromised), dict(s.operators)
            for c in self.centres.values():
                c.policy_version, c.trusted_bits = s.policy_version, s.trusted_bits

    # ---- centres and devices: the model's
    def centre(self, c, operator=None):
        centre = WireCentre(c, CentreStream(b"centre %d of " % c + Env.seed), lambda key, m, sig: self.ossl.verify(key, m, sig))
        centre.register_site(self.site_id, (self.online, self.cert_id))
        centre.policy_version, centre.trusted_bits = self.site.policy_version, self.site.trusted_bits
        self.centres[c] = centre
        if operator is not None:
            held = {int.from_bytes(k, "big"): v for k, v in self.site.operators.items()}
            held[c] = operator
            self.view(operators=held)
        return centre

    def enrol(self, dev, c, level=2, channel=None, subtype=None, kex=255):
        """An account for `dev` at centre c whose records support `level`."""
        centre = self.centres[c]
        if channel is None:
            channel, subtype = {3: (1, 0), 2: (2, 1), 1: (3, 0)}[level]
            kex = kex if level != 1 or kex != 255 else 1
        enrol, seed = rand(16), rand(32)
        centre.issue(enrol, seed, channel=channel, subtype=subtype, kex=kex, level=level)
        obs = bytes([channel, subtype, kex])
        dev.activate_finish(centre.cid, centre.handle_activate(dev.activate_begin(centre.cid, enrol, seed, obs=obs)))
        dev.response(centre.cid, centre.handle_exchange(dev.request(centre.cid, 0)))

    def device(self, cids=(), level=2, **kw):
        dev = Device(lambda m, sig: self.ossl.verify(self.online, m, sig), Kem(self.ossl))
        s = self.site
        dev.policy_version, dev.trusted_bits = s.policy_version, s.trusted_bits
        dev.compromised, dev.operators = dict(s.compromised), dict(s.operators)
        dev.learn_site_policy(self.site_id, s.published_policy(), version=self.device_record_version)
        dev.new_bind()
        for c in cids:
            self.enrol(dev, c, level, **kw)
        self.devices.append(dev)
        return dev

    def operator(self, c, level=3):
        """A device whose account may relay components for the site at centre c."""
        dev = self.device([c], level)
        self.centres[c].sites[self.site_id]["operators"].add(dev.assoc[mc.u16(c)]["acct"])
        return dev

    def tickets(self, dev, cids):
        """A ticket response from each centre: {cid: its fields}."""
        out = {}
        for c in cids:
            cid = mc.u16(c)
            status, fields = dev.ticket_response(cid, self.centres[c].handle_exchange(dev.ticket_request(cid, self.site_id)))
            assert status == 0, "centre %d answered a ticket request with status %d" % (c, status)
            out[cid] = fields
        return out

    def forge_ticket(self, c, bind, **change):
        """A ticket made with the key the centre holds for the site, by a centre at fault:
        the fields of a ticket response, with `change` written over what an honest one says."""
        centre = self.centres[c]
        st = centre.sites[self.site_id]
        tk = centre._site_tk(st)
        head = dict(centre_id=c, site_id=self.site_id, g=st["g"], E=st["E"], ticket_id=rand(16))
        body = dict(k_c=rand(32), bind=bind, device_claim=dict(level=2, lineages=0, kex_alts=0), site_claim=st["claim"],
                    policy_version=centre.policy_version, issued_at=Env.now, expires_at=Env.now + mc.TICKET_LIFE)
        key = change.pop("key", tk)
        e_eff = change.pop("E_eff", None)
        for k, v in change.items():
            (head if k in head else body)[k] = v
        if "expires_at" not in change:
            body["expires_at"] = body["issued_at"] + mc.TICKET_LIFE
        ticket = wire.seal_ticket(key, head, body)
        if e_eff is None:
            e_eff = self.site.centres.get(mc.u16(c), {}).get("since", {}).get(head["g"], 0)
        return dict(body, Ticket=wire.Ticket.decode(ticket), record_version=0, E_eff=e_eff)

    def ticket_key(self, c):
        """The ticket key centre c holds for the site now: for a ticket made later by whoever kept it."""
        return self.centres[c]._site_tk(self.centres[c].sites[self.site_id])

    def forged_response(self, c, request, **change):
        """A SiteActivateResponse whose tag is right, from a centre at fault: what an honest
        centre would answer to `request`, with `change` written over its record."""
        cid = mc.u16(c)
        st = self.site.centres[cid]
        f = wire.SiteActivateRequest.decode(request)
        record = dict(component_id=f["component_id"], site_id=self.site_id, path=f["observed_path"], hop=f["observed_hop"],
                      kex_bit=f["observed_kex"], operator_level=3, issued_at=Env.now, g=st["g"] + 1,
                      E_eff=f["E"] + (0 if st["SC"] is None else mc.GEN_DELAY))
        record.update(change)
        body = wire.SiteActivateResponse.encode(dict(centre_nonce=rand(32), SiteComponentRecord=record,
                                                     claim=dict(level=2, lineages=0, kex_alts=0), tag2=Z32))[:-32]
        return body + wire.act_tag2(st["act"]["ak"], request + body)

    # ---- 6.10: a component, and its activation
    def ask_tls(self, c, kex=1, send=True, expect=None, compare=True):
        """The site asks centre c for a component over TLS. Returns the centre's reply, or the
        request alone where it is not sent. `expect`: (the model's reason, the Rust check) where
        both must build none. With `compare` off the two outcomes are returned and nothing is
        counted: for a known difference."""
        step("centre %d: a SiteComponentRequest" % c)
        nonce, sig_rand = rand(32), rand(16)
        m = attempt(lambda: self.site.component_request(mc.u16(c), nonce=nonce, sig_rand=sig_rand))
        r = self.R.attempt("comp_request", c, self.now, nonce, sig_rand)
        if not compare:
            if m[0] == "ok" and r[0] != "ok":
                self.only_model.add(mc.H(m[1]))  # the Rust site built none: it keeps none
            return m, r
        if not outcome("SiteComponentRequest", r, m, expect):
            self.asking(c)
            return None
        request = m[1]
        same("SiteComponentRequest", unhex(r[1][0]), request)
        self.built.setdefault(c, []).append(request)
        self.asking(c)
        self.request[c] = request
        if not send:
            return request
        return self.centres[c].handle_site_component_request(request, kex=kex)

    def asking(self, c):
        """6.10: "A site drops a request when its reply comes." The requests each site keeps for
        centre c, oldest first, and the time kept with each: the request's own `sent_at`."""
        out = self.R.call("comp_asking", c)[0]
        rust = [] if out == "-" else [bytes.fromhex(x) for x in out.split(",")]
        kept = {h: t for h, t in self.site.asked.get(mc.u16(c), {}).items() if h not in self.only_model}
        same("the requests kept for a reply, by their hashes", [mc.H(req) for req in rust], list(kept))
        same("each is one that was built, and none whose reply came is kept",
             rust, [req for req in self.built.get(c, []) if req not in self.answered])
        same("the time noted for each request kept is the request's own",
             [kept.get(mc.H(req)) for req in rust], [wire.decode_SiteComponentRequest(req)["sent_at"] for req in rust])
        return rust

    def relay(self, op, c, fetch=None):
        """An operator's device fetches a component in its centre channel. The operator carries
        three things to the server (6.10): (component_id, sk, when the device first built its request)."""
        cid = mc.u16(c)
        fetch = op.request(cid, 4, self.site_id) if fetch is None else fetch
        status, payload = op.response(cid, self.centres[c].handle_exchange(fetch))
        assert status == 0, "centre %d answered a relay request with status %d" % (c, status)
        return payload[:16], payload[16:], op.asked[cid]

    def take(self, c, reply=None, comp=None, hop=1, kex=255, asked=None, expect=None, request=None):
        """A component arrives, and the site builds its first activation request for it. On the
        TLS path `request` is the SiteComponentRequest the reply answers: the last one built, if
        none is named."""
        step("centre %d: the component arrives, and the first SiteActivateRequest" % c)
        cid, nonce = mc.u16(c), rand(32)
        if reply is not None:
            request = self.request[c] if request is None else request
            f = wire.SiteComponentReply.decode(reply)
            m = attempt(lambda: self.site.component_begin(cid, f["component_id"], f["sk"], 1, 3, kex, nonce=nonce, request=request))
            r = self.R.attempt("comp_reply", c, request, reply, kex, self.now)
            if r[0] == "ok":
                same("component_id of the reply", unhex(r[1][0]), f["component_id"])
            # The model's site has dropped the request, whatever it made of the component.
            if request in self.built.get(c, []) and mc.H(request) not in self.site.asked.get(cid, {}) and request not in self.answered:
                self.answered.append(request)
            self.asking(c)
        else:
            asked = comp[2] if asked is None else asked
            m = attempt(lambda: self.site.component_begin(cid, comp[0], comp[1], 2, hop, kex, asked=asked, nonce=nonce))
            r = self.R.attempt("comp_relay", c, comp[0], comp[1], asked, hop, kex, self.now)
        if r[0] == "ok":
            r = self.R.attempt("act_begin", c, self.now, nonce)
        if outcome("the component, and its first request", r, m, expect):
            same("SiteActivateRequest", unhex(r[1][0]), m[1])
            return m[1]
        return None

    def rebuild(self, c, built=True):
        """The site is asked for another request for the component in hand. `built`: whether
        6.10 lets it build one now."""
        step("centre %d: another SiteActivateRequest %s" % (c, "is built" if built else "is not built"))
        cid, nonce = mc.u16(c), rand(32)
        before = list(self.site.component_requests(cid))
        act = self.site.centres[cid]["act"]
        m = self.site.component_begin(cid, act["component_id"], act["sk"], *act["tries"][0]["obs"], rebuild=True, nonce=nonce)
        r = self.R.attempt("act_begin", c, self.now, nonce)
        after = self.site.component_requests(cid)
        same("a new request was built", r[0] == "ok", len(after) == len(before) + 1)
        same("a new request was built, as 6.10 has it", len(after) == len(before) + 1, built)
        if r[0] == "ok":
            same("SiteActivateRequest", unhex(r[1][0]), m)
        self.requests(c)
        return m

    def rebuild_none(self, c):
        """No component is in hand: neither site has a request to build."""
        step("centre %d: no component in hand, so no request" % c)
        same("the model's site holds no component", self.site.centres[mc.u16(c)]["act"], None)
        r = self.R.attempt("act_begin", c, self.now, rand(32))
        same("the Rust site builds none", r, ("no", "State"))

    def requests(self, c):
        out = self.R.call("act_requests", c)[0]
        same("every request kept for the component", [] if out == "-" else [bytes.fromhex(x) for x in out.split(",")],
             self.site.component_requests(mc.u16(c)) if mc.u16(c) in self.site.centres else [])

    def finish(self, c, response, expect=None, what="the SiteActivateResponse"):
        step("centre %d: %s" % (c, what))
        m = attempt(lambda: self.site.component_finish(mc.u16(c), response))
        r = self.R.attempt("act_finish", c, response, self.now)
        if outcome(what, r, m, expect):
            record = wire.SiteActivateResponse.decode(response)
            same("the generation and E_eff taken", (int(r[1][0]), int(r[1][1])),
                 (record["SiteComponentRecord"]["g"], record["SiteComponentRecord"]["E_eff"]))
            same("the claim of the leg (9.3)", self.leg(c)["claim"], self.site.claim)
        self.legs()
        return m[0] == "ok"

    def activate(self, c, request):
        return self.finish(c, self.centres[c].handle_site_activate(request))

    def first_by_relay(self, c, op_level=3, hop=1, kex=255):
        """Centre c, with the site's first key there made from a component an operator carried."""
        if c not in self.centres:
            self.centre(c)
        op = self.operator(c, op_level)
        self.activate(c, self.take(c, comp=self.relay(op, c), hop=hop, kex=kex))
        return op

    def leg(self, c):
        for item in self.R.call("legs")[0].split(","):
            f = item.split(":")
            if f[0] == str(c):
                return dict(g=int(f[1]), e=int(f[2]), e_eff=int(f[3]), asking=f[4] == "1", pending=f[5], scheduled=f[6], claim=unhex(f[7]))
        return None

    def legs(self):
        """What each site holds at every centre, by the clock as it now stands."""
        now = self.now
        self.R.call("tick", now)
        for c in sorted(self.centres):
            cid = mc.u16(c)
            st = self.site.centres.get(cid)
            chain = prev = pending = scheduled = None
            if st is not None:
                if st["SC"] is not None:
                    mc.step_site_chain(st, self.site_id, now // EPOCH, keep_prev=True)      # as `_tk` does before it answers
                    chain = (st["g"], st["E"], st["SC"], st["since"][st["g"]])
                    if st["prev"] is not None and now < st["E"] * EPOCH + PREV_KEEP:
                        prev = (st["prev"][0], st["prev"][1], st["prev"][2], st["since"][st["prev"][0]])
                if st["act"] is not None:
                    pending = (st["act"]["component_id"], st["act"]["sk"], [(t["epoch"], t["mix"]) for t in st["act"]["tries"]])
                if st["change"] is not None:
                    scheduled = (st["change"]["g"], st["change"]["E_eff"], st["change"]["mix"], st["change"]["sk"])
            out = self.R.call("chain", c)
            same("centre %d: the chain key, its generation, epoch and E_eff" % c,
                 None if out[0] == "-" else (int(out[0]), int(out[1]), unhex(out[2]), int(out[3])), chain)
            out = self.R.call("old", c)
            same("centre %d: the ticket key of the epoch before" % c,
                 None if out[0] == "-" else (int(out[0]), int(out[1]), unhex(out[2]), int(out[3])), prev)
            out = self.R.call("pending", c)
            got = None
            if out[0] != "-":
                reqs = [] if out[2] == "-" else [(int(x.split(":")[0]), None if x.split(":")[1] == "-" else bytes.fromhex(x.split(":")[1]))
                                                 for x in out[2].split(",")]
                got = (unhex(out[0]), unhex(out[1]), reqs)
            same("centre %d: the component in hand, with the epoch and m of each request" % c, got, pending)
            out = self.R.call("scheduled", c)
            same("centre %d: the scheduled change" % c,
                 None if out[0] == "-" else (int(out[0]), int(out[1]), unhex(out[2]), unhex(out[3])), scheduled)

    # ---- 7.5: first contact
    def draw(self):
        return dict(pairing_id=rand(16), x_secret=rand(32), site_nonce=rand(32), kem_m=rand(32), sig_rand=rand(16))

    def send(self, fc, expect=None, what="first contact", compare=True):
        """One FirstContact to both sites. Returns the response, or None. With `compare` off
        the two outcomes are returned and nothing is counted: for a known difference."""
        step(what)
        d = self.draw()
        m = attempt(lambda: self.site.first_contact(fc, draw=d))
        r = self.R.attempt("fc", self.now, d["pairing_id"], d["site_nonce"], d["x_secret"], d["kem_m"], d["sig_rand"], fc)
        if not compare:
            return r, m
        took = outcome(what, r, m, expect)
        if took:
            same("FirstContactResponse", unhex(r[1][0]), m[1])
        self.stores()
        return m[1] if took else None

    def probe(self, dev, tickets, expect, what, after=None, compare=True, **kw):
        """A request an honest device would not build, or one on tickets a centre at fault made.
        `after(fc)` changes the bytes once they are sealed. `expect`: (the model's reason, the
        Rust check), or None where both sites must take it."""
        fc = dev.fc_build(self.site_id, self.site.identity_hash, tickets, honest=False, **kw)
        if after is not None:
            fc = after(fc)
        return self.send(fc, expect=expect, what=what, compare=compare)

    def stores(self):
        """The pairings, the replay store and the response store of each site, by the clock."""
        now = self.now
        self.R.call("tick", now)
        self.site._sweep()
        s = self.site
        out = self.R.call("replay")[0]
        got = {} if out == "-" else {(int(x.split(":")[0]), bytes.fromhex(x.split(":")[1])): int(x.split(":")[2]) for x in out.split(",")}
        same("the replay store", got, {(int.from_bytes(c, "big"), t): until for (c, t), until in s.replay.items()})
        out = self.R.call("responses")[0]
        got = {} if out == "-" else {bytes.fromhex(x.split(":")[0]): (bytes.fromhex(x.split(":")[2]), int(x.split(":")[1])) for x in out.split(",")}
        same("the response store", got, dict(s.resp_store))
        out = self.R.call("pairings")[0]
        same("which pairings are held", sorted([] if out == "-" else [bytes.fromhex(x) for x in out.split(",")]), sorted(s.pairings))
        for pid, p in sorted(s.pairings.items()):
            out = self.R.call("pairing", pid)
            if out[0] == "-":
                continue
            pol = p["policy"]
            same("pairing %s: mode, generation, pair key, active, policy, records" % pid.hex()[:8],
                 (int(out[0]), int(out[1]), unhex(out[2]), out[3] == "1") + tuple(int(x) for x in out[4:10]),
                 (p["mode"], p["gen"], p["PK"], p["status"] == "active", pol["profile"], pol["tolerance"], pol["min_centres"],
                  pol["min_assurance"], pol["max_age"], len(p["ars"])))
            out = self.R.call("history", pid)[0]
            same("pairing %s: its assurance records" % pid.hex()[:8], [bytes.fromhex(x) for x in out.split(",")], p["ars"])

    def pair(self, dev, cids, profile=T, hybrid=0, finish=True, **kw):
        """A new pairing: tickets, the request, both sites' response, and the device's reading of it."""
        tickets = self.tickets(dev, cids)
        fc = dev.fc_build(self.site_id, self.site.identity_hash, tickets, profile=profile, hybrid=hybrid, **kw)
        resp = self.send(fc, what="first contact, profile %s, %s, %d ticket(s)" % ("F" if profile == F else "T", "hybrid" if hybrid else "symmetric-only", len(cids)))
        if resp is None or not finish:
            return None
        step("the device reads the response")
        pid = dev.fc_finish(self.site_id, resp)
        same("the pairing the device holds: its key", dev.pairings[pid]["PK"], self.site.pairings[pid]["PK"])
        same("the pairing the device holds: its assurance record", dev.pairings[pid]["ars"], self.site.pairings[pid]["ars"])
        same("the cert_id the response names", wire.decode_FirstContactResponse(resp, hybrid)["cert_id"], self.cert_id)
        return pid

    # ---- section 8: sessions
    def open(self, dev, pid, which="cur", expect=None, msg=None):
        step("a SessionOpen under the %s key" % {"cur": "current", "next": "next", "refresh": "refresh"}[which])
        msg = dev.open_message(pid, which) if msg is None else msg
        nonce = rand(32)
        m = attempt(lambda: self.site.handle_open(msg, nonce))
        r = self.R.attempt("open", self.now, nonce, msg)
        if not outcome("SessionOpen", r, m, expect):
            return None
        same("SessionAccept", unhex(r[1][0]), m[1])
        sess = dev.open_accept(pid, which, msg, m[1])
        same("the device takes the SessionAccept", sess is not None, True)
        same("sess_id", unhex(r[1][1]), sess["id"])
        same("the pairing of the session", unhex(r[1][2]), pid)
        self.session(sess)
        return sess

    def session(self, sess):
        """The keys and counters each site holds for a session."""
        out = self.R.call("session", sess["id"])
        mine = self.site.sessions.get(sess["id"])
        same("session %s: K_d2s, K_s2d, cb and both counters" % sess["id"].hex()[:8],
             None if out[0] == "-" else (unhex(out[0]), unhex(out[1]), unhex(out[2]), int(out[3]), int(out[4])),
             None if mine is None else (mine["rx"], mine["tx"], mine["cb"], mine["rseq"], mine["tseq"]))

    def record(self, rec, expect=None, what="a record", compare=True):
        """One record to both sites. Returns (the Rust site's words, the model's records)."""
        step(what)
        before = self.durable()
        m = attempt(lambda: self.site.handle_record(rec))
        r = self.R.attempt("record", self.now, rec)
        if not compare:
            return r, m
        if not outcome(what, r, m, expect):
            return None, None
        after = self.durable()
        same("whether the record made a pending pairing active (7.5)", r[1][3] == "1",
             any(after[0][pid][0] == "active" and before[0][pid][0] != "active" for pid in after[0] if pid in before[0]))
        same("whether the site stored anything before it answered (5.10)", r[1][4] == "1", after != before)
        return r[1], m[1]

    def durable(self):
        """What the model's site holds that outlives a restart, as far as a record can change it."""
        s = self.site
        return ({pid: (p["status"], p["gen"], p["PK"], repr(p.get("pending")), len(p["ars"])) for pid, p in s.pairings.items()},
                dict(s.replay), sorted(s.resp_store))

    def data(self, dev, sess, payload):
        """A data record from the device, and the site's echo of it (the model's site echoes)."""
        r, m = self.record(dev.make_record(sess, dict(type=mc.DATA, payload=payload)), what="a data record of %d bytes" % len(payload))
        if r is None:
            return
        same("what the record was", r[0], "data")
        same("the bytes it carried", unhex(r[2]), payload)
        same("the site's data record back", self.R.bytes("data", self.now, sess["id"], payload), m[0])
        same("the device reads it", dev.handle_record(sess, m[0]), (mc.DATA, payload))
        self.session(sess)

    def advance(self, dev, sess, moved, base=None, deliver=True):
        """An advance record and the state record that answers it."""
        rec = dev.advance_record(sess) if base is None else dev.make_record(sess, dict(type=mc.ADVANCE, payload=dict(base=base)))
        before = self.site.pairings[sess["pid"]]["gen"]
        r, m = self.record(rec, what="an advance record naming generation %s" % ("the device's" if base is None else base))
        if r is None:
            return
        same("the site moved", r[0], "advance:%d" % moved)
        same("the model's site moved", self.site.pairings[sess["pid"]]["gen"] == before + 1, bool(moved))
        same("the state record", unhex(r[1]), m[0])
        if deliver:
            dev.handle_record(sess, m[0])
            self.agree(dev, sess["pid"])
        self.session(sess)
        self.stores()

    def agree(self, dev, pid):
        d, p = dev.pairings[pid], self.site.pairings[pid]
        same("the device holds the site's generation, key, policy and records", (p["gen"], p["PK"], p["policy"], p["ars"]),
             (d["gen"], d["PK"], d["policy"], d["ars"]))

    def refresh(self, dev, sess, fc, why=None, deliver=True, what=None):
        """A refresh record. `why`: (the model's reason, the Rust check) where it must change nothing."""
        before = self.site.pairings[sess["pid"]]["gen"]
        if what is None:
            what = "a refresh record" + ("" if why is None else ", which must change nothing")
        r, m = self.record(dev.refresh_record(sess, fc), what=what)
        if r is None:
            return
        same("what the refresh did", r[0], "refresh:ok" if why is None else "refresh:" + why[1])
        same("what the refresh did at the model's site", self.site.refused_refresh, None if why is None else why[0])
        same("the model's site moved", self.site.pairings[sess["pid"]]["gen"] == before + 1, why is None)
        same("the state record", unhex(r[1]), m[0])
        if deliver:
            dev.handle_record(sess, m[0])
            if why is None:
                self.agree(dev, sess["pid"])
        self.session(sess)
        self.stores()

    def bad_refresh(self, dev, sess, tickets, why, what, **kw):
        """A refresh an honest device would not send. It must change nothing at either site."""
        pid = sess["pid"]
        fc = dev.fc_build(self.site_id, self.site.identity_hash, tickets, refresh_pid=pid, honest=False, **kw)
        self.refresh(dev, sess, fc, why=why, what=what)
        dev.pairings[pid]["pending"] = None

    # ---- 9.5
    def level(self, pid, what):
        """A(pairing) at the Rust site, and the largest of the model's A(record) over the history."""
        step("the level of pairing %s: %s" % (pid.hex()[:8], what))
        s = self.site
        mine = max(record_level(ar, s.trusted_bits, s.compromised, s.operators) for ar in s.pairings[pid]["ars"])
        out = self.R.call("assurance", pid, self.now)
        same("A(pairing)", int(out[0]), mine)
        same("protected: A(pairing) is not below the stored min_assurance", out[1] == "1", mine >= s.pairings[pid]["policy"]["min_assurance"])
        return mine


# ------------------------------------------------------------------ the flows: layers 1 to 4

def flow_first_components(env):
    """6.10: a first component over TLS, and one an operator carried."""
    w = World(env, "first components")
    w.centre(1), w.centre(2), w.centre(3)

    # -- over TLS
    reply = w.ask_tls(1, kex=1)
    request = w.take(1, reply=reply, kex=1)
    w.rebuild(1, built=False)                    # the same epoch: the request already built is the one to send
    response = w.centres[1].handle_site_activate(request)
    w.finish(1, response[:-1] + bytes([response[-1] ^ 1]), expect=("bad tag", "ActivationTag"), what="a response whose tag is wrong")
    w.finish(1, response)
    step("the response again, when nothing waits for it")
    m = attempt(lambda: w.site.component_finish(mc.u16(1), response))
    r = w.R.attempt("act_finish", 1, response, w.now)
    outcome("a response to no request", r, m, ("malformed", "State"))
    w.legs()

    # -- by relay: what a site refuses of a component, and of a response
    op = w.operator(2, 3)
    comp = w.relay(op, 2)
    w.take(2, comp=comp, asked=w.now + 301, expect=("the component was asked for in the future", "AskedAhead"))
    w.take(2, comp=comp, asked=w.now - 2 * EPOCH, expect=("the component was asked for too long ago", "ActivationEpoch"))
    w.legs()
    request = w.take(2, comp=comp, asked=w.now + 300, hop=1)       # 300 seconds ahead is the most a site takes
    e = wire.SiteActivateRequest.decode(request)["E"]
    for what, change, expect in (
            ("a record that names another component", dict(component_id=rand(16)), ("record differs from what was observed", "RecordComponent")),
            ("a record that names another site", dict(site_id=rand(16)), ("record differs from what was observed", "RecordSite")),
            ("a record that shows another hop", dict(hop=2), ("record differs from what was observed", "RecordObserved")),
            ("a record that shows a key exchange the site did not see", dict(kex_bit=1), ("record differs from what was observed", "RecordObserved")),
            ("an E_eff one epoch after the request's", dict(E_eff=e + 1), ("the epoch the centre reports is not this request's", "RecordEpoch")),
            ("an E_eff two epochs before the request's", dict(E_eff=e - 2), ("the epoch the centre reports is not this request's", "RecordEpoch")),
            ("a first component at generation 2", dict(g=2), ("generation", "RecordGeneration")),
            ("a first component at generation 0", dict(g=0), ("generation", "RecordGeneration"))):
        w.finish(2, w.forged_response(2, request, **change), expect=expect, what=what)
    w.requests(2)
    w.activate(2, request)

    # -- by relay, with the site's clock 300 seconds ahead and in the next epoch: the centre
    #    accepts in its own epoch, which is the one before the request's
    w.at((Env.now // EPOCH + 1) * EPOCH - 100)
    w.site.skew = 300
    op3 = w.operator(3, 2)
    request = w.take(3, comp=w.relay(op3, 3), hop=2)
    same("the request names the site's epoch, one after the centre's", wire.SiteActivateRequest.decode(request)["E"], Env.now // EPOCH + 1)
    w.activate(3, request)
    w.wait(400)
    w.site.skew = 0
    w.legs()

    # -- the next epoch, and the one after: each chain key steps, and the ticket key of the epoch before is kept 900 seconds
    for seconds in (EPOCH - 400, 899, 1, EPOCH, 5 * EPOCH):
        w.wait(seconds)
        step("%d seconds on" % seconds)
        w.legs()


def flow_asked(env):
    """6.10, When it was asked for: each request keeps the time it was first built."""
    w = World(env, "when it was asked for")
    w.centre(1), w.centre(2), w.centre(3), w.centre(4)
    e = Env.now // EPOCH + 1

    # -- over TLS: the reply to the first request comes after the second was built, one epoch on
    w.at((e + 1) * EPOCH - 100)
    reply = w.ask_tls(1)
    first = w.request[1]
    w.at((e + 1) * EPOCH + 50)
    second = w.ask_tls(1, send=False)
    same("the second request names a later time than the first",
         (wire.decode_SiteComponentRequest(first)["sent_at"], wire.decode_SiteComponentRequest(second)["sent_at"]),
         ((e + 1) * EPOCH - 100, (e + 1) * EPOCH + 50))
    f = wire.decode_SiteComponentRequest(first)
    stray = wire.site_component_request_preceding({k: v for k, v in dict(f, nonce=rand(32)).items() if k != "signature"}) + f["signature"]
    w.take(1, reply=reply, kex=1, request=stray, expect=("no request of this site's asked for that component", "State"))
    request = w.take(1, reply=reply, kex=1, request=first)
    same("the activation request names the epoch after the one the component was asked in", wire.SiteActivateRequest.decode(request)["E"], e + 1)
    same("the component was asked for when the first request was built", w.site.centres[mc.u16(1)]["act"]["asked"], (e + 1) * EPOCH - 100)
    w.at((e + 2) * EPOCH + 5)
    w.rebuild(1, built=False)                    # two epochs after the first request: by the second's time one would be built
    w.legs()

    # -- the same, with the reply two epochs after its request: the secret is too old
    w.at((e + 3) * EPOCH - 100)
    reply = w.ask_tls(2)
    first = w.request[2]
    w.at((e + 3) * EPOCH + 50)
    w.ask_tls(2, send=False)
    w.at((e + 4) * EPOCH + 10)
    w.take(2, reply=reply, kex=1, request=first, expect=("the component was asked for too long ago", "ActivationEpoch"))
    w.legs()
    w.at((e + 4) * EPOCH + 20)
    late = w.ask_tls(2)                          # the first component has expired at the centre: a third request is answered
    w.take(2, reply=late, kex=1)

    # -- by relay: the operator's device builds its request, loses the response, and sends the request again
    op = w.operator(3, 3)
    w.at((e + 5) * EPOCH - 10)
    built = Env.now
    fetch = op.request(mc.u16(3), 4, w.site_id)
    lost = w.centres[3].handle_exchange(fetch)
    w.at((e + 5) * EPOCH + 600)
    step("the operator's device sends its stored request again")
    same("the request sent again is the stored one", op.request(mc.u16(3), 4, w.site_id), fetch)
    comp = w.relay(op, 3, fetch=fetch)
    same("the time the operator carries is that of the first building", comp[2], built)
    request = w.take(3, comp=comp, hop=1)
    same("the component was asked for when the device first built its request", w.site.centres[mc.u16(3)]["act"]["asked"], built)
    w.activate(3, request)

    op = w.operator(4, 3)
    w.at((e + 7) * EPOCH - 10)
    fetch = op.request(mc.u16(4), 4, w.site_id)
    w.centres[4].handle_exchange(fetch)
    w.at((e + 8) * EPOCH + 20)
    comp = w.relay(op, 4, fetch=fetch)
    w.take(4, comp=comp, hop=1, expect=("the component was asked for too long ago", "ActivationEpoch"))
    w.legs()


def flow_generations(env):
    """6.10: a second generation and the change of epoch: which ticket key opens what, and when."""
    w = World(env, "generations")
    op = w.first_by_relay(1)
    a, b, c, d, x = (w.device([1]) for _ in range(5))
    e0 = Env.now // EPOCH
    w.pair(a, [1])

    def forged(dev, what, expect, **change):
        w.probe(dev, {mc.u16(1): w.forge_ticket(1, dev._bind, **change)}, expect, what, profile=T, hybrid=0)

    # -- across a change of epoch
    w.at((e0 + 1) * EPOCH - 100)
    before = w.tickets(b, [1])
    key_before = w.ticket_key(1)
    w.at((e0 + 1) * EPOCH + 100)
    step("a ticket of the epoch before, 100 seconds into the next")
    fc = b.fc_build(w.site_id, w.site.identity_hash, before, profile=T, hybrid=0)
    b.fc_finish(w.site_id, w.send(fc, what="first contact on a ticket of the epoch before"))
    w.legs()
    w.at((e0 + 1) * EPOCH + 899)
    forged(x, "a ticket under the key of the epoch before, 899 seconds into the next", None, E=e0, key=key_before)
    w.at((e0 + 1) * EPOCH + 900)
    forged(x, "the same, 900 seconds in: that key is gone", ("generation or epoch", "TicketKey"), E=e0, key=key_before)
    forged(x, "a ticket that names the next epoch", ("generation or epoch", "TicketKey"), E=e0 + 2)
    w.legs()

    # -- a second component: the change is scheduled two epochs on
    request = w.take(1, comp=w.relay(op, 1), hop=1)
    w.activate(1, request)
    same("the change is scheduled for two epochs on", w.site.centres[mc.u16(1)]["change"]["E_eff"], e0 + 3)
    w.ask_tls(1, expect=(HOLDS, "ComponentHeld"))           # a change is scheduled: no component is asked for
    forged(x, "a ticket of generation 2 before the change", ("generation or epoch", "TicketKey"), g=2)
    w.pair(c, [1])                                          # generation 1 carries on until then

    w.at((e0 + 3) * EPOCH - 100)
    old_generation = w.tickets(d, [1])
    key_old = w.ticket_key(1)
    w.legs()
    w.at((e0 + 3) * EPOCH + 50)
    step("the change takes effect")
    w.legs()
    same("the model's site is at generation 2", w.site.centres[mc.u16(1)]["g"], 2)
    w.pair(a, [1])                                          # a ticket of generation 2, for the present epoch
    step("a ticket of generation 1 for the epoch before, 50 seconds after the change")
    fc = d.fc_build(w.site_id, w.site.identity_hash, old_generation, profile=T, hybrid=0)
    d.fc_finish(w.site_id, w.send(fc, what="first contact on a ticket of the generation before"))
    row = wire.decode_AssuranceRecord(w.site.pairings[sorted(d.pairings)[0]]["ars"][0])["centres"][0]
    same("its row of the assurance record: generation 1, and the epoch generation 1 took effect", (row["g"], row["E_eff"]), (1, e0))
    forged(x, "generation 1 for the present epoch", ("generation or epoch", "TicketKey"), g=1, key=key_old)
    forged(x, "generation 2 for the epoch before", ("generation or epoch", "TicketKey"), E=e0 + 2)
    w.at((e0 + 3) * EPOCH + 899)
    forged(x, "generation 1 for the epoch before, 899 seconds after the change", None, g=1, E=e0 + 2, key=key_old, E_eff=e0)
    w.at((e0 + 3) * EPOCH + 900)
    forged(x, "the same, 900 seconds after", ("generation or epoch", "TicketKey"), g=1, E=e0 + 2, key=key_old, E_eff=e0)
    w.legs()

    # -- a response that arrives after E_eff
    e = Env.now // EPOCH
    request = w.take(1, comp=w.relay(op, 1), hop=1)
    late = w.centres[1].handle_site_activate(request)
    w.at((e + 3) * EPOCH + 10)
    step("three epochs pass before the response arrives")
    w.legs()
    w.finish(1, late, what="a response that arrives after its E_eff")
    same("the model's site is at generation 3, in the present epoch", (w.site.centres[mc.u16(1)]["g"], w.site.centres[mc.u16(1)]["E"]), (3, e + 3))
    w.pair(b, [1])

    # -- two requests for one component: the centre accepted the first, and its answer was lost
    e = Env.now // EPOCH
    w.at((e + 1) * EPOCH - 200)
    first = w.take(1, comp=w.relay(op, 1), hop=1)
    answer = w.centres[1].handle_site_activate(first)
    w.rebuild(1, built=False)
    w.at((e + 1) * EPOCH + 100)
    second = w.rebuild(1, built=True)
    same("the second request names the later epoch", (wire.SiteActivateRequest.decode(first)["E"], wire.SiteActivateRequest.decode(second)["E"]), (e, e + 1))
    w.rebuild(1, built=False)                               # the same epoch as the second: no third
    w.finish(1, w.forged_response(1, second, g=4, E_eff=e + 4), expect=("the epoch the centre reports is not this request's", "RecordEpoch"),
             what="an answer to the second request with the E_eff of neither")
    w.finish(1, answer, what="the answer to the first request, after the second was built")
    same("the change follows from the first request", w.site.centres[mc.u16(1)]["change"]["E_eff"], e + 2)
    w.at((e + 2) * EPOCH + 5)
    w.legs()
    w.pair(c, [1])

    # -- the centre accepts the second request, in the epoch after the component was asked for
    e = Env.now // EPOCH
    w.at((e + 1) * EPOCH - 200)
    w.take(1, comp=w.relay(op, 1), hop=1)
    w.at((e + 1) * EPOCH + 100)
    second = w.rebuild(1, built=True)
    w.activate(1, second)
    w.at((e + 2) * EPOCH + 100)
    w.rebuild_none(1)
    w.at((e + 3) * EPOCH + 5)
    w.legs()
    w.pair(d, [1])


def flow_first_contact(env):
    """7.5 and 7.7: the four kinds of new pairing, a retry, and each refusal a site makes."""
    w = World(env, "first contact")
    for c in (1, 2, 3):
        w.first_by_relay(c)
    w.view(operators={1: 10, 2: 20, 3: 20})                # centres 2 and 3 have one operator
    devices = [w.device([1, 2, 3]) for _ in range(6)]
    a, b, c, d, e, x = devices

    def retry(dev, cids, **kw):
        w.pair(dev, cids, finish=False, **kw)
        fc = dev.fc[w.site_id]["fc"]
        first = w.site.resp_store[mc.H(fc)][0]
        again = w.send(fc, what="the same request again")
        same("a retry returns the stored bytes", again, first)
        step("the device reads the response")
        pid = dev.fc_finish(w.site_id, again)
        same("the pairing the device holds", (dev.pairings[pid]["PK"], dev.pairings[pid]["ars"]), (w.site.pairings[pid]["PK"], w.site.pairings[pid]["ars"]))
        return pid

    retry(a, [1], profile=T, hybrid=0)
    retry(b, [1], profile=T, hybrid=1)
    retry(c, [1, 2], profile=F, hybrid=0)
    retry(d, [1, 2], profile=F, hybrid=1)
    w.pair(e, [1, 2, 3], profile=F, hybrid=1)               # three centres, two operators
    w.pair(a, [2], profile=T, hybrid=1)

    # -- the policy: the stricter of the two in every setting, written into the record
    w.config(tol_f=1, tol_t=0, min_centres=1, min_assurance=2, max_age=30)
    e.max_age, e.min_assurance = 10, 1
    pid = w.pair(e, [1, 3], profile=F, hybrid=0)
    ar = wire.decode_AssuranceRecord(w.site.pairings[pid]["ars"][0])
    same("the record carries the stricter of the two policies", (ar["profile"], ar["tolerance"], ar["min_centres"], ar["min_assurance"], ar["max_age_days"]), (F, 1, 2, 2, 10))
    w.config()
    e.max_age = 0
    b.tol[T] = 1                                            # 7.1: a tolerance at or above the number of contributions
    pid = w.pair(b, [3], profile=T, hybrid=1)
    w.level(pid, "tolerance 1 over one centre: it rests on the key exchange")

    def refuse(what, expect, cids=(1,), change=None, forge=None, **kw):
        tickets = w.tickets(x, cids)
        if change is not None:
            change(tickets)
        if forge is not None:
            tickets = {mc.u16(forge.pop("at", 1)): w.forge_ticket(forge.pop("by", 1), forge.pop("bind", x._bind), **forge)}
        kw.setdefault("profile", T)
        kw.setdefault("hybrid", 0)
        return w.probe(x, tickets, expect, what, **kw)

    def head(**fields):
        return lambda h, inner: h.update(fields)

    def sealed(**fields):
        return lambda h, inner: inner.update(fields)

    # step 2
    refuse("the head names another site", ("malformed", "SiteId"), tweak=head(site_id=rand(16)))
    refuse("mode 1 and no hybrid input", ("mode", "ModeRow"), mode=mc.HYBRID)
    refuse("mode 2 and a hybrid input", ("malformed", "Malformed"), hybrid=1, patch={55: 2})
    refuse("no hybrid input and a kex_bit of 1", ("malformed", "Malformed"), patch={57: 1})
    refuse("a hybrid input and a kex_bit of 255", ("malformed", "Malformed"), hybrid=1, patch={57: 255})
    refuse("profile 3", ("malformed", "Malformed"), patch={54: 3})
    refuse("a count of 0", ("malformed", "Malformed"), patch={58: 0})
    w.config(modes=(mc.SYM,))
    refuse("hybrid mode at a site that does not run it", ("mode", "ModeNotRun"), hybrid=1)
    w.config(modes=(mc.HYBRID,))
    refuse("symmetric-only mode at a site that does not run it", ("mode", "ModeNotRun"))
    w.config()
    # step 3
    refuse("a ticket whose head names another site", ("ticket", "TicketSite"), forge=dict(site_id=rand(16)))
    refuse("tickets in descending order", ("order", "TicketOrder"), cids=(1, 2), profile=F, order=[mc.u16(2), mc.u16(1)])
    twice = w.tickets(x, [1])
    twice[mc.u16(2)] = twice[mc.u16(1)]
    w.probe(x, twice, ("order", "TicketOrder"), "one ticket twice", profile=F, hybrid=0)
    refuse("two tickets under profile T", ("policy", "TicketCount"), cids=(1, 2))
    # step 4
    refuse("a ticket of a centre the site has no key at", ("centre", "TicketKey"), forge=dict(centre_id=9, at=9))
    refuse("a ticket that names generation 2", ("generation or epoch", "TicketKey"), forge=dict(g=2))
    refuse("a ticket that names the epoch before", ("generation or epoch", "TicketKey"), forge=dict(E=Env.now // EPOCH - 1))
    refuse("a ticket that does not open", ("open failed", "TicketOpen"), forge=dict(key=rand(32)))

    def spoil(tickets):
        t = tickets[mc.u16(1)]["Ticket"]
        t["sealed"] = t["sealed"][:-1] + bytes([t["sealed"][-1] ^ 1])
    refuse("a ticket with one bit of its sealed part changed", ("open failed", "TicketOpen"), change=spoil)
    refuse("a ticket bound to another request", ("ticket", "TicketBind"), forge=dict(bind=rand(32)))
    w.view(policy_version=3)
    refuse("a ticket made under an older policy table", ("ticket", "PolicyVersion"), forge=dict(policy_version=2))
    refuse("a ticket made under a newer policy table", None, forge=dict(policy_version=4))
    w.view(policy_version=1)
    now = Env.now
    refuse("a ticket that lives 601 seconds", ("ticket", "TicketLife"), forge=dict(expires_at=now + 601))
    refuse("a ticket that lives 599 seconds", ("ticket", "TicketLife"), forge=dict(expires_at=now + 599))
    refuse("a ticket issued 301 seconds ahead", ("ticket", "TicketEarly"), forge=dict(issued_at=now + 301))
    refuse("a ticket issued 300 seconds ahead", None, forge=dict(issued_at=now + 300))
    refuse("a ticket that expired 301 seconds ago", ("ticket", "TicketLate"), forge=dict(issued_at=now - 901))
    refuse("a ticket that expired 300 seconds ago", None, forge=dict(issued_at=now - 900))
    # step 5
    used = w.tickets(x, [1])
    w.probe(x, used, None, "a request that is taken", profile=T, hybrid=0)
    w.probe(x, used, ("replay", "Replay"), "its ticket in another request", profile=T, hybrid=0)
    # step 6
    refuse("a sealed part with one bit changed", ("open failed", "SealedOpen"), after=lambda fc: fc[:-1] + bytes([fc[-1] ^ 1]))
    refuse("a head with one bit of the device's nonce changed", ("open failed", "SealedOpen"), after=lambda fc: fc[:-79] + bytes([fc[-79] ^ 1]) + fc[-78:])
    refuse("a sealed profile that is not the head's", ("policy", "SealedProfile"), tweak=sealed(profile=F))
    refuse("refresh_of not zero, outside a session", ("refresh outside a session", "RefreshOutside"), tweak=sealed(refresh_of=rand(16)))
    refuse("base not zero beside a refresh_of of zero", ("malformed", "SealedOpen"), tweak=sealed(base=1))
    refuse("ar_hash not zero beside a refresh_of of zero", ("malformed", "SealedOpen"), tweak=sealed(ar_hash=rand(32)))
    # step 7
    refuse("profile F and one ticket", ("policy", "Operators"), profile=F)
    refuse("profile F and two centres of one operator", ("policy", "Operators"), cids=(2, 3), profile=F)
    refuse("a device that asks for three contributions and brings two", ("policy", "Operators"), cids=(1, 2), profile=F, tweak=sealed(min_centres=3))
    refuse("a device that asks for level 3 where the legs support 2", ("assurance", "Assurance"), tweak=sealed(min_assurance=3))
    refuse("a tolerance of 1 over one centre, with no hybrid input", ("assurance", "Assurance"), tweak=sealed(tolerance=1))
    w.config(min_assurance=3)
    refuse("a site that asks for level 3 where the legs support 2", ("assurance", "Assurance"), hybrid=1)
    w.config()
    # step 8
    refuse("an X25519 share whose output is zero", ("key exchange", "Kex"), hybrid=1,
           tweak=lambda h, inner: h.update(device_share=bytes(32) + h["device_share"][32:]))
    refuse("an ML-KEM key that is no encapsulation key", ("key exchange", "Kex"), hybrid=1,
           tweak=lambda h, inner: h.update(device_share=h["device_share"][:32] + b"\xff" * 1152 + h["device_share"][-32:]))

    # -- two checks fail at once: which one is named
    step("a replayed ticket, in descending order with a fresh one")
    fresh = w.tickets(x, [2])
    r, m = w.probe(x, {mc.u16(1): used[mc.u16(1)], mc.u16(2): fresh[mc.u16(2)]}, None, "a replayed ticket, in descending order with a fresh one",
                   compare=False, profile=F, hybrid=0, order=[mc.u16(2), mc.u16(1)])
    Counts.steps -= 1
    known("check-order", "the order of the set, or the replay store", r[:2] if r[0] == "no" else ("ok", ""), m[:2] if m[0] == "no" else ("ok", ""),
          ("no", "TicketOrder"), ("no", "replay"))
    step("refresh_of not zero, and a level the legs do not support")
    r, m = w.probe(x, w.tickets(x, [1]), None, "refresh_of not zero, and a level the legs do not support", compare=False, profile=T, hybrid=0,
                   tweak=sealed(refresh_of=rand(16), min_assurance=3))
    Counts.steps -= 1
    known("check-order", "refresh_of outside a session, or the level", r[:2] if r[0] == "no" else ("ok", ""), m[:2] if m[0] == "no" else ("ok", ""),
          ("no", "RefreshOutside"), ("no", "assurance"))
    w.stores()

    # -- what time removes: a stored response and its replay entries, 600 seconds after the latest expiry
    fc = w.probe(x, w.tickets(x, [1]), None, "a request that is taken", profile=T, hybrid=0) and x.built["fc"]
    keep = w.site.resp_store[mc.H(fc)][1]
    same("kept until 600 seconds after the ticket expires", keep, Env.now + 1200)
    w.at(keep - 1)
    first = w.site.resp_store[mc.H(fc)][0]
    same("one second before: the stored bytes", w.send(fc, what="the request again, one second before its response is dropped"), first)
    w.at(keep)
    w.send(fc, expect=("ticket", "TicketLate"), what="the request again, once its response is dropped")


def flow_sessions(env):
    """8.2: sessions and their records."""
    w = World(env, "sessions")
    w.first_by_relay(1)
    dev, other = w.device([1]), w.device([1])
    pid = w.pair(dev, [1], profile=T, hybrid=1)
    w.open(dev, pid, msg=wire.SessionOpen.encode(dict(sid=rand(16), device_nonce=rand(32))), expect=("unknown session id", "Sid"))
    w.open(dev, pid, msg=dev.open_message(pid)[:-1], expect=("malformed", "Malformed"))
    s = w.open(dev, pid)
    same("the pairing is pending until a record is verified", w.site.pairings[pid]["status"], "pending")
    w.stores()

    def raw(sess, seq, content, key=None):
        return wire.seal_record(sess["tx"] if key is None else key, sess["id"], seq, wire.encode_record_content(content))

    hello = dict(type=mc.DATA, payload=b"hello")
    w.record(raw(dict(s, id=rand(16)), 0, hello), expect=("no session", "Session"), what="a record that names no session")
    w.record(raw(s, 1, hello), expect=("sequence", "Sequence"), what="a record that is not the next in sequence")
    w.record(raw(s, 0, hello, key=rand(32)), expect=("open failed", "Open"), what="a record that does not open")
    w.record(raw(s, 0, hello)[:20], expect=("malformed", "Malformed"), what="a record cut short")
    w.session(s)
    same("still pending", w.site.pairings[pid]["status"], "pending")
    w.stores()
    w.data(dev, s, b"hello")
    same("active from the first record verified", w.site.pairings[pid]["status"], "active")
    w.stores()
    w.record(raw(s, 0, hello), expect=("sequence", "Sequence"), what="the first record again")
    w.data(dev, s, b"")
    w.data(dev, s, bytes(range(256)) * 64)                  # 16,384 bytes, the most a record carries
    t = w.open(dev, pid)                                    # a second session, at the same time
    w.data(dev, t, b"in the second session")
    w.data(dev, s, b"in the first again")
    same("two sessions, two channel bindings", s["cb"] != t["cb"], True)
    w.record(raw(dict(s, tx=t["tx"]), s["tseq"], hello), expect=("open failed", "Open"), what="a record of one session under the other's key")

    # -- 8.2: "A record that opens is the peer's, whatever its content. It takes its place in the
    # sequence, and it makes a pending pairing active (section 7.5), before its content is refused."
    n = w.site.sessions[s["id"]]["rseq"]
    w.record(raw(s, s["tseq"], dict(type=mc.STATE, payload=dict(generation=0, sid=rand(16)))), expect=("type", "RecordType"),
             what="a state record from the device")
    same("it took its place in the sequence at each site", (int(w.R.call("session", s["id"])[3]), w.site.sessions[s["id"]]["rseq"]), (n + 1, n + 1))
    s["tseq"] += 1
    w.record(wire.seal_record(s["tx"], s["id"], s["tseq"], bytes([9])), expect=("type", "Malformed"), what="a record whose content is of no type")
    s["tseq"] += 1
    w.session(s)
    w.data(dev, s, b"the record after them")
    pid2 = w.pair(other, [1], profile=T, hybrid=0)
    u = w.open(other, pid2)
    same("the pairing is pending at each site", (w.R.call("pairing", pid2)[3] == "1", w.site.pairings[pid2]["status"] == "active"), (False, False))
    w.record(raw(u, 0, dict(type=mc.STATE, payload=dict(generation=0, sid=rand(16)))), expect=("type", "RecordType"),
             what="a state record, first in a pending pairing")
    same("that record made the pairing active at each site", (w.R.call("pairing", pid2)[3] == "1", w.site.pairings[pid2]["status"] == "active"), (True, True))
    same("the Rust site stored that before it answered (5.10)", w.R.call("stored"), w.R.call("state"))
    w.stores()
    u["tseq"] += 1
    w.session(u)
    w.data(other, u, b"the record after it")


def flow_advance(env):
    """8.3: advance."""
    w = World(env, "advance")
    w.first_by_relay(1)
    dev = w.device([1])
    pid = w.pair(dev, [1], profile=T, hybrid=1)
    old = dev.open_message(pid)
    s = w.open(dev, pid)
    w.advance(dev, s, moved=1)                              # the first act of the first session
    same("generation 1", w.site.pairings[pid]["gen"], 1)
    w.advance(dev, s, moved=0, base=0)                      # a repeated advance finds the site ahead
    w.advance(dev, s, moved=0, base=7)                      # one that names a generation not yet reached
    w.open(dev, pid, msg=old, expect=("unknown session id", "Sid"))    # only the sid of the current generation
    w.data(dev, s, b"the session opened under the old key goes on")
    w.advance(dev, s, moved=1, deliver=False)               # the state record is lost
    same("the device is one generation behind", (dev.pairings[pid]["gen"], w.site.pairings[pid]["gen"]), (1, 2))
    w.open(dev, pid, expect=("unknown session id", "Sid"))  # its current key is the site's old one
    t = w.open(dev, pid, which="next")                      # the site accepts under the next: the device adopts it
    w.agree(dev, pid)
    for _ in range(3):
        w.advance(dev, t, moved=1)
    same("generation 5", w.site.pairings[pid]["gen"], 5)
    w.data(dev, t, b"after five advances")


def flow_refresh(env):
    """8.4: refresh, what stops one, and giving one up by an advance."""
    w = World(env, "refresh")
    w.first_by_relay(1), w.first_by_relay(2)
    w.view(operators={1: 10, 2: 20})
    dev, hyb = w.device([1, 2]), w.device([1, 2])
    pid = w.pair(dev, [1], profile=T, hybrid=0)
    s = w.open(dev, pid)
    w.advance(dev, s, moved=1)
    ih = w.site.identity_hash

    def honest(sess, d, cids, profile):
        fc = d.fc_build(w.site_id, ih, w.tickets(d, cids), profile=profile, refresh_pid=sess["pid"])
        return fc

    def sealed(**fields):
        return lambda h, inner: inner.update(fields)

    # -- a refresh under T, and what it leaves
    used = w.tickets(dev, [1])
    w.refresh(dev, s, dev.fc_build(w.site_id, ih, used, profile=T, refresh_pid=pid))
    same("generation 2, two records", (w.site.pairings[pid]["gen"], len(w.site.pairings[pid]["ars"])), (2, 2))
    w.level(pid, "after a refresh")
    w.data(dev, s, b"the session goes on across a refresh")

    # -- refreshes that change nothing
    gen = w.site.pairings[pid]["gen"]
    w.bad_refresh(dev, s, used, ("replay", "Replay"), "a refresh on tickets already used", profile=T)
    w.bad_refresh(dev, s, w.tickets(dev, [1]), ("refresh base", "RefreshBase"), "a refresh that names a later generation", profile=T, tweak=sealed(base=gen + 1))
    w.bad_refresh(dev, s, w.tickets(dev, [1]), ("refresh base", "RefreshBase"), "a refresh that names an earlier generation", profile=T, tweak=sealed(base=gen - 1))
    w.bad_refresh(dev, s, w.tickets(dev, [1]), ("refresh base", "RefreshOf"), "a refresh of another pairing", profile=T, tweak=sealed(refresh_of=rand(16)))
    w.bad_refresh(dev, s, w.tickets(dev, [1]), ("refresh base", "RefreshOf"), "a request for a new pairing, sent as a refresh", profile=T,
                  tweak=sealed(refresh_of=Z16, base=0, ar_hash=Z32))
    w.bad_refresh(dev, s, w.tickets(dev, [1]), ("mode", "RefreshMode"), "a refresh that names the other mode", profile=T, mode=mc.HYBRID)
    w.bad_refresh(dev, s, w.tickets(dev, [1]), ("the two sides would build different assurance records", "ArHash"),
                  "a refresh whose ar_hash is of another record", profile=T, tweak=sealed(ar_hash=rand(32)))
    w.bad_refresh(dev, s, w.tickets(dev, [1]), ("assurance", "Assurance"), "a refresh that asks for a level the legs do not support", profile=T,
                  tweak=sealed(min_assurance=3))
    w.bad_refresh(dev, s, w.tickets(dev, [1, 2]), ("policy", "TicketCount"), "a refresh under T with two tickets", profile=T)
    same("nothing moved", (w.site.pairings[pid]["gen"], len(w.site.pairings[pid]["ars"])), (gen, 2))

    # -- from T to F, and never back
    w.refresh(dev, s, honest(s, dev, [1, 2], F))
    same("the stored policy is F, with two contributions", (w.site.pairings[pid]["policy"]["profile"], w.site.pairings[pid]["policy"]["min_centres"]), (F, 2))
    w.bad_refresh(dev, s, w.tickets(dev, [1]), ("policy", "RefreshProfile"), "a refresh under T of a pairing stored as F", profile=T)
    w.level(pid, "after the refresh under F")

    # -- the site's policy and the device's, as they stand at the refresh
    w.config(min_assurance=2, max_age=30)
    dev.max_age = 10
    w.refresh(dev, s, honest(s, dev, [1, 2], F))
    pol = w.site.pairings[pid]["policy"]
    same("the stricter of three", (pol["min_assurance"], pol["max_age"]), (2, 10))
    w.config()
    dev.max_age = 0
    w.refresh(dev, s, honest(s, dev, [1, 2], F))
    pol = w.site.pairings[pid]["policy"]
    same("a refresh lowers no setting", (pol["min_assurance"], pol["max_age"]), (2, 10))

    # -- the modes a site runs do not bear on a refresh
    hpid = w.pair(hyb, [1], profile=T, hybrid=1)
    w.config(modes=(mc.SYM,))
    h = w.open(hyb, hpid)
    w.advance(hyb, h, moved=1)
    w.refresh(hyb, h, honest(h, hyb, [1], T))               # mode 1, no hybrid input
    same("a pairing made in hybrid mode, refreshed at a site that no longer runs it", w.site.pairings[hpid]["mode"], mc.HYBRID)
    w.bad_refresh(hyb, h, w.tickets(hyb, [1]), ("mode", "RefreshMode"), "a refresh of it that names symmetric-only mode", profile=T, mode=mc.SYM)
    w.config()

    # -- giving up a refresh: the advance arrives first
    fc = honest(s, dev, [1, 2], F)
    same("the device holds a pending key", dev.pairings[pid]["pending"] is not None, True)
    w.advance(dev, s, moved=1)
    same("the device adopted the advance key and dropped the pending one", dev.pairings[pid]["pending"], None)
    w.refresh(dev, s, fc, why=("refresh base", "RefreshBase"))      # it names a generation that is past
    w.agree(dev, pid)

    # -- giving up a refresh that had committed: the state record names the refresh key.
    #    The refresh goes in one session, which dies before its answer comes. The advance
    #    goes in another, opened before.
    u = w.open(dev, pid)
    fc = honest(s, dev, [1, 2], F)
    w.refresh(dev, s, fc, deliver=False)
    same("the site moved and the device does not know", (w.site.pairings[pid]["gen"], dev.pairings[pid]["gen"]), (dev.pairings[pid]["gen"] + 1, dev.pairings[pid]["gen"]))
    records = len(dev.pairings[pid]["ars"])
    w.advance(dev, u, moved=0)
    same("the device adopted the refresh key, its record and its policy", len(dev.pairings[pid]["ars"]), records + 1)

    # -- or it learns it from a session accepted under the refresh key
    fc = honest(u, dev, [1, 2], F)
    w.refresh(dev, u, fc, deliver=False)
    w.open(dev, pid, expect=("unknown session id", "Sid"))
    w.open(dev, pid, which="next", expect=("unknown session id", "Sid"))
    t = w.open(dev, pid, which="refresh")
    w.agree(dev, pid)
    w.data(dev, t, b"under the refresh key")
    w.level(pid, "at the end")


def flow_breach(env):
    """9.5: a breach interval that touches a leg, when a ticket is admitted and when a stored record is scored."""
    w = World(env, "breach")
    ops = {c: w.first_by_relay(c) for c in (1, 2)}
    w.view(operators={1: 10, 2: 20})
    e0 = Env.now // EPOCH
    a, b, x = w.device([1, 2]), w.device([1, 2]), w.device([1, 2])
    t1 = Env.now
    fed = w.pair(a, [1, 2], profile=F, hybrid=0)
    hyb = w.pair(b, [2], profile=T, hybrid=1)
    same("both records are established now", wire.decode_AssuranceRecord(w.site.pairings[fed]["ars"][0])["established_at"], t1)

    def table(rows, what, expect_fed, expect_hyb):
        w.view(breaches=rows, devices=False)
        same("%s: the level under F, two centres" % what, w.level(fed, what), expect_fed)
        same("%s: the level under T, one centre and a key exchange" % what, w.level(hyb, what), expect_hyb)

    # -- scoring a stored record
    table({}, "no breach", 2, 2)
    table({2: [(t1 + 1201, OPEN)]}, "a breach of centre 2 that began 1,201 seconds after the record", 2, 2)
    table({2: [(t1 + 1200, OPEN)]}, "one that began 1,200 seconds after", 0, 1)
    table({2: [(t1 - 9000, OPEN)]}, "one that has not ended", 0, 1)
    asked_from = (e0 - 1) * EPOCH                           # generation 1: the epoch before E_eff
    table({2: [(asked_from - 5000, asked_from - 301)]}, "one that ended more than 300 seconds before the key could have been asked for", 2, 2)
    table({2: [(asked_from - 5000, asked_from - 300)]}, "one that ended exactly 300 seconds before", 0, 1)
    table({2: [(asked_from - 5000, asked_from - 301), (t1 - 10, t1 + 10)]}, "two intervals, one of which touches", 0, 1)
    table({1: [(t1 - 10, OPEN)], 2: [(t1 - 10, OPEN)]}, "both centres", 0, 1)
    table({1: [(t1 - 10, OPEN)]}, "centre 1 alone", 0, 2)
    w.view(breaches={}, kex_trusted=0, devices=False)
    same("no exchange trusted: the level under T", w.level(hyb, "the table trusts no key exchange"), 2)
    w.view(kex_trusted=0, breaches={2: [(t1 - 10, OPEN)]}, devices=False)
    same("no exchange trusted and the centre breached", w.level(hyb, "a breach and no trusted exchange"), 0)
    w.view(kex_trusted=2, breaches={}, operators={1: 10, 2: 10}, devices=False)
    same("one operator runs both centres: under F with tolerance 1", w.level(fed, "both centres pass to one operator"), 0)
    w.view(operators={1: 10, 2: 20}, devices=False)
    same("back to two operators", w.level(fed, "two operators again"), 2)

    # -- admitting a ticket
    def admit(what, expect, cids=(2,), **kw):
        kw.setdefault("profile", T)
        kw.setdefault("hybrid", 0)
        return w.probe(x, w.tickets(x, cids), expect, what, **kw)

    now = Env.now
    w.view(breaches={2: [(now - 100, OPEN)]}, devices=False)
    admit("a ticket of a centre whose breach has not ended", ("ticket", "BreachedLeg"))
    admit("the same, with a hybrid input that would carry level 1", ("ticket", "BreachedLeg"), hybrid=1)
    admit("two tickets, one of them that centre's", ("ticket", "BreachedLeg"), cids=(1, 2), profile=F)
    admit("a ticket of the other centre", None, cids=(1,))
    w.view(breaches={2: [(now + 1200, OPEN)]}, devices=False)
    admit("a breach that begins 1,200 seconds after the ticket", ("ticket", "BreachedLeg"))
    w.view(breaches={2: [(now + 1201, OPEN)]}, devices=False)
    admit("a breach that begins 1,201 seconds after the ticket", None)

    # -- a breach that has ended touches the leg until the site's key there is renewed
    start, end = now - 50, now + 50
    w.at(now + 400)
    w.view(breaches={2: [(start, end)]}, devices=False)
    admit("a breach that has ended, on the key held through it", ("ticket", "BreachedLeg"))
    e = Env.now // EPOCH
    w.at((e + 2) * EPOCH + 10)                              # two epochs on: a component asked for now is past the end by any count
    request = w.take(2, comp=w.relay(ops[2], 2), hop=1)
    w.activate(2, request)
    admit("the old generation, while the change waits", ("ticket", "BreachedLeg"))
    w.at((e + 4) * EPOCH - 100)
    before = w.tickets(x, [2])
    w.at((e + 4) * EPOCH + 10)
    w.legs()
    w.probe(x, before, ("ticket", "BreachedLeg"), "a ticket of the old generation for the epoch before, after the change", profile=T, hybrid=0)
    w.view(breaches={2: [(start, end)]}, devices=True)
    renewed = w.pair(a, [1, 2], profile=F, hybrid=0)        # an honest device now builds on the renewed key
    row = wire.decode_AssuranceRecord(w.site.pairings[renewed]["ars"][0])["centres"][1]
    same("the row of centre 2: generation 2, in effect from the epoch of the change", (row["g"], row["E_eff"]), (2, e + 4))
    same("the renewed leg counts", w.level(renewed, "a record made on the renewed key"), 2)
    same("the record made on the old key still counts for nothing there", w.level(fed, "the first record, with the ended breach listed"), 0)
    late = (e + 1) * EPOCH - 300                            # generation 2 took effect in e + 4: asked for no earlier than e + 1
    w.view(breaches={2: [(start, late)]}, devices=False)
    same("an end exactly 300 seconds before the asking", w.level(renewed, "the end of the breach moved to 300 seconds before the asking"), 0)
    w.view(breaches={2: [(start, late - 1)]}, devices=False)
    same("an end 301 seconds before the asking", w.level(renewed, "one second earlier"), 2)


def flow_rules(env):
    """The three rules of layers 1 to 4 that the model took after the site role's findings and
    the eleventh review: `held_request`, `declared_break` and `standing_centre`."""
    assert mc.RULES["held_request"] and mc.RULES["declared_break"] and mc.RULES["standing_centre"]
    nobody = "no request of this site's asked for that component"

    # -- 6.10: one reply for one request, and no request while a component is held
    w = World(env, "one request, one reply")
    w.centre(1)
    e = Env.now // EPOCH + 1
    w.at(e * EPOCH + 10)
    reply = w.ask_tls(1)
    first = w.request[1]
    second = w.ask_tls(1, send=False)                       # nothing is held yet: a second request is built
    request = w.take(1, reply=reply, kex=1, request=first)
    same("the first request is dropped and the second kept", w.asking(1), [second])
    w.ask_tls(1, expect=(HOLDS, "ComponentHeld"))           # one in hand
    # a reply to the second request while the component is in hand: refused, and its request dropped
    w.take(1, reply=reply, kex=1, request=second, expect=(HOLDS, "ComponentHeld"))
    same("the request it answered is dropped by both", w.asking(1), [])
    w.requests(1)
    w.activate(1, request)
    # the first key is in use at once: nothing is waited on, and the site may ask again
    reply = w.ask_tls(1)
    third = w.request[1]
    spare = w.ask_tls(1, send=False)                        # built while nothing is held
    request = w.take(1, reply=reply, kex=1, request=third)
    w.activate(1, request)
    due = w.site.centres[mc.u16(1)]["change"]["E_eff"]
    w.ask_tls(1, expect=(HOLDS, "ComponentHeld"))           # a change is waited on
    # a reply to the request kept, while the change is waited on: refused, and its request dropped
    late = dict(component_id=rand(16), sk=rand(32))
    w.take(1, reply=wire.SiteComponentReply.encode(late), kex=1, request=spare, expect=(HOLDS, "ComponentHeld"))
    same("the request it answered is dropped by both, and the change is still waited on",
         (w.asking(1), w.site.centres[mc.u16(1)]["change"] is not None, w.leg(1)["scheduled"] != "-"), ([], True, True))
    # a component an operator carries, 100 seconds before the change: refused, and nothing of it is held
    w.at(due * EPOCH - 100)
    carried = (rand(16), rand(32), w.now)
    w.take(1, comp=carried, expect=(HOLDS, "ComponentHeld"))
    w.at(due * EPOCH - 1)
    w.ask_tls(1, expect=(HOLDS, "ComponentHeld"))
    w.at(due * EPOCH)
    step("the first second of the epoch of the change, with nothing done since")
    w.ask_tls(1, send=False)                                # by its own clock the change has come
    same("the model's site waits on no change", w.site.centres[mc.u16(1)]["change"], None)
    w.legs()
    # "An operator who is refused loses nothing, and brings the same component again"
    w.at(due * EPOCH + 100)
    w.take(1, comp=carried)
    w.requests(1)
    w.legs()
    # a reply that comes too late drops its request all the same
    w.centre(2)
    w.at((due + 2) * EPOCH + 10)
    reply = w.ask_tls(2)
    old = w.request[2]
    w.at((due + 3) * EPOCH + 10)
    newer = w.ask_tls(2, send=False)
    w.at((due + 4) * EPOCH + 10)
    w.take(2, reply=reply, kex=1, request=old, expect=("the component was asked for too long ago", "ActivationEpoch"))
    same("the request it answered is dropped by both", w.asking(2), [newer])
    step("the same late reply again")
    f = wire.SiteComponentReply.decode(reply)
    m = attempt(lambda: w.site.component_begin(mc.u16(2), f["component_id"], f["sk"], 1, 3, 1, nonce=rand(32), request=old))
    r = w.R.attempt("comp_reply", 2, old, reply, 1, w.now)
    outcome("the same late reply again", r, m, (nobody, "State"))
    w.legs()

    # -- 11.1, 11.3: a declared break
    w = World(env, "a declared break")
    w.first_by_relay(1)
    w.config(min_assurance=1)
    one, two, late, x = w.device([]), w.device([1]), w.device([1]), w.device([1])
    w.enrol(one, 1, level=1, kex=1)                         # a network component over exchange 1, which the table trusts
    weak = w.pair(one, [1], profile=T, hybrid=0)
    hyb = w.pair(two, [1], profile=T, hybrid=1)
    same("a level 1 claim on a trusted exchange: level 1", w.level(weak, "before the break"), 1)
    same("a pairing that rests on its centre: level 2", w.level(hyb, "before the break"), 2)
    w.view(flags=1)                                         # the table still names exchange 1 as trusted
    same("the model's site trusts no exchange, and holds the break", (w.site.trusted_bits, w.site.broken), (0, True))
    same("the level 1 claim counts for nothing", w.level(weak, "a break is declared"), 0)
    same("what rests on a centre stands", w.level(hyb, "a break is declared"), 2)
    w.probe(x, w.tickets(x, [1]), ("break", "BreakDeclared"), "a new pairing in hybrid mode while a break is declared", profile=T, hybrid=1)
    w.pair(late, [1], profile=T, hybrid=0)                  # symmetric-only pairings go on
    w.probe(one, w.tickets(one, [1]), ("assurance", "Assurance"), "a level 1 claim, symmetric-only, while a break is declared", profile=T, hybrid=0)
    w.view(flags=2)                                         # another bit of the flags declares nothing
    same("the exchange is trusted again", (w.site.trusted_bits, w.level(weak, "the flags set another bit")), (2, 1))
    w.view(flags=0, kex_trusted=0)                          # a table that trusts nothing declares no break
    same("no exchange is trusted, and no break is held", (w.site.trusted_bits, w.site.broken), (0, False))
    w.pair(late, [1], profile=T, hybrid=1)
    # bit 15 is never trusted
    w.view(kex_trusted=0x8002)
    same("the model's site does not trust bit 15", w.site.trusted_bits, 0x0002)
    fifteen = w.device([])
    w.enrol(fifteen, 1, level=1, kex=15)                    # a network component over an exchange numbered 15
    w.probe(fifteen, w.tickets(fifteen, [1]), ("assurance", "Assurance"), "a level 1 claim that rests on bit 15, under a table that sets bit 15",
            profile=T, hybrid=0)

    # -- 7.5, step 3: a centre that is not in use
    w = World(env, "a centre not in use")
    w.first_by_relay(1, op_level=3), w.first_by_relay(2, op_level=3)
    w.view(operators={1: 10, 2: 20})
    a, b, x = w.device([1, 2]), w.device([1, 2]), w.device([1, 2])
    w.pair(a, [1, 2], profile=F, hybrid=0)
    w.view(stopped=[2])
    same("the model's site takes nothing from centre 2", w.site.unused, {mc.u16(2)})
    w.probe(x, w.tickets(x, [2]), ("centre", "CentreInactive"), "a ticket of a centre the site does not use", profile=T, hybrid=0)
    w.probe(x, w.tickets(x, [1, 2]), ("centre", "CentreInactive"), "tickets of two centres, one not in use", profile=F, hybrid=0)
    w.pair(b, [1], profile=T, hybrid=0)                     # the other centre alone
    w.view(stopped=[])
    w.pair(b, [1, 2], profile=F, hybrid=0)


def flow_known(env):
    """The differences of the table, each in a world of its own, since the two sites part ways."""
    # -- 7.1: min_centres 0 under T
    w = World(env, "min_centres 0")
    w.first_by_relay(1)
    dev = w.device([1])
    w.config(min_centres=0)
    step("a site and a device that both say min_centres 0, under T")
    r, m = w.probe(dev, w.tickets(dev, [1]), None, "min_centres 0 on both sides", compare=False, profile=T, hybrid=0,
                   tweak=lambda h, inner: inner.update(min_centres=0))
    Counts.steps -= 1
    same("both take it", (r[0], m[0]), ("ok", "ok"))
    mine = wire.decode_AssuranceRecord(list(w.site.pairings.values())[0]["ars"][0])["min_centres"]
    theirs = wire.decode_AssuranceRecord(bytes.fromhex(w.R.call("history", w.R.call("pairings")[0])[0]))["min_centres"]
    same("min_centres in the assurance record is 1 on both sides", (theirs, mine), (1, 1))

    # -- 7.5: a pairing still pending after 24 hours
    w = World(env, "pending 24 hours")
    w.first_by_relay(1)
    dev = w.device([1])
    pid = w.pair(dev, [1], profile=T, hybrid=0)
    made = Env.now
    w.at(made + 86399)
    s = w.open(dev, pid)
    same("one second short of 24 hours: the session opens", s is not None, True)
    w.at(made + 86400)
    step("a SessionOpen for a pairing still pending after 24 hours")
    msg, nonce = dev.open_message(pid), rand(32)
    m = attempt(lambda: w.site.handle_open(msg, nonce))
    r = w.R.attempt("open", w.now, nonce, msg)
    known("pending-24h", "a SessionOpen for a pairing pending for 24 hours", (r[0], r[1] if r[0] == "no" else ""), m[0], ("no", "Sid"), "ok")
    w.R.call("tick", w.now)
    known("pending-24h", "whether the pairing is still held", w.R.call("pairings")[0] != "-", pid in w.site.pairings, False, True)


# ------------------------------------------------------------------ layer 5: a world, twice

ALERT = {"ManifestSignedTwice": "two manifests under one number", "TableSignedTwice": "two tables under one number",
         "TwoHistories": "a centre with two histories", "RecordSignedTwice": "two records under one number"}
ENTRY_ALERT = {"OtherIdentity": "another identity key", "Announced": "a change of identity key announced", "Absent": "the site is absent"}
ALARM = {"governance signed two manifests with one number": "two manifests under one number",
         "governance signed two policy tables with one number": "two tables under one number",
         "a centre signed two snapshots under one number": "a centre with two histories",
         "a centre shows another identity key for this site": "another identity key",
         "a change of identity key is announced for this site": "a change of identity key announced"}


class World5(World):
    """A world whose site takes its record, its online key, who runs each centre and the policy
    table from layer 5 itself. Every object is made twice (`layer5.py`): the model's bytes for
    `l5.Reader` and `l5.Publisher`, and the structure of section 12 for the Rust site."""

    def __init__(self, env, name, centres=((1, 10), (2, 20)), suspended=((3, 30),), quorum=3, ready=True):
        super().__init__(env, name, bare=True)
        s = self.site
        # 10.3: "A reader that has taken no table holds number 0: no centre is compromised, no break
        # is declared, and of the key exchanges of section 5.9 only identifier 1 is trusted."
        s.policy_version, s.trusted_bits, s.compromised = 0, 0b10, {}
        self.kex = 0b10
        self.fed = Federation(mc, l5, wire, env.ossl)
        self.fed.bind_identity(s.identity, self.identity.public)
        self.idfile = env.keyfile(self.identity)[0]
        self.gov = [rand(32) for _ in range(3)]
        self.witnesses = [(100 + i, 900 + i, rand(32)) for i in range(4)]
        self.pubs, self.last, self.snapshot_key, self.twice_record = {}, {}, {}, set()
        self.cert = self.certificate(Env.now - 1000, Env.now + 80 * 86400)
        self.cert_id = s.cert_id = wire.cert_id(self.cert.wire)
        rows = []
        for c, operator in centres:
            self.centre(c)
            self.pubs[c] = l5.Publisher(self.centres[c], operator)
            self.snapshot_key[c] = self.pubs[c].key
            rows.append((mc.u16(c), operator, l5.ACTIVE, self.pubs[c].key))
        for c, operator in suspended:
            self.snapshot_key[c] = rand(32)
            rows.append((mc.u16(c), operator, l5.SUSPENDED, self.snapshot_key[c]))
        self.rows = sorted(rows)
        step("the manifest pinned")
        self.m, raw = self.fed.manifest(1, Env.now, None, 2, self.gov, quorum, self.witnesses, self.rows, [0, 1])
        self.reader = l5.Reader(self.m.model[0])
        self.took_manifest(self.m)
        self.R.call("pin", raw)
        self.held()
        self.first_record = self.shown_record = self.record(1, [self.cert])
        if not ready:
            return
        self.wait(10)
        self.take_record(self.first_record)
        self.install(self.cert, self.online)
        self.wait(10)
        self.table(1)

    # ---- what the model's endpoints take from a manifest and a table
    def took_manifest(self, tw):
        l5.apply_manifest(self.site, self.reader.manifest, self.reader.stopped)
        for d in self.devices:
            d.operators = dict(self.site.operators)
        for pub in self.pubs.values():
            pub.learn(manifest=tw.model)

    def decision(self, what, r, m, expect):
        """expect: (what the model does: "taken" or its reason, what the Rust site does: its word or its check)."""
        rust = (r[1][0] if r[1] else "ok") if r[0] == "ok" else r[1]
        model = "taken" if m[0] == "ok" else m[1]
        a = same("%s: what the Rust site does" % what, rust, expect[1])
        b = same("%s: what the model does" % what, model, expect[0])
        return a and b

    def alerts(self):
        out = self.R.call("alerts", self.now)[0]
        return [] if out == "-" else [(a.split("{")[0], a) for a in out.split(";")]

    def held(self):
        """The manifest, the record and the online keys held, and what the owner has been told."""
        out = self.R.call("held")
        same("the number of the manifest held", int(out[0]), self.reader.manifest["version"])
        rust = set()
        for kind, a in self.alerts():
            if kind in ALERT:
                rust.add((ALERT[kind], int(a.split(":")[1].rstrip("}"))))
        model = {(ALARM[k], v if isinstance(v, int) else int.from_bytes(v, "big")) for k, v in self.reader.alarms if ALARM[k] in ALERT.values()}
        same("what the owner is told: of governance, of a centre with two histories, of two records", rust, model | self.twice_record)

    # ---- manifests and tables
    def manifest(self, version, issued=None, prev="held", gov=None, signing=None, signers=(0, 1), rows=None, witnesses=None, quorum=3, threshold=2):
        prev = self.reader.manifest_bytes if prev == "held" else prev
        tw, _ = self.fed.manifest(version, Env.now if issued is None else issued, prev, threshold, self.gov if gov is None else gov, quorum,
                                  self.witnesses if witnesses is None else witnesses, self.rows if rows is None else rows, list(signers),
                                  signing=self.gov if signing is None else signing)
        return tw

    def take_manifest(self, tw, expect=("taken", "New"), what="a manifest"):
        step(what)
        m = attempt(lambda: self.reader.accept_manifest(*tw.model))
        r = self.R.attempt("manifest", self.now, tw.wire)
        self.decision("the manifest", r, m, expect)
        if m[0] == "ok":
            self.took_manifest(tw)
        self.held()

    def table(self, version, issued=None, kex=2, flags=0, intervals=(), manifest_version=None, signers=(0, 1), gov=None,
              expect=("taken", "New"), what=None):
        tw = self.fed.policy(version, Env.now if issued is None else issued,
                             self.reader.manifest["version"] if manifest_version is None else manifest_version, kex, flags,
                             [(mc.u16(c), a, b) for c, a, b in intervals], self.gov if gov is None else gov, list(signers))
        return self.take_table(tw, expect, what or "policy table %d" % version)

    def take_table(self, tw, expect=("taken", "New"), what="a policy table"):
        step(what)
        m = attempt(lambda: self.reader.accept_policy(*tw.model))
        r = self.R.attempt("policy", self.now, tw.wire)
        self.decision("the policy table", r, m, expect)
        if m[0] == "ok":
            l5.apply_policy(self.site, m[1])
            for d in self.devices:
                l5.apply_policy(d, m[1])
            for pub in self.pubs.values():
                pub.learn(policy=tw.model)
        self.held()
        return tw

    # ---- the site's record and its certificates
    def certificate(self, not_before, not_after, online=None, signer=None, site_id=None):
        online = self.online if online is None else online
        signer = (self.site.identity, self.identity) if signer is None else signer
        return self.fed.cert(signer[0], signer[1], self.site_id if site_id is None else site_id, online.public, not_before, not_after,
                             rand=rand(32), sig_alg=online.sig_alg)

    def set_policy(self, tol_f=1, tol_t=0, min_centres=1, min_assurance=1, max_age=0, modes=(mc.HYBRID, mc.SYM)):
        s = self.site
        s.tol, s.min_centres, s.min_assurance, s.max_age, s.modes = {F: tol_f, T: tol_t}, min_centres, min_assurance, max_age, set(modes)

    def record(self, version, certs=(), issued=None, identity=None, signer=None, grants_from=0, carry=None, **policy):
        """A record of the site, made offline: the Twin, with `signed` (the SignedRecord of 12.11).
        certs: the certificates it lists. carry: those sent with it, if not all of them."""
        s = self.site
        keep = (dict(s.tol), s.min_centres, s.min_assurance, s.max_age, set(s.modes))
        self.set_policy(**policy)
        ident = (s.identity, self.identity) if identity is None else identity
        rec = self.fed.record(s, NAME, version, ident[0], ident[1], certs=certs, issued=issued, signer=signer, grants_from=grants_from)
        s.tol, s.min_centres, s.min_assurance, s.max_age, s.modes = keep
        rec.policy, rec.version, rec.rand, rec.certs = policy, version, rand(32), list(certs if carry is None else carry)
        rec.signed = self.fed.signed_record(rec, rand=rec.rand, certs=[c.wire for c in rec.certs])
        return rec

    def take_record(self, rec, expect=("taken", "New"), at=1, what=None):
        """The Rust site installs its record. The model's centre is sent the same record, since a
        site checks its own record as a centre checks one (10.7)."""
        step(what or "the site's record, version %d" % rec.version)
        pub = self.pubs[at]
        m = attempt(lambda: pub.register(rec.model[0], rec.model[1], certs=[c.model for c in rec.certs], validate=lambda name, ih: l5.HTTPS))
        r = self.R.attempt("take_record", self.now, rec.signed)
        self.decision("the record", r, m, expect)
        if r[0] == "ok" and r[1][0] == "New":
            self.shown_record = rec
            self.set_policy(**rec.policy)            # 7.1: the site's policy is the one its record states
            self.record_version = self.device_record_version = rec.version
            for d in self.devices:
                d.learn_site_policy(self.site_id, self.site.published_policy(), version=rec.version)
        if r[0] == "ok" and r[1][0] == "Twice":
            self.twice_record.add((ALERT["RecordSignedTwice"], rec.version))
        self.held()
        same("the number of the record held", self.R.call("held")[1], str(pub.sites[self.site_id]["parsed"]["version"]) if self.site_id in pub.sites else "-")

    def install(self, cert, key, expect=None, what="an online key and its certificate"):
        """The Rust site is given an online key. The model's holder of the record reads the certificate (10.8)."""
        step(what)
        held = self.pubs[1].sites[self.site_id]["parsed"]
        m = attempt(lambda: l5.online_key(held, cert.model, Env.now))
        r = self.R.attempt("install_online", self.now, cert.wire, self.env.keyfile(key)[1])
        if expect is None:
            if same("the certificate: taken by both", (r[0] if r[0] == "ok" else r, m[0] if m[0] == "ok" else m), ("ok", "ok")):
                same("its cert_id", unhex(r[1][0]), wire.cert_id(cert.wire))
                same("the online key the model's holder reads from it", m[1], key.public)
        else:
            same("the certificate: what the Rust site does", (r[0], r[1] if r[0] == "no" else ""), ("no", expect[1]))
            same("the certificate: what the model's holder does", (m[0], m[1] if m[0] == "no" else ""), ("no", expect[0]))

    def online_keys(self):
        out = self.R.call("held")[2]
        return {} if out == "-" else {bytes.fromhex(x.split(":")[0]): (int(x.split(":")[1]), int(x.split(":")[2])) for x in out.split(",")}

    # ---- snapshots
    def entry_value(self, version=1, record=None, identity=None, g=0, e_eff=0, component=Z16, status=None, pending=Z32, pending_from=0):
        return l5.entry_bytes(l5.ACTIVE if status is None else status, version, mc.H(record) if record else Z64,
                              l5.identity_hash(self.site.identity if identity is None else identity), T0, l5.HTTPS, g, e_eff, component,
                              pending, pending_from)

    def snap(self, c, entries=None, witnesses=(), seq=None, time=None, prev="last", key=None, table="held", manifest="held", under=None, **fault):
        """A snapshot of centre c, made by hand: an honest one, or with `fault` written into it."""
        last = self.last.get(c)
        if time is None:
            self.wait(1)
        tw = self.fed.snapshot(self.snapshot_key[c] if key is None else key, mc.u16(c),
                               (last.seq + 1 if last else 1) if seq is None else seq, Env.now if time is None else time,
                               last if prev == "last" else prev,
                               l5.leaves_of({(l5.SITES, k): v for k, v in (entries or {}).items()}),
                               self.reader.manifest_bytes if manifest == "held" else manifest,
                               self.reader.policy_bytes if table == "held" else table,
                               witnesses=[(wid, k) for wid, _, k in witnesses], under=under, **fault)
        tw.seq, tw.c = tw.wire["fields"]["seq"], c
        return tw

    def publish(self, c, witnesses=()):
        """The model's centre states its registry, and the twin of what it signed."""
        self.wait(1)
        pub = self.pubs[c]
        snap = pub.publish()
        f = l5.parse_snapshot(snap["bytes"])
        tw = self.fed.snapshot(pub.key, pub.cid, f["seq"], f["time"], self.last.get(c), snap["leaves"], pub.manifest[0], pub.policy[0],
                               witnesses=[(wid, k) for wid, _, k in witnesses])
        assert tw.model["bytes"] == snap["bytes"], "the twin is not what the model's centre signed"
        tw.seq, tw.c = f["seq"], c
        self.last[c] = tw
        return tw

    def read(self, tw, expect=("taken", "New"), what=None, answer=True):
        """A snapshot is shown to both readers. If both take it, the site reads its own entry under it."""
        c = tw.c
        step(what or "centre %d: snapshot %d" % (c, tw.seq))
        shown = dict(bytes=tw.model["bytes"], sig=tw.model["sig"], wsigs=tw.model["wsigs"])
        m = attempt(lambda: self.reader.accept_snapshot(shown, need_witnesses=False))
        r = self.R.attempt("snapshot", self.now, tw.wire["message"])
        self.decision("the snapshot", r, m, expect)
        # A reader that stops using a centre tells what it reads for (`l5.Reader._stop_using`).
        l5.apply_manifest(self.site, self.reader.manifest, self.reader.stopped)
        took = m[0] == "ok" and r[0] == "ok"
        if took:
            if c not in self.last or tw.seq > self.last[c].seq:
                self.last[c] = tw
            if answer:
                self.own_entry(tw)
        self.held()
        return took

    def answer(self, tw):
        """What centre `tw.c` serves for the site under the snapshot `tw` (12.11): the proof of
        its entry, with `present` set and a record sent where the proof shows the site."""
        return self.fed.answer(tw, mc.u16(tw.c), self.site_id, signed_record=self.shown_record.signed)

    def own_entry(self, tw, expect=None, what=None):
        """10.7: the site reads its entry, proved under the snapshot it holds from that centre."""
        c, cid = tw.c, mc.u16(tw.c)
        if what:
            step(what)
        ans = self.answer(tw)
        n = len(self.reader.alarms)
        m = attempt(lambda: l5.own_entry(self.reader, cid, self.site, ans.model))
        r = self.R.attempt("answer", c, self.now, ans.wire)
        if expect is not None:
            same("the answer: what the Rust site does", (r[0], r[1] if r[0] == "no" else ""), ("no", expect[1]))
            same("the answer: what the model does", (m[0], m[1] if m[0] == "no" else ""), ("no", expect[0]))
            return
        told = {ALARM[k] for k, _ in self.reader.alarms[n:]}
        if m == ("no", "this centre does not hold the site"):
            if not same("the proof shows the site absent", (r[0], r[1][3] if r[0] == "ok" else r[1]), ("ok", "-")):
                return
            told.add("the site is absent")
        else:
            if not same("the entry is read by both", (r[0], m[0]), ("ok", "ok")):
                return
            same("the entry: the bytes the Rust site read, and the model's entry on the layout the two share", unhex(r[1][3]), self.fed.entry(ans.model[0]["value"]))
        f = self.reader.seen[cid]
        same("the snapshot it is proved under: its number, its time, and whether it is witnessed",
             (int(r[1][0]), int(r[1][1]), r[1][2] == "1"), (f["seq"], f["time"], f["witnessed"]))
        rust = {ENTRY_ALERT[kind] for kind, a in self.alerts() if kind in ENTRY_ALERT and int(a.split("centre_id:")[1].split(",")[0].rstrip("}")) == c}
        same("what the owner is told of this entry", rust, told)

    def unread(self):
        """10.3: the centres the site has a key at, or a component for, and holds nothing in date from."""
        cids = [cid for cid, st in self.site.centres.items() if st["SC"] is not None or st["act"] is not None]
        model = sorted(int.from_bytes(c, "big") for c in self.reader.overdue(cids))
        rust = sorted(int(a.split("centre_id:")[1].rstrip("}")) for kind, a in self.alerts() if kind == "Unread")
        same("the centres from which nothing in date is held", rust, model)

    def give_up(self, tw, expect, what):
        """6.10, Giving up, on the entry read under `tw`. expect: (the model's answer, the Rust site's)."""
        step(what)
        ans = self.answer(tw)
        m = attempt(lambda: l5.give_up_activation(self.site, self.reader, mc.u16(tw.c), ans.model))
        r = self.R.attempt("give_up", tw.c, self.now)
        self.decision("giving up", r, m, expect)
        self.legs()
        return r, m


# ------------------------------------------------------------------ the flows: layer 5

def flow_reader(env):
    """10.3: the site as a reader of manifests, policy tables and snapshots."""
    w = World5(env, "reader", ready=False)
    sid = w.site_id
    mine = {sid: w.entry_value(version=1, g=1, e_eff=E0, component=rand(16))}
    three = w.witnesses[:3]

    # -- before any table
    w.read(w.snap(1), what="a snapshot that names no table, read while none is held")       # the registry is empty: the site is absent
    w.read(w.snap(1, table=None, policy_version=1, policy_hash=rand(64)), ("a newer policy table is needed first", "TableBehind"),
           "a snapshot that names table 1, read while none is held")
    w.read(w.snap(1, policy_hash=rand(64)), what="a snapshot that names table 0 with a hash that is not zero: it is compared with no hash")

    # -- policy tables
    w.wait(10)
    first = w.table(1)
    w.take_table(first, ("not newer than the table held", "Same"), "the same table again")
    w.table(1, kex=6, expect=("not newer than the table held", "Twice"), what="another table numbered 1, validly signed")
    w.wait(10)
    w.table(2, signers=(0,), expect=("signatures", "Threshold"), what="a table signed by one governance key of two needed")
    w.table(2, gov=[rand(32) for _ in range(3)], expect=("signatures", "Threshold"), what="a table signed by keys the manifest does not name")
    w.table(2, manifest_version=2, expect=("signed under another manifest", "TableManifest"), what="a table signed under manifest 2")
    w.table(2, issued=w.reader.policy["issued"], expect=("not newer than the table held", "TableNext"), what="table 2, dated as table 1 is")
    second = w.table(2)
    w.take_table(first, ("not newer than the table held", "TableNext"), "table 1 again, after table 2")
    w.wait(1)
    w.table(1, kex=4, expect=("not newer than the table held", "TableNext"), what="another table numbered 1, after table 2")

    # -- snapshots of centre 1
    w.read(w.snap(1, mine, three), what="a snapshot with the site's entry, signed by three witnesses of four")
    held = w.last[1]
    same("the model's reader holds it as witnessed", w.reader.seen[mc.u16(1)]["witnessed"], True)
    w.read(held, ("taken", "Same"), "the same snapshot again")
    w.read(w.snap(1, mine, w.witnesses[:2]), what="a snapshot signed by two witnesses")
    same("not witnessed", w.reader.seen[mc.u16(1)]["witnessed"], False)
    w.read(w.snap(1, mine, three, under=rand(40)), what="three signatures made under another manifest")
    same("not witnessed", w.reader.seen[mc.u16(1)]["witnessed"], False)
    w.read(w.snap(1, mine, w.witnesses[:2] + [(999, 0, rand(32))]), what="two witnesses and one the manifest does not name")
    same("not witnessed", w.reader.seen[mc.u16(1)]["witnessed"], False)
    w.read(w.snap(1, mine, w.witnesses), what="all four witnesses")
    same("witnessed", w.reader.seen[mc.u16(1)]["witnessed"], True)
    w.read(w.snap(1, mine, table=first.model[0]), what="a snapshot that names the table before the one held")
    w.read(held, ("older than the snapshot held", "SnapshotBelow"), "a snapshot numbered below the highest accepted")
    w.read(w.snap(1, mine, time=l5.parse_snapshot(w.last[1].model["bytes"])["time"]),
           ("a later snapshot with an earlier time", "SnapshotTime"), "the next number, with the time of the one before")
    w.read(w.snap(1, mine, time=Env.now + 301), ("the snapshot is too old, or from the future", "SnapshotAhead"), "a snapshot dated 301 seconds ahead")
    w.read(w.snap(1, mine, time=Env.now - 86401), ("the snapshot is too old, or from the future", "SnapshotOld"), "a snapshot more than 24 hours old")
    w.read(w.snap(1, mine, signer=rand(32)), ("signature", "SnapshotSignature"), "a snapshot the centre's key did not sign")
    w.read(w.snap(1, mine, manifest_version=2), ("a newer manifest is needed first", "ManifestBehind"), "a snapshot that names manifest 2")
    w.read(w.snap(1, mine, manifest_hash=rand(64)), ("the snapshot names another manifest", "ManifestHash"),
           "a snapshot that names the manifest held by number, with another hash")
    w.read(w.snap(1, mine, policy_version=3), ("a newer policy table is needed first", "TableBehind"), "a snapshot that names table 3")
    w.read(w.snap(1, mine, policy_hash=rand(64)), ("the snapshot names another policy table", "TableHash"),
           "a snapshot that names the table held by number, with another hash")
    w.read(w.snap(3), ("not a centre of the manifest", "CentreInactive"), "a snapshot of a centre the manifest suspends")
    w.snapshot_key[9] = rand(32)
    w.read(w.snap(9), ("not a centre of the manifest", "CentreInactive"), "a snapshot of a centre the manifest does not name")
    w.read(w.snap(1, mine, time=Env.now + 300), what="a snapshot dated 300 seconds ahead")
    same("nothing was taken in between: the highest accepted", w.reader.high[mc.u16(1)]["seq"], w.last[1].seq)

    # -- an entry that names another identity key, and one that announces a change
    other = rand(32)
    w.at(Env.now + 300)
    w.read(w.snap(1, {sid: w.entry_value(identity=other)}), what="an entry that names another identity key")
    w.read(w.snap(1, {sid: w.entry_value(pending=l5.identity_hash(other), pending_from=Env.now + 7 * 86400)}),
           what="an entry that announces a change of identity key")
    w.read(w.snap(1, {rand(16): w.entry_value(), rand(16): w.entry_value()}), what="a registry that holds two other sites and not this one")
    w.read(w.snap(1, mine), what="the site's own entry again")

    # -- centre 2 keeps two histories
    w.read(w.snap(2, mine))
    one = w.last[2]
    w.read(w.snap(2, {}, seq=1, prev=None, signer=rand(32)), ("signature", "SnapshotSignature"), "another snapshot numbered 1 that the centre did not sign")
    fork = w.snap(2, {}, seq=1, prev=None)
    w.read(fork, ("this centre signed two snapshots under one number", "Evidence"), "another snapshot numbered 1, signed by the centre")
    out = w.R.call("evidence", 2)
    kept = w.reader.stopped.get(mc.u16(2))
    same("both are kept, each with the centre's signature: the snapshots", (unhex(out[0]), unhex(out[2])),
         (w.fed.wire_of[kept[0]["bytes"]], w.fed.wire_of[kept[1]["bytes"]]))
    same("and the two signatures are those shown", (unhex(out[1]), unhex(out[3])), (one.wire["shown"]["signature"], fork.wire["shown"]["signature"]))
    w.read(one, ("this centre signed two snapshots under one number", "CentreInactive"), "the centre's first snapshot again: it is no longer used")
    w.own_entry(one, ("this centre signed two snapshots under one number", "AnswerSnapshot"), "its entry there is no longer read")

    # -- manifests
    w.wait(10)
    keys2 = [rand(32) for _ in range(3)]
    rows2 = [(cid, 10 if cid == mc.u16(2) else op, l5.ACTIVE, key) for cid, op, st, key in w.rows]     # centre 3 active, centre 2 under operator 10
    w.take_manifest(w.manifest(3, gov=keys2, rows=rows2), ("not the next manifest", "ManifestNext"), "a manifest numbered 3")
    w.take_manifest(w.manifest(2, gov=keys2, rows=rows2, prev=None), ("does not follow the manifest held", "ManifestNext"), "manifest 2, naming no manifest before it")
    w.take_manifest(w.manifest(2, gov=keys2, rows=rows2, issued=w.reader.manifest["issued"]), ("does not follow the manifest held", "ManifestNext"),
                    "manifest 2, dated as manifest 1 is")
    w.take_manifest(w.manifest(2, gov=keys2, rows=rows2, signers=(1,)), ("signatures", "Threshold"), "manifest 2, signed by one key of two needed")
    w.take_manifest(w.manifest(2, gov=keys2, rows=rows2, signing=keys2), ("signatures", "Threshold"), "manifest 2, signed by its own new keys")
    w.take_manifest(w.manifest(2, gov=keys2, rows=rows2[:2]), ("a centre is suspended, never dropped", "ManifestDrops"), "manifest 2, without centre 3")
    w.take_manifest(w.manifest(2, gov=keys2, rows=rows2, witnesses=[], quorum=0), ("a federation with witnesses does not go without", "ManifestDrops"),
                    "manifest 2, with no witnesses")
    first_manifest = w.reader.manifest_bytes
    w.take_manifest(w.manifest(1, issued=Env.now, prev=None), ("not the next manifest", "ManifestNext"),
                    "another manifest numbered 1, while the reader holds only its pin")
    good = w.manifest(2, gov=keys2, rows=rows2)
    w.take_manifest(good, what="manifest 2")
    w.take_manifest(good, ("not the next manifest", "Same"), "manifest 2 again")
    w.wait(1)
    w.take_manifest(w.manifest(2, gov=keys2, rows=rows2, prev=first_manifest, signers=(2,)), ("not the next manifest", "ManifestNext"),
                    "another manifest numbered 2, signed by one key")
    w.take_manifest(w.manifest(2, gov=keys2, rows=rows2, prev=first_manifest, signers=(0, 2)), ("not the next manifest", "Twice"),
                    "another manifest numbered 2, signed by two keys of manifest 1")
    old_gov, w.gov, w.rows = w.gov, keys2, rows2

    # -- after a new manifest: every snapshot is dropped, and the highest numbers are kept
    w.own_entry(w.last[1], ("no snapshot in date from this centre", "AnswerSnapshot"), "the entry under a snapshot taken before the new manifest")
    w.read(held, ("older than the snapshot held", "SnapshotBelow"), "an old snapshot of centre 1")
    w.read(w.snap(1, mine, three, manifest=first_manifest, under=first_manifest),
           what="a snapshot that names manifest 1, with witness signatures made under manifest 1")
    same("not witnessed under manifest 2", w.reader.seen[mc.u16(1)]["witnessed"], False)
    w.read(w.snap(1, mine, three, manifest=first_manifest, under=w.reader.manifest_bytes),
           what="a snapshot that names manifest 1, with witness signatures made under manifest 2")
    same("witnessed", w.reader.seen[mc.u16(1)]["witnessed"], True)
    w.read(w.snap(3, mine, three), what="centre 3, which manifest 2 makes active")
    w.read(w.snap(2, mine, seq=2, prev=one), ("this centre signed two snapshots under one number", "CentreInactive"),
           "centre 2 under the new manifest: still not used")
    w.wait(10)
    w.table(3, manifest_version=1, gov=old_gov, expect=("signed under another manifest", "TableManifest"), what="table 3, signed under manifest 1")
    w.read(w.snap(1, mine), what="a snapshot that names table 2, which stays in force under manifest 2")
    w.table(3, kex=6)
    w.read(w.snap(1, mine, three), what="a snapshot that names table 3")

    # -- a centre shows a snapshot numbered one above the newest held, with another parent
    w.read(w.snap(1, mine, prev=held), ("this centre signed two snapshots under one number", "Evidence"),
           "the next number, naming another parent, signed by the centre")
    same("centre 1 is stopped in the model too", mc.u16(1) in w.reader.stopped, True)
    w.read(w.snap(3, mine, time=Env.now - 2 * 86400, seq=1, prev=None), ("this centre signed two snapshots under one number", "Evidence"),
           "centre 3: another snapshot numbered 1, signed, and two days old")


def flow_record_and_keys(env):
    """10.7 and 10.8: the site's record, its certificates and online keys, and its registration."""
    w = World5(env, "record and keys")
    s, sid, fed, R = w.site, w.site_id, w.fed, w.R
    now = Env.now

    # -- the tool for the identity key, against the structures of section 12 signed by openssl
    step("the offline tool: a certificate")
    r32 = rand(32)
    mine = fed.cert(s.identity, w.identity, sid, w.online.public, now, now + 90 * 86400, rand=r32)
    out = R.call("off_cert", w.idfile, r32, NAME.decode(), env.keyfile(w.online)[0], now, now + 90 * 86400)
    same("OnlineKeyCert: the Rust tool, and wire.py with openssl", unhex(out[0]), mine.wire)
    same("its cert_id", unhex(out[1]), wire.cert_id(mine.wire))
    same("off_cert_id", R.bytes("off_cert_id", mine.wire), wire.cert_id(mine.wire))
    step("the offline tool: a record")
    rec = w.record(7, [mine, w.cert], min_assurance=2, max_age=30, tol_f=2, grants_from=now - 5)
    f = rec.wire["fields"]
    out = R.bytes("off_record", w.idfile, rec.rand, NAME.decode(), 7, f["issued_at"], 2, 0, 1, 2, 30, 3, 1, now - 5,
                  ",".join(wire.cert_id(c).hex() for c in rec.wire["certs"]), ",".join(c.hex() for c in rec.wire["certs"]))
    same("SignedRecord: the Rust tool, and wire.py with openssl", out, rec.signed)
    step("the offline tool: a grant, a withdrawal, an announcement")
    account, pending, r1, r2 = rand(16), rand(32), rand(32), rand(32)
    same("OperatorGrant", R.bytes("off_grant", w.idfile, r1, NAME.decode(), 2, account, now, now + 86400),
         fed.grant(w.identity, sid, 2, account, now, now + 86400, rand=r1))
    withdrawal = fed.withdrawal(w.identity, sid, pending, now + 7 * 86400, rand=r2)
    same("Withdrawal", R.bytes("off_withdrawal", w.idfile, r2, NAME.decode(), pending, now + 7 * 86400), withdrawal)
    same("WitnessWithdrawal", R.bytes("off_for_witness", 2, withdrawal), wire.WitnessWithdrawal.encode(dict(centre_id=2, Withdrawal=wire.Withdrawal.decode(withdrawal))))
    same("SiteRegistration, purpose 2", R.bytes("off_announcement", rec.signed),
         wire.SiteRegistration.encode(dict(purpose=2, SignedRecord=dict(wire.SignedRecord.decode(rec.signed), count=0, certificates=[]))))

    # -- the record: what the site installs, and what the model's centre takes
    first = w.first_record
    w.take_record(first, ("taken", "Same"), what="the record held, again")
    other_key, other_wire = rand(32), env.ossl.named_key(1, b"another identity")
    w.take_record(w.record(2, [w.cert], signer=(other_key, other_wire)), ("signature", "RecordSignature"), what="a record the identity key did not sign")
    forged = w.certificate(now, now + 86400, signer=(other_key, other_wire))
    w.take_record(w.record(2, [forged], identity=(other_key, other_wire)),
                  ("another identity key", "RecordIdentity"), what="a record under another identity key, with a certificate that key signed")
    w.take_record(w.record(1, [w.cert], min_assurance=2), ("not newer than the record held", "Twice"), what="another record numbered 1, signed by the identity key")
    w.take_record(w.record(2, [w.cert], issued=Env.now + 301), ("dated in the future", "DatedAhead"), what="a record dated 301 seconds ahead")
    w.take_record(w.record(2, [forged]), ("certificate", "CertSignature"), what="a record that lists a certificate another key signed")
    elsewhere = w.certificate(now, now + 86400, site_id=rand(16))
    w.take_record(w.record(2, [elsewhere]), ("certificate", "CertSite"), what="a record that lists a certificate for another site")
    long = w.certificate(now, now + 90 * 86400 + 1)
    w.take_record(w.record(2, [long]), ("a certificate lives at most 90 days", "CertSpan"), what="a record that lists a certificate of 90 days and a second")
    backwards = w.certificate(now, now)
    w.take_record(w.record(2, [backwards]), ("a certificate lives at most 90 days", "CertSpan"), what="a record that lists a certificate that ends when it starts")
    second_key = env.ossl.named_key(2, b"second online key")
    later = w.certificate(now + 1000, now + 1000 + 90 * 86400, online=second_key)
    w.wait(5)
    two = w.record(2, [w.cert], issued=Env.now + 300, min_assurance=2, max_age=30)
    unlisted = w.certificate(now, now + 86400)
    two.certs.append(unlisted)                               # carried beside the record, and not listed by it
    two.signed = fed.signed_record(two, rand=two.rand, certs=[w.cert.wire, unlisted.wire])
    w.take_record(two, what="record 2, dated 300 seconds ahead, with a certificate it does not list beside it")
    same("the certificate it does not list is not kept", sorted(wire.cert_id(wire.OnlineKeyCert.encode(c)) for c in wire.SignedRecord.decode(R.bytes("signed_record"))["certificates"]),
         [wire.cert_id(w.cert.wire)])
    same("nor by the model's centre", sorted(w.pubs[1].sites[sid]["certs"]), [l5.cert_id_of(w.cert.model)])
    w.take_record(first, ("not newer than the record held", "RecordVersion"), what="record 1 again, after record 2")

    # -- the policy the record states is the site's
    w.first_by_relay(1)
    dev = w.device([1])
    pid = w.pair(dev, [1], profile=T, hybrid=1)
    ar = wire.decode_AssuranceRecord(s.pairings[pid]["ars"][0])
    same("a first contact runs under the policy of record 2", (ar["min_assurance"], ar["max_age_days"]), (2, 30))
    same("and its response names the certificate installed", wire.decode_FirstContactResponse(s.resp_store[list(s.resp_store)[0]][0], 1)["cert_id"], wire.cert_id(w.cert.wire))

    # -- online keys
    w.install(unlisted, w.online, ("the site's record does not list this certificate", "CertListed"), "a certificate the record does not list")
    three = w.record(3, [w.cert, later], carry=[w.cert], min_assurance=2, max_age=30)
    w.take_record(three, what="record 3, which lists a second certificate, for a key not yet in use, and does not bring it")
    w.install(later, second_key, ("the certificate is out of date", "CertDate"), "that certificate, 301 seconds or more before its start")
    w.at(now + 1000 - 300)
    w.install(later, second_key, what="the same, 300 seconds before its start")
    same("both keys are held, each with the span of its certificate", w.online_keys(),
         {wire.cert_id(w.cert.wire): (wire.OnlineKeyCert.decode(w.cert.wire)["not_before"], wire.OnlineKeyCert.decode(w.cert.wire)["not_after"]),
          wire.cert_id(later.wire): (now + 1000, now + 1000 + 90 * 86400)})
    three.certs, three.signed = [w.cert, later], fed.signed_record(three, rand=three.rand)
    w.take_record(three, ("taken", "Same"), what="record 3 again, now with the second certificate")
    same("the model's centre holds the two certificates of record 3", sorted(w.pubs[1].sites[sid]["certs"]), sorted([l5.cert_id_of(w.cert.model), l5.cert_id_of(later.model)]))

    # -- the registration: what the Rust site builds, taken by the model's second centre
    step("the SiteRegistration")
    reg = R.bytes("registration")
    f = wire.SiteRegistration.decode(reg)
    same("purpose 1", f["purpose"], 1)
    same("it carries the record held and the identity key's signature on it",
         (wire.SiteRecord.encode(f["SignedRecord"]["SiteRecord"]), f["SignedRecord"]["signature"]),
         (three.wire["raw"], wire.SignedRecord.decode(three.signed)["signature"]))
    same("and the certificates the record lists", sorted(wire.OnlineKeyCert.encode(c) for c in f["SignedRecord"]["certificates"]), sorted([w.cert.wire, later.wire]))
    same("the SignedRecord it serves is the one it registers", R.bytes("signed_record"), wire.SignedRecord.encode(f["SignedRecord"]))
    record, sig, certs = fed.from_wire(wire.SignedRecord.encode(f["SignedRecord"]))
    m = attempt(lambda: w.pubs[2].register(record, sig, certs=certs, validate=lambda name, ih: l5.HTTPS if ih == l5.identity_hash(s.identity) else None))
    same("the model's centre takes the registration", m[0], "ok")
    same("with both certificates", sorted(w.pubs[2].sites[sid]["certs"]), sorted([l5.cert_id_of(w.cert.model), l5.cert_id_of(later.model)]))
    tw = w.publish(2, w.witnesses[:3])
    w.read(tw, what="the site reads its entry in that centre's next snapshot")
    e = l5.parse_entry(w.answer(tw).model[0]["value"])
    same("the entry shows record 3, by number and by hash, under the site's identity key",
         (e["version"], e["record_hash"], e["identity_hash"]), (3, mc.H(three.model[0]), l5.identity_hash(s.identity)))
    shown = wire.SiteEntry.decode(unhex(R.call("entry", 2)[3]))
    same("and the Rust site read the same of the entry on the wire", (shown["record_version"], shown["record_hash"], shown["identity_hash"]),
         (3, wire.H(three.wire["raw"]), s.identity_hash))

    # -- retiring a key: a record that no longer lists its certificate
    w.at(now + 1000)
    four = w.record(4, [later], min_assurance=2, max_age=30)
    w.take_record(four, what="record 4, which no longer lists the first certificate")
    same("the first key is retired", w.online_keys(), {wire.cert_id(later.wire): (now + 1000, now + 1000 + 90 * 86400)})
    same("the model's centre no longer holds its certificate", sorted(w.pubs[1].sites[sid]["certs"]), [l5.cert_id_of(later.model)])
    m = attempt(lambda: w.pubs[1].site_key(sid, l5.cert_id_of(w.cert.model)))
    same("and serves no key for it", m, ("no", "unknown site, or certificate"))

    # -- a certificate before its start: a holder takes it 300 seconds early, and the site does not yet sign with it
    w2 = World5(env, "signing before the start", ready=False)
    w2.wait(10)
    early = w2.certificate(Env.now + 200, Env.now + 86400)
    w2.take_record(w2.record(1, [early]))
    w2.install(early, w2.online, what="a certificate 200 seconds before its start")
    w2.site.cert_id = w2.cert_id = wire.cert_id(early.wire)
    w2.centres[1].register_site(w2.site_id, (w2.online, w2.cert_id))
    step("a SiteComponentRequest in those 200 seconds")
    m, r = w2.ask_tls(1, compare=False)
    Counts.steps -= 1
    known("signing-before-start", "the site signs with a key whose certificate has not started", (r[0], r[1] if r[0] == "no" else ""), m[0], ("no", "OnlineKey"), "ok")
    w2.wait(200)
    w2.ask_tls(1)

    # -- a record that brings a listed certificate out of date: the centre refuses the record, and so does the site
    for name, what, span in (("an ended certificate", "a record that brings a listed certificate that has ended", (-86400, -1)),
                             ("a certificate to come", "a record that brings a listed certificate 301 seconds before its start", (301, 86400))):
        w3 = World5(env, name, ready=False)
        w3.wait(10)
        dated = w3.certificate(Env.now + span[0], Env.now + span[1])
        step(what)
        rec = w3.record(1, [dated])
        m = attempt(lambda: w3.pubs[1].register(rec.model[0], rec.model[1], certs=[dated.model], validate=lambda name, ih: l5.HTTPS))
        r = R.attempt("take_record", w3.now, rec.signed)
        same(what, ((r[0], r[1][0] if r[0] == "ok" else r[1]), m), (("no", "CertDate"), ("no", "the certificate is out of date")))


def flow_give_up(env):
    """6.10, Giving up, and 10.7: each row of the table, on the site's own entry in one snapshot."""
    w = World5(env, "giving up")
    sid, centre, pub = w.site_id, None, None
    op = w.first_by_relay(1)
    centre, pub = w.centres[1], w.pubs[1]
    e1 = Env.now // EPOCH
    tw = w.publish(1, w.witnesses[:3])
    w.read(tw)
    e = l5.parse_entry(w.answer(tw).model[0]["value"])
    same("the entry shows the first activation: generation 1 and its epoch", (e["g"], e["e_eff"]), (1, e1))
    w.unread()
    w.give_up(tw, ("nothing to give up", "State"), "no component in hand")

    # -- a second component, whose request is never answered
    w.wait(100)
    came = w.now
    w.take(1, comp=w.relay(op, 1), hop=1)
    honest_parsed = pub.sites[sid]["parsed"]
    pub.sites[sid]["parsed"] = dict(honest_parsed, identity=rand(32))
    tw = w.publish(1)
    w.read(tw, what="too early, and the entry names another identity key")
    step("giving up on an entry that is too early and names another identity key")
    ans = w.answer(tw)
    m = attempt(lambda: l5.give_up_activation(w.site, w.reader, mc.u16(1), ans.model))
    r = w.R.attempt("give_up", 1, w.now)
    known("give-up-order", "which of the two each names", (r[0], r[1] if r[0] == "no" else r[1][0]), m, ("no", "SnapshotEarly"),
          ("no", "the entry is not this site's own"))
    w.legs()
    pub.sites[sid]["parsed"] = honest_parsed
    w.at(came + 3900 - 1)
    tw = w.publish(1)
    same("the snapshot is dated exactly 3,900 seconds after the component came", l5.parse_snapshot(tw.model["bytes"])["time"], came + 3900)
    w.read(tw)
    w.give_up(tw, ("the snapshot is not late enough to speak for this component", "SnapshotEarly"), "a snapshot dated exactly 3,900 seconds after")

    # a generation the site never confirmed, in a snapshot dated one second later
    honest_accepted = centre.sites[sid]["accepted"]
    centre.sites[sid]["accepted"] = (2, e1 + 3, rand(16))
    tw = w.publish(1)
    same("the next snapshot is dated 3,901 seconds after", l5.parse_snapshot(tw.model["bytes"])["time"], came + 3901)
    w.read(tw)
    w.give_up(tw, ("the entry shows a generation this site never confirmed", "Unconfirmed"), "the entry shows generation 2, which the site never confirmed")
    centre.sites[sid]["accepted"] = honest_accepted
    # another identity key
    pub.sites[sid]["parsed"] = dict(honest_parsed, identity=rand(32))
    tw = w.publish(1)
    w.read(tw)
    w.give_up(tw, ("the entry is not this site's own", "NotOwn"), "the entry names another identity key")
    pub.sites[sid]["parsed"] = honest_parsed
    # the registry does not hold the site
    gone = pub.sites.pop(sid)
    tw = w.publish(1)
    w.read(tw)
    w.give_up(tw, ("this centre does not hold the site", "Absent"), "the snapshot proves the site absent")
    pub.sites[sid] = gone
    # the snapshot goes out of date
    tw = w.publish(1)
    w.read(tw)
    w.unread()
    w.at(l5.parse_snapshot(tw.model["bytes"])["time"] + 86400 + 1)
    w.give_up(tw, ("no snapshot in date from this centre", "SnapshotOld"), "a snapshot 24 hours and a second old")
    w.unread()
    # another component, and the newest generation the centre has confirmed
    tw = w.publish(1)
    w.read(tw)
    w.give_up(tw, ("taken", "Discarded"), "the entry shows another component and generation 1: the site discards m, sk and its requests")
    same("the model's site holds no component", w.site.centres[mc.u16(1)]["act"], None)
    w.give_up(tw, ("nothing to give up", "State"), "giving up again")

    # -- the component in hand: the centre accepted it, and its answer was lost
    w.wait(50)
    came = w.now
    request = w.take(1, comp=w.relay(op, 1), hop=1)
    answer = centre.handle_site_activate(request)
    w.at(came + 3901)
    tw = w.publish(1)
    w.read(tw)
    e = l5.parse_entry(w.answer(tw).model[0]["value"])
    same("the entry shows the component in hand, at generation 2", (e["g"], e["component"]), (2, w.site.centres[mc.u16(1)]["act"]["component_id"]))
    w.give_up(tw, ("the centre accepted this component", "Resend"), "the entry shows the component in hand: the site goes on resending")
    w.requests(1)
    again = centre.handle_site_activate(request)
    same("the request sent again receives the response that was lost", again, answer)
    w.finish(1, again, what="the response, when the request is sent again")
    w.wait(2 * EPOCH)
    w.legs()
    tw = w.publish(1)
    w.read(tw)
    w.unread()

    # -- before the first key: "Before the first it is zero"
    rec = w.shown_record
    w.pubs[2].register(rec.model[0], rec.model[1], certs=[c.model for c in rec.certs], validate=lambda name, ih: l5.HTTPS)
    op2 = w.operator(2, 3)
    came = w.now
    w.take(2, comp=w.relay(op2, 2), hop=1)
    w.at(came + 3901)
    w.centres[2].sites[sid]["accepted"] = (1, Env.now // EPOCH, rand(16))
    tw = w.publish(2)
    w.read(tw)
    w.give_up(tw, ("the entry shows a generation this site never confirmed", "Unconfirmed"),
              "a first component unanswered, and the entry shows generation 1")
    w.centres[2].sites[sid]["accepted"] = None
    tw = w.publish(2)
    w.read(tw)
    e = l5.parse_entry(w.answer(tw).model[0]["value"])
    same("the entry shows no activation", (e["g"], e["e_eff"], e["component"]), (0, 0, Z16))
    w.give_up(tw, ("taken", "Discarded"), "a first component unanswered, and the entry shows generation 0")
    w.unread()


def flow_begin(env):
    """10.3: "The first manifest is numbered 1 and names 64 zero bytes as the one before. A
    reader refuses to begin from a manifest that is numbered 1 and names another, or that is
    numbered higher and names none." Each reader is new: `l5.Reader(manifest)` for the model,
    and a site that holds no manifest for the Rust side."""
    fed = Federation(mc, l5, wire, env.ossl)
    gov = [rand(32) for _ in range(3)]
    witnesses = [(100 + i, 900 + i, rand(32)) for i in range(4)]
    rows = [(mc.u16(1), 10, l5.ACTIVE, rand(32)), (mc.u16(2), 20, l5.ACTIVE, rand(32))]
    refused = ("a reader does not begin from that manifest", "ManifestFirst")

    def made(version, prev):
        return fed.manifest(version, Env.now, prev, 2, gov, 3, witnesses, rows, [0, 1])

    first, first_raw = made(1, None)
    other, _ = made(1, None)                                # another manifest, to be named as the one before
    cases = (("numbered 1, and names another as the one before", made(1, other.model[0]), refused),
             ("numbered 2, and names none", made(2, None), refused),
             ("numbered 9, and names none", made(9, None), refused),
             ("numbered 0, and names none", made(0, None), refused),
             ("the first: numbered 1, and names none", (first, first_raw), None),
             ("numbered 2, and names the one before", made(2, first.model[0]), None),
             ("numbered 9, and names one before", made(9, other.model[0]), None))
    for what, (tw, raw), expect in cases:
        w = World(env, what)
        step("a reader begins from a manifest %s" % what)
        m = attempt(lambda: l5.Reader(tw.model[0]))
        r = w.R.attempt("pin", raw)
        took = outcome("the manifest a reader begins from", r, m, expect)
        same("the number of the manifest the Rust site then holds", w.R.call("held")[0], str(l5.parse_manifest(tw.model[0])["version"]) if took else "-")
        if not took:
            # Nothing is held of the one refused: the site can still be given the first.
            same("the first manifest is then taken", w.R.attempt("pin", first_raw)[0], "ok")


def flow_witness(env):
    """10.7, "The owner objects to what the witnesses serve". The model has witnesses that serve
    (`l5.Witness.latest`, `l5.Witness.site`) and no owner that reads them, so each reading the
    Rust site makes is held to the model's own primitives: `l5.witness_message` and `l5.verify`
    for "the witness's signature under the manifest the owner holds", and `l5.check_proof` for
    the entry."""
    w = World5(env, "what a witness serves")
    w.first_by_relay(1)
    sid, cid = w.site_id, mc.u16(1)

    def by_model(tw, wid):
        """What the model's primitives make of `tw` as a reading at witness `wid`."""
        wit = w.reader.manifest["witnesses"].get(wid)
        if wit is None:
            return "no", "not a witness of the manifest held"
        message = l5.witness_message(w.reader.manifest_bytes, tw.model["bytes"])
        if not any(i == wid and l5.verify(wit[1], "MC1 witness", message, sig) for i, sig in tw.model["wsigs"]):
            return "no", "no signature of that witness under the manifest held"
        f = l5.parse_snapshot(tw.model["bytes"])
        return "ok", l5.check_proof(f["root"], f["n"], l5.SITES, sid, w.fed.answer(tw, cid, sid).model)

    def reading(tw, wid, what, expect=None):
        step("witness %d: %s" % (wid, what))
        m = by_model(tw, wid)
        r = w.R.attempt("witness", wid, 1, tw.wire["message"], w.fed.answer(tw, cid, sid).wire)
        if expect is not None:
            same("the reading: what the Rust site does", (r[0], r[1] if r[0] == "no" else ""), ("no", expect[1]))
            same("the reading: what the model's primitives say", m, ("no", expect[0]))
            return
        if same("the reading counts for both", (r[0], m[0]), ("ok", "ok")):
            f = l5.parse_snapshot(tw.model["bytes"])
            same("the witness, the centre, the number and the time of the snapshot", [int(x) for x in r[1][:4]], [wid, 1, f["seq"], f["time"]])
            same("the entry the proof shows", unhex(r[1][4]), w.fed.entry(m[1]) if m[1] is not None else b"")

    def told():
        """What the Rust site tells its owner of the witnesses: (witness, date) of each
        announcement, and the witnesses not read."""
        announced, unread = set(), set()
        for kind, a in w.alerts():
            if kind == "WitnessAnnounced":
                announced.add((int(a.split("witness_id:")[1].split(",")[0]), int(a.split("pending_from:")[1].rstrip("}"))))
            if kind == "WitnessUnread":
                unread.add(int(a.split("witness_id:")[1].rstrip("}")))
        return announced, unread

    roster = [wid for wid, _, _ in w.witnesses]
    not_signed = "no signature of that witness under the manifest held"
    same("every witness of the roster is to be read", told(), (set(), set(roster)))
    plain = {sid: w.entry_value()}
    one = w.snap(1, plain, witnesses=w.witnesses[:2], seq=1)
    reading(one, roster[0], "a snapshot it signed under the manifest held")
    reading(one, roster[2], "a snapshot that two others signed", (not_signed, "WitnessSignature"))
    stranger = (999, 0, rand(32))
    reading(w.snap(1, plain, witnesses=[stranger]), 999, "a signer the manifest held does not name",
            ("not a witness of the manifest held", "WitnessUnknown"))
    other = w.manifest(2).model[0]                          # a manifest the site has not taken
    reading(w.snap(1, plain, witnesses=w.witnesses[2:3], under=other), roster[2], "its signature made under another manifest",
            (not_signed, "WitnessSignature"))
    same("one witness is read", told(), (set(), set(roster[1:])))
    # -- an announcement, and the same request under a new date
    week = Env.now + 7 * 86400
    reading(w.snap(1, {sid: w.entry_value(pending=rand(32), pending_from=week)}, witnesses=w.witnesses[1:2], seq=2), roster[1], "an entry that announces a key")
    same("the owner is told the witness and the date", told(), ({(roster[1], week)}, set(roster[2:])))
    reading(w.snap(1, {sid: w.entry_value(pending=rand(32), pending_from=week + 3600)}, witnesses=w.witnesses[1:2], seq=3), roster[1], "the announcement under a new date")
    same("it is told under the new date, and no longer under the old", told(), ({(roster[1], week + 3600)}, set(roster[2:])))
    reading(w.snap(1, {}, witnesses=w.witnesses[3:4], seq=4), roster[3], "a registry that does not hold the site")
    same("an absent site announces nothing", told(), ({(roster[1], week + 3600)}, {roster[2]}))
    # -- a change of manifest: the readings made under the one before count no more
    w.wait(10)
    before = w.reader.manifest_bytes
    new_roster = w.witnesses[:3]
    w.take_manifest(w.manifest(2, witnesses=new_roster), what="manifest 2: a roster of three")
    same("every witness of the new roster is to be read, and nothing is told of the old readings", told(), (set(), set(roster[:3])))
    reading(w.snap(1, plain, witnesses=w.witnesses[:1], under=before, seq=5), roster[0], "its signature made under the manifest before",
            (not_signed, "WitnessSignature"))
    reading(w.snap(1, plain, witnesses=w.witnesses[3:4]), roster[3], "a witness that left the roster",
            ("not a witness of the manifest held", "WitnessUnknown"))
    reading(w.snap(1, plain, witnesses=w.witnesses[:1], seq=5), roster[0], "its signature under the manifest held")
    same("one witness of the new roster is read", told(), (set(), set(roster[1:3])))


def flow_layer5_below(env):
    """10.8, 7.1, 9.5: what the manifest and the policy table change in layers 2 to 4."""
    w = World5(env, "what layer 5 changes below it")
    w.first_by_relay(1), w.first_by_relay(2)
    a, b, x = w.device([1, 2]), w.device([1, 2]), w.device([1, 2])
    fed_pid = w.pair(a, [1, 2], profile=F, hybrid=0)        # two operators, as the manifest names them
    hyb = w.pair(b, [1], profile=T, hybrid=1)
    same("under F, two operators: level 2", w.level(fed_pid, "under manifest 1 and table 1"), 2)

    def ticket(**change):
        return {mc.u16(1): w.forge_ticket(1, x._bind, **change)}

    # -- a table that trusts no key exchange
    w.wait(10)
    w.table(2, kex=0)
    same("the hybrid record still rests on its centre", w.level(hyb, "table 2 trusts no exchange"), 2)
    w.probe(x, ticket(policy_version=1), ("ticket", "PolicyVersion"), "a ticket made under table 1, after table 2", profile=T, hybrid=0)
    w.probe(x, ticket(device_claim=dict(level=1, lineages=0, kex_alts=2)), ("assurance", "Assurance"),
            "a level 1 claim that rests on an exchange the table no longer trusts", profile=T, hybrid=0)
    w.probe(x, ticket(device_claim=dict(level=1, lineages=0, kex_alts=2)), ("assurance", "Assurance"), "the same, with a hybrid input", profile=T, hybrid=1)
    # -- a table that lists a breach of centre 2
    w.wait(10)
    w.table(3, kex=2, intervals=[(2, Env.now - 5000, OPEN)])
    same("under F with centre 2 breached", w.level(fed_pid, "table 3 lists a breach of centre 2"), 0)
    w.probe(x, w.tickets(x, [1, 2]), ("ticket", "BreachedLeg"), "a ticket of the breached centre", profile=F, hybrid=0)
    w.probe(x, ticket(device_claim=dict(level=1, lineages=0, kex_alts=2)), None, "a level 1 claim that rests on exchange 1, which table 3 trusts again",
            profile=T, hybrid=0)
    w.wait(10)
    w.table(4, kex=2, intervals=[(2, Env.now - 5000, Env.now - 20)])
    same("the breach has ended, and the key there is the one held through it", w.level(fed_pid, "table 4 ends the breach"), 0)
    w.wait(10)
    w.table(5, kex=2)
    same("the table no longer lists it", w.level(fed_pid, "table 5 lists no breach"), 2)
    w.pair(a, [1, 2], profile=F, hybrid=1)

    # -- a manifest under which one operator runs both centres
    w.wait(10)
    rows2 = [(cid, 10 if cid == mc.u16(2) else op, st, key) for cid, op, st, key in w.rows]
    w.take_manifest(w.manifest(2, rows=rows2), what="manifest 2: centre 2 passes to the operator of centre 1")
    w.rows = rows2
    same("the stored record rests on one operator, under tolerance 1", w.level(fed_pid, "manifest 2"), 0)
    w.probe(x, w.tickets(x, [1, 2]), ("policy", "Operators"), "profile F on two centres of one operator", profile=F, hybrid=0)
    w.pair(b, [2], profile=T, hybrid=0)
    w.wait(10)
    w.table(6, kex=2, intervals=[(1, Env.now - 10, OPEN)])    # signed under manifest 2
    w.probe(x, ticket(), ("ticket", "BreachedLeg"), "centre 1 breached, by a table signed under manifest 2", profile=T, hybrid=0)

    # -- a declared break
    w.wait(10)
    w.table(7, kex=2, flags=1)
    w.pair(a, [2], profile=T, hybrid=0)                     # symmetric-only pairings go on
    same("the model's site trusts no exchange under table 7", (w.site.trusted_bits, w.site.broken), (0, True))
    w.probe(x, w.tickets(x, [2]), ("break", "BreakDeclared"), "a hybrid request while a break is declared", profile=T, hybrid=1)
    w.probe(x, ticket(device_claim=dict(level=1, lineages=0, kex_alts=2)), ("assurance", "Assurance"),
            "a level 1 claim on exchange 1, which table 7 names as trusted and declares broken", profile=T, hybrid=0)
    w.wait(10)
    w.table(8, kex=2)
    w.pair(a, [2], profile=T, hybrid=1)                     # the break is over

    # -- a manifest that suspends centre 2
    w.wait(10)
    rows3 = [(cid, op, l5.SUSPENDED if cid == mc.u16(2) else st, key) for cid, op, st, key in w.rows]
    w.take_manifest(w.manifest(3, rows=rows3), what="manifest 3: centre 2 is suspended")
    w.rows = rows3
    same("the model's site takes nothing from centre 2, nor from centre 3", w.site.unused, {mc.u16(2), mc.u16(3)})
    held = w.tickets(x, [2])
    w.probe(x, held, ("centre", "CentreInactive"), "a ticket of a centre the manifest held suspends", profile=T, hybrid=0)
    w.pair(b, [1], profile=T, hybrid=0)

    # -- a centre caught with two histories
    w.wait(10)
    w.table(9, kex=2)                                       # signed under manifest 3
    one = w.snap(1, {})
    w.read(one, answer=False)
    fork = w.snap(1, {}, seq=one.seq, prev=None)
    w.read(fork, ("this centre signed two snapshots under one number", "Evidence"), "another snapshot under the number of the one held", answer=False)
    same("the model's site takes nothing from centre 1 either", mc.u16(1) in w.site.unused, True)
    w.probe(x, ticket(), ("centre", "CentreInactive"), "a ticket of a centre caught with two histories", profile=T, hybrid=0)


def flow_known5(env):
    """The differences of the table that are layer 5's, each in a world of its own."""
    # -- 10.3: "Neither a manifest nor a policy table is held to the reader's clock."
    w = World5(env, "dated ahead", ready=False)
    w.wait(10)
    step("a policy table dated a year ahead")
    tw = w.fed.policy(1, Env.now + 365 * 86400, 1, 2, 0, [], w.gov, [0, 1])
    m = attempt(lambda: w.reader.accept_policy(*tw.model))
    r = w.R.attempt("policy", w.now, tw.wire)
    same("a policy table dated a year ahead is taken by each", ((r[0], r[1][0] if r[0] == "ok" else r[1]), m[0]), (("ok", "New"), "ok"))
    step("a manifest dated a year ahead")
    tw = w.manifest(2, issued=Env.now + 365 * 86400)
    m = attempt(lambda: w.reader.accept_manifest(*tw.model))
    r = w.R.attempt("manifest", w.now, tw.wire)
    same("a manifest dated a year ahead is taken by each", ((r[0], r[1][0] if r[0] == "ok" else r[1]), m[0]), (("ok", "New"), "ok"))
    same("the number of the manifest held", int(w.R.call("held")[0]), w.reader.manifest["version"])

    # -- the same snapshot again, with fewer witness signatures
    w = World5(env, "a quorum once seen", ready=False)
    full = w.snap(1, {}, w.witnesses[:3])
    w.read(full, answer=False)
    step("the same snapshot again, shown with two witness signatures")
    fewer = Twin(dict(full.model, wsigs=full.model["wsigs"][:2]),
                 dict(message=wire.SnapshotMessage.encode(dict(ShownSnapshot=dict(full.wire["shown"], count=2,
                                                                                    witness_signatures=full.wire["shown"]["witness_signatures"][:2])))))
    m = attempt(lambda: w.reader.accept_snapshot(fewer.model, need_witnesses=False))
    r = w.R.attempt("snapshot", w.now, fewer.wire["message"])
    same("both take it again", (r[0], m[0]), ("ok", "ok"))
    out = w.R.call("answer", 1, w.now, w.answer(full).wire)
    known("quorum-once-seen", "whether the snapshot is still held as witnessed", out[2] == "1", w.reader.seen[mc.u16(1)]["witnessed"], True, False)

    # -- two snapshots under one number, the second naming the manifest held with another hash
    w = World5(env, "two histories, another manifest", ready=False)
    w.read(w.snap(1, {}), answer=False)
    step("another snapshot numbered 1, signed, that names the manifest held with another hash")
    tw = w.snap(1, {}, seq=1, prev=None, manifest_hash=rand(64))
    shown = dict(bytes=tw.model["bytes"], sig=tw.model["sig"], wsigs=[])
    m = attempt(lambda: w.reader.accept_snapshot(shown, need_witnesses=False))
    r = w.R.attempt("snapshot", w.now, tw.wire["message"])
    same("each takes it as proof", ((r[0], r[1] if r[0] == "no" else r[1][0]), m),
         (("ok", "Evidence"), ("no", "this centre signed two snapshots under one number")))
    same("the two signed snapshots are kept as proof, and the centre is used no more",
         (w.R.call("evidence", 1)[0] != "-", mc.u16(1) in w.reader.stopped), (True, True))


# ------------------------------------------------------------------ running

FLOWS = [
    ("first components over TLS and by relay", flow_first_components),
    ("when a component was asked for", flow_asked),
    ("a second generation and the change of epoch", flow_generations),
    ("first contact", flow_first_contact),
    ("sessions", flow_sessions),
    ("advance", flow_advance),
    ("refresh", flow_refresh),
    ("a breach interval", flow_breach),
    ("one request for one reply, a declared break, a centre not in use", flow_rules),
    ("the differences of the table, layers 1 to 4", flow_known),
    ("layer 5: the site as a reader", flow_reader),
    ("layer 5: the record, the online keys and the registration", flow_record_and_keys),
    ("layer 5: giving up an activation", flow_give_up),
    ("layer 5: where a reader begins", flow_begin),
    ("layer 5: what a witness serves", flow_witness),
    ("layer 5: what the manifest and the table change below", flow_layer5_below),
    ("the differences of the table, layer 5", flow_known5),
]


def main():
    global VERBOSE
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--harness", required=True, help="the site-harness binary")
    ap.add_argument("--model", help="a directory that holds mc.py, l5.py and wire.py of commit %s" % COMMIT)
    ap.add_argument("--only", help="run the flows whose name contains this")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--spoil", type=int, default=0, metavar="N",
                    help="alter the Rust site's reply to the N-th command: the run must then end in DIFFERENCES")
    args = ap.parse_args()
    VERBOSE, Rust.spoil = args.verbose, args.spoil
    print("the model: %s (commit %s)" % (os.path.dirname(mc.__file__), COMMIT))
    print("the harness: %s" % args.harness)
    env = Env5(args.harness)
    ran = 0
    for name, fn in FLOWS:
        if args.only and args.only not in name:
            continue
        ran += 1
        Counts.flows += 1
        Counts.flow = name
        before = (Counts.steps, Counts.compared, len(Counts.differences), sum(Counts.known.values()))
        print("flow: %s" % name, flush=True)
        try:
            fn(env)
        except Exception:
            Counts.aborted.append((name, Counts.step, traceback.format_exc()))
            print("  ABORTED at \"%s\"\n%s" % (Counts.step, traceback.format_exc()))
        print("  %d steps, %d comparisons, %d known differences met, %d unexplained"
              % (Counts.steps - before[0], Counts.compared - before[1], sum(Counts.known.values()) - before[3],
                 len(Counts.differences) - before[2]), flush=True)

    print()
    print("known differences (each read against the text)")
    missing = []
    for name, k in KNOWN.items():
        met = Counts.known.get(name, 0)
        if not met and ran == len(FLOWS):
            missing.append(name)
        print("  %-22s %s: met %d time(s)%s" % (name, k["where"], met, "" if met or ran < len(FLOWS) else "   NOT MET"))
        if VERBOSE or met:
            print("      text:      %s" % k["text"])
            print("      the model: %s" % k["model"])
            print("      Rust:      %s" % k["rust"])
            print("      supports:  %s" % k["supports"])
    print()
    if Counts.differences:
        print("unexplained differences")
        for flow, at, what, rust, model in Counts.differences:
            print("  [%s] at \"%s\": %s\n      the Rust site: %s\n      the model:     %s" % (flow, at, what, rust, model))
        print()
    for name, at, tb in Counts.aborted:
        print("flow \"%s\" stopped at \"%s\" and compared nothing after it" % (name, at))
    print("openssl: %d signatures made, %d verified, %d encapsulations; %d commands to the harness"
          % (env.ossl.signed, env.ossl.verified, env.ossl.encapsulated, env.rust.calls))
    print("flows: %d   steps: %d   comparisons: %d   known differences met: %d (of %d kinds, %d in the table)   "
          "unexplained differences: %d   flows stopped: %d"
          % (Counts.flows, Counts.steps, Counts.compared, sum(Counts.known.values()), len(Counts.known), len(KNOWN),
             len(Counts.differences), len(Counts.aborted)))
    bad = bool(Counts.differences or Counts.aborted or missing)
    if missing:
        print("in the table and not met: %s" % ", ".join(missing))
    print("RESULT: %s" % ("DIFFERENCES" if bad else "the two sites agree, but for the known differences listed"))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
