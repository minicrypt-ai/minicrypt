"""Layer 5 of Minicrypt as an executable model: witnessed snapshots.

Section 10 of Draft 0.7 describes layer 5 and specifies none of it. This file is a first
version small enough to run, written before any text, as the other layers were.

What there is:

  - A manifest, signed by governance keys, that names the centres, the witnesses and the
    governance keys of the next manifest. The first one is pinned in the client.
  - A policy table, signed by the same keys: which key exchanges are trusted, which centres
    were breached and when.
  - For each centre, a registry of sites and, at least once an hour, a snapshot: a number, a
    time, the hash of the snapshot before, and the root of a tree over the registry in sorted
    order. The centre signs it. Witnesses countersign it.
  - A site record, signed by the site's identity key: its name, its policy, the certificates of
    its online keys. The registry entry for a site holds the hash of the record and what the
    centre itself says about the site, including the last activation it accepted.
  - A grant, signed by the identity key, that lets one account fetch components for the site.

Three rules carry most of the weight.

  1. A centre says everything it has to say in its next snapshot. There is no signed reply to
     anything. A site that needs to know whether an activation was accepted, or a registration
     was, reads its own entry.
  2. A witness is given every leaf. It checks that the leaves are sorted and make the root, so
     that a proof of absence means what it says. It checks that the snapshot follows the last
     one it signed. And it checks that no site changed its identity key without the change
     having been announced a waiting period before.
  3. A record signed by a pinned identity key needs no proof. A device takes the newest it has
     seen. A proof against a snapshot is needed once: before the pin.

Signatures are the stand-in of mc.py: a MAC under a key that stands for both halves of a key
pair. Keys are 32 bytes here and 64 or 32 in the specification. Hosts and operators' names in
the manifest are left out. Every other byte is laid out as the text will give it, with one
type byte where the text has a 6-byte header.
"""
import bisect
import struct

import mc
from mc import H, L, Env, Reject, eq, u8, u16, u32, u64

DAY = 86400
SKEW = mc.SKEW
SNAPSHOT_AGE = DAY            # nobody acts on a snapshot older than this
SNAPSHOT_EVERY = 3600         # a centre publishes at least this often
CERT_LIFE = 90 * DAY          # an online key's certificate lives at most this long
WAIT = 7 * DAY                # a change of identity key is announced this long before it happens
MAX_ANNOUNCED = 0x7FFF        # a registry shows at most this many announcements. A witness then holds at most twice
                              # as many objections: to what its own registry shows, and to what the head it was
                              # started under shows. A seal's lists count that far.
OPEN = 2 ** 64 - 1            # the end of a breach that has not ended
Z16, Z32, Z64, F16 = bytes(16), bytes(32), bytes(64), b"\xff" * 16
CALL_STANDS = 3600            # how long a centre leaves a last call before it gives up on it
SITES = 1                     # registry numbers. 0 and 255 are the two fixed leaves.
ACTIVE, SUSPENDED = 1, 2      # status of a site entry, and of a centre in the manifest
BREAK = 1                     # policy flag: a break is declared (section 11.3)
HTTPS, DNS = 1, 2             # how a site's name was validated

RULES5 = dict(
    witness_sees_leaves=True,   # a witness checks the tree itself. Off: it signs the head alone.
    announced_identity=True,    # a witness refuses an identity change that was not announced
    quorums_overlap=True,       # two quorums of a manifest share two witnesses, and a witness is one operator's, with its own key
    owner_withdraws=True,       # the holder of the current identity key can withdraw an announced replacement
    named_withdrawal=True,      # ... by a statement that names the announcement. Off: by any newer record.
    canonical_leaves=True,      # a leaf's bytes have one meaning: a 16-byte key, and a value of its registry's length
    sealed_roster=True,         # a witness signs under the manifest it holds, and a new roster starts from a sealed head
    witness_clock=True,         # a witness signs only what is dated now, and counts a waiting period from what it signed
    served_notice=True,         # a witness counts a waiting period on its own clock, from when it first signed the announcement
    dated_announcement=True,    # an announcement is a key and a date. One that changes either is a new announcement.
    every_step=True,            # a witness checks every snapshot between the last it checked and the one it signs
    seal_carries=True,          # a seal says what the witness knows: the registry it checked, the announcements it
                                # serves and since when, and the objections it has heard
    unbroken_chain=True,        # every roster starts every centre from the one before: no manifest drops a centre or
                                # all its witnesses, and a witness seals only a centre it has started
    owned_objection=True,       # an objection is kept under the key that signed it, and none stands in another's place
    weighed_seals=True,         # a seal names a site once and counts once. One that cannot be read is not counted. A
                                # notice counts if its witness had checked the registry the new one starts from
    signed_base=True,           # a new witness starts from the newest snapshot the roster before is known to have
                                # checked: named in seals, or signed. With none, from nothing.
    fresh_clock=True,           # a waiting period runs from the snapshot that first shows the announcement, and a
                                # witness counts it from when it took that registry as its own: none across a gap
    spent_objection=True,       # an objection is to an announcement a registry shows: the witness's own, or the
                                # head a roster starts under. A witness takes one only then, drops it when its
                                # registry has passed it by, and a registry shows a bounded number
    passed_over=True,           # on a step it does not sign, a witness holds an objection against the change alone
    counted_history=True,       # a roster starts from the newest head the centre signed that a quorum of seals lies
                                # under. A seal that names anything off that history is not counted, and stops nobody
    start_again=True,           # a witness that has signed nothing for a centre under its manifest can be started
                                # again, from further on
    from_the_floor=True,        # a witness signs nothing older than where the roster before stopped, and serves no
                                # signature it made under another manifest
    bare_seal=True,             # a change of roster carries where each witness stopped and nothing else. Every
                                # witness goes on comparing from the newest snapshot a quorum of the roster before
                                # stands behind, and counts an announcement from the first snapshot it signs
    signed_registry=True,       # an objection is weighed against the registry a witness signs, and spent by it:
                                # never by a snapshot it passes over
    same_request=True,          # a request for the key already announced changes nothing. Before: it took the
                                # announcement's place, with a new date, and the announced record is public: anybody
                                # could send it again and hold a replacement off for good
    last_call=True,             # a witness signs past an announcement's date only when it would sign the change,
                                # and from then takes no objection to it. A centre makes a change only after a
                                # quorum has. A witness gives the centre the objections it holds
    served_count=True,          # a witness counts an announcement only while it serves it under its own signature,
                                # made under the manifest it holds: from its first such signature, and again from
                                # nothing when it takes a manifest or catches up. Before: the count ran on while a
                                # centre showed the witness nothing, and the witness served nothing to an owner
    quorum_call=True,           # a last call that a quorum signed settles the announcement for every witness that is
                                # shown it: one that missed it, or one that catches up to it. Before: only at a start
    late_start=True,            # a witness that has not started a centre may start from a snapshot that a quorum of
                                # its own roster signed. Before: only from the seals, and their base may be gone
    call_again=True,            # a centre announces again, with a new date, when it takes a manifest and when a last
                                # call finds no quorum, and takes an objection to any date it gave. Before: only
                                # when the set of witnesses changed, at once, and before it had heard the witnesses
    settled_ends=True,          # what a witness's own signature settled ends with the manifest: only a last call
                                # that a quorum signed crosses to the next. Before: it was kept, and a roster made
                                # smaller found a quorum in witnesses that had been too few to make one
    called_key=True,            # a quorum's last call for a key ends every objection the witness holds to that
                                # key for that site, under any date. Before: only under the date called, and an
                                # objection the centre had honoured stopped a witness that was away for good
    operators_word=True,        # a witness catches up only when its operator has said so, once for each word.
                                # Before: at anybody's sending, and each catch-up ended its counts
    standing_call=True,         # a centre gives up on a last call only in a snapshot dated an hour or more after
                                # it. Before: in its next snapshot, which a centre that publishes often makes
                                # seconds later, before a witness has answered
    witness_stops=True,         # a witness shown two snapshots a centre signed under one number signs nothing more
                                # for it (10.3: a witness is a reader). Before: it refused the second and went on.
)
AGREED5 = dict(RULES5)


def sign(key, label, m): return mc.MAC(key, L("STUB SIGNATURE") + L(label) + m)
def verify(key, label, m, sig): return eq(sig, sign(key, label, m))
def identity_hash(key): return H(key)[:32]
def site_id_of(name): return H(L("MC1 site") + name)[:16]
def cert_id_of(cert): return H(L("MC1 cert") + cert)[:16]


# ------------------------------------------------------------------ the tree
def leaf_hash(reg, key, value): return H(L("MC1 leaf") + u8(reg) + key + value)
def node_hash(left, right): return H(L("MC1 node") + left + right)


def _split(n):
    """The largest power of two below n. The left subtree of n leaves has this many."""
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def tree_root(hs):
    if len(hs) == 1:
        return hs[0]
    k = _split(len(hs))
    return node_hash(tree_root(hs[:k]), tree_root(hs[k:]))


def tree_path(hs, i):
    """The hashes that take leaf i to the root, lowest first."""
    if len(hs) == 1:
        return []
    k = _split(len(hs))
    if i < k:
        return tree_path(hs[:k], i) + [tree_root(hs[k:])]
    return tree_path(hs[k:], i - k) + [tree_root(hs[:k])]


def root_from_path(h, i, n, path):
    """The root that a leaf hash, its index, the number of leaves and a path give. The shape of
    the tree is fixed by n, so the length of the path is too."""
    if not 0 <= i < n:
        raise Reject("proof")
    if n == 1:
        if path:
            raise Reject("proof")
        return h
    if not path:
        raise Reject("proof")
    k = _split(n)
    if i < k:
        return node_hash(root_from_path(h, i, k, path[:-1]), path[-1])
    return node_hash(path[-1], root_from_path(h, i - k, n - k, path[:-1]))


FIRST, LAST = (0, Z16, b""), (255, F16, b"")
ENTRY_LEN = 174               # a site's entry


def canonical(reg, key, value):
    """A leaf is hashed as its registry, key and value run together, so the bytes have one meaning
    only if the key's length is fixed. Every leaf anybody is shown is held to this: the witness's
    whole list, and both leaves of a proof of absence. Registries nobody has defined are refused."""
    if not RULES5["canonical_leaves"] or (reg, key, value) in (FIRST, LAST):
        return True
    return reg == SITES and ENTRY_LEN == len(value) and 16 == len(key)


def leaves_of(entries):
    """entries: {(registry, key): value}. The leaves in order, between two fixed ones, so that
    every key that is absent lies between two leaves that are present."""
    return [FIRST] + [(r, k, v) for (r, k), v in sorted(entries.items())] + [LAST]


def sorted_leaves(leaves):
    """What a witness checks of a list of leaves before it signs their root."""
    if len(leaves) < 2 or leaves[0] != FIRST or leaves[-1] != LAST:
        return False
    return all(a[:2] < b[:2] for a, b in zip(leaves, leaves[1:])) and all(canonical(*leaf) for leaf in leaves)


def prove(leaves, reg, key):
    """One leaf if (reg, key) is there. The two leaves either side of where it would be if not."""
    hs = [leaf_hash(*leaf) for leaf in leaves]
    where = [leaf[:2] for leaf in leaves]

    def one(i):
        return dict(index=i, reg=leaves[i][0], key=leaves[i][1], value=leaves[i][2], path=tree_path(hs, i))
    i = bisect.bisect_left(where, (reg, key))
    if where[i] == (reg, key):
        return [one(i)]
    return [one(i - 1), one(i)]


def check_proof(root, n, reg, key, proof):
    """The value of (reg, key) under this root, or None if the proof shows there is none."""
    def at(p):
        if not canonical(p["reg"], p["key"], p["value"]):
            raise Reject("a leaf whose bytes could be read two ways")
        if not eq(root_from_path(leaf_hash(p["reg"], p["key"], p["value"]), p["index"], n, p["path"]), root):
            raise Reject("proof")
        return p["reg"], p["key"]
    if not 0 < reg < 255 or len(key) != 16:
        raise Reject("proof")
    if len(proof) == 1:
        if at(proof[0]) != (reg, key):
            raise Reject("proof")
        return proof[0]["value"]
    if len(proof) != 2:
        raise Reject("proof")
    below, above = at(proof[0]), at(proof[1])
    if proof[1]["index"] != proof[0]["index"] + 1:
        raise Reject("the two leaves are not neighbours")
    if not below < (reg, key) < above:
        raise Reject("the two leaves are not either side of the key")
    return None


# ------------------------------------------------------------------ signed structures
def manifest_bytes(version, issued, prev, threshold, gov, quorum, witnesses, centres):
    """gov: keys. witnesses: [(witness_id, operator, key)]. centres: [(cid, operator, status, key)]."""
    return (b"\x40" + u32(version) + u64(issued) + prev + u8(threshold) + u8(len(gov)) + b"".join(gov)
            + u8(quorum) + u8(len(witnesses)) + b"".join(u16(w) + u16(op) + k for w, op, k in witnesses)
            + u8(len(centres)) + b"".join(c + u16(op) + u8(st) + k for c, op, st, k in centres))


def parse_manifest(b):
    try:
        if b[:1] != b"\x40":
            raise Reject("malformed")
        version, issued = struct.unpack(">IQ", b[1:13])
        prev, threshold, ng = b[13:77], b[77], b[78]
        pos = 79
        gov = [b[pos + 32 * i:pos + 32 * i + 32] for i in range(ng)]
        pos += 32 * ng
        quorum, nw = b[pos], b[pos + 1]
        pos += 2
        witnesses = {}
        for _ in range(nw):
            wid, op = struct.unpack(">HH", b[pos:pos + 4])
            witnesses[wid] = (op, b[pos + 4:pos + 36])
            pos += 36
        nc = b[pos]
        pos += 1
        centres = {}
        for _ in range(nc):
            cid, (op, st) = b[pos:pos + 2], struct.unpack(">HB", b[pos + 2:pos + 5])
            centres[cid] = dict(operator=op, status=st, key=b[pos + 5:pos + 37])
            pos += 37
    except (IndexError, struct.error):
        raise Reject("malformed") from None
    if pos != len(b) or len(witnesses) != nw or len(centres) != nc or len(set(gov)) != ng:
        raise Reject("malformed")
    if not 1 <= threshold <= ng:
        raise Reject("a manifest that nobody could replace")
    if quorum > len({op for op, _ in witnesses.values()}):
        raise Reject("a quorum no set of witnesses could meet")
    if RULES5["quorums_overlap"]:
        if nw != len({op for op, _ in witnesses.values()}):      # (written this way round so that sweep.py
            raise Reject("an operator runs one witness")          # does not take it for a check of shape)
        if nw != len({k for _, k in witnesses.values()}):
            raise Reject("two witnesses share a key")
        if {op for op, _ in witnesses.values()} & {c["operator"] for c in centres.values()}:
            raise Reject("a witness is run by a centre's operator")
        if nw and 2 * quorum - nw < 2:
            # Two quorums share 2 * quorum - nw witnesses. One is not enough: it is the one who lies.
            raise Reject("one dishonest witness could sign two snapshots")
    return dict(version=version, issued=issued, prev=prev, threshold=threshold, gov=gov, quorum=quorum,
                witnesses=witnesses, centres=centres)


def policy_bytes(version, issued, manifest_version, kex_trusted, flags, intervals):
    """intervals: [(cid, start, end)], with end = OPEN while a breach goes on."""
    return (b"\x41" + u32(version) + u64(issued) + u32(manifest_version) + u16(kex_trusted) + u8(flags)
            + u8(len(intervals)) + b"".join(c + u64(s) + u64(e) for c, s, e in intervals))


def parse_policy(b):
    if len(b) < 21 or b[:1] != b"\x41" or len(b) != 21 + 18 * b[20]:
        raise Reject("malformed")
    version, issued, mv, kex, flags = struct.unpack(">IQIHB", b[1:20])
    intervals = {}
    for i in range(b[20]):
        row = b[21 + 18 * i:39 + 18 * i]
        start, end = struct.unpack(">QQ", row[2:])
        if end < start or (end != OPEN and end > issued):
            raise Reject("a breach ends after it starts, and not after the table that says so")
        intervals.setdefault(row[:2], []).append((start, end))
    return dict(version=version, issued=issued, manifest_version=mv, kex_trusted=kex, flags=flags,
                intervals=intervals)


def snapshot_bytes(cid, seq, time, prev, root, n, mv, mh, pv, ph):
    return b"\x42" + cid + u64(seq) + u64(time) + prev + root + u32(n) + u32(mv) + mh + u32(pv) + ph


def parse_snapshot(b):
    if len(b) != 287 or b[:1] != b"\x42":
        raise Reject("malformed")
    seq, time = struct.unpack(">QQ", b[3:19])
    n, mv = struct.unpack(">II", b[147:155])
    if seq == 0:                                         # a centre's first snapshot is number 1
        raise Reject("malformed")
    return dict(cid=b[1:3], seq=seq, time=time, prev=b[19:83], root=b[83:147], n=n, manifest_version=mv,
                manifest_hash=b[155:219], policy_version=struct.unpack(">I", b[219:223])[0],
                policy_hash=b[223:287], hash=H(b))


def record_bytes(site_id, version, issued, name, identity, tol_f, tol_t, min_centres, min_assurance,
                 max_age, modes, carriers, grants_from, cert_ids):
    return (b"\x43" + site_id + u32(version) + u64(issued) + u8(len(name)) + name + u8(1) + identity
            + u8(tol_f) + u8(tol_t) + u8(min_centres) + u8(min_assurance) + u16(max_age) + u8(modes)
            + u8(carriers) + u64(grants_from) + u8(len(cert_ids)) + b"".join(cert_ids))


def parse_record(b):
    try:
        if b[:1] != b"\x43":
            raise Reject("malformed")
        site_id, (version, issued), ln = b[1:17], struct.unpack(">IQ", b[17:29]), b[29]
        name, pos = b[30:30 + ln], 30 + ln
        sig_alg, identity = b[pos], b[pos + 1:pos + 33]
        pos += 33
        tol_f, tol_t, min_centres, min_assurance, max_age, modes, carriers, grants_from, nc = \
            struct.unpack(">BBBBHBBQB", b[pos:pos + 17])
        pos += 17
        certs = [b[pos + 16 * i:pos + 16 * i + 16] for i in range(nc)]
    except (IndexError, struct.error):
        raise Reject("malformed") from None
    if pos + 16 * nc != len(b) or sig_alg != 1 or nc > 8 or len(set(certs)) != nc:
        raise Reject("malformed")
    if site_id != site_id_of(name):
        raise Reject("the record's identifier is not that of its name")
    return dict(site_id=site_id, version=version, issued=issued, name=name, identity=identity,
                tol={mc.FED: tol_f, mc.TRUSTED: tol_t}, min_centres=min_centres,
                min_assurance=min_assurance, max_age=max_age, modes=modes, carriers=carriers,
                grants_from=grants_from, certs=certs)


def cert_bytes(identity, site_id, sig_alg, online_key, not_before, not_after):
    body = b"\x44" + site_id + u8(sig_alg) + online_key + u64(not_before) + u64(not_after)
    return body + sign(identity, "MC1 online cert", body)


def check_cert(cert, identity, site_id, now):
    """The online key a certificate names, if the identity key signed it for this site and it is
    in date. Whether the site still lists it is the record's business: see `online_key`."""
    if len(cert) != 98 or cert[:1] != b"\x44" or cert[17] not in (2, 3):
        raise Reject("malformed")
    not_before, not_after = struct.unpack(">QQ", cert[50:66])
    if cert[1:17] != site_id or not verify(identity, "MC1 online cert", cert[:66], cert[66:]):
        raise Reject("certificate")
    if not not_before < not_after <= not_before + CERT_LIFE:
        raise Reject("a certificate lives at most 90 days")
    if now < not_before - SKEW or now > not_after:
        raise Reject("the certificate is out of date")
    return cert[18:50]


def online_key(record, cert, now):
    """What a holder of a site's record does with a certificate: the record must list it."""
    if cert_id_of(cert) not in record["certs"]:
        raise Reject("the site's record does not list this certificate")
    return check_cert(cert, record["identity"], record["site_id"], now)


def grant_bytes(identity, site_id, cid, account, issued, not_after):
    body = b"\x45" + site_id + cid + account + u64(issued) + u64(not_after)
    return body + sign(identity, "MC1 operator", body)


def withdrawal_bytes(identity, site_id, pending, pending_from):
    """The holder of a site's identity key objects to one announced replacement: this key, due
    then. It names the announcement so that nothing signed before it can stand for it."""
    body = b"\x46" + site_id + identity + pending + u64(pending_from)
    return body + sign(identity, "MC1 withdraw", body)


def parse_withdrawal(b):
    if len(b) != 121 or b[:1] != b"\x46":
        raise Reject("malformed")
    if not verify(b[17:49], "MC1 withdraw", b[:89], b[89:]):
        raise Reject("signature")
    return dict(site_id=b[1:17], identity=b[17:49], pending=b[49:81], pending_from=struct.unpack(">Q", b[81:89])[0])


def seal_more(checked, notices, withdrawals):
    """The second part of a seal: what the witness knows of a centre besides where it stopped.
    checked: (number, hash) of the snapshot it compares identity keys with. notices: (site,
    announced key, date, the time it first signed a snapshot that showed it). withdrawals: the
    objections it has heard, as their owners signed them."""
    out = u64(checked[0]) + checked[1] + struct.pack(">H", len(notices))
    for site_id, pending, start, since in sorted(notices):
        out += site_id + pending + u64(start) + u64(since)
    return out + struct.pack(">H", len(withdrawals)) + b"".join(sorted(withdrawals))


def parse_seal_more(b):
    if len(b) < 76:
        raise Reject("malformed")
    checked, (n,), o, notices = (struct.unpack(">Q", b[:8])[0], b[8:72]), struct.unpack(">H", b[72:74]), 74, []
    if len(b) < o + 64 * n + 2:
        raise Reject("malformed")
    for _ in range(n):
        notices.append((b[o:o + 16], b[o + 16:o + 48], *struct.unpack(">QQ", b[o + 48:o + 64])))
        o += 64
    (k,), o = struct.unpack(">H", b[o:o + 2]), o + 2
    if len(b) != o + 121 * k:
        raise Reject("malformed")
    withdrawals = [b[o + 121 * i:o + 121 * (i + 1)] for i in range(k)]
    if RULES5["weighed_seals"]:
        # A witness holds one notice for a site, and an objection once. A seal that names a site
        # twice is counted as one witness and no more, and the plain way to make that so is to
        # refuse it: each list in ascending order, nothing twice.
        named = [x[0] for x in notices]
        if named != sorted(set(named)):
            raise Reject("a seal names a site once, in order")
        if withdrawals != sorted(set(withdrawals)):
            raise Reject("a seal carries an objection once, in order")
    return dict(checked=checked, notices=notices, withdrawals=withdrawals)


def witness_message(manifest, body):
    """What a witness signs. It names the manifest the witness held, so a signature made under one
    roster is never counted under another."""
    return H(manifest) + body if RULES5["sealed_roster"] else body


def entry_bytes(status, version, record_hash, ident, validated, method, g, e_eff, component,
                pending=Z32, pending_from=0):
    return (u8(status) + u32(version) + record_hash + ident + u64(validated) + u8(method)
            + u32(g) + u32(e_eff) + component + pending + u64(pending_from))


def parse_entry(b):
    if len(b) != 174:
        raise Reject("malformed")
    version, = struct.unpack(">I", b[1:5])
    validated, method, g, e_eff = struct.unpack(">QBII", b[101:118])
    return dict(status=b[0], version=version, record_hash=b[5:69], identity_hash=b[69:101],
                validated=validated, method=method, g=g, e_eff=e_eff, component=b[118:134],
                pending=b[134:166], pending_from=struct.unpack(">Q", b[166:174])[0])


# ------------------------------------------------------------------ governance
class Governance:
    """The holders of the governance keys. They sign manifests and policy tables, offline."""

    def __init__(self, n=3, threshold=2):
        self.keys = [mc.rand(32) for _ in range(n)]
        self.threshold = threshold
        self.manifest = None                 # bytes of the latest
        self.policy_version = 0

    def _sign(self, label, body, signers=None):
        signers = range(self.threshold) if signers is None else signers
        return [(i, sign(self.keys[i], label, body)) for i in signers]

    def issue_manifest(self, witnesses, centres, quorum, new_keys=None, threshold=None, signers=None):
        """The next manifest, signed by the keys of the one before. The first signs itself, and
        is trusted because it is pinned."""
        old = parse_manifest(self.manifest) if self.manifest else None
        keys = new_keys or self.keys
        body = manifest_bytes((old["version"] if old else 0) + 1, Env.now,
                              H(self.manifest) if old else Z64, threshold or self.threshold, keys,
                              quorum, witnesses, centres)
        sigs = self._sign("MC1 manifest", body, signers)
        self.manifest, self.keys, self.threshold = body, keys, threshold or self.threshold
        return body, sigs

    def issue_policy(self, kex_trusted=0b10, flags=0, intervals=(), signers=None):
        self.policy_version += 1
        body = policy_bytes(self.policy_version, Env.now, parse_manifest(self.manifest)["version"],
                            kex_trusted, flags, list(intervals))
        return body, self._sign("MC1 policy", body, signers)


def enough(keys, threshold, label, body, sigs):
    """True if `threshold` different keys of `keys` signed."""
    good = {i for i, s in sigs if 0 <= i < len(keys) and verify(keys[i], label, body, s)}
    return len(good) >= threshold


# ------------------------------------------------------------------ what every reader holds
class Reader:
    """What a device, a site or a witness holds of layer 5, and the checks it makes on anything
    new. It starts from a manifest it was given out of band: the pin."""

    def __init__(self, pinned):
        self.manifest_bytes, self.manifest = pinned, parse_manifest(pinned)
        if self.manifest["version"] == 1 and self.manifest["prev"] != Z64 \
                or self.manifest["version"] != 1 and self.manifest["prev"] == Z64:
            # Governance made neither. A witness given the first kind would take every centre
            # as new, and sign with no seal from the roster before.
            raise Reject("a reader does not begin from that manifest")
        self.parent = None        # the manifest before the one held: its keys signed the one held
        self.policy_bytes, self.policy = None, None
        self.seen = {}            # cid -> the newest snapshot accepted from that centre, under the manifest held
        self.high = {}            # cid -> dict(seq, hash, time, bytes, sig) of the newest ever accepted
        self.stopped = {}         # cid -> two signed snapshots that cannot both be its history
        self.alarms = []          # things the owner must be told

    # ---- governance
    def accept_manifest(self, body, sigs):
        """One step along the chain. Each manifest is signed by the keys of the one before."""
        new, old = parse_manifest(body), self.manifest
        if new["version"] == old["version"] and body != self.manifest_bytes and self.parent is not None \
                and enough(self.parent["gov"], self.parent["threshold"], "MC1 manifest", body, sigs):
            # Governance signed two manifests with one number. The one held stays. The owner is
            # told, because nothing later from these keys can be relied on.
            self.alarms.append(("governance signed two manifests with one number", old["version"]))
        if new["version"] != old["version"] + 1:
            raise Reject("not the next manifest")
        if new["prev"] != H(self.manifest_bytes) or new["issued"] <= old["issued"]:
            raise Reject("does not follow the manifest held")
        if not enough(old["gov"], old["threshold"], "MC1 manifest", body, sigs):
            raise Reject("signatures")
        if RULES5["unbroken_chain"]:
            # A roster starts each centre from where the roster before stopped. A centre that left
            # the manifest and came back, or a roster that follows a manifest with no witnesses,
            # would start from nothing, beside a history that readers of an older manifest hold.
            if set(old["centres"]) - set(new["centres"]):
                raise Reject("a centre is suspended, never dropped")
            if old["witnesses"] and not new["witnesses"]:
                raise Reject("a federation with witnesses does not go without")
        self.parent, self.manifest_bytes, self.manifest = old, body, new
        # A snapshot is used under the manifest it was checked under. What is held was checked
        # under the last one: its centre may be gone, and its witnesses are another roster's.
        # The numbers already seen are kept, so that nothing older is taken afterwards.
        self.seen = {}

    def accept_policy(self, body, sigs):
        new = parse_policy(body)
        if new["manifest_version"] != self.manifest["version"]:
            raise Reject("signed under another manifest")
        if not enough(self.manifest["gov"], self.manifest["threshold"], "MC1 policy", body, sigs):
            raise Reject("signatures")
        if self.policy is not None:
            if new["version"] == self.policy["version"] and body != self.policy_bytes:
                self.alarms.append(("governance signed two policy tables with one number", new["version"]))
            if new["version"] <= self.policy["version"] or new["issued"] <= self.policy["issued"]:
                raise Reject("not newer than the table held")
        self.policy_bytes, self.policy = body, new
        return new

    def _stop_using(self, cid):
        """A reader that stops using a centre tells whatever it reads for (`DeviceView`)."""

    # ---- snapshots
    def _centre(self, cid):
        c = self.manifest["centres"].get(cid)
        if c is None or c["status"] != ACTIVE:
            raise Reject("not a centre of the manifest")
        return c

    def witnessed(self, cid, body, wsigs):
        """True if a quorum of the witnesses of the manifest held signed, under that manifest. A
        manifest with no witnesses has no quorum, and nothing under it is witnessed."""
        self._centre(cid)
        m, good = witness_message(self.manifest_bytes, body), set()
        for wid, sig in wsigs:
            w = self.manifest["witnesses"].get(wid)
            if w is not None and verify(w[1], "MC1 witness", m, sig):
                good.add(wid)
        return 1 <= self.manifest["quorum"] <= len(good)

    def accept_snapshot(self, snap, need_witnesses=True):
        """snap = dict(bytes, sig, wsigs). Returns the parsed snapshot, now the newest held."""
        body = snap["bytes"]
        s = parse_snapshot(body)
        cid = s["cid"]
        c = self._centre(cid)
        if cid in self.stopped:
            raise Reject("this centre signed two snapshots under one number")
        if s["manifest_version"] > self.manifest["version"]:
            raise Reject("a newer manifest is needed first")
        if not verify(c["key"], "MC1 snapshot", body, snap["sig"]):
            raise Reject("signature")
        held = self.high.get(cid)
        if held is not None and (s["seq"] == held["seq"] and s["hash"] != held["hash"]
                                 or s["seq"] == held["seq"] + 1 and s["prev"] != held["hash"]):
            # Two snapshots under one number, or a snapshot whose parent is not the one this
            # centre signed under that number. Both carry its signature: that is the proof, and
            # it is kept whole so that it can be shown.
            self.stopped[cid] = (dict(bytes=held["bytes"], sig=held["sig"]), dict(bytes=body, sig=snap["sig"]))
            self._stop_using(cid)
            self.seen.pop(cid, None)
            self.alarms.append(("a centre signed two snapshots under one number", cid))
            raise Reject("this centre signed two snapshots under one number")
        if s["manifest_version"] == self.manifest["version"] and s["manifest_hash"] != H(self.manifest_bytes):
            raise Reject("the snapshot names another manifest")
        if s["time"] > Env.now + SKEW or Env.now > s["time"] + SNAPSHOT_AGE:
            raise Reject("the snapshot is too old, or from the future")
        s["witnessed"] = self.witnessed(cid, body, snap["wsigs"])
        if need_witnesses and not s["witnessed"]:
            raise Reject("too few witnesses")
        if held is not None:
            if s["seq"] < held["seq"]:
                raise Reject("older than the snapshot held")
            if s["seq"] > held["seq"] and s["time"] <= held["time"]:
                raise Reject("a later snapshot with an earlier time")
        mine = self.policy["version"] if self.policy else 0
        if s["policy_version"] > mine:
            raise Reject("a newer policy table is needed first")
        if s["policy_version"] == mine and mine and s["policy_hash"] != H(self.policy_bytes):
            raise Reject("the snapshot names another policy table")
        s["bytes"], s["sig"] = body, snap["sig"]
        self.seen[cid] = self.high[cid] = s
        return s

    def entry(self, cid, reg, key, proof):
        """The value of an entry under the newest snapshot held from a centre, or None."""
        self._centre(cid)
        if cid in self.stopped:
            raise Reject("this centre signed two snapshots under one number")
        s = self.seen.get(cid)
        if s is None or Env.now > s["time"] + SNAPSHOT_AGE:
            raise Reject("no snapshot in date from this centre")
        return check_proof(s["root"], s["n"], reg, key, proof)

    def overdue(self, cids):
        """The centres of `cids` from which nothing in date is held. A site asks this of every
        centre that holds it, and tells its operator: a centre it cannot read may be showing
        others something about it."""
        return [cid for cid in cids if cid not in self.seen or Env.now > self.seen[cid]["time"] + SNAPSHOT_AGE]


# ------------------------------------------------------------------ a witness
class Witness:
    """A witness of one roster. It is given every leaf of every snapshot it signs.

    What it promises: for one centre it signs one history, each snapshot a descendant of the
    last. It signs only what is dated now by its own clock. And it signs a change of identity
    key only if it signed the announcement itself, a waiting period before.

    It signs under the manifest it holds. When it takes a newer manifest it signs nothing more
    under the old one, and says where it stopped: a seal for each centre. A roster starts from a
    head that a quorum of the roster before has sealed."""

    def __init__(self, wid):
        self.wid, self.key = wid, mc.rand(32)
        self.reader = None
        self.last = {}            # cid -> dict(seq, hash, time, mv, pv, sites, bytes, sig, leaves): the last
                                  # snapshot it signed, or took as checked. Identities are compared with this.
        self.floor = {}           # cid -> (number, hash): where the roster before stopped. What it signs descends from this.
        self.before = None        # the manifest before the one held, as bytes
        self.open = set()         # the centres it may sign for under the manifest it holds
        self.noticed = {}         # (cid, site_id) -> (announced identity hash, when this witness first signed a
                                  # snapshot that showed it, its date)
        self.withdrawn = {}       # (cid, site_id, announced identity hash, date) -> the owner's objection, as signed
        self.signed = set()       # the centres it has signed for under the manifest it holds
        self.word = set()         # the centres its operator has said it may catch up for, once each
        self.settled = set()      # (cid, site_id, announced identity hash, date): it has signed past the date, and
                                  # takes no objection to that announcement any more

    def start(self, pinned, parent=None):
        """A witness begins from a manifest that names its key. One that joins a roster already
        running is given the manifest before as well: its witnesses are the ones whose seals
        say where to start."""
        self.reader = Reader(pinned)
        if parent is not None:
            if H(parent) != self.reader.manifest["prev"]:
                raise Reject("not the manifest before the one pinned")
            self.reader.parent, self.before = parse_manifest(parent), parent
        self.open = self._open_at_once()

    def _open_at_once(self):
        """The centres with nothing to inherit: all of them under the first manifest, and later
        any centre the manifest before did not name, or named with no witnesses to seal it."""
        m, parent = self.reader.manifest, self.reader.parent
        if m["version"] == 1 or not RULES5["sealed_roster"]:
            return set(m["centres"])
        if parent is None:
            return set()
        return {cid for cid in m["centres"] if cid not in parent["centres"] or parent["quorum"] == 0}

    def take_manifest(self, body, sigs):
        """Move to the next manifest. From here on nothing is signed under the old one. Returns a
        seal for each of its centres: {cid: (witness, number, hash, signature)}, addressed to the
        new manifest. It names where this witness stopped: nothing it signed, and nothing it
        was bound to follow, is later."""
        old, old_bytes = self.reader.manifest, self.reader.manifest_bytes
        self.reader.accept_manifest(body, sigs)
        self.before = old_bytes
        seals = {}
        for cid in old["centres"]:
            if RULES5["unbroken_chain"] and cid not in self.open:
                continue        # it never started this centre, so it cannot say where it stopped
            seq, h = self._head(cid)
            more = self._knows(cid) if RULES5["seal_carries"] else b""
            seals[cid] = (self.wid, seq, h, sign(self.key, "MC1 seal", self._sealed(body, cid, seq, h, more)), more)
        self.open, self.signed = self._open_at_once(), set()
        if RULES5["served_count"]:
            # Its signatures under the manifest before are served no longer. Until it signs
            # under this one it serves nothing, and what it does not serve it does not count.
            self.noticed = {}
        if RULES5["settled_ends"]:
            # Nothing but where it stopped is handed over, to itself either. A last call that a
            # quorum signed is taken over at the start (`_called_before`).
            self.settled = set()
        if RULES5["from_the_floor"]:
            for last in self.last.values():
                last.pop("wsig", None)                   # a signature under the manifest before is not served under this one
        return seals

    @staticmethod
    def _sealed(manifest, cid, seq, h, more):
        """What a seal signs: the manifest it is addressed to, the centre, where the witness
        stopped, and what else it knows. A seal that says nothing more is signed without."""
        return H(manifest) + cid + u64(seq) + h + (H(more) if more else b"")

    def _knows(self, cid):
        last = self.last.get(cid)
        if RULES5["bare_seal"]:
            # What it has heard and what it was counting stay with it. A new roster counts for
            # itself, and an owner objects to the witnesses that will sign.
            return seal_more((last["seq"], last["hash"]) if last else (0, Z64), [], [])
        return seal_more((last["seq"], last["hash"]) if last else (0, Z64),
                         [(s, p, start, since) for (c, s), (p, since, start) in self.noticed.items() if c == cid],
                         [raw for key, raw in self.withdrawn.items() if key[0] == cid])

    def _head(self, cid):
        last = self.last.get(cid)
        return max((last["seq"], last["hash"]) if last else (0, Z64), self.floor.get(cid, (0, Z64)))

    @staticmethod
    def _ancestors(top, heads, bodies):
        """True if every head of `heads` is `top` or an ancestor of it. `bodies` are snapshots:
        the ones that lie between are needed, and any others are ignored. A head numbered zero is
        the start of every history."""
        by_hash = {H(b): parse_snapshot(b) for b in bodies}
        known, (seq, h) = {top[0]: top[1]}, top
        while h in by_hash and by_hash[h]["seq"] == seq:
            seq, h = seq - 1, by_hash[h]["prev"]
            known[seq] = h
        return all(n == 0 and h == Z64 or known.get(n) == h for n, h in heads)

    def _named(self, cid):
        """A centre of the manifest held, suspended or not. A witness signs nothing for a
        suspended centre, and still carries its history from one roster to the next."""
        c = self.reader.manifest["centres"].get(cid)
        if c is None or not RULES5["unbroken_chain"]:
            return self.reader._centre(cid)
        return c

    @staticmethod
    def _registry(s, leaves):
        """The sites of a snapshot's registry, from leaves checked against the snapshot."""
        if not isinstance(leaves, (list, tuple)) or not sorted_leaves(leaves) or len(leaves) != s["n"] \
                or not eq(tree_root([leaf_hash(*leaf) for leaf in leaves]), s["root"]):
            raise Reject("the leaves are not sorted, or do not make the root")
        return {k: parse_entry(v) for r, k, v in leaves if r == SITES}

    def _take_head(self, cid, head, vouched=False, counting=True):
        """Make a snapshot this witness did not sign the last of its history for a centre.
        vouched: enough of the roster before say they checked it, by its hash. They checked the
        centre's signature then, under the key the centre had then. This witness may never
        have held that key, and the signature is not in the hash."""
        s = parse_snapshot(head["bytes"])
        if s["cid"] != cid or not (vouched or verify(self._named(cid)["key"], "MC1 snapshot", head["bytes"], head["sig"])):
            raise Reject("signature")
        leaves = head["leaves"]
        sites = self._registry(s, leaves)
        # The centre's signature is kept only if it was checked here. A witness serves what it
        # holds, and what came with a vouched snapshot is whatever it was handed.
        self._bounded(sites)
        self.last[cid] = dict(seq=s["seq"], hash=s["hash"], time=s["time"], mv=s["manifest_version"],
                              pv=s["policy_version"], sites=sites,
                              bytes=head["bytes"], sig=None if vouched else head["sig"], leaves=leaves, vouched=vouched)
        self._spend(cid, self.last[cid])
        if RULES5["fresh_clock"] and counting:
            # From now this witness shows the registry to whoever asks. So from now it counts
            # the waiting period of every announcement in it that it was not counting already.
            for site_id, e in self.last[cid]["sites"].items():
                if e["pending"] == Z32:
                    self.noticed.pop((cid, site_id), None)
                elif self._announced(cid, site_id) != self._announcement(e):
                    self.noticed[(cid, site_id)] = (e["pending"], Env.now, e["pending_from"])

    def _signed_before(self, parent, need, top, snapshots, bodies):
        """The newest of `snapshots` on the history that ends at `top` that `need` witnesses of
        the roster before signed, as (number, hash). One of them is honest, and it signed only
        what it had checked. (0, Z64) if there is none."""
        best = (0, Z64)
        for x in snapshots:
            b = parse_snapshot(x["bytes"])
            signed = {wid for wid, sig in x.get("wsigs", ()) if wid in parent["witnesses"] and verify(
                parent["witnesses"][wid][1], "MC1 witness", witness_message(self.before, x["bytes"]), sig)}
            if need <= len(signed) and self._ancestors(top, [(b["seq"], b["hash"])], bodies):
                best = max(best, (b["seq"], b["hash"]))
        return best

    def begin(self, cid, seals, snapshots=()):
        """Start signing for a centre under the manifest held. seals: [(witness, number, hash,
        signature, what it knows)] from the roster before. snapshots: dict(bytes, sig, leaves,
        wsigs), whichever of the centre's snapshots are needed. Others are ignored.

        Where to continue from. Any snapshot that reached a quorum under the old roster was
        signed by a witness whose seal is among any quorum of seals. So it is the newest sealed
        head or an ancestor of it, and whatever is signed from here on descends from that head.

        What to compare with. A witness that signed for this centre before compares with the last
        snapshot it signed, as always. One that is new has nothing of its own. It takes the
        newest snapshot that enough seals name as checked for one of those witnesses to be
        honest. The newest sealed head will not do: one witness can seal anything the centre
        has signed. From there it checks every step (`countersign`).

        What else it takes over: the objections the old roster heard, and the time from which
        each announcement has been served."""
        self._named(cid)
        again = cid in self.open
        if again and not (RULES5["start_again"] and cid not in self.signed):
            return
        parent, mine = self.reader.parent, self._head(cid)
        if parent is None:
            raise Reject("the manifest before is needed to start")
        good, knows, twice = {}, {}, set()
        for seal in seals:
            wid, seq, h, sig = seal[:4]
            more = seal[4] if len(seal) > 4 else b""
            w = parent["witnesses"].get(wid)
            if w is None or not verify(w[1], "MC1 seal", self._sealed(self.reader.manifest_bytes, cid, seq, h, more), sig):
                continue
            k = None
            if RULES5["seal_carries"] and RULES5["weighed_seals"]:
                # Every witness says what it knows, if only that it knows nothing. A seal that
                # does not say, or cannot be read, is a seal that was not given: it is not
                # counted, and it stops nobody.
                try:
                    k = parse_seal_more(more)
                except Reject:
                    continue
            elif more and RULES5["seal_carries"]:
                k = parse_seal_more(more)
            if RULES5["bare_seal"]:
                if k is not None and (k["notices"] or k["withdrawals"]):
                    continue                             # a seal says where its witness stopped, and no more: this one was not given
                if wid in good and (good[wid], knows.get(wid)) != ((seq, h), k):
                    twice.add(wid)                       # a witness stops once: two seals that differ are nobody's word
            if k is not None:
                knows[wid] = k
            good[wid] = (seq, h)
        for wid in twice:
            del good[wid]
            knows.pop(wid, None)
        if len(good) < parent["quorum"]:
            raise Reject("too few of the roster before have sealed this centre")
        bodies = [x["bytes"] for x in snapshots] + ([self.last[cid]["bytes"]] if cid in self.last else [])
        if RULES5["counted_history"]:
            top, counted = self._counted(cid, parent, good, knows, mine, snapshots, bodies)
            good = {wid: head for wid, head in good.items() if wid in counted}
            knows = {wid: k for wid, k in knows.items() if wid in counted}
        else:
            top = max(list(good.values()) + [mine])
            if not self._ancestors(top, list(good.values()) + [mine] + [k["checked"] for k in knows.values()], bodies):
                raise Reject("the sealed heads are not one history")
        if RULES5["bare_seal"]:
            return self._go_on(cid, parent, top, knows, snapshots, bodies)
        heard = [raw for k in knows.values() for raw in k["withdrawals"]]
        judged = RULES5["spent_objection"] and RULES5["owned_objection"] and heard
        shown = self._shown(cid, top, snapshots) if judged else None
        # Two quorums of the old roster shared this many witnesses. One fewer could be dishonest.
        need = max(1, 2 * parent["quorum"] - len(parent["witnesses"]))
        took, at = False, (0, Z64)
        # A witness started before, that has signed nothing since, stands where a new one does:
        # on the word of the roster before. It may be given a better start than its first.
        held = (self.last[cid]["seq"], self.last[cid]["hash"]) if cid in self.last else (0, Z64)
        if (cid not in self.last or again and self.last[cid].get("vouched")) and top != (0, Z64):
            if RULES5["seal_carries"]:
                # The newest registry that `need` of these witnesses say they checked. One of them
                # is honest, and what it checked is this snapshot or a later one on the same history.
                checked = sorted((k["checked"] for k in knows.values()), reverse=True)
                at = checked[need - 1] if len(checked) >= need else (0, Z64)
            if RULES5["signed_base"] or not RULES5["seal_carries"]:
                # Or a newer one that `need` of the roster before signed. A seal can name an older
                # registry than its witness checked, and what lies between is then checked again
                # by witnesses who were not there when it happened. A signature cannot be unsaid.
                at = max(at, self._signed_before(parent, need, top, snapshots, bodies))
            if again and at <= held:
                pass                                     # nothing newer is vouched for: it stays where it is
            elif at != (0, Z64) or not (RULES5["signed_base"] and RULES5["seal_carries"]):
                base = [x for x in snapshots if (parse_snapshot(x["bytes"])["seq"], H(x["bytes"])) == at]
                if not base:
                    raise Reject("a snapshot the roster before checked is needed to start")
                self._take_head(cid, base[0], vouched=True)
                took = True
            # Else too few of the roster before had checked anything, and this witness starts
            # where they did: with nothing, and checks every step from the first.
        # What the old roster was serving, this one goes on serving: an announcement counts from
        # the time `need` of them say they first signed it, and an objection any of them heard
        # is heard. An objection is signed by its owner, so one witness's word is enough.
        if RULES5["weighed_seals"]:
            # A notice counts if the registry this witness starts from shows the announcement,
            # and the witness that sends it had checked that registry. One that had not may be
            # speaking of an announcement that was withdrawn and made again since.
            for site_id, e in (self.last[cid]["sites"].items() if took else ()):
                times = sorted(since for k in knows.values() if k["checked"][0] >= at[0]
                               for named, pending, start, since in k["notices"]
                               if (named, pending, start) == (site_id, e["pending"], e["pending_from"]))
                if e["pending"] != Z32 and len(times) >= need:
                    self.noticed[(cid, site_id)] = (e["pending"], min(Env.now, times[need - 1] + SKEW), e["pending_from"])
        else:
            told = {}
            for k in knows.values():
                for site_id, pending, start, since in k["notices"]:
                    told.setdefault((site_id, pending, start), []).append(since)
            for (site_id, pending, start), times in told.items():
                if len(times) >= need and (cid, site_id) not in self.noticed:
                    self.noticed[(cid, site_id)] = (pending, sorted(times)[need - 1] + SKEW, start)
        if judged:
            own = self.last[cid]["sites"] if cid in self.last else {}
            for key in [k for k in self.withdrawn if k[0] == cid]:
                if not self._shows(own, key) and not self._shows(shown, key):
                    del self.withdrawn[key]              # it waited on a head this witness no longer starts under
        for raw in heard:
            self._keep_objection(cid, raw, shown)
        self.floor[cid] = top
        self.open.add(cid)
        if cid in self.last:
            self._spend(cid, self.last[cid])

    def _go_on(self, cid, parent, top, knows, snapshots, bodies):
        """Where a witness compares from under a new roster: the newest snapshot that a quorum of
        the roster before stands behind: each of them signed it, or names it or a later one as
        the last it checked. Any quorum holds a witness that had heard whatever objection
        enough honest witnesses had heard, and that one stood behind nothing the objection
        forbids. No roster earlier than the one before is asked: its keys have been out of use
        for longer, and a quorum of them lost one at a time would be a quorum still.

        A witness that signed for this centre before keeps its own last snapshot if that is
        newer. If it is older, it moves, as it would on the signatures of a quorum of its own
        roster (`catch_up`): and then it has left a gap, and counts nothing it counted before.

        Nothing else comes over in a seal. A waiting period is counted from the first snapshot
        a witness signs that shows the announcement, and an objection is made to the witnesses
        of the roster that will sign the change.

        One thing is read off the snapshots themselves: a last call. A snapshot dated after an
        announcement's date, which shows it, and which a quorum of the roster before signed,
        says that each of them would sign the change and takes no objection. The centre may
        have made the change on that, a moment before the roster changed. So a witness that
        starts at or after such a snapshot, and still sees the announcement, stands where they
        stood: it passes the change, and takes no objection to it."""
        q = parent["quorum"]
        checked = sorted((k["checked"] for k in knows.values()), reverse=True)
        at = checked[q - 1] if 0 < q <= len(checked) else (0, Z64)
        at = max(at, self._signed_before(parent, max(q, 1), top, snapshots, bodies))
        held = self.last[cid]["seq"] if cid in self.last else 0
        if at[0] > held:
            base = [x for x in snapshots if (parse_snapshot(x["bytes"])["seq"], H(x["bytes"])) == at]
            if not base:
                raise Reject("a snapshot the roster before stands behind is needed to start")
            noticed, settled = dict(self.noticed), set(self.settled)
            self.noticed = {k: v for k, v in self.noticed.items() if k[0] != cid}
            self.settled = {k for k in self.settled if k[0] != cid}
            try:
                self._take_head(cid, base[0], vouched=True, counting=False)
            except Reject:
                self.noticed, self.settled = noticed, settled
                raise
        if RULES5["last_call"] and cid in self.last:
            self._called_before(cid, parent, snapshots, bodies)
        self.floor[cid] = top
        self.open.add(cid)

    def _called_before(self, cid, parent, snapshots, bodies):
        """A last call that a quorum of the roster before signed, under their manifest, on the
        history this witness goes on from. They had each served the announcement for a waiting
        period, and held no objection. The change may already be made, and a witness that
        counted again from nothing could never pass it."""
        mine = (self.last[cid]["seq"], self.last[cid]["hash"])
        for x in snapshots:
            try:
                b = parse_snapshot(x["bytes"])
                if b["cid"] == cid and self._ancestors(mine, [(b["seq"], b["hash"])], bodies):
                    self._called_by(cid, x, parent, self.before)
            except (Reject, KeyError, TypeError):
                continue

    def _called_by(self, cid, x, roster, manifest_bytes):
        """`x` is a snapshot on this witness's history, at or before the last it holds, or the one
        it is taking. If a quorum of `roster` signed it under their manifest, every
        announcement it shows past its date has had its last call. This witness then passes
        that change, and holds no objection to it: it came after the call, or too few had
        heard it."""
        b = parse_snapshot(x["bytes"])
        signed = {wid for wid, sig in x.get("wsigs") or () if wid in roster["witnesses"] and verify(
            roster["witnesses"][wid][1], "MC1 witness", witness_message(manifest_bytes, x["bytes"]), sig)}
        if not 0 < roster["quorum"] <= len(signed):
            return
        sites = self.last[cid]["sites"]
        for site_id, e in self._registry(b, x["leaves"]).items():
            now = sites.get(site_id)
            if e["pending"] == Z32 or b["time"] <= e["pending_from"] \
                    or now is None or self._announcement(now) != self._announcement(e):
                continue
            self.settled.add((cid, site_id, e["pending"], e["pending_from"]))
            # An objection to the same key under another date is to an announcement that
            # cannot come again, and the key it would keep out a quorum has passed.
            dated = (lambda k: True) if RULES5["called_key"] else (lambda k: k[-1] == e["pending_from"])
            for key in [k for k in self.withdrawn if k[:2] == (cid, site_id) and k[-2] == e["pending"] and dated(k)]:
                del self.withdrawn[key]

    def _shown(self, cid, top, snapshots):
        """The sites of the registry of the head a roster starts under. Objections from seals
        are judged against it: the witnesses that sealed had checked a registry no newer."""
        if top == (0, Z64):
            return {}
        last = self.last.get(cid)
        if last and (last["seq"], last["hash"]) == top:
            return last["sites"]
        for x in snapshots:
            s = parse_snapshot(x["bytes"])
            if (s["seq"], H(x["bytes"])) == top and x.get("leaves") is not None:
                return self._registry(s, x["leaves"])
        raise Reject("the registry of the newest sealed head is needed to weigh the objections")

    @staticmethod
    def _shows(sites, key):
        """True if a registry shows the announcement an objection names, under the key that signed
        it. An entry with nothing announced shows none: an objection that names no key is to nothing."""
        e = sites.get(key[1])
        return e is not None and e["pending"] != Z32 and (e["identity_hash"], e["pending"], e["pending_from"]) == key[2:]

    def _counted(self, cid, parent, good, knows, mine, snapshots, bodies):
        """The newest head the centre signed under which a quorum of the seals lie, each with the
        snapshot it names as checked. Returns it, and the witnesses whose seals count.

        One witness can seal anything the centre has signed, and the roster goes on from there.
        It cannot seal what the centre never signed: nothing would ever descend from that. And a
        seal that names a head or a checked snapshot off this history is its witness's own
        affair. It is not counted, and it stops nobody. Any quorum of seals that lie on one
        history holds a seal of every quorum that signed, so the head is still at or after
        every snapshot a quorum signed."""
        by = {(parse_snapshot(x["bytes"])["seq"], H(x["bytes"])): x for x in snapshots}
        keys = [c["key"] for c in (self.reader.manifest["centres"].get(cid), parent["centres"].get(cid)) if c]

        def signed(head):
            x = by.get(head)
            return bool(x and x.get("sig") and any(verify(k, "MC1 snapshot", x["bytes"], x["sig"]) for k in keys))

        named = lambda wid: [good[wid]] + ([knows[wid]["checked"]] if wid in knows else [])
        for top in sorted(set(good.values()) | {mine}, reverse=True):
            if top < mine:
                break
            if top not in (mine, (0, Z64)) and not signed(top):
                # The centre's key may have changed twice with nothing published between. Then
                # `need` seals at this head or after it will do: one of them is honest.
                need = max(1, 2 * parent["quorum"] - len(parent["witnesses"]))
                if sum(self._ancestors(head, [top], bodies) for head in good.values()) < need:
                    continue
            if not self._ancestors(top, [mine], bodies):
                continue
            counted = {wid for wid in good if self._ancestors(top, named(wid), bodies)}
            if len(counted) < parent["quorum"]:
                continue
            # What a seal names off this history is its witness's affair, unless the centre is
            # shown to have signed it: two snapshots with one number. Then the centre is caught,
            # and nothing starts.
            history, (seq, h) = {top[0]: top[1]}, top
            while (seq, h) in by and seq > 0:
                seq, h = seq - 1, parse_snapshot(by[(seq, h)]["bytes"])["prev"]
                history[seq] = h
            if any(signed(head) and history.get(head[0], head[1]) != head[1]
                   for wid in good if wid not in counted for head in named(wid)):
                break
            return top, counted
        raise Reject("the sealed heads are not one history")

    def catch_up(self, cid, snap, chain=()):
        """A witness that was away takes a snapshot that a quorum of its own roster signed as
        the last of its history, if it descends from the last one it signed itself. It has not
        checked what happened in between, and it has seen no announcement made in between."""
        s = parse_snapshot(snap["bytes"])
        if cid not in self.open and not RULES5["late_start"]:
            raise Reject("the roster before has not sealed this centre")
        if RULES5["witness_stops"] and cid in self.reader.stopped:
            raise Reject("this centre signed two snapshots under one number")
        if RULES5["operators_word"] and cid not in self.word:
            # Anybody can send a catch-up, and each one ends this witness's counts.
            raise Reject("the operator of this witness has not said it may catch up")
        if not self.reader.witnessed(cid, snap["bytes"], snap["wsigs"]):
            raise Reject("too few witnesses")
        mine = self._head(cid)
        if s["seq"] <= mine[0] or not self._ancestors((s["seq"], s["hash"]), [mine], self._bodies(chain) + [snap["bytes"]]):
            raise Reject("does not follow the last snapshot signed")
        noticed, objections = dict(self.noticed), dict(self.withdrawn)
        if RULES5["fresh_clock"]:
            # What it was counting, it was counting for a history it has now left a gap in. An
            # announcement may have been withdrawn and made again there.
            self.noticed = {k: v for k, v in self.noticed.items() if k[0] != cid}
        settled = set(self.settled)
        self.settled = {k for k in self.settled if k[0] != cid}
        try:
            self._take_head(cid, snap, counting=not RULES5["served_count"])
            if RULES5["quorum_call"]:
                self._called_by(cid, snap, self.reader.manifest, self.reader.manifest_bytes)
        except Reject:
            self.noticed, self.withdrawn, self.settled = noticed, objections, settled
            raise
        self.word.discard(cid)                           # one word, one catch-up. A catch-up refused spends nothing.
        if cid not in self.open:
            # It starts here, on its own roster's signatures: the head it goes on from is this.
            self.floor[cid] = (s["seq"], s["hash"])
            self.open.add(cid)

    def allow_catch_up(self, cid):
        """The operator's word: this witness was away, or was never started, and may take one
        catch-up for this centre. No message gives it. It outlives a manifest."""
        self.word.add(cid)

    @staticmethod
    def _bodies(chain):
        return [x["bytes"] if isinstance(x, dict) else x for x in chain]

    def _between(self, cid, last, s, chain):
        """The snapshots that lie between the last one this witness checked and `s`, oldest
        first. Each is needed with its leaves: a witness does not compare across a gap."""
        with_leaves = {H(x["bytes"]): x for x in chain if isinstance(x, dict)}
        out, (seq, h) = [], (s["seq"] - 1, s["prev"])
        while (seq, h) != (last["seq"], last["hash"]):
            x = with_leaves.get(h)
            if x is None or parse_snapshot(x["bytes"])["seq"] != seq:
                raise Reject("the snapshots in between are needed, with their leaves")
            out.insert(0, x)
            seq, h = seq - 1, parse_snapshot(x["bytes"])["prev"]
        return out

    def _take(self, cid, last, s, leaves, signing=True):
        """Check one snapshot against the one before it, and note what it announces. Returns
        the registry it holds. signing: this is the snapshot the witness is asked to sign, and
        not one it missed."""
        if s["cid"] != cid:
            raise Reject("another centre's snapshot")
        if s["time"] <= last["time"] or s["time"] > Env.now + SKEW:
            raise Reject("time")
        if s["manifest_version"] < last["mv"] or s["policy_version"] < last["pv"]:
            raise Reject("the manifest or the policy table went back")
        sites = last["sites"]
        if RULES5["witness_sees_leaves"]:
            if not sorted_leaves(leaves) or len(leaves) != s["n"] \
                    or not eq(tree_root([leaf_hash(*leaf) for leaf in leaves]), s["root"]):
                raise Reject("the leaves are not sorted, or do not make the root")
            sites = {k: parse_entry(v) for r, k, v in leaves if r == SITES}
            self._bounded(sites)
            self._identities(cid, last, sites, s["time"], signing)
        self._count(cid, sites, s["time"])
        taken = dict(seq=s["seq"], hash=s["hash"], time=s["time"], mv=s["manifest_version"],
                     pv=s["policy_version"], sites=sites)
        if not RULES5["signed_registry"]:
            self._spend(cid, taken)
        elif signing:
            self._sign_for(cid, sites, s["time"])
        return taken

    def _sign_for(self, cid, sites, time):
        """What a witness asks of the registry it is about to sign, beyond the steps that led to
        it. A snapshot it passes over is not asked: no reader is shown it over this signature."""
        if RULES5["signed_registry"]:
            self._stands(cid, sites)
            # Every objection it held was to something this registry does not show. They are
            # spent: the centre gave way. An announcement made again is objected to again.
            for key in [k for k in self.withdrawn if k[0] == cid]:
                del self.withdrawn[key]
        if RULES5["last_call"]:
            for site_id, e in sites.items():
                if e["pending"] == Z32 or time <= e["pending_from"]:
                    continue
                # Past its date an announcement is one step from the change. A witness that
                # signs here says it would sign that step, and from now hears no objection:
                # so a centre that sees a quorum sign knows the change will be witnessed.
                seen = self.noticed.get((cid, site_id))
                if (cid, site_id, e["pending"], e["pending_from"]) not in self.settled and not (
                        seen and (seen[0], seen[2]) == (e["pending"], e["pending_from"]) and seen[1] + WAIT <= Env.now):
                    raise Reject("this witness has not seen the announcement for a waiting period")
                self.settled.add((cid, site_id, e["pending"], e["pending_from"]))

    def _stands(self, cid, sites):
        """Rule 13. A witness signs no registry that shows an announcement it holds the owner's
        objection to, and none that shows the announced key in place."""
        for key in self.withdrawn:
            e = sites.get(key[1]) if key[0] == cid else None
            if e is not None and (self._shows(sites, key) or e["identity_hash"] == key[-2]):
                raise Reject("the owner withdrew this announcement")

    def _count(self, cid, sites, time=None):
        """What this witness has now seen announced. A last call is for one announcement, and
        goes when a registry stops showing it."""
        for site_id, e in sites.items():
            self.settled -= {k for k in self.settled if k[:2] == (cid, site_id) and k[2:] != (e["pending"], e["pending_from"])}
            if e["pending"] == Z32:
                self.noticed.pop((cid, site_id), None)
            elif self._announced(cid, site_id) != self._announcement(e):
                self.noticed[(cid, site_id)] = (e["pending"], Env.now if RULES5["served_notice"] or time is None else time,
                                                e["pending_from"])

    @staticmethod
    def _bounded(sites):
        """A registry shows a bounded number of announcements. A witness holds one notice and
        one objection for each, and a seal's lists count no further."""
        if RULES5["spent_objection"] and sum(e["pending"] != Z32 for e in sites.values()) > MAX_ANNOUNCED:
            raise Reject("a registry shows too many announcements")

    def _spend(self, cid, registry):
        """An objection is to an announcement a registry shows. When this witness takes a
        registry that does not show it, the objection is spent: the centre gave way, or the
        change is made. An announcement made again is objected to again. Nothing is spent
        while the witness is behind the head its roster started under: an objection that came
        in a seal may be to an announcement its own registry has not reached."""
        if not (RULES5["spent_objection"] and RULES5["owned_objection"]):
            return
        if registry["seq"] < self.floor.get(cid, (0, Z64))[0] and not RULES5["bare_seal"]:
            return                                       # (while objections came in seals, to what it had not reached)
        for key in [k for k in self.withdrawn if k[0] == cid]:
            if not self._shows(registry["sites"], key):
                del self.withdrawn[key]

    def countersign(self, body, sig, leaves, chain=()):
        """Sign a snapshot that descends from the last one signed for this centre, and no other.
        chain: the snapshots in between, if this witness missed some, each with its leaves."""
        s = parse_snapshot(body)
        cid = s["cid"]
        c, m = self.reader._centre(cid), self.reader.manifest
        if m["witnesses"].get(self.wid, (None, None))[1] != self.key:
            raise Reject("not a witness of the manifest held")
        if cid not in self.open:
            raise Reject("the roster before has not sealed this centre")
        if s["manifest_version"] > m["version"]:
            raise Reject("a newer manifest is needed first")
        if not verify(c["key"], "MC1 snapshot", body, sig):
            raise Reject("signature")
        self._two_histories(cid, s, body, sig)           # asked before the hash it gives the manifest, as a reader asks
        if s["manifest_version"] == m["version"] and s["manifest_hash"] != H(self.reader.manifest_bytes):
            raise Reject("the snapshot names another manifest")
        last = self.last.get(cid, dict(seq=0, hash=Z64, time=0, mv=0, pv=0, sites={}))
        if s["seq"] == last["seq"] and s["hash"] == last["hash"] and cid in self.last:
            if RULES5["from_the_floor"] and s["seq"] < self.floor.get(cid, (0, Z64))[0]:
                raise Reject("older than where the roster before stopped")
            if "wsig" not in self.last[cid] and (RULES5["signed_registry"] or RULES5["last_call"]):
                # It took this snapshot on the word of others, or signed it under the manifest
                # before. Its signature under this one is a new one, and is asked what any is.
                noticed, objections, settled = dict(self.noticed), dict(self.withdrawn), set(self.settled)
                try:
                    self._count(cid, self.last[cid]["sites"])
                    self._sign_for(cid, self.last[cid]["sites"], s["time"])
                except Reject:
                    self.noticed, self.withdrawn, self.settled = noticed, objections, settled
                    raise
            self.last[cid]["sig"] = sig                                # checked above, where the one held may not have been
            return self._sign_last(cid)                                # asked again: the same answer
        if RULES5["witness_clock"]:
            # Its signature says: this was shown at this time. So it signs nothing dated in the
            # past, and may skip numbers it was not shown.
            if not self._ancestors((s["seq"], s["hash"]), [self._head(cid)], self._bodies(chain) + [body]):
                raise Reject("does not follow the last snapshot signed")
            if s["time"] < Env.now - SKEW:
                raise Reject("time")
        elif s["seq"] != last["seq"] + 1 or s["prev"] != last["hash"]:
            raise Reject("does not follow the last snapshot signed")
        # It signs none of the snapshots it was not shown, and it checks every one of them:
        # each against the one before, as it checks the one it signs. Compared across a gap, a
        # registry can look like the lawful next step of one that was changed in between.
        missed = self._between(cid, last, s, chain) if RULES5["witness_clock"] and RULES5["every_step"] else []
        noticed, objections, settled = dict(self.noticed), dict(self.withdrawn), set(self.settled)
        try:
            for x in missed:
                last = dict(self._take(cid, last, parse_snapshot(x["bytes"]), x["leaves"], signing=False), bytes=None)
                if RULES5["quorum_call"] and RULES5["last_call"]:
                    held, self.last[cid] = self.last.get(cid), last
                    try:
                        self._called_by(cid, x, m, self.reader.manifest_bytes)
                    finally:
                        if held is None:
                            del self.last[cid]
                        else:
                            self.last[cid] = held
            self.last[cid] = dict(self._take(cid, last, s, leaves), bytes=body, sig=sig, leaves=leaves)
        except Reject:
            self.noticed, self.withdrawn, self.settled = noticed, objections, settled   # nothing is learned from what was refused
            raise
        return self._sign_last(cid)

    def _two_histories(self, cid, s, body, sig):
        """10.3, of a witness. A witness is a reader: shown two snapshots that the centre signed
        and that cannot both be its history, it keeps both, tells its owner, and signs nothing
        more for that centre, under this manifest or a later one. It goes on serving what it
        signed, hearing objections, and sealing where it stopped. The snapshot it holds counts
        for this only with a centre's signature that it has itself checked."""
        if not RULES5["witness_stops"]:
            return
        if cid in self.reader.stopped:
            raise Reject("this centre signed two snapshots under one number")
        held = self.last.get(cid)
        if held is None or not held.get("sig") or not held.get("bytes"):
            return
        if s["seq"] == held["seq"] and s["hash"] != held["hash"] or s["seq"] == held["seq"] + 1 and s["prev"] != held["hash"]:
            self.reader.stopped[cid] = (dict(bytes=held["bytes"], sig=held["sig"]), dict(bytes=body, sig=sig))
            self.reader.alarms.append(("a centre signed two snapshots under one number", cid))
            raise Reject("this centre signed two snapshots under one number")

    @staticmethod
    def _announcement(e):
        """What makes an announcement the one it is: the key, and under the rule its date too."""
        return (e["pending"], e["pending_from"]) if RULES5["dated_announcement"] else (e["pending"],)

    def _announced(self, cid, site_id):
        seen = self.noticed.get((cid, site_id))
        return seen and ((seen[0], seen[2]) if RULES5["dated_announcement"] else (seen[0],))

    def _signed(self, body):
        return self.wid, sign(self.key, "MC1 witness", witness_message(self.reader.manifest_bytes, body))

    def _sign_last(self, cid):
        """Sign the last snapshot taken for a centre, and keep the signature: a witness serves
        what it signed without signing again."""
        self.last[cid]["wsig"] = self._signed(self.last[cid]["bytes"])
        self.signed.add(cid)
        return self.last[cid]["wsig"]

    def _identities(self, cid, last, now, time, signing=True):
        """No site leaves the registry, and none changes its identity key unannounced."""
        before = last["sites"]
        if not RULES5["announced_identity"]:
            return
        for site_id, old in before.items():
            new = now.get(site_id)
            if new is None:
                raise Reject("a site left the registry")
            if new["identity_hash"] != old["identity_hash"]:
                if old["pending"] != new["identity_hash"] or old["pending_from"] > time:
                    raise Reject("an identity key changed without being announced")
                # The centre's clock says when the change is due. The witness's own says how
                # long it has served the announcement: a centre can date a snapshot, and then
                # hold it back.
                seen = self.noticed.get((cid, site_id), (None, 0, 0))
                clock = Env.now if RULES5["served_notice"] else time
                called = RULES5["last_call"] and (cid, site_id, new["identity_hash"], old["pending_from"]) in self.settled
                if RULES5["witness_clock"] and not called and (self._announced(cid, site_id) != self._announcement(dict(
                        pending=new["identity_hash"], pending_from=old["pending_from"])) or seen[1] + WAIT > clock):
                    raise Reject("this witness has not seen the announcement for a waiting period")
                if not RULES5["signed_registry"] and self._objected(cid, site_id, old):
                    raise Reject("the owner withdrew this announcement")
            elif not RULES5["dated_announcement"] and new["pending"] != Z32 and new["pending"] == old["pending"] \
                    and new["pending_from"] < old["pending_from"]:
                # The rule before: a date could not move earlier, and could move later. Now
                # a date that moves either way makes a new announcement, checked below.
                raise Reject("an announced change was brought forward")
        for site_id, new in now.items():
            old = before.get(site_id)
            fresh = old is None or self._announcement(old) != self._announcement(new)
            # A change is due a waiting period after the snapshot that first shows it. A witness
            # that checks every step has that snapshot in hand. (One that compared across a gap
            # did not, and counted from the last snapshot it had signed: the announcement was
            # first shown after that. A centre that had been quiet for a week could then announce
            # a change for the next second.)
            if RULES5["witness_clock"] and not (RULES5["fresh_clock"] and RULES5["every_step"]):
                floor = last["time"] + WAIT + 1
            else:
                floor = time + WAIT
            if new["pending"] != Z32 and fresh and new["pending_from"] < floor:
                raise Reject("a change of identity key must be announced a waiting period ahead")
            # A witness signs nothing that still shows an announcement its owner objects to. A
            # snapshot it missed, it does not sign: there the objection stops the change, above,
            # and nothing else. Otherwise a centre that gave way one snapshot late would have
            # left a step no witness could ever pass.
            if not RULES5["signed_registry"] and (signing or not RULES5["passed_over"]) and self._objected(cid, site_id, new):
                raise Reject("the owner withdrew this announcement")

    def _objected(self, cid, site_id, e):
        """True if this witness holds an objection to the announcement an entry shows, signed by
        the identity key that entry shows. An objection is the owner's: one under another key
        has no force, whoever handed it over."""
        if RULES5["owned_objection"]:
            return (cid, site_id, e["identity_hash"], e["pending"], e["pending_from"]) in self.withdrawn
        w = self.withdrawn.get((cid, site_id, e["pending"], e["pending_from"]))
        return w is not None and identity_hash(parse_withdrawal(w)["identity"]) == e["identity_hash"]

    @staticmethod
    def _filed(cid, d):
        """Where an objection is kept: under the key that signed it. Two objections to one
        announcement under two keys are two objections, and neither stands in the other's place."""
        who = (identity_hash(d["identity"]),) if RULES5["owned_objection"] else ()
        return (cid, d["site_id"]) + who + (d["pending"], d["pending_from"])

    def _keep_objection(self, cid, w, shown=None):
        """An objection that came in a seal. shown: the sites of the registry the roster starts
        under. The objection is kept if that registry shows its announcement under the key that
        signed it, and the signature is good. The registry is looked at first: it costs nothing,
        and what it does not show needs no signature checked. With no registry given, any
        objection with a good signature is kept."""
        if shown is not None:
            if len(w) != 121 or not self._shows(shown, (cid, w[1:17], identity_hash(w[17:49]), w[49:81],
                                                        struct.unpack(">Q", w[81:89])[0])):
                return
        try:
            d = parse_withdrawal(w)
        except Reject:
            return
        self.withdrawn.setdefault(self._filed(cid, d), w)

    # ---- what a witness does for a site's owner
    def latest(self, cid):
        """The last snapshot this witness signed for a centre. A site reads its own entry here
        as well as at the centre: a centre can go quiet towards one site."""
        last = self.last[cid]
        if RULES5["bare_seal"] and "wsig" not in last:
            # What it took on the word of the roster before, it has not signed. An owner who read
            # it here could not tell this witness from anyone on the path.
            raise Reject("this witness has signed nothing for that centre under the manifest it holds")
        return dict(bytes=last["bytes"], sig=last["sig"], wsigs=[last["wsig"]] if "wsig" in last else [])

    def site(self, cid, site_id):
        if RULES5["served_count"] and "wsig" not in self.last[cid]:
            raise Reject("this witness has signed nothing for that centre under the manifest it holds")
        return prove(self.last[cid]["leaves"], SITES, site_id)

    def hear_withdrawal(self, cid, w):
        """The owner shows a witness its objection, for a centre that goes on showing the
        announcement. The witness then signs nothing of that centre's that still shows it."""
        d = parse_withdrawal(w)
        e = self.last.get(cid, dict(sites={}))["sites"].get(d["site_id"])
        if e is None or e["identity_hash"] != identity_hash(d["identity"]):
            raise Reject("not this site's identity key")
        named = (cid, d["site_id"], identity_hash(d["identity"]), d["pending"], d["pending_from"])
        if RULES5["spent_objection"] and not self._shows(self.last[cid]["sites"], named):
            # The owner reads the announcement where this witness serves it, and objects to
            # what it read. One that names anything else is nobody's objection yet.
            raise Reject("the registry this witness holds does not show that announcement")
        if RULES5["last_call"] and (cid, d["site_id"], d["pending"], d["pending_from"]) in self.settled:
            raise Reject("that announcement has had its last call")
        self.withdrawn[self._filed(cid, d)] = w

    def objection(self, cid, site_id):
        """The objection this witness holds for a site, for whoever asks. The centre asks: an
        owner may have objected here and not there."""
        for key, raw in self.withdrawn.items():
            if key[:2] == (cid, site_id):
                return raw
        return None


# ------------------------------------------------------------------ a centre's layer 5
class Publisher:
    """The layer 5 side of a centre: its registry of sites and its snapshots."""

    def __init__(self, centre, operator=1):
        self.centre, self.cid, self.operator = centre, centre.cid, operator
        self.key = mc.rand(32)               # the snapshot key
        self.sites = {}                      # site_id -> dict(record, sig, parsed, certs, ...)
        self.snapshots = []                  # dict(bytes, sig, wsigs, leaves), oldest first
        self.manifest = self.policy = None   # (bytes, sigs), as governance issued them
        self.heedless = False                # True: a centre that makes a change at its date, whoever has signed
        centre.l5 = self

    def learn(self, manifest=None, policy=None):
        """Take a manifest or a policy table from governance. A centre checks them as any reader
        does. The model gives it honest ones."""
        if manifest is not None and self.manifest is not None and RULES5["bare_seal"] and RULES5["call_again"]:
            # Every witness counts again from its first signature under the new manifest, and
            # signs nothing that shows an announcement past its date before its count is
            # complete. So what is announced and not yet due is announced again, in the next
            # snapshot, after the centre has asked the witnesses what objections they hold.
            # What is past its date has had its call or is having it: that goes on (`publish`).
            if manifest[0] != self.manifest[0]:
                for cur in self.sites.values():
                    p = cur["pending"]
                    if p and p["start"] is not None and Env.now < p["start"]:
                        p["again"] = True
                    elif p:
                        p.pop("call", None)              # a call is to one roster: this one has had none
        elif manifest is not None and self.manifest is not None and RULES5["bare_seal"] \
                and parse_manifest(manifest[0])["witnesses"] != parse_manifest(self.manifest[0])["witnesses"]:
            # (As it was first built: at once, and only when the set of witnesses changed.)
            for cur in self.sites.values():
                if cur["pending"]:
                    cur["pending"]["start"] = None
        self.manifest = manifest or self.manifest
        if policy is not None:
            self.policy = policy
            table = parse_policy(policy[0])
            self.centre.policy_version, self.centre.trusted_bits = table["version"], trusted_of(table)

    def broken(self):
        return bool(self.policy and parse_policy(self.policy[0])["flags"] & BREAK)

    # ---- registration
    def register(self, record, sig, certs=(), validate=None):
        """A site's record arrives, new or changed. A new name is validated. A known one is
        checked against the identity key the centre already holds for it."""
        r = parse_record(record)
        if not verify(r["identity"], "MC1 site record", record, sig):
            raise Reject("signature")
        if r["issued"] > Env.now + SKEW:
            raise Reject("dated in the future")
        held = {}
        for cert in certs:
            if cert_id_of(cert) in r["certs"]:
                check_cert(cert, r["identity"], r["site_id"], Env.now)
                held[cert_id_of(cert)] = cert
        cur = self.sites.get(r["site_id"])
        if cur is None:
            if self.broken():
                raise Reject("no new site is enrolled by its name while a break is declared")
            method = validate(r["name"], identity_hash(r["identity"])) if validate else None
            if method not in (HTTPS, DNS):
                raise Reject("the name does not answer for this identity key")
            cur = self.sites[r["site_id"]] = dict(status=ACTIVE, validated=Env.now, method=method,
                                                 pending=None, grants={}, certs={})
            self.centre.sites.setdefault(r["site_id"], self.centre._new_site(r["site_id"]))
        else:
            if r["identity"] != cur["parsed"]["identity"]:
                raise Reject("another identity key: that is a replacement, and has its own procedure")
            if record == cur["record"]:
                cur["certs"].update(held)                # the same record again, perhaps with a certificate
                return
            if r["version"] <= cur["parsed"]["version"]:
                raise Reject("not newer than the record held")
            if RULES5["owner_withdraws"] and not RULES5["named_withdrawal"]:
                cur["pending"] = None                    # (the first rule: any newer record withdrew)
        cur.update(record=record, sig=sig, parsed=r)
        cur["certs"] = {k: v for k, v in {**cur["certs"], **held}.items() if k in r["certs"]}
        self.centre.sites[r["site_id"]]["record_version"] = r["version"]

    def replace_identity(self, record, sig, validate):
        """Announce a new identity key for a name. It takes effect after the waiting period, and
        every snapshot until then shows it coming."""
        r = parse_record(record)
        cur = self.sites.get(r["site_id"])
        if cur is None or not verify(r["identity"], "MC1 site record", record, sig):
            raise Reject("unknown site, or signature")
        if r["identity"] == cur["parsed"]["identity"]:
            raise Reject("that is the identity key already held")
        if RULES5["spent_objection"] and cur["pending"] is None \
                and sum(s["pending"] is not None for s in self.sites.values()) >= MAX_ANNOUNCED:
            raise Reject("this centre shows as many announcements as a registry may")
        if r["issued"] > Env.now + SKEW:
            raise Reject("dated in the future")
        method = None if self.broken() else validate(r["name"], identity_hash(r["identity"]))
        if method not in (HTTPS, DNS):
            raise Reject("the name does not answer for this identity key")
        if RULES5["same_request"] and cur["pending"] is not None and cur["pending"]["parsed"]["identity"] == r["identity"]:
            return                                       # announced already: the date stands
        # The entry will say when and how the name was validated for this key: now, and not
        # when the key takes the name.
        cur["pending"] = dict(record=record, sig=sig, parsed=r, start=None, validated=Env.now, method=method)

    def withdraw(self, w):
        """The holder of the current identity key objects to the announcement its statement
        names. The procedure is for a key that is lost, and this shows it is not."""
        d = parse_withdrawal(w)
        cur = self.sites.get(d["site_id"])
        if not (RULES5["owner_withdraws"] and RULES5["named_withdrawal"]):
            raise Reject("no such request")
        if cur is None or d["identity"] != cur["parsed"]["identity"]:
            raise Reject("not this site's identity key")
        p = cur["pending"]
        # An announcement this centre made again of its own accord is the same request under a
        # new date. The owner's objection to it under a date the centre gave before still says
        # what it said: the key is not lost.
        dates = [p["start"]] + (p.get("dates", []) if RULES5["call_again"] else []) if p else []
        if p is None or identity_hash(p["parsed"]["identity"]) != d["pending"] or d["pending_from"] not in dates:
            raise Reject("no such announcement")
        cur["pending"] = None

    def suspend(self, site_id, suspended=True):
        """The centre suspends a site, or ends a suspension. The draft gives no rule for when.
        The next snapshot shows it. Until it ends the centre issues no ticket and no component
        for the site, serves none of its online keys and takes no grant. Its record, an
        announcement and a withdrawal are taken as before."""
        self.sites[site_id]["status"] = SUSPENDED if suspended else ACTIVE

    def suspended(self, site_id):
        cur = self.sites.get(site_id)
        return cur is not None and cur["status"] != ACTIVE

    def site_key(self, site_id, cert_id):
        """The online key behind a certificate the site's record lists. mc.Centre asks for it
        when a site's server signs a request."""
        cur = self.sites.get(site_id)
        if cur is None or cur["status"] != ACTIVE or cert_id not in cur["certs"]:
            raise Reject("unknown site, or certificate")
        return online_key(cur["parsed"], cur["certs"][cert_id], Env.now)

    # ---- operators (section 6.10)
    def authorise(self, account, grant):
        """An operator's device presents a grant in its centre channel."""
        if len(grant) != 83 or grant[:1] != b"\x45":
            raise Reject("malformed")
        site_id, cid, acct = grant[1:17], grant[17:19], grant[19:35]
        issued, not_after = struct.unpack(">QQ", grant[35:51])
        cur = self.sites.get(site_id)
        if cur is None or cur["status"] != ACTIVE:
            raise Reject("unknown site")
        if cid != self.cid or acct != account:
            raise Reject("the grant is for another centre or another account")
        if not verify(cur["parsed"]["identity"], "MC1 operator", grant[:51], grant[51:]):
            raise Reject("signature")
        if Env.now > not_after or issued > Env.now + SKEW:
            raise Reject("the grant is out of date")
        if issued < cur["parsed"]["grants_from"]:
            raise Reject("the site has voided this grant")
        cur["grants"][account] = (issued, not_after)

    def may_relay(self, site_id, account):
        """mc.Centre asks this before it hands a component to an operator."""
        cur = self.sites.get(site_id)
        g = cur and cur["grants"].get(account)
        return bool(g and cur["status"] == ACTIVE and g[0] >= cur["parsed"]["grants_from"] and Env.now <= g[1])

    # ---- snapshots
    def _entry(self, site_id):
        cur, st = self.sites[site_id], self.centre.sites[site_id]
        g, e_eff, component = st.get("accepted") or (0, 0, Z16)
        p = cur["pending"]
        return entry_bytes(cur["status"], cur["parsed"]["version"], H(cur["record"]),
                           identity_hash(cur["parsed"]["identity"]), cur["validated"], cur["method"],
                           g, e_eff, component,
                           identity_hash(p["parsed"]["identity"]) if p else Z32, p["start"] if p else 0)

    def leaves(self):
        return leaves_of({(SITES, site_id): self._entry(site_id) for site_id in self.sites})

    def publish(self, witnesses=()):
        """State the registry as it is now. Everything this centre has accepted up to this
        moment is in it, and nothing after."""
        if self.snapshots and Env.now <= parse_snapshot(self.snapshots[-1]["bytes"])["time"]:
            raise Reject("a snapshot is later than the one before")
        for site_id, cur in self.sites.items():
            p = cur["pending"]
            if p and p["start"] is None:                 # the wait runs from the first snapshot that shows it
                p["start"], p["first"] = Env.now + WAIT, len(self.snapshots)
            elif p and p.get("again"):
                self._announce_again(p)                  # a new manifest: every witness counts from nothing
            elif p and Env.now >= p["start"] and self.broken():
                cur["pending"] = None                    # a name vouches for nothing while a break is declared
            elif p and Env.now >= p["start"] and not self._called(p):
                if RULES5["call_again"] and p.get("call") is not None:
                    # The last call found no quorum. Witnesses that could not answer it sign
                    # nothing while it stands, so it does not stand: the announcement is made
                    # again, and every witness can sign that and count from it. It stands for
                    # an hour first: a snapshot made sooner shows the announcement as it was.
                    called = parse_snapshot(self.snapshots[p["call"]]["bytes"])["time"]
                    if not RULES5["standing_call"] or Env.now >= called + CALL_STANDS:
                        self._announce_again(p)
                elif Env.now > p["start"]:
                    p["call"] = len(self.snapshots)      # shown once more, past its date: the last call
            elif p and Env.now >= p["start"]:            # an announced replacement falls due
                cur.update(record=p["record"], sig=p["sig"], parsed=p["parsed"], pending=None,
                           certs={}, grants={}, validated=p.get("validated", Env.now),
                           method=p.get("method", cur["method"]))
                # Nothing of the old owner's carries over: not its key at this centre, and not
                # its operators. The new owner starts as a new site does, with a first component.
                self.centre.sites[site_id] = self.centre._new_site(site_id, record_version=p["parsed"]["version"])
        leaves = self.leaves()
        m, p = parse_manifest(self.manifest[0]), parse_policy(self.policy[0])
        body = snapshot_bytes(self.cid, len(self.snapshots) + 1, Env.now,
                              H(self.snapshots[-1]["bytes"]) if self.snapshots else Z64,
                              tree_root([leaf_hash(*leaf) for leaf in leaves]), len(leaves),
                              m["version"], H(self.manifest[0]), p["version"], H(self.policy[0]))
        snap = dict(bytes=body, sig=sign(self.key, "MC1 snapshot", body), wsigs=[], leaves=leaves)
        self.snapshots.append(snap)
        self.countersigned(snap, witnesses)
        return snap

    def _announce_again(self, p):
        """The same request under a new date, a waiting period on. It is a new announcement to
        every witness and to the owner."""
        p.setdefault("dates", []).append(p["start"])
        p.pop("again", None)
        p.pop("call", None)
        p["start"], p["first"] = Env.now + WAIT, len(self.snapshots)

    def _called(self, p):
        """True if a quorum of the witnesses has signed a snapshot that shows this announcement
        past its date. Each of them will sign the change, and hears no objection to it now."""
        m = parse_manifest(self.manifest[0])
        if not RULES5["last_call"] or self.heedless or m["quorum"] == 0:
            return True
        # Signatures under the manifest it holds, and no other: a roster that has gone signs
        # no change, and the one that follows may not stand where it stood.
        signed = lambda x: sum(wid in m["witnesses"] and verify(m["witnesses"][wid][1], "MC1 witness",
                                                                witness_message(self.manifest[0], x["bytes"]), sig)
                               for wid, sig in x["wsigs"])
        return any(parse_snapshot(x["bytes"])["time"] > p["start"] and signed(x) >= m["quorum"]
                   for x in self.snapshots[p.get("first", 0):])

    def hear(self, witnesses):
        """Ask each witness what objections it holds to what this centre announces, and take
        each as the owner's withdrawal. A centre does this before it publishes: an owner may
        have gone to the witnesses and not to it."""
        for site_id, cur in self.sites.items():
            for w in witnesses:
                raw = w.objection(self.cid, site_id) if cur["pending"] else None
                try:
                    if raw is not None:
                        self.withdraw(raw)
                except Reject:
                    pass

    def countersigned(self, snap, witnesses):
        chain = list(self.snapshots)                     # a witness that missed some takes what it needs
        for w in witnesses:
            try:
                wid, sig = w.countersign(snap["bytes"], snap["sig"], snap["leaves"], chain)
            except Reject:
                continue
            if (wid, sig) not in snap["wsigs"]:              # a witness signs again under a new manifest
                snap["wsigs"].append((wid, sig))

    def latest(self):
        s = self.snapshots[-1]
        return dict(bytes=s["bytes"], sig=s["sig"], wsigs=list(s["wsigs"]))

    def site(self, site_id):
        """What a fetch of a site returns: its record, the signature, and a proof of its entry
        under the latest snapshot. For a site the centre does not hold, a proof that it does not."""
        proof = prove(self.snapshots[-1]["leaves"], SITES, site_id)
        cur = self.sites.get(site_id)
        if len(proof) == 2 or cur is None:
            return None, None, proof
        return cur["record"], cur["sig"], proof

    def cert(self, cert_id):
        for cur in self.sites.values():
            if cert_id in cur["certs"]:
                return cur["certs"][cert_id]
        raise Reject("no such certificate")


# ------------------------------------------------------------------ what a device does with it
class DeviceView(Reader):
    """A device's layer 5: the pins, and the newest record seen for each pinned site."""

    def __init__(self, pinned, dev):
        super().__init__(pinned)
        self.dev = dev
        apply_manifest(dev, self.manifest)
        self.pins = {}            # site_id -> identity key
        self.pinned_under = {}    # site_id -> the profile whose checks the pin passed
        self.records = {}         # site_id -> parsed record, the newest seen
        self.record_hash = {}     # site_id -> the hash of that record

    def accept_manifest(self, body, sigs):
        """A new manifest: who runs each centre changes for every pairing at once."""
        super().accept_manifest(body, sigs)
        apply_manifest(self.dev, self.manifest, self.stopped)

    def _stop_using(self, cid):
        self.dev.unused.add(cid)

    def learn_policy(self, body, sigs):
        """A new policy table: what is trusted changes for every pairing at once (section 9.5)."""
        table = self.accept_policy(body, sigs)
        apply_policy(self.dev, table)

    def pin(self, site_id, answers, profile, advertised=None):
        """Section 7.2. answers = {cid: (record, sig, proof)}, one from each centre the device
        will use. Every centre must show the site active under a snapshot in date, and all must
        name one identity key. `advertised` is the identity hash the site itself showed over
        certificate-authenticated TLS, where the device could ask.

        The profile says what the pin must rest on, and is fixed before any answer is looked at.
        Under profile F: two centres or more with different operators, and every snapshot
        witnessed. A site pinned under profile T may be pinned again under F, to the same key."""
        again = site_id in self.pins
        if again and not (profile == mc.FED and self.pinned_under[site_id] == mc.TRUSTED):
            raise Reject("already pinned")
        if not answers:
            raise Reject("no centre vouches for this site")
        if profile == mc.FED:
            if len({self._centre(cid)["operator"] for cid in answers}) < 2:
                raise Reject("profile F rests on two centres with different operators")
            if not all(cid in self.seen and self.seen[cid]["witnessed"] for cid in answers):
                raise Reject("profile F rests on witnessed snapshots")
        best = shown = None
        for cid, (record, sig, proof) in sorted(answers.items()):
            value = self.entry(cid, SITES, site_id, proof)
            if value is None or record is None:
                raise Reject("this centre does not hold the site")
            e = parse_entry(value)
            r = parse_record(record)
            if e["status"] != ACTIVE or r["site_id"] != site_id:
                raise Reject("the site is not active at this centre")
            if not verify(r["identity"], "MC1 site record", record, sig):
                raise Reject("signature")
            if e["identity_hash"] != identity_hash(r["identity"]):
                raise Reject("the entry names another identity key")
            if best is not None and r["identity"] != best["identity"]:
                raise Reject("the centres do not agree on the identity key")
            if advertised is not None and advertised != identity_hash(r["identity"]):
                raise Reject("the site itself shows another identity key")
            if e["record_hash"] != H(record) and r["version"] <= e["version"]:
                # The identity key signed it, and the entry vouches for that key. A record newer
                # than the snapshot is as good. An older one, or another of the same number, is not.
                raise Reject("the record is not the one the entry names, nor a newer one")
            if best is not None and r["version"] == best["version"] and record != shown:
                self._two_records(site_id)
            if best is None or r["version"] > best["version"]:
                best, shown = r, record
        if again and best["identity"] != self.pins[site_id]:
            self.alarms.append(("the centres show another identity key than the one pinned", site_id))
            raise Reject("the centres show another identity key than the one pinned")
        if again and best["version"] == self.records[site_id]["version"] and H(shown) != self.record_hash[site_id]:
            self._two_records(site_id)
        self.pins[site_id], self.pinned_under[site_id] = best["identity"], profile
        if not again or best["version"] > self.records[site_id]["version"]:
            self._take(best, shown)
        return dict(centres=len(answers), advertised=advertised is not None,     # which checks passed (7.2)
                    witnessed=all(self.seen[cid]["witnessed"] for cid in answers))

    def _two_records(self, site_id):
        """The identity key signed two records under one number. Whoever holds that key is
        showing different readers different things."""
        self.alarms.append(("a site signed two records with one number", site_id))
        raise Reject("the site signed two records with one number")

    def update(self, record, sig):
        """A record for a pinned site, from anywhere. The pinned key signed it or it is nothing."""
        r = parse_record(record)
        if r["identity"] != self.pins.get(r["site_id"]) or not verify(r["identity"], "MC1 site record", record, sig):
            raise Reject("not signed by the pinned identity key")
        if r["version"] == self.records[r["site_id"]]["version"] and H(record) != self.record_hash[r["site_id"]]:
            self._two_records(r["site_id"])
        if r["version"] <= self.records[r["site_id"]]["version"]:
            raise Reject("not newer than the record held")
        self._take(r, record)

    def fc_build(self, site_id, tickets, profile, hybrid):
        """A first contact under a profile needs a pin made under that profile's checks."""
        if profile == mc.FED and self.pinned_under.get(site_id) != mc.FED:
            raise Reject("this site was pinned on one centre's word")
        return self.dev.fc_build(site_id, identity_hash(self.pins[site_id]), tickets, profile=profile, hybrid=hybrid)

    def _take(self, r, record):
        self.records[r["site_id"]], self.record_hash[r["site_id"]] = r, H(record)
        self.dev.learn_site_policy(r["site_id"], dict(tol=dict(r["tol"]), min_centres=r["min_centres"],
                                                    min_assurance=r["min_assurance"], max_age=r["max_age"]),
                                   version=r["version"])

    def online_key(self, site_id, cert):
        return online_key(self.records[site_id], cert, Env.now)


def trusted_of(table):
    """The key exchanges a policy table trusts. Bit 15 is never trusted (section 5.9). While the
    table declares a break none is, whatever its `kex_trusted` says: a table that stops
    trusting one exchange and keeps another declares no break (section 11.1)."""
    if mc.RULES["declared_break"]:
        return 0 if table["flags"] & BREAK else table["kex_trusted"] & 0x7FFF
    return table["kex_trusted"]


def apply_manifest(endpoint, manifest, stopped=()):
    """Give a device or a site what a manifest says of who runs each centre (section 7.1 of the
    specification: two centres with one operator are one contribution), and which centres it
    takes nothing from: those the manifest does not name as active, and those its reader has
    stopped using (`Reader.stopped`)."""
    endpoint.operators = {cid: c["operator"] for cid, c in manifest["centres"].items()}
    endpoint.unused = {cid for cid, c in manifest["centres"].items() if c["status"] != ACTIVE} | set(stopped)


def apply_policy(endpoint, table):
    """Give a device, a site or a centre what a policy table says."""
    endpoint.policy_version = table["version"]
    endpoint.broken = bool(table["flags"] & BREAK)
    endpoint.trusted_bits = trusted_of(table)
    endpoint.compromised = {cid: list(rows) for cid, rows in table["intervals"].items()}


# ------------------------------------------------------------------ what a site does with it
def record_of(site, name, version, certs=(), grants_from=0, carriers=1):
    """The record a site publishes, signed by its identity key. Its policy is the site's own."""
    modes = (1 if mc.SYM in site.modes else 0) | (2 if mc.HYBRID in site.modes else 0)
    body = record_bytes(site.site_id, version, Env.now, name, site.identity, site.tol[mc.FED],
                        site.tol[mc.TRUSTED], site.min_centres, site.min_assurance, site.max_age, modes,
                        carriers, grants_from, [cert_id_of(c) for c in certs])
    return body, sign(site.identity, "MC1 site record", body)


def own_entry(reader, cid, site, proof):
    """A site reads its own entry at a centre, and checks that it is its own. Returns the entry.
    A site does this for every snapshot: nobody else will notice a wrong identity key so soon."""
    value = reader.entry(cid, SITES, site.site_id, proof)
    if value is None:
        raise Reject("this centre does not hold the site")
    e = parse_entry(value)
    if e["identity_hash"] != identity_hash(site.identity):
        reader.alarms.append(("a centre shows another identity key for this site", cid))
    if e["pending"] != Z32:
        reader.alarms.append(("a change of identity key is announced for this site", cid))
    return e


def give_up_activation(site, reader, cid, proof):
    """A site gives up an activation it has heard nothing of (`mc.Site.component_give_up`), and
    deletes the component's secret. Everything it goes on comes from ONE snapshot: the newest
    the site's reader has accepted from that centre, still in date. The entry is the one proved
    under that snapshot's root for the site's own identifier. The time is that snapshot's.

    The entry must name the site's own identity key. One that names another is the registry
    speaking of somebody else, and says nothing about what this site sent: the owner is told,
    and the secret stays (mc.RULES["give_up_evidence"]). `own_entry` above tells the owner and
    returns the entry all the same, which is right for watching and wrong for this."""
    value = reader.entry(cid, SITES, site.site_id, proof)   # an active centre, not caught forking, a snapshot in date
    s = reader.seen[cid]
    if value is None:
        raise Reject("this centre does not hold the site")
    e = parse_entry(value)
    if e["identity_hash"] != identity_hash(site.identity):
        reader.alarms.append(("a centre shows another identity key for this site", cid))
        if mc.RULES["give_up_evidence"]:
            raise Reject("the entry is not this site's own")
    site.component_give_up(cid, e, s["time"])
