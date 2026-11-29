#!/usr/bin/env python3
"""Independent reference codec for the Minicrypt wire formats.

Written from the text of "Minicrypt Protocol Specification (Draft 0.4)" alone,
brought to Draft 0.5 from the text of Draft 0.5 alone, to Draft 0.6 from the
text of Draft 0.6 alone, to Draft 0.7 from the text of Draft 0.7 alone, and to
Draft 0.8 from the text of Draft 0.8 alone: sections 5 to 10 for the formulas
and section 12 for the byte layouts. It shares no code with, and was written
without reading, any other model in this folder.

Run `python3 wire.py` to regenerate and verify `wire_vectors.json`.

Conventions of this file
------------------------
* `encode_X(fields) -> bytes` and `decode_X(data) -> dict` exist for every
  structure of section 12, those of layer 5 (12.10 and 12.11) included.
  Decoders raise `Malformed` and nothing else. Encoders raise `Malformed` too
  when asked to write something a decoder would refuse. `check_encoders` breaks
  each rule that Draft 0.8 adds in the fields of a structure of the vector file,
  and the encoder must refuse.
* Dict keys are the field names of section 12. Integers are ints, byte strings
  are bytes, nested structures are nested dicts, repeated groups are lists of
  dicts. The 6-byte header and `reserved` fields are written and checked by
  the codec and are not dict keys. Count fields ARE keys and must equal the
  length of the list they count: `count`, `m`, `n`, and in layer 5 `gov_count`,
  `witness_count`, `centre_count`, `notices`, `objections`, `seals`, `depth`.
* The text does not name its repeated groups. This file calls them:
  `centres` (QrPayload, IssueRecord, AssuranceRecord), `entries` and, inside an
  entry, `commitments` (IssueRecord), `tickets` (FirstContact), `notices`
  (response_body), `seeds` (Issue request payload, each `{"s": ...}`).
  An entry of a QrPayload is `{"centre_id", "s"}`, and in a transfer payload
  `{"centre_id", "t", "level", "kex_alts"}` (12.4).
  In layer 5: `gov_keys` (each `{"gov_key": ...}`), `witnesses` and `centres`
  (Manifest), `rows` (PolicyTable), `cert_ids` (SiteRecord, each
  `{"cert_id": ...}`), `notice_entries` and `objection_entries` (SealMore, where
  the text gives the names `notices` and `objections` to the two counts; an
  objection is a Withdrawal dict), `leaves` (Leaves, a list of Leaf dicts, and
  Proof, a list of ProofLeaf dicts), `siblings` (ProofLeaf, each
  `{"sibling": ...}`), `witness_signatures` (ShownSnapshot, a list of
  WitnessSignature dicts), `snapshots` (WitnessRequest and WitnessStart, lists
  of ShownSnapshot dicts), `seal_entries` (WitnessStart, each `{"seal": ...}`,
  opaque bytes), `signatures` (GovSignatures), `certificates` (SignedRecord, a
  list of OnlineKeyCert dicts).
* A structure inside another is a dict under the structure's name (`R`,
  `Ticket`, `IssueRecord`, `SiteComponentRecord`; in layer 5 `Snapshot`,
  `Leaves`, `Leaf`, `ShownSnapshot`, `Manifest`, `PolicyTable`,
  `GovSignatures`, `SiteRecord`, `SignedRecord`, `Proof`, `Withdrawal`), or
  under the field's name where the layout names the field: the `more` of a
  WitnessSeal is a SealMore dict. The `value` of a Leaf stays bytes, since a
  SiteEntry "has no rule but its length" (12.1) and has a codec of its own.
  A signature of layer 5 is bytes under the key `signature`.
* `QrPayloadText` is the text form of 12.4. The codec takes the same fields as
  QrPayload and gives the text as ASCII bytes; the decoder takes those bytes.
* A sealed part is returned as bytes under the key `sealed` (`sealed_AR` in a
  FirstContactResponse, where the text names it). The codecs never need keys.
  `seal_*` / `open_*` helpers apply the formulas of sections 6 to 8. No codec
  verifies a signature (12.10: "Whether a signature verifies is never a
  decoder's question"). The `signed_*` helpers give what each signature of
  layer 5 covers, label and bytes, and the `tree_*` helpers the hashes of 12.11.
* A decoder applies every rule that section 12 states, and no other (12.1,
  "What a decoder refuses": the list is closed). A field with no rule takes
  any value. A rule of sections 4 to 10 that section 12 does not repeat is left
  to processing, even where the bytes alone would show it. A rule about a
  sealed part is applied by the codec that reads it once opened (request_body,
  response_body, TicketBody, FcPlaintext, AssuranceRecord, record_content).
  Two structures are read in context (12.1), and "these two are the only ones": a
  FirstContactResponse with the `hybrid_flag` of its request, and the payload of a response
  with the `req_type` of its request.
* Conformance is about whole messages (12.1): given one whole message of 12.2, or the whole
  plaintext of one sealed part, the codec named for it applies every rule, those of the
  structures inside it included. So `decode_response_body` takes the `req_type` of the
  request and decodes the payload; without it, it would be the "half a decoder" of 12.1.
  That one fact is all a decoder has of the request (12.1: "It has nothing else of the
  request").
  `request_payload`, `response_payload` and `FetchKind1Data` are parts, kept as codecs of
  their own so that their layouts appear in the vector file. So are the structures of 12.2
  that "have no header and no type": `SiteEntry`, `SealMore`, `Leaf`, `Leaves`, `ProofLeaf`,
  `ShownSnapshot` and `GovSignatures`.
* Opaque bytes are not looked into (12.1): the `data` of a fetch and of a notice, each seal of
  a WitnessStart, the payload of a data record. `decode_fetch_data` is what whoever asked does
  with the `data` of a fetch, by the kind it asked for.
* Where the text is silent, ambiguous or at odds with itself, the reading the text most
  supports is implemented and the place is marked with a comment that begins
  `UNSAID` and the section number.
"""

import base64
import copy
import hashlib
import hmac
import json
import os
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV


class Malformed(Exception):
    """Raised by every decoder for every reason an input is refused."""


class OpenFailed(Exception):
    """Open() failure: the ciphertext did not authenticate."""


# --------------------------------------------------------------------------
# 5.1 notation
# --------------------------------------------------------------------------

Z12 = bytes(12)
MIB = 1 << 20

# 12.9: "Every label"
LABELS = frozenset("""
MC1 combine|MC1 combine bind|MC1 combine out|MC1 commit|MC1 activate|MC1 site activate|MC1 site auth
MC1 act1|MC1 act2|MC1 add|MC1 add1|MC1 add2|MC1 chain|MC1 revoke|MC1 req|MC1 resp
MC1 ratchet|MC1 site chain|MC1 site epoch|MC1 site mix|MC1 site comp|MC1 ticket
MC1 tkt|MC1 pair|MC1 pair chain|MC1 fc req|MC1 fc resp|MC1 fc sig|MC1 session id
MC1 sess id|MC1 accept|MC1 accept key|MC1 d2s|MC1 s2d|MC1 advance|MC1 refresh
MC1 refresh root|MC1 channel binding|MC1 tls psk|MC1 wg psk|MC1 site
MC1 introducer|MC1 cert|MC1 identity
MC1 manifest|MC1 policy|MC1 snapshot|MC1 witness
MC1 seal|MC1 site record|MC1 online cert|MC1 operator
MC1 withdraw|MC1 leaf|MC1 node
""".replace("\n", "|").strip("|").split("|"))

# 12.9: "The last three rows are layer 5's. Each of the first nine labels a signature (12.10),
# and the last two the hashes of the tree (12.11)."
L5_SIGNATURE_LABELS = ("MC1 manifest", "MC1 policy", "MC1 snapshot", "MC1 witness", "MC1 seal",
                       "MC1 site record", "MC1 online cert", "MC1 operator", "MC1 withdraw")
L5_TREE_LABELS = ("MC1 leaf", "MC1 node")

_labels_used = set()


def lbl(text: str) -> bytes:
    """A quoted label: one length byte, then its ASCII bytes (5.1)."""
    if text not in LABELS:
        raise ValueError("label is not in the list of section 12.9: %r" % text)
    _labels_used.add(text)
    raw = text.encode("ascii")
    return bytes([len(raw)]) + raw


def _u(v, nbytes, name="integer"):
    if not isinstance(v, int) or isinstance(v, bool) or not 0 <= v < (1 << (8 * nbytes)):
        raise Malformed("%s out of range for u%d" % (name, 8 * nbytes))
    return v.to_bytes(nbytes, "big")


def u8(v, name="u8"):
    return _u(v, 1, name)


def u16(v, name="u16"):
    return _u(v, 2, name)


def u32(v, name="u32"):
    return _u(v, 4, name)


def u64(v, name="u64"):
    return _u(v, 8, name)


# --------------------------------------------------------------------------
# 5.2 functions
# --------------------------------------------------------------------------

def H(x: bytes) -> bytes:
    return hashlib.sha512(x).digest()


def MAC(k: bytes, x: bytes) -> bytes:
    return hmac.new(k, x, hashlib.sha512).digest()[:32]


def Derive(k: bytes, info: bytes, L: int) -> bytes:
    if not 0 <= L <= 64:
        raise ValueError("Derive: L at most 64")
    return hmac.new(k, info + b"\x01", hashlib.sha512).digest()[:L]


def Seal(k: bytes, n: bytes, aad: bytes, pt: bytes) -> bytes:
    if len(k) != 32 or len(n) != 12:
        raise ValueError("Seal: 32-byte key and 12-byte nonce")
    return AESGCMSIV(k).encrypt(n, pt, aad)


def Open(k: bytes, n: bytes, aad: bytes, ct: bytes) -> bytes:
    if len(k) != 32 or len(n) != 12:
        raise ValueError("Open: 32-byte key and 12-byte nonce")
    if len(ct) < 16:
        raise OpenFailed("shorter than a tag")
    try:
        return AESGCMSIV(k).decrypt(n, ct, aad)
    except InvalidTag:
        raise OpenFailed("authentication failed") from None


# --------------------------------------------------------------------------
# 5.3 the combiner
# --------------------------------------------------------------------------

_kinds_used = set()


def tag(kind: int, ident: bytes) -> bytes:
    """tag = kind u16 || id(16), 18 bytes."""
    if len(ident) != 16:
        raise ValueError("Combine tag id must be 16 bytes")
    _kinds_used.add(kind)
    return u16(kind) + bytes(ident)


def combine_T(ctx: bytes, tags) -> bytes:
    """T = H(ctx) || u8(n) || tag_1 || ... || tag_n, 65 + 18 * n bytes."""
    return H(ctx) + bytes([len(tags)]) + b"".join(tags)


def _combine_tags(inputs):
    """The checks of 5.3 on one call. Returns the tags, in the order of the inputs."""
    n = len(inputs)
    if not 1 <= n <= 8:
        raise ValueError("Combine: n MUST be between 1 and 8")
    tags = [bytes(t) for t, _ in inputs]
    if any(len(t) != 18 for t in tags):
        raise ValueError("Combine: a tag is 18 bytes")
    if any(len(k) != 32 for _, k in inputs):
        raise ValueError("Combine: every k MUST be 32 bytes")
    if len(set(tags)) != n:
        raise ValueError("Combine: tags within one call MUST be distinct")
    return tags


def combine_B(ctx: bytes, inputs) -> bytes:
    """b_i = HMAC-SHA-512( k_i, "MC1 combine bind" || tag_i || T ), and B = T || b_1 || ... || b_n.
    "Each `b_i` is the whole 64 bytes of the HMAC output", and "the bindings in `B` are in the
    order of the inputs", so `B` is 65 + 82 * n bytes. A binding is never sent or stored by a
    party (5.3). It appears in the vector file only inside `B`, beside `T` and `prk`, which are
    intermediate values too, and under filler keys."""
    tags = _combine_tags(inputs)
    T = combine_T(ctx, tags)
    B = T
    for t, (_, k) in zip(tags, inputs):
        B += hmac.new(k, lbl("MC1 combine bind") + t + T, hashlib.sha512).digest()
    return B


def combine_term_messages(ctx: bytes, inputs):
    """The message of each term, in the order of the inputs: "MC1 combine" || tag_i || B.
    Every one holds the binding of every input (5.3, "Why it holds")."""
    B = combine_B(ctx, inputs)
    return [lbl("MC1 combine") + bytes(t) + B for t, _ in inputs]


def combine_prk(ctx: bytes, inputs) -> bytes:
    """prk = XOR over i of HMAC-SHA-512( k_i, "MC1 combine" || tag_i || B ), 64 bytes."""
    prk = bytes(64)
    for (_, k), message in zip(inputs, combine_term_messages(ctx, inputs)):
        term = hmac.new(k, message, hashlib.sha512).digest()
        prk = bytes(a ^ b for a, b in zip(prk, term))
    return prk


def Combine(ctx: bytes, inputs) -> bytes:
    """inputs is an ordered list of (tag, k). The order is fixed by each use."""
    return Derive(combine_prk(ctx, inputs), lbl("MC1 combine out"), 32)


def term_messages_before_0_7(ctx: bytes, inputs):
    """What Drafts 0.1 to 0.6 did (5.3): "They had no bindings: each term covered `T` alone."
    The term messages of that function. Nothing derives a key from them. The self-test uses
    them for one thing: to show that the test the text asks for fails on the earlier function."""
    T = combine_T(ctx, _combine_tags(inputs))
    return [lbl("MC1 combine") + bytes(t) + T for t, _ in inputs]


# --------------------------------------------------------------------------
# 12.1 and 12.2: reader, header, value tables
# --------------------------------------------------------------------------

MAGIC = b"MC"
VERSION = 8
SUITE_MC1 = 0x0001

TYPES = {
    0x01: "QrPayload", 0x02: "IssueRecord", 0x03: "ActivateRequest", 0x04: "ActivateResponse",
    0x05: "ComponentRecord", 0x06: "SiteActivateRequest", 0x07: "SiteActivateResponse",
    0x08: "SiteComponentRecord", 0x09: "SiteComponentRequest", 0x0A: "RevokeRequest",
    0x0B: "SiteComponentReply", 0x0C: "ComponentRequest", 0x0D: "ComponentReply", 0x0F: "Refused",
    0x10: "ExchangeRequest", 0x11: "ExchangeResponse", 0x20: "Ticket", 0x21: "FirstContact",
    0x22: "FirstContactResponse", 0x23: "AssuranceRecord", 0x30: "SessionOpen",
    0x31: "SessionAccept", 0x32: "Record", 0x33: "PskIdentity",
    # 12.2, "Layer 5 (12.10 and 12.11)". "0x4F is not assigned."
    0x40: "Manifest", 0x41: "PolicyTable", 0x42: "Snapshot", 0x43: "SiteRecord", 0x44: "OnlineKeyCert",
    0x45: "OperatorGrant", 0x46: "Withdrawal", 0x47: "WitnessSignature", 0x48: "WitnessSeal", 0x49: "Proof",
    0x4A: "SnapshotMessage", 0x4B: "WitnessRequest", 0x4C: "WitnessStart", 0x4D: "SignedRecord",
    0x4E: "SiteRegistration", 0x50: "ManifestMessage", 0x51: "PolicyMessage", 0x52: "SiteAnswer",
    0x53: "WitnessWithdrawal",
}
TYPE_OF = {name: t for t, name in TYPES.items()}

SIG_LEN = {1: 29792, 2: 7856, 3: 17088}      # 5.5
PK_LEN = {1: 64, 2: 32, 3: 32}               # 5.5
ONLINE_SIG_ALGS = (2, 3)                     # 12.1: "2 or 3 where an online key signs"
KEX_OPEN_MAX = 15                            # 12.1: "0 to 15, defined in section 5.9 or not"
KEX_NONE = 255                               # 12.1: "or 255 for none"
KEX_HYBRID = 1                               # 12.1: in an FcHead or an AssuranceRecord, "1 or 255"
DEVICE_SHARE_LEN = 32 + 1184                 # 5.6
SITE_SHARE_LEN = 32 + 1088                   # 5.6
TAG_LEN = 16                                 # 12.1: a sealed part is its plaintext, then a 16-byte tag
MAX_EXCHANGE_SEALED = MIB + 16               # 12.6: "at most 1 MiB + 16"
MIN_RECORD_SEALED = 17                       # 12.8: "17 to 16,401 sealed"
MAX_RECORD_SEALED = 16401                    # 12.8
MAX_DATA = 16384                             # 12.8: Data, "0 to 16,384 bytes"
# 5.4: "Application data in one session record: 16,384 bytes". The limit is on the payload of
# a Data record; the plaintext is one type byte longer, and the sealed part up to 16,401.
SEQ_LIMIT = 1 << 24                          # 12.8: "`seq` is below 2^24"
FETCH_KEY_LEN = {1: 16, 2: 16, 3: 16, 4: 0, 5: 0, 6: 4}   # 12.6: enrol_id, cert_id, site_id, Empty, Empty, version u32
SEALED_AR_LENS = frozenset(88 + 22 * c for c in (1, 2, 3, 4))   # 12.7: "110, 132, 154 or 176 bytes"


def header(type_: int) -> bytes:
    """header = "MC"(2) || version u8 (=8) || suite u16 (=0x0001) || type u8, 6 bytes (12.2)."""
    return MAGIC + bytes([VERSION]) + SUITE_MC1.to_bytes(2, "big") + bytes([type_])


def _ck(cond, msg):
    if not cond:
        raise Malformed(msg)


class _R:
    """A strict reader over exact bytes."""

    def __init__(self, data):
        if not isinstance(data, (bytes, bytearray)):
            raise Malformed("input is not bytes")
        self.d = bytes(data)
        self.p = 0

    def take(self, n):
        if self.p + n > len(self.d):
            raise Malformed("truncated")
        v = self.d[self.p:self.p + n]
        self.p += n
        return v

    def uint(self, nbytes):
        return int.from_bytes(self.take(nbytes), "big")

    def u8(self):
        return self.uint(1)

    def u16(self):
        return self.uint(2)

    def u32(self):
        return self.uint(4)

    def u64(self):
        return self.uint(8)

    def var(self, width, maximum=None, what="bytes"):
        """bytes<uN>: a length of type uN, then that many bytes."""
        n = self.uint(width)
        if maximum is not None and n > maximum:
            raise Malformed("%s length exceeds its maximum" % what)
        return self.take(n)

    def rest(self):
        v = self.d[self.p:]
        self.p = len(self.d)
        return v

    def end(self):
        if self.p != len(self.d):
            raise Malformed("trailing bytes")

    def header(self, type_):
        if self.take(2) != MAGIC:
            raise Malformed("bad magic")
        if self.u8() != VERSION:
            raise Malformed("bad version")
        if self.u16() != SUITE_MC1:
            raise Malformed("bad suite")
        t = self.u8()
        if t not in TYPES:
            raise Malformed("unknown type")
        if t != type_:
            raise Malformed("unexpected type")


def _keys(f, required, optional=()):
    if not isinstance(f, dict):
        raise Malformed("fields must be a dict")
    ks, req, opt = set(f), set(required), set(optional)
    if not req <= ks:
        raise Malformed("missing field(s): " + ", ".join(sorted(req - ks)))
    if not ks <= req | opt:
        raise Malformed("unexpected field(s): " + ", ".join(sorted(ks - req - opt)))


def _fx(f, name, n):
    v = f[name]
    if not isinstance(v, (bytes, bytearray)) or len(v) != n:
        raise Malformed("%s must be exactly %d bytes" % (name, n))
    return bytes(v)


def _vb(f, name, maximum, what=None):
    v = f[name]
    if not isinstance(v, (bytes, bytearray)):
        raise Malformed("%s must be bytes" % name)
    if len(v) > maximum:
        raise Malformed("%s length exceeds its maximum" % (what or name))
    return bytes(v)


def _lst(f, name):
    v = f[name]
    if not isinstance(v, list):
        raise Malformed("%s must be a list" % name)
    return v


# Value checks. Each is a row of the table "Values" or of the table "Fields that go together"
# of 12.1, cited beside it. The table between them lists fields that take any value, and it
# is cited where a reader might look for a check and find none.
#
# 12.1: "A field takes any value unless this section gives it one: in the tables below, beside
# the field in a layout, or in the text under a layout." So `flags`, `n` (1..50) and `seq`
# (below 2^24) are checked where their layouts give them, and a field with no rule is not.

def _ck_profile(v):                 # Values: 1 federated, 2 trusted intermediary
    _ck(v in (1, 2), "profile out of range")


def _ck_mode(v):                    # Values: 1 hybrid, 2 symmetric-only
    _ck(v in (1, 2), "mode out of range")


def _ck_flag(v, name):              # Values: `hybrid_flag`, `close_old`: 0 or 1
    _ck(v in (0, 1), "%s out of range" % name)


def _ck_channel(v):                 # Values: 1 direct, 2 optical, 3 network, 4 transfer
    _ck(v in (1, 2, 3, 4), "channel out of range")


def _ck_subtype(channel, v):        # Values: "1 to 4 when the channel beside it is optical. Zero otherwise."
    if channel == 2:
        _ck(v in (1, 2, 3, 4), "subtype out of range for an optical component")
    else:
        _ck(v == 0, "subtype must be zero unless the channel is optical")


def _ck_kex_open(v):
    """Values, "`kex_bit` in a `ComponentRecord` or a `SiteComponentRecord`, `observed_kex`":
    "0 to 15, defined in section 5.9 or not, or 255 for none". 5 to 14 are not defined in
    this draft (5.9) and are accepted all the same; 16 to 254 are refused.

    5.9, "On a TLS connection", says which identifier a party records for a handshake: 0, 1, 2
    or 15. That is a rule for whoever writes a record. Section 12 does not repeat it, and says
    the opposite of a decoder (12.1, Together, last row: "Which exchanges TLS or SSH can run is
    not a rule of this format"). So 3 to 14 still pass on a TLS path and on the network channel."""
    _ck(0 <= v <= KEX_OPEN_MAX or v == KEX_NONE, "kex_bit out of range")


def _ck_kex_closed(v):
    """Values, "`kex_bit` in an `FcHead` or an `AssuranceRecord`": "1 or 255" (5.9: "The
    exchange a pairing runs is closed")."""
    _ck(v in (KEX_HYBRID, KEX_NONE), "kex_bit out of range: 1 or 255 here")


# Values, `kex_alts`: "Any value". There is no check to write.


def _ck_path(v):                    # Values: 1 TLS, 2 operator relay
    _ck(v in (1, 2), "path out of range")


def _ck_hop(v):                     # Values: 1 console, 2 SSH, 3 other
    _ck(v in (1, 2, 3), "hop out of range")


# 12.1, Values: `level`, "in a claim and in an entry of a transfer payload, and `operator_level`", is 0 to 3.
def _ck_level(v, name="level"):
    _ck(0 <= v <= 3, "%s out of range" % name)


def _ck_sig_alg(v):                 # Values: 1, 2 or 3
    _ck(v in SIG_LEN, "sig_alg out of range")


def _ck_online_sig_alg(v):          # Values: "2 or 3 where an online key signs"
    _ck_sig_alg(v)
    _ck(v in ONLINE_SIG_ALGS, "sig_alg must be 2 or 3 where an online key signs")


# 12.1, Values: "`count` of centres or of tickets, in a structure of 12.3 to 12.7" is 1 to 4.
def _ck_count(v, name="count"):
    _ck(1 <= v <= 4, "%s out of range" % name)


def _ck_ascending(ids):             # Values: "Strictly ascending, so that none appears twice"
    _ck(all(a < b for a, b in zip(ids, ids[1:])), "centre_id values are not strictly ascending")


def _ck_mode_hybrid(mode, flag, kex_bit):
    """Together, `FcHead` and `AssuranceRecord`: "`hybrid_flag` 1 goes with `mode` 1 and
    `kex_bit` 1. `hybrid_flag` 0 goes with `kex_bit` 255. So `mode` 2 has `hybrid_flag` 0."
    Mode 1 with hybrid_flag 0 is the refresh of a pairing made in hybrid mode (7.5) and passes."""
    _ck_mode(mode)
    _ck_flag(flag, "hybrid_flag")
    _ck_kex_closed(kex_bit)
    if flag == 1:
        _ck(mode == 1, "hybrid_flag 1 goes with mode 1")
        _ck(kex_bit == 1, "hybrid_flag 1 goes with kex_bit 1")
    else:
        _ck(kex_bit == KEX_NONE, "hybrid_flag 0 goes with kex_bit 255")


def _ck_component_bytes(channel, subtype, kex_bit):
    """The three bytes of a `ComponentRecord`, and the three observed bytes of an
    `ActivateRequest` or an add request. Together: "`kex_bit` is 255 unless the channel
    is network. For network it is not 255.\""""
    _ck_channel(channel)
    _ck_subtype(channel, subtype)
    _ck_kex_open(kex_bit)
    if channel == 3:
        # Together, last row, "Wherever a row above asks for a `kex_bit` other than 255":
        # "Every identifier from 0 to 15 meets it, an SSH identifier on a TLS path included.
        # Which exchanges TLS or SSH can run is not a rule of this format." So the SSH
        # identifiers 3 and 4 pass here, and so do 5 to 15.
        _ck(kex_bit != KEX_NONE, "kex_bit must not be 255 for the network channel")
    else:
        # Together: "`kex_bit` is 255 unless the channel is network", and the last row of the
        # table leaves that standing: "This row removes no refusal: 255 is still required
        # where a row above requires it." So a direct, optical or transfer component with a
        # `kex_bit` from 0 to 15 is refused.
        _ck(kex_bit == KEX_NONE, "kex_bit must be 255 unless the channel is network")


def _ck_site_bytes(path, hop, kex_bit):
    """The three bytes of a `SiteComponentRecord`, and the three observed bytes of a
    `SiteActivateRequest`. Together: "On the TLS path `hop` is 3 and `kex_bit` is not 255.
    On the relay path both are the site's own statement, and any listed value is accepted.\""""
    _ck_path(path)
    _ck_hop(hop)
    _ck_kex_open(kex_bit)
    if path == 1:
        _ck(hop == 3, "hop must be 3 on the TLS path")
        # Together, last row: "Every identifier from 0 to 15 meets it, an SSH identifier on a
        # TLS path included."
        _ck(kex_bit != KEX_NONE, "kex_bit must not be 255 on the TLS path")


_W = {"u8": 1, "u16": 2, "u32": 4, "u64": 8}


class Struct:
    """A fixed layout: fields in order, no padding (12.1).

    A layout item is (name, kind). kind is an int for `name(n)`, one of
    "u8".."u64", another Struct for a nested structure, or "reserved" for a
    zero byte that is written and checked and is not a dict key.
    """

    def __init__(self, name, type_, layout, check=None):
        self.name, self.type_, self.layout, self.check = name, type_, layout, check
        self.names = [n for n, k in layout if k != "reserved"]

    @property
    def size(self):
        total = 6 if self.type_ is not None else 0
        for _, k in self.layout:
            total += k if isinstance(k, int) else 1 if k == "reserved" else _W[k] if isinstance(k, str) else k.size
        return total

    def write(self, f):
        _keys(f, self.names)
        out = [header(self.type_)] if self.type_ is not None else []
        for n, k in self.layout:
            if k == "reserved":
                out.append(b"\x00")
            elif isinstance(k, int):
                out.append(_fx(f, n, k))
            elif isinstance(k, str):
                out.append(_u(f[n], _W[k], n))
            else:
                out.append(k.write(f[n]))
        if self.check:
            self.check(f)
        return b"".join(out)

    def read(self, r):
        if self.type_ is not None:
            r.header(self.type_)
        f = {}
        for n, k in self.layout:
            if k == "reserved":
                _ck(r.u8() == 0, "reserved field is not zero")
            elif isinstance(k, int):
                f[n] = r.take(k)
            elif isinstance(k, str):
                f[n] = r.uint(_W[k])
            else:
                f[n] = k.read(r)
        if self.check:
            self.check(f)
        return f

    def encode(self, f):
        return self.write(f)

    def decode(self, data):
        r = _R(data)
        f = self.read(r)
        r.end()
        return f


# --------------------------------------------------------------------------
# 12.3 records and claims
# --------------------------------------------------------------------------

def _v_claim(f):
    _ck_level(f["level"])
    # 12.3: "`lineages` takes any value." 12.1, Values: `kex_alts`, "Any value" (5.9: "Records
    # are open"; 9.3: "`kex_alts` may have any bit set").


LegClaim = Struct("LegClaim", None, [
    ("level", "u8"), ("lineages", "u8"), ("kex_alts", "u16")], _v_claim)


def _v_component_record(f):
    _ck_component_bytes(f["channel"], f["subtype"], f["kex_bit"])
    if f["channel"] in (3, 4):
        # Together: "`introducer_id` and `root_id` are zero when the channel is network or transfer"
        _ck(not any(f["introducer_id"]), "introducer_id must be zero for network and transfer")
        _ck(not any(f["root_id"]), "root_id must be zero for network and transfer")
    # 12.1, fields that take any value: "`introducer_id`, `root_id` on an optical or direct
    # component. Zero is no introducer's identifier, and section 6.3 finds none." So a zero
    # value there is accepted.


ComponentRecord = Struct("ComponentRecord", 0x05, [
    ("enrol_id", 16), ("channel", "u8"), ("subtype", "u8"), ("kex_bit", "u8"), ("reserved", "reserved"),
    ("introducer_id", 16), ("root_id", 16), ("issued_at", "u64"), ("activated_on", "u32")],
    _v_component_record)


def _v_site_component_record(f):
    _ck_site_bytes(f["path"], f["hop"], f["kex_bit"])
    _ck_level(f["operator_level"], "operator_level")
    if f["path"] == 1:
        # Together: "`operator_level` is zero on the TLS path"
        _ck(f["operator_level"] == 0, "operator_level must be zero on the TLS path")
    # 12.1, fields that take any value: `g`, `E`, `E_eff`. A zero `g` is accepted.


SiteComponentRecord = Struct("SiteComponentRecord", 0x08, [
    ("component_id", 16), ("site_id", 16), ("path", "u8"), ("hop", "u8"), ("kex_bit", "u8"),
    ("operator_level", "u8"), ("issued_at", "u64"), ("g", "u32"), ("E_eff", "u32")],
    _v_site_component_record)


def encode_LegClaim(f): return LegClaim.encode(f)
def decode_LegClaim(data): return LegClaim.decode(data)
def encode_ComponentRecord(f): return ComponentRecord.encode(f)
def decode_ComponentRecord(data): return ComponentRecord.decode(data)
def encode_SiteComponentRecord(f): return SiteComponentRecord.encode(f)
def decode_SiteComponentRecord(data): return SiteComponentRecord.decode(data)


# --------------------------------------------------------------------------
# 12.4 issuing
# --------------------------------------------------------------------------

def qr_check(preceding: bytes) -> bytes:
    """check = H(all preceding bytes)[0..4] (6.2); "the first 4 bytes of `H` over every byte before it" (12.4)."""
    return H(preceding)[:4]


# 12.4: an entry is `centre_id u16 || s(32)`, and in a transfer payload
# `centre_id u16 || t(32) || level u8 || kex_alts u16`. Which one is said by bit 0 of `flags`.
_QR_ENTRY = {0: ["centre_id", "s"], 1: ["centre_id", "t", "level", "kex_alts"]}


def _ck_qr_flags(v):
    # 12.4: "flags: bit 0 = transfer payload. All other bits zero."
    _ck(v & 0xFE == 0, "flags: bits other than bit 0 must be zero")


def _v_qr(f):
    _ck_qr_flags(f["flags"])
    _ck_count(f["count"])
    _ck_ascending([c["centre_id"] for c in f["centres"]])
    if f["flags"] & 1:
        # Together: "A transfer payload has a zero `introducer_id`, and each of its entries ends
        # with the three bytes that say what the old device's records support. No other payload
        # has those bytes."
        _ck(not any(f["introducer_id"]), "a transfer payload has a zero introducer_id")
        for c in f["centres"]:
            # 12.1, Values: `level` "in an entry of a transfer payload" is 0 to 3, and `kex_alts` takes any value.
            # The three bytes are a level and its `kex_alts` (6.7), not a LegClaim: no `lineages`.
            _ck_level(c["level"])
    # 12.1, fields that take any value: "`pairing_id`, `account_id` and every other
    # identifier. Zero is an identifier like any other to a decoder." So a payload without
    # the transfer flag and with a zero `introducer_id` is accepted.


def qr_preceding(f) -> bytes:
    """Every byte of a QrPayload before `check`."""
    _keys(f, ["flags", "introducer_id", "enrol_id", "count", "centres"], ["check"])
    out = header(0x01) + u8(f["flags"], "flags")
    _ck_qr_flags(f["flags"])
    out += _fx(f, "introducer_id", 16) + _fx(f, "enrol_id", 16)
    cs = _lst(f, "centres")
    _ck(f["count"] == len(cs), "count does not match the list")
    out += u8(f["count"], "count")
    transfer = f["flags"] & 1
    for c in cs:
        _keys(c, _QR_ENTRY[transfer])
        out += u16(c["centre_id"], "centre_id")
        if transfer:
            out += _fx(c, "t", 32) + u8(c["level"], "level") + u16(c["kex_alts"], "kex_alts")
        else:
            out += _fx(c, "s", 32)
    _v_qr(f)
    return out


def encode_QrPayload(f):
    pre = qr_preceding(f)
    _ck("check" in f, "missing field(s): check")
    _ck(_fx(f, "check", 4) == qr_check(pre), "check mismatch")
    return pre + f["check"]


def decode_QrPayload(data):
    r = _R(data)
    r.header(0x01)
    f = {"flags": r.u8()}
    _ck_qr_flags(f["flags"])            # before the entries, whose length follows from bit 0
    f.update({"introducer_id": r.take(16), "enrol_id": r.take(16), "count": r.u8()})
    _ck_count(f["count"])
    if f["flags"] & 1:
        f["centres"] = [{"centre_id": r.u16(), "t": r.take(32), "level": r.u8(), "kex_alts": r.u16()}
                        for _ in range(f["count"])]
    else:
        f["centres"] = [{"centre_id": r.u16(), "s": r.take(32)} for _ in range(f["count"])]
    pre = r.d[:r.p]
    f["check"] = r.take(4)
    r.end()
    _v_qr(f)
    _ck(f["check"] == qr_check(pre), "check mismatch")      # 12.4: "A reader MUST verify it."
    return f


_B64URL = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


def encode_QrPayloadText(f) -> bytes:
    """12.4: "As text, a `QrPayload` is the base64url encoding of its bytes (RFC 4648, section 5)
    with no padding." The text, as ASCII bytes."""
    return base64.urlsafe_b64encode(encode_QrPayload(f)).rstrip(b"=")


def decode_QrPayloadText(text):
    """12.4: "A reader refuses any other character, and any text that does not decode to a whole
    payload." Any other character: the padding character `=`, the `+` and `/` of the other
    alphabet, white space and line ends are all refused."""
    if isinstance(text, str):
        text = text.encode("utf-8")
    if not isinstance(text, (bytes, bytearray)):
        raise Malformed("input is not text")
    text = bytes(text)
    _ck(all(c in _B64URL for c in text), "a character that is not of the base64url alphabet")
    # 4 characters carry 3 bytes, 3 carry 2 and 2 carry 1. One character over carries none.
    _ck(len(text) % 4 != 1, "text does not decode: no bytes have this many characters")
    raw = base64.urlsafe_b64decode(text + b"=" * (-len(text) % 4))
    # 12.4: "One payload has one text: a reader also refuses a last character whose unused bits
    # are not zero." Where the bytes are not a multiple of 3, the last character has 2 or 4 bits
    # that carry nothing, and the encoding sets them to zero.
    _ck(base64.urlsafe_b64encode(raw).rstrip(b"=") == text,
        "text is not the base64url encoding of its bytes: the unused bits of its last character are not zero")
    return decode_QrPayload(raw)


def _v_issue_head(f):
    _ck_sig_alg(f["sig_alg"])
    _ck(f["channel"] in (1, 2), "channel of an IssueRecord must be 1 or 2")    # 12.4: "channel u8 (1 or 2)"
    _ck_subtype(f["channel"], f["subtype"])
    _ck_count(f["m"], "m")


def _ck_issue_n(n):
    # 12.4: the layout gives "n u8 (1..50)", and the text under it says "`n` is 1 to 50
    # whatever the `subtype`: a code shown just in time is usually one entry, and nothing
    # requires it." So 0 and 51 are refused, and no rule ties `n` to `subtype`.
    _ck(1 <= n <= 50, "n out of range")


def encode_IssueRecord(f):
    _keys(f, ["sig_alg", "introducer_id", "channel", "subtype", "expires_at", "m", "centres", "n", "entries"])
    for k in ("sig_alg", "channel", "subtype", "m", "n"):
        u8(f[k], k)
    _v_issue_head(f)
    cs, es = _lst(f, "centres"), _lst(f, "entries")
    _ck(f["m"] == len(cs), "m does not match the list")
    _ck(f["n"] == len(es), "n does not match the list")
    _ck_issue_n(f["n"])
    out = (header(0x02) + u8(f["sig_alg"]) + _fx(f, "introducer_id", 16) + u8(f["channel"])
           + u8(f["subtype"]) + u64(f["expires_at"], "expires_at") + u8(f["m"]))
    for c in cs:
        _keys(c, ["centre_id"])
        out += u16(c["centre_id"], "centre_id")
    _ck_ascending([c["centre_id"] for c in cs])
    out += u8(f["n"])
    for e in es:
        _keys(e, ["enrol_id", "commitments"])
        out += _fx(e, "enrol_id", 16)
        # 12.4: "the `C` values of an entry are in the order of the centre list"
        _ck(len(_lst(e, "commitments")) == f["m"], "an entry needs one C per centre")
        for c in e["commitments"]:
            _keys(c, ["C"])
            out += _fx(c, "C", 32)
    return out


def _rd_IssueRecord(r):
    r.header(0x02)
    f = {"sig_alg": r.u8(), "introducer_id": r.take(16), "channel": r.u8(), "subtype": r.u8(),
         "expires_at": r.u64(), "m": r.u8()}
    _v_issue_head(f)
    f["centres"] = [{"centre_id": r.u16()} for _ in range(f["m"])]
    _ck_ascending([c["centre_id"] for c in f["centres"]])
    f["n"] = r.u8()
    _ck_issue_n(f["n"])
    # 12.4: "A decoder does not compare the `enrol_id` values of the entries." A centre refuses
    # a record that repeats one, in processing (12.1, 6.2).
    f["entries"] = [{"enrol_id": r.take(16),
                     "commitments": [{"C": r.take(32)} for _ in range(f["m"])]}
                    for _ in range(f["n"])]
    return f


def decode_IssueRecord(data):
    r = _R(data)
    f = _rd_IssueRecord(r)
    r.end()
    return f


ComponentRequest = Struct("ComponentRequest", 0x0C, [("centre_id", "u16")])
ComponentReply = Struct("ComponentReply", 0x0D, [("enrol_id", 16), ("s", 32)])


def encode_ComponentRequest(f): return ComponentRequest.encode(f)
def decode_ComponentRequest(data): return ComponentRequest.decode(data)
def encode_ComponentReply(f): return ComponentReply.encode(f)
def decode_ComponentReply(data): return ComponentReply.decode(data)


# --------------------------------------------------------------------------
# 12.2 the refusal
# --------------------------------------------------------------------------

# 12.2: a party "replies with `Refused`, or with nothing", to the messages it lists, among them
# "a `Record` it cannot use" (8.2), and in layer 5 a `WitnessRequest`, a `WitnessStart`, a
# `SiteRegistration`, a `Withdrawal` sent to a centre and a `WitnessWithdrawal`. A
# `RevokeRequest` is not among them: "A centre answers a `RevokeRequest` with nothing".
# Which message a `Refused` answers is not in its six bytes, and no rule of a decoder depends
# on it.
Refused = Struct("Refused", 0x0F, [])       # "Refused = header(6)": no fields


def encode_Refused(f): return Refused.encode(f)
def decode_Refused(data): return Refused.decode(data)


# --------------------------------------------------------------------------
# 12.5 activation and revocation
# --------------------------------------------------------------------------

def _v_observed(f):
    _ck_component_bytes(f["observed_channel"], f["observed_subtype"], f["observed_kex"])


def _v_site_observed(f):
    _ck_site_bytes(f["observed_path"], f["observed_hop"], f["observed_kex"])


ActivateRequest = Struct("ActivateRequest", 0x03, [
    ("centre_id", "u16"), ("enrol_id", 16), ("device_nonce", 32),
    ("observed_channel", "u8"), ("observed_subtype", "u8"), ("observed_kex", "u8"),
    ("revoke_commit", 32), ("tag1", 32)], _v_observed)

ActivateResponse = Struct("ActivateResponse", 0x04, [
    ("account_id", 16), ("centre_nonce", 32), ("R", ComponentRecord), ("claim", LegClaim), ("tag2", 32)])

RevokeRequest = Struct("RevokeRequest", 0x0A, [
    ("centre_id", "u16"), ("account_id", 16), ("r", 32)])

# 12.5: "`site_auth` is zero for a site's first component. For every later one it is the MAC
# of section 6.10 over the 79 bytes before it. A decoder accepts any 32 bytes." 12.1 gives the
# reason: whether it is zero "depends on whether the component is the site's first, which only
# the centre knows".
SiteActivateRequest = Struct("SiteActivateRequest", 0x06, [
    ("centre_id", "u16"), ("site_id", 16), ("component_id", 16), ("site_nonce", 32),
    ("observed_path", "u8"), ("observed_hop", "u8"), ("observed_kex", "u8"),
    ("E", "u32"), ("site_auth", 32), ("tag1", 32)], _v_site_observed)

SiteActivateResponse = Struct("SiteActivateResponse", 0x07, [
    ("centre_nonce", 32), ("SiteComponentRecord", SiteComponentRecord), ("claim", LegClaim), ("tag2", 32)])

SiteComponentReply = Struct("SiteComponentReply", 0x0B, [
    ("component_id", 16), ("sk", 32)])


def encode_ActivateRequest(f): return ActivateRequest.encode(f)
def decode_ActivateRequest(data): return ActivateRequest.decode(data)
def encode_ActivateResponse(f): return ActivateResponse.encode(f)
def decode_ActivateResponse(data): return ActivateResponse.decode(data)
def encode_RevokeRequest(f): return RevokeRequest.encode(f)
def decode_RevokeRequest(data): return RevokeRequest.decode(data)
def encode_SiteActivateRequest(f): return SiteActivateRequest.encode(f)
def decode_SiteActivateRequest(data): return SiteActivateRequest.decode(data)
def encode_SiteActivateResponse(f): return SiteActivateResponse.encode(f)
def decode_SiteActivateResponse(data): return SiteActivateResponse.decode(data)
def encode_SiteComponentReply(f): return SiteComponentReply.encode(f)
def decode_SiteComponentReply(data): return SiteComponentReply.decode(data)


def site_component_request_preceding(f) -> bytes:
    """Every byte of a SiteComponentRequest before the signature (81 bytes)."""
    _keys(f, ["centre_id", "site_id", "cert_id", "nonce", "sent_at", "sig_alg"], ["signature"])
    u8(f["sig_alg"], "sig_alg")
    _ck_online_sig_alg(f["sig_alg"])
    return (header(0x09) + u16(f["centre_id"], "centre_id") + _fx(f, "site_id", 16) + _fx(f, "cert_id", 16)
            + _fx(f, "nonce", 32) + u64(f["sent_at"], "sent_at") + u8(f["sig_alg"]))


def encode_SiteComponentRequest(f):
    pre = site_component_request_preceding(f)
    _ck("signature" in f, "missing field(s): signature")
    return pre + _fx(f, "signature", SIG_LEN[f["sig_alg"]])


def decode_SiteComponentRequest(data):
    r = _R(data)
    r.header(0x09)
    f = {"centre_id": r.u16(), "site_id": r.take(16), "cert_id": r.take(16), "nonce": r.take(32),
         "sent_at": r.u64(), "sig_alg": r.u8()}
    _ck_online_sig_alg(f["sig_alg"])
    # 12.5: "A signature has no length prefix. Its length is the one section 5.5 gives for
    # the `sig_alg` before it, and any other length is malformed."
    f["signature"] = r.take(SIG_LEN[f["sig_alg"]])
    r.end()
    return f


# --------------------------------------------------------------------------
# 12.6 centre channel
# --------------------------------------------------------------------------

def exchange_head(type_, centre_id, account_id, n) -> bytes:
    """head = header || centre_id || account_id || n (6.8). "The head, and the associated
    data, is the first 32 bytes" (12.6)."""
    if len(account_id) != 16:
        raise Malformed("account_id must be exactly 16 bytes")
    return header(type_) + u16(centre_id, "centre_id") + bytes(account_id) + u64(n, "n")


def _ck_exchange_sealed(n):
    _ck(n >= TAG_LEN, "sealed part is shorter than a tag")             # 12.1, "A sealed part"
    _ck(n <= MAX_EXCHANGE_SEALED, "sealed length exceeds its maximum")  # 12.6: "at most 1 MiB + 16"
    # 12.6: the multiple of 256 and the padding "are rules of the body. The envelope around it is
    # refused only for a sealed part shorter than 16 bytes or longer than 1 MiB + 16." So a
    # sealed part of 16 bytes (an empty body) or of 17 passes here, and its body is refused
    # once it is opened (12.1: "A rule about its content applies once it is opened").


def _enc_exchange(type_, f):
    _keys(f, ["centre_id", "account_id", "n", "sealed"])
    s = _vb(f, "sealed", 0xFFFFFFFF, "sealed")
    _ck_exchange_sealed(len(s))
    return exchange_head(type_, f["centre_id"], _fx(f, "account_id", 16), f["n"]) + u32(len(s)) + s


def _dec_exchange(type_, data):
    r = _R(data)
    r.header(type_)
    f = {"centre_id": r.u16(), "account_id": r.take(16), "n": r.u64()}
    n = r.u32()
    _ck_exchange_sealed(n)
    f["sealed"] = r.take(n)
    r.end()
    return f


def encode_ExchangeRequest(f): return _enc_exchange(0x10, f)
def decode_ExchangeRequest(data): return _dec_exchange(0x10, data)
def encode_ExchangeResponse(f): return _enc_exchange(0x11, f)
def decode_ExchangeResponse(data): return _dec_exchange(0x11, data)


def _pad(b: bytes) -> bytes:
    """12.6: "Each body is followed by zero bytes up to the next multiple of 256, and by none
    if it already ends on one.\""""
    return b + bytes(-len(b) % 256)


def _rd_padding(r):
    """12.6: "A receiver MUST check that the padding is all zero and shorter than 256 bytes.\""""
    pad = r.rest()
    _ck(len(pad) < 256, "padding is not shorter than 256 bytes")
    _ck(not any(pad), "padding is not all zero")
    _ck(len(r.d) % 256 == 0, "padded length is not a multiple of 256")


def _v_transfer(f):
    _ck_flag(f["close_old"], "close_old")


AddRequest = Struct("AddRequest", None, [
    ("enrol_id", 16), ("device_nonce", 32),
    ("observed_channel", "u8"), ("observed_subtype", "u8"), ("observed_kex", "u8"), ("tag1", 32)], _v_observed)
# 12.6, Add component: "The `claim` of the payload equals the `claim` of the body around it.
# The device compares them (section 6.6). A decoder does not."
AddResponse = Struct("AddResponse", None, [
    ("centre_nonce", 32), ("R", ComponentRecord), ("claim", LegClaim), ("tag2", 32)])
_TicketRequest = Struct("TicketRequest", None, [("site_id", 16), ("bind", 32)])
_RelayRequest = Struct("RelayRequest", None, [("site_id", 16)])
_RelayResponse = Struct("RelayResponse", None, [("component_id", 16), ("sk", 32)])   # no header, unlike 0x0B
_TransferRequest = Struct("TransferRequest", None, [("enrol_id", 16), ("t", 32), ("close_old", "u8")], _v_transfer)
_RotateRequest = Struct("RotateRequest", None, [("revoke_commit", 32)])
_Empty = Struct("Empty", None, [])
# 12.6, Issue: "`accepted` equals `n`. A decoder accepts any value, and the introducer that
# sent the request compares it."
_IssueResponse = Struct("IssueResponse", None, [("accepted", "u8")])

REQ_TYPES = (0, 1, 2, 3, 4, 5, 6, 7, 8, 9)
# 9, Present grant: the payload is `OperatorGrant(29848)`. Its layout is in 12.10, and the entry
# for it is added to _REQ_FIXED below, where OperatorGrant is defined.
_REQ_FIXED = {0: _Empty, 1: AddRequest, 3: _TicketRequest, 4: _RelayRequest,
              5: _TransferRequest, 6: _RotateRequest, 7: _Empty}
_RESP_FIXED = {0: _Empty, 1: AddResponse, 2: _IssueResponse, 4: _RelayResponse,
               5: _Empty, 6: _Empty, 7: _Empty, 9: _Empty}
MAX_STATUS = 6                               # 12.6: the table of `status`, 0 to 6


def _ck_req_type(t):
    _ck(isinstance(t, int) and not isinstance(t, bool) and t in REQ_TYPES, "unknown req_type")


def _ck_fetch(kind, key):
    _ck(kind in FETCH_KEY_LEN, "unknown Fetch kind")
    # 12.6: "A key of any other length is malformed."
    _ck(len(key) == FETCH_KEY_LEN[kind], "Fetch key has the wrong length for its kind")


def _ck_issue_sig(rec, sig):
    # 12.6, Issue: "Wherever an `issue_sig` follows its record, here and in a fetch, it has the
    # length section 5.5 gives for that record's `sig_alg`."
    _ck(len(sig) == SIG_LEN[rec["sig_alg"]], "issue_sig has the wrong length for sig_alg")


def encode_request_payload(req_type, f):
    """The payload of a request_body, by req_type (12.6)."""
    _ck_req_type(req_type)
    if req_type in _REQ_FIXED:
        return _REQ_FIXED[req_type].encode(f)
    if req_type == 2:
        _keys(f, ["IssueRecord", "issue_sig", "seeds"])
        rec = encode_IssueRecord(f["IssueRecord"])
        sig = _vb(f, "issue_sig", 0xFFFF)
        _ck_issue_sig(f["IssueRecord"], sig)
        seeds = _lst(f, "seeds")
        _ck(len(seeds) == f["IssueRecord"]["n"], "`n` seeds of 32 bytes, n being the record's own count")
        out = u32(len(rec)) + rec + u16(len(sig)) + sig
        for s in seeds:
            _keys(s, ["s"])
            out += _fx(s, "s", 32)
        return out
    # req_type 8, Fetch
    _keys(f, ["kind", "key"])
    key = _vb(f, "key", 0xFFFF, "key")
    u8(f["kind"], "kind")
    _ck_fetch(f["kind"], key)
    return u8(f["kind"]) + u16(len(key)) + key


def decode_request_payload(req_type, data):
    """12.6: "A payload that is not exactly what its row lists is malformed, in a request and
    in a response whose `status` is zero." This reads the request column of the row for `req_type`: every byte of
    the payload belongs to a field of the row, and none is left over."""
    _ck_req_type(req_type)
    if req_type in _REQ_FIXED:
        return _REQ_FIXED[req_type].decode(data)
    r = _R(data)
    if req_type == 2:
        rec = decode_IssueRecord(r.var(4, None, "IssueRecord"))
        sig = r.var(2, None, "issue_sig")
        _ck_issue_sig(rec, sig)
        seeds = [{"s": r.take(32)} for _ in range(rec["n"])]
        r.end()
        return {"IssueRecord": rec, "issue_sig": sig, "seeds": seeds}
    kind = r.u8()
    _ck(kind in FETCH_KEY_LEN, "unknown Fetch kind")
    key = r.var(2, None, "key")
    r.end()
    _ck_fetch(kind, key)
    return {"kind": kind, "key": key}


def encode_request_body(f):
    """request_body = req_type u8 || payload bytes<u32> || padding."""
    _keys(f, ["req_type", "payload"])
    p = encode_request_payload(f["req_type"], f["payload"])
    out = _pad(u8(f["req_type"]) + u32(len(p)) + p)
    _ck(len(out) <= MIB, "body exceeds 1 MiB")
    return out


def decode_request_body(data):
    r = _R(data)
    _ck(len(r.d) <= MIB, "body exceeds 1 MiB")              # 12.6: "it is at most 1 MiB"
    t = r.u8()
    _ck_req_type(t)
    p = r.var(4, None, "payload")
    _rd_padding(r)
    return {"req_type": t, "payload": decode_request_payload(t, p)}


def encode_response_payload(req_type, f):
    """The payload of a response_body whose status is zero, by the req_type it answers (12.1:
    "The payload of an `ExchangeResponse` is read with the `req_type` of its request"). When
    the status is not zero the payload is empty "whichever request of the table was asked" (12.6), the body codec
    checks that, and this function is not called."""
    _ck_req_type(req_type)
    if req_type in _RESP_FIXED:
        return _RESP_FIXED[req_type].encode(f)
    if req_type == 3:
        _keys(f, ["k_c", "Ticket", "device_claim", "site_claim", "policy_version",
                  "issued_at", "expires_at", "record_version", "E_eff"])
        return (_fx(f, "k_c", 32) + Ticket.write(f["Ticket"]) + LegClaim.write(f["device_claim"])
                + LegClaim.write(f["site_claim"]) + u32(f["policy_version"], "policy_version")
                + u64(f["issued_at"], "issued_at") + u64(f["expires_at"], "expires_at")
                + u32(f["record_version"], "record_version") + u32(f["E_eff"], "E_eff"))
    _keys(f, ["data"])
    d = _vb(f, "data", 0xFFFFFFFF)
    return u32(len(d)) + d


def decode_response_payload(req_type, data):
    """12.6: "A payload that is not exactly what its row lists is malformed, in a request and
    in a response whose `status` is zero." This reads the response column of the row for `req_type`."""
    _ck_req_type(req_type)
    if req_type in _RESP_FIXED:
        return _RESP_FIXED[req_type].decode(data)
    r = _R(data)
    if req_type == 3:
        f = {"k_c": r.take(32), "Ticket": Ticket.read(r), "device_claim": LegClaim.read(r),
             "site_claim": LegClaim.read(r), "policy_version": r.u32(), "issued_at": r.u64(),
             "expires_at": r.u64()}
        # 12.7: "A decoder does not compare a ticket's two times with each other, in a ticket
        # body or in a ticket response. That they are 600 seconds apart is checked in
        # processing: by the device on the ticket response (section 7.3), and by the site on
        # the ticket it opens (step 4 of section 7.5)." So `expires_at` is not compared with
        # `issued_at`, here or in a TicketBody.
        # 12.6, Ticket: "`record_version` and `E_eff` are the `site_state` of section 7.3: the
        # version of the site's record that the centre holds, and the epoch in which the site's
        # key took the generation the ticket names. A ticket response is 224 bytes." Both take
        # any value (12.1): each "is compared with something the decoder does not hold".
        f["record_version"], f["E_eff"] = r.u32(), r.u32()
    else:
        # 12.6, Fetch: "The payload is `data`, which the decoder of the response does not look
        # inside." 12.1: "The decoder of a fetch response accepts any `data`, whatever kind
        # was asked." It could not do otherwise: of the request it has the `req_type` and
        # "nothing else" (12.1), so it does not know the kind. Whoever asked reads `data`
        # afterwards, with decode_fetch_data: for kind 1 as FetchKind1Data, and for kinds 2 to 6
        # as the structure of layer 5 that the table of fetch kinds names.
        f = {"data": r.var(4, None, "data")}
    r.end()
    return f


def encode_response_body(f, req_type):
    """response_body = status u8 || claim(4) || count u8 || count * { notice u8 || data bytes<u16> }
    || payload bytes<u32> || padding.

    12.1: "The payload of an `ExchangeResponse` is read with the `req_type` of its request",
    and "For the two structures read in context it also has the one fact named above: whether
    a share was asked for, or the `req_type`. It has nothing else of the request". The body is
    the whole plaintext of a sealed part, so this codec applies the rules of the payload too. `payload` stays bytes in the fields: encode_response_payload and
    decode_response_payload give its layout by `req_type`."""
    _ck_req_type(req_type)
    _keys(f, ["status", "claim", "count", "notices", "payload"])
    u8(f["status"], "status")
    _ck(f["status"] <= MAX_STATUS, "status out of range")
    ns = _lst(f, "notices")
    _ck(f["count"] == len(ns), "count does not match the list")
    out = u8(f["status"]) + LegClaim.write(f["claim"]) + u8(f["count"], "count")
    for x in ns:
        _keys(x, ["notice", "data"])
        d = _vb(x, "data", 0xFFFF)
        out += u8(x["notice"], "notice") + u16(len(d)) + d
    p = _vb(f, "payload", 0xFFFFFFFF)
    _ck_response_payload(f["status"], req_type, p)
    out = _pad(out + u32(len(p)) + p)
    _ck(len(out) <= MIB, "body exceeds 1 MiB")
    return out


def _ck_response_payload(status, req_type, p):
    # 12.6: "A malformed response that opens completes the exchange and has no other effect
    # (section 6.8)." What the device then does with its chain is processing. To a decoder the
    # response is malformed, and that is all this codec says of it.
    if status != 0:
        # 12.6: "A response whose `status` is not zero has an empty payload, whichever request of
        # the table was asked, and one with anything in it is malformed." That sets the row of the
        # `req_type` aside: the row is what a payload holds when the status is zero.
        _ck(len(p) == 0, "a response whose status is not zero has an empty payload")
    else:
        # 12.6: "A payload that is not exactly what its row lists is malformed".
        # 12.1: "A structure inside another is decoded by all of its own rules, its header
        # included": the record of an add response, the `Ticket` of a ticket response, every
        # claim. The two claims of an add response are not compared (12.6).
        decode_response_payload(req_type, p)


def decode_response_body(data, req_type):
    """12.1: read with the `req_type` of its request, which the caller supplies."""
    # 12.6: "Its reader is given a `req_type` of the table above, and refuses when given any
    # other, whatever the `status`."
    _ck_req_type(req_type)
    r = _R(data)
    _ck(len(r.d) <= MIB, "body exceeds 1 MiB")              # 12.6: "it is at most 1 MiB"
    f = {"status": r.u8()}
    _ck(f["status"] <= MAX_STATUS, "status out of range")   # 12.1: `status` takes the values of its table, 0 to 6
    f["claim"] = LegClaim.read(r)
    f["count"] = r.u8()
    # 12.6, Notices: "a sender sets `count` to zero. A decoder accepts any number of notices,
    # with any `notice` values and any data." 12.1: the `data` of a notice is opaque. They are
    # kept in the decoded fields so the bytes can be written back, and for that reason alone
    # the encoder writes any it is given.
    f["notices"] = [{"notice": r.u8(), "data": r.var(2, None, "data")} for _ in range(f["count"])]
    f["payload"] = r.var(4, None, "payload")
    _rd_padding(r)
    _ck_response_payload(f["status"], req_type, f["payload"])
    return f


def encode_FetchKind1Data(f):
    """Fetch kind 1 returns `IssueRecord bytes<u32>`, then `issue_sig bytes<u16>`. This is the
    `data` of the response payload: "the lengths nest three deep" (12.6)."""
    _keys(f, ["IssueRecord", "issue_sig"])
    rec = encode_IssueRecord(f["IssueRecord"])
    sig = _vb(f, "issue_sig", 0xFFFF)
    _ck_issue_sig(f["IssueRecord"], sig)
    return u32(len(rec)) + rec + u16(len(sig)) + sig


def decode_FetchKind1Data(data):
    """What whoever asked does with the `data` of a fetch of kind 1. It is neither a whole
    message nor the whole plaintext of a sealed part: the decoder of the response accepts any
    `data` (12.1), and this is the step after it.

    12.1: "What a fetch returns is decoded the same way by whoever asked for it, once it has
    been taken out of `data`", the same way being "by all of its own rules, its header
    included". 12.6, Fetch: whoever asked "applies every rule of the structure it finds: for
    kind 1, those of the `IssueRecord` and the length of `issue_sig`"."""
    r = _R(data)
    rec = decode_IssueRecord(r.var(4, None, "IssueRecord"))
    sig = r.var(2, None, "issue_sig")
    r.end()
    # 12.6, Issue: "Wherever an `issue_sig` follows its record, here and in a fetch, it has the
    # length section 5.5 gives for that record's `sig_alg`."
    _ck_issue_sig(rec, sig)
    return {"IssueRecord": rec, "issue_sig": sig}


# --------------------------------------------------------------------------
# 12.7 tickets and first contact
# --------------------------------------------------------------------------

_TICKET_HEAD = [("centre_id", "u16"), ("site_id", 16), ("g", "u32"), ("E", "u32"), ("ticket_id", 16)]
TicketHead = Struct("TicketHead", 0x20, _TICKET_HEAD)
# 12.1: the sealed part of a Ticket has a plaintext of fixed length, 92, so it is 108 bytes.
Ticket = Struct("Ticket", 0x20, _TICKET_HEAD + [("sealed", 92 + TAG_LEN)])
TicketBody = Struct("TicketBody", None, [
    ("k_c", 32), ("bind", 32), ("device_claim", LegClaim), ("site_claim", LegClaim),
    ("policy_version", "u32"), ("issued_at", "u64"), ("expires_at", "u64")])


def _v_fc_plaintext(f):
    _ck_profile(f["profile"])
    # Together: "If `refresh_of` is zero, `base` and `ar_hash` are zero"
    if not any(f["refresh_of"]):
        _ck(f["base"] == 0, "base must be zero when refresh_of is zero")
        _ck(not any(f["ar_hash"]), "ar_hash must be zero when refresh_of is zero")
    # 12.1, fields that take any value: "`min_centres`, `tolerance`, `min_assurance`,
    # `max_age_days`. They are policy. A request that asks for what cannot be met is refused at
    # step 7 of section 7.5." That holds here and in an AssuranceRecord.


FcPlaintext = Struct("FcPlaintext", None, [
    ("profile", "u8"), ("min_centres", "u8"), ("tolerance", "u8"), ("min_assurance", "u8"),
    ("max_age_days", "u16"), ("refresh_of", 16), ("base", "u64"), ("ar_hash", 32)], _v_fc_plaintext)


def encode_Ticket(f): return Ticket.encode(f)
def decode_Ticket(data): return Ticket.decode(data)
def encode_TicketHead(f): return TicketHead.encode(f)
def decode_TicketHead(data): return TicketHead.decode(data)
def encode_TicketBody(f): return TicketBody.encode(f)
def decode_TicketBody(data): return TicketBody.decode(data)
def encode_FcPlaintext(f): return FcPlaintext.encode(f)
def decode_FcPlaintext(data): return FcPlaintext.decode(data)


_FCHEAD = ["site_id", "bind", "profile", "mode", "hybrid_flag", "kex_bit", "count", "tickets", "device_nonce"]


def _v_fc_head(f):
    _ck_profile(f["profile"])
    _ck_mode_hybrid(f["mode"], f["hybrid_flag"], f["kex_bit"])
    _ck_count(f["count"])
    # 12.7: "A decoder decodes each ticket of a `FirstContact` by the ticket's own rules. It
    # does not check that they are in order, are distinct, or name the request's site. Step 3
    # of section 7.5 does." 12.1 gives "tickets ascend by centre" and one ticket under profile
    # T as rules for processing. Each ticket's own header is checked as it is read (12.1: "A
    # structure inside another is decoded by all of its own rules, its header included").


def encode_FcHead(f):
    _keys(f, _FCHEAD, ["device_share"])
    for k in ("profile", "mode", "hybrid_flag", "kex_bit", "count"):
        u8(f[k], k)
    _v_fc_head(f)
    ts = _lst(f, "tickets")
    _ck(f["count"] == len(ts), "count does not match the list")
    out = (header(0x21) + _fx(f, "site_id", 16) + _fx(f, "bind", 32) + u8(f["profile"]) + u8(f["mode"])
           + u8(f["hybrid_flag"]) + u8(f["kex_bit"]) + u8(f["count"]))
    out += b"".join(Ticket.write(t) for t in ts) + _fx(f, "device_nonce", 32)
    if f["hybrid_flag"] == 1:
        _ck("device_share" in f, "device_share is present when hybrid_flag is 1")
        out += _fx(f, "device_share", DEVICE_SHARE_LEN)
    else:
        _ck("device_share" not in f, "device_share is absent when hybrid_flag is 0")
    return out


def _rd_FcHead(r):
    r.header(0x21)
    f = {"site_id": r.take(16), "bind": r.take(32), "profile": r.u8(), "mode": r.u8(),
         "hybrid_flag": r.u8(), "kex_bit": r.u8(), "count": r.u8()}
    _v_fc_head(f)
    f["tickets"] = [Ticket.read(r) for _ in range(f["count"])]
    f["device_nonce"] = r.take(32)
    if f["hybrid_flag"] == 1:
        f["device_share"] = r.take(DEVICE_SHARE_LEN)
    return f


def decode_FcHead(data):
    r = _R(data)
    f = _rd_FcHead(r)
    r.end()
    return f


def encode_FirstContact(f):
    """FirstContact = FcHead || sealed (78 bytes, no length prefix)."""
    _ck(isinstance(f, dict) and "sealed" in f, "missing field(s): sealed")
    return encode_FcHead({k: v for k, v in f.items() if k != "sealed"}) + _fx(f, "sealed", 62 + TAG_LEN)


def decode_FirstContact(data):
    r = _R(data)
    f = _rd_FcHead(r)
    f["sealed"] = r.take(62 + TAG_LEN)
    r.end()
    return f


def encode_FcRespHead(f):
    """FcRespHead. `site_share` is written if and only if the key is present."""
    _keys(f, ["pairing_id", "site_nonce", "fc_hash", "cert_id"], ["site_share"])
    out = header(0x22) + _fx(f, "pairing_id", 16) + _fx(f, "site_nonce", 32) + _fx(f, "fc_hash", 64) + _fx(f, "cert_id", 16)
    if "site_share" in f:
        out += _fx(f, "site_share", SITE_SHARE_LEN)
    return out


def _ck_sealed_ar(n):
    # 12.7: "`sealed_AR` is 88 + 22 x `count` bytes, for the `count` inside it. A decoder, which
    # cannot see inside, accepts 110, 132, 154 or 176 bytes and no other length."
    _ck(n in SEALED_AR_LENS, "sealed_AR is not 88 + 22 * count bytes for a count of 1 to 4")


def encode_FirstContactResponse(f):
    """FirstContactResponse = FcRespHead || sealed_AR bytes<u16> || sig_alg u8 (2 or 3) || signature."""
    _keys(f, ["pairing_id", "site_nonce", "fc_hash", "cert_id", "sealed_AR", "sig_alg", "signature"], ["site_share"])
    head = encode_FcRespHead({k: v for k, v in f.items() if k not in ("sealed_AR", "sig_alg", "signature")})
    sealed = _vb(f, "sealed_AR", 0xFFFF)
    _ck_sealed_ar(len(sealed))
    u8(f["sig_alg"], "sig_alg")
    _ck_online_sig_alg(f["sig_alg"])
    return head + u16(len(sealed)) + sealed + u8(f["sig_alg"]) + _fx(f, "signature", SIG_LEN[f["sig_alg"]])


def decode_FirstContactResponse(data, hybrid_flag):
    """12.1: "A `FirstContactResponse` is read by the device that sent the request, which
    knows whether it asked for a share." The caller supplies the `hybrid_flag` of its request."""
    if hybrid_flag not in (0, 1):
        raise ValueError("hybrid_flag is 0 or 1")
    r = _R(data)
    r.header(0x22)
    f = {"pairing_id": r.take(16), "site_nonce": r.take(32), "fc_hash": r.take(64), "cert_id": r.take(16)}
    # 12.1: of the request a decoder has whether a share was asked for and "nothing else". "So
    # it does not compare the `fc_hash` of a response with a request, which the device does
    # (section 7.5)." Any 64 bytes pass.
    if hybrid_flag == 1:
        f["site_share"] = r.take(SITE_SHARE_LEN)
    n = r.u16()
    _ck_sealed_ar(n)
    f["sealed_AR"] = r.take(n)
    f["sig_alg"] = r.u8()
    _ck_online_sig_alg(f["sig_alg"])
    f["signature"] = r.take(SIG_LEN[f["sig_alg"]])     # 12.7: "the length section 5.5 gives for `sig_alg`"
    r.end()
    return f


_AR = ["pairing_id", "profile", "mode", "tolerance", "min_centres", "min_assurance", "max_age_days",
       "identity_hash", "established_at", "hybrid_flag", "kex_bit", "count", "centres"]
# 12.7: a row is `centre_id u16 || g u32 || E u32 || E_eff u32 || device_claim(4) || site_claim(4)`,
# 22 bytes. "`E_eff` in a row of an `AssuranceRecord` is the epoch in which the site's key took the
# generation `g` (section 9.4)." It takes any value (12.1), zero included: "Zero means not known".
_AR_ENTRY = Struct("AssuranceRecord entry", None, [
    ("centre_id", "u16"), ("g", "u32"), ("E", "u32"), ("E_eff", "u32"),
    ("device_claim", LegClaim), ("site_claim", LegClaim)])


def _v_ar(f):
    _ck_profile(f["profile"])
    _ck_mode_hybrid(f["mode"], f["hybrid_flag"], f["kex_bit"])
    _ck_count(f["count"])
    # 12.1: the list of rules is closed, and no rule compares `count` with `min_centres`.
    # `min_centres`, `tolerance`, `min_assurance` and `max_age_days` take any value, and so do
    # the `g`, `E` and `E_eff` of each entry and the `pairing_id`.


def encode_AssuranceRecord(f):
    _keys(f, _AR)
    for k in ("profile", "mode", "tolerance", "min_centres", "min_assurance", "hybrid_flag", "kex_bit", "count"):
        u8(f[k], k)
    _v_ar(f)
    cs = _lst(f, "centres")
    _ck(f["count"] == len(cs), "count does not match the list")
    out = (header(0x23) + _fx(f, "pairing_id", 16) + u8(f["profile"]) + u8(f["mode"]) + u8(f["tolerance"])
           + u8(f["min_centres"]) + u8(f["min_assurance"]) + u16(f["max_age_days"], "max_age_days")
           + _fx(f, "identity_hash", 32) + u64(f["established_at"], "established_at")
           + u8(f["hybrid_flag"]) + u8(f["kex_bit"]) + u8(f["count"])
           + b"".join(_AR_ENTRY.write(c) for c in cs))
    _ck_ascending([c["centre_id"] for c in cs])     # 12.7: "in ascending order of `centre_id`"
    return out


def decode_AssuranceRecord(data):
    r = _R(data)
    r.header(0x23)
    f = {"pairing_id": r.take(16), "profile": r.u8(), "mode": r.u8(), "tolerance": r.u8(),
         "min_centres": r.u8(), "min_assurance": r.u8(), "max_age_days": r.u16(),
         "identity_hash": r.take(32), "established_at": r.u64(), "hybrid_flag": r.u8(),
         "kex_bit": r.u8(), "count": r.u8()}
    _v_ar(f)
    f["centres"] = [_AR_ENTRY.read(r) for _ in range(f["count"])]
    r.end()
    _ck_ascending([c["centre_id"] for c in f["centres"]])
    return f


# --------------------------------------------------------------------------
# 12.8 sessions and records
# --------------------------------------------------------------------------

SessionOpen = Struct("SessionOpen", 0x30, [("sid", 16), ("device_nonce", 32)])
SessionAccept = Struct("SessionAccept", 0x31, [("site_nonce", 32), ("tag", 32)])
PskIdentity = Struct("PskIdentity", 0x33, [("sid", 16)])


def encode_SessionOpen(f): return SessionOpen.encode(f)
def decode_SessionOpen(data): return SessionOpen.decode(data)
def encode_SessionAccept(f): return SessionAccept.encode(f)
def decode_SessionAccept(data): return SessionAccept.decode(data)
def encode_PskIdentity(f): return PskIdentity.encode(f)
def decode_PskIdentity(data): return PskIdentity.decode(data)


def record_head(sess_id, seq) -> bytes:
    """RecordHead = header || sess_id || seq (8.2). "The head, and the associated data, is
    the first 30 bytes" (12.8)."""
    if len(sess_id) != 16:
        raise Malformed("sess_id must be exactly 16 bytes")
    return header(0x32) + bytes(sess_id) + u64(seq, "seq")


def _ck_record(seq, sealed_len):
    # 12.8: "A `Record` whose sealed part is shorter than 17 bytes or longer than 16,401 is
    # malformed." 12.1: "A rule about the length of a sealed part applies to the structure that
    # carries it." The limit on a Data payload is a rule of content, applied in record_content.
    _ck(seq < SEQ_LIMIT, "seq is not below 2^24")                       # 12.8
    _ck(sealed_len >= MIN_RECORD_SEALED, "sealed part of a Record is shorter than 17 bytes")
    _ck(sealed_len <= MAX_RECORD_SEALED, "sealed length exceeds its maximum")


def encode_Record(f):
    _keys(f, ["sess_id", "seq", "sealed"])
    s = _vb(f, "sealed", 0xFFFF, "sealed")
    head = record_head(_fx(f, "sess_id", 16), f["seq"])
    _ck_record(f["seq"], len(s))
    return head + u16(len(s)) + s


def decode_Record(data):
    r = _R(data)
    r.header(0x32)
    f = {"sess_id": r.take(16), "seq": r.u64()}
    n = r.u16()
    _ck_record(f["seq"], n)
    f["sealed"] = r.take(n)
    r.end()
    return f


# 12.8: "Types 3 and 4 were 4 and 6 in Draft 0.5, whose types 3 and 5 cancelled a refresh."
# There is no cancel record (8.4), and no type above 4.
_REC_FIXED = {
    1: Struct("Advance", None, [("base", "u64")]),
    3: Struct("State", None, [("generation", "u64"), ("sid", 16)]),
    4: _Empty,
}
MAX_RECORD_TYPE = 4


def encode_record_content(f):
    """sealed record content = type u8 || payload. `payload` is bytes for type 0,
    a FirstContact dict for type 2, and a dict of the listed fields otherwise.
    12.8: "A payload of any other length is malformed.\""""
    _keys(f, ["type", "payload"])
    t = f["type"]
    _ck(isinstance(t, int) and not isinstance(t, bool) and 0 <= t <= MAX_RECORD_TYPE, "unknown record type")
    if t == 0:
        return b"\x00" + _vb(f, "payload", MAX_DATA, "Data payload")
    if t == 2:
        _ck(isinstance(f["payload"], dict) and f["payload"].get("hybrid_flag") == 0,
            "a Refresh carries a FirstContact with hybrid_flag zero")
        return b"\x02" + encode_FirstContact(f["payload"])
    return bytes([t]) + _REC_FIXED[t].encode(f["payload"])


def decode_record_content(data):
    r = _R(data)
    t = r.u8()
    # 12.1: "a record `type` take[s] the values of [its] own table ... and no other."
    _ck(t <= MAX_RECORD_TYPE, "unknown record type")
    body = r.rest()
    if t == 0:
        # 12.8: "0 to 16,384 bytes". 12.1: the payload of a data record is opaque.
        _ck(len(body) <= MAX_DATA, "Data payload length exceeds its maximum")
        return {"type": 0, "payload": body}
    if t == 2:
        # 12.1: the `FirstContact` of a refresh record is decoded by all of its own rules,
        # its header and the header of each of its tickets included.
        fc = decode_FirstContact(body)
        _ck(fc["hybrid_flag"] == 0, "a Refresh carries a FirstContact with hybrid_flag zero")
        return {"type": 2, "payload": fc}
    return {"type": t, "payload": _REC_FIXED[t].decode(body)}


# --------------------------------------------------------------------------
# 12.10 layer 5: signed objects
# --------------------------------------------------------------------------

# 12.10, Keys and signatures: "Governance keys, a centre's snapshot key, a witness's key and a
# site's identity key are `sig_alg` 1: a key is 64 bytes and a signature 29,792." "A signature of
# this section has no length prefix and no `sig_alg` byte: it is always made by a `sig_alg` 1
# key, and is always 29,792 bytes."
L5_SIG_LEN = SIG_LEN[1]
L5_KEY_LEN = PK_LEN[1]
HASH_LEN = 64                                # 12.11: "All hashes are 64 bytes."
U64_MAX = 2 ** 64 - 1                        # 12.10: "`end` is `2^64 - 1` while the breach goes on"
SITE_ENTRY_LEN = 174                         # 12.10: "SiteEntry = 174 bytes"
MAX_CERTS = 8                                # 12.1, Values: "`count` of certificates ... 0 to 8"
MAX_DEPTH = 32                               # 12.1, Values: "`depth`: 0 to 32"
FIRST_KEY, LAST_KEY = bytes(16), b"\xff" * 16    # 12.11: the keys of the two fixed leaves

# 12.10: "Whether a signature verifies is never a decoder's question. A decoder has no key it
# was not handed (12.1). Every check below that needs a key, a clock or another object is made
# in processing". So a signature here is 29,792 bytes that take any value.


class Codec:
    """A structure whose length is not fixed: a writer over fields and a reader over the strict
    reader. It nests where a `Struct` does, by `write` and `read`."""

    def __init__(self, name, write, read):
        self.name, self.write, self.read = name, write, read

    def encode(self, f):
        return self.write(f)

    def decode(self, data):
        r = _R(data)
        f = self.read(r)
        r.end()
        return f


def _ck_strict(values, what):
    """12.1, Values: "Strictly ascending". `values` are ints, or byte strings compared as bytes."""
    _ck(all(a < b for a, b in zip(values, values[1:])), "%s are not strictly ascending" % what)


def _counted(f, count_key, list_key, width=1):
    """A count field is a key, and equals the length of the list it counts."""
    items = _lst(f, list_key)
    _u(f[count_key], width, count_key)
    _ck(f[count_key] == len(items), "%s does not match the list" % count_key)
    return items


# ---- Manifest -------------------------------------------------------------

_MANIFEST = ["version", "issued_at", "prev", "threshold", "gov_count", "gov_keys", "quorum",
             "witness_count", "witnesses", "centre_count", "centres"]


def _v_manifest(f):
    """12.10: "A decoder refuses a manifest unless the six rules of this table hold, and the two
    orders above. Each can be seen in the bytes."

    Not rules of a decoder: "To a decoder `version`, `prev` and a centre's `status` take any
    value, and no rule compares keys beyond what the table says: two centres may have one
    operator, or one key." "The chain of manifests, the date, and the rules that no centre is
    dropped and that witnesses are not done without, are checked against the manifest held"."""
    ws, cs = f["witnesses"], f["centres"]
    govs = [g["gov_key"] for g in f["gov_keys"]]
    # "`threshold` is at least 1 and at most `gov_count`" (Values: "`threshold`: 1 to `gov_count`")
    _ck(1 <= f["threshold"] <= f["gov_count"], "threshold is not 1 to gov_count")
    # "No two governance keys are equal"
    _ck(len(set(govs)) == len(govs), "two governance keys are equal")
    # "No two witnesses have one `operator_id`, and no two have one `key`"
    _ck(len({w["operator_id"] for w in ws}) == len(ws), "two witnesses have one operator_id")
    _ck(len({w["key"] for w in ws}) == len(ws), "two witnesses have one key")
    # "No witness has the `operator_id` of a centre"
    _ck(not {w["operator_id"] for w in ws} & {c["operator_id"] for c in cs},
        "a witness has the operator_id of a centre")
    # "`quorum` is at most `witness_count`"
    _ck(f["quorum"] <= f["witness_count"], "quorum exceeds witness_count")
    # "If `witness_count` is not zero, `2 * quorum - witness_count` is at least 2"
    # 10.6: "Two of two and three of three meet that, and stop when one witness is away."
    if f["witness_count"] != 0:
        _ck(2 * f["quorum"] - f["witness_count"] >= 2, "2 * quorum - witness_count is below 2")
    # "Witnesses are in strictly ascending order of `witness_id`, and centres of `centre_id`."
    _ck_strict([w["witness_id"] for w in ws], "witness_id values")
    _ck_ascending([c["centre_id"] for c in cs])
    # "no rule compares keys beyond what the table says": so a witness's key may equal a centre's
    # or a governance key. 12.1, fields that take any value: `centre_count` and `witness_count`,
    # "Each may be zero". The 1 to 4 of 12.1 is of a "`count` of centres or of tickets, in a
    # structure of 12.3 to 12.7", and a manifest is none of those.


def _wr_Manifest(f):
    _keys(f, _MANIFEST)
    govs = _counted(f, "gov_count", "gov_keys")
    ws = _counted(f, "witness_count", "witnesses")
    cs = _counted(f, "centre_count", "centres")
    out = (header(0x40) + u32(f["version"], "version") + u64(f["issued_at"], "issued_at") + _fx(f, "prev", HASH_LEN)
           + u8(f["threshold"], "threshold") + u8(f["gov_count"]))
    for g in govs:
        _keys(g, ["gov_key"])
        out += _fx(g, "gov_key", L5_KEY_LEN)
    out += u8(f["quorum"], "quorum") + u8(f["witness_count"])
    for w in ws:
        _keys(w, ["witness_id", "operator_id", "key"])
        out += u16(w["witness_id"], "witness_id") + u16(w["operator_id"], "operator_id") + _fx(w, "key", L5_KEY_LEN)
    out += u8(f["centre_count"])
    for c in cs:
        _keys(c, ["centre_id", "operator_id", "status", "key"])
        out += (u16(c["centre_id"], "centre_id") + u16(c["operator_id"], "operator_id") + u8(c["status"], "status")
                + _fx(c, "key", L5_KEY_LEN))
    _v_manifest(f)
    return out


def _rd_Manifest(r):
    r.header(0x40)
    f = {"version": r.u32(), "issued_at": r.u64(), "prev": r.take(HASH_LEN), "threshold": r.u8(), "gov_count": r.u8()}
    f["gov_keys"] = [{"gov_key": r.take(L5_KEY_LEN)} for _ in range(f["gov_count"])]
    f["quorum"], f["witness_count"] = r.u8(), r.u8()
    f["witnesses"] = [{"witness_id": r.u16(), "operator_id": r.u16(), "key": r.take(L5_KEY_LEN)}
                      for _ in range(f["witness_count"])]
    f["centre_count"] = r.u8()
    f["centres"] = [{"centre_id": r.u16(), "operator_id": r.u16(), "status": r.u8(), "key": r.take(L5_KEY_LEN)}
                    for _ in range(f["centre_count"])]
    _v_manifest(f)
    return f


Manifest = Codec("Manifest", _wr_Manifest, _rd_Manifest)


# ---- PolicyTable ----------------------------------------------------------

_POLICY_ROW = Struct("PolicyTable row", None, [("centre_id", "u16"), ("start", "u64"), ("end", "u64")])


def _v_policy_table(f, raw_rows):
    for row in f["rows"]:
        # 12.10: "A decoder refuses a row whose `end` is before its `start`, and one whose `end`
        # is neither `2^64 - 1` nor at most `issued_at`: a table does not say when a breach will
        # end." 12.1, Together: "In each row `end` is not before `start`, and is `2^64 - 1` or
        # at most `issued_at`". "`start` takes any value."
        _ck(row["end"] >= row["start"], "a row's end is before its start")
        _ck(row["end"] == U64_MAX or row["end"] <= f["issued_at"], "a row's end is neither 2^64 - 1 nor at most issued_at")
    # 12.10: "The rows are in strictly ascending order, each read as one string of 18 bytes."
    _ck_strict(raw_rows, "the rows of a PolicyTable")
    # 12.1, fields that take any value: "`flags` of a `PolicyTable`, `kex_trusted`": "A reader
    # ignores a bit it does not know." `version` and `manifest_version` too. "the `count` of a
    # `PolicyTable`" is among the counts of which "Each may be zero", and none has a maximum.


def _wr_PolicyTable(f):
    _keys(f, ["version", "issued_at", "manifest_version", "kex_trusted", "flags", "count", "rows"])
    rows = _counted(f, "count", "rows")
    raw = [_POLICY_ROW.write(row) for row in rows]
    out = (header(0x41) + u32(f["version"], "version") + u64(f["issued_at"], "issued_at")
           + u32(f["manifest_version"], "manifest_version") + u16(f["kex_trusted"], "kex_trusted")
           + u8(f["flags"], "flags") + u8(f["count"]) + b"".join(raw))
    _v_policy_table(f, raw)
    return out


def _rd_PolicyTable(r):
    r.header(0x41)
    f = {"version": r.u32(), "issued_at": r.u64(), "manifest_version": r.u32(), "kex_trusted": r.u16(),
         "flags": r.u8(), "count": r.u8(), "rows": []}
    raw = []
    for _ in range(f["count"]):
        start = r.p
        f["rows"].append(_POLICY_ROW.read(r))
        raw.append(r.d[start:r.p])
    _v_policy_table(f, raw)
    return f


PolicyTable = Codec("PolicyTable", _wr_PolicyTable, _rd_PolicyTable)


# ---- Snapshot -------------------------------------------------------------

def _v_snapshot(f):
    # 12.10: "`seq` counts from 1. A decoder refuses zero." 12.1, Values: "`seq` in a `Snapshot`:
    # Not zero". "Everything else is processing: the chain, the times, and the manifest and
    # table named". So a `prev` that is not zero beside `seq` 1 passes, and `n` takes any value.
    _ck(f["seq"] != 0, "seq of a Snapshot is zero")


Snapshot = Struct("Snapshot", 0x42, [
    ("centre_id", "u16"), ("seq", "u64"), ("time", "u64"), ("prev", HASH_LEN), ("root", HASH_LEN), ("n", "u32"),
    ("manifest_version", "u32"), ("manifest_hash", HASH_LEN), ("policy_version", "u32"), ("policy_hash", HASH_LEN)],
    _v_snapshot)


# ---- SiteRecord -----------------------------------------------------------

_SITE_RECORD = ["site_id", "version", "issued_at", "name", "sig_alg", "identity", "tolerance_f", "tolerance_t",
                "min_centres", "min_assurance", "max_age_days", "modes", "carriers", "grants_from", "count", "cert_ids"]


def _ck_site_record_alg(v):
    # 12.1, Values, `sig_alg`: "1 in a `SiteRecord`." The layout: "sig_alg u8 (=1)".
    _ck_sig_alg(v)
    _ck(v == 1, "sig_alg must be 1 in a SiteRecord")


def _ck_cert_count(v):
    # 12.1, Values: "`count` of certificates, in a `SiteRecord` and a `SignedRecord`: 0 to 8"
    _ck(v <= MAX_CERTS, "count of certificates out of range")


def _v_site_record(f):
    # 12.10: "`name` is the site's canonical service name (section 6.9), 1 to 255 bytes." The
    # length byte allows no more than 255, so the rule refuses the empty name. "Whether the name
    # is in canonical form is checked by the centre that registers it (section 10.7)."
    _ck(1 <= len(f["name"]) <= 255, "name is not 1 to 255 bytes")
    # 12.10: "A decoder refuses a record whose `site_id` is not `H("MC1 site" || name)[0..16]`."
    _ck(f["site_id"] == site_id(f["name"]), "site_id is not the identifier of the name")
    _ck_site_record_alg(f["sig_alg"])
    _ck_cert_count(f["count"])
    # 12.10: "The `cert_id` values are in strictly ascending order."
    _ck_strict([c["cert_id"] for c in f["cert_ids"]], "cert_id values")
    # 12.1, fields that take any value: "The five policy fields of a `SiteRecord`", `modes`,
    # `carriers`, `version`, and every time.


def _wr_SiteRecord(f):
    _keys(f, _SITE_RECORD)
    name = _vb(f, "name", 255)
    ids = _counted(f, "count", "cert_ids")
    out = (header(0x43) + _fx(f, "site_id", 16) + u32(f["version"], "version") + u64(f["issued_at"], "issued_at")
           + u8(len(name)) + name + u8(f["sig_alg"], "sig_alg") + _fx(f, "identity", L5_KEY_LEN)
           + u8(f["tolerance_f"], "tolerance_f") + u8(f["tolerance_t"], "tolerance_t")
           + u8(f["min_centres"], "min_centres") + u8(f["min_assurance"], "min_assurance")
           + u16(f["max_age_days"], "max_age_days") + u8(f["modes"], "modes") + u8(f["carriers"], "carriers")
           + u64(f["grants_from"], "grants_from") + u8(f["count"]))
    for c in ids:
        _keys(c, ["cert_id"])
        out += _fx(c, "cert_id", 16)
    _v_site_record(f)
    return out


def _rd_SiteRecord(r):
    r.header(0x43)
    f = {"site_id": r.take(16), "version": r.u32(), "issued_at": r.u64(), "name": r.var(1, None, "name"),
         "sig_alg": r.u8()}
    _ck_site_record_alg(f["sig_alg"])           # before the key, whose 64 bytes follow from it
    f.update({"identity": r.take(L5_KEY_LEN), "tolerance_f": r.u8(), "tolerance_t": r.u8(), "min_centres": r.u8(),
              "min_assurance": r.u8(), "max_age_days": r.u16(), "modes": r.u8(), "carriers": r.u8(),
              "grants_from": r.u64(), "count": r.u8()})
    _ck_cert_count(f["count"])
    f["cert_ids"] = [{"cert_id": r.take(16)} for _ in range(f["count"])]
    _v_site_record(f)
    return f


SiteRecord = Codec("SiteRecord", _wr_SiteRecord, _rd_SiteRecord)


# ---- OnlineKeyCert, OperatorGrant, Withdrawal -----------------------------
# 12.10: "A decoder checks the length, the header and `sig_alg`. That a certificate lives at most
# 90 days, is in date and is listed in the record, that a grant is in date, for this centre and
# this account and not voided, and that a withdrawal is signed by the key the entry shows, are
# processing".

def _v_online_key_cert(f):
    # 12.1, Values, `sig_alg`: "2 or 3 where an online key signs, and in an `OnlineKeyCert`."
    # 12.10: "The `sig_alg` byte of an `OnlineKeyCert` is the online key's, and says nothing of
    # the signature after it." That is the identity key's, and 29,792 bytes whatever this byte says.
    _ck_sig_alg(f["sig_alg"])
    _ck(f["sig_alg"] in ONLINE_SIG_ALGS, "sig_alg must be 2 or 3 in an OnlineKeyCert")


OnlineKeyCert = Struct("OnlineKeyCert", 0x44, [
    ("site_id", 16), ("sig_alg", "u8"), ("online_key", 32), ("not_before", "u64"), ("not_after", "u64"),
    ("signature", L5_SIG_LEN)], _v_online_key_cert)

OperatorGrant = Struct("OperatorGrant", 0x45, [
    ("site_id", 16), ("centre_id", "u16"), ("account_id", 16), ("issued_at", "u64"), ("not_after", "u64"),
    ("signature", L5_SIG_LEN)])

# 12.1, fields that take any value: "`pending`, `pending_from`: Zero is no announcement. A notice
# or a withdrawal that names zero matches nothing."
Withdrawal = Struct("Withdrawal", 0x46, [
    ("site_id", 16), ("identity", L5_KEY_LEN), ("pending", 32), ("pending_from", "u64"), ("signature", L5_SIG_LEN)])

# 12.6, the row of `req_type` 9: the payload is one `OperatorGrant`, decoded by all of its own
# rules, its header included (12.1, "In layer 5 the same holds").
_REQ_FIXED[9] = OperatorGrant


# ---- WitnessSignature and WitnessSeal --------------------------------------------

WitnessSignature = Struct("WitnessSignature", 0x47, [("witness_id", "u16"), ("signature", L5_SIG_LEN)])

_SEAL_NOTICE = Struct("SealMore notice", None, [
    ("site_id", 16), ("pending", 32), ("pending_from", "u64"), ("since", "u64")])


def _v_seal_more(f, raw_objections):
    # 12.10: "The notices are in strictly ascending order of `site_id`, so a seal names a site
    # once. The objections are in strictly ascending order, each read as one string of 29,918
    # bytes, so none appears twice." "Neither count has a limit below its field's."
    _ck_strict([n["site_id"] for n in f["notice_entries"]], "the notices of a SealMore")
    _ck_strict(raw_objections, "the objections of a SealMore")
    # 12.1, fields that take any value: `checked_seq`, `pending`, `pending_from`, every time.


def _wr_SealMore(f):
    _keys(f, ["checked_seq", "checked_hash", "notices", "notice_entries", "objections", "objection_entries"])
    ns = _counted(f, "notices", "notice_entries", 2)
    obs = _counted(f, "objections", "objection_entries", 2)
    raw = [Withdrawal.write(o) for o in obs]
    out = (u64(f["checked_seq"], "checked_seq") + _fx(f, "checked_hash", HASH_LEN) + u16(f["notices"])
           + b"".join(_SEAL_NOTICE.write(n) for n in ns) + u16(f["objections"]) + b"".join(raw))
    _v_seal_more(f, raw)
    return out


def _rd_SealMore(r):
    f = {"checked_seq": r.u64(), "checked_hash": r.take(HASH_LEN), "notices": r.u16()}
    f["notice_entries"] = [_SEAL_NOTICE.read(r) for _ in range(f["notices"])]
    f["objections"] = r.u16()
    f["objection_entries"], raw = [], []
    for _ in range(f["objections"]):
        start = r.p
        # 12.1: "each `Withdrawal` of a `SealMore`" is decoded by all of its own rules, its header included
        f["objection_entries"].append(Withdrawal.read(r))
        raw.append(r.d[start:r.p])
    _v_seal_more(f, raw)
    return f


SealMore = Codec("SealMore", _wr_SealMore, _rd_SealMore)


def _wr_WitnessSeal(f):
    _keys(f, ["witness_id", "centre_id", "seq", "head", "more", "signature"])
    more = _wr_SealMore(f["more"])
    return (header(0x48) + u16(f["witness_id"], "witness_id") + u16(f["centre_id"], "centre_id") + u64(f["seq"], "seq")
            + _fx(f, "head", HASH_LEN) + u32(len(more)) + more + _fx(f, "signature", L5_SIG_LEN))


def _rd_WitnessSeal(r):
    r.header(0x48)
    f = {"witness_id": r.u16(), "centre_id": r.u16(), "seq": r.u64(), "head": r.take(HASH_LEN)}
    more = r.var(4, None, "more")
    # 12.10: "`more` is one `SealMore`. A decoder refuses any other content, an empty `more`
    # included." 12.1, Together: "`WitnessSeal`: `more` is one whole `SealMore`". The codec of the
    # SealMore refuses bytes left over inside the length.
    _ck(len(more) > 0, "more is empty: it is one whole SealMore")
    f["more"] = SealMore.decode(more)
    f["signature"] = r.take(L5_SIG_LEN)
    # 12.1, fields that take any value: "`seq` in a `WitnessSeal`", and "Fields the text says are
    # zero together: `seq` and `head` of a `WitnessSeal`": "A decoder takes each as it comes."
    return f


# `Seal` alone is the function of section 5.2. This is the `WitnessSeal` of 12.10, type 0x48.
WitnessSeal = Codec("WitnessSeal", _wr_WitnessSeal, _rd_WitnessSeal)


# ---- SiteEntry ------------------------------------------------------------
# 12.1: "The `SiteEntry` of a `Leaf` is 174 bytes and has no rule but its length." `status` and
# `method` are in the table of fields that take any value.

SiteEntry = Struct("SiteEntry", None, [
    ("status", "u8"), ("record_version", "u32"), ("record_hash", HASH_LEN), ("identity_hash", 32),
    ("validated_at", "u64"), ("method", "u8"), ("g", "u32"), ("E_eff", "u32"), ("component_id", 16),
    ("pending", 32), ("pending_from", "u64")])


def encode_Manifest(f): return Manifest.encode(f)
def decode_Manifest(data): return Manifest.decode(data)
def encode_PolicyTable(f): return PolicyTable.encode(f)
def decode_PolicyTable(data): return PolicyTable.decode(data)
def encode_Snapshot(f): return Snapshot.encode(f)
def decode_Snapshot(data): return Snapshot.decode(data)
def encode_SiteRecord(f): return SiteRecord.encode(f)
def decode_SiteRecord(data): return SiteRecord.decode(data)
def encode_OnlineKeyCert(f): return OnlineKeyCert.encode(f)
def decode_OnlineKeyCert(data): return OnlineKeyCert.decode(data)
def encode_OperatorGrant(f): return OperatorGrant.encode(f)
def decode_OperatorGrant(data): return OperatorGrant.decode(data)
def encode_Withdrawal(f): return Withdrawal.encode(f)
def decode_Withdrawal(data): return Withdrawal.decode(data)
def encode_WitnessSignature(f): return WitnessSignature.encode(f)
def decode_WitnessSignature(data): return WitnessSignature.decode(data)
def encode_SealMore(f): return SealMore.encode(f)
def decode_SealMore(data): return SealMore.decode(data)
def encode_WitnessSeal(f): return WitnessSeal.encode(f)
def decode_WitnessSeal(data): return WitnessSeal.decode(data)
def encode_SiteEntry(f): return SiteEntry.encode(f)
def decode_SiteEntry(data): return SiteEntry.decode(data)


# --------------------------------------------------------------------------
# 12.11 layer 5: the tree, proofs and messages
# --------------------------------------------------------------------------

def _v_leaf(f):
    """12.11: "A decoder refuses a `Leaf` that is not a row of the table: a registry it does not
    list, or a value of another length. Registry 2 is kept for introducers and is refused until
    it is defined." 12.1, Together: "Registry 0 has a zero key and an empty value. Registry 255
    has a key of sixteen `0xFF` bytes and an empty value. Registry 1 has a value of 174 bytes."

    The value of a site's leaf stays bytes in the fields: it "has no rule but its length"
    (12.1), and `SiteEntry` has a codec of its own. A site's key is any 16 bytes."""
    reg = f["registry"]
    _ck(reg in (0, 1, 255), "registry is not 0, 1 or 255")      # Values: "`registry` in a `Leaf`"
    if reg == 0:
        _ck(f["key"] == FIRST_KEY, "the leaf of registry 0 has a key that is not zero")
        _ck(len(f["value"]) == 0, "the leaf of registry 0 has a value")
    elif reg == 255:
        _ck(f["key"] == LAST_KEY, "the leaf of registry 255 has a key that is not sixteen 0xFF bytes")
        _ck(len(f["value"]) == 0, "the leaf of registry 255 has a value")
    else:
        _ck(len(f["value"]) == SITE_ENTRY_LEN, "the value of a leaf of registry 1 is not 174 bytes")


def _wr_Leaf(f):
    _keys(f, ["registry", "key", "value"])
    value = _vb(f, "value", 0xFFFF)
    out = u8(f["registry"], "registry") + _fx(f, "key", 16) + u16(len(value)) + value
    _v_leaf(f)
    return out


def _rd_Leaf(r):
    f = {"registry": r.u8(), "key": r.take(16), "value": r.var(2, None, "value")}
    _v_leaf(f)
    return f


Leaf = Codec("Leaf", _wr_Leaf, _rd_Leaf)


def _v_leaves(f):
    """12.11: "Leaves are in strictly ascending order of `registry`, then `key`. The first is the
    first leaf of the table and the last is the last, so `count` is at least 2. A decoder refuses
    a `Leaves` that breaks any of this." 12.1, Together: "The first leaf has registry 0 and the
    last has registry 255"."""
    ls = f["leaves"]
    _ck(f["count"] >= 2, "count of leaves is below 2")
    _ck(ls[0]["registry"] == 0, "the first leaf is not the leaf of registry 0")
    _ck(ls[-1]["registry"] == 255, "the last leaf is not the leaf of registry 255")
    _ck_strict([(x["registry"], x["key"]) for x in ls], "the leaves of a Leaves")
    # 12.11: "That the leaves number `n` and make `root` is checked by whoever holds the snapshot
    # (section 10.5)."


def _wr_Leaves(f):
    _keys(f, ["count", "leaves"])
    ls = _counted(f, "count", "leaves", 4)
    out = u32(f["count"]) + b"".join(_wr_Leaf(x) for x in ls)
    _v_leaves(f)
    return out


def _rd_Leaves(r):
    f = {"count": r.u32(), "leaves": []}
    for _ in range(f["count"]):         # one at a time: a count of 2^32 - 1 stops at the first leaf that is not there
        f["leaves"].append(_rd_Leaf(r))
    _v_leaves(f)
    return f


Leaves = Codec("Leaves", _wr_Leaves, _rd_Leaves)


def _ck_depth(v):
    _ck(v <= MAX_DEPTH, "depth out of range")       # 12.11: "depth u8 (0..32)"


def _wr_ProofLeaf(f):
    _keys(f, ["index", "Leaf", "depth", "siblings"])
    sibs = _counted(f, "depth", "siblings")
    _ck_depth(f["depth"])
    out = u32(f["index"], "index") + _wr_Leaf(f["Leaf"]) + u8(f["depth"])
    for s in sibs:
        _keys(s, ["sibling"])
        out += _fx(s, "sibling", HASH_LEN)
    return out


def _rd_ProofLeaf(r):
    # 12.11: "A decoder applies the rules of `Leaf` to each leaf. It has no snapshot, so it does
    # not check a path, that two leaves are neighbours, or that they lie either side of anything.
    # Section 10.4 does." `index` takes any value (12.1).
    f = {"index": r.u32(), "Leaf": _rd_Leaf(r), "depth": r.u8()}
    _ck_depth(f["depth"])
    f["siblings"] = [{"sibling": r.take(HASH_LEN)} for _ in range(f["depth"])]
    return f


ProofLeaf = Codec("ProofLeaf", _wr_ProofLeaf, _rd_ProofLeaf)


def _ck_proof_count(v):
    _ck(v in (1, 2), "count of a Proof is not 1 or 2")      # 12.11: "count u8 (1 or 2)"


def _wr_Proof(f):
    _keys(f, ["count", "leaves"])
    ls = _counted(f, "count", "leaves")
    _ck_proof_count(f["count"])
    return header(0x49) + u8(f["count"]) + b"".join(_wr_ProofLeaf(x) for x in ls)


def _rd_Proof(r):
    r.header(0x49)
    f = {"count": r.u8()}
    _ck_proof_count(f["count"])
    f["leaves"] = [_rd_ProofLeaf(r) for _ in range(f["count"])]
    return f


Proof = Codec("Proof", _wr_Proof, _rd_Proof)


# ---- a snapshot as it is shown --------------------------------------------

def _ck_shown_flags(v):
    # 12.11: "In `flags`, every bit but 0 and 1 is zero."
    _ck(v & 0xFC == 0, "flags: bits other than 0 and 1 must be zero")


def _wr_ShownSnapshot(f):
    """12.1, Together: "The centre's signature is present exactly when bit 0 of `flags` is set,
    and the leaves exactly when bit 1 is"."""
    _keys(f, ["Snapshot", "flags", "count", "witness_signatures"], ["signature", "Leaves"])
    u8(f["flags"], "flags")
    _ck_shown_flags(f["flags"])
    ws = _counted(f, "count", "witness_signatures")
    out = Snapshot.write(f["Snapshot"]) + u8(f["flags"])
    _ck(("signature" in f) == bool(f["flags"] & 1), "the centre's signature is present exactly when bit 0 of flags is set")
    if f["flags"] & 1:
        out += _fx(f, "signature", L5_SIG_LEN)
    out += u8(f["count"]) + b"".join(WitnessSignature.write(w) for w in ws)
    _ck_strict([w["witness_id"] for w in ws], "witness_id values")
    _ck(("Leaves" in f) == bool(f["flags"] & 2), "the leaves are present exactly when bit 1 of flags is set")
    if f["flags"] & 2:
        out += _wr_Leaves(f["Leaves"])
    return out


def _rd_ShownSnapshot(r):
    # 12.1: "the `Snapshot` and each `WitnessSignature` of a `ShownSnapshot`" are decoded by all
    # of their own rules, their headers included.
    f = {"Snapshot": Snapshot.read(r), "flags": r.u8()}
    _ck_shown_flags(f["flags"])
    if f["flags"] & 1:
        f["signature"] = r.take(L5_SIG_LEN)
    f["count"] = r.u8()
    f["witness_signatures"] = [WitnessSignature.read(r) for _ in range(f["count"])]
    # 12.11: "The witness signatures are in strictly ascending order of `witness_id`."
    _ck_strict([w["witness_id"] for w in f["witness_signatures"]], "witness_id values")
    if f["flags"] & 2:
        f["Leaves"] = _rd_Leaves(r)
    # 12.11: "A decoder does not compare `n` with the number of leaves beside it. Whoever holds
    # the snapshot does (section 10.5)."
    return f


ShownSnapshot = Codec("ShownSnapshot", _wr_ShownSnapshot, _rd_ShownSnapshot)


def _wr_SnapshotMessage(f):
    _keys(f, ["ShownSnapshot"])
    return header(0x4A) + _wr_ShownSnapshot(f["ShownSnapshot"])


def _rd_SnapshotMessage(r):
    # 12.11: "A centre sets bit 0 and sends the witness signatures it holds. A witness sends its
    # own signature, and leaves out the centre's where it has not checked it". What a sender
    # does. No rule of a decoder names a flag here, or a count of signatures.
    r.header(0x4A)
    return {"ShownSnapshot": _rd_ShownSnapshot(r)}


SnapshotMessage = Codec("SnapshotMessage", _wr_SnapshotMessage, _rd_SnapshotMessage)


def _v_witness_request(f):
    _ck(f["ask"] in (1, 2), "ask is not 1 or 2")                    # 12.11: "ask u8 (1 or 2)"
    _ck(f["count"] >= 1, "count of a WitnessRequest is zero")       # 12.11: "count u16 (1..65535)"


def _v_witness_request_last(snapshots):
    # 12.11: "a decoder refuses a request whose last snapshot lacks either flag". 12.1, Together:
    # "`WitnessRequest`: The last snapshot has both bits set".
    _ck(snapshots[-1]["flags"] == 3, "the last snapshot of a WitnessRequest lacks a flag")
    # 12.11: "A decoder does not compare the `seq` values, and asks nothing of the snapshots
    # before the last: the witness checks the chain, and that each snapshot it missed came with
    # its leaves (section 10.5)."


def _wr_WitnessRequest(f):
    _keys(f, ["ask", "count", "snapshots"])
    ss = _counted(f, "count", "snapshots", 2)
    u8(f["ask"], "ask")
    _v_witness_request(f)
    out = header(0x4B) + u8(f["ask"]) + u16(f["count"]) + b"".join(_wr_ShownSnapshot(s) for s in ss)
    _v_witness_request_last(ss)
    return out


def _rd_WitnessRequest(r):
    r.header(0x4B)
    f = {"ask": r.u8(), "count": r.u16(), "snapshots": []}
    _v_witness_request(f)
    for _ in range(f["count"]):
        f["snapshots"].append(_rd_ShownSnapshot(r))
    _v_witness_request_last(f["snapshots"])
    return f


WitnessRequest = Codec("WitnessRequest", _wr_WitnessRequest, _rd_WitnessRequest)


def _wr_WitnessStart(f):
    _keys(f, ["centre_id", "seals", "seal_entries", "count", "snapshots"])
    seals = _counted(f, "seals", "seal_entries")
    ss = _counted(f, "count", "snapshots", 2)
    out = header(0x4C) + u16(f["centre_id"], "centre_id") + u8(f["seals"])
    for s in seals:
        _keys(s, ["seal"])
        raw = _vb(s, "seal", 0xFFFFFFFF)
        out += u32(len(raw)) + raw
    return out + u16(f["count"]) + b"".join(_wr_ShownSnapshot(s) for s in ss)


def _rd_WitnessStart(r):
    r.header(0x4C)
    f = {"centre_id": r.u16(), "seals": r.u8()}
    # 12.11: "A seal in a `WitnessStart` is opaque to the decoder of the message. The witness
    # decodes each as a `WitnessSeal`, and sets aside one that fails." 12.1: "Opaque bytes are not
    # looked into: ... each seal of a `WitnessStart`". "to a decoder its `seals` and `count` may
    # be zero, and each of the two flags of each of its snapshots may be set or clear."
    f["seal_entries"] = [{"seal": r.var(4, None, "seal")} for _ in range(f["seals"])]
    f["count"] = r.u16()
    f["snapshots"] = []
    for _ in range(f["count"]):
        f["snapshots"].append(_rd_ShownSnapshot(r))
    return f


WitnessStart = Codec("WitnessStart", _wr_WitnessStart, _rd_WitnessStart)


# ---- manifests and policy tables ------------------------------------------

def _ck_gov_count(v):
    # 12.11: "count u8 (1..255)". 12.1, Values: "`count` of a `WitnessRequest` and of a
    # `GovSignatures`: At least 1".
    _ck(v >= 1, "count of a GovSignatures is zero")


def _wr_GovSignatures(f):
    _keys(f, ["count", "signatures"])
    sigs = _counted(f, "count", "signatures")
    _ck_gov_count(f["count"])
    out = u8(f["count"])
    for s in sigs:
        _keys(s, ["key_index", "signature"])
        out += u8(s["key_index"], "key_index") + _fx(s, "signature", L5_SIG_LEN)
    _ck_strict([s["key_index"] for s in sigs], "key_index values")
    return out


def _rd_GovSignatures(r):
    f = {"count": r.u8()}
    _ck_gov_count(f["count"])
    f["signatures"] = [{"key_index": r.u8(), "signature": r.take(L5_SIG_LEN)} for _ in range(f["count"])]
    # 12.11: "The entries are in strictly ascending order of `key_index`. A decoder compares a
    # `key_index` with no count of keys: the manifest it indexes is another one." Nor a count
    # with a `threshold`: "One that does not verify is not counted and refuses nothing."
    _ck_strict([s["key_index"] for s in f["signatures"]], "key_index values")
    return f


GovSignatures = Codec("GovSignatures", _wr_GovSignatures, _rd_GovSignatures)


def _wr_ManifestMessage(f):
    _keys(f, ["Manifest", "GovSignatures"])
    m = _wr_Manifest(f["Manifest"])
    return header(0x50) + u32(len(m)) + m + _wr_GovSignatures(f["GovSignatures"])


def _rd_ManifestMessage(r):
    r.header(0x50)
    # 12.1: "the `Manifest` of a `ManifestMessage`" is decoded by all of its own rules. It fills
    # its length exactly: a structure does not end before the bytes it was given do.
    return {"Manifest": Manifest.decode(r.var(4, None, "Manifest")), "GovSignatures": _rd_GovSignatures(r)}


ManifestMessage = Codec("ManifestMessage", _wr_ManifestMessage, _rd_ManifestMessage)


def _wr_PolicyMessage(f):
    _keys(f, ["PolicyTable", "GovSignatures"])
    t = _wr_PolicyTable(f["PolicyTable"])
    return header(0x51) + u16(len(t)) + t + _wr_GovSignatures(f["GovSignatures"])


def _rd_PolicyMessage(r):
    r.header(0x51)
    return {"PolicyTable": PolicyTable.decode(r.var(2, None, "PolicyTable")), "GovSignatures": _rd_GovSignatures(r)}


PolicyMessage = Codec("PolicyMessage", _wr_PolicyMessage, _rd_PolicyMessage)


# ---- a site's record, registration and answers ----------------------------

def _wr_SignedRecord(f):
    _keys(f, ["SiteRecord", "signature", "count", "certificates"])
    certs = _counted(f, "count", "certificates")
    _ck_cert_count(f["count"])
    rec = _wr_SiteRecord(f["SiteRecord"])
    return (header(0x4D) + u16(len(rec)) + rec + _fx(f, "signature", L5_SIG_LEN) + u8(f["count"])
            + b"".join(OnlineKeyCert.write(c) for c in certs))


def _rd_SignedRecord(r):
    r.header(0x4D)
    # 12.1: "the `SiteRecord` and each `OnlineKeyCert` of a `SignedRecord`"
    f = {"SiteRecord": SiteRecord.decode(r.var(2, None, "SiteRecord")), "signature": r.take(L5_SIG_LEN),
         "count": r.u8()}
    _ck_cert_count(f["count"])
    f["certificates"] = [OnlineKeyCert.read(r) for _ in range(f["count"])]
    # 12.11: "A certificate the record does not list is ignored. The certificates are in any
    # order, and one may be carried twice. A decoder compares neither their number nor their
    # `cert_id` values with the record's list." The list that ascends is "the `cert_id` values
    # of a `SiteRecord`" (12.1, Values).
    return f


SignedRecord = Codec("SignedRecord", _wr_SignedRecord, _rd_SignedRecord)


def _v_site_registration(f):
    _ck(f["purpose"] in (1, 2), "purpose is not 1 or 2")            # 12.11: "purpose u8 (1 or 2)"
    # 12.1, Together: "With `purpose` 2 the `SignedRecord` has a certificate count of zero".
    # 12.11: "The count that is zero is the `SignedRecord`'s own. The record inside lists what it
    # lists."
    if f["purpose"] == 2:
        _ck(f["SignedRecord"]["count"] == 0, "with purpose 2 the SignedRecord carries no certificates")


def _wr_SiteRegistration(f):
    _keys(f, ["purpose", "SignedRecord"])
    out = header(0x4E) + u8(f["purpose"], "purpose") + _wr_SignedRecord(f["SignedRecord"])
    _v_site_registration(f)
    return out


def _rd_SiteRegistration(r):
    r.header(0x4E)
    f = {"purpose": r.u8()}
    _ck(f["purpose"] in (1, 2), "purpose is not 1 or 2")
    f["SignedRecord"] = _rd_SignedRecord(r)
    _v_site_registration(f)
    return f


SiteRegistration = Codec("SiteRegistration", _wr_SiteRegistration, _rd_SiteRegistration)


def _wr_SiteAnswer(f):
    _keys(f, ["centre_id", "seq", "present", "Proof"], ["SignedRecord"])
    u8(f["present"], "present")
    _ck_flag(f["present"], "present")
    out = header(0x52) + u16(f["centre_id"], "centre_id") + u64(f["seq"], "seq") + u8(f["present"])
    _ck(("SignedRecord" in f) == (f["present"] == 1), "a SignedRecord is present exactly when present is 1")
    if f["present"] == 1:
        out += _wr_SignedRecord(f["SignedRecord"])
    return out + _wr_Proof(f["Proof"])


def _rd_SiteAnswer(r):
    r.header(0x52)
    f = {"centre_id": r.u16(), "seq": r.u64(), "present": r.u8()}
    _ck_flag(f["present"], "present")               # 12.11: "present u8 (0 or 1)"
    if f["present"] == 1:                           # Together: "present exactly when `present` is 1"
        f["SignedRecord"] = _rd_SignedRecord(r)
    f["Proof"] = _rd_Proof(r)
    # 12.1, fields that take any value: "`seq` in a `WitnessSeal` and a `SiteAnswer`".
    # 12.11: "A decoder does not compare `present` with what the proof shows." Nor the record
    # with the leaf.
    return f


SiteAnswer = Codec("SiteAnswer", _wr_SiteAnswer, _rd_SiteAnswer)

WitnessWithdrawal = Struct("WitnessWithdrawal", 0x53, [("centre_id", "u16"), ("Withdrawal", Withdrawal)])


def encode_Leaf(f): return Leaf.encode(f)
def decode_Leaf(data): return Leaf.decode(data)
def encode_Leaves(f): return Leaves.encode(f)
def decode_Leaves(data): return Leaves.decode(data)
def encode_ProofLeaf(f): return ProofLeaf.encode(f)
def decode_ProofLeaf(data): return ProofLeaf.decode(data)
def encode_Proof(f): return Proof.encode(f)
def decode_Proof(data): return Proof.decode(data)
def encode_ShownSnapshot(f): return ShownSnapshot.encode(f)
def decode_ShownSnapshot(data): return ShownSnapshot.decode(data)
def encode_SnapshotMessage(f): return SnapshotMessage.encode(f)
def decode_SnapshotMessage(data): return SnapshotMessage.decode(data)
def encode_WitnessRequest(f): return WitnessRequest.encode(f)
def decode_WitnessRequest(data): return WitnessRequest.decode(data)
def encode_WitnessStart(f): return WitnessStart.encode(f)
def decode_WitnessStart(data): return WitnessStart.decode(data)
def encode_GovSignatures(f): return GovSignatures.encode(f)
def decode_GovSignatures(data): return GovSignatures.decode(data)
def encode_ManifestMessage(f): return ManifestMessage.encode(f)
def decode_ManifestMessage(data): return ManifestMessage.decode(data)
def encode_PolicyMessage(f): return PolicyMessage.encode(f)
def decode_PolicyMessage(data): return PolicyMessage.decode(data)
def encode_SignedRecord(f): return SignedRecord.encode(f)
def decode_SignedRecord(data): return SignedRecord.decode(data)
def encode_SiteRegistration(f): return SiteRegistration.encode(f)
def decode_SiteRegistration(data): return SiteRegistration.decode(data)
def encode_SiteAnswer(f): return SiteAnswer.encode(f)
def decode_SiteAnswer(data): return SiteAnswer.decode(data)
def encode_WitnessWithdrawal(f): return WitnessWithdrawal.encode(f)
def decode_WitnessWithdrawal(data): return WitnessWithdrawal.decode(data)


# 12.6, the table of fetch kinds: what whoever asked finds in `data`. 12.1: "What a fetch returns
# is decoded the same way by whoever asked for it, once it has been taken out of `data`."
# 12.6: "Kinds 2 to 6 return layer 5 structures. The `data` is that structure's bytes, header
# first, and nothing else." Kind 1 has two lengths because it returns two things.
FETCH_RETURNS = {1: "FetchKind1Data", 2: "OnlineKeyCert", 3: "SiteAnswer", 4: "PolicyMessage",
                 5: "SnapshotMessage", 6: "ManifestMessage"}


def decode_fetch_data(kind, data):
    """What whoever asked does with the `data` of a fetch, by the `kind` it asked for (12.6)."""
    if kind not in FETCH_RETURNS:
        raise ValueError("no such fetch kind")
    return CODECS[FETCH_RETURNS[kind]][1](data)


# --------------------------------------------------------------------------
# Derivations. Each is one formula of the text.
# --------------------------------------------------------------------------

# 6.2
def commitment(s, centre_id, enrol_id):
    """C = MAC(s, "MC1 commit" || centre_id || enrol_id)"""
    return MAC(s, lbl("MC1 commit") + u16(centre_id) + enrol_id)


# 6.4
def AK_device(s, centre_id, enrol_id):
    """AK = Derive(s, "MC1 activate" || centre_id || enrol_id, 32)"""
    return Derive(s, lbl("MC1 activate") + u16(centre_id) + enrol_id, 32)


def act_tag1(AK, preceding):
    """tag1 = MAC(AK, "MC1 act1" || all preceding bytes). Device and site activation both."""
    return MAC(AK, lbl("MC1 act1") + preceding)


def act_tag2(AK, T):
    """tag2 = MAC(AK, "MC1 act2" || T), T = request || response without tag2."""
    return MAC(AK, lbl("MC1 act2") + T)


def act_transcript(request, response):
    """T = ActivateRequest || ActivateResponse without tag2 (tag2 is the last 32 bytes)."""
    return request + response[:-32]


def CK_0(s, T):
    """CK_0 = Derive(s, "MC1 chain" || H(T), 32)"""
    return Derive(s, lbl("MC1 chain") + H(T), 32)


# 6.5
def revoke_commit(r):
    """revoke_commit = H("MC1 revoke" || r)[0..32]"""
    return H(lbl("MC1 revoke") + r)[:32]


# 6.6
def add_tag1(AK, centre_id, account_id, n, preceding):
    """tag1 = MAC(AK, "MC1 add1" || centre_id || account_id || n || AddRequest without tag1).
    `preceding` is "the 51 bytes of the request payload before it"."""
    return MAC(AK, lbl("MC1 add1") + u16(centre_id) + account_id + u64(n) + preceding)


def T_add(centre_id, account_id, n, add_request, add_response_without_tag2):
    """T_add = "MC1 add" || centre_id || account_id || n || AddRequest || AddResponse without tag2.
    AddRequest is the 83-byte payload; the last part is "the 106 bytes of the response payload
    before `tag2`". Neither includes `req_type`, a length prefix or padding."""
    return lbl("MC1 add") + u16(centre_id) + account_id + u64(n) + add_request + add_response_without_tag2


def add_tag2(AK, t_add):
    """tag2 = MAC(AK, "MC1 add2" || T_add)"""
    return MAC(AK, lbl("MC1 add2") + t_add)


def add_chain_key(t_add, account_id, CK_r, enrol_id, s):
    """CK_{n+1} = Combine( T_add, [ (1, account_id, CK_r), (2, enrol_id, s) ] ),
    CK_r = Derive(CK_n, "MC1 ratchet", 32), which is ratchet() below."""
    return Combine(t_add, [(tag(1, account_id), CK_r), (tag(2, enrol_id), s)])


# 6.8
def K_req(CK_n):
    return Derive(CK_n, lbl("MC1 req"), 32)


def K_resp(CK_n):
    return Derive(CK_n, lbl("MC1 resp"), 32)


def ratchet(CK_n):
    """CK_{n+1} = Derive(CK_n, "MC1 ratchet", 32) (6.8). In an exchange that adds a component
    this value is CK_r, an input to the combination of 6.6, and not the next chain key."""
    return Derive(CK_n, lbl("MC1 ratchet"), 32)


def seal_exchange(type_, CK_n, centre_id, account_id, n, body):
    """Request = head || Seal(K_req, Z12, head, body); Response the same under K_resp.
    12.1: "Associated data is the head", every byte before the length prefix of the sealed
    part, "and the prefix is not part of it". 12.6: the first 32 bytes."""
    if type_ not in (0x10, 0x11):
        raise ValueError("an exchange is type 0x10 or 0x11")
    head = exchange_head(type_, centre_id, account_id, n)
    key = K_req(CK_n) if type_ == 0x10 else K_resp(CK_n)
    sealed = Seal(key, Z12, head, body)
    return _enc_exchange(type_, {"centre_id": centre_id, "account_id": account_id, "n": n, "sealed": sealed})


def open_exchange(type_, CK_n, data):
    f = _dec_exchange(type_, data)
    head = exchange_head(type_, f["centre_id"], f["account_id"], f["n"])
    key = K_req(CK_n) if type_ == 0x10 else K_resp(CK_n)
    return Open(key, Z12, head, f["sealed"])


# 6.9 and 12.9
def site_id(service_name: bytes):
    """site_id = H("MC1 site" || service_name)[0..16]. The caller canonicalises the name."""
    return H(lbl("MC1 site") + service_name)[:16]


def introducer_id(sig_alg, public_key):
    """introducer_id = H("MC1 introducer" || sig_alg || public_key)[0..16]"""
    if len(public_key) != PK_LEN[sig_alg]:
        raise ValueError("public key length does not match sig_alg")
    return H(lbl("MC1 introducer") + u8(sig_alg) + public_key)[:16]


def cert_id(certificate):
    """cert_id = H("MC1 cert" || certificate bytes)[0..16]. 12.9: "the whole OnlineKeyCert,
    signature included"; 12.10: "`cert_id` is taken over all 29,863 bytes"."""
    return H(lbl("MC1 cert") + certificate)[:16]


def identity_hash(sig_alg, public_key):
    """identity_hash = H("MC1 identity" || sig_alg || public_key)[0..32]. A site's identity key is
    `sig_alg` 1 and 64 bytes (12.10). The `identity_hash` and `pending` of a SiteEntry, and the
    `pending` of a Withdrawal and of a notice, are this value (12.10)."""
    if len(public_key) != PK_LEN[sig_alg]:
        raise ValueError("public key length does not match sig_alg")
    return H(lbl("MC1 identity") + u8(sig_alg) + public_key)[:32]


# 6.10
def site_comp_signed_message(preceding):
    """What the online key signs in a SiteComponentRequest: "MC1 site comp" || all preceding bytes."""
    return lbl("MC1 site comp") + preceding


def AK_site(sk, centre_id, site_id_, component_id):
    """AK = Derive(sk, "MC1 site activate" || centre_id || site_id || component_id, 32)"""
    return Derive(sk, lbl("MC1 site activate") + u16(centre_id) + site_id_ + component_id, 32)


def site_auth(SC_E, preceding):
    """site_auth = MAC(Derive(SC_E, "MC1 site auth", 32), every byte before site_auth)"""
    return MAC(Derive(SC_E, lbl("MC1 site auth"), 32), preceding)


def SC_first(sk, T):
    """First component: SC at E_eff = Derive(sk, "MC1 site chain" || H(T), 32)"""
    return Derive(sk, lbl("MC1 site chain") + H(T), 32)


def SC_step(SC_E):
    """SC_{E+1} = Derive(SC_E, "MC1 site epoch", 32)"""
    return Derive(SC_E, lbl("MC1 site epoch"), 32)


def TK(SC_E, g):
    """TK_E = Derive(SC_E, "MC1 ticket" || g, 32), g a u32 (5.1)."""
    return Derive(SC_E, lbl("MC1 ticket") + u32(g), 32)


def site_mix(SC_E, component_id):
    """m = Derive(SC_E, "MC1 site mix" || component_id, 32)"""
    return Derive(SC_E, lbl("MC1 site mix") + component_id, 32)


def SC_later(T, site_id_, m, component_id, sk):
    """Later component: SC at E_eff = Combine( T, [ (10, site_id, m), (3, component_id, sk) ] )"""
    return Combine(T, [(tag(10, site_id_), m), (tag(3, component_id), sk)])


# 7.3
def K_tkt(TK_E, ticket_id):
    """K_tkt = Derive(TK_E, "MC1 tkt" || ticket_id, 32)"""
    return Derive(TK_E, lbl("MC1 tkt") + ticket_id, 32)


def seal_ticket_bytes(TK_E, ticket_head, ticket_body):
    """Ticket = TicketHead || Seal(K_tkt, Z12, TicketHead, TicketBody), from the two byte strings."""
    if len(ticket_head) != 48 or len(ticket_body) != 92:
        raise ValueError("TicketHead is 48 bytes and TicketBody is 92")
    return ticket_head + Seal(K_tkt(TK_E, ticket_head[32:48]), Z12, ticket_head, ticket_body)


def seal_ticket(TK_E, head_fields, body_fields):
    return seal_ticket_bytes(TK_E, TicketHead.encode(head_fields), TicketBody.encode(body_fields))


def open_ticket(TK_E, ticket):
    f = Ticket.decode(ticket)
    return TicketBody.decode(Open(K_tkt(TK_E, f["ticket_id"]), Z12, ticket[:48], f["sealed"]))


# 7.4
def ctx_pair(site_id_, bind, profile, mode, identity_hash_, centre_ids, tickets, hybrid_flag, kex_bit):
    """ctx_pair = "MC1 pair" || site_id || bind || profile || mode || identity_hash
                  || count || centre_ids in ascending order || H(tickets) || hybrid_flag || kex_bit
    `tickets` is the count * 156 ticket bytes exactly as FcHead carries them (12.7). Field
    widths are those of 5.1: one byte for profile, mode, count, hybrid_flag, kex_bit; u16 per centre_id."""
    ids = sorted(centre_ids)
    if len(tickets) != 156 * len(ids):
        raise ValueError("tickets is count * 156 bytes")
    return (lbl("MC1 pair") + site_id_ + bind + u8(profile) + u8(mode) + identity_hash_ + u8(len(ids))
            + b"".join(u16(c) for c in ids) + H(tickets) + u8(hybrid_flag) + u8(kex_bit))


def K_c(ctx, contributions):
    """K_c = Combine( ctx_pair, [ (4, centre_id, k_c) for each centre, ascending ] ).
    contributions is a list of (centre_id, k_c). The id is centre_id right-aligned in 16 bytes."""
    cs = sorted(contributions, key=lambda c: c[0])
    return Combine(ctx, [(tag(4, bytes(14) + u16(c)), k) for c, k in cs])


def K_fc_req(K_c_):
    return Derive(K_c_, lbl("MC1 fc req"), 32)


def K_0_symmetric(K_c_):
    """K_0 = K_c in symmetric-only mode."""
    return K_c_


def K_0_hybrid(ctx, device_share, site_share, bind, K_c_, y_x, y_m):
    """K_0 = Combine( ctx_pair || device_share || site_share,
                      [ (8, bind[0..16], K_c), (5, 0, y_x), (9, 0, y_m) ] )"""
    if y_x == bytes(32):
        raise ValueError("a party MUST reject an all-zero X25519 output (5.6)")
    return Combine(ctx + device_share + site_share,
                   [(tag(8, bind[:16]), K_c_), (tag(5, bytes(16)), y_x), (tag(9, bytes(16)), y_m)])


def K_fc_resp(K_0):
    """K_fc_resp = Derive(K_0, "MC1 fc resp", 32)"""
    return Derive(K_0, lbl("MC1 fc resp"), 32)


def PK_0(K_0, pairing_id, AR):
    """PK_0 = Derive(K_0, "MC1 pair chain" || pairing_id || H(AR), 32)"""
    return Derive(K_0, lbl("MC1 pair chain") + pairing_id + H(AR), 32)


# 7.5
def seal_first_contact(K_fc_req_, fc_head, plaintext):
    """FirstContact = FcHead || Seal(K_fc_req, Z12, FcHead, device_policy || refresh_of || base || ar_hash)"""
    if len(plaintext) != 62:
        raise ValueError("the sealed part of a FirstContact is 62 bytes before sealing")
    return fc_head + Seal(K_fc_req_, Z12, fc_head, plaintext)


def open_first_contact(K_fc_req_, data):
    decode_FirstContact(data)
    return FcPlaintext.decode(Open(K_fc_req_, Z12, data[:-78], data[-78:]))


def seal_AR(K_fc_resp_, fc_resp_head, AR):
    """Seal(K_fc_resp, Z12, FcRespHead, AR). 12.1: the head of a FirstContactResponse is every
    byte before the length prefix of the sealed part, and the prefix is not part of it."""
    return Seal(K_fc_resp_, Z12, fc_resp_head, AR)


def open_AR(K_fc_resp_, fc_resp_head, sealed_AR):
    return Open(K_fc_resp_, Z12, fc_resp_head, sealed_AR)


def fc_signed_message(fc_resp_head, AR):
    """What the online key signs: "MC1 fc sig" || FcRespHead || H(AR)"""
    return lbl("MC1 fc sig") + fc_resp_head + H(AR)


# 8.2
def sid(PK):
    """sid_i = Derive(PK_i, "MC1 session id", 16)"""
    return Derive(PK, lbl("MC1 session id"), 16)


def session_S(session_open, site_nonce, pairing_id, PK):
    """S = Combine( SessionOpen || site_nonce, [ (6, pairing_id, PK_i) ] )"""
    return Combine(session_open + site_nonce, [(tag(6, pairing_id), PK)])


def K_acc(S):
    return Derive(S, lbl("MC1 accept key"), 32)


def K_d2s(S):
    return Derive(S, lbl("MC1 d2s"), 32)


def K_s2d(S):
    return Derive(S, lbl("MC1 s2d"), 32)


def sess_id(S):
    return Derive(S, lbl("MC1 sess id"), 16)


def accept_tag(K_acc_, session_open, site_nonce):
    """MAC(K_acc, "MC1 accept" || SessionOpen || site_nonce)"""
    return MAC(K_acc_, lbl("MC1 accept") + session_open + site_nonce)


def record_nonce(seq):
    """0x00000000 || seq"""
    return bytes(4) + u64(seq)


def seal_record(K_dir, sess_id_, seq, content):
    """Record = RecordHead || Seal(K_dir, 0x00000000 || seq, RecordHead, type || payload).
    12.8: "The head, and the associated data, is the first 30 bytes." The u16 length prefix
    is not part of it (12.1)."""
    head = record_head(sess_id_, seq)
    return encode_Record({"sess_id": sess_id_, "seq": seq,
                          "sealed": Seal(K_dir, record_nonce(seq), head, content)})


def open_record(K_dir, data):
    f = decode_Record(data)
    return Open(K_dir, record_nonce(f["seq"]), record_head(f["sess_id"], f["seq"]), f["sealed"])


# 8.3
def advance(PK, pairing_id, i_next):
    """PK_{i+1} = Derive(PK_i, "MC1 advance" || pairing_id || u64(i+1), 32)"""
    return Derive(PK, lbl("MC1 advance") + pairing_id + u64(i_next), 32)


# 8.4
def refresh_root(K_c_):
    """R' = Derive(K_c', "MC1 refresh root", 32)"""
    return Derive(K_c_, lbl("MC1 refresh root"), 32)


def refresh_key(pairing_id, i_next, first_contact, AR, PK, R):
    """PK_{i+1} = Combine( "MC1 refresh" || pairing_id || u64(i+1) || H(FirstContact') || H(AR'),
                           [ (6, pairing_id, PK_i), (7, pairing_id, R') ] )"""
    ctx = lbl("MC1 refresh") + pairing_id + u64(i_next) + H(first_contact) + H(AR)
    return Combine(ctx, [(tag(6, pairing_id), PK), (tag(7, pairing_id), R)])


def ar_hash(AR):
    """The first 32 bytes of H(AR')"""
    return H(AR)[:32]


# 8.6, 8.7
def epsk(PK):
    return Derive(PK, lbl("MC1 tls psk"), 32)


def wg_psk(PK):
    return Derive(PK, lbl("MC1 wg psk"), 32)


def cb(S):
    return Derive(S, lbl("MC1 channel binding"), 32)


# 12.10: what each signature of layer 5 covers. "Every signature is `Sign(sk, label || bytes)` as
# section 5.2 defines `Sign`, with the label length-prefixed (12.9). The table gives the label
# and the bytes for each object." Each helper returns `label || bytes`, the message `m` of
# `Sign(sk, m)`. "`H(x)` of a structure is `H` over all of its bytes, header included."

def _whole(data, n, what):
    if len(data) != n:
        raise ValueError("%s is %d bytes" % (what, n))
    return bytes(data)


def signed_Manifest(manifest):
    """ "MC1 manifest" || the whole Manifest. Signed by "a threshold of the governance keys of the
    manifest before"; "The first manifest is signed by its own keys"."""
    return lbl("MC1 manifest") + manifest


def signed_PolicyTable(policy_table):
    """ "MC1 policy" || the whole PolicyTable"""
    return lbl("MC1 policy") + policy_table


def signed_Snapshot(snapshot):
    """ "MC1 snapshot" || the whole Snapshot, 292 bytes"""
    return lbl("MC1 snapshot") + _whole(snapshot, 292, "a Snapshot")


def signed_SiteRecord(site_record):
    """ "MC1 site record" || the whole SiteRecord"""
    return lbl("MC1 site record") + site_record


def signed_OnlineKeyCert(preceding):
    """ "MC1 online cert" || its first 71 bytes: every byte before the signature"""
    return lbl("MC1 online cert") + _whole(preceding, 71, "an OnlineKeyCert before its signature")


def signed_OperatorGrant(preceding):
    """ "MC1 operator" || its first 56 bytes"""
    return lbl("MC1 operator") + _whole(preceding, 56, "an OperatorGrant before its signature")


def signed_Withdrawal(preceding):
    """ "MC1 withdraw" || its first 126 bytes"""
    return lbl("MC1 withdraw") + _whole(preceding, 126, "a Withdrawal before its signature")


def signed_WitnessSignature(manifest, snapshot):
    """ "MC1 witness" || H(Manifest) || Snapshot: "`H(Manifest)` of the manifest the witness
    holds, then the `Snapshot`". The witness's own `witness_id` is not under its signature."""
    return lbl("MC1 witness") + H(manifest) + _whole(snapshot, 292, "a Snapshot")


def signed_WitnessSeal(manifest, centre_id, seq, head, more):
    """ "MC1 seal" || H(Manifest it is addressed to) || centre_id || seq || head || H(more).

    12.10: "`H(more)` is over the bytes of that `SealMore`, without the length before them." """
    return (lbl("MC1 seal") + H(manifest) + u16(centre_id) + u64(seq) + _whole(head, 64, "a head")
            + H(more))


# 12.11: the tree.

def leaf_hash(registry, key, value):
    """leaf hash = H("MC1 leaf" || registry || key || value). "The leaf hash runs the three fields
    together with no lengths": `registry` is one byte, and `value` has no length before it."""
    return H(lbl("MC1 leaf") + u8(registry) + key + value)


def node_hash(left, right):
    """node hash = H("MC1 node" || left || right)"""
    return H(lbl("MC1 node") + _whole(left, 64, "a hash") + _whole(right, 64, "a hash"))


def _split(n):
    """k, "the largest power of two less than n". Less, and not equal: for 8 leaves it is 4."""
    k = 1
    while 2 * k < n:
        k *= 2
    return k


def tree_root(hashes):
    """root(1 hash) = that hash; root(n hashes) = node hash( root(first k), root(the rest) )."""
    n = len(hashes)
    if n == 0:
        raise ValueError("a tree has at least one leaf")
    if n == 1:
        return hashes[0]
    k = _split(n)
    return node_hash(tree_root(hashes[:k]), tree_root(hashes[k:]))


def path_length(index, n):
    """The length of the path of leaf `index` among `n` leaves. 12.11: "The shape of the tree
    follows from `n`, so the length of a leaf's path does too." """
    if not 0 <= index < n:
        raise ValueError("index is not below n")
    length = 0
    while n > 1:
        k = _split(n)
        index, n = (index, k) if index < k else (index - k, n - k)
        length += 1
    return length


def tree_path(hashes, index):
    """The path of leaf `index`, a list of hashes. 12.11: "A path is the sibling hashes from a
    leaf to the root, lowest first." """
    n = len(hashes)
    if not 0 <= index < n:
        raise ValueError("index is not below n")
    if n == 1:
        return []
    k = _split(n)
    if index < k:
        return tree_path(hashes[:k], index) + [tree_root(hashes[k:])]
    return tree_path(hashes[k:], index - k) + [tree_root(hashes[:k])]


def root_from_path(leaf, index, n, path):
    """The root that a leaf hash, its index, the count of leaves `n` and its path give (12.11).
    This is processing (10.4): a decoder "does not check a path". A path of the wrong length for
    `n` fits no tree and is an error here."""
    if len(path) != path_length(index, n):
        raise ValueError("the length of a leaf's path follows from n")
    sides = []                          # from the root down: is the leaf in the first k?
    while n > 1:
        k = _split(n)
        sides.append(index < k)
        index, n = (index, k) if index < k else (index - k, n - k)
    h = leaf
    for sibling, first in zip(path, reversed(sides)):
        h = node_hash(h, sibling) if first else node_hash(sibling, h)
    return h


def root_of_leaves(leaves):
    """The root of a list of leaves, each `{"registry", "key", "value"}`, in the order given."""
    return tree_root([leaf_hash(x["registry"], x["key"], x["value"]) for x in leaves])


def root_from_leaf(leaf, index, n, path):
    """The root from one leaf `{"registry", "key", "value"}`, its index, `n` and its path."""
    return root_from_path(leaf_hash(leaf["registry"], leaf["key"], leaf["value"]), index, n, path)


# --------------------------------------------------------------------------
# Registries used by the vector file
# --------------------------------------------------------------------------

CODECS = {
    "QrPayload": (encode_QrPayload, decode_QrPayload),
    "QrPayloadText": (encode_QrPayloadText, decode_QrPayloadText),
    "IssueRecord": (encode_IssueRecord, decode_IssueRecord),
    "ActivateRequest": (encode_ActivateRequest, decode_ActivateRequest),
    "ActivateResponse": (encode_ActivateResponse, decode_ActivateResponse),
    "ComponentRecord": (encode_ComponentRecord, decode_ComponentRecord),
    "SiteActivateRequest": (encode_SiteActivateRequest, decode_SiteActivateRequest),
    "SiteActivateResponse": (encode_SiteActivateResponse, decode_SiteActivateResponse),
    "SiteComponentRecord": (encode_SiteComponentRecord, decode_SiteComponentRecord),
    "SiteComponentRequest": (encode_SiteComponentRequest, decode_SiteComponentRequest),
    "RevokeRequest": (encode_RevokeRequest, decode_RevokeRequest),
    "ExchangeRequest": (encode_ExchangeRequest, decode_ExchangeRequest),
    "ExchangeResponse": (encode_ExchangeResponse, decode_ExchangeResponse),
    "Ticket": (encode_Ticket, decode_Ticket),
    "FirstContact": (encode_FirstContact, decode_FirstContact),
    "FirstContactResponse": (lambda f, hybrid_flag: _fcr_encode(f, hybrid_flag), decode_FirstContactResponse),
    "SiteComponentReply": (encode_SiteComponentReply, decode_SiteComponentReply),
    "ComponentRequest": (encode_ComponentRequest, decode_ComponentRequest),
    "ComponentReply": (encode_ComponentReply, decode_ComponentReply),
    "Refused": (encode_Refused, decode_Refused),
    "AssuranceRecord": (encode_AssuranceRecord, decode_AssuranceRecord),
    "SessionOpen": (encode_SessionOpen, decode_SessionOpen),
    "SessionAccept": (encode_SessionAccept, decode_SessionAccept),
    "Record": (encode_Record, decode_Record),
    "PskIdentity": (encode_PskIdentity, decode_PskIdentity),
    # layer 5 (12.10 and 12.11)
    "Manifest": (encode_Manifest, decode_Manifest),
    "PolicyTable": (encode_PolicyTable, decode_PolicyTable),
    "Snapshot": (encode_Snapshot, decode_Snapshot),
    "SiteRecord": (encode_SiteRecord, decode_SiteRecord),
    "OnlineKeyCert": (encode_OnlineKeyCert, decode_OnlineKeyCert),
    "OperatorGrant": (encode_OperatorGrant, decode_OperatorGrant),
    "Withdrawal": (encode_Withdrawal, decode_Withdrawal),
    "WitnessSignature": (encode_WitnessSignature, decode_WitnessSignature),
    "WitnessSeal": (encode_WitnessSeal, decode_WitnessSeal),
    "Proof": (encode_Proof, decode_Proof),
    "SnapshotMessage": (encode_SnapshotMessage, decode_SnapshotMessage),
    "WitnessRequest": (encode_WitnessRequest, decode_WitnessRequest),
    "WitnessStart": (encode_WitnessStart, decode_WitnessStart),
    "SignedRecord": (encode_SignedRecord, decode_SignedRecord),
    "SiteRegistration": (encode_SiteRegistration, decode_SiteRegistration),
    "ManifestMessage": (encode_ManifestMessage, decode_ManifestMessage),
    "PolicyMessage": (encode_PolicyMessage, decode_PolicyMessage),
    "SiteAnswer": (encode_SiteAnswer, decode_SiteAnswer),
    "WitnessWithdrawal": (encode_WitnessWithdrawal, decode_WitnessWithdrawal),
    # 12.2: "have no header and no type. Each is read only inside a structure that has one."
    "SiteEntry": (encode_SiteEntry, decode_SiteEntry),
    "SealMore": (encode_SealMore, decode_SealMore),
    "Leaf": (encode_Leaf, decode_Leaf),
    "Leaves": (encode_Leaves, decode_Leaves),
    "ProofLeaf": (encode_ProofLeaf, decode_ProofLeaf),
    "ShownSnapshot": (encode_ShownSnapshot, decode_ShownSnapshot),
    "GovSignatures": (encode_GovSignatures, decode_GovSignatures),
    # structures without a header
    "LegClaim": (encode_LegClaim, decode_LegClaim),
    "request_body": (encode_request_body, decode_request_body),
    "response_body": (lambda f, req_type: encode_response_body(f, req_type),
                      lambda d, req_type: decode_response_body(d, req_type)),
    "request_payload": (lambda f, req_type: encode_request_payload(req_type, f),
                        lambda d, req_type: decode_request_payload(req_type, d)),
    "response_payload": (lambda f, req_type: encode_response_payload(req_type, f),
                         lambda d, req_type: decode_response_payload(req_type, d)),
    "FetchKind1Data": (encode_FetchKind1Data, decode_FetchKind1Data),
    "TicketBody": (encode_TicketBody, decode_TicketBody),
    "FcPlaintext": (encode_FcPlaintext, decode_FcPlaintext),
    "record_content": (encode_record_content, decode_record_content),
}


def _fcr_encode(f, hybrid_flag):
    _ck(("site_share" in f) == (hybrid_flag == 1), "site_share is present when the request's hybrid_flag is 1")
    return encode_FirstContactResponse(f)


DERIVATIONS = {
    "label": lambda ascii: lbl(ascii.decode("ascii")),
    "H": lambda x: H(x),
    "MAC": lambda k, x: MAC(k, x),
    "Derive": lambda k, info, L: Derive(k, info, L),
    "Seal": lambda k, n, aad, pt: Seal(k, n, aad, pt),
    "Combine": lambda ctx, inputs: Combine(ctx, [(tag(i["kind"], i["id"]), i["k"]) for i in inputs]),
    "Combine.T": lambda ctx, inputs: combine_T(ctx, [tag(i["kind"], i["id"]) for i in inputs]),
    "Combine.B": lambda ctx, inputs: combine_B(ctx, [(tag(i["kind"], i["id"]), i["k"]) for i in inputs]),
    "Combine.prk": lambda ctx, inputs: combine_prk(ctx, [(tag(i["kind"], i["id"]), i["k"]) for i in inputs]),
    "C": lambda s, centre_id, enrol_id: commitment(s, centre_id, enrol_id),
    "check": lambda preceding: qr_check(preceding),
    "AK": lambda s, centre_id, enrol_id: AK_device(s, centre_id, enrol_id),
    "tag1": lambda AK, preceding: act_tag1(AK, preceding),
    "tag2": lambda AK, T: act_tag2(AK, T),
    "CK_0": lambda s, T: CK_0(s, T),
    "revoke_commit": lambda r: revoke_commit(r),
    "add.tag1": lambda AK, centre_id, account_id, n, preceding: add_tag1(AK, centre_id, account_id, n, preceding),
    "T_add": lambda centre_id, account_id, n, AddRequest, AddResponse_without_tag2:
        T_add(centre_id, account_id, n, AddRequest, AddResponse_without_tag2),
    "add.tag2": lambda AK, T_add: add_tag2(AK, T_add),
    "add.CK": lambda T_add, account_id, CK_r, enrol_id, s: add_chain_key(T_add, account_id, CK_r, enrol_id, s),
    "K_req": lambda CK_n: K_req(CK_n),
    "K_resp": lambda CK_n: K_resp(CK_n),
    "ratchet": lambda CK_n: ratchet(CK_n),
    "ExchangeRequest.sealed": lambda CK_n, centre_id, account_id, n, body:
        seal_exchange(0x10, CK_n, centre_id, account_id, n, body),
    "ExchangeResponse.sealed": lambda CK_n, centre_id, account_id, n, body:
        seal_exchange(0x11, CK_n, centre_id, account_id, n, body),
    "site_id": lambda service_name: site_id(service_name),
    "introducer_id": lambda sig_alg, public_key: introducer_id(sig_alg, public_key),
    "cert_id": lambda certificate: cert_id(certificate),
    "identity_hash": lambda sig_alg, public_key: identity_hash(sig_alg, public_key),
    "site.comp_signed_message": lambda preceding: site_comp_signed_message(preceding),
    "site.AK": lambda sk, centre_id, site_id, component_id: AK_site(sk, centre_id, site_id, component_id),
    "site.site_auth": lambda SC_E, preceding: site_auth(SC_E, preceding),
    "site.tag1": lambda AK, preceding: act_tag1(AK, preceding),
    "site.tag2": lambda AK, T: act_tag2(AK, T),
    "site.SC_first": lambda sk, T: SC_first(sk, T),
    "site.SC_step": lambda SC_E: SC_step(SC_E),
    "site.TK_E": lambda SC_E, g: TK(SC_E, g),
    "site.m": lambda SC_E, component_id: site_mix(SC_E, component_id),
    "site.SC_later": lambda T, site_id, m, component_id, sk: SC_later(T, site_id, m, component_id, sk),
    "K_tkt": lambda TK_E, ticket_id: K_tkt(TK_E, ticket_id),
    "Ticket.sealed": lambda TK_E, TicketHead, TicketBody: seal_ticket_bytes(TK_E, TicketHead, TicketBody),
    "ctx_pair": lambda site_id, bind, profile, mode, identity_hash, centre_ids, tickets, hybrid_flag, kex_bit:
        ctx_pair(site_id, bind, profile, mode, identity_hash, centre_ids, tickets, hybrid_flag, kex_bit),
    "K_c": lambda ctx_pair, contributions: K_c(ctx_pair, [(c["centre_id"], c["k_c"]) for c in contributions]),
    "K_fc_req": lambda K_c: K_fc_req(K_c),
    "FirstContact.sealed": lambda K_fc_req, FcHead, plaintext: seal_first_contact(K_fc_req, FcHead, plaintext),
    "K_0.symmetric": lambda K_c: K_0_symmetric(K_c),
    "K_0.hybrid": lambda ctx_pair, device_share, site_share, bind, K_c, y_x, y_m:
        K_0_hybrid(ctx_pair, device_share, site_share, bind, K_c, y_x, y_m),
    "K_fc_resp": lambda K_0: K_fc_resp(K_0),
    "PK_0": lambda K_0, pairing_id, AR: PK_0(K_0, pairing_id, AR),
    "sealed_AR": lambda K_fc_resp, FcRespHead, AR: seal_AR(K_fc_resp, FcRespHead, AR),
    "fc.signed_message": lambda FcRespHead, AR: fc_signed_message(FcRespHead, AR),
    "sid": lambda PK: sid(PK),
    "S": lambda SessionOpen, site_nonce, pairing_id, PK: session_S(SessionOpen, site_nonce, pairing_id, PK),
    "K_acc": lambda S: K_acc(S),
    "K_d2s": lambda S: K_d2s(S),
    "K_s2d": lambda S: K_s2d(S),
    "sess_id": lambda S: sess_id(S),
    "accept.tag": lambda K_acc, SessionOpen, site_nonce: accept_tag(K_acc, SessionOpen, site_nonce),
    "record.nonce": lambda seq: record_nonce(seq),
    "Record.sealed": lambda K_dir, sess_id, seq, content: seal_record(K_dir, sess_id, seq, content),
    "advance": lambda PK, pairing_id, i_next: advance(PK, pairing_id, i_next),
    "refresh.root": lambda K_c: refresh_root(K_c),
    "refresh.PK": lambda pairing_id, i_next, FirstContact, AR, PK, R:
        refresh_key(pairing_id, i_next, FirstContact, AR, PK, R),
    "ar_hash": lambda AR: ar_hash(AR),
    "epsk": lambda PK: epsk(PK),
    "wg_psk": lambda PK: wg_psk(PK),
    "cb": lambda S: cb(S),
    # 12.10: what each signature of layer 5 covers, label and bytes
    "signed.Manifest": lambda Manifest: signed_Manifest(Manifest),
    "signed.PolicyTable": lambda PolicyTable: signed_PolicyTable(PolicyTable),
    "signed.Snapshot": lambda Snapshot: signed_Snapshot(Snapshot),
    "signed.SiteRecord": lambda SiteRecord: signed_SiteRecord(SiteRecord),
    "signed.OnlineKeyCert": lambda preceding: signed_OnlineKeyCert(preceding),
    "signed.OperatorGrant": lambda preceding: signed_OperatorGrant(preceding),
    "signed.Withdrawal": lambda preceding: signed_Withdrawal(preceding),
    "signed.WitnessSignature": lambda Manifest, Snapshot: signed_WitnessSignature(Manifest, Snapshot),
    "signed.WitnessSeal": lambda Manifest, centre_id, seq, head, more: signed_WitnessSeal(Manifest, centre_id, seq, head, more),
    # 12.11: the tree
    "tree.leaf_hash": lambda registry, key, value: leaf_hash(registry, key, value),
    "tree.node_hash": lambda left, right: node_hash(left, right),
    "tree.root": lambda leaves: root_of_leaves(leaves),
    "tree.root_from_path": lambda registry, key, value, index, n, siblings: root_from_leaf(
        {"registry": registry, "key": key, "value": value}, index, n, [s["sibling"] for s in siblings]),
}


# --------------------------------------------------------------------------
# Vector generation. No randomness and no clock.
# --------------------------------------------------------------------------

class Stream:
    """Block i is SHA-512("wire-vectors" || u32(i)), i from 0. take(n) concatenates
    ceil(n / 64) fresh blocks and returns the first n bytes; the rest is discarded."""

    def __init__(self):
        self.i = 0

    def take(self, n):
        out = b""
        while len(out) < n:
            out += hashlib.sha512(b"wire-vectors" + self.i.to_bytes(4, "big")).digest()
            self.i += 1
        return out[:n]


def to_json(v):
    if isinstance(v, (bytes, bytearray)):
        return bytes(v).hex()
    if isinstance(v, dict):
        return {k: to_json(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [to_json(x) for x in v]
    return v


def from_json(v):
    if isinstance(v, str):
        return bytes.fromhex(v)
    if isinstance(v, dict):
        return {k: from_json(x) for k, x in v.items()}
    if isinstance(v, list):
        return [from_json(x) for x in v]
    return v


def build():
    rnd = Stream().take
    structures, derivations, rejects, accepts = [], [], [], []
    smallest = {}

    def S(name, case, fields, **context):
        enc, dec = CODECS[name]
        data = enc(fields, **context)
        assert dec(data, **context) == fields, (name, case)
        e = {"name": name, "case": case}
        if context:
            e["context"] = context
        e["fields"] = fields
        e["hex"] = data
        structures.append(e)
        if name not in smallest or len(data) < len(smallest[name][0]):
            smallest[name] = (data, context)
        return data

    def D(name, section, _note=None, **inputs):
        out = DERIVATIONS[name](**inputs)
        e = {"name": name, "section": section}
        if _note:
            e["note"] = _note
        e["inputs"] = inputs
        e["output"] = out
        derivations.append(e)
        return out

    def X(name, why, data, expect=None, firm=True, **context):
        try:
            CODECS[name][1](data, **context)
        except Malformed as exc:
            assert expect is None or expect in str(exc), (name, why, str(exc))
        else:
            raise AssertionError("not rejected: %s: %s" % (name, why))
        e = {"name": name, "why": why, "firm": firm}
        if context:
            e["context"] = context
        e["hex"] = data
        rejects.append(e)

    def A(name, why, data, **context):
        enc, dec = CODECS[name]
        assert enc(dec(data, **context), **context) == data, (name, why)
        e = {"name": name, "why": why}
        if context:
            e["context"] = context
        e["hex"] = data
        accepts.append(e)

    def put(b, off, raw):
        assert off + len(raw) <= len(b)
        return b[:off] + raw + b[off + len(raw):]

    T0 = 1795824000                 # 2026-11-28 00:00:00 UTC
    DAY, EPOCH = T0 // 86400, T0 // 3600
    Z16, Z32 = bytes(16), bytes(32)
    C1, C2 = 1, 2                   # two centres

    # ---- 5.1, 5.2, 5.3 ---------------------------------------------------
    D("label", "5.1", ascii=b"MC1 chain")
    D("label", "5.1", ascii=b"MC1 channel binding")
    D("H", "5.2", x=rnd(100))
    D("MAC", "5.2", k=rnd(32), x=rnd(77))
    D("Derive", "5.2", k=rnd(32), info=lbl("MC1 chain") + rnd(64), L=32)
    D("Derive", "5.2", k=rnd(32), info=rnd(10), L=64)
    D("Derive", "5.2", k=rnd(64), info=rnd(10), L=16)
    D("Seal", "5.2", k=rnd(32), n=Z12, aad=rnd(48), pt=rnd(92))
    D("Seal", "5.2", k=rnd(32), n=record_nonce(5), aad=b"", pt=rnd(1))
    one = [{"kind": 6, "id": rnd(16), "k": rnd(32)}]
    ctx = rnd(40)
    D("Combine.T", "5.3", ctx=ctx, inputs=one)
    D("Combine.B", "5.3", _note="B = T || b_1, 147 bytes", ctx=ctx, inputs=one)
    D("Combine.prk", "5.3", ctx=ctx, inputs=one)
    D("Combine", "5.3", ctx=ctx, inputs=one)
    eight = [{"kind": k, "id": rnd(16), "k": rnd(32)} for k in range(1, 9)]
    ctx = rnd(300)
    D("Combine.T", "5.3", ctx=ctx, inputs=eight)
    D("Combine.B", "5.3", _note="B = T || b_1 || ... || b_8, 721 bytes", ctx=ctx, inputs=eight)
    D("Combine.prk", "5.3", ctx=ctx, inputs=eight)
    D("Combine", "5.3", _note="n = 8, the maximum", ctx=ctx, inputs=eight)
    same_id = rnd(16)
    D("Combine", "5.3", _note="empty context; two inputs with the same id and different kinds",
      ctx=b"", inputs=[{"kind": 5, "id": same_id, "k": rnd(32)}, {"kind": 9, "id": same_id, "k": rnd(32)}])

    # ---- 12.9 identifiers ------------------------------------------------
    root_pk, intro_pk, identity_pk = rnd(64), rnd(32), rnd(64)
    root_id = D("introducer_id", "12.9", sig_alg=1, public_key=root_pk)
    intro_id = D("introducer_id", "12.9", sig_alg=2, public_key=intro_pk)
    D("introducer_id", "12.9", sig_alg=3, public_key=rnd(32))
    idh = D("identity_hash", "12.9", sig_alg=1, public_key=identity_pk)
    site = D("site_id", "6.9", _note="service_name is the ASCII of example.com", service_name=b"example.com")
    site2 = D("site_id", "6.9", _note="service_name is the ASCII of example.com:8443", service_name=b"example.com:8443")

    def online_cert(case, alg, for_site):
        f = {"site_id": for_site, "sig_alg": alg, "online_key": rnd(32), "not_before": T0 - 86400,
             "not_after": T0 + 89 * 86400, "signature": bytes(L5_SIG_LEN)}
        D("signed.OnlineKeyCert", "12.10", _note="every byte of the certificate before its signature",
          preceding=encode_OnlineKeyCert(f)[:71])
        f["signature"] = rnd(L5_SIG_LEN)
        return f, S("OnlineKeyCert", case, f)

    cert3, cert3_b = online_cert("an online key of sig_alg 3, with a life of 90 days; filler signature", 3, site)
    assert len(cert3_b) == 29863                # 12.10: "`cert_id` is taken over all 29,863 bytes"
    crt = D("cert_id", "12.9", _note="over the whole OnlineKeyCert, signature included", certificate=cert3_b)

    # ---- 12.2 the refusal --------------------------------------------------
    refused = S("Refused", "the header alone", {})

    # ---- 12.3 claims and records ----------------------------------------
    claim_d = {"level": 2, "lineages": 1, "kex_alts": 0}
    claim_s = {"level": 1, "lineages": 0, "kex_alts": 0x0002}
    S("LegClaim", "level 2", claim_d)
    S("LegClaim", "level 1 with kex_alts bit 1", claim_s)
    S("LegClaim", "level 0", {"level": 0, "lineages": 0, "kex_alts": 0})
    S("LegClaim", "level 3, bits 0 and 15", {"level": 3, "lineages": 2, "kex_alts": 0x8001})
    S("LegClaim", "level 1, every bit that 5.9 defines", {"level": 1, "lineages": 0, "kex_alts": 0x801F})
    S("LegClaim", "level 1, bits 5 to 14, which this draft does not define", {"level": 1, "lineages": 0, "kex_alts": 0x7FE0})
    S("LegClaim", "level 1, every bit", {"level": 1, "lineages": 0, "kex_alts": 0xFFFF})

    s1, enrol1 = rnd(32), rnd(16)
    R1 = {"enrol_id": enrol1, "channel": 2, "subtype": 1, "kex_bit": 255, "introducer_id": intro_id,
          "root_id": root_id, "issued_at": T0, "activated_on": DAY}
    r1_bytes = S("ComponentRecord", "optical, just in time", R1)
    net_enrol, net_s = rnd(16), rnd(32)
    R_net = {"enrol_id": net_enrol, "channel": 3, "subtype": 0, "kex_bit": 1, "introducer_id": Z16,
             "root_id": Z16, "issued_at": T0 + 5, "activated_on": DAY}
    rnet_bytes = S("ComponentRecord", "network over a hybrid exchange", R_net)
    rdir_bytes = S("ComponentRecord", "direct", {
        "enrol_id": rnd(16), "channel": 1, "subtype": 0, "kex_bit": 255, "introducer_id": rnd(16),
        "root_id": rnd(16), "issued_at": T0 + 6, "activated_on": DAY + 1})
    rxfer_bytes = S("ComponentRecord", "transfer", {
        "enrol_id": rnd(16), "channel": 4, "subtype": 0, "kex_bit": 255, "introducer_id": Z16,
        "root_id": Z16, "issued_at": 2 ** 64 - 1, "activated_on": 2 ** 32 - 1})

    # ---- 12.4 issuing ----------------------------------------------------
    def qr(case, flags, introducer, enrol, rows, text=False):
        if flags & 1:
            centres = [{"centre_id": c, "t": t, "level": level, "kex_alts": alts} for c, t, level, alts in rows]
        else:
            centres = [{"centre_id": c, "s": s} for c, s in rows]
        f = {"flags": flags, "introducer_id": introducer, "enrol_id": enrol, "count": len(rows), "centres": centres}
        f["check"] = D("check", "6.2", preceding=qr_preceding(f))
        data = S("QrPayload", case, f)
        assert len(data) == 44 + (37 if flags & 1 else 34) * len(rows)      # 12.4
        if text:
            as_text = S("QrPayloadText", "%s: %d bytes as %d characters" % (case, len(data), -(-len(data) * 4 // 3)), f)
            assert as_text == base64.urlsafe_b64encode(data).rstrip(b"=") and decode_QrPayloadText(as_text.decode("ascii")) == f
            return data, as_text
        return data

    qr1, qr1_text = qr("count 1", 0, intro_id, enrol1, [(C1, s1)], text=True)
    qr4 = qr("count 4", 0, intro_id, rnd(16), [(C1, rnd(32)), (C2, rnd(32)), (258, rnd(32)), (65534, rnd(32))])
    xfer_enrol = rnd(16)
    xfer_t1, xfer_t2 = rnd(32), rnd(32)
    qr("transfer, count 2: one enrol_id, a zero introducer_id, and for each centre one t and what the old device's records "
       "support there (6.7)", 1, Z16, xfer_enrol, [(C1, xfer_t1, 2, 0), (C2, xfer_t2, 1, 0x0002)], text=True)
    qr2, qr2_text = qr("count 2", 0, intro_id, rnd(16), [(C1, rnd(32)), (C2, rnd(32))], text=True)
    qr3, qr3_text = qr("count 3", 0, root_id, rnd(16), [(C2, rnd(32)), (258, rnd(32)), (65535, rnd(32))], text=True)
    qr("transfer, count 1, level 0 and no kex_alts", 1, Z16, rnd(16), [(C2, rnd(32), 0, 0)])
    qr("transfer, count 4, levels 0 to 3", 1, Z16, rnd(16),
       [(C1, rnd(32), 3, 0xFFFF), (C2, rnd(32), 2, 0x8001), (258, rnd(32), 1, 0x7FE0), (65534, rnd(32), 0, 0x0004)])

    def issue(case, sig_alg, introducer, channel, subtype, centres, n, first=None):
        entries, seeds = [], []
        for i in range(n):
            e, ss = (first if first and i == 0 else (rnd(16), [rnd(32) for _ in centres]))
            cs = [{"C": commitment(s, c, e)} for c, s in zip(centres, ss)]
            entries.append({"enrol_id": e, "commitments": cs})
            seeds.append(ss)
        f = {"sig_alg": sig_alg, "introducer_id": introducer, "channel": channel, "subtype": subtype,
             "expires_at": T0 + 600, "m": len(centres), "centres": [{"centre_id": c} for c in centres],
             "n": n, "entries": entries}
        return f, S("IssueRecord", case, f), seeds

    com1 = D("C", "6.2", s=s1, centre_id=C1, enrol_id=enrol1)
    ir1, ir1_bytes, ir1_seeds = issue("m 1, n 1, sig_alg 2", 2, intro_id, 2, 1, [C1], 1, first=(enrol1, [s1]))
    assert ir1["entries"][0]["commitments"][0]["C"] == com1
    ir2, ir2_bytes, ir2_seeds = issue("m 2, n 3, sig_alg 1, offline batch", 1, root_id, 2, 2, [C1, C2], 3)
    issue("m 4, n 50, sig_alg 3, direct", 3, rnd(16), 1, 0, [C1, C2, 258, 65534], 50)
    ir4, _, ir4_seeds = issue("m 1, n 10, sig_alg 2", 2, intro_id, 2, 3, [C1], 10)

    S("ComponentRequest", "centre 1", {"centre_id": C1})
    S("ComponentRequest", "centre_id 65535", {"centre_id": 65535})
    S("ComponentReply", "the network component activated below", {"enrol_id": net_enrol, "s": net_s})

    # ---- 6.4, 6.5, 12.5 device activation --------------------------------
    AK1 = D("AK", "6.4", s=s1, centre_id=C1, enrol_id=enrol1)
    r_secret = rnd(32)
    rc = D("revoke_commit", "6.5", r=r_secret)
    areq = {"centre_id": C1, "enrol_id": enrol1, "device_nonce": rnd(32), "observed_channel": 2,
            "observed_subtype": 1, "observed_kex": 255, "revoke_commit": rc, "tag1": Z32}
    areq["tag1"] = D("tag1", "6.4", AK=AK1, preceding=encode_ActivateRequest(areq)[:-32])
    areq_bytes = S("ActivateRequest", "optical", areq)
    account = rnd(16)
    aresp = {"account_id": account, "centre_nonce": rnd(32), "R": R1, "claim": claim_d, "tag2": Z32}
    T_act = act_transcript(areq_bytes, encode_ActivateResponse(aresp))
    aresp["tag2"] = D("tag2", "6.4", _note="T = ActivateRequest || ActivateResponse without tag2", AK=AK1, T=T_act)
    aresp_bytes = S("ActivateResponse", "optical", aresp)
    assert act_transcript(areq_bytes, aresp_bytes) == T_act and len(T_act) == 123 + 128
    D("CK_0", "6.4", s=s1, T=T_act)

    AKn = D("AK", "6.4", _note="from the seed of a ComponentReply", s=net_s, centre_id=65535, enrol_id=net_enrol)
    areq_net = {"centre_id": 65535, "enrol_id": net_enrol, "device_nonce": rnd(32), "observed_channel": 3,
                "observed_subtype": 0, "observed_kex": 1, "revoke_commit": rnd(32), "tag1": Z32}
    areq_net["tag1"] = D("tag1", "6.4", AK=AKn, preceding=encode_ActivateRequest(areq_net)[:-32])
    areq_net_bytes = S("ActivateRequest", "network, centre_id 65535", areq_net)
    S("ActivateResponse", "network", {"account_id": rnd(16), "centre_nonce": rnd(32), "R": R_net,
                                      "claim": {"level": 1, "lineages": 0, "kex_alts": 0x0002}, "tag2": rnd(32)})
    S("ActivateRequest", "transfer, filler tag", {
        "centre_id": C2, "enrol_id": xfer_enrol, "device_nonce": rnd(32), "observed_channel": 4,
        "observed_subtype": 0, "observed_kex": 255, "revoke_commit": rnd(32), "tag1": rnd(32)})
    S("RevokeRequest", "basic", {"centre_id": C1, "account_id": account, "r": r_secret})

    # ---- 6.6, 6.8, 12.6 centre channel -----------------------------------
    CK5, n5 = rnd(32), 5
    D("K_req", "6.8", CK_n=CK5)
    D("K_resp", "6.8", CK_n=CK5)
    CK6 = D("ratchet", "6.8", _note="in the exchange below, which adds a component, this output is CK_r of 6.6",
            CK_n=CK5)

    s2, enrol2 = rnd(32), rnd(16)
    AK2 = D("AK", "6.6", _note="AK for an added component, as in 6.4, from the new seed", s=s2, centre_id=C1, enrol_id=enrol2)
    addreq = {"enrol_id": enrol2, "device_nonce": rnd(32), "observed_channel": 2, "observed_subtype": 3,
              "observed_kex": 255, "tag1": Z32}
    addreq["tag1"] = D("add.tag1", "6.6",
                       _note="preceding = AddRequest without tag1: the 51 bytes of the request payload before it",
                       AK=AK2, centre_id=C1, account_id=account, n=n5, preceding=AddRequest.encode(addreq)[:-32])
    addreq_bytes = S("request_payload", "1 Add component", addreq, req_type=1)
    R2 = {"enrol_id": enrol2, "channel": 2, "subtype": 3, "kex_bit": 255, "introducer_id": rnd(16),
          "root_id": rnd(16), "issued_at": T0 + 100, "activated_on": DAY}
    claim3 = {"level": 3, "lineages": 2, "kex_alts": 0}
    addresp = {"centre_nonce": rnd(32), "R": R2, "claim": claim3, "tag2": Z32}
    t_add = D("T_add", "6.6",
              _note="AddRequest is the 83-byte request payload; then the 106 bytes of the response payload before tag2",
              centre_id=C1, account_id=account, n=n5, AddRequest=addreq_bytes,
              AddResponse_without_tag2=AddResponse.encode(addresp)[:-32])
    addresp["tag2"] = D("add.tag2", "6.6", AK=AK2, T_add=t_add)
    addresp_bytes = S("response_payload", "1 Add component", addresp, req_type=1)
    assert len(addreq_bytes) == 83 and len(addresp_bytes) == 138
    D("add.CK", "6.6", _note="CK_{n+1} of an exchange that adds a component; CK_r = Derive(CK_n, \"MC1 ratchet\", 32)",
      T_add=t_add, account_id=account, CK_r=CK6, enrol_id=enrol2, s=s2)

    body_add = S("request_body", "1 Add component", {"req_type": 1, "payload": addreq})
    xreq = D("ExchangeRequest.sealed", "6.8", CK_n=CK5, centre_id=C1, account_id=account, n=n5, body=body_add)
    S("ExchangeRequest", "Add component", decode_ExchangeRequest(xreq))
    rbody_add = S("response_body", "success, answering 1 Add component",
                  {"status": 0, "claim": claim3, "count": 0, "notices": [], "payload": addresp_bytes}, req_type=1)
    xresp = D("ExchangeResponse.sealed", "6.8", CK_n=CK5, centre_id=C1, account_id=account, n=n5, body=rbody_add)
    S("ExchangeResponse", "Add component", decode_ExchangeResponse(xresp))
    assert open_exchange(0x10, CK5, xreq) == body_add and open_exchange(0x11, CK5, xresp) == rbody_add
    assert xreq[36:] == Seal(K_req(CK5), Z12, xreq[:32], body_add)      # the head is the first 32 bytes

    body_ping = S("request_body", "0 Ping", {"req_type": 0, "payload": {}})
    S("request_payload", "0 Ping", {}, req_type=0)
    S("response_payload", "0 Ping", {}, req_type=0)
    xping = seal_exchange(0x10, CK6, C1, account, 6, body_ping)
    S("ExchangeRequest", "Ping, n 6", decode_ExchangeRequest(xping))
    rbody_ping = S("response_body", "success, answering 0 Ping",
                   {"status": 0, "claim": claim_d, "count": 0, "notices": [], "payload": b""}, req_type=0)
    S("ExchangeResponse", "Ping, n 6", decode_ExchangeResponse(seal_exchange(0x11, CK6, C1, account, 6, rbody_ping)))
    S("ExchangeRequest", "n 2^64 - 1, centre_id 65535, filler sealed bytes",
      {"centre_id": 65535, "account_id": rnd(16), "n": 2 ** 64 - 1, "sealed": rnd(272)})

    sig_ir1 = rnd(SIG_LEN[2])
    issue_pl = {"IssueRecord": ir1, "issue_sig": sig_ir1, "seeds": [{"s": ss[0]} for ss in ir1_seeds]}
    S("request_payload", "2 Issue, one entry, sig_alg 2", issue_pl, req_type=2)
    S("request_body", "2 Issue, one entry, sig_alg 2", {"req_type": 2, "payload": issue_pl})
    issue_pl2 = {"IssueRecord": ir2, "issue_sig": rnd(SIG_LEN[1]), "seeds": [{"s": ss[1]} for ss in ir2_seeds]}
    S("request_payload", "2 Issue, three entries, sig_alg 1, the seeds of the second centre", issue_pl2, req_type=2)
    issue_pl4 = {"IssueRecord": ir4, "issue_sig": rnd(SIG_LEN[2]), "seeds": [{"s": ss[0]} for ss in ir4_seeds]}
    aligned = S("request_body", "2 Issue, ten entries: the unpadded body is a multiple of 256, so no padding",
                {"req_type": 2, "payload": issue_pl4})
    assert len(aligned) == 5 + len(encode_request_payload(2, issue_pl4))
    S("response_payload", "2 Issue, accepted 1", {"accepted": 1}, req_type=2)
    S("response_payload", "2 Issue, accepted 10", {"accepted": 10}, req_type=2)

    bind = rnd(32)
    S("request_payload", "3 Ticket", {"site_id": site, "bind": bind}, req_type=3)
    S("request_body", "3 Ticket", {"req_type": 3, "payload": {"site_id": site, "bind": bind}})
    S("request_payload", "4 Relay site component", {"site_id": site}, req_type=4)
    S("request_body", "4 Relay site component", {"req_type": 4, "payload": {"site_id": site}})
    transfer = {"enrol_id": xfer_enrol, "t": xfer_t1, "close_old": 1}
    transfer_bytes = S("request_payload", "5 Transfer, close_old 1", transfer, req_type=5)
    S("request_payload", "5 Transfer, close_old 0", {"enrol_id": xfer_enrol, "t": xfer_t2, "close_old": 0}, req_type=5)
    S("request_body", "5 Transfer", {"req_type": 5, "payload": transfer})
    S("response_payload", "5 Transfer", {}, req_type=5)
    S("request_payload", "6 Rotate revocation", {"revoke_commit": rnd(32)}, req_type=6)
    S("request_body", "6 Rotate revocation", {"req_type": 6, "payload": {"revoke_commit": rnd(32)}})
    S("response_payload", "6 Rotate revocation", {}, req_type=6)
    S("request_payload", "7 Retire", {}, req_type=7)
    S("request_body", "7 Retire", {"req_type": 7, "payload": {}})
    S("response_payload", "7 Retire", {}, req_type=7)
    for kind, key in ((1, enrol1), (2, crt), (3, site), (4, b""), (5, b""), (6, u32(2))):
        S("request_payload", "8 Fetch kind %d" % kind, {"kind": kind, "key": key}, req_type=8)
        S("request_body", "8 Fetch kind %d" % kind, {"req_type": 8, "payload": {"kind": kind, "key": key}})
    fetch1 = S("FetchKind1Data", "sig_alg 2", {"IssueRecord": ir1, "issue_sig": sig_ir1})
    S("FetchKind1Data", "sig_alg 1, m 2, n 3", {"IssueRecord": ir2, "issue_sig": rnd(SIG_LEN[1])})
    fetch_pl = S("response_payload", "8 Fetch kind 1: the lengths nest three deep", {"data": fetch1}, req_type=8)
    S("response_payload", "8 Fetch, empty data", {"data": b""}, req_type=8)
    S("response_body", "success, answering 8 Fetch kind 1",
      {"status": 0, "claim": claim_d, "count": 0, "notices": [], "payload": fetch_pl}, req_type=8)
    S("response_body", "success, answering 2 Issue with ten entries",
      {"status": 0, "claim": claim_d, "count": 0, "notices": [], "payload": b"\x0a"}, req_type=2)
    S("response_body", "success, answering 5 Transfer",
      {"status": 0, "claim": claim_d, "count": 0, "notices": [], "payload": b""}, req_type=5)
    # 12.6: a status that is not zero has an empty payload, "whichever request of the table was asked"
    for st, asked, what in ((1, 3, "3 Ticket"), (2, 3, "3 Ticket"), (3, 2, "2 Issue"), (4, 1, "1 Add component"),
                            (5, 8, "8 Fetch"), (6, 4, "4 Relay site component"), (3, 9, "9 Present grant")):
        S("response_body", "status %d, empty payload, answering %s" % (st, what),
          {"status": st, "claim": {"level": 0, "lineages": 0, "kex_alts": 0}, "count": 0, "notices": [], "payload": b""},
          req_type=asked)
    rb_aligned = S("response_body", "answering 8 Fetch: the unpadded body is exactly 256 bytes, so no padding",
                   {"status": 0, "claim": claim_d, "count": 0, "notices": [], "payload": u32(242) + rnd(242)}, req_type=8)
    assert len(rb_aligned) == 256

    # ---- 6.10, 12.5 site association --------------------------------------
    scq = {}
    for alg in (3, 2):
        f = {"centre_id": C1, "site_id": site, "cert_id": crt, "nonce": rnd(32), "sent_at": T0 + 1, "sig_alg": alg}
        D("site.comp_signed_message", "6.10", preceding=site_component_request_preceding(f))
        f["signature"] = rnd(SIG_LEN[alg])
        scq[alg] = S("SiteComponentRequest", "sig_alg %d, filler signature" % alg, f)
    comp1, sk1 = rnd(16), rnd(32)
    S("SiteComponentReply", "basic", {"component_id": comp1, "sk": sk1})
    S("response_payload", "4 Relay site component", {"component_id": comp1, "sk": sk1}, req_type=4)

    AKs1 = D("site.AK", "6.10", sk=sk1, centre_id=C1, site_id=site, component_id=comp1)
    sreq = {"centre_id": C1, "site_id": site, "component_id": comp1, "site_nonce": rnd(32), "observed_path": 2,
            "observed_hop": 1, "observed_kex": 255, "E": EPOCH, "site_auth": Z32, "tag1": Z32}
    sreq["tag1"] = D("site.tag1", "6.10", AK=AKs1, preceding=encode_SiteActivateRequest(sreq)[:-32])
    sreq_bytes = S("SiteActivateRequest", "first component, operator relay, site_auth zero", sreq)
    scr1 = {"component_id": comp1, "site_id": site, "path": 2, "hop": 1, "kex_bit": 255, "operator_level": 2,
            "issued_at": T0, "g": 1, "E_eff": EPOCH}
    scr_relay = S("SiteComponentRecord", "operator relay, console, g 1", scr1)
    sresp = {"centre_nonce": rnd(32), "SiteComponentRecord": scr1, "claim": {"level": 2, "lineages": 1, "kex_alts": 0},
             "tag2": Z32}
    T_site1 = act_transcript(sreq_bytes, encode_SiteActivateResponse(sresp))
    sresp["tag2"] = D("site.tag2", "6.10", AK=AKs1, T=T_site1)
    sresp_bytes = S("SiteActivateResponse", "first component", sresp)
    assert len(T_site1) == 143 + 100
    SC_E = D("site.SC_first", "6.10", sk=sk1, T=T_site1)
    SC_E1 = D("site.SC_step", "6.10", SC_E=SC_E)
    TK_1 = D("site.TK_E", "6.10", SC_E=SC_E, g=1)
    D("site.TK_E", "6.10", SC_E=SC_E1, g=1)

    comp2, sk2 = rnd(16), rnd(32)
    S("SiteComponentReply", "second component", {"component_id": comp2, "sk": sk2})
    AKs2 = D("site.AK", "6.10", sk=sk2, centre_id=C1, site_id=site, component_id=comp2)
    m_mix = D("site.m", "6.10", SC_E=SC_E, component_id=comp2)
    sreq2 = {"centre_id": C1, "site_id": site, "component_id": comp2, "site_nonce": rnd(32), "observed_path": 1,
             "observed_hop": 3, "observed_kex": 1, "E": EPOCH, "site_auth": Z32, "tag1": Z32}
    pre79 = encode_SiteActivateRequest(sreq2)[:79]
    sreq2["site_auth"] = D("site.site_auth", "6.10", _note="the 79 bytes before site_auth", SC_E=SC_E, preceding=pre79)
    sreq2["tag1"] = D("site.tag1", "6.10", AK=AKs2, preceding=encode_SiteActivateRequest(sreq2)[:-32])
    sreq2_bytes = S("SiteActivateRequest", "later component, TLS, with site_auth", sreq2)
    scr2 = {"component_id": comp2, "site_id": site, "path": 1, "hop": 3, "kex_bit": 1, "operator_level": 0,
            "issued_at": T0 + 50, "g": 2, "E_eff": EPOCH + 2}
    scr_tls = S("SiteComponentRecord", "TLS, g 2", scr2)
    sresp2 = {"centre_nonce": rnd(32), "SiteComponentRecord": scr2, "claim": claim_s, "tag2": Z32}
    T_site2 = act_transcript(sreq2_bytes, encode_SiteActivateResponse(sresp2))
    sresp2["tag2"] = D("site.tag2", "6.10", AK=AKs2, T=T_site2)
    sresp2_bytes = S("SiteActivateResponse", "later component", sresp2)
    SC_g2 = D("site.SC_later", "6.10", T=T_site2, site_id=site, m=m_mix, component_id=comp2, sk=sk2)
    D("site.TK_E", "6.10", SC_E=SC_g2, g=2)

    # ---- 7.3, 12.7 tickets ------------------------------------------------
    def ticket(case, centre, TK_E, g, E, bind_, issued):
        head = {"centre_id": centre, "site_id": site, "g": g, "E": E, "ticket_id": rnd(16)}
        body = {"k_c": rnd(32), "bind": bind_, "device_claim": claim_d, "site_claim": claim_s,
                "policy_version": 3, "issued_at": issued, "expires_at": issued + 600}
        D("K_tkt", "7.3", TK_E=TK_E, ticket_id=head["ticket_id"])
        raw = D("Ticket.sealed", "7.3", TK_E=TK_E, TicketHead=encode_TicketHead(head), TicketBody=encode_TicketBody(body))
        assert open_ticket(TK_E, raw) == body
        assert raw[48:] == Seal(K_tkt(TK_E, head["ticket_id"]), Z12, raw[:48], encode_TicketBody(body))
        fields = decode_Ticket(raw)
        S("Ticket", case, fields)
        # 9.4: `E_eff` is the epoch in which the site's key took the generation `g`.
        return {"centre": centre, "head": head, "body": body, "raw": raw, "fields": fields, "g": g, "E": E,
                "E_eff": E - 24 * (g - 1)}

    TK_c2, TK_c258, TK_c65534 = rnd(32), rnd(32), rnd(32)
    tk_a1 = ticket("centre 1, for the hybrid first contact", C1, TK_1, 1, EPOCH, bind, T0 + 20)
    tk_a2 = ticket("centre 2, for the hybrid first contact", C2, TK_c2, 4, EPOCH, bind, T0 + 10)
    S("TicketBody", "basic", tk_a1["body"])
    tkt_fields = {"k_c": tk_a1["body"]["k_c"], "Ticket": tk_a1["fields"], "device_claim": claim_d,
                  "site_claim": claim_s, "policy_version": 3, "issued_at": T0 + 20, "expires_at": T0 + 620,
                  "record_version": 1, "E_eff": tk_a1["E_eff"]}
    tkt_pl = S("response_payload", "3 Ticket", tkt_fields, req_type=3)
    assert len(tkt_pl) == 224                   # 12.6: "A ticket response is 224 bytes."
    rbody_tkt = S("response_body", "success, answering 3 Ticket",
                  {"status": 0, "claim": claim_d, "count": 0, "notices": [], "payload": tkt_pl}, req_type=3)

    # ---- 7.4, 7.5, 9.4, 12.7 first contact ---------------------------------
    def first_contact(case, tks, profile, mode, hybrid, policy, pairing=None, refresh=None, respond=()):
        b = tks[0]["body"]["bind"]
        kex = 1 if hybrid else 255          # 7.5: the table of mode, hybrid_flag and kex_bit
        raw_tickets = b"".join(t["raw"] for t in tks)
        cp = D("ctx_pair", "7.4", site_id=site, bind=b, profile=profile, mode=mode, identity_hash=idh,
               centre_ids=[t["centre"] for t in tks], tickets=raw_tickets, hybrid_flag=hybrid, kex_bit=kex)
        kc = D("K_c", "7.4", ctx_pair=cp,
               contributions=[{"centre_id": t["centre"], "k_c": t["body"]["k_c"]} for t in tks])
        kreq = D("K_fc_req", "7.4", K_c=kc)
        head = {"site_id": site, "bind": b, "profile": profile, "mode": mode, "hybrid_flag": hybrid, "kex_bit": kex,
                "count": len(tks), "tickets": [t["fields"] for t in tks], "device_nonce": rnd(32)}
        if hybrid:
            head["device_share"] = rnd(DEVICE_SHARE_LEN)
        pairing = pairing or rnd(16)
        ar = {"pairing_id": pairing, "profile": policy["profile"], "mode": mode, "tolerance": policy["tolerance"],
              "min_centres": policy["min_centres"], "min_assurance": policy["min_assurance"],
              "max_age_days": policy["max_age_days"], "identity_hash": idh,
              "established_at": min(t["body"]["issued_at"] for t in tks), "hybrid_flag": hybrid, "kex_bit": kex,
              "count": len(tks),
              "centres": [{"centre_id": t["centre"], "g": t["g"], "E": t["E"], "E_eff": t["E_eff"],
                           "device_claim": t["body"]["device_claim"], "site_claim": t["body"]["site_claim"]} for t in tks]}
        ar_bytes = S("AssuranceRecord", case, ar)
        plain = dict(policy)
        if refresh is None:
            plain.update({"refresh_of": Z16, "base": 0, "ar_hash": Z32})
        else:
            plain.update({"refresh_of": pairing, "base": refresh, "ar_hash": D("ar_hash", "8.4", AR=ar_bytes)})
        plain_bytes = S("FcPlaintext", case, plain)
        fc_head = encode_FcHead(head)
        assert len(fc_head) == 91 + 156 * len(tks) + (1216 if hybrid else 0)
        fc = D("FirstContact.sealed", "7.5", K_fc_req=kreq, FcHead=fc_head, plaintext=plain_bytes)
        assert open_first_contact(kreq, fc) == plain
        fc_fields = decode_FirstContact(fc)
        S("FirstContact", case, fc_fields)
        out = {"fc": fc, "fc_fields": fc_fields, "ar": ar_bytes, "K_c": kc, "pairing": pairing, "responses": {}}
        if refresh is not None:
            return out
        if hybrid:
            share, y_x, y_m = rnd(SITE_SHARE_LEN), rnd(32), rnd(32)
            k0 = D("K_0.hybrid", "7.4", ctx_pair=cp, device_share=head["device_share"], site_share=share,
                   bind=b, K_c=kc, y_x=y_x, y_m=y_m)
        else:
            k0 = D("K_0.symmetric", "7.4", K_c=kc)
        kresp = D("K_fc_resp", "7.4", K_0=k0)
        out["PK_0"] = D("PK_0", "7.4", K_0=k0, pairing_id=pairing, AR=ar_bytes)
        rh = {"pairing_id": pairing, "site_nonce": rnd(32), "fc_hash": H(fc), "cert_id": crt}
        if hybrid:
            rh["site_share"] = share
        rh_bytes = encode_FcRespHead(rh)
        assert len(rh_bytes) == 134 + (1120 if hybrid else 0)
        sealed = D("sealed_AR", "7.5", K_fc_resp=kresp, FcRespHead=rh_bytes, AR=ar_bytes)
        assert open_AR(kresp, rh_bytes, sealed) == ar_bytes and len(sealed) == 88 + 22 * len(tks)
        D("fc.signed_message", "7.5", FcRespHead=rh_bytes, AR=ar_bytes)
        for alg in respond:
            resp = dict(rh)
            resp.update({"sealed_AR": sealed, "sig_alg": alg, "signature": rnd(SIG_LEN[alg])})
            out["responses"][alg] = S("FirstContactResponse", "%s; sig_alg %d, filler signature" % (case, alg),
                                      resp, hybrid_flag=hybrid)
        return out

    pol_f = {"profile": 1, "min_centres": 2, "tolerance": 1, "min_assurance": 1, "max_age_days": 0}
    pol_t = {"profile": 2, "min_centres": 1, "tolerance": 0, "min_assurance": 1, "max_age_days": 30}
    fc_a = first_contact("new pairing, hybrid mode, profile F, 2 tickets", [tk_a1, tk_a2], 1, 1, 1, pol_f, respond=(3,))
    assert len(fc_a["responses"][3]) == 134 + 1120 + 2 + (72 + 44 + 16) + 1 + 17088

    bind_b = rnd(32)
    tk_b = ticket("centre 2, for the one-ticket symmetric-only first contact", C2, TK_c2, 4, EPOCH, bind_b, T0 + 30)
    fc_b = first_contact("new pairing, symmetric-only mode, profile T, 1 ticket", [tk_b], 2, 2, 0, pol_t, respond=(3, 2))

    bind_c = rnd(32)
    tks_c = [ticket("centre %d, for the four-ticket first contact" % c, c, k, g, EPOCH, bind_c, T0 + 40 + i)
             for i, (c, k, g) in enumerate(((C1, TK_1, 1), (C2, TK_c2, 4), (258, TK_c258, 1), (65534, TK_c65534, 9)))]
    fc_c = first_contact("new pairing, symmetric-only mode, profile F, 4 tickets", tks_c, 1, 2, 0,
                         {"profile": 1, "min_centres": 3, "tolerance": 1, "min_assurance": 2, "max_age_days": 365},
                         respond=(3,))

    bind_h = rnd(32)
    tk_h = ticket("centre 1, for the one-ticket hybrid first contact", C1, TK_1, 1, EPOCH, bind_h, T0 + 60)
    fc_h = first_contact("new pairing, hybrid mode, profile T, 1 ticket", [tk_h], 2, 1, 1, pol_t, respond=(3, 2))
    # 12.7: "With one ticket and a share, a FirstContactResponse is 18,455 bytes with sig_alg 3 and 9,223 with sig_alg 2."
    assert len(fc_h["responses"][3]) == 18455 and len(fc_h["responses"][2]) == 9223

    # ---- 8.2, 8.3, 12.8 sessions -------------------------------------------
    pairing, PK0 = fc_a["pairing"], fc_a["PK_0"]
    sid0 = D("sid", "8.2", PK=PK0)
    so = S("SessionOpen", "basic", {"sid": sid0, "device_nonce": rnd(32)})
    site_nonce = rnd(32)
    S_ = D("S", "8.2", SessionOpen=so, site_nonce=site_nonce, pairing_id=pairing, PK=PK0)
    kacc = D("K_acc", "8.2", S=S_)
    kd2s = D("K_d2s", "8.2", S=S_)
    ks2d = D("K_s2d", "8.2", S=S_)
    sess = D("sess_id", "8.2", S=S_)
    S("SessionAccept", "basic", {"site_nonce": site_nonce,
                                 "tag": D("accept.tag", "8.2", K_acc=kacc, SessionOpen=so, site_nonce=site_nonce)})
    D("cb", "8.7", S=S_)
    D("epsk", "8.6", PK=PK0)
    D("wg_psk", "8.6", PK=PK0)
    S("PskIdentity", "basic", {"sid": sid0})
    D("record.nonce", "8.2", seq=0)
    D("record.nonce", "8.2", seq=2 ** 24 - 1)

    def record(case, key, seq, content, derive=True):
        raw = S("record_content", case, content)
        if derive:
            rec = D("Record.sealed", "8.2", K_dir=key, sess_id=sess, seq=seq, content=raw)
        else:
            rec = seal_record(key, sess, seq, raw)
        assert open_record(key, rec) == raw
        assert rec[32:] == Seal(key, record_nonce(seq), rec[:30], raw)      # the head is the first 30 bytes
        S("Record", case, decode_Record(rec))
        return rec

    PK1 = D("advance", "8.3", PK=PK0, pairing_id=pairing, i_next=1)
    sid1 = D("sid", "8.2", PK=PK1)
    rec_adv = record("1 Advance, device to site, seq 0", kd2s, 0, {"type": 1, "payload": {"base": 0}})
    record("3 State, site to device, seq 0", ks2d, 0, {"type": 3, "payload": {"generation": 1, "sid": sid1}})
    record("0 Data, device to site, seq 1", kd2s, 1, {"type": 0, "payload": rnd(33)})

    # a refresh of pairing A at generation 1, symmetric inputs only (8.4)
    bind_r = rnd(32)
    tk_r1 = ticket("centre 1, for the refresh", C1, TK_1, 1, EPOCH, bind_r, T0 + 4000)
    tk_r2 = ticket("centre 2, for the refresh", C2, TK_c2, 4, EPOCH, bind_r, T0 + 4001)
    fc_r = first_contact("refresh of a pairing made in hybrid mode: mode 1, hybrid_flag 0, 2 tickets", [tk_r1, tk_r2],
                         1, 1, 0, pol_f, pairing=pairing, refresh=1)
    R_ = D("refresh.root", "8.4", K_c=fc_r["K_c"])
    PK2 = D("refresh.PK", "8.4", pairing_id=pairing, i_next=2, FirstContact=fc_r["fc"], AR=fc_r["ar"], PK=PK1, R=R_)
    sid2 = D("sid", "8.2", PK=PK2)
    rec_refresh = record("2 Refresh, device to site, seq 2", kd2s, 2, {"type": 2, "payload": fc_r["fc_fields"]})
    record("3 State after the refresh, site to device, seq 1", ks2d, 1,
           {"type": 3, "payload": {"generation": 2, "sid": sid2}})
    # 8.4: a device gives up a refresh by advancing. There is no record for it but the advance.
    PK2_adv = D("advance", "8.3", _note="the key the site moves to if the device gives up the refresh by advancing (8.4)",
                PK=PK1, pairing_id=pairing, i_next=2)
    record("1 Advance at generation 1, which is also how a device gives up a refresh, seq 3", kd2s, 3,
           {"type": 1, "payload": {"base": 1}})
    record("3 State naming the advance key, the outcome had the refresh not committed, site to device, seq 2", ks2d, 2,
           {"type": 3, "payload": {"generation": 2, "sid": D("sid", "8.2", PK=PK2_adv)}})
    record("0 Data, empty, site to device, seq 3", ks2d, 3, {"type": 0, "payload": b""})
    rec_big = record("0 Data, 16,384 bytes, device to site, seq 4", kd2s, 4, {"type": 0, "payload": rnd(MAX_DATA)}, derive=False)
    assert len(decode_Record(rec_big)["sealed"]) == MAX_RECORD_SEALED
    rec_close = record("4 Close, device to site, seq 5", kd2s, 5, {"type": 4, "payload": {}})
    assert len(decode_Record(rec_close)["sealed"]) == MIN_RECORD_SEALED
    record("4 Close, site to device, seq 2^24 - 1", ks2d, 2 ** 24 - 1, {"type": 4, "payload": {}})

    # a refresh of pairing B, made in symmetric-only mode: the request names mode 2 (8.4)
    bind_s = rnd(32)
    tk_s = ticket("centre 2, for the refresh of the symmetric-only pairing", C2, TK_c2, 4, EPOCH, bind_s, T0 + 5000)
    fc_s = first_contact("refresh of a pairing made in symmetric-only mode: mode 2, hybrid_flag 0, 1 ticket", [tk_s],
                         2, 2, 0, pol_t, pairing=fc_b["pairing"], refresh=3)
    S("record_content", "2 Refresh of a pairing made in symmetric-only mode", {"type": 2, "payload": fc_s["fc_fields"]})

    # ---- 5.9, 12.1 what Draft 0.6 opened ------------------------------------
    # "Records are open": a record may name an identifier this draft does not define.
    S("ComponentRecord", "network, kex_bit 9: an identifier this draft does not define", {
        "enrol_id": rnd(16), "channel": 3, "subtype": 0, "kex_bit": 9, "introducer_id": Z16,
        "root_id": Z16, "issued_at": T0 + 7, "activated_on": DAY})
    S("SiteComponentRecord", "TLS, kex_bit 14, not defined in this draft; g 0 and E_eff 0", {
        "component_id": rnd(16), "site_id": site, "path": 1, "hop": 3, "kex_bit": 14, "operator_level": 0,
        "issued_at": T0 + 8, "g": 0, "E_eff": 0})
    S("ActivateRequest", "network with observed_kex 12, not defined in this draft; filler tag", {
        "centre_id": C1, "enrol_id": rnd(16), "device_nonce": rnd(32), "observed_channel": 3,
        "observed_subtype": 0, "observed_kex": 12, "revoke_commit": rnd(32), "tag1": rnd(32)})
    S("SiteActivateRequest", "TLS with observed_kex 3, an SSH identifier; filler site_auth and tag", {
        "centre_id": C2, "site_id": site, "component_id": rnd(16), "site_nonce": rnd(32), "observed_path": 1,
        "observed_hop": 3, "observed_kex": 3, "E": EPOCH, "site_auth": rnd(32), "tag1": rnd(32)})
    issue("m 2, n 5, subtype 1 (just in time) with five entries", 2, intro_id, 2, 1, [C1, C2], 5)

    # ---- 10, 12.10 layer 5: the signed objects ------------------------------
    # 12.10: "Whether a signature verifies is never a decoder's question." Every signature of
    # layer 5 below is 29,792 bytes of filler from the stream. The derivations named `signed.*`
    # give what each would cover.
    def sig():
        return rnd(L5_SIG_LEN)

    Z64 = bytes(64)
    gov = [rnd(64) for _ in range(3)]
    wkeys = [rnd(64) for _ in range(4)]
    ckeys = [rnd(64), rnd(64)]
    man1 = {"version": 1, "issued_at": T0 - 30 * 86400, "prev": Z64, "threshold": 2, "gov_count": 3,
            "gov_keys": [{"gov_key": k} for k in gov], "quorum": 3, "witness_count": 4,
            "witnesses": [{"witness_id": i + 1, "operator_id": 11 + i, "key": k} for i, k in enumerate(wkeys)],
            "centre_count": 2,
            "centres": [{"centre_id": C1, "operator_id": 1, "status": 1, "key": ckeys[0]},
                        {"centre_id": C2, "operator_id": 2, "status": 1, "key": ckeys[1]}]}
    man1_b = S("Manifest", "the first: version 1 and a zero prev; three governance keys with a threshold of two, three of "
                           "four witnesses, two centres", man1)
    assert len(man1_b) == 689                   # 12.11: "a `Manifest` is 689 bytes"
    D("signed.Manifest", "12.10", _note="what a governance key signs: the first manifest is signed by its own keys, "
      "every later one by keys of the manifest before", Manifest=man1_b)
    man1_h = D("H", "12.10", _note="H(Manifest), header included: `prev` of the next manifest, and `manifest_hash` of a snapshot",
               x=man1_b)
    man2 = dict(man1, version=2, issued_at=T0 - 86400, prev=man1_h,
                centres=[man1["centres"][0], dict(man1["centres"][1], status=2)])
    man2_b = S("Manifest", "the second: prev is H of the first, and centre 2 is suspended", man2)
    man_min = {"version": 1, "issued_at": T0, "prev": Z64, "threshold": 1, "gov_count": 1, "gov_keys": [{"gov_key": gov[0]}],
               "quorum": 0, "witness_count": 0, "witnesses": [], "centre_count": 0, "centres": []}
    man_min_b = S("Manifest", "the smallest: one governance key, no witnesses and a quorum of zero, no centre", man_min)
    assert len(man_min_b) == 87 + 64

    pol1 = {"version": 3, "issued_at": T0 - 3600, "manifest_version": 1, "kex_trusted": 0x0006, "flags": 0, "count": 3,
            "rows": [{"centre_id": C2, "start": T0 - 20 * 86400, "end": T0 - 19 * 86400},
                     {"centre_id": C2, "start": T0 - 5 * 86400, "end": U64_MAX},
                     {"centre_id": 258, "start": T0 - 2 * 86400, "end": T0 - 3600}]}
    pol1_b = S("PolicyTable", "version 3: key exchanges 1 and 2 trusted; a breach of centre 2 that ended, one that goes on, "
                              "and one of centre 258 that ended at issued_at", pol1)
    assert len(pol1_b) == 26 + 18 * 3
    D("signed.PolicyTable", "12.10", PolicyTable=pol1_b)
    pol1_h = D("H", "12.10", _note="H(PolicyTable): `policy_hash` of a snapshot", x=pol1_b)
    S("PolicyTable", "no rows; flags bit 0: a break is declared",
      {"version": 1, "issued_at": T0, "manifest_version": 2, "kex_trusted": 0, "flags": 1, "count": 0, "rows": []})

    cert2, cert2_b = online_cert("sig_alg 2, filler signature", 2, site)
    crt2 = cert_id(cert2_b)
    rec1 = {"site_id": site, "version": 1, "issued_at": T0 - 11 * 86400, "name": b"example.com", "sig_alg": 1,
            "identity": identity_pk, "tolerance_f": 1, "tolerance_t": 0, "min_centres": 2, "min_assurance": 1,
            "max_age_days": 0, "modes": 3, "carriers": 0x07, "grants_from": T0 - 11 * 86400, "count": 1,
            "cert_ids": [{"cert_id": crt}]}
    rec1_b = S("SiteRecord", "example.com with one certificate", rec1)
    assert len(rec1_b) == 144                   # 12.10: "With the name `example.com` and one certificate a record is 144 bytes."
    D("signed.SiteRecord", "12.10", SiteRecord=rec1_b)
    rec1_h = D("H", "12.10", _note="H(SiteRecord): `record_hash` of the site's entry", x=rec1_b)
    identity2, new_identity2 = rnd(64), rnd(64)
    rec2 = dict(rec1, site_id=site2, version=7, name=b"example.com:8443", identity=identity2, tolerance_t=1, min_centres=1,
                max_age_days=30, modes=1, carriers=0x0C, count=0, cert_ids=[])
    rec2_b = S("SiteRecord", "example.com:8443 with no certificate", rec2)
    S("SiteRecord", "example.com with two certificates, in ascending order of cert_id",
      dict(rec1, version=2, count=2, cert_ids=[{"cert_id": c} for c in sorted([crt, crt2])]))
    long_name = (b"a" * 63 + b".") * 3 + b"b" * 63
    assert len(long_name) == 255
    rec_long = S("SiteRecord", "a name of 255 bytes and eight certificates",
                 dict(rec1, site_id=site_id(long_name), name=long_name, count=8,
                      cert_ids=[{"cert_id": c} for c in sorted(rnd(16) for _ in range(8))]))
    assert len(rec_long) == 117 + 255 + 16 * 8

    grant = {"site_id": site, "centre_id": C1, "account_id": account, "issued_at": T0 - 86400, "not_after": T0 + 30 * 86400,
             "signature": bytes(L5_SIG_LEN)}
    D("signed.OperatorGrant", "12.10", _note="every byte of the grant before its signature", preceding=encode_OperatorGrant(grant)[:56])
    grant["signature"] = sig()
    grant_b = S("OperatorGrant", "one account at centre 1 may fetch components for example.com", grant)
    grant_pl = S("request_payload", "9 Present grant", grant, req_type=9)
    assert grant_pl == grant_b and len(grant_pl) == 29848          # 12.6: "`OperatorGrant(29848)`"
    body9 = S("request_body", "9 Present grant", {"req_type": 9, "payload": grant})
    S("response_payload", "9 Present grant", {}, req_type=9)
    S("response_body", "success, answering 9 Present grant",
      {"status": 0, "claim": claim_d, "count": 0, "notices": [], "payload": b""}, req_type=9)

    pending2 = D("identity_hash", "12.9", _note="of an announced new identity key: the `pending` of an entry, a notice and a withdrawal",
                 sig_alg=1, public_key=new_identity2)
    due2 = T0 + 6 * 86400
    wd = {"site_id": site2, "identity": identity2, "pending": pending2, "pending_from": due2, "signature": bytes(L5_SIG_LEN)}
    D("signed.Withdrawal", "12.10", _note="every byte of the withdrawal before its signature", preceding=encode_Withdrawal(wd)[:126])
    wd["signature"] = sig()
    wd_b = S("Withdrawal", "the owner of example.com:8443 objects to the announced key", wd)

    entry1 = {"status": 1, "record_version": 1, "record_hash": rec1_h, "identity_hash": idh, "validated_at": T0 - 10 * 86400,
              "method": 1, "g": 1, "E_eff": EPOCH, "component_id": comp1, "pending": Z32, "pending_from": 0}
    entry1_b = S("SiteEntry", "active, validated over HTTPS, after a first activation; nothing announced", entry1)
    entry2 = {"status": 2, "record_version": 7, "record_hash": H(rec2_b), "identity_hash": identity_hash(1, identity2),
              "validated_at": T0 - 400 * 86400, "method": 2, "g": 0, "E_eff": 0, "component_id": Z16, "pending": pending2,
              "pending_from": due2}
    entry2_b = S("SiteEntry", "suspended, validated by DNS, before any activation; a new identity key announced", entry2)

    # ---- 10.4, 12.11 the tree ------------------------------------------------
    def leaf(registry, key, value=b""):
        return {"registry": registry, "key": key, "value": value}

    def registry_of(sites):
        return [first_leaf] + [leaf(1, k, v) for k, v in sorted(sites)] + [last_leaf]

    def proof_leaf(tree, hashes, i):
        path = tree_path(hashes, i)
        assert len(path) == path_length(i, len(tree))
        return {"index": i, "Leaf": tree[i], "depth": len(path), "siblings": [{"sibling": s} for s in path]}

    first_leaf, last_leaf = leaf(0, FIRST_KEY), leaf(255, LAST_KEY)
    S("Leaf", "registry 0, the first leaf", first_leaf)
    S("Leaf", "registry 1: a site's leaf, whose value is a SiteEntry", leaf(1, site, entry1_b))
    S("Leaf", "registry 255, the last leaf", last_leaf)
    D("tree.leaf_hash", "12.11", _note="the first leaf: registry 0, a zero key, an empty value", **first_leaf)
    D("tree.leaf_hash", "12.11", _note="a site's leaf: no length before the value", **leaf(1, site, entry1_b))
    D("tree.leaf_hash", "12.11", _note="the last leaf", **last_leaf)
    small = registry_of([(site, entry1_b), (site2, entry2_b), (rnd(16), rnd(SITE_ENTRY_LEN))])
    small_h = [leaf_hash(**x) for x in small]
    D("tree.node_hash", "12.11", left=small_h[0], right=small_h[1])
    D("tree.root", "12.11", _note="1 leaf: root(1 hash) is that hash", leaves=[first_leaf])
    empty_root = D("tree.root", "12.11", _note="2 leaves: an empty registry, the two fixed leaves", leaves=[first_leaf, last_leaf])
    for n in (3, 4, 6, 7, 8, 9):
        D("tree.root", "12.11", _note="%d leaves: k is %d" % (n, _split(n)),
          leaves=registry_of([(rnd(16), rnd(SITE_ENTRY_LEN)) for _ in range(n - 2)]))
    small_root = D("tree.root", "12.11", _note="5 leaves, k is 4: the registry of three sites used below", leaves=small)
    for i in range(5):
        assert D("tree.root_from_path", "12.11", _note="5 leaves, index %d: a path of %d" % (i, path_length(i, 5)),
                 index=i, n=5, siblings=[{"sibling": s} for s in tree_path(small_h, i)], **small[i]) == small_root
    # A registry of 1,000 sites: 1,002 leaves. It is made from the stream and is not exported.
    # Its root and nine of its paths are.
    reg1k = registry_of([(site, entry1_b)] + [(rnd(16), rnd(SITE_ENTRY_LEN)) for _ in range(999)])
    big_h = [leaf_hash(**x) for x in reg1k]
    big_root = tree_root(big_h)
    site_at = [x["key"] for x in reg1k].index(site)
    assert len(reg1k) == 1002 and max(path_length(i, 1002) for i in range(1002)) == 10    # 12.11: "at most 10 hashes"
    assert path_length(1, 1002) == path_length(2, 1002) == 10 and path_length(1001, 1002) == 7
    for i in sorted({0, 1, 2, 511, 512, 767, 768, 1001, site_at}):
        assert D("tree.root_from_path", "12.11", _note="1,002 leaves (a registry of 1,000 sites, not exported), index %d: a path "
                 "of %d" % (i, path_length(i, 1002)), index=i, n=1002,
                 siblings=[{"sibling": s} for s in tree_path(big_h, i)], **reg1k[i]) == big_root

    S("ProofLeaf", "a tree of one leaf: depth 0", {"index": 0, "Leaf": first_leaf, "depth": 0, "siblings": []})
    S("ProofLeaf", "a site's leaf at index 1 of 5: depth 3", proof_leaf(small, small_h, 1))
    S("Proof", "one leaf: a site is present, in a registry of three sites", {"count": 1, "leaves": [proof_leaf(small, small_h, 1)]})
    S("Proof", "two leaves: absent from an empty registry, between the two fixed leaves",
      {"count": 2, "leaves": [proof_leaf([first_leaf, last_leaf], [leaf_hash(**first_leaf), leaf_hash(**last_leaf)], i)
                              for i in (0, 1)]})
    proof_max = S("Proof", "one leaf with a path of 10 hashes, in a registry of 1,000 sites", {"count": 1, "leaves": [proof_leaf(reg1k, big_h, 1)]})
    assert len(proof_max) == 845                # 12.11: "at most 845 bytes"
    proof_absent = {"count": 2, "leaves": [proof_leaf(reg1k, big_h, 1), proof_leaf(reg1k, big_h, 2)]}
    proof_absent_b = S("Proof", "two neighbours with paths of 10 hashes each, in a registry of 1,000 sites: a key between them is absent",
                       proof_absent)
    assert len(proof_absent_b) == 1683          # 12.11: "at most 1,683"
    proof_site = {"count": 1, "leaves": [proof_leaf(reg1k, big_h, site_at)]}
    proof_site_b = S("Proof", "example.com is present, in a registry of 1,000 sites", proof_site)
    assert len(proof_site_b) <= 845
    leaves5 = {"count": 5, "leaves": small}
    leaves5_b = S("Leaves", "a registry of three sites between the two fixed leaves", leaves5)
    leaves2 = {"count": 2, "leaves": [first_leaf, last_leaf]}
    leaves2_b = S("Leaves", "an empty registry: the two fixed leaves", leaves2)
    assert len(leaves2_b) == 4 + 19 + 19 and len(leaves5_b) == 4 + 2 * 19 + 3 * (19 + SITE_ENTRY_LEN)

    # ---- 10.5, 12.10, 12.11 snapshots and witnesses --------------------------
    snap1 = {"centre_id": C1, "seq": 1, "time": T0 - 7200, "prev": Z64, "root": small_root, "n": 5,
             "manifest_version": 1, "manifest_hash": man1_h, "policy_version": 3, "policy_hash": pol1_h}
    snap1_b = S("Snapshot", "a centre's first: seq 1 and a zero prev, over a registry of three sites", snap1)
    D("signed.Snapshot", "12.10", Snapshot=snap1_b)
    snap1_h = D("H", "12.10", _note="H(Snapshot): `prev` of the centre's next snapshot, and the `head` or `checked_hash` of a WitnessSeal",
                x=snap1_b)
    snap2 = dict(snap1, seq=2, time=T0 - 3600, prev=snap1_h, root=big_root, n=1002)
    snap2_b = S("Snapshot", "the next: seq 2, prev is H of the first, over a registry of 1,000 sites", snap2)
    snap2_h = H(snap2_b)
    D("signed.WitnessSignature", "12.10", _note="H(Manifest) of the manifest the witness holds, then the Snapshot",
      Manifest=man1_b, Snapshot=snap2_b)
    wsigs = [{"witness_id": i + 1, "signature": sig()} for i in range(4)]
    ws_b = [S("WitnessSignature", "witness %d" % (i + 1), wsigs[i]) if i == 0 else encode_WitnessSignature(wsigs[i])
            for i in range(4)]

    shown_bare = {"Snapshot": snap1, "flags": 0, "count": 0, "witness_signatures": []}
    shown_bare_b = S("ShownSnapshot", "no signature and no leaves", shown_bare)
    shown_leaves = {"Snapshot": snap1, "flags": 2, "count": 0, "witness_signatures": [], "Leaves": leaves5}
    shown_leaves_b = S("ShownSnapshot", "bit 1: with its leaves, and no signature", shown_leaves)
    shown_full = {"Snapshot": snap2, "flags": 1, "signature": sig(), "count": 4, "witness_signatures": wsigs}
    sm_full_b = S("SnapshotMessage", "as a centre serves it: bit 0, the centre's signature, and four witnesses' signatures",
                  {"ShownSnapshot": shown_full})
    assert len(sm_full_b) == 149292             # 12.11: "a `SnapshotMessage` is 149,292 bytes"
    S("SnapshotMessage", "as a witness serves a snapshot it took on the old roster's word (10.5): its own signature, and not "
                         "the centre's", {"ShownSnapshot": {"Snapshot": snap2, "flags": 0, "count": 1, "witness_signatures": [wsigs[2]]}})
    sm_min_b = S("SnapshotMessage", "neither flag and no witness signature", {"ShownSnapshot": shown_bare})

    snap0 = dict(snap1, centre_id=C2, root=empty_root, n=2)
    shown_min = {"Snapshot": snap0, "flags": 3, "signature": sig(), "count": 0, "witness_signatures": [], "Leaves": leaves2}
    wr_min_b = S("WitnessRequest", "ask 1, one snapshot: the first of a centre with an empty registry, with the centre's "
                                   "signature and its two leaves", {"ask": 1, "count": 1, "snapshots": [shown_min]})
    assert len(wr_min_b) == 6 + 1 + 2 + 292 + 1 + 29792 + 1 + 42
    snap1b = dict(snap1, seq=2, time=T0 - 3600, prev=snap1_h)
    snap1c = dict(snap1, seq=3, time=T0, prev=H(encode_Snapshot(snap1b)))
    S("WitnessRequest", "ask 1, two snapshots in ascending order of seq: one the witness missed, and the one to sign, each "
                        "with the centre's signature and its leaves",
      {"ask": 1, "count": 2, "snapshots": [dict(shown_leaves, flags=3, signature=sig()),
                                           {"Snapshot": snap1b, "flags": 3, "signature": sig(), "count": 0,
                                            "witness_signatures": [], "Leaves": leaves5}]})
    S("WitnessRequest", "ask 2: a snapshot to start from after an absence, with the signatures of three witnesses",
      {"ask": 2, "count": 1, "snapshots": [{"Snapshot": snap1c, "flags": 3, "signature": sig(), "count": 3,
                                            "witness_signatures": [wsigs[0], wsigs[1], wsigs[3]], "Leaves": leaves5}]})

    more0 = {"checked_seq": 0, "checked_hash": Z64, "notices": 0, "notice_entries": [], "objections": 0, "objection_entries": []}
    more0_b = S("SealMore", "a witness that checked nothing: no notice and no objection", more0)
    assert len(more0_b) == 76
    seal0 = {"witness_id": 4, "centre_id": C2, "seq": 0, "head": Z64, "more": more0, "signature": sig()}
    seal0_b = S("WitnessSeal", "a witness that signed nothing for this centre: seq 0 and a zero head", seal0)
    assert len(seal0_b) == 29878 + 76
    notices = sorted([{"site_id": site2, "pending": pending2, "pending_from": due2, "since": T0 - 86400},
                      {"site_id": rnd(16), "pending": rnd(32), "pending_from": T0 + 3 * 86400, "since": T0 - 4 * 86400},
                      {"site_id": rnd(16), "pending": rnd(32), "pending_from": T0 + 86400, "since": T0 - 6 * 86400}],
                     key=lambda x: x["site_id"])
    more3 = {"checked_seq": 1, "checked_hash": snap1_h, "notices": 3, "notice_entries": notices, "objections": 0,
             "objection_entries": []}
    more3_b = S("SealMore", "three notices, in ascending order of site_id, and no objection", more3)
    more1 = {"checked_seq": 2, "checked_hash": snap2_h, "notices": 2, "notice_entries": notices[:2], "objections": 1,
             "objection_entries": [wd]}
    more1_b = encode_SealMore(more1)
    D("signed.WitnessSeal", "12.10", _note="H(Manifest) of the manifest the seal is addressed to, then centre_id, seq, head, and H "
      "over the bytes of the SealMore, without the length before them", Manifest=man2_b, centre_id=C1, seq=2, head=snap2_h,
      more=more1_b)
    seal1_b = S("WitnessSeal", "where a witness stopped, with two notices and one objection",
                {"witness_id": 1, "centre_id": C1, "seq": 2, "head": snap2_h, "more": more1, "signature": sig()})
    assert len(seal1_b) == 29878 + 76 + 64 * 2 + 29918 == 60000

    S("WitnessStart", "two seals, opaque here (one a WitnessSeal, one three bytes that are no WitnessSeal), and the snapshot to start from, "
                      "with its leaves and a witness signature made under the manifest before",
      {"centre_id": C2, "seals": 2, "seal_entries": [{"seal": seal0_b}, {"seal": b"\x00\x01\x02"}], "count": 1,
       "snapshots": [{"Snapshot": snap1b, "flags": 2, "count": 1, "witness_signatures": [wsigs[0]], "Leaves": leaves5}]})
    ws_empty_b = S("WitnessStart", "no seal and no snapshot", {"centre_id": C2, "seals": 0, "seal_entries": [], "count": 0,
                                                             "snapshots": []})
    assert len(ws_empty_b) == 11

    # ---- 10.3, 12.11 manifests and policy tables as they travel ---------------
    gs1 = {"count": 1, "signatures": [{"key_index": 0, "signature": sig()}]}
    gs1_b = S("GovSignatures", "one signature, by key 0", gs1)
    gs2 = {"count": 2, "signatures": [{"key_index": 0, "signature": sig()}, {"key_index": 2, "signature": sig()}]}
    mm_b = S("ManifestMessage", "the second manifest, signed by keys 0 and 2 of the first: a threshold of two",
             {"Manifest": man2, "GovSignatures": gs2})
    assert len(man2_b) == 689 and len(mm_b) == 60286        # 12.11: "its `ManifestMessage` 60,286"
    mm_min_b = S("ManifestMessage", "the smallest manifest, with one signature", {"Manifest": man_min, "GovSignatures": gs1})
    pm_b = S("PolicyMessage", "the policy table of three rows, with one signature", {"PolicyTable": pol1, "GovSignatures": gs1})
    assert len(pm_b) == 6 + 2 + 80 + 1 + 1 + 29792

    # ---- 10.7, 10.8, 12.11 a site's record, registration and answers ---------
    rec_sig = sig()
    signed1 = {"SiteRecord": rec1, "signature": rec_sig, "count": 1, "certificates": [cert3]}
    signed1_b = S("SignedRecord", "example.com: the record, the identity key's signature, and the one certificate the "
                                  "record lists", signed1)
    assert len(signed1_b) == 6 + 2 + 144 + 29792 + 1 + 29863
    signed2 = {"SiteRecord": rec2, "signature": sig(), "count": 0, "certificates": []}
    signed2_b = S("SignedRecord", "example.com:8443: no certificate", signed2)
    reg1_b = S("SiteRegistration", "purpose 1: a name registered, with its certificate", {"purpose": 1, "SignedRecord": signed1})
    rec2_new = dict(rec2, version=1, issued_at=T0, identity=new_identity2)
    reg2_b = S("SiteRegistration", "purpose 2: a new identity key announced for example.com:8443; no certificates",
               {"purpose": 2, "SignedRecord": {"SiteRecord": rec2_new, "signature": sig(), "count": 0, "certificates": []}})
    answer1_b = S("SiteAnswer", "a centre's answer for a site it holds: the record with its certificate, and a proof of the "
                                "site's entry under snapshot 2",
                  {"centre_id": C1, "seq": 2, "present": 1, "SignedRecord": signed1, "Proof": proof_site})
    # 12.11: "From one centre, a snapshot with four witnesses and the answer for one site come to about 210,000 bytes."
    assert len(answer1_b) == 17 + len(signed1_b) + len(proof_site_b)
    assert abs(len(sm_full_b) + len(answer1_b) - 210000) <= 1000 and len(sm_full_b) + 17 + len(signed1_b) + 845 == 209962
    ans_absent_b = S("SiteAnswer", "a site the centre does not hold: present 0, and a proof of two leaves",
                     {"centre_id": C1, "seq": 2, "present": 0, "Proof": proof_absent})
    S("SiteAnswer", "a witness's answer: the proof alone", {"centre_id": C1, "seq": 2, "present": 0, "Proof": proof_site})
    ww_b = S("WitnessWithdrawal", "the withdrawal above, taken to a witness of centre 2", {"centre_id": C2, "Withdrawal": wd})
    assert len(ww_b) == 29926

    # 12.6: what a fetch of kinds 2 to 6 returns is one structure of layer 5, read by whoever asked.
    assert decode_fetch_data(2, cert3_b) == cert3 and decode_fetch_data(3, answer1_b)["present"] == 1
    assert decode_fetch_data(4, pm_b)["PolicyTable"] == pol1 and decode_fetch_data(6, mm_b)["Manifest"] == man2
    assert decode_fetch_data(5, sm_full_b)["ShownSnapshot"] == shown_full
    assert decode_fetch_data(1, fetch1)["IssueRecord"] == ir1
    fetch3 = S("response_payload", "8 Fetch kind 3: `data` is a SiteAnswer", {"data": ans_absent_b}, req_type=8)
    S("response_body", "success, answering 8 Fetch kind 3",
      {"status": 0, "claim": claim_d, "count": 0, "notices": [], "payload": fetch3}, req_type=8)

    # ---- rejects and accepts ------------------------------------------------
    # Every reject is refused by a rule of section 12 that the `why` names. `firm` is false
    # where the refusal rests on a reading (an UNSAID comment says which): none does. Every accept is on the
    # allowed side of a rule, or is something the text has no rule against.

    # 12.1 trailing bytes, and the header of 12.2, for every type in the table
    header_faults = [
        ("bad magic", lambda b: b"mc" + b[2:], "bad magic"),
        ("version 7, the version of Draft 0.7", lambda b: put(b, 2, b"\x07"), "bad version"),
        ("version 9", lambda b: put(b, 2, b"\x09"), "bad version"),
        ("suite 0x00F0, reserved and not MC1", lambda b: put(b, 3, b"\x00\xf0"), "bad suite"),
        ("suite 0x0100, MC1 with its bytes swapped", lambda b: put(b, 3, b"\x01\x00"), "bad suite"),
        ("type 0x7F, not in the table of 12.2", lambda b: put(b, 5, b"\x7f"), "unknown type"),
        ("type 0x0E, not in the table of 12.2", lambda b: put(b, 5, b"\x0e"), "unknown type"),
        ("the type of a different structure", lambda b: put(b, 5, bytes([0x33 if b[5] != 0x33 else 0x30])), "unexpected type"),
    ]
    for i, name in enumerate(TYPES.values()):
        data, context = smallest[name]
        X(name, "trailing byte", data + b"\x00", "trailing", **context)
        picks = [header_faults[(2 * i) % 8], header_faults[(2 * i + 1) % 8]]
        if len(data) > 20000:
            picks = [header_faults[1]]      # a signature of layer 5 is 30 KB: one fault, the version before this one
        elif len(data) > 2000:
            picks = picks[:1]
        else:
            X(name, "truncated by one byte", data[:-1], "truncated", **context)
        for why, fn, expect in picks:
            X(name, why, fn(data), expect, **context)
    for why, fn, expect in header_faults:
        if not any(e["name"] == "Refused" and e["why"] == why for e in rejects):
            X("Refused", why, fn(refused), expect)
    X("Refused", "a reason byte after the header", refused + b"\x04", "trailing")
    X("Refused", "version 0", put(refused, 2, b"\x00"), "bad version")
    X("Refused", "version 4, the version of Draft 0.4", put(refused, 2, b"\x04"), "bad version")
    X("Refused", "version 5, the version of Draft 0.5", put(refused, 2, b"\x05"), "bad version")
    X("Refused", "version 6, the version of Draft 0.6", put(refused, 2, b"\x06"), "bad version")
    X("Refused", "version 255", put(refused, 2, b"\xff"), "bad version")
    # 12.2: "version u8 (=8)". Version 7 is refused in every structure that has a header.
    for name in TYPES.values():
        data, context = smallest[name]
        if not any(e["name"] == name and e["why"].startswith("version 7") for e in rejects):
            X(name, "version 7, the version of Draft 0.7", put(data, 2, b"\x07"), "bad version", **context)
    X("Refused", "type 0x00, not in the table of 12.2", put(refused, 5, b"\x00"), "unknown type")
    X("ActivateResponse", "a Refused, read where an ActivateResponse is expected", refused, "unexpected type")
    X("SessionOpen", "empty input", b"", "truncated")
    X("PskIdentity", "header only", smallest["PskIdentity"][0][:6], "truncated")
    X("RevokeRequest", "cut in the middle", smallest["RevokeRequest"][0][:30], "truncated")
    X("SiteComponentRequest", "truncated by one byte", scq[2][:-1], "truncated")
    for name in ("LegClaim", "TicketBody", "FcPlaintext", "FetchKind1Data"):
        data = smallest[name][0]
        X(name, "trailing byte", data + b"\x00", "trailing")
        X(name, "truncated by one byte", data[:-1], "truncated")

    # 12.1 values and 12.3: LegClaim
    X("LegClaim", "level 4", b"\x04\x00\x00\x00", "level out of range")
    X("LegClaim", "level 255", b"\xff\x00\x00\x00", "level out of range")
    # 12.1, Values: `kex_alts`, "Any value". Draft 0.5 refused every bit but 0 to 4 and 15.
    A("LegClaim", "kex_alts bit 5, which 5.9 does not define", b"\x01\x00\x00\x20")
    A("LegClaim", "kex_alts bit 14, which 5.9 does not define", b"\x01\x00\x40\x00")
    A("LegClaim", "kex_alts 0x7FE0 at level 0: bits 5 to 14", b"\x00\x00\x7f\xe0")
    A("LegClaim", "kex_alts 0xFFFF at level 0", b"\x00\x00\xff\xff")
    A("LegClaim", "level 3 and lineages 255: `lineages` takes any value", b"\x03\xff\x00\x00")
    A("LegClaim", "level 0 with kex_alts 0x801F", b"\x00\x00\x80\x1f")
    X("LegClaim", "level 4 with kex_alts 0x7FE0: the level is still 0 to 3", b"\x04\x00\x7f\xe0", "level out of range")

    # 12.1 and 12.3: ComponentRecord
    CR = "ComponentRecord"
    X(CR, "reserved byte is 1", put(r1_bytes, 25, b"\x01"), "reserved")
    X(CR, "channel 0", put(r1_bytes, 22, b"\x00"), "channel out of range")
    X(CR, "channel 5", put(r1_bytes, 22, b"\x05"), "channel out of range")
    X(CR, "optical with subtype 0", put(r1_bytes, 23, b"\x00"), "subtype out of range")
    X(CR, "optical with subtype 5", put(r1_bytes, 23, b"\x05"), "subtype out of range")
    X(CR, "direct with subtype 1: zero unless the channel is optical", put(rdir_bytes, 23, b"\x01"), "subtype must be zero")
    X(CR, "network with subtype 1", put(rnet_bytes, 23, b"\x01"), "subtype must be zero")
    X(CR, "transfer with subtype 4", put(rxfer_bytes, 23, b"\x04"), "subtype must be zero")
    # 12.1, Values: "0 to 15, defined in section 5.9 or not, or 255 for none"
    for bad in (16, 17, 100, 254):
        X(CR, "network with kex_bit %d: above 15 and not 255" % bad, put(rnet_bytes, 24, bytes([bad])), "kex_bit out of range")
    X(CR, "network with kex_bit 255", put(rnet_bytes, 24, b"\xff"), "must not be 255 for the network")
    X(CR, "optical with kex_bit 16", put(r1_bytes, 24, b"\x10"), "kex_bit out of range")
    X(CR, "direct with kex_bit 254", put(rdir_bytes, 24, b"\xfe"), "kex_bit out of range")
    # 12.1, Together: "`kex_bit` is 255 unless the channel is network". The last row of the table
    # "removes no refusal: 255 is still required where a row above requires it".
    X(CR, "optical with kex_bit 1", put(r1_bytes, 24, b"\x01"), "must be 255 unless")
    X(CR, "optical with kex_bit 9", put(r1_bytes, 24, b"\x09"), "must be 255 unless")
    X(CR, "direct with kex_bit 3", put(rdir_bytes, 24, b"\x03"), "must be 255 unless")
    X(CR, "transfer with kex_bit 0", put(rxfer_bytes, 24, b"\x00"), "must be 255 unless")
    X(CR, "transfer with kex_bit 15", put(rxfer_bytes, 24, b"\x0f"), "must be 255 unless")
    X(CR, "network with a non-zero introducer_id", put(rnet_bytes, 26, b"\x01"), "introducer_id must be zero")
    X(CR, "network with a non-zero root_id", put(rnet_bytes, 57, b"\x01"), "root_id must be zero")
    X(CR, "transfer with a non-zero introducer_id", put(rxfer_bytes, 41, b"\x80"), "introducer_id must be zero")
    X(CR, "transfer with a non-zero root_id", put(rxfer_bytes, 42, b"\x01"), "root_id must be zero")
    A(CR, "optical with subtype 4", put(r1_bytes, 23, b"\x04"))
    for ok, note in ((0, ", a classical exchange alone"), (2, ", ML-KEM alone"),
                     (3, ", SSH with a classical exchange: what SSH can run is not a rule of this format"),
                     (4, ", SSH with a hybrid exchange"), (5, ", not defined in this draft"),
                     (14, ", not defined in this draft"), (15, ", unknown")):
        A(CR, "network with kex_bit %d%s" % (ok, note), put(rnet_bytes, 24, bytes([ok])))
    A(CR, "direct with a zero introducer_id and root_id: zero is no introducer's identifier, and 6.3 finds none",
      put(rdir_bytes, 26, bytes(32)))
    A(CR, "optical with a zero introducer_id", put(r1_bytes, 26, Z16))
    A(CR, "optical with a zero root_id", put(r1_bytes, 42, Z16))
    A(CR, "optical with a zero introducer_id and a zero root_id", put(r1_bytes, 26, bytes(32)))
    A(CR, "optical with a zero enrol_id: zero is an identifier like any other to a decoder", put(r1_bytes, 6, Z16))
    A(CR, "network with issued_at 0 and activated_on 0", put(rnet_bytes, 58, bytes(12)))

    # 12.1 and 12.3: SiteComponentRecord
    SCR = "SiteComponentRecord"
    X(SCR, "path 0", put(scr_relay, 38, b"\x00"), "path out of range")
    X(SCR, "path 3", put(scr_relay, 38, b"\x03"), "path out of range")
    X(SCR, "relay with hop 0", put(scr_relay, 39, b"\x00"), "hop out of range")
    X(SCR, "relay with hop 4", put(scr_relay, 39, b"\x04"), "hop out of range")
    X(SCR, "relay with kex_bit 100", put(scr_relay, 40, b"\x64"), "kex_bit out of range")
    X(SCR, "relay with operator_level 4", put(scr_relay, 41, b"\x04"), "operator_level out of range")
    X(SCR, "relay with operator_level 9", put(scr_relay, 41, b"\x09"), "operator_level out of range")
    X(SCR, "TLS with hop 1 (console)", put(scr_tls, 39, b"\x01"), "hop must be 3")
    X(SCR, "TLS with hop 2 (SSH)", put(scr_tls, 39, b"\x02"), "hop must be 3")
    X(SCR, "TLS with kex_bit 255", put(scr_tls, 40, b"\xff"), "must not be 255 on the TLS path")
    for bad in (16, 100, 254):
        X(SCR, "TLS with kex_bit %d: above 15 and not 255" % bad, put(scr_tls, 40, bytes([bad])), "kex_bit out of range")
    X(SCR, "relay with kex_bit 16", put(scr_relay, 40, b"\x10"), "kex_bit out of range")
    X(SCR, "relay with kex_bit 254", put(scr_relay, 40, b"\xfe"), "kex_bit out of range")
    X(SCR, "TLS with operator_level 1", put(scr_tls, 41, b"\x01"), "operator_level must be zero")
    X(SCR, "TLS with operator_level 3", put(scr_tls, 41, b"\x03"), "operator_level must be zero")
    A(SCR, "relay with hop 3 and kex_bit 1: on the relay path any listed value is accepted", put(scr_relay, 39, b"\x03\x01"))
    A(SCR, "relay with hop 2 (SSH) and kex_bit 4", put(scr_relay, 39, b"\x02\x04"))
    A(SCR, "relay with hop 1 (console) and kex_bit 9, not defined in this draft", put(scr_relay, 39, b"\x01\x09"))
    A(SCR, "relay with kex_bit 15 and operator_level 3", put(scr_relay, 40, b"\x0f\x03"))
    A(SCR, "relay with operator_level 0", put(scr_relay, 41, b"\x00"))
    for ok, note in ((0, ", a classical exchange alone"), (2, ", ML-KEM alone"),
                     (3, ", SSH with a classical exchange: what TLS can run is not a rule of this format"),
                     (4, ", SSH with a hybrid exchange"), (5, ", not defined in this draft"),
                     (7, ", not defined in this draft"), (14, ", not defined in this draft"),
                     (15, " (unknown): it is not 255")):
        A(SCR, "TLS with kex_bit %d%s" % (ok, note), put(scr_tls, 40, bytes([ok])))
    # 12.1, fields that take any value: `g`, `E`, `E_eff`
    A(SCR, "relay with g 0", put(scr_relay, 50, u32(0)))
    A(SCR, "TLS with g 0 and E_eff 0", put(scr_tls, 50, bytes(8)))
    A(SCR, "TLS with g 2^32 - 1 and E_eff 2^32 - 1", put(scr_tls, 50, b"\xff" * 8))
    A(SCR, "relay with a zero component_id and a zero site_id", put(scr_relay, 6, bytes(32)))

    # 12.4: QrPayload
    def qr_raw(flags, count, entries, introducer=intro_id):
        pre = header(0x01) + bytes([flags]) + introducer + enrol1 + bytes([count]) + entries
        return pre + qr_check(pre)

    entry, entry2 = u16(C1) + s1, u16(C2) + s1
    xe, xe2 = u16(C1) + s1 + b"\x02\x00\x00", u16(C2) + s1 + b"\x01\x00\x02"      # entries of a transfer payload
    assert qr_raw(0, 1, entry) == qr1
    X("QrPayload", "count 0", qr_raw(0, 0, b""), "count out of range")
    X("QrPayload", "count 5, with five entries in ascending order",
      qr_raw(0, 5, b"".join(u16(c) + s1 for c in range(1, 6))), "count out of range")
    X("QrPayload", "flags bit 1 set", qr_raw(2, 1, entry), "flags")
    X("QrPayload", "flags bit 7 set, with the transfer bit and a zero introducer_id", qr_raw(0x81, 1, xe, Z16), "flags")
    X("QrPayload", "count 2 with one entry", qr_raw(0, 2, entry))
    X("QrPayload", "count 1 with two entries", qr_raw(0, 1, entry + entry2))
    X("QrPayload", "check does not match", qr1[:-1] + bytes([qr1[-1] ^ 1]), "check mismatch")
    X("QrPayload", "check is the last 4 bytes of H, not the first", qr1[:-4] + H(qr1[:-4])[-4:], "check mismatch")
    X("QrPayload", "the same centre_id twice", qr_raw(0, 2, entry * 2), "strictly ascending")
    X("QrPayload", "centre_ids in descending order", qr_raw(0, 2, entry2 + entry), "strictly ascending")
    X("QrPayload", "transfer flag with a non-zero introducer_id", qr_raw(1, 1, xe), "transfer payload")
    # 12.4: a transfer entry is `centre_id u16 || t(32) || level u8 || kex_alts u16`. 12.1, Together:
    # "each of its entries ends with the three bytes ... No other payload has those bytes."
    X("QrPayload", "transfer flag with an entry of 34 bytes, the entry of Draft 0.7: no level and no kex_alts",
      qr_raw(1, 1, entry, Z16), "truncated")
    X("QrPayload", "no transfer flag with an entry of 37 bytes: no other payload has those bytes", qr_raw(0, 1, xe), "trailing")
    X("QrPayload", "no transfer flag and a zero introducer_id, with an entry of 37 bytes", qr_raw(0, 1, xe, Z16), "trailing")
    X("QrPayload", "transfer with level 4", qr_raw(1, 1, u16(C1) + s1 + b"\x04\x00\x00", Z16), "level out of range")
    X("QrPayload", "transfer with level 255", qr_raw(1, 1, u16(C1) + s1 + b"\xff\x00\x00", Z16), "level out of range")
    X("QrPayload", "transfer whose second entry has level 4", qr_raw(1, 2, xe + u16(C2) + s1 + b"\x04\x00\x02", Z16),
      "level out of range")
    X("QrPayload", "transfer with the same centre_id twice", qr_raw(1, 2, xe * 2, Z16), "strictly ascending")
    X("QrPayload", "transfer with centre_ids in descending order", qr_raw(1, 2, xe2 + xe, Z16), "strictly ascending")
    X("QrPayload", "transfer with count 0", qr_raw(1, 0, b"", Z16), "count out of range")
    X("QrPayload", "transfer with count 5, with five entries in ascending order",
      qr_raw(1, 5, b"".join(u16(c) + s1 + b"\x01\x00\x00" for c in range(1, 6)), Z16), "count out of range")
    A("QrPayload", "transfer with level 0 and kex_alts 0", qr_raw(1, 1, u16(C1) + s1 + b"\x00\x00\x00", Z16))
    A("QrPayload", "transfer with level 3 and kex_alts 0xFFFF: `kex_alts` takes any value",
      qr_raw(1, 1, u16(C1) + s1 + b"\x03\xff\xff", Z16))
    A("QrPayload", "transfer with two centres", qr_raw(1, 2, xe + xe2, Z16))
    A("QrPayload", "no transfer flag and a zero introducer_id: zero is an identifier like any other to a decoder",
      qr_raw(0, 1, entry, Z16))
    A("QrPayload", "no transfer flag, a zero introducer_id and two centres", qr_raw(0, 2, entry + entry2, Z16))
    A("QrPayload", "transfer flag with a zero introducer_id and one centre", qr_raw(1, 1, xe, Z16))
    A("QrPayload", "centre_ids 0 and 65535", qr_raw(0, 2, u16(0) + s1 + u16(65535) + s1))

    # 12.4: IssueRecord
    def ir_raw(sig_alg=2, channel=2, subtype=1, m=1, n=1, cs=None, es=None, expires=T0 + 600):
        cs = b"".join(u16(c + 1) for c in range(m)) if cs is None else cs
        es = (enrol1 + bytes(32) * m) * n if es is None else es
        return (header(0x02) + bytes([sig_alg]) + intro_id + bytes([channel, subtype]) + u64(expires)
                + bytes([m]) + cs + bytes([n]) + es)

    assert ir_raw(es=enrol1 + com1) == ir1_bytes
    X("IssueRecord", "sig_alg 0", ir_raw(sig_alg=0), "sig_alg out of range")
    X("IssueRecord", "sig_alg 4", ir_raw(sig_alg=4), "sig_alg out of range")
    X("IssueRecord", "channel 0", ir_raw(channel=0, subtype=0), "must be 1 or 2")
    X("IssueRecord", "channel 3 (network): an issue record is for channel 1 or 2", ir_raw(channel=3, subtype=0), "must be 1 or 2")
    X("IssueRecord", "channel 4 (transfer)", ir_raw(channel=4, subtype=0), "must be 1 or 2")
    X("IssueRecord", "channel 5", ir_raw(channel=5, subtype=0), "must be 1 or 2")
    X("IssueRecord", "optical with subtype 0", ir_raw(subtype=0), "subtype out of range")
    X("IssueRecord", "optical with subtype 9", ir_raw(subtype=9), "subtype out of range")
    X("IssueRecord", "direct with subtype 1", ir_raw(channel=1, subtype=1), "subtype must be zero")
    X("IssueRecord", "m 0", ir_raw(m=0), "m out of range")
    X("IssueRecord", "m 5, with five ascending centres and five commitments", ir_raw(m=5), "m out of range")
    # 12.4: "`n` is 1 to 50 whatever the `subtype`"
    X("IssueRecord", "n 0", ir_raw(n=0), "n out of range")
    X("IssueRecord", "n 51, with 51 entries", ir_raw(n=51), "n out of range")
    X("IssueRecord", "n 255, with 255 entries", ir_raw(n=255), "n out of range")
    X("IssueRecord", "m 2 with one centre_id and one C per entry", ir_raw(m=2, cs=u16(C1), es=enrol1 + com1))
    X("IssueRecord", "n 1 with two entries", ir_raw(n=1, es=(enrol1 + bytes(32)) * 2), "trailing")
    X("IssueRecord", "the same centre_id twice", ir_raw(m=2, cs=u16(C1) * 2), "strictly ascending")
    X("IssueRecord", "centre_ids in descending order", ir_raw(m=2, cs=u16(C2) + u16(C1)), "strictly ascending")
    A("IssueRecord", "direct with subtype 0, sig_alg 1", ir_raw(sig_alg=1, channel=1, subtype=0))
    A("IssueRecord", "optical with subtype 4", ir_raw(subtype=4))
    two_same = ir_raw(n=2)
    assert two_same[37:53] == two_same[85:101] == enrol1
    A("IssueRecord", "two entries with equal enrol_id values: a decoder does not compare them, and a centre refuses "
                     "the record in processing (6.2)", two_same)
    A("IssueRecord", "the same enrol_id in all of 50 entries", ir_raw(n=50))
    A("IssueRecord", "subtype 1 (just in time) with five entries: `n` is 1 to 50 whatever the subtype",
      ir_raw(subtype=1, n=5, es=b"".join(bytes([i]) * 16 + bytes(32) for i in range(1, 6))))
    A("IssueRecord", "subtype 1 with 50 entries", ir_raw(subtype=1, n=50, es=b"".join(bytes([i]) * 16 + bytes(32) for i in range(1, 51))))
    A("IssueRecord", "direct (subtype 0) with one entry", ir_raw(channel=1, subtype=0, n=1, es=bytes([7]) * 16 + bytes(32)))
    A("IssueRecord", "a zero introducer_id and a zero enrol_id", put(ir_raw(es=bytes(48)), 7, Z16))
    A("IssueRecord", "expires_at in 1970: a clock is needed to refuse it", ir_raw(expires=1))

    # 12.5: the three observed bytes of an ActivateRequest
    AQ = "ActivateRequest"
    X(AQ, "observed_channel 0", put(areq_bytes, 56, b"\x00\x00\xff"), "channel out of range")
    X(AQ, "observed_channel 5", put(areq_bytes, 56, b"\x05\x00\xff"), "channel out of range")
    X(AQ, "optical with observed_subtype 0", put(areq_bytes, 57, b"\x00"), "subtype out of range")
    X(AQ, "optical with observed_subtype 5", put(areq_bytes, 57, b"\x05"), "subtype out of range")
    X(AQ, "direct with observed_subtype 1", put(areq_bytes, 56, b"\x01\x01\xff"), "subtype must be zero")
    X(AQ, "optical with observed_kex 1", put(areq_bytes, 58, b"\x01"), "must be 255 unless")
    X(AQ, "network with observed_kex 255", put(areq_net_bytes, 58, b"\xff"), "must not be 255 for the network")
    for bad in (16, 77, 254):
        X(AQ, "network with observed_kex %d: above 15 and not 255" % bad, put(areq_net_bytes, 58, bytes([bad])),
          "kex_bit out of range")
    X(AQ, "optical with observed_kex 254", put(areq_bytes, 58, b"\xfe"), "kex_bit out of range")
    X(AQ, "network with observed_subtype 2", put(areq_net_bytes, 57, b"\x02"), "subtype must be zero")
    X(AQ, "observed bytes 9, 200, 77", put(areq_bytes, 56, b"\x09\xc8\x4d"), "channel out of range")
    A(AQ, "direct: observed bytes 1, 0, 255", put(areq_bytes, 56, b"\x01\x00\xff"))
    A(AQ, "optical with observed_subtype 4", put(areq_bytes, 57, b"\x04"))
    for ok, note in ((0, ""), (3, ", an SSH identifier"), (4, ", an SSH identifier"), (5, ", not defined in this draft"),
                     (14, ", not defined in this draft"), (15, ", unknown")):
        A(AQ, "network with observed_kex %d%s" % (ok, note), put(areq_net_bytes, 58, bytes([ok])))

    # 12.1: "A structure inside another is decoded by all of its own rules, its header included":
    # "the record in an `ActivateResponse`".
    ARS = "ActivateResponse"
    assert aresp_bytes[54:60] == header(0x05) and aresp_bytes[124:128] == LegClaim.encode(claim_d)
    X(ARS, "nested R has the type of a SiteComponentRecord", put(aresp_bytes, 59, b"\x08"), "unexpected type")
    X(ARS, "nested R has the type of the ActivateResponse around it", put(aresp_bytes, 59, b"\x04"), "unexpected type")
    X(ARS, "nested R has type 0x0E, not in the table of 12.2", put(aresp_bytes, 59, b"\x0e"), "unknown type")
    X(ARS, "nested R has version 7", put(aresp_bytes, 56, b"\x07"), "bad version")
    X(ARS, "nested R has version 0", put(aresp_bytes, 56, b"\x00"), "bad version")
    X(ARS, "nested R has bad magic", put(aresp_bytes, 54, b"mc"), "bad magic")
    X(ARS, "nested R has suite 0x00F0", put(aresp_bytes, 57, b"\x00\xf0"), "bad suite")
    X(ARS, "nested R has a zeroed header", put(aresp_bytes, 54, bytes(6)), "bad magic")
    X(ARS, "nested R has a non-zero reserved byte", put(aresp_bytes, 79, b"\xff"), "reserved")
    X(ARS, "nested R has channel 9", put(aresp_bytes, 76, b"\x09"), "channel out of range")
    X(ARS, "nested R is optical with kex_bit 1", put(aresp_bytes, 78, b"\x01"), "must be 255 unless")
    X(ARS, "nested R is optical with kex_bit 200", put(aresp_bytes, 78, b"\xc8"), "kex_bit out of range")
    X(ARS, "claim level 4", put(aresp_bytes, 124, b"\x04"), "level out of range")
    A(ARS, "claim with kex_alts bit 8, which 5.9 does not define", put(aresp_bytes, 126, b"\x01\x00"))
    A(ARS, "claim with kex_alts 0x7FE0: bits 5 to 14", put(aresp_bytes, 126, b"\x7f\xe0"))
    A(ARS, "nested R is optical with a zero introducer_id", put(aresp_bytes, 54 + 26, Z16))
    A(ARS, "a zero account_id: zero is an identifier like any other to a decoder", put(aresp_bytes, 6, Z16))
    A(ARS, "nested R names another enrol_id than the request did: the device checks that (6.4), with the request",
      put(aresp_bytes, 54 + 6, bytes([0xEE]) * 16))

    # 12.5: the three observed bytes of a SiteActivateRequest
    SQ = "SiteActivateRequest"
    X(SQ, "observed_path 0", put(sreq_bytes, 72, b"\x00"), "path out of range")
    X(SQ, "observed_path 3", put(sreq_bytes, 72, b"\x03"), "path out of range")
    X(SQ, "relay with observed_hop 0", put(sreq_bytes, 73, b"\x00"), "hop out of range")
    X(SQ, "relay with observed_hop 4", put(sreq_bytes, 73, b"\x04"), "hop out of range")
    X(SQ, "relay with observed_kex 77", put(sreq_bytes, 74, b"\x4d"), "kex_bit out of range")
    X(SQ, "relay with observed_kex 16", put(sreq_bytes, 74, b"\x10"), "kex_bit out of range")
    for bad in (16, 254):
        X(SQ, "TLS with observed_kex %d: above 15 and not 255" % bad, put(sreq2_bytes, 74, bytes([bad])), "kex_bit out of range")
    X(SQ, "TLS with observed_hop 1", put(sreq2_bytes, 73, b"\x01"), "hop must be 3")
    X(SQ, "TLS with observed_kex 255", put(sreq2_bytes, 74, b"\xff"), "must not be 255 on the TLS path")
    X(SQ, "observed bytes 9, 9, 77", put(sreq_bytes, 72, b"\x09\x09\x4d"), "path out of range")
    A(SQ, "relay with observed_hop 3 and observed_kex 4", put(sreq_bytes, 73, b"\x03\x04"))
    A(SQ, "relay with observed_hop 2 and observed_kex 255", put(sreq_bytes, 73, b"\x02\xff"))
    for ok, note in ((0, ""), (3, ", an SSH identifier"), (4, ", an SSH identifier"), (5, ", not defined in this draft"),
                     (14, ", not defined in this draft"), (15, ", unknown")):
        A(SQ, "TLS with observed_kex %d%s" % (ok, note), put(sreq2_bytes, 74, bytes([ok])))
    A(SQ, "relay with observed_hop 1 and observed_kex 14, not defined in this draft", put(sreq_bytes, 73, b"\x01\x0e"))
    # 12.5: "A decoder accepts any 32 bytes" of `site_auth`. Whether this is the site's first
    # component is the centre's knowledge (12.1).
    assert not any(sreq_bytes[79:111]) and any(sreq2_bytes[79:111])
    A(SQ, "relay with a site_auth that is not zero: whether this is a first component only the centre knows",
      put(sreq_bytes, 79, b"\x01" * 32))
    A(SQ, "relay with a site_auth whose last byte alone is not zero", put(sreq_bytes, 110, b"\x80"))
    A(SQ, "TLS with a zero site_auth: the centre refuses it for a later component, in processing", put(sreq2_bytes, 79, Z32))
    A(SQ, "TLS with E 0", put(sreq2_bytes, 75, u32(0)))
    A(SQ, "relay with E 2^32 - 1", put(sreq_bytes, 75, b"\xff" * 4))

    SRS = "SiteActivateResponse"
    assert sresp_bytes[38:44] == header(0x08) and sresp2_bytes[96:100] == LegClaim.encode(claim_s)
    X(SRS, "nested SiteComponentRecord has the type of a ComponentRecord", put(sresp_bytes, 43, b"\x05"), "unexpected type")
    X(SRS, "nested SiteComponentRecord has the type of the SiteActivateResponse around it", put(sresp_bytes, 43, b"\x07"),
      "unexpected type")
    X(SRS, "nested SiteComponentRecord has suite 0x00F0", put(sresp_bytes, 41, b"\x00\xf0"), "bad suite")
    X(SRS, "nested SiteComponentRecord has version 7", put(sresp_bytes, 40, b"\x07"), "bad version")
    X(SRS, "nested SiteComponentRecord has bad magic", put(sresp2_bytes, 38, b"CM"), "bad magic")
    X(SRS, "nested SiteComponentRecord has path 3", put(sresp_bytes, 76, b"\x03"), "path out of range")
    X(SRS, "nested SiteComponentRecord is TLS with operator_level 2", put(sresp2_bytes, 79, b"\x02"),
      "operator_level must be zero")
    X(SRS, "nested SiteComponentRecord is TLS with hop 1", put(sresp2_bytes, 77, b"\x01"), "hop must be 3")
    X(SRS, "nested SiteComponentRecord is TLS with kex_bit 16", put(sresp2_bytes, 78, b"\x10"), "kex_bit out of range")
    X(SRS, "claim level 255", put(sresp_bytes, 96, b"\xff"), "level out of range")
    A(SRS, "nested SiteComponentRecord is TLS with kex_bit 4, an SSH identifier", put(sresp2_bytes, 78, b"\x04"))
    A(SRS, "nested SiteComponentRecord is TLS with kex_bit 11, not defined in this draft", put(sresp2_bytes, 78, b"\x0b"))
    A(SRS, "nested SiteComponentRecord has g 0", put(sresp2_bytes, 38 + 50, u32(0)))
    A(SRS, "claim with kex_alts 0x7FE0: bits 5 to 14", put(sresp2_bytes, 98, b"\x7f\xe0"))
    A(SRS, "claim with kex_alts bit 10 alone", put(sresp_bytes, 98, b"\x04\x00"))

    # 12.5: SiteComponentRequest
    assert len(scq[2]) == 7937 and len(scq[3]) == 17169 and scq[2][80] == 2 and scq[3][80] == 3
    X("SiteComponentRequest", "sig_alg 0", put(scq[2], 80, b"\x00"), "sig_alg out of range")
    X("SiteComponentRequest", "sig_alg 4", put(scq[2], 80, b"\x04"), "sig_alg out of range")
    X("SiteComponentRequest", "sig_alg 1 with a signature of 29,792 bytes: an online key signs with 2 or 3",
      scq[2][:80] + b"\x01" + bytes(SIG_LEN[1]), "2 or 3")
    X("SiteComponentRequest", "sig_alg 3 with a signature of the length for sig_alg 2", put(scq[2], 80, b"\x03"), "truncated")
    X("SiteComponentRequest", "sig_alg 2 with a signature of the length for sig_alg 3", put(scq[3], 80, b"\x02"), "trailing")
    X("SiteComponentRequest", "no signature", scq[2][:81], "truncated")

    # 12.6: ExchangeRequest and ExchangeResponse
    X("ExchangeRequest", "length prefix one more than the bytes present", put(xreq, 32, u32(len(xreq) - 36 + 1)), "truncated")
    X("ExchangeRequest", "length prefix one less than the bytes present", put(xreq, 32, u32(len(xreq) - 36 - 1)), "trailing")
    X("ExchangeRequest", "sealed of 0 bytes: shorter than a tag", xreq[:32] + u32(0), "shorter than a tag")
    X("ExchangeRequest", "sealed of 15 bytes: shorter than a tag", xreq[:32] + u32(15) + bytes(15), "shorter than a tag")
    X("ExchangeResponse", "sealed of 15 bytes: shorter than a tag", xresp[:32] + u32(15) + bytes(15), "shorter than a tag")
    X("ExchangeResponse", "length prefix 0xFFFFFFFF", xresp[:32] + b"\xff" * 4 + xresp[36:], "exceeds its maximum")
    X("ExchangeResponse", "no length prefix and no sealed bytes", xresp[:32], "truncated")
    # The two cases at 1 MiB + 16 and 1 MiB + 17 are in check_large() below and are not exported.
    A("ExchangeRequest", "sealed of 16 bytes, the minimum: the envelope is refused only below 16 or above 1 MiB + 16",
      xreq[:32] + u32(16) + bytes(16))
    A("ExchangeRequest", "sealed of 17 bytes: the multiple of 256 is a rule of the body, applied once it is opened",
      xreq[:32] + u32(17) + bytes(17))
    A("ExchangeResponse", "sealed of 16 + 255 bytes", xresp[:32] + u32(271) + bytes(271))
    A("ExchangeRequest", "a zero account_id, centre_id 0 and n 0: zero is an identifier like any other to a decoder",
      header(0x10) + bytes(26) + u32(272) + bytes(272))

    # 12.6: request_body
    X("request_body", "req_type 10", put(body_ping, 0, b"\x0a"), "unknown req_type")
    X("request_body", "req_type 255", put(body_ping, 0, b"\xff"), "unknown req_type")
    X("request_body", "req_type 10 with the payload of a Fetch", _pad(b"\x0a" + u32(19) + b"\x01" + u16(16) + enrol1),
      "unknown req_type")
    X("request_body", "Present grant with an empty payload", put(body_ping, 0, b"\x09"), "truncated")
    X("request_body", "last padding byte is 1", body_ping[:-1] + b"\x01", "padding is not all zero")
    X("request_body", "first padding byte is 0x80", put(body_ping, 5, b"\x80"), "padding is not all zero")
    X("request_body", "no padding: 5 bytes", body_ping[:5], "multiple of 256")
    X("request_body", "padded to 255 bytes", body_ping[:-1], "multiple of 256")
    X("request_body", "padded to 257 bytes", body_ping + b"\x00", "multiple of 256")
    X("request_body", "padded to 512 bytes where 256 suffice", body_ping + bytes(256), "padding is not shorter")
    X("request_body", "an aligned body followed by 256 zero bytes", aligned + bytes(256), "padding is not shorter")
    X("request_body", "empty input", b"", "truncated")
    X("request_body", "payload length prefix runs past the end", put(body_ping, 1, u32(252)), "truncated")
    # 12.6: "A payload that is not exactly what its row lists is malformed, in a request and in a
    # response whose `status` is zero." The row of a Ping lists "Empty".
    X("request_body", "Ping with a one-byte payload", _pad(b"\x00" + u32(1) + b"\x00"), "trailing")
    X("request_body", "Ping with a one-byte payload of 0xFF", _pad(b"\x00" + u32(1) + b"\xff"), "trailing")
    X("request_body", "Retire with a one-byte payload", _pad(b"\x07" + u32(1) + b"\x00"), "trailing")
    X("request_body", "Add component payload one byte short", _pad(b"\x01" + u32(82) + addreq_bytes[:82]), "truncated")
    X("request_body", "Ticket payload one byte long", _pad(b"\x03" + u32(49) + site + bind + b"\x00"), "trailing")
    X("request_body", "Fetch kind 0", _pad(b"\x08" + u32(3) + b"\x00\x00\x00"), "unknown Fetch kind")
    X("request_body", "Fetch kind 7", _pad(b"\x08" + u32(3) + b"\x07\x00\x00"), "unknown Fetch kind")
    X("request_body", "Fetch kind 255 with a 4-byte key", _pad(b"\x08" + u32(7) + b"\xff" + u16(4) + u32(1)), "unknown Fetch kind")
    # 12.6: kind 6 has the key "`version u32`, 4 bytes"
    X("request_body", "Fetch kind 6 with an empty key", _pad(b"\x08" + u32(3) + b"\x06\x00\x00"), "wrong length for its kind")
    X("request_body", "Fetch kind 6 with a 3-byte key", _pad(b"\x08" + u32(6) + b"\x06" + u16(3) + bytes(3)),
      "wrong length for its kind")
    X("request_body", "Fetch kind 6 with a 5-byte key", _pad(b"\x08" + u32(8) + b"\x06" + u16(5) + bytes(5)),
      "wrong length for its kind")
    X("request_body", "Fetch kind 6 with a 16-byte key", _pad(b"\x08" + u32(19) + b"\x06" + u16(16) + enrol1),
      "wrong length for its kind")
    X("request_body", "Fetch kind 4 with a 4-byte key, the key of kind 6", _pad(b"\x08" + u32(7) + b"\x04" + u16(4) + u32(1)),
      "wrong length for its kind")
    A("request_body", "Fetch kind 6 for version 0", _pad(b"\x08" + u32(7) + b"\x06" + u16(4) + u32(0)))
    A("request_body", "Fetch kind 6 for version 2^32 - 1", _pad(b"\x08" + u32(7) + b"\x06" + u16(4) + b"\xff" * 4))
    X("request_body", "Fetch key length prefix runs past the payload", _pad(b"\x08" + u32(19) + b"\x01" + u16(17) + enrol1), "truncated")
    X("request_body", "Fetch kind 1 with a 15-byte key", _pad(b"\x08" + u32(18) + b"\x01" + u16(15) + enrol1[:15]),
      "wrong length for its kind")
    X("request_body", "Fetch kind 1 with a 17-byte key", _pad(b"\x08" + u32(20) + b"\x01" + u16(17) + enrol1 + b"\x00"),
      "wrong length for its kind")
    X("request_body", "Fetch kind 2 with an empty key", _pad(b"\x08" + u32(3) + b"\x02" + u16(0)), "wrong length for its kind")
    X("request_body", "Fetch kind 3 with a 32-byte key", _pad(b"\x08" + u32(35) + b"\x03" + u16(32) + bind),
      "wrong length for its kind")
    X("request_body", "Fetch kind 4 with a one-byte key", _pad(b"\x08" + u32(4) + b"\x04" + u16(1) + b"\x00"),
      "wrong length for its kind")
    X("request_body", "Fetch kind 5 with a 16-byte key", _pad(b"\x08" + u32(19) + b"\x05" + u16(16) + enrol1),
      "wrong length for its kind")
    # 12.1: the observed bytes of an add request, and "the `IssueRecord` of an issue request",
    # are checked when the whole body is read.
    add_body = lambda three: _pad(b"\x01" + u32(83) + put(addreq_bytes, 48, three))
    assert add_body(b"\x02\x03\xff") == body_add
    X("request_body", "Add component: network with observed_kex 16", add_body(b"\x03\x00\x10"), "kex_bit out of range")
    X("request_body", "Add component: network with observed_kex 254", add_body(b"\x03\x00\xfe"), "kex_bit out of range")
    X("request_body", "Add component: network with observed_kex 255", add_body(b"\x03\x00\xff"), "must not be 255")
    for ok in (3, 4, 5, 14, 15):
        A("request_body", "Add component: network with observed_kex %d" % ok, add_body(bytes([3, 0, ok])))
    ipl4 = encode_request_payload(2, issue_pl4)
    assert aligned[5:] == ipl4 and aligned[9:15] == header(0x02) and aligned[45] == 10
    X("request_body", "Issue whose IssueRecord has version 7", put(aligned, 9 + 2, b"\x07"), "bad version")
    X("request_body", "Issue whose IssueRecord has the type of a ComponentRecord", put(aligned, 9 + 5, b"\x05"), "unexpected type")
    X("request_body", "Issue whose IssueRecord has bad magic", put(aligned, 9, b"\x00\x00"), "bad magic")
    A("request_body", "Issue whose IssueRecord has the same enrol_id in its first two entries: the centre refuses it "
                      "in processing (6.2)", put(aligned, 46 + 48, aligned[46:62]))

    # 12.6: request payloads
    RP = "request_payload"
    X(RP, "Transfer without close_old", transfer_bytes[:-1], "truncated", req_type=5)
    X(RP, "Transfer with close_old 2", put(transfer_bytes, 48, b"\x02"), "close_old out of range", req_type=5)
    X(RP, "Transfer with close_old 255", put(transfer_bytes, 48, b"\xff"), "close_old out of range", req_type=5)
    X(RP, "Rotate revocation with 33 bytes", bytes(33), "trailing", req_type=6)
    X(RP, "Relay site component with 15 bytes", bytes(15), "truncated", req_type=4)
    X(RP, "Add component: observed_channel 0", put(addreq_bytes, 48, b"\x00\x00\xff"), "channel out of range", req_type=1)
    X(RP, "Add component: optical with observed_subtype 0", put(addreq_bytes, 49, b"\x00"), "subtype out of range", req_type=1)
    X(RP, "Add component: direct with observed_subtype 3", put(addreq_bytes, 48, b"\x01"), "subtype must be zero", req_type=1)
    X(RP, "Add component: optical with observed_kex 1", put(addreq_bytes, 50, b"\x01"), "must be 255 unless", req_type=1)
    X(RP, "Add component: network with observed_kex 255", put(addreq_bytes, 48, b"\x03\x00\xff"),
      "must not be 255 for the network", req_type=1)
    for bad in (16, 254):
        X(RP, "Add component: network with observed_kex %d" % bad, put(addreq_bytes, 48, bytes([3, 0, bad])),
          "kex_bit out of range", req_type=1)
    for ok in (2, 3, 4, 5, 6, 14, 15):
        A(RP, "Add component: network with observed_kex %d" % ok, put(addreq_bytes, 48, bytes([3, 0, ok])), req_type=1)
    A(RP, "Add component: transfer, observed bytes 4, 0, 255", put(addreq_bytes, 48, b"\x04\x00\xff"), req_type=1)
    ipl = encode_request_payload(2, issue_pl)
    X(RP, "Issue with one seed too many", ipl + bytes(32), "trailing", req_type=2)
    X(RP, "Issue with no seed", ipl[:-32], "truncated", req_type=2)
    X(RP, "Issue whose IssueRecord length prefix is one too long, taking in a byte of the next field",
      put(ipl, 0, u32(len(ir1_bytes) + 1)), req_type=2)
    X(RP, "Issue whose IssueRecord has version 7", put(ipl, 4 + 2, b"\x07"), "bad version", req_type=2)
    X(RP, "Issue whose IssueRecord has suite 0x00F0", put(ipl, 4 + 3, b"\x00\xf0"), "bad suite", req_type=2)
    X(RP, "Issue whose IssueRecord has the type of a QrPayload", put(ipl, 4 + 5, b"\x01"), "unexpected type", req_type=2)
    X(RP, "Issue whose IssueRecord is for channel 3", put(ipl, 4 + 23, b"\x03\x00"), "must be 1 or 2", req_type=2)
    X(RP, "Issue with issue_sig one byte short for sig_alg 2",
      u32(len(ir1_bytes)) + ir1_bytes + u16(SIG_LEN[2] - 1) + sig_ir1[:-1] + ir1_seeds[0][0],
      "wrong length for sig_alg", req_type=2)
    X(RP, "Issue with issue_sig of the length for sig_alg 3 under a record with sig_alg 2",
      u32(len(ir1_bytes)) + ir1_bytes + u16(SIG_LEN[3]) + bytes(SIG_LEN[3]) + ir1_seeds[0][0],
      "wrong length for sig_alg", req_type=2)

    # 12.6: response_body, read with the `req_type` of its request, which is all a decoder has of
    # that request (12.1)
    RB = "response_body"
    X(RB, "status 7", put(rbody_ping, 0, b"\x07"), "status out of range", req_type=0)
    X(RB, "status 255", put(rbody_ping, 0, b"\xff"), "status out of range", req_type=0)
    X(RB, "claim level 4", put(rbody_ping, 1, b"\x04"), "level out of range", req_type=0)
    A(RB, "claim with kex_alts bit 5, which 5.9 does not define", put(rbody_ping, 3, b"\x00\x20"), req_type=0)
    A(RB, "claim with kex_alts 0x7FE0: bits 5 to 14", put(rbody_ping, 3, b"\x7f\xe0"), req_type=0)
    X(RB, "padding byte is 1", rbody_ping[:-1] + b"\x01", "padding is not all zero", req_type=0)
    X(RB, "no padding: 10 bytes", rbody_ping[:10], "multiple of 256", req_type=0)
    X(RB, "an aligned body followed by 256 zero bytes", rb_aligned + bytes(256), "padding is not shorter", req_type=8)
    X(RB, "count 1 with no notice, then a 3-byte payload", _pad(b"\x00" + bytes(4) + b"\x01" + u32(3) + b"abc"), "truncated",
      req_type=0)
    X(RB, "notice data length prefix runs past the end", _pad(b"\x00" + bytes(4) + b"\x01" + b"\x01" + u16(300) + u32(0)),
      "truncated", req_type=0)
    X(RB, "payload length prefix runs past the end", put(rbody_ping, 6, u32(251)), "truncated", req_type=0)

    # 12.6: "A response whose `status` is not zero has an empty payload, whichever request of the
    # table was asked, and one with anything in it is malformed."
    def nz(status, payload):
        return _pad(bytes([status]) + bytes(4) + b"\x00" + u32(len(payload)) + payload)

    for st in (1, 2, 3, 4, 5, 6):
        X(RB, "status %d with a one-byte payload, answering a Ping" % st, nz(st, b"\x00"), "empty payload", req_type=0)
    A(RB, "status 6 with an empty payload, answering a Ticket: this centre does not serve that req_type", nz(6, b""), req_type=3)
    A(RB, "status 6 with an empty payload, answering a Present grant", nz(6, b""), req_type=9)
    X(RB, "status 1 with a one-byte payload, answering a Fetch", nz(1, b"\x00"), "empty payload", req_type=8)
    X(RB, "status 4 with a one-byte payload, answering an Issue, whose payload at status 0 is one byte", nz(4, b"\x01"),
      "empty payload", req_type=2)
    X(RB, "status 1 with a 3-byte payload, answering a Rotate revocation", nz(1, b"abc"), "empty payload", req_type=6)
    X(RB, "status 4 with the payload a Ticket response has at status 0: empty whichever request was asked", nz(4, tkt_pl),
      "empty payload", req_type=3)
    X(RB, "status 5 answering a Fetch, with four zero bytes, an empty `data` behind its length: the payload itself is empty",
      nz(5, u32(0)), "empty payload", req_type=8)
    A(RB, "status 1 with an empty payload, answering a Fetch: no `data` and no length for it", nz(1, b""), req_type=8)
    A(RB, "status 5 with an empty payload, answering an Add component", nz(5, b""), req_type=1)
    A(RB, "status 3 with a notice and an empty payload",
      _pad(b"\x03" + bytes(4) + b"\x01" + b"\x09" + u16(2) + b"hi" + u32(0)), req_type=3)

    # 12.1: the payload is read with the `req_type` of the request. The same bytes are one
    # thing after one request and another after the next.
    def ok(payload):
        return _pad(b"\x00" + bytes(4) + b"\x00" + u32(len(payload)) + payload)

    X(RB, "status 0 with a one-byte payload, answering a Ping, whose payload is empty", ok(b"\x00"), "trailing", req_type=0)
    X(RB, "status 0 with a one-byte payload, answering a Retire", ok(b"\x00"), "trailing", req_type=7)
    A(RB, "the same bytes answering an Issue: accepted 0", ok(b"\x00"), req_type=2)
    X(RB, "status 0 with an empty payload, answering a Fetch, whose payload is `data bytes<u32>`", ok(b""), "truncated", req_type=8)
    X(RB, "status 0 with an empty payload, answering an Add component", ok(b""), "truncated", req_type=1)
    X(RB, "status 0 with an empty payload, answering a Ticket", ok(b""), "truncated", req_type=3)
    X(RB, "status 0 with an empty payload, answering an Issue", ok(b""), "truncated", req_type=2)
    A(RB, "the same bytes answering a Rotate revocation", ok(b""), req_type=6)
    A(RB, "the same bytes answering a Transfer", ok(b""), req_type=5)
    X(RB, "status 0 answering a Relay site component with a SiteComponentReply and its header: 54 bytes where the "
          "payload is 48", ok(encode_SiteComponentReply({"component_id": comp1, "sk": sk1})), "trailing", req_type=4)
    A(RB, "status 0 answering a Relay site component with 48 bytes", ok(comp1 + sk1), req_type=4)
    X(RB, "the answer to an Add component, read as the answer to a Ticket", rbody_add, req_type=3)
    X(RB, "the answer to a Ticket, read as the answer to an Add component", rbody_tkt, req_type=1)

    # 12.1: "A structure inside another is decoded by all of its own rules, its header included":
    # "the record in ... an add response", "each `Ticket` ... of a ticket response", "every claim".
    assert rbody_add[42:48] == header(0x05) and rbody_add[112:116] == rbody_add[1:5] == LegClaim.encode(claim3)
    assert rbody_tkt[42:48] == header(0x20) and rbody_tkt[198:206] == LegClaim.encode(claim_d) + LegClaim.encode(claim_s)
    X(RB, "Add component: the record has version 7", put(rbody_add, 44, b"\x07"), "bad version", req_type=1)
    X(RB, "Add component: the record has the type of a SiteComponentRecord", put(rbody_add, 47, b"\x08"), "unexpected type",
      req_type=1)
    X(RB, "Add component: the record has bad magic", put(rbody_add, 42, b"XX"), "bad magic", req_type=1)
    X(RB, "Add component: the record has suite 0x0000", put(rbody_add, 45, b"\x00\x00"), "bad suite", req_type=1)
    X(RB, "Add component: the record has a non-zero reserved byte", put(rbody_add, 42 + 25, b"\x01"), "reserved", req_type=1)
    X(RB, "Add component: the record is optical with kex_bit 16", put(rbody_add, 42 + 24, b"\x10"), "kex_bit out of range",
      req_type=1)
    X(RB, "Add component: the claim of the payload has level 4", put(rbody_add, 112, b"\x04"), "level out of range", req_type=1)
    # 12.6, Add component: "The `claim` of the payload equals the `claim` of the body around
    # it. The device compares them (section 6.6). A decoder does not."
    A(RB, "Add component: the claim of the payload differs from the claim of the body: the device compares them (6.6), "
          "a decoder does not", put(rbody_add, 112, b"\x01\x00\x00\x02"), req_type=1)
    A(RB, "Add component: the claim of the body is level 0 and the claim of the payload level 3", put(rbody_add, 1, bytes(4)),
      req_type=1)
    A(RB, "Add component: both claims with kex_alts 0x7FE0", put(put(rbody_add, 3, b"\x7f\xe0"), 114, b"\x7f\xe0"), req_type=1)
    A(RB, "Add component: the record is optical with a zero introducer_id and root_id", put(rbody_add, 42 + 26, bytes(32)),
      req_type=1)
    X(RB, "Ticket: the Ticket has version 7", put(rbody_tkt, 44, b"\x07"), "bad version", req_type=3)
    X(RB, "Ticket: the Ticket has the type of a FirstContact", put(rbody_tkt, 47, b"\x21"), "unexpected type", req_type=3)
    X(RB, "Ticket: the Ticket has bad magic", put(rbody_tkt, 42, b"\x00C"), "bad magic", req_type=3)
    X(RB, "Ticket: the Ticket has suite 0x00F0", put(rbody_tkt, 45, b"\x00\xf0"), "bad suite", req_type=3)
    X(RB, "Ticket: device_claim level 4", put(rbody_tkt, 198, b"\x04"), "level out of range", req_type=3)
    A(RB, "Ticket: device_claim and site_claim with kex_alts 0x7FE0", put(put(rbody_tkt, 200, b"\x7f\xe0"), 204, b"\x7f\xe0"),
      req_type=3)
    A(RB, "Ticket: the head of the Ticket has g 0 and E 0", put(rbody_tkt, 42 + 24, bytes(8)), req_type=3)
    A(RB, "Ticket: the head of the Ticket names centre 65535 and a zero site_id: the device checks whom it asked (7.3), "
          "and a decoder has no such rule", put(rbody_tkt, 42 + 6, b"\xff\xff" + Z16), req_type=3)
    # 12.7: "A decoder does not compare a ticket's two times with each other, in a ticket body or
    # in a ticket response."
    A(RB, "Ticket: expires_at is issued_at plus 601: a decoder does not compare a ticket's two times (12.7); the device "
          "does when it reads the response (7.3)", put(rbody_tkt, 218, u64(T0 + 621)), req_type=3)
    A(RB, "Ticket: record_version 0 and E_eff 0: each is compared with something the decoder does not hold",
      put(rbody_tkt, 226, bytes(8)), req_type=3)
    # 12.1: "Opaque bytes are not looked into": the `data` of a fetch and of a notice.
    A(RB, "Fetch: five bytes of `data` that are no IssueRecord and no structure of layer 5: opaque", ok(u32(5) + b"hello"),
      req_type=8)
    A(RB, "Fetch: `data` is the answer for kind 1 with the IssueRecord's version set to 7: opaque here, and refused by "
          "whoever asked, as FetchKind1Data", ok(u32(len(fetch1)) + put(fetch1, 4 + 2, b"\x07")), req_type=8)
    X(RB, "Fetch: the length of `data` is one more than the bytes left in the payload", ok(u32(6) + b"hello"), "truncated",
      req_type=8)
    X(RB, "Fetch: one byte after `data`, inside the payload", ok(u32(4) + b"hello"), "trailing", req_type=8)
    A(RB, "Fetch: empty data", ok(u32(0)), req_type=8)
    # The two cases at 1 MiB and 1 MiB + 256 are in check_large() below and are not exported.
    A(RB, "padding of 255 bytes, the longest", _pad(b"\x00" + bytes(4) + b"\x00" + u32(247) + u32(243) + bytes(243)), req_type=8)
    A(RB, "one notice, number 1, with 20 bytes of data: a receiver ignores a notice it does not know",
      _pad(b"\x00" + LegClaim.encode(claim_d) + b"\x01" + b"\x01" + u16(20) + rnd(20) + u32(len(fetch_pl)) + fetch_pl),
      req_type=8)
    A(RB, "three notices, numbers 0, 7 and 255, one with empty data",
      _pad(b"\x00" + LegClaim.encode(claim_d) + b"\x03" + b"\x00" + u16(0) + b"\x07" + u16(300) + rnd(300)
           + b"\xff" + u16(1) + rnd(1) + u32(0)), req_type=0)
    A(RB, "status 0 with an empty payload and 255 notices of no data",
      _pad(b"\x00" + bytes(4) + b"\xff" + (b"\x01" + u16(0)) * 255 + u32(0)), req_type=0)

    # 12.6: response payloads
    XP = "response_payload"
    X(XP, "Ping with one byte", b"\x00", "trailing", req_type=0)
    X(XP, "Issue with no accepted byte", b"", "truncated", req_type=2)
    X(XP, "Issue with two bytes", b"\x01\x00", "trailing", req_type=2)
    assert addresp_bytes[32:38] == header(0x05) and tkt_pl[32:38] == header(0x20)
    X(XP, "Add component: nested R has the wrong type", put(addresp_bytes, 32 + 5, b"\x08"), "unexpected type", req_type=1)
    X(XP, "Add component: nested R has version 7", put(addresp_bytes, 32 + 2, b"\x07"), "bad version", req_type=1)
    X(XP, "Add component: nested R has bad magic", put(addresp_bytes, 32, b"CM"), "bad magic", req_type=1)
    X(XP, "Add component: nested R has suite 0x0100", put(addresp_bytes, 32 + 3, b"\x01\x00"), "bad suite", req_type=1)
    X(XP, "Add component: nested R is optical with kex_bit 0", put(addresp_bytes, 32 + 24, b"\x00"), "must be 255 unless",
      req_type=1)
    X(XP, "Add component: nested R is optical with kex_bit 254", put(addresp_bytes, 32 + 24, b"\xfe"), "kex_bit out of range",
      req_type=1)
    X(XP, "Add component: 137 bytes", addresp_bytes[:-1], "truncated", req_type=1)
    X(XP, "Add component: claim level 4", put(addresp_bytes, 102, b"\x04"), "level out of range", req_type=1)
    A(XP, "Add component: claim with kex_alts bit 9, which 5.9 does not define", put(addresp_bytes, 104, b"\x02\x00"), req_type=1)
    A(XP, "Add component: claim with kex_alts 0x7FE0: bits 5 to 14", put(addresp_bytes, 104, b"\x7f\xe0"), req_type=1)
    X(XP, "Ticket: nested Ticket has the wrong type", put(tkt_pl, 32 + 5, b"\x21"), "unexpected type", req_type=3)
    X(XP, "Ticket: nested Ticket has version 7", put(tkt_pl, 32 + 2, b"\x07"), "bad version", req_type=3)
    X(XP, "Ticket: nested Ticket has version 9", put(tkt_pl, 32 + 2, b"\x09"), "bad version", req_type=3)
    X(XP, "Ticket: nested Ticket has bad magic", put(tkt_pl, 32, b"mc"), "bad magic", req_type=3)
    X(XP, "Ticket: nested Ticket has suite 0x00F0", put(tkt_pl, 32 + 3, b"\x00\xf0"), "bad suite", req_type=3)
    X(XP, "Ticket: nested Ticket has type 0x24, not in the table of 12.2", put(tkt_pl, 32 + 5, b"\x24"), "unknown type", req_type=3)
    X(XP, "Ticket: device_claim level 4", put(tkt_pl, 32 + 156, b"\x04"), "level out of range", req_type=3)
    # 12.6: the response ends `record_version u32 || E_eff u32`. Draft 0.7 ended it `site_state bytes<u32>`.
    assert tkt_pl[216:224] == u32(1) + u32(EPOCH)
    X(XP, "Ticket: 220 bytes, the response of Draft 0.7 with an empty site_state: no E_eff", tkt_pl[:216] + u32(0), "truncated",
      req_type=3)
    X(XP, "Ticket: 216 bytes: no record_version and no E_eff", tkt_pl[:216], "truncated", req_type=3)
    X(XP, "Ticket: 260 bytes, the response of Draft 0.7 with 40 bytes of site_state", tkt_pl[:216] + u32(40) + rnd(40), "trailing",
      req_type=3)
    X(XP, "Fetch: data length prefix one too long", put(fetch_pl, 0, u32(len(fetch1) + 1)), "truncated", req_type=8)
    X(XP, "Relay site component: 47 bytes", bytes(47), "truncated", req_type=4)
    X(XP, "Relay site component: a SiteComponentReply with its header, 54 bytes, where the payload is 48",
      encode_SiteComponentReply({"component_id": comp1, "sk": sk1}), "trailing", req_type=4)
    A(XP, "Ticket: site_claim with kex_alts bit 14, which 5.9 does not define", put(tkt_pl, 32 + 156 + 6, b"\x40\x00"), req_type=3)
    A(XP, "Ticket: device_claim with kex_alts 0x7FE0: bits 5 to 14", put(tkt_pl, 32 + 156 + 2, b"\x7f\xe0"), req_type=3)
    A(XP, "Ticket: the head of the nested Ticket has g 0", put(tkt_pl, 32 + 24, u32(0)), req_type=3)
    A(XP, "Ticket: record_version 0 and E_eff 0", put(tkt_pl, 216, bytes(8)), req_type=3)
    A(XP, "Ticket: record_version 2^32 - 1 and E_eff 2^32 - 1", put(tkt_pl, 216, b"\xff" * 8), req_type=3)
    # 12.7: not compared "in a ticket body or in a ticket response"
    A(XP, "Ticket whose expires_at is before its issued_at: a decoder does not compare a ticket's two times (12.7); "
          "the device does when it reads the response (7.3)", put(tkt_pl, 208, u64(T0)), req_type=3)
    A(XP, "Ticket whose expires_at is issued_at plus 601", put(tkt_pl, 208, u64(T0 + 621)), req_type=3)
    A(XP, "Issue with accepted 0: a decoder accepts any value, and the introducer compares it with `n`", b"\x00", req_type=2)
    A(XP, "Issue with accepted 200", b"\xc8", req_type=2)
    X("FetchKind1Data", "issue_sig one byte long for sig_alg 2",
      u32(len(ir1_bytes)) + ir1_bytes + u16(SIG_LEN[2] + 1) + sig_ir1 + b"\x00", "wrong length for sig_alg")
    X("FetchKind1Data", "issue_sig of the length for sig_alg 3 after a record with sig_alg 2",
      u32(len(ir1_bytes)) + ir1_bytes + u16(SIG_LEN[3]) + bytes(SIG_LEN[3]), "wrong length for sig_alg")
    # 12.1: "What a fetch returns is decoded the same way by whoever asked for it, once it has been
    # taken out of `data`." 12.6: "for kind 1, those of the `IssueRecord` and the length of `issue_sig`".
    X("FetchKind1Data", "the IssueRecord has a trailing byte inside its length prefix",
      u32(len(ir1_bytes) + 1) + ir1_bytes + b"\x00" + u16(SIG_LEN[2]) + sig_ir1, "trailing")
    X("FetchKind1Data", "the IssueRecord is for channel 4", put(fetch1, 4 + 23, b"\x04\x00"), "must be 1 or 2")
    X("FetchKind1Data", "the IssueRecord has version 7", put(fetch1, 4 + 2, b"\x07"), "bad version")
    X("FetchKind1Data", "the IssueRecord has the type of a Ticket", put(fetch1, 4 + 5, b"\x20"), "unexpected type")

    # 12.6: "A payload that is not exactly what its row lists is malformed, in a request and in a
    # response whose `status` is zero." For every `req_type`: the payload of its row, then one byte longer and one byte
    # shorter, as the whole body and as the payload alone. A case already in the corpus under
    # another description is not added twice.
    def once(kind, name, why, data, **context):
        there = rejects if kind is X else accepts
        if not any(e["name"] == name and e["hex"] == data and e.get("context", {}) == context for e in there):
            kind(name, why, data, **context)

    asked = {0: "Ping", 1: "Add component", 2: "Issue", 3: "Ticket", 4: "Relay site component", 5: "Transfer",
             6: "Rotate revocation", 7: "Retire", 8: "Fetch", 9: "Present grant"}
    req_row = {0: b"", 1: addreq_bytes, 2: ipl, 3: site + bind, 4: site, 5: transfer_bytes, 6: b"\x5a" * 32, 7: b"",
               8: b"\x01" + u16(16) + enrol1, 9: grant_pl}
    resp_row = {0: b"", 1: addresp_bytes, 2: b"\x01", 3: tkt_pl, 4: comp1 + sk1, 5: b"", 6: b"", 7: b"",
                8: u32(5) + b"hello", 9: b""}
    assert set(asked) == set(REQ_TYPES) == set(req_row) == set(resp_row)

    def req_body(t, payload):
        return _pad(bytes([t]) + u32(len(payload)) + payload)

    for t in REQ_TYPES:
        row, what = req_row[t], "%d %s" % (t, asked[t])
        assert decode_request_body(req_body(t, row))["req_type"] == t
        if t not in (2, 9):     # the Issue of 8 KB and the grant of 30 KB are among the structures, as a body and as a payload
            once(A, "request_body", "%s: exactly the payload of its row, %d bytes" % (what, len(row)), req_body(t, row))
            once(A, RP, "%s: exactly the payload of its row, %d bytes" % (what, len(row)), row, req_type=t)
        once(X, "request_body", "%s: the payload of its row and one byte more" % what, req_body(t, row + b"\x00"))
        if row:
            once(X, "request_body", "%s: the payload of its row less its last byte" % what, req_body(t, row[:-1]))
        if t not in (2, 9):
            once(X, RP, "%s: the payload of its row and one byte more" % what, row + b"\x00", req_type=t)
            if row:
                once(X, RP, "%s: the payload of its row less its last byte" % what, row[:-1], req_type=t)
    for t in REQ_TYPES:
        row, what = resp_row[t], "answering %d %s" % (t, asked[t])
        once(A, RB, "status 0 %s: exactly the payload of its row, %d bytes" % (what, len(row)), ok(row), req_type=t)
        once(A, XP, "%s: exactly the payload of its row, %d bytes" % (what, len(row)), row, req_type=t)
        once(X, RB, "status 0 %s: the payload of its row and one byte more" % what, ok(row + b"\x00"), req_type=t)
        once(X, XP, "%s: the payload of its row and one byte more" % what, row + b"\x00", req_type=t)
        if row:
            once(X, RB, "status 0 %s: the payload of its row less its last byte" % what, ok(row[:-1]), req_type=t)
            once(X, XP, "%s: the payload of its row less its last byte" % what, row[:-1], req_type=t)
        # "whichever request of the table was asked": at a status that is not zero the row is set aside
        once(A, RB, "status 4 %s: an empty payload, whichever request was asked" % what, nz(4, b""), req_type=t)
        if row:
            once(X, RB, "status 4 %s, with the payload its row has at status 0" % what, nz(4, row), req_type=t)

    # 12.1: "The decoder of a fetch response accepts any `data`, whatever kind was asked." 12.6:
    # whoever asked "applies every rule of the structure it finds: for kind 1, those of the
    # `IssueRecord` and the length of `issue_sig`".
    no_sig = u32(len(ir1_bytes)) + ir1_bytes + u16(0)
    A(RB, "Fetch: `data` is an IssueRecord with an empty issue_sig: the decoder of the response accepts any `data`",
      ok(u32(len(no_sig)) + no_sig), req_type=8)
    X("FetchKind1Data", "the same `data`, read by whoever asked for kind 1: an empty issue_sig", no_sig, "wrong length for sig_alg")
    X("FetchKind1Data", "the IssueRecord has n 0", put(fetch1, 4 + 36, b"\x00"))
    X("FetchKind1Data", "the IssueRecord has sig_alg 4", put(fetch1, 4 + 6, b"\x04"), "sig_alg out of range")

    # 12.7: Ticket. `g` and `E` take any value (12.1): "A ticket for a generation or an epoch
    # the site does not hold is refused when its key is looked up (section 6.10)".
    tka = tk_a1["raw"]
    assert tka[24:28] == u32(1) and tka[28:32] == u32(EPOCH)
    A("Ticket", "g 0 in the head", put(tka, 24, u32(0)))
    A("Ticket", "g 0 and E 0 in the head", put(tka, 24, bytes(8)))
    A("Ticket", "g 2^32 - 1 and E 2^32 - 1 in the head", put(tka, 24, b"\xff" * 8))
    A("Ticket", "centre_id 0, a zero site_id and a zero ticket_id", put(put(tka, 6, bytes(18)), 32, Z16))
    X("Ticket", "a sealed part of 109 bytes: its plaintext has a fixed length", tka + b"\xff", "trailing")

    # 12.7: TicketBody and the sealed part of a FirstContact
    tb = encode_TicketBody(tk_a1["body"])
    X("TicketBody", "device_claim level 4", put(tb, 64, b"\x04"), "level out of range")
    X("TicketBody", "site_claim level 200", put(tb, 68, b"\xc8"), "level out of range")
    A("TicketBody", "device_claim with kex_alts bit 5, which 5.9 does not define", put(tb, 66, b"\x00\x20"))
    A("TicketBody", "device_claim and site_claim with kex_alts 0x7FE0: bits 5 to 14", put(put(tb, 66, b"\x7f\xe0"), 70, b"\x7f\xe0"))
    # 12.7: "A decoder does not compare a ticket's two times with each other, in a ticket body or
    # in a ticket response." The site compares them, in processing, at step 4 of 7.5.
    A("TicketBody", "expires_at earlier than issued_at: a decoder does not compare a ticket's two times (12.7); the site "
                    "does when it opens the ticket (step 4 of 7.5)", put(tb, 76, u64(T0) + u64(T0 - 1)))
    A("TicketBody", "expires_at is issued_at plus 601", put(tb, 76, u64(T0) + u64(T0 + 601)))
    A("TicketBody", "expires_at is issued_at plus ten years", put(tb, 76, u64(T0) + u64(T0 + 315360000)))
    A("TicketBody", "policy_version 0 and both times 0", put(tb, 72, bytes(20)))
    plain0 = b"\x01\x02\x01\x01\x00\x00" + Z16 + u64(0) + Z32
    assert decode_FcPlaintext(plain0)["min_centres"] == 2
    X("FcPlaintext", "profile 0", put(plain0, 0, b"\x00"), "profile out of range")
    X("FcPlaintext", "profile 3", put(plain0, 0, b"\x03"), "profile out of range")
    X("FcPlaintext", "refresh_of zero with base 5", put(plain0, 22, u64(5)), "base must be zero")
    X("FcPlaintext", "refresh_of zero with a non-zero ar_hash", put(plain0, 61, b"\x01"), "ar_hash must be zero")
    A("FcPlaintext", "refresh_of not zero with base 0 and a zero ar_hash", put(plain0, 21, b"\x01"))
    # 12.1, fields that take any value: "`min_centres`, `tolerance`, `min_assurance`,
    # `max_age_days`. They are policy."
    A("FcPlaintext", "min_centres 0, tolerance 200, min_assurance 4: they are policy, and a request that cannot be met "
                     "is refused at step 7 of 7.5", b"\x01\x00\xc8\x04\x00\x00" + Z16 + u64(0) + Z32)
    A("FcPlaintext", "min_centres 0 alone", put(plain0, 1, b"\x00"))
    A("FcPlaintext", "min_assurance 4 alone", put(plain0, 3, b"\x04"))
    A("FcPlaintext", "tolerance 200 alone, above any count of tickets", put(plain0, 2, b"\xc8"))
    A("FcPlaintext", "profile T with min_centres 0, tolerance 255, min_assurance 9, max_age_days 65535",
      b"\x02\x00\xff\x09\xff\xff" + Z16 + u64(0) + Z32)
    A("FcPlaintext", "a refresh with min_centres 0, tolerance 200, min_assurance 4",
      b"\x01\x00\xc8\x04\x00\x00" + b"\x11" * 16 + u64(7) + b"\x22" * 32)

    # 12.7: FirstContact
    FC = "FirstContact"
    fcb, fca = fc_b["fc"], fc_a["fc"]
    assert len(fcb) == 169 + 156 and len(fca) == 169 + 2 * 156 + 1216
    assert fcb[54:59] == bytes([2, 2, 0, 255, 1]) and fca[54:59] == bytes([1, 1, 1, 1, 2])
    X(FC, "profile 0", put(fcb, 54, b"\x00"), "profile out of range")
    X(FC, "profile 3", put(fcb, 54, b"\x03"), "profile out of range")
    X(FC, "mode 0", put(fcb, 55, b"\x00"), "mode out of range")
    X(FC, "mode 3", put(fcb, 55, b"\x03"), "mode out of range")
    X(FC, "hybrid_flag 2, with a device_share", put(fca, 56, b"\x02"), "hybrid_flag out of range")
    X(FC, "hybrid_flag 2 with kex_bit 255 and no device_share", put(fcb, 56, b"\x02"), "hybrid_flag out of range")
    X(FC, "hybrid_flag 1 with mode 2, and a device_share", put(fca, 55, b"\x02"), "goes with mode 1")
    X(FC, "hybrid_flag 1 with kex_bit 255", put(fca, 57, b"\xff"), "goes with kex_bit 1")
    X(FC, "hybrid_flag 1 with kex_bit 0, a classical exchange alone", put(fca, 57, b"\x00"), "kex_bit out of range")
    X(FC, "hybrid_flag 1 with kex_bit 2, ML-KEM alone", put(fca, 57, b"\x02"), "kex_bit out of range")
    # 12.1, Values: "`kex_bit` in an `FcHead` or an `AssuranceRecord`: 1 or 255". 5.9: "The
    # exchange a pairing runs is closed."
    X(FC, "hybrid_flag 1 with kex_bit 15, unknown", put(fca, 57, b"\x0f"), "kex_bit out of range")
    X(FC, "hybrid_flag 1 with kex_bit 9, which a record may name and a request may not", put(fca, 57, b"\x09"),
      "kex_bit out of range")
    X(FC, "hybrid_flag 1 with kex_bit 4", put(fca, 57, b"\x04"), "kex_bit out of range")
    X(FC, "hybrid_flag 1 with kex_bit 254", put(fca, 57, b"\xfe"), "kex_bit out of range")
    X(FC, "hybrid_flag 0 with kex_bit 1", put(fcb, 57, b"\x01"), "goes with kex_bit 255")
    X(FC, "hybrid_flag 0 with kex_bit 0", put(fcb, 57, b"\x00"), "kex_bit out of range")
    X(FC, "hybrid_flag 0 with kex_bit 2", put(fcb, 57, b"\x02"), "kex_bit out of range")
    X(FC, "hybrid_flag 0 with kex_bit 15", put(fcb, 57, b"\x0f"), "kex_bit out of range")
    X(FC, "mode 1, hybrid_flag 1 and kex_bit 1, without a device_share", put(fcb, 55, b"\x01\x01\x01"), "truncated")
    X(FC, "hybrid_flag 0 and kex_bit 255, with a device_share present", put(fca, 56, b"\x00\xff"), "trailing")
    X(FC, "count 0", fcb[:58] + b"\x00" + fcb[215:], "count out of range")
    X(FC, "count 5, with five tickets", fcb[:58] + b"\x05" + fcb[59:215] * 5 + fcb[215:], "count out of range")
    X(FC, "count 2 with one ticket", put(fcb, 58, b"\x02"))
    X(FC, "count 1 with two tickets", put(fca[:59 + 312 + 32] + fca[-78:], 56, b"\x00\xff\x01"), "trailing")
    X(FC, "first ticket has suite 0x00F0", put(fcb, 59 + 3, b"\x00\xf0"), "bad suite")
    X(FC, "first ticket has the type of a FirstContact", put(fcb, 59 + 5, b"\x21"), "unexpected type")
    X(FC, "second ticket has version 0", put(fca, 59 + 156 + 2, b"\x00"), "bad version")
    # 12.1: "A structure inside another is decoded by all of its own rules, its header included:
    # each `Ticket` of a `FirstContact`". 12.7: "by the ticket's own rules".
    assert fcb[59:65] == header(0x20) and fca[59 + 156:65 + 156] == header(0x20)
    X(FC, "first ticket has version 7", put(fcb, 59 + 2, b"\x07"), "bad version")
    X(FC, "first ticket has version 9", put(fcb, 59 + 2, b"\x09"), "bad version")
    X(FC, "first ticket has bad magic", put(fcb, 59, b"mc"), "bad magic")
    X(FC, "first ticket has suite 0x0100", put(fcb, 59 + 3, b"\x01\x00"), "bad suite")
    X(FC, "first ticket has type 0x00, not in the table of 12.2", put(fcb, 59 + 5, b"\x00"), "unknown type")
    X(FC, "first ticket has the type of a Record", put(fcb, 59 + 5, b"\x32"), "unexpected type")
    X(FC, "second ticket has version 7, the first is sound", put(fca, 59 + 156 + 2, b"\x07"), "bad version")
    X(FC, "second ticket has the type of a FirstContact, with a device_share", put(fca, 59 + 156 + 5, b"\x21"), "unexpected type")
    X(FC, "fourth of four tickets has version 7", put(fc_c["fc"], 59 + 3 * 156 + 2, b"\x07"), "bad version")
    X(FC, "fourth of four tickets has a zeroed header", put(fc_c["fc"], 59 + 3 * 156, bytes(6)), "bad magic")
    X(FC, "four tickets, sealed part is 77 bytes", fc_c["fc"][:-1], "truncated")
    X(FC, "four tickets, sealed part is 79 bytes", fc_c["fc"] + b"\xff", "trailing")
    A(FC, "mode 1 with hybrid_flag 0 and kex_bit 255: a decoder cannot tell a refresh from a new pairing",
      put(fcb, 55, b"\x01"))
    A(FC, "profile T with two tickets: one ticket under T is a rule of 4.2 and 7.5, applied in processing",
      put(fca, 54, b"\x02"))
    A(FC, "profile F with one ticket: at least two under F is a rule of 7.5, applied in processing",
      put(fcb, 54, b"\x01"))
    A(FC, "tickets in descending order of centre_id: 12.7 leaves the order to processing",
      fca[:59] + fca[59 + 156:59 + 312] + fca[59:59 + 156] + fca[59 + 312:])
    A(FC, "the same ticket twice: 12.7 leaves this to processing", fca[:59] + fca[59:59 + 156] * 2 + fca[59 + 312:])
    A(FC, "a ticket whose site_id differs from the request's: 12.7 leaves this to processing", put(fcb, 59 + 8, bytes(16)))
    A(FC, "a ticket whose head has g 0", put(fcb, 59 + 24, u32(0)))
    A(FC, "a ticket whose head has g 0 and E 0", put(fcb, 59 + 24, bytes(8)))
    A(FC, "a zero site_id and a zero bind in the head of the request", put(fcb, 6, bytes(48)))
    A(FC, "a second ticket with every byte of its head after the header set to 0xFF: `g`, `E` and identifiers take any value",
      put(fca, 59 + 156 + 6, b"\xff" * 42))

    # 12.7: AssuranceRecord
    AR_ = "AssuranceRecord"
    ara, arb, arc = fc_a["ar"], fc_b["ar"], fc_c["ar"]
    assert len(ara) == 116 and len(arb) == 94 and len(arc) == 160         # 72 + 22 * count
    assert ara[22:24] == b"\x01\x01" and ara[69:72] == b"\x01\x01\x02" and arb[23] == 2 and arb[69:72] == b"\x00\xff\x01"
    X(AR_, "profile 0", put(ara, 22, b"\x00"), "profile out of range")
    X(AR_, "profile 3", put(ara, 22, b"\x03"), "profile out of range")
    X(AR_, "mode 0", put(arb, 23, b"\x00"), "mode out of range")
    X(AR_, "mode 3", put(arb, 23, b"\x03"), "mode out of range")
    X(AR_, "kex_bit 200", put(ara, 70, b"\xc8"), "kex_bit out of range")
    X(AR_, "hybrid_flag 2 with kex_bit 1", put(ara, 69, b"\x02"), "hybrid_flag out of range")
    X(AR_, "hybrid_flag 2 with kex_bit 255", put(arb, 69, b"\x02"), "hybrid_flag out of range")
    X(AR_, "hybrid_flag 0 with kex_bit 1", put(ara, 69, b"\x00"), "goes with kex_bit 255")
    X(AR_, "hybrid_flag 1 with mode 2", put(ara, 23, b"\x02"), "goes with mode 1")
    X(AR_, "mode 2 with hybrid_flag 1 and kex_bit 1", put(arb, 69, b"\x01\x01"), "goes with mode 1")
    X(AR_, "hybrid_flag 1 with kex_bit 255", put(ara, 70, b"\xff"), "goes with kex_bit 1")
    # 12.1, Values: "`kex_bit` in an `FcHead` or an `AssuranceRecord`: 1 or 255"
    for bad, note in ((0, ", a classical exchange alone"), (2, ", ML-KEM alone"), (4, ""), (9, ""), (15, ", unknown"), (254, "")):
        X(AR_, "hybrid_flag 1 with kex_bit %d%s" % (bad, note), put(ara, 70, bytes([bad])), "kex_bit out of range")
    for bad in (0, 2, 15):
        X(AR_, "hybrid_flag 0 with kex_bit %d" % bad, put(arb, 70, bytes([bad])), "kex_bit out of range")
    X(AR_, "count 0", put(ara, 71, b"\x00")[:72], "count out of range")
    X(AR_, "count 5, with five entries in ascending order", put(arc, 71, b"\x05") + u16(65535) + arc[-20:], "count out of range")
    X(AR_, "count 3 with two entries", put(ara, 71, b"\x03"), "truncated")
    X(AR_, "count 1 with two entries", put(ara, 71, b"\x01"), "trailing")
    # 12.7: a row is `centre_id u16 || g u32 || E u32 || E_eff u32 || device_claim(4) || site_claim(4)`, 22 bytes
    assert ara[72:74] == u16(C1) and ara[94:96] == u16(C2) and ara[86:90] == LegClaim.encode(claim_d)
    X(AR_, "the same centre_id twice", ara[:94] + ara[72:94], "strictly ascending")
    X(AR_, "entries in descending order of centre_id", ara[:72] + ara[94:116] + ara[72:94], "strictly ascending")
    X(AR_, "first device_claim level 4", put(ara, 72 + 14, b"\x04"), "level out of range")
    X(AR_, "second site_claim level 4", put(ara, 72 + 22 + 18, b"\x04"), "level out of range")
    X(AR_, "one row of 18 bytes, the row of Draft 0.7: no E_eff", arb[:82] + arb[86:], "truncated")
    X(AR_, "two rows of 18 bytes, the rows of Draft 0.7", ara[:82] + ara[86:104] + ara[108:], "truncated")
    A(AR_, "first site_claim with kex_alts bit 6, which 5.9 does not define", put(ara, 72 + 20, b"\x00\x40"))
    A(AR_, "every claim of both entries with kex_alts 0x7FE0: bits 5 to 14",
      put(put(put(put(ara, 88, b"\x7f\xe0"), 92, b"\x7f\xe0"), 110, b"\x7f\xe0"), 114, b"\x7f\xe0"))
    A(AR_, "mode 1 with hybrid_flag 0 and kex_bit 255: the record of a refresh", put(ara, 69, b"\x00\xff"))
    # 12.1, fields that take any value: `min_centres`, `tolerance`, `min_assurance`, `max_age_days`
    A(AR_, "tolerance 200, min_centres 0, min_assurance 4: they are policy", put(arb, 24, b"\xc8\x00\x04"))
    A(AR_, "min_centres 0 alone, in a record of two centres", put(ara, 25, b"\x00"))
    A(AR_, "min_assurance 4 alone", put(ara, 26, b"\x04"))
    A(AR_, "tolerance 200 alone, above the count", put(ara, 24, b"\xc8"))
    A(AR_, "tolerance 200, min_centres 4 with count 1, min_assurance 9: count is not compared with min_centres",
      put(arb, 24, b"\xc8\x04\x09"))
    A(AR_, "an entry with g 0, E 0 and E_eff 0: for `E_eff`, zero means not known", put(arb, 74, bytes(12)))
    A(AR_, "an entry with E_eff 0 alone", put(arb, 82, bytes(4)))
    A(AR_, "an entry with E_eff 2^32 - 1, later than its E", put(arb, 82, b"\xff" * 4))
    A(AR_, "a zero pairing_id: a site issues none (7.6), and to a decoder zero is an identifier like any other",
      put(arb, 6, Z16))
    A(AR_, "established_at 0 and a zero identity_hash", put(arb, 29, bytes(40)))

    # 12.7: FirstContactResponse, read with the hybrid_flag of its request
    FR = "FirstContactResponse"
    fr_sym, fr_sym3, fr_hyb = fc_b["responses"][2], fc_b["responses"][3], fc_h["responses"][2]
    sig_off = 134 + 2 + 110
    assert fr_sym[sig_off] == 2 and fr_sym3[sig_off] == 3 and fr_sym[134:136] == u16(110)
    X(FR, "sig_alg 0", put(fr_sym, sig_off, b"\x00"), "sig_alg out of range", hybrid_flag=0)
    X(FR, "sig_alg 4", put(fr_sym, sig_off, b"\x04"), "sig_alg out of range", hybrid_flag=0)
    X(FR, "sig_alg 1 with a signature of 29,792 bytes: an online key signs with 2 or 3",
      fr_sym[:sig_off] + b"\x01" + bytes(SIG_LEN[1]), "2 or 3", hybrid_flag=0)
    X(FR, "sig_alg 3 with a signature of the length for sig_alg 2", put(fr_sym, sig_off, b"\x03"), "truncated", hybrid_flag=0)
    X(FR, "sig_alg 2 with a signature of the length for sig_alg 3", put(fr_sym3, sig_off, b"\x02"), "trailing", hybrid_flag=0)
    for n, note in ((0, ""), (15, ": shorter than a tag"), (88, ": a count of 0"), (106, ": the length for one centre in Draft 0.7"),
                    (109, ""), (111, ""), (124, ": the length for two centres in Draft 0.7"), (131, ""), (133, ""),
                    (160, ": the length for four centres in Draft 0.7"), (198, ": a count of 5")):
        X(FR, "sealed_AR of %d bytes%s" % (n, note), fr_sym[:134] + u16(n) + bytes(n) + fr_sym[sig_off:],
          "sealed_AR is not", hybrid_flag=0)
    X(FR, "sealed_AR length prefix says 132 with 110 bytes present", put(fr_sym, 134, u16(132)), hybrid_flag=0)
    A(FR, "sealed_AR of 176 bytes, a count of 4", fr_sym[:134] + u16(176) + bytes(176) + fr_sym[sig_off:], hybrid_flag=0)
    A(FR, "sealed_AR of 154 bytes, a count of 3", fr_sym[:134] + u16(154) + bytes(154) + fr_sym[sig_off:], hybrid_flag=0)
    A(FR, "sealed_AR of 132 bytes, a count of 2, whatever the request held: the count is not in the clear",
      fr_sym[:134] + u16(132) + bytes(132) + fr_sym[sig_off:], hybrid_flag=0)
    X(FR, "a response with a share, read as the answer to a request with hybrid_flag 0", fr_hyb, hybrid_flag=0)
    X(FR, "a response without a share, read as the answer to a request with hybrid_flag 1", fr_sym, hybrid_flag=1)
    A(FR, "a zero pairing_id and a zero cert_id: zero is an identifier like any other to a decoder",
      put(put(fr_sym, 6, Z16), 118, Z16), hybrid_flag=0)
    # 12.1: a decoder "does not compare the `fc_hash` of a response with a request, which the device
    # does (section 7.5)". Of the request it has whether a share was asked for, and nothing else.
    assert fr_sym[54:118] == H(fc_b["fc"]) and fr_hyb[54:118] == H(fc_h["fc"])
    A(FR, "a zero fc_hash: a decoder does not compare it with a request, and the device does (7.5)",
      put(fr_sym, 54, bytes(64)), hybrid_flag=0)
    A(FR, "an fc_hash with its last byte changed", put(fr_sym, 117, bytes([fr_sym[117] ^ 1])), hybrid_flag=0)
    A(FR, "with a share, an fc_hash that is the hash of another request", put(fr_hyb, 54, H(fc_b["fc"])), hybrid_flag=1)

    # 12.8: Record and its content
    assert len(rec_adv) == 32 + 9 + 16
    X("Record", "sealed length prefix one more than the bytes present", put(rec_adv, 30, u16(26)), "truncated")
    X("Record", "sealed length prefix one less than the bytes present", put(rec_adv, 30, u16(24)), "trailing")
    X("Record", "sealed of 16,402 bytes, above the maximum", rec_adv[:30] + u16(16402) + bytes(16402), "exceeds its maximum")
    X("Record", "sealed of 16 bytes: a tag and no type byte", rec_adv[:30] + u16(16) + bytes(16), "shorter than 17")
    X("Record", "sealed of 15 bytes: shorter than a tag", rec_adv[:30] + u16(15) + bytes(15), "shorter than 17")
    X("Record", "sealed of 0 bytes", rec_adv[:30] + u16(0), "shorter than 17")
    X("Record", "seq 2^24", put(rec_adv, 22, u64(2 ** 24)), "seq is not below")
    X("Record", "seq 2^64 - 1", put(rec_adv, 22, b"\xff" * 8), "seq is not below")
    A("Record", "sealed of 17 bytes, the minimum", rec_adv[:30] + u16(17) + bytes(17))
    A("Record", "seq 2^24 - 1, the last", put(rec_adv, 22, u64(2 ** 24 - 1)))
    A("Record", "a zero sess_id and seq 0", put(rec_adv, 6, bytes(24)))
    # 12.8: every `type` from 0 to 7, with payloads of the right length and of wrong ones.
    # 12.1: "a record `type` take[s] the values of [its] own table ... and no other."
    RC = "record_content"
    fcr = fc_r["fc"]
    assert len(fcr) == 91 + 2 * 156 + 78 and fcr[56] == 0 and fcr[59:65] == header(0x20)
    X(RC, "empty input", b"", "truncated")
    # 12.8: "A data record may carry no data. Minicrypt gives an empty one no meaning of its own".
    A(RC, "type 0 Data with no bytes", b"\x00")
    A(RC, "type 0 Data of one byte", b"\x00\x00")
    A(RC, "type 0 Data of 24 bytes, the length of a State", b"\x00" + bytes(24))
    A(RC, "type 0 Data whose bytes are a Refused with version 7: the payload of a data record is opaque",
      b"\x00" + put(refused, 2, b"\x07"))
    A(RC, "type 0 Data whose bytes are a FirstContact with a ticket of version 7: opaque", b"\x00" + put(fcb, 59 + 2, b"\x07"))
    X(RC, "type 0 Data of 16,385 bytes", b"\x00" + bytes(16385), "exceeds its maximum")
    A(RC, "type 1 Advance with base 0", b"\x01" + bytes(8))
    A(RC, "type 1 Advance with base 2^64 - 1", b"\x01" + b"\xff" * 8)
    X(RC, "type 1 Advance with no payload", b"\x01", "truncated")
    X(RC, "type 1 Advance with 7 bytes", b"\x01" + bytes(7), "truncated")
    X(RC, "type 1 Advance with 9 bytes", b"\x01" + bytes(9), "trailing")
    X(RC, "type 1 Advance with 24 bytes, the length of a State", b"\x01" + bytes(24), "trailing")
    X(RC, "type 2 Refresh with no payload", b"\x02", "truncated")
    X(RC, "type 2 Refresh carrying a FirstContact with hybrid_flag 1", b"\x02" + fca, "hybrid_flag zero")
    X(RC, "type 2 Refresh carrying a FirstContact with a trailing byte", b"\x02" + fcr + b"\x00", "trailing")
    X(RC, "type 2 Refresh carrying a FirstContact one byte short", b"\x02" + fcr[:-1], "truncated")
    X(RC, "type 2 Refresh carrying a FirstContact with hybrid_flag 0 and kex_bit 1", b"\x02" + put(fcr, 57, b"\x01"),
      "goes with kex_bit 255")
    X(RC, "type 2 Refresh carrying a FirstContact with hybrid_flag 0 and kex_bit 15", b"\x02" + put(fcr, 57, b"\x0f"),
      "kex_bit out of range")
    # 12.1: "the `FirstContact` of a refresh record" is decoded by all of its own rules, its header included
    X(RC, "type 2 Refresh whose FirstContact has version 7", b"\x02" + put(fcr, 2, b"\x07"), "bad version")
    X(RC, "type 2 Refresh whose FirstContact has the type of a Ticket", b"\x02" + put(fcr, 5, b"\x20"), "unexpected type")
    X(RC, "type 2 Refresh whose FirstContact has bad magic", b"\x02" + put(fcr, 0, b"CM"), "bad magic")
    X(RC, "type 2 Refresh whose FirstContact has a first ticket with version 7", b"\x02" + put(fcr, 59 + 2, b"\x07"), "bad version")
    X(RC, "type 2 Refresh whose FirstContact has a second ticket with the type of a Record",
      b"\x02" + put(fcr, 59 + 156 + 5, b"\x32"), "unexpected type")
    A(RC, "type 2 Refresh carrying a new pairing's request (refresh_of is sealed, so a decoder cannot tell)", b"\x02" + fcb)
    A(RC, "type 2 Refresh whose FirstContact has its tickets in descending order: left to processing",
      b"\x02" + fcr[:59] + fcr[59 + 156:59 + 312] + fcr[59:59 + 156] + fcr[59 + 312:])
    A(RC, "type 3 State with generation 0 and a zero sid", b"\x03" + bytes(24))
    A(RC, "type 3 State with generation 2^64 - 1", b"\x03" + b"\xff" * 8 + bytes(16))
    X(RC, "type 3 State with no payload", b"\x03", "truncated")
    X(RC, "type 3 State with 23 bytes", b"\x03" + bytes(23), "truncated")
    X(RC, "type 3 State with 25 bytes", b"\x03" + bytes(25), "trailing")
    X(RC, "type 3 with 40 bytes, the Cancel of Draft 0.5: type 3 is State, of 24 bytes", b"\x03" + bytes(40), "trailing")
    A(RC, "type 4 Close with no payload", b"\x04")
    X(RC, "type 4 Close with a one-byte payload", b"\x04\x00", "trailing")
    X(RC, "type 4 with 24 bytes, the State of Draft 0.5: type 4 is Close, and empty", b"\x04" + bytes(24), "trailing")
    for t in (5, 6, 7):
        for n, note in ((0, ""), (8, ""), (24, ""), (32, "")):
            if (t, n) == (5, 32):
                note = ", the Cancelled of Draft 0.5"
            if (t, n) == (6, 0):
                note = ", the Close of Draft 0.5"
            X(RC, "type %d with %d bytes%s: no such type" % (t, n, note), bytes([t]) + bytes(n), "unknown record type")
    X(RC, "type 8 with no payload", b"\x08", "unknown record type")
    X(RC, "type 255 with 8 bytes", b"\xff" + bytes(8), "unknown record type")

    # ---- 12.4: a QrPayload as text ------------------------------------------
    QT = "QrPayloadText"
    B64 = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

    def b64(raw):
        return base64.urlsafe_b64encode(raw).rstrip(b"=")

    assert qr1_text == b64(qr1) and len(qr1) == 78 and len(qr1_text) == 104
    assert len(qr2) == 112 and len(qr2_text) == 150 and len(qr3) == 146 and len(qr3_text) == 195
    X(QT, "the padding of RFC 4648 after the text: two `=`", qr2_text + b"==", "not of the base64url alphabet")
    X(QT, "one `=` after a text that needs no padding", qr1_text + b"=", "not of the base64url alphabet")
    std = base64.b64encode(qr4).rstrip(b"=")
    assert std != b64(qr4) and (b"+" in std or b"/" in std)
    X(QT, "the base64 of the other alphabet, with `+` and `/` for `-` and `_`", std, "not of the base64url alphabet")
    X(QT, "a line end after the text", qr1_text + b"\n", "not of the base64url alphabet")
    X(QT, "a space before the text", b" " + qr1_text, "not of the base64url alphabet")
    X(QT, "a line break after 76 characters", qr1_text[:76] + b"\r\n" + qr1_text[76:], "not of the base64url alphabet")
    X(QT, "a byte that is not ASCII in the text", qr1_text[:50] + b"\xc3\xa9" + qr1_text[52:], "not of the base64url alphabet")
    X(QT, "empty text", b"", "truncated")
    X(QT, "one character more than a whole text: 105 characters carry no whole number of bytes", qr1_text + b"A",
      "no bytes have this many characters")
    X(QT, "the text less its last character: 149 characters", qr2_text[:-1], "no bytes have this many characters")
    X(QT, "the text of a payload with a byte after it", b64(qr1 + b"\x00"), "trailing")
    X(QT, "the text of a payload less its last byte", b64(qr1[:-1]), "truncated")
    X(QT, "the text less its last four characters: a payload three bytes short", qr1_text[:-4], "truncated")
    X(QT, "the text of a payload whose check does not match", b64(qr1[:-1] + bytes([qr1[-1] ^ 1])), "check mismatch")
    X(QT, "the text of a payload of version 7", b64(put(qr1, 2, b"\x07")), "bad version")
    X(QT, "the text of a transfer payload with level 4", b64(qr_raw(1, 1, u16(C1) + s1 + b"\x04\x00\x00", Z16)), "level out of range")
    X(QT, "the payload in hexadecimal: every character is of the alphabet, and the bytes are no payload", qr1.hex().encode("ascii"))
    # 12.4: "a reader also refuses a last character whose unused bits are not zero". 112 bytes leave four
    # of them, and 146 leave two.
    last2, last3 = B64.index(qr2_text[-1:]), B64.index(qr3_text[-1:])
    assert last2 & 15 == 0 and last3 & 3 == 0
    X(QT, "150 characters whose last has one of its four unused bits set: it decodes, in a lenient reader, to the same 112 "
          "bytes as the text that is their encoding", qr2_text[:-1] + B64[last2 | 1:(last2 | 1) + 1], "unused bits")
    X(QT, "150 characters whose last has all four unused bits set", qr2_text[:-1] + B64[last2 | 15:(last2 | 15) + 1],
      "unused bits")
    X(QT, "195 characters whose last has one of its two unused bits set", qr3_text[:-1] + B64[last3 | 2:(last3 | 2) + 1],
      "unused bits")
    A(QT, "four centres: 180 bytes, 240 characters", b64(qr4))
    A(QT, "a transfer payload of one centre: 81 bytes, 108 characters", b64(qr_raw(1, 1, xe, Z16)))
    # 12.4: "A reader refuses any other character". The zero `introducer_id` of a transfer payload is
    # bytes 7 to 22, bits 56 to 183, and character k carries bits 6k to 6k + 5: characters 10 to 29 are
    # wholly of that field, and each is `A`, the character of value zero. A reader that took `!` for
    # zero would decode the payload above, whole and valid: only the alphabet rule refuses this text.
    xfer_text = b64(qr_raw(1, 1, xe, Z16))
    bang = xfer_text[:20] + b"!" + xfer_text[21:]
    assert xfer_text[10:30] == b"A" * 20 and B64[0:1] == b"A" and 6 * 20 >= 8 * 7 and 6 * 20 + 5 < 8 * 23
    assert bang.replace(b"!", b"A") == xfer_text and bang.count(b"!") == 1
    assert decode_QrPayloadText(bang.replace(b"!", b"A")) == decode_QrPayload(qr_raw(1, 1, xe, Z16))
    assert decode_QrPayloadText(xfer_text)["introducer_id"] == Z16
    X(QT, "a transfer payload's text with `!` where it has an `A` that is six bits of the zero introducer_id: with `A` "
          "there it is the whole payload accepted beside this case, and `!` is of no alphabet", bang,
      "not of the base64url alphabet")

    # ---- 12.10, 12.11 layer 5: rejects and accepts ---------------------------
    # 12.1, "What a decoder refuses": every rule the tables list for 12.10 and 12.11, on its
    # refused side and on its allowed side. A case with a signature in it is 30 KB, so a rule is
    # shown on the smallest structure that has it, and the rule of a structure inside another is
    # shown once more inside a whole message.
    for name in ("SiteEntry", "SealMore", "Leaf", "Leaves", "ProofLeaf", "ShownSnapshot", "GovSignatures"):
        data = smallest[name][0]
        X(name, "trailing byte", data + b"\x00", "trailing")
        X(name, "truncated by one byte", data[:-1], "truncated")

    # 12.10: Manifest. "A decoder refuses a manifest unless the six rules of this table hold, and the two
    # orders above."
    MAN = "Manifest"

    def man_raw(f):
        return (header(0x40) + u32(f["version"]) + u64(f["issued_at"]) + f["prev"] + bytes([f["threshold"], f["gov_count"]])
                + b"".join(g["gov_key"] for g in f["gov_keys"]) + bytes([f["quorum"], f["witness_count"]])
                + b"".join(u16(w["witness_id"]) + u16(w["operator_id"]) + w["key"] for w in f["witnesses"])
                + bytes([f["centre_count"]])
                + b"".join(u16(c["centre_id"]) + u16(c["operator_id"]) + bytes([c["status"]]) + c["key"] for c in f["centres"]))

    def man(**changed):
        return man_raw(dict(man1, **changed))

    def roster(q, n):
        return {"quorum": q, "witness_count": n, "witnesses": man1["witnesses"][:n]}

    G, W, CS = man1["gov_keys"], man1["witnesses"], man1["centres"]
    assert man() == man1_b and man1_b[82:84] == b"\x02\x03" and man1_b[276:278] == b"\x03\x04" and man1_b[550] == 2
    X(MAN, "threshold 0", man(threshold=0), "threshold is not 1 to gov_count")
    X(MAN, "threshold 4 with three governance keys", man(threshold=4), "threshold is not 1 to gov_count")
    X(MAN, "no governance key: gov_count 0 and threshold 0", man(threshold=0, gov_count=0, gov_keys=[]), "threshold is not")
    X(MAN, "no governance key: gov_count 0 and threshold 1", man(threshold=1, gov_count=0, gov_keys=[]), "threshold is not")
    X(MAN, "the first and third governance keys are equal", man(gov_keys=[G[0], G[1], G[0]]), "two governance keys are equal")
    X(MAN, "two witnesses have one operator_id", man(witnesses=[W[0], dict(W[1], operator_id=W[0]["operator_id"]), W[2], W[3]]),
      "two witnesses have one operator_id")
    X(MAN, "the first and last witnesses have one key", man(witnesses=[W[0], W[1], W[2], dict(W[3], key=W[0]["key"])]),
      "two witnesses have one key")
    X(MAN, "a witness has the operator_id of a centre",
      man(witnesses=[W[0], W[1], dict(W[2], operator_id=CS[1]["operator_id"]), W[3]]), "operator_id of a centre")
    X(MAN, "quorum 5 with four witnesses", man(quorum=5), "quorum exceeds witness_count")
    X(MAN, "quorum 1 with no witness", man(**roster(1, 0)), "quorum exceeds witness_count")
    for q, n in ((2, 4), (1, 4), (0, 4), (2, 3), (1, 2), (1, 1), (0, 1)):
        X(MAN, "quorum %d of %d witnesses: 2 * quorum - witness_count is %d" % (q, n, 2 * q - n), man(**roster(q, n)),
          "2 * quorum - witness_count is below 2")
    X(MAN, "the same witness_id twice", man(witnesses=[W[0], dict(W[1], witness_id=W[0]["witness_id"]), W[2], W[3]]),
      "witness_id values are not strictly ascending")
    X(MAN, "witnesses in descending order of witness_id", man(witnesses=W[::-1]), "witness_id values are not strictly ascending")
    X(MAN, "the same centre_id twice", man(centres=[CS[0], dict(CS[1], centre_id=C1)]), "centre_id values are not strictly ascending")
    X(MAN, "centres in descending order of centre_id", man(centres=CS[::-1]), "centre_id values are not strictly ascending")
    X(MAN, "witness_count 4 with three witnesses", man(witnesses=W[:3]))
    X(MAN, "gov_count 2 with three governance keys", man(gov_count=2))
    X(MAN, "centre_count 3 with two centres", man(centre_count=3), "truncated")
    X(MAN, "centre_count 1 with two centres", man(centre_count=1), "trailing")
    # 10.6: "Two of two and three of three meet that, and stop when one witness is away."
    A(MAN, "quorum 2 of 2 witnesses: 2 * quorum - witness_count is 2", man(**roster(2, 2)))
    A(MAN, "quorum 3 of 3 witnesses: 2 * quorum - witness_count is 3", man(**roster(3, 3)))
    A(MAN, "quorum 4 of 4 witnesses", man(quorum=4))
    A(MAN, "no witness and a quorum of zero, with two centres", man(**roster(0, 0)))
    A(MAN, "threshold 3 of three governance keys", man(threshold=3))
    A(MAN, "version 0: `version` takes any value, and the chain is checked against the manifest held", man(version=0))
    A(MAN, "version 1 with a prev that is not zero", man(prev=man1_h))
    A(MAN, "version 2 with a zero prev, and issued_at 0", man(version=2, issued_at=0))
    A(MAN, "two centres with one operator_id: they have one operator", man(centres=[CS[0], dict(CS[1], operator_id=1)]))
    A(MAN, "two centres with one key", man(centres=[CS[0], dict(CS[1], key=CS[0]["key"])]))
    A(MAN, "a witness with the key of a centre", man(witnesses=[dict(W[0], key=CS[0]["key"]), W[1], W[2], W[3]]))
    A(MAN, "a witness with a governance key", man(witnesses=[W[0], W[1], W[2], dict(W[3], key=G[0]["gov_key"])]))
    A(MAN, "centres with status 0 and status 255: `status` takes any value", man(centres=[dict(CS[0], status=0), dict(CS[1], status=255)]))
    A(MAN, "no centre", man(centre_count=0, centres=[]))
    # 12.1: the 1 to 4 is of a "`count` of centres or of tickets, in a structure of 12.3 to 12.7".
    A(MAN, "five centres: the 1 to 4 of 12.1 is of a `count` in a structure of 12.3 to 12.7, and no rule gives the "
           "centre_count of a Manifest a range", man(centre_count=5, centres=CS + [dict(CS[1], centre_id=c, operator_id=c)
                                                                                      for c in (3, 4, 5)]))
    A(MAN, "two witnesses with witness_id 0 and 65535",
      man(quorum=2, witness_count=2, witnesses=[dict(W[0], witness_id=0), dict(W[1], witness_id=65535)]))
    A(MAN, "255 governance keys with a threshold of 255",
      man_raw(dict(man_min, threshold=255, gov_count=255, gov_keys=[{"gov_key": bytes([i]) * 64} for i in range(255)])))

    # 12.10: PolicyTable
    PT, P_AT = "PolicyTable", T0 - 3600

    def pol_raw(rows, count=None, flags=0, kex=6, version=3, mv=1):
        return (header(0x41) + u32(version) + u64(P_AT) + u32(mv) + u16(kex)
                + bytes([flags, len(rows) if count is None else count]) + b"".join(u16(c) + u64(s) + u64(e) for c, s, e in rows))

    assert pol_raw([(C2, T0 - 20 * 86400, T0 - 19 * 86400), (C2, T0 - 5 * 86400, U64_MAX), (258, T0 - 2 * 86400, P_AT)]) == pol1_b
    X(PT, "a row whose end is one second before its start", pol_raw([(C1, 1000, 999)]), "end is before its start")
    X(PT, "a row whose end is zero, before its start", pol_raw([(C1, 1000, 0)]), "end is before its start")
    X(PT, "a row whose end is one second after issued_at: a table does not say when a breach will end",
      pol_raw([(C1, 1000, P_AT + 1)]), "neither 2^64 - 1 nor at most issued_at")
    X(PT, "a row whose end is 2^64 - 2", pol_raw([(C1, 1000, U64_MAX - 1)]), "neither 2^64 - 1 nor at most issued_at")
    X(PT, "the second of two rows ends a day after issued_at", pol_raw([(C1, 1000, 2000), (C2, 1000, P_AT + 86400)]),
      "neither 2^64 - 1 nor at most issued_at")
    X(PT, "the same row twice", pol_raw([(C1, 1000, 2000)] * 2), "the rows of a PolicyTable are not strictly ascending")
    X(PT, "rows in descending order of centre_id", pol_raw([(C2, 1000, 2000), (C1, 1000, 2000)]), "not strictly ascending")
    X(PT, "two rows of one centre, the later breach first", pol_raw([(C1, 3000, 4000), (C1, 1000, 2000)]), "not strictly ascending")
    X(PT, "two rows of one centre and one start, the one that goes on first", pol_raw([(C1, 1000, U64_MAX), (C1, 1000, 2000)]),
      "not strictly ascending")
    X(PT, "count 2 with one row", pol_raw([(C1, 1000, 2000)], count=2), "truncated")
    X(PT, "count 1 with two rows", pol_raw([(C1, 1000, 2000), (C2, 1000, 2000)], count=1), "trailing")
    A(PT, "a row whose end is its start", pol_raw([(C1, 1000, 1000)]))
    A(PT, "a row whose end is issued_at", pol_raw([(C1, 1000, P_AT)]))
    A(PT, "a row whose start is a day after issued_at and whose end is 2^64 - 1: `start` takes any value",
      pol_raw([(C1, P_AT + 86400, U64_MAX)]))
    A(PT, "a row whose start and end are both 2^64 - 1", pol_raw([(C1, U64_MAX, U64_MAX)]))
    A(PT, "two rows of one centre whose times overlap: the order is of the rows as strings of 18 bytes",
      pol_raw([(C1, 1000, 3000), (C1, 2000, 2500)]))
    A(PT, "two rows of one centre and one start, the one that ended first", pol_raw([(C1, 1000, 2000), (C1, 1000, U64_MAX)]))
    A(PT, "flags 0xFF and kex_trusted 0xFFFF: a reader ignores a bit it does not know", pol_raw([], flags=0xFF, kex=0xFFFF))
    A(PT, "version 0 and manifest_version 0", pol_raw([], version=0, mv=0))
    A(PT, "rows for centre_id 0 and 65535", pol_raw([(0, 1, 2), (65535, 1, 2)]))
    A(PT, "255 rows", pol_raw([(c, 1000, 2000) for c in range(255)]))

    # 12.10: Snapshot. "`seq` counts from 1. A decoder refuses zero." "Everything else is processing".
    SN = "Snapshot"
    assert snap1_b[8:16] == u64(1) and snap1_b[152:156] == u32(5) and not any(snap1_b[24:88])
    X(SN, "seq 0", put(snap1_b, 8, u64(0)), "seq of a Snapshot is zero")
    X(SN, "seq 0 in a snapshot whose every field is zero", header(0x42) + bytes(286), "seq of a Snapshot is zero")
    A(SN, "seq 1 with a prev that is not zero: the chain is processing", put(snap1_b, 24, snap1_h))
    A(SN, "seq 2 with a zero prev", put(snap1_b, 8, u64(2)))
    A(SN, "seq 2^64 - 1", put(snap1_b, 8, b"\xff" * 8))
    A(SN, "n 0", put(snap1_b, 152, u32(0)))
    A(SN, "n 1 and time 0", put(put(snap1_b, 152, u32(1)), 16, u64(0)))
    A(SN, "seq 1 and every other field zero", header(0x42) + u16(0) + u64(1) + bytes(276))

    # 12.10: SiteRecord
    SR, REC_POLICY = "SiteRecord", b"\x01\x00\x02\x01\x00\x00\x03\x07"

    def rec_raw(name=b"example.com", sid_=None, alg=1, key=identity_pk, certs=(crt,), count=None, policy=REC_POLICY):
        return (header(0x43) + (site_id(name) if sid_ is None else sid_) + u32(1) + u64(T0 - 11 * 86400) + bytes([len(name)])
                + name + bytes([alg]) + key + policy + u64(T0 - 11 * 86400)
                + bytes([len(certs) if count is None else count]) + b"".join(certs))

    assert rec_raw() == rec1_b and rec1_b[34] == 11 and rec1_b[46] == 1 and rec1_b[127] == 1
    X(SR, "an empty name, under the identifier of the empty name", rec_raw(name=b""), "name is not 1 to 255 bytes")
    X(SR, "the site_id of another name", rec_raw(sid_=site2), "site_id is not the identifier of the name")
    X(SR, "a zero site_id", rec_raw(sid_=Z16), "site_id is not the identifier of the name")
    X(SR, "site_id is bytes 16 to 32 of the hash, and not its first 16", rec_raw(sid_=H(lbl("MC1 site") + b"example.com")[16:32]),
      "site_id is not the identifier of the name")
    X(SR, "the name EXAMPLE.COM under the site_id of example.com", rec_raw(name=b"EXAMPLE.COM", sid_=site),
      "site_id is not the identifier of the name")
    X(SR, "the name example.com with a zero byte after it, under the site_id of example.com",
      rec_raw(name=b"example.com\x00", sid_=site), "site_id is not the identifier of the name")
    X(SR, "sig_alg 0", rec_raw(alg=0), "sig_alg out of range")
    X(SR, "sig_alg 2 with a key of 64 bytes: an identity key is sig_alg 1", rec_raw(alg=2), "sig_alg must be 1 in a SiteRecord")
    X(SR, "sig_alg 2 with a key of 32 bytes", rec_raw(alg=2, key=identity_pk[:32]), "sig_alg must be 1 in a SiteRecord")
    X(SR, "sig_alg 3", rec_raw(alg=3), "sig_alg must be 1 in a SiteRecord")
    X(SR, "sig_alg 4", rec_raw(alg=4), "sig_alg out of range")
    nine = sorted(rnd(16) for _ in range(9))
    X(SR, "count 9, with nine cert_id values in ascending order", rec_raw(certs=nine), "count of certificates out of range")
    X(SR, "count 255 with one cert_id", rec_raw(count=255), "count of certificates out of range")
    X(SR, "the same cert_id twice", rec_raw(certs=(crt, crt)), "cert_id values are not strictly ascending")
    X(SR, "two cert_id values in descending order", rec_raw(certs=sorted([crt, crt2], reverse=True)),
      "cert_id values are not strictly ascending")
    X(SR, "count 2 with one cert_id", rec_raw(count=2), "truncated")
    X(SR, "count 0 with one cert_id", rec_raw(count=0), "trailing")
    X(SR, "the length of the name is one more than the name", put(rec1_b, 34, b"\x0c"))
    A(SR, "a name of one byte", rec_raw(name=b"a"))
    A(SR, "the name EXAMPLE.COM under its own identifier: whether a name is in canonical form is checked by the centre that "
          "registers it (10.7)", rec_raw(name=b"EXAMPLE.COM"))
    A(SR, "a name of two bytes, 0x00 and 0xFF, under its own identifier", rec_raw(name=b"\x00\xff"))
    A(SR, "every byte of the policy fields, of modes and of carriers 0xFF: they take any value", rec_raw(policy=b"\xff" * 8))
    A(SR, "every byte of the policy fields, of modes and of carriers zero", rec_raw(policy=bytes(8)))
    A(SR, "version 0, issued_at 0 and grants_from 0", put(put(rec1_b, 22, bytes(12)), 119, bytes(8)))
    A(SR, "a zero identity key", rec_raw(key=bytes(64)))

    # 12.10: OnlineKeyCert, OperatorGrant, Withdrawal. "A decoder checks the length, the header and `sig_alg`."
    OC = "OnlineKeyCert"
    assert cert3_b[22] == 3 and cert2_b[22] == 2 and cert3_b[55:63] == u64(T0 - 86400)
    X(OC, "sig_alg 1: an online key is sig_alg 2 or 3", put(cert3_b, 22, b"\x01"), "sig_alg must be 2 or 3 in an OnlineKeyCert")
    X(OC, "sig_alg 0", put(cert3_b, 22, b"\x00"), "sig_alg out of range")
    X(OC, "sig_alg 4", put(cert2_b, 22, b"\x04"), "sig_alg out of range")
    X(OC, "sig_alg 2 with a signature of 7,856 bytes, the length 5.5 gives for sig_alg 2: `sig_alg` is the online key's, and the "
          "signature is the identity key's, of 29,792 bytes", cert2_b[:71] + bytes(SIG_LEN[2]), "truncated")
    A(OC, "not_after before not_before: the dates, and a life of at most 90 days, are processing",
      put(cert3_b, 55, u64(T0) + u64(T0 - 1)))
    assert grant_b[22:24] == u16(C1) and grant_b[40:48] == u64(T0 - 86400) and wd_b[86:118] == pending2
    A("OperatorGrant", "centre_id 0, a zero account_id and not_after before issued_at: the dates, the centre and the account "
                       "are processing", put(put(grant_b, 22, bytes(18)), 40, u64(T0) + u64(T0 - 1)))
    A("Withdrawal", "a zero pending and pending_from 0: a withdrawal that names zero matches nothing", put(wd_b, 86, bytes(40)))

    # 12.10: SealMore and WitnessSeal
    SM = "SealMore"

    def more_raw(ns, obs=(), n_count=None, o_count=None, seq=1):
        return (u64(seq) + snap1_h + u16(len(ns) if n_count is None else n_count)
                + b"".join(x["site_id"] + x["pending"] + u64(x["pending_from"]) + u64(x["since"]) for x in ns)
                + u16(len(obs) if o_count is None else o_count) + b"".join(obs))

    assert more_raw(notices) == more3_b
    X(SM, "the same notice twice", more_raw([notices[0], notices[0], notices[1]]), "the notices of a SealMore are not strictly ascending")
    X(SM, "two notices for one site_id that differ in `pending`", more_raw([notices[0], dict(notices[0], pending=Z32)]),
      "the notices of a SealMore are not strictly ascending")
    X(SM, "notices in descending order of site_id", more_raw(notices[::-1]), "the notices of a SealMore are not strictly ascending")
    X(SM, "notices 4 with three notices", more_raw(notices, n_count=4), "truncated")
    X(SM, "notices 2 with three notices", more_raw(notices, n_count=2))
    X(SM, "objections 1 with no objection", more_raw(notices[:1], o_count=1), "truncated")
    lo, hi = sorted([wd_b, wd_b[:-1] + bytes([wd_b[-1] ^ 1])])
    X(SM, "the same objection twice", more_raw([], [wd_b, wd_b]), "the objections of a SealMore are not strictly ascending")
    X(SM, "two objections that differ in the last byte of the signature alone, the greater first", more_raw([], [hi, lo]),
      "the objections of a SealMore are not strictly ascending")
    X(SM, "an objection whose Withdrawal has version 7 in its header", more_raw([], [put(wd_b, 2, b"\x07")]), "bad version")
    X(SM, "an objection with the type of an OperatorGrant", more_raw([], [put(wd_b, 5, b"\x45")]), "unexpected type")
    A(SM, "two objections that differ in the last byte of the signature alone, the lesser first: each is read as one string of "
          "29,918 bytes", more_raw([], [lo, hi]))
    A(SM, "a notice with a zero pending, pending_from 0 and since 2^64 - 1",
      more_raw([{"site_id": site, "pending": Z32, "pending_from": 0, "since": U64_MAX}]))
    A(SM, "checked_seq 0 with a checked_hash that is not zero", more_raw([], seq=0))
    A(SM, "300 notices: neither count has a limit below its field's",
      more_raw([{"site_id": u16(i) + bytes(14), "pending": Z32, "pending_from": 0, "since": 0} for i in range(300)]))

    SL = "WitnessSeal"

    def seal_raw(more, length=None):
        return seal0_b[:82] + u32(len(more) if length is None else length) + more + seal0_b[-L5_SIG_LEN:]

    assert seal_raw(more0_b) == seal0_b and seal0_b[10:18] == u64(0)
    X(SL, "an empty `more`", seal_raw(b""), "more is empty")
    X(SL, "a byte after the SealMore, inside the length of `more`", seal_raw(more0_b + b"\x00"), "trailing")
    X(SL, "`more` is one byte short of a SealMore", seal_raw(more0_b[:-1]), "truncated")
    X(SL, "`more` is a SealMore whose notices are in descending order of site_id", seal_raw(more_raw(notices[::-1])),
      "the notices of a SealMore are not strictly ascending")
    A(SL, "seq 5 with a zero head, and witness_id 0: no rule ties `seq` to `head`", put(put(seal0_b, 10, u64(5)), 6, u16(0)))

    # 12.10: SiteEntry. 12.1: it "has no rule but its length".
    A("SiteEntry", "174 zero bytes", bytes(174))
    A("SiteEntry", "174 bytes of 0xFF: status 255 and method 255", b"\xff" * 174)

    # 12.11: Leaf. "A decoder refuses a `Leaf` that is not a row of the table".
    LF = "Leaf"

    def leaf_raw(registry, key, value=b""):
        return bytes([registry]) + key + u16(len(value)) + value

    v174 = entry1_b
    X(LF, "registry 2, kept for introducers and refused until it is defined, with an empty value", leaf_raw(2, bytes(15) + b"\x01"),
      "registry is not 0, 1 or 255")
    X(LF, "registry 2 with a value of 174 bytes", leaf_raw(2, site, v174), "registry is not 0, 1 or 255")
    X(LF, "registry 3", leaf_raw(3, site, v174), "registry is not 0, 1 or 255")
    X(LF, "registry 254 with the key of the last leaf", leaf_raw(254, LAST_KEY), "registry is not 0, 1 or 255")
    X(LF, "registry 0 with a key whose last byte is 1", leaf_raw(0, bytes(15) + b"\x01"), "registry 0 has a key that is not zero")
    X(LF, "registry 0 with a value of one byte", leaf_raw(0, FIRST_KEY, b"\x00"), "registry 0 has a value")
    X(LF, "registry 0 with a value of 174 bytes", leaf_raw(0, FIRST_KEY, v174), "registry 0 has a value")
    X(LF, "registry 255 with a zero key", leaf_raw(255, FIRST_KEY), "registry 255 has a key that is not sixteen 0xFF bytes")
    X(LF, "registry 255 with a key whose last byte is 0xFE", leaf_raw(255, b"\xff" * 15 + b"\xfe"),
      "registry 255 has a key that is not sixteen 0xFF bytes")
    X(LF, "registry 255 with a value of one byte", leaf_raw(255, LAST_KEY, b"\x00"), "registry 255 has a value")
    X(LF, "registry 1 with an empty value", leaf_raw(1, site), "registry 1 is not 174 bytes")
    X(LF, "registry 1 with a value of 173 bytes", leaf_raw(1, site, v174[:-1]), "registry 1 is not 174 bytes")
    X(LF, "registry 1 with a value of 175 bytes", leaf_raw(1, site, v174 + b"\x00"), "registry 1 is not 174 bytes")
    X(LF, "the length of the value is one more than the bytes present", b"\x01" + site + u16(175) + v174, "truncated")
    A(LF, "registry 1 with a zero key: a site's key is any 16 bytes", leaf_raw(1, FIRST_KEY, v174))
    A(LF, "registry 1 with a key of sixteen 0xFF bytes", leaf_raw(1, LAST_KEY, v174))
    A(LF, "registry 1 with a value of 174 zero bytes: the value has no rule but its length", leaf_raw(1, site, bytes(174)))

    # 12.11: Leaves. "Leaves are in strictly ascending order of `registry`, then `key`. The first is
    # the first leaf of the table and the last is the last, so `count` is at least 2."
    LV = "Leaves"
    F_, L_ = leaf_raw(0, FIRST_KEY), leaf_raw(255, LAST_KEY)
    sa, sb = sorted([site, site2])
    SA, SB = leaf_raw(1, sa, v174), leaf_raw(1, sb, entry2_b)

    def lv(*ls, count=None):
        return u32(len(ls) if count is None else count) + b"".join(ls)

    assert lv(F_, L_) == leaves2_b
    X(LV, "count 0", lv(), "count of leaves is below 2")
    X(LV, "count 1: the first leaf alone", lv(F_), "count of leaves is below 2")
    X(LV, "count 1: the last leaf alone", lv(L_), "count of leaves is below 2")
    X(LV, "the first leaf is a site's: no leaf of registry 0", lv(SA, L_), "the first leaf is not the leaf of registry 0")
    X(LV, "the last leaf is a site's: no leaf of registry 255", lv(F_, SA), "the last leaf is not the leaf of registry 255")
    X(LV, "the two fixed leaves, the last one first", lv(L_, F_), "the first leaf is not the leaf of registry 0")
    X(LV, "the first leaf twice", lv(F_, F_), "the last leaf is not the leaf of registry 255")
    X(LV, "the first leaf twice, then the last", lv(F_, F_, L_), "the leaves of a Leaves are not strictly ascending")
    X(LV, "the last leaf twice", lv(F_, L_, L_), "the leaves of a Leaves are not strictly ascending")
    X(LV, "the same site's leaf twice", lv(F_, SA, SA, L_), "the leaves of a Leaves are not strictly ascending")
    X(LV, "two leaves for one site_id with different values", lv(F_, SA, leaf_raw(1, sa, bytes(174)), L_),
      "the leaves of a Leaves are not strictly ascending")
    X(LV, "two sites in descending order of key", lv(F_, SB, SA, L_), "the leaves of a Leaves are not strictly ascending")
    X(LV, "a site's leaf after the last leaf, and the last leaf once more", lv(F_, L_, SA, L_),
      "the leaves of a Leaves are not strictly ascending")
    X(LV, "count 3 with two leaves", lv(F_, L_, count=3), "truncated")
    X(LV, "count 2 with three leaves", lv(F_, SA, L_, count=2))
    X(LV, "count 2^32 - 1 with two leaves", lv(F_, L_, count=2 ** 32 - 1), "truncated")
    X(LV, "a leaf of registry 2 between the fixed leaves", lv(F_, leaf_raw(2, sa, v174), L_), "registry is not 0, 1 or 255")
    X(LV, "a site's leaf with a value of 173 bytes", lv(F_, leaf_raw(1, sa, v174[:-1]), L_), "registry 1 is not 174 bytes")
    A(LV, "a site whose key is zero, next after the first leaf, and one whose key is sixteen 0xFF bytes, next before the last: "
          "the order is of `registry`, then `key`", lv(F_, leaf_raw(1, FIRST_KEY, v174), leaf_raw(1, LAST_KEY, v174), L_))
    A(LV, "two sites in ascending order of key", lv(F_, SA, SB, L_))

    # 12.11: ProofLeaf and Proof. "A decoder applies the rules of `Leaf` to each leaf. It has no
    # snapshot, so it does not check a path, that two leaves are neighbours, or that they lie
    # either side of anything."
    PL, PF = "ProofLeaf", "Proof"
    hs = [bytes([i]) * 64 for i in range(1, 34)]

    def pl_raw(index, leaf_, sibs, depth=None):
        return u32(index) + leaf_ + bytes([len(sibs) if depth is None else depth]) + b"".join(sibs)

    def pf(*pls, count=None):
        return header(0x49) + bytes([len(pls) if count is None else count]) + b"".join(pls)

    X(PL, "depth 33, with 33 hashes", pl_raw(1, SA, hs), "depth out of range")
    X(PL, "depth 255 and no hash", pl_raw(1, SA, [], depth=255), "depth out of range")
    X(PL, "depth 2 with one hash", pl_raw(1, SA, hs[:1], depth=2), "truncated")
    X(PL, "depth 1 with two hashes", pl_raw(1, SA, hs[:2], depth=1), "trailing")
    X(PL, "a leaf of registry 2", pl_raw(1, leaf_raw(2, sa, v174), hs[:1]), "registry is not 0, 1 or 255")
    X(PL, "a site's leaf with a value of 175 bytes", pl_raw(1, leaf_raw(1, sa, v174 + b"\x00"), hs[:1]), "registry 1 is not 174 bytes")
    X(PL, "a first leaf whose key is not zero", pl_raw(0, leaf_raw(0, bytes(15) + b"\x01"), hs[:1]),
      "registry 0 has a key that is not zero")
    A(PL, "depth 32, with 32 hashes", pl_raw(1, SA, hs[:32]))
    A(PL, "index 2^32 - 1 and depth 0 for a site's leaf: a decoder does not check a path", pl_raw(2 ** 32 - 1, SA, []))
    p0, p1, p2 = pl_raw(0, F_, hs[:2]), pl_raw(1, SA, hs[:2]), pl_raw(2, L_, hs[:1])
    X(PF, "count 0", pf(), "count of a Proof is not 1 or 2")
    X(PF, "count 3, with three leaves", pf(p0, p1, p2), "count of a Proof is not 1 or 2")
    X(PF, "count 2 with one leaf", pf(p1, count=2), "truncated")
    X(PF, "count 1 with two leaves", pf(p0, p1, count=1), "trailing")
    X(PF, "a leaf of registry 2", pf(pl_raw(1, leaf_raw(2, sa, v174), hs[:2])), "registry is not 0, 1 or 255")
    X(PF, "the second leaf has depth 33", pf(p0, pl_raw(1, SA, hs)), "depth out of range")
    X(PF, "the second leaf is a last leaf with a value of one byte", pf(p1, pl_raw(2, leaf_raw(255, LAST_KEY, b"\x00"), hs[:1])),
      "registry 255 has a value")
    A(PF, "count 1 with the first leaf of the tree", pf(p0))
    A(PF, "the same leaf twice: that two leaves are neighbours is checked in processing (10.4)", pf(p1, p1))
    A(PF, "two leaves that are not neighbours, the later first", pf(p2, p0))
    A(PF, "two leaves with paths of 32 hashes and of none", pf(pl_raw(5, SA, hs[:32]), pl_raw(6, SB, [])))

    # 12.11: ShownSnapshot and SnapshotMessage
    SS, SMG = "ShownSnapshot", "SnapshotMessage"
    w1, w2 = ws_b[0], ws_b[1]
    assert shown_bare_b == snap1_b + b"\x00\x00" and shown_leaves_b == snap1_b + b"\x02\x00" + leaves5_b
    X(SS, "flags 4", snap1_b + b"\x04\x00", "flags: bits other than 0 and 1 must be zero")
    X(SS, "flags 0x80", snap1_b + b"\x80\x00", "flags: bits other than 0 and 1 must be zero")
    X(SS, "flags 0xFE, with leaves", snap1_b + b"\xfe\x00" + leaves5_b, "flags: bits other than 0 and 1 must be zero")
    X(SS, "bit 0 set and no signature", snap1_b + b"\x01\x00", "truncated")
    X(SS, "bit 1 set and no leaves", snap1_b + b"\x02\x00", "truncated")
    X(SS, "bit 1 clear, with leaves", snap1_b + b"\x00\x00" + leaves5_b, "trailing")
    X(SS, "the Snapshot has seq 0", put(shown_leaves_b, 8, u64(0)), "seq of a Snapshot is zero")
    X(SS, "the Snapshot has version 7 in its header", put(shown_bare_b, 2, b"\x07"), "bad version")
    X(SS, "the Snapshot has the type of a SnapshotMessage", put(shown_bare_b, 5, b"\x4a"), "unexpected type")
    X(SS, "count 1 and no witness signature", snap1_b + b"\x00\x01", "truncated")
    X(SS, "the leaves are the first leaf alone", snap1_b + b"\x02\x00" + lv(F_), "count of leaves is below 2")
    X(SS, "the leaves are two sites in descending order of key", snap1_b + b"\x02\x00" + lv(F_, SB, SA, L_),
      "the leaves of a Leaves are not strictly ascending")
    X(SS, "the leaves lack the last leaf", snap1_b + b"\x02\x00" + lv(F_, SA), "the last leaf is not the leaf of registry 255")
    X(SS, "the same witness signature twice", snap1_b + b"\x00\x02" + w1 + w1, "witness_id values are not strictly ascending")
    X(SS, "two witness signatures in descending order of witness_id", snap1_b + b"\x00\x02" + w2 + w1,
      "witness_id values are not strictly ascending")
    X(SS, "a WitnessSignature with version 7 in its header", snap1_b + b"\x00\x01" + put(w1, 2, b"\x07"), "bad version")
    # 12.11: "A decoder does not compare `n` with the number of leaves beside it."
    A(SS, "n is 7 beside five leaves: a decoder does not compare them, and whoever holds the snapshot does (10.5)",
      put(shown_leaves_b, 152, u32(7)))
    A(SS, "n is 5 beside the two fixed leaves alone", snap1_b + b"\x02\x00" + leaves2_b)
    assert sm_min_b == header(0x4A) + shown_bare_b
    X(SMG, "flags 4", header(0x4A) + snap1_b + b"\x04\x00", "flags: bits other than 0 and 1 must be zero")
    X(SMG, "the Snapshot has seq 0", put(sm_min_b, 6 + 8, u64(0)), "seq of a Snapshot is zero")
    X(SMG, "the Snapshot has version 7 in its header", put(sm_min_b, 6 + 2, b"\x07"), "bad version")
    X(SMG, "the Snapshot has the type of the SnapshotMessage around it", put(sm_min_b, 6 + 5, b"\x4a"), "unexpected type")
    X(SMG, "a Snapshot alone, under the type of a SnapshotMessage: no second header", put(snap1_b, 5, b"\x4a") + b"\x00\x00",
      "bad magic")
    X(SMG, "leaves that lack the first leaf", header(0x4A) + snap1_b + b"\x02\x00" + lv(SA, L_),
      "the first leaf is not the leaf of registry 0")
    X(SMG, "a leaf of registry 2 among the leaves", header(0x4A) + snap1_b + b"\x02\x00" + lv(F_, leaf_raw(2, sa, v174), L_),
      "registry is not 0, 1 or 255")
    A(SMG, "leaves and no signature at all: no rule of a decoder names a flag of a SnapshotMessage", header(0x4A) + shown_leaves_b)

    # 12.11: WitnessRequest. "a decoder refuses a request whose last snapshot lacks either flag".
    WR = "WitnessRequest"

    def wr(ask, *shown, count=None):
        return header(0x4B) + bytes([ask]) + u16(len(shown) if count is None else count) + b"".join(shown)

    full = wr_min_b[9:]             # a ShownSnapshot with both flags: the centre's signature, and two leaves
    assert wr(1, full) == wr_min_b and full[292] == 3 and full[6:16] == u16(C2) + u64(1) and len(full) == 294 + L5_SIG_LEN + 42
    full2 = put(full, 8, u64(2))
    X(WR, "ask 0", wr(0, full), "ask is not 1 or 2")
    X(WR, "ask 3", wr(3, full), "ask is not 1 or 2")
    X(WR, "count 0, ask 1", wr(1), "count of a WitnessRequest is zero")
    X(WR, "count 0, ask 2", wr(2), "count of a WitnessRequest is zero")
    X(WR, "the one snapshot has neither flag", wr(1, shown_bare_b), "the last snapshot of a WitnessRequest lacks a flag")
    X(WR, "the one snapshot has its leaves and not the centre's signature", wr(1, shown_leaves_b),
      "the last snapshot of a WitnessRequest lacks a flag")
    X(WR, "the one snapshot has the centre's signature and not its leaves", wr(2, put(full[:294 + L5_SIG_LEN], 292, b"\x01")),
      "the last snapshot of a WitnessRequest lacks a flag")
    X(WR, "two snapshots: the first has both flags and the last has neither", wr(1, full, put(shown_bare_b, 8, u64(2))),
      "the last snapshot of a WitnessRequest lacks a flag")
    # 12.11: "A decoder does not compare the `seq` values, and asks nothing of the snapshots before the last".
    A(WR, "two snapshots, seq 1 and 2, the first with neither flag: a decoder asks both flags of the last snapshot alone",
      wr(1, put(shown_bare_b, 6, u16(C2)), full2))
    A(WR, "two snapshots in descending order of seq, 3 and then 2, the first with its leaves: a decoder does not compare the "
          "`seq` values, and the witness checks the chain (10.5)",
      wr(1, put(shown_leaves_b, 6, u16(C2) + u64(3)), full2))

    # 12.11: WitnessStart. "A seal in a `WitnessStart` is opaque to the decoder of the message."
    WS = "WitnessStart"

    def wst(seals, *shown, n_seals=None, count=None):
        return (header(0x4C) + u16(C2) + bytes([len(seals) if n_seals is None else n_seals])
                + b"".join(u32(len(s)) + s for s in seals) + u16(len(shown) if count is None else count) + b"".join(shown))

    assert wst([]) == ws_empty_b
    X(WS, "seals 1 with no seal", wst([], n_seals=1), "truncated")
    X(WS, "the length of a seal is one more than the bytes that follow it", header(0x4C) + u16(C2) + b"\x01" + u32(8) + b"hello" + u16(0),
      "truncated")
    X(WS, "count 1 with no snapshot", wst([], count=1), "truncated")
    X(WS, "count 0 with one snapshot", wst([], shown_bare_b, count=0), "trailing")
    X(WS, "a snapshot with flags 4", wst([], snap1_b + b"\x04\x00"), "flags: bits other than 0 and 1 must be zero")
    X(WS, "a snapshot with seq 0", wst([], put(shown_bare_b, 8, u64(0))), "seq of a Snapshot is zero")
    X(WS, "a snapshot whose Snapshot has version 7 in its header, after one seal", wst([b"hello"], put(shown_leaves_b, 2, b"\x07")),
      "bad version")
    X(WS, "the second snapshot has leaves in which a site appears twice",
      wst([], shown_bare_b, snap1_b + b"\x02\x00" + lv(F_, SA, SA, L_)), "the leaves of a Leaves are not strictly ascending")
    X(WS, "a snapshot with bit 1 set and no leaves", wst([], snap1_b + b"\x02\x00"), "truncated")
    A(WS, "three seals that are no WitnessSeal: empty, five bytes, and the header of a WitnessSeal alone. A seal is opaque here, and the "
          "witness sets aside one that fails", wst([b"", b"hello", header(0x48)]))
    A(WS, "255 empty seals and no snapshot", wst([b""] * 255))
    A(WS, "the same snapshot twice, with neither flag", wst([], shown_bare_b, shown_bare_b))

    # 12.11: GovSignatures, ManifestMessage, PolicyMessage
    GS, MM, PM = "GovSignatures", "ManifestMessage", "PolicyMessage"
    g_sig = gs1_b[2:]

    def mm(manifest, sigs, length=None):
        return header(0x50) + u32(len(manifest) if length is None else length) + manifest + sigs

    def pm(table, sigs):
        return header(0x51) + u16(len(table)) + table + sigs

    assert gs1_b[:2] == b"\x01\x00" and len(g_sig) == L5_SIG_LEN and mm(man_min_b, gs1_b) == mm_min_b and pm(pol1_b, gs1_b) == pm_b
    X(GS, "count 0", b"\x00", "count of a GovSignatures is zero")
    X(GS, "the same key_index twice", b"\x02" + (b"\x01" + g_sig) * 2, "key_index values are not strictly ascending")
    X(GS, "two signatures in descending order of key_index", b"\x02\x02" + g_sig + b"\x00" + g_sig,
      "key_index values are not strictly ascending")
    X(MM, "the Manifest has threshold 0", mm(put(man_min_b, 82, b"\x00"), gs1_b), "threshold is not 1 to gov_count")
    X(MM, "the Manifest has version 7 in its header", mm(put(man_min_b, 2, b"\x07"), gs1_b), "bad version")
    X(MM, "a byte after the Manifest, inside its length", mm(man_min_b + b"\x00", gs1_b), "trailing")
    X(MM, "the length of the Manifest is one less than the Manifest", mm(man_min_b, gs1_b, length=len(man_min_b) - 1), "truncated")
    X(MM, "a GovSignatures with count 0", mm(man_min_b, b"\x00"), "count of a GovSignatures is zero")
    X(MM, "no GovSignatures", mm(man_min_b, b""), "truncated")
    A(MM, "a signature by key_index 255 with a manifest of one governance key: a decoder compares a key_index with no "
          "count of keys, and the keys that sign are those of the manifest before", mm(man_min_b, b"\x01\xff" + g_sig))
    X(PM, "the PolicyTable has a row whose end is before its start", pm(pol_raw([(C1, 1000, 999)]), gs1_b), "end is before its start")
    X(PM, "the PolicyTable has version 7 in its header", pm(put(pol1_b, 2, b"\x07"), gs1_b), "bad version")
    X(PM, "a GovSignatures with count 0", pm(pol1_b, b"\x00"), "count of a GovSignatures is zero")

    # 12.11: SignedRecord, SiteRegistration, SiteAnswer, WitnessWithdrawal
    SG, RG, AN = "SignedRecord", "SiteRegistration", "SiteAnswer"
    sg_sig = signed2_b[-(L5_SIG_LEN + 1):-1]

    def sg(record, certs=(), count=None):
        return (header(0x4D) + u16(len(record)) + record + sg_sig + bytes([len(certs) if count is None else count])
                + b"".join(certs))

    def rg(purpose, signed):
        return header(0x4E) + bytes([purpose]) + signed

    def ans(present, *parts, seq=2):
        return header(0x52) + u16(C1) + u64(seq) + bytes([present]) + b"".join(parts)

    assert sg(rec2_b) == signed2_b and rg(1, signed1_b) == reg1_b and reg2_b[6] == 2 and answer1_b[:17] == ans(1)
    X(SG, "count 9 and no certificate", sg(rec2_b, count=9), "count of certificates out of range")
    X(SG, "count 1 and no certificate", sg(rec2_b, count=1), "truncated")
    X(SG, "the SiteRecord has sig_alg 2", sg(rec_raw(alg=2, certs=())), "sig_alg must be 1 in a SiteRecord")
    X(SG, "the SiteRecord has version 7 in its header", sg(put(rec2_b, 2, b"\x07")), "bad version")
    X(SG, "a certificate with sig_alg 1", sg(rec1_b, [put(cert3_b, 22, b"\x01")]), "sig_alg must be 2 or 3 in an OnlineKeyCert")
    X(SG, "a certificate with the type of a Withdrawal", sg(rec1_b, [put(cert3_b, 5, b"\x46")]), "unexpected type")
    A(SG, "a certificate the record does not list: it is ignored (12.11), and a decoder compares no certificate with the record",
      sg(rec2_b, [cert3_b]))
    X(RG, "purpose 0", rg(0, signed2_b), "purpose is not 1 or 2")
    X(RG, "purpose 3", rg(3, signed2_b), "purpose is not 1 or 2")
    X(RG, "purpose 2 with one certificate", rg(2, signed1_b), "with purpose 2 the SignedRecord carries no certificates")
    X(RG, "the SignedRecord has version 7 in its header", rg(1, put(signed2_b, 2, b"\x07")), "bad version")
    A(RG, "purpose 1 with no certificate", rg(1, signed2_b))
    A(RG, "purpose 2 with a SiteRecord that lists a cert_id and a SignedRecord that carries no certificate: the count that is "
          "zero is the SignedRecord's own", rg(2, sg(rec1_b)))
    proof1, proof2 = pf(pl_raw(1, SA, hs[:3])), pf(pl_raw(1, SA, hs[:3]), pl_raw(2, SB, hs[:3]))
    X(AN, "present 2", ans(2, proof1), "present out of range")
    X(AN, "present 255", ans(255, proof1), "present out of range")
    X(AN, "present 1 and no SignedRecord: the Proof follows at once", ans(1, proof1), "unexpected type")
    X(AN, "present 0 with a SignedRecord before the Proof", ans(0, signed2_b, proof1), "unexpected type")
    X(AN, "no Proof", ans(0), "truncated")
    X(AN, "a Proof with count 0", ans(0, pf()), "count of a Proof is not 1 or 2")
    X(AN, "a Proof with count 3", ans(0, pf(p0, p1, p2)), "count of a Proof is not 1 or 2")
    X(AN, "a Proof with a leaf of registry 2", ans(0, pf(pl_raw(1, leaf_raw(2, sa, v174), hs[:2]))), "registry is not 0, 1 or 255")
    X(AN, "a Proof with a leaf of depth 33", ans(0, pf(pl_raw(1, SA, hs))), "depth out of range")
    X(AN, "a Proof with version 7 in its header", ans(0, put(proof1, 2, b"\x07")), "bad version")
    X(AN, "two Proofs", ans(0, proof1, proof1), "trailing")
    A(AN, "present 1 with a proof of two leaves: a decoder does not compare `present` with what the proof shows", ans(1, signed2_b, proof2))
    A(AN, "present 0, seq 0 and a proof of the first leaf alone", ans(0, pf(p0), seq=0))
    assert ww_b[8:14] == header(0x46)
    X("WitnessWithdrawal", "the Withdrawal has version 7 in its header", put(ww_b, 8 + 2, b"\x07"), "bad version")

    # 12.6: a grant presented, and what a fetch of kind 2 returns
    assert body9[:5] == b"\x09" + u32(29848) and body9[5:11] == header(0x45) and len(body9) == 29952
    X("request_body", "Present grant: the OperatorGrant has version 7 in its header", put(body9, 5 + 2, b"\x07"), "bad version")
    X("request_body", "Present grant: the payload has the type of a Withdrawal", put(body9, 5 + 5, b"\x46"), "unexpected type")
    X(RP, "Present grant: an OperatorGrant without its header, 29,842 bytes", grant_pl[6:], req_type=9)
    A(RB, "Fetch: `data` is a SiteAnswer with present 2: opaque to the decoder of the response, and refused by whoever "
          "asked for kind 3", ok(u32(len(ans(2, proof1))) + ans(2, proof1)), req_type=8)
    for kind, data in ((2, put(cert3_b, 22, b"\x01")), (3, ans(2, proof1)), (4, pm(pol1_b, b"\x00")),
                       (5, header(0x4A) + snap1_b + b"\x04\x00"), (6, mm(man_min_b, b"\x00")), (2, answer1_b), (6, pm_b)):
        try:
            decode_fetch_data(kind, data)
        except Malformed:
            continue
        raise AssertionError("whoever asked for kind %d did not refuse" % kind)

    # ---- ten probes, each of one rule ----------------------------------------
    # 1. 12.1: "A structure inside another is decoded by all of its own rules ... every claim", and
    # Values: `level`, "in a claim", is 0 to 3. The `site_claim` alone, the `device_claim` as it was.
    assert tkt_pl[188] <= 3 and tkt_pl[192] <= 3 and rbody_tkt[198] <= 3 and rbody_tkt[10:10 + 224] == tkt_pl
    X(XP, "Ticket: site_claim level 4, the device_claim as it was", put(tkt_pl, 192, b"\x04"), "level out of range", req_type=3)
    X(RB, "Ticket: site_claim level 4, the device_claim as it was", put(rbody_tkt, 202, b"\x04"), "level out of range", req_type=3)

    # 2. 12.4: "A reader refuses any other character".
    X(QT, "one character of the text is `!`: of neither alphabet, no padding and no white space",
      qr1_text[:50] + b"!" + qr1_text[51:], "not of the base64url alphabet")
    X(QT, "a `.` between two characters of the text: a reader that passed over it would find a whole payload",
      qr1_text[:50] + b"." + qr1_text[50:], "not of the base64url alphabet")

    # 3. 12.10: "The rows are in strictly ascending order, each read as one string of 18 bytes", and a
    # row is `centre_id u16 || start u64 || end u64`: the centre is read before the start.
    A(PT, "centre 1 with a late start, then centre 2 with an early start: the 18 bytes of a row begin with its centre_id",
      pol_raw([(C1, 5000, 6000), (C2, 1000, 2000)]))
    X(PT, "centre 2 with an early start, then centre 1 with a late start: in order of start, and not of the rows as they "
          "are written", pol_raw([(C2, 1000, 2000), (C1, 5000, 6000)]), "the rows of a PolicyTable are not strictly ascending")

    # 4. 12.1: "the `PolicyTable` of a `PolicyMessage`" is decoded by all of its own rules, and "A receiver
    # MUST reject trailing bytes". A table is 26 + 18 * count bytes.
    assert len(pol1_b) == 26 + 18 * pol1_b[25]
    X(PM, "a byte after the PolicyTable, inside its length", pm(pol1_b + b"\x00", gs1_b), "trailing")

    # 5. 12.1, Values: "`count` of certificates, in a `SiteRecord` and a `SignedRecord`: 0 to 8". Nine
    # whole certificates, each its own and in ascending order of `cert_id`, under a record that lists none.
    nine = sorted((put(cert3_b, 23, bytes([i]) * 32) for i in range(1, 10)), key=cert_id)
    assert len({cert_id(c) for c in nine}) == 9 and all(decode_OnlineKeyCert(c) for c in nine)
    X(SG, "count 9 with nine whole certificates", sg(rec2_b, nine), "count of certificates out of range")

    # 6. 12.11: "The certificates are in any order, and one may be carried twice. A decoder compares
    # neither their number nor their `cert_id` values with the record's list."
    asc = sorted([cert3_b, cert2_b], key=cert_id)
    rec_two = rec_raw(certs=tuple(sorted([crt, crt2])))
    assert [cert_id(c) for c in asc] == sorted([crt, crt2]) and asc[0] != asc[1]
    A(SG, "two certificates in descending order of cert_id, under a record that lists both: the certificates are in any order",
      sg(rec_two, asc[::-1]))
    A(SG, "the same certificate twice, under a record that lists it once: one may be carried twice, and a decoder does "
          "not compare the number of certificates with the record's list", sg(rec1_b, [cert3_b, cert3_b]))

    # 7. 12.1: "the `SiteRecord` and each `OnlineKeyCert` of a `SignedRecord`" are decoded by all of their
    # own rules. A record is 117 + name length + 16 * count bytes.
    assert len(rec2_b) == 117 + rec2_b[34] + 16 * rec2_b[-1]
    X(SG, "a byte after the SiteRecord, inside its length", sg(rec2_b + b"\x00"), "trailing")

    # 8. 12.1, Values: "`present`: 0 or 1". Here the record is there, as it is with `present` 1.
    X(AN, "present 2 with a SignedRecord before the Proof", ans(2, signed2_b, proof1), "present out of range")

    # 9. 12.1: "the `SignedRecord` of a `SiteRegistration` and of a `SiteAnswer`" is decoded by all of its
    # own rules, "its header included".
    X(AN, "the SignedRecord has version 7 in its header, and the Proof is good", ans(1, put(signed2_b, 2, b"\x07"), proof1),
      "bad version")

    # 10. 12.6: "Its reader is given a `req_type` of the table above, and refuses when given any other,
    # whatever the `status`."
    X(XP, "an empty payload read with req_type 10, which has no row in the table of 12.6", b"", "unknown req_type", req_type=10)
    X(RB, "status 0 and an empty payload, read with req_type 10, which has no row in the table of 12.6", ok(b""),
      "unknown req_type", req_type=10)
    X(RB, "status 4 and an empty payload, read with req_type 10: refused whatever the status", nz(4, b""),
      "unknown req_type", req_type=10)

    meta = {
        "specification": "Minicrypt Protocol Specification (Draft 0.8)",
        "generator": "model/wire.py",
        "inputs": "Block i is SHA-512(ASCII \"wire-vectors\" || u32 big-endian i), i from 0. Each value of n bytes "
                  "takes ceil(n / 64) fresh blocks and keeps the first n bytes. Signatures, key-exchange shares, "
                  "y_x, y_m and public keys are filler from this stream, not real cryptographic objects. So is every "
                  "signature of layer 5: 29,792 bytes that no key made. No decoder verifies one (12.10).",
        "json": "Inside `fields`, `inputs`, `output` and `hex`, every string is lowercase hex and every number is an "
                "unsigned integer. `context` holds what a codec needs from outside the bytes: `req_type` for a "
                "payload and for a response_body, `hybrid_flag` for a FirstContactResponse. In a response_body "
                "`payload` is hex, and the response_payload entries give its layout for each `req_type`. For "
                "QrPayloadText, the text form of 12.4, `hex` is the hex of the text's ASCII bytes, and `fields` are "
                "those of the QrPayload it carries. In a Leaf, `value` is hex, and the SiteEntry entries give its "
                "layout. In a WitnessStart each `seal` is hex: it is opaque to the decoder of the message. "
                "A derivation named `signed.X` gives what the signature of X covers (12.10): the label, "
                "length-prefixed, then the bytes. `tree.leaf_hash`, `tree.node_hash`, `tree.root` (from `leaves`, a "
                "list of Leaf objects in order) and `tree.root_from_path` (from the `registry`, `key` and `value` of one "
                "leaf, its `index`, the count of leaves `n`, and `siblings`, the sibling hashes lowest first, as a "
                "ProofLeaf lists them) are the hashes of 12.11. The "
                "registry of 1,000 sites behind the paths of ten hashes is not exported: its leaves are made from "
                "the stream, and each path is given whole.",
        "names": "Dict keys are the field names of section 12. The header and reserved fields are not keys. Repeated "
                 "groups are lists under names this file chose: centres, entries, commitments, tickets, notices, seeds; "
                 "and in layer 5 gov_keys, witnesses, centres (Manifest), rows (PolicyTable), cert_ids (SiteRecord), "
                 "notice_entries and objection_entries (SealMore, whose counts the text names notices and objections), "
                 "leaves (Leaves and Proof), siblings (ProofLeaf), witness_signatures (ShownSnapshot), snapshots "
                 "(WitnessRequest and WitnessStart), seal_entries (WitnessStart), signatures (GovSignatures), certificates "
                 "(SignedRecord). A structure inside another is an object under the structure's name, and the `more` of a "
                 "WitnessSeal is a SealMore object.",
        "rejects": "Inputs a decoder MUST refuse under 12.1. Each is one whole message of 12.2, the whole plaintext "
                   "of one sealed part, or a part with a codec of its own here (LegClaim, request_payload, "
                   "response_payload, FetchKind1Data, QrPayloadText, and the structures of layer 5 that have no header: "
                   "SiteEntry, SealMore, Leaf, Leaves, ProofLeaf, ShownSnapshot, GovSignatures). `firm` false marks a "
                   "rejection that rests on a reading of the text rather than a stated rule. Not exported, to keep this "
                   "file small, and checked by the generator each time it runs: an ExchangeRequest whose sealed part is "
                   "1 MiB + 17 bytes (1,048,593), all present, and a response_body of 1 MiB + 256 bytes that answers a "
                   "Fetch, are refused.",
        "accepts": "Inputs a decoder accepts: the allowed side of a boundary, and inputs the text states no rule "
                   "against. A second decoder that refuses one has read a rule into the text. Not exported, and "
                   "checked by the generator each time it runs: an ExchangeRequest whose sealed part is 1 MiB + 16 "
                   "bytes (1,048,592), and a response_body of exactly 1 MiB that answers a Fetch (1,048,576 bytes: "
                   "status 0, a zero claim, count 0, and a payload of 1,048,566 bytes, which is a `data` of "
                   "1,048,562 zero bytes behind its length), are accepted.",
    }
    return {"meta": meta, "structures": structures, "derivations": derivations, "rejects": rejects, "accepts": accepts}


# --------------------------------------------------------------------------
# Verification
# --------------------------------------------------------------------------

def check_large():
    """The four boundary cases at 1 MiB (12.6). Run by verify(), and not written to the vector
    file, where they would be 8 MB of zeros. Returns how many were checked."""
    def refused(dec, data, expect):
        try:
            dec(data)
        except Malformed as exc:
            assert expect in str(exc), str(exc)
            return
        raise AssertionError("not rejected: a case of check_large")

    head = exchange_head(0x10, 1, bytes(16), 0)
    top = head + u32(MIB + 16) + bytes(MIB + 16)                # "at most 1 MiB + 16"
    assert encode_ExchangeRequest(decode_ExchangeRequest(top)) == top
    refused(decode_ExchangeRequest, head + u32(MIB + 17) + bytes(MIB + 17), "exceeds its maximum")
    # Both answer a Fetch (req_type 8): the payload is `data bytes<u32>`.
    body = b"\x00" + bytes(4) + b"\x00" + u32(MIB - 10) + u32(MIB - 14) + bytes(MIB - 14)
    assert len(body) == MIB                                     # "it is at most 1 MiB"
    assert encode_response_body(decode_response_body(body, 8), 8) == body
    over = b"\x00" + bytes(4) + b"\x00" + u32(MIB + 246) + u32(MIB + 242) + bytes(MIB + 242)
    assert len(over) == MIB + 256
    refused(lambda d: decode_response_body(d, 8), over, "exceeds 1 MiB")
    return 4


def check_combiner(calls):
    """5.3: "An implementation MUST include a test that two calls which differ in one key and in
    nothing else share no term message." 14.2 asks for the same test, and that
    `Combine` "computes a binding for every input and puts every binding in every term's message".

    `calls` is a list of (ctx, inputs). For each call, and for each position j in it, a second
    call is made that differs in the key at j and in nothing else. Returns how many pairs of
    calls were checked."""
    bind, term = lbl("MC1 combine bind"), lbl("MC1 combine")
    pairs = 0
    for ctx, inputs in calls:
        n = len(inputs)
        tags = [t for t, _ in inputs]
        T, B = combine_T(ctx, tags), combine_B(ctx, inputs)
        first = combine_term_messages(ctx, inputs)
        # The layout of 5.3, written out a second time: "`B` is 65 + 82 × `n` bytes".
        assert len(T) == 65 + 18 * n and len(B) == 65 + 82 * n, "the length of B"
        assert B == T + b"".join(hmac.new(k, bind + t + T, hashlib.sha512).digest() for t, k in inputs)
        assert first == [term + t + B for t in tags] and len(set(first)) == n
        for j in range(n):
            k = inputs[j][1]
            other = list(inputs)
            other[j] = (tags[j], bytes([k[0] ^ 1]) + k[1:])
            B2 = combine_B(ctx, other)
            second = combine_term_messages(ctx, other)
            # The same tags and context give the same T. One binding differs: the one keyed by
            # the key that changed. It is in every term's message, so no message is shared.
            lo = len(T) + 64 * j
            assert B2[:lo] == B[:lo] and B2[lo:lo + 64] != B[lo:lo + 64] and B2[lo + 64:] == B[lo + 64:]
            assert not set(first) & set(second), "two calls that differ in one key share a term message"
            assert Combine(ctx, inputs) != Combine(ctx, other)
            # The function of Drafts 0.1 to 0.6 fails this test. With no bindings, the two calls
            # ask for every term at the same message.
            assert term_messages_before_0_7(ctx, inputs) == term_messages_before_0_7(ctx, other)
            pairs += 1
    return pairs


def check_encoders(structures):
    """An encoder refuses what a decoder would refuse. Each rule that Draft 0.8 adds is broken
    here in the fields of a structure of the vector file, and the encoder must raise `Malformed`.
    `structures` are the decoded entries of the file. Returns how many broken field sets were
    refused."""
    done = [0]

    def pick(name, test=lambda f: True, context=None):
        for e in structures:
            if e["name"] == name and (context is None or e.get("context") == context) and test(e["fields"]):
                return copy.deepcopy(e["fields"])
        raise AssertionError("no %s in the file to break" % name)

    def bad(name, test, change, enc=None, **context):
        f = pick(name, test, context or None)
        (enc or CODECS[name][0])(f, **context)              # sound before the change
        change(f)
        try:
            (enc or CODECS[name][0])(f, **context)
        except Malformed:
            done[0] += 1
            return
        raise AssertionError("an encoder wrote what a decoder refuses: %s" % name)

    def put_(key, value):
        return lambda f: f.__setitem__(key, value)

    def swap(key, i=0, j=1):
        def change(f):
            f[key][i], f[key][j] = f[key][j], f[key][i]
        return change

    def twice(key, count):
        def change(f):
            f[key][1] = copy.deepcopy(f[key][0])
            assert f[count] == len(f[key])
        return change

    def more_than(count, key, n):
        def change(f):
            f[key] = [copy.deepcopy(f[key][0]) for _ in range(n)]
            f[count] = n
        return change

    def inside(key, change):
        return lambda f: change(f[key])

    # 12.4: a transfer payload, written without its `check`
    xfer = lambda f: f["flags"] == 1 and f["count"] >= 2
    bad("QrPayload", xfer, lambda f: f["centres"][0].__setitem__("level", 4), enc=qr_preceding)
    bad("QrPayload", xfer, put_("introducer_id", bytes([1]) * 16), enc=qr_preceding)
    bad("QrPayload", xfer, lambda f: f["centres"][1].pop("kex_alts"), enc=qr_preceding)
    bad("QrPayload", xfer, swap("centres"), enc=qr_preceding)
    bad("QrPayload", lambda f: f["flags"] == 0, lambda f: f["centres"][0].update(level=1, kex_alts=0), enc=qr_preceding)
    bad("QrPayload", lambda f: f["flags"] == 0, put_("flags", 2), enc=qr_preceding)
    # 12.6 and 12.7
    bad("request_payload", lambda f: f.get("kind") == 6, put_("key", bytes(16)), req_type=8)
    bad("request_payload", lambda f: f.get("kind") == 4, put_("key", bytes(4)), req_type=8)
    bad("request_payload", lambda f: True, put_("signature", bytes(29791)), req_type=9)
    bad("response_payload", lambda f: True, lambda f: f.pop("E_eff"), req_type=3)
    bad("response_payload", lambda f: True, put_("site_state", b""), req_type=3)
    bad("response_body", lambda f: f["status"] == 0, put_("status", 7), req_type=0)
    bad("AssuranceRecord", lambda f: True, lambda f: f["centres"][0].pop("E_eff"))
    # 12.10
    roster = lambda f: f["witness_count"] == 4 and f["centre_count"] == 2
    bad("Manifest", roster, put_("threshold", 0))
    bad("Manifest", roster, put_("threshold", 4))
    bad("Manifest", roster, twice("gov_keys", "gov_count"))
    bad("Manifest", roster, lambda f: f["witnesses"][1].__setitem__("operator_id", f["witnesses"][0]["operator_id"]))
    bad("Manifest", roster, lambda f: f["witnesses"][1].__setitem__("key", f["witnesses"][0]["key"]))
    bad("Manifest", roster, lambda f: f["witnesses"][3].__setitem__("operator_id", f["centres"][0]["operator_id"]))
    bad("Manifest", roster, put_("quorum", 5))
    bad("Manifest", roster, put_("quorum", 2))
    bad("Manifest", roster, swap("witnesses"))
    bad("Manifest", roster, swap("centres"))
    bad("Manifest", roster, put_("witness_count", 3))
    bad("Manifest", roster, put_("prev", bytes(63)))
    rows = lambda f: f["count"] == 3
    bad("PolicyTable", rows, lambda f: f["rows"][0].__setitem__("end", f["rows"][0]["start"] - 1))
    bad("PolicyTable", rows, lambda f: f["rows"][0].__setitem__("end", f["issued_at"] + 1))
    bad("PolicyTable", rows, swap("rows"))
    bad("PolicyTable", rows, twice("rows", "count"))
    bad("Snapshot", lambda f: True, put_("seq", 0))
    listed = lambda f: f["count"] == 2
    bad("SiteRecord", listed, put_("name", b""))
    bad("SiteRecord", listed, put_("name", b"example.org"))
    bad("SiteRecord", listed, put_("site_id", bytes(16)))
    bad("SiteRecord", listed, put_("sig_alg", 2))
    bad("SiteRecord", listed, swap("cert_ids"))
    bad("SiteRecord", listed, twice("cert_ids", "count"))
    bad("SiteRecord", listed, more_than("count", "cert_ids", 9))
    bad("OnlineKeyCert", lambda f: True, put_("sig_alg", 1))
    bad("OnlineKeyCert", lambda f: True, put_("sig_alg", 4))
    bad("OnlineKeyCert", lambda f: True, put_("signature", bytes(SIG_LEN[2])))
    bad("OperatorGrant", lambda f: True, put_("signature", bytes(L5_SIG_LEN + 1)))
    bad("Withdrawal", lambda f: True, put_("pending", bytes(31)))
    bad("WitnessSignature", lambda f: True, put_("witness_id", 65536))
    noticed = lambda f: f["notices"] >= 2
    bad("SealMore", noticed, swap("notice_entries"))
    bad("SealMore", noticed, twice("notice_entries", "notices"))
    bad("SealMore", noticed, put_("objections", 1))
    objected = lambda f: f["more"]["objections"] == 1
    bad("WitnessSeal", objected, inside("more", lambda m: (m["objection_entries"].append(copy.deepcopy(m["objection_entries"][0])),
                                                    m.__setitem__("objections", 2))))
    bad("WitnessSeal", objected, inside("more", swap("notice_entries")))
    bad("WitnessSeal", objected, put_("more", b""))
    bad("SiteEntry", lambda f: True, put_("record_hash", bytes(63)))
    # 12.11
    bad("Leaf", lambda f: f["registry"] == 1, put_("registry", 2))
    bad("Leaf", lambda f: f["registry"] == 1, put_("registry", 0))
    bad("Leaf", lambda f: f["registry"] == 1, lambda f: f.__setitem__("value", f["value"][:-1]))
    bad("Leaf", lambda f: f["registry"] == 0, put_("key", bytes(15) + bytes([1])))
    bad("Leaf", lambda f: f["registry"] == 0, put_("value", bytes(174)))
    bad("Leaf", lambda f: f["registry"] == 255, put_("key", bytes(16)))
    five = lambda f: f["count"] == 5
    bad("Leaves", five, swap("leaves", 1, 2))
    bad("Leaves", five, swap("leaves", 0, 4))
    bad("Leaves", five, lambda f: (f["leaves"].pop(0), f.__setitem__("count", 4)))
    bad("Leaves", five, lambda f: (f["leaves"].pop(), f.__setitem__("count", 4)))
    bad("Leaves", five, lambda f: (f.__setitem__("leaves", f["leaves"][:1]), f.__setitem__("count", 1)))
    bad("Leaves", five, put_("count", 6))
    bad("Leaves", five, lambda f: f["leaves"][2].__setitem__("registry", 2))
    deep = lambda f: f["depth"] >= 1
    bad("ProofLeaf", deep, more_than("depth", "siblings", 33))
    bad("ProofLeaf", deep, put_("depth", 0))
    bad("ProofLeaf", deep, inside("Leaf", put_("registry", 2)))
    bad("Proof", lambda f: f["count"] == 2, more_than("count", "leaves", 3))
    bad("Proof", lambda f: f["count"] == 2, lambda f: (f.__setitem__("leaves", []), f.__setitem__("count", 0)))
    bad("Proof", lambda f: f["count"] == 1, lambda f: f["leaves"][0]["Leaf"].__setitem__("registry", 3))
    bad("ShownSnapshot", lambda f: f["flags"] == 2, put_("flags", 6))
    bad("ShownSnapshot", lambda f: f["flags"] == 2, put_("flags", 0))
    bad("ShownSnapshot", lambda f: f["flags"] == 2, put_("flags", 3))
    bad("ShownSnapshot", lambda f: f["flags"] == 0, put_("flags", 1))
    bad("ShownSnapshot", lambda f: f["flags"] == 0, put_("signature", bytes(L5_SIG_LEN)))
    bad("ShownSnapshot", lambda f: f["flags"] == 0, inside("Snapshot", put_("seq", 0)))
    bad("ShownSnapshot", lambda f: f["flags"] == 2, inside("Leaves", swap("leaves", 1, 2)))
    four = lambda f: f["ShownSnapshot"]["count"] == 4
    bad("SnapshotMessage", four, inside("ShownSnapshot", swap("witness_signatures")))
    bad("SnapshotMessage", four, inside("ShownSnapshot", twice("witness_signatures", "count")))
    bad("SnapshotMessage", four, inside("ShownSnapshot", put_("flags", 0x81)))
    bad("WitnessRequest", lambda f: True, put_("ask", 0))
    bad("WitnessRequest", lambda f: True, put_("ask", 3))
    bad("WitnessRequest", lambda f: True, lambda f: (f.__setitem__("snapshots", []), f.__setitem__("count", 0)))
    bad("WitnessRequest", lambda f: True, lambda f: (f["snapshots"][-1].pop("signature"), f["snapshots"][-1].__setitem__("flags", 2)))
    bad("WitnessRequest", lambda f: True, lambda f: (f["snapshots"][-1].pop("Leaves"), f["snapshots"][-1].__setitem__("flags", 1)))
    bad("WitnessStart", lambda f: f["count"] == 1, lambda f: f["snapshots"][0].__setitem__("flags", 4))
    bad("WitnessStart", lambda f: f["count"] == 1, put_("seals", 1))
    bad("GovSignatures", lambda f: True, lambda f: (f.__setitem__("signatures", []), f.__setitem__("count", 0)))
    two = lambda f: f["GovSignatures"]["count"] == 2
    bad("ManifestMessage", two, inside("GovSignatures", swap("signatures")))
    bad("ManifestMessage", two, inside("GovSignatures", twice("signatures", "count")))
    bad("ManifestMessage", two, inside("Manifest", put_("threshold", 0)))
    bad("PolicyMessage", lambda f: True, inside("PolicyTable", swap("rows")))
    bad("PolicyMessage", lambda f: True, inside("GovSignatures", lambda g: (g.__setitem__("signatures", []), g.__setitem__("count", 0))))
    carried = lambda f: f["count"] == 1
    bad("SignedRecord", carried, more_than("count", "certificates", 9))
    bad("SignedRecord", carried, lambda f: f["certificates"][0].__setitem__("sig_alg", 1))
    bad("SignedRecord", carried, inside("SiteRecord", put_("sig_alg", 3)))
    bad("SignedRecord", carried, put_("count", 0))
    bad("SiteRegistration", lambda f: f["purpose"] == 1 and f["SignedRecord"]["count"] == 1, put_("purpose", 2))
    bad("SiteRegistration", lambda f: f["purpose"] == 1, put_("purpose", 0))
    bad("SiteRegistration", lambda f: f["purpose"] == 2, put_("purpose", 3))
    bad("SiteAnswer", lambda f: f["present"] == 1, put_("present", 2))
    bad("SiteAnswer", lambda f: f["present"] == 1, put_("present", 0))
    bad("SiteAnswer", lambda f: f["present"] == 1, lambda f: f.pop("SignedRecord"))
    bad("SiteAnswer", lambda f: f["present"] == 0, put_("present", 1))
    bad("SiteAnswer", lambda f: f["present"] == 0, inside("Proof", lambda p: (p.__setitem__("leaves", []), p.__setitem__("count", 0))))
    bad("WitnessWithdrawal", lambda f: True, inside("Withdrawal", put_("signature", bytes(L5_SIG_LEN - 1))))
    return done[0]


def _size_rules():
    """Every byte count that section 12 states for a whole structure, as a function of the fields."""
    return {
        "Refused": lambda f: 6,
        "ComponentRecord": lambda f: 70,
        "SiteComponentRecord": lambda f: 58,
        "LegClaim": lambda f: 4,
        "QrPayload": lambda f: 44 + (37 if f["flags"] & 1 else 34) * f["count"],
        "IssueRecord": lambda f: 35 + 2 * f["m"] + f["n"] * (16 + 32 * f["m"]),
        "ComponentRequest": lambda f: 8,
        "ComponentReply": lambda f: 54,
        "ActivateRequest": lambda f: 123,
        "ActivateResponse": lambda f: 160,
        "RevokeRequest": lambda f: 56,
        "SiteComponentRequest": lambda f: {2: 7937, 3: 17169}[f["sig_alg"]],
        "SiteComponentReply": lambda f: 54,
        "SiteActivateRequest": lambda f: 143,
        "SiteActivateResponse": lambda f: 132,
        "Ticket": lambda f: 156,
        "TicketBody": lambda f: 92,
        "FcPlaintext": lambda f: 78 - 16,
        "FirstContact": lambda f: 91 + 156 * f["count"] + (1216 if f["hybrid_flag"] else 0) + 78,
        "AssuranceRecord": lambda f: 72 + 22 * f["count"],
        "SessionOpen": lambda f: 54,
        "SessionAccept": lambda f: 70,
        "PskIdentity": lambda f: 22,
        # 12.10 and 12.11
        "Manifest": lambda f: 87 + 64 * f["gov_count"] + 68 * f["witness_count"] + 69 * f["centre_count"],
        "PolicyTable": lambda f: 26 + 18 * f["count"],
        "Snapshot": lambda f: 292,
        "SiteRecord": lambda f: 117 + len(f["name"]) + 16 * f["count"],
        "OnlineKeyCert": lambda f: 29863,
        "OperatorGrant": lambda f: 29848,
        "Withdrawal": lambda f: 29918,
        "WitnessSignature": lambda f: 29800,
        "SealMore": lambda f: 76 + 64 * f["notices"] + 29918 * f["objections"],
        "WitnessSeal": lambda f: 29878 + 76 + 64 * f["more"]["notices"] + 29918 * f["more"]["objections"],
        "SiteEntry": lambda f: 174,
        "WitnessWithdrawal": lambda f: 29926,
    }


def verify(vectors):
    """Check a vector file as loaded from JSON. Returns a list of summary lines."""
    hexed = ("fields", "hex", "inputs", "output")
    v = {k: [{a: from_json(b) if a in hexed else b for a, b in e.items()} for e in vectors[k]]
         for k in ("structures", "derivations", "rejects", "accepts")}
    sizes = _size_rules()
    seen, sized = set(), set()
    for e in v["structures"]:
        enc, dec = CODECS[e["name"]]
        ctx = e.get("context", {})
        assert enc(e["fields"], **ctx) == e["hex"], ("encode", e["name"], e["case"])
        assert dec(e["hex"], **ctx) == e["fields"], ("decode", e["name"], e["case"])
        assert enc(dec(e["hex"], **ctx), **ctx) == e["hex"], ("re-encode", e["name"], e["case"])
        assert dec(enc(e["fields"], **ctx), **ctx) == e["fields"], ("re-decode", e["name"], e["case"])
        if e["name"] in sizes:
            assert len(e["hex"]) == sizes[e["name"]](e["fields"]), ("size", e["name"], e["case"])
            sized.add(e["name"])
        seen.add(e["name"])
    assert seen == set(CODECS), sorted(set(CODECS) - seen)
    assert sized == set(sizes), sorted(set(sizes) - sized)
    assert set(TYPES.values()) <= seen

    # stated sizes that are not a whole structure
    assert len(header(0x01)) == 6
    assert len(tag(1, bytes(16))) == 18
    assert TicketHead.size == 48 and TicketBody.size == 92 and Ticket.size == 156
    assert ComponentRecord.size == 70 and SiteComponentRecord.size == 58 and LegClaim.size == 4
    assert AddRequest.size == 83 and AddRequest.size - 32 == 51          # 6.6
    assert AddResponse.size == 138 and AddResponse.size - 32 == 106      # 6.6
    assert DEVICE_SHARE_LEN == 1216 and SITE_SHARE_LEN == 1120
    assert SiteActivateRequest.size - 32 - 32 == 79          # "the 79 bytes before" site_auth
    assert len(exchange_head(0x10, 0, bytes(16), 0)) == 32   # 12.6: "the first 32 bytes"
    assert len(record_head(bytes(16), 0)) == 30              # 12.8: "the first 30 bytes"
    assert len(encode_FcRespHead({"pairing_id": bytes(16), "site_nonce": bytes(32), "fc_hash": bytes(64),
                                  "cert_id": bytes(16)})) == 134
    assert _AR_ENTRY.size == 22 and SEALED_AR_LENS == {110, 132, 154, 176}       # 12.7
    assert FETCH_KEY_LEN == {1: 16, 2: 16, 3: 16, 4: 0, 5: 0, 6: 4}              # 12.6
    # 12.10: "a key is 64 bytes and a signature 29,792. An online key is `sig_alg` 2 or 3, and 32 bytes."
    assert L5_KEY_LEN == 64 and L5_SIG_LEN == 29792 and PK_LEN[2] == PK_LEN[3] == 32 and HASH_LEN == 64
    assert Snapshot.size == 292 and SiteEntry.size == 174 == SITE_ENTRY_LEN
    assert OnlineKeyCert.size == 29863 and OperatorGrant.size == 29848 and Withdrawal.size == 29918
    assert WitnessSignature.size == 29800 and WitnessWithdrawal.size == 29926
    # 12.10, the table of signatures: "Its first 71 bytes", "Its first 56 bytes", "Its first 126 bytes"
    assert OnlineKeyCert.size - L5_SIG_LEN == 71 and OperatorGrant.size - L5_SIG_LEN == 56
    assert Withdrawal.size - L5_SIG_LEN == 126
    assert _POLICY_ROW.size == 18 and _SEAL_NOTICE.size == 64      # "one string of 18 bytes"; "64 * notices"
    # 12.11: "In a registry of 1,000 sites a path is at most 10 hashes."
    assert max(path_length(i, 1002) for i in range(1002)) == 10
    # 12.11: every leaf of every tree of 1 to 40 leaves gives the root, from its index, `n` and its path. A
    # path of another length, another index or another `n` does not.
    for n in range(1, 41):
        hashes = [H(u32(n) + u32(i)) for i in range(n)]
        root = tree_root(hashes)
        assert _split(n) < n or n == 1
        for i in range(n):
            path = tree_path(hashes, i)
            assert len(path) == path_length(i, n) and root_from_path(hashes[i], i, n, path) == root
            if n > 1:
                assert root_from_path(hashes[i ^ 1] if (i ^ 1) < n else hashes[i - 1], i, n, path) != root
    assert tree_root([bytes(64)] * 8) == node_hash(tree_root([bytes(64)] * 4), tree_root([bytes(64)] * 4))    # k is below n
    one_ticket_with_share = set()
    stated = set()
    snapshot_4 = answer_1 = None
    for e in v["structures"]:
        f = e["fields"]
        if e["name"] == "FirstContact":
            assert len(f["sealed"]) == 78 and all(len(encode_Ticket(t)) == 156 for t in f["tickets"])
            assert ("device_share" in f) == (f["hybrid_flag"] == 1)
            # 7.5: every request fits a row of the table
            assert (f["mode"], f["hybrid_flag"], f["kex_bit"]) in ((1, 1, 1), (2, 0, 255), (1, 0, 255))
        if e["name"] == "AssuranceRecord":
            assert (f["mode"], f["hybrid_flag"], f["kex_bit"]) in ((1, 1, 1), (2, 0, 255), (1, 0, 255))
        if e["name"] == "FirstContactResponse":
            share = 1120 if "site_share" in f else 0
            assert ("site_share" in f) == (e["context"]["hybrid_flag"] == 1)
            assert len(f["sealed_AR"]) in SEALED_AR_LENS and f["sig_alg"] in (2, 3)
            assert len(e["hex"]) == 134 + share + 2 + len(f["sealed_AR"]) + 1 + SIG_LEN[f["sig_alg"]]
            if share and len(f["sealed_AR"]) == 88 + 22:
                assert len(e["hex"]) == {3: 18455, 2: 9223}[f["sig_alg"]]      # 12.7
                one_ticket_with_share.add(f["sig_alg"])
        if e["name"] == "Record":
            assert 17 <= len(f["sealed"]) <= 16401 and f["seq"] < 2 ** 24
        if e["name"] in ("ExchangeRequest", "ExchangeResponse"):
            assert len(e["hex"]) == 36 + len(f["sealed"]) and len(f["sealed"]) % 256 == 16
        if e["name"] in ("request_body", "response_body"):
            assert len(e["hex"]) % 256 == 0 and 0 < len(e["hex"]) <= MIB
        if e["name"] == "response_body":
            assert f["count"] == 0 and (f["status"] == 0 or f["payload"] == b"")       # 12.6: what a sender writes
        if e["name"] == "request_payload" and e["context"]["req_type"] == 1:
            assert len(e["hex"]) == 83
        if e["name"] == "response_payload" and e["context"]["req_type"] == 1:
            assert len(e["hex"]) == 138
        if e["name"] == "response_payload" and e["context"]["req_type"] == 3:
            assert len(e["hex"]) == 224                                                # 12.6: "A ticket response is 224 bytes."
            stated.add("ticket response 224")
        if e["name"] == "request_payload" and e["context"]["req_type"] == 9:
            assert len(e["hex"]) == 29848                                              # 12.6: "`OperatorGrant(29848)`"
            stated.add("grant 29848")
        if e["name"] == "QrPayloadText":
            assert len(e["hex"]) == -(-len(encode_QrPayload(f)) * 4 // 3)              # 12.4: "with no padding"
        # 12.10: "With the name `example.com` and one certificate a record is 144 bytes."
        if e["name"] == "SiteRecord" and f["name"] == b"example.com" and f["count"] == 1:
            assert len(e["hex"]) == 144
            stated.add("SiteRecord 144")
        # 12.11: "With three governance keys, a threshold of two, four witnesses and two centres, a `Manifest` is 689
        # bytes and its `ManifestMessage` 60,286."
        if e["name"] == "Manifest" and (f["gov_count"], f["threshold"], f["witness_count"], f["centre_count"]) == (3, 2, 4, 2):
            assert len(e["hex"]) == 689
            stated.add("Manifest 689")
        if e["name"] == "ManifestMessage":
            m = f["Manifest"]
            if (m["gov_count"], m["threshold"], m["witness_count"], m["centre_count"]) == (3, 2, 4, 2):
                assert f["GovSignatures"]["count"] == 2 and len(e["hex"]) == 60286
                stated.add("ManifestMessage 60286")
        # 12.11: "With the centre's signature and four witnesses' a `SnapshotMessage` is 149,292 bytes."
        if e["name"] == "SnapshotMessage" and f["ShownSnapshot"]["flags"] == 1 and f["ShownSnapshot"]["count"] == 4:
            assert len(e["hex"]) == 149292
            snapshot_4 = len(e["hex"])
            stated.add("SnapshotMessage 149292")
        # 12.11: "In a registry of 1,000 sites a path is at most 10 hashes. A proof that a site is present is at most
        # 845 bytes, and a proof that one is absent at most 1,683."
        if e["name"] == "Proof":
            depths = [x["depth"] for x in f["leaves"]]
            assert len(e["hex"]) == 7 + sum(4 + 19 + len(x["Leaf"]["value"]) + 1 + 64 * x["depth"] for x in f["leaves"])
            if depths == [10]:
                assert len(e["hex"]) == 845
                stated.add("Proof 845")
            if depths == [10, 10]:
                assert len(e["hex"]) == 1683
                stated.add("Proof 1683")
        if e["name"] == "SiteAnswer" and f["present"] == 1 and f["SignedRecord"]["count"] == 1:
            assert len(f["Proof"]["leaves"]) == 1 and f["Proof"]["leaves"][0]["depth"] <= 10
            answer_1 = len(e["hex"])
        if e["name"] == "Leaf":
            assert len(e["hex"]) == 19 + (174 if f["registry"] == 1 else 0)            # 12.11: the table of leaves
    assert one_ticket_with_share == {2, 3}
    assert stated == {"ticket response 224", "grant 29848", "SiteRecord 144", "Manifest 689", "ManifestMessage 60286",
                      "SnapshotMessage 149292", "Proof 845", "Proof 1683"}, sorted(stated)
    # 12.11: "From one centre, a snapshot with four witnesses and the answer for one site come to about 210,000
    # bytes. Six signatures of 29,792 bytes and one certificate are nearly all of it."
    assert snapshot_4 and answer_1 and 209000 <= snapshot_4 + answer_1 <= 210000, (snapshot_4, answer_1)
    assert snapshot_4 + answer_1 - 6 * 29792 - 29863 < 2000
    assert any(e["name"] == "Record" and len(e["fields"]["sealed"]) == 16401 for e in v["structures"])
    assert any(e["name"] == "Record" and len(e["fields"]["sealed"]) == 17 for e in v["structures"])
    assert any(e["name"] == "request_body" and len(e["hex"]) % 256 == 0 and e["hex"][-1] != 0 for e in v["structures"])

    labels, kinds = set(_labels_used), set(_kinds_used)
    _labels_used.clear()
    _kinds_used.clear()
    for e in v["derivations"]:
        assert DERIVATIONS[e["name"]](**e["inputs"]) == e["output"], ("derivation", e["name"])
    assert _labels_used == LABELS, sorted(LABELS - _labels_used)
    assert _kinds_used >= set(range(1, 11)), sorted(set(range(1, 11)) - _kinds_used)
    assert {e["name"] for e in v["derivations"]} == set(DERIVATIONS), sorted(set(DERIVATIONS) - {e["name"] for e in v["derivations"]})
    _labels_used.update(labels)
    _kinds_used.update(kinds)

    for e in v["rejects"]:
        try:
            CODECS[e["name"]][1](e["hex"], **e.get("context", {}))
        except Malformed:
            continue
        raise AssertionError("not rejected: %s: %s" % (e["name"], e["why"]))
    for e in v["accepts"]:
        enc, dec = CODECS[e["name"]]
        ctx = e.get("context", {})
        assert enc(dec(e["hex"], **ctx), **ctx) == e["hex"], ("accept", e["name"], e["why"])
    assert {e["name"] for e in v["rejects"]} == set(CODECS), sorted(set(CODECS) - {e["name"] for e in v["rejects"]})
    keys = [(e["name"], e["hex"], tuple(sorted(e.get("context", {}).items()))) for k in ("rejects", "accepts") for e in v[k]]
    assert len(keys) == len(set(keys)), "the same input appears twice among rejects and accepts"
    large = check_large()
    encoders = check_encoders(v["structures"])

    # Combine's input checks (5.3)
    k, t = bytes(32), tag(1, bytes(16))
    for bad in ([], [(tag(1, bytes([i]) * 16), k) for i in range(9)], [(t, bytes(31))], [(t, bytes(33))],
                [(t, k), (t, bytes([1]) * 32)]):
        try:
            Combine(b"ctx", bad)
        except ValueError:
            continue
        raise AssertionError("Combine accepted an input it must refuse")
    # The test 5.3 asks for, over every call to Combine in the file: n of 1, 8 and 2.
    combiner = check_combiner([(e["inputs"]["ctx"], [(tag(i["kind"], i["id"]), i["k"]) for i in e["inputs"]["inputs"]])
                               for e in v["derivations"] if e["name"] == "Combine"])
    assert combiner == 11

    by_name = {}
    for e in v["rejects"]:
        by_name[e["name"]] = by_name.get(e["name"], 0) + 1
    return [
        "structures:  %d cases over %d codecs, all round-trip both ways" % (len(v["structures"]), len(seen)),
        "sizes:       every stated byte count matches (%d structures, plus header 6, Combine tag 18, TicketHead 48, "
        "FcHead 91 + 156 * count, FcRespHead 134, shares 1216 and 1120, 79 bytes before site_auth, 83 and 138 for an "
        "add, heads of 32 and 30, 78 sealed in a FirstContact, 17 and 16,401 sealed in a Record, 224 for a ticket "
        "response, 110 to 176 for a sealed_AR, 18,455 and 9,223 for a FirstContactResponse; in layer 5 keys of 64 and "
        "32, signatures of 29,792, 71, 56 and 126 signed bytes, 144 for a SiteRecord, 689 and 60,286 for a Manifest "
        "and its message, 149,292 for a SnapshotMessage, paths of 10, proofs of 845 and 1,683, and %d for a snapshot "
        "and an answer, about 210,000)" % (len(sizes), snapshot_4 + answer_1),
        "derivations: %d, all recomputed from their JSON inputs; %d labels and Combine kinds 1..10 covered"
        % (len(v["derivations"]), len(LABELS)),
        "combiner:    %d pairs of calls that differ in one key, under the same tags and context, share no term "
        "message; B is 65 + 82 * n bytes; the function of Drafts 0.1 to 0.6 shares every one" % combiner,
        "rejects:     %d over %d codecs (%d rest on a reading), all refused"
        % (len(v["rejects"]), len(by_name), sum(1 for e in v["rejects"] if not e["firm"])),
        "accepts:     %d, all decode and re-encode to the same bytes" % len(v["accepts"]),
        "encoders:    %d field sets that break a rule Draft 0.8 adds, all refused by the encoder" % encoders,
        "not exported: %d boundary cases at 1 MiB (two accepted, two refused), checked here" % large,
    ]


def main():
    vectors = to_json(build())
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "wire_vectors.json")
    text = json.dumps(vectors, indent=1) + "\n"
    assert to_json(build()) == vectors, "generation is not deterministic"
    with open(path, "w", encoding="ascii") as fh:
        fh.write(text)
    with open(path, "r", encoding="ascii") as fh:
        lines = verify(json.load(fh))
    print("wrote %s (%d bytes)" % (path, len(text)))
    for line in lines:
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
