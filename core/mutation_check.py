#!/usr/bin/env python3
"""Re-introduce one bug at a time into the Rust core and confirm that a test fails.

A test that passes proves little until a broken variant fails it. Each mutation below replaces
one piece of source text, which must occur exactly once, runs the test suite, and restores the
file. A mutation that survives means a test is weaker than it looks: fix the test first.

A mutation of a structure changes the writer and the reader together, so that the mutant still
reads what it writes. Only a comparison with another implementation can catch those: the
vectors of model/wire.py do. The structures that Draft 0.5 added and the record types that
Draft 0.6 renumbered are the exception: a test in tests/structures.rs states their bytes, so
their mutations are caught without the vectors. So are the layouts that Draft 0.8 changed, and
every structure of its layer 5: tests/layer5.rs states the bytes of each.

    python3 mutation_check.py            # all
    python3 mutation_check.py pair       # only mutations whose name contains "pair"

To leave a test target out of every run, name it with --skip, or in the environment variable
SKIP_TESTS. Either takes the names of files in tests/ without ".rs", separated by commas:

    python3 mutation_check.py --skip wire_vectors
    python3 mutation_check.py --skip wire_vectors pair
    SKIP_TESTS=wire_vectors python3 mutation_check.py

The run then builds and runs the library's own tests and every other target in tests/, and
nothing else: a skipped target is not compiled, so it may be out of date. Use this while the
vectors of the second codec are being rebuilt. The mutations that only those vectors catch
will show as SURVIVED until they are back. With the vectors of Draft 0.8 in, a run with
nothing left out catches all 423.
"""
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).parent

# Draft 0.6, 12.1: a structure inside another is decoded by all of its own rules, its header
# included. Each place where one structure is read inside another gets two mutants. The first
# reads the inner structure under whatever header it carries and keeps its other rules. The
# second checks the header and drops the other rules. A claim has no header, and its one rule is
# the range of `level`.
S = "src/structs.rs"
CLAIM = "LegClaim::read(r)?"
ANY_CLAIM = "LegClaim { level: r.u8()?, lineages: r.u8()?, kex_alts: r.u16()? }"
R = "ComponentRecord::read(r)?"
R_ANY_HEADER = "{ let mut fixed = crate::wire::header(ty::COMPONENT_RECORD).to_vec(); r.take(6)?; fixed.extend_from_slice(r.take(64)?); ComponentRecord::decode(&fixed)? }"
R_NO_RULES = ("{ r.header(ty::COMPONENT_RECORD)?; let enrol_id = r.arr()?; let (channel, subtype, kex_bit) = (r.u8()?, r.u8()?, r.u8()?); r.u8()?; "
              "ComponentRecord { enrol_id, channel, subtype, kex_bit, introducer_id: r.arr()?, root_id: r.arr()?, issued_at: r.u64()?, activated_on: r.u32()? } }")
SITE = "SiteComponentRecord::read(r)?"
SITE_ANY_HEADER = "{ let mut fixed = crate::wire::header(ty::SITE_COMPONENT_RECORD).to_vec(); r.take(6)?; fixed.extend_from_slice(r.take(52)?); SiteComponentRecord::decode(&fixed)? }"
SITE_NO_RULES = ("{ r.header(ty::SITE_COMPONENT_RECORD)?; SiteComponentRecord { component_id: r.arr()?, site_id: r.arr()?, path: r.u8()?, hop: r.u8()?, "
                 "kex_bit: r.u8()?, operator_level: r.u8()?, issued_at: r.u64()?, g: r.u32()?, e_eff: r.u32()? } }")
ISSUE = "IssueRecord::decode(&rec.0)?"
ISSUE_ANY_HEADER = ('{ let mut fixed = crate::wire::header(ty::ISSUE_RECORD).to_vec(); fixed.extend_from_slice(rec.0.get(6..).ok_or(Error::Malformed("truncated"))?); '
                    "IssueRecord::decode(&fixed)? }")
ISSUE_NO_RULES = ("{ let mut q = Reader::new(&rec.0); q.header(ty::ISSUE_RECORD)?; let sig_alg = q.u8()?; let introducer_id = q.arr()?; "
                  "let (channel, subtype) = (q.u8()?, q.u8()?); let expires_at = q.u64()?; let m = q.u8()?; let mut centres = Vec::new(); "
                  "for _ in 0..m { centres.push(q.u16()?); } let n = q.u8()?; let mut entries = Vec::new(); "
                  "for _ in 0..n { let enrol_id = q.arr()?; let mut c = Vec::new(); for _ in 0..m { c.push(q.arr()?); } entries.push(IssueEntry { enrol_id, c }); } "
                  "q.end()?; IssueRecord { sig_alg, introducer_id, channel, subtype, expires_at, centres, entries } }")
FC = "FirstContact::read(r)?"
FC_ANY_HEADER = "{ let mut fixed = crate::wire::header(ty::FIRST_CONTACT).to_vec(); r.take(6)?; fixed.extend_from_slice(r.rest()); FirstContact::decode(&fixed)? }"
FC_NO_RULES = ("{ r.header(ty::FIRST_CONTACT)?; let (site_id, bind) = (r.arr()?, r.arr()?); let (profile, mode, hybrid_flag, kex_bit) = (r.u8()?, r.u8()?, r.u8()?, r.u8()?); "
               "let count = r.u8()?; let mut tickets = Vec::new(); for _ in 0..count { tickets.push(Ticket::read(r)?); } let device_nonce = r.arr()?; "
               "let device_share = if hybrid_flag == 1 { Some(r.blob(DEVICE_SHARE_LEN)?) } else { None }; "
               "FirstContact { site_id, bind, profile, mode, hybrid_flag, kex_bit, tickets, device_nonce, device_share, sealed: r.arr()? } }")
IN = " " * 12   # the indentation of a field in a structure's reader
IN4 = " " * 16  # and of one in a reader that is an arm of a match
ISSUE_REQ = "let rec = r.bytes32(MAX_BODY)?;\n" + IN4 + "let record = "
ISSUE_FETCH = "let rec = r.bytes32(MAX_BODY)?;\n" + " " * 8 + "let record = "
BODY_CLAIMS = "bind: r.arr()?,\n" + IN + "device_claim: "
RESP_CLAIMS = "ticket: Ticket::read(r)?,\n" + IN + "device_claim: "
SITE_CLAIM = ",\n" + IN + "site_claim: "

# Draft 0.8, 12.1: in layer 5 too, a structure inside another is decoded by all of its own
# rules, its header included. Each place 12.1 lists gets the same two mutants where the inner
# structure has a rule besides its header and its length, and the first of them where it has
# none. A signature's length is a rule where the structure comes last, and the second mutant
# then reads whatever is left as the signature. A `SignedRecord` has one reader, so its own
# rules are tested once, where it stands alone.
L = "src/layer5.rs"
W = "src/wire.rs"
GRANT = "OperatorGrant::read(r)?"
GRANT_ANY_HEADER = "{ let mut fixed = crate::wire::header(ty::OPERATOR_GRANT).to_vec(); r.take(6)?; fixed.extend_from_slice(r.rest()); OperatorGrant::decode(&fixed)? }"
GRANT_NO_RULES = ("{ r.header(ty::OPERATOR_GRANT)?; OperatorGrant { site_id: r.arr()?, centre_id: r.u16()?, account_id: r.arr()?, issued_at: r.u64()?, not_after: r.u64()?, "
                  "signature: Blob(r.rest().to_vec()) } }")
WD = "Withdrawal::read(r)?"
WD_ANY_HEADER = "{ let mut fixed = crate::wire::header(ty::WITHDRAWAL).to_vec(); r.take(6)?; fixed.extend_from_slice(r.take(29_912)?); Withdrawal::decode(&fixed)? }"
WD_NO_RULES = "{ r.header(ty::WITHDRAWAL)?; Withdrawal { site_id: r.arr()?, identity: r.arr()?, pending: r.arr()?, pending_from: r.u64()?, signature: Blob(r.rest().to_vec()) } }"
SNAP = "Snapshot::read(r)?"
SNAP_ANY_HEADER = "{ let mut fixed = crate::wire::header(ty::SNAPSHOT).to_vec(); r.take(6)?; fixed.extend_from_slice(r.take(286)?); Snapshot::decode(&fixed)? }"
SNAP_NO_RULES = ("{ r.header(ty::SNAPSHOT)?; Snapshot { centre_id: r.u16()?, seq: r.u64()?, time: r.u64()?, prev: r.arr()?, root: r.arr()?, n: r.u32()?, "
                 "manifest_version: r.u32()?, manifest_hash: r.arr()?, policy_version: r.u32()?, policy_hash: r.arr()? } }")
WS = "WitnessSignature::read(r)?"
WS_ANY_HEADER = "{ let mut fixed = crate::wire::header(ty::WITNESS_SIGNATURE).to_vec(); r.take(6)?; fixed.extend_from_slice(r.take(29_794)?); WitnessSignature::decode(&fixed)? }"
CERT = "OnlineKeyCert::read(r)?"
CERT_ANY_HEADER = "{ let mut fixed = crate::wire::header(ty::ONLINE_KEY_CERT).to_vec(); r.take(6)?; fixed.extend_from_slice(r.take(29_857)?); OnlineKeyCert::decode(&fixed)? }"
CERT_NO_RULES = ("{ r.header(ty::ONLINE_KEY_CERT)?; OnlineKeyCert { site_id: r.arr()?, sig_alg: r.u8()?, online_key: r.arr()?, not_before: r.u64()?, not_after: r.u64()?, "
                 "signature: r.blob(SIG1_LEN)? } }")
SR = "SignedRecord::read(r)?"
SR_ANY_HEADER = ("{ r.take(6)?; let inner = r.bytes16(u16::MAX as usize)?; let record = SiteRecord::decode(&inner.0)?; let signature = signature(r)?; "
                 "let count = range::count(r.u8()?, 0, 8)?; let mut certificates = Vec::new(); for _ in 0..count { certificates.push(OnlineKeyCert::read(r)?); } "
                 "SignedRecord { record, signature, certificates } }")
PROOF = "Proof::read(r)?"
PROOF_ANY_HEADER = "{ let mut fixed = crate::wire::header(ty::PROOF).to_vec(); r.take(6)?; fixed.extend_from_slice(r.rest()); Proof::decode(&fixed)? }"
PROOF_NO_RULES = "{ r.header(ty::PROOF)?; let n = r.u8()?; let mut leaves = Vec::new(); for _ in 0..n { leaves.push(ProofLeaf::read(r)?); } Proof { leaves } }"
INNER_ANY_HEADER = '{{ let mut fixed = crate::wire::header(ty::{}).to_vec(); fixed.extend_from_slice(inner.0.get(6..).ok_or(Error::Malformed("truncated"))?); {}::decode(&fixed)? }}'
MAN = "Manifest::decode(&inner.0)?"
MAN_ANY_HEADER = INNER_ANY_HEADER.format("MANIFEST", "Manifest")
MAN_NO_RULES = ("{ let mut q = Reader::new(&inner.0); q.header(ty::MANIFEST)?; let (version, issued_at, prev, threshold) = (q.u32()?, q.u64()?, q.arr()?, q.u8()?); "
                "let n = q.u8()?; let mut gov_keys = Vec::new(); for _ in 0..n { gov_keys.push(q.arr()?); } let quorum = q.u8()?; "
                "let n = q.u8()?; let mut witnesses = Vec::new(); for _ in 0..n { witnesses.push(ManifestWitness { witness_id: q.u16()?, operator_id: q.u16()?, key: q.arr()? }); } "
                "let n = q.u8()?; let mut centres = Vec::new(); for _ in 0..n { centres.push(ManifestCentre { centre_id: q.u16()?, operator_id: q.u16()?, status: q.u8()?, key: q.arr()? }); } "
                "q.end()?; Manifest { version, issued_at, prev, threshold, gov_keys, quorum, witnesses, centres } }")
TABLE = "PolicyTable::decode(&inner.0)?"
TABLE_ANY_HEADER = INNER_ANY_HEADER.format("POLICY_TABLE", "PolicyTable")
TABLE_NO_RULES = ("{ let mut q = Reader::new(&inner.0); q.header(ty::POLICY_TABLE)?; let (version, issued_at, manifest_version, kex_trusted, flags) = (q.u32()?, q.u64()?, q.u32()?, q.u16()?, q.u8()?); "
                  "let n = q.u8()?; let mut rows = Vec::new(); for _ in 0..n { rows.push(PolicyRow { centre_id: q.u16()?, start: q.u64()?, end: q.u64()? }); } "
                  "q.end()?; PolicyTable { version, issued_at, manifest_version, kex_trusted, flags, rows } }")
REC = "SiteRecord::decode(&inner.0)?"
REC_ANY_HEADER = INNER_ANY_HEADER.format("SITE_RECORD", "SiteRecord")
REC_NO_RULES = ("{ let mut q = Reader::new(&inner.0); q.header(ty::SITE_RECORD)?; let (site_id, version, issued_at, name, sig_alg, identity) = (q.arr()?, q.u32()?, q.u64()?, q.bytes8()?, q.u8()?, q.arr()?); "
                "let (tolerance_f, tolerance_t, min_centres, min_assurance, max_age_days, modes, carriers, grants_from) = (q.u8()?, q.u8()?, q.u8()?, q.u8()?, q.u16()?, q.u8()?, q.u8()?, q.u64()?); "
                "let n = q.u8()?; let mut cert_ids = Vec::new(); for _ in 0..n { cert_ids.push(q.arr()?); } q.end()?; "
                "SiteRecord { site_id, version, issued_at, name, sig_alg, identity, tolerance_f, tolerance_t, min_centres, min_assurance, max_age_days, modes, carriers, grants_from, cert_ids } }")


def swap_types(a, a_code, b, b_code):
    """Two structures of 12.2 with each other's type."""
    return [(W, f"pub const {a}: u8 = 0x{a_code:02X};", f"pub const {a}: u8 = 0x{b_code:02X};"),
            (W, f"pub const {b}: u8 = 0x{b_code:02X};", f"pub const {b}: u8 = 0x{a_code:02X};")]


MUTATIONS = [
    # ---- primitives and the combiner
    ("derive drops the 0x01 byte", "src/prim.rs", "&[info, &[0x01]]", "&[info]"),
    ("MAC keeps the last 32 bytes, not the first", "src/prim.rs",
     "out.copy_from_slice(&full[..32]);\n    out\n}\n\n/// `Derive", "out.copy_from_slice(&full[32..]);\n    out\n}\n\n/// `Derive"),
    ("the combiner leaves the input count out of T", "src/prim.rs", "    t_all.push(inputs.len() as u8);\n", ""),
    ("the combiner leaves the tag out of each term", "src/prim.rs", "&[&term_lbl, tag, &b_all]", "&[&term_lbl, &b_all]"),
    ("the combiner hashes nothing for the context", "src/prim.rs", "t_all.extend_from_slice(&h(ctx));", "t_all.extend_from_slice(&h(b\"\"));"),
    ("the combiner output uses the term label", "src/prim.rs", 'label("MC1 combine out")', 'label("MC1 combine")'),
    ("a centre id is left-aligned in its tag", "src/prim.rs", "id[14..].copy_from_slice", "id[..2].copy_from_slice"),
    ("the combiner accepts repeated tags", "src/prim.rs", "if tags[..i].contains(t) {", "if false && tags[..i].contains(t) {"),
    ("the combiner accepts nine inputs", "src/prim.rs", "inputs.len() > 8", "inputs.len() > 9"),
    # ---- Draft 0.7, 5.3: a binding of every input, in every term's message. tests/combiner.rs
    # reads the message of every term and computes the bindings a second time, so each of these
    # fails there, without the model's trace and without the second codec.
    ("the combiner's terms leave the bindings out and cover T alone, as in Draft 0.6", "src/prim.rs", "&[&term_lbl, tag, &b_all]", "&[&term_lbl, tag, &t_all]"),
    ("the combiner computes every binding under one fixed key", "src/prim.rs",
     "hmac512(input.key, &[&bind_lbl, tag, &t_all])", "hmac512(&[0u8; 32], &[&bind_lbl, tag, &t_all])"),
    ("the combiner computes every binding under its first input's key", "src/prim.rs",
     "hmac512(input.key, &[&bind_lbl, tag, &t_all])", "hmac512(inputs[0].key, &[&bind_lbl, tag, &t_all])"),
    ("the combiner's bindings use the term label", "src/prim.rs", 'label("MC1 combine bind")', 'label("MC1 combine")'),
    ("the combiner's terms use the label of the bindings", "src/prim.rs", 'let term_lbl = label("MC1 combine");', 'let term_lbl = label("MC1 combine bind");'),
    ("the combiner puts the bindings in the reverse of the order of the inputs", "src/prim.rs",
     "for (input, tag) in inputs.iter().zip(&tags) {\n        let binding", "for (input, tag) in inputs.iter().zip(&tags).rev() {\n        let binding"),
    ("the combiner truncates a binding to 32 bytes", "src/prim.rs", "b_all.extend_from_slice(&binding[..]);", "b_all.extend_from_slice(&binding[..32]);"),
    ("the combiner leaves the tag out of each binding", "src/prim.rs", "&[&bind_lbl, tag, &t_all]", "&[&bind_lbl, &t_all]"),
    ("the combiner's bindings each cover the bindings before them as well as T", "src/prim.rs", "&[&bind_lbl, tag, &t_all]", "&[&bind_lbl, tag, &b_all]"),
    ("the combiner leaves T out of B", "src/prim.rs", "    b_all.extend_from_slice(&t_all);\n", ""),
    # ---- layer 1
    ("the activation key ignores the centre", "src/kdf.rs",
     'derive(s, &cat(&[&label("MC1 activate"), &centre_id.to_be_bytes(), enrol_id]))', 'derive(s, &cat(&[&label("MC1 activate"), enrol_id]))'),
    ("tag2 uses the label of tag1", "src/kdf.rs", 'mac(ak, &cat(&[&label("MC1 act2"), t]))', 'mac(ak, &cat(&[&label("MC1 act1"), t]))'),
    ("the first chain key uses the transcript unhashed", "src/kdf.rs", 'derive(s, &cat(&[&label("MC1 chain"), &h(t)]))', 'derive(s, &cat(&[&label("MC1 chain"), t]))'),
    ("the add transcript leaves out the counter", "src/kdf.rs",
     'cat(&[&label("MC1 add"), &centre_id.to_be_bytes(), account_id, &n.to_be_bytes(), add_request', 'cat(&[&label("MC1 add"), &centre_id.to_be_bytes(), account_id, add_request'),
    ("the request key uses the response label", "src/kdf.rs", 'derive(ck, &label("MC1 req"))', 'derive(ck, &label("MC1 resp"))'),
    ("a later site component is mixed as kind 1, as in Draft 0.3", "src/kdf.rs", "Input { kind: kind::SITE_MIX, id: *site_id, key: m }", "Input { kind: kind::DEVICE_CHAIN, id: *site_id, key: m }"),
    ("the mixed value ignores the component", "src/kdf.rs", 'derive(sc, &cat(&[&label("MC1 site mix"), component_id]))', 'derive(sc, &label("MC1 site mix"))'),
    ("the ticket key ignores the generation", "src/kdf.rs", 'derive(sc, &cat(&[&label("MC1 ticket"), &g.to_be_bytes()]))', 'derive(sc, &label("MC1 ticket"))'),
    ("the proof of the chain key is keyed by the chain key itself", "src/kdf.rs", 'let k: Key = derive(sc, &label("MC1 site auth"));\n    mac(&k[..], preceding)', "mac(sc, preceding)"),
    # ---- layer 2
    ("the pair context leaves out the tickets, as in Draft 0.3", "src/kdf.rs", "        out.extend_from_slice(&h(self.tickets));\n", ""),
    ("the pair context leaves out the identity", "src/kdf.rs", "        out.extend_from_slice(self.identity_hash);\n", ""),
    ("the pair context leaves out the centre count", "src/kdf.rs", "        out.push(self.centre_ids.len() as u8);\n", ""),
    ("the response key uses the request label", "src/kdf.rs", 'derive(k_0, &label("MC1 fc resp"))', 'derive(k_0, &label("MC1 fc req"))'),
    ("the pair key ignores the assurance record", "src/kdf.rs", 'derive(k_0, &cat(&[&label("MC1 pair chain"), pairing_id, &h(ar)]))', 'derive(k_0, &cat(&[&label("MC1 pair chain"), pairing_id]))'),
    ("the signature leaves out the response head", "src/kdf.rs", 'cat(&[&label("MC1 fc sig"), fc_resp_head, &h(ar)])', 'cat(&[&label("MC1 fc sig"), &h(ar)])'),
    ("contributions may be given in any order", "src/kdf.rs", "if contributions.windows(2).any(|w| w[0].0 >= w[1].0) {", "if false {"),
    # ---- layer 3
    ("the session secret ignores the site's nonce", "src/kdf.rs", "combine(&cat(&[session_open, site_nonce]), &[Input { kind: kind::PAIR_KEY", "combine(&cat(&[session_open]), &[Input { kind: kind::PAIR_KEY"),
    ("the two directions share a key", "src/kdf.rs", 'k_s2d: derive(s, &label("MC1 s2d"))', 'k_s2d: derive(s, &label("MC1 d2s"))'),
    ("a record's sequence number starts the nonce", "src/kdf.rs", "n[4..].copy_from_slice", "n[..8].copy_from_slice"),
    ("advance names the old generation", "src/kdf.rs", 'derive(pk, &cat(&[&label("MC1 advance"), pairing_id, &next.to_be_bytes()]))', 'derive(pk, &cat(&[&label("MC1 advance"), pairing_id, &(next - 1).to_be_bytes()]))'),
    ("the refresh context leaves out the record", "src/kdf.rs", "&next.to_be_bytes(), &h(first_contact), &h(ar)]);", "&next.to_be_bytes(), &h(first_contact)]);"),
    ("the refresh context leaves out the request", "src/kdf.rs", "&next.to_be_bytes(), &h(first_contact), &h(ar)]);", "&next.to_be_bytes(), &h(ar)]);"),
    ("the refresh root enters as a pair key", "src/kdf.rs", "Input { kind: kind::REFRESH_ROOT, id: *pairing_id, key: root }", "Input { kind: kind::DEVICE_SEED, id: *pairing_id, key: root }"),
    # ---- section 12: the writer and the reader changed together
    ("integers of 16 bits are little-endian", [
        ("src/wire.rs", "    pub fn u16(&mut self, v: u16) {\n        self.0.extend_from_slice(&v.to_be_bytes());", "    pub fn u16(&mut self, v: u16) {\n        self.0.extend_from_slice(&v.to_le_bytes());"),
        ("src/wire.rs", "Ok(u16::from_be_bytes(", "Ok(u16::from_le_bytes("),
    ]),
    ("the header carries version 7, as in Draft 0.7", "src/wire.rs", "pub const VERSION: u8 = 8;", "pub const VERSION: u8 = 7;"),
    ("a first contact's policy has tolerance before min_centres, as an assurance record does", [
        ("src/structs.rs", "        w.u8(self.profile);\n        w.u8(self.min_centres);\n        w.u8(self.tolerance);", "        w.u8(self.profile);\n        w.u8(self.tolerance);\n        w.u8(self.min_centres);"),
        ("src/structs.rs", "            min_centres: r.u8()?,\n            tolerance: r.u8()?,", "            tolerance: r.u8()?,\n            min_centres: r.u8()?,"),
    ]),
    # Draft 0.8 changed the rows of this one, and tests/structures.rs now states its bytes.
    ("an assurance record has min_centres before tolerance, as a first contact does", [
        ("src/structs.rs", "        w.u8(self.mode);\n        w.u8(self.tolerance);\n        w.u8(self.min_centres);", "        w.u8(self.mode);\n        w.u8(self.min_centres);\n        w.u8(self.tolerance);"),
        ("src/structs.rs", "        let tolerance = r.u8()?;\n        let min_centres = r.u8()?;", "        let min_centres = r.u8()?;\n        let tolerance = r.u8()?;"),
    ]),
    ("a component record has its subtype before its channel", [
        ("src/structs.rs", "        w.put(self.enrol_id);\n        w.u8(self.channel);\n        w.u8(self.subtype);\n        w.u8(self.kex_bit);\n        w.u8(0);", "        w.put(self.enrol_id);\n        w.u8(self.subtype);\n        w.u8(self.channel);\n        w.u8(self.kex_bit);\n        w.u8(0);"),
        ("src/structs.rs", "        let channel = r.u8()?;\n        let subtype = r.u8()?;\n        let kex_bit = r.u8()?;\n        channel_fields(", "        let subtype = r.u8()?;\n        let channel = r.u8()?;\n        let kex_bit = r.u8()?;\n        channel_fields("),
    ]),
    ("a claim has its lineages before its level", [
        ("src/structs.rs", "        w.u8(self.level);\n        w.u8(self.lineages);", "        w.u8(self.lineages);\n        w.u8(self.level);"),
        ("src/structs.rs", "Ok(LegClaim { level: range::level(r.u8()?)?, lineages: r.u8()?, kex_alts: r.u16()? })", "{ let lineages = r.u8()?; Ok(LegClaim { level: range::level(r.u8()?)?, lineages, kex_alts: r.u16()? }) }"),
    ]),
    ("the QR check is the last four bytes of the hash", [
        ("src/structs.rs", "w.put(&check[..4]);", "w.put(&check[60..]);"),
        ("src/structs.rs", "if r.take(4)? != &expect[..4] {", "if r.take(4)? != &expect[60..] {"),
    ]),
    ("bodies are padded to a multiple of 128", [
        ("src/structs.rs", "while w.0.len() % 256 != 0 {", "while w.0.len() % 128 != 0 {"),
        ("src/structs.rs", "if p.len() >= 256 || total % 256 != 0 ||", "if p.len() >= 128 || total % 128 != 0 ||"),
    ]),
    # ---- section 12: what a receiver must refuse
    ("trailing bytes are accepted", "src/structs.rs", "        let x = Self::read(&mut r)?;\n        r.end()?;\n        Ok(x)", "        let x = Self::read(&mut r)?;\n        Ok(x)"),
    ("padding need not be zero", "src/structs.rs", " || p.iter().any(|b| *b != 0) {", " {"),
    ("a whole block of padding is accepted", "src/structs.rs", "if p.len() >= 256 || total % 256 != 0 ||", "if p.len() > 256 || total % 256 != 0 ||"),
    ("a level of 4 is in range", "src/wire.rs", 'within(v, 0, 3, "level")', 'within(v, 0, 4, "level")'),
    ("a sig_alg of 4 is in range", "src/wire.rs", 'within(v, 1, 3, "sig_alg")', 'within(v, 1, 4, "sig_alg")'),
    ("a signature of sig_alg 2 is one byte longer", "src/wire.rs", "2 => Ok(7_856),", "2 => Ok(7_857),"),
    ("a record may hold one byte more", "src/structs.rs", "pub const MAX_DATA: usize = 16_384;", "pub const MAX_DATA: usize = 16_385;"),
    ("a refresh record may carry a hybrid input", "src/structs.rs", "                if fc.hybrid_flag != 0 {", "                if false {"),
    ("an uploaded issue signature may have any length", "src/structs.rs",
     'if issue_sig.0.len() != sig_len(record.sig_alg)? {\n                    return bad("issue_sig length");', 'if false {\n                    return bad("issue_sig length");'),
    ("a fetched issue signature may have any length", "src/structs.rs",
     'if issue_sig.0.len() != sig_len(record.sig_alg)? {\n            return bad("fetched issue_sig length");', 'if false {\n            return bad("fetched issue_sig length");'),
    ("close_old may be 2", "src/structs.rs", "close_old: range::flag(r.u8()?)?,", "close_old: r.u8()?,"),
    # ---- Draft 0.5, 12.2: the four new messages. A test states their bytes, so a writer and a
    # reader changed together are caught without the second codec.
    ("a refusal has type 0x0E", "src/wire.rs", "pub const REFUSED: u8 = 0x0F;", "pub const REFUSED: u8 = 0x0E;"),
    ("a component request and its reply have each other's type", [
        ("src/wire.rs", "pub const COMPONENT_REQUEST: u8 = 0x0C;", "pub const COMPONENT_REQUEST: u8 = 0x0D;"),
        ("src/wire.rs", "pub const COMPONENT_REPLY: u8 = 0x0D;", "pub const COMPONENT_REPLY: u8 = 0x0C;"),
    ]),
    ("a site component reply has type 0x0E", "src/wire.rs", "pub const SITE_COMPONENT_REPLY: u8 = 0x0B;", "pub const SITE_COMPONENT_REPLY: u8 = 0x0E;"),
    ("type 0x0E is in the table of types", "src/wire.rs", "0x01..=0x0D | 0x0F |", "0x01..=0x0F |"),
    ("a type outside the table is passed on", "src/wire.rs", '    if !ty::known(t) {\n        return Err(Error::Malformed("type"));\n    }\n', ""),
    ("a refusal carries a reason byte", [
        ("src/structs.rs", "        w.put(crate::wire::header(ty::REFUSED));\n", "        w.put(crate::wire::header(ty::REFUSED));\n        w.u8(0);\n"),
        ("src/structs.rs", "        r.header(ty::REFUSED)?;\n", "        r.header(ty::REFUSED)?;\n        r.u8()?;\n"),
    ]),
    ("a component request names its centre in one byte", [
        ("src/structs.rs", "        w.put(crate::wire::header(ty::COMPONENT_REQUEST));\n        w.u16(self.centre_id);", "        w.put(crate::wire::header(ty::COMPONENT_REQUEST));\n        w.u8(self.centre_id as u8);"),
        ("src/structs.rs", "Ok(ComponentRequest { centre_id: r.u16()? })", "Ok(ComponentRequest { centre_id: r.u8()? as u16 })"),
    ]),
    ("a component reply has its seed before its enrol_id", [
        ("src/structs.rs", "        w.put(crate::wire::header(ty::COMPONENT_REPLY));\n        w.put(self.enrol_id);\n        w.put(self.s);", "        w.put(crate::wire::header(ty::COMPONENT_REPLY));\n        w.put(self.s);\n        w.put(self.enrol_id);"),
        ("src/structs.rs", "Ok(ComponentReply { enrol_id: r.arr()?, s: r.arr()? })", "{ let s = r.arr()?; Ok(ComponentReply { enrol_id: r.arr()?, s }) }"),
    ]),
    ("a site component reply has no header, as in Draft 0.4", [
        ("src/structs.rs", "        w.put(crate::wire::header(ty::SITE_COMPONENT_REPLY));\n", ""),
        ("src/structs.rs", "        r.header(ty::SITE_COMPONENT_REPLY)?;\n", ""),
    ]),
    ("a relayed site component carries the header of the reply", [
        ("src/structs.rs", "            Response::RelaySiteComponent { component_id, sk } => {\n", "            Response::RelaySiteComponent { component_id, sk } => {\n                w.put(crate::wire::header(ty::SITE_COMPONENT_REPLY));\n"),
        ("src/structs.rs", "            4 => Response::RelaySiteComponent { component_id: r.arr()?, sk: r.arr()? },", "            4 => {\n                r.header(ty::SITE_COMPONENT_REPLY)?;\n                Response::RelaySiteComponent { component_id: r.arr()?, sk: r.arr()? }\n            }"),
    ]),
    # ---- Draft 0.5, 12.1: the table of values
    ("an online key may sign with sig_alg 1", "src/wire.rs", 'within(v, 2, 3, "sig_alg of an online key")', 'within(v, 1, 3, "sig_alg of an online key")'),
    ("a site component request may be signed with sig_alg 1", "src/structs.rs",
     "// 12.1 and 12.5: 2 or 3, since an online key signs.\n        let sig_alg = range::online_sig_alg(r.u8()?)?;", "let sig_alg = range::sig_alg(r.u8()?)?;"),
    ("a first-contact response may be signed with sig_alg 1", "src/structs.rs",
     "// 12.1 and 12.7: 2 or 3, since an online key signs.\n        let sig_alg = range::online_sig_alg(r.u8()?)?;", "let sig_alg = range::sig_alg(r.u8()?)?;"),
    ("a centre may appear twice in a list", "src/wire.rs", "if last.is_some_and(|l| l >= id) {", "if last.is_some_and(|l| l > id) {"),
    ("a list of centres may be in any order", "src/wire.rs", "if last.is_some_and(|l| l >= id) {", "if false {"),
    ("a QR payload's centres may be in any order", "src/structs.rs", "        range::ascending(entries.centre_ids())?;\n", ""),
    ("an issue record's centres may be in any order", "src/structs.rs", "        range::ascending(centres.iter().copied())?;\n", ""),
    ("an assurance record's entries may be in any order", "src/structs.rs", "        range::ascending(legs.iter().map(|l| l.centre_id))?;\n", ""),
    ("an optical subtype may be 5", "src/structs.rs", "(1..=4).contains(&subtype) } else { subtype == 0 }", "(1..=5).contains(&subtype) } else { subtype == 0 }"),
    ("an optical subtype may be zero", "src/structs.rs", "(1..=4).contains(&subtype) } else { subtype == 0 }", "(0..=4).contains(&subtype) } else { subtype == 0 }"),
    ("a subtype may be set for any channel", "src/structs.rs", "(1..=4).contains(&subtype) } else { subtype == 0 }", "(1..=4).contains(&subtype) } else { true }"),
    ("the subtype beside a channel is not checked", "src/structs.rs", "    subtype_fits(channel, subtype)?;\n    range::kex_bit(kex)?;", "    range::kex_bit(kex)?;"),
    ("an issue record's subtype is not checked", "src/structs.rs", "        subtype_fits(channel, subtype)?;\n        let expires_at", "        let expires_at"),
    ("an issue record may be for the network", "src/structs.rs",
     "if channel != channel::DIRECT && channel != channel::OPTICAL {", "if channel != channel::DIRECT && channel != channel::OPTICAL && channel != channel::NETWORK {"),
    ("an issue record may be for any channel", "src/structs.rs", "if channel != channel::DIRECT && channel != channel::OPTICAL {", "if false {"),
    ("a seq of 2^24 is in range", "src/wire.rs", "if v >= SEQ_LIMIT {", "if v > SEQ_LIMIT {"),
    ("the limit of seq is 2^32", "src/wire.rs", "pub const SEQ_LIMIT: u64 = 1 << 24;", "pub const SEQ_LIMIT: u64 = 1 << 32;"),
    ("a record's seq is not checked", "src/structs.rs", "let seq = range::seq(r.u64()?)?;", "let seq = r.u64()?;"),
    # ---- Draft 0.5, 12.1: fields that go together
    ("a hybrid input may come in symmetric-only mode", "src/structs.rs", "if hybrid_flag == 1 && mode != mode::HYBRID {", "if false {"),
    ("a hybrid input may name any key exchange", "src/structs.rs", "if hybrid_flag == 1 && kex_bit != KEX_HYBRID {", "if false {"),
    ("a key exchange may be named without a hybrid input", "src/structs.rs", "if hybrid_flag == 0 && kex_bit != NO_KEX {", "if false {"),
    ("a first contact's mode is not checked against its hybrid input", "src/structs.rs",
     "        let (mode, hybrid_flag, kex_bit) = (r.u8()?, r.u8()?, r.u8()?);\n        mode_fields(mode, hybrid_flag, kex_bit)?;\n", "        let (mode, hybrid_flag, kex_bit) = (r.u8()?, r.u8()?, r.u8()?);\n"),
    ("an assurance record's mode is not checked against its hybrid input", "src/structs.rs",
     "        let (hybrid_flag, kex_bit) = (r.u8()?, r.u8()?);\n        mode_fields(mode, hybrid_flag, kex_bit)?;\n", "        let (hybrid_flag, kex_bit) = (r.u8()?, r.u8()?);\n"),
    ("a component may name a key exchange on any channel", "src/structs.rs", "if channel != channel::NETWORK && kex != NO_KEX {", "if false {"),
    ("a network component may name no key exchange", "src/structs.rs", "if channel == channel::NETWORK && kex == NO_KEX {", "if false {"),
    ("a component record's channel, subtype and kex_bit are not checked", "src/structs.rs", "        channel_fields(channel, subtype, kex_bit)?;\n", ""),
    ("an activation request's observed bytes are not checked", "src/structs.rs", "        channel_fields(x.observed_channel, x.observed_subtype, x.observed_kex)?;\n", ""),
    ("an add request's observed bytes are not checked", "src/structs.rs", "                channel_fields(observed_channel, observed_subtype, observed_kex)?;\n", ""),
    ("a network component may name an introducer", "src/structs.rs", "if no_introducer && !introducer_id.is_zero() {", "if false {"),
    ("a network component may name a root", "src/structs.rs", "if no_introducer && !root_id.is_zero() {", "if false {"),
    ("a transfer component may name an introducer and a root", "src/structs.rs",
     "let no_introducer = channel == channel::NETWORK || channel == channel::TRANSFER;", "let no_introducer = channel == channel::NETWORK;"),
    ("the TLS path may have any hop", "src/structs.rs", "if path == path::TLS && hop != HOP_OTHER {", "if false {"),
    ("the TLS path may name no key exchange", "src/structs.rs", "if path == path::TLS && kex == NO_KEX {", "if false {"),
    ("a site record's path, hop and kex_bit are not checked", "src/structs.rs", "        path_fields(x.path, x.hop, x.kex_bit)?;\n", ""),
    ("a site activation's observed bytes are not checked", "src/structs.rs", "        path_fields(x.observed_path, x.observed_hop, x.observed_kex)?;\n", ""),
    ("the TLS path may name an operator's level", "src/structs.rs", "if x.path == path::TLS && x.operator_level != 0 {", "if false {"),
    ("a transfer payload may name an introducer", "src/structs.rs", "if flags & 1 == 1 && !introducer_id.is_zero() {", "if false {"),
    ("a new pairing may name a base", "src/structs.rs", "if x.refresh_of.is_zero() && x.base != 0 {", "if false {"),
    ("a new pairing may name a record hash", "src/structs.rs", "if x.refresh_of.is_zero() && !x.ar_hash.is_zero() {", "if false {"),
    # ---- Draft 0.5, 12.6 and 12.7: lengths and statuses
    ("a fetch key may have any length", "src/structs.rs", "                if key.0.len() != want {", "                if false {"),
    ("a fetch of kind 3 takes no key", "src/structs.rs", "                    1..=3 => 16,\n", "                    1..=2 => 16,\n"),
    ("a refusal status may carry a payload", "src/structs.rs", "if status != 0 && !payload.0.is_empty() {", "if false {"),
    ("a refused response is read as if it had succeeded", "src/structs.rs", "        if self.status != 0 {\n            return Ok(None);\n        }\n", ""),
    ("a sealed record may have five legs", "src/structs.rs", "n > SEALED_AR_BASE + 4 * AR_LEG_LEN", "n > SEALED_AR_BASE + 5 * AR_LEG_LEN"),
    ("a sealed record may have no leg", "src/structs.rs", "n < SEALED_AR_BASE + AR_LEG_LEN ||", "n < SEALED_AR_BASE ||"),
    # ---- Draft 0.6, 5.9 and 12.1: records are open, and the exchange a pairing runs is closed.
    # The second half has no line of its own: the two rules for `hybrid_flag` above leave a
    # `kex_bit` of 1 or 255 in an FcHead and an AssuranceRecord, and their mutations test it.
    ("a record's kex_bit takes only the identifiers 5.9 defines, as in Draft 0.5", "src/wire.rs", "0..=15 | 255 => Ok(v),", "0..=4 | 15 | 255 => Ok(v),"),
    ("a kex_bit of 16 is in range", "src/wire.rs", "0..=15 | 255 => Ok(v),", "0..=16 | 255 => Ok(v),"),
    ("a record's kex_bit takes any value", "src/wire.rs", '_ => Err(Error::Malformed("kex_bit")),', "_ => Ok(v),"),
    ("a kex_alts has only the bits 5.9 defines, as in Draft 0.5", "src/structs.rs",
     "lineages: r.u8()?, kex_alts: r.u16()? })", 'lineages: r.u8()?, kex_alts: { let v = r.u16()?; if v & 0x7FE0 != 0 { return bad("kex_alts"); } v } })'),
    # ---- Draft 0.6, 12.8: there is no cancel record, and State and Close are types 3 and 4. A
    # test states their bytes.
    ("state and close records have types 4 and 6, as in Draft 0.5", [
        ("src/structs.rs", "                w.u8(3);\n                w.u64(*generation);", "                w.u8(4);\n                w.u64(*generation);"),
        ("src/structs.rs", "RecordContent::Close => w.u8(4),", "RecordContent::Close => w.u8(6),"),
        ("src/structs.rs", "            3 => RecordContent::State {", "            4 => RecordContent::State {"),
        ("src/structs.rs", "            4 => RecordContent::Close,", "            6 => RecordContent::Close,"),
    ]),
    ("a record of type 5 is read as a close", "src/structs.rs", "            4 => RecordContent::Close,", "            4 | 5 => RecordContent::Close,"),
    # ---- Draft 0.6, 12.1: a structure inside another is decoded by all of its own rules, its
    # header included, and conformance is about whole messages
    ("the type in a header is not compared", "src/wire.rs", "if self.header_any()? != t {", "if self.header_any()? != t && false {"),
    ("a ticket of a first contact is read without its header", "src/structs.rs",
     "            tickets.push(Ticket::read(r)?);",
     "            r.take(6)?;\n            tickets.push(Ticket { centre_id: r.u16()?, site_id: r.arr()?, g: r.u32()?, e: r.u32()?, ticket_id: r.arr()?, sealed: r.arr()? });"),
    ("the ticket of a ticket response is read without its header", "src/structs.rs",
     "            ticket: Ticket::read(r)?,",
     "            ticket: { r.take(6)?; Ticket { centre_id: r.u16()?, site_id: r.arr()?, g: r.u32()?, e: r.u32()?, ticket_id: r.arr()?, sealed: r.arr()? } },"),
    ("a whole response body is read without its payload", "src/structs.rs", "let payload = rb.response(req_type)?;", "let payload = rb.response(req_type).ok().flatten();"),
    # ---- Draft 0.6, 12.1: the other places where one structure is read inside another
    ("the record of an activation response is read under any header", S, "\n" + IN + "r: " + R + ",", "\n" + IN + "r: " + R_ANY_HEADER + ","),
    ("the record of an activation response is not held to its own rules", S, "\n" + IN + "r: " + R + ",", "\n" + IN + "r: " + R_NO_RULES + ","),
    ("the record of an add response is read under any header", S, "\n" + IN4 + "r: " + R + ",", "\n" + IN4 + "r: " + R_ANY_HEADER + ","),
    ("the record of an add response is not held to its own rules", S, "\n" + IN4 + "r: " + R + ",", "\n" + IN4 + "r: " + R_NO_RULES + ","),
    ("the record of a site's activation response is read under any header", S, "record: " + SITE + ",", "record: " + SITE_ANY_HEADER + ","),
    ("the record of a site's activation response is not held to its own rules", S, "record: " + SITE + ",", "record: " + SITE_NO_RULES + ","),
    ("the record of an issue request is read under any header", S, ISSUE_REQ + ISSUE + ";", ISSUE_REQ + ISSUE_ANY_HEADER + ";"),
    ("the record of an issue request is not held to its own rules", S, ISSUE_REQ + ISSUE + ";", ISSUE_REQ + ISSUE_NO_RULES + ";"),
    ("the record of a fetch of kind 1 is read under any header", S, ISSUE_FETCH + ISSUE + ";", ISSUE_FETCH + ISSUE_ANY_HEADER + ";"),
    ("the record of a fetch of kind 1 is not held to its own rules", S, ISSUE_FETCH + ISSUE + ";", ISSUE_FETCH + ISSUE_NO_RULES + ";"),
    ("the first contact of a refresh record is read under any header", S, "let fc = " + FC + ";", "let fc = " + FC_ANY_HEADER + ";"),
    ("the first contact of a refresh record is not held to its own rules", S, "let fc = " + FC + ";", "let fc = " + FC_NO_RULES + ";"),
    # every claim
    ("the claim of an activation response takes any level", S, "r: " + R + ",\n" + IN + "claim: " + CLAIM, "r: " + R + ",\n" + IN + "claim: " + ANY_CLAIM),
    ("the claim of an add response takes any level", S, "r: " + R + ",\n" + IN4 + "claim: " + CLAIM, "r: " + R + ",\n" + IN4 + "claim: " + ANY_CLAIM),
    ("the claim of a site's activation response takes any level", S, "record: " + SITE + ",\n" + IN + "claim: " + CLAIM, "record: " + SITE + ",\n" + IN + "claim: " + ANY_CLAIM),
    ("the claim of a response body takes any level", S, "let claim = " + CLAIM + ";", "let claim = " + ANY_CLAIM + ";"),
    ("the device claim of a ticket body takes any level", S, BODY_CLAIMS + CLAIM, BODY_CLAIMS + ANY_CLAIM),
    ("the site claim of a ticket body takes any level", S, BODY_CLAIMS + CLAIM + SITE_CLAIM + CLAIM, BODY_CLAIMS + CLAIM + SITE_CLAIM + ANY_CLAIM),
    ("the device claim of a ticket response takes any level", S, RESP_CLAIMS + CLAIM, RESP_CLAIMS + ANY_CLAIM),
    ("the site claim of a ticket response takes any level", S, RESP_CLAIMS + CLAIM + SITE_CLAIM + CLAIM, RESP_CLAIMS + CLAIM + SITE_CLAIM + ANY_CLAIM),
    ("the device claim of an assurance record takes any level", S, "e_eff: r.u32()?,\n" + IN4 + "device_claim: " + CLAIM, "e_eff: r.u32()?,\n" + IN4 + "device_claim: " + ANY_CLAIM),
    ("the site claim of an assurance record takes any level", S, IN4 + "site_claim: " + CLAIM + ",\n" + IN + "});", IN4 + "site_claim: " + ANY_CLAIM + ",\n" + IN + "});"),
    # ---- Draft 0.6, 12.6: a payload that is not exactly what its row lists is malformed
    ("a request payload may be followed by more", S,
     "        r.end()?;\n        Ok(x)\n    }\n\n    /// The whole padded plaintext body of an exchange request.",
     "        Ok(x)\n    }\n\n    /// The whole padded plaintext body of an exchange request."),
    ("a response payload may be followed by more", S,
     "        r.end()?;\n        Ok(x)\n    }\n\n    /// Reads a whole body, the plaintext",
     "        Ok(x)\n    }\n\n    /// Reads a whole body, the plaintext"),
    # ---- Draft 0.8, 12.2 and 12.6: the tables of types, of request types, of statuses and of
    # fetch kinds
    ("type 0x4F is in the table of types", W, "0x40..=0x4E | 0x50..=0x53)", "0x40..=0x53)"),
    ("type 0x54 is in the table of types", W, "| 0x50..=0x53)", "| 0x50..=0x54)"),
    ("the types of layer 5 are not in the table, as in Draft 0.7", W, " | 0x40..=0x4E | 0x50..=0x53)", ")"),
    ("a manifest and a policy table have each other's type", swap_types("MANIFEST", 0x40, "POLICY_TABLE", 0x41)),
    ("a snapshot and a site record have each other's type", swap_types("SNAPSHOT", 0x42, "SITE_RECORD", 0x43)),
    ("a certificate and a grant have each other's type", swap_types("ONLINE_KEY_CERT", 0x44, "OPERATOR_GRANT", 0x45)),
    ("a withdrawal and a witness signature have each other's type", swap_types("WITHDRAWAL", 0x46, "WITNESS_SIGNATURE", 0x47)),
    ("a witness seal and a proof have each other's type", swap_types("WITNESS_SEAL", 0x48, "PROOF", 0x49)),
    ("a snapshot message and a witness request have each other's type", swap_types("SNAPSHOT_MESSAGE", 0x4A, "WITNESS_REQUEST", 0x4B)),
    ("a witness start and a signed record have each other's type", swap_types("WITNESS_START", 0x4C, "SIGNED_RECORD", 0x4D)),
    ("a site registration has type 0x4F", W, "pub const SITE_REGISTRATION: u8 = 0x4E;", "pub const SITE_REGISTRATION: u8 = 0x4F;"),
    ("a manifest message and a policy message have each other's type", swap_types("MANIFEST_MESSAGE", 0x50, "POLICY_MESSAGE", 0x51)),
    ("a site answer and a witness withdrawal have each other's type", swap_types("SITE_ANSWER", 0x52, "WITNESS_WITHDRAWAL", 0x53)),
    ("a req_type of 10 is in range", S, 'range::count(r.u8()?, 0, 9).map_err(|_| Error::Malformed("req_type"))', 'range::count(r.u8()?, 0, 10).map_err(|_| Error::Malformed("req_type"))'),
    ("a req_type of 9 is refused, as in Draft 0.7", S, 'range::count(r.u8()?, 0, 9).map_err(|_| Error::Malformed("req_type"))', 'range::count(r.u8()?, 0, 8).map_err(|_| Error::Malformed("req_type"))'),
    ("a status of 7 is in range", S, 'range::count(r.u8()?, 0, 6).map_err(|_| Error::Malformed("status"))', 'range::count(r.u8()?, 0, 7).map_err(|_| Error::Malformed("status"))'),
    ("a status of 6 is refused, as in Draft 0.7", S, 'range::count(r.u8()?, 0, 6).map_err(|_| Error::Malformed("status"))', 'range::count(r.u8()?, 0, 5).map_err(|_| Error::Malformed("status"))'),
    ("a fetch kind of 7 is in range", S, 'range::count(r.u8()?, 1, 6).map_err(|_| Error::Malformed("fetch kind"))', 'range::count(r.u8()?, 1, 7).map_err(|_| Error::Malformed("fetch kind"))'),
    ("a fetch kind of 6 is refused, as in Draft 0.7", S, 'range::count(r.u8()?, 1, 6).map_err(|_| Error::Malformed("fetch kind"))', 'range::count(r.u8()?, 1, 5).map_err(|_| Error::Malformed("fetch kind"))'),
    ("a fetch of kind 4 takes a key of 16 bytes", S, "                    1..=3 => 16,\n", "                    1..=4 => 16,\n"),
    ("a fetch of kind 6 takes no key", S, "                    6 => 4,\n", "                    6 => 0,\n"),
    ("a fetch of kind 6 takes a key of 16 bytes", S, "                    6 => 4,\n", "                    6 => 16,\n"),
    ("a fetch of kind 5 takes a version as kind 6 does", S, "                    6 => 4,\n", "                    5 | 6 => 4,\n"),
    ("request type 9 has no response listed", S, "            0 | 5 | 6 | 7 | 9 => Response::Empty,", "            0 | 5 | 6 | 7 => Response::Empty,"),
    ("a request type of 10 has an empty response", S, "            0 | 5 | 6 | 7 | 9 => Response::Empty,", "            0 | 5 | 6 | 7 | 9 | 10 => Response::Empty,"),
    # Draft 0.8 as revised, 12.6: the reader of a response refuses a req_type that has no row,
    # whatever the status
    ("a refusal is read with a req_type that has no row", S, "        if req_type > 9 {\n            return bad(\"a response is read", "        if req_type > 9 && self.status == 0 {\n            return bad(\"a response is read"),
    ("a response is read with a req_type of 10", S, "        if req_type > 9 {\n            return bad(\"a response is read", "        if req_type > 10 {\n            return bad(\"a response is read"),
    ("the grant of request type 9 is read under any header", S, "Request::PresentGrant(Box::new(" + GRANT + "))", "Request::PresentGrant(Box::new(" + GRANT_ANY_HEADER + "))"),
    ("the grant of request type 9 is not held to its own rules", S, "Request::PresentGrant(Box::new(" + GRANT + "))", "Request::PresentGrant(Box::new(" + GRANT_NO_RULES + "))"),
    ("what a fetch of kind 2 returns is read as what kind 3 returns", [
        (S, "2 => Fetched::OnlineKeyCert(Box::new(OnlineKeyCert::decode(data)?)),", "3 => Fetched::OnlineKeyCert(Box::new(OnlineKeyCert::decode(data)?)),"),
        (S, "3 => Fetched::SiteAnswer(Box::new(SiteAnswer::decode(data)?)),", "2 => Fetched::SiteAnswer(Box::new(SiteAnswer::decode(data)?)),"),
    ]),
    ("what a fetch of kind 4 returns is read as what kind 5 returns", [
        (S, "4 => Fetched::Policy(Box::new(PolicyMessage::decode(data)?)),", "5 => Fetched::Policy(Box::new(PolicyMessage::decode(data)?)),"),
        (S, "5 => Fetched::Snapshot(Box::new(SnapshotMessage::decode(data)?)),", "4 => Fetched::Snapshot(Box::new(SnapshotMessage::decode(data)?)),"),
    ]),
    ("what a fetch of kind 6 returns is not read", S, "            6 => Fetched::Manifest(Box::new(ManifestMessage::decode(data)?)),\n", ""),
    ("what a fetch of kind 6 returns may be followed by more", S,
     "6 => Fetched::Manifest(Box::new(ManifestMessage::decode(data)?)),", "6 => Fetched::Manifest(Box::new(ManifestMessage::read(&mut Reader::new(data))?)),"),
    # ---- Draft 0.8, 12.4: the two layouts of a QrPayload, and its text
    ("a transfer payload's entries are read without their three bytes, as in Draft 0.7", S, "        let entries = if flags & 1 == 1 {\n", "        let entries = if false {\n"),
    ("every payload's entries are read with the three bytes of a transfer", S, "        let entries = if flags & 1 == 1 {\n", "        let entries = if true {\n"),
    ("the source level of a transfer entry takes any value", S, "level: range::level(r.u8()?)?, kex_alts: r.u16()? });", "level: r.u8()?, kex_alts: r.u16()? });"),
    ("a transfer entry has its kex_alts before its level", [
        (S, "                    w.u8(e.level);\n                    w.u16(e.kex_alts);", "                    w.u16(e.kex_alts);\n                    w.u8(e.level);"),
        (S, "entries.push(QrTransfer { centre_id: r.u16()?, t: r.arr()?, level: range::level(r.u8()?)?, kex_alts: r.u16()? });",
         "{ let (centre_id, t, kex_alts) = (r.u16()?, r.arr()?, r.u16()?); entries.push(QrTransfer { centre_id, t, level: range::level(r.u8()?)?, kex_alts }); }"),
    ]),
    ("a transfer entry has its level before its t", [
        (S, "                    w.put(e.t);\n                    w.u8(e.level);", "                    w.u8(e.level);\n                    w.put(e.t);"),
        (S, "entries.push(QrTransfer { centre_id: r.u16()?, t: r.arr()?, level: range::level(r.u8()?)?, kex_alts: r.u16()? });",
         "{ let (centre_id, level) = (r.u16()?, range::level(r.u8()?)?); entries.push(QrTransfer { centre_id, t: r.arr()?, level, kex_alts: r.u16()? }); }"),
    ]),
    ("the text of a QR payload is in the alphabet of base64, with + and /", W, '0123456789-_";', '0123456789+/";'),
    ("the text of a QR payload is padded", [
        (W, "            s.push(B64URL[(v >> (18 - 6 * i)) as usize & 63] as char);\n        }\n", "            s.push(B64URL[(v >> (18 - 6 * i)) as usize & 63] as char);\n        }\n        for _ in chunk.len()..3 {\n            s.push('=');\n        }\n"),
        (W, "    let s = s.as_bytes();\n    if s.len() % 4 == 1 {", "    let s = s.trim_end_matches('=').as_bytes();\n    if s.len() % 4 == 1 {"),
    ]),
    ("a reader of text accepts padding", W, "    let s = s.as_bytes();\n    if s.len() % 4 == 1 {", "    let s = s.trim_end_matches('=').as_bytes();\n    if s.len() % 4 == 1 {"),
    ("a reader of text reads a character outside the alphabet as zero", W, "let digit = B64URL.iter().position(|d| d == c)? as u32;", "let digit = B64URL.iter().position(|d| d == c).unwrap_or(0) as u32;"),
    ("a reader of text passes over white space", W, "    let s = s.as_bytes();\n    if s.len() % 4 == 1 {", "    let s: Vec<u8> = s.bytes().filter(|c| !c.is_ascii_whitespace()).collect();\n    if s.len() % 4 == 1 {"),
    ("a text whose last character carries bits beyond the last byte is read", W, "        if bytes[1 + n..].iter().any(|b| *b != 0) {\n", "        if false {\n"),
    ("a text one character longer than a multiple of four is read", W, "    if s.len() % 4 == 1 {\n        return None;\n    }\n", ""),
    # ---- Draft 0.8, 12.6 and 12.7: the epoch a key took effect
    ("a ticket response states E_eff before record_version", [
        (S, "        w.u32(self.record_version);\n        w.u32(self.e_eff);", "        w.u32(self.e_eff);\n        w.u32(self.record_version);"),
        (S, "            record_version: r.u32()?,\n            e_eff: r.u32()?,", "            e_eff: r.u32()?,\n            record_version: r.u32()?,"),
    ]),
    ("a ticket response states its record_version before its times", [
        (S, "        w.u64(self.issued_at);\n        w.u64(self.expires_at);\n        w.u32(self.record_version);", "        w.u32(self.record_version);\n        w.u64(self.issued_at);\n        w.u64(self.expires_at);"),
        (S, "            policy_version: r.u32()?,\n            // 12.7: a decoder does not compare the two times", "            policy_version: r.u32()?,\n            record_version: r.u32()?,\n            // 12.7: a decoder does not compare the two times"),
        (S, "            record_version: r.u32()?,\n            e_eff: r.u32()?,", "            e_eff: r.u32()?,"),
    ]),
    ("a row of an assurance record has E_eff before E", [
        (S, "            w.u32(l.e);\n            w.u32(l.e_eff);", "            w.u32(l.e_eff);\n            w.u32(l.e);"),
        (S, "                e: r.u32()?,\n                e_eff: r.u32()?,", "                e_eff: r.u32()?,\n                e: r.u32()?,"),
    ]),
    ("a row of an assurance record has E_eff after its claims", [
        (S, "            w.u32(l.e_eff);\n            l.device_claim.write(w);\n            l.site_claim.write(w);", "            l.device_claim.write(w);\n            l.site_claim.write(w);\n            w.u32(l.e_eff);"),
        (S, "                e_eff: r.u32()?,\n" + IN4 + "device_claim: " + CLAIM + ",\n" + IN4 + "site_claim: " + CLAIM + ",",
         IN4 + "device_claim: " + CLAIM + ",\n" + IN4 + "site_claim: " + CLAIM + ",\n                e_eff: r.u32()?,"),
    ]),
    ("a sealed record has rows of 18 bytes, as in Draft 0.7", S, "pub const AR_LEG_LEN: usize = 22;", "pub const AR_LEG_LEN: usize = 18;"),
    # ---- Draft 0.8, 12.10: the six rules of a manifest, and its two orders
    ("a manifest's threshold may be zero", L, "        if threshold < 1 {\n", "        if false {\n"),
    ("a manifest's threshold may be over the number of its keys", L, "        if threshold > gov_count {\n", "        if false {\n"),
    ("a manifest's threshold is below the number of its keys", L, "        if threshold > gov_count {\n", "        if threshold >= gov_count {\n"),
    ("two governance keys may be equal", L, "        if repeats(&gov_keys) {\n", "        if false {\n"),
    ("two witnesses may have one operator", L, "        if repeats(&witness_operators) {\n", "        if false {\n"),
    ("two witnesses may have one key", L, "        if repeats(&witness_keys) {\n", "        if false {\n"),
    ("only neighbours are compared for equal keys and operators", L, "items[..i].contains(x)", "i > 0 && items[i - 1] == *x"),
    ("a witness may have the operator of a centre", L, "        if centres.iter().any(|c| witness_operators.contains(&c.operator_id)) {\n", "        if false {\n"),
    ("a witness may have the identifier of a centre's operator, not its operator", L,
     "if centres.iter().any(|c| witness_operators.contains(&c.operator_id)) {", "if centres.iter().any(|c| witnesses.iter().any(|x| x.witness_id == c.operator_id)) {"),
    ("a quorum may be over the number of witnesses", L, "        if quorum > witness_count {\n", "        if false {\n"),
    ("a quorum must be below the number of witnesses", L, "        if quorum > witness_count {\n", "        if quorum >= witness_count {\n"),
    ("2 * quorum - witness_count may be 1", L, "- i32::from(witness_count) < 2 {", "- i32::from(witness_count) < 1 {"),
    ("2 * quorum - witness_count must be 3", L, "- i32::from(witness_count) < 2 {", "- i32::from(witness_count) < 3 {"),
    ("the rule of the quorum holds with no witnesses", L, "if witness_count != 0 && 2 * i32::from(quorum)", "if 2 * i32::from(quorum)"),
    ("the rule of the quorum is not applied", L, "if witness_count != 0 && 2 * i32::from(quorum)", "if false && 2 * i32::from(quorum)"),
    ("2 * quorum - witness_count is taken in a byte, and wraps", L,
     "2 * i32::from(quorum) - i32::from(witness_count) < 2 {", "quorum.wrapping_mul(2).wrapping_sub(witness_count) < 2 {"),
    ("a manifest's witnesses may be in any order", L, '        range::strictly_ascending(witnesses.iter().map(|x| x.witness_id), "witnesses not strictly ascending by witness_id")?;\n', ""),
    ("a manifest's centres may be in any order", L, "        range::ascending(centres.iter().map(|c| c.centre_id))?;\n", ""),
    ("a list in strict order may hold one item twice", W, "            if item <= before {\n", "            if item < before {\n"),
    ("a list in strict order may be in any order", W, "            if item <= before {\n", "            if false {\n"),
    ("a manifest has its quorum before its governance keys", [
        (L, "        w.u8(self.threshold);\n        w.u8(self.gov_keys.len() as u8);", "        w.u8(self.threshold);\n        w.u8(self.quorum);\n        w.u8(self.gov_keys.len() as u8);"),
        (L, "        w.u8(self.quorum);\n        w.u8(self.witnesses.len() as u8);", "        w.u8(self.witnesses.len() as u8);"),
        (L, "        let threshold = r.u8()?;\n        let gov_count = r.u8()?;", "        let threshold = r.u8()?;\n        let quorum = r.u8()?;\n        let gov_count = r.u8()?;"),
        (L, "        let quorum = r.u8()?;\n        let witness_count = r.u8()?;", "        let witness_count = r.u8()?;"),
    ]),
    ("a witness of a manifest has its operator before its identifier", [
        (L, "            w.u16(x.witness_id);\n            w.u16(x.operator_id);", "            w.u16(x.operator_id);\n            w.u16(x.witness_id);"),
        (L, "ManifestWitness { witness_id: r.u16()?, operator_id: r.u16()?, key: r.arr()? }", "ManifestWitness { operator_id: r.u16()?, witness_id: r.u16()?, key: r.arr()? }"),
    ]),
    ("a centre of a manifest has its status after its key", [
        (L, "            w.u8(c.status);\n            w.put(c.key);", "            w.put(c.key);\n            w.u8(c.status);"),
        (L, "ManifestCentre { centre_id: r.u16()?, operator_id: r.u16()?, status: r.u8()?, key: r.arr()? }", "ManifestCentre { centre_id: r.u16()?, operator_id: r.u16()?, key: r.arr()?, status: r.u8()? }"),
    ]),
    # ---- Draft 0.8, 12.10: a policy table
    ("a breach may end before it starts", L, "            if row.end < row.start {\n", "            if false {\n"),
    ("a breach may not end in the second it starts", L, "            if row.end < row.start {\n", "            if row.end <= row.start {\n"),
    ("a breach may end after the table's date", L, "            if row.end != u64::MAX && row.end > issued_at {\n", "            if false {\n"),
    ("a breach may not end at the table's date", L, "row.end != u64::MAX && row.end > issued_at {", "row.end != u64::MAX && row.end >= issued_at {"),
    ("a breach that goes on is held to the table's date", L, "            if row.end != u64::MAX && row.end > issued_at {\n", "            if row.end > issued_at {\n"),
    ("a breach's start is held to the table's date", L, "row.end != u64::MAX && row.end > issued_at {", "row.start > issued_at || row.end != u64::MAX && row.end > issued_at {"),
    ("a policy table's rows may be in any order", L, '        range::strictly_ascending(rows.iter().map(|x| (x.centre_id, x.start, x.end)), "rows not strictly ascending")?;\n', ""),
    ("a policy table's rows are in order of centre alone, as a list of centres is", L, "rows.iter().map(|x| (x.centre_id, x.start, x.end))", "rows.iter().map(|x| x.centre_id)"),
    ("a policy table's rows are in order of centre and start alone", L, "rows.iter().map(|x| (x.centre_id, x.start, x.end))", "rows.iter().map(|x| (x.centre_id, x.start))"),
    ("a policy table's rows are in order of start, then centre", L, "rows.iter().map(|x| (x.centre_id, x.start, x.end))", "rows.iter().map(|x| (x.start, x.centre_id, x.end))"),
    ("a policy table has its flags before its kex_trusted", [
        (L, "        w.u16(self.kex_trusted);\n        w.u8(self.flags);", "        w.u8(self.flags);\n        w.u16(self.kex_trusted);"),
        (L, "        let kex_trusted = r.u16()?;\n        let flags = r.u8()?;", "        let flags = r.u8()?;\n        let kex_trusted = r.u16()?;"),
    ]),
    ("a row of a policy table has its end before its start", [
        (L, "            w.u64(row.start);\n            w.u64(row.end);", "            w.u64(row.end);\n            w.u64(row.start);"),
        (L, "PolicyRow { centre_id: r.u16()?, start: r.u64()?, end: r.u64()? };", "PolicyRow { centre_id: r.u16()?, end: r.u64()?, start: r.u64()? };"),
    ]),
    # ---- Draft 0.8, 12.10: a snapshot and a site's record
    ("a snapshot may be numbered zero", L, "        if seq == 0 {\n", "        if false {\n"),
    ("a snapshot has its root before its prev", [
        (L, "        w.put(self.prev);\n        w.put(self.root);", "        w.put(self.root);\n        w.put(self.prev);"),
        (L, "            prev: r.arr()?,\n            root: r.arr()?,", "            root: r.arr()?,\n            prev: r.arr()?,"),
    ]),
    ("a snapshot has its time before its seq", [
        (L, "        w.u64(self.seq);\n        w.u64(self.time);", "        w.u64(self.time);\n        w.u64(self.seq);"),
        (L, "        let seq = r.u64()?;\n        if seq == 0 {", "        let time = r.u64()?;\n        let seq = r.u64()?;\n        if seq == 0 {"),
        (L, "            seq,\n            time: r.u64()?,", "            seq,\n            time,"),
    ]),
    ("a snapshot names its policy table before its manifest", [
        (L, "        w.u32(self.manifest_version);\n        w.put(self.manifest_hash);\n        w.u32(self.policy_version);\n        w.put(self.policy_hash);",
         "        w.u32(self.policy_version);\n        w.put(self.policy_hash);\n        w.u32(self.manifest_version);\n        w.put(self.manifest_hash);"),
        (L, "            manifest_version: r.u32()?,\n            manifest_hash: r.arr()?,\n            policy_version: r.u32()?,\n            policy_hash: r.arr()?,",
         "            policy_version: r.u32()?,\n            policy_hash: r.arr()?,\n            manifest_version: r.u32()?,\n            manifest_hash: r.arr()?,"),
    ]),
    ("a site record may have no name", L, "        if name.0.is_empty() {\n", "        if false {\n"),
    ("a site record's identity key may be of any algorithm", L, "        if sig_alg != 1 {\n", "        if false {\n"),
    ("a site record's identity key may be of sig_alg 2 or 3, as an online key is", L, "        if sig_alg != 1 {\n", "        if !(1..=3).contains(&sig_alg) {\n"),
    ("a site record may list nine certificates", L, "0, 8)?; // 12.1: 0 to 8\n        let mut cert_ids", "0, 9)?; // 12.1: 0 to 8\n        let mut cert_ids"),
    ("a site record lists at least one certificate", L, "0, 8)?; // 12.1: 0 to 8\n        let mut cert_ids", "1, 8)?; // 12.1: 0 to 8\n        let mut cert_ids"),
    ("a site record's cert_ids may be in any order", L, '        range::strictly_ascending(cert_ids.iter().map(|c| c.0), "cert_id values not strictly ascending")?;\n', ""),
    ("a site record's site_id is not compared with its name", L, "        if site_id.0 != kdf::site_id_of(&name.0) {\n", "        if false {\n"),
    ("the site_id of a name covers the length of the name", "src/kdf.rs", 'first(&h(&cat(&[&label("MC1 site"), name])))', 'first(&h(&cat(&[&label("MC1 site"), &[name.len() as u8], name])))'),
    ("a site record has its name after its identity key", [
        (L, "        w.bytes8(&self.name.0);\n        w.u8(self.sig_alg);\n        w.put(self.identity);", "        w.u8(self.sig_alg);\n        w.put(self.identity);\n        w.bytes8(&self.name.0);"),
        (L, "        let name = r.bytes8()?;\n        if name.0.is_empty() {", "        let sig_alg = r.u8()?;\n        let identity = r.arr()?;\n        let name = r.bytes8()?;\n        if name.0.is_empty() {"),
        (L, "        let sig_alg = r.u8()?;\n        if sig_alg != 1 {", "        if sig_alg != 1 {"),
        (L, "        let identity = r.arr()?;\n        // 12.1, fields that take any value: the five policy fields", "        // 12.1, fields that take any value: the five policy fields"),
    ]),
    ("a site record has its tolerance_t before its tolerance_f", [
        (L, "        w.u8(self.tolerance_f);\n        w.u8(self.tolerance_t);", "        w.u8(self.tolerance_t);\n        w.u8(self.tolerance_f);"),
        (L, "let (tolerance_f, tolerance_t, min_centres, min_assurance) = (r.u8()?, r.u8()?, r.u8()?, r.u8()?);", "let (tolerance_t, tolerance_f, min_centres, min_assurance) = (r.u8()?, r.u8()?, r.u8()?, r.u8()?);"),
    ]),
    ("a site record has its carriers before its modes", [
        (L, "        w.u8(self.modes);\n        w.u8(self.carriers);", "        w.u8(self.carriers);\n        w.u8(self.modes);"),
        (L, "let (modes, carriers) = (r.u8()?, r.u8()?);", "let (carriers, modes) = (r.u8()?, r.u8()?);"),
    ]),
    # ---- Draft 0.8, 12.10: what carries a signature
    ("a signature of layer 5 is one byte longer", W, "pub const SIG1_LEN: usize = 29_792;", "pub const SIG1_LEN: usize = 29_793;"),
    ("a signature of layer 5 is that of sig_alg 3", W, "pub const SIG1_LEN: usize = 29_792;", "pub const SIG1_LEN: usize = 17_088;"),
    ("a certificate may be for an online key of sig_alg 1", L, "sig_alg: range::online_sig_alg(r.u8()?)?,", "sig_alg: range::sig_alg(r.u8()?)?,"),
    ("a certificate has its not_after before its not_before", [
        (L, "        w.u64(self.not_before);\n        w.u64(self.not_after);", "        w.u64(self.not_after);\n        w.u64(self.not_before);"),
        (L, "            not_before: r.u64()?,\n            not_after: r.u64()?,", "            not_after: r.u64()?,\n            not_before: r.u64()?,"),
    ]),
    ("a certificate has its sig_alg after its key", [
        (L, "        w.u8(self.sig_alg);\n        w.put(self.online_key);", "        w.put(self.online_key);\n        w.u8(self.sig_alg);"),
        (L, "            sig_alg: range::online_sig_alg(r.u8()?)?,\n            online_key: r.arr()?,", "            online_key: r.arr()?,\n            sig_alg: range::online_sig_alg(r.u8()?)?,"),
    ]),
    ("a grant has its account before its centre", [
        (L, "        w.u16(self.centre_id);\n        w.put(self.account_id);", "        w.put(self.account_id);\n        w.u16(self.centre_id);"),
        (L, "            centre_id: r.u16()?,\n            account_id: r.arr()?,", "            account_id: r.arr()?,\n            centre_id: r.u16()?,"),
    ]),
    ("a grant has its not_after before its issued_at", [
        (L, "        w.u64(self.issued_at);\n        w.u64(self.not_after);", "        w.u64(self.not_after);\n        w.u64(self.issued_at);"),
        (L, "            issued_at: r.u64()?,\n            not_after: r.u64()?,", "            not_after: r.u64()?,\n            issued_at: r.u64()?,"),
    ]),
    ("a withdrawal has its pending key before its identity key", [
        (L, "        w.put(self.identity);\n        w.put(self.pending);", "        w.put(self.pending);\n        w.put(self.identity);"),
        (L, "            identity: r.arr()?,\n            // 12.1, fields that take any value: `pending` and `pending_from`. A withdrawal\n            // that names zero matches nothing.\n            pending: r.arr()?,",
         "            pending: r.arr()?,\n            identity: r.arr()?,"),
    ]),
    ("a witness signature has its witness_id after it", [
        (L, "        w.u16(self.witness_id);\n        w.put(&self.signature);", "        w.put(&self.signature);\n        w.u16(self.witness_id);"),
        (L, "Ok(WitnessSignature { witness_id: r.u16()?, signature: signature(r)? })", "Ok(WitnessSignature { signature: signature(r)?, witness_id: r.u16()? })"),
    ]),
    # ---- Draft 0.8, 12.10: a seal and its second part
    ("a seal's notices may be in any order", L, '        range::strictly_ascending(notices.iter().map(|n| n.site_id.0), "notices not strictly ascending by site_id")?;\n', ""),
    ("a seal's objections may be in any order", L, '        range::strictly_ascending(strings.iter(), "objections not strictly ascending")?;\n', "        let _ = &strings;\n"),
    ("a seal's objections are in order of site alone, as its notices are", L,
     "let strings: Vec<Vec<u8>> = objections.iter().map(Wire::to_bytes_unchecked).collect();", "let strings: Vec<Vec<u8>> = objections.iter().map(|o| o.site_id.0.to_vec()).collect();"),
    ("a seal's objections are in order of what is signed, without the signature", L,
     "let strings: Vec<Vec<u8>> = objections.iter().map(Wire::to_bytes_unchecked).collect();", "let strings: Vec<Vec<u8>> = objections.iter().map(Withdrawal::before_signature).collect();"),
    ("an objection of a seal is read under any header", L, "objections.push(" + WD + ");", "objections.push(" + WD_ANY_HEADER + ");"),
    ("the second part of a seal may be followed by more inside its length", L, "let more = SealMore::decode(&more.0)?;", "let more = SealMore::read(&mut Reader::new(&more.0))?;"),
    ("an empty second part of a seal is read as one that says nothing", L, "let more = SealMore::decode(&more.0)?;",
     "let more = if more.0.is_empty() { SealMore { checked_seq: 0, checked_hash: crate::wire::Bytes([0; 64]), notices: Vec::new(), objections: Vec::new() } } else { SealMore::decode(&more.0)? };"),
    ("a seal has its centre before its witness", [
        (L, "        w.u16(self.witness_id);\n        w.u16(self.centre_id);\n        w.u64(self.seq);", "        w.u16(self.centre_id);\n        w.u16(self.witness_id);\n        w.u64(self.seq);"),
        (L, "        let witness_id = r.u16()?;\n        let centre_id = r.u16()?;", "        let centre_id = r.u16()?;\n        let witness_id = r.u16()?;"),
    ]),
    ("the second part of a seal has a length of 16 bits", [
        (L, "        w.bytes32(&self.more.to_bytes_unchecked());", "        w.bytes16(&self.more.to_bytes_unchecked());"),
        (L, "        let more = r.bytes32(u32::MAX as usize)?;\n        let more = SealMore::decode", "        let more = r.bytes16(u16::MAX as usize)?;\n        let more = SealMore::decode"),
    ]),
    ("a notice of a seal has its since before its pending_from", [
        (L, "            w.u64(n.pending_from);\n            w.u64(n.since);", "            w.u64(n.since);\n            w.u64(n.pending_from);"),
        (L, "pending_from: r.u64()?, since: r.u64()? });", "since: r.u64()?, pending_from: r.u64()? });"),
    ]),
    ("the second part of a seal has its objections before its notices", [
        (L, "        w.u16(self.notices.len() as u16);\n        for n in &self.notices {\n            w.put(n.site_id);\n            w.put(n.pending);\n            w.u64(n.pending_from);\n            w.u64(n.since);\n        }\n"
            "        w.u16(self.objections.len() as u16);\n        for o in &self.objections {\n            o.write(w);\n        }\n",
         "        w.u16(self.objections.len() as u16);\n        for o in &self.objections {\n            o.write(w);\n        }\n"
         "        w.u16(self.notices.len() as u16);\n        for n in &self.notices {\n            w.put(n.site_id);\n            w.put(n.pending);\n            w.u64(n.pending_from);\n            w.u64(n.since);\n        }\n"),
        (L, "        let count = r.u16()?;\n        let mut notices = Vec::new();", "        let objection_count = r.u16()?;\n        let mut objections = Vec::new();\n        for _ in 0..objection_count {\n            objections.push(Withdrawal::read(r)?);\n        }\n        let count = r.u16()?;\n        let mut notices = Vec::new();"),
        (L, "        let count = r.u16()?;\n        let mut objections = Vec::new();\n        for _ in 0..count {", "        for _ in 0..0 {"),
    ]),
    # ---- Draft 0.8, 12.10 and 12.11: a site's entry and a leaf
    ("a site's entry is 175 bytes", L, "pub const SITE_ENTRY_LEN: usize = 174;", "pub const SITE_ENTRY_LEN: usize = 175;"),
    ("a site's entry has its E_eff before its g", [
        (L, "        w.u32(self.g);\n        w.u32(self.e_eff);", "        w.u32(self.e_eff);\n        w.u32(self.g);"),
        (L, "            g: r.u32()?,\n            e_eff: r.u32()?,", "            e_eff: r.u32()?,\n            g: r.u32()?,"),
    ]),
    ("a site's entry has its identity_hash before its record_hash", [
        (L, "        w.put(self.record_hash);\n        w.put(self.identity_hash);", "        w.put(self.identity_hash);\n        w.put(self.record_hash);"),
        (L, "            record_hash: r.arr()?,\n            identity_hash: r.arr()?,", "            identity_hash: r.arr()?,\n            record_hash: r.arr()?,"),
    ]),
    ("a site's entry has its method before its validated_at", [
        (L, "        w.u64(self.validated_at);\n        w.u8(self.method);", "        w.u8(self.method);\n        w.u64(self.validated_at);"),
        (L, "            validated_at: r.u64()?,\n            method: r.u8()?,", "            method: r.u8()?,\n            validated_at: r.u64()?,"),
    ]),
    ("a first leaf may have any key", L, "                if !key.is_zero() {\n", "                if false {\n"),
    ("a first leaf may have a value", L, '                if !value.0.is_empty() {\n                    return bad("the first leaf has an empty value");', '                if false {\n                    return bad("the first leaf has an empty value");'),
    ("a site's leaf may have a value of any length", L, "                if value.0.len() != SITE_ENTRY_LEN {\n", "                if false {\n"),
    ("a last leaf may have any key", L, "                if key.0 != [0xFF; 16] {\n", "                if false {\n"),
    ("a last leaf may have a value", L, '                if !value.0.is_empty() {\n                    return bad("the last leaf has an empty value");', '                if false {\n                    return bad("the last leaf has an empty value");'),
    ("a leaf of registry 2 is read as a site's", L, "            registry::SITES => {\n", "            registry::SITES | 2 => {\n"),
    ("a leaf of any registry is read", L, '            _ => return bad("registry"),\n', "            _ => {}\n"),
    ("a leaf has its key before its registry", [
        (L, "        w.u8(self.registry);\n        w.put(self.key);", "        w.put(self.key);\n        w.u8(self.registry);"),
        (L, "        let registry = r.u8()?;\n        let key: B16 = r.arr()?;", "        let key: B16 = r.arr()?;\n        let registry = r.u8()?;"),
    ]),
    ("a leaf's value has a length of 8 bits", [
        (L, "        w.bytes16(&self.value.0);", "        w.bytes8(&self.value.0);"),
        (L, "        let value = r.bytes16(u16::MAX as usize)?;", "        let value = r.bytes8()?;"),
    ]),
    ("leaves need not begin with the first leaf", L, "        if leaves.first().map(|l| l.registry) != Some(registry::FIRST) {\n", "        if false {\n"),
    ("leaves need not end with the last leaf", L, "        if leaves.last().map(|l| l.registry) != Some(registry::LAST) {\n", "        if false {\n"),
    ("leaves may be in any order", L, '        range::strictly_ascending(leaves.iter().map(|l| (l.registry, l.key.0)), "leaves not strictly ascending by registry, then key")?;\n', ""),
    ("leaves are in order of key alone", L, "leaves.iter().map(|l| (l.registry, l.key.0))", "leaves.iter().map(|l| l.key.0)"),
    ("leaves are in order of registry alone", L, "leaves.iter().map(|l| (l.registry, l.key.0))", "leaves.iter().map(|l| l.registry)"),
    # Not here: leaves in order of `key`, then `registry`. With the rules of a `Leaf` and the two
    # ends fixed it refuses exactly what the order of 12.11 refuses, so no test can tell them apart.
    ("leaves are counted in 16 bits", [
        (L, "        w.u32(self.0.len() as u32);\n        for leaf in &self.0 {", "        w.u16(self.0.len() as u16);\n        for leaf in &self.0 {"),
        (L, "        let count = r.u32()?;\n        let mut leaves: Vec<Leaf> = Vec::new();", "        let count = r.u16()?;\n        let mut leaves: Vec<Leaf> = Vec::new();"),
    ]),
    # ---- Draft 0.8, 12.11: the hashes of the tree
    ("a leaf's hash covers the length of its value, as its bytes do", L,
     'h(&cat(&[&label("MC1 leaf"), &[registry], key, value]))', 'h(&cat(&[&label("MC1 leaf"), &[registry], key, &(value.len() as u16).to_be_bytes(), value]))'),
    ("a leaf's hash leaves out its registry", L, 'h(&cat(&[&label("MC1 leaf"), &[registry], key, value]))', 'h(&cat(&[&label("MC1 leaf"), key, value]))'),
    ("a leaf's hash leaves out its key", L, 'h(&cat(&[&label("MC1 leaf"), &[registry], key, value]))', 'h(&cat(&[&label("MC1 leaf"), &[registry], value]))'),
    ("a leaf's hash leaves out its value", L, 'h(&cat(&[&label("MC1 leaf"), &[registry], key, value]))', 'h(&cat(&[&label("MC1 leaf"), &[registry], key]))'),
    ("a leaf is hashed under the label of a node", L, 'label("MC1 leaf"), &[registry]', 'label("MC1 node"), &[registry]'),
    ("a node is hashed under the label of a leaf", L, 'label("MC1 node"), left, right', 'label("MC1 leaf"), left, right'),
    ("a node hashes its right before its left", L, 'label("MC1 node"), left, right', 'label("MC1 node"), right, left'),
    ("a tree splits at the largest power of two below half of n", L, "    while k * 2 < n {\n", "    while k * 4 < n {\n"),
    ("a tree splits in the middle", L, "    let mut k = 1;\n    while k * 2 < n {\n        k *= 2;\n    }\n    k\n", "    n / 2\n"),
    ("a tree splits one leaf from the rest", L, "    let mut k = 1;\n    while k * 2 < n {\n        k *= 2;\n    }\n    k\n", "    n - 1\n"),
    ("the root of no leaves is zero", L, '        0 => Err(Error::Tree("no leaves")),\n', "        0 => Ok([0; 64]),\n"),
    ("a path is the sibling hashes highest first", [
        (L, "    below.push(sibling);\n", "    below.insert(0, sibling);\n"),
        (L, "let Some((sibling, below)) = path.split_last() else {", "let Some((sibling, below)) = path.split_first() else {"),
    ]),
    ("a root is computed from a path read highest first", L, "let Some((sibling, below)) = path.split_last() else {", "let Some((sibling, below)) = path.split_first() else {"),
    ("a root is computed with every sibling on the right", L, "            Ok(node_hash(sibling, &climb(leaf, index - k, n - k, below)?))", "            Ok(node_hash(&climb(leaf, index - k, n - k, below)?, sibling))"),
    ("a root is computed with every sibling on the left", L, "            Ok(node_hash(&climb(leaf, index, k, below)?, sibling))", "            Ok(node_hash(sibling, &climb(leaf, index, k, below)?))"),
    ("a path longer than the tree is deep gives a root", L, '            if !path.is_empty() {\n                return Err(Error::Tree("a path longer than the tree is deep"));\n            }\n', ""),
    ("a path shorter than the tree is deep gives a root", L,
     '            return Err(Error::Tree("a path shorter than the tree is deep"));', "            return Ok(*leaf);"),
    ("a root is given for the index n", L, "    if index >= n {\n        return Err(Error::Tree(\"no leaf at that index\"));\n    }\n    fn climb", "    if index > n {\n        return Err(Error::Tree(\"no leaf at that index\"));\n    }\n    fn climb"),
    ("a path has a length for the index n", L, "    if index >= n {\n        return Err(Error::Tree(\"no leaf at that index\"));\n    }\n    let (mut index, mut n, mut len)", "    if index > n {\n        return Err(Error::Tree(\"no leaf at that index\"));\n    }\n    let (mut index, mut n, mut len)"),
    ("the length of a path is that of the first leaf's", L, "        if index < k {\n            n = k;\n        } else {\n            index -= k;\n            n -= k;\n        }\n", "        n = k;\n        let _ = &mut index;\n"),
    ("a proof leaf's root ignores its index", L, "root_from_path(&self.leaf.hash(), self.index, n, &path)", "root_from_path(&self.leaf.hash(), 0, n, &path)"),
    # ---- Draft 0.8, 12.11: a proof
    ("a path may be 33 hashes", L, "pub const MAX_DEPTH: u8 = 32;", "pub const MAX_DEPTH: u8 = 33;"),
    ("a path may be at most 31 hashes", L, "pub const MAX_DEPTH: u8 = 32;", "pub const MAX_DEPTH: u8 = 31;"),
    ("a path may have any length", L, "        if depth > MAX_DEPTH {\n", "        if false {\n"),
    ("a proof may have three leaves", L, "range::count(r.u8()?, 1, 2)?; // 12.1: 1 or 2", "range::count(r.u8()?, 1, 3)?; // 12.1: 1 or 2"),
    ("a proof may have no leaf", L, "range::count(r.u8()?, 1, 2)?; // 12.1: 1 or 2", "range::count(r.u8()?, 0, 2)?; // 12.1: 1 or 2"),
    ("the leaf of a proof is not held to the rules of a leaf", L, "        let leaf = Leaf::read(r)?;\n        let depth", "        let leaf = Leaf { registry: r.u8()?, key: r.arr()?, value: r.bytes16(u16::MAX as usize)? };\n        let depth"),
    ("a proof's two leaves must be neighbours", L, "        Ok(Proof { leaves })", '        if leaves.len() == 2 && leaves[0].index.checked_add(1) != Some(leaves[1].index) {\n            return bad("neighbours");\n        }\n        Ok(Proof { leaves })'),
    ("the index of a proof leaf is 16 bits", [
        (L, "        w.u32(self.index);", "        w.u16(self.index as u16);"),
        (L, "        let index = r.u32()?;", "        let index = u32::from(r.u16()?);"),
    ]),
    ("a proof leaf has its path before its leaf", [
        (L, "        self.leaf.write(w);\n        w.u8(self.siblings.len() as u8);\n        for s in &self.siblings {\n            w.put(s);\n        }\n", "        w.u8(self.siblings.len() as u8);\n        for s in &self.siblings {\n            w.put(s);\n        }\n        self.leaf.write(w);\n"),
        (L, "        let leaf = Leaf::read(r)?;\n        let depth = r.u8()?;", "        let depth = r.u8()?;"),
        (L, "        Ok(ProofLeaf { index, leaf, siblings })", "        let leaf = Leaf::read(r)?;\n        Ok(ProofLeaf { index, leaf, siblings })"),
    ]),
    # ---- Draft 0.8, 12.11: a snapshot as it is shown
    ("any bit of a shown snapshot's flags may be set", L, "        if flags & !3 != 0 {\n", "        if false {\n"),
    ("bit 2 of a shown snapshot's flags may be set", L, "        if flags & !3 != 0 {\n", "        if flags & !7 != 0 {\n"),
    ("bit 1 of a shown snapshot's flags may not be set", L, "        if flags & !3 != 0 {\n", "        if flags & !1 != 0 {\n"),
    ("the centre's signature goes with bit 1 and the leaves with bit 0", [
        (L, "let signature = if flags & 1 != 0 { Some(signature(r)?) } else { None };", "let signature = if flags & 2 != 0 { Some(signature(r)?) } else { None };"),
        (L, "let leaves = if flags & 2 != 0 { Some(Leaves::read(r)?) } else { None };", "let leaves = if flags & 1 != 0 { Some(Leaves::read(r)?) } else { None };"),
    ]),
    ("the centre's signature is read whatever the flags say", L, "let signature = if flags & 1 != 0 { Some(signature(r)?) } else { None };", "let signature = if true { Some(signature(r)?) } else { None };"),
    ("the leaves are never read", L, "let leaves = if flags & 2 != 0 { Some(Leaves::read(r)?) } else { None };", "let leaves: Option<Leaves> = if false { Some(Leaves::read(r)?) } else { None };"),
    ("a shown snapshot's witness signatures may be in any order", L,
     '        range::strictly_ascending(witness_signatures.iter().map(|s| s.witness_id), "witness signatures not strictly ascending by witness_id")?;\n', ""),
    ("the snapshot of a shown snapshot is read under any header", L, "let snapshot = " + SNAP + ";", "let snapshot = " + SNAP_ANY_HEADER + ";"),
    ("the snapshot of a shown snapshot is not held to its own rules", L, "let snapshot = " + SNAP + ";", "let snapshot = " + SNAP_NO_RULES + ";"),
    ("a witness signature of a shown snapshot is read under any header", L, "witness_signatures.push(" + WS + ");", "witness_signatures.push(" + WS_ANY_HEADER + ");"),
    ("a shown snapshot has its witness signatures before the centre's", [
        (L, "        if let Some(s) = &self.signature {\n            w.put(s);\n        }\n        w.u8(self.witness_signatures.len() as u8);\n        for s in &self.witness_signatures {\n            s.write(w);\n        }\n",
         "        w.u8(self.witness_signatures.len() as u8);\n        for s in &self.witness_signatures {\n            s.write(w);\n        }\n        if let Some(s) = &self.signature {\n            w.put(s);\n        }\n"),
        (L, "        let signature = if flags & 1 != 0 { Some(signature(r)?) } else { None };\n", ""),
        (L, "        // 12.11: the witness signatures are in strictly ascending order of `witness_id`.\n", "        let signature = if flags & 1 != 0 { Some(signature(r)?) } else { None };\n"),
    ]),
    # ---- Draft 0.8, 12.11: what a witness is sent
    ("ask may be zero", L, "        if ask != 1 && ask != 2 {\n", "        if ask > 2 {\n"),
    ("ask may be 3", L, "        if ask != 1 && ask != 2 {\n", "        if ask != 1 && ask != 2 && ask != 3 {\n"),
    ("a witness request may carry no snapshot", L, '        if count < 1 {\n            return bad("a WitnessRequest has at least one snapshot");', '        if false {\n            return bad("a WitnessRequest has at least one snapshot");'),
    ("the last snapshot of a witness request may lack a flag", L, "        if snapshots.last().is_some_and(|s| s.flags & 3 != 3) {\n", "        if false {\n"),
    ("the last snapshot of a witness request needs one flag of the two", L, "snapshots.last().is_some_and(|s| s.flags & 3 != 3)", "snapshots.last().is_some_and(|s| s.flags & 3 == 0)"),
    ("the last snapshot of a witness request needs its leaves alone", L, "snapshots.last().is_some_and(|s| s.flags & 3 != 3)", "snapshots.last().is_some_and(|s| s.flags & 2 != 2)"),
    ("the last snapshot of a witness request needs its signature alone", L, "snapshots.last().is_some_and(|s| s.flags & 3 != 3)", "snapshots.last().is_some_and(|s| s.flags & 1 != 1)"),
    ("every snapshot of a witness request has both flags", L, "snapshots.last().is_some_and(|s| s.flags & 3 != 3)", "snapshots.iter().any(|s| s.flags & 3 != 3)"),
    ("the first snapshot of a witness request is the one it is about", L, "snapshots.last().is_some_and(|s| s.flags & 3 != 3)", "snapshots.first().is_some_and(|s| s.flags & 3 != 3)"),
    ("a witness request's snapshots are held to ascending order of seq by its decoder", L,
     "        Ok(WitnessRequest { ask, snapshots })", '        range::strictly_ascending(snapshots.iter().map(|s| s.snapshot.seq), "seq")?;\n        Ok(WitnessRequest { ask, snapshots })'),
    ("a witness request counts its snapshots in 8 bits", [
        (L, "        w.u8(self.ask);\n        w.u16(self.snapshots.len() as u16);", "        w.u8(self.ask);\n        w.u8(self.snapshots.len() as u8);"),
        (L, "        // 12.1: the `count` of a `WitnessRequest` is at least 1.\n        let count = r.u16()?;", "        let count = r.u8()?;"),
    ]),
    ("a seal of a witness start is decoded with the message", L, "            seals.push(r.bytes32(u32::MAX as usize)?);", "            seals.push({ let seal = r.bytes32(u32::MAX as usize)?; WitnessSeal::decode(&seal.0)?; seal });"),
    ("a witness start carries at least one snapshot, as a witness request does", L,
     "        Ok(WitnessStart { centre_id, seals, snapshots })", '        if snapshots.is_empty() {\n            return bad("count");\n        }\n        Ok(WitnessStart { centre_id, seals, snapshots })'),
    ("the last snapshot of a witness start has both flags, as that of a witness request does", L,
     "        Ok(WitnessStart { centre_id, seals, snapshots })", '        if snapshots.last().is_some_and(|s| s.flags & 3 != 3) {\n            return bad("flags");\n        }\n        Ok(WitnessStart { centre_id, seals, snapshots })'),
    ("a witness start counts its seals in 16 bits", [
        (L, "        w.u8(self.seals.len() as u8);", "        w.u16(self.seals.len() as u16);"),
        (L, "        let count = r.u8()?;\n        let mut seals = Vec::new();", "        let count = r.u16()?;\n        let mut seals = Vec::new();"),
    ]),
    ("a seal of a witness start has a length of 16 bits", [
        (L, "            w.bytes32(&s.0);", "            w.bytes16(&s.0);"),
        (L, "            seals.push(r.bytes32(u32::MAX as usize)?);", "            seals.push(r.bytes16(u16::MAX as usize)?);"),
    ]),
    # ---- Draft 0.8, 12.11: governance signatures and the messages that carry them
    ("a manifest or a table may come with no governance signature", L, '        if count < 1 {\n            return bad("a GovSignatures has at least one signature");', '        if false {\n            return bad("a GovSignatures has at least one signature");'),
    ("governance signatures may be in any order", L, '        range::strictly_ascending(signatures.iter().map(|s| s.key_index), "signatures not strictly ascending by key_index")?;\n', ""),
    ("a governance signature has its key_index after it", [
        (L, "            w.u8(s.key_index);\n            w.put(&s.signature);", "            w.put(&s.signature);\n            w.u8(s.key_index);"),
        (L, "GovSignature { key_index: r.u8()?, signature: signature(r)? }", "GovSignature { signature: signature(r)?, key_index: r.u8()? }"),
    ]),
    ("the manifest of a manifest message is read under any header", L, MAN + ";", MAN_ANY_HEADER + ";"),
    ("the manifest of a manifest message is not held to its own rules", L, MAN + ";", MAN_NO_RULES + ";"),
    ("the manifest of a manifest message may be followed by more inside its length", L, MAN + ";", "Manifest::read(&mut Reader::new(&inner.0))?;"),
    ("the manifest of a manifest message has a length of 16 bits", [
        (L, "        w.bytes32(&self.manifest.to_bytes_unchecked());", "        w.bytes16(&self.manifest.to_bytes_unchecked());"),
        (L, "        let inner = r.bytes32(u32::MAX as usize)?;\n        let manifest", "        let inner = r.bytes16(u16::MAX as usize)?;\n        let manifest"),
    ]),
    ("the table of a policy message is read under any header", L, TABLE + ";", TABLE_ANY_HEADER + ";"),
    ("the table of a policy message is not held to its own rules", L, TABLE + ";", TABLE_NO_RULES + ";"),
    ("the table of a policy message may be followed by more inside its length", L, TABLE + ";", "PolicyTable::read(&mut Reader::new(&inner.0))?;"),
    ("the table of a policy message has a length of 32 bits", [
        (L, "        w.bytes16(&self.table.to_bytes_unchecked());", "        w.bytes32(&self.table.to_bytes_unchecked());"),
        (L, "        let inner = r.bytes16(u16::MAX as usize)?;\n        let table", "        let inner = r.bytes32(u32::MAX as usize)?;\n        let table"),
    ]),
    # ---- Draft 0.8, 12.11: a site's record, its registration and its answers
    ("a signed record may carry nine certificates", L, "0, 8)?; // 12.1: 0 to 8\n        let mut certificates", "0, 9)?; // 12.1: 0 to 8\n        let mut certificates"),
    ("a signed record carries at least one certificate", L, "0, 8)?; // 12.1: 0 to 8\n        let mut certificates", "1, 8)?; // 12.1: 0 to 8\n        let mut certificates"),
    ("a signed record's certificates are held to the order of their cert_ids", L,
     "        Ok(SignedRecord { record, signature, certificates })", '        range::strictly_ascending(certificates.iter().map(OnlineKeyCert::cert_id), "certificates")?;\n        Ok(SignedRecord { record, signature, certificates })'),
    ("a signed record carries only certificates that its record lists", L,
     "        Ok(SignedRecord { record, signature, certificates })", '        if certificates.iter().any(|c| !record.cert_ids.iter().any(|id| id.0 == c.cert_id())) {\n            return bad("a certificate the record does not list");\n        }\n        Ok(SignedRecord { record, signature, certificates })'),
    ("the record of a signed record is read under any header", L, REC + ";", REC_ANY_HEADER + ";"),
    ("the record of a signed record is not held to its own rules", L, REC + ";", REC_NO_RULES + ";"),
    ("the record of a signed record may be followed by more inside its length", L, REC + ";", "SiteRecord::read(&mut Reader::new(&inner.0))?;"),
    ("a certificate of a signed record is read under any header", L, "certificates.push(" + CERT + ");", "certificates.push(" + CERT_ANY_HEADER + ");"),
    ("a certificate of a signed record is not held to its own rules", L, "certificates.push(" + CERT + ");", "certificates.push(" + CERT_NO_RULES + ");"),
    ("the record of a signed record has a length of 32 bits", [
        (L, "        w.bytes16(&self.record.to_bytes_unchecked());", "        w.bytes32(&self.record.to_bytes_unchecked());"),
        (L, "        let inner = r.bytes16(u16::MAX as usize)?;\n        let record", "        let inner = r.bytes32(u32::MAX as usize)?;\n        let record"),
    ]),
    ("a signed record has its certificates before its signature", [
        (L, "        w.put(&self.signature);\n        w.u8(self.certificates.len() as u8);\n        for c in &self.certificates {\n            c.write(w);\n        }\n", "        w.u8(self.certificates.len() as u8);\n        for c in &self.certificates {\n            c.write(w);\n        }\n        w.put(&self.signature);\n"),
        (L, "        let signature = signature(r)?;\n        let count = range::count(r.u8()?, 0, 8)?; // 12.1: 0 to 8\n        let mut certificates", "        let count = range::count(r.u8()?, 0, 8)?; // 12.1: 0 to 8\n        let mut certificates"),
        (L, "        // 12.11: \"The certificates are in any order,", "        let signature = signature(r)?;\n        // 12.11: \"The certificates are in any order,"),
    ]),
    ("purpose may be zero", L, "        if purpose != 1 && purpose != 2 {\n", "        if purpose > 2 {\n"),
    ("purpose may be 3", L, "        if purpose != 1 && purpose != 2 {\n", "        if purpose != 1 && purpose != 2 && purpose != 3 {\n"),
    ("an announcement of an identity key may carry certificates", L, "        if purpose == 2 && !signed.certificates.is_empty() {\n", "        if false {\n"),
    ("a registration of either purpose carries no certificates", L, "        if purpose == 2 && !signed.certificates.is_empty() {\n", "        if !signed.certificates.is_empty() {\n"),
    ("a registration of purpose 1 carries no certificates, and one of purpose 2 may", L, "if purpose == 2 && !signed.certificates.is_empty() {", "if purpose == 1 && !signed.certificates.is_empty() {"),
    ("with purpose 2 the record lists no certificate either", L,
     "if purpose == 2 && !signed.certificates.is_empty() {", "if purpose == 2 && (!signed.certificates.is_empty() || !signed.record.cert_ids.is_empty()) {"),
    ("the signed record of a registration is read under any header", L, "let signed = " + SR + ";", "let signed = " + SR_ANY_HEADER + ";"),
    ("present may be 2", L, "let present = range::flag(r.u8()?)?; // 12.1: 0 or 1", "let present = r.u8()?;"),
    ("an answer carries a record whenever present is not zero", L,
     "let present = range::flag(r.u8()?)?; // 12.1: 0 or 1\n        // 12.1: a `SignedRecord` is present exactly when `present` is 1. It and the `Proof`\n        // are decoded by all of their own rules.\n        let signed = if present == 1 {",
     "let present = r.u8()?;\n        let signed = if present != 0 {"),
    ("an answer carries a record when present is 0", L, "let signed = if present == 1 { Some(" + SR + ") } else { None };", "let signed = if present == 0 { Some(" + SR + ") } else { None };"),
    ("the signed record of an answer is read under any header", L, "let signed = if present == 1 { Some(" + SR + ") } else { None };", "let signed = if present == 1 { Some(" + SR_ANY_HEADER + ") } else { None };"),
    ("the proof of an answer is read under any header", L, "proof: " + PROOF + " })", "proof: " + PROOF_ANY_HEADER + " })"),
    ("the proof of an answer is not held to its own rules", L, "proof: " + PROOF + " })", "proof: " + PROOF_NO_RULES + " })"),
    ("an answer has its seq before its centre", [
        (L, "        w.put(crate::wire::header(ty::SITE_ANSWER));\n        w.u16(self.centre_id);\n        w.u64(self.seq);", "        w.put(crate::wire::header(ty::SITE_ANSWER));\n        w.u64(self.seq);\n        w.u16(self.centre_id);"),
        (L, "        let centre_id = r.u16()?;\n        // 12.1, fields that take any value: `seq` in a `SiteAnswer`.\n        let seq = r.u64()?;", "        let seq = r.u64()?;\n        let centre_id = r.u16()?;"),
    ]),
    ("the withdrawal sent to a witness is read under any header", L, "withdrawal: " + WD + " })", "withdrawal: " + WD_ANY_HEADER + " })"),
    ("the withdrawal sent to a witness is not held to its own rules", L, "withdrawal: " + WD + " })", "withdrawal: " + WD_NO_RULES + " })"),
    ("a withdrawal is sent to a witness with its centre after it", [
        (L, "        w.u16(self.centre_id);\n        self.withdrawal.write(w);", "        self.withdrawal.write(w);\n        w.u16(self.centre_id);"),
        (L, "Ok(WitnessWithdrawal { centre_id: r.u16()?, withdrawal: " + WD + " })", "Ok(WitnessWithdrawal { withdrawal: " + WD + ", centre_id: r.u16()? })"),
    ]),
    # ---- Draft 0.8, 12.10: what each signature covers, and the hashes beside it
    ("a manifest is signed under the label of a policy table", L, 'label("MC1 manifest"), manifest', 'label("MC1 policy"), manifest'),
    ("a manifest is signed without a label", L, 'cat(&[&label("MC1 manifest"), manifest])', "cat(&[manifest])"),
    ("a policy table is signed under the label of a manifest", L, 'label("MC1 policy"), table', 'label("MC1 manifest"), table'),
    ("a snapshot is signed by its centre under the label of a witness", L, 'label("MC1 snapshot"), snapshot', 'label("MC1 witness"), snapshot'),
    ("a site record is signed under the label of a site", L, 'label("MC1 site record"), record', 'label("MC1 site"), record'),
    ("a certificate is signed under the label of its identifier", L, 'label("MC1 online cert"), first_71', 'label("MC1 cert"), first_71'),
    ("a grant is signed under the label of a withdrawal", L, 'label("MC1 operator"), first_56', 'label("MC1 withdraw"), first_56'),
    ("a withdrawal is signed under the label of a grant", L, 'label("MC1 withdraw"), first_126', 'label("MC1 operator"), first_126'),
    ("a witness signs under the label of a snapshot", L, 'label("MC1 witness"), manifest_hash, snapshot', 'label("MC1 snapshot"), manifest_hash, snapshot'),
    ("a seal is signed under the label of a witness signature", L, 'label("MC1 seal"), manifest_hash', 'label("MC1 witness"), manifest_hash'),
    ("a certificate's signature leaves out its dates", L, "pub const CERT_SIGNED_LEN: usize = 71;", "pub const CERT_SIGNED_LEN: usize = 55;"),
    ("a certificate's signature covers one byte more", L, "pub const CERT_SIGNED_LEN: usize = 71;", "pub const CERT_SIGNED_LEN: usize = 72;"),
    ("a certificate's signature leaves out its header", L, "self.to_bytes_unchecked()[..CERT_SIGNED_LEN].to_vec()", "self.to_bytes_unchecked()[6..CERT_SIGNED_LEN].to_vec()"),
    ("a grant's signature leaves out its dates", L, "pub const GRANT_SIGNED_LEN: usize = 56;", "pub const GRANT_SIGNED_LEN: usize = 40;"),
    ("a grant's signature covers one byte more", L, "pub const GRANT_SIGNED_LEN: usize = 56;", "pub const GRANT_SIGNED_LEN: usize = 57;"),
    ("a withdrawal's signature leaves out pending_from", L, "pub const WITHDRAWAL_SIGNED_LEN: usize = 126;", "pub const WITHDRAWAL_SIGNED_LEN: usize = 118;"),
    ("a withdrawal's signature covers one byte more", L, "pub const WITHDRAWAL_SIGNED_LEN: usize = 126;", "pub const WITHDRAWAL_SIGNED_LEN: usize = 127;"),
    ("a witness signature leaves out the manifest", L, 'cat(&[&label("MC1 witness"), manifest_hash, snapshot])', '{ let _ = manifest_hash; cat(&[&label("MC1 witness"), snapshot]) }'),
    ("a witness signature has the snapshot before the manifest's hash", L, 'label("MC1 witness"), manifest_hash, snapshot', 'label("MC1 witness"), snapshot, manifest_hash'),
    ("a witness signature covers the hash of the snapshot", L, 'cat(&[&label("MC1 witness"), manifest_hash, snapshot])', 'cat(&[&label("MC1 witness"), manifest_hash, &h(snapshot)])'),
    ("a seal's signature leaves out the manifest it is addressed to", L, 'cat(&[&label("MC1 seal"), manifest_hash, &centre_id', 'cat(&[&label("MC1 seal"), &manifest_hash[..0], &centre_id'),
    ("a seal's signature leaves out the centre", L, "manifest_hash, &centre_id.to_be_bytes(), &seq.to_be_bytes(), head, &h(more)])", "manifest_hash, &seq.to_be_bytes(), head, &h(more)])"),
    ("a seal's signature leaves out the seq", L, "manifest_hash, &centre_id.to_be_bytes(), &seq.to_be_bytes(), head, &h(more)])", "manifest_hash, &centre_id.to_be_bytes(), head, &h(more)])"),
    ("a seal's signature leaves out the head", L, "manifest_hash, &centre_id.to_be_bytes(), &seq.to_be_bytes(), head, &h(more)])", "manifest_hash, &centre_id.to_be_bytes(), &seq.to_be_bytes(), &h(more)])"),
    ("a seal's signature leaves out its second part", L, "manifest_hash, &centre_id.to_be_bytes(), &seq.to_be_bytes(), head, &h(more)])", "manifest_hash, &centre_id.to_be_bytes(), &seq.to_be_bytes(), head])"),
    ("a seal's signature covers its second part unhashed", L, "&seq.to_be_bytes(), head, &h(more)])", "&seq.to_be_bytes(), head, more])"),
    ("a seal's signature hashes its second part with the length before it", L, "&seq.to_be_bytes(), head, &h(more)])", "&seq.to_be_bytes(), head, &h(&cat(&[&(more.len() as u32).to_be_bytes(), more]))])"),
    ("a seal's signature has the head before the seq", L, "&seq.to_be_bytes(), head, &h(more)])", "head, &seq.to_be_bytes(), &h(more)])"),
    ("H of a structure leaves out its header", L, "                h(&self.to_bytes_unchecked())\n", "                h(&self.to_bytes_unchecked()[6..])\n"),
    ("a cert_id leaves out the signature", L, "kdf::cert_id(&self.to_bytes_unchecked())", "kdf::cert_id(&self.before_signature())"),
    ("a record's identity_hash leaves out sig_alg", "src/kdf.rs", 'first(&h(&cat(&[&label("MC1 identity"), &[sig_alg], public_key])))', 'first(&h(&cat(&[&label("MC1 identity"), public_key])))'),
    ("a record's identity_hash is taken as of sig_alg 2", L, "kdf::identity_hash(self.sig_alg, &self.identity.0)", "kdf::identity_hash(2, &self.identity.0)"),
    ("a withdrawal's identity_hash is taken as of sig_alg 2", L, "kdf::identity_hash(1, &self.identity.0)", "kdf::identity_hash(2, &self.identity.0)"),
    ("a signature of layer 5 is not checked", L, "    crate::pq::verify(1, key, message, signature)\n", "    let _ = (key, message, signature);\n    Ok(())\n"),
    # ---- Draft 0.5, 5.5
    ("hedged signing takes randomness of any length", "src/pq.rs", "    if opt_rand.is_some_and(|r| r.len() != n) {\n        return Err(Error::Signature);\n    }\n", ""),
    # ---- 5.5 against OpenSSL (model/sig_vectors.json). Each of these still signs and verifies
    # with itself, so only the comparison catches it.
    ("a key pair takes the parts of its seed in another order", "src/pq.rs",
     "slh_keygen_internal(&seed[..n], &seed[n..2 * n], &seed[2 * n..])", "slh_keygen_internal(&seed[n..2 * n], &seed[..n], &seed[2 * n..])"),
    ("signatures are made and checked under another context string", "src/pq.rs", 'pub const SIG_CONTEXT: &[u8] = b"MC1";', 'pub const SIG_CONTEXT: &[u8] = b"MC2";'),
    ("signatures are made and checked under no context string",
     [("src/pq.rs", "sk.try_sign_with_context(msg, SIG_CONTEXT, opt_rand)", "sk.try_sign_with_context(msg, &[], opt_rand)"),
      ("src/pq.rs", "vk.try_verify_with_context(msg, SIG_CONTEXT, &sig).map_err(|_| Error::Signature)?;", "vk.try_verify_with_context(msg, &[], &sig).map_err(|_| Error::Signature)?;"),
      ("src/pq.rs", "vk.try_verify_with_context(msg, SIG_CONTEXT, &sig).map_err(|_| Error::Signature)\n", "vk.try_verify_with_context(msg, &[], &sig).map_err(|_| Error::Signature)\n")]),
]


def options():
    """The filter on mutation names, and the test targets to leave out."""
    args = sys.argv[1:]
    skip = [s for s in os.environ.get("SKIP_TESTS", "").split(",") if s]
    while "--skip" in args:
        i = args.index("--skip")
        if i + 1 >= len(args):
            sys.exit("--skip needs the name of a test target")
        skip += [s for s in args[i + 1].split(",") if s]
        del args[i:i + 2]
    if len(args) > 1:
        sys.exit(f"one filter at most, not {args}")
    targets = sorted(p.stem for p in (ROOT / "tests").glob("*.rs"))
    unknown = [s for s in skip if s not in targets]
    if unknown:
        sys.exit(f"no test target named {unknown}: the targets are {targets}")
    return (args[0] if args else ""), sorted(set(skip)), targets


def command(skip, targets):
    """All of `cargo test`, or, with a target left out, the library and every other target."""
    cmd = ["cargo", "test", "--quiet", "--offline"]
    if skip:
        cmd.append("--lib")
        for t in targets:
            if t not in skip:
                cmd += ["--test", t]
    return cmd


def run_tests(cmd):
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    return r.returncode == 0, r.stdout + r.stderr


def main():
    want, skip, targets = options()
    cmd = command(skip, targets)
    if skip:
        print(f"left out: {', '.join(skip)}. Running: {' '.join(cmd)}")
    ok, out = run_tests(cmd)
    if not ok:
        print(out[-2000:])
        sys.exit("the unmodified tests fail: fix that first")
    survived = []
    chosen = [m for m in MUTATIONS if want in m[0]]
    for name, *rest in chosen:
        edits = rest[0] if len(rest) == 1 else [tuple(rest)]
        saved = {rel: (ROOT / rel).read_text() for rel, _, _ in edits}
        changed = dict(saved)
        for rel, old, new in edits:
            if changed[rel].count(old) != 1:
                sys.exit(f"{name}: the text to replace occurs {changed[rel].count(old)} times in {rel}, not once")
            changed[rel] = changed[rel].replace(old, new)
        try:
            for rel, text in changed.items():
                (ROOT / rel).write_text(text)
            ok, out = run_tests(cmd)
        finally:
            for rel, text in saved.items():
                (ROOT / rel).write_text(text)
        compile_error = "error[" in out or "could not compile" in out
        if ok:
            survived.append(name)
            print(f"SURVIVED  {name}")
        elif compile_error:
            survived.append(name)
            print(f"BROKEN    {name}: the mutant does not compile, so it tested nothing")
        else:
            print(f"caught    {name}")
    print(f"{len(chosen) - len(survived)} of {len(chosen)} caught" + (f", with {', '.join(skip)} left out" if skip else ""))
    sys.exit(1 if survived else 0)


if __name__ == "__main__":
    main()
