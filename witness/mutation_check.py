#!/usr/bin/env python3
"""Put one fault back at a time in the witness and confirm that a test fails.

A test that passes proves little until a broken variant fails it. Each mutation below replaces
pieces of source text, each of which must occur exactly once, and runs the test suite. A
mutation that survives means a test is weaker than it looks: write the test, do not delete the
check.

The method is that of device/mutation_check.py. The mutants are made in a copy of the crate
under target/mutation/, so the working tree is never left changed.

    python3 mutation_check.py            # all
    python3 mutation_check.py seal       # only mutations whose name contains "seal"
    python3 mutation_check.py --list     # the names, and nothing run
    python3 mutation_check.py --check    # that every text to replace occurs once, and nothing run
    python3 mutation_check.py --jobs 2 --threads 3    # two mutants at a time, three cores each

Each test binary runs with at most 4 GiB of address space, and the binaries of one mutant with
240 seconds between them. A mutant that one of those limits stops is reported apart from one
that a test caught, and the run does not count it as caught: it is a test to bound.

`cargo` is the one on the PATH, or $CARGO, or ~/.cargo/bin/cargo.
"""
import json
import os
import pathlib
import shutil
import subprocess
import sys
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parent
WORK = ROOT / "target" / "mutation" / "crate"
TARGET = ROOT / "target" / "mutation" / "target"
CARGO = os.environ.get("CARGO") or shutil.which("cargo") or str(pathlib.Path.home() / ".cargo" / "bin" / "cargo")

SIGN, START, READER, SERVE, STATE, HTTP, BIN = (
    "src/sign.rs", "src/start.rs", "src/reader.rs", "src/serve.rs", "src/state.rs", "src/http.rs", "src/bin/witness.rs")

MEDIA = 'if !find(&request, "Content-Type").is_some_and(|v| v.split(\';\').next().is_some_and(|t| t.trim().eq_ignore_ascii_case(MEDIA_TYPE))) {'
RULE_2_HASH = "if s.manifest_version == held.m.version && s.manifest_hash.0 != held.hash {"
RULE_9 = "u32::try_from(leaves.0.len()).is_ok_and(|n| n == snapshot.n) && leaves.root().is_ok_and(|root| root == snapshot.root.0)"
KEPT = "let kept = known.iter().find(|n| n.site_id.0 == site_id && n.pending.0 == pending && n.pending_from == pending_from);"
TWO = "        if !same_number && !other_parent {\n"
PARENT = "let other_parent = k.snapshot.seq.checked_add(1) == Some(s.seq) && s.prev.0 != k.hash;"
JOINED = "if shown.snapshot.seq != seq || shown.snapshot.prev.0 != parent {"
VERIFIED = "if !signers.contains(&w.witness_id) && key.is_some_and(|k| S::verify(k, &message, &w.signature.0)) {"
SEALS = "if d == 0 || seals.len() < quorum {"
ZEROS = "if (seal.seq == 0) != seal.head.is_zero() || (seal.more.checked_seq == 0) != seal.more.checked_hash.is_zero() {"
SEAL_SIG = "if !S::verify(key, &seal.signed_message(&self.manifest.hash), &seal.signature.0) {"
COUNTED = "let counted: Vec<&WitnessSeal> = seals.iter().filter(|s| on(&hist, head_of(s)) && on(&hist, checked_of(s))).collect();"
STAND_IN = "let stand_in = seals.iter().filter(|s| head_of(s).seq >= candidate.seq && on(&history(given, head_of(s)), candidate)).count();"
KEYS = "let keys = [&centre.key.0, &centre_before.key.0];"
SHOWS = "entry(leaves, &o.site_id.0).is_some_and(|e| e.identity_hash.0 == o.identity_hash() && announced(&e) == Some((o.pending.0, o.pending_from)))"
BOUNDED = "sites(leaves).filter(|(_, e)| announced(e).is_some()).nth(ANNOUNCED).is_none()"
TAKES = "if announced(&e) != Some((w.pending.0, w.pending_from)) {"
STARTED = "c.started = named && (held.centre(centre.centre_id).is_none() || held.m.witnesses.is_empty());"
AT_ONCE = "let at_once = first || before.as_ref().is_some_and(|b| b.centre(c.centre_id).is_none() || b.m.witnesses.is_empty());"
GOVERNED = "if !counted.contains(&s.key_index) && key.is_some_and(|k| S::verify(&k.0, message, &s.signature.0)) {"
SEAL_HEAD = "let (seq, head) = c.head.map_or((0, [0; 64]), |p| (p.seq, p.hash));"
SEAL_CHECKED = "let (checked_seq, checked_hash) = c.checked.as_ref().map_or((0, [0; 64]), |k| (k.snapshot.seq, k.hash));"
STORE = "if let Err(e) = store.write(state) {"
LENGTH = "if request.body_length().is_some_and(|n| n > config.max_body) {"
BODY = "            if body.len() > config.max_body {\n"
DECIMAL = "if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0')) {"
TOGETHER = "            (Some(s), Some(h)) if s.seq < h.seq || s == h => {}\n            (None, _) => {}\n            _ => return Err(Refused::Stored(\"the last snapshot signed is past the head\")),\n"
RULE_2_NEWER = "        if s.manifest_version > held.m.version {\n"
RULE_8 = "if before.is_some_and(|(b, _)| s.manifest_version < b.manifest_version || s.policy_version < b.policy_version) {"
RULE_11 = "            if !settled.contains(&named) && !served(notices, &named, now) {\n"
SERVED = "since.and_then(|t| t.checked_add(NOTICE)).is_some_and(|due| due <= now)"
RULE_12 = "            if !s.time.checked_add(NOTICE).is_some_and(|earliest| a.1 >= earliest) {\n"
RULE_12_NEW = "if let Some(a) = announced(&e).filter(|a| was_announced != Some(*a)) {"
RULE_13 = "                if objections.iter().any(|o| stands(leaves, o)) {\n"
RULE_13_AGAIN = "                    if c.objections.iter().any(|o| stands(&k.leaves, o)) {\n"
STANDS = "shows(leaves, o) || entry(leaves, &o.site_id.0).is_some_and(|e| e.identity_hash.0 == o.pending.0)"
STILL = "entry(leaves, &named.0).is_some_and(|e| announced(&e) == Some((named.1, named.2)))"
CALLED = "announced(&e).filter(|a| snapshot.time > a.1)"
SIGNED_TARGET = "            if shown.snapshot.seq == s.seq {\n"
MISSED_CALL = "            } else if Self::witnessed(shown, &self.manifest) {\n"
WITNESSED = "quorum > 0 && Self::signers(shown, roster) >= quorum"
CAUGHT_UP = "        if !Self::witnessed(target, &self.manifest) {\n"
DESCENDS = "if s.seq <= head.seq || Self::joined(req, Some(head)).is_none() {"
ACTIVE = "let Some(centre) = self.manifest.centre(s.centre_id).filter(|c| c.status == 1) else {"
SIGNS_ACTIVE = "has not started that centre under it.\"\n        " + ACTIVE
CATCHES_ACTIVE = "        // signatures.\n        " + ACTIVE
RULE_3 = "        if !S::verify(&centre.key.0, &s.signed_message(), &centre_sig.0) {\n            return Err(Refused::CentreSignature.into());\n        }\n        let centre_sig = &centre_sig.0;\n"
CATCH_UP_SIGNED = "        if !S::verify(&centre.key.0, &s.signed_message(), &centre_sig.0) {\n            return Err(Refused::CentreSignature.into());\n        }\n        let leaves = target.leaves.clone().ok_or(Refused::Leaves)?;\n"
CATCH_UP_STOPS = """        if let Some(key) = self.manifest.centre(s.centre_id).map(|c| c.key.0) {
            if let Some(sig) = target.signature.as_ref().filter(|sig| S::verify(&key, &s.signed_message(), &sig.0)) {
                self.two_histories(target, &sig.0)?;
            }
        }
"""
CALLED_KEY = "        objections.retain(|o| (o.site_id.0, o.pending.0) != (named.0, named.1));\n"
WORD = "        if !c.catch_up {\n            return Err(Refused::CatchUpOff.into());\n        }\n"
STOPPED_CATCH_UP = "        if c.stopped.is_some() {\n            return Err(Refused::Stopped.into());\n        }\n        // \"A witness MUST catch up only at its operator's word: one catch-up, for one centre,\n"
OWN_HEAD = "let signed = candidate == own || shown.is_some_and(|s| Self::centre_signed(s, keys));"
CATCH_UP_TOP = "        // \"The centre MUST be one its manifest names as active.\" A quorum signs only for an\n"
TWO_THEN_HASH = "        self.two_histories(target, centre_sig)?;\n        // Rule 2, its second half.\n        self.names_other(s)?;\n"
NEWER_FIRST = "        // Rule 2, its first half. The second half is asked after the look for two histories.\n        self.names_newer(s)?;\n"
SEAL_LISTS = "if !seal.more.notices.is_empty() || !seal.more.objections.is_empty() {"
BY_SEALS = "let by_seals = counted.iter().map(|s| s.more.checked_seq).filter(|seq| *seq > 0 && counted.iter().filter(|s| s.more.checked_seq >= *seq).count() >= quorum).max();"
BY_SIGNATURES = "on(&hist, point_of(x)) && Self::witnessed(x, before)"
BASE = "let base = by_seals.max(by_signatures).filter(|seq| c.checked.as_ref().is_none_or(|k| *seq > k.snapshot.seq));"
MOVED = "n.land(Checked { snapshot: shown.snapshot.clone(), hash: at.hash, leaves, centre_sig: None, own_sig: None });"
TAKEN_OVER = "if on(&mine, point_of(x)) && Self::witnessed(x, before) {"
ITEM_3 = "let signed = given.get(&(p.seq, p.hash)).is_some_and(|s| Self::centre_signed(s, &keys));"
FORKED = "                    return Err(Refused::Forked.into());\n"
FORKED_STOPS = """                    let shown = given.get(&(p.seq, p.hash)).map(|s| (s.snapshot.clone(), s.signature.clone().map(|b| b.0).unwrap_or_default()));
                    if let (Some((snapshot, sig)), Some(c)) = (shown, self.centres.get_mut(&id)) {
                        c.stopped = Some(crate::state::Evidence { held: snapshot.clone(), held_sig: sig.clone(), shown: snapshot, shown_sig: sig });
                    }
                    return Err(Refused::Forked.into());
"""
SEAL_MORE = "let more = SealMore { checked_seq, checked_hash: Bytes(checked_hash), notices: Vec::new(), objections: Vec::new() };"
FILE = "        self.objections.retain(|o| o.before_signature() != signed);\n"
OWN = "let own = c.checked.as_ref().filter(|k| k.own_sig.is_some());"
COUNTS = "let shown = own.map(|k| counted(&k.leaves, &c.notices, 0)).unwrap_or_default();"
SETTLED = "if settled != c.settled || !c.settled.iter().all(|n| c.checked.as_ref().is_some_and(|k| still(&k.leaves, n))) {"
ALLOW = "        let c = self.centres.get_mut(&centre_id).ok_or(Refused::NoSuchCentre)?;\n        c.catch_up = true;\n"

# (name, file, old, new), or (name, [(file, old, new), ...]).
MUTATIONS = [
    # ---------------------------------------------------------------- 10.5: who signs, and rules 1 to 3
    ("10.5: a party the manifest does not name signs", SIGN, "let witness_id = self.witness_id().ok_or(Refused::NotAWitness)?;", "let witness_id = self.witness_id().or(Some(0)).ok_or(Refused::NotAWitness)?;"),
    ("rule 2: the number held with another hash", SIGN, RULE_2_HASH, "if false {"),
    ("10.5: the signing key handed in is not the witness's", SIGN, "        if S::public(sk) != Some(self.key) {\n            return Err(Refused::Key.into());\n        }\n        match req.ask {", "        match req.ask {"),
    ("10.5: the signature names no manifest", SIGN, "S::sign(sk, &snapshot.witness_message(&self.manifest.hash), random).ok_or(Refused::Signing)", "S::sign(sk, &snapshot.witness_message(&[0; 64]), random).ok_or(Refused::Signing)"),
    ("rule 1: a centre that is not active", SIGN, SIGNS_ACTIVE, SIGNS_ACTIVE.replace(".filter(|c| c.status == 1)", "")),
    ("rule 1: a centre the witness has not started", SIGN, "if !self.centres.get(&s.centre_id).is_some_and(|c| c.started) {", "if false {"),
    ("10.5: a witness that saw two histories goes on signing", SIGN, "if self.centres.get(&s.centre_id).is_some_and(|c| c.stopped.is_some()) {", "if false {"),
    ("rule 2: a newer manifest is named", SIGN, RULE_2_NEWER, "        if false {\n"),
    ("10.3: a witness asks which policy table a snapshot names", SIGN, RULE_2_NEWER, "        if s.policy_version > 0 || s.manifest_version > held.m.version {\n"),
    ("rule 3: the centre's signature is not checked", SIGN, RULE_3, RULE_3.replace("if !S::verify(&centre.key.0, &s.signed_message(), &centre_sig.0) {", "if false {")),

    # ---------------------------------------------------------------- 10.5: a witness shown two histories
    ("10.3: a second snapshot under one number stops nothing", SIGN, TWO, "        if !other_parent {\n"),
    ("10.3: a snapshot on another parent stops nothing", SIGN, TWO, "        if !same_number {\n"),
    ("10.3: any later snapshot on another parent is proof", SIGN, PARENT, "let other_parent = k.snapshot.seq < s.seq && s.prev.0 != k.hash;"),
    ("10.3: a child of the snapshot held is proof only at the sealed head", SIGN, PARENT, "let other_parent = c.head == Some(k.point()) && k.snapshot.seq.checked_add(1) == Some(s.seq) && s.prev.0 != k.hash;"),
    ("10.3: the proof is not kept", SIGN, "            c.stopped = Some(evidence);\n", "            let _ = (c, evidence);\n"),
    ("10.3: the stop is not stored", SIGN, "Err(Refusal { why: Refused::TwoHistories, state: Some(self.to_bytes()) })", "Err(Refusal { why: Refused::TwoHistories, state: None })"),
    ("10.3: a new manifest lets a stopped witness sign again", READER, "            c.signed_here = false;\n", "            c.signed_here = false;\n            c.stopped = None;\n"),
    ("10.3: the second snapshot of two histories is asked the hash it gives the manifest", SIGN, TWO_THEN_HASH, "        self.names_other(s)?;\n        self.two_histories(target, centre_sig)?;\n"),
    ("10.3: the second snapshot of two histories may name a newer manifest", SIGN, [
        (SIGN, NEWER_FIRST, ""),
        (SIGN, TWO_THEN_HASH, "        self.two_histories(target, centre_sig)?;\n        self.names_newer(s)?;\n        self.names_other(s)?;\n")]),
    ("10.5: a second history shown in a catch-up stops the witness", SIGN, CATCH_UP_TOP, CATCH_UP_STOPS + CATCH_UP_TOP),
    ("10.5: a new manifest takes the operator's word back", READER, "            c.signed_here = false;\n", "            c.signed_here = false;\n            c.catch_up = false;\n"),

    # ---------------------------------------------------------------- rules 4 to 6
    ("rule 5: any date", SIGN, "if s.time.abs_diff(now) > SKEW {", "if false {"),
    ("rule 5: 300 seconds is too far", SIGN, "if s.time.abs_diff(now) > SKEW {", "if s.time.abs_diff(now) >= SKEW {"),
    ("rule 5: any date ahead", SIGN, "if s.time.abs_diff(now) > SKEW {", "if now.saturating_sub(s.time) > SKEW {"),
    ("rule 5: any date in the past", SIGN, "if s.time.abs_diff(now) > SKEW {", "if s.time.saturating_sub(now) > SKEW {"),
    ("rule 4: an older snapshot, or another under the number held", SIGN, "            if k.point() != target_point {\n", "            if false {\n"),
    ("rule 4: the snapshot held, with a later head sealed", SIGN, "if c.head.is_some_and(|h| h.seq > s.seq) {", "if false {"),
    ("rule 4: a history that leaves out the sealed head", SIGN, "if !chain.iter().any(|(shown, hash)| shown.snapshot.seq == head.seq && *hash == head.hash) {", "if false {"),
    ("rule 6: the snapshots in between name any parent", SIGN, JOINED, "if shown.snapshot.seq != seq {"),
    ("rule 6: the snapshots in between have any number", SIGN, JOINED, "if shown.snapshot.prev.0 != parent {"),
    ("rule 6: only the last step is checked", SIGN, "        for (shown, _) in &chain {\n", "        for (shown, _) in chain.last() {\n"),
    ("10.7: a registry shows an objection by any key", STATE, SHOWS, SHOWS.replace("e.identity_hash.0 == o.identity_hash() && ", "")),
    ("10.7: a registry shows an objection to any announcement", STATE, SHOWS, SHOWS.replace("announced(&e) == Some((o.pending.0, o.pending_from))", "announced(&e).is_some()")),
    ("10.7: a registry shows an objection to another date", STATE, SHOWS, SHOWS.replace("announced(&e) == Some((o.pending.0, o.pending_from))", "announced(&e).is_some_and(|a| a.0 == o.pending.0)")),
    ("10.7: a registry shows an objection to another key", STATE, SHOWS, SHOWS.replace("announced(&e) == Some((o.pending.0, o.pending_from))", "announced(&e).is_some_and(|a| a.1 == o.pending_from)")),
    ("signing again: a snapshot the witness has not signed under this manifest gets no signature", SIGN, "                None => {\n                    let notices = counted(&k.leaves, &c.notices, now);\n", "                None => {\n                    if s.seq > 0 {\n                        return Err(Refused::Descent.into());\n                    }\n                    let notices = counted(&k.leaves, &c.notices, now);\n"),
    ("signing again: rule 5 is applied", SIGN, RULE_13_AGAIN, RULE_13_AGAIN.replace("if c.objections", "if s.time.abs_diff(now) > SKEW || c.objections")),
    ("signing again: rule 13 is not asked of a first signature under the manifest", SIGN, RULE_13_AGAIN, "                    if false {\n"),
    ("signing again: rule 14 is not asked of a first signature under the manifest", SIGN, "                    last_call(s, &k.leaves, &notices, &mut settled, now)?;\n", "                    let _ = last_call(s, &k.leaves, &notices, &mut settled, now);\n"),
    ("signing again: a first signature under the manifest starts no count", SIGN, "                        n.notices = notices;\n", "                        let _ = notices;\n"),
    ("signing again: a first signature under the manifest forgets what is settled", SIGN, "                        n.settled = settled;\n", "                        n.settled = Vec::new();\n"),
    ("signing again: the signature does not end the starts", SIGN, "                n.signed = Some(target_point);\n                n.signed_here = true;\n", "                n.signed = Some(target_point);\n"),
    ("signing again: the centre's signature it checked is not kept", SIGN, "                    k.centre_sig = Some(centre_sig.clone());\n", ""),
    ("signing again: the leaves sent are held to the root", SIGN, "                Some(own) => own.clone(),\n", "                Some(own) if target.leaves.as_ref().is_some_and(|l| rule_9(s, l)) => own.clone(),\n                Some(_) => return Err(Refused::Leaves.into()),\n"),
    ("signing again: its signature is not kept", SIGN, "                    k.own_sig = Some(own.clone());\n", ""),
    ("10.6: a signature does not end the starts", SIGN, "            c.signed = Some(target_point);\n            c.signed_here = true;\n", "            c.signed = Some(target_point);\n"),
    ("12.11: more snapshots than the witness missed are not ignored", SIGN, "let chain = req.snapshots.get(req.snapshots.len().checked_sub(missed)?..)?;", "let chain = Some(req.snapshots.as_slice()).filter(|all| all.len() == missed)?;"),
    ("10.5: what a witness counts is not kept", SIGN, "            c.notices = notices;\n", "            let _ = notices;\n"),
    ("10.5: what a signature settles is not kept", SIGN, "            c.settled = settled;\n", "            let _ = settled;\n"),
    ("10.7: the objections a signature spent are still held", SIGN, "            c.objections = objections;\n", "            let _ = objections;\n"),
    ("10.7: an objection is not spent by the signature", SIGN, "                objections.clear();\n", ""),
    ("10.7: an objection is spent by a registry the witness missed", SIGN, SIGNED_TARGET, "            objections.retain(|o| crate::state::shows(leaves, o));\n" + SIGNED_TARGET),
    ("10.5: an announcement stays settled after a registry stops showing it", SIGN, "            settled.retain(|n| still(leaves, n));\n", ""),
    ("10.5: an announcement stays settled when its date moves", STATE, STILL, STILL.replace("announced(&e) == Some((named.1, named.2))", "announced(&e).is_some_and(|a| a.0 == named.1)")),
    ("10.5: an announcement stays settled when its key changes", STATE, STILL, STILL.replace("announced(&e) == Some((named.1, named.2))", "announced(&e).is_some_and(|a| a.1 == named.2)")),

    # ---------------------------------------------------------------- rules 7 to 9
    ("rule 7: another centre's snapshot", SIGN, "    if s.centre_id != centre_id {\n", "    if false {\n"),
    ("rule 7: a snapshot not dated later than the one before", SIGN, "if before.is_some_and(|(b, _)| s.time <= b.time) {", "if false {"),
    ("rule 7: a snapshot dated as the one before", SIGN, "if before.is_some_and(|(b, _)| s.time <= b.time) {", "if before.is_some_and(|(b, _)| s.time < b.time) {"),
    ("rule 7: a missed snapshot dated ahead", SIGN, "    if s.time > now.saturating_add(SKEW) {\n        return Err(Refused::StepAhead);", "    if false {\n        return Err(Refused::StepAhead);"),
    ("rule 7: a missed snapshot 300 seconds ahead", SIGN, "    if s.time > now.saturating_add(SKEW) {\n        return Err(Refused::StepAhead);", "    if s.time >= now.saturating_add(SKEW) {\n        return Err(Refused::StepAhead);"),
    ("rule 9: the leaves are not checked", SIGN, "    if !rule_9(s, leaves) {\n", "    if false {\n"),
    ("rule 9: any number of leaves", STATE, RULE_9, "leaves.root().is_ok_and(|root| root == snapshot.root.0)"),
    ("rule 9: any root", STATE, RULE_9, "u32::try_from(leaves.0.len()).is_ok_and(|n| n == snapshot.n)"),
    ("rule 8: the numbers go back", SIGN, RULE_8, "if false {"),
    ("rule 8: the manifest's number goes back", SIGN, RULE_8, "if before.is_some_and(|(b, _)| s.policy_version < b.policy_version) {"),
    ("rule 8: the table's number goes back", SIGN, RULE_8, "if before.is_some_and(|(b, _)| s.manifest_version < b.manifest_version) {"),
    ("rule 8: one number of a manifest with two hashes is refused", SIGN, RULE_8, RULE_8.replace(") {", " || (s.manifest_version == b.manifest_version && s.manifest_hash != b.manifest_hash)) {")),
    ("rule 8: one number of a table with two hashes is refused", SIGN, RULE_8, RULE_8.replace(") {", " || (s.policy_version == b.policy_version && s.policy_hash != b.policy_hash)) {")),

    # ---------------------------------------------------------------- rules 10 to 14, and the last call
    ("rule 10: a site is gone from the middle of the registry", SIGN, "if old.peek().is_some_and(|(id, _)| *id < site_id) {", "if false {"),
    ("rule 10: the last site is gone", SIGN, "    if old.next().is_some() {\n", "    if false {\n"),
    ("rule 11: any announcement lets any key in", SIGN, "let Some(a) = was_announced.filter(|(pending, _)| *pending == e.identity_hash.0) else {", "let Some(a) = was_announced else {"),
    ("rule 11: a change before its date", SIGN, "            if a.1 > s.time {\n", "            if false {\n"),
    ("rule 11: a change on its date is refused", SIGN, "            if a.1 > s.time {\n", "            if a.1 >= s.time {\n"),
    ("10.5: a registry of any number of announcements, on a step", SIGN, "    if !bounded(leaves) {\n", "    if false {\n"),
    ("10.5: 32,768 announcements are let through", STATE, BOUNDED, BOUNDED.replace("nth(ANNOUNCED)", "nth(ANNOUNCED + 1)")),
    ("10.5: 32,767 announcements are refused", STATE, BOUNDED, BOUNDED.replace("nth(ANNOUNCED)", "nth(ANNOUNCED - 1)")),
    ("10.5: the bound counts sites that announce nothing", STATE, BOUNDED, "sites(leaves).nth(ANNOUNCED).is_none()"),
    ("10.5: every registry starts every count again", STATE, "since: kept.map_or(since, |n| n.since) });", "since });"),
    ("10.5: a date that moves keeps its count", STATE, KEPT, "let kept = known.iter().find(|n| n.site_id.0 == site_id && n.pending.0 == pending);"),
    ("10.5: a key that changes keeps its count", STATE, KEPT, "let kept = known.iter().find(|n| n.site_id.0 == site_id && n.pending_from == pending_from);"),
    ("rule 11: a change the witness has not counted", SIGN, RULE_11, "            if false {\n"),
    ("rule 11: a settled announcement is not passed", SIGN, RULE_11, "            if !served(notices, &named, now) {\n"),
    ("rule 11: only a settled announcement is passed", SIGN, RULE_11, "            if !settled.contains(&named) {\n"),
    ("rule 11: seven days by the centre's clock", SIGN, RULE_11, RULE_11.replace("served(notices, &named, now)", "served(notices, &named, s.time)")),
    ("rules 11 and 14: seven days to the second is too short", SIGN, SERVED, SERVED.replace("due <= now", "due < now")),
    ("rules 11 and 14: a count of any length", SIGN, SERVED, "since.is_some()"),
    ("rule 12: any notice", SIGN, RULE_12, "            if false {\n"),
    ("rule 12: seven days to the second is too short", SIGN, RULE_12, RULE_12.replace("a.1 >= earliest", "a.1 > earliest")),
    ("rule 12: an announcement that changes is not new", SIGN, RULE_12_NEW, "if let Some(a) = announced(&e).filter(|_| was_announced.is_none()) {"),
    ("rule 12: a date that moves is not new", SIGN, RULE_12_NEW, "if let Some(a) = announced(&e).filter(|a| was_announced.map(|w| w.0) != Some(a.0)) {"),
    ("rule 13: an announcement the owner withdrew", SIGN, RULE_13, "                if false {\n"),
    ("rule 13: a snapshot the witness missed is refused for it", SIGN, SIGNED_TARGET, "            if objections.iter().any(|o| stands(leaves, o)) {\n                return Err(Refused::Withdrawn.into());\n            }\n" + SIGNED_TARGET),
    ("rule 13: the announced key in place of the key that objected", STATE, STANDS, "shows(leaves, o)"),
    ("rule 13: the announcement, still shown under the key that objected", STATE, STANDS, "entry(leaves, &o.site_id.0).is_some_and(|e| e.identity_hash.0 == o.pending.0)"),
    ("rule 14: not asked of the snapshot signed", SIGN, "                last_call(s, leaves, &notices, &mut settled, now)?;\n", "                let _ = last_call(s, leaves, &notices, &mut settled, now);\n"),
    ("rule 14: a call the witness has not counted", SIGN, "        if !served(notices, &named, now) {\n            return Err(Refused::CallNotCounted);\n        }\n", ""),
    ("rule 14: asked of the first announcement past its date and of no other", SIGN, "        settled.push(named);\n", "        settled.push(named);\n        break;\n"),
    ("rule 14: asked again of what is settled", SIGN, "        if settled.contains(&named) {\n            continue;\n        }\n", ""),
    ("last call: a signature on a call settles nothing", SIGN, "        settled.push(named);\n", "        let _ = named;\n"),
    ("last call: a snapshot dated on the announcement's date", STATE, CALLED, "announced(&e).filter(|a| snapshot.time >= a.1)"),
    ("last call: any snapshot that shows the announcement", STATE, CALLED, "announced(&e).filter(|a| a.1 > 0)"),
    ("last call: a call a quorum signed, met as a missed snapshot, settles nothing", SIGN, MISSED_CALL, "            } else if Self::witnessed(shown, &self.manifest) && s.seq == 0 {\n"),
    ("last call: a missed call settles without a quorum", SIGN, MISSED_CALL, "            } else {\n"),
    ("last call: a missed call settles on signatures made under the manifest before", SIGN, MISSED_CALL, "            } else if Self::witnessed(shown, &self.manifest) || self.before.as_ref().is_some_and(|b| Self::witnessed(shown, b)) {\n"),
    ("last call: a quorum's call settles what the registry held no longer shows", STATE, "        if !still(held, &named) {\n            continue;\n        }\n", ""),
    ("last call: a quorum's call settles nothing", STATE, "        if !settled.contains(&named) {\n            settled.push(named);\n        }\n", ""),
    ("last call: a quorum's call leaves the objection held", STATE, CALLED_KEY, ""),
    ("last call: a quorum's call ends only the objection under the date called", STATE, CALLED_KEY, "        objections.retain(|o| (o.site_id.0, o.pending.0, o.pending_from) != named);\n"),
    ("last call: a quorum's call ends no objection under a later date", STATE, CALLED_KEY, "        objections.retain(|o| (o.site_id.0, o.pending.0) != (named.0, named.1) || o.pending_from > named.2);\n"),
    ("last call: a quorum's call ends every objection for the site, to whatever key", STATE, CALLED_KEY, "        objections.retain(|o| o.site_id.0 != named.0);\n"),
    ("rule 14: the date is compared with the witness's clock", SIGN, "    for named in called(snapshot, leaves) {\n", "    for named in called(&Snapshot { time: now, ..snapshot.clone() }, leaves) {\n"),
    ("a quorum: one short", SIGN, WITNESSED, "quorum > 0 && Self::signers(shown, roster) + 1 >= quorum"),
    ("12.10: an entry with no announced key and a date announces", STATE, "    if e.pending.is_zero() {\n", "    if e.pending.is_zero() && e.pending_from == 0 {\n"),

    # ---------------------------------------------------------------- 10.5: catching up, and starting late
    ("catch-up: a snapshot dated ahead", SIGN, "        if s.time > now.saturating_add(SKEW) {\n            return Err(Refused::StepAhead.into());", "        if false {\n            return Err(Refused::StepAhead.into());"),
    ("catch-up: the leaves are not checked", SIGN, "        if !rule_9(s, &leaves) {\n", "        if false {\n"),
    ("catch-up: a registry of any number of announcements", SIGN, "        if !bounded(&leaves) {\n", "        if false {\n"),
    ("catch-up: taken without the operator's word", SIGN, "        if !c.catch_up {\n", "        if false {\n"),
    ("catch-up: the operator's word is asked before the stop", SIGN, [
        (SIGN, WORD, ""),
        (SIGN, STOPPED_CATCH_UP, WORD + STOPPED_CATCH_UP)]),
    ("catch-up: the witnesses' signatures are counted before the word is asked", SIGN, [
        (SIGN, WORD, ""),
        (SIGN, "        // \"The snapshot MUST be numbered above the last one the witness signed, and above\n", WORD + "        // \"The snapshot MUST be numbered above the last one the witness signed, and above\n")]),
    ("catch-up: the operator's word is not spent", SIGN, "            c.catch_up = false;\n", ""),
    ("catch-up: the operator's word for one centre is for every centre", SERVE, ALLOW, "        self.centres.get(&centre_id).ok_or(Refused::NoSuchCentre)?;\n        for c in self.centres.values_mut() {\n            c.catch_up = true;\n        }\n"),
    ("catch-up: the operator's word is not kept", SERVE, ALLOW, ALLOW.replace("c.catch_up = true;", "let _ = c;")),
    ("catch-up: a party the manifest does not name", SIGN, "        if self.witness_id().is_none() {\n            return Err(Refused::NotAWitness.into());\n        }\n        // \"The centre MUST be one", "        if false {\n            return Err(Refused::NotAWitness.into());\n        }\n        // \"The centre MUST be one"),
    ("catch-up: a centre that is not active", SIGN, CATCHES_ACTIVE, CATCHES_ACTIVE.replace(".filter(|c| c.status == 1)", "")),
    ("catch-up: a witness that saw two histories", SIGN, "        if c.stopped.is_some() {\n", "        if false {\n"),
    ("catch-up: rule 2 is not applied", SIGN, "        self.names_newer(s)?;\n        self.names_other(s)?;\n        if s.time > now.saturating_add(SKEW) {\n", "        if s.time > now.saturating_add(SKEW) {\n"),
    ("catch-up: a newer manifest is named", SIGN, "        self.names_newer(s)?;\n        self.names_other(s)?;\n        if s.time > now.saturating_add(SKEW) {\n", "        self.names_other(s)?;\n        if s.time > now.saturating_add(SKEW) {\n"),
    ("catch-up: the number held with another hash", SIGN, "        self.names_newer(s)?;\n        self.names_other(s)?;\n        if s.time > now.saturating_add(SKEW) {\n", "        self.names_newer(s)?;\n        if s.time > now.saturating_add(SKEW) {\n"),
    ("catch-up: no quorum", SIGN, CAUGHT_UP, "        if false {\n"),
    ("catch-up: signatures made under the manifest before", SIGN, CAUGHT_UP, "        if !Self::witnessed(target, &self.manifest) && !self.before.as_ref().is_some_and(|b| Self::witnessed(target, b)) {\n"),
    ("catch-up: signatures are not verified", SIGN, VERIFIED, "if !signers.contains(&w.witness_id) && key.is_some() {"),
    ("catch-up: the snapshot held, again", SIGN, DESCENDS, "if Self::joined(req, Some(head)).is_none() {"),
    ("catch-up: a snapshot that does not descend", SIGN, DESCENDS, "if s.seq <= head.seq {"),
    ("catch-up: a witness with no history is refused", SIGN, "        if let Some(head) = c.head {\n", "        if c.head.is_none() {\n            return Err(Refused::Descent.into());\n        }\n        if let Some(head) = c.head {\n"),
    ("catch-up: the centre's signature is not checked", SIGN, CATCH_UP_SIGNED, CATCH_UP_SIGNED.replace("if !S::verify(&centre.key.0, &s.signed_message(), &centre_sig.0) {", "if false {")),
    ("catch-up: the centre's signature it checked is not kept", SIGN, "centre_sig: Some(centre_sig.0.clone()), own_sig: None });", "centre_sig: None, own_sig: None });"),
    ("catch-up: the head is not moved", SIGN, "            c.head = Some(Point { seq: s.seq, hash });\n", ""),
    ("catch-up: a quorum's call it lands on settles nothing", SIGN, "                settle(s, &k.leaves, &k.leaves, &mut c.settled, &mut c.objections);\n", "                let _ = k;\n"),
    ("catch-up: a witness that has not started the centre is not started", SIGN, "            c.started = true;\n", ""),
    ("landing: the counts go on", STATE, "        self.notices.clear();\n", ""),
    ("landing: what was settled is kept", STATE, "        self.settled.clear();\n", ""),
    ("landing: an objection is kept whatever the registry shows", STATE, "        self.objections.retain(|o| shows(&checked.leaves, o));\n", ""),
    ("landing: every objection is dropped", STATE, "        self.objections.retain(|o| shows(&checked.leaves, o));\n", "        self.objections.clear();\n"),

    # ---------------------------------------------------------------- 10.6: the seals a new witness counts
    ("start: a party the manifest does not name", START, "        if self.witness_id().is_none() {\n            return Err(Refused::NotAWitness.into());", "        if false {\n            return Err(Refused::NotAWitness.into());"),
    ("start: a witness that has signed is started again", START, "        if c.signed_here {\n", "        if false {\n"),
    ("start: a seal for another centre", START, "            if seal.centre_id != msg.centre_id {\n", "            if false {\n"),
    ("start: a seal by a witness of the new roster", START, "let Some(key) = before.witness_key(seal.witness_id) else { continue };", "let Some(key) = self.manifest.witness_key(seal.witness_id) else { continue };"),
    ("start: a seal's signature is not checked", START, SEAL_SIG, "if false {"),
    ("start: a seal addressed to the manifest before", START, SEAL_SIG, "if !S::verify(key, &seal.signed_message(&before.hash), &seal.signature.0) {"),
    ("start: a seal with a number and no hash", START, ZEROS, "if false {"),
    ("start: a head with a number and no hash", START, ZEROS, "if (seal.more.checked_seq == 0) != seal.more.checked_hash.is_zero() {"),
    ("start: a checked snapshot with a number and no hash", START, ZEROS, "if (seal.seq == 0) != seal.head.is_zero() {"),
    ("start: two seals from one witness count as one", START, "                Some(_) => twice.push(seal.witness_id),\n", "                Some(_) => {}\n"),
    ("start: no quorum of seals", START, SEALS, "if false {"),
    ("start: one seal short of a quorum", START, SEALS, "if d == 0 || seals.len() + 1 < quorum {"),
    ("start: the newest head is looked for last", START, "candidates.sort_by_key(|a| std::cmp::Reverse((a.seq, a.hash)));", "candidates.sort_by_key(|a| (a.seq, a.hash));"),
    ("start: fewer than a quorum of seals lie under the head", START, "        if counted.len() < quorum {\n            return None;\n        }\n", ""),
    ("start: one seal short of a quorum under the head", START, "        if counted.len() < quorum {\n", "        if counted.len() + 1 < quorum {\n"),
    ("start: a seal whose head is off the history is counted", START, COUNTED, COUNTED.replace("on(&hist, head_of(s)) && ", "")),
    ("start: a head the centre is not shown to have signed", START, "        if !signed {\n", "        if false {\n"),
    ("start: the centre's signature on the head is not verified", START, "shown.signature.as_ref().is_some_and(|sig| keys.iter().any(|key| S::verify(key, &message, &sig.0)))", "shown.signature.as_ref().is_some_and(|sig| keys.iter().any(|key| !key.is_empty() && !message.is_empty() && !sig.0.is_empty()))"),
    ("start: the witness's own head is asked for the centre's signature again", START, OWN_HEAD, "let signed = shown.is_some_and(|s| Self::centre_signed(s, keys));"),
    ("start: only the witness's own head is one the centre signed", START, OWN_HEAD, "let signed = candidate == own;"),
    ("start: the snapshot the witness holds must be given to it", START, "            given.entry((k.snapshot.seq, k.snapshot.hash())).or_insert(k);\n", "            let _ = k;\n"),
    ("start: the centre's key of the manifest before does not count", START, KEYS, "let keys = [&centre.key.0, &centre.key.0];"),
    ("start: the centre's key of the manifest held does not count", START, KEYS, "let keys = [&centre_before.key.0, &centre_before.key.0];"),
    ("start: one seal stands in for the centre's signature", START, "            if stand_in < d {\n", "            if stand_in < 1 {\n"),
    ("start: seals stand in whatever they name", START, STAND_IN, "let stand_in = seals.len();"),
    ("start: a seal at a later number stands in, descended or not", START, STAND_IN, STAND_IN.replace(" && on(&history(given, head_of(s)), candidate)", "")),
    ("start: a seal at a descendant does not stand in", START, STAND_IN, "let stand_in = seals.iter().filter(|s| head_of(s) == candidate).count();"),
    ("start: only the head an uncounted seal names is looked at", START, "for p in [head_of(seal), checked_of(seal)] {", "for p in [head_of(seal)] {"),
    ("start: only what an uncounted seal names as checked is looked at", START, "for p in [head_of(seal), checked_of(seal)] {", "for p in [checked_of(seal)] {"),
    ("start: the witness's own head is not on the history", START, "        if !on(&hist, own) {\n            return None;\n        }\n", ""),
    ("start: a seal whose checked snapshot is off the history is counted", START, COUNTED, COUNTED.replace(" && on(&hist, checked_of(s))", "")),
    ("start: the head found is not followed", START, "n.head = Some(head).filter(|h| h.seq > 0);", "n.head = c.head;"),
    ("start: the start of every history is a head to descend from", START, "n.head = Some(head).filter(|h| h.seq > 0);", "n.head = Some(head);"),
    ("start: the centre is not started", START, "        n.started = true;\n", ""),
    ("start: a seal that carries counts or objections is counted", START, SEAL_LISTS, "if false {"),
    ("start: a seal that carries counts is counted", START, SEAL_LISTS, "if !seal.more.objections.is_empty() {"),
    ("start: a seal that carries objections is counted", START, SEAL_LISTS, "if !seal.more.notices.is_empty() {"),
    ("start: two heads under one number, and one is taken", START, "if all.next().is_some_and(|other| other.head.seq == found.head.seq) {", "if false {"),
    ("start: an uncounted seal that names a second history stops nothing", START, "if signed && hist.get(&p.seq).is_some_and(|(hash, _)| *hash != p.hash) {", "if false {"),
    ("start: a snapshot the centre is not shown to have signed stops the start", START, ITEM_3, "let signed = given.contains_key(&(p.seq, p.hash));"),
    ("start: a second history named in a seal stops the witness", START, FORKED, FORKED_STOPS),

    # ---------------------------------------------------------------- 10.6: the base, and the last call that is taken over
    ("start: the starting registry does not make its root", START, "let leaves = shown.leaves.clone().filter(|l| rule_9(&shown.snapshot, l)).ok_or(Refused::StartingRegistry)?;", "let leaves = shown.leaves.clone().ok_or(Refused::StartingRegistry)?;"),
    ("start: an uncounted seal's word on what was checked", START, BY_SEALS, BY_SEALS.replace("counted.iter()", "seals.iter()")),
    ("start: seals that checked nothing name a base", START, BY_SEALS, BY_SEALS.replace("*seq > 0 && ", "")),
    ("start: the base is what 2q - n of the seals checked", START, BY_SEALS, BY_SEALS.replace(".count() >= quorum)", ".count() >= d)")),
    ("start: one seal's word on what was checked", START, BY_SEALS, BY_SEALS.replace(".count() >= quorum)", ".count() >= 1)")),
    ("start: a snapshot off the head's history is a base", START, BY_SIGNATURES, "Self::witnessed(x, before)"),
    ("start: a snapshot is a base without a quorum's signatures", START, BY_SIGNATURES, "on(&hist, point_of(x)) && Self::signers(x, before) >= d"),
    ("start: signatures made under the manifest held make a base", START, BY_SIGNATURES, "on(&hist, point_of(x)) && (Self::witnessed(x, before) || Self::witnessed(x, &self.manifest))"),
    ("start: an older base takes the place of the snapshot held", START, BASE, "let base = by_seals.max(by_signatures);"),
    ("start: the snapshot held is taken again as the base", START, BASE, BASE.replace("*seq > k.snapshot.seq", "*seq >= k.snapshot.seq")),
    ("start: the snapshots the roster before signed are not looked at", START, BASE, BASE.replace("by_seals.max(by_signatures)", "by_seals")),
    ("start: what the seals name as checked is not looked at", START, BASE, BASE.replace("by_seals.max(by_signatures)", "by_signatures")),
    ("start: the base shows any number of announcements", START, "            if !bounded(&leaves) {\n", "            if false {\n"),
    ("start: the centre's signature on the base is kept unchecked", START, MOVED, MOVED.replace("centre_sig: None", "centre_sig: shown.signature.clone().map(|b| b.0)")),
    ("start: a witness that is behind the base is not moved", START, MOVED, "let _ = (shown, leaves);"),
    ("start: a last call of the roster before is not taken over", START, "                    settle(&x.snapshot, leaves, &k.leaves, &mut n.settled, &mut n.objections);\n", "                    let _ = leaves;\n"),
    ("start: a call off the witness's own history is taken over", START, TAKEN_OVER, "if Self::witnessed(x, before) {"),
    ("start: a call is taken over without a quorum's signatures", START, TAKEN_OVER, "if on(&mine, point_of(x)) {"),
    ("start: a call is taken over on signatures made under the manifest held", START, TAKEN_OVER, "if on(&mine, point_of(x)) && (Self::witnessed(x, before) || Self::witnessed(x, &self.manifest)) {"),
    ("start: a call is taken over whatever its leaves", START, "let Some(leaves) = x.leaves.as_ref().filter(|l| rule_9(&x.snapshot, l)) else { continue };", "let Some(leaves) = x.leaves.as_ref() else { continue };"),

    # ---------------------------------------------------------------- 10.3 and 10.10: manifests
    ("pinned: a first manifest that names one before", READER, "        _ => None,\n", "        _ => Some(m.version == 1),\n"),
    ("pinned: any manifest as the one before", READER, "if first || b.m.version.checked_add(1) != Some(manifest.m.version) || manifest.m.prev.0 != b.hash {", "if false {"),
    ("pinned: every centre is started at once", READER, AT_ONCE, "let at_once = true;"),
    ("pinned: a party the manifest does not name starts", READER, "Centre { started: named && at_once, ..Centre::default() }", "Centre { started: at_once, ..Centre::default() }"),
    ("governance: one signature short of the threshold", READER, "counted.len() >= usize::from(by.m.threshold)", "counted.len() + 1 >= usize::from(by.m.threshold)"),
    ("governance: signatures are not verified", READER, GOVERNED, "if !counted.contains(&s.key_index) && key.is_some() {"),
    ("manifest: the signing key handed in is not the witness's", READER, "        if S::public(sk) != Some(self.key) {\n            return Err(Refused::Key.into());\n        }\n        if new.m.version == held.m.version {", "        if new.m.version == held.m.version {"),
    ("manifest: governance signing twice is not told apart", READER, "                return Err(Refused::GovernanceTwice.into());\n", "                return Err(Refused::ManifestNotNext.into());\n"),
    ("manifest: any number", READER, "if held.m.version.checked_add(1) != Some(new.m.version) {", "if false {"),
    ("manifest: any parent", READER, "if new.m.prev.0 != held.hash {", "if false {"),
    ("manifest: any date", READER, "if new.m.issued_at <= held.m.issued_at {", "if false {"),
    ("manifest: the date of the one held", READER, "if new.m.issued_at <= held.m.issued_at {", "if new.m.issued_at < held.m.issued_at {"),
    ("manifest: signatures are not asked for", READER, "        if !Self::governed(held, &new.m.signed_message(), &msg.signatures) {\n", "        if false {\n"),
    ("manifest: signed by its own governance keys", READER, "        if !Self::governed(held, &new.m.signed_message(), &msg.signatures) {\n", "        if !Self::governed(&new, &new.m.signed_message(), &msg.signatures) {\n"),
    ("manifest: a centre is dropped", READER, "if held.m.centres.iter().any(|c| new.centre(c.centre_id).is_none()) {", "if false {"),
    ("manifest: the witnesses are dropped", READER, "if !held.m.witnesses.is_empty() && new.m.witnesses.is_empty() {", "if false {"),
    ("manifest: the witness stays started without seals", READER, STARTED, "c.started = named;"),
    ("manifest: a party the manifest does not name starts a new centre", READER, STARTED, "c.started = held.centre(centre.centre_id).is_none() || held.m.witnesses.is_empty();"),
    ("manifest: the signature made under the old manifest is kept", READER, "                k.own_sig = None;\n", ""),
    ("manifest: a signature under the old manifest ends the starts under the new", READER, "            c.signed_here = false;\n", ""),
    ("manifest: the manifest before is not kept", READER, "        next.before = Some(self.manifest.clone());\n", ""),
    ("manifest: the counts are kept", READER, "            c.notices.clear();\n", ""),
    ("manifest: what the witness's own signature settled is kept", READER, "            c.settled.clear();\n", ""),
    ("manifest: the objections are forgotten", READER, "            c.notices.clear();\n", "            c.notices.clear();\n            c.objections.clear();\n"),

    # ---------------------------------------------------------------- 10.6: sealing
    ("seal: a centre the witness never started is sealed", READER, "for (id, c) in self.centres.iter().filter(|(_, c)| c.started) {", "for (id, c) in self.centres.iter().filter(|_| true) {"),
    ("seal: addressed to the manifest it leaves", READER, "Self::seal(c, witness_id, *id, &new.hash, sk, random)?", "Self::seal(c, witness_id, *id, &held.hash, sk, random)?"),
    ("seal: the head it was bound to follow is left out", READER, SEAL_HEAD, "let (seq, head) = c.signed.map_or((0, [0; 64]), |p| (p.seq, p.hash));"),
    ("seal: it names its head as what it checked", READER, SEAL_CHECKED, "let (checked_seq, checked_hash) = (seq, head);"),
    ("seal: the seals of the manifest before are still served", READER, "        next.seals.clear();\n", ""),
    ("seal: served under any manifest's number", SERVE, "        if version != self.manifest.m.version {\n            return None;\n        }\n", ""),
    ("seal: the counts are sent", READER, SEAL_MORE, SEAL_MORE.replace("notices: Vec::new()", "notices: c.notices.clone()")),
    ("seal: the objections are sent", READER, SEAL_MORE, SEAL_MORE.replace("objections: Vec::new()", "objections: c.objections.clone()")),

    # ---------------------------------------------------------------- 10.7: objections, and what is served
    ("objection: signed by a key the entry does not show", SERVE, "if e.identity_hash.0 != w.identity_hash() {", "if false {"),
    ("objection: to an announcement the registry held does not show", SERVE, TAKES, "if false {"),
    ("objection: to another date than the registry held shows", SERVE, TAKES, "if announced(&e).map(|a| a.0) != Some(w.pending.0) {"),
    ("objection: to another key than the registry held shows", SERVE, TAKES, "if announced(&e).map(|a| a.1) != Some(w.pending_from) {"),
    ("objection: the signature is not checked", SERVE, "if !S::verify(&w.identity.0, &w.signed_message(), &w.signature.0) {", "if false {"),
    ("objection: heard and not kept", SERVE, "            c.file(w);\n", "            let _ = (c, w);\n"),
    ("served: a proof of absence shows one leaf", SERVE, "Err(i) => vec![i.checked_sub(1)?, i],", "Err(i) => vec![i],"),
    ("served: a number with a leading zero", SERVE, DECIMAL, "if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {"),
    ("served: a path with more after its last part", SERVE, "parts.next().is_none().then_some(answer).flatten()", "answer"),
    ("handle: a refusal says nothing", SERVE, "Err(Refusal { why, state }) => Handled { state, body: header(ty::REFUSED).to_vec(), refused: Some(why) },", "Err(Refusal { why, state }) => Handled { state, body: Vec::new(), refused: Some(why) },"),
    ("objection: to an announcement that is settled", SERVE, "if c.settled.contains(&(w.site_id.0, w.pending.0, w.pending_from)) {", "if false {"),
    ("objection: a second with the same signed part is kept as another", STATE, FILE, ""),
    ("objection: shown again, it is held as it came first", STATE, FILE + "        self.objections.push(w.clone());\n", "        if self.objections.iter().any(|o| o.before_signature() == signed) {\n            return;\n        }\n        self.objections.push(w.clone());\n"),
    ("served: a registry the witness has not signed under the manifest it holds", SERVE, "Blob(k.own_sig.clone()?)", "Blob(k.own_sig.clone().unwrap_or_default())"),
    ("served: the witness's signature is left out", SERVE, "witness_signatures: vec![own], leaves: None };", "witness_signatures: Vec::from([own]).split_off(1), leaves: None };"),
    ("served: the objection held for another site", SERVE, "objections.iter().find(|o| o.site_id.0 == *site_id)?", "objections.first().filter(|_| site_id.len() == 16)?"),
    ("served: no objection at its path", SERVE, "            (\"objection\", Some(site_id)) => self.objection(centre_id, &site(site_id)?),\n", ""),
    ("served: a site_id in upper case", SERVE, "    from_hex(hex)?.try_into().ok()\n", "    from_hex(&hex.to_ascii_lowercase())?.try_into().ok()\n"),
    ("handle: a policy table is taken", SERVE, "            Ok(_) => Err(Refused::Type.into()),\n", "            Ok(ty::POLICY_MESSAGE) => Ok(Write { state: self.to_bytes(), out: Vec::new() }),\n            Ok(_) => Err(Refused::Type.into()),\n"),

    # ---------------------------------------------------------------- the stored state
    ("state: any version", STATE, "if r.u8()? != VERSION {", "if r.u8()? != VERSION && false {"),
    ("state: any scheme", STATE, "if r.u8()? != S::TAG {", "if r.u8()? != S::TAG && false {"),
    ("state: the checksum is not compared", STATE, "if check_of(body).get(..CHECK_LEN) != Some(check) {", "if false {"),
    ("state: any manifest as the one before", STATE, "if b.m.version.checked_add(1) != Some(manifest.m.version) || manifest.m.prev.0 != b.hash {", "if false {"),
    ("state: a registry that is not its snapshot's", STATE, "if snapshot.centre_id != id || !rule_9(&snapshot, &leaves) {", "if false {"),
    ("state: centres that are not the manifest's", STATE, "if !centres.keys().copied().eq(manifest.m.centres.iter().map(|c| c.centre_id)) {", "if false {"),
    ("state: a seal filed under another centre", STATE, "if WitnessSeal::decode(&seal)?.centre_id != id || seals.insert(id, seal).is_some() {", "if seals.insert(id, WitnessSeal::decode(&seal).map(|_| seal)?).is_some() {"),
    ("state: a second encoding of one state", STATE, "        if w.to_bytes() != bytes {\n", "        if false {\n"),
    ("state: a snapshot signed past the head", STATE, TOGETHER, "            _ => {}\n"),
    ("state: notices the registry does not show", STATE, "        if shown != c.notices {\n", "        if false {\n"),
    ("state: objections out of order, or twice", STATE, "        if sorted != c.objections {\n", "        if false {\n"),
    ("state: signed under this manifest, and nothing signed", STATE, "        if c.signed_here && c.signed.is_none() {\n", "        if false {\n"),
    ("state: a signature of its own that it did not make under this manifest", STATE, "if own.is_some_and(|k| !c.signed_here || c.signed != Some(k.point()) || k.centre_sig.is_none()) {", "if false {"),
    ("state: counts without a signature of its own", STATE, COUNTS, COUNTS.replace("own.map(", "c.checked.as_ref().map(")),
    ("state: a last call for nothing the registry shows", STATE, SETTLED, "if settled != c.settled {"),
    ("state: what is settled out of order, or twice", STATE, SETTLED, SETTLED.replace("settled != c.settled || ", "")),
    ("state: an objection to nothing the registry shows", STATE, "if !c.objections.iter().all(|o| c.checked.as_ref().is_some_and(|k| shows(&k.leaves, o))) {", "if false {"),
    ("state: two objections for one site", STATE, "if c.objections.windows(2).any(|pair| matches!(pair, [a, b] if a.site_id == b.site_id)) {", "if false {"),
    ("state: an objection to an announcement that is settled", STATE, "if c.objections.iter().any(|o| c.settled.contains(&(o.site_id.0, o.pending.0, o.pending_from))) {", "if false {"),
    ("state: the operator's word is not stored", STATE, "            w.u8(u8::from(c.catch_up));\n", "            w.u8(0);\n"),

    # ---------------------------------------------------------------- the server: "Minicrypt over HTTP", sections 3 and 7
    ("http: a POST to another path", HTTP, "            if url != PATH {\n", "            if false {\n"),
    ("http: a content coding", HTTP, 'if find(&request, "Content-Encoding").is_some_and(|v| !v.trim().eq_ignore_ascii_case("identity")) {', "if false {"),
    ("http: identity is taken for a coding", HTTP, 'if find(&request, "Content-Encoding").is_some_and(|v| !v.trim().eq_ignore_ascii_case("identity")) {', 'if find(&request, "Content-Encoding").is_some() {'),
    ("http: another media type", HTTP, MEDIA, "if false {"),
    ("http: a media type with a parameter is refused", HTTP, MEDIA, 'if !find(&request, "Content-Type").is_some_and(|v| v.trim().eq_ignore_ascii_case(MEDIA_TYPE)) {'),
    ("http: a parameter that names the media type", HTTP, MEDIA, 'if !find(&request, "Content-Type").is_some_and(|v| v.split(\';\').any(|t| t.trim().eq_ignore_ascii_case(MEDIA_TYPE))) {'),
    ("http: a body of any length", HTTP, [(HTTP, LENGTH, "if false {"), (HTTP, BODY, "            if false {\n")]),
    ("http: a body with no length is not measured", HTTP, BODY, "            if false {\n"),
    ("http: a body of the largest length is refused", HTTP, [(HTTP, LENGTH, "if request.body_length().is_some_and(|n| n >= config.max_body) {"), (HTTP, BODY, "            if body.len() >= config.max_body {\n")]),
    ("http: the answer leaves before the state is stored", HTTP, STORE, "if let Err(e) = Ok::<(), io::Error>(()).map(|()| { let _ = state; }) {"),
    ("http: a decision that was not stored is kept", HTTP, "                    *witness = before;\n", "                    let _ = &before;\n"),
    ("http: a decision that was not stored is answered", HTTP, "                    let _ = request.respond(Response::empty(503));\n                    return Event::StoreFailed(e.to_string());\n", "                    let _ = e;\n"),
    ("http: an answer may be stored by a cache", HTTP, "    if store {\n        if let Some(h) = header(\"Cache-Control\", \"no-store\") {", "    if false {\n        if let Some(h) = header(\"Cache-Control\", \"no-store\") {"),
    ("http: the answer has another media type", HTTP, 'if let Some(h) = header("Content-Type", MEDIA_TYPE) {', 'if let Some(h) = header("Content-Type", "application/octet-stream") {'),
    ("http: another method is not 405", HTTP, "        _ => status(request, 405),\n", "        _ => status(request, 404),\n"),
    ("http: a GET below another path", HTTP, "match url.strip_prefix(PATH).and_then(|path| witness.get(path)) {", "match url.strip_prefix(PATH).or(url.strip_prefix(\"/minicrypt\")).and_then(|path| witness.get(path)) {"),
    ("http: a message is taken without randomness", HTTP, "if fresh.is_none() && request.method() == &Method::Post {", "if false {"),
    ("store: two processes hold one state", HTTP, 'lock.try_lock().map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "another process holds this state"))?;', "let _ = lock.try_lock();"),
    ("store: the state is written in place", HTTP, "        std::fs::rename(&tmp, &self.path)?;\n", "        std::fs::copy(&tmp, &self.path)?;\n"),

    # ---------------------------------------------------------------- the program
    ("program: a key file that others can read", BIN, "        if mode & 0o077 != 0 {\n", "        if false {\n"),
    ("program: a new key is written for others to read", BIN, "        o.mode(0o600);\n", "        o.mode(0o644);\n"),
    ("program: a key is written over", BIN, "    o.write(true).create_new(true);\n", "    o.write(true).create(true).truncate(true);\n"),
    ("program: the signing key is printed", BIN, '    println!("{}", to_hex(&pk));\n', '    println!("{}", to_hex(&pk));\n    eprintln!("{}", to_hex(&sk));\n'),
    ("program: a second init forgets what was signed", BIN, "    if store.read().map_err(|e| e.to_string())?.is_some() {\n", "    if false {\n"),
    ("program: a key the state was not made for", BIN, "    if SlhDsa::public(&sk) != Some(w.key()) {\n", "    if false {\n"),
    ("program: an argument that is not understood", BIN, "            Some(a) => Err(format!(\"{a} is not understood\")),\n", "            Some(_) => Ok(()),\n"),
    ("program: the operator's word is not written", BIN, "    store.write(&written.state).map_err(|e| format!(\"{}: {e}\", state.display()))\n}\n\nfn run", "    let _ = written;\n    Ok(())\n}\n\nfn run"),
    ("program: a stopped witness is started again at a command", BIN, "        \"catch-up\" => catch_up(Args(args)),\n", "        \"catch-up\" => catch_up(Args(args)),\n        \"resume\" => Ok(()),\n"),
]


def prepare(work):
    """Copies the crate to `work`. The dependency on the core is by its absolute path there."""
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    # The copies get the time of the copying, not the time of the originals. Cargo decides by
    # those times what to build again, and a target directory left by a run that was stopped
    # holds the binaries of a mutant: with older times on the sources they would be taken for
    # up to date, and run as if they were the unmodified tests.
    for name in ("src", "tests"):
        shutil.copytree(ROOT / name, work / name, copy_function=shutil.copy)
    core = (ROOT.parent / "core").resolve()
    toml = (ROOT / "Cargo.toml").read_text()
    assert toml.count('path = "../core"') == 1, "Cargo.toml no longer names ../core once"
    (work / "Cargo.toml").write_text(toml.replace('path = "../core"', f'path = "{core}"'))
    shutil.copy(ROOT / "Cargo.lock", work / "Cargo.lock")


MEMORY = 4 << 30      # bytes of address space a test binary may have
SECONDS = 240         # wall-clock time the test binaries of one mutant may take together


# A mutant may loop or allocate without end, and that must cost the machine nothing. The test
# binary is started by this one line of Python, which limits itself and then becomes the
# binary. (`preexec_fn` would do the same, and can deadlock in a program with threads.)
LIMITED = [sys.executable, "-c", f"import os, resource, sys; resource.setrlimit(resource.RLIMIT_AS, ({MEMORY}, {MEMORY})); os.execv(sys.argv[1], sys.argv[1:])"]


def run_tests(work, target, threads):
    """Builds the tests, then runs each test binary under a memory limit, all of them within
    a time limit. Returns "pass", "fail", "compile", "memory" or "timeout", and the output.

    The limits are on the test binaries only. The compiler is not what a mutant changes."""
    env = dict(os.environ)
    if threads:
        env.update(CARGO_BUILD_JOBS=str(threads), RUST_TEST_THREADS=str(threads))
    cmd = [CARGO, "test", "--no-run", "--offline", "--message-format=json", "--target-dir", str(target)]
    build = subprocess.run(cmd, cwd=work, capture_output=True, text=True, env=env)
    if build.returncode != 0:
        return "compile", build.stdout[-3000:] + build.stderr[-3000:]
    binaries = []
    for line in build.stdout.splitlines():
        if line.startswith("{"):
            m = json.loads(line)
            if m.get("reason") == "compiler-artifact" and m.get("profile", {}).get("test") and m.get("executable"):
                binaries.append(m["executable"])
    assert len(binaries) >= 9, f"cargo named {len(binaries)} test binaries"
    deadline = time.monotonic() + SECONDS

    def unfinished(exe, out):
        """The tests of a binary that had not reported when it was stopped."""
        listed = subprocess.run([exe, "--list", "--format", "terse"], cwd=work, capture_output=True, text=True, env=env, timeout=60).stdout
        names = [line[:-len(": test")] for line in listed.splitlines() if line.endswith(": test")]
        done = {line.split()[1] for line in out.splitlines() if line.startswith("test ") and line.rstrip().endswith(("ok", "FAILED", "ignored"))}
        return f"{os.path.basename(exe).split('-')[0]}, not finished: {', '.join(n for n in names if n not in done) or 'none'}"

    for exe in sorted(binaries):
        try:
            r = subprocess.run([*LIMITED, exe], cwd=work, capture_output=True, text=True, env=env, timeout=max(1.0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired as e:
            out = e.stdout or ""
            return "timeout", unfinished(exe, out if isinstance(out, str) else out.decode(errors="replace"))
        if r.returncode != 0:
            out = r.stdout + r.stderr
            # What Rust prints when an allocation fails, and what the test harness prints when
            # it cannot start a thread for want of address space.
            if "memory allocation of" in out or "failed to spawn thread" in out or "Cannot allocate memory" in out:
                return "memory", unfinished(exe, r.stdout)
            failed = [line.split()[1] for line in r.stdout.splitlines() if line.startswith("test ") and line.rstrip().endswith("FAILED")]
            return "fail", f"{os.path.basename(exe).split('-')[0]}: {', '.join(failed[:4]) or out[-300:]}"
    return "pass", ""


def edits_of(mutation):
    name, *rest = mutation
    if isinstance(rest[-1], list):
        return rest[-1]
    return [tuple(rest)]


def applied(mutation, read):
    """The files a mutation changes, changed. Exits if a text to replace does not occur once."""
    texts = {}
    for rel, old, new in edits_of(mutation):
        text = texts[rel] if rel in texts else read(rel)
        if text.count(old) != 1:
            sys.exit(f"{mutation[0]}: the text to replace occurs {text.count(old)} times in {rel}, not once")
        if old == new:
            sys.exit(f"{mutation[0]}: the replacement is the text itself")
        texts[rel] = text.replace(old, new)
    return texts


VERDICTS = {
    "fail": "caught",
    "memory": "caught by limit: memory",
    "timeout": "caught by limit: timeout",
    "pass": "SURVIVED",
    "compile": "BROKEN",
}


def one(mutation, work, target, threads):
    """Runs the tests against one mutant. Returns what `run_tests` returns."""
    changed = applied(mutation, lambda rel: (work / rel).read_text())
    saved = {rel: (work / rel).read_text() for rel in changed}
    try:
        for rel, text in changed.items():
            (work / rel).write_text(text)
        return run_tests(work, target, threads)
    finally:
        for rel, text in saved.items():
            (work / rel).write_text(text)


def option(name, default):
    return int(sys.argv[sys.argv.index(name) + 1]) if name in sys.argv else default


def main():
    """`--jobs N` runs N mutants at a time, each in its own copy with its own target directory.
    `--threads T` limits each to T compiler jobs and T test threads, so the load is N * T."""
    jobs, threads = option("--jobs", 1), option("--threads", 0)
    skip = {str(v) for k in ("--jobs", "--threads") if k in sys.argv for v in (sys.argv[sys.argv.index(k) + 1],)}
    args = [a for a in sys.argv[1:] if not a.startswith("--") and a not in skip]
    want = args[0] if args else ""
    chosen = [m for m in MUTATIONS if want in m[0]]
    names = [m[0] for m in MUTATIONS]
    assert len(names) == len(set(names)), "two mutations share a name"
    if "--list" in sys.argv:
        print("\n".join(m[0] for m in chosen))
        return
    # Every mutation must apply before anything is run: a text that has moved is found now.
    for m in MUTATIONS:
        applied(m, lambda rel: (ROOT / rel).read_text())
    if "--check" in sys.argv:
        print(f"{len(MUTATIONS)} mutations, and every text to replace occurs once")
        return
    works = [(WORK.with_name(f"crate-{k}"), TARGET.with_name(f"target-{k}")) for k in range(jobs)]
    for work, _ in works:
        prepare(work)
    # The unmodified tests must pass in every copy: otherwise a failure below proves nothing.
    todo, lock, results = list(chosen), threading.Lock(), {}

    def worker(work, target):
        verdict, out = run_tests(work, target, threads)
        if verdict != "pass":
            with lock:
                results[None] = f"{verdict}\n{out}"
            return
        while True:
            with lock:
                if not todo or None in results:
                    return
                m = todo.pop(0)
            verdict, out = one(m, work, target, threads)
            with lock:
                results[m[0]] = verdict
                note = ": the mutant does not compile, so it tested nothing\n" + out[-1500:] if verdict == "compile" else ""
                # A mutant stopped by a limit failed no assertion. It is told apart, and what
                # stopped it is shown, because it may be the tests that have no bound.
                note = f": {out}" if verdict in ("memory", "timeout") else note
                note = f"    [{out}]" if verdict == "fail" else note
                print(f"{VERDICTS[verdict]:9} {m[0]}{note}", flush=True)

    pool = [threading.Thread(target=worker, args=w) for w in works]
    for t in pool:
        t.start()
    for t in pool:
        t.join()
    if None in results:
        print(results[None])
        sys.exit("the unmodified tests do not pass: fix that first")
    assert set(results) == {m[0] for m in chosen}, "a mutation was not run"
    n = lambda v: sum(x == v for x in results.values())                         # noqa: E731
    print(f"{n('fail')} of {len(chosen)} caught by a failing test, {n('memory')} stopped by the memory limit, {n('timeout')} by the time limit, "
          f"{n('pass')} survived, {n('compile')} did not compile")
    sys.exit(0 if n("fail") == len(chosen) else 1)


if __name__ == "__main__":
    main()
