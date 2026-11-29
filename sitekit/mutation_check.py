#!/usr/bin/env python3
"""Remove or weaken one check at a time in the site and confirm that a test fails.

A test that passes proves little until a broken variant fails it. Each mutation replaces a
piece of source text that occurs exactly once, and runs the tests. A mutation that survives
means a test is weaker than it looks: write the test, do not delete the check.

The method is that of device/mutation_check.py. The mutants are made in copies of the crate
under target/mutation/, so the working tree is never changed, and the crate can be edited
and built while a run is going.

There are two lists.

  GUARDS   made from the sources when the script starts. Every `if` whose body begins by
           refusing is a guard. Each is removed, each part of an `||` is removed, each part of
           an `&&` is removed (so that it refuses more), and each `<`, `<=`, `>`, `>=` in it is
           moved by one.
  FAULTS   written by hand: what a guard does not show. A value not stored, a key not stepped,
           a signature counted without being verified, a boundary that is not in an `if`.

    python3 mutation_check.py            # all
    python3 mutation_check.py ticket     # only mutations whose name contains "ticket"
    python3 mutation_check.py --list     # the names, and nothing run
    python3 mutation_check.py --check    # that every text to replace occurs once; nothing run
    python3 mutation_check.py --jobs 2 --threads 2    # two mutants at a time, two cores each

A mutant is first run against the tests of its own file, and against every test only if those
pass. Each test binary runs with at most 4 GiB of address space, and the binaries of one
mutant with 240 seconds between them. A mutant that one of those limits stops is reported
apart from one that a test caught, and the run does not count it as caught.
"""
import json
import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parent
WORK = ROOT / "target" / "mutation" / "crate"
TARGET = ROOT / "target" / "mutation" / "target"
CARGO = os.path.expanduser("~/.cargo/bin/cargo") if os.path.exists(os.path.expanduser("~/.cargo/bin/cargo")) else "cargo"
FEATURES = "inspect,cli"

AS, AC, CO, PA, RD, ST, FA, OF, LIB = (f"src/{n}.rs" for n in ("assurance", "assoc", "contact", "pairing", "reader", "state", "facade", "offline", "lib"))
SERVE = "src/bin/site.rs"

# The tests that are run first for a mutant of each file.
NEAR = {
    AS: ["assurance", "contact", "sessions"],
    AC: ["assoc", "contact", "reader"],
    CO: ["contact", "sessions", "state"],
    PA: ["sessions", "assurance", "facade"],
    RD: ["reader"],
    ST: ["state", "sessions"],
    FA: ["facade"],
    OF: ["offline", "cli"],
    LIB: ["state", "offline"],
    SERVE: ["cli"],
}

# ---------------------------------------------------------------------------------------------
# Mutations that are not run, each with the reason: no test can tell the first two from the
# code as it stands, and the third moves a limit that is this implementation's own.
EQUIVALENT = {
    "offline identity_sign: Signing: not checked": "core's `sign` verifies what it returns, so a `sig_alg` 1 signature always has the length checked for",
    "assoc step: Input: `>` is `>=`": "with the clock in the chain key's own epoch the difference is zero, which is over no limit",
    "activate: a third request": "a request is built in the epoch the component was asked for or the next, and a second only in a later epoch than the first names. A third would be built in the epoch after both, where `ActivationEpoch` refuses it before the count of requests is looked at",
    "give up: on an entry read under a manifest before": "a snapshot stops being held when a new manifest is taken or its centre is shown to keep two histories, and the entry read under it is dropped in the same step. So where the snapshot is not held there is no entry, and `NoEntry` is the answer either way",
    "contact admit: ModeRow: not checked #2": "core's decoder refuses a refresh that carries a hybrid input (12.8) before `admit` is given it, so the second check of 8.4 never sees one",
    "reader prove: Proof: without `one.leaf.registry != registry::SITES`": "core's decoder takes a leaf of registry 0 or 255 only with its fixed key, sixteen bytes of zero or of 0xFF, and a leaf of no other registry but 1. So a leaf that carries a site's key is of registry 1",
    "state rlist: Stored: `>` is `>=`": "the guard keeps a count from reserving memory. No item of any list is one byte long, and no list ends the state, so a count equal to the bytes left is refused by the first item it cannot read",
}

# ---------------------------------------------------------------------------------------------
# (name, file, old, new), or (name, [(file, old, new), ...]).
FAULTS = [
    # ---------------------------------------------------------------- 9.3, 9.5: assurance
    ("eval: level 1 counts whatever the exchange", AS, "1 if claim.kex_alts & trusted != 0 => 1,", "1 => 1,"),
    ("eval: a level above 2 counts as 2", AS, "l if l >= 2 => l,", "l if l >= 2 => 2,"),
    ("eval: level 2 counts for nothing", AS, "l if l >= 2 => l,", "l if l >= 3 => l,"),
    ("trusted: bit 15 is trusted", AS, "self.kex_trusted & 0x7FFF", "self.kex_trusted"),
    # 11.1 (`declared_break`): "a reader takes the trusted set of such a table as empty".
    ("trusted: under a declared break the table's set stands", AS, "        if self.break_declared() {\n            return 0;\n        }\n", ""),
    ("trusted: nothing is trusted, break or none", AS, "        if self.break_declared() {\n            return 0;\n        }\n", "        if true {\n            return 0;\n        }\n"),
    ("break: any flag declares a break", AS, "self.flags & 1 == 1", "self.flags != 0"),
    ("contributions: each centre counts for an operator", AS, "if !seen.contains(&o) {", "if true {"),
    ("touches: a breach of another centre touches", AS, ".filter(|b| b.centre_id == centre_id).any(|b| {", ".any(|b| {"),
    ("touches: a breach that began late touches", AS, "if u128::from(b.start) > u128::from(established_at) + u128::from(BREACH_REACH) {", "if false {"),
    ("touches: a breach that began at the last second does not touch", AS, "if u128::from(b.start) > u128::from(established_at) + u128::from(BREACH_REACH) {", "if u128::from(b.start) >= u128::from(established_at) + u128::from(BREACH_REACH) {"),
    ("touches: a renewed key is touched", AS, "!renewed(g, e_eff, b.end)", "true"),
    ("renewed: every generation is asked for one epoch before", AS, "let back: i128 = if g == 1 { 1 } else { 3 };", "let back: i128 = 1;"),
    ("renewed: every generation is asked for three epochs before", AS, "let back: i128 = if g == 1 { 1 } else { 3 };", "let back: i128 = 3;"),
    ("renewed: generation zero is a first generation", AS, "let back: i128 = if g == 1 { 1 } else { 3 };", "let back: i128 = if g <= 1 { 1 } else { 3 };"),
    ("renewed: the 300 seconds are not allowed for", AS, "asked_from > i128::from(end) + i128::from(BREACH_SKEW)", "asked_from > i128::from(end)"),
    ("renewed: asked exactly 300 seconds after the end renews", AS, "asked_from > i128::from(end) + i128::from(BREACH_SKEW)", "asked_from >= i128::from(end) + i128::from(BREACH_SKEW)"),
    ("score: a touched leg counts", AS, "let v_c = if view.touches(leg.centre_id, ar.established_at, leg.g, leg.e_eff) {", "let v_c = if false {"),
    ("score: the device's claim alone", AS, "eval(&leg.device_claim, trusted).min(eval(&leg.site_claim, trusted))", "eval(&leg.device_claim, trusted)"),
    ("score: the site's claim alone", AS, "eval(&leg.device_claim, trusted).min(eval(&leg.site_claim, trusted))", "eval(&leg.site_claim, trusted)"),
    ("score: the higher of the two claims", AS, "eval(&leg.device_claim, trusted).min(eval(&leg.site_claim, trusted))", "eval(&leg.device_claim, trusted).max(eval(&leg.site_claim, trusted))"),
    ("score: an operator is worth its worst centre", AS, "Some((_, v)) => *v = (*v).max(v_c),", "Some((_, v)) => *v = (*v).min(v_c),"),
    ("score: each centre is its own operator", AS, "match by_operator.iter_mut().find(|(known, _)| *known == o) {", "match by_operator.iter_mut().find(|_| false) {"),
    ("score: the best operator whatever the tolerance", AS, "values.get(usize::from(ar.tolerance))", "values.first()"),
    ("score: the values in rising order", AS, "values.sort_unstable_by(|a, b| b.cmp(a));", "values.sort_unstable();"),
    ("score: the exchange counts without the hybrid input", AS, "u8::from(ar.hybrid_flag == 1 && ar.kex_bit < 15", "u8::from(ar.kex_bit < 15"),
    ("score: the exchange counts untrusted", AS, "ar.kex_bit < 15 && trusted & (1u16 << ar.kex_bit) != 0);", "ar.kex_bit < 15);"),
    ("score: the exchange is not counted", AS, "a_centres.max(v_x)", "a_centres"),
    ("counts: with zero days nothing counts", AS, "if max_age_days == 0 {", "if false {"),
    ("counts: a record counts at the end of its last day", AS, "u128::from(now) < u128::from(ar.established_at)", "u128::from(now) <= u128::from(ar.established_at)"),
    ("counts: a day is an hour", AS, "u128::from(max_age_days) * 86_400", "u128::from(max_age_days) * 3_600"),
    ("stricter: F only when both are F", AS, "a.profile == PROFILE_F || b.profile == PROFILE_F", "a.profile == PROFILE_F && b.profile == PROFILE_F"),
    ("stricter: the larger age", AS, "(x, y) => x.min(y),", "(x, y) => x.max(y),"),
    ("stricter: zero days wins", AS, "(0, d) | (d, 0) => d,", "(0, _) | (_, 0) => 0,"),
    ("stricter: the smaller count of centres", AS, "a.min_centres.max(b.min_centres)", "a.min_centres.min(b.min_centres)"),
    ("stricter: F with one centre", AS, "let floor = if profile == PROFILE_F { 2 } else { 1 };", "let floor = 1;"),
    ("stricter: T needs two centres", AS, "let floor = if profile == PROFILE_F { 2 } else { 1 };", "let floor = 2;"),
    ("stricter: T with no centre", AS, "let floor = if profile == PROFILE_F { 2 } else { 1 };", "let floor = if profile == PROFILE_F { 2 } else { 0 };"),
    ("stricter: the floor stands for the count", AS, "a.min_centres.max(b.min_centres).max(floor);", "floor;"),
    ("stricter: the smaller tolerance", AS, "tolerance: a.tolerance.max(b.tolerance)", "tolerance: a.tolerance.min(b.tolerance)"),
    ("stricter: the smaller level", AS, "min_assurance: a.min_assurance.max(b.min_assurance)", "min_assurance: a.min_assurance.min(b.min_assurance)"),
    ("policy: the tolerance of F for both profiles", AS, "tolerance: if profile == PROFILE_F { self.tolerance_f } else { self.tolerance_t },", "tolerance: self.tolerance_f,"),
    ("policy: the tolerance of T for both profiles", AS, "tolerance: if profile == PROFILE_F { self.tolerance_f } else { self.tolerance_t },", "tolerance: self.tolerance_t,"),

    # ---------------------------------------------------------------- 6.10: the chain and the ticket key
    ("chain: the key does not step with the epoch", AC, "while key.e < en {", "while false {"),
    ("chain: the key stops one epoch short", AC, "while key.e < en {", "while key.e + 1 < en {"),
    ("chain: a scheduled change is not taken at its epoch", AC, "if self.scheduled.as_ref().is_some_and(|s| s.e_eff == next) {", "if false {"),
    ("chain: a change whose epoch has come is not taken", AC, "if self.scheduled.as_ref().is_some_and(|s| key.e >= s.e_eff) {", "if false {"),
    ("chain: the key of the epoch before is not kept", AC, "self.old = Some(OldKey { g: key.g, e: key.e, tk: kdf::ticket_key(&key.sc, key.g), e_eff: key.e_eff });", ""),
    ("chain: the old key outlives a change it does not come before", AC, "if self.old.as_ref().is_some_and(|o| o.e.checked_add(1) != Some(s.e_eff)) {", "if false {"),
    ("ticket key: the old key is kept after 900 seconds", AC, "if self.old.as_ref().is_some_and(|o| now >= (u64::from(o.e) + 1) * EPOCH + TICKET_KEY_OVERLAP) {", "if false {"),
    ("ticket key: the old key is kept at 900 seconds", AC, "if self.old.as_ref().is_some_and(|o| now >= (u64::from(o.e) + 1) * EPOCH + TICKET_KEY_OVERLAP) {", "if self.old.as_ref().is_some_and(|o| now > (u64::from(o.e) + 1) * EPOCH + TICKET_KEY_OVERLAP) {"),
    ("ticket key: the old key opens tickets for ever", [
        (AC, "if self.old.as_ref().is_some_and(|o| now >= (u64::from(o.e) + 1) * EPOCH + TICKET_KEY_OVERLAP) {", "if false {"),
        (AC, "        if now >= (u64::from(o.e) + 1) * EPOCH + TICKET_KEY_OVERLAP {", "        if false {"),
    ]),
    ("ticket key: the old key opens tickets at 900 seconds", [
        (AC, "if self.old.as_ref().is_some_and(|o| now >= (u64::from(o.e) + 1) * EPOCH + TICKET_KEY_OVERLAP) {", "if self.old.as_ref().is_some_and(|o| now > (u64::from(o.e) + 1) * EPOCH + TICKET_KEY_OVERLAP) {"),
        (AC, "        if now >= (u64::from(o.e) + 1) * EPOCH + TICKET_KEY_OVERLAP {", "        if now > (u64::from(o.e) + 1) * EPOCH + TICKET_KEY_OVERLAP {"),
    ]),
    ("ticket key: the current key for any generation", AC, ".filter(|k| k.g == g && k.e == e)", ".filter(|k| k.e == e)"),
    ("ticket key: the current key for any epoch", AC, ".filter(|k| k.g == g && k.e == e)", ".filter(|k| k.g == g)"),
    ("ticket key: the old key for any epoch", AC, ".filter(|o| o.g == g && o.e == e)?", ".filter(|o| o.g == g)?"),
    ("signing: an online key before its span", AC, "k.not_before <= now && now <= k.not_after", "now <= k.not_after"),
    ("signing: an online key after its span", AC, "k.not_before <= now && now <= k.not_after", "k.not_before <= now"),
    ("signing: not at the first second of the span", AC, "k.not_before <= now && now <= k.not_after", "k.not_before < now && now <= k.not_after"),
    ("signing: not at the last second of the span", AC, "k.not_before <= now && now <= k.not_after", "k.not_before <= now && now < k.not_after"),

    # ---------------------------------------------------------------- 6.10: components and activation
    ("component: the request is not kept", AC, "leg.asking.push(Asking { request: request.clone(), sent_at: now });", ""),
    # 6.10, "When it was asked for" (`overtaken`): one time for a centre, in four forms.
    ("component: it was asked for at the time of the newest request", AC, "let asked_at = leg.asking.remove(at).sent_at;", "let asked_at = leg.asking.last().map_or(now, |a| a.sent_at);\n            leg.asking.remove(at);"),
    ("component: a later request moves the time of an earlier one", AC, "leg.asking.push(Asking { request: request.clone(), sent_at: now });", "leg.asking.iter_mut().for_each(|a| a.sent_at = now);\n            leg.asking.push(Asking { request: request.clone(), sent_at: now });"),
    ("component: a later request takes the place of an earlier one", AC, "leg.asking.push(Asking { request: request.clone(), sent_at: now });", "leg.asking.clear();\n            leg.asking.push(Asking { request: request.clone(), sent_at: now });"),
    ("component: a reply answers whichever request is held", AC, "leg.asking.iter().position(|a| a.request == request)", "leg.asking.iter().position(|_| true)"),
    ("component: every request goes when one is answered", AC, "let asked_at = leg.asking.remove(at).sent_at;", "let asked_at = leg.asking.remove(at).sent_at;\n            leg.asking.clear();"),
    ("component: the newest request is resent as the oldest", AC, "Some(self.legs.get(&centre_id)?.asking.last()?.request.clone())", "Some(self.legs.get(&centre_id)?.asking.first()?.request.clone())"),
    ("forget: only the newest request is forgotten", AC, "s.legs.get_mut(&centre_id).ok_or(Refused::NoCentre)?.asking.clear();", "s.legs.get_mut(&centre_id).ok_or(Refused::NoCentre)?.asking.pop();"),
    ("component: one that came over TLS is dated when it came", AC, "path::TLS, HOP_OTHER, kex, asked_at, now).map(", "path::TLS, HOP_OTHER, kex, now, now).map("),
    ("component: one that came over TLS is recorded as relayed", AC, "path::TLS, HOP_OTHER, kex, asked_at, now).map(", "path::RELAY, HOP_OTHER, kex, asked_at, now).map("),
    ("component: the request stays after its reply", AC, "let asked_at = leg.asking.remove(at).sent_at;", "let asked_at = leg.asking[at].sent_at;"),
    # 6.10 as the eleventh review left it (`held_request`): one request for one reply, and none while one is held.
    ("component: a request stays when its component is refused", AC, "Ok(leg.take(reply.component_id.0, Zeroizing::new(reply.sk.0), path::TLS, HOP_OTHER, kex, asked_at, now).map(|()| reply.component_id.0))",
     "leg.take(reply.component_id.0, Zeroizing::new(reply.sk.0), path::TLS, HOP_OTHER, kex, asked_at, now)?;\n            Ok(Ok(reply.component_id.0))"),
    # 6.10 as commit b23d1e9 decided it: "A reply that comes while the site holds a component or waits is refused, and its request is dropped as any is."
    ("component: a reply refused while one is held or waited on keeps its request", AC, "                return Ok(Err(Refused::ComponentHeld));", "                return Err(Refused::ComponentHeld);"),
    ("component: a reply while one is held or waited on is taken", AC, "            if leg.held(&site_id, now)? {\n                return Ok(Err(Refused::ComponentHeld));", "            if leg.held(&site_id, now)? && false {\n                return Ok(Err(Refused::ComponentHeld));"),
    ("held: a change that has come is still waited on", AC, "        self.step(site_id, now)?;\n        Ok(self.pending.is_some() || self.scheduled.is_some())", "        let _ = (site_id, now);\n        Ok(self.pending.is_some() || self.scheduled.is_some())"),
    ("held: a component in hand does not hold", AC, "Ok(self.pending.is_some() || self.scheduled.is_some())", "Ok(self.scheduled.is_some())"),
    ("held: a change that is waited on does not hold", AC, "Ok(self.pending.is_some() || self.scheduled.is_some())", "Ok(self.pending.is_some())"),
    ("component: it is dated when it was asked for", AC, "asked_at, came_at: now, requests: Vec::new() });", "asked_at, came_at: asked_at, requests: Vec::new() });"),
    ("activate: a second request in the same epoch", AC, "[first] if e > first.e => {}", "[_] => {}"),
    ("activate: a third request", AC, "[first] if e > first.e => {}", "[first] if e > first.e => {}\n                [_, second] if e > second.e => {}"),
    ("activate: no site_auth under the chain key", AC, "req.site_auth = Bytes(kdf::site_auth(&k.sc, &req.before_site_auth()));", ""),
    ("activate: m is not kept", AC, "m = Some(kdf::site_mix(&k.sc, &p.component_id));", ""),
    ("activate: the request is not kept", AC, "p.requests.push(Built { bytes: bytes.clone(), e, m });", ""),
    ("activate: tag2 is not checked", AC, ".find(|b| ct_eq(&resp.tag2.0, &kdf::act2(&ak, &transcript(b))))", ".find(|_| true)"),
    ("activate: tag2 is checked against the first request alone", AC, "let hit = p.requests.iter().find(", "let hit = p.requests.iter().take(1).find("),
    ("activate: a first key from any epoch", AC, "None => e_eff == e || Some(e_eff) == e.checked_sub(1),", "None => true,"),
    ("activate: a first key from the request's epoch alone", AC, "None => e_eff == e || Some(e_eff) == e.checked_sub(1),", "None => e_eff == e,"),
    ("activate: a first key from the epoch before alone", AC, "None => e_eff == e || Some(e_eff) == e.checked_sub(1),", "None => Some(e_eff) == e.checked_sub(1),"),
    ("activate: a later key from any epoch", AC, "Some(_) => Some(e_eff) == e.checked_add(2) || Some(e_eff) == e.checked_add(1),", "Some(_) => true,"),
    ("activate: a later key two epochs on alone", AC, "Some(_) => Some(e_eff) == e.checked_add(2) || Some(e_eff) == e.checked_add(1),", "Some(_) => Some(e_eff) == e.checked_add(2),"),
    ("activate: a later key one epoch on alone", AC, "Some(_) => Some(e_eff) == e.checked_add(2) || Some(e_eff) == e.checked_add(1),", "Some(_) => Some(e_eff) == e.checked_add(1),"),
    ("activate: a first key of any generation", AC, "None => Some(1),", "None => Some(g),"),
    ("activate: a later key of any generation", AC, "Some(k) => k.g.checked_add(1),", "Some(_) => Some(g),"),
    ("activate: the first chain key is dated by the request", AC, "leg.key = Some(Chain { g, e: e_eff, sc: kdf::site_chain_first(&p.sk, &t), e_eff });", "leg.key = Some(Chain { g, e, sc: kdf::site_chain_first(&p.sk, &t), e_eff });"),
    ("activate: the record is not kept", AC, "leg.records.push(resp.record.to_bytes_unchecked());", ""),
    ("activate: the centre's claim is not kept", AC, "leg.claim = [resp.claim.level, resp.claim.lineages, (resp.claim.kex_alts >> 8) as u8, resp.claim.kex_alts as u8];", ""),
    ("activate: the component stays in hand", AC, "            leg.pending = None;\n            leg.step(&site_id, now)?;\n", "            leg.step(&site_id, now)?;\n"),
    ("activate: the chain is not brought to the clock", AC, "            leg.pending = None;\n            leg.step(&site_id, now)?;\n", "            leg.pending = None;\n"),
    ("give up: an entry under another key is read as the site's", AC, "let out = if entry.identity_hash.0 != self.identity_hash {", "let out = if false {"),
    ("give up: the component in hand is discarded", AC, "} else if entry.component_id.0 == p.component_id {", "} else if false {"),
    ("give up: any other component discards", AC, "} else if entry.g == leg.confirmed() {", "} else if true {"),
    ("give up: nothing discards", AC, "} else if entry.g == leg.confirmed() {", "} else if false {"),
    ("give up: absence is not told", AC, "if entry.is_empty() {", "if false {"),
    ("give up: the component is kept", AC, "            s.legs.get_mut(&centre_id).ok_or(Refused::NoCentre)?.pending = None;\n            Ok(out)", "            Ok(out)"),
    ("give up: on an entry read under a manifest before", AC, "self.reader.centres.get(&centre_id).filter(|c| c.held).ok_or(Refused::NoEntry)?;", "self.reader.centres.get(&centre_id).ok_or(Refused::NoEntry)?;"),

    # ---------------------------------------------------------------- 7.5: first contact
    ("store: spent tickets are kept for ever", CO, "self.replay.retain(|_, until| *until > now);", ""),
    ("store: a spent ticket is kept one second more", CO, "self.replay.retain(|_, until| *until > now);", "self.replay.retain(|_, until| *until >= now);"),
    ("store: responses are kept for ever", CO, "self.responses.retain(|_, (until, _)| *until > now);", ""),
    ("store: a pending pairing is kept after 24 hours", CO, ".filter(|(_, p)| !p.active && now >= p.created_at.saturating_add(PENDING_PAIRING))", ".filter(|_| false)"),
    ("store: an active pairing is deleted after 24 hours", CO, ".filter(|(_, p)| !p.active && now >= p.created_at.saturating_add(PENDING_PAIRING))", ".filter(|(_, p)| now >= p.created_at.saturating_add(PENDING_PAIRING))"),
    ("store: a pending pairing is kept at 24 hours", CO, ".filter(|(_, p)| !p.active && now >= p.created_at.saturating_add(PENDING_PAIRING))", ".filter(|(_, p)| !p.active && now > p.created_at.saturating_add(PENDING_PAIRING))"),
    ("tick: nothing is stored", CO, "Ok(Step { store: (after != before).then_some(after), out: () })", "Ok(Step { store: None, out: () })"),
    ("step 2: the bit of symmetric-only mode for both", CO, "let bit = if fc.mode == mode::HYBRID { 2 } else { 1 };", "let bit = 1;"),
    ("step 2: the bit of hybrid mode for both", CO, "let bit = if fc.mode == mode::HYBRID { 2 } else { 1 };", "let bit = 2;"),
    ("step 3: tickets in any order", CO, "a.centre_id >= b.centre_id", "a.centre_id == b.centre_id"),
    ("step 4: established_at is the latest ticket", CO, "established_at = established_at.min(body.issued_at);", "established_at = if established_at == u64::MAX { body.issued_at } else { established_at.max(body.issued_at) };"),
    ("step 5: the stores are kept until the earliest expiry", CO, "latest_expiry = latest_expiry.max(body.expires_at);", "latest_expiry = if latest_expiry == 0 { body.expires_at } else { latest_expiry.min(body.expires_at) };"),
    ("step 5: the stores are kept until expiry and no longer", CO, "keep_until: latest_expiry.saturating_add(STORE_AFTER_EXPIRY)", "keep_until: latest_expiry"),
    ("step 7: the device's claim stands for the site's", CO, "site_claim: body.site_claim.clone() });", "site_claim: body.device_claim.clone() });"),
    ("step 7: the site's claim stands for the device's", CO, "device_claim: body.device_claim.clone(), site_claim", "device_claim: body.site_claim.clone(), site_claim"),
    ("step 7: E_eff is the ticket's epoch", CO, "legs.push(ArLeg { centre_id: t.centre_id, g: t.g, e: t.e, e_eff,", "legs.push(ArLeg { centre_id: t.centre_id, g: t.g, e: t.e, e_eff: t.e,"),
    ("step 7: the site's policy alone", CO, "([0; 16], stricter(config.policy.under(fc.profile), device))", "([0; 16], config.policy.under(fc.profile))"),
    ("step 7: the device's policy alone", CO, "([0; 16], stricter(config.policy.under(fc.profile), device))", "([0; 16], device)"),
    ("refresh: the pairing's policy is not counted", CO, "let two = stricter(pairing.policy, device);", "let two = device;"),
    ("refresh: the device's policy is not counted", CO, "let two = stricter(pairing.policy, device);", "let two = pairing.policy;"),
    ("refresh: the site's present policy is not counted", CO, "(*pairing_id, stricter(two, config.policy.under(two.profile)))", "(*pairing_id, two)"),
    ("step 1: a repeat is processed again", CO, "self.responses.get(&hash).filter(|(until, _)| *until > now)", "self.responses.get(&hash).filter(|_| false)"),
    ("step 1: a stored response is given after its time", CO, "self.responses.get(&hash).filter(|(until, _)| *until > now)", "self.responses.get(&hash)"),
    ("first contact: the chain keys are not brought to the clock", CO, "            s.step_legs(now)?;\n            s.prune(now);\n            let fc = FirstContact::decode(bytes)?;", "            s.prune(now);\n            let fc = FirstContact::decode(bytes)?;"),
    ("first contact: the stores are not pruned", CO, "            s.step_legs(now)?;\n            s.prune(now);\n            let fc = FirstContact::decode(bytes)?;", "            s.step_legs(now)?;\n            let fc = FirstContact::decode(bytes)?;"),
    ("step 8: the limit counts active pairings", CO, "s.pairings.values().filter(|p| !p.active).count()", "s.pairings.values().count()"),
    ("step 8: the record names no pairing", CO, "            record.pairing_id = Bytes(pairing_id);\n", ""),
    ("step 9: the tickets are not reserved", CO, "                s.replay.insert(t, adm.keep_until);\n", "                let _ = t;\n"),
    ("step 9: the response is not stored", CO, "s.responses.insert(hash, (adm.keep_until, out.clone()));", ""),
    ("step 9: the pairing starts active", CO, "pk, active: false, policy: adm.policy", "pk, active: true, policy: adm.policy"),
    ("step 9: the pairing starts at generation 1", CO, "Pairing { mode: fc.mode, gen: 0, pk,", "Pairing { mode: fc.mode, gen: 1, pk,"),

    # ---------------------------------------------------------------- 8.2: sessions
    ("session: one in use lasts for ever", PA, "age >= SESSION_LIFE || (!self.used && age >= SESSION_UNUSED)", "(!self.used && age >= SESSION_UNUSED)"),
    ("session: one nobody used lasts 24 hours", PA, "age >= SESSION_LIFE || (!self.used && age >= SESSION_UNUSED)", "age >= SESSION_LIFE"),
    ("session: one in use ends after 30 seconds", PA, "age >= SESSION_LIFE || (!self.used && age >= SESSION_UNUSED)", "age >= SESSION_LIFE || age >= SESSION_UNUSED"),
    ("session: it lasts 24 hours and a second", PA, "age >= SESSION_LIFE || (!self.used && age >= SESSION_UNUSED)", "age > SESSION_LIFE || (!self.used && age >= SESSION_UNUSED)"),
    ("session: unused, it lasts 30 seconds and one more", PA, "age >= SESSION_LIFE || (!self.used && age >= SESSION_UNUSED)", "age >= SESSION_LIFE || (!self.used && age > SESSION_UNUSED)"),
    ("session: sessions past their time count against the sixteen", PA, "        self.sweep(now);\n", ""),
    ("session: a record on one past its time", PA, "if s.gone(now) || !alive {", "if !alive {"),
    ("session: a record on one whose pairing has lapsed", PA, "if s.gone(now) || !alive {", "if s.gone(now) {"),
    ("session: one past its time is refused and kept", PA, "if s.gone(now) || !alive {\n            self.map.remove(&sess_id);\n", "if s.gone(now) || !alive {\n"),
    ("session: the first record does not make the pairing active", PA, "                p.active = true;\n", ""),
    ("session: the pairing made active is not stored", PA, "                activated = true;\n                changed = true;\n", "                activated = true;\n"),
    ("session: the day of use is not kept", PA, "                p.used_day = day(now);\n", ""),
    ("session: a record is taken twice", PA, "            s.recv += 1;\n", ""),
    ("session: a record does not mark the session used", PA, "            s.used = true;\n", ""),
    ("session: a close record leaves the session open", PA, "                self.map.remove(&sess_id);\n                Outcome::Close", "                Outcome::Close"),
    ("session: the site's close leaves the session open", PA, "        let record = self.seal(sess_id, &RecordContent::Close)?;\n        self.map.remove(sess_id);\n", "        let record = self.seal(sess_id, &RecordContent::Close)?;\n"),
    ("session: the site sends two records under one number", PA, "        s.sent += 1;\n", ""),
    ("session: data is sent on one past its time", PA, "if self.map.get(sess_id).is_none_or(|s| s.gone(now)) {", "if self.map.get(sess_id).is_none() {"),
    ("session: an active pairing lapses after 24 hours", PA, "    !p.active && now >= p.created_at.saturating_add(PENDING_PAIRING)\n", "    now >= p.created_at.saturating_add(PENDING_PAIRING)\n"),
    ("session: a pending pairing never lapses", PA, "    !p.active && now >= p.created_at.saturating_add(PENDING_PAIRING)\n", "    false\n"),
    ("session: a pending pairing lasts 24 hours and a second", PA, "    !p.active && now >= p.created_at.saturating_add(PENDING_PAIRING)\n", "    !p.active && now > p.created_at.saturating_add(PENDING_PAIRING)\n"),

    # ---------------------------------------------------------------- 8.3, 8.4: advance and refresh
    ("advance: any base moves the key", PA, ".filter(|p| p.gen == base).and_then(|p| {", ".and_then(|p| {"),
    ("advance: a base behind moves the key", PA, ".filter(|p| p.gen == base).and_then(|p| {", ".filter(|p| p.gen >= base).and_then(|p| {"),
    ("advance: the new key is not stored", PA, "                    site.pairing_put(pairing_id, next);\n                    changed = true;\n", "                    site.pairing_put(pairing_id, next);\n"),
    ("advance: it is not answered", PA, "let reply = match (answered, site.pairings.get(&pairing_id)) {", "let reply = match (false, site.pairings.get(&pairing_id)) {"),
    ("advance: a data record is answered with the state", PA, "let reply = match (answered, site.pairings.get(&pairing_id)) {", "let reply = match (true, site.pairings.get(&pairing_id)) {"),
    ("refresh: the tickets are not reserved", PA, "                        next.replay.insert(t, adm.keep_until);\n", "                        let _ = t;\n"),
    ("refresh: the record is not appended", PA, "                    history.push(ar);\n", ""),
    ("refresh: the policy stays the old one", PA, "Pairing { gen, pk, policy: adm.policy, history, ..p }", "Pairing { gen, pk, history, ..p }"),
    ("refresh: the new key is not stored", PA, "                    *site = next;\n                    changed = true;\n", "                    *site = next;\n"),
    ("refresh: the chain keys are not brought to the clock", PA, "                    next.step_legs(now)?;\n", ""),
    ("refresh: ar_hash is not compared", PA, "if !ct_eq(&kdf::half_hash(&ar), &adm.inner.ar_hash.0) {", "if false {"),

    # ---------------------------------------------------------------- 8.6, 8.8, 9.5: keys, deletion, the level
    ("level: records past max_age_days count", PA, ".filter(|ar| counts(ar, p.policy.max_age_days, now))", ""),
    ("level: the worst record", PA, ".map(|ar| score(&ar, &self.view)).max();", ".map(|ar| score(&ar, &self.view)).min();"),
    ("level: a pairing at its minimum is unprotected", PA, "Some(self.assurance(pairing_id, now)? >= p.policy.min_assurance)", "Some(self.assurance(pairing_id, now)? > p.policy.min_assurance)"),
    ("delete: unused for 400 days exactly", PA, "today > u64::from(p.used_day) + PAIRING_UNUSED_DAYS", "today >= u64::from(p.used_day) + PAIRING_UNUSED_DAYS"),
    ("delete: every pairing is unused", PA, "today > u64::from(p.used_day) + PAIRING_UNUSED_DAYS", "true"),
    ("delete: the unused pairings are named and kept", PA, "                s.pairing_drop(id);\n", ""),
    ("delete: all are counted and kept", PA, "            s.pairings.clear();\n", ""),
    ("sid: the key left behind still names the pairing", ST, "            self.sids.remove(&kdf::sid(&old.pk));\n        }\n        self.sids.insert(kdf::sid(&p.pk), pairing_id);", "        }\n        self.sids.insert(kdf::sid(&p.pk), pairing_id);"),
    ("commit: nothing is stored", ST, "Ok(crate::Step { store: Some(store), out })", "Ok(crate::Step { store: None, out })"),

    # ---------------------------------------------------------------- 10.3: the reader
    ("threshold: a signature that does not verify is counted", RD, ".is_some_and(|k| layer5::verify(k, message, &s.signature.0).is_ok())).count();", ".is_some()).count();"),
    ("threshold: one below is enough", RD, "threshold >= 1 && good >= usize::from(threshold)", "threshold >= 1 && good + 1 >= usize::from(threshold)"),
    ("proof: the site may be the first of two neighbours", RD, "(a.leaf.registry, a.leaf.key.0) < key && key < (b.leaf.registry, b.leaf.key.0);", "(a.leaf.registry, a.leaf.key.0) <= key && key < (b.leaf.registry, b.leaf.key.0);"),
    ("proof: the site may be the second of two neighbours", RD, "(a.leaf.registry, a.leaf.key.0) < key && key < (b.leaf.registry, b.leaf.key.0);", "(a.leaf.registry, a.leaf.key.0) < key && key <= (b.leaf.registry, b.leaf.key.0);"),
    # 10.3, where a reader begins. The two halves of the refusal are among the guards read from the sources.
    ("pin: a manifest numbered 0 that names none begins a reader", RD, "(m.version != 1 && m.prev.is_zero())", "(m.version > 1 && m.prev.is_zero())"),
    ("pin: no manifest numbered above 1 begins a reader", RD, "(m.version != 1 && m.prev.is_zero())", "m.version != 1"),
    ("pin: only a manifest that names none begins a reader", RD, "(m.version == 1 && !m.prev.is_zero())", "!m.prev.is_zero()"),
    ("manifest: a twin with no threshold is told", RD, "Some((threshold, keys)) if threshold_met(*threshold, keys, &msg.manifest.signed_message(), &msg.signatures) => self.commit(|s| {", "Some(_) => self.commit(|s| {"),
    ("manifest: the twin is not noted", RD, "s.reader.twice_manifest = Some(held.version);", ""),
    ("manifest: the keys before are not kept", RD, "s.reader.before = Some((held.threshold, gov_keys(&held)));", ""),
    ("manifest: the snapshots are kept under a new manifest", RD, "for c in s.reader.centres.values_mut() {\n                c.held = false;\n", "for c in s.reader.centres.values_mut() {\n"),
    ("manifest: who runs each centre is not read from it", RD, "            s.view_from_manifest(&msg.manifest);\n            Ok(Taken::New)", "            Ok(Taken::New)"),
    ("manifest: a suspended centre is still used", RD, "m.centres.iter().filter(|c| c.status != 1).map(|c| c.centre_id).collect();", "m.centres.iter().filter(|_| false).map(|c| c.centre_id).collect();"),
    ("manifest: a centre with two histories is still used", RD, "stopped.extend(self.reader.centres.iter().filter(|(_, c)| c.evidence.is_some()).map(|(id, _)| *id));", ""),
    ("table: nothing is trusted before the first", AS, "kex_trusted: 1 << 1, flags: 0", "kex_trusted: 0, flags: 0"),
    ("table: every exchange is trusted before the first", AS, "kex_trusted: 1 << 1, flags: 0", "kex_trusted: 0x7FFF, flags: 0"),
    ("table: a snapshot that names table 0 is held to a hash of zero bytes", RD, "if table.as_ref().is_some_and(|t| snap.policy_version == t.version && snap.policy_hash.0 != t.hash()) {", "if snap.policy_version == table.as_ref().map_or(0, |t| t.version) && snap.policy_hash.0 != table.as_ref().map_or([0u8; 64], |t| t.hash()) {"),
    ("table: the hash of the same number is not compared", RD, "if table.as_ref().is_some_and(|t| snap.policy_version == t.version && snap.policy_hash.0 != t.hash()) {", "if false {"),
    ("table: the hash is compared whatever number the snapshot names", RD, "if table.as_ref().is_some_and(|t| snap.policy_version == t.version && snap.policy_hash.0 != t.hash()) {", "if table.as_ref().is_some_and(|t| snap.policy_hash.0 != t.hash()) {"),
    ("manifest: a centre with two histories is read again under the next", RD, "            for c in s.reader.centres.values_mut() {\n                c.held = false;\n", "            for c in s.reader.centres.values_mut() {\n                c.evidence = None;\n                c.held = false;\n"),
    ("snapshot: one that names another hash for the manifest is no proof", RD, "            if same_number || other_parent {", "            if (same_number || other_parent) && (snap.manifest_version != manifest.version || snap.manifest_hash.0 == manifest.hash()) {"),
    ("certificate: in date a second after its end", RD, "now.saturating_add(SKEW) >= cert.not_before && now <= cert.not_after", "now.saturating_add(SKEW) >= cert.not_before && now <= cert.not_after.saturating_add(1)"),
    ("certificate: out of date in its last second", RD, "now.saturating_add(SKEW) >= cert.not_before && now <= cert.not_after", "now.saturating_add(SKEW) >= cert.not_before && now < cert.not_after"),
    ("certificate: in date 301 seconds before its start", RD, "now.saturating_add(SKEW) >= cert.not_before && now <= cert.not_after", "now.saturating_add(SKEW + 1) >= cert.not_before && now <= cert.not_after"),
    ("certificate: out of date 300 seconds before its start", RD, "now.saturating_add(SKEW) >= cert.not_before && now <= cert.not_after", "now.saturating_add(SKEW) > cert.not_before && now <= cert.not_after"),
    ("record: a certificate held that has ended is brought on", RD, "!have.contains(&cert_id) && Self::in_date(&cert, now) {", "!have.contains(&cert_id) {"),
    ("table: a twin is not told", RD, "if held.is_some() && msg.table.version == held_version {", "if false {"),
    ("table: the twin is not noted", RD, "s.reader.twice_table = Some(held_version);", ""),
    ("table: its number is not taken", RD, "s.view.policy_version = msg.table.version;", ""),
    ("table: its trusted exchanges are not taken", RD, "s.view.kex_trusted = msg.table.kex_trusted;", ""),
    ("table: its flags are not taken", RD, "s.view.flags = msg.table.flags;", ""),
    ("table: its breach intervals are not taken", RD, "s.view.breaches = msg.table.rows.iter().map(|r| Breach { centre_id: r.centre_id, start: r.start, end: r.end }).collect();", ""),
    ("table: it is not kept", RD, "            s.reader.table = Some(bytes);\n", ""),
    ("snapshot: of a centre that is not active", RD, ".find(|c| c.centre_id == snap.centre_id && c.status == 1)", ".find(|c| c.centre_id == snap.centre_id)"),
    ("snapshot: the centre's signature is not verified", RD, "        layer5::verify(&centre.key.0, &snap.signed_message(), &signature.0).map_err(|_| Refused::SnapshotSignature)?;\n", ""),
    ("snapshot: two under one number are not proof", RD, "let same_number = snap.seq == top.seq && bytes != a.snapshot;", "let same_number = false;"),
    ("snapshot: the same one again is proof", RD, "let same_number = snap.seq == top.seq && bytes != a.snapshot;", "let same_number = snap.seq == top.seq;"),
    ("snapshot: another parent is not proof", RD, "let other_parent = top.seq.checked_add(1) == Some(snap.seq) && snap.prev.0 != top.hash();", "let other_parent = false;"),
    ("snapshot: any later one with another parent is proof", RD, "let other_parent = top.seq.checked_add(1) == Some(snap.seq) && snap.prev.0 != top.hash();", "let other_parent = top.seq < snap.seq && snap.prev.0 != top.hash();"),
    ("snapshot: a centre with two histories is still read", RD, "c.evidence = Some(pair);\n                    c.held = false;\n", "c.evidence = Some(pair);\n"),
    ("snapshot: a centre with two histories still gives tickets", RD, "                    s.view_from_manifest(&manifest);\n                    Ok(Taken::Evidence)", "                    Ok(Taken::Evidence)"),
    ("snapshot: a witness signature that does not verify is counted", RD, "w.witness_id == s.witness_id && layer5::verify(&w.key.0, &witness_message, &s.signature.0).is_ok())).count();", "w.witness_id == s.witness_id)).count();"),
    ("snapshot: one below the quorum is enough", RD, "signed >= usize::from(manifest.quorum);", "signed + 1 >= usize::from(manifest.quorum);"),
    ("snapshot: witnesses are counted under the manifest it names", RD, "let witness_message = snap.witness_message(&manifest.hash());", "let witness_message = snap.witness_message(&snap.manifest_hash.0);"),
    ("snapshot: a quorum seen once is forgotten", RD, "c.witnessed = witnessed || (again && c.witnessed);", "c.witnessed = witnessed;"),
    ("snapshot: a quorum is carried to the next snapshot", RD, "c.witnessed = witnessed || (again && c.witnessed);", "c.witnessed = witnessed || c.witnessed;"),
    ("snapshot: the entry is kept under a new snapshot", RD, "if !again {", "if false {"),
    ("snapshot: the entry is dropped when the same one comes again", RD, "if !again {", "if true {"),
    ("answer: under a snapshot of a manifest before", RD, "self.reader.centres.get(&answer.centre_id).filter(|c| c.held).ok_or(Refused::AnswerSnapshot)?;", "self.reader.centres.get(&answer.centre_id).ok_or(Refused::AnswerSnapshot)?;"),
    ("answer: an answer that says 0 is not held to the proof", RD, "if (answer.present == 1) != proved.is_some() {", "if answer.present == 1 && proved.is_none() {"),
    ("answer: an answer that says 1 is not held to the proof", RD, "if (answer.present == 1) != proved.is_some() {", "if answer.present != 1 && proved.is_some() {"),
    ("answer: the entry is not kept", RD, "s.reader.centres.entry(answer.centre_id).or_default().entry = Some(entry);", ""),

    # ---------------------------------------------------------------- 10.7, 10.8: alerts, the record, online keys
    ("alert: two histories are not told", RD, "            if c.evidence.is_some() {\n                out.push(Alert::TwoHistories { centre_id });", "            if false {\n                out.push(Alert::TwoHistories { centre_id });"),
    ("alert: absence is not told", RD, "Some(Ok(None)) => out.push(Alert::Absent { centre_id }),", "Some(Ok(None)) => {}"),
    ("alert: another identity key is not told", RD, "                    if e.identity_hash.0 != self.identity_hash {\n                        out.push(Alert::OtherIdentity", "                    if false {\n                        out.push(Alert::OtherIdentity"),
    ("alert: an announcement is not told", RD, "                    if !e.pending.is_zero() {\n                        out.push(Alert::Announced", "                    if false {\n                        out.push(Alert::Announced"),
    ("alert: a suspended entry is not told", RD, "if e.status != 1 {", "if false {"),
    ("alert: a centre not read is not told", RD, "if !read {", "if false {"),
    ("alert: an entry is in date for ever", RD, ".is_some_and(|s| now <= s.time.saturating_add(SNAPSHOT_AGE));", ".is_some();"),
    ("alert: an entry is out of date at 24 hours", RD, ".is_some_and(|s| now <= s.time.saturating_add(SNAPSHOT_AGE));", ".is_some_and(|s| now < s.time.saturating_add(SNAPSHOT_AGE));"),
    ("alert: a centre with a snapshot and no entry counts as read", RD, ".filter(|c| c.held && c.entry.is_some())", ".filter(|c| c.held)"),
    ("record: a twin is not told", RD, "if rec.version == config.record_version && self.held.is_some() {", "if false {"),
    ("record: the twin is not noted", RD, "s.reader.twice_record = Some(rec.version);", ""),
    ("record: its signature is not verified", RD, "        layer5::verify(&self.identity, &rec.signed_message(), &msg.signature.0).map_err(|_| Refused::RecordSignature)?;\n", ""),
    ("record: a listed certificate is not checked", RD, "            self.check_cert(cert, &listed)?;\n", ""),
    ("record: a certificate it does not list is checked", RD, "if !listed.contains(&cert_id) || have.contains(&cert_id) {", "if have.contains(&cert_id) {"),
    ("record: its policy is not taken", RD, "            s.config = Some(config);\n", ""),
    ("record: an online key it no longer lists stays", RD, "s.online.retain(|k| listed.contains(&k.cert_id));", ""),
    ("certificate: its signature is not verified", RD, "        layer5::verify(&self.identity, &cert.signed_message(), &cert.signature.0).map_err(|_| Refused::CertSignature)?;\n", ""),
    ("online key: it is not matched to its certificate", RD, "        pq::verify(cert.sig_alg, &cert.online_key.0, probe, &signature).map_err(|_| Refused::OnlineKeyMatch)?;\n", ""),
    ("online key: its certificate is not kept", RD, "                    h.certs.push(certificate.to_vec());\n", ""),
    ("registration: it says it announces a key", RD, "SiteRegistration { purpose: 1, signed }", "SiteRegistration { purpose: 2, signed }"),
    ("witness read: a signature that does not verify counts", RD, "s.witness_id == witness_id && layer5::verify(&witness.key.0, &message, &s.signature.0).is_ok());", "s.witness_id == witness_id);"),
    ("witness read: the signature of any witness of the roster counts", RD, "s.witness_id == witness_id && layer5::verify(&witness.key.0, &message, &s.signature.0).is_ok());",
     "manifest.witnesses.iter().any(|w| w.witness_id == s.witness_id && layer5::verify(&w.key.0, &message, &s.signature.0).is_ok()));"),
    ("witness read: a signature under the manifest the snapshot names counts", RD, "let message = snap.witness_message(&manifest.hash());", "let message = snap.witness_message(&snap.manifest_hash.0);"),
    ("witness read: the first witness of the roster stands for any", RD, "manifest.witnesses.iter().find(|w| w.witness_id == witness_id).ok_or(Refused::WitnessUnknown)?;", "manifest.witnesses.first().ok_or(Refused::WitnessUnknown)?;"),
    ("witness read: the reading is not kept", RD, "s.reader.readings.insert((centre_id, witness_id), Reading { seq: snap.seq, time: snap.time, entry });", "let _ = &entry;"),
    ("witness read: it is kept as a reading at every witness", RD, "s.reader.readings.insert((centre_id, witness_id), Reading { seq: snap.seq, time: snap.time, entry });",
     "for w in &manifest.witnesses {\n                s.reader.readings.insert((centre_id, w.witness_id), Reading { seq: snap.seq, time: snap.time, entry: entry.clone() });\n            }"),
    ("witness read: the view names the number of the reading before", RD, "let view = WitnessView { witness_id, centre_id, seq: snap.seq, time: snap.time, entry: entry_of(&entry)? };",
     "let view = WitnessView { witness_id, centre_id, seq: self.reader.readings.get(&(centre_id, witness_id)).map_or(snap.seq, |r| r.seq), time: snap.time, entry: entry_of(&entry)? };"),
    ("manifest: the readings at witnesses are kept under a new manifest", RD, "            s.reader.readings.clear();\n", ""),
    ("alert: a witness not read is not told", RD, "None if owed.contains(&centre_id) => out.push(Alert::WitnessUnread { centre_id, witness_id }),", "None if owed.contains(&centre_id) => {}"),
    ("alert: a witness is owed a reading where the site has no key", RD, "None if owed.contains(&centre_id) => out.push(Alert::WitnessUnread { centre_id, witness_id }),", "None => out.push(Alert::WitnessUnread { centre_id, witness_id }),"),
    ("alert: a component in hand owes no reading", RD, "let owed: Vec<u16> = self.legs.iter().filter(|(_, l)| l.key.is_some() || l.pending.is_some())", "let owed: Vec<u16> = self.legs.iter().filter(|(_, l)| l.key.is_some())"),
    ("alert: a key owes no reading", RD, "let owed: Vec<u16> = self.legs.iter().filter(|(_, l)| l.key.is_some() || l.pending.is_some())", "let owed: Vec<u16> = self.legs.iter().filter(|(_, l)| l.pending.is_some())"),
    ("alert: what a witness serves is told only where the site has a key", RD, "            centres.extend(self.reader.readings.keys().map(|(centre_id, _)| *centre_id));\n", ""),
    ("alert: an announcement at a witness is not told", RD, "                            if !e.pending.is_zero() {\n                                out.push(Alert::WitnessAnnounced", "                            if false {\n                                out.push(Alert::WitnessAnnounced"),
    ("alert: an announcement at a witness is told without its date", RD, "out.push(Alert::WitnessAnnounced { centre_id, witness_id, pending: e.pending.0, pending_from: e.pending_from });", "out.push(Alert::WitnessAnnounced { centre_id, witness_id, pending: e.pending.0, pending_from: 0 });"),
    ("alert: an announcement at a witness is told without its key", RD, "out.push(Alert::WitnessAnnounced { centre_id, witness_id, pending: e.pending.0, pending_from: e.pending_from });", "out.push(Alert::WitnessAnnounced { centre_id, witness_id, pending: [0; 32], pending_from: e.pending_from });"),
    ("alert: another identity key at a witness is not told", RD, "                            if e.identity_hash.0 != self.identity_hash {\n                                out.push(Alert::WitnessOtherIdentity", "                            if false {\n                                out.push(Alert::WitnessOtherIdentity"),
    ("alert: an announcement a centre gives is told without its date", RD, "out.push(Alert::Announced { centre_id, pending: e.pending.0, pending_from: e.pending_from });", "out.push(Alert::Announced { centre_id, pending: e.pending.0, pending_from: 0 });"),
    ("alert: nothing is told of the witnesses", RD, "        if let Ok(manifest) = self.manifest() {\n            let owed", "        if let (Ok(manifest), false) = (self.manifest(), true) {\n            let owed"),
    ("readings: only the first is shown", RD, "self.reader.readings.iter().filter_map(view).collect()", "self.reader.readings.iter().filter_map(view).take(1).collect()"),

    # ---------------------------------------------------------------- the stored state, version 2
    ("state: the readings at witnesses are not written", ST, "        for ((centre_id, witness_id), reading) in &self.reader.readings {", "        for ((centre_id, witness_id), reading) in self.reader.readings.iter().take(0) {"),
    ("state: a reading is stored without its time", ST, "            w.u64(reading.time);\n", "            w.u64(0);\n"),
    ("state: a reading is stored without its number", ST, "            w.u64(reading.seq);\n", "            w.u64(0);\n"),
    ("state: a reading is stored under the witness as its centre", ST, "            w.u16(*centre_id);\n            w.u16(*witness_id);\n", "            w.u16(*witness_id);\n            w.u16(*centre_id);\n"),
    ("state: a state of the version before is read as this one", ST, "    if version != VERSION_BEFORE_READINGS {\n        for _ in 0..r.u32()? {", "    if true {\n        for _ in 0..r.u32()? {"),
    ("state: the readings of this version are not read", ST, "    if version != VERSION_BEFORE_READINGS {\n        for _ in 0..r.u32()? {", "    if false {\n        for _ in 0..r.u32()? {"),
    ("state: it is written as the version before", ST, "        w.u8(VERSION);\n", "        w.u8(VERSION_BEFORE_READINGS);\n"),

    # ---------------------------------------------------------------- the profile, 3.2: a decision that cannot be stored
    ("not stored: it is answered 500", FA, "Http { status: 503, minicrypt: false, body: Vec::new(), store: None, events: Vec::new() }\n    }\n}", "Http { status: 500, minicrypt: false, body: Vec::new(), store: None, events: Vec::new() }\n    }\n}"),
    ("not stored: it is answered as a Minicrypt message", FA, "Http { status: 503, minicrypt: false, body: Vec::new(), store: None, events: Vec::new() }\n    }\n}", "Http { status: 503, minicrypt: true, body: Vec::new(), store: None, events: Vec::new() }\n    }\n}"),
    ("not stored: the answer has a body", FA, "Http { status: 503, minicrypt: false, body: Vec::new(), store: None, events: Vec::new() }\n    }\n}", "Http { status: 503, minicrypt: false, body: vec![0x7F], store: None, events: Vec::new() }\n    }\n}"),
    ("not stored: the machine keeps what it decided", FA, "        *self = Server::open(held)?;\n        Ok(Http::not_stored())", "        Server::open(held)?;\n        Ok(Http::not_stored())"),
    ("not stored: the sessions stay", FA, "        *self = Server::open(held)?;\n        Ok(Http::not_stored())", "        self.site = Server::open(held)?.site;\n        Ok(Http::not_stored())"),
    ("not stored: a state that does not read back is taken as none", FA, "        *self = Server::open(held)?;\n        Ok(Http::not_stored())", "        if let Ok(server) = Server::open(held) {\n            *self = server;\n        }\n        Ok(Http::not_stored())"),
    ("serve: a decision that was not stored is answered as made", SERVE, "            if app.persist(h.store.as_deref()) {\n                app.log(&h.events);", "            if app.persist(h.store.as_deref()) || true {\n                app.log(&h.events);"),
    ("serve: after a store that failed the machine keeps what it decided", SERVE, "                eprintln!(\"the state was not stored: {e}\");\n                self.recover();\n", "                eprintln!(\"the state was not stored: {e}\");\n"),
    ("serve: the operator is told a command was done that was not stored", SERVE, "Ok(out) if !app.persist(out.store.as_deref()) => Err(NOT_STORED.to_string()),", "Ok(out) if !app.persist(out.store.as_deref()) => Ok(out),"),
    ("serve: a store that fails ends the server", SERVE, "                eprintln!(\"the state was not stored: {e}\");\n                self.recover();\n", "                eprintln!(\"the state was not stored: {e}\");\n                std::process::exit(1);\n"),

    # ---------------------------------------------------------------- 6.9: the name
    ("name: any characters", LIB, "            && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')\n", ""),
    ("name: upper case", LIB, "b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'", "b.is_ascii_alphabetic() || b.is_ascii_digit() || b == b'-'"),
    ("name: no hyphen in a label", LIB, "b.is_ascii_digit() || b == b'-')", "b.is_ascii_digit())"),
    ("name: an empty label", LIB, "(1..=MAX_LABEL).contains(&label.len())", "label.len() <= MAX_LABEL"),
    ("name: the length of a label is not asked", LIB, "(1..=MAX_LABEL).contains(&label.len())", "!label.is_empty()"),
    ("name: a label of 64 bytes", LIB, "const MAX_LABEL: usize = 63;", "const MAX_LABEL: usize = 64;"),
    ("name: a label of 62 bytes at most", LIB, "const MAX_LABEL: usize = 63;", "const MAX_LABEL: usize = 62;"),
    ("name: a hyphen at the start of a label", LIB, "            && !label.starts_with('-')\n", ""),
    ("name: a hyphen at the end of a label", LIB, "            && !label.ends_with('-')\n", ""),
    ("name: a host of 254 bytes", LIB, "const MAX_HOST: usize = 253;", "const MAX_HOST: usize = 254;"),
    ("name: a host of 252 bytes at most", LIB, "const MAX_HOST: usize = 253;", "const MAX_HOST: usize = 252;"),
    ("name: the length of a host is not asked", LIB, "    if host.len() > MAX_HOST {\n        return false;\n    }\n", ""),
    ("name: the 253 bytes are counted with the port", LIB, "if host.len() > MAX_HOST {", "if name.len() > MAX_HOST {"),
    ("name: port 443 written out", LIB, ".is_ok_and(|n| n != 443)", ".is_ok()"),
    ("name: a port with a leading zero or a sign", LIB, "if !decimal || !p.parse::<u16>()", "if !p.parse::<u16>()"),
    ("name: a port with a leading zero", LIB, " && !p.starts_with('0');", ";"),
    ("name: a port over 65535", LIB, "if !decimal || !p.parse::<u16>().is_ok_and(|n| n != 443) {", "if !decimal || p == \"443\" {"),
    ("name: 256 bytes", LIB, "const MAX_NAME: usize = 255;", "const MAX_NAME: usize = 256;"),
    ("name: 254 bytes at most", LIB, "const MAX_NAME: usize = 255;", "const MAX_NAME: usize = 254;"),
    ("name: the 255 bytes of a record are not asked", LIB, "name.len() <= MAX_NAME && canonical_name(name)", "canonical_name(name)"),

    # ---------------------------------------------------------------- what the text decided (commit 7334910)
    ("unusable: it is refused before it has its place", PA, "                let out = Handled { sess_id, pairing_id, outcome: Outcome::Unusable(e), reply: None, activated };\n", "                if let Some(s) = self.map.get_mut(&sess_id) {\n                    s.recv -= 1;\n                }\n                let out = Handled { sess_id, pairing_id, outcome: Outcome::Unusable(e), reply: None, activated };\n"),
    ("unusable: a pending pairing stays pending", PA, "                let out = Handled { sess_id, pairing_id, outcome: Outcome::Unusable(e), reply: None, activated };\n", "                if let Some(p) = site.pairings.get_mut(&pairing_id) {\n                    p.active = p.active && !activated;\n                }\n                let out = Handled { sess_id, pairing_id, outcome: Outcome::Unusable(e), reply: None, activated };\n"),
    ("unusable: what it changed is not stored", PA, "                return Ok(Step { store: changed.then(|| site.to_bytes()), out });", "                return Ok(Step { store: None, out });"),
    ("unusable: it is an error, and what it changed is not stored", PA, "                let out = Handled { sess_id, pairing_id, outcome: Outcome::Unusable(e), reply: None, activated };\n                return Ok(Step { store: changed.then(|| site.to_bytes()), out });", "                return Err(e);"),
    ("unusable: an advance is carried out in a session that cannot answer it", PA, "            Ok(RecordContent::Advance { .. } | RecordContent::Refresh(_)) if spent => Err(Refused::SessionSpent),\n", ""),
    ("unusable: the session is spent one record early", PA, "let spent = s.sent >= SEQ_LIMIT;", "let spent = s.sent + 1 >= SEQ_LIMIT;"),
    ("unusable: the session is spent one record late", PA, "let spent = s.sent >= SEQ_LIMIT;", "let spent = s.sent > SEQ_LIMIT;"),
    ("http: a record that cannot be used is passed over", FA, "Outcome::Unusable(e) => return fail(store, events, e),", "Outcome::Unusable(e) => events.push(Event::Refused(e)),"),
    ("http: what a record that cannot be used changed is not stored", FA, "Outcome::Unusable(e) => return fail(store, events, e),", "Outcome::Unusable(e) => return fail(None, events, e),"),
    ("http: that a record that cannot be used made the pairing active is not told", FA, "Outcome::Unusable(e) => return fail(store, events, e),", "Outcome::Unusable(e) => return fail(store, Vec::new(), e),"),
    ("manifest: it is held to a clock", RD, "        self.commit(|s| {\n            // \"When a reader takes a new manifest", "        if msg.manifest.issued_at > std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()).saturating_add(SKEW) {\n            return Err(Refused::DatedAhead);\n        }\n        self.commit(|s| {\n            // \"When a reader takes a new manifest"),
    ("table: it is held to a clock", RD, "        self.commit(|s| {\n            s.view.policy_version = msg.table.version;", "        if msg.table.issued_at > std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()).saturating_add(SKEW) {\n            return Err(Refused::DatedAhead);\n        }\n        self.commit(|s| {\n            s.view.policy_version = msg.table.version;"),
    ("witness read: `present` is held to the proof", RD, "        let entry = prove(&answer.proof, snap, &self.site_id)?.unwrap_or_default();\n        let view = WitnessView", "        let entry = prove(&answer.proof, snap, &self.site_id)?;\n        if (answer.present == 1) != entry.is_some() {\n            return Err(Refused::AnswerPresent);\n        }\n        let entry = entry.unwrap_or_default();\n        let view = WitnessView"),
    ("media type: a parameter makes it another type", FA, "content_type.map(|c| c.split(';').next().unwrap_or_default().trim());", "content_type.map(|c| c.trim());"),
    ("media type: what follows the last `;` is read as the type", FA, "c.split(';').next().unwrap_or_default().trim()", "c.split(';').next_back().unwrap_or_default().trim()"),
    ("media type: the space before a parameter is part of the type", FA, "c.split(';').next().unwrap_or_default().trim()", "c.split(';').next().unwrap_or_default()"),

    # ---------------------------------------------------------------- the facade and the HTTP profile
    ("http: a data record with no payload is handed on", FA, "Outcome::Data(data) if data.is_empty() => {}", "Outcome::Data(data) if data.len() > MAX_DATA => {}"),
    ("http: what records before a fault changed is not stored", FA, "Err(e) => return fail(store, events, e),", "Err(e) => return fail(None, events, e),"),
    ("http: what records before a fault did is not told", FA, "Err(e) => return fail(store, events, e),", "Err(e) => return fail(store, Vec::new(), e),"),
    ("http: the store of an earlier record is lost", FA, "                    if step.store.is_some() {\n                        store = step.store;\n                    }\n", "                    store = step.store;\n"),
    ("http: a response over 1 MiB", FA, "if out.len() + data.len() + 64 > MAX_BODY {", "if false {"),
    ("http: waiting data is sent again", FA, "                q.pop_front();\n", ""),
    ("http: the site's close is never sent", FA, "if self.closing.remove(&sess_id) {", "if false {"),
    ("http: a repeat is told as a new pairing", FA, "let mut events = Vec::new();\n                    if step.store.is_some() {", "let mut events = Vec::new();\n                    if true {"),
    ("http: a type no site serves is read as records", FA, "Ok(_) => fail(Refused::Malformed(\"a type a site does not serve\")),", "Ok(_) => self.records(body, now),"),
    ("http: GET answers when no record is held", FA, "None => plain(404),", "None => Http { status: 200, minicrypt: true, body: Vec::new(), store: None, events: Vec::new() },"),
    ("facade: the clock does not end sessions", FA, "        self.sessions.sweep(now);\n", ""),
    ("facade: a deleted pairing keeps its sessions", FA, "        self.sessions.drop_pairing(pairing_id);\n", ""),
    ("facade: a pairing deleted as unused keeps its sessions", FA, "            self.sessions.drop_pairing(id);\n", ""),
    ("facade: after a breach the sessions stay", FA, "        self.sessions.clear();\n", ""),
    ("facade: data is queued for a session the device closed", FA, "                    self.waiting.remove(&sess_id);\n                    self.closing.remove(&sess_id);\n", "                    self.closing.remove(&sess_id);\n"),

    # ---------------------------------------------------------------- the offline half
    ("offline: certificates are listed as given", OF, "    cert_ids.sort_unstable_by_key(|c| c.0);\n", ""),
    ("offline: an announcement carries certificates", OF, "    signed.certificates.clear();\n", ""),
    ("offline: an announcement says it registers", OF, "SiteRegistration { purpose: 2, signed }", "SiteRegistration { purpose: 1, signed }"),
    ("offline: the public file holds the secret", OF, "secret: Zeroizing::new(Vec::new()) }", "secret: self.secret.clone() }"),
    ("offline: a certificate for an identity key", OF, ".filter(|_| online.sig_alg == 2 || online.sig_alg == 3)", ""),
]


# ---------------------------------------------------------------------------------------------
# The guards, read from the sources.

GUARD_FILES = [AC, CO, PA, RD, ST, FA, OF]


def split_top(cond, op):
    """The parts of `cond` joined by `op` outside every bracket."""
    parts, depth, start, i = [], 0, 0, 0
    while i < len(cond):
        c = cond[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif depth == 0 and cond.startswith(f" {op} ", i):
            parts.append(cond[start:i])
            start = i + len(op) + 2
            i = start
            continue
        i += 1
    parts.append(cond[start:])
    return parts


FLIP = {"<=": "<", "<": "<=", ">=": ">", ">": ">="}


def guards():
    out, seen = [], {}
    for rel in GUARD_FILES:
        text = (ROOT / rel).read_text()
        lines = text.split("\n")
        stem, fn = pathlib.Path(rel).stem, ""
        for i, line in enumerate(lines[:-1]):
            m = re.match(r"\s*(?:pub(?:\(crate\))? )?fn (\w+)", line)
            if m:
                fn = m.group(1)
            m = re.match(r"^(\s*(?:\} else )?if )(.*)( \{)$", line)
            nxt = lines[i + 1].strip()
            if not m or not re.match(r"return (Err\(Refused::|fail\(|plain\()", nxt):
                continue
            head, cond, tail = m.groups()
            what = re.search(r"Refused::(\w+)|plain\((\d+)\)", nxt)
            what = what.group(1) or what.group(2)
            # Enough lines to make the text to replace occur once.
            k = i
            while text.count("\n".join(lines[k:i + 2])) != 1:
                k -= 1
                assert k >= 0, f"{rel}:{i + 1}: no unique context"
            before, after = "\n".join(lines[k:i]) + ("\n" if k < i else ""), "\n" + lines[i + 1]

            def add(kind, new_cond):
                name = f"{stem} {fn}: {what}: {kind}"
                seen[name] = seen.get(name, 0) + 1
                if seen[name] > 1:
                    name += f" #{seen[name]}"
                out.append((name, rel, before + line + after, before + head + new_cond + tail + after))

            add("not checked", "false")
            ors = split_top(cond, "||")
            if len(ors) > 1:
                for j, part in enumerate(ors):
                    add(f"without `{part.strip()[:60]}`", " || ".join(p for n, p in enumerate(ors) if n != j))
            else:
                ands = split_top(cond, "&&")
                if len(ands) > 1:
                    for j, part in enumerate(ands):
                        add(f"whether or not `{part.strip()[:60]}`", " && ".join(p for n, p in enumerate(ands) if n != j))
            for n, m2 in enumerate(re.finditer(r" (<=|>=|<|>) ", cond)):
                op = m2.group(1)
                add(f"`{op}` is `{FLIP[op]}`" + (f" ({n + 1})" if n else ""), cond[:m2.start(1)] + FLIP[op] + cond[m2.end(1):])
    return out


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


def run_tests(work, target, threads, only=None):
    """Builds the tests, then runs each test binary under a memory limit, all of them within
    a time limit. `only` names the test files to build and run; None is all of them. Returns
    "pass", "fail", "compile", "memory" or "timeout", and the output.

    The limits are on the test binaries only. The compiler is not what a mutant changes."""
    env = dict(os.environ)
    if threads:
        env.update(CARGO_BUILD_JOBS=str(threads), RUST_TEST_THREADS=str(threads))
    cmd = [CARGO, "test", "--no-run", "--offline", "--features", FEATURES, "--message-format=json", "--target-dir", str(target)]
    for name in only or []:
        cmd += ["--test", name]
    build = subprocess.run(cmd, cwd=work, capture_output=True, text=True, env=env)
    if build.returncode != 0:
        return "compile", build.stdout[-3000:] + build.stderr[-3000:]
    binaries = []
    for line in build.stdout.splitlines():
        if line.startswith("{"):
            m = json.loads(line)
            if m.get("reason") == "compiler-artifact" and m.get("profile", {}).get("test") and m.get("executable"):
                binaries.append(m["executable"])
    assert len(binaries) >= (len(only) if only else 9), f"cargo named {len(binaries)} test binaries"
    deadline = time.monotonic() + SECONDS
    for exe in sorted(binaries):
        # A test binary may start a server of its own. It runs in a process group of its own,
        # so that stopping it stops what it started.
        p = subprocess.Popen([*LIMITED, exe], cwd=work, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env, start_new_session=True)
        try:
            out, _ = p.communicate(timeout=max(1.0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            p.communicate()
            return "timeout", os.path.basename(exe).split("-")[0]
        if p.returncode != 0:
            # What Rust prints when an allocation fails, and what the test harness prints when
            # it cannot start a thread for want of address space.
            if "memory allocation of" in out or "failed to spawn thread" in out or "Cannot allocate memory" in out:
                return "memory", os.path.basename(exe).split("-")[0]
            return "fail", f"{os.path.basename(exe)}:\n{out[-3000:]}"
    return "pass", ""


def edits_of(mutation):
    name, *rest = mutation
    return rest[0] if len(rest) == 1 else [tuple(rest)]


VERDICTS = {
    "fail": "caught",
    "memory": "caught by limit: memory",
    "timeout": "caught by limit: timeout",
    "pass": "SURVIVED",
    "compile": "BROKEN",
}


def one(mutation, work, target, threads):
    """Runs the tests against one mutant: those of its file, and all of them if those pass."""
    edits = edits_of(mutation)
    saved = {rel: (work / rel).read_text() for rel, _, _ in edits}
    changed = dict(saved)
    for rel, old, new in edits:
        changed[rel] = changed[rel].replace(old, new)
    try:
        for rel, text in changed.items():
            (work / rel).write_text(text)
        verdict, out = run_tests(work, target, threads, NEAR[edits[0][0]])
        if verdict == "pass":
            verdict, out = run_tests(work, target, threads)
        return verdict, out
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
    made = guards()
    everything = made + FAULTS
    names = [m[0] for m in everything]
    assert len(names) == len(set(names)), "two mutations share a name"
    assert set(EQUIVALENT) <= set(names), f"not a mutation: {set(EQUIVALENT) - set(names)}"
    # Every mutation must apply before anything is run: a text that has moved is found now.
    for m in everything:
        texts = {}
        for rel, old, new in edits_of(m):
            text = texts.get(rel) or (ROOT / rel).read_text()
            if text.count(old) != 1:
                sys.exit(f"{m[0]}: the text to replace occurs {text.count(old)} times in {rel}, not once")
            assert old != new, m[0]
            texts[rel] = text.replace(old, new)
    chosen = [m for m in everything if want in m[0] and m[0] not in EQUIVALENT]
    if "--list" in sys.argv:
        print("\n".join(m[0] for m in chosen))
    if "--list" in sys.argv or "--check" in sys.argv:
        print(f"{len(made)} guards and {len(FAULTS)} faults by hand: {len(everything)} mutations, {len(EQUIVALENT)} of them not run")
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
                note = ": the mutant does not compile, so it tested nothing" if verdict == "compile" else ""
                # A mutant stopped by a limit failed no assertion. It is told apart, and what
                # stopped it is shown, because it may be the tests that have no bound.
                note = f": {out}" if verdict in ("memory", "timeout") else note
                print(f"{VERDICTS[verdict]:9} {m[0]}{note}", flush=True)
                if verdict == "compile":
                    print(out[-1500:], flush=True)

    pool = [threading.Thread(target=worker, args=w) for w in works]
    for t in pool:
        t.start()
    for t in pool:
        t.join()
    if None in results:
        print(results[None])
        sys.exit("the unmodified tests do not pass: fix that first")
    assert set(results) == {m[0] for m in chosen}, "a mutation was not run"
    n = lambda v: sum(x == v for x in results.values())
    for name, why in EQUIVALENT.items():
        if want in name:
            print(f"not run   {name}: {why}")
    print(f"{n('fail')} of {len(chosen)} caught by a failing test, {n('memory')} stopped by the memory limit, {n('timeout')} by the time limit, "
          f"{n('pass')} survived, {n('compile')} did not compile")
    sys.exit(0 if n("fail") == len(chosen) else 1)


if __name__ == "__main__":
    main()
