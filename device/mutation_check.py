#!/usr/bin/env python3
"""Remove or weaken one check at a time in the device and confirm that a test fails.

A test that passes proves little until a broken variant fails it. Each mutation below replaces
pieces of source text, each of which must occur exactly once, and runs the test suite. A
mutation that survives means a test is weaker than it looks: write the test, do not delete the
check.

The method is that of core/mutation_check.py, with one difference. The mutants are made in a
copy of the crate under target/mutation/, so the working tree is never left changed, and the
crate can be edited while a run is going.

    python3 mutation_check.py            # all
    python3 mutation_check.py ticket     # only mutations whose name contains "ticket"
    python3 mutation_check.py pin: cert: # those whose name contains either
    python3 mutation_check.py --list     # the names, and nothing run
    python3 mutation_check.py --jobs 2 --threads 4    # two mutants at a time, four cores each

The tests are built with the feature `cli`, so that those of `src/tls.rs` are among them. The
signatures of layer 5 that the tests make are kept in target/l5-signatures and shared by every
copy: signing is deterministic, and a mutant is given no more time for it than the unmodified
tests.

Each test binary runs with at most 4 GiB of address space, and the binaries of one mutant with
120 seconds between them. A mutant that one of those limits stops is reported apart from one
that a test caught, and the run does not count it as caught: it is a test to bound.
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

L1, L2, L3, ST, PO, FA = "src/layer1.rs", "src/layer2.rs", "src/layer3.rs", "src/state.rs", "src/policy.rs", "src/facade.rs"
L5, TL = "src/layer5.rs", "src/tls.rs"

VERIFY = "        pq::verify(key.sig_alg, &key.public_key, &kdf::fc_sig_message(head, &ar), &resp.signature.0).map_err(|_| Refused::Signature)?;\n"
STEP5 = "        // Step 5: opens the sealed part and checks that it is byte for byte the record from\n"



def busy(signature):
    """The check that one flow runs at a time, in the function with this signature."""
    return signature + "\n        if self.busy() {", signature + "\n        if false {"


# (name, file, old, new), or (name, [(file, old, new), ...]).
MUTATIONS = [
    # ---------------------------------------------------------------- 6.4: activation
    ('act: a second association with one centre', L1, 'if self.centres.iter().any(|a| a.centre_id == centre_id && !a.account_in_doubt) {', 'if false {'),
    ("act: a second activation while one is outstanding", L1, "if self.activations.iter().any(|a| a.centre_id == centre_id) {", "if false {"),
    ("act: tag2 not checked", L1, "if !ct_eq(&resp.tag2.0, &kdf::act2(&ak, &t)) {", "if false {"),
    ("act: R may name another enrol_id", L1, "if resp.r.enrol_id.0 != act.enrol_id {", "if false {"),
    ("act: R may show other observed values", L1, "if [resp.r.channel, resp.r.subtype, resp.r.kex_bit] != act.observed {", "if false {"),
    ("act: R's channel alone is compared", L1, "if [resp.r.channel, resp.r.subtype, resp.r.kex_bit] != act.observed {", "if resp.r.channel != act.observed[0] {"),
    ("act: observed values that do not go together are sent", L1, "let bytes = request.encode().map_err(|_| Refused::Input(\"observed values\"))?;", "let bytes = request.to_bytes_unchecked();"),
    ("act: the activation is kept after it completes", L1, "            // Dropping the stored activation erases the seed and `r`'s first copy.\n            d.activations.retain(|a| a.centre_id != centre_id);\n", ""),
    ("act: the component counts before its introducer is checked", L1, "components: vec![Component { record: resp.r, commit, verified: false, source }],", "components: vec![Component { record: resp.r, commit, verified: true, source }],"),

    # ---------------------------------------------------------------- 6.8: the centre channel
    ("channel: a second request while one is outstanding", L1, "if a.sent.is_some() {", "if false {"),
    ("channel: the response's own counter is trusted", L1, "let head = exchange_head(ty::EXCHANGE_RESPONSE, a.centre_id, &Bytes(a.account_id), a.n);", "let head = exchange_head(ty::EXCHANGE_RESPONSE, a.centre_id, &Bytes(a.account_id), resp.n);"),
    ("channel: the response's own account is trusted", L1, "let head = exchange_head(ty::EXCHANGE_RESPONSE, a.centre_id, &Bytes(a.account_id), a.n);", "let head = exchange_head(ty::EXCHANGE_RESPONSE, a.centre_id, &resp.account_id, a.n);"),
    ("channel: the response's own centre is trusted", L1, "let head = exchange_head(ty::EXCHANGE_RESPONSE, a.centre_id, &Bytes(a.account_id), a.n);", "let head = exchange_head(ty::EXCHANGE_RESPONSE, resp.centre_id, &Bytes(a.account_id), a.n);"),
    ("channel: a response opens under the request's head", L1, "let head = exchange_head(ty::EXCHANGE_RESPONSE, a.centre_id, &Bytes(a.account_id), a.n);\n        let body = open(&kdf::k_resp(&a.ck), &Z12, &head, &resp.sealed.0)?;",
     "let head = exchange_head(ty::EXCHANGE_RESPONSE, a.centre_id, &Bytes(a.account_id), a.n);\n        let body = open(&kdf::k_resp(&a.ck), &Z12, &head, &resp.sealed.0).or_else(|_| open(&kdf::k_req(&a.ck), &Z12, &exchange_head(ty::EXCHANGE_REQUEST, a.centre_id, &Bytes(a.account_id), a.n), &resp.sealed.0))?;"),
    # 6.8: a response that opens completes the exchange. One that is not as listed applies nothing.
    ("channel: a response not as listed does not complete the exchange", L1, "let listed = Response::from_body(sent.req_type, &body).ok();", "let listed = Some(Response::from_body(sent.req_type, &body)?);"),
    ("channel: a ping's answer is read by the row of a ticket", L1, 'let listed = Response::from_body(sent.req_type, &body).ok();', 'let listed = Response::from_body(if sent.req_type == 0 { 3 } else { sent.req_type }, &body).ok();'),
    ("channel: every answer is read by the row of a ping", L1, "let listed = Response::from_body(sent.req_type, &body).ok();", "let listed = Response::from_body(if sent.req_type == 3 { 3 } else { 0 }, &body).ok();"),

    # ---------------------------------------------------------------- 6.8: not served
    ("not served: the type is not remembered", L1, "if frame.status == NOT_SERVED && !a.unserved.contains(&req_type) {", "if false {"),
    ("not served: any refusal is remembered", L1, "if frame.status == NOT_SERVED && !a.unserved.contains(&req_type) {", "if frame.status != 0 && !a.unserved.contains(&req_type) {"),
    ("not served: the type is asked again", L1, "if a.unserved.contains(&request.req_type()) {", "if false {"),
    ("not served: every type is refused after one", L1, "if a.unserved.contains(&request.req_type()) {", "if !a.unserved.is_empty() {"),

    # ---------------------------------------------------------------- 6.5: a new revocation secret
    ("rotate: a refusal applies the new secret", L1, "if let (ROTATE, 0, Some(r)) = (req_type, frame.status, rotated) {", "if let (ROTATE, _, Some(r)) = (req_type, frame.status, rotated) {"),
    ("rotate: the new secret stands whatever the response says", L1, "            let mut out = Completed { centre_id, req_type, as_listed: false,", "            if let (ROTATE, Some(r)) = (req_type, rotated.clone()) {\n                a.revocation = r;\n                a.revocation_shown = false;\n            }\n            let mut out = Completed { centre_id, req_type, as_listed: false,"),
    ("rotate: the commitment sent is to another secret", L1, "Request::RotateRevocation { revoke_commit: Bytes(kdf::revoke_commit(&r)) }", "Request::RotateRevocation { revoke_commit: Bytes(kdf::revoke_commit(&Zeroizing::new([0; 32]))) }"),
    # 6.5: a rotate whose response is not as listed, and the owner is told.
    ('rotate: a response not as listed leaves no doubt', L1, '            if doubt {\n                a.secret_in_doubt = true;', '            if false {\n                a.secret_in_doubt = true;'),
    ('rotate: any response not as listed puts the secret in doubt', L1, 'let doubt = req_type == ROTATE && listed.is_none();', 'let doubt = listed.is_none();'),
    ('rotate: every answer to a rotate puts the secret in doubt', L1, 'let doubt = req_type == ROTATE && listed.is_none();', 'let doubt = req_type == ROTATE;'),
    ('rotate: a new secret taken leaves the doubt', L1, '                    a.secret_in_doubt = false;\n', ''),
    ('rotate: the doubt is not stored', ST, 'let secret_in_doubt = flag(&mut r)?;', 'let secret_in_doubt = flag(&mut r)? && false;'),
    ('rotate: the engine does not say the secret is in doubt', FA, 'revocation_in_doubt: self.dev.revocation_in_doubt(centre_id).unwrap_or(false),', 'revocation_in_doubt: false,'),

    # ---------------------------------------------------------------- 6.8: retiring an account
    ("retire: more is built on a retiring account", L1, "        if a.sent.as_ref().is_some_and(|s| s.req_type == RETIRE) {\n            return Err(Refused::Retired);\n        }\n        if a.sent.is_some() {", "        if a.sent.is_some() {"),
    ('retire: a transfer payload from a retiring account', L1, '            if a.sent.as_ref().is_some_and(|s| s.req_type == RETIRE) {\n                continue;', '            if false {\n                continue;'),
    ("retire: a ticket of a retiring account is built on", L2, "if self.retiring(g.centre_id) {", "if false {"),
    ("retire: any outstanding request is a retirement", L1, "self.centres.iter().any(|a| a.centre_id == centre_id && a.sent.as_ref().is_some_and(|s| s.req_type == RETIRE))", "self.centres.iter().any(|a| a.centre_id == centre_id && a.sent.is_some())"),
    ("retire: the account stays after its response", L1, "            if retire {\n                d.centres.retain(|a| a.centre_id != centre_id);", "            if false {\n                d.centres.retain(|a| a.centre_id != centre_id);"),
    ("retire: only a success deletes the account", L1, "            if retire {\n", "            if retire && out.status == 0 {\n"),
    ("retire: only a response as listed deletes the account", L1, "            if retire {\n", "            if retire && out.as_listed {\n"),

    # ---------------------------------------------------------------- 6.7: moving to a new device
    ('transfer: the payload carries no level', L1, 'entries.push(QrTransfer { centre_id: a.centre_id, t: Bytes(**t), level, kex_alts });', 'entries.push(QrTransfer { centre_id: a.centre_id, t: Bytes(**t), level: level.min(0), kex_alts });'),
    ('transfer: the payload carries no kex_alts', L1, 'entries.push(QrTransfer { centre_id: a.centre_id, t: Bytes(**t), level, kex_alts });', 'entries.push(QrTransfer { centre_id: a.centre_id, t: Bytes(**t), level, kex_alts: kex_alts & 0 });'),
    ("transfer: the entries keep the order the device came to its centres in", L1, '        entries.sort_by_key(|e| e.centre_id);\n', ''),
    ("transfer: a source for any component", L1, "if source.is_some_and(|(level, _)| observed.channel != channel::TRANSFER || level > 3) {", "if source.is_some_and(|(level, _)| level > 3) {"),
    ("transfer: a source of any level", L1, "if source.is_some_and(|(level, _)| observed.channel != channel::TRANSFER || level > 3) {", "if source.is_some_and(|(_, _)| observed.channel != channel::TRANSFER) {"),
    ("transfer: a level of 3 is refused", L1, "if source.is_some_and(|(level, _)| observed.channel != channel::TRANSFER || level > 3) {", "if source.is_some_and(|(level, _)| observed.channel != channel::TRANSFER || level >= 3) {"),
    ("transfer: the source is forgotten at activation", L1, "        let source = act.source;\n", "        let source = None;\n"),
    ("transfer: the old account is never asked to close", L1, "close_old: u8::from(close_old) }", "close_old: u8::from(close_old && false) }"),
    ("transfer: the old account is always asked to close", L1, "close_old: u8::from(close_old) }", "close_old: u8::from(close_old || true) }"),
    # 6.7, step 3: the payload waits for the centres, and names those that accepted.
    # 6.7, step 3, as revised: the payload does not wait, and names the centres that have accepted.
    ('transfer: the payload names a centre that accepted another transfer', L1, '            if *accepted != enrol_id {\n                continue;', '            if false {\n                continue;'),
    ('transfer: a refusal counts as acceptance', L1, 'if let (TRANSFER, 0, Ok(Request::Transfer { enrol_id, t, .. })) = (req_type, frame.status, &asked) {', 'if let (TRANSFER, _, Ok(Request::Transfer { enrol_id, t, .. })) = (req_type, frame.status, &asked) {'),
    ('transfer: what a centre accepted is not stored', ST, 'let transfer = if flag(&mut r)? { Some((r.arr()?.0, key32(&mut r)?)) } else { None };', 'let transfer = if flag(&mut r)? { Some((r.arr()?.0, key32(&mut r)?)).filter(|_| false) } else { None };'),
    # 6.6: an add whose response is not as listed, and the account in doubt.
    ('add: a response not as listed leaves no doubt', L1, 'a.account_in_doubt = add_in_doubt;', 'a.account_in_doubt = false;'),
    ('add: any response not as listed puts the account in doubt', L1, 'let add_in_doubt = sent.add.is_some() && listed.is_none();', 'let add_in_doubt = listed.is_none();'),
    ('add: every answer to an add puts the account in doubt', L1, 'let add_in_doubt = sent.add.is_some() && listed.is_none();', 'let add_in_doubt = sent.add.is_some();'),
    ('add: a later response that opens leaves the doubt', L1, 'a.account_in_doubt = add_in_doubt;', 'a.account_in_doubt |= add_in_doubt;'),
    ('add: the doubt is not stored', ST, 'let account_in_doubt = flag(&mut r)?;', 'let account_in_doubt = flag(&mut r)? && false;'),
    ('add: no new enrolment at a centre whose account is in doubt', L1, 'if self.centres.iter().any(|a| a.centre_id == centre_id && !a.account_in_doubt) {', 'if self.centres.iter().any(|a| a.centre_id == centre_id) {'),
    ('add: the engine does not say the account is in doubt', FA, 'account_in_doubt: self.dev.account_in_doubt(centre_id).unwrap_or(false),', 'account_in_doubt: false,'),
    ("channel: the chain key does not move", L1, "            a.ck = next;\n", ""),
    ("channel: the counter does not move", L1, "            a.n = n_next;\n", ""),
    ("channel: the request is kept after its response", L1, "            a.sent = None;\n", ""),

    # ---------------------------------------------------------------- 6.6: adding a component
    ("add: tag2 not checked", L1, "if !ct_eq(&tag2.0, &kdf::add2(&ak, &t_add)) {", "if false {"),
    ("add: R may name another enrol_id", L1, "if r.enrol_id.0 != add.enrol_id {", "if false {"),
    ("add: R may show other observed values", L1, "if [r.channel, r.subtype, r.kex_bit] != add.observed {", "if false {"),
    ("add: the two claims may differ", L1, "if *claim != frame.claim {", "if false {"),
    ("add: the seed is not mixed in", L1, "next = kdf::chain_after_add(&t_add, &a.account_id, &next, &add.enrol_id, &add.seed)?;", "let _ = &t_add;"),
    ("add: the record is not kept", L1, "            a.components.extend(added);\n", "            let _ = added;\n"),

    # ---------------------------------------------------------------- 7.3: ticket responses
    ("ticket: the head may name another centre", L2, "if t.ticket.centre_id != g.centre_id {", "if false {"),
    ("ticket: the head may name another site", L2, "if t.ticket.site_id.0 != site.site_id {", "if false {"),
    ("ticket: an older policy version is accepted", L2, "if t.policy_version < self.table.version {", "if false {"),
    ("ticket: an equal policy version is refused", L2, "if t.policy_version < self.table.version {", "if t.policy_version <= self.table.version && self.table.version != 0 {"),
    ("ticket: any life is accepted", L2, "if t.issued_at.checked_add(TICKET_LIFE) != Some(t.expires_at) {", "if false {"),
    ("ticket: a life of at most 600 seconds is accepted", L2, "if t.issued_at.checked_add(TICKET_LIFE) != Some(t.expires_at) {", "if t.issued_at.checked_add(TICKET_LIFE).is_none_or(|x| x < t.expires_at) {"),
    ("ticket: a life of at least 600 seconds is accepted", L2, "if t.issued_at.checked_add(TICKET_LIFE) != Some(t.expires_at) {", "if t.issued_at.checked_add(TICKET_LIFE).is_none_or(|x| x > t.expires_at) {"),
    ("ticket: the sum wraps", L2, "if t.issued_at.checked_add(TICKET_LIFE) != Some(t.expires_at) {", "if t.issued_at.wrapping_add(TICKET_LIFE) != t.expires_at {"),
    ("ticket: any device_claim is accepted", L2, "if !claim_supported(&t.device_claim, &a.components) {", "if false {"),
    ("ticket: a claim above the records' level", PO, '    if claim.level > level {\n        return false;', '    if false {\n        return false;'),
    ("ticket: a claim at the records' level is refused", PO, '    if claim.level > level {', '    if claim.level >= level && level != 0 {'),
    ("ticket: at level 1 any exchange is named", PO, "if claim.level == 1 && claim.kex_alts & !kex_alts != 0 {", "if false {"),
    ("ticket: the exchanges are measured at every level", PO, "if claim.level == 1 && claim.kex_alts & !kex_alts != 0 {", "if claim.kex_alts & !kex_alts != 0 {"),
    ("ticket: at level 1 one exchange of the records will do", PO, "if claim.level == 1 && claim.kex_alts & !kex_alts != 0 {", "if claim.level == 1 && claim.kex_alts != 0 && claim.kex_alts & kex_alts == 0 {"),
    ('ticket: the exchanges count only when the records are at level 1', PO, 'if claim.level == 1 && claim.kex_alts & !kex_alts != 0 {', 'if claim.level == 1 && level == 1 && claim.kex_alts & !kex_alts != 0 {'),
    ("ticket: a later version of the site's record", L2, 'if t.record_version > site.record_version {', 'if false {'),
    ("ticket: the version of the site's record that is held is refused", L2, 'if t.record_version > site.record_version {', 'if t.record_version >= site.record_version {'),
    ("ticket: an older version of the site's record is refused", L2, 'if t.record_version > site.record_version {', 'if t.record_version != site.record_version {'),
    ("ticket: the record does not take the centre's E_eff", L2, 'legs.push(ArLeg { centre_id: g.centre_id, g: t.ticket.g, e: t.ticket.e, e_eff: t.e_eff,', 'legs.push(ArLeg { centre_id: g.centre_id, g: t.ticket.g, e: t.ticket.e, e_eff: t.ticket.e,'),
    ("ticket: asked for another site", L2, "if g.site_id != site.site_id || g.bind != bind {", "if g.bind != bind {"),
    ("ticket: asked with another bind", L2, "if g.site_id != site.site_id || g.bind != bind {", "if g.site_id != site.site_id {"),
    ("ticket: two from one centre", L2, "if grants.windows(2).any(|w| matches!(w, [a, b] if a.centre_id == b.centre_id)) {", "if false {"),
    ("ticket: none", L2, "if grants.is_empty() || grants.len() > 4 {", "if grants.len() > 4 {"),
    ("ticket: more than four", L2, "if grants.is_empty() || grants.len() > 4 {", "if grants.is_empty() {"),
    ("ticket: any profile number", L2, "if profile != FEDERATED && profile != TRUSTED {", "if false {"),

    # ---------------------------------------------------------------- 9.3: what the records support
    ("records: an unchecked component counts", PO, "components.iter().filter(move |c| c.verified && c.record.channel == ch)", "components.iter().filter(move |c| c.record.channel == ch)"),
    ("records: direct is worth 2", PO, "    if verified(channel::DIRECT).next().is_some() {\n        return (3, kex_alts);", "    if verified(channel::DIRECT).next().is_some() {\n        return (2, kex_alts);"),
    ("records: one introducer under two roots is worth 3", PO, "a.record.introducer_id != b.record.introducer_id && a.record.root_id != b.record.root_id", "a.record.root_id != b.record.root_id"),
    ("records: two introducers under one root are worth 3", PO, "a.record.introducer_id != b.record.introducer_id && a.record.root_id != b.record.root_id", "a.record.introducer_id != b.record.introducer_id"),
    ("records: optical is worth 3", PO, "    if !optical.is_empty() {\n        level = level.max(2);", "    if !optical.is_empty() {\n        level = level.max(3);"),
    ("records: optical takes the place of a higher level", PO, "    if !optical.is_empty() {\n        level = level.max(2);", "    if !optical.is_empty() {\n        level = 2;"),
    ("records: network is worth 2", PO, "                level = level.max(1);\n                if c.record.kex_bit < 16 {", "                level = level.max(2);\n                if c.record.kex_bit < 16 {"),
    ("records: a network component names no exchange", PO, "                    kex_alts |= 1 << c.record.kex_bit;\n", ""),
    ("records: a network component names exchange 1 whatever it rode on", PO, "kex_alts |= 1 << c.record.kex_bit;", "kex_alts |= 1 << 1;"),
    ("records: the exchanges are lost beside a direct component", PO, "    if verified(channel::DIRECT).next().is_some() {\n        return (3, kex_alts);", "    if verified(channel::DIRECT).next().is_some() {\n        return (3, 0);"),
    ("records: a transfer is worth 1 whatever its source said", PO, "            channel::TRANSFER => {\n", "            channel::TRANSFER => {\n                level = level.max(1);\n"),
    ("records: a transfer forgets the level its source said", PO, "                    level = level.max(l);\n", "                    let _ = l;\n"),
    ("records: a transfer forgets the exchanges its source said", PO, "                    kex_alts |= alts;\n", "                    let _ = alts;\n"),
    ("records: a source is read on any component", PO, "            channel::TRANSFER => {\n                if let Some((l, alts)) = c.source {\n                    level = level.max(l);\n                    kex_alts |= alts;\n                }\n            }\n            _ => {}", "            _ => {\n                if let Some((l, alts)) = c.source {\n                    level = level.max(l);\n                    kex_alts |= alts;\n                }\n            }"),

    # ---------------------------------------------------------------- 7.1: policy
    ("policy: the weaker profile is accepted", L2, "if profile > self.policy.profile_floor {", "if false {"),
    ("policy: fewer tickets than min_centres", L2, "if self.operators.contributions(grants.iter().map(|g| g.centre_id)) < policy.min_centres as usize || (profile == TRUSTED && grants.len() != 1) {", "if (profile == TRUSTED && grants.len() != 1) {"),
    ("policy: tickets are counted, and not operators", L2, "if self.operators.contributions(grants.iter().map(|g| g.centre_id)) < policy.min_centres as usize || (profile == TRUSTED && grants.len() != 1) {", "if grants.len() < policy.min_centres as usize || (profile == TRUSTED && grants.len() != 1) {"),
    ("policy: centres are counted, and not operators", PO, "            let who = self.of(c);\n", "            let who = Some(c);\n"),
    ("policy: centres the manifest does not name are counted one by one", PO, "            let who = self.of(c);\n", "            let who = self.of(c).or(Some(c));\n"),
    ("policy: profile T with more than one ticket", L2, "if self.operators.contributions(grants.iter().map(|g| g.centre_id)) < policy.min_centres as usize || (profile == TRUSTED && grants.len() != 1) {", "if self.operators.contributions(grants.iter().map(|g| g.centre_id)) < policy.min_centres as usize {"),
    ("policy: assurance below the floor", L2, "if self.table.level(&legs, established_at, hybrid_flag, kex_bit, policy.tolerance, &self.operators) < policy.min_assurance {", "if false {"),
    ("policy: a breached leg is built on", L2, "if legs.iter().any(|l| self.table.touched(l, established_at)) {", "if false {"),
    ('policy: the profile is checked after the operators', [(L2, '        if profile > self.policy.profile_floor {\n            return Err(Refused::ProfileFloor);\n        }\n', ''), (L2, '        if self.operators.contributions(grants.iter().map(|g| g.centre_id)) < policy.min_centres as usize || (profile == TRUSTED && grants.len() != 1) {\n            return Err(Refused::TicketCount);\n        }\n', '        if self.operators.contributions(grants.iter().map(|g| g.centre_id)) < policy.min_centres as usize || (profile == TRUSTED && grants.len() != 1) {\n            return Err(Refused::TicketCount);\n        }\n        if profile > self.policy.profile_floor {\n            return Err(Refused::ProfileFloor);\n        }\n')]),
    ('policy: the operators are counted after the tickets are checked', [(L2, '        if self.operators.contributions(grants.iter().map(|g| g.centre_id)) < policy.min_centres as usize || (profile == TRUSTED && grants.len() != 1) {\n            return Err(Refused::TicketCount);\n        }\n', ''), (L2, '        // Check 4: "No breach touches the leg of any ticket', '        if self.operators.contributions(grants.iter().map(|g| g.centre_id)) < policy.min_centres as usize || (profile == TRUSTED && grants.len() != 1) {\n            return Err(Refused::TicketCount);\n        }\n        // Check 4: "No breach touches the leg of any ticket')]),
    ('policy: a breach is looked for after assurance', [(L2, '        if legs.iter().any(|l| self.table.touched(l, established_at)) {\n            return Err(Refused::BreachedLeg);\n        }\n', ''), (L2, '        if self.table.level(&legs, established_at, hybrid_flag, kex_bit, policy.tolerance, &self.operators) < policy.min_assurance {\n            return Err(Refused::Assurance);\n        }\n', '        if self.table.level(&legs, established_at, hybrid_flag, kex_bit, policy.tolerance, &self.operators) < policy.min_assurance {\n            return Err(Refused::Assurance);\n        }\n        if legs.iter().any(|l| self.table.touched(l, established_at)) {\n            return Err(Refused::BreachedLeg);\n        }\n')]),
    ('policy: a breach is looked for before the tickets are checked', [(L2, '            if t.ticket.centre_id != g.centre_id {\n                return Err(Refused::TicketCentre);', '            if self.table.breaches.iter().any(|(c, start, end)| *c == g.centre_id && crate::policy::touches(*start, *end, t.issued_at, t.ticket.g, t.e_eff)) {\n                return Err(Refused::BreachedLeg);\n            }\n            if t.ticket.centre_id != g.centre_id {\n                return Err(Refused::TicketCentre);')]),
    ("policy: the centres that are left are checked once", L2, "            if kept.len() == before {\n                return kept;", "            if true {\n                return kept;"),
    ("policy: a touched leg is not left out", L2, "                !self.table.touched(&leg, established_at)\n            });", "                let _ = (&leg, established_at);\n                true\n            });"),
    ("policy: the centres that are left keep the old time of the record", L2, "        loop {\n            let established_at = kept.iter().map(|g| g.response.issued_at).min().unwrap_or(0);", "        let established_at = grants.iter().map(|g| g.response.issued_at).min().unwrap_or(0);\n        loop {"),
    ("policy: the site's policy is ignored", L2, "let mut policy = stricter(mine, site.policy.under(profile));", "let mut policy = stricter(mine, mine);"),
    ("policy: the device's policy is ignored", L2, "let mut policy = stricter(mine, site.policy.under(profile));", "let mut policy = stricter(site.policy.under(profile), site.policy.under(profile));"),
    ("policy: a refresh forgets the stored policy", L2, "            policy = stricter(p.policy, policy);\n", "            let _ = p;\n"),
    ("policy: the sealed part carries the effective policy", L2, "min_assurance: mine.min_assurance,", "min_assurance: policy.min_assurance,"),
    ("policy: under F min_centres may be 1", PO, "min_centres.max(if profile == FEDERATED { 2 } else { 1 })", "min_centres.max(1)"),
    ("policy: stricter takes the weaker profile", PO, "profile: a.profile.min(b.profile),", "profile: a.profile.max(b.profile),"),
    ("policy: stricter takes the smaller min_centres", PO, "min_centres: a.min_centres.max(b.min_centres),", "min_centres: a.min_centres.min(b.min_centres),"),
    ("policy: stricter takes the smaller tolerance", PO, "tolerance: a.tolerance.max(b.tolerance),", "tolerance: a.tolerance.min(b.tolerance),"),
    ("policy: stricter takes the lower floor", PO, "min_assurance: a.min_assurance.max(b.min_assurance),", "min_assurance: a.min_assurance.min(b.min_assurance),"),
    ("policy: stricter takes the larger age", PO, "(x, y) => x.min(y),", "(x, y) => x.max(y),"),
    ("policy: a zero age wins", PO, "(0, x) | (x, 0) => x,", "(0, _) | (_, 0) => 0,"),
    ("policy: tolerance for T under F", PO, "impl DevicePolicy {\n    /// The device's settings for a request under `profile`. This is what the sealed part of a\n    /// first contact carries (12.7).\n    pub fn under(&self, profile: u8) -> Policy {\n        Policy {\n            profile,\n            min_centres: floor_centres(profile, self.min_centres),\n            tolerance: if profile == FEDERATED { self.tolerance_f } else { self.tolerance_t },",
     "impl DevicePolicy {\n    pub fn under(&self, profile: u8) -> Policy {\n        Policy {\n            profile,\n            min_centres: floor_centres(profile, self.min_centres),\n            tolerance: self.tolerance_t,"),
    ("policy: a site's tolerance for T under F", PO, "impl SitePolicy {\n    pub fn under(&self, profile: u8) -> Policy {\n        Policy {\n            profile,\n            min_centres: floor_centres(profile, self.min_centres),\n            tolerance: if profile == FEDERATED { self.tolerance_f } else { self.tolerance_t },",
     "impl SitePolicy {\n    pub fn under(&self, profile: u8) -> Policy {\n        Policy {\n            profile,\n            min_centres: floor_centres(profile, self.min_centres),\n            tolerance: self.tolerance_t,"),

    # ---------------------------------------------------------------- 9.5: evaluation
    ("eval: the site's leg alone", PO, "self.eval(&l.device_claim).min(self.eval(&l.site_claim))", "self.eval(&l.site_claim)"),
    ("eval: the device's leg alone", PO, "self.eval(&l.device_claim).min(self.eval(&l.site_claim))", "self.eval(&l.device_claim)"),
    ("eval: the largest centre, whatever the tolerance", PO, "values.get(f as usize).copied().unwrap_or(0)", "values.first().copied().unwrap_or(0)"),
    ("eval: a breached centre counts", PO, "let v_c = if self.touched(l, established_at) { 0 } else {", "let v_c = if false { 0 } else {"),
    ("eval: a breach of any centre", PO, "*c == leg.centre_id && touches(", "touches("),
    ("eval: a breach that began 1,200 seconds after does not touch", PO, "if u128::from(start) > u128::from(established_at) + u128::from(SPREAD) {", "if u128::from(start) >= u128::from(established_at) + u128::from(SPREAD) {"),
    ("eval: a breach that began 1,201 seconds after touches", PO, "if u128::from(start) > u128::from(established_at) + u128::from(SPREAD) {", "if u128::from(start) > u128::from(established_at) + u128::from(SPREAD) + 1 {"),
    ("eval: a breach that began later touches", PO, "if u128::from(start) > u128::from(established_at) + u128::from(SPREAD) {", "if false {"),
    ("eval: the sum wraps at the end of time", PO, "if u128::from(start) > u128::from(established_at) + u128::from(SPREAD) {", "if start > established_at.wrapping_add(SPREAD) {"),
    ("eval: a breach that ended never touches", PO, "    !renewed(end, g, e_eff)\n", "    let _ = (g, e_eff);\n    false\n"),
    ("eval: a breach that ended always touches", PO, "    !renewed(end, g, e_eff)\n", "    let _ = (g, e_eff);\n    true\n"),
    ("eval: a first generation is asked for three epochs back", PO, "let back: i128 = if g == 1 { 1 } else { 3 };", "let back: i128 = if g == 1 { 3 } else { 3 };"),
    ("eval: a later generation is asked for one epoch back", PO, "let back: i128 = if g == 1 { 1 } else { 3 };", "let back: i128 = if g == 1 { 1 } else { 1 };"),
    ("eval: generation zero is a first generation", PO, "let back: i128 = if g == 1 { 1 } else { 3 };", "let back: i128 = if g <= 1 { 1 } else { 3 };"),
    ("eval: no allowance for the asker's clock", PO, 'asked_from > i128::from(end) + i128::from(SKEW)', 'asked_from > i128::from(end)'),
    ("eval: 300 seconds past the end is renewed", PO, "asked_from > i128::from(end) + i128::from(SKEW)", "asked_from >= i128::from(end) + i128::from(SKEW)"),
    ("eval: small epochs wrap", PO, "let asked_from = (i128::from(e_eff) - back) * i128::from(EPOCH);", "let asked_from = i128::from(e_eff.wrapping_sub(back as u32)) * i128::from(EPOCH);"),
    ("eval: centres are scored one by one", PO, "            let who = operators.of(l.centre_id);\n", "            let who = Some(l.centre_id);\n"),
    ("eval: centres the manifest does not name are scored one by one", PO, "            let who = operators.of(l.centre_id);\n", "            let who = operators.of(l.centre_id).or(Some(l.centre_id));\n"),
    ("eval: an operator's worst centre", PO, 'Some((_, v_o)) => *v_o = (*v_o).max(v_c),', 'Some((_, v_o)) => *v_o = (*v_o).min(v_c),'),
    ("eval: an operator's first centre", PO, 'Some((_, v_o)) => *v_o = (*v_o).max(v_c),', 'Some((_, v_o)) => *v_o = (*v_o).max(*v_o),'),
    ("eval: a stored record is scored with no operators", L3, "ar.tolerance, &self.operators));", "ar.tolerance, &crate::policy::Operators::default()));"),
    ("eval: level 1 without a trusted exchange", PO, "} else if claim.level == 1 && claim.kex_alts & self.trusted() != 0 {", "} else if claim.level == 1 {"),
    ("eval: bit 15 may be trusted", PO, "self.trusted_kex & 0x7FFF", "self.trusted_kex"),
    ("eval: v_x without the hybrid flag", PO, "u8::from(hybrid_flag == 1 && kex_trusted)", "u8::from(kex_trusted)"),
    ("eval: v_x whatever policy trusts", PO, "u8::from(hybrid_flag == 1 && kex_trusted)", "u8::from(hybrid_flag == 1)"),
    ("eval: old records count", L3, "if p.policy.max_age_days != 0 && now >= ar.established_at.saturating_add(limit) {", "if false {"),
    ("eval: a record counts one second longer", L3, "now >= ar.established_at.saturating_add(limit)", "now > ar.established_at.saturating_add(limit)"),
    ("eval: no warning below the floor", L3, "Ok((level, level < p.policy.min_assurance))", "Ok((level, false))"),

    # ---------------------------------------------------------------- 7.5: first contact
    ("terms: a second first contact is built beside the first", L2, "if let Some(at) = self.attempts.iter().find(|a| a.site_id == site.site_id) {", "if let Some(at) = self.attempts.iter().find(|a| a.site_id == site.site_id && false) {"),
    ("terms: another profile gets the stored request", L2, "if at.profile != profile || at.identity_hash != site.identity_hash || at.hybrid.is_some() != hybrid.is_some() {", "if at.identity_hash != site.identity_hash || at.hybrid.is_some() != hybrid.is_some() {"),
    ("terms: another identity key gets the stored request", L2, "if at.profile != profile || at.identity_hash != site.identity_hash || at.hybrid.is_some() != hybrid.is_some() {", "if at.profile != profile || at.hybrid.is_some() != hybrid.is_some() {"),
    ("terms: another key exchange gets the stored request", L2, "if at.profile != profile || at.identity_hash != site.identity_hash || at.hybrid.is_some() != hybrid.is_some() {", "if at.profile != profile || at.identity_hash != site.identity_hash {"),
    ("terms: the same terms are refused", L2, "if at.profile != profile || at.identity_hash != site.identity_hash || at.hybrid.is_some() != hybrid.is_some() {", "if true {"),
    ("fc: another identity than the pin", L2, "if self.pairings.iter().any(|p| p.site_id == site.site_id && p.identity_hash != site.identity_hash) {", "if false {"),
    ("fc: the response may name another request", L2, "if resp.fc_hash.0 != h(&at.request) {", "if false {"),
    ("fc: the all-zero pairing_id", L2, "if resp.pairing_id.is_zero() {", "if false {"),
    ("fc: any certificate of the right algorithm", L2, ".find(|k| k.cert_id == resp.cert_id.0 && k.sig_alg == resp.sig_alg)", ".find(|k| k.sig_alg == resp.sig_alg)"),
    ("fc: a certificate of another algorithm", L2, ".find(|k| k.cert_id == resp.cert_id.0 && k.sig_alg == resp.sig_alg)", ".find(|k| k.cert_id == resp.cert_id.0)"),
    ("fc: the signature is not checked", L2, ".map_err(|_| Refused::Signature)?;", ".map_err(|_| Refused::Signature).ok();"),
    ("fc: the signature is checked after the key exchange", [(L2, VERIFY, ""), (L2, STEP5, VERIFY + STEP5)]),
    ("fc: the signature covers the record the site sealed", [(L2, VERIFY, ""), (L2, "        if !ct_eq(&sealed, &ar) {", "        pq::verify(key.sig_alg, &key.public_key, &kdf::fc_sig_message(head, &sealed), &resp.signature.0).map_err(|_| Refused::Signature)?;\n        if !ct_eq(&sealed, &ar) {")]),
    ("fc: the sealed record is not compared", L2, "if !ct_eq(&sealed, &ar) {", "if false {"),
    ("fc: the old pairing is kept beside the new", L2, "            d.pairings.retain(|p| &p.site_id != site_id);\n            let id = pairing.pairing_id;", "            let id = pairing.pairing_id;"),
    ("fc: the attempt is kept after it completes", L2, "            d.attempts.retain(|a| &a.site_id != site_id);\n            // 3.2", "            // 3.2"),
    ("fc: the pairing starts active", L2, "active: false,", "active: true,"),

    # ---------------------------------------------------------------- 8.4: refresh
    ("refresh: a second while one is pending", L2, "if let Some(x) = &p.pending {", "if let Some(x) = p.pending.as_ref().filter(|_| false) {"),
    ("refresh: another profile gets the stored request", L2, "            if stored.profile != profile {\n                return Err(Refused::Terms);", "            if false {\n                return Err(Refused::Terms);"),
    ("refresh: the same profile is refused", L2, "            if stored.profile != profile {\n                return Err(Refused::Terms);", "            if true {\n                return Err(Refused::Terms);"),
    ("refresh: another identity than the pin", L2, "if p.identity_hash != site.identity_hash {", "if false {"),
    ("refresh: the policy changes before the site commits", L2, "d.pairing_mut(&site_id)?.pending = Some(PendingRefresh { key, policy: built.policy, ar: built.record, request: built.request });",
     "let p = d.pairing_mut(&site_id)?;\n            p.policy = built.policy;\n            p.pending = Some(PendingRefresh { key, policy: built.policy, ar: built.record, request: built.request });"),

    # ---------------------------------------------------------------- 8.2, 8.5: sessions
    ("session: the accept tag is not checked", L3, "if !ct_eq(&accept.tag.0, &kdf::accept_tag(&keys.k_acc, &attempt.open, &accept.site_nonce.0)) {", "if false {"),
    ("session: an accept adopts nothing", L3, "            if let Some(which) = which {\n                adopt(p, which)?;\n            }\n", "            let _ = which;\n"),
    ("session: a record of another session", L3, "if rec.sess_id.0 != session.sess_id {", "if false {"),
    ("session: a record out of sequence", L3, "if rec.seq != session.rx_seq {", "if false {"),
    ("session: a record ahead of sequence", L3, "if rec.seq != session.rx_seq {", "if rec.seq < session.rx_seq {"),
    ("session: the sequence does not move", L3, "        session.rx_seq += 1;\n", ""),
    ("session: an advance from a site is read", L3, "RecordContent::Advance { .. } | RecordContent::Refresh(_) => return Err(Refused::RecordType),", "RecordContent::Advance { .. } | RecordContent::Refresh(_) => Received::Close,"),
    ("session: a state record of any generation moves the device", L3, "if Some(generation) == p.gen.checked_add(1) {", "if true {"),
    ("session: a state record naming the current key moves the device", L3, "*w != Which::Current && ct_eq(&kdf::sid(key), &sid.0)", "ct_eq(&kdf::sid(key), &sid.0)"),
    ("session: a state record with any sid moves the device", L3, "*w != Which::Current && ct_eq(&kdf::sid(key), &sid.0)", "*w != Which::Current"),
    ("session: a state record adopts nothing", L3, "                            if let Some(which) = found {\n                                adopt(p, which)?;\n                                adopted = Some(which);\n                            }\n", "                            let _ = found;\n"),
    ("session: an advance keeps the pending refresh", L3, "            p.pending = None;\n", ""),
    ("session: the generation does not move", L3, "    p.gen = next;\n", ""),
    ("session: a refresh keeps the old policy", L3, "            p.policy = x.policy;\n", ""),
    ("session: a refresh adds no record", L3, "            p.history.push(x.ar);\n", "            let _ = x.ar;\n"),
    ("session: the pairing never becomes active", L3, "                p.active = true;\n", ""),
    ("session: no limit on records", L3, "if range::seq(self.tx_seq).is_err() {", "if false {"),
    ("session: the limit is one early", L3, "if range::seq(self.tx_seq).is_err() {", "if range::seq(self.tx_seq + 1).is_err() {"),
    ("session: an advance for a pairing that is gone", L3, "        if p.pairing_id != session.pairing_id {\n            return Err(Refused::State(\"the session is for a pairing that is gone\"));\n        }\n        session.seal(&RecordContent::Advance { base: p.gen })", "        session.seal(&RecordContent::Advance { base: p.gen })"),
    ("session: a refresh for a pairing that is gone", L3, "        if p.pairing_id != session.pairing_id {\n            return Err(Refused::State(\"the session is for a pairing that is gone\"));\n        }\n        let x = p.pending", "        let x = p.pending"),
    ("session: a record moves a pairing made later", L3, "let p = d.pairings.iter_mut().find(|p| p.site_id == site_id && p.pairing_id == pairing_id);\n            let received", "let p = d.pairings.iter_mut().find(|p| p.site_id == site_id);\n            let received"),
    ("session: the candidates lose the next key", L3, "let mut out = vec![(Which::Current, p.pk.clone()), (Which::Next, kdf::advance(&p.pk, &p.pairing_id, next))];", "let mut out = vec![(Which::Current, p.pk.clone())];"),

    # ---------------------------------------------------------------- the stored state
    ("state: any magic", ST, "if r.take(4)? != MAGIC {", "if r.take(4)?.is_empty() {"),
    ("state: any version", ST, "if r.u8()? != VERSION {", "if r.u8()? == 255 {"),
    ("state: bytes after the end", ST, "        r.end()?;\n        Ok(Device {", "        Ok(Device {"),
    ("state: any byte is a flag", ST, "_ => Err(Refused::Stored(\"flag\")),", "_ => Ok(true),"),
    ("state: a refusal leaves a change behind", ST, "        let mut next = self.clone();\n        let out = f(&mut next)?;\n        *self = next;", "        let out = f(self)?;"),
    ("state: the returned bytes are stale", ST, "        let mut next = self.clone();\n        let out = f(&mut next)?;\n        *self = next;\n        Ok(crate::Write { state: self.to_bytes(), out })", "        let mut next = self.clone();\n        let out = f(&mut next)?;\n        let state = self.to_bytes();\n        *self = next;\n        Ok(crate::Write { state, out })"),
    ("state: any profile floor", ST, "if policy.profile_floor != crate::policy::FEDERATED && policy.profile_floor != crate::policy::TRUSTED {", "if false {"),
    # ---------------------------------------------------------------- the facade: addresses (6.9)
    ("url: any scheme", FA, "if scheme != \"https\" && scheme != \"http\" {", "if false {"),
    ("url: any path", FA, "if !(path.is_empty() || path == \"/\" || path == PATH) {", "if false {"),
    ("url: a host that is not ASCII", FA, "if authority.is_empty() || !authority.is_ascii() {", "if authority.is_empty() {"),
    ("url: user information, a query, a fragment", FA, "if authority.contains(['@', '?', '#', ' ']) {", "if false {"),
    ("url: a host of any length", FA, "if authority.len() > 255 {", "if false {"),
    ("url: a host of 255 bytes is refused", FA, "if authority.len() > 255 {", "if authority.len() >= 255 {"),
    ("url: the host keeps its case", FA, "let host = host.to_ascii_lowercase();", "let host = host.to_string();"),
    ("url: the trailing dot stays", FA, "let host = host.strip_suffix('.').unwrap_or(&host);", "let host = &host[..];"),
    ("url: a host that ends in two dots", FA, "if host.is_empty() || host.ends_with('.') {", "if host.is_empty() {"),
    ("url: a port with a sign", FA, "Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) =>", "Some(p) if !p.is_empty() =>"),
    ("url: port 443 is named", FA, "let service_name = if port == 443 {", "let service_name = if false {"),
    ("url: plain HTTP defaults to 443", FA, "            None if scheme == \"https\" => 443,\n", ""),

    # ---------------------------------------------------------------- the facade: enrolment codes
    ('code: white space around a payload is read', FA, 'QrPayload::from_text(code).map_err(', 'QrPayload::from_text(code.trim()).map_err('),
    ('code: a payload inside the old link is read', FA, 'QrPayload::from_text(code).map_err(', 'QrPayload::from_text(code.rsplit_once("q=").map_or(code, |(_, q)| q)).map_err('),
    # The HTTP profile, 7.3: a link that names a centre.
    ('link: a parameter given twice', FA, 'if slot.replace(value).is_some() {', 'if slot.replace(value).is_some() && false {'),
    ('link: any version', FA, 'if v != Some("1") {', 'if v.is_none() {'),
    ('link: no version', FA, 'if v != Some("1") {', 'if v.is_some_and(|v| v != "1") {'),
    ('link: the origin is not decoded', FA, 'let origin = percent_decode(u.ok_or(NOT_ONE)?).ok_or(NOT_ONE)?;', 'let origin = u.ok_or(NOT_ONE)?.to_string();'),
    ('link: a plus sign is a space', FA, '            c => out.push(c),\n        }\n        i += 1;', "            b'+' => out.push(b' '),\n            c => out.push(c),\n        }\n        i += 1;"),
    ('link: a centre that is no decimal number', FA, 'if c.is_empty() || !c.bytes().all(|b| b.is_ascii_digit()) {', 'if false {'),
    ('link: a leading zero', FA, "if c.len() > 1 && c.starts_with('0') {", 'if false {'),
    ('link: centre 0 is refused', FA, "if c.len() > 1 && c.starts_with('0') {", "if c.starts_with('0') {"),
    ('link: the centre is read from the version', FA, 'let c = c.ok_or(NOT_ONE)?;', 'let c = c.or(v).ok_or(NOT_ONE)?;'),
    # The HTTP profile, 4.1: the key exchange of a TLS connection.
    ('tls: a version before 1.3 is read by its group', FA, '    if !tls13 {\n        return Some(0);', '    if false {\n        return Some(0);'),
    ('tls: a group that is not known is another exchange', FA, 'Some(match group? {', 'Some(match group.unwrap_or(0) {'),
    ('tls: a classical group is another exchange', FA, '        23..=33 | 41 | 256..=260 => 0,', '        23..=33 | 41 | 256..=260 => 15,'),
    ('tls: classical, one below 23', FA, '        23..=33 | 41 | 256..=260 => 0,', '        22..=33 | 41 | 256..=260 => 0,'),
    ('tls: classical, one above 33', FA, '        23..=33 | 41 | 256..=260 => 0,', '        23..=34 | 41 | 256..=260 => 0,'),
    ('tls: classical, 33 left out', FA, '        23..=33 | 41 | 256..=260 => 0,', '        23..=32 | 41 | 256..=260 => 0,'),
    ('tls: classical, the groups of RFC 8446 only', FA, '        23..=33 | 41 | 256..=260 => 0,', '        23..=25 | 29 | 30 | 256..=260 => 0,'),
    ('tls: classical, 41 left out', FA, '        23..=33 | 41 | 256..=260 => 0,', '        23..=33 | 256..=260 => 0,'),
    ('tls: classical, one below 41', FA, '        23..=33 | 41 | 256..=260 => 0,', '        23..=33 | 40..=41 | 256..=260 => 0,'),
    ('tls: classical, one above 41', FA, '        23..=33 | 41 | 256..=260 => 0,', '        23..=33 | 41..=42 | 256..=260 => 0,'),
    ('tls: classical, one below ffdhe2048', FA, '        23..=33 | 41 | 256..=260 => 0,', '        23..=33 | 41 | 255..=260 => 0,'),
    ('tls: classical, one above ffdhe8192', FA, '        23..=33 | 41 | 256..=260 => 0,', '        23..=33 | 41 | 256..=261 => 0,'),
    ('tls: a hybrid counts as classical', FA, '        4587..=4591 => 1,', '        4587..=4591 => 0,'),
    ('tls: hybrid, one below: a hybrid with ML-KEM-512', FA, '        4587..=4591 => 1,', '        4586..=4591 => 1,'),
    ('tls: hybrid, one above', FA, '        4587..=4591 => 1,', '        4587..=4592 => 1,'),
    ('tls: hybrid, the first three only', FA, '        4587..=4591 => 1,', '        4587..=4589 => 1,'),
    ('tls: ML-KEM alone counts as a hybrid', FA, '        513 | 514 => 2,', '        513 | 514 => 1,'),
    ('tls: ML-KEM-512 alone counts as ML-KEM', FA, '        513 | 514 => 2,', '        512..=514 => 2,'),
    ('tls: ML-KEM, one above', FA, '        513 | 514 => 2,', '        513..=515 => 2,'),
    ('tls: ML-KEM-1024 left out', FA, '        513 | 514 => 2,', '        513 => 2,'),
    ('rotate: the new secret is never taken', L1, '                    a.revocation = r;\n', '                    let _ = r;\n'),
    ('rotate: the new secret is not there to show', L1, '                    a.revocation_shown = false;\n', ''),
    ('revoke: the secret is given out after it was shown', ST, 'Ok((!a.revocation_shown).then(|| *a.revocation))', 'Ok(Some(*a.revocation))'),
    ('revoke: the secret is never given out', ST, 'Ok((!a.revocation_shown).then(|| *a.revocation))', 'Ok(a.revocation_shown.then(|| *a.revocation))'),
    ('revoke: that the secret was shown is not recorded', ST, '            d.centre_mut(centre_id)?.revocation_shown = true;\n', '            let _ = d.centre_mut(centre_id)?;\n'),
    ('revoke: that the secret was shown is not stored', ST, 'let revocation_shown = flag(&mut r)?;', 'let revocation_shown = flag(&mut r)? && false;'),
    ('revoke: nothing is kept of an account that was replaced', L1, '                d.replaced.push(closing);\n', '                let _ = closing;\n'),
    ('revoke: the request holds the secret of the new account', L1, 'r: old.revocation.clone() };', 'r: revocation.clone() };'),
    ('revoke: the request names another account', L1, 'let closing = Replaced { centre_id, account_id: old.account_id,', 'let closing = Replaced { centre_id, account_id: resp.account_id.0,'),
    ('add: the new account stands beside the one in doubt', L1, '                d.replaced.push(closing);\n            }\n            d.centres.retain(|a| a.centre_id != centre_id);\n', '                d.replaced.push(closing);\n            }\n'),
    ('revoke: the accounts to close are not stored', ST, 'centres, replaced, transfers, attempts, pairings })', 'centres, replaced: { let _ = replaced; Vec::new() }, transfers, attempts, pairings })'),
    ('revoke: a request that was sent stays', L1, 'd.replaced.retain(|x| !(x.centre_id == sent.centre_id && x.account_id == sent.account_id.0 && ct_eq(&x.r[..], &sent.r.0)));', 'd.replaced.retain(|_| true);'),
    ('revoke: any request drops every one', L1, 'd.replaced.retain(|x| !(x.centre_id == sent.centre_id && x.account_id == sent.account_id.0 && ct_eq(&x.r[..], &sent.r.0)));', 'd.replaced.retain(|_| false);'),
    ('revoke: the centre of a request that was sent is not compared', L1, 'd.replaced.retain(|x| !(x.centre_id == sent.centre_id && x.account_id == sent.account_id.0 && ct_eq(&x.r[..], &sent.r.0)));', 'd.replaced.retain(|x| !(x.account_id == sent.account_id.0 && ct_eq(&x.r[..], &sent.r.0)));'),
    ('revoke: the account of a request that was sent is not compared', L1, 'd.replaced.retain(|x| !(x.centre_id == sent.centre_id && x.account_id == sent.account_id.0 && ct_eq(&x.r[..], &sent.r.0)));', 'd.replaced.retain(|x| !(x.centre_id == sent.centre_id && ct_eq(&x.r[..], &sent.r.0)));'),
    ('revoke: the secret of a request that was sent is not compared', L1, 'd.replaced.retain(|x| !(x.centre_id == sent.centre_id && x.account_id == sent.account_id.0 && ct_eq(&x.r[..], &sent.r.0)));', 'd.replaced.retain(|x| !(x.centre_id == sent.centre_id && x.account_id == sent.account_id.0));'),
    ('revoke: the engine hands over no request', FA, 'self.dev.revoke_requests().into_iter().filter_map(|(centre_id, body)| Some(Outgoing { url: self.centre_url(centre_id)?, body, resend: false })).collect()', 'Vec::new()'),
    ('revoke: the request is marked as a repeat', FA, 'Some(Outgoing { url: self.centre_url(centre_id)?, body, resend: false })).collect()', 'Some(Outgoing { url: self.centre_url(centre_id)?, body, resend: true })).collect()'),
    ('revoke: a lost answer counts as sent', FA, 'matches!(reply, Incoming::Reply(body) if body.is_empty()) && self.dev.revoke_sent(&sent.body).is_ok()', 'self.dev.revoke_sent(&sent.body).is_ok()'),
    ('revoke: any reply counts as sent', FA, 'matches!(reply, Incoming::Reply(body) if body.is_empty()) && self.dev.revoke_sent(&sent.body).is_ok()', 'matches!(reply, Incoming::Reply(_)) && self.dev.revoke_sent(&sent.body).is_ok()'),
    ('revoke: an empty answer is not taken', FA, 'matches!(reply, Incoming::Reply(body) if body.is_empty()) && self.dev.revoke_sent(&sent.body).is_ok()', 'matches!(reply, Incoming::Reply(body) if !body.is_empty()) && self.dev.revoke_sent(&sent.body).is_ok()'),
    ('revoke: an answer drops nothing', FA, 'matches!(reply, Incoming::Reply(body) if body.is_empty()) && self.dev.revoke_sent(&sent.body).is_ok()', 'matches!(reply, Incoming::Reply(body) if body.is_empty())'),
    ('transfer: the payload waits for every centre that was asked', L1, '        let mut entries = Vec::new();\n', '        if self.centres.iter().any(|a| a.sent.as_ref().is_some_and(|s| s.req_type == TRANSFER)) {\n            return Err(Refused::Outstanding);\n        }\n        let mut entries = Vec::new();\n'),
    ('transfer: a payload that names no centre', L1, '        if entries.is_empty() {\n            return Err(NONE);', '        if false {\n            return Err(NONE);'),
    ('transfer: the payload carries the t of the request, accepted or not', L1, '                        a.transfer = Some((enrol_id.0, Zeroizing::new(t.0)));\n                    }\n                }\n', '                        a.transfer = Some((enrol_id.0, Zeroizing::new(t.0)));\n                    }\n                }\n                if let (TRANSFER, Ok(Request::Transfer { t, .. }), Some((_, held))) = (req_type, &asked, a.transfer.as_mut()) {\n                    *held = Zeroizing::new(t.0);\n                }\n'),
    ('transfer: a fifth centre is asked', L1, 'if d.centres.iter().filter(|a| a.centre_id != centre_id && a.in_transfer(&enrol_id)).count() >= TRANSFER_CENTRES {', 'if d.centres.iter().filter(|a| a.centre_id != centre_id && a.in_transfer(&enrol_id)).count() > TRANSFER_CENTRES {'),
    ('transfer: any number of centres is asked', L1, 'if d.centres.iter().filter(|a| a.centre_id != centre_id && a.in_transfer(&enrol_id)).count() >= TRANSFER_CENTRES {', 'if d.centres.iter().filter(|a| a.centre_id != centre_id && a.in_transfer(&enrol_id)).count() >= usize::MAX {'),
    ('transfer: the fourth centre is refused', L1, 'if d.centres.iter().filter(|a| a.centre_id != centre_id && a.in_transfer(&enrol_id)).count() >= TRANSFER_CENTRES {', 'if d.centres.iter().filter(|a| a.centre_id != centre_id && a.in_transfer(&enrol_id)).count() >= TRANSFER_CENTRES - 1 {'),
    ('transfer: a payload holds five', L1, 'pub const TRANSFER_CENTRES: usize = 4;', 'pub const TRANSFER_CENTRES: usize = 5;'),
    ('transfer: the centre asked again counts as another', L1, 'if d.centres.iter().filter(|a| a.centre_id != centre_id && a.in_transfer(&enrol_id)).count() >= TRANSFER_CENTRES {', 'if d.centres.iter().filter(|a| a.in_transfer(&enrol_id)).count() >= TRANSFER_CENTRES {'),
    ('transfer: a centre that was asked and has not answered does not count', L1, '        asked || self.transfer.as_ref().is_some_and(|(e, _)| e == enrol_id)\n', '        let _ = asked;\n        self.transfer.as_ref().is_some_and(|(e, _)| e == enrol_id)\n'),
    ('transfer: a centre that accepted does not count', L1, '        asked || self.transfer.as_ref().is_some_and(|(e, _)| e == enrol_id)\n', '        asked\n'),
    ('transfer: a centre asked for another transfer counts', L1, 'Ok(Request::Transfer { enrol_id: e, .. }) if e.0 == *enrol_id));', 'Ok(Request::Transfer { enrol_id: e, .. }) if e.0 == *enrol_id || true));'),
    ('transfer: a centre that accepted another transfer counts', L1, '        asked || self.transfer.as_ref().is_some_and(|(e, _)| e == enrol_id)\n', '        asked || self.transfer.as_ref().is_some_and(|(e, _)| e == enrol_id || true)\n'),
    ('transfer: the first request sets no time', L1, '                d.transfers.push((enrol_id, now));\n', '                d.transfers.push((enrol_id, 0));\n'),
    ('transfer: each request sets the time anew', L1, '            if !d.transfers.iter().any(|(e, _)| *e == enrol_id) {\n', '            d.transfers.retain(|(e, _)| *e != enrol_id);\n            if true {\n'),
    ('transfer: shown a second longer', L1, '    now.saturating_sub(first) >= TRANSFER_SHOWN\n', '    now.saturating_sub(first) > TRANSFER_SHOWN\n'),
    ('transfer: shown a second less', L1, 'pub const TRANSFER_SHOWN: u64 = 600;', 'pub const TRANSFER_SHOWN: u64 = 599;'),
    ('transfer: a clock set back ends the transfer', L1, '    now.saturating_sub(first) >= TRANSFER_SHOWN\n', '    now.wrapping_sub(first) >= TRANSFER_SHOWN\n'),
    ('transfer: a payload past its time', L1, '        if over(*first, now) {\n', '        if false {\n'),
    ('transfer: the time of another transfer', L1, 'let (_, first) = self.transfers.iter().find(|(e, _)| *e == enrol_id).ok_or(NONE)?;', 'let (_, first) = self.transfers.first().ok_or(NONE)?;'),
    ('transfer: no t is deleted when the time is up', L1, '                a.transfer = None;\n                erased += 1;\n', '                erased += 1;\n'),
    ('transfer: the time stays when the transfer has ended', L1, '        self.transfers.retain(|(e, _)| !ended.contains(e));\n', ''),
    ('transfer: every transfer ends at once', L1, '.filter(|(_, first)| over(*first, now)).map(|(e, _)| *e).collect();', '.map(|(e, _)| *e).collect();'),
    ('transfer: the t of every transfer is deleted', L1, '            if a.transfer.as_ref().is_some_and(|(e, _)| ended.contains(e)) {\n', '            if a.transfer.is_some() && !ended.is_empty() {\n'),
    ('transfer: a request ends no transfer', L1, '            let _ = d.end_transfers(now);\n', ''),
    ('transfer: an answer after the end brings the t back', L1, '                    if shown.contains(&enrol_id.0) {\n', '                    if true {\n'),
    ('transfer: the times are not stored', ST, 'centres, replaced, transfers, attempts, pairings })', 'centres, replaced, transfers: { let _ = transfers; Vec::new() }, attempts, pairings })'),
    ('link: white space is taken', FA, 'if link.chars().any(|c| c.is_whitespace() || c.is_control()) {', 'if false {'),
    ('link: a space is taken', FA, 'if link.chars().any(|c| c.is_whitespace() || c.is_control()) {', 'if link.chars().any(|c| c.is_control()) {'),
    ('link: a control character is taken', FA, 'if link.chars().any(|c| c.is_whitespace() || c.is_control()) {', 'if link.chars().any(|c| c.is_whitespace()) {'),
    ('link: an http origin is read', FA, 'if scheme != "https" && !(development && scheme == "http" && plain_loopback(&url)) {', 'if scheme != "https" && scheme != "http" {'),
    ('link: the scheme in any case', FA, 'if scheme != "https" && !(development && scheme == "http" && plain_loopback(&url)) {', 'if !scheme.eq_ignore_ascii_case("https") && !(development && scheme == "http" && plain_loopback(&url)) {'),
    ('link: the development setting is on unasked', FA, 'if scheme != "https" && !(development && scheme == "http" && plain_loopback(&url)) {', 'if scheme != "https" && !(scheme == "http" && plain_loopback(&url)) {'),
    ('link: the development setting takes a plain origin anywhere', FA, 'if scheme != "https" && !(development && scheme == "http" && plain_loopback(&url)) {', 'if scheme != "https" && !(development && scheme == "http") {'),
    ('link: the development setting takes the scheme in any case', FA, 'if scheme != "https" && !(development && scheme == "http" && plain_loopback(&url)) {', 'if scheme != "https" && !(development && plain_loopback(&url)) {'),
    ('link: a host the engine cannot use', FA, 'let url = Endpoint::parse(&origin).map_err(|_| NOT_ONE)?.url;', 'let url = Endpoint::parse(&origin).map(|e| e.url).unwrap_or_else(|_| "https://centre1.example/.well-known/minicrypt".into());'),
    ('loopback: any IPv4 address', FA, 'host.parse::<std::net::Ipv4Addr>().is_ok_and(|a| a.is_loopback())', 'host.parse::<std::net::Ipv4Addr>().is_ok()'),
    ('loopback: any IPv6 address', FA, 'host.parse::<std::net::Ipv6Addr>().is_ok_and(|a| a.is_loopback()));', 'host.parse::<std::net::Ipv6Addr>().is_ok());'),
    ('loopback: a name that begins with the address', FA, "(port.is_empty() || port.starts_with(':')) && host.parse", 'host.parse'),
    ('loopback: an origin over TLS', FA, 'url.strip_prefix("http://").and_then(', 'url.strip_prefix("http://").or(url.strip_prefix("https://")).and_then('),
    ('development: a plain origin anywhere', FA, '        if !plain_loopback(&endpoint.url) {\n', '        if false {\n'),
    ('development: the plain connection is given identifier 0', FA, 'self.enrol_network(endpoint, centre_id, reply, 15, random)', 'self.enrol_network(endpoint, centre_id, reply, 0, random)'),
    ('policy: a centre named twice keeps its first operator', PO, '            out.retain(|(c, _, _)| *c != entry.0);\n', '            if out.iter().any(|(c, _, _)| *c == entry.0) {\n                continue;\n            }\n'),
    ('link: a parameter the reader does not know is refused', FA, '            _ => {\n                others.push(key);\n                continue;\n            }', '            _ => {\n                others.push(key);\n                return Err(NOT_ONE);\n            }'),
    ('link: a parameter with no name', FA, '        if key.is_empty() {\n            return Err(NOT_ONE);\n        }\n        let slot = match key {', '        let slot = match key {'),
    ('link: a parameter the reader does not know, given twice', FA, '            _ if others.contains(&key) => return Err(NOT_ONE),\n', ''),
    ('link: any host and any port', FA, '    if !host_and_port(rest) {\n', "    if rest.contains('/') {\n"),
    ('link: any character in a host', FA, "h.is_empty() || !h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')", 'h.is_empty()'),
    ('link: a host with a hyphen is refused', FA, "b.is_ascii_alphanumeric() || b == b'-' || b == b'.'", "b.is_ascii_alphanumeric() || b == b'.'"),
    ('link: port 0', FA, 'p.parse::<u16>().is_ok_and(|p| p != 0)', 'p.parse::<u16>().is_ok()'),
    ('link: port 1 is refused', FA, 'p.parse::<u16>().is_ok_and(|p| p != 0)', 'p.parse::<u16>().is_ok_and(|p| p > 1)'),
    ('link: anything in brackets', FA, 'if address.parse::<std::net::Ipv6Addr>().is_ok() =>', 'if !address.is_empty() =>'),
    ('link: anything after the brackets', FA, '                None => return false,\n            },\n            _ => return false,', '                None => (None, None),\n            },\n            _ => return false,'),
    ('guard: a centre the manifest held does not have as active', FA, 'if !self.dev.operators().active(centre_id) {', 'if false {'),
    ('guard: any centre the manifest held names', FA, 'if !self.dev.operators().active(centre_id) {', 'if self.dev.operators().of(centre_id).is_none() {'),
    ('guard: every centre named is active', PO, 'self.of(centre_id).is_some() && !self.not_active.contains(&centre_id)', 'self.of(centre_id).is_some()'),
    ('guard: a centre that is not named is active', PO, 'self.of(centre_id).is_some() && !self.not_active.contains(&centre_id)', '!self.not_active.contains(&centre_id)'),
    ('guard: only status 2 is not active', PO, 'filter(|(_, _, status)| *status != 1)', 'filter(|(_, _, status)| *status == 2)'),
    ('guard: status 0 is active', PO, 'filter(|(_, _, status)| *status != 1)', 'filter(|(_, _, status)| *status > 1)'),
    ("guard: the status of a manifest's centre is dropped", PO, '(c.centre_id, c.operator_id, c.status)', '(c.centre_id, c.operator_id, 1)'),
    ('guard: which centres are active is not stored', ST, 'if not_active.contains(c) { 2 } else { 1 }', 'if not_active.contains(c) && false { 2 } else { 1 }'),
    ('guard: the stored centres that are not active in any order', ST, 'if !not_active.is_sorted_by(|a, b| a < b) || not_active.iter().any(', 'if not_active.iter().any('),
    ('guard: a stored centre that is not active and not named', ST, 'if !not_active.is_sorted_by(|a, b| a < b) || not_active.iter().any(|c| !pairs.iter().any(|(named, _)| named == c)) {', 'if !not_active.is_sorted_by(|a, b| a < b) {'),
    ('guard: the guards are not made again when the enrolment begins', FA, 'let (url, _) = self.guard(agreed.centre_id, &agreed.url, plain)?;', 'let url = agreed.url.clone();'),
    ('guard: a link moves where the device reaches a centre it has an account at', FA, '        let kept = held != url;\n        Ok((held, kept))', '        let kept = held != url;\n        Ok((url.to_string(), kept))'),
    ('guard: the owner is not told that the device kept its origin', FA, 'let kept = held != url;', 'let kept = false;'),
    ('guard: the device says it kept its origin when the link names the same', FA, 'let kept = held != url;', 'let kept = true;'),
    ('guard: a link to a centre whose account is whole is offered', FA, '        if !in_doubt {\n            return Err(Reason::Refused(Refused::State("an association with that centre exists")));', '        if !in_doubt && false {\n            return Err(Reason::Refused(Refused::State("an association with that centre exists")));'),
    ('guard: an agreement to another origin is used', FA, 'if url != agreed.url {', 'if false {'),
    ('guard: the origin kept need not be one for a component', FA, 'if !(held.starts_with("https://") || (development && plain_loopback(&held))) {', 'if false {'),
    ('guard: the development setting keeps any plain origin', FA, 'if !(held.starts_with("https://") || (development && plain_loopback(&held))) {', 'if !(held.starts_with("https://") || development) {'),
    ('guard: the development setting is on unasked for an origin kept', FA, 'if !(held.starts_with("https://") || (development && plain_loopback(&held))) {', 'if !(held.starts_with("https://") || plain_loopback(&held)) {'),
    ('guard: any identifier on a plain connection', FA, 'if kex > 15 || (plain && kex != 15) {', 'if kex > 15 {'),
    ('guard: an identifier above 15', FA, 'if kex > 15 || (plain && kex != 15) {', 'if plain && kex != 15 {'),
    ('guard: identifier 15 on every connection', FA, 'if kex > 15 || (plain && kex != 15) {', 'if kex != 15 {'),
    ('guard: the owner is asked while a flow is in progress', FA, '        // The owner is not asked about an enrolment that could not begin.\n        if self.busy() {', '        // The owner is not asked about an enrolment that could not begin.\n        if false {'),
    ('guard: the owner is shown the whole URL', FA, 'self.url.strip_suffix(PATH).unwrap_or(&self.url)', '&self.url'),
    ('guard: the offer under the setting reads as the one without', FA, 'self.offer(read_link(link, true)?, true)', 'self.offer(read_link(link, false)?, true)'),
    ('guard: the offer under the setting guards as the one without', FA, 'self.offer(read_link(link, true)?, true)', 'self.offer(read_link(link, true)?, false)'),
    ('guard: an offer reads with the setting on, unasked', FA, 'self.offer(read_link(link, false)?, false)', 'self.offer(read_link(link, true)?, false)'),
    ('guard: an offer guards with the setting on, unasked', FA, 'self.offer(read_link(link, false)?, false)', 'self.offer(read_link(link, false)?, true)'),
    ('guard: the agreed link asks another centre', FA, 'Engine::component_request(self.centre_id)\n', 'Engine::component_request(self.centre_id.wrapping_add(1))\n'),
    ('revoke: the request is handed out before the first exchange', L1, 'a.centre_id == x.centre_id && a.n == 0', 'a.centre_id == x.centre_id && a.n == 0 && false'),
    ('revoke: the request waits while the device has an account there', L1, 'a.centre_id == x.centre_id && a.n == 0', 'a.centre_id == x.centre_id'),
    ('revoke: an account at another centre holds the request up', L1, 'a.centre_id == x.centre_id && a.n == 0', 'a.n == 0'),
    ('tls: any other exchange is classical', FA, '        _ => 15,\n    })', '        _ => 0,\n    })'),
    ('code: a seed from a code is a network component', FA, '        if observed.channel == channel::NETWORK {\n            return Err(Reason::Input("a seed from a code is not a network component"));', '        if false {\n            return Err(Reason::Input("a seed from a code is not a network component"));'),
    ('network: a component over plain HTTP', FA, 'if !endpoint.url.starts_with("https://") {', 'if false {'),
    ("network: any key exchange", FA, "        if kex > 15 {\n", "        if false {\n"),
    ("network: exchange 15 is refused", FA, "        if kex > 15 {\n", "        if kex >= 15 {\n"),
    ("network: the exchange reported is not the connection's", FA, 'let observed = Observed { channel: channel::NETWORK, subtype: 0, kex };', 'let observed = Observed { channel: channel::NETWORK, subtype: 0, kex: kex ^ 1 };'),
    ("network: a component marked as checked", FA, "self.op = Some(Op::Enrol { centre_id, enrol_id: reply.enrol_id.0, checked: false });", "self.op = Some(Op::Enrol { centre_id, enrol_id: reply.enrol_id.0, checked: true });"),
    ("code: a transfer payload is taken for an optical component", FA, "unwrap_or(if source.is_some() { Observed::TRANSFER } else { Observed::OPTICAL })", "unwrap_or(if false { Observed::TRANSFER } else { Observed::OPTICAL })"),
    ("code: a transfer payload's level is not kept", FA, '[one] => (one.centre_id, one.t.0, Some((one.level, one.kex_alts))),', '[one] => (one.centre_id, one.t.0, Some((one.level.min(0), one.kex_alts))),'),
    ("code: a transfer payload's kex_alts is not kept", FA, '[one] => (one.centre_id, one.t.0, Some((one.level, one.kex_alts))),', '[one] => (one.centre_id, one.t.0, Some((one.level, one.kex_alts & 0))),'),
    ("code: several centres and none named", FA, "                [one] => (one.centre_id, one.s.0, None),\n                _ => return Err(SEVERAL),", "                [one, ..] => (one.centre_id, one.s.0, None),\n                _ => return Err(SEVERAL),"),

    # ---------------------------------------------------------------- the facade: stored state
    ("engine state: any magic", FA, "if r.take(4)? != MAGIC {", "if r.take(4)?.is_empty() {"),
    ("engine state: any version", FA, "if r.u8()? != VERSION {", "if r.u8()? == 255 {"),
    ("engine state: bytes after the end", FA, "        r.end()?;\n        Ok(Engine {", "        Ok(Engine {"),
    ("engine state: any byte is a flag", FA, "_ => Err(Refused::Stored(\"flag\")),", "_ => Ok::<bool, Refused>(true),"),
    ("engine state: any profile", FA, "_ => return Err(Refused::Stored(\"profile\")),", "p => p,"),
    ('engine state: more centres asked than there are', FA, 'if asked > centres.len() || (refresh.is_some() && hybrid) {', 'if refresh.is_some() && hybrid {'),
    ('engine state: all centres asked is refused', FA, 'if asked > centres.len() || (refresh.is_some() && hybrid) {', 'if asked >= centres.len() || (refresh.is_some() && hybrid) {'),
    ("engine state: any flow", FA, "_ => return Err(Refused::Stored(\"flow\")),", "_ => None,"),

    # ---------------------------------------------------------------- the facade: one flow at a time
    ("busy: a site removed during a flow", FA, *busy("    pub fn remove_site(&mut self, site_id: &[u8; 16]) -> Result<(), Reason> {")),
    ('busy: an enrolment during a flow', FA, '    pub fn enrol_begin_with(&mut self, centre_url: &str, code: &str, options: EnrolOptions, _now: u64, mut random: &[u8]) -> Result<Outgoing, Reason> {\n        if self.busy() {', '    pub fn enrol_begin_with(&mut self, centre_url: &str, code: &str, options: EnrolOptions, _now: u64, mut random: &[u8]) -> Result<Outgoing, Reason> {\n        if false {'),
    ("busy: a pairing during a flow", FA, *busy("    pub fn pair_begin(&mut self, site_url: &str, site_identity_hash: [u8; 32], terms: PairTerms, _now: u64, random: &[u8]) -> Result<Outgoing, Reason> {")),
    ("busy: a sign-in during a flow", FA, *busy("    pub fn sign_in_begin(&mut self, site_id: [u8; 16], _now: u64, random: &[u8]) -> Result<Outgoing, Reason> {")),
    ("busy: a record during a flow", FA, *busy("    fn record_begin(&mut self, goal: Goal, data: &[u8]) -> Result<Outgoing, Reason> {")),

    # ---------------------------------------------------------------- the facade: enrolment
    ("enrol: the introducer counts as checked unasked", FA, "            if checked {\n", "            if true {\n"),
    ("enrol: a refusal status is success", FA, "        if done.status != 0 {\n            return Ok(Step::Failed(Reason::Status { centre_id, status: done.status }));", "        if false {\n            return Ok(Step::Failed(Reason::Status { centre_id, status: done.status }));"),
    ('enrol: a cancelled enrolment keeps the centre', FA, 'if self.dev.activate_abandon(centre_id).is_ok() && !self.dev.centre_ids().contains(&centre_id) {\n                    self.centres.retain(|(id, _)| *id != centre_id);\n', 'if self.dev.activate_abandon(centre_id).is_ok() && !self.dev.centre_ids().contains(&centre_id) {\n'),
    ('enrol: a cancelled enrolment forgets where a centre in doubt is', FA, 'if self.dev.activate_abandon(centre_id).is_ok() && !self.dev.centre_ids().contains(&centre_id) {', 'if self.dev.activate_abandon(centre_id).is_ok() {'),

    # ---------------------------------------------------------------- the facade: pairing
    ('pair: any profile', FA, 'if !matches!(profile, None | Some(FEDERATED | TRUSTED)) {', 'if false {'),
    ('pair: a centre the device is not with', FA, '        let centres = if centres.is_empty() { associations(&self.dev) } else { centres };\n        if centres.is_empty() || centres.iter().any(|c| self.dev.account(*c).is_err()) {', '        let centres = if centres.is_empty() { associations(&self.dev) } else { centres };\n        if centres.is_empty() {'),
    ('pair: no centre at all', FA, '        let centres = if centres.is_empty() { associations(&self.dev) } else { centres };\n        if centres.is_empty() || centres.iter().any(|c| self.dev.account(*c).is_err()) {', '        let centres = if centres.is_empty() { associations(&self.dev) } else { centres };\n        if centres.iter().any(|c| self.dev.account(*c).is_err()) {'),
    ('pair: five centres', FA, '        if centres.len() > 4 {\n            return Err(Reason::Input("at most four centres"));\n        }\n        // 7.2: a different identity key', '        if false {\n            return Err(Reason::Input("at most four centres"));\n        }\n        // 7.2: a different identity key'),
    ('pair: another identity key for a paired site', FA, 'if self.dev.pairing_view(&site_id).is_some_and(|v| v.identity_hash != entry.identity_hash) {', 'if false {'),
    ("pair: an online key too long to store", FA, "if terms.online_keys.len() > 255 || terms.online_keys.iter().any(|k| k.public_key.len() > 64) {", "if terms.online_keys.len() > 255 {"),
    ("pair: more online keys than the state can count", FA, "if terms.online_keys.len() > 255 || terms.online_keys.iter().any(|k| k.public_key.len() > 64) {", "if terms.online_keys.iter().any(|k| k.public_key.len() > 64) {"),
    ("pair: the answer to an old request is used as a ticket", FA, "            if *draining {\n", "            if false {\n"),
    ('pair: no ticket at all goes on', FA, '        if grants.is_empty() {\n            let statuses = std::mem::take(statuses);\n            self.op = None;\n            self.forget_unpaired(&site_id);\n', '        if false {\n            let statuses = std::mem::take(statuses);\n            self.op = None;\n            self.forget_unpaired(&site_id);\n'),
    ('pair: profile F with one contribution', FA, 'if self.dev.operators().contributions(associations(&self.dev)) >= 2 {\n            FEDERATED', 'if self.dev.operators().contributions(associations(&self.dev)) >= 1 {\n            FEDERATED'),
    ('pair: the default profile counts centres, and not operators', FA, 'if self.dev.operators().contributions(associations(&self.dev)) >= 2 {\n            FEDERATED', 'if associations(&self.dev).len() >= 2 {\n            FEDERATED'),
    ('pair: profile T whatever the operators', FA, 'if self.dev.operators().contributions(associations(&self.dev)) >= 2 {\n            FEDERATED', 'if false {\n            FEDERATED'),
    # 7.7: too few centres reachable, and no downgrade.
    ('pair: a downgrade to T when a centre gives no ticket', FA, '        if profile == TRUSTED {\n            grants.truncate(1);', '        let profile = if self.dev.operators().contributions(grants.iter().map(|g| g.centre_id)) >= 2 { profile } else { TRUSTED };\n        if profile == TRUSTED {\n            grants.truncate(1);'),
    # 7.1: the default profile is worked out when a pairing starts.
    ('pair: the default profile is worked out when the tickets have come', FA, '        if profile == TRUSTED {\n            grants.truncate(1);', '        let profile = if self.dev.operators().contributions(associations(&self.dev)) >= 2 { FEDERATED } else { TRUSTED };\n        if profile == TRUSTED {\n            grants.truncate(1);'),
    ('pair: the profile the owner named is not taken', FA, 'let profile = profile.unwrap_or(self.default_profile());', 'let profile = profile.filter(|_| false).unwrap_or(self.default_profile());'),
    ('pair: a stored pairing with no profile is read', FA, 'p @ (FEDERATED | TRUSTED) => p,', 'p @ (0 | FEDERATED | TRUSTED) => p,'),
    ("pair: a retiring account is an association", FA, "dev.centre_ids().into_iter().filter(|c| !dev.retiring(*c)).collect()", "dev.centre_ids()"),
    ('pair: profile T keeps every ticket', FA, '        if profile == TRUSTED {\n            grants.truncate(1);', '        if false {\n            grants.truncate(1);'),
    ('pair: a centre whose leg a breach touches is not left out', FA, '        if !clean.is_empty() {\n            grants = clean;', '        if false {\n            grants = clean;'),
    ('pair: a centre known to serve no tickets ends the pairing', FA, '                        Err(Refused::NotServed) => {\n                            statuses.push((centre_id, crate::NOT_SERVED));\n                            *asked += 1;\n                            continue;\n                        }\n', ''),
    ("pair: the site's record is taken as version 0", FA, 'policy: entry.policy, record_version: entry.record_version })', 'policy: entry.policy, record_version: 0 })'),
    ("pair: expired tickets are sent for ever", FA, "if self.dev.contact_expiry(&site_id).is_some_and(|t| now >= t) {", "if false {"),
    ("pair: tickets are given up one second late", FA, "if self.dev.contact_expiry(&site_id).is_some_and(|t| now >= t) {", "if self.dev.contact_expiry(&site_id).is_some_and(|t| now > t) {"),
    ("pair: tickets are given up at the first silence", FA, "if self.dev.contact_expiry(&site_id).is_some_and(|t| now >= t) {", "if self.dev.contact_expiry(&site_id).is_some() {"),
    ('pair: a failed pairing keeps the site', FA, '        if grants.is_empty() {\n            let statuses = std::mem::take(statuses);\n            self.op = None;\n            self.forget_unpaired(&site_id);\n', '        if grants.is_empty() {\n            let statuses = std::mem::take(statuses);\n            self.op = None;\n'),
    ('pair: a pairing the device refuses to build keeps the site', FA, '            Err(e) => {\n                self.op = None;\n                self.forget_unpaired(&site_id);\n                Ok(Step::Failed(Reason::Refused(e)))', '            Err(e) => {\n                self.op = None;\n                Ok(Step::Failed(Reason::Refused(e)))'),
    ("pair: a cancelled pairing keeps its first contact", FA, "                let _ = self.dev.first_contact_abandon(&site_id);\n", ""),
    ("pair: the first advance is skipped", FA, "            if generation == 0 {\n                let record = self.dev.advance_record(&mut session)?;", "            if false {\n                let record = self.dev.advance_record(&mut session)?;"),
    ("session: a later session at generation 0 sends no advance", FA, "            if generation == 0 {\n                let record = self.dev.advance_record(&mut session)?;", "            if generation == 0 && live.goal == Goal::FirstAdvance {\n                let record = self.dev.advance_record(&mut session)?;"),
    ("session: a second advance in a session at generation 0", FA, "if goal == Goal::Advance && live.session.is_some() && self.dev.pairing_view(&live.site_id).is_some_and(|v| v.generation == 0) {", "if false {"),
    ("session: no advance is the owner's to ask for", FA, 'if goal == Goal::Advance && live.session.is_some() && self.dev.pairing_view(&live.site_id).is_some_and(|v| v.generation == 0) {', 'if goal == Goal::Advance && live.session.is_some() {'),
    ("pair: done on a reply with no state record", FA, "Goal::FirstAdvance if answered => self.paired(site_id, now),", "Goal::FirstAdvance if read.is_some() => self.paired(site_id, now),"),
    ("pair: a site that names generation 0 is asked again", FA, "Goal::FirstAdvance if answered => self.paired(site_id, now),", "Goal::FirstAdvance if answered && generation >= 1 => self.paired(site_id, now),"),
    ("session: a sign-in fails when the site names generation 0", FA, "Goal::SignIn if first_advance && answered => {", "Goal::SignIn if first_advance && answered && generation >= 1 => {"),
    ("session: a sign-in is done when the answer to its advance is lost", FA, "Goal::SignIn if first_advance && answered => {", "Goal::SignIn if first_advance => {"),

    # ---------------------------------------------------------------- the facade: sessions
    ("session: a sign-in with no pairing", FA, "        if self.dev.pairing_view(&site_id).is_none() {\n            return Err(Reason::NoPairing);\n        }\n", ""),
    ("session: a second round of candidates is not marked", FA, "let again = live.rounds > 0 || live.tried >= candidates.len();", "let again = live.rounds > 0;"),
    ("pair: a session after one that showed nothing is not marked", FA, "let again = live.rounds > 0 || live.tried >= candidates.len();", "let again = live.tried >= candidates.len();"),
    ('pair: sessions that showed nothing are not counted', FA, '            Goal::FirstAdvance => {\n                live.session = None;\n                live.tried = 0;\n                live.rounds = live.rounds.saturating_add(1);\n', '            Goal::FirstAdvance => {\n                live.session = None;\n                live.tried = 0;\n'),
    ("pair: new tickets after expiry are not marked", FA, "Step::Send(out) => Step::Send(Outgoing { resend: true, ..out }),", "Step::Send(out) => Step::Send(out),"),
    ("session: an advance with no state record is done", FA, "Goal::Advance if answered =>", "Goal::Advance if read.is_some() =>"),

    # ---------------------------------------------------------------- 7.7: every repeat is bounded
    ("repeat: no bound", FA, "                if self.repeats >= self.repeat_limit {", "                if false {"),
    ("repeat: one more than the limit", FA, "                if self.repeats >= self.repeat_limit {", "                if self.repeats > self.repeat_limit {"),
    ("repeat: one fewer than the limit", FA, "                if self.repeats >= self.repeat_limit {", "                if self.repeats + 1 >= self.repeat_limit {"),
    ("repeat: repeats are not counted", FA, "                self.repeats += 1;\n", ""),
    ("repeat: a session that was given up stays", FA, "                    self.live = None;\n                    return Step::Failed(Reason::GaveUp);", "                    return Step::Failed(Reason::GaveUp);"),
    ("repeat: resume keeps the count", FA, "    pub fn resume(&mut self, _now: u64, random: &[u8]) -> Step {\n        self.repeats = 0;\n", "    pub fn resume(&mut self, _now: u64, random: &[u8]) -> Step {\n"),
    ("repeat: a pairing keeps the count of the flow before", FA, "        self.live = None;\n        self.repeats = 0;\n        self.op = Some(Op::Pair", "        self.live = None;\n        self.op = Some(Op::Pair"),
    ("repeat: an enrolment keeps the count of the flow before", FA, "        self.centres.push((centre_id, url));\n        self.repeats = 0;\n", "        self.centres.push((centre_id, url));\n"),
    ("repeat: a network enrolment keeps the count of the flow before", FA, "        self.centres.push((centre_id, endpoint.url));\n        self.repeats = 0;\n", "        self.centres.push((centre_id, endpoint.url));\n"),
    ("repeat: a sign-in keeps the count of the flow before", FA, "        self.repeats = 0;\n        self.live = Some(Live { site_id, goal: Goal::SignIn", "        self.live = Some(Live { site_id, goal: Goal::SignIn"),
    ("repeat: the caller's limit is not taken", FA, '        self.repeat_limit = limit;\n', '        let _ = limit;\n'),
    ("session: an empty data record is handed on", FA, "Received::Data(d) if !d.is_empty() => data.push(d),", "Received::Data(d) => data.push(d),"),
    ("session: a close record is ignored", FA, "Received::Close => return None,", "Received::Close => {}"),
    ("session: a record that does not open is skipped", FA, "                        self.last_refusal = Some(e);\n                        return None;\n", "                        self.last_refusal = Some(e);\n"),
    ("session: a body that ends inside a record", FA, "let (one, more) = rest.split_at_checked(32 + n)?;", "let (one, more) = rest.split_at_checked((32 + n).min(rest.len()))?;"),

    # ================================================================ Draft 0.8, layer 5 and what came with it

    # ---------------------------------------------------------------- 7.5, check 6: centres in use
    ("check 6: a ticket is asked of a centre that is not in use", L1, "        if !self.operators.active(centre_id) {\n            return Err(Refused::CentreNotInUse);\n        }\n        self.begin(centre_id, &Request::Ticket", "        if false {\n            return Err(Refused::CentreNotInUse);\n        }\n        self.begin(centre_id, &Request::Ticket"),
    ("check 6: a ticket of a centre that is not in use is built on", L2, "if legs.iter().any(|l| !self.operators.active(l.centre_id)) {", "if false {"),
    ("check 6: one centre in use is enough", L2, "if legs.iter().any(|l| !self.operators.active(l.centre_id)) {", "if legs.iter().all(|l| !self.operators.active(l.centre_id)) {"),
    ("check 6: a centre that is not in use ends the pairing", FA, "                        Err(Refused::CentreNotInUse) => {\n                            statuses.push((centre_id, crate::NOT_IN_USE));\n                            *asked += 1;\n                            continue;\n                        }\n", ""),
    ("check 6: a centre that is not in use is said to serve no tickets", FA, "statuses.push((centre_id, crate::NOT_IN_USE));", "statuses.push((centre_id, crate::NOT_SERVED));"),
    ("check 6: a centre the reader stopped using is in use", L5, "if stopped.contains(&c.centre_id) { 2 } else { c.status }", "c.status"),

    # ---------------------------------------------------------------- 11.1, 11.3, 12.10: a declared break
    ("break: a table that sets the flag declares none", PO, "let declared_break = t.flags & 1 != 0;", "let declared_break = t.flags & 1 != 0 && false;"),
    ("break: the trusted set stays as the table lists it", PO, "        if self.declared_break {\n            return 0;", "        if false {\n            return 0;"),
    ("break: the flag is not stored", ST, "declared_break: flag(&mut r)?, breaches: Vec::new() };", "declared_break: flag(&mut r)? && false, breaches: Vec::new() };"),
    ("break: a new pairing in hybrid mode is built", L2, "if hybrid.is_some() && self.table.declared_break {", "if false {"),
    ("break: a new pairing in symmetric-only mode is refused", L2, "if hybrid.is_some() && self.table.declared_break {", "if self.table.declared_break {"),
    ("break: the site's own answer counts for the pin", L5, "site_asked = !self.table().declared_break;", "site_asked = true;"),
    ("break: the site's own answer never counts for the pin", L5, "site_asked = !self.table().declared_break;", "site_asked = false;"),

    # ---------------------------------------------------------------- 8.6: the WireGuard key
    ("wg: a key for a pairing that is not active", L3, "        if !p.active {\n            return Err(Refused::State(\"the pairing is not active\"));\n        }\n        Ok(kdf::wg_psk(&p.pk))", "        if false {\n            return Err(Refused::State(\"the pairing is not active\"));\n        }\n        Ok(kdf::wg_psk(&p.pk))"),
    ("wg: a site with no pairing is the state machine's to refuse", FA, "        if self.dev.pairing_view(site_id).is_none() {\n            return Err(Reason::NoPairing);\n        }\n        Ok(self.dev.wg_psk(site_id)?)", "        if false {\n            return Err(Reason::NoPairing);\n        }\n        Ok(self.dev.wg_psk(site_id)?)"),

    # ---------------------------------------------------------------- 10.3, 10.10: manifests
    ("manifest: any manifest is the one pinned by its hash", L5, "if h(manifest) != *hash {", "if false {"),
    ("begin: a first manifest that names another before it", L5, "if decoded.version == 1 && !names_none {", "if false {"),
    ("begin: a later manifest that names none before it", L5, "if decoded.version > 1 && names_none {", "if false {"),
    ("begin: a manifest numbered 0", L5, "        if decoded.version == 0 {\n            return Err(no(Check::ManifestBegin));", "        if false {\n            return Err(no(Check::ManifestBegin));"),
    ("begin: no first manifest is begun from", L5, "if decoded.version == 1 && !names_none {", "if decoded.version == 1 {"),
    ("begin: no later manifest is begun from", L5, "if decoded.version > 1 && names_none {", "if decoded.version > 1 {"),
    ("begin: a manifest numbered 2 that names none before it", L5, "if decoded.version > 1 && names_none {", "if decoded.version > 2 && names_none {"),
    ("manifest: any number follows", L5, "if held.version.checked_add(1) != Some(new.version) {", "if false {"),
    ("manifest: any parent", L5, "if new.prev.0 != h(&self.manifest_bytes) {", "if false {"),
    ("manifest: any date", L5, "if new.issued_at <= held.issued_at {\n            return Err(no(Check::ManifestDate));", "if false {\n            return Err(no(Check::ManifestDate));"),
    ("manifest: the date of the one held is later", L5, "if new.issued_at <= held.issued_at {\n            return Err(no(Check::ManifestDate));", "if new.issued_at < held.issued_at {\n            return Err(no(Check::ManifestDate));"),
    ("manifest: unsigned", L5, "if !enough(held, &signed, &msg.signatures) {", "if false {"),
    ("manifest: signed by its own keys", L5, "if !enough(held, &signed, &msg.signatures) {", "if !enough(new, &signed, &msg.signatures) {"),
    ("manifest: one signature is a threshold", L5, "good >= usize::from(signer.threshold)", "good >= 1"),
    ("manifest: a signature that does not verify is counted", L5, "signer.gov_keys.get(usize::from(s.key_index)).is_some_and(|key| l5::verify(&key.0, message, &s.signature.0).is_ok())", "signer.gov_keys.get(usize::from(s.key_index)).is_some()"),
    ("manifest: a centre is dropped", L5, "if held.centres.iter().any(|old| !new.centres.iter().any(|c| c.centre_id == old.centre_id)) {", "if false {"),
    ("manifest: the witnesses are dropped", L5, "if !held.witnesses.is_empty() && new.witnesses.is_empty() {", "if false {"),
    ("manifest: the snapshots held stay held", L5, "            (c.held, c.witnessed) = (false, false);\n        }\n        Ok(version)", "            let _ = c;\n        }\n        Ok(version)"),
    ("manifest: the one before is not kept", L5, "self.parent = Some(std::mem::replace(&mut self.manifest, msg.manifest));", "self.manifest = msg.manifest;"),
    ("manifest: two under one number, and nobody is told", L5, "if new.version == held.version && bytes != self.manifest_bytes && self.parent.as_ref().is_some_and(|parent| enough(parent, &signed, &msg.signatures)) {", "if false {"),
    ("manifest: the one held, shown again, is a second", L5, "if new.version == held.version && bytes != self.manifest_bytes && self.parent", "if new.version == held.version && self.parent"),
    ("manifest: a second that nobody signed is told", L5, "self.parent.as_ref().is_some_and(|parent| enough(parent, &signed, &msg.signatures))", "self.parent.is_some()"),

    # ---------------------------------------------------------------- 10.3: the policy table
    ("table: under any manifest", L5, "if new.manifest_version != self.manifest.version {", "if false {"),
    ("table: unsigned", L5, "if !enough(&self.manifest, &new.signed_message(), &msg.signatures) {", "if false {"),
    ("table: not above the one held", L5, "if new.version <= held.version {", "if false {"),
    ("table: a lower number, and not the same", L5, "if new.version <= held.version {", "if new.version < held.version {"),
    ("table: any date", L5, "                if new.issued_at <= held.issued_at {", "                if false {"),
    ("table: the date of the one held is later", L5, "                if new.issued_at <= held.issued_at {", "                if new.issued_at < held.issued_at {"),
    ("table: number 0 is taken", L5, "                if new.version == 0 {", "                if false {"),
    ("table: two under one number, and nobody is told", L5, "if new.version == held.version && bytes != *held_bytes {", "if false {"),
    ("table: the one held, shown again, is a second", L5, "if new.version == held.version && bytes != *held_bytes {", "if new.version == held.version {"),
    ("table: the table is not kept", L5, "self.table = Some((msg.table, bytes));", "let _ = (msg.table, bytes);"),
    ("table: with no table held, nothing is trusted", L5, "None => PolicyTable { version: 0, trusted_kex: 0b10, declared_break: false, breaches: Vec::new() },", "None => PolicyTable { version: 0, trusted_kex: 0, declared_break: false, breaches: Vec::new() },"),

    # ---------------------------------------------------------------- 10.3: snapshots
    ("snapshot: a centre that is not active", L5, ".find(|c| c.centre_id == centre_id && c.status == 1)", ".find(|c| c.centre_id == centre_id)"),
    ("snapshot: a centre the reader stopped using", L5, "if self.view(centre_id).is_some_and(|c| c.stopped.is_some()) {", "if false {"),
    ("snapshot: a manifest newer than the one held", L5, "if s.manifest_version > self.manifest.version {", "if false {"),
    ("snapshot: the hash of the manifest is not compared", L5, "if s.manifest_version == self.manifest.version && s.manifest_hash.0 != h(&self.manifest_bytes) {", "if false {"),
    ("snapshot: its centre did not sign it", L5, "if l5::verify(&centre.key.0, &s.signed_message(), &signature.0).is_err() {", "if false {"),
    ("snapshot: dated any time ahead", L5, "if s.time > now.saturating_add(SKEW) {", "if false {"),
    ("snapshot: dated 301 seconds ahead", L5, "if s.time > now.saturating_add(SKEW) {", "if s.time > now.saturating_add(SKEW + 1) {"),
    ("snapshot: dated 300 seconds ahead is refused", L5, "if s.time > now.saturating_add(SKEW) {", "if s.time >= now.saturating_add(SKEW) {"),
    ("snapshot: of any age", L5, "if now > s.time.saturating_add(SNAPSHOT_AGE) {", "if false {"),
    ("snapshot: 24 hours and a second old", L5, "if now > s.time.saturating_add(SNAPSHOT_AGE) {", "if now > s.time.saturating_add(SNAPSHOT_AGE + 1) {"),
    ("snapshot: 24 hours old is refused", L5, "if now > s.time.saturating_add(SNAPSHOT_AGE) {", "if now >= s.time.saturating_add(SNAPSHOT_AGE) {"),
    ("snapshot: a number below the highest accepted", L5, "if s.seq < held.snapshot.seq {", "if false {"),
    ("snapshot: a higher number with no later time", L5, "if s.seq > held.snapshot.seq && s.time <= held.snapshot.time {", "if false {"),
    ("snapshot: a higher number with the same time", L5, "if s.seq > held.snapshot.seq && s.time <= held.snapshot.time {", "if s.seq > held.snapshot.seq && s.time < held.snapshot.time {"),
    ("snapshot: a table newer than the one held", L5, "if s.policy_version > table_version {", "if false {"),
    ("snapshot: the hash of the table is not compared", L5, "if s.policy_version == table_version && table_version != 0 && s.policy_hash.0 != table_hash {", "if false {"),
    ("snapshot: table 0 is compared by a hash", L5, "if s.policy_version == table_version && table_version != 0 && s.policy_hash.0 != table_hash {", "if s.policy_version == table_version && s.policy_hash.0 != table_hash {"),
    ("snapshot: not witnessed, where witnesses are asked for", L5, "if need_witnesses && !witnessed {", "if false {"),
    ("snapshot: witnessed is said of whatever was shown", L5, "(view.newest, view.held, view.witnessed) = (Some(signed), true, witnessed));", "(view.newest, view.held, view.witnessed) = (Some(signed), true, true));"),
    ("snapshot: one dropped with its manifest is shown as held", L5, "let view = self.view(centre_id).filter(|c| c.held)?;\n        view.newest", "let view = self.view(centre_id)?;\n        view.newest"),
    ("snapshot: what was accepted is not held", L5, "(view.newest, view.held, view.witnessed) = (Some(signed), true, witnessed));", "(view.newest, view.held, view.witnessed) = (Some(signed), false, witnessed));"),
    ("witnessed: one fewer than a quorum", L5, "self.manifest.quorum >= 1 && good >= usize::from(self.manifest.quorum)", "self.manifest.quorum >= 1 && good + 1 >= usize::from(self.manifest.quorum)"),
    ("witnessed: under a manifest that names no witnesses", L5, "self.manifest.quorum >= 1 && good >= usize::from(self.manifest.quorum)", "good >= usize::from(self.manifest.quorum)"),
    ("witnessed: signed under the manifest the snapshot names", L5, "let message = snapshot.witness_message(&h(&self.manifest_bytes));", "let message = snapshot.witness_message(&snapshot.manifest_hash.0);"),
    ("witnessed: a signature that does not verify is counted", L5, ".is_some_and(|w| l5::verify(&w.key.0, &message, &s.signature.0).is_ok())", ".is_some()"),
    ("histories: two under one number are not two histories", L5, "if same_number || other_parent {", "if other_parent {"),
    ("histories: another parent is not two histories", L5, "if same_number || other_parent {", "if same_number {"),
    ("histories: the centre goes on being used", L5, "view.stopped = Some((held, signed));", "let _ = (held, signed);"),
    ("histories: the snapshot held stays held", L5, "                    view.stopped = Some((held, signed));\n                    (view.held, view.witnessed) = (false, false);\n", "                    view.stopped = Some((held, signed));\n"),
    ("histories: what the owner was told is told again", L5, "std::mem::take(&mut self.alarms)", "self.alarms.clone()"),
    ("histories: nobody is told", L5, "                self.alarms.push(Alarm::TwoHistories { centre_id });\n", ""),
    ("acted on: a snapshot of any age", L5, "if now > newest.snapshot.time.saturating_add(SNAPSHOT_AGE) {", "if false {"),
    ("acted on: 24 hours old is refused", L5, "if now > newest.snapshot.time.saturating_add(SNAPSHOT_AGE) {", "if now >= newest.snapshot.time.saturating_add(SNAPSHOT_AGE) {"),
    ("acted on: a snapshot taken under the manifest before", L5, "let view = self.view(centre_id).filter(|c| c.held).ok_or(no(Check::NoSnapshot))?;", "let view = self.view(centre_id).ok_or(no(Check::NoSnapshot))?;"),

    # ---------------------------------------------------------------- 10.4: proofs
    ("proof: a leaf that reads two ways", L5, "if !reads_one_way(&leaf.leaf) {", "if false {"),
    ("proof: a site's leaf of any length", L5, "l5::registry::SITES => leaf.value.0.len() == l5::SITE_ENTRY_LEN,\n        _ => false,", "l5::registry::SITES => true,\n        _ => false,"),
    ("proof: a leaf of a registry this version does not define", L5, "l5::registry::SITES => leaf.value.0.len() == l5::SITE_ENTRY_LEN,\n        _ => false,", "l5::registry::SITES => leaf.value.0.len() == l5::SITE_ENTRY_LEN,\n        _ => true,"),
    ("proof: the path is not checked", L5, "if leaf.root(n).map_err(|_| no(Check::Path))? != *root {", "if false {"),
    ("proof: one leaf, of any key", L5, "if at(one)? != asked {", "if at(one)? != asked && false {"),
    ("proof: two leaves that are not neighbours", L5, "if below.index.checked_add(1) != Some(above.index) {", "if false {"),
    ("proof: the key need not lie between the two", L5, "if !(low < asked && asked < high) {", "if false {"),
    ("proof: the key may be the lower leaf", L5, "if !(low < asked && asked < high) {", "if !(low <= asked && asked < high) {"),
    ("proof: the key may be the upper leaf", L5, "if !(low < asked && asked < high) {", "if !(low < asked && asked <= high) {"),
    ("answer: of another centre", L5, "if answer.centre_id != asked {", "if false {"),
    ("answer: made under another snapshot", L5, "if answer.seq != snapshot.seq {", "if false {"),
    ("answer: says present whatever the proof shows", L5, "if entry.is_some() != (answer.present == 1) {", "if false {"),

    # ---------------------------------------------------------------- 10.8, 7.2: the pin
    ("pin: a second pin under any profile", L5, "if again.as_ref().is_some_and(|p| !(profile == FEDERATED && p.report.profile == TRUSTED)) {", "if false {"),
    ("pin: a second pin under F after one under F", L5, "if again.as_ref().is_some_and(|p| !(profile == FEDERATED && p.report.profile == TRUSTED)) {", "if again.as_ref().is_some_and(|_| profile != FEDERATED) {"),
    ("pin: a second pin under T after one under T", L5, "if again.as_ref().is_some_and(|p| !(profile == FEDERATED && p.report.profile == TRUSTED)) {", "if again.as_ref().is_some_and(|p| p.report.profile != TRUSTED) {"),
    ("pin: a profile that is neither F nor T", L5, "if profile != FEDERATED && profile != TRUSTED {\n            return Err(Refused::Input(\"profile\"));", "if false {\n            return Err(Refused::Input(\"profile\"));"),
    ("pin: two answers of one centre", L5, "answers.iter().enumerate().any(|(i, (c, _))| answers.iter().take(i).any(|(other, _)| other == c))", "false"),
    ("pin: profile F from one operator", L5, "            if operators.len() < 2 {", "            if false {"),
    ("pin: profile F counts centres, and not operators", L5, "            if !operators.contains(&operator) {", "            if true {"),
    ("pin: profile F on a snapshot that is not witnessed", L5, "            if !witnessed {\n                return Err(no(Check::PinWitnessed));", "            if false {\n                return Err(no(Check::PinWitnessed));"),
    ("pin: an entry that is suspended", L5, "if entry.status != 1 {", "if false {"),
    ("pin: a record for another site", L5, "            // carries.\"\n            if record.site_id.0 != *site_id {", "            // carries.\"\n            if false {"),
    ("pin: a record the identity key did not sign", L5, "            if l5::verify(&record.identity.0, &record.signed_message(), &signed.signature.0).is_err() {\n                return Err(no(Check::RecordSignature));\n            }\n            // Rule 3", "            if false {\n                return Err(no(Check::RecordSignature));\n            }\n            // Rule 3"),
    ("pin: the entry names another identity key", L5, "if entry.identity_hash.0 != record.identity_hash() {", "if false {"),
    ("pin: the centres name two identity keys", L5, "if best.as_ref().is_some_and(|b| b.identity != record.identity) {", "if false {"),
    ("pin: a record older than the one its entry names", L5, "if entry.record_hash.0 != record.hash() && record.version <= entry.record_version {", "if false {"),
    ("pin: another record under the number its entry names", L5, "if entry.record_hash.0 != record.hash() && record.version <= entry.record_version {", "if entry.record_hash.0 != record.hash() && record.version < entry.record_version {"),
    ("pin: two records under one number, and one is taken", L5, "if best.as_ref().is_some_and(|b| b.version == record.version && *b != record) {", "if false {"),
    ("pin: the record with the lowest version is kept", L5, "if best.as_ref().is_none_or(|b| record.version > b.version) {", "if best.is_none() {"),
    ("pin: the site's own record is for another site", L5, "            let record = signed.record;\n            if record.site_id.0 != *site_id {", "            let record = signed.record;\n            if false {"),
    ("pin: the site's own record is unsigned", L5, "            if l5::verify(&record.identity.0, &record.signed_message(), &signed.signature.0).is_err() {\n                return Err(no(Check::RecordSignature));\n            }\n            if record.identity != best.identity {", "            if false {\n                return Err(no(Check::RecordSignature));\n            }\n            if record.identity != best.identity {"),
    ("pin: the site itself names another key", L5, "if record.identity != best.identity {", "if false {"),
    ("pin: the site's own record is a second under one number", L5, "if record.version == best.version && record != best {", "if false {"),
    ("pin: the site's own newer record is not kept", L5, "            if record.version > best.version {\n                carried.extend(signed.certificates);", "            if false {\n                carried.extend(signed.certificates);"),
    ("pin: a second pin to another key", L5, "if best.identity.0 != pin.identity {", "if false {"),
    ("pin: a second pin to another key, and nobody is told", L5, "                if !self.alarms.contains(&alarm) {\n                    self.alarms.push(alarm);\n                }\n                return Err(no(Check::PinnedKey));", "                let _ = alarm;\n                return Err(no(Check::PinnedKey));"),
    ("pin: a second pin shows another record under the number held", L5, "if best.version == pin.record.version && best != pin.record {", "if false {"),
    ("pin: a second pin takes an older record than the one held", L5, "Some(pin) if pin.record.version >= best.version => (pin.record, pin.certificates),", "Some(pin) if pin.record.version > u32::MAX - 1 => (pin.record, pin.certificates),"),
    ("pin: the report names profile F whatever was asked", L5, "let report = PinReport { profile, centres: answers.len() as u8, site_asked, witnessed };", "let report = PinReport { profile: FEDERATED, centres: answers.len() as u8, site_asked, witnessed };"),
    ("pin: the report counts no centre", L5, "let report = PinReport { profile, centres: answers.len() as u8, site_asked, witnessed };", "let report = PinReport { profile, centres: 0, site_asked, witnessed };"),
    ("pin: the first pin stays beside the second", L5, "        self.pins.retain(|p| &p.site_id != site_id);\n", ""),
    ("pin: two records under one number, and nobody is told", L5, "        if !self.alarms.contains(&alarm) {\n            self.alarms.push(alarm);\n        }\n        no(Check::TwoRecords)", "        let _ = alarm;\n        no(Check::TwoRecords)"),
    ("pin: a first contact under F on a pin under T", L5, "if profile == FEDERATED && pin.report.profile != FEDERATED {", "if false {"),
    ("pin: the state machine is given record number 0", L5, "policy: SitePolicy::from(&pin.record), record_version: pin.record.version })", "policy: SitePolicy::from(&pin.record), record_version: 0 })"),

    # ---------------------------------------------------------------- 10.8: after the pin
    ("record: one under another key than the pinned", L5, "if record.identity.0 != pin.identity {", "if false {"),
    ("record: one the pinned key did not sign", L5, "        if l5::verify(&record.identity.0, &record.signed_message(), &signed.signature.0).is_err() {\n            return Err(no(Check::RecordSignature));\n        }\n        // \"Two records under one number", "        if false {\n            return Err(no(Check::RecordSignature));\n        }\n        // \"Two records under one number"),
    ("record: a second under the number held is not told", L5, "if record.version == pin.record.version && record != pin.record {", "if false {"),
    ("record: one that is not newer is taken", L5, "if record.version <= pin.record.version {", "if false {"),
    ("record: the one held is taken again", L5, "if record.version <= pin.record.version {", "if record.version < pin.record.version {"),
    ("record: the newer one is not kept", L5, "        pin.record = record;\n        Ok(version)", "        let _ = record;\n        Ok(version)"),

    # ---------------------------------------------------------------- 10.8: online keys
    ("cert: one the record does not list", L5, "if !record.cert_ids.iter().any(|listed| listed.0 == cert_id) {", "if false {"),
    ("cert: for another site", L5, "if cert.site_id != record.site_id {", "if false {"),
    ("cert: the identity key did not sign it", L5, "if l5::verify(&record.identity.0, &cert.signed_message(), &cert.signature.0).is_err() {", "if false {"),
    ("cert: of any span", L5, "if cert.not_after <= cert.not_before || cert.not_after - cert.not_before > CERT_LIFE {", "if false {"),
    ("cert: for 90 days and a second", L5, "if cert.not_after <= cert.not_before || cert.not_after - cert.not_before > CERT_LIFE {", "if cert.not_after <= cert.not_before || cert.not_after - cert.not_before > CERT_LIFE + 1 {"),
    ("cert: one that ends when it starts", L5, "if cert.not_after <= cert.not_before || cert.not_after - cert.not_before > CERT_LIFE {", "if cert.not_after < cert.not_before || cert.not_after - cert.not_before > CERT_LIFE {"),
    ("cert: any time before its start", L5, "if now.saturating_add(SKEW) < cert.not_before {", "if false {"),
    ("cert: 301 seconds before its start", L5, "if now.saturating_add(SKEW) < cert.not_before {", "if now.saturating_add(SKEW + 1) < cert.not_before {"),
    ("cert: 300 seconds before its start is refused", L5, "if now.saturating_add(SKEW) < cert.not_before {", "if now.saturating_add(SKEW) <= cert.not_before {"),
    ("cert: after its end", L5, "    if now > cert.not_after {", "    if false {"),
    ("cert: at its end is refused", L5, "    if now > cert.not_after {", "    if now >= cert.not_after {"),
    ("cert: a key is given whatever the date", L5, "        in_date(&cert, now)?;\n", ""),
    ("cert: the keys of a pinned site are given whatever the date", L5, "certified(&pin.record, cert).is_ok() && in_date(cert, now).is_ok()", "certified(&pin.record, cert).is_ok()"),
    ("cert: one the record dropped still gives a key", [(L5, "        pin.certificates.retain(|held| record.cert_ids.iter().any(|listed| listed.0 == held.cert_id()));\n", ""), (L5, "certified(&pin.record, cert).is_ok() && in_date(cert, now).is_ok()", "in_date(cert, now).is_ok()")]),
    ("cert: one that is held is said to be missing", L5, ".filter(|id| !pin.certificates.iter().any(|held| held.cert_id() == *id))", ".filter(|_| true)"),
    ("cert: one held is kept a second time", L5, "        if !pin.certificates.iter().any(|held| held.cert_id() == cert_id) {\n            pin.certificates.push(cert);", "        if true {\n            pin.certificates.push(cert);"),

    # ---------------------------------------------------------------- the reader's stored form
    ("stored reader: another version is read", L5, "if r.u8()? != VERSION {", "if r.u8()? == 0xFF {"),
    ("stored reader: the manifest before is forgotten", L5, "let parent = if flag(&mut r)? { Some(l5::Manifest::decode(&r.bytes32(MAX)?.0)?) } else { None };", "let parent = if flag(&mut r)? { Some(l5::Manifest::decode(&r.bytes32(MAX)?.0)?).filter(|_| false) } else { None };"),
    ("stored reader: the table is forgotten", L5, "Some((l5::PolicyTable::decode(&bytes)?, bytes))", "Some((l5::PolicyTable::decode(&bytes)?, bytes)).filter(|_| false)"),
    ("stored reader: a centre the reader stopped using is forgotten", L5, "let stopped = if flag(&mut r)? { Some((signed(&mut r)?, signed(&mut r)?)) } else { None };", "let stopped = if flag(&mut r)? { Some((signed(&mut r)?, signed(&mut r)?)).filter(|_| false) } else { None };"),
    ("stored reader: a snapshot is not held after a restart", L5, "            let (held, witnessed) = (flag(&mut r)?, flag(&mut r)?);", "            let (held, witnessed) = (flag(&mut r)? && false, flag(&mut r)? && false);"),
    ("stored reader: witnessed is forgotten", L5, "            w.u8(u8::from(c.witnessed));", "            w.u8(0);"),
    ("stored reader: the pins are forgotten", L5, "            pins.push(Pin { site_id, identity, report, record, certificates });\n        }\n        let mut alarms", "            let _ = Pin { site_id, identity, report, record, certificates };\n        }\n        let mut alarms"),
    ("stored reader: the certificates are forgotten", L5, "                certificates.push(l5::OnlineKeyCert::decode(r.take(CERT_LEN)?)?);", "                let _ = l5::OnlineKeyCert::decode(r.take(CERT_LEN)?)?;"),
    ("stored reader: what the owner was not told is forgotten", L5, "Ok(Reader { began_with, manifest, manifest_bytes, parent, table, centres, pins, alarms })", "Ok(Reader { began_with, manifest, manifest_bytes, parent, table, centres, pins, alarms: alarms.into_iter().filter(|_| false).collect() })"),
    ("stored reader: bytes after the end", L5, "        r.end()?;\n        Ok(Reader { began_with", "        Ok(Reader { began_with"),
    ("stored reader: a pin whose record is another site's", L5, "if record.site_id.0 != site_id || record.identity.0 != identity || pins.iter().any(|p| p.site_id == site_id) {", "if record.identity.0 != identity || pins.iter().any(|p| p.site_id == site_id) {"),
    ("stored reader: a pin whose record carries another key", L5, "if record.site_id.0 != site_id || record.identity.0 != identity || pins.iter().any(|p| p.site_id == site_id) {", "if record.site_id.0 != site_id || pins.iter().any(|p| p.site_id == site_id) {"),
    ("stored reader: bytes that are no reader", L5, "if r.take(4)? != MAGIC {", "if r.take(4)?.is_empty() {"),
    ("stored reader: a centre's newest snapshot is forgotten", L5, "let newest = if flag(&mut r)? { Some(signed(&mut r)?) } else { None };", "let newest = if flag(&mut r)? { Some(signed(&mut r)?).filter(|_| false) } else { None };"),
    ("stored reader: centres in any order", L5, "if centres.last().is_some_and(|last| last.centre_id >= centre_id) || newest", "if newest"),
    ("stored reader: one centre twice", L5, "last.centre_id >= centre_id", "last.centre_id > centre_id"),
    ("stored reader: a snapshot of another centre", L5, "newest.as_ref().is_some_and(|n| n.snapshot.centre_id != centre_id) || ", ""),
    ("stored reader: held, with no snapshot", L5, "((held || witnessed) && newest.is_none()) || ", ""),
    ("stored reader: witnessed, and not held", L5, " || (witnessed && !held) {", " {"),
    ("stored reader: one site pinned twice", L5, " || pins.iter().any(|p| p.site_id == site_id) {", " {"),
    ("stored reader: a pin under a profile that is none", L5, "_ => return Err(Refused::Stored(\"profile\")),\n            };\n            let report", "_ => FEDERATED,\n            };\n            let report"),
    ("stored reader: a thing to tell of a kind that is none", L5, "_ => return Err(Refused::Stored(\"alarm\")),", "_ => Alarm::TwoManifests { version: 0 },"),
    ("stored reader: a flag that is neither 0 nor 1", L5, "                _ => Err(Refused::Stored(\"flag\")),", "                _ => Ok(true),"),

    # ---------------------------------------------------------------- the facade: layer 5
    ("engine l5: a manifest that is not the one pinned by its hash", FA, "Some(hash) => layer5::Reader::with_hash(manifest, hash)?,", "Some(_) => layer5::Reader::new(manifest)?,"),
    ("engine l5: another manifest is taken for the one the reader began with", FA, "Some(held) if held.began_with() == new.began_with() => Ok(()),", "Some(held) if held.began_with() == new.began_with() || true => Ok(()),"),
    ("engine l5: a second reader takes the place of the first", FA, "Some(_) => Err(Reason::Refused(Refused::Layer5(Check::ManifestPinned))),", "Some(_) => {\n                self.reader = Some(new);\n                self.apply()\n            }"),
    ("engine l5: the state machine is not told who runs each centre", FA, "            let _ = self.dev.set_operators(operators)?;\n", ""),
    ("engine l5: the state machine is not given the policy table", FA, "            let _ = self.dev.set_policy_table(table)?;\n", ""),
    ("engine l5: what a refused call changed is not given to the state machine", FA, "        let result = f(self.reader.as_mut().ok_or(Reason::NoManifest)?);\n        self.apply()?;\n        Ok(result?)", "        let result = f(self.reader.as_mut().ok_or(Reason::NoManifest)?)?;\n        self.apply()?;\n        Ok(result)"),
    ("engine l5: a pinned site is paired with as an unpinned one", FA, "online_keys: reader.online_keys(&site_id, now), pinned: true };", "online_keys: reader.online_keys(&site_id, now), pinned: false };"),
    ("engine l5: a first contact under F on a pin under T", FA, "        if entry.pinned {\n            self.reader.as_ref().ok_or(Reason::NoManifest)?.pin_allows(&site_id, profile)?;", "        if false {\n            self.reader.as_ref().ok_or(Reason::NoManifest)?.pin_allows(&site_id, profile)?;"),
    ("engine l5: a refresh under F on a pin under T", FA, "if self.site_entry(&site_id)?.pinned {", "if false {"),
    ("engine l5: a pinned site's record is the one held when the pairing began", FA, "        if entry.pinned {\n            return Ok(self.reader.as_ref().ok_or(Reason::NoManifest)?.site_input(site_id)?);", "        if false {\n            return Ok(self.reader.as_ref().ok_or(Reason::NoManifest)?.site_input(site_id)?);"),
    ("engine l5: a pinned site's online keys are those held when the pairing began", FA, "        if entry.pinned {\n            return Ok(self.reader.as_ref().ok_or(Reason::NoManifest)?.online_keys(site_id, now));", "        if false {\n            return Ok(self.reader.as_ref().ok_or(Reason::NoManifest)?.online_keys(site_id, now));"),
    ("engine l5: the reader is not stored", FA, "let reader = if flag(r.u8()?)? { Some(layer5::Reader::from_bytes(&r.bytes32(1 << 26)?.0)?) } else { None };", "let reader = if flag(r.u8()?)? { Some(layer5::Reader::from_bytes(&r.bytes32(1 << 26)?.0)?).filter(|_| false) } else { None };"),
    ("engine l5: that a site is pinned is not stored", FA, "online_keys, pinned: flag(r.u8()?)? });", "online_keys, pinned: flag(r.u8()?)? && false });"),
    ("busy: a pairing with a pinned site during a flow", FA, *busy("    pub fn pair_pinned_begin(&mut self, site_url: &str, terms: PinnedTerms, now: u64, random: &[u8]) -> Result<Outgoing, Reason> {")),
    ("pair: a pairing that sent nothing leaves a flow", FA, "        // Nothing was sent, and nothing is in progress. What was held of the site stays.\n        self.op = None;\n", "        // Nothing was sent, and nothing is in progress. What was held of the site stays.\n"),
    ("pair: a pairing that sent nothing loses what was held of the site", FA, "        self.sites.retain(|s| s.site_id != site_id);\n        self.sites.extend(kept);\n", "        self.sites.retain(|s| s.site_id != site_id);\n"),
    ("enrol: the outcome names no key exchange", FA, ".map(|c| c.record.kex_bit).ok_or(Reason::NothingToDo)?;", ".map(|_| 255u8).ok_or(Reason::NothingToDo)?;"),

    # ---------------------------------------------------------------- the facade: refresh (8.4)
    ("busy: a refresh during a flow", FA, *busy("    pub fn refresh_begin(&mut self, site_id: [u8; 16], terms: RefreshTerms, _now: u64, mut random: &[u8]) -> Result<Outgoing, Reason> {")),
    ("refresh: any profile", FA, "if !matches!(terms.profile, None | Some(FEDERATED | TRUSTED)) {", "if false {"),
    ("refresh: the profile named is not taken", FA, "let profile = terms.profile.unwrap_or(view.policy.profile);", "let profile = terms.profile.filter(|_| false).unwrap_or(view.policy.profile);"),
    ("refresh: with no profile named, profile T", FA, "let profile = terms.profile.unwrap_or(view.policy.profile);", "let profile = terms.profile.unwrap_or(TRUSTED);"),
    ("refresh: a second is begun while one is pending", FA, "        if view.refresh_pending {\n            self.op = Some(Op::Pair", "        if false {\n            self.op = Some(Op::Pair"),
    ("refresh: a centre the device is not with", FA, "let centres = if terms.centres.is_empty() { associations(&self.dev) } else { terms.centres };\n        if centres.is_empty() || centres.iter().any(|c| self.dev.account(*c).is_err()) {", "let centres = if terms.centres.is_empty() { associations(&self.dev) } else { terms.centres };\n        if centres.is_empty() {"),
    ("refresh: five centres", FA, "        if centres.len() > 4 {\n            return Err(Reason::Input(\"at most four centres\"));\n        }\n        let bind = take(&mut random)?;\n        self.op = Some(Op::Pair { site_id, hybrid: false,", "        if false {\n            return Err(Reason::Input(\"at most four centres\"));\n        }\n        let bind = take(&mut random)?;\n        self.op = Some(Op::Pair { site_id, hybrid: false,"),
    ("refresh: a flow that sent nothing stays", FA, "            Ok(Step::Done(_)) => Reason::NothingToDo,\n        };\n        self.op = None;\n", "            Ok(Step::Done(_)) => Reason::NothingToDo,\n        };\n"),
    ("refresh: a new session though one is open", FA, "            if let Some(session) = live.session.as_mut() {\n                let record = self.dev.refresh_record(session)?;", "            if let Some(session) = live.session.as_mut().filter(|_| false) {\n                let record = self.dev.refresh_record(session)?;"),
    ("refresh: whatever the site did, the refresh is made", FA, "            if view.records <= records {\n                return Ok(Step::Failed(Reason::RefreshNotMade));", "            if false {\n                return Ok(Step::Failed(Reason::RefreshNotMade));"),
    ("refresh: one the site committed is said not to be made", FA, "            if view.records <= records {\n", "            if view.records <= records + 1 {\n"),
    ("refresh: giving up sends the refresh again", FA, "Goal::GiveUp => self.dev.advance_record(session)?,", "Goal::GiveUp => self.dev.refresh_record(session)?,"),
    ("refresh: at generation 0 the refresh is not sent after the advance", FA, "                    (true, _, true) => false,", "                    (true, _, true) => true,"),
    ("refresh: a second advance in a session at generation 0", FA, "                        live.goal = Goal::GiveUp;\n                        generation == 0", "                        live.goal = Goal::GiveUp;\n                        false"),
    ("refresh: one not committed is given up by no advance", FA, "                        live.goal = Goal::GiveUp;\n                        generation == 0", "                        live.goal = Goal::GiveUp;\n                        true"),
    ("refresh: a stored flow resumes as a pairing", FA, "let goal = if refresh.is_some() { Goal::Refresh } else { Goal::FirstAdvance };", "let goal = if refresh.is_some() && false { Goal::Refresh } else { Goal::FirstAdvance };"),
    ("refresh: that a stored flow is a refresh is forgotten", FA, "let refresh = if flag(r.u8()?)? { Some(r.u32()?) } else { None };", "let refresh = if flag(r.u8()?)? { Some(r.u32()?).filter(|_| false) } else { None };"),
    ("refresh: a stored refresh in hybrid mode is read", FA, "if asked > centres.len() || (refresh.is_some() && hybrid) {", "if asked > centres.len() {"),
    ("session: data that came with a state record is dropped", FA, "        live.held.append(&mut data);\n", "        live.held.clear();\n"),
    ("session: data an outcome carried is carried again", FA, "self.live.as_mut().map(|l| std::mem::take(&mut l.held)).unwrap_or_default()", "self.live.as_mut().map(|l| l.held.clone()).unwrap_or_default()"),

    # ---------------------------------------------------------------- TLS: what is offered, and what is recorded
    ("tls: a classical group is offered first", TL, "kx_groups: vec![kx_group::X25519MLKEM768, kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1]", "kx_groups: vec![kx_group::X25519, kx_group::X25519MLKEM768, kx_group::SECP256R1, kx_group::SECP384R1]"),
    ("tls: the hybrid group is not offered", TL, "kx_groups: vec![kx_group::X25519MLKEM768, kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1]", "kx_groups: vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1]"),
    ("tls: the hybrid group alone is offered", TL, "kx_groups: vec![kx_group::X25519MLKEM768, kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1]", "kx_groups: vec![kx_group::X25519MLKEM768]"),
    ("tls: what was offered is recorded", TL, "let group = conn.negotiated_key_exchange_group().map(|g| u16::from(g.name()));", "let group = conn.negotiated_key_exchange_group().map(|_| 4588u16);"),
    ("tls: nothing is recorded", TL, "?.push(kex);", "?.retain(|seen| *seen != kex || true);"),
    ("tls: the certificates of the file are not trusted", TL, "roots.add(cert.map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;", "let _ = cert.map_err(|e| e.to_string())?;"),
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
    assert toml.count('path = "../core"') == 2, "Cargo.toml no longer names ../core twice"
    (work / "Cargo.toml").write_text(toml.replace('path = "../core"', f'path = "{core}"'))
    shutil.copy(ROOT / "Cargo.lock", work / "Cargo.lock")


MEMORY = 4 << 30      # bytes of address space a test binary may have
SECONDS = 120         # wall-clock time the test binaries of one mutant may take together


# A mutant may loop or allocate without end, and that must cost the machine nothing. The test
# binary is started by this one line of Python, which limits itself and then becomes the
# binary. (`preexec_fn` would do the same, and can deadlock in a program with threads.)
LIMITED = [sys.executable, "-c", f"import os, resource, sys; resource.setrlimit(resource.RLIMIT_AS, ({MEMORY}, {MEMORY})); os.execv(sys.argv[1], sys.argv[1:])"]


def run_tests(work, target, threads):
    """Builds the tests, then runs each test binary under a memory limit, all of them within
    a time limit. Returns "pass", "fail", "compile", "memory" or "timeout", and the output.

    The limits are on the test binaries only. The compiler is not what a mutant changes."""
    # Tests that read the model's vectors are told where the model is: the copy has moved.
    env = dict(os.environ, MINICRYPT_MODEL=str((ROOT.parent / "model").resolve()))
    env.setdefault("MC_SIG_CACHE", str(ROOT / "target" / "l5-signatures"))
    if threads:
        env.update(CARGO_BUILD_JOBS=str(threads), RUST_TEST_THREADS=str(threads))
    cmd = ["cargo", "test", "--no-run", "--offline", "--features", "cli", "--message-format=json", "--target-dir", str(target)]
    build = subprocess.run(cmd, cwd=work, capture_output=True, text=True, env=env)
    if build.returncode != 0:
        return "compile", build.stdout[-3000:] + build.stderr[-3000:]
    binaries = []
    for line in build.stdout.splitlines():
        if line.startswith("{"):
            m = json.loads(line)
            if m.get("reason") == "compiler-artifact" and m.get("profile", {}).get("test") and m.get("executable"):
                binaries.append(m["executable"])
    assert len(binaries) >= 7 and any(os.path.basename(b).startswith("tls-") for b in binaries), f"cargo named {len(binaries)} test binaries"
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
    """Runs the tests against one mutant. Returns what `run_tests` returns."""
    edits = edits_of(mutation)
    saved = {rel: (work / rel).read_text() for rel, _, _ in edits}
    changed = dict(saved)
    for rel, old, new in edits:
        changed[rel] = changed[rel].replace(old, new)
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
    chosen = [m for m in MUTATIONS if not args or any(a in m[0] for a in args)]
    names = [m[0] for m in MUTATIONS]
    assert len(names) == len(set(names)), "two mutations share a name"
    if "--list" in sys.argv:
        print("\n".join(m[0] for m in chosen))
        return
    works = [(WORK.with_name(f"crate-{k}"), TARGET.with_name(f"target-{k}")) for k in range(jobs)]
    for work, _ in works:
        prepare(work)
    # Every mutation must apply before anything is run: a text that has moved is found now.
    for m in MUTATIONS:
        texts = {}
        for rel, old, new in edits_of(m):
            text = texts.get(rel) or (works[0][0] / rel).read_text()
            if text.count(old) != 1:
                sys.exit(f"{m[0]}: the text to replace occurs {text.count(old)} times in {rel}, not once")
            texts[rel] = text.replace(old, new)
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
    print(f"{n('fail')} of {len(chosen)} caught by a failing test, {n('memory')} stopped by the memory limit, {n('timeout')} by the time limit, "
          f"{n('pass')} survived, {n('compile')} did not compile")
    sys.exit(0 if n("fail") == len(chosen) else 1)


if __name__ == "__main__":
    main()
