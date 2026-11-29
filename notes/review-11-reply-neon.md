# Review 11: The Rebuilt Hand-Over and Last-Call Design of Draft 0.8 (Neon)

Written 29 November 2026 in response to [`notes/review-request-11.md`](review-request-11.md).

I read Sections 10.5–10.7, 10.10–10.11, and 13.2 of [`drafts/Minicrypt Protocol Specification (Draft 0.8).md`](../drafts/Minicrypt%20Protocol%20Specification%20(Draft%200.8).md) first as the only source, then [`notes/review-11-assessment.md`](review-11-assessment.md), [`drafts/Minicrypt over HTTP (Draft 0.2).md`](../drafts/Minicrypt%20over%20HTTP%20(Draft%200.2).md), and [`model/l5.py`](../model/l5.py). All three schedules below were executed and verified directly against `model/l5.py` under `AGREED5`.

## Verdict

The pivot to **`bare_seal` + `last_call`** is a major architectural improvement. Dropping carried counts and carried objections from `WitnessSeal` eliminates an entire family of hand-over accounting bugs, bounds per-centre witness state cleanly (**L2 holds**), and makes I12 and I13 genuinely arguable.

However, I found **three verified schedules** against the current model and text—one breaks the spirit and cross-manifest boundary of **S1** with **zero dishonest witnesses**, and two break **L1**—plus a handful of text gaps in Sections 10.5–10.7:

| Finding | Claim touched | Verified in `model/l5.py` | Fix |
| --- | --- | --- | --- |
| **1. Non-quorum `self.settled` survives `take_manifest()`** (Q2, Q1) | **S1 / I13** | **Yes (0 dishonest witnesses):** 4-of-5 roster blocked by 2 honest objectors (`n - q + 1 = 2`), shrinks to 3-of-4 keeping the 3 settled witnesses + 1 objector → Roster 2 witnesses `K_thief` **10 seconds into Manifest 2** with no quorum call under Manifest 1 and zero days served under Manifest 2. | Clear `self.settled = set()` in `take_manifest()`. Any *quorum*-signed call from Roster 1 is already restored by `_called_before`. |
| **2. Stale withdrawn objection `(K_1, K_2, D_1)` blocks a later quorum-called `(K_1, K_2, D_2)` on `countersign`** (L1) | **L1** | **Yes:** Honest `ws[2]` heard `(K_1, K_2, D_1)`, was away while centre withdrew `D_1`, announced `D_2`, and got a quorum call on `D_2`; dishonest `ws[3]` then goes silent. Honest centre has 3 reachable honest witnesses, yet `ws[2]` refuses `s6`, `s7`, ... forever via `countersign` (`wsigs = 2`) because `_stands` (`l5.py:1184`) checks `e["identity_hash"] == key[-2]` (`K_2 == K_2`). | In `_called_by` (`l5.py:1011`), drop any objection for `(cid, site_id)` whose `pending == e["pending"]` (or only match `e["identity_hash"] == key[-2]` if no quorum call settled `e["identity_hash"]`). |
| **3. Unsolicited `catch_up` starves an honest centre forever** (Q3) | **L1** | **Yes (0 dishonest witnesses):** Racing 2 witnesses with `catch_up` once a week resets their counts before each call → `call_again` loops forever (verified across 3 full cycles / 21 days, `call_snap wsigs = 2`). | Upgrade `10.5` line 1804 from `SHOULD` to **`MUST`** (operator-gated only; never an unauthenticated public HTTP endpoint). |

---

## Part A: The claims (Questions 1 to 5)

### Question 1: S1 against a quorum's call

**Holds within one manifest—and holds across manifests *once* the Question 2 bug (clearing `self.settled` in `take_manifest()`) is fixed.**

Check of the third bullet of I13 (`Draft 0.8`, line 2925):
- Within one manifest $R$: take the earliest snapshot $s^*$ (`s*.time > D`) in an unbroken run of announcement $A = (S, K_{\text{owner}}, K_{\text{new}}, D)$ that receives a quorum of $q$ signatures under $R$.
- Because $s^*$ is the earliest quorum-signed call in the run (and assuming no witness carried a non-quorum individual settlement from $R_0$, see Question 2), every honest witness signing $s^*$ had to satisfy Rules 13 and 14 on its own: 7 full days counted under $R$ and **no objection**.
- If $n - q + 1$ honest witnesses of $R$ hold an objection to $A$ before each signs past $D$, every quorum of $q$ witnesses contains at least $(n - q + 1) + q - n = 1$ of them, so **no $s^*$ can ever reach a quorum under $R$**.
- Could a centre break the run after a quorum call $s^*$ (withdraw $A$ and later re-announce the same `(K_new, D)`) so `_called_before` / `_called_by` misapplies $s^*$ to a second run? **No:** because $s^*.\text{time} > D$ and snapshot timestamps strictly increase, any later snapshot has `time > D`, so `D < time + WAIT`, and Rule 12 (`l5.py:1361`) forbids any honest witness from signing a re-announcement of `(K_new, D)` after $s^*$. That closes the broken-run gap cleanly.

The **only** hole in the induction is a continuing witness carrying a **non-quorum** individual `self.settled` from $R_0$ into $R$ (Question 2 below).

---

### Question 2: S1 across manifests — keeping `self.settled` in `take_manifest()`

**No — I would NOT accept this as within the intended S1, and you should clear `self.settled` in `take_manifest()`.**

It is not merely a harmless "three continuing witnesses settled on three different snapshots of the same roster" edge case. When a manifest **shrinks** the roster (e.g. `4-of-5` → `3-of-4`), keeping individual non-quorum settlements across `take_manifest()` lets a **blocked non-quorum** under Manifest 1 become a **full quorum** under Manifest 2 with **zero dishonest witnesses** and **zero days of notice under Manifest 2**:

**Verified schedule (`model/l5.py`, 0 dishonest witnesses):**
1. **Roster 1 = `4-of-5`** (`ws1[0..4]`, all 5 honest; `2q - n = 3 >= 2`, `n - q + 1 = 2`). Governance's rule is satisfied: `s1` and `s2` (announcing `(K_thief, D)`) are witnessed 5-of-5 under Manifest 1.
2. At `D + 600`, `s3` (past `D`) is signed by **`ws1[0], ws1[1], ws1[2]`** only (`3` of `5` — **NOT a quorum** of Roster 1). Those three add `(cid, S, K_thief, D)` to `self.settled`.
3. Owner delivers its `Withdrawal` to **`ws1[3]` and `ws1[4]`** (`2 == n_1 - q_1 + 1` honest witnesses, **before** either signs past `D`). Roster 1 is completely blocked (`s3` stays at 3/5; no last call and no key change can be witnessed under Manifest 1).
4. **Manifest 2** shrinks the roster to **`3-of-4`** keeping `ws1[0..3]` (dropping `ws1[4]`, still **0 dishonest witnesses**). Every witness calls `take_manifest()`, sealing `s3` / `s2`, and runs `begin()`. Because `take_manifest()` (`l5.py:709–717`) clears `self.noticed` but **does not clear `self.settled`**, `ws1[0..2]` all keep `(cid, S, K_thief, D)` in `self.settled` (and `base` is `s2`, so `held = 3 > 2` means they are not moved in `_go_on`).
5. **10 seconds into Manifest 2**, the centre publishes `s4` replacing `S` with `K_thief`. **`ws1[0], ws1[1], ws1[2]` all sign `s4` (3-of-4 quorum under Manifest 2!)** — verified: `R1 call wsigs: 3 (need 4)`, `R2 change wsigs: 3 (need 3)`, `witnessed under M2: True`, `new id == thief: True`.

*(With 1 dishonest witness in Roster 2, even 2 of 5 settling in Roster 1—leaving 3 honest witnesses unsettled, 2 of whom objected—immediately yields a 3-of-4 quorum under Manifest 2!)*

**Why clearing `self.settled` in `take_manifest()` is strictly better with zero liveness cost:**
- An honest centre only makes the change after a **quorum** of Roster 1 signed a last call (`10.7` line 1953). If a quorum of Roster 1 *did* sign a last call, `_called_before` (`l5.py:975`) restores `self.settled` for **every** witness of Roster 2 (continuing and new alike) from that quorum-signed snapshot!
- If *no* quorum of Roster 1 signed a last call, the honest centre did not make the change and `call_again` re-announces under Manifest 2 anyway.
- Therefore, keeping individual non-quorum `self.settled` across `take_manifest()` has **zero liveness benefit** for an honest centre, contradicts the core design promise (*"Nothing else is handed over. A new roster counts every waiting period for itself, and an owner objects to the witnesses that will sign"*, `10.6` line 1842), and creates the `4-of-5 -> 3-of-4` bypass above. **Clear `self.settled = set()` in `take_manifest()`** (and simplify `10.5` line 1778 accordingly).

---

### Question 3: L1 against re-dating, dishonest witnesses, and catch-ups

1. **Dishonest witnesses alone (no unsolicited catch-ups): L1 holds, EXCEPT for one verified bug in `_stands` (`l5.py:1184`).**
   - With `q` honest reachable witnesses and `< 2q - n` dishonest witnesses, a dishonest witness that signs `snap 1` while an honest witness `W_3` is briefly away and then refuses the last call can force **at most one** 7-day re-announcement (`call_again`). Once all `q` honest witnesses are reachable together, they all start counting the re-announcement together and sign the next last call together.
   - **Verified L1 bug in `_stands` (`l5.py:1184`):** Suppose honest `ws[2]` heard an objection to `(K_1, K_2, D_1)` at `s2`, then went offline while the honest centre legitimately withdrew `D_1` (`s3`), received a new lawful request for the **same** key `K_2` under a **new date `D_2`** (`s4`), and obtained a **quorum last call** for `(K_2, D_2)` (`s5`, signed by `ws[0], ws[1], ws[3]`). Now dishonest `ws[3]` goes silent after `s5`. The honest centre makes the change `K_1 -> K_2` in `s6` and reaches all **`q = 3` honest witnesses (`ws[0], ws[1], ws[2]`)**:
     - `ws[2]` calls `countersign(s6, chain=[s3, s4, s5])`.
     - Because `s3` is missed (`signing=False`), `D_1` is not spent. At `s5`, `_called_by` (`l5.py:1011`) deletes objections matching `(K_2, D_2)` only—leaving `(K_1, K_2, D_1)` in `ws[2].withdrawn`.
     - At `s6` (`signing=True`), `_stands` (`l5.py:1184`) checks `e["identity_hash"] == key[-2]` (`K_2 == K_2`) and **refuses `s6`, `s7`, ... forever** (`wsigs on s6: 2`, `wsigs on s7: 2`)!
     - *(Only manual operator `catch_up(cid, s5)` recovers `ws[2]`.)*
     - **Fix:** In `_called_by` (`l5.py:1011`), when a quorum's last call settles `(site_id, K_2, D_2)`, drop any objection for `(cid, site_id)` with `pending == K_2` (not only exact `pending_from == D_2`), because a quorum has now settled replacing the key with `K_2`.

2. **Unsolicited catch-ups: YES — breaks L1 permanently with ZERO dishonest witnesses (verified).**
   - **Verified schedule (`model/l5.py`, 0 dishonest witnesses):** Before each last call, any unauthenticated attacker holding a witnessed snapshot races `catch_up` (`ask = 2`) to `ws[3]` (1 step behind `ws[0..2]`) and then `ws[2]` (1 step behind `ws[0, 1, 3]`), clearing both witnesses' `self.noticed`. The last call then gets only `2` of `4` signatures, `call_again` pushes the date out 7 days, and repeating once a week keeps the honest centre announcing **forever** (verified across 3 full cycles / 21 days: key never changes, `call_snap wsigs = 2`).
   - **Fix:** Upgrade Section 10.5 line 1804 from `SHOULD` to **`MUST`** (*"A witness MUST catch up only at its operator's word"*), and make explicit in *Minicrypt over HTTP* Section 7.2 that `WitnessRequest(ask=2)` MUST NOT be exposed on an unauthenticated public endpoint.

---

### Question 4: The limit (two manifests after a last call before a quorum signs under the first)

**Keep the governance rule; do not add protocol complexity for this.**

- Your two rejections are right: accepting last calls from arbitrarily old rosters turns key compromise of retired rosters into a permanent hazard, and trusting the centre's word breaks I13. Putting settlements back into `WitnessSeal` would re-introduce the exact state-carrying complexity `bare_seal` was built to eliminate.
- Governance already waits for the current roster to start every centre before issuing the next manifest (`10.10` line 2062). Waiting for a quorum of the current roster to sign one snapshot of every active centre adds essentially zero delay in normal operation—and even in an emergency manifest rotation, it does **not** require waiting an hour for the next scheduled snapshot! Worth adding one sentence in `10.10` pointing out that **re-signing each active centre's latest snapshot immediately after `WitnessStart` (`10.6` line 1916) satisfies the governance rule in seconds** (even if the centre just published a key-change snapshot on a call!).

---

### Question 5: Should a witness hold an objection against the key alone (without the date)?

**No — keep `(key, date)`.**

1. **Replay hazard:** `Withdrawal`s are public (`10.5` line 1813: *"serves the objection it holds... to whoever asks"*). A date-less `Withdrawal` would let any passive observer permanently block a future lawful recovery to the same key.
2. **No security upside against a dishonest centre:** A dishonest centre that wants to harass an owner every week can generate a fresh `K_thief_2`, `K_thief_3`, ... just as easily as a fresh `D_2`, `D_3`, so dropping the date buys nothing against a malicious centre while harming lawful recovery.
3. With `call_again` remembering every date an honest centre gave a request (`10.7` line 1957), an honest centre's own re-dating never voids an owner's objection.

---

## Part B: The text (Questions 6 to 8)

### Question 6: Sections 10.5 to 10.7, read as the only source — where must an implementer guess?

Reading Sections 10.5–10.7 alone:

1. **Rule 14 "past its date" on re-signing an old snapshot (`10.5` lines 1741, 1744, 1773):** Detailed under Question 7 below—Rule 14 does not say whether it compares `snapshot.time > pending_from` (as `l5.py:1246` does) or `witness.clock > pending_from`, which diverge when re-signing an old snapshot under a new manifest.
2. **Re-signing a snapshot already signed under the *current* manifest, and `leaves` on a re-sign (`10.5` line 1744):**
   - Line 1744 says a witness's *first* signature on `last` under the current manifest asks Rules 13 and 14, leaving it implicit that a *repeat* request for the snapshot already signed under the current manifest returns the cached `wsig` **without** re-checking Rules 13 and 14 (important if an objection arrived after signing). State that explicitly.
   - `WitnessRequest(ask=1)` requires the last snapshot to carry `Leaves` (`12.11` line 2692). On a re-sign of `self.last[cid]`, `l5.py:1237–1251` ignores the supplied `leaves` and uses its stored `self.last[cid]["leaves"]`. Two implementers could differ on whether mismatched/corrupt `leaves` on a re-sign returns `Refused` or the cached signature—state which.
3. **`WitnessStart` carrying a quorum last call that is a *strict ancestor* of `base` (`10.6` line 1900 vs `12.11` line 2693):**
   - `10.6` line 1900 lets a quorum last call be `last` **or an ancestor of `last`**, and `l5.py:1005` requires `x["leaves"]` on that last-call snapshot to read its announcements.
   - Yet `12.11` line 2693 only says *"A snapshot it is to start from comes with its leaves and with the witness signatures made under the manifest before"*—it does not state that an ancestor last-call snapshot in `WitnessStart` must **also** carry its `Leaves` and Manifest-$(k-1)$ `wsigs`, nor that a last-call snapshot with missing/invalid leaves in `WitnessStart` is silently ignored (`l5.py:990`) rather than refusing `WitnessStart`.
4. **Late-starting continuing witness already at the latest witnessed `seq` (`10.5` line 1799, `10.6` line 1918 vs `l5.py:1092`):**
   - `10.6` line 1918 says a witness that never received `WitnessStart` starts by catching up to a snapshot signed by a quorum of its own roster under the current manifest, descending from its own last snapshot if it has one.
   - If a continuing witness already signed `snap 5` under Manifest 1 and Roster 2 re-signed `snap 5` under Manifest 2 (before `snap 6` is published), `l5.py:1092` (`s["seq"] <= mine[0]`) **refuses** `catch_up(cid, snap 5)` until `snap 6` exists! State explicitly whether `catch_up` requires strictly higher `seq` (or allows equal `(seq, hash)` when starting late).
5. **Continuing witness `self.settled` vs `10.6` ("nothing else is handed over") (`10.5` line 1778 vs `10.6` line 1842, 1914):** Contradictory in tone and causes the Question 2 bug; resolved cleanly by clearing `self.settled` in `take_manifest()`.
6. **Which roster's witnesses the centre asks in `10.7` "Asking the witnesses" (line 1954):**
   - Says *"every witness it can reach"* without saying *"of the manifest it holds"*. During a manifest transition, two implementers might differ on whether to poll the old roster too.
7. **When a centre forgets saved dates of a request (`10.7` line 1957):**
   - Says *"for as long as the request is announced"*. Add explicitly that once the announcement is withdrawn, replaced by another key, or takes effect, those dates are discarded (so an old withdrawal cannot silently cancel a *future* re-submission of the same key).
8. **Non-deterministic tie-break in `10.6` step 2 (`line 1865`):**
   - Says *"Where all of that holds for two heads under one number, the witness MAY go on from either, or start nothing."* Step 3 (line 1866) already rejects whenever the centre signed both heads under one number—mentioning that makes clear the tie only arises under `>= d` dishonest witnesses (breaking A9).
9. **Rule 13 on `countersign` after a missed withdrawal + new quorum-called announcement for the same key (`10.5` line 1740):** Clarify once Bug #2 (`_called_by` / `_stands`) is fixed.

---

### Question 7: Rule 14 and "The last call" — is "past its date" unambiguous?

**No — ambiguous in two of the three cases:**

1. **At the exact second (`time == pending_from`):**
   - `10.5` "The last call" (`line 1773`) is unambiguous: *"dated **later than** an announcement's date"* (`snapshot.time > pending_from`, strict `>`).
   - `10.5` Rule 14 (`line 1741`) matches `l5.py:1168` (strict `>`), while key replacement (`_identities`, `l5.py:1331`) allows `>=` (non-strict).
   - **Gap in `10.7` line 1956:** *"announces again... whatever is **not yet due**. What is **past its date** keeps it"* leaves the exact second `now == pending_from` unnamed (`l5.py:1468` uses `Env.now < p["start"]` so `==` falls into "past its date", while `l5.py:1643` uses `Env.now > p["start"]` to mark a call!). State explicit inequalities (`<`, `>=`, `>`) in all three places.
2. **On a snapshot signed again under a new manifest (`10.5` line 1744):**
   - **Ambiguous:** Rule 14 says *"shows an announcement past its date"* without saying whether it checks **`snapshot.time > pending_from`** (`l5.py:1246`) or **`witness.clock > pending_from`**. Because a re-signed snapshot *"may be days old"*, `snapshot.time <= pending_from < witness.clock` is a real case where two implementers will diverge. Reword Rule 14 to: *"The snapshot it is asked to sign is **dated later than** an announcement's date (`snapshot.time > pending_from`)..."*.
3. **For a witness whose clock is 300 seconds off:**
   - Once Rule 14 explicitly compares `snapshot.time > pending_from`, whether Rule 14 triggers is independent of the witness's clock (deterministic from the snapshot).
   - The witness's clock enters only in `seen[1] + 7d <= witness.clock`: a constant offset cancels out between `s_announce` and `s_call`, and the 600-second `SHOULD` in `10.7` line 1953 accurately covers up to 300s of signing latency on `s_announce` plus up to 300s of centre-ahead-of-witness skew on `s_call`.

---

### Question 8: Is one snapshot the right patience for an unanswered call (`10.7`)?

**Yes — one hourly snapshot is the right patience.** Because Rule 14 causes every witness that cannot sign the call to refuse the entire snapshot, holding an unanswered call open across multiple snapshots denies *every other site* at that centre witnessed snapshots. One hour gives reachable witnesses plenty of retry attempts during the hour while bounding any disruption to other sites to 1 hour (far below `SNAPSHOT_AGE = 24h`).

**One operational caveat to add to `10.7`:** State *"by the centre's next hourly snapshot"* (or *"at least one snapshot interval later"*), so an event-driven centre that publishes snapshots seconds apart does not accidentally reset a 7-day wait because a witness took 15 seconds to reply.

---

## Part C: What you would remove (Question 9)

### Question 9: Removing the older seal-carrying mechanism from `model/l5.py` — is there anything in it you would keep?

**No — remove all of the old seal-carrying machinery cleanly.** Keeping `seal_carries` / `weighed_seals` / seal-carried objections and counts behind dead switches only adds maintenance weight and confusion now that `bare_seal` + `last_call` replaces them completely.

When removing those code paths and their switch-off tests (`stuffed_seal`, `crowded_out`, `shadowed_objection`, `stale_notice`), just make sure four things that grew out of that era stay:
1. The **32,767 announcement bound** (`_bounded` / `MAX_ANNOUNCED`) on every registry a witness takes.
2. **`owned_objection`** (filing objections under `(cid, site_id, identity_hash, pending, pending_from)`).
3. **`SealMore` carrying `checked_seq || checked_hash`** and refusing non-empty `notices` or `objections` lists (keeping the unchanged wire layout).
4. All fault tests that still constrain the new design (`one_seal`, `raced_start`, `dragged_back`, `stale_catch_up`, `dark_witness`, `backdated_notice`, `returning_centre`, `witnesses_dropped`, `unstarted_roster`, `suspended_across`, `lost_at_handover`, `unserved`, `late_objection`, `objection_and_new_date`, `two_manifests`).
