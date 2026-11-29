# Review 10: Draft 0.8 Layer 5 Text, the Five New Rules, and Four Policy Decisions (Neon)

Written 29 November 2026 in response to [`notes/review-request-10.md`](review-request-10.md) and the four policy questions accompanying it.

I read Section 10 of [`drafts/Minicrypt Protocol Specification (Draft 0.8).md`](../drafts/Minicrypt%20Protocol%20Specification%20(Draft%200.8).md) first as the only source, then Sections 6.10, 7.1–7.5, 9.3–9.5, 12.1–12.2, 12.6, 12.10–12.12, 13.1–13.2, 13.6, [`notes/draft-0.8-changes.md`](draft-0.8-changes.md), [`notes/review-9-assessment.md`](review-9-assessment.md), [`model/l5.py`](../model/l5.py), [`model/mc.py`](../model/mc.py), and [`model/test_l5.py`](../model/test_l5.py). Every schedule reported below was run and verified directly against the current model under `AGREED` / `AGREED5`.

---

## Executive summary

- **The four policy decisions:** Agree with all three decided positions (ML-KEM-512 as identifier 15, unsigned `minicrypt:centre` link with client-side manifest/origin guards, centre-discretion suspension with two small clarifications in 10.7), and recommend a concrete retention floor of **at least 7 days (168 snapshots) with full leaves** (and headers indefinitely) for the open snapshot-retention question.
- **Most serious findings in Review 10 (all verified against the model):**
  1. **Q4 (`u16` seal overflow + 1.96 GB seals):** In Draft 0.8's wire format, a `Withdrawal` is **29,918 bytes** (not the model's 121-byte stub). One dishonest old witness packing 65,535 self-signed junk withdrawals into a `WitnessSeal` creates a **1.96 GB** seal whose entries every honest witness of Roster 2 stores permanently; **one** real owner objection under Roster 2 then reaches `65,536`, crashing `seal_more` on `u16` at the next hand-over (`struct.error: 'H' format requires 0 <= number <= 65535`)—permanently bricking the centre (or dropping real objections if truncated).
  2. **Q3 (`WitnessStart` race permanently bricks an honest centre):** Because `begin()` is idempotent (`if cid in self.open: return`), one dishonest old witness can strip `wsigs` from the snapshots spanning a completed legitimate key change and race `WitnessStart` to 2 of 4 new witnesses before the honest centre arrives. Those 2 witnesses start from the pre-change snapshot, ignore the honest centre's real `WitnessStart`, and permanently refuse all future snapshots (`wsigs` stuck at 2/4 even +100 days later). Also, attaching `d = 2` signatures on a newer snapshot while sealing an older `checked` lets a dishonest witness lift `at` above lagging honest witnesses and drop a 6-day-old notice.
  3. **Q2 (`asked_epoch` breaks under A11's clock triangle and TLS request retries):** (a) Assumption A11 bounds the asker's clock to within 300s of the **centre's** clock, not governance's; a centre +300s ahead of governance and an operator/site +300s ahead of the centre satisfy A11 while sitting **+600s** ahead of governance, breaking `asked_from > end + 300` (`leg_clean == True`). (b) In `mc.py:915`, `Site.component_request` overwrites a single `self.asked[cid]` per centre: retrying in the next epoch before a delayed reply arrives lets a breach-era secret inherit the newer `asked` time and pass `leg_clean == True` with **zero clock skew**. Similarly, 6.10 must bind an operator's `asked` to when the `ExchangeRequest` (`m`) is *first built*, because 6.8 caches `last_resp` (containing `sk`) indefinitely past expiry.
  4. **Q6 (poison seal rejects `begin()` even with 3 honest seals):** One dishonest witness signing a valid seal whose `head` or `checked` is off-chain (e.g. `seq = 0, head != Z64`) causes `begin()` to reject the entire `WitnessStart` (`"the sealed heads are not one history"`) even when a full quorum of 3 honest seals is present.
  5. **Q10 (unmarked decoder gap):** `Snapshot(policy_version = 0, policy_hash != Z64)` was introduced by finding 36 (`12.10` line 2532) *after* the codec comparison, and is missing from `12.1` line 2110's "zero together" exemption table.

---

## Part 0: Word on the four policy decisions

### 1. ML-KEM-512 in TLS earns no credit (recorded as 15; only 768 and 1024 count)
**Agree — keep it.** Minicrypt's own hybrid mode (5.6, A8) sets its PQ floor at ML-KEM-768 (NIST Category 3). Crediting ML-KEM-512 under the same trust bit as ML-KEM-768 would silently lower the PQ security margin and prevent governance from revoking 512 without also revoking 768. Major TLS stacks standardize on `X25519MLKEM768` / `SecP256r1MLKEM768` / `X25519MLKEM1024` anyway. Recording ML-KEM-512 (alone or hybrid) as identifier 15 ("other") is clean and conservative.

### 2. Public centre link `minicrypt:centre?v=1&u=<origin>&c=<centre_id>` (no secret, unsigned)
**Agree with the link design, provided clients enforce three simple guards.** Because the link carries no secret and `centre_id` is checked against the manifest, an unsigned spoofed link (`u=https://evil.example&c=1`) cannot forge Centre 1's snapshots, cannot forge tickets for honest sites, and cannot break Profile F pinning. What it *can* do is phish a user into enrolling a new network component at `evil.example` while believing it is Centre 1 (harvesting `site_id` ticket metadata and giving the user a fake second operator). Because fetching a public snapshot from `u` does not stop a relay attacker from forwarding Centre 1's snapshot, the right mitigations for the HTTP profile / device client are:
1. Refuse the link if `c` is not an active centre in the device's current manifest.
2. Never silently replace the stored origin of an existing association for `c` when a link arrives with a different `u`.
3. Display `u` and `c` (and the operator once operator names exist) to the user before enrolling, and keep centre origins in the manifest (or a centre-signed origin statement) on the roadmap once hosts enter Layer 5.

### 3. Centre may suspend a site with no rule in the draft for when (only what follows)
**Agree.** Reasons for suspension (abuse, billing, legal orders, site request, incident response) are operational policy, not protocol invariants—and a centre can already silently withhold tickets or components. Making suspension explicit in `SiteEntry` turns silent refusal into a visible, witnessed state. Two small sentences to add to 10.7:
1. State explicitly whether an announced **identity replacement** taking effect on a suspended site leaves `status = suspended` (as `model/l5.py` currently does) or resets it to `active`.
2. Note explicitly that a suspended site may still use its snapshot entry to **give up** an unanswered activation (since 10.7 already allows components issued before suspension to activate during it).

### 4. How long a centre keeps old snapshots (currently undecided; keeps all today)
**Set a concrete retention floor in the spec rather than leaving it open.** What actually requires old snapshots *with leaves* is (a) a witness catching up via `every_step` (`WitnessRequest`, `ask = 1`) after a short outage, and (b) a roster hand-over (`WitnessStart`) where `at < top`. A witness absent longer than a week can always `catch_up` (`ask = 2`) to a quorum-witnessed snapshot.
- **Recommendation:** Require a centre to retain full snapshots with leaves for **at least 7 days (168 hourly snapshots)**—matching one full identity-replacement notice window—and at least back to the starting snapshot of the current manifest's roster, while **permitting** pruning of older leaves (and keeping all snapshot headers, which are 292 bytes each ≈ 2.5 MB/year, indefinitely).

---

## Part A: The five rules (Questions 1 to 5)

### Question 1: Can a new witness end up counting an announcement from before any honest witness showed it?

**No, within the witness-clock assumption—with one missing assumption in Section 13.1.**

In `model/l5.py:810–819` (`weighed_seals`), a new witness inherits an announcement only if:
- its starting registry `at` (`self.last[cid]`) shows `(site_id, pending, pending_from)` with `pending != Z32`,
- at least `d = 2q - n` counted seals come from distinct old witnesses with `k["checked"][0] >= at[0]` (each seal names a `site_id` at most once, `l5.py:397`),
- and it sets `since = min(Env.now, times[d - 1] + SKEW)`.

Because fewer than `d` witnesses are dishonest (A9) and `times` is sorted ascending, at least one witness among the `d` earliest (`times[0..d-1]`) is an honest witness `W_h`, so `times[d - 1] >= since(W_h)`. Because `_ancestors(top, ...)` ties both `at` and `checked(W_h)` to one chain and `checked(W_h) >= at`, `W_h` checked every step up to `at` (and if `checked(W_h) > at` and a withdrawal/re-announcement occurred after `at`, `since(W_h)` is strictly *later* than `at`, while `every_step` will also reset the new witness's clock on the withdrawal). And capping at `Env.now` (`min(Env.now, ...)`) can never precede when the new witness itself starts showing `at`.

**One real gap in the text (Section 13.1):** Adding `+300` seconds assumes that any two honest witnesses' clocks differ by at most 300 seconds. Section 13.1 has **no assumption bounding witness clocks** (A11 bounds only sites and operators against centres). Even if every honest witness is within ±300s of true time, an honest old witness 300s slow and an honest new witness 300s fast are **600 seconds apart**, so `times[d - 1] + 300` is 300 seconds *earlier* than the new witness's clock was when the old witness first showed the announcement. Section 13.1 needs an explicit witness-clock assumption (or `+600` seconds if ±300s from true time is intended).

---

### Question 2: Is there a component a site activates whose secret was issued before the time the site's epoch for it implies?

**Yes — in two verified ways (one in the spec's A11, one in the model/implementation of retries).**

#### 2A. A11's clock triangle (+300s + +300s = +600s ahead of governance) — **verified**
Section 13.1 states A11 as:
> *"The clock of a site, and of an operator who asks for a component for it, is within 300 seconds of **the centre's**."*

Meanwhile Section 9.5 (line 1527) compares the asker's epoch against **governance's** `end` with a single 300-second allowance (`asked_from > end + 300`).
- **Verified schedule (`mc.py`):** Breach ends at true/governance time `end = E_0 * 3600 + 3100` (`E_0 = 500_000`, so `end + 300 = E_0 * 3600 + 3400`). Suppose the centre's clock is `+300s` ahead of governance (or during a breach, the attacker sets the centre's clock `+300s` ahead!) and the operator/site clock is `+300s` ahead of the centre's (**satisfying A11**), hence `+600s` ahead of governance.
  1. At true time `E_0 * 3600 + 3050` (**inside the breach**), the operator asks for a component; the operator's clock reads `E_0 * 3600 + 3650` (**epoch `E_0 + 1`**).
  2. At true time `(E_0 + 1) * 3600 + 3000`, the site's clock enters epoch `E_0 + 2` (`<= asked // 3600 + 1`) and builds `req_1` naming `E_0 + 2`.
  3. The thief who kept `sk` answers `req_1` with `e_eff = E_0 + 2` (for `g = 1`; or `E_0 + 4` for `g = 2`).
  4. `Site.component_finish` accepts it (`since[1] = 500002`), and `leg_clean([(start, end)], Env.now, 500002, 1)` returns **`True`** (`asked_from = 500001 * 3600 > end + 300`)!
- **Fix:** A11 must bound the asker's clock to within 300 seconds of **governance's clock (true time)**—not the centre's! (During a breach the centre's clock is attacker-controlled anyway.)

#### 2B. Overwriting `asked` across retries (TLS `mc.py:915` verified with **zero skew**; relay `6.8` cache trap)
1. **TLS path (`mc.py:915`, verified with zero clock skew):**
   `Site.component_request` stores a single scalar `self.asked[cid] = self.now()`.
   - At `E_0 * 3600 + 3289` (inside a breach ending at `E_0 * 3600 + 3290`), the site calls `component_request(cid)` (`self.asked[cid] = E_0 * 3600 + 3289`); the breached centre issues `(comp1, sk1)` and the reply is delayed in flight.
   - At `(E_0 + 1) * 3600` (after the breach ends), the site retries `component_request(cid)`, overwriting `self.asked[cid] = (E_0 + 1) * 3600`.
   - When the delayed `(comp1, sk1)` arrives, `component_begin(cid, comp1, sk1, path=1, ...)` reads the overwritten `self.asked[cid]` (`E_0 + 1`), builds a request at `E_0 + 2`, the thief forges `act2` with `e_eff = E_0 + 2`, and `leg_clean` returns **`True`** (zero clock skew!).
   - **Fix:** Bind `asked` per `SiteComponentRequest` (or never overwrite `self.asked[cid]` with a *later* timestamp while an earlier request is still in flight; keep `min` of outstanding requests' times).
2. **Operator relay path (`6.8` + `6.10`):**
   Section 6.8 caches `last_resp` (which for `req_type = 4` holds `component_id || sk`!) until the next exchange `m + 1`—it does **not** expire `last_resp` after 3,600 seconds or when a breach ends. If an operator's device sends `req_type = 4` during a breach, loses the response, and resends `m` hours later, the honest post-breach centre returns the cached breach-era `(component_id, sk)`. Section 6.10 line 825 ("Whoever asks for a component notes the time") MUST state explicitly that the operator's device notes `asked` when the `ExchangeRequest` is **first built** and keeps that timestamp with the stored request across all retries.
3. *(Model API note: `mc.py:953` silently defaults `asked = self.now()` when `path == 2` and `asked is None`, which bypasses `asked_epoch` if a caller omits `asked`.)*

---

### Question 3: Can a centre and one dishonest old witness choose between the two starting snapshots (`at_seal` vs `at_sig`) to its advantage?

**Not for safety, YES for two severe liveness/griefing attacks—and one of them permanently bricks a 100% honest centre without the centre's cooperation.**

Safety holds: both `at_seal` (`d` seals) and `at_sig` (`d` old-roster signatures) require at least one honest old witness to have checked `at`, and both lie on the single hash chain ending at `top`.

However, **one dishonest old witness** (`ws[3]`) can exploit the choice between `at_seal` and `at_sig` in two verified ways:

#### 3A. Racing `WitnessStart` with stripped `wsigs` permanently bricks an **honest** centre (verified)
- Setup: 100% honest centre, 3-of-4 Roster 1 (`ws[0..2]` honest, `ws[3]` dishonest). `ws[0..3]` sign `s1`. A legitimate identity replacement is announced in `s2` and completed in `s3`, signed 3-of-4 by `ws[0], ws[1], ws[3]` while honest `ws[2]` lagged at `s1`.
- At Manifest 2, `ws[3]` seals `head = s3, checked = s1`, strips `wsigs` from `s2` and `s3`, and sends `WitnessStart` with `[seal(ws[0]), seal(ws[2]), seal(ws[3])]` and `[s1, s2_stripped, s3_stripped]` to **2 of the 4 new witnesses** (`ws2[0], ws2[1]`) *before* the honest centre sends its `WitnessStart`.
- Because `wsigs` were stripped, `at_sig = (0, Z64)` and `at_seal = s1`, so `ws2[0]` and `ws2[1]` start with `self.last[cid] = s1`, `self.floor[cid] = s3`, `self.noticed = {}`, and add `cid` to `self.open`.
- When the honest centre then sends its real `WitnessStart` (with `ws[1]`'s seal and full `wsigs` on `s2, s3`), **`l5.py:756` (`if cid in self.open: return`) ignores it permanently**.
- When the honest centre publishes `s4`, `ws2[0]` and `ws2[1]` replay `s2` (`noticed = Env.now`) and `s3` (`Env.now + WAIT > Env.now` → `Reject` + rollback) **forever**. Only `ws2[2]` and `ws2[3]` sign (`2` of `4`, not a quorum!), so `ws2[0..1]` can never `catch_up()` either.
- **Verified result:** `wsigs on s4: 2`, `wsigs on s5 (+100 days): 2`. **The honest centre is permanently dead under Roster 2.**
- **Fix:** Allow an already-`open` witness that has not yet signed any snapshot under the current manifest to advance `self.last[cid]` (and re-run notice inheritance) if a later `WitnessStart` supplies a newer `at` on the same history (still descending into `top`, or advancing `top` on one history)—and/or allow `catch_up` from a snapshot carrying a quorum of `parent` signatures.

#### 3B. Lifting `at` via `at_sig > at_seal` drops a 6-day-old notice (verified)
- Setup: All 4 old witnesses sign `s2` announcing `(K_new, D)` (served for 6 days). Right before Manifest 2, only `ws[0]` and dishonest `ws[3]` sign `s3` (`d = 2` signatures, still showing `(K_new, D)`). At Manifest 2, `ws[3]` seals `head = s3, checked = s2, notices = []`.
- If `ws[3]` (or the caller) **includes** `s3`'s 2 `wsigs`, `at = max(at_seal=2, at_sig=3) = s3`. Then `l5.py:815` (`k["checked"][0] >= at[0]`) filters out honest `ws[1]` and `ws[2]` (both at `checked = 2 < 3`), leaving only `ws[0]` (`1 < d = 2`), so **the 6-day-old notice is dropped** and restarted at `Env.now`!
- If `s3`'s `wsigs` are omitted, `at = s2`, all 3 honest witnesses pass `checked >= 2`, and the notice is inherited from 6 days earlier.
- **Verified result:** `diff = 5.997 days`. (Delays a legitimate replacement by a week; never hastens one.)

---

### Question 4: Can an objection the owner made be lost, or one the owner did not make stop a lawful change?

- **One the owner did not make stopping a lawful change:** **No.** Under `owned_objection` (`l5.py:1008–1018`), every objection is filed under `(cid, site_id, identity_hash(identity), pending, pending_from)` and matched only against an entry showing `e["identity_hash"] == identity_hash(identity)`. Under A3 and A4, nobody without the site's current identity key can forge a matching withdrawal. A prior owner `K_old` replaced by `K_new` cannot stop `K_new -> K_3`, and an old objection by `K_1` to `(K_2, D_1)` does not block a later replacement `(K_2, D_2)` with `D_2 != D_1`.
- **An objection the owner made being lost (and permanently bricking hand-overs) — YES, via `u16` seal overflow + 1.96 GB seals:**
  `review-9-assessment.md` (line 37) declined to bound `SealMore.objections` on the ground that 65,535 junk objections at 121 bytes is only 8 MB. **Two things go wrong in Draft 0.8:**
  1. In Section 12.10 (line 2595), a real `Withdrawal` is **29,918 bytes**, not 121 bytes. 65,535 self-signed junk withdrawals in one dishonest seal is **1.96 GB** and forces every honest new witness to verify 65,535 SLH-DSA signatures.
  2. Worse, because every honest witness of Roster 2 stores *all* 65,535 junk objections (`10.6` line 1805, `10.11` line 1974: *"It keeps every one it has heard"*), the moment **one** real site owner submits a real withdrawal under Roster 2, every honest witness of Roster 2 holds **`65,536`** objections in `self.withdrawn`. At Manifest 3, `SealMore.objections` is a **`u16`** (`max 65,535`):
     - **Verified in `l5.py`:** `seal_more` crashes with `struct.error: 'H' format requires 0 <= number <= 65535` — **no honest witness can seal for Manifest 3**.
     - If an implementation instead truncates at 65,535 sorted objections, any real owner's withdrawal sorting after 65,535 junk withdrawals (e.g. `site_id = 0x00...00`) is **silently dropped and lost**.
  - **Fix:** Do not keep arbitrary self-signed withdrawals forever. Specifically: (a) when `at == top` (or once a witness's `self.last[cid]` reaches `top`), drop any objection in `self.withdrawn` whose `(site_id, identity_hash)` does not match an entry in `self.last[cid]`, OR (b) even simpler and strictly stronger, only keep an objection whose `(site_id, identity_hash, pending, pending_from)` either matches an active announcement in `self.last[cid]` or has `pending_from >= last["time"] + WAIT` **and** whose `site_id` is in `self.last[cid]` under `identity_hash` (for sites not yet in `at` because `at < top`, hold seal objections provisionally until `countersign` reaches `top` and prune them there, and never copy unvalidated junk objections for unknown keys into a future `WitnessSeal`!).

---

### Question 5: Can a centre use a witness's absence (`catch_up`) to make it sign a change sooner than 7 days after an honest witness first showed it?

**No.** Clearing `self.noticed` for `cid` in `catch_up()` (`l5.py:847–850`) and restarting the clock for every announcement in the caught-up registry at `Env.now` (`_take_head`, `l5.py:716–723`) closes `stale_catch_up` completely. The witness will not sign a replacement for any announcement in the caught-up registry until 7 full days *after* it caught up (and if the caught-up snapshot already shows a completed replacement, a quorum of its own roster—including at least `2q - n >= 2` honest witnesses—already served that announcement for 7 days).

---

## Part B: Section 10 as the only source (Questions 6 to 9)

### Question 6: Where does Section 10 leave a witness, a centre or a reader without a rule?

Reading Section 10 alone (excluding 10.11 and findings 26–47 in `draft-0.8-changes.md`):

1. **Continuing witnesses at a manifest change (`10.6` lines 1781–1815):**
   - Section 10.6 does not explicitly state that a **continuing** witness (named in both Manifest $k$ and Manifest $k+1$) stops signing for every existing centre upon taking Manifest $k+1$ and must also receive `WitnessStart` (a quorum of old seals) before signing under Manifest $k+1$.
   - The heading *"What a **new** witness goes on serving"* (`10.6` line 1803) puts objection inheritance under "a new witness". If an implementer takes that literally, a continuing witness that did not hear an objection directly under Roster $k$ fails to import it from the old seals (unlike `l5.py:828–830`, which imports objections for all witnesses).
   - Similarly, line 1790 distinguishes *"A witness that signed for the centre before"* from *"A witness with no history of its own"*; what about a continuing witness that ran `begin()` under Manifest $k$ (so it holds a vouched `last`), never signed a snapshot under Manifest $k$, and moves to Manifest $k+1$? (`l5.py:788` keys on `cid not in self.last`.)

2. **Re-signing `last` vs Rule 5 (`±300s`) and inherited/caught-up snapshots (`10.5` lines 1700, 1710, 1742; `10.6` line 1820):**
   - `10.5` line 1710 says: *"Asked again for the snapshot it **last signed**, a witness gives its signature on that snapshot under the manifest it now holds."*
   - In `l5.py:916–918`, this shortcut applies to **any** `self.last[cid]` (including a snapshot taken on the old roster's word in `begin()` or via `catch_up()`, neither of which this witness ever signed), updates `self.last[cid]["sig"]`, and **skips Rule 5** (`±300s`) and Rules 6–13.
   - **Verified in `l5.py`:** `ws2[0]` signs a **10-day-old** inherited snapshot via `countersign()` (`SIGNED: True`)!
   - An implementer reading Section 10.5 literally would apply Rule 5 to `10.6` line 1820 (*"After a roster starts, the centre has its newest snapshot signed again under the new manifest"*) and refuse any snapshot older than 5 minutes—breaking hand-overs whenever a manifest arrives more than 5 minutes after the hour. Section 10.5 must state explicitly that re-signing `last` (whether signed, caught up, or inherited) checks Rules 1–3 only and bypasses Rules 4–13 (and note what happens if the centre rotated its snapshot key: the centre must re-sign the snapshot body under its new key or publish a new snapshot).

3. **One valid seal with an off-chain `head` or `checked` aborts `WitnessStart` (`10.6` line 1784 — verified):**
   - `10.6` line 1784 requires *"Every sealed head, every snapshot a counted seal names as checked, and the witness's own head if it has one, lie on one history."*
   - **Verified in `l5.py`:** Passing 3 honest seals + 1 validly signed dishonest seal with `seq = 0, head = 0x01*64` (or a fabricated off-chain `head`/`checked`) causes `begin()` to reject with `"the sealed heads are not one history"`, even though a quorum of 3 honest seals is present! Section 10.6 says a malformed seal "stops nobody", but gives no rule for handling an outlying dishonest seal with a fake `head`/`checked` (either require a `quorum`-sized consistent subset, or state explicitly that the caller filters out outlying seals and retries—and ensure `seq == 0` with `head != Z64` or `checked_seq == 0` with `checked_hash != Z64` is treated as malformed/unreadable!).

4. **Irreversibility of `WitnessStart` (`10.6`):**
   - Section 10.6 does not state what a witness does on receiving a second `WitnessStart` for a centre already started. As verified in Question 3A, silently ignoring it (`l5.py:756`) lets 1 dishonest witness race `WitnessStart` and brick an honest centre.

5. **Identity replacement corner cases (`10.7` lines 1845–1857):**
   - **Second replacement while one is pending:** Does a second `SiteRegistration(purpose=2)` overwrite the pending announcement (resetting the 7-day wait, as `l5.py:1127` does) or get refused? Not stated.
   - **Version of replacement `SiteRecord`:** Does `purpose=2` allow `version` to be lower than or equal to the old owner's `version` (as `l5.py:1111` allows)? Not stated.
   - **Withdrawal before the first snapshot shows the announcement:** If a `Withdrawal` arrives after `purpose=2` is accepted but before the centre publishes the snapshot that sets `pending_from`, there is no `pending_from` yet; not stated.
   - **Status on takeover:** If a site was `suspended` when its replacement fell due, does it remain `suspended` (as in `l5.py`) or become `active`? Not stated.

6. **Direct `WitnessWithdrawal` edge cases (`10.7` line 1861):**
   - Section 10.7 does not say whether a witness accepts a `WitnessWithdrawal` for a centre it has not started under the current manifest (e.g. a continuing witness holding `self.last[cid]` from the manifest before, which `l5.py:1039–1046` accepts) or for a suspended centre, nor whether a witness refuses a `Withdrawal` with `pending == Z32` (which otherwise wastes a slot in `self.withdrawn` and `SealMore`).

7. **Boundary inequalities and unchecked fields (`10.8` lines 1895, 1914):**
   - `OperatorGrant`: `10.8` line 1914 says *"dated no more than 300 seconds ahead, and has not expired."* It does not specify whether `now == not_after` is valid (`l5.py:1175` allows `==`, rejecting only `now > not_after`) or whether `issued_at <= not_after` is required (unlike `OnlineKeyCert`, which requires `not_before < not_after`).
   - `SiteRecord.issued_at`: `10.7` line 1835 requires the centre to check `issued_at <= now + 300`; `10.8` never says whether a device checks `issued_at` when pinning or updating (`l5.py` does not).

8. **Reader state carried across manifests (`10.3` lines 1629, 1645–1646, 1657):**
   - Line 1629 says *"It keeps the highest number it has accepted from each centre"*, omitting that rules 5 and "Proof of misbehaviour" also require keeping that snapshot's **`time`, `hash`, `bytes`, and `sig`** (and if the centre's snapshot key rotated in the new manifest, keeping which manifest/key signed the older snapshot in the proof).
   - Line 1646 (*"If it names the same number, it names the same hash"*): before PolicyTable 1 exists, a reader holds no policy table (`policy_version = 0`) and a snapshot carries `policy_version = 0, policy_hash = Z64` (`12.10` line 2532). Section 10.3 never states the reader's initial policy state (`version = 0`, default `kex_trusted` / `broken` / `compromised`) or that rule 6 checks `policy_hash == Z64` (or skips the hash check, as `l5.py:577` does) when `version == 0`.

9. **Reader processing of `SiteAnswer` (`10.4`, `10.8`, `12.11`) and empty witness `latest()` (`10.5`):**
   - Section 10 never states that a reader receiving a `SiteAnswer` MUST check that `SiteAnswer.centre_id` matches the centre queried, `SiteAnswer.seq` matches the snapshot it holds (and refuse/refetch if not), and `present` agrees with whether the `Proof` has 1 leaf or 2 leaves (since `12.11` line 2728 leaves that out of the decoder).
   - Section 10.5 does not say what a witness replies to a `latest()` / `SiteAnswer` query before it holds any snapshot for a centre (e.g. a new centre or `at == (0, Z64)`).

---

### Question 7: Section 10.5's split between rules 1–6 (snapshot to be signed) and rules 7–13 (every step)—is any rule in the wrong half?

**The split itself is right; no rule is in the wrong half.**
- Rules 1–6 belong on the snapshot to be signed: rule 3 (centre signature) cannot run on missed snapshots whose centre key may have rotated since; rule 5 (`time >= now - 300`) cannot run on past snapshots; rule 2 (`mv <= held.mv`) is automatically propagated to missed snapshots by rule 8 (the only unchecked piece on missed snapshots is `mv == held.mv and manifest_hash != H(held)`, which is harmless because missed snapshots are neither signed nor served).
- Rules 7–13 all belong on every step (including `s["cid"] == cid` in rule 7, leaves/root in rule 9, and identity/notice/objection checks in 10–13; the catch-up cost of rule 13 on a missed withdrawn announcement is already documented in 10.11).

**What is missing from the split:** the re-sign rule (`10.5` line 1710). Section 10.5 presents rules 1–13 as unconditional refusals and then adds the re-sign sentence without saying that re-signing `self.last[cid]` runs **only Rules 1–3** and skips Rules 4–13 (especially Rule 5), and applies to inherited/caught-up `last` as well as signed `last`.

---

### Question 8: Is there a moment at which a reader acts on something checked under a manifest it no longer holds?

Beyond the policy table (kept deliberately by 10.10) and permanent pins (kept deliberately by I9):

1. **Continuing witness `self.last[cid]` (a witness is a reader, `10.3`):** When a continuing witness takes Manifest $k+1$ (`take_manifest`, `l5.py:645–661`), `self.reader.seen` is cleared and `self.open` is reset, **yet `self.last[cid]` still holds the snapshot and `wsig` from Manifest $k$**. Before (and after) `begin()`, `Witness.latest(cid)` serves that old snapshot and its Manifest-$k$ `wsig`, and `Witness.hear_withdrawal(cid, w)` validates objections against `self.last[cid]`—even if `cid` was **suspended** in Manifest $k+1$.
2. **`Reader.stopped` across a centre snapshot-key rotation:** If a centre's snapshot key was stolen and used to fork under Manifest $k$, a reader records `cid` in `self.stopped` under Manifest $k$'s key. When Manifest $k+1$ replaces the compromised snapshot key (`10.10`), `self.stopped` persists, so the reader permanently refuses the centre under Manifest $k+1$ too. (Conservative, likely intentional, but undocumented in 10.3/10.10.)
3. **Profile F pin after an operator merger:** If a device pinned a site under Profile F using two centres that had distinct operators in Manifest $k$, and Manifest $k+1$ assigns both centres to the *same* operator, `pinned_under[site_id]` remains `FED` (though new first contacts still require two distinct operators under Manifest $k+1$ for their tickets).
4. **Site `operators` map (model hygiene):** `DeviceView.accept_manifest` (`l5.py:1273–1276`) updates `dev.operators` via `apply_manifest`, whereas `Reader.accept_manifest` does not; a site implementation using `Reader` must remember to refresh its operator map immediately on manifest change (as `9.5` line 1547 requires).

---

### Question 9: Does the text of 6.10 ("Giving up") and 10.7, read alone, let a site delete a secret the centre goes on to accept?

**No, under the two stated assumptions** (A11: site and centre clocks within 300s; honest activation service that states what it accepted in its snapshot).

Check of the algebra: if the centre issued `C` at centre time `t_c`, it accepts `C` until `t_c + 3600`. On either the TLS path or the relay path, `C` arrives at the site at or after it was issued, so the site's clock `R` at arrival satisfies `R >= t_c - 300`, hence `R + 3900 >= t_c + 3600`. A snapshot dated strictly later than `R + 3900` was made strictly after `t_c + 3600`, when the centre can no longer accept `C`. Checking `entry.identity_hash == own`, `entry.component != act.component_id`, and `entry.g == confirmed_generation` prevents discarding on another owner's entry or on an unconfirmed generation.

**One sharp implementer pitfall to call out in 6.10:** Section 6.10 now tracks **two distinct timestamps** per component—`asked` (when asked for, used in "Retrying") and `R` (when the component came, used in "Giving up"). An implementer who reuses `asked` in place of `R` breaks "Giving up": because `asked <= t_issue`, if `site.clock = centre.clock - 300` and there is even 5 seconds between asking and issuing (or minutes on an operator relay), `asked + 3900` is strictly *before* `t_c + 3600`, allowing the site to discard `sk` while the centre can still accept it. A one-sentence warning keeping `asked` and `R` distinct is worth adding.

---

## Part C: The layouts (Questions 10 to 12)

### Question 10: Inputs for 12.10 or 12.11 where the text does not settle whether a decoder refuses them (unmarked by either codec author)

Three concrete inputs not in `draft-0.8-changes.md`'s marked list:

1. **`Snapshot` with `policy_version = 0` and `policy_hash != Z64` (strongest example):**
   - `12.10` line 2532 (added by finding 36, *after* the two codecs finished their comparison) says: *"A centre that held no policy table writes `policy_version` 0 and a `policy_hash` of zero bytes."*
   - `12.1` line 2050 says a decoder refuses values forbidden *"in the text under a layout."*
   - `12.1` line 2110 explicitly lists the "zero together" pairs that a decoder does **not** enforce (`seq`/`head`, `checked_seq`/`checked_hash`, `prev` in first `Manifest`/`Snapshot`, `pending`/`pending_from`)—and **omits `policy_version`/`policy_hash` of `Snapshot`**.
   - Neither `12.1` line 2110 nor `Fields that go together` (lines 2114–2133) settles whether a decoder refuses `Snapshot(policy_version = 0, policy_hash = 0x01*64)` or accepts it.

2. **`SnapshotMessage` with `flags` bit 1 (`Leaves`) set (e.g. `flags = 0x03`, carrying `Leaves`):**
   - `12.11` line 2691 says a centre sets bit 0 and sends witness signatures, and a witness sends its own signature and omits bit 0 when unchecked—never mentioning bit 1.
   - Contrast with line 2692 (`WitnessRequest`: explicitly requires both bits on the last snapshot and permits any flags on earlier ones) and line 2695 (`WitnessStart`: explicitly states *"each of the two flags of each of its snapshots may be set or clear"*).
   - While `12.1`'s closed-list rule implies a `SnapshotMessage` decoder accepts bit 1 set, omitting the explicit permission on line 2691 while adding it specifically on line 2695 invites a third implementer to refuse `Leaves` in `SnapshotMessage`.

3. **`GovSignatures` with `key_index = 255` (in `ManifestMessage` or `PolicyMessage`):**
   - In `Manifest` (`12.10` line 2476), `gov_count` is a `u8` (at most 255), and keys are numbered from `0` (line 2485), so the maximum valid `key_index` in *any* possible manifest is **`254`**—`255` can never name a key in any manifest.
   - `12.11` line 2706 says *"A decoder compares a `key_index` with no count of keys: the manifest it indexes is another one."* A literal reader accepts `255`; a strict reader noticing `0..254` from the `u8` count refuses `255`. Saying `key_index u8 (0..254)` or explicitly noting `255` is accepted settles it.

---

### Question 11: Do `WitnessSeal` (signing `H(more)`), `WitnessSignature` (naming neither snapshot nor manifest), or `Withdrawal` (carrying its own signing key) let a signature made for one purpose be shown for another?

**No cryptographic cross-purpose or cross-type forgery is possible.**
- Every signature uses a distinct length-prefixed domain label (`MC1 manifest`, `MC1 policy`, `MC1 snapshot`, `MC1 site record`, `MC1 online cert`, `MC1 operator`, `MC1 withdraw`, `MC1 witness`, `MC1 seal`, etc.), preventing cross-type substitution.
- **`WitnessSeal`:** Signs `"MC1 seal" || H(Manifest) || centre_id || seq || head || H(more)`. Under A4 (SHA-512 collision resistance), `H(more)` binds the exact `SealMore` bytes (which have unique decoding with no trailing bytes), `H(Manifest)` binds the target manifest (which includes `version` and `prev`, so even a reused witness key across manifests cannot collide), and `Manifest` forbids two witnesses from sharing a key so omitting `witness_id` from the signed bytes cannot re-attribute a seal.
- **`WitnessSignature`:** Even though the wire struct contains only `witness_id || signature`, the signature verifies over `"MC1 witness" || H(Manifest) || Snapshot`—binding the exact manifest and all 292 bytes of the snapshot. Again, unique witness keys prevent re-attribution.
- **`Withdrawal`:** Two secondary properties to note (neither is a cross-type forgery):
  1. `Withdrawal` omits `centre_id`, so a withdrawal signed for `(site_id, K_old, K_new, D)` at Centre 1 also verifies at Centre 2 if Centre 2 happens to announce the exact same `(K_new, D)` under `K_old`. (Harmless in practice since an owner holding `K_old` would not want lost-key recovery at Centre 2, though a dishonest witness can copy a real withdrawal from Centre 1's seal into Centre 2's seal.)
  2. Carrying its own signing key lets anyone mint arbitrary validly self-signed junk `Withdrawal`s, which—while cryptographically powerless under `owned_objection`—drives the **Q4 `u16` seal-overflow / 1.96 GB DoS** against `SealMore.objections`.

---

### Question 12: Does anything in Sections 7 to 10 need hosts or operators' names to be authenticated?

- **Protocol safety of Sections 7–10: No.** Every cryptographic check in Sections 7–10 relies on keys in the manifest (`centre_id` → snapshot key, `witness_id` → witness key, governance keys), `operator_id u16` for counting distinct operators, and the site's pinned identity key. A spoofed host cannot forge snapshots, witness signatures, site records, or honest-site tickets.
- **Outside pure safety of 7–10, two real operational dependencies:**
  1. **Hosts for Layer 1 network enrolment (Section 6.2) and metadata privacy:** Without authenticated `centre_id → origin` mappings, an attacker can serve an unsigned `minicrypt:centre` link pointing `c=1` at `evil.example`, tricking a new device into enrolling a fake "Centre 1" association and learning every `site_id` the device queries (see Policy Decision 2 above). Wrong witness hosts cannot forge signatures, only cause availability/eclipse failures that the site's overdue/witness checks detect.
  2. **Operator names for auditability and UI (Sections 9.6, 10.10):** Section 10.10 line 1943 explicitly calls for *"a published statement of who operates each centre"*, and users need human-readable operator identities to verify that `operator_id = 1` and `operator_id = 2` are genuinely independent organizations. Leaving both out of Draft 0.8's wire manifest is acceptable as long as the text states clearly that both mappings come from an out-of-band authenticated directory/configuration until a later draft puts them in the manifest.

---

## Part D: What is claimed (Questions 13 and 14)

### Question 13: Are the arguments for I12 and I13 in Section 13.2 wrong, or narrower than their statements?

**I12 is right in substance but omits essential assumptions and one protocol rule; I13 is narrower than its statement and omits four necessary premises.**

#### I12 (one history, line 2793)
- **Missing assumptions:** States only *"Under A9"*, omitting **A3** (SLH-DSA unforgeability), **A4** (SHA-512 collision resistance), **A7** (witness durability/no rollback—which 10.11 explicitly warns breaks I12), and **A10** (honest governance keys + authentic pinned first manifest; compromised governance keys can sign two conflicting manifests under version $k+1$ with two separate witness rosters).
- **Missing rule:** Mentions *"No manifest drops a centre or does without witnesses"*, but omits the equally essential rule from 10.6 that **a witness seals only a centre it has started** (without which an unstarted witness in Manifest $k+1$ seals `(0, Z64)` for Manifest $k+2$ and splits history—the `unstarted_roster` fault). Also implicitly relies on `2q - n >= 2` and distinct keys per witness in `Manifest`.

#### I13 (notice, line 2795)
1. **No assumption bounds witness clocks:** The hand-over step relies on taking `times[2q - n - 1] + 300` from an honest old witness's clock and comparing it against an honest new witness's clock. Section 13.1 has **no witness-clock assumption** (A11 covers only sites/operators vs centres). Without bounding honest witnesses' clocks within 300s of each other (or adjusting the margin to 600s for ±300s from true time), I13's 7-day guarantee does not follow across a hand-over.
2. **Objection enforcement is narrower than stated:** I13 says *"Every quorum holds an honest witness"* right after claiming an honest witness refuses an objected change. **One honest witness in a quorum is not enough** if the owner only reached *other* honest witnesses: in 3-of-4, the owner must deliver its objection to at least **`n - q + 1` = 2 honest witnesses** to guarantee every quorum (and every hand-over quorum of seals!) contains one who heard it. Furthermore, I13 never argues objection survival across a hand-over at all (and today that survival is threatened by the Q4 `u16` seal-overflow bug!).
3. **Omits `catch_up()`:** Claims *"A witness checks every snapshot it missed"*, omitting `catch_up()` (which skips intermediate snapshots, clears `self.noticed`, and relies on the caught-up snapshot having been signed by a quorum containing an honest witness).
4. **Omits the starting-registry induction (`vouched=True`):** Never argues why a new witness's starting snapshot `at` (accepted on `2q - n` seals or signatures without re-checking intermediate steps before `at`) cannot itself contain an unannounced key change.
5. **Also omits A3, A4, A7, A10** and the 300-second `missed`-step clock nuance (an honest witness still never signs before 7 days on its own clock, even if a missed intermediate snapshot was dated up to 300s earlier).

---

### Question 14: Is anything claimed in Section 13.6 that `model/test_l5.py` does not show?

I audited every claim in Section 13.6 (lines 2854–2864, 2913) against `model/test_l5.py` (51 tests, all 17 `RULES5` switches verified as toggled off → fault and on → closed). Most claims match closely; **two statements overstate what the model/tests actually do**, and **two more unexercised duties** belong in line 2913:

1. **Line 2857 overstates dishonest-witness fork testing across a hand-over:**
   > *"With three of four witnesses and one of them dishonest, no second history of a centre is witnessed, under one roster or across a change of roster. With two dishonest it is, which is the limit section 10.6 states."*
   - `test_two_quorums_share_two_witnesses` tests `dishonest = 1` and `dishonest = 2` for a **second history under one roster**.
   - `test_a_roster_changes` (`forked_roster`) tests a second history across a roster change only with **all honest witnesses** (`with_rule = False` vs `True`).
   - `test_a_new_witness_starts_from_what_was_checked` (`poisoned_handover`) tests `dishonest = 1` and `dishonest = 2` across a hand-over for an **unannounced identity change**, not for witnessing a **second history (fork)** across a hand-over.
   - Easy fix: either add a `dishonest = 1` / `dishonest = 2` fork-across-handover test in `test_l5.py` or narrow line 2857 to match what is actually run.
2. **Line 2863 slightly overstates wire-layout fidelity in `model/l5.py`:**
   > *"The model builds every signed object of 12.10 and every leaf and proof of 12.11 field for field."*
   - In `model/l5.py`, `WitnessSeal`, `WitnessSignature`, `Leaf`, `Leaves`, and `Proof` are Python tuples/dicts rather than serialized byte layouts (e.g. `Proof` has no `depth` byte or 6-byte header in `l5.py`), and `l5.py` does not enforce the ascending-order decoder rules on `Manifest`, `PolicyTable`, or `SiteRecord` (as `draft-0.8-changes.md` row 35 already notes). Wording like *"holds every field of..."* (with `wire.py` and `core/` checking exact layouts) is more accurate.
3. **Line 2913 ("Four duties of layer 5 that no test exercises"):** Accurate for the four named, and worth adding two assumptions that no test enforces either: (a) that **two honest witnesses' clocks stay within 300s of each other** across a hand-over (the model shares a single global `Env.now` for all witnesses!), and (b) that **an operator's device truthfully records `asked`** when first building a relay request (and carries it unchanged).

---

## Summary of concrete fixes (ordered by priority)

1. **Prune/bound `self.withdrawn` before sealing (`l5.py`, `10.6`, `10.11`)** so 1 dishonest witness cannot stuff 65,535 self-signed junk withdrawals (1.96 GB!) into `SealMore` and crash or truncate Manifest $k+2$ sealing (Q4).
2. **Make `WitnessStart` (`begin()`) advanceable before first signing (`l5.py:756`, `10.6`)** so 1 dishonest witness racing `WitnessStart` with stripped `wsigs` cannot permanently brick an honest centre (Q3A).
3. **Fix A11 (`13.1`) and per-request `asked` tracking (`mc.py:915`, `6.10`):** Bound the asker's clock in A11 against **governance's clock (true time)**, not the centre's; track `asked` per `SiteComponentRequest` on TLS and per first-built `ExchangeRequest` on relay (Q2).
4. **Ignore outlying off-chain dishonest seals in `begin()` (`l5.py:783`, `10.6`):** Reject `seq == 0` with `head != Z64` (and `checked_seq == 0` with `checked_hash != Z64`) as malformed seals, and check whether a `parent["quorum"]`-sized subset of counted seals forms one history rather than letting 1 bad seal reject 3 good ones (Q6 #3).
5. **Tighten Section 10 / 12 / 13 text:**
   - Explicitly specify the witness-clock assumption in 13.1 (and strengthen I12/I13 arguments in 13.2) (Q1, Q13).
   - Clarify `10.5` re-signing `last` (applies to inherited/caught-up `last`, checks Rules 1–3 only, bypasses Rule 5) and `10.6` continuing witnesses (must run `WitnessStart` and import objections) (Q6 #1–2, Q7).
   - Add `Snapshot.policy_version` / `policy_hash` to `12.1` line 2110 (or `Fields that go together`), clarify `SnapshotMessage` bit 1, and clarify `GovSignatures.key_index = 255` (Q10).
   - Clarify `10.7` replacement/suspension/withdrawal edge cases, `10.8` `OperatorGrant` boundaries and `SiteAnswer` checks, `6.10` `asked` vs `R` warning, and `13.6` wording (Q6 #5–9, Q9, Q14).
