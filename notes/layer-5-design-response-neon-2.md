# Review of Layer 5 Repairs 1, 2, 5, Seal-Vouching, and Questions 7–9 (Neon)

Reviewed against [`notes/layer-5-design.md`](layer-5-design.md), [`notes/review-8-assessment.md`](review-8-assessment.md), [`model/l5.py`](../model/l5.py) (1,312 lines), and [`model/mc.py`](../model/mc.py) (1,533 lines). Every attack trace below was executed and verified directly against the current model with all agreed rules enabled (`AGREED` and `AGREED5`).

## Headline verdicts

| Item | Verdict | Summary |
| --- | --- | --- |
| **Repair 1** (`every_step`) | **Mostly sound, 2 gaps** | Backdated intermediate snapshots are properly blocked by `served_notice`. However, `catch_up()` does not clear `self.noticed` (enabling a 1-second re-announcement theft), and `floor = last["time"] + WAIT + 1` is an obsolete pre-`every_step` holdover. |
| **Repair 2** (`dated_announcement`) | **Sound** | Keying announcements by `(pending, pending_from)` cleanly closes the date-shift dodge; dropping the old "brought forward" refusal is right. |
| **Repair 5** (`_keep_objection` / `_objected`) | **Broken (critical)** | `self.withdrawn` is keyed without `identity_hash` and populated via `setdefault`. One dishonest old witness injects a self-signed junk withdrawal for `(S, K_thief, D)` and **erases the real owner's objection across a hand-over**, even when all 3 honest old witnesses heard it. |
| **Decision 19** (`vouched=True` in `_take_head`) | **Safety sound; 3 sharp edges** | Skipping centre-signature verification on `base[0]` is sound by induction under `2q - n >= 2`, but `begin()` deadlocks at `at == (0, Z64)` with zero dishonest witnesses, aborts on a single malformed `more`, and stores an unverified `sig` that `latest()` serves. |
| **Question 7** | **Yes (3 ways)** | (1) `catch_up()` keeps stale `self.noticed` → honest witness signs 1s after re-announcement → 4-of-4 witnessed theft after hand-over; (2) duplicate `notices` in 1 dishonest seal bypass `served_notice` on handover; (3) `countersign` checks missed snapshots against `Env.now` rather than `s["time"]` (bounded by `SKEW = 300s`). |
| **Question 8** | **Yes to all three** | **Older registry:** 1 dishonest witness can permanently brick an entire new roster (or wipe an inherited notice). **Later notice:** 1 dishonest witness can drop a real notice via duplicate junk notices (or via older `at`). **Objection fewer:** Repair 5 bug lets 1 dishonest witness erase any objection. |
| **Question 9** | **Yes (critical)** | `live = act["since"] + COMPONENT_LIFE + EPOCH` (7,200s) lets a thief holding `sk` from a breach ignore `req_0`/`req_1` and forge `act2` for `req_2` at `E_0 + 2`, passing `effect_epoch` and `leg_clean` to **pair at Level 3** (verified for both `g = 1` and `g = 2`). On the operator path, delivery delay gives an unbounded `e_eff` even with `rebuild=False`. |

---

## 1. Repairs 1, 2, and 5 (from `review-8-assessment.md`)

### Repair 1: `every_step` (`l5.py:794–870`)

Checking every intermediate snapshot with its leaves closes the gap-comparison bug (`dark_witness`), and setting `self.noticed[(cid, site_id)] = (pending, Env.now, pending_from)` inside `_take` (`l5.py:825`) cleanly prevents a centre from sneaking a backdated announcement + completion inside `missed`: an announcement first seen during `missed` gets `seen[1] = Env.now`, so any completion in the same `countersign` call fails `seen[1] + WAIT > Env.now`.

Two real problems remain:

1. **`catch_up()` (`l5.py:776–788`) does not clear `self.noticed` for `cid`.**
   If an honest witness signed `snap 1` showing `(K_thief, D)` at `T_0`, missed `snap 2` (withdrawn) and `snap 3` (re-announced `(K_thief, D)`), and then calls `catch_up(cid, snap 3, chain=[snap 2])`, `_take_head` advances `self.last[cid]` to `snap 3` while leaving `self.noticed[(cid, S)] = (K_thief, T_0, D)` intact. When `snap 4` completes the replacement at `D`, that honest witness signs it immediately—bypassing the new 7-day wait. Combined with `floor` below and 1 dishonest witness + a roster hand-over, this produces a **4-of-4 witnessed key theft with 1 second of notice** (exact trace under Question 7).
   - **Fix:** `catch_up()` must clear `self.noticed` for `cid` (pop every `(c, s)` with `c == cid`). Because the witness skipped checking intermediate snapshots, it cannot rely on notice timestamps from before the gap.

2. **`floor = last["time"] + WAIT + 1` (`l5.py:923`) is an obsolete holdover from before `every_step`.**
   The comment on `l5.py:920–922` explains why `floor` used `last["time"]` instead of `s["time"]`: without `every_step`, a witness that missed snapshots might first see an announcement on a later snapshot and get stuck if it required `pending_from >= s["time"] + WAIT`. With `every_step` enabled, `fresh = True` only ever fires on the **exact first snapshot** in which the announcement appears (`last` is always `s["seq"] - 1`). Leaving `floor = last["time"] + WAIT + 1` allows a centre that waited 23 hours (never overdue under `SNAPSHOT_AGE = 24h`) to publish a fresh announcement due in 6 days + 1 hour, or after a 7-day quiet gap to publish a fresh announcement due in **1 second**—which directly enables both the `catch_up` theft and the duplicate-`notices` theft below.
   - **Fix:** Under `every_step`, set `floor = time + WAIT` (using the snapshot's own `s["time"]`).

3. **Minor checks omitted on intermediate `missed` snapshots (`l5.py:807–866`):**
   - Neither `_between` nor `_take` checks `s["cid"] == cid` or `s["manifest_version"] == m["version"] and s["manifest_hash"] != H(self.reader.manifest_bytes)` on missed snapshots (only on the final snapshot in `countersign`). Harmless for safety today because the final signed snapshot commits to the hash chain and `_identities` uses `cid`, but easy to check in `_take` for uniformity.
   - Note also an operational liveness edge: if an owner defensively sends a withdrawal to a witness *at the same time* as the centre, and that witness missed the announcement snapshot while the centre honestly withdrew it in the next snapshot, `every_step` will refuse the missed announcement snapshot (`l5.py:926–927`) until the witness calls `catch_up()`.

### Repair 2: `dated_announcement` (`l5.py:872–880, 912–927`)

**Sound.** Treating an announcement as `(pending, pending_from)` means changing the date in either direction triggers `fresh = True`, forces a new `floor` check, and resets `self.noticed` to `Env.now`. Moving the date by a second no longer dodges an objection to `(K, D)` without serving a full new week during which the owner can see and object to the new date. Dropping the old "brought forward" refusal is the right call: it never stopped a two-snapshot withdraw-and-reannounce.

### Repair 5: `_keep_objection` / `_objected` (`l5.py:929–944`) — **CRITICAL BUG**

**Broken.** Repair 5 changed `_keep_objection` so that a new witness accepts any withdrawal from a seal whose self-contained signature verifies (`parse_withdrawal(w)` checks the signature under `b[17:49]`, the key embedded in `w` itself), deferring the match against the site's actual `identity_hash` to `_objected`.

However, `self.withdrawn` is still keyed by `(cid, site_id, pending, pending_from)` **without `identity_hash`**, and `_keep_objection` uses **`setdefault`**:

```python
# l5.py:933-943
def _objected(self, cid, site_id, e):
    w = self.withdrawn.get((cid, site_id, e["pending"], e["pending_from"]))
    return w is not None and identity_hash(parse_withdrawal(w)["identity"]) == e["identity_hash"]

def _keep_objection(self, cid, w):
    try:
        d = parse_withdrawal(w)
    except Reject:
        return
    self.withdrawn.setdefault((cid, d["site_id"], d["pending"], d["pending_from"]), w)
```

**Verified exploit trace (1 dishonest old witness, 3 honest old witnesses, 4 honest new witnesses):**
1. Centre announces replacement `(K_thief, D)` for site `S` (real owner key `K_owner`) in `snap 2`.
2. Owner delivers a valid withdrawal `W_real = withdrawal_bytes(K_owner, S, K_thief, D)` to **all three** honest old witnesses `ws[0..2]`.
3. Dishonest old witness `ws[3]` generates an arbitrary key `K_junk`, creates a validly self-signed `W_fake = withdrawal_bytes(K_junk, S, K_thief, D)`, and puts `W_fake` in its seal's `withdrawals`.
4. Roster 1 hands over to Roster 2. The centre/relay passes `[seal(ws[3]), seal(ws[0]), seal(ws[1]), seal(ws[2])]` to every new witness's `begin()`. Because Python dicts preserve insertion order, `knows` processes `ws[3]` first:
   - `_keep_objection(cid, W_fake)` succeeds and stores `W_fake` under `(cid, S, K_thief, D)`.
   - `_keep_objection(cid, W_real)` from `ws[0]`, `ws[1]`, `ws[2]` hits `setdefault` on an occupied key and **silently drops `W_real`**.
5. At `D + SKEW + 10`, the centre publishes `snap 3` replacing `S` with `K_thief`. In every new witness, `_objected` looks up `(cid, S, K_thief, D)`, gets `W_fake`, checks `identity_hash(K_junk) == identity_hash(K_owner)` → `False`, and **all 4 honest new witnesses sign `snap 3`** (`len(s3["wsigs"]) == 4`, `identity_hash == thief`).

**Fix:** Key `self.withdrawn` by `(cid, d["site_id"], identity_hash(d["identity"]), d["pending"], d["pending_from"])` in `hear_withdrawal`, `_keep_objection`, and `_objected` (so `_objected` looks up `(cid, site_id, e["identity_hash"], e["pending"], e["pending_from"])`). That way a fake withdrawal under `K_junk` occupies a disjoint slot and can never collide with or shadow `K_owner`'s withdrawal. (For the specification, also cap the number of withdrawals a single seal may carry so a dishonest witness cannot bloat seals with 65,535 junk entries.)

---

## 2. The seal-vouching rule (Decision 19, `vouched=True` in `_take_head`)

### Safety of skipping centre-signature verification: **Sound**

In `begin()` (`l5.py:739–747`), a new witness picks `at = sorted((k["checked"] for k in knows.values()), reverse=True)[need - 1]` (with `need = 2q - n >= 2`) and passes the matching snapshot `base[0]` to `_take_head(cid, base[0], vouched=True)`, skipping `verify(centre_key, "MC1 snapshot", ...)`.

The safety induction holds:
- **Base case (Manifest 1):** Every honest witness verifies the centre's signature before updating `self.last[cid]` (both in `countersign` and in `catch_up`, which calls `_take_head(..., vouched=False)`).
- **Inductive step:** `knows` is keyed by `wid` (one `checked` per old witness), so with at most 1 dishonest witness and `need >= 2`, at least one honest old witness `W_h` has `checked_h >= at`. Because `_ancestors(top, ...)` (`l5.py:735`) proves both `checked_h` and `at` lie on the single hash chain ending at `top`, `at` is an ancestor of (or equal to) `checked_h`. By induction (and `every_step`), `at` was committed to by the centre under a valid key of its manifest and passed every registry check up to `at`. `_take_head` binds `base[0]` to `at` by `(seq, H(bytes))` and still enforces `s["cid"] == cid`, `sorted_leaves`, `len == n`, `tree_root == s["root"]`, and `parse_entry`.

Note that this safety argument depends **strictly** on `quorums_overlap` (`need >= 2`). If a manifest ever had `2q - n == 1`, a single dishonest witness could forge an unsigned `base[0]` with arbitrary leaves and have the entire new roster adopt it as `vouched=True`.

### Three bugs / sharp edges around `begin()` and `vouched=True`

1. **Zero-dishonest-witness deadlock when `top != (0, Z64)` and `at == (0, Z64)` (`l5.py:742–746`):**
   Suppose Manifest 1 has 4 honest witnesses (`q = 3, n = 4, need = 2`). A centre publishes its very first snapshot `snap 1`, and only `ws[0]` signs it before Manifest 2 arrives; `ws[1]` and `ws[2]` are still at `(0, Z64)`, and `ws[3]` is offline. Then `seals = [ws[0], ws[1], ws[2]]` is the only quorum of seals: `top = (1, h1) != (0, Z64)`, `checked = [(1, h1), (0, Z64), (0, Z64)]`, so `at = (0, Z64)`. Line 744 searches `snapshots` for `seq == 0` (which cannot exist) and raises `Reject("a snapshot the roster before checked is needed to start")`.
   - **Verified:** Fails with all 4 witnesses honest.
   - **Fix:** When `len(checked) >= need` and `at == (0, Z64)`, leave `self.last[cid]` unset instead of rejecting; `every_step` in `countersign` will then check `snap 1` against the empty starting registry `(0, Z64)` cleanly. (Only reject when `len(checked) < need` or when `at != (0, Z64)` and `at` is missing from `snapshots`.)

2. **One validly signed seal with malformed `more` aborts `begin()` (`l5.py:728–730`):**
   `parse_seal_more(more)` is called outside any `try/except`. A single dishonest witness that signs `more = b"\x00"` causes `begin()` to raise `Reject("malformed")` even when 3 valid honest seals are present in `seals`. Also, a seal with `more == b""` is skipped from `knows` yet still added to `good` (counting toward `parent["quorum"]`).
   - **Fix:** Under `RULES5["seal_carries"]`, require non-empty valid `more`, wrap `parse_seal_more(more)` in `try/except Reject: continue`, and only add `wid` to `good` if `more` parsed cleanly.

3. **Unverified `head["sig"]` is stored and served by `latest()` (`l5.py:696, 946–950`):**
   Because `vouched=True` skips signature verification on `base[0]`, whoever passes `snapshots` to `begin()` can put arbitrary garbage in `base[0]["sig"]`. `_take_head` stores it verbatim in `self.last[cid]["sig"]`, and `Witness.latest(cid)` serves it to sites until the centre publishes a new snapshot under the new manifest. (Not a safety break—readers reject an invalid signature—but worth noting that `sig` on an inherited snapshot is unauthenticated.)

---

## 3. Answers to Questions 7, 8, and 9 (`layer-5-design.md`, section 7)

### Question 7: Can a witness be brought to sign a snapshot it would have refused had it signed every one before it?

**Yes — in three distinct ways** (two serious safety breaks, one 300-second edge case):

1. **Via `catch_up()` retaining stale `self.noticed` (+ `floor = last["time"] + WAIT + 1`) — verified 1-second theft:**
   - `t0`: Centre announces `(K_thief, D = t0 + WAIT + 3601)` in `snap 1`. All 4 witnesses (`ws[0..2]` honest, `ws[3]` dishonest) sign `snap 1`. Honest `ws[2]` stores `noticed = (K_thief, t0, D)`.
   - `t0 + 3600`: Centre withdraws the announcement (`pending = Z32`) in `snap 2`. Quorum `ws[0], ws[1], ws[3]` signs `snap 2` (clearing their `noticed`); honest `ws[2]` misses `snap 2`.
   - `D - 1`: Centre re-announces the identical `(K_thief, D)` in `snap 3`. Because `ws[0]` and `ws[1]` have `last["time"] = t0 + 3600`, `floor = t0 + 3600 + WAIT + 1 == D <= D`, so `ws[0], ws[1], ws[3]` sign `snap 3` (quorum!).
   - Honest `ws[2]` calls `catch_up(cid, snap 3, chain=[snap 2])`. `snap 3` is witnessed and descends from `snap 1`, so `catch_up` succeeds—**leaving `ws[2].noticed[(cid, S)] = (K_thief, t0, D)` intact**.
   - **1 second later (`Env.now = D`):** Centre publishes `snap 4` replacing `S` with `K_thief`. Had `ws[2]` signed `snap 2` and `snap 3`, it would have popped `noticed` at `snap 2`, recorded `seen[1] = D - 1` at `snap 3`, and refused `snap 4` for 7 days. Instead, **honest `ws[2]` signs `snap 4`**.
   - Dishonest `ws[3]` also seals `checked = snap 4`. On a roster hand-over with seals `[ws[0], ws[2], ws[3]]`, `checked = [4, 4, 3]` → `at = snap 4`, and **all 4 honest witnesses of Roster 2 sign `snap 5` with `K_thief`** (`len(s5["wsigs"]) == 4`)—1 second after the re-announcement.
   - *(Note: even without a 7-day quiet period—with only a 23-hour gap, never overdue—the same trace shaves 23 hours off the 7-day wait.)*

2. **Across a roster hand-over via duplicate `notices` in one dishonest witness's seal (`l5.py:763–769`) — verified 23-hour (or 7-day) bypass:**
   Look at `begin()`:
   ```python
   # l5.py:763-769
   told = {}
   for k in knows.values():
       for site_id, pending, start, since in k["notices"]:
           told.setdefault((site_id, pending, start), []).append(since)
   for (site_id, pending, start), times in told.items():
       if len(times) >= need and (cid, site_id) not in self.noticed:
           self.noticed[(cid, site_id)] = (pending, sorted(times)[need - 1] + SKEW, start)
   ```
   Neither `parse_seal_more` nor `begin` deduplicates `(site_id, pending, start)` per witness. One dishonest old witness `ws[3]` includes `need` (2) copies of `(S, K_thief, D, 0)` in its own seal. Every new witness sees `times = [0, 0, ...]` (`len >= need`) and sets `self.noticed[(cid, S)] = (K_thief, 300, D)`—completely defeating `served_notice`:
   - **Verified with zero downtime (never overdue):** `snap 1` at `t1`; 23 hours later (`t1 + 23h`, within `SNAPSHOT_AGE = 24h`), `snap 2` announces `(K_thief, D = t1 + WAIT + 1)` (passes `floor = t1 + WAIT + 1`). Handover with `ws[3]` stuffing two copies of `(S, K_thief, D, 0)` gives every new witness `seen[1] = 300`. At `t1 + WAIT + 1` (**6 days + 1 hour** after the announcement, 23 hours early), **all 4 honest new witnesses sign `K_thief`**. (With a 7-day quiet gap, `ws[3]` doesn't even need any honest witness to have seen the announcement, and Roster 2 signs 1 second after announcement.)
   - **Also:** the Repair 5 fake-withdrawal bug (Section 1) makes every new witness sign a withdrawn key replacement it would have refused had it heard the owner's objection itself.
   - **Fix:** Deduplicate per `(wid, site_id, pending, start)` (or enforce unique `(site_id, pending, start)`—in fact, at most one notice per `site_id`, since an honest witness holds at most one `(cid, site_id)` in `self.noticed`—inside `parse_seal_more`, rejecting any seal with duplicate `site_id` entries).

3. **Pure `countersign()` with `every_step=True` (no `catch_up`, no hand-over) — bounded by `SKEW = 300s`:**
   In `_identities` (`l5.py:906`), `clock = Env.now if RULES5["served_notice"] else time`. When `_take` checks a missed snapshot `s2`, it checks `seen[1] + WAIT <= Env.now` (the time of the *later* snapshot `s3`), not `s2["time"]`.
   - **Verified trace:** `s1` dated `t_s1` (announcing `pending_from = t_s1 + WAIT`) is held back 290s (within `SKEW`) and signed at `Env.now = t_s1 + 290` (`seen[1] = t_s1 + 290`). At `Env.now = t_s1 + WAIT` (290s before `seen[1] + WAIT`), the centre creates `s2` changing the key. Shown `s2` directly, `ws[0]` **refuses** it. Waiting 290s until `Env.now = t_s1 + WAIT + 290` and showing `s3` with `chain = [s2]`, all 4 witnesses **sign `s3`**.
   - **Impact:** Unlike (1) and (2), this does **not** weaken the 7-day guarantee: the witness still never signs anything before `seen[1] + WAIT` on its own clock (so the owner still had a full 7 days to read `s1` at the witness and object). It is a literal "yes" to Q7, bounded by `SKEW`.

---

### Question 8: Can a seal make a new witness start with less than an honest old witness knew: an older registry that matters, a later time for a notice, or one objection fewer?

**Yes to all three.**

#### 8.1 An older registry that matters — **Yes (two liveness breaks, one permanent)**

With `need = 2` (3-of-4), if honest `ws[0], ws[1]` checked `snap 3`, honest `ws[2]` lagged at `snap 1`, and dishonest `ws[3]` seals `head = snap 3, checked = snap 1`, passing `[ws[0], ws[2], ws[3]]` to `begin()` sets `at = snap 1`. Contrary to `review-8-assessment.md` ("with `every_step` the choice of starting registry stops mattering"), starting at `snap 1` instead of `snap 3` breaks liveness in **two** ways:

1. **Permanent bricking of the entire new roster (verified):**
   Suppose between `snap 1` and `snap 3` a site announced (`snap 2`) and **legitimately completed** (`snap 3`) an identity key change. `ws[0]` and `ws[1]` cleared their `noticed` entry when `snap 3` completed; `ws[2]` never saw `snap 2`; dishonest `ws[3]` seals `head = snap 3, checked = snap 1, notices = []`.
   - Every new witness calls `begin(cid, [ws[0], ws[2], ws[3]], [snap 1, snap 2, snap 3])` → starts with `last = snap 1`, `floor = snap 3`, `noticed = {}`, and adds `cid` to `self.open`.
   - When the centre publishes `snap 4`, every new witness runs `every_step` over `[snap 2, snap 3]`:
     - `_take(snap 2)` records `noticed[(cid, S)] = (K_new, Env.now, D)`.
     - `_take(snap 3)` sees the key change and checks `seen[1] + WAIT > Env.now`, i.e. **`Env.now + WAIT > Env.now`** → **`Reject`!**
     - The `except Reject` block rolls `self.noticed` back to `{}`.
   - Because `Env.now + WAIT > Env.now` is a tautology, every future `countersign` fails **forever** (verified: `0` wsigs at `+10s`, `0` wsigs at **`+100 days`**). Because `cid in self.open`, `begin()` cannot be re-run with `[ws[0], ws[1], ws[2]]`. And because no snapshot has reached a quorum of Roster 2, `catch_up()` cannot save them either. **The centre is permanently dead under Roster 2.**
   - *(Note: even with zero dishonest witnesses, a single **continuing** witness that lagged behind a completed key change faces the same trap on `countersign` until the rest of its roster signs a new snapshot it can `catch_up` to.)*

2. **Wiping an inherited notice (verified):**
   Suppose `snap 1` and `snap 2` both have `pending = Z32`, and `snap 3` announces `(K_new, D)` (served by `ws[0], ws[1]` for 6 days). Honest `ws[2]` lagged at `snap 1`. Dishonest `ws[3]` seals `head = snap 3, checked = snap 1` AND includes the notice `(S, K_new, D, t_ann)` in its seal.
   - `begin()` sets `at = snap 1` AND inherits `self.noticed[(cid, S)] = (K_new, t_ann + SKEW, D)` (`had_notice_after_begin == True`).
   - When `snap 4` arrives at `D + SKEW + 10` to complete the replacement, `every_step` replays `snap 2` (`pending = Z32`), which runs `self.noticed.pop((cid, S), None)` (`l5.py:823`)—**wiping the inherited notice!** Then `snap 3` restarts `noticed` at `Env.now`, and `snap 4` is **refused** (`0` wsigs) for another 7 days.

3. *(Also see Section 2 above: `at == (0, Z64)` when `top != (0, Z64)` deadlocks `begin()` with zero dishonest witnesses.)*

**Direction for fixing 8.1:** When `at` is chosen behind `top`, the `every_step` replay between `at` and `top` is checking history the old roster *already* witnessed—or better, a witness in `begin()` should advance `at` to any snapshot in `snapshots` that carries a quorum of old-roster `wsigs` (or treat `at` as the starting point without letting a `pending = Z32` step *prior* to the announcement's first appearance wipe an inherited notice, and without bricking on a key change that already reached an old-roster quorum!). Note the fundamental tension: if a key change reached a quorum in the old roster at `snap 3`, **at least `2q - n >= 2` honest old witnesses** checked `snap 3`! The only reason `at` dropped to `snap 1` in 8.1(1) is that `ws[1]`'s seal was omitted in favor of dishonest `ws[3]`'s seal. If `snapshots` carries `snap 3`'s old-roster `wsigs` (a full quorum of `parent["quorum"]`, at least 2 honest witnesses!), taking a quorum-witnessed ancestor of `top` as `at` is strictly safer for liveness and equally sound for safety—you cannot forge a quorum of old-roster `wsigs`.

#### 8.2 A later time for a notice — **Yes (three ways)**

1. **Duplicate junk notice in 1 dishonest seal drops the real notice completely (verified):**
   In `l5.py:767–769`, `if len(times) >= need and (cid, site_id) not in self.noticed:` stores only the *first* `(site_id, pending, start)` key in `told` that reaches `need`. Dishonest `ws[3]` puts 2 copies of `(S, K_junk, 0, 0)` in its seal and puts its seal first in `seals`. Every new witness sets `self.noticed[(cid, S)] = (K_junk, 300, 0)` and **skips** the honest witnesses' `(S, K_real, D)`! On the next snapshot showing `(K_real, D)`, `_take` restarts the 7-day clock from `Env.now` (verified: `0` wsigs on the due legitimate change).
   - **Fix:** Per-witness deduplication of `notices` (at most one notice per `site_id` per seal), plus matching any inherited notice against the active announcement (or keying `told` cleanly after discarding duplicates, and rejecting any `(site_id, pending, start)` whose `pending == Z32`). Note: if `at` is behind `top`, also avoid letting an older `pending = Z32` snapshot pop a notice inherited from a later snapshot!
2. **Older `at` wiping the inherited notice** (8.1 #2 above).
3. **Inherent seal-subset selection when one honest witness lagged:** If 2 honest witnesses noticed at `T_0`, 1 honest witness noticed at `T_0 + 2d` (or missed it), and 1 dishonest witness reports `T_0 + 100y` (or omits it), handing `[honest_fast, honest_slow, dishonest]` to `begin()` yields `T_0 + 2d + SKEW` (or drops the notice). That is unavoidable with a single-quorum handover when an honest witness lagged, and is in the safe direction (delays replacement rather than hastening it).

#### 8.3 One objection fewer — **Yes (critical safety break)**

Via the **Repair 5 bug** in Section 1: one dishonest old witness puts a junk-signed withdrawal for `(S, K_thief, D)` in its seal before the honest seals, causing every new witness to drop the owner's real withdrawal via `setdefault` and sign `K_thief` 4-of-4.

Once `self.withdrawn` is keyed by `(cid, site_id, identity_hash, pending, pending_from)`, the pigeonhole bound is sound: if enough honest old witnesses heard the objection to block a quorum under Roster 1 (at least `n - q + 1` honest witnesses), then every quorum of `q` seals contains at least `(n - q + 1) + q - n = 1` of them, so every new witness receives and keeps the objection.

---

### Question 9: Does a site ever write down an epoch for its key that a centre chose?

**Yes — and it completely breaks `leg_clean` / `leg_renewed` end-to-end, letting a thief pair at Level 3 with a key kept from a breach (verified for both `g = 1` and `g = 2`).**

There are **two** independent ways this happens under `effect_epoch = True`, plus one minor 1-epoch choice:

#### 9.1 Verified Level 3 bypass via `rebuild=True` (`live = act["since"] + COMPONENT_LIFE + EPOCH`, `mc.py:799`)

Look at the mismatch between `leg_renewed` (`mc.py:354–375`) and `Site.component_begin` (`mc.py:799`):

- `leg_renewed` assumes every component was activated within `COMPONENT_LIFE = 3600` seconds (1 epoch) of being issued:
  ```python
  # mc.py:373-375
  issued_after = (e_eff - (0 if g == 1 else GEN_DELAY) - 1) * EPOCH
  allowance = SKEW if RULES["breach_clock"] else 0
  return all(end >= OPEN or issued_after > end + allowance for _, end in intervals)
  ```
- **A breached centre—or a thief who exfiltrated `sk` during the breach, *even after the breach ends*—does not enforce `COMPONENT_LIFE`.** Crucially, the activation response `resp` (`mc.py:885–890`) is authenticated **only** by `ak = derive(sk, ...)`, with no centre signature or snapshot check.
- Meanwhile, `Site.component_begin` (`mc.py:799`) allows the site itself to keep rebuilding requests in newer epochs for **two full hours (7,200s)**:
  ```python
  live = self.now() <= act["since"] + COMPONENT_LIFE + EPOCH    # after that the centre has dropped it
  ```

**Verified end-to-end exploit trace (zero clock skew, zero operator delay, all `AGREED` rules ON):**
1. Breach interval is `[E_0 * 3600, E_0 * 3600 + 3290]` (`E_0 = 500_000`, so `end + SKEW = E_0 * 3600 + 3590 < (E_0 + 1) * 3600`).
2. At `Env.now = E_0 * 3600 + 3289` (**inside the breach**), the site receives `(comp_id, sk)` (TLS or operator path). The thief keeps `sk` (and old `SC` if `g = 2`).
3. The site sends `req_0` (epoch `E_0`). The thief drops it.
4. At `(E_0 + 1) * 3600` (**after the breach has already ended!**), the site calls `component_begin(..., rebuild=True)` and sends `req_1` (epoch `E_0 + 1`). The thief drops it.
5. At `(E_0 + 2) * 3600` (`3911s` after `act["since"]`, well inside `COMPONENT_LIFE + EPOCH = 7200s`), the site calls `component_begin(..., rebuild=True)` and sends **`req_2` (epoch `E_0 + 2`)**.
6. The thief (not even needing the centre anymore!) forges `act2` under `ak` answering `req_2` with **`e_eff = E_0 + 2`** (for `g = 1`) or **`e_eff = E_0 + 4`** (for `g = 2`).
7. `Site.component_finish` (`mc.py:896–903`) checks `accepted = e_eff - delay == E_0 + 2 == attempt["epoch"]` → **accepted!** The site writes `since[1] = 500002` (or `since[2] = 500004`) and installs `SC` (which the thief also knows).
8. Governance publishes the policy table closing the breach at `end = E_0 * 3600 + 3290`.
9. The thief mints a Level 3 ticket under `SC` and runs `first_contact` against the honest site. `leg_renewed` computes `issued_after = (E_0 + 1) * 3600 = E_0 * 3600 + 3600 > end + SKEW (E_0 * 3600 + 3590)` → **`True`**.
10. **Result (verified in `mc.py`):**
    - `g = 1`: paired at **Level 3** (`site since[1] = 500002`, `stored record_level = 3`).
    - `g = 2`: paired at **Level 3** (`site since[2] = 500004`, `stored record_level = 3`).

#### 9.2 Structural bypass on the operator path — unbounded `e_eff` even with `rebuild=False`

Tightening `live` from `COMPONENT_LIFE + EPOCH` to `COMPONENT_LIFE` (3,600s) closes 9.1 on an instant-delivery TLS path (one can verify algebraically that if `t_issue + SKEW < (E_0 + 1) * EPOCH`, `site.skew <= SKEW`, and `act["since"] = t_issue + site.skew`, then `act["since"] + COMPONENT_LIFE < (E_0 + 2) * EPOCH`, so the site never builds an epoch `E_0 + 2` request).

**However, that still fails on path 2 (the operator relay path—the only path that produces Level 2 or Level 3):**
- `act["since"]` is recorded when the **site** calls `component_begin`, not when the **centre** issued the component.
- If an operator fetches `(comp_id, sk)` inside the breach and takes even **10 seconds** to deliver it to a site with `site.skew = +300` near the boundary—or takes **2 hours** with zero skew—the site sets `act["since"]` to arrival time and builds its very first request (`rebuild=False`) naming `E_0 + 2` (or `E_0 + 10`).
- Because `act2` is authenticated only by `ak = derive(sk, ...)` and never verified against a post-breach centre snapshot, the thief who kept `sk` intercepts the activation, forges `act2` with `e_eff = E_0 + 10`, and pairs at Level 3—even though the honest post-breach centre expired `comp_id` hours earlier and never activated it!

#### 9.3 Smaller choices / hygiene in `component_finish`

- For a single attempt naming `E_req`, the centre may choose `E_req - 1` or `E_req` (picking `E_req - 1` is earlier, so stricter for `leg_renewed`, harmless for safety). Across multiple tries in `act["tries"]`, the centre chooses which try to answer.
- When `st["SC"] is None` (`mc.py:904–906`), `component_finish` does not check `g == 1` in `record[45:49]` (it ignores `g` and hardcodes `1`). Checking `if g != 1: raise Reject("generation")` is cleaner.

---

## 4. Recommended fixes (ordered by severity)

1. **Key `self.withdrawn` by `identity_hash`** (`l5.py:933, 943, 962`):
   Store under `(cid, d["site_id"], identity_hash(d["identity"]), d["pending"], d["pending_from"])` and look up `(cid, site_id, e["identity_hash"], e["pending"], e["pending_from"])` in `_objected`. (Closes Repair 5 / Q8.3 / Q3.)
2. **Deduplicate `notices` per witness in `parse_seal_more` / `begin`** (`l5.py:372–385, 763–769`):
   Reject any seal containing duplicate `site_id` entries in `notices` (or deduplicate per `(wid, site_id)` in `begin()`), and reject `pending == Z32` in `notices`. (Closes Q7 #2, Q8.2 #1, Q2.)
3. **Clear `self.noticed` for `cid` in `catch_up()` and tighten `floor` to `time + WAIT`** (`l5.py:776–788, 923`):
   In `catch_up()`, pop all `(c, s)` with `c == cid` from `self.noticed`. Under `every_step`, use `floor = time + WAIT` instead of `last["time"] + WAIT + 1`. (Closes Q7 #1.)
4. **Close the Q9 / `effect_epoch` Level 3 bypass (`mc.py:799, 880–906, 373`):**
   - Immediately: tighten `live` in `component_begin` from `act["since"] + COMPONENT_LIFE + EPOCH` to `act["since"] + COMPONENT_LIFE` (or bound `accepted` in `component_finish` against `act["since"] // EPOCH + 1`, or widen `leg_renewed`'s subtraction from `- 1` to `- 2` epochs), and check `g == 1` when `st["SC"] is None`.
   - Structurally (for path 2 / thief-forged `act2`): either confirm activation against the centre's witnessed snapshot before accepting `SC` (so a thief holding only `sk` after the breach ends cannot forge `act2` for a component the clean centre dropped, and `e_eff` matches the centre's committed snapshot!), or bind the component's issue time/epoch into `sk`/the centre's issue record signed by a key rotated after a breach.
5. **Fix `begin()` liveness and seal-parsing bugs (`l5.py:728–747`):**
   - Under `seal_carries`, require non-empty valid `more`, skip malformed `more` with `try/except Reject: continue` before adding `wid` to `good`.
   - Allow `at == (0, Z64)` when `len(checked) >= need` (leaving `self.last[cid]` unset so `every_step` checks from the empty registry).
   - Prevent permanent bricking and notice-wiping when `at < top` (8.1): allow `begin()` to advance `at` to the newest ancestor of `top` carrying a full quorum (`parent["quorum"]`) of old-roster `wsigs`, and/or do not let a `pending = Z32` step *before* `top` wipe a notice inherited from `seals`.
