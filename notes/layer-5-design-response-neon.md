# Review of Layer 5 design (`notes/layer-5-design.md`, `model/l5.py`)

Response to `notes/layer-5-design.md`, reviewing the Layer 5 model (`model/l5.py`, `model/test_l5.py`) and its hooks in `model/mc.py`.

Overall, this is a remarkably clean Layer 5 design. Putting everything the centre has to say into one hourly witnessed snapshot, letting witnesses verify the full sorted leaf list while registries are small, and closing Open Issues 5, 6, and 18 without adding another online signing key are strong engineering choices.

Reading the model carefully turned up **four concrete faults** (two in Q1, one in Q3, one in Q4's `l5.py` implementation) plus two tightening adjustments to Q2 and Section 5.

---

## Summary of concrete faults found (in fix order)

| # | Fault | Where | Impact |
| --- | --- | --- | --- |
| **1** | **Split view across a manifest witness change with zero dishonest witnesses.** Replacing even one witness in a 2-of-3 manifest (`{W1, W2, W3}` → `{W2, W3, W4}`) leaves disjoint quorums (`{W1, W2}` under M1, `{W3, W4}` under M2). Because Decision 8 lets a reader check a snapshot under its own manifest, a rogue centre can fork at `seq` and get *both* branches witnessed honestly. | `l5.py:209-213`, `l5.py:422-456` (Decision 8 & 9, Q1, Q5) | **High (breaks equivocation resistance)** |
| **2** | **`leaf_hash` has no key-length boundary, and `sorted_leaves` / `check_proof` do not enforce `len(key) == 16` on leaves.** For any registry with variable-length values (including the reserved introducer registry), a centre can put `(reg, k_16 \|\| b"X", v)` in a strictly sorted tree and prove both presence (`key = k_16, value = b"X" \|\| v`) and absence (`(reg, k_16 - 1) < (reg, k_16) < (reg, k_16 \|\| b"X")`) under one witnessed root. | `l5.py:73`, `l5.py:128-132`, `l5.py:148-167` (Q1) | **High (equivocation under one snapshot for future registries)** |
| **3** | **`component_give_up` margin (`COMPONENT_LIFE + SKEW`) is too small when both site and centre clocks can skew (or a snapshot is future-dated up to `+SKEW`).** On an operator-relayed component, site `-300 s` and centre `+300 s` differ by `600 s`, letting a site discard `st["act"]` while the component still has 4 minutes left at the centre and gets accepted → permanent stranding. | `mc.py:713` (Q3) | **Medium (stranding on operator relay)** |
| **4** | **Identity replacement takeover in `Publisher.publish` leaves stale `record_version` and old site chain `SC_E` in `centre.sites`.** When a pending identity replacement falls due, `publish()` clears `certs` and `grants` but never updates `centre.sites[site_id]["record_version"]` and leaves the old owner's `SC_E` intact (preventing the new owner from activating a first component and letting the old servers keep opening tickets). | `l5.py:669-671` (Q4) | **Medium (broken recovery)** |

---

## Answers to the six questions (Section 7)

### 1. Can a centre show two readers different things under one witnessed snapshot, or under two with one number?

**Yes — in two ways the current rules of 2.3 and 2.4 do not stop.**

#### A. Across a manifest transition, two snapshots under one number can both be witnessed with *zero* dishonest witnesses
`2q > n` guarantees quorum intersection only *within one manifest*, not across a manifest update `M_k → M_{k+1}` when witnesses change:

- **Trace:**
  1. Manifest 1 names witnesses `{W1, W2, W3}` with `quorum = 2`. Manifest 2 replaces one witness (`W1 → W4`), naming `{W2, W3, W4}` with `quorum = 2`.
  2. Reader A is still on Manifest 1. Reader B has advanced to Manifest 2.
  3. At `seq = 5` (building on `seq = 4`), rogue centre `C` builds two different snapshots `Snap_5A` and `Snap_5B` (both naming `manifest_version = 1`, or `Snap_5B` naming `2`).
  4. `C` sends `Snap_5A` to `W1` and `W2`. Both are honest and sign it → valid 2-of-3 quorum under Manifest 1 → **Reader A accepts `Snap_5A` as witnessed.**
  5. `C` sends `Snap_5B` to `W3` and `W4`. Neither has seen `Snap_5A`, so both are honest and sign it → valid 2-of-3 quorum under Manifest 2 (which Decision 8 explicitly allows even if `Snap_5B` names `mv = 1`) → **Reader B accepts `Snap_5B` as witnessed.**
  6. From `seq = 6` onward, `W1, W2` continue signing branch A and `W3, W4` continue signing branch B—a permanent fork with every witness honest.

- **Fix:** Quorum intersection must hold *across consecutive manifests* whenever the witness set changes:
  - Either enforce **cross-manifest overlap** in `accept_manifest`: `|W_k ∩ W_{k+1}| > (n_k - q_k) + (n_{k+1} - q_{k+1})`. Notice this holds automatically when replacing 1 witness in **3-of-4** (`3 > 1 + 1`), and fails for replacing 1 witness in **2-of-3** (`2 > 1 + 1` is false!).
  - Or require a **joint-quorum transition manifest** (snapshots must satisfy *both* old and new quorums, or add `W4` first with `3-of-4` in `M_2`, then drop `W1` in `M_3`).

#### B. Under one witnessed snapshot, `leaf_hash` allows proving both presence and absence in any variable-length registry
Look at `l5.py:73`:
```python
def leaf_hash(reg, key, value): return H(L("MC1 leaf") + u8(reg) + key + value)
```
Neither `sorted_leaves()` (`l5.py:128`) nor `check_proof()` (`l5.py:148`) checks `len(p["key"]) == 16` on the leaves themselves.

- **Trace (for any registry whose value length is not fixed, e.g., the planned introducers registry `reg = 2`):**
  1. Rogue centre includes adjacent leaves `(2, k_16 - 1, v0)` and `(2, k_16 || b"X", v)` (a 17-byte key).
  2. `sorted_leaves` sees `(2, k_16 - 1) < (2, k_16 || b"X")` → strictly sorted → all witnesses sign the root.
  3. To **Reader A**, the centre sends an inclusion proof for `(2, k_16)` with `p["key"] = k_16, p["value"] = b"X" || v`. Because `leaf_hash` concatenates `key + value` with no delimiter, `leaf_hash(2, k_16, b"X" || v) == leaf_hash(2, k_16 || b"X", v)` → **Reader A accepts `(2, k_16)` as present.**
  4. To **Reader B**, the centre sends an absence proof for `(2, k_16)` using the two adjacent leaves `(2, k_16 - 1, v0)` and `(2, k_16 || b"X", v)`. Because `(2, k_16 - 1) < (2, k_16) < (2, k_16 || b"X")`, **Reader B accepts `(2, k_16)` as absent under the exact same witnessed root.**
  *(For `SITES` (`reg = 1`) today, `parse_entry` requiring `len(v) == 174` accidentally blocks this, because shifting 1 byte changes `len(v)` to 175. It breaks the moment any variable-length registry is added.)*

- **Fix:** Enforce `len(key) == 16` in both `sorted_leaves()` and `check_proof()` (and length-prefix `key` in `leaf_hash` if keys can ever have another length).

#### Two minor observations on Q1
- In `Reader.accept_snapshot` (`l5.py:457-461`), when `s["seq"] == held["seq"] + 1`, also check `s["prev"] == held["hash"]`. That detects a forked chain immediately even if the reader never sees the sibling at `held["seq"]`.
- In `Witness.countersign` (`l5.py:496-508`), when `s["manifest_version"] == self.reader.manifest["version"]`, check `s["manifest_hash"] == H(self.reader.manifest_bytes)` (and similarly for `policy_hash` if the witness holds the policy table) so witnesses don't countersign snapshots naming bogus governance hashes.

---

### 2. Is the rule of 3.3 right (three epochs and one), and is refusing better than counting for nothing?

**The epoch arithmetic is exact under zero clock skew between governance and the centre—add `+ SKEW` for clock skew, and yes, refusing is strictly better than counting for nothing.**

- **Epoch math check (`mc.py:253-267`):**
  - Let `E_end = floor(end / 3600)`. A component issued at `t = end` (last second of the breach) stays valid for `3,600 s`, so it can activate as late as `end + 3600` (epoch `E_end + 1`).
  - For `g >= 2`: `E_eff <= (E_end + 1) + 2 = E_end + 3`. `issued_after = (e_eff - 3) * 3600 = E_end * 3600 <= end` → rejected. At `e_eff = E_end + 4`, `issued_after = (E_end + 1) * 3600 > end` → accepted.
  - For `g == 1`: `E_eff <= E_end + 1`. `issued_after = (e_eff - 1) * 3600 = E_end * 3600 <= end` → rejected. At `e_eff = E_end + 2`, `issued_after = (E_end + 1) * 3600 > end` → accepted.
  - **Clock-skew caveat:** If the centre's clock is up to `SKEW = 300 s` ahead of governance's `end` timestamp, a component issued at governance time `end` (= `end + 300` at the centre) and activated 3,600 s later (`end + 3900` at the centre) can land in `E_end + 2` (giving `E_eff = E_end + 4` for `g >= 2`, or `E_end + 2` for `g == 1`) when `end` falls in the last 5 minutes of `E_end`. Changing the check to `issued_after > end + SKEW` closes that 5-minute edge case cleanly.
- **Refusing vs. counting for nothing:** **Refusing is definitely right.** `AR` stores `(g, E)` and ticket claims, not `e_eff`. If the site merely counted the centre as `0` during first contact while still storing the thief's forged `level = 3` claim inside `AR` (with `established_at > end + 1200`), any subsequent re-evaluation of `AR` would wrongly credit the thief's forged claim. Refusing keeps forged claims out of `AR`, and exposing `(g, e_eff)` in the snapshot lets honest devices omit un-renewed centres before asking for tickets.
- **Symmetric device-side point:** Just as the site does not trust the centre's word on whether the site's leg was renewed after a breach, a device can apply the same check to its own components' `issued_at` at that centre (refusing a `device_claim > 0` if none of its own components at that centre was issued after `end + SKEW`).

---

### 3. Does anything in 3.2 let a site give up on a component the centre goes on to accept?

**Yes — clock skew between site and centre (plus future-dated snapshots) breaks the `+ SKEW` margin on operator-relayed components.**

- **Trace:**
  1. True UTC is `10:00:00`. Site clock is `-300 s` (`09:55:00`), centre clock is `+300 s` (`10:05:00`)—both within `±SKEW` of UTC.
  2. An operator relays a component issued at centre clock `10:05:00` (expires at centre clock `11:05:00`). Unlike `SiteComponentRequest` over TLS, operator relay does not check `|site_now - centre_now| <= SKEW`.
  3. Site runs `component_begin`, storing `act["since"] = site.now() = 09:55:00`.
  4. At true UTC `10:56:00` (centre clock `11:01:00`), the component still has **4 minutes** before expiring. Centre publishes a snapshot at `snapshot_time = 11:01:00` (component not yet activated).
  5. Site runs `component_give_up(cid, entry, 11:01:00)`:
     `act["since"] + COMPONENT_LIFE + SKEW = 09:55:00 + 3600 + 300 = 11:00:00 < 11:01:00` → **passes!** Site deletes `st["act"]`.
  6. At true UTC `10:57:00` (centre clock `11:02:00 <= 11:05:00`), the delayed `SiteActivateRequest` arrives. **Centre accepts and schedules `g + 1`. The site's association is permanently dead.**
  - Note also that witnesses and readers accept snapshots dated up to `Env.now + SKEW` (`l5.py:452`, `505`), which adds another `+SKEW` of leeway if a centre's snapshot timestamp leads wall-clock time.

- **Fixes (both simple):**
  1. Raise the wait margin in `component_give_up` to at least `COMPONENT_LIFE + 2 * SKEW` (or `+ 3 * SKEW` = 4,500 s if counting future snapshot skew), **or** eliminate dependence on the site's clock altogether by requiring `snapshot_time` to exceed the timestamp of a witnessed snapshot accepted *at or after* `component_begin` by `COMPONENT_LIFE + SKEW` (Wait: a snapshot from *before* issue could be up to 1 h old, so `t_snap_at_or_after_begin` + `COMPONENT_LIFE` guarantees the centre's own clock advanced by a full hour since the component existed!). Using `COMPONENT_LIFE + 2 * SKEW` (4,200 s) with the assumption `|site_clock - centre_clock| <= SKEW` is simplest if you want to stay with one comparison.
  2. In `component_give_up`, also refuse if **`entry["g"] != st["g"]`** (not just `entry["component"] == act["component_id"]`) as defense in depth.

---

### 4. Is seven days' notice (witness-enforced, withdrawable by current key) the right rule for a new identity key?

**Yes**, for what it is actually protecting: **new devices pinning the site for the first time**, without disturbing existing pins. Without it, a brief DNS/WebPKI hijack immediately captures all new pins.

Two concrete things to tighten around it:
1. **Bug in `Publisher.publish` (`l5.py:669-671`) when takeover happens:**
   When `Env.now >= p["start"]`, `publish()` swaps `record`/`parsed` and clears `certs={}` and `grants={}`, **but does not update `self.centre.sites[site_id]["record_version"]` and leaves the old site's `SC_E` intact.** That leaves the old servers able to keep opening tickets under the new identity, and blocks the new owner from activating a first component (`SC` is non-None, so `site_auth` is required). On takeover, update `record_version` and reset the site's key association (`SC = None, pending = None, change = None`, keeping `g` monotonic or bumping `g` if needed so old tickets never open).
2. **Hiding the announcement snapshot from the site:**
   A rogue centre could show Snapshot `seq = 2` (with `pending = K_evil`) to the witnesses and then withhold fresh snapshots from the site for 7 days. Because snapshots expire in 24 hours, the operational rule needs to say: **a site MUST alarm its operator if it cannot fetch a fresh witnessed snapshot of its own entry from a centre for more than 24 hours** (and witnesses serving the snapshots they countersign lets the site check even if the centre blocks it).
3. **Minor cleanup in `Publisher.authorise` (`l5.py:637-639`):** Check `issued >= cur["parsed"]["grants_from"]` inside `authorise()` rather than accepting a revoked old grant with status `0` and overwriting a newer valid grant in `cur["grants"][account]`.

---

### 5. Should a first federation require 3-of-4 (surviving one dishonest witness), or is 2-of-3 enough?

**Require 3-of-4 (`2q - n >= 2`) for any real Profile F deployment.**

Attack 1A above is the decisive reason—beyond steady-state tolerance of 1 dishonest witness, **a 2-of-3 federation cannot even rotate a single witness safely** without a joint-quorum step, because `{W1, W2}` (Manifest 1) and `{W3, W4}` (Manifest 2) are disjoint. In contrast, **3-of-4** (`{W1, W2, W3, W4}` → `{W2, W3, W4, W5}`) both survives 1 dishonest witness in steady state *and* preserves a 1-witness quorum intersection across any single-witness replacement!

Keeping `2q > n` in `parse_manifest` is fine only if you want `2-of-3` for small demos/testnets *and* enforce the cross-manifest overlap rule from Q1A. For production Profile F, set the floor at `2q - n >= 2` (minimum 3-of-4).

---

### 6. Which of the nine decisions in Section 5 would I reverse?

- **Keep as-is (7 of 9):**
  - **#1 (Witness gets every leaf):** Keep. Right simplicity/soundness trade-off for v1 once `len(key) == 16` is enforced in `sorted_leaves` and `check_proof`.
  - **#2 (Witness enforces 7-day notice & no site deletion):** Keep.
  - **#3 (Centre statements travel in hourly snapshot, no signed replies):** Keep. Eliminates a second online signing key and keeps the surface small.
  - **#4 (Site's `g` and `e_eff` are public):** Keep. Low metadata cost, unlocks 3.2 and 3.3 cleanly.
  - **#5 (Refuse un-renewed centre tickets after a breach):** Keep. Necessary because `AR` does not store `e_eff`.
  - **#6 (Policy table signed under reader's current manifest):** Keep. Essential against retired/compromised governance keys.
  - **#7 (Full 64-byte SHA-512 tree/chain hashes):** Keep. Negligible overhead next to SLH-DSA signatures.
- **Adjust / narrow (2 of 9):**
  - **#8 (Reader checks snapshot under its own manifest):** **Do not allow unchecked witness-set swaps across manifests.** Keep the convenience of letting a slow centre lag by one manifest *only* when consecutive manifests satisfy cross-manifest quorum intersection (`|W_k ∩ W_{k+1}| > (n_k - q_k) + (n_{k+1} - q_{k+1})`), or require a joint-quorum transition manifest whenever witnesses change.
  - **#9 (`2q > n` quorum rule):** **Raise the Profile F deployment requirement to `2q - n >= 2` (minimum 3-of-4)** so a federation survives both one dishonest witness and single-witness rotation.
