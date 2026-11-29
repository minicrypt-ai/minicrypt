# Review 5: Draft 0.5, section 12 and the four new rules

Response to `notes/review-request-5.md`, reviewing `drafts/Minicrypt Protocol Specification (Draft 0.5).md` and `notes/draft-0.5-changes.md`.

For Question A1, all candidate inputs were derived strictly from the Draft 0.5 text before inspecting `core/src/structs.rs` or `model/wire.py`.

---

## Priority list of inputs and traces (in fix order)

| Priority | Finding / Concrete input or trace | Turns on | Severity |
| --- | --- | --- | --- |
| **1** | **Unchecked `expires_at == issued_at + 600` breaks the 1,800 s `Cancel` window and enables unbounded storage exhaustion.** A rogue centre sets `expires_at = issued_at + 7200` (or `+ 10 years`). Neither device nor site checks ticket life (12.7 explicitly says *"no receiver checks that it did"*). In a Profile T refresh, the device cancels, waits 1,800 s, forgets its pending key, and the rogue centre replays the refresh at `t + 1900`: the site commits and permanently strands the pairing. In either profile, a long `expires_at` forces the site to retain replay entries and 18 KB `FirstContactResponse` blobs for years. | 7.3, 7.5 step 4, 8.4, 12.7 | **High (security & DoS)** |
| **2** | **`FirstContact` Step 7 omits checking `count >= effective_policy.min_centres` (and Profile T `tolerance == 0`).** `model/mc.py` enforces `count >= policy["min_centres"]`, but 7.5 step 7 does not state it. Under Profile T (`count = 1`), a device (or rogue centre editing `device_policy` under `K_fc_req`) can seal `min_centres = 2` (or `tolerance = 255` in hybrid mode where `v_x = 1`), and literal 7.5 steps 3–7 accept it. | 7.5 steps 3 & 7, 12.7 | **Medium (spec/model drift)** |
| **3** | **Fixed `mode = 1` vs Layer 3 transport after a declared break.** Section 4.4 fixes `mode` for the life of a pairing, Section 8.6 keys HTTPS / `psk_dhe_ke` vs plain / `psk_ke` off `mode`, and Section 11.4 says existing Level 2/3 pairings continue *"in symmetric-only mode."* Clarify that stored `mode` records *how the pairing was established*, while Layer 3 transport follows current policy. | 4.4, 8.6, 11.4 | **Medium (operational clarity)** |
| **4** | **Duplicate `claim` in `Add component` response & missing `R` / `SiteActivateResponse` checks.** An `ExchangeResponse` for `Add component` carries `claim(4)` in `response_body` *and* `claim(4)` inside `AddResponse`; neither 6.6 nor `mc.py` requires them to match. `Section 6.10` never states the four checks `mc.py` makes on `SiteActivateResponse` (`component_id`, `site_id`, observed bytes, `g == st.g + 1`), and `Section 6.6` omits applying the 3-failure voiding limit to `Add component`. | 6.6, 6.10, 12.6 | **Medium (spec/model drift)** |
| **5** | **Section 12 decoder ambiguities (nested-struct decoding, `min_centres`/`min_assurance`/`tolerance`, duplicate `enrol_id`, SSH `kex_bit` on TLS paths, `g = 0`, zero `introducer_id` on optical, `Data` len 0).** Concrete inputs listed in A1 below where two careful implementers reading only Draft 0.5 will split. | 12.1, 12.3–12.8 | **Medium (interop)** |
| **6** | **Provenance `kex_bit` / `kex_alts` closed set blocks adding new TLS/SSH hybrids without a breaking wire version.** Keep `FcHead.kex_bit` closed, but make provenance `kex_bit` / `kex_alts` open-as-broken. | 5.9, 9.3, 12.1 | **Medium (longevity)** |
| **7** | **Step 3 of 7.5 omits checking each ticket's `site_id`**, even though 12.7 claims Step 3 does; device also never checks `TicketHead.centre_id`/`site_id` on `TicketResponse`. | 7.3, 7.5 step 3, 12.7 | **Low (spec hygiene)** |
| **8** | **Isolate unauthenticated `ComponentRequest` storage from authenticated pending components**, and add centre-side `Ticket` rate-limit guidance (paired with 5 ms / 18 KB `FirstContactResponse` sizing). | 6.2, 7.3, 7.5 | **Low (DoS hardening)** |

---

## A. Can section 12 be read two ways?

### A1. Concrete inputs where Draft 0.5 does not settle whether a decoder refuses them

Derived from the Draft 0.5 text before inspecting either codec:

1. **Malformed nested structure inside an outer structure (`12.6`, `12.7`, `12.8`).**
   - *Input:* A `FirstContact` (`0x21`) with `count = 1` whose 156-byte `Ticket` begins with `00 00 00 00 00 00` (wrong header, not `"MC" || 5 || 0x0001 || 0x20`).
   - *Ambiguity:* Section 12.7 explicitly states what the `FirstContact` decoder does *not* check on tickets (*"in order, distinct, or name the request's site"*), leaving unstated whether the decoder recursively validates each embedded `Ticket`'s own header (`0x20`, version `5`, suite `0x0001`). The same question applies to `R(70)` inside `ActivateResponse` (`12.5`) and `Add` response (`12.6`), `Ticket(156)` inside `TicketResponse` (`12.6`), `SiteComponentRecord(58)` inside `SiteActivateResponse` (`12.5`), and `FirstContact` inside `Record` `type = 2` (`12.8`).
   - *Fix:* One rule in 12.1: *"A structure named inside another is decoded with all of its own rules. Opaque byte fields (`Fetch` `data`, `site_state`, notice `data`) are not inspected by the enclosing decoder."*

2. **Out-of-domain policy values in `FirstContact` sealed payload and `AssuranceRecord` (`12.1`, `12.7`).**
   - *Input:* An `AssuranceRecord` (`0x23`) with `min_centres = 0`, `min_assurance = 4`, `tolerance = 200`.
   - *Ambiguity:* Section 12.1 says *"a field takes any value unless this section gives it one"*, and omits `min_centres`, `min_assurance`, and `tolerance` from the Values table. A literal decoder accepts `min_assurance = 4` and `min_centres = 0`; a human reader reading 7.1 (*"`min_assurance`: the lowest assurance level accepted"*) alongside `level: 0 to 3` and `count: 1 to 4` in 12.1 will very plausibly enforce `0..3` and `1..4`. *(Post-check note: both existing codecs had to add explicit comments explaining why they left them unchecked—confirming this is a real reader trap.)*
   - *Fix:* Either add `min_centres` (`1..4`), `min_assurance` (`0..3`), `tolerance` (`0..3`) to the 12.1 Values table, or explicitly list them as unrestricted in 12.7. Putting them in the 12.1 table is cleaner.

3. **Duplicate `enrol_id`s inside one `IssueRecord`, and `subtype = 1` (just-in-time) with `n > 1` (`12.4`, `6.2`).**
   - *Input A:* An `IssueRecord` (`0x02`) with `n = 2` where both entries carry the same 16-byte `enrol_id`. Section 12.1 forbids duplicate `centre_id`s, says nothing about duplicate `enrol_id`s.
   - *Input B:* An `IssueRecord` with `channel = 2` (optical), `subtype = 1` (just-in-time), and `n = 5`. Section 6.2 contrasts single just-in-time codes with offline batches up to 50; 12.4 allows `n = 1..50` regardless of `subtype`.
   - *Fix:* State in 12.4 (or 6.2 processing) that `enrol_id`s in an `IssueRecord` must be distinct, and clarify whether `subtype = 1` allows `n > 1`.

4. **SSH `kex_bit` values (`3` or `4`) on TLS-only paths (`12.1`, `12.3`, `12.5`).**
   - *Input:* A `ComponentRecord` (or `ActivateRequest`) with `channel = 3` (network = TLS) and `kex_bit = 3` (SSH classical), or a `SiteComponentRecord` (or `SiteActivateRequest`) with `path = 1` (TLS) and `kex_bit = 4` (SSH hybrid).
   - *Ambiguity:* Section 12.1 only says *"not 255"* on network/TLS paths. A reader checking Section 5.9 will wonder whether SSH bits are refused on TLS structures.
   - *Fix:* State explicitly whether TLS paths accept any defined non-255 bit or only `{0, 1, 2, 15}` (or `{0..15}` if provenance is opened per A4).

5. **`g = 0` in `SiteComponentRecord`, `TicketHead`, and `AssuranceRecord` (`12.3`, `12.7`, `6.10`).**
   - *Input:* A `Ticket` (`0x20`) or `SiteComponentRecord` (`0x08`) with `g = 0`. Section 6.10 starts generations at `g = 1`, while Section 12 gives `g` no range.
   - *Fix:* Add `g >= 1` to 12.1 (or explicitly note in 12.3/12.7 that the decoder does not check `g != 0`).

6. **All-zero `introducer_id` / `root_id` on optical or direct components (`12.1`, `12.3`, `12.4`).**
   - *Input:* A `QrPayload` (`0x01`) with `flags = 0` and `introducer_id = 0^16`, or an optical `ComponentRecord` with `introducer_id = 0^16`.
   - *Ambiguity:* Section 12.1 states only the one-way rule (*"zero when network or transfer"* / *"transfer has zero"*). A reader treating `0^16` as a "none" sentinel may refuse it on optical/direct records.
   - *Fix:* State explicitly that non-transfer/optical structures do not forbid zero IDs at the decoder (or forbid them).

7. **Empty `Data` record (`type = 0`, 0-byte payload) and non-empty payload on non-zero `status` (`12.6`, `12.8`).**
   - *Input A:* An opened `Record` with `type = 0` and 0 payload bytes (17 bytes sealed). *"Up to 16,384 bytes"* implies `0..=16384`, but some readers treat empty application data as invalid; write *"0 to 16,384 bytes."*
   - *Input B:* An opened `ExchangeResponse` with `status = 1` and a 1-byte `payload`. Section 12.6 says *"A response whose `status` is not zero has an empty payload"*; clarify whether the `response_body` decoder enforces this before per-`req_type` dispatch.

### A2. Is any rule placed on the wrong side?

- **Ascending tickets & Profile T carrying 1 ticket:** Leaving these in processing costs **nothing** for security or interoperability. Both return the same `Refused`, and Step 3 of 7.5 checks them before any decryption, KDF, `Combine`, or signature runs.
- **Ticket life (`expires_at == issued_at + 600`):** Leaving this **unchecked altogether** (Section 12.7: *"A centre gives every ticket a life of 600 seconds (section 7.3), and no receiver checks that it did"*) has a **real security and DoS cost**:
  1. **Breaks `Cancel` soundness in Section 8.4.** Section 8.4 sets the site's cancel retention to `1,800` seconds specifically because a refresh can stay acceptable for at most `600 + 300 + 300 = 1,200` seconds. Under Profile T (or colluding centres), a rogue centre can issue a ticket with `issued_at = now` and `expires_at = now + 7200`. The device starts a refresh, sends `Cancel`, receives `Cancelled`, and deletes its pending key. At `now + 1900`, the site evicts the cancel entry, the rogue centre replays the refresh, the site's clock check (`now <= expires_at + 300`) passes, and **the site commits a cancelled refresh—permanently stranding the pairing.**
  2. **Unbounded site storage exhaustion.** Section 7.5 requires keeping replay entries and 18 KB `FirstContactResponse` blobs until `latest_expires_at + 600`. A single rogue centre in Profile F or T can set `expires_at = u64::MAX - 600` (or `+ 10 years`) on every ticket it issues, forcing the site to keep replay entries and 18 KB responses indefinitely.
  - **Fix:** Require both the device (7.3) and the site (7.5 step 4) to refuse any ticket unless `expires_at == issued_at + 600` (or `issued_at < expires_at <= issued_at + 600`). It belongs in processing (not the decoder), because `TicketBody` is sealed.

### A3. Contextual reading (`FirstContactResponse`, `ExchangeResponse`)

- **Does a reader ever lack the context it needs?**
  - Not at protocol endpoints: a device runs strictly one exchange at a time per account (6.8) and stores `hybrid_flag` before sending `FirstContact` (7.5). Only out-of-band packet inspectors / log tools lack context—an acceptable trade-off.
- **Can two contexts make the same bytes valid?**
  - **`FirstContactResponse`: No.** The valid byte lengths under the four `(hybrid_flag, sig_alg)` combinations are strictly disjoint:
    - `hybrid_flag = 0, sig_alg = 2`: `8,099..8,153` bytes
    - `hybrid_flag = 1, sig_alg = 2`: `9,219..9,273` bytes
    - `hybrid_flag = 0, sig_alg = 3`: `17,331..17,385` bytes
    - `hybrid_flag = 1, sig_alg = 3`: `18,451..18,505` bytes
    The same bytes can never decode cleanly under both `hybrid_flag = 0` and `hybrid_flag = 1`.
  - **`ExchangeResponse`: Yes**, trivially (`Ping`, `Transfer`, `Rotate revocation`, `Retire`, and any non-zero `status` response all share an empty payload). This is harmless because `CK_n` and `n` bind every response to the single outstanding request of that exchange.

### A4. Closed vs. open set of key-exchange identifiers

**Split the rule by where the identifier is used:**
- **Keep `FcHead.kex_bit` closed** (`1` when `hybrid_flag = 1`, `255` when `0`). Adding a new in-protocol hybrid KEX changes share sizes and `Combine` inputs anyway, so it *must* be a new version/suite.
- **Make provenance `kex_bit` (`0..15`, `255`) and `kex_alts` (any 16-bit mask) open-as-broken.** TLS and SSH will deploy new PQ hybrids (e.g., ML-KEM-1024, Classic McEliece hybrids) long before Minicrypt needs to break its wire version. Under Draft 0.5's closed rule, the moment a centre records bit 5 in `LegClaim.kex_alts`, **every older client and site refuses to decode `TicketResponse` and `AssuranceRecord`**—even for Level 2/3 pairings that do not rely on `kex_alts`. Accepting bits `0..15` in provenance and letting `eval(claim, P)` treat any bit absent from `trusted(P)` as broken (which `alts & trusted(P)` already does automatically) gives forward compatibility with zero security loss.

---

## B. The mode and the hybrid input (7.5, 8.4)

### B1. Does anything fit a row that shouldn't, or fit no row that should?

The three-row table in 7.5 is tight and internally consistent:
- Every valid new hybrid pairing hits row 1, every valid new symmetric-only pairing hits row 2, and every valid refresh hits row 3.
- Attempting to upgrade an existing `mode = 2` pairing to `mode = 1` via refresh is rightly rejected because a refresh carries no KEX share, so calling it hybrid would be false.
- One edge case: a new `mode = 1` pairing after a declared break (if a site forgot to disable `mode = 1`) still evaluates `v_x = 0` under current policy `P`, so it cannot inflate assurance—just wastes 2.3 KB of shares.

### B2. Applying supported modes to new pairings only

- **Turning OFF `mode = 1` (hybrid), keeping `mode = 2` (the post-break case):** Safe and necessary. Existing `mode = 1` pairings refresh with `hybrid_flag = 0`, re-evaluate against `P` (`v_x = 0`), and continue only if their physical legs meet `min_assurance`.
- **Turning OFF `mode = 2` (symmetric-only), keeping ONLY `mode = 1`:** Here an existing `mode = 2` pairing *does* keep refreshing indefinitely even though the site turned off `mode = 2`—and under **Profile T**, that means a pairing readable by the single centre stays alive unless the site explicitly deletes existing `mode = 2` pairings. Worth one explicit sentence in Section 8.4: turning off `mode = 2` stops *new* symmetric-only pairings only; retiring existing ones requires deleting them.

### B3. Fixed `mode` after a declared break

**Yes — there is a text conflict between Sections 4.4, 8.6, and 11.4.**
- Section 4.4 says `Hybrid` (`mode = 1`) means *"Minicrypt traffic also runs inside ordinary TLS"* and *"the mode is fixed when the pairing is made. A refresh does not change it."*
- Section 8.6 maps `Hybrid` → HTTPS / `psk_dhe_ke` and `Symmetric-only` → plain transport / `psk_ke`.
- Section 11.4 says existing Level 2/3 pairings continue after a break *"in symmetric-only mode."*

Read literally, a pre-break `mode = 1` pairing can never switch its Layer 3 transport off HTTPS / `psk_dhe_ke` without re-pairing.
- **Fix (no wire change):** State in 4.4 and 8.6 that a pairing's stored `mode` records *how it was established* (so `AR` and refreshes stay uniform), whereas Layer 3 session transport (HTTPS vs plain transport, `psk_dhe_ke` vs `psk_ke`) follows **current operating mode/policy**, allowing an existing `mode = 1` pairing to run over plain transport or `psk_ke` after a break.

---

## C. Fields the model wrote or checked with no rule behind them

### C1. More missing checks / duplicated fields (found five)

1. **`effective_policy.min_centres` check missing from Section 7.5 Step 7.**
   Step 3 checks distinct operators before the sealed `device_policy` is opened (Step 6). Step 7 computes `effective_policy`, but only says *"evaluate assurance against it"*—it never says *"refuse if the number of distinct operators is less than `effective_policy.min_centres`."* `model/mc.py` enforces this (`if count < policy["min_centres"]: raise Reject`), and Section 8.4 states it for refresh, but Section 7.5 Step 7 omits it.
2. **`expires_at == issued_at + 600` missing from Section 7.5 Step 4** (detailed in A2 above).
3. **`AddResponse.claim` duplicates `response_body.claim` in the same `ExchangeResponse` (`12.6`, `6.6`).**
   `ExchangeResponse` carries `claim(4)` in `response_body` and again inside the `Add component` payload (under `tag2`). Neither Section 6.6 nor `model/mc.py` checks that the two `claim` fields match. Furthermore, `model/mc.py` checks `R`'s 3 observed bytes on `ActivateResponse` (and not `R.enrol_id`), and checks neither observed bytes nor `enrol_id` on `AddResponse.R`; and Section 6.6 omits applying Section 6.4's 3-failure voiding limit to failed `tag1` checks on `Add component` (allowing unlimited probing of a pending `enrol_id` via an existing account).
4. **`SiteActivateResponse` checks in `mc.py` are unstated in Section 6.10.**
   `SiteComponentRecord` repeats `component_id`, `site_id`, `path`, `hop`, `kex_bit`, and carries `g`. `model/mc.py` checks `component_id`, `site_id`, the 3 observed bytes, and `g == st["g"] + 1`, none of which are written out in Section 6.10.
5. **`TicketHead.site_id` check claimed by 12.7 to live in 7.5 Step 3, but absent from Step 3.**
   Section 12.7 says *"Step 3 of section 7.5 [checks that tickets] name the request's site"*, while Step 3 only says *"Check `site_id`."* Also, on `TicketResponse` (`7.3`), the device never verifies that `TicketHead.centre_id` matches the centre that replied or `TicketHead.site_id` matches the site it asked for (fails late at the site instead of early at the device).

### C2. Can a centre tamper with any other sealed field of `FirstContact` to mislead the site?

Under Profile F (with ≥ 1 honest centre), no single centre knows `K_fc_req`. Under Profile T (or all centres colluding), the centre *can* rewrite the 62-byte sealed payload and re-seal `FirstContact*`:
- **Can it mislead the honest device?** **No.** In both modes, `FirstContactResponse`'s signature covers `H(FirstContact*)` and `H(AR*)`, so the device stops at Step 1 (`fc_hash` mismatch).
- **Can it mislead the site (into committing an inconsistent pending pairing)?**
  - `refresh_of`, `base`, `ar_hash`: safe—Step 6 refuses `refresh_of != 0` outside a session, and 12.1 refuses non-zero `base`/`ar_hash` when `refresh_of == 0`.
  - Lowering `min_centres`, `tolerance`, `min_assurance`, or `max_age_days`: clamped by `stricter(site_policy, device_policy)`, so the site never stores a policy weaker than its own.
  - **Raising `min_centres` or `tolerance` under Profile T (`count = 1`)**:
    - Without adding `count >= effective_policy.min_centres` to Step 7 (C1 #1), a rogue Profile T centre can seal `min_centres = 255` with `profile = T, count = 1` and have the site record `AR` with `min_centres = 255, count = 1`.
    - In Profile T **hybrid mode** (`v_x = 1`, `site.min_assurance = 1`), a rogue centre can seal `tolerance = 255`: `A_centres` evaluates to `0`, `A(record) = max(0, 1) = 1`, so the site accepts and records `AR` with `profile = T, count = 1, tolerance = 255`!
  - **Fix:** Add to Step 7: check `count >= effective_policy.min_centres`, and enforce `effective_policy.tolerance == 0` under Profile T (and `tolerance < count` in general, or refuse any `device_policy` with `tolerance >= count`).

---

## D. The four new messages (6.2, 12.2, 12.4, 12.5)

### D1. Places besides 6.10 where forged `Refused` vs. genuine `Refused` blocks progress

No other place *silently strands* a healthy cryptographic state on a single forged `Refused` (unlike `component_abandon` in 6.10), **but two places expose a UX/operational trap where repeated forged `Refused` is indistinguishable from a permanent terminal state:**
1. **Centre channel `ExchangeRequest` (Section 6.6 & 6.8):** Section 6.6 requires the device to *"treat repeated refusal of well-formed requests as a sign of cloning and offer this procedure [re-enrol + revoke old account]."* An active network attacker forging repeated `Refused` replies to `ExchangeRequest(n)` looks identical to a cloned device whose counter moved ahead at the centre, and can socially engineer a user into revoking their own Level 3 account. (Mitigation: UI guidance to retry over a different network before revoking—never auto-revoke.)
2. **Deleted/expired pairing on `SessionOpen` (Section 8.8 & 8.5):** Similarly, a site that deleted a pairing (after 400 days or a breach) replies `Refused` to `SessionOpen`, which is indistinguishable from an active attacker forging `Refused`. Same UI guidance applies.
- *Small wording note in 12.2:* Change *"an `ExchangeRequest` it cannot open"* to *"an `ExchangeRequest` it refuses"* so it explicitly covers unknown/closed `account_id` and out-of-window counter `m`. Also, free type slot `0x0E` sits right between `ComponentReply` (`0x0D`) and `Refused` (`0x0F`) if you want to close 12.10's missing `RevokeReply = header(6)` cleanly.

### D2. Unauthenticated `ComponentRequest` (600 s storage at centre)

Beyond rate limits, **one architectural rule is essential:**
- **Keep pending network components in a separate, hard-capped store** (e.g., bounded ring/LRU). Never let unauthenticated `ComponentRequest` floods share a table, memory cap, or eviction queue with authenticated `IssueRecord` or `Transfer` components, or a botnet bypassing per-IP rate limits can evict/starve real in-person enrolments.
- Optional stateless alternative (no wire change): if a centre ever faces heavy public load, it can derive `s` deterministically from a rotating centre secret and a MAC-tagged `enrol_id`, storing only *activated* `enrol_id`s for 600 s so unactivated spam consumes zero state. Not needed in the spec, worth noting for operators.

### D3. One `enrol_id` across centres for a transfer (6.7)

**No meaningful new linkability.**
- Optical/direct enrolments already share one `enrol_id` across centres (`QrPayload` / `IssueRecord`), and Profile F first contacts already share `bind` across centres.
- The only marginal case is a device that originally enrolled at two centres independently (never sharing an `enrol_id` and never yet doing a Profile F pairing) and then transfers: colluding centres—or a plain-HTTP observer in symmetric-only mode—now see the same `enrol_id` at both centres during transfer. Given that timing already correlates the transfer activations and Profile F links them on the first pairing anyway, unifying on one `enrol_id` is clearly the right call.

---

## E. Signatures (5.5)

### E1. Is anything lost by SLH-DSA-SHA2-128f vs. 128s (hedged)?

Nothing is lost cryptographically:
- Both `128f` and `128s` target NIST Category 1 with total hypertree height `h >= 63` (66 for `128f`, 63 for `128s`), easily covering 90-day online keys.
- Hedged signing is strictly preferable to deterministic signing in production (mitigates repeat-message fault attacks, and aligns with FIPS 205's default); retaining the Section 5.5 self-verify recommendation covers single-signature WOTS+ faults.
- **Two minor practical costs that raw size/sign-time numbers hide:**
  1. **Cold-connection TCP RTT:** A hybrid `FirstContactResponse` grows from **9.2 KB** (`128s`) to **18.45 KB** (`128f`). With a standard `initcwnd = 10` (~14.6 KB), `128s` fits in 1 TCP round-trip while `128f` spills into a 2nd RTT on a cold connection. Paid once per pairing, so minor.
  2. **Verification CPU (~2.5–3× more hashes):** `128f` has `d = 22` hypertree layers vs. `d = 7` for `128s`, so verification does ~3× more work—still well under 1 ms on desktop and a few ms on mobile, negligible for one pairing.

### E2. Is 5 ms of signing per valid request still a useful DoS lever?

**Yes, for small self-hosted servers (Section 1.1), and storage is an equal lever alongside CPU:**
- At 5 ms/sig, 1 core tops out at **~200 first contacts/s** (a 20× improvement over `128s`'s ~10/s, which was trivially saturable).
- Because a single device account can pull serial tickets at ~20–50/s, an attacker with ~10 free `ComponentRequest` accounts can still push **200+ valid `FirstContact` requests/s** if centres do not rate-limit `req_type 3 Ticket`.
- At 200 valid requests/s over the 20-minute response-cache retention window (`600 s + 600 s`), the site also accumulates **~240,000 × 18.5 KB ≈ 4.4 GB** of persistent response-store data alongside CPU load.
- **Mitigations (operational, no wire change):**
  1. Add explicit guidance in **Section 7.3** for centres to rate-limit `Ticket` requests per account (currently only `ComponentRequest` in 6.2 mentions rate limits).
  2. Note in **Section 7.5** that sites should cap concurrent/per-source first contacts and pending pairings—and that requiring `min_assurance >= 2` cuts off free `ComponentRequest` accounts completely.
