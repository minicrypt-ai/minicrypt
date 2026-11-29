Draft 0.3 is a serious step up—and you can immediately feel the difference that building an
  executable model made. Every one of the blocking bugs in 0.2 is genuinely gone, and the three big
  architectural pivots (deterministic advance + explicit cancel, replacing TLS exporters with an in-
  protocol X25519 + ML-KEM-768 exchange, and repositioning Layer 3 as a key provider with witnessed
  snapshots for Layer 5) made the protocol both simpler and stronger.
  Notably, the core state machines you did model (centre channel, first contact,
  advance/refresh/cancel) held up when I tried to break them. Almost everything I found below sits
  right in the unmodelled seams—especially Section 6.10 (which Section 13.6 rightly flagged as
  unmodelled) and a couple of spec-vs-checklist inconsistencies.
  ──────
  1. Bugs & Contradictions to Fix
  A. Contradiction between Section 7.5 and the Section 14.2 checklist on established_at and signature
  verification order

  Compare Section 7.5.md#L747-L750):
  │
  │ 2. Completes the key exchange if hybrid, derives K_0, and opens the sealed part.
  │ 3. Verifies the certificate against the pinned identity key, and the signature against the
  │ certificate.
  │ 4. Checks that AR is byte-for-byte what it computes itself.

  with Section 14.2.md#L1572-L1573):
  │
  │ • In hybrid mode the device checks the signature over the response head before it derives K_0.
  │ • established_at is taken from the response. The device does not compute it.
  Two direct conflicts:

  1. Because TicketResponse now includes issued_at (Section 7.3.md#L671-L672)), the device does
  compute established_at (and the entire expected AR, using pairing_id from FcRespHead) before
  opening Seal. Line 1573 looks like a leftover from an intermediate draft.
  2. Computing expected AR first also lets the device verify Sign(online_sk, "MC1 fc sig" ||
  FcRespHead || H(AR)) before running X25519/ML-KEM decapsulation and deriving K_0—which matches line
  1572 and avoids feeding an unauthenticated site_share into KEX.

  • Fix: Reorder Section 7.5 device steps to: (1) check fc_hash, (2) build expected AR from
  FcRespHead.pairing_id + ticket responses, (3) verify cert & signature over FcRespHead || H(AR), (4)
  complete KEX, derive K_0, open Seal, check decrypted bytes equal expected AR. Remove line 1573.

  B. SiteActivateRequest's site_auth breaks across an hour boundary (unmodelled Section 6.10)

  Look at Section 6.10.md#L602) and Section 12.5.md#L1292-L1296):
    MAC(Derive(SC_E, "MC1 site auth", 32), request)
  Three bugs here:
  1. No E in SiteActivateRequest, and SC_E is deleted at the epoch boundary. If the site sends
  SiteActivateRequest at 12:59:59 (under SC_E) and it arrives at 13:00:01, the centre has already
  stepped to E+1 and deleted SC_E (line 617.md#L617)). Even 2 seconds of clock skew across an hour
  boundary fails activation, and if the site is slightly ahead of the centre, the centre doesn't know
  which E to derive without E in the request.
      • Fix: Include E u32 in SiteActivateRequest, have the centre keep K_sauth_E = Derive(SC_E, "MC1
      site auth", 32) for 900s past epoch end (just like TK_E), and allow E within ±1 epoch
      (computing SC_{E+1} transiently if the site is slightly ahead).
  2. Self-referential MAC scope: Line 602 says over request, which includes site_auth itself and tag1.
  Should specify "all preceding bytes" (matching tag1).
  3. SiteComponentRequest (Section 12.5.md#L1287-L1290)): Has no timestamp/expiry or centre challenge
  and no "MC1 ..." signature label. If a request is ever replayed before cert_id expires, the centre
  creates a pending component that blocks legitimate operator relays (line 615.md#L615)). Adding
  issued_at u64 (checked within skew + nonce replay cache) and a domain label "MC1 site comp" closes
  both.

  C. Upgrading a pairing from Profile T → F via Refresh breaks on AR' (tolerance)

  Compare Section 4.2.md#L193) & Section 7.1.md#L647) ("A refresh MAY raise a pairing from T to F",
  "A refresh may raise the stored policy") with Section 9.4.md#L1036):

  │ "tolerance is the pairing's effective value. A refresh uses the stored one."
  If a Profile T pairing (stored.profile = T, stored.tolerance = 0) refreshes to Profile F
  (device_policy.profile = F, device_policy.tolerance = 1), either:
  • The device puts tolerance = 1 in AR' while the site puts stored.tolerance = 0 → ar_hash mismatch,
  upgrade always fails; or
  • Both put tolerance = 0 → an upgraded Profile F pairing permanently tolerates zero lying centres.
  • Fix: State in Section 8.4.md#L861) and Section 9.4.md#L1036) that a refresh computes new_policy =
  stricter(stored_policy, request.device_policy) (and stores new_policy on commit), and uses
  new_policy.tolerance in AR'.

  D. Drop keep_until from Cancel (let the site own the TTL)

  In Section 8.4.md#L878-L880), the device sends keep_until (which the site caps at 30 minutes
  ahead). There is no lower-bound check: a buggy client (or one with a bad clock) sending a past
  keep_until causes immediate eviction of the cancel record, letting a delayed refresh commit after
  the device dropped it.

  • Fix: Remove keep_until from the Cancel record altogether. The site simply keeps cancelled hashes
  for a fixed 20–30 minutes on its own clock (strictly greater than max ticket lifetime 600s + ±300s
  skew = 1200s). That also makes your "No rule depends on the device's clock" guarantee 100% literal.
  ──────
  2. Smaller Spec & Crypto Polish

  • Section 8.4 step reference (line 863.md#L863)): Says "runs steps 1 to 7 of section 7.5." Step 1
  is the FirstContactResponse cache, which doesn't apply to a refresh (refresh returns a State record
  and is already idempotent via base != current_gen). Change to "steps 2 to 7".
  • Clarify kex_bit when hybrid_flag = 0: State explicitly that kex_bit MUST be 255 whenever
  hybrid_flag = 0 (including on every Refresh), so both sides always serialize identical AR bytes.
  • FIPS 203 validation in Section 5.6: Alongside rejecting all-zero X25519 output (line 356.
  md#L356)), add that the site MUST reject an invalid ML-KEM-768 encapsulation key per FIPS 203.
  • Minor text/wire mismatches:
	• Section 7.4 line 702.md#L702) says identity_hash is "the first 32 bytes of H over the pinned
      identity key", whereas Section 12.9 line 1408.md#L1408) defines it as H("MC1 identity" ||
      sig_alg || public_key)[0..32]. Point line 702 to 12.9.
	• Section 7.5 step 4.md#L726) should include the policy_version freshness check from
      Section 7.3 line 678.md#L678) so implementers coding from 7.5 don't miss it.
	• Section 12.6.md#L1330): specify the wire layout inside data for Fetch kind 1 (IssueRecord
      bytes<u32> || issue_sig bytes<u16>).
	• Section 6.10 / 9.3.md#L1005): note explicitly that the centre stores the relaying operator's
      account_id internally per component_id (since it's not in SiteComponentRecord), both to enforce
      "two different operators" for site level 3 and to re-evaluate if an operator's leg drops.
	• Section 4.2 line 176.md#L176): "Cannot learn the pair key or impersonate either side." Worth
      adding a parenthetical that under Profile T a rogue centre can still open a separate unlinked
      pairing with the site—it just cannot MitM or hijack a real device's first contact.

  ──────
  3. Overall Take

  All of Section 12's byte counts checked out to the exact byte this time, and the design feels
  cohesive in a way 0.1 and 0.2 didn't yet:

  • Deterministic advance + explicit cancel was a better call than my candidate-set suggestion in 0.2.
  • In-protocol X25519 + ML-KEM-768 eliminated an entire tangle of TLS-exporter/CDN/retry edge cases
  and gave Profile T real active-centre resistance in hybrid mode.
  • Keying every HMAC with the secret plus the runtime-checked combiner rule makes the symmetric core
  remarkably clean—especially for a future Tamarin/ProVerif model.
  • Section 1.1 ("Who it is for") and Layer 5 witnessed snapshots finally align the operational
  assumptions with a realistic first deployment.

  Once you patch the four items in Section 1 (and add Section 6.10 to your model), Layers 1–3 look
  ready for a Tamarin/ProVerif pass and a first real prototype.
