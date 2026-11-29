Headline Answers

  1. Is any attacker better off under Option C than under the draft?
  No at any point between the request and E_eff. The only window where Option C holds anything Draft
  0.3 didn't is after E_eff if the activation response is still undelivered and the site is
  compromised before receiving it (and Draft 0.3 only avoided that by permanently stranding the
  association).
  2. Can a site still be stranded some other way?
  Yes — three ways under the current rules/code: (a) keeping old attempts without explicitly
  requiring the site to resend all of them, (b) evicting act_cache on a timer instead of keeping the
  single latest response until the next generation succeeds, and (c) having no authenticated way to
  distinguish "component expired unused" from "component committed, replies dropped/forged", which
  turns component_abandon into a stranding trap.
  3. Does A9 (separate Tamarin theories per profile/mode) hide an attack?
  No for first contact itself—profile, mode, hybrid_flag, count, and centre_ids are bound into
  ctx_pair, H(FirstContact), and AR. However, A2 (the free-function combiner) does hide a real
  combiner-uniqueness violation on Stage 1 at the site (concrete trace in Q8 below), and Q9
  (T_hyb_MUT_noreqhash) does have a concrete attack once KexBroken() is allowed (which is inside
  Minicrypt's threat model).
  Below are specific answers to all ten questions in notes/review-request-4.md, with concrete traces
  and line references.
  ──────
  A. Option C: mixing with a derived value m
  1. Is the claim correct that the guarantee is unchanged?
  Yes. SC_{E_eff} = Combine(T, [(10, site_id, m), (3, component_id, sk)]) satisfies combiner
  condition (a) (site_nonce and centre_nonce are in T) and condition (c) (m is derived per
  component_id and accepted at most once). Under A1, m is pseudorandom if SC_{E_req} is secret and m
  is not stolen while stored. So SC_{E_eff} is secret if either the old chain or sk is secret.
  2. Is any attacker better off under Option C than under the draft?
  • Between E_req and E_eff: No.
      • A thief who takes the site (or centre) at E_req <= E < E_eff gets m and sk under C, and gets
      SC_E (which steps forward deterministically to SC_{E_eff - 1}) and sk under Draft 0.3. Same
      outcome.
      • A thief who took SC before E_req can derive both m (at E_req) and SC_{E_eff - 1} equally well.
	• In a split-privilege deployment where worker servers only hold current SC_E (not pending
	activation state), Option C is actually strictly better: stealing SC_{E_req + 1} from a worker
	no longer lets an attacker with an intercepted sk compute SC_{E_eff}, because SC_{E_req} is
	already gone.
  • After E_eff, only during an undelivered-response outage:
      • If SiteActivateResponse is lost past E_eff (say for 5 hours) and the site is compromised at
      E_eff + 5 before the response arrives, the attacker steals m and sk from st["act"], fetches the
      cached response from the centre, and computes SC_{E_eff} through SC_{E_eff+4}.
      • Practical impact is near zero: during that outage the site couldn't open any tickets anyway,
      so no pairings completed—the attacker only learns device_policy inside uncompleted FirstContact
      requests sent during the outage. Draft 0.3 only "avoided" this by killing the association
      permanently.


  3. Does holding m weaken forward secrecy of the site chain?
  No for the old chain. SC_E derives four values under pairwise-distinct length-prefixed labels: "MC1
  site epoch", "MC1 ticket", "MC1 site auth", and "MC1 site mix". Under A1 (HMAC-SHA-512 as a PRF),
  leaking m reveals nothing about SC_{E_req}, TK_{E_req}, SC_{E_req + 1}, or any future component's
  m'.
  • Just make sure the spec requires deleting every attempt's m (and sk) in st["act"] when activation
  finishes or is abandoned, and deleting m and sk in st["change"] at E_eff.

  4. Can a site still be stranded?

  Yes — three gaps remain under the stated storage assumptions:

  1. Keeping old attempts is not enough; the site MUST resend all of them.
  notes/section-6.10-findings.md:66-67 says "A site keeps every activation request it has sent," and
  Site.component_begin() in model/mc.py:513 returns only act["tries"][-1]["req"] (though
  component_requests() returns all of them).
      • Trace: Site sends Attempt 1 (E = 10). Centre commits Attempt 1, deletes st["pending"], caches
      resp_1 under H(req_1). resp_1 is lost. At E = 11, site builds Attempt 2 (req_2). If the site
      only retransmits req_2, H(req_2) misses act_cache and st["pending"] is None → perpetual
      Reject("no such component").
      • Fix: State normatively that the site MUST resend every stored attempt until one receives a
      valid response, and cap new-epoch rebuilds at ~2 epochs after component receipt (since an
      unused component expires after 1 hour anyway, preventing unbounded growth of tries during a
      multi-day outage).
  2. act_cache lifetime at the centre (notes/section-6.10-findings.md:79).
  If the centre expires act_cache[hreq] on any fixed TTL shorter than a site outage, the site is
  permanently stranded.
      • Fix: Keep the single most recent (H(req), resp) per site indefinitely (~164 bytes/site),
      overwriting it only when the site successfully activates a later generation g + 1 (which proves
      the site received g).
  3. No authenticated distinction between "expired unused" and "committed, replies blocked"
  (component_abandon trap).
      • Trace: Site sends Attempt 1 at 10:00. Network is down until 11:05.
	  • In World 1, Attempt 1 never reached the centre and st["pending"] expired at 11:00
	  (COMPONENT_LIFE = 3600). At 11:05, the centre replies unauthenticated Reject("no such
	  component"). Because the site must not act on unauthenticated refusals, it retries forever
	  and cannot start a new component until an operator calls component_abandon.
	  • In World 2, Attempt 1 did commit at 10:00, and an active attacker (or proxy fault) is
	  returning Reject. If the operator calls component_abandon (deleting m, sk, req_1), the site
	  is permanently stranded when the centre moves to g + 1.
      • Fix: Add an authenticated status reply (or authenticated refusal) keyed by Derive(SC_E, "MC1
      site status", 32) stating (g, E, has_pending_change)—or an explicit authenticated cancel
      analogous to Layer 3's Cancel/State. Then the site drops st["act"] only on authenticated proof
      from the centre that it is still at g with no pending change and no matching component_id.

  ──────
  B. Naming the epoch in the activation request

  5. Does accepting E_now or E_now + 1 open any replay or confusion?

  No, with one explicit invariant to lock down:
  • Replay is blocked because pre binds (centre_id, site_id, component_id, E_req) under both
  site_auth and tag1, and once accepted, st["pending"] is cleared and repeats hit act_cache.
  • Critical invariant: Deriving SC_{E_now + 1} = Derive(SC_{E_now}, "MC1 site epoch") transiently is
  only valid because the centre refuses to issue a new component while a generation change is pending
  (change != None) (model/mc.py:259). Otherwise SC_{E_now + 1} would be the post-change Combine(...)
  key rather than Derive(SC_{E_now}, ...). State this dependency explicitly in Draft 0.4 so nobody
  relaxes the single-pending-change rule later.
  • Also check that e_now + 1 cannot wrap u32 (trivial hygiene).
  6. Can an uncounted epoch refusal be used to guess a component secret without limit?
  No, given the check order in model/mc.py:307-333:
  1. tag1 (keyed by sk) is checked first and counted → someone without sk voids the component in 3
  guesses and never reaches the epoch check.
  2. e_req is checked before site_auth → someone who stole sk gets rejected on a bad e_req without
  ever getting a site_auth check, and any valid e_req check counts failed site_auth attempts and
  voids after 3.
  • Make this exact check order normative in the spec (tag1 → observed_path → e_req → site_auth).
  ──────
  C. The dated, single-use component request
  7. Is time + label + nonce cache + identical retry reply enough? Is 1 hour sensible?
  The mechanism is sound in principle, with three concrete implementation bugs/gaps visible in
  model/mc.py:265-286:
  1. st["last_tls"] is never cleared, leaking sk past activation (model/mc.py:285, L351). After
  handle_site_activate commits, st["last_tls"] still holds sk in storage/memory. Clear st["last_tls"]
  on activation, voiding, and expiry.
  2. COMPONENT_LIFE is only checked in _new_component(), not in handle_site_component_request retry
  or handle_site_activate (model/mc.py:257, L276, L302). If nobody asks for a second component, an
  unactivated component never expires and last_tls keeps returning sk indefinitely. Enforce now <=
  pending.created + COMPONENT_LIFE in all three places.
  3. TLS kex_bit mismatch across retries: If the first SiteComponentRequest ran over hybrid TLS
  (kex_bit = 1), the reply dropped, and the retry ran over classical TLS (kex_bit = 0), sk crossed
  the weaker connection and the site will report observed_kex = 0 while the centre recorded 1. Either
  reject a retry whose kex differs from the first attempt, or downgrade the centre's recorded kex to
  the weaker one (and ensure the site records the weaker of the two).
  • Also note: st["seen"][nonce] expiry at issued + 2 * SKEW is exact (strictly longer than the
  issued + SKEW acceptance window), provided st["seen"] survives centre restarts.
  • Is 1 hour sensible? Yes. It is plenty for an automated TLS flow, reasonable for a human operator
  entering a relayed component at a console, and short enough that a forgotten relay doesn't wedge
  site rotation for a day.
  ──────
  D. The symbolic model

  8. Do any of the nine abstractions hide an attack on first contact?

  • A9 (separate theories per profile/mode): No attack hidden on first contact.
  Every message in first contact binds (profile, mode, hybrid_flag, count, centre_ids) into ctx_pair,
  FcHead, H(FirstContact), and AR.
      • A rogue centre in (T, hyb) cannot downgrade a device to (T, sym) or upgrade a (T, sym) device
      to (T, hyb): the site's signature over H(FirstContact') and H(AR') won't match the device's
      H(FirstContact) or expected AR.
      • A compromised C1 in (F, *) can strip Ticket_2 from a device's Profile F request and spend
      Ticket_1 at a site that also accepts Profile T—which only creates an anonymous pairing C1 could
      already mint itself and causes a replay DoS on the device's Profile F attempt (already within
      C1's capabilities). It cannot return that Profile T response to the Profile F device.
      • (Note: make sure Draft 0.4 explicitly requires the public first-contact endpoint to reject
      refresh_of != 0, as model/mc.py:671 already does.)
  • A2 (combiner as a free function symbol comb/2): YES — hides a real combiner-uniqueness violation
  on Stage 1!
  Draft 0.3 Section 7.4.md#L705) claims Stage 1 satisfies combiner condition (c) ("each contribution
  is generated for one ticket"). That is false on the site before unseal succeeds, because the site
  calls Combine before recording tickets in the replay store!Concrete trace (Profile F, C1 honest, C2
  rogue):
      1. Honest device D starts a Profile F first contact with S (bind = B). Honest C1 issues
      Ticket_1 (containing secret k_1, bind = B). Rogue C2 observes Ticket_1 on the wire (it is
      unencrypted in FcHead).
      2. C2 constructs FirstContact_A using Ticket_1 and its own Ticket_2 (containing k_2, bind = B)
      plus a bogus sealed body, and sends it to S.
      3. S opens both tickets, calls K_c = Combine(ctx_pair, [(4, C1, k_1), (4, C2, k_2)])
      (model/mc.py:654), fails unseal (L655), and rejects without adding (C1, tid_1) to self.replay.
      4. C2 sends FirstContact_B using the exact same Ticket_1 (k_1, bind = B) and identical ctx_pair,
      paired with Ticket_2' containing a different k_2'.
      5. S calls K_c' = Combine(ctx_pair, [(4, C1, k_1), (4, C2, k_2')]) — the exact same (k_1, tag_1,
      T) with a different second input k_2'!
  This directly violates Section 5.3's rule and Invariant I6 (and will trigger Env.combine_violations
  in model/mc.py:109 if you add this 2-message test!). In the real XOR-of-PRFs combiner, prk XOR prk'
  is known to C2, reducing security of Derive(prk, ...) from standard PRF security (A1) to related-
  key PRF security. Tamarin missed it because comb/2 has no XOR equation.
      • Fix: Include H(count * Ticket) (the hash of the exact ticket bytes) in ctx_pair. Both the
      device and the site already hold all ticket bytes before Stage 1, and changing k_2 necessarily
      changes Ticket_2's bytes and therefore T, satisfying combiner condition (b) on both ends (for
      both First Contact and Refresh).
  • Other abstractions (A1, A3–A8):
      • A3 (DH for X25519 + ML-KEM): Doesn't hide a protocol-level attack once FIPS 203 ek_m
      validation and X25519 all-zero rejection are enforced.
      • A4 (no online keys/certs): Safe as long as OnlineKeyCert binds site_id (preventing cross-site
      cert reuse) and every online_sk signature carries a distinct label ("MC1 fc sig" vs "MC1 site
      comp").
      • A6 (centre publishes ticket, device carries h(tkt)): Sound over-approximation; only
      strengthens the attacker.
      • A7/A8 (no claims/policy, no refresh): Doesn't test policy agreement or cross-interaction with
      refresh (see Q10 below).


  9. T_hyb_MUT_noreqhash: is there an attack?

  Yes — and you can reproduce it in Tamarin in seconds.
  • Without KexBroken(): No attack exists. Because K_0 contains 'g'^(~x * ~y) (uncomputable by a
  compromised C1 alone), the AEAD ciphertext senc(<h(rhead), AR>, kdf(K_0, 'fcresp')) acts as an
  implicit MAC over h(fc) (via rhead). So the site's signature over 'g'^~y plus the AEAD over rhead
  does bind fc as long as DH holds.
  • With KexBroken() (and CompCentre(C1)): There IS a concrete attack that breaks both
  device_agrees_with_site and same_pairing_same_key (both of which hold in unbroken T_hyb even when
  KexBroken() happens!).
  Concrete trace in symbolic/spthy/T_hyb_MUT_noreqhash.spthy:
  1. CompCentre(C1) gives the attacker k1 and tk. Attacker intercepts DevStart's bind, mints tkt1
  with kc1, and replies to D.
  2. Dev_FC runs with ~nd, ~x, outputting fc (gx = 'g'^~x) and !Eph(~x).
  3. Break_Key_Exchange fires KexBroken() on !Eph(~x), giving the attacker ~x.
  4. Attacker builds a different fc2 != fc (e.g., substituting gx2 = 'g'^~a or a different nd2 /
  device_policy, same tkt1 and bind), seals it under kdf(Kc, 'fcreq'), and sends fc2 to S.
  5. Site_FC commits SiteCommit(S, fc2, ~pid, PK2, C1) and outputs sig = sign(<'fcsig', 'fcr', ~pid,
  ~ns, 'g'^~y, h(AR)>, sk) — which omits h(fc2).
  6. Knowing Kc, ~x, and 'g'^~y, the attacker computes D's K0 = comb(<ctx, 'g'^~x, 'g'^~y>, <Kc,
  ('g'^~y)^~x>), seals senc(<h(rhead), AR>, kdf(K0, 'fcresp')) with D's h(fc) in rhead, and attaches
  S's valid sig.
  7. Dev_Finish verifies sig, opens the ciphertext, and finishes with fc != fc2 (and PK != PK2 if gx
  was substituted).
  Why Tamarin timed out: lemma attack (lines 178–183) didn't guide Tamarin to fire
  Break_Key_Exchange, so it got bogged down in DH algebra trying to forge K0 without KexBroken().

  • Prediction: Adding & (Ex #k. KexBroken() @ k) to lemma attack in T_hyb_MUT_noreqhash.spthy should
  make Tamarin find the attack in ~30–40 steps; conversely, adding | (Ex #a. KexBroken() @ a) to
  device_agrees_with_site in that mutant should verify.
  • Takeaway for the spec: Keeping h(fc) inside the site's signature in hybrid mode is not
  redundant—it is required for device_agrees_with_site and same_pairing_same_key to survive a secret
  key-exchange break, and it also allows checking the signature before running KEX.
  ──────
  E. Policy at refresh

  10. Can the two sides end up holding different policies, or a pairing weaker than either intended?

  Yes — both sides can honestly commit a refresh (or an initial first contact!) and end up holding
  DIFFERENT stored policies.

	Look at AR in Draft 0.3 Section 12.7.md#L1370-L1374) and build_ar in model/mc.py:757-762:

    AR = header || pairing_id || profile || mode || tolerance
         || identity_hash || established_at || hybrid_flag || kex_bit || count || ...

  AR includes profile and tolerance, but omits min_centres, min_assurance, and max_age_days.

  Concrete trace (no attacker needed):

  1. Device D and Site S hold an active pairing with stored = {profile: F, min_centres: 2, tolerance:
  1, min_assurance: 1, max_age_days: 0}.
  2. S updates its Layer 5 published policy to raise min_assurance from 1 to 2 (or min_centres from 2
  to 3, or max_age_days from 0 to 90), keeping tolerance = 1.
  3. D still holds a valid (< 24h old) Layer 5 snapshot with S's old policy (min_assurance = 1,
  max_age_days = 0) and starts a Refresh with Level 2 tickets:
      • D computes pending.policy = {profile: F, min_centres: 2, tolerance: 1, min_assurance: 1,
      max_age_days: 0}.
      • S computes policy = {profile: F, min_centres: 2, tolerance: 1, min_assurance: 2,
      max_age_days: 90} (model/mc.py:661-663).
      • Level 2 meets min_assurance = 2, so S's check passes.
      • Both sides build the exact same AR' (since profile and tolerance match!), so H(AR') ==
      ar_hash passes!
      • S commits {min_assurance: 2, max_age_days: 90} and replies State(gen + 1, sid).
      • D adopts pending.policy = {min_assurance: 1, max_age_days: 0} (model/mc.py:984).


  Now D holds a weaker stored policy than S intended: D won't warn the user if assurance later falls
  to 1 (while S treats the pairing as unprotected), and D won't know S will expire the pairing at 90
  days. The exact same divergence happens on initial First Contact when D's Layer 5 snapshot is
  slightly behind S's latest policy.

  • Fix: Include the remaining 4 bytes of effective policy (min_centres u8 || min_assurance u8 ||
  max_age_days u16) inside AR. Then any disagreement on any policy field fails H(AR') == ar_hash on
  refresh (and fails AR verification on first contact), forcing D to fetch the fresh Layer 5 snapshot
  before committing.
  • Implementation note for max_age_days: Remember 0 means "never expires" (weakest). When writing
	stricter() for max_age_days (currently hardcoded to 0 in model/mc.py:921), do not use min()—use
  "smallest non-zero value, or 0 only if all inputs are 0."

