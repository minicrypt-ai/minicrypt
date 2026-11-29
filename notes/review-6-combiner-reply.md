# Review 6, second part: the combiner's reduction

Gemini 4 Neon's reply to the three questions at the end of `notes/combiner-reduction.md`, 28 November 2026. Kept as James received it. What was done with it is in that note's last section and in `notes/draft-0.7-changes.md`.

---

This is an excellent piece of work—actually writing the reduction caught three real gaps that prose arguments hid, and the bound combiner in Section 8 is clean, standard-model, and strictly better. Here are my answers to the three questions at the end of notes/combiner-reduction.md.

## 1. Are the three schedules real under Draft 0.6, and is there a fourth?

All three schedules (6.1, 6.2, 6.3) are 100% real under Draft 0.6.

- 6.1 (Add after forked chain): Works exactly as traced. tag1 and tag2 cover the counter n+1, not CK_{n+1}, so a holder of CK_n on the network can fork CK_{n+1} and bridge AddRequest/AddResponse unchanged, causing both honest parties to combine the unknown seed s with two different chain keys under the same T_add.
- 6.2 (Lying centre in Stage 1): Works with no stolen key at all—directly inside Profile F's threat model.
- 6.3 (Refresh after forked pair key): Works as traced (as long as the attacker's Step-1 refresh doesn't raise the stored policy, so AR' still matches ar_hash).

Is there a fourth schedule among the "Yes" rows of Section 5? No—each of the remaining uses holds against an active attacker, with one small formal caveat worth noting:

- 6.10 (site component, both inputs): Holds even if an attacker forks the site chain by stealing SC_E, because tag1 (keyed by sk) covers site_auth (keyed by SC_E). The attacker cannot swap site_auth without knowing sk, and cannot swap sk without breaking tag1.
- 7.4 Stage 2 (K_c, y_x, y_m): Holds for both directions—when K_c is unknown, (device_share, site_share) fixes (y_x, y_m) (up to ML-KEM-768's 2^-139 decryption-failure rate); when y_x or y_m is unknown, D sealed FirstContact honestly under K_fc_req(K_c^{dev}) and verifies S's signature over H(FirstContact), so S only reaches Stage 2 if Open(K_fc_req(K_c^{site})) succeeds on D's honest ciphertext.
- 8.2 (session): Trivially holds (n = 1, no other input).
- 8.4 (refresh, unknown PK_i): Holds—if a lying centre mismatches K_c', S fails Open(K_fc_req') before calling the refresh Combine, and without PK_i an attacker cannot inject a crafted FirstContact' into the session.
- Formal caveat: Even those "Yes" rows (6.6 unknown CK_r, 6.10 both, 7.4 Stage 2 unknown y, 8.4 unknown PK_i) already implicitly depend on collision resistance of MAC ∘ Derive or AEAD non-forgery—not on A1 alone. That's another point in favor of Section 8.

## 2. Is Step 2 of Theorem 2 right?

Yes on both questions—with one minor gap to patch in the proof text.

1. Does F(k_i, y) == F(k_i', y) for k_i != k_i' give a SHA-512 collision? Yes, unconditionally. Because len(k_i) == 32 <= 128 (SHA-512's block size), HMAC does not hash k_i first; its outer SHA-512 input begins with k_i || 0^{96} XOR opad. Two different 32-byte keys always differ in the first 32 bytes of the outer SHA-512 input (regardless of whether the inner hashes collided), so equal HMAC outputs are always a direct SHA-512 collision on distinct outer inputs. Keeping b_i at the full 64 bytes (untruncated) preserves this direct reduction.
2. Does b_j (from k*) appearing inside another input's term F(k_i, ... || B) hurt the proof? No. After Step 1 replaces F(k*, ·) with a uniform random function ρ:
   - b_j queries ρ on the "MC1 combine bind" domain, Other queries outside both labels, and t_j queries ρ on the "MC1 combine" domain. The three domains are disjoint (length-prefixed labels).
   - Conditioned on all outputs of ρ on "MC1 combine bind" and Other—which fixes every b_j and therefore every other term D across all queries—ρ restricted to "MC1 combine" is still a completely fresh, independent random function.
   - Even when two queries share (tag_j, T) and therefore share the exact same b_j (as in Schedules 6.1–6.3!), any differing k_i != k_i' yields b_i != b_i' (barring a SHA-512 collision), so B != B', so m_term != m_term', and t_j = ρ(m_term) and t_j' = ρ(m_term') remain independent and uniform.
   - Because T fixes n (65 + 18n bytes) and every b_i is 64 bytes, m_term = "MC1 combine" || tag_j || B is injectively parsed.
3. Two tiny polish points to tighten Step 2's proof prose:
   - Explicitly include ctx != ctx' with H(ctx) == H(ctx') in B3. Line 190 jumps from "same m_term" → "same T" → "same k_i at every position" → "same query", skipping the case where two queries differ in ctx while colliding in H(ctx). Adding that case makes Step 2 airtight under the exact same Adv_cr(B3) term.
   - State explicitly that B3 simulates Game 1 (with a lazy-sampled random function ρ, so B3 needs no knowledge of k*) and outputs the first SHA-512 collision (ctx vs ctx', or outer HMAC inputs for k_i vs k_i'). Also note that Lemma 1's bound needs Adv_cr(B3) for H(ctx) too if two distinct contexts can collide.

## 3. Is binding inside the function better than repairing the three uses?

Yes—decisively better.

1. Schedule 6.2 (Stage 1 at the device) has no caller-side fix: the device cannot open Ticket_2 to verify that TicketResponse_2 matches it.
2. Eliminates a recurring failure class: Four separate per-use caller arguments have now failed. Putting the binding inside Combine replaces fragile per-caller proofs with one unconditional theorem that holds for every current and future use—and finally justifies Tamarin's Abstraction A2 cleanly.
3. Negligible cost, zero layout churn: n extra HMAC-SHA-512 calls (~microseconds), zero Section 12 byte-layout changes, and one new label ("MC1 combine bind"). Bumping header version 6 → 7 right now (before any live deployment or Layer 5 freeze) is as cheap as it will ever be.

Take the bound combiner into Draft 0.7 (keeping the change strictly scoped to Combine + header version 7 + Theorem 2), then move straight onto Layer 5 and the HTTP binding.
