# Review 3 of Draft 0.3: assessment

Review: `reviews/neon_2.md`. Assessed 27 November 2026. No change has been made to the draft.

Each point was checked against the draft text. Where the Python model covers the point, it was also run. The probes are in `model/probe_review3.py`.

## Summary

Every point in the review is correct. None changes the architecture. Three need a change to the model before the text is touched, because the rule for this project is that nothing is published unexecuted. The probes also turned up two gaps in the model that the review did not mention.

The review's own observation is the useful one: everything it found sits in parts the model does not cover. Section 6.10 accounts for three of the findings and still has not been executed.

## Section 1 of the review

| Item | Verdict | Evidence |
| --- | --- | --- |
| A1. The checklist says the device does not compute `established_at` | Correct. The checklist is wrong, section 9.4 is right. | The model's device computes it as the earliest `issued_at`. The checklist line was written from memory and contradicts the model. |
| A2. Sections 7.5 and 14.2 disagree on whether the signature is checked before the key exchange | Correct. Signature first is the better order. | The model follows 7.5 (key exchange first). Signature first is possible because 7.1 already requires the device to take the site's policy from layer 5, so it can build the expected record before opening anything. |
| B1. `site_auth` fails across an hour boundary | Correct. It affects availability, not secrecy. | By reading. Section 6.10 is not modelled. |
| B2. The scope of the `site_auth` MAC is ambiguous | Correct | By reading |
| B3. `SiteComponentRequest` can be replayed | Correct. The effect is a blocked component, as the review says. | By reading |
| C. Raising a pairing from T to F by refresh leaves the tolerance undefined | Correct as a fault in the text. The model already behaves as the review proposes. | Probe C: the upgrade commits with tolerance 1 when the device raises it. Probe C': it commits with tolerance 0 when the device does not. Nothing requires the device to raise it. |
| D. A cancel with `keep_until` in the past strands the pairing | Correct, and reproduced | Probe D: the device drops its pending key, the delayed refresh commits, and the device can no longer open a session. |

Notes on the proposed fixes:

- **B1.** The review keeps an authentication key for 900 seconds after the epoch ends. A smaller fix needs no retained key: put `E` in the request, let the centre accept its current epoch or the next one, which it can derive forward, and let the site retry on refusal. Either works.
- **D.** The review attributes the risk to the device's clock. The field is derived from ticket expiry times set by centres, not from the device's clock. The conclusion holds anyway: the site should own the lifetime. A fixed 1,800 seconds exceeds the worst case of 1,200 (600 of ticket life, 300 of skew on each side), and the field can be removed.
- **C.** The rule should be: a refresh's effective policy is the stricter of the stored policy, the device's current policy and the site's current policy, and a refresh that raises the profile to F uses profile F's settings.

## Section 2 of the review

All accepted as stated:

- Section 8.4 should say steps 2 to 7.
- `kex_bit` is 255 whenever `hybrid_flag` is zero.
- The site validates the ML-KEM encapsulation key as FIPS 203 requires.
- Section 7.4 should point to 12.9 for `identity_hash`.
- Section 7.5 should repeat the `policy_version` check.
- Section 12.6 should give the layout of Fetch kind 1.
- The centre records which operator relayed each site component.
- Section 4.2 should say that a centre can always open its own, separate pairing with a site. The symbolic model's `site_peer` lemma states exactly this.

## Found while checking, not in the review

1. **The model's site commits a refresh that lowers a pairing from F to T.** Sections 4.2 and 8.4 forbid it. The text is right and the model is missing the check: it does not store the effective policy and enforce it at refresh. Only someone inside an authenticated session can send such a refresh, so this is a missing check, not a break.
2. **The model's device takes the site's tolerance from the assurance record it receives**, not from layer 5 as 7.1 requires. It can only raise the value, so it is harmless, but it is not what the text says.

## What goes on the list for Draft 0.4

Each model change comes before its text change. Status as of the evening of 27 November 2026:

| # | Work | Status |
| --- | --- | --- |
| 1 | Model: store the effective policy with the pairing and enforce it at refresh. Tests for T to F, F to T, raised and lowered tolerance. | Done. Two mutations added. |
| 2 | Model: the site owns the lifetime of a cancel record. `keep_until` removed. | Done. The fault is a test, with a mutation. |
| 3 | Model: check the signature before the key exchange, and build the expected record from the site's published policy. | Done. The device also evaluates assurance for itself now. |
| 4 | Model section 6.10. | Done. Findings and the changes agreed are in `notes/section-6.10-findings.md`. |
| 5 | Text: items A to D and the list in section 2 of the review. | Not started. |

Adding the mutation "the signature is not checked" showed that the existing active-centre test was weaker than it looked: the attacker in it stopped at the first check that failed. The test now carries the attack through.

## Not accepted without checking

The review says every byte count in section 12 is exact. I have not relied on that. The Rust encoders and decoders are what will check it.
