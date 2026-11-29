# Review 4 (site key changes and the symbolic model): assessment

Review: `reviews/neon_3.md`, answering `notes/review-request-4.md`. Assessed 27 November 2026. Nothing in the draft has been changed, and no design change has been made to the model. Each claim that could be run was run: the probes are in `model/probe_review4.py`.

## Summary

The review is right on every point I could check. It found one flaw in the draft's security argument, settled a question I had left open, found a way for the two ends to hold different policies, and found three more ways to strand a site. Four of its findings are in work I did earlier the same day.

| # | Finding | Verdict | How it was checked |
| --- | --- | --- | --- |
| 1 | The combiner's condition fails at the site in the first stage of the pair root | **Correct. The most important finding.** | Reproduced: the model's audit records a violation |
| 2 | Leaving the request hash out of the signature is exploitable in hybrid mode once the key exchange is broken | **Correct.** It settles the open question. | Reproduced in the concrete model. Tamarin: see below. |
| 3 | The two ends can commit a refresh, or a first contact, and hold different policies | **Correct** | Reproduced, with no attacker |
| 4 | A site that resends only its newest activation request is stranded | **Correct** | Reproduced |
| 5 | A centre that forgets its activation response strands the site | Correct. I had listed it as a gap without a rule. | By reading |
| 6 | An operator who abandons a stuck activation can strand the site, because "never arrived" and "arrived, replies blocked" look the same | **Correct** | By reading |
| 7 | The component secret stays in the centre's reply cache after use, and an unused component does not expire unless another is requested | **Correct. Both are faults in my code.** | Reproduced |
| 8 | A retried component request may cross a different TLS key exchange from the first | Correct. The retry rule I added creates it. | By reading |
| 9 | Option C: no attacker is better off between the request and the change | Agreed. One narrow exception after the change, below. | By reading |
| 10 | Separate theories for each profile and mode hide no attack on first contact | Plausible. Not checked by a prover. | By reading |

## 1. The combiner condition at the site

Section 7.4 of the draft says the first stage meets the combiner's condition because each contribution is generated for one ticket. That holds for the device, which combines once. It does not hold for the site.

The site opens the tickets, derives the first-stage root, and only then tries to open the sealed part. If that fails, nothing is recorded, so the tickets are not marked used. A dishonest centre that has seen an honest centre's ticket on the wire can present it twice, each time beside a different ticket of its own. The site then combines the honest contribution twice under the same context with a different second input. Section 5.3 says that must never happen.

- **What the attacker gets.** The two roots differ by a value the attacker knows. That is a related-key relation, which assumption A1 does not cover. No practical attack on HMAC-SHA-512 follows from it that I know of. What it breaks is the argument: the draft claims a condition that does not hold.
- **Why neither model caught it.** The Tamarin model treats the combiner as a perfect function, so it cannot see this (abstraction A2). The Python audit can, and does once a test presents a ticket twice. No test did.
- **The review's fix.** Put a hash of the ticket bytes into the pair context. Changing a contribution changes its ticket, so the context then fixes every input. Both ends hold the ticket bytes already. I agree with it. The alternative, marking tickets used before combining, lets anyone who sees a ticket burn it.

This is the same kind of fault as the ones the model was built to find, and it was in the part I argued on paper.

## 2. The request hash under the signature

I reported this as undetermined in hybrid mode and wrote that the hash looked redundant there. It is not.

- While the key exchange holds, the sealed response binds the request through the key, so leaving the hash out of the signature changes nothing.
- Once the key exchange is broken, a compromised centre that also learns the device's ephemeral secret can get the site to sign for an altered request, then seal a response for the device's real request under the key the device will compute. The device accepts.
- In the unbroken design the proofs show that a device agrees with the site whatever else is taken, unless the site's signing key is. The hash under the signature is what makes that survive a broken key exchange.

Checked in the concrete model: `test_active_single_centre` now runs this attack and the device refuses. With the hash removed from the signature the same test fails, which is mutation 22.

Tamarin: the review predicted the prover would find this trace in 30 to 40 steps once the lemma named the broken key exchange. It did not find it in 28 minutes of guided search. It does prove the other half: in the theory without the hash under the signature, a device agrees with the site unless the signing key is taken or the key exchange is broken (745 steps). The unbroken theory needs only the first exception. Together with the run in the concrete model, that settles it.

## 3. Policies that differ after an honest refresh

The assurance record carries the profile and the tolerance. It does not carry the minimum number of centres, the minimum assurance or the maximum age. If a site raises one of those and a device still holds the old published policy, both ends build the same record, the refresh commits, and each stores a different policy. The same happens at first contact.

This is in the draft, and it is also in the policy code I wrote today: my tests compared policies only where the tolerance changed.

The review's fix is to put the remaining four bytes of the effective policy into the record. Any disagreement then refuses the refresh, or stops first contact, and the device fetches the current policy. I agree. Its note on the maximum age is right too: zero means "never", so the stricter of two values is the smallest that is not zero.

## 4 to 6. Three more ways to strand a site

- **Resend every request (4).** The rule I wrote says a site keeps every activation request. It has to resend all of them too. The test did that; the rule did not say it. The review also suggests a limit on building new requests, since an unused component expires anyway.
- **Keep the response (5).** The centre keeps its latest activation response for a site until that site activates a later component, which proves it received this one.
- **The abandon trap (6).** A site that gets only unauthenticated refusals cannot tell whether its request never arrived or was accepted with the replies blocked. In the first case it must give up to make progress. In the second, giving up strands it. The review proposes an authenticated status reply from the centre. A site would give up only on proof that the centre is at the same generation with no change scheduled. This needs a new message and should be modelled before it is adopted.

## 7 and 8. Faults in the dated request rule

- The centre's stored reply still holds the component secret after activation. It should be cleared on activation, on voiding and on expiry.
- Expiry is checked only when another component is requested. It should also be checked when a request is retried and when a component is activated.
- A retried request may arrive over a TLS connection with a different key exchange. The secret has then crossed both. The simplest rule is that the centre repeats a reply only over the same key exchange and otherwise refuses.

## 9. Option C

The review agrees the guarantee is unchanged and that no attacker gains between the request and the change. Its one exception: if the response is still undelivered after the change, and the site is taken in that window, the attacker gets the new chain. Under the draft the association would be dead by then. During that window the site cannot open tickets, so no pairing completes on that chain. I accept the trade.

It also asks the draft to state two things that are true in the model and easy to lose:

- The centre may derive the next epoch's key for one check only because no component can be requested while a change is scheduled.
- The order of checks on an activation request: the tag, the observed path, the epoch, then the proof of the chain key. That order is what stops unlimited guessing.

## 10. Separate theories

The review argues that mixing profiles and modes gives no attack on first contact, because the profile, mode, centre list and flags are bound into the context, the request hash and the record. That matches my reading. It is an argument, not a proof, and the combined theory is still worth building. It moves down the list.

## What I got wrong

- I claimed in section 7.4 that the first stage meets the combiner's condition. It does not at the site.
- I wrote that the request hash looked redundant in hybrid mode. It is required.
- My policy tests checked the one field the record carries.
- My retry rule left the component secret in a cache and left expiry half enforced.

The first two were arguments on paper. The model's audit and the mutation checks would have caught both if a test had exercised them. The lesson is the one from Draft 0.2: a claim in the draft that no test exercises should be treated as unverified.

## What was done

Agreed the same evening. Each change went into the model with a test and at least one mutation, and was committed separately.

| # | Change | Status |
| --- | --- | --- |
| 1 | Hash of the ticket bytes in the pair context | Done. `test_ticket_presented_twice`, mutation 23. Also in the Tamarin theories. |
| 2 | The whole effective policy in the assurance record | Done. `test_policy_agreement`, mutations 24 and 25. |
| 3 | The site resends every outstanding activation request, with a limit on building new ones | Done. `test_site_activation_rules`, mutation 26. |
| 4 | The centre keeps its latest activation response until the next generation is activated | Done. Mutation 27. |
| 5 | Clear the stored reply. Enforce expiry at retry and at activation. Refuse a retry over a different key exchange. | Done. Mutations 28 to 30. |
| 6 | An authenticated status reply, so that a site can give up safely | **Not done.** To be designed with layer 5. `component_abandon` is marked unsafe in the model. |
| 7 | The two invariants, and the deletion rule | Done as checks and comments in the model, and written into `notes/section-6.10-findings.md`. |

One consequence of change 2 is unresolved. A device with an old copy of the site's policy sees a failed signature at first contact, because the signature covers the hash of the record the device expected. It cannot tell that from a forgery. It should fetch the policy again and retry. Carrying the site's effective policy in the signed head of the response would let it tell the two apart.
