# Review 5 of Draft 0.5: assessment

Reviews: `notes/review-reponse-5-astra.md` (ChatGPT Astra 6.2) and `notes/review-5-reply.md` (Gemini 4 Neon), both answering `notes/review-request-5.md`. Assessed 28 November 2026.

Each point was checked against the text. Where the model covers it, it was run first: `model/probe_review5.py`. Then the model was changed, with a test and a re-introduced bug for each change, and only then the text. The result is Draft 0.6. The list of changes is `notes/draft-0.6-changes.md`.

## Summary

Both reviews are right about almost everything they report as a fault. Neither found a way to learn a key. The worst finding is the one both put first: a refresh the device had cancelled could still commit, and the pairing was then dead.

Three things in this note go further than either review, and James should look at those first:

1. **The cancel record is removed.** Both reviewers proposed repairs to it. A device now gives up a refresh by advancing.
2. **The reviewers' question C was put to every line of the model by a program.** 52 of the model's 82 refusals had no test.
3. **Two proposals are declined**: a rule that the tolerance be below the number of centres, and an unauthenticated reply to a revocation.

## The findings both reviews put first

| Item | Verdict | Evidence |
| --- | --- | --- |
| Astra 1, Neon 1. A cancelled refresh can commit, because no receiver checks a ticket's life | Correct, and reproduced | Probe: a ticket with 7,200 seconds of life, delivered 1,900 seconds after the cancel. Under Draft 0.5's rules the site committed it and the device could no longer open a session. |
| Astra 1, second half. Checking the life is not enough | Correct, and reproduced. Neon's fix alone would have left the fault in. | Probe: a ticket with the right life of 600 seconds, dated 2,000 seconds ahead. A site refuses it now and accepts it later, after the cancellation is forgotten. The device's clock plays no part by rule, so the device cannot refuse it. |
| Neon 1, second half. A long life makes a site keep replay entries and responses | Correct, and reproduced | Probe: a ten-year ticket kept a response and two replay entries for 3,650 days. |

**What was done.** Astra proposed keeping each cancelled hash until the pairing's generation changes, with a budget of cancellations per pairing. That is sound. It still needs a list, a budget, and a rule for what happens when the budget is spent, and the only safe answer to a spent budget is to advance.

So the list was left out. A refresh commits only at the generation it names. If the device advances, the site moves to the next generation and the refresh can never commit, whenever it arrives and whatever its tickets say. The device already knew how to tell which of the two keys the site ended on. Nothing is kept and no time is compared. The state machine falls from 32,948 states to 1,544, and the invariant holds, as does the property that the two sides can always resynchronise with nothing pending.

The cost is one advance when a refresh is given up. A device in use advances every hour.

The ticket's life is checked as well, by both ends, because of the storage finding.

**Why the earlier model did not see it.** The explorer assumed a cancellation was never forgotten too early. An assumption written into a model is not checked by it. The third review found the same assumption broken another way.

## Checks with nothing behind them

The request asked for "a fifth" field or check that the model and text treated differently with nothing run against the difference.

| Item | Verdict | Evidence |
| --- | --- | --- |
| Astra 2, Neon 4. An add response carries a claim twice, and nothing compares them | Correct. Astra also saw which one the model stored: the one outside `tag2`. | Probe: level 3 under the tag and level 1 outside it. The device stored 1. No test ran the device's check of `tag2` at all. |
| Astra 3. Nothing compares a ticket's policy version | Correct | The model wrote a constant and read past it, at both ends. |
| Astra 4. A breach that begins between two tickets is missed | Correct. The model had no list of compromised centres, so nothing was run either way. | By reading, then by test once the model had the list. |
| Neon 2, first half. Step 7 does not say to compare the count with `min_centres` | Correct as a fault in the text. The model made the check. | Probe: a sealed `min_centres` of 2 under profile T is refused. |
| Neon 4. Section 6.10 does not state the site's checks of an activation response, and section 6.6 does not apply the three-failure limit | Correct on both. The model made the first set of checks and not the second. | Tests now cover both. |
| Neon 7. Step 3 does not say each ticket names the site, and the device never checks a ticket's head | Correct on both | The model's site made the check. Its device did not. |

**What the sweep found.** `model/sweep.py` finds every refusal in `mc.py`, removes each in turn, and runs the tests. At its first run 52 of 82 could be removed with every test passing. They included the device's check of `tag2`, a site's signature on a component request, and the check that a first-contact response names its request.

| Of the 52 | What was done |
| --- | --- |
| 36 | Given a test |
| 7 | Removed: five redundant, two unreachable |
| 7 | Shape checks, left to the codecs of section 12 |
| 2 | Kept with a written reason |

The sweep now reports 69 of 71 caught and 2 allowed. It runs in about a minute.

One mutation was found to be empty. Record types were renumbered when the cancel records went, and a mutation that compared a type with the old number did nothing. It was still reported as caught. Its twin, run against the fuzz test alone, was not, and that is how it was found.

## Section 12

| Item | Verdict | What Draft 0.6 says |
| --- | --- | --- |
| Astra 5. A rule under a layout needs the centre's state (`site_auth` zero for a first component) | Correct | A rule that needs more than the bytes is not a decoder's. A decoder accepts any 32 bytes. |
| Astra 5. Which function is "the decoder" | Correct | Conformance is about whole messages, or the whole plaintext of a sealed part. |
| Neon 5.1. Structures inside structures | Correct | Decoded by all of their own rules. Opaque fields are listed. |
| Neon 5.2. `min_centres`, `tolerance`, `min_assurance` | A real trap. Neon's fix is declined. | They take any value, in a table that says why. A range in the decoder would refuse a policy that processing refuses anyway, for another reason, and `tolerance` has no natural limit (see below). |
| Neon 5.3. Equal `enrol_id` values in an issue record | Correct | The centre refuses it in processing. The decoder does not compare. |
| Neon 5.4. SSH identifiers on TLS paths | Correct | Any identifier from 0 to 15 on any path. |
| Neon 5.5, 5.6. `g` zero, zero `introducer_id` | Correct | Any value, with the reason beside each. |
| Neon 5.7. Empty data record, payload beside a non-zero status | Correct | "0 to 16,384 bytes". A non-empty payload beside a non-zero status is malformed. |
| Neon 6, Astra on identifiers. A closed set of key-exchange identifiers | Both give the same answer, and it is accepted | Records and claims may name any identifier from 0 to 15, and an unknown one counts as broken. The exchange a pairing runs stays closed. Astra notes that Draft 0.5 decoders already refuse, so this needs a new version. The header version is 6. |

## Modes, refusals and the rest

| Item | Verdict | What Draft 0.6 says |
| --- | --- | --- |
| Neon 3, Astra on disabling a mode. The mode is fixed, and section 8.6 chose the carrier by it | Correct | The mode says what the key was made from. The carrier follows what the site offers. |
| Neon B2, Astra. Turning a mode off does not retire pairings | Correct | Stated. A site that wants them gone deletes them. |
| Astra 6, Neon D1. What a bare refusal lets a sender conclude | Correct | Section 6.8 says which operations can end unconfirmed. A device never starts recovery unasked. A candidate key that meets silence is tried again. |
| Astra 7 and Neon D3. One `enrol_id` in a transfer | Astra is right on the fact: it links accounts enrolled separately. Neon is right on the design: `bind` links them at the first federated pairing anyway. | One `enrol_id` is kept, and the link is stated. |
| Astra. Reserve the zero `pairing_id` | Correct | A site never issues it. |
| Astra. Sealed settings are requests, not consent | Correct | Stated in 7.1. |
| Astra, Neon 8. The store for unauthenticated component requests | Correct | A store of fixed size, apart from every other. The exception to "no state change on unauthenticated input" is named. |
| Astra, Neon E. Signature choice | Both keep the default. | Category wording follows FIPS 205. Verification is measured: about 0.1 ms and 0.3 ms. Phone measurements are still missing. |
| Astra. The model signs and stores a response on the refresh path | Correct | It no longer does. |
| Neon E2, Astra. Signing as a lever | Correct | Centres limit tickets. Sites bound pending work. |

## Declined

**Neon: require the tolerance to be below the number of centres, and zero under profile T.** The case is a request under profile T, in hybrid mode, with a sealed tolerance of 255. The site records a pairing with one centre, tolerance 255, at level 1. Neon reads that as a fault. It is a policy that says "my one centre counts for nothing, and this pairing rests on the key exchange", and the record says exactly that. After a declared break it evaluates to 0. The same request with no hybrid input is refused, because nothing supports it. A test holds all three. A rule against it would refuse the same weak requests twice and forbid a choice a careful device might make.

**Neon: a bare `RevokeReply` at type 0x0E.** Nothing in a revocation can authenticate a reply, because `r` is public once sent. An unauthenticated "closed" is worse than an unauthenticated refusal: someone revoking a stolen device would act on a forged one. It waits for a reply the centre signs, which is layer 5.

**Astra: a time for each ticket in the assurance record.** Astra offered this or a conservative rule. The conservative rule was taken: a centre counts for nothing if a breach of it comes within 1,200 seconds of the record's one time. Every ticket of a request is issued within 1,200 seconds of the earliest, because all were acceptable at one moment. The rule changes no byte. It counts out a centre whose breach began up to twenty minutes after an honest ticket.

## Noticed, and not acted on

- **A compromise interval ends on the centre's word.** Afterwards the centre gives level 0 to associations that have not gained a component. A thief who kept a site's chain key writes its own tickets with any claim. An endpoint knows whether its own leg has gained a component since a breach and could count the centre out until then. Open issue 18 in Draft 0.6.
- **The symbolic model has not been rerun for Draft 0.5 or 0.6.** Neither draft changes what it covers: it has no refresh, no ticket times and no claims.
- **The acceptance rules of sections 6 to 8 still have one implementation**, the model. The sweep makes that implementation's tests complete in one sense. It does not make a second reader.

## Probe output, before and after

```
a ticket with 7,200 s of life, delivered 1,900 s later -> site committed it: False, device can still open a session: True (was True, False)
a ticket of 600 s dated 2,000 s ahead, delivered 1,900 s later -> site committed it: False, device can still open a session: True (was True, False)
an ordinary ticket, delivered at once -> site committed it: False, device can still open a session: True (the generation it names is past)
a ten-year ticket, at the device: refused (ticket)
a ten-year ticket, at the site (was: reply and replay entries kept 3,650 days): refused (ticket)
add response with level 3 under tag2 and level 1 outside it (was: device stored level 1): refused (the add response contradicts itself or the request)
profile T, hybrid, sealed tolerance 255 (unchanged, and kept): site stored a pairing with profile 2, tolerance 255, min_centres 1, one centre, level 1
profile T, symmetric-only, sealed tolerance 255: refused (assurance)
profile T, hybrid, sealed min_centres 2: refused (policy)
the policy version of a ticket is compared with the one held: True (was False)
a centre listed as compromised counts for nothing: True (was False)
```
