# Draft 0.6: the list of changes

Compiled 28 November 2026. Draft 0.6 answers two reviews of Draft 0.5. What each review said, and the verdict on each point, is in `notes/review-5-assessment.md`. This note says what changed and why.

Sources: A is Astra's review, with its item. N is Neon's. M is the Python model. S is `model/sweep.py`. X is a measurement.

## Who decided

James's instruction was "i'll let you interpret them as you see fit". Every decision below was taken on that instruction. **The eight rows of the first table were then put to James one by one, on 28 November, and he confirmed all eight**: "strong support" for row 1, row 2 left to the agent, and agreement with the rest. The reviewer who read Draft 0.6 had agreed with all eight as well, including the two that declined its own proposals. Each row can still be undone alone.

## Design that neither review proposed, or that chose between them

| # | What | Why this and not something else | Undoing it |
| --- | --- | --- | --- |
| 1 | **There is no cancel record. A device gives up a refresh by advancing.** Record types 3 and 5 are gone, with the cancelled list and `req_hash`. | A1 and N1 both showed a cancelled refresh committing. A1 proposed keeping each cancelled hash until the generation changes, with a budget. That works, and a spent budget still has to end in an advance. An advance alone does the whole job: a refresh commits only at the generation it names. No list, no time, no budget. M: the state machine has 1,544 states in place of 32,948, and holds the invariant and the resync property. | Restore the two record types, and keep cancelled hashes for the life of a generation as A1 says. The model keeps the old machine in `explore.py`. |
| 2 | **A breach counts if it comes within 1,200 seconds of a record's one time.** | A4 showed a breach that starts between two tickets being missed, and offered a time for each ticket in the record, or a conservative rule. The conservative rule changes no byte. It counts out a centre whose breach began up to twenty minutes after an honest ticket. | Add `issued_at` to each entry of the assurance record: 8 bytes an entry, and a change to both codecs. |
| 3 | **Records may name any key-exchange identifier from 0 to 15.** Unknown ones count as broken. The exchange a pairing runs stays closed. | N6 and Astra's note on identifiers agree. This closes open issue 18. | One table in 12.1. |
| 4 | **The header version is 6.** | Rows 1 and 3 change what a decoder accepts, and record types are renumbered. | — |
| 5 | **A pairing's mode says what its key was made from. The carrier follows what the site offers.** | N3 and Astra both found that a pairing made in hybrid mode could never leave TLS. Neon's fix is taken as written. The TLS adapter's key-exchange mode is chosen the same way. | — |
| 6 | **One `enrol_id` in a transfer is kept**, and the link it makes is stated. | A7 is right that it links accounts enrolled separately. N-D3 is right that `bind` links them at the first federated pairing anyway. A second identifier for each centre would cost a wider payload for a link that exists regardless. | Carry an `enrol_id` for each centre in the transfer payload. |
| 7 | **A tolerance at or above the number of centres stays legal.** | N2 asked for it to be refused. It is a policy that counts the centres for nothing, and the record says so. M: a test holds what it does in each mode and after a break. | Add the rule to step 7. |
| 8 | **No unauthenticated reply to a revocation.** | N-D1 proposed type 0x0E. A forged "closed" would be acted on by someone revoking a stolen device. | — |

## Checks the text now states

Each was either made by the model and missing from the text, or missing from both. M and S show which.

| # | Check | Where | Was it in the model |
| --- | --- | --- | --- |
| 9 | A ticket lives exactly 600 seconds. Both ends. | 7.3, 7.5 step 4 | No |
| 10 | A ticket's policy version is not older than the one held. Both ends. | 7.3, 7.5 step 4 | No. The text had the rule. |
| 11 | A ticket's head names the centre and the site the device asked | 7.3 | No |
| 12 | Each ticket names the site. The order is strict. | 7.5 step 3 | Yes |
| 13 | The tickets number at least the effective `min_centres` | 7.5 step 7 | Yes |
| 14 | Under profile F, `min_centres` below 2 is read as 2 | 7.1 | Yes |
| 15 | An add response: `tag2`, the record, and the two claims equal. Nothing stored on failure. | 6.6 | The tag only, with no test |
| 16 | Three wrong `tag1` values void a component in an add | 6.6 | No |
| 17 | An activation response names the `enrol_id` sent | 6.4 | No |
| 18 | A site's checks of its activation response | 6.10 | Yes |
| 19 | A refresh stores no response and makes no signature | 8.4 | The text had it. The model did both. |

## What the text now says about limits

| # | What | Where | Source |
| --- | --- | --- | --- |
| 20 | Which operations can end with no confirmation, and what a device does | 6.8, 8.5 | A6, N-D1 |
| 21 | Recovery is offered and never started unasked | 6.6 | A6, N-D1 |
| 22 | A candidate key that meets silence is tried again | 8.5 | A6 |
| 23 | A store of fixed size for unused network components | 5.10, 6.2 | A, N8 |
| 24 | Centres limit tickets. Sites bound pending work. | 7.3, 7.5 | A, N8, N-E2 |
| 25 | Sealed settings are requests, not consent | 7.1 | A |
| 26 | A site issues no zero `pairing_id` | 7.6 | A |
| 27 | Turning a mode off retires nothing | 8.4, 11.3 | A, N-B2 |
| 28 | Category wording for signatures. Verification measured: about 0.1 and 0.3 ms. | 5.5 | A, N-E1, X |

## Section 12

| # | What | Source |
| --- | --- | --- |
| 29 | A rule that needs more than the bytes is not a decoder's. `site_auth` is any 32 bytes to a decoder. | A5 |
| 30 | A structure inside another is decoded by its own rules. Opaque fields are listed. | N5.1 |
| 31 | Conformance is about whole messages | A5 |
| 32 | A table of fields that take any value, with the reason for each | N5.2, 5.3, 5.5, 5.6 |
| 33 | Any identifier from 0 to 15 on any path | N5.4 |
| 34 | "0 to 16,384 bytes". A payload beside a non-zero status is malformed. | N5.7 |
| 35 | `Refused` answers an `ExchangeRequest` refused before it is opened | N-D1 |

## What the two codecs showed

Both were brought to Draft 0.6 from its text, by two authors who did not see each other's work. At the first comparison they agreed on every input. Each had marked the same five sentences of section 12 as readable two ways, and each had read them the same way. The text was changed to say what both read, and neither codec now has such a mark.

| Sentence | Input | Both read it as |
| --- | --- | --- |
| 12.7, "a ticket's two times, which are sealed" | A ticket response whose times are 601 seconds apart | Accepted. The check is the device's. |
| 12.1, "the request it answers" | A first-contact response whose `fc_hash` matches no request | Accepted. The device compares. |
| 12.1 and 12.6, fetch | A response whose `data` holds a malformed `IssueRecord` | The response is accepted. Whoever asked refuses the record. |
| 12.1 against 12.4 | An `IssueRecord` with `n` 0 or 51 | Refused. The any-value table should not have listed `n`. |
| 12.1, "every identifier is accepted on every channel" | An optical record with `kex_bit` 1 | Refused. The row was meant to add no acceptance. |

| Check | Draft 0.5 | Draft 0.6 |
| --- | --- | --- |
| Model tests | 31 | 41 |
| Model mutations | 40, and 4 fuzz-only | 46, and 4 fuzz-only |
| Model refusals with a test | not counted (30 of 82 when first counted) | 69 of 71, 2 allowed with a reason |
| Advance and refresh state machine | 32,948 states | 1,544 states |
| Rust tests | 42 | 46 |
| Rust mutations | 110 of 110 | 141 of 141 |
| Values equal between Rust and the model | 162 | 158 |
| Structure cases equal between the codecs | 155 over 33 | 164 over 33 |
| Derivations equal | 152 | 153 |
| Inputs refused by both, accepted by both | 392, 60 | 577, 232 |
| Differences between the codecs | 0 | 0 |

## New open issues

- **18. A compromise interval ends on the centre's word.** Noticed while writing row 2. Not designed.
- **19. Some outcomes cannot be confirmed.** Stated, and left to the owner.

## Not done

- The symbolic model was not rerun. Nothing it covers changed.
- Nothing is measured on a phone.
- The acceptance rules of sections 6 to 8 still have one implementation.

## Added after the draft was written: the signatures against OpenSSL

The reviewer who read Draft 0.6 pointed at one sentence of section 13.6: the Rust core's SLH-DSA output had been compared with nothing. That was true, and OpenSSL 4.1 was on the machine.

`model/sig_vectors.py` now writes `model/sig_vectors.json` with the `openssl` command. For each `sig_alg` it holds a key pair made from a seed, a deterministic signature, and a hedged signature with given randomness, all under the context string `MC1`. FIPS 205 fixes every one of these bytes, so the file repeats and two correct implementations must agree exactly.

| Check | Result |
| --- | --- |
| Key pair from the same seed, three parameter sets | Equal |
| Deterministic signature | Equal, byte for byte, all three |
| Hedged signature with given randomness | Equal, byte for byte, all three |
| A signature OpenSSL made under `MC2`, and one under no context string | Refused by the Rust core |

Three faults were added to `core/mutation_check.py`. One takes the parts of the seed in another order. The broken program still signs and verifies with itself, and only this comparison catches it. The other two change the context string. The Rust core now has 47 tests and 144 faults, all caught.

Four sentences of Draft 0.6 changed, all of them statements of evidence: a row and a sentence in section 2.7, and two sentences in section 13.6. No rule changed.
