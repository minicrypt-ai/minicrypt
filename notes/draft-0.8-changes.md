# Draft 0.8: the list of changes

Compiled 29 November 2026. Draft 0.8 specifies layer 5 and takes in what the first implementations found. This note says what changed and why. The reasons in full are in five other notes:

| Note | What it covers |
| --- | --- |
| `notes/layer-5-design.md` | The design of layer 5 as the model has it, with its 27 decisions |
| `notes/review-7-assessment.md` | The two reviews of that design |
| `notes/review-8-assessment.md` | The adversarial run against the model |
| `notes/review-9-assessment.md` | Neon's review of the repairs |
| `notes/implementation-findings-assessment.md` | The 43 findings of `device/` and `centre/` |

Sources below: R7, R8 and R9 are the reviews. D and C are findings of the device and the centre. T is a decision taken while the text was written.

## Who decided

James's instructions were "proceed", "let's continue" and "take it from here", with the roadmap of `notes/roadmap.md` as the order of work. Every decision in the five notes above, and every row marked T below, was taken by the agent on those instructions. Each assessment opens with the points James should look at first, and he has been told of each in a report. **He has not confirmed any one of them in his own words.** The rows marked T have been reported to nobody yet.

## Layer 5

Section 10 is new from its first line. It states the model's rules and follows the design note's decisions 1 to 27. Where the two differ, the text follows the model:

| # | What the text says | What the design note said |
| --- | --- | --- |
| 1 | An announcement that comes due while a break is declared is dropped | Postponed |
| 2 | An inherited notice counts from the `2q - n`-th earliest time the seals give, plus 300 seconds, or from the witness's own start if that is sooner | The `2q - n`-th earliest |
| 3 | A witness takes an objection shown to it directly only if its own registry shows the site under the key that signed | Any objection with a good signature |

The design note now says the same in all three.

## Layers 1 to 4

| # | What | Why | Where | Source |
| --- | --- | --- | --- | --- |
| 4 | **Contributions are counted and scored by operator.** An operator's value is the best of its centres. Centres with no operator known count as one. | Two centres of one operator are one party for every purpose of tolerance. | 7.1, 9.5 | D12 |
| 5 | **A breach touches a leg until the site's key there is renewed.** Renewed is computed from `E_eff`, which the assurance record and the ticket response now carry. A touched leg is refused at admission and counts for nothing when scored. | The end of a breach bound only the tickets the centre makes. A thief who kept a chain key makes its own. This closes open issue 18 of Draft 0.7. | 9.4, 9.5, 7.3, 7.5 | R7, R8 |
| 6 | **`E_eff` follows from the request.** A site refuses a response whose `E_eff` is not the request's epoch or the one before, plus two for a later component. | A centre that chose the number, or held its answer, dated a kept key after the breach. | 6.10 | R8 |
| 7 | **A site builds an activation request only in the epoch its component was asked for, or the next.** The operator carries the time of asking with the component. | A component secret kept from a breach answered a request built two hours later, and passed as renewed. | 6.10 | R9 |
| 8 | **A site gives up an activation on its own entry in a snapshot**, dated more than 3,900 seconds after the component came. | It could not tell a lost request from a lost reply. This closes open issue 5. | 6.10, 10.7 | R7 |
| 9 | **An operator needs a grant** under the site's identity key, checked again at each request. | Nothing said who might relay for a site. | 6.10, 10.8 | C17 |
| 10 | **A site's policy is in its signed record**, and a ticket response names the record's version. A device that is behind fetches the record. | A device with an old policy failed with a signature error. This closes open issue 6. | 7.1, 7.3 | D11, C13 |
| 11 | **A device computes what its own records support**, writes `kex_alts` for its legs, and refuses to claim more. A transfer carries a level and `kex_alts` for each centre. | The device took its level from the centre's word. | 6.1, 6.7, 9.3, 12.4 | C6, section 3 of the findings note |
| 12 | **A response that opens and is not as listed completes the exchange and changes nothing else.** | The centre's chain has moved. A device that kept its request was sent the same response for ever. | 6.8 | D4 |
| 13 | **Status 6, not served.** The device asks that centre no more for that request type. | Status 4 says a request was malformed, and a device cannot tell that from a mistake of its own. | 6.8, 12.6 | C12 |
| 14 | **A device refuses a zero `pairing_id`.** | Zero is how a request says it refreshes nothing. | 7.5, 7.6 | D7 |
| 15 | **A waiting request keeps its terms.** A device refuses to resend it under another profile or policy. | A device asked for profile F paired under T. | 7.7 | R8 |
| 16 | **Every revoke request is answered with nothing.** | "`Refused` or nothing" told a failure from a success. | 6.5, 12.2 | C23 |
| 17 | **A device holds one pairing for each site.** A new one replaces the old when it completes. | The text said one. The model allowed two. | 3.2 | D8 |
| 18 | **The stored activation response is deleted at the first exchange, and a pending account after 24 hours.** | The model kept both for good. | 6.4 | C4, C11 |
| 19 | **How long an unused component waits**, by channel. A network component is one the device fetched itself. A party that cannot learn its connection's key exchange neither asks for one nor issues one. | The enrolment page showed a seed in a browser. | 6.2 | C1, C2, C3, C19, D1, D18 |
| 20 | **The four checks of an activation, in order, time first.** | The order decides what a failure costs. | 6.4, 6.6 | C5, and the model |
| 21 | **A first advance answered with generation 0 is tried once in each later session.** A device bounds every repeat. | The text never told a device to repeat until it takes. | 7.7, 8.3 | D16, D9 |
| 22 | **No new name is registered, and no replacement falls due, while a break is declared.** | Both rest on validating a name. | 11.3, 10.7 | The model |
| 23 | **The site enforces the session limits. What erasure promises. The device's checks before it builds a request, as a list. A receiver refuses a non-canonical name.** | Each was done and not said, or said loosely. | 5.4, 5.10, 7.5, 6.9 | D13, C16, D6 |

## Layouts

| # | What | Bytes |
| --- | --- | --- |
| 24 | The header version is 8 | |
| 25 | The ticket response ends with `record_version u32` and `E_eff u32`, where it had an empty `site_state` | 220 to 224 |
| 26 | A row of an `AssuranceRecord` gains `E_eff u32` | A row is 22 bytes. `sealed_AR` is 110, 132, 154 or 176. |
| 27 | A transfer `QrPayload` carries `level u8` and `kex_alts u16` for each centre | 44 + 37 for each centre |
| 28 | A `QrPayload` has a text form: unpadded base64url | |
| 29 | Request type 9 presents an `OperatorGrant`. Status 6. Fetch kinds 2 to 5 are defined, and kind 6 fetches a manifest by its version. | |
| 30 | Types 0x40 to 0x53, without 0x4F: nine signed objects, a proof, and nine messages | 12.10, 12.11 |
| 31 | Eleven labels | 12.9 |

## Decided while the text was written

| # | What | Why this and not something else |
| --- | --- | --- |
| 32 | **The manifest has no hosts and no operators' names.** An operator is a number. | The model's manifest has neither, and nothing published is unexecuted. A first text of 12.10 had both. Section 10.11 says they are left out. |
| 33 | **A `WitnessSeal` always has its second part.** | The model signs a seal without one and then sets it aside. A layout that cannot say it is simpler, and a decoder refuses what a witness would set aside. |
| 34 | **`identity_hash` is as 12.9 has had it**, with a label and `sig_alg`. | The model's is `H(key)[0..32]` in both `mc.py` and `l5.py`: a stand-in, like its signatures. |
| 35 | **Lists in layer 5's structures ascend strictly**, and policy rows and objections ascend as byte strings. | One encoding for one meaning, as in the rest of section 12. The model does not refuse what is unsorted, except in a seal. |
| 36 | **A `SiteRegistration` says its purpose.** With purpose 2 it announces a new identity key and carries no certificates. | The model has two entry points. One message with a byte keeps a record under another key from being read as a replacement by accident. |
| 37 | **A seal inside a `WitnessStart` is opaque to the message's decoder.** | One bad seal then stops nobody, which is the rule of 10.6. |
| 38 | **The bits of `carriers`**, and that a reader ignores a bit of `flags`, `modes` or `carriers` it does not know. | Section 8.6 says a site publishes what it offers. The model carries the byte and reads nothing from it. |
| 39 | **A device may forget "not served" when it takes a new manifest or is itself updated.** | The findings note left this open. It is a permission, and nothing rests on it. |
| 40 | **A device reads status 1 as listed.** | Section 12.6 has it and the model's centre never sends it. The model's device took it for a response not as listed. Fixed in the model first, with a test and a re-introduced bug (commit `9486f11`). |
| 41 | **Two invariants and three assumptions for layer 5**: I12 one history, I13 notice, A9 witnesses, A10 governance keys, A11 clocks. | Section 13 argued from invariants and had none for layer 5. |
| 42 | **The rule for giving up an activation is stated in 6.10**, and 10.7 points to it. | A first text had it in both. |
| 43 | **Section 10 names the model's schedules** after the reasons they support. | A reader can run the fault. |
| 44 | **The structure a witness seals with is `WitnessSeal`.** | The first text called it `Seal`, which is the function of section 5.2. The Python codec's author found the clash. The label `MC1 seal` and `SealMore` keep their names. |

## What the text no longer says

- Section 1.2 no longer calls layer 5 "described". Section 14.1 no longer lists it as the largest unknown. Issue 1 now says what is true of it: one model, no proof, and five rules with no reader but their author.
- Section 6.10 has no "Not yet specified". It has "Giving up", "Operators" and "Limits".
- Section 12.12, which was 12.10, lists six things where it listed seven. Four of the seven are specified now.
- Open issues 1, 5, 6 and 18 of Draft 0.7 are closed. The rest are renumbered, and five are new: introducers, a stolen identity key, a stalled change of witnesses, the owner's time to object, and "not served".

## What stayed, deliberately

- **Rules of layer 5 that the model does not enforce**: that a centre publishes each hour, that a site reads its entry in every snapshot, that a witness stores a decision before its signature leaves it, and the conditions for a second centre. Each is a duty of a party. Section 13.6 lists them as unexercised.
- **`modes` in a site's record** has symmetric-only in bit 0 and hybrid in bit 1, the reverse of the mode numbers. It is the model's.
- **Type 0x4F** is not assigned. The centre's provisional advert used it, and that advert is not carried over.

## Evidence

| | |
| --- | --- |
| Model, layers 1 to 4 | 53 tests. 130 faults put back and 4 fuzz-only, all caught. |
| Model, layer 5 | 50 tests. 101 faults put back, all caught. |
| Refusals removed in turn | 231: 229 make a test fail, 2 are allowed for a written reason, none uncaught |
| State explorer | Unchanged: 211, 1,544 and 16,476 states, invariants hold |
| `vectors.json` | Unchanged through every change of the model |
| Byte counts in 12.10 and 12.11 | Each is what both codecs write |
| Cross-references | Every section the text cites exists |
| Symbolic model | Not rerun. Nothing it models changed. |

## The two codecs

Both are at this draft. Each was brought to it from the text alone, by a separate author: `model/wire.py` and `core/`. Neither author saw the other's code, the model or these notes. The draft's sections 1, 2.7, 12.12, 13.6 and 14.1 now say what was run.

### The first comparison

It was run on the first text, before any sentence below was changed, and both codecs were committed as they stood (`dcf8e52`).

| | Agree | Differ |
| --- | --- | --- |
| Structure cases, over 60 structures, written and read both ways | 238 | 0 |
| Derivations | 205 | 0 |
| Inputs a decoder refuses | 900 | 0 |
| Edge cases a decoder accepts | 327 | 0 |

Every byte count the text states came out as stated in both. The comparison harness needed no correction.

### The sentences they marked

Each author listed twenty. P is the Python codec's author and R the Rust core's. Wherever both marked a sentence, both had read it the same way, and the text now says what they read.

| Sentence | Marked by | What the text says now | Where |
| --- | --- | --- | --- |
| What `H(more)` covers in a seal's signature | P, R | The `SealMore` bytes, without the length before them | 12.10 |
| Order of `seq` in a `WitnessRequest`, and "each with its leaves" | P, R | Not a decoder's rules. The witness checks both. | 12.11 |
| Text form: a last character with unused bits that are not zero | P, R | Refused. One payload has one text. | 12.4 |
| Which properties of a `Manifest` a decoder checks | P, R | The six rules of the table and the two orders. `version`, `prev` and `status` take any value. | 12.10 |
| "`count` of centres or of tickets, 1 to 4" against a manifest's counts | P, R | The row is for structures of 12.3 to 12.7. A manifest's and a policy table's counts may be zero. | 12.1 |
| `SiteRegistration` with purpose 2: which count is zero | P, R | The `SignedRecord`'s own | 12.11 |
| Certificates of a `SignedRecord`: order, repeats, match with the record | P, R | Any order, one may be carried twice, nothing is compared | 12.11 |
| `WitnessStart` with no seal or no snapshot | P, R | Decodes. What it should bring is the witness's to check. | 12.11 |
| Section 5.5: "Every signed structure carries a `sig_alg` byte" | P, R | Layers 1 to 4. A signature of layer 5 has none, and witness keys are `sig_alg` 1. | 5.5, 12.10 |
| Section 12's opening: "layers 1 to 3", "sections 4 to 9" | P, R | Every layer. Sections 4 to 10. | 12, 12.1 |
| `key_index` against the number of governance keys | P, R | Not compared: the manifest it indexes is another one | 12.11 |
| Two centres with one operator or one key. "The smallest such roster is three of four" | P, R | No rule compares them. Two of two and three of three pass, and three of four is the smallest that works with one witness away. | 12.10, 10.6 |
| `level` in an entry of a transfer payload | R | 0 to 3 | 12.1 |
| The "list of `centre_id` values" row against the rows of a `PolicyTable` | R | The row excepts them. They ascend as strings of 18 bytes. | 12.1 |
| `site_state` in 7.3 against the two fields of 12.6 | R | Two `u32`, in a stated order | 7.3 |
| A `SiteRecord`'s `name` | R | A decoder holds it to its length and to `site_id`. The canonical form is the centre's to check. | 12.10 |
| Fields the text says are zero together | R | A decoder takes each as it comes | 12.1 |
| A fetch of a structure larger than a response body | R | Not fetched that way. A carrier serves it. | 12.6 |
| One path makes one root under more than one `n` | R | A proof carries no count. The checker takes `n` from the snapshot it has verified. | 12.11 |
| `n` beside the leaves of a `ShownSnapshot` | P | Not compared by a decoder. Whoever holds the snapshot does. | 12.11 |
| What the `data` of fetch kinds 2 to 6 is | P | The structure's bytes, header first, and nothing else | 12.6 |
| `present` in a `SiteAnswer` against its proof | P | Not compared by a decoder | 12.11 |
| `start` in a `PolicyTable` | P | Held to one rule, that `end` is not before it. Rows of one centre may overlap. | 12.10 |
| "k the largest power of two below n" | P | Less than n | 12.11 |
| `asked_from` for a generation that is not 1 | P | A later generation, zero included. A first key is generation 1. | 9.5, 6.10 |
| `Seal` names a function in 5.2 and a structure in 12.10 | P | The structure is `WitnessSeal`. The label `MC1 seal` and `SealMore` keep their names. | 12.10 |

One of R's twenty changes nothing: a `WitnessSignature` names its witness outside the signature. A reader looks the key up by that number, and no two witnesses of a manifest have one key, so a wrong number verifies under nobody.

Reading the revised text, the two found six more things: a response read with a request type that has no row (below), whether one certificate may be carried twice, a row of 12.1 that named `version` and `n` without their structures, "its snapshots' flags take either value", statements about the codecs that had gone stale, and that "too large for a response body" gives no size. The first five are fixed. The last stays: the size is the body limit of 12.6, and it is no decoder's rule.

### What the comparison could not see

The Rust author ran the 421 faults of `core/mutation_check.py` with every test but the comparison turned off. It caught 387. Ten of the 34 it missed were decoder rules that no shared input isolated. The Python author added an input for each, deciding each from the text and not told what the other codec did.

- Nine agreed.
- **One did not.** A response whose `status` is not zero, read with a request type that has no row in 12.6. The Python codec refused it. The Rust core read a refusal without looking at the type. The first text said only that such a response "has an empty payload, whatever was asked". The text now says a reader refuses a type that is not in the table, whatever the `status`, and the Rust core follows it.

That is the one difference between the codecs in this draft, and the first text did not decide it.

### As they stand

| | |
| --- | --- |
| Structure cases, derivations | 238 over 60 structures, 205. All agree. |
| Refused by both, accepted by both | 913, 328. No difference. |
| `cargo test` in `core/` | 91 tests in seven targets |
| Faults put back into the core | 423 of 423 caught |
| The same with only the comparison running | 399 of 423. The rest need real signatures, the combiner's refusals, the tree's error cases, the table of types, or what a fetch returns once read. |
| `python3 wire.py` | Exit 0. Every stated byte count matches. 105 field sets that break a rule of this draft are refused by the encoder. |
| The model's trace | 70 entries, 158 values, all equal in the core. `trace_vectors.py` had stopped running against the model and runs again. |

**Not in either codec:** any rule of section 10, and the scoring of 9.5. Each reads and writes what a centre, a witness or a reader then checks. **Not at this draft:** `bindings/elixir`, `device/`, `centre/` and `apps/`. They were written on the core as Draft 0.7 had it, and the core's types have changed under them. None has been built since.

## What the device found in this draft

`device/` was brought to this draft for layers 1 to 4 on 29 November, by an author who worked from the text (commit `36c11e7`). It runs beside the model through 14 flows and 8,726 comparisons. It reported fourteen places where the text was silent, read two ways, or differed from the model. They are findings 19 to 32 of `device/README.md`. Each is decided here, by the agent, and none has been put to James.

| # | Where | What was found | Decided | Model |
| --- | --- | --- | --- | --- |
| 19 | 7.3, 9.3 | "At level 1" could be the claim's level, or the claim's and the records' both. The model took both. | The claim's alone: a claim at level 1 names no key exchange the device's records do not, whatever level they support. No honest centre names one. | Changed, with a test and two faults put back |
| 20 | 7.7 | "A bounded number of times" gives no number | The number is the device's own | |
| 21 | 7.7 | Asked again under the same terms while a request waits | The stored request is handed back as it is. The new tickets are not used. | As the model had it |
| 22 | 8.4 | The same for a refresh that is pending | Held to its profile in the same way | As the model had it |
| 23 | 6.5, 6.8 | A rotate that the centre carried out and answered with a response not as listed leaves the device with a secret that closes nothing | Stated once as what a centre at fault can do. The device tells its owner. | |
| 24 | 8.3 | The one try of a later session: a lost answer, and an advance the owner asks for | The lost one was that session's try. No other advance goes out in that session while the state names generation 0. | The model has no engine |
| 25 | 7.1, 7.7 | The default profile is given as a default of the policy, which only the owner changes, yet it depends on associations, which change | Worked out when a pairing starts. It is what the device asks for and changes nothing the owner set. Too few tickets under F fails, with no fall to T. | The model has no engine |
| 26 | 7.5, 4.2 | The device's five checks did not say that profile T takes one ticket. The model's device built a request with two, and its site refused it. | The device does not build it. Stored, it would be what the device was handed back when it asked with one ticket. | Changed, with a test and a fault put back |
| 27 | 7.5 | Leaving a centre out moves `established_at`, and a breach can then touch a leg that was clean | The device asks again of what is left until it leaves none out | The model's caller chooses the tickets |
| 28 | 6.7 | Whether the old device waits for the centres before it shows the payload | It waits, and names the centres that accepted | The model has no payload |
| 29 | 6.2, 12.4 | The enrolment link is outside the draft, and a link that carries a seed fetched by a browser is refused | Open until the centre's work reports: see below | |
| 30 | HTTP 3.1 | A client that is sent a content coding | Silence. In the profile now. | |
| 31 | 7.3 | The model compared the record's version before the device's own records. Only the reason differed. | The text's order | Changed, with a fault put back |
| 32 | 7.7 | The model's device stores a `deadline` it reads nowhere | Left. The text's rule is the engine's, and the model has none. | |

**After the changes:** the model has 53 tests, 130 faults put back and 4 fuzz-only all caught, and 231 refusals of which 229 make a test fail and 2 are allowed. The explorer's counts and `vectors.json` are unchanged. The device then followed each decision (commit `64d1ed5`): 180 tests, 8,963 comparisons with the model at `ce0aead` all equal, 314 faults put back and all caught. Its author found five more things in the revised text, and each is settled:

| Where | What | Decided |
| --- | --- | --- |
| 6.6 | An add answered with a response not as listed | Stated once: the account may be dead at that centre, and a new enrolment replaces it |
| 6.5 | When the doubt about a rotated secret ends | When a later rotate is answered as listed |
| 7.1 | Whether a device under T may ask more than one centre | It may. It uses one ticket. |
| 6.7 | A centre that never answers a transfer request held the payload back for good | The payload names the centres that have accepted. One that has not is left out. |
| 7.5 | The model made the one-ticket check before the profile floor | The text's order, in the model now |

**The device is behind in one of them:** it shows no transfer payload while any transfer request is unanswered. It also reads the model at `ce0aead`, one commit before the reordered check.

## What the key centre found in this draft

`centre/` was brought to this draft and to *Minicrypt over HTTP* Draft 0.2 on 29 November (commit `0fe8128`): layers 1 to 4, and the centre's own part of layer 5. No witness exists yet. It answers 57 flows of the model's layers 1 to 4 with the reference's bytes and 7 flows of layer 5 with the model's decisions, snapshots and entries. It reported eighteen findings, 26 to 43 of `centre/README.md`. Each is decided here, by the agent, and none has been put to James.

| # | Where | What was found | Decided | Model |
| --- | --- | --- | --- | --- |
| 26 | 5.9, 6.2 | Identifier 15 covered "an exchange the party cannot learn", and 6.2 says such a party issues nothing | 15 is any other exchange that is known. Not knowing has no number. | |
| 27 | 11.1 | "The policy table marks a key-exchange identifier as broken": the table has no such mark | A break is bit 0 of `flags`. `kex_trusted` says what is still trusted. | As the model had it |
| 28 | 6.10 | A first component with a `site_auth` that is not zero | Refused, and not counted | As the model had it |
| 29 | 6.7 | A transfer that names an `enrol_id` the centre already holds. The model wrote over the entry. | Status 4, and what is held stays | Changed, with a test and a fault put back |
| 30 | 12.1, 6.8 | A request type outside the table. The model called it not served. | Malformed, status 4. Status 6 is for a type of the table. | Changed, with a test and a fault put back |
| 31 | 6.8 | The findings note said Issue stays status 3 at a centre with no introducers | Status 6, as the text and the model have it. The note was wrong. | |
| 32 | 10.7 | An announcement under the key already held, or dated ahead. The model took both. | Refused, both | Changed, with a test and two faults put back |
| 33 | 10.2, 10.7 | After a replacement the model dated the validation from the takeover, and kept the old key's method | The entry says when and how the name was validated for the key it shows: at the announcement | Changed, with a test and two faults put back |
| 34 | 10.7 | What is compared when a name is validated over HTTPS | The record the name serves has the same `site_id`, the same identity key and that key's signature. The version may differ. | The model's validation is a function it is given |
| 35 | 12.6 | No status for a fetch that cannot be answered | 4 for a key nothing is held under, a kind not served and a structure too large. 5 where there is no snapshot or table yet. | The model's centre has no fetch |
| 36 | 12.10 | `policy_hash` where the centre holds no table | Version 0 and a hash of zero bytes | |
| 37 | HTTP 7.1 | A `GET` of the URL itself at a centre | 404 | |
| 38 | 6.2, HTTP | No form for a link that names a centre | `minicrypt:centre?v=1&u=<origin>&c=<centre_id>`, in section 7.3 of the profile. It carries no secret and nothing signs it. A code that carries a seed is the text of a `QrPayload` and nothing around it. | |
| 39 | 12.6, 7.3 | A ticket for a suspended site. The model issued it. | Status 2 | Changed, with a test and a fault put back |
| 40 | 10.2 | Who suspends a site | The centre, and the draft gives no rule for when. What follows from it is in 10.7. | `Publisher.suspend` |
| 41 | 10.3, 10.10 | How a centre is given a manifest or a table | It has force by its signatures, whoever hands it over. The first is configuration. | |
| 42 | 10.2, 10.5 | How long a centre keeps old snapshots | Not decided. A witness that missed some is sent each with its leaves (10.5), so a centre keeps at least those. | |
| 43 | HTTP 7.1 | "A server MAY let a response be cached" | No change. Not caching is allowed. | |

**After the changes:** layers 1 to 4 have 53 tests and 132 faults put back with 4 fuzz-only, all caught. Layer 5 has 51 tests and 106 faults, all caught. 235 refusals: 233 make a test fail and 2 are allowed. The explorer's counts, `vectors.json` and the trace are unchanged.

**The centre is behind the model in two places.** Its driver reads the model at `80fbf44` and pins findings 29, 30, 32 and 33 as differences, which are none now. It answers Issue with status 6, as decided.

**The device and the apps do not read the link of finding 38 yet.**

## What the device found next

`device/` followed the decisions above on 29 November (commit `979ff2b`): 182 tests, 14 flows and 9,112 comparisons equal to the model at `6ef01ae`, 345 faults put back and caught. Doing so it found six more things, 33 to 38 of `device/README.md`. Each is decided here, by the agent.

| # | Where | What was found | Decided |
| --- | --- | --- | --- |
| 33 | HTTP 4.1, 5.9 | The table of key exchanges named groups by example. Two ends that place a group differently record different identifiers, and the activation is refused. | The table is by code point of the IANA registry, read on 29 November 2026. Identifier 1 is 4587 to 4591, identifier 2 is 513 and 514. ML-KEM-512, alone or in a hybrid, is 15. |
| 34 | HTTP 7.3 | The edges of the link: encoding of `v` and `c`, `+` in `u`, a slash after the origin, white space, `c=0`, an `http` origin | The link is taken as written. `v` and `c` are digits. A `+` is a plus sign. The origin is `https`, a host and an optional port, and nothing else. `c` is 0 to 65535. An `http` origin at the loopback address is for the development setting. |
| 35 | 6.6 | When the doubt after an add ends, and what becomes of the old account | A later response that opens ends it: the centre did not mix the seed. Where a new enrolment replaces the account, the device closes the old one with a revoke request. The model shows the sequence, in `test_a_response_that_is_not_as_listed`. |
| 36 | 6.7, 12.4 | Five centres accept one `enrol_id`, and a payload holds four | A transfer names at most four centres. A device with more makes another. |
| 37 | 6.7 | How long the old device shows the payload | 10 minutes from its first request. It then deletes each `t`. |
| 38 | 6.7, 6.8 | A transfer from an account since retired | That centre is left out: the transfer died with the account. |

**The device and the centre are behind in these.** The device places ML-KEM-512 at identifier 2, builds no payload when five centres accept, keeps a payload past 10 minutes and sends no revoke request for a replaced account. The centre reads an `http` origin anywhere and names its groups by name.

## What the key centre found next

`centre/` followed the decisions on its eighteen findings on 29 November (commit `62fc0a5`): 289 tests, 59 flows equal to the reference byte for byte, 9 flows of layer 5 equal to the model at `6ef01ae`, no difference pinned, 303 faults put back and caught. It found four more things, 44 to 47 of `centre/README.md`. Each is decided here, by the agent.

| # | Where | What was found | Decided |
| --- | --- | --- | --- |
| 44 | 12.6 | A fetch of a site answer before the first snapshot | Status 5, as for a snapshot |
| 45 | 10.7 | "It serves none of the site's online keys": what serving is | The centre takes no request signed under one. A certificate is public, and is handed over as before. The model has it so, and its test now says so. |
| 46 | HTTP 7.3 | A parameter the reader does not know, given twice. Which characters of the origin are escaped. | Refused. A writer escapes everything outside the unreserved set, and a reader takes any well-formed escape. An `http` origin is finding 34 of the device. |
| 47 | 10.7 | A component issued before a suspension and activated during it | Activated as before. The model had it so with no test, and has one now. |

**The centre is behind in two of these.** It withholds a suspended site's certificates, and it reads an `http` origin from any host.

## What the device found last

`device/` followed the decisions on findings 33 to 38 on 29 November (commit `a4dc232`): 185 tests, 14 flows and 9,231 comparisons equal to the model at `6ef01ae`, 406 faults put back and caught. It found five more things, 39 to 43 of `device/README.md`. Each is decided here, by the agent, and the device already does each.

| # | Where | What was found | Decided |
| --- | --- | --- | --- |
| 39 | 6.5, 6.6 | 6.6 needs `r` for the revoke request, and 6.5 did not say the device holds it | The device keeps `r` with the account. A holder of the device gains nothing by it that the chain key does not give. |
| 40 | HTTP 4.1 | The development setting on the device's side, and whether `localhost` is the loopback address | The device sends its request and reports 15. The loopback address is an address and never a name. |
| 41 | 6.5, 6.6 | When the device is done with a replaced account | It sends the revoke request after the new account's first exchange, until a centre answers at all. The answer says nothing of whether the account closed. |
| 42 | 6.7 | Edges of the four centres and the ten minutes | A centre counts from the request and no longer once it refuses. An `enrol_id` is random and used for one transfer. A request unanswered at ten minutes is sent until answered, and its `t` is not kept. What a device does when its clock is set back is left to it: the limit that matters is the centre's. |
| 43 | 6.7, 13.6 | The model's device makes no transfer payload | Section 13.6 now says the old device's side of a move is tested in the implementation alone. |

## What the key centre found last

`centre/` followed the decisions on 44 to 47 and on the device's 33 and 34 on 29 November: 297 tests, 59 flows equal to the reference byte for byte, 9 flows of layer 5 equal to the model at `6ef01ae`, 324 faults put back and caught. It found three more things, 48 to 50 of `centre/README.md`. Each is decided here, by the agent.

| # | Where | What was found | Decided |
| --- | --- | --- | --- |
| 48 | 5.9, HTTP 4.1 | 5.9 had the centre take "the identifier" from a proxy, and 4.1 the group | The group. The centre places it by the table. How the proxy says "before TLS 1.3" is that deployment's own, as 4.1 has it. |
| 49 | HTTP 7.3, 4.1 | Whether `localhost` is the loopback address | It is not: an address and never a name (finding 40 of the device). |
| 50 | HTTP 7.3 | What a host is made of, and a parameter with no name | Letters, digits, hyphens and dots, or an address in brackets. A port of 1 to 65535. A parameter with no name is refused. |

**The centre is behind in one of these:** it reads `localhost` as the loopback address.

## What the tenth review found

Neon read section 10 as the only source, with the five rules of review 9, the layouts and the claims of section 13. `notes/review-10-assessment.md` gives each finding and what it came to when run. The model changed first, at the commit after `526f368`: five rules in `l5.RULES5` and one in `mc.RULES`.

| Rule | Where | What changed |
| --- | --- | --- |
| `spent_objection` | 10.6, 10.7, 12.10 | A witness takes an objection only to an announcement a registry shows under the key that signed: its own registry, or the head a roster starts under. It drops one when its registry no longer shows it. A registry shows at most 32,767 announcements. Before: every objection with a good signature, kept for good. |
| `passed_over` | 10.5, rule 13 | Rule 13 applies to the snapshot to be signed. On a snapshot the witness missed, an objection stops the change alone. Before: a centre that gave way one snapshot late stood still for good. |
| `counted_history` | 10.6 | A roster goes on from the newest head the centre signed that a quorum of seals lie under. A seal that names anything else is not counted. Before: one seal off the history stopped every new witness. |
| `start_again` | 10.6 | A witness that has signed nothing for a centre under its manifest takes a later `WitnessStart`, and only moves on. Before: the first to arrive chose where it started. |
| `from_the_floor` | 10.5 | Signing again applies rules 1 to 4, so nothing older than where the roster before stopped. A signature made under one manifest is not served under the next. |
| `asked_request` | 6.10 | A component was asked for when its request was first built. The time is kept with the request, on both paths. Before: one time for a centre, moved by a second request. |

Text alone:

| Where | What |
| --- | --- |
| 10.3 | What a reader keeps across manifests. A reader with no table holds number 0, with identifier 1 alone trusted. A stopped reader stays stopped. |
| 10.5 | What a witness serves under a new manifest, and with nothing held. What a centre keeps of old snapshots. |
| 10.6 | A witness of both rosters. A notice lost to a lifted start, as a limit. |
| 10.7 | A suspended entry at a replacement and at giving up. A second request while one is announced. The version of a replacement's record. A withdrawal before the first snapshot. The owner objects again to an announcement made again, and reads at the new witnesses after a change of roster. |
| 10.8, 10.11 | A grant at `not_after`. A record's date at a device. A pin under F when two operators become one. Where hosts and names come from. Two limits are gone from 10.11: both are now rules. |
| 12.1, 12.10, 12.11 | Three inputs a decoder takes, said outright. What a `WitnessStart` brings for the head. What a reader checks of a `SiteAnswer`. What the model lays out and what only the codecs do. |
| 13.1 | A11: every honest clock within 150 seconds of true time, so any two within 300. |
| 13.2 | I12 and I13, with their assumptions and the induction they rest on. |
| 13.6 | Three more things established, twenty-two rules, two more parts of A11 that no test exercises. |
| HTTP 7.3 | Three guards on a link that names a centre. |

No layout changed, and neither codec changes. `witness/`, `sitekit/`, `device/` and `centre/` each owe something: the assessment lists it.

## What the device found after the tenth review

`device/` took the three guards of HTTP 7.3 on 29 November: 187 tests, 14 flows and 9,256 comparisons equal to the model at `7f7a80d`, 445 faults put back and caught. It builds no request of type 4, so it has no time of a fetch to keep (6.10). It found four more things, 44 to 47 of `device/README.md`, and read one sentence of finding 41 more closely. Each is decided in *Minicrypt over HTTP* Draft 0.2.

| # | Where | What was found | Decided |
| --- | --- | --- | --- |
| 44 | 7.3 | What a device with no manifest does with a link | It opens none |
| 45 | 7.3 | Whether a link to a centre the device has an account at is refused, or opened at the origin held | Refused where the account is whole. Opened at the origin held where it replaces an account in doubt, and the owner is told. |
| 46 | 7.3 | When the owner is asked | Before anything is sent |
| 47 | 7.3 | An address in brackets, a port with a leading zero, an unescaped character, an empty label, a long host | IPv6. Taken. Taken as it stands. Refused, but for one dot at the end. 255 bytes with the port. |
| 41 | 8 | What "a response at all" is to a `RevokeRequest` | Status 200. Anything else is no answer. |

The device's stored state is version 6. `centre/` reads and writes the same link. Its finding 51 is the first edge of 47, read the same way, and it has not been checked against the others.

## What the site role found

`sitekit/` is the site's role in Rust (commit `2979813`): 178 tests, 14 flows and 4,305 comparisons against the model at `7f7a80d`, 468 faults put back and caught. It listed 29 places where the text does not say what a site does, and 11 differences from the model. Each was checked against what the model, `device/` and `centre/` already do before it was decided. The numbers are those of `sitekit/README.md`.

| # | Where | What was found | Decided |
| --- | --- | --- | --- |
| 1 | 6.10 | "One at a time" is a rule for the centre only | A site asks for no component while it holds one unused or waits on a change |
| 2 | 6.10 | A `SiteComponentReply` names no request | It answers the request on whose connection it came |
| 3 | 6.10 | How long a request and its time are kept | Dropped when answered. MAY be dropped after 4,200 seconds. |
| 4 | 6.10 | A component that arrives after both epochs | Refused, and nothing of it is held |
| 5 | 6.10 | What an operator carries | Five things: the hop and the key exchange with the three |
| 6 | 6.10 | The last second of `TK_E` | The 899th. All parts agreed. |
| 7 | 6.10 | Whether the snapshot for giving up is witnessed | It need not be |
| 8 | 6.10 | A snapshot that proves the site absent | A row: keep everything, tell the operator |
| 9 | 6.9 | The grammar of a name | Labels of 1 to 63 letters, digits and hyphens with no hyphen at an edge, 253 bytes, no IPv6. A port of 1 to 65535 with no leading zero. This is what `centre/` checked. |
| 10 | 7.5 | What the profile in the head is checked against | That it is 1 or 2 |
| 11 | 7.1 | `min_centres` of 0 under T | Read as 1. All parts agreed. |
| 12 | 7.5 | No step refuses the tickets of a centre no longer used | Waits for the model |
| 13 | 10.8 | When a site may sign under a certificate | Only inside its span |
| 14 | 11.3 | What a site reads to know a break is severe | Waits for the model |
| 15 | 5.4 | The last second of a session | Gone once the span has passed |
| 16 | 8.2 | A record that opens and cannot be used | It takes its place in the sequence and makes a pending pairing active. This is what the model does. |
| 17 | 8.6 | Keys for a pending pairing | None: an active pairing only |
| 18 | 9.5 | "Unprotected" | Sessions run, no key of 8.6, and the application is told |
| 19 | 9.5 | The comparison for `max_age_days` | Fewer than that many times 86,400 seconds. Both parts agreed. |
| 20 | 10.3 | A manifest or a table dated ahead | Not held to the reader's clock. The model, `centre/` and `witness/` took it, and a site that refused it would refuse every snapshot under it. |
| 21 | 10.3 | A second manifest at the number a reader began with | Refused as not the next |
| 22 | 10.3 | What the second snapshot of a proof is held to | Rule 1, no newer manifest, the signature |
| 23 | 10.7 | What an owner checks at a witness | Waits for `witness/` |
| 24 | 12.11 | `present` in a witness's answer | A witness writes 0 and the proof says which. A centre sets it when the snapshot shows the site. |
| 25, 26 | 10.7 | A site's own record or certificate that a centre would refuse | The site holds its own to the centre's checks. A centre checks the certificates that are listed and brought. |
| 27 | HTTP 3 | Paths below a site's URL | 404 |
| 28 | HTTP 3.1 | A media type with a parameter | The parameter is ignored |
| 29 | HTTP 6.1 | Whether a faulty body has records before the fault | The body is read whole as a run of one session first |

Of the differences from the model, the text now also says that a site may make the checks of first contact in any order, that a pending pairing is gone at 86,400 seconds, and that a quorum once counted may stay counted. Bit 15 of `kex_trusted` is never trusted (5.9): the model counted it where a table set it, and is corrected with 12 and 14.

What follows for the implementations:

| Part | Owes |
| --- | --- |
| `sitekit/` | The grammar of 9, where it took a hyphen at a label's edge, a label over 63 bytes and a host over 253. The count and the active pairing of 16. No clock on a manifest or a table (20). A parameter ignored (28). |
| `device/` | A name it makes from a URL is in the form of 9, or the URL is refused. A record that opens makes the pairing active whatever its content (16). |
| `witness/` | A parameter ignored (28) |

## What the eleventh and twelfth reviews found

Two adversarial passes against the hand-over of 10.6, each by an agent that wrote none of the rules. [`review-11-assessment.md`](review-11-assessment.md) gives every finding and what it came to when run. The model changed first, at `73174a4`, `6ae1a17` and `be93469`. The text followed.

| Rule | Where | What changed |
| --- | --- | --- |
| `bare_seal` | 10.6, 12.10 | A seal says where its witness stopped and what it last checked. Its two lists are empty. A roster compares from the newest snapshot that a quorum of the roster before stands behind. Before: a seal carried objections and counts, and `2q - n` witnesses were enough to move a new one. |
| `signed_registry` | 10.5 rule 13 | An objection is asked of the registry a witness signs, and signing a registry that shows neither the announcement nor the key spends it. Before: a snapshot the witness missed could spend it. |
| `last_call` | 10.5 rule 14, 10.7 | Past its date an announcement is shown once more. A witness signs that on a complete count and with no objection. A centre makes the change after a quorum has. Before: the change was made at the first snapshot on or after the date. |
| `same_request` | 10.7 | A request for the key already announced changes nothing |
| `witness_stops` | 10.5 | A witness shown two histories signs nothing more for that centre |
| `served_count` | 10.5 | A witness counts from its own signature under the manifest it holds. A manifest ends every count, and a catch-up starts none. A witness serves only what it has signed under that manifest. |
| `quorum_call` | 10.5, 10.6 | A last call a quorum signed settles the announcement for any witness shown it, and that witness drops its objection |
| `late_start` | 10.5, 10.6 | A witness starts a centre by catching up to a snapshot its own roster witnessed |
| `call_again` | 10.7 | A centre announces again at a new manifest and after a call that found no quorum. It takes an objection under any date it gave the request. |
| `held_request`, `declared_break`, `standing_centre` | 6.10, 11.1, 7.5 | One reply for one request. A table that declares a break is trusted for nothing. Tickets only from centres in use. |

Also in the text: rule 8 compares numbers alone, an entry with a zero `pending` announces nothing, a witness holds no policy table, what a centre keeps and sends, a catch-up at the operator's word, the three stalls and the rule governance keeps against each (10.6, 10.10), I13 restated (3, 13.2), and in *Minicrypt over HTTP* the fetch of a witness's objection (7.1).

The site kit, brought to this text, found two places where the model did less than the text or said nothing.

- **A reply while a component is held (6.10).** The text spoke of asking only. The model's site, with a component in hand, kept the request of a second reply, and with a change waited on it took the second component, by TLS or from an operator, and held a component and a scheduled change together. The site now takes none: the request is dropped and the component refused. An operator comes again when the site's clock has reached the change (`test_one_request_one_reply`, `test_what_a_site_gives_up_on`). It stands under the model's rule `held_request`.
- **The manifest a reader begins from (10.3).** The text's refusal, of a manifest numbered 1 that names another or numbered higher that names none, ran nowhere in the model. It does now (`test_where_a_reader_begins`): a witness given the first kind would have signed for every centre with no seal from the roster before.

## What the outside review of the rebuilt hand-over found

Neon read 10.5 to 10.7 and ran three schedules against the model. All three stood. [`review-11-reply-assessment.md`](review-11-reply-assessment.md) has each, and every place in the text it asked to be made plain.

| Rule | What it closes |
| --- | --- |
| `settled_ends` | What a witness's own signature settled ended with nothing. Three witnesses that were no quorum of five were a quorum of four under the next manifest (`shrunk_roster`). |
| `called_key` | An objection the centre had honoured kept a witness that was away from ever signing again (`honoured_objection`) |
| `operators_word` | Anybody's catch-up ended a witness's counts, and an honest centre announced again for good (`raced_catch_ups`). The SHOULD of 10.5 is a MUST. |
| `standing_call` | A centre that publishes every few seconds gave up on a call before a witness had answered (`quick_centre`) |

No byte layout changed.

## What the implementations found

The centre, brought to this text, found fourteen places (its findings 57 to 70). One changed the text: a centre that publishes every 58 minutes gives up on a call at its second snapshot after it, and 10.7 said the next. The rest are choices the text leaves to a centre, each written out in `centre/README.md`. The centre sends a witness a catch-up of its own accord in two cases, and a witness refuses it until its operator has given the word (10.5).

The witness's finding 20: 10.5 did not say which refusal a stopped witness gives to a catch-up it has no word for. It refuses as stopped, as the model and the witness do.

The device, brought to layer 5, found ten places (its findings 48 to 57). None changed the model.

| | Where | What the text now says |
| --- | --- | --- |
| 48, 49 | 7.5, check 6 and the site's step 3 | The text ruled out every centre the manifest did not name as active, which left 7.1's rule for a centre it does not name with no case. The model rules out only a centre the manifest names and does not name as active, and the text now says that. A device may use fewer, and `device/` does: it uses only centres its manifest names as active. Where a centre left use after its ticket, the device begins again without it. |
| 50 | 11.3 | During a declared break a device pins on the centres' answers, as where the site could not be asked. An answer of the site's that names another key still refuses the pin. |
| 51 | 8.4 | At generation 0 the advance of 8.3 goes first, and a refresh the site does not commit stays pending until the next session |
| 52 | 10.8 | A refresh that moves a pairing to profile F needs the site pinned again under F |
| 53 | 7.1 | An association at a centre that has left use counts towards the default profile |
| 54 | 10.3 | A snapshot may name an older policy table. The reader applies its own. |
| 55 | 10.3 | A manifest pinned by its hash is configured with its number |
| 56 | HTTP 7.1 | An answer names the media type. A reader does not refuse one for it. |
| 57 | 10.3 | A manifest numbered 0 is no manifest, and a reader may refuse one |

The witness, brought to this text, found four faults in the model and six places where the text was silent or at odds with it.

| | What was found | What was done |
| --- | --- | --- |
| 10.6, item 3 | The model walked down the head's history with the wrong key, and so saw a second snapshot the centre signed only under the head's own number | The model walks it (`one_seal`, kind "fork below"). The text says "the head's own number or any below it". |
| 10.6, a seal | A seal with a list, given after a plain one from the same witness, took away what the plain one named as checked. Of two plain seals that differed, the later counted. | A seal with a list was not given. Two seals of one witness that differ count for nothing (`test_what_a_seal_says`). |
| 10.6, item 2 | The text asked the centre's signature, or `d` seals, of the witness's own head. The model did not, and was right: after two changes of key a witness that alone signed the newest snapshot could never start again. | The text exempts the witness's own head (`test_a_centre_changes_its_key_with_the_roster`). |
| 10.6, item 2 | Two heads under one number for which everything holds. The model takes one, the witness starts nothing. | The text allows either. Fewer than `d` dishonest witnesses bring it about only if the centre signed both. |
| 10.3 and 10.5 | The model's witness asked the second of two histories for the hash it gives the manifest, which 10.3 says is not asked | The model's witness asks as a reader does (`test_a_witness_that_is_shown_two_histories`) |
| 10.5 | Whether a second history brought by a catch-up or a start stops the witness | It is refused, and the witness does not stop |
| 10.5 | "The centre MUST be one its manifest names" took in a suspended centre | "names as active" |
| 10.10 | "A centre and a witness take one as a reader does" gave a witness a policy table | A witness holds none |
| 10.7 | Which bytes are kept of an objection given twice under two signatures | The later |

The demonstration found that 10.3 named no form for the manifest a reader begins from, and four programs took two. 10.3 now says: the `Manifest` or its hash, and a program may take a `ManifestMessage` and ignore its signatures.

No layout changed. `wire.py` and `core/` owe nothing.

What follows for the implementations is the last table of the assessment.
