# Draft 0.5: the list of changes

Compiled 28 November 2026. Draft 0.5 writes into the text what running section 12 showed. The findings are in `notes/section-12-findings.md`, and this note says what was done about each.

Sources: F is the findings note, with its section and item. M is the Python model. J is a decision James made on 28 November. X is a measurement. FIPS is FIPS 205, read from the standard's own text on 28 November.

## What James decided

| Question | Answer |
| --- | --- |
| What `mode` means on the wire | The proposed rule "sounds reasonable": `mode` 2 goes with `hybrid_flag` 0, `mode` 1 with `hybrid_flag` 1 except in a refresh, and a site refuses a mode it does not run |
| Draft 0.5 now, or after layer 5 | Now |
| `sig_alg` 3 as the default for online keys | "It seems best", and he asked for a view. The view is yes, for online keys only. It is written that way and is one line to undo. |
| Merge `draft-0.4-model` into `master` | Yes. `master` was fast-forwarded. Draft 0.5 is on the branch `draft-0.5`. |
| Header version 4 in Draft 0.4 | Right |
| Draft 0.4 dropping what Draft 0.2 got wrong | Acceptable |
| Track `reviews/neon_3.md` | Yes. Committed. |

## New design in this draft

Draft 0.4 "added no new design". This one adds a little, because five things could not be implemented without it. **These are the items to read critically.** Everything else in the draft states what two codecs already did.

| # | What | Why this and not something else |
| --- | --- | --- |
| 1 | **A refresh names the mode the pairing was made in.** The mode is fixed when the pairing is made. | The agreed rule excepted a refresh and did not say what a refresh carries. A refresh has no share in either mode, so its mode can only be a statement about the pairing. Letting it change would leave two records of one pairing naming different modes. |
| 2 | **The modes a site runs apply to new pairings only.** | Section 11.4 says refreshes continue after a declared break. A site that turns hybrid mode off then must still refresh the pairings it made in it. A mutation that applies the list to refreshes is caught. |
| 3 | **`ComponentRequest` and `ComponentReply`**, 8 and 54 bytes, for a network component. An unused one expires after 600 seconds. | 6.2 said "a device asks a centre for one over TLS" and gave no bytes. The reply mirrors a site's. The lifetime is the just-in-time one. It is a number chosen by judgement and is listed as one. |
| 4 | **`SiteComponentReply` has a header.** | It was the only message without one. |
| 5 | **`Refused`**, a bare header. Not authenticated, carries no reason, changes no state. | 5.10 already requires generic failures, and 6.10 already treats a refusal as something a site cannot authenticate. The message adds nothing a silent drop would not, except that the sender need not wait. |
| 6 | **Header version 5.** | One existing message changed its bytes, and many inputs that were accepted are now refused. The same reasoning took the version from 3 to 4. |
| 7 | **A transfer uses one `enrol_id` at every centre.** | 6.7 said one for each centre and the payload holds one. An introducer's code already uses one `enrol_id` at every centre, so this adds no new link between a device's accounts. |
| 8 | **An identifier that 5.9 does not define is refused**, as a `kex_bit` and as a bit of `kex_alts`. | Both codecs refused an undefined `kex_bit` and accepted undefined `kex_alts` bits. One rule for both. The other choice, accept and treat as broken, lets the policy table add an identifier alone. It is open issue 18, for layer 5. |
| 9 | **Online keys default to `sig_alg` 3. Introducers stay at 2.** | A site signs once per first contact: about 100 ms of a core against about 5. The response grows from about 9 KB to about 18 KB, once per pairing. An introducer signs once per issue record on a phone, where nothing is measured, and every device fetches that signature. |
| 10 | **Signers use the hedged variant.** | FIPS 205, section 9.2: "The hedged variant is the default and should be used on platforms where side-channel attacks are a concern." The deterministic one "is available for platforms where a random bit generator is not available", and every Minicrypt platform has one (5.10). |
| 11 | **An issue record is for channel 1 or 2.** | The other two channels have no introducer to sign one. |
| 12 | **On the TLS path a site component has `hop` 3, a `kex_bit`, and `operator_level` zero.** On the relay path `hop` and `kex_bit` are the site's own statement and any listed value is accepted. | It is what the model sends. A tighter rule for the relay path would be new design about something the centre cannot check (open issue 12). |
| 13 | **`accepted` equals `n`**: a centre stores every entry of an issue record or refuses it. **Notices:** none defined, unknown ones ignored. **`site_state`:** empty until layer 5 defines it. | Three fields that had bytes and no meaning. Each now has the least meaning that lets two implementations agree. |

## Changes to the protocol

| Section | Change | Source |
| --- | --- | --- |
| 4.4, 7.5, 8.1, 8.4, 9.4 | The mode table: new pairing in hybrid mode, new pairing in symmetric-only mode, refresh. Both ends store the mode. | J, M, F 4 |
| 7.5 step 6 | The site refuses a request whose sealed `profile` differs from the one in its head | M, F 3 |
| 7.5 step 3 | Under profile T a request carries exactly one ticket | M, 4.2 |
| 12.1 | The list of what a decoder refuses is closed. A rule stated only in sections 4 to 9 is applied in processing. A field with no stated value takes any. | Both codecs, on reading the first version of this text |
| 5.9, 9.3, 12.1 | The set of key-exchange identifiers is closed | F 3.6, F 4 |
| 6.2, 12.4 | Network component request and reply | F 5.1 |
| 6.10, 12.5 | `SiteComponentReply` | F 5.3 |
| 12.2 | `Refused`, and which messages it answers | F 5.2 |
| 6.7 | One `enrol_id` for a transfer. A transfer payload has a zero `introducer_id`. | F 5.4, F 4 |
| 12.1 | Values for `hybrid_flag`, `close_old`, the observed fields, `subtype`, `path`, `hop`, `operator_level`, `kex_alts`, `count`. `sig_alg` 2 or 3 where an online key signs. Lists of centres strictly ascending. | F 2.1 to 2.6, F 3.7, F 3.16, F 4 |
| 12.1 | Fields that go together, in seven places | F 4 |
| 12.1 | A sealed part is at least its tag, and exactly its length where the plaintext is fixed | F 2.4 |
| 12.6 | Padding is required, to a multiple of 256, none on a multiple, 1 MiB after padding | F 3.5 |
| 12.6 | A refused response has an empty payload. A response is read with its request's `req_type`. | F 3.14 |
| 12.6 | Fetch key lengths. Issue: `n` seeds, signature length, `accepted`. | F 3.9, 3.11, 3.12 |
| 12.7 | `sealed_AR` is exactly 88 + 18 × count. A response is read knowing what its request asked. Entries of a record ascend. If `refresh_of` is zero so are `base` and `ar_hash`. | F 2.4, 3.13, F 4 |
| 12.8 | `seq` below 2^24. Payload lengths are exact. | F 4 |
| 5.5 | Hedged signing. Defaults for online keys and introducers. | FIPS, X, J |
| 12.2 | Version 5 | Follows from the above |

## Corrections to statements

| Section | Correction | Source |
| --- | --- | --- |
| 12.1 | Associated data is the head and does not cover the length prefix after it. Draft 0.4 said "length prefixes included", against 6.8, 7.5 and 8.2. | F 3.1 |
| 12.1 | "Each use states a maximum" was false for seven uses. The sentence now says that the enclosing structure is the limit. | F 3.17 |
| 6.6 | The ratcheted key has its own name, `CK_r`. `AK` is written out. Each tag's coverage has a byte count. | F 3.2, 3.3, 3.4 |
| 5.1 | Field widths in formulas are those of section 12 | F 3.15 |
| 6.1 | `subtype` is zero and `kex_bit` 255 where they do not apply | F 2.3, F 4 |
| 12.4 | A reader verifies `check` | F 3.8 |
| 12.6 | The three nested lengths of a fetched issue record are confirmed as written | F 3.10 |
| 7.1, 9.5 | `max_age` is `max_age_days` everywhere | F 6 |
| 7.4, 7.5 | `K_fc_rsp` is `K_fc_resp`, after its label | F 6 |
| 12.8 | `fc_hash(32)` in cancel records is `req_hash` | F 6 |
| 12.5 | `issued_at` in a site's component request is `sent_at` | F 6 |
| 2.2, 2.5, 2.7, 13.6, 14.1, 14.2 | What is established now includes the two codecs, and what they do not show | F 7, F 8 |

## Considered and not changed

- **The order of the policy fields** differs between the sealed part of a `FirstContact` and an assurance record. It is not an error, and a mutation guards each. Aligning them would change a structure for tidiness.
- **Maxima for `bytes<uN>` fields.** No numbers were invented. The enclosing structure is the limit.
- **Where ticket order is checked.** A decoder does not check that the tickets of a `FirstContact` ascend, are distinct or name this site. Step 3 of 7.5 does, and the refusal looks the same.
- **A ticket whose `expires_at` is before its `issued_at`.** The time check of step 4 refuses it or not, like any other ticket.
- **The status reply for a stuck activation.** Still layer 5.

## Found while doing it

1. **The mode rule emptied an attack test.** `test_ticket_presented_twice` forges requests that must reach the combiner. Its forgery named `mode` 1 with no share, so under the new rule the site refused it before the combiner ran. The test still passed. The mutation that drops the tickets from the pair context was no longer caught, and that is the only thing that showed it. The forgery now names `mode` 2.
2. **The sealed profile check matters more than the findings note said.** With the check removed, a device that asks under profile T with one centre and seals a policy naming F gets a pairing whose record says federated. The site's own steps in Draft 0.4 allow this. The model refused it only because of a line no test covered.
3. **A third line of the same kind.** The second codec's author could not find, in sections 6 to 9, the rule that a request under profile T carries one ticket. It is in 4.2 and nowhere in the steps. The model had it on a line that no test covered: removing the line left every test passing. It now has a test and a mutation. The matching line for profile F was redundant and is gone.
4. **The same mistake four times.** `kex_bit`, `mode`, the sealed profile, the ticket count under T: in each, the model and the text differed and nothing ran against the difference. Two were fields written with no rule. Two were rules with no text and no test.

## What running the new text showed

The text was written first. Then the Rust core and the Python codec were each brought to it by a separate author who was told not to look at the other, and to mark anything the text did not decide.

| Round | What came back | What was done |
| --- | --- | --- |
| 1 | The two agreed on every byte and every refusal at the first comparison. Each author separately listed the same eleven to fourteen places where the new text was silent or said two things. | The text was changed in each place. The largest change: 12.1 claimed section 12 held every rule a decoder could check from bytes, which was false in four places. It now gives a closed list. |
| 2 | Four more, from the second codec's author: a sentence that freed fields the layouts constrain, no stated place for a record's length limits, a rule cited from sections that do not state it, and a step said to compare what it does not. | The text was changed, and the third item led to finding 3 above. |
| 3 | One sentence about ticket life that disagreed with 7.3. No mark of anything unsaid is left in either codec. | Reworded. |

That the two agreed at once is weaker evidence than it looks. They started from programs that already agreed on Draft 0.4, and both authors were told to take the most literal reading where the text was silent. The lists of what was unsaid are the stronger result: two readers found the same holes separately.

## Results

| Check | Result |
| --- | --- |
| Model | 31 tests pass. 40 mutations and 4 fuzz-only variants, all caught. State exploration unchanged. |
| Rust core against the model | 162 derived values equal |
| Rust core against the Python codec | 155 cases over 33 structures equal byte for byte in both directions. 152 derivations equal. 392 inputs refused by both, 60 accepted by both, no difference. |
| Rust core | 42 tests pass. 110 mutations, all caught. Four of them swap two fields in a writer and its reader together, and only the comparison with the Python codec catches those. |
| Draft 0.5 text | Every cross-reference resolves. Every label used in a formula is in the list of 12.9. Every stated byte count is checked by both codecs. |

## What was not rerun

- **Tamarin.** Neither this machine nor `ryzen.local` has it. The symbolic theories are one per profile and mode, and `mode` was already in the pair context. The new rule only refuses requests. That is an argument that the proofs still stand, and nothing was run to check it.

## On another outside review

Before Draft 0.5 the answer was no: the findings were about what the text left unsaid, and settling them needed no reviewer. With Draft 0.5 written it is yes, for a narrow round.

- **What a reviewer can test that we cannot:** whether section 12 reads one way to a different reader. Both codecs had the same kind of author, and that is the stated limit of their agreement.
- **What else is new enough to attack:** the mode table, the two checks the text never had, the four new messages, and the signature default.
- **What is not worth a round yet:** layer 5, which is still prose.

A brief is drafted in `notes/review-request-5.md`. It has not been sent.
