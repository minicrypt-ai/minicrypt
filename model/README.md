# Minicrypt executable model

An executable model of layers 1 to 3. Draft 0.3 was written from it: where the draft and this code disagree on behaviour, treat that as a bug in the draft. It is a model, not an implementation, and it does not use the draft's wire formats.

After Draft 0.3 the model moved ahead of the text: changes from the third and fourth reviews, and the agreed rules for section 6.10. Draft 0.4 states every one of them. After Draft 0.5 it moved ahead again, following two fifth reviews: see "After the fifth reviews" below. Draft 0.6 states those. Draft 0.7 changes the combiner: `mc.combine` binds every input into every term, and `RULES["bound_combiner"]` off is the function of the earlier drafts.

## Run it

```
python3 explore.py          # exhaustive state-machine exploration, about a minute
python3 test_model.py       # end-to-end, negative and randomized adversarial tests, a few seconds
python3 test_l5.py          # layer 5, and what it changes in layers 1 to 4
python3 mutation_check.py   # re-introduces known bugs and confirms a test fails
python3 mutation_check_l5.py  # the same for layer 5
python3 sweep.py            # removes every refusal in mc.py and l5.py, one at a time, and confirms a test fails
```

Requires Python 3.11 or later and the `cryptography` package, version 42 or later.

## Files

| File | Contents |
| --- | --- |
| `mc.py` | The concrete model: primitives, combiner, activation, centre channel, site components and generations, tickets, first contact, sessions, advance, refresh |
| `l5.py` | Layer 5, a first version: manifest, policy table, snapshots and their tree, witnesses, site records, online key certificates, operator grants. See `notes/layer-5-design.md` |
| `explore.py` | Symbolic models of the centre channel and the pair-key state machine, explored exhaustively |
| `test_model.py` | Fifty-three tests, including 400 randomized schedules with loss, replay and delay |
| `test_l5.py` | Seventy-seven tests of layer 5. For each of the thirty-one rules of `RULES5`, one reproduces a fault before it shows it closed |
| `mutation_check_l5.py` | Two hundred and six deliberately re-introduced bugs in layer 5. A fault that fails only on its own signature is reported as broken, and the script exits 1 on any fault not caught |
| `adversary/` | The scripts of the adversarial passes against layer 5 (reviews 8, 11 and 12), with what each printed |
| `mutation_check.py` | One hundred and twenty-seven deliberately re-introduced bugs, four of them also run against the fuzz test alone |
| `sweep.py` | Finds every refusal in `mc.py` and `l5.py` by itself, removes each in turn, and reports any that no test notices |
| `probe_review3.py` | The probes used to assess the third review, kept runnable against the current model |
| `probe_review4.py` | The probes used to assess the fourth review, kept runnable against the current model |
| `probe_review5.py` | The same for the two fifth reviews |
| `probe_combiner.py` | Three schedules in which honest parties broke the condition of Draft 0.6's section 5.3, run under that combiner and under Draft 0.7's, which binds every input. See `notes/combiner-reduction.md` |
| `vectors.json` | Provisional derivation vectors |
| `trace_vectors.py` | Runs `mc.py` through layers 1 to 3 and writes every derived value, with its inputs, to `trace_vectors.json`. The Rust core recomputes each one |
| `wire.py` | A second codec for section 12, written from the text of Draft 0.4 alone and brought to Drafts 0.5, 0.6, 0.7 and 0.8 from their text alone. It has the layouts of layer 5 and none of its rules. It shares nothing with `mc.py`. Writes `wire_vectors.json`: structures, derivations, and inputs it refuses or accepts |
| `kex_vectors.py` | X25519 and ML-KEM-768 from OpenSSL, for the Rust core to match. Writes `kex_vectors.json`. Not repeatable: encapsulation draws randomness |
| `sig_vectors.py` | SLH-DSA from the `openssl` command, 3.5 or later, for the Rust core to match byte for byte: a key pair from a seed, a deterministic signature and a hedged one with given randomness, for each `sig_alg`. Writes `sig_vectors.json`. Repeatable: nothing is drawn |

## Results

| Check | Result |
| --- | --- |
| Centre channel, all orderings (211 states) | Invariant holds. No dead ends. |
| Draft 0.2 advance, as written | Fails in 3 to 4 steps. Reproduces the second review's bug B in both variants. |
| Draft 0.6 advance and refresh, with no cancel (1,544 states; 16,476 at larger bounds) | Invariant holds. The two sides can always resynchronise and clear a pending refresh. |
| Drafts 0.3 to 0.5: the same with a cancel record that the site never forgets (32,948 states; 1,945,224 at larger bounds) | Invariant holds. The site of those drafts did forget, after a time, and that is where the fault was. |
| Rejected: a pending refresh ended by the device's clock, with a margin (13,432 states) | Invariant holds, but it depends on the device's clock |
| Rejected: the same without the margin | Fails in 4 steps |
| An active single centre, as a complete man in the middle | The device rejects the response. With the site's signing key the same response is accepted. |
| The same centre once the key exchange is also broken | The device still rejects a response made for an altered request, because the signature covers the request hash |
| Concrete model, 53 tests | Pass |
| Layer 5, 82 tests | Pass. 228 of 228 mutations caught. |
| Randomized schedules, 400 runs | 1,288 site commits, 533 refreshes committed before the device knew, 185 first-contact responses lost, no dead pairing |
| Sealed objects audited for key and nonce reuse | Every test world is audited. None reused, apart from one test that reuses a key on purpose. |
| Combiner calls audited for the uniqueness rule | Every test world is audited. None violated. |
| Mutations | 132 of 132 caught, and all four fuzz-only variants |
| Sweep: each of the 259 refusals in `mc.py` and `l5.py` removed in turn | 257 make a test fail. 2 are allowed, each with a written reason. When the sweep was first run, 52 of 82 made no test fail. Seven of those were checks on the shape of a message, which the sweep now leaves to the codecs. |

The invariant for the pair key is: the site's key is always one of the keys the device holds or can derive, and the site is at most one generation ahead.

## Ahead of Draft 0.3

These follow the third review (`reviews/neon_2.md`, assessed in `notes/review-3-assessment.md`). Draft 0.4 has them.

1. **A pairing stores its effective policy, and a refresh may raise it and never lowers it.** The policy a refresh runs under is the stricter of the stored policy, the device's current policy and the site's published one. A refresh from profile T to F takes profile F's settings. A refresh from F to T is refused by the device and by the site. Draft 0.3 says a refresh uses the stored tolerance, which leaves a pairing raised to F with a tolerance of zero.
2. **The device builds the record it expects before it opens anything, and checks the signature before the key exchange.** It takes the site's policy from what the site publishes, not from the response. Section 7.5 has the opposite order.
3. **The site alone decides how long a cancelled refresh stays refused.** The cancel record carries the request hash and the generation, and no time. Draft 0.3 lets the device name the time, and a value in the past strands the pairing.

The device now also evaluates assurance for itself before it sends a request, as section 7.1 requires. The model did not do that before.

## After the fourth review

`reviews/neon_3.md`, assessed in `notes/review-4-assessment.md`. Each point below was reproduced first, then fixed, with a test and at least one mutation.

1. **The pair context names the tickets.** Draft 0.3 claims the first stage of the pair root meets the combiner's condition. It did not at the site: a ticket presented twice beside different companions made the site combine one contribution twice under one context. The context now carries a hash of the ticket bytes, so it fixes every contribution. No test had presented a ticket twice.
2. **The assurance record carries the whole effective policy.** It held only the profile and the tolerance, so two honest ends could store different minimum-centre, minimum-assurance or maximum-age settings. A device with an old copy of the site's policy is now refused. The stricter of two maximum ages is the smaller one that is not zero.
3. **The request hash under the signature is needed in hybrid mode too.** With the key exchange broken, it is what stops a device finishing on a response made for another request. The test now runs that attack.

A consequence of 2 that is not resolved: a device with an old copy of the site's policy sees a failed signature at first contact, because the signature covers the hash of the record it expected. It cannot tell that from a forgery. It should fetch the policy again and retry.

## After the fifth reviews

`notes/review-reponse-5-astra.md` and `notes/review-5-reply.md`, assessed in `notes/review-5-assessment.md`. Each point was reproduced first (`probe_review5.py`), then fixed, with a test and a mutation.

1. **There is no cancel record. A device gives up a refresh by advancing.** Both reviews found that a cancelled refresh could still commit: the site forgot a cancellation after 1,800 seconds, which was safe only if no ticket could be accepted later than that, and a centre decides a ticket's times. One review showed that checking a ticket's life is not enough, because a ticket can be dated ahead. An advance moves the site to the next generation, and a refresh commits only at the generation it names. That needs no list and no time. The device drops its pending key when the site proves which key it holds, as it already did. The state machine is a twentieth of the size.
2. **Both ends check that a ticket lives exactly 600 seconds**, and the device checks that its head names the centre and the site it asked. A ticket with a ten-year life kept a reply and two replay entries in a site's store for ten years.
3. **Both ends compare a ticket's policy version with the one they hold.** The draft required it. The model wrote a constant and read past it.
4. **A device checks an add response before it stores anything**: `tag2`, the record against what it sent, and the two claims against each other. It used to store the claim outside `tag2`. Three wrong seeds void a pending component in an add as in an activation.
5. **A centre listed as compromised counts for nothing.** The model had no such list. A record holds one time, so the rule is that a breach within 1,200 seconds of it counts: every ticket of the request was issued, and the request accepted, within that.
6. **A refresh leaves no stored reply and makes no signature**, as 8.4 says. The model built both.

**What the sweep found.** The reviewers were asked to find a fifth check that the model made with nothing behind it. They found several. `sweep.py` asks the same question of every refusal in `mc.py`: 52 of 82 could be removed with every test still passing. Among them were the device's check of `tag2`, a site's signature on a component request, and the check that a first-contact response names the request it answers. Each now has a test, or is gone:

- Seven were removed. Five were redundant: another check always refuses first. One of those was the rule that a refresh may not lower the profile, which holds without a line of its own, because the stored policy asks for two centres and a request under profile T has one. Two could not be reached at all.
- Seven were checks on the shape of a message. The codecs of section 12 own those.
- Two stay with a written reason, in `sweep.py`.
- The rest have tests. Most needed a centre that lies in one field and is honest in the rest, which the tests could not build before: `lying_ticket` and `raw_fc` in `test_model.py`.

**A renumbering emptied a mutation.** Record types were renumbered when the cancel records went. One mutation still compared a type with the old number 4, so its patched device did nothing at all. The mutation was reported caught, by a test that failed for that reason. Its fuzz-only twin was not caught, and that is how it was found.

## Section 6.10: site components, generations, epochs

Modelled first as Draft 0.3 states it, which reproduced four faults. The model now runs the rules agreed since (`mc.AGREED`), and `mc.DRAFT` switches back to the draft as written so that each fault can still be shown. Draft 0.4 states the agreed rules.

| Fault under the draft's rules | Found by | Agreed rule (`RULES` key) |
| --- | --- | --- |
| An activation request for a later component that straddles an hour boundary is refused. Resent unchanged, it is refused three times and the component is void. A site clock two seconds fast has the same effect near the boundary. | Review 3, B1 | `epoch_field`: the request names the site's epoch, the centre accepts its own or the next, and a refusal for the epoch does not count as a failed attempt |
| A component request over TLS whose reply is lost cannot be retried, and the unused component blocks every other request for that site, with no expiry. A replayed old request does the same. | Review 3, B3, and modelling | `fresh_requests`: the request is dated, labelled and single-use, a retry gets the same reply, and an unused component expires after an hour |
| If the response to a later component reaches the site after the change took effect, the site cannot compute its new key, because the old chain key it builds on has been deleted. The centre has moved on, so the site cannot add another component either. The association is dead. | Modelling | `mix_value`: the new chain is built from the component and a value derived from the chain key at the request's epoch. The site holds only that derived value, which opens no ticket and yields no other chain key, and it can finish however late the response is. Tested at 2, 3 and 50 hours. |

Rules that follow, most of them from the fourth review:

- **A site keeps every activation request it has sent, and resends all of them**, until one is answered. Once requests name an epoch, a site whose clock has moved on may build a new one. The centre may still accept an earlier one, and the site needs that request's bytes to use the response.
- **A site builds a new request only when its own clock has entered a later epoch**, and not at all once the centre must have dropped the component.
- **The centre keeps its latest activation response for a site until that site activates a later component.**
- **An unused component expires after an hour, whichever message looks at it next.** The stored reply that holds its secret goes with it, and with a component that is used or voided.
- **A retried component request is answered only over the key exchange the first attempt used**, and the site must report that key exchange truly when it activates.
- **Checks on an activation request run in a fixed order**: the tag, the observed values, the epoch, then the proof of the chain key. Only the first and last count as failed attempts.

**A site gives up on a stuck activation on the word of a snapshot.** By itself it cannot tell "never arrived" from "accepted, replies blocked", and giving up in the second case strands it. Layer 5 gives it the authenticated statement it lacked: the site's own entry in a snapshot dated after the component expired names the last activation the centre accepted (`l5.give_up_activation`, `test_what_a_site_gives_up_on`, `test_the_margin_for_giving_up`). It assumes the centre's activation service is honest about what it accepted.

Rejected: `keep_chain_base`, where the site keeps the old chain key itself until activation completes. It also recovers, but it holds a key that opens tickets for longer than the design intends.

Also found, with nothing modelled:

- **Nothing in Draft 0.7 says how an operator is authorised to fetch components for a site.** `l5.py` has a rule: a grant signed by the site's identity key for one account at one centre, presented in the centre channel. Tests written before it set up the list directly.
- **The site declares for itself whether a component was entered at a console or sent over SSH**, and the leg's level depends on it. The centre cannot check.
- **A site whose clock is slow refuses tickets for the new epoch** until its own clock reaches it. A few seconds each hour, and devices retry.
- **If the response to a later component is lost, the site cannot open new tickets at that centre** between the change taking effect and its retry succeeding. It retries automatically.
- **The centre must keep its response to an activation** until the site has it. The model keeps it indefinitely.
- **The scope of the proof on a later component was ambiguous** (review 3, B2). The model computes it over every byte before it.

What worked as written, and still does: a first component, an identical retry of an activation request, three wrong tags voiding a component, a later component taking effect two epochs on, tickets of the old generation accepted for 900 seconds after the change and no longer, an intercepted later component being useless without the site's chain key, and the levels of section 9.3.

What is tested about the new key and what is not: the tests show it cannot be rebuilt from the component alone or from the old chain alone. That is necessary for "secret if either input is secret", and it is not a proof of it. The argument is on paper, in `notes/section-6.10-findings.md`.

## What building it showed

1. **The hybrid input cannot protect the first-contact request.** The device does not have the site's key-exchange share until the response. The pair root is therefore built in two stages.
2. **A refresh cannot use the hybrid input.** The device must store its pending key before sending, and it could not compute that key without the site's reply.
3. **A site's reply must name the key, not only the generation.** A late advance acknowledgement arriving after a refresh committed would otherwise make the device adopt the wrong key.
4. **A pending refresh does not end by a clock.** A rule based on the device's clock passes the explorer only with a margin. Drafts 0.3 to 0.5 ended it by an explicit cancel. Draft 0.6 ends it by an advance (see "After the fifth reviews").
5. **A refresh must build the same assurance record on both sides.** The request carries the hash of the record the device expects, and the site compares before it commits.
6. **The combiner's uniqueness rule can be checked mechanically.**
7. **Every derivation can key HMAC with the secret**, so the symmetric core rests on one assumption about HMAC.
8. **A mutation that is not caught usually means a test is weaker than it looks.** The mutation "the signature is not checked" passed at first, because the attacker in the test stopped at the first check that failed. The test now carries the attack through, and the signature is shown to be the only thing that stops it.
9. **The explorer assumed a cancellation is never forgotten too early.** That is why it did not find the fault of the third review, nor the one of the fifth. An assumption written into a model is not checked by it. The cancel record is gone, and the assumption with it.

## What running section 12 showed about the model

Found on 28 November 2026, when the wire formats were first executed. Draft 0.5 has all three.

1. **The model wrote `kex_bit` with no rule for it.** It sent 1 with no hybrid input, against four statements in the draft, and its site accepted that. Fixed: `kex_bit_sent` and `kex_fields_ok`.
2. **The model wrote `mode` and never read it.** It sent 1 in symmetric-only mode. The draft had no rule. The rule agreed since: a new pairing in hybrid mode carries a share and one in symmetric-only mode does not, a refresh names the mode the pairing was made in, and a site refuses a new pairing in a mode it does not run. `mode_sent` and `mode_ok`.
3. **The model checked the sealed profile against the head, and nothing tested it.** Without the check a site records a federated pairing made through one centre. `sealed_profile_ok`, with a test and a mutation.
4. **The model refused several tickets under profile T, and nothing tested it.** The draft's step said only "the profile". `ticket_count_ok`, with a test and a mutation. The matching line for profile F was redundant: the effective policy's `min_centres` already refuses one ticket under F.
5. **A new rule can empty an older test.** The mode rule refused the forged requests of `test_ticket_presented_twice` before they reached the combiner. The test went on passing. Only the mutation check showed it. Rerun it after every change to a rule.

## What is not modelled

- Signatures are a keyed-MAC stand-in. SLH-DSA is not exercised.
- The hybrid input is X25519 only. ML-KEM is not included.
- Message layouts are simplified and are not the wire format.
- Introducers, and the messages of layer 5. The rest of layer 5 is a first version in `l5.py`. In `test_model.py` a site's verification key, its operators, its published policy, the policy version and the list of compromised centres are still set up directly.
- Closing an account: revocation, retirement, and the closing of an old account after a transfer.
- The request for a network component (section 6.2), and the expiry of an unused one.
- Introducer uploads and layer 4, beyond the evaluation function.
- Crashes in the middle of a transaction, and rollback of stored state. Each transaction is assumed atomic.
- Secrecy and authentication against an attacker. The model checks agreement, liveness and key hygiene. The Tamarin model in `../symbolic` covers first contact against an attacker.

## Known residual behaviour

An attacker who already holds the current pair key can forge a session acceptance under the next key and push the device one generation ahead of the site, which kills the pairing. That attacker could already impersonate the site, so this adds denial of service to a compromise that is worse.
