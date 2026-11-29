# Minicrypt: path to publication

Written 27 November 2026, after Draft 0.3. The goal is to publish the specification for review, then follow quickly with a running demonstration.

## Status, 28 November 2026

| Item | State |
| --- | --- |
| 1. Symbolic analysis | **First contact done.** Proved in Tamarin for one and two centres, symmetric-only and hybrid: 54 lemmas, all verified. Five deliberately broken variants are caught. See `symbolic/README.md`. Still to model: layer 1 (activation and the centre channel), layer 3 (sessions, advance, refresh, cancel), and one theory in which a site accepts every profile and mode at once. |
| 2. Rust core | **Gate met, 28 November.** Primitives, combiner, derivations and every structure of section 12, in `core/`. Now at Draft 0.8, with the layouts of layer 5. 158 derived values match the Python model. 238 structure cases match a second codec written from the text alone, byte for byte, and the two refuse the same 913 inputs. 423 mutations caught. The key exchange and the SLH-DSA signatures equal OpenSSL's. No state machines yet. See `notes/rust-core.md`. |
| Section 12 | **Executed, and rewritten in Draft 0.5.** No byte count was wrong. Draft 0.4 left about forty things unsaid, six of which two readers decided differently. See `notes/section-12-findings.md`. |
| Draft 0.5 | **Written, 28 November.** It decides every item of the findings, ties the mode to the hybrid input, adds four small messages, and takes the header to version 5. Both codecs were brought to it separately and agree. Four checks the model made or should have made had no rule in the text or no test: all four now have both. See `notes/draft-0.5-changes.md`. |
| Review 5 and Draft 0.6 | **Written, 28 November.** Two outside reviews of Draft 0.5, assessed in `notes/review-5-assessment.md`. Draft 0.6 removes the cancel record, states eleven checks the text or the model lacked, opens the key-exchange identifiers that records may name, and takes the header to version 6. `model/sweep.py` now removes every refusal in the model in turn: 52 of 82 had no test, and all but two now do. `notes/draft-0.6-changes.md` lists every change, and James confirmed the eight design decisions in its first table. |
| HTTP binding | **Written, 28 November**: `drafts/Minicrypt over HTTP (Draft 0.1).md`, the integration profile section 8.6 of the draft leaves open. One URL for each party, one message in each body. Not yet run: the Phase 2 demonstration is its first implementation. It lists three things for the next draft of the specification. |
| Combiner reduction | **Written, 28 November**: `notes/combiner-reduction.md`. Proved from A1 where the condition of section 5.3 holds. Three uses do not meet the condition against an active attacker, each reproduced in the model. The reviewer confirmed the three schedules and the proof. **Draft 0.7 adopts a combiner that binds its inputs**, with the proof as its section 13.7, and the model, both codecs and the Rust core are at it: `notes/draft-0.7-changes.md`. |
| Layer 5 | **Modelled, reviewed five times and repaired, 29 November.** `model/l5.py`, 58 tests. The fifth review was neon's of Draft 0.8: `notes/review-10-assessment.md`. The two reviews found three faults that broke what it was for, each with every witness honest. All are reproduced and closed, with four more found while closing them. `notes/layer-5-design.md` is the design, `notes/review-7-assessment.md` the account. **In the text since Draft 0.8, 29 November**: section 10, with layouts in 12.10 and 12.11, and `notes/draft-0.8-changes.md`. The codecs are not at Draft 0.8 yet. The third review was an adversarial run against the model: `notes/review-8-assessment.md`. The fourth was neon's reading of that round's repairs: `notes/review-9-assessment.md`. Next: Draft 0.8. |
| Elixir binding | **Done, 28 November.** `bindings/elixir/`: the Rust core as a NIF. 115 faults put back, all caught. |
| Demonstration | **Started, 28 November**: the device's state machine in Rust with a command-line client (`device/`), key centre 1 in Phoenix with its registration web site (`centre/`), and the iOS and Android apps (`apps/`). Profile T, Draft 0.7, over the HTTP binding. See `HANDOFF.md` section 1 for what has run. |
| 3. Unverified claims | **Begun.** SLH-DSA and the key exchange timed on two desktop processors: signing takes about 100 ms with `sig_alg` 2 and about 5 ms with `sig_alg` 3. No phone yet. The Rust core's SLH-DSA equals OpenSSL 4.1's byte for byte: key pairs, deterministic signatures and hedged ones (`model/sig_vectors.py`). TLS pre-shared key support was checked in November 2026 (section 8.6 of the draft). Not started: the RFC references, and the storage guarantees. |
| 4. Prior art and patents | Not started |
| Review 3 of Draft 0.3 | Assessed in `notes/review-3-assessment.md`. All points accepted. The Python model now has the fixes, each with a test. No change made to the draft yet. |
| Section 6.10 | Modelled. Four faults reproduced under the draft's rules, one of them fatal to a site's association. Three changes agreed and now the model's default, including a new way of mixing in a later component. See `notes/section-6.10-findings.md`. An outside review is requested in `notes/review-request-4.md`. |
| Draft 0.4 | **Written, 28 November.** It writes in what reviews 3 and 4, the model of section 6.10 and the symbolic analysis settled. `notes/draft-0.4-changes.md` lists every change, and the few the list did not foresee. The model and the text agree again, except section 12, which no code uses yet. |
| Review 4 (site key changes, symbolic model) | Assessed in `notes/review-4-assessment.md`. Every point checked was correct, including a flaw in the draft's own security argument. Six of seven changes are in the model, each with a test and a mutation. The seventh, a status reply so that a site can give up safely, waits for layer 5. |

Carried to Draft 0.4, in addition to the list in the review assessment. All five are now in the text:

- **Section 4.2, symmetric-only column.** "Can impersonate either side" needs a qualifier. The proof shows a device never finishes a first contact that the pinned site did not commit, in every mode, unless the site's signing key is taken. A single centre in symmetric-only mode learns the key and can then impersonate either side inside sessions. It cannot stand in for the site at first contact.
- **Section 7.5.** Say why the signature covers the request hash. Without it, in symmetric-only mode, one compromised centre makes a device finish on a response the site made for a different request. The prover finds this.
- **Settled by review 4.** The request hash under the signature is needed in hybrid mode too: it is what keeps a device and a site in agreement once the key exchange is broken.
- **Section 7.4.** The claim that the first stage of the pair root meets the combiner's condition is false at the site. The pair context needs a hash of the ticket bytes.
- **Section 9.4.** The assurance record must carry the whole effective policy, or the two ends can hold different ones.

## Priorities after review 4

The fourth reviewer's advice, which is accepted: layers 1 to 3 are at diminishing returns for another round of changes to the specification alone. The larger unknowns are now elsewhere.

In order:

1. **Draft 0.4.** Done. The model was well ahead of the text. The draft writes in what reviews 3 and 4 and section 6.10 settled, and nothing else.
2. **The Rust core.** Encoders and decoders for section 12, checked against vectors from the Python model. It tests the one part of the draft nothing has executed.
3. **Layer 5.** Witnessed snapshots, how a site's policy and keys are distributed, how an operator is authorised for a site, and the status reply a site needs before it can give up on an activation. Profile F does not exist without it. **A first version runs in the model, 28 November: `notes/layer-5-design.md`.** It is not in the draft yet, and introducers are not modelled.
4. **Measurements.** Hash-based signing time on phones and servers. What iOS, Android and the server's database do on rollback.
5. **Human review** of the combiner, with the ticket hash in the context, and of how layers 1 to 3 compose.

Moved down: one Tamarin theory in which a site accepts every profile and mode. The reviewer's argument that mixing them gives no attack on first contact is convincing, though it is not a proof.

## Rule

Nothing is published that has not been executed. The bugs in Drafts 0.1 and 0.2 clustered in the parts nobody had run. Section 12 (wire formats) is in that position now: the Python model does not use it. Draft 0.4 changes five structures there, and none of those changes has been executed either.

## Phase 1: before the specification is public

Items 1 to 4 run in parallel. Item 2 is where the implementation starts.

| # | Work | Gate | Can it change the design? |
| --- | --- | --- | --- |
| 1 | Symbolic analysis of layers 1 to 3 against an active attacker, including a compromised centre. Properties: pair-key secrecy, authentication in both directions, downgrade resistance. | No attack found, or each attack fixed and the fix re-analysed | Yes, sections 6 to 8 |
| 2 | Core library in Rust: primitives, combiner, derivations, and encoders and decoders for every structure in section 12 | Derivation vectors match the Python model. Every structure round-trips. Malformed inputs are rejected as 12.1 requires. | Yes, section 12 |
| 3 | Check every unverified claim: TLS 1.3 external pre-shared key support on Apple, Android, Erlang and Rust stacks; every RFC reference; hash-based signature sizes, and signing times measured on a phone and a server | Each claim in the draft has a source or a measurement | Possibly the TLS adapter and the signature policy |
| 4 | Prior art and patents: a written comparison with DSKE, Kerberos, 3GPP GBA and Arqit, and a patent lawyer's view on DSKE | James decides whether and how to proceed | Possibly the federation design |
| 5 | Draft 0.4, only if items 1 to 4 force changes | Model, analysis and library all agree with the text | |
| 6 | A two-page explainer that answers "why not post-quantum cryptography alone?" in its first paragraph. Repository basics: licence, security contact, a do-not-use notice, a check for name collisions. | | |
| 7 | Private review by three or four people | Their findings are fixed or listed as open issues | Yes |
| 8 | Public post | | |

What is published at step 8: the specification, the Python model, the symbolic model, the Rust core library and its test vectors.

## Phase 2: demonstration, soon after

The smallest thing that shows the system working end to end:

- One centre, in Elixir and Phoenix.
- One demonstration site.
- A command-line client built on the Rust core.
- Trusted-intermediary profile, hybrid mode, sealed sessions.
- A second centre run by the same operator, to show the mechanics of federation. It is labelled as a demonstration: two centres with one operator are not independent, and without Layer 5 this does not meet the federated profile.

Why this cut:

- The trusted-intermediary profile does not need Layer 5 (section 10.6 of the draft).
- A command-line client avoids two native apps being the longest task. The first audience will run one.
- The Rust core from Phase 1 is reused unchanged, and later by the apps.

What it cannot show: delivery of a seed by QR code, which needs a phone, and protection against a centre that lies, which needs independent operators and Layer 5.

## Phase 3: outline only

- Layer 5 designed in detail, starting with witnessed snapshots.
- Native iOS and Android apps on the Rust core.
- A second, independent centre operator.
- Review by a human cryptographer.
- Adapters: WireGuard pre-shared key, and TLS 1.3 external pre-shared key if item 3 shows platform support.

## Decisions that are James's

- Whether a command-line client is acceptable as the first client, with the native apps after it.
- The licence.
- Whether to take legal advice on DSKE before publishing or after private review.
- Who the private reviewers are.

## Where things are

- `drafts/` holds Drafts 0.1 to 0.4.
- `model/` holds the Python model.
- `notes/draft-0.3-decisions.md` records what was agreed for 0.3.
- `notes/review-3-assessment.md` assesses the third review.
- `notes/section-6.10-findings.md` records what modelling section 6.10 found.
- `notes/review-request-4.md` is a brief for an outside reviewer.
- `notes/review-4-assessment.md` assesses the reply to it.
- `notes/draft-0.4-changes.md` lists every change Draft 0.4 has to make, by section.
- `symbolic/` holds the Tamarin model of first contact, its results and its limits.
- `reviews/` holds outside reviews.
