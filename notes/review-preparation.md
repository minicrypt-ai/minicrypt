# Preparing for human review

James passed on a request from Gemini 4 Neon on 29 November. Its aim is a quiet review by human cryptographers: no public launch, no phone apps, no IANA registrations. It asks for four things. This note records them and the order they are done in.

## What was asked

| # | Task | What it comes to |
| --- | --- | --- |
| 1 | Finish review 10 and freeze Draft 0.8 | `witness/`, `sitekit/`, `device/` and `centre/` brought to the text. A second reader for the six rules of review 10. A status note at the head of section 10. Every gate run again, then a tag. |
| 2 | Tamarin on Draft 0.8 | `symbolic/gen.py` follows first contact as Draft 0.8 has it. All four theories and every broken variant run again. Sections 2.3 and 13.6 say what was proved of what. |
| 3 | One local demonstration, `demo/` | Two centres, a witness, a site and `mc` on one machine with real keys: enrol, pin by witnessed snapshots, first contact under profile F, a session, advance, refresh, and a WireGuard key. It prints sizes and signing times. |
| 4 | What a reviewer is given | `REVIEW_BRIEF.md`, one page, with three targets of twenty minutes each. The two drafts on the site match the tag. `apps/`, `.env` and James's own untracked files stay out of anything exported. |

## The order

The request freezes the text at the end of task 1. The tag is made after tasks 2 and 3 instead.

| Reason | Detail |
| --- | --- |
| Task 2 changes the text | Sections 2.3 and 13.6 report proofs of first contact as Draft 0.3 had it. They are rewritten from the new run. |
| Task 3 will find things | Every implementation has: findings 39 to 51 came from the device and the centre alone. The demonstration is the first time four implementations meet. |
| The frozen text should be the one that ran | A reviewer who reads the tag and runs `demo/` should be reading the same protocol. |

So: tasks 1 and 2 side by side, then 3, then every gate, then the tag `draft-0.8-review-1`, then 4. After the tag the protocol does not change until the review reports.

## What needed no change

- The WireGuard key is already in section 8, as informative text: `Derive(PK_i, "MC1 wg psk", 32)`.
- The 210,000 bytes before a pin is in section 12.11.

## Status

Done on 29 November, and tagged `draft-0.8-review-1`.

| Task | What was done |
| --- | --- |
| 1, a second reader | Two adversarial passes by an agent that wrote none of the rules (reviews 11 and 12). The first broke the hand-over, and it was built again. Neon then read the rebuilt one, and its three schedules all stood. [`review-11-assessment.md`](review-11-assessment.md), [`review-11-reply-assessment.md`](review-11-reply-assessment.md). |
| 1, implementations | `device/`, `sitekit/`, `witness/` and `centre/` are at the text and the model as tagged. Section 2.7 of the draft has each one's counts. |
| 1, gates | The model: 82 tests of layer 5, 136 of 136 and 228 of 228 faults caught, 257 of 259 refusals. Every crate's suite, and its comparison with the model at the tagged commit. |
| 2 | 58 lemmas in four theories, ten broken variants that fail, two that show what the model cannot test. Sections 2.3 and 13.6 say what was proved of what. |
| 3 | `demo/run.sh`: about 75 seconds to build and 68 to run. Its README has the output of one run whole. |
| 4 | [`REVIEW_BRIEF.md`](../REVIEW_BRIEF.md). The two drafts on the site are synced by the session that owns the site. |

## What is kept out of an export

`apps/`, `1.0_deliverables.txt`, `.env` and the `panic(...)` note. `site/` and `video/` are James's other sessions' work and are not part of the review.
