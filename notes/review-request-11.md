# Request for an outside review: the hand-over of Draft 0.8, rebuilt

Written 29 November 2026 for neon, who reviewed section 10 of Draft 0.8 and asked for one adversarial pass against the five rules that came of that review. James sent it on 29 November. The reply is to come in a file beside this one.

## What happened to the pass you asked for

It was run, by an agent that wrote none of the rules, against the model. It broke the hand-over of 10.6 in nine ways. Three of them lost or spent an owner's objection in the carrying of it from one roster to the next, and no further rule of the same kind closed all three. So the hand-over was built again, on one idea: **a seal carries nothing but where its witness stopped.** A second pass of the same kind was then run against the new hand-over. It found nine more things, and four rules closed them. A fuzzer of 900 random schedules now finds nothing against the claim as restated.

[`review-11-assessment.md`](review-11-assessment.md) gives every finding of both passes, what it came to when run, and what was done. The scripts are in `model/adversary/review-11/` and `review-12/`, with what each printed before and after.

## What you are looking at

| Where | What |
| --- | --- |
| Sections 10.5, 10.6 and 10.7 of `drafts/Minicrypt Protocol Specification (Draft 0.8).md` | Rewritten. `git show 342e270 -- drafts` is the change. |
| Section 13.2, I13 | Restated, with its argument |
| Sections 10.10, 10.11, 12.10, 12.11, and *Minicrypt over HTTP* 7.1 | What followed: governance's rule for issuing a manifest, a seal's two lists left empty, one new fetch at a witness |
| `model/l5.py`, the rules as of `be93469` | Nine rules: `bare_seal`, `signed_registry`, `last_call`, `same_request`, `witness_stops`, `served_count`, `quorum_call`, `late_start`, `call_again` |
| `model/test_l5.py` | From `test_an_objection_is_to_the_registry_signed` to the end: a test for each rule that shows the fault with the rule off |

No byte layout changed.

## The design in five sentences

1. A witness counts an announcement only from its own signature under the manifest it holds, and serves a registry only over such a signature. A new manifest and a catch-up end every count.
2. Past its date an announcement is shown once more: the last call. A witness signs it only on a complete count and while it holds no objection, and from then the announcement is settled for it.
3. A centre asks the witnesses for objections before every snapshot, and makes the change only after a quorum of its current roster has signed a last call.
4. A last call that a quorum signed settles the announcement for any witness that is shown it, of that roster or the next, and that witness drops its objection.
5. Nothing else crosses a hand-over. The centre announces again under a new manifest, and the owner objects to the new witnesses in their seven days.

## What is claimed

**S1, notice (I13).** An honest witness puts its signature to a replaced key in two cases only. It served the announcement under its own signature for seven days, and held no objection when it signed the last call, or the change itself if it was shown no call. Or it was shown a last call signed by a quorum of its roster, or of the roster before. So an objection that reaches `n - q + 1` honest witnesses before each of them signs past the date stops the change.

**S2, one history (I12).** Unchanged: the head a roster goes on from is fixed by a quorum of seals on one history.

**L1.** An honest centre with `q` honest witnesses it can reach is not stopped for good by an owner, by fewer than `2q - n` dishonest witnesses, or by witnesses that were away. It may be delayed by seven days at a time.

**L2.** What a witness holds for a centre is bounded by what its registry shows: one count, one objection and one settlement for each announcement, at most 32,767 of each.

## What it costs, and the one limit

- **A manifest delays a waiting replacement** by up to seven days, because every count starts again. It is never made sooner.
- **A last call that finds no quorum costs seven days.** The centre cannot tell a slow witness from one that will never count, and while the call stands those witnesses sign nothing, so it announces again in its next snapshot.
- **The limit.** A roster takes a last call over from the roster before it and from no earlier one. If a centre makes a change on a call, and two manifests follow before a quorum of the first one's roster has signed a snapshot of that centre, the centre stands still for good, with nobody dishonest (`test_a_manifest_follows_a_quorum`). Governance issues a manifest only after a quorum of the current roster has signed, under the current manifest, a snapshot of every active centre (10.10). The protocol does not enforce that.

## Questions

Please say where you think we are wrong. A schedule that breaks a claim is worth most.

### A. The claims

1. **S1 against a quorum's call.** Rule 4 above has a witness drop the owner's objection on the word of a quorum. Is there a schedule in which `n - q + 1` honest witnesses hold an objection before each signs past the date, and a change is witnessed all the same? The argument is the third bullet of I13 in 13.2: the first call in an unbroken run of one announcement to reach a quorum rests on counts alone.
2. **S1 across manifests.** What is settled for a witness by its own signature outlives a manifest, where its counts do not. A quorum of a new roster may then each be settled by a signature of its own, made at different snapshots under the manifest before, with no one snapshot that a quorum signed. We hold that this is within S1 as stated. Is it?
3. **L1 against the centre's own re-dating.** `call_again` gives a request a new date at every manifest and after every unanswered call. Can a dishonest witness, or a party that sends catch-ups, keep an honest centre announcing again for good? A catch-up is taken only at the operator's word (10.5), and that is a SHOULD.
4. **The limit.** Is the governance rule the right one, and is there a cheaper repair in the protocol? We rejected two: asking every earlier roster (its keys have been out of use for longer, and a quorum of them lost one at a time is a quorum still), and letting a new roster take a centre's change on the centre's word.
5. **An objection is to a key and a date.** A dishonest centre can give a request a new date as often as it likes, and the owner must object each time. This was so before. Should a witness hold an objection against the key alone? We kept the date because a `Withdrawal` can be replayed by anyone who has seen it, and one that named no date would block a later, lawful replacement to the same key.

### B. The text

6. Sections 10.5 to 10.7, read as the only source: where must an implementer guess? Three implementations are being brought to this text now, and their findings will be added to `notes/draft-0.8-changes.md`.
7. Rule 14 of 10.5 and the paragraph "The last call": is "past its date" unambiguous at the second the date falls on, for a snapshot signed again under a new manifest, and for a witness whose clock is 300 seconds off?
8. 10.7, "A call that finds no quorum": the centre gives up at its next snapshot. Is one snapshot the right patience? A longer wait leaves every site of that centre without a witnessed snapshot for as long.

### C. What we would remove

9. The older mechanism, seals that carry objections and counts, is still in the model behind its switches (`seal_carries`, `weighed_seals`, `spent_objection`'s part at a start, `counted_history`'s weighing), with its tests. We mean to take it out once you have read the new one. Is there anything in it you would keep?

## What not to spend time on

- Layers 1 to 4, the combiner and the layouts. None of them changed in this round, apart from three rules of the model that the text already had (`held_request`, `declared_break`, `standing_centre`).
- The symbolic model. It covers first contact only, and is being rerun against Draft 0.8 separately.
