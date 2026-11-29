# What neon's reply on the rebuilt hand-over came to

Written 29 November 2026. The reply is [`review-11-reply-neon.md`](review-11-reply-neon.md), to the request in [`review-request-11.md`](review-request-11.md). It read the draft as it stood after `388ae4c`.

Each of its three schedules was run against the model before anything was changed. All three ran as it said. Each is now a test that shows the fault with a rule off, and each rule has its mutations.

## The three schedules

| | What it found | Run against the model | What was done |
| --- | --- | --- | --- |
| 1 | What a witness settled by its own signature outlived a manifest. Five honest witnesses, four a quorum: three signed a call, two held the owner's objection. A manifest named four of the five, three a quorum, and the change was witnessed ten seconds into it. | As it said: 3 signatures on the call, 3 on the change, witnessed. | Rule `settled_ends`: a new manifest ends what a witness's own signature settled. A call that a quorum signed is still taken over at the start. `shrunk_roster`, `test_a_smaller_roster_counts_for_itself`. |
| 2 | A witness held an objection under a first date. The centre honoured it while the witness was away, the same key was asked for again under a second date, served, and called by a quorum. The witness came back and refused every snapshot from then on. | As it said: 2 signatures on the change and on the snapshot after, with three honest witnesses reachable. | Rule `called_key`: a quorum's call for a key ends every objection the witness holds to that key for that site. `honoured_objection`, `test_an_objection_the_centre_honoured`. |
| 3 | Anybody could send a witness a catch-up, and each ended its counts. Sent to two witnesses before each call, it kept an honest centre announcing again for good. | As it said: 2 signatures on each call, over two cycles. | Rule `operators_word`: a witness takes one catch-up for one centre for each word of its operator. The text's SHOULD is a MUST. `raced_catch_ups`, `test_a_catch_up_is_at_the_operator_s_word`. |

On the second, the repair is a little wider than the one proposed. The reply would drop an objection to the same key under an earlier date. The model drops one under any date. A date later than the one called can only belong to an announcement that the centre made and then replaced, and the owner objects to each announcement it reads in any case.

On the first, we had asked the question ourselves (A2 of the request) and had held that it was within S1 as stated. It was within the words and against the purpose: the owner's objection had reached enough witnesses, and no witness of the new roster served the announcement for a day. What the change costs is one snapshot: after a manifest, a call that had no quorum is answered by nobody, and the centre announces again as it would have.

## A fourth rule

The reply's caveat to question 8 was a fault too. A centre publishes at least once an hour and may publish far more often. One that gave up on a call in its next snapshot, fifteen seconds later, announced again before a witness had answered, and did so again a week later. Rule `standing_call`: a centre gives up only in a snapshot dated 3,600 seconds or more after the call. `quick_centre`, `test_a_call_stands_for_an_hour`.

## The questions

| | Its answer | Ours |
| --- | --- | --- |
| 1, S1 against a quorum's call | Holds, once the first schedule is closed | Agreed |
| 2, S1 across manifests | Does not hold as intended | Agreed, and repaired |
| 3, L1 against re-dating | Two faults | Both repaired |
| 4, the limit | Keep the governance rule | Kept. 10.10 now says a roster signs the newest snapshot again as soon as it has started, so the rule is met in seconds. |
| 5, an objection to the key alone | No: keep key and date | Kept |
| 8, one snapshot's patience | Right for an hourly centre | Kept, and stated as an hour (above) |
| 9, removing the seal-carrying mechanism | Remove all of it, and keep four things | To be done after the review revision is tagged. The four are kept: the bound of 32,767, `owned_objection`, the second part of a seal with its lists refused, and the fault tests it lists. |

## The text

Every place it named where an implementer had to guess is now said.

| Its item | Where | What the text now says |
| --- | --- | --- |
| 6.1, 7 | 10.5, rule 14 | The time compared with an announcement's date is the snapshot's, whatever the witness's clock |
| 6.2 | 10.5, signing again | Asked once more under the same manifest, a witness gives the same signature and asks nothing again. It reads its own copy of the registry. |
| 6.3 | 12.11 | A call that is taken over comes with its leaves, whether it is the base or an ancestor. One that comes without settles nothing, and the start is not refused. |
| 6.4 | 10.5, catching up | The snapshot is numbered above the witness's own last. A witness whose own last is the newest starts at the centre's next. |
| 6.5 | 10.5, 10.6 | Closed by `settled_ends` |
| 6.6 | 10.7 | "every witness of the manifest it holds" |
| 6.7 | 10.7 | A request's dates go with its announcement |
| 6.8 | 10.6, item 2 | A witness that is shown the centre's signature on both heads starts nothing |
| 7.1 | 10.7, a new manifest | "a date later than its clock", "at or before its clock", and a call "dated later than the date" |
| 8 | 10.7 | A call stands for 3,600 seconds |

The reply's item 6.9 asked for rule 13 to be made clear once the second schedule was closed. 10.5 now says what a quorum's call ends, and why.

## What the implementations owe

- `witness/`: the three rules, and nothing of the fourth.
- `centre/`: `standing_call`, the roster it asks, and the dates of a request.
- `sitekit/` and `device/`: nothing.

## Neon's read of the four rules, after the tag

[`review-11-reply-neon-2.md`](review-11-reply-neon-2.md), 29 November. Neon read commit `2ef0fe6` and found all four rules sound. Nothing in the model or the text changes, and the tag `draft-0.8-review-1` stands.

**The sentence in 13.6.** The tagged draft says of these four rules that they "have been read by nobody but their author". That was so at the tag and is no longer. The tagged text is left as it is, and the next draft drops the sentence.

**The one note, run.** A witness is far behind and its operator has given the word. Anybody who holds an older witnessed snapshot can send the catch-up first.

| Step | The model |
| --- | --- |
| The witness holds snapshot 1. The newest is 6. The word is given. | |
| Somebody sends a catch-up to snapshot 2 | Taken. The witness holds 2, and the word is spent. |
| The centre sends a catch-up to snapshot 6 | Refused: "the operator of this witness has not said it may catch up" |
| The operator gives the word again, and the centre sends it again | Taken. The witness holds 6. |

It costs the operator a second word and nothing else: no count is ended that the first catch-up had not ended, and no objection is lost. Neon calls it operational, and that is right. Two things follow, neither for this draft:

- **For an operator.** Give the word and send the catch-up from the same place, as `minicrypt-witness catch-up --state FILE --centre N` followed at once by the request, or keep catch-up requests off the public address.
- **For the next draft.** The word could name the least snapshot it is for: "catch up to snapshot N or later". A catch-up short of N would then be refused and spend nothing. Not modelled.

