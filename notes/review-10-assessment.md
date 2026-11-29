# Review 10, neon on Draft 0.8: assessment

Review: [`review-10-reply-neon.md`](review-10-reply-neon.md), by neon, in answer to [`review-request-10.md`](review-request-10.md). It reads section 10 of Draft 0.8 as the only source, the five rules that came of review 9, the layouts of 12.10 and 12.11, the claims of 13.2 and 13.6, and four decisions of policy. Assessed 29 November 2026, against the model at commit `6ef01ae`.

Each schedule was run first, as a script against the committed model. Then the model was changed, each design fault behind a switch, so that a test shows the fault with the rule off and closed with the rule on, with a re-introduced bug for each change. Then the text. This note says what the review claimed, what each claim came to when run, and what was done.

## Summary

The review answers fourteen questions and four decisions. Six of its findings are schedules that fail against the model. Five were run again here and all five reproduce. The sixth, on A11, is a statement about an assumption and was not run again. Three questions it answers "no fault", and those stand. The rest are places where the text left a reader without a rule, and each now has one. The serious ones:

1. **A witness could be filled with objections, and then could not seal** (question 4). It kept every `Withdrawal` with a good signature, for good, and carried them all to the next roster. A `Withdrawal` carries the key that signed it, so anybody can make one. One past 65,535 and the count of a seal could not say it.
2. **One dishonest witness stopped an honest centre for good by arriving first** (question 3A). A witness took the first `WitnessStart` it was sent and ignored the rest. Two of four new witnesses were started from a registry older than a lawful change of key, and refused that change ever after: 2 signatures on the next snapshot, and 2 a hundred days on.
3. **A key kept from a breach passed as renewed, with every clock right** (question 2B). A site kept one time for a centre, and a second request moved it. The reply to the first, held up, was then taken as asked for an hour later than it was. The thief paired at level 3.
4. **One seal with a made-up head stopped every new witness** (question 6, item 3).

Seven things in this note go further than the review, or differ from it. James should look at these first.

1. **Filling a witness needs no dishonest witness.** Not in the review. A site's owner sent seventy objections of its own to one witness, each naming another date, and the witness kept seventy. Any registered site could do it.
2. **A centre that gave way one snapshot late stopped itself for good.** Not in the review. Every witness holds the owner's objection. The centre publishes once more with the announcement still shown, which nobody signs, and then drops it. No witness could pass the unsigned snapshot on the way to the next: 0 signatures on each of the next three. Section 10.11 said such a witness "has to catch up", and there was no quorum to catch up to. A witness now holds an objection against the change alone on a step it does not sign (`passed_over`).
3. **The review's repair for the made-up head is not enough alone.** It asks for a quorum of seals that agree. A dishonest witness can build a snapshot on top of the real head and seal that. Every honest seal lies under it, so it is the newest head of a set that agrees, and nothing the centre signs would ever descend from it. The head a roster goes on from must be one the centre signed. Where no key the witness holds can show that, `2q - n` seals at it or after it stand in.
4. **A centre that signed two histories is still stopped.** An uncounted seal that names a snapshot the centre is shown to have signed, under a number its history gives to another, is the proof of 10.3, and nothing starts.
5. **A notice lost by a lifted start is stated as a limit, and not repaired** (question 3B). One dishonest witness can delay a change by up to seven days. It never hastens one. A repair exists: fix an announcement's date at exactly seven days after the snapshot that first shows it, so that a key and a date name one unbroken announcement. It takes from a centre the freedom to give longer notice, and it was tried and withdrawn in this round.
6. **A11 is restated around true time, at 150 seconds.** The review offers two repairs: bound the asker against governance's clock, or widen the allowances to 600 seconds. Every comparison of two clocks in the protocol allows 300. So every honest clock is assumed within 150 seconds of true time, and any two then differ by at most 300. Nothing in the protocol changes.
7. **No decoder changes.** The review asks that a seal with a zero number and a non-zero hash be malformed, and that three inputs of question 10 be settled. Such a seal lies on no history and is not counted. Both codecs already take all three inputs, and the text now says so.

Counts after the work: 58 tests of layer 5 and 53 of layers 1 to 4. 126 and 136 re-introduced bugs, all caught. 240 refusals removed in turn: 238 make a test fail, 2 are allowed for a written reason, none uncaught. The explorer and `vectors.json` are unchanged.

## The four decisions

| Decision | The review | Done |
| --- | --- | --- |
| ML-KEM-512 in TLS earns no credit | Agrees | Nothing |
| The link that names a centre | Agrees, with three guards at the device | The three guards are in *Minicrypt over HTTP* 7.3 |
| A centre may suspend a site | Agrees, with two sentences | Both are in 10.7: a replacement that falls due leaves the entry suspended, and a suspended site still gives up an activation |
| How long a centre keeps snapshots | Seven days with leaves, and the headers for good | 10.5, "What a centre keeps": every snapshot and its signatures for good, leaves for seven days and from the newest witnessed snapshot onward. `test_what_a_centre_keeps` runs a witness twelve days away and a hand-over on what is kept. |

James approved the last on 29 November, and agreed to A11 at 150 seconds. The review also asks for leaves back to the start of the current roster. The newest witnessed snapshot is enough: a new roster starts no further back than that.

## The five rules (questions 1 to 5)

| Question | The review | Verdict | Done |
| --- | --- | --- | --- |
| 1 | A new witness never counts from before an honest witness showed the announcement. No assumption bounds witness clocks. | Both right | A11 covers every honest clock |
| 2A | A11 bounds the asker against the centre, and the rule compares with governance | Right, on reading. Not run again: the model's clocks are offsets from true time, and the review's schedule sets one 600 seconds off. | A11 restated |
| 2B, TLS | A second request overwrites the time of the first | Right. `overtaken`: level 3 with the rule off. | `asked_request` in `mc.py`. The time is kept with each request. |
| 2B, relay | A request sent again is answered with the response to the first, and nothing says which time the device names | Right. `overtaken(operator=True)`: level 3 with the rule off. | The model's device keeps the time it first built the request. 6.10 says so. |
| 2B, the default | A model caller that names no time on the relay path gets the present | A convenience of the tests, kept | The docstring says so |
| 3A | A raced `WitnessStart` | Right. `raced_start`: 2 and 2. | `start_again`: a witness that has signed nothing for the centre under its manifest takes a later start, and only moves on |
| 3B | A lifted start drops a notice | Right: 5.997 days | A limit, in 10.6 |
| 4 | Junk in a seal, and the count | Right. `flooded`: 50 kept from one seal, 70 from one owner. | `spent_objection`, below |
| 5 | A catch-up cannot hasten a change | Right | Nothing |

**What `spent_objection` does.** An objection has force against one announcement. So:

- A witness takes an objection directly only if the registry it holds shows that announcement under the key that signed.
- From a seal, only if the registry of the head it goes on from shows it. The registry is looked at before any signature is checked.
- It drops one when it takes a registry that no longer shows it. While it is behind the head its roster started under, it drops none.
- A registry shows at most 32,767 announcements. A centre takes no more, and a witness signs no more. So a witness holds at most 65,534 objections for a centre, and a seal's count can always say it.

The review's second form of the repair keeps an objection whose date is a week or more ahead of the registry. Junk can be dated ahead, so that form is not taken.

## Section 10 as the only source (questions 6 to 9)

| Item | Done |
| --- | --- |
| 6.1 A witness of both rosters | 10.6: it stops signing with the new manifest, starts again on the seals, and takes objections as a new witness does. A witness with a last snapshot of its own, however taken, compares with that. |
| 6.2 Signing again | 10.5: the snapshot held as last, however taken and however old. Rules 1 to 4 apply. The model let a witness sign again a snapshot older than where the roster before stopped: `from_the_floor`. |
| 6.3 One seal off the history | `counted_history`, above |
| 6.4 A second start | `start_again`, above |
| 6.5 A second request, the version, a withdrawal before the first snapshot, a suspended entry | Each has a sentence in 10.7. The model already did each. |
| 6.6 An objection for a centre not started, and one that names no key | 10.7. The model took an objection naming no key for a site with nothing announced, one for every such site, for good. It refuses it now. |
| 6.7 A grant at `not_after`, a record's date at a device | 10.8 and 10.11 |
| 6.8 What a reader keeps, and before any table | 10.3 |
| 6.9 What a reader checks of a `SiteAnswer`, and a witness with nothing | 12.11 and 10.5 |
| 7 The split of the rules | Right as it stood. Rule 13 now applies to the snapshot to be signed alone. |
| 8.1 A signature made under the manifest before | Not served under the next (`from_the_floor`) |
| 8.2 A stopped reader | 10.3: it stays stopped under every later manifest |
| 8.3 A pin under F after two operators merge | 10.11: the pin stands |
| 9 Giving up | Right as it stood. 6.10 has the sentence that keeps the two times apart. |

## The layouts (questions 10 to 12)

- **10.** `policy_version` 0 with a non-zero hash, a `SnapshotMessage` with leaves, and a `key_index` of 255. `wire.py` and `core/` take all three. 12.1, 12.11 and 12.11 say so.
- **11.** No signature made for one purpose passes for another. A `Withdrawal` names no centre. It has force at a centre only where that centre's registry shows the same key and date under the same owner's key, which that owner would object to as well.
- **12.** Nothing in sections 7 to 10 rests on a host or an operator's name. 10.11 says where both come from.

## What is claimed (questions 13 and 14)

- **I12 and I13 are rewritten** in 13.2, with their assumptions (A3, A4, A7, A9, A10, and A11 for I13), the rule that a witness seals only a centre it has started, the induction that covers a catch-up and a starting registry, and the count of honest witnesses an objection must reach: `n - q + 1`.
- **13.6, a second history across a hand-over.** `test_one_seal_stops_nobody` now runs it with one dishonest witness, where the head is never older than a snapshot a quorum signed, and with two, where a second history is witnessed.
- **13.6, "field for field".** Both sentences now say what the model holds and what only the codecs lay out.
- **13.6, what no test exercises.** Two parts of A11 are added.

## What the implementations owe

| Who | What |
| --- | --- |
| `witness/` | The start rule of 10.6, a second start, objections judged against a registry and dropped, the bound of 32,767, rule 13 on the signed snapshot alone, signing again from the floor, no signature served across a manifest |
| `sitekit/` | The time of a request kept with it (6.10) |
| `device/` | The three guards of HTTP 7.3. An operator's device keeps the time it first built a fetch. |
| `centre/` | The bound on announcements, a second request while one is announced, what it keeps of old snapshots |
| Both codecs | Nothing |

## The bound on announcements, and scale

James asked on 29 November whether 32,767 is enough if Minicrypt were taken up widely. An announcement stands for seven days, so the bound allows about 1.7 million replacements a year at one centre. At one site in a hundred losing its key each year, that is a centre of 170 million sites. The registry gives way long before: a witness reads all of it each hour, at 174 bytes a site, which is 17 GB an hour at 100 million sites (10.11, "Scale"). The design that replaces that, a log of changes and a verifiable map, replaces the seal as well, and the bound with it.

The bound is one allowance for the whole registry, and a name is a host and a port, so one owner can hold many names and fill it. 10.7 now says so, and leaves the sharing to the centre, as it leaves how many names a centre registers for one owner.
