# Reviews 11 and 12: two adversarial passes against the hand-over

Neon asked for one focused pass against the five rules that came of review 10 (`spent_objection`, `passed_over`, `counted_history`, `start_again`, `from_the_floor`, with `asked_request`), "so no rule is unread outside its author". That pass is review 11. It broke the hand-over of section 10.6 in ways that more rules of the same kind would not mend, and the hand-over was built again. Review 12 is the same kind of pass against the new hand-over. It found the new one incomplete, and four more rules closed what it found.

Both passes were made by an agent that had written none of the rules. Each finding is a script that ran against the model. Every script was run again here before anything was changed, and again after. The scripts are kept in [`model/adversary/review-11/`](../model/adversary/review-11/) and [`model/adversary/review-12/`](../model/adversary/review-12/).

| Pass | Ran against | Findings that reproduce | Attacks that failed |
| --- | --- | --- | --- |
| 11 | `7f7a80d` | 9 | 5 |
| 12 | The working tree of 29 November 14:27, a frozen copy. `73174a4` is that tree with `same_request`, `standing_centre` and `declared_break` added | 9 | 7, and a fuzzer of 700 schedules |

James should look at four things first.

1. **A seal no longer carries anything.** It says where its witness stopped and what it last checked. Objections and counts are not handed from one roster to the next. Review 11 showed three ways to lose or spend an objection in the carrying, and one to fill a witness through it.
2. **A new manifest starts every count again, and an honest centre announces again.** A replacement that is waiting when governance issues a manifest is made up to seven days later than it would have been. It is never made earlier.
3. **A change is made on a last call.** Past its date an announcement is shown once more. A witness signs that snapshot only if it has served the announcement for seven days under its own signature and holds no objection. A centre makes the change only after a quorum has signed it. A call that a quorum signed binds every witness that is shown it.
4. **One limit is stated and kept by governance, not by the protocol.** If two manifests follow each other before a quorum of the first one's roster has signed a snapshot of a centre, a change that centre made in between stops it for good. Governance issues no manifest until a quorum of the current roster has signed, under the current manifest, a snapshot of every active centre. `test_a_manifest_follows_a_quorum` shows the limit and the rule.

## Review 11

| Finding | What the script showed | What became of it |
| --- | --- | --- |
| 1. An objection lost at a hand-over ([p01](../model/adversary/review-11/p01_objection_lost_at_handover.py)) | Two honest witnesses of four hold the owner's objection. One witness seals a head that already makes the change. The new roster judges the carried objections against that head, which shows no announcement, and drops them. The change is witnessed. | Closed by `bare_seal`: a roster starts from the newest snapshot a quorum of the roster before stands behind, and that quorum holds a witness that had heard the objection. |
| 2. A second start kept a stale count ([p02](../model/adversary/review-11/p02_restart_keeps_stale_count.py)) | An announcement is withdrawn and made again with the same key and date, shown to nobody. A second start moves the new witnesses past the gap and they keep the count of the first start. | Closed: a witness that is moved counts nothing it counted before. |
| 3. The registry a roster starts under was unbounded ([p03](../model/adversary/review-11/p03_head_registry_unbounded.py)) | A head with 131,070 announcements, sealed with 65,535 objections. A witness kept them all and could not seal at the next manifest. | Closed: a seal with a list is not counted, and the bound applies to every registry a witness takes. |
| 4. A dishonest owner stopped an honest centre ([p04](../model/adversary/review-11/p04_owner_stops_honest_centre.py)) | The owner objects at two witnesses a second before the date and not at the centre. The centre makes the change. No quorum signs again. | Closed by `last_call`: the centre asks the witnesses first, and makes the change only on a call a quorum signed. |
| 5. A witness of both rosters away for longer than leaves are kept ([p05](../model/adversary/review-11/p05_lagging_witness_of_both_rosters.py), [p05b](../model/adversary/review-11/p05b_lagging_witness_lawful_change.py)) | It could not catch up on another manifest's signatures, and was not started from a vouched registry. With every leaf kept it refused a lawful change for good. | Closed: such a witness is moved to the base as a new one is. |
| 6. An objection spent on a step never served ([p06](../model/adversary/review-11/p06_objection_spent_on_a_step_never_served.py)) | The centre shows a snapshot with two missed steps before it: the announcement gone, then back. Every registry served showed it. The objection was spent on the missed step. | Closed by `signed_registry`: an objection is asked of the registry a witness signs, and only signing spends it. |
| 7. A raced start, then a manifest ([p07](../model/adversary/review-11/p07_raced_start_then_next_manifest.py)) | Two witnesses started early by a dishonest witness stayed behind for good once another manifest came. | Closed: a base is a matter of the roster before, at every start. |
| 8. Text and model apart ([p08](../model/adversary/review-11/p08_text_and_model.py)) | Five places. | Each is settled in the model or marked for the text. |
| 9. Objections kept across restarts ([p09](../model/adversary/review-11/p09_objections_kept_across_restarts.py)) | A witness started again and again kept an objection per start. | Closed: nothing is weighed at a start, and a witness holds an objection only to what its registry shows. |

[p11](../model/adversary/review-11/p11_asked_request_text.py) found three sentences of 6.10 that the model's site did not keep. `held_request` makes the model keep them.

The scripts of review 11 are kept as they ran. They read parts of a witness that the rebuilt hand-over changed, so each schedule is carried forward by a test, listed in the directory's README.

### The hand-over as rebuilt

| Rule | What it says |
| --- | --- |
| `bare_seal` | A seal says where its witness stopped and what it last checked. A roster compares from the newest snapshot that a quorum of the roster before stands behind. No earlier roster is asked. |
| `signed_registry` | Rule 13 is asked of the registry a witness signs. Signing a registry that no longer shows the announcement spends the objection. |
| `last_call` | Past the date, a witness signs a snapshot that still shows the announcement only on a complete count. Then the announcement is settled for it: it passes the change and takes no objection. An honest centre makes the change after a quorum of the manifest it holds has signed such a snapshot. A witness that starts under the next roster at or after a call a quorum signed stands where they stood. |
| `same_request` | A request for the key already announced changes nothing. Before, it took the announcement's place with a new date, and anybody holding the public record could hold a replacement off for good. |
| `witness_stops` | A witness shown two snapshots the centre signed that cannot both be its history keeps both, raises the alarm, and signs nothing more for that centre. It still serves, hears objections and seals. |

In `mc.py`: `held_request` (a site answers one request with one reply), `declared_break` (a table that declares a break is trusted for nothing), `standing_centre` (a device takes tickets only from centres in use).

The older mechanism, seals that carry objections and counts, is still in the model behind its switches, with its tests. It goes when neon has read the new one.

## Review 12

Every finding below reproduces against the frozen copy. Each now has a test that shows the fault with the four new rules off (`ELEVENTH`) and closed with them on.

| Finding | What the script showed | Rule | Test |
| --- | --- | --- | --- |
| 1. A count ran while the witness served nothing ([p08](../model/adversary/review-12/p08_counted_but_not_shown.py)) | Every witness honest. Ten minutes after the announcement a manifest comes. Each witness drops the signature it serves and keeps its count. A week on, the change is witnessed. The owner had ten minutes. | `served_count` | `test_a_count_runs_while_a_witness_serves` |
| 2. A late objection and one silent witness stopped an honest centre ([p01](../model/adversary/review-12/p01_late_objection_after_call.py)) | A quorum signs the call, one of them dishonest. The owner objects at the fourth witness. The centre makes the change. The dishonest witness signs nothing more, and the fourth refuses for good. Also by a catch-up that restarts the fourth one's count. | `quorum_call` | `test_a_call_binds_its_roster` |
| 3. A witness that met an announcement after its date never counted it ([p02](../model/adversary/review-12/p02_count_that_cannot_start.py)) | Two of four away for the week. A refusal rolls the count back, so it never begins. Two signatures for good. | `call_again` | `test_a_call_that_finds_no_quorum` |
| 4. One lying seal moved a witness past the date ([p03](../model/adversary/review-12/p03_rebased_past_the_date.py)) | The same, by a hand-over. | `call_again` | `test_a_call_that_finds_no_quorum` |
| 5. An honest centre's new date voided the owner's objection ([p06](../model/adversary/review-12/p06_objection_lost_to_the_new_date.py)) | Nobody dishonest. Two witnesses hold the objection. The centre announces again before it asks them. The key is replaced. | `call_again`: the dates a centre gave | `test_an_objection_outlives_a_new_date` |
| 6. Two manifests after a call ([p04](../model/adversary/review-12/p04_two_manifests_after_a_call.py)) | The recorded limit needs no dishonest party. | A limit, with governance's rule | `test_a_manifest_follows_a_quorum` |
| 7. A witness more than seven days late could not start ([p05](../model/adversary/review-12/p05_late_start_needs_dropped_leaves.py)) | The base's leaves are dropped, and a catch-up needed a start. | `late_start` | `test_a_witness_that_starts_late` |
| 8. Paths that disagreed ([p09](../model/adversary/review-12/p09_two_paths_that_differ.py)) | A call at a start and at a catch-up were treated differently. A catch-up began a count for a snapshot never served. `site` proved an entry from a registry `latest` would not serve. Leaves of `None` raised an error after the witness had moved. | `quorum_call`, `served_count`, and a check of the leaves | The tests above, and `test_a_start_that_cannot_be_read` |
| 9. An objection dropped at a second start ([p12](../model/adversary/review-12/p12_objection_dropped_at_a_second_start.py)) | A witness that takes over a call drops its objection to it. That is the rule. The claim said otherwise. | The claim is reworded | `test_a_call_outlives_its_roster` |

### The four rules

| Rule | What it says | Why |
| --- | --- | --- |
| `served_count` | A witness counts an announcement from its own signature under the manifest it holds. Taking a manifest clears every count. A catch-up starts none. A witness proves no entry under a snapshot it has not signed under that manifest. | The seven days are the owner's, to read its entry at the witnesses and object. A witness that serves nothing gives the owner nothing to read. |
| `quorum_call` | A last call that a quorum signed, of the witness's own roster under its manifest or of the roster before under theirs, settles the announcement for a witness shown it: at a start, at a catch-up to it, and as a step it missed. That witness drops its objection to it. | A centre makes the change on the call and cannot unmake it. One of the quorum may sign nothing more. The rest must be able to follow. |
| `late_start` | A witness that has not started a centre under its manifest may start from a snapshot a quorum of its own roster signed under that manifest. | The base is fixed by the seals, and its leaves are kept for seven days. |
| `call_again` | A centre announces again, with a date seven days on, what is not yet due when it takes a new manifest, and what has had a call that found no quorum. It remembers the dates it gave, and takes the owner's objection under any of them. A call is to one roster: under a new manifest the centre calls once more before it gives up. | A witness cannot begin a count on a snapshot it refuses. |

### What the owner is promised

S1 is restated. An honest witness signs a change of identity key only if one of these holds.

- It signed a snapshot that showed the announcement past its date. It does that only after it has served the announcement under its own signature, under the manifest it holds, for seven days by its own clock, and only while it holds no objection.
- It was shown such a snapshot signed by a quorum of its roster, or of the roster before.

So an objection that reaches `n − q + 1` honest witnesses before each signs past the date stops the change. An objection that comes after a quorum has signed the call is late. An honest centre asks the witnesses for objections before every snapshot, so an objection held by any witness it can reach is taken in time.

The fuzzer of review 12 ([p07](../model/adversary/review-12/p07_fuzz.py)) checks this form after every step. It was brought up to the four rules: a manifest and a catch-up clear its independent count, a witness's own signature past the date is counted as its call, and it gained a check on what a witness signs past the date. 300 schedules of 300 steps and 600 of 400 break nothing.

### Attacks that failed, before and after

[p10](../model/adversary/review-12/p10_attacks_that_failed.py) holds seven: a twin of a witnessed snapshot sealed by a dishonest witness, a lying seal that moves objectors past a gap, an announcement withdrawn and made again after its call, a call on a twin, an announcement left standing after its change, a change shown as a missed step to a witness that holds the objection, and a start below the floor. Each fails after the four rules as before. [p11](../model/adversary/review-12/p11_a_rule_that_changes_nothing.py) showed two lines of a witness that changed nothing. They are gone. The model's centre now announces again of its own accord, so the script takes that mark off by hand where the attack is a centre that keeps its date.

## What the rules cost

- **A manifest delays a waiting replacement.** Every witness counts from its first signature under the new manifest, and the centre gives a date seven days on. Governance issues manifests rarely, and a replacement is the recovery from a lost key, so the worst case is fourteen days for an owner whose replacement was six days old.
- **A dishonest centre can still announce again as often as it likes.** Each time is a new announcement with a new date, served for seven days. The owner objects to each. This was so before.
- **A call that finds no quorum costs seven days.** The centre cannot tell a slow witness from one that will never count, so it announces again.

## Decisions on the implementation findings that touch the hand-over

Each was open in [`implementation-findings-assessment.md`](implementation-findings-assessment.md) until the hand-over settled.

| Finding | Decision |
| --- | --- |
| Witness 1 | A witness holds no policy table. It signs whatever table a snapshot names. |
| Witness 2 | A witness shown two histories stops. There is no `resume`. |
| Witness 3 | A snapshot is held as half of a proof only with a checked centre signature. |
| Witness 4 | The first signature under a new manifest is asked rule 13, as every signature is. |
| Witness 5 | At a catch-up rule 1 holds. A witness MAY apply rule 2 and the check against a clock 300 seconds ahead. |
| Witness 6 | A witness with no history may catch up. |
| Witness 7 | A catch-up descends from the witness's head, and the headers between are sent. |
| Witness 8 | A witness SHOULD take a catch-up only at its operator's word. |
| Witness 10 | Rule 8 compares numbers only. |
| Witness 11 | An entry with a zero `pending` announces nothing. |
| Witness 12 | A witness does not enforce a declared break. |
| Witness 21 | A centre MAY send more snapshots than a witness missed. |
| Witness 22 | An objection is its signed part. |
| Witness 23 | A centre sends the signatures made under the manifest held, and with a `WitnessStart` those under the manifest before. |
| Centre 52 | A centre with no witnessed snapshot drops nothing. |
| Centre 53 | Leaves are kept from the newest snapshot witnessed under the manifest held, and until there is one, from the newest witnessed under the manifest before. |
| Sitekit 23 | A reading at a witness counts only with that witness's signature under the manifest the owner holds. A witness serves nothing else. |

## What the implementations owe

| Who | What |
| --- | --- |
| `witness/` | The hand-over as rebuilt, counts only while serving, the last call and a quorum's call, the objection it holds served to the centre, a late start, stopping on two histories. It drops `TableNamed`, `StepHashes`, `KeyBreak`, `NoHistory` and `resume`. |
| `centre/` | The last call, asking the witnesses first, announcing again, the dates it gave, `same_request`, what it keeps, the `WitnessStart` |
| `sitekit/` | Findings 12, 14, 23, 30, 31 |
| `device/` | `standing_centre`, `declared_break`, and the reader of layer 5 |
| Both codecs | Nothing. A seal's two lists have a count of zero. |
