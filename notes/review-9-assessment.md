# Review 9, neon on the repairs of review 8: assessment

Review: [`layer-5-design-response-neon-2.md`](layer-5-design-response-neon-2.md), by neon. It reads the repairs of review 8, the rule that a new witness takes a snapshot on the old roster's word, and questions 7 to 9 of the design note. Assessed 29 November 2026, against the model at commit `f3ce5d1`.

Each claim was run first, as a script against the committed model. Then the model was changed, each design fault behind a switch, so that a test shows the fault with the rule off and closed with the rule on, with a re-introduced bug for each change. The design note describes the result. This note says what the review claimed, what was found, and where the repair differs from the one the review proposed.

## Summary

The review makes twenty-two points. Nineteen report something that fails, can be made to fail, or goes unchecked, and all nineteen are correct. Three confirm a rule as sound. The serious ones:

1. **A stranger's objection stood in the owner's place** (the review's section 1, "Repair 5"). A witness filed an objection under its announcement and kept the first it was given. One dishonest witness put an objection of its own first in the seals, and the owner's, heard by three honest witnesses, was dropped. The new roster signed the change 4 of 4.
2. **One witness counted as two** (question 7, second way). A seal could name a site twice, and each mention was counted as a witness. One dishonest witness gave a whole new roster a week of notice that nobody had served.
3. **A key kept from a breach passed as renewed** (question 9). The site went on building activation requests for two hours after a component arrived. A thief who kept the component's secret answered the last one, and the epoch it then took effect read as later than the breach. The thief paired at level 3, for a first generation and for a later one.
4. **A witness that caught up kept counting** (question 7, first way). It skipped the snapshots in which an announcement was withdrawn and made again, and signed the change a minute after the second announcement.
5. **One seal stopped a centre for good** (question 8.1). A dishonest witness named an old snapshot as the one it had checked. The new roster started there, met a replacement the old roster had witnessed in good order, and refused it for want of notice it could never now serve.

Six things in this note go further than the review, or differ from it. James should look at these first.

1. **An honest witness that lags sends a stale notice, and it was counted.** Not in the review. Found while repairing the second point above. An announcement is made, withdrawn, and made again with the same key and date. A witness that missed the withdrawal still counts the first. Its seal and one dishonest seal gave a new roster the first announcement's time for the second. `stale_notice`: 4 of 4 sign the change a minute after the second announcement was first shown. Removing duplicates, as the review proposes, does not close this.
2. **The review's repairs for question 9 are not the ones taken.** It offers three immediate ones and two structural ones. Each rests on something the site cannot know or a thief controls (section "A key kept from a breach" below). The rule adopted: a site builds an activation request only in the epoch its component was asked for, or the next, by the clock of whoever asked.
3. **A new witness takes a signed snapshot on `2q - n` signatures, where the review asks for a full quorum.** One honest signer is what vouching needs, and it is what the seals already ask.
4. **"For good" becomes "for a week" in the case that remains.** A new witness now counts an announcement from the moment it starts with a registry that shows it. A new roster that is told too little of a notice serves it for a week of its own and then signs. Before, it counted from the first snapshot it signed, and a centre that had already made the change could never give it one.
5. **No cap on the objections in a seal.** The review asks for one. Filed under the key that signed them, objections no longer displace each other, and the count field already bounds a seal at 65,535. A lower cap needs a rule for which objections an honest witness drops, and safety needs none.
6. **A notice that names no key is not refused.** The review asks that a seal naming `pending = Z32` be rejected. A notice now counts only against an announcement the starting registry shows, so such a notice matches nothing.

Counts after the work: 49 tests of layer 5 and 49 of layers 1 to 4. 98 and 104 re-introduced bugs, all caught. 228 refusals removed in turn: 226 make a test fail, 2 are allowed for a written reason, none uncaught. `vectors.json` is unchanged.

## The owner's objection

| Claim | Verdict | Evidence, against the model at `f3ce5d1` |
| --- | --- | --- |
| A junk-signed objection in one seal erases the owner's across a hand-over | Correct, and reproduced | `shadowed_objection`: three of four old witnesses hold the owner's objection. The new roster signs the change 4 of 4 |
| With objections keyed by signer, any quorum of seals carries an objection that enough witnesses heard to block a quorum | Correct | The loop in `test_what_a_seal_carries`: two holders are in every three seals |

**What was done.** `owned_objection`: an objection is filed under the key that signed it. Two objections to one announcement under two keys are two objections, and a witness holds both. An entry is objected to if the witness holds an objection under the key that entry shows. With the rule on, `shadowed_objection` gives 0 of 4.

**Why not a cap.** A dishonest witness can still put 65,535 objections of its own in a seal. Each is 121 bytes, and none has force. That is eight megabytes a new witness reads once. A cap below the format's would have to say which objections an honest witness leaves out of its seal, and an objection it leaves out is one the next roster does not hear.

## Announcements across a hand-over

| Claim | Verdict | Evidence |
| --- | --- | --- |
| Duplicate notices in one seal are counted as several witnesses | Correct, and reproduced | `stuffed_seal`: the centre shows an announcement to one dishonest witness only. Its seal names it twice. 4 of 4 sign the change at the date |
| A duplicated notice of another key crowds out the real one | Correct, and reproduced | `crowded_out`: three honest witnesses served the notice for six days. 0 of 4 sign the change when due |
| An older starting registry wipes an inherited notice | Correct, and reproduced | `dragged_back(completed=False)` with `signed_base` off: 0 of 4 at the date, 0 of 4 a week after the hand-over |
| A lagging honest witness and a dishonest one can delay a notice, and that is inherent | Correct. A stated limit | `dragged_back(completed=False)`, three seals: 0 of 4 at the date, 4 of 4 a week after the hand-over |
| Not in the review: a lagging honest witness's notice is for an announcement since withdrawn | A fault | `stale_notice`: 4 of 4 sign a minute after the second announcement was first shown |

**What was done.** `weighed_seals`, in three parts.

- **A seal names a site once.** Each list in the second part of a seal is in ascending order with nothing twice. A witness holds one notice for a site and each objection once, so an honest seal is always so.
- **A seal that cannot be read is a seal that was not given.** It is not counted towards the quorum of seals, and it does not stop the others from being read. A seal with no second part is such a seal: every witness says what it checked, if only that it checked nothing.
- **A notice counts if the registry the new witness starts from shows the announcement, and the witness that sent it had checked that registry.** The time taken is the one `2q - n` such seals reach, plus 300 seconds, and never later than the new witness's own clock.

**Why the second condition.** One of any `2q - n` witnesses is honest. If that witness had checked the starting registry, the announcement it counts is the one that registry shows: it checked every step up to there and has reset its count at every change. If it had not, it may be counting an announcement that was withdrawn and made again in snapshots it never saw. The new witness then checks every step after its starting registry itself, and resets the count if the announcement changes.

| `stale_notice` | New roster that signs the change at the date |
| --- | --- |
| Every notice in the seals counted | 4 of 4 |
| Only notices from witnesses that had checked the starting registry | 0 of 4 |

## Where a new witness starts

| Claim | Verdict | Evidence |
| --- | --- | --- |
| A seal that names an old registry makes a new roster refuse a change the old one witnessed, for good | Correct, and reproduced | `dragged_back(completed=True)`: 0 of 4 on the next snapshot, 0 of 4 a week later |
| `begin` refuses when too few witnesses had checked anything, with every witness honest | Correct, and reproduced | `first_snapshot_handover`: one of four had signed the centre's first snapshot. No new witness starts |
| One seal with a malformed second part stops `begin` | Correct, and reproduced | The loop at the end of `test_what_a_seal_carries`: with `weighed_seals` off, three honest seals and one that cannot be read give "malformed" |
| A seal with no second part counts towards the quorum and says nothing | Correct, and reproduced | `test_a_roster_changes`: with the rule off, three such seals and one full one are a quorum |
| Taking a snapshot on `2q - n` seals without checking the centre's signature is sound, and depends on `2q - n` being at least 2 | Correct | A manifest with less is refused (`quorums_overlap`) |
| The signature handed over with that snapshot is stored and served unchecked | Correct | `test_a_witness_serves_what_it_signed` |

**What was done.** `signed_base`: a new witness starts from the newest snapshot the roster before is known to have checked. That is the newer of two: the one `2q - n` seals name, as before, and the newest snapshot on the sealed history that `2q - n` witnesses of the roster before signed. If neither exists, too few of them had checked anything, and the new witness starts as they did: with nothing, checking every step from the first.

**Why signatures.** A seal can name an older registry than its witness checked. The assessment of review 8 said the choice of starting registry stopped mattering once every step was checked. That is true of safety and false of liveness: what lies between is judged again by witnesses who were not there, and a replacement made in good order looks to them like one made without notice. A signature cannot be unsaid. A witness signed only what it had checked, so `2q - n` signatures under the old manifest vouch for a snapshot exactly as `2q - n` seals do.

**Why `2q - n` and not a quorum.** The review suggests a full quorum of old signatures. The argument needs one honest signer, and `2q - n` signatures contain one. Asking for more leaves the fault open whenever a snapshot was signed by fewer than a quorum before the roster changed.

| `dragged_back`: one dishonest witness's seal names the first snapshot | Change completed before the hand-over | Change due an hour after, all four seals shown | The same, three seals shown |
| --- | --- | --- | --- |
| Signatures on the next snapshot, and a week after the hand-over, without the rule | 0, 0 | 0, 0 | 0, 0 |
| With it | 4, 4 | 4, 4 | 0, 4 |

**The centre's signature on an inherited snapshot.** A witness now keeps it only if it checked it. A snapshot taken on the old roster's word is served without one until the witness is asked to sign it again, and then with the one it checked. No switch: nothing relied on it.

## A witness's own count

| Claim | Verdict | Evidence |
| --- | --- | --- |
| `catch_up` keeps the notices the witness held before the gap | Correct, and reproduced | `stale_catch_up`: the witness signs the change a minute after the second announcement. With one dishonest witness its signature makes that snapshot the new roster's starting point, and 4 of 4 sign on |
| An announcement may be due a week after the last snapshot a witness signed, which after a quiet week is the next second | Correct, and reproduced | `sudden_date`: 4 of 4 sign an announcement due in one second, and one due 23 hours short of a week |
| A missed snapshot is judged against the witness's clock now, and not the time it carries | Correct. No change | A change the witness refuses when shown directly is signed 290 seconds later as a missed step. The witness has by then served its week |
| `dated_announcement` is sound, and dropping the refusal of a date brought forward was right | Agreed | |
| Missed snapshots are not checked for their centre or their manifest | Correct. The first is now checked | `test_a_missed_snapshot_is_this_centre_s` |
| A witness that hears an objection and missed the announcement refuses the centre's history until it catches up | Correct. No change | Reproduced: three of four sign the snapshot that withdraws the announcement. The fourth catches up to it |

**What was done.** `fresh_clock`, in three parts.

- **A witness that catches up forgets what it was counting for that centre.** It has left a gap in the history it checked, and an announcement may have been withdrawn and made again there.
- **A witness counts an announcement from when it takes a registry that shows it as its own**: by signing, by catching up, or by starting from it under a new manifest. From that moment it shows the registry to whoever asks.
- **A change is due seven days after the snapshot that first shows the announcement.** A witness that checks every step has that snapshot in hand. The rule before counted from the last snapshot the witness had signed, which was right for a witness that compared across a gap and is wrong now.

**The manifest of a missed snapshot is not checked.** A missed snapshot's manifest number is at most the signed one's, which is at most the number the witness holds, and neither may go down. Its manifest hash is read by nobody: the witness does not sign it and a reader never sees it.

## A key kept from a breach

| Claim | Verdict | Evidence |
| --- | --- | --- |
| A site rebuilds its request for two hours, and a thief answers the last | Correct, and reproduced | `kept_secret(waits=2)`: level 3, for generation 1 and for generation 2 |
| On an operator's path the first request is already as late as the delivery | Correct, and reproduced | `kept_secret(carried=7200)`: level 3, both generations |
| A first answer is not checked to name generation 1 | Correct. Now checked | `test_when_a_component_was_asked_for` |
| A centre may choose between the epoch a request names and the one before, and which request to answer | Correct. No change | Each choice is one the site has bounded |

**What the fault was.** Whether a breach touched a key is judged from the epoch its generation took effect: a component issued after the breach ended is one the thief never saw. The step from that epoch back to the time of issue rested on a sentence about centres: a component is dropped an hour after it is issued. A thief who kept a component's secret drops nothing, and the answer to an activation is authenticated by that secret alone.

**What was done.** `mc.RULES["asked_epoch"]`: a site builds an activation request only in the epoch its component was asked for, or the next. A component is issued after it is asked for. So the epoch a generation takes effect now bounds the time of issue on the clock of whoever asked, and no centre's conduct enters the argument.

| Who asked | How the site knows when |
| --- | --- |
| The site, on the TLS path | It dated its own request |
| An operator's device | The device says, and the site takes its word as it takes the secret from its hands. It refuses a time more than 300 seconds ahead of its own clock |

| `kept_secret`: a component issued one second before a breach ends, and a thief between the site and the centre | Requests built for two more hours | Carried by an operator for two hours |
| --- | --- | --- |
| Without the rule | The thief pairs at level 3 | The thief pairs at level 3 |
| With it | The thief is refused | The site will not use the component |

**Why not the review's repairs.**

| The review proposes | Why it is not taken |
| --- | --- |
| Rebuild only for an hour after the component arrives | It counts from arrival. On the TLS path that is the time of issue, and the repair holds. An operator may carry a component for any time, and the review says so itself |
| Bound the accepted epoch by the epoch of arrival plus one | The same |
| Widen the renewal rule by an epoch | It moves the fault an hour. Nothing bounds how late a thief answers |
| Confirm the activation against the centre's witnessed snapshot | The snapshot shows that the centre accepted, and in which epoch. It does not show when the component was issued. That is the centre's own record, written during the breach by whoever held the centre |
| Bind the time of issue into the component, signed by a key rotated after a breach | During the breach the thief signs any time it likes |

**The allowance moves to the asker.** The comparison with the end of a breach allows 300 seconds, because the end is a time on governance's clock. The clock it is compared with was the centre's and is now the asker's. `kept_secret(skew=300)`: a site whose clock runs ahead asks, as it reads the time, in the hour after the breach. The allowance refuses the thief, and without it the thief pairs at level 3.

**The cost.** A component asked for late in an hour must be activated by the end of the next. A centre keeps one for an hour, so the two limits differ only when the hour turns between the asking and the issuing.

## What follows for Draft 0.8

| Where | What changes |
| --- | --- |
| The seal | Both lists of its second part in ascending order, nothing twice. A seal without a second part, or with one that does not parse, is ignored |
| A witness's rules | Objections filed under their signer. The count of an announcement starts when the witness takes a registry that shows it, and ends at a catch-up. A change is due seven days after the snapshot that first shows it. A missed snapshot is this centre's |
| A new witness | Starts from the newer of the snapshot the seals name and the newest one `2q - n` of the old roster signed, or from nothing. Counts a notice only from witnesses that had checked that snapshot |
| A site, section 6.10 | It keeps the time each component was asked for, and builds a request only in that epoch or the next. A first answer names generation 1 |
| An operator's hand-over | Carries the time the operator's device asked for the component: 8 bytes more |
| The Rust site code, when there is one | The same rule. `device/` has no site side |

## Limits that remain

- **A new roster told too little serves the notice again.** If fewer than `2q - n` of the seals a new witness is shown come from witnesses that had checked its starting registry and counted the announcement, it counts from when it started. A centre that makes the change before that week is over gets nothing signed until it is. One dishonest witness and one honest witness that lagged or was left out are enough. This delays a change and never hastens one.
- **A change nobody served stays refused.** If no snapshot from the announcement on carries `2q - n` signatures of the old roster, and too few seals name one, a new witness judges the change itself and refuses it for good. The old roster had not witnessed that change either.
- **A witness that lagged behind a completed change catches up.** It cannot sign past a change it did not serve notice for. It takes a snapshot a quorum of its own roster signed.
- **An objection held against a withdrawn announcement.** A witness that heard an objection, and then missed the snapshot showing the announcement, refuses that step when it is shown it later, though the centre withdrew the announcement in the next. It catches up.
- **The asker's clock.** That the clock of whoever asked for a component is within 300 seconds of governance's is an assumption. Nothing checks an operator's device.
- **A snapshot of a missed step is judged late.** By up to 300 seconds a change is signed as a missed step that would have been refused as the step in hand. The witness has served its week by then.

## Files

| File | What changed |
| --- | --- |
| `model/l5.py` | `RULES5`: `owned_objection`, `weighed_seals`, `signed_base`, `fresh_clock`. `parse_seal_more`, `Witness._take_head`, `_signed_before`, `begin`, `catch_up`, `_take`, `countersign`, `_identities`, `_objected`, `_filed` |
| `model/mc.py` | `RULES`: `asked_epoch`. `Site.component_request`, `component_begin`, `component_finish`. The comment on `leg_renewed` |
| `model/test_l5.py` | Five new tests: `test_what_a_seal_cannot_do`, `test_where_a_new_witness_starts`, `test_a_clock_that_starts_again`, `test_a_missed_snapshot_is_this_centre_s`, `test_when_a_component_was_asked_for`. Five changed where the old behaviour was the fault |
| `model/mutation_check_l5.py` | 23 re-introduced bugs added, and one updated for the new key of an objection |
