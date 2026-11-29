# Review 8, the adversarial round: assessment

Review: `model/adversary/NOTES.md` and the scripts beside it, by the model James ran from `notes/review-request-8-adversarial.md`. It attacked the model at commit `d925707`. Assessed 28 and 29 November 2026. The review ran while the repairs were made: it re-ran its scripts against them, and its notes record what it found closed. It finished on 29 November. Its closing summary describes a tree some fixes behind the one committed, and the last section here says how each point it left open stands.

Each finding was run first. Then the model was changed, each design fault behind a switch, so that a test shows the fault with the rule off and closed with the rule on, with a re-introduced bug for each change. The design note describes the result. No text of the specification has changed: layer 5 enters with Draft 0.8.

## Summary

The review reports eleven things that fail and three questions. All eleven reproduce. The serious ones:

1. **The owner's seven days were counted on the centre's clock** (claim 3). A centre dates a snapshot, and shows it later.
2. **An honest change of witnesses forgot the owner's objection** (claim 4). Two of four witnesses had heard it. The new roster held no copy, and signed the change.
3. **A breached centre said when a site's key took effect, and the site believed it** (claim 7). A key kept from the breach then paired at level 3 after the breach was declared over.
4. **Three honest hand-overs stopped a centre for good or for a week**: a roster changed in the last hour of a notice, a centre's key changed with the roster, and two rosters changed with no snapshot between.

Five things in this note go further than the review, or differ from it. James should look at these first.

1. **A witness compared across a gap, and that broke the seven days with one dishonest witness.** Found while repairing claim 4, and present in the committed model. A replacement the owner withdrew, in snapshots three witnesses signed, was witnessed as the thief's key after a change of roster. One old witness was dishonest and one honest witness had been shown nothing. The repair is the largest of the round: a witness checks every snapshot it missed.
2. **An objection could be dodged by moving the date a second.** Found before the review's files were read. An objection names a key and a date. A witness knew an announcement by its key alone.
3. **The review's repair for claim 7 only delays the fault.** It bounds the epoch a centre reports by the site's clock when the answer arrives. An answer held back five hours passes that bound, and the kept key pairs at level 3. The rule adopted ties the epoch to the request the centre answered.
4. **One refusal the review asks to keep is dropped.** "An announced change was brought forward" never bound a centre: the committed model signed the same move made in two snapshots.
5. **A seal's objections were lost when the new witness started from an older registry than the site.** Found reading the repair. An objection is now kept on its signature, and has force against whichever key signed it.

Counts after the work: 44 tests of layer 5 and 43 of layers 1 to 4. 75 and 56 re-introduced bugs, all caught. 216 refusals removed in turn, none uncaught.

## The owner's seven days

| Claim | Verdict | Evidence, against the model at `d925707` |
| --- | --- | --- |
| A witness counts the week from the time the centre wrote on the snapshot (`notice_clock.py`) | Correct, and reproduced | `held_back_notice`: a snapshot shown 120 seconds after its date, and all four sign the change at the date announced |
| A change of roster loses an objection (`withdrawal_handover.py`) | Correct, and reproduced | `forgotten_objection`: two of four had heard, the new roster held 0 copies, 4 signed the next snapshot |
| Not in the review: the date moved by a second | A fault | `moved_date`: every witness had heard the objection. 4 signed the moved announcement and 4 the change |
| Not in the review: a witness compares across a gap | A fault, in the committed model | `dark_witness`: the fourth witness signs the change, the new roster signs the next snapshot 4 of 4, and a reader holds the thief's key, witnessed |
| Not in the review: an objection in a seal is checked against the starting registry | A fault in the first repair | `late_registration`: the new witness started from a snapshot older than the site, and dropped the objection |

**What was done.**

- `served_notice`: a witness counts the week on its own clock, from when it first signed a snapshot showing the announcement. The centre's clock still says when the change is due.
- `dated_announcement`: an announcement is a key and a date. One that changes either is a new announcement, due at least seven days after the last snapshot the witness signed, and served for a week of its own.
- `every_step`: a witness signs none of the snapshots it missed and checks every one of them, each against the one before, with its leaves. A witness that cannot be given them takes a snapshot on the word of a quorum of its own roster, as before.
- `seal_carries`: a seal carries the objections its witness has heard, and the announcements it serves with the time it first signed each (section "A change of witnesses" below).
- An objection is kept if its signature is good, and has force only against an entry that shows the key that signed it.

**Why the gap mattered.** Registry 2 shows an announcement. Registry 4 shows it withdrawn. Registry 6 shows the new key. From 2, registry 6 is the lawful next step. From 4 it is a theft. A witness that held 2 and was shown 6 signed. Alone that is one signature. After a hand-over it was the registry "two of the old roster checked", and the whole new roster started from it.

**The review's point about a date brought forward is declined.** The review found that with `dated_announcement` a date moved from ten days out to eight is signed, and asks for the old refusal back. On the committed model:

| A date ten days out, moved to eight | Signatures on the move, then on the change |
| --- | --- |
| In one snapshot, committed model | 0, 0 |
| In two snapshots (withdrawn, then announced again), committed model | 4, 4, 4 |
| Either way, now | 4 on each |

The refusal cost a centre one snapshot and nothing else. What holds now is stated once in the design note: the date binds the change it announces, and every new announcement is served for a week at each witness that signs its change. The old refusal stays in the code under the rule's switch, where the test shows what it covered.

**The limit that remains.** A centre can show the owner one snapshot and the witnesses another, and then leave the owner's out of its history. An objection to the first names nothing the witnesses hold. The owner reads its entry at the witnesses as well as at the centre, and objects to what it finds there (`two_dates`). A snapshot shown to the owner alone that stays in the history is checked by every witness when it next signs, and the objection stands.

## The epoch a key took effect

| Claim | Verdict | Evidence |
| --- | --- | --- |
| A site takes the epoch its generation took effect from the centre (`late_epoch.py`) | Correct, and reproduced | `late_epoch`: reported six epochs late, the kept key pairs at level 3. With the true epoch the thief is refused |
| Bound the epoch by the site's clock at `component_finish` | Not enough | The same answer held back five hours: accepted, and level 3 |

**What was done.** `effect_epoch`, in two halves.

- A centre accepts an activation request only in the epoch the request names, or with its own clock one epoch behind. It already did this for a later component. It now does it for the first.
- A site knows the epoch its request named, from its own clock. So the epoch the key takes effect is one of two numbers, plus the two-epoch delay for a later generation. An answer with any other is refused.

A held-back answer answers the same old request, so waiting gains nothing. The cost is one round trip: a first request that reaches the centre in a later epoch is refused with "epoch", and the site builds another, as it does today for every later component.

## A change of witnesses

| Claim | Verdict | Evidence |
| --- | --- | --- |
| A roster replaced in the last hour of a notice signs nothing at the date, nor after (`rotation_during_notice.py`) | Correct | `notice_across`: 0, 0, 0 |
| A centre's key and its roster change together: "signature" (`centre_key_rotation.py`) | Correct | The snapshot a new witness starts from was checked under the new key |
| Two rosters change with no snapshot between: nothing to start from (`consecutive_handovers.py`) | Correct | `two_handovers`: 0 of 4 |
| Which registry did the old roster check? `begin` takes the newest one supplied | A fair question. Whoever handed over the snapshots chose | All four old witnesses had signed number 2. Handed number 2 without its signatures, a new witness compared with number 1 |
| Serving a snapshot asks for a signature (`serve_signed_snapshot.py`) | Correct | One read, one signature |

**What was done.** A seal now says what its witness knows, all of it under the seal's signature:

| In a seal | What the new witness does with it |
| --- | --- |
| Where the witness stopped | As before: everything signed from here descends from the newest of these |
| The snapshot it compares identity keys with | Starts from the newest one that `2q - n` seals name. One of them is honest. Nothing depends on which snapshots it is handed, or on signatures made after the roster started |
| Each announcement it serves, and when it first signed it | Counts the week from the time `2q - n` seals give, plus 300 seconds for the difference between two clocks |
| Each objection it has heard, as the owner signed it | Keeps every one with a good signature. One witness's word is enough: the owner signed it |

A snapshot inherited from the roster before is taken on the word of the seals that name it by its hash. The witnesses that checked it checked the centre's signature, under the key the centre had then. So a centre's key may change with the roster, and the roster may change again before the centre has published (`test_a_centre_changes_its_key_with_the_roster`: the third roster signed 0 of 4 when the starting snapshot was checked under the key of the manifest before). A witness keeps the signature it made and serves that. A snapshot it inherited and has not signed is served with no signature of its own.

With `every_step` the choice of starting registry stops mattering for safety. A new witness checks every snapshot from the one it starts at to the one it first signs. A dishonest old witness that names an old registry makes the new witness check more. One that names a registry nobody checked is outvoted by the `2q - n` rule, as before (`poisoned_handover`).

## Tests the review found missing

| Mutation that survived | Now |
| --- | --- |
| `Reader.overdue` judged by the newest snapshot of any centre | `test_small_limits`: one centre goes quiet beside a punctual one |
| A record with nine certificates | The same test: eight taken, nine refused |
| A proof of absence that ends on the key itself | The same test: a present key with its own leaf as either neighbour |
| A pin on another record of the entry's own number | The same test: one answer, refused, no pin, and the right record then pins |

Each has a re-introduced bug in `mutation_check_l5.py`.

## The three questions

| Question | Answer |
| --- | --- |
| Which registry did the departing roster check? | The one its seals name. Above. |
| Which policy table survives a change of manifest? | The one held. It stays in force until a table signed under the new manifest replaces it. A manifest names centres, witnesses and keys, and takes back nothing a table said: forgetting which centres were breached is the unsafe direction. A table from the old keys is refused once the new manifest is held. `test_manifest_and_snapshots` already showed all of this. No code changed. It is decision 6 of the design note, now stated. |
| What does a retried request promise? | What the stored request says. `retry_terms`: a device asked again under another profile, another identity key or another key exchange refuses, where it used to hand back the old request. `asked_again`: asked for profile F, it paired under T. |

## Two points on the text

- The design note said a witness refuses a snapshot dated ahead of its clock. It allows 300 seconds either way. The note now says so, and says separately what the owner is promised: seven days on the witness's own clock.
- The note said an announcement due "less than seven days" after the last snapshot signed is refused. One due in exactly seven days is refused too. The note now says "seven days or less".

## What the review checked and found sound

Claims 1, 2, 5, 6 and 8 held under its bounded checks: one history across a `3/4 → 4/5 → 3/4` change of roster, 411 membership and absence queries against an independent dictionary, 86,400 renewal calculations, and 74 activations at the edges of the 300-second assumption. Its note on a witness that returns after a roster it was not in is right and unchanged: it stalls alone, and forks nothing.

## Limits, each stated once

- **A centre that forks toward the owner.** Above. The owner reads at the witnesses.
- **A witness that missed snapshots needs their leaves.** A day away is 24 registries to read, or a snapshot taken on a quorum's word.
- **A hand-over where fewer than `2q - n` seals say what was checked** starts nobody. Every witness that seals says it.
- **A new roster signs a change an hour late** when the old one was replaced inside the last hour of its notice: the 300 seconds added to the inherited time.
- **`effect_epoch` and `retry_terms` are in the model and not in Draft 0.7.** The Rust core, the device crate and the centre follow Draft 0.7. They change with Draft 0.8.

## The review's scripts, against the model as it now stands

| Script | Result |
| --- | --- |
| `rotation_during_notice`, `centre_key_rotation`, `consecutive_handovers`, `serve_signed_snapshot` | Pass |
| `overdue_per_centre`, `record_certificate_limit`, `absent_above`, `pin_same_number` | The suites now catch each mutant |
| `check_boundaries` | Pass |
| `notice_clock` | Stops where the reader refuses the change for want of witnesses: the fault is closed, and the script expected to get further |
| `withdrawal_handover` | Stops at its own count of the old roster's copies, which the hand-over now raises from 2 to 4 |
| `late_epoch` | Reaches the site's refusal of the answer, and stops there on a name the script does not import (`Reject`). The scenario is `late_epoch` in `test_l5.py` |

## The points the review left open at its close

The review's last run was against a tree with 41 tests of layer 5, where the sweep left three refusals uncaught. The committed model has 44, and the sweep leaves none.

| Open at the review's close | On the committed model |
| --- | --- |
| No stock test for the upper end of a proof of absence, nor for a pin on a twin record | `test_small_limits`. The review's own `absent_above` and `pin_same_number` now exit 0: the suites tell each mutant from the original |
| The refusal of a date brought forward has no test | Declined, above. The refusal stays under the rule's switch, where `brought_forward` tests it |
| `at == (0, Z64)` in `begin` is redundant | Removed |
| `test_small_limits` failed once when the suites ran in one process | That tree was mid-edit. The 44 tests run in six orders in one process with no failure |
| A fork across an arbitrary sequence of hand-overs | Not found, and not excluded: the review checked one history across three rosters. It is question 1 of the design note, and stays one |

`model/adversary/` is the review as its author left it: the notes, and a script for each finding. Nothing in it has been edited.
