# Review 7, of the layer 5 design: assessment

Reviews: `notes/layer-5-design-response-neon.md` (Gemini 4 Neon) and `notes/layer-5-design-response-astra.md` (ChatGPT Astra 6.2), both answering the six questions of `notes/layer-5-design.md` as it stood at commit `673ba77`. Assessed 28 November 2026.

Each claim was run against the model first. Then the model was changed, each design fault behind a switch so that a test shows it with the rule off and closed with the rule on, with a re-introduced bug for each change. The design note now describes the result. No text of the specification has changed: layer 5 enters with Draft 0.8.

## Summary

Both reviews are right about almost everything they report. The first version of layer 5 had three faults that broke what it was for, and every witness could be honest in all three:

1. **A site could be proved absent under a witnessed root that held it** (Astra 1). One byte of the site's own leaf moved from the value to the key.
2. **A centre could give a week's notice in a second** (Astra 4), by showing the witnesses a week of snapshots at once.
3. **A change of witnesses had no procedure at all** (Neon 1A, Astra 1). Any procedure that lets a new witness start from nothing lets a centre keep two histories.

Four things in this note go further than either review, or differ from what was proposed. James should look at these first.

1. **Neon's fix for the change of witnesses is not enough, and the fault did not run as Neon traced it.** The repair is a sealed hand-over, section 2.5 of the design note.
2. **The first repair had a hole of its own**, found before any reviewer saw it: a new witness took the newest sealed head as checked. A centre and one dishonest outgoing witness could carry an unannounced change of key across a hand-over.
3. **Neon's wider margin for giving up is declined.** Astra derives the present margin as exact, and the trace against it breaks the model's stated assumption.
4. **One decision could not be carried out as made**: a device cannot take the epoch a generation took effect from the assurance record. The centre states it beside the ticket.

Counts after the work: 35 tests of layer 5 and 42 of layers 1 to 4. 55 and 52 re-introduced bugs, all caught. 210 refusals removed in turn, none uncaught.

## What a reader can be shown

| Claim | Verdict | Evidence, against the model at `673ba77` |
| --- | --- | --- |
| Astra 1. A leaf's bytes can be read two ways, because only the queried key's length is checked | Correct, and worse than either review says: it works in the site registry today | A valid tree, witnessed 3 of 3. The site's own leaf, with one byte moved from value to key, sorts after the site's key and proves the site absent. Neon says the site registry escapes by accident of `parse_entry`. It does not: a proof of absence never parses the neighbour's value. |
| Neon 1B. The same, with a 17-byte key in a registry of loose values | Correct, and reproduced | `(True, b"Xvalue", None)`: sorted, present and absent |
| Astra 1. A cached snapshot is used after its centre is suspended | Correct, and reproduced | `entry` returned a value from a suspended centre's snapshot |
| Astra 1. A reader keeps two conflicting snapshots without their signatures | Correct | It kept the bodies alone, which prove nothing to anybody else |
| Neon, minor. A reader takes the next number on another parent | Correct, and reproduced | |
| Neon, minor. A witness signs a snapshot naming its manifest's number with another hash | Correct, and reproduced | |
| Astra 1. A pin under profile F rests on whatever the caller supplies | Correct, and reproduced | One centre, no witness, and the pin succeeded with nothing to say it was not profile F |
| Astra 1. Two records under one number, both signed by the identity key, go unremarked | Correct | |
| Astra 5. Two witnesses may share a key | Correct, and reproduced | The manifest was accepted |

**What was done.** Every leaf anyone is shown is held to its layout: a 16-byte key and its registry's value length. A reader drops what it holds when the manifest changes and keeps the numbers it has seen. It keeps both signed snapshots of a fork and stops on the next number with another parent. A pin names its profile before the answers are read, and a first contact under F asks for a pin made on F's terms. Two records under one number raise an alarm. A manifest names no two witnesses with one key.

Astra also asks for fixed-width path hashes. No rule was added: the half the checker computes is always 64 bytes, so a sibling of another length fits no root. A test shows it.

## Witnesses, and a change of them

| Claim | Verdict | Evidence |
| --- | --- | --- |
| Neon 1A. Replace one witness of three with a quorum of two: quorums `{W1, W2}` and `{W3, W4}` share nobody, and a centre forks with every witness honest | The conclusion is right. The trace does not run. | In the model a new witness could not sign at all: it had signed nothing, so no snapshot was "the next number". Joining was unmodelled. That is the fault. Any procedure that lets `W4` start from nothing reproduces Neon's fork. |
| Neon's fix: consecutive rosters overlap in more witnesses than the two can spare | Not enough | Replace two of four, one manifest at a time. Each step keeps three of four and passes the rule. Rosters one and three are `{0,1,2,3}` and `{2,3,4,5}`. Quorums `{0,1,2}` and `{3,4,5}` share nobody. `forked_roster`: a reader on manifest 1 accepts history A, a reader on manifest 3 accepts B. |
| Astra 1. The outgoing quorum certifies a final head for each centre, and incoming witnesses sign only its descendants | Adopted, with two additions | Below |
| Both. Profile F needs three of four, `2q - n >= 2` | Adopted | Two of three: one witness that signs both splits it |
| Astra 5. Count eligibility after excluding the centre's own operator | Adopted another way | A manifest names no witness run by a centre's operator. Every witness then counts for every centre, and the reader's filter is gone. |
| Astra 1. Commit each signing decision durably before releasing the signature | For the text | The model does not restart. Recorded in section 6 of the design note. |

**What was done** (design note 2.5). A witness signs the manifest's hash with the snapshot, and a reader counts only signatures made under the manifest it holds. A witness that takes a new manifest seals where it stopped and signs nothing more under the old one. A roster starts for a centre from the newest head that a quorum of the old roster sealed.

**The two additions.**

- **A reader two manifests behind** is the case the overlap rule misses. Binding a signature to its manifest closes it: once enough of a roster has moved on, nothing more can be witnessed under the old manifest, so a reader that is behind is shown nothing witnessed instead of a fork.
- **A seal is not a check.** The first version of the repair made the newest sealed head the new witness's starting registry. One witness can seal anything the centre has signed, so a centre and one dishonest outgoing witness could seal a snapshot with a swapped key, and new witnesses that had never seen the site would compare everything later with the swap. `poisoned_handover`: with one dishonest old witness the new roster signs nothing, and with two it signs, which is the stated limit. The rule: a new witness compares with the newest snapshot that carries `2q - n` signatures of the old roster, and signs only what descends from the sealed head. A witness that was in the old roster compares with what it signed itself.

- **The hand-over assumed there was always a roster before that knew.** Found while listing, for the next reviewer, the cases the repair had not been run against. Four of them forked a centre with every witness honest: a centre dropped from a manifest and named again, a manifest with no witnesses between two that had them, new witnesses that were never shown the seals and then sealed at nothing, and a centre suspended while the roster changed. The rule: no manifest drops a centre or all its witnesses, a witness starts every centre its manifest names, and it seals only what it started.

The limits this leaves: a roster of which fewer than a quorum seal a centre cannot be succeeded for it, and a manifest issued before the roster has started a centre stalls that centre.

## A new identity key

| Claim | Verdict | Evidence |
| --- | --- | --- |
| Astra 4. Seven days between two timestamps of the centre's can pass with nobody able to see the announcement | Correct, and reproduced | The centre announced in a snapshot it showed nobody, and a week later showed the witnesses that one and the next together. All signed both, and a new device pinned the thief's key. |
| Astra 4, Neon 4.2. The owner needs somewhere other than the centre to read its entry | Adopted | A witness serves the last snapshot it signed and a proof for any key. A site tells its operator of any centre from which it holds nothing in date. |
| Astra 4. A withdrawal should name the proposal: a higher-numbered record may have been signed before the announcement | Correct, and reproduced | A lost key's older record, held by another centre and public, withdrew the owner's own recovery |
| Astra 4. Give the owner a way to show an ignored withdrawal to the witnesses | Adopted | A witness that has heard a withdrawal signs neither the announcement nor the change. Two of four that have heard stop both. |
| Astra 4. Recheck an active break at cutover | Adopted | An announcement does not fall due while a break is declared |
| Neon 4.1. When a replacement falls due the centre keeps the old owner's record number and chain key | Correct, and reproduced | `(True, 1, True, 1)`: the new key, the old record number, the old chain, generation 1 |
| Neon 4.3. A voided grant, presented again, replaces a newer good one | Correct, and reproduced | |
| Astra 4. Loss and compromise need separate procedures: a copied key can also sign a withdrawal | Correct, and not designed | Section 6 of the design note. Only loss has a procedure. |
| Astra 4. Two operators' approval for a replacement | Not modelled | The draft asks for it. The model has the wait. |

**What was done.** A witness signs only what is dated within 300 seconds of its own clock, and counts the waiting period from the announcement it signed itself. A withdrawal is its own signed statement and names one announcement. Witnesses serve what they sign, and hear a withdrawal.

One more hole in the first repair was found by its own test: a witness that had heard a withdrawal refused the announcement, and would then have signed the change a week later. It now refuses both.

## After a breach

| Claim | Verdict | Evidence |
| --- | --- | --- |
| Both. Add the clock allowance: epochs are the centre's, the end of a breach is governance's | Correct, and reproduced | A centre 300 seconds ahead issues a component at the last moment of its breach. A thief's pairing then scored 3. |
| Astra 2. Issue 18 has a retrospective case: a record admitted while the breach was open regains credit when the table closes it | Correct, and reproduced | Level 1 at admission, level 3 after the table closed the breach |
| Astra 2. Use the ticket's own generation, including during the overlap | Already so | |
| Neon 2. A device could apply the same check to its own components at that centre | Recorded, not adopted | The draft's rule for issue 18 already has the centre give level 0 to every association that has gained no component since a breach, and a thief with a device's key must go through that centre for the device's claim. The site's case differs because a thief with the site's key makes whole tickets. |

**What was done.** One rule, `mc.leg_clean`, says whether a breach touches a centre's leg, and a site, a device and the scoring of a stored record all ask it. A row of the assurance record holds the epoch the site's key took its generation.

**A second case came out of writing the first** (`late_table`): a thief pairs on a kept key before the site has heard of the breach at all. Once the table arrived, the old scoring gave the thief's record level 3. Under the one rule it gives 0, and gives 0 to honest records made on the same unrenewed key. That cost is stated in the design note.

**The decision that changed.** The plan was for a device to take the epoch from the assurance record. It cannot: at a refresh it builds the record before any reply and commits to its hash, and at first contact it checks the site's signature over the record before the key exchange that would open it. So the centre states the epoch beside the ticket, the site writes its own, and the two records must be equal for anything to commit. A centre that states another value gets nothing committed.

A third claim did not hold: that the renewal check was missing at a refresh. A refresh goes through the same admission as a first contact. A test pins it.

## Giving up an activation

| Claim | Verdict | Evidence |
| --- | --- | --- |
| Astra 3. 3,900 seconds, strict, is sound under the stated bound between the two clocks | Agreed | |
| Neon 3. The margin must be `COMPONENT_LIFE + 2 * SKEW` | Declined | Below |
| Neon 3, second fix. Refuse if the entry's generation is not the site's | Adopted, corrected | Neon's literal test, `entry["g"] != st["g"]`, refuses a site that holds a new component while an earlier change is still scheduled. That state is reachable: a site 300 seconds behind the centre at the epoch of a change. The rule compares with the newest generation the centre has confirmed to the site. |
| Astra 3. Bind the entry, the identity and the time to one accepted snapshot | Correct, and reproduced | The site gave up on an entry that had passed to another owner |
| Astra 3. The centre must timestamp a consistent cut, and commit before it acknowledges | For the text | |

**Why the wider margin is declined.** Neon's trace has the site 300 seconds behind true time and the centre 300 ahead: 600 between them. The draft's bound is between two parties, "differs from its own clock by more than 300 seconds", and that is what the model assumes. Within it the margin is exact, and a test shows both edges: at 3,600 the site is told to wait and the centre still accepts, at 3,601 the site gives up and the centre refuses. At 600 apart on an operator's path the fault is real, and the test pins that too.

What is taken from the trace: the bound is checked on the TLS path, where the centre refuses a dated request more than 300 seconds from its own time, and is an assumption on an operator's path. The design note says so once.

## The nine decisions

Both reviewers would keep decisions 1 to 7. Decision 5 is extended to stored records. Decision 8 is narrowed: a reader still accepts a centre that names an older manifest, and counts only signatures made under its own. Decision 9 is reversed, as both asked. Decisions 10 to 14 in the design note are new.

## Not done

- Introducers, open issue 19, the messages of layer 5, and domain validation. As before.
- The text. Draft 0.8 is written from the design note, and the two codecs follow it. `wire.py`, the Rust core and `trace_vectors.json` stay at Draft 0.7 until then.
- A witness's durable record of what it signed, how witnesses pass a withdrawal to each other, a time by which an operator must act, and two operators' approval of a replacement.
- A separate procedure for a compromised identity key.
- A way to succeed a roster that will not seal.

## What this says about the method

1. **A procedure nobody modelled is a fault nobody can find by testing.** The first version said in its own list that it did not model how a witness starts. Both reviewers went straight there.
2. **Two things the centre says cannot check each other.** The waiting period compared a date in the entry with the time of the snapshot. Each was the centre's word.
3. **A repair is a design and gets the same treatment.** Three of the repairs in this round were wrong or incomplete when first written. One was caught by its own test, one by asking what a seal proves, and one by writing down which cases had not been run and then running them.
4. **The mutation harness had a fault of its own.** The first mutation of this round to patch a static method showed it: the harness put the method back as a plain function, and 26 of the 30 mutations after it were then "caught" by a `TypeError` that had nothing to do with them. Nothing committed was affected. The harness now restores what was stored, and runs the tests again after each fault to confirm they pass. Two mutations that the false catches had hidden were then seen to survive, and each got a test.
