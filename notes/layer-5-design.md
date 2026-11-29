# Layer 5: the design as modelled

Written 28 November 2026, after Draft 0.7, revised the same day after two outside reviews of the first version, again on 29 November after an adversarial round against the model (`notes/review-8-assessment.md`), and once more that day after a review of that round's repairs (`notes/review-9-assessment.md`). Section 10 of that draft describes layer 5 and specifies none of it. This note describes the model as it now stands: `model/l5.py`, with `model/test_l5.py`. It was written as a model before any text, as layers 1 to 3 were. What the reviews found, and what was done with each finding, is in `notes/review-7-assessment.md`. Draft 0.8 is written from this note.

**Since Draft 0.8, section 10 of the draft is the source.** The six rules that came of review 10 (`notes/review-10-assessment.md`) are in the draft and the model, and are not described here.

## Summary

1. **One signed object an hour.** Each centre publishes a snapshot of its registry of sites: a number, a time, the hash of the snapshot before, and the root of a tree over the registry in sorted order. The centre signs it and witnesses countersign it.
2. **A centre says everything in its next snapshot.** There is no signed reply to anything. A site that needs to know whether an activation or a registration was accepted reads its own entry.
3. **A witness is given every leaf.** It checks the order and layout of the leaves, the chain of snapshots, and that no site's identity key changed unannounced. It signs only what is dated now, under the manifest it holds. Two quorums share two witnesses, so one dishonest witness is not enough to show two readers two histories: three of four at the least.
4. **A record signed by a pinned identity key needs no proof.** A proof against a snapshot is needed once, before the pin.
5. **Three open issues of Draft 0.7 close**, each reproduced as a fault first: 5, 6 and 18.
6. **A change of witnesses is a hand-over.** The old roster seals where it stopped and what it knows, and the new one starts there.
7. **Introducers are not in this version.** Section 6 lists what else is left out.

## 1. The objects

| Object | Signed by | Says |
| --- | --- | --- |
| Manifest | The governance keys of the manifest before | The centres with their snapshot keys and operators. The witnesses with their keys and operators. The quorum. The governance keys and threshold for the next manifest. |
| Policy table | The governance keys of the current manifest | Which key-exchange identifiers are trusted. Whether a break is declared. For each breached centre, when the breach began and ended. |
| Snapshot | The centre's snapshot key, then witnesses | A number, a time, the hash of the last snapshot, the root and count of the tree, and the number and hash of the manifest and policy table the centre holds |
| Site record | The site's identity key | The name, the identity key, the site's policy, the modes and carriers it offers, the certificates of its online keys, and a time before which every operator's grant is void |
| Online key certificate | The site's identity key | An online key for this site, valid from one time to another, at most 90 days apart |
| Operator grant | The site's identity key | One account at one centre may fetch components for this site, until a time |
| Withdrawal | The site's identity key | The owner objects to one announced replacement of that key: the new key's hash and the date it was due |
| Witness signature | A witness | The hash of the manifest the witness holds, and the snapshot |
| WitnessSeal | A witness | Addressed to a new manifest, for one centre: where the witness stopped, the snapshot it compares identity keys with, the announcements it serves and when it first signed each, and the objections it has heard (2.5) |

A site's entry in a centre's registry is not signed by itself. The snapshot covers it.

| Field of a site's entry | What it is for |
| --- | --- |
| Status | Active or suspended |
| Version and hash of the site's record | Which record the centre holds |
| Hash of the identity key | What a device pins. What a witness watches. |
| When the name was validated, and how | Shown to whoever pins |
| Generation, epoch and component of the last activation the centre accepted | Section 3.2 and 3.3 below |
| Hash of an announced new identity key, and when it takes over | Section 2.3 below |

## 2. Rules

### 2.1 Readers

A reader is a device, a site or a witness. It starts from a manifest it was given out of band.

- **Manifests form a chain.** A reader accepts only the next number, naming the one it holds as parent, dated later, and signed by a threshold of the keys of the one it holds.
- **A policy table is signed under the manifest the reader holds**, numbered above the one it holds and dated later.
- **A snapshot is checked under the reader's own manifest.** The centre must be active in it, and the witness signatures that count are the ones made under it (2.4). A snapshot may name an older manifest: a centre that is slow to take a new one is not held against it. A reader behind on the manifest or the table fetches it first.
- **What a reader holds, it holds under one manifest.** When it takes a new manifest it drops every snapshot it holds and fetches again. It keeps the number each centre had reached, so that it is never walked back.
- **Age.** A reader does not act on a snapshot more than 24 hours old, or dated more than 300 seconds ahead. A site tells its operator of any centre from which it holds nothing in date.
- **Two snapshots under one number**, or the next number on another parent, both signed by the centre, are proof. The reader keeps both with their signatures and stops using that centre.
- **Two manifests or two tables under one number**, both validly signed, mean governance has signed twice. The reader keeps what it has and tells its owner.
- **What a manifest may name.** One witness for each operator. No two witnesses with one key. No witness run by a centre's operator. A quorum that two dishonest witnesses are needed to split (2.4). Or no witnesses at all, and then nothing under it is witnessed. Profile F needs witnessed snapshots. Profile T may do without.

### 2.2 The tree, and why a witness sees all of it

Leaves are sorted by registry and key, between two fixed leaves. A key that is present has one leaf. A key that is absent lies between two neighbours, and the two with their paths prove it.

That proof is worth what the order of the leaves is worth, and a reader sees two leaves, not the order. A centre that builds its tree out of order can show a site to one reader and prove to another, under the same root, that there is no such site.

| `unsorted_centre` in `test_l5.py` | The site is shown | The site is proved absent | Witnesses that sign |
| --- | --- | --- | --- |
| A witness signs the head alone | Yes | Yes | 4 of 4 |
| A witness is given the leaves | Yes | Yes | 0 of 4 |

So a witness is given every leaf, and checks that they are sorted, that there are as many as the snapshot says, and that they make its root.

**A leaf reads one way.** A leaf is hashed as its registry, key and value run together. The first version checked the length of the key a reader asked for, and not of the leaves it was shown. Under a sorted tree that every witness had checked, a centre could show a site's own leaf with one byte moved from the value to the key. The hash is the same, the key is 17 bytes and sorts after the one asked for, and with the fixed first leaf it proved the site absent.

| `resplit_neighbour` | Witnesses that signed | The site is shown | The site is proved absent |
| --- | --- | --- | --- |
| Without the rule | 4 of 4 | Yes | Yes |
| With it | 4 of 4 | Yes | Refused: "a leaf whose bytes could be read two ways" |

The rule: every leaf anyone is shown has a 16-byte key and the value length of its registry (174 bytes for a site's entry), or is one of the two fixed leaves. A witness holds its whole list to that, and a reader both leaves of a proof. A registry nobody has defined is refused. A path needs no rule of its own: the half the checker computes is 64 bytes, so a sibling of any other length fits no root.

This costs a witness the whole registry each hour. Section 10.2 of the draft expects the registries to stay small for a long time, and while they do this is the simplest thing that is sound.

### 2.3 What a witness signs

A witness's signature on a snapshot says three things: it descends from everything this witness signed before for that centre, it was shown at the time it carries, and no identity key in it changed without notice that this witness saw.

A witness refuses:

- A snapshot that does not descend from the last one it signed, or from where the roster before stopped (2.5). Asked again for the one it last signed, it gives the same signature.
- **A snapshot it cannot join to the last one it checked.** It may miss numbers. It signs none of those, and it checks every one of them, with its leaves, each against the one before, by every rule in this list but the next.
- **A snapshot dated more than 300 seconds from its own clock**, either way, or not later than the last. The 300 seconds are for two clocks that differ. They are no part of what the owner is promised below.
- A snapshot that names its manifest's number with another hash, a newer manifest than it holds, or a manifest or policy number lower than in the last.
- Leaves that are not sorted, not in their layout, or do not make the root.
- **A site that has left the registry.**
- **An identity key that changed without notice.** A new key for a name is announced in the entry, with the date it takes over. A witness signs the change only if it first signed a snapshot showing that announcement at least seven days earlier, by its own clock. It refuses a change before the date the announcement gave, and a new announcement due less than seven days after the snapshot that first shows it.
- **An announcement is a key and a date.** One that changes either is a new announcement, with a week of its own.
- **An announcement its owner has withdrawn** in the witness's hearing (2.6), and the change that announcement promised.

**Why the witness counts the days itself.** The first version compared the announcement's date with the time in the snapshot. Both are the centre's. A centre could announce a new key in a snapshot it showed to nobody, and a week later show the witnesses that snapshot and the next together.

| `backdated_notice` | Witnesses that sign the announcement | Witnesses that sign the change |
| --- | --- | --- |
| Without the rule | 4 of 4 | 4 of 4 |
| With it | 0 of 4 | 0 of 4 |

A witness that missed the announcement signs the next snapshot, and the change a week after that. A quorum of the others does not wait for it. A witness that was away for all of it has not served the announcement: it takes a snapshot that a quorum of its own roster signed as its new starting point (`catch_up`).

**When the count starts, and when it starts again.** A witness counts an announcement from the moment it takes a registry that shows it as its own: by signing it, by catching up to it, or by starting from it under a new manifest (2.5). From then it shows that registry to whoever asks. A witness that catches up forgets what it was counting for that centre. It has left a gap in the history it checked, and an announcement may have been withdrawn and made again there.

| `stale_catch_up`: an announcement is withdrawn and made again while one witness is away. It catches up a minute before the date. One other witness is dishonest, and the roster then changes. | The witness that caught up | New roster that signs the next snapshot |
| --- | --- | --- |
| It goes on counting the first announcement | Signs the change | 4 of 4 |
| It counts from when it caught up | Refuses | 0 of 4 |

**From which snapshot the seven days run.** From the one that first shows the announcement. A witness that checks every step has it in hand. The rule before counted from the last snapshot the witness had signed, which suited a witness that compared across a gap.

| `sudden_date`: an announcement after a silence | Due | Witnesses that sign it, before | Now |
| --- | --- | --- | --- |
| A week's silence | The next second | 4 of 4 | 0 of 4 |
| 23 hours' silence | 23 hours short of a week | 4 of 4 | 0 of 4 |

**Why its own clock.** A centre dates a snapshot, and shows it when it likes. Counted from the date, the week began before any witness had the announcement.

| `held_back_notice`: a snapshot shown 120 seconds after its date | Witnesses that sign the change at the date announced | An hour later |
| --- | --- | --- |
| Counted from the snapshot's date | 4 of 4 | 4 of 4 |
| Counted from when the witness signed | 0 of 4 | 4 of 4 |

**Why every step.** Compared across a gap, a registry can look like the lawful next step of one that was changed in between. One snapshot shows an announcement. A later one shows it withdrawn. A third shows the new key. From the first, the third is lawful.

| `dark_witness`: the owner objects, the centre complies, and three witnesses sign that. The fourth is shown nothing. The centre then makes the change. One of the three is dishonest. The roster changes. | The fourth witness | New roster that signs the next snapshot | The key a reader holds |
| --- | --- | --- | --- |
| Compared with the last snapshot signed | Signs | 4 of 4 | The thief's, witnessed |
| Every step checked | Refuses | 0 of 4 | Nothing new: the reader refuses |

**Why the date is part of the announcement.** An objection names a key and a date (2.6). A witness that knew an announcement by its key alone signed the same key under a date moved by a second, and then the change.

| `moved_date`: every witness has heard the objection, and the centre moves the date a second | Sign the moved announcement | Sign the change |
| --- | --- | --- |
| Known by its key | 4 of 4 | 4 of 4 |
| Known by its key and date | 4 of 4, as a new announcement | 0 of 4 |
| ... and due seven days after the snapshot that shows it | 0 of 4: a second's move leaves it less than a week ahead | 0 of 4 |

The date binds the change it announces, and nothing binds the centre to the announcement: it may put another in its place, sooner or later, and whoever asked may ask again. What the owner is promised is that every announcement is served for seven days at each witness that signs its change.

**A witness serves what it signed**: its latest snapshot for a centre, with the signature it made then, and a proof for any key. Serving is a read and makes no signature. A snapshot it took on the old roster's word (2.5) it serves without the centre's signature, which it has not checked, until it is asked to sign that snapshot again. A centre can go quiet towards one site. The site then reads its entry at the witnesses.

### 2.4 What a quorum is worth

A witness signs one history for a centre. So two histories are both witnessed only if some witness signs both. With `n` witnesses and a quorum of `q`, any two quorums share `2q - n` witnesses, and a centre needs that many to sign both.

The rule: a manifest has `2q - n` of at least 2. The smallest is three of four.

| `split_quorum` in `test_l5.py` | Witnesses that sign both | The first is witnessed | The second is witnessed |
| --- | --- | --- | --- |
| 2 of 4, without the rule | 0 | Yes | Yes |
| 2 of 3, without the rule | 0 | Yes | No |
| 2 of 3, without the rule | 1 | Yes | Yes |
| 2 of 4, or 2 of 3, with it | | The manifest is refused | |
| 3 of 4 | 1 | Yes | No |
| 3 of 4 | 2 | Yes | Yes |
| 4 of 5 | 2 | Yes | No |
| 3 of 3 | 2 | Yes | No |

Three of four holds against one dishonest witness and still works with one witness away. Three of three holds against two and stops when one is away. The assumption of layer 5 in section 3.1 of the draft, "a quorum of independent witnesses is honest", becomes: fewer than `2q - n` witnesses of a roster are dishonest.

One witness to an operator, with a key of its own, keeps that a count of operators. A witness run by a centre's operator is not named at all, so every witness in the manifest counts for every centre.

### 2.5 A change of witnesses

Two quorums of two different rosters need share nobody. The first version let a new witness start from nothing and let a reader count any signature by a witness its manifest named. Replace two witnesses of four, one manifest at a time, and a centre has two histories witnessed with every witness honest: one for a reader still on the first manifest, one for a reader on the third. A rule that consecutive rosters overlap does not stop it. These two rosters are two steps apart.

| `forked_roster`: which history a reader accepts | On manifest 1 | On manifest 2 | On manifest 3 |
| --- | --- | --- | --- |
| Without the rule | A | Neither | B |
| With it | Neither | Neither | B |

The rule has five parts.

- **A witness signs under the manifest it holds.** Its signature covers that manifest's hash. A reader counts only signatures made under the manifest it holds.
- **A witness that takes a new manifest seals.** For each centre it signs, addressed to the new manifest, where it stopped: the number and hash of the last snapshot it signed or was bound to follow. Under the same signature it says what else it knows (below). It signs nothing more under the old manifest.
- **A roster starts from the seals.** A witness signs for a centre under the new manifest only when it holds seals from a quorum of the old roster whose heads lie on one history. Whatever it signs from then on descends from the newest of those heads. Any snapshot that reached a quorum under the old roster was signed by an honest witness whose seal is in any quorum of seals, so it is that head or an ancestor of it.
- **A new witness compares with what the old roster checked.** One witness can seal anything the centre has signed, as where it stopped and as what it checked. So a witness with no history of its own for a centre takes, as the registry to compare identity keys with, the newest snapshot that the roster before is known to have checked: the one `2q - n` seals name, or a newer one on the sealed history that `2q - n` of them signed. One of those witnesses is honest. It takes that snapshot by its hash, on their word: they checked the centre's signature under the key the centre had then. From there it checks every step to the first snapshot it signs (2.3). If too few of the old roster had checked anything, it starts as they did, with nothing, and checks every step from the first. A witness that was in the old roster compares with the last snapshot it signed itself, as always.
- **A new witness goes on serving what the old roster served.** It keeps every objection in the seals that carries a good signature, filed under the key that signed it. For an announcement its starting registry shows, it counts the week from the `2q - n`-th earliest of the times those seals give, plus 300 seconds, or from its own start if that is sooner, and it counts only seals of witnesses that had checked that registry. For any other it counts from when it starts.

| `poisoned_handover`: three of four witnesses replaced, the centre swaps a site's key unannounced, and old witnesses that side with it sign and seal the swap | New roster that signs the swap |
| --- | --- |
| One dishonest old witness | 0 of 4 |
| Two | 3 of 4 |

A centre that the new manifest adds, or one whose old manifest had no witnesses, has nothing to inherit and starts at once. After a roster starts, the centre has its newest snapshot signed again under the new manifest, which a reader that has moved on needs in any case. Nothing in the hand-over waits for that.

**What a seal carries.** The first hand-over carried where each witness stopped, and found the registry to compare with among the snapshots it was handed. Whoever handed them over chose. And everything else an honest roster knew was lost.

| In `test_l5.py` | With a seal that says only where its witness stopped | With one that says what it knows |
| --- | --- | --- |
| `forgotten_objection`: two of four have heard the owner's objection, and the roster changes | The new roster holds 0 copies, and 4 sign the next snapshot | 4 copies, 0 sign |
| `notice_across`: the roster changes in the last hour of a week's notice. Signatures at the date, and in the two hours after | 0, 0, 0 | 0, 4, 4 |
| `two_handovers`: two changes of roster with no snapshot between | 0 of 4 start | 4 of 4 |

One witness's word is enough for an objection, because the owner signed it. It has force against an entry that shows the key that signed it, and against no other. An announcement's time takes `2q - n` witnesses, because nothing but their word dates it.

**What a seal cannot do.** A seal is one witness's word, and it moves a new witness only as far as one witness may. Each list in its second part is in ascending order with nothing twice. A seal that cannot be read, or has no second part, is a seal that was not given.

| In `test_l5.py`, with one dishonest witness in the old roster | Before | Now |
| --- | --- | --- |
| `shadowed_objection`: its seal carries an objection of its own to the announcement three honest witnesses hold the owner's objection to | The first objection read is the one kept. 4 of 4 sign the change | Each is filed under its signer. 0 of 4 |
| `stuffed_seal`: it alone was shown the announcement, and its seal names it twice | Counted as two witnesses. 4 of 4 sign the change at the date | The seal is not read. 0 of 4 |
| `stale_notice`: the announcement was withdrawn and made again. An honest witness that missed that still counts the first, and its seal is shown with the dishonest one's | 4 of 4 sign a minute after the second was first shown | A notice counts only from a witness that had checked the starting registry. 0 of 4 |
| The loop in `test_what_a_seal_carries`: its seal's second part is cut short | No new witness starts | The three others start it |

**Why a signature as well as a seal.** A seal can name an older registry than its witness checked. What lies between is then checked again by witnesses who were not there, and a replacement made in good order looks to them like one made without notice. A signature cannot be unsaid, and a witness signed only what it had checked.

| `dragged_back`: one dishonest seal names the first snapshot as checked. Signatures of the new roster on the next snapshot, and a week after the hand-over | A replacement completed before the hand-over | One due an hour after, all four seals shown | The same, three seals shown |
| --- | --- | --- | --- |
| Started from what the seals name | 0, 0 | 0, 0 | 0, 0 |
| Started from what was signed | 4, 4 | 4, 4 | 0, 4 |

The last column is the limit: shown three seals, of which one is dishonest and one is from a witness that lagged, a new witness has one honest witness's word for the notice. It serves the announcement for a week of its own.

**The chain of rosters is unbroken.** The argument above needs a roster before, and needs it to know where the centre stood. Four ways to leave it without one each gave a centre a second witnessed history, beside the one a reader on an older manifest held.

| In `test_l5.py` | What happened | The rule |
| --- | --- | --- |
| `returning_centre` | A manifest dropped a centre and a later one named it again. To witnesses that joined in between it was new. | No manifest drops a centre the one before named. A centre that stops is suspended, for good if need be. |
| `witnesses_dropped` | A manifest named no witnesses, and the next named four new ones. Nobody had sealed. | A manifest names witnesses if the one before did. |
| `unstarted_roster` | Three new witnesses were never shown the old roster's seals, so they never started the centre. At the next manifest each sealed where it had stopped, which was nowhere, and three such seals were a quorum. | A witness seals only a centre it has started. |
| `suspended_across` | The same with nothing withheld: the centre was suspended when the three joined, and nobody may start a suspended centre. | A witness starts every centre its manifest names. It signs nothing for a suspended one. |

Two limits follow, each a way for a centre to stall and never to fork. If fewer than a quorum of the old roster seal a centre, no witness of the new one signs for it: governance changes witnesses while a quorum of them still cooperates. And a witness that takes the next manifest before it has started a centre has no seal to give for it: governance issues a manifest after the roster of the one before has started every centre.

### 2.6 Sites

- **Registering.** A site sends its record and certificates. For a new name the centre validates the name against the identity key, and for a known one it checks the identity key it already holds and that the version is higher. While a break is declared no new name is enrolled this way (section 11.3).
- **Watching.** A site reads its own entry in every snapshot of every centre that holds it, at the centre and at the witnesses. It is the party best placed to see a wrong key or an announcement it did not make.
- **A new identity key** goes through the announcement of 2.3 and no other door. When it falls due the centre keeps nothing of the old owner's: not its chain key there, not its record number, not its operators' grants. No announcement falls due while a break is declared: one that comes due then is dropped, and whoever asked asks again when the break is over.
- **The owner withdraws an announcement** by a statement under the current identity key that names it: the new key's hash and the date it was due. The procedure is for a key that is lost, and the statement shows it is not. Whoever asked may ask again, and waits again, and the owner objects again.
- **A centre that ignores a withdrawal.** The owner shows the statement to the witnesses. A witness takes it if its own registry shows the site under the key that signed. A witness that has heard it signs no snapshot of that centre that still shows the announcement, and does not sign the change. With three of four, two witnesses that have heard are enough to stop both, and a change of roster carries what they heard to every new witness (2.5).
- **The owner objects to what the witnesses serve.** A centre can show the owner one snapshot and the witnesses another, and leave the owner's out of its history. An objection to the first names nothing a witness holds (`two_dates`). So the owner reads its entry at each witness, however old the snapshot served there, and objects to every announcement it finds.

The first version had the notice without the withdrawal, and then a withdrawal by any newer record.

| `hijacked_name`: someone makes the name answer for their key at every centre | The key a new device pins after the wait |
| --- | --- |
| No withdrawal | The thief's |
| With it | The site's |

| `replayed_record`: the owner has lost its key and asks for a replacement. Another centre holds a newer record the lost key once signed. Anybody hands it in. | The replacement |
| --- | --- |
| Any newer record withdraws | Withdrawn |
| A withdrawal names its announcement | Still announced |

### 2.7 Devices, and operators' grants

- **Before the pin** (section 7.2). From every centre it will use, the device takes a snapshot in date, the site's record, and a proof of the site's entry. Every entry must be active and name the identity key that signed the record, and all must name one key. Where the device could ask the site itself over certificate-authenticated TLS, that answer must name the same key.
- **A pin names its profile**, fixed before the answers are read. Under profile F: two centres or more with different operators, and every snapshot witnessed. A first contact under profile F needs a pin made on those terms. A site pinned under T may be pinned again under F, to the same key.
- **After the pin.** A record signed by the pinned key and numbered above the one held is taken from anywhere.
- **Two records under one number**, both signed by the identity key, are that key's holder showing different readers different things. A device that sees both tells its owner and takes neither.
- **Online keys.** A first-contact response names a certificate. The device checks it under the pinned key, in date, at most 90 days long, and listed in the record it holds.
- **Grants.** A centre refuses a grant issued before the time the site's record voids grants from, so a voided grant presented again does not displace a good one.

## 3. What this closes in layers 1 to 4

Each was reproduced with its rule off, then closed. The switches are in `mc.RULES`.

### 3.1 Open issue 6: a device with an old copy of a site's policy

A site changes its policy. A device that holds the old record builds a request on it, and first contact ends in a signature error that the device cannot tell from a forgery.

A ticket response has a field `site_state`, reserved in section 12.6. It now carries the version of the site's record that the centre holds. A device that holds an older one stops before it builds, fetches the record, and starts again. The record is signed by the pinned key, so it needs no proof.

| `changed_policy` | The first attempt ends with | The pairing's policy |
| --- | --- | --- |
| Without the rule | "signature" | None is made |
| With it | "the site's record has changed" | The new one |

### 3.2 Open issue 5: giving up an activation

A site that hears nothing after an activation request could not tell a request that never arrived from one that was accepted while the replies were lost. Discarding the component in the second case leaves the association dead.

A centre accepts an activation only while the component is unexpired, 3,600 seconds from issue by its own clock. A snapshot states everything the centre had accepted when it was made. So the site's entry in a snapshot dated after the component expired says for good whether it was used. If the site's clock read `R` when the component came, the centre issued it no later than `R + 300` by its own, and accepts it no later than `R + 3,900`. The site waits for a snapshot dated later than that. One dated exactly then is too early.

| `stuck_activation` | The site tries to give up | Then |
| --- | --- | --- |
| The request never arrived | Allowed | It takes a new component and works |
| The request was accepted | Refused: "the centre accepted this component" | It resends, finishes, and works |
| The snapshot is too early | Refused | |

**What the site goes on is one thing**: its own entry in one snapshot it has accepted (`l5.give_up_activation`). The first version took an entry and a time as two loose values, and gave up on any entry that named another component.

| | Without the rule | With it |
| --- | --- | --- |
| `foreign_generation`: the entry shows a generation the site never confirmed | Gives up, and deletes the secret | Refused. The secret stays. |
| `replaced_identity`: an announced replacement has fallen due, and the entry is another owner's | Gives up | Refused: "the entry is not this site's own" |

The generation the entry must show is the newest one the centre has confirmed to the site: the one a checked activation response has scheduled, if one is waiting, and otherwise the one in use.

Two things this rests on, each stated once. The two clocks differ by no more than 300 seconds: the centre checks that on the TLS path, where the site's request is dated, and on an operator's path it is an assumption. And the centre's activation service is honest about what it accepted: a witness attests to what a centre published, not to what it left out.

### 3.3 Open issue 18: after a breach

The end of a breach was the centre's word, and bound only the tickets the centre made. A thief who kept a site's chain key makes tickets of its own, with any claim in them.

| `after_a_breach` | The thief's pairing at the site | An honest device before the site renews | After |
| --- | --- | --- | --- |
| Without the rule | Made, at level 3 | Pairs | Pairs |
| With it | Refused | Refused | Pairs |

**One rule says whether a breach touches a centre's leg** (`mc.leg_clean`), and it is asked in three places: by a site admitting a ticket, by a device building a request, and by either end scoring a stored record.

- A breach that began more than 1,200 seconds after the record's time does not touch it.
- A breach that has not ended touches it.
- A breach that has ended touches it unless the site's key at that centre has been renewed since: the component under it was issued after the end.

The site judges renewal from the epoch its generation took effect. A later generation takes effect two epochs after the centre accepts its component, and a site sends its request no later than the epoch after the one the component was asked for, so the generation must have taken effect more than three epochs after the end. A first generation takes effect at once, so more than one. Epochs are counted on the clock of whoever asked for the component, and the end of a breach is a time governance states, so the comparison allows 300 seconds: an asker whose clock runs ahead asks at the last moment of a breach at a time that reads as after it (`late_component`, `kept_secret`: level 3 without the allowance).

**A record remembers.** A row of the assurance record now holds the epoch in which the site's key took its generation (30 bytes, was 26). The first version asked the question only at admission, and scored a stored record by how near in time a breach came.

| | Without the rule | With it |
| --- | --- | --- |
| `closed_later`: a record admitted while the breach was open, scored again when the table closes it | Level 1, then level 3 | Refused at admission |
| `late_table`: a thief pairs on a kept key before the site hears of the breach. Levels of the thief's record at the site, an honest record at the site, an honest record at the device, once the table arrives | 3, 1, 1 | 0, 0, 0 |

The device cannot open a ticket, and builds its record before the site replies. So the centre states the epoch beside the ticket, and the site writes its own. The two records must be equal for a pairing or a refresh to commit, so what both ends keep is the site's account, and a centre that states another value gets nothing committed.

**The site checks the epoch it writes down.** All of this is judged from the epoch a generation took effect, and the site's account of it was the centre's answer to the activation. A centre accepts a request only in the epoch the request names, or with its own clock one epoch behind, a first request as well as a later one. The site named that epoch from its own clock. So an honest answer holds one of two numbers, with two more epochs for a later generation, and the site refuses any other (`mc.RULES["effect_epoch"]`).

| `late_epoch`: a centre is breached when a site joins it, and says the key takes effect six epochs late. The thief keeps the key. | The thief's pairing after the breach is declared over |
| --- | --- |
| The site takes the centre's word | Made, at level 3 |
| The site bounds the epoch by its clock when the answer comes, and the answer is held back five hours | Made, at level 3 |
| The site checks it against the request it sent | The answer is refused |

**The site ties the epoch to the asking.** The epoch says a breach did not touch a key only if it bounds when the component was issued. That step rested on a centre dropping a component an hour after issuing it. A thief who kept a component's secret drops nothing, and the answer to an activation is authenticated by that secret alone. So a site builds an activation request only in the epoch its component was asked for, or the next (`mc.RULES["asked_epoch"]`). A component is issued after it is asked for, and whoever asked knows when: the site on the TLS path, and on an operator's path the operator's device, whose word the site takes with the secret.

| `kept_secret`: a component is issued a second before a breach ends. The thief keeps its secret, and answers the site's last request itself. | The site builds requests for two more hours | An operator carries the component for two hours |
| --- | --- | --- |
| A request may be built while the component could still be pending | The thief pairs at level 3 | The thief pairs at level 3 |
| Only in the epoch it was asked for, or the next | The thief is refused | The site will not use the component |

- A device can tell from a site's entry whether the site has renewed at a centre, and leave that centre out.
- A touched leg is refused, not counted for nothing. A record stores the claims of its tickets, and whoever made the ticket chose them.
- The cost: every record made on an unrenewed key after a breach began counts for nothing on that leg once the table is known, the honest ones too. And an honest device cannot use that centre for that site until the site has added a component and waited two to three hours.

## 4. What the model checks

| | |
| --- | --- |
| `test_l5.py` | 50 tests. Twenty-two reproduce a fault with its rule off before they show it closed. |
| `mutation_check_l5.py` | 101 faults put back, all caught |
| `test_model.py` | 53 tests |
| `mutation_check.py` | 131 faults put back, all caught |
| `sweep.py`, over `mc.py` and `l5.py` | 230 refusals removed in turn: 228 make a test fail, 2 are allowed for a written reason |
| `trace_vectors.json`, `wire.py`, the Rust core | At Draft 0.7. The ticket response and the assurance record have changed shape in the model. They follow with Draft 0.8. |

Signatures are a stand-in, as in the rest of the model. Every signed object is laid out as bytes. Proofs, and the messages that carry all of this, are not.

## 5. Decisions

Decisions 1 to 9 were put to the two reviewers. Both would keep 1 to 7. The rest record what changed and what was added.

| # | Decision | The alternative |
| --- | --- | --- |
| 1 | A witness is given every leaf | A sparse or prefix tree, where absence is sound without it. More to specify. A witness could then no longer watch identity keys without also being given the changes. |
| 2 | A witness enforces seven days' notice of a new identity key, and that no site leaves the registry. It counts the days on its own clock, from when it first signed the announcement. | Leave both to the site's own watching. Then a centre and a new device can be deceived for as long as the site does not look. |
| 3 | A centre's statements about a site travel in its snapshot, not in a signed reply | A statement key at each centre, certified by the snapshot key, and a status message. Faster than an hour, and one more key online. |
| 4 | A site's generation and the epoch it took effect are public | Keep them out and lose 3.2 and the device's half of 3.3. They show when a site re-keys, and which sites use which centre. |
| 5 | A leg that a breach touches is refused, and a stored record is scored by the same rule | Count the centre for nothing in that request. A later scoring would then count a thief's claim in full. |
| 6 | A policy table must be signed under the reader's current manifest. The table held stays in force across a change of manifest, until one signed under the new manifest replaces it. | Accept one signed under any manifest in the reader's chain. Then keys retired after a compromise could still sign a table. Or drop the table with the manifest. Then a reader forgets which centres were breached, which is the unsafe direction. |
| 7 | Tree and chain hashes are the whole 64 bytes of SHA-512 | 32 bytes, as `identity_hash` is. A centre chooses its own leaves, so what matters here is collisions, and the saving is small beside a signature. |
| 8 | A reader checks a snapshot under its own manifest, counts only witness signatures made under it, and does not refuse a centre that names an older one | Refuse it. A centre that is an hour slow to take a new manifest would then be unusable for that hour. |
| 9 | Two quorums share two witnesses: three of four at the least | More than half, with the limit stated. One dishonest witness then splits two of three. |
| 10 | A change of witnesses is a sealed hand-over (2.5) | Require consecutive rosters to overlap. That fails two steps apart, and a new witness still starts from nothing. |
| 11 | A new witness compares with the newest snapshot that `2q - n` seals of the old roster name as checked | The newest sealed head. One dishonest witness and the centre then carry an unannounced change of key across a hand-over. Or the newest snapshot handed over with `2q - n` signatures. Then whoever hands them over chooses. |
| 12 | A withdrawal names its announcement, and witnesses hear one the centre ignores | Any newer record withdraws. Then a public record blocks the recovery of a lost key. |
| 13 | The epoch a generation took effect travels beside the ticket, and the site's own value is what both records must equal | In the assurance record alone. A device builds its record before any reply, so first contact would need a new layout and refresh a new message. |
| 14 | The margin for giving up is 3,900 seconds, strict, on the assumption that two clocks differ by no more than 300 | 4,200 seconds, for a site and a centre each 300 from true time. The draft's bound is between the two parties, and the centre checks it where it can. |
| 15 | No manifest drops a centre or all its witnesses, and a witness seals only what it started | Let a centre leave and return as new, or let a witness seal at nothing. Either gives a second history with every witness honest. A federation can then never retire a centre's identifier or do without witnesses again. |
| 16 | A witness checks every snapshot it missed, with its leaves, before it signs the next | Compare with the last one signed, across the gap. A change undone in between then looks lawful, and a hand-over makes it the whole roster's starting point. |
| 17 | An announcement is a key and a date, and the date does not bind the centre | Know it by its key. Then an objection, which names both, is dodged by moving the date. Or refuse a date brought forward. A centre makes the same move in two snapshots. |
| 18 | A seal carries what its witness knows: the snapshot it checked, the announcements it serves and since when, the objections it has heard | Leave each to be found again. An honest hand-over then loses the owner's objection and restarts every week of notice. |
| 19 | An inherited snapshot is taken by its hash, on the word of `2q - n` seals, and its centre signature is not checked again | Check it under the key in the manifest before. A centre whose key changed, and which published nothing before the next change of roster, can then never be started. |
| 20 | The epoch a key takes effect follows from the request: a centre accepts a request in the epoch it names or the one before, and a site takes no other epoch | Bound it by the site's clock when the answer arrives. An answer held back passes. |
| 21 | A request that waits for its answer is sent again only under the terms it was built on | Hand back the stored request whatever is asked. A device asked for profile F then pairs under T. |
| 22 | An objection is filed under the key that signed it | Under its announcement, the first one given kept. One dishonest witness's own objection then stands in the owner's place across a hand-over. |
| 23 | A seal names a site once, and one that cannot be read is not counted. No lower cap on its objections than the format's | Count every mention. One witness is then two. Or refuse to start on a bad seal. One witness then stops a roster. A cap would have to say which objections an honest witness leaves out. |
| 24 | A notice in a seal counts only for an announcement the starting registry shows, from a witness that had checked that registry | Count every notice. A witness that lagged counts an announcement since withdrawn and made again. |
| 25 | A new witness starts from the newer of what `2q - n` seals name and what `2q - n` of the old roster signed, and from nothing if there is neither | The seals alone. One seal that names an old registry then makes a roster judge again what the old one witnessed, and refuse it for good. Or a full quorum of signatures. One honest signer is all the argument needs. |
| 26 | A witness counts an announcement from when it takes a registry that shows it, forgets its counts when it catches up, and asks seven days from the snapshot that first shows the announcement | Count from the first signature. A new roster told nothing of a notice can then never sign a change the centre has already made. Keep counts across a gap. An announcement withdrawn and made again there is then served for a minute. |
| 27 | A site builds an activation request only in the epoch its component was asked for, or the next, by the asker's clock | For as long as the centre might still hold the component. A thief with the secret answers later than any centre would. Or confirm against the centre's snapshot. That shows what the centre accepted, and not when the component was issued. |

## 6. Not in this version

- **Introducers.** Certificates, the tree of at most four levels, quotas, and revocation from a stated time (section 10.4). The second registry is reserved for them, and its value length is fixed when it is defined.
- **Open issue 19.** A retirement or a revocation could be confirmed the same way as an activation: an entry in the next snapshot, keyed by a hash only the owner can compute. Not modelled.
- **Replacing a lost identity key** asks for two operators as well as the wait. The model has the wait.
- **An identity key that a thief also holds.** The thief can sign records and withdrawals, and so can withdraw every replacement the owner asks for. Loss and compromise need different procedures. Only loss has one.
- **A roster that will not seal, or a manifest issued before the roster has started** (2.5). Nothing gets a stalled centre going again.
- **A change of identity key that falls due across a hand-over.** A new roster shown too few seals that carry the notice serves it for a week of its own (2.5). A centre that makes the change sooner gets nothing signed until that week is over. The text should tell a centre to ask before it makes a change.
- **A witness that holds an objection and missed the announcement.** It refuses that step of the centre's history even where the next step withdraws the announcement, and has to catch up.
- **Which objections a witness may forget.** It keeps every one it has heard. One whose announcement is no longer shown, and whose date is too near to be announced again, could go.
- **Durable signing decisions.** A witness that forgets what it signed, after a restart or a restore, signs a second history. The text must say that a decision is stored before the signature leaves.
- **How witnesses of one roster learn of a withdrawal from each other**, and how long an owner has: a site reads its entry hourly, and the text must give an operator a time by which to act. A change of roster does carry it (2.5).
- **A centre that forks toward one site's owner** (2.6). The owner's reading at the witnesses is what catches it. Nothing makes the centre show the witnesses what it showed the owner.
- **What a witness that missed many snapshots is sent.** The model hands it every registry in between. The text can send the leaves that changed.
- **Hosts and operators' names** in the manifest.
- **The messages.** Registration, the request to a witness, seals, a fetch that needs no centre channel, and the layouts of proofs.
- **Validating a name.** The model takes the centre's look at the name as given. The intended form: a `GET` of the site's Minicrypt URL returns its signed record, which also serves as the site's own advertisement of section 7.2. A DNS record is the second way.
- **Scale.** A witness reads the whole registry each hour.

## 7. Questions for the next reader

1. Is there a way to get two histories of one centre witnessed, with at most one dishonest witness in each roster, across any sequence of manifests?
2. Can a centre and one dishonest witness get an identity key changed, in a witnessed snapshot, without seven days in which the owner could see the announcement at a witness?
3. Can anybody but the holder of a site's identity key stop a replacement, or can the holder be kept from stopping one?
4. Does `leg_clean` ever pass a leg that a thief with a kept chain key can still use, or does a record ever regain credit?
5. Can a site be brought to delete a component's secret that the centre goes on to accept, within the two assumptions of 3.2?
6. Is anything a reader acts on checked under a manifest it no longer holds? (The policy table is, by decision 6.)
7. Can a witness be brought to sign a snapshot it would have refused had it signed every one before it?
8. Can a seal make a new witness start with less than an honest old witness knew: an older registry that matters, a later time for a notice, or one objection fewer?
9. Does a site ever write down an epoch for its key that a centre chose?
10. Can a new witness end up counting an announcement from before any honest witness showed it, by any choice of seals and snapshots handed to it?
11. Is there a component a site activates whose secret was issued before the time the site's epoch for it implies?
