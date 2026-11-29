# Start here: break layer 5

You are asked to attack a design, by running it. This file says what to read, what is claimed, what is already known, and what counts as a finding. Written 28 November 2026, for the head of branch `draft-0.5`.

## What this is

Minicrypt establishes shared symmetric keys between parties that have never met, without relying on public-key key agreement. `HANDOFF.md` sections 1 and 2 give the whole picture in two pages. You do not need more of it than that.

Layer 5 is the public part: who the key centres and witnesses are, which identity key belongs to which site, and what each centre has accepted. It exists only as a Python model. Two outside reviews of its first version found serious faults. All were reproduced and repaired this week. **Your job is to break the repaired version**, and above all the repairs themselves, which nobody outside has read.

## Read, in this order

1. `notes/layer-5-design.md`. The design as modelled. Section 7 lists six questions. They are the brief.
2. `notes/review-7-assessment.md`. What the two reviews found and what was done. It tells you what is already known, so that you do not find it again.
3. `model/l5.py`. About 1,100 lines. The classes are `Reader`, `Witness`, `Publisher` (a centre's layer 5), `DeviceView`, and the tree and parsers above them.
4. `model/mc.py`, only for layers 1 to 4 where layer 5 touches them: `leg_clean`, `leg_renewed`, `dead_legs`, `record_level`, `confirmed_generation`, `Site.component_give_up`, and the site's and device's use of them in `Site.first_contact` and `Device.fc_build`.
5. `model/test_l5.py`. Its helpers (`world5`, `publish`, `new_site`, `new_device`, `pin`, `next_manifest`, `witness`) build a world in a few lines. Every function that takes `with_rule` is an attack that worked before a rule existed. Read three or four: they are the form your own should take.

## Run

```
cd model
PYTHONDONTWRITEBYTECODE=1 python3 test_l5.py            # 35 tests
PYTHONDONTWRITEBYTECODE=1 python3 test_model.py         # 42 tests
PYTHONDONTWRITEBYTECODE=1 python3 mutation_check_l5.py  # 55 faults put back, each caught
PYTHONDONTWRITEBYTECODE=1 python3 mutation_check.py     # 52
PYTHONDONTWRITEBYTECODE=1 python3 sweep.py              # every refusal removed in turn, about a minute
```

Python 3 with the `cryptography` package. Signatures in the model are a keyed stand-in: `sign(key, label, message)` and `verify` with the same key. Treat a key as known only to its holder. Forging one is not a finding.

## What is claimed

Each claim is something you can try to falsify with a script. The rule switches in `l5.RULES5` and `mc.RULES` stay at their agreed values (`l5.AGREED5`, `mc.AGREED`): an attack that needs a rule turned off is the fault that rule was written for.

**The attacker.** Controls the network. Runs any number of centres, with their snapshot keys. Has at most one dishonest witness in each roster: a witness whose key the attacker uses freely. Has every public object ever published. For claims 7 and 8, also holds a site's chain key at one centre, copied during a breach that governance has since declared ended. Does not hold a threshold of governance keys, a site's identity key, or a second witness key of one roster.

1. **One history.** For one centre, no two snapshots that are not ancestor and descendant are both accepted as witnessed, by any two honest readers, each holding any manifest of the chain. This must hold across any sequence of manifests that each pass `parse_manifest`, with witnesses joining and leaving in any order, sealing or failing to seal, catching up, and being away.
2. **One answer.** Under one witnessed snapshot, no key is shown present to one reader and absent to another, or present with two values.
3. **Seven days.** No witnessed snapshot shows a site with an identity key other than the one it registered with, unless honest witnesses were serving a snapshot that showed the announcement for at least seven days before, by their own clocks.
4. **The owner's objection.** Only the holder of a site's identity key can stop an announced replacement. A holder who shows a withdrawal to two honest witnesses of four stops it: no witnessed snapshot then shows the change that announcement promised.
5. **Nothing stale.** A reader never acts on a snapshot from a centre its manifest does not name as active, from a centre it has caught signing a fork, under a manifest it no longer holds, or older than one it has accepted.
6. **A pin is what it says.** A device with a profile F pin for a site holds a key that two centres with different operators each showed, under witnessed snapshots in date, and a first contact under profile F cannot be built on less.
7. **A kept key earns nothing.** After governance declares a breach of a centre ended, whoever kept a site's chain key there cannot produce a record at the site, or leave an honest record at either end, that scores above 0 on that centre's leg under any policy table that lists the breach, at admission or at any later scoring.
8. **No stranding.** A site does not delete the secret of a component that the centre then accepts, provided the two clocks differ by no more than 300 seconds and the centre reports truly what it accepted.
9. **The tests have teeth.** No check in `l5.py`, or in the functions of `mc.py` listed above, can be removed or weakened without a test failing. `sweep.py` removes whole refusals. Look for what it cannot see: one clause of a compound condition, a comparison off by one, a value taken from the wrong object.

## Already known. Do not report these.

- Two dishonest witnesses of four split a quorum of three. That is the stated limit (`split_quorum`, `poisoned_handover`).
- If fewer than a quorum of a roster seal a centre, the next roster cannot start it. A witness that takes the next manifest before it has started a centre has no seal to give. Both stall a centre. Neither is a finding unless it forks one.
- A manifest cannot drop a centre, or go from witnesses to none. The four forks that led to those rules are in `test_the_chain_of_rosters_is_unbroken`.
- Whoever holds a site's identity key can withdraw every replacement. A stolen identity key has no procedure.
- On an operator's path nothing checks the 300-second bound between a site's clock and a centre's.
- A centre that lies about which activation it accepted can strand a site. Witnesses attest to what was published.
- A centre that states a wrong epoch beside a ticket stops that pairing from committing. Any centre can refuse service.
- Every record made on an unrenewed key after a breach began scores 0 on that leg, the honest ones too.
- A witness reads the whole registry every hour.
- Not modelled at all: introducers, the messages that carry these objects, how a name is validated, two operators' approval of a replacement, what a witness keeps across a restart, how witnesses tell each other of a withdrawal.

## Where the author has looked least

None of these is known to fail. They are where the repairs are newest or the cases were not enumerated.

- A witness named in manifests 1 and 3 and not in 2. What it holds as "the manifest before", what its seals are addressed to, and what it compares with when it returns.
- A witness that skips a manifest, or learns of two at once. `Witness.start` with a parent it was handed and did not check.
- A centre added by a manifest, which every witness opens at once with no history. Whether anything but the manifest says it is new.
- A change of quorum with no change of roster, and two manifests in quick succession with no snapshot between them.
- An announcement that is pending across a change of witnesses. Whose seven days count.
- `Witness.catch_up` used together with `Witness.begin`, in either order, and `catch_up` as a way to move a witness's comparison point.
- A seal names the manifest it is addressed to and not the one it was made under. Whether a seal can serve a hand-over it was not made for.
- The same replacement announced, withdrawn, and announced again with the same date. Announcements that alternate between two keys.
- Times at the edges: exactly 300 seconds, exactly seven days, a snapshot dated the same second as the last.
- The floor a witness takes from seals against the snapshot it compares with, when they are far apart.
- `DeviceView.pin` called a second time, and records of equal number arriving by different paths.
- The epoch stated beside a ticket: anything a centre, or a device, gains by a value that is wrong in either direction, beyond stopping the pairing.
- A site that joined, or renewed, within minutes of the end of a breach, with each clock at the edge of its allowance.

## What counts as a finding

A script. Put it in a new directory `model/adversary/`, one file for each finding, importing `l5`, `mc` and the helpers of `test_l5`. It builds a world, runs the attack with the rules at their agreed values, and ends with an assertion that states the claim it breaks, so that it fails today and would pass once the fault is fixed. Say in a docstring which claim, what the attacker needed, and the smallest set of steps.

Rank what you find by what it lets an attacker do, not by how it was found. Three grades are enough:

- **Breaks a claim** within the attacker's stated powers.
- **Breaks a claim with more power than stated**, and say exactly how much more. A claim that falls to two dishonest witnesses in a way one roster's limit does not explain belongs here.
- **A test without teeth**: a mutation that survives. Give the patch.

Also wanted, in a short note `model/adversary/NOTES.md`: any claim above that you tried seriously to break and could not, with what you tried. A list of attacks that failed is worth as much to the author as one that succeeded. And any place where the design note says something the model does not do.

## Rules

- Change nothing outside `model/adversary/`. Do not edit `l5.py`, `mc.py` or the tests: copy what you need to patch into your own script, as `mutation_check_l5.py` does with `mutate`.
- Do not run `trace_vectors.py`, and do not regenerate any vector file.
- Make no commits. Do not read or print any `.env` file.
- Report what you ran and what it printed. An attack you reasoned about and did not run is a suggestion, and say so.
