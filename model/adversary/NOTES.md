# Layer 5 review, round 8

Three snapshots, all on `draft-0.5`: the committed model (`d925707`; `model/` identical at `0127916`), which the first pass attacked; the draft repairs of 23:48–23:54 (`served_notice`, `dated_announcement`, `seal_carries`); and the `effect_epoch` rule of 23:58–23:59, written in answer to this round's finding below. `mc.py` is untouched by the first of those and changed only by `effect_epoch` in the last.

**The draft repairs close all six first-pass findings and the claim-7 fault below.** What is open at the end of this pass: two teeth gaps in the stock tests (a proof of absence and a pin), one swept refusal of the draft with no test (a brought-forward announcement), and one of `effect_epoch`'s two new refusals is covered only by this round's script — see the sweep section.

## The epoch a generation took effect — found, and closed by `effect_epoch`

| Claim | What the check established | Repair, and its teeth |
| --- | --- | --- |
| 7. A kept key earns nothing | A site's account of the epoch its generation took effect is the centre's own word, taken from the activation response (`record[45:53]`, at `Site.component_finish`) and never checked against the site's clock, although the same exchange carried the site's date and so proved the two clocks within SKEW. A breached centre reports the first generation's effect epoch six hours late, in the response and in its own state and entry alike; every witness signs the entry, and the site agrees with it, because its own value came from the same place. After governance declares the breach ended, the chain key kept from it pairs at the site at level 3, and the record still scores 3 a week on. With a true epoch the same thief is refused ("ticket"), so the lie is the operative step. The lie also holds renewal shut: the site's chain runs six epochs ahead of its clock and the centre refuses every re-keying with "epoch" until the clock catches up, so the thief's window is at least six hours even if the site re-keys at once. [Late epoch](late_epoch.py) | `RULES["effect_epoch"]` closes it: the epoch the key takes effect must follow from the epoch the site's own request named, and the site refuses a response that reports another. With the rule, the script passes (control `(False, None, None)`, attack refused at `component_finish`); with the rule's site-side refusal removed from a scratch copy, the script fails again and both stock suites still pass — so [late_epoch.py](late_epoch.py) is the teeth for that check, which `sweep.py` cannot see (below). Both suites are green with the rule in. |

This answers question 4 of design note §7: `leg_clean` passed a leg that a thief with a kept chain key could still use, whenever the breach reached the centre's activation service.

## The first pass, and what the draft repairs did with it

| First-pass finding | Against the committed model | Against the repaired trees |
| --- | --- | --- |
| 3. Seven days: all four witnesses counted 120 seconds of the owner's week before any of them received the announcement. [Notice clock](notice_clock.py) | Reproduced: 4 signatures on the change | **Closed.** The cutover at the announced date now takes 0 signatures ("too few witnesses"); the script's own step at [line 37](notice_clock.py) needs updating to expect the refusal. |
| 4. Owner's objection: two outgoing witnesses held the signed withdrawal; all four successors started with zero copies of it. [Withdrawal handover](withdrawal_handover.py) | Reproduced: incoming 0/4, change witnessed | **Closed.** The objection crosses the handover in the seals: outgoing 4/4 (the roster inherits it at `begin`, which is why the script's `before == 2` is stale), incoming 4/4, the change 0 signatures and refused. |
| Roster replaced in the final hour of an announced rotation: `[0, 0, 0]` after the change. [Scheduled rotation](rotation_during_notice.py) | Reproduced | **Closed:** rotated `[0, 4, 4]` — the incoming roster completes the wait an hour late. |
| Centre snapshot key and full roster rotated together: `signature` for a genuine checkpoint. [Centre key rotation](centre_key_rotation.py) | Reproduced | **Closed:** `_take_head` verifies the inherited head under the parent's key. |
| Two roster replacements between publications: successors refused to start. [Consecutive handovers](consecutive_handovers.py) | Reproduced | **Closed:** the newest registry `need` of the seals say they checked is the start. |
| Serving a signed head required the signing key. [Read-only witness check](serve_signed_snapshot.py) | Reproduced | **Closed:** `_sign_last` caches, `latest` serves. |

## Four gaps in the stock tests

Two were closed by the draft's new tests; two are open. Every second-pass script runs each suite twice from a scratch copy, unmutated and mutated, and compares failure sets, so a suite that fails on its own cannot masquerade as catching the mutant — the draft's `test_an_announcement_is_a_key_and_a_date` was failing at its own 23:50 snapshot ("a snapshot is later than the one before": the `publish` after `hear_withdrawal` runs in the same second as the announcement snapshot; fixed by the 23:54 tree).

| Mutation, applied to a scratch copy | Status |
| --- | --- |
| In `Reader.overdue`, the newest cached timestamp in place of the requested centre's. [Patch and check](overdue_per_centre.py) | **Closed** by the draft's new `test_small_limits`. |
| In `parse_record`, `nc > 9` for `nc > 8`. [Patch and check](record_certificate_limit.py) | **Closed** by the same test. |
| In `check_proof`, the upper side of the either-side comparison made inclusive (`key <= above`). [Patch and check](absent_above.py) | **Open, every tree.** The site's own leaf, shown as the upper neighbour with the one below it, proves a site that is there absent under a root every witness signed. The stock tests ask a present key against both neighbours only from below (`test_presence_and_absence`, the key equal to the lower leaf). `resplit_neighbour` again, one byte wide, in the reader's half. Test: a present key asked with its own leaf as `above` refused. |
| In `DeviceView.pin`, `r["version"] < e["version"]` for `<=`. [Patch and check](pin_same_number.py) | **Open, every tree.** One answer whose record is another of the entry's own number is taken quietly: pin made, no alarm. The stock tests reach the rule with two answers of one version, which raises by the two-records path, and with older records; a single answer at an equal version is untested. Attacker: the network alone, swapping the record bytes in one centre's answer. Test: a T-pin whose answer carries a same-number different-bytes record refused. |

## The sweep over the repaired trees

Against the draft repairs: `212 refusals ...: 208 caught, 2 allowed with a reason, 2 not caught`. Against the tree with `effect_epoch`: `214 refusals ...: 209 caught, 2 allowed with a reason, 3 not caught`.

| Not caught | What it is |
| --- | --- |
| `component_finish`: `accepted not in (attempt['epoch'] - 1, attempt['epoch'])` | The site-side half of `effect_epoch`, with no stock test. [Late epoch](late_epoch.py) is its teeth: with the refusal removed the attack lands (exit 1) and both suites still pass; with it in, the script passes. Wire it into the suite set, or fold its scenario into `test_l5`. |
| `l5._identities`: the brought-forward refusal | A rule with no test. On the committed model `test_identity_replacement` caught it; the draft's floor check now refuses a moved-earlier date only inside its own window, so a date moved from ten days out to eight is signed. Seven days' served notice still holds, but the announced date no longer binds the centre, and the owner that plans to object by the announced date is cut over first (design note 2.3: "It refuses an announcement brought forward"). Test: announce due `T + 10d`, publish, move the date to `T + 8d`, publish, and expect "an announced change was brought forward". |
| `l5.begin: at == (0, Z64)` | Redundant: with `at == (0, Z64)` the `base` list is empty and `not base` refuses the same case. Add it to `ALLOWED` with that reason, or drop the clause. |

## Checks that held

| Claims | What was run, at agreed rule settings |
| --- | --- |
| 1, 5, 6 | A `3/4 → 4/5 → 3/4` transition with a returning witness kept one ordinary history; the device refused its cached entry until it fetched again; a T-to-F pin upgrade kept a newer signed record; both ends completed the F pairing. |
| 1, 3 | A witness in rosters 1 and 3, absent from 2, returned and began from roster 2's seals, then refused the legitimate cutover made in its absence ("an identity key changed without being announced"): it compares with the last snapshot it signed itself, two rosters old. The other three witnesses still reached the quorum, so the stale witness stalls alone and forks nothing. Its stale `noticed` and `withdrawn` stay sound: an announcement it signed seven days before the cutover it may accept, and a withdrawal it heard it still holds against the change. A witness that inherited its head serves `latest` with no witness signature of its own, so the owner's independent read is unwitnessed for up to an hour at a handover — bounded by `SNAPSHOT_EVERY`, worth a word in the text. Run in the second pass; not kept as a script. |
| 1 | Seals that claim a comparison registry they never checked cannot move a new roster off the history: `_ancestors` binds every claimed `checked` head to the sealed top by hash, and the hash-chain down from a witnessed head is forced line by line, so an unwitnessed body cannot be spliced in below it. A dishonest sealer's inflated first-served claim cannot inflate the inherited notice clock: `sorted(times)[need - 1]` is the need-th smallest, and with at most one dishonest sealer an honest claim is always among the smallest `need`. By reading `begin` and `_ancestors`, then probing the returning-witness case. |
| 2 | 411 membership and absence queries matched an independent dictionary across 15 tree sizes, including the empty registry, boundary keys and gaps. |
| 7 | 86,400 renewal calculations covered every second of an epoch, three clock offsets, four activation delays, and first and later generations; a component issued at breach end never earned credit, each with a positive control. The late epoch above is the one input those calculations did not vary. |
| 7, device half | The centre's word beside a ticket reaches only the device's own rows, and a wrong value there stops the pairing: `fc_finish` checks the site's signature over the device's own record and then `eq(mine, ar)`, and a refresh compares `H(ar)`. What both ends keep is the site's account — which is why the fault above had to attack the site's account itself. By reading `fc_finish` and `first_contact`, then by the late-epoch experiment. |
| 8 | In 74 end-to-end cases across both delivery paths, the site retained the secret through its cutoff and the centre refused activation after expiry, at both limits of the 300-second assumption and their adjacent seconds. |

No break of claims 1, 2, 5, 6 or 8 was found.

## Questions from source inspection

- **Which registry did the departing roster check?** A seal commits to a chain head. The draft's `begin` selects the newest registry that `need` of the seals *say* they checked; ancestry and signature count do not establish that the newest qualifying registry on the history was supplied. The hash-chain argument above says a claimed registry cannot be off the history, but an old one can be supplied — a witness away since before a centre-key rotation makes its roster's base unverifiable under the parent's key, and `begin` refuses. Bounded, but worth a test at a rotation. [Witness.begin](../l5.py#L650)
- **Which policy survives a manifest change?** The reader clears snapshots but retains its policy and applied endpoint settings. Existing tests permit a re-witnessed snapshot before the new table arrives. Specify the old table's validity for question 6 of §7. Claim 5 addresses snapshots. [Reader.accept_manifest](../l5.py#L432) · [Transition test](../test_l5.py#L1130)
- **What profile does a retry promise?** The layer-5 wrapper checks the requested profile; the underlying device looks up a pending request by site before checking its profile. Bind retries to the saved parameters. [Device.fc_build](../mc.py#L1255)

## Run record

All suites and scripts ran on `ryzen.local`, bytecode writes disabled, from scratch copies whose `test_model.py` omits its final vector-export lines. The committed-model scratch was `~/minicrypt-r8`, the repaired-tree scratch `~/minicrypt-r8-fixed` (rebuilt fresh for the `effect_epoch` tree: `mc.py` and `test_l5.py` of 23:58/23:59).

| Command | Output |
| --- | --- |
| Committed model: the five suites | `test_l5` 35 ok; `test_model` 42 ok; 55 and 52 mutations all caught; `sweep.py` 208 caught, 2 allowed, 0 not caught. All exit 0. |
| `effect_epoch` tree: the five suites | `test_l5` 41 ok; `test_model` 42 ok; `mutation_check_l5` 64 caught (the harness grew with the code); `mutation_check.py` 52 caught; `sweep.py` `214 refusals ...: 209 caught, 2 allowed with a reason, 3 not caught`. |
| `python3 -B adversary/late_epoch.py` | Committed model and the 23:48 draft: exit 1 at `claim 7: a chain key kept from a breach pairs at the site at level 3 ...`, after printing `control (true epoch): (False, None, None)` and `attack (epoch 6 late): (True, 3, 3)`. `effect_epoch` tree: exit 0 — the control refuses and the lied-to activation is refused at `component_finish`. With the rule's site-side refusal removed from a scratch copy, exit 1 again and both suites still pass. |
| `python3 -B adversary/absent_above.py` | exit 1 at `both existing suites pass with a present key proved absent by its own leaf as the upper neighbour`, on every tree, the baseline failure set empty. |
| `python3 -B adversary/pin_same_number.py` | exit 1 at `both existing suites pass with an equal-version record taken for the entry's own`, on every tree, the baseline failure set empty. |
| The six first-pass finding scripts | Against the committed model, each printed its observation and exited 1. Against the repaired trees: the four handover and notice findings pass (exit 0); `notice_clock` and `withdrawal_handover` stop at their own now-stale steps, described above. |
| The two first-pass mutation scripts | Against the committed model, both mutants survived (exit 1). Against the repaired trees, both are caught by the new `test_small_limits` (exit 0). |
| `python3 -B adversary/check_boundaries.py` | Four passing groups, exit 0, on every tree. |
