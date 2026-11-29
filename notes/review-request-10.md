# Request for an outside review: Draft 0.8, layer 5 in the text

Written 29 November 2026 for a reviewer who has read the design of layer 5 and not its text. Not yet sent. James decides whether and when.

## What you are looking at

Layer 5 was designed in `notes/layer-5-design.md`, modelled in `model/l5.py`, and reviewed three times. You wrote two of those reviews. Draft 0.8 puts it into the specification:

| Where | What |
| --- | --- |
| Section 10 of `drafts/Minicrypt Protocol Specification (Draft 0.8).md` | The rules: readers, the tree, witnesses, the change of witnesses, sites, devices, governance |
| Sections 12.10 and 12.11 | Every byte layout: the signed objects, the tree and its proofs, the messages |
| Sections 6.10, 7.1 to 7.5 and 9.3 to 9.5 | What layers 1 to 4 now take from layer 5 |
| Sections 13.1, 13.2 and 13.6 | The assumptions, the two new invariants, and what has and has not been run |
| `notes/draft-0.8-changes.md` | Every change, the thirteen decisions taken while the text was written (rows 32 to 44), and what the two codecs, the device and the key centre found. Its last two sections hold 37 further decisions, each a sentence an implementer could not follow. |
| `notes/review-9-assessment.md` | What became of your last review |

Two things have had no reader but their author, and they are why this request exists.

1. **The five rules that came of your last review**: an objection is filed under the key that signed it, a seal counts once and a notice counts only from a witness that had checked the starting registry, a new witness starts from what `2q - n` witnesses named or signed, a count starts when a witness takes a registry as its own, and a site builds an activation request only in the epoch its component was asked for or the next.
2. **The text itself.** Section 10 was written from the model. Nobody has yet read it as the only source.

Please read section 10 first, without the design note beside it, and note where you had to guess. Then the rest.

## Questions

Please be specific, and say where you think we are wrong. A schedule that breaks a rule is worth most, and a sentence two implementers would read differently is worth nearly as much.

### A. The five rules

1. Can a new witness end up counting an announcement from before any honest witness showed it, by any choice of seals and snapshots handed to it? (Section 10.6, "What a new witness goes on serving".)
2. Is there a component a site activates whose secret was issued before the time the site's epoch for it implies? The rule is in section 6.10, "When it was asked for", and section 9.5 computes `asked_from` from it. The asker's clock is assumption A11.
3. A new witness with no history starts from the newer of two snapshots (section 10.6, "What a new witness compares with"). Can a centre and one dishonest old witness choose between them to its advantage?
4. An objection has force only against an entry that shows the key that signed it. Is there a sequence of replacement, withdrawal and replacement in which an objection the owner made is lost, or one the owner did not make stops a lawful change?
5. "A witness that catches up forgets what it was counting." Can a centre use a witness's absence to make it sign a change sooner than seven days after an honest witness first showed the announcement?

### B. Section 10 as the only source

6. Where does section 10 leave a witness, a centre or a reader without a rule? We know of the stalls and limits in section 10.11, and of what the key centre found (findings 26 to 43 in the change note; how long a centre keeps old snapshots is still open). We want the ones we do not know of.
7. Section 10.5 lists thirteen refusals and says a witness checks every snapshot it missed by rules 7 to 13. Is the split between rules for the snapshot to be signed and rules for every step the right one? Is any rule in the wrong half?
8. Section 10.3 has a reader drop every snapshot when it takes a manifest, and keep the policy table. Is there a moment at which a reader acts on something checked under a manifest it no longer holds?
9. The rule for giving up an activation is in section 6.10, and section 10.7 points to it. Does the text there, read alone, let a site delete a secret the centre goes on to accept?

### C. The layouts

10. Find an input for any structure of 12.10 or 12.11 where the text does not settle whether a decoder refuses it. Both codecs have been brought to the text and agree on 913 refusals and 328 edge cases. The sentences their authors marked are in `notes/draft-0.8-changes.md`, under "The two codecs". We want one that neither marked.
11. A `WitnessSeal` signs the hash of its second part. A `WitnessSignature` names neither the snapshot nor the manifest. A `Withdrawal` carries the key that signs it. Does any of these let a signature made for one purpose be shown for another?
12. The manifest has no hosts and no operators' names (row 32 of the change note). Does anything in sections 7 to 10 need either to be authenticated?

### D. What is claimed

13. Section 13.2 argues two invariants, I12 and I13, from assumption A9. Is either argument wrong, or narrower than its statement?
14. Section 13.6 says what the model's tests establish for layer 5 and names four duties that no test exercises. Is anything claimed there that the tests in `model/test_l5.py` do not show?

## What would help most

In order: a schedule against any of questions 1 to 5, run against `model/l5.py` if you can; a gap under question 6; a doubtful sentence under question 10.

## What not to spend time on

- Introducers. They are not in this version (section 10.9).
- A stolen identity key. Section 10.11 says it has no procedure.
- Scale. A witness reads a whole registry each hour, on purpose.
- Layers 1 to 4, except where a rule above changes them.
