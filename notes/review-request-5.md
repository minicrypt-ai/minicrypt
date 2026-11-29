# Request for an outside review: Draft 0.5, section 12 and four new rules

Written 28 November 2026 for a reviewer who has not seen this project's working notes. Not yet sent. James decides whether and when.

## What you are looking at

Minicrypt is a symmetric-key system in which independent key centres introduce devices to sites. The specification is `drafts/Minicrypt Protocol Specification (Draft 0.5).md`. Since Draft 0.4, which you may have reviewed parts of:

1. The wire formats of section 12 were run for the first time, by two codecs written separately: `core/` in Rust and `model/wire.py` in Python. That found about forty things the text left unsaid. The record is `notes/section-12-findings.md`.
2. Draft 0.5 says them, and adds a little design. The list is `notes/draft-0.5-changes.md`, with the new design in its second table.
3. Both codecs were brought to Draft 0.5 from its text, separately, and agree on every byte and every refusal.

Both codecs had the same kind of author. That is the weakness we most want tested, and it is why question A comes first.

Please read, in this order: sections 12.1 and 12.2 of the draft, section 7.5 as far as the device's steps, then the change note.

## Questions

Please be specific, and say where you think we are wrong. A concrete input that two careful implementers would treat differently is worth most.

### A. Can section 12 be read two ways?

Section 12.1 now says that a decoder applies the rules section 12 states and no other, and that everything else is left to processing.

1. Find an input for any structure of sections 12.3 to 12.8 where the text does not settle whether a decoder refuses it. Please try this from the text before looking at either codec.
2. Is any rule placed on the wrong side? We left to processing some rules that the bytes alone would show: that tickets ascend by centre, that a request under profile T carries one ticket, that a ticket's two times are 600 seconds apart. Does leaving them there cost anything?
3. "Some structures are read in context": a first-contact response does not say whether it carries a share, and a centre's response does not carry the request type. Is there a case where a reader lacks the context it needs, or where two contexts make the same bytes valid?
4. The set of key-exchange identifiers is closed: an undefined bit is refused (5.9). The other choice is to accept an unknown identifier and treat it as broken, so that policy can add one without a new version. Which is right for a system that must outlive its first algorithms?

### B. The mode and the hybrid input (7.5, 8.4)

Draft 0.4 gave `mode` two values and no rule. Draft 0.5 has a three-row table: a new pairing in hybrid mode, a new pairing in symmetric-only mode, and a refresh, which has no share and names the mode the pairing was made in.

1. Is there a request that fits a row and should be refused, or one that fits no row and should be accepted?
2. A site applies the list of modes it runs to new pairings only, so that it can still refresh a pairing made in a mode it has since turned off. Does that let anyone keep or obtain something the site meant to stop?
3. The mode is fixed for the life of a pairing. Is there a situation, after a declared break for instance, where a pairing must change mode and cannot?

### C. Fields the model wrote or checked with no rule behind them

Four times in one day the model and the text turned out to differ with nothing run against the difference: `kex_bit` with no hybrid input, `mode`, the profile sealed with the device's policy, and one ticket under profile T. Two were fields written with no rule. Two were checks on a line no test covered. The third matters: without it a site records a federated pairing that one centre made (7.5, "Why the profile is checked twice").

1. Find a fifth. Candidates are any field that appears twice in one message or in a message and its record, and any step of 7.5 or 8.4 that says "check" without saying against what.
2. The device's policy travels sealed under a key the centres can compute (7.4). With the sealed profile now compared against the head, is there any other sealed field a centre could set to mislead the site?

### D. The four new messages (6.2, 12.2, 12.4, 12.5)

1. `Refused` is a bare header, unauthenticated, and changes no state. Is there any place in sections 6 to 8 where a party is left unable to make progress because it cannot tell a real refusal from a forged one? We know of one, the stuck site activation of 6.10, and it waits for layer 5.
2. `ComponentRequest` is unauthenticated and makes a centre store a seed for 600 seconds. Beyond rate limits, is anything needed?
3. A transfer now uses one `enrol_id` at every centre (6.7). Does that link anything that was not already linked?

### E. Signatures (5.5)

Online keys now default to SLH-DSA-SHA2-128f, on measurements from two desktop processors: about 5 ms to sign against about 100 ms for 128s, and 17,088 bytes against 7,856. Introducers stay on 128s. Signers use the hedged variant.

1. Is anything lost by the faster set that the sizes and times do not show?
2. A site signs only after a request's tickets have opened (7.5). Is 5 ms of signing per valid request still a useful lever for someone who can obtain tickets?

## What we are not asking

Layer 5 is still prose, and the combiner still has an argument and an audit in place of a proof. Both are known and listed in section 14.1. A review of either is welcome and is a separate request.

## What would help most

A list of inputs or traces, each with the section it turns on, in the order you would fix them.
