# Request for an outside review: site key changes and the symbolic model

Written 27 November 2026 for a reviewer who has not seen this project's working notes.

## What you are looking at

Minicrypt is a symmetric-key system in which independent key centres introduce devices to sites. The specification is `drafts/Minicrypt Protocol Specification (Draft 0.3).md`. Since that draft, three things have been done:

1. A third review (`reviews/neon_2.md`) was assessed and its points fixed in an executable model (`model/`).
2. Section 6.10 of the draft, site key components, was modelled for the first time. That found four faults and led to three changes. The record is `notes/section-6.10-findings.md`.
3. First contact was analysed in Tamarin (`symbolic/`).

The draft text has not been changed. We would like the changes checked before they are written into it.

Please read, in this order: section 6.10 of the draft, `notes/section-6.10-findings.md`, `symbolic/README.md`.

## Questions

Please be specific, and say where you think we are wrong. A finding with a concrete trace is worth most.

### A. The change to how a later site component is mixed in ("option C")

The draft builds the new chain key from the old chain key at the epoch before the change. We propose building it from a value derived from the chain key at the epoch the request names. The formulas and the argument are in the findings note.

1. Is the claim correct that the guarantee is unchanged: the new chain key is secret if either the old chain or the component is?
2. Is there an attacker, at any point between the request and the change taking effect, who is better off under option C than under the draft?
3. Does holding the derived value `m` weaken forward secrecy of the site chain in any way we have missed?
4. Can a site still be stranded? We found one way (a site that builds a second request and forgets the first) and made it a rule and a test. Are there others, given only the stated assumptions about storage?

### B. Naming the epoch in the activation request

5. The centre accepts a request naming its own epoch or the next, and derives the next chain key for that one check. Does that open any replay or confusion between epochs or generations?
6. A refusal for the epoch is not counted as a failed attempt. Can that be used to guess a component secret without limit?

### C. The dated, single-use component request

7. Is a time, a label, a nonce cache and identical replies to identical requests enough? Is one hour a sensible life for an unused component?

### D. The symbolic model

8. `symbolic/README.md` lists nine abstractions. Does any of them hide an attack on first contact? We are least sure about A9, where each profile and mode is a separate theory, and A2, where the combiner is a free function.
9. One broken variant is undetermined: with the request hash left out of the site's signature, in hybrid mode, the prover finds neither an attack nor a proof. Is there an attack?

### E. Policy at refresh

10. A refresh now runs under the stricter of the pairing's stored policy, the device's current policy and the site's published one, and may raise a pairing from profile T to F but never lower it. Is there a way to end with the two sides holding different policies, or with a pairing weaker than either side intended?

## What we already know is missing

No need to report these again:

- Layer 5 is described and not designed. How an operator is authorised for a site belongs there.
- Activation, the centre channel, sessions, advance and refresh are not in the symbolic model.
- Nothing has been reviewed by a human cryptographer.
