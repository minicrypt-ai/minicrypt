# Draft 0.4: the list of changes

Compiled 27 November 2026. Draft 0.4 writes into the text what has been settled since Draft 0.3, and nothing else. Every item below is already in the model with a test, or proved, unless marked otherwise. Nothing here is a new design decision.

Sources: R3 is `reviews/neon_2.md`, R4 is `reviews/neon_3.md`, M is the Python model, S is the Tamarin model.

## Changes to the protocol

| Section | Change | Source |
| --- | --- | --- |
| 5.3 | A new input kind, 10, for the value a site derives when it adds a later component | M |
| 5.6 | The site validates the ML-KEM encapsulation key as FIPS 203 requires | R3 |
| 6.10 | The activation request names the site's epoch. The centre accepts its own or the next. A refusal for the epoch is not a failed attempt. | R3, M |
| 6.10 | A component request over TLS carries a time and a label under the signature and is single-use. A retry gets the same reply, over the same key exchange only. | R3, R4, M |
| 6.10 | An unused component expires after an hour. The stored reply is deleted with it. | M, R4 |
| 6.10 | A later component is mixed with a value derived from the chain key at the request's epoch, not with the chain key at the epoch before the change | M, R4 |
| 6.10 | A site keeps and resends every activation request until one is answered. It builds a new one only when its clock has entered a later epoch. | M, R4 |
| 6.10 | The centre keeps its latest activation response until the site activates a later component | R4 |
| 6.10 | The proof of the chain key covers every byte before it. The order of checks is fixed. | R3, R4 |
| 7.1, 8.4 | A refresh runs under the stricter of the stored policy, the device's and the site's. It may raise a pairing from T to F and never lowers anything. The stricter maximum age is the smaller one that is not zero. | R3, R4, M |
| 7.4 | The pair context carries a hash of the ticket bytes | R4, M |
| 7.5 | The device builds the record it expects from its tickets and the site's published policy, checks the signature, and only then runs the key exchange | R3, M |
| 8.4 | The cancel record carries no time. The site keeps a cancellation for 1,800 seconds. | R3, M |
| 9.4 | The assurance record carries the whole effective policy: four more bytes | R4, M |

## Corrections to statements

| Section | Correction | Source |
| --- | --- | --- |
| 4.2 | A single centre in symmetric-only mode learns the key and can then impersonate either side inside sessions. It cannot stand in for the site at first contact. | S |
| 4.2 | A centre can always open its own, separate pairing with a site. That is by design. | R3, S |
| 7.4 | The first stage of the pair root meets the combiner's condition because the context fixes every input, not because each contribution is used once. The second claim was false at the site. | R4 |
| 7.4 | `identity_hash` is defined in 12.9, with its label | R3 |
| 7.5 | Why the signature covers the request hash, in both modes. In hybrid mode it is what keeps the two ends in agreement once the key exchange is broken. | S, R4, M |
| 7.5 | The site repeats the `policy_version` check. The public first-contact endpoint refuses a request that names a pairing to refresh. | R3, R4 |
| 8.4 | A refresh runs steps 2 to 7 of 7.5, not 1 to 7. `kex_bit` is 255 whenever there is no hybrid input. | R3 |
| 9.4 | `established_at` is computed by the device from its tickets. The tolerance sentence is replaced by the policy rule. | R3 |
| 13.6 | What is established now includes the Tamarin results for first contact, with their nine abstractions | S |
| 14.1 | Open issues updated: first contact analysed against an active attacker; section 6.10 modelled; the request-hash question closed | S, M |
| 14.2 | Two checklist lines were wrong: the device does compute `established_at`, and section 7.5 had the signature after the key exchange | R3 |

## Wire formats (section 12)

| Structure | Change |
| --- | --- |
| `SiteActivateRequest` | Adds `E u32` before `site_auth`: 143 bytes |
| `SiteComponentRequest` | Adds `issued_at u64` before `sig_alg`. The signature covers a label, `"MC1 site comp"`, and all preceding bytes. |
| `AssuranceRecord` | Adds `min_centres u8`, `min_assurance u8`, `max_age_days u16` after `tolerance`: 72 + 18 × count bytes |
| Cancel record | `fc_hash(32)`, `base u64`. No `keep_until`. |
| Fetch, kind 1 | The layout of the returned data is given |
| Labels | Adds `MC1 site mix` and `MC1 site comp` |

## Left open, stated as open

Not for Draft 0.4 to solve. It should say so plainly.

1. A site cannot safely give up on a stuck activation. It needs an authenticated status reply from the centre. With layer 5.
2. How an operator is authorised for a site. With layer 5.
3. A device with an old copy of the site's policy sees a failed signature at first contact and cannot tell it from a forgery.
4. The site declares for itself whether a component was entered at a console.
5. A site whose clock is slow refuses tickets for the new epoch for as long as it is slow.
6. The symbolic model treats each profile and mode separately and the combiner as perfect.

## Not changing

- The architecture, the five layers, the profiles, the primitives.
- Sections 1, 3, 9.5, 10 and 11, apart from cross-references.

## Written, 28 November 2026

Draft 0.4 is `drafts/Minicrypt Protocol Specification (Draft 0.4).md`. Every item above is in it. Sections 3 and 11 are identical to Draft 0.3, and sections 6.1 to 6.9 are too.

The text was checked against Draft 0.3 section by section, and the rules of section 6.10 against the model's code for site components. Every cross-reference points at a heading that exists, and every label used in a formula is in the list in 12.9.

### Changes this list did not foresee

Each follows from an item above. None is a new decision about the protocol.

| Section | Change | Why |
| --- | --- | --- |
| 12.2 | The header version is 4 | Five structures changed, and the draft says drafts are not compatible with each other. Draft 0.3 used 3. |
| 4.2 | "Recorded permanently" became "recorded" | A refresh may raise a pairing from T to F |
| 5.3 | Input kind 1 no longer covers a site's chain key | Kind 10 replaces its only use at a site |
| 5.5 | A sentence saying every message an online key signs starts with its own label | It states the rule behind `"MC1 site comp"` and `"MC1 fc sig"` |
| 8.1 | The site stores the effective policy with a pairing | The refresh rule needs it. The model already did this. |
| 10.6 | Three layer 5 items added to "not yet specified" | Operator authorisation, the status reply, and prompt distribution of a site's policy all wait for layer 5 |
| 13.3 | A fourth qualification: a site waiting on an activation holds the inputs to its next chain key | It is the one exception accepted with option C in the fourth review's assessment |
| 14.2 | Checklist items for section 6.10 and for the new first-contact and refresh rules | The checklist lists what the model enforces |
| Throughout | Sentences saying what Draft 0.2 got wrong are removed | Section 2.1 now has one table covering all four reviews |

### Found while writing

Two places where a first wording did not match the model. Both were corrected before the draft was saved.

- Section 6.10 listed the epoch check and the proof of the chain key as applying to every activation. For a site's first component there is no chain key, and the centre checks only that the proof field is zero.
- Section 6.10 said both sides delete the mixed value and the component secret when the change takes effect. A site whose response arrives late must keep them until then.

A third was an arithmetic slip in the reason for 1,800 seconds in section 8.4. The figure it must exceed is 1,200: 600 of ticket life and 300 of clock difference on each side.

