# Section 12, executed: what it showed

Compiled 28 November 2026. Until today no code used the wire formats of section 12. Three programs do now. This note records what running them showed. **Nothing in Draft 0.4 has been changed.** Every item below that touches the text is a proposal for Draft 0.5.

**Later the same day:** Draft 0.5 is written and decides every item below. `notes/draft-0.5-changes.md` says what was done about each, and what the new text showed when it was run in its turn. This note is kept as the record of what was found in Draft 0.4. Its numbers are those of Draft 0.4.

## What was run

| Program | Written from | What it covers |
| --- | --- | --- |
| `model/mc.py` | The design, over three drafts | Behaviour of layers 1 to 3, with simplified layouts |
| `core/` (Rust) | Draft 0.4 and `mc.py` | Primitives, combiner, every derivation, every structure of section 12 |
| `model/wire.py` | Draft 0.4 alone, in a separate session that saw neither of the others | Every structure of section 12 and the formulas they need |

The Rust core is compared with each of the other two:

- **Against `mc.py`:** 162 derived values over 70 steps (`model/trace_vectors.json`), in four combinations of profile and mode. All match.
- **Against `wire.py`:** 137 structure cases over 30 structures, encoded from the same fields and compared byte for byte, then decoded and compared field for field. All match. 133 derivations match.
- **Refusals:** of 280 inputs that `wire.py` lists as refused or deliberately accepted, the two decoders agree on 268. The 12 differences are in section 2 below.
- **Mutations:** 48 faults put back into the Rust core one at a time, all caught. Eight of them change a writer and its reader together, so the mutant still reads what it writes. Only the comparison with `wire.py` catches those.

**A limit on what the agreement means.** `wire.py` and the Rust core were written separately, but by the same kind of author reading the same text. Where both made the same guess, the guess is recorded in section 3 as something the text must say. It is not evidence that a person would guess the same.

## 1. A fault in the model

**`kex_bit` with no hybrid input.** Sections 7.5, 8.4, 9.4 and 12.7 each say `kex_bit` is 255 whenever `hybrid_flag` is zero. The model's device sent 1 in every symmetric-only request and every refresh. Its site accepted that and wrote it into the assurance record.

- **How it was found:** both codecs refuse what the model was sending.
- **Effect:** none on any key or level. With `hybrid_flag` zero the evaluation ignores `kex_bit`.
- **Why it matters:** the model wrote a field it had no rule for. Had the rule dropped out of the text, nothing would have noticed.
- **Fixed** in the model, with a test and two mutations. `vectors.json` is unchanged.

A second gap of the same kind is not fixed, because the text has no rule to follow: see `mode` in section 4.

## 2. Where the two readers disagreed

Twelve inputs, six questions. Each is listed in `core/tests/wire_vectors.rs`, and the test fails if the list goes out of date.

| # | Question | Rust core | `wire.py` | Proposed for the text |
| --- | --- | --- | --- | --- |
| 1 | Do `observed_channel`, `observed_subtype`, `observed_kex`, `observed_path` and `observed_hop` have ranges? | The range of the field each reports | Any value | They have the range of the field they report |
| 2 | Does `operator_level` have the range of `level`? | Yes, 0 to 3 | Any value | Yes. Add it to the table in 12.1 |
| 3 | Is `subtype` checked? | No: 12.1 gives it no range | 1 to 4 when the channel is optical, from 6.1 | 1 to 4 for optical, zero for every other channel. The model already sends zero for a transfer |
| 4 | Is there a shortest sealed part? | At least the 16-byte tag. A record at least 17. A sealed assurance record exactly 88 + 18 × count | Any length, zero included | Say that a sealed part shorter than its tag is malformed, and give the exact length of `sealed_AR` |
| 5 | What values does `close_old` take? | 0 or 1 | Any | 0 or 1 |
| 6 | What is the range of `count` in an assurance record? | 1 to 4, as for the tickets it is built from | 0 to 255 | 1 to 4 |

None of these changes a key. Each would make two implementations disagree about whether a message is well formed.

## 3. Where both readers made the same guess

The two agree, so the bytes agree, but the text does not say it. The first item contradicts the text as written.

| # | The text | What both did | Proposed |
| --- | --- | --- | --- |
| 1 | 12.1: "Associated data and transcripts cover the exact bytes sent, length prefixes included." But 6.8, 7.5 and 8.2 define the associated data as the head, and 12.6 to 12.8 put a length prefix between the head and the sealed part. | The associated data is the head. The prefix that follows it is not included. | Say so in 12.1. The affected structures are `ExchangeRequest`, `ExchangeResponse`, `Record` and `FirstContactResponse` |
| 2 | 6.6 writes `CK_{n+1} = Combine(T_add, [(1, account_id, CK_{n+1}), ...])`, with the same name on both sides. | The input is the ratcheted key of 6.8 and the output replaces it. `mc.py` does the same. | Give the input its own name |
| 3 | 6.6: `tag1` covers the "preceding body bytes". 12.6 says the body begins with `req_type` and a length. | The 51 bytes of the add request before `tag1`. `T_add` takes the 83-byte request payload and the 106 bytes of the response payload before `tag2`. `mc.py` does the same. | Say "payload", and give the byte counts |
| 4 | 6.6 never defines `AK` for an added component. | The formula of 6.4 with the new seed and the new `enrol_id`. | Write it out |
| 5 | 12.1: "Padding, where present". | Padding is required on both bodies. The padded body is a multiple of 256 bytes. A body already on a multiple gets none. The 1 MiB limit applies after padding. | Say all four |
| 6 | `kex_bit`: "a bit number from section 5.9". | Only the six bits 5.9 defines, and 255. | Say so |
| 7 | `hybrid_flag` "is 1" or "is zero". | Any other value is refused. | Say 0 or 1 |
| 8 | `QrPayload.check`: nothing says a reader verifies it. | Verified. | Say so |
| 9 | Fetch `key`: "at most 64". | 16 bytes for kinds 1 to 3, empty for kinds 4 and 5. | Give the length for each kind |
| 10 | Fetch kind 1: `data bytes<u32>` inside `payload bytes<u32>`, holding `IssueRecord bytes<u32>`. | Three nested prefixes, as written. | Confirm, or drop one |
| 11 | `issue_sig bytes<u16>`. | Its length must be the one 5.5 gives for the record's `sig_alg`. | Say so |
| 12 | Issue request: "one 32-byte seed per entry". | `n` seeds: this centre's column. | Say `n` |
| 13 | `FirstContactResponse`: `site_share` is "present when hybrid_flag is 1", but the response carries no `hybrid_flag` outside its sealed part. | The reader is told what the request asked for. | Say that the response is read in the context of its request |
| 14 | A response payload's layout depends on a `req_type` the response does not carry. Nothing says what payload goes with a non-zero `status`. | Read in the context of the request. Empty when refused. | Say both |
| 15 | The formulas of sections 6 to 8 give no field widths. | Taken from section 12: `centre_id` u16, `n` u64, `g` u32, and one byte each for `profile`, `mode`, `count`, `hybrid_flag`, `kex_bit` and `sig_alg`. | One sentence in 5.1 |
| 16 | `sig_alg` on a `SiteComponentRequest` or a `FirstContactResponse`: 12.1 allows 1 to 3, 10.3 gives online keys 2 or 3. | 1 is accepted by the decoder. | Say which layer refuses it |
| 17 | 12.1: "Each use states a maximum" for `bytes<uN>`. Three uses do. Seven do not: both `payload` fields, notice `data`, `IssueRecord`, `issue_sig`, `site_state`, Fetch `data`, `sealed_AR`. | No limit beyond the prefix width and the body limit. | Give each a maximum, or drop the sentence |

Two more, where only one program had to choose:

- **The sealed `profile`.** A `FirstContact` carries `profile` in its head and again in its sealed part. `mc.py` refuses a request where they differ. The steps of 7.5 do not say to. Proposed: add the check to step 6.
- **Hedged or deterministic signatures.** FIPS 205 defines both and the draft names neither. The Rust core takes the choice as an argument, and its tests use the deterministic one so that they repeat. Proposed: name one. Which one FIPS 205 treats as the default has not been checked against the standard here.

## 4. What nothing rules out

Both decoders accept these, because no rule in the text refuses them. Some belong to the state machine and not the decoder. The text should say which, for each.

**The one that needs a decision: `mode`.**

- 12.1 says `mode` is 1 for hybrid and 2 for symmetric-only. No section says how it relates to `hybrid_flag`.
- Both decoders accept `mode` 2 with `hybrid_flag` 1 and a device share.
- The model never checks `mode`, not even its range, and never sends 2. Its symmetric-only pairings carry `mode` 1 with `hybrid_flag` 0.
- `mode` is in `ctx_pair` and in the assurance record, so nobody can change it in transit. What is missing is any statement of who checks it against what.
- Proposed rule: `mode` 2 requires `hybrid_flag` 0. `mode` 1 requires `hybrid_flag` 1, except in a refresh. A site refuses a mode it does not run. This needs the model changed first, with a test and a mutation, in the usual order.

**Others:**

| Structure | Accepted | Where a rule could live |
| --- | --- | --- |
| `FirstContact` | `hybrid_flag` 1 with `kex_bit` 255, or with `kex_bit` 0 (a classical exchange alone) | Decoder: under MC1 a hybrid request names bit 1 |
| `FirstContact` | Tickets in descending order, the same ticket twice, a ticket for another site | Already refused in processing (7.5 step 3, and `Combine` refuses repeated tags). Say that the decoder does not check them |
| `FirstContact` sealed part | `refresh_of` zero with `base` or `ar_hash` not zero | Decoder |
| `QrPayload`, `IssueRecord` | The same `centre_id` twice, any order | Decoder: distinct and ascending |
| `QrPayload` | Transfer flag with a non-zero `introducer_id` | Decoder |
| `ComponentRecord` | Network channel with a non-zero `introducer_id` and `kex_bit` 255. Direct channel with a `kex_bit`. 12.3 says what these are "for network" and not otherwise | Decoder |
| `SiteComponentRecord` | TLS path with a `hop`. Relay path with a `kex_bit` | Decoder |
| `LegClaim` | Undefined bits 5 to 14 of `kex_alts`. Any `lineages` | Say whether undefined bits are refused or ignored. This decides whether a bit can be added later |
| `AssuranceRecord` | Entries in any order | 9.4 should give the order. Both programs use ticket order |
| `TicketBody` | `expires_at` before `issued_at` | Processing |
| `Record` | `seq` of 2^24 or more, against the limit of 5.4 | Processing |
| Response body | `notice` 255. `accepted` 200. A payload with a non-zero `status` | `notice` values, the meaning of `accepted` and the content of `site_state` are defined nowhere |

## 5. Structures the text does not have

An implementation needs these and section 12 has no bytes for them.

1. **The network component request** of 6.2: "A device asks a centre for one over TLS."
2. **Any refusal** of an `ActivateRequest`, `SiteActivateRequest`, `SiteComponentRequest`, `FirstContact` or `SessionOpen`. 7.1 says what a failure response must not reveal. No section says what it is.
3. **`SiteComponentReply`** is 48 bare bytes with no header, alone among the messages.
4. **Transfer.** 6.7 has the old device pick "an `enrol_id` and `t`" for each centre. `QrPayload` has one `enrol_id` for all centres. One of the two is wrong. A transfer payload's `introducer_id` is not stated.
5. **The status reply** for a stuck site activation. Already known, and listed for layer 5.

## 6. Names

- **`fc_hash`** is 64 bytes in `FcRespHead` and 32 bytes in the cancel and cancelled records.
- **`issued_at`** in a `SiteComponentRequest` is the time of the request, not of any issuance.
- **`max_age`** in 7.1 is `max_age_days` in section 12. The key `K_fc_rsp` has the label "MC1 fc resp".
- **Policy fields change order.** The sealed part of a `FirstContact` has `min_centres` then `tolerance`. An assurance record has `tolerance` then `min_centres`. Not an error, and a mutation now guards each. Aligning them would cost one change to a structure.

## 7. What execution confirmed

- Every byte count stated in section 12 is right.
- "About 9 KB" for a hybrid first-contact response (7.5): 9,219 bytes with one ticket, 9,237 with two, under `sig_alg` 2.
- The key and signature sizes of 5.5 and the share sizes of 5.6, from real SLH-DSA, X25519 and ML-KEM-768. The key exchange matches OpenSSL on four cases.
- The combiner condition holds over a whole walk of layers 1 to 3 in the wire formats, including on an attacker's requests. With the pair context of Draft 0.3 the same audit reports a violation.
- Layers 1 to 3 can be carried end to end in these structures: two device activations, a later site component, tickets, a first contact, a session, an advance, a refresh, a cancel.

## 8. What this does not show

- **Nothing new about security.** Every finding here is about two implementations agreeing on bytes. The security of the design rests where it did: on the model, the symbolic proofs, and the review still wanted for the combiner.
- **SLH-DSA is not checked against a second implementation.** Sizes and round trips only.
- **The Rust core has no state machines.** It has the formulas and the structures. The rules of sections 6 to 8 that say when to accept a message exist only in `mc.py`.
- **The agreement of two codecs is weaker than it looks**, for the reason given at the top.
