# Minicrypt: review brief

Minicrypt is a small plan B for the day classical public-key cryptography fails. A device and a site agree on a key from secrets that several key centres each hold a piece of, using hash functions alone, with a hybrid key exchange mixed in while one still holds. It does not replace TLS.

This brief is for a cryptographer with an hour. It names the three places where we most want to be shown wrong, at twenty minutes each. No human cryptographer has reviewed any of this. Every review so far was by a language model, and each one found faults.

| What | Where |
| --- | --- |
| The text, frozen at the tag `draft-0.8-review-1` | `drafts/Minicrypt Protocol Specification (Draft 0.8).md`. Section 2 says what was run and what it found. |
| The executable model the text was written from | `model/` |
| The symbolic model of first contact | `symbolic/`, Tamarin 1.10.0 |
| Five programs, each compared with the model step by step | `core/`, `device/`, `sitekit/`, `witness/`, `centre/` |
| All five in one run, with SLH-DSA, X25519 and ML-KEM-768, ending in a WireGuard handshake | `demo/run.sh`. About a minute once built. |

## 1. The combiner's proof (13.7) and its use

**Claim.** `Combine` (5.3) is pseudorandom if any one input key is uniform and unseen, whatever the other keys are, over any number of calls, and while that key is used elsewhere under other labels. The bound is `Adv_prf32 + q * Adv_prf64 + Adv_cr`.

- **Step 2.** Two queries that reach the same message had the same keys at every other position, or HMAC's outer hash collides. Is that sound for a 32-byte key in a 128-byte block?
- **The `Other` oracle** stands for every other use of an input key. Do sections 6 to 8 ever give HMAC, under such a key, a message that begins with a combiner label?
- **Composition.** The pair root is two calls (7.4), and a refresh makes more (8.4). Does each call meet the game? The symbolic model takes the combiner as perfect, so this proof carries that alone.

## 2. The Tamarin model and what it leaves out

**Claim.** Section 13.6 lists seven statements about first contact, proved in four theories (58 lemmas). Ten deliberately broken variants each fail as they should.

- **The nine abstractions of 13.6.** The three we trust least: one Diffie-Hellman stands for X25519 with ML-KEM, each profile and mode is a theory of its own, and a device's pin is always right. Two variants show that the last hides the binding of `identity_hash`.
- **The lemmas.** Is any vacuous, or weaker than the sentence of 13.6 that cites it? `symbolic/gen.py` writes every theory, and `symbolic/README.md` maps lemmas to claims.
- **Not modelled at all:** sessions, advance, refresh, and layer 5.

## 3. The hand-over between sets of witnesses (10.5 to 10.7)

**Claim (13.2).** I12: no centre gets two histories witnessed. I13: a site's identity key is replaced in a witnessed history only after seven days' notice that its owner could read at the witnesses, and not at all if the owner's objection reached `n - q + 1` honest witnesses in time.

- **Find a schedule.** `model/l5.py` runs any you can write, and `model/adversary/` has those that worked. Four reviews in turn broke this part, and it was rebuilt after the second. It is the least settled thing here.
- **What crosses a change of roster:** where each witness stopped, and a last call that a quorum signed. Nothing else.
- **The design is our own.** C2SP `tlog-witness` cosigns checkpoints on consistency proofs. These witnesses read every leaf, count a waiting period and hold objections. Could an existing protocol carry that, and what would it lose?
- **A limit we know.** Two manifests in quick succession after a last call can stop a centre for good. Governance is told not to issue them (10.10), and the protocol does not enforce it.

## Not worth your hour

Byte layouts (section 12), the HTTP profile, and cost. A first pin fetches about 210,000 bytes from each centre, nearly all of it SLH-DSA signatures.

## Findings

A schedule, a counterexample or a wrong sentence is worth more than an impression. The address is at [minicrypt.ai/drafts](https://minicrypt.ai/drafts).
