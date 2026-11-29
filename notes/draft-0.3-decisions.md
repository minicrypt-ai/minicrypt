# Draft 0.3: agreed decisions and model findings

Status on 27 November 2026: decisions and consequences agreed, executable model passing, Draft 0.3 written from the model.

Draft 0.3: https://claude.ai/artifact/F71xiamTArdbLxE9rcTTE8

## Audience

Technically minded early adopters who run their own services. Operators and users are often the same people.

## Decisions agreed for 0.3

| Topic | Decision |
| --- | --- |
| Layer 3 role | A key provider for existing protocols: TLS 1.3 with an external pre-shared key, and WireGuard's pre-shared-key slot. The sealed binding remains as the symmetric-only fallback. |
| Assurance expiry | Optional site setting, off by default |
| Combiner | XOR of PRF outputs, one HMAC per input keyed by that input. Every context must contain a fresh nonce from each party holding a secret input. |
| Advance | Deterministic: the next pair key is derived from the current one alone, so retries are harmless |
| Refresh | One pending refresh at a time |
| Hybrid input | An ephemeral key exchange (X25519 plus ML-KEM) carried inside first contact and covered by the site's signature. It replaces the TLS exporter. Sessions do not mix in exporters. |
| Signatures | The large parameter set for long-term keys. A category-1 set for online keys and non-root introducers, small or fast variant to be chosen by benchmark. |
| Assurance levels | Site level 3 requires two operators. The spec states that only level 3 protects against one's own introducer, whatever the number of centres. |
| Layer 5, first version | Witness-cosigned snapshots of small registries |
| Confirmed bugs in 0.2 | Fixed as the second review proposes: ticket times visible to the device, a per-session record identifier, silent rejection of an unexpected generation |

## Consequences found while building the model

These were not in the original list. All are now agreed and are in Draft 0.3.

1. The pair root is built in two stages. The request is sealed from the centres' contributions alone. The hybrid input enters only in the response and the pair key.
2. A refresh does not use the hybrid input, because the device must store its pending key before sending.
3. The site's state reply names the key it refers to, not only the generation.
4. A pending refresh ends by an explicit cancel that the site confirms. No rule depends on the device's clock. The clock-based rule was modelled and rejected.
5. A refresh reuses the pairing's stored tolerance.
6. The combiner's uniqueness rule holds in every use, confirmed by an audit in the model.
7. A refresh request carries the hash of the assurance record the device expects, and the site checks it before committing.
8. In hybrid mode an active single centre fails, because the site's signature covers its key-exchange share and the hash of the request. The model tests this.

## Added while writing the draft

Every derivation now keys HMAC with the secret. Draft 0.2 placed seeds in HMAC's message position under a public salt. The change removes the need to treat HKDF-Extract as a randomness extractor anywhere in the symmetric core. It changed two derivations (the device chain key and the site chain key) and the combiner's output step. The model was rerun after the change.

## Still open

Listed in section 14.1 of the draft. The three that matter most:

1. No analysis against an active attacker. A symbolic prover over sections 6 to 8 is the next piece of work.
2. Layer 5 is described, not designed.
3. Whether platform TLS stacks support TLS 1.3 external pre-shared keys is unverified.

## Open product idea

A WireGuard adapter as the first demonstration. Not decided.

## Where things are

- `drafts/` holds Drafts 0.1, 0.2 and 0.3. The 0.3 file is a markdown export of the doc at the link above, taken on 27 November 2026. Its state-machine diagram is a Mermaid block in place of the doc's drawing. The doc is the working copy.
- `model/` holds the executable model. Its README has the results and limits.
