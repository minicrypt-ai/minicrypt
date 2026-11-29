# Minicrypt Protocol Specification (Draft 0.3)

Nov 27, 2026 · @James

## 1. Status and scope

Draft 0.3 is the first draft written from an executable model. It has had two automated reviews and no review by a human cryptographer, and it must not protect real users.

Minicrypt lets two parties who have never met establish and maintain a shared symmetric key without relying on public-key key agreement or encryption. It uses hash-based signatures, which rest on hash functions alone. While public-key key agreement still holds, it also mixes that in, so that a deployment is safe if either holds.

### 1.1 Who it is for

The first users are assumed to be technically minded people who run their own services. Operators and users are often the same people. They have console access to their servers, will scan a code at a meetup, and prefer keys that feed protocols they already trust over a new transport.

### 1.2 What this draft specifies

| Layer | Status |
| --- | --- |
| 1. Symmetric association | Fully specified. Modelled, except site key components. |
| 2. Federated introduction | Fully specified and modelled |
| 3. Pair key | Fully specified and modelled |
| 4. Provenance and assurance | Model and interfaces specified |
| 5. Transparency and governance | A small first version described. Protocols deferred. |

### 1.3 Changes since 0.2

1. **The pair key advances deterministically.** The next key depends only on the current one, so a retried advance is harmless. The 0.2 design could strand a pairing.
2. **A refresh can be cancelled explicitly**, and the site refuses a refresh unless both sides would record the same assurance.
3. **The combiner is an XOR of PRF outputs**, with a rule about contexts that the model checks.
4. **The hybrid input is a key exchange inside first contact**, covered by the site's signature. It replaces TLS exporters, which are no longer used anywhere.
5. **A single centre cannot attack actively in hybrid mode.** The claim in 0.2 was too pessimistic (section 4.2).
6. **The pair root is built in two stages**, because the device lacks the site's share when it sends its request.
7. **Layer 3 is a key provider.** Existing protocols consume its keys through adapters. The sealed binding is the control channel and the fallback.
8. **Assurance expiry is optional and off by default.**
9. **Signatures use two strengths**: a large parameter set for long-term keys and a smaller one for short-lived keys.
10. **Site level 3 needs two operators**, and the draft states plainly what several centres do not protect against.
11. **Layer 5 starts small**: witness-cosigned snapshots, not a verifiable map.
12. **Fixes from the second review**: ticket times visible to the device, a per-session record identifier, silent rejection of an unexpected generation, and the wire-format gaps listed in section 2.

### 1.4 Conventions

MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in RFC 2119. The suite is still called MC1. No implementation of an earlier draft exists, and this draft is not compatible with them.

## 2. How this draft was made

A second review found four blocking bugs in Draft 0.2. Three of them would have failed within minutes of running code, so this draft was written only after an executable model of layers 1 to 3 passed.

### 2.1 The second review's blocking findings

| Finding | Verdict | Resolution | Section |
| --- | --- | --- | --- |
| A. The device cannot compute the assurance record, because ticket times are sealed | Confirmed | The centre returns the times to the device beside the ticket | 7.3 |
| B. The advance state machine can strand a pairing | Confirmed. The model reproduces it in 3 to 4 steps. | Advance is now deterministic | 8.3 |
| C. Concurrent sessions share one record identifier | Confirmed | Each session has its own identifier | 8.2 |
| D. An unauthenticated generation number can stop a site opening tickets | Confirmed | An unexpected generation is a silent rejection | 6.10 |

Its smaller findings are also taken up: refresh semantics (8.4), compromise intervals (9.5), the single-introducer limit (4.3), symmetric level 3 for sites (9.3), one copy of the policy version (7.3), the missing messages (12), smaller signatures (5.5) and a simpler first version of layer 5 (10). Exporter edge cases no longer arise, because exporters are gone.

### 2.2 Where this draft departs from that review

- **Advance.** The review proposed keeping a set of candidate keys on the device. This draft removes candidates instead. A deterministic advance has one possible outcome, so nothing can diverge.
- **Combiner.** The review's construction is adopted, with a condition it did not state (section 5.3).

### 2.3 The executable model

The model implements layers 1 to 3 with real primitives, and separately explores the state machines symbolically under every ordering of loss, delay and replay. It is in the project's `model/` folder.

| Check | Result |
| --- | --- |
| Centre channel, all orderings (211 states) | Invariant holds. No dead ends. |
| Draft 0.2 advance, as written | Fails in 3 to 4 steps, in both readings of the text |
| Draft 0.3 advance, refresh and cancel (32,948 states; 1,945,224 at larger bounds) | Invariant holds. The two sides can always resynchronise. |
| Concrete model | 12 tests pass |
| Randomized hostile schedules | 400 runs, 729 commits, 219 refreshes committed before the device knew. No dead pairing. |
| Sealed objects checked for key and nonce reuse | 25,396. None reused with different content. |
| Combiner calls checked against the context rule | 8,664. None violated. |
| Deliberately re-introduced bugs | 9 of 9 caught |

The pair-key invariant is: the site's key is always one the device holds or can derive, and the site is at most one generation ahead.

### 2.4 What the model forced

None of these was in the plan for this draft. Each came from code that would not work otherwise.

1. The pair root has two stages (section 7.4).
2. A refresh carries no hybrid input (section 8.4).
3. A site's reply names its key, not only its generation (section 8.3).
4. A pending refresh ends by an explicit cancel. A clock rule was modelled and rejected: without a safety margin it fails in four steps, and a margin depends on the device's clock.
5. A refresh inherits the pairing's stored policy, and the site commits it only if both sides would build the same assurance record.
6. An active single centre fails against first contact in hybrid mode (section 4.2).

One further change came from writing the security argument, not from the model. Every derivation now keys HMAC with the secret. Draft 0.2 placed seeds in HMAC's message position, which needed a second assumption about HMAC (sections 5 and 13.1). The model was changed to match and rerun.

### 2.5 What the model does not show

It checks agreement, recovery and key hygiene. It does not show secrecy. Signatures are a stand-in, ML-KEM is absent, site key components are not modelled, and each transaction is assumed atomic. Section 13.6 lists these limits in full.

## 3. Architecture

The design is five layers. Each uses only the ones beneath it for secrecy, and each can be reviewed alone.

### 3.1 Layers

| Layer | Takes in | Gives out | Holds if |
| --- | --- | --- | --- |
| 1. Symmetric association | Secret components delivered out of band | An ordered, authenticated, forward-moving channel between one endpoint and one centre. For sites, hourly ticket keys. | At least one component of that association is secret |
| 2. Federated introduction | Layer 1 channels, a trust policy, a pinned site identity | A pair key shared by one device and one site, and a record of how it was made | The profile's conditions hold (section 4.2) |
| 3. Pair key | A pair key | Session keys for existing protocols, a key that moves forward, refresh | The pair key is secret |
| 4. Provenance and assurance | Component and pairing records, published policy | Claims, assurance levels, re-evaluation when facts change | Records are truthful, within the tolerance for lying centres |
| 5. Transparency and governance | Registrations, certificates, revocations, policy | The authenticated current state of centres, sites, introducers and policy | A quorum of independent witnesses is honest |

Layers 4 and 5 inform trust decisions. They never carry key material.

### 3.2 Parties

| Party | Role |
| --- | --- |
| Device | One installation of the client. It holds one association per centre and one pairing per site. |
| Centre | Holds an association with each device and each site, and issues tickets. Appears in layers 1 and 2 only. |
| Site | A service identified by a canonical name. It opens tickets and holds pairings. |
| Introducer | A device certified to hand components to other people in person |
| Operator | A person with an enrolled device who administers a site |
| Witness | An independent party that countersigns layer 5 snapshots |

### 3.3 Identifiers

| Identifier | Size | Assigned by |
| --- | --- | --- |
| `centre_id` | 2 bytes | The federation manifest |
| `account_id` | 16 bytes | The centre, at random, at activation |
| `enrol_id` | 16 bytes | Whoever issues a device component, at random |
| `component_id` | 16 bytes | The centre, at random, for each site key component |
| `site_id` | 16 bytes | Derived from the canonical service name (section 6.9) |
| `ticket_id` | 16 bytes | The centre, at random |
| `pairing_id` | 16 bytes | The site, at random, at first contact |
| `sid` | 16 bytes | Derived from a pair key. Names a key generation. |
| `sess_id` | 16 bytes | Derived from a session secret. Names one session. |
| `introducer_id` | 16 bytes | Derived from the introducer's public key (section 12.9) |
| `cert_id` | 16 bytes | Derived from a certificate's bytes (section 12.9) |

Authentication state at a site attaches to a `pairing_id` and to nothing else. The device sends no value that is stable across pairings.

## 4. Threat model, profiles and invariants

The attacker can break every public-key key agreement and every signature that is not hash-based, possibly in secret, and has recorded past traffic.

### 4.1 Adversaries and faults

| Name | Capabilities |
| --- | --- |
| Network attacker | Reads, drops, replays, delays and alters all traffic. Breaks public-key key agreement, public-key encryption and non-hash-based signatures, including on recorded traffic. Cannot break the MC1 primitives. |
| Rogue or breached centre | Knows everything that centre holds. May issue false tickets, lie about claims, withhold service, intercept connections and collude with the network attacker. |
| Rogue introducer | Knows every component it issues, at every centre. May misreport how it delivered them. |
| State thief | Obtains the stored state of one device, site or centre at one moment |
| Curious site | Tries to link one device across sites |
| State rollback (a fault) | A device, site or centre resumes from older stored state |

What an attacker learns at different times accumulates. Every secrecy statement is about the whole history of a key.

### 4.2 Trust profiles

Every pairing is made under exactly one profile, recorded permanently with it.

|  | Profile F, federated | Profile T, trusted intermediary |
| --- | --- | --- |
| Contributing centres | At least two, with different operators | Exactly one |
| Lying centres tolerated | One by default | None |
| Secrecy from the network attacker | Yes, per the pairing's assurance | Yes, per the pairing's assurance |
| Secrecy from one centre | Yes, in both modes | In hybrid mode only. See below. |

Under profile T, what the single centre can do depends on the mode.

| The centre... | Hybrid mode | Symmetric-only mode |
| --- | --- | --- |
| Records traffic and does nothing else | Cannot read sessions or learn the pair key | Reads everything |
| Intercepts and alters first contact | Cannot learn the pair key or impersonate either side. It can only make first contact fail. | Reads everything and can impersonate either side |
| Recorded first contact, and the key exchange is later broken | Recovers the pair key and everything after it | Not applicable |

The hybrid-mode column holds under three conditions:

1. The hybrid key exchange of section 5.6 is unbroken at the time.
2. Hash-based signatures hold.
3. The device pinned the site's identity key without relying on that centre alone (section 7.2).

The reason is in section 7.4: the site signs its key-exchange share together with a hash of the device's exact request, which contains the device's share. A centre that substitutes either share produces a response the device rejects. The model includes this attack as a test.

Draft 0.2 said a single centre could impersonate a site by intercepting connections. That was true of its design and is not true of this one.

Rules:

- A device MUST show which profile a pairing uses.
- There is no fallback. A first contact that cannot meet profile F fails.
- A refresh MAY raise a pairing from T to F. Nothing moves a pairing from F to T.
- If both centres of a two-centre pairing collude, profile F gives what profile T gives.

### 4.3 What several centres do not protect against

- **A shared introducer.** One QR code carries a seed for every centre. A device whose legs each rest on a single introducer, which is level 2, has handed that one person its chain keys at all of them. That introducer can read the device's symmetric-only pairings under either profile. Only level 3, which needs two unrelated introducers, removes this.
- **A site's single operator**, in the same way, until the site reaches level 3.
- **Every contributing centre colluding.**
- **A compromised endpoint.**

An app MUST NOT describe profile F as protection from one's own introducer.

### 4.4 Modes

| Mode | When | Behaviour |
| --- | --- | --- |
| Hybrid | While policy trusts the hybrid key exchange | First contact includes the hybrid input. Minicrypt traffic also runs inside ordinary TLS. |
| Symmetric-only | When policy does not, or by choice | Everything rests on Minicrypt keys alone |

Hybrid mode is the default from first deployment. The mode is recorded with each pairing.

### 4.5 Invariants

|  | Invariant |
| --- | --- |
| I1 Pair secrecy | A pair key is unknown to the adversary if at least one input to it stayed unknown to that adversary throughout its exposure history |
| I2 Peer authentication | A party accepts a pairing, session, advance or refresh only with a peer that holds the same key, and a device accepts a pairing only for the site identity it has pinned |
| I3 Downgrade resistance | Neither endpoint accepts a weaker profile, fewer centres, a weaker suite or a lower assurance floor than its stored policy |
| I4 Forward secrecy | Theft of current state does not expose exchanges completed before the bounds in section 13.3 |
| I5 Recovery | After a compromise, new secret input that is independently authenticated starts a key lineage the attacker cannot follow |
| I6 State safety | No key and nonce pair seals two different plaintexts, and no key is combined twice under one context with different other inputs |
| I7 Agreement | A site's pair key is always one the device holds or can derive, and the site is at most one generation ahead |
| I8 Assurance soundness | No assurance level exceeds what its recorded evidence supports, when at most the tolerated number of centres lie |
| I9 Identity continuity | A pinned site identity cannot change for a device without the device's owner acting |
| I10 Unlinkability | Protocol data does not let two sites decide that two pairings belong to one device, unless they collude with a centre |
| I11 Accountability | Every issued component is attributable to the introducer that authorised it. This proves issuance, not delivery. |

I6 and I7 are checked mechanically by the model. The others are argued in section 13.

### 4.6 Non-goals

- **Identity.** A pairing proves continuity with a device, not whose device it is.
- **Metadata privacy.** A centre learns which site a device pairs with, and when it refreshes.
- **Proximity.** An optical scan does not prove two people were together, or that nobody else saw the code.
- **Availability.** A centre or the network can deny service.
- **Recovery without new independent secret input.**

## 5. Conventions and primitives

Suite MC1 uses 256-bit symmetric keys, SHA-512, a misuse-resistant cipher and hash-based signatures. Its only non-symmetric assumption that secrecy can ever rest on is the optional hybrid key exchange.

### 5.1 Notation

- `a || b` is concatenation. Integers are unsigned and big-endian: `u8`, `u16`, `u32`, `u64`.
- Times are `u64` seconds since 1970-01-01 UTC.
- A quoted label such as `"MC1 chain"` is always encoded as a one-byte length followed by its ASCII bytes.
- `x[0..n]` is the first n bytes of x. `rand(n)` is n bytes from a cryptographic random source.
- A transcript is the exact bytes sent, including headers and length prefixes.
- `Z12` is twelve zero bytes.

### 5.2 Functions

```
H(x)                    = SHA-512(x)                                  64 bytes
MAC(k, x)               = HMAC-SHA-512(k, x)[0..32]                   32 bytes
Derive(k, info, L)      = HMAC-SHA-512(k, info || 0x01)[0..L]         L bytes, L at most 64
Seal(k, n, aad, pt)     = AES-256-GCM-SIV encrypt, 12-byte nonce, 16-byte tag
Open(k, n, aad, ct)     = AES-256-GCM-SIV decrypt, or failure
Sign(sk, m)             = SLH-DSA, pure mode, context string "MC1"
Verify(pk, sig, m)      = the matching verification
```

Derive is one HMAC call keyed by the secret. For these lengths it equals HKDF-Expand (RFC 5869) with the secret as the pseudorandom key, which that RFC permits when the input is already a uniform key. No derivation in this draft puts a secret in HMAC's message position. AES-GCM-SIV is RFC 8452, SLH-DSA is FIPS 205. Secret keys are 32 bytes unless stated. The SLH-DSA context string is the three raw bytes `MC1`, with no length prefix of ours, since FIPS 205 adds its own.

### 5.3 The combiner

Every merge of secrets uses one function.

```
Combine(ctx, [(tag_1, k_1), ... , (tag_n, k_n)]):
    T   = H(ctx) || u8(n) || tag_1 || ... || tag_n
    prk = XOR over i of  HMAC-SHA-512( k_i, "MC1 combine" || tag_i || T )      64 bytes
    out = Derive(prk, "MC1 combine out", 32)

tag = kind u16 || id(16)        18 bytes
```

| `kind` | Input | `id` |
| --- | --- | --- |
| 1 | A chain key or site chain key | `account_id` or `site_id` |
| 2 | A device seed component | `enrol_id` |
| 3 | A site key component | `component_id` |
| 4 | A centre's contribution | `centre_id`, right-aligned in 16 bytes |
| 5 | X25519 output from the hybrid key exchange | Zero |
| 6 | A pair key | `pairing_id` |
| 7 | A refresh root | `pairing_id` |
| 8 | The contribution root of a first contact | The first 16 bytes of `bind` |
| 9 | ML-KEM output from the hybrid key exchange | Zero |

- `n` MUST be between 1 and 8. Every `k` MUST be 32 bytes. Tags within one call MUST be distinct.
- The order of inputs is fixed by each use. Contributions are in ascending `centre_id`.

**Property.** If HMAC-SHA-512 is a pseudorandom function, the output is indistinguishable from random to anyone who lacks one input that is uniformly random, even if that party chose every other input and the context. Each term is keyed by its own input, so the unknown input's term is pseudorandom and masks the rest. This needs no assumption beyond the one MC1 already makes about HMAC.

**Condition.** The property fails if the same key is combined twice under the same tag and context with different other inputs. The two outputs' internal values would then differ by an amount the attacker knows. So:

> No two calls to `Combine` may share a key, its tag and the context while differing in any other input.

A use satisfies this if any one of the following holds, and every use in this draft states which:

|  | Sufficient condition |
| --- | --- |
| (a) | The context contains a fresh random value from each party that holds a secret input |
| (b) | The context fixes every other input, for example by hashing a message that determines them |
| (c) | The secret input is used in one `Combine` call and never again |

An implementation MUST include a test that records every call and fails on a violation. The model does this.

**Hybrid inputs.** An X25519 output is not uniformly random, so for that one term the argument is a heuristic about HMAC as an extractor. An ML-KEM shared secret is uniform. No secrecy claim in symmetric-only mode depends on either.

### 5.4 The cipher

AES-256-GCM-SIV seals every object. Most keys seal exactly one message, with nonce `Z12`. If rolled-back state makes a key seal a second, different message, the cipher reveals only whether the two were equal. That limits the damage. It does not make rollback safe.

| Limit | Value |
| --- | --- |
| Plaintext in one session record | 16,384 bytes |
| Records per direction in one session | 2^24 |
| Session lifetime | 24 hours |
| Body of one centre exchange | 1 MiB |
| Sessions open at once per pairing | 16 |
| A session opened but not yet used | Discarded after 30 seconds |

The cipher is not key-committing. Section 13.4 explains why no commitment is added.

### 5.5 Signatures

Every signed structure carries a `sig_alg` byte.

| `sig_alg` | Algorithm | Public key | Signature | Roles |
| --- | --- | --- | --- | --- |
| 1 | SLH-DSA-SHA2-256s | 64 bytes | 29,792 bytes | Site identity keys, root introducers, governance and snapshot keys |
| 2 | SLH-DSA-SHA2-128s | 32 bytes | 7,856 bytes | Online keys and non-root introducers, by default |
| 3 | SLH-DSA-SHA2-128f | 32 bytes | 17,088 bytes | The same roles, where signing speed matters more than size |

- A forged signature is useful only at the moment it is presented. Unlike a secret, it cannot be harvested now and broken later. Short-lived keys therefore do not need the margin that long-term keys do.
- The smaller sets match the suite's 128-bit floor against quantum search and tag forgery (5.7).
- Which of sets 2 and 3 suits phones and busy servers is to be settled by measurement. Verifiers MUST accept both.
- Certificates are referenced by `cert_id` and fetched once.
- A signer SHOULD verify its own signature before releasing it, because hash-based signers can leak key material when a computation is faulted.

### 5.6 The hybrid key exchange

In hybrid mode, first contact includes one ephemeral exchange combining X25519 and ML-KEM-768 (FIPS 203).

|  | Content | Bytes |
| --- | --- | --- |
| Device share | X25519 public key, then ML-KEM-768 encapsulation key | 32 + 1,184 |
| Site share | X25519 public key, then ML-KEM-768 ciphertext | 32 + 1,088 |
| Outputs | `y_x` from X25519 and `y_m` from ML-KEM | 32 each |

- Both key pairs are generated fresh for each first contact and deleted when it completes.
- `y_x` and `y_m` enter `Combine` as separate inputs, kinds 5 and 9, so the result is secret if either exchange holds.
- A party MUST reject an all-zero X25519 output.
- The exchange is used at first contact only. A refresh has none (section 8.4).
- It is identified as key-exchange bit 1 in provenance (5.9).

### 5.7 Security bounds

| Property | Bound |
| --- | --- |
| Key search on a 32-byte key | 2^256 classical work, about 2^128 with a quantum search |
| Forging a sealed object | About 2^-128 per attempt for short messages |
| Forging a MAC tag | 2^-256 per attempt |
| Collision among random 16-byte identifiers | Expected after about 2^64 values. Issuers of identifiers MUST reject duplicates. |
| Signature forgery | NIST category 5 for `sig_alg` 1, category 1 for 2 and 3 |

MC1 is a suite with 256-bit symmetric keys. It does not provide 256-bit security in every respect.

### 5.8 Suites and agility

Every structure begins with a suite identifier, and every record names the exact algorithms involved. A future suite may need different structures. A protocol for moving keys to a new suite is not yet defined (section 14).

| Suite | Meaning |
| --- | --- |
| `0x0001` | MC1 |
| `0x00F0` | Reserved for a possible one-time-pad suite |

### 5.9 Key-exchange identifiers

These name the public-key exchange, if any, that a secret depended on in transit. They are bit positions in `kex_alts` (section 9.3).

| Bit | Meaning |
| --- | --- |
| 0 | A classical exchange alone |
| 1 | A hybrid of classical and ML-KEM |
| 2 | ML-KEM alone |
| 3 | SSH with a classical exchange |
| 4 | SSH with a hybrid exchange |
| 15 | Unknown. Always treated as broken. |

### 5.10 Rules for all implementations

- **Store before send.** A party MUST durably store new state before sending any message that depends on it.
- **One writer.** Each account, site key and pairing MUST have one authoritative writer at a time.
- **Atomic steps.** Where this draft lists steps as one transaction, all take effect or none do.
- **Constant time.** Tags and keys MUST be compared in constant time.
- **Generic failures.** A failed check MUST NOT reveal which check failed.
- **No state change on unauthenticated input.**
- **Deletion.** A key this draft says to delete MUST be erased before the step completes.
- **Randomness.** Seeds and nonces MUST come from a hardware-seeded source.

## 6. Layer 1: symmetric association

Layer 1 gives each endpoint a secret, ordered channel to one centre, built from components delivered out of band. Everything in this layer involves exactly two parties.

### 6.1 Components and records

A component is 32 random bytes shared between an endpoint and one centre. Components are merged into the association's key and then deleted. Both sides keep a permanent component record `R` for each.

| Field | Content |
| --- | --- |
| `enrol_id` | The component's identifier |
| `channel` | 1 direct from centre staff, 2 optical, 3 network, 4 transfer from the owner's previous device |
| `subtype` | For optical: 1 shown just in time, 2 held in an offline batch, 3 printed, 4 kiosk |
| `kex_bit` | For network: the key-exchange identifier (section 5.9) |
| `introducer_id`, `root_id` | Who issued it. Zero for network and transfer. |
| `issued_at` | When the centre received it |
| `activated_on` | The day of activation |

The record's bytes are part of every transcript that uses the component. A device also keeps a local flag, `verified`, set by the check in 6.3.

### 6.2 Issuing components

An introducer commits to each seed `s` and signs the commitments:

```
C           = MAC(s, "MC1 commit" || centre_id || enrol_id)
IssueRecord = header || sig_alg || introducer_id || channel || subtype || expires_at
              || centre list || entries, each an enrol_id with one C per centre
issue_sig   = Sign(introducer_sk, IssueRecord)
```

The introducer uploads the record, the signature and that centre's seeds to each centre through its own centre channel.

| Mode | Lifetime | Where the seed waits | Default |
| --- | --- | --- | --- |
| Just in time | 10 minutes | In memory, until the code is closed | Yes |
| Offline batch, up to 50 | Up to 30 days | On the introducer's device | No |
| Printed | Up to 30 days | On paper | No |

In the offline and printed modes the seeds exist outside the centre for the whole lifetime, and a stolen device or sheet exposes every unused one. The `subtype` records this.

The centre MUST check the introducer's certificate, eligibility and quota (section 10), the signature, each commitment and the expiry before storing a seed.

**Network components** need no introducer. A device asks a centre for one over TLS. Both sides record the key-exchange identifier they observed, and the centre MUST reject activation if they differ.

**Direct components** are issued in person by centre staff, who hold introducer certificates rooted at the centre.

```
QrPayload = header || flags || introducer_id || enrol_id
            || count || count * ( centre_id || s ) || check
check     = H(all preceding bytes)[0..4]
```

### 6.3 Checking the introducer

Before deleting `s`, a device computes `C`. It MUST then fetch the issue record, its signature and the certificate chain, and verify that the chain is valid and unrevoked and that the signed record contains its `enrol_id` and `C`.

Until this succeeds, the component counts for nothing in assurance. It is still mixed into the key.

A valid signature shows that the introducer authorised this component. It does not show who scanned it or that no copy was kept.

### 6.4 Activation

```
AK = Derive(s, "MC1 activate" || centre_id || enrol_id, 32)

Device -> Centre   ActivateRequest =
    header || centre_id || enrol_id || device_nonce
    || observed_channel || observed_subtype || observed_kex
    || revoke_commit || tag1
    tag1 = MAC(AK, "MC1 act1" || all preceding bytes)

Centre -> Device   ActivateResponse =
    header || account_id || centre_nonce || R || claim || tag2
    tag2 = MAC(AK, "MC1 act2" || T)

T    = ActivateRequest || ActivateResponse without tag2
CK_0 = Derive(s, "MC1 chain" || H(T), 32)
```

- The centre MUST verify `tag1`, check that the entry is unused and unexpired, and check that the observed values match the record. It MUST void an entry after three failed attempts.
- The device MUST verify `tag2` and check `R` against what it observed.
- Both delete `s` and `AK`.
- The account is pending until the device completes one centre-channel exchange. While pending, an identical request receives the identical response. A pending account is deleted after 24 hours.

### 6.5 The revocation secret

The device generates `r = rand(32)` and sends only `revoke_commit = H("MC1 revoke" || r)[0..32]`. The app shows `account_id` and `r` once, for the user to keep offline.

- A revoke request (section 12.5) carrying `account_id` and `r`, over any transport, closes the account.
- A device MAY replace the commitment with a rotate request in the centre channel.
- Nobody who saw the first seed or the activation can compute `r`.

### 6.6 Adding components, and recovery

**Adding a component.** The device sends, as the body of exchange `n`:

```
AddRequest  = enrol_id || device_nonce || observed_channel || observed_subtype || observed_kex || tag1
    tag1 = MAC(AK, "MC1 add1" || centre_id || account_id || n || preceding body bytes)
AddResponse = centre_nonce || R || claim || tag2
    tag2 = MAC(AK, "MC1 add2" || T_add)

T_add = "MC1 add" || centre_id || account_id || n || AddRequest || AddResponse without tag2

CK_{n+1} = Combine( T_add, [ (1, account_id, CK_{n+1}), (2, enrol_id, s) ] )
```

Both tags are keyed from the new seed. The centre applies the combination inside the exchange transaction. The device applies it after verifying the response. A wrong tag produces an authenticated refusal, and the exchange completes without mixing. Combiner condition (a) holds: `T_add` contains a nonce from each side.

**Recovery from passive exposure.** If an attacker has copied the chain key and only listens, adding a component it does not learn ends its access.

**Recovery from active compromise.** If the attacker is using the account, the genuine device's counter falls behind and its requests are refused. The procedure is:

1. Activate a new account from fresh components. It inherits nothing.
2. Close the old account with the revocation secret.
3. Pair again with each site. The site's own sign-in links the new pairing to the user.

A device MUST treat repeated refusal of well-formed requests as a sign of cloning and offer this procedure.

### 6.7 Moving to a new device

1. For each centre, the old device picks an `enrol_id` and `t = rand(32)`, and sends both in a transfer request in its centre channel.
2. The centre stores `t` as a pending component with channel 4, linked internally to the old account. It expires after 10 minutes.
3. The old device shows a QR payload with the transfer flag set and one `t` per centre.
4. The new device activates as in 6.4 and receives a new account.
5. If closure was requested, the old account closes when the new one completes its first exchange.

The new account's assurance is computed through the old account's records, by reference. A transfer never improves on its source. Pairings and introducer keys are not transferred. All Minicrypt state MUST be excluded from backups.

### 6.8 The centre channel

```
K_req    = Derive(CK_n, "MC1 req", 32)
K_resp   = Derive(CK_n, "MC1 resp", 32)
CK_{n+1} = Derive(CK_n, "MC1 ratchet", 32)

head     = header || centre_id || account_id || n
Request  = head || Seal(K_req,  Z12, head, body)
Response = head || Seal(K_resp, Z12, head, body)
```

The header type differs between the two.

| Device state | Stored | On crash |
| --- | --- | --- |
| Idle | `n`, `CK_n` | Nothing to do |
| Sent | `n`, `CK_n`, the exact request bytes and any seed the request depends on | Resend the stored bytes |

| What the device receives | Action |
| --- | --- |
| A response that opens, with any status | The exchange is complete. Apply its effects, store `CK_{n+1}`, delete `CK_n` and the request. A refusal status is a final answer. |
| Anything else, or nothing | No state change. Resend the identical bytes later. |

A device MUST NOT build a second request while one is outstanding, and MUST run one exchange at a time per account.

| Centre holds `n`, request has `m` | Action |
| --- | --- |
| `m = n`, and it opens | In one transaction: execute, seal the response, store `H(Request)`, the response, `CK_{n+1}` and `n+1`, delete `CK_n`. Send only after commit. |
| `m = n`, and it fails to open | Refuse. No change. |
| `m = n-1`, and `H(Request)` matches | Resend the stored response |
| Otherwise | Refuse. No change. |

- When an account is retired, its final response is kept for 24 hours.
- A centre MUST NOT resume from stored state older than its latest commit. If that happens, every affected account is treated as compromised.

The model explores this machine exhaustively. The centre is never more than one step ahead, and when it is, the device holds exactly the request the centre has cached.

### 6.9 Canonical service names

```
service_name = host [ ":" port ]
site_id      = H("MC1 site" || service_name)[0..16]
```

- `host` is lower-case ASCII, with internationalised names converted to A-labels and any trailing dot removed.
- `port` is omitted when it is 443.
- The scheme and path are never part of the name.
- Matching is exact. `www.example.com` and `example.com` are different services.

### 6.10 Site associations

A site's association with a centre is built like a device's, except that components arrive by an operator or over TLS, the key advances by the clock, and changes to it are numbered.

**Components.** The centre assigns each component a `component_id`.

| Path | How it is requested | How it is authenticated |
| --- | --- | --- |
| TLS | The site's server asks the centre over TLS | The request is signed with the site's online key |
| Operator relay | The operator's device asks in its centre channel, and the operator carries the component to the server | By the operator's centre channel |

Activation follows 6.4 with:

```
AK = Derive(sk, "MC1 site activate" || centre_id || site_id || component_id, 32)
```

For every component after the first, the site's activation request MUST also carry `MAC(Derive(SC_E, "MC1 site auth", 32), request)`. Knowing an intercepted component is then not enough to activate it.

**Generations and epochs.** An epoch is one hour: `E = floor(time / 3600)`. A generation `g` counts changes to the key's lineage.

```
First component, g = 1:   SC at E_eff = Derive(sk, "MC1 site chain" || H(T), 32)
Each epoch:               SC_{E+1}    = Derive(SC_E, "MC1 site epoch", 32)
Ticket key:               TK_E        = Derive(SC_E, "MC1 ticket" || g, 32)
Later component, g + 1:   SC at E_eff = Combine( T, [ (1, site_id, Derive(SC_{E_eff - 1}, "MC1 site epoch", 32)),
                                                      (3, component_id, sk) ] )
```

- The centre's activation response names `E_eff` and `g`. `E_eff` is the current epoch for a first component and the current epoch plus two for a later one.
- Both sides keep `sk` until `E_eff`, then delete it. A centre MUST refuse a new component while one is pending.
- Combiner condition (a) holds: `T` contains a nonce from the site and one from the centre.
- The site deletes `SC_E` on stepping forward and `TK_E` 900 seconds after epoch E ends. The centre deletes both when the epoch ends.
- For 900 seconds after a generation change takes effect, the site accepts tickets under the old generation for the previous epoch and the new generation for the current one.
- **A ticket naming any other generation or epoch is refused silently**, like any other invalid ticket. The generation field is not authenticated until the ticket opens, so it MUST NOT trigger any change of state. A site MAY alert its operator if such refusals become frequent.
- All servers of a site MUST read `g`, `E` and `SC` from one authoritative store.

## 7. Layer 2: federated introduction

Layer 2 turns a device's and a site's separate associations into one pair key that both hold, under a trust policy neither side can be talked down from.

### 7.1 Trust policy

Each endpoint holds its own policy and never takes the other's word for it.

| Setting | Meaning | Default |
| --- | --- | --- |
| `profile` | F or T (section 4.2) | F for a device with associations at two or more centres under different operators. T otherwise. |
| `min_centres` | Contributions required | 2 under F, 1 under T |
| `tolerance` | How many contributing centres may be lying | 1 under F, 0 under T |
| `min_assurance` | The lowest assurance level accepted (section 9.5) | 1 |
| `max_age` | How long an assurance record counts before a refresh is needed | 0, meaning it never expires |

- **Device policy** changes only when the device's owner changes it.
- **Site policy** is signed by the site's identity key and published through layer 5. A device MUST take it from there. A site's own advertisement is a hint and is never trusted.
- **The effective policy** for a pairing is the stricter of the two in every setting. It is stored with the pairing, and every refresh inherits it.
- Two centres with the same operator count as one contribution.

No fallback:

- If too few centres can be reached, first contact fails. The device MUST NOT continue with fewer.
- A failure response never says which ticket failed.
- A refresh may raise the stored policy. It MUST NOT lower it.

### 7.2 Site identity and pinning

A site has a long-term identity key and short-lived online keys certified by it (section 10). Before a device's first pairing with a service, it MUST:

1. Obtain the site's current record from every centre it will use, with layer 5 proofs, and check that all agree on the identity key.
2. In hybrid mode, also fetch the site's advertisement over certificate-authenticated TLS and check that it names the same identity key. This check does not depend on any centre.
3. Pin the identity key, and record which checks passed.

Afterwards, every first contact and refresh for that service is verified against the pin. A different identity key blocks the pairing until the device's owner decides, and accepting a new key deletes that site's pairings.

If step 2 is impossible and only one centre vouches for the identity, condition 3 of section 4.2 is not met. The app MUST say that the site's identity rests on that centre's word.

### 7.3 Tickets

The device picks `bind = rand(32)` and sends each chosen centre a ticket request containing `site_id` and `bind`. The centre generates `k_c = rand(32)` and `ticket_id = rand(16)`:

```
K_tkt      = Derive(TK_E, "MC1 tkt" || ticket_id, 32)
TicketHead = header || centre_id || site_id || g || E || ticket_id
TicketBody = k_c || bind || device_claim || site_claim || policy_version || issued_at || expires_at
Ticket     = TicketHead || Seal(K_tkt, Z12, TicketHead, TicketBody)

TicketResponse = k_c || Ticket || device_claim || site_claim || policy_version
                 || issued_at || expires_at || site_state
```

- The response repeats every field of the ticket body that the device needs. Draft 0.2 left out the times, so the device could not build the assurance record.
- `expires_at` is `issued_at` plus 600 seconds.
- The claims are those of section 9.3, as that centre evaluates them now.
- `policy_version` appears once per ticket. An endpoint MUST refuse a ticket whose `policy_version` is older than one it already holds from layer 5.
- The centre deletes `k_c` once the response is sealed, and keeps no record linking the account to the site.

### 7.4 The pair root

The root is built in two stages, because the device does not have the site's key-exchange share until the response arrives.

```
ctx_pair = "MC1 pair" || site_id || bind || profile || mode || identity_hash
           || count || centre_ids in ascending order || hybrid_flag || kex_bit

Stage 1, contributions only:
    K_c      = Combine( ctx_pair, [ (4, centre_id, k_c) for each centre, ascending ] )
    K_fc_req = Derive(K_c, "MC1 fc req", 32)

Stage 2:
    K_0 = K_c                                                        symmetric-only mode
    K_0 = Combine( ctx_pair || device_share || site_share,           hybrid mode
                   [ (8, bind[0..16], K_c), (5, 0, y_x), (9, 0, y_m) ] )

    K_fc_rsp = Derive(K_0, "MC1 fc resp", 32)
    PK_0     = Derive(K_0, "MC1 pair chain" || pairing_id || H(AR), 32)
```

- `identity_hash` is the first 32 bytes of `H` over the pinned identity key. `AR` is the assurance record of section 9.4.
- The request is sealed under a key the centres could compute. That is acceptable: its sealed part holds policy fields that need integrity, not secrecy from the centres.
- The response and the pair key depend on `K_0`, which in hybrid mode no centre can compute.
- Combiner conditions: stage 1 meets (c), since each contribution is generated for one ticket. Stage 2 meets (a), since the context contains a fresh share from each side.
- Both sides delete every `k_c`, both ephemeral private keys, `K_c` and `K_0` once `PK_0` is stored.

**Why an active centre fails.** The site signs the response head, which contains its share and a hash of the request it received. The request contains the device's share. If a centre replaces the device's share, the hash in the signed response is not the hash of what the device sent, and the device rejects it. If it replaces the site's share, the signature fails. It cannot forge the signature, so it cannot place itself in the exchange.

### 7.5 First contact

```
FcHead       = header || site_id || bind || profile || mode || hybrid_flag || kex_bit
               || count || count * Ticket || device_nonce [ || device_share ]
FirstContact = FcHead || Seal(K_fc_req, Z12, FcHead,
                              device_policy || refresh_of || base || ar_hash)
```

`refresh_of`, `base` and `ar_hash` are zero for a new pairing. Section 8.4 defines them for a refresh.

**The site processes a first contact as one transaction:**

1. If `H(FirstContact)` is in its response store, return the stored response and stop.
2. If it is in the cancelled list (section 8.4), refuse.
3. Check `site_id`, the profile, and that the tickets come from enough distinct operators, in ascending order of centre.
4. For each ticket: resolve the ticket key for its `g` and `E` (section 6.10), open it, and check `bind` and the times, allowing 300 seconds of clock difference.
5. Check that no `(centre_id, ticket_id)` pair is in the replay store.
6. Derive `K_c` and open the sealed part.
7. Evaluate assurance (section 9.5) against the effective policy.
8. Choose `pairing_id = rand(16)`, complete the key exchange if hybrid, build `AR`, derive `K_0` and `PK_0`.
9. Sign the response. Then, together: reserve every ticket in the replay store, store the response under `H(FirstContact)`, and store the pairing as pending.

If any step fails, nothing is stored. Replay entries and stored responses are kept until 600 seconds after the latest ticket expiry. They MUST survive restarts and be shared by all servers.

```
FcRespHead = header || pairing_id || site_nonce || H(FirstContact) || cert_id [ || site_share ]
FcResponse = FcRespHead || Seal(K_fc_rsp, Z12, FcRespHead, AR)
             || sig_alg || Sign(online_sk, "MC1 fc sig" || FcRespHead || H(AR))
```

- The site signs every first-contact response, and only after step 7, so that only requests backed by valid tickets cost a signature.
- With `sig_alg` 2 the response is about 9 KB in hybrid mode. The online key certificate is fetched once by `cert_id` and cached.
- A retry of the same request returns the same bytes. The site never builds a second response to one request.

**The device then:**

1. Checks that the response names the hash of the request it stored.
2. Completes the key exchange if hybrid, derives `K_0`, and opens the sealed part.
3. Verifies the certificate against the pinned identity key, and the signature against the certificate.
4. Checks that `AR` is byte-for-byte what it computes itself.
5. Derives `PK_0` and stores the pairing as pending.
6. Opens a session and advances at once (section 8.3). The pairing becomes active on each side when that side first verifies a session record from the other.

Nothing is stored before step 5. If any check fails, the device discards the attempt. A site deletes a pairing still pending after 24 hours.

### 7.6 Pairing identifiers and linking

- Every first contact that is not a refresh creates a new `pairing_id`.
- A new pairing carries no user identity. A site links it to an account only through its own sign-in performed inside that pairing's channel, or through approval sent inside an already linked pairing's channel.
- A site MUST NOT link, merge or replace pairings on the strength of any identifier a client supplies.

### 7.7 Failure cases

| Case | Outcome |
| --- | --- |
| Too few centres reachable | First contact fails. No downgrade. |
| A ticket is invalid, expired, replayed, or names an unexpected generation | Generic refusal. The device requests fresh tickets. |
| The request or response is lost | The device resends identical bytes until its tickets near expiry, then starts again with new ones |
| The two sides compute different assurance records | The device stops at step 4. The site's pending pairing expires. |
| The identity key differs from the pin | Blocked until the owner decides |
| A centre alters either key-exchange share | The device stops at step 1 or 3 |

## 8. Layer 3: the pair key

Layer 3 keeps one key per pairing, moves it forward, mixes in new roots, and hands session keys to whatever protocol carries the data. Centres play no part in it.

### 8.1 State

| Side | Stored per pairing |
| --- | --- |
| Device | `pairing_id`, `site_id`, generation `i`, `PK_i`, at most one pending refresh, the assurance history, the effective policy |
| Site | `pairing_id`, generation `i`, exactly one `PK_i`, status (pending, active or closed), the assurance history |

The site never holds two pair keys for one pairing.

### 8.2 Sessions

A session is an authenticated channel under the current pair key. Sessions do not change the pair key, and several may run at once.

```
sid_i = Derive(PK_i, "MC1 session id", 16)

Device -> Site   SessionOpen   = header || sid_i || device_nonce
Site -> Device   SessionAccept = header || site_nonce || MAC(K_acc, "MC1 accept" || SessionOpen || site_nonce)

S       = Combine( SessionOpen || site_nonce, [ (6, pairing_id, PK_i) ] )
K_acc   = Derive(S, "MC1 accept key", 32)
K_d2s   = Derive(S, "MC1 d2s", 32)
K_s2d   = Derive(S, "MC1 s2d", 32)
sess_id = Derive(S, "MC1 sess id", 16)

RecordHead = header || sess_id || seq
Record     = RecordHead || Seal(K_dir, 0x00000000 || seq, RecordHead, type || payload)
```

- Each session has its own `sess_id`, so a receiver always knows which key opens a record. Draft 0.2 used `sid_i` here, which every session of a pairing shares.
- `seq` is a `u64` starting at 0 in each direction. A receiver MUST refuse any record that is not the next in sequence.
- A site accepts a `SessionOpen` only for the `sid` of its current generation.
- A valid `SessionAccept` is fresh proof that the site holds the key behind that `sid`, because the MAC covers the device's new nonce.
- Combiner condition (a) holds: the context has a nonce from each side.
- `sid_i` is the same between two advances, so an observer can link those sessions. In hybrid mode it travels inside TLS.

| Record `type` | Sent by | Payload |
| --- | --- | --- |
| 0 Data | Either | Application bytes |
| 1 Advance | Device | The base generation |
| 2 Refresh | Device | A first-contact request (8.4) |
| 3 Cancel | Device | The request hash, the base generation, and a time to remember it until |
| 4 State | Site | Its generation and the `sid` of its current key |
| 5 Cancelled | Site | The request hash |
| 6 Close | Either | Empty |

### 8.3 Advance

```
PK_{i+1} = Derive(PK_i, "MC1 advance" || pairing_id || u64(i+1), 32)
```

The next key depends only on the current key. Nothing about the session enters it.

1. The device sends an advance record naming its generation `i`.
2. The site, in one transaction: if its generation equals `i`, it stores generation `i+1` and `PK_{i+1}` and deletes `PK_i`. Otherwise it changes nothing.
3. Either way the site replies with a state record.
4. If the state record names generation `i+1` and the `sid` of a key the device can derive, the device adopts that key and deletes `PK_i`.

- A device MUST advance as the first act of the first session after pairing.
- A device SHOULD advance at least once per hour of use.
- A repeated or delayed advance is harmless. It either finds the site already ahead, or moves it to the same key any other attempt would.
- The site's reply names the key and not only the generation, because generation `i+1` can also be reached by a refresh.

Draft 0.2 derived the next key from each session's secret, which let two attempts propose different keys. The model shows that design stranding a pairing in three steps.

An advance adds no new secret. Anyone who holds `PK_i` can compute every later key until a refresh. Section 13.3 states what this costs.

### 8.4 Refresh and cancel

A refresh mixes a new root from the centres into an existing pairing. It is a first-contact request (section 7.5) sent as a record inside a session, with three fields set:

| Field | Value |
| --- | --- |
| `refresh_of` | The `pairing_id` |
| `base` | The device's generation `i` |
| `ar_hash` | The first 32 bytes of `H(AR')`, the assurance record the device expects |

```
R'       = Derive(K_c', "MC1 refresh root", 32)
PK_{i+1} = Combine( "MC1 refresh" || pairing_id || u64(i+1) || H(FirstContact') || H(AR'),
                    [ (6, pairing_id, PK_i), (7, pairing_id, R') ] )
```

**The device** builds `AR'` from its ticket responses and the pairing's stored policy, computes the key above, and stores it as pending with the request hash, before sending. It MUST NOT start a refresh while another is pending.

**The site** runs steps 1 to 7 of section 7.5, with these additions. It commits only if all hold:

- `refresh_of` is this session's pairing and `base` equals its generation.
- The request has no hybrid input.
- The assurance record the site builds hashes to `ar_hash`.
- The stored policy is met.

On success, in one transaction, it reserves the tickets, stores generation `i+1` and the new key, deletes `PK_i` and appends `AR'` to the history. It replies with a state record in every case. No new pairing is created and no signature is needed, since the session already authenticates both sides.

- **Why `ar_hash`.** If the two sides built different records, the site would move to a key the device cannot derive. Checking first means a disagreement refuses the refresh and changes nothing.
- **Why no hybrid input.** The device must store its pending key before sending. With a key exchange it could not compute that key until the site replied, and a lost reply would leave the pairing dead.
- Combiner condition (b) holds: the context hashes the request, which fixes the tickets and so fixes `R'`.

**Cancel.** A refresh that the device no longer wants, or cannot tell the fate of, is ended explicitly.

1. The device sends a cancel record naming the request hash, its generation, and `keep_until`, which is the latest ticket expiry plus 600 seconds.
2. If the site's generation differs from the one named, it has already moved. It replies with a state record, and the device adopts whichever key that names.
3. Otherwise the site adds the hash to its cancelled list until `keep_until`, capped at 30 minutes ahead, and replies cancelled. From then on it refuses that request.
4. The device forgets the pending key only on the cancelled reply.

No clock on the device is involved. A rule based on waiting for the tickets to expire was modelled and rejected (section 2.4).

**What a refresh is for.** Regaining assurance after it expires, where a site uses expiry. Raising a pairing's assurance after either side improves its associations. Moving from profile T to F. Recovering from suspected passive exposure of the pair key. The new key is secret if either the old pair key or the new root is.

### 8.5 The device's state machine

```mermaid
stateDiagram-v2
    direction LR
    S0: Stable at generation i
    P: Refresh pending at generation i
    S1: Stable at generation i+1
    S0 --> S1: site names generation i+1
    S0 --> P: device sends a refresh
    P --> S0: site answers cancelled
    P --> S1: site names generation i+1, either key
```

If the site names the advance key, the pending refresh is dropped. If it names the refresh key, the new root is adopted.

The device changes generation only on the site's word. A state record that names generation i changes nothing.

| Device state | Holds | Keys it will try when opening a session |
| --- | --- | --- |
| Stable | `PK_i` | `PK_i`, then the next key derived from it |
| Refresh pending | `PK_i` and the pending key | `PK_i`, then the next key, then the pending key |

| Proof from the site | Device action |
| --- | --- |
| A session accepted under `PK_i` | No change |
| A session accepted under the next key, or a state record naming it | Adopt it. Delete `PK_i` and any pending refresh. |
| A session accepted under the pending key, or a state record naming it | Adopt it. Delete `PK_i`. Append `AR'` to the history. |
| A cancelled record for the pending request | Forget the pending refresh |
| Anything unauthenticated, or nothing | No change |

The site's side is simpler: its generation only increases, and each increase is one compare-and-swap.

The model explores these rules under every ordering of loss and delay. In every reachable state the site's key is one the device will try, and the two can always return to the same key with nothing pending.

A site restored from an older backup may hold a generation the device has moved past. The pairing is then dead and the device pairs again. A site MUST NOT try to resynchronise.

### 8.6 Using the keys

Layer 3 provides keys. What carries the data is a separate choice.

**Sealed sessions. Mandatory to implement.** The sessions of 8.2 are always the control channel for advance, refresh and cancel. They MAY also carry application data in type 0 records. In hybrid mode they run inside ordinary HTTPS. How records map onto HTTP is left to an integration profile.

**TLS 1.3 with an external pre-shared key. Optional.** The pair key is imported following RFC 9258:

```
epsk              = Derive(PK_i, "MC1 tls psk", 32)
external identity = header || sid_i
context           = site_id
```

| Mode | TLS key exchange mode |
| --- | --- |
| Hybrid | `psk_dhe_ke` with a hybrid group |
| Symmetric-only | `psk_ke` |

- The cipher suite MUST be `TLS_AES_256_GCM_SHA384`. Early data and resumption tickets MUST NOT be used.
- After an advance, new connections use the new `epsk`. Existing connections are unaffected.
- Control messages still travel in sealed sessions, so this adapter needs no framing or exporter of its own.
- Several platform TLS libraries are reported not to accept external pre-shared keys under TLS 1.3. For users who run both ends and can choose their library, this is less of an obstacle than it is for apps bound to a platform stack.

**WireGuard. Informative.** WireGuard accepts a 32-byte pre-shared key per peer, mixed into its handshake. A Minicrypt client could set it to `Derive(PK_i, "MC1 wg psk", 32)` and replace it after each advance. A handshake fails while the two ends disagree, so the switch needs coordinating. This draft does not specify how.

### 8.7 Channel binding

```
cb = Derive(S, "MC1 channel binding", 32)
```

Both ends of a session can compute `cb`. A site's sign-in SHOULD sign or MAC it, so that a sign-in cannot be relayed into another channel.

### 8.8 Ending a pairing

- A site MAY delete a pairing unused for 400 days. A device deletes one when its owner removes the site.
- After a breach of its servers, a site MUST delete every pairing (section 13.5).

### 8.9 A known weakness

Someone who already holds `PK_i` can forge a session acceptance under the next key. The device then advances while the site does not, and the pairing is dead. That attacker could already impersonate the site in symmetric-only mode, so this adds denial of service to a worse compromise. It is documented and not fixed.

## 9. Layer 4: provenance and assurance

Layer 4 answers one question about any key: what would have to fail for an attacker to know it? Letter grades are a display of that answer.

### 9.1 The model

- A key has one or more **sources**. It is secret if at least one source is secret, because every merge uses `Combine`.
- A source has **conditions**. It is secret only if all of them hold.

| Condition type | Example |
| --- | --- |
| Algorithm | The hybrid key exchange used at first contact is unbroken |
| Party | Centre 2 did not disclose this contribution. The introducer kept no copy. |
| Delivery | Nobody else captured the QR code |
| Earlier key | The introducer's own association was secret when it uploaded this component |

A centre holds this graph for its own accounts and re-evaluates it when a fact changes. Two endpoints need to agree only on its summary: leg claims (9.3), the pairing record (9.4) and evaluation (9.5).

### 9.2 What a record establishes

| Record says | It establishes | It does not establish |
| --- | --- | --- |
| Optical, just in time, verified | An introducer signed for this component, and it was activated within 10 minutes through a camera | That the two people were together, or that nobody else saw the code |
| Optical, offline or printed, verified | The same, with the seed held outside the centre for up to 30 days | That the stored copy was not read |
| Direct | Centre staff issued it | Anything about the staff device |
| Network, with a key-exchange identifier | It crossed a connection protected by that exchange | That the connection was not recorded |
| Transfer | It came from a named earlier account | Anything better than that account's own history |

### 9.3 Leg claims

A leg is one association: a device's or a site's, at one centre. A leg claim is the centre's 4-byte summary of it.

```
LegClaim = level u8 || lineages u8 || kex_alts u16
```

| `level` | Device leg | Site leg |
| --- | --- | --- |
| 3 | A direct component, or two verified optical components from different introducers under different roots | Two components, each entered at a console by a different operator whose own leg is level 3 |
| 2 | One verified optical component | One component entered at a console by an operator whose own leg is level 2 or 3 |
| 1 | Network components only | A TLS component, or one relayed over SSH or another network path |
| 0 | Nothing that currently counts | Nothing that currently counts |

Level 3 means the same thing on both sides: no one person or device, other than the centre, ever held the whole key. Draft 0.2 let a site reach level 3 through a single operator.

- `kex_alts` matters at level 1. It is the set of key-exchange identifiers such that the leg has a component depending on that exchange alone.
- `lineages` counts disjoint verified physical lineages. It is informational.
- Transfers are resolved through their source before the level is computed.

```
eval(claim, P) = claim.level                      if claim.level >= 2
               = 1   if claim.level = 1 and kex_alts shares a bit with trusted(P)
               = 0   otherwise
```

A device MUST refuse a `device_claim` higher than its own records support. It cannot check a `site_claim`, which is why evaluation tolerates lying centres.

### 9.4 The pairing assurance record

Both ends build the same record at first contact and at every refresh, and keep all of them for the life of the pairing.

```
AR = header || pairing_id || profile || mode || tolerance
     || identity_hash || established_at
     || hybrid_flag || kex_bit
     || count || count * ( centre_id || g || E || device_claim || site_claim )
```

- `established_at` is the earliest `issued_at` among the tickets.
- `tolerance` is the pairing's effective value. A refresh uses the stored one.
- A refresh record has `hybrid_flag` zero.
- At first contact, `PK_0` depends on `H(AR)`. At a refresh, the site compares hashes before it commits. Either way, two sides that disagree cannot end up with different keys in use.

### 9.5 Evaluation

For one record, under the current policy `P` and tolerance `f`:

```
v_c       = min( eval(device_claim_c, P), eval(site_claim_c, P) )     for each centre c
            0 if P lists centre c as compromised at established_at
v_x       = 1 if hybrid_flag is set and kex_bit is trusted in P, else 0
A_centres = the (f+1)-th largest v_c, or 0 if there are fewer than f+1
A(record) = max( A_centres, v_x )

A(pairing) = max of A(record) over the records that still count
```

| `A` | Meaning | Shown as |
| --- | --- | --- |
| 3 | No single party but a centre held either leg's key, and enough centres agree | A |
| 2 | A physical source on both legs | B |
| 1 | Rests on a key exchange that policy still trusts | C |
| 0 | Nothing currently supports secrecy from the network | D |

**Why the (f+1)-th largest.** A lying centre can claim any level and knows its own contribution. Among any `f+1` contributions, at least one comes from a centre that is not lying, and its value is at least the (f+1)-th largest.

**Compromised centres.** The policy table lists, for a centre, an interval from the start of a breach until the centre has finished resetting. During that interval its contributions evaluate to zero. After a declared breach, a centre MUST issue level 0 claims for every association that has not gained a component since the breach was closed, and MUST NOT end the interval until it does so. Draft 0.2 let a pairing made after the breach, on keys from before it, keep its level.

**Expiry is optional.** With `max_age` zero, the default, every record counts for the life of the pairing. A site MAY set `max_age`, after which older records count for nothing and the pairing needs a refresh.

|  | Without expiry | With expiry |
| --- | --- | --- |
| Centres see | First contact, and refreshes the device chooses | A refresh every `max_age` as well |
| A stolen pair key | Works until the pairing is refreshed or deleted | Stops working at the next required refresh, since the thief cannot obtain tickets |
| A revoked introducer on the device's leg | Invisible to the site until a refresh | Visible within `max_age` |

**What is handled without any centre.** An algorithm break. Each record names its algorithm dependencies, so both ends re-evaluate as soon as they learn the new policy version.

Rules:

- Each endpoint re-evaluates every pairing whenever it learns of a new policy version.
- If `A(pairing)` is below the stored `min_assurance`, a site MUST treat the pairing as unprotected, and a device MUST warn before sending anything sensitive.

### 9.6 What the app shows

For each pairing: its profile, its level with a one-line reason, and its expiry if it has one. For each association: what would raise the level. At level 2 the app MUST make clear that the introducer could know the key (section 4.3).

### 9.7 Deferred

- How well each condition is supported, and verified independence between roots and between operators.
- Computing the smallest set of failures that would expose a key.
- Interactive confirmation of optical scans.
- A way for sites to learn of leg changes between refreshes without centres tracking pairings.

## 10. Layer 5: transparency and governance

Layer 5 must tell any party the current, authenticated state of centres, sites, introducers and policy. The first version is deliberately small: signed, witnessed snapshots of registries that will stay small for a long time.

### 10.1 What the other layers need

| Query | Answer, with proof |
| --- | --- |
| Current record for a service name | Identity key, valid online key certificates, signed site policy, status |
| Current status of an introducer certificate | Valid, expired, or revoked from a stated time |
| Current policy table | Status of each key-exchange identifier, and any centre compromise intervals |
| Current manifest | The recognised centres, their operators and their keys |

### 10.2 First version: witnessed snapshots

- Each centre keeps four registries: sites, introducer certificates with their revocations, the policy table, and the manifest.
- At least once an hour it publishes a **snapshot**: a sequence number, the time, the hash of the previous snapshot, and a Merkle root over the registries' entries in sorted order.
- The snapshot is signed by the centre's snapshot key and countersigned by witnesses.
- A proof of current state is an inclusion proof against the latest snapshot. Because entries are sorted, two adjacent entries prove that nothing lies between them, which shows that a record or a revocation does not exist.

Rules:

- A party MUST NOT act on a snapshot more than 24 hours old.
- Each device and site stores the highest sequence number it has accepted from each centre, and refuses anything lower.
- Two validly signed snapshots with the same sequence number and different contents are proof of misbehaviour. A party that sees them MUST stop using that centre.
- A quorum of independent witnesses is REQUIRED under profile F. A snapshot signed by the centre alone MUST NOT be described as protecting against a centre that shows different views to different users.

This gives current state, proof of absence and detection of conflicting views with one signed object an hour. An append-only log of individual changes, and a verifiable map, can be added later without changing what the other layers ask for.

### 10.3 Site registration

- A site registers a canonical service name, an identity key with `sig_alg` 1, and a signed policy that includes whether it supports hybrid mode.
- The identity key certifies online keys, with `sig_alg` 2 or 3, valid for at most 90 days.
- Domain validation uses a proof bound to the identity key, published in DNS or over HTTPS. It is suspended after a declared break (section 11).
- Every later change is signed by the identity key.
- Replacing a lost identity key requires fresh validation, two operators and a visible waiting period. Devices that pinned the old key are not bound by any of this.

### 10.4 Introducers

- Certificates form a tree at most four levels deep. Roots are seeded in person by a centre and use `sig_alg` 1. Other introducers use `sig_alg` 2 or 3.
- An introducer's own leg MUST be level 3 at every centre it uploads to.
- Quotas are cumulative. A quota granted to a child is deducted from the parent's remaining quota, reissuing does not reset what was used, and each centre accounts separately.
- A revocation names an effective time and may cover a whole subtree.

### 10.5 Governance

- **Separate keys.** Membership and policy decisions are signed by offline governance keys, not by snapshot keys.
- **No conflicting votes.** A governance key MUST NOT sign two manifests with the same version. Versions only increase.
- **Going from one centre to two.** A second centre admitted by the first alone is not evidence of independence. That step needs outside witnesses and a published statement of who operates each centre.
- **Rotation after compromise.** A compromised snapshot key is replaced under governance keys, never by its own signature.
- **Removal and compromise are different.** Removal stops future use of a centre. A declared compromise also adds an interval to the policy table (section 9.5).

### 10.6 Not yet specified

Byte formats for snapshots, proofs, certificates, site records and manifests. The witness protocol. The details of domain validation. Until they are, profile F cannot be deployed as specified, and profile T rests on device-side pins plus what the single centre publishes.

## 11. Break preparedness

Minicrypt can keep keys secret after public-key cryptography fails. It cannot, alone, keep the software and infrastructure around those keys trustworthy. What survives a break is what was put in place before it.

### 11.1 A declared break

A break is declared when the policy table marks a key-exchange identifier as broken. The severe case is when it marks all of them, or when conventional signatures can no longer be trusted. The rest of this section concerns the severe case.

### 11.2 What must already be in place

| Item | Why |
| --- | --- |
| A hash-based verification key pinned inside the client, used to check its own updates and configuration | Platform code signing may become forgeable |
| The manifest and governance keys, pinned | New ones cannot be authenticated afterwards by conventional means |
| A pinned identity key for each site the user relies on | Domain validation and web certificates stop being evidence |
| At least one verified physical component in every association that matters | Network components become worthless |
| Site key components entered at a console | Components relayed over SSH become worthless |
| A way for operators to reach their servers that does not rest on public-key login alone | Otherwise a site cannot be administered safely |
| Snapshots signed with hash-based signatures and reachable over plain transport | Layer 5 must stay verifiable without TLS |

### 11.3 What changes on a declared break

- **Enrolment of new sites by domain validation is suspended.** It resumes only with a method that does not rest on DNS or web certificates. That method is not yet designed.
- **Network components are suspended**, for devices and sites.
- **Hybrid inputs count for nothing**, in new and existing assurance records, from the moment of the declaration.
- **Profile T loses its protection from the centre.** A single centre that recorded first contacts can now recover those pair keys. Pairings that matter should be refreshed under profile F.
- **First pinning of a site identity** on the strength of a TLS check is suspended.

### 11.4 What continues

- Existing pairings whose assurance is level 2 or 3.
- New first contacts between legs at level 2 or 3, for sites whose identity is already pinned.
- Refreshes, in-person issuing of components, and device transfers.
- Everything in symmetric-only mode.

### 11.5 What remains outside the protocol

| Dependency | Risk in a break | Position of this draft |
| --- | --- | --- |
| Operating system and hardware trust | Forged system updates | Out of scope. No overlay can fix a replaced operating system. |
| Client distribution | Forged releases | Mitigated by the pinned update key, where the platform lets the client enforce it |
| DNS and routing | Traffic redirected | Affects availability, not secrecy, once identities are pinned |
| Cloud control planes and remote access | Servers taken over | Out of scope. Operators must plan for it. |
| Time sources | Epochs manipulated | Partly mitigated by skew limits. Device clocks no longer affect key state. |
| Backups | Archived secrets exposed | Minicrypt state is excluded from backups by rule |

A device or server whose software an attacker can replace has no secrets, whatever protocol it runs.

## 12. Wire formats

This section gives byte layouts for layers 1 to 3 and is authoritative where an earlier section summarises. The model uses simplified layouts and does not implement these.

### 12.1 Encoding rules

- Fields appear in the order listed, with no padding or alignment.
- `name(n)` is exactly n bytes. `u8`, `u16`, `u32`, `u64` are big-endian.
- `bytes<uN>` is a length of type `uN`, then that many bytes. Each use states a maximum.
- Associated data and transcripts cover the exact bytes sent, length prefixes included.
- A receiver MUST reject trailing bytes, unknown types, non-zero reserved fields and out-of-range values.
- Padding, where present, is zero bytes up to the next multiple of 256. A receiver MUST check that it is all zero and shorter than 256 bytes.

| Field | Values |
| --- | --- |
| `profile` | 1 federated, 2 trusted intermediary |
| `mode` | 1 hybrid, 2 symmetric-only |
| `channel` | 1 direct, 2 optical, 3 network, 4 transfer |
| `level` | 0 to 3 |
| `kex_bit` | A bit number from section 5.9, or 255 for none |
| `sig_alg` | 1, 2 or 3 (section 5.5) |

### 12.2 Header and types

```
header = "MC"(2) || version u8 (=3) || suite u16 || type u8           6 bytes
```

| Type | Structure | Type | Structure |
| --- | --- | --- | --- |
| 0x01 | QrPayload | 0x10 | ExchangeRequest |
| 0x02 | IssueRecord | 0x11 | ExchangeResponse |
| 0x03 | ActivateRequest | 0x20 | Ticket |
| 0x04 | ActivateResponse | 0x21 | FirstContact |
| 0x05 | ComponentRecord | 0x22 | FirstContactResponse |
| 0x06 | SiteActivateRequest | 0x23 | AssuranceRecord |
| 0x07 | SiteActivateResponse | 0x30 | SessionOpen |
| 0x08 | SiteComponentRecord | 0x31 | SessionAccept |
| 0x09 | SiteComponentRequest | 0x32 | Record |
| 0x0A | RevokeRequest | 0x33 | PskIdentity |

### 12.3 Records and claims

```
ComponentRecord (R) =                                               70 bytes
    header(6) || enrol_id(16)
    || channel u8 || subtype u8 || kex_bit u8 || reserved u8
    || introducer_id(16) || root_id(16)
    || issued_at u64 || activated_on u32        days since 1970-01-01

SiteComponentRecord =                                               58 bytes
    header(6) || component_id(16) || site_id(16)
    || path u8 || hop u8 || kex_bit u8 || operator_level u8
    || issued_at u64 || g u32 || E_eff u32

LegClaim = level u8 || lineages u8 || kex_alts u16                   4 bytes
```

`path` is 1 for TLS and 2 for operator relay. `hop` is 1 console, 2 SSH, 3 other.

### 12.4 Issuing

```
QrPayload =                                              44 + 34 * count bytes
    header(6) || flags u8 || introducer_id(16) || enrol_id(16)
    || count u8 (1..4) || count * { centre_id u16 || s(32) }
    || check(4)

flags: bit 0 = transfer payload. All other bits zero.

IssueRecord =
    header(6) || sig_alg u8 || introducer_id(16)
    || channel u8 || subtype u8 || expires_at u64
    || m u8 (1..4) || m * { centre_id u16 }
    || n u8 (1..50) || n * { enrol_id(16) || m * { C(32) } }
```

### 12.5 Activation and revocation

```
ActivateRequest =                                                  123 bytes
    header(6) || centre_id u16 || enrol_id(16) || device_nonce(32)
    || observed_channel u8 || observed_subtype u8 || observed_kex u8
    || revoke_commit(32) || tag1(32)

ActivateResponse =                                                 160 bytes
    header(6) || account_id(16) || centre_nonce(32)
    || R(70) || claim(4) || tag2(32)

RevokeRequest =                                                     56 bytes
    header(6) || centre_id u16 || account_id(16) || r(32)

SiteComponentRequest =             sent over TLS, for the TLS path of section 6.10
    header(6) || centre_id u16 || site_id(16) || cert_id(16) || nonce(32)
    || sig_alg u8 || signature by the online key over all preceding bytes
    reply: component_id(16) || sk(32)

SiteActivateRequest =                                              139 bytes
    header(6) || centre_id u16 || site_id(16) || component_id(16) || site_nonce(32)
    || observed_path u8 || observed_hop u8 || observed_kex u8
    || site_auth(32) || tag1(32)

SiteActivateResponse =                                             132 bytes
    header(6) || centre_nonce(32) || SiteComponentRecord(58) || claim(4) || tag2(32)
```

`site_auth` is zero for a site's first component and the MAC of section 6.10 for every later one.

### 12.6 Centre channel

```
ExchangeRequest  = header(6) || centre_id u16 || account_id(16) || n u64
                   || sealed bytes<u32>            at most 1 MiB + 16
ExchangeResponse = the same layout with type 0x11

request_body  = req_type u8 || payload bytes<u32> || padding
response_body = status u8 || claim(4)
                || count u8 || count * { notice u8 || data bytes<u16> }
                || payload bytes<u32> || padding
```

| `req_type` | Request payload | Response payload |
| --- | --- | --- |
| 0 Ping | Empty | Empty |
| 1 Add component | `enrol_id(16)`, `device_nonce(32)`, three observed bytes, `tag1(32)` | `centre_nonce(32)`, `R(70)`, `claim(4)`, `tag2(32)` |
| 2 Issue | `IssueRecord bytes<u32>`, `issue_sig bytes<u16>`, then one 32-byte seed per entry | `accepted u8` |
| 3 Ticket | `site_id(16)`, `bind(32)` | `k_c(32)`, `Ticket(156)`, `device_claim(4)`, `site_claim(4)`, `policy_version u32`, `issued_at u64`, `expires_at u64`, `site_state bytes<u32>` |
| 4 Relay site component | `site_id(16)` | `component_id(16)`, `sk(32)` |
| 5 Transfer | `enrol_id(16)`, `t(32)`, `close_old u8` | Empty |
| 6 Rotate revocation | `revoke_commit(32)` | Empty |
| 7 Retire | Empty | Empty |
| 8 Fetch | `kind u8`, `key bytes<u16>` of at most 64 | `data bytes<u32>` |

| Fetch `kind` | Key | Returns |
| --- | --- | --- |
| 1 | `enrol_id` | The issue record and its signature |
| 2 | `cert_id` | A certificate |
| 3 | `site_id` | The site's record with its proof |
| 4 | Empty | The policy table with its proof |
| 5 | Empty | The latest snapshot |

| `status` | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Refused by quota or rate limit |
| 2 | Unknown or inactive site |
| 3 | Not eligible |
| 4 | Malformed, or a check failed |
| 5 | Temporarily unable. The exchange is still complete. |

### 12.7 Tickets and first contact

```
TicketHead = header(6) || centre_id u16 || site_id(16) || g u32 || E u32 || ticket_id(16)     48
TicketBody = k_c(32) || bind(32) || device_claim(4) || site_claim(4)
             || policy_version u32 || issued_at u64 || expires_at u64                          92
Ticket     = TicketHead || sealed TicketBody                                                  156

FcHead =
    header(6) || site_id(16) || bind(32)
    || profile u8 || mode u8 || hybrid_flag u8 || kex_bit u8
    || count u8 (1..4) || count * Ticket(156) || device_nonce(32)
    [ || device_share(1216) ]                    present when hybrid_flag is 1

FirstContact = FcHead || sealed(                                                  78 sealed
    profile u8 || min_centres u8 || tolerance u8 || min_assurance u8 || max_age_days u16
    || refresh_of(16) || base u64 || ar_hash(32) )

FcRespHead =
    header(6) || pairing_id(16) || site_nonce(32) || fc_hash(64) || cert_id(16)
    [ || site_share(1120) ]                      present when hybrid_flag is 1

FirstContactResponse =
    FcRespHead || sealed_AR bytes<u16> || sig_alg u8 || signature

AssuranceRecord (AR) =                                             68 + 18 * count bytes
    header(6) || pairing_id(16) || profile u8 || mode u8 || tolerance u8
    || identity_hash(32) || established_at u64
    || hybrid_flag u8 || kex_bit u8
    || count u8 || count * { centre_id u16 || g u32 || E u32 || device_claim(4) || site_claim(4) }
```

The shares are laid out as in section 5.6. `max_age_days` zero means no expiry.

### 12.8 Sessions and records

```
SessionOpen   = header(6) || sid(16) || device_nonce(32)                 54 bytes
SessionAccept = header(6) || site_nonce(32) || tag(32)                   70 bytes
Record        = header(6) || sess_id(16) || seq u64 || sealed bytes<u16>     at most 16,401 sealed
PskIdentity   = header(6) || sid(16)

sealed record content = type u8 || payload
```

| `type` | Payload |
| --- | --- |
| 0 Data | Up to 16,384 bytes |
| 1 Advance | `base u64` |
| 2 Refresh | A `FirstContact` with `hybrid_flag` zero |
| 3 Cancel | `fc_hash(32)`, `base u64`, `keep_until u64` |
| 4 State | `generation u64`, `sid(16)` |
| 5 Cancelled | `fc_hash(32)` |
| 6 Close | Empty |

In cancel and cancelled records, `fc_hash` is the first 32 bytes of `H` over the refresh request.

### 12.9 Derived identifiers and labels

```
site_id       = H("MC1 site" || service_name)[0..16]
introducer_id = H("MC1 introducer" || sig_alg || public_key)[0..16]
cert_id       = H("MC1 cert" || certificate bytes)[0..16]
identity_hash = H("MC1 identity" || sig_alg || public_key)[0..32]
```

Every label, each encoded with a one-byte length prefix wherever it is used:

```
MC1 combine        MC1 combine out     MC1 commit         MC1 activate
MC1 site activate  MC1 site auth       MC1 act1           MC1 act2
MC1 add            MC1 add1            MC1 add2           MC1 chain
MC1 revoke         MC1 req             MC1 resp           MC1 ratchet
MC1 site chain     MC1 site epoch      MC1 ticket         MC1 tkt
MC1 pair           MC1 pair chain      MC1 fc req         MC1 fc resp
MC1 fc sig         MC1 session id      MC1 sess id        MC1 accept
MC1 accept key     MC1 d2s             MC1 s2d            MC1 advance
MC1 refresh        MC1 refresh root    MC1 channel binding
MC1 tls psk        MC1 wg psk          MC1 site           MC1 introducer
MC1 cert           MC1 identity
```

### 12.10 Not yet specified

- Layer 5 structures: certificates, site records, policy tables, manifests, snapshots and proofs.
- Messages for operator approval and identity-key changes.
- How session records map onto HTTP.
- Final test vectors. The model's `vectors.json` covers the derivations and is provisional.

## 13. Security arguments and bounds

The arguments here are informal. Two invariants are checked by the model. Nothing is proved.

### 13.1 Assumptions

|  | Assumption |
| --- | --- |
| A1 | HMAC-SHA-512 is a pseudorandom function when keyed with a uniformly random key |
| A2 | AES-256-GCM-SIV is a secure authenticated cipher. If one key and nonce seal two messages, only their equality is revealed. |
| A3 | SLH-DSA signatures cannot be forged |
| A4 | SHA-512 is collision resistant |
| A5 | Random sources are unpredictable |
| A6 | Deleted keys are unrecoverable |
| A7 | Storage commits are atomic, and state is not rolled back |
| A8 | Hybrid mode only: X25519 or ML-KEM-768 is secure, and HMAC keyed with an X25519 output behaves as a pseudorandom function |

Every derivation, MAC and combiner term keys HMAC with the secret, so A1 is the only assumption the symmetric core makes about HMAC. Draft 0.2 also needed HKDF-Extract to act as a randomness extractor. That is gone, except inside A8.

### 13.2 Arguments by invariant

**I1, pair secrecy.** `K_c` is a combination of contributions. By A1 and the combiner's condition it is unknown to anyone lacking one of them. In hybrid mode `K_0` also combines the key-exchange outputs, so it is unknown to anyone lacking either those or a contribution. Later keys derive one-way from `K_0`.

**I2, peer authentication.** The sealed request proves the device holds every contribution. The sealed response proves the site opened every ticket and, in hybrid mode, completed the key exchange. The signature ties the response, the site's share and the hash of the request to the pinned identity. Sessions prove possession of the pair key in both directions.

**I3, downgrade resistance.** Each endpoint enforces its own stored policy. The profile, mode, centre list and identity hash are in `ctx_pair`. The claims are in `AR`, which the pair key depends on at first contact and which the site checks before committing a refresh.

**I5, recovery.** Adding a component or refreshing a pairing combines a new secret with the old key, authenticated under the new secret. A passive holder of the old key loses access. Against an active attacker, recovery starts a new account.

**I6, state safety. Checked.** The model records every sealed object and every combiner call across 400 hostile schedules and finds no violation.

**I7, agreement. Checked.** The model explores the advance, refresh and cancel rules exhaustively within its bounds. The site's key is always among those the device will try, and the two can always converge.

**I8, assurance soundness.** Among any `f+1` contributions, at least one comes from a centre that is not lying when at most `f` lie, and its value is at least the (f+1)-th largest. This says nothing if more than `f` centres lie, or if centres that appear independent are not.

**I9, identity continuity.** The device checks every first contact against its pin. A refresh needs no signature, because it runs inside a session with the already pinned site.

**I10, unlinkability.** The device sends no stable value to a site. `pairing_id` is chosen by the site. `sid` and `sess_id` derive from keys unique to the pairing.

**I11, accountability.** The issue signature covers a commitment to each seed, and the device checks it before the component counts.

### 13.3 Forward-secrecy bounds

"Recorded" means the attacker also captured the relevant traffic at the time.

| State stolen | What it exposes from the past | In hybrid mode |
| --- | --- | --- |
| A device's or centre's chain key | Nothing before the current exchange | The same |
| A session secret | That session only | The same |
| A pair key `PK_i` | Recorded sessions since the last advance, at most about an hour of use | Those sessions also ran inside TLS, so reading them needs that broken too |
| A site's ticket keys | Recorded first contacts from the current hour and up to 15 minutes before it. Each gives the pair key and everything after. | Each gives only `K_c`. The pair key also needs the key exchange broken. |
| Everything a site holds | Every pairing's current key | The same |

Three qualifications:

- **Advance protects the past, not the future.** Whoever holds `PK_i` can compute every later pair key without seeing any traffic, until a refresh mixes in a root they do not know. Draft 0.2 tried to add fresh material at each advance. It bought little against an attacker who records traffic, and it caused the stranding bug.
- **Layers interact.** Deleting `PK_0` does not help while the tickets that produced it can still be opened. The ticket-key window is the effective bound for a new pairing in symmetric-only mode.
- **Compromises at different times add up.** An attacker needs every contribution to a pairing, but may collect them on different days. Each can be collected only inside its own window: the centre exchange that delivered it and the hour of its ticket.

### 13.4 Why no key commitment

AES-GCM-SIV lets someone who knows two keys build a ciphertext that opens under both. Known attacks use this to guess low-entropy keys, or to show different plaintexts to different receivers. Here every key is 256 random bits, each sealed object has one receiver, and every header field that selects a key is authenticated. With a per-session record identifier, no receiver ever tries more than one key. The second review examined this argument and agreed.

### 13.5 Responses to compromise

| Event | Required response |
| --- | --- |
| A device may have been copied | Section 6.6. Then refresh its pairings. |
| A site's servers were breached | Add a key component at every centre, rotate the online key, and delete every pairing |
| A centre was breached | Governance declares a compromise interval. Associations at that centre gain new components. Pairings that counted on it are re-evaluated and refreshed. |
| An introducer was compromised | Revocation with an effective time |
| State was rolled back | The affected keys are treated as compromised |

### 13.6 What is and is not established

**The model establishes**, within its bounds: that honest parties agree on keys; that no ordering of loss, delay or replay strands a pairing or a centre channel; that no key seals two messages; that the combiner's condition holds in every use; and that nine specific bugs are caught if re-introduced.

**The model does not establish:**

- **Secrecy or authentication against an active attacker.** One attack by an active centre is tested. Showing there are no others needs a symbolic prover, which is the next step for sections 6 to 8.
- **Anything about signatures or ML-KEM**, which it replaces with stand-ins or omits.
- **Site key components and generation changes**, which it does not implement.
- **Crashes inside a transaction, or rollback.** A7 is assumed.
- **The wire formats of section 12**, which it does not use.

**Also not established:**

- The security of the combiner beyond the argument in 5.3.
- That centres which appear independent are.
- Layer 5, which is described and not designed in detail.
- Performance of hash-based signing on phones and servers.
- Protection of metadata.

## 14. Open issues and checklist

### 14.1 Open issues

Ordered by how much each could change the design.

| # | Issue | Why it matters |
| --- | --- | --- |
| 1 | **No analysis against an active attacker.** The model checks agreement and key use between honest parties. It tests one active attack. | A symbolic prover (Tamarin or ProVerif) over sections 6 to 8 is the next piece of work. Until then I2 and I3 are arguments. |
| 2 | **The combiner has an argument, not a reduction.** Section 5.3 states the condition it needs and the model audits every call for it. | A written reduction to A1 would turn the audit into a proof obligation that is already met. |
| 3 | **A holder of the current pair key can strand a pairing.** They can forge acceptance under the next key, so the device advances and the site does not. | It is denial of service by someone who can already read the traffic. Recovery is a new first contact. It is documented, not fixed. |
| 4 | **Layer 5 is described, not designed.** No byte formats, no witness protocol, no domain validation detail. | Profile F cannot be deployed as specified without it (section 10.6). |
| 5 | **Enrolling new sites after a declared break.** Domain validation stops being evidence. | No replacement method exists yet (section 11.3). |
| 6 | **TLS 1.3 external PSK support is unverified.** Reports that Apple's Network framework and Erlang's `ssl` lack it are old and unchecked. Android and Rust stacks are unchecked too. | The TLS adapter may need a bundled TLS library. Sealed sessions work everywhere and are the fallback. |
| 7 | **Cost of hash-based signatures.** A first-contact response carries one signature: 7,856 bytes with `sig_alg` 2, or 17,088 with `sig_alg` 3. Signing time on phones and servers is unmeasured. | It sets the cost of first contact and of issuing. |
| 8 | **Site key components and generation changes are not modelled.** | Section 6.10 has the same standing Draft 0.2 had everywhere. |
| 9 | **Crashes and rollback.** A7 is assumed. A device restored from an old snapshot reuses chain state. | Platform storage guarantees need checking on iOS and Android, and for the server's database. |
| 10 | **Suite migration.** There is one suite. Nothing says how a pairing moves to a second one. | Needed before any primitive is retired. The header carries a suite number so that it can be added. |
| 11 | **Metadata.** A centre learns which sites a device asks about, and when. | Out of scope for this draft and stated as such in section 4. |
| 12 | **Independence of centres** is a governance fact, not something the protocol can check. | I8 is only as strong as that fact. |
| 13 | **Numbers chosen by judgement:** one hour for epochs and advance, 15 minutes of skew, 30 minutes for cancel records, 90 days for online keys, the quota sizes. | None has been tested against real use. |

### 14.2 Implementation checklist

Every item is something the model enforces, or something it was caught getting wrong.

**Keys and derivation**

- [ ] Every HMAC call is keyed by a secret. No secret appears in the message position.
- [ ] Every label is length-prefixed and comes from the list in 12.9.
- [ ] Every combiner call meets the condition of 5.3 by rule (a), (b) or (c), and the code says which.
- [ ] No key and nonce seal two different messages. A retry sends identical bytes.
- [ ] Seeds, contributions and superseded keys are erased at the points the sections name.

**Centre channel**

- [ ] One exchange at a time for each association. The counter and the chain key commit together.
- [ ] The centre caches its last response by the hash of the request, and answers a repeat from the cache.
- [ ] The device ratchets only after it has opened the response.

**First contact**

- [ ] The device enforces its own floor on profile, centre count and tolerance before it sends anything.
- [ ] The site evaluates assurance from the tickets, never from what the device says.
- [ ] The site's first-contact transaction commits the pairing, the replay entries and the stored response together.
- [ ] In hybrid mode the device checks the signature over the response head before it derives `K_0`.
- [ ] `established_at` is taken from the response. The device does not compute it.

**Sessions, advance, refresh**

- [ ] Each session has its own `sess_id`. Records are matched by it, and exactly one key is tried.
- [ ] Sessions do not change pair state. Any number may run at once.
- [ ] Advance is compare-and-swap on the generation. The site answers every advance, refresh and cancel with its current state.
- [ ] A refresh carries `refresh_of`, `base` and `ar_hash`, and no hybrid share. The site checks all three before it commits.
- [ ] The device keeps a pending refresh until the site's state names the new key, or a cancelled record names the request.
- [ ] No rule depends on the device's clock.

**Parsing**

- [ ] Reject trailing bytes, unknown types, non-zero reserved fields and out-of-range values.
- [ ] Check that padding is all zero and shorter than 256 bytes.
- [ ] Authenticate every header field that selects a key.

### 14.3 What would change this draft

- A symbolic analysis that finds an attack on sections 6 to 8.
- A reduction for the combiner that needs a stronger condition than the one in 5.3.
- Evidence that the one-hour windows are wrong in either direction.
- A design for layer 5 that needs something from layers 1 to 4 they do not provide.
