# Minicrypt Protocol Specification (Draft 0.2)

Nov 27, 2026 · @James

## 1. Status and scope

Draft 0.2 replaces Draft 0.1 after a first review. It is still a design proposal: it has had one automated review and no review by a human cryptographer, and it must not protect real users.

Minicrypt lets two parties who have never met establish and maintain a shared symmetric key without relying on public-key key agreement or encryption. It does use hash-based signatures, which are public-key cryptography resting on hash functions alone.

### 1.1 What this draft specifies

The design is now split into five layers (section 3).

| Layer | Status in 0.2 |
| --- | --- |
| 1. Symmetric association | Fully specified |
| 2. Federated introduction | Fully specified |
| 3. Pair channel | Fully specified |
| 4. Provenance and assurance | Model and interfaces specified. Parts are deferred. |
| 5. Transparency and governance | Requirements only. Protocols deferred. |

### 1.2 Main changes since 0.1

1. **Two explicit trust profiles.** Federated, with at least two centres, and trusted-intermediary, with one. There is no automatic fallback from the first to the second.
2. **A tagged combiner replaces XOR** for mixing secrets.
3. **Pairings carry a permanent assurance record**, so an old pairing can be re-assessed when an algorithm falls. Assurance also expires and must be refreshed.
4. **Grades tolerate lying centres.** A pairing's assurance is no longer set by the most optimistic centre.
5. **Sessions no longer ratchet.** A separate advance step moves the pair key forward, which removes the concurrency problem in 0.1.
6. **First contact is transactional and retry-safe**, and a pairing stays pending until its first session.
7. **Aliases are removed.** A site identifies a pairing by a `pairing_id` and nothing else.
8. **Site identity is pinned by the device** and always signed at first contact.
9. **Fresh key-exchange output is mixed into pair keys** while public-key exchange still holds, including at first contact.
10. **AES-256-GCM-SIV replaces AES-256-GCM**, to limit the damage from restored or rolled-back state.
11. **Fixes:** device transfer, the revocation secret, site key rotation, quota accounting and several wire-format errors.
12. **Removed or deferred:** the one-time-pad level is reduced to a reserved identifier. Log, manifest and introducer-certificate protocols are deferred to a later draft.

Section 2 maps each review finding to a change, and records where this draft disagrees with the review.

### 1.3 Requirement words

MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in RFC 2119.

### 1.4 Suite name

The suite is still called MC1, since no implementation of Draft 0.1 exists. Draft 0.2 is not compatible with Draft 0.1.

## 2. Response to the first review

The review made 14 headline findings. This draft accepts 11 in full and 3 in part, and it disagrees with the review on six narrower points listed in 2.2.

### 2.1 Disposition of findings

| # | Finding | Verdict | What changed | Section |
| --- | --- | --- | --- | --- |
| 1 | A signature does not stop a single centre impersonating a site later | Accepted | The claim is withdrawn. One centre is now a separate trusted-intermediary profile. | 4.2 |
| 2 | Federation can be silently downgraded | Accepted | Devices hold their own floor, site policy is signed and logged, and no fallback exists | 7.1 |
| 3 | A stored pair grade can outlive its security | Accepted | Permanent assurance records, re-evaluation against current policy, expiry and refresh | 9 |
| 4 | Grades conflate several questions | Accepted in part | Legs now state their dependencies, and evaluation tolerates lying centres. The full multi-dimensional model is deferred. | 9 |
| 5 | Alias rules allow takeover ambiguity | Accepted | Aliases are removed entirely | 7.6 |
| 6 | First contact and sessions lack a transactional state machine | Accepted | Idempotent first contact, pending pairings, an explicit advance step with compare-and-swap | 7.5, 8 |
| 7 | The log is not an authoritative directory | Accepted | Stated as a requirement for a verifiable map. Protocol deferred. | 10 |
| 8 | Recovery from active compromise is overstated | Accepted | Passive and active recovery are now different procedures | 6.6 |
| 9 | Device transfer cannot work as written | Accepted | The transfer secret is sent to the centre, and provenance is inherited by reference | 6.7 |
| 10 | Forward-secrecy claims are too broad | Accepted | Bounds are stated per mechanism. Site epochs shortened to one hour. | 13.3 |
| 11 | Operation after a break depends on outside infrastructure | Accepted | New section on break preparedness | 11 |
| 12 | XOR relies on independence | Accepted, with a note | Replaced by a tagged combiner | 5.3 |
| 13 | AES-GCM limits, key commitment, rollback | Accepted in part | AES-256-GCM-SIV and usage limits adopted. Key commitment not added. | 5.4 |
| 14 | Wire formats incomplete | Accepted for layers 1 to 3 | Rewritten, with size limits | 12 |

Smaller points accepted: an independently random revocation secret (6.5), mandatory checking of introducer signatures before a component counts (6.3), just-in-time issuance as the default (6.2), cumulative quotas (10), narrower wording on optical delivery (9.2), narrower claims on algorithm agility (5.7), a canonical service name (6.9), site key generations (6.10), and the true size of a signed response (7.5).

### 2.2 Where this draft disagrees with the review

**The TLS binding is not made primary.** The review suggests using TLS 1.3 with an external pre-shared key as the main channel binding for native apps. That is cleaner in principle. In practice, Apple's networking stack is reported to support pre-shared keys only up to TLS 1.2 ([forum thread](https://developer.apple.com/forums/thread/688508)), and Erlang's `ssl` application was reported in 2021 to lack them for TLS 1.3 ([mailing list](https://erlang.org/pipermail/erlang-questions/2021-November/101669.html)). Those reports are old and were not re-checked against current releases. Until they are, the sealed binding stays mandatory and the TLS binding stays optional. The sealed binding has been cut down to reduce what needs review.

**Key commitment is not added.** Attacks on non-committing ciphers need either low-entropy keys or a sender who gains by making one ciphertext open under two keys. Here every key is 256 random bits and each sealed object has one intended reader. The only party able to craft such a ciphertext is a centre, which gains nothing it cannot already do. This reasoning is recorded in 13.4 for a reviewer to test.

**The XOR criticism is a matter of hygiene.** Cancelling one input requires knowing the other, which no party in the 0.1 flows did. The tagged combiner is adopted because it names its inputs and drops the independence condition, not because an attack was found. Both constructions rest on the same assumption about HKDF.

**One example misreads 0.1.** The review describes a seed handed over by a grade B introducer. Draft 0.1 already refused uploads from introducers below grade A. The case arises only after re-grading. The broader criticism of grades stands.

**Four identifiers were proposed. This draft uses three.** The review keeps a stable per-site alias beside a pairing identifier. An unauthenticated alias adds risk and little value, so it is removed.

**The dependency graph stays off the wire.** The review proposes modelling provenance as a full dependency graph. Section 9 adopts that as the model. It does not send the graph, or updates derived from it, to sites. Doing so would either reveal a user's introduction history or require centres to remember which account paired with which site. Sites instead receive a small structured claim and must refresh it periodically.

### 2.3 Notes on the review itself

- Its numeric scores are not addressed here.
- Its references to prior art and RFC numbers were not verified while writing this draft.
- It was produced by another AI system. It is useful, and it does not replace review by a human cryptographer.

## 3. Architecture

The design is five layers, each with stated inputs, outputs and assumptions, so that each can be reviewed and modelled without the others.

&#91;embedded content: the five layers · lower layers are used by the ones above\]

Each layer uses only the ones beneath it for secrecy. Layers 4 and 5 inform trust decisions and never carry key material.

### 3.1 Layers

| Layer | Takes in | Gives out | Holds if |
| --- | --- | --- | --- |
| 1. Symmetric association | Secret components delivered out of band | An ordered, authenticated, forward-moving channel between one endpoint and one centre. For sites, hourly ticket keys. | At least one component of that association is secret |
| 2. Federated introduction | Layer 1 channels at each centre, a trust policy, a pinned site identity | A pair key root shared by one device and one site, and an assurance record describing how it was made | The profile's conditions hold (section 4.2) |
| 3. Pair channel | A pair key root | Sessions with secrecy and integrity, a key that moves forward, a channel-binding value | The pair key is secret |
| 4. Provenance and assurance | Component records, pairing records, published policy | Leg claims, assurance levels, re-evaluation when facts change | Records are truthful, within the stated tolerance for lying centres |
| 5. Transparency and governance | Registrations, certificates, revocations, policy changes | The authenticated current state of centres, sites, introducers and policy | A quorum of independent witnesses is honest |

Layer 3 does not know or care how its key was made. Layers 1 to 3 never depend on layer 5 for secrecy, only for identity and policy.

### 3.2 Parties

| Party | Role |
| --- | --- |
| Device | One installation of the app. It holds one association per centre and one pairing per site. |
| Centre | Holds an association with each device and each site, and issues tickets. Appears in layers 1 and 2 only. |
| Site | A service identified by a canonical name (section 6.9). It opens tickets and holds pairings. |
| Introducer | A device certified to issue components to other people in person |
| Operator | A person with an enrolled device who administers a site |
| Witness | An independent party that countersigns log checkpoints (layer 5) |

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
| `sid` | 16 bytes | Derived from the current pair key (section 8.2) |
| `introducer_id` | 16 bytes | Derived from the introducer's public key |
| `cert_id` | 16 bytes | Derived from a certificate's bytes |

A `pairing_id` names one cryptographic relationship. A site's own account identifiers are outside this protocol. Authentication state attaches to a `pairing_id` and to nothing else.

## 4. Threat model, profiles and invariants

The attacker can break every public-key key agreement and every signature that is not hash-based, possibly in secret, and has recorded past traffic.

### 4.1 Adversaries and faults

| Name | Capabilities |
| --- | --- |
| Network attacker | Reads, drops, replays and alters all traffic. Breaks public-key key agreement, public-key encryption and non-hash-based signatures, including on recorded traffic. Cannot break the MC1 primitives. |
| Rogue or breached centre | Knows everything that centre holds. May issue false tickets, lie about claims, withhold service and collude with the network attacker. |
| Rogue introducer | Knows every component it issues. May misreport how it delivered them. |
| State thief | Obtains the stored state of one device, site or centre at one moment |
| Curious site | Tries to link one device across sites |
| State rollback (a fault) | A device, site or centre resumes from older stored state after a crash, restore or failover |

Compromises need not happen at the same time. What an attacker learns at different times accumulates, so every secrecy statement below is about the whole history of a key, not one moment.

### 4.2 Trust profiles

Every pairing is made under exactly one profile, recorded permanently with it.

|  | Profile F, federated | Profile T, trusted intermediary |
| --- | --- | --- |
| Contributing centres | At least two, with different operators | Exactly one |
| Lying centres tolerated | One by default (section 9.5) | None. The centre is trusted. |
| Secrecy from the network attacker | Yes, per the pairing's assurance | Yes, per the pairing's assurance |
| Secrecy from one centre | Yes | **No.** See below. |
| Site authentication against one centre | Yes | **No** |

Under profile T, what the single centre can do depends on the mode:

| Centre behaviour | Hybrid mode | Symmetric-only mode |
| --- | --- | --- |
| Passive, recording traffic | Cannot read sessions, because the pair key also contains key-exchange output the centre never saw (section 7.4) | Can read everything |
| Active, intercepting connections | Can impersonate either side and read everything | The same |

Rules:

- A device MUST show which profile a pairing uses.
- There is no fallback. A first contact that cannot meet profile F fails. It does not continue under profile T.
- A pairing MAY be raised from T to F by a refresh (section 8.6). It MUST NOT move from F to T.
- A site signature at first contact does not change any entry in these tables. It binds the pairing to the site's logged identity and nothing more.
- If both centres of a two-centre pairing collude, profile F gives what profile T gives.

### 4.3 Modes

| Mode | When | Behaviour |
| --- | --- | --- |
| Hybrid | While policy lists at least one trusted key exchange | Fresh key-exchange output is mixed into pair keys, and Minicrypt runs inside ordinary TLS |
| Symmetric-only | When policy lists none, or the site and device choose it | Sessions rely on Minicrypt keys alone |

Hybrid mode is the default from first deployment.

### 4.4 Invariants

These replace the goals of Draft 0.1. Each is a property a formal model should check.

|  | Invariant |
| --- | --- |
| I1 Pair secrecy | A pair key is unknown to the adversary if at least one input to it stayed unknown to that adversary throughout its exposure history |
| I2 Peer authentication | A party accepts a pairing or session only with a peer that holds the same key, and a device accepts a pairing only for the site identity it has pinned |
| I3 Downgrade resistance | Neither endpoint accepts a weaker profile, fewer centres, a weaker suite or a lower assurance floor than its stored policy, unless its owner changes that policy |
| I4 Forward secrecy | Theft of current state does not expose exchanges completed before the bounds in section 13.3 |
| I5 Recovery | After a compromise, new secret input that is independently authenticated starts a key lineage the attacker cannot follow |
| I6 State safety | No key and nonce pair ever seals two different plaintexts, including across crashes, retries, concurrency and rollback. Where rollback defeats this, the damage is limited as stated in section 5.4. |
| I7 Assurance soundness | No assurance level exceeds what its recorded evidence supports, when at most the tolerated number of centres lie |
| I8 Identity continuity | A site's identity key, once pinned by a device, cannot change for that device without the device's owner acting |
| I9 Unlinkability | Protocol data does not let two sites decide that two pairings belong to one device, unless they collude with a centre |
| I10 Accountability | Every issued component is attributable, by a signature anyone can check, to the introducer that authorised it. This proves issuance, not delivery. |

### 4.5 Non-goals

- **Identity.** A pairing proves continuity with a device, not whose device it is.
- **Metadata privacy.** A centre learns which site a device pairs with and when it refreshes.
- **Proximity.** An optical scan does not prove two people were together, or that nobody else saw the code.
- **Secrecy from every contributing centre at once.**
- **Availability.** A centre or the network can deny service.
- **Recovery without new independent secret input.**

## 5. Conventions and primitives

Suite MC1 uses 256-bit symmetric keys, SHA-512, a misuse-resistant cipher and hash-based signatures. It does not claim a uniform 256-bit security level (5.6).

### 5.1 Notation

- `a || b` is concatenation.
- Integers are unsigned and big-endian: `u8`, `u16`, `u32`, `u64`.
- Times are `u64` seconds since 1970-01-01 UTC.
- A quoted label such as `"MC1 chain"` is always encoded as a one-byte length followed by its ASCII bytes.
- `x[0..n]` is the first n bytes of x. `rand(n)` is n bytes from a cryptographic random source.
- A transcript is always the exact bytes sent, including headers and length prefixes.

### 5.2 Functions

```
H(x)                    = SHA-512(x)                            64 bytes
MAC(k, x)               = HMAC-SHA-512(k, x)[0..32]             32 bytes
Extract(salt, ikm)      = HKDF-Extract with SHA-512             64 bytes
Expand(prk, info, L)    = HKDF-Expand with SHA-512              L bytes
KDF(salt, ikm, info, L) = Expand(Extract(salt, ikm), info, L)
Derive(k, info, L)      = KDF("", k, info, L)
Seal(k, n, aad, pt)     = AES-256-GCM-SIV encrypt, 12-byte nonce, 16-byte tag
Open(k, n, aad, ct)     = AES-256-GCM-SIV decrypt, or failure
Sign(sk, m)             = SLH-DSA, pure mode, context "MC1"
Verify(pk, sig, m)      = the matching verification
```

HKDF is defined in RFC 5869, AES-GCM-SIV in RFC 8452 and SLH-DSA in FIPS 205. Secret keys are 32 bytes unless stated. `Z12` below means twelve zero bytes.

### 5.3 The combiner

Every place where two or more secrets are merged uses one function:

```
Combine(ctx, [(tag_1, k_1), ... , (tag_n, k_n)]) =
    KDF( H(ctx),
         u8(n) || tag_1 || k_1 || ... || tag_n || k_n,
         "MC1 combine", 32 )

tag = kind u16 || id(16)        18 bytes
```

| `kind` | Input | `id` |
| --- | --- | --- |
| 1 | A chain key or site chain key | `account_id` or `site_id` |
| 2 | A device seed component | `enrol_id` |
| 3 | A site key component | `component_id` |
| 4 | A centre's contribution | `centre_id`, right-aligned in 16 bytes |
| 5 | Key-exchange exporter output | Zero |
| 6 | A pair key | `pairing_id` |
| 7 | A new pair root from a refresh | `pairing_id` |

- `n` MUST be between 1 and 8, and every `k` MUST be exactly 32 bytes.
- The order of inputs is fixed by each use. Contributions are in ascending `centre_id`.
- `ctx` is the full transcript of the exchange that calls for the combination.

**Claimed property.** The output is indistinguishable from random to anyone who lacks at least one input that is uniformly random, even if that party chose every other input. This treats HKDF-Extract as a randomness extractor over a source with 256 bits of min-entropy. It is a standard heuristic for HKDF and is not proved here.

Unlike the XOR construction of Draft 0.1, this does not need the inputs to be independent of one another, and each input is labelled with where it came from.

### 5.4 The cipher

AES-256-GCM-SIV is used for every sealed object.

- Most keys in this protocol seal exactly one message, with nonce `Z12`.
- If state rollback causes a key to seal a second, different message, an ordinary GCM would lose both secrecy and integrity. GCM-SIV reveals only whether the two messages were equal.
- This does not make rollback safe. It limits the damage while the fault is found.

| Limit | Value |
| --- | --- |
| Plaintext in one sealed-binding record | 16,384 bytes |
| Records per direction in one session | 2^24 |
| Session lifetime | 24 hours |
| Body of one centre exchange | 1 MiB |

The cipher is not key-committing. Section 13.4 explains why this draft does not add commitment.

### 5.5 Signatures

Every signed structure carries a `sig_alg` byte.

| `sig_alg` | Algorithm | Public key | Signature | Use in 0.2 |
| --- | --- | --- | --- | --- |
| 1 | SLH-DSA-SHA2-256s | 64 bytes | 29,792 bytes | All roles |
| 2 | SLH-DSA-SHA2-192s | 48 bytes | 16,224 bytes | Reserved |
| 3 | SLH-DSA-SHA2-128s | 32 bytes | 7,856 bytes | Reserved |

- Certificates are referenced by `cert_id` and fetched once, never sent inline with every message.
- A signer SHOULD verify its own signature before releasing it. Hash-based signers can leak key material when a computation is faulted.
- Whether operational keys can safely use a smaller parameter set is left to benchmarking and a stated strength policy.

### 5.6 Security bounds

| Property | Bound |
| --- | --- |
| Key search on a 32-byte key | 2^256 classical work, about 2^128 with a quantum search |
| Forging a sealed object | About 2^-128 per attempt for short messages, from the 16-byte tag |
| Forging a MAC tag | 2^-256 per attempt |
| Collision among random 16-byte identifiers | Expected after about 2^64 values. Issuers MUST reject duplicates. |
| Collision in the 32-byte log hash | About 2^128 work |
| Signature forgery | NIST category 5 for `sig_alg` 1 |

### 5.7 Algorithm agility

Every structure begins with a suite identifier, and every provenance record names the exact algorithms involved. That is all this draft promises. A future suite may need different structures. A protocol for moving keys to a new suite without exposing them to a broken one is not yet defined (section 14).

| Suite | Meaning |
| --- | --- |
| `0x0001` | MC1 |
| `0x00F0` | Reserved for a possible one-time-pad suite. Nothing else about it is specified. |

### 5.8 Key-exchange identifiers

These name the public-key exchange, if any, that protected a secret in transit. They are bit positions in the `kex_alts` field of section 9.3.

| Bit | Meaning |
| --- | --- |
| 0 | Classical elliptic-curve or finite-field exchange |
| 1 | Hybrid of classical and ML-KEM |
| 2 | ML-KEM alone |
| 3 | SSH with a classical exchange |
| 4 | SSH with a hybrid exchange |
| 15 | Unknown. Always treated as broken. |

### 5.9 Rules for all implementations

- **Store before send.** A party MUST durably store new state before sending any message that depends on it.
- **One writer.** Each account, site key and pairing MUST have a single authoritative writer at a time, even in a scaled deployment.
- **Atomic steps.** Where this draft lists steps as one transaction, either all take effect or none do.
- **Constant time.** Tags and keys MUST be compared in constant time.
- **Generic failures.** A failed check MUST NOT reveal which check failed, except where a section says otherwise.
- **Deletion.** A key this draft says to delete MUST be erased before the step completes.
- **Randomness.** Seeds MUST come from a hardware-seeded source.

## 6. Layer 1: symmetric association

Layer 1 gives each endpoint a secret, ordered channel to one centre, built from components delivered out of band. Everything in this layer involves exactly two parties.

### 6.1 Components and records

A component is 32 random bytes shared between an endpoint and one centre. Components are merged into the association's key with `Combine` and then deleted. For each component, both sides keep a permanent component record `R`.

| Field | Content |
| --- | --- |
| `enrol_id` | The component's identifier |
| `channel` | 1 direct from centre staff, 2 optical, 3 network, 4 transfer from the owner's previous device |
| `subtype` | For optical: 1 shown just in time, 2 held in an offline batch, 3 printed, 4 kiosk |
| `kex_bit` | For network: the key-exchange identifier from section 5.8 |
| `introducer_id`, `root_id` | Who issued it. Zero for network and transfer. |
| `issued_at` | When the centre received it |
| `verified` | Whether the device has checked the issuer's signature (6.3) |
| `activated_on` | The day of activation |

The record's canonical bytes are part of every transcript that uses the component. If the two sides disagree about it, they derive different keys.

### 6.2 Issuing components

An issuer commits to each seed `s` and signs the commitment:

```
C           = MAC(s, "MC1 commit" || centre_id || enrol_id)
IssueRecord = header || introducer_id || enrol_id || channel || subtype || expires_at
              || count || count * ( centre_id || C )
issue_sig   = Sign(introducer_sk, IssueRecord)
```

One `enrol_id` and one signature cover all centres. The issuer uploads the record, the signature and that centre's seed to each centre through its own centre channel.

| Mode | Lifetime | Where the seed waits | Default |
| --- | --- | --- | --- |
| Just in time | 10 minutes | In memory, until the code is closed | Yes |
| Offline batch, up to 50 | Up to 30 days | On the issuer's device | No. An explicit mode for places without connectivity. |
| Printed | Up to 30 days | On paper | No |

In the offline and printed modes the seeds exist outside the centre for the whole lifetime. A stolen issuer device or sheet exposes every unused one. The `subtype` records this, and policy MAY rate such components lower.

The centre MUST check the issuer's certificate and eligibility (section 10), the signature, the commitment, the expiry and the issuer's quota before storing the seed.

**Network components** need no issuer. A device asks a centre for one over TLS. Both sides record the key-exchange identifier they observed, and the centre MUST reject activation if they differ.

**Direct components** are issued in person by centre staff, who hold issuer certificates rooted at the centre itself.

The QR payload is:

```
QrPayload = header || flags || introducer_id || enrol_id
            || count || count * ( centre_id || s ) || check
check     = H(all preceding bytes)[0..4]
```

### 6.3 Checking the issuer

Before deleting `s`, a device computes `C`. It MUST then fetch the issue record, its signature and the certificate chain, and verify that the chain is valid and unrevoked and that the signed record contains its `enrol_id` and `C`.

Until this succeeds, `verified` is false and the component counts for nothing in assurance (section 9). It is still mixed into the key, which can only help.

A valid signature shows that the issuer authorised this component. It does not show who scanned it, that it was delivered in person, or that no copy was kept.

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
CK_0 = KDF(H(T), s, "MC1 chain", 32)
```

`claim` is the association's leg claim (section 9.3). Unlike Draft 0.1, `tag2` covers every field of the response.

- The centre MUST verify `tag1`, check that the entry is unused and unexpired, and check that the observed values match what the issuer declared. It MUST void an entry after three failed attempts.
- The device MUST verify `tag2` and check `R` against what it observed.
- Both delete `s` and `AK`.
- The account is pending until the device completes one centre-channel exchange. While pending, an identical request receives the identical response. A pending account is deleted after 24 hours.

### 6.5 The revocation secret

The device generates `r = rand(32)` itself and sends only `revoke_commit = H("MC1 revoke" || r)`. The app shows `account_id` and `r` once, for the user to keep offline.

- Presenting `account_id` and `r` to the centre, over any transport, closes the account.
- A device MAY replace the commitment at any time with a rotate request in the centre channel.
- Nobody who saw the first seed or the activation can compute `r`. Draft 0.1 derived it from the first chain key, which let an early observer close the account forever.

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

Both tags are keyed from the new seed. They prove, to each side, that the other holds the new seed and agrees on the account, the counter and the record. The centre applies the combination inside the exchange transaction. The device applies it after verifying the response.

**Recovery from passive exposure.** If an attacker has copied the chain key and only listens, adding a component it does not learn ends its access. This is the routine case, including after an algorithm break.

**Recovery from active compromise.** If the attacker is using the account, the genuine device's counter falls behind and its requests are rejected. Adding a component in the channel is then impossible, and would not be trustworthy if it were. The procedure is:

1. Activate a new account from fresh components (6.4). It inherits nothing.
2. Close the old account with the revocation secret (6.5).
3. Pair again with each site. The site's own sign-in links the new pairing to the user.

A device MUST treat repeated rejection of well-formed requests as a sign of cloning, tell the user, and offer this procedure.

### 6.7 Moving to a new device

1. For each centre, the old device picks an `enrol_id` and a transfer secret `t = rand(32)`, and sends both in a transfer request in its centre channel, with a flag saying whether to close the old account.
2. The centre stores `t` as a pending component with channel 4, linked internally to the old account. It expires after 10 minutes.
3. The old device shows a QR payload with the transfer flag set and one `t` per centre.
4. The new device activates as in 6.4 and receives a new account.
5. If closure was requested, the old account closes when the new one completes its first exchange.

Draft 0.1 sent the centre only a commitment to `t`, which made step 4 impossible.

The new account's assurance is computed through the old account's records, by reference, as they stood at the transfer. It is not a copied grade. Anyone who could read the old channel learned `t`, so a transfer never improves on its source.

Pairings and issuer keys are not transferred. All Minicrypt state MUST be excluded from backups.

### 6.8 The centre channel

A device and centre exchange strictly ordered request and response pairs.

```
K_req    = Derive(CK_n, "MC1 req", 32)
K_resp   = Derive(CK_n, "MC1 resp", 32)
CK_{n+1} = Derive(CK_n, "MC1 ratchet", 32)

head     = header || centre_id || account_id || n
Request  = head || Seal(K_req,  Z12, head, body)
Response = head || Seal(K_resp, Z12, head, body)
```

The header type differs between the two, so the associated data differs.

**Device states.**

| State | Stored | On crash |
| --- | --- | --- |
| Idle | `n`, `CK_n` | Nothing to do |
| Sent | `n`, `CK_n`, the exact request bytes | Resend the stored bytes |

| What the device receives | Action |
| --- | --- |
| A response that opens, with any status | The exchange is complete. Apply its effects, store `CK_{n+1}`, delete `CK_n` and the request. A refusal status is a final answer. |
| Nothing, an unauthenticated error, or a response that fails to open | No state change. Resend the identical bytes, or give up and stay in Sent. |

A device MUST NOT send two different requests with the same counter, and MUST run one exchange at a time per account.

**Centre transaction.** On a request with counter `m`, while holding `n`:

| Case | Action |
| --- | --- |
| `m = n`, and it opens | In one transaction: execute the request, seal the response, store `H(Request)`, the response, `CK_{n+1}` and `n+1`, delete `CK_n`. Send only after commit. |
| `m = n`, and it fails to open | Reject. No change. |
| `m = n-1`, and `H(Request)` matches | Resend the stored response |
| Otherwise | Reject. No change. |

- No two workers may process the same account at once.
- When an account is retired, its final response is kept for 24 hours for retries.
- A centre MUST NOT resume from stored state older than its latest commit. If that happens, every affected account MUST be treated as compromised and re-enrolled (6.6).

Request types are: ping, add component, issue components, ticket, relay a site component, transfer, rotate revocation commitment, retire and fetch.

### 6.9 Canonical service names

A site is identified by a service name, not a URL.

```
service_name = host [ ":" port ]
site_id      = H("MC1 site" || service_name)[0..16]
```

- `host` is in lower-case ASCII. Internationalised names MUST be converted to A-labels first. A trailing dot is removed.
- `port` is omitted when it is 443 and written in decimal otherwise.
- The scheme is always HTTPS and is not part of the name. Paths are never part of the name.
- Matching is exact. `www.example.com` and `example.com` are different services, and neither covers the other's subdomains.

| Input | Service name |
| --- | --- |
| `EXAMPLE.COM` | `example.com` |
| `example.com.` | `example.com` |
| `https://example.com/login` | `example.com` |
| `example.com:8443` | `example.com:8443` |
| `www.example.com` | `www.example.com` |

### 6.10 Site associations

A site's association with a centre is built like a device's, with three differences: components are relayed by an operator or sent over TLS, the key advances by the clock, and changes to it are numbered.

**Components.** The centre assigns each component a `component_id`. Activation follows 6.4, with the key:

```
AK = Derive(sk, "MC1 site activate" || centre_id || site_id || component_id, 32)
```

The record notes how the component reached the server: typed at a console, sent over SSH, or another network path, with the matching key-exchange identifier.

**Generations and epochs.** An epoch is one hour: `E = floor(time / 3600)`. A generation `g` counts changes to the key's lineage.

```
First component, g = 1:   SC at E_eff = KDF(H(T), sk, "MC1 site chain", 32)
Each epoch:               SC_{E+1}    = Derive(SC_E, "MC1 site epoch", 32)
Ticket key:               TK_E        = Derive(SC_E, "MC1 ticket" || g, 32)
Later component, g + 1:   SC at E_eff = Combine( T, [ (1, site_id, Derive(SC_{E_eff - 1}, "MC1 site epoch", 32)),
                                                      (3, component_id, sk) ] )
```

- The centre's activation response names `E_eff` and the new `g`. `E_eff` is the current epoch plus one for a first component, plus two for a later one.
- Both sides keep `sk` until `E_eff`, then delete it.
- A centre MUST refuse a new component while one is pending for that site.
- Every ticket carries `g` and `E`. A site that sees a `g` it does not expect MUST stop opening tickets from that centre and alert its operator.
- The site deletes `SC_E` on stepping forward, and deletes `TK_E` 900 seconds after epoch E ends. The centre deletes both when the epoch ends.
- All servers of a site MUST read `g`, `E` and `SC` from one authoritative store. A server restored from older state MUST re-read that store before opening any ticket.

The site's identity key, online key and domain validation belong to layer 5 (section 10).

## 7. Layer 2: federated introduction

Layer 2 turns a device's and a site's separate associations into one pair key root that both hold, under a trust policy neither side can be talked down from.

### 7.1 Trust policy

Each endpoint holds its own policy. Neither takes the other's word for it.

| Setting | Meaning |
| --- | --- |
| `profile` | F or T (section 4.2) |
| `min_centres` | Contributions required. At least 2 under profile F. |
| `tolerance` | How many contributing centres may be lying. 1 by default under F, 0 under T. |
| `min_assurance` | The lowest assurance level accepted (section 9.5) |
| `max_age` | How long an assurance evaluation stays valid before a refresh is required. 90 days by default. |

- **Device policy** is stored on the device and changes only when its owner changes it. The default is profile F when the device holds associations at two or more centres with different operators, and profile T otherwise.
- **Site policy** is a record signed by the site's identity key and published through layer 5. A device MUST take it from there. The site's own advertisement at `/.well-known/minicrypt/site` is a hint for discovery and is never trusted.
- **The effective policy** for a pairing is the stricter of the two in every setting. It is stored with the pairing.
- Two centres with the same operator in the manifest count as one contribution.

No fallback:

- If too few centres can be reached, first contact fails. The device MUST NOT continue with fewer, and MUST tell the user why.
- A failure response never says which ticket failed.
- A refresh MUST meet at least the policy stored with the pairing.

### 7.2 Site identity and pinning

A site has a long-term identity key and a short-lived online key certified by it (section 10). Before a device's first pairing with a service, it MUST:

1. Obtain the site's current record from every centre it will use, with layer 5 proofs, and check that all agree on the identity key.
2. In hybrid mode, also fetch the site's advertisement over certificate-authenticated TLS and check that it names the same identity key. This check does not depend on any centre.
3. Pin the identity key, and record which checks passed.

Afterwards:

- Every first contact and refresh for that service MUST verify against the pin.
- A different identity key blocks the pairing. Only the device's owner can accept a new key, and doing so deletes that site's existing pairings.
- A recovery entry or waiting period in a log is information for the owner. It does not authenticate a new key.

If step 2 is impossible, the identity rests on the centres' agreement alone. Under profile T that is one centre's word, and the app MUST say so.

### 7.3 Tickets

The device picks `bind = rand(32)` and sends each chosen centre a ticket request containing `site_id` and `bind`. The centre generates `k_c = rand(32)` and `ticket_id = rand(16)`:

```
K_tkt      = Derive(TK_E, "MC1 tkt" || ticket_id, 32)
TicketHead = header || centre_id || site_id || g || E || ticket_id
TicketBody = k_c || bind || device_claim || site_claim || policy_version || issued_at || expires_at
Ticket     = TicketHead || Seal(K_tkt, Z12, TicketHead, TicketBody)

TicketResponse = k_c || Ticket || device_claim || site_claim || policy_version || site_state
```

- `device_claim` and `site_claim` are the leg claims of section 9.3, as that centre evaluates them now. Both ends see the same bytes.
- `expires_at` is `issued_at` plus 600 seconds.
- `site_state` is the site's current record with its layer 5 proof.
- The centre deletes `k_c` once the response is sealed, and keeps no record linking the account to the site.

### 7.4 The pair root

```
ctx_pair = "MC1 pair" || site_id || bind || profile || mode || identity_hash
           || count || centre_ids in ascending order || exporter_flag || kex_bit

K_0 = Combine( ctx_pair, [ (4, centre_id, k_c) for each centre, ascending
                           (5, 0, X)           if exporter_flag is set ] )

K_fc_req = Derive(K_0, "MC1 fc req", 32)
K_fc_rsp = Derive(K_0, "MC1 fc resp", 32)
PK_0     = Derive(K_0, "MC1 pair chain" || pairing_id || H(AR), 32)
```

`identity_hash` is `H` of the pinned identity key. `AR` is the assurance record of section 9.4. Because `PK_0` depends on it, two sides that disagree about how the pairing was made cannot open a session.

**The exporter input.** In hybrid mode, when first contact travels over certificate-authenticated TLS 1.3:

```
X = TLS-Exporter("EXPORTER-minicrypt-fc", site_id || bind, 32)
```

- A site's signed policy states whether it can supply `X`. It can only do so if TLS ends in the same trust boundary as its Minicrypt code, which is not the case behind many content-delivery networks.
- When the site supports it and the mode is hybrid, the device MUST set `exporter_flag` and include `X`.
- With `X` included, no centre knows `K_0` unless it also defeats that TLS connection. This is what gives profile T its one protection against a passive centre.

Both sides delete every `k_c`, `X` and `K_0` once `PK_0` is stored.

### 7.5 First contact

```
FcHead       = header || site_id || bind || profile || mode || exporter_flag || kex_bit
               || count || count * Ticket || device_nonce
FirstContact = FcHead || Seal(K_fc_req, Z12, FcHead, device_policy || refresh_of)
```

`refresh_of` is zero for a new pairing.

**The site processes a first contact as one transaction:**

1. If `H(FirstContact)` is in its response store, return the stored response and stop.
2. Check `site_id`, the profile, and that the tickets come from enough distinct operators.
3. For each ticket: check `g` and `E`, derive `K_tkt`, open it, and check `bind` and the times, allowing 300 seconds of clock difference.
4. Reserve every `(centre_id, ticket_id)` pair in the replay store. If any is already present, fail and reserve none.
5. Derive `K_0`, including `X` if flagged, and open the sealed part.
6. Evaluate assurance (section 9.5) against the effective policy.
7. Choose `pairing_id = rand(16)`, build `AR`, derive `PK_0`, and store the pairing as pending.
8. Build and sign the response, and store it under `H(FirstContact)`.

Replay entries and stored responses MUST be kept until 600 seconds after the latest ticket expiry, and MUST survive restarts and be shared by all servers.

```
FcRespHead = header || pairing_id || site_nonce || H(FirstContact) || cert_id
FcResponse = FcRespHead || Seal(K_fc_rsp, Z12, FcRespHead, AR)
             || sig_alg || Sign(online_sk, "MC1 fc sig" || FcRespHead || H(AR))
```

- The site signs every first-contact response. It SHOULD sign only after step 6, so that only requests backed by valid tickets cost a signature.
- The response is about 30 KB. The online key certificate is fetched separately by `cert_id` and cached, which costs another 30 KB once.
- A retry of the same request returns the same bytes. The site never seals a second, different response under `K_fc_rsp`.

**The device then:**

1. Verifies the certificate against the pinned identity key, and the signature against the certificate.
2. Opens the sealed part and checks that `AR` is byte-for-byte what it computes itself.
3. Derives `PK_0` and stores the pairing as pending.
4. Opens a session (section 8). The pairing becomes active on each side when that side first verifies a session record from the other.

If any check fails, the device stops and discards the pairing. A site deletes a pairing still pending after 24 hours.

### 7.6 Pairing identifiers and linking

- Every first contact that is not a refresh creates a new `pairing_id`. The device sends nothing stable that could tie it to an earlier pairing.
- A new pairing carries no user identity. A site links it to an account only through its own sign-in performed inside that pairing's channel, or through approval sent inside an already linked pairing's channel.
- A site MUST NOT link, merge or replace pairings on the strength of any identifier a client supplies.

Draft 0.1 had a stable per-site alias. It is removed: it was unauthenticated, a centre that knew the pair key could learn it, and it did nothing that sign-in does not do better.

### 7.7 Failure cases

| Case | Outcome |
| --- | --- |
| Too few centres reachable | First contact fails. No downgrade. |
| A ticket is invalid, expired or replayed | Generic failure. The device may request fresh tickets. |
| The response is lost | The device resends identical bytes and receives the stored response |
| The two sides compute different assurance records | The device stops at step 2, or the first session fails. The pending pairing expires. |
| The identity key differs from the pin | Blocked until the owner decides |
| The site names a generation the centre does not use | The site stops opening that centre's tickets and alerts its operator |

## 8. Layer 3: the pair channel

Layer 3 takes a pair key and provides sessions, a key that moves forward, and a way to mix in new secret input. Centres play no part in it.

### 8.1 State

| Side | Stored per pairing |
| --- | --- |
| Device | `pairing_id`, `site_id`, generation `i`, `PK_i`, at most one pending `PK_{i+1}`, the assurance history, the effective policy, the time of the last confirmed advance |
| Site | `pairing_id`, generation `i`, exactly one `PK_i`, status (pending, active or closed), the assurance history |

The site never holds two pair keys for one pairing.

### 8.2 Sessions

Sessions do not move the pair key. Any number may run at once under the same `PK_i`, each with its own keys.

```
sid_i = Derive(PK_i, "MC1 session id", 16)

Device -> Site   SessionOpen   = header || sid_i || device_nonce
Site -> Device   SessionAccept = header || site_nonce || MAC(K_acc, "MC1 accept" || SessionOpen || site_nonce)

S = Combine( SessionOpen || site_nonce, [ (6, pairing_id, PK_i)
                                          (5, 0, X_s)   in hybrid mode, if the site supplies exporters ] )

K_acc = Derive(S, "MC1 accept key", 32)
K_d2s = Derive(S, "MC1 d2s", 32)
K_s2d = Derive(S, "MC1 s2d", 32)

RecordHead = header || sid_i || seq
Record     = RecordHead || Seal(K_dir, 0x00000000 || seq, RecordHead, type || payload)
```

- `X_s` is the exporter of the TLS connection that carries the session, with label `EXPORTER-minicrypt-session` and context `sid_i`.
- `seq` is a `u64` starting at 0 in each direction. A receiver MUST reject any record that is not the next in sequence.
- A session ends at the limits in section 5.4, and both sides then delete `S` and its keys.
- A site accepts a `SessionOpen` only for the `sid` of its current generation.
- `sid_i` is the same for every session between two advances. An observer who can see it can link those sessions. In hybrid mode it travels inside TLS.

| Record `type` | Meaning |
| --- | --- |
| 0 | Application data |
| 1 | Advance |
| 2 | Advance acknowledged |
| 3 | Advance refused |
| 4 | Refresh request, carrying a first-contact message |
| 5 | Refresh response |
| 6 | Close |

### 8.3 The advance step

The pair key moves forward only through an explicit advance inside a session.

```
PK_{i+1} = Derive(S, "MC1 advance" || pairing_id || u64(i+1), 32)
```

1. The device computes `PK_{i+1}`, stores it as pending, then sends an advance record naming base generation `i`.
2. The site, in one transaction, checks that its stored generation is `i`. If so it stores generation `i+1` and `PK_{i+1}`, deletes `PK_i`, and replies that the advance is acknowledged. If not, it changes nothing and replies with a refusal naming its generation.
3. On the acknowledgement, the device deletes `PK_i` and makes the pending key current.

Rules:

- A device MUST have at most one advance outstanding per pairing.
- A device MUST advance as the first act of the first session after pairing, so that `PK_0` is replaced at once.
- A device MUST advance before sending application data if its last confirmed advance is more than one hour old.
- Sessions already open under `PK_i` continue with their own keys until they end. New sessions use `sid_{i+1}`.

The site's check-and-store is a compare-and-swap on the generation. Two advances from the same base cannot both succeed.

Because `S` contains fresh nonces from both sides, and exporter output in hybrid mode, `PK_{i+1}` is not computable from `PK_i` alone by someone who was absent from the session's TLS connection.

### 8.4 The two-generation state machine

Only the device ever holds two generations, and only while an advance is unconfirmed.

| Device state | Holds | Opens its next session with |
| --- | --- | --- |
| Stable | `PK_i` | `sid_i` |
| Advancing | `PK_i` and pending `PK_{i+1}` | `sid_{i+1}` first, then `sid_i` if that is not accepted |

| Event, while advancing | Device action |
| --- | --- |
| Acknowledgement received in the session | Delete `PK_i`. Become stable at `i+1`. |
| A session opened with `sid_{i+1}` is accepted with a valid MAC | The site committed. Delete `PK_i`. Become stable at `i+1`. |
| A session opened with `sid_i` is accepted with a valid MAC | The site did not commit. Keep the old pending key, compute a new one from this session, and send a new advance. Replace the pending key only when an acknowledgement arrives. |
| No session is accepted | Keep both keys. Try again later. |

Invariants:

- The device deletes a key only on a message authenticated under session keys.
- The site's generation only increases.
- An unauthenticated failure never changes state on either side.

A site restored from an older backup may hold a generation the device has moved past. The device's sessions are then refused and the pairing is dead. The safe outcome is to pair again. A site MUST NOT try to resynchronise.

### 8.5 Bindings

**Sealed binding. Mandatory.** Sections 8.2 to 8.4 as written. In hybrid mode it is carried inside ordinary HTTPS. How records map onto HTTP requests is left to an integration profile.

**TLS binding. Optional.** The pair key is imported into TLS 1.3 as an external pre-shared key, following RFC 9258:

```
epsk              = Derive(PK_i, "MC1 tls psk", 32)
external identity = header || sid_i
context           = site_id
S                 = TLS-Exporter("EXPORTER-minicrypt-session", pairing_id, 32)
```

| Mode | TLS key exchange mode |
| --- | --- |
| Hybrid | `psk_dhe_ke` with a hybrid group |
| Symmetric-only | `psk_ke` |

- The cipher suite MUST be `TLS_AES_256_GCM_SHA384`, with SHA-384 as the import target.
- Early data and resumption tickets MUST NOT be used.
- TLS provides the record layer. Advance and refresh messages are sent as framed control messages with the types of 8.2, and `S` above takes the place of the sealed binding's session secret in 8.3.
- The site commits an advance on the advance message, exactly as in the sealed binding, not on the TLS handshake.

RFC 9973, published in July 2026, allows a certificate and an external pre-shared key in one TLS 1.3 handshake. It may suit hybrid mode. This draft has not examined it.

Many platform TLS libraries do not accept external pre-shared keys for TLS 1.3 (section 2.2). An implementation that uses this binding will probably need to ship its own TLS library.

### 8.6 Refresh

A refresh mixes a newly introduced root into an existing pairing. It is a first contact (section 7) sent inside a session, with `refresh_of` set to the `pairing_id`.

```
R'       = Derive(K_0', "MC1 refresh root", 32)
PK_{i+1} = Combine( "MC1 refresh" || pairing_id || u64(i+1) || H(FirstContact') || H(AR'),
                    [ (6, pairing_id, PK_i), (7, pairing_id, R') ] )
```

- The device computes `AR'` and the pending key before sending, exactly as for an advance.
- The site runs the first-contact transaction, appends `AR'` to the pairing's assurance history, and commits generation `i+1` in the same transaction. Its refresh response is the acknowledgement.
- The state machine of 8.4 applies unchanged.

A refresh is required when the assurance evaluation is older than `max_age`. It is also how a pairing gains from improved associations, moves from profile T to F, or recovers from suspected passive exposure. It MUST meet the stored policy.

The new key is secret if either the old pair key or the new root is. Each centre involved learns that the device has contacted that site again.

### 8.7 Channel binding

```
cb = Derive(S, "MC1 channel binding", 32)
```

Both ends of a session can compute `cb`, and nobody else can. A site's sign-in SHOULD sign or MAC it, so that a sign-in cannot be relayed into another channel.

### 8.8 Ending a pairing

- A site MAY delete a pairing unused for 400 days.
- A device deletes a pairing when its owner removes the site.
- After a breach of its servers, a site MUST delete every pairing (section 13.5).

## 9. Layer 4: provenance and assurance

Layer 4 answers one question about any key: what would have to fail for an attacker to know it? The letter grades of Draft 0.1 become a display of that answer, not the model.

### 9.1 The model

- A key has one or more **sources**. It is secret if at least one source is secret, because every merge uses `Combine`.
- A source has **conditions**. It is secret only if all of them hold.

| Condition type | Example |
| --- | --- |
| Algorithm | The hybrid key exchange that carried this component is unbroken |
| Party | Centre 2 did not disclose this contribution. The issuer kept no copy. |
| Delivery | Nobody else captured the QR code |
| Earlier key | The issuer's own association was secret when it uploaded this component |

Conditions on earlier keys make this a graph. A centre holds the graph for its own accounts and can re-evaluate it when a fact changes: an algorithm is declared broken, an issuer is revoked from a given time, a transfer's source is found to have been exposed.

This draft specifies the part of the model that two endpoints must agree on: leg claims (9.3), the pairing record (9.4) and evaluation (9.5). Richer outputs, such as the smallest set of failures that would expose a key, are deferred (9.7).

### 9.2 What a record establishes

Records describe what was observed. They never assert that a delivery was secure.

| Record says | It establishes | It does not establish |
| --- | --- | --- |
| Optical, just in time, verified | An issuer signed for this component, and it was activated within 10 minutes through a camera | That the two people were together, or that nobody else saw the code |
| Optical, offline or printed, verified | The same, with the seed held outside the centre for up to 30 days | That the stored copy was not read in that time |
| Direct | Centre staff issued it | Anything about the staff device |
| Network, with a key-exchange identifier | It crossed a connection protected by that exchange | That the connection was not recorded |
| Transfer | It came from a named earlier account | Anything better than that account's own history |

### 9.3 Leg claims

A leg is one association: a device's or a site's, at one centre. A leg claim is the centre's 8-byte summary of it.

```
LegClaim = level u8 || lineages u8 || kex_alts u16 || policy_version u32
```

| `level` | Device leg | Site leg |
| --- | --- | --- |
| 3 | A direct component, or two verified optical components with different issuers and different roots | A component relayed at a console by an operator whose own leg is level 3 |
| 2 | One verified optical component | A component relayed at a console by an operator whose own leg is level 2 |
| 1 | Network components only | A TLS component, or one relayed over SSH or another network path |
| 0 | Nothing that currently counts | Nothing that currently counts |

- `kex_alts` matters at level 1. It is the set of key-exchange identifiers such that the leg has a component depending on that exchange alone. The leg survives while any one of them is unbroken.
- `lineages` is the number of disjoint verified physical lineages. It is informational.
- Transfers are resolved through their source before the level is computed.

**Re-evaluating a claim** under a policy table `P`:

```
eval(claim, P) = claim.level                      if claim.level >= 2
               = 1   if claim.level = 1 and kex_alts shares a bit with trusted(P)
               = 0   otherwise
```

A device knows its own components. It MUST reject a `device_claim` higher than its own records support. It cannot check a `site_claim`, which is why evaluation tolerates lying centres.

### 9.4 The pairing assurance record

Both ends build the same record at first contact and at every refresh, and keep all of them for the life of the pairing.

```
AR = header || pairing_id || suite || profile || mode || tolerance
     || identity_hash || established_at
     || exporter_flag || kex_bit
     || count || count * ( centre_id || g || E || device_claim || site_claim )
```

- `established_at` is the earliest `issued_at` among the tickets.
- Each side builds `AR` from what it received: the device from its ticket responses, the site from the tickets. `PK_0` depends on `H(AR)`, so any disagreement stops the pairing (section 7.4).
- The record reveals nothing about which issuers or components lie behind a claim.

### 9.5 Evaluation

For one record, under the current policy `P` and tolerance `f`:

```
v_c       = min( eval(device_claim_c, P), eval(site_claim_c, P) )     for each centre c
            0 if P lists centre c as compromised at established_at
v_x       = 1 if exporter_flag is set and kex_bit is trusted in P, else 0
A_centres = the (f+1)-th largest v_c, or 0 if there are fewer than f+1
A(record) = max( A_centres, v_x )
```

For a pairing:

```
A(pairing) = max of A(record) over records younger than max_age
```

| `A` | Meaning | Shown as |
| --- | --- | --- |
| 3 | Independent physical sources on both legs | A |
| 2 | A physical source on both legs | B |
| 1 | Depends on a key exchange that policy still trusts | C |
| 0 | Nothing currently supports secrecy from the network | D |

Why the (f+1)-th largest: a lying centre can claim any level, and it knows its own contribution. With `f` such centres, the best `f` values may be worthless, so the next one is the first that can be relied on. Under profile F with two centres and `f = 1`, this is the lower of the two. Under profile T, `f = 0` and the single centre is taken at its word.

Rules:

- Each endpoint re-evaluates every pairing whenever it learns of a new policy version.
- A record older than `max_age` counts for nothing. The pairing must be refreshed (section 8.6) to regain a level.
- If `A(pairing)` is below the stored `min_assurance`, a site MUST treat the pairing as unprotected, and a device MUST warn before sending anything sensitive.
- The policy table carries, besides the status of each key-exchange identifier, any intervals during which a centre is declared compromised.

**What this does and does not solve.** An algorithm break is handled at once by both ends, with no centre involved, because each record names its algorithm dependencies. A revoked issuer or a newly discovered exposure on one leg is not visible to the other end until the next refresh. Expiry bounds how long that blindness can last.

### 9.6 What the app shows

The app MUST show, for each pairing, its profile, its level with a one-line reason, and when its assurance expires. For each association it SHOULD show what would raise the level.

### 9.7 Deferred

- A fuller evidence model: how well each condition is supported, and verified independence between roots and between operators.
- Computing the smallest set of failures that would expose a key.
- Interactive confirmation of optical scans.
- A way for sites to learn of leg changes between refreshes without centres tracking pairings.
- Rules for which issuers are eligible, beyond the requirement that an issuer's own leg is level 3.

## 10. Layer 5: transparency and governance

Layer 5 must tell any party the current, authenticated state of centres, sites, issuers and policy. This draft states what that layer must provide and defers its protocols to a later draft.

### 10.1 What the other layers need from it

| Query | Answer, with proof |
| --- | --- |
| Current record for a service name | Identity key, valid online key certificates, signed site policy, status |
| Current status of an issuer certificate | Valid, expired, or revoked from a stated time |
| Current policy table | Status of each key-exchange identifier, and any centre compromise intervals |
| Current manifest | The recognised centres, their operators and their keys |

Each answer must be provably the latest state as of a recent checkpoint, not merely a record that once existed.

### 10.2 Requirements on the mechanism

- **History and state.** An append-only log records every change. A verifiable map, bound to a log checkpoint, gives the current state for each key. Independent monitors check that the map follows from the log.
- **Witnesses.** A checkpoint counts only if countersigned by a quorum of independent witnesses. This is REQUIRED under profile F.
- **Freshness.** A party MUST NOT act on a checkpoint more than 24 hours old.
- **Monotonic memory.** Each device and site stores the latest checkpoint it accepted, and rejects anything older or inconsistent.
- **Equivocation.** Two valid checkpoints that conflict are proof of misbehaviour. A party that sees them MUST stop using that centre.
- **Honest labelling.** A log run by one centre without witnesses MUST NOT be described as detecting a centre that shows different views to different users.

### 10.3 Site registration

- A site registers a canonical service name (section 6.9), an identity key, and a signed policy.
- The identity key certifies online keys valid for at most 90 days.
- Domain validation uses a proof bound to the identity key, published in DNS or over HTTPS. It is suspended after a declared break (section 11).
- Every later change is signed by the identity key.
- Replacing a lost identity key requires fresh validation, two operators and a visible waiting period. Devices that pinned the old key are not bound by any of this (section 7.2).

### 10.4 Issuers

- Issuer certificates form a tree at most four levels deep, rooted at issuers seeded directly by a centre. Centre staff hold certificates rooted at the centre itself.
- An issuer's own leg MUST be level 3 at every centre it uploads to.
- **Quotas are cumulative.** A quota granted to a child is deducted from the parent's remaining quota. Reissuing a certificate does not reset what was used. Each centre accounts separately.
- A revocation names an effective time and may cover a whole subtree. Components issued after that time count for nothing.

### 10.5 Governance

- **Separate keys.** Decisions about membership and policy are signed by offline governance keys, not by the online keys that sign log checkpoints.
- **No conflicting votes.** A governance key MUST NOT sign two manifests with the same version number. Manifest versions only increase.
- **Going from one centre to two.** A second centre admitted by the first alone is not evidence of independence. That step needs outside witnesses and a published statement of who operates each centre.
- **Rotation after compromise.** A compromised log key is replaced under governance keys. A signature by the old key is not sufficient.
- **Removal and compromise are different.** Removal stops future use of a centre. A declared compromise also adds an interval to the policy table, which lowers the assurance of pairings that relied on that centre (section 9.5).

### 10.6 Until this layer is specified

Sections 6, 9.1, 9.2 and 13 of Draft 0.1 remain the provisional description of certificates, site registration and the log. Where they conflict with the requirements above, the requirements win. No deployment should rely on profile F until witnessed checkpoints exist.

## 11. Break preparedness

Minicrypt can keep keys secret after public-key cryptography fails. It cannot, alone, keep the software and infrastructure around those keys trustworthy. What survives a break is what was put in place before it.

### 11.1 A declared break

A break is declared when the policy table marks a key-exchange identifier as broken. The severe case is when it marks all of them, or when conventional signatures can no longer be trusted. The rest of this section concerns the severe case.

### 11.2 What must already be in place

| Item | Why |
| --- | --- |
| A hash-based verification key pinned inside the app, used to check its own updates and configuration | Platform code signing may become forgeable |
| The manifest and governance keys, pinned | New ones cannot be authenticated afterwards by conventional means |
| A pinned identity key for each site the user relies on | Domain validation and web certificates stop being evidence |
| At least one verified physical component in every association that matters | Network components become worthless |
| Site key components entered at a console | Components relayed over SSH become worthless |
| A way for operators to reach their servers that does not rest on public-key login alone | Otherwise a site cannot be administered safely |
| Layer 5 checkpoints signed with hash-based signatures and reachable over plain transport | The log must stay verifiable without TLS |

### 11.3 What is suspended on a declared break

- **Enrolment of new sites by domain validation.** It resumes only with a method that does not rest on DNS or web certificates, such as validation in person by an issuer. That method is not yet designed.
- **Network components**, for devices and sites.
- **Counting exporter inputs.** They evaluate to zero from the moment of the declaration, including in existing records.
- **First pinning of a site identity** on the strength of a TLS check.

### 11.4 What continues

- Existing pairings whose assurance is level 2 or 3.
- New first contacts between legs at level 2 or 3, for sites whose identity is already pinned.
- Refreshes, in-person issuing of components, and device transfers.
- Sessions in symmetric-only mode.

### 11.5 What remains outside the protocol

| Dependency | Risk in a break | Position of this draft |
| --- | --- | --- |
| Operating system and hardware trust | Forged system updates | Out of scope. No overlay can fix a replaced operating system. |
| App distribution | Forged releases | Mitigated by the pinned update key, if the platform lets the app enforce it |
| DNS and routing | Traffic redirected | Affects availability, not secrecy, once identities are pinned |
| Cloud control planes and remote access | Servers taken over | Out of scope. Sites must plan for it. |
| Time sources | Epochs and expiries manipulated | Partly mitigated by skew limits. Needs further work. |
| Backups | Archived secrets exposed | Minicrypt state is excluded from backups by rule |

A device or server whose software can be replaced by an attacker has no secrets, whatever protocol it runs. Deploying before a break exists to make sure the trust roots above are already in place.

## 12. Wire formats

This section gives byte layouts for layers 1 to 3 and is authoritative where an earlier section summarises. Layer 5 structures are not defined in this draft.

### 12.1 Encoding rules

- Fields appear in the order listed, with no padding or alignment.
- `name(n)` is exactly n bytes. `u8`, `u16`, `u32`, `u64` are big-endian.
- `bytes<uN>` is a length of type `uN`, then that many bytes. Each use states a maximum, and a receiver MUST reject anything longer.
- `count * { ... }` repeats the group `count` times.
- Associated data and transcripts cover the exact bytes sent, length prefixes included.
- A receiver MUST reject trailing bytes, unknown types, non-zero reserved bits and out-of-range values.

| Field | Values |
| --- | --- |
| `profile` | 1 federated, 2 trusted intermediary |
| `mode` | 1 hybrid, 2 symmetric-only |
| `channel` | 1 direct, 2 optical, 3 network, 4 transfer |
| `level` | 0 to 3 (section 9.3) |
| `kex_bit` | A bit number from section 5.8, or 255 for none |
| `sig_alg` | Section 5.5 |

### 12.2 Header and types

```
header = "MC"(2) || version u8 (=2) || suite u16 || type u8           6 bytes
```

| Type | Structure | Type | Structure |
| --- | --- | --- | --- |
| 0x01 | QrPayload | 0x20 | Ticket |
| 0x02 | IssueRecord | 0x21 | FirstContact |
| 0x03 | ActivateRequest | 0x22 | FirstContactResponse |
| 0x04 | ActivateResponse | 0x23 | AssuranceRecord |
| 0x05 | ComponentRecord | 0x30 | SessionOpen |
| 0x06 | SiteActivateRequest | 0x31 | SessionAccept |
| 0x07 | SiteActivateResponse | 0x32 | Record |
| 0x08 | SiteComponentRecord | 0x33 | PskIdentity |
| 0x10 | ExchangeRequest |  |  |
| 0x11 | ExchangeResponse |  |  |

### 12.3 Records and claims

```
ComponentRecord (R) =                                               70 bytes
    header(6) || enrol_id(16)
    || channel u8 || subtype u8 || kex_bit u8 || reserved u8 (=0)
    || introducer_id(16) || root_id(16)
    || issued_at u64 || activated_on u32        days since 1970-01-01

SiteComponentRecord =                                               64 bytes
    header(6) || component_id(16) || site_id(16)
    || path u8 || hop u8 || kex_bit u8 || operator_level u8
    || issued_at u64 || g u32 || E_eff u32 || reserved(6) (=0)

LegClaim = level u8 || lineages u8 || kex_alts u16 || policy_version u32      8 bytes
```

`path` is 1 for TLS and 2 for operator relay. `hop` is 1 console, 2 SSH, 3 other. The `verified` flag of section 6.1 is local to the device and is not part of `R`.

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

One `IssueRecord` may cover up to 50 entries, so that an offline batch needs one signature. A just-in-time issue has `n` equal to 1.

### 12.5 Activation

```
ActivateRequest =                                                  123 bytes
    header(6) || centre_id u16 || enrol_id(16) || device_nonce(32)
    || observed_channel u8 || observed_subtype u8 || observed_kex u8
    || revoke_commit(32) || tag1(32)

ActivateResponse =                                                 164 bytes
    header(6) || account_id(16) || centre_nonce(32)
    || R(70) || claim(8) || tag2(32)

SiteActivateRequest =
    header(6) || centre_id u16 || site_id(16) || component_id(16) || site_nonce(32)
    || observed_path u8 || observed_hop u8 || observed_kex u8 || tag1(32)

SiteActivateResponse =
    header(6) || centre_nonce(32) || SiteComponentRecord(64) || claim(8) || tag2(32)
```

`revoke_commit` is the first 32 bytes of the hash given in section 6.5.

### 12.6 Centre channel

```
ExchangeRequest  = header(6) || centre_id u16 || account_id(16) || n u64
                   || sealed bytes<u32>            at most 1 MiB + 16
ExchangeResponse = the same layout with type 0x11

request_body  = req_type u8 || payload bytes<u32> || zero padding to a multiple of 256
response_body = status u8 || claim(8)
                || count u8 || count * { notice u8 || data bytes<u16> }
                || payload bytes<u32> || zero padding to a multiple of 256
```

| `req_type` | Request payload | Response payload |
| --- | --- | --- |
| 0 Ping | Empty | Empty |
| 1 Add component | `enrol_id(16)`, `device_nonce(32)`, three observed bytes, `tag1(32)` | `centre_nonce(32)`, `R(70)`, `claim(8)`, `tag2(32)` |
| 2 Issue | `IssueRecord bytes<u32>`, `issue_sig bytes<u16>`, then `n` seeds of 32 bytes | `accepted u8` |
| 3 Ticket | `site_id(16)`, `bind(32)` | `k_c(32)`, `Ticket(164)`, `device_claim(8)`, `site_claim(8)`, `policy_version u32`, `site_state bytes<u32>` |
| 4 Relay site component | `site_id(16)` | `component_id(16)`, `sk(32)` |
| 5 Transfer | `enrol_id(16)`, `t(32)`, `close_old u8` | Empty |
| 6 Rotate revocation | `revoke_commit(32)` | Empty |
| 7 Retire | Empty | Empty |
| 8 Fetch | `kind u8`, `key bytes<u16>` of at most 64 | `data bytes<u32>` |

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
TicketBody = k_c(32) || bind(32) || device_claim(8) || site_claim(8)
             || policy_version u32 || issued_at u64 || expires_at u64                         100
Ticket     = TicketHead || sealed TicketBody                                                  164

FcHead =
    header(6) || site_id(16) || bind(32)
    || profile u8 || mode u8 || exporter_flag u8 || kex_bit u8
    || count u8 (1..4) || count * Ticket(164) || device_nonce(32)

FirstContact = FcHead || sealed(                                                  38 sealed
    profile u8 || min_centres u8 || tolerance u8 || min_assurance u8 || max_age_days u16
    || refresh_of(16) )

FcRespHead = header(6) || pairing_id(16) || site_nonce(32) || fc_hash(64) || cert_id(16)      134

FirstContactResponse =
    FcRespHead || sealed_AR bytes<u16> || sig_alg u8 || signature

AssuranceRecord (AR) =                                             70 + 26 * count bytes
    header(6) || pairing_id(16) || suite u16
    || profile u8 || mode u8 || tolerance u8
    || identity_hash(32) || established_at u64
    || exporter_flag u8 || kex_bit u8
    || count u8 || count * { centre_id u16 || g u32 || E u32 || device_claim(8) || site_claim(8) }
```

`identity_hash` is the first 32 bytes of `H` over the identity public key. The same 32 bytes are used in `ctx_pair`.

### 12.8 Pair channel

```
SessionOpen   = header(6) || sid(16) || device_nonce(32)
SessionAccept = header(6) || site_nonce(32) || tag(32)
Record        = header(6) || sid(16) || seq u64 || sealed bytes<u16>      at most 16,401
PskIdentity   = header(6) || sid(16)

sealed record content = type u8 || payload
```

| `type` | Payload |
| --- | --- |
| 0 Application data | Up to 16,384 bytes |
| 1 Advance | `base u64` |
| 2 Advance acknowledged | `generation u64` |
| 3 Advance refused | `generation u64` |
| 4 Refresh request | A `FirstContact`, split across records if needed |
| 5 Refresh response | A `FirstContactResponse`, split across records |
| 6 Close | Empty |

### 12.9 Labels

Each label is encoded with a one-byte length prefix wherever it is used.

```
MC1 combine        MC1 commit          MC1 activate       MC1 site activate
MC1 act1           MC1 act2            MC1 add            MC1 add1
MC1 add2           MC1 chain           MC1 revoke         MC1 req
MC1 resp           MC1 ratchet         MC1 site chain     MC1 site epoch
MC1 ticket         MC1 tkt             MC1 pair           MC1 pair chain
MC1 fc req         MC1 fc resp         MC1 fc sig         MC1 session id
MC1 accept         MC1 accept key      MC1 d2s            MC1 s2d
MC1 advance        MC1 refresh         MC1 refresh root   MC1 tls psk
MC1 channel binding                    MC1 site           MC1 introducer

TLS exporter labels:   EXPORTER-minicrypt-fc     EXPORTER-minicrypt-session
```

### 12.10 Not yet specified

- Layer 5 structures: certificates, site records, policy tables, manifests, checkpoints and proofs.
- Messages for operator approval and identity-key changes.
- How sealed-binding records map onto HTTP.
- Test vectors. None exist. They will come from a reference implementation.

## 13. Security arguments and bounds

The arguments here are informal. Nothing in this draft is proved, and three mechanisms are new since the review: the combiner, the advance step and the assurance arithmetic.

### 13.1 Assumptions

|  | Assumption |
| --- | --- |
| A1 | HMAC-SHA-512 is a pseudorandom function, and HKDF-Extract is a good randomness extractor for inputs with 256 bits of min-entropy |
| A2 | AES-256-GCM-SIV is a secure authenticated cipher. If one key and nonce seal two messages, only their equality is revealed. |
| A3 | SLH-DSA signatures cannot be forged |
| A4 | SHA-512 is collision resistant |
| A5 | Random sources are unpredictable |
| A6 | Deleted keys are unrecoverable |
| A7 | Storage commits are atomic, and state is not rolled back. Where A7 fails, A2 limits the damage and the affected keys are treated as compromised. |

No assumption concerns public-key key agreement or encryption. A3 is a public-key assumption that reduces to hash functions.

### 13.2 Arguments by invariant

**I1, pair secrecy.** `K_0` comes from `Combine` over the contributions and, in hybrid mode, the exporter. By A1 it is unknown to anyone lacking one uniformly random input. A contribution stays unknown to a party that is not centre c, and that cannot read either leg, within the windows of 13.3. Later keys derive one-way from `K_0` and from session secrets.

**I2, peer authentication.** The sealed first-contact request proves the device holds every contribution. The sealed response proves the site opened every ticket. The signature ties the response to the pinned identity. In later sessions each side proves possession of the pair key through the accept MAC and the first sealed record. Under profile T these statements exclude the centre, as section 4.2 says.

**I3, downgrade resistance.** Each endpoint enforces its own stored policy. The profile, mode, centre list and identity hash are inside `ctx_pair`, and the claims are inside `AR`, which is inside `PK_0`. A change to any of them by a third party yields a different key.

**I4, forward secrecy.** See 13.3.

**I5, recovery.** Adding a component or refreshing a pairing passes a new secret through `Combine` with the old key, authenticated under the new secret. A passive holder of the old key loses access. Against an active attacker, recovery starts a new account (section 6.6).

**I6, state safety.** Every single-use key is derived from state that is replaced in the same transaction that uses it. Retries resend stored bytes and never re-seal. Session keys use a strict counter.

**I7, assurance soundness.** Among any `f+1` contributions, at least one comes from a centre that is not lying when at most `f` lie. Its value is at least the (f+1)-th largest. So the evaluation never exceeds what some truthful centre supports. This says nothing if more than `f` centres lie, or if centres that appear independent are not.

**I8, identity continuity.** The device compares every first contact and refresh against its pin, and the signature is checked against a certificate chained to that pin. Nothing a centre or log says can replace the pin.

**I9, unlinkability.** The device sends no stable value to a site. `pairing_id` is chosen by the site. `sid` derives from a key unique to the pairing.

**I10, accountability.** The issue signature covers a commitment to each seed, and the device checks it before the component counts.

### 13.3 Forward-secrecy bounds

"Recorded" below means the attacker also captured the relevant traffic at the time.

| State stolen | What it exposes from the past | In hybrid mode |
| --- | --- | --- |
| A device's or centre's chain key | Nothing before the current exchange | The same |
| A session secret | That session only | The same |
| A pair key `PK_i` | Recorded sessions since the last advance, which is at most one hour of use | Nothing, if exporters were mixed in and that key exchange holds |
| A site's ticket keys | Recorded first contacts from the current hour, and up to 15 minutes before it. From each, the pairing can be followed forward. | Nothing, if the first contact included an exporter and that key exchange holds |
| Everything a site holds | The two rows above, for every pairing | As above |

Three qualifications:

- **Following forward.** In symmetric-only mode, anyone who holds a pair key and records every later session can compute every later pair key, because advances add no secret the observer lacks. Only a refresh ends this.
- **Layers interact.** Deleting `PK_0` does not help if the tickets that produced it can still be opened. The ticket-key window is therefore the effective bound for a new pairing.
- **Compromises at different times add up.** An attacker needs every contribution to a pairing, but may collect them on different days. Each contribution can be collected only inside its own window: the centre exchange that delivered it, and the hour of its ticket.

### 13.4 Why no key commitment

AES-GCM-SIV, like AES-GCM, lets someone who knows two keys build a ciphertext that opens under both. Known attacks use this in two ways.

- **Guessing low-entropy keys** by observing which ciphertexts a receiver accepts. Every key here is 256 random bits, so there is nothing to guess.
- **Showing different plaintexts to different receivers** of one ciphertext. Each sealed object here has one receiver and one key.

The remaining case is a centre crafting a ticket that opens under two ticket keys. Both keys belong to the same site, and the centre already chooses the ticket's contents. No advantage is apparent. A reviewer should try to find one.

### 13.5 Responses to compromise

| Event | Required response |
| --- | --- |
| A device may have been copied | Section 6.6: add a component if the copy is passive, start a new account if it is active. Then refresh pairings. |
| A site's servers were breached | Add a key component at every centre, rotate the online key, and delete every pairing |
| A centre was breached | Governance declares a compromise interval (section 10.5). Associations at that centre are re-established. Pairings that counted on it are re-evaluated and refreshed. |
| An issuer was compromised | Revocation with an effective time. Affected legs are re-evaluated at the centre, and reach sites at the next refresh. |
| State was rolled back | The affected keys are treated as compromised |

### 13.6 What is not established

- **No formal model** of any layer, alone or composed.
- **The combiner** rests on a heuristic about HKDF.
- **The advance step and its state machine** are new in this draft and unreviewed.
- **The sealed binding** is a custom transport, however small.
- **Centre independence** is an administrative fact. The arithmetic in section 9.5 assumes it and cannot check it.
- **Layer 5 does not exist yet.** Until it does, identity rests on pins and on whatever each centre says, and profile F cannot be deployed as specified.
- **Rollback** is mitigated, not prevented.
- **Clocks.** Epochs, ticket lifetimes and expiry all depend on roughly correct time.
- **Performance.** SLH-DSA signing cost on phones and busy servers is unmeasured.
- **Metadata** is visible to centres at every first contact and refresh, and to the network.

## 14. Open issues and review checklist

Twenty-two issues are open. The first seven decide whether layers 1 to 3 are sound and should be settled before any code is treated as more than an experiment.

### 14.1 Open issues

| # | Issue | Why it matters | Next step |
| --- | --- | --- | --- |
| 1 | Review by a human cryptographer | One automated review is not enough | Commission a review of sections 5 to 9 and 13 |
| 2 | Formal analysis | The state machines and compromise timing are where prose hides errors | Model layers 1 to 3 in a verifier that handles mutable state |
| 3 | The combiner | Its property is a heuristic | Have a reviewer prove it under a stated model, or replace it with a construction that has a proof |
| 4 | The advance step and fallback rule | New and unreviewed | Include in the formal model. Test every interleaving. |
| 5 | Layer 5 | Profile F cannot be deployed without witnessed, current state | Design the log, map, witnesses and governance as their own draft |
| 6 | Patent overlap | Other systems use pre-shared keys with several hubs | Obtain a freedom-to-operate opinion |
| 7 | Reference implementation and test vectors | Prose leaves ambiguity, and crash behaviour can only be tested in code | Build the shared core, publish vectors, inject a crash at every step |
| 8 | TLS library support | Decides whether the TLS binding can become primary | Survey current Apple, Android, Erlang and Rust stacks for external pre-shared keys in TLS 1.3 |
| 9 | Exporters behind content-delivery networks | Many sites end TLS outside their own trust boundary | Define when a site may claim exporter support, and what it must deploy |
| 10 | Suite migration | No way yet to move keys to a new suite safely | Design an authenticated migration protocol |
| 11 | Leg changes between refreshes | A site cannot see a revoked issuer until the next refresh | Study a privacy-preserving notification, and tune `max_age` |
| 12 | The fuller assurance model | Evidence quality and verified independence are not represented | Extend section 9 once layers 1 to 3 are stable |
| 13 | Enrolling sites after a break | Domain validation is suspended | Design validation in person by an issuer |
| 14 | Interactive optical confirmation | A relayed or captured code is recorded as optical | Specify a two-way exchange and what it can claim |
| 15 | Key commitment | Section 13.4 argues it is unnecessary | Have a reviewer attack that argument |
| 16 | Clocks | Epochs and expiry depend on time | Specify sources and behaviour under large skew |
| 17 | Signature cost | Unmeasured | Benchmark all three parameter sets on phones and servers, and set a strength policy by role |
| 18 | Metadata at centres | Each first contact and refresh is visible | Study batching or blinded requests |
| 19 | Sealed binding over HTTP | Not yet mapped | Write an integration profile |
| 20 | Abuse of network components | Open to anyone | Define rate limits |
| 21 | Enforcing the pinned update key | Platforms may not let an app check its own updates | Establish what iOS and Android allow |
| 22 | Governance | Who runs the first centre and admits the second | Write a charter before a second centre joins |

### 14.2 Review checklist

- [ ] Each invariant in section 4.4 is stated precisely enough to model
- [ ] Every `Combine` call lists inputs in a fixed order with correct tags and a context that covers the whole exchange
- [ ] No key seals two different messages on any path, including retries and crashes
- [ ] Every state change follows authentication of the message that caused it
- [ ] Every transaction listed as atomic can be implemented as one database transaction
- [ ] No unauthenticated message changes state on a device, site or centre
- [ ] The device never deletes a pair key without authenticated evidence that the site holds the next one
- [ ] No path lets a pairing move from profile F to profile T, or below its stored policy
- [ ] A lying centre cannot raise an evaluation above what a truthful centre supports, within the tolerance
- [ ] The pinned identity cannot be replaced by anything a centre or log says
- [ ] Nothing the device sends lets two sites link its pairings
- [ ] Section 12 is unambiguous, bounded in size, and consistent with sections 6 to 9
- [ ] Symmetric-only mode has no hidden dependence on public-key key agreement

### 14.3 Suggested order of work

1. Human review of this draft, alongside a formal model of layers 1 to 3.
2. The shared core, two test centres and a native client using the sealed binding.
3. Crash, rollback and malicious-centre testing against the model's invariants.
4. The layer 5 draft.
5. A restricted pilot carrying nothing sensitive.

### 14.4 References

Cited by identifier. Apart from the two links in section 2.2, none was re-read while writing this draft.

- RFC 2119, requirement key words
- RFC 5869, HKDF
- RFC 8446, TLS 1.3
- RFC 8452, AES-GCM-SIV
- RFC 9162, Certificate Transparency version 2
- RFC 9257, guidance for external pre-shared keys in TLS
- RFC 9258, importing external pre-shared keys for TLS 1.3
- RFC 9973, certificates with an external pre-shared key in TLS 1.3
- FIPS 180-4, SHA-512
- FIPS 197, AES
- FIPS 205, SLH-DSA
- Minicrypt Protocol Specification, Draft 0.1
