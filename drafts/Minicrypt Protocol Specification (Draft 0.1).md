# Minicrypt Protocol Specification (Draft 0.1)

Nov 27, 2026 · @James

## 1. Status and scope

Draft 0.1 is a design proposal, not a reviewed standard. Nothing in it should protect real users until an independent cryptographer has examined it.

Minicrypt lets two parties who have never met establish a shared symmetric key without relying on public-key cryptography. Key centres that already share a secret with each party broker the introduction, then step out. The design targets a world where hash functions and block ciphers survive and public-key encryption may not.

**In scope**

- How a person's device obtains secret seed material and registers it with one or more key centres.
- How introducers distribute seeds in person, and how they are held accountable.
- How a website enrols and obtains keys for opening tickets.
- How a device and a site that have never met derive a pair key, and how they use and ratchet it.
- How every key's delivery history (its provenance) is recorded, graded and re-graded.
- A public log of sites, introducers and policy.

**Out of scope**

- User identity and sign-in. The channel provides secrecy, and the site provides identity. Section 18 gives a non-normative example.
- One-time-password (TOTP) functions.
- Hiding who talks to whom from the centres or the network.
- The one-time-pad security level, which is reserved in section 17.

**Decisions already taken**

| Topic | Decision |
| --- | --- |
| Security levels | AES-based levels are specified. The one-time-pad level is a reserved extension. |
| Federation | Every wire format supports several centres. A single-centre deployment is valid. |
| Primitives | Suite MC1: HKDF and HMAC over SHA-512, AES-256-GCM, SLH-DSA-SHA2-256s. Every structure carries a suite identifier. |
| Seed combination | XOR the components, then apply a KDF that binds the provenance records. |
| Trust splitting | Plain XOR across independent centres. No threshold secret sharing. |
| User sign-in | A suggested example only, with demo plugins. |

**Requirement words.** MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in RFC 2119.

**How to read this draft.** Sections 2 to 4 set out the model. Sections 5 to 14 define behaviour. Section 15 gives byte layouts. Section 16 states what is argued and what is not.

## 2. Threat model and security goals

The design assumes an attacker who can break every public-key algorithm, possibly in secret, and who has recorded past network traffic.

### 2.1 Adversaries

| Adversary | Capabilities |
| --- | --- |
| Network attacker | Reads, drops, replays and alters all traffic. Breaks all public-key key exchange and all non-hash-based signatures, including retroactively on recorded traffic. Cannot break the MC1 primitives. |
| Rogue or breached centre | Knows every seed and ticket key held by that centre. May issue false tickets, withhold service and lie about grades. Cannot forge log entries signed by others. |
| Rogue introducer | Knows every seed it hands out. May report false provenance. May enrol accounts it controls. |
| Device thief | Obtains the current state of one device or one site server at one moment. |
| Curious site | Tries to link one person across sites, or to learn other sites' keys. |

Adversaries may collude unless a goal below says otherwise.

### 2.2 Goals

1. **Pair key secrecy.** A pair key is secret from the network attacker if at least one contributing centre is honest, and both the device and the site hold a secret key with that centre.
2. **Component independence.** A device's key with a centre is secret if at least one of its seed components was never exposed. A weak component never weakens a strong one.
3. **Forward secrecy.** Stealing device, site or centre state does not reveal keys from before the previous ratchet step or epoch.
4. **Mutual key confirmation.** After first contact, each side knows the other holds the same pair key.
5. **Site binding.** With two or more centres, no single centre can impersonate an enrolled site to a device. With one centre, the same holds if the site signs its first-contact response.
6. **Honest grading.** A grade never overstates how a key was delivered, given the recorded facts. Grades can be recomputed when algorithms fall or introducers are revoked.
7. **Accountability.** Every enrolment is attributable to an introducer through a signature that third parties can verify.
8. **Unlinkability across sites.** Two sites cannot tell from protocol data that two pair keys belong to the same device.
9. **Algorithm agility.** Any primitive can be replaced without changing message structure.

### 2.3 Non-goals

- **Identity.** A pair key proves continuity with a device, not who its owner is.
- **Metadata privacy.** A centre learns which site a device first contacts, and when.
- **Proximity.** An optical scan does not prove two people were in the same room.
- **Protection from all centres colluding.** If every contributing centre colludes, first-contact secrecy is lost.
- **Post-compromise recovery without new secret input.** In symmetric-only mode a stolen key stays stolen until a new component or a re-pairing is added.
- **Availability.** A centre or network attacker can deny service.

### 2.4 Operating modes

| Mode | When | Behaviour |
| --- | --- | --- |
| Hybrid | While public-key key exchange is believed sound | Minicrypt keys are mixed into ordinary TLS. A session is safe if either holds. |
| Symmetric-only | After policy declares a break | Sessions rely on Minicrypt keys alone. TLS-delivered components are re-graded. |

Implementations MUST support both modes. Hybrid mode is the default from first deployment, so that a secret break does not expose traffic.

## 3. Conventions and primitives

Suite MC1 uses only hash-based and block-cipher primitives, with 256-bit keys throughout.

### 3.1 Notation

- `a || b` is concatenation. `a XOR b` is bytewise exclusive-or of equal-length strings.
- Integers are unsigned and big-endian: `u8`, `u16`, `u32`, `u64`.
- Times are `u64` seconds since 1970-01-01 UTC.
- Labels are ASCII strings, encoded in every use as a one-byte length followed by the bytes. Every label starts with ` MC1  `.
- `x[0..n]` is the first n bytes of x.
- `rand(n)` is n bytes from a cryptographic random source.

### 3.2 Functions

```
H(x)                  = SHA-512(x)                          64 bytes
MAC(k, x)             = HMAC-SHA-512(k, x)[0..32]           32 bytes
Extract(salt, ikm)    = HKDF-Extract with SHA-512           64 bytes
Expand(prk, info, L)  = HKDF-Expand with SHA-512            L bytes
KDF(salt, ikm, info, L) = Expand(Extract(salt, ikm), info, L)
Derive(k, info, L)    = KDF("", k, info, L)
Mix(k, s, ctx)        = KDF(H(ctx), k XOR s, "MC1 mix", 32)
Seal(k, n, aad, pt)   = AES-256-GCM encrypt, 12-byte nonce, 16-byte tag
Open(k, n, aad, ct)   = AES-256-GCM decrypt, or failure
Sign(sk, m)           = SLH-DSA-SHA2-256s, pure mode, context "MC1"
Verify(pk, sig, m)    = the matching verification
```

HKDF is as defined in RFC 5869. SLH-DSA is as defined in FIPS 205. All secret keys are 32 bytes unless stated.

`Mix` is the only way two secrets are combined. Its output is unknown to anyone who lacks either input, and it is bound to the context `ctx`.

### 3.3 Sizes

| Item | Bytes |
| --- | --- |
| Symmetric key, seed component, nonce for key confirmation | 32 |
| MAC tag | 32 |
| AEAD nonce / tag | 12 / 16 |
| SLH-DSA public key | 64 |
| SLH-DSA signature | 29,792 |

The signature size rules out signatures inside QR codes. Signatures travel over the network and are referenced from QR payloads by identifier.

### 3.4 Rules for all implementations

- Tags and keys MUST be compared in constant time.
- An AEAD key MUST NOT be used with the same nonce twice. This draft achieves that by deriving a fresh key for each sealed object, with one exception in section 11.3 that uses a counter.
- A failed `Open` or tag check MUST abort the protocol step and MUST NOT reveal which check failed.
- Seeds MUST come from a hardware-seeded random source. Where a second independent hardware source exists, its output SHOULD be XORed in.
- A key that this draft says to delete MUST be erased from memory and storage before the step completes.

### 3.5 Suite identifiers

| Value | Suite |
| --- | --- |
| `0x0000` | Reserved, invalid |
| `0x0001` | MC1, defined here |
| `0x00F0` | Reserved for the one-time-pad level (section 17) |

Every structure begins with a common header: the bytes `MC`, a `u8` version (1), a `u16` suite and a `u8` type. A receiver MUST reject a suite it does not implement.

### 3.6 Key-exchange identifiers

Provenance records name the public-key key exchange, if any, that protected a secret in transit.

| Value | Meaning |
| --- | --- |
| 0 | None. No public-key step was involved. |
| 1 | Classical elliptic-curve or finite-field exchange |
| 2 | Hybrid of classical and ML-KEM |
| 3 | ML-KEM alone |
| 4 | SSH with a classical exchange |
| 5 | SSH with a hybrid exchange |
| 255 | Unknown. Graded as the weakest. |

### 3.7 Why these choices

- **SHA-512 and 256-bit keys** give a wide margin against partial cryptanalytic progress on symmetric primitives.
- **SLH-DSA** rests on hash functions alone, so it shares the assumption the rest of the design already makes.
- **AES-256-GCM** is widely implemented in hardware. Its nonce fragility is handled by single-use keys.

## 4. Parties, identifiers and the key hierarchy

Every secret in the system descends from one of two inputs: seed components held by a device, or key components held by a site.

### 4.1 Parties

| Party | Role |
| --- | --- |
| Device | One installation of the app. It holds one account per centre. A person with two phones has two devices. |
| Centre | A key centre. It shares a chain key with each device and a site chain key with each site, and issues tickets. |
| Introducer | A device whose owner holds an introducer certificate. It creates seed components and hands them over in person. |
| Root | An introducer seeded directly by a centre's staff. Roots head the delegation tree. |
| Site | A web service identified by a domain. It opens tickets and holds pair keys with devices. |
| Operator | A person with an enrolled device who administers a site. |
| Log | The append-only public record each centre maintains (section 13). |

### 4.2 Identifiers

| Identifier | Size | How it is assigned |
| --- | --- | --- |
| `centre_id` | u16 | Listed in the federation manifest |
| `account_id` | 16 bytes | Random, chosen by the centre at activation |
| `enrol_id` | 16 bytes | Random, chosen by the introducer for each seed component |
| `batch_id` | 16 bytes | Random, chosen by the introducer |
| `introducer_id` | 16 bytes | \`H("MC1 introducer" |
| `site_id` | 16 bytes | \`H("MC1 site" |
| `ticket_id` | 16 bytes | Random, chosen by the centre for each ticket |
| `alias` | 16 bytes | `MAC(alias_secret, site_id)[0..16]`, computed by the device |

`site_id` is derived from the domain so that every centre uses the same value without coordinating.

### 4.3 Keys

| Key | Holders | Origin | Lifetime |
| --- | --- | --- | --- |
| Seed component `s` | Device, centre, and the introducer until upload | `rand(32)` by the introducer | Deleted once mixed into the chain key |
| Activation key `AK` | Device, centre | \`Derive(s, "MC1 activate" |  |
| Commitment `C` | Public | \`MAC(s, "MC1 commit" |  |
| Chain key `CK_n` | Device, centre | Activation, then ratchet (section 8) | One exchange |
| Revocation secret `r` | The user, offline | `Derive(CK_0, "MC1 revoke", 32)` | Until used. The centre stores only `H(r)`. |
| Site component `sk` | Site, centre | Section 9 | Deleted once mixed |
| Site chain key `SC_E` | Site, centre | Mixed components, then one step per epoch | One day |
| Ticket key `TK_E` | Site, centre | `Derive(SC_E, "MC1 ticket", 32)` | One day plus ticket lifetime |
| Contribution `k_c` | Centre c, device, site | `rand(32)` by the centre for each ticket | One first contact |
| Pair chain key `PK_i` | Device, site | Section 10, then ratchet (section 11) | One session |
| Alias secret | Device only | `rand(32)` at install | Life of the installation |
| Signing keys | Introducers, sites, centres | SLH-DSA key generation | Until rotated or revoked |

### 4.4 Separation rules

- Keys for different centres are independent. Nothing derived for one centre is ever sent to another.
- Each derivation uses a distinct label. The full label list is in section 15.9.
- A device's alias secret never leaves the device, including during device transfer.
- Signing keys provide accountability and public verification only. No secrecy property depends on them.

## 5. Seed components, provenance and grading

Each account's chain key is built from one or more seed components, and each component keeps a permanent record of how it was delivered.

### 5.1 Components

A seed component is 32 random bytes shared between a device and one centre. A device MAY add components at any time. Components are mixed into the chain key with `Mix` (section 8.4) and then deleted. The provenance record outlives the component.

### 5.2 Channels

| Value | Channel | Meaning |
| --- | --- | --- |
| 1 | Direct | Handed over in person by centre staff. No introducer sees it. |
| 2 | Optical | Scanned by camera from an introducer's screen, a kiosk or a printed slip. |
| 3 | TLS | Downloaded over a connection protected by public-key key exchange. |
| 4 | Transfer | Passed from the owner's previous device (section 14.1). |
| 5 | Derived | Reserved for seeds derived from an existing shared secret. |

### 5.3 The provenance record

The centre creates one record per component. The device keeps its own copy.

| Field | Content |
| --- | --- |
| `enrol_id` | The component's identifier |
| `channel` | A value from 5.2, as claimed by the introducer |
| `observed` | The channel the device reports it used |
| `subtype` | For optical: 1 live screen, 2 printed, 3 kiosk |
| `kex` | A value from section 3.6. Zero for direct and optical. |
| `introducer_id`, `root_id` | Who issued it, and the root of that introducer's chain. Zero for direct and TLS. |
| `batch_time` | When the centre received the component from the introducer |
| `upload_grade` | The introducer's grade at `batch_time`. A for direct. |
| `source_grade` | For transfer: the grade of the previous device's account |
| `activated_on` | The day of activation. Finer times are not stored. |

The canonical encoding of this record (section 15.3) is part of the `Mix` context. If the device and centre disagree about any field, they derive different keys and the next exchange fails.

The centre MUST reject an activation where `observed` differs from `channel`.

### 5.4 Component classes

A class is computed from the record and the current policy. It is never stored.

| Class | Condition |
| --- | --- |
| Strong | Direct, or optical with `upload_grade` A |
| Off-network | Optical with `upload_grade` B |
| Network | TLS whose `kex` is trusted by current policy, or optical with `upload_grade` C |
| Void | TLS whose `kex` is broken or unknown, optical with `upload_grade` D, or any component issued by a revoked introducer after the revocation's effective time |

A transfer component takes the class implied by its `source_grade`: A or B count as off-network or better, C as network, D as void.

### 5.5 Account grades

| Grade | Condition | App display |
| --- | --- | --- |
| A | At least one direct component, or two strong optical components with different introducers and different roots, or a transfer from a grade A account | Green |
| B | Not A, and at least one strong or off-network component | Amber |
| C | Not A or B, and at least one network component | Amber |
| D | None of the above | Red |

Grade B means some component never depended on public-key cryptography. Grade A adds that no single introducer knows the whole key.

Because `Mix` never weakens a key, a device SHOULD accept every component offered. The grade follows the strongest qualifying set.

### 5.6 Policy and re-grading

Each centre publishes a policy table in its log. The table gives a status, trusted or broken, for each key-exchange identifier.

- When an identifier is marked broken, every component delivered under it becomes void, whatever its date. Recorded traffic can be decrypted later, so the date does not help.
- A hybrid exchange is broken only when both of its parts are.
- A centre MUST recompute affected grades when policy changes, when an introducer is revoked, or when an introducer's own grade changes.

Re-grading is transitive. To recompute a component's `upload_grade`, the centre evaluates the introducer's grade using only the components that introducer had activated before `batch_time`. Components the introducer added later do not protect earlier uploads.

The centre MUST therefore keep, for each component, the issuing introducer's account and the batch time.

### 5.7 Reporting grades

- Every centre response carries the account's current grade (section 8).
- Every ticket carries the grade at issue time (section 10).
- The app MUST show the grade and the reason for it, and SHOULD say what would raise it.

### 5.8 Privacy of provenance

Provenance reveals who introduced whom. A centre MUST NOT store location, and MUST NOT store times finer than a day except `batch_time`, which is needed for re-grading. A site receives the grade only, never the record.

## 6. Introducers

An introducer is a grade A device with a certificate that lets it create seed components for other people. Certificates form a tree at most four levels deep.

### 6.1 Eligibility

- An introducer MUST hold a grade A account at every centre it uploads to.
- A centre MUST refuse a batch from an account below grade A. This keeps an introducer's own introducer from reading its uploads.
- An introducer MUST hold an SLH-DSA key pair. The private key never leaves the device.

### 6.2 Certificates

| Field | Content |
| --- | --- |
| `introducer_id` | Derived from the public key (section 4.2) |
| `public_key` | 64 bytes |
| `parent_id` | The signer's `introducer_id`. Zero for a root. |
| `root_id` | The root of this chain. Equal to `introducer_id` for a root. |
| `depth` | 0 for a root, parent's depth plus one otherwise. Maximum 3. |
| `may_delegate` | Whether this introducer may certify others |
| `quota_total` | Maximum components over the certificate's life |
| `quota_open` | Maximum components issued but not yet activated |
| `not_before`, `not_after` | Validity period |
| `signature` | By the parent's key. For a root, by the centre's log key. |

Rules:

- A root certificate is valid only at the centre that signed it. A root MAY hold certificates from several centres, using the same key pair.
- A certificate below a root is valid at every centre that recognises that root.
- A child's `not_after` and quotas MUST NOT exceed its parent's.
- A verifier MUST check the whole chain to a root it recognises, and MUST check the log for revocations.

### 6.3 Issuing a certificate

1. The candidate's device shows its public key as a QR code.
2. The parent scans it in person, sets the limits and signs the certificate.
3. The parent uploads the certificate to each centre through its centre channel.
4. Each centre checks the chain and limits, then appends the certificate to its log.
5. The candidate's device fetches the logged certificate and may then upload batches.

### 6.4 Quotas

The values below are provisional starting points, to be tuned with real use.

| Depth | `quota_total` | `quota_open` |
| --- | --- | --- |
| 0 (root) | 10,000 | 500 |
| 1 | 2,000 | 200 |
| 2 | 500 | 100 |
| 3 | 100 | 50 |

A parent MAY reissue a certificate with higher limits, within its own.

### 6.5 Disjoint introductions

Two optical components are disjoint when their `introducer_id` values differ and their `root_id` values differ. Grade A by the optical route requires two disjoint strong components (section 5.5).

The app SHOULD also prefer introducers that are institutionally unrelated. This cannot be verified by protocol.

### 6.6 Revocation

A revocation is a log entry naming an `introducer_id`, an effective time and a scope of either that introducer alone or its whole subtree. It MUST be signed by one of: the introducer itself, any ancestor in its chain, or the centre's log key.

On revocation a centre MUST:

1. Refuse further batches and certificates from the affected introducers.
2. Void their components that are issued but not activated.
3. Treat components they issued after the effective time as void (section 5.4), and recompute grades.
4. Tell affected devices at their next exchange, so the app can prompt for a new scan.

Components issued before the effective time keep their class. If the introducer's key or device was compromised earlier than first thought, the revoker MAY set an earlier effective time.

### 6.7 What an introducer can and cannot do

- It knows every seed component it issues. The two-source rule limits what that exposes.
- It can enrol accounts it controls. Quotas bound how many.
- It cannot alter the provenance a centre records without the device noticing (section 5.3).
- It cannot deny an enrolment it signed (section 7.2).

## 7. User enrolment

Enrolment has three steps: an introducer registers components in advance, a device scans one, and the device activates it with each centre.

### 7.1 Batches

An introducer prepares components in batches of at most 50 entries, so that scanning works offline.

For each entry the introducer generates one `enrol_id` and, for each centre it uses, one seed component `s` and its commitment:

```
C = MAC(s, "MC1 commit" || centre_id || enrol_id)
```

The introducer then builds one batch record covering all centres, and signs it once:

```
BatchRecord = header || batch_id || introducer_id || channel || subtype
              || expires_at || entries[ enrol_id, pairs[ centre_id, C ] ]
batch_sig   = Sign(introducer_sk, BatchRecord)
```

The record contains commitments only, so it can be shown to anyone.

### 7.2 Batch upload

The introducer sends each centre, inside its centre channel (section 8), the batch record, the signature and that centre's seeds.

The centre MUST check that:

1. The sender holds a valid, unrevoked certificate and a grade A account.
2. The signature verifies under the certificate's key.
3. Each seed matches its commitment.
4. `expires_at` is at most 30 days ahead.
5. Both quotas hold after adding the batch.

The centre stores the seeds with `batch_time` set to the time of receipt. The introducer MUST delete its copies of the seeds for a centre once that centre accepts the batch, keeping only what the QR payload needs until display.

The signature makes each enrolment attributable. A centre cannot later claim an introducer enrolled someone it did not.

### 7.3 The QR payload

```
QrPayload = header || flags || introducer_id || batch_id || enrol_id
            || count || count * ( centre_id || s ) || check
check     = H(all preceding bytes)[0..4]
```

With three centres the payload is 162 bytes, encoded as a binary QR code. Section 15.4 gives the exact layout, which adds a flags byte after the header.

- The scanning device MUST verify `check` and MUST NOT store the image.
- It MUST ignore entries for centres absent from its federation manifest.
- An introducer's app MUST show each payload once, and MUST delete the seeds when the display closes.

### 7.4 Activating a first component

For each centre in the payload, the device runs this exchange. It may run over any transport, because it reveals only MAC tags.

```
AK = Derive(s, "MC1 activate" || centre_id || enrol_id, 32)

Device -> Centre   ActivateRequest:
    header, centre_id, enrol_id, device_nonce, observed, subtype,
    tag1 = MAC(AK, "MC1 act1" || all preceding fields)

Centre -> Device   ActivateResponse:
    header, account_id, centre_nonce, P, grade,
    tag2 = MAC(AK, "MC1 act2" || T)

T = ActivateRequest || account_id || centre_nonce || P
```

`P` is the canonical provenance record (section 5.3).

The centre MUST verify `tag1`, confirm the entry is unused, unexpired and not void, and confirm that `observed` equals the claimed channel. It MUST allow at most three failed attempts per `enrol_id`, then void the entry.

The device MUST verify `tag2` and confirm that `P` matches what it observed. Both sides then compute:

```
CK_0 = KDF(H(T), s, "MC1 chain", 32)
r    = Derive(CK_0, "MC1 revoke", 32)
```

Both delete `s` and `AK`. The centre stores `H(r)` and deletes `r`. The device shows `r` to the user once, for offline safekeeping (section 14.3).

The account stays pending until the device completes one centre-channel exchange with `CK_0`. While pending, the centre MUST answer a byte-identical `ActivateRequest` with the same response. If no exchange arrives within 24 hours, the centre deletes the account.

### 7.5 Checking the introducer

Before deleting `s`, the device computes `C`. After activation it SHOULD fetch the batch record, its signature and the certificate chain, then verify that:

- the chain leads to a recognised root and is not revoked;
- the signature covers a record containing its `enrol_id` and `C`.

If this fails, the device MUST treat the component as void locally, tell the user and report it to the centre.

### 7.6 Adding a component to an existing account

The device sends the same fields as `ActivateRequest`, without `centre_id`, as the body of a centre-channel exchange. The centre replies with `P`, the new grade and `tag2`. With `T` defined as in 7.4, and once that exchange has advanced the chain to `CK_{n+1}`, both sides replace it:

```
CK_{n+1} = Mix(CK_{n+1}, s, T)
```

The centre applies this when it sends the response. The device applies it after verifying the response. The retry rule in section 8.3 covers a lost response.

### 7.7 Components delivered over TLS

A device MAY request a component from a centre over TLS, with no introducer. The centre generates `enrol_id` and `s` and returns them. Activation then proceeds as in 7.4 or 7.6 with channel 3.

Both sides record the key-exchange identifier they observed for that connection. The centre MUST reject activation if the two differ.

Centres SHOULD rate-limit this path, since it is the only one open to anyone on the network.

### 7.8 Direct components

Centre staff issue direct components in person, using a staff device that follows 7.1 to 7.3 with channel 1. Each root's seeding MUST be recorded in the log (section 13).

### 7.9 Failure cases

| Case | Outcome |
| --- | --- |
| Someone else activates the `enrol_id` first | The real user's activation fails. They scan a new code. The other account holds nothing of theirs. |
| The QR code was copied silently | The copier can follow the chain by watching traffic. A second, disjoint component defeats this. |
| The introducer never uploaded | Activation fails with an unknown entry. The user scans from someone else. |
| The response is lost | The device resends the identical request and receives the identical response. |

## 8. The centre channel

A device and a centre talk through strictly ordered request and response exchanges. Each exchange uses keys derived from the current chain key, which is then replaced and deleted.

### 8.1 State

| Side | State per account |
| --- | --- |
| Device | `account_id`, counter `n`, `CK_n`, and the bytes of any request not yet answered |
| Centre | `account_id`, counter `n`, `CK_n`, plus `H(request)` and the sealed response of exchange `n-1` |

### 8.2 One exchange

```
K_req  = Derive(CK_n, "MC1 req key", 32)     N_req  = Derive(CK_n, "MC1 req iv", 12)
K_resp = Derive(CK_n, "MC1 resp key", 32)    N_resp = Derive(CK_n, "MC1 resp iv", 12)
CK_{n+1} = Derive(CK_n, "MC1 ratchet", 32)

aad      = header || centre_id || account_id || n
Request  = aad || Seal(K_req,  N_req,  aad, request_body)
Response = aad || Seal(K_resp, N_resp, aad, response_body)
```

The header type differs between request and response, so the two `aad` values differ. Each key seals exactly one message.

Every response body starts with a status code, the account's current grade and a list of notices, such as a revocation that affects the account. Bodies SHOULD be padded to a multiple of 256 bytes to hide the request type.

### 8.3 Ordering and retries

**Device.**

1. Write the full request bytes to durable storage, then send them.
2. On a response that opens correctly: compute `CK_{n+1}`, apply any `Mix` the exchange calls for, store the new state, then delete `CK_n` and the stored request.
3. On no response or an error: resend the identical bytes. The device MUST NOT build a different request with the same counter.
4. The device MUST NOT change state because of an error message, since errors are not authenticated.

**Centre**, holding counter `n`, on a request with counter `m`:

| Case | Action |
| --- | --- |
| `m = n` and the request opens | Process it, seal the response, store `H(request)` and the response, advance to `CK_{n+1}`, delete `CK_n` |
| `m = n` and the request fails to open | Reject. No state change. |
| `m = n-1` and `H(request)` matches the stored value | Resend the stored response |
| Anything else | Reject. No state change. |

This gives a one-step retry window without either side keeping an old key. If a device loses its state entirely, the account cannot be recovered and the device enrols again.

A device MUST run at most one exchange at a time per account.

### 8.4 Request types

| Type | Purpose | Defined in |
| --- | --- | --- |
| Ping | Fetch notices and the current grade | This section |
| Add component | Mix in a further seed component | 7.6 |
| Batch upload | Register seed components as an introducer | 7.2 |
| Certificate upload | Register a certificate issued to a child introducer | 6.3 |
| Ticket request | Obtain a contribution and ticket for a site | 10.2 |
| Site component | Relay a key component to a site as its operator | 9.4 |
| Transfer | Authorise a new device | 14.1 |
| Retire | Close the account | 14.3 |
| Fetch | Retrieve log records, proofs, batch records or certificates | 13 |

### 8.5 Transport

- In hybrid mode, exchanges are sent as HTTPS POST bodies. The outer TLS adds a second, independent layer.
- In symmetric-only mode, exchanges MAY use any transport, including plain HTTP.
- The channel's security never depends on the transport.

### 8.6 Abuse resistance

- A forged request cannot change centre state, because it fails to open.
- A replayed request receives at most the stored response, which only the device can read.
- A centre SHOULD rate-limit failed requests per account and per source.

## 9. Site enrolment

A site enrols by proving control of its domain, registering a signing identity and establishing a site key with each centre. The site key is graded like a user's.

### 9.1 Identity and online keys

- The site generates an SLH-DSA **identity key**. Its public half is the site's long-term identity in the log. The private half SHOULD be kept offline.
- The identity key signs a certificate for an **online key**, with an expiry of at most 90 days. The online key signs first-contact responses (section 10.5).
- Every later change to the site's record MUST be signed by the identity key.

### 9.2 Domain validation

The centre issues a random 32-byte `token`. The site publishes:

```
proof = base64url( H("MC1 dv" || token || identity_pk)[0..32] )
```

by one of two methods:

| Method | Where |
| --- | --- |
| 1 DNS | A TXT record at `_minicrypt.<domain>` |
| 2 HTTPS | The body of `https://<domain>/.well-known/minicrypt/dv` |

The centre SHOULD check from at least two network vantage points. The method is recorded in the log.

Both methods rest on DNS and TLS as they exist today. Binding the proof to the identity key means a site validated before a break keeps a verifiable identity after it. Validating new sites after a break is an open issue (section 19).

### 9.3 Site key components

A site key is built from components, exactly as an account's chain key is.

**TLS component.** The site's server software requests a component over TLS, signing the request with the identity key. The centre returns a random `sk`. Both sides record the key-exchange identifier.

**Operator-relayed component.** The operator's device sends a site-component request in its centre channel, naming the `site_id`. The centre returns a random `sk` in the response. The device displays it once, and the operator transfers it to the server. The server reports how it arrived:

| Hop | Meaning | `kex` recorded |
| --- | --- | --- |
| 1 | Typed or scanned at a local console | 0 |
| 2 | Over SSH | 4 or 5 |
| 3 | Any other network path | 255 |

**Confirmation.** For each component, the server and centre run the activation exchange of section 7.4, with `site_id` in place of `enrol_id` and the label `MC1 site activate`. The centre returns the site provenance record `SP`.

### 9.4 Site component classes and grades

| Class | Condition |
| --- | --- |
| Strong | Operator-relayed, operator's account grade A, hop 1 |
| Off-network | Operator-relayed, operator's account grade B, hop 1 |
| Network | A TLS component or SSH hop whose `kex` is trusted, or an operator at grade C |
| Void | Anything else |

The site's grade at a centre is A, B, C or D according to the best class present. Re-grading follows section 5.6.

### 9.5 The site chain and epochs

An epoch is one UTC day: `E = floor(time / 86400)`.

```
First component:    SC_E     = KDF(H(T), sk, "MC1 site chain", 32)
Each new epoch:     SC_{E+1} = Derive(SC_E, "MC1 site epoch", 32)
Ticket key:         TK_E     = Derive(SC_E, "MC1 ticket", 32)
Later component:    SC_{E+1} = Mix( Derive(SC_E, "MC1 site epoch", 32), sk, T )
```

- A later component takes effect at the next epoch boundary, so both sides switch at the same moment.
- The site MUST delete `SC_E` when it computes `SC_{E+1}`, and MUST delete `TK_E` 15 minutes after epoch E ends.
- The centre MUST delete `SC_E` and `TK_E` when epoch E ends.
- A site that was offline hashes forward to the current epoch.
- Servers of one site share `SC_E` through the site's own secret management.

Stealing a server's state reveals the current and future ticket keys, not earlier ones. Adding a component restores secrecy from the next epoch.

### 9.6 The log record

The centre appends a site entry containing `site_id`, the domain, the identity public key, the online key certificate, the validation method and the time. The grade is not logged, because it changes. A device learns the site's current grade from the centre with each ticket.

### 9.7 Site policy

A site configures:

| Setting | Default | Meaning |
| --- | --- | --- |
| `min_pair_grade` | C | The lowest pair grade it accepts (section 10.6) |
| `min_centres` | 1 | How many centres must contribute to a first contact |
| `sign_first_contact` | On when `min_centres` is 1 | Whether responses carry an online-key signature |
| `allow_symmetric_only` | On | Whether sessions may run without public-key exchange |

### 9.8 Changes and recovery

- Rotating the online key, adding a centre, adding a key component and retiring the site are signed by the identity key and logged.
- For sites with several operators, adding a key component or retiring MUST be requested by two operators.
- If the identity key is lost, a replacement requires fresh domain validation, two operators and a seven-day waiting period that is visible in the log. Devices MUST warn the user the first time they see a replaced identity key.fast

## 10. First contact

A device and a site that have never met derive a pair key from one secret contribution per centre. Each centre hands its contribution to the device directly and to the site inside a ticket.

&#91;embedded content: first contact · 4 messages, 2 centres\]

Only the site can open a ticket, so only the device and the site learn every contribution. With two centres, neither can compute the pair key alone.

### 10.1 Discovery

A site advertises support in a document at `/.well-known/minicrypt/site`, listing its `site_id`, the centres it uses, its policy and its online key certificate. The device MUST confirm the site's log entry through a centre (section 13.4) before pairing. The advertisement alone is not trusted.

### 10.2 Ticket request

The device picks a random 32-byte `bind` and sends, to each centre it shares with the site, a ticket request in its centre channel:

```
TicketRequest  = site_id || bind
```

The centre checks that the site is enrolled and active, then generates `k_c = rand(32)` and `ticket_id = rand(16)`:

```
K_tkt      = Derive(TK_E, "MC1 tkt" || ticket_id, 32)
TicketBody = k_c || bind || device_grade || issued_at || expires_at
TicketHead = header || centre_id || site_id || E || ticket_id
Ticket     = TicketHead || Seal(K_tkt, zero_nonce, TicketHead, TicketBody)

TicketResponse = k_c || Ticket || site_grade || site_entry || inclusion_proof || tree_head
```

- `expires_at` MUST be `issued_at` plus 600 seconds.
- Each ticket has its own key, so the all-zero nonce is used once per key.
- The centre MUST delete `k_c` once the response is sealed. It SHOULD NOT keep any record linking the account to the site beyond what rate limiting needs.
- The same `bind` goes to every centre. It ties the tickets of one first contact together and has no other meaning.

### 10.3 Deriving the pair key

Let `centres` be the contributing `centre_id` values in ascending order, and `X` the XOR of their contributions.

```
K_0      = KDF( H("MC1 pair" || site_id || bind || centres), X, "MC1 pair root", 32 )
K_fc_req = Derive(K_0, "MC1 fc req", 32)
K_fc_rsp = Derive(K_0, "MC1 fc resp", 32)
PK_0     = Derive(K_0, "MC1 pair chain" || alias, 32)
```

`X` is unknown to anyone who lacks even one contribution. The device deletes each `k_c` and `K_0` once `PK_0` is stored.

### 10.4 The first-contact request

The device posts to `/.well-known/minicrypt/first-contact`:

```
FcHead       = header || site_id || bind || count || count * Ticket || device_nonce
FirstContact = FcHead || Seal(K_fc_req, zero_nonce, FcHead, alias || mode)
```

The site MUST, in order:

1. Check that `count` is at least `min_centres` and that the tickets name distinct centres.
2. For each ticket: check `site_id`; check that `E` is the current epoch, or the previous one within 15 minutes of its end; derive `K_tkt`; open the ticket.
3. Check that every ticket's `bind` equals the outer `bind`.
4. Check each ticket's times, allowing 300 seconds of clock difference.
5. Reject any `ticket_id` already seen, and remember each until it expires.
6. Derive `K_0` and open the sealed part. Success proves the device holds every contribution.
7. Compute the pair grade (10.6) and check it against `min_pair_grade`.
8. Store a pair record: `alias`, `PK_0`, counter 0, grade and creation time.

If any step fails the site MUST return a generic failure and store nothing.

### 10.5 The first-contact response

```
FcRespHead = header || site_nonce || H(FirstContact)
FcResponse = FcRespHead || Seal(K_fc_rsp, zero_nonce, FcRespHead, status || pair_grade || policy)
             [ || online_cert || Sign(online_sk, "MC1 fc sig" || FcResponse so far) ]
```

- Opening the response proves to the device that the site opened the tickets, and so holds its site keys.
- The signature is optional for the site. The device MUST require it when only one centre contributed, because a single centre could otherwise impersonate the site.
- The device verifies the online key certificate against the identity key in the site's log entry.
- On success the device stores its pair record and deletes the first-contact keys.

A signed response is about 30 KB. This cost is paid once per pairing.

### 10.6 Pair grade

A contribution is secret from the network only if both of its legs are. The pair grade is therefore:

```
pair_grade = max over contributing centres c of  min( device_grade_c , site_grade_c )
```

The site computes it from the tickets and its own grades. The device computes it from its own grades and each `site_grade`. If they differ, both use the lower value.

### 10.7 Aliases and repeat pairings

- The alias is stable for one device and one site, and unrelated across sites.
- A first contact naming an alias that already has a pair record MUST NOT replace that record. The site stores the new pairing as a separate pending record until its own sign-in links it to an account.
- This prevents anyone who can obtain tickets, including a rogue centre, from taking over an existing pairing.

### 10.8 Refreshing a pairing

A device MAY run a new first contact inside an existing pair channel. Both sides then replace the pair chain key:

```
PK_{i+1} = Mix( PK_{i+1}, K_0', FirstContact' )
```

where the primed values come from the new exchange. This restores secrecy after a suspected compromise, and raises the pair grade if either side's grade has risen.

### 10.9 When no pairing is possible

If the site is not enrolled, shares no centre with the device, or policy cannot be met, the device has no channel. The app MUST label the site as public only and warn before the user submits anything.

## 11. The pair channel

After first contact, the device and site talk directly. Every session derives fresh keys from the pair chain key, then replaces it. The centres are not involved.

### 11.1 State and session identifiers

| Side | State per pairing |
| --- | --- |
| Device | `site_id`, `alias`, counter `i`, `PK_i`, and at most one pending `PK_{i+1}` |
| Site | `alias`, counter `i`, `PK_i`, grade, and short-lived session candidates in memory |

```
sid_i = Derive(PK_i, "MC1 session id", 16)
```

The session identifier is sent in the clear and changes every session, so an observer cannot link one device's sessions. The site indexes pair records by `sid_i`.

Two bindings are defined. Implementations MUST support the sealed binding (11.3). The TLS binding (11.4) is OPTIONAL.

### 11.2 The ratchet rule

Both bindings follow the same commit rule, which keeps the two sides in step without the site ever holding an old key.

1. The device opens a session under `PK_i`. Both sides derive a session secret and a candidate `PK_{i+1}`.
2. The device stores the candidate as pending, keeping `PK_i`, before it sends anything protected by the session.
3. The site **commits** when it first verifies a message that only a holder of the session secret could send. It then stores `PK_{i+1}` and deletes `PK_i`.
4. The device **confirms** when it first verifies a protected message from the site sent after the commit. It then deletes `PK_i`.
5. If a session ends before the device confirms, the device opens its next session under the pending key first, and falls back to `PK_i` if the site does not recognise it.

Unanswered or replayed session openings create candidates that never commit, so they cannot move the site's state.

### 11.3 Sealed binding

The sealed binding protects application messages directly. In hybrid mode it runs inside ordinary HTTPS.

```
Device -> Site   SessionOpen   = header || sid_i || device_nonce
Site -> Device   SessionAccept = header || site_nonce || MAC(K_acc, "MC1 accept" || SessionOpen || site_nonce)

S        = KDF(device_nonce || site_nonce, PK_i, "MC1 session", 32)
K_acc    = Derive(S, "MC1 accept key", 32)
K_d2s    = Derive(S, "MC1 d2s", 32)
K_s2d    = Derive(S, "MC1 s2d", 32)
PK_{i+1} = Derive(S, "MC1 pair ratchet", 32)

Record   = header || sid_i || seq || Seal(K_dir, 0x00000000 || seq, header || sid_i || seq, payload)
```

- `seq` is a `u64` that starts at 0 in each direction and increases by one per record. A receiver MUST reject a record whose `seq` is not the next expected value.
- A session MUST end before `seq` reaches 2^32. This is the one place a key seals more than one message.
- The site commits on the first valid device record. The device confirms on the first valid site record.
- Both sides delete `S` and the direction keys when the session ends.

### 11.4 TLS 1.3 binding

The pair key is supplied to TLS 1.3 as an external pre-shared key.

```
psk          = Derive(PK_i, "MC1 tls psk", 32)
psk_identity = header || sid_i
PK_{i+1}     = Derive( TLS-Exporter("EXPORTER-minicrypt-ratchet", sid_i, 32), "MC1 pair ratchet", 32 )
```

| Mode | TLS key exchange mode |
| --- | --- |
| Hybrid | `psk_dhe_ke` with a hybrid classical and ML-KEM group |
| Symmetric-only | `psk_ke` |

- The cipher suite MUST be `TLS_AES_256_GCM_SHA384`.
- Early data (0-RTT) MUST NOT be used.
- TLS session resumption tickets MUST NOT be issued or accepted. They would create a second key lineage outside the ratchet.
- The site commits when it verifies the client's Finished message. The device confirms on the first record the site sends after that.
- No certificate is presented in these handshakes. The site is authenticated by holding the pair key.

In hybrid mode the exporter value includes fresh key-exchange output. A thief who copied `PK_i` but did not actively intercept the next session loses access, for as long as that key exchange holds.

Browsers do not currently expose external pre-shared keys. Until they do, this binding is usable from native apps and helper software only.

### 11.5 Carrying first contact

First contact (section 10) happens before any pair key exists. In hybrid mode it is sent over ordinary certificate-authenticated TLS. In symmetric-only mode it MAY be sent over plain HTTP, since its contents protect themselves.

### 11.6 Channel binding

Each session exposes a 32-byte value that both sides can compute and nobody else can:

```
Sealed binding:  cb = Derive(S, "MC1 channel binding", 32)
TLS binding:     cb = TLS-Exporter("EXPORTER-minicrypt-binding", sid_i, 32)
```

A site's sign-in protocol SHOULD sign or MAC this value, so that a sign-in cannot be relayed into a different channel (section 18).

### 11.7 Expiry

A site MAY delete a pair record unused for 400 days. The device then pairs again. A device MUST delete a pair record when the user removes the site.

## 12. Federation

Several independent centres can serve the same devices and sites. A pair key then stays secret unless every contributing centre colludes or is breached.

### 12.1 The manifest

The federation manifest lists the recognised centres.

| Field | Content |
| --- | --- |
| `manifest_version` | A number that only increases |
| `issued_at` | Time of issue |
| `centres` | For each: `centre_id`, name, operator, jurisdiction, endpoints and log public key |
| `signatures` | SLH-DSA signatures by centres' log keys |

- An app ships with a pinned manifest.
- An app MUST accept a newer manifest only if it is signed by at least two thirds of the centres in the manifest it currently trusts, rounded up.
- Each manifest is also recorded in every centre's log.

With one centre, that centre signs alone. Adding the second centre is therefore a decision of the first.

### 12.2 Independence

- Centres MUST NOT share secrets, key material or random sources with one another.
- Centres SHOULD have different operators and SHOULD sit in different jurisdictions.
- A device holds a separate account, chain key and grade at each centre.
- An introducer uploads to each centre separately. One QR code carries one seed per centre.
- A site holds a separate site chain and grade at each centre.

### 12.3 Combining contributions

First contact uses every centre the device and site share, up to four. Contributions are combined by XOR and bound to the list of contributing centres (section 10.3).

- If a centre is unreachable, the device proceeds with the rest, provided `min_centres` is met.
- If a ticket fails to open, the site MAY name its position in the failure response. The device MAY retry without that centre.
- Using more centres never lowers secrecy. It does raise the chance that one is unavailable.

### 12.4 What a single rogue centre can do

| Action | One centre of one | One centre of two or more |
| --- | --- | --- |
| Read a first contact | Yes | No |
| Read later sessions | Only by following the ratchet from first contact, in symmetric-only mode | No |
| Impersonate a site to a device | Not if the response is signed | No |
| Create pairings as an invented device | Yes | Yes, but only with its own contribution known |
| Take over an existing pairing | No (section 10.7) | No |
| Misstate a grade | Yes, for its own accounts | Yes, but the pair grade takes the other centres into account |
| Deny service | Yes | Only for itself |

Invented devices are harmless to secrecy because the channel is not identity: the site's own sign-in decides who a device belongs to.

### 12.5 Single-centre deployments

A deployment with one centre is valid and is the expected starting point. In that configuration:

- the centre can read first contacts, and can follow later sessions in symmetric-only mode;
- sites SHOULD sign first-contact responses, and devices require it (section 10.5);
- the app SHOULD tell the user that secrecy currently depends on one operator.

### 12.6 Removing a centre

When a manifest drops a centre, devices and sites delete their state for it. Existing pair keys are unaffected, since they no longer depend on any centre.

## 13. The registration log

Each centre keeps an append-only public log of everything that affects trust: sites, introducers, revocations, policy and manifests. Its purpose is to make a centre's misbehaviour visible.

### 13.1 Structure

The log is a Merkle tree over its entries, built as in Certificate Transparency (RFC 9162), with this hash:

```
LH(x)  = SHA-512(x)[0..32]
leaf   = LH(0x00 || entry)
node   = LH(0x01 || left || right)
```

Each entry is `header || index || time || type || body`.

### 13.2 Entry types

| Type | Body | Signed by |
| --- | --- | --- |
| 1 Manifest | A federation manifest | The centres (section 12.1) |
| 2 Policy | A policy table version: status per key-exchange identifier, and effective time | Log key |
| 3 Root | A root certificate and a record of its in-person seeding | Log key |
| 4 Introducer | A non-root certificate | Its parent |
| 5 Revocation | Section 6.6 | The revoker |
| 6 Site | Section 9.6 | Site identity key |
| 7 Site update | A change to a site's record | Site identity key |
| 8 Site recovery | A pending identity key replacement, with its waiting period | Two operators, countersigned by the log key |
| 9 Log key | A new log public key | The previous log key |

The log holds no user accounts, seeds, grades or tickets.

### 13.3 Tree heads

```
TreeHead = header || centre_id || tree_size || time || root_hash
STH      = TreeHead || Sign(log_sk, TreeHead)
```

A centre MUST issue a signed tree head at least every hour, and MUST serve inclusion and consistency proofs for any entry and any pair of tree sizes. The log is readable by anyone without authentication.

### 13.4 What a device checks

1. **Freshness.** A tree head used in a decision MUST be at most 24 hours old and signed by the log key in the manifest.
2. **Consistency.** The device remembers the last tree head it accepted from each centre, and MUST obtain a consistency proof from it to any newer one. A failure means the log was rewritten. The device MUST stop using that centre and alert the user.
3. **Site entries.** Before pairing, the device verifies an inclusion proof for the site's entry and follows its update entries, each signed by the identity key.
4. **Cross-checking.** When two or more centres list the same `site_id`, the device MUST check that they agree on the identity key. Disagreement MUST block the pairing.
5. **Introducer chains.** When checking an introducer (section 7.5), the device verifies inclusion of each certificate in the chain.

### 13.5 What a site should monitor

A site SHOULD watch every centre's log for entries that name its domain. An unexpected site, update or recovery entry is evidence of an attack or a mistake. The seven-day waiting period on recovery exists to give this monitoring time to work.

### 13.6 Witnessing

When more than one centre exists, each SHOULD countersign the others' tree heads at least daily, after checking consistency. A device SHOULD prefer tree heads that carry a countersignature. This makes it harder for one centre to show different logs to different devices.

### 13.7 Limits

- The log proves that an entry exists. It cannot prove that a revocation does not exist. Devices learn of revocations from centre notices and from reading the log.
- A centre can delay an entry. It cannot remove one without breaking consistency.
- The log makes misbehaviour detectable. It does not prevent it.

## 14. Lifecycle

State is never copied between devices. A new device gets a new account, and each recovery path adds fresh secret input.

### 14.1 Moving to or adding a device

1. For each centre, the old device picks a new `enrol_id` and a random 32-byte transfer secret `t`. It sends a transfer request in its centre channel, carrying `enrol_id`, the commitment to `t` and whether the old account should close.
2. The centre records a pending component with channel 4 and `source_grade` set to the old account's current grade. It expires after 10 minutes.
3. The old device shows a QR payload in the format of section 7.3, with zero introducer and batch fields and one `t` per centre.
4. The new device scans it and activates as in section 7.4. It receives a new account and chain key.
5. If closure was requested, the centre closes the old account when the new one completes its first exchange.

Not transferred: pair keys, the alias secret and any introducer signing key. The new device pairs with each site again, and the site's sign-in links it to the user. An introducer obtains a new certificate from its parent.

Implementations MUST exclude all Minicrypt state from cloud and device backups. A restored device enrols afresh.

### 14.2 Losing a device

The user enrols a new device from introducers, as a new user would. The user then closes the old account with the revocation secret (14.3) and removes the old device at each site through that site's sign-in.

### 14.3 Closing an account

| Method | How |
| --- | --- |
| From the device | A retire request in the centre channel |
| Without the device | Present `account_id` and the revocation secret `r` to the centre, over any transport. The centre checks `H(r)`. |

The app shows `account_id || r` once at activation, as a QR code and as words, for the user to keep offline. A closed account receives no more tickets.

Closing an account does not affect existing pair keys. Sites SHOULD let a signed-in user list and remove paired devices.

### 14.4 Suspected copying of device state

- A copy that is used advances the chain. The genuine device then finds its counter behind the centre's and its requests rejected. The app MUST treat repeated rejection of correctly formed requests as a sign of cloning and tell the user.
- A copy that only listens can follow the chain. Adding a fresh component (section 7.6) ends that, provided the copier does not also learn the new component.
- After either, the device SHOULD refresh its pairings (section 10.8).

### 14.5 Site compromise

If a site's servers are breached, the site MUST:

1. Add a key component at each centre, so ticket keys are fresh from the next epoch.
2. Rotate its online key.
3. Delete all pair records, which forces every device to pair again.

Stolen pair keys would otherwise let the thief impersonate the site to those devices.

### 14.6 Centre compromise

A breached centre exposes its chain keys and site chains. Recovery requires that:

- the centre rotates its log key, or is removed by a new manifest;
- every account and site at that centre adds a fresh component after the breach is closed;
- pairings made during the breach with that centre as the only contributor are refreshed.

Pairings that included another, unbreached centre remain secret.

### 14.7 A declared break

When a public-key algorithm is judged broken, each centre logs a new policy table. Then:

- affected components become void and grades are recomputed (section 5.6);
- apps prompt users whose grade fell to scan an in-person component;
- sessions move to symmetric-only mode where the site allows it;
- sites review `min_pair_grade`, since grade C may no longer mean anything.

### 14.8 Introducer events

- A lost introducer device is revoked by its owner's parent, with an effective time no later than the loss.
- An introducer whose grade falls below A can no longer upload batches until it is restored.
- Revocation of an ancestor with subtree scope revokes all descendants.

## 15. Wire formats

All structures are fixed-order binary. This section is authoritative where it differs from the summaries in earlier sections.

### 15.1 Encoding rules

- Fields appear in the order listed, with no padding or alignment.
- `name(n)` is exactly n bytes. `u8`, `u16`, `u32`, `u64` are big-endian integers.
- `bytes<uN>` is a length of type `uN` followed by that many bytes.
- `count * { ... }` repeats the group `count` times, where `count` is the preceding field.
- Grades are a `u8`: 4 is A, 3 is B, 2 is C, 1 is D. Zero is invalid.
- A receiver MUST reject trailing bytes, unknown types and out-of-range values.

### 15.2 Header and type registry

```
header = "MC"(2) || version u8 (=1) || suite u16 || type u8          6 bytes
```

| Type | Structure | Type | Structure |
| --- | --- | --- | --- |
| 0x01 | QrPayload | 0x30 | SessionOpen |
| 0x02 | BatchRecord | 0x31 | SessionAccept |
| 0x03 | ActivateRequest | 0x32 | Record |
| 0x04 | ActivateResponse | 0x33 | PskIdentity |
| 0x05 | ProvenanceRecord | 0x40 | IntroducerCert |
| 0x06 | SiteProvenance | 0x41 | OnlineKeyCert |
| 0x10 | ExchangeRequest | 0x42 | Revocation |
| 0x11 | ExchangeResponse | 0x50 | LogEntry |
| 0x20 | Ticket | 0x51 | TreeHead |
| 0x21 | FirstContact | 0x52 | Manifest |
| 0x22 | FirstContactResponse | 0x53 | PolicyTable |

### 15.3 Provenance record (72 bytes)

```
ProvenanceRecord =
    header(6) || enrol_id(16)
    || channel u8 || observed u8 || subtype u8 || kex u8
    || introducer_id(16) || root_id(16)
    || batch_time u64 || upload_grade u8 || source_grade u8
    || activated_on u32          days since 1970-01-01
```

Unused fields are zero. `SiteProvenance` has the same layout with `site_id` in place of `enrol_id`, the hop in `subtype`, and the operator's grade in `upload_grade`.

### 15.4 QR payload

```
QrPayload =
    header(6) || flags u8 || introducer_id(16) || batch_id(16) || enrol_id(16)
    || count u8 || count * { centre_id u16 || s(32) }
    || check(4)

flags bit 0: transfer payload (section 14.1). Other bits zero.
Length = 60 + 34 * count bytes.
```

### 15.5 Batch record

```
BatchRecord =
    header(6) || batch_id(16) || introducer_id(16)
    || channel u8 || subtype u8 || expires_at u64
    || n u8 || m u8 || m * { centre_id u16 }
    || n * { enrol_id(16) || m * { C(32) } }
```

### 15.6 Activation

```
ActivateRequest =
    header(6) || centre_id u16 || enrol_id(16) || device_nonce(32)
    || observed u8 || subtype u8 || kex u8 || tag1(32)

ActivateResponse =
    header(6) || account_id(16) || centre_nonce(32)
    || P(72) || grade u8 || tag2(32)
```

### 15.7 Centre channel

```
ExchangeRequest  = header(6) || centre_id u16 || account_id(16) || n u64 || sealed bytes<u32>
ExchangeResponse = the same layout, with type 0x11

request_body  = req_type u8 || payload bytes<u32> || zero padding
response_body = status u8 || grade u8
                || count u16 || count * { notice u8 || data bytes<u16> }
                || payload bytes<u32> || zero padding
```

| `req_type` | Request payload | Response payload |
| --- | --- | --- |
| 0 Ping | empty | empty |
| 1 Add component | `enrol_id(16) device_nonce(32) observed u8 subtype u8 kex u8 tag1(32)` | `P(72) tag2(32)` |
| 2 Batch upload | `BatchRecord bytes<u32>`, `batch_sig bytes<u16>`, `n * s(32)` | `accepted u8` |
| 3 Certificate upload | `IntroducerCert bytes<u16>` | `log_index u64` |
| 4 Ticket request | `site_id(16) bind(32)` | `k_c(32)`, `Ticket bytes<u16>`, `site_grade u8`, `site_entry bytes<u32>`, `proof bytes<u16>`, `sth bytes<u32>` |
| 5 Site component | `site_id(16)` | `component_ref(16) sk(32)` |
| 6 Transfer | `enrol_id(16) C(32) close_old u8` | empty |
| 7 Retire | empty | empty |
| 8 Fetch | `kind u8`, `key bytes<u16>` | `data bytes<u32>` |

| `status` | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Refused by quota or rate limit |
| 2 | Unknown or inactive site |
| 3 | Not eligible, for example below grade A for a batch |
| 4 | Malformed or failed a check |
| 5 | Temporarily unavailable |

### 15.8 Tickets and first contact

```
TicketHead = header(6) || centre_id u16 || site_id(16) || epoch u32 || ticket_id(16)
TicketBody = k_c(32) || bind(32) || device_grade u8 || issued_at u64 || expires_at u64
Ticket     = TicketHead(44) || sealed(97)                          141 bytes

FirstContact =
    header(6) || site_id(16) || bind(32)
    || count u8 || count * Ticket(141)
    || device_nonce(32)
    || sealed( alias(16) || mode u8 )                             33 bytes sealed

mode: 1 hybrid, 2 symmetric-only.

FirstContactResponse =
    header(6) || site_nonce(32) || fc_hash(64)
    || sealed( status u8 || pair_grade u8 || policy u8 )          19 bytes sealed
    || has_sig u8
    [ || OnlineKeyCert bytes<u16> || signature(29792) ]
```

### 15.9 Pair channel

```
SessionOpen   = header(6) || sid(16) || device_nonce(32)
SessionAccept = header(6) || site_nonce(32) || tag(32)
Record        = header(6) || sid(16) || seq u64 || sealed bytes<u32>
PskIdentity   = header(6) || sid(16)
```

### 15.10 Certificates, revocations and tree heads

```
IntroducerCert =
    header(6) || introducer_id(16) || public_key(64) || parent_id(16) || root_id(16)
    || depth u8 || may_delegate u8 || quota_total u32 || quota_open u32
    || not_before u64 || not_after u64 || signature(29792)

OnlineKeyCert =
    header(6) || site_id(16) || online_pk(64)
    || not_before u64 || not_after u64 || signature(29792)

Revocation =
    header(6) || introducer_id(16) || effective_time u64
    || scope u8 || reason u8 || signer_id(16) || signature(29792)

TreeHead = header(6) || centre_id u16 || tree_size u64 || time u64 || root_hash(32)
```

Each signature covers every byte before it in the same structure.

### 15.11 Label registry

Every label used with `MAC`, `Derive`, `KDF` or `Sign`:

```
MC1 mix              MC1 commit           MC1 activate         MC1 site activate
MC1 act1             MC1 act2             MC1 chain            MC1 revoke
MC1 req key          MC1 req iv           MC1 resp key         MC1 resp iv
MC1 ratchet          MC1 site chain       MC1 site epoch       MC1 ticket
MC1 tkt              MC1 pair             MC1 pair root        MC1 pair chain
MC1 fc req           MC1 fc resp          MC1 fc sig           MC1 session id
MC1 session          MC1 accept           MC1 accept key       MC1 d2s
MC1 s2d              MC1 pair ratchet     MC1 tls psk          MC1 channel binding
MC1 introducer       MC1 site             MC1 dv
```

Several labels share a prefix. To keep every use unambiguous, a label is always encoded as a one-byte length followed by its bytes, wherever it is passed to H, MAC, Derive, KDF or Sign.

### 15.12 Test vectors

None are included yet. They will be generated from a reference implementation, and no implementation should be treated as conforming until it reproduces them.

## 16. Security arguments

The arguments below are informal. No part of this design has a formal proof or an independent review.

### 16.1 Assumptions

|  | Assumption |
| --- | --- |
| A1 | HMAC-SHA-512 is a pseudorandom function. HKDF-Extract is pseudorandom when either its salt or its input key is secret and uniformly random. |
| A2 | AES-256-GCM is a secure authenticated cipher when no key and nonce pair repeats. |
| A3 | SLH-DSA signatures cannot be forged. |
| A4 | SHA-512 is collision resistant. |
| A5 | Random sources are unpredictable, and seeds from different sources are independent. |
| A6 | Keys that the protocol deletes are unrecoverable. |

No assumption concerns public-key cryptography.

### 16.2 Arguments by protocol

**Activation (7.4).** The exchange reveals only MAC tags under a key derived from `s`. With 256 bits of entropy in `s`, guessing is infeasible (A1). Each tag covers the full transcript, so both sides agree on the provenance record or the exchange fails. `CK_0` is pseudorandom to anyone without `s`.

**Mixing (3.2, 7.6).** `k XOR s` is uniformly random to anyone who lacks either value, given independence (A5). The KDF then yields a pseudorandom key bound to the context (A1). A rogue introducer who chooses `s` cannot bias the result without knowing `k`.

**Centre channel (8).** Each exchange key seals one message (A2). The ratchet is one-way (A1), and old chain keys are deleted (A6), so later theft does not expose earlier exchanges. A forged or replayed request cannot advance state, because it either fails to open or matches the stored hash.

**Tickets (10.2).** Each ticket has a unique key derived from the epoch key and a random identifier. The sealed body is bound to the centre, site, epoch and identifier through the associated data. Epoch keys are derived one-way, so a stolen site key does not open earlier tickets.

**First contact (10.3 to 10.5).** `K_0` depends on the XOR of all contributions. It is secret if one contribution is, which requires that centre to be honest and both its legs to be secret. The sealed request proves the device holds every contribution. The sealed response proves the site opened every ticket. Request and response use different keys, and the response covers a hash of the request, which prevents reflection and mismatch.

**Site binding.** With two or more centres, impersonating the site requires every site chain. With one centre, the online-key signature binds the response to the identity key in the log (A3).

**Pair channel (11).** Session keys depend on `PK_i` and fresh nonces from both sides. The commit rule means only a party holding the session secret can advance the site's state. Old chain keys are deleted on commit and confirmation.

**Grades (5).** A grade is a function of recorded facts and public policy. It is honest if the records are. A device's own copy of each record, bound into its keys, stops a centre changing one silently. With several centres, the pair grade does not rest on any one centre's word.

**Unlinkability.** Aliases are outputs of a pseudorandom function under a key only the device holds (A1). Session identifiers are derived from a chain key and change each session.

**Accountability.** A batch signature covers the commitment to each seed. An introducer cannot deny an enrolment, and a centre cannot invent one (A3).

### 16.3 What is not established

- **No formal model.** The protocols have not been analysed symbolically or computationally, alone or composed.
- **The dual-PRF assumption in A1** is stronger than the standard HMAC assumption and deserves specific review, since `Mix` depends on it.
- **AES-GCM is not key-committing.** A party who knows the keys can craft a ciphertext that opens under two of them. Whether a rogue centre can exploit this in tickets has not been examined.
- **The sealed binding adds no fresh entropy.** A stolen pair key stays useful to a passive thief until the pairing is refreshed.
- **Epochs depend on clocks.** A site with a badly wrong clock derives the wrong ticket keys, and the 15-minute overlap is a guess.
- **Hash-based signatures are sensitive to fault attacks.** A signer that can be made to miscompute may leak key material.
- **Optical provenance is self-reported.** A relayed QR code is recorded as optical.
- **Two colluding introducers** know a grade A account's whole key at one centre.
- **Denial of service** is possible at every network-facing step and is mitigated only by rate limits.
- **Traffic metadata** such as addresses and timing is not hidden.
- **Implementation risks**, including side channels and deletion on flash storage, are outside this draft.

## 17. Reserved extension: the one-time-pad level

Suite MC1 assumes hash functions and block ciphers hold. A future suite may remove that assumption for selected data, at the cost of one byte of shared pad per byte protected.

### 17.1 When it would matter

- If symmetric primitives themselves were broken.
- For secrets that must outlast every computational assumption, whatever the state of cryptanalysis.

### 17.2 What would carry over unchanged

- Components, provenance records and grading (section 5).
- XOR combination of components and of centre contributions, which is already unconditional.
- Introducers, the delegation tree and the accountability model, as long as hash-based signatures hold.
- The identifiers and message framing of section 15.

### 17.3 What would have to change

| MC1 mechanism | One-time-pad replacement |
| --- | --- |
| 32-byte seed components | Bulk pad material, delivered on physical media or by long optical transfer |
| Derived keys and ratchets | Pad consumed by offset and erased after use |
| AES-256-GCM | XOR with pad for secrecy, plus a one-time polynomial MAC |
| Counters | Pad offsets, with separate regions for each direction |
| Tickets | A redesign, since a site cannot derive per-ticket keys |
| Signatures and the log | Unavailable if hash functions fail. No replacement is proposed. |

### 17.4 What is reserved now

- Suite identifier `0x00F0`.
- Bit 1 of the QR payload flags, to mark a payload that references pad material.
- Channel value 5 and the unused `subtype` values in provenance records.

An implementation of MC1 MUST NOT describe itself as providing unconditional security.

### 17.5 Open design questions

Pad delivery format, pad accounting between many servers, defence against forcing a peer to exhaust its pad, the field for the one-time MAC, and how a site would hold pad for each device are all unspecified.

## 18. Non-normative companion: example site sign-in

This section suggests how a site can build sign-in on the pair channel. It is an example, not part of the protocol.

### 18.1 The principle

A pairing proves that the same device has returned. It says nothing about whose device it is. A site turns a pairing into a signed-in session by linking the alias to an account, using a method the site already trusts.

### 18.2 Pattern A: link the pairing

1. On a new pairing, the site treats the device as anonymous.
2. The user signs in inside the pair channel with the site's existing method, such as a password or an emailed code.
3. The site records the alias against the account.
4. Later sessions from that alias are signed in without further steps, for as long as the site's policy allows.

This needs no additional cryptography. The site SHOULD offer a list of linked devices and a way to remove one.

### 18.3 Pattern B: a hash-based passkey

For stronger assurance, the device holds a signing key for each site.

1. After linking, the device generates an SLH-DSA key pair and sends the public key inside the pair channel.
2. To sign in or approve a sensitive action, the site sends a random challenge. The device returns:

```
Sign( sk, "MC1 signin" || site_id || cb || challenge )
```

3. The site verifies the signature against the stored public key.

Including the channel binding `cb` (section 11.6) means a signature made in one channel is useless in another. The smaller SLH-DSA-SHA2-128s parameter set, with signatures near 8 KB, may suit this use.

### 18.4 New and lost devices

- A new device pairs afresh and is linked by Pattern A, or approved from an already linked device.
- A lost device is removed from the account's device list. Its pair record is deleted.

### 18.5 Using grades

- A site MAY require a higher pair grade for sensitive actions than for browsing.
- A site SHOULD NOT show secrets to a pairing below its `min_pair_grade`, even if the user is signed in.

### 18.6 Demo plugins

Suggested reference integrations, each small enough to read in one sitting:

| Plugin | Does |
| --- | --- |
| Phoenix Plug | Serves the well-known documents, handles first contact, runs the sealed binding, and exposes the alias, pair grade and channel binding to the application |
| Sign-in example | Implements Pattern A on top of the Plug, with a device list page |
| Native client library | Wraps the shared core for iOS and Android apps that talk to their own backend |

## 19. Open issues and review checklist

Twenty issues are known to be unresolved. The first six should be settled before any implementation is used outside testing.

### 19.1 Open issues

| # | Issue | Why it matters | Suggested next step |
| --- | --- | --- | --- |
| 1 | Independent cryptographic review | Nothing here has been checked by a qualified third party | Commission a review of sections 7 to 11 and 16 |
| 2 | Formal analysis | Composition errors are invisible in prose | Model activation, first contact and the pair ratchet in a protocol verifier |
| 3 | Patent overlap | A patented system exists that also uses pre-shared keys with multiple hubs | Obtain a freedom-to-operate opinion before release |
| 4 | AEAD key commitment | AES-GCM lets a key holder craft ciphertexts valid under two keys | Assess the ticket format, and consider a committing construction |
| 5 | The dual-PRF assumption | `Mix` relies on it | Have a reviewer confirm it, or change `Mix` to two nested HMAC calls |
| 6 | Reference implementation and test vectors | Prose leaves ambiguities | Build the shared core and publish vectors for every derivation |
| 7 | Validating sites after a break | Domain validation uses DNS and TLS | Define in-person validation by a root introducer |
| 8 | Proving absence of revocation | The log cannot show that no revocation exists | Evaluate a verifiable map alongside the log |
| 9 | Proximity of optical scans | A QR code can be relayed | Specify a two-way scan within a short time limit |
| 10 | Healing in the sealed binding | It adds no fresh entropy | Consider mixing in the outer TLS exporter in hybrid mode |
| 11 | Browser support | Browsers cannot use external pre-shared keys | Design the helper or proxy, and engage browser vendors |
| 12 | TLS pre-shared key import | The binding should follow current guidance for external keys | Check section 11.4 against RFC 9257 and RFC 9258 |
| 13 | Metadata at centres | A centre sees each first contact | Study batching, delay or blinded ticket requests |
| 14 | Governance | Who runs the first centre, picks roots and signs manifests | Write a governance charter before a second centre joins |
| 15 | Quotas and incentives | The numbers are guesses, and introducers are unpaid | Pilot with a few organisations and measure |
| 16 | Abuse of the TLS component path | It is open to anyone | Define rate limits and optional device attestation |
| 17 | Signature cost | SLH-DSA signatures are about 30 KB and slow to produce on phones | Benchmark, and consider smaller parameter sets for introducers |
| 18 | Clock handling | Epoch keys depend on time | Specify clock sources and tune the overlap from measurements |
| 19 | Transfer grading | The mapping from `source_grade` to class is loosely stated | Tighten section 5.4 with worked examples |
| 20 | Site re-grading | How an operator's later grade change affects a site component is not fully defined | Extend section 5.6 to site components |

### 19.2 Review checklist

- [ ] Every derivation in sections 7 to 11 uses a distinct label and binds all context an attacker could vary
- [ ] No key seals two messages, except session direction keys with a counter nonce
- [ ] Every state change on a centre or site follows a successful authentication of the message that caused it
- [ ] Every retry path is idempotent and cannot be used to force a state change
- [ ] A device never changes state in response to an unauthenticated error
- [ ] Each deletion rule is implementable on real storage
- [ ] The grade rules cannot be satisfied by components that share a single point of knowledge
- [ ] Re-grading terminates and gives the same result regardless of evaluation order
- [ ] A rogue centre's capabilities match the table in section 12.4 and no more
- [ ] The log checks in section 13.4 detect a centre that shows different logs to different devices
- [ ] Wire formats in section 15 are unambiguous and reject malformed input
- [ ] Symmetric-only mode has no hidden dependence on public-key cryptography, including in transport and software update

### 19.3 References

Cited by identifier. None of these documents was re-read while writing this draft, so each reference should be checked against the published text.

- RFC 2119, requirement key words
- RFC 5869, HKDF
- RFC 8446, TLS 1.3
- RFC 9257, guidance for external pre-shared key usage in TLS
- RFC 9258, importing external pre-shared keys for TLS 1.3
- RFC 9162, Certificate Transparency version 2
- FIPS 197 and NIST SP 800-38D, AES and GCM
- FIPS 180-4, SHA-512
- FIPS 205, SLH-DSA
