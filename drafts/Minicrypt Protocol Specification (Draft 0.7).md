# Minicrypt Protocol Specification (Draft 0.7)

Nov 28, 2026 · James Tippett, Claude Fable 5.2 · reviewed by Gemini 4 Neon and ChatGPT Astra 6.2

Contributions: James Tippett conceived and directed the design and made every decision. Claude Fable 5.2 wrote the text, the models, the proofs and the code. Gemini 4 Neon reviewed Drafts 0.3, 0.5 and 0.6, the changes between them, and the combiner's reduction. ChatGPT Astra 6.2 reviewed Drafts 0.1 and 0.5. Section 2.1 lists what each review found.

## 1. Status and scope

Draft 0.7 changes one function. Every merge of secrets in Minicrypt goes through a combiner (section 5.3), and until now its security rested on a condition that each use had to meet. Writing out the proof showed that three of the six uses did not meet it once an attacker was active. No key was exposed. The combiner now binds every input into every term, so its property holds for every use by one proof, and nothing is asked of a caller. Every value that comes out of the combiner changes, and no byte layout does. The draft also says two things that writing the HTTP profile showed it had left out: what a site replies to a record it cannot use, and which TLS key exchanges each identifier stands for. Section 13.6 sets out what the models, the prover, the proof and the two codecs establish.

Minicrypt lets two parties who have never met establish and maintain a shared symmetric key without relying on public-key key agreement or encryption. It uses hash-based signatures, which rest on hash functions alone. While public-key key agreement still holds, it also mixes that in, so that a deployment is safe if either holds.

### 1.1 Who it is for

The first users are assumed to be technically minded people who run their own services. Operators and users are often the same people. They have console access to their servers, will scan a code at a meetup, and prefer keys that feed protocols they already trust over a new transport.

The wider public is expected to follow quickly if it becomes necessary. Network components let any device start at once (section 6.2), and components added later raise its level without a new start (sections 6.6 and 8.4).

### 1.2 What this draft specifies

| Layer | Status |
| --- | --- |
| 1. Symmetric association | Fully specified and modelled, site key components included. Wire formats executed. |
| 2. Federated introduction | Fully specified and modelled. First contact is also analysed symbolically against an active attacker. Wire formats executed. |
| 3. Pair key | Fully specified and modelled. Wire formats executed. |
| 4. Provenance and assurance | Model and interfaces specified |
| 5. Transparency and governance | A small first version described. Protocols deferred. |

### 1.3 Changes since 0.6

1. **The combiner binds every input into every term** (section 5.3). The condition Drafts 0.1 to 0.6 asked of every use is gone, with its three rules and the line in each section that said which rule applied (sections 6.6, 6.10, 7.4, 8.2 and 8.4).
2. **The combiner's property has a proof**, from the two assumptions the draft already made about its hash (section 13.7).
3. **A site answers a record it cannot use with `Refused`, or with nothing** (sections 8.2 and 12.2). An empty data record means nothing by itself (section 12.8).
4. **The key exchanges of TLS are matched to key-exchange identifiers** (section 5.9).
5. **How messages travel over HTTP is in a profile of its own**, *Minicrypt over HTTP* (sections 8.6 and 12.10).
6. **The header version is 7.** No layout changes.

### 1.4 Conventions

MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in RFC 2119. The suite is still called MC1. This draft is not compatible with earlier ones, and its header carries a new version number.

## 2. How this draft was made

Every change to the protocol's behaviour in this draft was first reproduced as a fault, then fixed in a model, then given a test and a deliberately re-introduced bug that the test must catch. Only then was the text changed. Every byte layout was written by two programs and compared.

### 2.1 The reviews

| Review | Of | Main findings | Outcome |
| --- | --- | --- | --- |
| 1 | Draft 0.1 | A signature did not stop a single centre impersonating a site. Federation could be downgraded silently. Device transfer could not work as written. First contact and sessions had no transactional state machine. | 14 findings, 11 accepted in full and 3 in part. Fixed in 0.2. |
| 2 | Draft 0.2 | The device could not build the assurance record. Advance could strand a pairing. Sessions shared a record identifier. A generation number could stop a site. | All confirmed. Fixed in 0.3, which was written from a model. |
| 3 | Draft 0.3 | The checklist contradicted section 7.5. Site activation failed across an hour boundary. A refresh from T to F left the tolerance undefined. A cancel naming a past time stranded the pairing. | All confirmed. Fixed in 0.4. |
| 4 | The changes after review 3 | The combiner's condition failed at the site. The request hash under the signature is needed in hybrid mode. Two ends could store different policies. Three more ways to strand a site. | All confirmed. Fixed in 0.4, except one that waits for layer 5 (section 6.10). |
| 5 | Draft 0.5, by two reviewers separately | A cancelled refresh could commit. A device stored a claim from outside the tag that covers it. Nothing compared a ticket's policy version. A breach that began between two tickets was missed. Section 12.1 could not place one of its own rules. | All confirmed and fixed in 0.6. Two proposals were declined, and section 7.1 and section 12.10 say why. |
| 6 | Draft 0.6, then the combiner's proof | No fault in Draft 0.6. The Rust core's signatures had been compared with nothing. Of the proof: its three schedules are real, there is no fourth, and the step that rests on a hash collision is right. | The signatures now equal OpenSSL's (section 2.7). The combiner of section 5.3 is adopted in this draft. |

### 2.2 The executable model

The model implements layers 1 to 3 with real primitives, and separately explores the state machines under every ordering of loss, delay and replay. It is in the project's `model/` folder.

| Check | Result |
| --- | --- |
| Centre channel, all orderings (211 states) | Invariant holds. No dead ends. |
| Draft 0.2 advance, as written | Fails in 3 to 4 steps, in both readings of the text |
| Advance and refresh (1,544 states; 16,476 at larger bounds) | Invariant holds. The two sides can always resynchronise and clear a pending refresh. |
| Concrete model | 42 tests pass |
| Randomized hostile schedules | 400 runs, 1,288 commits, 533 refreshes committed before the device knew. No dead pairing. |
| Key and nonce reuse | Audited in every test. No violation, apart from one test that reuses a key on purpose. |
| Three schedules that broke the condition of Draft 0.6's combiner | One breach each under that function. None under this one. |
| Deliberately re-introduced bugs | 48 of 48 caught |
| Every refusal in the model, removed in turn | 69 of 71 make a test fail. The other 2 are kept, each for a written reason. |

The pair-key invariant is: the site's key is always one the device holds or can derive, and the site is at most one generation ahead.

Section 6.10 was modelled first as Draft 0.3 stated it. That reproduced four faults, one of them fatal to a site's association. The model keeps those rules behind a switch, so each fault can still be shown.

### 2.3 The symbolic model

First contact is analysed in Tamarin, against an attacker who controls the network and can take a centre's keys, a site's ticket keys, a site's signing key, a device's association keys, and the secrets of a broken key exchange. It is in the project's `symbolic/` folder.

| Check | Result |
| --- | --- |
| One centre, symmetric-only | 12 lemmas verified |
| One centre, hybrid | 15 lemmas verified |
| Two centres, symmetric-only | 12 lemmas verified |
| Two centres, hybrid | 15 lemmas verified |
| Six deliberately broken variants | Each fails as expected |

Section 13.6 says what these proofs establish and lists the nine abstractions they rest on.

### 2.4 What the models forced

None of these was planned. Each came from code or a proof that would not work otherwise.

1. The pair root has two stages (section 7.4).
2. A refresh carries no hybrid input (section 8.4).
3. A site's reply names its key, not only its generation (section 8.3).
4. A pending refresh does not end by a clock. That rule was modelled and rejected. Drafts 0.3 to 0.5 ended it by a cancel record, and this draft by an advance (section 8.4).
5. A refresh commits only if both sides would build the same assurance record.
6. An active single centre fails against first contact in hybrid mode (section 4.2).
7. Every derivation keys HMAC with the secret (sections 5 and 13.1).
8. A later site component is mixed with a derived value, not with a chain key, so that a late response cannot strand the site (section 6.10).
9. A site keeps and resends every activation request it has sent (section 6.10).
10. The combiner binds every input into every term (section 5.3).

### 2.5 What was wrong on paper

Two claims in Draft 0.3 were arguments that no test exercised. Both were wrong.

- Section 7.4 said the first stage of the pair root met the combiner's condition. It did not at the site.
- The request hash under the site's signature was thought redundant in hybrid mode. It is required.

The fourth review found both. The model's audit and a mutation check confirm them, and would have found them if a test had exercised them. A claim in this draft that no test or proof exercises should be read as unverified. Section 13.6 says which those are.

Draft 0.4 had four more of the same kind, found when section 12 was first run.

- Its model wrote `kex_bit` into every request and had no rule for it. It sent 1 with no hybrid input, against four statements in the text, and its site accepted that.
- Its model wrote `mode` and never read it. It sent 1 in symmetric-only mode. The text had no rule to break.
- Its model checked the sealed profile against the head, and the text never said to. No test covered the check.
- Its model refused a request under profile T with more than one ticket. The steps of first contact did not say to, and no test covered that either.

None of the four changed a key. Each is now a rule in the text with a test and a re-introduced bug behind it.

Draft 0.5 had more, and this time they were counted. Two reviewers were asked to find a fifth, and found several. The device stored the claim of an add response from outside the tag that covers it. Nothing compared a ticket's policy version with anything. One rule assumed the life of a ticket, and no rule checked it.

A program then put the reviewers' question to every refusal in the model. It removes each in turn and runs the tests. At its first run, 52 of 82 could be removed with every test still passing. Among them were the device's check of `tag2` in an add response, a site's signature on a request for a component, and the check that a first-contact response names the request it answers.

| Of the 52 | What was done |
| --- | --- |
| 36 | Given a test. Most needed a centre that lies in one field and is honest in the rest, which the tests could not build before. |
| 7 | Removed. Five were redundant, because another check always refuses first. Two could not be reached. |
| 7 | Checks on the shape of a message. The codecs of section 12 own those, and the program now leaves them out. |
| 2 | Kept without a test, each for a reason written beside it |

A passing test suite had been read as evidence for every line of the model. It was evidence for the lines the tests reached.

Draft 0.6 had three more, and a proof found them. Section 5.3 gave the combiner a condition, and sections 6.6, 7.4 and 8.4 each said in one line why their use met it. Writing the proof meant asking of each use what makes the other inputs equal whenever the key, its tag and the context are. For those three, nothing did.

| Use | Who can break the condition | How |
| --- | --- | --- |
| Adding a component (section 6.6) | A holder of the device's chain key, on the network | It makes the device and the centre hold different chain keys at one counter, then carries an honest add between them. Each combines the new seed beside its own chain key. |
| The first stage of the pair root (section 7.4) | One centre of two | It seals one contribution in its ticket and hands the device another. The honest centre's contribution is combined beside each. |
| Refresh (section 8.4) | A holder of the pair key, on the network | As for the chain key: it forks the pair key, then carries an honest refresh across. |

Each runs in the model, whose audit records the breach. The audit had run in every test and had never been given these schedules. In none of the three does the attacker learn a key. What failed was the hypothesis that the security of the output rested on. This is the fault of Draft 0.3's stage 1 again, and the per-use argument has now been wrong four times. So this draft has no per-use argument: the function meets the condition itself.

### 2.6 What the models do not show

The executable model checks agreement, recovery and key hygiene between honest parties. The symbolic model checks secrecy and authentication of first contact only, with a perfect combiner. Signatures are a stand-in in the first and ideal in the second. ML-KEM is absent from both. Each transaction is assumed atomic. Section 13.6 lists these limits in full.

### 2.7 The wire formats, executed

Until Draft 0.5 no code used the byte layouts of section 12. Three programs now do, and each was written from a different starting point. Both codecs were brought to this draft from its text, separately, as they were to the last.

| Program | Written from | Covers |
| --- | --- | --- |
| The executable model | The design, over four drafts | Behaviour of layers 1 to 3, with simplified layouts |
| A codec in Python | The text of the draft alone, by an author who saw neither of the others | Every structure of section 12 and every formula it needs |
| A core library in Rust | The text and the model | The primitives, the combiner, every formula and every structure, with real SLH-DSA, X25519 and ML-KEM-768 |

| Check | Result |
| --- | --- |
| Rust core against the model: every value derived in a run through layers 1 to 3, in both profiles and both modes | 158 values, all equal |
| Rust core against the Python codec: every structure encoded from the same fields, then decoded | 164 cases over 33 structures, equal byte for byte in both directions |
| The same, for every formula | 157 derivations equal |
| Malformed inputs | 578 refused by both, 232 edge cases accepted by both, no difference |
| Layers 1 to 3 carried end to end in these structures | Passes, on an attacker's requests too |
| Rust core against OpenSSL: the key exchange, and for each `sig_alg` a key pair from a seed, a deterministic signature and a hedged one | Equal, the signatures byte for byte |
| Faults put back into the Rust core, one at a time | 154 of 154 caught |

Where the two codecs disagreed about Draft 0.4, the text was ambiguous, and it now decides. Where both made the same guess, the text was silent, and it now says what they guessed.

Three of the faults put back swap two fields in a writer and its reader together, so that the broken program still reads what it writes. Only the comparison between the two codecs catches those. One takes the three parts of a signing seed in another order, and only the comparison with OpenSSL catches that.

Brought to this draft separately, the two codecs gave the same value for every call to the new combiner at the first comparison, and the Rust core matched the model's trace at its first run. Each author had marked the same two sentences of section 5.3 as open: what a term message is, and when `prk` is erased. Each had read them the same way, and the text now says both.

Brought to Draft 0.6 separately, the two codecs agreed on every input at the first comparison. Each author had marked the same five sentences of section 12 as readable two ways, and each had read them the same way: whether a decoder compares a ticket's two times once it can see them, whether it compares `fc_hash` with the request, whether it looks inside what a fetch returns, whether `n` in an issue record has a range, and whether an identifier is accepted on a channel that has none. The text now says what both read. That is the second kind of finding above, and it is the kind that agreement alone hides.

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

Every pairing is made under exactly one profile, recorded with it.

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
| Intercepts and alters first contact | Cannot learn the pair key or impersonate either side. It can only make first contact fail. | Learns the pair key. It cannot stand in for the site at first contact, because the site signs every response. Holding the key, it can then impersonate either side inside sessions. |
| Recorded first contact, and the key exchange is later broken | Recovers the pair key and everything after it | Not applicable |
| Opens a pairing of its own with the site | Can | Can |

The last row is by design. A new pairing carries no identity (section 7.6), so a centre that pairs with a site as if it were a device gains nothing a stranger would not have.

The hybrid-mode column holds under three conditions:

1. The hybrid key exchange of section 5.6 is unbroken at the time.
2. Hash-based signatures hold.
3. The device pinned the site's identity key without relying on that centre alone (section 7.2).

The reason is in section 7.5: the site signs its key-exchange share together with a hash of the device's exact request, which contains the device's share. A centre that substitutes either share produces a response the device rejects. The symbolic model proves this for first contact, and the executable model runs the attack as a test (section 13.6).

Rules:

- A device MUST show which profile a pairing uses.
- There is no fallback. A first contact that cannot meet profile F fails.
- A refresh MAY raise a pairing from T to F. Nothing moves a pairing from F to T (section 7.1).
- If both centres of a two-centre pairing collude, profile F gives what profile T gives.

### 4.3 What several centres do not protect against

- **A shared introducer.** One QR code carries a seed for every centre. A device whose legs each rest on a single introducer, which is level 2, has handed that one person its chain keys at all of them. That introducer can read the device's symmetric-only pairings under either profile. Only level 3, which needs two unrelated introducers, removes this.
- **A site's single operator**, in the same way, until the site reaches level 3.
- **Every contributing centre colluding.**
- **A compromised endpoint.**

An app MUST NOT describe profile F as protection from one's own introducer.

### 4.4 Modes

| Mode | When | What the pair key is made from |
| --- | --- | --- |
| Hybrid | While policy trusts the hybrid key exchange | The centres' contributions and the hybrid input of first contact |
| Symmetric-only | When policy does not, or by choice | The centres' contributions alone |

Hybrid mode is the default from first deployment. The mode is recorded with each pairing and fixed when the pairing is made. A refresh does not change it (section 8.4). A site publishes which modes it runs for new pairings (section 10.3).

**The mode does not say what carries a pairing's sessions.** While policy trusts a public-key exchange, Minicrypt traffic SHOULD also run inside ordinary TLS, whichever mode the pairing was made in. A site publishes which carriers it offers (section 10.3), and a pairing made in either mode uses any of them. A pairing made in hybrid mode goes on over plain transport if the site stops offering TLS, as it may after a declared break (section 11.4). A sealed session is as strong over one carrier as over another.

Draft 0.5 tied the two together: it fixed the mode for the life of a pairing, and chose the carrier by the mode. A pairing made in hybrid mode could then never leave TLS.

### 4.5 Invariants

|  | Invariant |
| --- | --- |
| I1 Pair secrecy | A pair key is unknown to the adversary if at least one input to it stayed unknown to that adversary throughout its exposure history |
| I2 Peer authentication | A party accepts a pairing, session, advance or refresh only with a peer that holds the same key, and a device accepts a pairing only for the site identity it has pinned |
| I3 Downgrade resistance | Neither endpoint accepts a weaker profile, fewer centres, a weaker suite or a lower assurance floor than its stored policy |
| I4 Forward secrecy | Theft of current state does not expose exchanges completed before the bounds in section 13.3 |
| I5 Recovery | After a compromise, new secret input that is independently authenticated starts a key lineage the attacker cannot follow |
| I6 State safety | No key and nonce pair seals two different plaintexts |
| I7 Agreement | A site's pair key is always one the device holds or can derive, and the site is at most one generation ahead |
| I8 Assurance soundness | No assurance level exceeds what its recorded evidence supports, when at most the tolerated number of centres lie |
| I9 Identity continuity | A pinned site identity cannot change for a device without the device's owner acting |
| I10 Unlinkability | Protocol data does not let two sites decide that two pairings belong to one device, unless they collude with a centre |
| I11 Accountability | Every issued component is attributable to the introducer that authorised it. This proves issuance, not delivery. |

I6 and I7 are checked mechanically by the executable model. I1 and I2 are proved for first contact in the symbolic model. The rest are argued in section 13.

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
- A field named in a formula is encoded as section 12 encodes it. `centre_id` is a `u16`. A counter `n` is a `u64`. `g`, `E` and `policy_version` are `u32`. `profile`, `mode`, `count`, `hybrid_flag`, `kex_bit` and `sig_alg` are one byte each.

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
    T    = H(ctx) || u8(n) || tag_1 || ... || tag_n
    b_i  = HMAC-SHA-512( k_i, "MC1 combine bind" || tag_i || T )          64 bytes, for each i
    B    = T || b_1 || ... || b_n
    prk  = XOR over i of  HMAC-SHA-512( k_i, "MC1 combine" || tag_i || B )      64 bytes
    out  = Derive(prk, "MC1 combine out", 32)

tag = kind u16 || id(16)        18 bytes
```

| `kind` | Input | `id` |
| --- | --- | --- |
| 1 | A device's chain key | `account_id` |
| 2 | A device seed component | `enrol_id` |
| 3 | A site key component | `component_id` |
| 4 | A centre's contribution | `centre_id`, right-aligned in 16 bytes |
| 5 | X25519 output from the hybrid key exchange | Zero |
| 6 | A pair key | `pairing_id` |
| 7 | A refresh root | `pairing_id` |
| 8 | The contribution root of a first contact | The first 16 bytes of `bind` |
| 9 | ML-KEM output from the hybrid key exchange | Zero |
| 10 | The value a site derives from its chain key for a later component (section 6.10) | `site_id` |

- `n` MUST be between 1 and 8. Every `k` MUST be 32 bytes. Tags within one call MUST be distinct.
- The order of inputs is fixed by each use. Contributions are in ascending `centre_id`. The bindings in `B` are in the order of the inputs.
- Each `b_i` is the whole 64 bytes of the HMAC output. `B` is 65 + 82 × `n` bytes.
- A binding is an intermediate value, as `prk` is. A party MUST NOT send or store either, and erases both before the call returns. A test may hold them.

**Property.** The output is indistinguishable from random to anyone who lacks one input that is uniformly random, even if that party chose every other input and the context, and whatever other calls are made with the same input. Section 13.7 proves this from two assumptions: that HMAC-SHA-512 is a pseudorandom function, and that SHA-512 is collision resistant.

**Why it holds.** The term keyed by the unknown input is pseudorandom and masks the rest, provided no two different calls ask for that term at the same message. The message holds a binding of every input. A binding is HMAC under its own input's key, so two different keys give two different bindings unless SHA-512 collides. Two calls that differ in any input therefore differ in every term's message.

**Nothing is asked of a caller.** A use chooses its context to say what the key is for. The combiner's property does not depend on that choice.

**Every secret stays in the key position.** A binding is keyed by its own input, as a term is. What appears in the message of another input's term is the binding, which is an HMAC output, not a key.

**What Drafts 0.1 to 0.6 did.** They had no bindings: each term covered `T` alone. The property then held only if no two calls shared a key, its tag and the context while differing in another input, and each use had to show that. Two outputs that broke the rule came from internal values with a difference the attacker could compute, which the assumption about HMAC does not cover. Draft 0.3 broke the rule in the first stage of the pair root. Draft 0.6 broke it in three uses, each against an active attacker (section 2.5). No key was learned in any of them.

An implementation MUST include a test that two calls which differ in one key and in nothing else share no term message. A term message is what a term's HMAC is computed over: `"MC1 combine" || tag_i || B`.

**Hybrid inputs.** An X25519 output is not uniformly random, so for that one input the argument is a heuristic about HMAC as an extractor. An ML-KEM shared secret is uniform. No secrecy claim in symmetric-only mode depends on either.

### 5.4 The cipher

AES-256-GCM-SIV seals every object. Most keys seal exactly one message, with nonce `Z12`. If rolled-back state makes a key seal a second, different message, the cipher reveals only whether the two were equal. That limits the damage. It does not make rollback safe.

| Limit | Value |
| --- | --- |
| Application data in one session record | 16,384 bytes |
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
| 2 | SLH-DSA-SHA2-128s | 32 bytes | 7,856 bytes | Non-root introducers, by default. Online keys, where size matters more than signing speed. |
| 3 | SLH-DSA-SHA2-128f | 32 bytes | 17,088 bytes | Online keys, by default. Non-root introducers, where signing speed matters more than size. |

- A forged signature is useful only at the moment it is presented. Unlike a secret, it cannot be harvested now and broken later. Short-lived keys therefore do not need the margin that long-term keys do.
- `sig_alg` 2 and 3 are NIST category 1, and `sig_alg` 1 is category 5 (5.7). FIPS 205 makes that claim for a key that signs at most 2^64 messages, and does not state it in bits.
- **Online keys default to `sig_alg` 3.** A site signs once for every first contact, so signing time sets how many it can serve. On two desktop processors one core signs in about 100 ms with `sig_alg` 2 and about 5 ms with `sig_alg` 3 (section 14.1). The cost is a signature of 17,088 bytes in place of 7,856, sent once for each pairing and held in the site's response store until the tickets expire (section 7.5). On an Apple M1 Max, verifying takes about 0.1 ms with `sig_alg` 2 and 0.3 ms with `sig_alg` 3.
- **Introducers default to `sig_alg` 2.** An introducer signs once for each issue record, and every device that takes one of its components fetches that signature. Signing time on a phone is not yet measured.
- Verifiers MUST accept both.
- **Signers MUST use the hedged variant of FIPS 205**, which that standard makes the default. It draws fresh randomness for every signature. Verification is the same for both variants. Test vectors use the deterministic variant so that they repeat.
- Certificates are referenced by `cert_id` and fetched once.
- A signer SHOULD verify its own signature before releasing it, because hash-based signers can leak key material when a computation is faulted. The signing times above do not include that.
- Every message an online key signs begins with a label of its own, so that a signature made for one purpose cannot serve another.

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
- The site MUST check the device's ML-KEM encapsulation key as FIPS 203 requires before it encapsulates to it.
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
| 5 to 14 | Not defined in this draft. Broken until a policy table defines one and trusts it. |
| 15 | Unknown. Always treated as broken. |

A `kex_bit` field holds a bit number from 0 to 15, or 255 for none.

**On a TLS connection**, the identifier is that of the handshake that made the connection's keys. Sections 6.2 and 6.10 record it for a component that crossed one. The table is a rule for the party that records an identifier. A decoder still accepts every identifier from 0 to 15 (section 12.1).

| Key exchange of the connection | Identifier |
| --- | --- |
| A classical group alone, such as `x25519` or `secp256r1`. Any version of TLS before 1.3. | 0 |
| A hybrid of a classical group and ML-KEM, such as `X25519MLKEM768` | 1 |
| ML-KEM alone | 2 |
| Anything else, or an exchange the party cannot learn from its TLS library | 15 |

A centre behind a proxy that ends TLS takes the identifier from that proxy, over a path its operator controls, or records 15.

**Records are open.** A component record, a site's component record and a leg claim may name an identifier this draft does not define. A receiver MUST accept it, keep it and hash it as it stands, and give it no credit until its policy table trusts it. The rule of section 9.3 already does this: a bit that policy does not trust adds nothing. So a centre can record an exchange that did not exist when a client was written, and that client goes on working. Bit 15 is never trusted.

**The exchange a pairing runs is closed.** In a first-contact request and in an assurance record, `kex_bit` is 1 or 255 (section 7.5). Another exchange there would mean other shares and other derivations, and needs a new version of this specification.

Draft 0.5 closed both. A centre that recorded a new identifier would then have had its tickets refused by every client written earlier.

### 5.10 Rules for all implementations

- **Store before send.** A party MUST durably store new state before sending any message that depends on it.
- **One writer.** Each account, site key and pairing MUST have one authoritative writer at a time.
- **Atomic steps.** Where this draft lists steps as one transaction, all take effect or none do.
- **Constant time.** Tags and keys MUST be compared in constant time.
- **Generic failures.** A failed check MUST NOT reveal which check failed.
- **No state change on unauthenticated input.** One exception is stated: a request for a network component makes a centre hold one seed for a short time, in a store of its own (section 6.2).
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
| `subtype` | For optical: 1 shown just in time, 2 held in an offline batch, 3 printed, 4 kiosk. Zero for every other channel. |
| `kex_bit` | For network: the key-exchange identifier (section 5.9). 255 for every other channel. |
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

An issue record is for channel 1 or 2. The other two channels have no introducer. The `enrol_id` values of a record are distinct. A centre refuses a record that repeats one, or that names one it already holds (section 5.7).

**Network components** need no introducer. A device sends a `ComponentRequest` to a centre over TLS. The centre picks an `enrol_id` and a seed, and returns them in a `ComponentReply` (section 12.4).

- The centre records the component with channel 3 and the key-exchange identifier of the connection the request arrived on.
- An unused network component expires 600 seconds after it is issued, like one shown just in time.
- Both sides record the key-exchange identifier they observed, and the centre MUST reject activation if they differ.
- The request is not authenticated. A centre limits how many it answers, and answers `Refused` to the rest (section 12.2).
- A centre keeps unused network components in a store of fixed size, apart from every other pending component. A flood of requests then fills that store and nothing else: it cannot push out a component issued in person. When the store is full the centre answers `Refused`.
- A network component is used once. The centre checks its expiry when it is used, and erases the seed when it expires.
- A centre issues none while network components are suspended (section 11.3).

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
- The device MUST verify `tag2`, and check that `R` names the `enrol_id` it sent and shows the three values it observed.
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
AK = Derive(s, "MC1 activate" || centre_id || enrol_id, 32)         as in 6.4, from the new seed

AddRequest  = enrol_id || device_nonce || observed_channel || observed_subtype || observed_kex || tag1
    tag1 = MAC(AK, "MC1 add1" || centre_id || account_id || n || AddRequest without tag1)
AddResponse = centre_nonce || R || claim || tag2
    tag2 = MAC(AK, "MC1 add2" || T_add)

T_add = "MC1 add" || centre_id || account_id || n || AddRequest || AddResponse without tag2

CK_r     = Derive(CK_n, "MC1 ratchet", 32)                           the ratchet of 6.8
CK_{n+1} = Combine( T_add, [ (1, account_id, CK_r), (2, enrol_id, s) ] )
```

- `AddRequest` is the 83-byte payload of the request, and `AddResponse` the 138-byte payload of the response (section 12.6). Neither includes `req_type`, a length prefix or padding.
- `tag1` covers the 51 bytes of the request payload before it. `T_add` ends with the 106 bytes of the response payload before `tag2`.
- In an exchange that adds a component, the next chain key is the combination above and not `CK_r` alone. `CK_r` is deleted with `CK_n`.

Both tags are keyed from the new seed. The centre applies the combination inside the exchange transaction. The device applies it after verifying the response. A wrong `tag1` produces an authenticated refusal, and the exchange completes without mixing. The centre counts it against the component as in an activation, and voids the component after three (section 6.4).

**The two claims.** A successful add response carries a claim twice: in the response body, as every response does (section 12.6), and inside `AddResponse`, where `tag2` and the new chain key cover it. Both describe the account after the exchange. A centre MUST write them equal.

**The device checks a successful add response before it stores anything:**

1. `tag2`.
2. `R` names the `enrol_id` it sent and shows the three values it observed.
3. The two claims are equal.

If a check fails the device changes no state and resends its request, as it does for a response that does not open (section 6.8). A response forged by someone who holds the old chain key and not the new seed fails here, and the centre's own response then completes the exchange. If the centre's own response fails, the account cannot continue at that centre, and the device offers the recovery below.

Draft 0.5 named none of these checks but the tag. Its model stored the claim from outside `tag2`, and no test ran the tag.

**Recovery from passive exposure.** If an attacker has copied the chain key and only listens, adding a component it does not learn ends its access.

**Recovery from active compromise.** If the attacker is using the account, the genuine device's counter falls behind and its requests are refused. The procedure is:

1. Activate a new account from fresh components. It inherits nothing.
2. Close the old account with the revocation secret.
3. Pair again with each site. The site's own sign-in links the new pairing to the user.

A device MUST treat repeated refusal of well-formed requests as a sign of cloning and offer this procedure. The sign cannot be authenticated: a centre that cannot open a request answers with a bare `Refused` (section 12.2), and anyone on the network can send one. So the device offers the procedure and never starts it unasked, and it SHOULD first try again over another network.

### 6.7 Moving to a new device

1. The old device picks one `enrol_id` for the transfer, and `t = rand(32)` for each centre. It sends the `enrol_id` and that centre's `t` in a transfer request in each centre channel.
2. The centre stores `t` as a pending component with channel 4, linked internally to the old account. It expires after 10 minutes.
3. The old device shows a QR payload with the transfer flag set, that `enrol_id`, a zero `introducer_id` and one `t` per centre.
4. The new device activates as in 6.4 and receives a new account.
5. If closure was requested, the old account closes when the new one completes its first exchange.

**What a transfer shows the centres.** Every centre named in a transfer sees the same `enrol_id`. Centres that compare notes can tell from it that their accounts, old and new, belong to one device. They can already tell that from the `bind` of any request under profile F (section 7.3), and from a QR payload issued for several centres. A device that wants two of its accounts kept apart transfers them with separate payloads.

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

- The device opens a response with the head it expects as associated data: its own centre, account and counter. A response to anything else does not open.
- One response is checked further before it completes an exchange: a successful answer to an add request (section 6.6).

| Centre holds `n`, request has `m` | Action |
| --- | --- |
| `m = n`, and it opens | In one transaction: execute, seal the response, store `H(Request)`, the response, `CK_{n+1}` and `n+1`, delete `CK_n`. Send only after commit. |
| `m = n`, and it fails to open | Refuse. No change. |
| `m = n-1`, and `H(Request)` matches | Resend the stored response |
| Otherwise | Refuse. No change. |

- When an account is retired, its final response is kept for 24 hours.
- **What a device may conclude.** A response that opens is the only confirmation there is. `Refused`, or silence, says nothing, and the device keeps its request and resends it. Two operations can end with no confirmation. A device that has stored a retire request treats the account as closed from then on, whether or not the response ever arrives, and builds nothing more on it. A revocation (section 6.5) has no reply that can be authenticated, because `r` is no longer secret once it has been sent. It may be sent again.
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

This section is rewritten from the model. As Draft 0.3 stated it, four things went wrong: an activation that straddled an hour boundary was refused, a lost reply blocked a site for good, an old request could be replayed to the same effect, and a response that arrived late left the association dead. Each is a test in the model, shown under the old rules and under these.

#### Getting a component

The centre assigns each component a `component_id` and a secret `sk`.

| Path | How it is requested | How it is authenticated |
| --- | --- | --- |
| TLS | The site's server sends a `SiteComponentRequest` over TLS, and the centre answers with a `SiteComponentReply` | The request is signed with the site's online key |
| Operator relay | The operator's device asks in its centre channel, and the operator carries the component to the server | By the operator's centre channel. The centre records which account asked. |

Rules for the centre:

- **One at a time.** It MUST refuse a new component for a site while one is unused, or while a change of generation is scheduled.
- **A dated request.** A `SiteComponentRequest` carries a time and a nonce, and the signature covers the label `"MC1 site comp"` and every preceding byte. The centre MUST refuse it if the time differs from its own clock by more than 300 seconds, or if it has seen the nonce. It remembers a nonce until 600 seconds after the time the request names.
- **The same reply to the same request.** While the component is unused, a repeat of the request that produced it gets the same reply. This holds only over a connection whose key-exchange identifier equals the first one's. Otherwise the centre MUST refuse, because the secret would have crossed two exchanges.
- **Expiry.** An unused component expires 3,600 seconds after it was issued. The centre MUST check this whenever it looks at the component: on a repeat, on activation, and when another is asked for.
- **Cleaning up.** When a component is used, voided or expired, the centre MUST delete the stored reply that holds its secret.

#### Activation

```
AK = Derive(sk, "MC1 site activate" || centre_id || site_id || component_id, 32)

Site -> Centre   SiteActivateRequest =
    header || centre_id || site_id || component_id || site_nonce
    || observed_path || observed_hop || observed_kex || E
    || site_auth || tag1
    site_auth = MAC(Derive(SC_E, "MC1 site auth", 32), every byte before site_auth)
    tag1      = MAC(AK, "MC1 act1" || all preceding bytes)

Centre -> Site   SiteActivateResponse =
    header || centre_nonce || SiteComponentRecord || claim || tag2
    tag2 = MAC(AK, "MC1 act2" || T)

T = SiteActivateRequest || SiteActivateResponse without tag2
```

`E` is the site's current epoch by its own clock. `site_auth` is zero for a site's first component. For every later one it proves that the sender holds the site's current chain key, so an intercepted component cannot be activated by someone else.

The centre MUST make its checks in this order:

1. `tag1`. A failure counts against the component.
2. The observed path equals the one the centre recorded. For the TLS path, `observed_kex` equals the key-exchange identifier the centre recorded.
3. `E` is the centre's own epoch or the next one. Otherwise it refuses, and the refusal does not count.
4. `site_auth`, under the chain key of the epoch named. If that is the next epoch, the centre derives its key for this check only. A failure counts.

Three counted failures void the component. Steps 3 and 4 apply to every component after the first. For a first component there is no chain key yet, so the centre checks only that `site_auth` is zero.

- **Why the order matters.** Someone without `sk` is stopped at step 1 and gets three tries. Someone who has only `sk` gets three tries at step 4. Nobody gets unlimited guesses at anything secret.
- **The site checks the response.** `tag2`, against one of the requests it has sent. That the record names this component and this site, and shows the observed values of that request. For a later component, that `g` is one more than its own. If a check fails it changes nothing and goes on resending.
- **Why step 4 may look ahead.** Deriving the next epoch's chain key from the current one is correct only if no change of generation takes effect in between. The one-at-a-time rule guarantees that. An implementation MUST NOT relax one without the other.

#### Generations and epochs

An epoch is one hour: `E = floor(time / 3600)`. A generation `g` counts changes to the key's lineage.

```
First component, g = 1:   SC at E_eff = Derive(sk, "MC1 site chain" || H(T), 32)
Each epoch:               SC_{E+1}    = Derive(SC_E, "MC1 site epoch", 32)
Ticket key:               TK_E        = Derive(SC_E, "MC1 ticket" || g, 32)

Later component, g + 1:   m           = Derive(SC_E, "MC1 site mix" || component_id, 32)
                          SC at E_eff = Combine( T, [ (10, site_id, m), (3, component_id, sk) ] )
```

In the last two lines `E` is the epoch the request names.

- The centre's response names `E_eff` and `g`. `E_eff` is the centre's current epoch for a first component and its current epoch plus two for a later one. Until then the old generation carries on.
- The site computes `m` when it builds the request. It keeps `m`, `sk` and the request until it holds the response. The centre computes `m` when it accepts the request.
- Each side MUST delete `m` and `sk` as soon as it has computed the new chain key. The centre does that when the change takes effect. The site does it then, or when the response arrives if that is later.
- The new chain key is secret if either the old chain key or `sk` is.
- The site deletes `SC_E` on stepping forward and `TK_E` 900 seconds after epoch E ends. The centre deletes both when the epoch ends.
- For 900 seconds after a generation change takes effect, the site accepts tickets under the old generation for the previous epoch and the new generation for the current one.
- **A ticket naming any other generation or epoch is refused silently**, like any other invalid ticket. The generation field is not authenticated until the ticket opens, so it MUST NOT trigger any change of state. A site MAY alert its operator if such refusals become frequent.
- All servers of a site MUST read `g`, `E` and `SC` from one authoritative store.

**Why `m` and not a chain key.** Draft 0.3 built the new key from the old chain key at the epoch before the change. A site that had not yet heard when the change would take effect went on stepping its chain and deleting old keys. If the response reached it after the change, the key it needed was gone, and the centre had already moved on. With `m`, the site needs nothing from the old chain after it builds the request, so it can finish however late the response is. `m` is one output of a pseudorandom function keyed by the chain key, under a label used for nothing else. It opens no ticket and yields no other chain key.

#### Retrying

- A site stores each activation request before sending it, and resends it unchanged.
- A site MAY build a new request for the same component only when its own clock has entered a later epoch than its last request names, and not later than two hours after it received the component.
- A site MUST keep every request it has sent for a component, and MUST resend all of them, until one is answered by a valid response. The centre may have accepted any of them, and the site needs that request's bytes to use the response.
- An identical request receives the identical response. The centre MUST keep its latest activation response for a site until that site activates a later component, which it can do only once it holds the key this response leads to.
- A response that arrives after `E_eff` is still good. The site computes the chain key at `E_eff` and steps forward to the present. Until it does, it cannot open tickets of the new generation at that centre.

#### Not yet specified

- **Giving up.** A site MUST NOT discard `m`, `sk` or its requests for an unanswered activation unless it knows the centre accepted none of them. Nothing in this draft tells it that. A refusal it cannot authenticate looks the same whether the request never arrived or was accepted and the replies were blocked. An authenticated status reply from the centre is needed, and will be specified with layer 5.
- **How an operator is authorised** to fetch components for a site. The intended rule is a record signed by the site's identity key (section 10).
- **`observed_hop` is the site's own statement.** The centre cannot check whether a component was typed at a console, and a site's level depends on it.
- **A site whose clock is slow** refuses tickets for the new epoch until its own clock reaches it.

## 7. Layer 2: federated introduction

Layer 2 turns a device's and a site's separate associations into one pair key that both hold, under a trust policy neither side can be talked down from.

### 7.1 Trust policy

Each endpoint holds its own policy and never takes the other's word for it.

| Setting | Meaning | Default |
| --- | --- | --- |
| `profile` | F or T (section 4.2) | F for a device with associations at two or more centres under different operators. T otherwise. |
| `min_centres` | Contributions required | 2 under F, 1 under T. Under F a value below 2 is read as 2. |
| `tolerance` | How many contributing centres may be lying | 1 under F, 0 under T |
| `min_assurance` | The lowest assurance level accepted (section 9.5) | 1 |
| `max_age_days` | How many days an assurance record counts before a refresh is needed | 0, meaning it never expires |

- **Device policy** changes only when the device's owner changes it.
- **Site policy** is signed by the site's identity key and published through layer 5. A device MUST take it from there. A site's own advertisement is a hint and is never trusted.
- Two centres with the same operator count as one contribution.

**The effective policy** of a pairing is the stricter of the two in every setting.

| Setting | The stricter value |
| --- | --- |
| `profile` | F |
| `min_centres`, `tolerance`, `min_assurance` | The larger |
| `max_age_days` | The smaller of those that are not zero. Zero only if all are zero. |

- The device computes it from its own policy and the site's published one. The site computes it from its own policy and the device's, which the request carries sealed.
- The whole effective policy is written into the assurance record (section 9.4), which both ends must build identically. Two ends that disagree on any setting therefore cannot complete a first contact or a refresh.
- It is stored with the pairing.
- **The device's settings are requests.** They reach the site sealed under a key the centres can compute (section 7.4). The site reads them as a request for something stricter, and they can never lower a setting of its own. They are not evidence of what the device's owner agreed to. An altered request is caught at the device, which stops at step 1 on a response that names another request (section 7.5).
- **A tolerance at or above the number of contributions is allowed.** The centres then count for nothing (section 9.5), and the record rests on the key exchange: level 1 while policy trusts it, and 0 after. With no hybrid input the level is 0, and the default `min_assurance` of 1 refuses the request. One review asked for a rule that the tolerance be below the count. A device under profile T that would sooner count on the key exchange than on its one centre asks for exactly this, and the record says so in its own fields.

**At a refresh**, the effective policy is the stricter of three: the stored one, the device's current one and the site's current one. The result replaces the stored policy when the refresh commits.

- A refresh MAY raise a pairing from T to F, and MAY raise any other setting.
- A refresh MUST NOT lower any setting. A refresh that names profile T for a pairing stored as F is refused.

No fallback:

- If too few centres can be reached, first contact fails. The device MUST NOT continue with fewer.
- A failure response never says which ticket failed. It is the `Refused` message of section 12.2, which says nothing.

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

- The response repeats every field of the ticket body that the device needs to build the assurance record.
- `expires_at` is `issued_at` plus 600 seconds, exactly.
- The claims are those of section 9.3, as that centre evaluates them now.
- `policy_version` appears once per ticket. An endpoint MUST refuse a ticket whose `policy_version` is older than one it already holds from layer 5. The device checks this on the ticket response, and the site checks it again when it opens the ticket.
- The centre deletes `k_c` once the response is sealed, and keeps no record linking the account to the site.
- A centre limits how many tickets it issues to one account and for one site, and answers the rest with status 1 (section 12.6). Every ticket a site accepts costs it a signature and a stored response (section 7.5).

**The device checks each ticket response before it builds a request on it:**

1. The head of the ticket, which is in the clear, names the centre it asked and the `site_id` it asked for.
2. `policy_version` is not older than the one it holds.
3. `expires_at` is `issued_at` plus 600.
4. `device_claim` is no higher than its own records support (section 9.3).

It does not compare either time with its own clock (section 8.5). The rest of the ticket is sealed to the site, which makes the same checks of the life and the version when it opens it.

**Why the life is checked.** A centre writes both times. A site keeps a replay entry and a response for each ticket until 600 seconds after it expires (section 7.5), so a centre that wrote a life of ten years made every site it served keep both for ten years. The model shows this under Draft 0.5's rules. In Draft 0.5 no receiver checked the life, and section 12.7 said so.

### 7.4 The pair root

The root is built in two stages, because the device does not have the site's key-exchange share until the response arrives.

```
ctx_pair = "MC1 pair" || site_id || bind || profile || mode || identity_hash
           || count || centre_ids in ascending order || H(tickets) || hybrid_flag || kex_bit

Stage 1, contributions only:
    K_c      = Combine( ctx_pair, [ (4, centre_id, k_c) for each centre, ascending ] )
    K_fc_req = Derive(K_c, "MC1 fc req", 32)

Stage 2:
    K_0 = K_c                                                        symmetric-only mode
    K_0 = Combine( ctx_pair || device_share || site_share,           hybrid mode
                   [ (8, bind[0..16], K_c), (5, 0, y_x), (9, 0, y_m) ] )

    K_fc_resp = Derive(K_0, "MC1 fc resp", 32)
    PK_0     = Derive(K_0, "MC1 pair chain" || pairing_id || H(AR), 32)
```

- `tickets` is the bytes of every ticket, joined in the order the request carries them.
- `identity_hash` is defined in section 12.9. `AR` is the assurance record of section 9.4.
- The request is sealed under a key the centres could compute. That is acceptable: its sealed part holds policy fields that need integrity, not secrecy from the centres.
- The response and the pair key depend on `K_0`, which in hybrid mode no centre can compute.
- Both sides delete every `k_c`, both ephemeral private keys, `K_c` and `K_0` once `PK_0` is stored.

**The context names the tickets and the shares.** The combiner does not need it to (section 5.3). It ties each root to the request as it was sent.

**What was wrong in Draft 0.3.** The combiner then had a condition: no key combined twice under one context beside different other inputs. Draft 0.3 left the tickets out of the context and said stage 1 met the condition, because each contribution is made for one ticket. That holds for a device. It does not hold for a site, which computes `K_c` before it knows whether the request will commit. An attacker who is one of two centres could send a site two requests with the same `bind` and the same honest ticket, each beside a different ticket of its own. The site would combine the honest contribution twice under one context with different companions, which is exactly what the condition forbade. Each ticket was reserved only on commit, so the replay store did not prevent it. The model's audit reproduces this under the old context. Naming the tickets cured it at the site. It did not at the device, which takes each contribution from the ticket response and not from the ticket: a centre can seal one value and hand over another. That is one of the three faults behind this draft's combiner (section 2.5).

### 7.5 First contact

```
FcHead       = header || site_id || bind || profile || mode || hybrid_flag || kex_bit
               || count || count * Ticket || device_nonce [ || device_share ]
FirstContact = FcHead || Seal(K_fc_req, Z12, FcHead,
                              device_policy || refresh_of || base || ar_hash)
```

`refresh_of`, `base` and `ar_hash` are zero for a new pairing. Section 8.4 defines them for a refresh. `kex_bit` is 255 whenever `hybrid_flag` is zero.

**The mode and the hybrid input go together.**

| Request | `mode` | `hybrid_flag` | `kex_bit` | `device_share` |
| --- | --- | --- | --- | --- |
| New pairing, hybrid mode | 1 | 1 | 1 | Present |
| New pairing, symmetric-only mode | 2 | 0 | 255 | Absent |
| Refresh | The mode the pairing was made in | 0 | 255 | Absent |

- A site MUST refuse a request that fits no row.
- A site MUST refuse a new pairing in a mode it does not run.
- The mode is in `ctx_pair` and in the assurance record, so nobody can change it in transit. These rules say who checks it against what. Draft 0.4 had none, and its model sent `mode` 1 in every request.

**The site processes a first contact as one transaction:**

1. If `H(FirstContact)` is in its response store, return the stored response and stop.
2. Check the head: `site_id`, the profile, and the mode against the table above.
3. Check the tickets as a set. The head of each names this site. They are in strictly ascending order of centre, so no centre appears twice. Under profile T there is exactly one (section 4.2).
4. For each ticket: resolve the ticket key for its `g` and `E` (section 6.10) and open it. Check that its `bind` is the request's, that its `policy_version` is not older than the one the site holds, that `expires_at` is `issued_at` plus 600, and that the site's clock is no more than 300 seconds before `issued_at` and no more than 300 after `expires_at`.
5. Check that no `(centre_id, ticket_id)` pair is in the replay store.
6. Derive `K_c` and open the sealed part. Refuse a request whose sealed `profile` differs from the `profile` in its head. Outside a session, refuse a request whose `refresh_of` is not zero.
7. Work out the effective policy (section 7.1). Refuse unless the tickets come from at least `min_centres` distinct operators, which under profile F is never fewer than two. Evaluate assurance (section 9.5), and refuse a level below `min_assurance`.
8. Choose `pairing_id = rand(16)`, complete the key exchange if hybrid, build `AR`, derive `K_0` and `PK_0`.
9. Sign the response. Then, together: reserve every ticket in the replay store, store the response under `H(FirstContact)`, and store the pairing as pending.

If any step fails, nothing is stored. Replay entries and stored responses are kept until 600 seconds after the latest ticket expiry, which step 4 bounds. They MUST survive restarts and be shared by all servers.

**What Draft 0.5's steps did not say.** That each ticket names the site: section 12.7 said step 3 checked it, and step 3 did not. That the order is strict. That step 7 counts the tickets against the effective policy. Read as written, the steps recorded a sealed `min_centres` of 2 under profile T beside one ticket. The model made all three checks. Nothing checked the life of a ticket.

```
FcRespHead = header || pairing_id || site_nonce || H(FirstContact) || cert_id [ || site_share ]
FcResponse = FcRespHead || Seal(K_fc_resp, Z12, FcRespHead, AR)
             || sig_alg || Sign(online_sk, "MC1 fc sig" || FcRespHead || H(AR))
```

- The site signs every first-contact response, and only after step 7, so that only requests backed by valid tickets cost a signature.
- In hybrid mode the response is about 18 KB with `sig_alg` 3, the default for online keys, and about 9 KB with `sig_alg` 2. The online key certificate is fetched once by `cert_id` and cached.
- A retry of the same request returns the same bytes. The site never builds a second response to one request.
- A site SHOULD bound how many requests it takes past step 7 at one time, and how many pending pairings it holds. Two copies of one request that arrive together SHOULD cost one signature. Each costs about 5 ms of signing and up to 18 KB kept for twenty minutes. Tickets gate that cost and do not bound it: only the centres' limits do (section 7.3). A site that asks for `min_assurance` 2 is out of reach of accounts made from network components alone.

**The device then:**

1. Checks that the response names the hash of the request it stored.
2. Builds the assurance record it expects: the `pairing_id` from the response head, the effective policy it computed, and its own tickets' claims and times.
3. Verifies the certificate against the pinned identity key, and the signature against the certificate, over the response head and the hash of the record from step 2.
4. Completes the key exchange if hybrid, and derives `K_0`.
5. Opens the sealed part and checks that it is byte-for-byte the record from step 2.
6. Derives `PK_0` and stores the pairing as pending.
7. Opens a session and advances at once (section 8.3). The pairing becomes active on each side when that side first verifies a session record from the other.

The device checked each ticket when it received it (section 7.3). Nothing is stored before step 6. If any check fails, the device discards the attempt. A site deletes a pairing still pending after 24 hours.

**Why the profile is checked twice.** The site reads the profile in the head before it can open anything, and uses it to decide how many tickets to expect. The device's policy, sealed, names a profile too. The effective policy takes the stricter of the two. A device could ask under profile T with one ticket and seal a policy naming F. Without the check in step 6, the site would then record a federated pairing that one centre made. The model runs this.

**Why the signature comes first.** The site's share is not authenticated until the signature is checked. Draft 0.3 had the device run the key exchange on it first. The device can check the signature early because it can build the record itself, and the signature covers only the record's hash.

**Why an active centre fails.** The site signs the response head, which contains its share and a hash of the request it received. The request contains the device's share. If a centre replaces the device's share, the hash in the signed response is not the hash of what the device sent, and the device stops at step 1. If it replaces the site's share, the signature fails at step 3. It cannot forge the signature, so it cannot place itself in the exchange.

**Why the signature covers the request hash.** It is needed in both modes, for different reasons.

- *Symmetric-only mode.* A centre can compute `K_0`. Without the hash under the signature, it could take a response the site signed for one request and re-seal it as the answer to another. The device would finish a pairing on a response made for a different request.
- *Hybrid mode.* While the key exchange holds, nobody else can compute `K_0`, and the sealed response ties the request to the response through that key. Once the key exchange is broken, a centre that also learns the device's ephemeral secret is in the same position as in symmetric-only mode. The hash under the signature is what keeps the two ends in agreement then.

The symbolic model finds the first attack when the hash is removed. The second runs as a test in the executable model (section 13.6).

### 7.6 Pairing identifiers and linking

- Every first contact that is not a refresh creates a new `pairing_id`. A site never issues the all-zero value, which in `refresh_of` means a new pairing.
- A new pairing carries no user identity. A site links it to an account only through its own sign-in performed inside that pairing's channel, or through approval sent inside an already linked pairing's channel.
- A site MUST NOT link, merge or replace pairings on the strength of any identifier a client supplies.

### 7.7 Failure cases

| Case | Outcome |
| --- | --- |
| Too few centres reachable | First contact fails. No downgrade. |
| A ticket is invalid, expired, replayed, or names an unexpected generation | Generic refusal. The device requests fresh tickets. |
| The mode does not match the hybrid input, or the site does not run it | Generic refusal |
| The request or response is lost | The device resends identical bytes until its tickets near expiry, then starts again with new ones |
| The two sides compute different assurance records | The signature does not match the device's record, and the device stops at step 3. The site's pending pairing expires. |
| The device holds an old copy of the site's policy | The same as the row above. The device cannot tell this from a forgery (section 14.1). |
| The identity key differs from the pin | Blocked until the owner decides |
| A centre alters either key-exchange share | The device stops at step 1 or 3 |

## 8. Layer 3: the pair key

Layer 3 keeps one key per pairing, moves it forward, mixes in new roots, and hands session keys to whatever protocol carries the data. Centres play no part in it.

### 8.1 State

| Side | Stored per pairing |
| --- | --- |
| Device | `pairing_id`, `site_id`, the mode, generation `i`, `PK_i`, at most one pending refresh, the assurance history, the effective policy |
| Site | `pairing_id`, the mode, generation `i`, exactly one `PK_i`, status (pending or active), the assurance history, the effective policy |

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

- Each session has its own `sess_id`, so a receiver always knows which key opens a record.
- `seq` is a `u64` starting at 0 in each direction. A receiver MUST refuse any record that is not the next in sequence.
- A site accepts a `SessionOpen` only for the `sid` of its current generation.
- A valid `SessionAccept` is fresh proof that the site holds the key behind that `sid`, because the MAC covers the device's new nonce.
- A site that cannot use a record replies `Refused`, or nothing (section 12.2): one that is malformed, names no session the site holds, is not the next in sequence, does not open, or opens to content that is malformed. A device does not reply to a record it cannot use. Neither reply is authenticated, and neither changes what the device holds about the pairing.
- `sid_i` is the same between two advances, so an observer can link those sessions. In hybrid mode it travels inside TLS.

| Record `type` | Sent by | Payload |
| --- | --- | --- |
| 0 Data | Either | Application bytes |
| 1 Advance | Device | The base generation |
| 2 Refresh | Device | A first-contact request (8.4) |
| 3 State | Site | Its generation and the `sid` of its current key |
| 4 Close | Either | Empty |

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
- An advance is also how a device gives up a refresh (section 8.4).

An advance adds no new secret. Anyone who holds `PK_i` can compute every later key until a refresh. Section 13.3 states what this costs.

### 8.4 Refresh

A refresh mixes a new root from the centres into an existing pairing. It is a first-contact request (section 7.5) sent as a record inside a session, with three fields set:

| Field | Value |
| --- | --- |
| `refresh_of` | The `pairing_id` |
| `base` | The device's generation `i` |
| `ar_hash` | The first 32 bytes of `H(AR')`, the assurance record the device expects |

A refresh has no hybrid input, so `hybrid_flag` is zero and `kex_bit` is 255. Its `mode` is the mode the pairing was made in, whichever that is.

```
R'       = Derive(K_c', "MC1 refresh root", 32)
PK_{i+1} = Combine( "MC1 refresh" || pairing_id || u64(i+1) || H(FirstContact') || H(AR'),
                    [ (6, pairing_id, PK_i), (7, pairing_id, R') ] )
```

**The policy of a refresh** is the stricter of the pairing's stored policy, the device's current policy and the site's current policy (section 7.1). Both sides compute it, and `AR'` carries it.

**The device** builds `AR'` from its ticket responses and that policy, computes the key above, and stores it as pending with the request and the policy, before sending. It MUST NOT start a refresh while another is pending.

**The site** runs steps 2 to 7 of section 7.5. Step 1 does not apply, because a refresh has no stored response to return. It commits only if all hold:

- `refresh_of` is this session's pairing and `base` equals its generation.
- The request has no hybrid input.
- The request names the pairing's mode.
- The request does not lower the stored profile.
- The tickets and the assurance level meet the refresh's policy.
- The assurance record the site builds hashes to `ar_hash`.

On success, in one transaction, it reserves the tickets, stores generation `i+1`, the new key and the new policy, deletes `PK_i` and appends `AR'` to the history. It replies with a state record in every case. No new pairing is created. No response is built or stored, and no signature is made, since the session already authenticates both sides.

The device replaces its stored policy when it adopts the refresh key, and not before.

The modes a site runs decide which new pairings it accepts. They do not bear on a refresh. A site that has stopped running hybrid mode still refreshes the pairings it made in it, as section 11.4 needs. Turning a mode off therefore retires nothing. A site that wants the pairings made in a mode gone deletes them (section 8.8), and their devices pair again.

- **Why `ar_hash`.** If the two sides built different records, the site would move to a key the device cannot derive. Checking first means a disagreement refuses the refresh and changes nothing. Because the record carries the whole policy, this also stops the two ends committing with different policies.
- **Why no hybrid input.** The device must store its pending key before sending. With a key exchange it could not compute that key until the site replied, and a lost reply would leave the pairing dead.

**Giving up a refresh.** A device that no longer wants a pending refresh, or cannot tell what became of it, advances (section 8.3). There is no other way, and no record for it.

1. The device sends an advance record naming its generation `i`.
2. If the site had already committed the refresh, its state record names the refresh key, and the device adopts that. The refresh happened.
3. If not, the advance moves the site to generation `i+1` under the advance key. The device adopts it and deletes the pending key.
4. From then on the refresh names a generation that is past. It cannot commit, whenever it arrives and whatever its tickets say.

The device deletes the pending key only when the site has proved which key it holds, by a state record or by accepting a session (section 8.5). Until then it keeps every candidate.

- **Why this needs no list and no time.** A refresh commits only at the generation it names, and a site's generation never returns to a value it has left.
- **The cost** is one advance, which a device in use makes every hour in any case.
- No clock on the device is involved. A rule based on waiting for the tickets to expire was modelled and rejected (section 2.4).

**What Drafts 0.3 to 0.5 did.** The device sent a cancel record, and the site kept a list of cancelled requests. In Draft 0.3 the record said how long to keep the entry, and one naming a time already past was forgotten at once. Drafts 0.4 and 0.5 kept an entry for 1,800 seconds, on the argument that a refresh request stays acceptable for at most 1,200: 600 of ticket life and 300 of clock difference on each side. A centre writes both times of a ticket, and no receiver compared them. A ticket with a long life, or one dated an hour ahead, was still acceptable after the entry was gone. The refresh then committed, and the device had deleted the key it needed. Two reviews found this. The model reproduces both forms, and shows that checking a ticket's life stops the first and not the second.

**What a refresh is for.** Regaining assurance after it expires, where a site uses expiry. Raising a pairing's assurance after either side improves its associations. Moving from profile T to F. Adopting a stricter policy. Recovering from suspected passive exposure of the pair key. The new key is secret if either the old pair key or the new root is.

### 8.5 The device's state machine

```mermaid
stateDiagram-v2
    direction LR
    S0: Stable at generation i
    P: Refresh pending at generation i
    S1: Stable at generation i+1
    S0 --> S1: site names generation i+1
    S0 --> P: device sends a refresh
    P --> S1: site names generation i+1, either key
```

A pending refresh ends in one way: the site moves to generation i+1. If the site names the advance key, the pending refresh is dropped. If it names the refresh key, the new root is adopted.

The device changes generation only on the site's word. A state record that names generation i changes nothing.

| Device state | Holds | Keys it will try when opening a session |
| --- | --- | --- |
| Stable | `PK_i` | `PK_i`, then the next key derived from it |
| Refresh pending | `PK_i` and the pending key | `PK_i`, then the next key, then the pending key |

| Proof from the site | Device action |
| --- | --- |
| A session accepted under `PK_i` | No change |
| A session accepted under the next key, or a state record naming it | Adopt it. Delete `PK_i` and any pending refresh. |
| A session accepted under the pending key, or a state record naming it | Adopt it. Delete `PK_i`. Append `AR'` to the history and store the refresh's policy. |
| Anything unauthenticated, or nothing | No change |

The site's side is simpler: its generation only increases, and each increase is one compare-and-swap.

**Silence is not an answer.** A site that does not know a `sid` replies `Refused` or nothing (section 12.2), and neither can be authenticated. A device therefore treats a candidate as wrong for that attempt only. It tries the next, and after the last it starts again from the first. It deletes a candidate only on proof that the site holds another. The same holds for a pairing the site has deleted: the device cannot tell that from a blocked network, and it is the owner who decides to pair again.

The model explores these rules under every ordering of loss and delay. In every reachable state the site's key is one the device will try, and the two can always return to the same key with nothing pending.

A site restored from an older backup may hold a generation the device has moved past. The pairing is then dead and the device pairs again. A site MUST NOT try to resynchronise.

### 8.6 Using the keys

Layer 3 provides keys. What carries the data is a separate choice.

**Sealed sessions. Mandatory to implement.** The sessions of 8.2 are always the control channel for advance and refresh. They MAY also carry application data in type 0 records. While the site offers TLS they run inside ordinary HTTPS, whichever mode the pairing was made in (section 4.4). Over plain transport they are no weaker. How records map onto HTTP is in an integration profile, *Minicrypt over HTTP*.

**TLS 1.3 with an external pre-shared key. Optional.** The pair key is imported following RFC 9258:

```
epsk              = Derive(PK_i, "MC1 tls psk", 32)
external identity = header || sid_i
context           = site_id
```

| TLS key exchange mode | When |
| --- | --- |
| `psk_dhe_ke` with a hybrid group | While policy trusts a hybrid exchange. It adds forward secrecy inside the connection. |
| `psk_ke` | At any time. After a declared break it is the only one that means anything. |

A site publishes which it offers (section 10.3). A pairing made in either mode uses either. Draft 0.5 chose between them by the pairing's mode, which is fixed, so a pairing made in hybrid mode could never have used `psk_ke`.

- The cipher suite MUST be `TLS_AES_256_GCM_SHA384`. Early data and resumption tickets MUST NOT be used.
- After an advance, new connections use the new `epsk`. Existing connections are unaffected.
- Control messages still travel in sealed sessions, so this adapter needs no framing or exporter of its own.
- Library support was checked in November 2026. OpenSSL 4.1 accepts external pre-shared keys in both modes. BoringSSL accepts them through its RFC 9258 importer, in hybrid mode only, because it refuses `psk_ke`. Apple's Network framework, Go, rustls, Erlang's `ssl` and Android's platform stack do not. Stacks that bind a pre-shared key only to SHA-256, such as Python's `ssl`, cannot use the suite above. For users who run both ends and can choose their library, this is less of an obstacle than it is for apps bound to a platform stack.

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

Level 3 means the same thing on both sides: no one person or device, other than the centre, ever held the whole key.

- `kex_alts` matters at level 1. It is the set of key-exchange identifiers such that the leg has a component depending on that exchange alone.
- `lineages` counts disjoint verified physical lineages. It is informational, and any value is accepted.
- `kex_alts` may have any bit set. A bit that section 5.9 does not define adds nothing until policy trusts it, and bit 15 never does.
- Transfers are resolved through their source before the level is computed.
- Whether a site's component was entered at a console is the site's own statement (section 6.10).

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
     || min_centres || min_assurance || max_age_days
     || identity_hash || established_at
     || hybrid_flag || kex_bit
     || count || count * ( centre_id || g || E || device_claim || site_claim )
```

- `established_at` is the earliest `issued_at` among the tickets. The device computes it from its ticket responses, and the site from the tickets it opens.
- `profile`, `tolerance`, `min_centres`, `min_assurance` and `max_age_days` are the pairing's whole effective policy (section 7.1). For a refresh they are the policy that refresh runs under, which may be stricter than the stored one.
- `mode`, `hybrid_flag` and `kex_bit` are those of the request (section 7.5). A refresh record has the pairing's mode, `hybrid_flag` zero and `kex_bit` 255.
- The entries are in ascending order of `centre_id`, which is the order of the tickets.
- At first contact, the site's signature and `PK_0` both depend on `H(AR)`. At a refresh, the site compares hashes before it commits. Either way, two sides that disagree cannot end up with different keys in use.

**Why the whole policy.** Draft 0.3 put only the profile and the tolerance in the record. Each end computes the effective policy from its own view of the other's. If a device held an old copy of a site's policy, the two could agree on those two fields, complete a first contact or a refresh, and store different values for the rest. One end would then demand a refresh, or treat the pairing as unprotected, when the other did not. With every setting in the record, such a disagreement stops the exchange and nothing is stored.

### 9.5 Evaluation

For one record, under the current policy `P` and the record's tolerance `f`:

```
v_c       = min( eval(device_claim_c, P), eval(site_claim_c, P) )     for each centre c
            0 if P lists a breach of centre c within 1,200 seconds of established_at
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

**Compromised centres.** The policy table lists, for a centre, an interval from the start of a breach until the centre has finished resetting. Its contributions made during that interval evaluate to zero.

A record holds one time, `established_at`, and not the time of each ticket. So the rule is by distance: centre `c` counts for zero in a record if its interval begins no later than 1,200 seconds after `established_at` and ends no earlier than 1,200 seconds before it.

- **Why 1,200.** Every ticket of a request was acceptable to the site at one moment, and a ticket is acceptable from 300 seconds before it is issued to 900 after. So no two were issued more than 1,200 seconds apart, and none more than 1,200 after the earliest. A thief inside a breached centre can also date a ticket up to 900 seconds back, or 300 ahead.
- **What it costs.** A centre whose breach began up to twenty minutes after it issued an honest ticket is counted out with the rest. The rule errs toward zero.
- **What Draft 0.5 did.** It asked whether the centre was compromised at `established_at`. With one centre issuing at 10:00, a breach of a second beginning at 10:01 and its ticket issued at 10:02, the record said 10:00 and the second centre went on counting. A review found this. The other fix was a time for each ticket in the record. This one changes no byte.
 After a declared breach, a centre MUST issue level 0 claims for every association that has not gained a component since the breach was closed, and MUST NOT end the interval until it does so.

**Expiry is optional.** With `max_age_days` zero, the default, every record counts for the life of the pairing. A site MAY set `max_age_days`, after which older records count for nothing and the pairing needs a refresh.

|  | Without expiry | With expiry |
| --- | --- | --- |
| Centres see | First contact, and refreshes the device chooses | A refresh every `max_age_days` days as well |
| A stolen pair key | Works until the pairing is refreshed or deleted | Stops working at the next required refresh, since the thief cannot obtain tickets |
| A revoked introducer on the device's leg | Invisible to the site until a refresh | Visible within `max_age_days` days |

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

- A site registers a canonical service name, an identity key with `sig_alg` 1, and a signed policy that includes which modes it runs for new pairings and which carriers it offers for sessions (sections 4.4 and 8.6).
- The identity key certifies online keys, with `sig_alg` 3 by default or 2, valid for at most 90 days.
- Domain validation uses a proof bound to the identity key, published in DNS or over HTTPS. It is suspended after a declared break (section 11).
- Every later change is signed by the identity key.
- Replacing a lost identity key requires fresh validation, two operators and a visible waiting period. Devices that pinned the old key are not bound by any of this.

### 10.4 Introducers

- Certificates form a tree at most four levels deep. Roots are seeded in person by a centre and use `sig_alg` 1. Other introducers use `sig_alg` 2 by default, or 3.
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

- Byte formats for snapshots, proofs, certificates, site records and manifests.
- The witness protocol.
- The details of domain validation.
- How a site's published policy reaches devices promptly when it changes (section 7.7).
- The record, signed by a site's identity key, that authorises an operator to fetch components for it (section 6.10).
- The authenticated status reply that tells a site whether a centre accepted an activation (section 6.10).

Until these exist, profile F cannot be deployed as specified, and profile T rests on device-side pins plus what the single centre publishes. Layer 5 is now the largest unspecified part of the design.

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
- **Sites stop accepting new pairings in hybrid mode.** That stops new pairings only (section 8.4).
- **Profile T loses its protection from the centre.** A single centre that recorded first contacts can now recover those pair keys. Pairings that matter should be refreshed under profile F.
- **First pinning of a site identity** on the strength of a TLS check is suspended.

### 11.4 What continues

- Existing pairings whose assurance is level 2 or 3.
- New first contacts between legs at level 2 or 3, for sites whose identity is already pinned.
- Refreshes, in-person issuing of components, and device transfers.
- Everything in symmetric-only mode.
- Pairings made in hybrid mode, at whatever level their records give them once the hybrid input counts for nothing. Their mode does not change, and their sessions move to whatever carrier the site still offers (section 4.4).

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

This section gives byte layouts for layers 1 to 3 and is authoritative where an earlier section summarises. Two codecs written separately implement every structure here and agree byte for byte (section 2.7). The behavioural model of section 2.2 still uses simplified layouts.

### 12.1 Encoding rules

- Fields appear in the order listed, with no padding or alignment.
- `name(n)` is exactly n bytes. `u8`, `u16`, `u32`, `u64` are big-endian.
- `bytes<uN>` is a length of type `uN`, then that many bytes. Where a use states no maximum, the only limit is that of the structure around it.
- A transcript covers the exact bytes sent, length prefixes included.
- **Associated data is the head.** In an `ExchangeRequest`, an `ExchangeResponse`, a `Record` and a `FirstContactResponse`, the head is every byte before the length prefix of the sealed part, and the prefix is not part of it. In a `Ticket` and a `FirstContact`, which have no prefix, it is every byte before the sealed part.
- **A sealed part** is its plaintext followed by a 16-byte tag. One shorter than 16 bytes is malformed. Where the plaintext has a fixed length, any other length is malformed.
- A receiver MUST reject trailing bytes, a header that is not as 12.2 gives it, unknown types, non-zero reserved fields and out-of-range values.
- **Some structures are read in context.** A `FirstContactResponse` is read by the device that sent the request, which knows whether it asked for a share. The payload of an `ExchangeResponse` is read with the `req_type` of its request. Neither repeats what the reader already knows. These two are the only ones.

**What a decoder refuses.** A decoder MUST apply every rule this section states, and no other. The list is closed, so that two decoders refuse the same inputs.

- A field takes any value unless this section gives it one: in the tables below, beside the field in a layout, or in the text under a layout. `req_type`, `status`, a fetch `kind` and a record `type` take the values of their own tables in 12.6 and 12.8, and no other.
- A rule about the length of a sealed part applies to the structure that carries it. A rule about its content applies once it is opened.
- A rule stated in sections 4 to 9 and not here is applied in processing, even where the bytes alone would show it. Two examples are that a request under profile T carries one ticket (sections 4.2 and 7.5), and that tickets ascend by centre.
- The sender sees the same refusal either way (12.2).
- **A rule that needs more than the bytes is not a decoder's.** A decoder has the message. For the two structures read in context it also has the one fact named above: whether a share was asked for, or the `req_type`. It has nothing else of the request, no account, no clock and no key it was not handed. So it does not compare the `fc_hash` of a response with a request, which the device does (section 7.5). One rule stated under a layout is of this kind: whether `site_auth` is zero depends on whether the component is the site's first, which only the centre knows (12.5).
- **A structure inside another is decoded by all of its own rules**, its header included: each `Ticket` of a `FirstContact` and of a ticket response, the record in an `ActivateResponse`, a `SiteActivateResponse` and an add response, every claim, the `IssueRecord` of an issue request, the `AssuranceRecord` of a `FirstContactResponse`, and the `FirstContact` of a refresh record. One inside a sealed part is decoded when that part is opened. What a fetch returns is decoded the same way by whoever asked for it, once it has been taken out of `data`.
- **Opaque bytes are not looked into**: the `data` of a fetch and of a notice, `site_state`, and the payload of a data record. The decoder of a fetch response accepts any `data`, whatever kind was asked.
- **Conformance is about whole messages.** "A decoder refuses this" means that the implementation, given one whole message of 12.2 or the whole plaintext of one sealed part, refuses it. How it divides the work between functions is its own affair. A function that checks framing and leaves the rest to a second one is half a decoder.

Values:

| Field | Values |
| --- | --- |
| `profile` | 1 federated, 2 trusted intermediary |
| `mode` | 1 hybrid, 2 symmetric-only |
| `hybrid_flag`, `close_old` | 0 or 1 |
| `channel`, `observed_channel` | 1 direct, 2 optical, 3 network, 4 transfer |
| `subtype`, `observed_subtype` | 1 to 4 when the channel beside it is optical. Zero otherwise. |
| `kex_bit` in a `ComponentRecord` or a `SiteComponentRecord`, `observed_kex` | 0 to 15, defined in section 5.9 or not, or 255 for none |
| `kex_bit` in an `FcHead` or an `AssuranceRecord` | 1 or 255 |
| `kex_alts` | Any value |
| `path`, `observed_path` | 1 TLS, 2 operator relay |
| `hop`, `observed_hop` | 1 console, 2 SSH, 3 other |
| `level`, `operator_level` | 0 to 3 |
| `sig_alg` | 1, 2 or 3 (section 5.5). 2 or 3 where an online key signs. |
| `count` of centres or of tickets | 1 to 4 |
| A list of `centre_id` values | Strictly ascending, so that none appears twice |

Fields a reader might expect a rule for, and which take any value:

| Field | Why |
| --- | --- |
| `min_centres`, `tolerance`, `min_assurance`, `max_age_days` | They are policy. A request that asks for what cannot be met is refused at step 7 of section 7.5. |
| `g`, `E`, `E_eff` | A ticket for a generation or an epoch the site does not hold is refused when its key is looked up (section 6.10) |
| `introducer_id`, `root_id` on an optical or direct component | Zero is no introducer's identifier, and section 6.3 finds none |
| `enrol_id` values within one `IssueRecord` | A centre refuses a record that repeats one, in processing (section 6.2) |
| `site_auth` | See above |
| `pairing_id`, `account_id` and every other identifier | Zero is an identifier like any other to a decoder. A site issues no zero `pairing_id` (section 7.6). |

Fields that go together:

| Where | Rule |
| --- | --- |
| `FcHead`, `AssuranceRecord` | `hybrid_flag` 1 goes with `mode` 1 and `kex_bit` 1. `hybrid_flag` 0 goes with `kex_bit` 255. So `mode` 2 has `hybrid_flag` 0. |
| `ComponentRecord`, and the three observed bytes of an `ActivateRequest` or an add request | `kex_bit` is 255 unless the channel is network. For network it is not 255. |
| `ComponentRecord` | `introducer_id` and `root_id` are zero when the channel is network or transfer |
| `SiteComponentRecord`, and the three observed bytes of a `SiteActivateRequest` | On the TLS path `hop` is 3 and `kex_bit` is not 255. On the relay path both are the site's own statement, and any listed value is accepted. |
| Wherever a row above asks for a `kex_bit` other than 255 | Every identifier from 0 to 15 meets it, an SSH identifier on a TLS path included. Which exchanges TLS or SSH can run is not a rule of this format. This row removes no refusal: 255 is still required where a row above requires it. |
| `SiteComponentRecord` | `operator_level` is zero on the TLS path |
| `QrPayload` | A transfer payload has a zero `introducer_id` |
| Sealed part of a `FirstContact` | If `refresh_of` is zero, `base` and `ar_hash` are zero |

### 12.2 Header and types

```
header = "MC"(2) || version u8 (=7) || suite u16 (=0x0001) || type u8           6 bytes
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
| 0x0B | SiteComponentReply |  |  |
| 0x0C | ComponentRequest |  |  |
| 0x0D | ComponentReply |  |  |
| 0x0F | Refused |  |  |

```
Refused = header(6)                                                  6 bytes
```

**Refusal.** A party that refuses an `ActivateRequest`, a `SiteActivateRequest`, a `SiteComponentRequest`, a `ComponentRequest`, a `RevokeRequest`, an `ExchangeRequest` it refuses before opening it, a `FirstContact` sent outside a session, or a `SessionOpen` replies with `Refused`, or with nothing. So does a site sent a `Record` it cannot use (section 8.2).

- It carries no reason (section 5.10).
- An `ExchangeRequest` is refused before it is opened if it names an account the centre does not hold, or a counter that is neither its own nor the one before, or if it is malformed or does not open. Once a request opens, the answer is an `ExchangeResponse` with a `status`.
- It is not authenticated. A receiver MUST NOT change any state because of one.
- A refusal the sender can authenticate travels another way: as a `status` inside the centre channel (12.6), and as a state record inside a session (sections 8.3 and 8.4).
- Sections 6.6, 6.8 and 8.5 say what a device does when `Refused` is all it gets.

### 12.3 Records and claims

```
ComponentRecord (R) =                                               70 bytes
    header(6) || enrol_id(16)
    || channel u8 || subtype u8 || kex_bit u8 || reserved u8 (=0)
    || introducer_id(16) || root_id(16)
    || issued_at u64 || activated_on u32        days since 1970-01-01

SiteComponentRecord =                                               58 bytes
    header(6) || component_id(16) || site_id(16)
    || path u8 || hop u8 || kex_bit u8 || operator_level u8
    || issued_at u64 || g u32 || E_eff u32

LegClaim = level u8 || lineages u8 || kex_alts u16                   4 bytes
```

`operator_level` is the level of the operator's own leg when the component was fetched. `lineages` takes any value.

### 12.4 Issuing

```
QrPayload =                                              44 + 34 * count bytes
    header(6) || flags u8 || introducer_id(16) || enrol_id(16)
    || count u8 (1..4) || count * { centre_id u16 || s(32) }
    || check(4)

flags: bit 0 = transfer payload. All other bits zero.

IssueRecord =                                 35 + 2 * m + n * (16 + 32 * m) bytes
    header(6) || sig_alg u8 || introducer_id(16)
    || channel u8 (1 or 2) || subtype u8 || expires_at u64
    || m u8 (1..4) || m * { centre_id u16 }
    || n u8 (1..50) || n * { enrol_id(16) || m * { C(32) } }

ComponentRequest =                 sent over TLS, for a network component      8 bytes
    header(6) || centre_id u16

ComponentReply =                                                    54 bytes
    header(6) || enrol_id(16) || s(32)
```

- `check` is the first 4 bytes of `H` over every byte before it. A reader MUST verify it.
- The centres of a `QrPayload` and of an `IssueRecord` are in ascending order of `centre_id`.
- In an `IssueRecord`, the `C` values of an entry are in the order of the centre list. A decoder does not compare the `enrol_id` values of the entries. `n` is 1 to 50 whatever the `subtype`: a code shown just in time is usually one entry, and nothing requires it.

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
    || sent_at u64
    || sig_alg u8 (2 or 3) || signature by the online key over
                              "MC1 site comp" || all preceding bytes

SiteComponentReply =                                                54 bytes
    header(6) || component_id(16) || sk(32)

SiteActivateRequest =                                              143 bytes
    header(6) || centre_id u16 || site_id(16) || component_id(16) || site_nonce(32)
    || observed_path u8 || observed_hop u8 || observed_kex u8
    || E u32
    || site_auth(32) || tag1(32)

SiteActivateResponse =                                             132 bytes
    header(6) || centre_nonce(32) || SiteComponentRecord(58) || claim(4) || tag2(32)
```

- A signature has no length prefix. Its length is the one section 5.5 gives for the `sig_alg` before it, and any other length is malformed. A `SiteComponentRequest` is 7,937 bytes with `sig_alg` 2 and 17,169 with `sig_alg` 3.
- `sent_at` is the time the site built the request (section 6.10).
- `site_auth` is zero for a site's first component. For every later one it is the MAC of section 6.10 over the 79 bytes before it. A decoder accepts any 32 bytes. The centre applies both rules when it processes the activation, where it knows which component this is.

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

The head, and the associated data, is the first 32 bytes.

**Padding is required.** Each body is followed by zero bytes up to the next multiple of 256, and by none if it already ends on one. A padded body is therefore a multiple of 256 bytes, and it is at most 1 MiB. A receiver MUST check that the padding is all zero and shorter than 256 bytes. These are rules of the body. The envelope around it is refused only for a sealed part shorter than 16 bytes or longer than 1 MiB + 16.

**Notices.** No notice is defined in this draft, and a sender sets `count` to zero. A decoder accepts any number of notices, with any `notice` values and any data. A receiver MUST ignore a notice whose number it does not know, which in this draft is every one.

| `req_type` | Request payload | Response payload |
| --- | --- | --- |
| 0 Ping | Empty | Empty |
| 1 Add component | `enrol_id(16)`, `device_nonce(32)`, three observed bytes, `tag1(32)` | `centre_nonce(32)`, `R(70)`, `claim(4)`, `tag2(32)` |
| 2 Issue | `IssueRecord bytes<u32>`, `issue_sig bytes<u16>`, then `n` seeds of 32 bytes | `accepted u8` |
| 3 Ticket | `site_id(16)`, `bind(32)` | `k_c(32)`, `Ticket(156)`, `device_claim(4)`, `site_claim(4)`, `policy_version u32`, `issued_at u64`, `expires_at u64`, `site_state bytes<u32>` |
| 4 Relay site component | `site_id(16)` | `component_id(16)`, `sk(32)` |
| 5 Transfer | `enrol_id(16)`, `t(32)`, `close_old u8` | Empty |
| 6 Rotate revocation | `revoke_commit(32)` | Empty |
| 7 Retire | Empty | Empty |
| 8 Fetch | `kind u8`, `key bytes<u16>` | `data bytes<u32>` |

- A payload that is not exactly what its row lists is malformed, in a request and in a response whose `status` is zero.
- **A response is read with its request.** It does not carry `req_type`. A response whose `status` is not zero has an empty payload, whatever was asked, and one with anything in it is malformed.
- **Add component.** The `claim` of the payload equals the `claim` of the body around it. The device compares them (section 6.6). A decoder does not.
- **Issue.** `n` is the record's own count of entries. The seeds are this centre's seed for each entry, in the record's order. Wherever an `issue_sig` follows its record, here and in a fetch, it has the length section 5.5 gives for that record's `sig_alg`. The centre stores every entry or refuses the request, so `accepted` equals `n`. A decoder accepts any value, and the introducer that sent the request compares it.
- **Ticket.** `site_state` is kept for the site's layer 5 record. Its content is not yet specified. A sender leaves it empty. A decoder accepts any content, and nothing in this draft reads it.
- **Transfer.** `close_old` is 1 if the old account closes when the new one completes its first exchange.
- **Fetch.** The payload is `data`, which the decoder of the response does not look inside. Whoever asked reads it by the `kind` it asked for, and applies every rule of the structure it finds: for kind 1, those of the `IssueRecord` and the length of `issue_sig`.

| Fetch `kind` | Key | Returns |
| --- | --- | --- |
| 1 | `enrol_id`, 16 bytes | `IssueRecord bytes<u32>`, then `issue_sig bytes<u16>` |
| 2 | `cert_id`, 16 bytes | A certificate |
| 3 | `site_id`, 16 bytes | The site's record with its proof |
| 4 | Empty | The policy table with its proof |
| 5 | Empty | The latest snapshot |

A key of any other length is malformed. For kind 1 the lengths nest three deep, as written: the payload, the `data` inside it, and the record inside that. Kinds 2 to 5 return layer 5 structures, whose layouts are not yet specified.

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

FcHead =                                         91 + 156 * count bytes, and 1,216 more with a share
    header(6) || site_id(16) || bind(32)
    || profile u8 || mode u8 || hybrid_flag u8 || kex_bit u8
    || count u8 (1..4) || count * Ticket(156) || device_nonce(32)
    [ || device_share(1216) ]                    present when hybrid_flag is 1

FirstContact = FcHead || sealed(                                                  78 sealed
    profile u8 || min_centres u8 || tolerance u8 || min_assurance u8 || max_age_days u16
    || refresh_of(16) || base u64 || ar_hash(32) )

FcRespHead =                                     134 bytes, and 1,120 more with a share
    header(6) || pairing_id(16) || site_nonce(32) || fc_hash(64) || cert_id(16)
    [ || site_share(1120) ]                      present when the request's hybrid_flag is 1

FirstContactResponse =
    FcRespHead || sealed_AR bytes<u16> || sig_alg u8 (2 or 3) || signature

AssuranceRecord (AR) =                                             72 + 18 * count bytes
    header(6) || pairing_id(16) || profile u8 || mode u8 || tolerance u8
    || min_centres u8 || min_assurance u8 || max_age_days u16
    || identity_hash(32) || established_at u64
    || hybrid_flag u8 || kex_bit u8
    || count u8 (1..4) || count * { centre_id u16 || g u32 || E u32 || device_claim(4) || site_claim(4) }
```

- The shares are laid out as in section 5.6.
- `max_age_days` zero means no expiry.
- The sealed part of a `FirstContact` carries the device's own policy. The record carries the effective policy.
- `mode`, `hybrid_flag` and `kex_bit` follow the table in section 7.5. A decoder applies the part of it that 12.1 lists. Whether a request is a refresh is known only in processing.
- `fc_hash` is all 64 bytes of `H(FirstContact)`.
- `sealed_AR` is 88 + 18 × `count` bytes, for the `count` inside it. A decoder, which cannot see inside, accepts 106, 124, 142 or 160 bytes and no other length. The signature has the length section 5.5 gives for `sig_alg`.
- With one ticket and a share, a `FirstContactResponse` is 18,451 bytes with `sig_alg` 3 and 9,219 with `sig_alg` 2.
- The entries of an `AssuranceRecord` are in ascending order of `centre_id`.
- A decoder decodes each ticket of a `FirstContact` by the ticket's own rules. It does not check that they are in order, are distinct, or name the request's site. Step 3 of section 7.5 does.
- A decoder does not compare a ticket's two times with each other, in a ticket body or in a ticket response. That they are 600 seconds apart is checked in processing: by the device on the ticket response (section 7.3), and by the site on the ticket it opens (step 4 of section 7.5).
- In `ctx_pair` (section 7.4), `H(tickets)` is `H` over the `count * 156` ticket bytes exactly as `FcHead` carries them.

### 12.8 Sessions and records

```
SessionOpen   = header(6) || sid(16) || device_nonce(32)                 54 bytes
SessionAccept = header(6) || site_nonce(32) || tag(32)                   70 bytes
Record        = header(6) || sess_id(16) || seq u64 || sealed bytes<u16>     17 to 16,401 sealed
PskIdentity   = header(6) || sid(16)                                     22 bytes

sealed record content = type u8 || payload
```

`seq` is below 2^24, the limit of section 5.4. A `Record` whose sealed part is shorter than 17 bytes or longer than 16,401 is malformed. The head, and the associated data, is the first 30 bytes.

| `type` | Payload |
| --- | --- |
| 0 Data | 0 to 16,384 bytes |
| 1 Advance | `base u64` |
| 2 Refresh | A `FirstContact` with `hybrid_flag` zero |
| 3 State | `generation u64`, `sid(16)` |
| 4 Close | Empty |

A payload of any other length is malformed. A data record may carry no data. Minicrypt gives an empty one no meaning of its own, and a carrier may give it one: over HTTP it asks for waiting data. Types 3 and 4 were 4 and 6 in Draft 0.5, whose types 3 and 5 cancelled a refresh (section 8.4).

### 12.9 Derived identifiers and labels

```
site_id       = H("MC1 site" || service_name)[0..16]
introducer_id = H("MC1 introducer" || sig_alg || public_key)[0..16]
cert_id       = H("MC1 cert" || certificate bytes)[0..16]
identity_hash = H("MC1 identity" || sig_alg || public_key)[0..32]
```

Every label, each encoded with a one-byte length prefix wherever it is used:

```
MC1 combine        MC1 combine bind    MC1 combine out    MC1 commit
MC1 activate
MC1 site activate  MC1 site auth       MC1 act1           MC1 act2
MC1 add            MC1 add1            MC1 add2           MC1 chain
MC1 revoke         MC1 req             MC1 resp           MC1 ratchet
MC1 site chain     MC1 site epoch      MC1 site mix       MC1 site comp
MC1 ticket         MC1 tkt             MC1 pair           MC1 pair chain
MC1 fc req         MC1 fc resp         MC1 fc sig         MC1 session id
MC1 sess id        MC1 accept          MC1 accept key     MC1 d2s
MC1 s2d            MC1 advance         MC1 refresh        MC1 refresh root
MC1 channel binding                    MC1 tls psk        MC1 wg psk
MC1 site           MC1 introducer      MC1 cert           MC1 identity
```

### 12.10 Not yet specified

- Layer 5 structures: certificates, site records, policy tables, manifests, snapshots and proofs.
- Messages for operator approval and identity-key changes.
- The status reply for a site's activation (section 6.10).
- The reply to a `RevokeRequest` that succeeds. Nothing in the request can authenticate one: `r` is no longer secret once it is sent. A bare reply saying "closed" would be worth less than `Refused`, since the person revoking a stolen device would act on a forged one. A review proposed it, and it is declined. A reply signed by the centre waits for layer 5.
- Notices, and the content of `site_state` (12.6).
- How messages travel over HTTP. That is in a profile of its own, *Minicrypt over HTTP*.
- Final test vectors. The project's `wire_vectors.json` holds every structure and formula of this section as the Python codec writes them, and `trace_vectors.json` holds every value the model derives. Both are provisional.

## 13. Security arguments and bounds

The arguments here are informal. Two invariants are checked by the executable model. Secrecy and authentication of first contact are proved in a symbolic model, under the abstractions listed in 13.6. Nothing is proved computationally.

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

Every derivation, MAC, combiner term and combiner binding keys HMAC with the secret, so A1 is the only assumption the symmetric core makes about HMAC.

### 13.2 Arguments by invariant

**I1, pair secrecy.** `K_c` is a combination of contributions. By the combiner's property (section 13.7) it is unknown to anyone lacking one of them. In hybrid mode `K_0` also combines the key-exchange outputs, so it is unknown to anyone lacking either those or a contribution. Later keys derive one-way from `K_0`. For first contact this is proved symbolically with a perfect combiner, which section 13.7 justifies.

**I2, peer authentication.** The sealed request proves the device holds every contribution. The sealed response proves the site opened every ticket and, in hybrid mode, completed the key exchange. The signature ties the response, the site's share, the hash of the request and the hash of the assurance record to the pinned identity. Sessions prove possession of the pair key in both directions. For first contact the symbolic model proves the device's side of this: it finishes only a pairing the pinned site committed on its own request, with the same key.

**I3, downgrade resistance.** Each endpoint enforces its own policy, and a refresh never lowers a stored one. The profile, mode, centre list, tickets and identity hash are in `ctx_pair`. The claims and the whole effective policy are in `AR`, which the signature and the pair key depend on at first contact and which the site checks before committing a refresh.

**I5, recovery.** Adding a component or refreshing a pairing combines a new secret with the old key, authenticated under the new secret. A passive holder of the old key loses access. Against an active attacker, recovery starts a new account.

**I6, state safety. Checked.** The model records every sealed object in every test, including requests built by an attacker, and across 400 hostile schedules. No key seals two different messages. The combiner asks nothing of its callers (section 5.3), so there is nothing of theirs to check.

**I7, agreement. Checked.** The model explores the advance and refresh rules exhaustively within its bounds. The site's key is always among those the device will try, and the two can always converge.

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

Four qualifications:

- **Advance protects the past, not the future.** Whoever holds `PK_i` can compute every later pair key without seeing any traffic, until a refresh mixes in a root they do not know.
- **Layers interact.** Deleting `PK_0` does not help while the tickets that produced it can still be opened. The ticket-key window is the effective bound for a new pairing in symmetric-only mode.
- **Compromises at different times add up.** An attacker needs every contribution to a pairing, but may collect them on different days. Each can be collected only inside its own window: the centre exchange that delivered it and the hour of its ticket.
- **A site waiting on an activation holds the next generation's inputs.** While a site keeps `m` and `sk` for an unanswered activation (section 6.10), someone who takes its state and later sees the response can compute the new chain key. Under Draft 0.3 the association would have been dead at that point. The site cannot open tickets of the new generation until it has the response, so no pairing completes on that key in the meantime.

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

**The executable model establishes**, within its bounds:

- Honest parties agree on keys, records and policies.
- No ordering of loss, delay or replay strands a pairing or a centre channel.
- A site's association survives the faults of section 6.10 that the old rules did not, with the one exception stated there.
- No key seals two different messages, including on an attacker's requests.
- The three schedules that broke the condition of Draft 0.6's combiner record a breach under that function and none under this one.
- In hybrid mode, a single centre that alters first contact cannot make the device finish. That stays true when the key exchange is broken as well and the centre re-seals a response the site signed for a different request.
- Forty-eight specific bugs are caught if re-introduced.
- Each of its refusals but two makes a test fail when it is removed (section 2.5).
- A refresh the device has given up cannot commit, whatever its tickets say and however late it arrives.
- A device stores nothing from an add response whose tag, record or claims are wrong, and a centre listed as compromised near a record counts for nothing in it.
- A site refuses a request whose mode does not match its hybrid input, one whose sealed profile differs from its head, and one under profile T with more than one ticket. It refuses a ticket that names another site, lives any time but 600 seconds, or carries an old policy version. A device refuses the last two as well, and a ticket whose head names a centre or site it did not ask.

**The two codecs establish**, for section 12:

- Every structure can be written and read as the text gives it, and two programs written separately produce the same bytes from the same fields.
- Every stated byte count is right.
- The two refuse the same malformed inputs, over the cases of section 2.7.
- Layers 1 to 3 can be carried end to end in these structures.
- The key and signature sizes of section 5.5 and the share sizes of 5.6 are those of real SLH-DSA, X25519 and ML-KEM-768. The key exchange gives the same outputs as OpenSSL. So do the signatures: for each `sig_alg`, OpenSSL and the Rust core derive the same key pair from a seed and produce the same signature from a key, a message, the context string and given randomness.

**The symbolic model establishes**, for first contact, for any number of devices, sites, centres and sessions:

| Statement | Holds unless |
| --- | --- |
| The attacker does not learn a pair key | For every centre in the pairing, it has taken that centre, the site's ticket key for that centre, or the device's association with that centre |
| The same, in hybrid mode | It has also broken the key exchange, or taken the site's signing key |
| A device finishes only a pairing that the pinned site committed on that device's own request, with the same key | The site's signing key was taken. Nothing else the attacker holds matters. |
| A device and a site with the same pairing identifier hold the same key | Never fails |
| No two finished pairings share a key | Never fails |
| A site activates a pairing only with a device that finished it | The other party could obtain a valid contribution from every centre in it. A centre can always do that for its own pairing (section 4.2). |

Six broken variants were also run. Five fail with an attack or a falsified lemma: no hybrid share, no signature check in each mode, no request hash in symmetric-only mode, and a root that ignores the second centre. For the sixth, no request hash in hybrid mode, the prover did not find the attack by search. It proves instead that agreement in that variant needs an unbroken key exchange, which the real design does not need. The attack itself runs in the executable model.

**The symbolic proofs rest on nine abstractions:**

|  | Abstraction |
| --- | --- |
| 1 | The centre channel is one sealed request and one sealed response under a long-term key. The ratchet, counters and retries of section 6 are absent. |
| 2 | The combiner is treated as a perfect function of all its inputs. Its XOR structure is absent. |
| 3 | One Diffie-Hellman exchange stands for X25519 plus ML-KEM |
| 4 | The site signs with its identity key directly. Online keys and certificates are absent. |
| 5 | Ticket keys do not change by epoch or generation. Ticket times are absent. |
| 6 | The centre publishes each ticket and gives the device its hash. In the protocol the device carries the ticket. |
| 7 | Claims are absent. Nothing evaluates assurance. |
| 8 | Refresh, advance, the response store and ticket expiry are absent |
| 9 | Each profile and mode is a separate theory, so attacks that mix two of them are not covered |

Abstraction 2 hid real faults. The condition of the earlier combiner failed at the site in Draft 0.3 and in three uses in Draft 0.6 (section 2.5), and the symbolic proofs passed regardless, because a perfect combiner has no condition to break. This draft's combiner has none either. Section 13.7 proves that its output is pseudorandom whatever the other inputs and the other calls, which is what the abstraction assumes.

**Neither model establishes:**

- **Secrecy or authentication of layers 1 and 3 against an active attacker.** Activation, the centre channel, sessions, advance and refresh are checked for agreement between honest parties only.
- **That mixing profiles and modes is safe.** The fourth review argues that it is, because the profile, mode, centre list and flags are bound into the context, the request hash and the record. That is an argument.
- **Anything about real signatures or ML-KEM inside the protocol.** One model uses a stand-in and the other an ideal. The Rust core runs both and compares its outputs with OpenSSL's. That shows the primitives are computed as their standards give them, and nothing about the protocol that uses them.
- **Crashes inside a transaction, or rollback.** A7 is assumed.
- **That a third implementer would read section 12 the same way.** The two codecs that agree had the same kind of author.
- **The rules of sections 6 to 8 in the wire formats.** The Rust core has the formulas and the structures. What decides when a message is accepted exists only in the executable model, with its simplified layouts.
- **Anything computational.** A symbolic proof treats each primitive as perfect.

**The proof of section 13.7 establishes** the property of one call to the combiner, from A1 and A4. It does not chain the derivations before and after a call into one statement about a whole layer. Each such step replaces one derived key by a random one in the usual way, and none is written out.

**Also not established:**

- That centres which appear independent are.
- Layer 5, which is described and not designed in detail.
- Performance of hash-based signing on phones.
- Protection of metadata.

### 13.7 The combiner's proof

This section proves the property of section 5.3. `F(k, x)` is HMAC-SHA-512.

**The game.** A 32-byte key `k*` is drawn uniformly, and the adversary never sees it. It has two oracles.

- `Comb(ctx, tags, j, keys)`. The adversary gives a context, the tags, a position `j`, and a key for every position but `j`. The oracle puts `k*` at position `j`. In the real game it returns `Combine` of that. In the ideal game it returns 32 uniform bytes, the same ones if the same query is made again. Two queries are the same if they have the same `T`, position and keys.
- `Other(x)`, for any `x` that begins with neither `"MC1 combine"` nor `"MC1 combine bind"`. It returns `F(k*, x)`. This stands for every other use of a key that is also a combiner input: each is `Derive` or `MAC` under another label.

The adversary chooses each query after seeing the answers to the ones before.

**Theorem.** For an adversary that makes `q` different `Comb` queries, the two games differ by at most

```
Adv_prf32(B1) + q * Adv_prf64(B2) + Adv_cr(B3)
```

`B1` attacks `F` as a pseudorandom function under a 32-byte key, `B2` under a 64-byte key with one query, and `B3` finds a collision in SHA-512. Each runs in about the adversary's time.

**Proof.**

1. Replace `F(k*, .)` by a random function. An adversary that notices gives `B1`, which answers `Other` from its own oracle and answers `Comb` by asking its oracle for `b_j` and for the term at position `j`, and computing everything else from the keys the adversary supplied. The two messages begin with different labels, and neither is in the domain of `Other`, because a label is written with its length before it.
2. Suppose two queries ask for the term at position `j` at the same message. Then they have the same `T`, so the same tags, and the same binding at every position. At a position other than `j`, the two bindings are `F` under two keys at one message. If the keys differ, the two outer hashes of HMAC have different inputs, since a 32-byte key fills the start of the first block, and the same output. That is a collision, and `B3` returns it. `B3` is the game itself with the random function filled in as it goes, so it needs no `k*`.
3. So, unless `B3` succeeds, different queries ask for that term at different messages, and get independent uniform values. Each `prk` is such a value XORed with the other terms, so the `prk` values are independent and uniform. It does not matter that a binding of `k*` appears in the messages of other inputs' terms: given every value of the random function under the binding label, its values under the term label are still untouched.
4. Each output is now `F` under its own uniform 64-byte key at one message. Replace each by 32 uniform bytes, one at a time. Each replacement costs `Adv_prf64(B2)`, and after the last the game is the ideal one. ∎

**Contexts.** `Combine` sees a context only through `H(ctx)`. A use that relies on its context to keep two keys apart relies on A4 for that as well.

**The earlier function.** For the combiner of Drafts 0.1 to 0.6 the same proof goes through without step 2 and without A4, but only for an adversary that never makes two queries with the same `T` and tag at position `j` and different other keys. Break that, and two `prk` values differ by an amount the adversary can compute. A1 says nothing about two keys with a known difference.

## 14. Open issues and checklist

### 14.1 Open issues

Ordered by how much each could change the design.

| # | Issue | Why it matters |
| --- | --- | --- |
| 1 | **Layer 5 is described, not designed.** No byte formats, no witness protocol, no domain validation detail, no way to authorise an operator, no prompt distribution of a site's policy. | Profile F cannot be deployed as specified without it (section 10.6). It is the largest unknown left. |
| 2 | **The combiner's proof covers one call.** Section 13.7 proves the property of the function. The steps that chain derivations before and after a call into one statement about a layer are the usual ones and are not written out. | Layers 1 and 3 have no analysis against an active attacker either (issue 4). A written composition would cover both. |
| 3 | **Section 12 has two implementations, by one kind of author.** They agree byte for byte (section 2.7). Running them found about forty things Draft 0.4 left unsaid, and five in the first text of Draft 0.6. | A third implementation by someone else is the test that remains. The acceptance rules of sections 6 to 8 also have one implementation only, the model. |
| 4 | **The symbolic analysis covers first contact only**, with each profile and mode on its own. | Layers 1 and 3 have no analysis against an active attacker. Attacks that mix profiles or modes are argued against, not excluded. |
| 5 | **A site cannot safely give up on a stuck activation.** It cannot tell a request that never arrived from one that was accepted while the replies were blocked. | It needs an authenticated status reply from the centre (section 6.10). Until then a site with a stuck activation waits. |
| 6 | **A device with an old copy of a site's policy fails first contact with a signature error.** It cannot tell this from a forgery. | The device should fetch the current policy and try again, and layer 5 should make an old copy unlikely. Neither is specified. |
| 7 | **A holder of the current pair key can strand a pairing.** They can forge acceptance under the next key, so the device advances and the site does not. | It is denial of service by someone who can already read the traffic. Recovery is a new first contact. It is documented, not fixed. |
| 8 | **Enrolling new sites after a declared break.** Domain validation stops being evidence. | No replacement method exists yet (section 11.3). |
| 9 | **TLS 1.3 external PSK support is narrow.** Of the stacks checked in November 2026, OpenSSL supports both modes and BoringSSL hybrid mode only. Apple's Network framework, Go, rustls, Erlang's `ssl` and Android's platform stack have no working path. | On those platforms the TLS adapter needs a bundled TLS library. Sealed sessions work everywhere and are the fallback. |
| 10 | **Cost of hash-based signatures.** A first-contact response carries one signature. On one core of an Apple M1 Max and of an AMD Ryzen 9 9950X, signing takes 95 and 120 ms with `sig_alg` 2, and 4.6 and 5.9 ms with `sig_alg` 3. Verifying takes under half a millisecond with either. Nothing is measured on a phone. | A site signing with `sig_alg` 2 serves 8 to 10 first contacts for each core each second, which is why online keys default to `sig_alg` 3 (section 5.5). An introducer signs on a phone, and that time is unknown. |
| 11 | **Crashes and rollback.** A7 is assumed. A device restored from an old snapshot reuses chain state. | Platform storage guarantees need checking on iOS and Android, and for the server's database. |
| 12 | **A site states for itself whether a component was entered at a console.** | A site's level 2 or 3 rests on its own word about this (section 9.3). |
| 13 | **A site whose clock is slow refuses tickets for the new epoch** for as long as it is slow. | Availability only. The 900-second overlap covers a fast clock, not a slow one. |
| 14 | **Suite migration.** There is one suite. Nothing says how a pairing moves to a second one. | Needed before any primitive is retired. The header carries a suite number so that it can be added. |
| 15 | **Metadata.** A centre learns which sites a device asks about, and when. | Out of scope for this draft and stated as such in section 4. |
| 16 | **Independence of centres** is a governance fact, not something the protocol can check. | I8 is only as strong as that fact. |
| 17 | **Numbers chosen by judgement:** one hour for epochs and advance, 900 seconds of overlap, 300 seconds of clock difference, 1,200 seconds either side of a record for a breach, one hour for an unused site component, 600 seconds for an unused network component, 90 days for online keys, the quota sizes. | None has been tested against real use. |
| 18 | **A compromise interval ends on the centre's word.** After it ends, the centre gives level 0 to every association that has not gained a component (section 9.5). That binds the tickets the centre makes. A thief who kept a site's chain key makes tickets of its own, with any claim, until the site adds a component there. | An endpoint knows whether its own leg has gained a component since a breach, and could count that centre for nothing until it has. The rule is not written or modelled. |
| 19 | **Some outcomes cannot be confirmed.** A retirement whose response is lost for 24 hours, a revocation, and a pairing the site has deleted (sections 6.8 and 8.5). | Each is stated, and each leaves the owner to decide. A reply signed by the centre would settle the first two, and waits for layer 5. |

Closed since Draft 0.6:

- The combiner has a proof, and asks nothing of its callers (sections 5.3 and 13.7). Issue 2 said it had an argument and no reduction. What is left under that number is composition.
- What a site replies to a record it cannot use (section 12.2), which key exchanges of TLS each identifier stands for (section 5.9), and what an empty data record means (section 12.8).
- How messages travel over HTTP, in a profile of its own.

Closed since Draft 0.5:

- A record may name a key-exchange identifier that did not exist when its reader was written (section 5.9). This was issue 18.
- A cancelled refresh can no longer commit, because there is nothing to cancel (section 8.4).

Closed since Draft 0.4:

- The wire formats have been exercised, by two codecs (section 2.7).
- Signing time on servers is measured (section 5.5).
- What `mode` means on the wire (section 7.5).

### 14.2 Implementation checklist

Every item is something the model enforces, or something it was caught getting wrong.

**Keys and derivation**

- [ ] Every HMAC call is keyed by a secret. No secret appears in the message position.
- [ ] Every label is length-prefixed and comes from the list in 12.9.
- [ ] `Combine` computes a binding for every input and puts every binding in every term's message. A test shows that two calls which differ in one key share no term message.
- [ ] No binding is sent or stored.
- [ ] No key and nonce seal two different messages. A retry sends identical bytes.
- [ ] Seeds, contributions and superseded keys are erased at the points the sections name.

**Centre channel**

- [ ] One exchange at a time for each association. The counter and the chain key commit together.
- [ ] The centre caches its last response by the hash of the request, and answers a repeat from the cache.
- [ ] The device ratchets only after it has opened the response.
- [ ] The device checks a successful add response before it stores anything: `tag2`, the record against what it sent, and the two claims against each other.
- [ ] Three wrong `tag1` values void a pending component, in an add as in an activation.

**Site key components**

- [ ] The centre issues one component at a time for a site, and none while a change of generation is scheduled.
- [ ] A component request over TLS is dated, signed under its own label and accepted once. A repeat gets the same reply only over the same key exchange.
- [ ] An unused component expires after an hour, and the check runs wherever the component is looked at. The stored reply is deleted when the component is used, voided or expired.
- [ ] The centre checks an activation request in the fixed order: tag, observed values, epoch, proof of the chain key. A refusal for the epoch is not a counted failure.
- [ ] The site keeps and resends every activation request it has sent, and builds a new one only in a later epoch.
- [ ] The centre keeps its latest activation response until the site activates a later component.
- [ ] Each side deletes `m` and `sk` once it has computed the new chain key, and not before.
- [ ] A ticket naming an unexpected generation or epoch is refused silently and changes nothing.

**First contact**

- [ ] The device enforces its own floor on profile, centre count and tolerance before it sends anything.
- [ ] The pair context contains the hash of the ticket bytes.
- [ ] The site evaluates assurance from the tickets, never from what the device says.
- [ ] The site refuses, outside a session, a request that names a pairing to refresh.
- [ ] The site refuses a request whose mode does not match its hybrid input, and a new pairing in a mode it does not run.
- [ ] The site refuses a request whose sealed profile differs from the profile in its head.
- [ ] The site refuses a request under profile T that carries more than one ticket.
- [ ] Both ends refuse a ticket whose life is not exactly 600 seconds, or whose policy version is older than the one they hold.
- [ ] The device checks that a ticket's head names the centre and the site it asked.
- [ ] The site checks that each ticket names it, that the centres ascend strictly, and that the effective policy's `min_centres` is met.
- [ ] A centre counts for nothing in a record if a breach of it comes within 1,200 seconds of `established_at`.
- [ ] `kex_bit` is 255 in every request and record without a hybrid input.
- [ ] The site's first-contact transaction commits the pairing, the replay entries and the stored response together.
- [ ] Each side computes `established_at` as the earliest `issued_at` among the tickets.
- [ ] The assurance record carries the whole effective policy.
- [ ] In both modes, the device builds the record it expects and checks the signature over the response head and that record's hash before it uses the site's share.

**Sessions, advance, refresh**

- [ ] Each session has its own `sess_id`. Records are matched by it, and exactly one key is tried.
- [ ] Sessions do not change pair state. Any number may run at once.
- [ ] Advance is compare-and-swap on the generation. The site answers every advance and refresh with its current state.
- [ ] A refresh carries `refresh_of`, `base` and `ar_hash`, the pairing's mode, and no hybrid share. The site checks all of these before it commits.
- [ ] A refresh runs under the stricter of the stored policy and both current ones. It never lowers a setting, and both sides store the result only when the refresh commits.
- [ ] The device keeps a pending refresh until the site proves which key it holds, by a state record or an accepted session. It gives one up by advancing, and never by forgetting.
- [ ] There is no cancel record and no list of cancelled requests. A refresh commits only at the generation it names.
- [ ] A refresh leaves no stored response and costs no signature.
- [ ] A candidate key that meets `Refused` or silence is kept and tried again.
- [ ] No rule depends on the device's clock.

**Parsing**

- [ ] Reject trailing bytes, unknown types, non-zero reserved fields and out-of-range values.
- [ ] Apply every rule of 12.1 in the decoder: values, fields that go together, exact lengths. Decode a structure inside another by its own rules.
- [ ] Accept and keep any key-exchange identifier from 0 to 15 in a record or a claim. Give it no credit until policy trusts it.
- [ ] Use the head as associated data, without the length prefix that follows it.
- [ ] Pad every centre-channel body. Check that padding is all zero and shorter than 256 bytes.
- [ ] Verify the check bytes of a QR payload.
- [ ] Change no state on `Refused`.
- [ ] Encode by writing and then reading back, so that nothing is sent that a receiver would refuse.
- [ ] Authenticate every header field that selects a key.

### 14.3 What would change this draft

- A design for layer 5 that needs something from layers 1 to 4 they do not provide.
- A flaw in the proof of section 13.7.
- An encoder or decoder that cannot implement section 12 as written.
- A symbolic analysis of layers 1 and 3, or of mixed profiles, that finds an attack.
- Measurements showing hash-based signing is too slow where it is needed.
- Evidence that the one-hour windows are wrong in either direction.
