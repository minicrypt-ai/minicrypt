# Minicrypt Protocol Specification (Draft 0.8)

Nov 29, 2026 · James Tippett, Claude Fable 5.2 · reviewed by Gemini 4 Neon and ChatGPT Astra 6.2

Contributions: James Tippett conceived and directed the design and made every decision. Claude Fable 5.2 wrote the text, the models, the proofs and the code. Gemini 4 Neon reviewed Drafts 0.3, 0.5 and 0.6, the changes between them, the combiner's reduction, the design of layer 5 twice, and section 10 of this draft twice. ChatGPT Astra 6.2 reviewed Drafts 0.1 and 0.5 and the design of layer 5. Section 2.1 lists what each review found.

## 1. Status and scope

Draft 0.8 specifies layer 5. Until now the draft described what layer 5 should do and gave no rules. It now has them: what a centre publishes each hour, what a witness checks before it countersigns, how one set of witnesses hands over to the next, how a site registers and how a lost identity key is replaced, what a device checks before it pins a site, and every byte layout these need. The design was modelled first and reviewed three times, and this text four times more. Each review found ways to break it, and the hand-over between sets of witnesses was built again after one of them. Each repair is in this text.

The draft also takes in what the first two implementations found. A device and a key centre were written from Draft 0.7, and between them reported 43 places where the text was silent, loose or at odds with the model. Three layouts change: the ticket response, the assurance record and the transfer form of a QR payload. Both codecs were brought to this draft from its text, separately, and agree on every case. Section 13.6 sets out what the models, the prover, the proof and the two codecs establish.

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
| 4. Provenance and assurance | Specified and modelled. Its records are in the wire formats. |
| 5. Transparency and governance | A first version, specified and modelled. Wire formats executed. Introducers are not in it. |

### 1.3 Changes since 0.7

1. **Layer 5 is specified** (section 10), with its layouts (sections 12.10 and 12.11). Section 10.11 lists what this version leaves out.
2. **Assurance is counted by operator** (sections 7.1 and 9.5). Two centres of one operator are one contribution.
3. **A breach is judged by each end from its own leg** (section 9.5). A key that was not renewed since a breach counts for nothing, whatever the centre says. The assurance record and the ticket response carry the epoch a site's key took effect (sections 7.3 and 9.4).
4. **A site can give up an activation**, on its own entry in a centre's snapshot (section 6.10). It builds an activation request only in the epoch its component was asked for, or the next.
5. **An operator is authorised by a grant** under the site's identity key (sections 6.10 and 10.8).
6. **A site's policy comes from its signed record** (section 7.1), and a ticket response says which version the centre holds (section 7.3).
7. **A device computes what its own records support** (sections 6.1 and 9.3), and a transfer carries it to the new device (section 6.7).
8. **A response that opens and is not as listed completes the exchange and changes nothing else** (section 6.8). Status 6 says a centre does not serve a request type.
9. **Every revoke request is answered with nothing** (section 6.5).
10. **The text says what an unused component waits, what erasure promises, and who enforces the session limits** (sections 6.2, 5.10 and 5.4).
11. **The header version is 8.** Section 12 gains request type 9, status 6, fetch kind 6, and the text form of a QR payload.

### 1.4 Conventions

MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in RFC 2119. The suite is still called MC1. This draft is not compatible with earlier ones, and its header carries a new version number.

## 2. How this draft was made

Every change to the protocol's behaviour in this draft was first reproduced as a fault, then fixed in a model, then given a test and a deliberately re-introduced bug that the test must catch. Only then was the text changed. Every byte layout was written by two programs and compared (section 2.7).

### 2.1 The reviews

| Review | Of | Main findings | Outcome |
| --- | --- | --- | --- |
| 1 | Draft 0.1 | A signature did not stop a single centre impersonating a site. Federation could be downgraded silently. Device transfer could not work as written. First contact and sessions had no transactional state machine. | 14 findings, 11 accepted in full and 3 in part. Fixed in 0.2. |
| 2 | Draft 0.2 | The device could not build the assurance record. Advance could strand a pairing. Sessions shared a record identifier. A generation number could stop a site. | All confirmed. Fixed in 0.3, which was written from a model. |
| 3 | Draft 0.3 | The checklist contradicted section 7.5. Site activation failed across an hour boundary. A refresh from T to F left the tolerance undefined. A cancel naming a past time stranded the pairing. | All confirmed. Fixed in 0.4. |
| 4 | The changes after review 3 | The combiner's condition failed at the site. The request hash under the signature is needed in hybrid mode. Two ends could store different policies. Three more ways to strand a site. | All confirmed. Fixed in 0.4, except one that waited for layer 5 and is fixed in this draft (section 6.10). |
| 5 | Draft 0.5, by two reviewers separately | A cancelled refresh could commit. A device stored a claim from outside the tag that covers it. Nothing compared a ticket's policy version. A breach that began between two tickets was missed. Section 12.1 could not place one of its own rules. | All confirmed and fixed in 0.6. Two proposals were declined, and section 7.1 and section 12.12 say why. |
| 6 | Draft 0.6, then the combiner's proof | No fault in Draft 0.6. The Rust core's signatures had been compared with nothing. Of the proof: its three schedules are real, there is no fourth, and the step that rests on a hash collision is right. | The signatures now equal OpenSSL's (section 2.7). The combiner of section 5.3 was adopted in Draft 0.7. |
| 7 | The design of layer 5, by two reviewers separately | A site could be proved absent under a witnessed root that held it. A centre could give a week's notice in a second. A change of witnesses had no procedure, and any that lets a new witness start from nothing lets a centre keep two histories. | All confirmed. Fixed in the model, and in this draft from the start. One wider margin was declined (section 6.10). |
| 8 | The model of layer 5, by a model set to attack it | The owner's seven days ran on the centre's clock. An honest change of witnesses forgot the owner's objection. A breached centre said when a site's key took effect, and the site believed it. Three honest hand-overs stopped a centre. | All eleven findings confirmed. The repair of one was not the one proposed, which only delayed the fault (section 6.10). |
| 9 | The repairs of review 8 | One dishonest witness's objection displaced the owner's. A seal that named a site twice counted as two witnesses. A component secret kept from a breach passed as a renewed key. One seal could stop a centre for good. | All nineteen findings confirmed. Five rules came of it. For the kept secret, the rule taken is not one of those proposed (section 6.10). |
| The first implementations | Draft 0.7 and *Minicrypt over HTTP*, by a device and a key centre written from them | 43 findings. The model departed from the text in six places where the text was right. Seven rules of the text had no counterpart in the model. An enrolment page showed a seed in a browser. | Two findings were wrong. The rest are decided, modelled where they change behaviour, and in this draft (section 1.3). |
| 10 | Section 10 of this draft, read as the only source | A witness could be filled with objections, which anybody can make. One dishonest witness stopped an honest centre for good by arriving first. A key kept from a breach passed as renewed with every clock right. One seal with a made-up head stopped every new witness. | Five schedules were run, and all five reproduce. Five rules came of it. The repair for the made-up head is not the one proposed, which was not enough alone. |
| 11 and 12 | The hand-over of 10.6, twice, by a model that had written none of its rules and was set to attack them | Nine findings each time. Three of the first nine lost or spent an owner's objection while it was carried from one set of witnesses to the next, and no further rule of the same kind closed all three. | The hand-over was built again after the first pass: a seal says where its witness stopped and no more, and a change of key is made on a last call (10.5 to 10.7). Four rules closed what the second pass found. |
| The rebuilt hand-over | 10.5 to 10.7 and their model | Three witnesses that were no quorum of five were a quorum of four under the next manifest. An objection the centre had honoured kept a witness from signing for good. Anybody's catch-up ended a witness's counts, and an honest centre announced again without end. | All three reproduce. Four rules came of it. One of them, how long a call stands, came of an answer and not of a schedule. |
| The implementations of this draft | This draft and *Minicrypt over HTTP*, by a device, a site, a witness and a key centre brought to them (section 2.7) | Four faults in how the model's witness starts. A reply that the model's site took while it held a component. More than a hundred places where the text was silent or read two ways. | Each fault is fixed in the model, with a test. Each place is decided in the text, or listed as open in that program's own notes. |

Three faults of these rounds were found by nobody's review. Each turned up while a reviewer's finding was being repaired: a witness compared two registries across snapshots it had not checked, an objection could be dodged by moving an announcement's date one second, and an honest witness that lagged sent on a count for an announcement that had since been withdrawn and made again.

### 2.2 The executable model

The model implements layers 1 to 5. Layers 1 to 3 run with real primitives except signatures, and their state machines are also explored under every ordering of loss, delay and replay. Layer 5 runs with stand-in signatures. It is in the project's `model/` folder.

| Check | Result |
| --- | --- |
| Centre channel, all orderings (211 states) | Invariant holds. No dead ends. |
| Draft 0.2 advance, as written | Fails in 3 to 4 steps, in both readings of the text |
| Advance and refresh (1,544 states; 16,476 at larger bounds) | Invariant holds. The two sides can always resynchronise and clear a pending refresh. |
| Concrete model, layers 1 to 4 | 53 tests pass |
| Layer 5, and what it changes in layers 1 to 4 | 82 tests pass. For each of 35 rules, one shows a fault with the rule off and closed with it on. |
| Randomized hostile schedules | 400 runs, 1,288 commits, 533 refreshes committed before the device knew. No dead pairing. |
| Key and nonce reuse | Audited in every test. No violation, apart from one test that reuses a key on purpose. |
| Three schedules that broke the condition of Draft 0.6's combiner | One breach each under that function. None under this one. |
| Deliberately re-introduced bugs | 132 of 132 caught in layers 1 to 4, and 4 more by the randomized schedules alone. 228 of 228 in layer 5. |
| Every refusal in the model, removed in turn | 257 of 259 make a test fail. The other 2 are kept, each for a written reason. |

The pair-key invariant is: the site's key is always one the device holds or can derive, and the site is at most one generation ahead.

Section 6.10 was modelled first as Draft 0.3 stated it. That reproduced four faults, one of them fatal to a site's association. The model keeps those rules behind a switch, so each fault can still be shown.

### 2.3 The symbolic model

First contact, as this draft has it, is analysed in Tamarin 1.10.0, against an attacker who controls the network and can take a centre's keys, a site's ticket keys, a site's signing key, a device's association keys, and the secrets of a broken key exchange. It is in the project's `symbolic/` folder.

| Check | Result |
| --- | --- |
| One centre, symmetric-only | 13 lemmas verified |
| One centre, hybrid | 16 lemmas verified |
| Two centres, symmetric-only | 13 lemmas verified |
| Two centres, hybrid | 16 lemmas verified |
| Ten deliberately broken variants | Each fails as expected |
| Two variants without `identity_hash` in the context | Every lemma still holds. The model cannot test that binding. |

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

The executable model checks agreement, recovery and key hygiene between honest parties. For layer 5 it runs the faults that were found and shows each closed, and explores nothing. The symbolic model checks secrecy and authentication of first contact only, with a perfect combiner. Signatures are a stand-in in the first and ideal in the second. ML-KEM is absent from both. Each transaction is assumed atomic. Section 13.6 lists these limits in full.

### 2.7 The wire formats, executed

Until Draft 0.5 no code used the byte layouts of section 12. Three programs now do, and each was written from a different starting point. Both codecs are at this draft, layer 5 included.

| Program | Written from | Covers |
| --- | --- | --- |
| The executable model | The design, over four drafts | Behaviour of layers 1 to 3, with simplified layouts |
| A codec in Python | The text of the draft alone, by an author who saw neither of the others | Every structure of section 12 and every formula it needs |
| A core library in Rust | The text and the model | The primitives, the combiner, every formula and every structure, with real SLH-DSA, X25519 and ML-KEM-768 |

| Check | Result |
| --- | --- |
| Rust core against the model: every value derived in a run through layers 1 to 3, in both profiles and both modes | 158 values, all equal |
| Rust core against the Python codec: every structure encoded from the same fields, then decoded | 238 cases over 60 structures, equal byte for byte in both directions |
| The same, for every formula | 205 derivations equal |
| Malformed inputs | 913 refused by both, 328 edge cases accepted by both, no difference |
| Layers 1 to 3 carried end to end in these structures | Passes, on an attacker's requests too |
| Rust core against OpenSSL: the key exchange, and for each `sig_alg` a key pair from a seed, a deterministic signature and a hedged one | Equal, the signatures byte for byte |
| Faults put back into the Rust core, one at a time | 423 of 423 caught |
| The same, with only the comparison between the codecs left running | 399 of 423 caught |

A device and a key centre were then written from Draft 0.7 and from *Minicrypt over HTTP*: the device in Rust on the core library, the centre in Elixir. The device runs beside the model message by message, through 8 flows and 5,890 comparisons, all equal. Of 188 faults put back into it, all are caught. The centre answers 41 flows of the model over HTTP with the reference's bytes, and of 133 faults put back, all are caught. So a device's rules for accepting a message now run on the wire formats, with real ML-KEM and SLH-DSA. Their findings are in section 2.1.

Four programs were then brought to this draft: that device, a site and a witness in Rust on the core library, and that key centre. Each runs beside the model step by step, and each has a list of faults put back into it one at a time.

| Program | Its tests | Beside the model | Faults put back |
| --- | --- | --- | --- |
| Device | 247 | 25 flows, 11,098 comparisons, all equal | 659 of 659 caught |
| Site | 190 | 17 flows, 4,881 comparisons. Every difference is listed with its reason. | 536 of 536 caught |
| Witness | 196 | 59 flows, 27,072 comparisons. Four differences are listed, each with the sentence that allows it. | 303 of 303 caught |
| Key centre | 394 | 83 flows over HTTP, each equal | 506 of 506 caught |

The five were then run together on one machine, with real keys throughout: two key centres, four witnesses with a quorum of three, a site and a device (`demo/` in the project). The site registers at both centres and activates. Each centre publishes a snapshot, and all four witnesses sign it. The device pins the site from both centres' answers and the site's own, pairs under profile F in hybrid mode, runs a session, advances and refreshes. Both ends then export the same WireGuard key (section 8.6), and two WireGuard interfaces complete a handshake under it. The run takes 68 seconds. The device fetched 209,454 bytes from each centre before the pin (section 12.11). The key centre and the witness had exchanged no message before this run. It is one flow: one manifest, one policy table and one snapshot from each centre, all on the loopback address.

Where the two codecs disagreed about Draft 0.4, the text was ambiguous, and it now decides. Where both made the same guess, the text was silent, and it now says what they guessed.

Two of the faults put back swap two fields in a writer and its reader together, so that the broken program still reads what it writes. Only the comparison between the two codecs catches those. One takes the three parts of a signing seed in another order, and only the comparison with OpenSSL catches that.

Brought to this draft separately, the two codecs agreed on every input at the first comparison: 238 structure cases, 205 derivations, 900 refusals and 327 edge cases. Each author had listed twenty sentences as silent, readable two ways, or at odds with another. More than half of each list was on the other, and wherever both had marked a sentence they had read it the same way. Among them: whether the hash in a witness's seal covers a length, whether a decoder compares the order of the snapshots a witness is sent, what a reader does with text whose last character has stray bits, which of a manifest's stated properties a decoder checks, and whether a signature of layer 5 has a `sig_alg` byte, where section 5.5 said one thing and section 12.10 another. The text now decides each. One structure was renamed, because `Seal` was already the function of section 5.2.

The Rust author then measured what that comparison can see. With every other test turned off, it caught 387 of 421 faults. Ten of the rest were decoder rules that no shared input isolated. The Python author added an input for each and decided each from the text. Nine agreed. The tenth was a response read with a request type that has no row in section 12.6: one codec refused it, and the other read a refusal without looking at the type. The text had not said, and now it does. The faults the comparison still misses are outside what a file of inputs can reach: real signatures, the combiner's refusals, the tree's error cases, the table of types, and what a fetch returns once it is read.

Brought to Draft 0.7 separately, the two codecs gave the same value for every call to the new combiner at the first comparison, and the Rust core matched the model's trace at its first run. Each author had marked the same two sentences of section 5.3 as open: what a term message is, and when `prk` is erased. Each had read them the same way, and the text now says both.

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
| 5. Transparency and governance | Registrations, certificates, revocations, policy | The authenticated current state of centres, sites and policy | Fewer than `2q - n` of the witnesses of any one roster are dishonest (section 10.6) |

Layers 4 and 5 inform trust decisions. They never carry key material.

### 3.2 Parties

| Party | Role |
| --- | --- |
| Device | One installation of the client. It holds one association per centre and one pairing per site. A new pairing with a site replaces the old one when it completes, and the old key is erased. Until then the old one stands. |
| Centre | Holds an association with each device and each site, and issues tickets. Appears in layers 1 and 2 only. |
| Site | A service identified by a canonical name. It opens tickets and holds pairings. |
| Introducer | A device certified to hand components to other people in person |
| Operator | A person with an enrolled device who administers a site |
| Witness | An independent party that checks a centre's registry and countersigns its snapshots (section 10.5) |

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
| Dishonest witness | Signs what an honest witness refuses, seals what it never checked, withholds what it holds, and colludes with a centre |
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

Hybrid mode is the default from first deployment. The mode is recorded with each pairing and fixed when the pairing is made. A refresh does not change it (section 8.4). A site publishes in its record which modes it runs for new pairings (section 10.2).

**The mode does not say what carries a pairing's sessions.** While policy trusts a public-key exchange, Minicrypt traffic SHOULD also run inside ordinary TLS, whichever mode the pairing was made in. A site publishes in its record which carriers it offers (section 10.2), and a pairing made in either mode uses any of them. A pairing made in hybrid mode goes on over plain transport if the site stops offering TLS, as it may after a declared break (section 11.4). A sealed session is as strong over one carrier as over another.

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
| I12 One history | All the witnessed snapshots of one centre lie on one chain, whichever manifests they were witnessed under |
| I13 Notice | A witnessed snapshot shows a site under a new identity key only after that key and its date were announced, served for seven days by the honest witnesses whose last call the change rests on, and called with no objection of the owner's held by `n - q + 1` honest witnesses |

I6 and I7 are checked mechanically by the executable model. I1 and I2 are proved for first contact in the symbolic model. The rest are argued in section 13. For I12 and I13 the model also runs every fault its reviews found against them (section 2.1).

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
| Session lifetime | 24 hours. Gone once 86,400 seconds have passed. |
| Body of one centre exchange | 1 MiB |
| Sessions open at once per pairing | 16 |
| A session opened but not yet used | Discarded once 30 seconds have passed |

The site enforces the three limits on sessions. A device that meets one sees `Refused` or silence, and opens a new session. An advance or a refresh that reaches a site with no record left to send in that session meets one: the site applies nothing of it (sections 8.3 and 8.4).

The cipher is not key-committing. Section 13.4 explains why no commitment is added.

### 5.5 Signatures

Every signed structure of layers 1 to 4 carries a `sig_alg` byte. The signed objects of layer 5 carry none for their own signature: the role of the key fixes its algorithm (section 12.10).

| `sig_alg` | Algorithm | Public key | Signature | Roles |
| --- | --- | --- | --- | --- |
| 1 | SLH-DSA-SHA2-256s | 64 bytes | 29,792 bytes | Site identity keys, root introducers, governance keys, snapshot keys and witness keys |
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
| Any other exchange | 15 |

ML-KEM here is ML-KEM-768 or ML-KEM-1024. *Minicrypt over HTTP* gives this table by the code point of each group, and both ends of a connection use that one table.

A centre behind a proxy that ends TLS learns the group from that proxy, over a path its operator controls, and places it by the table itself. A party that cannot learn the exchange of a connection records nothing for it: it neither asks for a component there nor issues one (section 6.2).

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
- **Deletion.** A key this draft says to delete MUST be erased before the step completes. Erased means that the party can no longer produce the key from its working storage. Old versions of a database row, logs and discarded media are the operator's to protect, and a key recovered from them is a key that was stolen (section 13.5).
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

A device keeps the record of every component of its account. From those records it computes what the account supports (section 9.3), and it takes no level from a centre's word. For a transfer component it also keeps what the old device said its own records supported (section 6.7).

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

**How long an unused component waits.** The centre erases the seed when the time has passed.

| Component | Waits unused for |
| --- | --- |
| Network. Optical, shown just in time. Transfer (section 6.7). | 600 seconds |
| Direct. Optical, at a kiosk. | 600 seconds |
| Optical, in an offline batch or printed | What its issue record says, and 30 days at most |

A centre refuses an issue record that asks for longer than its row allows.

The centre MUST check the introducer's certificate, eligibility and quota (section 10.9), the signature, each commitment and the expiry before storing a seed.

An issue record is for channel 1 or 2. The other two channels have no introducer. The `enrol_id` values of a record are distinct. A centre refuses a record that repeats one, or that names one it already holds (section 5.7).

**Network components** need no introducer. A device sends a `ComponentRequest` to a centre over TLS. The centre picks an `enrol_id` and a seed, and returns them in a `ComponentReply` (section 12.4).

- **The device fetches it itself**, over its own TLS connection. A seed that reached the device through another program's connection, a browser's for one, is not a network component, and this draft defines no component of that kind. **Why.** Both sides record the key exchange they observed. The check means something only if the device saw the handshake that carried its seed, and a seed shown on a screen has been seen by more than one connection.
- A party that cannot learn the key exchange of a connection neither asks for a network component on it nor issues one. The same holds for a site's component on the TLS path (section 6.10): such a site uses the relay path.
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

- The centre MUST make these checks, in this order, for an activation and for an added component (section 6.6):
  1. What time alone removes: components that have expired (section 6.2), and accounts that have been pending for more than 24 hours.
  2. The entry is known. One that is used, voided or expired is not.
  3. `tag1`. A wrong one is a failed attempt, and nothing else is. The centre MUST void an entry after three.
  4. The observed values match the record. A difference is refused and is not counted.
- **Why time first.** Nothing is then counted against a component that could no longer be used, and the answer does not depend on who asked first.
- The device MUST verify `tag2`, and check that `R` names the `enrol_id` it sent and shows the three values it observed.
- Both delete `s` and `AK`.
- The account is pending until the device completes one centre-channel exchange. While pending, an identical request receives the identical response.
- At the account's first exchange the centre deletes the stored response. A repeat of the request is then refused, as for an entry the centre does not know.
- A pending account is deleted after 24 hours, with its stored response. A device whose activation response was lost for a day has spent its component.

### 6.5 The revocation secret

The device generates `r = rand(32)` and sends only `revoke_commit = H("MC1 revoke" || r)[0..32]`. The app shows `account_id` and `r` once, for the user to keep offline. The device keeps `r` with the account: it gives a holder of the device nothing the chain key does not, and section 6.6 needs it.

- A revoke request (section 12.5) carrying `account_id` and `r`, over any transport, closes the account, at any time. A pending account closes too.
- A centre answers every revoke request alike, with nothing. **Why.** One answer for a wrong secret and another for a right one would tell the two apart, to anyone who can send a guess.
- A device MAY replace the commitment with a rotate request in the centre channel. The new commitment takes the place of the old in the exchange that carries it. The device shows the new `r` when the response opens, and the old one stands until then. A response that opens and is not as listed leaves the device with the old `r` (section 6.8), and the centre may hold the new commitment. Only a centre at fault answers so, and the device tells its owner that this account may not close on its secret, until a later rotate is answered as listed.
- Nobody who saw the first seed or the activation can compute `r`.

**What revocation does not reach.** Whoever holds a device's chain key can replace the commitment, or move the account and finish the move (section 6.7). The owner's secret then closes nothing. Revocation answers a device that is lost or locked, and a clone that has not yet acted. A clone that has acted is answered by the recovery of section 6.6.

**Closing an account.** An account closes in one of three ways.

| How | What closes it | What the centre keeps | What it answers afterwards |
| --- | --- | --- | --- |
| Revocation | A revoke request whose `r` opens the account's commitment | Nothing a request could be answered from | Nothing to a revoke request. An exchange is refused as for an account the centre never held. |
| Retirement (section 6.8) | A retire request in the centre channel | The final response, for 24 hours | That response to the same request. Nothing else. |
| A move that asked for it (section 6.7) | The first exchange of the new account | Nothing | As after a revocation |

- The centre erases the chain key in the step that closes the account.
- The component records stay. A later account's assurance may be computed through them (section 9.3).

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

Both tags are keyed from the new seed. The centre applies the combination inside the exchange transaction. The device applies it after verifying the response. A response that opens and is not as listed is not applied (section 6.8): if the centre mixed the seed all the same, no later request opens there. Only a centre at fault answers so. The device tells its owner, and a new enrolment replaces the account. A later response that opens shows that the centre did not mix the seed, and the account stands. Where a new enrolment does replace the account, the device then closes the old one with a revoke request (section 6.5), which needs no channel. It sends that request once the new account has completed its first exchange, and until a centre has answered it at all: the answer is nothing either way, and says nothing of whether the account closed. The centre makes the four checks of section 6.4 in their order. An entry it does not know, a wrong `tag1` and a difference in the observed values each produce an authenticated refusal, and the exchange completes without mixing. The centre counts a wrong `tag1` against the component as in an activation, and voids the component after three.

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

1. The old device picks one `enrol_id` for the transfer, 16 random bytes that it uses for no other, and `t = rand(32)` for each centre. It sends the `enrol_id` and that centre's `t` in a transfer request in each centre channel.
2. The centre stores `t` as a pending component with channel 4, linked internally to the old account. It expires after 10 minutes. A request that names an `enrol_id` the centre already holds is answered with status 4, and what is held stays.
3. The old device shows a QR payload that names the centres that have accepted, with the transfer flag set, that `enrol_id`, a zero `introducer_id`, and for each centre its `t` and what the old device's own records support there: a level and its `kex_alts` (section 9.3).
4. The new device activates as in 6.4 and receives a new account. It keeps what the payload said its source supported, beside the component's record.
5. If closure was requested, the old account closes when the new one completes its first exchange.

- **A centre that has not accepted is left out of the payload.** Its account stays with the old device, and another transfer can move it later. With no centre accepted there is no payload. A centre whose account has closed since it accepted is left out too: the transfer there died with the account.
- **A transfer names at most four centres**, as a payload holds (section 12.4). A centre counts from the request sent to it, and no longer once it has refused. A device with more makes another transfer, under another `enrol_id`.
- **The old device shows the payload for 10 minutes at most**, counted from its first request, and then deletes each `t`. A centre drops its component 10 minutes after it stored it. A transfer request still unanswered then is sent until it is answered, as any request is (section 6.8), and its `t` is not kept.
- **A transfer is finished at the new account's first exchange.** Past that the new account stands, with its own revocation secret.
- **A transfer nobody has finished dies with the account it came from.** When the old account closes, the centre deletes the unused transfer component, and any account made from it that has made no exchange.
- **Why the old device says what it supported.** Section 9.3 resolves a transfer through its source, and the new device holds none of the old one's records. The old device is the one party besides the centre that knows them, and it is the owner's own. A new device that is told nothing supports nothing from the transfer.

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
| A response that opens and is as listed, with any status | The exchange is complete. Apply its effects, store `CK_{n+1}`, delete `CK_n` and the request. A refusal status is a final answer. |
| A response that opens and is not as listed | The exchange is complete, and has failed. Store `CK_{n+1}`, delete `CK_n` and the request. Apply nothing that the response holds. |
| Anything else, or nothing | No state change. Resend the identical bytes later. |

**As listed.** A response is as listed when it holds a `status` this draft defines, a claim, and the payload which that status and the request's type carry (section 12.6): none with a refusal, the row's own with a success. A device reads a success only by the row of the request it sent. Of any other response it applies nothing: not the claim, not an added component, not a new revocation secret.

**Why the exchange completes.** A response that opens came from the centre, and the centre's chain has moved. A device that kept its request would be sent the same response for ever, and the account would be dead at that centre. A status that a later draft adds so costs an older device one request, and not its account.

A device MUST NOT build a second request while one is outstanding, and MUST run one exchange at a time per account.

- The device opens a response with the head it expects as associated data: its own centre, account and counter. A response to anything else does not open. The head that arrived is decoded, and is no other input to anything.
- One response is checked further before it completes an exchange: a successful answer to an add request (section 6.6).
- **A request type a centre does not serve** is answered with status 6, not served (section 12.6), and the exchange completes. That is for a type of the table of section 12.6. Any other value is malformed, and is answered with status 4. Status 4 says a request was malformed, and a device cannot tell that from a mistake of its own. The device sends that centre no further request of that type. It MAY forget what it learned when it takes a new manifest (section 10.3) or is itself updated. What one centre does not serve says nothing of another.

| Centre holds `n`, request has `m` | Action |
| --- | --- |
| `m = n`, and it opens | In one transaction: execute, seal the response, store `H(Request)`, the response, `CK_{n+1}` and `n+1`, delete `CK_n`. Send only after commit. |
| `m = n`, and it fails to open | Refuse. No change. |
| `m = n-1`, and `H(Request)` matches | Resend the stored response |
| Otherwise | Refuse. No change. |

- When an account is retired, its final response is kept for 24 hours, and a repeat of the retire request is answered with it. A device that has stored a retire request deletes the account at any response that opens, a refusal and one that is not as listed included.
- **What a device may conclude.** A response that opens is the only confirmation there is. `Refused`, or silence, says nothing, and the device keeps its request and resends it. Two operations can end with no confirmation. A device that has stored a retire request treats the account as closed from then on, whether or not the response ever arrives, and builds nothing more on it. A revocation (section 6.5) has no reply that can be authenticated, because `r` is no longer secret once it has been sent. It may be sent again.
- A centre MUST NOT resume from stored state older than its latest commit. If that happens, every affected account is treated as compromised.

The model explores this machine exhaustively. The centre is never more than one step ahead, and when it is, the device holds exactly the request the centre has cached.

### 6.9 Canonical service names

```
service_name = host [ ":" port ]
site_id      = H("MC1 site" || service_name)[0..16]
```

- `host` is lower-case ASCII, with internationalised names converted to A-labels and any trailing dot removed. It is one or more labels joined by single dots, 253 bytes at most. A label is 1 to 63 of the letters `a` to `z`, the digits and the hyphen, and neither begins nor ends with a hyphen. An IPv4 address has this form. An IPv6 address does not, and names no service.
- `port` is 1 to 65535 in decimal with no leading zero. It is omitted when it is 443.
- The scheme and path are never part of the name.
- Matching is exact. `www.example.com` and `example.com` are different services.
- A service name is at most 255 bytes, which is what a site's record holds (section 12.10). A longer one names no site.
- A receiver refuses a name that is not already in this form. It converts nothing.

### 6.10 Site associations

A site's association with a centre is built like a device's, except that components arrive by an operator or over TLS, the key advances by the clock, and changes to it are numbered.

This section is rewritten from the model. As Draft 0.3 stated it, four things went wrong: an activation that straddled an hour boundary was refused, a lost reply blocked a site for good, an old request could be replayed to the same effect, and a response that arrived late left the association dead. Each is a test in the model, shown under the old rules and under these.

#### Getting a component

The centre assigns each component a `component_id` and a secret `sk`.

| Path | How it is requested | How it is authenticated |
| --- | --- | --- |
| TLS | The site's server sends a `SiteComponentRequest` over TLS, and the centre answers with a `SiteComponentReply` | The request is signed with the site's online key |
| Operator relay | The operator's device asks in its centre channel, and the operator carries the component to the server | By the operator's centre channel. The centre records which account asked, and serves only an account the site has granted (section 10.8). |

**When it was asked for.** A component was asked for when the request for it was first built, by the clock of whoever built it.

- **On the TLS path** the site keeps that time with each `SiteComponentRequest`. A component that comes back in answer to a request was asked for at that request's time. A later request does not move the time of an earlier one.
- A `SiteComponentReply` names no request. It answers the request on whose connection it came, and a site refuses one that answers no request it holds. A site drops a request when its reply comes. It MAY drop any request 4,200 seconds after building it: no centre answers it later.
- A site asks a centre for no component while it holds one from that centre unused, or waits on a change of generation there. The centre would refuse it (below), and a second component would have the site discard an `sk` or an `m` that it may not discard.
- A site takes none then either, by either path. It first makes a change whose epoch has come by its own clock: that one is not waited on. A reply that comes while the site holds a component or waits is refused, and its request is dropped as any is. An operator who is refused loses nothing, and brings the same component again when the site's clock has reached the change.
- **On the relay path** the operator's device notes the time when it first builds the `ExchangeRequest`, and keeps it with the stored request. A request sent again keeps its time.
- An operator carries five things to the server: the `component_id`, `sk`, that time, and the hop and the key exchange the component came over, which the site states as `observed_hop` and `observed_kex`. How they are carried is the deployment's affair.

**Why the first building.** A reply can be held up, and a request sent again is answered with the response to the first (section 6.8). The secret in either is as old as the first request. A site that kept one time for a centre, and asked twice, would take the reply to its first request for the answer to its second (`overtaken`).

Rules for the centre:

- **One at a time.** It MUST refuse a new component for a site while one is unused, or while a change of generation is scheduled. A component issued over TLS and one relayed share the one slot, so an operator can be refused for an hour by the site's own unanswered request.
- **The present epoch.** It MUST bring a site's chain to the present epoch before any step that reads it. A change of generation then takes effect at its epoch, whether or not a ticket happens to be issued.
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

Three counted failures void the component. Step 3 applies to every component, the first included. Step 4 applies to every component after the first. For a first component there is no chain key yet, so the centre checks only that `site_auth` is zero. It refuses a request where it is not, and does not count that.

- **Why the order matters.** Someone without `sk` is stopped at step 1 and gets three tries. Someone who has only `sk` gets three tries at step 4. Nobody gets unlimited guesses at anything secret.
- **The site checks the response.** `tag2`, against one of the requests it has sent. That the record names this component and this site, and shows the observed values of that request. That `E_eff` follows from that request (below). That `g` is 1 for a first component, and one more than its own for a later one. If a check fails it changes nothing and goes on resending.
- **Why step 4 may look ahead.** Deriving the next epoch's chain key from the current one is correct only if no change of generation takes effect in between. The one-at-a-time rule guarantees that. An implementation MUST NOT relax one without the other.

#### Generations and epochs

An epoch is one hour: `E = floor(time / 3600)`. A generation `g` counts changes to the key's lineage. A site's first key at a centre is generation 1.

```
First component, g = 1:   SC at E_eff = Derive(sk, "MC1 site chain" || H(T), 32)
Each epoch:               SC_{E+1}    = Derive(SC_E, "MC1 site epoch", 32)
Ticket key:               TK_E        = Derive(SC_E, "MC1 ticket" || g, 32)

Later component, g + 1:   m           = Derive(SC_E, "MC1 site mix" || component_id, 32)
                          SC at E_eff = Combine( T, [ (10, site_id, m), (3, component_id, sk) ] )
```

In the last two lines `E` is the epoch the request names.

- The centre's response names `E_eff` and `g`. `E_eff` is the centre's current epoch for a first component and its current epoch plus two for a later one. Until then the old generation carries on.
- **The site checks `E_eff` against its request.** The centre accepted the request in the epoch `E` that the request names, or with its own clock one epoch behind (step 3). So `E_eff` is `E` or `E - 1` for a first component, and `E + 2` or `E + 1` for a later one. A site MUST refuse a response that holds any other value. **Why.** Section 9.5 judges from `E_eff` whether a key was renewed after a breach. A centre that could choose the number, or hold its answer back, could date a kept key after the breach. A held-back answer answers the same old request, so waiting gains nothing.
- The site computes `m` when it builds the request. It keeps `m`, `sk` and the request until it holds the response. The centre computes `m` when it accepts the request.
- Each side MUST delete `m` and `sk` as soon as it has computed the new chain key. The centre does that when the change takes effect. The site does it then, or when the response arrives if that is later.
- The new chain key is secret if either the old chain key or `sk` is.
- The site deletes `SC_E` on stepping forward and `TK_E` 900 seconds after epoch E ends: it opens a ticket in the 899th second and not in the 900th. The centre deletes both when the epoch ends.
- For 900 seconds after a generation change takes effect, the site accepts tickets under the old generation for the previous epoch and the new generation for the current one.
- **A ticket naming any other generation or epoch is refused silently**, like any other invalid ticket. The generation field is not authenticated until the ticket opens, so it MUST NOT trigger any change of state. A site MAY alert its operator if such refusals become frequent.
- All servers of a site MUST read `g`, `E` and `SC` from one authoritative store.

**Why `m` and not a chain key.** Draft 0.3 built the new key from the old chain key at the epoch before the change. A site that had not yet heard when the change would take effect went on stepping its chain and deleting old keys. If the response reached it after the change, the key it needed was gone, and the centre had already moved on. With `m`, the site needs nothing from the old chain after it builds the request, so it can finish however late the response is. `m` is one output of a pseudorandom function keyed by the chain key, under a label used for nothing else. It opens no ticket and yields no other chain key.

#### Retrying

- A site stores each activation request before sending it, and resends it unchanged.
- **A site builds an activation request only in the epoch its component was asked for, or the next.** The epoch is counted on the asker's clock, as the site noted it or was given it. A site refuses a component said to have been asked for more than 300 seconds ahead of its own clock. It refuses one that arrives after both epochs, and holds nothing of it.
- A site MAY build a second request for the same component only when its own clock has entered a later epoch than its first request names. So a component has at most two requests.
- **Why the asking.** A component is issued after it is asked for. An epoch bounded by the asking so bounds when the secret was made, on a clock that is no centre's. Someone who kept a component's secret from a breach can answer a request at any time, and the answer is authenticated by that secret alone. The site never builds the request such an answer would fit.
- A site MUST keep every request it has sent for a component, and MUST resend all of them, until one is answered by a valid response. The centre may have accepted any of them, and the site needs that request's bytes to use the response.
- An identical request receives the identical response. The centre MUST keep its latest activation response for a site until that site activates a later component, which it can do only once it holds the key this response leads to.
- A response that arrives after `E_eff` is still good. The site computes the chain key at `E_eff` and steps forward to the present. Until it does, it cannot open tickets of the new generation at that centre.

#### Giving up

A site that hears nothing after an activation request cannot tell a request that never arrived from one that was accepted while the replies were lost. A refusal it cannot authenticate looks the same in both cases. It learns which from the centre's snapshot (section 10.7).

- A centre accepts an activation only while the component is unexpired, by its own clock. Each snapshot shows, in the site's entry, the generation and the component of the last activation the centre accepted. So the entry in a snapshot dated after the component expired says for good whether it was used.
- If the site's clock read `R` when the component came, the centre issued it no later than `R + 300` by its own clock, and accepts it no later than `R + 3,900`. The site waits for a snapshot dated later than that. One dated exactly then is too early.
- `R` is when the component came. It is not when the component was asked for, which is earlier, and counting from that would end the wait while the centre still accepts the component.
- A site MUST NOT discard `m`, `sk` or its requests for an unanswered activation except on its own entry in one such snapshot, which it has accepted and holds in date (section 10.3). The snapshot need not be witnessed: the entry is the centre's own account of what it accepted. The entry MUST name the site's own identity key.

| The entry shows | The site |
| --- | --- |
| The component in hand | Goes on resending. The centre accepted it, and the response will come. |
| Another component, and the newest generation the centre has confirmed to the site | Discards `m`, `sk` and the requests, and asks for a new component |
| A generation the site never confirmed | Keeps everything and tells its operator. The centre accepted a component for this site that the site did not send. |
| Nothing: the snapshot proves the site absent | Keeps everything and tells its operator. A centre that issued a component holds the site. |
| Another identity key | Keeps everything and tells its operator. The entry is not this site's own. |

The newest generation confirmed is the one a checked activation response has scheduled, if one is waiting, and otherwise the one in use. Before the first it is zero.

This rests on two things, each stated here once. The two clocks differ by no more than 300 seconds: the centre checks that on the TLS path, where the site's request is dated, and on the relay path it is an assumption (section 13.1). And the centre says truthfully in its snapshot what it accepted: a witness attests to what a centre published, and not to what it left out.

#### Operators

- A centre relays a component only to an account for which it holds a grant signed by the site's identity key (section 10.8). The operator's device presents the grant in its centre channel (section 12.6).
- The site's record names a time before which every grant is void. A centre refuses a grant issued before it.

#### Limits

- **`observed_hop` is the site's own statement.** The centre cannot check whether a component was typed at a console, and a site's level depends on it.
- **A site whose clock is slow** refuses tickets for the new epoch until its own clock reaches it.

## 7. Layer 2: federated introduction

Layer 2 turns a device's and a site's separate associations into one pair key that both hold, under a trust policy neither side can be talked down from.

### 7.1 Trust policy

Each endpoint holds its own policy and never takes the other's word for it.

| Setting | Meaning | Default |
| --- | --- | --- |
| `profile` | F or T (section 4.2) | F for a device with associations at two or more centres under different operators. T otherwise. |
| `min_centres` | Contributions required, counted by operator | 2 under F, 1 under T. Under F a value below 2 is read as 2, and under T a value below 1 as 1. |
| `tolerance` | How many contributing operators may be lying | 1 under F, 0 under T |
| `min_assurance` | The lowest assurance level accepted (section 9.5) | 1 |
| `max_age_days` | How many days an assurance record counts before a refresh is needed | 0, meaning it never expires |

- **Device policy** changes only when the device's owner changes it.
- **The default profile is worked out when a pairing starts**, from the associations the device then holds, where the owner has named none. An association at a centre that has left use is counted: a centre's suspension does not lower the profile a device asks for. It is what the device asks for, and it changes nothing the owner set. A device that asks under F and is given too few tickets fails (section 7.7). It does not go on under T. Under T it uses one ticket. It may ask more than one of its centres, and which ticket it uses is its own choice.
- **Site policy** is part of the site's record, which the site's identity key signs (section 10.8): a tolerance for each profile, `min_centres`, `min_assurance` and `max_age_days`. A device MUST take it from a record it has checked under its pin, and from nowhere else.
- **Two centres with one operator are one contribution**, where contributions are counted (step 7 of section 7.5) and where they are scored (section 9.5). That operator holds the keys of both and writes the claims of both. Counted apart, its centres could be the two that profile F asks for, and could outvote the tolerance.
- **Who runs a centre is read from the manifest held** (section 10.3). A centre the manifest does not name has no operator known, and all such centres count as one.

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

A site has a long-term identity key and short-lived online keys certified by it. Section 10.8 gives the rules in full. Before a device's first pairing with a service, it MUST:

1. Fix the profile the pin is made under, before it reads any answer.
2. From every centre it will use, take a snapshot in date, the site's record and a proof of the site's entry. Every entry is active and names the identity key that signed the record, and all name one key. Under profile F there are two centres or more with different operators, and every snapshot is witnessed.
3. In hybrid mode, also fetch the site's record from the site itself over certificate-authenticated TLS, and check that it names the same identity key. This check does not depend on any centre.
4. Pin the identity key, and record the profile and which checks passed.

Afterwards:

- Every first contact and refresh for that service is verified against the pin.
- A first contact under profile F needs a pin made under profile F. A site pinned under T may be pinned again under F, to the same key.
- A record signed by the pinned key and numbered above the one held is taken from anywhere, and needs no proof.
- A different identity key blocks the pairing until the device's owner decides, and accepting a new key deletes that site's pairing.

If step 3 is impossible and only one centre vouches for the identity, condition 3 of section 4.2 is not met. The app MUST say that the site's identity rests on that centre's word.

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
- `site_state` is two numbers the centre holds for the site, each a `u32`, in this order: the version of the site's record, and `E_eff`, the epoch in which the site's key at this centre took the generation `g` (section 6.10). The device cannot open the ticket, so the centre states them beside it.
- `expires_at` is `issued_at` plus 600 seconds, exactly.
- The claims are those of section 9.3, as that centre evaluates them now.
- `policy_version` appears once per ticket. An endpoint MUST refuse a ticket whose `policy_version` is older than one it already holds from layer 5. The device checks this on the ticket response, and the site checks it again when it opens the ticket.
- The centre deletes `k_c` once the response is sealed, and keeps no record linking the account to the site.
- A centre limits how many tickets it issues to one account and for one site, and answers the rest with status 1 (section 12.6). Every ticket a site accepts costs it a signature and a stored response (section 7.5).

**The device checks each ticket response before it builds a request on it:**

1. The head of the ticket, which is in the clear, names the centre it asked and the `site_id` it asked for.
2. `policy_version` is not older than the one it holds.
3. `expires_at` is `issued_at` plus 600.
4. `device_claim` is no higher than its own records support (section 9.3). At level 1 it names no key exchange that those records do not, whatever level they support.
5. `site_state` names no later version of the site's record than the one the device holds. If it does, the device stops, fetches the record (section 10.8) and starts again with new tickets.

It does not compare either time with its own clock (section 8.5). The rest of the ticket is sealed to the site, which makes the same checks of the life and the version when it opens it.

**Why the record's version travels with the ticket.** A device that built a request on an old copy of a site's policy would compute another effective policy than the site, and first contact would end in a signature that does not match. The device could not tell that from a forgery. Told the version first, it stops before it builds. The record is signed by the pinned key, so the centre's word is only a prompt to fetch it.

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
- While the policy table it holds declares a break (section 11.1), a site MUST refuse a new pairing in hybrid mode, and a device builds none.
- The mode is in `ctx_pair` and in the assurance record, so nobody can change it in transit. These rules say who checks it against what. Draft 0.4 had none, and its model sent `mode` 1 in every request.

**Before it builds a request, the device checks**, under the effective policy it computed (section 7.1):

1. The profile is one its own policy allows.
2. The tickets come from at least `min_centres` distinct operators, and under profile T there is exactly one ticket (section 4.2).
3. Each ticket response passes the checks of section 7.3.
4. No breach touches the leg of any ticket (section 9.5). The site would refuse the request, so the device leaves that centre out. It then asks again of the tickets that are left, until it leaves none out: `established_at` is the earliest `issued_at` among them, and it moves when the earliest ticket goes.
5. Assurance, as it evaluates it from the tickets' claims (section 9.5), is not below `min_assurance`.
6. No ticket is from a centre that the manifest the device holds names and does not name as active, or that the device has stopped using (section 10.3). It asks no such centre for a ticket. A centre the manifest does not name is not ruled out by this, and counts as section 7.1 says. A device MAY use no centre but those its manifest names as active. Where a centre left use after its ticket was issued, the request is not built, and the device begins again without that centre.

A request that fails a check is not built.

**The site processes a first contact as one transaction:**

1. If `H(FirstContact)` is in its response store, return the stored response and stop.
2. Check the head: `site_id` is the site's own, the profile is 1 or 2, and the mode passes the table above.
3. Check the tickets as a set. The head of each names this site. They are in strictly ascending order of centre, so no centre appears twice. Under profile T there is exactly one (section 4.2). None is from a centre that the manifest the site holds names and does not name as active, or that the site has stopped using (section 10.3).
4. For each ticket: resolve the ticket key for its `g` and `E` (section 6.10) and open it. Check that its `bind` is the request's, that its `policy_version` is not older than the one the site holds, that `expires_at` is `issued_at` plus 600, and that the site's clock is no more than 300 seconds before `issued_at` and no more than 300 after `expires_at`.
5. Check that no `(centre_id, ticket_id)` pair is in the replay store.
6. Derive `K_c` and open the sealed part. Refuse a request whose sealed `profile` differs from the `profile` in its head. Outside a session, refuse a request whose `refresh_of` is not zero.
7. Work out the effective policy (section 7.1). Refuse unless the tickets come from at least `min_centres` distinct operators, which under profile F is never fewer than two. Refuse a request with a ticket whose leg a breach touches (section 9.5). Evaluate assurance (section 9.5), and refuse a level below `min_assurance`.
8. Choose `pairing_id = rand(16)`, which is never zero. Complete the key exchange if hybrid, build `AR`, derive `K_0` and `PK_0`. In each row of `AR` the site writes its own account of the epoch its key took that generation, and not the centre's.
9. Sign the response. Then, together: reserve every ticket in the replay store, store the response under `H(FirstContact)`, and store the pairing as pending.

A site MAY make the checks of steps 2 to 7 in any order. It answers `Refused` whichever fails, and stores nothing until every one has passed.

If any step fails, nothing is stored. Replay entries and stored responses are kept until 600 seconds after the latest ticket expiry, which step 4 bounds. They MUST survive restarts and be shared by all servers.

**Why a centre must be in use.** A centre that the manifest has suspended, or that was caught keeping two histories, still holds the key it shares with the site. Its tickets open, and its claims would count as a contribution. The policy table lists breaches, and neither of these is one (`unused_centre`).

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

1. Checks that the response names the hash of the request it stored, and a `pairing_id` that is not zero.
2. Builds the assurance record it expects: the `pairing_id` from the response head, the effective policy it computed, and its own tickets' claims, times and `E_eff` values.
3. Verifies the certificate against the pinned identity key, and the signature against the certificate, over the response head and the hash of the record from step 2.
4. Completes the key exchange if hybrid, and derives `K_0`.
5. Opens the sealed part and checks that it is byte-for-byte the record from step 2.
6. Derives `PK_0` and stores the pairing as pending.
7. Opens a session and advances at once (section 8.3). The pairing becomes active on each side when that side first verifies a session record from the other.

The device checked each ticket when it received it (section 7.3). Nothing is stored before step 6. If any check fails, the device discards the attempt. A site deletes a pairing still pending after 24 hours: it is gone once 86,400 seconds have passed since the site stored it.

**Why a pairing is not named zero.** Zero in `refresh_of` is how a request says it refreshes no pairing. A device that held a pairing named zero would ask to refresh it with a request that reads as one for a new pairing, and the site would make a second.

**Why the centre's `E_eff` is checked by equality.** The device builds its record before the site replies, from the value the centre stated. The site builds its own from what it noted itself at activation (section 6.10). The two records must be equal for the pairing to commit. So what both ends keep is the site's account, and a centre that states another value gets nothing committed.

**Why the profile is checked twice.** The site reads the profile in the head before it can open anything, and uses it to decide how many tickets to expect. The device's policy, sealed, names a profile too. The effective policy takes the stricter of the two. A device could ask under profile T with one ticket and seal a policy naming F. Without the check in step 6, the site would then record a federated pairing that one centre made. The model runs this.

**Why the signature comes first.** The site's share is not authenticated until the signature is checked. Draft 0.3 had the device run the key exchange on it first. The device can check the signature early because it can build the record itself, and the signature covers only the record's hash.

**Why an active centre fails.** The site signs the response head, which contains its share and a hash of the request it received. The request contains the device's share. If a centre replaces the device's share, the hash in the signed response is not the hash of what the device sent, and the device stops at step 1. If it replaces the site's share, the signature fails at step 3. It cannot forge the signature, so it cannot place itself in the exchange.

**Why the signature covers the request hash.** It is needed in both modes, for different reasons.

- *Symmetric-only mode.* A centre can compute `K_0`. Without the hash under the signature, it could take a response the site signed for one request and re-seal it as the answer to another. The device would finish a pairing on a response made for a different request.
- *Hybrid mode.* While the key exchange holds, nobody else can compute `K_0`, and the sealed response ties the request to the response through that key. Once the key exchange is broken, a centre that also learns the device's ephemeral secret is in the same position as in symmetric-only mode. The hash under the signature is what keeps the two ends in agreement then.

The symbolic model finds both attacks when the hash is removed. The second also runs as a test in the executable model (section 13.6).

### 7.6 Pairing identifiers and linking

- Every first contact that is not a refresh creates a new `pairing_id`. A site never issues the all-zero value, which in `refresh_of` means a new pairing, and a device refuses a response that names it (section 7.5).
- A new pairing carries no user identity. A site links it to an account only through its own sign-in performed inside that pairing's channel, or through approval sent inside an already linked pairing's channel.
- A site MUST NOT link, merge or replace pairings on the strength of any identifier a client supplies.

### 7.7 Failure cases

| Case | Outcome |
| --- | --- |
| Too few centres reachable | First contact fails. No downgrade. |
| A ticket is invalid, expired, replayed, or names an unexpected generation | Generic refusal. The device requests fresh tickets. |
| The mode does not match the hybrid input, or the site does not run it | Generic refusal |
| A breach touches a centre's leg | The device leaves that centre out. A site refuses a request that carries its ticket. |
| The request or response is lost | The device resends identical bytes until the latest expiry among its tickets, then starts again with new ones |
| A request is waiting, and the device is asked for other terms | The device refuses. The stored request is what the site will answer. |
| The two sides compute different assurance records | The signature does not match the device's record, and the device stops at step 3. The site's pending pairing expires. |
| The device holds an old copy of the site's record | The ticket response names a later version. The device stops before it builds, fetches the record and starts again (section 7.3). |
| The identity key differs from the pin | Blocked until the owner decides |
| A centre alters either key-exchange share | The device stops at step 1 or 3 |

- **The device's clock is read in one place.** A device resends a waiting request until the latest `expires_at` among its tickets, by its own clock. Nothing but how long it waits depends on that clock.
- **A waiting request keeps its terms.** A device sends a stored request again only under the terms it was built on: the profile, the identity key, and for a new pairing whether it is hybrid. Asked for anything else while one waits, it refuses. Asked again under the same terms, it hands back the stored request as it is, and uses nothing of the tickets it was given. A refresh that is pending is held to its profile in the same way (section 8.4). **Why.** Whoever asks again is promised what the stored request says. A device asked for profile F that handed back a request built under T would pair under T.
- **Every repeat is bounded.** A device that resends, or starts again, does so a bounded number of times, and then tells its owner. The number is the device's own.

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
- A site that cannot use a record replies `Refused`, or nothing (section 12.2): one that is malformed, names no session the site holds, is not the next in sequence, does not open, or opens to content that is malformed. A record that opens is the peer's, whatever its content. It takes its place in the sequence, and it makes a pending pairing active (section 7.5), before its content is refused. A device does not reply to a record it cannot use. Neither reply is authenticated, and neither changes what the device holds about the pairing.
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

- A device MUST advance as the first act of the first session after pairing. If the state record names generation 0, the device tries once more in each later session, and no more than once. A try whose answer is lost was that session's try, and while the state names generation 0 the device sends no other advance in that session, whoever asks. The pairing is made all the same: it is active from the first session record verified (section 7.5).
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

In a session whose state names generation 0, the one advance of section 8.3 goes first, and a refresh is sent only if the site stayed. A refresh that the site then does not commit stays pending until the advance of the next session: section 8.3 allows no second advance in this one.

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

Layer 3 provides keys. What carries the data is a separate choice. The keys of this section are given for an active pairing only: until a side has verified a record from the other, its peer has proved nothing.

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

A site publishes which it offers, in the `carriers` of its record (section 12.10). A pairing made in either mode uses either. Draft 0.5 chose between them by the pairing's mode, which is fixed, so a pairing made in hybrid mode could never have used `psk_ke`.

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

- `kex_alts` matters at level 1. It is the set of key-exchange identifiers such that the leg has a component depending on that exchange alone. A centre writes it for a device's leg as for a site's: at activation, when a component is added, and across a transfer.
- `lineages` counts disjoint verified physical lineages. It is informational, and any value is accepted.
- `kex_alts` may have any bit set. A bit that section 5.9 does not define adds nothing until policy trusts it, and bit 15 never does.
- Transfers are resolved through their source before the level is computed. A centre resolves one through the old account's records. The new device resolves it through what the old device told it: a level and its `kex_alts` (section 6.7).
- Whether a site's component was entered at a console is the site's own statement (section 6.10).

```
eval(claim, P) = claim.level                      if claim.level >= 2
               = 1   if claim.level = 1 and kex_alts shares a bit with trusted(P)
               = 0   otherwise
```

**What a device's own records support.** A device computes the level of its own leg from the component records it keeps (section 6.1), by the table above.

| Component record | Supports |
| --- | --- |
| Network | Level 1, and the bit of `kex_alts` for the key exchange it rode on |
| Optical, once the check of section 6.3 has succeeded | Level 2. Level 3 with a second from another introducer under another root. |
| Direct, once that check has succeeded | Level 3 |
| Optical or direct, before the check succeeds | Nothing |
| Transfer | What the old device said its records supported. Nothing, if it said nothing. |

A device MUST refuse a `device_claim` above the level its records support, and one at level 1 that names a key exchange they do not. The second holds whatever level the records support: a centre may say less than the truth of a level, and may not name an exchange that no record of the device does. It takes nothing from the claim a centre last sent it. It cannot check a `site_claim`, which is why evaluation tolerates lying centres.

**Why the device computes it.** A device that compared a ticket's claim with the centre's own last claim would be checking the centre against itself. A centre that claimed level 3 for one unverified optical component would be believed.

### 9.4 The pairing assurance record

Both ends build the same record at first contact and at every refresh, and keep all of them for the life of the pairing.

```
AR = header || pairing_id || profile || mode || tolerance
     || min_centres || min_assurance || max_age_days
     || identity_hash || established_at
     || hybrid_flag || kex_bit
     || count || count * ( centre_id || g || E || E_eff || device_claim || site_claim )
```

- `established_at` is the earliest `issued_at` among the tickets. The device computes it from its ticket responses, and the site from the tickets it opens.
- `profile`, `tolerance`, `min_centres`, `min_assurance` and `max_age_days` are the pairing's whole effective policy (section 7.1). For a refresh they are the policy that refresh runs under, which may be stricter than the stored one.
- `mode`, `hybrid_flag` and `kex_bit` are those of the request (section 7.5). A refresh record has the pairing's mode, `hybrid_flag` zero and `kex_bit` 255.
- The entries are in ascending order of `centre_id`, which is the order of the tickets.
- `E_eff` is the epoch in which the site's key at that centre took the generation `g`. The site writes what it checked at activation (section 6.10). The device writes what the centre stated beside the ticket (section 7.3). Zero means not known, and a key whose `E_eff` is not known is never taken as renewed (section 9.5).
- At first contact, the site's signature and `PK_0` both depend on `H(AR)`. At a refresh, the site compares hashes before it commits. Either way, two sides that disagree cannot end up with different keys in use.

**Why the whole policy.** Draft 0.3 put only the profile and the tolerance in the record. Each end computes the effective policy from its own view of the other's. If a device held an old copy of a site's policy, the two could agree on those two fields, complete a first contact or a refresh, and store different values for the rest. One end would then demand a refresh, or treat the pairing as unprotected, when the other did not. With every setting in the record, such a disagreement stops the exchange and nothing is stored.

### 9.5 Evaluation

For one record, under the current policy `P` and the record's tolerance `f`:

```
v_c       = min( eval(device_claim_c, P), eval(site_claim_c, P) )     for each centre c
            0 if a breach of centre c that P lists touches its leg (below)
v_o       = the largest v_c among the centres of operator o
v_x       = 1 if hybrid_flag is set and kex_bit is trusted in P, else 0
A_centres = the (f+1)-th largest v_o, or 0 if there are fewer than f+1 operators
A(record) = max( A_centres, v_x )

A(pairing) = max of A(record) over the records that still count
```

| `A` | Meaning | Shown as |
| --- | --- | --- |
| 3 | No single party but a centre held either leg's key, and enough centres agree | A |
| 2 | A physical source on both legs | B |
| 1 | Rests on a key exchange that policy still trusts | C |
| 0 | Nothing currently supports secrecy from the network | D |

**Why the (f+1)-th largest.** A lying operator can claim any level at each of its centres, and knows its own contributions. Among any `f+1` operators at least one is not lying, and its value is at least the (f+1)-th largest.

**Why operators, and why an operator's best centre.** The tolerance is a number of operators who may be lying (section 7.1). An honest operator's best leg is honest. A dishonest operator's legs are all its own word, and count once between them.

- Who runs a centre is read from the manifest held (section 10.3). A centre the manifest does not name has no operator known, and all such centres are scored as one operator's.
- A stored record is scored under the manifest held now. Its rows name centres, and no byte of it changes. When a centre passes to another operator, the level of every record that rests on both changes at once.

**Breached centres.** The policy table lists, for a centre, the time a breach began and the time it ended, or that it has not ended. One rule says whether a breach touches a centre's leg in a record. It is asked in three places: by a site admitting a ticket, by a device building a request, and by either end scoring a stored record.

- A breach that began more than 1,200 seconds after `established_at` does not touch the leg.
- A breach that has not ended touches it.
- A breach that has ended touches it unless the site's key at that centre has been renewed since.

```
asked_from = (E_eff - 1) * 3600          for generation 1
           = (E_eff - 3) * 3600          for a later generation
renewed    = E_eff is known, and asked_from > end + 300
```

- **A `g` that is not 1 is a later generation**, zero included. That is the stricter of the two lines. An `E_eff` of zero is not known (section 9.4).

- **A touched leg is refused when a ticket is admitted, and counts for nothing in a stored record.** A record stores the claims of its tickets, and whoever made the ticket chose them. A request admitted with that centre counted for nothing would leave those claims to be scored in full once the table changed.
- **Why a renewed key.** A breach exposes the site's chain key at that centre. Whoever kept it can go on making tickets after the breach ends, with any claims in them, for as long as that key's line stands. The end of a breach binds the tickets the centre makes, and nobody else's.
- **Why those epochs.** A first generation takes effect in the epoch the centre accepts its component, and a later one two epochs on. A site sends its request no later than the epoch after the one its component was asked for, and takes an answer only for the epoch its request names or the one before (section 6.10). So the component under a generation that took effect in `E_eff` was asked for no earlier than `asked_from`, and a component is issued after it is asked for.
- **Why 300 seconds.** Epochs are counted on the clock of whoever asked for the component, and the end of a breach is a time governance states. An asker whose clock runs 300 seconds ahead asks in the last moment of a breach at a time that reads as after it.
- **Why 1,200.** Every ticket of a request was acceptable to the site at one moment, and a ticket is acceptable from 300 seconds before it is issued to 900 after. So no two were issued more than 1,200 seconds apart, and none more than 1,200 after the earliest. A thief inside a breached centre can also date a ticket up to 900 seconds back, or 300 ahead.
- **What it costs.** A centre whose breach began up to twenty minutes after it issued an honest ticket is counted out with the rest. Every record made on an unrenewed key after a breach began counts for nothing on that leg once the table is known, the honest ones too. And an honest device cannot use that centre for that site until the site has added a component there and waited two to three hours. The rule errs toward zero.
- **What a device can see.** The `E_eff` beside a ticket (section 7.3) tells a device whether the site has renewed at that centre. It leaves out a centre whose leg a breach touches.
- **What Draft 0.5 did.** It asked whether the centre was compromised at `established_at`. With one centre issuing at 10:00, a breach of a second beginning at 10:01 and its ticket issued at 10:02, the record said 10:00 and the second centre went on counting. A review found this. The other fix was a time for each ticket in the record. This one changes no byte.

After a declared breach, a centre MUST issue level 0 claims for every association that has not gained a component since the breach was closed, and MUST NOT end the interval until it does so.

**Expiry is optional.** With `max_age_days` zero, the default, every record counts for the life of the pairing. A site MAY set `max_age_days`, after which older records count for nothing and the pairing needs a refresh. A record counts while fewer than `max_age_days` times 86,400 seconds have passed since its `established_at`.

|  | Without expiry | With expiry |
| --- | --- | --- |
| Centres see | First contact, and refreshes the device chooses | A refresh every `max_age_days` days as well |
| A stolen pair key | Works until the pairing is refreshed or deleted | Stops working at the next required refresh, since the thief cannot obtain tickets |
| A revoked introducer on the device's leg | Invisible to the site until a refresh | Visible within `max_age_days` days |

**What is handled without any centre.** An algorithm break. Each record names its algorithm dependencies, so both ends re-evaluate as soon as they learn the new policy version.

Rules:

- Each endpoint re-evaluates every pairing whenever it learns of a new policy version or a new manifest.
- If `A(pairing)` is below the stored `min_assurance`, a site MUST treat the pairing as unprotected, and a device MUST warn before sending anything sensitive. Unprotected means three things. Its sessions still run, since a refresh travels in one. The site gives its application no key of section 8.6 for it. And the site tells the application so with any data of the pairing.

### 9.6 What the app shows

For each pairing: its profile, its level with a one-line reason, and its expiry if it has one. For each association: what would raise the level. At level 2 the app MUST make clear that the introducer could know the key (section 4.3).

### 9.7 Deferred

- How well each condition is supported, and verified independence between roots and between operators.
- Computing the smallest set of failures that would expose a key.
- Interactive confirmation of optical scans.
- A way for sites to learn of leg changes between refreshes without centres tracking pairings.

## 10. Layer 5: transparency and governance

Layer 5 tells any party the current, authenticated state of centres, sites and policy. This version is small on purpose. Each centre publishes one signed object an hour, witnesses countersign it, and everything a centre has to say about a site is in it.

**Status.** Layer 5 is an experimental first design, version 0.1 of this layer, and the part of this draft most likely to change. Four things are worth knowing before the detail:

- A witness reads a centre's whole registry each hour (10.11, "Scale").
- A device fetches about 210,000 bytes from each centre before it pins a site (section 12.11).
- Introducers have no formats yet (10.9).
- The hand-over between rosters of witnesses (10.6) is this draft's own. An existing witness protocol, C2SP `tlog-witness` or Sigsum, may take its place if it can carry what a witness checks here: every leaf, and the notice before an identity key changes.

Three rules carry most of the weight:

- **A centre says everything in its next snapshot.** There is no signed reply to anything. A site that needs to know whether an activation or a registration was accepted reads its own entry.
- **A witness is given every leaf.** It checks the tree itself, the chain of snapshots, and that no site's identity key changed without notice.
- **A record signed by a pinned identity key needs no proof.** A proof against a snapshot is needed once, before the pin.

Where a "Why" below ends with a name in code type, that is the schedule in the model's `test_l5.py` that runs the fault.

### 10.1 What the other layers need

This table lists what layers 1 to 4 ask of layer 5 and what authenticates each answer.

| Query | Answer | Authenticated by | Used in |
| --- | --- | --- | --- |
| The current manifest | The centres, each with its operator, status and snapshot key. The witnesses, each with its operator and key. The quorum. The governance keys and threshold. | A chain of governance signatures from the manifest pinned in the client (10.3) | 7.1, 9.5, 10.3 |
| The current policy table | Which key-exchange identifiers are trusted. Whether a break is declared. For each breached centre, when the breach began and ended. | The governance keys of the manifest held | 9.5, 11.3 |
| A site's entry at a centre | Its status, the hash of its identity key, the version and hash of its record, how and when its name was validated, the last activation the centre accepted, and any announced new identity key | A proof under a snapshot (10.4) | 6.10, 7.2, 7.3 |
| A site's record | Its name, identity key and policy, the modes and carriers it offers, the certificates it lists, and the time before which every grant is void | The identity key's signature. Before the pin, an entry that names that key. After it, the pin. | 7.1, 7.2, 7.5 |
| An online key | A certificate for it | The identity key's signature, and a record that lists the certificate | 6.10, 7.5 |
| The status of an introducer certificate | Not in this version (10.9) | | 6.3 |

### 10.2 The objects

This section names every object of layer 5 and says who signs it. Section 12.10 gives the layouts.

| Object | Signed by | Says |
| --- | --- | --- |
| `Manifest` | A threshold of the governance keys of the manifest before | Its number, its date and the hash of the manifest before. The centres with their snapshot keys, operators and status. The witnesses with their keys and operators. The quorum. The governance keys and threshold for the next manifest. |
| `PolicyTable` | A threshold of the governance keys of the current manifest | Its number, its date and the number of the manifest it was signed under. Which key-exchange identifiers are trusted. Whether a break is declared. For each breached centre, when the breach began and ended. |
| `Snapshot` | The centre's snapshot key, then witnesses | The centre, a number, a time, the hash of the snapshot before, the root of the tree and its count of leaves, and the number and hash of the manifest and of the policy table the centre holds |
| `SiteRecord` | The site's identity key | The name, a version, the identity key, the site's policy, the modes and carriers it offers, the identifiers of the certificates of its online keys, and a time before which every operator's grant is void |
| `OnlineKeyCert` | The site's identity key | An online key for this site, valid from one time to another, at most 90 days apart |
| `OperatorGrant` | The site's identity key | One account at one centre may fetch components for this site, until a time |
| `Withdrawal` | The site's identity key | The owner objects to one announced replacement of that key: the new key's hash and the date it was due |
| `WitnessSignature` | A witness | The hash of the manifest the witness holds, and the snapshot |
| `WitnessSeal` | A witness | Addressed to a new manifest, for one centre: where the witness stopped, and what it last checked (10.6) |

- Governance keys, snapshot keys, witness keys and site identity keys use `sig_alg` 1. Online keys use `sig_alg` 2 or 3 (section 5.5).
- Every hash of a tree or of a chain is all 64 bytes of `H`. `identity_hash` is the 32-byte hash of an identity key that section 12.9 defines.
- A centre publishes a snapshot at least once an hour. Each is dated later than the one before and numbered one above it. The first is number 1, and names 64 zero bytes as the hash before it.
- A snapshot states everything the centre had accepted when it was made, and nothing after.
- The end of a breach that has not ended is written as the largest value its field holds. A table states no end later than its own date.

**Why 64 bytes.** A centre chooses its own leaves, so what matters for a tree is collisions, and the saving of a shorter hash is small beside a signature.

**A site's entry.** Each centre keeps a registry of the sites it holds. A site's entry, a `SiteEntry`, is the value of one leaf. It carries no signature of its own. The snapshot covers it.

| Field of a `SiteEntry` | What it is for |
| --- | --- |
| Status | Active or suspended |
| Version and hash of the site's record | Which record the centre holds |
| `identity_hash` | What a device pins, and what a witness watches |
| When the name was validated, and how | Shown to whoever pins |
| Generation, epoch and component of the last activation the centre accepted | Giving up an activation (10.7), and judging a leg after a breach (section 9.5) |
| `identity_hash` of an announced new identity key, and the date it takes over | 10.5 and 10.7. Zero when nothing is announced. |

### 10.3 Readers

A reader is a device, a site or a witness. This section says what a reader accepts and what it then holds. A reader starts from a manifest it was given out of band, pinned in its software.

**Manifests.**

- A reader MUST accept only the next manifest: numbered one above the one it holds, naming the hash of the one it holds, dated later, and signed by a threshold of the governance keys of the one it holds.
- A reader MUST refuse a manifest that 10.10 does not allow.
- The first manifest is numbered 1 and names 64 zero bytes as the one before. A reader refuses to begin from a manifest that is numbered 1 and names another, or that is numbered higher and names none. A manifest numbered 0 is no manifest (section 12.10), and a reader MAY refuse one wherever it meets it. A reader is given the manifest it begins from as configuration: the `Manifest` itself, or its number and its hash, with which it takes the manifest from any centre. A program MAY take a `ManifestMessage` in its place and use the manifest in it: the signatures beside a manifest a reader begins from prove nothing, and are not checked.
- When a reader takes a new manifest it MUST drop every snapshot it holds, and fetch again. For each centre it keeps the number and the time of the newest snapshot it has accepted, so that it is never walked back, and that snapshot with the centre's signature, so that it can show two under one number (below). A witness keeps its history instead: 10.5 and 10.6 say what becomes of it.

**Why drop them.** A snapshot is used under the manifest it was checked under. Under a new one its centre may be suspended, and its witness signatures are another roster's.

**The policy table.**

- A reader MUST accept a table only if it names the number of the manifest the reader holds and is signed by a threshold of that manifest's governance keys.
- It MUST be numbered above the table held, and dated later. The first table is number 1.
- Neither a manifest nor a policy table is held to the reader's clock. Governance signs both, and a reader that held one back would refuse every snapshot that names it.
- The table a reader holds stays in force when the reader takes a new manifest, until a table signed under the new manifest replaces it (10.10).
- A reader that has taken no table holds number 0: no centre is compromised, no break is declared, and of the key exchanges of section 5.9 only identifier 1 is trusted. A snapshot that names table 0 is compared with no hash.

**Snapshots.** A reader MUST refuse a snapshot unless all of these hold:

1. Its centre is active in the manifest the reader holds, and the reader has not stopped using that centre (below).
2. It names no newer manifest than the reader holds. If it names the same number, it names the same hash.
3. The centre's snapshot key, as the reader's manifest gives it, signed it.
4. It is no more than 24 hours old, and is dated no more than 300 seconds ahead of the reader's clock.
5. Its number is not below the highest the reader has accepted from that centre. If its number is higher, its time is later.
6. It names no newer policy table than the reader holds. If it names the same number, it names the same hash.

- Rules 4 and 6 are a device's and a site's. A witness holds no policy table and signs whatever table a snapshot names, and 10.5 says what it asks of a snapshot's date.
- A snapshot MAY name an older manifest than the reader holds. A centre that is an hour slow to take a new manifest is still usable for that hour.
- A snapshot MAY name an older policy table than the reader holds, for as long as its centre is slow. The reader applies the table it holds itself, so a centre gains nothing by naming an old one.
- A reader that is behind on the manifest or the table fetches it first, and tries again.
- A snapshot is **witnessed** if a quorum of the witnesses of the reader's manifest signed it under that manifest (10.6). A signature made under any other manifest MUST NOT be counted. Under a manifest that names no witnesses, nothing is witnessed. A reader that has counted a quorum on a snapshot MAY go on counting that snapshot witnessed under that manifest when it is shown again with fewer signatures.
- Profile F needs witnessed snapshots (10.8). Profile T MAY do without. A snapshot signed by the centre alone MUST NOT be described as protecting against a centre that shows different views to different readers.

**Why a witness holds no table.** Every device and every site checks the table a snapshot names against its own, so a witness's check would protect nobody. It would cost a roster its quorum whenever a table was slow to reach the witnesses.

**Acting on a snapshot.** A reader MUST NOT act on a snapshot more than 24 hours old. A site tells its operator of any centre from which it holds nothing in date: a centre it cannot read may be showing others something about it.

**Proof of misbehaviour.**

- Two snapshots under one number, or a snapshot numbered one above the newest held that names another parent, both signed by the centre, are proof that the centre keeps two histories. The second is held to this much: its centre is active and not stopped (rule 1), it names no newer manifest than the reader holds, and the centre's signature verifies under the key that manifest gives. Its date, its table and the hash it names for the manifest are not asked. A snapshot counts as held for this only with a signature of the centre's that the reader has itself checked. A reader that sees them MUST keep both with their signatures, stop using that centre, and tell its owner. It stays stopped under every later manifest, whatever snapshot key the centre is then given. A witness is such a reader, and 10.5 says what stopping means for it.
- Two manifests under one number, or two policy tables under one number, both validly signed, mean governance has signed twice. The reader keeps what it holds and tells its owner. A reader that holds only the manifest it began with has no keys to check a second manifest of that number by. It refuses that one as not the next, and tells nobody.

### 10.4 The tree

A snapshot commits to a centre's whole registry by the root of a tree. This section says how the tree is ordered and what a proof under it is worth. Section 12.11 gives the hashes, the shape and the layout of a proof.

- A leaf is a registry number, a key and a value. Registry 1 holds the sites, keyed by `site_id`. Registry 2 is reserved for introducers (10.9).
- Leaves are sorted by registry and then by key, between two fixed leaves: registry 0 with a key of sixteen zero bytes, and registry 255 with a key of sixteen `0xFF` bytes, each with an empty value.
- The shape of the tree follows from the count of leaves alone. The snapshot states the count, so the length of every path is fixed.
- **A key that is present** is proved by its leaf, with its position and its path to the root.
- **A key that is absent** is proved by the two leaves either side of where it would be, each with its position and path. The two positions MUST be consecutive, and the key MUST lie strictly between the two leaves.

**A witness is given every leaf.** It MUST check that the leaves are sorted, that there are as many as the snapshot says, and that they make its root.

**Why.** A proof of absence is worth what the order of the leaves is worth, and a reader sees two leaves and not the order. A centre that builds its tree out of order can show a site to one reader and prove to another, under the same root, that there is no such site. In the model, four of four witnesses that sign the head alone sign such a tree, and none that is given the leaves does.

**A leaf reads one way.** Every leaf anyone is shown MUST be one of the two fixed leaves, or have a 16-byte key and a value of exactly the length its registry gives: 174 bytes for a `SiteEntry`. A witness holds its whole list to this, and a reader both leaves of a proof. A leaf of a registry that this version does not define MUST be refused.

**Why.** A leaf is hashed as its registry, key and value run together. Without a fixed key length, a centre can show a site's own leaf with one byte moved from the value to the key. The hash is the same, the key now sorts after the one asked for, and with the first fixed leaf it proves the site absent under a tree every witness has checked.

A path needs no rule of its own. The half that the checker computes is 64 bytes, so a sibling of any other length fits no root.

**The cost.** A witness reads a centre's whole registry each hour. The registries will stay small for a long time, and while they do this is the simplest thing that is sound.

### 10.5 Witnesses

A witness countersigns a centre's snapshots. This section says what its signature means, what it refuses to sign, and what it serves.

A witness's signature on a snapshot says three things:

- The snapshot descends from everything this witness signed before for that centre.
- It was shown to the witness at the time it carries.
- No identity key in it changed without an announcement that this witness itself served for seven days, or that a quorum's last call settled (below).

The signature covers the hash of the manifest the witness holds, followed by the snapshot. A witness signs only under the manifest it holds, and only while that manifest names its key.

**What a witness refuses.** A witness MUST refuse to sign a snapshot if any of these holds:

1. The centre is not active in the manifest the witness holds, or the witness has not started that centre under it (10.6).
2. The snapshot names a newer manifest than the witness holds, or names the same number with another hash.
3. The centre's snapshot key did not sign it.
4. It does not descend from the last snapshot the witness signed for that centre, or from where the roster before stopped (10.6).
5. It is dated more than 300 seconds from the witness's own clock, either way.
6. The witness cannot join it to the last snapshot it checked. A witness may miss numbers. It signs none of those, and it MUST check every one of them, with its leaves, each against the one before, by rules 7 to 12.
7. A snapshot is not dated later than the one before it, is dated more than 300 seconds ahead of the witness's clock, or is another centre's.
8. The number of its manifest or of its policy table is lower than in the one before. The numbers are compared, and nothing else of either.
9. Its leaves are not sorted, are not in their layout, are not as many as it says, or do not make its root (10.4).
10. A site that was in the registry before is gone.
11. An identity key changed without notice (below).
12. A new announcement is due less than seven days after the time of the snapshot that first shows it.
13. The snapshot it is asked to sign shows an announcement to which the witness holds the owner's objection, or shows the announced key in place of the key that objected (10.7).
14. The snapshot it is asked to sign is dated later than the date of an announcement it shows, and the witness has neither served that announcement for seven days nor had it settled by a last call (below). The time compared with the date is the snapshot's, whatever the witness's clock says.

- **Rules 13 and 14 are asked of the snapshot a witness signs.** A snapshot it missed is asked neither.
- **Signing again.** Asked again for the snapshot it holds as the last of its history, a witness gives its signature on it under the manifest it now holds. The snapshot may be one it signed under the manifest before, one it caught up to, or one it took on the old roster's word (10.6), and it may be days old. Rules 1 to 4 apply to it, and rules 5 to 12 do not. A witness's first signature on it under the manifest it holds is a new signature: rules 13 and 14 are asked of it, and the witness counts from it (below). Asked once more under the same manifest, it gives the same signature and asks nothing again: an objection that came after a signature does not unsay it. The witness reads its own copy of the registry, and not the leaves sent with the request. A centre whose snapshot key has changed signs the snapshot again under its new key, or publishes a new one.
- **A bound.** A witness refuses a snapshot whose registry shows more than 32,767 announcements, on every step (10.7).
- **What comes with a missed snapshot.** A centre sends each snapshot a witness missed with its leaves, and with the witness signatures it holds on it that were made under the manifest the witness holds. It MAY send more snapshots than the witness missed. The witness takes what it needs and ignores the rest.
- A witness learns nothing from a snapshot it refuses. What it holds, what it counts, what is settled for it and the objections it has stay as they were.
- The 300 seconds are for two clocks that differ. They are no part of the seven days the owner is promised.
- A witness holds no policy table, and does not act on a declared break (10.3).

**An announcement is a key and a date.** A new identity key for a name is announced in the site's entry: the hash of the new key and the date it takes over. An entry that changes either is a new announcement, with seven days of its own. An entry whose announced key is zero announces nothing, whatever its date.

**Why the date is part of it.** An objection names a key and a date (10.7). A witness that knew an announcement by its key alone would sign the same key under a date moved by a second, and then the change.

**A change of identity key.** A witness MUST refuse a snapshot in which a site's `identity_hash` differs from the one before, whether it is asked to sign that snapshot or missed it, unless both of these hold:

- The entry before announced that key, and the date it gave is not later than the snapshot's time.
- The witness has served that announcement, with that key and that date, for at least seven days by its own clock, or the announcement is settled for it by a last call.

An objection is asked of what the witness signs: rule 13 refuses every registry that shows the announced key in place.

**What a witness serves, it counts.**

- A witness counts an announcement from its first signature, made under the manifest it holds, on a snapshot that shows it. From that signature it serves that registry to whoever asks.
- It stops counting when a registry it takes no longer shows that announcement.
- A witness that takes a new manifest serves no signature it made under the old one, and forgets every count and everything that was settled for it. It counts again from its first signature under the new manifest.
- A witness that catches up (below), or is moved forward at a start (10.6), has signed nothing of what it now holds. It forgets what it was counting for that centre, and counts from its next signature.

**Why from its own signature.** The seven days are the owner's, to read its entry at the witnesses and object. A witness serves a registry only over its own signature under the manifest it holds, so that the owner can tell the witness from anybody on the path. A witness that counted while it served nothing gave the owner nothing to read. With every witness honest, a manifest issued ten minutes after an announcement left the owner those ten minutes (`unserved`).

**Why its own clock.** A centre dates a snapshot, and shows it when it likes. If the seven days ran from the snapshot's date, a centre could announce a new key in a snapshot it showed to nobody, and a week later show the witnesses that snapshot and the next together (`backdated_notice`).

**The last call.** A snapshot that is dated later than an announcement's date, and still shows the announcement, is its last call.

- A witness signs a last call only if rules 13 and 14 let it: it has served the announcement for seven days, and it holds no objection to it.
- From that signature the announcement is settled for the witness. It passes the change whenever it comes, and takes no objection to that announcement (10.7).
- A last call that carries the signatures of a quorum of the witness's roster, made under the manifest it holds, settles the announcement for a witness that is shown it: as a snapshot it missed, or by catching up to it. The registry the witness then holds must still show the announcement. That witness drops every objection it holds to that key for that site, under whatever date.
- An announcement stays settled while each registry the witness takes shows it, with that key and that date, and the witness holds the same manifest. What a witness's own signature settled ends with the manifest. Only a last call that a quorum signed crosses to the next roster (10.6). A witness that catches up, or is moved forward at a start, keeps only what the snapshot it lands on settles.

**Why a last call.** An owner could object at two witnesses of four, and not at the centre, a moment before the date. The centre made the change, the two refused it, and nothing the centre then published was witnessed, for any site it serves (`last_call`). With a call, a centre sees a quorum say it will sign before it makes a change it cannot unmake.

**Why a quorum's call binds the rest.** Of the quorum that signed, one fewer than `2q - n` may be dishonest and sign nothing more. The honest ones that signed are then too few. A witness that did not sign the call, and holds an objection made after it or has not finished its count, would leave the centre without a quorum for good (`late_objection`).

**Why what a witness settled ends with its manifest.** A witness that signs a call alone has bound nobody else. Kept across a manifest, such signatures counted towards a quorum they had never been. Five honest witnesses, four a quorum: three signed the call, and the owner's objection reached the other two in time, which stops the change. The next manifest named four of the five, three a quorum, and the change was witnessed ten seconds into it (`shrunk_roster`). A call that a quorum signed loses nothing by this: the next roster takes it over.

**Why every objection to that key.** A witness heard an objection, the centre honoured it, and the witness was away. The same key was asked for again, under a new date, served for seven days with no objection, and called by a quorum. The witness came back holding its objection under the first date. That announcement cannot come again, yet the objection kept out the key, and the witness signed nothing more for that centre (`honoured_objection`).

**Why a missed snapshot is asked neither rule.** A witness's signature shows a reader the registry it signs, and no other. An objection spent on a snapshot the witness missed could be cleared by the centre alone: the announcement dropped in one snapshot and made again in the next, with neither shown to a witness (`unserved_step`). And a centre that gave way one snapshot late would have left a step that no witness could pass (`late_concession`).

**Why every step.** Compared across a gap, a registry can look like the lawful next step of one that was changed in between. One snapshot shows an announcement, a later one shows it withdrawn, and a third shows the new key. Seen from the first, the third is lawful (`dark_witness`).

**What the owner is promised.** An honest witness puts its signature to a replaced key in two cases only.

- It served the announcement for seven days under its own signature and the manifest it holds, and held no objection when it signed the last call under that manifest, or the change itself if it was shown no call.
- It was shown a last call signed by a quorum of its roster, or of the roster before (10.6).

So an objection that reaches `n - q + 1` honest witnesses before each of them signs past the date stops the change: every quorum holds one of them. An objection that comes after a quorum has signed the call is late. Nothing binds the centre to an announcement. It may put another in its place, sooner or later, and whoever asked for the replacement may ask again. Each new announcement waits its own seven days.

**A witness that missed an announcement** signs the next snapshot it is shown, and counts from then. A quorum of the others does not wait for it. If that snapshot is past the date, the witness cannot sign it, and does not count: the centre announces again (10.7).

**Catching up.** A witness that was away MAY take, as the last of its history for a centre, a snapshot that a quorum of its own roster signed under the manifest it holds.

- The centre MUST be one its manifest names as active. The snapshot MUST be numbered above the last one the witness signed, and above where the roster before stopped, and MUST descend from the later of the two: the snapshots between show that, and their leaves are not needed. The centre's signature on it MUST verify, and its leaves MUST pass rule 9 and the bound.
- A witness with no history for the centre may catch up as any other does.
- A witness MAY also apply rule 2, and MAY refuse a snapshot dated more than 300 seconds ahead of its clock.
- The witness has not checked what happened in between. It has signed nothing of what it now holds: it serves nothing for that centre until it signs, and it counts from that signature.
- A witness that has not started the centre under its manifest starts it by catching up (10.6). What it signs from then on descends from that snapshot. One whose own last snapshot is the newest the roster has signed starts at the centre's next.
- A witness MUST catch up only at its operator's word: one catch-up, for one centre, for each word. No message gives the word. A catch-up that is refused spends none, and a new manifest ends none. A witness that has stopped for a centre refuses for that reason, with the word or without it.

**Why a catch-up forgets.** The witness has left a gap in the history it checked. An announcement may have been withdrawn and made again there, and the second has been served for less than the first (`stale_catch_up`).

**Why at its operator's word.** A catch-up costs a witness every count it kept for that centre. Anyone who holds a witnessed snapshot can offer one. Offered to two witnesses of four before each last call, with nobody dishonest, it left every call without a quorum, and an honest centre announced again week after week (`raced_catch_ups`).

**A witness serves what it signed.** For each centre it serves the latest snapshot it has signed under the manifest it holds, with the centre's signature and its own, and a proof for any key under it. Serving is a read and makes no signature.

- A witness that has signed nothing for a centre under the manifest it holds serves no snapshot and no proof for it. A snapshot it took on other witnesses' word, or signed under the manifest before, is not served until it signs it again.
- A witness serves the objection it holds for a site to whoever asks (10.7).
- A centre can go quiet towards one site. The site then reads its entry at the witnesses (10.7).

**A witness shown two histories.** A witness is a reader (10.3). Shown two snapshots that the centre signed and that cannot both be its history, it keeps both, tells its operator, and signs nothing more for that centre, under the manifest it holds or any later one. The two are a snapshot under the number of the one it holds with another hash, or one numbered one above it that names another parent. The snapshot it holds counts for this only with a centre's signature that the witness has itself checked. A witness is shown the second in a request to sign. It asks it for the centre's signature before it asks what hash the snapshot gives the manifest, as 10.3 has it. A catch-up or a start that brings a second history is refused, and the witness does not stop on it: it signs nothing off the history it holds either way. The witness goes on serving what it signed, hearing objections, and sealing where it stopped. Nothing a centre sends starts it again (`forked`).

**What a centre keeps.** A centre keeps every snapshot it has signed, with the signatures on it, for good: 292 bytes and the signatures. It keeps the leaves of every snapshot of the last seven days, and of every snapshot from the newest one witnessed under the manifest it holds onward. Until a snapshot is witnessed under that manifest, it keeps them from the newest one witnessed under the manifest before. A centre with no witnessed snapshot drops no leaves. It MAY drop older leaves.

**Why those.** A witness that was away checks every snapshot it missed, each with its leaves. One that was away for longer than the leaves were kept catches up to the newest witnessed snapshot, and counts its seven days again. A new roster starts from a snapshot no older than the newest that a quorum of the roster before signed (10.6). A witness of the new roster that comes up after those leaves are gone starts by catching up (`late_starter`).

### 10.6 Quorums, and a change of witnesses

This section says how many witnesses a reader needs, and how one roster of witnesses hands over to the next without giving a centre a second history.

**What a quorum is worth.** A witness signs one history for a centre. So two histories are both witnessed only if some witness signs both. With `n` witnesses and a quorum of `q`, any two quorums share `2q - n` witnesses, and a centre needs that many dishonest witnesses to have both histories signed.

A manifest that names witnesses MUST have `2q - n` of at least 2. Two of two and three of three meet that, and stop when one witness is away. The smallest roster that goes on working with one away is three of four.

| Roster | Witnesses that sign both histories | The first is witnessed | The second is witnessed |
| --- | --- | --- | --- |
| 2 of 4, or 2 of 3 | | The manifest is refused | |
| 3 of 4 | 1 | Yes | No |
| 3 of 4 | 2 | Yes | Yes |
| 4 of 5 | 2 | Yes | No |
| 3 of 3 | 2 | Yes | No |

Three of four holds against one dishonest witness and still works with one witness away. Three of three holds against two, and stops when one is away. The assumption of layer 5 (section 3.1) is that fewer than `2q - n` witnesses of any one roster are dishonest.

One witness to an operator, each with a key of its own, keeps that a count of operators. No witness is run by a centre's operator, so every witness in the manifest counts for every centre (10.10).

**A change of witnesses is a hand-over.** Two quorums of two different rosters need share nobody, so a new roster does not start from nothing. The old roster seals where it stopped, and the new one starts there. Nothing else is handed over. A new roster counts every waiting period for itself, and an owner objects to the witnesses that will sign (10.7).

- **A witness that takes a new manifest seals.** For each centre it has started, it signs a `WitnessSeal` addressed to the new manifest. From then on it signs nothing under the old manifest.
- **A witness seals only a centre it has started.** A witness that never started a centre cannot say where it stopped.
- **A witness starts every centre its manifest names**, a suspended one too. It signs nothing for a suspended centre, and still carries its history to the next roster.

A seal says:

- **Where the witness stopped**: the number and hash of the last snapshot it signed, or of the head it was bound to follow if that is later.
- **What it checked**: the number and hash of the snapshot it compares identity keys with.

The second is the seal's second part, under the same signature (section 12.10). The two lists of that part are empty. A seal that cannot be read, has no second part, or has a list that is not empty MUST be treated as a seal that was not given. It is not counted, and it stops nobody. A witness stops once: where two seals of one witness for one centre remain and differ, neither is counted. The same seal given twice is one seal.

**Why a seal says no more.** If a seal carried what its witness had heard and counted, the new roster would have to weigh that against some registry. Whichever registry is chosen, a schedule falls outside it. An objection that two honest witnesses of four held was dropped when one witness sealed a head that already made the change (`lost_at_handover`). A count outlived an announcement that was withdrawn and made again (`stale_restart`). And whatever a seal brought, a witness had to keep.

**Starting a centre under a new manifest.** A witness starts a centre at once if the manifest it holds is the first, if the manifest before did not name that centre, or if the manifest before named no witnesses. Otherwise it MUST hold the manifest before, and it starts the centre only when all of these hold:

1. It holds seals for that centre, addressed to the manifest it holds, from a quorum of the roster before. A quorum here is the quorum of the manifest before, and `d` is its `2q - n`.
2. It finds the head to go on from: the newest of the sealed heads and its own for which all of these hold.
   - The centre signed it, under the snapshot key of the manifest the witness holds or of the one before. Failing that, `d` of the seals name it or a snapshot that descends from it. The witness's own head needs neither: this was asked when the witness took it.
   - The witness's own head, if it has one, is that head or an ancestor of it.
   - A quorum of the seals lie under it: the head each names, and the snapshot each names as checked, are that head or ancestors of it. These are the counted seals. No other seal counts for anything below.

   Where all of that holds for two heads under one number, the witness MAY go on from either, or start nothing. Fewer than `d` dishonest witnesses bring that about only if the centre signed both, and a witness that is shown both signatures starts nothing (item 3).
3. No seal that is left uncounted names a snapshot that the centre is shown to have signed, under a number that belongs to another snapshot on the head's history, the head's own number or any below it. Two snapshots under one number, both signed by the centre, are proof that it keeps two histories (10.3), and nothing starts.

The witness is given whatever snapshots it needs to see this. A head numbered zero has a hash of zero bytes, and is the start of every history. From then on, whatever the witness signs for that centre descends from the head it found.

**Why that is enough.** Any snapshot that reached a quorum under the old roster was signed by an honest witness whose seal is in any quorum of seals, and that seal names it or a later snapshot. A seal counts only if it lies under the head. So the head is that snapshot, or descends from it.

**Why one seal stops nobody.** A seal is one witness's word. If every sealed head had to lie on one history, one witness that sealed a head of its own making would stop every new witness (`one_seal`). Such a seal is not counted, and the quorum is found without it.

**Why the centre's signature, or `d` seals.** A dishonest witness can build a snapshot on the real head and seal that. Taken as the head, nothing the centre signs would ever descend from it. The centre's signature shows the centre made it. Where the centre's key has changed twice with nothing published between, no key the witness holds verifies the head, and `d` seals at it or after it stand in: one of them is honest. A witness that alone signed the newest snapshot has, after two such changes, no key that verifies its own head and no seal but its own that names it. Asked to show the centre's signature again, it could not start that centre under any later manifest (`test_a_centre_changes_its_key_with_the_roster`).

**Started more than once.** A witness that has started a centre under its manifest, and has signed nothing for that centre since, takes a later `WitnessStart` as it took the first. It moves on and never back: the head it goes on from, and the snapshot it compares with, change only for newer ones. Once it has signed for the centre under its manifest, a `WitnessStart` changes nothing.

**Why.** Anyone who holds the seals can send a `WitnessStart`. If the first to arrive were the only one taken, a dishonest witness of the old roster could reach two new witnesses before the centre did, with the witness signatures cut off the snapshots, and start them from a registry older than a lawful change of key. Those two would refuse that change for good, and the centre would have no quorum (`raced_start`).

**What a witness compares with.** The base is the newest snapshot on the head's history that a quorum of the roster before stands behind. It is the newer of these two:

- The newest snapshot that a quorum of the counted seals name as checked, or name a later one than.
- The newest snapshot that carries the signatures of a quorum of the roster before, made under the manifest before.

A witness whose own last snapshot for the centre is the base, or newer, compares identity keys with its own, as always. A witness of both rosters may be such a witness. It stops signing when it takes the new manifest, and starts each centre again on the seals, as a new witness does.

Any other witness is moved to the base. It takes that snapshot by its hash, on those witnesses' word, with its leaves, which MUST pass rule 9 of 10.5 and the bound. It does not check the centre's signature on it: they checked that, under the key the centre had then. From there it checks every step to the first snapshot it signs (10.5).

- A witness that is moved has left a gap, as one that catches up has. It keeps no count for that centre. It keeps an objection only if the registry of the base shows the announcement.
- A witness that needs the base and is not handed it does not start.
- If no snapshot has a quorum behind it, nobody is moved. A witness with no history starts as the first roster did: with nothing, checking every step from the centre's first snapshot.
- No roster earlier than the one before is asked. Its keys have been out of use for longer, and a quorum of them lost one at a time would be a quorum still.

**Why a quorum stands behind the base, and not `d` witnesses.** Among `d` witnesses one is honest, and that is enough to know a snapshot was checked. It is not enough to know that an objection was heard: the honest one may never have heard it, and may have signed the change alone. An objection that stops a change is held by `n - q + 1` honest witnesses. Every quorum holds one of them, and that one stands behind no snapshot that makes the change (`lost_at_handover`).

**Why a signature as well as a seal.** A seal can name an older registry than its witness checked. What lies between is then checked again by witnesses who were not there, and a replacement made in good order looks to them like one made without notice. A signature cannot be unsaid, and a witness signed only what it had checked (`dragged_back`).

**Why the centre's signature is not checked again.** A centre whose key changed, and which published nothing before the next change of roster, could otherwise never be started.

**A last call is taken over.** One thing a new roster reads off the snapshots themselves. A last call (10.5) that a quorum of the roster before signed, under the manifest before, settles its announcement for a witness of the new roster if both of these hold:

- The call is the witness's own last snapshot, or an ancestor of it.
- The registry the witness holds still shows the announcement.

That witness passes the change, and drops every objection it holds to that key for that site (10.5).

Nothing a witness settled by its own signature is taken over, by a new witness or by itself.

**Why.** A centre makes the change on the call. The roster can change in the moment before any witness is shown that snapshot. The new roster has counted nothing, and no witness of it could ever pass the change (`called_then_handed_over`).

| What is handed over | What it takes |
| --- | --- |
| Where the old roster stopped | A quorum of seals, on one history |
| What a witness compares with | A quorum of seals that name it as checked, or a quorum of signatures made under the manifest before |
| A last call | A quorum of signatures made under the manifest before |
| Counts and objections | Nothing is handed over. A witness counts from its own first signature, and the owner objects to the new witnesses. |

**After a roster starts**, the centre has its newest snapshot signed again under the new manifest. That is each witness's first signature under the manifest: from it the witness serves, and counts. A reader that has moved to the new manifest needs it in any case. The centre then announces again whatever is not yet due (10.7).

**Starting late.** The leaves of the base are kept for seven days. A witness that comes up later than that, or was never handed a `WitnessStart`, starts a centre by catching up to a snapshot that a quorum of its own roster signed under the manifest it holds (10.5). It descends from the witness's own last snapshot if it has one.

**What a manifest costs.** Every witness counts from its first signature under a new manifest, so the centre gives every waiting replacement a new date, seven days on. A replacement that is waiting when a manifest is issued is made up to seven days later than it would have been. It is never made sooner.

**Three stalls.** Each is a way for a centre to stand still, and never to fork. Governance keeps a rule against each (10.10).

- If fewer than a quorum of the old roster seal a centre, no witness of the new roster signs for it. Governance changes witnesses while a quorum of them still cooperates.
- A witness that takes the next manifest before it has started a centre has no seal to give for it. Governance issues a manifest after the roster of the one before has started every centre.
- A roster takes a last call over from the roster before it, and from no earlier one. If a centre makes a change on a call, and two manifests follow before a quorum of the first one's roster has signed a snapshot of that centre, no witness of the second can pass the change, and the centre stands still for good. Nobody need be dishonest (`two_manifests`). Governance issues a manifest only after a quorum of the roster of the one before has signed, under it, a snapshot of every active centre.

### 10.7 Sites

This section says how a site enters a centre's registry, how its identity key can be replaced, how its owner stops a replacement it did not ask for, and how a site reads the registry to give up an activation.

**Registering.** A site sends each centre its `SiteRecord`, the identity key's signature on it, and its certificates.

- The centre MUST check the signature, that the record is dated no more than 300 seconds ahead, that its identifier is that of its name, and each certificate that the record lists and the registration brings (10.8). It keeps only certificates that the record lists. A site holds its own record and certificates to the same checks before it installs them: a centre would refuse what fails one.
- **A new name** is validated against the identity key (section 6.9 gives the canonical name). The entry records when, and how: over HTTPS, or by DNS. Over HTTPS the centre fetches the record the name itself serves (*Minicrypt over HTTP*). That record MUST name the same `site_id`, be under the same identity key, and carry that key's signature. It need not be the same version. While a break is declared, no new name is enrolled this way (section 11.3).
- **A known name** MUST come under the identity key the centre already holds for it, with a higher version. The same record again is accepted, and may bring a certificate it lists. A record under another identity key is not an update. It is a replacement, and goes through the procedure below.
- A record lists at most eight certificates, and none twice.
- The site learns that the centre took its record from its own entry in the next snapshot.

**Suspension.** A centre sets an entry to suspended, and back. This draft gives no rule for when it does. While an entry is suspended the centre issues no ticket for the site, which it answers with status 2 (section 12.6), and no component. It takes no request signed under one of the site's online keys and no grant for it, and a device pins no site whose entry is suspended (10.8). The site's record, an announcement and a withdrawal are taken as before. A component issued before the suspension is activated as before, and the site's certificates are handed over as before: they are public. A suspended site gives up an activation on its entry as any site does (below). A replacement that falls due leaves the entry suspended.

**Watching.** A site MUST read its own entry in every snapshot of every centre that holds it. It tells its owner at once if an entry names another identity key, or announces one. It is the party best placed to see either.

**A new identity key.** Replacing an identity key is for a key that is lost. It goes through an announcement, and through no other door.

- Whoever asks sends a record under the new key. The centre checks it as it checks any record, refuses one under the key it already holds, and validates the name against the new key, as for a new name.
- The centre's next snapshot shows the announcement in the site's entry: the hash of the new key, and a date seven days after that snapshot's time.
- A second request for a site that has one announced takes its place if it brings another key. The next snapshot shows the new announcement, with a date seven days after its own time.
- A request for the key already announced changes nothing. The announcement keeps its date. The request is a record, and anyone who has seen it can send it again: if each sending moved the date, one message a week would keep a lost key from ever being replaced (`asked_again`).
- The record under the new key carries a version of its own, whatever the old record's was.
- A registry shows at most 32,767 announcements. A centre that shows that many refuses a request for a site that has none announced, and a witness refuses a snapshot that shows more (10.5).
- That number is one allowance for the whole registry. A name is a host and a port (section 6.9), so one owner can hold many. How a centre shares the allowance among those who ask is its own affair, as how many names it registers for one owner is. A centre that sets no limit lets one owner fill it, and keep every other replacement at that centre waiting.
- **The last call.** Past the date the centre shows the announcement once more (10.5). It makes the change in the first snapshot after a quorum of the roster of the manifest it holds has signed, under that manifest, a snapshot that is dated later than the date and shows the announcement. A centre SHOULD date its call at least 600 seconds past the date: a witness's seven days run on its own clock, from a signature it made after the announcement's snapshot.
- **Asking the witnesses.** Before each snapshot a centre MUST ask every witness of the manifest it holds that it can reach for the objection it holds to each announcement the centre shows, and takes each as the owner's withdrawal (below).
- **A call that finds no quorum.** A call stands for 3,600 seconds. The first snapshot dated that long after it, if no snapshot past the date has a quorum by then, announces again: the same request, with a date seven days after its own time. A snapshot made sooner shows the announcement as it was, and a quorum on it serves as well. For a centre that publishes each hour, that is its next snapshot, or the one after where it publishes a little sooner than the hour. One that publishes every few seconds would otherwise give up before a witness had answered (`quick_centre`). A witness that could not answer the call signs nothing of the centre's while the call stands, so the call does not stand.
- **A new manifest.** A centre that takes a new manifest announces again, in its next snapshot, whatever has a date later than its clock. What has a date at or before its clock keeps it: the centre calls once more under the new manifest, in a snapshot dated later than the date, and announces again if that call finds no quorum. Only witnesses that were shown a quorum's call under the manifest before can answer it (10.6).
- **The dates of a request.** A centre keeps every date it has given a request, for as long as the request is announced. When the announcement is withdrawn, gives way to another, or is made, its dates go with it: a request made afresh has only its own.
- When the change is made, the new record takes the place of the old. The entry then says when and how the name was validated for the new key, which was when it was first announced. The centre keeps nothing of the old owner's: not its chain key there, not its certificates, not its operators' grants. The new owner starts as a new site does, with a first component (section 6.10).
- No replacement is asked for, and none takes effect, while a break is declared (section 11.3). An announcement that comes due during a break is dropped.
- Devices that pinned the old key are not bound by any of this (10.8).

**The owner withdraws an announcement** by a `Withdrawal` under the current identity key. It names the announcement: the hash of the new key, and the date it was due. The centre MUST drop the announcement that the statement names, and no other. A statement names an announcement if it names the announced key and any date the centre has given that request. An announcement has no date until a snapshot shows it, so a `Withdrawal` that arrives before that snapshot names nothing, and is refused.

**Why it names the announcement.** The procedure is for a key that is lost, and the statement shows it is not. If any newer record withdrew an announcement, a record the lost key once signed, held at another centre, could be handed in by anybody to block the recovery of a lost key (`replayed_record`).

**Why any date the centre gave.** A centre that announces again of its own accord has not been asked again. The owner's objection to the request under its first date still says the key is not lost. With every party honest, two witnesses held such an objection, the centre gave the request a new date before it asked them, and the key was replaced (`objection_and_new_date`).

Whoever asked may ask again, and waits again, and the owner objects again.

**A centre that ignores a withdrawal.** The owner shows the statement to the witnesses.

- A witness takes an objection only to an announcement that the registry it holds shows, under the key that signed the objection. It refuses any other, and it refuses one to an announcement that is settled for it (10.5). It takes one for a centre it holds a registry for, whether or not it has started that centre under its manifest.
- A witness that holds an objection signs no snapshot of that centre that still shows the announcement, and none that shows the announced key in place (10.5, rule 13).
- An objection is spent when the witness signs a registry that shows neither: the centre gave way. It is spent when the witness catches up, or is moved at a start, to a registry that does not show the announcement. And the witness drops it when it is shown a last call that a quorum signed for that key, under whatever date (10.5).
- A witness holds an objection as the owner signed it: the `Withdrawal`, and nothing of the message that brought it. Given the same objection again under another signature, it keeps the later. It serves it to whoever asks. The centre asks before each snapshot.
- With three of four, two honest witnesses that hear the objection before they sign the last call are enough to stop the change.
- A change of roster hands over no objection (10.6). The new witnesses count from their first signature, so the owner has seven days to object to them.

**Why an objection is to what a registry shows.** A witness that kept every objection with a good signature could be filled by one owner, or by anybody with a key (`flooded`). An objection has force against one announcement. A witness holds one for each announcement its registry shows: at most 32,767 for a centre.

**The owner objects to what the witnesses serve.** A centre can show the owner one snapshot and the witnesses another, and leave the owner's out of its history. An objection to the first names nothing a witness holds, and the witness refuses it. So the owner reads its entry at each witness, under that witness's signature, and objects to every announcement it finds. An announcement that was dropped and made again is a new one, and so is one that a centre gives a new date: the owner objects again. After a change of manifest it reads its entry at the witnesses of the new roster. A reading counts only with the witness's signature under the manifest the owner holds, and a witness serves nothing else.

**Giving up an activation.** A site that hears nothing after an activation request cannot tell a request that never arrived from one that was accepted while the replies were lost. Its own entry says which: it shows the generation and the component of the last activation the centre accepted. Section 6.10 gives the rule. The site goes on one snapshot that it has accepted from that centre (10.3), still in date and dated more than 3,900 seconds after its clock read when the component came, and on its own entry proved under that snapshot.

### 10.8 Devices: the pin, records, online keys and grants

This section says what a device checks before it pins a site's identity key (section 7.2), what it takes on the strength of the pin afterwards, and how a site's identity key authorises online keys and operators.

**A device reads the manifest and the policy table as any reader does** (10.3). From the manifest it takes who operates each centre (sections 7.1 and 9.5). From the policy table it takes which key exchanges are trusted and which centres were breached, and applies both to every pairing at once (section 9.5).

**Before the pin.** From every centre it will use, the device takes a snapshot it accepts (10.3), the site's record with its signature, and a proof of the site's entry under that snapshot. It MUST refuse to pin unless all of these hold:

1. Every entry is present and active.
2. Every record is for this site, and is signed by the identity key it carries.
3. Every entry names that identity key.
4. All the centres name one identity key.
5. Where the device could ask the site itself over certificate-authenticated TLS, that answer names the same key.
6. Each record is the one its entry names, by its hash, or has a higher version than the entry gives.

The device pins the identity key, and keeps the record with the highest version. It shows its owner which checks the pin passed: how many centres, whether the site itself was asked, and whether every snapshot was witnessed.

**Why rule 6 allows a newer record.** The identity key signed it, and the entry vouches for that key. A record newer than the snapshot is as good. An older one, or another under the same number, is not.

**A pin names its profile.** The profile is fixed before any answer is read.

- Under profile F the answers MUST come from two centres or more with different operators, and every snapshot MUST be witnessed.
- A first contact under profile F (section 7.5) needs a pin made on those terms. So does a refresh that moves a pairing to profile F (section 8.4): the site is pinned again under F, to the same key, first.
- A site pinned under profile T MAY be pinned again under profile F, to the same key. If the centres then show another key, the device refuses and tells its owner.
- No other second pin is made. A pin is not moved by anything a centre publishes, a replacement included (10.7).

**After the pin.** A record signed by the pinned key and numbered above the one held is taken from anywhere, with no proof. The device takes the site's policy from it (section 7.1). A record that is not newer is refused.

**Two records under one number**, both signed by the identity key, are that key's holder showing different readers different things. A device that sees both MUST take neither, and tells its owner.

**Online keys.** A site's identity key stays offline. It certifies online keys, which sign first-contact responses (section 7.5) and the site's requests to a centre (section 6.10). A holder of the site's record MUST refuse an `OnlineKeyCert` unless:

- The record it holds lists the certificate, by its `cert_id`.
- The certificate names this site, and the identity key of that record signed it.
- It names `sig_alg` 2 or 3.
- It runs from one time to a later one, at most 90 days apart.
- The holder's clock is no more than 300 seconds before its start, and not after its end.
- A site signs under a certificate only inside its span, by its own clock. With no online key in date it signs nothing.

A site retires an online key by publishing a record that no longer lists its certificate.

**Operators' grants.** An `OperatorGrant` lets one account at one centre fetch components for a site (section 6.10). The operator's device presents it in its centre channel. The centre MUST refuse a grant unless:

- It holds the site, and the site is active.
- The grant names this centre and the account that presents it.
- The site's identity key, as the centre's copy of the record gives it, signed it.
- It is dated no more than 300 seconds ahead, and has not expired. At `not_after` by the centre's clock it is still in force, and a second later it is not.
- It was issued no earlier than the time from which the site's record counts grants.

A centre holds one grant for an account and a site, the last one it accepted. Three more rules follow:

- Each time the account asks for a component, the centre checks again that the site is active, that the grant has not expired, and that the record it then holds has not voided it.
- A site voids every grant it has issued by publishing a record that moves that time forward.
- A replacement of the identity key voids every grant (10.7).

**Why the time is checked at presentation too.** A voided grant presented again would otherwise displace a good one for the same account.

### 10.9 Introducers

Introducers are not in this version. This section keeps what the design intends, so that section 6.3 has something to point to.

- Certificates form a tree at most four levels deep. Roots are seeded in person by a centre and use `sig_alg` 1. Other introducers use `sig_alg` 2 by default, or 3.
- An introducer's own leg is level 3 at every centre it uploads to.
- Quotas are cumulative. A quota granted to a child is deducted from the parent's remaining quota, reissuing does not reset what was used, and each centre accounts separately.
- A revocation names an effective time and may cover a whole subtree.

Registry 2 is reserved for them. Its value length is fixed when it is defined, and until then a leaf of registry 2 is refused (10.4).

### 10.10 Governance

Governance is the holders of the keys that sign manifests and policy tables. This section says what they may sign.

- **A manifest or a policy table has force by its signatures**, whoever hands it over. A centre takes one as a reader does (10.3), and a witness takes a manifest so. A witness holds no policy table, and is sent none. How governance gives the first to a centre is configuration.
- **Separate keys.** Manifests and policy tables are signed by offline governance keys, and never by snapshot keys. A threshold of the keys of one manifest signs the next, and signs every policy table under it.
- **No conflicting votes.** A governance key MUST NOT sign two manifests with the same number, or two policy tables with the same number. Numbers only increase. A reader shown both keeps what it holds and tells its owner (10.3).
- **Going from one centre to two.** A second centre admitted by the first alone is not evidence of independence. That step needs outside witnesses and a published statement of who operates each centre. The manifest states each centre's operator, and two centres of one operator count as one (section 7.1).
- **Rotation after compromise.** A compromised snapshot key is replaced by a new manifest, under governance keys, and never by its own signature.
- **When a manifest is issued.** Governance issues a manifest only while a quorum of the current roster still cooperates, after that roster has started every centre, and after a quorum of it has signed, under the current manifest, a snapshot of every active centre. A roster signs the newest snapshot again as soon as it has started (10.5), so this is met in seconds, and no manifest waits for a centre's next hour. Section 10.6 says what stalls otherwise.
- **Removal and compromise are different.** Suspension stops future use of a centre. A declared compromise also adds an interval to the policy table (section 9.5).

**What a manifest may name.** A reader MUST refuse a manifest unless:

- Its threshold is at least one and no more than the number of its governance keys, and no governance key appears twice.
- Each operator runs at most one witness, and no two witnesses share a key.
- No witness is run by the operator of a centre.
- It names no witnesses and a quorum of zero, or its quorum `q` and its count of witnesses `n` give `2q - n` of at least 2 (10.6).
- It names every centre that the manifest before named. A centre that stops is suspended, for good if need be, and never dropped.
- It names witnesses if the manifest before did.

**Why a centre is never dropped, and witnesses never go.** A roster starts each centre from where the roster before stopped (10.6). A centre that left the manifest and came back would be new to the witnesses that joined in between. A roster that follows a manifest with no witnesses has nobody's seals. Each gives a centre a second witnessed history, beside the one a reader on an older manifest holds, with every witness honest (`returning_centre` and `witnesses_dropped`). The cost is that a federation can never retire a centre's identifier, or do without witnesses again.

**The policy table across a change of manifest.** A table is signed under the manifest the reader holds, and one signed under any other is refused. The table a reader holds stays in force when it takes a new manifest, until one signed under the new manifest replaces it.

**Why.** If a table signed under any earlier manifest were accepted, keys retired after a compromise could still sign one. If the table were dropped with the manifest, a reader would forget which centres were breached, which is the unsafe direction. A manifest names centres, witnesses and keys, and takes back nothing a table said.

### 10.11 Not in this version

Each of these is left out, or is a limit of what is specified. Each is stated here once.

- **Introducers** (10.9).
- **Confirming a retirement or a revocation** (section 14.1, issue 19). It could be confirmed as an activation is: by an entry in the next snapshot, keyed by a hash only the owner can compute.
- **Two operators for a replacement.** Replacing a lost identity key is meant to ask for two operators as well as the wait. This version has the wait.
- **An identity key that a thief also holds.** The thief can sign records and withdrawals, and so can withdraw every replacement the owner asks for. Loss and compromise need different procedures. Only loss has one.
- **How a name is validated.** This version says that a centre validates a name against an identity key, and records whether it did so over HTTPS or by DNS. The intended form over HTTPS is a `GET` of the site's Minicrypt URL that returns its signed record, which also serves as the site's own advertisement in 10.8. A DNS record is the second way. Validation that survives a declared break is not designed (section 11.3).
- **A roster that will not seal, a manifest issued before the roster has started, or two manifests after a last call** (10.6). Nothing gets a stalled centre going again.
- **Durable decisions.** A witness that forgets what it signed, after a restart or a restore, signs a second history. A witness MUST store a decision before the signature leaves it. The model does not exercise a restart.
- **How witnesses of one roster pass a withdrawal to each other, and how long an owner has.** A site reads its entry hourly. This version gives an operator no time by which to act. A change of roster carries no objection: the owner objects to the new witnesses, in their seven days (10.6).
- **A centre that forks toward one site's owner** (10.7). The owner's reading at the witnesses is what catches it. Nothing makes the centre show the witnesses what it showed the owner.
- **What a witness that missed many snapshots is sent.** It is given every registry in between. A later version can send the leaves that changed.
- **Hosts and operators' names** in the manifest. An operator is a number. Where a centre or a witness is reached, and who an operator is, come from configuration and from what governance publishes. No check of sections 7 to 10 rests on either.
- **A pin made under profile F when two of its operators later become one.** The pin stands. A new first contact counts operators by the manifest the device then holds.
- **A record's date at a device.** A device does not check `issued_at` of a `SiteRecord`. The centre did when it took the record (10.7).
- **Scale.** A witness reads a centre's whole registry each hour. An append-only log of individual changes, and a verifiable map, can be added later without changing what the other layers ask for.

## 11. Break preparedness

Minicrypt can keep keys secret after public-key cryptography fails. It cannot, alone, keep the software and infrastructure around those keys trustworthy. What survives a break is what was put in place before it.

### 11.1 A declared break

A break is declared when the policy table sets bit 0 of its `flags` (section 12.10). While it is set, no key exchange is trusted: a reader takes the trusted set of such a table as empty, whatever its `kex_trusted` says.

A table that stops trusting one key exchange and still trusts another clears that bit of `kex_trusted`, and declares no break. The rest of this section concerns a declared break.

**Why the flag decides.** A table has two fields that speak of a break, and it can set the flag while its `kex_trusted` still lists an exchange. Read field by field, that table suspends enrolment by domain validation, and a site holding it still takes a new pairing in hybrid mode at level 1, on the exchange the break is about. One field decides, and every rule of 11.3 hangs on it (`broken_table`).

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

- **Enrolment of new sites by domain validation is suspended.** A centre registers no new name while the policy table declares a break (section 10.7). It resumes only with a method that does not rest on DNS or web certificates. That method is not yet designed.
- **No announced replacement of an identity key falls due** (section 10.7). The replacement rests on validating the name again.
- **Network components are suspended**, for devices and sites.
- **Hybrid inputs count for nothing**, in new and existing assurance records, from the moment of the declaration.
- **No new pairing is made in hybrid mode.** A site refuses a first contact that asks for one, and a device builds none (section 7.5). Existing pairings go on (section 8.4).
- **Profile T loses its protection from the centre.** A single centre that recorded first contacts can now recover those pair keys. Pairings that matter should be refreshed under profile F.
- **First pinning of a site identity** on the strength of a TLS check is suspended. A device pins on the centres' answers, as where the site could not be asked (10.8, rule 5), and tells its owner so. An answer of the site's own that it holds and that names another key still refuses the pin.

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

This section gives the byte layouts of every layer and is authoritative where an earlier section summarises. Two codecs written separately implement every structure here and agree byte for byte (section 2.7). The behavioural model of section 2.2 still uses simplified layouts.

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
- A rule stated in sections 4 to 10 and not here is applied in processing, even where the bytes alone would show it. Two examples are that a request under profile T carries one ticket (sections 4.2 and 7.5), and that tickets ascend by centre.
- The sender sees the same refusal either way (12.2).
- **A rule that needs more than the bytes is not a decoder's.** A decoder has the message. For the two structures read in context it also has the one fact named above: whether a share was asked for, or the `req_type`. It has nothing else of the request, no account, no clock and no key it was not handed. So it does not compare the `fc_hash` of a response with a request, which the device does (section 7.5). One rule stated under a layout is of this kind: whether `site_auth` is zero depends on whether the component is the site's first, which only the centre knows (12.5).
- **A structure inside another is decoded by all of its own rules**, its header included: each `Ticket` of a `FirstContact` and of a ticket response, the record in an `ActivateResponse`, a `SiteActivateResponse` and an add response, every claim, the `IssueRecord` of an issue request, the `AssuranceRecord` of a `FirstContactResponse`, and the `FirstContact` of a refresh record. One inside a sealed part is decoded when that part is opened. What a fetch returns is decoded the same way by whoever asked for it, once it has been taken out of `data`.
- **In layer 5 the same holds**: the `Snapshot` and each `WitnessSignature` of a `ShownSnapshot`, each `Withdrawal` of a `SealMore`, the `SiteRecord` and each `OnlineKeyCert` of a `SignedRecord`, the `SignedRecord` of a `SiteRegistration` and of a `SiteAnswer`, the `Proof` of a `SiteAnswer`, the `Manifest` of a `ManifestMessage`, the `PolicyTable` of a `PolicyMessage`, the `Withdrawal` of a `WitnessWithdrawal`, and the `OperatorGrant` that is the payload of request type 9. The `SiteEntry` of a `Leaf` is 174 bytes and has no rule but its length.
- **Opaque bytes are not looked into**: the `data` of a fetch and of a notice, each seal of a `WitnessStart`, and the payload of a data record. The decoder of a fetch response accepts any `data`, whatever kind was asked.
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
| `level`, in a claim and in an entry of a transfer payload, and `operator_level` | 0 to 3 |
| `sig_alg` | 1, 2 or 3 (section 5.5). 2 or 3 where an online key signs, and in an `OnlineKeyCert`. 1 in a `SiteRecord`. |
| `count` of centres or of tickets, in a structure of 12.3 to 12.7 | 1 to 4 |
| A list of `centre_id` values, but for the rows of a `PolicyTable`, which have their own row below | Strictly ascending, so that none appears twice |
| The witnesses of a `Manifest` and the signatures of a `ShownSnapshot` by `witness_id`, the `cert_id` values of a `SiteRecord`, the entries of a `GovSignatures` by `key_index`, the notices of a `SealMore` by `site_id`, the leaves of a `Leaves` by `registry` then `key` | Strictly ascending |
| The rows of a `PolicyTable`, the objections of a `SealMore` | Strictly ascending, each read as one string of bytes |
| `registry` in a `Leaf` | 0, 1 or 255 |
| `flags` in a `ShownSnapshot` | Bits 0 and 1. Every other bit zero. |
| `ask`, `purpose` | 1 or 2 |
| `present` | 0 or 1 |
| `count` of a `Proof` | 1 or 2 |
| `depth` | 0 to 32 |
| `count` of certificates, in a `SiteRecord` and a `SignedRecord` | 0 to 8 |
| `count` of a `WitnessRequest` and of a `GovSignatures` | At least 1 |
| `seq` in a `Snapshot` | Not zero |
| `threshold` | 1 to `gov_count` |
| The `name` of a `SiteRecord` | 1 to 255 bytes |

Fields a reader might expect a rule for, and which take any value:

| Field | Why |
| --- | --- |
| `min_centres`, `tolerance`, `min_assurance`, `max_age_days` | They are policy. A request that asks for what cannot be met is refused at step 7 of section 7.5. |
| `g`, `E`, `E_eff` | A ticket for a generation or an epoch the site does not hold is refused when its key is looked up (section 6.10) |
| `introducer_id`, `root_id` on an optical or direct component | Zero is no introducer's identifier, and section 6.3 finds none |
| `enrol_id` values within one `IssueRecord` | A centre refuses a record that repeats one, in processing (section 6.2) |
| `site_auth` | See above |
| `pairing_id`, `account_id` and every other identifier | Zero is an identifier like any other to a decoder. A site issues no zero `pairing_id`, and a device refuses one in processing (section 7.6). |
| `status` of a centre in a `Manifest`, and of a `SiteEntry` | A reader treats every value but 1 as not active (sections 10.3 and 10.8) |
| `method` | It is shown to whoever pins. A reader that does not know a value shows it as unknown. |
| `flags` of a `PolicyTable`, `kex_trusted`, `modes`, `carriers` | A reader ignores a bit it does not know. A later draft can then add one without an old reader refusing the whole object. |
| The five policy fields of a `SiteRecord` | They are policy, as in a `FirstContact` |
| Every time in a layer 5 structure | Times are compared in processing, with a clock. The one exception is a row of a `PolicyTable`, below. |
| `version` of a `Manifest`, a `PolicyTable` and a `SiteRecord`, `manifest_version`, `policy_version`, `record_version`, `n` of a `Snapshot`, `index` of a `ProofLeaf`, `seq` in a `WitnessSeal` and a `SiteAnswer`, `checked_seq` | Each is compared with something the decoder does not hold |
| `pending`, `pending_from` | An entry announces a key when its `pending` is not zero. A centre writes both as zero when it announces nothing, and a reader that finds a date beside a zero `pending` reads no announcement. A withdrawal that names zero matches nothing. |
| `centre_count`, `witness_count`, the `count` of a `PolicyTable`, the `seals` and `count` of a `WitnessStart`, the `count` of witness signatures in a `ShownSnapshot` | Each may be zero |
| Fields the text says are zero together: `seq` and `head` of a `WitnessSeal`, `checked_seq` and `checked_hash`, `prev` in a first `Manifest` or `Snapshot`, `policy_version` and `policy_hash` of a `Snapshot`, `pending` and `pending_from` | A decoder takes each as it comes. Whoever acts on the structure checks what it means. |

Fields that go together:

| Where | Rule |
| --- | --- |
| `FcHead`, `AssuranceRecord` | `hybrid_flag` 1 goes with `mode` 1 and `kex_bit` 1. `hybrid_flag` 0 goes with `kex_bit` 255. So `mode` 2 has `hybrid_flag` 0. |
| `ComponentRecord`, and the three observed bytes of an `ActivateRequest` or an add request | `kex_bit` is 255 unless the channel is network. For network it is not 255. |
| `ComponentRecord` | `introducer_id` and `root_id` are zero when the channel is network or transfer |
| `SiteComponentRecord`, and the three observed bytes of a `SiteActivateRequest` | On the TLS path `hop` is 3 and `kex_bit` is not 255. On the relay path both are the site's own statement, and any listed value is accepted. |
| Wherever a row above asks for a `kex_bit` other than 255 | Every identifier from 0 to 15 meets it, an SSH identifier on a TLS path included. Which exchanges TLS or SSH can run is not a rule of this format. This row removes no refusal: 255 is still required where a row above requires it. |
| `SiteComponentRecord` | `operator_level` is zero on the TLS path |
| `QrPayload` | A transfer payload has a zero `introducer_id`, and each of its entries ends with the three bytes that say what the old device's records support. No other payload has those bytes. |
| Sealed part of a `FirstContact` | If `refresh_of` is zero, `base` and `ar_hash` are zero |
| `Manifest` | The six rules of the table in 12.10 |
| `PolicyTable` | In each row `end` is not before `start`, and is `2^64 - 1` or at most `issued_at` |
| `SiteRecord` | `site_id` is the identifier that 12.9 derives from the `name` it carries |
| `Leaf` | Registry 0 has a zero key and an empty value. Registry 255 has a key of sixteen `0xFF` bytes and an empty value. Registry 1 has a value of 174 bytes. |
| `Leaves` | The first leaf has registry 0 and the last has registry 255 |
| `WitnessSeal` | `more` is one whole `SealMore` |
| `ShownSnapshot` | The centre's signature is present exactly when bit 0 of `flags` is set, and the leaves exactly when bit 1 is |
| `WitnessRequest` | The last snapshot has both bits set |
| `SiteRegistration` | With `purpose` 2 the `SignedRecord` has a certificate count of zero |
| `SiteAnswer` | A `SignedRecord` is present exactly when `present` is 1 |

### 12.2 Header and types

```
header = "MC"(2) || version u8 (=8) || suite u16 (=0x0001) || type u8           6 bytes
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

Layer 5 (12.10 and 12.11):

| Type | Structure | Type | Structure |
| --- | --- | --- | --- |
| 0x40 | Manifest | 0x49 | Proof |
| 0x41 | PolicyTable | 0x4A | SnapshotMessage |
| 0x42 | Snapshot | 0x4B | WitnessRequest |
| 0x43 | SiteRecord | 0x4C | WitnessStart |
| 0x44 | OnlineKeyCert | 0x4D | SignedRecord |
| 0x45 | OperatorGrant | 0x4E | SiteRegistration |
| 0x46 | Withdrawal | 0x50 | ManifestMessage |
| 0x47 | WitnessSignature | 0x51 | PolicyMessage |
| 0x48 | WitnessSeal | 0x52 | SiteAnswer |
|  |  | 0x53 | WitnessWithdrawal |

- 0x4F is not assigned.
- `SiteEntry`, `SealMore`, `Leaf`, `Leaves`, `ProofLeaf`, `ShownSnapshot` and `GovSignatures` have no header and no type. Each is read only inside a structure that has one.

```
Refused = header(6)                                                  6 bytes
```

**Refusal.** A party that refuses an `ActivateRequest`, a `SiteActivateRequest`, a `SiteComponentRequest`, a `ComponentRequest`, an `ExchangeRequest` it refuses before opening it, a `FirstContact` sent outside a session, or a `SessionOpen` replies with `Refused`, or with nothing. So does a site sent a `Record` it cannot use (section 8.2).

- A centre answers a `RevokeRequest` with nothing, whether or not it closed an account (section 6.5).
- A `WitnessRequest`, a `WitnessStart`, a `SiteRegistration`, a `Withdrawal` sent to a centre and a `WitnessWithdrawal` are refused the same way: with `Refused`, or with nothing.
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

- `operator_level` is the level of the operator's own leg when the component was fetched. `lineages` takes any value.
- `issued_at` in a `ComponentRecord` is when the centre received the component. In a `SiteComponentRecord` it is when the centre accepted the activation.

### 12.4 Issuing

```
QrPayload =                                              44 + 34 * count bytes
    header(6) || flags u8 || introducer_id(16) || enrol_id(16)
    || count u8 (1..4) || count * { centre_id u16 || s(32) }
    || check(4)

QrPayload, transfer =                                    44 + 37 * count bytes
    header(6) || flags u8 || introducer_id(16) (=0) || enrol_id(16)
    || count u8 (1..4) || count * { centre_id u16 || t(32) || level u8 || kex_alts u16 }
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
- In a transfer payload, `level` and `kex_alts` are what the old device's own records support at that centre (sections 6.7 and 9.3).
- **As text**, a `QrPayload` is the base64url encoding of its bytes (RFC 4648, section 5) with no padding. A reader refuses any other character, and any text that does not decode to a whole payload. One payload has one text: a reader also refuses a last character whose unused bits are not zero.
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
- `sent_at` is the time the site built the request (section 6.10). It is also the time the site notes as when the component was asked for.
- A `RevokeRequest` has no reply (section 6.5).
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
| 3 Ticket | `site_id(16)`, `bind(32)` | `k_c(32)`, `Ticket(156)`, `device_claim(4)`, `site_claim(4)`, `policy_version u32`, `issued_at u64`, `expires_at u64`, `record_version u32`, `E_eff u32` |
| 4 Relay site component | `site_id(16)` | `component_id(16)`, `sk(32)` |
| 5 Transfer | `enrol_id(16)`, `t(32)`, `close_old u8` | Empty |
| 6 Rotate revocation | `revoke_commit(32)` | Empty |
| 7 Retire | Empty | Empty |
| 8 Fetch | `kind u8`, `key bytes<u16>` | `data bytes<u32>` |
| 9 Present grant | `OperatorGrant(29848)` (12.10) | Empty |

- A payload that is not exactly what its row lists is malformed, in a request and in a response whose `status` is zero.
- **A malformed response that opens** completes the exchange and has no other effect (section 6.8). This is the one place where a device acts on a message it could not decode: it moves its chain, because the centre's has moved.
- **A response is read with its request.** It does not carry `req_type`. Its reader is given a `req_type` of the table above, and refuses when given any other, whatever the `status`. A response whose `status` is not zero has an empty payload, whichever request of the table was asked, and one with anything in it is malformed.
- **Add component.** The `claim` of the payload equals the `claim` of the body around it. The device compares them (section 6.6). A decoder does not.
- **Issue.** `n` is the record's own count of entries. The seeds are this centre's seed for each entry, in the record's order. Wherever an `issue_sig` follows its record, here and in a fetch, it has the length section 5.5 gives for that record's `sig_alg`. The centre stores every entry or refuses the request, so `accepted` equals `n`. A decoder accepts any value, and the introducer that sent the request compares it.
- **Ticket.** `record_version` and `E_eff` are the `site_state` of section 7.3: the version of the site's record that the centre holds, and the epoch in which the site's key took the generation the ticket names. A ticket response is 224 bytes.
- **Present grant.** An operator's device hands the centre a grant the site's identity key signed for its account (section 10.8). The centre answers status 3 to a grant it does not take.
- **Transfer.** `close_old` is 1 if the old account closes when the new one completes its first exchange.
- **Fetch.** The payload is `data`, which the decoder of the response does not look inside. Whoever asked reads it by the `kind` it asked for, and applies every rule of the structure it finds: for kind 1, those of the `IssueRecord` and the length of `issue_sig`.

| Fetch `kind` | Key | Returns |
| --- | --- | --- |
| 1 | `enrol_id`, 16 bytes | `IssueRecord bytes<u32>`, then `issue_sig bytes<u16>` |
| 2 | `cert_id`, 16 bytes | An `OnlineKeyCert` (12.10) |
| 3 | `site_id`, 16 bytes | A `SiteAnswer` (12.11): the site's record, and a proof of its entry |
| 4 | Empty | A `PolicyMessage`: the policy table with its governance signatures |
| 5 | Empty | A `SnapshotMessage`: the centre's latest snapshot with its signatures |
| 6 | `version u32`, 4 bytes | A `ManifestMessage` for that version |

A key of any other length is malformed. For kind 1 the lengths nest three deep, as written: the payload, the `data` inside it, and the record inside that. Kinds 2 to 6 return layer 5 structures. The `data` is that structure's bytes, header first, and nothing else. None of them needs the channel: each is signed, or proved against something signed. One too large for a response body is not fetched this way, and a carrier serves it (*Minicrypt over HTTP*). A fetch the centre cannot answer gets status 4: a key under which it holds nothing, a kind it does not serve, or a structure too large. A centre that has no policy table yet answers a fetch of it with status 5. One that has no snapshot yet answers so to a fetch of a snapshot and of a site answer.

| `status` | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Refused by quota or rate limit |
| 2 | Unknown or inactive site |
| 3 | Not eligible |
| 4 | Malformed, or a check failed |
| 5 | Temporarily unable. The exchange is still complete. |
| 6 | Not served. This centre does not serve that `req_type` (section 6.8). |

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

AssuranceRecord (AR) =                                             72 + 22 * count bytes
    header(6) || pairing_id(16) || profile u8 || mode u8 || tolerance u8
    || min_centres u8 || min_assurance u8 || max_age_days u16
    || identity_hash(32) || established_at u64
    || hybrid_flag u8 || kex_bit u8
    || count u8 (1..4) || count * { centre_id u16 || g u32 || E u32 || E_eff u32
                                    || device_claim(4) || site_claim(4) }
```

- The shares are laid out as in section 5.6.
- `max_age_days` zero means no expiry.
- The sealed part of a `FirstContact` carries the device's own policy. The record carries the effective policy.
- `mode`, `hybrid_flag` and `kex_bit` follow the table in section 7.5. A decoder applies the part of it that 12.1 lists. Whether a request is a refresh is known only in processing.
- `fc_hash` is all 64 bytes of `H(FirstContact)`.
- `sealed_AR` is 88 + 22 × `count` bytes, for the `count` inside it. A decoder, which cannot see inside, accepts 110, 132, 154 or 176 bytes and no other length. The signature has the length section 5.5 gives for `sig_alg`.
- With one ticket and a share, a `FirstContactResponse` is 18,455 bytes with `sig_alg` 3 and 9,223 with `sig_alg` 2.
- `E_eff` in a row of an `AssuranceRecord` is the epoch in which the site's key took the generation `g` (section 9.4).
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
cert_id       = H("MC1 cert" || certificate bytes)[0..16]         the whole OnlineKeyCert, signature included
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
MC1 manifest       MC1 policy          MC1 snapshot       MC1 witness
MC1 seal           MC1 site record     MC1 online cert    MC1 operator
MC1 withdraw       MC1 leaf            MC1 node
```

The last three rows are layer 5's. Each of the first nine labels a signature (12.10), and the last two the hashes of the tree (12.11).

### 12.10 Layer 5: signed objects

This section gives the byte layout of every object that layer 5 signs, and of a site's entry in a registry. Section 10.2 says what each is for.

**Keys and signatures.** Governance keys, a centre's snapshot key, a witness's key and a site's identity key are `sig_alg` 1: a key is 64 bytes and a signature 29,792. An online key is `sig_alg` 2 or 3, and 32 bytes. A signature of this section has no length prefix and no `sig_alg` byte: it is always made by a `sig_alg` 1 key, and is always 29,792 bytes. The `sig_alg` byte of an `OnlineKeyCert` is the online key's, and says nothing of the signature after it.

**What is signed.** Every signature is `Sign(sk, label || bytes)` as section 5.2 defines `Sign`, with the label length-prefixed (12.9). The table gives the label and the bytes for each object. `H(x)` of a structure is `H` over all of its bytes, header included.

| Object | Signed by | Label | Bytes |
| --- | --- | --- | --- |
| `Manifest` | A threshold of the governance keys of the manifest before | `MC1 manifest` | The whole `Manifest` |
| `PolicyTable` | A threshold of the governance keys of the manifest it names | `MC1 policy` | The whole `PolicyTable` |
| `Snapshot` | The centre's snapshot key | `MC1 snapshot` | The whole `Snapshot`, 292 bytes |
| `SiteRecord` | The site's identity key | `MC1 site record` | The whole `SiteRecord` |
| `OnlineKeyCert` | The site's identity key | `MC1 online cert` | Its first 71 bytes |
| `OperatorGrant` | The site's identity key | `MC1 operator` | Its first 56 bytes |
| `Withdrawal` | The site's identity key | `MC1 withdraw` | Its first 126 bytes |
| `WitnessSignature` | A witness | `MC1 witness` | `H(Manifest)` of the manifest the witness holds, then the `Snapshot` |
| `WitnessSeal` | A witness | `MC1 seal` | See the `WitnessSeal` below |

The first four are bodies. Their signatures travel beside them, in the messages of 12.11. The next three carry their signature as their last field. The first manifest is signed by its own keys, and is trusted because it is pinned (section 10.3).

**Whether a signature verifies is never a decoder's question.** A decoder has no key it was not handed (12.1). Every check below that needs a key, a clock or another object is made in processing, and the section named makes it.

#### Manifest

```
Manifest =                                                        variable
    header(6) || version u32 || issued_at u64 || prev(64)
    || threshold u8 || gov_count u8 || gov_count * { gov_key(64) }
    || quorum u8
    || witness_count u8 || witness_count * { witness_id u16 || operator_id u16 || key(64) }
    || centre_count u8  || centre_count  * { centre_id u16 || operator_id u16 || status u8 || key(64) }
```

It is 87 bytes, and 64 for each governance key, 68 for each witness and 69 for each centre.

- `prev` is `H` of the manifest before, and zero in the first. `version` counts from 1.
- A governance key is named by its place in the list, counted from 0 (`GovSignatures`, 12.11). The list is in the order governance chose, and no key appears twice.
- `key` is a witness's signing key, or a centre's snapshot key.
- `operator_id` is a number that stands for whoever runs the witness or the centre. Two entries with one `operator_id` have one operator. Where a centre or a witness is reached, and what an operator is called, are not in the manifest (section 10.11).
- `status` of a centre is 1 for active and 2 for suspended.
- Witnesses are in strictly ascending order of `witness_id`, and centres of `centre_id`.

A decoder refuses a manifest unless the six rules of this table hold, and the two orders above. Each can be seen in the bytes. To a decoder `version`, `prev` and a centre's `status` take any value, and no rule compares keys beyond what the table says: two centres may have one operator, or one key.

| Rule | Why |
| --- | --- |
| `threshold` is at least 1 and at most `gov_count` | Otherwise nobody could sign the next manifest |
| No two governance keys are equal | A threshold counts keys |
| No two witnesses have one `operator_id`, and no two have one `key` | A quorum counts operators (section 10.6) |
| No witness has the `operator_id` of a centre | Every witness then counts for every centre |
| `quorum` is at most `witness_count` | |
| If `witness_count` is not zero, `2 * quorum - witness_count` is at least 2 | Two quorums share two witnesses (section 10.6) |

A manifest with no witnesses has `quorum` zero, and nothing under it is witnessed. The chain of manifests, the date, and the rules that no centre is dropped and that witnesses are not done without, are checked against the manifest held (sections 10.3 and 10.10).

#### PolicyTable

```
PolicyTable =                                              26 + 18 * count bytes
    header(6) || version u32 || issued_at u64 || manifest_version u32
    || kex_trusted u16 || flags u8
    || count u8 || count * { centre_id u16 || start u64 || end u64 }
```

- `kex_trusted` has bit `i` set if key-exchange identifier `i` of section 5.9 is trusted. Bit 15 is never trusted, whatever a table sets.
- `flags` bit 0 is set while a break is declared (section 11.1). A reader takes no key exchange as trusted from a table that sets it.
- Each row is one breach of one centre. `end` is `2^64 - 1` while the breach goes on. `start` is held to one rule, that `end` is not before it: it is not compared with `issued_at`, and two rows of one centre may overlap.
- A decoder refuses a row whose `end` is before its `start`, and one whose `end` is neither `2^64 - 1` nor at most `issued_at`: a table does not say when a breach will end.
- The rows are in strictly ascending order, each read as one string of 18 bytes. So no row appears twice, and a centre's breaches are together, earliest first.

#### Snapshot

```
Snapshot =                                                           292 bytes
    header(6) || centre_id u16 || seq u64 || time u64
    || prev(64) || root(64) || n u32
    || manifest_version u32 || manifest_hash(64)
    || policy_version u32 || policy_hash(64)
```

- `seq` counts from 1. A decoder refuses zero.
- `prev` is `H` of the centre's snapshot before, and zero in its first.
- `root` and `n` are the root and the number of leaves of the tree of 12.11. Both fixed leaves are counted.
- `manifest_hash` and `policy_hash` are `H` of the manifest and the policy table the centre held when it signed. A centre that held no policy table writes `policy_version` 0 and a `policy_hash` of zero bytes.

Everything else is processing: the chain, the times, and the manifest and table named (sections 10.3 and 10.5).

#### SiteRecord

```
SiteRecord =                                117 + name length + 16 * count bytes
    header(6) || site_id(16) || version u32 || issued_at u64
    || name bytes<u8>
    || sig_alg u8 (=1) || identity(64)
    || tolerance_f u8 || tolerance_t u8 || min_centres u8 || min_assurance u8 || max_age_days u16
    || modes u8 || carriers u8
    || grants_from u64
    || count u8 (0..8) || count * { cert_id(16) }
```

- `name` is the site's canonical service name (section 6.9), 1 to 255 bytes. A decoder refuses a record whose `site_id` is not `H("MC1 site" || name)[0..16]`. Whether the name is in canonical form is checked by the centre that registers it (section 10.7).
- `tolerance_f` and `tolerance_t` are the site's tolerance under profile F and under profile T. With the three fields after them they are the site's policy (section 7.1).
- `modes`: bit 0 is set if the site makes new pairings in symmetric-only mode, bit 1 if in hybrid mode.
- `carriers`: bit 0 sealed sessions inside TLS, bit 1 sealed sessions over plain transport, bit 2 TLS with an external pre-shared key and `psk_dhe_ke`, bit 3 the same with `psk_ke` (section 8.6).
- `grants_from` is the time before which every operator's grant is void (section 10.8).
- The `cert_id` values are in strictly ascending order. Each names an `OnlineKeyCert` the site lists.

With the name `example.com` and one certificate a record is 144 bytes.

#### OnlineKeyCert, OperatorGrant, Withdrawal

```
OnlineKeyCert =                                                   29,863 bytes
    header(6) || site_id(16) || sig_alg u8 (2 or 3) || online_key(32)
    || not_before u64 || not_after u64
    || signature(29792)

OperatorGrant =                                                   29,848 bytes
    header(6) || site_id(16) || centre_id u16 || account_id(16)
    || issued_at u64 || not_after u64
    || signature(29792)

Withdrawal =                                                      29,918 bytes
    header(6) || site_id(16) || identity(64) || pending(32) || pending_from u64
    || signature(29792)
```

- In an `OnlineKeyCert`, `sig_alg` is the online key's algorithm. `cert_id` is taken over all 29,863 bytes (12.9).
- A `Withdrawal` names the announcement it objects to: `pending` is the `identity_hash` of the announced key, and `pending_from` the time it was due. `identity` is the key that signs it.
- A decoder checks the length, the header and `sig_alg`. That a certificate lives at most 90 days, is in date and is listed in the record, that a grant is in date, for this centre and this account and not voided, and that a withdrawal is signed by the key the entry shows, are processing (sections 10.7 and 10.8).

#### WitnessSignature and WitnessSeal

```
WitnessSignature =                                                29,800 bytes
    header(6) || witness_id u16 || signature(29792)

WitnessSeal =                                 29,878 + length of its SealMore bytes
    header(6) || witness_id u16 || centre_id u16
    || seq u64 || head(64)
    || more bytes<u32>
    || signature(29792)

SealMore =                               76 + 64 * notices + 29,918 * objections
    checked_seq u64 || checked_hash(64)
    || notices u16    || notices * { site_id(16) || pending(32) || pending_from u64 || since u64 }
    || objections u16 || objections * Withdrawal(29918)
```

- A `WitnessSignature` names neither the snapshot nor the manifest. It travels beside the snapshot, and it verifies only under the manifest its witness held.
- A `WitnessSeal` is addressed to a manifest and names one centre. `seq` and `head` are the number and `H` of the snapshot at which the witness stopped, and zero if it signed none.
- The signature of a `WitnessSeal` covers:

```
"MC1 seal" || H(Manifest it is addressed to) || centre_id || seq || head || H(more)
```

- `more` is one `SealMore`. A decoder refuses any other content, an empty `more` included. `H(more)` is over the bytes of that `SealMore`, without the length before them.
- `checked_seq` and `checked_hash` name the snapshot the witness compares identity keys with, and are zero if it has none.
- A witness seals with both counts zero, and sets aside a seal that has either above zero (section 10.6). A seal is then 29,954 bytes. The two lists keep their layout: a notice is an announcement and a time, and an objection is a whole `Withdrawal`.
- The notices are in strictly ascending order of `site_id`, so a seal names a site once. The objections are in strictly ascending order, each read as one string of 29,918 bytes, so none appears twice.
- Neither count has a limit below its field's in a decoder.

What a new witness does with a seal is in section 10.6.

#### SiteEntry

```
SiteEntry =                                                          174 bytes
    status u8 || record_version u32 || record_hash(64) || identity_hash(32)
    || validated_at u64 || method u8
    || g u32 || E_eff u32 || component_id(16)
    || pending(32) || pending_from u64
```

A `SiteEntry` is the value of a site's leaf. It has no header and no signature of its own: the snapshot covers it.

- `status` is 1 for active and 2 for suspended. `method` is 1 where the name was validated over HTTPS and 2 where by DNS.
- `record_hash` is `H(SiteRecord)` of the record the centre holds, and `record_version` its version.
- `identity_hash` and `pending` are the `identity_hash` of 12.9, of the site's identity key and of an announced new one. `pending` and `pending_from` are zero when nothing is announced.
- `g`, `E_eff` and `component_id` are the generation, the epoch it took effect and the component of the last activation the centre accepted, and zero before the first (section 6.10).

### 12.11 Layer 5: the tree, proofs and messages

This section gives the tree a snapshot commits to, the proof that a key is or is not in it, and the messages that carry layer 5's objects between parties. The model builds, signs and reads every object of 12.10, and computes every leaf hash, root and proof of this section. It holds every field of each. A seal, a witness signature, a leaf and a proof it holds as values and does not lay out as bytes. The messages of this section are carriers. Only the codecs read them, and only the codecs lay out the four just named.

#### The tree

```
Leaf   = registry u8 || key(16) || value bytes<u16>
Leaves = count u32 || count * Leaf

leaf hash  = H("MC1 leaf" || registry || key || value)
node hash  = H("MC1 node" || left || right)
root(1 hash)    = that hash
root(n hashes)  = node hash( root(first k), root(the rest) ),  k the largest power of two less than n
```

| `registry` | `key` | `value` |
| --- | --- | --- |
| 0, the first leaf | 16 zero bytes | Empty |
| 1, sites | A `site_id` | A `SiteEntry`, 174 bytes |
| 255, the last leaf | 16 bytes of `0xFF` | Empty |

- The leaf hash runs the three fields together with no lengths, so a leaf's bytes must read one way. A decoder refuses a `Leaf` that is not a row of the table: a registry it does not list, a key that is not the row's, or a value of another length. Registry 2 is kept for introducers and is refused until it is defined.
- Leaves are in strictly ascending order of `registry`, then `key`. The first is the first leaf of the table and the last is the last, so `count` is at least 2. A decoder refuses a `Leaves` that breaks any of this.
- All hashes are 64 bytes.
- A path is the sibling hashes from a leaf to the root, lowest first. The shape of the tree follows from `n`, so the length of a leaf's path does too.

That the leaves number `n` and make `root` is checked by whoever holds the snapshot (section 10.5).

#### Proof

```
ProofLeaf = index u32 || Leaf || depth u8 (0..32) || depth * { sibling(64) }
Proof     = header(6) || count u8 (1 or 2) || count * ProofLeaf
```

- One leaf shows a key present, with its value. Two leaves show a key absent: they are neighbours, and the key lies between them.
- `index` counts leaves from 0.
- A proof carries no count of leaves. Whoever checks it takes `n` from the snapshot whose signature it has checked, and refuses a path that is not the length `n` and `index` give. One leaf, `index` and path make the same root under more than one `n`, so the path alone says nothing of the count.
- A decoder applies the rules of `Leaf` to each leaf. It has no snapshot, so it does not check a path, that two leaves are neighbours, or that they lie either side of anything. Section 10.4 does.

In a registry of 1,000 sites a path is at most 10 hashes. A proof that a site is present is at most 845 bytes, and a proof that one is absent at most 1,683.

#### A snapshot as it is shown

```
ShownSnapshot =
    Snapshot(292)
    || flags u8
    [ || signature(29792) ]                       the centre's, present if bit 0 of flags is set
    || count u8 || count * WitnessSignature(29800)
    [ || Leaves ]                                 present if bit 1 of flags is set

SnapshotMessage = header(6) || ShownSnapshot
WitnessRequest  = header(6) || ask u8 (1 or 2) || count u16 (1..65535) || count * ShownSnapshot
WitnessStart    = header(6) || centre_id u16
                  || seals u8 || seals * { seal bytes<u32> }
                  || count u16 || count * ShownSnapshot
```

- In `flags`, every bit but 0 and 1 is zero. The witness signatures are in strictly ascending order of `witness_id`.
- **`SnapshotMessage`** is what a centre or a witness serves to a reader. A centre sets bit 0 and sends the witness signatures it holds. A witness serves only a snapshot it has signed under the manifest it holds (section 10.5): it sets bit 0, and sends its own signature. Either MAY send the leaves, and a decoder takes the message with bit 1 set or clear. With the centre's signature and four witnesses' a `SnapshotMessage` is 149,292 bytes.
- **`WitnessRequest`** is what a centre sends a witness. The snapshots are in ascending order of `seq`, and the last is the one the request is about: a decoder refuses a request whose last snapshot lacks either flag. With `ask` 1 the witness is asked to sign it, and the snapshots before it are the ones the witness missed, each with its leaves, and with the witness signatures the centre holds on it that were made under the manifest the witness holds. A last call among them settles by those signatures (section 10.5). A centre MAY send more snapshots than the witness missed. With `ask` 2 the witness is asked to take it as its starting point after an absence, or as a late start, on the signatures of a quorum of its own roster (section 10.5). The snapshots before it then show that it descends from the witness's head, and need no leaves. The answer to `ask` 1 is a `WitnessSignature`. A decoder does not compare the `seq` values, and asks nothing of the snapshots before the last: the witness checks the chain, and that each snapshot it missed came with its leaves (section 10.5).
- **`WitnessStart`** hands a witness of a new roster what it needs to start a centre: the seals of the roster before, and the snapshots they name (section 10.6). A snapshot it is to start from comes with its leaves and with the witness signatures made under the manifest before. So does a last call that the roster before signed, whether it is that snapshot or an ancestor of it. A call that comes without its leaves, or with leaves that do not make its root, settles nothing, and the start is not refused for it. The head it is to go on from comes with the centre's signature.
- **A seal in a `WitnessStart` is opaque to the decoder of the message.** The witness decodes each as a `WitnessSeal`, and sets aside one that fails. One bad seal then stops nobody.
- A witness takes from each snapshot what the rule it is applying needs, and ignores the rest. What a `WitnessStart` should bring is the witness's to check: to a decoder its `seals` and `count` may be zero, and each of the two flags of each of its snapshots may be set or clear.
- A decoder does not compare `n` with the number of leaves beside it. Whoever holds the snapshot does (section 10.5).

#### Manifests and policy tables

```
GovSignatures   = count u8 (1..255) || count * { key_index u8 || signature(29792) }
ManifestMessage = header(6) || Manifest bytes<u32> || GovSignatures
PolicyMessage   = header(6) || PolicyTable bytes<u16> || GovSignatures
```

- `key_index` names a governance key by its place in the manifest that signs: the one before, for a manifest, and the one the table names, for a policy table. The entries are in strictly ascending order of `key_index`. A decoder compares a `key_index` with no count of keys: the manifest it indexes is another one. It takes 255, which names no key of any manifest, as it takes any other value. Whoever checks the signatures finds no key for it.
- A reader counts the signatures that verify, and needs `threshold` of them (section 10.3). One that does not verify is not counted and refuses nothing.

With three governance keys, a threshold of two, four witnesses and two centres, a `Manifest` is 689 bytes and its `ManifestMessage` 60,286.

#### A site's record, registration and answers

```
SignedRecord     = header(6) || SiteRecord bytes<u16> || signature(29792)
                   || count u8 (0..8) || count * OnlineKeyCert(29863)

SiteRegistration = header(6) || purpose u8 (1 or 2) || SignedRecord

SiteAnswer       = header(6) || centre_id u16 || seq u64
                   || present u8 (0 or 1) [ || SignedRecord ]
                   || Proof

WitnessWithdrawal = header(6) || centre_id u16 || Withdrawal(29918)             29,926 bytes
```

- **`SignedRecord`** is a site's record with the identity key's signature and any of its certificates. It is what a site serves at its own address, what a centre serves for it, and what a device takes from anywhere once it has pinned the key (section 10.8). A certificate the record does not list is ignored. The certificates are in any order, and one may be carried twice. A decoder compares neither their number nor their `cert_id` values with the record's list.
- **`SiteRegistration`** is what a site sends a centre. `purpose` 1 registers a name or brings a newer record. `purpose` 2 announces a new identity key for a name the centre holds, and its `SignedRecord` carries no certificates (section 10.7). The count that is zero is the `SignedRecord`'s own. The record inside lists what it lists.
- **`SiteAnswer`** is what a centre or a witness answers when asked for a site. `seq` names the snapshot of `centre_id` that the proof is under. A centre sets `present` and sends the record when the snapshot shows the site. A witness sends the proof alone, with `present` 0 whatever the proof shows. A decoder does not compare `present` with what the proof shows. Whoever reads the answer does: it checks that the answer names the centre it asked and the snapshot it holds, fetching the snapshot again if not, and, of a centre's answer, that the proof shows the key present where `present` is 1 and absent where it is 0 (section 10.4). Of a witness's answer the proof alone says which.
- **A `Withdrawal` goes to a centre as it stands.** To a witness it goes in a `WitnessWithdrawal`, which names the centre whose registry shows the announcement. A witness keeps the `Withdrawal`, and serves it in a `WitnessWithdrawal` to whoever asks what objection it holds for a site (section 10.7).
- A centre does not reply to a `SiteRegistration` or a `Withdrawal` with anything that can be relied on. It says what it accepted in its next snapshot (section 10.2), and the site reads its entry.

From one centre, a snapshot with four witnesses and the answer for one site come to about 210,000 bytes. Six signatures of 29,792 bytes and one certificate are nearly all of it.

#### In the centre channel

An operator's device presents its grant with request type 9 (12.6). The payload is one `OperatorGrant`, and the response payload is empty. A centre that refuses the grant answers status 3. A centre with no layer 5 answers status 6.

The fetch of 12.6 returns a layer 5 structure as its `data` for kinds 2 to 6. None of them needs the channel. Each is signed, or proved against something signed, and a carrier may serve the same bytes to anyone (*Minicrypt over HTTP*).

### 12.12 Not yet specified

- Structures for introducers' certificates and their revocation (section 10.9).
- A way to confirm a revocation or a retirement (section 10.11). Nothing in a `RevokeRequest` can authenticate a reply: `r` is no longer secret once it is sent. So a centre sends none (section 6.5).
- Notices (12.6).
- How the operator of a server carries a component and what goes with it to the server (section 6.10).
- How messages travel over HTTP. That is in a profile of its own, *Minicrypt over HTTP*.
- Final test vectors. The project's `wire_vectors.json` holds every structure and formula of this section as the Python codec writes them, and `trace_vectors.json` holds every value the model derives in layers 1 to 3. Both are provisional.

## 13. Security arguments and bounds

The arguments here are informal. Two invariants are checked by the executable model. Secrecy and authentication of first contact are proved in a symbolic model, under the abstractions listed in 13.6. Layer 5's two invariants are argued, and the model runs the faults that were found against them. Nothing is proved computationally.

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
| A9 | Layer 5: of the witnesses that any one manifest names, fewer than `2q - n` are dishonest, where `n` is their number and `q` the quorum (section 10.6) |
| A10 | Layer 5: fewer than `threshold` of the governance keys of any one manifest are in an attacker's hands, and the first manifest a reader holds is the true one |
| A11 | Every honest party's clock is within 150 seconds of true time: a site's, a device's, a witness's, a centre's, and governance's when it dates the end of a breach. So two honest clocks differ by at most 300 seconds, which is the allowance every comparison of two clocks is given. On the TLS path a centre checks a site's clock against its own. On the relay path nothing checks the clock of an operator's device, or that it says truly when it asked (section 6.10). |

Every derivation, MAC, combiner term and combiner binding keys HMAC with the secret, so A1 is the only assumption the symmetric core makes about HMAC.

### 13.2 Arguments by invariant

**I1, pair secrecy.** `K_c` is a combination of contributions. By the combiner's property (section 13.7) it is unknown to anyone lacking one of them. In hybrid mode `K_0` also combines the key-exchange outputs, so it is unknown to anyone lacking either those or a contribution. Later keys derive one-way from `K_0`. For first contact this is proved symbolically with a perfect combiner, which section 13.7 justifies.

**I2, peer authentication.** The sealed request proves the device holds every contribution. The sealed response proves the site opened every ticket and, in hybrid mode, completed the key exchange. The signature ties the response, the site's share, the hash of the request and the hash of the assurance record to the pinned identity. Sessions prove possession of the pair key in both directions. For first contact the symbolic model proves the device's side of this: it finishes only a pairing the pinned site committed on its own request, with the same key.

**I3, downgrade resistance.** Each endpoint enforces its own policy, and a refresh never lowers a stored one. The profile, mode, centre list, tickets and identity hash are in `ctx_pair`. The claims and the whole effective policy are in `AR`, which the signature and the pair key depend on at first contact and which the site checks before committing a refresh.

**I5, recovery.** Adding a component or refreshing a pairing combines a new secret with the old key, authenticated under the new secret. A passive holder of the old key loses access. Against an active attacker, recovery starts a new account.

**I6, state safety. Checked.** The model records every sealed object in every test, including requests built by an attacker, and across 400 hostile schedules. No key seals two different messages. The combiner asks nothing of its callers (section 5.3), so there is nothing of theirs to check.

**I7, agreement. Checked.** The model explores the advance and refresh rules exhaustively within its bounds. The site's key is always among those the device will try, and the two can always converge.

**I8, assurance soundness.** Contributions are counted by operator (section 9.5). Among any `f+1` operators, at least one is not lying when at most `f` lie, and its value is at least the (f+1)-th largest. This says nothing if more than `f` operators lie, or if the manifest names as two operators what is one.

**I9, identity continuity.** The device checks every first contact against its pin. A refresh needs no signature, because it runs inside a session with the already pinned site. Nothing a centre or a witness publishes moves a pin (section 10.8).

**I10, unlinkability.** The device sends no stable value to a site. `pairing_id` is chosen by the site. `sid` and `sess_id` derive from keys unique to the pairing.

**I11, accountability.** The issue signature covers a commitment to each seed, and the device checks it before the component counts.

**I12, one history.** Under A3, A4, A7, A9 and A10. No two snapshots of a centre under one number are both witnessed.

- **Under one manifest.** An honest witness signs one history for a centre: each snapshot it signs descends from the last (A4 for the chain of hashes, A7 for its memory of the last). Two quorums share `2q - n` witnesses, and A9 makes one of them honest. A manifest gives each witness a key of its own, and A3 keeps a signature its witness's.
- **Across a change of manifest.** A new witness starts a centre only on seals from a quorum of the roster before, and goes on from a head that a quorum of those seals lie under. A snapshot that reached a quorum under the old roster was signed by `q` witnesses. Any quorum of seals holds `2q - n` of them, so one honest witness that signed it. A witness seals only a centre it has started, and names nothing older than the last snapshot it signed. So that seal lies under the head only if the head is that snapshot or descends from it. Whatever the new roster signs descends from the head.
- **Which manifests.** A10 gives every reader and witness one chain of manifests. No manifest drops a centre or does without witnesses once it has them, so no roster starts a known centre from nothing (section 10.10).

**I13, notice.** Under A3, A4, A7, A9, A10 and A11. Every change of identity key in a witnessed history was announced, with its key and its date. Each honest witness that signed it had served that announcement under its own signature for seven days, or was shown a last call that rests on honest witnesses who had. No witnessed snapshot makes a change if `n - q + 1` honest witnesses of the roster that signs it held the owner's objection before each signed past the date.

- **The step.** An honest witness passes a change only if the entry before announced that key and that date, and the witness has counted that announcement for seven days by its own clock or has it settled. While it holds the owner's objection it signs no registry that shows the announcement, and none that shows the announced key in place (section 10.5). Every quorum holds an honest witness.
- **What a count is worth.** A witness counts from a signature of its own, made under the manifest it holds, and serves that registry from that signature on. A new manifest and a catch-up end every count. So seven days counted are seven days in which the owner could read the announcement at that witness, over its signature. By A11 they are seven days of true time, less 300 seconds.
- **What settles.** An announcement is settled for an honest witness in three ways: by its own signature past the date, which it gives only on a complete count and while it holds no objection, and which settles nothing beyond the manifest it was made under; by a last call that a quorum of its roster signed; or by one that a quorum of the roster before signed, on its own history. Take the first last call that reaches a quorum in an unbroken run of snapshots that show one announcement. Nothing had settled it for any honest witness among them but its own signature, so each had counted seven days and held no objection. Every later settlement in that run rests on that call, or on a count.
- **Every step is checked by someone honest.** A witness checks every snapshot it missed, so an announcement that was withdrawn and made again is counted from the second time. A witness that catches up skips steps, on a snapshot that a quorum of its own roster signed: an honest one of them checked those steps, or caught up in its turn on an earlier quorum. A witness that is moved at a start is moved to a registry that a quorum of the roster before stands behind, by seal or by signature, and one of those is honest. So by induction on rosters and on snapshots, every step under a witnessed snapshot was checked by an honest witness, back to the centre's first.
- **An objection.** One honest witness in a quorum is not enough if the owner reached others. An objection that `n - q + 1` honest witnesses hold before each signs past the date is held by an honest witness of every quorum. No last call reaches a quorum, and no change does. With three of four that is two witnesses.
- **Across a change of roster.** Nothing a witness counted or heard is handed over. The new roster compares from a snapshot that a quorum of the old one stands behind. One of the objectors is in that quorum, so that snapshot does not make the change. The new witnesses count from their first signatures, and the owner has those seven days to object to them. Only a last call that a quorum of the old roster signed is taken over, and it rests on witnesses who had counted and held no objection. Signatures on a call that were too few for that settle nothing under the new manifest, however the roster is made smaller.

This is a statement about what witnesses sign. A snapshot signed by the centre alone carries none of it (section 10.3).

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
| A centre was breached | Governance declares a compromise interval. Associations at that centre gain new components. Pairings that counted on it are re-evaluated and refreshed (section 9.5). |
| A centre's snapshot key was taken | A new manifest names a new key, under governance keys (section 10.10) |
| A site's identity key is lost | The replacement of section 10.7, with its seven days. A device that pinned the old key keeps its pin until its owner acts. |
| A site's identity key was stolen | No procedure in this version (section 10.11) |
| A witness is dishonest | A new manifest without it, issued while a quorum of its roster still seals (section 10.6) |
| An introducer was compromised | Revocation with an effective time |
| State was rolled back | The affected keys are treated as compromised |
| A key is recovered from old rows of a database, a log or discarded media | It was stolen. The response is the one for whoever held it. |

### 13.6 What is and is not established

**The executable model establishes**, within its bounds:

- Honest parties agree on keys, records and policies.
- No ordering of loss, delay or replay strands a pairing or a centre channel.
- A site's association survives the faults of section 6.10 that the old rules did not, with the one exception stated there.
- No key seals two different messages, including on an attacker's requests.
- The three schedules that broke the condition of Draft 0.6's combiner record a breach under that function and none under this one.
- In hybrid mode, a single centre that alters first contact cannot make the device finish. That stays true when the key exchange is broken as well and the centre re-seals a response the site signed for a different request.
- In layers 1 to 4, 132 specific bugs are caught if re-introduced, and four more that only the randomized schedules catch. In layer 5, 228 are.
- Each of its refusals but two makes a test fail when it is removed (section 2.5).
- A refresh the device has given up cannot commit, whatever its tickets say and however late it arrives.
- A device stores nothing from an add response whose tag, record or claims are wrong, and a centre listed as compromised near a record counts for nothing in it.
- A site refuses a request whose mode does not match its hybrid input, one whose sealed profile differs from its head, and one under profile T with more than one ticket. It refuses a ticket that names another site, lives any time but 600 seconds, or carries an old policy version. A device refuses the last two as well, and a ticket whose head names a centre or site it did not ask.
- A response that opens and is not as listed completes the exchange and changes nothing else. A device refuses a pairing named zero.
- Two centres of one operator count once, at a device and at a site.
- A chain key or a component secret kept from a breach does not pass as renewed after it: not through a late answer, a held request, or a request built hours after the component came (sections 6.10 and 9.5).

**For layer 5 the executable model establishes**, for the schedules its tests run:

- No witness that is given the leaves signs a tree out of order, a leaf that reads two ways, or a registry that lost a site.
- With three of four witnesses and one of them dishonest, no second history of a centre is witnessed, under one roster or across a change of roster. With two dishonest it is, which is the limit section 10.6 states. A manifest that drops a centre, or does without witnesses it had, is refused.
- No change of identity key is witnessed on a backdated notice, across a gap a witness did not check, after a catch-up, on a count that ran while the witness served nothing, or over an objection that was held when a roster changed.
- One dishonest witness of an old roster does not stop a centre: not by a seal of its own making, and not by reaching new witnesses before the centre does. Nor does a centre that gives way to an objection one snapshot late stop itself.
- An honest centre is not stopped by an owner who objects at the witnesses and not at the centre, by a witness that signs a last call and nothing after, or by witnesses that were away for the week of a wait. Two manifests that follow a last call too closely do stop it, which is the third stall of section 10.6.
- What a witness holds for a centre is bounded, whoever sends it objections.
- A device pins only where every centre, and the site where it can be asked, names one key, and a pin under profile F needs witnessed snapshots from two operators.
- A site gives up an activation only on a snapshot that settles it, and tells its owner in the two cases where the entry is not what it sent.
- Twenty-two rules of layer 5 are kept behind switches. For each, a test shows a fault with the rule off and closed with it on.

The model holds every field of every signed object of 12.10 and of every leaf and proof of 12.11. It does not lay out a seal, a witness signature, a leaf or a proof as bytes: the codecs do. Its header is one byte, and its keys, signatures and `identity_hash` are stand-ins.

**The two codecs establish**, for section 12:

- Every structure can be written and read as the text gives it, and two programs written separately produce the same bytes from the same fields.
- Every stated byte count is right.
- The two refuse the same malformed inputs, over the cases of section 2.7.
- Layers 1 to 3 can be carried end to end in these structures.
- The key and signature sizes of section 5.5 and the share sizes of 5.6 are those of real SLH-DSA, X25519 and ML-KEM-768. The key exchange gives the same outputs as OpenSSL. So do the signatures: for each `sig_alg`, OpenSSL and the Rust core derive the same key pair from a seed and produce the same signature from a key, a message, the context string and given randomness.

- For layer 5: the layouts of 12.10 and 12.11, what each signature covers, and the hashes, roots and paths of the tree. In the shared cases a signature is filler. The Rust core also makes and checks each of the nine signatures once with real SLH-DSA.

**The codecs establish nothing about** the rules of section 10. Neither applies one: each reads and writes what a centre, a witness or a reader would then check. Those rules are applied by the model and by the four programs of section 2.7, each of which was written with the model beside it.

**The symbolic model establishes**, for first contact, for any number of devices, sites, centres and sessions:

| Statement | Holds unless |
| --- | --- |
| The attacker does not learn a pair key | For every centre in the pairing, it has taken that centre, the site's ticket key for that centre, or the device's association with that centre |
| The same, in hybrid mode | It has also broken the key exchange, or taken the site's signing key |
| A device finishes only a pairing that the pinned site committed on that device's own request, with the same key | The site's signing key was taken. Nothing else the attacker holds matters. |
| A device finishes with the effective policy and the claims that the site committed | The site's signing key was taken |
| A device and a site with the same pairing identifier hold the same key | Never fails |
| No two finished pairings share a key | Never fails |
| A site activates a pairing only with a device that finished it | The other party could obtain a valid contribution from every centre in it. A centre can always do that for its own pairing (section 4.2). |

Ten broken variants were also run. Each fails with an attack or a falsified lemma: no hybrid share, no signature check in each mode, no request hash in each mode, no record hash under the signature in each mode, a record without the policy, a ticket not sealed under the site's key, and a root that ignores the second centre. In hybrid mode the two attacks on what the signature covers need the key exchange broken as well. For each of those two, the prover also proves that agreement in that variant needs an unbroken key exchange, which the real design does not need. Two more variants leave `identity_hash` out of the context, and every lemma still holds in them: a device's pin is always right in this model, so it cannot test that binding. No variant is aimed at five of the lemmas: that a device's key is unique, that the key a site holds after a hybrid exchange stays secret, and three helper lemmas.

**The symbolic proofs rest on nine abstractions:**

|  | Abstraction |
| --- | --- |
| 1 | The centre channel is one sealed request and one sealed response under a long-term key. The ratchet, counters and retries of section 6 are absent. |
| 2 | The combiner is treated as a perfect function of all its inputs. Its XOR structure is absent. |
| 3 | One Diffie-Hellman exchange stands for X25519 plus ML-KEM |
| 4 | The site signs with its identity key directly. Online keys and certificates are absent. A device's pin is always the site's own key. |
| 5 | Ticket keys do not change by epoch or generation. Ticket times, the policy version, and a ticket's generation and epochs are absent. |
| 6 | The centre publishes each ticket and gives the device its hash. In the protocol the device carries the ticket. The context names each ticket by its own hash, and the device does not check a ticket's head. |
| 7 | A claim is one opaque value for each ticket, and a policy one for each side. Nothing evaluates assurance or counts operators. |
| 8 | Refresh, advance, the response store and ticket expiry are absent. The first session is one message. |
| 9 | Each profile and mode is a separate theory, so attacks that mix two of them are not covered |

Abstraction 2 hid real faults. The condition of the earlier combiner failed at the site in Draft 0.3 and in three uses in Draft 0.6 (section 2.5), and the symbolic proofs passed regardless, because a perfect combiner has no condition to break. This draft's combiner has none either. Section 13.7 proves that its output is pseudorandom whatever the other inputs and the other calls, which is what the abstraction assumes.

**Neither model establishes:**

- **Secrecy or authentication of layers 1 and 3 against an active attacker.** Activation, the centre channel, sessions, advance and refresh are checked for agreement between honest parties only.
- **That mixing profiles and modes is safe.** The fourth review argues that it is, because the profile, mode, centre list and flags are bound into the context, the request hash and the record. That is an argument.
- **Anything about real signatures or ML-KEM inside the protocol.** One model uses a stand-in and the other an ideal. The Rust core runs both and compares its outputs with OpenSSL's. That shows the primitives are computed as their standards give them, and nothing about the protocol that uses them.
- **Crashes inside a transaction, or rollback.** A7 is assumed, for a witness as for everyone else: one that forgets what it signed signs a second history (section 10.11).
- **Layer 5 beyond its tests.** Nothing explores its states as the explorer does for layers 1 to 3, and no proof covers it. Four readings in turn broke its hand-over, and it was built again after the second (section 2.1). The four rules that came of the last reading have been read by nobody but their author.
- **The old device's side of a move is not in the model.** Which centres a payload names, the limit of four and the ten minutes (section 6.7) are tested in the device's implementation alone. The model has the centre's side.
- **Four duties of layer 5 that no test exercises.** That a centre publishes each hour, that a site reads its entry in every snapshot, that a witness stores a decision before its signature leaves it, and what admitting a second centre requires (section 10.10). Nothing in the model fails when one is neglected.
- **Two parts of A11 that no test exercises.** The model gives every witness one clock, so nothing in it fails when two honest witnesses' clocks differ. And a site takes an operator's device at its word for when a component was asked for.
- **That a third implementer would read section 12 the same way.** The two codecs that agree had the same kind of author.
- **That the four programs agree with one another beyond one run.** Each was compared with the model. Their readers of layer 5 were not compared with one another, and together the programs have run one flow on one machine (section 2.7).
- **Anything computational.** A symbolic proof treats each primitive as perfect.

**The proof of section 13.7 establishes** the property of one call to the combiner, from A1 and A4. It does not chain the derivations before and after a call into one statement about a whole layer. Each such step replaces one derived key by a random one in the usual way, and none is written out.

**Also not established:**

- That centres which appear independent are.
- That a centre's activation service says truthfully what it accepted (section 6.10).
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
| 1 | **Layer 5 has one model and no proof.** Three reviews each found ways to break it with every witness honest, and each repair was tested against the fault it answers. Nothing explores its states, and the five rules of the last round have had no reader but their author. | The change of witnesses (section 10.6) is the most intricate procedure in the draft. Profile F rests on it. |
| 2 | **The combiner's proof covers one call.** Section 13.7 proves the property of the function. The steps that chain derivations before and after a call into one statement about a layer are the usual ones and are not written out. | Layers 1 and 3 have no analysis against an active attacker either (issue 4). A written composition would cover both. |
| 3 | **Section 12 has two implementations, by one kind of author.** They agree byte for byte (section 2.7). | A third implementation by someone else is the test that remains. A site's rules, and every rule this draft adds, have one implementation only, the model. |
| 4 | **The symbolic analysis covers first contact only**, with each profile and mode on its own. | Layers 1 and 3 have no analysis against an active attacker. Attacks that mix profiles or modes are argued against, not excluded. |
| 5 | **Introducers are not in layer 5** (section 10.9). Their certificates, quotas and revocations have no format. | The check a centre makes in section 6.3 has nothing to read. Components from introducers cannot be deployed until it has. |
| 6 | **A stolen identity key has no procedure** (section 10.11). The replacement of section 10.7 is for a key that is lost, and a thief who holds the key withdraws every replacement. | A site whose identity key is stolen can only ask each device's owner to pin a new one. |
| 7 | **A change of witnesses can stall a centre** (sections 10.6 and 10.11): a roster that will not seal, a manifest issued before the roster has started, a change of key that falls due across the hand-over. | Each stops a centre and none forks it. Governance has to time a change of witnesses, and nothing restarts a centre that was stalled. |
| 8 | **How a name is validated is stated in outline** (section 10.11), and no method survives a declared break (section 11.3). | A centre's word that a name answers for a key is where a pin starts. |
| 9 | **A holder of the current pair key can strand a pairing.** They can forge acceptance under the next key, so the device advances and the site does not. | It is denial of service by someone who can already read the traffic. Recovery is a new first contact. It is documented, not fixed. |
| 10 | **TLS 1.3 external PSK support is narrow.** Of the stacks checked in November 2026, OpenSSL supports both modes and BoringSSL hybrid mode only. Apple's Network framework, Go, rustls, Erlang's `ssl` and Android's platform stack have no working path. | On those platforms the TLS adapter needs a bundled TLS library. Sealed sessions work everywhere and are the fallback. |
| 11 | **Cost of hash-based signatures.** A first-contact response carries one signature. On one core of an Apple M1 Max and of an AMD Ryzen 9 9950X, signing takes 95 and 120 ms with `sig_alg` 2, and 4.6 and 5.9 ms with `sig_alg` 3. Verifying takes under half a millisecond with either. Before a pin, a device fetches about 210,000 bytes from each centre, nearly all of it signatures (section 12.11). Nothing is measured on a phone. | A site signing with `sig_alg` 2 serves 8 to 10 first contacts for each core each second, which is why online keys default to `sig_alg` 3 (section 5.5). An introducer signs on a phone, and that time is unknown. |
| 12 | **Crashes and rollback.** A7 is assumed. A device restored from an old snapshot reuses chain state. A witness restored from one signs a second history. | Platform storage guarantees need checking on iOS and Android, for the server's database, and for a witness. |
| 13 | **A site states for itself whether a component was entered at a console.** | A site's level 2 or 3 rests on its own word about this (section 9.3). |
| 14 | **Clocks.** A site whose clock is slow refuses tickets for the new epoch for as long as it is slow. On the relay path nothing checks the clock of whoever asks for a component (A11). | The first is availability only. The second bears on giving up an activation and on judging a key after a breach (sections 6.10 and 9.5). |
| 15 | **Suite migration.** There is one suite. Nothing says how a pairing moves to a second one. | Needed before any primitive is retired. The header carries a suite number so that it can be added. |
| 16 | **Metadata.** A centre learns which sites a device asks about, and when. | Out of scope for this draft and stated as such in section 4. |
| 17 | **Independence of centres and of witnesses** is a governance fact. The manifest states who operates each, and the protocol cannot check it. | I8 and A9 are only as strong as that fact. |
| 18 | **Numbers chosen by judgement:** one hour for epochs, advance and snapshots, 900 seconds of overlap, 300 seconds of clock difference, 1,200 seconds either side of a record for a breach, one hour for an unused site component, 600 seconds for an unused network component, 90 days for online keys, seven days of notice, 24 hours for a snapshot, the quota sizes. | None has been tested against real use. |
| 19 | **Some outcomes cannot be confirmed.** A retirement whose response is lost for 24 hours, a revocation, and a pairing the site has deleted (sections 6.8 and 8.5). | Each is stated, and each leaves the owner to decide. An entry in a snapshot could settle the first two (section 10.11). |
| 20 | **An owner has no stated time in which to object** to an announced replacement, and witnesses of one roster do not pass an objection to each other (section 10.11). | The seven days are the owner's only if the owner reads its entries, at the centre and at each witness. |
| 21 | **A device told "not served" has no signal that the centre now serves the request** (section 6.8). It may forget what it was told when it takes a new manifest. | A manifest could say what each centre serves. |

Closed since Draft 0.7:

- **Layer 5 is designed, modelled and laid out** (sections 10, 12.10 and 12.11). This was issue 1. What is left of it is issues 1, 5, 6, 7 and 8 above.
- **A site can give up an activation**, on its own entry in a snapshot (section 6.10). This was issue 5.
- **A device with an old copy of a site's policy** learns so from the ticket response, which names the version of the site's record, and fetches the record (sections 7.3 and 10.8). This was issue 6.
- **A compromise interval no longer ends on the centre's word.** Each endpoint judges its own leg by when its key was renewed (section 9.5). This was issue 18.
- An operator is authorised by a grant under the site's identity key (sections 6.10 and 10.8).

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
- [ ] A response that opens and is not as listed completes the exchange, and nothing else of it is applied.
- [ ] A device sends a centre no further request of a type that centre answered with status 6.
- [ ] A waiting request is resent as it was built. A device refuses to send it under other terms.
- [ ] A device computes what its own component records support, and takes no level from a centre's word.
- [ ] A revoke request is never answered.

**Site key components**

- [ ] The centre issues one component at a time for a site, and none while a change of generation is scheduled.
- [ ] A component request over TLS is dated, signed under its own label and accepted once. A repeat gets the same reply only over the same key exchange.
- [ ] An unused component expires after an hour, and the check runs wherever the component is looked at. The stored reply is deleted when the component is used, voided or expired.
- [ ] The centre checks an activation request in the fixed order: tag, observed values, epoch, proof of the chain key. A refusal for the epoch is not a counted failure.
- [ ] The site keeps and resends every activation request it has sent, and builds a new one only in a later epoch.
- [ ] The centre keeps its latest activation response until the site activates a later component.
- [ ] Each side deletes `m` and `sk` once it has computed the new chain key, and not before.
- [ ] A ticket naming an unexpected generation or epoch is refused silently and changes nothing.
- [ ] A site notes when each component was asked for, and builds an activation request only in that epoch or the next: two requests at most.
- [ ] A site refuses an activation response whose `E_eff` does not follow from its request, or whose `g` is not 1 for a first component and one more than its own for a later one.
- [ ] A site gives up an activation only on its own entry in a snapshot dated more than 3,900 seconds after the component came, and never on silence.
- [ ] A centre relays a component only to an account that holds a grant, and checks the grant again at each request.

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
- [ ] Contributions are counted and scored by operator, from the manifest held. Centres with no operator known count as one.
- [ ] The device stops and fetches the site's record when a ticket response names a later version than it holds.
- [ ] Each end checks `E_eff` against what it holds: the device from the ticket response, the site from its own state. The site writes its own `E_eff` into the record.
- [ ] The site issues no zero `pairing_id`, and the device refuses one.
- [ ] A centre counts for nothing in a record if a breach of it comes within 1,200 seconds of `established_at`.
- [ ] A leg that a breach touches is refused when a ticket is admitted and counts for nothing in a stored record. A breach that has ended touches a leg until the site's key there is renewed (section 9.5).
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

**Layer 5**

- [ ] A reader accepts only the next manifest, and a policy table only under the manifest it holds. It drops every snapshot when it takes a manifest, and keeps the highest number seen from each centre.
- [ ] A reader counts a witness's signature only under its own manifest, and acts on no snapshot more than 24 hours old.
- [ ] A reader refuses a leaf that is not in its layout, in a proof as in a list, and checks that the two leaves of a proof of absence are neighbours either side of the key.
- [ ] A witness is given every leaf, and checks order, count, layout and root before it signs.
- [ ] A witness checks every snapshot it missed, each against the one before, and signs none of them.
- [ ] A witness counts an announcement by its key and its date, on its own clock, from when it took the registry that shows it. A catch-up starts every count again.
- [ ] A witness files an objection under the key that signed it, and gives it force only against an entry that shows that key.
- [ ] A witness that takes a new manifest seals each centre it has started, and signs nothing more under the old one.
- [ ] A new witness starts a centre only on a quorum of seals on one history. It counts a seal once, sets aside one it cannot read, and takes its starting registry and each notice on `2q - n` witnesses' word.
- [ ] A witness stores each decision before its signature leaves it.
- [ ] A device fixes the profile before it reads an answer, pins only where every centre and the site agree on one key, and is moved by nothing a centre publishes afterwards.
- [ ] A device takes a record after the pin only if the pinned key signed it and it is newer. Two records under one number are both refused.
- [ ] A holder of a record refuses an online key whose certificate the record does not list.
- [ ] A centre validates a new name against its key, registers none while a break is declared, and replaces an identity key only through an announcement.
- [ ] A centre drops an announcement only on a withdrawal that names it.

**Parsing**

- [ ] Reject trailing bytes, unknown types, non-zero reserved fields and out-of-range values.
- [ ] Apply every rule of 12.1 in the decoder: values, fields that go together, exact lengths. Decode a structure inside another by its own rules.
- [ ] Accept and keep any key-exchange identifier from 0 to 15 in a record or a claim. Give it no credit until policy trusts it.
- [ ] Use the head as associated data, without the length prefix that follows it.
- [ ] Pad every centre-channel body. Check that padding is all zero and shorter than 256 bytes.
- [ ] Verify the check bytes of a QR payload. Refuse text that is not unpadded base64url of a whole payload.
- [ ] Change no state on `Refused`.
- [ ] Encode by writing and then reading back, so that nothing is sent that a receiver would refuse.
- [ ] Authenticate every header field that selects a key.

### 14.3 What would change this draft

- A fault in the change of witnesses, or in the counting of notice, that the tests of layer 5 do not reach.
- A design for introducers that needs something from layers 1 to 5 they do not provide.
- A flaw in the proof of section 13.7.
- An encoder or decoder that cannot implement section 12 as written.
- A symbolic analysis of layers 1 and 3, or of mixed profiles, that finds an attack.
- Measurements showing hash-based signing is too slow where it is needed.
- Evidence that the one-hour windows are wrong in either direction.
