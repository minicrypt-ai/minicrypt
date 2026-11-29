# minicrypt-device

The device side of Minicrypt, Draft 0.8, layers 1 to 5: the state machine a phone app or a command-line client runs, and what a device reads of layer 5. It is built on `minicrypt-core` (`../core`), which has the primitives, the derivations and the wire format. Nothing of those is written again here.

| Part | Where | What |
| --- | --- | --- |
| State machine | `src/layer1.rs`, `layer2.rs`, `layer3.rs`, `state.rs`, `policy.rs` | `Device`: no sockets, no clock, no randomness. One value that serialises to bytes. |
| Reader of layer 5 | `src/layer5.rs` | `Reader`: what a device accepts of manifests, policy tables, snapshots, proofs, records and certificates (10.3, 10.4, 10.8), and what it then holds. No sockets, no clock, no randomness. It serialises to bytes. |
| Facade | `src/facade.rs` | `Engine`: the device, its reader, the addresses it talks to, and the order of the messages of each flow. Plain Rust, for a UniFFI wrapper to sit on. |
| TLS of the client | `src/tls.rs` | What `mc` offers on a connection, and what it records of the one it got. Feature `cli`. |
| Client | `src/bin/mc.rs` | `mc`: the engine over HTTP, as "Minicrypt over HTTP", Draft 0.2, has it. It reads layer 5 with `GET`, pins a site, pairs, refreshes, and opens a link that names a centre over TLS. |
| Harness | `src/bin/harness.rs` | One command a line around `Device` and `Reader`, for the model driver. It prints keys. Tests only. |
| Model driver | `model_driver/drive.py`, `l5wire.py` | Runs the Rust device and its reader beside the Python model, message by message. `l5wire.py` writes the model's layer 5 in section 12, with real signatures. |
| Model shim | `model_driver/shim.py` | Runs `mc` over HTTP against the Python model. |
| Mutation pass | `mutation_check.py`, `model_driver/teeth.py` | Removes or weakens one check at a time and confirms that a test fails, and that the model driver does. |

## Running it

```
cargo test --features cli,inspect                      # 247 tests
cargo clippy --all-targets --features cli,inspect
cargo build --features cli,inspect --bins              # mc and mc-harness
PYTHONDONTWRITEBYTECODE=1 python3 model_driver/drive.py
PYTHONDONTWRITEBYTECODE=1 python3 model_driver/shim.py
PYTHONDONTWRITEBYTECODE=1 python3 model_driver/teeth.py   # the driver against 87 mutants
python3 mutation_check.py --jobs 2 --threads 4         # 659 mutations, two at a time
```

The three Python programs of `model_driver/` read the model at commit `b23d1e9` out of git (`--model DIR` takes it from a directory instead). They need the `cryptography` package, which the model itself uses, and an `openssl` with ML-KEM and SLH-DSA on the path, which is 3.5 or later (`OPENSSL=` names another). `shim.py` also makes a certificate with it, for the one centre it puts behind TLS. `target/` stays inside this directory.

A signature of layer 5 is SLH-DSA-SHA2-256s, 29,792 bytes, and slow to make. Signing is deterministic, so the tests and the Python programs keep each signature they make and make it once: the tests in `target/l5-signatures`, the Python programs in the system's temporary directory, and both where `MC_SIG_CACHE` names a directory. The tests verify a signature read from there before they use it.

## The state machine

Every operation that changes the device returns `Write { state, out }`: the new state in bytes, and what to send. The caller stores `state` before it sends `out`. Each operation works on a copy and swaps it in at the end, so one that refuses leaves the device as it was. `Refused` has one variant for each check.

| Scope | Operations |
| --- | --- |
| Association with a centre (6.4, 6.6) | `activate_begin`, `activate_begin_from`, `activate_finish`, `activate_abandon`, `ping_begin`, `add_component_begin`, `account_in_doubt` |
| The centre channel (6.8) | `exchange_finish`, `outstanding`, `not_served`, `forget_not_served` |
| The revocation secret (6.5) | `rotate_begin`, `revocation_secret`, `revocation_secret_shown`, `revocation_in_doubt` |
| An account that was replaced (6.6) | `revoke_requests`, `revoke_sent` |
| Retiring an account (6.8) | `retire_begin`, `retiring` |
| Moving to a new device (6.7) | `transfer_begin`, `transfer_payload`, `transfer_expire`, and `activate_begin_from` on the new device |
| What the device's records support (9.3) | `supported`, `set_verified` |
| Tickets (7.3) | `ticket_begin`, and the grant that `exchange_finish` returns |
| First contact (7.5), profiles T and F, both modes | `untouched`, `first_contact_begin`, `first_contact_finish`, `first_contact_abandon` |
| Sessions, advance, refresh (8.2 to 8.5) | `candidates`, `session_open`, `session_accept`, `advance_record`, `refresh_begin`, `refresh_record`, `record_open` |
| The key of a WireGuard peer (8.6) | `wg_psk` |
| Assurance (9.5) | `assurance`, `set_policy`, `set_policy_table`, `set_operators` |

What Draft 0.8 added to a device in these layers, and where it is:

- **A response that opens completes the exchange** (6.8). One that is not what its row of 12.6 lists comes back with status 255 (`NOT_AS_LISTED`) and applies nothing: not the claim, not an added component, not a new revocation secret.
- **Status 6, not served** (6.8). The type is remembered for that centre, and a second request of it is refused before it is built (`Refused::NotServed`).
- **Rotate, retire, transfer** (6.5, 6.8, 6.7). A stored retire request closes the account to the device: nothing more is built on it (`Refused::Retired`), and any response that opens deletes it. A transfer payload carries what the old device's records support, and the new device keeps it beside the component.
- **A rotate whose response is not as listed** (6.5) leaves the old secret, and the centre may hold the new commitment. The account says so (`revocation_in_doubt`) until a rotate succeeds, and the engine and `mc status` pass it on to the owner.
- **A transfer payload names the centres that have accepted** (6.7, step 3). A centre has accepted when it answered the transfer request with status 0, and the device stores the `t` it accepted. `transfer_payload` takes the `enrol_id` and the time. A centre that has not answered, or refused, is left out, and so is an account that is being retired or has closed. With none there is no payload. A centre that answers status 4 to a second request under an `enrol_id` it holds (step 2) keeps what it held, and so does the device.
- **An add whose response is not as listed** (6.6) leaves the account in doubt: the centre may have mixed the seed in, and then no later request opens there. The account says so (`account_in_doubt`) until a response opens. While it does, `activate_begin` takes a new component for that centre, and the account it makes takes the old one's place.
- **The old account is then closed with a revoke request** (6.6, 6.5). When the new account is made, the device keeps the old `account_id` and its revocation secret, and nothing else of the old account. `revoke_requests` hands the caller a `RevokeRequest` for each, once the new account has completed its first exchange, and `revoke_sent` drops one that the caller has sent. Both are stored, so a restart loses neither.
- **The device keeps the revocation secret** (6.5), since that request carries it. `revocation_secret` gives it once, for the app to show, and `revocation_secret_shown` records that it was. A rotate answered as listed gives a new one to show.
- **A transfer names at most four centres** (6.7). A centre is named from the moment it is asked. `transfer_begin` refuses a fifth under one `enrol_id`, and a centre that refused the transfer no longer counts.
- **A payload is shown for 10 minutes** (6.7), counted from the first request under its `enrol_id`. The state machine has no clock: `transfer_begin`, `transfer_payload` and `transfer_expire` take the time. After 600 seconds `transfer_payload` refuses, and `transfer_expire` deletes each `t`. A centre that accepts after that is not named, and its `t` is not kept. A request under the same `enrol_id` after the end begins another transfer.
- **The device's own records** (9.3) decide what `device_claim` it accepts. It takes nothing from the claim a centre last sent.
- **Five checks of a ticket response** (7.3) and **six checks before a request is built** (7.5), in the order of the text: `ProfileFloor`, `TicketCount`, the ticket checks, `BreachedLeg`, `Assurance`, `CentreNotInUse`.
- **A centre must be in use** (7.5, check 6): "Every ticket is from a centre that is active in the manifest the device holds, and that the device has not stopped using (section 10.3). It asks no other centre for a ticket." `ticket_begin` refuses to ask such a centre, and a request with a ticket of one is not built. A centre the reader stopped using is not active in what the reader gives the state machine. A device that holds no manifest asks no centre (finding 48).
- **A declared break** (11.1, 11.3, 12.10). A policy table that sets bit 0 of its `flags` declares one. `PolicyTable::trusted` is then empty, whatever `kex_trusted` says, so hybrid inputs and network components count for nothing in every assurance record at once. A new pairing in hybrid mode is not built (`Refused::DeclaredBreak`). One in symmetric-only mode is, and so is a refresh, which has no hybrid input. The flag is stored with the table.
- **The key of a WireGuard peer** (8.6): `Derive(PK_i, "MC1 wg psk", 32)` of the generation the device is at, the core's `kdf::wg_psk`. "The keys of this section are given for an active pairing only", and `wg_psk` refuses for one that is not.
- **Contributions are counted and scored by operator** (7.1, 9.5). Centres with no operator known count as one.
- **A breach touches a leg** by the arithmetic of 9.5, with `E_eff` from the centre's ticket response written into the record (9.4).
- **A waiting request keeps its terms** (7.7). Asked again under the same terms, the device returns the stored request. Under others it refuses (`Refused::Terms`).
- **One pairing for each site** (3.2). A new one replaces the old when it completes, and the old key is erased.

### What the state machine takes from layer 5

`Device` fetches nothing and verifies no signature of layer 5. Each thing below is an input. The reader of this crate (`src/layer5.rs`, below) verifies them, and the engine passes them on: after every call into the reader it gives the state machine the operators and the table the reader then holds (`Engine::apply`), a refused call included, since a refusal can stop a centre. A caller that has no reader, as the tests of the state machine alone have none, sets the same inputs itself.

| Input | Section | Where it goes | From the reader |
| --- | --- | --- | --- |
| The hash of the site's identity key, as pinned | 10.8 | `SiteInput.identity_hash` | `Reader::site_input` |
| The site's policy, from its record, and the version of that record | 7.1, 10.8 | `SiteInput.policy` and `record_version` | `Reader::site_input`, of the record held when the request is built |
| The site's online keys, each certificate verified under the pin | 7.2, 10.8 | `first_contact_finish` | `Reader::online_keys`, in date at the time given |
| Who runs each centre, and which centres are in use | 7.1, 7.5, 9.5, 10.3, and 7.3 of the HTTP profile | `set_operators` | `Reader::operators`: the manifest held, with each centre the reader stopped using as not active |
| The policy table: its version, the trusted key exchanges, whether it declares a break, each breach with its start and end | 9.5, 11.1 | `set_policy_table` | `Reader::table`. With no table taken it is number 0, which trusts identifier 1 alone (10.3) |
| Whether the introducer of a component has been checked | 6.3 | `set_verified`, `EnrolOptions.introducer_checked`, `set_introducer_checked` | Not the reader's: introducers have no formats (10.9) |
| A network component: the `ComponentReply` the caller fetched over its own TLS connection, and the key exchange of that connection | 6.2 | `activate_begin` with a network `Observed`, `enrol_network_begin` | Not the reader's |
| When what a centre does not serve is forgotten: a new manifest, or an update | 6.8 | `forget_not_served` | Not the reader's |

`assurance` evaluates a pairing against the table and the operators held when it is called, so a new table or a new manifest re-evaluates every pairing at once (9.5, 10.8).

## The reader of layer 5

`layer5::Reader` is a reader of 10.3 that is a device. It was written from sections 10.3, 10.4, 10.8, 10.10, 12.10 and 12.11 of the specification and section 7 of the HTTP profile, and not from the readers of the other crates. The structures, the tree and the message each signature covers are the core's (`minicrypt_core::layer5`). The caller fetches bytes and passes them in with the time. Every signature is checked in the reader, with the keys of the manifest held or of a pinned site.

```
Reader::new(manifest) | Reader::with_hash(manifest, hash) -> Result<Reader, Refused>
reader.accept_manifest(ManifestMessage) -> Result<u32, Refused>          // the version taken
reader.accept_policy(PolicyMessage) -> Result<u32, Refused>
reader.accept_snapshot(SnapshotMessage, now, need_witnesses) -> Result<Accepted, Refused>   // centre_id, seq, time, witnessed
reader.usable(centre_id, now) -> Result<Accepted, Refused>               // the snapshot held, if it may be acted on
reader.read_answer(centre_id, site_id, SiteAnswer, now) -> Result<Answer, Refused>
reader.pin(site_id, profile, answers: [(centre_id, SiteAnswer)], own: Option<SignedRecord>, now) -> Result<PinReport, Refused>
reader.update(SignedRecord) -> Result<u32, Refused>                      // a newer record of a pinned site
reader.certificate(site_id, OnlineKeyCert) -> Result<cert_id, Refused>   // kept, if the record lists it
reader.online_key(site_id, OnlineKeyCert, now) | reader.online_keys(site_id, now)
reader.operators() | table() | site_input(site_id) | pin_allows(site_id, profile)
reader.alarms() | take_alarms() | two_histories(centre_id) | stopped()
reader.to_bytes() | Reader::from_bytes(bytes)
```

A refusal is `Refused::Layer5(Check)`, with one `Check` for each rule. A call that refuses changes nothing, with the exception 10.3 makes: proof that a centre keeps two histories, or that governance or a site's identity key signed twice, is kept, and the owner is told, though the object that showed it is refused. Those are the `Alarm`s: `TwoHistories`, `TwoManifests`, `TwoTables`, `TwoRecords`, `AnotherKey`. Each is kept once until the caller takes it.

| Rule | Checks, in the order the reader makes them |
| --- | --- |
| The manifest a reader begins with (10.3) | It is the one pinned, where a hash is given: `ManifestPinned`. It decodes. It is numbered 1 and names none before it, or is numbered higher and names one: `ManifestBegin`. A manifest numbered 0 is not begun from |
| The next manifest (10.3, 10.10) | Two under one number, signed under the manifest before: `Alarm::TwoManifests`. Then `ManifestNumber`, `ManifestPrev`, `ManifestDate`, `ManifestSignatures` (a threshold of the keys of the one held), `ManifestCentres` and `ManifestWitnesses` (10.10: no centre leaves a manifest, and a roster is not emptied). The reader then drops every snapshot it holds, and keeps for each centre the newest it accepted |
| A policy table (10.3) | `TableManifest`, `TableSignatures`, two under one number: `Alarm::TwoTables`, `TableNumber`, `TableDate`. Number 0 is not above the 0 a reader with no table holds |
| A snapshot (10.3, rules 1 to 6) | `CentreNotActive`, `CentreStopped`, `ManifestBehind`, `SnapshotSignature`, two histories (`Alarm::TwoHistories`, and the centre is stopped), `SnapshotManifest`, `SnapshotAhead`, `SnapshotOld`, `SnapshotNumber`, `SnapshotTime`, `TableBehind`, `SnapshotTable`, and `NotWitnessed` where the caller asked for witnesses |
| Witnessed (10.3, 10.6) | A quorum of the witnesses of the manifest held, each signature over the snapshot under the hash of that manifest. Under a manifest with no witnesses nothing is witnessed. A snapshot shown again with fewer signatures is held as not witnessed: the MAY of 10.3 is not taken |
| Acting on a snapshot (10.3) | `NoSnapshot`: none taken under the manifest held. `SnapshotOld`: more than 24 hours old at the time given |
| A proof (10.4, 12.11) | `Leaf` (a leaf that reads one way only, of a registry this version defines, of the length its registry has), `Path`, `ProofKey` (one leaf: the key asked), `Neighbours`, `Between` (two leaves: consecutive, and the key strictly between) |
| A `SiteAnswer` (12.11) | `AnswerCentre`, `AnswerSnapshot`, then the proof, then `AnswerPresent` |
| The pin (10.8, 7.2) | The profile is fixed first. A second pin: `Pinned`, unless it moves T to F. `PinCentres` (an answer from each centre, none twice). For each centre the snapshot to act on, then under F `PinOperators` and `PinWitnessed`. Then rules 1 to 6 on each answer: `EntryAbsent`, `EntrySuspended`, `RecordSite`, `RecordSignature`, `EntryIdentity`, `CentresDisagree`, `RecordStale`, and `TwoRecords`. Then the site's own record, if one was fetched: `RecordSite`, `RecordSignature`, `SiteDisagrees`, `TwoRecords`. A second pin to another key: `PinnedKey` and `Alarm::AnotherKey` |
| After the pin (10.8) | `NotPinned`, `RecordIdentity`, `RecordSignature`, `TwoRecords` (and the alarm), `RecordNotNewer`. A certificate the new record no longer lists is dropped |
| An online key (10.8) | `CertListed`, `CertSite`, `CertSignature`, `CertSpan` (a later end, at most 90 days on), and at the time given `CertEarly`, `CertExpired` |

- **What the pin reports** (10.8): `PinReport { profile, centres, site_asked, witnessed }`. The record kept is the one with the highest version among the centres' and the site's own.
- **Under a declared break** the site's own answer is still compared, and a site that names another key is refused, but `site_asked` is false: "First pinning of a site identity on the strength of a TLS check is suspended" (11.3, finding 50).
- **A first contact under F needs a pin under F** (10.8): `pin_allows`. The engine asks it for a refresh under F too (finding 52).
- **Two histories** (10.3). The second snapshot is held to the three things 10.3 names, and the reader keeps both with their signatures (`two_histories`). The centre stays stopped under every later manifest, and through the stored form.
- **The stored form** begins `MCL5` and a version. It holds the manifest the reader began with by its hash, the manifest held and the one before it, the table, for each centre the newest snapshot accepted, whether it is held and witnessed, and the two snapshots of a centre that was stopped, each pin with its report, record and certificates, and the alarms not yet taken. `from_bytes` checks its structure and verifies no signature again: the file is the device's own, beside its keys.
- **Not in the reader:** operators' grants, which a centre checks and a device only carries, and introducers, which have no formats (10.9). Nor the witnesses' own URLs: the reader counts whatever witness signatures a `SnapshotMessage` carries, and `mc` asks the centres only.

## What is tested

**Against a fixture** (`tests/common/mod.rs`, and `tests/common/layer5.rs` for layer 5): an honest centre and site that speak section 12, and a governance, centres with their trees, witnesses and a site with its identity key, all built on the core. 247 tests in all.

- `tests/flows.rs`, 29 tests: each flow to its end, with lost responses and retries, and a restart from the stored bytes at every stage.
- `tests/refusals.rs`, 105 tests: for every check the device makes, a test in which that check is what refuses, and in which the stored state is unchanged afterwards. The rules of Draft 0.8 each have theirs: a response not as listed for each request type, not served, rotate and the doubt it can leave, an add and the doubt it can leave with the enrolment that replaces the account and the revoke request that follows, retire, the transfer, the centres its payload names, the four it may name, its ten minutes and its source, the records' level and key exchanges, which centres the manifest held has as active, each ticket check, the order of the checks of 7.5, operators, each boundary of the breach arithmetic, the terms of a waiting request. Also truncation and byte changes of the stored state, and noise in place of every reply.
- `tests/facade.rs`, 65 tests, and 3 unit tests in `src/facade.rs`: each flow of the engine with every single loss and a restart at every step, and each thing the engine itself refuses. Among them: every repeat is bounded, at each step of a pairing and against three kinds of unusable answer; a site that does not advance is paired all the same and asked once a session; a centre whose tickets are expired when they arrive is given up; a centre under a breach, one that serves no tickets and one that refuses a ticket are each left out, and too few left is no pairing; the default profile is the one worked out when the pairing started, whatever the manifest says later; a link that names a centre and each thing its reader refuses; the three guards a link is opened under, each made again when the enrolment begins; the same under the development setting; the revoke request of a replaced account, which only an empty answer ends; the table of key exchanges of a TLS connection, at every one of the 65536 code points. With layer 5: the engine's reader, and that the state machine is given what it holds after every call, a refused one included; a pairing with a pinned site, whose identity, policy and online keys are the reader's when the request is built; a centre that is not in use is not asked, and the pairing says so; a first contact and a refresh under F on a pin under T; no hybrid pairing while a break is declared; a refresh to its end, with every single loss and a restart at every step, at generation 0 and later, one the site does not commit and the advance that gives it up, a second while one is pending; the data that comes with a state record; the key of a WireGuard peer; the key exchange an enrolment reports.
- `tests/layer5.rs`, 39 tests: for every rule of 10.3, 10.4 and 10.8 a test in which that rule is what refuses, with the boundary of each number. Where a reader begins: a first manifest that names another, a later one that names none, and one numbered 0. The numbers: 24 hours, 300 seconds, 90 days, a quorum and one fewer, a threshold and one fewer. Both proofs of two histories and what the second snapshot is held to. Both shapes of a proof, a leaf that reads two ways, and a path that makes another root. The six rules before the pin, each with one answer changed. A pin read under what is held at the moment of the pin: a clock moved past 24 hours, and a manifest taken since the snapshots were. The second pin, the site's own answer under a declared break, records and certificates after the pin, and the stored form with every cut and every byte changed.
- `tests/tls.rs`, 5 tests, with the feature `cli`: below, under the client.
- `tests/model_trace.rs`, 1 test, below.

**Against the model.** The model does not speak section 12. Its messages have a one-byte type, eight-byte claims, no length prefixes and no padding. Its hybrid exchange is X25519 alone, and its signature is a MAC. Every key that covers a transcript therefore differs between the model's bytes and the wire's, and a model message cannot be handed to this device. So `drive.py` compares the two as state machines, not as byte strings:

1. The model's `Device`, `Centre` and `Site` run unchanged, with every rule on: `mc.RULES` is `mc.AGREED`, and each run checks that it is. The Rust device runs beside them, with `drive.py` standing where the centre and the site stand.
2. The model's device builds its message. The random bytes it draws are caught and given to the Rust device, which builds the wire message.
3. The wire message is decoded with `model/wire.py`, a codec written from the text of the draft and apart from the core. Its sealed parts are opened and its tags checked with keys `drive.py` derives through the formulas of `wire.py`. Every field is compared with the model's message.
4. The model's centre or site handles the model's message. Its reply is translated field by field into section 12, and sealed, tagged or signed under the wire keys.
5. Both devices read their reply. What each holds is compared: counters, generations, whether a request is outstanding or a refresh pending, the policy, the mode, the assurance records, the level of each pairing, what each device's records support, the revocation secret, the types not served, the model's `in_sync`. Where both refuse to build a request, the reasons are compared: each reason of the model stands for one or more checks of 7.3 and 7.5, and the Rust device must name one of them. The Rust device's chain keys, pair keys and session keys are compared with keys `drive.py` derived on its own.

A message is lost in both worlds or in neither. In these fourteen flows layer 5 is an input in both: who runs each centre, the breaches and the version of the site's record are set to the same values in the model's device and site and in the Rust device.

The flows, 14: 6 whole runs (1, 2 and 3 centres, each symmetric-only and hybrid); a refresh the site refuses; requests both devices refuse to build, with a lying centre for each ticket check, one that fails two checks at once, two tickets under profile T, and the same on a device that demands profile F; a rotation, a request not served, responses not as listed, an account replaced and its revoke request, and a retirement; a transfer to a second Rust device, with a second request under the same `enrol_id` and the end of its ten minutes; a network component, and a claim at level 1 on records at level 2; centres counted and scored by operator; breaches at six boundaries, at build time and at scoring; a waiting request and its terms. In these: 485 device messages compared, 381 replies read, 423 comparisons of state, 9257 single comparisons.

**The reader against the model's.** Eleven more flows run `layer5::Reader` beside `l5.Reader` and `l5.DeviceView` of the model. The model's governance, publishers and witnesses run unchanged (`l5.Governance`, `l5.Publisher`, `l5.Witness`, set up as `test_l5.py` sets them up). `l5wire.py` writes each thing they make in section 12 with the second codec: manifests, tables, snapshots, the leaves of each tree and the proofs under them, records, certificates and answers. Each of the model's keys gets a real key pair, and each signature is made by the `openssl` command. A hash the model computes over its own bytes is replaced by the hash of the wire's, so a tree, a parent and a record's hash are the wire's throughout.

1. Each step is given to both readers. Both accept, or both refuse: each reason of the model's reader stands for one or more of the Rust reader's checks, and the Rust reader must name one of them.
2. After every step what each holds is compared: the manifest held, by its hash, and the number of the table; for each centre the snapshot held, whether it is witnessed, and the highest number and time accepted; the centres stopped; each pin with its key, its profile, and the number and hash of its record. Then what the owner is told. Then what the state machine is given: who runs each centre and which are in use, the table with what it trusts, whether it declares a break and its breaches, and for each pinned site the identity hash, the site's policy and the number of its record.
3. For two histories, the two snapshots the Rust reader kept are compared with the bytes and signatures the driver sent.

The flows: the manifest a reader begins from; the chain of manifests; the policy table, with a declared break; the six rules of a snapshot, and witnesses; a snapshot is used under the manifest it was checked under; a centre with two histories; what a proof shows; before the pin; a pin names its profile; two records under one number, and after the pin; online keys. In them 296 replies read, 327 comparisons of state, 1841 single comparisons. With the fourteen: 25 flows, 677 replies, 750 comparisons of state, 11098 single comparisons.

What the driver does not compare:

- **The engine.** The model has none. How often a flow repeats, the one advance of a later session, which centre is left out of a pairing, the default profile and the enrolment code are tested against the fixture only.
- **A secret or an account in doubt.** The model's device has neither state. The driver checks that the Rust device says so after a rotate, and after an add, whose response is not as listed (finding 23).
- **An add whose response is not as listed.** Both devices move by the ratchet alone. The driver checks each against its own derivation and does not run the exchange after it, which no centre would answer (finding 23).
- **Introducers.** The model has none, and the driver marks every direct or optical component of the Rust device as checked.
- **The transfer payload.** The model's device has none. The driver reads the Rust device's payload with the second codec and compares its fields with what the model's device supports: after the model's centre accepted the transfer, and again after it answered status 4 to a second request under the same `enrol_id`. Which of several centres are named, and that a fifth is refused, is tested against the fixture.
- **The ten minutes of a payload.** The model's device shows none. The driver checks the Rust device alone, at 599 and at 600 seconds, against the life the model gives a transfer component.
- **An account that was replaced.** The model's device keeps nothing of one. The driver takes the revoke request the model's device builds before the new enrolment, compares the Rust device's with it field by field, and gives it to the model's centre, which closes the old account. The Rust device hands its request over after the new account's first exchange, and not before.
- **A link, and its guards.** The model has no link and no engine. They are tested against the fixture, and through `mc` by the shim.
- **The time a site component was asked for** (6.10). The model's device keeps it for a request of type 4, which this crate does not build.
- **ML-KEM-768 and SLH-DSA-SHA2-128f.** Both are the `openssl` command's. The Rust device is checked against those, and not against the model.
- **What the second codec will not write.** A proof with no leaf or with three, a leaf that reads two ways, a certificate of `sig_alg` 1, a manifest whose shape 10.10 refuses, and a list of governance signatures with no entry cannot be put into section 12 by `l5wire.py`, so the two readers are not compared on them. The tests of `tests/layer5.rs` build each from bytes.
- **The engine's use of the reader**, `mc sync` and `mc pin`: which centres are asked, what is read again at the moment of the pin, and the refresh. The model has no engine. They are tested against the fixture, and through `mc` by the shim.

### Differences from the model

Where the two readers do not behave alike, and the driver steps around it or expects it:

1. **The witnesses are asked for after the six rules.** The model's reader counts witnesses before it looks at the policy table a snapshot names. The Rust reader goes through rules 1 to 6 in their order, and then counts. A snapshot with too few witness signatures that names a table the reader does not hold is "too few witnesses" in the model and `TableBehind` here. The driver runs that step and expects the two reasons.
2. **The order within a pin.** The model's `pin` counts operators and asks whether each snapshot is witnessed, then reads each entry. The Rust reader first asks of each centre whether it holds a snapshot in date, so a pin under F from one operator whose snapshot has expired is `SnapshotOld` here. Each of the model's reasons stands for the checks it can meet first.
3. **Alarms.** The model appends one each time it sees the proof. The Rust reader keeps one of a kind until the caller takes it. The driver empties both after every step.
4. **A `SiteAnswer` names its centre and its snapshot, and says `present`** (12.11). The model's answer has neither field. `AnswerCentre`, `AnswerSnapshot` and `AnswerPresent` have no reason in the model. A proof that does not fit the snapshot held is "proof" there.
5. **The site's own answer** is a hash of the identity key in the model's `pin`, and the site's `SignedRecord` here, as section 7.1 of the HTTP profile serves it. So the Rust reader also checks that record's site and signature, and takes it where it is the newest.
6. **After the pin** the model has one reason, "not signed by the pinned identity key", for no pin, another key and a signature that does not verify. Here they are `NotPinned`, `RecordIdentity` and `RecordSignature`.
7. **A snapshot without its centre's signature** cannot be written as a `SnapshotMessage`. The driver sends one with a signature that does not verify: `SnapshotSignature`.
8. **A manifest numbered 0.** The model's reader begins from one that names a manifest before it. The Rust reader begins from none: "The first manifest is numbered 1" (finding 57). The driver gives neither reader one.
9. **A centre the manifest does not name.** The model's device holds a set of centres it does not use, and only centres of the manifest are in it. Here a centre the manifest does not name is not active, and is asked for nothing (finding 48).

**The model's trace vectors** (`tests/model_trace.rs`). `model/trace_vectors.json` holds derivations over the model's own bytes, which this device never sees, and `core/tests/model_trace.rs` replays all of them as formulas. Three kinds take no message, and those the device is made to produce itself: `revoke_commit` from `r` (9 entries), `sid` from a pair key (4), and the next key of an advance, adopted on a `SessionAccept` made under it (4). 17 of the 70 entries.

**Mutations.** `mutation_check.py` holds 659 mutations: 273 of the state machine, 159 of the reader, 221 of the facade and 6 of `src/tls.rs`. Each removes or weakens one check in a copy of the crate, builds the tests with the feature `cli`, and runs each test binary with at most 4 GiB of address space, all of them within 120 seconds. A mutant that a limit stops is reported apart from one that a test caught, and does not count as caught. All 659 are caught by a failing test, none by a limit. Every rule of Draft 0.8 listed above has at least one, and so has every rule of 10.3, 10.4 and 10.8 in the table of the reader. `mc`, the harness and the Python programs are not mutated.

The limits are there because a mutant can make a flow that never ends. Every loop in the tests has a bound, so such a mutant fails an assertion.

Two checks in `policy.rs` have no mutation, because removing either changes no answer: `touches` returns early for a breach that has not ended, and `renewed` returns early for an `E_eff` of zero. The arithmetic that follows gives the same result in both cases. Nor has the case in `transfer_payload` of a transfer with no time stored: the device holds a `t` only while its transfer has one, so the check for no centre that follows gives the same refusal.

Five places in what layer 5 added have none, for the same reason:

- `certified` in `layer5.rs` refuses a certificate whose `sig_alg` is not 2 or 3. The core's decoder refuses those bytes first.
- `acted_on` asks that the centre is in use before it asks for the snapshot held. A centre that is not in use has no snapshot held: a new manifest drops it, and so does the stop.
- `update` drops the certificates a new record no longer lists, and `online_keys` gives only those the record lists. Either alone can go and no answer changes. One mutation removes both, and is caught.
- `pin` refuses an empty list of answers. Without that it finds no record to pin, and refuses with the same check.
- `tls::recorded` reads the version of the connection beside its group. Were every connection taken for TLS 1.3, one of TLS 1.2 would still be 0: the library negotiates no hybrid group under TLS 1.2. The table itself, `tls_kex`, has that mutation.

`model_driver/teeth.py` asks the same of the model driver: it builds the harness from 87 of those mutants and runs `drive.py` against each. 12 are of activation, the centre channel, tickets and sessions as Draft 0.7 had them, 37 are of the rules of Draft 0.8 in layers 1 to 4, and 38 are of the reader. The driver fails against each of the 87: a comparison with the model comes out unequal, or the harness refuses a step the model takes.

**The client.** `shim.py` puts the model's centres and site behind HTTP on the loopback address, with a translator in front, and runs `mc` against them.

- 2 scenarios in which `mc` reads layer 5 over HTTP, 62 runs of `mc` and 50 checks. The model's governance, two centres of two operators, four witnesses with a quorum of three and a site are served at the paths of section 7.1 of the profile, written in section 12 by `l5wire.py`. `mc enrol` at both centres, `mc sync --manifest-file` with a first manifest that names another and with a second that names none, neither of which is begun from, `mc sync`, `mc pin` under F, `mc pair` with no `--identity` and no `--key`, a sign-in with data and an advance, `mc refresh`, which the model's site commits, and `mc wg-psk`, whose file holds the key the site's own derivation gives. In the first the site is at plain `http` and is not asked. A pin after a sync fetches the two answers for the site and nothing else. With the device's clock moved past 24 hours, and again with a manifest taken since the sync, the pin reads layer 5 again first. In the second the site is behind TLS and is asked itself, and the certificate the centres' answers did not carry is fetched by its `cert_id`. The sizes below are from these runs.
- 12 scenarios with layer 5 given on the command line: 1 and 2 centres, hybrid and symmetric-only, with nothing lost, the first request of each type lost, and the first response of each type lost. Each is an enrolment at every centre, a pairing, a sign-in with data, a sign-in with an advance, and a last sign-in.
- 21 checks of what the client refuses or gives up. Among them: a code with anything around it, a code with no `--centre-url`, and a device that holds no manifest, which asks no centre for a ticket (7.5, check 6).
- 13 checks of what layer 5's inputs decide, given to `mc` on the command line: two centres of one operator pair under T, and are too few for a site that wants two; a centre under an open breach is left out, and with two operators that is no pairing until the owner names T; a ticket that names a later record of the site stops the pairing; a centre that answers status 6 is not asked again.
- 10 answers that the HTTP profile calls silence, five to an activation and five to a ticket request: a content coding, another media type, status 201, a redirect, an empty body. Each carries the true response or points to it, and each is followed by the same request again.

- 36 checks of a link that names a centre (the HTTP profile, 7.3). One centre is behind TLS, with a certificate the `openssl` command made and a server that allows one group, secp256r1. `mc` asks it for a network component, reports key exchange 0, and enrols at level 1, with the activation and the ping over TLS too. A link to a plain origin, a link the reader refuses and a certificate the client does not trust each end before anything is asked. A centre that recorded another key exchange than the connection had never gets an activation it accepts.
  - 11 of the 36 are of the three guards. With no manifest held, with the centre suspended and with the centre not named, `mc` refuses the link and does not ask. Otherwise it prints the origin and the number and asks, and four answers that are not yes each end with nothing asked of the centre. With an account in doubt at the centre and a link that names a host that does not exist, `mc` says that it keeps its origin, asks for the component there, enrols, and closes the old account at the model's centre.
  - 9 are of the development setting: with `--development` at both ends `mc` enrols over a plain connection to `127.0.0.1` and both record key exchange 15; a centre without the setting answers `Refused`; a client without it does not read the link; `localhost` and an address that is not the loopback are refused; and with no manifest held no link is opened.
- 16 checks of an account that is replaced (6.6). The doubt is put into the state file by `mc inspect-doubt`, a command of the `inspect` feature, since `mc` has no command that adds a component. The second enrolment replaces the account. Its revoke request is lost and stays stored, `mc resume` sends it again, and the model's centre closes the old account and leaves the new one. A request whose answer is lost is sent again to a centre that has closed the account already.

It does not exercise TLS elsewhere, a hybrid key exchange in TLS, a centre or site that anybody else wrote, an add and the response that leaves an account in doubt, a rotate, a retire, a transfer, a refresh the site does not commit, a site that does not advance, a centre with two histories, or a second manifest or table under one number. The last three are the reader's, and are run against the model in the driver.

**The TLS of the client** (`tests/tls.rs`, 5 tests). Each makes a real connection at the loopback address to a server of the same TLS library, configured with the groups the test names. The server says which group its own end negotiated, and that is compared with what the client recorded. The client asks at `127.0.0.1` and not as `localhost`, which is `::1` first on many machines, where another program may listen at the same port. A server whose client does not arrive gives up after 30 seconds.

- The client offers X25519MLKEM768 first, and X25519, secp256r1 and secp384r1 after it.
- A server with the hybrid group: the connection negotiates 4588, and the client records identifier 1.
- A server with X25519 alone, and one with secp256r1 alone, for which the client sent no share: the client records 0, though it offered the hybrid group.
- A server of TLS 1.2: 0.
- A server whose certificate the client does not trust: no request is sent, and nothing is recorded.

The identifier is read from the connection after its handshake, `ClientConnection::negotiated_key_exchange_group`, and from nothing the client offered. The provider is `aws-lc-rs`.

## The facade

```
Engine::open(state: Option<&[u8]>) -> Result<Engine, Reason>
engine.state() -> Vec<u8>
engine.enrol_begin(centre_url: &str, code, now, random) -> Result<Outgoing, Reason>
engine.link_offer(link) -> Result<LinkOffer, Reason>       // centre_id(), origin(), kept(), agree() -> AgreedLink
engine.enrol_link_begin(&AgreedLink, reply, kex, now, random) -> Result<Outgoing, Reason>
read_centre_link(link) -> Result<CentreLink, Reason>;  tls_kex(tls13, group) -> Option<u8>
Engine::component_request(centre_id) -> Result<Vec<u8>, Reason>
engine.enrol_network_begin(centre_url, centre_id, reply, kex, now, random) -> Result<Outgoing, Reason>
engine.revokes() -> Vec<Outgoing>;  engine.revoke_answered(&Outgoing, &Incoming) -> bool
engine.layer5_begin(manifest, hash: Option<&[u8; 64]>) -> Result<(), Reason>;  engine.layer5() -> Option<&Reader>
engine.take_manifest(msg) | take_policy(msg) -> Result<u32, Reason>
engine.take_snapshot(msg, now, need_witnesses) -> Result<Accepted, Reason>
engine.pin(site_url, profile, answers: &[(centre_id, SiteAnswer)], own: Option<SignedRecord>, now) -> Result<PinReport, Reason>
engine.take_record(SignedRecord) -> Result<u32, Reason>;  engine.take_certificate(site_id, cert) -> Result<cert_id, Reason>
engine.take_alarms() -> Vec<Alarm>
engine.pair_pinned_begin(site_url, terms: PinnedTerms, now, random) -> Result<Outgoing, Reason>
engine.pair_begin(site_url, site_identity_hash, terms: PairTerms, now, random) -> Result<Outgoing, Reason>
engine.sign_in_begin(site_id, now, random) -> Result<Outgoing, Reason>
engine.refresh_begin(site_id, terms: RefreshTerms, now, random) -> Result<Outgoing, Reason>
engine.wg_psk(site_id) -> Result<Key, Reason>
engine.handle(reply: Incoming, now, random) -> Step        // Send(Outgoing) | Done(Outcome) | Failed(Reason)
engine.centres() -> Vec<CentreInfo>;  engine.sites() -> Vec<SiteInfo>
Outgoing { url, body, resend }                             // one POST
Incoming::Reply(body) | Incoming::Nothing
```

- **Store before send.** After every call that returns an `Outgoing` or a `Step`, store `state()` atomically, then send (5.10).
- **`random`** is `RANDOM_LEN` (160) bytes from the system's generator, fresh for each call.
- **`Incoming::Reply`** is the body of any response with status 200 and the media type of the profile, an empty body too. Everything else is `Incoming::Nothing`.
- **Every repeat is bounded** (7.7). `Outgoing.resend` says that what came before got nowhere: the same bytes go out again, or a new session follows one that showed nothing, or new tickets follow ones that expired. The engine counts these, and at `REPEAT_LIMIT` (16, or what `set_repeat_limit` says) it ends the flow with `Reason::GaveUp`. An enrolment or a pairing stays stored, for `resume` or `cancel`. The count starts again with each flow and with `resume`. The caller waits before it sends.
- **Flows.** Enrolment: `ActivateRequest`, then one ping (6.4). Pairing: a ticket from each centre, `FirstContact`, `SessionOpen`, and the first advance (step 7 of 7.5). Sign-in: `SessionOpen` under each candidate key in turn (8.5). After a sign-in: `send_begin`, `advance_begin`, `close`.
- **The first advance** (8.3). A site that answers it with generation 0 is paired all the same. Each later sign-in then makes one advance as its first act, and the sign-in is done whatever the site answers. `advance_begin` in such a session is refused (`Reason::AdvanceTried`).
- **Which centres, which profile** (7.1, 7.5, 7.7). The engine asks every centre the device is with, or those `PairTerms.centres` names. A centre known to serve no tickets is not asked, and nor is one that is not in use. A centre that refuses, and one whose leg a breach touches, is left out. With no profile named, the engine works one out when the pairing starts and stores it with the pairing: F if the device's associations are under two operators or more, and T otherwise. Operators set later change nothing of a pairing under way. Too few tickets for F is no pairing (`Refused::TicketCount`), and the owner may then name T. Under T the engine uses the first ticket that is left.
- **A network component** (6.2). The caller sends `component_request` to the centre over its own TLS connection and passes the reply and the key exchange of that connection to `enrol_network_begin`. `tls_kex` gives the identifier from the version of TLS and the code point of the group, by the table of section 4.1 of the HTTP profile: 23 to 33, 41 and 256 to 260 are 0, and so is any TLS before 1.3; 4587 to 4591 are 1; 513 and 514 are 2; every other code point is 15, ML-KEM-512 among them. A caller whose TLS library does not report the group does neither.
- **A link that names a centre** (the HTTP profile, 7.3) is opened under three guards, and the engine has a step for them. `link_offer` reads the link and makes the first two. It stores nothing and sends nothing.
  1. "A device refuses a link whose `c` is not an active centre of the manifest it holds." The manifest held is what `set_operators` was given. A device that holds none opens no link.
  2. "A link never changes where the device reaches a centre it already has an account at: the device keeps the origin it has." Only an account in doubt can be replaced (6.6), so the guard acts there: the offer names the origin the device has, `kept()` says the link named another, and the `ComponentRequest` goes to the one the device has. A link to a centre whose account is whole is refused (3.2). An origin the device reaches without TLS is no place to ask for a component, and the link is refused.
  3. "Before it enrols, the device shows its owner the origin and the centre's number, and goes on only if the owner agrees." The offer hands both to the caller, which shows them. On a yes it calls `agree()`. Only the `AgreedLink` this returns says where to send the `ComponentRequest`, and `enrol_link_begin` takes nothing else. The first two guards are made again there, since the manifest and the accounts may have changed while the owner read.
- **A centre known by configuration** is not a link, and `enrol_network_begin` takes its URL from the caller as before. `read_centre_link` is the reader alone, with no guard.
- **The development setting** (the HTTP profile, 4.1 and 7.3). The crate offers it, and it is off unless the caller asks by name: `read_centre_link_development` and `link_offer_development` also read a link whose origin is `http` at the loopback address, `enrol_link_begin` then takes identifier 15 and no other, and `enrol_network_begin_development` takes a component that came over a plain connection to that address and records key exchange 15. The address is written as one, 127.0.0.0/8 or `[::1]`. The name `localhost` is refused. A caller that uses either does not conform to the profile.
- **An account that was replaced** (6.6). When an enrolment has replaced an account, `revokes` gives one POST for each old account, to the centre's URL, once the new account has completed its first exchange. The caller sends it and passes the answer to `revoke_answered`. An empty reply with status 200 is the answer (6.5, and section 3 of the profile), and the request is dropped then. Anything else leaves it stored, to be sent again. This is no flow: it does not make the engine busy, and `resume` does not return it.
- **The revocation secret** (6.5). `CentreInfo.revocation_secret_to_show` is true until the app has shown the secret and called `revocation_secret_shown`. The device keeps the secret after that.
- **A secret in doubt** (6.5). `CentreInfo.revocation_in_doubt` is true after a rotate whose response was not as listed. The app tells the owner that the account may not close on its secret.
- **An account in doubt** (6.6). `CentreInfo.account_in_doubt` is true after an add whose response was not as listed, until a response opens. The app tells the owner. `enrol_begin` and `enrol_network_begin` then take a new enrolment at that centre, which replaces the account when it completes. One that is cancelled leaves the old account.
- **Layer 5** (section 10). `layer5_begin` gives the engine a reader, from the manifest the device begins with, and with its hash where the software pins the hash. A reader begins once: a second call is refused. `take_manifest`, `take_policy`, `take_snapshot`, `pin`, `take_record` and `take_certificate` pass bytes the caller fetched to the reader, with the time. After each, accepted or refused, the engine gives the state machine the operators and the table the reader holds, so a centre the reader has just stopped using is asked for no ticket, and a table that declares a break ends hybrid pairings at once. The reader is stored with the engine's state. `take_alarms` gives what the owner must be told, once.
- **A pinned site** (7.2, 10.8). `pair_pinned_begin` pairs with a site the reader has pinned. The identity key, the site's policy, the version of its record and its online keys are the reader's, read when the request is built and when the response is checked, and not when the pairing began: a record taken in between counts. Under profile F the pin must be one made under F (`Check::PinProfile`), named or by default. `pair_begin` stays, for a caller that reads layer 5 itself.
- **A centre that is not in use** (7.5, check 6) is not asked for a ticket. The pairing goes on with the others, and a pairing that got no ticket says of each centre why: `Reason::NoTickets` carries a status for each: the centre's own, 6 (`NOT_SERVED`) for one known to serve no tickets, and 254 (`NOT_IN_USE`) for one the engine did not ask because it is not in use.
- **A refresh** (8.4). `refresh_begin` asks each centre for a ticket, as a pairing does, and the request then goes to the site as a record in a session, which the engine opens. The outcome is `Refreshed`. With no profile named the refresh keeps the pairing's own. Under F for a pinned site the pin must be one made under F. A flow that is stored resumes as a refresh. If the site answers and has not committed, the engine gives the refresh up with one advance, as 8.4 has it, and the flow ends `Reason::RefreshNotMade`: the site moved by the advance, and the refresh cannot commit later. A refresh that is pending when `refresh_begin` is called is taken up as it is, under its own terms, and no second is built (8.4, 7.7).
- **A refresh at generation 0** (8.3 with 8.4, finding 51). A pairing whose site never advanced owes one advance to each session, as its first act. The engine sends it first. If the site advances, the refresh, which named generation 0, cannot commit, and the flow ends `RefreshNotMade`. If the site stays at generation 0 and then does not commit the refresh, no second advance is sent in that session: the refresh stays pending until the advance of the next sign-in gives it up.
- **Data that comes with a state record** (the HTTP profile, 6.1). A response to an advance or a refresh can carry data the site had waiting. The engine keeps it and hands it over with the outcome that ends the step: `received` in `Paired`, `SignedIn`, `Advanced` and `Refreshed`. Empty records are left out.
- **What an enrolment reports.** `Outcome::Enrolled.kex` is the key-exchange identifier in the record of the component the enrolment used, as the centre recorded it and the device checked it (6.4), and 255 where the component did not come over a network.
- **The key of a WireGuard peer** (8.6): `wg_psk`, for a site with an active pairing. The caller writes it where `wg` reads it and nowhere else.
- **A restart.** An enrolment, a pairing and a refresh are stored with their requests: `resume` returns what to send now. A session lives in memory.

### Where it differs from the provisional shape

1. `Engine::open` returns a `Result`. A stored state that does not read back is an error, not a panic. It takes a slice.
2. Every `*_begin` returns a `Result`: a code can be damaged, a URL unusable, another flow in progress.
3. `enrol_begin` takes the centre's URL, which a code does not say. `enrol_begin_with` adds `EnrolOptions`: which centre of a code with several, what the device observed, whether the introducer has been checked.
4. `pair_begin` takes `PairTerms` where the sketch had `policy`: the site's policy and the version of its record, its verified online keys, the mode, the profile, and which centres to ask. A device cannot check a first-contact response without an online key (7.2).
5. `Outgoing` has a third field, `resend`.
6. Added: the calls of layer 5, `pair_pinned_begin`, `refresh_begin`, `wg_psk`, `resume`, `cancel`, `busy`, `send_begin`, `advance_begin`, `close`, `assurance`, `remove_site`, `revocation_secret_shown`, `set_introducer_checked`, `set_repeat_limit`, `component_request`, `enrol_network_begin`, `enrol_network_begin_development`, `link_offer`, `link_offer_development`, `enrol_link_begin`, `LinkOffer`, `AgreedLink`, `revokes`, `revoke_answered`, `last_refusal`, `device`, `device_mut`, `read_code`, `read_centre_link`, `read_centre_link_development`, `tls_kex`, `Endpoint`, and the constants `RANDOM_LEN`, `REPEAT_LIMIT`, `PATH`, `MEDIA_TYPE`.
7. Adding a component, rotating the revocation secret, retiring an account and a transfer are on `Device` (`device_mut`) and are not wrapped by the engine. An account with a retirement stored is not asked for a ticket and is no association when the default profile is chosen.

## The enrolment code, and the link that names a centre

**A code** is a `QrPayload` as text (12.4): base64url of its bytes, with no padding, "and nothing around it" (the HTTP profile, 7.3). The core reads and writes it (`QrPayload::from_text`, `to_text`), and `read_code` reads that and nothing else. White space is "any other character" and is refused. The link form of the Draft 0.7 crate, `minicrypt:enrol?...`, is gone.

- A code does not say where its centre is: "Where its centres are is configuration." The caller gives the URL.
- The device reports an optical code shown just in time (2, 1, 255), or a transfer (4, 0, 255) if the payload's flag says so. `EnrolOptions.observed` says otherwise.
- **A code is never a network component** (6.2): "A seed that reached the device through another program's connection, a browser's for one, is not a network component, and this draft defines no component of that kind." A caller that says channel 3 is refused before anything is stored.
- **A transfer payload** (6.7) gives the new device what its source supported, which `enrol_begin` keeps with the component. A caller that says such a payload came by another channel is refused.
- A payload with seeds for several centres needs `EnrolOptions.centre_id`: each is an enrolment of its own.

**A link** names a centre and carries no secret (the HTTP profile, 7.3):

```
minicrypt:centre?v=1&u=<origin>&c=<centre_id>
```

| Part | Content | What `read_centre_link` refuses |
| --- | --- | --- |
| `v` | 1 | Any other value, and none. It is read as written, not decoded. |
| `u` | The centre's origin, percent-encoded | Anything but `https://`, a host and an optional port: another scheme, `HTTPS` in capitals, a user, a path, a query, a slash at the end, no host. A host that is not letters, digits, hyphens and dots, or an IPv6 address in brackets. A port that is not 1 to 65535. A `+` is itself. Any well-formed escape is taken, and so is a character left unescaped. |
| `c` | The `centre_id`, in decimal with no leading zero | A leading zero, a sign, anything but digits, more than 65535. `0` reads. |

- A parameter given twice is refused, one the reader does not know included. So is one with no name, as `&&` or an `&` at the end makes. One the reader does not know, given once, is ignored, with a value or without. The parameters come in any order.
- The text begins `minicrypt:centre?`. White space or a control character anywhere in the text is refused: before the link, after it, inside it, and around what `u` decodes to.
- A link to an `http` origin is no link. `read_centre_link_development` takes one at the loopback address, and no other.
- **Opening it** goes through the engine's three guards: `link_offer`, the owner's yes, then the caller's own TLS connection for the `ComponentRequest`, and `enrol_link_begin`. `mc enrol <link>` does that.

## The client

```
mc [--state FILE] [--tries N] [--timeout SECONDS] [--ca FILE] [--development] [--verbose] <command>

mc enrol <code> --centre-url URL [--centre-id N] [--observed C.S.K] [--checked]
mc enrol <link>
mc sync [--manifest HASH | --manifest-file FILE] [--from URL]... [--sizes]
mc pin <site-url> [--manifest HASH | --manifest-file FILE] [--profile f|t] [--centres N,N]
       [--no-site] [--sizes]
mc pair <site-url> [--symmetric] [--profile f|t] [--centres N,N]
mc pair <site-url> --identity HEX [--key CERT_ID:SIG_ALG:PUBLIC_KEY]... [--symmetric]
        [--profile f|t] [--centres N,N] [--min-centres N] [--tolerance-f N]
        [--tolerance-t N] [--min-assurance N] [--max-age-days N] [--record-version N]
mc sign-in <site> [--send TEXT]... [--advance]
mc refresh <site> [--profile f|t] [--centres N,N]
mc wg-psk <site> --out FILE
mc operators [CENTRE:OPERATOR[:STATUS]]...
mc policy-table <version> <trusted-kex> [CENTRE:START:END]...
mc status | resume | cancel | remove-site <site> | checked <centre-id> <enrol-id>
```

`<site>` is the site's URL, its service name, or its `site_id` in hex. The exit status is 0 when the command did what it was asked, 2 for a command line `mc` cannot read, and 1 for everything else. What went wrong is one line on the error output, `mc: ...`.

**Reading layer 5.**

- **`mc sync`** reads what the centres publish (the HTTP profile, 7.1) and gives it to the reader: the chain of manifests from the one the device began with, `GET <centre>/manifest/N` for each next number until none is served; the policy table, `/policy`; and each centre's `/snapshot`, with the witness signatures the centre holds. Every signature is checked. A snapshot that names a newer manifest or table than the reader holds is not taken until the reader has that: "it fetches it first, and tries again", and `mc` makes the round a second time. Each `--from` is a centre's URL. Without one, every centre the device is with is asked.
- **The first manifest** is named once, the first time: `--manifest` is its hash, 128 hex digits, and `--manifest-file` a file that holds that hash, or the manifest itself. Given a hash, `mc` asks the centres for `/manifest/1`, `/manifest/2` and so on, and begins with the first that hashes to it (finding 55). A reader begins once. Naming another manifest later is refused.
- **`mc pin <site-url>`** pins the site's identity key (7.2, 10.8) from the centres the device will use: `--centres`, or every centre it is with. The profile is fixed before any answer is read: `--profile`, or F where those centres have two operators or more, and T otherwise. `mc` asks each centre for `/site/<site_id>`, a `SiteAnswer` with the site's record, its proof under the centre's latest snapshot, and the certificates the centre sends along. A certificate the record lists and no answer carried is fetched from `/cert/<cert_id>`. Where the site's URL is `https`, the site itself is asked for its record, unless `--no-site`. A site at plain `http` is not asked: rule 5 of 10.8 is for an answer over certificate-authenticated TLS.
- **What a pin reuses of a sync.** `mc pin` does not read the manifests, the table and the snapshots again where what `mc sync` stored still holds at the moment of the pin: each centre it will use is active in the manifest held and not stopped, and its snapshot was taken under that manifest, is witnessed, and is no more than 24 hours old by the device's clock. If any of that fails, layer 5 is read again first, as `mc sync` reads it. If an answer names another snapshot than the one held, because the centre has published since, layer 5 is read again and the centres are asked again, twice at most. The reader makes every check of 10.3 and 10.8 again at the pin, whatever `mc` decided to fetch.
- **`mc pair <site-url>`**, with no `--identity`, pairs with a pinned site. Nothing of layer 5 is on the command line. Under F the pin must be one made under F. Where no online key of the site is in date, and where a ticket names a later record of the site than the one held (7.3), `mc` fetches the site's record from the site and the centres, takes a newer one signed by the pinned key, with the certificates it lists, and goes on. The second case is tried once.
- **Once a manifest is held**, `mc operators` and `mc policy-table` are refused: the manifest and the table say. Without one, they store what whoever runs `mc` has read, as before, and `mc pair --identity` pairs on that.
- **`--sizes`**, on `sync` and `pin`, prints one line for each answer fetched and their total: `fetched <bytes> bytes <url>`, then `fetched total <bytes> bytes in <n> answers`. A certificate fetched once the pin is made has its line after the total, ending `(after the pin)`. An answer of status 404 is not counted. `--verbose` prints every `GET` and every `POST` on the error output as it happens, with its bytes, and why something fetched was not taken.
- **What the owner is told.** Each alarm of the reader is one line on the error output, beginning `WARNING:`, printed by the command that met it: a centre with two histories, which the device has stopped using; two manifests or two tables under one number; two records of a site under one number; and centres that show another key than the one pinned.

**What a pin costs to fetch.** Measured through `mc --sizes` against the model's governance behind the shim: 2 centres of 2 operators, 4 witnesses with a quorum of 3, 3 governance keys with a threshold of 2, and a site whose record lists one certificate. Every signature is SLH-DSA-SHA2-256s, 29,792 bytes, and the sizes follow the count of them.

| Fetched | Bytes | What is in it |
| --- | --- | --- |
| A manifest, `/manifest/1` | 60,286 | The manifest, and the signatures of 2 governance keys |
| The policy table, `/policy` | 59,621 | The table, and the signatures of 2 governance keys |
| A centre's snapshot, `/snapshot` | 149,292 | 292 bytes of snapshot, the centre's signature, and the signatures of all 4 witnesses |
| A centre's answer for the site, `/site/<site_id>` | 60,162 | The proof, the record with its signature, and one certificate |
| The same, where the centre sends no certificate | 30,299 | The proof, and the record with its signature |
| The site's own record, at its URL | 59,812 | The record with its signature, and one certificate |
| A certificate, `/cert/<cert_id>` | 29,863 | |

| Command | Answers | Bytes |
| --- | --- | --- |
| `mc sync`, from nothing | 4: the manifest, the table, two snapshots | 418,491 |
| `mc pin` after that sync | 2: two answers for the site | 120,324 |
| Both: a first pin, from nothing | 6 | 538,815 |
| `mc pin` after a manifest was taken since the sync | 5: the table, two snapshots, two answers | 478,529 |
| `mc pin` from nothing, the site behind TLS and asked itself, the certificate fetched apart | 8 | 568,764 |

A roster of n witnesses that all sign adds 29,794 bytes to each snapshot for each witness, and a centre more adds a snapshot and an answer. `mc` asks the centres only: a witness's own URL is not read.

**What `mc` prints.** One line for each thing done, on the standard output. A value in angle brackets is a number, or hex where it is an identifier or a hash.

```
enrolled centre <id> account <32 hex> level <n> kex <n>
revocation_secret <64 hex>
paired site <32 hex> pairing <32 hex> profile <1|2> mode <1|2> level <n>[ BELOW ITS FLOOR]
signed-in site <32 hex> generation <n> level <n>[ BELOW ITS FLOOR]
channel_binding <64 hex>
received <text>
advanced generation <n>
refreshed site <32 hex> generation <n> profile <F|T> level <n>[ BELOW ITS FLOOR]
wg-psk site <32 hex> generation <n> written to <file>
pinned site <32 hex> name <service name> identity <64 hex> profile <F|T> centres <n> site_asked <true|false> witnessed <true|false> record <n> online_keys <n>
record <n> of site <32 hex> taken
```

- `kex` after `enrolled` is the key-exchange identifier of the component's record (5.9): 0, 1, 2 or 15 for a network component, and 255 for a code.
- `profile` after `paired` is the number of the wire: 1 is F and 2 is T. `mode` 1 is hybrid and 2 symmetric-only.
- `received` is printed for each data record, those that came with the answer to an advance or a refresh included.
- After `pinned`, where the site itself was not asked and one centre vouches, a line says that the identity rests on that centre's word (7.2).
- `mc sync` prints the lines of `mc status` that begin `manifest`.

**`mc status`** prints what the state file holds, and no secret. The lines come in this order, each kind as often as there is something to show:

```
centre <id> url <url> account <32 hex> exchanges <n> level <n> components <n> checked <n> secret_in_doubt <true|false> account_in_doubt <true|false>
site <32 hex> name <service name> pairing <32 hex> generation <n> active <true|false> profile <1|2> mode <1|2> records <n> refresh_pending <true|false> level <n> below_floor <true|false>
layer5 held policy_version <n> trusted_kex <n> break <true|false> breaches <n> operators <none | C:O[:2],...>
manifest <version> hash <128 hex> threshold <n> gov_keys <n> quorum <n> witnesses <n> policy_table <n> trusted_kex <n> break <true|false> breaches <n>
manifest-centre <id> operator <id> state <in-use snapshot <seq> time <t> witnessed <true|false> | in-use snapshot none | not-active | stopped>
pin <32 hex> name <service name> identity <64 hex> profile <F|T> centres <n> site_asked <true|false> witnessed <true|false> record <n> online_keys <n>
revoke <32 hex> to_send <url>
flow <in progress | none>
```

- `layer5 held` is what the state machine holds: the table and who runs each centre, with `:2` after a centre that is not in use. It is there with a reader and without one.
- `manifest`, `manifest-centre` and `pin` are the reader's, and are there once `mc sync` or `mc pin` has begun one. `trusted_kex` after `manifest` is what the reader takes as trusted, which is 0 while a break is declared. `stopped` is a centre that signed two histories.
- `online_keys` counts the certificates in date now.

**The rest.**

- **`mc refresh <site>`** refreshes a pairing (8.4): a ticket from each centre, and the request as a record in a session with the site. `--profile f` moves a pairing made under T to F. With none, the pairing keeps its profile. If the site does not commit, the refresh is given up with an advance, `mc` says so, and the exit status is 1. The session is closed either way.
- **`mc wg-psk <site> --out FILE`** writes the pre-shared key of a WireGuard peer (8.6), `Derive(PK_i, "MC1 wg psk", 32)` of the generation the device is at: 44 characters of base64 and a newline, as `wg set ... preshared-key FILE` reads it. The file is written beside itself with mode 0600 and renamed over `FILE`. The key is never printed. It changes with every advance and every refresh, so the file is written again after each.
- **Hybrid TLS.** On every connection `mc` offers X25519MLKEM768 first, and X25519, secp256r1 and secp384r1 after it (`rustls` with the `aws-lc-rs` provider). For a network component it records the key exchange the connection negotiated: 1 where that was the hybrid group, 0 where the server chose a classical one, whatever was offered.
- The state file holds every secret of the device. It is written with mode 0600 and replaced atomically: written beside itself, synced, renamed. It is stored before each request is sent.
- One POST for each message, with the media type `application/vnd.minicrypt` and no content coding. No redirect is followed, no cookie is kept, and no header is particular to the device.
- Anything but status 200 with that media type is silence, and so is a response that names a content coding. An empty body answers a data record and is silence to everything else (the HTTP profile, 6.1).
- A request that gets no usable answer is sent again, with a growing wait. `--tries` is the engine's limit of repeats (7.7). An enrolment or a pairing then stays in the file for `mc resume`. A sign-in is given up.
- `mc operators` and `mc policy-table` store what whoever runs `mc` read of layer 5, for a device with no manifest. `mc status` shows what is held, and for each centre whether its revocation secret or its account is in doubt (`secret_in_doubt`, `account_in_doubt`). A revoke request that is still to send has a line of its own: `revoke <account> to_send <url>`.
- **`mc enrol <link>`** opens a link that names a centre, under the three guards of 7.3. The centre must be active in what `mc operators` was given: `1:7` is centre 1 of operator 7, active, and `2:7:2` is centre 2 with status 2, which is not. `mc` then prints the origin and the centre's number on its error output and asks. It goes on when the line it reads from its input is `y` or `yes`, and on nothing else: the end of the input is a no, and no option answers for the owner. Nothing is asked of the centre before the yes. Where the device has an account at the centre, `mc` says that it keeps the origin it has. The connection for the `ComponentRequest` is made by a connector of `mc`'s own, on `rustls`, the library its HTTP client already uses. It finishes the handshake, asks the library for the version and the group, and sends nothing on a connection whose key exchange it cannot name (the HTTP profile, 4.1). A new connection is made for each try, so the handshake noted is the one that carried the request. `mc` reports key exchange 1 where the connection negotiated a hybrid group of the table, and 0 where the centre's server chose a classical one.
- `--ca FILE` adds PEM certificates to the roots `mc` trusts, for every connection.
- `mc enrol` prints the revocation secret once (6.5). The state keeps it, for the revoke request of 6.6.
- **An enrolment that replaced an account** (6.6) ends with the revoke request for the old one, as one POST to the centre. It is sent up to `--tries` times. With no empty answer it stays in the file, `mc enrol` exits with status 1, and `mc resume` sends it again.
- **`--development`** is the setting of section 4.1 of the HTTP profile, and is off without it. With it, `mc enrol <link>` takes a link to `http://127.0.0.1:PORT` or `http://[::1]:PORT`, asks for the component over that plain connection, and reports key exchange 15. Identifier 15 earns no credit under any policy (5.9). `mc` was run so against `127.0.0.1` only.
- Nothing locks the state file. One process at a time.

## Findings for the specification

### The findings of Draft 0.7, and where each stands

1. **12.4, 6.2: an enrolment code has no form outside its bytes.** Settled. 12.4 gives the text, 6.2 says a seed shown by a browser is no network component, and section 7.3 of the HTTP profile says where a centre is: in a link that names it, or in configuration. Open: the values the device reports are in the issue record of 6.3, which needs introducers.
2. **6.3: the check of the introducer needs layer 5.** Open. Introducers are not in this version (10.9, 10.11). The caller sets a flag. The second half is settled: 9.3 has the device take "nothing from the claim a centre last sent it", and the model follows.
3. **7.2, 7.5: a certificate has no layout.** Settled by 12.10 (`OnlineKeyCert`). Verifying one is the reader's (`layer5.rs`, 10.8), and the engine passes the keys it verified.
4. **6.8 against 12.1: a response that opens and is malformed.** Settled by 6.8: it completes the exchange and changes nothing else.
5. **6.8: the head of an `ExchangeResponse` is not compared.** Settled by 6.8: "The head that arrived is decoded, and is no other input to anything."
6. **7.5: the device's own checks are not a list.** Settled by 7.5, which numbers five.
7. **7.6, 12.1: an all-zero `pairing_id`.** Settled by 7.6: "a device refuses a response that names it".
8. **One pairing for each site.** Settled by 3.2.
9. **7.7: "until its tickets near expiry".** Settled by 7.7: "until the latest `expires_at` among its tickets, by its own clock".
10. **9.3: a transfer component.** Settled by 6.7, 9.3 and 12.4: the payload carries what the old device's records support.
11. **7.1: the shape of a site's published policy.** Settled by 7.1 and 12.10.
12. **7.1: operators.** Settled by 7.1, 9.5 and 10.3: the manifest held names them.
13. **5.4: the limits on sessions.** Settled by 5.4: the site enforces them.
14. **9.4: a policy no record can carry.** Withdrawn. The finding was wrong, and the refusal is gone from `layer2.rs`.
15. **The model's hybrid exchange and signature.** Stands, as a fact about the model and not about the draft. The driver checks this device against `openssl` for both.
16. **A flow a peer can keep from ending.** Settled by 7.7 ("Every repeat is bounded") and 8.3 (one try in each later session). The number is finding 20.
17. **HTTP: an empty body means two things.** Settled by section 6.1 of Draft 0.2.
18. **HTTP 4.1: the key exchange of a connection.** Settled by section 4.1 of Draft 0.2.

### New with Draft 0.8

Findings 19 to 32 were each decided in `notes/draft-0.8-changes.md`. 13 are settled and 1 is left as it is. No place in the code is marked `UNSAID:` any longer. Findings 33 to 38 were decided in the same file, under "What the device found next", and all six are settled. Findings 39 to 43 were decided there too, under "What the device found last", and all five are settled. Findings 44 to 47 are from the text as it stood at commit `6f46de2`. Findings 48 to 57 are new, from layer 5 and the four rules that came with it, in the text as it stands at commit `b23d1e9`.

19. **9.3 and 7.3, check 4: "at level 1" read two ways.** Settled, as this crate read it. 9.3: "The second holds whatever level the records support: a centre may say less than the truth of a level, and may not name an exchange that no record of the device does." 7.3 now measures against the same records. The model's device refuses the same claim, and the driver compares the two (`policy.rs`).
20. **7.7: the bound has no number.** Settled. 7.7: "The number is the device's own." The engine's limit is 16 for a flow, and the caller may set another (`facade.rs`).
21. **7.7: asked again under the same terms.** Settled, as this crate did. 7.7: "Asked again under the same terms, it hands back the stored request as it is, and uses nothing of the tickets it was given." (`layer2.rs`)
22. **8.4 with 7.7: a second refresh under the same terms.** Settled, as this crate did. 7.7: "A refresh that is pending is held to its profile in the same way (section 8.4)." (`layer2.rs`)
23. **6.5 and 6.6 against 6.8: a centre that executed, and a response that is not as listed.** Settled. 6.5: "A response that opens and is not as listed leaves the device with the old `r` (section 6.8), and the centre may hold the new commitment. Only a centre at fault answers so, and the device tells its owner that this account may not close on its secret, until a later rotate is answered as listed." 6.6: "A response that opens and is not as listed is not applied (section 6.8): if the centre mixed the seed all the same, no later request opens there. Only a centre at fault answers so. The device tells its owner, and a new enrolment replaces the account." The crate changed for both: the account stores each doubt, and a new enrolment is taken at a centre whose account is in doubt (`layer1.rs`, `state.rs`).
24. **8.3: the one try of a later session.** Settled, as this crate did. 8.3: "A try whose answer is lost was that session's try, and while the state names generation 0 the device sends no other advance in that session, whoever asks." (`facade.rs`)
25. **7.1: the default profile, and whose setting it is.** Settled. 7.1: "The default profile is worked out when a pairing starts, from the associations the device then holds, where the owner has named none. It is what the device asks for, and it changes nothing the owner set." The crate changed: the engine worked it out when the tickets had come, and now does so in `pair_begin` and stores it. "Under T it uses one ticket. It may ask more than one of its centres, and which ticket it uses is its own choice": the engine asks each centre it was to ask and uses the first ticket that is left (`facade.rs`).
26. **7.5: no check that a request under T carries one ticket.** Settled, as this crate did. 7.5, check 2: "The tickets come from at least `min_centres` distinct operators, and under profile T there is exactly one ticket (section 4.2)." The model's device refuses to build it too, and the driver compares the two (`layer2.rs`).
27. **7.5, check 4, and 7.7: leaving a centre out moves the time of the record.** Settled, as `untouched` did. 7.5: "It then asks again of the tickets that are left, until it leaves none out: `established_at` is the earliest `issued_at` among them, and it moves when the earliest ticket goes." (`layer2.rs`)
28. **6.7, step 3: when the payload may be shown.** Settled. 6.7: "The old device shows a QR payload that names the centres that have accepted", and "A centre that has not accepted is left out of the payload. Its account stays with the old device, and another transfer can move it later. With no centre accepted there is no payload." The crate changed twice. It now stores the `t` each centre accepted and builds the payload from those, without waiting for a centre that has not answered (`layer1.rs`, `state.rs`).
29. **6.2, 12.4: the link is outside the draft.** Settled by section 7.3 of the HTTP profile: a link names a centre and carries no seed, and "a code that carries a seed is not a link". The crate changed: it reads that link, `mc` opens it over TLS, and the link that carried a seed is no longer read (`facade.rs`, `mc.rs`).
30. **HTTP 3.1: a content coding on a response.** Settled, as `mc` did. The HTTP profile, 3.1: "A client treats a response that names one as silence." (`mc.rs`)
31. **The model, 7.3: the order of two checks.** Settled in the model, which now makes check 4 before check 5, as the text and this crate do. The driver runs a ticket response that fails both and compares the reason.
32. **The model, 7.7: a deadline that nothing reads.** Left as it is. The text's rule is the engine's, and the model has no engine.
33. **HTTP 4.1: the table names groups by example.** Settled. 4.1 is now a table by code point: "The table is by code point, so that both ends of a connection place a group alike. The code points are those of the registry as it stood on 29 November 2026. A group registered later is 15 until a later draft places it." And: "ML-KEM-512, alone or in a hybrid, is 15." The crate changed: `tls_kex` is that table. 26 to 28, 31 to 33 and 41 are now classical, 4590 and 4591 are hybrid, and 512 is 15. A test runs every code point (`facade.rs`).
34. **HTTP 7.3: what a reader does at the edges of the link.** Settled. 7.3: "A reader takes the link as written and nothing near it. The parameters come in any order. `v` and `c` are digits and are not percent-encoded. In `u` a `+` is a plus sign. A reader refuses a link with anything before or after it, white space included, and one whose origin is not as the table has it." The origin is `https://`, a host and an optional port, and `c` is 0 to 65535. The crate changed: a link to an `http` origin is refused, and so are a scheme in capitals, a user, a query and white space anywhere. "Under the development setting of section 4.1, a reader MAY take an `http` origin at the loopback address": the crate offers that setting, off by default (`facade.rs`, `mc.rs`).
35. **6.6: when the doubt ends, and what becomes of the old account.** Settled. 6.6: "A later response that opens shows that the centre did not mix the seed, and the account stands. Where a new enrolment does replace the account, the device then closes the old one with a revoke request (section 6.5), which needs no channel." The doubt ended there already. The crate changed for the rest: it keeps the old `account_id` and its secret when the account is replaced, hands the caller the revoke request, and `mc` sends it (`layer1.rs`, `state.rs`, `facade.rs`, `mc.rs`).
36. **6.7 with 12.4: a transfer of more than four centres.** Settled. 6.7: "A transfer names at most four centres, as a payload holds (section 12.4). A device with more makes another transfer, under another `enrol_id`." The crate changed: `transfer_begin` refuses the fifth request, and no longer waits for the payload to fail (`layer1.rs`).
37. **6.7: how long the payload is shown.** Settled. 6.7: "The old device shows the payload for 10 minutes at most, counted from its first request, and then deletes each `t`." The crate changed: the device stores the time of the first request under each `enrol_id`, the caller passes the time in, and `transfer_expire` deletes each `t` (`layer1.rs`, `state.rs`).
38. **6.7 with 6.8: a transfer from an account that is being retired.** Settled, as this crate did. 6.7: "A centre whose account has closed since it accepted is left out too: the transfer there died with the account." (`layer1.rs`)
39. **6.5 with 6.6: the device keeps the revocation secret.** Settled, as this crate did. 6.5: "The device keeps `r` with the account: it gives a holder of the device nothing the chain key does not, and section 6.6 needs it." (`state.rs`)
40. **HTTP 4.1 and 7.3: the development setting on the device's side.** Settled, as this crate did. 4.1: "A device with the setting on sends a `ComponentRequest` over such a connection and reports 15. The loopback address is an address, in `127.0.0.0/8` or `::1`, and never a name: `localhost` may resolve elsewhere." (`facade.rs`)
41. **6.6 with 6.5: when the device is done with the old account.** Settled. 6.6: "It sends that request once the new account has completed its first exchange, and until a centre has answered it at all: the answer is nothing either way, and says nothing of whether the account closed." `mc` did so. The crate changed in one place: the state machine handed the request over as soon as the new account was made, and now holds it until that account has completed an exchange (`layer1.rs`). An answer is a response as section 3 of the profile has it for this request, status 200 with an empty body. Anything else is silence, and the request is sent again.
42. **6.7: the edges of the four centres and the ten minutes.** Settled, as this crate did. 6.7: "A centre counts from the request sent to it, and no longer once it has refused." And: "A transfer request still unanswered then is sent until it is answered, as any request is (section 6.8), and its `t` is not kept." Step 1 now has the `enrol_id` as "16 random bytes that it uses for no other": the caller picks it, and the crate keeps no list of those it has seen. A clock set back is left to the device (`layer1.rs`).
43. **The model: three rules of the device it does not have.** Settled in the text. 13.6: "The old device's side of a move is not in the model. Which centres a payload names, the limit of four and the ten minutes (section 6.7) are tested in the device's implementation alone."
44. **HTTP 7.3, the first guard: what the device holds of a manifest.** "A device refuses a link whose `c` is not an active centre of the manifest it holds." This crate fetches and verifies no manifest: layer 5 is the caller's. It held who runs each centre, and not which centres are active. It now holds that too, and the stored state has a new version. Since then the crate has a reader, and what the state machine holds is the reader's manifest. Two things are read into the sentence. A device that holds no manifest opens no link. And the guard is of a link: a code, with its centre's URL from configuration, is not checked against the manifest.
45. **HTTP 7.3, the second guard: what becomes of the link.** "A link never changes where the device reaches a centre it already has an account at: the device keeps the origin it has." Not said: whether such a link is refused, or opened at the origin the device has. This crate opens it there and tells the owner. A device holds one association with a centre (3.2), so the guard has work only where a new enrolment replaces an account in doubt (6.6). A link to a centre whose account is whole is refused before the owner is asked. Where the device reaches the centre without TLS, as an account from a code may, no `ComponentRequest` can go to the origin it has (section 4), and the link is refused.
46. **HTTP 7.3, the third guard: when the owner is asked.** "Before it enrols, the device shows its owner the origin and the centre's number, and goes on only if the owner agrees." This crate asks before the `ComponentRequest` is sent, so that a no reaches no server. The text allows asking after the component has come. The engine has no screen: it takes the caller's word that the owner agreed, and gives where to send the request to no caller that has not said so.
47. **HTTP 7.3: four edges of the reader.** "An address in brackets" is read as an IPv6 address. A port may begin with a zero: only `c` is said to have none. A character of the origin that the writer left unescaped is taken as it stands, a `:` and a `/` among them: "A reader takes any well-formed escape" does not say otherwise. A host that ends in two dots is refused, and so is a host and port of more than 255 bytes together, though each character is one the table allows.
48. **7.5, check 6, with 7.1: a centre the manifest does not name, and a device that holds no manifest.** Check 6: "Every ticket is from a centre that is active in the manifest the device holds, and that the device has not stopped using (section 10.3). It asks no other centre for a ticket." 7.1: "A centre the manifest does not name has no operator known, and all such centres count as one." A centre the manifest does not name is not active in it, so it gives no ticket, and the sentence of 7.1 has no case left when a request is built. This crate reads check 6 so, and takes a device that holds no manifest to have no active centre: it asks none, and pairs with no site. Centres with no operator known still count as one where a record made earlier is scored (9.5). The text should say that a device with no manifest builds no request, and that 7.1's sentence is for scoring alone (`layer1.rs`, `layer2.rs`, `policy.rs`).
49. **7.5: what becomes of a ticket that fails check 6.** Check 4 leaves a centre out and asks again of the tickets that are left. Check 6 says only that the request is not built. A centre can leave use between its ticket and the request: a manifest that suspends it, or a second history. This crate makes check 6 last, as it is numbered, and refuses the request (`Refused::CentreNotInUse`). So the same tickets may be refused by check 2 or check 5 first, with the ticket of that centre still counted. The engine asks no centre that is not in use, and a pairing in which one left use after it was asked fails. The text should say whether such a ticket is left out as check 4 leaves one out, and whether check 2 counts the operators of centres in use only (`layer2.rs`, `facade.rs`).
50. **11.3 with 10.8, rule 5, and 7.2: a first pin while a break is declared.** 11.3: "First pinning of a site identity on the strength of a TLS check is suspended." Rule 5: "Where the device could ask the site itself over certificate-authenticated TLS, that answer names the same key." Not said: whether the site is still asked, whether an answer that names another key still refuses the pin, and whether a pin is made at all on the centres' word. This crate pins on the centres' answers. It still compares the site's own answer where one is given, and refuses on another key. It reports that the site was not asked, so with one centre the owner is told that the identity rests on that centre's word (7.2). The text should say which of these is meant (`layer5.rs`).
51. **8.3 with 8.4: a refresh of a pairing at generation 0.** 8.3: "If the state record names generation 0, the device tries once more in each later session, and no more than once", and "while the state names generation 0 the device sends no other advance in that session, whoever asks." 8.4: "A device that no longer wants a pending refresh, or cannot tell what became of it, advances (section 8.3). There is no other way". In a session at generation 0 the two meet. This crate sends the one advance of 8.3 first, as the first act. If the site advances, the refresh named generation 0 and cannot commit. If the site stays, the refresh is sent, and where the site then does not commit it, the device may not give it up in that session: it stays pending until the advance of the next. The text should say whether a refresh may go before that advance, and whether the advance that gives a refresh up is one the rule of 8.3 forbids (`facade.rs`).
52. **10.8 with 8.4: a refresh under profile F for a site pinned under T.** 10.8: "A first contact under profile F (section 7.5) needs a pin made on those terms." A refresh is "a first-contact request (section 7.5) sent as a record inside a session", and 11.3 advises that pairings be refreshed under F. Not said: whether a refresh that moves a pairing from T to F needs the pin made again under F. This crate asks it, of a pinned site: such a refresh is refused until `mc pin --profile f` has pinned the site again to the same key (`Check::PinProfile`). The text should say (`facade.rs`).
53. **7.1 with 7.5, check 6: the default profile, and an association at a centre that is not in use.** 7.1: "The default profile is worked out when a pairing starts, from the associations the device then holds". An association at a suspended centre is held, and gives no ticket. This crate counts it: a device with two centres of two operators, one of them suspended, asks under F, gets one ticket, and fails with no downgrade (7.7). Counting only centres in use would have it ask under T without the owner having said so. The text should say which (`facade.rs`).
54. **10.3, rule 6: a snapshot that names an older table.** "It names no newer policy table than the reader holds. If it names the same number, it names the same hash." Of manifests the text adds: "A snapshot MAY name an older manifest than the reader holds. A centre that is an hour slow to take a new manifest is still usable for that hour." Of tables it adds nothing, and gives no hour: a centre that never takes the table that lists its own breach goes on being read. This crate accepts such a snapshot, as the model's reader does, and applies the table it holds itself. The text should say that an older table is meant to pass, and whether for any length of time (`layer5.rs`).
55. **10.3 with section 7.1 of the HTTP profile: a manifest pinned by its hash.** 10.3: "A reader is given the manifest it begins from as configuration: the `Manifest` itself, or its hash, with which it takes the manifest from any centre." The profile serves a manifest by its number, and a hash names no number. `mc --manifest HASH` asks the centres for `/manifest/1`, `/manifest/2` and so on, up to 4096, and begins with the first that hashes to the pin, which costs about 60,000 bytes for each manifest before it. `mc --manifest-file` takes the `Manifest` itself, and not a `ManifestMessage`, which the text allows a program to take. The text should say that the hash is configured with its number, or that a centre serves every manifest from the first (`mc.rs`).
56. **Section 7.1 of the HTTP profile: the media type of an answer to a `GET`.** The request carries `Accept: application/vnd.minicrypt`. "The answer is status 200 with the structure as the body, or status 404 with an empty body", and "A reader treats anything but a body that decodes as silence." Section 3 holds the answer to a `POST` to the media type and to no content coding. Not said: whether an answer to a `GET` names the media type, and whether a reader refuses one that does not. `mc` takes any answer of status 200 that names no content coding, and lets the decoder and the signatures decide. The text should say (`mc.rs`).
57. **10.3: a manifest numbered 0.** "The first manifest is numbered 1 and names 64 zero bytes as the one before. A reader refuses to begin from a manifest that is numbered 1 and names another, or that is numbered higher and names none." A decoder reads a manifest numbered 0 (12.10), and the two cases do not cover it. This crate begins from none, whatever it names: the manifest after it would be numbered 1 and name one before it, which no reader begins from. The model's reader begins from a manifest numbered 0 that names another. The text should say that no manifest is numbered 0 (`layer5.rs`).

Two things the text leaves open with a MAY, and which this crate does not take: a reader "MAY go on counting that snapshot witnessed under that manifest when it is shown again with fewer signatures" (10.3), and here a snapshot is witnessed by the signatures it is shown with each time. And "Profile T MAY do without" witnesses: `mc pin` reads layer 5 again unless every snapshot it would use is witnessed, under either profile, and then pins under T on what it got.

## What the core lacks

Nothing in `core/` was changed. What was worked around:

- `pq::device_start` returns its secrets in a value whose fields are private, so they cannot be stored. The device stores the X25519 secret and the ML-KEM seed it was given, and calls `device_start` again when the response arrives.
- `TicketResponse` and `Response` hold `k_c` in a plain array, which is not erased when dropped. The device hands a ticket response on once, inside a `TicketGrant`, whose `Drop` erases the `k_c` in it.
- No canonical form of a service name (6.9): lower case, trailing dot, port. `facade::Endpoint` does it, and refuses a host that is not ASCII, since there is no conversion to A-labels.
- `wire::from_hex` reads lower case only. Callers lower the case first.
- The core's `layer5` decodes each structure and gives the message each signature covers, the tree and a leaf's root. It has no reader: nothing there holds a manifest or applies a rule of 10.3 or 10.8. That is `src/layer5.rs` here, as it is a module of each crate that reads.
- A decoded structure does not keep the bytes it was read from. The reader encodes a manifest or a table again to hash it (`to_bytes_unchecked`), which gives the same bytes for anything the decoder took.
- `OnlineKeyCert::decode` refuses a `sig_alg` that is not 2 or 3, so the reader's own check of it (10.8) is never the one that refuses.

## What is not done

- **Of layer 5:** operators' grants (10.8), which a centre checks and a device only carries; introducers (10.9), which have no formats, so the check of an introducer (6.3) stays a flag the caller sets; fetching a snapshot or an answer from a witness's own URL, and putting together witness signatures from several places; and a way for the owner to accept a new identity key for a pinned site, which 10.8 does not give either ("A pin is not moved by anything a centre publishes").
- **A comparison with the readers of the other crates** (`sitekit/src/reader.rs`, `witness/src/reader.rs`). This reader was written from the text and was compared with the model's. It was not run beside theirs.
- A `RevokeRequest` for an account the device still holds (6.5). The owner sends that one, from the secret kept offline. The device builds one only for an account it has replaced (6.6).
- Notices in a response are decoded and not acted on (12.12).
- The engine does not wrap adding a component, rotating, retiring or a transfer, and `mc` has no command for them.
- The requests of an operator's or an introducer's device: issuing a component (type 2), relaying a site component (4), a fetch (8) and presenting a grant (9). So the relay path of 6.10 is not here, and nothing keeps the time a site component was asked for. A device that builds type 4 keeps that time with the stored request, and the state machine would be handed it, as it is for a transfer.
- A way to move a centre that keeps the old place until the new one answers. An enrolment from a code takes the centre's URL from the caller and stores it when it begins. Where it was to replace an account in doubt and is given up, the old account is left at the URL the caller gave. A link cannot do this: the device keeps the origin it has.
- A caller for `transfer_expire`. The engine and `mc` wrap no transfer, so nothing calls it when the ten minutes are up. An app that shows a payload does.
- **TLS.** `mc` was run over it against two kinds of server, both on the loopback address with a certificate made for the run: Python's, which allows one classical group, and one of `rustls` itself in `tests/tls.rs`, with which the hybrid group is negotiated. It was never run against a server on the internet, nor against a hybrid group of another library. For an app the fetch of a `ComponentReply` is the caller's. The TLS-PSK adapter is not started.
- **WireGuard.** `mc wg-psk` writes the key. Setting it on an interface, and switching both ends after an advance, is not here: "A handshake fails while the two ends disagree, so the switch needs coordinating. This draft does not specify how" (8.6).
- Conversion of internationalised names to A-labels.
- `mc` against a peer that never lets a flow end. The shim has a centre that never answers, a site whose response no trusted key signed, and a site that is gone, each with `--tries 1`. The site that does not advance, the site that does not commit a refresh and the centre whose tickets are expired are tested at the engine only.
- **Mutations of `mc` and of the harness.** `src/bin/mc.rs` and `src/bin/harness.rs` are covered by the shim and the driver, which no mutation pass runs. What `mc sync` and `mc pin` decide to fetch is in `mc.rs`. What they accept is the reader's, which is mutated.
- The UniFFI wrapper, which is another directory's.
