# minicrypt-witness

A witness of Minicrypt, Draft 0.8, layer 5: the party that checks a centre's registry and countersigns its snapshots (sections 10.5 and 10.6). It is built on `minicrypt-core` (`../core`), which has the structures, the tree and what each signature covers. Nothing of those is written again here.

It follows the text of the draft and of "Minicrypt over HTTP", Draft 0.2, as they stand at commit `2ef0fe6`: the hand-over as rebuilt after the eleventh and twelfth reviews, with what the findings of this crate changed in the text and in the model (commit `388ae4c`), and what the outside review of the rebuilt hand-over found (`2ef0fe6`). The model at commit `2ef0fe6` runs beside it. Where the text is silent, or the text and the model disagree, the witness does what the model does, and the place is a finding below. A comment that starts `UNSAID:` marks each such place in the code.

| Part | Where | What |
| --- | --- | --- |
| State machine | `src/sign.rs`, `start.rs`, `reader.rs`, `serve.rs` | `Witness`: no sockets, no clock, no randomness. One value that serialises to bytes. |
| Stored state | `src/state.rs` | The encoding, with a version, and the checks a state passes before it is used. |
| Signature scheme | `src/scheme.rs` | `SlhDsa`, `sig_alg` 1, which the server runs. `Standin`, Ed25519 in the same sizes, for tests. |
| Server | `src/http.rs`, `src/bin/witness.rs` | `minicrypt-witness`: the machine behind the one URL of the profile, and the file its state lives in. |
| Harness | `src/bin/harness.rs` | One command a line around `Witness`, for the model driver. Its keys come in on the command line. Tests only. |
| Model driver | `model_driver/drive.py` | Runs the Rust witness beside the model's `l5.Witness`, step by step, with one key. |
| Mutation pass | `mutation_check.py`, `model_driver/teeth.py` | Puts one fault back at a time and confirms that a test fails, and that the model driver does. |

## Running it

```
cargo test                                             # 196 tests
cargo clippy --all-targets --features server,standin
cargo build --features server --bin minicrypt-witness
cargo build --features standin --bin witness-harness
PYTHONDONTWRITEBYTECODE=1 python3 model_driver/drive.py
PYTHONDONTWRITEBYTECODE=1 python3 model_driver/teeth.py --jobs 2 --threads 3
python3 mutation_check.py --jobs 2 --threads 3         # 303 mutations, two at a time
```

The two Python programs of `model_driver/` read the model at commit `2ef0fe6` out of git (`--model DIR` takes it from a directory instead) and check each file against its SHA-256 at that commit. They need the `cryptography` package, which the model itself uses. `target/` stays inside this directory.

| Dependency | For |
| --- | --- |
| `minicrypt-core` | Section 12, the tree, SLH-DSA |
| `zeroize` | Erasing the signing key from memory |
| `tiny_http`, `getrandom` | The server (feature `server`) |
| `ed25519-dalek` | The stand-in scheme of the tests (feature `standin`) |

## The program

```
minicrypt-witness keygen   --key FILE
minicrypt-witness init     --state FILE --key FILE --manifest FILE [--manifest-before FILE]
minicrypt-witness serve    --state FILE --key FILE [--listen ADDR:PORT] [--max-body BYTES]
minicrypt-witness status   --state FILE
minicrypt-witness catch-up --state FILE --centre N
```

| Command | What it does |
| --- | --- |
| `keygen` | Makes an SLH-DSA key, writes it to a new file with mode 0600, and prints the public key, which governance writes into a manifest. It does not write over a file. |
| `init` | Makes the state from the pinned manifest: a `Manifest` or a `ManifestMessage`. A witness pinned to a later manifest than the first is given the one before as well (10.6). It refuses where a state is already there. |
| `serve` | Reads and checks the state, checks that the key signs for the public key in it, and serves. `--listen` is `127.0.0.1:8750` unless given. `--max-body` is 256 MiB unless given. |
| `status` | Prints the manifest, and for each centre: whether it is started, whether it is stopped, the last snapshot signed, the head, the snapshot held, the snapshot served, how many announcements it counts, how many are settled, how many objections it holds, and whether it may catch up. |
| `catch-up` | The operator's word that the witness may catch up for one centre (below). The server is not running while this is done. |

- **The signing key** is the hex of its 128 bytes in a file. The program refuses a key file that anyone else can read. It prints and logs no part of the key, and the key is not in the state.
- **The log** is standard error: one line for each message taken or refused, with the time and, for a refusal, the reason. The reason never leaves the machine. A `GET` is not logged.
- **Telling the operator** (10.3, 10.5) is a line in that log, `Refused(TwoHistories)` or `Refused(GovernanceTwice)`, and `stopped true` in `status`. No command starts a stopped witness again: "Nothing a centre sends starts it again", and nothing the program takes does.
- **TLS** is not in the program. It speaks plain HTTP, for a proxy to put TLS in front of. Everything it takes and serves is signed, or proved against something signed (section 7 of the profile).

### The operator's word

10.5: "A witness MUST catch up only at its operator's word: one catch-up, for one centre, for each word. No message gives the word. A catch-up that is refused spends none, and a new manifest ends none." A catch-up costs a witness every count it kept for that centre, and anyone who holds a witnessed snapshot can offer one: offered to two witnesses of four before each last call, it left every call without a quorum (`raced_catch_ups` of the model). The word is one flag for each centre, in the stored state:

1. The operator stops the server and runs `minicrypt-witness catch-up --state FILE --centre N`. The command takes the lock a server holds, so it cannot write under a running one. `status` then shows `may catch up true` for that centre.
2. The server is started again. The next catch-up it takes for that centre spends the word, in the same write that stores the snapshot it caught up to. Every catch-up without the word is answered `Refused` (`CatchUpOff`), before the witnesses' signatures on it are counted.

A catch-up that is refused spends nothing. The word is for one centre, and stays through a new manifest: a witness that takes a manifest while it waits to start late keeps it. No message gives it, so no party on the network can.

## The state machine

Every operation that changes the witness returns `Write { state, out }`: the whole new state in bytes, and what to answer. The caller stores `state` before it sends `out` (5.10, and 10.11: "A witness MUST store a decision before the signature leaves it"). Each operation works on a copy and swaps it in at the end, so one that refuses leaves the witness as it was (10.5: "A witness learns nothing from a snapshot it refuses. What it holds, what it counts, what is settled for it and the objections it has stay as they were."). `Refused` has one variant for each check. One refusal carries a state to store: `TwoHistories`.

| Operation | Takes | Section | Returns |
| --- | --- | --- | --- |
| `Witness::new(key, manifest, before)` | The pinned `Manifest`, and the one before it | 10.3, 10.6 | The witness |
| `request(message, now, sk, random)` | A `WitnessRequest`: `ask` 1 to sign, `ask` 2 to catch up or to start late | 10.5, 10.6 | A `WitnessSignature`, or nothing |
| `start(message)` | A `WitnessStart`: the seals of the roster before, and the snapshots they name. Taken again, as the first was, until the witness signs for the centre. | 10.6 | Nothing |
| `withdrawal(message)` | A `WitnessWithdrawal`: an owner's objection | 10.7 | Nothing |
| `take_manifest(message, sk, random)` | A `ManifestMessage`. The witness seals every centre it has started. | 10.3, 10.6, 10.10 | The centres it sealed |
| `allow_catch_up(centre_id)` | The operator's word | 10.5 | Nothing |
| `handle(body, now, sk, random)` | Any request body. It tells the four messages apart by the type byte. | Profile, 3 and 7.2 | `Handled`: what to store, then the body to answer with |
| `get(path)`, `snapshot`, `site`, `objection`, `seal_for` | A path below the URL | Profile, 7.1 | A `SnapshotMessage`, a `SiteAnswer`, a `WitnessWithdrawal`, a `WitnessSeal`, or nothing |
| `to_bytes`, `from_bytes` | | 10.11 | The state, and the state read back and checked |
| `centre`, `evidence`, `manifest`, `witness_id`, `key` | | | What the witness holds, for the operator |

`now` is the witness's own clock in seconds. `random` is 32 fresh random bytes for the signature (5.5). `sk` is the signing key, which the witness checks against the public key in its state at every call that signs. A start is held to no clock.

### What a witness refuses to sign

| Rule of 10.5 | Refusal | Tested in |
| --- | --- | --- |
| The manifest held does not name its key | `NotAWitness` | `rules.rs` |
| 1 | `CentreNotActive`, `NotStarted` | `rules.rs`, `handover.rs` |
| 2 | `ManifestNamed`. A newer manifest is asked before rule 3. The number held with another hash is asked after the look for two histories. Of the policy table a snapshot names, nothing is asked. | `rules.rs` |
| 3 | `CentreSignature` | `rules.rs` |
| 4 | `Descent` | `rules.rs`, `handover.rs` |
| 5 | `Clock` | `rules.rs` |
| 6 | `Join`, and `Leaves` for a missed snapshot without its leaves | `rules.rs` |
| 7 | `StepTime`, `StepAhead`, `StepCentre` | `rules.rs` |
| 8 | `StepVersions`: the two numbers, and nothing else of either | `rules.rs` |
| 9 | `Leaves`. The order and the layout of the leaves are the decoder's: `Malformed`. | `rules.rs` |
| 10 | `SiteGone` | `rules.rs` |
| 11 | `KeyNotAnnounced`, `KeyNotDue`, `KeyNotCounted`. No objection is asked here. | `rules.rs` |
| 12 | `NoticeShort` | `rules.rs` |
| 13 | `Withdrawn`, of the snapshot signed and of none it missed: it shows the announcement objected to, or the announced key in place of the key that objected | `rules.rs` |
| 14 | `CallNotCounted`, of the snapshot signed and of none it missed | `rules.rs` |
| A bound | `Announced`, on every step, at a catch-up and at a start | `rules.rs`, `catch_up.rs`, `handover.rs` |
| Signing again | Rules 1 to 4. A first signature under the manifest held is also asked rules 13 and 14, and starts the counts. Rules 5 to 12 are not applied. Asked once more under the same manifest, it gives the same signature and asks nothing again. It reads its own copy of the registry, and not the leaves sent. | `rules.rs`, `handover.rs` |
| Two histories | `TwoHistories` when it is shown the second in a request to sign, and `Stopped` from then on, for good. The second is asked rule 1, that it names no newer manifest, and rule 3. Its date, its table and the hash it gives the manifest are not asked. | `rules.rs`, `handover.rs`, `crash.rs` |
| Catching up | `NotAWitness`, `CentreNotActive`, `Stopped`, `CatchUpOff`, `Quorum`, `Descent`, `CentreSignature`, `Leaves`, `Announced`, and the two it MAY apply: `ManifestNamed` and `StepAhead`. The snapshot is numbered above the head: the last one the witness signed, or where the roster before stopped if that is later. | `catch_up.rs` |
| Starting a centre, 10.6 | `Seals`, `History`, `Forked`, `StartingRegistry`, `Announced`, `NoManifestBefore`, `AlreadyStarted`, `NoSuchCentre`, `NotAWitness` | `handover.rs` |
| An objection, 10.7 | `NoRegistry`, `NoSuchSite`, `ObjectionKey`, `ObjectionAnnouncement`, `ObjectionSettled`, `ObjectionSignature` | `serve.rs` |

Each row has a refused case and the nearest case that is signed: 300 seconds and 301, seven days to the second and one second short, a date on the day and one second before it, 32,768 announcements and 32,767. An entry whose announced key is zero announces nothing, whatever its date (10.5).

Four refusals of the code before are gone, each because the text now says the witness signs: `TableNamed` (a witness "holds no policy table"), `StepHashes` (rule 8: "The numbers are compared, and nothing else of either"), `KeyBreak` (a witness "does not act on a declared break") and `NoHistory` ("A witness with no history for the centre may catch up as any other does").

### What a witness counts, and what is settled for it

| 10.5 | What the witness does |
| --- | --- |
| Counting | It counts an announcement from its own first signature, under the manifest it holds, on a snapshot that shows it. Without such a signature on the snapshot it holds, it counts nothing. |
| A new manifest | Clears every count, everything that was settled and the witness's own signature. The objections, a stop and the operator's word stay. |
| A catch-up, and a move at a start | Clears every count and everything settled for that centre. An objection stays only if the registry it lands on shows the announcement. It starts no count: the next signature does. |
| Rule 14, the last call | A snapshot dated later than an announcement's date that still shows it is signed only if the witness has served that announcement for seven days, or it is settled already. The time compared with the date is the snapshot's, whatever the witness's clock. |
| Settled by its own signature | From its signature on a last call the announcement is settled: the witness passes the change, and refuses an objection to it (`ObjectionSettled`). This ends with the manifest it was made under. |
| Settled by a quorum's call | A last call signed by a quorum of its roster under the manifest it holds settles the announcement when the witness meets it as a snapshot it missed, or catches up to it. It drops every objection it holds to that key for that site, under whatever date. |
| Staying settled | Only while each registry it takes shows the announcement with that key and that date, and the witness holds the same manifest. Only a last call that a quorum signed crosses to the next (10.6). |
| An objection | Held as the `Withdrawal` the owner signed, one for a site. Spent when the witness signs a registry that shows neither the announcement nor the announced key in place. A snapshot it missed spends none. |

### Starting a centre, and being started again

| 10.6 | What the witness does | Refusal |
| --- | --- | --- |
| A seal it writes | Where it stopped and what it checked. Both lists are empty. | |
| A seal it reads | One that does not decode, has no second part, has a list that is not empty, or pairs a number with no hash is a seal that was not given. | |
| Item 1 | Counts the seals addressed to the manifest it holds, from the roster before | `Seals` |
| Item 2 | Takes the newest of the sealed heads and its own, with its own head and a quorum of the seals under it. A sealed head is one the centre signed, or one that `2q - n` seals stand in for. Its own head needs neither. Where two heads under one number pass, it starts nothing. | `History` |
| Item 3 | Starts nothing where an uncounted seal names a second snapshot the centre signed under a number of the head's history. It does not stop. | `Forked` |
| The base | The newest snapshot on the head's history that a quorum of the roster before stands behind: a quorum of the counted seals name it, or a later one, as checked, or it carries a quorum's signatures made under the manifest before | |
| Moved, or not | A witness whose own last snapshot is the base or newer keeps it. Any other is moved to the base, which it must be handed with leaves that pass rule 9 and the bound. It does not check the centre's signature on it. | `StartingRegistry`, `Announced` |
| A last call taken over | A call that a quorum of the roster before signed under the manifest before, at or below the witness's own last snapshot, settles its announcement if the registry the witness holds still shows it. The witness drops every objection it holds to that key for that site. A call that comes without its leaves, or with leaves that do not make its root, settles nothing, and the start is not refused for it. Nothing a witness settled by its own signature is taken over, by a new witness or by itself. | |
| Started more than once | Takes a later `WitnessStart` as the first, until it signs for the centre under its manifest. The head and the snapshot it compares with change only for newer ones. | `AlreadyStarted` after its first signature |
| Starting late | A witness that has not started the centre starts it by catching up, at its operator's word, to a snapshot a quorum of its own roster signed. An active centre only. | As for a catch-up |

No count and no objection is read from a seal.

## The server

One thread takes one request at a time, so the state has one writer. A second process on the same state is refused by a lock file.

| Request | Answer |
| --- | --- |
| `POST /.well-known/minicrypt` with `Content-Type: application/vnd.minicrypt` | Status 200 with the same media type and `Cache-Control: no-store`. The body is the reply, the six bytes of `Refused`, or empty. |
| A `POST` with a `Content-Encoding` other than `identity`, or another media type | 415. A parameter after the media type is ignored. |
| A `POST` whose body is larger than `--max-body`, by its declared length or as read | 413 |
| A `POST` to another path | 404 |
| A `POST` when the state cannot be stored | 503, and the witness is as it was before the request |
| A `POST` when the system gives no randomness | 503, before the body is read |
| A `POST` whose body cannot be read | 400 |
| `GET /.well-known/minicrypt/witness/` + `centre_id` + `/snapshot` | 200 with a `SnapshotMessage`, or 404 |
| `GET` ... `/witness/` + `centre_id` + `/site/` + `site_id` | 200 with a `SiteAnswer` with no record, or 404 |
| `GET` ... `/witness/` + `centre_id` + `/objection/` + `site_id` | 200 with a `WitnessWithdrawal`: the objection the witness holds for that site, as the owner signed it. 404 if it holds none. |
| `GET` ... `/witness/` + `centre_id` + `/seal/` + version | 200 with the `WitnessSeal` addressed to the manifest held, or 404 |
| Any other `GET`, the URL itself among them | 404 with an empty body |
| Another method | 405 |

| Message to the URL | Answer |
| --- | --- |
| `WitnessRequest`, `ask` 1 | A `WitnessSignature`, or `Refused` |
| `WitnessRequest`, `ask` 2 | Empty, or `Refused`. `Refused` always, without the operator's word for that centre. |
| `WitnessStart` | Empty, or `Refused` |
| `WitnessWithdrawal` | Empty, or `Refused` |
| `ManifestMessage` | Empty, or `Refused` |
| Any other type, a `PolicyMessage` among them, and a body that does not decode | `Refused` |

Every refusal is the same six bytes with the same status and the same headers, whatever check failed (5.10, and section 3.2 of the profile).

**What a `GET` shows.** 10.5: "For each centre it serves the latest snapshot it has signed under the manifest it holds, with the centre's signature and its own, and a proof for any key under it." `/snapshot` answers with that snapshot and no leaves. `/site/` answers with its number, `present` 0, no record, and the proof: one leaf for a site that is there, two neighbours for one that is not.

| The snapshot held is one the witness | `/snapshot` and `/site/` | `/objection/` |
| --- | --- | --- |
| Signed under the manifest it holds | 200, with both signatures | The objection it holds, or 404 |
| Signed, and has taken a new manifest since | 404, until it signs the snapshot again | The same |
| Caught up to | 404, until it signs it | The same |
| Was moved to at a start, on the old roster's word | 404, until it signs it | The same |
| None | 404 | 404 |

A stopped witness goes on serving what it signed.

## What is stored, and what a crash costs

The state is one file, replaced whole. A write goes to `FILE.tmp`, which is synced, renamed over the state, and the directory synced. So the file holds the state before a write or the state after it. `FILE.lock` is held while a process has the state open.

What the file holds:

| | |
| --- | --- |
| Format | `MCWS`, a version byte (2), a byte for the signature scheme, the parts below, and 32 bytes of a hash over all of it |
| For the witness | Its public key, the manifest it holds, the manifest before |
| For each centre | Whether it is started. Whether the witness has signed for it under the manifest it holds. The last snapshot signed. The head the witness is bound to follow. The snapshot it compares with, whole, with its registry, the centre's signature where the witness checked it, and the witness's own where it made one under this manifest. Whether its operator has said it may catch up. Each announcement it counts and since when. Each announcement that is settled for it. Each objection it holds. The two snapshots that stopped it, with their signatures. |
| For each centre it sealed | The seal, addressed to the manifest it holds |

A state is checked whole before it is used: the version, the scheme, the hash, every structure by the rules of section 12, that each registry makes its snapshot's root, that the manifest before is the one the manifest names, that the centres are the manifest's, and that the bytes are exactly what the program would write. For each centre it also checks what every operation leaves true:

- A signature of its own on the snapshot held was made under this manifest, on the last snapshot it signed, beside a centre's signature it checked.
- It counts exactly the announcements of a registry it holds such a signature on, and nothing without one.
- Each announcement that is settled is one the registry shows, with that key and that date.
- Each objection is to an announcement the registry shows, under the key that signed it. There is one for a site, and none to an announcement that is settled.

A state that fails any of these is refused, and `serve` does not start. A state of another version is refused and never converted in place: version 1, which held a policy table and no last call, is not read.

| The process stops | The file holds | What it costs |
| --- | --- | --- |
| Before the new state is renamed into place | The old state | The request was not answered and nothing left the witness. Asked again, it decides again. |
| After the rename, before a signature is sent | The new state | The centre has no signature, and the witness is bound to the snapshot. Asked again, however much later, it answers with the signature it stored, byte for byte (10.5, signing again). |
| After the rename, before the empty answer to a manifest | The new manifest and the seals | Nothing. The seals are served to a `GET`. The manifest handed in again is refused as the one held. |
| After the rename, before the empty answer to a start | The centre, started | Nothing. The same `WitnessStart` again is taken again and changes nothing, and `status` shows the centre started. |
| After the rename, before the empty answer to a catch-up | The snapshot it caught up to, and the operator's word spent | Nothing. The same catch-up again is refused. The centre asks for a signature on the snapshot, and gets it. |
| After the rename, before the empty answer to an objection | The objection | Nothing. Sent again, it is the same objection and is answered as the first time. |
| Between the second of two histories and its refusal | The old state, or the stop with both snapshots | Before the rename the witness has not stopped, and stops when it is shown the second again. After it, the witness is stopped for good. |
| While the state cannot be written | The old state | The server answers 503 and keeps the old state in memory too. Nothing is signed that is not on the disk. |

- **The state grows with the registry.** It holds each centre's whole registry, and every decision writes all of it.
- **A restored copy is a witness that forgot.** The program cannot tell an older copy of its state from the current one. A copy older than the last signature signs a second history (10.11).
- **The durability is the file system's.** The program syncs the file and the directory. A disk that reports a sync it has not done loses a decision.
- **The key is apart.** Losing the state file loses no key, and losing the key file loses no history.

## What is tested

**Against a fixture** (`tests/common/mod.rs`): governance, a centre and site owners that speak section 12, built on the core. 196 tests in all. They run on the stand-in scheme, but for `binary.rs` and `real.rs`. After every operation that is taken, the fixture has the witness read itself back from the bytes it would store, so a state that breaks a check of the stored form fails the test that made it.

| File | Tests | What |
| --- | --- | --- |
| `tests/rules.rs` | 59 | Rules 1 to 14 of 10.5, each with a refused case and the nearest case that is signed. Signing again: days later, under rules 1 to 4, and the first signature under a manifest, which is asked rules 13 and 14 and starts the counts. Rules 13 and 14 on the snapshot to be signed and on none that was missed. The bound of 32,767. Counting: from the witness's own signature, until when, by whose clock. The last call: what a signature on it settles, a quorum's call met as a missed snapshot, every objection to the key that such a call ends, how long an announcement stays settled. A witness shown two histories, and what the second snapshot is held to. More snapshots than the witness missed. |
| `tests/catch_up.rs` | 22 | Catching up: the operator's word, the quorum and under which manifest, the descent, a witness with no history, the rules that hold, the bound, what is forgotten, the objections that are kept and dropped, a quorum's call it lands on, starting late, and that the snapshot is then signed when asked. |
| `tests/handover.rs` | 56 | 10.6: what a seal says, which seals count, a seal with a list, the head and each of its three conditions, one seal off the history, a second snapshot the centre signed, two heads under one number, the base by seals and by signatures, who is moved to it and who is not, what a moved witness keeps, a last call taken over, what a witness's own signature settled and a manifest ends, a roster made smaller, rule 14 by the snapshot's time, a witness started again, a witness that alone signed the newest snapshot through two changes of the centre's key, the bound, a centre that changes its key with the roster, a suspended centre, a witness that stopped and takes the next manifest. |
| `tests/reader.rs` | 12 | 10.3 and 10.10: the pinned manifest, the next manifest, governance signing twice, a manifest that drops a centre or the witnesses, and that a witness takes no policy table. |
| `tests/serve.rs` | 14 | 10.7: which objections a witness takes and when one is spent. What is served at each path: a snapshot and a proof only over the witness's own signature under the manifest it holds, the objection it holds for a site, a seal. `handle` for every message type. |
| `tests/crash.rs` | 20 | A restart at each point of each flow: a signature, a catch-up and the operator's word for it, a change of witnesses, a last call. A state that is damaged, cut short, of another version, of another scheme, or whose parts do not hold together. |
| `tests/http.rs` | 10 | The server in a thread: each status, the headers, the size limit with and without a declared length, a store that fails, two processes, no randomness, and that no request gives the operator's word. |
| `tests/binary.rs` | 2 | The program under SLH-DSA: `keygen`, `init`, a snapshot signed over HTTP, the process killed and started again, `status`, `catch-up`, that `resume` is no command, and that no half of the key is in anything it printed, logged or stored. |
| `tests/real.rs` | 1 | One flow of the state machine under SLH-DSA: signing, sealing, an objection heard, served and replaced. |

**Against the code before.** The tests of the first round were written after the code they test, so each was run against the crate as it stood at commit `f152e0a`, with a shim that lets them compile and changes no behaviour: two refusals that code never gives, a view with nothing settled and no operator's word, a word that changes nothing, no objection served, and `handle` and `start` called as they are now. Of the 192 tests of that round, the 104 that it did not touch pass there. Of the 53 it added, 47 fail there. The 6 that pass pin what did not change: a catch-up is taken only for an active centre, a suspended centre is not started late, two snapshots under one number stop the witness, so does a child of the snapshot held that names another parent, an objection is spent by a signature on a registry that shows neither, and a catch-up keeps an objection only under the key that signed it. Of the 35 it changed, 21 fail there and 14 pass.

The two rounds after it were test first: each test was run against the code as it stood before the change, and failed there.

| Change | Tests that failed on the code before, and how |
| --- | --- |
| The witness's own head needs no showing again (`388ae4c`) | Three of `handover.rs`: `History` where the start is now taken |
| The second of two histories is asked for the centre's signature, and not for the manifest's hash (`388ae4c`) | One of `rules.rs`: `ManifestNamed` where the witness now stops |
| What a witness's own signature settled ends with the manifest (`2ef0fe6`) | Two of `handover.rs`: the announcement was still settled after the manifest, and three witnesses that had been no quorum of five signed the change |
| A quorum's call for a key ends every objection to that key (`2ef0fe6`) | One of `rules.rs`: `Withdrawn` where the witness that was away now signs |
| A stopped witness says so before it asks for its operator's word (`2ef0fe6`) | One of `rules.rs`: `CatchUpOff` where it now answers `Stopped` |

The other tests of those rounds pin what the text now says and the code already did: a catch-up without the word is refused before the signatures on it are counted, a snapshot signed again is not asked for the leaves sent with it, and rule 14 goes by the snapshot's time.

**Against the model.** The model's layer 5 (`l5.py`) has its own short layout: one type byte, keys of 32 bytes, a MAC where section 12 has a signature. A message of the model cannot be handed to a witness that reads section 12. So `drive.py` runs two worlds in step:

1. The model's `Governance`, `Publisher` and `Witness` run unchanged and make every object. Every rule of `RULES5` is on.
2. Each object is translated field by field into section 12. A hash of a model structure becomes the hash of its translation. A signature the model made becomes a signature by the same key over the bytes 12.10 says are signed. One that does not verify in the model does not verify on the wire. The inner structures are encoded by `model/wire.py`, the codec written from section 12 apart from the core.
3. Each witness is a pair: the model's `l5.Witness`, and a Rust witness in the harness, with the same key. The Rust witness runs the stand-in scheme with the model's key as its seed, so `drive.py` can make the bytes it must return.
4. Both are handed the same thing at every step, and compared. The model has no operator, so the driver gives the Rust witness its operator's word before each catch-up, and checks after every step that the word is held or spent as it should be.

| What is compared | How |
| --- | --- |
| Every decision | Took it, or refused. Where both refuse, the model's reason must stand for the Rust witness's: each of the model's reasons is mapped to the rules of 10.5, 10.6 and 10.7 it covers. |
| Every signature | The `WitnessSignature` the Rust witness returns, byte for byte, with the one `drive.py` makes from the model's: the same key over `H(Manifest) || Snapshot`. |
| Every seal | The seal the Rust witness serves, byte for byte, with the model's seal translated: where it stopped and what it checked, with two empty lists. |
| What each holds | For every centre after every step: started, stopped, signed for under this manifest, the head, the snapshot compared with, the signatures held, each announcement counted and since when, each announcement settled, the objections. |
| What each serves | The `SnapshotMessage` of every centre, byte for byte, and 404 exactly where the model's `latest` refuses. The objection held for each site, byte for byte, and 404 where the model holds none. In one flow the proofs of a key that is present and of keys that are absent. |

The flows, 59, with 27,072 comparisons, none failed:

| Flows | Of |
| --- | --- |
| 11 | Signing: ordinary rounds, a missed snapshot, a snapshot dated back or ahead, a snapshot that names a policy table, a request made again and with another registry's leaves, a witness shown two histories, signing again, a snapshot signed again past an announcement's date, the bound, a declared break, a suspended centre. |
| 9 | Catching up: at the operator's word and without it, catch-ups raced before a call, with no history, dated ahead, naming another manifest, past a withdrawal, the snapshot signed afterwards, and a witness that starts late. |
| 14 | Announcements and objections: an identity key replaced through its wait, a date with no key, a withdrawal and an objection, an objection to what no registry shows, a centre that gives way one snapshot late, a snapshot passed over, a snapshot asked for again after an objection, a request made again while an objection is held, an objection kept until the witness signs past it, the last call, a call that binds its roster, a call that finds no quorum, an objection the centre honoured under an earlier date and under a later one, and a count that runs only while a witness serves. |
| 25 | A change of witnesses: a roster that changes, what a seal says, a roster that hands over where it stopped, a new roster that counts for itself, a call that outlives its roster, a smaller roster that counts for itself, what a start keeps, a witness started twice, a centre started at once, a start that cannot be read, one seal that stops nobody, a seal that names a second snapshot the centre signed, at the head's number and at the first, two seals from one witness, a seal with a list after one without, seals that stand in for the centre's signature, a head one seal names, a head of the witness's own that needs no showing again, a witness that alone signed the newest snapshot through two changes of the centre's key, two heads under one number, a head no older than a snapshot a quorum signed, a sealed head past the registry a new witness starts from, a registry taken on the old roster's word, a centre that changes its key with the roster, and a new witness without the manifest before. |

**Where the two differ.** Each difference is listed in `drive.py` and must occur exactly where a flow says. A listed difference that no flow shows fails the run. Against the model of commit `be93469` the list had four more: two seals from one witness, a seal with a list after one without, a second snapshot under a number below the head's, and the witness's own head shown without the centre's signature. Commit `388ae4c` changed the model in the first three and the text in the fourth, and this witness with it (findings 9, 13 and 12). A fifth, a catch-up without the operator's word, closed at `2ef0fe6`: the model's witness has an operator now, and the driver gives both the word (finding 7). The flows that showed them now expect the two to agree, and they do.

| Difference | Times | The model | The Rust witness | The text supports |
| --- | --- | --- | --- | --- |
| A catch-up dated ahead | 1 | Takes it | `StepAhead` | Both: "MAY refuse a snapshot dated more than 300 seconds ahead of its clock" (finding 8) |
| A catch-up that names a newer manifest, or the number held with another hash | 2 | Takes it | `ManifestNamed` | Both: "A witness MAY also apply rule 2" (finding 8) |
| A start or a catch-up by a party the manifest does not name | 58 | Takes it, and then signs nothing | `NotAWitness` | Neither. Nothing either signs differs (finding 10). |
| Two heads under one number, each with `d` seals | 1 | Takes the one with the larger hash | `History` | Both: 10.6, item 2, "the witness MAY go on from either, or start nothing" (finding 11) |

Two more differences are not in the table:

- **A `WitnessStart` that changes nothing.** For a centre the witness has signed for under its manifest, the model returns without a word and the Rust witness answers `Refused` (`AlreadyStarted`). For a centre that was started at once the model refuses for another reason. Neither changes anything, and the driver checks that at each such step (finding 14).
- **Which check comes first.** For an objection the model verifies the signature and then looks at the registry. The Rust witness looks at the registry first. Both refuse the same objections, and the reasons can differ where two checks fail. For a catch-up the model looks for a stop and then for the operator's word, and so does the Rust witness (finding 20).

What the driver does not compare:

- **A crash.** The model's witness is an object in memory. The harness reads every state back from its stored bytes after each change, and some flows restart a witness. What a crash costs at each point is tested against the fixture.
- **The server and the program.** The harness calls `handle` and `get`. The statuses, the store, the key file and the `catch-up` command are tested against the fixture.
- **SLH-DSA.** Both sides of the comparison sign with the stand-in.
- **An objection shown twice under two signatures.** Both stand-ins give one signature for one key and one statement. `tests/real.rs` shows it under SLH-DSA.
- **The bound at a start, and a manifest that is not in good order.** No flow builds a starting registry over the bound, and every manifest of the flows is one governance issued in order.

**The driver against mutants.** `model_driver/teeth.py` builds the harness from each mutation of the state machine, 251 of the 303, and runs `drive.py` against it. The driver fails on 197. It passes on the other 54, which the script lists by name, and on the unchanged crate built the same way. A listed mutant that the driver does fail fails the script, so the list cannot go stale. `cargo test` catches all 251.

| Where | The driver fails on |
| --- | --- |
| Who signs, and rules 1 to 3 | 9 of 10 |
| A witness shown two histories | 10 of 11 |
| Rules 4 to 6, signing again, what a signature keeps and spends | 27 of 34 |
| Rules 7 to 9 | 9 of 13 |
| Rules 10 to 14, the bound, counting, the last call | 40 of 45 |
| Catching up, starting late, the operator's word | 30 of 30 |
| The seals a new witness counts, and the head | 33 of 41 |
| The base, and the last call that is taken over | 13 of 20 |
| Manifests | 8 of 24 |
| Sealing | 5 of 8 |
| Objections, and what is served | 13 of 15 |

The 54 are of two kinds. Most are cases no flow builds. Every manifest of the flows is one governance issued in good order. No seal is for another centre, or has paired fields that disagree. No flow has a registry over the bound at a start, a call or a base that comes with signatures made under the wrong manifest, a call with leaves that are not its own, a snapshot beside the head's history that a quorum signed, two announcements past their dates in one registry, or a quorum's call for one key while a witness holds an objection to another. And both stand-ins give one signature for one objection. The rest are checks whose step another check also refuses, under a reason the model gives the same name: among them rule 5 for a date ahead, which rule 7 refuses too.

**Mutations.** `mutation_check.py` holds 303 mutations. Each puts one fault back in a copy of the crate, builds the tests, and runs each test binary with at most 4 GiB of address space, all of them within 240 seconds. A mutant that a limit stops is reported apart from one that a test caught, and does not count as caught. All 303 are caught by a failing test, none by a limit.

| Where | Mutations |
| --- | --- |
| Who signs, and rules 1 to 3 | 10 |
| A witness shown two histories | 11 |
| Rules 4 to 6, signing again, what a signature keeps and spends | 34 |
| Rules 7 to 9 | 13 |
| Rules 10 to 14, the bound, counting, the last call | 45 |
| Catching up, starting late, the operator's word | 30 |
| The seals a new witness counts, and the head | 41 |
| The base, and the last call that is taken over | 20 |
| Manifests | 24 |
| Sealing | 8 |
| Objections, and what is served | 19 |
| The stored state | 20 |
| The server and the store | 19 |
| The program | 9 |

Each change of this round has its faults in the list. A seal with a list is counted. The base is what `2q - n` of the seals checked, is taken without a quorum's signatures, or on signatures made under the manifest held. A witness at the base or past it is moved, and one behind it is not. A moved witness keeps its counts, what was settled, or every objection. A call is taken over without a quorum, off the witness's own history, or whatever its leaves. A count outlasts a manifest, or is stored without a signature of the witness's own. Rule 13 is asked of a missed snapshot, rule 14 is not asked of the snapshot signed, and neither is asked of a first signature under a manifest. A registry is served without the witness's signature under the manifest it holds. An objection is served for another site, or not at all. A catch-up is taken without the operator's word, or does not spend it. A stopped witness is started again by a manifest or by a command. And each refusal that went is put back: the table a snapshot names, one number with two hashes, a catch-up with no history.

So has each change after it. From `388ae4c`: the witness's own head is asked for the centre's signature again, or is the only head that needs one; the second of two histories is asked the hash it gives the manifest before the witness looks for two histories, or may name a newer manifest; a catch-up is asked half of rule 2. From `2ef0fe6`: a manifest keeps what the witness's own signature settled; a quorum's call ends only the objection under the date called, none under a later date, or every objection for the site to whatever key; the operator's word is asked before the stop, or after the signatures are counted; rule 14 goes by the witness's clock; and a snapshot signed again is held to the leaves sent with it.

The first pass of this round, of 294, left seven mutants alive. Six are caught now, by four new tests and one made stronger: a catch-up keeps an objection only under the key that signed it, a call met as a missed snapshot settles only on signatures made under the manifest held, a snapshot off the head's history is no base and no call whoever signed it, a call that comes with another registry's leaves settles nothing, and a state with two objections for one site is refused. The seventh, a witness that signs twice and counts twice, changes no answer, and went to the list below. The second pass, of 293, left none. The pass after the changes of `388ae4c` and `2ef0fe6`, of 303, left none: it was started after the last edit of a source or a test.

Three checks have no mutation, because removing each changes no answer:

- Rule 11 looks up the count by site, key and date. The stored state holds one count for a site, and it is the registry's, so the key and the date always match.
- `from_bytes` asks that nothing follows the last part. The comparison with what the program would write refuses the same states.
- A snapshot's witness signatures are counted once for each `witness_id`, and a manifest's once for each `key_index`. The decoder has already refused a list that names either twice.

## Findings

Each is a place where the text of Draft 0.8, or of the profile, did not say what a witness does, said it in two places, or said it and the model did otherwise, as the text stood at commit `342e270` and the model at `be93469`. Commit `388ae4c` settled findings 1 to 6, 9 and 11 to 13, and each says how. Two of them changed this witness: 1 and 12. Commit `2ef0fe6` settled finding 7. Findings 8, 10 and 14 to 19 stand as they were, and finding 20 is new with `2ef0fe6`.

**1. The second snapshot of two histories, and the manifest it names (10.3, 10.5). Settled: the text stands, and the model and this witness changed.** 10.3: "The second is held to this much: its centre is active and not stopped (rule 1), it names no newer manifest than the reader holds, and the centre's signature verifies under the key that manifest gives. Its date, its table and the hash it names for the manifest are not asked." The model's witness asked rule 2 whole before it looked for two histories, the hash too, and so did this one. 10.5 now says of a witness: "It asks it for the centre's signature before it asks what hash the snapshot gives the manifest, as 10.3 has it." Both now refuse a snapshot that names a newer manifest first (`ManifestNamed`, and nobody stops), then ask the centre's signature, then look for two histories, and ask last whether the snapshot names the manifest held by another hash. So a second snapshot the centre signed under the number held, or one above it on another parent, stops the witness whatever hash it gives the manifest (`TwoHistories`).

**2. A second history shown in a catch-up (10.5). Settled: the text now says what the witness does.** A catch-up can show a snapshot under the number of the one the witness holds, with another hash and the centre's signature. The text did not say whether that stops the witness. It does now: "A catch-up or a start that brings a second history is refused, and the witness does not stop on it: it signs nothing off the history it holds either way." The witness refuses it (`Descent`), as the model does, and stops when it is asked to sign the second history.

**3. Item 3 of a start, and the stop (10.6, 10.5). Settled: the text now says what the witness does.** 10.6, item 3: "Two snapshots under one number, both signed by the centre, are proof that it keeps two histories (10.3), and nothing starts." The text did not say whether a witness that is shown the two at a start stops. The sentence of finding 2 covers a start: nothing starts (`Forked`), and the witness does not stop.

**4. A catch-up for a suspended centre (10.5, 10.6). Settled: the text now says what the witness does.** 10.5 said "The centre MUST be one its manifest names", and a suspended centre is one its manifest names. It now says: "The centre MUST be one its manifest names as active." The witness takes a catch-up only for an active centre (`CentreNotActive`), as the model does. So a witness that was never handed a `WitnessStart` for a suspended centre does not start it late, and has no seal to give for it.

**5. A policy table handed to a witness (10.10, 10.3, profile 7.2). Settled: the text now says what the witness does.** 10.10 said that "a centre and a witness take one as a reader does", of a manifest or a policy table. It now says: "A centre takes one as a reader does (10.3), and a witness takes a manifest so. A witness holds no policy table, and is sent none." This witness holds none, and answers `Refused` to a `PolicyMessage`, as to any type it does not serve.

**6. One objection under two signatures (10.7). Settled: the text now says what the witness does.** An owner can sign the same objection twice, and under SLH-DSA the two signatures differ. The text did not say which a witness then holds and serves. It does now: "Given the same objection again under another signature, it keeps the later." So does this witness, and the model.

**7. How the operator's word is given (10.5, profile 7.2). Settled at `2ef0fe6`: the text now says what the witness does.** The text said "A witness SHOULD catch up only at its operator's word", and not how many catch-ups a word is for, or whether one that is refused spends it. The model had no operator, and its witness took every catch-up that passed. The outside review showed what that costs (`raced_catch_ups`). The text now says: "A witness MUST catch up only at its operator's word: one catch-up, for one centre, for each word. No message gives the word. A catch-up that is refused spends none, and a new manifest ends none." The profile: "The word is given at the witness, and no request carries it." That is the flag this witness had: for one centre, in the stored state, set by a command while the server is down, and spent by one catch-up that is taken ("The operator's word", above). The model has it too (`allow_catch_up`), and the difference is closed.

**8. The two MAYs of a catch-up (10.5).** "A witness MAY also apply rule 2, and MAY refuse a snapshot dated more than 300 seconds ahead of its clock." The model's witness does neither. This witness does both (`ManifestNamed`, `StepAhead`), as it did before the text gave the choice.

**9. Two seals from one witness (10.6). Settled: the text and the model now have what the witness does.** The model counted the later of two different seals from one witness, and this witness counted neither. The text now says: "where two seals of one witness for one centre remain and differ, neither is counted. The same seal given twice is one seal." A seal with a list is "a seal that was not given", so one that follows a seal without a list from the same witness leaves that first seal counted whole. The model counted the first for the head and forgot what it names as checked. It now does both as this witness does, and the two differences are closed.

**10. A party the manifest does not name (10.5, 10.6).** 10.6 says what "a witness" of a new roster does, and 10.5 that a witness catches up to what "a quorum of its own roster signed". A key that the manifest held does not name has no roster. In the model it starts a centre, or catches up, and then signs nothing. This witness refuses both (`NotAWitness`), keeps nothing, and seals nothing when it takes a manifest. The text should say that only a key the manifest names starts, catches up or seals.

**11. Two heads under one number (10.6, item 2). Settled: the text allows both.** With six witnesses and a quorum of four, `d` is two: two seals can name one snapshot under a number and two another, neither shown with the centre's signature, and all three conditions hold for both. The text now says: "Where all of that holds for two heads under one number, the witness MAY go on from either, or start nothing. Fewer than `d` dishonest witnesses bring that about only if the centre signed both." The model takes the one with the larger hash. This witness starts nothing (`History`). It is the one difference at a start that is still listed.

**12. The centre's signature on the witness's own head (10.6, item 2). Settled: the model was right, and the text and this witness changed.** The first condition was asked of "the sealed heads and its own". The model asked it of the sealed heads only, and this witness of its own head too. A witness that alone signed the newest snapshot has, after two changes of the centre's key with nothing published between, no key that verifies its head and no seal but its own that names it: it could never start that centre again. The text now says: "The witness's own head needs neither: this was asked when the witness took it." This witness asks neither the centre's signature nor `d` seals of its own head. It still needs the snapshot itself where the seals name an older one, to see that they lie under it (`History` without it), as the model does. The schedule of the model's test is `a_witness_that_alone_signed_the_newest_snapshot_starts_again_after_the_centres_key_changed_twice` in `tests/handover.rs`.

**13. A second snapshot under a number below the head's (10.6, item 3). Settled: the model was wrong and is fixed, and the text says it in so many words.** The model looked under the head's own number and under none below it: in `_counted` the snapshots were filed by number and hash, and the walk down the head's history asked for them by hash alone, so it ended at the head. Item 3 now reads "the head's own number or any below it", and the model walks the whole history. This witness looks under every number of the head's history that it is shown (`Forked`), as before.

**14. The answer to a `WitnessStart` that changes nothing (10.6, profile 7.2).** "Once it has signed for the centre under its manifest, a `WitnessStart` changes nothing." The same holds for a centre that was started at once. The profile answers a `WitnessStart` with "Empty, or `Refused`". The model returns without a word. This witness answers `Refused` (`AlreadyStarted`). The text should say which.

**15. A seal whose paired fields disagree (12.1, 10.6).** A seal with a number and no hash, or a hash and no number, names no snapshot. 12.1 leaves such pairs to "whoever acts on the structure". The witness treats it as a seal that was not given. 10.6 should say so beside "a seal that cannot be read".

**16. Which seals stand in for the centre's signature (10.6, item 2).** "Failing that, `d` of the seals name it or a snapshot that descends from it." The counted seals are defined two lines later, and by this head. The witness counts, for this, any seal it was given whose head is that snapshot or is shown to descend from it. What a seal names as checked does not count. The model counts the same seals. The text should say that these are seals of any witness of the roster before, and that a seal names a snapshot here by its head.

**17. The witness's own head, when it is started again (10.6, item 2).** A witness that was started and has not signed is bound to the head of that start, which one seal may have named. At the later start that head is "its own", and every head it finds must be that one or descend from it: "It moves on and never back." The text should say that a head taken at a start is the witness's own from then on.

**18. How long a seal is served (10.6, profile 7.2).** The profile gives the path and no end. The witness serves the seals addressed to the manifest it holds, and replaces them when it takes the next. The text should say until when a seal must be served.

**19. A body that cannot be read (profile 3.2).** The profile gives 503 to a server that cannot store, and `Refused` to a body that does not decode. A connection that breaks while the body is read has no status there. The server answers 400.

**20. Which refusal a stopped witness gives to a catch-up it has no word for (10.5).** Both hold: the witness "signs nothing more for that centre", and it catches up "only at its operator's word". The text does not say which is answered. The model looks for the stop first, and so does this witness now (`Stopped`): no word of the operator's undoes a stop. It answered `CatchUpOff` before. Nothing but the reason in the log differs.

**What `2ef0fe6` changed in this witness, beside finding 7.** These were not findings of this crate: the outside review found them in the model, and the witness did as the model did.

- What a witness's own signature settled ended with nothing. It now ends with the manifest: "What a witness's own signature settled ends with the manifest. Only a last call that a quorum signed crosses to the next roster (10.6)." Kept, three witnesses that were no quorum of five were a quorum of four under the next manifest (`shrunk_roster`).
- A quorum's last call ended the objection under the date called. It now ends "every objection it holds to that key for that site, under whatever date". In this witness that can differ only where the call is met as a missed snapshot: an objection it holds is to an announcement its registry shows, so at a catch-up or a start the registry it lands on has already decided.
- Four places the text made plain already held, and each now has a test and a fault that pin it: a snapshot signed once more under the same manifest gets the same signature with nothing asked and no leaves read, a catch-up is numbered above the head, a call that comes to a start without its leaves settles nothing and refuses nothing, and rule 14 compares the date with the snapshot's time. A `WitnessRequest` whose last snapshot comes without leaves does not decode (12.11), so the leaves of a snapshot signed again are sent and not read.

The text of commit `342e270` settled the rest of the list before it. A witness holds no table and signs whatever table a snapshot names. A stopped witness stays stopped, and nothing starts it again. Signing again is held to rules 1 to 4, and an objection is asked of a first signature under a manifest. A witness with no history catches up as any other does. Rule 8 compares numbers. An entry whose announced key is zero announces nothing. No rule has a witness act on a declared break. A manifest numbered 1 that names another is not begun from. A witness keeps its history through a manifest. A centre may send more snapshots than a witness missed, and with the signatures made under the manifest the witness holds. A new roster takes over no counts and no objections. A witness serves a registry only over its own signature. And a server that cannot store answers 503.

## Not done

- **No run against the real centre.** `centre/` has not sent this witness a request, and this witness has served no reader but the tests.
- **No TLS** in the server, and no address book: where a centre finds a witness is configuration (section 3 of the profile).
- **No passing of objections between witnesses of one roster** (10.11).
- **No shrinking of the state.** Every decision writes every centre's registry.
- **No word for more than one catch-up.** An operator whose witness must catch up twice for a centre stops the server twice.
- **No start from a manifest's hash.** The draft as it stands after commit `0779d63` lets a reader begin from the hash of a manifest and take the manifest from any centre. `init` is given the `Manifest`, or a `ManifestMessage` whose signatures it does not check.
- **No reading of a state of version 1.** A witness that ran the code before starts from `init`, or from its history by a `WitnessStart` or a catch-up.
