# sitekit: the site role of Minicrypt

This is the first implementation of a site: the party a device pairs with. It follows the text of *Minicrypt Protocol Specification (Draft 0.8)* and *Minicrypt over HTTP (Draft 0.2)*. It is written in Rust on `minicrypt-core`, which holds every formula and every layout.

It has four parts.

| Part | What it is | Where |
| --- | --- | --- |
| The state machine | Layers 1 to 5 of a site, with no socket, clock or randomness of its own | `src/state.rs`, `assoc.rs`, `contact.rs`, `pairing.rs`, `assurance.rs`, `reader.rs` |
| The offline half | What the identity key signs. Nothing in it touches the machine. | `src/offline.rs` |
| The facade | The one URL of the HTTP profile, the data of sessions, and the keys an application may have | `src/facade.rs` |
| Two binaries | `minicrypt-site`, an HTTP server with the operator's commands, and `minicrypt-site-key`, the offline tool | `src/bin/` |

The text was the only source for what a site does. Where it did not say, the code took the reading that accepts less, and the place was a numbered finding. The text has since decided all of the first 31: 26 in commit `7334910`, and findings 12, 14, 23, 30 and 31 in the draft as rebuilt after the eleventh and twelfth reviews (commit `342e270`). The code follows each decision, and no place carries the mark `UNSAID:` now. Eight places where that text was silent, or where the model did something else, are findings 32 to 39. Two of them, 34 and 39, were then decided in the text and in the model (commit `b23d1e9`), and the code follows both. In the other six the code does what the model does.

## The state machine

Every operation takes the time and the random bytes it needs as arguments. An operation that changes what is stored returns `Step { store, out }`. `store` is the whole new state. The caller writes it to the disk, and only then sends or acts on `out` (section 5.10). An operation that is refused changes nothing, and says which check refused it with one value of `Refused`. That value is for the site's own log: a peer is told `Refused` and no more.

Two refusals change something, and each comes inside a `Step` with the store to write first.

- A session record that opens is the peer's, whatever its content (8.2). It takes its place in the sequence and makes a pending pairing active before its content is refused. `Sessions::record` returns it as `Outcome::Unusable`, with the store that holds the active pairing. The caller writes the store and then answers `Refused`.
- "A site drops a request when its reply comes" (6.10). A reply that answers a request the site holds, and brings a component the site does not take, still drops the request. `component_reply` returns `Step { store, out: Err(..) }`: the store no longer holds the request, and `out` says why the component was refused. That is so for a component asked for too long ago or ahead of the clock, and for a reply that comes while the site holds a component or waits on a change: "A reply that comes while the site holds a component or waits is refused, and its request is dropped as any is."

| Layer | Section | Operations of `Site` |
| --- | --- | --- |
| 1 | 6.10 | `component_request`, `component_requests`, `component_asking`, `component_reply`, `component_forget`, `component_relayed`, `activate_begin`, `activation_requests`, `activate_finish`, `component_records`, `give_up`, `legs`, `tick` |
| 2 | 7.5, 7.7 | `first_contact` |
| 3 | 8 | `Sessions::open`, `record`, `data`, `close`, `sweep`. `Site::wg_psk`, `tls_psk`, `pairing_of_sid`, `delete_pairing`, `delete_unused`, `delete_all_pairings` |
| 4 | 7.1, 9 | `assurance`, `protected`, and in `assurance.rs`: `eval`, `score`, `renewed`, `counts`, `stricter`, `View::touches` |
| 5, online | 10.3, 10.7, 10.8 | `pin_manifest`, `take_manifest`, `take_policy`, `take_snapshot`, `take_answer`, `entry`, `read_witness`, `witness_readings`, `evidence`, `alerts`, `take_record`, `install_online_key`, `signed_record`, `registration` |
| 5, offline | 10.7, 10.8 | In `offline.rs`: `KeyFile`, `sign_record`, `sign_certificate`, `sign_grant`, `sign_withdrawal`, `for_witness`, `announcement` |

Sessions are held in `Sessions`, apart from `Site`. They are not stored: a restart ends them, and a device opens another (section 6.4 of the profile).

The identity key is never in `Site`. `Site::new` takes the 64 bytes of the public half, and the site takes its policy from a record that the identity key signed elsewhere. `minicrypt-site init` refuses a key file that holds the secret half.

## What is stored, and what a crash costs

The state is one value. `Site::to_bytes` writes all of it, under the magic `MCSS` and a version byte, now 2. Version 2 added the readings at witnesses, after everything version 1 holds. `Site::from_bytes` reads both, so a state file written before this change is still read, and is written back as version 2. It refuses any other version, and any bytes it cannot read to the end.

| Stored | Why |
| --- | --- |
| The name, the public identity key, the record held with its certificates, the online keys | 10.7, 10.8 |
| For each centre: the chain key with `g`, `E` and `E_eff`, the ticket key of the epoch before, each component request not yet answered with the time it was first built, a component in hand with `sk`, the time it was asked for, the time it came and each activation request built for it, a change that is scheduled with `m` and `sk`, the permanent record of each component | 6.1, 6.10 |
| Spent tickets, and the response to each first contact, until 600 seconds after the latest ticket expires | 7.5 |
| Each pairing: its mode, generation, pair key, policy, assurance records, and the day it was last used | 7.5, 8 |
| The manifest, the governance keys of the manifest before, the policy table, and for each centre the newest snapshot, the site's entry under it, and any proof of two histories | 10.3, 10.7 |
| For each centre and each witness of the roster: the number and time of the snapshot last read there, and the site's entry as that witness serves it | 10.7 |

The server writes the state beside the file, syncs it, renames it over the file and syncs the directory. A crash leaves the old state or the new one, whole.

| The machine stops | Before the state is stored | After it is stored, before the answer leaves |
| --- | --- | --- |
| A component request (6.10) | Nothing was sent. The site asks again. | The request is stored with its time. `component-resend` gives the same bytes, and the centre gives the same reply. |
| A component arrives | The component is not held. Over TLS the site sends its stored request again and gets the same reply, which was asked for at that request's time. A relayed one is handed over again. | It is held, and the request it answered is gone. |
| An activation request | Nothing was sent. The site builds its first request again, with a new nonce. | The request is stored and is sent again unchanged. |
| An activation response | The request is still stored. The site sends it again and the centre gives the identical response. | The new chain key, or the scheduled change, is stored. |
| A first contact (7.5) | No pairing was made and no ticket was spent. The device's retry is processed as new. | The retry gets the stored bytes. |
| The first record of a pairing, whatever its content | The pairing is still pending. The device opens another session, and its first record there makes the pairing active. | The pairing is active. |
| An advance (8.3) | The site holds generation `i`. The device heard nothing and finds that out in a new session. | The site holds `i+1`. The device finds that out in a new session, or from the state record that answers its next advance. |
| A refresh (8.4) | Nothing changed, and its tickets are not spent. The device keeps its pending key and learns from a new session that the site does not hold it. | The site holds the refresh key. The device learns that from a new session. |
| The hourly step of a chain key | The step is made again from the stored key. | The key before is gone from the state. |
| A manifest, table, snapshot, entry, reading at a witness, record or online key | It is taken again. All but the online key are public. | It is held. |
| The store itself fails | The decision was not made. The server answers 503 with an empty body and goes on from what the disk holds, as a restart would. Every open session ends. | |
| Any time | Every open session ends. Each costs its device one exchange. | |

Replacing a file does not erase the bytes it held. A key the protocol has deleted can stay in freed blocks of the disk until they are written over. The state belongs on an encrypted volume.

`Site::commit` copies the state, applies the operation to the copy, and swaps it in on success. So the whole state is copied and written once for each change. That sets the size this implementation serves: a site whose state is megabytes, not gigabytes.

### Several servers

This crate has one writer and builds no clustering. Section 6.6 of the profile and sections 5.10, 6.10 and 7.5 say what the state of a site with several servers needs.

| State | What it needs |
| --- | --- |
| Spent tickets and stored responses | One store for all servers, with an insert that fails if the entry is there (7.5) |
| A pairing's generation and pair key | One writer, or a compare-and-swap on the generation: an advance and a refresh are both that (8.3, 8.4) |
| `g`, `E` and the chain key for each centre | One authoritative store that every server reads (6.10). Only the operator's process writes it, apart from the hourly step, which any server can make and all make alike. |
| A session | One writer. Either the servers share it, or each session's requests go to one server: a request names its session in bytes 6 to 21 (6.6 of the profile). |
| The limit on pending pairings | One count for all servers |

`Site` is one value with one `commit`. Splitting it into those stores is the work a clustered site needs.

## The facade

`facade::Server` owns a `Site` and its `Sessions`. An application gives it each HTTP request and gets the response, a `store` to write first, and a list of events.

| An application gets | From | Section |
| --- | --- | --- |
| The response to a request of the one URL | `http`, `post` | Profile 3, 5, 6, 7.1 |
| The answer for a decision it could not store: 503 with an empty body, and the machine back at what the store holds | `not_stored`, `Http::not_stored` | Profile 3.2 |
| What happened: `Paired`, `Active`, `SessionOpened`, `Data`, `Advanced`, `Refreshed`, `Closed`, `Refused` | The events of each answer | |
| The application bytes of a session, and a way to send its own | `Event::Data`, `send`, `queued`, `close` | 8.2, profile 6.3 |
| `Derive(PK_i, "MC1 wg psk", 32)`, the WireGuard pre-shared key | `wg_psk` | 8.6 |
| `epsk`, its external identity `header \|\| sid_i`, and the context `site_id` | `tls_psk`, `tls_identity` | 8.6 |
| `cb` of a session | `channel_binding` | 8.7 |
| Each pairing's identifier, generation, mode, policy, standing and level | `pairings`, `assurance` | 9.5 |

It gets nothing else of the key material. No method returns a pair key, a session key, a chain key, a ticket key, a contribution or an online signing key, and no event holds a key.

The two keys of 8.6 are given only for a pairing that is active and whose level meets its stored `min_assurance`. They change at every `Advanced` and `Refreshed` event, so an application that hands a key to WireGuard hands it the new one then. The data of a pairing below its `min_assurance` arrives marked `protected: false`.

HTTP gives a site no way to speak first. `send` queues bytes for a session, and they leave in the response to that session's next request.

## The binaries

Both are built with `--features cli`. Keys come from files and go to files, which only their owner can read. Nothing prints or logs a key, or what a device sent.

`minicrypt-site-key` runs on the machine that holds the identity key.

| Command | What it does |
| --- | --- |
| `generate --alg 1\|2\|3 --out KEY` | Makes a key. 1 is an identity key, 2 and 3 are online keys. A file that exists is never written over. |
| `public --key KEY --out PUBLIC` | Writes the public half alone |
| `certificate --identity KEY --name NAME --online KEY --days N --out CERT` | Certifies an online key for at most 90 days, from its public half |
| `record --identity KEY --name NAME --version N --cert CERT --out RECORD` | Signs the site's record, with its policy, its modes and its carriers |
| `grant`, `withdrawal`, `announcement`, `cert-id` | An operator's grant, an objection to an announced key, the registration that announces a new key |

`minicrypt-site` runs on the server.

| Command | What it does |
| --- | --- |
| `init STATE --name NAME --identity PUBLIC` | Makes the state, under a name in the form of section 6.9. It refuses a file that holds the secret half of the identity key. |
| `serve STATE --listen ADDR:PORT` | Serves `POST` and `GET` of `/.well-known/minicrypt` |
| `record`, `online-key`, `registration` | Installs the signed record and an online key, and writes the `SiteRegistration` for a centre |
| `component-request`, `component-resend`, `component-reply`, `component-forget`, `component-relay`, `activate-begin`, `activate-resend`, `activate-finish`, `give-up` | The steps of section 6.10. Each reads or writes one message as a file. `component-reply` is given the request that the reply answers. |
| `pin-manifest`, `manifest`, `policy`, `snapshot`, `answer`, `witness`, `evidence` | What a reader of layer 5 takes, and the proof it keeps. `pin-manifest` takes the `Manifest` itself, and refuses one a reader does not begin from (10.3). `answer` and `witness` are told which centre was asked, and `witness` which witness (`--witness W`). |
| `status`, `pairings`, `wg-psk`, `tls-psk`, `delete`, `delete-unused`, `delete-all` | What the site holds, the keys of 8.6 as files, and the deletions of 8.8 |

The state file has one writer. `serve` holds a lock beside it. A command given while the server runs goes to the server through a socket beside the state file, and the server carries it out. The socket is closed to other users just after it is bound, so the state belongs in a directory that only the site's user can enter. If a store fails, the server answers that request 503 with an empty body, logs none of its events, and goes on from what the disk holds: the decision was not made, and every session is gone. A command that could not be stored is answered `the state was not stored: nothing was done`, and hands out no file. If the state on the disk cannot be read back either, every request gets 503 until it can.

`status` and the log of `serve` tell the owner what the site has to tell: each line begins `ALERT`. Among them are each witness of the roster at which the site's entry has not been read under the manifest held, and each announcement a centre or a witness shows, with its key and its date. `status` also lists each reading that counts.

`serve` speaks plain HTTP on the address it is given. A TLS carrier is a TLS terminator in front of it. It logs one line for each event, with identifiers and lengths. `--echo` sends a session's data back, for trying a client against it.

The binaries carry messages to and from a centre as files. They do not open the centre channel themselves.

## Building and testing

```
cargo test --features inspect,cli
cargo build --release --features cli
```

It needs Rust 1.89, for the lock on the state file.

`inspect` lets a test read keys out of a `Site` and set what layer 5 supplies without a signature. A build that handles real keys leaves it off.

Every refusal a site makes has a test of the refused case and of the nearest case that is not refused. A refused case also checks that the stored state did not change by one byte.

| Tests | Count | What they cover |
| --- | --- | --- |
| `tests/assoc.rs` | 31 | 6.10: a component over TLS and by relay, when it was asked for, one request for one reply, none asked for or taken while one is held or a change is waited on, activation, the two requests and their epochs, the chain and its ticket keys |
| `tests/contact.rs` | 39 | 7.5 and 7.7: the nine steps in their order, each refusal, the retry that gets the stored bytes |
| `tests/sessions.rs` | 27 | 8: sessions, records, a record that opens and cannot be used, advance, refresh and its policy, close, the limits of 5.4 |
| `tests/assurance.rs` | 13 | 7.1, 9 and 11.1: the level of a record, a breach interval, renewal, the stricter policy, the trusted set under a declared break |
| `tests/reader.rs` | 39 | 10.3, 10.4, 10.7, 10.8: where a reader begins, manifests, tables, snapshots, witnesses, proofs, the site's entry, what each witness of the roster serves, an announcement under a new date, giving up, the record, online keys |
| `tests/offline.rs` | 10 | What the identity key signs, and that each object decodes and verifies |
| `tests/facade.rs` | 19 | Profile 3, 5, 6 and 7.1, a decision that cannot be stored (3.2), and the keys of 8.6 |
| `tests/state.rs` | 11 | Every change comes with a store that reads back to the same bytes. A damaged state is refused, and a state of the version before is read. The names of 6.9. |
| `tests/cli.rs` | 1 | The two binaries from fresh keys to a session over TCP, a restart, a store that fails and comes back, and no key in any output |
| All | 190 | |

`tests/names.txt` holds 5,975 service names, each with what the key centre's check of 6.9 says of it: 437 taken and 5,538 refused. `tests/names.exs` writes it from `canonical?/1` of `centre/lib/centre/protocol/registration.ex`, read out of that file as it stands. A test holds `canonical_name` to every line, so the site and the centre take the same names.

## The model driver

`model_driver/drive.py` runs each flow twice at once: against the model's site and its `l5` reader, and against this site through `src/bin/harness.rs`, a binary that takes one command a line. The model's centres and devices make every message. Both sites are given the same bytes, the same random bytes and the same clock, and every reply and every stored value is compared.

The model is read at commit `b23d1e9`, out of git. It is not changed. Its messages are not those of section 12, so its site is first put on the layouts of `model/wire.py` (`wire_endpoints.py`, `wire_site.py`): each method is the model's own, line for line. Its signatures and its ML-KEM are made by the `openssl` command, so this site's are compared with a second implementation.

```
cargo build --features inspect --bin site-harness
python3 model_driver/drive.py --harness target/debug/site-harness
```

| Flow | Steps | Comparisons |
| --- | --- | --- |
| First components over TLS and by relay | 25 | 296 |
| When a component was asked for | 14 | 129 |
| A second generation and the change of epoch | 43 | 376 |
| First contact under T and F, each refusal of 7.5 and 7.7, the retry | 75 | 1,393 |
| Sessions | 27 | 162 |
| Advance | 17 | 147 |
| Refresh and its cancellation | 42 | 428 |
| A breach interval that touches a leg | 47 | 266 |
| One request for one reply, a declared break, a centre not in use | 51 | 323 |
| Layer 5: the site as a reader | 66 | 349 |
| Layer 5: the record, the online keys and the registration | 39 | 178 |
| Layer 5: giving up an activation | 34 | 281 |
| Layer 5: where a reader begins | 7 | 36 |
| Layer 5: what a witness serves | 17 | 65 |
| Layer 5: what the manifest and the table change below | 51 | 382 |
| The known differences, layers 1 to 4 and layer 5 | 18 | 70 |
| All 17 flows | 573 | 4,881 |

No comparison differs but the 5 kinds listed under "Differences from the model", which the run meets 7 times. The driver holds each side to what that list says of it, so a side that stops differing fails the run.

The three rules the model took after the eleventh review have a flow of their own. `held_request`: a second request built while nothing is held, a request refused while a component is in hand and while a change is waited on, a reply refused in each of those two cases with its request dropped, a relayed component refused 100 seconds before the change and taken 100 seconds after it, a request built in the first second of the epoch of the change, and a late reply that drops its request and is refused. `declared_break`: the table still names an exchange as trusted, and under the break a level 1 claim on it counts for nothing, a hybrid request is refused and a symmetric-only one is taken. `standing_centre`: a ticket of a centre the site has stopped using, alone and beside one of a centre in use, and in the layer 5 flow a ticket of a centre the manifest suspends and of one caught with two histories.

Where a reader begins has a flow too: seven manifests, each given to a new `l5.Reader` and to a site that holds none. Three that name none and are not numbered 1, and one numbered 1 that names another, are refused by both.

The model has witnesses that serve and no owner that reads them. So each reading this site makes at a witness is held to the model's own primitives: `l5.witness_message` and `l5.verify` for the witness's signature under the manifest held, and `l5.check_proof` for the entry.

Layers 1 to 4 are compared byte for byte: what each site sent, and what it then holds. A refusal is compared with the pair of reasons the flow expects, so the order of two checks is compared too. Layer 5 is compared by what each side takes, holds and tells its owner, since `l5.py` has its own layouts and signs with a MAC. Each field of the site's entry is compared, and what the offline tool signs is compared byte for byte with what `model/wire.py` writes and `openssl` signs.

The driver tests itself: `--spoil N` changes one character of this site's reply to the N-th command. Of 27 such runs, 26 ended in a difference. The other altered a reply to `alerts`, of which the driver reads the kind and one number of each alert.

The model has no close record, no session lifetime, no keys of 8.6, no `present` in an answer, and no owner that keeps what it read at a witness or refuses to walk a reading back. The driver compares none of those, and none of the HTTP profile. The tests cover them.

## The mutation pass

`mutation_check.py` puts one fault at a time into a copy of the crate and runs the tests. A fault that no test catches is a test to write.

```
python3 mutation_check.py --jobs 2 --threads 2
```

| Faults | Count |
| --- | --- |
| Guards read from the sources, each removed, cut down or moved by one | 201 |
| Faults put back by hand | 342 |
| Not run, each for a reason written in `mutation_check.py` | 7 |
| Run | 536 |
| Caught by a failing test | 536 |

The guards are read from the sources: every `if` that begins by refusing. Each is removed whole, each part of it is removed, and each comparison in it is moved by one. The faults by hand are what a guard does not show: a value not stored, a key not stepped, a signature counted without being verified.

The first pass left 38 faults uncaught. Thirty-one got a test. Six are among the seven below. For one, the clause it removed was taken out of the code: it could never decide anything.

Each change that followed a decision of the text has its faults: the grammar of a name put back to what it was, a record that cannot be used left out of the sequence or its pairing left pending, a clock put back on a manifest and on a table, `present` read in a witness's answer, and a parameter read as part of the media type.

So has each change that followed the rebuilt draft. The trusted set of a table that declares a break is the table's again. A request stays when the component its reply brought is refused, a change that has come is still waited on, and a component in hand or a change waited on no longer holds. A reading at a witness counts on a signature that does not verify, on another witness's, on one made under the manifest the snapshot names, or at a witness the manifest does not name; it is not kept, or is kept for every witness, or outlives its manifest. A witness not read, an announcement at a witness, its key or its date is not told. The readings are not stored, or a state of the version before is not read. A decision that could not be stored is answered 500, with a body, or as a Minicrypt message; the machine keeps what it decided or its sessions; and in `minicrypt-site` the answer leaves as if stored, the operator is told the command was done, or the server stops. The faults in `src/bin/site.rs` are run against `tests/cli.rs`.

And each of the two decisions of commit `b23d1e9`. A reply refused while a component is held or a change is waited on keeps its request, or is taken. A reader begins from a manifest numbered 1 that names another, from one numbered higher that names none, or from one numbered 0 that names none; or it refuses every manifest not numbered 1, or every one that names another.

| Not run | Why no test can tell it from the code as it stands |
| --- | --- |
| The length of a signature the offline tool has just made is not checked | `minicrypt-core` verifies each signature it returns |
| The limit on epochs stepped at once, with `>` as `>=` on the first comparison | With the clock in the chain key's own epoch the difference is zero |
| A third activation request | It would be built in an epoch where `ActivationEpoch` refuses it first |
| Giving up on an entry read under a manifest before | A snapshot that stops being held loses its entry in the same step |
| A refresh with a hybrid input, at the second check of 8.4 | The decoder refuses it before `admit` sees it |
| A proof whose one leaf is of another registry | The decoder takes a leaf of registry 0 or 255 only with its fixed key, which is no site's |
| A count of stored items equal to the bytes left | No item is one byte long and no list ends the state, so the first item fails to read |

## Findings

The first 29 are places where the text did not say what a site does. Commit `7334910` decided 26 of them in the text, and the draft as rebuilt after the eleventh and twelfth reviews decided the other three: 12, 14 and 23. The table gives the sentence that decided each. Seven went another way than the code, or further, and the code was changed.

| | Section | What was open | Decided by | This site |
| --- | --- | --- | --- | --- |
| 1 | 6.10 | Whether a site that holds a component, or waits on a scheduled change, asks for another | "A site asks a centre for no component while it holds one from that centre unused, or waits on a change of generation there." | As before: `ComponentHeld`. |
| 2 | 6.10 | A `SiteComponentReply` names no request | "It answers the request on whose connection it came, and a site refuses one that answers no request it holds." | As before. The caller says which request the reply answers. |
| 3 | 6.10 | How long a request and its time are kept | "A site drops a request when its reply comes. It MAY drop any request 4,200 seconds after building it: no centre answers it later." | As before. The answered request goes. The others stay until the operator forgets them: the MAY is not used. |
| 4 | 6.10 | A component that arrives after both epochs in which a request may be built | "It refuses one that arrives after both epochs, and holds nothing of it." | As before: `ActivationEpoch`. |
| 5 | 6.10 | What an operator carries, and in what form | "An operator carries five things to the server: the `component_id`, `sk`, that time, and the hop and the key exchange the component came over, which the site states as `observed_hop` and `observed_kex`. How they are carried is the deployment's affair." | As before. `component-relay` reads `component_id` and `sk` from a file of 48 bytes, and takes the other three as options. |
| 6 | 6.10 | The last second of `TK_E` | The site deletes `TK_E` 900 seconds after epoch E ends: "it opens a ticket in the 899th second and not in the 900th." | As before. |
| 7 | 6.10, 10.3 | Whether the snapshot for giving up must be witnessed | "The snapshot need not be witnessed: the entry is the centre's own account of what it accepted." | As before. |
| 8 | 6.10, 10.7 | A snapshot that proves the site absent | A new row in the table of "Giving up", for a snapshot that "proves the site absent": the site "Keeps everything and tells its operator." | As before: `GiveUp::Absent`. |
| 9 | 6.9 | The grammar of a name | "It is one or more labels joined by single dots, 253 bytes at most. A label is 1 to 63 of the letters `a` to `z`, the digits and the hyphen, and neither begins nor ends with a hyphen. An IPv4 address has this form. An IPv6 address does not, and names no service." "`port` is 1 to 65535 in decimal with no leading zero." | Changed. It took a hyphen at the edge of a label, a label over 63 bytes and a host over 253. It refuses all three, in `Site::new` and in the offline tool. |
| 10 | 7.5, step 2 | What the profile in the head is checked against | Step 2 now reads: "the profile is 1 or 2". | As before: the decoder's check. |
| 11 | 7.1 | `min_centres` of 0 under T | "Under F a value below 2 is read as 2, and under T a value below 1 as 1." | As before. |
| 12 | 7.5, 10.3, 10.10 | No step of 7.5 refuses the tickets of a centre the reader has stopped using, or of a suspended one | Step 3 now ends: "Each is from a centre that is active in the manifest the site holds, and that the site has not stopped using (section 10.3)." | As before: `CentreInactive`. The model has the rule too (`standing_centre`), and the driver compares it. Finding 32 is what the sentence leaves open. |
| 13 | 10.8 | When a site may sign under a certificate | "A site signs under a certificate only inside its span, by its own clock. With no online key in date it signs nothing." | As before. |
| 14 | 11.1, 11.3 | What a site reads to know that a break is "the severe case" | 11.1: "A break is declared when the policy table sets bit 0 of its `flags` (section 12.10). While it is set, no key exchange is trusted: a reader takes the trusted set of such a table as empty, whatever its `kex_trusted` says." 7.5: "While the policy table it holds declares a break (section 11.1), a site MUST refuse a new pairing in hybrid mode, and a device builds none." | Changed. `BreakDeclared` is as before. The trusted set was the table's `kex_trusted` whatever the flags said. Under a declared break it is now empty: a level 1 claim counts for nothing, and a hybrid input adds nothing to a record. |
| 15 | 5.4 | The last second of a session | "Gone once 86,400 seconds have passed." "Discarded once 30 seconds have passed." | As before. |
| 16 | 8.2 | A record that opens and cannot be used | "A record that opens is the peer's, whatever its content. It takes its place in the sequence, and it makes a pending pairing active (section 7.5), before its content is refused." | Changed. It kept the count still and the pairing pending. Such a record is now `Outcome::Unusable`: it has its place, the pairing is active and stored, and the answer is `Refused`. |
| 17 | 8.6 | Keys for a pending pairing | "The keys of this section are given for an active pairing only: until a side has verified a record from the other, its peer has proved nothing." | As before. |
| 18 | 9.5 | What "unprotected" is | "Unprotected means three things. Its sessions still run, since a refresh travels in one. The site gives its application no key of section 8.6 for it. And the site tells the application so with any data of the pairing." | As before. `Event::Data` carries `protected`. |
| 19 | 9.5 | The comparison for `max_age_days` | "A record counts while fewer than `max_age_days` times 86,400 seconds have passed since its `established_at`." | As before. |
| 20 | 10.3 | A manifest or a table dated ahead | "Neither a manifest nor a policy table is held to the reader's clock. Governance signs both, and a reader that held one back would refuse every snapshot that names it." | Changed. It refused one dated more than 300 seconds ahead. `take_manifest` and `take_policy` now take no time at all. |
| 21 | 10.3 | A second manifest at the number a reader began with | "A reader that holds only the manifest it began with has no keys to check a second manifest of that number by. It refuses that one as not the next, and tells nobody." | As before: `ManifestNext`. |
| 22 | 10.3 | Which rules the second snapshot of a proof must pass | "The second is held to this much: its centre is active and not stopped (rule 1), it names no newer manifest than the reader holds, and the centre's signature verifies under the key that manifest gives. Its date, its table and the hash it names for the manifest are not asked." | As before. |
| 23 | 10.7 | What an owner checks of what a witness serves | "A reading counts only with the witness's signature under the manifest the owner holds, and a witness serves nothing else." "After a change of manifest it reads its entry at the witnesses of the new roster." | Changed. It reported the witnesses whose signatures verified and required none. `read_witness` is now told which witness was asked. It refuses a witness that the manifest held does not name (`WitnessUnknown`) and a snapshot without that witness's signature under the manifest held (`WitnessSignature`). A reading that counts is kept, and a new manifest drops them all. Finding 36 is what the sentences leave open. |
| 24 | 12.11 | `present` in a witness's answer | "A witness sends the proof alone, with `present` 0 whatever the proof shows." "Of a witness's answer the proof alone says which." | Changed. It refused a witness's answer that said 1 over a proof of absence. It reads `present` in a centre's answer only. |
| 25 | 10.7, 10.8 | A site's own record, dated ahead | "A site holds its own record and certificates to the same checks before it installs them: a centre would refuse what fails one." | As before: `DatedAhead`. |
| 26 | 10.7, 10.8 | A certificate that the record lists and that fails a check | The same sentence, and the centre checks "each certificate that the record lists and the registration brings (10.8)". | As before. The whole record is refused. |
| 27 | Profile 3 | Paths below a site's URL | "A site serves nothing below its URL: a request there gets 404." | As before. |
| 28 | Profile 3.1 | A media type with a parameter | "A parameter after it is ignored." | Changed. It answered 415. The type is what stands before the first `;`. |
| 29 | Profile 6.1 | Whether a faulty body has records before the fault | "A site first reads the whole body as a run of records of one session. If the body does not decode as one, or a record names another session than the first, the site answers `Refused` and no record of the body has any effect." | As before. |

Bringing the code to the decided text opened two places more. The rebuilt draft decided both.

| | Section | What was open | Decided by | This site |
| --- | --- | --- | --- | --- |
| 30 | 6.9, 12.10 | A host is 253 bytes at most and a port up to five digits, so a name in the form of 6.9 may be 259 bytes. The `name` of a record is 1 to 255 bytes. | "A service name is at most 255 bytes, which is what a site's record holds (section 12.10). A longer one names no site." | As before: `site_name` is the form and the 255 bytes together, and `Site::new` and the offline tool ask it. `canonical_name` is the form alone, and still takes a name of 256 to 259 bytes: `tests/names.txt` holds it to the centre's `canonical?`, which takes one too. Nothing in this crate asks `canonical_name` alone. |
| 31 | 5.4, 8.3, 8.4 | Nothing said what a site does with an advance or a refresh once it has sent its last record. | 5.4: "An advance or a refresh that reaches a site with no record left to send in that session meets one: the site applies nothing of it (sections 8.3 and 8.4)." | As before: `SessionSpent`. The record has its place in the sequence, nothing moves, and the answer is `Refused`. |

### Where the text is silent, or the model does something else

Each of these was met while the code was brought to the rebuilt draft and to the model at `be93469`. Findings 34 and 39 were then decided, and the last column says how. In the others the code does what the model does.

| | Section | The sentence of the text | What it leaves open, and what the model does | This site |
| --- | --- | --- | --- | --- |
| 32 | 7.5, step 3 | "Each is from a centre that is active in the manifest the site holds, and that the site has not stopped using (section 10.3)." | A centre that the manifest held does not name, and any centre while the site holds no manifest. In the model both are admitted: `l5.apply_manifest` counts as not in use the centres the manifest names and does not call active, and those the reader has stopped using. | As the model: only a centre that the manifest names as not active, or that the reader has stopped using, is refused. A ticket of a centre the site has no key at fails at step 4 whatever the manifest says. |
| 33 | 6.10 | "A site drops a request when its reply comes." | Whether the request is dropped when the component its reply brings is refused: asked for too long ago, or ahead of the clock. The model drops it first (`mc.Site._asked`): "whatever the site then makes of the component, no second reply answers it." | As the model. `component_reply` answers the refusal inside a step whose store no longer holds the request. A body that is not a `SiteComponentReply`, or a `kex` over 15, is no reply and drops nothing. |
| 34 | 6.10 | "A site drops a request when its reply comes." "A site asks a centre for no component while it holds one from that centre unused, or waits on a change of generation there. The centre would refuse it (below), and a second component would have the site discard an `sk` or an `m` that it may not discard." | A reply to a request that was built before the site held a component, and that comes while it holds one or waits on a change. The text spoke of asking only. At `be93469` the model kept the request and took nothing while a component was in hand, and dropped the request and took the component while a change was waited on. | Settled by commit `b23d1e9`, in the text and in the model: "A site takes none then either, by either path. It first makes a change whose epoch has come by its own clock: that one is not waited on. A reply that comes while the site holds a component or waits is refused, and its request is dropped as any is. An operator who is refused loses nothing, and brings the same component again when the site's clock has reached the change." This site refused the reply before and kept its request. It now drops the request: `component_reply` answers `ComponentHeld` inside a step whose store no longer holds it. A relayed component is refused as before, and nothing of it is held. The driver compares all of it, and no difference is left. |
| 35 | 6.10 | "...or waits on a change of generation there." | A change whose epoch has come by the site's own clock, where nothing has stepped the chain since. The model makes the change first: "a change that has come is not waited on" (`mc.Site.component_request`). | As the model, on a request, a reply and a relayed component: the chain is brought to the clock before the site asks whether it waits. |
| 36 | 10.7 | "So the owner reads its entry at each witness, under that witness's signature, and objects to every announcement it finds." "A reading counts only with the witness's signature under the manifest the owner holds, and a witness serves nothing else." | What else is asked of a reading, whether a later one may be walked back, and for how long one counts. The model has witnesses that serve (`l5.Witness.latest`, `l5.Witness.site`: only what the witness signed under the manifest it holds) and no owner that reads them. | The witness is of the roster of the manifest held, its signature verifies under that manifest, the snapshot is of the centre asked, and the proof holds under it. The centre's signature and the six rules of 10.3 are not asked: a witness serves the latest snapshot it signed, of whatever age. A reading numbered below the one held from that witness for that centre is refused (`SnapshotBelow`), so that an old reading shown again cannot hide an announcement. A reading counts until the manifest changes. |
| 37 | 10.7 | "After a change of manifest it reads its entry at the witnesses of the new roster." | Which entries are owed, and how often. Neither the text nor the model says. | A reading is owed at each witness of the roster of the manifest held, for each centre the site has a key at or a component for. The owner is told each one that is missing (`Alert::WitnessUnread`) until a reading counts, and all of them again after a change of manifest. No age is put on a reading: how often the owner reads is the owner's affair. |
| 38 | Profile 3.2 | "A server that has decided on a request and cannot store what it decided answers 503 with an empty body, whatever the message was. The failure is the store's, and no check's. A client treats it as silence and sends again." | What the server then holds. The decision is in its memory and not in its store, and the client will send again. The model has no transport and no store. | The decision was not made. `Server::not_stored` puts the machine back at what the store holds, as a restart would, and every session ends: a record of one may have moved a pair key that the store never held. If what the store holds cannot be read back, `minicrypt-site` answers every request 503 until it can. |
| 39 | 10.3 | "The first manifest is numbered 1 and names 64 zero bytes as the one before. A reader refuses to begin from a manifest that is numbered 1 and names another, or that is numbered higher and names none. A reader is given the manifest it begins from as configuration: the `Manifest` itself, or its hash, with which it takes the manifest from any centre. A program MAY take a `ManifestMessage` in its place and use the manifest in it" | The text and the model disagreed. At `be93469`, `l5.Reader` began from any manifest that `l5.parse_manifest` read. The decoder of 12.10 takes any `version` and `prev`. | Settled by commit `b23d1e9`: the model's reader now makes the refusal (`l5.Reader.__init__`), and so does this site. `pin_manifest` refuses both kinds with `ManifestFirst`, and the site can still be given the manifest it should begin from. As in the model, a manifest numbered 0 that names none is refused with those numbered higher. `pin-manifest` takes the `Manifest` itself, which is within the text, and neither a hash nor a `ManifestMessage`. |

## Differences from the model

The driver has met 16 kinds of difference from the model. Eleven are closed, and five stand at `b23d1e9`.

| Closed | Section | What differed | The text supports |
| --- | --- | --- | --- |
| A proof that names another manifest hash | 10.3 | This site asked rule 2 of a second snapshot under one number before it asked whether the centre had signed it, and kept no proof. | The model. This site now asks for the proof first, and the text now says so (finding 22). |
| A record that brings a certificate out of date | 10.7, 10.8 | This site installed a record whose listed certificate had ended, or was more than 300 seconds before its start. The model's centre refuses that record. | The model. This site now refuses it too (finding 26). |
| `min_centres` 0 under T | 7.1 | This site wrote 0 into the assurance record, and the model writes 1. | The model, since finding 11 was decided. This site reads 0 as 1. |
| A record that opens and cannot be used | 8.2 | This site refused it and changed nothing. In the model it takes its place and makes a pending pairing active. | The model, since finding 16 was decided. This site now does the same, and the driver compares the record after it. |
| A manifest or a table dated ahead | 10.3 | This site refused one dated more than 300 seconds ahead. The model takes it. | The model, since finding 20 was decided. This site now takes it. |
| Bit 15 of `kex_trusted` | 5.9, 9.3 | The model counted it where a table set it. | This site: "Bit 15 is never trusted." The model was corrected (`l5.trusted_of`). |
| A request while a component is held | 6.10 | The model's site built a `SiteComponentRequest` whatever it held, and kept every request for good. | This site, since findings 1 and 3 were decided. The model took the rule (`held_request`), and the two lists of requests kept are now compared as they stand. |
| Tickets of a centre not in use | 7.5, step 3 | The model admitted them. | This site, since finding 12 was decided. The model took the rule (`standing_centre`). |
| A declared break | 11.1, 11.3 | The model's site went on taking hybrid pairings. This site refused them, and went on trusting the exchanges the table named. | Neither as it was. The model took the rule (`declared_break`) and takes the trusted set as empty, and this site now does that too (finding 14). |
| A reply while a component is in hand | 6.10 | The model returned the activation request already built and kept the reply's request. This site refused the reply and kept the request too. | Neither as it was: "A reply that comes while the site holds a component or waits is refused, and its request is dropped as any is." Both now refuse and drop (finding 34). |
| A reply while a change is waited on | 6.10 | The model dropped the request and took the component. This site refused the reply and kept the request. | The refusal was this site's, and the dropped request the model's. Both now refuse and drop (finding 34). |

| Stands | Section | The model | This site | The text supports |
| --- | --- | --- | --- | --- |
| The order of the checks | 7.5, steps 3 to 7 | Opens each ticket and reads the replay store before it checks the set, and asks about `refresh_of` after the level | Makes the checks in the order of the nine steps | Both: "A site MAY make the checks of steps 2 to 7 in any order." |
| A pairing pending for 24 hours | 7.5 | Kept for ever | Deleted at 86,400 seconds | This site: "it is gone once 86,400 seconds have passed since the site stored it." |
| Signing before a certificate starts | 10.8 | No rule for the site | Signs nothing until the start | This site, since finding 13 was decided. |
| A quorum seen once | 10.3 | The same snapshot shown again with fewer signatures is no longer held as witnessed | The quorum stands for those bytes | Both: a reader that has counted a quorum "MAY go on counting that snapshot witnessed". |
| Giving up on an early snapshot that names another key | 6.10 | Says the entry is not the site's own | Says the snapshot is too early | Neither. Both keep everything, and both tell the operator of the other key. |

## What is not done

- **No run against the key centre or the device client.** This site has met the model's centre and device, and its own tests' stand-ins. It has not met `centre/` or `device/`.
- **TLS.** `serve` speaks plain HTTP, and nothing here ends TLS or reads the key exchange of a connection. On the TLS path of 6.10 the operator says which exchange the reply came over.
- **The centre channel.** The binaries read and write each message of 6.10 and 10.7 as a file. Nothing here sends one to a centre or fetches a snapshot.
- **Watching, beyond reading and telling (10.7).** What exists: the site reads its entry under each centre's snapshot (`answer`) and at each witness of the roster of the manifest it holds (`witness --witness W`). It tells its owner each announcement with its key and its date, so one that a centre gives a new date is told again as another. It names each witness of the roster not yet read, and all of them again after a change of manifest. `minicrypt-site-key withdrawal` signs the objection to one announcement, and with `--witness-centre N --witness-out FILE` wraps it in the `WitnessWithdrawal` for the witnesses whose registry shows it, which are the ones the alerts name. What does not exist: nothing here fetches a snapshot or an answer from a centre or a witness, sends a `Withdrawal` to a centre or a `WitnessWithdrawal` to a witness, or asks a witness what objection it holds. The site keeps no note of which announcements its owner has objected to, so it does not say that a centre has not given way: the owner sees that the announcement is still told after the next reading. The identity key is not on the server, so the server signs no objection.
- **Several servers.** The table under "Several servers" is what they need. None of it is built.
- **The operator's device on the relay path.** It builds the `ExchangeRequest` and keeps its time. That is the device's code, and this crate takes the five values it hands over.
- **Dropping a request by its age.** A site may drop a `SiteComponentRequest` 4,200 seconds after building it (6.10). This one keeps each until its reply comes or the operator forgets it, and keeps at most eight for a centre.
