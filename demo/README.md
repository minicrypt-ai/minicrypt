# The demonstration

One run of Minicrypt, Draft 0.8, on one machine. It is a single-host demonstration on test keys made for the run: two centres on one machine show the protocol, not independence of operators.

`demo/run.sh` starts the compiled program of each party, carries a site and a device from their first keys to a WireGuard pre-shared key they both hold, and prints what it measured. Every key is real: SLH-DSA for every signature, X25519 with ML-KEM-768 for the hybrid exchange. There is no stand-in scheme and no test engine. Everything is on `127.0.0.1`.

| Party | Program | How many | Built from |
| --- | --- | --- | --- |
| Key centre | A release of `centre` (Elixir, PostgreSQL) | 2, centres 1 and 2 of operators 1 and 2, a database each | `centre/`, `bindings/elixir/` |
| Witness | `minicrypt-witness` | 4, quorum 3 | `witness/` |
| Site | `minicrypt-site`, `minicrypt-site-key` | 1 | `sitekit/` |
| Device | `mc` | 1 | `device/` |
| Governance | `demo-governance` | 3 keys, of which 2 sign | `demo/tool/`. A stand-in: see below. |

Four witnesses with a quorum of three: `2q - n` is 2, which a manifest must reach, and it is the smallest roster that goes on working with one witness away (10.6).

## What it does

Each step prints one line.

| Step | What happens | Sections |
| --- | --- | --- |
| 1 | Each centre and each witness makes its own key. The stand-in for governance makes its keys and signs manifest 1 and policy table 1. The centres take both. The witnesses take the manifest: a witness holds no table. | 10.2, 10.3, 10.10 |
| 2 | The site makes an identity key and an online key, signs its record, and sends it to both centres. Each centre fetches the record again from the site's own URL over HTTPS. The site takes a component from each centre and activates. | 10.7, 6.10 |
| 3 | Each centre publishes its first snapshot, and the four witnesses sign it. The site reads both snapshots and proves its own entry under each. It then reads its entry at each witness, under that witness's signature. | 10.2, 10.5, 10.3, 10.7 |
| 4 | The device begins from the manifest, reads the table and both snapshots, and enrols at both centres from a link. | 10.3, 6.2, HTTP profile 7.3 |
| 5 | The device pins the site: an answer from each centre, proved under a witnessed snapshot, and the site's own answer. | 10.8, 7.2 |
| 6 | First contact under profile F with a ticket from each centre. A sealed session in which the device sends two records of data and the site sends both back. An advance. A refresh, with a new ticket from each centre. | 7.5, 8.2, 8.3, 8.4 |
| 7 | Both ends export `Derive(PK_i, "MC1 wg psk", 32)` to a file, as one line of base64. The script compares the two files byte for byte and prints the SHA-256 of each, never a key. Where `wg` is installed it gives one file to each of two WireGuard interfaces as the pre-shared key, and they complete a handshake and carry one ping. A second pair with another key at one end must complete none. | 8.6 |
| 8 | The size of every message the script or `mc` carried, what the device fetched before the pin, the time of SLH-DSA, and the wall time. | 12.11, 5.5 |

The site's programs read and write each message as a file. The script carries the files to the centres and the witnesses with `curl`. `mc` speaks HTTP itself. The centres speak to the witnesses themselves.

## Running it

### In a container

```
demo/container.sh          # build the image if there is none, then run
demo/container.sh build    # build the image
demo/container.sh run      # run only
```

It needs `podman` or `docker` and nothing else: the image holds everything in the table of needs further down. The script takes the first of the two that answers `info`. The same by hand, from the root of the repository:

```
podman build -f demo/Containerfile -t minicrypt-demo .
podman run --rm --network none minicrypt-demo
```

A run prints what `demo/run.sh run` prints, and the container is removed when it ends.

| What | In the image |
| --- | --- |
| The build | `demo/run.sh build`, in a first stage that has Rust 1.99.0 beside `hexpm/elixir:1.20.5-erlang-29.1.3-debian-trixie-20261123-slim`. Of that stage the image keeps the six programs and the centre's release. |
| The run | `demo/run.sh run` as uid 10001, on a PostgreSQL cluster the script makes for itself. PostgreSQL 17.12, curl 8.14.1 with OpenSSL 3.5.9, wireguard-tools 1.0.20210914. |
| The context | The seven directories the build reads, 5 MB. `demo/Containerfile.dockerignore` names them. Both builders read it in place of `.dockerignore` at the root, which belongs to the centre's image. |
| The network | `--network none`: a loopback address and no other interface |
| The size | 565 MB |

| Setting | Meaning | Default |
| --- | --- | --- |
| `DEMO_ENGINE` | `podman` or `docker` | The first that answers `info` |
| `DEMO_IMAGE` | The image's name | `minicrypt-demo` |
| `DEMO_JOBS` | How many jobs cargo runs at once in the build | One for each core |
| `DEMO_PORT`, `DEMO_BENCH_RUNS`, `DEMO_KEX_TRUSTED` | Given to the run, with the meaning of the table of settings below | |

`DEMO_BUILD_DIR`, `DEMO_RUN_DIR` and `DEMO_KEEP` are not given to the container: the build is in the image, and the run directory goes with the container. An image is not built again because the sources changed: `demo/container.sh build` does that.

| What | Time |
| --- | --- |
| Fetching the two base images | 46 s |
| Build, with the base images present and no layer cached | 118 s |
| Of that, `demo/run.sh build` | 69 s |
| `demo/run.sh build` under `DEMO_JOBS=4` | 90 s |
| Run, three times | 68 s, 68 s, 68 s |

- **Where it was measured**: on the machine of "Time" below, under rootless podman 5.7.0, from `git archive` of commit `9f2d287` unpacked with these files beside it. That tree has no `.git`, and a run says so: `built from sources that are not in a git repository`. Built by `demo/container.sh` in a clone, it names the commit.
- **WireGuard.** The handshake of step 7 ran in the container in every run, with no option given to `podman run`. The container's user makes a user namespace and a network namespace of its own (`unshare -Urn`), and the interfaces are the host kernel's, whose `wireguard` module was loaded. It takes no capability: a run under `--cap-drop ALL --security-opt no-new-privileges` completed the handshake.
- **Where a container may make no namespace**, step 7 says `wg is installed, but this user may make no network namespace: no WireGuard handshake was tried.` and the run goes on to its end, with the two key files compared as before. Docker's default seccomp profile allows `unshare` only to a container that has `CAP_SYS_ADMIN`. A run under podman with that profile (`--security-opt seccomp=FILE`) printed the line above, completed all eight steps and ended with status 0.
- **What ran it**: rootless podman on x86-64 Linux, and Docker Desktop 29.9.3 on a Mac (arm64, 10 cores and 8 GB given to Docker). On the Mac the image was built from the same export with `docker buildx build` and the arguments of `demo/container.sh`, under `DEMO_JOBS=4`, in 161 s with the base images fetched. `demo/container.sh run` then ran it twice, in 66 s and 65 s: all eight steps, the two key files equal, status 0. Step 7 printed the line above and tried no handshake. Nothing else was tried: no Docker on Linux, no podman on a Mac.
- **An interrupt**, sent with `podman kill --signal INT`, ended a run in one second with status 130.

### On the machine itself

```
demo/run.sh          # build what is not built, then run
demo/run.sh build    # build only
demo/run.sh run      # run only
```

The script checks what it needs before it does anything, and names what is missing.

| Needed | For |
| --- | --- |
| Rust 1.91 or later, with `cargo`, and a C compiler | The four Rust programs and the centre's binding, which asks for 1.91 |
| Erlang/OTP 29.1.3 or later, Elixir 1.20 | The centre. An earlier `ssl` does not report the group of a TLS handshake, and the centre then issues no component. |
| PostgreSQL | The centres' databases. Either `PGHOST`, `PGPORT`, `PGUSER` and `PGPASSWORD` name one, or `initdb` and `pg_ctl` are installed and the script starts a cluster of its own in the run directory. |
| `curl` with a TLS library that has `X25519MLKEM768` (OpenSSL 3.5) | The site's component crosses a hybrid exchange, which is the one the table trusts. With another `curl` the script stops at step 2 and says so. `DEMO_KEX_TRUSTED=3` lets it go on, under a table that also trusts the classical exchange. |
| `openssl` | The TLS certificates of the run |
| `wg`, `ip`, `unshare`, `nsenter`, `ping` | Optional: the WireGuard handshake of step 7. Linux only. It needs no root: the script works in a network namespace of its own, made as root, as the user (`unshare -Urn`), or through rootless `podman` where a system forbids the second. Where any of this is missing, step 7 says so in one line and goes on. |

| Setting | Meaning | Default |
| --- | --- | --- |
| `DEMO_PORT` | The first of 40 ports on `127.0.0.1` | 47100 |
| `DEMO_BUILD_DIR` | Where the build goes | `demo/.build` |
| `DEMO_RUN_DIR` | Where the keys, states and logs of the run go. Removed at the end. | A new directory under `/tmp` |
| `DEMO_KEEP=1` | Keep the run directory. It holds every key of the run. | Off |
| `DEMO_BENCH_RUNS` | Signatures timed for each parameter set | 21 |
| `DEMO_KEX_TRUSTED` | The key exchanges the policy table trusts, as a number (5.9). With any other value than 2, step 1 says that the table is not the draft's. | 2: the hybrid exchange alone, as the draft has it |
| `DEMO_SOURCE` | At a build outside a git repository: what the sources are, for the line `built from`. `demo/container.sh` sets it. | `sources that are not in a git repository` |

- **What it leaves behind.** The build, in `demo/.build`, and two things the centre's binding writes beside its source: `bindings/elixir/priv/` and `bindings/elixir/native/minicrypt_nif/target/`. Git ignores all three. Nothing of a run is left.
- **Stopping.** The script stops every process it started, by process id, when it ends and when it fails. It drops the two databases it made, which are named `minicrypt_demo_…`, and no other.
- **When a step fails** the script stops there, says what failed, and prints the last lines of each program's log.
- **The network.** The build fetches crates and Hex packages. The run opens no connection that leaves the machine.
- **WireGuard.** The interfaces of step 7 live in a namespace that ends with the step. The host's network is not changed. `wg` is given each key through a pipe, because some systems confine it to `/etc/wireguard`.

## Time

Measured on one machine, from nothing: a new clone at commit `3912a47` with `demo/` beside it, no build directory, and empty caches for crates and Hex packages. Rust, Erlang, Elixir and PostgreSQL were installed.

| What | Time |
| --- | --- |
| Build: the four Rust programs, the tool, and a release of the centre with its binding | 74 s |
| Run, three times | 67 s, 68 s, 68 s |
| Build and first run together, as `demo/run.sh` with no argument | 2 min 23 s |

- **The machine**: AMD Ryzen 9 9950X, 16 cores, Ubuntu 26.04, Rust 1.99.0, Erlang/OTP 29.1.3, Elixir 1.20.5, PostgreSQL 18.6, curl 8.18.0 with OpenSSL 3.5.5, wireguard-tools 1.0.20250521.
- **The five minutes** are the build and the run together, on this machine. A machine with fewer cores builds more slowly. The run does not shrink below about a minute: a centre publishes at its tick, a minute after it starts, and the script waits for that.
- **Installing the tools** is not in either figure.
- The three runs used the same build. The second ran on a PostgreSQL cluster the script made for itself, the others on the one the environment named.

## What ran

`demo/run.sh` on 29 November 2026, on the machine above, at commit `3912a47`. `demo/` itself was not yet committed, which is what its fourth line says. The output is whole, but for the path of the build directory.

```
Minicrypt demonstration on one host: loopback only, test keys made for this run. Two centres on one machine show the protocol, not independence of operators.
2026-11-29 13:06:17 UTC, Linux x86_64
build: 74 s, in […]/demo/.build
built from commit 3912a47, with changes not committed in: demo; Erlang/OTP 29.1.3
1. Governance, by the demonstration's stand-in: 3 keys of which 2 sign. manifest 1, 2 of 3 governance keys sign, centres 1 (operator 1), 2 (operator 2), witnesses 1 (operator 101), 2 (operator 102), 3 (operator 103), 4 (operator 104), quorum 3. policy table 1 under manifest 1, kex_trusted 0b0010, flags 0, 0 breach rows. Both centres (the PostgreSQL the environment names, a database each) hold both, and the four witnesses the manifest.
2. The site localhost:47121 sent its record to both centres, each of which fetched it again from the site over HTTPS. It took a component from each over TLS 1.3 with X25519MLKEM768 (key exchange 1) and activated. centre 1: generation 1 in effect from epoch 498877. centre 2: generation 1 in effect from epoch 498877.
3. Each centre published a snapshot that holds the site, and the witnesses signed it. The site accepted both and proved its entry under each. It then read the same entry at each of the four witnesses, under that witness's own signature (10.7). centre 1 snapshot 1 at 1795957714, 3 leaves, manifest 1, table 1, the centre's signature present, witness signatures from [1,2,3,4]. centre 2 snapshot 1 at 1795957714, 3 leaves, manifest 1, table 1, the centre's signature present, witness signatures from [1,2,3,4].
4. The device began from manifest 1, given to it as a file, and read the policy table and both snapshots from the centres, checking every signature. It opened a link to each centre, fetched a network component over its own TLS connection and activated; kex is the key exchange that connection had (5.9): enrolled centre 1 account 900c637a31404098145e05109be00b48 level 1 kex 1. enrolled centre 2 account c77ca18bbb5db17a06ac5338139030e6 level 1 kex 1.
5. The device pinned the site from the answers of both centres, each proved under a witnessed snapshot, and from the site itself (10.8): pinned site e09d6c2dd4490908a1dcbc3d4f6df712 name localhost:47121 identity 6b3337b28569061ab0ebca94504867cc5fc25906edf97a5c9a15e40d625e99a0 profile F centres 2 site_asked true witnessed true record 1 online_keys 1.
6. First contact under profile F with a ticket from each centre: paired site e09d6c2dd4490908a1dcbc3d4f6df712 pairing 33b0beddd699daacb32d604a52e531df profile F mode hybrid level 1. In a sealed session the device sent 21 bytes and then 9, the site received both and sent both back, and the device read both, the second beside the state record of its advance. The device advanced to generation 2; the site: generation 2. A refresh with a new ticket from each centre: refreshed site e09d6c2dd4490908a1dcbc3d4f6df712 generation 3 profile F level 1; the site: generation 3.
7. Both ends exported Derive(PK_i, "MC1 wg psk", 32), the device at generation 3 and the site at generation 3. The two files are equal byte for byte. SHA-256 of the device's: 44c8e1349ab51b9592835519dd319c212486999d6e719679dead3def1f5915d4. Of the site's: 44c8e1349ab51b9592835519dd319c212486999d6e719679dead3def1f5915d4. WireGuard, in a network namespace of the script's own: two interfaces, the device's file as the pre-shared key of one and the site's of the other, completed a handshake and carried one ping. A second pair, with another key at one end, completed none in 3 s.
8. Measured in this run.

   Each exchange, in bytes of HTTP body. A GET has no body.
   step       between                 request                          bytes  response                bytes
   2          site, centre 1          SiteRegistration                 59819  (empty body)                0
   2          centre 1, site          GET of the site's URL                -  SignedRecord            59812
   2          site, centre 1          SiteComponentRequest             17169  SiteComponentReply         54
   2          site, centre 1          SiteActivateRequest                143  SiteActivateResponse      132
   2          site, centre 2          SiteRegistration                 59819  (empty body)                0
   2          centre 2, site          GET of the site's URL                -  SignedRecord            59812
   2          site, centre 2          SiteComponentRequest             17169  SiteComponentReply         54
   2          site, centre 2          SiteActivateRequest                143  SiteActivateResponse      132
   3          site, centre 1          GET /snapshot                        -  SnapshotMessage        149292
   3          site, centre 1          GET /site/<site_id>                  -  SiteAnswer              60162
   3          site, centre 2          GET /snapshot                        -  SnapshotMessage        149292
   3          site, centre 2          GET /site/<site_id>                  -  SiteAnswer              60162
   3          site, witnesses 1 to 4  GET /witness/1/snapshot              -  SnapshotMessage         59892
   3          site, witnesses 1 to 4  GET /witness/1/site/<site_id>        -  SiteAnswer                350
   3          site, witnesses 1 to 4  GET /witness/2/snapshot              -  SnapshotMessage         59892
   3          site, witnesses 1 to 4  GET /witness/2/site/<site_id>        -  SiteAnswer                350
   4          device, centre 1        GET /policy                          -  PolicyMessage           59621
   4          device, centre 1        GET /snapshot                        -  SnapshotMessage        149292
   4          device, centre 2        GET /snapshot                        -  SnapshotMessage        149292
   4          device, centre 1        ComponentRequest                     8  ComponentReply             54
   4          device, centre 1        ActivateRequest                    123  ActivateResponse          160
   4          device, centre 1        ExchangeRequest                    308  ExchangeResponse          308
   4          device, centre 2        ComponentRequest                     8  ComponentReply             54
   4          device, centre 2        ActivateRequest                    123  ActivateResponse          160
   4          device, centre 2        ExchangeRequest                    308  ExchangeResponse          308
   5          device, site            GET of the site's URL                -  SignedRecord            59812
   5          device, centre 1        GET /site/<site_id>                  -  SiteAnswer              60162
   5          device, centre 2        GET /site/<site_id>                  -  SiteAnswer              60162
   6 pair     device, centre 1        ExchangeRequest                    308  ExchangeResponse          308
   6 pair     device, centre 2        ExchangeRequest                    308  ExchangeResponse          308
   6 pair     device, site            FirstContact                      1697  FirstContactResponse    18477
   6 pair     device, site            SessionOpen                         54  SessionAccept              70
   6 pair     device, site            Record                              57  Record                     73
   6 sign-in  device, site            SessionOpen                         54  SessionAccept              70
   6 sign-in  device, site            Record                              70  (empty body)                0
   6 sign-in  device, site            Record                              58  Record                     70
   6 sign-in  device, site            Record                              57  Record                    131
   6 sign-in  device, site            Record                              49  (empty body)                0
   6 refresh  device, centre 1        ExchangeRequest                    308  ExchangeResponse          308
   6 refresh  device, centre 2        ExchangeRequest                    308  ExchangeResponse          308
   6 refresh  device, site            SessionOpen                         54  SessionAccept              70
   6 refresh  device, site            Record                             530  Record                     73
   6 refresh  device, site            Record                              49  (empty body)                0

   What a device fetches from one centre before it pins a site (10.8, 12.11), as mc fetched it at steps 4 and 5:
   centre 1: SnapshotMessage with the signatures of witnesses [1,2,3,4] 149292 + SiteAnswer 60162 = 209454 bytes. The draft says about 210,000.
   centre 2: SnapshotMessage with the signatures of witnesses [1,2,3,4] 149292 + SiteAnswer 60162 = 209454 bytes. The draft says about 210,000.
   Beside it: PolicyMessage 59621 bytes, and ManifestMessage 60286 bytes, which this device was given as a file (689 without governance's signatures). The site's own answer: SignedRecord 59812 bytes.
   All that mc fetched: 358205 bytes in 3 answers at step 4, 180136 bytes in 3 answers at step 5.
   Roster of the manifest: 4 witnesses, quorum 3. The site's record lists 1 certificate, and each tree has 3 leaves.

   SLH-DSA through minicrypt-core on one thread of AMD Ryzen 9 9950X 16-Core Processor, median of 21. Signing is hedged and verifies before it returns (5.5).
   sig_alg  parameter set       signature bytes  sign        verify      runs
   1        SLH-DSA-SHA2-256s   29792            195.0ms     259.53µs    21
   2        SLH-DSA-SHA2-128s   7856             101.8ms     104.10µs    21
   3        SLH-DSA-SHA2-128f   17088            5.2ms       297.61µs    21

run: 67 s of wall time, from the first key to this line
```

- **All three runs** printed the same sizes, byte for byte, and the same eight steps. No time of SLH-DSA moved by more than 4% between them.
- **The centres ran on Erlang/OTP 29.1.3**, which the release carries with it (ERTS 17.1.2). The script checks the version before it builds.
- **The centres' own requests to the witnesses** are not in the table, because neither the script nor `mc` carries them. In each run every snapshot the site and the device read carried the signatures of all four witnesses, so each centre asked each running witness and was answered. In a run whose logs were kept, each witness logged one request from each centre, the last of them two seconds after the snapshot's date.
- **SLH-DSA beside the draft.** The draft gives 120 ms and 5.9 ms to sign with `sig_alg` 2 and 3 on this processor, without the signer's check of its own signature (5.5). This run measured 102 ms and 5.2 ms with that check in.
- **Nothing was left**: no process, no database named `minicrypt_demo_…`, no directory under `/tmp`, no network interface.

## What the demonstration sets that a deployment would not

| What | Why here | A deployment |
| --- | --- | --- |
| Governance is `demo-governance`: three keys in files beside the parties they govern | No program of the tree is governance. The draft says what it signs, not how it keeps its keys. | Keys held apart by the people who govern |
| Both centres, all witnesses, the site and the device are one user's processes on one machine | So that one script can run them | Operators that share nothing. This run shows nothing about that. |
| `demo-governance snapshot-key` makes each centre's snapshot key | The centre reads the seed from a file and has no command that writes one or prints its public half | The centre's operator makes it and tells governance the public half |
| One certificate authority made for the run signs the TLS certificates of both centres and the site | `localhost` has no certificate of the web's | Certificates of the web |
| `Centre.Registry.Fetch` is set on the VM's command line: `allow_private: true`, and `cacertfile` the run's authority | A centre validates a new name by fetching the site's URL (10.7). A release refuses a loopback address and trusts the system's roots, and has no setting for either. | Neither is set |
| `demo-util tls-front` ends TLS in front of the site | `minicrypt-site serve` speaks plain HTTP, and a centre fetches a site's record over HTTPS only | The site's web server or proxy |
| The centres reach the witnesses over plain HTTP | `minicrypt-witness` speaks plain HTTP. What it takes and serves is signed. | A proxy with TLS in front of each witness |
| The script chooses the group of the TLS connection the site's component crosses, and tells the site which it was | The site's programs carry files. Whoever carries them knows the connection. | A site's client reads the group from its own TLS library |
| The site runs with `--echo` | So that data crosses the session both ways | The site's application |
| The centre is built without its page assets | The demonstration uses no page. The centre logs one line about it at start. | `mix assets.deploy` |
| The first snapshot is published at the centre's first tick, a minute after it starts | The run does not wait an hour | A snapshot each hour |

## Findings

Each is something the run showed that reading had not. A finding names the programs, the message, what each did, and the sentence that decides.

| # | Between | What happened | What decides | Now |
| --- | --- | --- | --- | --- |
| 1 | `mc` and the policy table, at a refresh | `mc` at commit `73174a4` made its TLS connections with rustls and ring, which has no hybrid group. Both its network components crossed `X25519` and were recorded as key exchange 0. The table trusts key exchange 1 alone. First contact reached level 1 through its own hybrid exchange. `mc refresh` took a ticket from each centre, scored its record at 0 and stopped with `refused: Assurance`. Nothing reached the site. | 9.5: a leg counts only where policy trusts its key exchange, and a refresh has no exchange of its own (8.4). 7.1: "With no hybrid input the level is 0, and the default `min_assurance` of 1 refuses the request." Both programs did what the draft says. | `mc` offers `X25519MLKEM768` and prints the key exchange it recorded. In this run both components are key exchange 1, and the refresh commits at level 1 under the default table. The fact stands: a device whose TLS to its centres is classical makes a first contact at level 1 and cannot refresh. |
| 2 | `minicrypt-site` and `mc`, in the response to an advance | The site sends what it has waiting for a session with its next answer. The echo of the device's last data record came back beside the state record that answers the advance: one response of 131 bytes, a state record of 73 and a data record of 58. The device opened both records and gave its caller the state alone. `mc` printed nothing for the data. | The HTTP profile, 6.1: a response "holds what those records are answered with, a state record for each advance or refresh among them, and any data the site has waiting for that session." The site was right. | The device gives its caller the data with the outcome of the advance. Step 6 sends two records and an advance so that every run crosses it. |
| 3 | `minicrypt-site wg-psk` and `mc wg-psk` | The site wrote the 32 bytes of the key. `mc` wrote them as one line of base64. | 8.6 is informative and names no form. `wg` reads a pre-shared key as one line of base64. | Both write that line (sitekit at `f152e0a`). Step 7 compares the two files byte for byte. |
| 4 | The first manifest, as each program takes it | A centre starts from a `ManifestMessage`. `minicrypt-witness init` takes a `ManifestMessage` or a `Manifest`. `minicrypt-site pin-manifest` and `mc sync --manifest-file` take a `Manifest`, and answer a `ManifestMessage` with `Malformed("type")`. `mc` also takes the hash, and finds the manifest of that hash at a centre. | 10.3: "A reader is given the manifest it begins from as configuration: the `Manifest` itself, or its number and its hash". "A program MAY take a `ManifestMessage` in its place and use the manifest in it: the signatures beside a manifest a reader begins from prove nothing, and are not checked." | Settled. No program is wrong. `demo-governance` writes both forms, and each program is given the one it takes. |
| 5 | The script and the witness, over the policy table | The script was written against the witness at `a175e4d`, which took a `PolicyMessage` and held a table of its own, and it sent each witness the table. The witness as rebuilt answers that message with `Refused`. | 10.3 as rewritten in `342e270`: "A witness holds no policy table and signs whatever table a snapshot names". The HTTP profile, 7.2: it "is sent none". | The script sends the witnesses the manifest and nothing else. |
| 6 | `wg` on Ubuntu, and a key file of either program | `wg` answered `fopen: Permission denied` when it was pointed at a key file in the run directory. Ubuntu's AppArmor profile for `/usr/bin/wg` lets it open files under `/etc/wireguard` and nowhere else. Both programs write the key to the file `--out` names, and have no other way to give it. | Nothing in the draft: 8.6 says what the key is, not how a client hands it to WireGuard. | The script gives `wg` each key through a pipe: `cat FILE \| wg set … preshared-key /dev/stdin`. A client on such a system does the same, or writes under `/etc/wireguard`. |

Two more things were measured outside the script, once, with a forwarder that logged what the centres sent to witness 1.

- Each centre sent that witness one `WitnessRequest` of 30,330 bytes and was answered with a `WitnessSignature` of 29,800.
- Neither centre fetched an objection. The run announces no replacement of a site's key, so there is none to ask for (10.7).

A centre asks its witnesses one after another. A reader that fetches `/snapshot` between two of them is given a snapshot with three signatures, which is a quorum here: 119,492 bytes, seen in one run. Step 3 waits up to ten seconds for the fourth before it counts bytes.

## What it does not show

- **Independence.** Two operators here are two numbers in a manifest.
- **Another system than Linux.** Every run was on the machine named above. The script has not run on macOS.
- **A roster that changes, a key that is replaced, a breach, a break.** One manifest, one table, one snapshot from each centre.
- **Profile T, symmetric-only mode, a code or a transfer.** The device enrols by link, and pairs once in hybrid mode under profile F.
- **A phone.** Every time printed is of the machine that ran the script.

## Files

| File | What |
| --- | --- |
| `run.sh` | The script |
| `container.sh` | Builds the image with `podman` or `docker`, and runs it |
| `Containerfile` | The image: a stage that runs `run.sh build`, and a stage that runs `run.sh run` |
| `Containerfile.dockerignore` | What the build of the image is sent: the seven directories it reads |
| `tool/src/governance.rs` | `demo-governance`, the stand-in for governance: keys, a first manifest, a policy table, a centre's snapshot key. Every structure and signature is `minicrypt-core`'s. |
| `tool/src/util.rs` | `demo-util`: TLS in front of the site, the timing of SLH-DSA through `minicrypt-core`, and two helpers that name messages and count bytes. It verifies nothing. |
| `tool/Cargo.toml`, `tool/Cargo.lock` | The tool's package. It depends on `minicrypt-core`, `rustls`, `getrandom` and `zeroize`. |
| `.gitignore` | Keeps `.build/` out of git |
