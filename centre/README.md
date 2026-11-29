# Key centre 1

A Minicrypt key centre and its web site, as one Phoenix application.

It implements the centre's side of *Minicrypt Protocol Specification (Draft 0.8)*: sections 6
and 7, the centre's own part of section 10, and the wire format of section 12. It is served
behind the endpoint of *Minicrypt over HTTP (Draft 0.2)*.

The cryptography and the codec are not here. They are `Minicrypt.Core`, `Minicrypt.Core.Wire`
and `Minicrypt.Core.Layer5` in `../bindings/elixir`, a path dependency. This application is
the state machine around them, its storage, and three web pages.

## Running it

It needs Elixir 1.20 on OTP 29, PostgreSQL, a Rust toolchain (the binding builds a NIF) and,
for the model driver, Python 3 and this repository's git history.

```
mix setup                 # dependencies, the database, the assets
mix phx.server            # http://127.0.0.1:4000
```

```
mix test                                              # the ExUnit suite
PYTHONDONTWRITEBYTECODE=1 python3 model_driver/run.py -v    # the centre against the Python model
elixir mutation_check.exs                             # one fault at a time; a test must fail
```

Postgres is this machine's own server, as the user who runs `mix`, unless the standard
variables say otherwise: `PGHOST`, `PGPORT`, `PGUSER` and `PGPASSWORD` are used where they
are set. The databases are `minicrypt_centre_dev` and `minicrypt_centre_test`.

The driver reads the model out of git. Where there is no git, `--model DIR` names a directory
that holds `mc.py`, `l5.py` and `wire.py` as they stood at commit `2ef0fe6`.

The tests sign with SLH-DSA at its largest parameters, about 0.2 seconds a signature. Each
signature is kept in `tmp/signatures/`, so only the first run pays for it.

### The connection matters

Two replies carry a secret that only the connection protects: a network component for a
device and a component for a site on the TLS path. The centre sends them over TLS only, and
records which key exchange protected the connection (section 5.9). On a connection whose key
exchange it cannot learn it issues neither, and answers `Refused` (section 6.2, profile
section 4.1).

The identifier it records is that of the profile's table, which is by the code point of the
group in the IANA registry "TLS Supported Groups". `Centre.Carrier.of_code_point/1` is the
table and nothing else places a group:

| Code point of the group of a TLS 1.3 handshake | Identifier |
| --- | --- |
| 23 to 33, 41, and 256 to 260. Any version of TLS before 1.3, whatever the group. | 0 |
| 4587 to 4591 | 1 |
| 513 and 514 | 2 |
| Any other. ML-KEM-512 is one, alone (512) or in a hybrid. | 15 |

The centre learns the group in one of two ways.

**Its own TLS listener.** Set `CENTRE_TLS_CERT` and `CENTRE_TLS_KEY` to PEM files, and
`CENTRE_TLS_PORT` if 4443 does not suit. The listener speaks HTTP/1.1 only. The centre reads
the group from the connection's socket, and a stream of HTTP/2 has no socket of its own.
This needs an Erlang whose `ssl` reports the group of a connection. OTP 29.1.3 does. OTP
29.0.2 does not, and there the centre's own listener issues no component at all.

`ssl` reports a group by name and not by code point. The centre maps these names, which are
every group `ssl:groups/0` lists on OTP 29, and a test holds the map to the library's own
numbering:

| Name in `ssl` | Code point | Identifier |
| --- | --- | --- |
| `secp256r1`, `secp384r1`, `secp521r1` | 23, 24, 25 | 0 |
| `x25519`, `x448` | 29, 30 | 0 |
| `brainpoolP256r1tls13`, `brainpoolP384r1tls13`, `brainpoolP512r1tls13` | 31, 32, 33 | 0 |
| `ffdhe2048`, `ffdhe3072`, `ffdhe4096`, `ffdhe6144`, `ffdhe8192` | 256 to 260 | 0 |
| `secp256r1mlkem768`, `x25519mlkem768`, `secp384r1mlkem1024` | 4587, 4588, 4589 | 1 |
| `mlkem768`, `mlkem1024` | 513, 514 | 2 |
| `mlkem512` | 512 | 15 |

Any other name is placed with "any other code point", at 15.

**A proxy that ends TLS.** Set `CENTRE_KEX_HEADER` to a header name, and `CENTRE_KEX_PROXY`
to the addresses the proxy connects from, separated by commas. The proxy must remove that
header from what a client sends and write into it the group of the client's connection: its
code point in decimal with no leading zero, as `4588`, or `before-1.3` for a connection of
any earlier version of TLS. The centre places the code point by the table itself, so the
proxy needs no table. The centre takes the header from the proxy's addresses and from nobody
else. Without `CENTRE_KEX_PROXY` those are the loopback addresses. From the proxy, a request
without the header came over a plain connection, and any other value means the proxy could
not say: no component is issued.

In development a plain connection from this machine is let through and recorded as 15, the
identifier no policy trusts. That is what `plain: :loopback` in `config/dev.exs` does: the
development setting of the profile (4.1). It is off everywhere else, and a centre that runs
with it does not conform to the profile.

### Layer 5 settings

| Setting | Meaning |
| --- | --- |
| `CENTRE_SNAPSHOT_KEY_FILE` | A file that holds the seed of the centre's snapshot key: 96 bytes, or 192 hexadecimal characters. Without a key the centre publishes no snapshot. |
| `CENTRE_MANIFEST_FILE` | A `ManifestMessage` the centre starts from if it holds no manifest. A reader's first manifest is the one it was given (10.3): the signatures beside it are not checked. Its form is: one numbered 1 that names a manifest before it, or numbered higher that names none, is refused. |
| `CENTRE_WITNESSES` | Where each witness is reached: `1=https://one.example/.well-known/minicrypt,2=https://...`. Before a snapshot the centre asks those the manifest it holds names what objections they hold, and after it asks the same witnesses to sign. Across a change of witnesses it names the witnesses of both manifests: the seals are fetched from the roster before, and nothing else is asked of it. |
| `config :centre, first_manifest: :test, snapshot_key: :test` | Development and tests: the governance of test keys in `Centre.Layer5.TestGovernance`. Its seeds are public strings. |

A later manifest and a policy table are given to the centre with
`Centre.Layer5.learn_manifest/1` and `Centre.Layer5.learn_policy/1`, from a console. The
centre checks each as a reader does before it holds it.

### Other settings

| Setting | Meaning |
| --- | --- |
| `config :centre, :protocol, centre_id: 1` | This centre's number. Also `network_store_size` (256), `network_per_minute` (30), `tickets_per_account` (120) and `tickets_per_site` (20,000) per epoch, and `policy_version`, which a ticket states only while the centre holds no policy table. `max_announced` is how many announcements of a new identity key the registry shows at once: 32,767, or fewer if the centre allows itself fewer. It takes no more than 32,767 whatever is set (10.7). |
| `config :centre, Centre.Registry.Fetch, allow_private: false, cacertfile: nil` | For tests and development: fetch a site's record from a private address, and trust another root. |
| `config :centre, :validator` | Tests only: a function that stands in for the fetch of a site's URL. |
| `config :centre, :sweep, true` | The process that deletes on time, drops old leaves, publishes the hourly snapshot and asks the witnesses. Off in tests, which call it directly. |

## Deploying

The repository root holds a `Dockerfile` and a `.dockerignore`. The image is built from
`centre/`, `bindings/elixir/` and `core/`, for linux/amd64:

```
docker build --platform linux/amd64 -t minicrypt-centre .
```

| | |
| --- | --- |
| Build stage | `hexpm/elixir:1.20.5-erlang-29.1.3-debian-trixie-20261123-slim`, with Rust 1.99.0 copied from `rust:1.99.0-slim-trixie`. It makes a `mix release`. |
| What runs | `debian:trixie-20261123-slim` with the release in `/app`: 122 MB. No compiler, no Mix, no curl. |
| User | uid 10001, gid 10001. `/app` belongs to root: the centre reads its own code and cannot change it. |
| Commands | `/app/bin/centre start` (the default), `/app/bin/migrate`, `/app/bin/health` |
| Writable paths | None. It ran with a read-only root, no temporary directory and every capability dropped. |
| Postgres | 18. The tests and every run here used 18.6. |

The centre runs its own TLS listener with nothing in front of it. It reads the group of each
handshake from the socket, which needs OTP 29.1.3 or later: the image has it. Run in the image
against a real handshake, a `ComponentRequest` over `X25519MLKEM768` got a component recorded
with key exchange 1, and one over `X25519` or over TLS 1.2 got one recorded with 0.

### Every setting

| Setting | Meaning | Without it |
| --- | --- | --- |
| `DATABASE_URL` | `ecto://USER:PASSWORD@HOST:PORT/DATABASE` | The centre does not start |
| `DB_SSL` | `trust`: TLS to Postgres, with no check of the server's certificate. See below. | No TLS to Postgres |
| `POOL_SIZE` | Connections to Postgres | 10 |
| `ECTO_IPV6` | `true`: reach Postgres over IPv6 | IPv4 |
| `SECRET_KEY_BASE` | 64 characters or more, random. It signs the cookie that holds a page's CSRF token. No protocol secret is made from it. | The centre does not start |
| `PHX_HOST` | The host of the centre's origin, as a phone and a browser reach it | `example.com` |
| `CENTRE_ORIGIN_PORT` | The port of the origin, where it is not 443 | 443 |
| `CENTRE_ID` | This centre's number, 0 to 65535 | 1 |
| `CENTRE_TLS_CERT`, `CENTRE_TLS_KEY` | Two files in PEM: the certificate, with its chain, and its private key. With them the centre listens for TLS. | No TLS listener |
| `CENTRE_TLS_PORT` | The port the TLS listener binds | 4443 |
| `CENTRE_TLS_IP` | The address it binds. `::` is every address of both families. | `0.0.0.0` |
| `PORT` | The port the plain listener binds | 4000 |
| `CENTRE_HTTP_IP` | The address the plain listener binds | `127.0.0.1` |
| `CENTRE_SNAPSHOT_KEY_FILE` | A file that holds the seed of the snapshot key | No snapshot is published |
| `CENTRE_MANIFEST_FILE` | A file that holds the `ManifestMessage` the centre starts from | The centre holds no manifest and publishes nothing |
| `CENTRE_TEST_KEYS` | `public`: a demonstration. The governance of test keys gives the centre its manifest, its policy table and its snapshot key. Not with the two files above. | Off |
| `CENTRE_WITNESSES` | Where each witness is reached: `1=https://one.example/.well-known/minicrypt,2=...` | No witness is asked |
| `CENTRE_KEX_HEADER`, `CENTRE_KEX_PROXY` | For a centre behind a proxy that ends TLS ("The connection matters"). Not for a centre with its own listener. | No header is read |
| `ERL_FLAGS` | `+S 2:2` runs two scheduler threads where the machine has more cores than the centre should use | One scheduler for each core |

The image sets three more, and a deployment leaves them alone. `PHX_SERVER=true` opens the
listeners. `RELEASE_DISTRIBUTION=none` starts no Erlang distribution, so the node opens no
port but its two listeners, and has no remote console. `ERL_CRASH_DUMP_SECONDS=0` writes no
crash dump: a dump would hold the keys that were in memory.

The origin is one thing and the listener's port another. `PHX_HOST` and `CENTRE_ORIGIN_PORT`
say how the centre is reached from outside, and the link of "Add a phone", the endpoint each
page names and the address plain HTTP is sent on to are all made from them. `CENTRE_TLS_PORT`
is the port inside the container, which may be published under another number.

### The two listeners

| Listener | Binds | Serves |
| --- | --- | --- |
| TLS, HTTP/1.1 only | `CENTRE_TLS_IP`, `CENTRE_TLS_PORT` | The protocol endpoint, the three pages, `/health` |
| Plain | `CENTRE_HTTP_IP`, `PORT`: the loopback address | `/health`, for a check inside the container. A request for a component is refused there: the connection is plain. A request under another host name than `localhost` or `127.0.0.1` is sent on to the origin with a 301. |

In a container on a network of its own, the image listened on `0.0.0.0:4443` and
`127.0.0.1:4000` and on nothing else. So the TLS port is the only one another container
reaches.

The centre sends no `Strict-Transport-Security` header. The header binds a host name on every
port, and a centre on a port of its own may share its name with other services.

### Health

`GET /health` answers 200 with `ok`, on both listeners. It is no part of the protocol. It
reads no key, no file and no cookie, asks the database nothing, and leaves no line in the
log. It says the node runs and the listener answers. It does not say the database is there.

`/app/bin/health` asks the plain listener from inside the container and exits 0 on a 200. It
needs bash and nothing else. The `Dockerfile` names it as the image's `HEALTHCHECK`.

### The database

`/app/bin/migrate` brings the database to the schema of the release. It reads
`DATABASE_URL`, `DB_SSL` and `SECRET_KEY_BASE` as the centre does, and does not start the
centre. The two may start in either order: a centre that finds no tables asks again every
five seconds, and in the run here it held its first manifest five seconds after the migration.

The migration `20261129000002` lets a snapshot's row lose its leaves, and writes into each
row the number of the manifest the snapshot names, read from the snapshot itself. Run by
`/app/bin/migrate` in the image on a database that held 15 snapshots, it filled all 15.

The migration `20261129000003` adds the table of seals, `witness_seals`. It changes no row
that is there. It has been run on the test database, and on no other. An announcement that
an earlier release wrote has no dates before its own, no mark and no call, and is read so.

`DB_SSL=trust` is for a Postgres that takes TLS only and shows a self-signed certificate.

- It protects against someone who can read the traffic between the centre and Postgres. The
  chain keys and seeds the centre writes do not cross that network in the clear. In the run
  here all ten connections were TLS 1.3.
- It does not tell the centre that the server is the right one. Whoever can answer at the
  database's address, or stands in the path and changes the traffic, is taken for the
  database: it is sent every secret the centre writes, and it can hand the centre any state.
  So it is for a network on which nobody else can take that address.

No setting checks the certificate yet. Any value of `DB_SSL` but `trust` stops the start.

### Files, and who reads them

The centre runs as uid 10001. The certificate, its key, the seed of the snapshot key and the
manifest are files mounted read-only and owned by that uid, with mode 0400.

- A file that a setting names and the centre cannot read stops the start, with the setting's
  name in the message. So does a seed that is not 96 bytes or 192 hexadecimal characters.
- A key file or a seed file that its group or anyone else can read is named in a warning.
- Nothing of a file's content is logged.

### A renewed certificate

The certificate and its key are replaced in place. The centre reads both files once a
minute. Where either has changed, the next handshake gets the new certificate. The listener
is not restarted, and a connection that is open keeps the certificate it was made with.

In the image, a certificate written over in place was served 59 seconds later, and one moved
into place with an older date 56 seconds later. The tests replace both ways under a running
listener. Erlang's `ssl` alone does less: it kept serving the old certificate from a file
that was moved into place with an older modification time, 150 seconds on, on OTP 29.0.2 and
29.1.3 alike. A file written with a new time it did read again within that 150 seconds.

Replace the two files together. A handshake that falls between the two reads a certificate
and a key that do not belong together and fails, so after a change the centre looks again one
second later.

### A demonstration with test keys

`CENTRE_TEST_KEYS=public` gives the centre the governance of test keys in
`Centre.Layer5.TestGovernance`: three governance keys, a manifest that names this centre, a
policy table that trusts the hybrid exchange, and a snapshot key. Every seed is a string in
the source. Such a centre authenticates nothing. Each page says so in one line, and so does
the log as the centre starts. It needs no key file and no manifest file.

### With real keys

- **Its own Postgres cluster, on storage that can be destroyed.** The tables below hold chain
  keys and seeds. The centre overwrites each in the transaction that ends its life, but
  Postgres keeps old row versions until it vacuums, and its write-ahead log and any backup
  keep them longer. So the cluster is the centre's alone, nothing archives its log or backs
  it up to a place that outlives it, and its storage can be destroyed with it.
- **The path to Postgres.** `DB_SSL=trust` does not check the server. With real keys the
  database is reached over a network nobody else can answer on.
- **The seed of the snapshot key** is in a file and nowhere else: not in the database, not in
  the image, not in a setting's value, not in a log. `CENTRE_SNAPSHOT_KEY_FILE` names it. The
  centre reads the file when it starts and each time it signs, and keeps the key made from
  it in memory while it runs. Whoever reads the file signs snapshots as this centre. Keep it
  where uid 10001 alone reads it and where a copy of the database does not include it.
- **The manifest** comes from governance and names this centre with the public half of that
  key. A centre the manifest does not name publishes nothing. Run in the image with a random
  seed in a file and a manifest that named centre 7 with its key, the centre published its
  first snapshot under that key.
- **A later manifest or policy table** is given from a file, with the centre running or not.
  The centre checks it as a reader does.

  ```
  /app/bin/centre eval 'Centre.Release.learn_manifest("/run/centre/manifest-2")'
  /app/bin/centre eval 'Centre.Release.learn_policy("/run/centre/policy-2")'
  ```

### What a restart costs

The centre keeps nothing in memory that is not in the database or in a file it was given. A
stopped centre refuses nobody: a device or a site whose request got no answer sends the same
bytes again, and a request the centre did answer is answered again with the stored reply.

| | Measured in the image |
| --- | --- |
| From the stop signal to exit | 0.2 seconds, exit code 0 |
| From start to a 200 on `/health` | 0.6 seconds |
| The snapshot key made again from its seed | 16 to 18 ms |
| The hourly snapshot | Unchanged: the last one is in the database, and the next is due an hour after it |

Connections that are open when the centre stops are closed. A centre that is away for more
than an hour publishes late, and a reader holds its last snapshot stale until the next one.

### What it uses

Measured on the image, OTP 29.1.3, on a machine with 16 cores that other work shared, against
Postgres 18.6 on the same machine. Memory is the resident memory of the one process the
container runs, in MiB. The registry was filled for the measurement with one real site and
copies of its rows under other names, each with hashes of its own.

| | Measured |
| --- | --- |
| Memory at rest, 16 scheduler threads, over three starts and five minutes | 200 to 236 MiB. The container's own count was 167 to 182 MB. |
| Memory at rest, `ERL_FLAGS="+S 2:2"` | 194 to 196 MiB |
| Memory after 500 fetches of the snapshot and 200 requests for a component, a TLS handshake each | 215 MiB, from 212 before them |
| Memory of the centre the model driver runs, at its highest over the 68 flows it then had. That centre is not the release: it runs under Mix in the test environment. | 154 MiB |
| CPU time of one snapshot signature (SLH-DSA, 29,792 bytes) | 202 to 214 ms |

| Sites in the registry | CPU time of one hourly round | Memory at its highest in the round | One snapshot adds to the database |
| --- | --- | --- | --- |
| 1 | 214 to 222 ms | 118 MiB | 32,768 bytes (the row is 30,448) |
| 100 | 214 to 269 ms | 115 MiB | 45,875 bytes (the row is 43,336) |
| 10,000 | 323 to 370 ms | 234 MiB | 1,379,532 bytes (the row is 1,328,752) |

- Five rounds at each size. The CPU time is the Erlang runtime's, all threads. Postgres's own
  is not in it. No witness was configured: asking the witnesses adds a request to each. The
  memory is that of a process that did nothing else, which began at 111 to 118 MiB.
- This table was measured again after the round was changed, on an image built from these
  sources. The table above it was not.
- The round reads of each site the columns a leaf is made of, and not the site's record with
  its signature, about 30 kB. A site that has a new key announced is read whole, one at a
  time. Before that change the round read every row whole: 567 to 705 ms and 722 MiB at
  10,000 sites. The `sites` table was 302 MB and `site_certs` 298 MB at 10,000 sites.
- A snapshot is 292 bytes, its signature 29,792, and its leaves 42 bytes and 193 for each
  site, which Postgres compressed to about 130 for each site. A snapshot and its signature
  are kept for good: at 24 snapshots a day, 0.7 MB a day whatever the registry holds.
- Leaves are kept seven days and from the newest witnessed snapshot onward. By the sizes
  above, the 168 snapshots of seven days hold 0.04 MB of leaves for one site, 2.2 MB for 100
  and 218 MB for 10,000. That is arithmetic. The sweep that drops leaves was not run at
  these sizes, and Postgres gives the space back when it vacuums. A centre with no witnessed
  snapshot drops none: 33 MB a day at 10,000 sites.
- A witness's signature on a snapshot is a row of its own, with a signature of the same
  length. None was made in these runs.
- Memory at rest is the runtime's own: the centre keeps no table in memory. Two scheduler
  threads in place of sixteen changed it little.

## What is here

| Path | What it is |
| --- | --- |
| `lib/centre/protocol/` | The protocol engine. Pure functions: a message, the stored state, the time and a source of random bytes in; a reply and the new state out. `device.ex` (6.2, 6.4 to 6.8), `site.ex` (6.10), `ticket.ex` (7.3), `claims.ex` (9.3), `registration.ex` (10.7, 10.8), `env.ex` (the constants). |
| `lib/centre/service.ex` | One message in, one reply out, in one Postgres transaction with the rows locked. The only module that reads and writes the state of layers 1 to 4. Also what a fetch returns. |
| `lib/centre/registry.ex`, `lib/centre/registry/fetch.ex` | The registry of sites: a registration, a withdrawal and a grant, each in one transaction, and the HTTPS request that validates a name. |
| `lib/centre/layer5.ex`, `lib/centre/layer5/` | The manifest and the policy table the centre holds (`reader.ex` checks them), its snapshots and proofs, its snapshot key (`keys.ex`), what it asks the witnesses before a snapshot and its half of their round after one, with the start of a new roster (`witnesses.ex`), and the governance of test keys (`test_governance.ex`). |
| `lib/centre/store/` | The tables: enrolments, accounts, sites, their certificates and grants, manifests, policy tables, snapshots, witness signatures, witness seals. |
| `lib/centre/carrier.ex`, `lib/centre_web/carrier.ex` | What the centre records of a connection. |
| `lib/centre_web/minicrypt_plug.ex` | `POST /.well-known/minicrypt`, and the `GET` paths below it. Mounted ahead of the router, the session and the request logger. |
| `lib/centre/sweeper.ex` | Deletion on time, old leaves dropped, the witnesses asked for objections, the hourly snapshot, the witnesses' round. |
| `lib/centre/link.ex` | The link "Add a phone" shows. |
| `lib/centre/settings.ex`, `lib/centre/tls_files.ex`, `lib/centre/release.ex` | A centre in service: the files it is given, a renewed certificate, and what the release does with no Mix. |
| `lib/centre_web/health.ex`, `lib/centre_web/origin.ex` | `GET /health`, and the origin with its port. |
| `config/runtime.exs` | Every setting of "Deploying". |
| `rel/overlays/bin/` | `migrate`, `server` and `health`, copied into the release. |
| `../Dockerfile`, `../.dockerignore` | The image. |
| `lib/centre_web/` | The three pages. |
| `model_driver/` | The Python model against this centre over HTTP. |
| `mutation_check.exs` | The mutation pass. |

## What is implemented

**For a device (sections 6.2 to 6.8)**

- Network components (6.2): over TLS only and only where the key exchange is known, to a
  device that asked for one itself, from a store of fixed size apart from every other
  component, under a rate limit, with the key exchange recorded.
- How long an unused component waits (6.2): 600 seconds, or what its issue record says and
  30 days at most for an offline batch and a printed sheet. The seed is erased when the time
  has passed.
- Activation (6.4), with the checks in the order of 6.4: what time alone removes, the entry,
  `tag1` (counted, three void the entry), the observed values (not counted). The stored
  response is returned to an identical request while the account is pending, and deleted at
  the first exchange. A pending account is deleted after 24 hours, with its response.
- The centre channel (6.8): the ratchet, the counter, the same reply to a repeated request,
  refusal of everything else before it is opened, and the commit of state, chain key and
  stored response in one transaction.
- Requests inside the channel (12.6): Ping, Add component (6.6), Ticket (7.3), Relay site
  component (6.10), Transfer (6.7), Rotate revocation (6.5), Retire (6.8), Fetch, Present
  grant (10.8). Issue is answered with status 6.
- Transfer (6.7): a component of 600 seconds whose claim is resolved through the records of
  the account it came from (9.3). The old account closes at the new one's first exchange if
  the request asked for that. Closing an account ends a transfer nobody has finished.
- Revocation (6.5): every revoke request is answered with nothing, status 200 and an empty
  body, whatever it held (profile, section 8). A revoked account keeps nothing a request can
  be answered from. One case is not answered so: the store failed, and the centre does not
  know what the request held. That is status 503 (finding 55).
- Retirement (6.8): the chain key is erased and the final response kept 24 hours.

**For a site (sections 6.10 and 7.3)**

- A component over TLS: the online key's signature under a certificate the site's record
  lists, the certificate's dates, the clock window, the nonce, one unused component at a
  time, the same reply to the same request over the same key exchange.
- Activation, with the checks in the order of 6.10: `tag1`, the observed values, the epoch,
  `site_auth`. A first component is accepted in the epoch it names or the one before. A later
  one carries `site_auth` and the mix `m` and takes effect two epochs on.
- The hourly chain and the ticket key of each epoch. A chain key is overwritten when its
  epoch ends, and the chain is brought to the present before any step that reads it.
- The stored activation response, kept until the site activates a later component.
- Relay of a component to an operator who holds a grant of the site (10.8), with the
  operator's level written into the record. A grant is presented in the centre channel,
  checked against the identity key, its dates and the record's `grants_from`, and checked
  again at every relay.
- Tickets with both claims, `record_version` and `E_eff`, the limits per account and per
  site, and no record of which account asked for which site.
- During a break (11.3): no network component for a device, none for a site on the TLS path,
  no new name and no new identity key.

**Layer 5, the centre's own part (section 10)**

- Registration (10.7, 12.11). A `SiteRegistration` with purpose 1 registers a new name or
  brings a newer record under the identity key held. A new name is validated by a `GET` of
  the site's own URL. The centre keeps the certificates the record lists, each checked
  against the identity key (10.8).
- A new identity key (purpose 2): validated the same way, shown in every snapshot with the
  date it takes over, seven days after the first snapshot that shows it, and withdrawn by a
  `Withdrawal` under the key in use that names it. When it takes over, nothing of the old
  owner's is kept: not its key at this centre, not its certificates, not its operators.
  - A second request for a site that has one announced takes its place if it brings another
    key, and the next snapshot dates it seven days after its own time. A request for the key
    already announced changes nothing: the date stands, and so does the record announced.
  - The record under the new key carries a version of its own, whatever the old record's was.
  - A `Withdrawal` that arrives before the first snapshot shows the announcement is refused:
    the announcement has no date to name yet.
  - A replacement that falls due leaves a suspended entry suspended.
  - The last call (10.7). Past its date the announcement is shown once more. The change is
    made in the first snapshot after a quorum of the witnesses of the manifest held have
    signed, under that manifest, a snapshot dated later than the date. A snapshot dated at
    the date is no call. Signatures made under any other manifest are not counted.
  - Asking the witnesses (10.7, profile 7.1). When a snapshot is due the centre first asks
    every witness of the manifest it holds that it has an address for, for the objection it
    holds to each site that has a key announced, with a `GET` of
    `/witness/<centre_id>/objection/<site_id>`, and takes each `WitnessWithdrawal` as the
    owner's `Withdrawal`. No witness of an earlier roster is asked, and none that no manifest
    names. The witnesses are asked side by side. One that cannot be reached, answers too
    slowly or cannot be asked at all is left, and the snapshot is published without it.
  - A call that finds no quorum (10.7). A call stands for 3,600 seconds. A snapshot made
    sooner shows the announcement as it was, and a quorum on it serves as well as one on the
    call. The first snapshot dated 3,600 seconds or more after the call announces again,
    seven days on, if no snapshot dated later than the date has a quorum by then.
  - A new manifest (10.7). Whatever has a date later than the centre's clock when it takes
    the manifest is announced again in the next snapshot. Whatever has a date at or before
    it keeps the date, and is called once more under the new manifest.
  - The dates of a request (10.7). The centre keeps every date it gave a request, and takes
    a `Withdrawal` that names the announced key and any of them. When the announcement is
    withdrawn, gives way to a request for another key, or is made, its dates go with it.
  - The registry shows at most 32,767 announcements. A centre that shows that many refuses a
    request for a site that has none announced, and takes one for a site that has.
- The registry as a tree (10.4): each site's entry a leaf, between the two fixed leaves. A
  snapshot at least every hour (10.2), numbered, chained to the one before, naming the
  manifest and the policy table held, signed by the centre's snapshot key.
- A `SiteAnswer` for any `site_id`: the record with its proof, or the two leaves that show
  there is none.
- The manifest and the policy table (10.3): held, checked as a reader checks them, and served
  byte for byte as they were given. The centre begins from no manifest that is numbered 1
  and names another, or that is numbered higher and names none.
- Witnesses (10.5, profile 7.2), the centre's half: a `WitnessRequest` with every snapshot
  the witness has not signed, each with its leaves and with the witness signatures the
  centre holds on it that were made under the manifest now held, a check of each
  `WitnessSignature` before it is kept, and the signatures made under the manifest now held
  shown with the snapshot.
- What a centre keeps (10.5): every snapshot and the signatures on it, for good. The leaves
  of every snapshot of the last seven days, and of every snapshot from the newest one
  witnessed under the manifest held onward. Until one is witnessed under that manifest, from
  the newest witnessed under the manifest before. Each minute the sweep drops the leaves
  that are older than both. A snapshot is witnessed under a manifest when a quorum of that
  manifest's witnesses signed it under that manifest. With no such snapshot under either
  manifest, nothing is dropped.
- A witness that was away for longer than the leaves were kept is sent a request to catch
  up, and then one to sign (10.5, "Catching up"). The first carries the newest snapshot that
  a quorum signed under the manifest now held, with its leaves and those signatures, and the
  292 bytes of each snapshot between the witness's last and it. No request is built from a
  snapshot whose leaves are dropped. The centre sends it of its own accord. A witness takes
  it only at its operator's word (10.5, profile 7.2). The request to sign follows whatever
  the witness answered.
- A change of witnesses (10.6, 12.11, profile 7.2). After a new manifest the centre fetches
  the seals of the roster before, each with a `GET` of `/witness/<centre_id>/seal/<version>`,
  and keeps the first seal of each witness that a new witness would count: one for this
  centre, signed by a witness of the manifest before for the manifest held, with two empty
  lists, that names snapshots of this centre's own history. With seals of a quorum it builds
  a `WitnessStart`: the seals, the snapshot to start from with its leaves and the signatures
  made under the manifest before, the head with the centre's signature, and the 292 bytes of
  each snapshot between. Each witness that has signed nothing under the manifest held is
  sent the start, and then asked to sign from the snapshot it starts from. The newest
  snapshot is so signed again under the new manifest. Where no start can be built (too few
  seals, the leaves of the snapshot to start from dropped, more than 65,535 snapshots) the
  witness is asked to start late, by catching up.
- What it publishes, by `GET` (profile 7.1) and by Fetch in the centre channel (12.6, kinds
  2 to 6), the same bytes either way. A fetch it cannot answer is status 4, or status 5 where
  there is no snapshot or no policy table yet, and 404 to a `GET`.
- Suspension (10.7). While a site is suspended the centre issues no ticket for it, which it
  answers with status 2, and no component, over TLS or to an operator. It takes no request
  signed under one of the site's online keys and no grant for it. The site's record, an
  announcement and a withdrawal are taken as before, a component issued before the suspension
  is activated as before, and the site's certificates are handed over as before. The entry
  says "suspended" in the next snapshot. `Centre.Registry.set_status/2` suspends a site and
  ends it.

**The web site**

- A front page.
- **Add a phone.** The page shows a link and the centre's number, and makes nothing. A phone
  that opens the link fetches its own component over its own connection. No seed is on a
  screen.
- **Register a site.** The page says how a site registers itself, takes no upload, and looks
  a name up in the latest snapshot.

## What is not implemented

- **Issue** (`req_type` 2) and fetch kind 1. No account at this centre is an introducer:
  section 10.9 is not implemented. Issue is answered with status 6. A component for a channel
  other than the network exists in tests only, which write the row an Issue would have
  written. So `lineages` in a claim is always 0.
- **A witness.** The centre asks witnesses and checks what they return. A witness is another
  program. In this application's tests a witness is a stub: a function that takes what the
  centre would post and answers in the wire format, and, for the objections the centre
  fetches, also a listener on this machine that the centre asks with a real `GET`. In the
  model driver the witnesses are the model's own `l5.Witness`, and what they hold is fetched
  with a real `GET`. No request of this centre's has been sent to the witness of `witness/`,
  and its `POST` to a witness has not been sent over HTTP at all.
- **A way for governance to reach the centre.** A manifest or a policy table has force by its
  signatures, whoever hands it over (10.10). The first is configuration. A later one is
  handed over by a call from a console, and the centre takes it as a reader does. Nothing
  fetches one.
- **DNS validation of a name** (method 2). Names are validated over HTTPS only.
- **A rule for when a site is suspended.** The draft gives none (10.7). Nothing calls
  `Centre.Registry.set_status/2` but a test, the model driver and an operator at a console.
- **The key exchange of an HTTP/2 connection.** See "The connection matters".
- **Several nodes.** State is in Postgres and every step locks its rows, so two nodes would
  be correct. Two sweepers would each look for a due snapshot under one lock, and the second
  would find none due.
- **The device and the site.** This is a centre. `test/support/peer.ex` and `model_driver/`
  play the other side.

Never run, and so not claimed: `Centre.Layer5.Witnesses.post/2` over a real connection, and
two requests for a new identity key at the same moment, which a lock in
`Centre.Registry` counts one at a time.

## The link of "Add a phone"

Draft 0.8 says a network component is one the device fetched itself (6.2). So the page hands
over no component. It shows where the centre is, with the link of section 7.3 of the profile:

```
minicrypt:centre?v=1&u=<origin>&c=<centre_id>
```

| Part | Content |
| --- | --- |
| `v` | `1`. A reader refuses any other value. |
| `u` | The centre's origin, percent-encoded, for example `https%3A%2F%2Fcentre.example`. The origin is `https://`, a host and an optional port, with no path and no slash at its end. The phone sends its `ComponentRequest` to that origin + `/.well-known/minicrypt`. |
| `c` | The centre's `centre_id`, 0 to 65535, in decimal with no leading zero |

The link holds no secret and nothing signs it. `Centre.Link.centre/2` writes it and
`Centre.Link.parse/1` reads it as 7.3 says:

- The link is taken as written, with nothing before or after it, white space included.
- The parameters come in any order. One given twice is refused, one the reader does not know
  included. One it does not know, given once, is ignored.
- `v` and `c` are digits and are not escaped. In `u` every `%` begins an escape of two hex
  digits, any well-formed escape is taken, and a `+` is a plus sign.
- A host is a name of letters, digits, hyphens and dots, or an IPv6 address in brackets. No
  label of a name is empty, though one dot may end the name.
- A port is 1 to 65535 in decimal, and a leading zero is taken. Host and port together are
  at most 255 bytes, the colon between them counted (finding 54).
- A character of the origin that the writer left unescaped is taken as it stands.
- An `http` origin is read only with the development setting on, and only at the loopback
  address: an address of 127.0.0.0/8, or `[::1]`. A name is never the loopback address, and
  `http://localhost:4000` is refused (profile 4.1).

The centre writes a link only for an origin a reader would take. Served over plain `http`
anywhere but in development, the page shows no code and says why. In development the
endpoint is `http://127.0.0.1:4000`, an address, so the page has a code to show.

The origin is the one the settings state, with its port: a centre at
`https://centre.example:4443` writes `u=https%3A%2F%2Fcentre.example%3A4443`.

## How a site registers

A site sends its own record. Nobody types it into a page.

1. The site serves its `SignedRecord` at `GET https://<name>/.well-known/minicrypt`.
2. It sends a `SiteRegistration` with purpose 1 to the centre's endpoint.
3. The centre checks the record: the identity key's signature, a date no more than 300
   seconds ahead, a canonical name whose `site_id` is the record's, and each certificate the
   record lists and the message brings.
4. For a new name the centre fetches the site's URL. It resolves the name, refuses a private
   address, connects with TLS verified for the name, follows no redirect and reads at most
   the largest `SignedRecord`. The answer must be for the same site, under the same identity
   key, and signed by it.
5. The reply says nothing that can be relied on (12.11). The site reads the centre's next
   snapshot, which shows its entry or does not.

A name is canonical as in 6.9: lower case, no trailing dot, a port only if it is not 443,
international names as A-labels. The centre refuses a name that is not already canonical and
converts nothing.

## How the centre is tested

### Against the model

`model_driver/run.py` reads `model/mc.py`, `model/l5.py` and `model/wire.py` out of git at
commit `2ef0fe6` into a temporary directory, starts the centre in the test environment on a
port of its own, and runs the model with every agreed rule on.

**Layers 1 to 4.** Each flow runs in three worlds:

| World | Device and site | Centre |
| --- | --- | --- |
| pure | `mc.Device`, `mc.Site`, unmodified | `mc.Centre`, unmodified, in the same process |
| ref | `WireDevice`, `WireSite` | `WireCentre`, in the same process |
| http | `WireDevice`, `WireSite` | This application, every message a `POST` |

`mc.py` has its own short layouts: one type byte for a header, 8-byte claims, no padding. Its
tags and transcripts are therefore different values from those of section 12, and it cannot
be pointed at a wire endpoint. `model/wire.py` is the model's own reference for section 12.
`model_driver/wire_endpoints.py` subclasses the model's `Device`, `Site` and `Centre` and
replaces only the methods that build or read a message, so that they use `wire.py`. The state
machine, the order of checks, the retry rules, what time removes, what closing an account
takes with it, and the order in which random values are drawn stay the model's.

What is compared:

1. ref and http, byte for byte: every request sent and every reply received, in order. Both
   centres draw from the model's random stream with the same seed, so the bytes can be equal
   and are required to be.
2. ref and http: the final state of every device and site.
3. ref and http: the final state of the centre, the reference's dictionaries against this
   application's rows.
4. http alone: each device's counter and chain key equal the centre's row for its account;
   each site's generation, epoch and chain key equal the centre's row.
5. pure, ref and http: what does not depend on a layout. Which messages were refused, each
   status, whether a retry got the same bytes, each ticket's generation, epoch and `E_eff`
   and whether it opens under the site's key, each claim's level and `kex_alts`.

The flows include lost requests, lost responses, retries, repeats after the state has moved
on, forged counters and accounts, wrong tags up to the limit, the life of each kind of
component, a pending account's 24 hours, transfer with and without closing, a transfer that
dies with its source, a transfer onto an `enrol_id` the centre holds, revocation, rotation,
retirement, status 6, a request type outside the table, a change of generation with tickets
on both sides of it, a site that activates for the next epoch or names the wrong one, and a
site that asks twice and takes the time of the request its component answers (6.10,
`asked_request`). `WireSite` follows the model's `held_request` as well: a site asks a centre
for no component while it holds one from it or waits on a change there, and refuses a reply
that comes then. No flow sends such a reply: it is the site's rule, and the centre's are
unchanged.

**Layer 5.** Each flow runs in two worlds: the model's `mc.Centre` with `l5.Publisher`, and
this application. `l5.py` signs with a MAC in place of ML-DSA and SLH-DSA and has layouts of
its own, so no signature, record hash or root of the model equals the centre's, and none is
compared. What is compared:

- Every decision: each registration, announcement, withdrawal and grant taken or refused,
  each relay's status, each ticket's generation, `record_version` and `E_eff`.
- After every snapshot: its number, time, count of leaves, manifest and policy versions, and
  whether it chains to the one before.
- Each site's entry, field by field, and whose identity key it shows and announces.

The flows are registration, a newer record, a change of identity key, the announcements a
centre refuses, withdrawal, a break, grants, an online certificate, the suspension of a
site and its end, a second request while one is announced (for another key, and for the key
already announced: the same record again, a newer record under that key, and the same
record once the name answers for another key), a replacement of a suspended site, and the
bound on announcements. For the last the driver lowers the bound to two, in the model
(`l5.MAX_ANNOUNCED`) and in the centre (`max_announced`). These run under a manifest that
names no witness.

**Layer 5 with witnesses.** Eleven more flows run in the same two worlds under a manifest of
four witnesses and a quorum of three, as the model's own tests of the last call do
(`test_the_last_call`, `test_a_call_that_finds_no_quorum`,
`test_an_objection_outlives_a_new_date`, `test_a_new_roster_counts_for_itself`,
`test_a_call_outlives_its_roster`, `test_a_call_stands_for_an_hour`).

- In the model's world the centre is `l5.Publisher`, and the witnesses are four of the
  model's own `l5.Witness`. They decide what they sign, what objection they take and what
  they hold. The driver writes down which of them signed each snapshot, and what each held
  each time the centre asked.
- In the centre's world each snapshot is signed by the witnesses that signed it in the
  model, with test keys, under the manifest the centre holds. What each witness held is
  served by a small HTTP server in the driver, as a witness serves it (profile 7.1), and the
  centre asks with its own `GET` before each snapshot. A new manifest is the next one of the
  test governance, for the same four witnesses or for four new ones. The centre is given an
  address for every witness of every roster so far, and for one that no manifest names. The
  driver checks at each asking that only the witnesses of the manifest held were asked.

So the witnesses do in the second world what the model's did in the first, and the centre
decides for itself. Compared, beside each snapshot and each entry: the centre's own note of
each announcement after every step (its date, the dates it gave before, whether it is marked
to be announced again, whether it has called), and how many witnesses' signatures the
snapshot is shown with. The flows:

| Flow | What it shows |
| --- | --- |
| `last_call` | Nothing changes a second before the date or at it. An hour past it the announcement is shown once more and three of four sign. The next snapshot makes the change. |
| `objection_at_the_witnesses` | The owner objects to two witnesses and not to the centre. The centre asks before its next snapshot and drops the announcement. |
| `call_without_quorum` | Two witnesses are shown the call. The snapshot an hour later announces again, seven days on. A withdrawal that names a date the centre never gave is refused. The second call is answered, and the change made. |
| `objection_to_an_earlier_date` | A new manifest, and the announcement gets a new date. One witness holds the owner's objection under the first date. The centre asks, and takes it. |
| `new_roster` | Four new witnesses. What is not yet due is announced again in the next snapshot. Nothing happens at the old date. At the new one, an hour on, the call, and then the change. |
| `same_roster_new_manifest` | A manifest that names the same witnesses is a new manifest all the same. |
| `call_to_one_roster` | A call with no quorum, then a new manifest: the centre calls once more under it before it announces again. |
| `call_outlives_its_roster` | A call that all four answered, then a new roster before the change: their signatures do not count, and the centre calls again under the new manifest. |
| `call_stands_for_an_hour` | Two answer the call. Fifteen seconds on, and a second short of the hour, the announcement is shown as it was. The snapshot dated 3,600 seconds after the call announces again. |
| `quorum_while_the_call_stands` | Two answer the call. Three sign the snapshot made fifteen seconds later, which shows the announcement as it was. The next snapshot makes the change. |
| `dates_go_with_the_request` | An announcement that was announced again has two dates. A request for another key takes its place. No withdrawal that names a date of the first request is taken. |

The tree is the same in both: `l5.py` and section 12.11 hash a leaf and a node alike, and a
`site_id` is the same hash of the name. So the centre's proofs, of presence and of absence,
are checked by the model's own `l5.check_proof` under the root of the centre's snapshot, and
its entries are read by the model's own `l5.parse_entry`. The driver also checks, of the
centre alone, that an entry's two hashes are those of the record served beside it, that a
snapshot names the manifest and the table the centre serves, that a fetch in the channel
returns the bytes of the `GET`, for a suspended site too, and that a test witness's signature
is taken and shown.

Where the driver cannot compare, and does not:

- Any signature of layer 5. Python has neither algorithm. The centre's own tests verify them.
- What the centre sends a witness: a `WitnessRequest`, a request to catch up, and a
  `WitnessStart` with its seals. The model's witnesses are handed the model's snapshots as
  Python values, and its seals are signed with its MAC in its own layout. What the centre
  keeps of old snapshots, the request to catch up, the start of a new roster and a late
  start are tested in ExUnit alone, against stubs that speak the wire format. What is kept
  follows the schedule of the model's `test_what_a_centre_keeps`.
- The model's `Reader` and `DeviceView`. They are the other side.
- Fetch in the model: `mc.Centre` has no fetch.

No flow is pinned as a difference from the model. The four that were, findings 29, 30, 32 and
33, are decided in the draft and in the model, and are compared like the rest.

The driver needs the test database and what the test environment adds to the centre: a clock
and a random stream it can set, and `POST /__model__/<op>` to set them, to issue a component
in person, to sign as a named test site, and to read the centre's state. That plug is
compiled in the test environment only. For the flows with witnesses it also gives the
centre the next manifest of the test governance, tells it where its witnesses are, has it
ask them, and reads its note of an announcement.

### ExUnit

Every refusal the centre makes has a test that names its reason. The protocol modules return
`{:refused, reason}` and the reason stops at `Centre.Service`: the HTTP endpoint turns every
one into the same six bytes. Tests of the endpoint, of the connection (with a real TLS
handshake on this machine), of registration (with a real HTTPS fetch on this machine), of
the sweeper and of the pages are beside them.

`test/centre/deploy_test.exs` reads `config/runtime.exs` as a release reads it, under one
set of settings after another, and replaces a certificate under a running TLS listener.
`test/centre_web/health_test.exs` asks for `/health` with no connection to the database.
On OTP 29.1.3 or later the test of the real handshake must read the group: it has no other
branch there.

### Mutation

`mutation_check.exs` puts one fault at a time into the sources, runs the whole suite, and
expects a failure. The faults are a centre's: a check removed, a limit off by one, a failure
not counted, a secret not erased, a value taken from the wrong place.

### Counts

| What | Result |
| --- | --- |
| `mix test` | 394 tests, all passing, in about 13 seconds, on OTP 29.0.2 with Elixir 1.20.2, where the real handshake cannot read the group and the test says so. This round was not run on OTP 29.1.3. |
| `model_driver/run.py` | 60 flows in three worlds, 435 messages to the centre over HTTP, 80 of them refused, every reply equal to the reference's byte for byte. 12 flows of layer 5 in two worlds, 128 messages, every decision, snapshot and entry equal to the model's at `2ef0fe6`. 11 flows of layer 5 with the model's witnesses in two worlds, 30 messages, every decision, snapshot, entry and date equal. No flow pinned as a difference. 2 checks of the centre alone. On OTP 29.0.2. |
| The driver's own teeth | Fifteen faults were put into the centre one at a time, each a fault of the last call, of how long a call stands, of asking, of announcing again, of the dates of a request or of a request made again, and the driver run on each. Each made a flow fail: thirteen a flow with witnesses, two `second_request`. |
| `mutation_check.exs` | 506 faults, 506 caught, in 4,023 seconds on the build host, on OTP 29.0.2, while other work shared the machine |

## Secrets

### Which tables hold key material

| Table | Holds | Key material |
| --- | --- | --- |
| `enrolments` | Device components that wait to be activated | **Yes.** `seed`, 32 bytes, until the component is used, voided or expired. Then it is erased. |
| `accounts` | A device's association: the counter, the chain key, the records of its components, the last reply | **Yes.** `ck`, the chain key, until the account closes. `last_response` and `act_response` are replies the centre sent, sealed under a key made from the chain key. `revoke_commit` is a hash of the revocation secret, not the secret. |
| `sites` | A site's association and its entry in the registry | **Yes.** `sc`, the site's chain key for the epoch. `pending` and `change` hold a component's secret `sk`, and `change` holds `m`. `last_tls` holds the reply that carried a secret. The rest of the row is public: the name, the identity key, the signed record, the entry. |
| `site_certs` | A site's online keys and their certificates | No. Public keys and signed certificates, handed to anyone who asks. |
| `site_grants` | Which account a site has granted, and until when | No key. It does say which account operates which site. |
| `manifests` | Each `ManifestMessage` the centre holds | No. Signed by governance, public. |
| `policy_tables` | Each `PolicyMessage` the centre holds | No. Public. |
| `snapshots` | Each snapshot, the centre's signature, and its leaves while they are kept | No. Published. |
| `witness_signatures` | Each witness's signature on a snapshot | No. Published. |
| `witness_seals` | The seals of the roster before, by the manifest each is addressed to | No. A witness serves its seal to whoever asks. |
| `schema_migrations` | Which migrations have run | No |

The seed of the snapshot key and the key of the TLS certificate are in no table. Each is a
file.

- Seeds, chain keys, site components and `m` are columns of type `bytea`. Each is overwritten
  or set to null in the transaction that the draft says ends its life.
- The snapshot key's seed is read from a file each time the centre signs, and is in no table.
- The repository logs no query. The endpoint handles a Minicrypt message before the request
  logger and logs nothing of it. Phoenix filters the parameters `seed`, `secret`, `key`,
  `token`, `sk`, `ck` and `password`. No protocol struct is inspected into a log.
- No page shows a secret. "Add a phone" shows a link that anyone may read.
- Postgres keeps old row versions until it vacuums, and its write-ahead log keeps them
  longer. "Deleted" here means the centre can no longer produce the value from its working
  storage, which is what 5.10 now promises. A deployment that needs more puts the database on
  storage it can erase.

## The findings of Draft 0.7 and profile 0.1, and what became of them

This file listed 25 findings against the two earlier texts. One line for each.

| # | Finding | Settled? |
| --- | --- | --- |
| 1 | No delivery path "over TLS to a browser, then a screen" (6.1, 6.2, 9.3) | Settled by Draft 0.8, 6.2: a network component is one the device fetched itself. The page shows a link. |
| 2 | A device that scans a network component cannot observe what the centre recorded | Settled by the same sentence. The path is gone, and the phone observes its own handshake. |
| 3 | A `QrPayload` does not say where a centre is | Settled by profile 0.2. Section 3 makes a centre's host configuration, and section 7.3 gives the link that hands it over (finding 38). |
| 4 | The stored activation response after the first exchange (6.4) | Settled by Draft 0.8, 6.4: deleted at the first exchange. The model follows. |
| 5 | Which failures count toward the three (6.4) | Settled by Draft 0.8, 6.4: a failed attempt is a wrong `tag1`. |
| 6 | `kex_alts` of a device leg with network components (9.3) | Settled. The model writes the bits. |
| 7 | The order of the checks in activation (6.4, 6.2) | Settled by Draft 0.8, 6.4: time first, then the entry, `tag1`, the observed values. |
| 8 | `activated_on` (6.1) | Settled. The model follows the draft. |
| 9 | `SiteComponentRecord.issued_at` is not defined (12.3) | Settled by Draft 0.8, 12.3: when the centre accepted the activation. |
| 10 | "While a change is scheduled" depends on who steps the chain (6.10) | Settled by Draft 0.8, 6.10: the chain is brought to the present before any step that reads it. |
| 11 | A pending account after 24 hours (6.4) | Settled by Draft 0.8, 6.4, with the consequence stated. The model follows. |
| 12 | No status for "this centre does not do that" (12.6) | Settled by Draft 0.8, 6.8 and 12.6: status 6. Issue is such a type (finding 31). |
| 13 | `site_state` (12.6) | Settled by Draft 0.8, 7.3 and 12.6: `record_version` and `E_eff`, eight bytes. |
| 14 | A TLS component and a relayed one share one slot (6.10) | Settled by Draft 0.8, 6.10, which says so. |
| 15 | What a revoked or retired account keeps (6.5, 6.8) | Settled by Draft 0.8, 6.5 and 6.8. |
| 16 | "Deleted" has no stated meaning for a database (5.10) | Settled by Draft 0.8, 5.10: what erasure promises, and what is the operator's to protect. |
| 17 | No layout for a certificate, an advert, or who may relay (10.3, 10.6) | Settled by Draft 0.8, 10.7, 10.8 and 12.10: `OnlineKeyCert`, the site's `SignedRecord` in place of an advert, and `OperatorGrant`. The type 0x4F is gone. |
| 18 | International names (6.9) | Was wrong: 6.9 already said A-labels. Draft 0.8 adds that a receiver refuses a name that is not canonical. |
| 19 | A centre that cannot learn the key exchange (profile 4.1) | Settled by profile 0.2, 4.1, and Draft 0.8, 6.2: it issues no component there. Identifier 15 is any other exchange that is known (finding 26). |
| 20 | The header a proxy uses is not named (profile 4.1) | Settled by profile 0.2, 4.1, as the deployment's own. The centre takes it from the proxy's addresses only. |
| 21 | How a content coding is refused (profile 3.1) | Settled by profile 0.2, 3.1: 415. |
| 22 | Which answers are "handled as Minicrypt" (profile 3.2) | Settled by profile 0.2, 3.2: a body of the right media type that does not decode is 200 with `Refused`. |
| 23 | The reply to a `RevokeRequest` (profile 4, 12.2) | Settled by Draft 0.8, 6.5 and 12.2: nothing, always. |
| 24 | `GET` on the URL (profile 3) | Settled by profile 0.2, 7.1: a site serves its record there, and a centre answers 404 (finding 37). |
| 25 | A development allowance (profile 4) | Settled by profile 0.2, 4.1: allowed as a setting, off by default, and a party that runs with it does not conform. |

## Findings for Draft 0.8 and profile 0.2

This centre reported eighteen findings against the two texts, 26 to 43. Each is decided, in
`notes/draft-0.8-changes.md`, in the texts and in the model. One line for each, with the
sentence that settles it.

| # | Finding | Decided | Here |
| --- | --- | --- | --- |
| 26 | Identifier 15 was given to "an exchange the party cannot learn", and 6.2 says such a party issues nothing (5.9, 6.2, profile 4.1) | 5.9: "Any other exchange \| 15", and "A party that cannot learn the exchange of a connection records nothing for it" | As before: a group the library names and the table does not is 15, and a group the centre cannot learn issues nothing |
| 27 | What declares a break (11.1, 12.10) | 11.1: "A break is declared when the policy table sets bit 0 of its `flags`" | As before |
| 28 | A first component whose `site_auth` is not zero (6.10) | 6.10: "It refuses a request where it is not, and does not count that." | As before |
| 29 | A transfer that names an `enrol_id` the centre already holds (6.7) | 6.7: "answered with status 4, and what is held stays". The model follows. | As before. The flow is compared with the model. |
| 30 | A `req_type` outside the table (12.1, 6.8) | 6.8: "That is for a type of the table of section 12.6. Any other value is malformed, and is answered with status 4." The model follows. | As before. The flow is compared. |
| 31 | Which types a centre may leave unserved (6.8, 12.6) | Issue is status 6 at a centre with no introducers, as the text and the model have it | As before |
| 32 | An announcement under the key already held, or dated ahead (10.7, 12.11) | 10.7: "The centre checks it as it checks any record, refuses one under the key it already holds". The model follows. | As before. The flow is compared. |
| 33 | `validated_at` after a new identity key takes over (10.2, 10.7) | 10.7: "The entry then says when and how the name was validated for the new key, which was when it was announced." The model follows. | As before. The flow is compared, the time and the method. |
| 34 | What validates a name over HTTPS (10.7, profile 7.1) | 10.7: "That record MUST name the same `site_id`, be under the same identity key, and carry that key's signature. It need not be the same version." | As before |
| 35 | The status of a fetch that cannot be answered (12.6) | 12.6: "status 4: a key under which it holds nothing, a kind it does not serve, or a structure too large", and status 5 for a snapshot or a policy table the centre does not have yet | As before |
| 36 | `policy_hash` at a centre that holds no table (12.10) | 12.10: "writes `policy_version` 0 and a `policy_hash` of zero bytes" | As before |
| 37 | A `GET` of the URL itself at a centre (profile 7.1) | Profile 7.1: "A centre and a witness answer 404 to a `GET` of the URL itself" | As before |
| 38 | No form for a link that names a centre (6.2, profile 3) | Profile 7.3, with this centre's form | The reader refuses a parameter given twice, a `centre_id` with a leading zero or a sign, an escape that is none, and an address that is more than an origin. The origin's own rule came with finding 34 of the device, below. |
| 39 | A ticket for a suspended site (7.3, 12.6) | 10.7, Suspension: "the centre issues no ticket for the site, which it answers with status 2". The model follows. | As before. The flow is compared. |
| 40 | Who suspends a site (10.2) | 10.7, Suspension: "A centre sets an entry to suspended, and back. This draft gives no rule for when it does." | The paragraph is followed sentence by sentence, and a flow of the driver compares it with `Publisher.suspend` |
| 41 | How a centre is given a manifest or a policy table (10.3, 10.10) | 10.10: "A manifest or a policy table has force by its signatures, whoever hands it over." The first is configuration. | As before: a function takes one and checks it as a reader does |
| 42 | How long a centre keeps old snapshots (10.2, 10.5) | 10.5, What a centre keeps: "A centre keeps every snapshot it has signed, with the signatures on it, for good", and "the leaves of every snapshot of the last seven days, and of every snapshot from the newest witnessed one onward. It MAY drop older leaves." | Changed. The sweep drops the older leaves, and a witness that missed them is asked to catch up (findings 52 and 53). |
| 43 | "A server MAY let a response be cached" (profile 7.1) | No change. Not caching is allowed. | Every response carries `Cache-Control: no-store` |

### Found while following the decisions

Four more, 44 to 47, each decided in `notes/draft-0.8-changes.md`. Two findings of the
device's author, 33 and 34 of `device/README.md`, changed this centre as well.

| # | Finding | Decided | Here |
| --- | --- | --- | --- |
| 44 | A fetch of a site's answer before the first snapshot (12.6) | 12.6: "One that has no snapshot yet answers so to a fetch of a snapshot and of a site answer." Status 5. | As before |
| 45 | "It serves none of the site's online keys": what serving is (10.7) | 10.7: "It takes no request signed under one of the site's online keys", and "the site's certificates are handed over as before: they are public." | Changed back. A suspended site's certificate is served to a fetch and to a `GET`, and its answer carries it. The driver compares this with the model. |
| 46 | A parameter the reader does not know, given twice. Which characters of the origin are escaped. (Profile 7.3) | 7.3: "A parameter given twice is refused, one the reader does not know included." "A writer escapes every character of the origin outside the unreserved set of RFC 3986. A reader takes any well-formed escape." | As before |
| 47 | A component issued before a suspension and activated during it (10.7) | 10.7: "A component issued before the suspension is activated as before" | As before |
| Device 33 | The table of key exchanges named groups by example (profile 4.1, 5.9) | 4.1: "The table is by code point, so that both ends of a connection place a group alike." "ML-KEM-512, alone or in a hybrid, is 15." | Changed. `Centre.Carrier` places a group by its code point and by nothing else. `mlkem512` was identifier 2 and is 15. The proxy's header now carries the group, not the identifier. |
| Device 34 | The edges of the link (profile 7.3) | 7.3: "The origin is `https://`, a host and an optional port. It has no path and no slash at its end." "Under the development setting of section 4.1, a reader MAY take an `http` origin at the loopback address." | Changed. The reader took an `http` origin from any host. It takes one only at the loopback address with the setting on, and the centre writes no other. |

### Found while following those

Three more, 48 to 50, each decided in `notes/draft-0.8-changes.md`.

| # | Finding | Decided | Here |
| --- | --- | --- | --- |
| 48 | What a proxy hands the centre: 5.9 said the identifier, profile 4.1 the group | 5.9 now has the centre learn the group from the proxy and place it itself. How the proxy says "before TLS 1.3" is that deployment's own. | As before: the header carries the code point, or `before-1.3` |
| 49 | Whether `localhost` is the loopback address (profile 7.3, 4.1) | 4.1: "The loopback address is an address, in `127.0.0.0/8` or `::1`, and never a name: `localhost` may resolve elsewhere." | Changed. The reader took `localhost`. It takes an address only, and the development endpoint is `http://127.0.0.1:4000`. |
| 50 | What a host is made of, and a parameter with no name (profile 7.3) | 7.3: "The host is a name of letters, digits, hyphens and dots, or an address in brackets. The port is 1 to 65535." A parameter given twice is refused: "So is one with no name, as two `&` together or one at the end would make." | As before |

### Found while making it deployable

One more, decided in *Minicrypt over HTTP* 7.3 with finding 47 of the device.

| # | Finding | Decided | Here |
| --- | --- | --- | --- |
| 51 | "An address in brackets": which addresses (profile 7.3) | 7.3: "The host is a name of letters, digits, hyphens and dots, or an IPv6 address in brackets." | As before: the brackets hold an IPv6 address and nothing else. The mark in `lib/centre/link.ex` is gone. |

### Found while following the tenth review

Five more, 52 to 56. Three are decided in Draft 0.8 as it was rebuilt after the eleventh and
twelfth reviews (`notes/review-11-assessment.md`): 52, 53 and 56. The other two, 54 and 55,
are not decided, and are marked `UNSAID:` where the code chooses.

**52. Draft 0.8, 10.5, What a centre keeps.** "It keeps the leaves of every snapshot of the
last seven days, and of every snapshot from the newest witnessed one onward. It MAY drop
older leaves." What a centre may drop while none of its snapshots is witnessed is not said:
"from the newest witnessed one onward" then names no snapshot. That is a centre whose
manifest names no witness, and a centre in the days before its witnesses first reach a
quorum. *Did:* it drops nothing. A witness that comes later has no witnessed snapshot to
catch up to, and checks every snapshot from the first, each with its leaves. *Decided:* 10.5
now says "A centre with no witnessed snapshot drops no leaves." As before here. What is left
of it is finding 62.

**53. Draft 0.8, 10.5.** "One that was away for longer than the leaves were kept catches up
to the newest witnessed snapshot". Witnessed under which manifest is not said. What a centre
keeps is counted here by the manifest each snapshot names: "a quorum of the witnesses of the
manifest the snapshot was signed under". A witness takes a catch-up only on a quorum of
signatures made under the manifest it holds (12.11, and `witness/src/sign.rs`). After a
change of manifest the two can be different snapshots. *Did:* the centre offers the newest
snapshot a quorum signed under the manifest it now holds. If there is none, or its leaves are
dropped, the centre builds no request for that witness, and the witness needs a
`WitnessStart`, which this centre does not build. *Decided:* 10.5 now says "of every snapshot
from the newest one witnessed under the manifest it holds onward. Until a snapshot is
witnessed under that manifest, it keeps them from the newest one witnessed under the
manifest before." Changed: what is kept is counted so, by the manifest a signature was made
under and not by the one the snapshot names, and the centre builds the `WitnessStart`.

**54. Profile 7.3.** "Host and port together are at most 255 bytes." Whether the colon
between them is one of the 255 is not said. *Did:* it is counted, and so are the leading
zeros of a port. The device counts the same way: it measures the authority as it stands in
the origin.

**55. Profile, section 8, and Draft 0.8, 6.5.** "Send it until the centre answers 200. The
response is empty whatever happened (section 6.5). Anything else is no answer." What a centre
answers when its store failed, and it does not know what happened, is not said. An empty 200
there ends the device's sending with the account still open. Section 3.2 allows 503 "to shed
load before it looks at a body", and this is after. *Did:* 503 with an empty body, in that
one case. Every request the centre could look at is answered 200 with an empty body: a wrong
secret, an account it does not hold, a closed account, another centre's number, a repeat,
and bytes that are no `RevokeRequest`.

**56. Draft 0.8, 10.7.** "A second request for a site that has one announced takes its place.
The next snapshot shows the new announcement, with a date seven days after its own time." A
second request need not differ from the first. The record under the new key is public while
it waits: the name serves it at its own URL, which is how the centre validates it. No rule
has the second be newer: "The record under the new key carries a version of its own". So
anybody who fetches the announced record and sends it again, byte for byte, moves its date
seven days on, and a replacement the owner wants can be kept from ever taking over. *Did:* as the text says, and as the model
does (`Publisher.replace_identity` sets the date aside whatever the record). The flow
`second_request` of the driver sends the same record again and compares the new date. A
rule that left the date alone for the announcement already held would close this.
*Decided:* 10.7 now says "A second request for a site that has one announced takes its place
if it brings another key", and "A request for the key already announced changes nothing. The
announcement keeps its date." The model follows (`same_request`). Changed: such a request
leaves the row as it is. The flow `second_request` sends the same record again, and a newer
record under the announced key, and compares that the date and the record stand.

### Found while following the eleventh and twelfth reviews

Fourteen more, 57 to 70. Two have since been decided by the text, 60 and a part of 59. In
each of the others the centre does what `model/l5.py` at `2ef0fe6` does where it does
anything, and the place is marked `UNSAID:` or commented in the code. The text is Draft 0.8
as it stood at that commit.

**57. Draft 0.8, 10.7, The last call, under a manifest that names no witness.** "It makes the
change in the first snapshot after a quorum of the roster of the manifest it holds has
signed, under that manifest, a snapshot that is dated later than the date and shows the
announcement." A manifest may name no witness, with a quorum of zero. Whether such a centre
calls at all is not said: nobody can sign the call, and nobody need. *Did:* as the model
(`Publisher._called` is true where the quorum is zero). The change is made in the first
snapshot dated at the date or after it, and no snapshot shows the announcement past its date.

**58. Draft 0.8, 10.7, The last call.** "A centre SHOULD date its call at least 600 seconds
past the date: a witness's seven days run on its own clock, from a signature it made after
the announcement's snapshot." *Did:* not this. As in the model, the first snapshot dated
later than the date is the call, by one second or by an hour: `Publisher.publish` calls where
`Env.now > p["start"]`. This centre publishes about every 58 minutes, so its call falls
within 600 seconds of the date about one time in six. A witness whose seven days have not
run then does not sign, the call may find no quorum, and the centre announces again: a week
lost, and nothing else. A centre that held its call back until 600 seconds past the date
would differ from the model in that one snapshot.

**59. Draft 0.8, 10.7, Asking the witnesses.** "Before each snapshot a centre MUST ask every
witness of the manifest it holds that it can reach for the objection it holds to each
announcement the centre shows, and takes each as the owner's withdrawal". Which witnesses
was not said when this was found, and is now. Three things are still not said.

- *Which announcements.* One that no snapshot has shown yet is not yet one "the centre
  shows". *Did:* as the model (`Publisher.hear` asks for every site that has one pending):
  the centre asks about every site that has a key announced, shown or not. No witness can
  hold an objection to what was never shown, and a `Withdrawal` that names no date is
  refused as before.
- *Which witnesses.* *Decided:* "every witness of the manifest it holds". The centre asked
  every witness it had an address for, of both rosters across a change. Changed: it asks
  those the manifest it holds names, and no other. The model's centre asks whichever
  witnesses it is handed (`Publisher.hear`), so here the text is followed. An objection that
  only a witness of the roster before holds is no longer fetched. Two cases the sentence
  leaves: a witness the manifest names and the centre has no address for is one it cannot
  reach, and a centre that holds no manifest asks nobody, and publishes nothing.
- *What "can reach" is.* *Did:* the witnesses are asked side by side, each about one site
  after another, in the order of `site_id`. One answer is waited for 5 seconds, and one
  witness is asked for at most 40 seconds before a snapshot, so that the hour between
  snapshots is kept. A witness that fails once is asked nothing more before that snapshot.
  The numbers are this centre's own. A centre that has more announcements than a witness
  answers for in 40 seconds does not ask that witness about the rest: the profile has one
  `GET` for one site, and no way to ask for all of them.
- *The `centre_id` of a `WitnessWithdrawal`.* 12.11: "To a witness it goes in a
  `WitnessWithdrawal`, which names the centre whose registry shows the announcement." What a
  centre does with one that names another centre is not said. *Did:* the number is not
  compared. It is not under the owner's signature, and the `Withdrawal` inside has force by
  that signature, "whoever hands it over". The model's centre is handed the `Withdrawal`
  alone.

**60. Draft 0.8, 10.7, A new manifest.** The text was: "A centre that takes a new manifest
announces again, in its next snapshot, whatever is not yet due. What is past its date keeps
it". Not yet due at which moment was not said. *Decided:* "A centre that takes a new manifest
announces again, in its next snapshot, whatever has a date later than its clock. What has a
date at or before its clock keeps it: the centre calls once more under the new manifest, in
a snapshot dated later than the date". That is what the centre did, as the model
(`Publisher.learn`), and nothing was changed: an announcement whose date is the very second
the manifest is taken keeps its date. One that no snapshot has shown has no date, and is not
marked. An announcement marked so is announced again in the next snapshot though its old
date has passed by then.

**61. Draft 0.8, 10.7.** "An announcement that comes due during a break is dropped." And "A
centre that takes a new manifest announces again, in its next snapshot, whatever is not yet
due." Where both hold, an announcement marked at a new manifest whose old date passes in a
break before the next snapshot, which rule comes first is not said. *Did:* as the model
(`Publisher.publish` looks at the mark before it looks at the break): it is announced again,
seven days on, and dropped then if the break still stands.

**62. Draft 0.8, 10.5, What a centre keeps.** "Until a snapshot is witnessed under that
manifest, it keeps them from the newest one witnessed under the manifest before. A centre
with no witnessed snapshot drops no leaves." What a centre keeps where no snapshot is
witnessed under the manifest it holds or under the one before, and one is under an earlier
manifest, is not said. *Did:* it drops nothing, as with no witnessed snapshot at all. The
model's `Publisher` drops nothing at all. The helper of its test (`kept_leaves` in
`model/test_l5.py`) counts signatures made under any manifest, which agrees with the text on
the schedule that test runs and not in general. Here the text is followed.

**63. Draft 0.8, 10.6 and 12.11, which seals a centre hands on.** 12.11: "`WitnessStart`
hands a witness of a new roster what it needs to start a centre: the seals of the roster
before, and the snapshots they name". 12.10: "A seal that cannot be read, has no second
part, or has a list that is not empty MUST be treated as a seal that was not given." That is
a witness's rule. Which seals a centre keeps and sends is not said, and the model has no
centre that chooses: its tests hand a witness every seal. *Did:* the centre keeps a seal
only if a new witness would count it. It names this centre, a witness of the manifest before
signed it for the manifest held, both lists are empty, and the snapshot it stopped at and
the one it checked are this centre's own, the second not later than the first. It keeps the
first such seal of each witness. With fewer than a quorum it builds no start. 10.6 has a
witness set aside a seal that lies under no head ("Such a seal is not counted, and the
quorum is found without it"), so leaving it out costs a witness nothing it would count.
10.6 now adds: "A witness stops once: where two seals of one witness for one centre remain
and differ, neither is counted." The centre asks a witness for its seal until it holds one,
and then no more. If a witness gave two that differ, the centre hands on the one it got
first, and a new witness that was shown only that one counts it. The centre does not look
for a second.

**64. Draft 0.8, 12.11, which snapshots a start carries.** "The witness is given whatever
snapshots it needs to see this" (10.6). *Did:* every snapshot from the oldest that a seal
names, or the one to start from if that is older, to the newest sealed head, each as its 292
bytes. The one to start from is found as 10.6 has a witness find it: "the newer of" the
newest that a quorum of the seals name as checked or name a later one than, and "the newest
snapshot that carries the signatures of a quorum of the roster before, made under the
manifest before", no later than the head. It comes with its leaves and those signatures,
and the head with the centre's signature. One start is built for every witness of a round.
12.11 bounds the count of a start at 65,535: past that the centre builds none.

**65. Draft 0.8, 12.11.** "A snapshot it is to start from comes with its leaves and with the
witness signatures made under the manifest before. So does a last call that the roster
before signed, whether it is that snapshot or an ancestor of it." *Did:* nothing more for
the call. At this centre a call that a quorum signed and that still matters is the snapshot
to start from itself, and never an ancestor of it. The centre asks a witness to sign only
its newest snapshot, and makes the change in the first snapshot after the quorum signed. So
once a snapshot past the date has its quorum, either it is still the newest snapshot that a
quorum of that roster signed, or a later one is and shows no announcement. That holds too
for a snapshot made while a call stands. A centre that asked for signatures on older
snapshots later would have to send the call beside the base.

**66. Draft 0.8, 10.6, Starting late.** "A witness that comes up later than that, or was
never handed a `WitnessStart`, starts a centre by catching up to a snapshot that a quorum of
its own roster signed under the manifest it holds". What a centre sends a witness it cannot
hand a start, while no snapshot has such a quorum, is not said. *Did:* where the centre can
build no start (too few seals, the leaves of the snapshot to start from dropped, too many
snapshots), a witness that has signed nothing under the manifest held is asked to catch up
to the newest snapshot a quorum signed under that manifest, whatever it missed, and then to
sign. While there is none it is asked to sign as any other witness is. One that was handed a
start by another road signs, and one that was not refuses. A witness is taken to have
started when the centre holds a signature of its made under the manifest held: until then
each round sends it the start again, which 10.6 allows ("takes a later `WitnessStart` as it
took the first"), and the request to sign follows whatever it answers.

**67. Draft 0.8, 10.7.** "A request for the key already announced changes nothing." Whether
such a request is still checked is not said. *Did:* as the model
(`Publisher.replace_identity` returns only after its checks): the request is checked as any
other, and refused where its signature fails, it is dated ahead, or the name no longer
answers for the announced key. Nothing changes either way, and the reply to a registration
"says nothing that can be relied on" (12.11). The bound on announcements is not applied to
it: the site has one announced.

**68. Draft 0.8, 10.5 and profile 7.2, a catch-up that nobody asked for.** 10.5: "A witness
MUST catch up only at its operator's word: one catch-up, for one centre, for each word. No
message gives the word." Profile, 7.2: "A witness MUST refuse it unless its operator has
said, for that centre, that it may catch up". Whether a centre sends a catch-up that no
operator asked for is not said. *Did:* it sends one of its own accord in two places, both in
`Centre.Layer5.witness_requests/2`, sent by `Centre.Layer5.Witnesses.round/2`. To a witness
that missed a snapshot whose leaves the centre has dropped. And to a witness that has signed
nothing under the manifest held where no `WitnessStart` can be built (66). Each round sends
it again, each minute, until the witness signs the newest snapshot. A witness whose operator
has said nothing is to refuse each one, which "spends none". The centre sends the request to
sign after it whatever the witness answered. It has no way to learn that the word was
given, and sends the same catch-up at the next round either way. The model's centre sends no
catch-up: its tests hand one to a witness. No real witness has been sent one by this centre.

**69. Draft 0.8, 10.7, A call that finds no quorum.** "A call stands for 3,600 seconds. The
first snapshot dated that long after it, if no snapshot past the date has a quorum by then,
announces again", and "For a centre that publishes hourly, that is its next snapshot." This
centre publishes a little oftener than hourly, so that the hour of 10.2 is never passed:
each minute it asks whether the last snapshot is 58 minutes old. Its next snapshot after a
call is dated 3,480 to 3,540 seconds after it, and shows the announcement as it was. The one
after that announces again. So a call that finds no quorum stands for about 1 hour 57
minutes here, and not for one. *Did:* as the text and the model (`Publisher.publish`,
`standing_call`): the time of the call is kept with the announcement, and the centre gives
up in the first snapshot dated 3,600 seconds or more after it.

**70. Draft 0.8, 10.7, The dates of a request.** "When the announcement is withdrawn, gives
way to another, or is made, its dates go with it: a request made afresh has only its own."
A new manifest that comes while a call stands is not named there. *Did:* as the model
(`Publisher.learn`): the dates stay, and the call does not. The next snapshot is a call to
the new roster, and its 3,600 seconds run from that snapshot.

## The binding

Nothing was missing that stopped the work.

- `Minicrypt.Core.Wire` does not check that a record's name is canonical, and should not: it
  is processing. The centre checks it (`Centre.Protocol.Registration`).
- The encoder refuses a fetch whose key is the wrong length for its kind, so a test cannot
  build that request with the binding. The centre's own check of the length is tested
  through `Centre.Service.fetch/2`.
- The Python driver has no ML-DSA and no SLH-DSA, and the model stubs both. The driver asks
  the centre under test to sign as a test site, through the control plug.
