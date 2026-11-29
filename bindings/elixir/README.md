# minicrypt (Elixir binding)

This is the Elixir binding for `minicrypt-core`, the Rust crate in `../../core`. It is a NIF
built with Rustler. It gives Elixir the core's primitives, its derivations, its hybrid key
exchange and signatures, its codec for the structures of section 12 of the specification, and
its layer 5: the tree a snapshot commits to, the message each signature covers, and signing
and verifying. It follows Draft 0.8.

It is the binding and nothing above it. There is no state machine, no HTTP and no storage.

## Build and test

You need Elixir 1.18 or later, Erlang/OTP with dirty schedulers, and Rust 1.91 or later.

    mix deps.get
    mix test

`mix compile` builds the crate in `native/minicrypt_nif` with Cargo and copies the library to
`priv/native/`. The crate is built in release mode in every Mix environment. The first build
downloads Rustler from hex.pm and the crate's dependencies from crates.io.

The tests read the vectors in `../../model/` and compare them with what the NIF returns. They
print what they compared:

- `trace_vectors.json`: 70 entries, 158 derived values.
- `wire_vectors.json`: 238 structures in both directions, over 60 names. 913 refusals and 328
  acceptances. 199 derivations.
- `kex_vectors.json`: 4 key exchanges.
- `sig_vectors.json`: 3 key pairs, 6 signatures and 2 refusals.

Every entry of `wire_vectors.json` is read through the NIF, but six derivations. A name, a
count, a list or a field the tests have no rule for fails them, and one test tries that on
cases it makes up.

`wire_vectors.json` holds 205 derivations. The six are values inside the combiner:
`Combine.prk`, `Combine.B` and `Combine.T`, two of each. The core shows them only through its
`audit` feature, which this binding does not turn on. The tests check that the output of the
same combiner call is compared instead.

Two of the 328 acceptances are fetch responses whose `data` the asker then refuses. The tests
read that `data` with `fetched/2` and check that it is refused.

`test/layer5_test.exs` does not use the vectors for layer 5. It works the tree and every
signed message from the formulas of 12.10 and 12.11, with SHA-512 from Erlang's `:crypto`:
561 paths in trees of 1 to 33 leaves. Its last test makes a manifest, a policy table, a
snapshot, a site's record, a certificate, a seal, a withdrawal and a grant, signs them with 12
signatures, and reads and verifies them as a witness and a reader would.

On a machine with 16 cores `mix test` takes about 2 seconds once the crate is built.

`mutation_check.exs` puts one fault at a time into the binding, runs the tests and restores
the source:

    elixir mutation_check.exs

It has 204 faults: arguments swapped, one function wired to another, a field renamed or
dropped, a check removed, a call sent to the wrong scheduler. 89 of them are in the surface
Draft 0.8 added. The tests fail for every one of them. A full run takes about 15 minutes on a
machine with 16 cores, with Cargo held to 8 jobs. It needs macOS or Linux.

## The surface

Every function returns `{:ok, value}` or `{:error, reason}`. `Minicrypt.Core.verify/4` returns
`:ok` in place of `{:ok, value}`. No function raises on bad input.

The reasons are those of the core, and one of the binding:

| Reason | Meaning |
| --- | --- |
| `{:malformed, text}` | A decoder refused the bytes, or an encoder refused the structure. |
| `:open` | A sealed object did not open. |
| `{:combine, text}` | The combiner refused its inputs. |
| `{:tree, text}` | A list of hashes, an index or a path does not make a tree. |
| `:kex` | The key exchange refused a share. |
| `:signature` | A signature did not verify, or a key or randomness had the wrong length. |
| `{:bad_arg, text}` | An argument was not what the function takes. |

### `Minicrypt.Core`

Bytes are binaries. Numbers are non-negative integers. The arguments have the order they have
in the core.

- Primitives, from `prim.rs`: `h`, `label`, `mac`, `derive`, `ct_eq`, `seal`, `open`,
  `combine`, `centre_id16`, `z12`.
- Derivations, from `kdf.rs`, each under the name it has there: `site_id`, `site_id_of`,
  `introducer_id`,
  `cert_id`, `identity_hash`, `commit`, `activation_key`, `act1`, `act2`, `chain_0`,
  `revoke_commit`, `add1`, `t_add`, `add2`, `chain_after_add`, `k_req`, `k_resp`, `ratchet`,
  `site_activation_key`, `site_auth`, `site_chain_first`, `site_epoch`, `ticket_key`,
  `site_mix`, `site_chain_later`, `site_comp_message`, `k_tkt`, `pair_context`, `k_c`,
  `k_fc_req`, `k_0_hybrid`, `k_fc_resp`, `pk_0`, `fc_sig_message`, `sid`, `session_secret`,
  `session_keys`, `session`, `accept_tag`, `record_nonce`, `advance`, `refresh_root`,
  `refresh`, `half_hash`, `tls_psk`, `wg_psk`.
- Key exchange and signatures, from `pq.rs`: `device_start`, `site_respond`, `device_finish`,
  `sig_keygen`, `sign`, `verify`.

`pair_context/1` takes a map with the fields of the core's `PairContext`. `combine/2` takes a
list of `{kind, id, key}`. `k_c/2` takes a list of `{centre_id, k_c}`. `session/4` and
`session_keys/1` return a map with `k_acc`, `k_d2s`, `k_s2d`, `sess_id` and `cb`.

The binding draws no randomness. `device_start/2` takes the device's two secrets, and
`device_finish/3` takes the same two again. `site_respond/3` takes the site's secret and the
encapsulation randomness. `sig_keygen/2` takes the seed. `sign/4` takes the added randomness,
or `nil` for the deterministic variant.

### `Minicrypt.Core.Wire`

A structure is a map. Its keys are atoms, and they are the field names of the specification
as the core's `serde` feature gives them: `:centre_id`, `:E_eff`, `:sealed_AR`. A byte field
is a binary. A repeated group is a list. An optional field is a key that is there or is not.
A map with a key too many, a key missing or a value of the wrong type is an error.

A structure is named by an atom, such as `:activate_request` or `:first_contact`. A request, a
response and the content of a session record are pairs of an atom and the fields, such as
`{:ticket, %{site_id: id, bind: bind}}`, `{:ping, %{}}` and `{:data, bytes}`. A name is always
an atom and a byte string is always a binary, so the two cannot be confused. The module
documentation lists every name.

- `decode/2` and `encode/2` for every structure, and `decode_first_contact_response/2`, which
  needs to know whether the request asked for a share.
- A `QrPayload` as text (12.4): `qr_payload_to_text/1`, `qr_payload_from_text/1`.
- Exchange bodies: `req_type/1`, `request_to_payload/1`, `request_from_payload/2`,
  `request_to_body/1`, `request_from_body/1`, `response_to_payload/2`,
  `response_from_payload/2`, `response_from_body/2`, `response/2`.
- What a fetch returned, read as the kind that was asked for, 1 to 6: `fetched/2`. It gives
  the name of the structure and its fields, such as `{:snapshot_message, fields}`.
- The byte strings to MAC, sign or seal over: `before_tag/2`, `before_signature/1`,
  `before_site_auth/1`, `head/2`, `exchange_head/4`, `tickets_bytes/1`, `centre_ids/1`.
- Headers and sizes: `header/1`, `message_type/1`, `sig_len/1`, `sig_pk_len/1`.

A helper that takes a structure takes the whole map. A field the helper does not cover, such
as the `sealed` of a record whose head is wanted, still has to be present and of the right
type.

The structures of layer 5 (12.10 and 12.11) have these names:

    :manifest  :policy_table  :snapshot  :site_record  :online_key_cert  :operator_grant
    :withdrawal  :witness_signature  :witness_seal  :seal_more  :site_entry
    :leaf  :leaves  :proof_leaf  :proof  :shown_snapshot  :snapshot_message
    :witness_request  :witness_start  :gov_signatures  :manifest_message  :policy_message
    :signed_record  :site_registration  :site_answer  :witness_withdrawal

`:leaves` is a list of leaves, and `:gov_signatures` a list of `%{key_index: _, signature: _}`.
A count is never a key: the list carries it. A structure inside another is under its own
name, such as `:Snapshot` in a `:shown_snapshot`. The entries of a `:qr_payload` are under
`:centres`, in either of their two layouts. A present grant request is
`{:present_grant, fields}`, with the fields of an `:operator_grant`.

A decoder never verifies a signature (12.10). `Minicrypt.Core.Layer5` does.

### `Minicrypt.Core.Layer5`

Each function is the function or the method of the same name in the core's `layer5.rs`. A
hash is a binary of 64 bytes. A path is a list of hashes, lowest first. A method takes its
structure as `Wire` holds it. Where several structures have the method, the structure is named
first, as in `hash(:manifest, manifest)`.

- The tree (12.11): `leaf_hash/3`, `node_hash/2`, `root/1`, `path/2`, `path_len/2`,
  `root_from_path/4`.
- Leaves: `first_leaf/0`, `last_leaf/0`, `leaves_hashes/1`, `leaves_root/1`, `proof_leaf/2`,
  `proof_leaf_root/2`.
- Hashes and identifiers: `hash/2` of a manifest, a policy table, a snapshot, a site record or
  a leaf. `identity_hash/2` of a site record or a withdrawal. `cert_id/1` of a certificate.
- The message a signature covers, from bytes: `manifest_signed/1`, `policy_signed/1`,
  `snapshot_signed/1`, `site_record_signed/1`, `online_cert_signed/1`, `operator_signed/1`,
  `withdraw_signed/1`, `witness_signed/2`, `seal_signed/5`.
- The same from a structure: `signed_message/2`, `signed_message/3` for a seal and the hash of
  its manifest, `witness_message/2`, and `before_signature/2` for the three structures that
  end with their signature.
- `sign/3` and `verify/3`, with a `sig_alg` 1 key. `sign/3` takes the added randomness, or
  `nil` for the deterministic variant. `verify/3` returns `:ok` in place of `{:ok, value}`.

These functions read a map and do not ask whether the structure would encode. The core's
methods do not either. `Wire.encode/2` asks. A structure that ends with its signature can be
given a `signature` of `<<>>` before it is signed.

The binding checks no chain, threshold, quorum or date, and does not check that two leaves of
a proof are neighbours. The core has no function for those. They are the caller's.

### Schedulers

The key exchange, key generation, signing and verification run on a dirty CPU scheduler, those
of layer 5 included. So does any call whose binaries add up to more than 64 KiB. Every other
call runs on a normal scheduler and returns in well under a millisecond.

The slowest of those are the tree functions of layer 5. Measured on a machine with 16 cores,
just under 64 KiB: `root` and `path` over 1,023 hashes, and `leaves_root` and `proof_leaf`
over 340 leaves, take about 0.3 milliseconds each. Reading or writing a `SnapshotMessage` of
59,892 bytes takes about 5 microseconds.

## What it does not do

- It does not keep state. Every function is a pure function of its arguments.
- It does not draw randomness. The caller supplies every secret, nonce and seed.
- It does not check counters, times, nonces already seen or anything else a state machine
  checks.
- It does not turn on the core's `audit` feature, so the values inside the combiner are not
  readable.
- It does not bind the core's `to_bytes_unchecked`, its hex and base64url helpers or its size
  constants.

Keys cross into the VM as ordinary binaries, and the VM does not erase them.
