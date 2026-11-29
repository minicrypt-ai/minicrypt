# minicrypt-core

The formulas and wire formats of Minicrypt Draft 0.8, in Rust. It has the formulas and the structures, and no state machines yet. Its post-quantum crates are a provisional choice, and their authors describe them as unaudited.

Draft 0.8 adds layer 5. `src/layer5.rs` has every structure of 12.10 and 12.11, the hashes of the tree (a root from a list of leaves, and from one leaf with its index, `n` and path), and the message each signature covers. With `pq` it signs and verifies each signed object with SLH-DSA.

What it is for, what was chosen and what was measured: `../notes/rust-core.md`. What running it showed about Draft 0.4: `../notes/section-12-findings.md`. What Draft 0.5 did about each: `../notes/draft-0.5-changes.md`.

## Run it

```
cargo test --offline          # 91 tests in seven targets; about 10 seconds
python3 mutation_check.py     # puts 423 faults back, one at a time, and all 423 are caught; about 30 minutes
cargo run --release --features pq --example sigbench    # signing and key-exchange times
```

`tests/wire_vectors.rs` compares this crate with the vectors of the second codec, `../model/wire_vectors.json`, which was written from the text of Draft 0.8 by an author who did not see this crate. It reads every entry of that file: 238 structure cases over 60 codecs, 205 derivations, 913 inputs a decoder refuses and 328 it accepts. The two codecs agree on every one. They did the first time the comparison was run, on the first text of Draft 0.8. That text was then revised where either author had marked a sentence, and the file gained probes for rules it had not isolated. At the next comparison one input differed: a response read with a `req_type` that has no row in 12.6, under a `status` that is not zero. The revised text refuses it whatever the `status`, the first text had not said, and this crate now follows the sentence. A structure, a derivation, a field or a count the test has no name for fails it.

Two of the 423 faults are caught by those vectors alone: `a first contact's policy has tolerance before min_centres` and `a component record has its subtype before its channel`. Each changes a writer and a reader of an older structure together, so the mutant still reads what it writes. `python3 mutation_check.py --skip wire_vectors` leaves the vectors out, and those two then show as SURVIVED.

Requires Rust 1.88 or later. Two tests read vectors from `../model/`. To rebuild those:

```
cd ../model
python3 trace_vectors.py      # trace_vectors.json: every derived value in a run of the model
python3 wire.py               # wire_vectors.json: the second codec's structures and refusals
python3 kex_vectors.py        # kex_vectors.json: the key exchange from OpenSSL. Not repeatable: it draws randomness
python3 sig_vectors.py        # sig_vectors.json: SLH-DSA key pairs and signatures from the openssl command, 3.5 or later
```

## Features

| Feature | What it adds |
| --- | --- |
| `serde` | Structures to and from JSON, with bytes as hex and the field names of section 12 |
| `audit` | Records the message of every term of every `Combine` call on the thread, for the test 5.3 requires, and every `Seal` call. For tests only: the log holds keys and bindings |
| `pq` | SLH-DSA and the X25519 plus ML-KEM-768 exchange |

The tests turn on all three.

## Rules

- Nothing here draws randomness. The caller supplies it.
- `encode` reads back what it wrote, so it cannot produce what a receiver would refuse.
- A decoder applies the rules section 12 states and no other (12.1). Conformance is about whole messages: `RequestBody` and `ResponseBody` read the frame of a body, and `Request::from_body` and `Response::from_body` read all of it. Where a draft is found silent, or saying two things, the code takes the reading the text most supports and says `UNSAID`, with the section. Draft 0.7 left none. The first text of Draft 0.8 left ten. Its revised text settles each as it was read here, and no place is marked now.
- `tests/layer5.rs` states the bytes of every layout of 12.10 and 12.11 itself, and checks the tree against two other ways of computing a root. The second codec's vectors then give the same bytes, the same roots and the same signed messages.
- A test is not trusted until a mutation fails it. Add the mutation with the test.
