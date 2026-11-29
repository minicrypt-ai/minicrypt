# The Rust core: what exists, what was chosen, what was measured

Written 28 November 2026, and brought up to Draft 0.5 and then Draft 0.6 the same day, to Draft 0.7 after it, and to Draft 0.8 on 29 November (`notes/draft-0.8-changes.md`, "The two codecs"). This is item 2 of the roadmap. Its gate was: derivation vectors match the Python model, every structure round-trips, and malformed inputs are rejected as 12.1 requires. **The gate is met.** What the work found in Draft 0.4 is in `notes/section-12-findings.md`, and what Draft 0.5 did about it in `notes/draft-0.5-changes.md`. What Draft 0.6 changed is in `notes/draft-0.6-changes.md`.

## What exists

`core/` is one crate, `minicrypt-core`, about 4,800 lines with another 6,500 of tests. It implements Draft 0.8. It forbids unsafe code.

| File | Contents |
| --- | --- |
| `src/prim.rs` | `H`, `MAC`, `Derive`, `Seal`, `Open`, labels, `Combine` with its three checks |
| `src/kdf.rs` | One function for each formula of sections 6 to 8 |
| `src/wire.rs` | Header, integers, length-prefixed bytes, the ranges of 12.1 |
| `src/structs.rs` | Every structure of sections 12.2 to 12.8, with its writer and reader |
| `src/layer5.rs` | Every structure of 12.10 and 12.11, the tree and its paths, and what each signature of layer 5 covers. No rule of section 10. |
| `src/pq.rs` | SLH-DSA and the hybrid key exchange. Behind the feature `pq` |
| `mutation_check.py` | 423 faults, put back one at a time |

It has the formulas and the structures. **It has no state machines:** nothing in it decides when a message is accepted, stores anything, or talks to a network. Those rules exist only in `model/mc.py`.

## What is checked

| Test | What it compares | Result |
| --- | --- | --- |
| `tests/model_trace.rs` | Every derived value in a run of `mc.py` through layers 1 to 3 | 158 values, all match |
| `tests/wire_vectors.rs` | Every structure and derivation against `model/wire.py`, both directions | 238 cases over 60 structures and 205 derivations match. 913 inputs refused by both, 328 accepted by both, no difference. A case the test has no name for fails it. |
| `tests/layer5.rs` | Byte counts and layouts of 12.10 and 12.11, each decoder rule, the tree against two other ways of working a root, and each of the nine signatures made and checked with real SLH-DSA | Passes. 93,567 changed inputs each refused or read back exactly |
| `tests/structures.rs` | Byte counts stated in the draft. Truncation, trailing bytes, every single-byte change | All as stated. 66,640 changed inputs each refused or read back exactly |
| `tests/combiner.rs` | The checks of 5.3 as Draft 0.7 has it. Every term's message is recomputed from the `hmac` and `sha2` crates. Two calls that differ in one key share no term message, for every `n` and position, and for the three schedules of section 2.5 | Passes |
| `tests/walk.rs` | Layers 1 to 3 carried end to end in the wire formats | Passes with the audit on |
| `tests/pq.rs` | Sizes of 5.5 and 5.6, refusals, the key exchange and the signatures against OpenSSL | Passes |
| `mutation_check.py` | Each fault makes a test fail | 423 of 423. With only the comparison with `wire.py` running, 399. Two of them swap two fields in a writer and its reader together, and only the comparison with `wire.py` catches those. One takes the parts of a signing seed in another order, and only the comparison with OpenSSL catches that |

Run everything with `cargo test --offline` in `core/`, 91 tests in about 10 seconds, then `python3 mutation_check.py`, about 30 minutes. Run both on `ryzen.local`. `--skip wire_vectors` leaves the comparison out, for when the second codec's vectors are being rebuilt.

## Decisions taken provisionally

Each of these is open. None has been put to James yet.

1. **Location.** `core/` in this repository.
2. **The crate draws no randomness.** Every nonce, seed and ephemeral secret is an argument. The caller supplies them from a hardware-seeded source (5.10), and every test repeats exactly.
3. **`encode` reads back what it wrote.** A value that a receiver would refuse cannot be encoded.
4. **Where the text does not decide, the code says so.** Against Draft 0.4 there were 15 such places, marked `CHOICE`, and each became an item in the findings note. Draft 0.5 decides all of them, and 12.1 now closes the list of what a decoder refuses. A place found unsaid in a later draft is marked `UNSAID:`. The first text of Draft 0.6 had five, and the second codec's author marked the same five. The first text of Draft 0.8 had ten, among twenty sentences this author listed. Its revised text settles each, and no mark is left. The text was changed to decide each, and none is left.
5. **Secrets are wiped when dropped**, and tags are compared in constant time. Nobody has reviewed either for completeness.

## The crates

All from the RustCrypto project except X25519. What each says of itself was read from its own documentation on 28 November, not recalled.

| Crate | Version | Used for | What it says of itself |
| --- | --- | --- | --- |
| `sha2`, `hmac` | 0.11.2, 0.13.0 | `H`, `MAC`, `Derive` | Not checked |
| `aes-gcm-siv` | 0.12.1 | `Seal`, `Open` | "No security audits of this crate have ever been performed." Some of its dependencies were covered by an audit of `aes-gcm` |
| `ml-kem` | 0.3.4 | ML-KEM-768 | "Has never been independently audited" |
| `slh-dsa` | 0.2.0-rc.5 | SLH-DSA | "Has never been independently audited." A release candidate |
| `x25519-dalek` | 3.0.0 | X25519 | Not checked |

**These are a way to run section 5, not a choice for a release.** No alternative has been surveyed. Three things are known and bear on the choice:

- `ml-kem` performs the FIPS 203 check on an encapsulation key that 5.6 requires. A test confirms a bad key is refused.
- `slh-dsa` takes the context string and the optional randomness as arguments, which the draft needs.
- SLH-DSA output is compared with OpenSSL 4.1, through the `openssl` command (`model/sig_vectors.py`). For each `sig_alg`, the key pair from a seed, a deterministic signature and a hedged signature with given randomness are equal byte for byte, under the context string `MC1`. A signature OpenSSL made under another context string, or under none, is refused. This shows the crate computes FIPS 205 as OpenSSL does on these inputs. It is not an audit of the crate, and it says nothing about side channels.

## Measurements

Release build, one thread, median of repeated runs, from `examples/sigbench.rs`. This is the first data for item 3 of the roadmap. It is one unoptimised implementation on two desktop processors. **No phone has been measured.**

| | Apple M1 Max | | | AMD Ryzen 9 9950X | | |
| --- | --- | --- | --- | --- | --- | --- |
| | Key generation | Sign | Verify | Key generation | Sign | Verify |
| `sig_alg` 1, SLH-DSA-SHA2-256s | 12.4 ms | 176.4 ms | 0.25 ms | 17.0 ms | 243.9 ms | 0.32 ms |
| `sig_alg` 2, SLH-DSA-SHA2-128s | 12.4 ms | 95.0 ms | 0.10 ms | 15.6 ms | 120.0 ms | 0.13 ms |
| `sig_alg` 3, SLH-DSA-SHA2-128f | 0.19 ms | 4.6 ms | 0.28 ms | 0.28 ms | 5.9 ms | 0.35 ms |

| Hybrid key exchange | Apple M1 Max | AMD Ryzen 9 9950X |
| --- | --- | --- |
| Device makes its share | 74 µs | 89 µs |
| Site responds | 115 µs | 127 µs |
| Device finishes | 123 µs | 160 µs |

What follows for the design:

- **A site signs once per first contact.** With `sig_alg` 2, the default for online keys, that is about 100 ms of one core: 8 to 10 first contacts per core per second. A site that is paired with once and then uses sessions will not notice. A site under a flood of first-contact requests will, and the tickets it must open first are its only brake.
- **`sig_alg` 3 signs about 20 times faster** and its signature is 17,088 bytes against 7,856. The first-contact response grows from about 9 KB to about 18 KB.
- **Verifying is cheap everywhere:** well under a millisecond. The device's side of a first contact is not the cost.
- **The key exchange does not matter** next to the signature.

## What is not there

- State machines, storage and transport, as said above.
- The rules of layer 5. The crate reads and writes its structures and checks a path and a signature. What a witness, a centre or a reader then decides exists only in `model/l5.py`.
- Bindings for Swift, Kotlin and Elixir. Elixir is decided: the centre calls this core through a NIF (James, 28 November), so one core holds the primitives and the codec and the state machines are written in Elixir. Swift and Kotlin are undecided.
- A review of side channels. The primitives are the crates' own.
- A build without the standard library.
- Fuzzing beyond the single-byte changes in `tests/structures.rs`.
