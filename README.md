# Minicrypt

A little plan B for secret keys.

Minicrypt lets a device and a site agree on a shared key without relying on public-key key agreement. Each holds secrets with several key centres, and the key is built from pieces that no one centre has all of, using hash functions alone. While today's key exchange still holds, it is mixed in as well, so a pairing is safe if either holds. The keys feed protocols people already trust, WireGuard first. It does not replace TLS.

**Status.** Draft 0.8 of the specification, frozen for review at the tag `draft-0.8-review-1`. Every review so far was by a language model, and no human cryptographer has read it yet. Do not protect anything with it.

## Start here

| If you want to | Go to |
| --- | --- |
| Read the protocol | [`drafts/Minicrypt Protocol Specification (Draft 0.8).md`](drafts/Minicrypt%20Protocol%20Specification%20(Draft%200.8).md), also at [minicrypt.ai/drafts](https://minicrypt.ai/drafts). Section 2 says what was run and what it found. |
| Review it in an hour | [`REVIEW_BRIEF.md`](REVIEW_BRIEF.md): the three places where we most want to be shown wrong |
| Watch it run | [`demo/`](demo/README.md), below |
| Try to break it | [`model/`](model/README.md): the executable model, and the attack schedules that worked before in `model/adversary/` |

## Watch it run

One script starts two key centres, four witnesses, a site and a device on one machine, and takes the site and the device from their first keys to a WireGuard key they both hold. Every signature is SLH-DSA and the key exchange is X25519 with ML-KEM-768. Where WireGuard is installed, two interfaces then complete a handshake under that key.

```
demo/container.sh
```

That needs `podman` or `docker` and nothing else. It builds an image in about two minutes on a 16-core desktop and runs in 68 seconds, with no network but its own loopback address. It was run under rootless podman on x86-64 Linux, and under Docker Desktop on an Apple-silicon Mac. Under Docker the WireGuard handshake is skipped, in one line, and everything else runs: both ends still export the same key.

`demo/run.sh` is the same run without a container, on Linux with Rust, Erlang, Elixir, PostgreSQL and `curl` on OpenSSL 3.5 installed. [`demo/README.md`](demo/README.md) has both routes, and one run's output whole with the size of every message.

The run shows the protocol working end to end. It is not yet a tool for putting Minicrypt in front of your own WireGuard tunnel: that comes after the review.

## What is here

| Folder | What |
| --- | --- |
| `drafts/` | Every draft of the specification, and of *Minicrypt over HTTP* |
| `model/` | The executable model in Python that the text is written from, with its tests and its re-introduced faults |
| `symbolic/` | The Tamarin model of first contact |
| `core/` | The Rust core: primitives, the combiner, every derivation and wire format |
| `device/`, `sitekit/`, `witness/` | The device, the site and the witness, in Rust on the core |
| `centre/`, `bindings/` | The key centre in Elixir, and its binding to the core |
| `demo/` | All five programs in one run |
| `notes/`, `reviews/` | Every review, what each finding came to when it was run, and each decision. A commit they name by its id is in the working history, which is not published. |

## Findings

A schedule, a counterexample or a wrong sentence is the most useful thing you can send. The address is at [minicrypt.ai/drafts](https://minicrypt.ai/drafts).

MIT licensed. Free for everyone, with an open specification and open code.
