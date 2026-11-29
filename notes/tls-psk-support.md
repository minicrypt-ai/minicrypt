# TLS 1.3 external pre-shared keys: which libraries accept them

Checked 28 November 2026, for the optional TLS adapter of section 8.6. That adapter needs:

- TLS 1.3 with a key and identity the application supplies;
- the cipher suite `TLS_AES_256_GCM_SHA384`, so a PSK bound to SHA-384;
- `psk_dhe_ke` with a hybrid group in hybrid mode;
- `psk_ke` in symmetric-only mode.

The spec imports the key following RFC 9258. A library without a native importer can still be used if the application computes the imported key itself.

## Results

| Library | External PSK in TLS 1.3 | SHA-384 | `psk_dhe_ke`, hybrid group | `psk_ke` | How checked |
| --- | --- | --- | --- | --- | --- |
| OpenSSL 4.1.0 | Yes: `SSL_CTX_set_psk_use_session_callback` and `SSL_CTX_set_psk_find_session_callback` | Yes | Yes, `X25519MLKEM768` | Yes, with `SSL_OP_ALLOW_NO_DHE_KEX` and `SSL_OP_PREFER_NO_DHE_KEX` | Run, both roles |
| BoringSSL (source of 25 November 2026) | Yes, only through its RFC 9258 importer: `SSL_CREDENTIAL_new_pre_shared_key(key, id, md, context)` | The caller chooses the hash | Yes | No. The client requires a key share ("we require per-connection forward secrecy and do not support psk_ke", `ssl/tls13_client.cc`) | Source read, not run |
| Python `ssl` (3.x on OpenSSL 4.1.0) | Yes: `set_psk_client_callback` and `set_psk_server_callback` | **No.** It works with `TLS_AES_128_GCM_SHA256` and fails with `TLS_AES_256_GCM_SHA384` | Yes (SHA-256 only) | Not tried | Run, client role |
| Apple Network framework (macOS 27.2.1) | **Failed.** With `sec_protocol_options_add_pre_shared_key` set, the client sends no ClientHello at all, and an Apple server rejects every connection. This holds for TLS 1.3 and for Apple's own TLS 1.2 PSK sample settings. Without a PSK the same program sends a normal ClientHello. | – | – | – | Run, both roles |
| Erlang/OTP 29, `ssl` 11.7.9 | **No.** `ssl:connect` returns `{options,incompatible,[psk_identity,{versions,['tlsv1.3']}]}`. The docs list `psk_identity` and `user_lookup_fun` under "Options only relevant to TLS versions prior to TLS-1.3". | – | – | – | Run, client role |
| Go 1.27.4 `crypto/tls` | **No.** Its PSK code is for session resumption only. golang/go#6379 is open, milestone "Unplanned". | – | – | – | Source read |
| rustls 0.23.46 and 0.24.0-dev.3 | **No.** It has no public PSK API, and its PSK paths serve resumption only. rustls/rustls#174 is open. | – | – | – | Source read |
| Android (Conscrypt) | **No** TLS 1.3 external PSK is documented. `PSKKeyManager` enables the TLS 1.2 `TLS_PSK_*` suites only. | – | – | – | Docs only |
| Java JSSE | Not checked. There is no Java runtime on this machine, and openjdk.org refused the fetch. | | | | – |

A wrong key fails as it should. An OpenSSL server reports "binder does not verify", and the client receives "decrypt error".

The `openssl s_client -psk` and `s_server -psk` tools bind the key to SHA-256 whatever suite is asked for. A test against SHA-384 needs the library API; the reference peer below uses it.

## What follows for the spec

- **Who can use the adapter.** Both ends can use it today on OpenSSL, in both modes. In hybrid mode, BoringSSL should work too, and its importer takes exactly the spec's inputs: key, identity, hash and context.
- **Who cannot.** Apple's platform stack, Go, rustls, Erlang and Android have no working path. Apps on those stacks either bundle a TLS library or use sealed sessions.
- **`psk_ke` support.** Symmetric-only mode works with OpenSSL alone among the libraries checked. BoringSSL refuses `psk_ke` on purpose.
- **The SHA-384 mandate.** It rules out stacks that offer only the older PSK callbacks, which bind to SHA-256 (Python's `ssl` is one).

## Reproducing

The programs are in `notes/tls-psk/`:

- `mcpsk.c`, the OpenSSL reference peer.
- `apple.swift`, the Network framework test.
- `py.py`, the Python client.

Build them as follows:

```
cc -o mcpsk mcpsk.c -I$(brew --prefix openssl@4)/include -L$(brew --prefix openssl@4)/lib -lssl -lcrypto
swiftc -O -o apple apple.swift
./mcpsk server dhe 4500 <64 hex> mc1-test &   # or "ke" for psk_ke
./mcpsk client dhe 4500 <64 hex> mc1-test
```

Not done:
- an interop run between BoringSSL and OpenSSL using the spec's RFC 9258 import, because building BoringSSL was not permitted in this session;
- any Java check.
