# Minicrypt over HTTP (Draft 0.1)

Nov 28, 2026 · James Tippett, Claude Fable 5.2

An integration profile for the Minicrypt Protocol Specification, Draft 0.7. A section number refers to that document unless it says "of this profile".

## 1. What this is

The specification defines messages and says what each party does with them. It leaves open how the bytes travel. Section 8.6 names an integration profile for carrying session records over HTTP. This is that profile, and it covers every other message as well.

It is small on purpose. One URL for each party, one message in each request, and no meaning in anything HTTP adds.

**Status.** Written from the text of Draft 0.6 and brought to Draft 0.7, which changed no message and no layout. Its first implementation is the demonstration centre, site and client. Section 9 lists three things this profile found unsaid in Draft 0.6, which Draft 0.7 now says.

## 2. Principles

Four rules, from which the rest follows.

1. **The body is the message.** A request body is one Minicrypt message, or a run of session records, exactly as section 12 writes them. So is a response body. Nothing is wrapped, encoded or renamed.
2. **HTTP carries no meaning.** No party changes state because of a status code, a header or a redirect. Everything a party acts on is inside a message that it can authenticate.
3. **A retry is the same bytes.** The specification already makes every request safe to send again: a centre answers a repeat from its cache (section 6.8), and a site returns its stored response (section 7.5). An HTTP client retries by sending the stored body again.
4. **Anything unusable is silence.** A response that is not the message the client is waiting for is treated as no response: a wrong status, a wrong media type, a body that does not decode, a timeout. The specification says what to do with silence in each case.

Why rule 2: the specification forbids a state change on unauthenticated input (section 5.10), and nothing HTTP adds is authenticated.

## 3. The endpoint

Each centre and each site serves one URL.

```
POST /.well-known/minicrypt
Content-Type: application/vnd.minicrypt
```

| Party | URL |
| --- | --- |
| Site, over TLS | `https://` + `service_name` + `/.well-known/minicrypt` (section 6.9) |
| Site, over plain transport | `http://` + host and port + `/.well-known/minicrypt` |
| Centre | The same path, on the centre's host |

- The server tells messages apart by the type byte of the header (section 12.2). The URL says nothing about what is being sent.
- A party answers `Refused` to a type it does not serve.
- A host may be a centre and a site at once. The types do not overlap.
- A site publishes which carriers it offers (section 10.3). Where its plain carrier listens, and each centre's host, will be published the same way, in the site's record and in the manifest. Their layouts belong to layer 5. Until they exist, these values are configuration.
- Paths below `/.well-known/minicrypt/` are reserved for what layer 5 publishes.

Why one URL: an integrator mounts one route, and a path that named the operation would say in the clear what the type byte already says.

**Names.** `application/vnd.minicrypt` is a media type in the vendor tree of RFC 6838, which needs a registration with IANA and no standards process. The name without `vnd.` is for a standards body to assign. The suffix `minicrypt` under `/.well-known/` needs a registration under RFC 8615. Neither registration has been made.

### 3.1 Requests

- The method is `POST`. The media type is `application/vnd.minicrypt`.
- The body is sent as it is. A sender MUST NOT apply a content coding, and a server MUST refuse a request that names one.
- A client MUST NOT send cookies, credentials or any header whose value is particular to the device. It keeps no cookie a server sets.
- A client MUST NOT follow a redirect. A redirect is silence.
- Any version of HTTP will do. Nothing here depends on a connection staying open, and a session is not tied to a connection.

Why no device headers: the device sends no value that is stable across pairings (section 3.3), and a header would be one.

### 3.2 Responses

- A server that handled the request as Minicrypt answers with status 200 and the media type `application/vnd.minicrypt`. The body is the reply, `Refused`, or empty.
- Where the specification says a party replies "with `Refused`, or with nothing", nothing is status 200 with an empty body.
- A server sends `Cache-Control: no-store`.
- A server MUST NOT add a header or choose a status that depends on which check failed (section 5.10).
- A server MAY answer 429 or 503 to shed load before it looks at a body, 413 to a body larger than section 3.3 of this profile allows, 405 to another method and 415 to another media type. A client treats each as silence.
- A client MAY wait as long as `Retry-After` asks before it sends again, up to a limit of its own. The header is a hint. It is not authenticated.

### 3.3 Sizes

A server MAY refuse a body larger than the largest it could accept.

| Endpoint | Largest request body |
| --- | --- |
| Centre | 1 MiB + 52 bytes, an `ExchangeRequest` at its limit (section 12.6) |
| Site | 1 MiB, a run of records (section 6 of this profile) |

A response body has the same limits.

## 4. Messages to a centre

What a centre's endpoint accepts, and what answers each.

| Request | From | Response body | Carrier |
| --- | --- | --- | --- |
| `ActivateRequest` | Device | `ActivateResponse`, or `Refused` | Any |
| `ExchangeRequest` | Device | `ExchangeResponse`, or `Refused` | Any |
| `RevokeRequest` | Anyone holding `r` | Empty, always | Any |
| `ComponentRequest` | Device | `ComponentReply`, or `Refused` | TLS only |
| `SiteActivateRequest` | Site | `SiteActivateResponse`, or `Refused` | Any |
| `SiteComponentRequest` | Site | `SiteComponentReply`, or `Refused` | TLS only |

- **TLS only.** A `ComponentReply` and a `SiteComponentReply` carry a secret that nothing but the connection protects. A centre MUST answer `Refused` to either request on a plain connection, and a client MUST NOT send one there.
- **Any carrier.** The other four protect themselves. While policy trusts a public-key exchange they SHOULD travel inside TLS as well (section 4.4).
- **Revocation.** The response to a `RevokeRequest` is empty whether the account was closed, was already closed, or never existed. A reply that said "closed" could not be authenticated (section 12.10), so none is given. The request may be sent again.
- **Retries.** A device keeps the exact bytes of an `ExchangeRequest` and sends them until a response opens (section 6.8). The same holds for an `ActivateRequest` while its account is pending (section 6.4), and for a site's `SiteActivateRequest` (section 6.10).

### 4.1 The key exchange of a connection

Two rules of the specification need to know which key exchange protected a connection. A centre records it with a network component and with a site component fetched over TLS, and the other side reports what it saw (sections 6.2 and 6.10).

| Key exchange of the TLS connection | Identifier (section 5.9) |
| --- | --- |
| A classical group alone: `x25519`, `secp256r1`, `secp384r1` and the like. Any version of TLS before 1.3. | 0 |
| A hybrid of a classical group and ML-KEM: `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` | 1 |
| ML-KEM alone | 2 |
| Anything else, or not known | 15 |

- Each side takes the group from its own TLS library, for the handshake that made the connection's keys.
- A centre behind a proxy that ends TLS needs the group from that proxy, over a path the centre's operator controls. A centre that cannot learn it records 15.
- A client that cannot learn it reports 15.
- "The same reply to the same request" (section 6.10) holds only when the repeat arrives over a connection with the identifier of the first. The centre compares the two identifiers and answers `Refused` if they differ.

Why 15 and not a guess: 15 is always treated as broken (section 5.9), so an unknown exchange earns no credit.

## 5. Messages to a site

What a site's endpoint accepts.

| Request | Response body |
| --- | --- |
| `FirstContact`, for a new pairing | `FirstContactResponse`, or `Refused` |
| `SessionOpen` | `SessionAccept`, or `Refused` |
| One or more `Record`s of one session | Zero or more `Record`s of that session, or `Refused` |

- A device keeps the exact bytes of a `FirstContact` and sends them until it has a response it accepts, or gives the request up. The site answers a repeat from its response store (step 1 of section 7.5).
- A `SessionOpen` is not sent again. A device that gets no `SessionAccept` builds a new one, with a new nonce. The site discards the session nobody used after 30 seconds (section 5.4).
- A refresh travels as a record inside a session (section 8.4). A `FirstContact` that names a pairing to refresh and arrives on its own is refused (step 6 of section 7.5).

## 6. Sessions

How the records of section 8.2 travel in requests and responses.

### 6.1 The exchange

```
request body   = Record || Record || ...        one or more, device to site
response body  = Record || Record || ...        zero or more, site to device
```

- Every record of a body belongs to one session and one direction. They are in order of `seq`, with none missing.
- A record gives its own length (section 12.8), so a run needs no framing.
- The site processes the records of a request in order. Its response holds what those records are answered with, a state record for each advance or refresh among them (sections 8.3 and 8.4), and any data the site has waiting for that session.
- A body is at most 1 MiB. What does not fit waits for the next exchange.
- If a body does not decode as a run of records, or a record names another session than the first, or a record is not the next in sequence or does not open, the site answers `Refused`. It keeps the effect of the records before the faulty one, because each was authenticated when it was processed.

### 6.2 One request at a time

A device MUST NOT send a request for a session while an earlier request of that session has no response.

Why: a receiver refuses any record that is not the next in sequence (section 8.2). Two requests in flight can arrive in either order.

Several sessions may run at once, each with its own requests (section 5.4 allows 16 for a pairing).

### 6.3 Asking for what is waiting

HTTP gives a site no way to speak first. A device that expects data sends a data record with an empty payload, which section 12.8 allows. The site answers with what it has.

- Under this profile, a data record with an empty payload is not handed to the application, at either end.
- A site that has nothing to send answers with an empty body.

### 6.4 A lost response

A request whose response is lost, late or unusable ends the session for the device.

1. The device sends nothing more in that session and forgets its keys.
2. It opens a new session, trying its candidate keys as section 8.5 says.
3. What it does next depends on what was in the lost exchange.

| The request held | The device then |
| --- | --- |
| An advance | Learns the outcome from the new session: which key the site accepts, or the state record that answers a new advance |
| A refresh | Keeps the pending key and every other candidate (section 8.5). The new session, or an advance in it, shows which the site holds. |
| Data | Does not know whether the site processed it. The application decides whether to send it again. |

Why not send the request again: the site may have processed it. The records would then be out of sequence, and the site's answer, which the device never saw, cannot be asked for twice.

Why this is enough: sessions do not change the pair key, a new one costs one exchange with no public-key work, and advance and refresh were designed to survive a lost reply. The model explores them under every ordering of loss and delay (section 8.5).

`Refused` is unusable in the same sense. It is not authenticated, so it changes nothing the device stores about the pairing. The device abandons the session it was sent in, which is something a device may do at any time.

### 6.5 Ending a session

Either side ends a session with a close record (section 8.2). A device may also stop using one. A site discards a session after 24 hours, or 30 seconds after opening if no record came (section 5.4).

### 6.6 Sites with several servers

A session's state has one writer (section 5.10). A site that runs several servers either shares that state among them or sends each session's requests to one server.

- A request of records names its session in bytes 6 to 21 of the body, in the clear.
- A `SessionOpen` names the key generation, `sid`, in the same bytes.
- Replay entries and stored first-contact responses MUST be shared by all servers in any case (section 7.5).

## 7. What a client does with a response

One table for every request.

| Sent | A response it can use | Anything else |
| --- | --- | --- |
| `ActivateRequest` | An `ActivateResponse` whose `tag2` verifies (section 6.4) | Keep the request. Send it again later. |
| `ExchangeRequest` | An `ExchangeResponse` that opens (section 6.8) | Keep the request. Send it again later. |
| `RevokeRequest` | None exists | Send it again if in doubt |
| `ComponentRequest` | A `ComponentReply` | Ask again. Each reply is a new component. |
| `SiteComponentRequest` | A `SiteComponentReply` | Send the same request again, over the same kind of connection. It gets the same reply while the component is unused (section 6.10). |
| `SiteActivateRequest` | A `SiteActivateResponse` whose `tag2` verifies (section 6.10) | Keep the request. Send it again. |
| `FirstContact` | A `FirstContactResponse` that passes the device's checks (section 7.5) | Keep the request. Send it again, or give it up. |
| `SessionOpen` | A `SessionAccept` whose tag verifies | Try the next candidate key (section 8.5) |
| Records | Records that open, in sequence | Abandon the session (section 6.4 of this profile) |

"Anything else" is one case: `Refused`, an empty body, a body that does not decode, a message of another type, a status other than 200, a redirect, no response.

## 8. What an observer of plain HTTP sees

This profile adds nothing to what the messages already show. Over TLS an observer sees the host and the sizes. Over plain transport it also sees each message's head.

| Message | Visible in the clear |
| --- | --- |
| `ExchangeRequest` and its response | `centre_id`, `account_id`, the counter, the padded length |
| `FirstContact` | `site_id`, `bind`, the profile and mode, the tickets' heads, the device's share |
| `FirstContactResponse` | `pairing_id`, the hash of the request, the certificate's identifier, the signature |
| `SessionOpen` | `sid`, which stays the same between two advances (section 8.2) |
| `Record` | `sess_id`, `seq`, the length |

Everything else is sealed. Metadata privacy is a non-goal of the specification (section 4.6), and this profile does not change that.

## 9. What the specification took from this profile

Three things came up while writing this profile against Draft 0.6. Draft 0.7 says each of them, as this profile had decided it.

| Where | What Draft 0.6 did not say | What Draft 0.7 and this profile say |
| --- | --- | --- |
| Section 12.2 | What a site replies to a record it cannot use. The list of messages answered by `Refused` does not include `Record`. | `Refused` (section 6.1 of this profile) |
| Section 5.9 | Which TLS groups each identifier stands for | The table of section 4.1 of this profile |
| Section 12.8 | Whether a data record with an empty payload means anything to the application | It does not. It asks for waiting data (section 6.3 of this profile). |

## 10. Checklist

**Both ends**

- [ ] One URL, `POST`, `application/vnd.minicrypt`. The body is the message and nothing else.
- [ ] No state change on a status code, a header or a redirect.
- [ ] No content coding.

**Clients**

- [ ] A retry sends the stored bytes.
- [ ] No cookies, no credentials, no header particular to the device. No redirect followed.
- [ ] `ComponentRequest` and `SiteComponentRequest` go over TLS only, and the TLS group is read from the library.
- [ ] One request at a time for each session.
- [ ] A session is abandoned on any response that is not records in sequence. Nothing about the pairing changes.
- [ ] An empty data record is not handed to the application.

**Servers**

- [ ] Status 200 for every request handled as Minicrypt, whatever the outcome. `Cache-Control: no-store`.
- [ ] Nothing in the response depends on which check failed.
- [ ] A type the party does not serve gets `Refused`.
- [ ] A `RevokeRequest` gets an empty body in every case.
- [ ] A `ComponentRequest` or `SiteComponentRequest` on a plain connection gets `Refused`.
- [ ] The key-exchange identifier comes from the connection, and is 15 when it cannot be learned.
- [ ] Records are processed in order. A faulty one gets `Refused`, and the ones before it stand.
- [ ] A session's state has one writer.
