# Minicrypt over HTTP (Draft 0.2)

Nov 29, 2026 · James Tippett, Claude Fable 5.2

An integration profile for the Minicrypt Protocol Specification, Draft 0.8. A section number refers to that document unless it says "of this profile".

## 1. What this is

The specification defines messages and says what each party does with them. It leaves open how the bytes travel. Section 8.6 names an integration profile for carrying session records over HTTP. This is that profile, and it covers every other message as well.

It is small on purpose. One URL for each party, one message in each request, and no meaning in anything HTTP adds.

**Status.** Draft 0.1 of this profile has two implementations, a device and a key centre, each written from it and from Draft 0.7 of the specification. This draft answers what they found (section 10 of this profile) and adds how layer 5's objects are fetched and sent (section 7 of this profile). Nothing has implemented section 7 yet, and no site has implemented any of it.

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
- A site publishes which carriers it offers, in its record (section 12.10). Where its plain carrier listens, and the host of each centre and each witness, are configuration: the manifest names neither (section 10.11).
- A `GET` of the same URL, and of paths below it, fetches what layer 5 publishes (section 7 of this profile). A site serves nothing below its URL: a request there gets 404. A `POST` below the URL of a centre or a witness gets 404 or 405, and a client reads either as silence.

Why one URL: an integrator mounts one route, and a path that named the operation would say in the clear what the type byte already says.

**Names.** `application/vnd.minicrypt` is a media type in the vendor tree of RFC 6838, which needs a registration with IANA and no standards process. The name without `vnd.` is for a standards body to assign. The suffix `minicrypt` under `/.well-known/` needs a registration under RFC 8615. The scheme `minicrypt` of a link (section 7.3) needs one under RFC 7595. None of the three has been made.

### 3.1 Requests

- The method is `POST`. The media type is `application/vnd.minicrypt`. A parameter after it is ignored.
- The body is sent as it is. A sender MUST NOT apply a content coding. A server MUST answer 415 to a request whose `Content-Encoding` names one. `identity` is not a coding. A client treats a response that names one as silence.
- A client MUST NOT send cookies, credentials or any header whose value is particular to the device. It keeps no cookie a server sets.
- A client MUST NOT follow a redirect. A redirect is silence.
- Any version of HTTP will do. Nothing here depends on a connection staying open, and a session is not tied to a connection.

Why no device headers: the device sends no value that is stable across pairings (section 3.3), and a header would be one.

### 3.2 Responses

- A server that handled the request as Minicrypt answers with status 200 and the media type `application/vnd.minicrypt`. The body is the reply, `Refused`, or empty.
- Where the specification says a party replies "with `Refused`, or with nothing", nothing is status 200 with an empty body.
- A body of the right media type that does not decode is handled as Minicrypt: the answer is status 200 with `Refused`, at a centre as at a site.
- A server sends `Cache-Control: no-store`.
- A server MUST NOT add a header or choose a status that depends on which check failed (section 5.10).
- A server MAY answer 429 or 503 to shed load before it looks at a body, 413 to a body larger than section 3.3 of this profile allows, 405 to another method, and 415 to another media type or to a content coding. A client treats each as silence.
- A server that has decided on a request and cannot store what it decided answers 503 with an empty body, whatever the message was. The failure is the store's, and no check's. A client treats it as silence and sends again.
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
| `SiteRegistration` | Site | Empty, or `Refused` | Any |
| `Withdrawal` | The holder of a site's identity key | Empty, or `Refused` | Any |

- **TLS only.** A `ComponentReply` and a `SiteComponentReply` carry a secret that nothing but the connection protects. A centre MUST answer `Refused` to either request on a plain connection, and a client MUST NOT send one there.
- **Any carrier.** The others protect themselves. While policy trusts a public-key exchange they SHOULD travel inside TLS as well (section 4.4).
- **Revocation.** The response to a `RevokeRequest` is empty whether the account was closed, was already closed, or never existed (section 6.5). The request may be sent again.
- **Registration and withdrawal.** Neither reply can be relied on. The centre says what it accepted in its next snapshot, and the site reads its entry there (section 10.7).
- **A grant** travels inside the centre channel, as request type 9 of an `ExchangeRequest` (section 12.6). A grant is nearly 30,000 bytes, which the padded body holds.
- **Retries.** A device keeps the exact bytes of an `ExchangeRequest` and sends them until a response opens (section 6.8). The same holds for an `ActivateRequest` while its account is pending (section 6.4), and for a site's `SiteActivateRequest` (section 6.10).

### 4.1 The key exchange of a connection

Two rules of the specification need to know which key exchange protected a connection. A centre records it with a network component and with a site component fetched over TLS, and the other side reports what it saw (sections 6.2 and 6.10).

| Group of the TLS 1.3 handshake, by its code point in the IANA registry "TLS Supported Groups" | Identifier (section 5.9) |
| --- | --- |
| 23 to 33, 41, and 256 to 260: a classical group alone, such as `secp256r1` (23) and `x25519` (29). Any version of TLS before 1.3, whatever the group. | 0 |
| 4587 `SecP256r1MLKEM768`, 4588 `X25519MLKEM768`, 4589 `SecP384r1MLKEM1024`, 4590 `curveSM2MLKEM768`, 4591 `MLKEM1024X448` | 1 |
| 513 `MLKEM768`, 514 `MLKEM1024` | 2 |
| Any other code point | 15 |

- **The table is by code point**, so that both ends of a connection place a group alike. The code points are those of the registry as it stood on 29 November 2026. A group registered later is 15 until a later draft places it.
- **ML-KEM-512, alone or in a hybrid, is 15.** The specification's own exchange uses ML-KEM-768 (section 5.6), and identifiers 1 and 2 claim no less.
- Each side takes the group from its own TLS library, for the handshake that made the connection's keys.
- **A party that cannot learn the group neither asks for a component on that connection nor issues one.** A centre answers `Refused` to a `ComponentRequest` or a `SiteComponentRequest` there. A device adds a component another way, and a site uses the relay path (section 6.10).
- A centre behind a proxy that ends TLS needs the group from that proxy. The proxy and the centre have one operator, and the header that carries the group between them is that deployment's own. A centre MUST NOT take it from a request that did not come through its proxy.
- "The same reply to the same request" (section 6.10) holds only when the repeat arrives over a connection with the identifier of the first. The centre compares the two identifiers and answers `Refused` if they differ.

Why not record 15 for an exchange that is not known: the centre refuses an activation whose two observed values differ (sections 6.4 and 6.10). A client that reported 15 would fail at every centre that learned the group, and a centre that recorded 15 would fail every client that learned it.

**A setting for development.** An implementation MAY offer a setting, off by default, that takes a plain connection from the loopback address as if it were TLS and records identifier 15 for it. Identifier 15 earns no credit under any policy (section 5.9). A device with the setting on sends a `ComponentRequest` over such a connection and reports 15. The loopback address is an address, in `127.0.0.0/8` or `::1`, and never a name: `localhost` may resolve elsewhere. A party that runs with the setting on does not conform to this profile.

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
- **An empty body answers a request none of whose records is owed a reply**: data and close. A request that held an advance or a refresh is owed a state record, and an empty body in answer to it is silence (section 6.4 of this profile).
- A body is at most 1 MiB. What does not fit waits for the next exchange.
- A site first reads the whole body as a run of records of one session. If the body does not decode as one, or a record names another session than the first, the site answers `Refused` and no record of the body has any effect. It then processes the records in order. If one is not the next in sequence, does not open, or opens to content the site cannot use, the site answers `Refused`. It keeps the effect of the records before that one, because each was authenticated when it was processed.

### 6.2 One request at a time

A device MUST NOT send a request for a session while an earlier request of that session has no response.

Why: a receiver refuses any record that is not the next in sequence (section 8.2). Two requests in flight can arrive in either order.

Several sessions may run at once, each with its own requests (section 5.4 allows 16 for a pairing).

### 6.3 Asking for what is waiting

HTTP gives a site no way to speak first. A device that expects data sends a data record with an empty payload, which section 12.8 allows. The site answers with what it has.

- Under this profile, a data record with an empty payload is not handed to the application, at either end.
- A site that has nothing to send answers with an empty body.

### 6.4 A lost response

A request whose response is lost, late or unusable ends the session for the device. An empty body is a usable response to data and close records, and to nothing else (section 6.1 of this profile).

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

## 7. What layer 5 publishes

Everything here is signed, or proved against something signed (section 12.11). So it needs no channel, and a server gives the same bytes to anyone who asks. A reader applies the rules of section 10.3 to whatever it is given, wherever it came from.

### 7.1 Fetching

```
GET /.well-known/minicrypt[/...]
Accept: application/vnd.minicrypt
```

| Served by | Path below `/.well-known/minicrypt` | Body |
| --- | --- | --- |
| A site | None: the URL itself | The site's `SignedRecord` |
| A centre | `/manifest/` + version, in decimal | The `ManifestMessage` for that version |
| A centre | `/policy` | The `PolicyMessage` it holds |
| A centre | `/snapshot` | A `SnapshotMessage`: its latest snapshot, with the witness signatures it holds |
| A centre | `/site/` + `site_id`, 32 hex digits | A `SiteAnswer` under its latest snapshot |
| A centre | `/cert/` + `cert_id`, 32 hex digits | An `OnlineKeyCert` |
| A witness | `/witness/` + `centre_id`, in decimal, + `/snapshot` | A `SnapshotMessage`: the latest snapshot it has signed for that centre under the manifest it holds, with the centre's signature and its own |
| A witness | `/witness/` + `centre_id` + `/site/` + `site_id` | A `SiteAnswer` under that snapshot, with no record |
| A witness | `/witness/` + `centre_id` + `/objection/` + `site_id` | A `WitnessWithdrawal`: the objection it holds for that site at that centre |

- Hex digits are lower-case. A number in decimal has no leading zero.
- The answer is status 200 with the structure as the body, or status 404 with an empty body. A centre and a witness answer 404 to a `GET` of the URL itself: only a site serves something there. A reader treats anything but a body that decodes as silence. A centre and a witness name the media type `application/vnd.minicrypt` on an answer of status 200 and apply no content coding. A reader refuses an answer that names a content coding, and does not refuse one for its media type: the decoder and the signatures decide.
- A centre gives the same bytes for these as for the fetch of its centre channel, kinds 2 to 6 (section 12.6).
- The limits of section 3.3 of this profile do not apply to these answers. A structure too large for the body of a centre exchange is fetched here and not there (section 12.6).
- A `SiteAnswer` names the snapshot it is proved under. A reader that holds another snapshot fetches `/snapshot` again.
- A witness that has signed nothing for a centre under the manifest it holds answers 404 for that centre's snapshot and for every site under it (section 10.5). It answers 404 for an objection it does not hold.
- A centre fetches each witness's objection for every site it shows an announcement for, before each snapshot (section 10.7). The answer is not cached.
- A server MAY let a response be cached, and a reader MAY be given an old one. Nothing rests on its being fresh: a reader refuses a snapshot that is out of date or behind the one it holds (section 10.3).
- A `GET` carries no cookie, no credential and no header particular to the device, as a `POST` does not.

**The site's own URL.** A `GET` of `https://` + `service_name` + `/.well-known/minicrypt` returns the site's record under its identity key. This is the answer of the site itself that a device compares before it pins (section 10.8), and it is what a centre fetches to validate a name over HTTPS (section 10.7).

Why a `GET`: these are public, the same for every asker, and useful to cache. A `POST` to the one URL stays the only way to send a message.

### 7.2 Sending

A site sends a `SiteRegistration` or a `Withdrawal` to a centre's URL, as section 4 of this profile lists. A witness serves the same URL for four messages.

| Request to a witness | From | Response body |
| --- | --- | --- |
| `WitnessRequest`, to sign | A centre | A `WitnessSignature`, or `Refused` |
| `WitnessRequest`, to catch up or to start late | A centre, at the word of the witness's operator | Empty, or `Refused` |
| `WitnessStart` | Anyone who holds the seals | Empty, or `Refused` |
| `WitnessWithdrawal` | The holder of a site's identity key | Empty, or `Refused` |
| `ManifestMessage` | Anyone | Empty, or `Refused` |

- A witness acts on what a message proves and not on who sent it. Each carries the signatures that give it force.
- The one exception is a `WitnessRequest` to catch up or to start late. A witness MUST refuse it unless its operator has said, for that centre, that it may catch up (section 10.5). The word is given at the witness, and no request carries it.
- A witness takes the next manifest from a `ManifestMessage` sent to it, or fetches it from a centre as any reader does (section 7.1 of this profile). It holds no policy table (section 10.3), and is sent none.
- A witness's seals for a new manifest are fetched with a `GET` of `/witness/` + `centre_id` + `/seal/` + the new manifest's version. The body is one `WitnessSeal`.
- A `WitnessRequest` carries a centre's whole registry, once for each snapshot the witness missed (section 12.11). The limit of section 3.3 of this profile does not apply to a witness, which sets one large enough for the registries it reads.

### 7.3 A link that names a centre

A page or a printed code can tell a device where a centre is. It carries no secret.

```
minicrypt:centre?v=1&u=<origin>&c=<centre_id>
```

| Part | Content |
| --- | --- |
| `v` | `1`. A reader refuses any other value. |
| `u` | The centre's origin, percent-encoded (RFC 3986): `https%3A%2F%2Fcentre.example`. The origin is `https://`, a host and an optional port. The host is a name of letters, digits, hyphens and dots, or an IPv6 address in brackets. No label of a name is empty, though one dot may end the name. The port is 1 to 65535 in decimal, and a leading zero is taken. Host and port together are at most 255 bytes, counting the colon between them and any leading zero of the port. The origin has no path and no slash at its end. The device sends to that origin + `/.well-known/minicrypt`. |
| `c` | The `centre_id`, 0 to 65535, in decimal with no leading zero |

- A device that opens the link asks that centre for a network component, over a connection of its own (section 6.2). The component is then one the device fetched itself.
- **A reader takes the link as written and nothing near it.** The parameters come in any order. `v` and `c` are digits and are not percent-encoded. In `u` a `+` is a plus sign. A reader refuses a link with anything before or after it, white space included, and one whose origin is not as the table has it.
- A parameter given twice is refused, one the reader does not know included. So is one with no name, as two `&` together or one at the end would make. One it does not know, given once, is ignored.
- A writer escapes every character of the origin outside the unreserved set of RFC 3986. A reader takes any well-formed escape, and takes a character the writer left unescaped as it stands.
- Under the development setting of section 4.1, a reader MAY take an `http` origin at the loopback address.
- **Nothing signs the link.** It says where a centre is, as configuration does: the manifest names no host (section 10.11). A link to the wrong host gets a component that no site's tickets are made under. It costs the device an enrolment that leads nowhere, and shows that host which sites the device then asks for.
- **Three guards.**
  - A device refuses a link whose `c` is not an active centre of the manifest it holds. A device that holds no manifest opens no link.
  - A link never changes where the device reaches a centre it has an account at. A device with a whole account at that centre refuses the link. One that opens it to replace an account in doubt (section 6.6) sends to the origin it has, and tells its owner that the link named another.
  - Before it sends anything, the device shows its owner the origin it will send to and the centre's number, and goes on only if the owner agrees.
- **A code that carries a seed is not a link.** It is the text of a `QrPayload` (section 12.4) and nothing around it. Where its centres are is configuration.

## 8. What a client does with a response

One table for every request.

| Sent | A response it can use | Anything else |
| --- | --- | --- |
| `ActivateRequest` | An `ActivateResponse` whose `tag2` verifies (section 6.4) | Keep the request. Send it again later. |
| `ExchangeRequest` | An `ExchangeResponse` that opens (section 6.8) | Keep the request. Send it again later. |
| `RevokeRequest` | None exists | Send it until the centre answers 200. The response is empty whatever happened (section 6.5). Anything else is no answer. |
| `ComponentRequest` | A `ComponentReply` | Ask again. Each reply is a new component. |
| `SiteComponentRequest` | A `SiteComponentReply` | Send the same request again, over the same kind of connection. It gets the same reply while the component is unused (section 6.10). |
| `SiteActivateRequest` | A `SiteActivateResponse` whose `tag2` verifies (section 6.10) | Keep the request. Send it again. |
| `FirstContact` | A `FirstContactResponse` that passes the device's checks (section 7.5) | Keep the request. Send it again, or give it up. |
| `SessionOpen` | A `SessionAccept` whose tag verifies | Try the next candidate key (section 8.5) |
| Records, an advance or a refresh among them | Records that open, in sequence, with a state record for each | Abandon the session (section 6.4 of this profile) |
| Records of data and close only | Records that open, in sequence, or an empty body | Abandon the session |
| `SiteRegistration`, `Withdrawal` | None exists. The site reads its entry in the next snapshot. | Send it again if the entry does not show it |
| A `GET` of section 7 of this profile | The structure asked for, which passes the reader's checks (section 10.3) | Ask again later, or ask another server |

"Anything else" is one case: `Refused`, an empty body where one is not an answer, a body that does not decode, a message of another type, a status other than 200, a redirect, no response.

## 9. What an observer of plain HTTP sees

This profile adds nothing to what the messages already show. Over TLS an observer sees the host and the sizes. Over plain transport it also sees each message's head.

| Message | Visible in the clear |
| --- | --- |
| `ExchangeRequest` and its response | `centre_id`, `account_id`, the counter, the padded length |
| `FirstContact` | `site_id`, `bind`, the profile and mode, the tickets' heads, the device's share |
| `FirstContactResponse` | `pairing_id`, the hash of the request, the certificate's identifier, the signature |
| `SessionOpen` | `sid`, which stays the same between two advances (section 8.2) |
| `Record` | `sess_id`, `seq`, the length |
| A `GET` for a site's answer or a certificate | Which site is asked about |

Everything else is sealed. Metadata privacy is a non-goal of the specification (section 4.6), and this profile does not change that.

## 10. What the specification took, and what the implementations found

Three things came up while writing this profile against Draft 0.6. Draft 0.7 said each of them, as this profile had decided it.

| Where | What Draft 0.6 did not say | What Draft 0.7 and this profile say |
| --- | --- | --- |
| Section 12.2 | What a site replies to a record it cannot use. The list of messages answered by `Refused` does not include `Record`. | `Refused` (section 6.1 of this profile) |
| Section 5.9 | Which TLS groups each identifier stands for | The table of section 4.1 of this profile |
| Section 12.8 | Whether a data record with an empty payload means anything to the application | It does not. It asks for waiting data (section 6.3 of this profile). |

The device and the key centre written from Draft 0.1 found six things in this profile. Each is decided here.

| What Draft 0.1 said | What was found | This draft |
| --- | --- | --- |
| A party that cannot learn the group records or reports 15 | It then fails every activation with a party that did learn it | It neither asks for a component there nor issues one (section 4.1 of this profile). Section 6.2 of the specification says the same. |
| Any response that is not records in sequence ends the session | An empty body is the right answer to data and close | An empty body answers a request that is owed no reply, and is silence otherwise (section 6.1 of this profile) |
| A server refuses a request that names a content coding | The list of statuses had none for it | 415 (section 3.1 of this profile) |
| Nothing about a body that does not decode at a centre | Two readings: 200 with `Refused`, or a 400 | 200 with `Refused` (section 3.2 of this profile) |
| A centre behind a proxy needs the group from it | Which header | The deployment's own (section 4.1 of this profile) |
| Component requests go over TLS only | A development machine has no TLS on loopback | A setting, off by default, outside conformance (section 4.1 of this profile) |

## 11. Checklist

**Both ends**

- [ ] One URL, `POST`, `application/vnd.minicrypt`. The body is the message and nothing else.
- [ ] No state change on a status code, a header or a redirect.
- [ ] No content coding. `identity` is not one.
- [ ] No component is asked for or issued on a connection whose key exchange the party cannot learn.

**Clients**

- [ ] A retry sends the stored bytes.
- [ ] No cookies, no credentials, no header particular to the device. No redirect followed.
- [ ] `ComponentRequest` and `SiteComponentRequest` go over TLS only, and the TLS group is read from the library.
- [ ] One request at a time for each session.
- [ ] A session is abandoned on any response that is not records in sequence, and on an empty body where a state record is owed. Nothing about the pairing changes.
- [ ] Whatever a `GET` returns is checked as section 10.3 says, wherever it came from.
- [ ] An empty data record is not handed to the application.

**Servers**

- [ ] Status 200 for every request handled as Minicrypt, whatever the outcome. `Cache-Control: no-store`.
- [ ] Nothing in the response depends on which check failed.
- [ ] A type the party does not serve gets `Refused`.
- [ ] A `RevokeRequest` gets an empty body in every case.
- [ ] A `ComponentRequest` or `SiteComponentRequest` on a plain connection gets `Refused`, and so does one on a connection whose key exchange the centre cannot learn.
- [ ] The key-exchange identifier comes from the connection, or from the centre's own proxy.
- [ ] A body that does not decode gets status 200 and `Refused`. A content coding gets 415.
- [ ] What layer 5 publishes is served to anyone, by `GET`, as the same bytes the centre channel's fetch returns.
- [ ] A body is read whole as a run of one session before any record is processed. Records are then processed in order. A faulty one gets `Refused`, and the ones before it stand.
- [ ] A session's state has one writer.
