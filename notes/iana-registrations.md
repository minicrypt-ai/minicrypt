# The three registrations with IANA

Written 29 November 2026. Not sent. James sends them, or says to.

*Minicrypt over HTTP* (section 3, "Names") uses three names that need a registration. None needs a standards process. Each asks for a specification that anyone can read.

| Name | Registry | Rule | How it is asked for |
| --- | --- | --- | --- |
| `application/vnd.minicrypt` | Media types, vendor tree | RFC 6838 | The form at `https://www.iana.org/form/media-types` |
| `minicrypt` under `/.well-known/` | Well-known URIs | RFC 8615 | An issue at `github.com/protocol-registries/well-known-uris`, or mail to `wellknown-uri-review@ietf.org` |
| `minicrypt:` | URI schemes, provisional | RFC 7595 | Mail to `iana@iana.org`. A provisional scheme is first come, first served. |

**Given by James on 29 November:** the contact and change controller is James Tippett, `james@lvl4.net`. The specification is at `https://minicrypt.ai/drafts`.

**Before any is sent:**

- James made the site public on 29 November. An outside reader then got the list of drafts at `https://minicrypt.ai/drafts/` and still got a sign-in link at `https://minicrypt.ai/drafts`, without the slash. That may have been a cached answer. Check it again, since the forms below give the address without the slash.
- The site held Draft 0.8 at `https://minicrypt.ai/drafts/0-8` and the profile's Draft 0.2 at `https://minicrypt.ai/drafts/http-0-2` that day, a few revisions behind the repository: the profile there had section 7.3 and did not yet name RFC 7595 in section 3. Bring both up to date first.
- A registry prefers a reference that does not change. A draft's own page is better than the list, once the draft is settled.

## 1. Media type `application/vnd.minicrypt`

| Field | Value |
| --- | --- |
| Type name | application |
| Subtype name | vnd.minicrypt |
| Required parameters | None |
| Optional parameters | None |
| Encoding considerations | Binary |
| Security considerations | A body is one Minicrypt message: a header and fields of fixed layout. It holds no executable content and no reference that a reader follows. Messages that carry secrets are sealed or authenticated by the protocol, and the specification says for each message what an observer learns from it. A reader refuses a body that does not decode exactly. |
| Interoperability considerations | The first six bytes are a header that names the protocol version and the message type. A reader refuses a version it does not know. |
| Published specification | *Minicrypt over HTTP*, section 3, and the *Minicrypt Protocol Specification*, section 12: `https://minicrypt.ai/drafts` |
| Applications that use this media type | Minicrypt devices, key centres, sites and witnesses |
| Fragment identifier considerations | None |
| Additional information | Deprecated alias names: none. Magic numbers: none. File extensions: none. Macintosh file type codes: none. |
| Person to contact | James Tippett, `james@lvl4.net` |
| Intended usage | COMMON |
| Restrictions on usage | None |
| Author | James Tippett |
| Change controller | James Tippett |

## 2. Well-known URI `minicrypt`

| Field | Value |
| --- | --- |
| URI suffix | minicrypt |
| Change controller | James Tippett, `james@lvl4.net` |
| Specification document | *Minicrypt over HTTP*, sections 3 and 7: `https://minicrypt.ai/drafts` |
| Status | provisional |
| Related information | A `POST` to the URL carries one message of media type `application/vnd.minicrypt`. A `GET` of the URL and of paths below it returns signed objects that are the same for every asker. |

## 3. URI scheme `minicrypt`

| Field | Value |
| --- | --- |
| Scheme name | minicrypt |
| Status | Provisional |
| Applications and protocols that use this scheme | Minicrypt devices. A link `minicrypt:centre?v=1&u=<origin>&c=<centre_id>` tells a device where a key centre is. It carries no secret. |
| Contact | James Tippett, `james@lvl4.net` |
| Change controller | James Tippett |
| References | *Minicrypt over HTTP*, section 7.3: `https://minicrypt.ai/drafts` |
