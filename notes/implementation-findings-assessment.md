# The findings of the first implementations: assessment

The device crate (`device/`) and key centre 1 (`centre/`) were written from Draft 0.7 and from Minicrypt over HTTP, Draft 0.1. Their READMEs list 43 findings for those two texts: 18 from the device and 25 from the centre. This note says what each one comes to and what Draft 0.8 does with it. Assessed 29 November 2026.

Each finding was checked against the text it cites and against the model, by reading and by small probes of `mc.py` and `l5.py`. Findings are named D1 to D18 for the device and C1 to C25 for the centre, by their numbers in the two READMEs.

## Summary

1. **The enrolment page shows a seed in a browser, and the draft has no such path** (C1, C2, C3, D1). The draft should not gain one. The phone fetches its own component, and the page shows a link (section 1).
2. **A party that cannot learn the key exchange of its TLS connection cannot use a network component** (C19, D18). The two texts together already mean this, and neither says it.
3. **The model departs from Draft 0.7 in six places** where the draft is right (section 2). The centre followed the draft in five of them and pinned each difference in its tests.
4. **Seven rules of the text have no counterpart in the model** (section 3). The largest: a device in the model takes its own assurance from the centre's word, where the text has it compute what its own records support.
5. **Two findings are wrong**, and nine describe the draft or the model inexactly (section 7).

Each change in sections 2 and 3 goes through the method: a failing test first. Section 2 is done, and the first three rules of section 3. Section 9 says which.

## 1. A seed shown by a browser

"Add a phone" on the centre's site issues a component over the browser's TLS connection, shows the seed in a QR code, and the phone scans it. The centre records a network component, channel 3.

| What the draft requires of a network component (6.2, 6.4) | On this path |
| --- | --- |
| The device fetches it over its own TLS connection | The browser fetched it |
| Both sides record the key exchange they observed, and the centre refuses if they differ | The phone saw no handshake. The code carries the centre's value, and the phone sends it back |
| The seed is protected by that one connection | And shown on a screen, to whatever can see the screen or read the page |

**Decision: the draft names no such path.** A `ComponentRequest` is eight bytes and needs no account, no introducer and no secret. The phone can make it. The page then shows the centre's address, and the phone fetches its component over its own connection, observes its own handshake, and activates. The seed is never on a screen, the check of observed values checks something, and the component is exactly the one section 6.2 describes. The path through the browser is worth less and costs a new channel.

Draft 0.8 says in 6.2 that a network component is one the device itself fetched, and that a seed relayed by another program's connection is not one.

**What this leaves of the four findings.**

- A `QrPayload` still has no form as text (D1). It carries optical and direct components, which do need one. That is one sentence in 12.4.
- A `QrPayload` does not say whether its component is direct or optical, nor the optical subtype, and the device must report both (D1, C3). The signed issue record carries them. The device takes them from the record in the check of 6.3, and that arrives with introducers.
- Where a centre is (C3) comes from the manifest, as the HTTP profile says. A link that names the centre is configuration until then.

**The key exchange a party cannot learn** (C19, D18). The profile has such a party record or report 15. The specification has the centre refuse an activation whose two values differ. So a client that reports 15 fails at every centre that learned the group, and a centre that records 15 fails every client that learned it. The profile's next draft says: a party that cannot learn the group neither asks for nor issues a network component on that connection. "A recorded 15 matches anything" is declined: it removes the one cross-check, and the device's own check of `R` would have to go with it.

The command-line client reports the value its link carries, which the profile does not allow. It needs a TLS library that reports the group. rustls does. Whether each phone's own TLS stack does is to be established on the phones, and decides whether the apps carry their own.

## 2. Where the model and Draft 0.7 disagree

| Finding | Draft 0.7 | The model | Decision |
| --- | --- | --- | --- |
| C4 | 6.4: while an account is pending, an identical activation request gets the identical response | Keeps the response for good. A repeat 400 days later gets the same bytes | The model follows. The draft adds: the stored response is deleted at the first exchange, and a repeat is then refused |
| C11 | 6.4: a pending account is deleted after 24 hours | Never deletes one | The model follows. The draft adds the consequence: a device whose activation response was lost for a day has spent its component |
| C8 | 6.1: `activated_on` is the day of activation | Writes the day of issue | The model follows |
| C10 | 6.10: no new component while a change of generation is scheduled, and the change takes effect at an epoch | Steps a site's chain only when a ticket is issued or an activation handled. Two epochs after a change, a request is still refused until some ticket happens to be issued | The model follows. The draft adds: a centre brings a site's chain to the present epoch before any step that reads it |
| C6 | 9.3: at level 1, `kex_alts` has a bit for each key exchange a component depends on alone | Writes 0 for every device leg, so a level 1 leg always evaluates to 0 | The model follows, with the device leg of section 3 |
| D8 | 3.2: a device holds one pairing for each site | A device may hold two with one site, and `test_refresh_names_its_pairing` makes two | The model follows. The draft adds: a new pairing replaces the old one when it completes, and the old key is erased. "That site's pairings" in 7.2 becomes singular |

In one place the draft follows the model: `site_state` (C13). The model writes the version of the site's record and the epoch its generation took effect. That is layer 5, and enters with it.

## 3. Rules of the text that the model lacks

Each needs a test that fails, then the rule, before the text is touched.

| Rule | Findings | In the model today |
| --- | --- | --- |
| **A device computes what its own records support** (7.3 check 4, 9.3): the channel of each component, its `verified` flag, a transfer resolved through its source, and `kex_alts` | D2, D10, C6 | The device compares a ticket's claim with the claim the centre last sent. A centre that claims level 3 for one unverified optical component is believed, and the pairing is made |
| **An unused device component expires**, and the order of the checks in activation | C7 | No expiry. A network component activates 40 days after issue. The centre's README gives "the model's order" with expiry in it. The model has no such step |
| **Closing an account**: revocation, retirement, and a transfer that closes the old account. What is erased, and what a repeat is answered | C15 | No `RevokeRequest` handler. The commitment is stored and never read |
| **A response that opens and is not what its row lists** | D4 | The exchange completes and whatever bytes came are stored as the centre's claim |
| **A zero `pairing_id` from a site** | D7 | Accepted |
| **Operators are counted, not centres** (7.1, step 7 of 7.5) | D12 | Tickets are counted at both ends. Two centres of one operator count as two |
| **A request type a centre does not serve** | C12 | Status 4, "malformed" |

**A device's own records (D2, D10, C6). Done, 29 November**, as `mc.RULES["own_records"]`.

| `said_of`, in `test_model.py`: what the centre says of a device's leg | The device compares with the centre's last claim | The device computes from its records |
| --- | --- | --- |
| Level 3, of one optical component whose check of 6.3 has not succeeded | Paired, and level 3 is in the record | Refused |
| Level 1 on a key exchange the device's network component never rode on | Paired | Refused |

The device keeps each component's record, whether its check of 6.3 has succeeded, and for a transfer what its source held. `mc.device_leg` computes the table of 9.3 from them. Introducers are not modelled, so the check is a stand-in that passes, and a test makes it fail. The centre now writes `kex_alts` for a device leg, on activation, on an added component and across a transfer (C6).

**A transfer (D10) is a decision, and a change of format.** 9.3 resolves a transfer through its source. The new device holds none of the old one's records, and the transfer payload carries nothing of them. The device crate took the strict reading: a transfer component supports nothing, and a moved device cannot pair until it adds another component. Decision: the old device tells the new one what its records supported, a level and its `kex_alts`, with the component. The old device is the one party besides the centre that knows, and it is the owner's own. A new device told nothing supports nothing. Draft 0.8 adds those three bytes to the transfer form of `QrPayload`.

**A component's life, and the order of the centre's checks (C7). Done, 29 November.**

| Component | Waits unused for |
| --- | --- |
| Network, shown just in time, transfer | 600 seconds |
| Offline batch, printed sheet | What its issue record says, and 30 days at most |
| Direct, kiosk | The draft gives neither a life. The model gives both 600 seconds, and Draft 0.8 must say |

The centre erases the seed when the time has passed. The order of its checks, for an activation and for an added component:

1. What time alone removes: expired components, and accounts pending for more than a day.
2. The entry is known. A used, voided or expired one is not.
3. `tag1`. A wrong one is counted, and three void the entry.
4. The observed values. A difference is refused and not counted.

**Why time first.** Nothing is then counted against a component that could no longer be used, and the answer does not depend on who asked first.

**Closing an account (C15). Done, 29 November.** The model had no revocation, no retirement and no closing after a move.

| How | What closes it | What the centre keeps | What it answers afterwards |
| --- | --- | --- | --- |
| Revocation (6.5) | A request whose `r` opens the account's commitment, at any time, a pending account too | Nothing a request can be answered from | Nothing, as to every revoke request (C23). An exchange is refused as for an account it never held |
| Retirement (6.8) | A retire request in the channel | The final response, for 24 hours | That response to the same request. Nothing else |
| A move that asked for it (6.7) | The first exchange of the new account | Nothing | As after a revocation |

The chain key is erased in the step that closes. The component records stay: a later account's assurance may be computed through them.

Three decisions the draft does not make:

- **A transfer nobody has finished dies with the account it came from**: the unused component, and an account made from it that has made no exchange. A transfer is finished at the new account's first exchange, which is also when the old one closes. Past that the new account stands, with its own secret.
- **A device that has stored a retire request deletes the account on any answer that opens**, a refusal too. 6.8 already has it build nothing more from the moment it stores the request.
- **A new commitment takes the place of the old in the exchange that carries it.** The device shows the new secret when the answer opens.

**What revocation does not reach.** Whoever holds a device's chain key can replace the commitment, or move the account and finish the move. The owner's secret then closes nothing. Revocation answers a device that is lost or locked, and a clone that has not yet acted. The draft should say so in 6.5.

**The response that opens (D4). Done, 29 November**, as `mc.RULES["read_response"]`. Section 6.8 completes the exchange on any response that opens. Section 12.1 rejects what the format forbids. The device crate took 12.1: it completes nothing and keeps its request. A repeat then gets the same stored response, and the account is dead at that centre. Decision: 6.8 wins. A response that opens came from the centre, the chain moves, and the content is taken as a failure with no effect. A status a later draft adds then costs an old client one request and not its account. The model's fault is the other half: it applies what it could not read.

| `odd`, in `test_model.py`: a centre answers a ticket request with | Before | Now |
| --- | --- | --- |
| A success whose payload is not a ticket's | A success, and the claim in it is stored | A failure with no effect |
| A status the device does not know | That status, and the claim is stored | A failure with no effect |
| A refusal that carries a payload | A refusal, and the claim is stored | A failure with no effect |
| A body too short to hold a claim | Its five bytes are stored as the claim | A failure with no effect |

In every row the exchange completes, the chain moves, and the next request is answered.

A response is as listed when it holds a status the device knows, a claim, and the payload which that status and that request carry: none with a refusal, the row's own with a success. A device reads a success only by the row of the request it sent. Nothing of any other response is applied: not the claim, not an added component, not a new revocation secret. A retirement ends at any response that opens, as before.

One case ends badly either way. A centre that adds a component and then answers with something unlisted has moved its chain by the rule for an add, and the device moves by the plain rule. The two part, as they did when the device kept its request. Such a centre is broken, and nothing the device does mends it.

**The request type not served (C12). Done, 29 November**, as `mc.RULES["not_served"]`. A new status, 6, "not served". It completes the exchange and tells the device not to ask again. The codecs change with Draft 0.8 in any case. Issue stays status 3 at a centre that is no introducer's centre, which 6.2 supports. Transfer is not optional in the draft, and stays so.

| `unknown`, in `test_model.py`: a device asks for a type the centre does not serve | Before | Now |
| --- | --- | --- |
| The answer | Status 4, as for a malformed request | Status 6 |
| The device asks that centre again | The request is built and sent | Refused by the device, before anything is sent |

The device remembers by centre and by request type: one centre's answer says nothing of another. A malformed request of a type the centre does serve is still status 4. A device of Draft 0.7 that meets status 6 does not know it, and by the rule above loses that one request and nothing else.

The model keeps what it learned for as long as the association lasts. Draft 0.8 lets a device forget it when it takes a new manifest or is itself updated: a permission, with nothing resting on it.

Section 12.6 of the draft has a status the model's centre never sends: 1, refused by quota. The model's device now reads it as listed, with the others.

**A pairing named zero (D7). Done, 29 November**, as `mc.RULES["named_pairing"]`. Zero in `refresh_of` is how a request says it refreshes no pairing (step 6 of 7.5). A device that held a pairing named zero would ask to refresh it with a request that reads as one for a new pairing.

| `zero_named`, in `test_model.py`: a site names a pairing zero | Before | Now |
| --- | --- | --- |
| The device | Takes the pairing | Refuses the response: "a pairing is not named zero" |
| The device's refresh of it, sent outside a session | The site makes a second pairing | Never built |

Draft 0.8 says both halves: a site does not name a pairing zero, and a device refuses one that does.

**Operators are counted, not centres (D12). Done, 29 November**, as `mc.RULES["count_operators"]`. One operator holds the keys of all its centres and writes the claims of all of them. Counted apart, its centres could be the two that profile F asks for, and could outvote the tolerance.

| In `test_model.py` | Centres counted | Operators counted |
| --- | --- | --- |
| `one_operator`: two centres of one operator, and a first contact under profile F | Paired under profile F | Refused by the device. Refused by the site where the device does not know |
| `outvoted`: three centres and a tolerance of one. One operator runs two of them and says its own device is at level 3. The third centre knows that device at level 2 | Level 3 | Level 2 |
| The same, at a site that asks for level 3 | Paired | Refused, by each end for itself |

What Draft 0.8 says:

- **`min_centres` counts operators**, in the device's checks before it builds a request and in step 7 of 7.5. Step 7 says so already. The name of the field stays.
- **Section 9.5 scores operators.** An operator's value is the best of its centres' values, and `A_centres` is the `(f+1)`-th largest among operators. **Why the best.** The tolerance is a number of operators who may be lying. An honest operator's best leg is honest. A dishonest operator's legs are all its own word, and count once between them.
- **Who runs a centre is read from the manifest held.** A centre the manifest does not name has no operator known, and all such centres count as one.
- **A stored record is scored under the manifest held now.** Its rows name centres, and no byte of it changes. When a centre passes to another operator, the level of every record that rests on both changes at once: `test_a_manifest_names_who_runs_a_centre` in `test_l5.py`.

No format changes. A leg that a breach touches still counts for nothing, and its operator is then worth its other centres.

## 4. Sentences for Draft 0.8

No behaviour changes here. Each says what the model and both implementations already do, or settles a choice.

| Finding | Where | What the draft says |
| --- | --- | --- |
| C5 | 6.4 | A failed attempt is a wrong `tag1`. Nothing else counts. Sections 6.6 and 14.2 already say so |
| C9 | 12.3 | `issued_at` in a site's record is when the centre accepted the activation |
| C14 | 6.10 | A component issued over TLS and one relayed share the one slot. An operator can be refused for an hour by the site's own unanswered request |
| C16 | 5.10 | What erasure promises: the party can no longer produce the key from its working storage. Old row versions, logs and media are the operator's to protect, and the draft says what follows if they are taken |
| C23 | 12.2, 6.5 | A centre answers every `RevokeRequest` alike, with nothing. "`Refused` or nothing" told a failure from a success |
| D5 | 6.8 | The head of a response that arrived is decoded and is not otherwise an input |
| D6 | 7.5 | The device's checks before it builds a request, as a numbered list: profile floor, `min_centres`, assurance, record version, legs a breach touched. All are in `fc_build` |
| D9 | 7.7 | A device resends until the latest expiry among its tickets, by its own clock, then starts again. This is the one rule that reads the device's clock, and nothing but waiting depends on it |
| D13 | 5.4 | The site enforces the three limits on sessions. A device sees `Refused` or silence, and opens a new session |
| D15 | 2.7, 13.6 | The device's acceptance rules now also run on the wire formats with ML-KEM and SLH-DSA, in `device/tests/refusals.rs` |
| D16 | 7.7, 8.3, 8.5 | A device bounds every repeat and tells its owner. A first advance that is answered with generation 0 is tried once in each session. The pairing is made: 7.5 makes it active at the first session record verified |

On D16: the text never told a device to repeat the advance until it takes. That loop was the engine's own, and goes.

## 5. For the text of layer 5

| Finding | What the text takes from the model |
| --- | --- |
| D3, C17 | The certificate of an online key: `l5.cert_bytes`, type 0x44, label "MC1 online cert". The centre's README calls these its own inventions. They are the model's, in the same field order |
| C17 | The centre's separate advert, type 0x4F, is not carried over. The site's signed record, returned by a `GET` of its URL, is its advertisement |
| C17 | Who may relay for a site: the operator grant, `l5.authorise` and `may_relay` |
| D11 | The published policy: a tolerance for each profile, `min_centres`, `min_assurance`, `max_age`, as `l5.record_bytes` has them |
| D12 | Operators are in the manifest. Counting them is in section 3 |
| D2 | The chain of an introducer's certificate. Introducers are not in this version. The issue record and its signature do have a fetch, kind 1, which the finding missed |
| C13 | `site_state`, above |
| C24 | The `GET`. The HTTP profile names it in the same draft |

## 6. For Minicrypt over HTTP, Draft 0.2

**Done, 29 November**: `drafts/Minicrypt over HTTP (Draft 0.2).md` says each row below, and adds how layer 5's objects are fetched and sent (its section 7). That section is new design at the level of URLs, and nothing has implemented it.

| Finding | What the profile says |
| --- | --- |
| C19, D18 | Section 1 above |
| D17 | An empty body answers records none of which is owed a reply: data and close. After an advance or a refresh, which are owed a state record, it is silence. Section 7 and the checklist said "abandon the session" for both |
| C21 | A request that names a content coding is answered 415. The list of permitted statuses did not include the case. `identity` is not a coding |
| C22 | A body of the right media type that does not decode is answered 200 with `Refused`, at a centre as at a site |
| C20 | The header a proxy uses to pass the group is the deployment's. A centre and its proxy have one operator |
| C25 | An implementation may offer a setting, off by default, that takes a plain connection from loopback and records 15. A party that runs with it on does not conform |

## 7. Findings that are wrong, and no change

- **D14, a policy no record can carry.** No combination of two policies is unencodable: every field takes any value (12.1), and the codec took all 1,296 combinations tried. The refusal in `device/src/layer2.rs` has no test and no input that reaches it. It goes, with the finding.
- **C18, international names.** Section 6.9 states the canonical form, A-labels, and the centre does what it says. One sentence is worth adding: a receiver refuses a name that is not already canonical, and converts nothing.

Nine more describe the text or the model inexactly. The decisions above use what was found on checking, and the READMEs keep their wording:

| Finding | Correction |
| --- | --- |
| C4 | The sentence it quotes is not in the draft. The draft is explicit while the account is pending and silent after |
| C7 | The model has no expiry of a device component |
| C10 | In the model an activation cannot clear a scheduled change. Only a ticket does |
| C12 | The model answers 4 to a type it does not serve, and it does serve Transfer |
| C13 | True of the model the centre was tested against. The model now writes eight bytes there, and the coincidence with an empty field is gone |
| C17 | Above |
| D2 | Above |
| D8 | The draft does say: one pairing for each site (3.2) |
| D15 | The model does test that the signature is checked before the key exchange (`test_signature_before_key_exchange`, and a mutation). It lacks the real primitives |

## 8. What changes in the implementations

They are at Draft 0.7 and move with Draft 0.8.

| Where | Change |
| --- | --- |
| `centre/` | "Add a phone" shows a link and no seed. A first activation request from a site is accepted only in the epoch it names (`effect_epoch`). Status 6. The advert goes |
| `device/` | Fetches its own network component, over a TLS library that reports the group. A malformed response that opens completes the exchange. Status 6, and no second request of a type a centre does not serve. A pairing named zero is refused. Contributions are counted and scored by operator, from the manifest. The unreachable refusal of D14 goes. The loop on a first advance goes |
| `apps/` | Open the centre's link and call the engine. No camera is needed for a network component |

`retry_terms` asks nothing of the device crate: it refuses any second request for a site while one waits, which is stricter than the model's rule.

## 9. Order of work

1. The six disagreements of section 2. **Done, 29 November.** C6 came with the next item. The other five: `test_an_account_before_its_first_exchange` (C8, C4, C11), `test_a_scheduled_change_ends_by_the_clock` (C10) and `test_one_pairing_for_each_site` (D8), each seen to fail first, with eleven faults put back in `mutation_check.py`. Two existing tests changed: one kept an operator's account unused for a month, which the draft deletes after a day, and one made two pairings with one site. `vectors.json` did not change.
2. The device's own records (D2, D10, C6). **Done, 29 November**: `test_what_a_device_s_own_records_support`, with thirteen faults put back. `vectors.json` did not change.
3. The centre's account from issue to close (C7, C15). **Done, 29 November**: `test_a_component_waits_only_so_long` and `test_closing_an_account`, with twenty-four faults put back. `vectors.json` did not change.
4. D4, D7, C12, D12. **Done, 29 November**: `test_a_response_that_is_not_as_listed`, `test_a_request_a_centre_does_not_serve`, `test_a_pairing_has_a_name` and `test_operators_are_counted` in `test_model.py`, and `test_a_manifest_names_who_runs_a_centre` in `test_l5.py`, with thirty faults put back. Each rule is behind a switch, and each test shows the fault with it off. `vectors.json` did not change.
5. The text: Draft 0.8 and the profile's Draft 0.2, then the two codecs, written by separate agents from the text.

`vectors.json` is regenerated once, with Draft 0.8.
