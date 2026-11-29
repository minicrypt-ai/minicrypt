# Minicrypt symbolic model: first contact

A Tamarin model of ticket issue and first contact as Draft 0.8 gives them: tickets (section 7.3), the pair root (7.4), first contact (7.5), the assurance record (9.4) and the calls to the combiner (5.3). One message under the pair key stands for the first session. It checks secrecy and authentication against an attacker who controls the network and can take keys.

The Python model in `../model` checks that honest parties agree and that keys are used correctly. This model checks what an attacker can learn or forge. Neither covers what the other does.

## Run it

Needs Tamarin 1.10 and Maude 3.2.1 or later, and Python 3 for the generator.

```
python3 gen.py              # writes spthy/*.spthy from one template
./run.sh T_sym              # prove one theory; results/T_sym.log
./run_all.sh                # all four theories and the variant checks; rewrites results/
./check_mutants.sh          # each broken variant must fail
python3 summary.py          # one line per lemma from results/*.log or *.log.gz
```

Set `TAMARIN` and `MAUDE` if the binaries are not on the PATH. `THREADS` caps the prover's threads (default 4) and `MEM` its heap (default 8g). `run_all.sh` runs two provers at a time.

The results below were made on `ryzen.local`, where the tools are under `~/minicrypt-dev/tamarin/`:

```
rsync -a --delete --exclude results/ symbolic/ ryzen.local:minicrypt-dev/symbolic/
ssh ryzen.local '. ~/minicrypt-dev/tamarin/env.sh && cd ~/minicrypt-dev/symbolic && ./run_all.sh'
rsync -a ryzen.local:minicrypt-dev/symbolic/results/ symbolic/results/
```

## Files

| File | Contents |
| --- | --- |
| `gen.py` | The generator. One template produces every theory, so the variants cannot drift apart. |
| `spthy/T_sym.spthy`, `T_hyb`, `F_sym`, `F_hyb` | One theory per profile (T: one centre, F: two) and mode (symmetric-only, hybrid) |
| `spthy/*_MUT_*.spthy` | Deliberately broken variants |
| `run.sh`, `run_all.sh`, `check_mutants.sh`, `summary.py` | Scripts |
| `results/` | Logs of the runs reported below, gzipped, with `summary.txt` and `mutants.txt` |

Edit `gen.py` only. The `.spthy` files are generated.

## What is modelled

| Draft 0.8 | In the model |
| --- | --- |
| Ticket request and response in the centre channel (7.3, 6.8) | One sealed request with `site_id` and `bind`. One sealed response with `k_c`, the ticket's hash and the claim. |
| `K_tkt = Derive(TK_E, "MC1 tkt" \|\| ticket_id)` and `Ticket = TicketHead \|\| Seal(K_tkt, Z12, TicketHead, TicketBody)` (7.3) | The same key. The head names the centre, the site and the ticket. It is sealed with the body, which stands for associated data. The body holds `k_c`, `bind` and one claim. |
| `ctx_pair` (7.4) | `"MC1 pair"`, `site_id`, `bind`, `profile`, `mode`, `identity_hash`, `count`, the centres, a hash of each ticket, `hybrid_flag`, `kex_bit` |
| `identity_hash` (12.9) | A hash of its label and the pinned key |
| `K_c = Combine(ctx_pair, [(4, centre_id, k_c) ...])` (7.4) | `comb` of the context and a `(kind, id, key)` for each centre |
| `K_fc_req = Derive(K_c, "MC1 fc req")` | The same |
| `K_0 = K_c`, or `Combine(ctx_pair \|\| device_share \|\| site_share, [(8, bind[0..16], K_c), (5, 0, y_x), (9, 0, y_m)])` (7.4) | The same, with the whole `bind` as the identifier and one exchange of kind 5 |
| `K_fc_resp = Derive(K_0, "MC1 fc resp")` and `PK_0 = Derive(K_0, "MC1 pair chain" \|\| pairing_id \|\| H(AR))` | The same |
| `FcHead` (7.5) | `site_id`, `bind`, `profile`, `mode`, `hybrid_flag`, `kex_bit`, `count`, a centre and a ticket hash for each ticket, the device's nonce, and its share in hybrid mode |
| `Seal(K_fc_req, Z12, FcHead, device_policy \|\| refresh_of \|\| base \|\| ar_hash)` | The hash of the head, the profile, the device's policy and one zero, sealed under `K_fc_req` |
| The site's transaction (7.5) | Each ticket opens under the site's key for the centre it names, and names this site and the request's `bind`. The centres differ. No ticket is used twice. The request opens under `K_fc_req`, with the head's profile and a zero `refresh_of`. The site makes the effective policy from its own policy and the device's, picks `pairing_id`, builds `AR` and signs. |
| `AR` (9.4) | `pairing_id`, `profile`, `mode`, the effective policy, `identity_hash`, `hybrid_flag`, `kex_bit`, `count`, and a centre and a claim for each ticket |
| `FcRespHead` and `Seal(K_fc_resp, Z12, FcRespHead, AR)` (7.5) | `pairing_id`, the site's nonce, `H(FirstContact)`, and the site's share in hybrid mode. The record is sealed with the hash of the head. |
| `Sign(online_sk, "MC1 fc sig" \|\| FcRespHead \|\| H(AR))` | The same, under the identity key |
| The device's steps 1 to 6 (7.5) | The response names the hash of the device's request. The pairing is not named zero. The device builds the record from the effective policy it computed and the claims its centres stated. The signature verifies under the pin, over the head and that record's hash. The sealed part opens to that record. |
| Step 7, the first session | The device sends one MAC under `PK_0`, and the site activates on it |

A device computes the effective policy from its own policy and its copy of the site's. The attacker chooses that copy, so a device may hold an old one.

## The attacker

Controls every message. It chooses every claim, every policy, and the copy of a site's policy that a device holds. In addition it can take, at any time:

| Action | What it gets |
| --- | --- |
| `CompCentre(C)` | Every key centre C shares with a device or a site |
| `CompSiteTk(S, C)` | Site S's ticket key for centre C |
| `CompSiteSig(S)` | Site S's signing key |
| `CompDev(D, C)` | Device D's association key at centre C |
| `KexBroken()` | Any ephemeral exponent, which stands for the key exchange being broken, then or later |

## What is proved

Each statement holds for an unbounded number of devices, sites, centres and sessions, within the abstractions listed further down.

| Lemma | Statement |
| --- | --- |
| `can_finish` | The protocol can run to the end with nothing taken, and both ends hold the same key and the same record |
| `secrecy_device_contributions` | The attacker learns the pair key of a pairing a device finished only if, for **every** centre in it, it took that centre, the site's ticket key for that centre, or the device's association with that centre |
| `secrecy_device_exchange` (hybrid) | It also needs the key exchange broken or the site's signing key. This is the claim that one active centre cannot learn the key. |
| `device_agrees_with_site` | A device finishes only a pairing that the pinned site committed on that device's own request, with the same key, unless the site's signing key was taken. Nothing else the attacker holds matters. |
| `record_agreement` | The effective policy and the claims a device finishes with are the ones the site committed for that pairing, unless the site's signing key was taken. A lying centre changes nothing, and nor does an old copy of the site's policy. |
| `same_pairing_same_key` | A device and a site that hold the same pairing identifier hold the same key |
| `device_key_unique` | No two finished pairings share a key |
| `secrecy_site_contributions`, `secrecy_site_exchange` | The same secrecy, for the key a site commits on an honest device's request |
| `site_peer` | A site activates a pairing only with an honest device that finished it, or with someone who could obtain a valid contribution from every centre in it. A centre can therefore always open its own pairing with a site. That is by design: a new pairing carries no identity (section 7.6). |

Helper lemmas (`contribution_secret`, `root_secret`, `ticket_contribution`, `site_root_secret`, `ephemeral_secret`) are proved first and reused. `AUTO_typing` is the sources lemma Tamarin generates. `record_agreement` is new with Draft 0.8, and `can_finish` now also says that the two records are equal. The rest are stated as they were for Draft 0.3.

## Results

Tamarin 1.10.0 with Maude 3.5, from the released binaries, on `ryzen.local`: 16 cores, 31 GB, Ubuntu 26.04. Each prover had 4 threads, and two ran at a time, beside other work on the machine. Everything here and in the next section comes from one run of `./run_all.sh` on the `gen.py` in this folder. Every theory and every variant passes Tamarin's wellformedness checks, including the derivation checks.

| Theory | Case | Lemmas | Proof steps | Time | Peak memory |
| --- | --- | --- | --- | --- | --- |
| `T_sym` | One centre, symmetric-only | 13 of 13 verified | 243 | 10 s | 0.4 GB |
| `T_hyb` | One centre, hybrid | 16 of 16 verified | 1,761 | 4 min 19 s | 2.9 GB |
| `F_sym` | Two centres, symmetric-only | 13 of 13 verified | 5,438 | 1 min 32 s | 1.2 GB |
| `F_hyb` | Two centres, hybrid | 16 of 16 verified | 11,346 | 29 min 37 s | 6.6 GB |

The full list of lemmas and steps is in `results/summary.txt`. The logs hold the proofs. The times depend on what else the machine is doing.

## Broken variants

A proof means little unless the model can also fail. Each variant below removes one check. The prover must then find an attack.

| Variant | What is removed | Expected | Found |
| --- | --- | --- | --- |
| `T_hyb_MUT_noshare` | The site's key-exchange share is not under its signature | One compromised centre learns the key | Attack found, 36 steps |
| `T_hyb_MUT_nosig` | The device does not check the signature | One compromised centre learns the key | Attack found, 31 steps |
| `T_sym_MUT_nosig` | The device does not check the signature | A device finishes a pairing the site never committed | Attack found, 27 steps |
| `T_sym_MUT_noreqhash` | The request hash is not under the signature | A device finishes on a response made for another request | Attack found, 36 steps |
| `T_hyb_MUT_noreqhash` | The same, in hybrid mode | The same, once the key exchange is broken as well | Attack found, 45 steps. Agreement with one more exception, an unbroken key exchange, proved in 745 steps. |
| `F_sym_MUT_dropsecond` | The root ignores the second centre's contribution | One compromised centre learns the root | Helper lemma `root_secret` falsified, 14 steps |
| `T_sym_MUT_noarsig` | The record's hash is not under the signature | A compromised centre seals one claim in the ticket and states another to the device. The device finishes on a record and a key that are not the site's. | Attack found, 33 steps |
| `T_hyb_MUT_noarsig` | The same, in hybrid mode | The same, once the key exchange is broken as well | Attack found, 42 steps. Agreement with the one more exception proved in 137 steps. |
| `T_sym_MUT_arnopolicy` | The effective policy is not in the record | With nothing taken, a device that holds an old copy of the site's policy finishes with one policy, and the site with another | Attack found, 21 steps |
| `T_sym_MUT_openticket` | A ticket is sealed under a constant, not under the site's ticket key | With nothing taken, anyone activates a pairing with a site, and the attacker learns the key of an honest pairing | Both attacks found, 17 and 27 steps. Helper lemma `contribution_secret` falsified, 7 steps. |

The first six are the variants of the earlier model, brought to Draft 0.8. The last four are new.

In hybrid mode the two attacks on what the signature covers need the key exchange broken. Until then the sealed response binds the request and the record through the key (section 7.5). Each of those two variants holds only the lemmas it is checked against, and all nine are proved in one run.

Two more variants leave `identity_hash` out of `ctx_pair`: `T_sym_MUT_noidctx` and `T_hyb_MUT_noidctx`. No attack was expected. All 13 lemmas of the first and all 16 of the second are verified. The next section says why.

`results/mutants.txt` has one line for each variant.

## Bindings the model cannot test

Draft 0.8 binds more than a variant can remove with effect. For each of these the abstractions leave no attack to find, and none was forced. The first was run as a variant. The rest are argued from the abstraction named.

| Binding | Why no variant fails | What would have to be modelled |
| --- | --- | --- |
| `identity_hash` in `ctx_pair` and in `AR` | A device's pin is always the site's own key (A4), so `site_id` already fixes the identity. The two `noidctx` variants leave it out of the context, and every lemma is still verified. | A device whose pin is not the key the site signs with, and a lemma that a device and a site which share a key name one identity key |
| The `(kind, id)` beside each key in a call to the combiner | A free function of every input keeps all calls apart already (A2) | The combiner's XOR structure, which section 13.7 argues on paper |
| `H(tickets)` in `ctx_pair`, and the shares in the context of stage 2 | The same | The same |
| `profile`, `mode`, `hybrid_flag`, `kex_bit` and `count` in the context, the head and the record. The sealed profile against the head's. | They are constants of a theory (A9) | One theory in which a site accepts both profiles and both modes |
| The ticket's head as associated data | The ticket key already fixes the centre, the site and the ticket. `g` and `E` are absent (A5). | Ticket keys that change by epoch and generation |
| A pairing is not named zero | Zero matters only to a refresh (A8) | Refresh |
| The device's policy sealed under `K_fc_req` | A request altered on the way is caught by the request hash under the signature, which the `noreqhash` variants test. No lemma rests on the seal alone. | A claim by the site about the device's policy. Section 7.1 makes none. |

## Abstractions

Each one limits what a result means. The same list is at the top of every theory. There are nine, as before. A7 changed: claims and policies are now in the model as opaque values. A2, A4, A5, A6, A8 and A9 say more than they did, because Draft 0.8 has more for them to leave out. None was dropped.

| | Abstraction |
| --- | --- |
| A1 | The centre channel is one sealed request and one sealed response under a long-term key. The ratchet, counters and retry rules of section 6.8 are not modelled. |
| A2 | The combiner is a free function symbol of its context and of every `(kind, id, key)` it is given, as if it were a random oracle over all of them. Its XOR structure and its bindings (section 5.3) are not modelled. |
| A3 | One Diffie-Hellman exchange stands for X25519 plus ML-KEM. It enters the combiner as one input of kind 5, where the draft has two, of kinds 5 and 9. |
| A4 | The site signs with its identity key directly. Online keys, certificates, `cert_id` and `sig_alg` are omitted. A device's pin is always the site's own key: section 7.2 and layer 5 are not modelled. |
| A5 | Ticket keys do not change by epoch or generation. `g`, `E`, `E_eff`, `policy_version`, `site_state` and every time are omitted. |
| A6 | The centre publishes each ticket and gives the device its hash. In the draft the device carries the ticket. So the context names each ticket by its own hash, where the draft has one hash over all of them, and the device does not check the head of a ticket (check 1 of section 7.3). |
| A7 | A claim is one public value for each ticket. A policy is one public value for each side, and the effective policy is a free function of the two. Nothing evaluates assurance, counts operators or compares two policies. Each centre is its own operator. |
| A8 | Refresh, advance, the response store and ticket expiry are not modelled. A ticket may be used in one commit only, which stands for the replay store. The first session is one MAC under `PK_0`. |
| A9 | Each profile and mode is a separate theory, so attacks that mix two of them are not covered. `profile`, `mode`, `hybrid_flag`, `kex_bit` and `count` are constants of a theory, so a check that compares two of them holds by construction. |

## What changed from the model of Draft 0.3

The generator last followed Draft 0.3 as it stood after the fourth review. This is every difference between that model and Draft 0.8, for ticket issue and first contact, and what the model does now.

| | The earlier model | Draft 0.8 | Now |
| --- | --- | --- | --- |
| 1 | The ticket's seal covers `k_c` and `bind`. The head is outside it. | The head is the associated data of the seal (7.3). It also holds `g` and `E`. | The head is under the seal. `g` and `E` are absent (A5). |
| 2 | The ticket's body is `k_c` and `bind` | It also holds `device_claim`, `site_claim`, `policy_version`, `issued_at` and `expires_at` | One claim added. The rest are absent (A5). |
| 3 | The ticket response is `site_id`, `bind`, `k_c` and the ticket's hash | `k_c`, the ticket, both claims, `policy_version`, both times and `site_state` | The claim added, as the centre states it. A centre that was taken can seal one claim and state another. |
| 4 | A device checks that a ticket response is for its site and its `bind` | Five checks (7.3): the ticket's head, `policy_version`, a life of 600 seconds, `device_claim` against its own records, and the version in `site_state` | Unchanged. None of the five is modelled (A5, A6, A7). |
| 5 | The context is `'pair'`, `site_id`, `bind`, the profile, the mode, the pinned key, the centres and a hash of each ticket | `"MC1 pair"`, `site_id`, `bind`, `profile`, `mode`, `identity_hash`, `count`, the centres in ascending order, `H(tickets)`, `hybrid_flag`, `kex_bit` | `identity_hash` in place of the key. `count`, `hybrid_flag` and `kex_bit` added. Still one hash for each ticket (A6). The order of the centres is not modelled. |
| 6 | Stage 1 combines the context and the contributions | `Combine(ctx_pair, [(4, centre_id, k_c) ...])` | Each input is a kind, an identifier and a key |
| 7 | Stage 2 combines the context, the shares, `K_c` and the exchange | `Combine(ctx_pair \|\| device_share \|\| site_share, [(8, bind[0..16], K_c), (5, 0, y_x), (9, 0, y_m)])` | `(8, bind, K_c)` and `(5, zero, exchange)` (A3) |
| 8 | `K_fc_req`, `K_fc_resp` and `PK_0` are derived as in the draft | The same derivations | The labels are those of section 12.9. Nothing else changed. |
| 9 | The request's head is `site_id`, `bind`, the profile, the mode, the centres, the ticket hashes, a nonce and a share | It also holds `hybrid_flag`, `kex_bit` and `count`, and carries the tickets | The three fields added. Still ticket hashes (A6). |
| 10 | The sealed part of a request holds only the hash of the head | `device_policy`, `refresh_of`, `base` and `ar_hash`, with the head as associated data | The hash of the head, the profile, one value for the device's policy, and one zero |
| 11 | A site checks that each ticket opens under its key for the centre named and holds the request's `bind`, that the centres differ, that no ticket is used twice, and that the request opens under `K_fc_req` | It also checks the mode against the table of 7.5, strict order of centres, one ticket under profile T, `policy_version`, each ticket's life and its own clock, the sealed profile against the head's, a zero `refresh_of`, the count of operators, breaches and assurance | The sealed profile and the zero are matched, and the effective policy is computed. The others hold by construction (A9) or are absent (A5, A7, A8). |
| 12 | The record is `pairing_id`, the profile, the mode, the pinned key and the centres | The whole effective policy, `identity_hash`, `established_at`, `hybrid_flag`, `kex_bit`, `count`, and for each ticket `centre_id`, `g`, `E`, `E_eff` and both claims (9.4) | The effective policy as one value, `identity_hash`, the two flags, `count`, and a claim in each row. `established_at`, `g`, `E` and `E_eff` are absent (A5). |
| 13 | Both ends build the record from the same public values, so the two cannot differ | The site builds it from its own policy, the device's sealed one and the tickets it opened. The device builds it from its own policy, its copy of the site's, and what its centres stated. | As the draft. The two can differ, and `record_agreement` says a device never finishes when they do. |
| 14 | The response head is `pairing_id`, a nonce, the request's hash and a share | It also holds `cert_id` | Unchanged (A4) |
| 15 | The site signs a label, the response head and `H(AR)` with its identity key | The same content, under an online key | Unchanged (A4). No variant tested `H(AR)` before. Two do now. |
| 16 | A device checks the request's hash, the signature, and that the sealed record is its own | The same, with the signature before the key exchange, and a `pairing_id` that is not zero | The zero check added. The order cannot be modelled: a rule is one step. |
| 17 | A device checks nothing before it builds a request | Five checks (7.5): the profile, the count of operators, one ticket under T, breaches and assurance | Unchanged. None is modelled (A7, A9). |
| 18 | One MAC under `PK_0` stands for the first session | A session (8.2) and an advance (8.3) | Unchanged (A8) |

## What this does not show

- **That the combiner is what A2 takes it to be.** Section 13.7 argues that on paper. The combiner of Drafts 0.1 to 0.6 had a condition that four uses broke, and proofs of this kind passed regardless.
- Anything about layer 1 (activation, the centre channel), layer 3 beyond one message, or layer 5. A device's pin is right by assumption.
- Anything about site key components (section 6.10).
- That a site which accepts several profiles and modes at once is safe against an attacker who mixes them (A9).
- That assurance is evaluated as section 9.5 says, or that operators are counted (A7).
- Forward secrecy or recovery after a pair key is taken. No rule reveals a pair key.
- Anything computational. A symbolic proof treats each primitive as perfect.
- That every lemma can fail. No variant makes `device_key_unique` or `secrecy_site_exchange` fail, nor the helpers `ticket_contribution`, `site_root_secret` and `ephemeral_secret`.

## Notes from building it

1. **The first version of the model was wrong in a way that hid attacks.** The device hashed an opaque ticket it had received. The prover's attacker used that as a hashing service and nested sessions without end, so the broken variants ran out of time and no attack was reported. Abstraction A6 removes it. Until a mutant failed as expected, the proofs were not evidence.
2. **Helper lemmas must be stated on `KU`, not `K`.** Stated on `K`, a reusable lemma never applies to what the attacker learns along the way, and the secrecy lemmas do not terminate.
3. **Trace search needs guiding.** The executability lemma and the attack lemmas name the events of the trace and limit how many runs there are. A trace that meets the limits is a trace.
4. **Opening tickets in a rule of their own** made the per-ticket argument small. With the tickets opened inside the request rule, one helper lemma took over 2,000 steps.
5. **A proof of the weaker statement can stand beside a trace, and for one the prover cannot find.** For hybrid mode without the request hash, the search for an attack did not finish in 28 minutes at first, and the variant was shown from the other side: agreement there needs one more exception than in the unbroken theory. On this machine it did not finish in 30. Told in the lemma that the two ends hold the same key, which is how that attack goes, the prover finds the trace, and the whole variant takes under seven minutes. The proof from the other side is kept beside it.
6. **A binding cannot be tested while both ends build a value from the same public inputs.** The earlier record could not differ between a device and a site, so no variant could show what `H(AR)` under the signature is for. With a claim that a centre states and a policy that a device may hold an old copy of, two variants fail.
7. **A variant that must prove something proves its helpers too.** The earlier script proved one named lemma of a variant and assumed the reusable lemmas before it. A trace found that way is still a trace. A proof is not a proof. The two-part variants now hold only the lemmas they are checked against, and every one of them is proved in the same run.
8. **Fields of fixed size are public values.** Claims and policies are matched as public names where a party receives them. A byte field cannot hold a key or a hash, and typed so, the sources lemma has nothing to resolve for them.
9. **A newer prover is not always the better one.** Tamarin 1.12.0 was tried first. On the largest lemma of the earlier two-centre hybrid theory it takes the same 2,175 steps as 1.10.0, and 8.8 GB where 1.10.0 takes 2.0 GB. The whole of the present theory reached 11 GB in 38 minutes, had not finished, and was stopped. The results above are all from 1.10.0.
