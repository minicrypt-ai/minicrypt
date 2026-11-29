# The combiner: a reduction, and what writing it found

Written 28 November 2026, against Draft 0.6. Open issue 2 of that draft says the combiner "has an argument, not a reduction". This note writes the reduction.

## Summary

1. **The property of section 5.3 is proved** from assumption A1 alone, for every call that meets the condition of section 5.3. The proof is in section 3.
2. **The condition is a duty on each use, and three of the six uses do not meet it.** Writing the proof meant asking, for each use, why the other inputs are the same whenever the key, tag and context are. For three there is no reason once an attacker is active. Each is reproduced in the model: `model/probe_combiner.py`.
3. **No key is learned in any of the three.** What fails is the hypothesis the proof needs. The draft says the condition holds for every call an honest party makes, and in these three it does not.
4. **A change to the function removes the duty.** If each term also covers a binding of every input, the condition holds whatever the caller does. Section 8 states the function and proves the property for it with no condition, from A1 and A4.
5. **The change is in the model behind a switch that is off.** It changes every value that comes out of the combiner and no layout. It needs a decision, then Draft 0.7.

## 1. The function

As Draft 0.6 has it, with `F(k, x)` for HMAC-SHA-512:

```
Combine(ctx, [(tag_1, k_1), ... , (tag_n, k_n)]):
    T   = H(ctx) || u8(n) || tag_1 || ... || tag_n
    prk = XOR over i of  F( k_i, "MC1 combine" || tag_i || T )            64 bytes
    out = F( prk, "MC1 combine out" || 0x01 )[0..32]
```

Three facts about the encoding are used below.

- A label is written with its length before it (section 5.1). So two messages that begin with different labels are different messages, and the set of messages that begin with one label is disjoint from the set that begin with another.
- `tag_i` is 18 bytes and the first 65 bytes of `T` fix its length. So `(tag_i, T)` and the message `"MC1 combine" || tag_i || T` determine each other.
- Tags within one call are distinct. So the `n` terms of one call are `F` at `n` different messages.

## 2. What is assumed

- **A1**, as in section 13.1: `F` is a pseudorandom function when its key is uniformly random. It is used at two key lengths: 32 bytes for an input, and 64 bytes for `prk`.
- **A4**, collision resistance of SHA-512, in section 8 only.

Nothing is assumed about `F` under keys that are related to each other. Section 4 says why that matters.

## 3. The property, for calls that meet the condition

**The game.** A key `k*` of 32 bytes is drawn uniformly. The adversary never sees it. It has two oracles.

- `Comb(ctx, tags, j, keys)`. The adversary gives a context, the tags, a position `j`, and a key for every position but `j`. The oracle puts `k*` at position `j`. In the real game it returns `Combine` of that. In the ideal game it returns 32 uniform bytes, the same ones if the same query is made again. Two queries are the same if they have the same `T`, position and keys: `Combine` sees a context only through `H(ctx)`, so two contexts with one hash are one context to it.
- `Other(x)`, for any `x` that does not begin with the label `"MC1 combine"`. It returns `F(k*, x)`. This stands for every other use the draft makes of a key that is also a combiner input: each is `Derive` or `MAC` under another label.

The adversary chooses every other input and the context, and may choose each query after seeing the answers to the ones before.

**The condition.** No two queries share `tag_j` and `T` while differing in another key. This is the condition of section 5.3, stated over `T`.

**Lemma 1.** For an adversary that makes `q` different `Comb` queries and keeps the condition, the difference between the two games is at most

```
Adv_prf32(B1) + q * Adv_prf64(B2)
```

where `B1` attacks `F` under a 32-byte key and `B2` under a 64-byte key with one query, and each runs in about the adversary's time.

**Proof.**

*Step 1.* Replace `F(k*, .)` by a random function `rho` with 64-byte outputs. An adversary that notices gives `B1`: it answers `Other(x)` from its own oracle, and answers `Comb` by asking its oracle for the term at position `j`, computing every other term itself from the keys the adversary supplied, and finishing the computation. The cost is `Adv_prf32(B1)`.

*Step 2.* After step 1, the `prk` of a query is `rho(m) XOR D`, where `m = "MC1 combine" || tag_j || T` and `D` is the XOR of the other terms. `D` depends only on the query.

- `m` is not in the domain of `Other`, by the label.
- Two queries with the same `m` have the same `tag_j` and `T`, so by the condition they have the same other keys. They are the same computation and get the same answer in both games.
- Two queries with different `m` get values of `rho` at different points, which are independent and uniform.

So the `prk` values of the different queries are independent uniform 64-byte strings, and the adversary sees none of them directly.

*Step 3.* Each `out` is now `F` under its own uniform 64-byte key, at one message. Replace each by 32 uniform bytes, one query at a time. Each replacement costs `Adv_prf64(B2)`. After `q` of them the game is the ideal one. ∎

**What the lemma says about contexts.** The lemma is about `T`, and needs A1 only. A use that relies on its context to keep two calls apart relies on A4 as well, so that two contexts do not share a hash. Stated over contexts, the bound gains the term `Adv_cr`.

## 4. Why the condition cannot simply be dropped

Take two calls that share `k*`, its tag and `T`, and differ in another key that the adversary knows. Their `prk` values are `rho(m) XOR D` and `rho(m) XOR D'`. They differ by `D XOR D'`, which the adversary can compute. The two outputs are then `F` under two keys with a known difference.

A1 is about one uniform key. It says nothing about two keys with a known difference, and a function can satisfy A1 and still fail there. For HMAC a published attack uses exactly such a pair, a key and the same key XOR `ipad XOR opad` (Peyrin, Sasaki and Wang, "Generic Related-Key Attacks for HMAC", ASIACRYPT 2012, https://eprint.iacr.org/2012/684). That attack needs the difference across a whole block of the hash. A 64-byte `prk` in the 128-byte block of SHA-512 cannot have it, so it does not apply here, and no attack on the differences that do arise is known.

So a breach of the condition is not an attack. It is a call for which Lemma 1 proves nothing, and for which a proof would need an assumption the draft does not make.

## 5. The six uses

For each use and each input that might be the unknown one, the question is: if two honest calls share that key, its tag and `T`, what makes their other inputs equal?

| Use | Inputs | Unknown input | What fixes the others | Holds |
| --- | --- | --- | --- | --- |
| 6.6, adding a component | old chain key, new seed | The chain key | `T_add` holds `tag1`, a MAC under a key made from the seed | Yes |
|  |  | The seed | Nothing. `T_add` holds two nonces and no value that depends on the chain key. | **No** |
| 6.10, a later site component | value from the chain key, component secret | Either | `T` holds `site_auth`, a MAC under a key from the chain key, and `tag1`, a MAC under a key from the component secret | Yes |
| 7.4, stage 1 | one contribution for each centre | One centre's contribution | At the site, the ticket bytes, which the context hashes. At the device, nothing: it takes each contribution from the ticket response, not from the ticket. | **No** |
| 7.4, stage 2 | `K_c`, X25519 output, ML-KEM output | `K_c` | The context holds both shares, and the shares fix both outputs | Yes |
|  |  | A key-exchange output | The site calls only after the request's sealed part opened under a key from its own `K_c`. The device calls only after a signature over the hash of that same request. | Yes |
| 8.2, a session | the pair key | The pair key | There is no other input | Yes |
| 8.4, refresh | pair key, refresh root | The pair key | The site calls only after the sealed part opened under a key from its own `K_c'`, from which the root derives | Yes |
|  |  | The refresh root | Nothing. The context holds the generation and two hashes, and no value that depends on the pair key. | **No** |

Two remarks.

- The draft's reasons for these uses are one line each: "(a) holds: `T_add` contains a nonce from each side", "a ticket's bytes fix the contribution inside it", "the context hashes the request, which fixes the tickets and so fixes `R'`". Condition (a) as section 5.3 states it is not sufficient. A nonce from each side makes `T` unique to one call at each side. It does not make the two sides' other inputs equal.
- Where the condition does hold, it is because the context holds a MAC or a sealed text under each input. Section 6.10 has two such values and holds for both inputs. Section 6.6 has one and holds for one.
- Those reasons themselves rest on more than A1: that two keys do not give one MAC, and that a text sealed by an honest party does not open under a second key. So even the uses that hold do not hold on A1 alone. The reviewer of this note pointed that out, and it is one more reason for section 8.

## 6. The three schedules

Each is a function in `model/test_model.py`, run by `test_combiner_binds_its_inputs` and by `model/probe_combiner.py`. The model's audit of section 5.3, which runs in every test, records the breach. It had never been given these schedules.

### 6.1 Adding a component after the chain has been forked

The attacker holds a device's chain key `CK_n` and sits on the network.

1. As the device, it adds a network component of its own at the centre. The centre's chain key at `n+1` is now a combination the attacker can compute.
2. It answers the device's next request itself, as the centre. The device's chain key at `n+1` is the plain ratchet, which the attacker can also compute.
3. Device and centre are at the same counter with different chain keys, and the attacker holds both.
4. The device adds an honest component. The attacker opens the request, seals the same body for the centre, and does the reverse with the response. `tag1` and `tag2` are under the new seed and cover the counter, so both verify.
5. The centre combines the seed with its chain key, and the device with its own, under one `T_add`.

### 6.2 A centre that says two things

One centre of two lies. It needs no stolen key.

1. It seals one contribution in its ticket and puts another in the ticket response.
2. The device combines the honest centre's contribution with the value from the response.
3. The site opens both tickets and combines the honest centre's contribution with the value from the ticket, under the same context.
4. The site's result does not open the request, and the site refuses.

The site makes its call before it knows the request will fail. Section 5.3 says such calls count, and Draft 0.3's fault in this same stage was of that kind.

### 6.3 A refresh after the pair key has been forked

The attacker holds a pair key `PK_i`, has accounts of its own, and sits on the network.

1. As the device, it refreshes the pairing at the site with its own tickets, under the policy the pairing already has, so that the record the device later expects is still the one the site builds. The site moves to generation `i+1` under a key the attacker can compute.
2. It answers the device's next advance itself, as the site. The device moves to generation `i+1` under the advance key.
3. Device and site are at the same generation with different keys, and the attacker holds both.
4. The device refreshes with honest tickets. The attacker reads the request in the session it is answering and sends it on in a session of its own.
5. The site commits. It combines the new root with its key, and the device has combined it with its own, under one context.

### 6.4 Output of the probe

```
Draft 0.6: add with a forked chain -> the device accepted the response: True, the two chain keys differ: True, breaches of 5.3: 1
Draft 0.6: one centre of two lies about its contribution -> the site refused (open failed), breaches of 5.3: 1
Draft 0.6: refresh with a forked pair key -> the site committed it: True, the two ends share a key: False, breaches of 5.3: 1
inputs bound into the combiner: add with a forked chain -> the device accepted the response: True, the two chain keys differ: True, breaches of 5.3: 0
inputs bound into the combiner: one centre of two lies about its contribution -> the site refused (open failed), breaches of 5.3: 0
inputs bound into the combiner: refresh with a forked pair key -> the site committed it: True, the two ends share a key: False, breaches of 5.3: 0
```

## 7. What the breaches cost

| Schedule | What the attacker needs | What follows the breach |
| --- | --- | --- |
| 6.1 | A stolen chain key, and control of the network | The two ends hold chain keys with a known difference between their `prk` values, and go on using them. The account no longer works. |
| 6.2 | To be one centre of two | The site's value is used once, to try to open the request, and fails. The device's seals its request. No pairing is made. |
| 6.3 | A stolen pair key, accounts of its own, and control of the network | As 6.1, for the pair key. The pairing no longer works. |

- In none of them does the attacker learn a key by any means known.
- In 6.1 and 6.3 the outcome the user sees is one the draft already describes: an active holder of a chain key or a pair key can strand the account or the pairing (sections 13.2 and 8.9).
- 6.2 is inside what profile F is for. It is the least exposed of the three, because one of the two related values is never used to produce anything.

What is lost is narrower and still real. Section 5.3 says the condition holds for every call an honest party makes. Sections 6.6, 7.4 and 8.4 each say which rule makes it hold. I6 in section 13.2 says the audit finds no violation. None of these is true of these schedules, and where they fail the security of the output rests on something the draft does not assume.

This is the same kind of fault as the one the fourth review found in stage 1, in the same stage and in two more places. The argument for each use was written separately, and four of them have now been wrong.

## 8. Binding the inputs inside the function

The condition asks that `T` fix every input. The function can see to that itself.

```
Combine(ctx, [(tag_1, k_1), ... , (tag_n, k_n)]):
    T    = H(ctx) || u8(n) || tag_1 || ... || tag_n
    b_i  = F( k_i, "MC1 combine bind" || tag_i || T )                     64 bytes each
    B    = T || b_1 || ... || b_n
    prk  = XOR over i of  F( k_i, "MC1 combine" || tag_i || B )
    out  = F( prk, "MC1 combine out" || 0x01 )[0..32]
```

Each `b_i` is keyed by its own input, so every secret is still in the key position and nowhere else. A `b_i` is never sent or stored. It appears only inside the messages of the terms.

**Theorem 2.** In the game of section 3, with this function, with `Other` closed to both labels, and with no condition on the adversary, the difference between the two games is at most

```
Adv_prf32(B1) + q * Adv_prf64(B2) + Adv_cr(B3)
```

where `B3` finds a collision in SHA-512.

**Proof.**

*Step 1* is as before. `B1` now asks its oracle twice for each query: once for `b_j`, and once for the term at position `j`. The two messages begin with different labels, so they are different points of `rho`.

*Step 2.* Suppose two queries give the same message `"MC1 combine" || tag_j || B` for the term at position `j`. Then they have the same `T`, so the same `n` and tags, and the same `b_i` for every `i`. Take a position `i` other than `j`. The two queries computed `b_i` as `F(k_i, y)` and `F(k_i', y)` for the same message `y`.

If `k_i` and `k_i'` differ, that is a collision in SHA-512. HMAC's outer hash is taken over the key, padded to a block and XORed with a constant, followed by the inner digest. Two different 32-byte keys give two different first blocks, so the two outer inputs differ, and they hash to the same value. `B3` outputs them.

`B3` is the game itself: it draws no `k*`, answers every use of it from a table filled as it goes, and stops with the first such pair. So, unless `B3` succeeds, two queries with the same term message have the same `T` and the same keys at every position, and are the same query. Different queries get `rho` at different points. Those values are independent of each other, of every `b_j`, which are values of `rho` under the other label, and of the other terms. The `prk` values are again independent and uniform.

*Step 3* is as before. ∎

The step does not need the bindings to be secret, and it does not matter that the binding of one input sits in the message of another input's term. Given every value of `rho` under the binding label, which fixes every `b_j` and so every other term, `rho` under the term label is still an untouched random function.

**What it costs.** `2n + 1` calls to HMAC in place of `n + 1`: seven for the hybrid pair root in place of four. One label is added to section 12.9.

**What it changes.**

| | |
| --- | --- |
| Section 5.3 | The formula. The condition, its three sufficient rules and the per-use statements go, since nothing is asked of a caller. |
| Every value that comes out of `Combine` | A chain key after an add, a site's chain key after a later component, `K_c`, `K_0`, a session's secret, a refresh key, and everything derived from them |
| Layouts of section 12 | None |
| Header version | 7. Two implementations on either side of the change derive different keys from the same messages, and should refuse each other at the header. |
| The audit | Stays as a test of the function: two calls that differ in one input must not share a term message. |
| The three schedules | End as they do now. The two ends still finish with different keys. The keys are now unrelated. |

## 9. Alternatives

**Repair each use.** An add request could carry a proof of the chain key, as a site's activation request does (`site_auth`): that changes a layout. A refresh context could hold `sid`, which is a value derived from the pair key. Stage 1 at the device has no local repair, because the device cannot open a ticket. Each repair is one more argument written for one use, which is where the four errors so far have been.

**Keep the function and assume more.** Add an assumption that HMAC-SHA-512 stays pseudorandom under keys with a known XOR difference. It is stronger than A1 and it is not a standard assumption about HMAC.

**Bind inside the function.** Recommended. The property then holds for every present and future use by one proof.

## 10. What this does not cover

- **Composition.** That each input the lemma calls uniform is itself the output of an earlier derivation, and that each output is used as a key later. Both follow by the usual replacement of one derived key at a time, and neither is written out here.
- **The X25519 output**, which is not uniform. A8 covers it separately.
- **Keys that leak later.** Section 13.3 states the forward-secrecy bounds. The game here has no corruption.
- **The symbolic model**, which treats the combiner as perfect. Theorem 2 is what justifies that for the bound function. Lemma 1 justified it for Draft 0.6 only where the condition held.

## 11. Where things stand

| | |
| --- | --- |
| `model/mc.py` | `RULES["bound_combiner"]`, off by default. Off is the combiner of Draft 0.6. |
| `model/test_model.py` | `test_combiner_binds_its_inputs`: the three schedules breach once each as Draft 0.6 has it and not at all with the switch on, and both profiles and both modes pair, advance and refresh with it on. 42 tests. |
| `model/mutation_check.py` | Two faults added: terms that leave the bindings out, and a binding that does not depend on its key. Both caught. |
| `model/sweep.py` | 69 of 71 caught, 2 allowed, 0 not caught, as before |
| Draft 0.6, both codecs, the Rust core, the vectors | Unchanged. The switch is off. |

**Reviewed on 28 November by Gemini 4 Neon** (`notes/review-6-combiner-reply.md`). It confirmed the three schedules, found no fourth, confirmed step 2 of Theorem 2, and recommended the bound function. Three things in this note come from that review: what counts as the same query in section 3, the remark that the uses which hold do not hold on A1 alone, and the statement of `B3`. One figure in the review is wrong and is not used here: ML-KEM-768 fails to decapsulate with probability 2^-164.8, not 2^-139, which is ML-KEM-512's.

The questions it was asked:

1. Are the three schedules real under the rules of Draft 0.6, and is there a fourth?
2. Is step 2 of Theorem 2 right: does a collision between two bindings under different keys give a collision in SHA-512, and does it matter that a binding of one input appears in the message of another input's term?
3. Is binding inside the function better than repairing the three uses?
