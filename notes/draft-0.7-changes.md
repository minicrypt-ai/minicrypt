# Draft 0.7: the list of changes

Compiled 28 November 2026. Draft 0.7 changes one function, the combiner of section 5.3, and says three small things the HTTP profile found unsaid. The reason for the first is in `notes/combiner-reduction.md`. The review of that note is in `notes/review-6-combiner-reply.md`.

## Who decided

James's instruction after the HTTP profile was "proceed", with the reduction named as the next piece of work. The reduction found the fault and proposed the fix. James sent the note to Gemini 4 Neon and relayed its reply, which confirmed the three schedules, confirmed the proof, and said to take the bound combiner into Draft 0.7. The agent adopted it on that reply. **James has not said yes in his own words.** Undoing it is one switch in the model (`bound_combiner` in `AGREED`), the previous section 5.3, and the previous commit of each codec.

## What changed

| # | What | Why | Where |
| --- | --- | --- | --- |
| 1 | **`Combine` computes a binding of every input and puts every binding in every term's message.** `b_i = HMAC(k_i, "MC1 combine bind" ‖ tag_i ‖ T)`, `B = T ‖ b_1 ‖ … ‖ b_n`, and each term covers `B` where it covered `T`. | The property of the earlier function needed a condition on every use. Three of six uses did not meet it against an active attacker. With the bindings the condition holds whatever the caller does. | 5.3 |
| 2 | **The condition, its rules (a), (b) and (c), and each use's line saying which rule applied are gone.** | Nothing is asked of a caller. Three of those lines were false. | 5.3, 6.6, 6.10, 7.4, 8.2, 8.4 |
| 3 | **The property has a proof**, from A1 and A4. | Open issue 2 of Draft 0.6. | 13.7 |
| 4 | **The MUST on implementations changed.** It was a test that audits every call for the condition. It is a test that two calls which differ in one key share no term message. | The old test checked the callers. There is nothing of theirs to check now. | 5.3, 14.2 |
| 5 | **A binding is never sent or stored.** | It is an HMAC output under a secret, and has no use outside the call. | 5.3, 14.2 |
| 6 | **The header version is 7.** | Every value that comes out of `Combine` differs. Two implementations either side of the change should refuse each other at the header and not at a failed tag. | 12.2 |
| 7 | **One label is added**, `MC1 combine bind`. | Row 1. | 12.9 |
| 8 | **A site answers a `Record` it cannot use with `Refused`, or with nothing.** | Section 12.2's list of messages answered by `Refused` left `Record` out. Found while writing the HTTP profile. | 8.2, 12.2 |
| 9 | **The key exchanges of TLS are matched to identifiers 0, 1, 2 and 15.** | Section 5.9 named the identifiers and did not say which TLS groups each stands for. Found the same way. | 5.9 |
| 10 | **An empty data record means nothing by itself**, and a carrier may give it a meaning. | Section 12.8 allowed one and said nothing about it. The HTTP profile uses it to ask for waiting data. | 12.8 |

No byte layout changed. Rows 8 to 10 change no key and no value.

## What the text no longer says

- Section 2.7 no longer says that the two codecs' agreement "is not yet evidence that a person would read it that way". Section 13.6 and open issue 3 each say once that both codecs had the same kind of author.
- Open issue 2 no longer asks for a reduction reviewed by a person. It says what the proof does not cover: composition across the derivations before and after a call.
- Section 14.3 lists "a flaw in the proof of section 13.7" where it listed a reduction that needs a stronger condition.

## What stayed, deliberately

- **The pair context still names the tickets** (7.4), and the refresh context still hashes the request and the record (8.4). The combiner no longer needs either. Each ties a key to the messages as they were sent, and removing them would change more for no gain.
- **`site_auth` in a site's activation request** (6.10). It is why that use met the old condition for both inputs. It also authenticates the request to the centre, which is its stated purpose.
- **The model's audit.** `mc.combine` still records every call. Under the bound function it keys the record by the term message, so it is now a running test of the function and no longer of the callers.

## Evidence

| | |
| --- | --- |
| The three schedules | `model/probe_combiner.py`: one breach each under Draft 0.6's function, none under this one |
| Model | 42 tests. 48 faults put back and 4 fuzz-only, all caught. 69 of 71 refusals make a test fail when removed, 2 allowed. The state explorer's results are unchanged. |
| A mutation that lost its test | "The pair context does not name the tickets" was caught only by the audit of the old condition. It has a direct test now. |
| Codecs | See the last section of this note. |
| Symbolic model | Not rerun. It treats the combiner as a perfect function, which is what section 13.7 now proves of it, so no lemma depends on the change. |

## The two codecs

Each was brought to the text by a separate author who did not see the other's work, as for Drafts 0.5 and 0.6. The Python codec's author read the draft and `wire.py` and nothing else. The Rust core's author read the draft, the crate and the model's trace.

| Check | Result |
| --- | --- |
| Rust core against the model's trace | 158 values equal, at the first run, with the combiner written from the text |
| Rust core against the Python codec | 164 structure cases, 157 derivations, 578 refused by both, 232 accepted by both, no difference, at the first comparison |
| Rust core, its own tests | 50 pass |
| Faults put back into the Rust core | 154 of 154 caught. Sixteen are in the combiner: terms that cover `T` alone, bindings under a fixed key or the first input's key, either label used for the other, the tag or `T` left out, bindings reversed, truncated or chained. `combiner.rs` catches each alone. |
| Python codec, its own checks | 11 pairs of calls that differ in one key share no term message, and share every one under the function of Draft 0.6 |

The Python codec now writes `B` for two calls, and the Rust comparison reads `B` and `T` back out of the term messages its audit records. So the two agree on the bindings themselves, not only on the output.

**What the two authors found in the text.** Both marked the same two sentences of 5.3, and read them the same way. The text now says both.

| Where | What was open | Now |
| --- | --- | --- |
| 5.3 | "Share no term message": does a binding's message count as a term message? It cannot, since two such calls have the same binding messages by construction. | The text defines a term message. |
| 5.3 | "Erased with `prk`", with no sentence saying when `prk` is erased. | Both are erased before the call returns. A test may hold them. |
| 8.2 and 12.2 | "A party" in one and "a site" in the other. Nothing on a record that is malformed, or that opens to malformed content. | A site, in both. The list in 8.2 is complete. A device does not reply. |
| 5.9 | Whether the TLS table is a rule for a decoder. | It is not. A decoder accepts 0 to 15 as before. |
| 4.5 and 7.4 | I6 still stated the old condition, and the account of Draft 0.3's fault spoke of rule (c) and of what section 5.3 forbids. | Both rewritten. |

**Left as it is.** The `hmac` and `sha2` crates are built without their `zeroize` feature, so the state of an HMAC computation is not wiped when it is dropped. That was already so for keys. It belongs with the rule on deletion in section 5.10 and is a job for the core before it holds real keys.
