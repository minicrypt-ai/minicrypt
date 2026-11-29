# Section 6.10 modelled: findings and agreed changes

Written 27 November 2026, updated the same evening. Section 6.10 of Draft 0.3 (site components, generations and epochs) was the one part of layers 1 to 3 that had never been executed. It is now in `model/mc.py`, with tests in `model/test_model.py`.

The model runs the rules agreed below. The draft text has not been changed. These are for Draft 0.4.

## What held as written

- A first component: request, activation, and a device pairing on top of it.
- An activation request resent unchanged gets the same response.
- Three wrong tags void a component.
- A later component takes effect two epochs after the centre accepts it. Until then the old generation carries on.
- Tickets issued under the old generation just before the change are accepted for 900 seconds after it, and no longer.
- An intercepted later component is useless without the site's current chain key.
- The levels of section 9.3: level 3 needs two different operators at consoles, each with a level-3 leg.

## Faults under the draft's rules, each reproduced by a test

| # | Fault | Source | Severity |
| --- | --- | --- | --- |
| 1 | An activation request for a later component that straddles an hour boundary is refused. Because a request is resent unchanged, it is refused three times and the component is void. A site clock two seconds fast does the same near the boundary. | Review 3, B1 | Availability. An operator has to start again. |
| 2 | A component request over TLS whose reply is lost cannot be retried. The unused component then blocks every later request for that site and never expires. | Modelling | Availability, permanent, with no attacker needed |
| 3 | A recorded component request can be replayed at any later time, with the same effect as 2. | Review 3, B3 | Availability, by anyone who once saw the request |
| 4 | If the response to a later component reaches the site after the change took effect, the site cannot compute its new key: the old chain key the new one builds on has been deleted. The centre has moved to the new generation, so the site cannot authenticate a further component either. | Modelling | **The association is dead.** A response lost for one to two hours is enough. |

## Agreed changes

| Fault | Rule | Cost |
| --- | --- | --- |
| 1 | The activation request names the site's epoch. The centre accepts its own epoch or the next, deriving the next key for that check only. A refusal for the epoch does not count as a failed attempt. | Four bytes |
| 2, 3 | A component request carries a time and a label under the signature and is single-use. A retry of the same request gets the same reply. An unused component expires after an hour. | Eight bytes and a small cache at the centre |
| 4 | Option C, below | One derivation |

### Option C: mix with a derived value

Draft 0.3:

```
SC at E_eff = Combine( T, [ (1, site_id, Derive(SC_{E_eff - 1}, "MC1 site epoch", 32)), (3, component_id, sk) ] )
```

Agreed:

```
m           = Derive(SC_{E_req}, "MC1 site mix" || component_id, 32)     E_req is the epoch the request names
SC at E_eff = Combine( T, [ (10, site_id, m), (3, component_id, sk) ] )
```

- The site computes `m` when it builds the request and keeps `m`, `sk` and the request until it holds the response. It never needs an old chain key again, so it can finish however late the response is. Tested at 2, 3 and 50 hours.
- The centre computes `m` when it accepts the request and keeps it with `sk` until `E_eff`.
- `m` is one output of the pseudorandom function keyed by `SC_{E_req}`, under a label used for nothing else. Under assumption A1 it reveals nothing about that chain key, the ticket key or the next chain key. Holding it does not weaken forward secrecy of the chain.

**The argument that the guarantee is unchanged.** The draft's guarantee is that the new chain key is secret if either the old chain or the component is. Under C the new key is a combination of `m` and `sk`. It is secret if either is. `m` is secret if `SC_{E_req}` is, and is otherwise held only by the site and the centre until the change completes. An attacker who takes the site between the request and `E_eff` gets `m` and `sk` under C. Under the draft the same attacker gets the current chain key, which steps forward to `SC_{E_eff - 1}`, and `sk`. The outcome is the same. This is an argument on paper. The tests show only the necessary condition: neither input alone reproduces the key.

**Rejected alternatives.**

- **The site keeps the old chain key itself.** It recovers too, and it was the first thing modelled. It holds a key that opens tickets for longer than the design intends.
- **The centre switches only after the site confirms.** It removes the window in which the centre has moved and the site has not. It needs a new message and new states on both sides, and the site would hold two live key lines until it saw which the centre was using. Its extra protection matters only if the site loses its stored state, and a site that does that has lost its chain key anyway.

### Rules that follow

The first came from checking the agreed rules. The rest came from the fourth review (`reviews/neon_3.md`). All are in the model, each with a test and a mutation.

- **A site keeps every activation request it has sent for a component, and resends all of them, until one is answered.** Once a request names an epoch, a site whose clock has moved on may build a second. The centre may still accept the first, and the site needs that request's bytes to use the response.
- **A site builds a new request only when its own clock has entered a later epoch than its last request names**, and not at all more than one epoch after the component's life has run out.
- **The centre keeps its latest activation response for a site until that site activates a later component.** Activating a later component proves the site received this one.
- **An unused component expires after an hour, whichever message looks at it next.** The stored reply that holds its secret is deleted when the component is used, voided or expired.
- **A retried component request is answered only over the key exchange the first attempt used.** Otherwise the secret would have crossed two.
- **Both ends delete the component secret and the derived value** when the change takes effect, and the site also when activation completes.
- **Checks on an activation request run in a fixed order:** the tag, the observed values, the epoch, then the proof of the chain key. The tag and the proof count as failed attempts; the epoch does not. Someone without the component secret is stopped at the tag. Someone with only the secret gets three tries at the proof.
- **No component is issued while a change is scheduled.** The epoch rule depends on this: deriving the next epoch's chain key from the current one is right only if no change takes effect in between.

## What option C does not fix

- **A lost response still costs availability.** Between the change taking effect and the site's retry succeeding, the site cannot open new tickets at that centre. It retries automatically, so this needs the site to be unable to reach the centre for over an hour.
- **A site that loses its stored state is still dead at that centre.** That is true of the chain key in general, with or without a component change.
- **One narrow exposure after the change** (review 4). If the response is still undelivered after the change took effect and the site is taken in that window, the attacker gets the new chain. Under the draft the association would be dead by then. The site cannot open tickets during that window, so no pairing completes on that chain.

## Gaps with nothing modelled

1. **A site cannot safely give up on a stuck activation.** If it gets only refusals it cannot authenticate, it cannot tell whether its request never arrived or was accepted with the replies blocked. In the first case it must give up to make progress. In the second, giving up strands it. The fourth review proposes an authenticated status reply from the centre, so that a site gives up only on proof that the centre is at the same generation with nothing scheduled. This is a new message. It belongs with the other site-to-centre messages layer 5 needs.
2. **How an operator is authorised to fetch components for a site.** Agreed in principle: a record signed by the site's identity key, settled with layer 5.
3. **The site declares for itself whether a component was entered at a console or sent over SSH.** The leg's level depends on that statement and the centre cannot check it.
4. **A site whose clock is slow refuses tickets for the new epoch** until its own clock reaches it.
5. **The scope of the proof on a later component** (review 3, B2). The model computes it over every byte that precedes it.

## Still to do

- Write these into Draft 0.4, with the points from reviews 3 and 4.
- Design the status reply of gap 1 together with layer 5.
