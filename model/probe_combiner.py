"""Three schedules in which honest parties broke the condition of Draft 0.6's section 5.3.

Run: python3 probe_combiner.py

Section 5.3: "No two calls to Combine may share a key, its tag and the context while differing
in any other input." It has to hold for every call an honest party makes. `mc.combine` records
every call and lists a breach in `Env.combine_violations`.

Writing out the reduction for the combiner meant checking, for each use, why the other inputs
are the same whenever the key, tag and context are. Three uses had no reason. Each is run here
under that combiner, and under the one of Draft 0.7, which binds every input into every term.

  1. Adding a component (6.6). The context holds a nonce from each side, and the text says
     that is enough. It is not: nothing in the context depends on the old chain key. An attacker
     who holds the chain key can make the device and the centre hold different ones at the same
     counter, then carry an honest add between them. Both combine the new seed under one
     context, each beside its own chain key.

  2. The first stage of the pair root (7.4). The text says a ticket's bytes fix the
     contribution inside it. That is true at the site, which opens the ticket. The device takes
     the contribution from the ticket response, and a centre that lies can hand it one value
     and seal another in the ticket. The honest centre's contribution is then combined under
     one context beside two different companions.

  3. Refresh (8.4). The context holds the generation and two hashes, and nothing that depends
     on the pair key. An attacker who holds the pair key refreshes the pairing at the site with
     tickets of its own and answers the device's advance itself, so the two ends are at one
     generation with different keys. It then carries the device's honest refresh across. Both
     combine the new root under one context, each beside its own pair key.

None gives the attacker a key. What each broke is the hypothesis the security argument of
that section rested on. See notes/combiner-reduction.md.
"""
import test_model as t

if __name__ == "__main__":
    for bound in (False, True):
        how = "inputs bound into the combiner" if bound else "Draft 0.6"
        accepted, breaches, differ = t.add_with_a_forked_chain(bound)
        print(f"{how}: add with a forked chain -> the device accepted the response: {accepted}, "
              f"the two chain keys differ: {differ}, breaches of 5.3: {breaches}")
        why, breaches = t.first_contact_with_a_centre_that_says_two_things(bound)
        print(f"{how}: one centre of two lies about its contribution -> the site refused ({why}), "
              f"breaches of 5.3: {breaches}")
        committed, breaches, shared = t.refresh_with_a_forked_pair_key(bound)
        print(f"{how}: refresh with a forked pair key -> the site committed it: {committed}, "
              f"the two ends share a key: {shared}, breaches of 5.3: {breaches}")
