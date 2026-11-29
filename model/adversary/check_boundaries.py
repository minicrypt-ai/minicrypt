"""Honest conformance cases accompanying NOTES.md. Run on ryzen.local."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import l5
import mc
import test_l5 as t
from test_model import in_sync


def proof_boundaries():
    queries = 0
    for size in (0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 32, 33):
        # Even keys are present. Every gap, and both ends, have a known answer.
        entries = {(l5.SITES, (2 * i + 2).to_bytes(16, "big")): bytes([i]) * l5.ENTRY_LEN
                   for i in range(size)}
        leaves = l5.leaves_of(entries)
        assert l5.sorted_leaves(leaves)
        root = l5.tree_root([l5.leaf_hash(*leaf) for leaf in leaves])
        for key in [i.to_bytes(16, "big") for i in range(2 * size + 2)] + [l5.F16]:
            proof = l5.prove(leaves, l5.SITES, key)
            actual = l5.check_proof(root, len(leaves), l5.SITES, key, proof)
            assert actual == entries.get((l5.SITES, key))
            queries += 1
    print(f"claim 2: {queries} presence and absence checks passed")


def roster_and_pin():
    world = t.world5()
    site = t.new_site(world)
    t.publish(world)
    dev = t.new_device(world)
    t.pin(world, dev, pubs=world.pubs[:1], profile=mc.TRUSTED)
    dev.l5.update(*l5.record_of(site, t.NAME, 2, certs=[site.online[1]]))
    old = list(world.wits)
    guests = [t.witness(104), t.witness(105)]
    pub = world.pubs[0]
    for roster, quorum in ((old[1:] + guests, 4), (old, 3)):
        proof = pub.site(site.site_id)[2]
        head = pub.latest()["bytes"]
        manifest = t.next_manifest(world, roster, quorum=quorum)
        dev.l5.accept_manifest(*manifest)
        assert t.why(lambda: dev.l5.entry(pub.cid, l5.SITES, site.site_id, proof)) is not None
        dev.l5.learn_policy(*world.policy)
        t.publish(world)
        for publisher in world.pubs:
            assert dev.l5.accept_snapshot(publisher.latest())["witnessed"]
        assert l5.parse_snapshot(pub.latest()["bytes"])["prev"] == mc.H(head)
    t.pin(world, dev, profile=mc.FED)
    assert dev.l5.pins[site.site_id] == site.identity and dev.site_version[site.site_id] == 2
    pid = t.pair5(world, dev, site)
    assert in_sync(dev, site, pid) and dev.pairings[pid]["policy"]["profile"] == mc.FED
    print("claims 1, 5, 6: 3/4 to 4/5 to 3/4, stale proofs refused, F pairing agreed")


def breach_boundaries():
    cases = 0
    hour = 500_000 * mc.EPOCH
    for second in range(mc.EPOCH):
        end = hour + second
        intervals = [(end - mc.EPOCH, end)]
        for offset in (-mc.SKEW, 0, mc.SKEW):
            for delay in (0, 1, mc.COMPONENT_LIFE - 1, mc.COMPONENT_LIFE):
                activation = end + offset + delay
                for generation, epochs in ((1, 0), (2, mc.GEN_DELAY)):
                    effective = activation // mc.EPOCH + epochs
                    # Component issued at breach end. Score far enough afterwards
                    # that the distinction depends on renewal, in both generations.
                    established = end + 10 * mc.EPOCH
                    assert not mc.leg_clean(intervals, established, effective, generation)
                    # A fresh component issued six hours later earns its leg back.
                    assert mc.leg_clean(intervals, established, effective + 6, generation)
                    cases += 1
    print(f"claim 7: {cases} epoch/clock cases passed, each with a later renewal control")


def activation_boundaries():
    cases = 0
    for operator in (False, True):
        for offset in (-300, -299, -1, 0, 1, 299, 300):
            cutoff = mc.COMPONENT_LIFE + mc.SKEW + offset
            for wait in sorted({mc.COMPONENT_LIFE + i for i in (-1, 0, 1)}
                               | {cutoff + i for i in (-1, 0, 1)}):
                reason, accepted = t.gives_up_at(wait, skew=offset, operator=operator)
                assert (reason is None) == (wait > cutoff), (operator, offset, wait, reason)
                assert accepted == (wait <= mc.COMPONENT_LIFE), (operator, offset, wait, accepted)
                cases += 1
    print(f"claim 8: {cases} activation cases passed across TLS and operator delivery")


if __name__ == "__main__":
    proof_boundaries()
    roster_and_pin()
    breach_boundaries()
    activation_boundaries()
