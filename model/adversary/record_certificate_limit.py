"""Claim 9. Widen the record parser's certificate limit by one, in memory.

Run both existing suites against the mutation in fresh interpreters, without
their vector writer. Then check that nine distinct IDs distinguish the original
from the mutant. An assertion reports a surviving mutant. Run on ryzen.local.
"""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import l5
import mc
import test_l5
from _mutation_suite import caught_by_stock_tests, replacement


def check():
    mutant = replacement(l5.parse_record, "nc > 8", "nc > 9")
    caught = caught_by_stock_tests(__file__, l5, "parse_record", mutant)

    world = test_l5.world5(1)
    site = test_l5.new_site(world, associate=False)
    ids = [i.to_bytes(16, "big") for i in range(9)]

    def record(certs):
        return l5.record_bytes(site.site_id, 1, mc.Env.now, test_l5.NAME, site.identity,
                               1, 0, 1, 1, 0, 3, 1, 0, certs)

    assert len(l5.parse_record(record(ids[:8]))["certs"]) == 8
    assert test_l5.why(lambda: l5.parse_record(record(ids))) == "malformed"
    assert len(mutant(record(ids))["certs"]) == 9
    print("distinct IDs: original accepts 8 and rejects 9, mutant accepts 9")
    assert caught, "both existing suites passed with a nine-certificate limit"


if __name__ == "__main__":
    check()
