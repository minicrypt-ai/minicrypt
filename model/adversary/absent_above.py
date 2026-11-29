"""Claim 9, and with it claim 2. Mutate only the upper side of `check_proof`'s either-side
comparison: the two leaves of a proof of absence must lie strictly either side of the key asked.
Take the strictness off the upper side (`key <= above`) and a centre proves a site that is there
absent, under a root every witness has signed: the site's own leaf is shown as the upper
neighbour, the one below it as the lower, and the two are neighbours that make the root.

The stock tests ask for a key that is there with the two leaves either side of it only from
below (`test_presence_and_absence`: the key equals the lower leaf). No test asks with the key
equal to the upper leaf, so the mutation adds no failure to either suite. It is the resplit
fault again, one byte wide, in the reader's half of the check.

Attacker: one centre that lies. It builds the proof itself; both leaves hash to the witnessed
root, and the reader's check is all that would stop it.

The suites are run twice from a scratch copy, unmutated and mutated, and the failure sets are
compared, so a suite that fails on its own does not masquerade as catching the mutant.
"""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import l5
import mc
from mc import rand
from test_l5 import SITES, why

MUTATION = ("if not below < (reg, key) < above:", "if not below < (reg, key) <= above:")


def run_suites(mutated):
    here, out = Path(__file__).resolve().parent, {}
    d = tempfile.mkdtemp(prefix="absent_above")
    try:
        for f in ("mc.py", "l5.py", "test_model.py", "test_l5.py"):
            src = (here.parent / f).read_text()
            if mutated and f == "l5.py":
                assert src.count(MUTATION[0]) == 1
                src = src.replace(*MUTATION)
            (Path(d) / f).write_text(src)
        env = dict(__import__("os").environ, PYTHONDONTWRITEBYTECODE="1")
        for suite in ("test_model", "test_l5"):
            r = subprocess.run([sys.executable, "-B", suite + ".py"], cwd=d, capture_output=True,
                               text=True, env=env)
            out[suite] = sorted(l.split()[1].rstrip(":") for l in r.stdout.splitlines()
                                if l.startswith("FAIL"))
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return out


def check():
    base = run_suites(mutated=False)
    mutant = run_suites(mutated=True)
    keys = sorted(rand(16) for _ in range(9))
    entries = {(SITES, k): rand(l5.ENTRY_LEN) for k in keys}
    leaves = l5.leaves_of(entries)
    root, n = l5.tree_root([l5.leaf_hash(*leaf) for leaf in leaves]), len(leaves)
    here = keys[4]
    pair = [l5.prove(leaves, SITES, keys[3])[0], l5.prove(leaves, SITES, here)[0]]
    assert why(lambda: l5.check_proof(root, n, SITES, here, pair)) \
        == "the two leaves are not either side of the key", "the original proves a present site absent"
    import inspect, textwrap
    src = textwrap.dedent(inspect.getsource(l5.check_proof))
    assert src.count(MUTATION[0]) == 1
    namespace = dict(l5.__dict__)
    exec(src.replace(*MUTATION), namespace)
    assert namespace["check_proof"](root, n, SITES, here, pair) is None, (
        "the mutant does not prove the present site absent")
    assert base != mutant, (
        "both existing suites pass with a present key proved absent by its own leaf as the "
        f"upper neighbour (baseline failures: {base})")


if __name__ == "__main__":
    check()
