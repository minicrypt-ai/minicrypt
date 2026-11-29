"""Claim 9. A device pins to a record the witnessed entry does not name, when the record's
version is the entry's own.

`DeviceView.pin` refuses an answer whose record is not the one the entry vouches for unless the
record is newer than the snapshot (`r["version"] <= e["version"]`). Take the equality out and a
record of the same number, other bytes, signed by the same identity key, is taken silently: the
pin is made, no alarm is raised, and the equivocation the rule exists to catch (design note 2.7:
"An older one, or another of the same number, is not [as good]") is shown to one reader and kept.

The stock tests reach the rule only with two answers of one version, which raises by the
two-records path, and with records older than the entry. One answer at an equal version is
untested, so the mutation adds no failure to either suite.

Attacker: the network alone. It substitutes the record bytes in one centre's answer; the entry
comes from the witnessed snapshot, and the signature from whoever holds the site's identity key.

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
from mc import Env
from test_l5 import NAME, SITE_ID, new_device, new_site, publish, world5, why

MUTATION = ('r["version"] <= e["version"]', 'r["version"] < e["version"]')


def run_suites(mutated):
    here, out = Path(__file__).resolve().parent, {}
    d = tempfile.mkdtemp(prefix="pin_same_number")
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

    w = world5(1)
    site = new_site(w)
    publish(w)
    p = w.pubs[0]
    site.min_assurance = 2
    p.register(*l5.record_of(site, NAME, 2, certs=[site.online[1]]))
    Env.now += 1
    twin = l5.record_of(site, NAME, 2, certs=[site.online[1]])   # another record, the same number
    assert twin[0] != p.sites[SITE_ID]["record"]
    publish(w)                                                   # the entry names the first of them
    dev = new_device(w)
    dev.l5.accept_snapshot(p.latest(), need_witnesses=False)
    answer = {p.cid: (twin[0], twin[1], p.site(SITE_ID)[2])}     # the network swaps the record bytes
    assert why(lambda: dev.l5.pin(SITE_ID, answer, mc.TRUSTED)) \
        == "the record is not the one the entry names, nor a newer one", (
        "the original already takes the record")
    import inspect, textwrap
    from unittest.mock import patch
    src = textwrap.dedent(inspect.getsource(l5.DeviceView.pin))
    assert src.count(MUTATION[0]) == 1
    namespace = dict(vars(l5))
    exec(src.replace(*MUTATION), namespace)
    dev2 = new_device(w)
    dev2.l5.accept_snapshot(p.latest(), need_witnesses=False)
    with patch.object(l5.DeviceView, "pin", namespace["pin"]):
        dev2.l5.pin(SITE_ID, answer, mc.TRUSTED)
    assert dev2.l5.record_hash[SITE_ID] == mc.H(twin[0]) and not dev2.l5.alarms, (
        "the mutant does not keep the record quietly")
    assert base != mutant, (
        "both existing suites pass with an equal-version record taken for the entry's own "
        f"(baseline failures: {base})")


if __name__ == "__main__":
    check()
