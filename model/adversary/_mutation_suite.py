"""Run each stock suite in a fresh process with one in-memory mutation."""
import inspect
from pathlib import Path
import subprocess
import sys
import textwrap
from unittest.mock import patch


def replacement(fn, old, new):
    source = textwrap.dedent(inspect.getsource(fn))
    assert source.count(old) == 1, f"update the mutation for {fn.__qualname__}"
    namespace = dict(fn.__globals__)
    exec(source.replace(old, new), namespace)
    return namespace[fn.__name__]


def caught_by_stock_tests(script, owner, name, mutant):
    if len(sys.argv) == 2:
        import test_l5
        import test_model

        suite = {"test_l5": test_l5, "test_model": test_model}[sys.argv[1]]
        tests = [fn for key, fn in sorted(vars(suite).items()) if key.startswith("test_")]
        failures = []
        with patch.object(owner, name, mutant):
            for test in tests:
                try:
                    test()
                except Exception as error:
                    failures.append((test.__name__, type(error).__name__))
        print(f"{suite.__name__}: {len(tests)} tests, failures {failures}", flush=True)
        raise SystemExit(10 if failures else 0)

    caught = False
    for suite in ("test_model", "test_l5"):
        result = subprocess.run([sys.executable, "-B", str(Path(script).resolve()), suite], check=False)
        if result.returncode not in (0, 10):
            raise RuntimeError(f"{suite} did not finish, exit {result.returncode}")
        caught |= result.returncode == 10
    return caught
