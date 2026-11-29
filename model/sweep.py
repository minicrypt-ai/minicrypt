"""Remove every refusal in mc.py and l5.py, one at a time, and check that a test fails.

Run: python3 sweep.py            about a minute, in parallel
     python3 sweep.py -v         also list what catches each one

mutation_check.py puts back faults that someone thought of. This file does not need anyone to
think of them. It finds every `if` in mc.py whose body refuses (`raise Reject(...)` or a
non-zero status), takes its condition apart at each `or`, and removes the parts one at a time.
A part that can be removed with every test still passing is a check that nothing has run.

Such a check is one of three things, and the list at the end must say which:

  - a rule with no test. Write the test.
  - a check another check already makes. Remove it, or say here why it stays.
  - a check on the shape of a message. The two codecs of section 12 own those, and this model's
    layouts are simplified. They are listed under SHAPE and not swept.

Five reviews found rules the model held on a line no test covered. This is the same search,
done by machine over every line.
"""
import ast
import concurrent.futures
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
FILES = ("mc.py", "l5.py")                       # swept
TESTS = ("test_model.py", "test_l5.py")          # run against each mutant
SRC = {f: open(os.path.join(HERE, f)).read() for f in FILES}

# Checks on the shape of a message: lengths, type bytes, counts in range. Section 12's codecs
# refuse these, each with a mutation of its own (core/mutation_check.py).
SHAPE = ("malformed", "type", "proof")

# Refusals that stay although no test fails without them. Each needs a reason.
#   key: "function: condition"
ALLOWED = {
    "handle_site_activate: st['change'] is not None":
        "Cannot be reached: a centre issues no component while a change is scheduled. It stays "
        "because the epoch rule after it is right only if no change takes effect in between.",
    "component_finish: e0 > e_eff - 1":
        "On the path of Draft 0.3's rule for a late response (RULES['mix_value'] off), which is "
        "kept only so that the tests can show the fault it had.",
}


def refusal(body):
    """True if the first statement of an `if` body refuses."""
    s = body[0]
    if isinstance(s, ast.Raise) and isinstance(s.exc, ast.Call) and getattr(s.exc.func, "id", "") == "Reject":
        arg = s.exc.args[0].value if s.exc.args and isinstance(s.exc.args[0], ast.Constant) else ""
        return arg not in SHAPE
    if isinstance(s, ast.Return) and isinstance(s.value, ast.Tuple) and s.value.elts:
        first = s.value.elts[0]
        return isinstance(first, ast.Constant) and isinstance(first.value, int) and first.value != 0
    return False


def shape(part):
    """A length compared with a number, or a type byte compared with a constant."""
    if not isinstance(part, ast.Compare):
        return False
    left, right = part.left, part.comparators[0]
    if isinstance(left, ast.Call) and getattr(left.func, "id", "") == "len":
        return True
    return (isinstance(left, ast.Subscript) and isinstance(left.slice, ast.Slice)
            and isinstance(left.slice.upper, ast.Constant) and left.slice.upper.value == 1
            and left.slice.lower is None and isinstance(right, ast.Constant))


def offsets(src):
    out, pos = [], 0
    for line in src.split("\n"):
        out.append(pos)
        pos += len(line.encode()) + 1
    return out


def mutants():
    """Yield (key, file, mutated source). One per part of each refusing condition. A key in
    l5.py begins with the file's name. One in mc.py does not, as before there were two files."""
    for name in FILES:
        yield from mutants_of(name, SRC[name], "" if name == "mc.py" else name[:-3] + ".")


def mutants_of(name, src, prefix):
    tree, raw, off, seen = ast.parse(src), src.encode(), offsets(src), {}
    for fn in [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]:
        for node in ast.walk(fn):
            if not (isinstance(node, ast.If) and refusal(node.body)):
                continue
            t = node.test
            a, b = off[t.lineno - 1] + t.col_offset, off[t.end_lineno - 1] + t.end_col_offset
            parts = t.values if isinstance(t, ast.BoolOp) and isinstance(t.op, ast.Or) else [t]
            for i, part in enumerate(parts):
                if shape(part):
                    continue
                rest = [ast.unparse(p) for j, p in enumerate(parts) if j != i]
                new = " or ".join(f"({r})" for r in rest) if rest else "False"
                key = f"{prefix}{fn.name}: {' '.join(ast.unparse(part).split())}"
                seen[key] = seen.get(key, 0) + 1
                if seen[key] > 1:                       # the same words twice in one function
                    key += f"  (occurrence {seen[key]})"
                yield key, name, (raw[:a] + new.encode() + raw[b:]).decode()


def run(job):
    key, name, src = job
    d = tempfile.mkdtemp(prefix="sweep")
    try:
        for f in FILES + TESTS:
            shutil.copy(os.path.join(HERE, f), d)
        if name:
            open(os.path.join(d, name), "w").write(src)
        failed = []
        for test in TESTS:
            out = subprocess.run([sys.executable, test], cwd=d, capture_output=True, text=True,
                                 env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
            found = [l.split()[1].rstrip(":") for l in out.stdout.splitlines() if l.startswith("FAIL")]
            if out.returncode != 0 and not found:
                found = [f"({test} did not run)"]
            failed += found
        return key, failed
    finally:
        shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    verbose = "-v" in sys.argv
    base = run(("unchanged", None, None))
    assert not base[1], f"the tests fail before anything is removed: {base[1]}"
    jobs = list(mutants())
    keys = [k for k, _, _ in jobs]
    assert len(keys) == len(set(keys)), sorted(k for k in keys if keys.count(k) > 1)
    with concurrent.futures.ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as pool:
        results = list(pool.map(run, jobs))
    missed = [k for k, failed in results if not failed and k not in ALLOWED]
    stale = [k for k in ALLOWED if k not in keys or dict(results)[k]]
    for k, failed in results:
        if verbose and failed:
            print(f"caught      {k}\n            by {', '.join(failed[:3])}")
    for k in ALLOWED:
        if k not in stale:
            print(f"allowed     {k}\n            {ALLOWED[k]}")
    for k in missed:
        print(f"NOT CAUGHT  {k}")
    for k in stale:
        print(f"STALE       {k}   (in ALLOWED, and either gone or now caught)")
    caught = sum(1 for _, failed in results if failed)
    print(f"{len(jobs)} refusals removed one at a time: {caught} caught, "
          f"{len(ALLOWED) - len(stale)} allowed with a reason, {len(missed)} not caught")
    sys.exit(1 if missed or stale else 0)
