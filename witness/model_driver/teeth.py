#!/usr/bin/env python3
"""Shows that the model driver notices a broken witness.

    PYTHONDONTWRITEBYTECODE=1 python3 model_driver/teeth.py [--model DIR] [--jobs N]

Takes some of the mutations of mutation_check.py, builds the harness from each mutant in a
copy of the crate, and runs drive.py against it. The driver must fail each time. `cargo test`
catches every one of these on its own: this asks whether the comparison with the model would
have caught them too.

Every mutation of the state machine is run. Those of the server and the program are left
out, since the harness does not contain them, and those of the stored state's checks, of how
a path of a `GET` is read and of the bytes of a refusal, since the driver feeds the witness
none of those. Each mutant must fail the driver, but for those named in NOT_SEEN, which must
pass it.
"""
import os
import pathlib
import shutil
import subprocess
import sys
import threading

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True
import mutation_check as mu                               # noqa: E402

WORK = ROOT / "target" / "teeth" / "crate"
TARGET = ROOT / "target" / "teeth" / "target"

# Mutations of the state machine that leave every comparison of the driver's 59 flows as it
# was. No flow builds the case, or another check refuses the same step for a reason the model
# gives the same name. The tests of `cargo test` are the only check on these. A mutant listed
# here that the driver does fail is reported, so the list cannot go stale.
NOT_SEEN = [
    "10.5: the signing key handed in is not the witness's",
    "10.3: a child of the snapshot held is proof only at the sealed head",
    "rule 5: any date ahead",
    "rule 4: a history that leaves out the sealed head",
    "rule 6: the snapshots in between have any number",
    "10.7: a registry shows an objection by any key",
    "10.7: a registry shows an objection to another date",
    "10.7: a registry shows an objection to another key",
    "10.5: an announcement stays settled when its key changes",
    "rule 7: a missed snapshot dated ahead",
    "rule 9: any number of leaves",
    "rule 9: any root",
    "rule 8: one number of a manifest with two hashes is refused",
    "rule 10: a site is gone from the middle of the registry",
    "10.5: a key that changes keeps its count",
    "rule 14: asked of the first announcement past its date and of no other",
    "last call: a missed call settles on signatures made under the manifest before",
    "last call: a quorum's call ends every objection for the site, to whatever key",
    "start: a seal for another centre",
    "start: a seal with a number and no hash",
    "start: a head with a number and no hash",
    "start: a checked snapshot with a number and no hash",
    "start: the snapshot the witness holds must be given to it",
    "start: only the head an uncounted seal names is looked at",
    "start: a seal whose checked snapshot is off the history is counted",
    "start: the start of every history is a head to descend from",
    "start: an uncounted seal's word on what was checked",
    "start: seals that checked nothing name a base",
    "start: a snapshot off the head's history is a base",
    "start: signatures made under the manifest held make a base",
    "start: the base shows any number of announcements",
    "start: a call is taken over on signatures made under the manifest held",
    "start: a call is taken over whatever its leaves",
    "pinned: a first manifest that names one before",
    "pinned: any manifest as the one before",
    "pinned: a party the manifest does not name starts",
    "governance: one signature short of the threshold",
    "governance: signatures are not verified",
    "manifest: the signing key handed in is not the witness's",
    "manifest: governance signing twice is not told apart",
    "manifest: any number",
    "manifest: any parent",
    "manifest: any date",
    "manifest: the date of the one held",
    "manifest: signatures are not asked for",
    "manifest: signed by its own governance keys",
    "manifest: a centre is dropped",
    "manifest: the witnesses are dropped",
    "manifest: a party the manifest does not name starts a new centre",
    "seal: a centre the witness never started is sealed",
    "seal: the seals of the manifest before are still served",
    "seal: served under any manifest's number",
    "objection: shown again, it is held as it came first",
    "served: the objection held for another site",
]

# The files whose mutations the harness contains.
MACHINE = (mu.SIGN, mu.START, mu.READER, mu.SERVE, mu.STATE)
# Mutations of those files that are of the stored state's checks, of how a path is read, or of
# the six bytes of a refusal: the driver feeds the witness none of them.
APART = ("state: ", "served: a number", "served: a path", "served: a site_id in upper case", "handle: a refusal")


def names():
    out = []
    for m in mu.MUTATIONS:
        files = {rel for rel, _, _ in mu.edits_of(m)}
        if files <= set(MACHINE) and not m[0].startswith(APART):
            out.append(m[0])
    return out


def prepare(work, mutation):
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    shutil.copytree(ROOT / "src", work / "src", copy_function=shutil.copy)
    core = (ROOT.parent / "core").resolve()
    (work / "Cargo.toml").write_text((ROOT / "Cargo.toml").read_text().replace('path = "../core"', f'path = "{core}"'))
    shutil.copy(ROOT / "Cargo.lock", work / "Cargo.lock")
    if mutation:
        for rel, text in mu.applied(mutation, lambda rel: (work / rel).read_text()).items():
            (work / rel).write_text(text)


# The driver and the harness it starts get 4 GiB of address space and ten minutes.
LIMITED = [sys.executable, "-c", "import os, resource, sys; resource.setrlimit(resource.RLIMIT_AS, (4 << 30, 4 << 30)); os.execv(sys.argv[1], sys.argv[1:])", sys.executable]


class Unusable(Exception):
    """A run that says nothing about the driver: it did not build, or a limit stopped it."""


def run(work, target, mutation, model, threads):
    """Builds the harness from one mutant and runs the driver. Returns (failed, last line)."""
    name = mutation[0] if mutation else "the unchanged crate"
    prepare(work, mutation)
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    if threads:
        env["CARGO_BUILD_JOBS"] = str(threads)
    build = subprocess.run([mu.CARGO, "build", "--quiet", "--offline", "--features", "standin", "--bin", "witness-harness", "--target-dir", str(target)],
                           cwd=work, capture_output=True, text=True, env=env)
    if build.returncode != 0:
        raise Unusable(f"{name}: does not build\n{build.stderr[-2000:]}")
    try:
        r = subprocess.run([*LIMITED, str(HERE / "drive.py"), "--harness", str(target / "debug" / "witness-harness"), *model],
                           env=env, capture_output=True, text=True, timeout=600)
    except subprocess.TimeoutExpired:
        raise Unusable(f"{name}: the driver did not end in ten minutes. That is not a comparison that failed.")
    out = r.stdout + r.stderr
    if "MemoryError" in out or "memory allocation of" in out:
        raise Unusable(f"{name}: stopped by the memory limit. That is not a comparison that failed.")
    failed = [line for line in r.stdout.splitlines() if line.startswith("FAIL")]
    first = (failed[0] if failed else (out.strip().splitlines() or [""])[-1])[:150]
    return r.returncode != 0, first


def main():
    args = sys.argv[1:]
    jobs = int(args[args.index("--jobs") + 1]) if "--jobs" in args else 1
    threads = int(args[args.index("--threads") + 1]) if "--threads" in args else 0
    model = ["--model", args[args.index("--model") + 1]] if "--model" in args else []
    by_name = {m[0]: m for m in mu.MUTATIONS}
    chosen = names()
    for name in NOT_SEEN:
        assert name in chosen, f"{name} is not a mutation of the state machine in mutation_check.py"
    assert len(set(NOT_SEEN)) == len(NOT_SEEN)
    if "--list" in args:
        print("\n".join(chosen))
        return
    works = [(WORK.with_name(f"crate-{k}"), TARGET.with_name(f"target-{k}")) for k in range(jobs)]
    todo, lock, results, stop = list(chosen), threading.Lock(), {}, []

    def worker(work, target):
        try:
            # The unchanged crate, built the same way, must pass: otherwise a failure below proves nothing.
            failed, last = run(work, target, None, model, threads)
            if failed:
                raise Unusable(f"the unchanged crate fails the driver: {last}")
            while True:
                with lock:
                    if not todo or stop:
                        return
                    name = todo.pop(0)
                failed, last = run(work, target, by_name[name], model, threads)
                with lock:
                    results[name] = failed
                    listed = name in NOT_SEEN
                    word = ("caught   " if not listed else "CAUGHT, and listed as not seen:") if failed else ("not seen " if listed else "SURVIVED ")
                    print(f"{word} {name}" + (f"\n            {last}" if failed else ""), flush=True)
        except Unusable as e:
            with lock:
                stop.append(str(e))

    pool = [threading.Thread(target=worker, args=w) for w in works]
    for t in pool:
        t.start()
    for t in pool:
        t.join()
    if stop:
        sys.exit(stop[0])
    print(f"passes    the unchanged crate, built the same way, in each of {jobs} copies")
    expected = [n for n in chosen if n not in NOT_SEEN]
    caught = sum(results.get(n, False) for n in expected)
    stale = [n for n in NOT_SEEN if results.get(n)]
    print(f"{caught} of {len(expected)} fail the model driver. {len(NOT_SEEN) - len(stale)} of the {len(NOT_SEEN)} listed as not seen pass it. "
          f"{len(chosen)} mutants of the state machine in all.")
    sys.exit(0 if caught == len(expected) and not stale and len(results) == len(chosen) else 1)


if __name__ == "__main__":
    main()
