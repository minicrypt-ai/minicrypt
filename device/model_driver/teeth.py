#!/usr/bin/env python3
"""Shows that the model driver notices a broken device.

    PYTHONDONTWRITEBYTECODE=1 python3 model_driver/teeth.py
    PYTHONDONTWRITEBYTECODE=1 python3 model_driver/teeth.py --only pin: --only cert:

Takes a few of the mutations of mutation_check.py, builds the harness from each mutant in a
copy of the crate, and runs drive.py against it. The driver must fail each time. `cargo test`
catches every one of these on its own: this asks whether the comparison with the model would
have caught them too.

`--only TEXT` runs the mutations whose name contains TEXT, and may be given more than once.
Everything else on the command line is passed on to drive.py. The signatures of layer 5 that
the driver needs are kept where `MC_SIG_CACHE` says (model_driver/l5wire.py).
"""
import os
import pathlib
import resource
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
import mutation_check as mu                               # noqa: E402

WORK = ROOT / "target" / "teeth" / "crate"
TARGET = ROOT / "target" / "teeth" / "target"

NAMES = [
    "act: tag2 not checked",
    "channel: the chain key does not move",
    "channel: a second request while one is outstanding",
    "add: the seed is not mixed in",
    "ticket: any life is accepted",
    "ticket: any device_claim is accepted",
    "session: the accept tag is not checked",
    "session: an accept adopts nothing",
    "session: a state record adopts nothing",
    "session: an advance keeps the pending refresh",
    "session: a refresh adds no record",
    "session: the candidates lose the next key",
    # The rules of Draft 0.8.
    "channel: a response not as listed does not complete the exchange",
    "not served: the type is not remembered",
    "not served: the type is asked again",
    "rotate: the new secret is never taken",
    "rotate: the new secret stands whatever the response says",
    "retire: the account stays after its response",
    "retire: only a response as listed deletes the account",
    "transfer: the source is forgotten at activation",
    "transfer: the payload carries no level",
    "records: a transfer forgets the level its source said",
    "records: a network component names no exchange",
    "ticket: a later version of the site's record",
    "ticket: the record does not take the centre's E_eff",
    "policy: tickets are counted, and not operators",
    "policy: a breached leg is built on",
    "eval: centres are scored one by one",
    "eval: a breach of any centre",
    "eval: no allowance for the asker's clock",
    "terms: another profile gets the stored request",
    # What the text and the model settled after the device's findings.
    "ticket: the exchanges count only when the records are at level 1",
    "policy: profile T with more than one ticket",
    "rotate: a response not as listed leaves no doubt",
    # 6.6 and 6.7 as revised, and the model of commit 7f7a80d.
    "add: a response not as listed leaves no doubt",
    "transfer: a refusal counts as acceptance",
    "transfer: a payload that names no centre",
    "policy: the profile is checked after the operators",
    "revoke: nothing is kept of an account that was replaced",
    "revoke: the request holds the secret of the new account",
    "revoke: the request names another account",
    "revoke: a request that was sent stays",
    "revoke: the request is handed out before the first exchange",
    "revoke: the request waits while the device has an account there",
    "transfer: shown a second longer",
    "transfer: shown a second less",
    "transfer: a payload past its time",
    "transfer: no t is deleted when the time is up",
    "transfer: the first request sets no time",
    # The reader of layer 5 (section 10), against l5.Reader and l5.DeviceView of commit b23d1e9.
    "begin: a first manifest that names another before it",
    "begin: a later manifest that names none before it",
    "manifest: any parent",
    "manifest: unsigned",
    "manifest: one signature is a threshold",
    "manifest: the snapshots held stay held",
    "manifest: two under one number, and nobody is told",
    "table: unsigned",
    "table: not above the one held",
    "table: two under one number, and nobody is told",
    "snapshot: a centre that is not active",
    "snapshot: its centre did not sign it",
    "snapshot: of any age",
    "snapshot: a number below the highest accepted",
    "snapshot: a table newer than the one held",
    "snapshot: not witnessed, where witnesses are asked for",
    "witnessed: one fewer than a quorum",
    "witnessed: signed under the manifest the snapshot names",
    "histories: another parent is not two histories",
    "histories: the centre goes on being used",
    "proof: the path is not checked",
    "proof: two leaves that are not neighbours",
    "proof: the key need not lie between the two",
    "pin: profile F from one operator",
    "pin: profile F on a snapshot that is not witnessed",
    "pin: an entry that is suspended",
    "pin: the centres name two identity keys",
    "pin: a record older than the one its entry names",
    "pin: two records under one number, and one is taken",
    "pin: a second pin to another key",
    "pin: a first contact under F on a pin under T",
    "record: one under another key than the pinned",
    "record: one that is not newer is taken",
    "record: a second under the number held is not told",
    "cert: one the record does not list",
    "cert: of any span",
    "cert: after its end",
    "cert: one the record dropped still gives a key",
]


def main():
    model, only, rest = [], [], sys.argv[1:]              # e.g. --model DIR, passed on to drive.py
    while rest:
        if rest[0] == "--only" and len(rest) > 1:
            only.append(rest[1])
            rest = rest[2:]
        else:
            model.append(rest.pop(0))
    names = [n for n in NAMES if not only or any(o in n for o in only)]
    by_name = {m[0]: m for m in mu.MUTATIONS}
    core = (ROOT.parent / "core").resolve()
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    caught = 0
    for name in [None] + names:
        if WORK.exists():
            shutil.rmtree(WORK)
        WORK.mkdir(parents=True)
        shutil.copytree(ROOT / "src", WORK / "src")
        (WORK / "Cargo.toml").write_text((ROOT / "Cargo.toml").read_text().replace('path = "../core"', f'path = "{core}"'))
        shutil.copy(ROOT / "Cargo.lock", WORK / "Cargo.lock")
        if name:
            m = by_name[name]
            pieces = m[1] if isinstance(m[1], list) else [m[1:]]
            for file, old, new in pieces:
                text = (WORK / file).read_text()
                assert text.count(old) == 1, f"{name}: the text to replace occurs {text.count(old)} times"
                (WORK / file).write_text(text.replace(old, new))
        build = subprocess.run(["cargo", "build", "--quiet", "--offline", "--features", "inspect", "--bin", "mc-harness", "--target-dir", str(TARGET)],
                               cwd=WORK, capture_output=True, text=True)
        if build.returncode != 0:
            sys.exit(f"{name}: does not build\n{build.stderr[-2000:]}")
        # The driver and the harness it starts get 4 GiB of address space and ten minutes.
        limit = lambda: resource.setrlimit(resource.RLIMIT_AS, (4 << 30, 4 << 30))
        try:
            run = subprocess.run([sys.executable, str(HERE / "drive.py"), "--harness", str(TARGET / "debug" / "mc-harness"), *model], env=env,
                                 capture_output=True, text=True, preexec_fn=limit, timeout=600)
        except subprocess.TimeoutExpired:
            sys.exit(f"{name}: the driver did not end in ten minutes. That is not a comparison that failed.")
        last = (run.stdout + run.stderr).strip().splitlines()[-1][:150]
        if "MemoryError" in run.stdout + run.stderr or "memory allocation of" in run.stdout + run.stderr:
            sys.exit(f"{name}: stopped by the memory limit. That is not a comparison that failed.\n{last}")
        if name is None:
            # The unchanged crate, built the same way, must pass: otherwise a failure below proves nothing.
            if run.returncode != 0:
                sys.exit(f"the unchanged crate fails the driver: {last}")
            print(f"passes    the unchanged crate")
            continue
        ok = run.returncode != 0
        caught += ok
        print(f"{'caught  ' if ok else 'SURVIVED'}  {name}\n            {last}")
    print(f"{caught} of {len(names)} caught by the model driver")
    sys.exit(0 if caught == len(names) else 1)


if __name__ == "__main__":
    main()
