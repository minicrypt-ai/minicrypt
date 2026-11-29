#!/usr/bin/env python3
"""Collect the result of every lemma from results/*.log, or from results/*.log.gz."""
import glob, gzip, os, re
for path in sorted(glob.glob("results/*.log") + glob.glob("results/*.log.gz")):
    name = os.path.basename(path).split(".log")[0]
    text = (gzip.open(path, "rt", errors="replace") if path.endswith(".gz") else open(path, errors="replace")).read()
    tail = text[text.rfind("summary of summaries"):] if "summary of summaries" in text else ""
    rows = re.findall(r"^\s+(\w+) \((all-traces|exists-trace)\): (.+?) \((\d+) steps\)", tail, re.M)
    t = re.search(r"processing time: ([\d.]+)s", tail)
    warn = "  WELLFORMEDNESS WARNING" if "wellformedness check failed" in tail else ""
    last = (text.strip().splitlines() or ["empty"])[-1][:60]
    status = "" if rows else "  NO RESULT: " + last
    done = sum(1 for r in rows if r[2] == "verified")
    total = f"  {done} of {len(rows)} verified, {sum(int(r[3]) for r in rows)} steps" if rows and not name.startswith("mutant_") else ""
    print(f"{name}  ({t.group(1) + 's' if t else '-'}){total}{warn}{status}")
    for lemma, kind, res, steps in rows:
        print(f"    {res:<22} {lemma}  ({steps} steps)")
