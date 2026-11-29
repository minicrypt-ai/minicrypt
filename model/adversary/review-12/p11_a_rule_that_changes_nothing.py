"""Is the pruning of `settled` at the end of `_sign_for` (l5.py 1123-1124) needed? `_count` (1138)
has already dropped, for every site of the same registry, each settled entry whose announcement
that registry no longer shows, and `_sign_for` is only ever called straight after `_count` on the
same registry (`_take`, and the shortcut in `countersign`). A site never leaves a registry a
witness steps to.

The method is replaced in memory (l5.py is not touched) by a copy without those two lines. Then
every test of test_l5.py is run, and the fuzzer's invariants (L2 among them) over 150 seeds.
"""
from common import *
import inspect, textwrap, io, contextlib

src = textwrap.dedent(inspect.getsource(l5.Witness._sign_for))
cut = '''        self.settled = {k for k in self.settled if k[0] != cid or (
            k[1] in sites and (sites[k[1]]["pending"], sites[k[1]]["pending_from"]) == k[2:])}
'''
assert cut in src, "the copy of l5.py is not as expected"
ns = dict(vars(l5))
exec(src.replace(cut, ""), ns)
original = l5.Witness._sign_for
l5.Witness._sign_for = ns["_sign_for"]

failed = []
for name, fn in sorted(vars(T).items()):
    if name.startswith("test_") and callable(fn):
        try:
            fn()
        except Exception as e:                           # noqa: BLE001
            failed.append((name, type(e).__name__, str(e)[:80]))
print(f"without the pruning in _sign_for: {sum(1 for n in vars(T) if n.startswith('test_'))} tests run, failed: {failed or 'none'}")

sys.argv = sys.argv[:1]
import p07_fuzz
bad = 0
for seed in range(150):
    try:
        p07_fuzz.run(seed, 250, [])
    except p07_fuzz.Bad as e:
        bad += 1
        print("  fuzz:", seed, e)
print(f"fuzz invariants over 150 seeds: {bad} broken")
l5.Witness._sign_for = original
