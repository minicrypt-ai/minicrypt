# Review 12: the rebuilt hand-over, attacked

An adversarial pass against `bare_seal`, `signed_registry`, `last_call` and `same_request`, by an agent that wrote none of them. The assessment is [`notes/review-11-assessment.md`](../../../notes/review-11-assessment.md).

| File | What it is |
| --- | --- |
| [`output-before.txt`](output-before.txt) | What the scripts printed against the model they attacked: the working tree of 29 November 14:27, which is `73174a4` without `same_request`, `standing_centre` and `declared_break` |
| [`output-after.txt`](output-after.txt) | What they print against the model with `served_count`, `quorum_call`, `late_start` and `call_again` |

Run one from this directory: `PYTHONDONTWRITEBYTECODE=1 python3 p01_late_objection_after_call.py`. The fuzzer takes seeds, steps and a profile: `python3 p07_fuzz.py 600 400 calls`.

Four scripts were changed after the repairs, and each change is marked `(after the repairs)` where it is made.

- `p07_fuzz.py`: its independent count follows `served_count`, a witness's own signature past the date counts as its call, and it checks what a witness signs past the date (S1c).
- `p08`, `p09`: a witness now refuses to prove an entry under a snapshot it has not signed, where the scripts expected a proof.
- `p10`: the model's centre now announces again of its own accord. Where the attack is a centre that keeps its date, the script takes that mark off.

`p11` replaced two lines of the attacked copy to show they changed nothing. The lines are gone from the model, and the script is kept as it ran.
