# Review 11: the five rules of review 10, attacked

An adversarial pass against `spent_objection`, `passed_over`, `counted_history`, `start_again`, `from_the_floor` and `asked_request`, by an agent that wrote none of them. The assessment is [`notes/review-11-assessment.md`](../../../notes/review-11-assessment.md).

The scripts are kept as they ran, against the model at `7f7a80d`. [`output.txt`](output.txt) is what they printed there. To run them again, check that commit out: they read parts of a witness that the rebuilt hand-over changed, and most stop on the model as it is now.

Each schedule is carried forward by a test of `test_l5.py` that shows the fault with the rule off and closed with it on.

| Script | Test |
| --- | --- |
| `p01`, `p02`, `p05`, `p07`, `p09` | `test_a_roster_hands_over_where_it_stopped` |
| `p03` | `test_what_a_seal_says` |
| `p04` | `test_the_last_call` |
| `p05b` | `test_what_a_start_keeps` |
| `p06` | `test_an_objection_is_to_the_registry_signed` |
| `p11` | `test_one_request_one_reply` |
