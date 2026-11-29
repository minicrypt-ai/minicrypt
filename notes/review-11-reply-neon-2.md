# Neon on the four rules of commit `2ef0fe6`

Received 29 November 2026, after the tag `draft-0.8-review-1`. Neon read commit `2ef0fe6`, the wording of `3912a47`, and [`review-11-reply-assessment.md`](review-11-reply-assessment.md). Its reply, as James passed it on:

---

Reviewed commit 2ef0fe6 (plus the follow-up wording tweak in 3912a47) and notes/review-11-reply-assessment.md.

Verdict: all four rules hold. Nothing here warrants a draft-0.8-review-2.

Rule-by-rule check

1. settled_ends (model/l5.py:727-730, Draft 0.8.md#L1784-L1802) — Sound.
   - Clearing self.settled in take_manifest() closes the shrinking-roster non-quorum bypass cleanly, while _called_before still restores any quorum-signed last call from the roster before.
   - Checked the edge between take_manifest() and begin(): if an owner submits hear_withdrawal to a continuing witness in that window, a quorum-signed call from the old roster still overrides and deletes it at begin(), while a non-quorum call leaves the objection standing. Both cases behave exactly as intended.
2. called_key (model/l5.py:1025-1031, Draft 0.8.md#L1795-L1804) — Sound (and better than my earlier phrasing).
   - Dropping objections to (cid, site_id, pending) under any date—not just an earlier date—is strictly better: a centre can legally replace a 14-day announcement (D_later) with a 7-day announcement (D_called < D_later), serve D_called for 7 full days, and obtain a quorum last call on D_called. Checking only earlier dates would still have stalled a returning witness holding an objection to D_later, while dropping all dates on a quorum's call stays within S1 because a quorum genuinely served D_called for 7 days without objection.
3. operators_word (model/l5.py:1109-1140, Draft 0.8.md#L1826-L1830, HTTP 0.2.md#L256) — Sound.
   - Per-centre scoping, one-shot consumption only on success (refused catch-ups spend nothing), persistence across manifests, and precedence of witness_stops all check out, and the 5 new mutations in model/mutation_check_l5.py:1015-1026 cover every boundary.
   - One tiny operational note (not a spec bug): if WitnessRequest(ask=2) is reachable on a public HTTP endpoint while the operator's one-shot permit is armed for a witness far behind, a network attacker could spend that permit with an older witnessed snapshot seq = last + 1, forcing the operator to arm it again—easily avoided in deployment by triggering catch-up directly via the witness's admin interface rather than leaving ask=2 open publicly.
4. standing_call (model/l5.py:1667-1675, Draft 0.8.md#L1979) — Sound.
   - Holding a call for >= 3600 seconds before re-announcing cleanly prevents fast/event-driven centres from resetting prematurely, while keeping any worst-case pause for other sites bounded to ~1 hour (and 3912a47 nicely tightened the wording for centres publishing just under the hour).
   - Checked interactions with a declared break (self.broken() still drops the pending announcement immediately) and a manifest change during a standing call (either Roster 2 re-signs the old quorum call and the next snapshot makes the change, or Manifest 2's fresh call stands one hour and re-announces).

Text & tests

- Every text ambiguity from Review 11 (Rule 14's snapshot.time > pending_from, repeat re-signing under the same manifest and ignoring supplied leaves, ancestor last-call leaves in WitnessStart, late-starting at equal seq, now < date vs now >= date in 10.7, forgetting dates on drop/takeover, and polling the current manifest's witnesses) is accurately reflected in Draft 0.8.md#L1759-L1986.
- The four new tests in model/test_l5.py and ten mutations in model/mutation_check_l5.py:1008-1034 faithfully exercise all four rules.
- The "have been read by nobody but their author" sentence in Section 13.6 is now closed.
