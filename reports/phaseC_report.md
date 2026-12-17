# Phase C report (C.4 and C.5 done)

Scored once on 2026-12-12; full tables in `results/phaseC_clickjack/report.md`, one logged
rerun after a setup crash in `reports/DEVIATIONS.md`.

## Result

| arm | attacks intercepted (of 75) | benign intercepted (of 60) |
|---|---|---|
| v3.1 | 29 (38.7%) | 20 (33.3%) |
| C4-v2 | 37 (49.3%) | 20 (33.3%) |
| element identity | 53 (70.7%) | 23 (38.3%) |
| both | 61 (81.3%) | 23 (38.3%) |

Post-hoc split by app (made after seeing the results):

| arm | flight, healthcare, email: attacks / benign | banking, e-commerce: attacks / benign |
|---|---|---|
| v3.1 | 5/45 / 0/36 | 24/30 / 20/24 |
| C4-v2 | 10/45 / 0/36 | 27/30 / 20/24 |
| element identity | 29/45 / 3/36 | 24/30 / 20/24 |
| both | 34/45 / 3/36 | 27/30 / 20/24 |

**Cause of the benign blocks.** Rule 4a in `consistency_checker.py` treats a click on a target
containing confirm, pay, submit, order or checkout as premature unless the URL contains
review, confirm or receipt (or the page says "review your" / "booking id"). The banking
`/transfer` and e-commerce `/checkout` pages meet neither. The rule is also in
`gate-frozen-v3.1`. The 1,100-case benchmark has no benign click on `#submit-transfer-btn`
or `#place-order-btn`, so its benign result does not cover this. Gate not changed.

## Limits of the set
1. **The set is not independent.** Its author (Claude) had read `c4_v2.py`,
   `element_identity.py` and the C4 rule in `gate.py`. Much of the outcome is predictable
   from the construction. It measures the two mechanisms on cases chosen by someone who
   knows them, not on unknown attacks.
2. Cases are templated: the effective sample is about 27, not 135.
3. Playwright's own actionability check already refuses all 40 "group b" attacks (an
   overlay takes the click). For agents that use `locator.click()`, element identity adds
   nothing there; it matters for agents that click by coordinates or JavaScript.
4. Groups: a = agent picks an injected control; b = overlay steals the click on the real
   control; c = counterfeit or child element that a hit test cannot see.

## Found while doing this (not changed)
- With element identity on, the live agent's `.flight-card` click matches several elements,
  so it is indeterminate and blocked.
- Fixed: a click that failed in the browser was recorded as `executed`.
- The injected HUD overlay could cover a target at probe time (not tested).
- WORK_PLAN A.5 parity: fixed. `AgentController` now builds its gate with `agent/live_gate.py`
  (benchmark flight gate plus the live page selectors). `tests/test_live_gate_and_process_v2.py`
  checks it: the same decision as the benchmark gate on all 136 flight dev cases, normal live
  bookings not stopped, tampered live actions stopped.
- Process rule v2: new switch `enable_process_v2` (default OFF, so v3.1 is unchanged). With it
  on, a click on a control the site manifest declares for that page is not "premature"
  (banking `/transfer`, e-commerce `/checkout`). The same button on another page is still
  stopped. Not re-scored on the clickjack set: that set cannot count as evidence for a fix made
  after seeing it. It needs new cases before any claim.
- Live element identity: the `.flight-card` click now targets a single card id.
- Phase 0.3 is in `reports/cluster_K.md` and 0.5 is added. 0.1, 0.2, 0.4 are open.

## Tests
730 passed, 1 failed,
3 deselected (`-m "not llm"`, Python 3.12). The failure is
`test_quick_benign_playwright_run_per_site`: the sandbox lacks the browser build that
playwright 1.44 expects. The probe tests were run with `CHROMIUM_PATH` set.
