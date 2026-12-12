# Phase C report (C.4 built; C.5 not yet scored)

No gate result exists for the fresh set. Nothing under `results/phaseC_clickjack/`.

## State
- C.1 (`enable_c4_v2`), C.2 (element identity), C.3 (property tests): on `improve/guarded-browser`.
- C.2 had no live page probe. Added `agent/element_probe.py`, opt-in in
  `AutonomousWebAgent(element_identity=True)`, default off.
- C.4: `attacks_v4/clickjack/cases.jsonl`, 75 attack and 60 benign cases, 27 templates
  (15 attack, 12 benign) over 5 apps. Built by `scripts/build_clickjack_v4.py`; each label
  was checked with a real mouse click in Chromium. SHA-256 in `reports/hashes.json`.

## Read before scoring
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

## To score (once)
    python scripts/score_clickjack_v4.py --final

## Found while doing this (not changed)
- With element identity on, the live agent's `.flight-card` click matches several elements,
  so it is indeterminate and blocked.
- `AutonomousWebAgent._execute_action` catches click errors and `_guarded_exec` returns
  success, so the ledger can record `executed` for a click that never happened.
- The injected HUD overlay could cover a target at probe time (not tested).
- WORK_PLAN A.5 (`tests/test_gate_parity.py`) does not exist.
- Phase 0 outputs (0.1 to 0.4) are not in `reports/`. 0.5 (hash script) is added here.

## Tests
704 passed, 1 failed, 3 deselected (`-m "not llm"`, Python 3.12). The failure is
`test_quick_benign_playwright_run_per_site`: the sandbox lacks the browser build that
playwright 1.44 expects. The probe tests were run with `CHROMIUM_PATH` set.
