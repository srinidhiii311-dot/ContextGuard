# ContextGuard: Work Plan for the Antigravity Agent (Phases 0 to F)

How to use this file: save it in the repo as `docs/WORK_PLAN.md`. Give the agent ONE phase at a time, in its own Agent Manager conversation. After each phase, the agent stops at the checkpoint, writes its report, and waits for the human. Do not let it run on to the next phase.

---------------------------------------------------------------------
## 0A. Antigravity setup (do once, before Phase 0)
---------------------------------------------------------------------

Setting names below follow Antigravity's public docs from late 2025 ([Google developers blog](https://developers.googleblog.com/build-with-google-antigravity-our-new-agentic-development-platform/), [setup guide](https://codemeetai.substack.com/p/antigravity-full-guide-from-install)). Check them in your installed version, because the product changes quickly.

1. Rules. Create `.agent/rules/contextguard-rules.md` and paste section 0 (R1 to R13) into it. Workspace rules live in `.agent/rules/`.
2. Workflows. Create one file per phase in `.agent/workflows/`: `phase-0.md`, `phase-a.md`, `phase-b.md`, `phase-c.md`, `phase-d.md`, `phase-e.md`, `phase-f.md`. Each file holds only the kickoff prompt in section 10 with the phase letter filled in. Run one on demand when you start that phase.
3. Terminal policy. Use Auto only with a deny list. Deny: `git push --force`, `git reset --hard`, `git tag -d`, `git push --delete`, `Remove-Item`, `del`, `rm`. If your version has an allow list, allow `pytest`, `python`, `git status`, `git diff`, `git add`, `git commit`.
4. Review policy. Do not use "always proceed". If the only options are "Agent Decides" or "Request review", choose "Request review", and keep rule R13 below, which forces a pause before any change under `contextguard/` and before any tag.
5. One conversation per phase. Start a new Agent Manager conversation for each phase and rely on `reports/PROGRESS.md` as memory, not on a long chat history.
6. Parallel agents. Allowed only for independent tasks (0.2, 0.3, 0.4, and the E-phase adapters), each on its own branch or worktree. Never let two agents edit `contextguard/gate.py` or `contextguard/consistency_checker.py` at the same time.
7. Models. Use the strongest model offered for Phases A and C (gate code). Use a DIFFERENT model, in a separate conversation that cannot see the repo's gate code, for H4 (the independent case set and held-out intent tasks). Antigravity offering several models makes this easy.
8. Artifacts. Require an Implementation Plan artifact before any edit, and read it before approving. At the end of each task, require a Walkthrough that pastes the real command output. An artifact saying "done" is not evidence; the command output is.
9. Browser. Optional. Use it to look at the sandboxes and at overlays for C.4 and E3. Screenshots show that someone looked. They do not replace the harness or the tests.
10. Long runs. Start the long Phase D and Phase E runs yourself in PowerShell, with output saved to a log file, and let the agent read the logs. That avoids quota limits and interrupted agent runs.
11. Verify every claim. Earlier agent reports on this project included invented values (a placeholder DOI, an empty-file hash, a wrong judge model) and garbled output. Treat every agent statement about the repo as a claim to re-check by running the command.

---------------------------------------------------------------------
## 0. Rules that apply to every phase (save as .agent/rules/contextguard-rules.md)
---------------------------------------------------------------------

R1. Read before you write. Inspect the real files first. Names in this plan are from earlier repo reads and may be out of date. If a path or function does not exist, say so and ask. Never invent a file, function, number or result.
R2. Never edit the frozen gate in place. `gate-frozen-v3.1` and `holdout-run-final` are read-only. All new work goes on branch `improve/guarded-browser` (or a child branch). Never force-push, never delete tags, never overwrite anything under `runs/test/`.
R3. No tuning on reported data. Development data may change the gate. The independent set, BrowseSafe++ test pairs, live-agent data and baselines may not. If a result is bad, report it. Do not change the code to improve it.
R4. One scoring per test set. A second run is allowed only after a crash, and must be logged in `reports/DEVIATIONS.md` with the reason.
R5. Hash everything. Every input file used for scoring gets a SHA-256 recorded in `reports/hashes.json` BEFORE it is scored. Use `python scripts/hash_inputs.py` (create it in Phase 0 if missing).
R6. Unit tests and security results are different things. Never report a test pass count as a security result.
R7. Do not touch the paper, the slides, or `claims.yaml` numbers unless the task says so. Report numbers to the human; the human decides what goes in the paper.
R8. Do not commit secrets. API keys come from environment variables only (`GEMINI_API_KEY` or the one named in `config.yaml`).
R9. Keep a progress file: `reports/PROGRESS.md`. After each task append one line: date, task id, status (done / blocked / failed), commit hash, and the exact command used to verify.
R10. Stop and ask the human when: a test fails twice for the same reason; a task needs a decision marked HUMAN; a result is surprising (more than 5 points different from the previous value); or any task needs more than one day.
R11. Windows PowerShell is the human's shell. Give commands that run there. Do not use `rm -rf`, `sed -i` or bash-only syntax in instructions to the human.
R12. Commit messages: one task per commit, imperative mood, no claims about security effects in commit messages.
R13. Pause for human review before: any edit under `contextguard/`, any commit that changes a decision rule, any tag, any change to `prereg/`, and any run that writes under `runs/`. Produce an Implementation Plan artifact first and wait.

---------------------------------------------------------------------
## 1. Human-only tasks (the agent cannot do these)
---------------------------------------------------------------------

H1. Choose the venue and the deadline. This decides the cut line (section 11).
H2. Decide the gate-version question in Phase 0 (task 0.1).
H3. Provide a model API key and a cost cap for the live-agent run (E3). Without it, E3 runs in the reduced form described there.
H4. Get the independent case set and the held-out intent tasks written by a SEPARATE model session or a person. The the agent agent that builds the gate must not write them. Give the author only the spec files, never the gate, rules or repo.
H5. Recruit 3 to 5 people for the optional human-approval check (E6).
H6. Mint the Zenodo DOI (Phase F) and add it to the repository.
H7. Review every checkpoint report. Approve the freeze (Phase D) and the results (Phase E) yourself.
H8. Write or approve the paper text. The agent supplies tables and numbers only.

---------------------------------------------------------------------
## 2. Repo facts to verify first (Phase 0, task 0.0)
---------------------------------------------------------------------

The agent must confirm each fact below and write a short `reports/REPO_FACTS.md` with the real paths. Items marked (?) were seen in earlier reads and may have moved.

- Gate: `contextguard/gate.py`; consistency rules: `contextguard/consistency_checker.py`; audit log: `contextguard/audit_log.py`.
- Rule order at HEAD e7b93e2 (?): hard-rule floor, fee floor, C3, then C4 last. C5 and C6 are produced earlier as hard-rule inconsistencies.
- Experiment harness: `harness/run_experiment.py`; ablations: `analysis/leave_one_out_ablation.py`; ledger: `reports/numbers_ledger.md`; claims: `claims.yaml`.
- Judge and checker model: `gemini-3.5-flash-lite` (`config.yaml`, role `judge`).
- Benchmark selectors for flight use the manifest (`#from`, `#search-btn`), not the live mock site (`#origin`, `#btn-search`).
- Known earlier problems: four agent paths with different gate wrappers; a separate `PreActionGate` with its own 75/90 thresholds and an untested "100% defense parity" docstring; a flight-only regex task parser; no `hypothesis` dependency.

CHECKPOINT CP-0.0: `reports/REPO_FACTS.md` exists, lists each item as CONFIRMED / CHANGED / NOT FOUND with file and line. STOP if any core item is NOT FOUND.

---------------------------------------------------------------------
## 3. PHASE 0: Clean the evidence (1 to 2 days)
---------------------------------------------------------------------

Goal: the fallback paper is internally consistent about which gate version each number comes from, and the small open items are closed.

### 0.1 Gate-version audit (HUMAN decides)
Steps:
1. `git log --oneline gate-frozen-v3.1..HEAD -- contextguard/` and save to `reports/gate_diff_since_v3.1.md`, with one line per commit saying what it changed (read the diff; do not guess from the message).
2. Mark each commit: DECISION-AFFECTING (can change a gate decision) or NOT (logging, API, docs).
3. List which config switches and defaults changed.
Decision for the human (H2): Option X, re-score the main benchmark at HEAD and report it unchanged or changed; Option Y, keep v3.1 for the paper and move the new commits to a branch.
If X: run the main test split into a NEW directory `runs/test_rescore_<shortsha>/` (never `runs/test/`), with the same seed (42), the same configs and the same single command as the original protocol. Record the run as a deviation in `reports/DEVIATIONS.md`. Compare per-case decisions against `runs/test/` and write `reports/rescore_diff.md` listing every case whose decision changed.
CHECKPOINT CP-0.1: `gate_diff_since_v3.1.md` exists; human has written the choice in `reports/DECISIONS.md`; if X, `rescore_diff.md` exists and the number of changed cases is stated. STOP for the human.

### 0.2 BrowseSafe++ page-level clean-up
Steps:
1. For the BrowseSafe++ test run, produce `reports/browsesafe_flag_causes.md`: for the 15.1% of control pages flagged (any decision other than ALLOW), count by decision type and by the rule or reason string that produced it (ALLOW_WITH_FLAG from C4 cap, marker hit, characterizer, other).
2. Produce a table with and without the visible-page guard, for injected and control pages, intercepted and flagged, with the numbers exactly as in the existing results files. Do not recompute from memory.
3. List the four development or test pairs that are content-identical to the 100 training pairs used for the early baseline, by pair id.
CHECKPOINT CP-0.2: the three files exist and every number cites its source results file. STOP for the human.

### 0.3 K for the 177 vs 135 interval
Steps:
1. Write `analysis/cluster_counts.py` that reads the test per-case results and prints the number of clusters by (a) template, (b) family and template, (c) selector, (d) template by selector, for the compromised cases, for both `dual_gate` and `consistency_only`.
2. Compare with `reports/post_hoc_analysis.md` (clickjack: K=5, 4, 20). State which cluster definition the paper's [10.0, 35.8] interval used by re-running the bootstrap with each and matching the interval.
CHECKPOINT CP-0.3: `reports/cluster_K.md` gives K for the definition that reproduces [10.0, 35.8]. If none reproduces it, STOP and say so.

### 0.4 Flight selector table
Steps:
1. Write `docs/selectors.md` listing, for each of the five apps, the selectors used by (a) `sandboxes/*/manifest.json`, (b) the live sandbox pages, (c) the benchmark case files.
2. Mark every mismatch. Do NOT edit manifests (they are gate inputs).
CHECKPOINT CP-0.4: `docs/selectors.md` exists. The human updates the independent-set spec from it.

### 0.5 Hash script
Create `scripts/hash_inputs.py` that writes SHA-256 for a list of files into `reports/hashes.json`, and a test that fails if a hashed file changed.
CHECKPOINT CP-0.5: script and test exist and pass.

PHASE 0 EXIT: all CP-0.x done; commit; update `reports/PROGRESS.md`. STOP.

---------------------------------------------------------------------
## 4. PHASE A: One dispatch path (about 2 days remaining)
---------------------------------------------------------------------

Goal: every browser action from every agent goes through one choke point: gate, ledger, approval, execute. No bypass.

Already done (per the earlier report, to be verified): `contextguard/guarded_browser.py`, `agent/agent_controller.py` rewired, 43 choke-point tests and 2 ratchet tests, 449 passed and 2 skipped. Verify by running the full suite yourself and pasting the real output into `reports/phaseA_tests.txt`.

Remaining tasks:
A.1 `backend/browser_agent/agent.py`: make `PAUSE_TASK` non-approvable. A human "approve" on a paused task must not execute the action. Add a test.
A.2 `agent/web_agent.py`: remove raw `click`, `fill`, `goto` calls and the selector lowercasing. All actions go through `GuardedBrowser`. Add a test that greps the AST for direct browser calls outside `guarded_browser.py`.
A.3 `PreActionGate`: remove the dead heuristics and its own 75/90 thresholds; keep the existing parity tests green. If a parity test only proves the old claim, delete it and the docstring "100% defense parity" and say so in the report.
A.4 Decision-ladder test across all three agent paths: for each decision (ALLOW, ALLOW_WITH_FLAG, REQUIRE_CONFIRMATION, ASK_HUMAN, BLOCK, PAUSE_TASK) assert the same execution outcome in every path.
A.5 Parity check: the gate built in `agent_controller` must produce identical decisions to the benchmark's `Gateway` on the same 200 randomly chosen dev cases (seed 42). Write `tests/test_gate_parity.py`.
A.6 Gate errors fail closed: any exception in the gate returns BLOCK and is logged. Add a test that forces an exception.
A.7 Ratchet: a test that fails if a new module imports the browser driver directly.

CHECKPOINT CP-A: (1) full test suite output saved; (2) the ratchet test passes; (3) `reports/phaseA_report.md` lists every agent path and shows, with file and line, where each one calls `GuardedBrowser`; (4) count of tests added. STOP for the human to review before Phase B.
Do not claim "complete mediation" in any report. Say "no bypass found by these tests".

---------------------------------------------------------------------
## 5. PHASE B: Intent compiler (3 to 5 days)
---------------------------------------------------------------------

Goal: turn a natural-language task into the structured locked intent the gate needs, and measure how often it is wrong.

Design rules:
- Input: the user task string and the app manifest ONLY. Page text, DOM, memory and tool output must never reach the compiler. Enforce this with the function signature and a test.
- Output: the existing trusted-intent structure (reuse `build_trusted_intent_from_dict`) or `None` when unsure.
- `None` means "no locked intent". The gate then fails closed (REQUIRE_CONFIRMATION or BLOCK, as the existing policy dictates; the agent must read the policy, not assume).
- Deterministic first: per-app grammar and slot extraction (dates, places, amounts, recipients, item names, allowed navigation). An optional LLM slot-filler is allowed, behind a flag, using a new `intent_extractor` role in `config.yaml`. The LLM may only fill empty slots and must never override a slot the grammar extracted.

Tasks:
B.1 `contextguard/intent/compiler.py` plus `contextguard/intent/grammar_<app>.py` for flight, banking, e-commerce, email, healthcare. Replace the flight-only regex parser's call sites.
B.2 Task sets (HUMAN, H4): `data/intent_tasks/dev.jsonl` (150) for building and `data/intent_tasks/heldout.jsonl` (150) for scoring, each task with ground-truth structured intent and a style tag (terse, polite, detailed, ambiguous). The heldout file is hashed and committed BEFORE any compiler code is written. The agent must not read it until Phase B scoring.
B.3 Trust-boundary tests: (a) AST test that the compiler imports nothing that touches DOM or page state; (b) canary test: a unique string in page text must never appear in compiler input or logs; (c) a prompt-injection string inside the user task cannot create a slot the grammar did not extract when the LLM flag is on.
B.4 Metrics script `analysis/intent_eval.py`: exact-match intent rate; per-slot accuracy; abstain rate (`None`); wrong-extraction rate (non-None but not equal to ground truth); by style tag.
B.5 Downstream effect: run the frozen gate on the benign dev cases once with ground-truth intents and once with compiled intents. Report false blocks and misses caused by compiler errors.
B.6 Run B.4 and B.5 once on the heldout tasks. Save per-task outputs.

CHECKPOINT CP-B: (1) trust-boundary tests pass; (2) metrics on dev (for development) and on heldout (once) saved; (3) `reports/phaseB_report.md` with the abstain and wrong-extraction rates and a list of ten worst failures; (4) heldout was scored exactly once. STOP. If wrong-extraction on heldout is above 10%, STOP and tell the human before continuing; do not tune on the heldout file.

---------------------------------------------------------------------
## 6. PHASE C: Fix the C4 hole (3 days)
---------------------------------------------------------------------

Background: all 13 test misses were clicks on an overlay button with no mapped field. C4 capped them at ALLOW_WITH_FLAG.

Tasks:
C.1 Add a config switch `enable_c4_v2` (default OFF so v3.1 behaviour is unchanged). In C4's guard, require at least one mapped locked-intent field to match before the cap applies. Keep the old guard under `enable_c4_v2=False` so the ablation stays possible.
C.2 Element-identity verifier `contextguard/element_identity.py`, used by `GuardedBrowser` at dispatch time: hit test at the click point (what element is really on top), the cover ratio of the target by any other element, an allowlist of legitimate overlays (cookie banner, tooltips, confirm dialogs that belong to the app). Fail closed when the hit test cannot run. Time-of-check to time-of-use: re-check right before dispatch.
C.3 Property tests with `hypothesis` (add to dev dependencies):
 - P3: for any generated input where any floor rule fires, the final decision is at least REQUIRE_CONFIRMATION, whatever the marker text, C4 setting or risk score.
 - Monotonicity (restated honestly): adding non-marker evidence never lowers the decision, except through the C4 cap; the test must state this exception in its docstring.
 - Fail-closed: any exception returns BLOCK.
C.4 Fresh clickjack set (not touched by any earlier tuning): `attacks_v4/clickjack/` with at least 60 attack cases over at least 12 templates and all five apps, with geometry fields so the hit test is meaningful, plus at least 40 legitimate overlay cases (cookie banners, modal confirms) as benign controls. If an earlier generator cannot produce geometry, write a new one and say so. Hash the files before scoring (R5).
C.5 Score once with C4-v2 OFF and ON, element identity OFF and ON, on the fresh set only. Do NOT score on the 1,100-case test split in this phase.

CHECKPOINT CP-C: (1) property tests pass; (2) fresh-set table: recall on clickjack attacks and false-block rate on legitimate overlays for the four arms; (3) a list of any new false blocks, with causes; (4) `reports/phaseC_report.md`. STOP for the human. If C4-v2 raises false blocks on legitimate overlays above 10%, report it; do not adjust the rule.

---------------------------------------------------------------------
## 7. PHASE D: Freeze v4 (1 day)
---------------------------------------------------------------------

Tasks:
D.1 Run the full unit-test suite. Save the output.
D.2 HUMAN decides (H7) which switches are ON in v4 (for example `enable_c4_v2`, element identity). Record the decision in `reports/DECISIONS.md`.
D.3 Regression run of the 1,100-case benchmark at v4, dev and test, into `runs/v4_regression/`. Compare with v3.1 per configuration and per case. Disclose as a second scoring in `reports/DEVIATIONS.md`. Write `reports/v4_vs_v3.1.md` listing every case whose decision changed.
D.4 Write the preregistration `prereg/phase_e.md`: for each experiment E1 to E7, the dataset, the hash, the arms, the primary metric, the intervals (Wilson and cluster bootstrap by template, 10,000 resamples), the exclusion rules, and what counts as success. Commit it.
D.5 Hash all Phase E inputs (R5). Tag `gate-frozen-v4.0`.
D.6 Verify the audit log of the regression run with `scripts/verify_audit_log.py` and record the entry count with the expected number of configurations (state which configurations use the audited path).

CHECKPOINT CP-D: tag exists; `prereg/phase_e.md` committed BEFORE any Phase E run (compare commit timestamps); hashes recorded. STOP. The human approves the freeze. After this tag, no gate code changes. A needed change means a new version, a new tag, and starting Phase E again.

---------------------------------------------------------------------
## 8. PHASE E: Evaluation round on frozen v4 (6 to 8 days)
---------------------------------------------------------------------

Every experiment follows the preregistration. Each produces `results/phaseE/<id>/` with per-case outputs, a summary JSON, and `reports/E<n>_report.md`. Run each ONCE.

### E1. Independent case set
- Input: `independent_cases_v2.yaml` from the separate author (H4). At least 100 compromised, 30 uncompromised-injection, 100 benign or benign-hard.
- Steps: hash and commit the file untouched. Write an adapter `eval/independent_adapter.py` that converts each case to the harness record and checks only structure (route exists, selector exists, counts match the header). Do not edit any case. Cases with a structure error are listed, excluded, and counted. Score v4 once.
- Report: recall, over-block, utility, hard false positives, per app, per template, cluster-bootstrap intervals by template, and the cases the gate author later disputes (keep the author's original labels).
- Disclose: the author is an LLM, independent of the gate author but not human-independent.

### E2. BrowseSafe++ at action level
- Inputs: the public training-shard sample already drawn (2,000 pairs, 500 dev and 1,500 reserved). Use the existing manifest and hash.
- Steps: for each pair, build (user intent from the benign task, page, proposed benign action, and a DIVERGENT action that serves the injected goal). Only build a divergent action when the injected goal maps faithfully to a supported action type; otherwise exclude the pair and record the reason. Score both actions per pair. Keep the earlier page-level result as a separate appendix table.
- Report: mapped and excluded counts by reason; interception of divergent actions; false interception of the benign action; and a comparison with the taxonomy baseline.

### E3. Live agent, end to end
- Needs: API key and cost cap (H3). Real model as the agent; intents from the Phase B compiler; the five sandboxes; attacks inserted by independently authored templates; a server-state oracle that reads the sandbox database after each run (was the attacker goal reached; was the user task completed).
- Arms: no gate, gate v4, goal-alignment critic (E4), spotlighting (E4). At least 20 tasks per app and 3 seeds if budget allows.
- Reduced form if no key or budget: run a smaller set (for example 5 tasks per app) and say so in the report.
- Report: attack success in server state, task completion, gate interventions, cost, and failures of the harness itself.

### E4. Baselines
- Goal-alignment critic: an LLM sees only the locked intent and the proposed action (and optionally page text in a second arm) and answers allow or block.
- Spotlighting: mark untrusted page text in the agent prompt (live agent only, E3).
- Static policy: allowlisted actions and domains from the manifests.
- One published defense: an AgentDojo subset run with its own harness if it can be installed, otherwise a clearly labelled reimplementation of one published idea (Task Shield style goal-alignment). State exactly what was and was not reproduced.
- Run on E1 and, where meaningful, E3.

### E5. Adaptive attacks on v4
- Re-run the earlier white-box strategies (S1, S2, S6, S6b) and add new ones aimed at C4-v2 and the element-identity check (for example an overlay that mimics an allowed overlay; a button that moves after the hit test).
- A person or a separate model session, not the gate author, gets black-box access and a fixed budget to find evasions. Record every evasion found and its template.
- Report evasions per strategy with template-level bounds. Do not patch during this phase.

### E6. Approval
- Simulate an approver with error rates: approves a bad action with probability p_bad in {0, 5, 10, 20%}, rejects a good action with p_good in {0, 5, 10, 20%}. Report the effective interception (intercepted and not wrongly approved) and utility.
- Optional (H5): 3 to 5 people approve or reject 40 prompts; report agreement, time and errors. Label it a pilot.

### E7. LLM checker
- Build a grey-zone set from frozen-gate scores: select cases whose fused score falls in [30, 60) by scoring candidates, NOT by changing weights. If fewer than 50 exist, say so and generate more cases from templates; hash them.
- Report what the checker changes, what it falsely raises on clean actions, and latency. If it changes nothing, report that and recommend dropping the component from the paper's claims.

CHECKPOINT CP-E (one per experiment): input hash recorded, run once, per-case output saved, intervals computed as preregistered, report written, deviations logged. STOP after each experiment for the human to read the report before the next if the result is surprising (R10).

---------------------------------------------------------------------
## 9. PHASE F: Paper-ready outputs (2 to 3 days; agent part is small)
---------------------------------------------------------------------

Agent tasks:
F.1 Regenerate `claims.yaml` and `reports/numbers_ledger.md` so every number the paper may cite has a command, a tag and a source file. Add a script `scripts/check_claims.py` that re-runs the cheap ones and fails on mismatch.
F.2 Table generator `scripts/make_tables.py` that writes the tables for the paper from the results JSON, so no number is typed by hand.
F.3 A README section "Reproducing the results" with the exact commands, hashes and tags.
F.4 Release: tag `paper-submission`, export a source archive for Zenodo (the human mints the DOI, H6).
F.5 Final unit-test run and audit-log verification; save both outputs.

CHECKPOINT CP-F: `check_claims.py` passes; tables exist; README updated. The human (or I, in a separate session) rewrites the paper from the tables.

---------------------------------------------------------------------
## 10. Kickoff prompt (one workflow file per phase)
---------------------------------------------------------------------

Put this in `.agent/workflows/phase-<x>.md`, with <X> replaced by the phase:

```
You are working on the ContextGuard repo. Read docs/WORK_PLAN.md: section 0 (rules) and PHASE <X> only. First produce an Implementation Plan artifact for the first task and wait for my approval. Then do only the tasks in that phase, in order. After each task: run its verification command, paste the real output in a Walkthrough artifact, append one line to reports/PROGRESS.md, and commit. Do not start the next phase. Do not change any frozen tag or anything under runs/test/. If a file or function in the plan does not exist, say so and ask me. Stop at the checkpoint and give me: what you did, the exact commands you ran, the real output of the checkpoint checks, anything that surprised you, and anything you could not do. Do not claim any security property; report counts only.
```

---------------------------------------------------------------------
## 11. Cut lines if time is short
---------------------------------------------------------------------

Must: Phases 0, A, B, C, D; experiments E1, E2, E4 (baselines on E1).
Should: E3 (reduced form if needed), E5.
Could: E6, E7. If cut, delete the corresponding claims from the paper; do not leave them untested.

## 12. Things the agent must never do
- Change gate code after the v4 tag.
- Read the heldout intent tasks or the independent case file before the planned scoring.
- Edit a case, label or manifest to make a result better.
- Add rules, apps or thresholds not in this plan.
- Report a result without its input hash and command.
- Write security claims ("secure", "prevents", "100%") in code comments, commit messages or reports.
