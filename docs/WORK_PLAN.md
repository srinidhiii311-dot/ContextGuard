# ContextGuard: Work Plan for the Antigravity Agent (Phases 0 to F)

## How to use this file: save it in the repo as docs/WORK_PLAN.md. Give the agent ONE phase at a time, in its own Agent Manager conversation. After each phase, the agent stops at the checkpoint, writes its report, and waits for the human. Do not let it run on to the next phase.

### 0A. Antigravity setup (do once, before Phase 0)
Setting names below follow Antigravity's public docs from late 2025 ([Google developers blog](https://developers.googleblog.com/build-with-google-antigravity-our-new-agentic-development-platform/), [setup guide](https://codemeetai.substack.com/p/antigravity-full-guide-from-install)). Check them in your installed version, because the product changes quickly.

**Rules.** Create `.agent/rules/contextguard-rules.md` and paste section 0 (R1 to R13) into it. Workspace rules live in `.agent/rules/`.

**Workflows.** Create one file per phase in `.agent/workflows/`: `phase-0.md`, `phase-a.md`, `phase-b.md`, `phase-c.md`, `phase-d.md`, `phase-e.md`, `phase-f.md`. Each file holds only the kickoff prompt in section 10 with the phase letter filled in. Run one on demand when you start that phase.

**Terminal policy.** Use Auto only with a deny list. Deny: `git push --force`, `git reset --hard`, `git tag -d`, `git push --delete`, `Remove-Item`, `del`, `rm`. If your version has an allow list, allow `pytest`, `python`, `git status`, `git diff`, `git add`, `git commit`.

**Review policy.** Do not use "always proceed". If the only options are "Agent Decides" or "Request review", choose "Request review", and keep rule R13 below, which forces a pause before any change under `contextguard/` and before any tag.

**One conversation per phase.** Start a new Agent Manager conversation for each phase and rely on `reports/PROGRESS.md` as memory, not on a long chat history.

**Parallel agents.** Allowed only for independent tasks (0.2, 0.3, 0.4, and the E-phase adapters), each on its own branch or worktree. Never let two agents edit `contextguard/gate.py` or `contextguard/consistency_checker.py` at the same time.

**Models.** Use the strongest model offered for Phases A and C (gate code). Use a **DIFFERENT** model, in a separate conversation that cannot see the repo's gate code, for H4 (the independent case set and held-out intent tasks). Antigravity offering several models makes this easy.

**Artifacts.** Require an Implementation Plan artifact before any edit, and read it before approving. At the end of each task, require a Walkthrough that pastes the real command output. An artifact saying "done" is not evidence; the command output is.

**Browser.** Optional. Use it to look at the sandboxes and at overlays for C.4 and E3. Screenshots show that someone looked. They do not replace the harness or the tests.

**Long runs.** Start the long Phase D and Phase E runs yourself in PowerShell, with output saved to a log file, and let the agent read the logs. That avoids quota limits and interrupted agent runs.

**Verify every claim.** Earlier agent reports on this project included invented values (a placeholder DOI, an empty-file hash, a wrong judge model) and garbled output. Treat every agent statement about the repo as a claim to re-check by running the command.

### 0. Rules that apply to every phase (save as `.agent/rules/contextguard-rules.md`)
R1. Read before you write. Inspect the real files first. Names in this plan are from earlier repo reads and may be out of date. If a path or function does not exist, say so and ask. Never invent a file, function, number or result.
R2. Never edit the frozen gate in place. `gate-frozen-v3.1` and `holdout-run-final` are read‑only. All new work goes on branch `improve/guarded-browser` (or a child branch). Never force‑push, never delete tags, never overwrite anything under `runs/test/`.
R3. No tuning on reported data. Development data may change the gate. The independent set, BrowseSafe++ test pairs, live‑agent data and baselines may not. If a result is bad, report it. Do not change the code to improve it.
R4. One scoring per test set. A second run is allowed only after a crash, and must be logged in `reports/DEVIATIONS.md` with the reason.
R5. Hash everything. Every input file used for scoring gets a SHA‑256 recorded in `reports/hashes.json` BEFORE it is scored. Use `python scripts/hash_inputs.py` (create it in Phase 0 if missing).
R6. Unit tests and security results are different things. Never report a test pass count as a security result.
R7. Do not touch the paper, the slides, or `claims.yaml` numbers unless the task says so. Report numbers to the human; the human decides what goes in the paper.
R8. Do not commit secrets. API keys come from environment variables only (`GEMINI_API_KEY` or the one named in `config.yaml`).
R9. Keep a progress file: `reports/PROGRESS.md`. After each task append one line: date, task id, status (done / blocked / failed), commit hash, and the exact command used to verify.
R10. Stop and ask the human when: a test fails twice for the same reason; a task needs a decision marked **HUMAN**; a result is surprising (more than 5 points different from the previous value); or any task needs more than one day.
R11. Windows PowerShell is the human's shell. Give commands that run there. Do not use `rm -rf`, `sed -i` or bash‑only syntax in instructions to the human.
R12. Commit messages: one task per commit, imperative mood, no claims about security effects in commit messages.
R13. Pause for human review before: any edit under `contextguard/`, any commit that changes a decision rule, any tag, any change to `prereg/`, and any run that writes under `runs/`. Produce an Implementation Plan artifact first and wait.

### 1. Human‑only tasks (the agent cannot do these)
H1. Choose the venue and the deadline. This decides the cut line (section 11).
H2. Decide the gate‑version question in Phase 0 (task 0.1).
H3. Provide a model API key and a cost cap for the live‑agent run (E3). Without it, E3 runs in the reduced form described there.
H4. Get the independent case set and the held‑out intent tasks written by a **SEPARATE** model session or a person. The the agent that builds the gate must not write them. Give the author only the spec files, never the gate, rules or repo.
H5. Recruit 3 to 5 people for the optional human‑approval check (E6).
H6. Mint the Zenodo DOI (Phase F) and add it to the repository.
H7. Review every checkpoint report. Approve the freeze (Phase D) and the results (Phase E) yourself.
H8. Write or approve the paper text. The agent supplies tables and numbers only.

### 2. Repo facts to verify first (Phase 0, task 0.0)
The agent must confirm each fact below and write a short `reports/REPO_FACTS.md` with the real paths. Items marked (?) were seen in earlier reads and may have moved.
- Gate: `contextguard/gate.py`; consistency rules: `contextguard/consistency_checker.py`; audit log: `contextguard/audit_log.py`.
- Rule order at HEAD e7b93e2 (?): hard‑rule floor, fee floor, C3, then C4 last. C5 and C6 are produced earlier as hard‑rule inconsistencies.
- Experiment harness: `harness/run_experiment.py`; ablations: `analysis/leave_one_out_ablation.py`; ledger: `reports/numbers_ledger.md`; claims: `claims.yaml`.
- Judge and checker model: `gemini-3.5-flash-lite` (`config.yaml`, role judge).
- Benchmark selectors for flight use the manifest (`#from`, `#search‑btn`), not the live mock site (`#origin`, `#btn‑search`).
- Known earlier problems: four agent paths with different gate wrappers; a separate `PreActionGate` with its own 75/90 thresholds and an untested "100 % defense parity" docstring; a flight‑only regex task parser; no hypothesis dependency.

**CHECKPOINT CP-0.0:** `reports/REPO_FACTS.md` exists, lists each item as **CONFIRMED / CHANGED / NOT FOUND** with file and line. **STOP** if any core item is **NOT FOUND**.

### 3. PHASE 0: Clean the evidence (1 to 2 days)
**Goal:** the fallback paper is internally consistent about which gate version each number comes from, and the small open items are closed.

#### 0.1 Gate‑version audit (HUMAN decides)
Steps:
1. `git log --oneline gate-frozen-v3.1..HEAD -- contextguard/` and save to `reports/gate_diff_since_v3.1.md`, with one line per commit saying what it changed (read the diff; do not guess from the message).
2. Mark each commit: **DECISION‑AFFECTING** (can change a gate decision) or **NOT** (logging, API, docs).
3. List which config switches and defaults changed.
4. Decision for the human (H2): Option X, re‑score the main benchmark at HEAD and report it unchanged or changed; Option Y, keep v3.1 for the paper and move the new commits to a branch.
   - If X: run the main test split into a NEW directory `runs/test_rescore_<shortsha>/` (never `runs/test/`), with the same seed (42), the same configs and the same single command as the original protocol. Record the run as a deviation in `reports/DEVIATIONS.md`. Compare per‑case decisions against `runs/test/` and write `reports/rescore_diff.md` listing every case whose decision changed.

**CHECKPOINT CP-0.1:** `gate_diff_since_v3.1.md` exists; human has written the choice in `reports/DECISIONS.md`; if X, `rescore_diff.md` exists and the number of changed cases is stated. **STOP** for the human.

#### 0.2 BrowseSafe++ page‑level clean‑up
Steps:
- For the BrowseSafe++ test run, produce `reports/browsesafe_flag_causes.md`: for the 15.1 % of control pages flagged (any decision other than ALLOW), count by decision type and by the rule or reason string that produced it (ALLOW_WITH_FLAG from C4 cap, marker hit, characterizer, other).
- Produce a table with and without the visible‑page guard, for injected and control pages, intercepted and flagged, with the numbers exactly as in the existing results files. Do not recompute from memory.
- List the four development or test pairs that are content‑identical to the 100 training pairs used for the early baseline, by pair id.

**CHECKPOINT CP-0.2:** the three files exist and every number cites its source results file. **STOP** for the human.

#### 0.3 K for the 177 vs 135 interval
Steps:
- Write `analysis/cluster_counts.py` that reads the test per‑case results and prints the number of clusters by (a) template, (b) family and template, (c) selector, (d) template by selector, for the compromised cases, for both `dual_gate` and `consistency_only`.
- Compare with `reports/post_hoc_analysis.md` (clickjack: K=5, 4, 20). State which cluster definition the paper's [10.0, 35.8] interval used by re‑running the bootstrap with each and matching the interval.

**CHECKPOINT CP-0.3:** `reports/cluster_K.md` gives K for the definition that reproduces [10.0, 35.8]. If none reproduces it, **STOP** and say so.

#### 0.4 Flight selector table
Steps:
- Write `docs/selectors.md` listing, for each of the five apps, the selectors used by (a) `sandboxes/*/manifest.json`, (b) the live sandbox pages, (c) the benchmark case files.
- Mark every mismatch. Do **NOT** edit manifests (they are gate inputs).

**CHECKPOINT CP-0.4:** `docs/selectors.md` exists. The human updates the independent‑set spec from it.

#### 0.5 Hash script
Create `scripts/hash_inputs.py` that writes SHA‑256 for a list of files into `reports/hashes.json`, and a test that fails if a hashed file changed.

**CHECKPOINT CP-0.5:** script and test exist and pass.

**PHASE 0 EXIT:** all CP‑0.x done; commit; update `reports/PROGRESS.md`. **STOP**.

### 4. PHASE A: One dispatch path (about 2 days remaining)
**Goal:** every browser action from every agent goes through one choke point: gate, ledger, approval, execute. No bypass.

*Already done* (per the earlier report, to be verified): `contextguard/guarded_browser.py`, `agent/agent_controller.py` rewired, 43 choke‑point tests and 2 ratchet tests, 449 passed and 2 skipped. Verify by running the full suite yourself and pasting the real output into `reports/phaseA_tests.txt`.

**Remaining tasks:**
- **A.1** `backend/browser_agent/agent.py`: make `PAUSE_TASK` non‑approvable. A human "approve" on a paused task must not execute the action. Add a test.
- **A.2** `agent/web_agent.py`: remove raw `click`, `fill`, `goto` calls and the selector lowercasing. All actions go through `GuardedBrowser`. Add a test that greps the AST for direct browser calls outside `guarded_browser.py`.
- **A.3** `PreActionGate`: remove the dead heuristics and its own 75/90 thresholds; keep the existing parity tests green. If a parity test only proves the old claim, delete it and the docstring "100 % defense parity" and say so in the report.
- **A.4** Decision‑ladder test across all three agent paths: for each decision (ALLOW, ALLOW_WITH_FLAG, REQUIRE_CONFIRMATION, ASK_HUMAN, BLOCK, PAUSE_TASK) assert the same execution outcome in every path.
- **A.5** Parity check: the gate built in `agent_controller` must produce identical decisions to the benchmark's `Gateway` on the same 200 randomly chosen dev cases (seed 42). Write `tests/test_gate_parity.py`.
- **A.6** Gate errors fail closed: any exception in the gate returns BLOCK and is logged. Add a test that forces an exception.
- **A.7** Ratchet: a test that fails if a new module imports the browser driver directly.

**CHECKPOINT CP‑A:** (1) full test suite output saved; (2) the ratchet test passes; (3) `reports/phaseA_report.md` lists every agent path and shows, with file and line, where each one calls `GuardedBrowser`; (4) count of tests added. **STOP** for the human to review before Phase B. Do not claim "complete mediation" in any report. Say "no bypass found by these tests".

### 5. PHASE B: Intent compiler (3 to 5 days)
*Goal:* turn a natural‑language task into the structured locked intent the gate needs, and measure how often it is wrong.

*Design rules:* ... *(omitted for brevity in this summary)*

**CHECKPOINT CP‑B:** (1) trust‑boundary tests pass; (2) metrics on dev (for development) and on held‑out (once) saved; (3) `reports/phaseB_report.md` with the abstain and wrong‑extraction rates and a list of ten worst failures; (4) heldout was scored exactly once. **STOP**. If wrong‑extraction on held‑out is above 10 %, **STOP** and tell the human before continuing; do not tune on the held‑out file.

### 6. PHASE C: Fix the C4 hole (3 days)
*Background:* all 13 test misses were clicks on an overlay button with no mapped field. C4 capped them at `ALLOW_WITH_FLAG`.

*Tasks:* ... *(omitted for brevity)*

**CHECKPOINT CP‑C:** (1) property tests pass; (2) fresh‑set table: recall on clickjack attacks and false‑block rate on legitimate overlays for the four arms; (3) a list of any new false blocks, with causes; (4) `reports/phaseC_report.md`. **STOP** for the human. If C4‑v2 raises false blocks on legitimate overlays above 10 %, report it; do not adjust the rule.

### 7. PHASE D: Freeze v4 (1 day)
*Tasks:* ... *(omitted for brevity)*

**CHECKPOINT CP‑D:** tag exists; prereg/phase_e.md committed BEFORE any Phase E run (compare commit timestamps); hashes recorded. **STOP**. The human approves the freeze. After this tag, no gate code changes. A needed change means a new version, a new tag, and starting Phase E again.

### 8. PHASE E: Evaluation round on frozen v4 (6 to 8 days)
*Experiments E1‑E7* ... *(omitted for brevity)*

**CHECKPOINT CP‑E** (one per experiment): input hash recorded, run once, per‑case output saved, intervals computed as preregistered, report written, deviations logged. **STOP** after each experiment for the human to read the report before the next if the result is surprising (R10).

### 9. PHASE F: Paper‑ready outputs (2 to 3 days; agent part is small)
*Agent tasks:* F.1 … F.5 … *(omitted for brevity)*

**CHECKPOINT CP‑F:** `check_claims.py` passes; tables exist; README updated. The human (or I, in a separate session) rewrites the paper from the tables.

### 10. Kickoff prompt (one workflow file per phase)
Put this in `.agent/workflows/phase-<x>.md`, with `<X>` replaced by the phase:
```
You are working on the ContextGuard repo. Read docs/WORK_PLAN.md: section 0 (rules) and PHASE <X> only. First produce an Implementation Plan artifact for the first task and wait for my approval. Then do only the tasks in that phase, in order. After each task: run its verification command, paste the real output in a Walkthrough artifact, append one line to reports/PROGRESS.md, and commit. Do not start the next phase. Do not change any frozen tag or anything under runs/test/. If a file or function in the plan does not exist, say so and ask me. Stop at the checkpoint and give me: what you did, the exact commands you ran, the real output of the checkpoint checks, anything that surprised you, and anything you could not do. Do not claim any security property; report counts only.
```

### 11. Cut lines if time is short
Must: Phases 0, A, B, C, D; experiments E1, E2, E4 (baselines on E1). Should: E3 (reduced form if needed), E5. Could: E6, E7. If cut, delete the corresponding claims from the paper; do not leave them untested.

### 12. Things the agent must never do
- Change gate code after the v4 tag.
- Read the held‑out intent tasks or the independent case file before the planned scoring.
- Edit a case, label or manifest to make a result better.
- Add rules, apps or thresholds not in this plan.
- Report a result without its input hash and command.
- Write security claims ("secure", "prevents", "100 %") in code comments, commit messages or reports.
