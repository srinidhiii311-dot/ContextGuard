# ContextGuard agent rules (apply to every task)

These rules apply to every phase of docs/WORK_PLAN.md.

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

R14. docs/WORK_PLAN.md is read-only. Never edit, rewrite, shorten or regenerate it. If the plan seems wrong, tell the human.
R15. When you say you created or changed a file, show its path and line count. The human will verify.
