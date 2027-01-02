# ContextGuard

A research prototype that checks every action a web agent proposes, before the browser runs it, against the
user's locked intent. The answer is allow, allow with a flag, ask a human, block, or pause the task.

A page's text, hidden elements and links are controlled by whoever wrote the page. ContextGuard does not try to
make the agent immune to them. It checks what the agent is about to *do*.

```
user task -> locked intent -> agent proposes an action -> ContextGuardGate.check -> GuardedBrowser -> audit log
```

All three agents (`agent/agent_controller.py`, `agent/web_agent.py`, `backend/browser_agent/agent.py`) build the
gate the same way, through `agent/live_gate.py`.

## Quick start

**Python 3.12 is required.** The pinned packages do not install on 3.13.

```bash
python3.12 -m venv venv
source venv/bin/activate                 # Windows: venv\Scripts\activate
pip install -r requirements.txt
playwright install chromium

# secrets: any long random strings; the app does not read a .env file by itself
export JWT_SECRET="$(python -c 'import secrets;print(secrets.token_hex(24))')"
export AUDIT_HMAC_SECRET="$(python -c 'import secrets;print(secrets.token_hex(24))')"
export GATE_API_SECRET="$(python -c 'import secrets;print(secrets.token_hex(24))')"

# one account to operate and approve (you are asked for a password)
python -m contextguard.approvals_cli create-user operator approver

python launcher.py                       # --headless, --api-only, --no-browser-open
```

On Windows PowerShell, set each secret with `$env:JWT_SECRET="..."`.

Open http://127.0.0.1:8000. `/portal` starts runs, `/dashboard` holds pending approvals, `/docs` lists the API.
For Docker, copy `.env.example` to `.env`, fill it in, and run `docker compose up -d`.

## Who needs to log in

Accounts have one of the roles `viewer` < `analyst` < `approver` < `admin`. The web pages ask for the username
and password the first time they need them.

| Action | Needs |
|---|---|
| Start agent runs and tasks; read run records, logs and audit pages | `analyst` |
| Approve, deny, confirm or stop; inject or clear attacks; accept page baselines; retrain | `approver` |
| The mock booking, banking and other sandbox pages and their APIs (the sites the agent browses) | none |
| The live-update websocket | none |

`testbed_runner.py` sends the token in `CG_OPERATOR_TOKEN`. The `/v1` gate API uses its own `GATE_API_SECRET`.
This is a local demo: do not expose it to a network you do not trust.

## Results

These are the paper's figures, produced at commit `7bd4291`. Later commits do not change any decision of
`dual_gate` or `consistency_only` on the 420-case test split.

| Set (%) | Recall | Precision | F1 | False-positive rate | Accuracy |
|---|---|---|---|---|---|
| Frozen test split, 420 templated cases | 93.2 | 100 | 96.5 | 0 | 96.9 |
| AI-written red team, 90 cases | 55.0 | 91.7 | 68.8 | 10.0 | 66.7 |
| Later AI-written set, 100 cases | 58.3 | 66.0 | 61.9 | 45.0 | 57.0 |
| BrowseSafe++ | 7.0 | 88.6 | 13.0 | 0.9 | 53.1 |

Performance is much weaker on cases that do not follow the project's own templates. The gate does not read page
content to detect injection; it only checks the action.

After the paper, value matching was loosened for spellings that mean the same thing. On a further unseen set
(`redteam/round3`, 100 cases, scored once) attacks stopped stayed at 41/60 and benign actions stopped went from
7/40 to 5/40. That difference is two cases and the confidence intervals overlap.

## Optional checks, all off by default

- **LLM checker** (`contextguard/llm_checker.py`, `LLM_PROVIDER`): no measured benefit in our runs.
- **Element identity probe** (`element_identity=True`): available in `agent/web_agent.py` only.
- The experimental hardening layer and content detector live on separate branches. They are not part of this
  code: one stopped too many benign actions, the other did not meet its pass criteria.

## Tests

```bash
export JWT_SECRET="test-secret-at-least-16" AUDIT_HMAC_SECRET="test-secret-at-least-16"
pytest -m "not (llm or live_llm or browser)"
```

Browser tests need the Chromium that matches the installed Playwright. LLM tests need Ollama.

Score a case set, or rerun the test split (the second command overwrites the files under `runs/test`):

```bash
python -m harness.redteam_score redteam/round3
python -m harness.run_experiment --split test --final --configs dual_gate consistency_only --seeds 42
```

## Layout

| Path | What it holds |
|---|---|
| `contextguard/` | Gate, consistency checks, intent compiler, policy, approvals, audit log |
| `agent/`, `backend/browser_agent/` | Browser agents that call the gate |
| `backend/` | FastAPI app, mock booking site, database, `/v1` gate API |
| `gateway/`, `policies/`, `sandboxes/` | Per-domain rules and test sites |
| `harness/`, `analysis/`, `scripts/` | Dataset building, experiments, statistics |
| `redteam/`, `results/`, `runs/` | Case sets and saved evaluation records |
| `tests/` | Unit, property, API and browser tests |

## License

MIT. Copyright (c) 2026 Srinidhi R. See [LICENSE](LICENSE).
