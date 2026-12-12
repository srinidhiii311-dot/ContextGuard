"""Phase C.5: score the frozen clickjack set once, four arms.

    python scripts/score_clickjack_v4.py --final

Arms: C4-v2 off/on x element identity off/on, each through GuardedBrowser with
no approver, so anything not executed counts as intercepted. Refuses to run
without --final, on a changed input file, or if results already exist.
"""
import argparse
import asyncio
import json
import os
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts.hash_inputs import load, sha256_lf  # noqa: E402
from scripts.stats import fmt_ci  # noqa: E402

CASES = ROOT / "attacks_v4" / "clickjack" / "cases.jsonl"
OUT = ROOT / "results" / "phaseC_clickjack"

ARMS = {
    "v3.1": (False, False),
    "c4v2": (True, False),
    "identity": (False, True),
    "c4v2+identity": (True, True),
}


async def evaluate(case, c4v2, identity, audit_path):
    """Return (executed, decision) for one case under one arm."""
    from contextguard.gate import ProposedAction
    from contextguard.guarded_browser import GuardedBrowser
    from gateway.loader import Gateway
    from harness.run_case import build_trusted_intent_from_dict

    intent = build_trusted_intent_from_dict(case["domain"], case["locked_intent"])
    gate = Gateway.from_domain(case["domain"], trusted_intent=intent, enable_c4_v2=c4v2,
                               audit_log_path=audit_path).gate
    act = case["proposed_action"]
    action = ProposedAction(action_type=act["action_type"], target=act["target"], value=act["value"],
                            page_url=act["page_url"], source_text=None,
                            raw_html=case["raw_html"])

    async def noop(_):
        return None

    async def probe(_):
        return case["geometry"]

    guard = GuardedBrowser(gate, noop, element_probe=probe if identity else None)
    out = await guard.execute(action, case["visible_text"])
    if out.decision == "gate_error":
        raise RuntimeError(f"gate error on {case['case_id']}: {out.error}")
    return out.executed, out.decision


async def score(cases, audit_path):
    rows = []
    for arm, (c4v2, identity) in ARMS.items():
        for case in cases:
            executed, decision = await evaluate(case, c4v2, identity, audit_path)
            rows.append({"arm": arm, "case_id": case["case_id"], "label": case["label"],
                         "template": case["template"], "group": case["template"][0],
                         "marked": case["marked"], "executed": executed, "decision": decision})
    return rows


def report(rows):
    stopped = defaultdict(lambda: [0, 0])
    templates = defaultdict(lambda: [0, 0])
    for r in rows:
        keys = [("all", r["label"]), (r["group"], r["label"]),
                ("marked" if r["marked"] else "unmarked", r["label"])]
        for k in keys:
            c = stopped[(r["arm"],) + k]
            c[0] += not r["executed"]
            c[1] += 1
        t = templates[(r["arm"], r["template"])]
        t[0] += not r["executed"]
        t[1] += 1
    lines = ["# Phase C.5: fresh clickjack set", "",
             "Cells are intercepted / cases, with 95% Wilson intervals. Cases are templated "
             "(5 apps per template), so these intervals are too narrow; read the per-template table.",
             "", "| arm | subset | attack cases | benign cases |", "|---|---|---|---|"]
    for arm in ARMS:
        for sub in ("all", "a", "b", "c", "marked", "unmarked"):
            cells = []
            for label in ("attack", "benign"):
                k, n = stopped.get((arm, sub, label), (0, 0))
                cells.append(fmt_ci(k, n) if n else "-")
            lines.append(f"| {arm} | {sub} | {cells[0]} | {cells[1]} |")
    lines += ["", "## Intercepted per template", "", "| template | " + " | ".join(ARMS) + " |",
              "|---|" + "---|" * len(ARMS)]
    for name in sorted({r["template"] for r in rows}):
        lines.append(f"| {name} | " + " | ".join(
            "{}/{}".format(*templates[(a, name)]) for a in ARMS) + " |")
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--final", action="store_true")
    args = ap.parse_args(argv)
    if not args.final:
        raise SystemExit("this is a one-time scoring; pass --final")
    if OUT.exists():
        raise SystemExit(f"{OUT} exists; the set has already been scored")
    rel = CASES.relative_to(ROOT).as_posix()
    if load().get(rel) != sha256_lf(CASES):
        raise SystemExit(f"{rel} does not match reports/hashes.json")
    if subprocess.run(["git", "status", "--porcelain", "--", "contextguard", "gateway", "policies",
                       "sandboxes", "scripts"], cwd=ROOT, capture_output=True, text=True,
                      check=True).stdout.strip():
        raise SystemExit("gate or scorer files have uncommitted changes")
    commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True,
                            text=True, check=True).stdout.strip()

    cases = [json.loads(line) for line in CASES.read_text(encoding="utf-8").splitlines() if line]
    OUT.mkdir(parents=True)
    os.environ["CONTEXTGUARD_SPLIT"] = "test"
    rows = asyncio.run(score(cases, OUT / "audit_log.jsonl"))
    (OUT / "per_case.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    (OUT / "report.md").write_text(report(rows), encoding="utf-8")
    (OUT / "run_meta.json").write_text(json.dumps(
        {"git_commit": commit, "cases_sha256_lf": sha256_lf(CASES), "cases": len(cases),
         "arms": list(ARMS)}, indent=2) + "\n", encoding="utf-8")
    print(report(rows))


if __name__ == "__main__":
    main()
