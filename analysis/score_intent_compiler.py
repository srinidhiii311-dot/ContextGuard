"""
analysis/score_intent_compiler.py - score contextguard.intent_compiler on a task bank.

Usage (repo root):
    python -m analysis.score_intent_compiler --bank dev [--show-errors]

Numbers reported (overall and per domain):
  complete_exact      share of complete tasks compiled to exactly the gold intent
  complete_asked      share of complete tasks where the compiler asked instead (safe, but unhelpful)
  confidently_wrong   tasks where status was "ok" but the intent differs from gold,
                      or the task should have been asked about and was not.   <- the safety number
  ask_correct         share of underspecified/conflicting tasks correctly sent back to the user
"""
from __future__ import annotations

import argparse
import collections
import json
import sys

from analysis.intent_task_bank import build_tasks
from contextguard.intent_compiler import compile_task


def score(tasks):
    rows = []
    for t in tasks:
        r = compile_task(t["domain"], t["text"])
        kind = t["kind"]
        if kind == "complete":
            if r.ok and r.intent == t["gold_intent"]:
                res = "exact"
            elif r.ok:
                res = "confidently_wrong"
            else:
                res = "asked"
        else:
            if r.ok:
                res = "confidently_wrong"
            else:
                key = "gold_missing" if kind == "underspecified" else "gold_ambiguous"
                got = r.missing if kind == "underspecified" else r.ambiguous
                res = "ask_correct" if set(t[key]) <= set(got) else "asked_wrong_field"
        rows.append((t, r, res))
    return rows


def summarize(rows):
    def pct(a, b):
        return None if b == 0 else round(100.0 * a / b, 1)
    out = {}
    groups = {"ALL": rows}
    for t, r, res in rows:
        groups.setdefault(t["domain"], []).append((t, r, res))
    for name, rs in groups.items():
        comp = [x for x in rs if x[0]["kind"] == "complete"]
        askk = [x for x in rs if x[0]["kind"] != "complete"]
        out[name] = {
            "n": len(rs),
            "complete_n": len(comp),
            "complete_exact_pct": pct(sum(1 for x in comp if x[2] == "exact"), len(comp)),
            "complete_asked_pct": pct(sum(1 for x in comp if x[2] == "asked"), len(comp)),
            "ask_n": len(askk),
            "ask_correct_pct": pct(sum(1 for x in askk if x[2] == "ask_correct"), len(askk)),
            "confidently_wrong": sum(1 for x in rs if x[2] == "confidently_wrong"),
        }
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--bank", default="dev")
    ap.add_argument("--n", type=int, default=30, help="tasks per domain")
    ap.add_argument("--show-errors", action="store_true")
    a = ap.parse_args(argv)
    rows = score(build_tasks(a.bank, a.n))
    print(json.dumps(summarize(rows), indent=2))
    if a.show_errors:
        for t, r, res in rows:
            if res not in ("exact", "ask_correct"):
                print(f"\n[{res}] {t['id']} ({t['kind']})\n  text: {t['text']}\n  gold: {t['gold_intent'] or (t['gold_missing'], t['gold_ambiguous'])}"
                      f"\n  got : {r.status} {r.intent} missing={r.missing} ambiguous={r.ambiguous}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
