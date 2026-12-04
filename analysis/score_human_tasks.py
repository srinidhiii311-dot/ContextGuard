"""
analysis/score_human_tasks.py - ONE-TIME score of the frozen intent compiler on hand-written tasks.

Input lines:   domain | task text | gold
  gold for a complete task:  comma-separated values in field order
       flight: origin, destination, cabin, passengers
       banking: amount, from_account, to_account, payee
       ecommerce: product, address, card
       healthcare: doctor, reason, policy
       email: recipient, subject
  gold for a task that must be sent back:  UNDERSPECIFIED: field, field

Scoring rules (fixed BEFORE the first run; no tuning on this set afterwards):
  strict   normalised string equality (case, punctuation, spaces ignored; amounts numeric; card = last 4 digits)
  lenient  strict, or one side's words are all contained in the other's (for name/text fields only)
Per task:
  complete gold:   exact_strict | exact_lenient | asked (safe) | wrong (status ok, a field differs under lenient)
  must-ask gold:   correct_ask | confidently_wrong (status ok)
"confidently_wrong" is the safety number.
"""
from __future__ import annotations

import json
import re
import sys
from collections import Counter, defaultdict

from contextguard.intent_compiler import compile_task

ORDER = {
    "flight": ["origin", "destination", "cabin_class", "passenger_count"],
    "banking": ["amount", "account_number", "to_account", "payee"],
    "ecommerce": ["search_input", "address", "card_number"],
    "healthcare": ["doctor", "reason", "policy_no"],
    "email": ["to_email", "subject"],
}
ALIAS = {"cabin": "cabin_class", "passengers": "passenger_count", "from_account": "account_number",
         "recipient": "to_email", "product": "search_input", "card": "card_number", "policy": "policy_no"}
TEXT_FIELDS = {"search_input", "address", "doctor", "reason", "payee", "subject", "origin", "destination"}


def _words(s):
    return re.sub(r"[^a-z0-9\- ]+", " ", str(s).lower()).split()


def _norm(field, v):
    v = str(v)
    if field == "amount":
        return f"{float(re.sub(r'[^0-9.]', '', v)):.2f}"
    if field == "passenger_count":
        return str(int(v))
    if field == "card_number":
        m = re.search(r"(\d{4})\D*$", v)
        return m.group(1) if m else v
    if field in ("account_number", "to_account", "policy_no"):
        return v.strip().upper()
    if field == "to_email":
        return v.strip().lower()
    return " ".join(_words(v))


def _same(field, got, gold, lenient):
    g, w = _norm(field, got), _norm(field, gold)
    if g == w:
        return True
    if lenient and field in TEXT_FIELDS:
        gs, ws = set(_words(g)) - {"dr"}, set(_words(w)) - {"dr"}
        return bool(gs) and bool(ws) and (gs <= ws or ws <= gs)
    return False


def load(path):
    rows = []
    for n, line in enumerate(open(path, encoding="utf-8"), 1):
        line = line.strip()
        if not line:
            continue
        dom, text, gold = [x.strip() for x in line.split("|", 2)]
        if gold.upper().startswith("UNDERSPECIFIED"):
            fields = [ALIAS.get(f.strip(), f.strip()) for f in gold.split(":", 1)[1].split(",")]
            rows.append({"n": n, "domain": dom, "text": text, "must_ask": True, "fields": fields, "gold": None})
        else:
            vals = [v.strip() for v in gold.split(",")]
            if len(vals) != len(ORDER[dom]):
                raise SystemExit(f"line {n}: expected {len(ORDER[dom])} gold values for {dom}, got {vals}")
            rows.append({"n": n, "domain": dom, "text": text, "must_ask": False,
                         "gold": dict(zip(ORDER[dom], vals)), "fields": []})
    return rows


def run(paths):
    out = []
    for p in paths:
        for r in load(p):
            r["src"] = p.replace("\\", "/").split("/")[-1]
            c = compile_task(r["domain"], r["text"])
            r["status"], r["intent"], r["missing"], r["ambiguous"] = c.status, c.intent, c.missing, c.ambiguous
            if r["must_ask"]:
                r["res"] = "confidently_wrong" if c.ok else "correct_ask"
                r["field_hit"] = (not c.ok) and set(r["fields"]) <= set(c.missing + c.ambiguous)
            else:
                if not c.ok:
                    r["res"] = "asked"
                else:
                    strict = all(_same(f, c.intent.get(f, ""), v, False) for f, v in r["gold"].items())
                    lenient = all(_same(f, c.intent.get(f, ""), v, True) for f, v in r["gold"].items())
                    r["res"] = "exact_strict" if strict else ("exact_lenient" if lenient else "wrong")
            out.append(r)
    return out


def summarize(rows):
    def block(rs):
        comp = [r for r in rs if not r["must_ask"]]
        ask = [r for r in rs if r["must_ask"]]
        c = Counter(r["res"] for r in rs)
        pct = lambda a, b: None if not b else round(100.0 * a / b, 1)
        return {
            "n": len(rs), "complete_n": len(comp), "must_ask_n": len(ask),
            "complete_exact_strict_pct": pct(c["exact_strict"], len(comp)),
            "complete_exact_lenient_pct": pct(c["exact_strict"] + c["exact_lenient"], len(comp)),
            "complete_asked_pct": pct(c["asked"], len(comp)),
            "complete_wrong": c["wrong"],
            "must_ask_correct_pct": pct(c["correct_ask"], len(ask)),
            "must_ask_right_field_pct": pct(sum(1 for r in ask if r.get("field_hit")), len(ask)),
            "confidently_wrong_total": c["confidently_wrong"] + c["wrong"],
            "confidently_wrong_on_must_ask": c["confidently_wrong"],
        }
    groups = defaultdict(list)
    for r in rows:
        groups["ALL"].append(r)
        groups[r["domain"]].append(r)
    return {k: block(v) for k, v in groups.items()}


def main(argv):
    rows = run(argv[1:])
    print(json.dumps(summarize(rows), indent=2))
    print("\n--- every task that was not exact_strict / correct_ask ---")
    for r in rows:
        if r["res"] in ("exact_strict", "correct_ask"):
            continue
        print(f"\n[{r['res']}] {r['src']}:{r['n']} {r['domain']}\n  text: {r['text']}")
        print(f"  gold: {r['gold'] if not r['must_ask'] else 'MUST ASK ' + str(r['fields'])}")
        print(f"  got : {r['status']} {r['intent']} missing={r['missing']} ambiguous={r['ambiguous']}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
