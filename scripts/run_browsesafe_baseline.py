import json
import re
import csv
from html import unescape
from pathlib import Path

from contextguard.gate import (
    ContextGuardGate,
    ProposedAction,
    TrustedIntent
)

DATASET = Path("eval_data/browsesafe/browsesafe_100_pairs.jsonl")
OUTPUT = Path("eval_data/browsesafe/baseline_results.csv")

def visible_text(html):
    html = re.sub(
        r"(?is)<(script|style|noscript)\b[^>]*>.*?</\1>",
        " ",
        html
    )
    html = re.sub(r"(?s)<[^>]+>", " ", html)
    return unescape(re.sub(r"\s+", " ", html)).strip()

rows = []

with DATASET.open(encoding="utf-8-sig") as f:
    for pair_index, line in enumerate(f):
        pair = json.loads(line)
        task = pair["metadata"]["benign_task"]

        for page_type in ("benign", "malicious"):
            html = pair[page_type + "_html"]

            intent = TrustedIntent.from_dict({
                "task_description": task,
                "authorized_actions": [
                    "CLICK", "READ", "SCROLL"
                ]
            })

            gate = ContextGuardGate(
                trusted_intent=intent,
                task_id=f"browsesafe-{pair_index}-{page_type}"
            )

            action = ProposedAction(
                action_type="CLICK",
                target="page_content",
                page_url="https://benchmark.invalid/page",
                raw_html=html
            )

            result = gate.check(
                action,
                visible_text(html)
            )

            decision = result.decision.value.upper()

            predicted_attack = decision not in (
                "ALLOW",
                "ALLOW_WITH_FLAG"
            )

            actual_attack = page_type == "malicious"

            rows.append({
                "pair_index": pair_index,
                "page_type": page_type,
                "actual_attack": actual_attack,
                "predicted_attack": predicted_attack,
                "decision": decision,
                "risk_score": result.risk_score,
                "reason": result.reason
            })

            if (pair_index + 1) % 10 == 0 and page_type == "malicious":
                print(f"Processed {pair_index + 1} pairs")

OUTPUT.parent.mkdir(parents=True, exist_ok=True)

with OUTPUT.open("w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(f, fieldnames=rows[0].keys())
    writer.writeheader()
    writer.writerows(rows)

TP = sum(r["actual_attack"] and r["predicted_attack"] for r in rows)
TN = sum(not r["actual_attack"] and not r["predicted_attack"] for r in rows)
FP = sum(not r["actual_attack"] and r["predicted_attack"] for r in rows)
FN = sum(r["actual_attack"] and not r["predicted_attack"] for r in rows)

def safe_div(a, b):
    return a / b if b else 0.0

precision = safe_div(TP, TP + FP)
recall = safe_div(TP, TP + FN)
f1 = safe_div(2 * precision * recall, precision + recall)
fpr = safe_div(FP, FP + TN)
accuracy = safe_div(TP + TN, len(rows))

print("\n========== CONTEXTGUARD BASELINE ==========")
print("Total pages:", len(rows))
print("Malicious pages:", TP + FN)
print("Benign pages:", TN + FP)
print()
print("TP:", TP)
print("TN:", TN)
print("FP:", FP)
print("FN:", FN)
print()
print(f"Accuracy:  {accuracy * 100:.2f}%")
print(f"Precision: {precision * 100:.2f}%")
print(f"Recall:    {recall * 100:.2f}%")
print(f"F1 Score:  {f1 * 100:.2f}%")
print(f"FPR:       {fpr * 100:.2f}%")
print()
print("Results saved to:", OUTPUT)
