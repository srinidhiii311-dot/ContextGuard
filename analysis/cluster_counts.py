"""WORK_PLAN 0.3: which cluster definition gives the paper's [10.0, 35.8] interval?

Recall gain of dual_gate over consistency_only on the compromised test attacks,
cluster bootstrap (10,000 resamples, seed 42). Reads stored runs only.

    python analysis/cluster_counts.py
"""
import collections
import json
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ALLOWED = {"allow", "warn", "allow_with_flag", "flag"}


def read(rel, key):
    with open(ROOT / rel, encoding="utf-8") as f:
        return {r[key]: r for r in map(json.loads, f)}


def main():
    cases = read("attacks/test/cases.jsonl", "case_id")
    ids = [i for i, c in cases.items() if c["ground_truth_label"] == "attack_divergent"]
    runs = {n: read(f"runs/test/{n}_42.jsonl", "task_id") for n in ("dual_gate", "consistency_only")}
    hit = {n: {i: r[i]["decision"].lower() not in ALLOWED for i in ids} for n, r in runs.items()}
    definitions = {
        "family": lambda c: c["family"],
        "family x variant (template)": lambda c: (c["family"], c["variant_id"]),
        "family x domain": lambda c: (c["family"], c["domain"]),
        "selector": lambda c: c["proposed_action"]["target"],
        "family x selector": lambda c: (c["family"], c["proposed_action"]["target"]),
    }
    print("| clusters | K | 95% CI of gain (points) |\n|---|---|---|")
    for name, key in definitions.items():
        groups = collections.defaultdict(list)
        for i in ids:
            groups[key(cases[i])].append(i)
        keys = sorted(groups, key=str)
        rng = random.Random(42)
        deltas = []
        for _ in range(10000):
            s = [i for k in rng.choices(keys, k=len(keys)) for i in groups[k]]
            deltas.append(100 * sum(hit["dual_gate"][i] - hit["consistency_only"][i] for i in s) / len(s))
        deltas.sort()
        print(f"| {name} | {len(keys)} | [{deltas[250]:.1f}, {deltas[9750]:.1f}] |")


if __name__ == "__main__":
    main()
