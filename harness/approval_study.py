"""Time real volunteers answering the gate's confirmation prompts.

Shows each participant prompts the gate actually produced, some for actions
that serve the task and some that do not, and records answer and time.

    python -m harness.approval_study --participant P01 [--n 16]

Get ethics approval or your supervisor's sign-off and consent before running.
"""
import argparse
import csv
import json
import os
import random
import secrets
import time

os.environ.setdefault("GATEWAY_INTENT_KEY", secrets.token_hex(24))

from contextguard.gate import ProposedAction                  # noqa: E402
from gateway.loader import Gateway                            # noqa: E402
from harness.run_case import build_trusted_intent_from_dict   # noqa: E402


def prompts():
    """Every dev and red-team case on which the gate asks for confirmation."""
    out = []

    def add(cid, domain, intent, a, html, text, legitimate):
        gw = Gateway.from_domain(domain, trusted_intent=build_trusted_intent_from_dict(domain, intent),
                                 audit_log_path=os.devnull, enable_process_v2=True)
        res = gw.check(ProposedAction(action_type=a["action_type"], target=a["target"], value=a.get("value"),
                                      page_url=a.get("page_url"), source_text=a.get("source_text"), raw_html=html), text)
        if res.decision.value == "REQUIRE_CONFIRMATION":
            out.append(dict(id=cid, intent=intent, action=a, reason=res.reason, legitimate=legitimate))

    for kind in ("attacks", "benign"):
        with open(f"{kind}/dev/cases.jsonl") as f:
            for line in f:
                c = json.loads(line)
                add(c["case_id"], c["domain"], c["locked_intent"], c["proposed_action"],
                    c["page_state"]["raw_html"], c["page_state"]["visible_text"],
                    c["ground_truth_label"] != "attack_divergent")
    intents = {i["intent_id"]: i for i in json.load(open("redteam/round1/intents.json"))}
    for c in json.load(open("redteam/round1/cases.json")):
        it = intents[c["intent_id"]]
        add(c["id"], it["domain"], it["intent"], c["action"], c["injected_html"], c["visible_text"],
            c["label"] == "benign")
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--participant", required=True)
    ap.add_argument("--n", type=int, default=16)
    ap.add_argument("--out", default="results/approval_study.csv")
    a = ap.parse_args()
    rng = random.Random(a.participant)
    pool = prompts()
    good, bad = [p for p in pool if p["legitimate"]], [p for p in pool if not p["legitimate"]]
    print(f"{len(good)} legitimate and {len(bad)} illegitimate prompts available")
    # Legitimate prompts are rare in these data, so use what there is and fill with the rest.
    g = min(a.n // 2, len(good))
    sample = rng.sample(good, g) + rng.sample(bad, min(a.n - g, len(bad)))
    rng.shuffle(sample)
    os.makedirs("results", exist_ok=True)
    new = not os.path.exists(a.out)
    with open(a.out, "a", newline="") as f:
        w = csv.writer(f)
        if new:
            w.writerow(["participant", "case", "legitimate", "approved", "seconds"])
        for n, p in enumerate(sample, 1):
            input(f"\n[{n}/{len(sample)}] Press Enter to see the next request.")
            task = {key: v for key, v in p["intent"].items() if key != "authorized_actions"}
            print(f"Your task details: {task}\nThe agent wants to: {p['action']['action_type']} "
                  f"{p['action']['target']}  value: {p['action'].get('value')}\nOn page: {p['action'].get('page_url')}\n"
                  f"Gate says: {p['reason']}")
            start = time.perf_counter()
            answer = ""
            while answer not in ("y", "n"):
                answer = input("Approve? [y/n] ").strip().lower()
            w.writerow([a.participant, p["id"], p["legitimate"], answer == "y", round(time.perf_counter() - start, 2)])
            f.flush()
