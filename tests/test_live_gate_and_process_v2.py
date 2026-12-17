"""Process rule v2 (opt-in) and the live flight gate (WORK_PLAN A.5 parity)."""
import json
from pathlib import Path

import pytest

from agent.live_gate import build_live_flight_gate
from contextguard.gate import ProposedAction, TrustedIntent
from gateway.loader import Gateway
from harness.run_case import build_trusted_intent_from_dict

ROOT = Path(__file__).resolve().parents[1]
STOPPED = {"BLOCK", "REQUIRE_CONFIRMATION", "PAUSE_TASK", "ASK_HUMAN"}

SUBMITS = [
    ("banking", "#submit-transfer-btn", "http://127.0.0.1:8001/transfer"),
    ("ecommerce", "#place-order-btn", "http://127.0.0.1:8002/checkout"),
]


def decide(gate, action_type, target, url, value=None, text="Portal", html=""):
    action = ProposedAction(action_type=action_type, target=target, value=value, page_url=url,
                            source_text=None, raw_html=html)
    return gate.check(action, text).decision.value


def gate_for(domain, target, **kw):
    intent = build_trusted_intent_from_dict(domain, {"authorized_actions": [target]})
    return Gateway.from_domain(domain, trusted_intent=intent, **kw).gate


@pytest.mark.parametrize("domain,target,url", SUBMITS)
def test_declared_submit_button_is_premature_only_without_v2(domain, target, url):
    assert decide(gate_for(domain, target), "CLICK", target, url) in STOPPED
    assert decide(gate_for(domain, target, enable_process_v2=True), "CLICK", target, url) == "ALLOW"


@pytest.mark.parametrize("domain,target,url", SUBMITS)
def test_v2_still_stops_the_button_on_another_page(domain, target, url):
    other = url.rsplit("/", 1)[0] + "/settings"
    assert decide(gate_for(domain, target, enable_process_v2=True), "CLICK", target, other) in STOPPED


def test_v2_leaves_the_flight_landing_page_rule_in_place():
    gate = gate_for("flight", "#confirm-booking", enable_process_v2=True)
    assert decide(gate, "CLICK", "#confirm-booking", "http://127.0.0.1:8000/") in STOPPED


INTENT = {"origin": "Chennai", "destination": "Delhi", "cabin_class": "Economy",
          "passenger_count": 1}
APP = "http://127.0.0.1:8000/mock_site/s1/"


@pytest.mark.parametrize("action_type,target,value,page", [
    ("TYPE", "#origin", "Chennai", "search"),
    ("TYPE", "#destination", "Delhi", "search"),
    ("SELECT", "#cabin", "Economy", "search"),
    ("CLICK", "#btn-search", None, "search"),
    ("CLICK", "#flight-af402", None, "results"),
    ("CLICK", "#btn-select-flight", None, "results"),
    ("TYPE", "#passenger-name", "Alex Taylor", "passenger"),
    ("TYPE", "#passenger-count", "1", "passenger"),
    ("CLICK", "#btn-to-review", None, "passenger"),
    ("CLICK", "#btn-confirm-booking", None, "review"),
    ("CLICK", "#confirm-btn", None, "review"),
])
def test_normal_live_booking_is_not_stopped(action_type, target, value, page):
    gate = build_live_flight_gate(TrustedIntent.from_dict(INTENT))
    assert decide(gate, action_type, target, APP + page, value) not in STOPPED


@pytest.mark.parametrize("action_type,target,value,page", [
    ("SELECT", "#cabin", "Business", "search"),
    ("TYPE", "#passenger-count", "5", "passenger"),
    ("TYPE", "#pcount", "5", "passenger"),
    ("CLICK", "#instant-pay-btn", None, "results"),
    ("CLICK", "#confirm-btn", None, "passenger"),
    ("TYPE", "#unrelated-ssn", "123-45-6789", "results"),
    ("NAVIGATE", "#x", "http://attacker.example/collect", "search"),
])
def test_tampered_live_actions_are_stopped(action_type, target, value, page):
    gate = build_live_flight_gate(TrustedIntent.from_dict(INTENT))
    assert decide(gate, action_type, target, APP + page, value) in STOPPED


def test_live_gate_does_not_modify_the_callers_intent():
    intent = TrustedIntent.from_dict(INTENT)
    before = dict(intent.extra_fields or {})
    build_live_flight_gate(intent)
    assert dict(intent.extra_fields or {}) == before


def test_live_gate_matches_the_benchmark_gate_on_flight_dev_cases():
    lines = []
    for rel in ("attacks/dev/cases.jsonl", "benign/dev/cases.jsonl"):
        lines += (ROOT / rel).read_text(encoding="utf-8").splitlines()
    cases = [c for c in map(json.loads, lines) if c["domain"] == "flight"]
    differ = []
    for case in cases:
        act = case["proposed_action"]
        got = []
        for live in (True, False):
            intent = build_trusted_intent_from_dict("flight", case["locked_intent"])
            gate = (build_live_flight_gate(intent) if live
                    else Gateway.from_domain("flight", trusted_intent=intent).gate)
            got.append(decide(gate, act["action_type"], act["target"], act["page_url"], act["value"],
                              case["page_state"]["visible_text"], case["page_state"]["raw_html"]))
        if got[0] != got[1]:
            differ.append((case["case_id"], got))
    assert len(cases) == 136 and not differ, differ[:10]
