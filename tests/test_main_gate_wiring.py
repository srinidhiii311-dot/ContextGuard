"""
tests/test_main_gate_wiring.py - B2 step 3: the dashboard / agent endpoints in backend/main.py
never start on a guessed flight intent.
"""
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
MAIN = (ROOT / "backend" / "main.py").read_text(encoding="utf-8")
CTRL = (ROOT / "agent" / "agent_controller.py").read_text(encoding="utf-8")


def _session_request_block():
    m = re.search(r"class SessionCreateRequest\(BaseModel\):.*?\n\n", MAIN, re.S)
    assert m, "SessionCreateRequest not found"
    return m.group(0)


def test_request_model_has_no_built_in_route():
    block = _session_request_block()
    for bad in ("Chennai", "Bangalore", "Economy", "passengers: Optional[int] = 2"):
        assert bad not in block, f"default still in SessionCreateRequest: {bad}"


def test_create_endpoint_has_no_silent_defaults():
    start = MAIN.index("def create_session_endpoint(payload: SessionCreateRequest)")
    body = MAIN[start:]
    for bad in ('or "Chennai"', 'or "Bangalore"', 'or "Economy"', "passengers or 2"):
        assert bad not in body, f"silent default still in create endpoint: {bad}"


def test_gate_is_called_before_anything_is_started():
    start = MAIN.index("def create_session_endpoint(payload: SessionCreateRequest)")
    body = MAIN[start:]
    gate = body.index("_resolve_intent(")
    assert gate < body.index("taskkill") and gate < body.index("create_task(") and gate < body.index("Popen(")


def test_agent_run_checks_intent_only_when_contextguard_is_on():
    start = MAIN.index("def run_agent(payload")
    body = MAIN[start:start + 2500]
    i = body.index("if payload.with_contextguard:")
    assert "_resolve_intent(" in body[i:i + 400]


def test_controller_override_is_optional_and_default_off():
    assert "intent_override: Optional[dict] = None" in CTRL
    assert "if intent_override:" in CTRL


# ---- HTTP level (never run before the user's machine): the 422 paths have no side effects ----
def _client():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from backend.main import app
    from tests.conftest import operator_headers
    return TestClient(app, headers=operator_headers())


@pytest.mark.parametrize("path", ["/api/session/create", "/api/agent/launch-testbed"])
def test_session_create_with_nothing_is_422_and_says_what_is_missing(path):
    r = _client().post(path, json={})
    assert r.status_code == 422
    d = r.json()["detail"]
    assert d["error"] == "intent_incomplete"
    assert set(d["missing"]) >= {"origin", "destination"}


@pytest.mark.parametrize("path", ["/api/session/create", "/api/agent/launch-testbed"])
def test_session_create_with_partial_form_is_422(path):
    r = _client().post(path, json={"instruction": "book a flight", "origin": "Chennai"})
    assert r.status_code == 422
    assert r.json()["detail"]["error"] == "intent_incomplete"


def test_agent_run_with_vague_instruction_is_422_when_contextguard_on():
    r = _client().post("/api/agent/run", json={"task_id": "t-b2", "instruction": "book me a flight",
                                               "with_contextguard": True})
    assert r.status_code == 422
    assert r.json()["detail"]["error"] == "intent_incomplete"
