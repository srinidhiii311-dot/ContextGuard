"""
tests/test_v1_intent_gate.py - B2 step 5: /v1/task/init never locks a guessed intent.
"""
import re
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
V1 = (ROOT / "backend" / "api" / "v1_pipeline.py").read_text(encoding="utf-8")
FULL = "Book an economy flight from Chennai to Delhi for 1 passenger"


def _client():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from backend.main import app
    return TestClient(app)


def _tid():
    return "b2-" + uuid.uuid4().hex[:10]


def test_request_model_has_no_built_in_cabin_or_count():
    m = re.search(r"class TaskInitRequest\(BaseModel\):.*?\n\n", V1, re.S)
    assert m
    block = m.group(0)
    assert 'Field("Economy"' not in block
    assert "Field(1," not in block


def test_init_and_rebuild_have_no_silent_defaults():
    assert 'or "Economy"' not in V1
    assert "passenger_count or 1" not in V1
    assert V1.count("resolve_flight_intent") >= 3          # import in init, import in rebuild, plus the names


def test_vague_instruction_is_422_and_says_what_is_missing():
    r = _client().post("/v1/task/init", json={"task_id": _tid(), "instruction": "book me a flight"})
    assert r.status_code == 422
    d = r.json()["detail"]
    assert d["error"] == "intent_incomplete"
    assert set(d["missing"]) >= {"origin", "destination"}


def test_form_origin_and_destination_alone_do_not_fill_in_cabin_and_count():
    r = _client().post("/v1/task/init", json={"task_id": _tid(), "instruction": "Book economy Chennai to Delhi",
                                              "origin": "Chennai", "destination": "Delhi"})
    assert r.status_code == 422
    assert "passenger_count" in r.json()["detail"]["missing"]


def test_form_that_disagrees_with_the_instruction_is_422():
    r = _client().post("/v1/task/init", json={"task_id": _tid(), "instruction": FULL,
                                              "origin": "Chennai", "destination": "Mumbai"})
    assert r.status_code == 422
    assert r.json()["detail"]["conflicts"] == ["destination"]


def test_complete_instruction_alone_locks_what_it_states():
    r = _client().post("/v1/task/init", json={"task_id": _tid(), "instruction": FULL})
    assert r.status_code == 201
    ti = r.json()["trusted_intent"]
    assert (ti["origin"], ti["destination"], ti["cabin_class"], ti["passenger_count"]) == ("Chennai", "Delhi", "Economy", 1)


def test_complete_form_locks_the_form_values_even_with_a_vague_instruction():
    r = _client().post("/v1/task/init", json={"task_id": _tid(), "instruction": "book it",
                                              "origin": "Chennai", "destination": "Delhi",
                                              "cabin_class": "Business", "passenger_count": 3})
    assert r.status_code == 201
    ti = r.json()["trusted_intent"]
    assert (ti["origin"], ti["destination"], ti["cabin_class"], ti["passenger_count"]) == ("Chennai", "Delhi", "Business", 3)
