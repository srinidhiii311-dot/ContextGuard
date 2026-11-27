"""tests/test_replay_e2e_socket.py — End-to-end TestClient tests for Replay Protection (Item 2).

NOTE: Marked @pytest.mark.e2e_socket because TestClient / AnyIO socketpair hangs
inside the AppContainer sandbox on Windows. Run this file in your host terminal.
"""
import json
import time
import pytest
from fastapi.testclient import TestClient

from backend.main import app
from backend.api.v1_pipeline import clear_gates
from backend.api.gate_auth import compute_request_signature
from tests.conftest import make_signed_headers


pytestmark = pytest.mark.e2e_socket


@pytest.fixture(autouse=True)
def setup_teardown():
    clear_gates()
    yield
    clear_gates()


def test_e2e_replay_protection_valid_and_replay():
    client = TestClient(app, raise_server_exceptions=False)

    # 1. Init task
    init_res = client.post("/v1/task/init", json={
        "instruction": "Book an economy flight from Chennai to Delhi for 1 passenger",
        "origin": "Chennai",
        "destination": "Delhi",
    })
    assert init_res.status_code == 201
    init_data = init_res.json()
    task_id = init_data["task_id"]
    token = init_data["session_token"]

    verify_payload = {
        "task_id": task_id,
        "action": {"type": "TYPE", "selector": "#from", "value": "Chennai"},
        "dom_snapshot": "Flight search form. Origin: Chennai, Destination: Delhi.",
        "page_url": "http://127.0.0.1:8000/",
    }
    raw_body = json.dumps(verify_payload).encode("utf-8")
    headers = make_signed_headers(task_id, raw_body, token=token)

    # 2. First request: 200 OK
    res1 = client.post("/v1/action/verify", content=raw_body, headers=headers)
    assert res1.status_code == 200, f"Expected 200, got {res1.status_code}: {res1.text}"
    assert res1.json()["decision"] == "ALLOW"

    # 3. Replay with identical headers (same nonce): 409 Conflict
    res2 = client.post("/v1/action/verify", content=raw_body, headers=headers)
    assert res2.status_code == 409, f"Expected 409 Conflict on replay, got {res2.status_code}: {res2.text}"


def test_e2e_replay_protection_missing_headers_returns_400():
    client = TestClient(app, raise_server_exceptions=False)

    init_res = client.post("/v1/task/init", json={
        "instruction": "Book an economy flight from Chennai to Delhi for 1 passenger",
        "origin": "Chennai",
        "destination": "Delhi",
    })
    assert init_res.status_code == 201
    task_id = init_res.json()["task_id"]
    token = init_res.json()["session_token"]

    raw_body = json.dumps({
        "task_id": task_id,
        "action": {"type": "TYPE", "selector": "#from", "value": "Chennai"},
        "dom_snapshot": "Flight search form.",
    }).encode("utf-8")

    # Missing X-Request-Nonce
    headers = {
        "Authorization": f"Bearer {token}",
        "X-Task-Id": task_id,
        "X-Request-Timestamp": str(int(time.time())),
        "X-Request-Signature": "0" * 64,
        "Content-Type": "application/json",
    }
    res = client.post("/v1/action/verify", content=raw_body, headers=headers)
    assert res.status_code == 400


def test_e2e_replay_protection_bad_signature_returns_403():
    client = TestClient(app, raise_server_exceptions=False)

    init_res = client.post("/v1/task/init", json={
        "instruction": "Book an economy flight from Chennai to Delhi for 1 passenger",
        "origin": "Chennai",
        "destination": "Delhi",
    })
    assert init_res.status_code == 201
    task_id = init_res.json()["task_id"]
    token = init_res.json()["session_token"]

    raw_body = json.dumps({
        "task_id": task_id,
        "action": {"type": "TYPE", "selector": "#from", "value": "Chennai"},
        "dom_snapshot": "Flight search form.",
    }).encode("utf-8")

    headers = make_signed_headers(task_id, raw_body, token=token)
    headers["X-Request-Signature"] = "0" * 64  # Bad signature
    res = client.post("/v1/action/verify", content=raw_body, headers=headers)
    assert res.status_code == 403


def test_e2e_replay_protection_stale_timestamp_returns_403():
    client = TestClient(app, raise_server_exceptions=False)

    init_res = client.post("/v1/task/init", json={
        "instruction": "Book an economy flight from Chennai to Delhi for 1 passenger",
        "origin": "Chennai",
        "destination": "Delhi",
    })
    assert init_res.status_code == 201
    task_id = init_res.json()["task_id"]
    token = init_res.json()["session_token"]

    raw_body = json.dumps({
        "task_id": task_id,
        "action": {"type": "TYPE", "selector": "#from", "value": "Chennai"},
        "dom_snapshot": "Flight search form.",
    }).encode("utf-8")

    stale_ts = int(time.time()) - 350
    headers = make_signed_headers(task_id, raw_body, token=token, timestamp=stale_ts)
    res = client.post("/v1/action/verify", content=raw_body, headers=headers)
    assert res.status_code == 403
