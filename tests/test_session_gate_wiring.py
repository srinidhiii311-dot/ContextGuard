"""POST /api/sessions must not start a session on a guessed intent."""
import ast
import types
from pathlib import Path

import pytest

from backend.session_controller import controller as ctl
from backend.session_controller.intent_gate import IntentClarificationNeeded
from shared.schemas.schemas import SessionCreateRequest

ROOT = Path(__file__).resolve().parents[1]


class _Rec:
    def __init__(self):
        self.created = []
        self.agents = []
        self.threads = []


@pytest.fixture
def rec(monkeypatch):
    r = _Rec()

    class DAO:
        @staticmethod
        def create_session(**kw):
            r.created.append(kw)
            return ("sess-1", "tok", "view")

    class Agent:
        def __init__(self, **kw):
            r.agents.append(kw)

        async def run(self):
            return None

    class Thread:
        def __init__(self, target=None, daemon=None):
            r.threads.append(target)

        def start(self):
            pass

    FakeThreading = types.SimpleNamespace(Thread=Thread)

    import backend.mock_site.session_state as ss

    class Store:
        def init_session(self, **kw):
            pass

    monkeypatch.setattr(ctl, "SessionControllerDAO", DAO)
    monkeypatch.setattr(ctl, "BrowserAgent", Agent)
    monkeypatch.setattr(ctl, "threading", FakeThreading)
    monkeypatch.setattr(ss, "session_state_store", Store())
    return r


def _start(rec_, **kw):
    return ctl.SessionController.launch_session(SessionCreateRequest(**kw))


def test_a_complete_sentence_starts_a_session_with_exactly_those_values(rec):
    out = _start(rec, instruction="book 2 business seats from Pune to Goa")
    assert out.status == "running"
    intent = rec.agents[0]["trusted_intent"]
    assert (intent.origin, intent.destination, intent.cabin_class, intent.passenger_count) == ("Pune", "Goa", "Business", 2)


def test_explicit_form_fields_start_a_session(rec):
    _start(rec, instruction="book it", origin="Pune", destination="Goa", cabin_class="Economy", passenger_count=3)
    intent = rec.agents[0]["trusted_intent"]
    assert (intent.origin, intent.destination, intent.cabin_class, intent.passenger_count) == ("Pune", "Goa", "Economy", 3)


@pytest.mark.parametrize("text", [
    "book a flight",
    "book a business flight from Pune to Goa",
    "2 seats from Pune to Goa",
    "economy Chennai to Delhi for me and my kids",
    "",
])
def test_an_incomplete_instruction_is_refused_and_nothing_is_started(rec, text):
    with pytest.raises(IntentClarificationNeeded) as e:
        _start(rec, instruction=text)
    assert rec.created == [] and rec.agents == [] and rec.threads == []
    assert e.value.to_detail()["status"] == "needs_clarification"


def test_a_form_that_contradicts_the_text_is_refused(rec):
    with pytest.raises(IntentClarificationNeeded) as e:
        _start(rec, instruction="book 2 business seats from Pune to Goa", destination="Delhi")
    assert e.value.to_detail()["conflicts"] == ["destination"]
    assert rec.created == [] and rec.agents == []


def test_nothing_falls_back_to_the_old_default_route(rec):
    with pytest.raises(IntentClarificationNeeded):
        _start(rec, instruction="book me a flight please")
    assert rec.created == []


def test_the_detail_body_names_what_to_ask():
    from backend.session_controller.intent_gate import resolve_flight_intent
    d = resolve_flight_intent("business from Pune, 2 seats", None)
    detail = IntentClarificationNeeded(d).to_detail()
    assert set(detail) == {"status", "message", "missing", "ambiguous", "conflicts"}
    assert "destination" in detail["missing"] + detail["ambiguous"]


def test_the_endpoint_turns_the_refusal_into_a_422():
    src = (ROOT / "backend" / "api" / "sessions.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "create_session_endpoint")
    handlers = [h for t in ast.walk(fn) if isinstance(t, ast.Try) for h in t.handlers]
    assert any(isinstance(h.type, ast.Name) and h.type.id == "IntentClarificationNeeded" for h in handlers)
    assert "status_code=422" in ast.get_source_segment(src, fn)


def test_the_endpoint_returns_422_over_http(monkeypatch):
    fastapi = pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient
    from backend.api import sessions

    app = fastapi.FastAPI()
    app.include_router(sessions.router)
    from backend.main import app as real_app
    from tests.conftest import operator_headers
    app.state.approval_svc = real_app.state.approval_svc
    r = TestClient(app, headers=operator_headers()).post("/api/sessions", json={"instruction": "book a flight"})
    assert r.status_code == 422
    body = r.json()["detail"]
    assert body["status"] == "needs_clarification" and body["missing"]
