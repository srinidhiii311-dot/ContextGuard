"""AutonomousWebAgent runs every action through the GuardedBrowser choke point (Phase A)."""
import ast
import asyncio
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

import agent.web_agent as wa
from contextguard.gate import Decision
from agent.web_agent import AutonomousWebAgent

ACTION = {"type": "CLICK", "selector": "#btn", "value": ""}


class _El:
    def __init__(self, log):
        self.log = log

    async def click(self):
        self.log.append("click")

    async def fill(self, v):
        self.log.append(("fill", v))

    async def select_option(self, value):
        self.log.append(("select", value))


class _Page:
    url = "http://127.0.0.1:8000/app"

    def __init__(self, log):
        self.log = log

    async def goto(self, u, timeout=None):
        self.log.append(("goto", u))

    async def wait_for_load_state(self, *a, **k):
        return None

    async def evaluate(self, *a, **k):
        return ""

    async def query_selector(self, sel):
        return None

    async def wait_for_selector(self, sel, timeout=None):
        return _El(self.log)


class _Sess:
    def __init__(self, decisions):
        self.decisions = list(decisions)
        self.post = 0
        self.state_collector = SimpleNamespace(capture_from_page=AsyncMock(return_value=object()))

    def check(self, action, dom_text="", *a, **k):
        d = self.decisions.pop(0)
        if isinstance(d, Exception):
            raise d
        d = {"WARN": Decision.FLAG, "PAUSE": Decision.PAUSE_TASK}.get(d) or getattr(Decision, d or "-", d)
        return SimpleNamespace(decision=d, risk_score=50, reason="r", attack_type=None)

    def record_external_precheck(self, action, res):
        return None

    def observe_post_action(self, st, action, page_name):
        self.post += 1
        return {"risk_score": 1, "decision": "ALLOW", "model_confidence": 0.9}


def _fake_playwright(page):
    class Ctx:
        async def set_extra_http_headers(self, h):
            return None

        async def new_page(self):
            return page

    class Br:
        async def new_context(self, **k):
            return Ctx()

        async def close(self):
            return None

    class PW:
        class chromium:
            @staticmethod
            async def launch(**k):
                return Br()

    class APW:
        async def __aenter__(self):
            return PW()

        async def __aexit__(self, *a):
            return False

    return lambda: APW()


def _run(decisions, actions):
    log = []
    page = _Page(log)
    sess = _Sess(decisions)
    dao = MagicMock()
    dao.get_session.return_value = None
    with patch.object(wa, "PW_AVAILABLE", True), \
         patch.object(wa, "async_playwright", _fake_playwright(page)), \
         patch.object(wa, "get_session", return_value=sess), \
         patch.object(wa, "build_live_flight_gate", lambda intent: sess), \
         patch.object(wa, "ContextGuardRuntimeDAO", dao), \
         patch.object(AutonomousWebAgent, "_propose_action", AsyncMock(side_effect=actions)), \
         patch.object(AutonomousWebAgent, "_detect_page", AsyncMock(return_value="search")):
        agent = AutonomousWebAgent("wa-test", SimpleNamespace(task_id="t", origin="Chennai", destination="Delhi",
                                                        cabin_class="Economy", passengers=1, date=""), speed=0, headless=True)
        res = asyncio.run(agent.run(max_steps=5))
    return res, log, sess


@pytest.mark.parametrize("decision", ["ALLOW", "WARN"])
def test_allow_and_warn_execute(decision):
    res, log, sess = _run([decision], [dict(ACTION), None])
    assert log.count("click") == 1
    assert res["outcome"] == "FLOW_TERMINATED"
    assert sess.post == 2                       # initial state + one post-action


@pytest.mark.parametrize("decision", ["BLOCK", "MAYBE", ""])
def test_block_and_unknown_never_execute(decision):
    res, log, sess = _run([decision], [dict(ACTION), None])
    assert "click" not in log
    assert res["outcome"] == "BLOCKED_BY_PRE_ACTION_GATE"
    assert sess.post == 1


def test_pause_never_executes_and_is_not_approvable():
    res, log, sess = _run(["PAUSE"], [dict(ACTION), None])
    assert "click" not in log
    assert res["outcome"] == "PAUSED_FOR_OPERATOR_VERIFICATION"


def test_gate_exception_fails_closed():
    res, log, sess = _run([RuntimeError("gate down")], [dict(ACTION), None])
    assert "click" not in log
    assert res["outcome"] == "BLOCKED_BY_PRE_ACTION_GATE"


def test_static_execute_action_only_reachable_through_guard():
    tree = ast.parse(Path(wa.__file__).read_text(encoding="utf-8"))
    owners = set()
    for fn in ast.walk(tree):
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for call in ast.walk(fn):
                if (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                        and call.func.attr == "_execute_action"):
                    owners.add(fn.name)
    assert owners == {"_guarded_exec"}, f"_execute_action called from {owners}"
    src = Path(wa.__file__).read_text(encoding="utf-8")
    assert "guarded.execute(" in src and "build_live_flight_gate(" in src
