"""Backend BrowserAgent through the GuardedBrowser choke point (Phase A)."""
import asyncio
from unittest.mock import MagicMock, patch

from backend.browser_agent.agent import BrowserAgent, resolve_pause
from contextguard.gate import Decision, GateResult
from shared.schemas.schemas import TrustedIntent


def _agent(sid, side_effect):
    gate = MagicMock()
    gate.check.side_effect = side_effect
    intent = TrustedIntent(origin="Chennai", destination="Bangalore", cabin_class="Economy", passenger_count=1)
    return BrowserAgent(session_id=sid, session_token="tok", trusted_intent=intent, speed=0.01, gate=gate), gate


def _gr(decision):
    return GateResult(decision=decision, reason="r", risk_score=70)


def _obs():
    return patch("backend.browser_agent.agent.observer.evaluate", return_value=MagicMock(
        decision="ALLOW", risk_score=1.0, threat_type=None, reasoning="", latency_ms=1.0,
        feature_breakdown={}, advisory=True))


def test_pause_task_is_never_approvable():
    agent, gate = _agent("ga-pause-task", [_gr(Decision.PAUSE_TASK)] * 20)
    resolve_pause("ga-pause-task", "resume")          # a pre-set operator "resume" must not matter
    with _obs():
        res = asyncio.run(agent.run())
    assert res["status"] == "paused" and res["final_decision"] == "PAUSE"
    assert res["halted_step"] == 1 and gate.check.call_count == 1


def test_confirmation_resume_continues_and_completes():
    agent, gate = _agent("ga-resume", [_gr(Decision.REQUIRE_CONFIRMATION)] + [_gr(Decision.ALLOW)] * 20)

    async def go():
        async def operator():
            await asyncio.sleep(0.1)
            assert resolve_pause("ga-resume", "resume")
        t = asyncio.create_task(operator())
        with _obs():
            res = await agent.run()
        await t
        return res
    res = asyncio.run(go())
    assert res["status"] == "completed" and res["total_steps"] == 10


def test_confirmation_deny_blocks():
    agent, gate = _agent("ga-deny", [_gr(Decision.REQUIRE_CONFIRMATION)] * 20)

    async def go():
        async def operator():
            await asyncio.sleep(0.1)
            assert resolve_pause("ga-deny", "deny")
        t = asyncio.create_task(operator())
        with _obs():
            res = await agent.run()
        await t
        return res
    res = asyncio.run(go())
    assert res["status"] == "blocked" and res["halted_step"] == 1 and gate.check.call_count == 1


def test_gate_error_fails_closed():
    agent, gate = _agent("ga-error", RuntimeError("gate down"))
    with _obs():
        res = asyncio.run(agent.run())
    assert res["status"] == "blocked" and res["halted_step"] == 1


def test_flag_proceeds_and_is_reported():
    agent, gate = _agent("ga-flag", [_gr(Decision.FLAG)] * 20)
    with _obs():
        res = asyncio.run(agent.run())
    assert res["status"] == "completed" and res["final_decision"] == Decision.FLAG.value
    assert gate.check.call_count == 10
