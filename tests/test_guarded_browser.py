"""Tests for the single choke point (contextguard/guarded_browser.py)."""
import asyncio
import itertools
from types import SimpleNamespace

import pytest

from contextguard.gate import Decision
from contextguard.guarded_browser import GuardedBrowser, EXECUTE_DECISIONS, APPROVABLE_DECISIONS


class StubGate:
    def __init__(self, decision=None, exc=None):
        self.decision, self.exc, self.calls = decision, exc, 0

    def check(self, action, dom_text="", snapshot=None):
        self.calls += 1
        if self.exc:
            raise self.exc
        return SimpleNamespace(decision=self.decision, reason="r", audit_id=f"a{self.calls}", risk_score=0)


class SpyExecutor:
    def __init__(self, gb_ref=None, fail=False):
        self.calls, self.gb_ref, self.fail, self.ledger_len_at_call = [], gb_ref, fail, []

    async def __call__(self, action):
        self.calls.append(action)
        if self.gb_ref:
            self.ledger_len_at_call.append(len(self.gb_ref[0].ledger))
        if self.fail:
            raise RuntimeError("boom")
        return "done"


def approver(mode):
    async def _yes(a, r): return True
    async def _no(a, r): return False
    async def _raise(a, r): raise RuntimeError("x")
    async def _hang(a, r): await asyncio.sleep(10)
    return {"yes": _yes, "no": _no, "raise": _raise, "hang": _hang, "none": None}[mode]


def run(coro):
    return asyncio.run(coro)


@pytest.mark.parametrize("decision,mode", list(itertools.product(list(Decision), ["yes", "no", "raise", "hang", "none"])))
def test_execution_matrix(decision, mode):
    ex = SpyExecutor()
    gb = GuardedBrowser(StubGate(decision), ex, approver(mode), approval_timeout=0.05)
    out = run(gb.execute("ACT", "dom"))
    if decision in EXECUTE_DECISIONS:
        expected = True
    elif decision in APPROVABLE_DECISIONS:
        expected = (mode == "yes")
    else:
        expected = False          # BLOCK and PAUSE_TASK are never approvable
    assert out.executed is expected
    assert (len(ex.calls) == 1) is expected
    assert out.halted is (not expected)
    assert out.decision == decision.value


def test_block_and_pause_task_ignore_an_approving_operator():
    for d in (Decision.BLOCK, Decision.PAUSE_TASK):
        ex = SpyExecutor()
        out = run(GuardedBrowser(StubGate(d), ex, approver("yes")).execute("ACT"))
        assert not out.executed and out.approved is None and not ex.calls


def test_gate_exception_fails_closed():
    ex = SpyExecutor()
    gb = GuardedBrowser(StubGate(exc=RuntimeError("gate down")), ex, approver("yes"))
    out = run(gb.execute("ACT"))
    assert not out.executed and out.halted and out.decision == "gate_error" and not ex.calls
    assert gb.ledger[-1]["decision"] == "gate_error"


def test_unknown_decision_is_denied():
    ex = SpyExecutor()
    out = run(GuardedBrowser(StubGate("surprise"), ex, approver("yes")).execute("ACT"))
    assert not out.executed and not ex.calls


def test_decision_is_in_ledger_before_executor_runs():
    ref = []
    ex = SpyExecutor(ref)
    gb = GuardedBrowser(StubGate(Decision.ALLOW), ex)
    ref.append(gb)
    run(gb.execute("ACT"))
    assert ex.ledger_len_at_call == [1]            # entry existed at call time
    assert gb.ledger[0]["executed"] is True and gb.ledger[0]["audit_id"] == "a1"


def test_every_executor_call_has_a_ledger_entry():
    ex = SpyExecutor()
    gb = GuardedBrowser(StubGate(Decision.FLAG), ex)
    for _ in range(5):
        run(gb.execute("ACT"))
    assert len(ex.calls) == len(gb.ledger) == 5
    assert all(e["audit_id"] for e in gb.ledger)


def test_executor_error_is_reported_not_hidden():
    gb = GuardedBrowser(StubGate(Decision.ALLOW), SpyExecutor(fail=True))
    out = run(gb.execute("ACT"))
    assert not out.executed and out.error and not out.halted
    assert gb.ledger[0]["error"] and gb.ledger[0]["executed"] is False


def test_failing_record_callback_cannot_change_the_decision():
    def bad(_): raise RuntimeError("cb")
    ex = SpyExecutor()
    out = run(GuardedBrowser(StubGate(Decision.BLOCK), ex, on_record=bad).execute("ACT"))
    assert not out.executed and not ex.calls


def test_requires_gate_and_executor():
    with pytest.raises(ValueError): GuardedBrowser(None, SpyExecutor())
    with pytest.raises(ValueError): GuardedBrowser(StubGate(Decision.ALLOW), None)


def test_for_domain_requires_explicit_intent():
    with pytest.raises(ValueError):
        GuardedBrowser.for_domain("flight", None, SpyExecutor())


def test_payload_is_what_gets_executed_and_approved():
    ex = SpyExecutor()
    seen = []

    async def appr(a, r):
        seen.append(a)
        return True
    gb = GuardedBrowser(StubGate(Decision.REQUIRE_CONFIRMATION), ex, appr)
    out = run(gb.execute("CHECKED", "dom", payload={"type": "CLICK"}))
    assert out.executed and ex.calls == [{"type": "CLICK"}] and seen == [{"type": "CLICK"}]


def test_veto_agree_executes_and_disagree_blocks():
    async def yes(a): return True
    async def no(a): return False
    async def boom(a): raise RuntimeError("hook")
    ex = SpyExecutor()
    assert run(GuardedBrowser(StubGate(Decision.ALLOW), ex, veto=yes).execute("A")).executed
    for hook in (no, boom):
        ex2 = SpyExecutor()
        gb = GuardedBrowser(StubGate(Decision.ALLOW), ex2, veto=hook)
        out = run(gb.execute("A"))
        assert not out.executed and out.vetoed and out.halted and not ex2.calls
        assert gb.ledger[0]["vetoed"] is True and gb.ledger[0]["allowed"] is False


def test_veto_not_consulted_when_gate_denies():
    called = []
    async def hook(a): called.append(a); return True
    out = run(GuardedBrowser(StubGate(Decision.BLOCK), SpyExecutor(), veto=hook).execute("A"))
    assert not out.executed and not called


def test_outcome_carries_risk_score():
    out = run(GuardedBrowser(StubGate(Decision.BLOCK), SpyExecutor()).execute("A"))
    assert out.risk_score == 0 and out.vetoed is False


def test_gate_kwargs_are_forwarded_and_result_is_exposed():
    seen = {}

    class G:
        def check(self, action, dom_text="", snapshot=None, session_id=None):
            seen["sid"] = session_id
            return SimpleNamespace(decision=Decision.ALLOW, reason="r", audit_id="x", risk_score=3)
    out = run(GuardedBrowser(G(), SpyExecutor(), gate_kwargs={"session_id": "S1"}).execute("A"))
    assert seen["sid"] == "S1" and out.executed
    assert out.gate_result.audit_id == "x"
    err = run(GuardedBrowser(StubGate(exc=RuntimeError("x")), SpyExecutor()).execute("A"))
    assert err.gate_result is None

