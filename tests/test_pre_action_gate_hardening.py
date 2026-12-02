"""PreActionGate: decision mapping fails closed and the gate sees the real target (Phase A)."""
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

import contextguard.pre_action_gate as pag
from contextguard.gate import Decision


def _eval(decision, target="#Btn-Select", **gate_kw):
    seen = {}

    class G:
        def check(self, proposed, text):
            seen["target"] = proposed.target
            return SimpleNamespace(decision=decision, risk_score=50, reason="r")

    g = pag.PreActionGate(**gate_kw)
    g._canonical_gates["s"] = G()
    action = {"type": "CLICK", "selector": target, "value": None}
    with patch.object(pag, "ContextGuardRuntimeDAO", MagicMock()):
        res = g.evaluate_action("s", 1, SimpleNamespace(), action,
                                "http://127.0.0.1:8000/app", "results", "")
    return res, seen


@pytest.mark.parametrize("gate_decision,expected", [
    (Decision.BLOCK, "BLOCK"),
    (Decision.PAUSE_TASK, "PAUSE"),
    (Decision.REQUIRE_CONFIRMATION, "PAUSE"),
    (Decision.FLAG, "WARN"),
    (Decision.ALLOW_WITH_FLAG, "WARN"),
    (Decision.ALLOW, "ALLOW"),
])
def test_known_decisions_map_as_documented(gate_decision, expected):
    res, _ = _eval(gate_decision)
    assert res.decision == expected


@pytest.mark.parametrize("weird", [None, "garbage", 42])
def test_unknown_gate_decision_fails_closed(weird):
    res, _ = _eval(weird)
    assert res.decision == "BLOCK"


def test_gate_receives_the_original_target_not_a_lowercased_copy():
    _, seen = _eval(Decision.ALLOW, target="#Btn-Select")
    assert seen["target"] == "#Btn-Select"


def test_thresholds_do_not_change_the_decision_or_score():
    res, _ = _eval(Decision.ALLOW, warn_threshold=0.0, pause_threshold=0.0, block_threshold=1.0)
    assert res.decision == "ALLOW" and res.risk_score == 50
