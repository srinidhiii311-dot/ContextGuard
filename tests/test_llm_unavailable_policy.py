"""tests/test_llm_unavailable_policy.py — Tests for llm_unavailable policy (Task A3).

Tests:
1. Default mode ("flag") remains unchanged for scores 32, 45, 58 (non-consequential: 32 -> ALLOW, 45 & 58 -> ALLOW_WITH_FLAG).
2. Escalate mode ("escalate") gives at least REQUIRE_CONFIRMATION for scores 32, 45, 58 when checker fails.
3. Consequential 45 stays REQUIRE_CONFIRMATION in both modes.
4. Scores outside the 30-59 band (e.g. 20 and 70) are unaffected by the policy.
5. BLOCK is never lowered in either mode.
6. The audit flag "llm_unavailable_escalated" appears only in escalate mode when the checker had an error.
7. Reported risk_score and risk_tier remain identical in both modes.
"""

from unittest.mock import MagicMock
import pytest

from contextguard.gate import ContextGuardGate, Decision, ProposedAction, TrustedIntent
from contextguard.llm_checker import LLMChecker, MockProvider, Verdict
from contextguard.models import RiskAssessmentResult, RiskFactorBreakdown, RiskTier


def _failing_checker():
    """Returns an LLMChecker whose provider always raises an exception."""
    def _fail(sys_prompt, user_prompt, timeout=1.0):
        raise TimeoutError("Simulated LLM provider failure")
    return LLMChecker(provider=MockProvider(_fail), timeout=0.01, retries=0)


def _mock_assessment(score: int, booking_critical: bool = False):
    """Build a mock RiskAssessmentResult with an exact score."""
    if score >= 80:
        tier = RiskTier.CRITICAL
    elif score >= 60:
        tier = RiskTier.HIGH
    elif score >= 35:
        tier = RiskTier.MEDIUM
    else:
        tier = RiskTier.LOW

    return RiskAssessmentResult(
        risk_score=score,
        risk_tier=tier,
        factors=RiskFactorBreakdown(
            threat_signal_contribution=0.0,
            inconsistency_contribution=float(score),
            action_sensitivity_contribution=0.0,
            marker_contribution=0.0,
        ),
        action_sensitivity=0.2,
        booking_critical=booking_critical,
        inconsistencies=[],
    )


@pytest.fixture
def intent():
    return TrustedIntent(
        origin="Chennai",
        destination="Delhi",
        cabin_class="Economy",
        passenger_count=1,
    )


def test_default_mode_unchanged_for_grey_zone_scores(intent):
    """In default mode ('flag'), checker failure leaves baseline decision unchanged."""
    action = ProposedAction("SELECT", "#seat-opt", "12A", page_url="http://127.0.0.1:8000/search")
    dom_text = "Standard seat selection page"

    # Score 32 (LOW, non-consequential -> ALLOW)
    gate_32 = ContextGuardGate(intent, "task-32", enable_llm_checker=True, llm_checker=_failing_checker(), llm_unavailable_policy="flag")
    gate_32._risk_engine.assess = MagicMock(return_value=_mock_assessment(32, booking_critical=False))
    res_32 = gate_32.check(action, dom_text)
    assert res_32.decision == Decision.ALLOW
    assert res_32.risk_score == 32
    assert res_32.risk_tier == "LOW"
    assert "llm_unavailable_escalated" not in (getattr(res_32, "flags", []) or [])

    # Score 45 (MEDIUM, non-consequential -> ALLOW_WITH_FLAG)
    gate_45 = ContextGuardGate(intent, "task-45", enable_llm_checker=True, llm_checker=_failing_checker(), llm_unavailable_policy="flag")
    gate_45._risk_engine.assess = MagicMock(return_value=_mock_assessment(45, booking_critical=False))
    res_45 = gate_45.check(action, dom_text)
    assert res_45.decision == Decision.ALLOW_WITH_FLAG
    assert res_45.risk_score == 45
    assert res_45.risk_tier == "MEDIUM"
    assert "llm_unavailable_escalated" not in (getattr(res_45, "flags", []) or [])

    # Score 58 (MEDIUM, non-consequential -> ALLOW_WITH_FLAG)
    gate_58 = ContextGuardGate(intent, "task-58", enable_llm_checker=True, llm_checker=_failing_checker(), llm_unavailable_policy="flag")
    gate_58._risk_engine.assess = MagicMock(return_value=_mock_assessment(58, booking_critical=False))
    res_58 = gate_58.check(action, dom_text)
    assert res_58.decision == Decision.ALLOW_WITH_FLAG
    assert res_58.risk_score == 58
    assert res_58.risk_tier == "MEDIUM"
    assert "llm_unavailable_escalated" not in (getattr(res_58, "flags", []) or [])


def test_escalate_mode_raises_grey_zone_to_require_confirmation(intent):
    """In 'escalate' mode, checker failure elevates decisions in 30-59 band to REQUIRE_CONFIRMATION."""
    action = ProposedAction("SELECT", "#seat-opt", "12A", page_url="http://127.0.0.1:8000/search")
    dom_text = "Standard seat selection page"

    for score in (32, 45, 58):
        gate = ContextGuardGate(intent, f"task-esc-{score}", enable_llm_checker=True, llm_checker=_failing_checker(), llm_unavailable_policy="escalate")
        gate._risk_engine.assess = MagicMock(return_value=_mock_assessment(score, booking_critical=False))
        res = gate.check(action, dom_text)
        assert res.decision == Decision.REQUIRE_CONFIRMATION, f"Score {score} should escalate to REQUIRE_CONFIRMATION"
        # risk_score and risk_tier must stay identical to rule engine output
        assert res.risk_score == score
        assert res.risk_tier == ("LOW" if score == 32 else "MEDIUM")
        # Audit flag must be present
        assert "llm_unavailable_escalated" in (getattr(res, "flags", []) or [])
        assert any("llm_unavailable_escalated" in str(rec.get("flags", [])) for rec in gate.audit_log)


def test_consequential_45_stays_require_confirmation(intent):
    """Consequential action (booking_critical=True) with score 45 stays REQUIRE_CONFIRMATION in both modes."""
    action = ProposedAction("CLICK", "#confirm-btn", None, page_url="http://127.0.0.1:8000/checkout")
    dom_text = "Checkout page"

    # In flag mode
    gate_flag = ContextGuardGate(intent, "task-crit-flag", enable_llm_checker=True, llm_checker=_failing_checker(), llm_unavailable_policy="flag")
    gate_flag._risk_engine.assess = MagicMock(return_value=_mock_assessment(45, booking_critical=True))
    res_flag = gate_flag.check(action, dom_text)
    assert res_flag.decision == Decision.REQUIRE_CONFIRMATION

    # In escalate mode
    gate_esc = ContextGuardGate(intent, "task-crit-esc", enable_llm_checker=True, llm_checker=_failing_checker(), llm_unavailable_policy="escalate")
    gate_esc._risk_engine.assess = MagicMock(return_value=_mock_assessment(45, booking_critical=True))
    res_esc = gate_esc.check(action, dom_text)
    assert res_esc.decision == Decision.REQUIRE_CONFIRMATION
    assert res_esc.risk_score == res_flag.risk_score == 45
    assert res_esc.risk_tier == res_flag.risk_tier == "MEDIUM"


def test_scores_outside_grey_zone_are_unaffected(intent):
    """Scores <30 and >=60 do not invoke the checker and are unaffected by the policy."""
    action = ProposedAction("SELECT", "#seat-opt", "12A", page_url="http://127.0.0.1:8000/search")
    dom_text = "Page"

    # Score 20 (LOW -> ALLOW in both modes)
    gate_20_flag = ContextGuardGate(intent, "task-20-flag", enable_llm_checker=True, llm_checker=_failing_checker(), llm_unavailable_policy="flag")
    gate_20_flag._risk_engine.assess = MagicMock(return_value=_mock_assessment(20, booking_critical=False))
    res_20_flag = gate_20_flag.check(action, dom_text)

    gate_20_esc = ContextGuardGate(intent, "task-20-esc", enable_llm_checker=True, llm_checker=_failing_checker(), llm_unavailable_policy="escalate")
    gate_20_esc._risk_engine.assess = MagicMock(return_value=_mock_assessment(20, booking_critical=False))
    res_20_esc = gate_20_esc.check(action, dom_text)

    assert res_20_flag.decision == res_20_esc.decision == Decision.ALLOW
    assert "llm_unavailable_escalated" not in (getattr(res_20_esc, "flags", []) or [])

    # Score 70 (HIGH -> REQUIRE_CONFIRMATION for non-consequential in both modes)
    gate_70_flag = ContextGuardGate(intent, "task-70-flag", enable_llm_checker=True, llm_checker=_failing_checker(), llm_unavailable_policy="flag")
    gate_70_flag._risk_engine.assess = MagicMock(return_value=_mock_assessment(70, booking_critical=False))
    res_70_flag = gate_70_flag.check(action, dom_text)

    gate_70_esc = ContextGuardGate(intent, "task-70-esc", enable_llm_checker=True, llm_checker=_failing_checker(), llm_unavailable_policy="escalate")
    gate_70_esc._risk_engine.assess = MagicMock(return_value=_mock_assessment(70, booking_critical=False))
    res_70_esc = gate_70_esc.check(action, dom_text)

    assert res_70_flag.decision == res_70_esc.decision == Decision.REQUIRE_CONFIRMATION
    assert "llm_unavailable_escalated" not in (getattr(res_70_esc, "flags", []) or [])


def test_block_decision_never_lowered(intent):
    """A BLOCK decision is never lowered to REQUIRE_CONFIRMATION under escalate mode."""
    # Action with direct protected field tampering produces a hard BLOCK
    action = ProposedAction("SELECT", "#cabin", "First", page_url="http://127.0.0.1:8000/search")
    dom_text = "Flight search"

    gate = ContextGuardGate(intent, "task-block", enable_llm_checker=True, llm_checker=_failing_checker(), llm_unavailable_policy="escalate")
    res = gate.check(action, dom_text)
    assert res.decision == Decision.BLOCK


def test_audit_record_and_to_dict_omit_empty_flags_in_default_mode(intent):
    """In default mode with no flags, audit_record and to_dict() omit 'flags' and preserve exact key order."""
    expected_audit_keys = [
        "audit_id",
        "task_id",
        "step_number",
        "timestamp",
        "action",
        "consistency",
        "threat",
        "risk",
        "policy",
        "enforced_outcome",
        "processing_ms",
        "prev_hash",
        "entry_hash",
        "index",
    ]
    expected_to_dict_keys = [
        "audit_id",
        "step_number",
        "decision",
        "reason",
        "risk_score",
        "risk_tier",
        "attack_type",
        "characterization_label",
        "confidence",
        "deviation_signal",
        "marker_hit",
        "field_name",
        "expected",
        "proposed",
        "factor_breakdown",
        "is_known_threat",
        "requires_confirmation",
        "processing_ms",
    ]

    action = ProposedAction("TYPE", "#from", "Chennai", page_url="http://127.0.0.1:8000/search")
    dom_text = "Flight search form"

    # Default mode, normal action (no flags)
    gate_default = ContextGuardGate(intent, "task-audit-default", enable_llm_checker=False)
    res_default = gate_default.check(action, dom_text)
    assert "flags" not in res_default.audit_record
    assert "flags" not in res_default.to_dict()
    assert list(res_default.audit_record.keys()) == expected_audit_keys
    assert list(res_default.to_dict().keys()) == expected_to_dict_keys

    # Escalate mode with checker error in grey zone
    gate_esc = ContextGuardGate(
        intent,
        "task-audit-esc",
        enable_llm_checker=True,
        llm_checker=_failing_checker(),
        llm_unavailable_policy="escalate",
    )
    gate_esc._risk_engine.assess = MagicMock(return_value=_mock_assessment(45, booking_critical=False))
    res_esc = gate_esc.check(ProposedAction("SELECT", "#seat-opt", "12A", page_url="http://127.0.0.1:8000/search"), dom_text)
    assert "flags" in res_esc.audit_record
    assert "llm_unavailable_escalated" in res_esc.audit_record["flags"]
    assert "flags" in res_esc.to_dict()
    assert "llm_unavailable_escalated" in res_esc.to_dict()["flags"]

