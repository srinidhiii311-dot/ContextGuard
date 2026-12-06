"""
tests/test_b2_fill_and_portal.py - B2 step 4.

The live browser agent plans FILL for form entry; the flight policy lists TYPE. Before this fix the
gate refused the agent's first action. Also: the dashboard must show a refusal, and the runner must
not carry a built-in route.
"""
import re
from pathlib import Path

import pytest

from contextguard.action_types import action_type_allowed, canonical_action_type

ROOT = Path(__file__).resolve().parent.parent
FLIGHT_ALLOWED = ["CLICK", "TYPE", "SELECT", "NAVIGATE", "SUBMIT"]


def _read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


# ---- the vocabulary helper ----
@pytest.mark.parametrize("t", ["FILL", "fill", "INPUT", "TYPE", " Type "])
def test_text_entry_names_are_one_kind_of_action(t):
    assert canonical_action_type(t) == "TYPE"
    assert action_type_allowed(t, FLIGHT_ALLOWED)


@pytest.mark.parametrize("t", ["CLICK", "SELECT", "NAVIGATE", "SUBMIT"])
def test_other_listed_actions_still_allowed(t):
    assert action_type_allowed(t, FLIGHT_ALLOWED)


@pytest.mark.parametrize("t", ["EXECUTE_RAW_SCRIPT", "DOWNLOAD", "", None])
def test_unlisted_action_types_are_still_refused(t):
    assert not action_type_allowed(t, FLIGHT_ALLOWED)


def test_policy_without_text_entry_still_refuses_fill():
    # the existing sandbox policy allows only CLICK and NAVIGATE
    assert not action_type_allowed("FILL", ["CLICK", "NAVIGATE"])
    assert not action_type_allowed("TYPE", ["CLICK", "NAVIGATE"])


# ---- the real gate and the real agent plan ----
def test_gate_check_zero_uses_the_helper():
    src = _read("contextguard/gate.py")
    assert "action_type_allowed" in src
    assert "if action.action_type.upper() not in allowed:" not in src


def test_every_action_the_live_agent_plans_is_allowed_by_the_flight_policy():
    yaml = pytest.importorskip("yaml")
    allowed = yaml.safe_load(_read("policies/flight.yaml"))["allowed_action_types"]
    src = _read("backend/browser_agent/agent.py")
    start = src.index("steps = [")
    end = src.index('current_page_name = "search"', start)
    planned = set(re.findall(r'ProposedAction\(type="([A-Z_]+)"', src[start:end]))
    assert {"FILL", "SELECT", "CLICK"} <= planned, planned
    refused = sorted(t for t in planned if not action_type_allowed(t, allowed))
    assert not refused, f"the flight policy would refuse planned actions: {refused}"


# ---- the dashboard page ----
def test_dashboard_shows_a_refusal_instead_of_crashing():
    html = _read("portal.html")
    assert "if (!res.ok)" in html
    assert "d.message" in html


def test_dashboard_does_not_turn_a_blank_passenger_box_into_one():
    html = _read("portal.html")
    assert "struct-passengers').value) || 1" not in html
    assert "Number.isNaN(passengersRaw)" in html


# ---- the runner ----
def test_runner_has_no_built_in_route():
    src = _read("run_agent_session.py")
    for bad in ('default="Chennai"', 'default="Bangalore"', 'default="Economy"', "default=2)"):
        assert bad not in src, bad
    for flag in ("--instruction", "--origin", "--destination", "--passengers", "--cabin-class"):
        assert re.search(re.escape(flag) + r'", type=\w+, required=True', src), flag
