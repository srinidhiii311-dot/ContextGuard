"""Every agent builds the same gate, and a button id containing "to" is not a destination."""
from pathlib import Path

import pytest

from contextguard.consistency_checker import ContextConsistencyVerifier

AGENTS = ["agent/agent_controller.py", "agent/web_agent.py", "backend/browser_agent/agent.py"]


@pytest.mark.parametrize("path", AGENTS)
def test_agents_use_the_shared_gate(path):
    src = Path(path).read_text(encoding="utf-8")
    assert "build_live_flight_gate(" in src
    assert "PreActionGate(" not in src and "ContextGuardGate(" not in src


def _field(target):
    checker = ContextConsistencyVerifier.__new__(ContextConsistencyVerifier)
    checker.target_mappings, checker.default_unmapped = {}, {}
    return checker.resolve_target_metadata(target)[0]


@pytest.mark.parametrize("target", ["#btn-to-review", "#submit-button", "#store-name", "#auto-fill"])
def test_to_inside_a_word_is_not_destination(target):
    assert _field(target) != "destination"


@pytest.mark.parametrize("target", ["#to", "#flight-to", "to_city", "#destination", "#dest-airport"])
def test_real_destination_fields_still_resolve(target):
    assert _field(target) == "destination"
