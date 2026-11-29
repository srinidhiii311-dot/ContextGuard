"""Ratchet: agent modules must not call raw browser actions directly.

KNOWN lists the bypasses that exist today. The test fails if a NEW one appears
and also if a listed one has been fixed but not removed, so the list can only
shrink. When it is empty, no agent path can act without going through
GuardedBrowser. Executor modules themselves are not scanned.
"""
import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCANNED = ["agent/agent_controller.py", "agent/web_agent.py", "backend/browser_agent/agent.py"]
RAW = {"act", "click", "fill", "select_option", "goto", "press", "uncheck", "dblclick"}

KNOWN = {
    ("agent/agent_controller.py", "act"),
    ("agent/web_agent.py", "click"),
    ("agent/web_agent.py", "fill"),
    ("agent/web_agent.py", "select_option"),
    ("agent/web_agent.py", "goto"),
}


def _offenders():
    found = set()
    for rel in SCANNED:
        p = ROOT / rel
        if not p.exists():
            continue
        for n in ast.walk(ast.parse(p.read_text(encoding="utf-8"))):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in RAW:
                found.add((rel, n.func.attr))
    return found


def test_no_new_bypass():
    new = _offenders() - KNOWN
    assert not new, f"raw browser calls outside GuardedBrowser: {sorted(new)}"


def test_known_list_has_no_stale_entries():
    stale = KNOWN - _offenders()
    assert not stale, f"fixed - remove from KNOWN: {sorted(stale)}"
