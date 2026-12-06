"""
backend/session_controller/intent_gate.py - decide whether a typed task may start a live flight session.

The live path used to fill in any value it could not read with a built-in default.
This gate never invents a value. A session may start only when all four fields are known:

    origin, destination, cabin_class, passenger_count

  * "form": all four were sent as explicit structured fields.
  * "text": the instruction states all four, read by the intent compiler (it reads the user's text only).
  * otherwise the decision is not ok and says what is missing or ambiguous, so the caller can ask the user.

If the form and the text disagree about a field, that is a conflict and the session does not start.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from contextguard.intent_compiler import compile_task

FIELDS = ("origin", "destination", "cabin_class", "passenger_count")


@dataclass(frozen=True)
class IntentDecision:
    ok: bool
    source: str                                   # "form" | "text" | "none"
    intent: Dict[str, Any] = field(default_factory=dict)   # the four fields; empty unless ok
    missing: List[str] = field(default_factory=list)
    ambiguous: List[str] = field(default_factory=list)
    conflicts: List[str] = field(default_factory=list)
    message: str = ""


def _clean(form: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k in FIELDS:
        v = (form or {}).get(k)
        if v is None or (isinstance(v, str) and not v.strip()):
            continue
        out[k] = v.strip() if isinstance(v, str) else v
    return out


def _same(f: str, a: Any, b: Any) -> bool:
    if f == "passenger_count":
        try:
            return int(a) == int(b)
        except (TypeError, ValueError):
            return False
    return str(a).strip().lower() == str(b).strip().lower()


def _message(missing: List[str], ambiguous: List[str], conflicts: List[str]) -> str:
    parts = []
    if conflicts:
        parts.append("the form and the instruction disagree about: " + ", ".join(conflicts))
    if missing:
        parts.append("not stated: " + ", ".join(missing))
    if ambiguous:
        parts.append("unclear: " + ", ".join(ambiguous))
    return "Cannot start the session; " + "; ".join(parts) + "."


def resolve_flight_intent(instruction: str, form: Optional[Dict[str, Any]] = None) -> IntentDecision:
    given = _clean(form)
    bad = []
    if "passenger_count" in given:
        try:
            if int(given["passenger_count"]) < 1:
                bad.append("passenger_count")
        except (TypeError, ValueError):
            bad.append("passenger_count")
    c = compile_task("flight", instruction or "")

    # the text, when it was read completely, must agree with anything the form also says
    conflicts = [k for k, v in given.items() if c.ok and k in c.intent and not _same(k, v, c.intent[k])]
    if conflicts or bad:
        amb = list(bad)
        return IntentDecision(False, "none", {}, [], amb, conflicts, _message([], amb, conflicts))

    if len(given) == len(FIELDS):
        intent = {k: (int(given[k]) if k == "passenger_count" else given[k]) for k in FIELDS}
        return IntentDecision(True, "form", intent)

    if c.ok:
        intent = {k: c.intent[k] for k in FIELDS}
        return IntentDecision(True, "text", intent)

    missing, ambiguous = list(c.missing), list(c.ambiguous)
    return IntentDecision(False, "none", {}, missing, ambiguous, [], _message(missing, ambiguous, []))


class IntentClarificationNeeded(Exception):
    """Raised instead of starting a session when the intent is incomplete, ambiguous or contradictory."""

    def __init__(self, decision: IntentDecision):
        super().__init__(decision.message)
        self.decision = decision

    def to_detail(self) -> Dict[str, Any]:
        d = self.decision
        return {"status": "needs_clarification", "message": d.message,
                "missing": list(d.missing), "ambiguous": list(d.ambiguous), "conflicts": list(d.conflicts)}
