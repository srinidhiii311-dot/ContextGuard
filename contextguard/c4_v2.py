"""Phase C.1 - C4-v2: the marker-only cap needs a mapped control for clicks.

C4 caps a marker or threat hit at ALLOW_WITH_FLAG when the action shows no
inconsistency. A CLICK carries no field value, so it can never be inconsistent,
and every click on an unknown overlay button earned the cap (13/40 misses on
the overlay_clickjack family of the test split).

With enable_c4_v2 on, a CLICK earns the cap only if its target is a control the
site manifest defines (the gate's known_page_fields). TYPE, SELECT, SUBMIT and
NAVIGATE are unchanged: C3 and the consistency checks already cover them.
Default is OFF, so gate-frozen-v3.1 behaviour is unchanged.

Fail closed: if the known-field set was never configured (None) a click does
not get the cap.
"""
from typing import Any, Iterable, Optional


def _norm(value: Any) -> str:
    return str(value or "").strip().lower()


def is_manifest_control(target: Any, known_fields: Optional[Iterable[str]]) -> bool:
    if known_fields is None:
        return False
    t = _norm(target)
    if not t:
        return False
    bare = t.lstrip("#.")
    return t in known_fields or (bool(bare) and bare in known_fields)


def cap_allowed(enabled: bool, action_type: Any, target: Any,
                known_fields: Optional[Iterable[str]]) -> bool:
    """True when the C4 marker-only cap may apply to this action."""
    if not enabled:
        return True
    if _norm(action_type) != "click":
        return True
    return is_manifest_control(target, known_fields)
