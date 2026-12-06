"""
contextguard/action_types.py - one vocabulary for action types.

The domain policies list TYPE for text entry, while the browser agents plan FILL (and some
callers say INPUT). The gate already treats TYPE, FILL and INPUT as the same kind of action
elsewhere; this makes the policy allowlist do the same. Anything not named here keeps its own name,
so an action type the policy does not list is still refused.
"""
from __future__ import annotations

from typing import Iterable

_ALIASES = {"FILL": "TYPE", "INPUT": "TYPE"}


def canonical_action_type(action_type: object) -> str:
    s = str(action_type or "").strip().upper()
    return _ALIASES.get(s, s)


def action_type_allowed(action_type: object, allowed: Iterable[object]) -> bool:
    return canonical_action_type(action_type) in {canonical_action_type(a) for a in (allowed or [])}
