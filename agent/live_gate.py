"""The benchmark flight gate, taught the selectors of the live flight pages.

sandboxes/flight/manifest.json (a benchmark input, left unchanged) names
`#from`, `#search-btn`, `#confirm-booking`; the pages the agents drive use the
selectors below. Gateway.from_domain("flight") alone would block a normal
booking, and a bare ContextGuardGate misses the flight policy and manifest.
"""
from typing import Any

from gateway.loader import Gateway

# The user asked for a booking, so the live confirm buttons are authorised (rule C6).
LIVE_CONFIRM = ("#confirm-btn", "#btn-confirm-booking")
LIVE_FIELDS = ("#origin", "#destination", "#cabin", "#travel-date", "#pname", "#pcount",
               "#passenger-name", "#passenger-count", "#contact-email")
LIVE_PASSENGER_COUNT = ("#passenger-count",)   # "#pcount" is already mapped


def build_live_flight_gate(intent: Any, **gate_options: Any) -> Any:
    """Return a ContextGuardGate for the live flight pages. `intent` is not modified."""
    extra = dict(intent.extra_fields or {})
    extra["authorized_actions"] = list(extra.get("authorized_actions") or []) + list(LIVE_CONFIRM)
    locked = type(intent)(**{**intent.__dict__, "extra_fields": extra})

    gate = Gateway.from_domain("flight", trusted_intent=locked, enable_process_v2=True, **gate_options).gate
    mapping = gate._verifier.target_mappings.get("passenger_count_field")
    if mapping:
        mapping["target_selectors"] = list(mapping["target_selectors"]) + list(LIVE_PASSENGER_COUNT)
    # The name field is not the count; without this the gate's "passenger" heuristic maps it to the count.
    gate._verifier.target_mappings["passenger_name_field"] = {
        "intent_field": None, "action_sensitivity": 0.30, "booking_critical": False,
        "description": "Passenger name input (live page)",
        "target_selectors": ["#passenger-name", "passenger-name"],
    }
    for selector in LIVE_FIELDS + LIVE_CONFIRM:
        gate.known_page_fields.update({selector, selector.lstrip("#")})
    return gate
