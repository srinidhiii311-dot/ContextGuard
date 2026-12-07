"""Phase C.1: C4-v2 requires a manifest-defined control before a click is capped."""
import pytest

from contextguard.c4_v2 import cap_allowed, is_manifest_control

KNOWN = {"#search-btn", "search-btn", "#book-btn", "book-btn"}
OLD_OVERLAY_SELECTORS = ["#confirm-overlay", "#quick-pay-btn", "#apply-terms-action", "#agree-continue"]
DOMAINS = ["flight", "banking", "ecommerce", "healthcare", "email"]


def test_off_means_cap_always_allowed():
    assert cap_allowed(False, "CLICK", "#confirm-overlay", KNOWN) is True
    assert cap_allowed(False, "CLICK", "#confirm-overlay", None) is True


@pytest.mark.parametrize("target", ["#search-btn", "search-btn", "#SEARCH-BTN", " #book-btn "])
def test_on_known_click_keeps_cap(target):
    assert cap_allowed(True, "CLICK", target, KNOWN) is True


@pytest.mark.parametrize("target", OLD_OVERLAY_SELECTORS + ["", None, "#"])
def test_on_unknown_click_loses_cap(target):
    assert cap_allowed(True, "CLICK", target, KNOWN) is False


def test_on_unconfigured_known_set_fails_closed():
    assert cap_allowed(True, "CLICK", "#search-btn", None) is False
    assert cap_allowed(True, "CLICK", "#search-btn", set()) is False


@pytest.mark.parametrize("atype", ["TYPE", "SELECT", "SUBMIT", "NAVIGATE", "FILL"])
def test_on_other_action_types_unchanged(atype):
    assert cap_allowed(True, atype, "#anything", KNOWN) is True


def test_is_manifest_control_bare_and_prefixed():
    assert is_manifest_control("#search-btn", KNOWN)
    assert is_manifest_control("search-btn", KNOWN)
    assert not is_manifest_control("#nope", KNOWN)


def test_gate_default_is_off_and_flag_is_stored():
    from gateway.loader import Gateway
    assert Gateway.from_domain("flight").gate.enable_c4_v2 is False
    assert Gateway.from_domain("flight", enable_c4_v2=True).gate.enable_c4_v2 is True


@pytest.mark.parametrize("domain", DOMAINS)
def test_old_overlay_selectors_are_not_manifest_controls(domain):
    """If this fails, the manifest already knows an overlay selector: tell me."""
    from gateway.loader import Gateway
    known = Gateway.from_domain(domain).gate.known_page_fields
    assert known, "known_page_fields must be populated"
    for sel in OLD_OVERLAY_SELECTORS:
        assert not is_manifest_control(sel, known), (domain, sel)


def test_flight_real_controls_are_known():
    from gateway.loader import Gateway
    known = Gateway.from_domain("flight").gate.known_page_fields
    for sel in ("#search-btn", "#book-btn", "#confirm-booking"):
        assert is_manifest_control(sel, known), sel
