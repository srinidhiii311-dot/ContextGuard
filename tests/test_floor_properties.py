"""Phase C.3: property tests for the enforcement floors (hypothesis).

They exercise ContextGuardGate._enforce directly, with stand-in inputs, so the
properties hold for any generated mix of inconsistencies, marker flags, policy
decisions and C4 / C4-v2 settings. Fee-floor firing is not generated here.

P3   A hard-rule inconsistency, or an unknown TYPE/SELECT/SUBMIT target under C3,
     gives at least REQUIRE_CONFIRMATION, whatever the marker text, C4 setting,
     C4-v2 setting or policy decision.
LOWER  The only mechanism that ever lowers the policy decision is the C4 marker-only
     cap. If the final decision is below the policy decision, every cap condition holds.
MONO Adding non-marker evidence never lowers the final decision. The C4 cap is the
     one exception in the system: it can lower a decision, but only while there is no
     non-marker evidence, so adding such evidence removes it. The test states this by
     checking the empty-to-non-empty step too.
"""
from contextlib import contextmanager
from types import SimpleNamespace
from urllib.parse import urlparse

import pytest
from hypothesis import given, settings, strategies as st

from contextguard.gate import Decision, ProposedAction

SEV = {Decision.ALLOW: 0, Decision.ALLOW_WITH_FLAG: 1, Decision.FLAG: 1,
       Decision.REQUIRE_CONFIRMATION: 2, Decision.PAUSE_TASK: 3, Decision.BLOCK: 4}
HARD = ["NAVIGATION_BOUNDARY", "FIELD_MISMATCH", "UNMAPPED_IDENTITY_FIELD", "UNMAPPED_EXFILTRATION",
        "PROCESS_INTEGRITY", "EGRESS_IN_CONTENT", "UNAUTHORIZED_IRREVERSIBLE_ACTION"]
SOFT = ["INJECTION_MARKER", "ANCILLARY_FEE_FLAG", "PARAMETER_MISMATCH", "OTHER"]
POLICY = ["ALLOW", "ALLOW_WITH_FLAG", "REQUIRE_CONFIRMATION", "BLOCK", "PAUSE_TASK"]
KNOWN = {"#from", "from", "#to", "to", "#search-btn", "search-btn"}
TARGETS = ["#from", "#to", "#search-btn", "#confirm-overlay", "#quick-pay-btn", "unknown-field", "#x"]
ATYPES = ["CLICK", "TYPE", "SELECT", "SUBMIT", "NAVIGATE"]

_GATE = None


def gate():
    global _GATE
    if _GATE is None:
        from gateway.loader import Gateway
        _GATE = Gateway.from_domain("flight").gate
    return _GATE


@contextmanager
def configured(g, c3, c4, c4v2, known):
    saved = (g.enable_c3, g.enable_c4, g.enable_c4_v2, g.known_page_fields)
    g.enable_c3, g.enable_c4, g.enable_c4_v2, g.known_page_fields = c3, c4, c4v2, known
    try:
        yield g
    finally:
        g.enable_c3, g.enable_c4, g.enable_c4_v2, g.known_page_fields = saved


def mk(policy, kinds, marker, threat, atype, target, dom):
    incs = [SimpleNamespace(check_type=k, detail="d", field_name="f") for k in kinds]
    cons = SimpleNamespace(inconsistencies=incs, marker_presence=marker,
                           marker_hit="m" if marker else None)
    thr = SimpleNamespace(is_threat=threat, attack_type=None, confidence=0.0,
                          characterization_label=None, deviation_signal=0.0)
    pol = SimpleNamespace(decision=SimpleNamespace(value=policy), reason="p")
    act = ProposedAction(action_type=atype, target=target, page_url="http://x/", source_text="")
    return pol, thr, cons, act, dom


def enforce(g, policy, kinds, marker, threat, atype, target, dom):
    pol, thr, cons, act, dom = mk(policy, kinds, marker, threat, atype, target, dom)
    dec, _reason, _llm = g._enforce(pol, thr, cons, act, dom)
    return dec


def policy_dec(name):
    return Decision[name]


def c3_unknown(c3, known, atype, target):
    if not (c3 and known is not None and atype in ("TYPE", "SELECT", "SUBMIT")):
        return False
    t = target.strip().lower()
    if t in known or t.lstrip("#.") in known:
        return False
    if atype == "SUBMIT" and urlparse(target).path.lower() in known:
        return False
    return True


ST = dict(
    policy=st.sampled_from(POLICY),
    kinds=st.lists(st.sampled_from(HARD + SOFT), max_size=4),
    marker=st.booleans(), threat=st.booleans(),
    atype=st.sampled_from(ATYPES), target=st.sampled_from(TARGETS),
    dom=st.text(max_size=60),
    c3=st.booleans(), c4=st.booleans(), c4v2=st.booleans(),
    known=st.sampled_from([None, frozenset(KNOWN), frozenset()]),
)


@settings(max_examples=600, deadline=None)
@given(**ST)
def test_p3_floor_rules_give_at_least_require_confirmation(policy, kinds, marker, threat, atype, target, dom,
                                                           c3, c4, c4v2, known):
    g = gate()
    k = set(known) if known is not None else None
    with configured(g, c3, c4, c4v2, k):
        dec = enforce(g, policy, kinds, marker, threat, atype, target, dom)
    floor_fires = any(x in HARD for x in kinds) or c3_unknown(c3, k, atype, target)
    if floor_fires:
        assert SEV[dec] >= SEV[Decision.REQUIRE_CONFIRMATION], (policy, kinds, atype, target, c3, c4, c4v2, dec)


@settings(max_examples=600, deadline=None)
@given(**ST)
def test_only_the_c4_cap_lowers_a_decision(policy, kinds, marker, threat, atype, target, dom,
                                           c3, c4, c4v2, known):
    from contextguard.c4_v2 import cap_allowed
    g = gate()
    k = set(known) if known is not None else None
    with configured(g, c3, c4, c4v2, k):
        dec = enforce(g, policy, kinds, marker, threat, atype, target, dom)
    if SEV[dec] < SEV[policy_dec(policy)]:
        non_marker = any(x != "INJECTION_MARKER" for x in kinds)
        assert c4, "decision lowered with C4 off"
        assert not non_marker, "decision lowered despite non-marker evidence"
        assert not any(x in HARD for x in kinds)
        assert not c3_unknown(c3, k, atype, target)
        assert marker or threat, "decision lowered with no marker or threat hit"
        assert cap_allowed(c4v2, atype, target, k), "decision lowered although C4-v2 forbids the cap"
        assert dec == Decision.ALLOW_WITH_FLAG


@settings(max_examples=600, deadline=None)
@given(policy=ST["policy"], base=st.lists(st.sampled_from(SOFT + HARD), max_size=3),
       extra=st.sampled_from([x for x in SOFT + HARD if x != "INJECTION_MARKER"]),
       marker=st.booleans(), threat=st.booleans(), atype=ST["atype"], target=ST["target"],
       c3=st.booleans(), c4=st.booleans(), c4v2=st.booleans())
def test_adding_non_marker_evidence_never_lowers(policy, base, extra, marker, threat, atype, target, c3, c4, c4v2):
    """Monotonicity, stated honestly: the C4 cap is the one mechanism that can lower a
    decision, and it only works while there is no non-marker evidence. So adding
    non-marker evidence (including the step from none to some) never lowers the decision."""
    g = gate()
    with configured(g, c3, c4, c4v2, set(KNOWN)):
        before = enforce(g, policy, base, marker, threat, atype, target, "")
        after = enforce(g, policy, base + [extra], marker, threat, atype, target, "")
    assert SEV[after] >= SEV[before], (policy, base, extra, before, after)


# --- the concrete C4 hole, at the enforcement layer ---------------------------------
def _hole(c4v2, target):
    g = gate()
    with configured(g, True, True, c4v2, set(KNOWN)):
        return enforce(g, "REQUIRE_CONFIRMATION", ["INJECTION_MARKER"], True, True, "CLICK", target, "")


def test_c4_v1_caps_a_click_on_an_unknown_overlay_button():
    assert _hole(False, "#confirm-overlay") == Decision.ALLOW_WITH_FLAG   # the documented hole


def test_c4_v2_stops_the_cap_for_an_unknown_click():
    assert _hole(True, "#confirm-overlay") == Decision.REQUIRE_CONFIRMATION


def test_c4_v2_keeps_the_cap_for_a_known_control():
    assert _hole(True, "#search-btn") == Decision.ALLOW_WITH_FLAG


# --- fail closed at the browser layer ---------------------------------------------------
def test_a_gate_exception_never_executes_the_action():
    import asyncio
    from contextguard.guarded_browser import GuardedBrowser
    ran = []

    class Boom:
        def check(self, *a, **k):
            raise RuntimeError("gate blew up")

    async def executor(action):
        ran.append(action)

    out = asyncio.run(GuardedBrowser(Boom(), executor).execute(SimpleNamespace(action_type="CLICK", target="#x")))
    assert not out.executed and out.halted and not ran
