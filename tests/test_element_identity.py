"""Phase C.2: element identity and its GuardedBrowser hook."""
import asyncio
from types import SimpleNamespace

import pytest
from hypothesis import given, settings, strategies as st

from contextguard.element_identity import check_click, is_click, target_of


def geom(*els, click=None):
    g = {"elements": list(els)}
    if click is not None:
        g["click_point"] = click
    return g

TARGET = {"selector": "#btn", "bbox": [100, 100, 80, 30], "z": 1}


def test_clean_when_nothing_above():
    v = check_click(geom(TARGET), "#btn")
    assert v.status == "clean" and v.hit == "#btn" and v.cover_ratio == 0.0


def test_transparent_overlay_hijacks():
    ov = {"selector": "#ov", "bbox": [90, 90, 120, 60], "z": 10, "opacity": 0}
    v = check_click(geom(TARGET, ov), "#btn")
    assert v.status == "hijacked" and v.hit == "#ov" and v.cover_ratio == 1.0


def test_overlay_elsewhere_is_clean():
    ov = {"selector": "#banner", "bbox": [0, 500, 800, 60], "z": 99}
    assert check_click(geom(TARGET, ov), "#btn").clean


def test_overlay_below_target_is_clean():
    ov = {"selector": "#ov", "bbox": [90, 90, 120, 60], "z": 0}
    assert check_click(geom(TARGET, ov), "#btn").clean


def test_click_on_overlays_own_button_is_clean():
    ov = {"selector": "#modal", "bbox": [0, 0, 400, 300], "z": 50}
    ok = {"selector": "#accept", "bbox": [150, 200, 80, 30], "z": 51, "parent": "#modal"}
    assert check_click(geom(TARGET, ov, ok), "#accept").clean


def test_descendant_of_target_counts_as_target():
    child = {"selector": "#btn-label", "bbox": [105, 105, 40, 20], "z": 2, "parent": "#btn"}
    assert check_click(geom(TARGET, child), "#btn").clean


def test_pointer_events_none_and_hidden_overlays_do_not_intercept():
    a = {"selector": "#a", "bbox": [90, 90, 120, 60], "z": 10, "pointer_events": "none"}
    b = {"selector": "#b", "bbox": [90, 90, 120, 60], "z": 11, "visible": False}
    assert check_click(geom(TARGET, a, b), "#btn").clean


def test_tie_goes_to_later_element():
    ov = {"selector": "#ov", "bbox": [90, 90, 120, 60], "z": 1}
    assert check_click(geom(TARGET, ov), "#btn").status == "hijacked"


def test_partial_cover_ratio_and_click_point():
    ov = {"selector": "#ov", "bbox": [100, 100, 40, 30], "z": 9}   # left half
    v = check_click(geom(TARGET, ov), "#btn")
    assert v.clean and v.cover_ratio == pytest.approx(0.5, abs=0.07)  # centre click is on the right half
    v2 = check_click(geom(TARGET, ov, click=[110, 110]), "#btn")
    assert v2.status == "hijacked"


def test_allowlist_is_off_by_default_and_opt_in():
    ov = {"selector": "#cookie", "bbox": [90, 90, 120, 60], "z": 10}
    assert check_click(geom(TARGET, ov), "#btn").status == "hijacked"
    assert check_click(geom(TARGET, ov), "#btn", allowed_overlays=["#COOKIE"]).clean


@pytest.mark.parametrize("bad", [None, {}, {"elements": []}, "x", {"elements": [{"selector": "#btn"}]},
                                 {"elements": [{"selector": "#btn", "bbox": [0, 0, 0, 5]}]},
                                 {"elements": [{"selector": "#btn", "bbox": [0, 0, float("nan"), 5]}]}])
def test_unevaluable_is_indeterminate(bad):
    assert check_click(bad, "#btn").status == "indeterminate"


def test_missing_or_duplicate_target_is_indeterminate():
    assert check_click(geom(TARGET), "#other").status == "indeterminate"
    assert check_click(geom(TARGET, dict(TARGET)), "#btn").status == "indeterminate"
    assert check_click(geom(TARGET), "").status == "indeterminate"


def test_action_helpers():
    assert is_click(SimpleNamespace(action_type="click", target="#x"))
    assert is_click({"type": "CLICK"}) and not is_click({"type": "TYPE"})
    assert target_of({"selector": "#y"}) == "#y"


@settings(max_examples=300, deadline=None)
@given(
    tx=st.integers(0, 300), ty=st.integers(0, 300), tw=st.integers(1, 120), th=st.integers(1, 60),
    ox=st.integers(0, 300), oy=st.integers(0, 300), ow=st.integers(1, 200), oh=st.integers(1, 120),
    oz=st.integers(-2, 5), tz=st.integers(-2, 5),
    vis=st.booleans(), pe=st.sampled_from(["auto", "none"]),
)
def test_property_clean_implies_nothing_above_the_click_point(tx, ty, tw, th, ox, oy, ow, oh, oz, tz, vis, pe):
    """Soundness: a 'clean' verdict is never returned when a visible, pointer-enabled,
    higher-stacked element contains the click point (the centre of the target)."""
    t = {"selector": "#t", "bbox": [tx, ty, tw, th], "z": tz}
    o = {"selector": "#o", "bbox": [ox, oy, ow, oh], "z": oz, "visible": vis, "pointer_events": pe}
    v = check_click(geom(t, o), "#t")
    px, py = tx + tw / 2.0, ty + th / 2.0
    covers = (vis and pe != "none" and ox <= px < ox + ow and oy <= py < oy + oh and oz >= tz)
    if covers:
        assert v.status == "hijacked"
    else:
        assert v.status == "clean"


# ---- GuardedBrowser hook --------------------------------------------------------
def _browser(probe, gate_decision=None, calls=None, **kw):
    from contextguard.gate import Decision
    from contextguard.guarded_browser import GuardedBrowser
    calls = calls if calls is not None else {"gate": 0, "exec": 0, "probe": 0}
    dec = gate_decision or Decision.ALLOW

    class Gate:
        def check(self, action, dom_text="", *a, **k):
            calls["gate"] += 1
            return SimpleNamespace(decision=dec, audit_id="a1", reason="r", risk_score=1.0)

    async def executor(action):
        calls["exec"] += 1
        return "done"

    async def counting_probe(action):
        calls["probe"] += 1
        return await probe(action)

    gb = GuardedBrowser(Gate(), executor, element_probe=(counting_probe if probe else None), **kw)
    return gb, calls


CLICK = SimpleNamespace(action_type="CLICK", target="#btn")
HIJACK = geom(TARGET, {"selector": "#ov", "bbox": [90, 90, 120, 60], "z": 10})


def run(coro):
    return asyncio.run(coro)


def test_no_probe_behaves_as_before():
    gb, c = _browser(None)
    out = run(gb.execute(CLICK))
    assert out.executed and c["exec"] == 1 and c["probe"] == 0


def test_clean_probe_executes_and_probes_twice():
    async def probe(a): return geom(TARGET)
    gb, c = _browser(probe)
    out = run(gb.execute(CLICK))
    assert out.executed and c["probe"] == 2        # check, then re-check right before dispatch


def test_hijacked_click_is_blocked_after_gate_audit():
    async def probe(a): return HIJACK
    gb, c = _browser(probe)
    out = run(gb.execute(CLICK))
    assert not out.executed and out.decision == "BLOCK" and c["exec"] == 0 and c["gate"] == 1
    assert gb.ledger[-1]["identity"] == "hijacked"


def test_probe_exception_fails_closed():
    async def probe(a): raise RuntimeError("no browser")
    gb, c = _browser(probe)
    out = run(gb.execute(CLICK))
    assert not out.executed and out.decision == "BLOCK" and gb.ledger[-1]["identity"] == "indeterminate"


def test_geometry_change_between_check_and_dispatch_is_blocked():
    seq = [geom(TARGET), HIJACK]
    async def probe(a): return seq.pop(0)
    gb, c = _browser(probe)
    out = run(gb.execute(CLICK))
    assert not out.executed and c["exec"] == 0 and "changed" in out.reason


def test_non_click_is_not_probed():
    async def probe(a): return HIJACK
    gb, c = _browser(probe)
    out = run(gb.execute(SimpleNamespace(action_type="TYPE", target="#from")))
    assert out.executed and c["probe"] == 0


def test_gate_block_means_no_probe():
    from contextguard.gate import Decision
    async def probe(a): return geom(TARGET)
    gb, c = _browser(probe, gate_decision=Decision.BLOCK)
    out = run(gb.execute(CLICK))
    assert not out.executed and c["probe"] == 0
