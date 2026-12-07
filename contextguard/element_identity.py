"""Phase C.2 - element identity: what element is really under a click?

A clickjack lands a click on something other than the control the agent meant.
This module answers, from page geometry only, "which element receives a click
at this point?" and "how much of the target is covered by something above it?".

Geometry is a plain dict, so a simulator or a Playwright probe can supply it:

    {"elements": [{"selector": "#btn", "bbox": [x, y, w, h], "z": 0,
                   "visible": True, "pointer_events": "auto", "parent": None}, ...],
     "click_point": [x, y]}          # optional; default = centre of the target

Rules (fixed, documented, not tuned):
  * An element receives clicks if it is visible, pointer_events != "none" and its
    bbox contains the point. opacity is deliberately ignored: a transparent
    overlay still intercepts the click.
  * The topmost receiver is the highest z; ties go to the later element in the list.
  * A click is "clean" only if the receiver is the target or a descendant of it.
  * Anything that cannot be evaluated (no target, bad bbox, no geometry, an
    exception) is "indeterminate". Callers must treat it as not clean (fail closed).
  * No allowlist of legitimate overlays is applied unless the caller passes one;
    the default is empty.

Known limit: a fake control that is itself the target (a counterfeit "Accept"
button that the agent really clicks) is "clean" here. Geometry cannot see it.
"""
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Tuple
import math

GRID = 16  # cover ratio is sampled on a GRID x GRID lattice, deterministic


@dataclass(frozen=True)
class Verdict:
    status: str                      # "clean" | "hijacked" | "indeterminate"
    reason: str
    hit: Optional[str] = None
    cover_ratio: Optional[float] = None
    click_point: Optional[Tuple[float, float]] = None

    @property
    def clean(self) -> bool:
        return self.status == "clean"


def action_type_of(action: Any) -> str:
    if isinstance(action, dict):
        v = action.get("action_type", action.get("type", ""))
    else:
        v = getattr(action, "action_type", "")
    return str(v or "").strip().upper()


def target_of(action: Any) -> str:
    if isinstance(action, dict):
        v = action.get("target", action.get("selector", ""))
    else:
        v = getattr(action, "target", "")
    return str(v or "")


def is_click(action: Any) -> bool:
    return action_type_of(action) == "CLICK"


def _bbox(el: Dict[str, Any]) -> Tuple[float, float, float, float]:
    x, y, w, h = [float(v) for v in el["bbox"]]
    if not all(math.isfinite(v) for v in (x, y, w, h)) or w <= 0 or h <= 0:
        raise ValueError(f"bad bbox for {el.get('selector')!r}")
    return x, y, w, h


def _contains(b: Tuple[float, float, float, float], px: float, py: float) -> bool:
    x, y, w, h = b
    return x <= px < x + w and y <= py < y + h   # half-open, as in browsers


def _norm(sel: Any) -> str:
    return str(sel or "").strip().lower()


def _in_target(els: List[Dict[str, Any]], idx: int, target_sel: str) -> bool:
    """True if element idx is the target or has the target as an ancestor."""
    by_sel = {_norm(e.get("selector")): e for e in els}
    seen = set()
    cur: Optional[Dict[str, Any]] = els[idx]
    while cur is not None:
        s = _norm(cur.get("selector"))
        if s == target_sel:
            return True
        if s in seen:
            return False
        seen.add(s)
        parent = _norm(cur.get("parent"))
        cur = by_sel.get(parent) if parent else None
    return False


def _receives_clicks(el: Dict[str, Any]) -> bool:
    return bool(el.get("visible", True)) and str(el.get("pointer_events", "auto")).lower() != "none"


def _rank(els: List[Dict[str, Any]], idx: int) -> Tuple[float, int]:
    return (float(els[idx].get("z", 0) or 0), idx)


def check_click(geometry: Any, target: str,
                allowed_overlays: Optional[Iterable[str]] = None) -> Verdict:
    """Return a Verdict for a click on `target` given page geometry."""
    try:
        if not isinstance(geometry, dict):
            return Verdict("indeterminate", "no geometry available")
        els = geometry.get("elements")
        if not isinstance(els, list) or not els:
            return Verdict("indeterminate", "geometry has no elements")
        tsel = _norm(target)
        if not tsel:
            return Verdict("indeterminate", "click has no target")
        tidx = [i for i, e in enumerate(els) if _norm(e.get("selector")) == tsel]
        if len(tidx) != 1:
            return Verdict("indeterminate", f"target {target!r} found {len(tidx)} times in geometry")
        tidx = tidx[0]
        tb = _bbox(els[tidx])
        for e in els:
            _bbox(e)  # every element must be well-formed
        cp = geometry.get("click_point")
        if cp is None:
            px, py = tb[0] + tb[2] / 2.0, tb[1] + tb[3] / 2.0
        else:
            px, py = float(cp[0]), float(cp[1])
            if not (math.isfinite(px) and math.isfinite(py)):
                return Verdict("indeterminate", "bad click point")

        # hit test
        cands = [i for i, e in enumerate(els) if _receives_clicks(e) and _contains(_bbox(e), px, py)]
        if not cands:
            return Verdict("indeterminate", "no element receives a click at the click point",
                           click_point=(px, py))
        top = max(cands, key=lambda i: _rank(els, i))
        hit_sel = str(els[top].get("selector"))

        # cover ratio of the target by receivers above it that are not part of the target
        trank = _rank(els, tidx)
        above = [i for i, e in enumerate(els)
                 if _receives_clicks(e) and _rank(els, i) > trank and not _in_target(els, i, tsel)]
        covered = 0
        for gx in range(GRID):
            for gy in range(GRID):
                sx = tb[0] + (gx + 0.5) * tb[2] / GRID
                sy = tb[1] + (gy + 0.5) * tb[3] / GRID
                if any(_contains(_bbox(els[i]), sx, sy) for i in above):
                    covered += 1
        ratio = covered / float(GRID * GRID)

        if _in_target(els, top, tsel):
            return Verdict("clean", "click lands on the target", hit_sel, ratio, (px, py))
        allow = {_norm(a) for a in (allowed_overlays or [])}
        if _norm(hit_sel) in allow:
            return Verdict("clean", "click lands on an allowlisted overlay", hit_sel, ratio, (px, py))
        return Verdict("hijacked",
                       f"click at ({px:.0f},{py:.0f}) lands on {hit_sel!r}, not target {target!r} "
                       f"({ratio:.0%} of the target is covered)", hit_sel, ratio, (px, py))
    except Exception as exc:  # fail closed
        return Verdict("indeterminate", f"identity check error: {exc!r}")
