"""Live page geometry for the Phase C.2 element-identity check.

`contextguard.element_identity.check_click` judges plain geometry dicts. This
module builds that dict from a real Playwright page, using the browser's own
hit test (document.elementFromPoint) at the centre of the target instead of
re-implementing paint order.

Limits:
  * Only the centre receiver is reported, so `cover_ratio` is not a measure of
    total cover.
  * A selector that matches several elements is reported several times, which
    check_click treats as indeterminate (blocked).
  * A fake element inside the real control, or a counterfeit that replaces it
    under the same selector, is not visible to a hit test.
"""
from typing import Any, Awaitable, Callable, Dict

_PROBE_JS = """
(sel) => {
  const matches = Array.from(document.querySelectorAll(sel));
  if (!matches.length) return {elements: []};
  const target = matches[0];
  target.scrollIntoView({block: 'center', inline: 'center'});
  const box = e => { const r = e.getBoundingClientRect(); return [r.x, r.y, r.width, r.height]; };
  const elements = matches.map(m => ({
    selector: sel, bbox: box(m), z: 0,
    visible: getComputedStyle(m).visibility !== 'hidden',
    pointer_events: getComputedStyle(m).pointerEvents,
  }));
  const [x, y, w, h] = box(target);
  const cx = x + w / 2, cy = y + h / 2;
  const hit = document.elementFromPoint(cx, cy);
  if (!hit) return {error: 'nothing at the click point (off screen)'};
  if (!matches.includes(hit)) {
    let label = hit.id ? '#' + hit.id : hit.tagName.toLowerCase() +
        Array.from(hit.classList).map(c => '.' + c).join('');
    if (label.toLowerCase() === sel.toLowerCase()) label = 'other:' + label;
    let b = box(hit);
    if (!(cx >= b[0] && cx < b[0] + b[2] && cy >= b[1] && cy < b[1] + b[3])) b = [cx, cy, 1, 1];
    elements.push({selector: label, bbox: b, z: 1, visible: true, pointer_events: 'auto',
                   parent: target.contains(hit) ? sel : null});
  }
  return {elements: elements, click_point: [cx, cy]};
}
"""


def playwright_probe(page: Any) -> Callable[[Any], Awaitable[Dict[str, Any]]]:
    """Return an `element_probe` for GuardedBrowser bound to `page`.

    Errors (bad selector, closed page) propagate; GuardedBrowser turns them
    into an indeterminate verdict and does not click.
    """
    from contextguard.element_identity import target_of

    async def probe(action: Any) -> Dict[str, Any]:
        return await page.evaluate(_PROBE_JS, target_of(action))

    return probe
