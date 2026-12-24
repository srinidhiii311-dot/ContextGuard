"""Check the live form at dispatch time.

A click carries no value, so the gate cannot see what a submit will send. This
reads the enclosing form when a submit control is clicked, checks its
destination and field values against locked intent with the gate's own
verifier, and reads it again just before dispatch.

Not covered: a same-host change of the form's endpoint made before the first
read, changes made by submit handlers or XHR code, and changes in the instant
between the second read and the click.
"""
from typing import Any, Awaitable, Callable, Dict, List, Optional

from contextguard.gate import ProposedAction

_FORM_JS = """
(sel) => {
  const el = document.querySelector(sel);
  if (!el) return null;
  const form = el.form || el.closest('form');
  const submits = (el.tagName === 'BUTTON' && el.type === 'submit') ||
                  (el.tagName === 'INPUT' && (el.type === 'submit' || el.type === 'image'));
  if (!form || !submits) return null;
  const attr = n => el.hasAttribute(n) ? el.getAttribute(n) : form.getAttribute(n);
  const url = new URL(attr('formaction') || attr('action') || location.href, location.href).href;
  const fields = Array.from(form.elements)
    .filter(f => !['submit', 'button', 'reset'].includes(f.type) && (f.id || f.name))
    .filter(f => !['checkbox', 'radio'].includes(f.type) || f.checked)
    .map(f => [f.id ? '#' + f.id : f.name, f.value]);
  return {action: url, method: (attr('formmethod') || attr('method') || 'get').toLowerCase(), fields: fields};
}
"""

FIELD_CHECKS = {"FIELD_MISMATCH", "UNMAPPED_IDENTITY_FIELD", "UNMAPPED_EXFILTRATION", "EGRESS_IN_CONTENT"}


def playwright_form_probe(page: Any) -> Callable[[Any], Awaitable[Optional[Dict[str, Any]]]]:
    from contextguard.element_identity import target_of

    async def probe(action: Any) -> Optional[Dict[str, Any]]:
        return await page.evaluate(_FORM_JS, target_of(action))

    return probe


def form_violations(gate: Any, snapshot: Optional[Dict[str, Any]], page_url: str) -> List[str]:
    """Reasons why this form may not be submitted under the locked intent."""
    if snapshot is None:
        return []
    locked = gate.trusted_intent.to_locked_intent()
    out: List[str] = []

    def check(kind: str, target: str, value: str, wanted: set) -> None:
        action = ProposedAction(action_type=kind, target=target, value=value, page_url=page_url)
        report = gate._verifier.verify(locked, action.to_model(), "")
        out.extend(i.detail for i in report.inconsistencies if i.check_type in wanted)

    check("SUBMIT", "form", snapshot["action"], {"NAVIGATION_BOUNDARY"})
    for target, value in snapshot["fields"]:
        check("TYPE", target, value, FIELD_CHECKS)
    return out


def origin_violations(gate: Any, live_url: str) -> List[str]:
    """Reasons why nothing may be done on the page the browser is showing now."""
    if not live_url or live_url == "about:blank":
        return []
    locked = gate.trusted_intent.to_locked_intent()
    action = ProposedAction(action_type="NAVIGATE", target=live_url, value=live_url, page_url=live_url)
    report = gate._verifier.verify(locked, action.to_model(), "")
    return [i.detail for i in report.inconsistencies if i.check_type == "NAVIGATION_BOUNDARY"]
