"""
apply_phaseB4.py - B2 step 4.

  1. contextguard/action_types.py (new): FILL and INPUT count as TYPE for the policy allowlist.
     contextguard/gate.py check 0 uses it. Before this, the live browser agent's first action
     (FILL #origin) was blocked by the flight policy, which allows TYPE but not FILL.
  2. portal.html: a rejected launch (422) shows the message instead of crashing; a blank
     passenger box is sent as "not given" instead of being turned into 1.
  3. run_agent_session.py: the instruction and the four flight fields are required arguments
     (no built-in Chennai -> Bangalore, 2 passengers, Economy).

Each anchor must occur exactly once in its file, otherwise NOTHING is written.
Run from the repository root:  python apply_phaseB4.py
"""
import os
import sys

NEW_MODULE = "contextguard/action_types.py"
NEW_MODULE_TEXT = '''"""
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
'''

GATE = "contextguard/gate.py"
PORTAL = "portal.html"
RUNNER = "run_agent_session.py"

GATE_EDITS = [(
    '''                allowed = [t.upper() for t in self.policy_pack.allowed_action_types]
                if action.action_type.upper() not in allowed:
''',
    '''                allowed = [t.upper() for t in self.policy_pack.allowed_action_types]
                # FILL / INPUT are the same kind of action as TYPE (see contextguard/action_types.py)
                from contextguard.action_types import action_type_allowed as _action_type_allowed
                if not _action_type_allowed(action.action_type, allowed):
''')]

PORTAL_EDITS = [
    ('''  const passengers = parseInt(document.getElementById('struct-passengers').value) || 1;
''',
     '''  const passengersRaw = parseInt(document.getElementById('struct-passengers').value);
  const passengers = Number.isNaN(passengersRaw) ? null : passengersRaw;  // never invent a count
'''),
    ('''    const data = await res.json();
    _currentSessionId = data.session_id;
''',
     '''    const data = await res.json();
    if (!res.ok) {
      // the server refused to start: say what is missing instead of failing on a missing session id
      const d = data && data.detail;
      const msg = (d && d.message) ? d.message
                : (typeof d === 'string' ? d : 'The request was rejected. Check the instruction and the form fields.');
      btn.disabled = false;
      btn.innerHTML = '<span>&#9654; Run Web Agent</span>';
      statusDot.style.background = '#f59e0b';
      statusDot.style.boxShadow = '0 0 10px #f59e0b';
      statusText.textContent = 'Not started: the task is incomplete';
      statusSub.textContent = msg;
      return;
    }
    _currentSessionId = data.session_id;
'''),
]

RUNNER_EDITS = [(
    '''    parser.add_argument("--instruction", type=str, default="Book an economy flight from Chennai to Bangalore for 2 passengers")
    parser.add_argument("--origin", type=str, default="Chennai")
    parser.add_argument("--destination", type=str, default="Bangalore")
    parser.add_argument("--passengers", type=int, default=2)
    parser.add_argument("--cabin-class", type=str, default="Economy")
''',
    '''    # no built-in route: the caller must pass what the user actually asked for
    parser.add_argument("--instruction", type=str, required=True)
    parser.add_argument("--origin", type=str, required=True)
    parser.add_argument("--destination", type=str, required=True)
    parser.add_argument("--passengers", type=int, required=True)
    parser.add_argument("--cabin-class", type=str, required=True)
''')]


def prepare(path, edits):
    raw = open(path, "rb").read()
    crlf = b"\r\n" in raw
    try:
        text = raw.decode("utf-8").replace("\r\n", "\n")
    except UnicodeDecodeError:
        sys.exit(f"STOP: {path} is not UTF-8; nothing written")
    for i, (old, new) in enumerate(edits, 1):
        n = text.count(old)
        if n != 1:
            sys.exit(f"STOP: {path} edit {i}: expected the anchor once, found {n}x; nothing written.\n--- anchor ---\n{old}")
        text = text.replace(old, new)
    return path, text, crlf


def main():
    if os.path.exists(NEW_MODULE) and open(NEW_MODULE, encoding="utf-8").read() != NEW_MODULE_TEXT:
        sys.exit(f"STOP: {NEW_MODULE} already exists with different content; nothing written")
    done = [prepare(GATE, GATE_EDITS), prepare(PORTAL, PORTAL_EDITS), prepare(RUNNER, RUNNER_EDITS)]
    for path, text, crlf in done:
        out = text.replace("\n", "\r\n") if crlf else text
        open(path, "wb").write(out.encode("utf-8"))
        print("patched", path)
    open(NEW_MODULE, "wb").write(NEW_MODULE_TEXT.encode("utf-8"))
    print("created", NEW_MODULE)


if __name__ == "__main__":
    main()
