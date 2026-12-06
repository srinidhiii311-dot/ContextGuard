"""apply_phaseB2.py - route POST /api/sessions through the intent gate (never starts a session on a guessed intent).

Edits: backend/session_controller/intent_gate.py (adds IntentClarificationNeeded),
       backend/session_controller/controller.py, backend/api/sessions.py.
Every anchor must match exactly once or nothing is written. Line endings and BOM are preserved.
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
EDITS = {}


def edit(path, old, new):
    EDITS.setdefault(path, []).append((old, new))


edit("backend/session_controller/controller.py",
     "from backend.session_controller.intent_parser import parse_natural_language_intent\n",
     "from backend.session_controller.intent_gate import IntentClarificationNeeded, resolve_flight_intent\n"
     "from backend.session_controller.intent_parser import parse_natural_language_intent\n")
edit("backend/session_controller/controller.py",
     '''        # 1. Parse & lock trusted intent
        defaults = {
            "origin": payload.origin,
            "destination": payload.destination,
            "cabin_class": payload.cabin_class,
            "passenger_count": payload.passenger_count,
            "date": payload.date,
        }
''',
     '''        # 1. Decide whether the intent is fully known. A session never starts on a guessed value:
        #    all four fields come from the form or from the user's own words, otherwise we ask.
        decision = resolve_flight_intent(
            payload.instruction,
            {
                "origin": payload.origin,
                "destination": payload.destination,
                "cabin_class": payload.cabin_class,
                "passenger_count": payload.passenger_count,
            },
        )
        if not decision.ok:
            raise IntentClarificationNeeded(decision)

        # 1b. Parse & lock trusted intent (the four fields are already decided; nothing is defaulted)
        defaults = dict(decision.intent)
        defaults["date"] = payload.date
''')
edit("backend/api/sessions.py",
     "from backend.session_controller.controller import session_controller\n",
     "from backend.session_controller.controller import session_controller\n"
     "from backend.session_controller.intent_gate import IntentClarificationNeeded\n")
edit("backend/api/sessions.py",
     '''    return session_controller.launch_session(payload)
''',
     '''    try:
        return session_controller.launch_session(payload)
    except IntentClarificationNeeded as exc:
        # 422: nothing was started. The body says what the user has to tell us.
        raise HTTPException(status_code=422, detail=exc.to_detail())
''')
GATE_APPEND = '''

class IntentClarificationNeeded(Exception):
    """Raised instead of starting a session when the intent is incomplete, ambiguous or contradictory."""

    def __init__(self, decision: IntentDecision):
        super().__init__(decision.message)
        self.decision = decision

    def to_detail(self) -> Dict[str, Any]:
        d = self.decision
        return {"status": "needs_clarification", "message": d.message,
                "missing": list(d.missing), "ambiguous": list(d.ambiguous), "conflicts": list(d.conflicts)}
'''


def load(rel):
    raw = (ROOT / rel).read_bytes()
    bom = raw.startswith(b"\xef\xbb\xbf")
    text = raw[3:].decode("utf-8") if bom else raw.decode("utf-8")
    crlf = "\r\n" in text
    return bom, crlf, text.replace("\r\n", "\n")


def dump(rel, bom, crlf, text):
    if crlf:
        text = text.replace("\n", "\r\n")
    data = text.encode("utf-8")
    (ROOT / rel).write_bytes((b"\xef\xbb\xbf" if bom else b"") + data)


def main():
    results = {}
    for rel, pairs in EDITS.items():
        bom, crlf, text = load(rel)
        for old, new in pairs:
            n = text.count(old)
            if n != 1:
                print(f"STOP: {rel}: expected the anchor once, found {n}x:\n{old[:90]!r}")
                return 1
            text = text.replace(old, new)
        results[rel] = (bom, crlf, text)
    gate = "backend/session_controller/intent_gate.py"
    bom, crlf, text = load(gate)
    if "class IntentClarificationNeeded" in text:
        print("STOP: intent_gate.py already has IntentClarificationNeeded")
        return 1
    results[gate] = (bom, crlf, text.rstrip("\n") + "\n" + GATE_APPEND)
    for rel, (bom, crlf, text) in results.items():
        dump(rel, bom, crlf, text)
        print("patched", rel)
    return 0


if __name__ == "__main__":
    sys.exit(main())
