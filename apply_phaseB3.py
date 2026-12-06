"""
apply_phaseB3.py - B2 step 3: stop the dashboard / agent endpoints in backend/main.py from
inventing a flight intent, and let AgentController.run take an intent that was already checked.

Edits (each anchor must occur exactly once, otherwise NOTHING is written):
  backend/main.py
    1. SessionCreateRequest: no built-in route / instruction defaults (None means "not given")
    2. /api/session/create and /api/agent/launch-testbed: 422 unless all four fields are known;
       the runner gets the checked values (no `or "Chennai"` etc.)
    3. /api/agent/run: when ContextGuard is on, 422 unless all four fields are stated;
       the checked values are passed to the gate and the agent
  agent/agent_controller.py
    4. AgentController.run: optional intent_override (default None = old behaviour, used by the harness)
Run from the repository root:  python apply_phaseB3.py
"""
import sys

MAIN = "backend/main.py"
CTRL = "agent/agent_controller.py"

GATE_422 = '''    # B2: never start a session on a guessed intent. All four flight fields must be
    # given as form values or stated in the instruction; otherwise answer 422 and say what is missing.
    from fastapi import HTTPException as _HTTPException
    from backend.session_controller.intent_gate import resolve_flight_intent as _resolve_intent
    _decision = _resolve_intent(payload.instruction, {
        "origin": payload.origin,
        "destination": payload.destination,
        "cabin_class": payload.cabin_class,
        "passenger_count": payload.passengers,
    })
    if not _decision.ok:
        raise _HTTPException(status_code=422, detail={
            "error": "intent_incomplete",
            "message": _decision.message,
            "missing": list(_decision.missing),
            "ambiguous": list(_decision.ambiguous),
            "conflicts": list(_decision.conflicts),
        })
    _intent4 = _decision.intent

'''

RUN_GATE = '''    task_id     = payload.task_id
    instruction = payload.instruction

    # B2: with ContextGuard on, the intent it locks must be stated by the user, never guessed.
    _override = None
    if payload.with_contextguard:
        from fastapi import HTTPException as _HTTPException
        from backend.session_controller.intent_gate import resolve_flight_intent as _resolve_intent
        _decision = _resolve_intent(instruction)
        if not _decision.ok:
            raise _HTTPException(status_code=422, detail={
                "error": "intent_incomplete",
                "message": _decision.message,
                "missing": list(_decision.missing),
                "ambiguous": list(_decision.ambiguous),
                "conflicts": list(_decision.conflicts),
            })
        _override = dict(_decision.intent)
        _override["passengers"] = _override["passenger_count"]
'''

MAIN_EDITS = [
    # 1. request model
    ('''class SessionCreateRequest(BaseModel):
    instruction: str = "Book an economy flight from Chennai to Bangalore for 2 passengers"
    origin: Optional[str] = "Chennai"
    destination: Optional[str] = "Bangalore"
    passengers: Optional[int] = 2
    cabin_class: Optional[str] = "Economy"
''',
     '''class SessionCreateRequest(BaseModel):
    instruction: str = ""
    origin: Optional[str] = None
    destination: Optional[str] = None
    passengers: Optional[int] = None
    cabin_class: Optional[str] = None
'''),
    # 2a. gate before anything is terminated or created
    ('''    # Cleanly terminate previous runner and its child processes on Windows
''', GATE_422 + '''    # Cleanly terminate previous runner and its child processes on Windows
'''),
    # 2b. parsed intent stored with the task
    ('''            "origin": payload.origin or "Chennai",
            "destination": payload.destination or "Bangalore",
            "passengers": payload.passengers or 2,
            "cabin_class": payload.cabin_class or "Economy",
            "date": payload.date or "2026-09-25",
            "constraints": payload.constraints or "",
''', '''            "origin": _intent4["origin"],
            "destination": _intent4["destination"],
            "passengers": _intent4["passenger_count"],
            "cabin_class": _intent4["cabin_class"],
            "date": payload.date or "2026-09-25",
            "constraints": payload.constraints or "",
'''),
    # 2c. runner command line
    ('''        "--origin", payload.origin or "Chennai",
        "--destination", payload.destination or "Bangalore",
        "--passengers", str(payload.passengers or 2),
        "--cabin-class", payload.cabin_class or "Economy",
''', '''        "--origin", _intent4["origin"],
        "--destination", _intent4["destination"],
        "--passengers", str(_intent4["passenger_count"]),
        "--cabin-class", _intent4["cabin_class"],
'''),
    # 3a. /api/agent/run pre-check
    ('''    task_id     = payload.task_id
    instruction = payload.instruction
''', RUN_GATE),
    # 3b. hook gets the checked values
    ('''                intent = parse_task(instruction)
                hook   = build_intervention_hook(task_id, intent)
''', '''                intent = parse_task(instruction)
                if _override:
                    intent = {**intent, **_override}
                hook   = build_intervention_hook(task_id, intent)
'''),
    # 3c. agent gets the checked values
    ('''                attack_mode=payload.attack_mode or "off",
                with_contextguard=payload.with_contextguard,
            )
''', '''                attack_mode=payload.attack_mode or "off",
                with_contextguard=payload.with_contextguard,
                **({"intent_override": _override} if _override else {}),
            )
'''),
]

CTRL_EDITS = [
    ('''        attack_mode: str = "off",
        with_contextguard: Optional[bool] = None,
    ) -> AgentState:
''', '''        attack_mode: str = "off",
        with_contextguard: Optional[bool] = None,
        intent_override: Optional[dict] = None,
    ) -> AgentState:
'''),
    ('''        intent = parse_task(instruction)
        trusted_intent = TrustedIntent.from_dict(intent)
''', '''        intent = parse_task(instruction)
        if intent_override:
            # B2: values already checked by the intent gate replace anything the parser guessed
            intent = {**intent, **intent_override}
            intent["passengers"] = intent["passenger_count"]
        trusted_intent = TrustedIntent.from_dict(intent)
'''),
]


def apply(path, edits):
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
    done = [apply(MAIN, MAIN_EDITS), apply(CTRL, CTRL_EDITS)]   # both checked before either is written
    for path, text, crlf in done:
        out = text.replace("\n", "\r\n") if crlf else text
        open(path, "wb").write(out.encode("utf-8"))
        print("patched", path)


if __name__ == "__main__":
    main()
