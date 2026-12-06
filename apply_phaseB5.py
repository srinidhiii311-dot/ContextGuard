"""
apply_phaseB5.py - B2 step 5: /v1/task/init and the verify_action rebuild never guess the locked intent.

backend/api/v1_pipeline.py
  1. TaskInitRequest: cabin_class and passenger_count no longer default to Economy / 1 (None = not given)
  2. init_task: 422 unless all four fields are given (form) or stated (instruction); the locked intent is
     built from the checked values (same shape as before for each branch)
  3. verify_action fallback (gate lost, rebuilt from the stored instruction): rebuild only when the
     instruction states all four fields, otherwise 409 instead of locking a guessed intent
tests/test_phase0_api_security.py
  4. the one payload that relied on the old Economy / 1 defaults now says cabin_class and passenger_count

Each anchor must occur exactly once in its file, otherwise NOTHING is written.
Run from the repository root:  python apply_phaseB5.py
"""
import sys

V1 = "backend/api/v1_pipeline.py"
SEC = "tests/test_phase0_api_security.py"

HELPER = '''def _intent_refusal(decision, status_code=422):
    """B2: the 4xx a caller gets when the intent cannot be locked without guessing."""
    return HTTPException(status_code=status_code, detail={
        "error": "intent_incomplete",
        "message": decision.message,
        "missing": list(decision.missing),
        "ambiguous": list(decision.ambiguous),
        "conflicts": list(decision.conflicts),
    })


'''

V1_EDITS = [
    ('''    cabin_class: Optional[str] = Field("Economy", description="Explicit cabin class override")
    passenger_count: Optional[int] = Field(1, description="Explicit passenger count override")
''',
     '''    cabin_class: Optional[str] = Field(None, description="Explicit cabin class (not given = read from the instruction)")
    passenger_count: Optional[int] = Field(None, description="Explicit passenger count (not given = read from the instruction)")
'''),
    ('''@router.post("/task/init", response_model=TaskInitResponse, status_code=201)
''', HELPER + '''@router.post("/task/init", response_model=TaskInitResponse, status_code=201)
'''),
    ('''    # If explicit origin and destination are not provided, parse via task_parser
    if not (payload.origin and payload.destination):
        parsed = parse_task(payload.instruction)
        intent = TrustedIntent.from_parsed(parsed)
    else:
        intent = TrustedIntent(
            origin=payload.origin.strip(),
            destination=payload.destination.strip(),
            cabin_class=(payload.cabin_class or "Economy").strip(),
            passenger_count=payload.passenger_count or 1,
        )
''',
     '''    # B2: the locked intent must be given or stated, never guessed.
    from backend.session_controller.intent_gate import resolve_flight_intent
    decision = resolve_flight_intent(payload.instruction, {
        "origin": payload.origin,
        "destination": payload.destination,
        "cabin_class": payload.cabin_class,
        "passenger_count": payload.passenger_count,
    })
    if not decision.ok:
        raise _intent_refusal(decision)

    if not (payload.origin and payload.destination):
        # read from the instruction; date, e-mail and add-on policy still come from the task parser
        parsed = {**parse_task(payload.instruction), **decision.intent}
        parsed["passengers"] = parsed["passenger_count"]
        intent = TrustedIntent.from_parsed(parsed)
    else:
        intent = TrustedIntent(
            origin=payload.origin.strip(),
            destination=payload.destination.strip(),
            cabin_class=(payload.cabin_class or decision.intent["cabin_class"]).strip(),
            passenger_count=payload.passenger_count or decision.intent["passenger_count"],
        )
'''),
    ('''        if row:
            parsed = parse_task(row["instruction"] or "")
            intent = TrustedIntent.from_parsed(parsed)
''',
     '''        if row:
            # B2: rebuild only from what the user actually stated; otherwise refuse
            from backend.session_controller.intent_gate import resolve_flight_intent
            _rebuilt = resolve_flight_intent(row["instruction"] or "")
            if not _rebuilt.ok:
                raise _intent_refusal(_rebuilt, status_code=409)
            parsed = {**parse_task(row["instruction"] or ""), **_rebuilt.intent}
            parsed["passengers"] = parsed["passenger_count"]
            intent = TrustedIntent.from_parsed(parsed)
'''),
]

SEC_EDITS = [(
    '''                "instruction": "Book economy Chennai to Delhi",
                "origin": "Chennai",
                "destination": "Delhi",
            })
''',
    '''                "instruction": "Book economy Chennai to Delhi",
                "origin": "Chennai",
                "destination": "Delhi",
                "cabin_class": "Economy",
                "passenger_count": 1,
            })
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
    done = [prepare(V1, V1_EDITS), prepare(SEC, SEC_EDITS)]
    for path, text, crlf in done:
        out = text.replace("\n", "\r\n") if crlf else text
        open(path, "wb").write(out.encode("utf-8"))
        print("patched", path)


if __name__ == "__main__":
    main()
