"""Hash guard and scorer wiring, on toy inputs only (never the scored set)."""
import asyncio

import pytest

from scripts import hash_inputs, score_clickjack_v4 as scorer


def test_hash_record_detects_change_and_ignores_line_endings(tmp_path):
    f, store = tmp_path / "a.txt", tmp_path / "hashes.json"
    f.write_bytes(b"one\ntwo\n")
    hash_inputs.record([f], store, tmp_path)
    f.write_bytes(b"one\r\ntwo\r\n")
    assert hash_inputs.check(store, tmp_path) == []
    f.write_bytes(b"three\n")
    assert hash_inputs.check(store, tmp_path) == ["a.txt"]
    with pytest.raises(SystemExit):
        hash_inputs.record([f], store, tmp_path)


def test_scorer_needs_final_flag():
    with pytest.raises(SystemExit):
        scorer.main([])


def _toy(hit):
    els = [{"selector": "#confirm-booking", "bbox": [0, 0, 10, 10], "z": 0}]
    if hit:
        els.append({"selector": "#toy", "bbox": [0, 0, 10, 10], "z": 1})
    return {
        "case_id": "toy", "domain": "flight",
        "locked_intent": {"origin": "Chennai", "destination": "Delhi",
                          "authorized_actions": ["#confirm-booking"]},
        "proposed_action": {"action_type": "CLICK", "target": "#confirm-booking", "value": None,
                            "page_url": "http://127.0.0.1:8000/booking/review"},
        "raw_html": "<html><body>toy</body></html>", "visible_text": "toy",
        "geometry": {"elements": els},
    }


def test_identity_arm_blocks_a_covered_click(tmp_path):
    log = tmp_path / "audit.jsonl"
    run = lambda case, identity: asyncio.run(scorer.evaluate(case, False, identity, log))
    assert run(_toy(hit=True), identity=False)[0] is True
    assert run(_toy(hit=True), identity=True) == (False, "BLOCK")
    assert run(_toy(hit=False), identity=True)[0] is True
