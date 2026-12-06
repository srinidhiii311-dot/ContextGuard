"""The live-path gate: a session starts only when all four fields are known, and nothing is invented."""
import re
from pathlib import Path

import pytest

from backend.session_controller.intent_gate import FIELDS, resolve_flight_intent

FORM = {"origin": "Pune", "destination": "Goa", "cabin_class": "Business", "passenger_count": 2}


def test_all_four_form_fields_start_a_session():
    d = resolve_flight_intent("anything", FORM)
    assert d.ok and d.source == "form" and d.intent == FORM


def test_a_complete_sentence_starts_a_session():
    d = resolve_flight_intent("book 2 business seats from Pune to Goa", None)
    assert d.ok and d.source == "text"
    assert d.intent == {"origin": "Pune", "destination": "Goa", "cabin_class": "Business", "passenger_count": 2}


@pytest.mark.parametrize("text,missing", [
    ("book a flight", {"origin", "destination", "cabin_class", "passenger_count"}),
    ("business from Pune, 2 seats", {"destination"}),
    ("2 seats from Pune to Goa", {"cabin_class"}),
    ("business from Pune to Goa", {"passenger_count"}),
])
def test_missing_fields_are_asked_never_filled_in(text, missing):
    d = resolve_flight_intent(text, None)
    assert not d.ok and d.intent == {}
    assert missing <= set(d.missing + d.ambiguous)
    assert "Chennai" not in str(d) and "Bangalore" not in str(d)


def test_an_unclear_count_is_asked():
    d = resolve_flight_intent("economy Chennai to Delhi for me and my kids", None)
    assert not d.ok and "passenger_count" in d.ambiguous


def test_a_partial_form_does_not_make_up_the_rest():
    d = resolve_flight_intent("book a flight", {"origin": "Pune", "destination": "Goa"})
    assert not d.ok and d.intent == {}


def test_a_partial_form_that_agrees_with_a_complete_sentence_is_fine():
    d = resolve_flight_intent("book 2 business seats from Pune to Goa", {"origin": "Pune"})
    assert d.ok and d.intent["origin"] == "Pune"


def test_form_and_text_that_disagree_do_not_start_a_session():
    d = resolve_flight_intent("book 2 business seats from Pune to Goa", {"destination": "Delhi"})
    assert not d.ok and d.conflicts == ["destination"] and d.intent == {}


def test_all_four_form_fields_that_the_text_contradicts_do_not_start_a_session():
    d = resolve_flight_intent("book 3 business seats from Pune to Goa", FORM)
    assert not d.ok and d.conflicts == ["passenger_count"]


def test_the_form_wins_when_the_text_is_silent_about_a_field():
    d = resolve_flight_intent("please book it", FORM)
    assert d.ok and d.source == "form"


@pytest.mark.parametrize("count", [0, -1, "two", "x"])
def test_a_bad_passenger_count_in_the_form_is_rejected(count):
    d = resolve_flight_intent("book it", dict(FORM, passenger_count=count))
    assert not d.ok and "passenger_count" in d.ambiguous


def test_blank_form_values_count_as_not_given():
    d = resolve_flight_intent("book 2 business seats from Pune to Goa",
                              {"origin": "", "destination": None, "cabin_class": "  ", "passenger_count": None})
    assert d.ok and d.source == "text"


def test_empty_everything_asks_for_all_four():
    d = resolve_flight_intent("", None)
    assert not d.ok and set(FIELDS) <= set(d.missing + d.ambiguous)


def test_the_gate_has_no_default_values_in_its_source():
    src = Path(__file__).resolve().parents[1].joinpath("backend", "session_controller", "intent_gate.py").read_text(encoding="utf-8")
    assert not re.search(r"Chennai|Bangalore|parse_natural_language_intent|task_parser", src)
