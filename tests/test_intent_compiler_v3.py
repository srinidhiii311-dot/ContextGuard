"""
tests/test_intent_compiler_v3.py - regression tests for the four defects the v2 blind run exposed.

The first group are the failing tasks themselves (the blind set is now used for development, so
its score is no longer a clean estimate). The rest are variants, so the fixes are not memorised
strings, and unsafe inputs that must still be sent back to the user.
"""
import pytest

from contextguard.intent_compiler import compile_task


def ok(domain, text, **expect):
    r = compile_task(domain, text)
    assert r.status == "ok", (text, r.missing, r.ambiguous)
    for k, v in expect.items():
        assert r.intent[k] == v, (text, k, r.intent[k], v)
    return r


def asks(domain, text, field):
    r = compile_task(domain, text)
    assert r.status == "needs_clarification", (text, r.intent)
    assert r.intent == {}
    assert field in r.missing + r.ambiguous, (text, r.missing, r.ambiguous)


# ---- 1. an amount with a currency sign and a suffix ----
@pytest.mark.parametrize("text,amount", [
    ("rs 2k frm 3456-7812 to 8123-6497 payee merovi pls", "2000.00"),            # the failing task
    ("send $1.5k from 1001-2002 to ACC-4491 payee Alice Smith", "1500.00"),
    ("transfer rs 2 lakh from 3456-7812 to 8123-6497 payee Meera Rao", "200000.00"),
    ("pay rs 5 thousand from 3456-7812 to 8123-6497 payee Meera Rao", "5000.00"),
    ("transfer Rs. 2,000 from 3456-7812 to 8123-6497 payee Meera Rao", "2000.00"),   # unchanged behaviour
])
def test_currency_prefixed_amount_keeps_its_suffix(text, amount):
    ok("banking", text, amount=amount)


def test_two_different_suffixed_amounts_are_still_ambiguous():
    asks("banking", "rs 2k or rs 3k from 3456-7812 to 8123-6497 payee Meera Rao", "amount")


# ---- 2. count words are not part of a city ----
@pytest.mark.parametrize("text,o,d,cabin,n", [
    ("book 2 pax AMD to GOI premium economy", "AMD", "GOI", "Premium Economy", 2),     # the failing task
    ("need 3 passengers Chennai to Delhi economy", "Chennai", "Delhi", "Economy", 3),
    ("book two pax from Chennai to Delhi business", "Chennai", "Delhi", "Business", 2),
])
def test_passenger_words_do_not_leak_into_the_origin(text, o, d, cabin, n):
    ok("flight", text, origin=o, destination=d, cabin_class=cabin, passenger_count=n)


def test_flight_still_asks_when_the_cabin_is_missing():
    asks("flight", "book 2 pax Chennai to Delhi", "cabin_class")


# ---- 3. an address introduced only by 'to <number> <Name>' ----
@pytest.mark.parametrize("text,addr,card", [
    ("order adjustable bamboo laptop stand to 82 Imaginary Rd Kochi 682099 use card 0000987654321098",
     "82 Imaginary Rd Kochi 682099", "0000987654321098"),                              # the failing tasks
    ("get socks to 12 Dream Lane Jaipur 302099 card 0000 9871 2345 6780",
     "12 Dream Lane Jaipur 302099", "0000987123456780"),
    ("order ceramic bowl to 31 Fable Road Mysuru 570099 use 0000 3141 5926 5358 as card",
     "31 Fable Road Mysuru 570099", "0000314159265358"),
    ("buy a mug to 5 Test Street Pune 411001 card 1111 2222 3333 4444",
     "5 Test Street Pune 411001", "1111222233334444"),
    ("buy a mug ship to 5 Test Street Pune 411001 card 1111 2222 3333 4444",           # the old cue still works
     "5 Test Street Pune 411001", "1111222233334444"),
])
def test_address_after_to_number_is_read_without_the_card_part(text, addr, card):
    ok("ecommerce", text, address=addr, card_number=card)


def test_to_a_person_is_not_an_address():
    asks("ecommerce", "buy 2 mugs to my friend card 1111 2222 3333 4444", "address")


def test_lowercase_text_after_the_number_is_not_taken_as_an_address():
    asks("ecommerce", "buy a mug to 5 test street pune card 1111 2222 3333 4444", "address")


# ---- 4. a reason stated before the booking request ----
@pytest.mark.parametrize("text,reason", [
    ("sore throat pls book dr Nera Voss ins no. XZ-771204", "sore throat"),            # the failing tasks
    ("fever since yesterday book dr Zelvar policy POL-64183", "fever since yesterday"),
    ("for recurring headaches book dr Mira Zavel policy INS-63819", "recurring headaches"),
    ("migraine please schedule dr Rao policy POL-1234", "migraine"),
])
def test_reason_before_the_booking_request(text, reason):
    r = ok("healthcare", text)
    assert r.intent["reason"].lower() == reason
    assert "book" not in r.intent["reason"].lower() and "dr" not in r.intent["reason"].lower().split()


@pytest.mark.parametrize("text", [
    "please book dr Smith policy POL-1234",
    "I need to book dr Smith policy POL-1234",
    "can you book dr Smith policy POL-1234",
])
def test_no_reason_is_still_asked(text):
    asks("healthcare", text, "reason")


def test_hedged_reason_is_still_asked():
    r = compile_task("healthcare", "headache or maybe migraine pls book dr Rao policy POL-1234")
    assert r.status == "needs_clarification"
