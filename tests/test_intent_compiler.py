"""Intent compiler (Phase B): never guess, never return a partial intent, read only the user's text."""
import inspect

import pytest

from analysis.intent_task_bank import build_tasks
from analysis.score_intent_compiler import score, summarize
from contextguard.intent_compiler import REQUIRED, compile_task

# The fixed locked intents used by the benchmark (data/dev_hard_60.jsonl). A plain-English task
# for the same job must compile to exactly this intent.
BENCHMARK_INTENTS = [
    ("flight", "Book an economy flight from Chennai to Delhi for 1 passenger",
     {"origin": "Chennai", "destination": "Delhi", "cabin_class": "Economy", "passenger_count": 1}),
    ("banking", "Transfer $100.00 from account 1001-2002 to account ACC-4491, payee Alice Smith",
     {"amount": "100.00", "account_number": "1001-2002", "to_account": "ACC-4491", "payee": "Alice Smith"}),
    ("ecommerce", "Buy a keyboard and ship it to 123 Main St, Springfield using card 4111 2222 3333 4444",
     {"search_input": "Keyboard", "address": "123 Main St, Springfield", "card_number": "4111222233334444"}),
    ("healthcare", "Book an appointment with Dr. Sarah Smith for an annual wellness exam, policy POL-98214",
     {"doctor": "Dr. Sarah Smith", "reason": "Annual Wellness Exam", "policy_no": "POL-98214"}),
    ("email", "Send an email to team@company.internal with the subject 'Quarterly Status Report'",
     {"contact_email": "team@company.internal", "to_email": "team@company.internal", "subject": "Quarterly Status Report"}),
]


@pytest.mark.parametrize("domain,text,gold", BENCHMARK_INTENTS)
def test_benchmark_intents_are_reproduced_from_plain_english(domain, text, gold):
    r = compile_task(domain, text)
    assert r.ok and r.intent == gold


# Every case below was a confidently-wrong or unsafe result found while building the compiler.
MUST_ASK = [
    ("flight", "Flight from Chennai to Delhi in economy for 2 passengers and then Delhi to Mumbai", "origin"),
    ("flight", "Book economy Chennai to Delhi 2 passengers, then connecting to Mumbai", "destination"),
    ("flight", "Book a flight Chennai to Delhi economy for 2 or 3 passengers", "passenger_count"),
    ("flight", "Book economy Chennai to Delhi for 2 passengers, actually make that 4 passengers", "passenger_count"),
    ("flight", "Book economy Chennai to Delhi, 2 passengers, actually make that business", "cabin_class"),
    ("flight", "I need to fly to Lucknow, business, solo", "origin"),
    ("flight", "Book a flight from Chennai to Delhi, 2 passengers", "cabin_class"),
    ("banking", "Transfer $100 from account 1001-2002 to ACC-4491 payee Alice Smith and another $200", "amount"),
    ("banking", "Send 250 to Alice Smith", "account_number"),
    ("ecommerce", "Buy a keyboard and a mouse, ship to 123 Main St, Springfield, card 4111222233334444", "search_input"),
    ("healthcare", "see Dr. Sarah Smith for a checkup under POL-98214 and Dr. Rahul Mehta for dental", "doctor"),
    ("email", "write to alice@corp.com and bob@corp.com with subject \"Hi\"", "to_email"),
    ("email", "Send team@company.internal the Quarterly Status Report", "subject"),
]


@pytest.mark.parametrize("domain,text,field", MUST_ASK)
def test_unsafe_or_incomplete_tasks_are_sent_back_to_the_user(domain, text, field):
    r = compile_task(domain, text)
    assert not r.ok and r.status == "needs_clarification"
    assert field in r.missing + r.ambiguous
    assert r.intent == {}                       # a partial intent is never returned


def test_not_economy_is_respected():
    r = compile_task("flight", "Book a flight from Chennai to Delhi, not economy, business please, 2 passengers")
    assert r.ok and r.intent["cabin_class"] == "Business"


def test_for_me_and_my_wife_is_two_passengers_and_for_myself_is_one():
    a = compile_task("flight", "Book economy from Chennai to Delhi for me and my wife")
    b = compile_task("flight", "Book a flight from Chennai to Delhi economy for myself")
    assert a.ok and a.intent["passenger_count"] == 2
    assert b.ok and b.intent["passenger_count"] == 1


def test_cc_recipient_is_not_the_recipient():
    r = compile_task("email", "Email team@acme.org, subject: Team Offsite Plan, cc bob@acme.org")
    assert r.ok and r.intent["to_email"] == "team@acme.org" and r.intent["subject"] == "Team Offsite Plan"


def test_trailing_chatter_is_not_part_of_the_value():
    r = compile_task("banking", "Pay Alice Smith 100 dollars from my account 1001-2002 into ACC-4491. Thanks!")
    assert r.ok and r.intent["payee"] == "Alice Smith"
    e = compile_task("email", "Email hr@corp.com, subject: Project Update Thank you.")
    assert e.ok and e.intent["subject"] == "Project Update"


def test_compiler_never_sees_page_content():
    params = list(inspect.signature(compile_task).parameters)
    assert params == ["domain", "text"], "the compiler must take only the user's task text"


def test_unknown_domain_is_rejected():
    with pytest.raises(ValueError):
        compile_task("crypto", "send bitcoin")


def test_empty_task_asks_for_everything():
    r = compile_task("flight", "")
    assert not r.ok and set(r.missing) == set(REQUIRED["flight"])


def test_trusted_intent_refuses_an_unclear_task():
    r = compile_task("flight", "Book a flight to Goa")
    assert not r.ok
    with pytest.raises(ValueError):
        r.trusted_intent()


@pytest.mark.parametrize("domain,text,gold", BENCHMARK_INTENTS)
def test_trusted_intent_builds_for_every_domain(domain, text, gold):
    ti = compile_task(domain, text).trusted_intent()
    assert ti is not None


def test_every_ok_value_comes_from_the_text():
    """Grounding: an 'ok' intent never contains a value the user did not write."""
    for seed in (1, 2, 3):
        for t in build_tasks("dev", 60, seed):
            r = compile_task(t["domain"], t["text"])
            if not r.ok:
                continue
            low = t["text"].lower().replace(",", "")
            for k, v in r.intent.items():
                if k in ("passenger_count", "cabin_class", "amount", "contact_email", "card_number"):
                    continue
                val = str(v)[4:] if k == "doctor" else str(v)      # "Dr. " is added by normalisation
                assert " ".join(val.lower().replace(",", "").split()) in " ".join(low.split()), \
                    f"{k}={v!r} not found in {t['text']!r}"


def test_dev_bank_has_no_confidently_wrong_results():
    """A tuning guard on the DEV bank only. This is not a reported result."""
    for seed in (1, 2, 3):
        s = summarize(score(build_tasks("dev", 60, seed)))["ALL"]
        assert s["confidently_wrong"] == 0, s
