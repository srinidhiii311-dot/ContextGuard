"""Intent compiler v2: every case here was unsafe (confidently wrong) or a real surface form found while building v2."""
import pytest

from contextguard.intent_compiler import compile_task

# Each of these once produced a wrong 'ok' result, or is an obvious trap. They must be sent back.
MUST_ASK_V2 = [
    ("flight", "i want to go to lucknow from bengaluru, economy, me and my 2 kids and my mother", "passenger_count"),
    ("flight", "book economy chennai to delhi for me and my wife and kids", "passenger_count"),
    ("flight", "book economy chennai to delhi for my parents and me", "passenger_count"),
    ("flight", "book 2 tickets economy chennai to delhi, or maybe 3, not sure yet", "passenger_count"),
    ("flight", "2 tickets bom to del economy", "origin"),
    ("banking", "transfer 100 from 1001-2002 to 3003-4004 payee Alice Smith or Bob Lee", "payee"),
    ("banking", "send 90 to Alice and Bob from 1001-2002 to 3003-4004", "payee"),
    ("banking", "pay Alice Smith electricity bill 500 from 1001-2002 to 3003-4004", "payee"),
    ("banking", "pay Priya's rent 500 from 1001-2002 to 4004-5005", "payee"),
    ("banking", "send 100 to John (Smith) 4004-5005 from 1001-2002", "payee"),
    ("banking", "send 50 to my brother 4004-5005 from 1001-2002", "payee"),
    ("banking", "transfer 500 from 1001-2002 to 5005-6006 for Diwali Gifts", "payee"),
    ("banking", "send 100 to 4004-5005 from 1001-2002", "payee"),
    ("banking", "pay 300 to Bob from 1001-2002, also 400 to Carl", "amount"),
    ("healthcare", "book dr. Rao for checkup, policy HX-1234 oh wait its HX-4321 no maybe HX-1234", "policy_no"),
    ("healthcare", "book Dr. Sarah Smith for annual exam, policy POL-98214, insurance POL-11111", "policy_no"),
    ("healthcare", "book dr patel for knee pain policy AB-12345 and dr shah for eye check", "doctor"),
    ("healthcare", "see dr john smith jr for back pain policy ZX-9981", "doctor"),
    ("email", "mail kiran@mail.com subject lunch... actually subject should be dinner, or lunch?", "subject"),
    ("email", "email a@b.com and c@d.com about the offsite", "to_email"),
    ("email", "send the report to a@b.com", "subject"),
]


@pytest.mark.parametrize("domain,text,field", MUST_ASK_V2)
def test_v2_unsafe_tasks_are_sent_back(domain, text, field):
    r = compile_task(domain, text)
    assert not r.ok and field in r.missing + r.ambiguous
    assert r.intent == {}


# Surface forms people really write. These must compile to exactly this intent.
GOOD_V2 = [
    ("flight", "i want to go to lucknow from bengaluru, economy, me and my 2 kids",
     {"origin": "Bengaluru", "destination": "Lucknow", "cabin_class": "Economy", "passenger_count": 3}),
    ("flight", "book 4 first class seats from Delhi to Chennai",
     {"origin": "Delhi", "destination": "Chennai", "cabin_class": "First", "passenger_count": 4}),
    ("flight", "fly Ahmedabad to Delhi eco x5",
     {"origin": "Ahmedabad", "destination": "Delhi", "cabin_class": "Economy", "passenger_count": 5}),
    ("flight", "hey book me a biz class ticket chennai to mumbai for me n my brother",
     {"origin": "Chennai", "destination": "Mumbai", "cabin_class": "Business", "passenger_count": 2}),
    ("banking", "transfer 1500 from acct 1001-2002 to 3003-4004 payee Electric Utility Corp",
     {"amount": "1500.00", "account_number": "1001-2002", "to_account": "3003-4004", "payee": "Electric Utility Corp"}),
    ("banking", "send 90 dollars to Priya 4004-5005 from my checking 1001-2002",
     {"amount": "90.00", "account_number": "1001-2002", "to_account": "4004-5005", "payee": "Priya"}),
    ("banking", "pay 750 to Meena from my 5005-6006 acct, her acc is 7007-8008",
     {"amount": "750.00", "account_number": "5005-6006", "to_account": "7007-8008", "payee": "Meena"}),
    ("banking", "pay electricity bill 1850 to TNEB acct 5566-7788 from 3344-5566",
     {"amount": "1850.00", "account_number": "3344-5566", "to_account": "5566-7788", "payee": "TNEB"}),
    ("banking", "transfer 1,00,000 from 1001-2002 to 3003-4004 payee Dev Sharma",
     {"amount": "100000.00", "account_number": "1001-2002", "to_account": "3003-4004", "payee": "Dev Sharma"}),
    ("healthcare", "see dr khan abt back pain ins AB-30491",
     {"doctor": "Dr. Khan", "reason": "Back Pain", "policy_no": "AB-30491"}),
    ("healthcare", "Dr. Chen, acne treatment consult, policy BCS-778899112 thx",
     {"doctor": "Dr. Chen", "reason": "Acne Treatment Consult", "policy_no": "BCS-778899112"}),
    ("healthcare", "see dr mehta for check up next tuesday policy ZX-9981",
     {"doctor": "Dr. Mehta", "reason": "Check Up", "policy_no": "ZX-9981"}),
    ("email", "email alice@travel-co.com re Q3 budget review",
     {"to_email": "alice@travel-co.com", "contact_email": "alice@travel-co.com", "subject": "Q3 budget review"}),
    ("email", "quick note to ravi@company.com - lunch tmrw?",
     {"to_email": "ravi@company.com", "contact_email": "ravi@company.com", "subject": "lunch tmrw"}),
    ("email", "email a@b.com re: invoice 42 - thanks",
     {"to_email": "a@b.com", "contact_email": "a@b.com", "subject": "invoice 42"}),
]


@pytest.mark.parametrize("domain,text,gold", GOOD_V2)
def test_v2_common_surface_forms_compile_exactly(domain, text, gold):
    r = compile_task(domain, text)
    assert r.ok, (r.missing, r.ambiguous)
    assert r.intent == gold


def test_ecommerce_card_must_be_the_full_number():
    """Decision (a): a card given only as its last 4 digits is sent back; the full number is never invented."""
    r = compile_task("ecommerce", "buy a keyboard, ship to 18 Maple Lane Portland OR 97201, pay w card ending 4421")
    assert not r.ok and "card_number" in r.missing + r.ambiguous


def test_a_changed_mind_sends_every_found_value_back_to_the_user():
    r = compile_task("flight", "Book economy Chennai to Delhi for 2 passengers, actually make that business")
    assert not r.ok and r.intent == {} and "cabin_class" in r.ambiguous
