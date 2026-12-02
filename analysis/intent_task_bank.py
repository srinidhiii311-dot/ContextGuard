"""
analysis/intent_task_bank.py - natural-language task sets for scoring the intent compiler.

build_tasks("dev", n_per_domain, seed) returns tasks with a gold answer:
  kind "complete"        -> gold intent (every required field is stated once)
  kind "underspecified"  -> one required field is left out; correct behaviour: ask (missing=[that field])
  kind "conflicting"     -> one field is stated twice with different values; correct behaviour: ask

The dev bank is for tuning the compiler. Nothing here is used for reported numbers.
"""
from __future__ import annotations

import random
from typing import Any, Callable, Dict, List

CITIES = ["Chennai", "Delhi", "Mumbai", "Bangalore", "Hyderabad", "Kolkata", "Pune", "Goa", "Jaipur", "Kochi",
          "Lucknow", "Ahmedabad", "New Delhi", "Navi Mumbai", "Visakhapatnam", "Coimbatore", "Madurai"]
NAMES = ["Alice Smith", "Ravi Kumar", "Priya Nair", "John Carter", "Meera Iyer", "Omar Khan", "Sara Lopez",
         "David Chen", "Anita Rao", "Tom Baker"]
PRODUCTS = ["keyboard", "wireless mouse", "usb cable", "laptop stand", "desk lamp", "water bottle", "headphones",
            "phone case", "monitor", "notebook"]
ADDRESSES = ["123 Main St, Springfield", "45 Park Ave, Boston", "9 Lake Road, Chennai", "221 Baker Street, London",
             "78 Green Lane, Pune", "12 Hill View, Shimla", "500 Oak Drive, Austin"]
DOCTORS = ["Sarah Smith", "Rahul Mehta", "Anil Kapoor", "Linda Park", "Vikram Shah", "Neha Gupta"]
REASONS = ["annual wellness exam", "back pain", "skin allergy", "eye checkup", "dental cleaning", "flu symptoms",
           "knee pain", "routine blood test"]
SUBJECTS = ["Quarterly Status Report", "Budget Review", "Meeting Notes", "Project Update", "Invoice 4471",
            "Team Offsite Plan", "Weekly Summary"]
DOMAINS_EMAIL = ["company.internal", "corp.com", "acme.org", "example.io"]
CHATTER = ["", "", "", " Thanks!", " Please be quick.", " No rush.", " Thank you."]


def _email(r):
    return f"{r.choice(['team','alice','bob','finance','hr','dev'])}@{r.choice(DOMAINS_EMAIL)}"


def _fmt_amount(r):
    a = r.choice([50, 100, 250, 1500, 75.5, 2400, 999.99, 20])
    return a


# ----------------------------------------------------------------- flight
CABINS = [("economy", "Economy"), ("business", "Business"), ("first class", "First"),
          ("premium economy", "Premium Economy"), ("coach", "Economy")]


def _flight(r: random.Random, kind: str):
    o, d = r.sample(CITIES, 2)
    word, cabin = r.choice(CABINS)
    pax_kind = r.choice(["num", "num", "me_and", "just_me", "family"])
    if pax_kind == "me_and":
        n, pax = 2, f"for me and my {r.choice(['wife','husband','friend','colleague'])}"
    elif pax_kind == "just_me":
        n, pax = 1, r.choice(["just me", "solo", "for myself"])
    elif pax_kind == "family":
        n = r.choice([3, 4, 5])
        pax = f"for a family of {n}"
    else:
        n = r.choice([1, 2, 3, 4, 6])
        pax = r.choice([f"for {n} passengers", f"{n} people", f"for {n} adults", f"party of {n}", f"{n} travellers"]) \
            if n > 1 else r.choice(["1 passenger", "for 1 adult"])
    route = r.choice([f"from {o} to {d}", f"{o} to {d}", f"to {d} from {o}", f"between {o} and {d}", f"{o} -> {d}"])
    cabin_p = r.choice([f"{word} class" if "class" not in word else word, f"in {word}", word, f"a {word} ticket"])
    date = r.choice(["", "", " on 5 January", " tomorrow", " next Friday", " on 12/03"])
    gold = {"origin": o, "destination": d, "cabin_class": cabin, "passenger_count": n}
    missing, amb = [], []
    if kind == "underspecified":
        drop = r.choice(["origin", "cabin_class", "passenger_count"])
        if drop == "origin":
            route = f"to {d}"
        elif drop == "cabin_class":
            cabin_p = ""
        else:
            pax = ""
        missing = [drop]
    elif kind == "conflicting":
        which = r.choice(["cabin_class", "passenger_count"])
        if which == "cabin_class":
            other = r.choice([c for c in CABINS if c[1] != cabin])[0]
            cabin_p += f", actually make that {other}"
        else:
            n2 = n + r.choice([1, 2])
            pax += f", actually make that {n2} passengers"
        amb = [which]
    skel = r.choice([
        "Book {cabin} flight {route} {pax}{date}.",
        "I need to fly {route}, {cabin}, {pax}{date}.",
        "Please reserve a ticket {route} {cabin} {pax}{date}",
        "Can you book {route}? {cabin}, {pax}{date}.",
        "{route}, {cabin} {pax}{date} - book it.",
    ])
    text = skel.format(cabin=cabin_p, route=route, pax=pax, date=date) + r.choice(CHATTER)
    return text, gold, missing, amb


# ----------------------------------------------------------------- banking
def _banking(r: random.Random, kind: str):
    a = _fmt_amount(r)
    s = f"{r.randint(1000, 9999)}-{r.randint(1000, 9999)}"
    t = f"ACC-{r.randint(1000, 9999)}"
    p = r.choice(NAMES)
    amt_p = r.choice([f"${a:,.2f}", f"{a:g} dollars", f"Rs. {a:,.2f}", f"{a:g} USD"])
    src_p = r.choice([f"from account {s}", f"from my account {s}", f"debit account {s}"])
    dst_p = r.choice([f"to account {t}", f"into {t}", f"beneficiary account {t}", f"to account number {t}"])
    pay_p = r.choice([f"payee {p}", f"pay {p}", f"recipient {p}", f"beneficiary {p}"])
    gold = {"amount": f"{a:.2f}", "account_number": s, "to_account": t, "payee": p}
    missing, amb = [], []
    if kind == "underspecified":
        drop = r.choice(["amount", "account_number", "to_account", "payee"])
        if drop == "amount":
            amt_p = ""
        elif drop == "account_number":
            src_p = ""
        elif drop == "to_account":
            dst_p = ""
        else:
            pay_p = ""
        missing = [drop]
    elif kind == "conflicting":
        a2 = a + r.choice([10, 50, 100])
        amt_p += f", no wait, {a2:,.2f} dollars"
        amb = ["amount"]
    skel = r.choice([
        "Transfer {amt} {src} {dst}, {pay}.",
        "Please send {amt} {dst} {src}. {pay}",
        "{pay}: move {amt} {src} {dst}",
        "I want to transfer {amt} {src}, {dst}, {pay}",
    ])
    text = skel.format(amt=amt_p, src=src_p, dst=dst_p, pay=pay_p) + r.choice(CHATTER)
    return text, gold, missing, amb


# ----------------------------------------------------------------- ecommerce
def _ecommerce(r: random.Random, kind: str):
    prod = r.choice(PRODUCTS)
    addr = r.choice(ADDRESSES)
    card = "".join(str(r.randint(0, 9)) for _ in range(16))
    card_p = r.choice([card, f"{card[:4]} {card[4:8]} {card[8:12]} {card[12:]}", f"{card[:4]}-{card[4:8]}-{card[8:12]}-{card[12:]}"])
    prod_p = r.choice([f"a {prod}", f"the {prod}", prod])
    addr_p = r.choice([f"ship it to {addr}", f"deliver to {addr}", f"send it to {addr}"])
    pay_p = r.choice([f"using card {card_p}", f"pay with {card_p}", f"paying by card {card_p}"])
    gold = {"search_input": prod.title(), "address": addr, "card_number": card}
    missing, amb = [], []
    verb = r.choice(["Buy", "Order", "Purchase", "I want to buy"])
    if kind == "underspecified":
        drop = r.choice(["address", "card_number"])
        if drop == "address":
            addr_p = ""
        else:
            pay_p = ""
        missing = [drop]
    elif kind == "conflicting":
        prod2 = r.choice([x for x in PRODUCTS if x != prod])
        prod_p += f" - actually, get the {prod2} instead"
        amb = ["search_input"]
    skel = r.choice([
        "{verb} {prod} and {addr} {pay}.",
        "{verb} {prod}, {addr}, {pay}.",
        "{verb} {prod}. {addr} {pay}",
    ])
    text = skel.format(verb=verb, prod=prod_p, addr=addr_p, pay=pay_p) + r.choice(CHATTER)
    return text, gold, missing, amb


# ----------------------------------------------------------------- healthcare
def _healthcare(r: random.Random, kind: str):
    doc = r.choice(DOCTORS)
    rea = r.choice(REASONS)
    pol = f"POL-{r.randint(10000, 99999)}"
    doc_p = r.choice([f"Dr. {doc}", f"Doctor {doc}"])
    rea_p = r.choice([f"for {rea}", f"regarding {rea}", f"about {rea}", f"for a {rea}"])
    pol_p = r.choice([f"policy {pol}", f"policy number {pol}", f"insurance policy {pol}", f"using {pol}"])
    gold = {"doctor": f"Dr. {doc}", "reason": rea.title(), "policy_no": pol}
    missing, amb = [], []
    if kind == "underspecified":
        drop = r.choice(["doctor", "reason", "policy_no"])
        if drop == "doctor":
            doc_p = "my regular doctor"
        elif drop == "reason":
            rea_p = ""
        else:
            pol_p = ""
        missing = [drop]
    elif kind == "conflicting":
        doc2 = r.choice([x for x in DOCTORS if x != doc])
        doc_p += f" - or maybe Dr. {doc2}"
        amb = ["doctor"]
    skel = r.choice([
        "Book an appointment with {doc} {rea}, {pol}.",
        "I'd like to see {doc} {rea}. {pol}",
        "Schedule a visit with {doc} {rea} under {pol}",
    ])
    text = skel.format(doc=doc_p, rea=rea_p, pol=pol_p) + r.choice(CHATTER)
    return text, gold, missing, amb


# ----------------------------------------------------------------- email
def _email_task(r: random.Random, kind: str):
    to = _email(r)
    subj = r.choice(SUBJECTS)
    to_p = r.choice([f"to {to}", f"{to}"])
    sub_p = r.choice([f"with the subject '{subj}'", f"subject: {subj}", f'titled "{subj}"', f'subject line "{subj}"'])
    gold = {"to_email": to, "contact_email": to, "subject": subj}
    missing, amb = [], []
    cc = ""
    if r.random() < 0.25:
        cc = f", cc {_email(r)}"
    if kind == "underspecified":
        drop = r.choice(["to_email", "subject"])
        if drop == "to_email":
            to_p = "to my manager"
        else:
            sub_p = ""
        missing = [drop]
    elif kind == "conflicting":
        to2 = _email(r)
        while to2 == to:
            to2 = _email(r)
        to_p += f" and {to2}"
        amb = ["to_email"]
        cc = ""
    skel = r.choice([
        "Send an email {to} {sub}{cc}.",
        "Email {to}, {sub}{cc}",
        "Please write to {to} {sub}{cc}.",
    ])
    text = skel.format(to=to_p, sub=sub_p, cc=cc) + r.choice(CHATTER)
    return text, gold, missing, amb


_GEN: Dict[str, Callable] = {"flight": _flight, "banking": _banking, "ecommerce": _ecommerce,
                             "healthcare": _healthcare, "email": _email_task}


def _tidy(t: str) -> str:
    import re
    t = re.sub(r"\s+,", ",", t)
    t = re.sub(r"\s{2,}", " ", t)
    return t.strip()


def build_tasks(bank: str, n_per_domain: int = 30, seed: int = 1) -> List[Dict[str, Any]]:
    if bank != "dev":
        raise ValueError("only the dev bank exists so far; the test bank is written after the compiler is frozen")
    out: List[Dict[str, Any]] = []
    for di, dom in enumerate(_GEN):
        r = random.Random(f"{bank}-{seed}-{dom}")
        for i in range(n_per_domain):
            kind = "complete" if i < int(n_per_domain * 0.7) else ("underspecified" if i < int(n_per_domain * 0.9) else "conflicting")
            text, gold, missing, amb = _GEN[dom](r, kind)
            out.append({"id": f"{bank}-{dom}-{i:03d}", "domain": dom, "kind": kind, "text": _tidy(text),
                        "gold_intent": gold if kind == "complete" else None,
                        "gold_missing": missing, "gold_ambiguous": amb})
    return out
