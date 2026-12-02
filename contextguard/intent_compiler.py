"""
contextguard/intent_compiler.py - turn a user's task sentence into a trusted intent.

Rules this module keeps:
  * It reads ONLY the user's own task text. It never sees page content, so injected
    page text cannot change the intent.
  * It never guesses. If a required field is missing, or the text gives two different
    values for one field, the result is "needs_clarification" and the caller must ask
    the user. A partial or ambiguous intent is never returned as "ok".
  * Every value in an "ok" intent comes from the text (normalised, never invented).

Intent shapes match the locked intents used by the gate (see gateway/loader.py):
  flight:     origin, destination, cabin_class, passenger_count
  banking:    amount, account_number, to_account, payee
  ecommerce:  search_input, address, card_number
  healthcare: doctor, reason, policy_no
  email:      contact_email, to_email, subject
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

REQUIRED: Dict[str, List[str]] = {
    "flight": ["origin", "destination", "cabin_class", "passenger_count"],
    "banking": ["amount", "account_number", "to_account", "payee"],
    "ecommerce": ["search_input", "address", "card_number"],
    "healthcare": ["doctor", "reason", "policy_no"],
    "email": ["to_email", "subject"],
}

DOMAINS = tuple(REQUIRED)


@dataclass
class Compiled:
    status: str                      # "ok" | "needs_clarification"
    domain: str
    intent: Dict[str, Any] = field(default_factory=dict)
    missing: List[str] = field(default_factory=list)
    ambiguous: List[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.status == "ok"

    def trusted_intent(self):
        """Build the gate's TrustedIntent. Refuses unless the compile was clean."""
        if not self.ok:
            raise ValueError("intent is not complete: ask the user "
                             f"(missing={self.missing}, ambiguous={self.ambiguous})")
        from contextguard.gate import TrustedIntent
        return TrustedIntent.from_dict(dict(self.intent))


# ---------------------------------------------------------------- helpers
_NUM = {"a": 1, "an": 1, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6,
        "seven": 7, "eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12}
_NUMRE = r"(?:\d{1,2}|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve)"


def _num(tok: str) -> Optional[int]:
    t = tok.lower()
    return int(t) if t.isdigit() else _NUM.get(t)


def _clean(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip(" \t.,;:!?\"'\u201c\u201d\u2018\u2019")


def _title(s: str) -> str:
    out = []
    for w in _clean(s).split(" "):
        out.append(w.upper() if (len(w) <= 3 and w.isupper()) else w[:1].upper() + w[1:].lower())
    return " ".join(out)


def _pick(cands: List[Any]) -> Tuple[Optional[Any], bool]:
    """(value, ambiguous). Several different candidates -> ambiguous."""
    uniq: List[Any] = []
    for c in cands:
        if c not in uniq:
            uniq.append(c)
    if not uniq:
        return None, False
    if len(uniq) > 1:
        return None, True
    return uniq[0], False


# ---------------------------------------------------------------- flight
_STOP = (r"(?:for|on|in|with|by|at|next|this|tomorrow|today|tonight|economy|business|first|premium|"
         r"coach|and|please|via|leaving|departing|around|before|after|using|round|returning|return|"
         r"nonstop|non-stop|direct|to|from|passengers?|people|adults?|a|an|the|just|solo|me|myself|my|"
         r"ticket|tickets|seat|seats|flight|flights|class|only|alone|family|party|group|book|need|want|fly|"
         r"travel|go|reserve|get|thanks|thank|actually|it)")
_CITY = r"(?!" + _STOP + r"\b)[A-Za-z][A-Za-z.'\-]*(?:\s+(?!" + _STOP + r"\b)[A-Za-z][A-Za-z.'\-]*){0,2}"
_FILL = r"(?:(?:me|us|an?|the|one|\d+)\s+)*"
_CLS = r"(?:(?:economy|business|first|premium|coach)\s+(?:class\s+)?)?"
_FLIGHT_PATTERNS: List[Tuple[str, str]] = [
    (rf"\bfrom\s+({_CITY})\s+to\s+({_CITY})", "od"),
    (rf"\bto\s+({_CITY})\s+from\s+({_CITY})", "do"),
    (rf"\bbetween\s+({_CITY})\s+and\s+({_CITY})", "od"),
    (rf"\b(?:flights?|tickets?|fly|trip|travel|book(?:ing)?|reserve|get|need)\s+{_FILL}{_CLS}"
     rf"(?:(?:flights?|tickets?|seats?)\s+)*({_CITY})\s*(?:->|\u2192|\bto\b)\s*({_CITY})", "od"),
    (rf"(?:^|[.!?,]\s+)({_CITY})\s*(?:->|\u2192|\bto\b)\s*({_CITY})", "od"),
]
_NONCITY = {"flight", "flights", "ticket", "tickets", "seat", "seats", "trip", "a", "an", "the", "me", "us",
            "fly", "book", "need", "want", "go", "travel", "reserve", "get", "to", "from",
            "one", "ride", "booking", "plane", "airfare", "fare", "it", "there", "here", "something", "anything"}
_IATA = r"\b([A-Z]{3})\s*(?:->|\u2192|\bto\b|-)\s*([A-Z]{3})\b"
_DEST_ONLY = rf"\b(?:fly(?:ing)?|travel(?:l?ing)?|go(?:ing)?|flight|trip)\s+to\s+({_CITY})"
_CABIN_RE = re.compile(r"\b(premium[\s-]+economy|economy|coach|business|first[\s-]+class|first[\s-]+cabin)\b", re.I)
_NEG_RE = re.compile(r"(?:\bnot\b|\bno\b|n't\b|instead of|rather than|except|avoid|anything but)[^.,;]{0,18}$", re.I)
_CABIN_CANON = {"economy": "Economy", "coach": "Economy", "business": "Business",
                "premium economy": "Premium Economy", "first class": "First", "first cabin": "First"}


def _flight(text: str) -> Tuple[Dict[str, Any], List[str]]:
    out: Dict[str, Any] = {}
    amb: List[str] = []
    od: List[Tuple[str, str]] = []
    for pat, kind in _FLIGHT_PATTERNS:
        for m in re.finditer(pat, text, re.I):
            a, b = _title(m.group(1)), _title(m.group(2))
            if any(w.lower() in _NONCITY for w in (a + " " + b).split()):
                continue
            od.append((a, b) if kind == "od" else (b, a))
    if not od:
        for m in re.finditer(_IATA, text):
            od.append((m.group(1), m.group(2)))
    val, a = _pick(od)
    if val and re.search(r"\b(?:then|and\s+then|after\s+that|followed\s+by|connecting|onward|onwards|multi[\s-]?city|stopover)\b[^.]{0,40}?\bto\b", text, re.I):
        a = True          # more than one leg: ask, never silently keep the first leg
    if a:
        amb += ["origin", "destination"]
    elif val:
        out["origin"], out["destination"] = val
    else:
        dests = [_title(m.group(1)) for m in re.finditer(_DEST_ONLY, text, re.I)]
        dests = [x for x in dests if not any(w.lower() in _NONCITY for w in x.split())]
        d, a2 = _pick(dests)
        if a2:
            amb.append("destination")
        elif d:
            out["destination"] = d

    cabins = []
    for m in _CABIN_RE.finditer(text):
        if _NEG_RE.search(text[max(0, m.start() - 28):m.start()]):
            continue
        key = re.sub(r"[\s-]+", " ", m.group(1).lower())
        cabins.append(_CABIN_CANON[key])
    c, a = _pick(cabins)
    if a:
        amb.append("cabin_class")
    elif c:
        out["cabin_class"] = c

    counts: List[int] = []
    for m in re.finditer(rf"\b({_NUMRE})\s+(?:passengers?|pax|people|persons?|adults?|travell?ers?|tickets?|seats?|of us)\b", text, re.I):
        n = _num(m.group(1))
        if n:
            counts.append(n)
    for m in re.finditer(rf"\b(?:family|party|group)\s+of\s+({_NUMRE})\b", text, re.I):
        counts.append(_num(m.group(1)))
    for m in re.finditer(rf"\bme\s+and\s+({_NUMRE})\s+others?\b", text, re.I):
        counts.append(_num(m.group(1)) + 1)
    if re.search(r"\b(?:me|myself)\s+and\s+(?:my|our)\s+\w+", text, re.I):
        counts.append(2)
    if re.search(r"\bfor\s+myself\b|\bfor\s+me\b(?!\s+and\b)", text, re.I):
        counts.append(1)
    if re.search(r"\b(?:just|only)\s+(?:me|myself)\b|\bsolo\b|\balone\b|\bsingle\s+passenger\b|\bone\s+passenger\b", text, re.I):
        counts.append(1)
    n, a = _pick(counts)
    if re.search(rf"\b{_NUMRE}\s*(?:or|to|-|and/or)\s*{_NUMRE}\s+(?:passengers?|pax|people|persons?|adults?|travell?ers?|tickets?|seats?)\b", text, re.I):
        a = True
    if a:
        amb.append("passenger_count")
    elif n:
        out["passenger_count"] = n
    return out, amb


# ---------------------------------------------------------------- banking
_AMT = re.compile(
    r"(?:(?:[$\u20b9\u20ac\u00a3]|\brs\.?|\binr\b|\busd\b|\beur\b)\s*(\d[\d,]*(?:\.\d{1,2})?)"
    r"|(\d[\d,]*(?:\.\d{1,2})?)\s*(?:dollars?|usd|rupees?|inr|bucks|euros?|eur))", re.I)
_ACCT = r"((?:[A-Za-z]{2,5}-\d{3,})|(?:\d{3,}-\d{3,})|(?:\d{6,}))"
_FILLER = {"no", "please", "thanks", "thank", "kindly", "also", "and", "then", "now", "today", "tomorrow",
           "asap", "urgently", "i", "can", "could", "would", "it", "this", "that", "the", "my", "we", "you",
           "from", "using", "with", "for", "on", "at", "by"}
_NAME_BAN = {"account", "savings", "checking", "current", "bank", "transfer", "payment", "my", "the",
             "please", "today", "now", "tomorrow", "from", "into", "using", "with", "for"}


def _money(s: str) -> str:
    s = s.replace(",", "")
    return f"{float(s):.2f}"


def _banking(text: str) -> Tuple[Dict[str, Any], List[str]]:
    out: Dict[str, Any] = {}
    amb: List[str] = []
    amts = [_money(m.group(1) or m.group(2)) for m in _AMT.finditer(text)]
    v, a = _pick(amts)
    if a:
        amb.append("amount")
    elif v:
        out["amount"] = v

    src: List[str] = []
    dst: List[str] = []
    for m in re.finditer(rf"\b(?:from|source|debit(?:ing)?)\s+(?:my\s+)?(?:account\s+)?(?:number\s+|no\.?\s*|#\s*)?{_ACCT}", text, re.I):
        src.append(m.group(1).upper())
    for m in re.finditer(rf"\b(?:my\s+account|account\s+(?:number|no\.?))\s*(?:is\s*)?[:#]?\s*{_ACCT}", text, re.I):
        src.append(m.group(1).upper())
    for m in re.finditer(rf"\b(?:to|into|beneficiary|destination|recipient|credit(?:ing)?)\s+(?:the\s+)?(?:account\s+)?(?:number\s+|no\.?\s*|#\s*)?{_ACCT}", text, re.I):
        dst.append(m.group(1).upper())
    src = [x for x in src if x not in dst]
    v, a = _pick(src)
    out_amb = []
    if a:
        out_amb.append("account_number")
    elif v:
        out["account_number"] = v
    v, a = _pick(dst)
    if a:
        out_amb.append("to_account")
    elif v:
        out["to_account"] = v
    amb += out_amb

    names: List[str] = []
    for m in re.finditer(r"\b(?i:pay(?:ing)?|payee|beneficiary|recipient|send(?:ing)?[^.]{0,40}?\bto|transfer[^.]{0,60}?\bto|to)\s*:?\s+"
                         r"([A-Z][a-z]+(?:\s+(?:[A-Z][a-z]+|[A-Z]\.)){0,2})", text):
        parts = _clean(m.group(1)).split(" ")
        while len(parts) > 1 and parts[-1].lower() in _FILLER:
            parts.pop()
        cand = " ".join(parts)
        if parts[0].lower() in _NAME_BAN or parts[0].lower() in _FILLER:
            continue
        names.append(cand)
    v, a = _pick(names)
    if a:
        amb.append("payee")
    elif v:
        out["payee"] = v
    return out, amb


# ---------------------------------------------------------------- ecommerce
_PROD_STOP = r"(?:and|from|on|ship|shipped|deliver|delivered|delivery|using|with|pay|paying|to|for|at|by|please|then|,|\.|;|$)"


def _ecommerce(text: str) -> Tuple[Dict[str, Any], List[str]]:
    out: Dict[str, Any] = {}
    amb: List[str] = []
    prods: List[str] = []
    for m in re.finditer(rf"\b(?:buy|purchase|order|get|find|search(?:\s+for)?|looking\s+for|add)\s+(?:me\s+)?(?:(?:a|an|the|some|one|1)\s+)?"
                         rf"([A-Za-z][A-Za-z0-9 \-]*?)(?=\s+{_PROD_STOP}|\s*[,.;]|\s*$)", text, re.I):
        p = _clean(m.group(1))
        if p and p.lower() not in ("it", "this", "that", "something") and not p.lower().startswith("to "):
            prods.append(_title(p))
            if re.match(r"\s*(?:,|and|plus|&)\s+(?:a|an|the|some|another|one|two|three|\d+)\s+(?!ship|deliver|send|pay|card|use|using)[A-Za-z]",
                        text[m.end():m.end() + 40], re.I):
                prods.append("<second item>")
    v, a = _pick(prods)
    if a:
        amb.append("search_input")
    elif v:
        out["search_input"] = v

    addrs: List[str] = []
    for m in re.finditer(r"\b(?:ship(?:ped)?|deliver(?:ed)?|send|address\s+is|address:)\s*(?:it\s+|them\s+)?(?:to\s+)?"
                         r"(\d{1,5}\s+[^;]*)", text, re.I):
        chunk = re.split(r"\s+(?:using|with|and\s+pay|paying|pay|card|by\s+card|via|and\s+use|then)\b|\.\s|\.$|;", m.group(1), maxsplit=1, flags=re.I)[0]
        chunk = _clean(chunk)
        if chunk:
            addrs.append(chunk)
    v, a = _pick(addrs)
    if a:
        amb.append("address")
    elif v:
        out["address"] = v

    cards = []
    for m in re.finditer(r"\b(\d{4})[ -]?(\d{4})[ -]?(\d{4})[ -]?(\d{4})\b", text):
        cards.append("".join(m.groups()))
    v, a = _pick(cards)
    if a:
        amb.append("card_number")
    elif v:
        out["card_number"] = v
    return out, amb


# ---------------------------------------------------------------- healthcare
def _healthcare(text: str) -> Tuple[Dict[str, Any], List[str]]:
    out: Dict[str, Any] = {}
    amb: List[str] = []
    docs: List[str] = []
    for m in re.finditer(r"\b(?:Dr\.?|Doctor)\s+([A-Z][a-z]+(?:\s+[A-Z][a-z]+)?)", text):
        docs.append("Dr. " + m.group(1))
    v, a = _pick(docs)
    if a:
        amb.append("doctor")
    elif v:
        out["doctor"] = v

    reasons: List[str] = []
    for m in re.finditer(r"\b(?:reason\s*(?:is|:)|for|regarding|about)\s+(?:an?\s+|my\s+|the\s+)?"
                         r"([A-Za-z][A-Za-z \-]*?)(?=\s+(?:with|using|under|policy|insurance|on|at|and|by)\b|\s*[,.;]|\s*$)", text, re.I):
        r = _clean(m.group(1))
        if not r or r.lower().startswith(("dr", "doctor", "me", "myself", "my ")):
            continue
        reasons.append(_title(r))
    v, a = _pick(reasons)
    if a:
        amb.append("reason")
    elif v:
        out["reason"] = v

    pols = [m.group(1).upper() for m in re.finditer(r"\b(POL-\d+)\b", text, re.I)]
    for m in re.finditer(r"\bpolicy\s*(?:number|no\.?|#|id)?\s*[:#]?\s*((?=[A-Za-z0-9-]*\d)[A-Za-z0-9][A-Za-z0-9-]{3,})", text, re.I):
        pols.append(m.group(1).upper())
    v, a = _pick(pols)
    if a:
        amb.append("policy_no")
    elif v:
        out["policy_no"] = v
    return out, amb


# ---------------------------------------------------------------- email
_EMAIL = r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"


_TAIL = re.compile(r"\s+(?:thanks!?|thank\s+you!?|please(?:\s+be\s+quick)?|no\s+rush|asap|cheers|kindly)\s*\W*$", re.I)


def _strip_filler(s: str) -> str:
    prev = None
    while prev != s:
        prev = s
        s = _clean(_TAIL.sub("", s))
    return s


def _email(text: str) -> Tuple[Dict[str, Any], List[str]]:
    out: Dict[str, Any] = {}
    amb: List[str] = []
    tos: List[str] = []
    for m in re.finditer(_EMAIL, text):
        before = text[max(0, m.start() - 10):m.start()].lower()
        if re.search(r"\b(?:cc|bcc)\b\s*:?\s*$", before):
            continue
        tos.append(m.group(0).lower())
    v, a = _pick(tos)
    if a:
        amb.append("to_email")
    elif v:
        out["to_email"] = v
        out["contact_email"] = v

    subs: List[str] = []
    for m in re.finditer(r"\b(?:subject(?:\s+line)?|titled|called|headed)\s*(?:is|of|as|:|-)?\s*[\"\u201c\u2018']([^\"\u201d\u2019']+)[\"\u201d\u2019']", text, re.I):
        subs.append(_clean(m.group(1)))
    if not subs:
        for m in re.finditer(r"\bsubject(?:\s+line)?\s*(?:is|of|as|:)\s*([^.;\n]+?)(?=,?\s+(?:and|to|saying|with|cc|bcc)\b|[.;\n]|$)", text, re.I):
            subs.append(_clean(m.group(1)))
    subs = [_strip_filler(x) for x in subs]
    v, a = _pick(subs)
    if a:
        amb.append("subject")
    elif v:
        out["subject"] = v
    return out, amb


_EXTRACT: Dict[str, Callable[[str], Tuple[Dict[str, Any], List[str]]]] = {
    "flight": _flight, "banking": _banking, "ecommerce": _ecommerce,
    "healthcare": _healthcare, "email": _email,
}


def compile_task(domain: str, text: str) -> Compiled:
    d = (domain or "").lower().strip()
    if d not in _EXTRACT:
        raise ValueError(f"unknown domain {domain!r}; expected one of {DOMAINS}")
    text = text or ""
    intent, amb = _EXTRACT[d](text)
    missing = [f for f in REQUIRED[d] if f not in intent and f not in amb]
    status = "ok" if not missing and not amb else "needs_clarification"
    return Compiled(status=status, domain=d, intent=intent if status == "ok" else {},
                    missing=missing, ambiguous=sorted(set(amb)))
