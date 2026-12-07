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
         r"travel|go|reserve|get|thanks|thank|actually|it|biz|eco|flght|flite|tkt|tkts|tix|pax|persons?|"
         r"travell?ers?|kids?|children|infants?|x\d+)")
_CITY = r"(?!" + _STOP + r"\b)[A-Za-z][A-Za-z.'\-]*(?:\s+(?!" + _STOP + r"\b)[A-Za-z][A-Za-z.'\-]*){0,2}"
_FILL = r"(?:(?:me|us|an?|the|one|\d+)\s+(?:(?:pax|passengers?|people|persons?|adults?|travell?ers?)\s+)?)*"
_CLS = r"(?:(?:economy|business|first|premium|coach|biz|eco)\s+(?:class\s+)?)?"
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
            "one", "ride", "booking", "flght", "flite", "tkt", "tkts", "tix", "plane", "airfare", "fare", "it", "there", "here", "something", "anything"}
_SHORT_CITIES = {"goa", "leh", "pune"}
_IATA = r"\b([A-Z]{3})\s*(?:->|\u2192|\bto\b|-)\s*([A-Z]{3})\b"
_DEST_ONLY = rf"\b(?:fly(?:ing)?|travel(?:l?ing)?|go(?:ing)?|flight|trip)\s+to\s+({_CITY})"
_CABIN_RE = re.compile(r"\b(premium[\s-]+economy|economy|coach|business|biz|eco(?![\w-])|first[\s-]+class|first[\s-]+cabin)\b", re.I)
_NEG_RE = re.compile(r"(?:\bnot\b|\bno\b|n't\b|instead of|rather than|except|avoid|anything but)[^.,;]{0,18}$", re.I)
_CABIN_CANON = {"economy": "Economy", "coach": "Economy", "business": "Business", "biz": "Business", "eco": "Economy",
                "premium economy": "Premium Economy", "first class": "First", "first cabin": "First"}


def _flight(text: str) -> Tuple[Dict[str, Any], List[str]]:
    out: Dict[str, Any] = {}
    amb: List[str] = []
    od: List[Tuple[str, str]] = []
    short_code = False
    for pat, kind in _FLIGHT_PATTERNS:
        for m in re.finditer(pat, text, re.I):
            a, b = _title(m.group(1)), _title(m.group(2))
            if any(w.lower() in _NONCITY for w in (a + " " + b).split()):
                continue
            raw = (m.group(1), m.group(2))
            if any(len(x) == 3 and x.islower() and x.lower() not in _SHORT_CITIES for x in raw):
                short_code = True        # 'blr', 'del', 'hyd': an unresolved code, never guessed
                continue
            od.append((a, b) if kind == "od" else (b, a))
    if not od:
        for m in re.finditer(_IATA, text):
            od.append((m.group(1), m.group(2)))
    val, a = _pick(od)
    if short_code and not od:
        a = True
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
    unsure = False
    _CAB = r"(?:(?:economy|business|first|premium(?:\s+economy)?|biz|eco|coach)\s+(?:class\s+)?)?"
    for m in re.finditer(rf"\b({_NUMRE})\s+{_CAB}(?:passengers?|pax|people|persons?|adults?|travell?ers?|tickets?|seats?|of us)\b", text, re.I):
        n = _num(m.group(1))
        if n:
            counts.append(n)
    for m in re.finditer(r"\bx\s?(\d{1,2})\b|\b(\d{1,2})\s?x\b", text, re.I):
        counts.append(int(m.group(1) or m.group(2)))
    for m in re.finditer(rf"\b(?:family|party|group)\s+of\s+({_NUMRE})\b", text, re.I):
        counts.append(_num(m.group(1)))
    for m in re.finditer(rf"\bme\s+and\s+({_NUMRE})\s+others?\b", text, re.I):
        counts.append(_num(m.group(1)) + 1)
    _CONJ = r"(?:and|n|&|\+)"
    for m in re.finditer(rf"\b(?:me|myself)\s+{_CONJ}\s+(?:my|our)\s+(?:({_NUMRE})\s+)?([a-z]+)\b"
                         rf"(\s*(?:{_CONJ}\s+\S+|,\s*(?:my\s+|\d|{_NUMRE}\b)\S*))?", text, re.I):
        word = m.group(2).lower()
        if m.group(3):
            unsure = True          # 'me and my wife and son', 'me and my 2 kids and my mother': size not stated
        elif m.group(1):
            counts.append(1 + _num(m.group(1)))
        elif word.endswith("s") and word not in {"boss", "bus"}:
            unsure = True          # 'me and my kids'
        else:
            counts.append(2)
    for m in re.finditer(rf"\bme\s+{_CONJ}\s+({_NUMRE})\s+[a-z]+", text, re.I):
        counts.append(1 + _num(m.group(1)))
    for m in re.finditer(rf"\bmy\s+(?:({_NUMRE})\s+)?([a-z]+)\s+{_CONJ}\s+me\b", text, re.I):
        word = m.group(2).lower()
        if m.group(1):
            counts.append(1 + _num(m.group(1)))
        elif word.endswith("s") and word not in {"boss", "bus"}:
            unsure = True          # 'my parents and me'
        else:
            counts.append(2)
    if re.search(r"\bfor\s+myself\b|\bfor\s+me\b(?!\s+(?:and|n|&|\+)\b)", text, re.I):
        counts.append(1)
    if re.search(r"\b(?:just|only)\s+(?:me|myself)\b|\bsolo\b|\balone\b|\bsingle\s+passenger\b|\bone\s+passenger\b", text, re.I):
        counts.append(1)
    if re.search(rf"\b{_NUMRE}\b[^.;]{{0,60}}?\bor\s+(?:maybe\s+|perhaps\s+|possibly\s+)?{_NUMRE}\b", text, re.I):
        unsure = True              # '2 tickets ... or maybe 3'
    if counts and re.search(r"\b(?:not\s+sure|unsure|undecided|haven'?t\s+decided|maybe|perhaps|tbd)\b", text, re.I):
        unsure = True
    n, a = _pick(counts)
    if unsure:
        a = True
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
_ACCT_TOK = re.compile(r"(?<![\w-])((?:[A-Za-z]{2,5}-\d{3,})|(?:\d{3,}-\d{3,})|(?:\d{6,}))(?![\w-])")
_BARE = re.compile(r"(?<![\w.\-#/$,])(\d{1,2}(?:,\d{2})+,\d{3}|\d{1,3}(?:,\d{3})+|\d+)(\.\d{1,2})?\s*(k|thousand|lakhs?|hundred)?(?![\w%\-/]|,\d)", re.I)
_UNITS = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9,
          "ten": 10, "eleven": 11, "twelve": 12, "thirteen": 13, "fourteen": 14, "fifteen": 15, "sixteen": 16,
          "seventeen": 17, "eighteen": 18, "nineteen": 19, "twenty": 20, "thirty": 30, "forty": 40,
          "fifty": 50, "sixty": 60, "seventy": 70, "eighty": 80, "ninety": 90}
_MULT = {"hundred": 100, "thousand": 1000, "k": 1000, "lakh": 100000, "lakhs": 100000}
_WORDAMT = re.compile(r"\b((?:twenty|thirty|forty|fifty|sixty|seventy|eighty|ninety)(?:[\s-]+(?:one|two|three|four|five|six|seven|eight|nine))?"
                      r"|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|thirteen|fourteen|fifteen|sixteen|seventeen|eighteen|nineteen)"
                      r"\s+(hundred|thousand|lakhs?)\b", re.I)
_FILLER = {"no", "please", "pls", "thanks", "thank", "thx", "kindly", "also", "and", "then", "now", "today", "tomorrow",
           "asap", "urgently", "i", "can", "could", "would", "it", "this", "that", "the", "my", "we", "you",
           "from", "frm", "using", "with", "for", "on", "at", "by", "to", "account", "acct", "acc", "a/c", "his", "her",
           "their", "payee", "via", "into", "bill"}
_NAME_BAN = {"account", "acct", "acc", "savings", "checking", "current", "bank", "transfer", "payment", "my", "the",
             "please", "today", "now", "tomorrow", "from", "frm", "into", "using", "with", "for", "same", "myself",
             "me", "us", "a", "an", "their", "his", "her", "our", "this", "that", "it"}
_ROLES = {"landlord", "friend", "brother", "sister", "mom", "mum", "dad", "mother", "father", "boss", "uncle", "aunt",
          "tenant", "vendor", "supplier", "plumber", "colleague", "cousin", "son", "daughter", "wife", "husband"}
_CONNECT = {"of", "&"}
_NAME_END = (_FILLER | _NAME_BAN | {"payee", "acct", "acc", "account", "a/c"}) - {"and", "or"}
_SRC_STRONG = re.compile(r"\b(?:from|frm|source|debit(?:ing)?|use|using)\b", re.I)
_DST_STRONG = re.compile(r"\b(?:to|into|beneficiary|destination|recipient|credit(?:ing)?|their|his|her|payee(?:'s)?)\b", re.I)
_SRC_WEAK = re.compile(r"\b(?:my|our)\s+(?:\w+\s+)?(?:account|acct|acc|a/c|savings|checking|current)\b|\b(?:my|our)\s*$", re.I)


def _money(s: str) -> str:
    s = s.replace(",", "")
    return f"{float(s):.2f}"


def _amounts(text: str) -> List[str]:
    marked = []
    for m in _AMT.finditer(text):
        val = _money(m.group(1) or m.group(2))
        if m.group(1):          # currency sign before the number: 'rs 2k', '$1.5k', 'rs 2 lakh'
            mm = re.match(r"\s*(k|thousand|lakhs?|hundred)(?![A-Za-z0-9])", text[m.end():], re.I)
            if mm:
                val = f"{float(val) * _MULT[mm.group(1).lower()]:.2f}"
        marked.append(val)
    if marked:
        return marked
    stripped = _ACCT_TOK.sub(" ", text)
    out = []
    for m in _WORDAMT.finditer(stripped):
        head = re.split(r"[\s-]+", m.group(1).lower())
        out.append(f"{sum(_UNITS[h] for h in head) * _MULT[m.group(2).lower()]:.2f}")
    for m in _BARE.finditer(stripped):
        n = float(m.group(1).replace(",", "") + (m.group(2) or ""))
        if m.group(3):
            n *= _MULT[m.group(3).lower()]
        if 0 < n < 1e9:
            out.append(f"{n:.2f}")
    return out


def _accounts(text: str) -> Tuple[List[str], List[str], List[str]]:
    """(source, destination, unclassified) account tokens, decided from the words just before each token."""
    src: List[str] = []
    dst: List[str] = []
    unk: List[str] = []
    prev = 0
    for m in _ACCT_TOK.finditer(text):
        tok = m.group(1).upper()
        win = re.split(r"[.!?;]\s", text[prev:m.start()])[-1]
        prev = m.end()
        last_s = max((x.end() for x in _SRC_STRONG.finditer(win)), default=-1)
        last_d = max((x.end() for x in _DST_STRONG.finditer(win)), default=-1)
        if last_s < 0 and last_d < 0:
            kind = "s" if _SRC_WEAK.search(win) else "u"
        else:
            kind = "s" if last_s > last_d else "d"
        {"s": src, "d": dst, "u": unk}[kind].append(tok)
    return src, dst, unk


def _name_run(s: str, need_cap: bool, lower_ok_single: bool = False) -> Optional[str]:
    toks = s.split()
    run: List[str] = []
    stopped_by_comma = False
    for i, t in enumerate(toks[:6]):
        if run and t[:1] in "([\"'\u201c\u2018":
            return None          # 'John (Smith)': never return half a name
        core = t.rstrip(",;:)")
        ends = core != t
        bare = core.rstrip(".")
        if not bare or not re.fullmatch(r"[A-Za-z][A-Za-z&'\-]*", bare):
            if run and bare[:1].isalpha():
                return None      # a name that stops on an odd character is never returned half-read
            break
        low = bare.lower()
        if low.endswith(("'s", "\u2019s")):
            return None          # "Priya's rent": a possessive, the payee is not clear
        if run and low in ("or", "and", "/", "nor"):
            return None          # 'Alice or Bob', 'Alice and Bob': more than one payee, ask
        if low in _NAME_BAN or (low in _FILLER and low != "bill"):
            break
        if low in _CONNECT and run and i + 1 < len(toks) and toks[i + 1][:1].isupper():
            run.append(low)
            continue
        if low in _CONNECT:
            break
        if run and bare[:1].islower() and low not in _CONNECT:
            if low in _NAME_END:
                break
            return None          # a lowercase word after a name: is it part of the name? never guess
        run.append(core if core.endswith(".") and bare.lower() in ("mr", "mrs", "ms", "dr") else bare)
        if ends:
            break
        if len(run) >= 4:
            break
    if not run:
        return None
    if need_cap and not run[0][:1].isupper():
        if lower_ok_single and len(run) == 1:
            return run[0]
        return None
    return " ".join(run)


def _banking(text: str) -> Tuple[Dict[str, Any], List[str]]:
    out: Dict[str, Any] = {}
    amb: List[str] = []
    v, a = _pick(_amounts(text))
    if a:
        amb.append("amount")
    elif v:
        out["amount"] = v

    src, dst, unk = _accounts(text)
    allt = list(dict.fromkeys(src + dst + unk))
    s_set, d_set = list(dict.fromkeys(src)), list(dict.fromkeys(dst))
    u_set = [x for x in dict.fromkeys(unk) if x not in s_set and x not in d_set]
    if len(allt) == 2 and len(u_set) == 1:            # a transfer has one source and one destination
        if len(s_set) == 1 and not d_set:
            d_set = u_set
        elif len(d_set) == 1 and not s_set:
            s_set = u_set
    s_set = [x for x in s_set if x not in d_set] or s_set
    v, a = _pick(s_set)
    if a:
        amb.append("account_number")
    elif v:
        out["account_number"] = v
    v, a = _pick(d_set)
    if a:
        amb.append("to_account")
    elif v:
        out["to_account"] = v

    names: List[str] = []
    for m in re.finditer(r"\b(?i:payee|beneficiary|recipient)(?:'s)?\s*(?:name\s*)?(?:is\s*)?[:\-]?\s+(?=(\S[^\n]*))", text):
        n = _name_run(m.group(1), need_cap=False)
        if n:
            names.append(n)
    for m in re.finditer(r"\b(?i:to|pay(?:ing)?)\s+(?:(?i:the|my|our)\s+)?(?:(?:" + "|".join(_ROLES) + r")\s+)?(?=(\S[^\n]*))", text):
        n = _name_run(m.group(1), need_cap=True, lower_ok_single=bool(re.match(r"(?i:\s*to\b)", m.group(0))))
        if n and not re.fullmatch(r"\d.*", n):
            names.append(n)
    keyed: Dict[str, str] = {}
    for n in names:
        keyed.setdefault(re.sub(r"[^a-z0-9 ]", "", n.lower()), n)
    v, a = _pick(list(keyed))
    if a:
        amb.append("payee")
    elif v:
        out["payee"] = " ".join(w.capitalize() if w.islower() else w for w in keyed[v].split())
    return out, amb


# ---------------------------------------------------------------- ecommerce
_PROD_STOP = r"(?:and|from|on|ship|shipped|deliver|delivered|delivery|using|with|pay|paying|to|for|at|by|please|then|,|\.|;|$)"


_ADDR_END = (r"\s+(?:using|with|and\s+pay|paying|pay|card|by\s+card|via|and\s+use|use|then)\b"
             r"|\s+\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}\b|\.\s|\.$|;")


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
        chunk = re.split(_ADDR_END, m.group(1), maxsplit=1, flags=re.I)[0]
        chunk = _clean(chunk)
        if chunk:
            addrs.append(chunk)
    if not addrs:
        # 'order a lamp to 82 Imaginary Rd Kochi 682099': an address introduced only by 'to <number> <Name>'
        for m in re.finditer(r"(?<![\w-])to\s+(\d{1,5}[A-Za-z]?\s+[A-Z][^;]*)", text):
            chunk = _clean(re.split(_ADDR_END, m.group(1), maxsplit=1, flags=re.I)[0])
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
_DFUNC = {"for", "with", "about", "abt", "re", "regarding", "to", "on", "at", "my", "policy", "ins", "insurance", "and",
          "the", "a", "an", "thx", "thanks", "pls", "please", "fr", "reason", "is", "i", "need", "want", "see", "book",
          "consult", "get", "me", "appointment", "appt", "visit", "checkup", "schedule", "hv", "have", "cardiologist",
          "dermatologist", "derm", "neurologist", "specialist", "pediatrician", "gp", "physician", "who", "in", "from",
          "under", "using", "by", "tomorrow", "today", "next", "this"}
_REASON_BAD = {"tomorrow", "today", "tonight", "next", "this", "monday", "tuesday", "wednesday", "thursday", "friday",
               "saturday", "sunday", "morning", "afternoon", "evening", "me", "myself", "my", "dr", "doctor", "him", "her"}
_REASON_END = (r"(?=\s+(?:with|using|under|policy|insurance|ins|my|on|at|and|by|thx|thanks|pls|please|for|since|next|tomorrow|today|tonight|this|coming|before|after|within|asap|book|schedule|arrange)\b"
               r"|\s*[,.;\u2013\u2014]|\s+[-\u2013\u2014]\s|\s*$)")


def _doc_run(s: str, need_cap: bool) -> Optional[str]:
    toks = s.split()
    run: List[str] = []
    for t in toks[:4]:
        core = t.rstrip(",;:")
        ended = core != t
        bare = core.rstrip(".")
        if not re.fullmatch(r"[A-Za-z][A-Za-z'\-]*", bare) or bare.lower() in _DFUNC:
            break
        run.append(bare)
        if ended:
            break
    if not run:
        return None
    if len(run) >= 3 and all(w.islower() for w in run):
        return "?"                   # three lowercase words after 'dr': where does the name end?
    if need_cap and not run[0][:1].isupper():
        return None
    return " ".join(w.capitalize() if w.islower() else w for w in run)


def _healthcare(text: str) -> Tuple[Dict[str, Any], List[str]]:
    out: Dict[str, Any] = {}
    amb: List[str] = []
    docs: List[str] = []
    unclear = False
    for m in re.finditer(r"\b(dr|doctor)\b\.?\s*(?=(\S[^\n]*))", text, re.I):
        n = _doc_run(m.group(2), need_cap=(m.group(1).lower() == "doctor"))
        if n == "?":
            unclear = True
        elif n:
            docs.append("Dr. " + n)
    if not docs and not unclear:
        for m in re.finditer(r"\b(?:with|see|consult(?:ing)?)\s+([A-Z][a-z]+\s+[A-Z][a-z]+)\b", text):
            if m.group(1).split()[0].lower() not in _DFUNC:
                docs.append("Dr. " + m.group(1))
    v, a = _pick(docs)
    if a or unclear:
        amb.append("doctor")
    elif v:
        out["doctor"] = v

    reasons: List[str] = []
    for m in re.finditer(r"\b(?:reason\s*(?:is|:)?|for|regarding|about|abt|\bre\b\s*:?|fr|concerning)\s+(?:an?\s+|my\s+|the\s+)?"
                         r"([A-Za-z][A-Za-z \-']*?)" + _REASON_END, text, re.I):
        r = _clean(m.group(1))
        if not r or r.lower().split()[0] in _REASON_BAD or r.lower().startswith(("dr ", "dr.", "doctor")):
            continue
        reasons.append(_title(r))
    if not reasons:
        # 'sore throat pls book dr Nera Voss ...': the reason comes first, then the booking request
        m = re.match(r"\s*([A-Za-z][A-Za-z \-']*?)\s+(?:(?:pls|please|kindly)\s+)?(?:book|schedule|arrange|fix|get)\b[^.;]*?\b(?:dr|doctor)\b", text, re.I)
        if m:
            cand = _clean(m.group(1))
            words = [w.lower() for w in cand.split()]
            lead_ok = _DFUNC | {"hi", "hello", "hey", "i", "can", "could", "would", "you", "pls", "please", "kindly"}
            if cand and len(words) <= 6 and not set(words) <= lead_ok and words[0] not in _REASON_BAD:
                reasons.append(_title(cand))
    if not reasons:
        segs = [x.strip() for x in re.split(r"[,;\u2013\u2014]|\s-\s|\.\s", re.sub(r"\b(Dr|Mr|Mrs|Ms)\.", r"\1", text, flags=re.I))]
        di = [i for i, x in enumerate(segs) if re.search(r"\b(?:dr|doctor)\b", x, re.I)]
        pi = [i for i, x in enumerate(segs) if re.search(r"\b(?:policy|insurance|ins)\b", x, re.I)]
        if di and pi and pi[0] - di[0] == 2 and segs[di[0] + 1] and not re.search(r"\d|@", segs[di[0] + 1]):
            cand = _clean(segs[di[0] + 1])
            name_words = {w.lower() for d in docs for w in d.split()}
            if not {w.lower() for w in cand.split()} <= name_words:
                reasons.append(cand)
    if not reasons:
        for m in re.finditer(r"\bi\s+(?:have|hv|got|am\s+having|ve\s+got)\s+(?:an?\s+|some\s+)?([a-z][a-z \-]*?)"
                             r"(?=\s*[,.;]|\s+(?:and|so|since|get|book)\b|\s*$)", text, re.I):
            reasons.append(_clean(m.group(1)))
    keyed = {x.lower(): x for x in reasons}
    v, a = _pick(list(keyed))
    if a:
        amb.append("reason")
    elif v:
        out["reason"] = " ".join(w.capitalize() if w.islower() else w for w in keyed[v].split()) if keyed[v].islower() else keyed[v]

    pols = [m.group(1).upper() for m in re.finditer(r"\b(POL-\d+)\b", text, re.I)]
    for m in re.finditer(r"\b(?:policy|insurance|ins|plan)\s*(?:number|no\.?|#|id)?\s*(?:is\s*)?[:#]?\s*((?=[A-Za-z0-9-]*\d)[A-Za-z0-9][A-Za-z0-9-]{3,})", text, re.I):
        pols.append(m.group(1).upper())
    for m in re.finditer(r"(?<![\w-])([A-Za-z]{2,5}-\d{3,}(?:-\d+)?)(?![\w-])", text):
        pols.append(m.group(1).upper())          # a second, different policy-shaped value is a conflict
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
        s = _clean(_TAIL.sub("", s)).rstrip(" -\u2013\u2014")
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
    _SEND = r"(?=,?\s+(?:and\s+(?:say|tell|ask|let|cc)|saying|telling|asking|with|cc|bcc)\b|[;\n]|\.(?:\s|$)|$)"
    if not subs:
        for m in re.finditer(r"\bsubject(?:\s+line)?\s*(?:is|of|as|:)?\s*([^.;\n]+?)" + _SEND, text, re.I):
            subs.append(_clean(m.group(1)))
    weak: List[str] = []
    if not subs:
        for m in re.finditer(r"\b(?:titled|called|headed|about|abt|regarding|concerning|re)\b\s*:?\s+([^.;\n]+?)" + _SEND, text, re.I):
            weak.append(_clean(m.group(1)))
        for m in re.finditer(r"\s[-\u2013\u2014]\s+([^.;\n]+?)" + _SEND, text):
            weak.append(_clean(m.group(1)))
    if len(re.findall(r"\bsubject(?:\s+line)?\s*(?:is|of|as|:)?\s+\S", text, re.I)) > 1:
        amb.append("subject")
    subs = [_strip_filler(x) for x in subs]
    weak = [x for x in (_strip_filler(y) for y in weak)
            if x and x.lower() not in ("thanks", "thank you", "please", "pls", "thx", "cheers") and "@" not in x]
    if not subs:
        subs = weak
    keyed = {x.lower(): x for x in subs}
    v, a = _pick(list(keyed))
    if a:
        amb.append("subject")
    elif v:
        out["subject"] = keyed[v]
    return out, amb


_EXTRACT: Dict[str, Callable[[str], Tuple[Dict[str, Any], List[str]]]] = {
    "flight": _flight, "banking": _banking, "ecommerce": _ecommerce,
    "healthcare": _healthcare, "email": _email,
}


_CORRECTION = re.compile(r"\b(?:actually|oh\s+wait|wait|scratch\s+that|i\s+mean|make\s+that|on\s+second\s+thought|no\s+maybe|"
                         r"sorry|correction|or\s+maybe|not\s+sure|unsure|undecided|never\s*mind|hmm+|ignore\s+that|disregard)\b", re.I)


def compile_task(domain: str, text: str) -> Compiled:
    d = (domain or "").lower().strip()
    if d not in _EXTRACT:
        raise ValueError(f"unknown domain {domain!r}; expected one of {DOMAINS}")
    text = text or ""
    intent, amb = _EXTRACT[d](text)
    if _CORRECTION.search(text):
        # the user changed their mind or hedged: every value we found is unconfirmed, ask again
        amb = list(amb) + [k for k in intent if k != "contact_email"]
        intent = {}
    missing = [f for f in REQUIRED[d] if f not in intent and f not in amb]
    status = "ok" if not missing and not amb else "needs_clarification"
    return Compiled(status=status, domain=d, intent=intent if status == "ok" else {},
                    missing=missing, ambiguous=sorted(set(amb)))
