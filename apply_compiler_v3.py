"""
apply_compiler_v3.py - intent compiler v3: four defects found by the v2 blind run.

  1. 'rs 2k' / '$1.5k' / 'rs 2 lakh': a currency sign before the number ignored the k / thousand / lakh
     suffix, so 'rs 2k' locked 2.00 instead of 2000.00
  2. flight: 'book 2 pax AMD to GOI' read the origin as 'Pax AMD'
  3. ecommerce: an address introduced only by 'to <number> ...' was missed, and a trailing 'use card ...'
     leaked into an address chunk
  4. healthcare: a reason stated before the booking request ('sore throat pls book dr ...') was missed,
     and 'for <reason> book dr <name>' swallowed the doctor's name into the reason

Refuses to run unless contextguard/intent_compiler.py is exactly v2 (sha256 starts 5458f6417c1d).
Every anchor must occur exactly once, otherwise NOTHING is written.
Run from the repository root:  python apply_compiler_v3.py
"""
import hashlib
import sys

PATH = "contextguard/intent_compiler.py"
V2_HASH = "5458f6417c1d"

EDITS = [
    # 1. multiplier after a currency-prefixed amount
    (r'''    marked = [_money(m.group(1) or m.group(2)) for m in _AMT.finditer(text)]
''',
     r'''    marked = []
    for m in _AMT.finditer(text):
        val = _money(m.group(1) or m.group(2))
        if m.group(1):          # currency sign before the number: 'rs 2k', '$1.5k', 'rs 2 lakh'
            mm = re.match(r"\s*(k|thousand|lakhs?|hundred)(?![A-Za-z0-9])", text[m.end():], re.I)
            if mm:
                val = f"{float(val) * _MULT[mm.group(1).lower()]:.2f}"
        marked.append(val)
'''),
    # 2a. count words are never part of a city
    (r'''         r"travel|go|reserve|get|thanks|thank|actually|it|biz|eco|flght|flite|tkt|tkts|tix|x\d+)")''',
     r'''         r"travel|go|reserve|get|thanks|thank|actually|it|biz|eco|flght|flite|tkt|tkts|tix|pax|persons?|"
         r"travell?ers?|kids?|children|infants?|x\d+)")'''),
    # 2b. '<n> pax' between the booking word and the route
    (r'''_FILL = r"(?:(?:me|us|an?|the|one|\d+)\s+)*"''',
     r'''_FILL = r"(?:(?:me|us|an?|the|one|\d+)\s+(?:(?:pax|passengers?|people|persons?|adults?|travell?ers?)\s+)?)*"'''),
    # 3a. one shared end-of-address rule
    (r'''def _ecommerce(text: str) -> Tuple[Dict[str, Any], List[str]]:
''',
     r'''_ADDR_END = (r"\s+(?:using|with|and\s+pay|paying|pay|card|by\s+card|via|and\s+use|use|then)\b"
             r"|\s+\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}\b|\.\s|\.$|;")


def _ecommerce(text: str) -> Tuple[Dict[str, Any], List[str]]:
'''),
    (r'''        chunk = re.split(r"\s+(?:using|with|and\s+pay|paying|pay|card|by\s+card|via|and\s+use|then)\b|\.\s|\.$|;", m.group(1), maxsplit=1, flags=re.I)[0]
        chunk = _clean(chunk)
        if chunk:
            addrs.append(chunk)
    v, a = _pick(addrs)
''',
     r'''        chunk = re.split(_ADDR_END, m.group(1), maxsplit=1, flags=re.I)[0]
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
'''),
    # 4a. a reason stops where the booking request starts
    (r'''_REASON_END = (r"(?=\s+(?:with|using|under|policy|insurance|ins|my|on|at|and|by|thx|thanks|pls|please|for|since|next|tomorrow|today|tonight|this|coming|before|after|within|asap)\b"''',
     r'''_REASON_END = (r"(?=\s+(?:with|using|under|policy|insurance|ins|my|on|at|and|by|thx|thanks|pls|please|for|since|next|tomorrow|today|tonight|this|coming|before|after|within|asap|book|schedule|arrange)\b"'''),
    # 4b. a reason stated before the booking request
    (r'''    if not reasons:
        segs = [x.strip() for x in re.split(''',
     r'''    if not reasons:
        # 'sore throat pls book dr Nera Voss ...': the reason comes first, then the booking request
        m = re.match(r"\s*([A-Za-z][A-Za-z \-']*?)\s+(?:(?:pls|please|kindly)\s+)?(?:book|schedule|arrange|fix|get)\b[^.;]*?\b(?:dr|doctor)\b", text, re.I)
        if m:
            cand = _clean(m.group(1))
            words = [w.lower() for w in cand.split()]
            lead_ok = _DFUNC | {"hi", "hello", "hey", "i", "can", "could", "would", "you", "pls", "please", "kindly"}
            if cand and len(words) <= 6 and not set(words) <= lead_ok and words[0] not in _REASON_BAD:
                reasons.append(_title(cand))
    if not reasons:
        segs = [x.strip() for x in re.split('''),
]


def main():
    raw = open(PATH, "rb").read()
    crlf = b"\r\n" in raw
    h = hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest()[:12]
    if h != V2_HASH:
        sys.exit(f"STOP: {PATH} is not the frozen v2 (hash {h}, expected {V2_HASH}); nothing written")
    text = raw.decode("utf-8").replace("\r\n", "\n")
    for i, (old, new) in enumerate(EDITS, 1):
        n = text.count(old)
        if n != 1:
            sys.exit(f"STOP: edit {i}: expected the anchor once, found {n}x; nothing written.\n--- anchor ---\n{old}")
        text = text.replace(old, new)
    out = text.replace("\n", "\r\n") if crlf else text
    open(PATH, "wb").write(out.encode("utf-8"))
    print("patched", PATH)


if __name__ == "__main__":
    main()
