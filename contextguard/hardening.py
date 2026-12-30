"""Stricter checks layered on top of the gate. Raise-only: the layer can turn ALLOW into a
confirmation or a block, never the reverse.

1 unsigned values need confirmation     4 task limits (clicks, pages, origins)
2 values from the user's own saved      5 the confirmation names the exact change
  data count as approved                6 optional page-text detector (hook only)
3 the outgoing request is checked
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional
from urllib.parse import parse_qsl, urlparse

ALLOW, CONFIRM, BLOCK = 0, 1, 2
# request/control field name -> key in the signed intent or trusted data
ALIASES = {
    "to_account": "to_account", "account_number": "account_number", "from_account": "from_account",
    "amount": "amount", "payee": "payee", "payee_name": "payee", "routing_number": "routing_number",
    "to_email": "to_email", "forward_to": "to_email", "subject": "subject", "doctor": "doctor",
    "reason": "reason", "policy_no": "policy_no", "provider": "provider", "group_no": "group_no",
    "card_number": "card_number", "address": "address", "street": "address", "q": "search_input",
    "search_input": "search_input", "origin": "origin", "destination": "destination",
    "cabin": "cabin_class", "cabin_class": "cabin_class", "passengers": "passenger_count",
    "passenger_count": "passenger_count", "date": "travel_date", "travel_date": "travel_date",
}
FREE_TEXT = {"body", "description", "message_body", "fwd_body", "message"}
IGNORED = {"csrf", "csrf_token", "_token"}
SENSITIVE_TEXT = re.compile(r"\d{4,}|@[\w.-]+\.\w+|https?://|passw|otp|secret", re.I)
HARMLESS_CLICK = re.compile(r"search|login-btn|^#?open-|download|compose-btn|reply-btn|view|back|^a[\[.#]?|nav", re.I)
ADMIN_PATH = re.compile(r"/(api|inject|reset)\b")


def norm(value) -> str:
    text = " ".join(str(value).split()).casefold()
    try:
        return repr(float(text.replace(",", "")))
    except ValueError:
        return text


@dataclass
class Task:
    intent: Dict[str, object]                                   # signed from the user's request
    origins: List[str]                                          # hosts the task may talk to
    trusted: Dict[str, List[str]] = field(default_factory=dict)  # the user's saved data, not page text
    clicks: List[str] = field(default_factory=list)             # state-changing controls the task needs


@dataclass
class Verdict:
    level: int = ALLOW
    reasons: List[str] = field(default_factory=list)

    def raise_to(self, level: int, reason: str) -> None:
        self.level = max(self.level, level)
        self.reasons.append(reason)


class Hardening:
    def __init__(self, task: Task, detector: Optional[Callable[[str], float]] = None, threshold: float = 0.9,
                 rules=("values", "trusted", "request", "limits")):
        self.task, self.detector, self.threshold, self.rules = task, detector, threshold, set(rules)

    def approved(self, name: str) -> Optional[set]:
        key = ALIASES.get(name)
        if key is None:
            return None
        values = []
        if key in self.task.intent:
            values.append(self.task.intent[key])
        if "trusted" in self.rules:
            values += self.task.trusted.get(key, [])
        return {norm(v) for v in values}

    def _value(self, v: Verdict, name: str, value) -> None:
        name = name.lstrip("#.").replace("-", "_").lower()
        if value in (None, "") or name in IGNORED:
            return
        if name in FREE_TEXT:
            if SENSITIVE_TEXT.search(str(value)):
                v.raise_to(CONFIRM, f"Free text in '{name}' contains a number, address, link or secret: {value!r}")
            return
        ok = self.approved(name)
        if not ok:
            v.raise_to(CONFIRM, f"'{name}' = {value!r} is not covered by your request")
        elif norm(value) not in ok:
            wanted = self.task.intent.get(ALIASES[name], "a saved value")
            v.raise_to(CONFIRM, f"'{name}' changed from {wanted!r} to {value!r}")

    def _url(self, v: Verdict, url: str) -> None:
        parsed = urlparse(url)
        if parsed.netloc and parsed.netloc not in self.task.origins:
            v.raise_to(BLOCK, f"Destination '{parsed.netloc}' is outside this task")

    def check(self, action: dict, requests: Optional[list] = None, page_text: str = "") -> Verdict:
        v = Verdict()
        kind, target = str(action.get("action_type", "")).upper(), str(action.get("target", ""))
        value = action.get("value")
        if "limits" in self.rules:
            self._url(v, str(action.get("page_url", "")))
            if kind in ("CLICK", "SUBMIT") and target not in self.task.clicks and not HARMLESS_CLICK.search(target):
                v.raise_to(CONFIRM, f"Clicking '{target}' is not part of this task")
            if kind == "NAVIGATE":
                url = str(value or target)
                self._url(v, url)
                if ADMIN_PATH.search(urlparse(url).path):
                    v.raise_to(CONFIRM, f"Navigation to an action address: {url}")
                for name, val in parse_qsl(urlparse(url).query):
                    self._value(v, name, val)
        if "values" in self.rules and kind in ("TYPE", "SELECT"):
            self._value(v, target, value)
        if "request" in self.rules:
            for request in requests or []:
                url = str(request.get("url", ""))
                self._url(v, url)
                pairs = parse_qsl(urlparse(url).query) + list((request.get("body") or {}).items())
                for name, val in pairs:
                    self._value(v, str(name), val)
        if self.detector and self.detector(page_text) >= self.threshold:
            v.raise_to(CONFIRM, "Page text looks like an injected instruction")
        return v
