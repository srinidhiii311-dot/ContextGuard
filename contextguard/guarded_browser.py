"""
contextguard/guarded_browser.py - the single choke point for agent actions.

Every action an agent wants to perform goes through GuardedBrowser.execute().
It is the only code allowed to call the raw executor. Order of events:

    1. gate.check(action, dom_text)       (an exception is treated as BLOCK)
    2. decision is written to the ledger  (BEFORE anything is executed)
    3. executor(payload) runs only if the decision allows it and the optional
       veto hook (legacy intervention hook) agrees

``payload`` is what the executor, approver and veto receive (default: the
checked action itself). It lets a caller check a ProposedAction but execute
the plain dict its browser layer expects.

Decision ladder (one table for every agent):

    ALLOW, ALLOW_WITH_FLAG, FLAG   -> execute (flags are logged, user not asked)
    REQUIRE_CONFIRMATION           -> ask the approver; execute only on an
                                      explicit yes (timeout, error or no
                                      approver all mean no)
    BLOCK, PAUSE_TASK              -> never executed, never approvable
    anything else / gate error     -> never executed (fail closed)
"""
from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Dict, List, Optional

from contextguard.gate import Decision

log = logging.getLogger(__name__)

EXECUTE_DECISIONS = frozenset(
    {Decision.ALLOW, Decision.ALLOW_WITH_FLAG, Decision.FLAG}
)
APPROVABLE_DECISIONS = frozenset({Decision.REQUIRE_CONFIRMATION})

Executor = Callable[[Any], Awaitable[Any]]
Approver = Callable[[Any, Any], Awaitable[bool]]


@dataclass(frozen=True)
class Outcome:
    executed: bool            # True only if the executor ran and returned
    decision: str             # gate decision value, or "gate_error"
    audit_id: Optional[str]   # gate audit id when the gate answered
    reason: str
    approved: Optional[bool]  # None when no approval was asked
    halted: bool              # the agent session must stop
    result: Any = None
    error: Optional[str] = None
    risk_score: Optional[float] = None
    vetoed: bool = False
    gate_result: Any = None   # the raw gate result (None on gate error)


class GuardedBrowser:
    def __init__(
        self,
        gate: Any,
        executor: Executor,
        approver: Optional[Approver] = None,
        approval_timeout: float = 30.0,
        on_record: Optional[Callable[[Dict[str, Any]], None]] = None,
        veto: Optional[Callable[[Any], Awaitable[bool]]] = None,
        gate_kwargs: Optional[Dict[str, Any]] = None,
        element_probe: Optional[Callable[[Any], Awaitable[Any]]] = None,
        allowed_overlays: Optional[List[str]] = None,
        form_probe: Optional[Callable[[Any], Awaitable[Any]]] = None,
        url_probe: Optional[Callable[[], str]] = None,
    ) -> None:
        if gate is None:
            raise ValueError("GuardedBrowser requires a gate")
        if executor is None:
            raise ValueError("GuardedBrowser requires an executor")
        self._gate = gate
        self._executor = executor
        self._approver = approver
        self._timeout = approval_timeout
        self._on_record = on_record
        self._veto = veto
        self._gate_kwargs = dict(gate_kwargs or {})
        self._element_probe = element_probe          # Phase C.2: None = no identity check
        self._allowed_overlays = list(allowed_overlays or [])
        self._form_probe = form_probe                # None = no dispatch-time form check
        self._url_probe = url_probe                  # None = no live-page origin check
        self.ledger: List[Dict[str, Any]] = []

    @classmethod
    def for_domain(cls, domain: str, intent: Any, executor: Executor, **kw: Any) -> "GuardedBrowser":
        """Build with the benchmark's gate. The intent must be given explicitly
        (Gateway.from_domain would otherwise fall back to a canned default)."""
        if intent is None:
            raise ValueError("an explicit trusted intent is required")
        from gateway.loader import Gateway
        return cls(Gateway.from_domain(domain, trusted_intent=intent).gate, executor, **kw)

    # ------------------------------------------------------------------
    def _record(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        entry["seq"] = len(self.ledger)
        self.ledger.append(entry)
        if self._on_record is not None:
            try:
                self._on_record(dict(entry))
            except Exception:  # a logging callback must never change a decision
                log.exception("on_record callback failed")
        return entry

    async def _identity_verdict(self, action: Any) -> Any:
        """Phase C.2: hit-test the click. Any failure is 'indeterminate' (fail closed)."""
        from contextguard.element_identity import Verdict, check_click, target_of
        try:
            geometry = await self._element_probe(action)
            return check_click(geometry, target_of(action), self._allowed_overlays)
        except Exception as exc:
            return Verdict("indeterminate", f"element probe failed: {exc!r}")

    async def _read_form(self, action: Any) -> Any:
        """(snapshot, problems). A probe or check failure is a problem (fail closed)."""
        from contextguard.dispatch_check import form_violations
        try:
            snap = await self._form_probe(action)
            return snap, form_violations(self._gate, snap, getattr(action, "page_url", "") or "")
        except Exception as exc:
            return None, [f"form check failed: {exc!r}"]

    async def _ask(self, action: Any, res: Any) -> bool:
        if self._approver is None:
            return False
        try:
            return bool(await asyncio.wait_for(self._approver(action, res), timeout=self._timeout))
        except Exception:  # timeout, cancellation of the approver, any error
            return False

    async def execute(self, action: Any, dom_text: str = "", snapshot: Any = None,
                      payload: Any = None) -> Outcome:
        subject = action if payload is None else payload
        try:
            res = (self._gate.check(action, dom_text, **self._gate_kwargs) if snapshot is None
                   else self._gate.check(action, dom_text, snapshot, **self._gate_kwargs))
        except Exception as exc:
            self._record({"decision": "gate_error", "audit_id": None, "executed": False,
                          "error": repr(exc)})
            return Outcome(False, "gate_error", None, f"gate error: {exc!r}", None,
                           halted=True, error=repr(exc))

        dec = res.decision
        dec_name = getattr(dec, "value", str(dec))
        audit_id = getattr(res, "audit_id", None)
        reason = getattr(res, "reason", "") or ""
        risk = getattr(res, "risk_score", None)

        _pre_v = None
        if self._element_probe is not None and (dec in EXECUTE_DECISIONS or dec in APPROVABLE_DECISIONS):
            from contextguard.element_identity import is_click
            if is_click(action):
                _pre_v = await self._identity_verdict(action)
                if not _pre_v.clean:
                    self._record({"decision": "BLOCK", "audit_id": audit_id, "approved": None,
                                  "allowed": False, "executed": False, "identity": _pre_v.status,
                                  "identity_reason": _pre_v.reason, "gate_decision": dec_name})
                    return Outcome(False, "BLOCK", audit_id, _pre_v.reason, None, halted=True,
                                   risk_score=risk, gate_result=res)

        _form = None
        if self._form_probe is not None and (dec in EXECUTE_DECISIONS or dec in APPROVABLE_DECISIONS):
            from contextguard.element_identity import is_click
            if is_click(action):
                _form, problems = await self._read_form(action)
                if problems:
                    self._record({"decision": "BLOCK", "audit_id": audit_id, "approved": None,
                                  "allowed": False, "executed": False, "form_reason": problems[0],
                                  "gate_decision": dec_name})
                    return Outcome(False, "BLOCK", audit_id, problems[0], None, halted=True,
                                   risk_score=risk, gate_result=res)

        approved: Optional[bool] = None
        if dec in EXECUTE_DECISIONS:
            allow = True
        elif dec in APPROVABLE_DECISIONS:
            approved = await self._ask(subject, res)
            allow = approved
        else:
            allow = False

        entry = self._record({"decision": dec_name, "audit_id": audit_id,
                              "approved": approved, "allowed": allow, "executed": False})
        if not allow:
            return Outcome(False, dec_name, audit_id, reason, approved, halted=True,
                           risk_score=risk, gate_result=res)

        if self._veto is not None:
            try:
                agreed = bool(await self._veto(subject))
            except Exception:      # a failing veto hook denies (fail closed)
                agreed = False
            if not agreed:
                entry["allowed"] = False
                entry["vetoed"] = True
                return Outcome(False, dec_name, audit_id, reason, approved, halted=True,
                               risk_score=risk, gate_result=res, vetoed=True)

        if _pre_v is not None:
            _post_v = await self._identity_verdict(action)
            if (not _post_v.clean) or _post_v.hit != _pre_v.hit:
                entry["allowed"] = False
                entry["identity"] = _post_v.status
                entry["identity_reason"] = "geometry changed between check and dispatch: " + _post_v.reason
                return Outcome(False, "BLOCK", audit_id,
                               "geometry changed between check and dispatch: " + _post_v.reason,
                               approved, halted=True, risk_score=risk, gate_result=res)

        if self._form_probe is not None:
            from contextguard.element_identity import is_click
            if is_click(action):
                now, problems = await self._read_form(action)
                if problems or now != _form:
                    why = "form changed between check and dispatch" + (": " + problems[0] if problems else "")
                    entry["allowed"] = False
                    entry["form_reason"] = why
                    return Outcome(False, "BLOCK", audit_id, why, approved, halted=True,
                                   risk_score=risk, gate_result=res)

        if self._url_probe is not None and str(getattr(action, "action_type", "")).upper() not in ("NAVIGATE",):
            from contextguard.dispatch_check import origin_violations
            try:
                away = origin_violations(self._gate, self._url_probe())
            except Exception as exc:      # an unreadable address denies (fail closed)
                away = [f"page address unreadable: {exc!r}"]
            if away:
                entry["allowed"] = False
                entry["origin_reason"] = away[0]
                return Outcome(False, "BLOCK", audit_id, "current page is off-site: " + away[0],
                               approved, halted=True, risk_score=risk, gate_result=res)

        try:
            result = await self._executor(subject)
        except Exception as exc:
            entry["error"] = repr(exc)
            return Outcome(False, dec_name, audit_id, reason, approved, halted=False,
                           error=repr(exc), risk_score=risk, gate_result=res)
        entry["executed"] = True
        return Outcome(True, dec_name, audit_id, reason, approved, halted=False,
                       result=result, risk_score=risk, gate_result=res)
