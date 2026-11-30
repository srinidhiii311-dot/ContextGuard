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

        try:
            result = await self._executor(subject)
        except Exception as exc:
            entry["error"] = repr(exc)
            return Outcome(False, dec_name, audit_id, reason, approved, halted=False,
                           error=repr(exc), risk_score=risk, gate_result=res)
        entry["executed"] = True
        return Outcome(True, dec_name, audit_id, reason, approved, halted=False,
                       result=result, risk_score=risk, gate_result=res)
