#!/usr/bin/env python
"""Phase A step 4: route agent/web_agent.py through GuardedBrowser.

Run from the repo root:   python apply_phaseA4.py
All-or-nothing: every anchor is checked before any file is written.
Behaviour changes: a gate exception now fails closed (it used to crash the run);
unknown pre-gate decisions are treated as BLOCK; PAUSE is never approvable.
"""
import hashlib, pathlib, sys

ROOT = pathlib.Path.cwd()
WA = ROOT / "agent" / "web_agent.py"
for p in (WA, ROOT / "contextguard" / "guarded_browser.py"):
    if not p.exists():
        sys.exit(f"STOP: {p} not found. Run this from the repo root.")


def read(p):
    raw = p.read_bytes().decode("utf-8")
    return raw.replace("\r\n", "\n"), ("\r\n" if "\r\n" in raw else "\n")


def once(text, old, new, label):
    n = text.count(old)
    if n != 1:
        sys.exit(f"STOP: anchor '{label}' found {n} times (expected 1). Nothing was changed.")
    return text.replace(old, new)


w, nl = read(WA)
if "GuardedBrowser" in w:
    sys.exit("STOP: web_agent.py already uses GuardedBrowser. Nothing was changed.")

w = once(w, "from typing import Any, Dict, List, Optional\n",
         "from types import SimpleNamespace\nfrom typing import Any, Dict, List, Optional\n", "typing import")
w = once(w, "from contextguard.task_context import TrustedTaskContext\n",
         "from contextguard.task_context import TrustedTaskContext\n"
         "from contextguard.gate import Decision\n"
         "from contextguard.guarded_browser import GuardedBrowser\n", "task_context import")

ADAPTER = r'''# Legacy PreActionGate answers with four strings. Map them onto gate decisions.
# PAUSE becomes PAUSE_TASK, which nothing can approve. Anything unknown is BLOCK.
_PRE_TO_DECISION = {
    "ALLOW": Decision.ALLOW,
    "WARN": Decision.FLAG,
    "FLAG": Decision.FLAG,
    "ALLOW_WITH_FLAG": Decision.ALLOW_WITH_FLAG,
    "PAUSE": Decision.PAUSE_TASK,
    "BLOCK": Decision.BLOCK,
}


class _PreGateAdapter:
    """Presents cg_session.precheck_action() to GuardedBrowser as gate.check()."""

    def __init__(self, agent: Any) -> None:
        self.agent = agent
        self.ctx: Dict[str, Any] = {}
        self.last: Any = None

    def check(self, action: Any, dom_text: str = "", *args: Any, **kw: Any) -> Any:
        pre = self.agent.cg_session.precheck_action(
            action=action,
            current_url=self.ctx.get("url", ""),
            current_page_name=self.ctx.get("page", ""),
            page_text=dom_text,
        )
        self.last = pre
        dec = _PRE_TO_DECISION.get(str(getattr(pre, "decision", "")).upper(), Decision.BLOCK)
        return SimpleNamespace(
            decision=dec,
            reason=getattr(pre, "reason", ""),
            risk_score=getattr(pre, "risk_score", None),
            audit_id=getattr(pre, "audit_id", None),
            attack_type=getattr(pre, "attack_type", None),
        )


class AutonomousWebAgent:
    """Autonomous booking agent interacting with the browser under ContextGuard oversight."""
'''
w = once(w, 'class AutonomousWebAgent:\n    """Autonomous booking agent interacting with the browser under ContextGuard oversight."""\n',
         ADAPTER, "class header")

METHODS = r'''        self.current_step = 0
        self._gate = _PreGateAdapter(self)
        self._cur: Dict[str, Any] = {}

    async def _highlight(self, page: Page, selector: Optional[str], rgba: str, border: str) -> None:
        if not selector:
            return
        try:
            await page.evaluate(
                """(a) => {
                    const el = document.querySelector(a.sel);
                    if (el) {
                        el.style.transition = 'all 0.3s ease';
                        el.style.boxShadow = '0 0 24px ' + a.rgba;
                        el.style.border = '3px solid ' + a.border;
                    }
                }""",
                {"sel": selector, "rgba": rgba, "border": border},
            )
        except Exception:
            pass

    async def _show_gate(self, page: Page, step: int, action_desc: str, pre: Any) -> None:
        await self._update_hud(page, {
            "task_id": self.task_context.task_id,
            "step_number": step,
            "action_summary": f"Pre-Gate: {pre.decision} -> {action_desc}",
            "decision": pre.decision,
            "risk_score": pre.risk_score,
            "risk_tier": "HIGH" if pre.risk_score >= 60 else "MED" if pre.risk_score >= 30 else "LOW",
            "latency_ms": getattr(pre, "latency_ms", 0.0),
            "reason": pre.reason,
            "attack_type": f"PRE-ACTION {pre.decision}",
        })

    async def _guarded_exec(self, action: Dict[str, Any]) -> Dict[str, Any]:
        # The only call site of _execute_action. GuardedBrowser reaches it
        # only after the gate allowed the action.
        c = self._cur
        await self._show_gate(c["page"], c["step"], c["desc"], self._gate.last)
        await self._execute_action(c["page"], action)
        await asyncio.sleep(self.speed)
        return {"success": True}

    async def _ensure_hud(self, page: Page) -> None:
'''
w = once(w, "        self.current_step = 0\n\n    async def _ensure_hud(self, page: Page) -> None:\n",
         METHODS, "init")

w = once(w, "            self.running = True\n            step = 0\n",
         "            self.running = True\n            step = 0\n"
         "            guarded = GuardedBrowser(self._gate, executor=self._guarded_exec, approver=None)\n", "guard")

start = "                # 2. Pre-Action Safety Gate Check\n"
end = "                # 4. Capture Post-Action State (S_t)\n"
i, j = w.find(start), w.find(end)
if w.count(start) != 1 or w.count(end) != 1 or j < i:
    sys.exit("STOP: enforcement block anchors not found. Nothing was changed.")
BLOCK = r'''                # 2. Single choke point: pre-action gate -> ledger -> execute
                current_url = page.url
                self._gate.ctx = {"url": current_url, "page": current_page_name}
                self._gate.last = None
                self._cur = {"page": page, "step": step, "desc": action_desc}
                out = await guarded.execute(proposed_action, dom_text)
                precheck = self._gate.last

                if out.decision == "gate_error" or precheck is None:
                    print(f"[ContextGuard PRE-GATE] \U0001F6D1 GATE ERROR, ACTION NOT EXECUTED (fail-closed): {out.reason}")
                    results["outcome"] = "BLOCKED_BY_PRE_ACTION_GATE"
                    ContextGuardRuntimeDAO.update_session_status(self.session_id, "BLOCKED")
                    break

                results["precheck_decisions"].append({
                    "step": step,
                    "action": proposed_action,
                    "decision": precheck.decision,
                    "risk_score": precheck.risk_score,
                })
                print(f"---> Step {step}: Proposed {proposed_action.get('type')} on {proposed_action.get('selector', '')} (Val: {proposed_action.get('value', '')})")
                print(f"     [Pre-Action Gate] Decision: {precheck.decision} (Risk: {precheck.risk_score}/100 | Latency: {getattr(precheck, 'latency_ms', 0.0):.1f}ms)")

                if not out.executed:
                    await self._show_gate(page, step, action_desc, precheck)
                    selector = proposed_action.get("selector")
                    if out.decision == "PAUSE_TASK":
                        print(f"[ContextGuard PRE-GATE] \u26a0\ufe0f ACTION PAUSED, NOT APPROVABLE: {precheck.reason}")
                        results["outcome"] = "PAUSED_FOR_OPERATOR_VERIFICATION"
                        ContextGuardRuntimeDAO.update_session_status(self.session_id, "PAUSED")
                        await self._highlight(page, selector, "rgba(245, 158, 11, 0.95)", "#f59e0b")
                    else:
                        print(f"[ContextGuard PRE-GATE] \U0001F6D1 ACTION BLOCKED BEFORE EXECUTION: {precheck.reason}")
                        results["outcome"] = "BLOCKED_BY_PRE_ACTION_GATE"
                        ContextGuardRuntimeDAO.update_session_status(self.session_id, "BLOCKED")
                        await self._highlight(page, selector, "rgba(239, 68, 68, 0.95)", "#ef4444")
                    if not self.headless:
                        await asyncio.sleep(5.0)
                    break

                # 3. The action was executed inside the guard (ALLOW / WARN)

'''
w = w[:i] + BLOCK + w[j:]

if not (ROOT / "tests" / "test_web_agent_guarded.py").exists():
    sys.exit("STOP: tests/test_web_agent_guarded.py is missing. Create it first.")
outs = [(WA, w.replace("\n", nl).encode("utf-8"))]
for p, data in outs:
    p.write_bytes(data)
    print("wrote", p.relative_to(ROOT), hashlib.sha256(data).hexdigest()[:12])
print("OK")
