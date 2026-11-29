agent/agent_controller.py:249:class AgentController:
agent/agent_controller.py:554:    ctrl  = AgentController(headless=True)
agent/browser_controller.py:156:    Never used directly by the agent — always through AgentController.
agent/web_agent.py:6:2. Pre-Action Safety Gate: precheck_action()
agent/web_agent.py:311:class AutonomousWebAgent:
agent/web_agent.py:454:                precheck = self.cg_session.precheck_action(
backend/main.py:870:    from agent.agent_controller import AgentController
backend/main.py:892:            ctrl = AgentController(
backend/session_controller/controller.py:67:        agent = BrowserAgent(
contextguard/intervention.py:16:Pass `intervention_hook=contextguard_hook` when constructing AgentController:
contextguard/intervention.py:20:    ctrl = AgentController(intervention_hook=hook)
contextguard/intervention.py:59:    Factory that returns an async callable compatible with AgentController's
contextguard/orchestrator.py:23:from contextguard.pre_action_gate import PreActionGate, PreCheckResult
contextguard/orchestrator.py:48:        self.pre_action_gate = PreActionGate(base_domain=base_domain)
contextguard/orchestrator.py:58:    def precheck_action(
contextguard/orchestrator.py:72:        res = self.pre_action_gate.evaluate_action(
contextguard/pre_action_gate.py:46:class PreActionGate:
contextguard/pre_action_gate.py:127:    def evaluate_action(
gateway/loader.py:285:    def evaluate_action(
live_adapter.py:1:"""live_adapter.py — Live-agent evaluation adapter wrapping AgentController.
live_adapter.py:18:from agent.agent_controller import AgentController, AgentState
live_adapter.py:62:    ctrl = AgentController(
run_agent_session.py:25:from agent.web_agent import AutonomousWebAgent
run_agent_session.py:102:    agent = AutonomousWebAgent(
scripts/run_calibration_benchmark.py:116:    agent = BrowserAgent(
scripts/run_comprehensive_benchmark.py:143:    agent = BrowserAgent(
scripts/run_heldout_benchmark.py:143:    agent = BrowserAgent(
tests/test_a2_unified_paths.py:5:1. Parity: canonical gate vs PreActionGate on 200 dev records.
tests/test_a2_unified_paths.py:26:from contextguard.pre_action_gate import PreActionGate
tests/test_a2_unified_paths.py:35:# Test 1: Parity between Canonical Gate and PreActionGate on 200 Dev Records
tests/test_a2_unified_paths.py:39:    """Verify 100% decision parity between canonical gate and PreActionGate across 200 dev records."""
tests/test_a2_unified_paths.py:66:    pre_gate = PreActionGate()
tests/test_a2_unified_paths.py:85:        p_res = pre_gate.evaluate_action(
tests/test_a2_unified_paths.py:110:    Verifies full parity across canonical gate, PreActionGate, and BrowserAgent paths.
tests/test_a2_unified_paths.py:139:    pre_gate = PreActionGate()
tests/test_a2_unified_paths.py:157:        # 2. PreActionGate check
tests/test_a2_unified_paths.py:160:        p_res = pre_gate.evaluate_action(
tests/test_a2_unified_paths.py:176:        # Compare canonical gate vs PreActionGate
tests/test_a2_unified_paths.py:203:            agent = BrowserAgent(
tests/test_a2_unified_paths.py:252:        assert "precheck_action" in src or "pre_action_gate" in src, (
