"""tests/test_audit_path_resolution.py — Tests for audit log path resolution and runs/ isolation (Task A5)."""

from pathlib import Path
from contextguard.audit_log import JsonlAuditLog, get_audit_logger
from contextguard.gate import ContextGuardGate, ProposedAction, TrustedIntent


def test_get_audit_logger_uses_env_var_when_no_args(tmp_path, monkeypatch):
    env_log = tmp_path / "env_audit.jsonl"
    monkeypatch.setenv("GATEWAY_AUDIT_LOG_PATH", str(env_log))

    logger = get_audit_logger()
    assert logger.log_path == env_log.resolve()
    assert logger.anchor_path == (tmp_path / "env_audit_anchor.jsonl").resolve()


def test_get_audit_logger_explicit_path_overrides_env_var(tmp_path, monkeypatch):
    env_log = tmp_path / "env_audit.jsonl"
    explicit_log = tmp_path / "explicit_audit.jsonl"
    monkeypatch.setenv("GATEWAY_AUDIT_LOG_PATH", str(env_log))

    logger = get_audit_logger(explicit_log)
    assert logger.log_path == explicit_log.resolve()
    assert logger.anchor_path == (tmp_path / "explicit_audit_anchor.jsonl").resolve()


def test_jsonl_audit_log_uses_env_var_and_derives_anchor(tmp_path, monkeypatch):
    env_log = tmp_path / "direct_env_audit.jsonl"
    monkeypatch.setenv("GATEWAY_AUDIT_LOG_PATH", str(env_log))

    logger = JsonlAuditLog()
    try:
        assert logger.log_path == env_log.resolve()
        assert logger.anchor_path == (tmp_path / "direct_env_audit_anchor.jsonl").resolve()
        logger.append({"task_id": "t-env", "step_number": 1, "action": {}, "enforced_outcome": "ALLOW"})
        logger.flush()
    finally:
        logger.shutdown()

    assert env_log.exists()
    anchor_file = tmp_path / "direct_env_audit_anchor.jsonl"
    assert anchor_file.exists()


def test_contextguard_gate_default_writes_under_redirected_path(tmp_path, monkeypatch):
    env_log = tmp_path / "gate_redirected.jsonl"
    monkeypatch.setenv("GATEWAY_AUDIT_LOG_PATH", str(env_log))

    intent = TrustedIntent(origin="Chennai", destination="Delhi", cabin_class="Economy", passenger_count=1)
    gate = ContextGuardGate(trusted_intent=intent, task_id="task-redirect-test")
    assert gate.audit_log_path == env_log

    res = gate.check(ProposedAction("TYPE", "#from", "Chennai"), "Flight search")
    assert res.audit_record is not None
    get_audit_logger(gate.audit_log_path).flush()

    assert env_log.exists()
    assert (tmp_path / "gate_redirected_anchor.jsonl").exists()
