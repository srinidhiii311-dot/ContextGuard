"""Tests for scripts/verify_audit_per_config.py (per-config audit verifier)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from contextguard.audit_log import JsonlAuditLog

ROOT_DIR = Path(__file__).resolve().parent.parent
SCRIPT = ROOT_DIR / "scripts" / "verify_audit_per_config.py"


@pytest.fixture
def tool():
    spec = importlib.util.spec_from_file_location("verify_audit_per_config", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def make_log(path: Path, n: int = 6) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    logger = JsonlAuditLog(path)
    for i in range(n):
        logger.append({
            "task_id": f"t_{i}",
            "step_number": i + 1,
            "action": {"type": "CLICK", "target": f"#b{i}"},
            "decision": "ALLOW",
            "reason": "OK",
        })
    logger.flush()
    return path


def anchor_of(log: Path) -> Path:
    return log.with_name(log.stem + "_anchor.jsonl")


def snapshot(root: Path) -> dict:
    return {
        str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*")) if p.is_file()
    }


def tamper_edit(log: Path, index: int) -> None:
    with open(log, "r", encoding="utf-8") as f:
        entries = [json.loads(l) for l in f if l.strip()]
    entries[index]["decision"] = "BLOCK"
    entries[index]["reason"] = "Tampered reason by attacker"
    with open(log, "w", encoding="utf-8") as f:
        for e in entries:
            f.write(json.dumps(e, sort_keys=True) + "\n")


def test_two_intact_configs_pass(tool, tmp_path, capsys):
    a = make_log(tmp_path / "cfgA" / "audit_log.jsonl")
    b = make_log(tmp_path / "cfgB" / "audit_log.jsonl")
    assert tool.verify_one(a, tmp_path)[:2] == ("cfgA", "PASS")
    assert tool.verify_one(b, tmp_path)[:2] == ("cfgB", "PASS")
    code = tool.main(["--root", str(tmp_path)])
    out = capsys.readouterr().out
    assert code == 0
    assert "PASS:2" in out


def test_edited_entry_fails_only_that_config(tool, tmp_path, capsys):
    a = make_log(tmp_path / "cfgA" / "audit_log.jsonl", 8)
    b = make_log(tmp_path / "cfgB" / "audit_log.jsonl", 8)
    tamper_edit(b, 4)
    assert tool.verify_one(a, tmp_path)[1] == "PASS"
    config, status, _, reason = tool.verify_one(b, tmp_path)
    assert (config, status) == ("cfgB", "FAIL")
    assert "broken_index=4" in reason
    assert tool.main(["--root", str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert "PASS:1" in out and "FAIL:1" in out


def test_tail_truncation_with_anchor_fails(tool, tmp_path):
    log = make_log(tmp_path / "cfgT" / "audit_log.jsonl", 10)
    assert anchor_of(log).exists()
    with open(log, "r", encoding="utf-8") as f:
        lines = [l for l in f if l.strip()]
    with open(log, "w", encoding="utf-8") as f:
        f.writelines(lines[:6])
    assert tool.verify_one(log, tmp_path)[1] == "FAIL"
    assert tool.main(["--root", str(tmp_path)]) == 1


def test_missing_anchor_is_unanchored_and_strict_fails(tool, tmp_path):
    log = make_log(tmp_path / "cfgU" / "audit_log.jsonl")
    anchor_of(log).unlink()
    assert tool.verify_one(log, tmp_path)[1] == "UNANCHORED"
    assert not anchor_of(log).exists()
    assert tool.main(["--root", str(tmp_path)]) == 0
    assert tool.main(["--root", str(tmp_path), "--strict"]) == 1


def test_empty_and_missing_logs_are_empty_and_fail(tool, tmp_path):
    empty = tmp_path / "cfgE" / "audit_log.jsonl"
    empty.parent.mkdir(parents=True)
    empty.write_text("", encoding="utf-8")
    assert tool.verify_one(empty, tmp_path)[1] == "EMPTY"
    assert tool.main(["--root", str(tmp_path)]) == 1
    missing = tmp_path / "nope" / "audit_log.jsonl"
    assert tool.verify_one(missing, tmp_path)[1] == "EMPTY"
    assert tool.main(["--path", str(missing)]) == 1


def test_no_logs_found_exits_nonzero(tool, tmp_path, capsys):
    assert tool.main(["--root", str(tmp_path)]) == 1
    assert "No audit log" in capsys.readouterr().out


def test_exception_reports_error_with_secret_hint(tool, tmp_path, monkeypatch, capsys):
    log = make_log(tmp_path / "cfgX" / "audit_log.jsonl")
    def boom(*args, **kwargs):
        raise RuntimeError("AUDIT_HMAC_SECRET must be set")
    monkeypatch.setattr(tool, "verify_audit_log", boom)
    assert tool.verify_one(log, tmp_path)[1] == "ERROR"
    assert tool.main(["--root", str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert "ERROR" in out and "HMAC secret must match" in out


def test_source_is_ascii_and_help_works_on_cp1252_console():
    SCRIPT.read_bytes().decode("ascii")
    env = {**os.environ, "PYTHONIOENCODING": "cp1252"}
    proc = subprocess.run([sys.executable, str(SCRIPT), "--help"],
                          capture_output=True, text=True, env=env, timeout=60)
    assert proc.returncode == 0
    assert "UnicodeEncodeError" not in proc.stderr


def test_cli_subprocess_on_intact_tree(tmp_path):
    make_log(tmp_path / "cfgA" / "audit_log.jsonl")
    make_log(tmp_path / "cfgB" / "audit_log.jsonl")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--root", str(tmp_path)],
                          capture_output=True, text=True, env=dict(os.environ), timeout=120)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "PASS:2" in proc.stdout


def test_tool_never_modifies_files(tool, tmp_path):
    make_log(tmp_path / "intact" / "audit_log.jsonl", 8)
    bad = make_log(tmp_path / "tampered" / "audit_log.jsonl", 8)
    tamper_edit(bad, 4)
    un = make_log(tmp_path / "unanchored" / "audit_log.jsonl", 8)
    anchor_of(un).unlink()
    before = snapshot(tmp_path)
    tool.main(["--root", str(tmp_path)])
    tool.main(["--root", str(tmp_path), "--strict"])
    assert snapshot(tmp_path) == before
