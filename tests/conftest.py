import hashlib
import os
import tempfile
from pathlib import Path
import pytest

# Ensure required environment variables exist for testing without hardcoded production fallbacks
os.environ.setdefault("JWT_SECRET", "test-jwt-secret-key-at-least-16-chars-min")
os.environ.setdefault("AUDIT_HMAC_SECRET", "test-audit-hmac-secret-at-least-16-chars-min")
os.environ.setdefault("GATE_API_SECRET", "test-gate-api-secret-min-32-chars-xx")

# Session-wide temp directory so import-time singletons / DB init never touch tracked runs/ or root DBs
_TEST_SESSION_TMPDIR = tempfile.mkdtemp(prefix="cg_test_session_")
_SESSION_PLATFORM_DB = os.path.join(_TEST_SESSION_TMPDIR, "session_platform.db")
os.environ.setdefault("GATEWAY_AUDIT_LOG_PATH", os.path.join(_TEST_SESSION_TMPDIR, "session_audit.jsonl"))
os.environ.setdefault("LLM_LOG_PATH", os.path.join(_TEST_SESSION_TMPDIR, "session_llm_calls.jsonl"))
os.environ.setdefault("LLM_CALLS_LOG_PATH", os.path.join(_TEST_SESSION_TMPDIR, "session_llm_calls.jsonl"))
os.environ.setdefault("CONTEXTGUARD_DB_PATH", _SESSION_PLATFORM_DB)
os.environ.setdefault("DB_PATH", os.path.join(_TEST_SESSION_TMPDIR, "session_contextguard.db"))

# Initialize schema in the session temp database so all tables (including audit_log) exist
from backend.database.db import init_db as _init_platform_db
from backend.db.models import init_db as _init_contextguard_db
_init_platform_db()
_init_contextguard_db()


def operator_headers(role: str = "approver") -> dict:
    """Login header for a real test account with the given role."""
    from backend.main import app
    from contextguard.approvals import issue_token
    svc, name = app.state.approval_svc, f"test-{role}"
    if not svc.get_user(name):
        svc.create_user(name, "test-password", role)
    return {"Authorization": "Bearer " + issue_token(name, role, os.environ["JWT_SECRET"])}


@pytest.fixture
def gate_token_factory():
    """Factory fixture to issue real session tokens for test tasks."""
    from backend.api.gate_auth import issue_session_token
    def _issue(task_id: str) -> str:
        return issue_session_token(task_id)
    return _issue


def make_signed_headers(
    task_id: str,
    body: object,
    token: str | None = None,
    nonce: str | None = None,
    timestamp: int | None = None,
) -> dict[str, str]:
    """Helper to build valid authentication and replay protection headers for a request."""
    import json
    import secrets
    import time
    from backend.api.gate_auth import compute_request_signature, issue_session_token

    if isinstance(body, (bytes, bytearray)):
        body_bytes = bytes(body)
    elif isinstance(body, str):
        body_bytes = body.encode("utf-8")
    elif isinstance(body, dict):
        body_bytes = json.dumps(body).encode("utf-8")
    else:
        body_bytes = str(body).encode("utf-8")

    if token is None:
        token = issue_session_token(task_id)
    if nonce is None:
        nonce = secrets.token_hex(16)
    if timestamp is None:
        timestamp = int(time.time())

    sig = compute_request_signature(task_id, nonce, timestamp, body_bytes)
    return {
        "Authorization": f"Bearer {token}",
        "X-Task-Id": task_id,
        "X-Request-Nonce": nonce,
        "X-Request-Timestamp": str(timestamp),
        "X-Request-Signature": sig,
        "Content-Type": "application/json",
    }


@pytest.fixture
def signed_headers_factory():
    """Factory fixture to build valid signed authentication & replay headers."""
    return make_signed_headers


@pytest.fixture(autouse=True)
def isolate_test_audit_log(tmp_path):
    """Sets GATEWAY_AUDIT_LOG_PATH and LLM_LOG_PATH to temporary files for every test to prevent polluting runs/."""
    temp_audit_file = str(tmp_path / "test_audit.jsonl")
    temp_llm_file = str(tmp_path / "test_llm_calls.jsonl")
    old_audit = os.environ.get("GATEWAY_AUDIT_LOG_PATH")
    old_llm = os.environ.get("LLM_LOG_PATH")
    old_llm_calls = os.environ.get("LLM_CALLS_LOG_PATH")

    os.environ["GATEWAY_AUDIT_LOG_PATH"] = temp_audit_file
    os.environ["LLM_LOG_PATH"] = temp_llm_file
    os.environ["LLM_CALLS_LOG_PATH"] = temp_llm_file
    os.environ.setdefault("CONTEXTGUARD_DB_PATH", _SESSION_PLATFORM_DB)
    yield temp_audit_file
    if old_audit is not None:
        os.environ["GATEWAY_AUDIT_LOG_PATH"] = old_audit
    else:
        os.environ.pop("GATEWAY_AUDIT_LOG_PATH", None)
    if old_llm is not None:
        os.environ["LLM_LOG_PATH"] = old_llm
    else:
        os.environ.pop("LLM_LOG_PATH", None)
    if old_llm_calls is not None:
        os.environ["LLM_CALLS_LOG_PATH"] = old_llm_calls
    else:
        os.environ.pop("LLM_CALLS_LOG_PATH", None)


_TRACKED_RUNS_FILES = [
    Path("runs/audit_log.jsonl"),
    Path("runs/audit_log_anchor.jsonl"),
    Path("runs/llm_calls.jsonl"),
]
_INITIAL_RUNS_HASHES: dict[Path, str] = {}


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def pytest_sessionstart(session):
    """Record SHA-256 hashes of tracked runs/ files before any tests execute."""
    _INITIAL_RUNS_HASHES.clear()
    for p in _TRACKED_RUNS_FILES:
        if p.exists() and p.is_file():
            _INITIAL_RUNS_HASHES[p] = _sha256_file(p)


def pytest_sessionfinish(session, exitstatus):
    """Fail the pytest session loudly if any tracked runs/ file was modified."""
    changed = []
    for p in _TRACKED_RUNS_FILES:
        if p in _INITIAL_RUNS_HASHES:
            if not p.exists():
                changed.append(f"{p} (deleted)")
            else:
                now_hash = _sha256_file(p)
                if now_hash != _INITIAL_RUNS_HASHES[p]:
                    changed.append(str(p))
        elif p.exists() and p.is_file():
            changed.append(f"{p} (created)")

    if changed:
        print("\n" + "=" * 72)
        print("ERROR: Tracked runs/ file(s) modified during pytest session:")
        for item in changed:
            print(f"  - {item}")
        print("=" * 72)
        session.exitstatus = 1

