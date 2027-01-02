"""Operator endpoints need a login; approvals fail closed; the launcher's printer works."""
import pytest
from fastapi.testclient import TestClient

from backend.main import app
from contextguard.approvals import ApprovalService, connect
from tests.conftest import operator_headers

APPROVER = [("/api/contextguard/confirm", {"task_id": "t", "approved": True}),
            ("/api/agent/resume", {"task_id": "t"}), ("/api/agent/stop", {"task_id": "t"}),
            ("/api/attack/clear", {}), ("/api/report/train", {}),
            ("/api/sessions/x/resume", {}), ("/api/sessions/x/deny", {}),
            ("/api/baseline/search/approve-drift", {"html": "x", "approved_by": "a", "reason": "r"})]
ANALYST = ["/api/audit", "/api/logs", "/api/contextguard/audit", "/api/contextguard/events"]


@pytest.mark.parametrize("path,body", APPROVER)
def test_approver_endpoints_reject_anonymous_and_analyst(path, body):
    client = TestClient(app)
    assert client.post(path, json=body).status_code == 401
    assert client.post(path, json=body, headers=operator_headers("analyst")).status_code == 403


@pytest.mark.parametrize("path", ANALYST)
def test_read_endpoints_need_analyst(path):
    client = TestClient(app)
    assert client.get(path).status_code == 401
    assert client.get(path, headers=operator_headers("analyst")).status_code == 200


def test_approval_not_committed_when_audit_write_fails(tmp_path):
    svc = ApprovalService(connect(str(tmp_path / "a.db")))
    svc.create_user("boss", "password-123", "approver")
    aid = svc.request("task", 1, {"type": "CLICK"}, 10)

    def broken(*a, **k):
        raise OSError("disk full")
    svc.audit.append = broken
    with pytest.raises(OSError):
        svc.decide(aid, "boss", "APPROVE", "ok")
    assert svc.status(aid)["status"] == "PENDING"
    assert svc.status(aid)["decisions"] == []


def test_launcher_printer_accepts_end(capsys):
    import launcher
    launcher.sp("a", end="")
    launcher.sp(".", end="", flush=True)
    assert capsys.readouterr().out == "a."


STARTERS = ["/api/sessions", "/api/tasks", "/api/agent/run", "/api/session/create", "/api/agent/launch-testbed"]


@pytest.mark.parametrize("path", STARTERS)
def test_starting_an_agent_or_task_needs_a_login(path):
    assert TestClient(app).post(path, json={}).status_code == 401


@pytest.mark.parametrize("path", ["/api/tasks", "/api/tasks/x", "/api/tasks/x/actions",
                                  "/api/sessions/x", "/api/contextguard/risk/x"])
def test_run_records_need_a_login(path):
    assert TestClient(app).get(path).status_code == 401
