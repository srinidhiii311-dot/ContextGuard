"""Tamper and recovery tests for the audit log with an external anchor store."""
import json
import threading

import pytest

from contextguard import audit_log as al
from contextguard.anchor_store import FileAnchorStore, HttpAnchorStore, make_record, recover_audit_log, serve


@pytest.fixture(autouse=True)
def keys(monkeypatch):
    monkeypatch.setenv("GATEWAY_INTENT_KEY", "i" * 32)
    monkeypatch.setenv("AUDIT_SIGNING_KEY", "a" * 32)
    monkeypatch.delenv("GATEWAY_ANCHOR_STORE", raising=False)


def build(tmp_path, n=400):
    store = FileAnchorStore(tmp_path / "other_party" / "anchors.jsonl")
    path = tmp_path / "audit_log.jsonl"
    log = al.JsonlAuditLog(path, anchor_store=store)
    for i in range(n):
        log.append({"event": "d", "n": i}, sync=(i % 100 == 99))
    log.flush()
    log.shutdown()
    return path, path.with_name("audit_log_anchor.jsonl"), store


def ok(path, store):
    return al.verify_audit_log(path, anchor_store=store).ok


def lines(p):
    return p.read_text().splitlines(keepends=True)


def rewrite(path, keep, edit=None, key=None):
    """Attacker rewrites the chain (and with `key`, re-signs the local anchor)."""
    prev, out = al.GENESIS, []
    for i, line in enumerate(lines(path)[:keep]):
        d = json.loads(line)
        if i == edit:
            d["n"] = -1
        d["prev_hash"] = prev
        d["entry_hash"] = prev = al.compute_entry_hash(d, prev)
        out.append(json.dumps(d, sort_keys=True) + "\n")
    path.write_text("".join(out))
    if key:
        import hashlib, hmac
        ts = 1.0
        sig = hmac.new(key, f"{prev}|{keep}|{ts!r}".encode(), hashlib.sha256).hexdigest()
        path.with_name("audit_log_anchor.jsonl").write_text(
            json.dumps({"ts": ts, "head_hash": prev, "row_count": keep, "hmac": sig}) + "\n")


def test_clean_log_verifies(tmp_path):
    path, _, store = build(tmp_path)
    assert ok(path, store)


def test_truncate_and_delete_anchor(tmp_path):
    path, anc, store = build(tmp_path)
    path.write_text("".join(lines(path)[:300]))
    anc.unlink()
    assert not al.verify_audit_log(path).ok       # even without the store
    assert not ok(path, store)


def test_rewrite_and_delete_anchor(tmp_path):
    path, anc, store = build(tmp_path)
    rewrite(path, 400, edit=10)
    anc.unlink()
    assert not ok(path, store)


def test_restore_earlier_log_and_anchor(tmp_path):
    path, anc, store = build(tmp_path)
    old_log, old_anc = "".join(lines(path)[:200]), None
    rewrite(path, 200, key=b"a" * 32)             # same content: a genuine earlier state
    assert path.read_text() == old_log
    assert al.verify_audit_log(path).ok           # local anchor alone accepts it
    assert not ok(path, store)


def test_stolen_key_rewrite_and_resign(tmp_path):
    path, _, store = build(tmp_path)
    rewrite(path, 400, edit=10, key=b"a" * 32)
    assert al.verify_audit_log(path).ok           # local anchor is fooled
    assert not ok(path, store)


def test_stolen_key_cannot_move_store_backwards(tmp_path):
    path, _, store = build(tmp_path)
    with pytest.raises(ValueError):
        store.append(make_record(b"a" * 32, path.stem, "0" * 64, 5))


def test_recovery_quarantines_the_tail(tmp_path):
    path, _, store = build(tmp_path)
    ls = lines(path)
    bad = json.loads(ls[350])
    bad["n"] = -1
    ls[350] = json.dumps(bad, sort_keys=True) + "\n"
    path.write_text("".join(ls))
    rep = recover_audit_log(path, store, b"a" * 32)
    assert rep["kept"] + rep["quarantined"] == 400 and 0 < rep["kept"] <= 350
    assert len(lines(path)) == rep["kept"]
    assert rep["lost_before_anchor"] == 400 - rep["kept"]


def test_audit_key_must_differ(monkeypatch):
    monkeypatch.setenv("AUDIT_SIGNING_KEY", "i" * 32)
    with pytest.raises(RuntimeError):
        al.get_audit_hmac_secret()


def test_http_store_round_trip(tmp_path):
    srv = serve(str(tmp_path / "a.jsonl"), port=0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        store = HttpAnchorStore(f"http://127.0.0.1:{srv.server_address[1]}")
        path = tmp_path / "audit_log.jsonl"
        log = al.JsonlAuditLog(path, anchor_store=store)
        for i in range(60):
            log.append({"n": i})
        log.flush()
        log.shutdown()
        assert ok(path, store) and log.store_failures == 0
        with pytest.raises(Exception):
            store.append(make_record(b"a" * 32, "audit_log", "0" * 64, 1))
    finally:
        srv.shutdown()
