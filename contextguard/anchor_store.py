"""External append-only anchor store, verification against it, and recovery.

The local anchor file can be deleted or rolled back together with the log. An
anchor store kept by another party closes that: it only appends, and refuses a
row count lower than one it already holds. Verification checks EVERY stored
anchor against the log, so a rewritten history fails even if the attacker holds
the signing key, as long as the attacker cannot change the store itself.

Not covered: records written after the last published anchor, records still in
the writer's buffer when the process dies, and a compromised store host.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock
from typing import Any, Dict, List, Optional, Tuple, Union


def _sign(secret: bytes, log_id: str, head: str, count: int) -> str:
    return hmac.new(secret, f"{log_id}|{head}|{count}".encode(), hashlib.sha256).hexdigest()


class FileAnchorStore:
    """Append-only store in a file. On Linux, put it under another account or
    `chattr +a` it; a file the gate user can rewrite gives no extra protection."""

    def __init__(self, path: Union[str, Path]) -> None:
        self.path = Path(path)
        self._lock = Lock()

    def anchors(self, log_id: str) -> List[Dict[str, Any]]:
        if not self.path.exists():
            return []
        with open(self.path, encoding="utf-8") as f:
            rows = [json.loads(l) for l in f if l.strip()]
        return [r for r in rows if r["log_id"] == log_id]

    def append(self, record: Dict[str, Any]) -> None:
        with self._lock:
            held = self.anchors(record["log_id"])
            if held and record["row_count"] < max(r["row_count"] for r in held):
                raise ValueError("anchor row_count went backwards")
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(record, sort_keys=True) + "\n")
                f.flush()
                os.fsync(f.fileno())


class HttpAnchorStore:
    """Client for `python -m contextguard.anchor_store`, run by another party."""

    def __init__(self, url: str, timeout: float = 2.0) -> None:
        self.url, self.timeout = url.rstrip("/"), timeout

    def anchors(self, log_id: str) -> List[Dict[str, Any]]:
        with urllib.request.urlopen(f"{self.url}/anchors/{log_id}", timeout=self.timeout) as r:
            return json.loads(r.read())

    def append(self, record: Dict[str, Any]) -> None:
        req = urllib.request.Request(f"{self.url}/anchors", data=json.dumps(record).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
        urllib.request.urlopen(req, timeout=self.timeout).read()


def store_from_env() -> Optional[Any]:
    loc = os.getenv("GATEWAY_ANCHOR_STORE", "").strip()
    if not loc:
        return None
    return HttpAnchorStore(loc) if loc.startswith(("http://", "https://")) else FileAnchorStore(loc)


def make_record(secret: bytes, log_id: str, head: str, count: int) -> Dict[str, Any]:
    return {"log_id": log_id, "head_hash": head, "row_count": count, "ts": time.time(),
            "hmac": _sign(secret, log_id, head, count)}


def _entry_hashes(path: Path) -> List[str]:
    out: List[str] = []
    if path.exists():
        with open(path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    try:
                        out.append(str(json.loads(line).get("entry_hash")))
                    except ValueError:
                        break
    return out


def verify_against_store(path: Union[str, Path], store: Any, secret: bytes,
                         log_id: Optional[str] = None) -> Tuple[bool, str]:
    p = Path(path)
    log_id = log_id or p.stem
    try:
        anchors = store.anchors(log_id)
    except Exception as exc:
        return False, f"anchor store unreachable: {exc!r}"
    if not anchors:
        return False, "no external anchor for this log"
    hashes = _entry_hashes(p)
    for a in anchors:
        n = int(a["row_count"])
        if not hmac.compare_digest(a["hmac"], _sign(secret, log_id, a["head_hash"], n)):
            return False, f"anchor signature invalid at row_count {n}"
        if n > len(hashes):
            return False, f"log has {len(hashes)} entries, external anchor expects {n}"
        if n and hashes[n - 1] != a["head_hash"]:
            return False, f"history differs from external anchor at row_count {n}"
    return True, f"consistent with {len(anchors)} external anchors"


def recover_audit_log(path: Union[str, Path], store: Any, secret: bytes,
                      log_id: Optional[str] = None) -> Dict[str, Any]:
    """Keep the longest prefix that both chains correctly and ends at an external
    anchor; move everything else to a quarantine file. Nothing is discarded."""
    from contextguard.audit_log import GENESIS, compute_entry_hash
    p = Path(path)
    log_id = log_id or p.stem
    lines = [l for l in open(p, encoding="utf-8").read().splitlines() if l.strip()]
    prev, chain = GENESIS, []
    for line in lines:
        try:
            d = json.loads(line)
            if d.get("prev_hash") != prev or d.get("entry_hash") != compute_entry_hash(d, prev):
                break
            prev = d["entry_hash"]
            chain.append(prev)
        except ValueError:
            break
    good = 0
    for a in store.anchors(log_id):
        n = int(a["row_count"])
        if (hmac.compare_digest(a["hmac"], _sign(secret, log_id, a["head_hash"], n))
                and 0 < n <= len(chain) and chain[n - 1] == a["head_hash"]):
            good = max(good, n)
    quarantine = p.with_name(f"{p.stem}.quarantine-{int(time.time() * 1000)}{p.suffix}")
    quarantine.write_text("".join(l + "\n" for l in lines[good:]), encoding="utf-8")
    tmp = p.with_suffix(".tmp")
    tmp.write_text("".join(l + "\n" for l in lines[:good]), encoding="utf-8")
    os.replace(tmp, p)
    return {"kept": good, "quarantined": len(lines) - good, "quarantine_file": str(quarantine),
            "lost_before_anchor": max([int(a["row_count"]) for a in store.anchors(log_id)] or [0]) - good}


def serve(path: str, port: int = 8765, host: str = "127.0.0.1") -> ThreadingHTTPServer:
    store = FileAnchorStore(path)

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a: Any) -> None:
            pass

        def _send(self, code: int, body: Any) -> None:
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            if self.path.startswith("/anchors/"):
                return self._send(200, store.anchors(self.path.rsplit("/", 1)[1]))
            self._send(404, {})

        def do_POST(self) -> None:
            if self.path != "/anchors":
                return self._send(404, {})
            try:
                store.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            except Exception as exc:
                return self._send(409, {"error": str(exc)})
            self._send(201, {})

    return ThreadingHTTPServer((host, port), H)


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="Append-only anchor service")
    ap.add_argument("--file", default="anchors.jsonl")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--host", default="127.0.0.1")
    a = ap.parse_args()
    serve(a.file, a.port, a.host).serve_forever()
