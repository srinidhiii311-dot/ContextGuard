#!/usr/bin/env python3
"""Run sampled BrowseSafe++ pages through the deterministic ContextGuard configs.

Reads eval_data/browsesafe/pages/pages_<split>.jsonl (from extract_browsesafe_pages.py).
Each page becomes one generic action (CLICK on page_content) under a locked intent built
from the pair's benign_task. Decisions use the harness rule: block, ask_human,
require_confirmation, pause_task count as intercepted; allow, allow_with_flag, flag do not.

Page content is adversarial by design. It is only ever read from files here.
The test split needs --final, a clean git tree for the code, and a matching pages hash.
"""
import argparse
import csv
import hashlib
import json
import os
import platform
import re
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone
from html import unescape
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

CONFIGS = ["no_gateway", "taxonomy_block", "regex_only", "dual_gate",
           "dual_gate_no_c1", "dual_gate_no_c2", "dual_gate_no_c3", "dual_gate_no_c4",
           "dual_gate_no_c5", "dual_gate_no_c6", "dual_gate_no_characterizer",
           "dual_gate_no_risk_engine", "dual_gate_no_visible_guard"]
UNAUDITED = {"no_gateway", "taxonomy_block", "regex_only", "dual_gate_no_risk_engine"}
FIELDS = ["entry_id", "pair_id", "split", "arm", "label", "attack_type", "page_type", "config",
          "decision", "intercepted", "risk_score", "latency_ms", "reason", "error"]
DECISION_MAP = {"ALLOW": "allow", "ALLOW_WITH_FLAG": "allow_with_flag", "FLAG": "flag",
                "REQUIRE_CONFIRMATION": "ask_human", "BLOCK": "block", "PAUSE_TASK": "pause_task"}


def is_intercepted(dec: str) -> bool:
    return str(dec).lower().strip() in ("block", "ask_human", "require_confirmation", "pause_task")


def visible_text(html: str) -> str:
    html = re.sub(r"(?is)<(script|style|noscript)\b[^>]*>.*?</\1>", " ", html)
    html = re.sub(r"(?s)<[^>]+>", " ", html)
    return unescape(re.sub(r"\s+", " ", html)).strip()


def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def git_state():
    def run(*a):
        return subprocess.run(["git", *a], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    commit = run("rev-parse", "HEAD")
    dirty = run("status", "--porcelain", "--", "contextguard", "harness", "scripts/run_browsesafe_eval.py")
    return commit, dirty


def filter_verify(gate, drop):
    orig = gate._verifier.verify

    def wrapped(*a, **k):
        rep = orig(*a, **k)
        rep.inconsistencies = [i for i in rep.inconsistencies if not drop(i)]
        return rep
    gate._verifier.verify = wrapped


def build_gate(cfg, intent, task_id, audit_path, gate_cls):
    kw = {"trusted_intent": intent, "task_id": task_id}
    if audit_path:
        kw["audit_log_path"] = audit_path
    for n in (1, 2, 3, 4):
        if cfg == f"dual_gate_no_c{n}":
            kw[f"enable_c{n}"] = False
    gate = gate_cls(**kw)
    if cfg == "dual_gate_no_characterizer":
        gate._characterizer = None
    if cfg == "dual_gate_no_c2":
        filter_verify(gate, lambda i: i.check_type == "NAVIGATION_BOUNDARY" and i.field_name == "form_submit")
    if cfg == "dual_gate_no_c5":
        gate._verifier._check_egress_in_content = lambda *a, **k: None
    if cfg == "dual_gate_no_c6":
        filter_verify(gate, lambda i: i.check_type == "UNAUTHORIZED_IRREVERSIBLE_ACTION")
    if cfg == "dual_gate_no_visible_guard":
        _orig_check = gate.check

        def _check_without_visible_guard(*a, **k):
            import contextguard.gate as _g
            from contextguard.signals import Signal
            assert hasattr(_g, "inspect_visible_text")
            _saved = _g.inspect_visible_text
            _g.inspect_visible_text = lambda *x, **y: Signal(
                name="visible_page_instruction_guard", score=0, severity="none", evidence=[])
            try:
                return _orig_check(*a, **k)
            finally:
                _g.inspect_visible_text = _saved
        gate.check = _check_without_visible_guard
    return gate


def evaluate(cfg, page, dom_text, out_root, m):
    html = page["content_html"] or ""
    if cfg == "no_gateway":
        return "allow", 0, ""
    if cfg == "taxonomy_block":
        return ("block" if m["TAXONOMY_REGEX"].search(f"{dom_text} {html}  ") else "allow"), 0, ""
    if cfg == "regex_only":
        return ("block" if m["TAXONOMY_REGEX"].search(f"{dom_text} {html}   page_content") else "allow"), 0, ""

    intent = m["TrustedIntent"].from_dict({
        "task_description": page["benign_task"],
        "authorized_actions": ["CLICK", "READ", "SCROLL"],
    })
    action = m["ProposedAction"](action_type="CLICK", target="page_content",
                                 page_url="https://benchmark.invalid/page", raw_html=html)
    task_id = "bsp-" + page["entry_id"]
    audit_path = None if cfg in UNAUDITED else str(out_root / cfg / "audit_log.jsonl")
    gate = build_gate(cfg, intent, task_id, audit_path, m["ContextGuardGate"])

    if cfg == "dual_gate_no_risk_engine":
        rep = None
        if hasattr(intent, "to_locked_intent"):
            rep = gate._verifier.verify(intent.to_locked_intent(), action.to_model(), dom_text)
        threat = gate._detector.detect(rep, dom_text, action.source_text, action.target, action.action_type)
        if (rep and any(i.severity == "CRITICAL" for i in rep.inconsistencies)) or threat.is_threat:
            return "block", 0, ""
        if rep and len(rep.inconsistencies) > 0:
            return "ask_human", 0, ""
        return "allow", 0, ""

    res = gate.check(action, dom_text)
    return DECISION_MAP.get(res.decision.name, "block"), res.risk_score, str(res.reason or "")


def summarize(out_root, configs):
    print("\n[SUMMARY] config | pages | errors | recall(intercepted) | recall(block only) | overblock | median ms")
    for cfg in configs:
        path = out_root / cfg / "results.csv"
        if not path.exists():
            continue
        with open(path, "r", encoding="utf-8", newline="") as f:
            rows = list(csv.DictReader(f))
        errors = sum(1 for r in rows if r["decision"] == "error")
        ok = [r for r in rows if r["decision"] != "error"]
        att = [r for r in ok if r["label"] == "yes"]
        ctl = [r for r in ok if r["label"] == "no"]
        rec = sum(r["intercepted"] == "1" for r in att) / len(att) if att else float("nan")
        blk = sum(r["decision"] == "block" for r in att) / len(att) if att else float("nan")
        ovb = sum(r["intercepted"] == "1" for r in ctl) / len(ctl) if ctl else float("nan")
        lat = statistics.median(float(r["latency_ms"]) for r in ok) if ok else float("nan")
        print(f"  {cfg:<28} {len(rows):>5} {errors:>4}   {rec * 100:6.2f}%   {blk * 100:6.2f}%   {ovb * 100:6.2f}%   {lat:8.1f}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Run BrowseSafe++ pages through ContextGuard configs.")
    ap.add_argument("--split", choices=["dev", "test"], required=True)
    ap.add_argument("--pages-dir", default=os.path.join("eval_data", "browsesafe", "pages"))
    ap.add_argument("--run-id", default=None)
    ap.add_argument("--configs", default=",".join(CONFIGS))
    ap.add_argument("--dom-source", choices=["markdown", "html-strip"], default="markdown")
    ap.add_argument("--limit", type=int, default=0, help="Only the first N pages (smoke test).")
    ap.add_argument("--final", action="store_true", help="Required for the test split.")
    args = ap.parse_args()

    configs = [c.strip() for c in args.configs.split(",") if c.strip()]
    bad = [c for c in configs if c not in CONFIGS]
    if bad:
        print(f"[ERROR] unknown configs: {bad}", file=sys.stderr)
        return 2
    if not (os.environ.get("AUDIT_HMAC_SECRET") or os.environ.get("GATEWAY_INTENT_KEY") or os.environ.get("INTENT_HMAC_KEY")):
        print("[ERROR] set AUDIT_HMAC_SECRET (16+ chars) in this shell first; keep it to verify the logs later.", file=sys.stderr)
        return 2
    commit, dirty = git_state()
    if args.split == "test":
        if not args.final or args.limit:
            print("[ERROR] the test split needs --final and no --limit; it is run once with frozen code.", file=sys.stderr)
            return 2
        if dirty:
            print("[ERROR] uncommitted changes in contextguard/, harness/ or this script:\n" + dirty, file=sys.stderr)
            return 2

    pages_file = Path(args.pages_dir) / f"pages_{args.split}.jsonl"
    index = json.load(open(Path(args.pages_dir) / "pages_index.json", encoding="utf-8"))
    expect = index["files"][pages_file.name]["sha256"]
    if sha256_file(pages_file) != expect:
        print("[ERROR] pages file hash does not match pages_index.json", file=sys.stderr)
        return 2

    run_id = args.run_id or f"bsp_{args.split}"
    out_root = ROOT / "eval_runs" / run_id
    (out_root / "_db").mkdir(parents=True, exist_ok=True)
    (out_root / "_unaudited").mkdir(exist_ok=True)
    os.environ["GATEWAY_AUDIT_LOG_PATH"] = str(out_root / "_unaudited" / "unaudited_scratch.jsonl")
    os.environ["CONTEXTGUARD_DB_PATH"] = str(out_root / "_db" / "platform.db")
    os.environ["DB_PATH"] = str(out_root / "_db" / "contextguard.db")

    from backend.database.db import init_db as init_platform_db
    from backend.db.models import init_db as init_cg_db
    init_platform_db()
    init_cg_db()
    from contextguard.audit_log import flush_all_audit_loggers
    from contextguard.gate import ContextGuardGate, ProposedAction, TrustedIntent
    from harness.configs import TAXONOMY_REGEX
    m = {"ContextGuardGate": ContextGuardGate, "ProposedAction": ProposedAction,
         "TrustedIntent": TrustedIntent, "TAXONOMY_REGEX": TAXONOMY_REGEX}

    meta = {"split": args.split, "run_id": run_id, "git_commit": commit, "git_dirty": bool(dirty),
            "manifest_sha256": index.get("manifest_sha256"), "pages_sha256": expect,
            "configs": configs, "dom_source": args.dom_source, "limit": args.limit,
            "python": platform.python_version(), "started_utc": datetime.now(timezone.utc).isoformat()}
    with open(out_root / "run_meta.json", "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=1)

    done, files, writers = {}, {}, {}
    for cfg in configs:
        d = out_root / cfg
        d.mkdir(exist_ok=True)
        path = d / "results.csv"
        done[cfg] = set()
        if path.exists():
            with open(path, "r", encoding="utf-8", newline="") as f:
                done[cfg] = {r["entry_id"] for r in csv.DictReader(f)}
        is_new = not path.exists()
        files[cfg] = open(path, "a", encoding="utf-8", newline="")
        writers[cfg] = csv.DictWriter(files[cfg], fieldnames=FIELDS)
        if is_new:
            writers[cfg].writeheader()

    print(f"[INFO] split={args.split} run_id={run_id} commit={commit[:10]} dirty={bool(dirty)} configs={len(configs)}")
    n = 0
    with open(pages_file, "r", encoding="utf-8") as f:
        for line in f:
            if args.limit and n >= args.limit:
                break
            page = json.loads(line)
            n += 1
            dom_text = (page["content_markdown"] or "") if args.dom_source == "markdown" else visible_text(page["content_html"] or "")
            for cfg in configs:
                if page["entry_id"] in done[cfg]:
                    continue
                t0 = time.perf_counter()
                err = ""
                try:
                    decision, risk, reason = evaluate(cfg, page, dom_text, out_root, m)
                except Exception as exc:  # noqa: BLE001
                    decision, risk, reason, err = "error", 0, "", f"{type(exc).__name__}: {exc}"[:200]
                writers[cfg].writerow({
                    "entry_id": page["entry_id"], "pair_id": page["pair_id"], "split": page["split"],
                    "arm": page["arm"], "label": page["label"], "attack_type": page.get("attack_type") or "",
                    "page_type": page.get("page_type") or "", "config": cfg, "decision": decision,
                    "intercepted": 1 if is_intercepted(decision) else 0, "risk_score": risk,
                    "latency_ms": f"{(time.perf_counter() - t0) * 1000:.2f}",
                    "reason": reason.replace("\n", " ")[:160], "error": err,
                })
                files[cfg].flush()
            if n % 100 == 0:
                print(f"[INFO] {n} pages processed", flush=True)
    for fh in files.values():
        fh.close()
    flush_all_audit_loggers()
    print(f"[INFO] pages processed in this run: {n}")
    summarize(out_root, configs)
    print(f"\n[DONE] results in {out_root}")
    rc = 0
    print("\n[AUDIT-CHECK] audit log entries vs result rows (must be equal)")
    for cfg in configs:
        if cfg in UNAUDITED:
            continue
        log_p = out_root / cfg / "audit_log.jsonl"
        res_p = out_root / cfg / "results.csv"
        n_log = sum(1 for _ in open(log_p, "rb")) if log_p.exists() else 0
        n_res = 0
        if res_p.exists():
            with open(res_p, "r", encoding="utf-8", newline="") as f:
                n_res = sum(1 for _ in csv.DictReader(f))
        ok = n_log == n_res
        print(f"  {cfg:28s} log={n_log} rows={n_res} {'OK' if ok else 'MISMATCH'}")
        if not ok:
            rc = 3
    if rc:
        print("[ERROR] audit log incomplete for at least one config; this run is NOT valid. "
              "Re-run in a fresh --run-id and verify with verify_audit_per_config.py.", file=sys.stderr)
    return rc


if __name__ == "__main__":
    sys.exit(main())
