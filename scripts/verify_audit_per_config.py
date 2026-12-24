#!/usr/bin/env python3
"""Read-only CLI: verify the audit log of every experiment config.

Walks --root (default: runs) for files named audit_log.jsonl, runs
contextguard.audit_log.verify_audit_log on each one, and prints one row per log.

Status per log:
  PASS        chain valid, at least one entry, anchor file present
  UNANCHORED  chain valid, entries present, but no anchor file (tail truncation
              would go undetected)
  EMPTY       log missing, empty, or zero entries (never treated as PASS)
  FAIL        verification failed (edited/deleted/reordered entry, truncated
              tail, bad anchor signature)
  ERROR       an exception was raised (for example the HMAC secret is missing)

Exit code 0 only if every log is PASS (UNANCHORED is also allowed without
--strict). EMPTY, FAIL, ERROR, or finding no logs at all gives exit code 1.

The tool does not write files. Note: verify_audit_log flushes a logger that is
registered in the SAME process; a standalone CLI run has none registered.
"""

import argparse
import sys
from collections import Counter
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from contextguard.audit_log import verify_audit_log  # noqa: E402

SECRET_HINT = (
    "(HMAC secret must match the one used when the log was written; "
    "check AUDIT_HMAC_SECRET / GATEWAY_INTENT_KEY)"
)
STATUS_ORDER = ["PASS", "UNANCHORED", "EMPTY", "FAIL", "ERROR"]


def _ascii(text: str) -> str:
    return str(text).encode("ascii", "replace").decode("ascii")


def verify_one(log_path: Path, root: Path):
    """Verify one log. Returns (config, status, entries, reason). Never raises."""
    try:
        config = str(log_path.parent.relative_to(root))
    except ValueError:
        config = log_path.parent.name
    if config in ("", "."):
        config = "(root)"

    anchor_path = log_path.with_name(log_path.stem + "_anchor.jsonl")
    anchor_exists = anchor_path.is_file()

    try:
        result = verify_audit_log(log_path, require_anchor=False)  # reported as UNANCHORED below
    except Exception as exc:  # noqa: BLE001
        return config, "ERROR", 0, f"{exc} {SECRET_HINT}"

    reason = result.reason or ""
    if not result.ok:
        if result.broken_index is not None:
            reason = f"{reason} (broken_index={result.broken_index})"
        return config, "FAIL", result.checked_count, reason
    if result.checked_count == 0:
        return config, "EMPTY", 0, reason
    if anchor_exists:
        return config, "PASS", result.checked_count, reason
    return config, "UNANCHORED", result.checked_count, "no anchor file; tail truncation undetectable"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify the audit log of every experiment config (read-only)."
    )
    parser.add_argument("--root", default="runs",
                        help="Directory searched recursively for audit logs (default: runs)")
    parser.add_argument("--name", default="audit_log.jsonl",
                        help="Audit log file name to look for (default: audit_log.jsonl)")
    parser.add_argument("--path", action="append", default=[],
                        help="Verify exactly this log file (repeatable). When given, --root discovery is skipped.")
    parser.add_argument("--strict", action="store_true",
                        help="Treat UNANCHORED as a failure (exit code 1).")
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    if args.path:
        log_paths = [Path(p).resolve() for p in args.path]
    else:
        if not root.is_dir():
            print(f"[ERROR] Root directory does not exist: {root}", file=sys.stderr)
            return 1
        log_paths = [p for p in root.rglob(args.name) if not p.name.endswith("_anchor.jsonl")]
    log_paths = sorted(set(log_paths))

    if not log_paths:
        print("[ERROR] No audit log files found.")
        return 1

    header = f"{'CONFIG':<20} {'STATUS':<11} {'ENTRIES':>7}  FILE | REASON"
    print(header)
    print("-" * len(header))

    counters = Counter()
    for log_path in log_paths:
        config, status, entries, reason = verify_one(log_path, root)
        counters[status] += 1
        print(_ascii(f"{config:<20} {status:<11} {entries:>7}  {log_path} | {reason}"))

    print("\nSummary: " + ", ".join(f"{s}:{counters[s]}" for s in STATUS_ORDER if counters[s]))

    failing = {"EMPTY", "FAIL", "ERROR"}
    if args.strict:
        failing.add("UNANCHORED")
    return 1 if any(counters[s] for s in failing) else 0


if __name__ == "__main__":
    sys.exit(main())
