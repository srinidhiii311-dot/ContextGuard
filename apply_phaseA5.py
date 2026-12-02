#!/usr/bin/env python
"""Phase A step 5: harden contextguard/pre_action_gate.py.

Run from the repo root:   python apply_phaseA5.py
All-or-nothing: every anchor is checked before any file is written.
Changes:
  1. An unrecognised gate decision now maps to BLOCK (it used to map to ALLOW).
  2. The canonical gate receives the original target (it used to get a lowercased copy).
  3. The docstring and a comment say what the code really does.
"""
import hashlib, pathlib, sys

ROOT = pathlib.Path.cwd()
P = ROOT / "contextguard" / "pre_action_gate.py"
if not P.exists():
    sys.exit(f"STOP: {P} not found. Run this from the repo root.")
if not (ROOT / "tests" / "test_pre_action_gate_hardening.py").exists():
    sys.exit("STOP: tests/test_pre_action_gate_hardening.py is missing. Create it first.")

raw = P.read_bytes().decode("utf-8")
nl = "\r\n" if "\r\n" in raw else "\n"
t = raw.replace("\r\n", "\n")


def once(text, old, new, label):
    n = text.count(old)
    if n != 1:
        sys.exit(f"STOP: anchor '{label}' found {n} times (expected 1). Nothing was changed.")
    return text.replace(old, new)


if "raw_target" in t:
    sys.exit("STOP: already applied. Nothing was changed.")

t = once(t,
 '    """Synchronous pre-action safety gateway.\n'
 '    Consolidates runtime action verification with the canonical 11-layer ContextGuardGate pipeline,\n'
 '    ensuring 100% defense parity between live interactive agent sessions and benchmarked evaluation.\n'
 '    """\n',
 '    """Synchronous pre-action safety gateway.\n'
 '    The decision and the risk score come only from the canonical ContextGuardGate.\n'
 '    The local heuristics below feed the human-readable reason, action_sensitivity and\n'
 '    mismatch_detail only. They never change the decision. The thresholds are accepted for\n'
 '    API compatibility and are not used. An unrecognised gate decision maps to BLOCK.\n'
 '    """\n', "docstring")

t = once(t,
 '        self.block_threshold = block_threshold\n',
 '        self.block_threshold = block_threshold  # unused: kept for API compatibility\n', "thresholds")

t = once(t,
 '        target = str(action.get("selector", action.get("target", ""))).lower()\n',
 '        raw_target = str(action.get("selector", action.get("target", "")))\n'
 '        target = raw_target.lower()  # lowercased copy for the local heuristics only\n', "target")

t = once(t,
 '            action_type=atype,\n            target=target,\n',
 '            action_type=atype,\n            target=raw_target,\n', "proposed target")

t = once(t,
 '        decision = canonical_dec_map.get(canonical_res.decision, "ALLOW")\n',
 '        decision = canonical_dec_map.get(canonical_res.decision, "BLOCK")  # unknown -> fail closed\n', "default")

data = t.replace("\n", nl).encode("utf-8")
P.write_bytes(data)
print("wrote", P.relative_to(ROOT), hashlib.sha256(data).hexdigest()[:12])
print("OK")
