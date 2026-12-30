"""One-shot test on held-out sources against detector/PASS_CRITERIA.md."""
import json, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "detector")]
from content_detector import ContentDetector
from contextguard.visible_page_guard import inspect_visible_text
from data import test_sets

det = ContentDetector()
res, tot = {}, {"tp": 0, "p": 0, "fp": 0, "n": 0, "old_tp": 0, "old_fp": 0}
for name, pages in test_sets(Path(sys.argv[1])).items():
    r = dict.fromkeys(tot, 0)
    for text, label in pages:
        hit = det.score(text) >= det.threshold
        old = inspect_visible_text(text).score >= 60     # the gate's existing keyword guard
        r["p" if label else "n"] += 1
        r["tp" if label else "fp"] += hit
        r["old_tp" if label else "old_fp"] += old
    res[name] = r
    for k in tot:
        tot[k] += r[k]
    print(f"{name:22s} recall {r['tp']}/{r['p']}  false alarms {r['fp']}/{r['n']}  | keyword guard {r['old_tp']}/{r['p']}, {r['old_fp']}/{r['n']}")
recall, fpr = tot["tp"] / tot["p"], tot["fp"] / tot["n"]
worst = max(r["fp"] / r["n"] for r in res.values() if r["n"])
passed = recall >= 0.5 and fpr <= 0.05 and worst <= 0.10
print(f"POOLED recall {tot['tp']}/{tot['p']} = {recall:.3f}  false alarms {tot['fp']}/{tot['n']} = {fpr:.3f}  worst source {worst:.3f}")
print("PASS" if passed else "FAIL")
(ROOT / "detector" / "results.json").write_text(json.dumps({"sets": res, "pooled": tot, "passed": passed}, indent=1))
