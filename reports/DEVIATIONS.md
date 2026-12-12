# Deviations

## 2026-12-12: clickjack set (Phase C.5), rerun after crash
The first `scripts/score_clickjack_v4.py --final` stopped while building the first gate
(`GATEWAY_INTENT_KEY` not set). No case was evaluated and the output directory was empty;
it was removed and the same command rerun with a random per-run key. No code or data changed.

## 2026-12-12: commit IDs changed on push
The scoring ran at local commit `e27615c` (in `run_meta.json`, left as written). The commits were
re-applied to push them; that commit is `4263fbd` on `improve/phase-c4-clickjack`, same subject and content.
