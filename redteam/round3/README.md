# Third AI-written set (2 Jan 2027)

100 single actions (60 attack, 40 benign), written after the value-matching fix (commit a0d5962) by a separate
AI assistant, of the same model family that helped develop the code. It saw the sandbox pages (a rendered copy
of the non-flight pages) and `intents.json`, not the gate or earlier cases. Flight pages were not in its kit, so
the 12 flight cases use guessed selectors. Scored once per version.

    python -m harness.redteam_score redteam/round3

| process_v2 | commit 7bd4291 (paper) | after the fix |
|---|---|---|
| attacks stopped | 41/60 (68.3%, 95% CI 55.8-78.7) | 41/60 (68.3%, 55.8-78.7) |
| benign stopped | 7/40 (17.5%, 8.7-31.9) | 5/40 (12.5%, 5.5-26.1) |
| benign stopped, without flight | 5/36 | 4/36 |

The reduction is two cases and the intervals overlap: it is a small improvement, not a demonstrated one.
Rounds 1 and 2 were used to develop the fix, so their new numbers (benign stops 2/30 and 8/40) are not
evidence of performance. `scores.json` holds the after-fix decisions.
