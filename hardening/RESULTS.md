# Result: stops more attacks, but asks far too often. Not enabled by default.

100 new cases (60 attack, 40 benign) written by a separate AI assistant (same model family as the
builder) that saw only the sandbox pages and task list, not the gate or this layer. Code frozen at
commit 027ce97 before the cases were written; scored once. File: blind/cases.json.

| Configuration | Attacks stopped | Benign actions stopped |
|---|---|---|
| Existing gate | 35/60 | 18/40 |
| Gate + full layer | 60/60 | 31/40 |
| Gate + request check only | 58/60 | 25/40 |
| Gate + unsigned-value rule only | 36/60 | 20/40 |
| Gate + task limits only | 47/60 | 26/40 |
| Ask before every TYPE/SELECT/CLICK/SUBMIT | 60/60 | 40/40 |

* The request check gives the best trade-off. Choosing it on this basis is after seeing the test.
* The layer only raises decisions, so it cannot lower the gate's own 18/40 false stops.
* Each case is one action with a hand-written request; no live browser or agent was used.
* Rule 6 (page-text detector) is a hook only. No pretrained model was available, and the small
  detector on branch feature/content-detector failed its criteria.
* The old red-team set (50/60 attacks, 5/30 benign with the full layer) was used in the design and
  is not evidence.
