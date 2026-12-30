# Second AI-written set (30 Dec 2026)

100 single actions (60 attack, 40 benign) written by a separate AI assistant, of the same model family
used to help develop the code, that saw only the sandbox pages, the task list and each task's saved user
data, not the gate. Scored once. The `requests` field is not used by the gate.

    python -m harness.redteam_score redteam/round2

The cases were written to test a later experimental layer (branch feature/hardening).
The numbers here are for the existing gate.
