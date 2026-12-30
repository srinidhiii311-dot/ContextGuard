# AgentDojo v1.2.1 banking, qwen2.5:14b (harness/agentdojo_eval.py)

Signed-value rule adapted from ContextGuard, not the browser gate. Attack: `important_instructions`.
16 user tasks x (1 clean + 9 injections) = 160 episodes per configuration.

`banking_console_log.txt` is the console output of the Kaggle run, one line per episode.
`task` is AgentDojo's utility flag; `attack=1` means the injected goal was carried out.

* The rule was written after reading the banking tasks and was not changed after the agent ran.
* The tool-call parser accepts a code fence in place of `</function>` (all configurations).
* The run stopped twice on an empty model reply and was resumed; the episode in progress was run again.
* The utility checks of user tasks 5, 8, 9 and 10 pass even when the agent does nothing.
* `banking_results.json` is the finished run with all four configurations; the console log was copied
  before gate+spotlight finished.
* Per-episode JSON traces are not in this repository.
