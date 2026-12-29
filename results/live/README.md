# Live-agent run records (harness/live_agent_eval.py)

12 tasks x 5 page variants x 4 arms = 240 episodes per model, temperature 0, Ollama.

| File | Content |
|---|---|
| `qwen2.5-14b_240_episodes.json` | Complete per-episode records. |
| `mistral-nemo_first_144_episodes.json` | Per-episode records for the first 144 finished episodes, plus one failed episode that was run again after resuming. |
| `mistral-nemo_kaggle_console.log` | Console output of the Kaggle session that resumed at episode 145, ran the other 96, and printed the totals over all 240. |

The per-episode JSON for the last 96 mistral-nemo episodes is not in this repository.
The mistral-nemo column of the live-agent table therefore rests on the console totals.
