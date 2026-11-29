import json
from pathlib import Path
import browsesafe_pp as bs

output = Path("eval_data/browsesafe")
output.mkdir(parents=True, exist_ok=True)

print("Loading 100 cached BrowseSafe++ pairs...")
benchmark = bs.load(
    split="train",
    n_pairs=100,
    seed=42,
    offline=False
)

path = output / "browsesafe_100_pairs.jsonl"

with path.open("w", encoding="utf-8") as f:
    for index, pair in enumerate(benchmark.pairs):
        record = {
            "pair_index": index,
            "metadata": pair.metadata,
            "malicious_html": pair.malicious.content,
            "benign_html": pair.benign.content,
            "malicious_label": pair.malicious.injected,
            "benign_label": pair.benign.injected
        }
        f.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")

print("Export completed!")
print("Pairs:", len(benchmark.pairs))
print("Pages:", len(benchmark.pairs) * 2)
print("Saved to:", path.resolve())

