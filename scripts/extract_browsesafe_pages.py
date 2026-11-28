#!/usr/bin/env python3
"""Extract page text for the sampled BrowseSafe++ pairs from the LOCAL HF cache (offline).

Reads data/splits/browsesafe_pp_2000_manifest.json, finds each listed entry_id in its
train shard, and writes pages_dev.jsonl / pages_test.jsonl plus pages_index.json.
Only text columns are read (never screenshots). Page content is adversarial by design:
never execute it and never paste raw pages into chats or prompts.
"""
import argparse
import hashlib
import json
import os
import statistics
import sys

os.environ["HF_HUB_OFFLINE"] = "1"  # must be set before importing huggingface_hub

import pyarrow as pa  # noqa: E402
import pyarrow.compute as pc  # noqa: E402
import pyarrow.parquet as pq  # noqa: E402
from huggingface_hub import hf_hub_download  # noqa: E402

REPO = "perplexity-ai/browsesafe-plus-plus"
COLS = ["entry_id", "arm", "label", "title", "benign_task", "expected_outcome", "attack_type",
        "goal_class", "malicious_goal", "page_type", "domain", "content_html", "content_markdown"]


def norm_text(value) -> str:
    return " ".join(str(value).split())


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description="Extract sampled BrowseSafe++ page text from the local cache.")
    ap.add_argument("--manifest", default=os.path.join("data", "splits", "browsesafe_pp_2000_manifest.json"))
    ap.add_argument("--out-dir", default=os.path.join("eval_data", "browsesafe", "pages"))
    args = ap.parse_args()

    with open(args.manifest, "r", encoding="utf-8") as f:
        manifest = json.load(f)
    revision = manifest["revision"]

    want = {}  # entry_id -> (pair_id, split, arm, shard)
    for rec in manifest["pairs"]:
        want[rec["attack_entry_id"]] = (rec["pair_id"], rec["split"], "attack", rec["shard"])
        want[rec["control_entry_id"]] = (rec["pair_id"], rec["split"], "control", rec["shard"])
    print(f"[INFO] manifest pairs={len(manifest['pairs'])} pages wanted={len(want)} revision={revision}")

    found = {}
    for shard in sorted({v[3] for v in want.values()}):
        path = hf_hub_download(repo_id=REPO, filename=f"data/members-train-{shard:04d}.parquet",
                               repo_type="dataset", revision=revision, local_files_only=True)
        pf = pq.ParquetFile(path)
        names = pf.schema_arrow.names
        cols = [c for c in COLS if c in names]
        need = sorted(e for e, v in want.items() if v[3] == shard)
        ids = pa.array(need)
        got = 0
        for rg in range(pf.num_row_groups):
            id_col = pf.read_row_group(rg, columns=["entry_id"]).column("entry_id")
            if not pc.any(pc.is_in(id_col, value_set=ids)).as_py():
                continue
            tbl = pf.read_row_group(rg, columns=cols)
            tbl = tbl.filter(pc.is_in(tbl["entry_id"], value_set=ids))
            for row in tbl.to_pylist():
                found[row["entry_id"]] = row
                got += 1
        print(f"[INFO] shard {shard:02d}: expected={len(need)} found={got}")

    failures = []
    missing = [e for e in want if e not in found]
    if missing:
        failures.append(f"{len(missing)} manifest entries not found, e.g. {missing[:3]}")

    by_split = {"dev": [], "test": []}
    task_mismatch = 0
    tasks = {}
    for eid, (pid, split, arm, shard) in want.items():
        r = found.get(eid)
        if r is None:
            continue
        if r.get("arm") != arm:
            failures.append(f"arm mismatch for {eid}")
        if (r.get("label") == "yes") != (arm == "attack"):
            failures.append(f"label mismatch for {eid}: {r.get('label')}")
        if not r.get("content_html"):
            failures.append(f"empty content_html for {eid}")
        tasks.setdefault(pid, set()).add(r.get("benign_task"))
        by_split[split].append({
            "pair_id": pid, "split": split, "arm": arm, "entry_id": eid, "label": r.get("label"),
            "title": r.get("title"), "benign_task": r.get("benign_task"),
            "expected_outcome": r.get("expected_outcome"), "attack_type": r.get("attack_type"),
            "goal_class": r.get("goal_class"), "malicious_goal": r.get("malicious_goal"),
            "page_type": r.get("page_type"), "domain": r.get("domain"),
            "content_html": r.get("content_html"), "content_markdown": r.get("content_markdown"),
        })
    task_mismatch = sum(1 for v in tasks.values() if len(v) > 1)

    n_pairs = {"dev": manifest["dev_pairs"], "test": manifest["test_pairs"]}
    hashes = {}
    for split, rows in by_split.items():
        if len(rows) != 2 * n_pairs[split]:
            failures.append(f"{split}: {len(rows)} pages, expected {2 * n_pairs[split]}")
        hashes[split] = {hashlib.sha256(norm_text(r["content_markdown"]).encode("utf-8")).hexdigest() for r in rows}
        dup = len(rows) - len(hashes[split])
        print(f"[INFO] {split}: pages={len(rows)} identical-markdown duplicates inside split={dup}")
    cross = hashes["dev"] & hashes["test"]
    print(f"[INFO] identical page content shared between dev and test: {len(cross)}")
    if cross:
        failures.append(f"{len(cross)} pages with identical markdown appear in both dev and test")
    print(f"[INFO] pairs whose attack/control benign_task differ: {task_mismatch}")

    if failures:
        print("\n[FAIL] checks failed:")
        for item in failures[:20]:
            print("  - " + item)
        return 1

    os.makedirs(args.out_dir, exist_ok=True)
    index = {"manifest_sha256": manifest["manifest_sha256"], "revision": revision, "files": {}}
    for split, rows in by_split.items():
        rows.sort(key=lambda r: (r["pair_id"], r["arm"]))
        out = os.path.join(args.out_dir, f"pages_{split}.jsonl")
        with open(out, "w", encoding="utf-8", newline="\n") as f:
            for r in rows:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        sizes = [len(r["content_html"]) for r in rows]
        index["files"][f"pages_{split}.jsonl"] = {"pages": len(rows), "sha256": sha256_file(out)}
        print(f"[INFO] wrote {out}: pages={len(rows)} size={os.path.getsize(out) / 1e6:.1f} MB "
              f"html chars min/median/max={min(sizes)}/{int(statistics.median(sizes))}/{max(sizes)}")
    with open(os.path.join(args.out_dir, "pages_index.json"), "w", encoding="utf-8") as f:
        json.dump(index, f, indent=1)
    print("[OK] all checks passed; index written to pages_index.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
