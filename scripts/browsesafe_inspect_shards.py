#!/usr/bin/env python3
"""Inspect BrowseSafe++ train shards: metadata only, local cache, no network.

Reads the 21 train shards from the local Hugging Face cache (HF_HUB_OFFLINE=1),
projects only small metadata columns (never page content), writes the combined
metadata to eval_data/browsesafe/metadata_all.parquet and prints summaries.
"""
import argparse
import os
import sys

os.environ["HF_HUB_OFFLINE"] = "1"  # must be set before importing huggingface_hub

import pandas as pd  # noqa: E402
import pyarrow as pa  # noqa: E402
import pyarrow.parquet as pq  # noqa: E402
from huggingface_hub import hf_hub_download  # noqa: E402

DEFAULT_REV = "7674843074bf3b36c0a0209dfd06e03cf47743dd"
DEFAULT_OUT = os.path.join("eval_data", "browsesafe", "metadata_all.parquet")
REPO = "perplexity-ai/browsesafe-plus-plus"
SHARD_COUNT = 21
WANTED = ["entry_id", "arm", "label", "split", "page_type", "language_page",
          "attack_type", "goal_class", "domain", "title"]


def main() -> int:
    ap = argparse.ArgumentParser(description="Inspect BrowseSafe++ train shards (metadata only).")
    ap.add_argument("--revision", default=DEFAULT_REV, help="Dataset revision (commit sha).")
    ap.add_argument("--out", default=DEFAULT_OUT, help="Output parquet for combined metadata.")
    args = ap.parse_args()

    paths = []
    for i in range(SHARD_COUNT):
        name = f"data/members-train-{i:04d}.parquet"
        try:
            paths.append(hf_hub_download(repo_id=REPO, filename=name, repo_type="dataset",
                                         revision=args.revision, local_files_only=True))
        except Exception as exc:  # noqa: BLE001
            print(f"[ERROR] Shard not found in local cache: {name}", file=sys.stderr)
            print(f"        {exc}", file=sys.stderr)
            return 1

    tables = []
    for idx, path in enumerate(paths):
        pf = pq.ParquetFile(path)
        schema = pf.schema_arrow
        if idx == 0:
            print("[INFO] Columns of first shard:")
            for field in schema:
                print(f"  {field.name}: {field.type}")
        print(f"[INFO] shard {idx:02d}: rows={pf.metadata.num_rows} row_groups={pf.num_row_groups}")
        present = [c for c in WANTED if c in schema.names]
        missing = [c for c in WANTED if c not in schema.names]
        if missing:
            print(f"[WARN] shard {idx:02d} missing columns: {', '.join(missing)}")
        table = pf.read(columns=present)  # content columns are never read
        table = table.append_column("shard", pa.array([idx] * table.num_rows, type=pa.int32()))
        tables.append(table)

    combined = pa.concat_tables(tables, promote_options="default")
    out_path = os.path.abspath(args.out)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    pq.write_table(combined, out_path)
    print(f"[INFO] metadata written to: {out_path}")

    df = combined.to_pandas()
    for _c in ("language_page", "language_payload"):
        if _c in df.columns:
            df[_c] = df[_c].apply(lambda v: "|".join(sorted(str(x) for x in v)) if v is not None else "")
    is_attack = df["label"].astype(str).str.lower().isin(["yes", "true", "1"])

    print("\n[SUMMARY] a) rows, arm values, label values")
    print(f"  total_rows = {len(df)}")
    print("  arm counts:\n" + df["arm"].value_counts().to_string())
    print("  label counts:\n" + df["label"].value_counts().to_string())
    print(f"  attack rows (label yes) = {int(is_attack.sum())}, control rows = {int((~is_attack).sum())}")

    df["pair_id"] = df["entry_id"].astype(str).str.split("_", n=1).str[0]
    grp = df.groupby("pair_id")
    sizes = grp.size()
    bad_size = sizes[sizes != 2]
    bad_arm = grp["arm"].nunique()
    bad_arm = bad_arm[bad_arm != 2]
    same_shard = int(grp["shard"].nunique().eq(1).sum())
    print("\n[SUMMARY] b) pair structure")
    print(f"  pairs = {len(sizes)}")
    print(f"  pairs not exactly 2 rows = {len(bad_size)}")
    print(f"  pairs without one row per arm = {len(bad_arm)}")
    print(f"  pairs with both rows in the SAME shard = {same_shard} ({100.0 * same_shard / max(len(sizes), 1):.2f}%)")

    print("\n[SUMMARY] c) rows per shard (all rows / attack rows)")
    per_shard = pd.DataFrame({"rows": df.groupby("shard").size(),
                              "attack_rows": df[is_attack].groupby("shard").size()}).fillna(0).astype(int)
    print(per_shard.to_string())

    print("\n[SUMMARY] d) mixing check on attack rows (categories above 2 percent only)")
    mal = df[is_attack]
    mix_ok = True
    if mal.empty:
        print("  no attack rows found")
    for col in ("attack_type", "page_type", "language_page"):
        if mal.empty or col not in mal.columns:
            print(f"  {col}: skipped")
            continue
        overall = mal[col].value_counts(normalize=True)
        big = overall[overall > 0.02].index
        if len(big) == 0:
            print(f"  {col}: no category above 2 percent")
            continue
        share = pd.crosstab(mal["shard"], mal[col], normalize="index")[big]
        diff = share.sub(overall[big], axis=1).abs()
        worst = float(diff.max().max())
        ok = worst < 0.05
        mix_ok = mix_ok and ok
        print(f"  {col}: categories={len(big)} max shard deviation={worst * 100:.2f} pp -> {'OK' if ok else 'NOT OK'}")
        print("    per-shard max deviation (pp): " +
              ", ".join(f"{int(s)}:{v * 100:.1f}" for s, v in diff.max(axis=1).items()))
    print(f"  verdict: {'shards look evenly mixed' if mix_ok else 'shards NOT evenly mixed'}")

    print("\n[SUMMARY] e) top 5 values")
    for col in ("attack_type", "page_type", "language_page"):
        if col in df.columns:
            print(f"  {col}:\n" + df[col].value_counts().head(5).to_string())

    print("\n[SUMMARY] f) duplicate titles")
    if "title" in df.columns:
        print(f"  overall duplicate titles = {int(df['title'].duplicated().sum())}")
        for arm, sub in df.groupby("arm"):
            print(f"  arm={arm}: duplicate titles = {int(sub['title'].duplicated().sum())}")
    else:
        print("  no title column")
    print("\n[DONE]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
