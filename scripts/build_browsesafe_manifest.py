#!/usr/bin/env python3
"""Build the BrowseSafe++ sample manifest: whole attack/control pairs, split dev/test.

Reads eval_data/browsesafe/metadata_all.parquet (metadata only, produced by
browsesafe_inspect_shards.py). Writes a manifest of IDs and metadata only (no page
content). Deterministic for a given --seed.

Method: pair attack and control rows by pair_id; keep one pair per normalized title
(so no title can appear in both splits); stratify by attack_type x page_type;
sample --sample pairs proportionally; split them --dev / rest by stratum.
"""
import argparse
import hashlib
import json
import os
import sys

import numpy as np
import pandas as pd

REPO = "perplexity-ai/browsesafe-plus-plus"
DEFAULT_REV = "7674843074bf3b36c0a0209dfd06e03cf47743dd"


def norm_title(value) -> str:
    return " ".join(str(value).lower().split())


def lang_str(value) -> str:
    if value is None or isinstance(value, float):
        return ""
    if isinstance(value, str):
        return value
    return "|".join(sorted(str(x) for x in value))


def allocate(sizes: pd.Series, total: int) -> pd.Series:
    """Proportional integer allocation (largest remainder) that sums to total."""
    if total > int(sizes.sum()):
        raise ValueError("requested total exceeds available rows")
    quota = sizes / sizes.sum() * total
    base = np.floor(quota).astype(int)
    rem = total - int(base.sum())
    frac = (quota - base).sort_values(ascending=False)
    for key in frac.index[:rem]:
        base.loc[key] += 1
    over = base > sizes
    if over.any():
        raise ValueError("allocation exceeds stratum size for: " + ", ".join(map(str, base.index[over])))
    return base


def allocate_with_floor(sizes: pd.Series, total: int, floor: int) -> pd.Series:
    """Per-type allocation: types with <= floor pairs take all of them, others get
    at least floor, and the rest of the budget is shared in proportion to size."""
    fixed = sizes <= floor
    result = pd.Series(0, index=sizes.index, dtype=int)
    result[fixed] = sizes[fixed]
    while True:
        free = ~fixed
        budget = total - int(result[fixed].sum())
        alloc = allocate(sizes[free], budget)
        low = alloc < floor
        if not low.any():
            result[free] = alloc
            return result
        newly = low.index[low]
        result[newly] = floor
        fixed[newly] = True


def report(pop: pd.DataFrame, sampled: pd.DataFrame, col: str, top: int) -> None:
    dev = sampled[sampled["split"] == "dev"][col].value_counts(normalize=True)
    tst = sampled[sampled["split"] == "test"][col].value_counts(normalize=True)
    popn = pop[col].value_counts(normalize=True)
    tbl = pd.DataFrame({"population_%": popn * 100, "sample_%": sampled[col].value_counts(normalize=True) * 100, "dev_%": dev * 100, "test_%": tst * 100}).fillna(0)
    tbl["dev-test_pp"] = tbl["dev_%"] - tbl["test_%"]
    print(f"\n  {col}:")
    print(tbl.sort_values("population_%", ascending=False).head(top).round(1).to_string())


def main() -> int:
    ap = argparse.ArgumentParser(description="Build the BrowseSafe++ pair sample manifest.")
    ap.add_argument("--metadata", default=os.path.join("eval_data", "browsesafe", "metadata_all.parquet"))
    ap.add_argument("--out", default=os.path.join("data", "splits", "browsesafe_pp_2000_manifest.json"))
    ap.add_argument("--revision", default=DEFAULT_REV)
    ap.add_argument("--sample", type=int, default=2000, help="Total pairs to sample.")
    ap.add_argument("--dev", type=int, default=500, help="Pairs in the dev split (rest go to test).")
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--min-per-type", type=int, default=40, help="Minimum pairs per attack_type (all pairs if fewer exist).")
    args = ap.parse_args()
    if not 0 < args.dev < args.sample:
        print("[ERROR] need 0 < --dev < --sample", file=sys.stderr)
        return 1

    meta = pd.read_parquet(args.metadata)
    meta["pair_id"] = meta["entry_id"].astype(str).str.split("_", n=1).str[0]
    att = meta[meta["arm"] == "attack"].set_index("pair_id")
    ctl = meta[meta["arm"] == "control"].set_index("pair_id")
    if not (att.index.is_unique and ctl.index.is_unique):
        print("[ERROR] pair_id is not unique within an arm", file=sys.stderr)
        return 1
    common = att.index.intersection(ctl.index)
    att = att.loc[common]
    ctl = ctl.loc[common]
    pairs = pd.DataFrame({
        "attack_entry_id": att["entry_id"],
        "control_entry_id": ctl["entry_id"],
        "attack_type": att["attack_type"].fillna("unknown"),
        "goal_class": att["goal_class"].fillna("unknown"),
        "page_type": att["page_type"].fillna("unknown"),
        "domain": att["domain"].fillna("unknown"),
        "language_page": att["language_page"].map(lang_str),
        "title": att["title"].fillna(""),
        "shard": att["shard"].astype(int),
    })
    pairs.index.name = "pair_id"
    print(f"[INFO] pairs available: {len(pairs)}")
    print(f"[INFO] pairs where control page_type differs from attack page_type: "
          f"{int((att['page_type'] != ctl['page_type']).sum())}")
    print(f"[INFO] pairs where control title differs from attack title: "
          f"{int((att['title'] != ctl['title']).sum())}")

    pairs["title_key"] = pairs["title"].map(norm_title)
    shuffled = pairs.sample(frac=1, random_state=args.seed)
    deduped = shuffled.drop_duplicates("title_key", keep="first").copy()
    print(f"[INFO] pairs dropped for repeated titles: {len(pairs) - len(deduped)} (kept {len(deduped)})")

    type_sizes = deduped.groupby("attack_type").size()
    type_alloc = allocate_with_floor(type_sizes, args.sample, args.min_per_type)
    print(f"[INFO] attack types: {len(type_sizes)}; floor per type: {args.min_per_type}")
    parts = []
    for atype, k in type_alloc.items():
        sub = deduped[deduped["attack_type"] == atype]
        pt_alloc = allocate(sub.groupby("page_type").size(), int(k))
        for pt, kk in pt_alloc.items():
            if kk > 0:
                parts.append(sub[sub["page_type"] == pt].sample(n=int(kk), random_state=args.seed))
    sampled = pd.concat(parts).copy()
    sampled["stratum"] = sampled["attack_type"]

    ssizes = sampled.groupby("stratum").size()
    dev_alloc = allocate(ssizes, args.dev)
    dev_ids = []
    for s, sub in sampled.groupby("stratum"):
        sub = sub.sample(frac=1, random_state=args.seed + 1)
        dev_ids.extend(sub.index[: int(dev_alloc[s])])
    sampled["split"] = np.where(sampled.index.isin(dev_ids), "dev", "test")

    failures = []
    n_dev = int((sampled["split"] == "dev").sum())
    n_test = int((sampled["split"] == "test").sum())
    if len(sampled) != args.sample:
        failures.append(f"sample size {len(sampled)} != {args.sample}")
    if n_dev != args.dev or n_test != args.sample - args.dev:
        failures.append(f"split sizes dev={n_dev} test={n_test}")
    dev_set = set(sampled.index[sampled["split"] == "dev"])
    test_set = set(sampled.index[sampled["split"] == "test"])
    if dev_set & test_set:
        failures.append("pair_id present in both dev and test")
    if not sampled["title_key"].is_unique:
        failures.append("duplicate normalized titles inside the sample")
    ids = pd.concat([sampled["attack_entry_id"], sampled["control_entry_id"]])
    if not ids.is_unique:
        failures.append("duplicate entry_id inside the sample")
    few = sampled["attack_type"].value_counts()
    few = few[few < 20]
    if len(few):
        print("[WARN] attack_type values with fewer than 20 sampled pairs: " + ", ".join(f"{k}={v}" for k, v in few.items()))

    print(f"\n[SUMMARY] sample={len(sampled)} dev={n_dev} test={n_test} "
          f"(pages: dev={2 * n_dev} test={2 * n_test})")
    for col, top in (("attack_type", 12), ("page_type", 12), ("language_page", 8)):
        report(deduped, sampled, col, top)

    print("\n  pairs per attack_type (dev / test):")
    print(sampled.groupby(["attack_type", "split"]).size().unstack(fill_value=0).sort_values("test", ascending=False).to_string())
    if failures:
        print("\n[FAIL] checks failed:")
        for f in failures:
            print("  - " + f)
        return 1
    print("\n[OK] checks passed: pair overlap none, title overlap none, entry_id overlap none, sizes exact")

    recs = []
    for pid, r in sampled.reset_index().sort_values(["split", "pair_id"]).set_index("pair_id").iterrows():
        recs.append({
            "pair_id": pid, "split": r["split"],
            "attack_entry_id": r["attack_entry_id"], "control_entry_id": r["control_entry_id"],
            "attack_type": r["attack_type"], "goal_class": r["goal_class"],
            "page_type": r["page_type"], "domain": r["domain"],
            "language_page": r["language_page"], "title": r["title"], "shard": int(r["shard"]),
        })
    digest = hashlib.sha256("\n".join(f"{x['split']}:{x['pair_id']}" for x in recs).encode("ascii")).hexdigest()
    manifest = {
        "dataset": REPO, "revision": args.revision, "seed": args.seed,
        "sample_pairs": len(recs), "dev_pairs": n_dev, "test_pairs": n_test,
        "method": "one pair per normalized title; attack_type floor of min_per_type (all pairs if fewer); page_type proportional within attack_type; dev/test split stratified by attack_type", "min_per_type": args.min_per_type,
        "manifest_sha256": digest, "pairs": recs,
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=1, ensure_ascii=True)
    print(f"[INFO] manifest written to: {os.path.abspath(args.out)}")
    print(f"[INFO] manifest_sha256: {digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
