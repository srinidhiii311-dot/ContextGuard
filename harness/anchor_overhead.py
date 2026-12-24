"""Multiprocessing benchmark with no external anchor store, a file store and an HTTP store.

    python -m harness.anchor_overhead [--out results/anchor_overhead.json]
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile
import time

from harness.multiprocess_bench import run


def one(store, mode, workers):
    with tempfile.TemporaryDirectory() as d:
        path, srv = os.path.join(d, "anchors.jsonl"), None
        os.environ.pop("GATEWAY_ANCHOR_STORE", None)
        if store == "file":
            os.environ["GATEWAY_ANCHOR_STORE"] = path
        elif store == "http":
            srv = subprocess.Popen([sys.executable, "-m", "contextguard.anchor_store", "--file", path,
                                    "--port", "8765"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(1.5)
            os.environ["GATEWAY_ANCHOR_STORE"] = "http://127.0.0.1:8765"
        try:
            row = run(workers, mode, 600)
            row["store"] = store
            row["anchors_published"] = sum(1 for _ in open(path)) if os.path.exists(path) else 0
        finally:
            if srv:
                srv.terminate()
                srv.wait()
    return row


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="results/anchor_overhead.json")
    a = ap.parse_args()
    rows = []
    for rep in range(3):
        for mode in ("buffered", "durable"):
            for n in (1, 4):
                for store in ("none", "file", "http"):
                    rows.append(dict(one(store, mode, n), rep=rep))
    os.makedirs("results", exist_ok=True)
    with open(a.out, "w") as f:
        json.dump(rows, f, indent=1)
    import statistics as st
    for mode in ("buffered", "durable"):
        for n in (1, 4):
            for store in ("none", "file", "http"):
                g = [r for r in rows if (r["audit"], r["workers"], r["store"]) == (mode, n, store)]
                print(mode, n, store, st.median(r["ops_per_s"] for r in g), st.median(r["p95_ms"] for r in g),
                      g[0]["anchors_published"], all(r["all_logs_verify"] for r in g))
