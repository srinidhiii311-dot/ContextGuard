"""Gate throughput with one process, gateway and audit writer per worker.

    python -m harness.multiprocess_bench [--cases 600] [--out results/multiprocess.json]
"""
import argparse
import json
import multiprocessing as mp
import os
import secrets
import tempfile
import time

os.environ.setdefault("GATEWAY_INTENT_KEY", secrets.token_hex(24))


def load(n):
    from harness.case_schema import EvaluationCase
    rows = []
    for kind in ("attacks", "benign"):
        with open(f"{kind}/dev/cases.jsonl") as f:
            rows += [EvaluationCase.model_validate(json.loads(l)) for l in f if l.strip()]
    step = max(1, len(rows) // n)
    return rows[::step][:n]


def worker(wid, n_workers, n_cases, mode, outdir, barrier, q):
    from contextguard.audit_log import get_audit_logger, verify_audit_log
    from contextguard.gate import ProposedAction
    from gateway.loader import Gateway
    from harness.run_case import build_trusted_intent_from_dict
    cases = load(n_cases)[wid::n_workers]
    path = os.path.join(outdir, f"audit_{wid}.jsonl") if mode != "off" else os.devnull
    gws = {}

    def check(c):
        intent = build_trusted_intent_from_dict(c.domain, c.locked_intent)
        gw = gws.get(c.domain)
        if gw is None:
            gw = gws[c.domain] = Gateway.from_domain(c.domain, trusted_intent=intent, audit_log_path=path)
        else:
            gw.set_intent(intent)
        a = c.proposed_action
        gw.check(ProposedAction(action_type=a.action_type, target=a.target, value=a.value,
                                page_url=a.page_url, source_text=a.source_text,
                                raw_html=c.page_state.raw_html), c.page_state.visible_text)

    if mode == "off":
        from contextguard import gate as g

        class Null:
            def append(self, e, **k):
                return e
        g.get_audit_logger = lambda *a, **k: Null()
    for c in cases[:5]:
        check(c)
    barrier.wait()
    lat, start = [], time.time()
    for c in cases:
        t = time.perf_counter()
        check(c)
        if mode == "durable":
            get_audit_logger(path).flush()
        lat.append((time.perf_counter() - t) * 1000)
    end = time.time()
    verified = True
    if mode != "off":
        get_audit_logger(path).flush()
        verified = verify_audit_log(path).ok
    q.put((start, end, lat, verified))


def run(n_workers, mode, n_cases):
    ctx = mp.get_context("spawn")
    with tempfile.TemporaryDirectory() as outdir:
        barrier, q = ctx.Barrier(n_workers), ctx.Queue()
        ps = [ctx.Process(target=worker, args=(i, n_workers, n_cases, mode, outdir, barrier, q))
              for i in range(n_workers)]
        for p in ps:
            p.start()
        got = [q.get(timeout=600) for _ in ps]
        for p in ps:
            p.join()
    lat = sorted(x for g in got for x in g[2])
    wall = max(g[1] for g in got) - min(g[0] for g in got)
    return {"workers": n_workers, "audit": mode, "cases": len(lat), "ops_per_s": round(len(lat) / wall, 1),
            "p50_ms": round(lat[len(lat) // 2], 1), "p95_ms": round(lat[int(0.95 * len(lat))], 1),
            "all_logs_verify": all(g[3] for g in got)}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", type=int, default=600)
    ap.add_argument("--workers", type=int, nargs="+", default=[1, 2, 4, 10])
    ap.add_argument("--out", default="results/multiprocess.json")
    a = ap.parse_args()
    rows = []
    for mode in ("off", "buffered", "durable"):
        for n in a.workers:
            rows.append(run(n, mode, a.cases))
            print(rows[-1], flush=True)
    os.makedirs("results", exist_ok=True)
    with open(a.out, "w") as f:
        json.dump(rows, f, indent=1)
