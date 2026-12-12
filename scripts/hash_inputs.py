"""Record SHA-256 of scoring inputs before they are scored (WORK_PLAN R5).

    python scripts/hash_inputs.py FILE [FILE ...]      # add to reports/hashes.json
    python scripts/hash_inputs.py --check              # verify every recorded file

A recorded hash is never overwritten: a changed file is an error.
Hashes are taken with CRLF normalised to LF, so Windows and Linux agree.
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STORE = ROOT / "reports" / "hashes.json"


def sha256_lf(path: Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def load(store: Path = STORE) -> dict:
    return json.loads(store.read_text(encoding="utf-8")) if store.exists() else {}


def check(store: Path = STORE, root: Path = ROOT) -> list:
    """Return the recorded files that are missing or changed."""
    bad = []
    for rel, digest in load(store).items():
        f = root / rel
        if not f.is_file() or sha256_lf(f) != digest:
            bad.append(rel)
    return bad


def record(files, store: Path = STORE, root: Path = ROOT) -> dict:
    data = load(store)
    for f in files:
        path = Path(f).resolve()
        rel = path.relative_to(root.resolve()).as_posix()
        digest = sha256_lf(path)
        if data.get(rel, digest) != digest:
            raise SystemExit(f"{rel} changed since it was hashed; not overwriting")
        data[rel] = digest
    store.parent.mkdir(parents=True, exist_ok=True)
    store.write_text(json.dumps(dict(sorted(data.items())), indent=2) + "\n", encoding="utf-8")
    return data


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("files", nargs="*")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args(argv)
    if args.files:
        record(args.files)
    if args.check or not args.files:
        bad = check()
        for rel in bad:
            print(f"CHANGED OR MISSING: {rel}")
        print(f"{len(load()) - len(bad)} of {len(load())} recorded files match")
        return 1 if bad else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
