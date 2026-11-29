#!/usr/bin/env python3
"""DEPI P5 Week-4 - read-only evidence integrity check (Phase 1B).

Re-verifies every evidence hash recorded in Week-4/Output/incident.json against the
files in the repository WITHOUT rebuilding anything and WITHOUT writing any file.
(`ir_cli.py build` and the Week-4 test-suite regenerate Output/ and Reports/; this
script does not.)

Run from any folder:
    python -B Week-4/IR/verify_evidence.py            # summary
    python -B Week-4/IR/verify_evidence.py --verbose  # every file
Exit code 0 = every recorded hash verified (exactly or line-ending-normalised),
1 = at least one file is missing or its content differs from the recorded hash.
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import OUTPUT_DIR, REPO_ROOT, verify_sha256  # noqa: E402


def collect(node, found):
    if isinstance(node, dict):
        path, digest = node.get("path") or node.get("file"), node.get("sha256")
        if isinstance(path, str) and isinstance(digest, str) and len(digest) == 64:
            found.add((path, digest.lower()))
        for value in node.values():
            collect(value, found)
    elif isinstance(node, list):
        for value in node:
            collect(value, found)


def verify(incident_path=OUTPUT_DIR / "incident.json", repo_root=REPO_ROOT):
    incident = json.loads(Path(incident_path).read_text(encoding="utf-8-sig"))
    refs = set()
    collect(incident, refs)
    results = []
    for rel, digest in sorted(refs):
        rel_path = Path(rel)
        if rel_path.is_absolute() or ".." in rel_path.parts:
            results.append({"path": rel, "status": "unsafe_path"})
            continue
        target = Path(repo_root) / rel_path
        if not target.is_file():
            results.append({"path": rel, "status": "missing"})
            continue
        ok, method, actual = verify_sha256(target, digest)
        results.append({"path": rel, "status": method, "verified": ok,
                        "recorded_sha256": digest, "actual_sha256": actual})
    return results


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()
    results = verify()
    counts = {}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    bad = [r for r in results if not r.get("verified")]
    if args.verbose:
        for r in results:
            print(f"{r['status']:<18} {r['path']}")
    print(f"evidence references: {len(results)} | " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    for r in bad:
        print(f"NOT VERIFIED [{r['status']}]: {r['path']}")
    print("STATUS: " + ("ALL RECORDED EVIDENCE VERIFIED" if not bad else "INTEGRITY ATTENTION REQUIRED"))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
