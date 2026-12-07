#!/usr/bin/env python3
"""Validate the full original feature registry and strict release readiness."""
import argparse
import collections
import csv
import hashlib
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
ORIGINAL = "3f169cb8e760bfa178439f11e69ed8ca097388292a7462abf12773d404560def"
BASE = ["feature_id", "original_priority", "original_module", "original_feature", "original_test_ids"]
SOURCES = {"UNMAPPED", "RELATED_SOURCE", "IMPLEMENTED"}
ACCEPTANCE = {"UNTESTED", "PARTIAL", "VERIFIED", "UNSUPPORTED", "BLOCKED"}
# Exact owner-approved exclusions; not implementation or test certification.
OWNER_EXCLUDED = {"F082", "F123"}

def require(condition, message):
    if not condition:
        raise ValueError(message)

def read(name):
    with (ROOT / "docs" / name).open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f, delimiter="\t"))

def test_ids(value):
    result = set()
    for item in value.split(","):
        if "–" in item:
            a, b = item.split("–")
            require(re.fullmatch(r"T\d{2}", a) and re.fullmatch(r"T\d{2}", b), "Invalid test range")
            require(int(a[1:]) <= int(b[1:]), "Inverted test range")
            result.update(f"T{i:02d}" for i in range(int(a[1:]), int(b[1:]) + 1))
        else:
            result.add(item)
    return result

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--release", action="store_true", help="Require all active-scope features and all 26 acceptance tests")
    parser.add_argument("--original-scope", action="store_true", help="With --release, also require both excluded original capabilities")
    args = parser.parse_args()
    rows, tests = read("feature-map.tsv"), read("acceptance-map.tsv")
    expected = [f"F{i:03d}" for i in range(1, 184)]
    expected_tests = {f"T{i:02d}" for i in range(1, 27)}
    require([r["feature_id"] for r in rows] == expected, "Missing, duplicated or reordered feature IDs")
    require(len(tests) == 26 and {t["test_id"] for t in tests} == expected_tests, "Missing or duplicated acceptance tests")
    original = "\n".join("\t".join(r[k] for k in BASE) for r in rows) + "\n"
    require(hashlib.sha256(original.encode("utf-8")).hexdigest() == ORIGINAL, "Original ZIP feature names/priority/module/test references changed")
    test_map = {t["test_id"]: t for t in tests}
    for t in tests:
        require(bool(t["acceptance_criteria"].strip()), t["test_id"] + ": missing original acceptance criteria")
        require(t["status"] in ACCEPTANCE, t["test_id"] + ": invalid test status")
        if t["status"] != "UNTESTED":
            require(bool(t["evidence"].strip()), t["test_id"] + ": missing evidence")
    for r in rows:
        fid = r["feature_id"]
        ids = test_ids(r["original_test_ids"])
        require(bool(ids) and ids <= expected_tests, fid + ": invalid test IDs")
        require(r["source_status"] in SOURCES and r["acceptance_status"] in ACCEPTANCE, fid + ": invalid status")
        require(r["workstream"] in {"S0-Experience","S1-Core","S2-AppManager","S3-SecurityPrivacy","S4-PowerAutomation","S5-Network"}, fid + ": missing workstream")
        deps = {x for x in r["dependency_checkpoints"].split(",") if x}
        require(deps <= set(expected) and fid not in deps, fid + ": invalid dependencies")
        if r["source_status"] != "UNMAPPED" or r["acceptance_status"] != "UNTESTED":
            require(bool(r["evidence"].strip()), fid + ": missing source or acceptance evidence")
        if r["acceptance_status"] == "VERIFIED":
            require(r["source_status"] == "IMPLEMENTED" and all(test_map[t]["status"] == "VERIFIED" for t in ids), fid + ": missing test certification")
        if fid in OWNER_EXCLUDED:
            require(r["source_status"] == "UNMAPPED" and r["acceptance_status"] == "UNTESTED", fid + ": excluded capability must not be represented as implemented")
            require(r["evidence"].startswith("Owner scope decision 2026-12-07:") and r["blocker"].startswith("Explicitly excluded original capability by owner."), fid + ": missing owner scope record")
        if r["source_status"] != "IMPLEMENTED" or r["acceptance_status"] != "VERIFIED":
            require(bool(r["blocker"].strip()), fid + ": missing remaining work or blocker")
    print("Original feature matrix: 183/183 intact; 26/26 acceptance IDs present")
    for key in ("source_status", "acceptance_status"):
        print(key, dict(collections.Counter(r[key] for r in rows)))
    for stream in sorted({r["workstream"] for r in rows}):
        subset = [r for r in rows if r["workstream"] == stream]
        print(stream, "total", len(subset), "unmapped", sum(r["source_status"] == "UNMAPPED" for r in subset), "unverified", sum(r["acceptance_status"] != "VERIFIED" for r in subset))
    active = rows if args.original_scope else [r for r in rows if r["feature_id"] not in OWNER_EXCLUDED]
    remaining = [r["feature_id"] for r in active if r["source_status"] != "IMPLEMENTED" or r["acceptance_status"] != "VERIFIED"]
    print("Owner-excluded capabilities:", ", ".join(sorted(OWNER_EXCLUDED)))
    print("Active-scope requirements:", len(active), "; unverified/incomplete:", len(remaining))
    if args.release:
        require(not remaining, "Final release blocked by incomplete/unverified active requirements: " + ", ".join(remaining))
        require(all(t["status"] == "VERIFIED" for t in tests), "Final release blocked by acceptance tests")
    return 0

if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, KeyError, OSError) as exc:
        print("Feature registry validation failed:", exc, file=sys.stderr)
        sys.exit(1)
