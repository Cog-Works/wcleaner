#!/usr/bin/env python3
import csv
import re
import sys
from pathlib import Path

path = Path(__file__).resolve().parents[1] / "docs" / "parity-matrix.tsv"
rows = list(csv.reader(path.open(encoding="utf-8"), delimiter="\t"))
if not rows:
    raise SystemExit("parity matrix is empty")

header = rows[0]
expected = [
    "test_id",
    "module",
    "reference_version",
    "platform",
    "reproducible_input",
    "expected_result",
    "evidence_state",
    "evidence_source",
    "gap_or_issue",
]
if header != expected:
    raise SystemExit(f"unexpected parity matrix header: {header!r}")

ids = set()
errors = []
for number, row in enumerate(rows[1:], start=2):
    if len(row) != len(expected):
        errors.append(f"line {number}: expected 9 columns, found {len(row)}")
        continue
    test_id, module, version, platform, repro, result, evidence, source, gap = row
    if not re.fullmatch(r"RP-\d{3}", test_id):
        errors.append(f"line {number}: invalid test id {test_id!r}")
    if test_id in ids:
        errors.append(f"line {number}: duplicate test id {test_id}")
    ids.add(test_id)
    for name, value in zip(expected, row):
        if not value.strip():
            errors.append(f"line {number}: empty {name}")
    if version != "5.5.6":
        errors.append(f"line {number}: unexpected reference version {version!r}")
    if not re.search(r"WC-\d+", gap):
        errors.append(f"line {number}: missing WC issue link in {gap!r}")

if errors:
    for error in errors:
        print(error, file=sys.stderr)
    raise SystemExit(1)
print(f"parity matrix ok: {len(ids)} rows")
