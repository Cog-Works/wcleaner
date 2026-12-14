#!/usr/bin/env python3
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CASES = ROOT / "catalog" / "benchmark-cases-ci.json"
BASELINE = ROOT / "catalog" / "benchmark-baseline-ci.json"


def run(command):
    result = subprocess.run(command, cwd=ROOT, text=True, capture_output=True)
    if result.stdout.strip():
        print(result.stdout.strip())
    if result.stderr.strip():
        print(result.stderr.strip(), file=sys.stderr)
    if result.returncode != 0:
        raise SystemExit(result.returncode)


with tempfile.TemporaryDirectory(prefix="wcleaner-catalog-benchmark-") as temporary:
    temporary = Path(temporary)
    cache_dir = temporary / "cache"
    cache_dir.mkdir()
    trust_store = temporary / "trusted-keys.json"
    output = temporary / "match-run.json"

    run(
        [
            "cargo",
            "run",
            "-q",
            "-p",
            "wcleaner-catalog-benchmark",
            "--bin",
            "wcleaner-catalog-benchmark-fixture",
            "--",
            "--cache-dir",
            str(cache_dir),
            "--trust-store",
            str(trust_store),
        ]
    )
    run(
        [
            "cargo",
            "run",
            "-q",
            "-p",
            "wcleaner-catalog-benchmark",
            "--bin",
            "wcleaner-catalog-benchmark",
            "--",
            "evaluate-matches",
            "--cache-dir",
            str(cache_dir),
            "--cases",
            str(CASES),
            "--trusted-key-store",
            str(trust_store),
            "--output",
            str(output),
            "--baseline",
            str(BASELINE),
            "--fail-on-regression",
            "--now-epoch-seconds",
            "1800000000",
        ]
    )

    report = json.loads(output.read_text(encoding="utf-8"))
    baseline = json.loads(BASELINE.read_text(encoding="utf-8"))
    benchmark = report["benchmark"]
    baseline_ids = {case["case_id"] for case in baseline["benchmark"]["cases"]}
    current_ids = {case["case_id"] for case in benchmark["cases"]}
    if baseline_ids != current_ids:
        missing = sorted(baseline_ids - current_ids)
        added = sorted(current_ids - baseline_ids)
        print(
            "benchmark baseline case coverage is stale: "
            f"missing={missing or 'none'} added={added or 'none'}",
            file=sys.stderr,
        )
        raise SystemExit(1)
    if benchmark["correct_cases"] != benchmark["total_cases"]:
        print(
            "catalog benchmark fixture must remain fully correct in CI: "
            f"{benchmark['correct_cases']}/{benchmark['total_cases']}",
            file=sys.stderr,
        )
        raise SystemExit(1)

print(
    "catalog benchmark CI gate passed: "
    f"{benchmark['correct_cases']}/{benchmark['total_cases']} correct, "
    f"{len(report['regressions'])} regressions"
)
