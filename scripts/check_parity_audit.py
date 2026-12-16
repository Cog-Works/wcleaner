#!/usr/bin/env python3
"""Validate WC-78 parity-audit inputs and committed report freshness."""

import difflib
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MATRIX = ROOT / "docs" / "parity-matrix.tsv"
INPUT = ROOT / "validation" / "parity-audit" / "release-audit-input.json"
REPORT = ROOT / "validation" / "parity-audit" / "report.json"
MARKDOWN = ROOT / "docs" / "parity-release-audit-report.md"


def compare_bytes(label: str, expected: Path, actual: Path) -> bool:
    expected_bytes = expected.read_bytes()
    actual_bytes = actual.read_bytes()
    if expected_bytes == actual_bytes:
        return True
    expected_lines = expected_bytes.decode("utf-8", errors="replace").splitlines()
    actual_lines = actual_bytes.decode("utf-8", errors="replace").splitlines()
    diff = list(
        difflib.unified_diff(
            expected_lines,
            actual_lines,
            fromfile=str(expected.relative_to(ROOT)),
            tofile=f"regenerated {label}",
            lineterm="",
        )
    )
    print(f"error: committed {label} is stale:", file=sys.stderr)
    print("\n".join(diff[:100]), file=sys.stderr)
    return False


def main() -> int:
    for path in (MATRIX, INPUT, REPORT, MARKDOWN):
        if not path.is_file():
            print(f"error: missing {path.relative_to(ROOT)}", file=sys.stderr)
            return 1

    with tempfile.TemporaryDirectory(prefix="wcleaner-parity-audit-check-") as temporary:
        temporary = Path(temporary)
        actual_report = temporary / "report.json"
        actual_markdown = temporary / "report.md"
        command = [
            "cargo",
            "run",
            "-q",
            "-p",
            "wcleaner-parity-audit",
            "--bin",
            "wcleaner-parity-audit",
            "--",
            "evaluate",
            "--matrix",
            str(MATRIX),
            "--input",
            str(INPUT),
            "--repo-root",
            str(ROOT),
            "--json-output",
            str(actual_report),
            "--markdown-output",
            str(actual_markdown),
            "--no-gate",
        ]
        result = subprocess.run(command, cwd=ROOT, text=True, capture_output=True)
        if result.stdout.strip():
            print(result.stdout.strip())
        if result.stderr.strip():
            print(result.stderr.strip(), file=sys.stderr)
        if result.returncode != 0:
            return result.returncode
        ok = compare_bytes("JSON parity audit report", REPORT, actual_report)
        ok = compare_bytes("Markdown parity audit report", MARKDOWN, actual_markdown) and ok

    if not ok:
        print(
            "regenerate with the command in docs/parity-release-audit.md and commit both reports",
            file=sys.stderr,
        )
        return 1
    print("parity audit input and committed reports are current")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
