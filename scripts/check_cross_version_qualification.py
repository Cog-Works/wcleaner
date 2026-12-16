#!/usr/bin/env python3
"""Validate WC-77 qualification inputs and committed report freshness."""

import difflib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MATRIX = ROOT / "validation" / "qualification" / "matrix.json"
EVIDENCE = ROOT / "validation" / "qualification" / "evidence-baseline.json"
REPORT = ROOT / "validation" / "qualification" / "report.json"
MARKDOWN = ROOT / "docs" / "cross-version-qualification-report.md"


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
    for path in (MATRIX, EVIDENCE, REPORT, MARKDOWN):
        if not path.is_file():
            print(f"error: missing {path.relative_to(ROOT)}", file=sys.stderr)
            return 1
    try:
        evidence = json.loads(EVIDENCE.read_text(encoding="utf-8"))
        epoch = int(evidence["generated_epoch_seconds"])
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as error:
        print(f"error: cannot read baseline evidence generation time: {error}", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix="wcleaner-qualification-check-") as temporary:
        temporary = Path(temporary)
        actual_report = temporary / "report.json"
        actual_markdown = temporary / "report.md"
        command = [
            "cargo",
            "run",
            "-q",
            "-p",
            "wcleaner-qualification",
            "--bin",
            "wcleaner-qualification",
            "--",
            "evaluate",
            "--matrix",
            str(MATRIX),
            "--evidence",
            str(EVIDENCE),
            "--output-json",
            str(actual_report),
            "--output-markdown",
            str(actual_markdown),
            "--now-epoch-seconds",
            str(epoch),
            "--no-gate",
        ]
        result = subprocess.run(command, cwd=ROOT, text=True, capture_output=True)
        if result.stdout.strip():
            print(result.stdout.strip())
        if result.stderr.strip():
            print(result.stderr.strip(), file=sys.stderr)
        if result.returncode != 0:
            return result.returncode
        ok = compare_bytes("JSON qualification report", REPORT, actual_report)
        ok = compare_bytes("Markdown qualification report", MARKDOWN, actual_markdown) and ok

    if not ok:
        print(
            "regenerate with the command in docs/cross-version-qualification.md and commit both reports",
            file=sys.stderr,
        )
        return 1
    print("cross-version qualification inputs and committed reports are current")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
