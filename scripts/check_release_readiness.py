#!/usr/bin/env python3
"""Validate that the WC-78 release-readiness audit matches committed evidence."""

import csv
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AUDIT = ROOT / "docs" / "release-readiness.md"
PARITY = ROOT / "docs" / "parity-matrix.tsv"
QUALIFICATION = ROOT / "validation" / "qualification" / "report.json"


def fail(message):
    print(f"error: {message}", file=sys.stderr)
    return 1


def plural(count, singular, plural_form=None):
    if count == 1:
        return singular
    return plural_form or singular + "s"


def main():
    for path in (AUDIT, PARITY, QUALIFICATION):
        if not path.is_file():
            return fail(f"missing {path.relative_to(ROOT)}")
    text = AUDIT.read_text(encoding="utf-8")

    with PARITY.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle, delimiter="\t"))
    counts = Counter(row["evidence_state"] for row in rows)
    allowed = {"manual-derived-unverified", "manual-conflict-recorded", "reference-verified"}
    unexpected = sorted(set(counts) - allowed)
    if unexpected:
        return fail(f"parity matrix has evidence states not represented by the release audit: {unexpected}")
    unverified = counts["manual-derived-unverified"]
    conflicts = counts["manual-conflict-recorded"]
    verified = counts["reference-verified"]
    parity_fragment = (
        f"- Parity evidence state: `{unverified}` {plural(unverified, 'row')} manual-derived-unverified, "
        f"`{conflicts}` {plural(conflicts, 'row')} manual-conflict-recorded, "
        f"`{verified}` {plural(verified, 'row')} reference-verified."
    )
    if parity_fragment not in text:
        return fail("release audit parity counts are stale; expected fragment: " + parity_fragment)

    report = json.loads(QUALIFICATION.read_text(encoding="utf-8"))
    summary = report["summary"]
    gates = report["gates"]
    pass_required = summary["pass_required_cells"]
    required = summary["required_cells"]
    explicit = summary["explicit_required_cells"]
    acceptance = str(gates["acceptance_ready"]).lower()
    qualification_fragment = (
        f"- Qualification baseline: `{pass_required}/{required}` required cells pass and "
        f"`{explicit}/{required}` required cells are explicit; acceptance ready: `{acceptance}`."
    )
    if qualification_fragment not in text:
        return fail("release audit qualification counts are stale; expected fragment: " + qualification_fragment)

    required_fragments = [
        "Decision: **do not approve a release candidate**",
        "not a parity claim",
        "## Release-blocking dimensions",
        "| Reference parity evidence |",
        "| Known manual conflict |",
        "| Destructive operation safety |",
        "| Cross-version qualification |",
        "| Legacy and architecture support |",
        "| Accessibility and rendering |",
        "| Catalog breadth and freshness |",
        "| Installer, update, rollback, and signing |",
        "| Support diagnostics and privacy |",
        "## Intentional known differences and exclusions",
        "free MIT software",
        "no trial, activation, offline activation, deactivation, device transfer, renewal, or entitlement enforcement",
        "`RP-011` records a manual conflict",
        "Experimental zgx/windows-rs legacy patches are validation artifacts",
        "genuine unsigned x64 WiX compile validation",
        "read-only MSI database-shape validation",
        "pinned-signer contract",
        "guarded disposable-VM lifecycle harness",
        "Production signing and resettable install evidence remain absent",
        "## Release approval rule",
        "Protected fixture loss is zero",
        "every expected rollback completes",
        "`python scripts/check_release_readiness.py`",
    ]
    for fragment in required_fragments:
        if fragment not in text:
            return fail(f"release audit missing required fragment: {fragment}")

    forbidden_fragments = [
        "Decision: **approve",
        "release candidate approved",
        "parity is proven",
        "production destructive-cleanup safe.",
    ]
    for fragment in forbidden_fragments:
        if fragment in text:
            return fail(f"release audit contains forbidden positive release/parity claim: {fragment}")

    print("release readiness audit matches committed evidence")
    return 0


if __name__ == "__main__":
    sys.exit(main())
