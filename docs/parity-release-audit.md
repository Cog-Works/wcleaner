# Parity and release audit

WC-78 is the final fail-closed review of a parity release candidate. `wcleaner-parity-audit` joins the behavioral checklist, reference-version recheck, platform qualification disposition, critical-defect disposition, cross-cutting readiness review, catalog breadth evidence, and published known differences into one machine-readable and one human-readable release decision.

The [release-readiness audit](release-readiness.md) is the human release-boundary summary. This structured audit is its row-by-row/machine-readable companion: the two documents must not contradict one another, and any disagreement is itself a release-blocking documentation defect until resolved.

Current generated output:

- [Markdown report](parity-release-audit-report.md)
- [Machine-readable report](../validation/parity-audit/report.json)
- [Schema-one audit input](../validation/parity-audit/release-audit-input.json)
- [Canonical behavioral checklist](parity-matrix.tsv)

The committed baseline is **not parity evidence and not release approval**. It is an honest evidence inventory for a pre-release main snapshot. The current decision is **reject parity release candidate / parity claim blocked**: 0 of 80 checklist rows have reference-verified evidence, 0 of 16 required platform cells are supported, no measured catalog variant coverage exists, all six readiness areas remain partial or not ready, and the open documented gaps remain published as blocking known differences.

## Evidence model

The evaluator consumes `docs/parity-matrix.tsv` plus a schema-one JSON input. Matrix rows remain the requirements; implementation status, unit-test success, manual derivation, or a passing feature demo is not parity evidence by itself. Matrix `evidence_state` values are limited to `manual-derived-unverified`, `manual-conflict-recorded`, and `reference-verified`; unknown states fail closed before any report is written.

A checklist row can satisfy the audit only when `row_evidence` marks it `verified` and supplies:

- the same reference version rechecked for the audit;
- the same matrix platform cell as the checklist row;
- the observed operating-system product and version;
- the process architecture;
- a concrete evidence reference; and
- optional notes that do not substitute for evidence.

A `manual-conflict-recorded` matrix row always remains blocking until the matrix itself is corrected. Supplying verified-shaped evidence for that row does not hide the documented reference conflict.

Required platform cells are explicit input data. A cell can satisfy the audit only with a `supported` result and evidence. Missing, unverified, and unsupported cells block parity. The platform list should normally mirror the WC-77 matrix; removing or waiving a legacy cell is a release decision and does not become parity evidence.

All six readiness areas must appear exactly once: dependencies, signing, privacy, catalog breadth, support, and rollback. A `ready` assessment requires evidence references. `partial`, `not-ready`, and `unverified` all block parity. This review is deliberately broad: dependency and upstream compatibility risk, production signing/key distribution, local privacy behavior, catalog operations, support documentation/diagnostics, and rollback drills are release concerns even when individual feature code exists.

Critical defects and known differences fail closed by schema: the input must contain explicit arrays for both, even when the release owner asserts that the correct array is empty. A resolved critical defect requires a fix evidence reference; every open critical defect blocks parity.

## Catalog breadth rule

The audit reads the agreed comparison corpus through the existing `wcleaner-catalog-benchmark` schema and validates it before use. Every reference version-constraint/locale/architecture variant in that corpus must have measured coverage whose match status is `correct-exact` and whose cleanup status is `passed`, with non-empty evidence references. A coverage entry must explicitly identify both the corpus version constraint it claims to satisfy and the exact measured installer/application version; the evaluator uses that identity to prevent one locale/architecture measurement from silently covering a different version variant, while the evidence reference remains the audit trail for whether the constraint was actually satisfied. Unknown corpus targets or variants and duplicate coverage entries are invalid input and prevent report publication. Missing coverage, incorrect matching, failed or unmeasured cleanup, absent match/cleanup benchmark reports, benchmark regressions, and missing freshness/withdrawal evidence are catalog shortfalls that block parity in the published report.

Synthetic matcher fixtures and the continuous-integration benchmark baseline protect matching semantics only. They are not licensed-installer capture, replay, or cleanup coverage and must not be entered as positive catalog coverage.

## Known differences and waivers

Known differences are release information, not a way to erase evidence requirements. The report publishes every declared difference with classification, status, impact, and evidence references.

Only an `accepted` `intentional-difference` can be non-blocking, and curators may use that classification only when the difference is deliberate and outside the required behavioral checklist. Current examples are the free MIT distribution decision (commercial activation and entitlement workflows are intentionally absent), static signed catalog publication rather than a dynamic service, and the explicit exclusion of experimental legacy-renderer patches from product/platform evidence. Every `open` difference blocks, and every `documented-gap` or `waiver` blocks even when marked accepted, because a documented gap or waiver is not parity.

## Running the evaluator

Evaluate a release candidate and enforce the parity gate:

```powershell
cargo run -p wcleaner-parity-audit --bin wcleaner-parity-audit -- evaluate `
  --matrix docs/parity-matrix.tsv `
  --input validation/parity-audit/release-audit-input.json `
  --repo-root . `
  --json-output validation/parity-audit/report.json `
  --markdown-output docs/parity-release-audit-report.md
```

The command writes the complete JSON and Markdown reports before failing the gate. A blocked report therefore remains available as release evidence instead of being hidden. `--no-gate` exists only for publishing an intermediate baseline:

```powershell
cargo run -p wcleaner-parity-audit --bin wcleaner-parity-audit -- evaluate `
  --matrix docs/parity-matrix.tsv `
  --input validation/parity-audit/release-audit-input.json `
  --repo-root . `
  --json-output validation/parity-audit/report.json `
  --markdown-output docs/parity-release-audit-report.md `
  --no-gate
python scripts/check_parity_audit.py
```

The checker regenerates both committed reports byte-for-byte from the committed matrix and input. It does not treat the incomplete baseline as acceptance.

## Trust boundary and limits

The evaluator validates schema shape, identity consistency, duplicate entries, controlled repository-relative catalog paths, reference-version agreement, evidence completeness, catalog coverage shape, and fail-closed decision logic. It does not execute Windows VM tests, inspect proprietary reference software, verify the contents of external evidence references, prove that a human reviewed those references, or decide that a preview/non-parity release is safe. Those remain lab and release-owner responsibilities.

Evidence files may reference local documents, validation reports, VM runs, and synthetic fixture identifiers. Do not commit real user inventory, private traces, machine inventories, licensing secrets, signing keys, personal paths, or proprietary logs. Destructive validation remains restricted to resettable Windows VMs and disposable volumes with synthetic data.
