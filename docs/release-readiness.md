# Release readiness audit

Evidence date: 2026-12-16

Decision: **do not approve a release candidate**.

This is the WC-78 release-audit baseline. It is a negative release decision, not a release announcement and not a parity claim. Until the blocking dimensions below change, no WCleaner build may be represented as Revo Uninstaller Pro parity, production destructive-cleanup safe, legacy-Windows supported, accessibility accepted, catalog equivalent, or production update/signing ready.

The audit distinguishes implementation infrastructure from release evidence. GitHub issue closure, a compiling feature, or a synthetic fixture does not by itself make a capability release-ready.

The structured row-by-row companion is [the parity and release audit](parity-release-audit.md), with generated output in `docs/parity-release-audit-report.md` and `validation/parity-audit/report.json`. The companion currently reaches the same negative decision and provides the machine-readable trace for checklist rows, required platforms, readiness areas, catalog shortfalls, critical-defect disposition, and known differences. The two audits must be updated together; contradiction between them is release-blocking documentation drift.

## Audited evidence snapshot

- Parity evidence state: `79` rows manual-derived-unverified, `1` row manual-conflict-recorded, `0` rows reference-verified.
- Qualification baseline: `0/304` required cells pass and `14/304` required cells are explicit; acceptance ready: `false`.
- Licensing decision: free MIT distribution is decided and implemented as policy; commercial activation/entitlement behavior is an intentional difference, not a defect in the chosen model.
- Installer build hardening: genuine unsigned x64 WiX compile validation now exists locally and in CI with an exact WiX 6.0.2 pin, explicit x64 target, payload PE checks, pinned-signer contract, read-only MSI database-shape validation, and a guarded disposable-VM lifecycle harness. Production signing and resettable install evidence remain absent.

## Release-blocking dimensions

| Dimension | Current audit state | Release effect |
| --- | --- | --- |
| Reference parity evidence | The parity matrix is manual-derived. No licensed reference installation, identical-snapshot reference/candidate run, or field-by-field differential evidence exists. | Blocks every parity claim. |
| Known manual conflict | `RP-011` records a manual conflict: the user-interface page lists TXT/HTML/CSV/XML/XLS while the uninstaller page lists TXT/HTML/XLS. It is documented, not resolved against licensed reference output. | Blocks export-format parity claims. |
| Destructive operation safety | Backup, journaling, rollback, cancellation, and failure-injection primitives exist, but resettable multi-VM destructive qualification is incomplete. | Blocks production destructive-cleanup approval. |
| Cross-version qualification | The committed WC-77 framework is honest but almost entirely unpopulated: 0 of 304 required cells pass and only 14 are explicit. | Blocks platform/release-candidate approval. |
| Legacy and architecture support | x86/legacy evidence is static-import, WOW64, or current-host experimental patch evidence. No real Windows 7/8/8.1, 32-bit OS, or legacy Server runtime matrix exists. | Blocks all legacy-support claims; unsupported cells need explicit waiver before any release decision. |
| Accessibility and rendering | Visible 10k-row and checked-tree evidence exists at 96 DPI on one Server VM, but Narrator, controlled 100–200%/mixed-DPI evidence, broader keyboard-only workflows, and second-display-stack validation are missing. | Blocks accessibility acceptance. |
| Catalog breadth and freshness | A 56-target comparison corpus, matcher benchmark, signing/cache/update infrastructure, refresh scheduler, and withdrawal automation exist. There is still no licensed clean-room measured capture/replay/cleanup corpus. | Blocks catalog-equivalence or broad-coverage claims. |
| Installer, update, rollback, and signing | Test-signed/timestamped MSI build-path evidence, genuine unsigned x64 WiX compile validation, read-only MSI database-shape validation, and extensive rollback hardening exist. Production signing with controlled release certificate material, per-architecture packages, repair/migration/backup-retention evidence, shell-registration depth, and resettable supported-VM execution of the committed lifecycle harness are missing. | Blocks production distribution approval. |
| Support diagnostics and privacy | Reviewed local diagnostic export exists and does not implement automatic upload. Redaction is conservative pattern matching, desktop integration is incomplete, human usability evidence is missing, and network traffic has not been independently measured. | Blocks support-readiness approval and any privacy guarantee beyond the documented local-only design. |

## Intentional known differences and exclusions

The MIT distribution and static-catalog publishing entries are deliberate product/publishing choices. The export-schema and console-paging entries remain unresolved gaps rather than accepted parity, and the legacy-patch entry is an evidence-boundary exclusion.

- WCleaner is free MIT software. Unlike Revo Uninstaller Pro, it has no trial, activation, offline activation, deactivation, device transfer, renewal, or entitlement enforcement.
- WCleaner does not use a Laravel/PostgreSQL publishing service at this time; catalog publication is static/offline-first.
- The exact Revo export column schema and “all details/properties” meaning remain unknown because no licensed reference export sample is available.
- `/p` is implemented as an Enter-to-continue pager. Exact console paging equivalence is unvalidated.
- Experimental zgx/windows-rs legacy patches are validation artifacts, not integrated product behavior or supported legacy platform evidence.

## Evidence that may be cited carefully

The following are real local evidence, but only within their stated boundaries:

- deterministic CLI, catalog-matcher, backup/rollback, diagnostics, capture, trace-library, and update negative-path regression evidence on Windows Server 2022 x64;
- visible zgx rendering and UIA/keyboard evidence at 96 DPI on one Server VM;
- x86/x64 compile/link, WOW64, static-import, and current-host experimental legacy-renderer measurements;
- signed-test-artifact installer/update negative validation and rollback fixture evidence;
- genuine unsigned x64 WiX compile validation locally and in CI, disposable-test-certificate signing/timestamp-path validation, read-only MSI database-shape validation, installer failure-propagation validation using static plus isolated fake-command harnesses, and a guarded disposable-VM install/upgrade/repair/remove harness that has not yet executed in a resettable lab.

None of those bullets is a substitute for resettable multi-OS, licensed-reference, production-signing, real-installer, real-accessibility, or measured catalog-corpus evidence.

## Release approval rule

A future release candidate must not be approved unless the release/security reviewer can trace every claimed capability to passing evidence and all of these minimum gates are explicit:

1. Reference parity rows used for the claim are verified against licensed reference behavior on identical resettable snapshots, or the difference is published as intentional.
2. Every required cross-version cell is explicit and passes, or is visibly waived/failed with no parity claim for that cell.
3. Protected fixture loss is zero, cancellation never reports false success, negative controls behave as expected, and every expected rollback completes.
4. Production signing/timestamping, per-architecture installer behavior, upgrade/repair/remove, settings migration, backup retention, and self-removal are validated on supported resettable VMs.
5. Accessibility acceptance includes Narrator and controlled 100–200%/mixed-DPI evidence on supported client/display stacks.
6. Catalog claims are backed by measured licensed-clean-room capture, independent replay, cleanup results, refresh, and withdrawal evidence on the agreed corpus.
7. Support diagnostics remain local-only unless a user explicitly reviews and shares them, with redaction limitations clearly presented.

## Maintenance

Update this audit whenever parity evidence, the WC-77 report, licensing, catalog evidence, installer/update evidence, accessibility evidence, destructive-validation evidence, or support/privacy evidence changes materially. `python scripts/check_release_readiness.py` validates that the audited parity and qualification counts in this document match the committed evidence files.
