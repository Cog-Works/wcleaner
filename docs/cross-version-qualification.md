# Cross-version safety and performance qualification

WC-77 turns the feature-by-feature validation harnesses into a platform-matrix release gate. The qualification rule is deliberately stricter than ordinary development evidence: a passing cell must come from a snapshot-restored resettable Windows VM, on the exact target platform and native process architecture, using synthetic fixture data only.

Current generated output:

- [Markdown report](cross-version-qualification-report.md)
- [Machine-readable report](../validation/qualification/report.json)
- [Matrix definition](../validation/qualification/matrix.json)
- [Committed baseline evidence fragments](../validation/qualification/evidence-baseline.json)

The current baseline is **not acceptance evidence**. It aggregates 14 curated evidence fragments across 304 required suite/platform cells; no cell passes, no positive rollback evidence has been recorded, and most legacy cells are missing. Treat it as the starting inventory and report contract, not as qualification.

## Matrix scope

The schema-one matrix in `validation/qualification/matrix.json` keeps the client reference columns already committed in the Windows Tools catalog: Windows 7 x86/x64, Windows 8 Pro x86/x64, Windows 8.1 x86/x64, Windows 10 x86/x64, and Windows 11 x64. There is no native Windows 11 x86 client cell.

The server side is deliberately broader than the single Windows Server 2012 R2 column in the Windows Tools availability table. The reference system requirements say "Windows Server Editions" without enumerating them, and PLAN.md requires applicable Server editions rather than silent omission. The provisional qualification matrix therefore includes explicit x64 cells for Windows Server 2008 R2, 2012, 2012 R2, 2016, 2019, 2022, and 2025. These server cells are a conservative qualification superset, not a support claim. If WC-03 or the release owner decides that a server edition is outside scope, that decision must be recorded as an explicit waived, blocked, or failed result rather than removing the cell silently. Even optional legacy platforms retained in the matrix remain in the explicit-disposition gate and legacy report table.

Windows 7, 8, 8.1, Server 2008 R2, Server 2012, and Server 2012 R2 are explicit legacy cells. Changing the supported matrix, accepting WOW64 as a substitute for a native x86 cell, or waiving a cell requires an explicit matrix update plus a documented rationale in the evidence record and release notes. A waiver remains a documented gap; it is not parity evidence.

Each platform also declares an expected observed-product substring and accepted operating-system build range. Exact evidence must match the native architecture, product family, and build range; otherwise a Windows 10 VM cannot be mislabeled as a Windows 7 cell merely because both are x64.

The feature suites are the direct WC-77 prerequisite tracks: platform runtime feasibility, standard/forced/quick/traced uninstall, picker and Explorer integration, Windows apps, browser extensions, Autorun Manager, junk cleanup, Windows Tools, browser/Office/Windows history cleanup, free-space privacy cleanup, permanent deletion, CLI operations, desktop accessibility/personalization, installer/self-removal, and signed updates/rollback.

Every suite/platform cell carries explicit scenario dispositions for:

- standard-user execution;
- multiple profiles;
- low disk;
- offline operation;
- reboot;
- cancellation; and
- failure injection.

`not-applicable` is permitted only with a written rationale in the same evidence record, and never for a scenario marked mandatory for that suite. For example, a machine-wide free-space wipe can explain why it has no per-profile target scope, but irreversible cleanup cannot use that rationale to hide cancellation or failure-injection testing.

## Evidence rules

Evidence is schema-one JSON. One curated record is allowed for each suite/platform cell across all input evidence sets. If performance, safety, cancellation, and recovery measurements come from separate runs, consolidate them into one current record before evaluation rather than overwriting or double-counting fragments.

A record must state:

- result: `pass`, `partial`, `fail`, `blocked`, `waived`, or `not-applicable`;
- evidence class, such as `resettable-vm`, `persistent-validation-host`, `ci-runner`, or `static-analysis`;
- platform relationship: `exact`, `wow64`, `surrogate`, `static-target`, or `inferred`;
- observed platform and process architecture when live evidence exists;
- whether the environment was a resettable VM, snapshot-restored, synthetic-data-only, and destructive;
- source references;
- numeric metrics with explicit kind (`performance`, `resource`, `scale`, `compatibility`, `safety`, or `other`) and units;
- protected-fixture loss, negative-control failure, cancellation false-success, expected rollback, and completed rollback counts;
- every scenario disposition; and
- provenance for the tested source revision whenever available. Passing resettable-VM evidence must identify the tested revision, VM instance, and snapshot ID so the run can be reproduced and cannot be confused with a stale or differently configured machine. Acceptance evaluation also takes one target release revision; every required passing cell must have tested that same revision, so reports from different commits cannot be mixed into one release qualification.

A `pass` result is rejected by the validator unless all of the following are true:

1. The evidence came from a resettable VM restored from a snapshot and used only synthetic data.
2. The run exactly targeted the matrix platform and native process architecture. Surrogate, static-target, inferred, and WOW64 evidence can be published as partial evidence but cannot pass a required cell. For a destructive suite, the run must explicitly record that destructive operations were exercised inside the resettable VM; read-only evidence cannot pass a destructive suite.
3. The observed operating-system build number, tested source revision, VM instance ID, and snapshot ID are explicit.
4. Every scenario passed or was explicitly not applicable with a rationale, except that suite-mandatory scenarios must pass.
5. Protected fixture loss, negative-control failures, and cancellation false successes are all zero.
6. Expected rollback equals completed rollback. Suites marked `required` must include positive rollback evidence. Suites marked `irreversible-by-design` must not claim content rollback; their recovery evidence is interruption cleanup, honest cancellation, and negative-control preservation instead.
7. Metrics-bearing suites publish at least one positive numeric performance, resource, or scale metric. Compatibility counts and other inventory numbers may be published, but they do not satisfy the platform-metrics gate by themselves.

Rollback means restoring WCleaner-owned recoverable leftovers or configuration changes. It never implies that a vendor uninstaller, Store package removal, secure erasure, or free-space wipe can be reversed.

## Standard uninstall differential (WC-27, #26)

A generic timing and a positive rollback count do **not** qualify standard uninstall.
For a pass, restore the same pristine disposable VM snapshot before each independent
run of **installed** Revo Uninstaller Pro 5.5.6 and the candidate revision. Use the
same synthetic workload and account scope. Measure Safe, Moderate and Advanced
separately, with a normal run and at least one independently reset cancellation
trial per side and level. Never run the comparison on a developer machine.

The `wc27-standard-uninstall` record requires a `standard_uninstall` object for a
pass. The [synthetic CLI fixture](../crates/qualification/tests/qualification_cli.rs)
shows the wire format; it is **not** measured evidence. Set:

- `installed_reference_version` to `5.5.6`. Define nonempty, disjoint
  `recoverable_ids` and `protected_ids` from the pristine fixture manifest. Use
  unique lowercase kebab-case aliases, never real paths or registry keys.
- `safe`, `moderate`, `advanced` each contain `reference` and `candidate`. Each
  side identifies its `snapshot_id` matching the record and a distinct `source_ref`
  listed in the record's `source_refs`. Cite the corresponding normal and cancelled
  run evidence as one bundle per side, retaining the reference edition, build
  identifiers, VM restore logs, fixture digests and status observations for review.
- For each side supply positive `elapsed_ms` for the normal scan, `detected_ids`
  from scan results, `selected_ids`
  from the reviewed selection, `removed_ids` observed after cleanup and
  `restored_ids` verified against the pristine values/content after recovery.
  Record cancellation trials in `cancelled_runs` and count any reported successes
  among them in `cancellation_false_successes`.

Markdown reports misses (recoverable IDs not detected), unintended selections
(selected IDs outside that set), time, protected losses, exact restoration and
false-success counts side by side. JSON preserves the raw comparison. The
reference is not the safety oracle: WCleaner must remove and restore exactly the
selected recoverable IDs, at least one per level, preserve all protected items
and never report a cancelled run as success. Count each verified item restoration
per level in the cell's rollback totals, including additional recovery exercises.
Document incomplete trials as non-passing records; omit the comparison if not all
six bundles are available. The evaluator checks consistency, not whether the VM
was actually restored or that any cited artifact exists. Review the originals
before accepting evidence. This does not establish full product parity.

## Installer lifecycle evidence (WC-73, #55)

A generic statement that an MSI installed or uninstalled successfully does **not**
qualify installer/self-removal behavior. For a pass, run the committed guarded
lifecycle harness in a resettable disposable VM and preserve its JSON report,
MSI logs, input package hashes, and signature evidence as cited source artifacts.
The `wc73-installer-self-removal` record requires an `installer_lifecycle` object
using the harness schema. The evaluator checks, at minimum:

- schema-three non-plan execution on the same x64 operating-system build and
  process/host architecture identified by the evidence record;
- distinct older/newer numeric three-part package versions in ascending order,
  distinct package paths and SHA-256 hashes, and valid Authenticode signatures
  with signer thumbprint/subject evidence for both inputs;
- passing ordered validation, preflight, sentinel creation, valid settings
  creation, install, install verification, shell-integration registration, real
  registry-hive backup creation, upgrade, upgrade/retention verification,
  repair, repair verification, uninstall, and removal/retention/orphan-process
  steps;
- no harness failures or failed cleanup; SHA-256 retention-sentinel, settings,
  and hive-manifest hashes; a 16-hex hive backup ID; and a positive hive
  artifact count. Settings must round-trip through the installed CLI after
  install, upgrade, and repair. Shell evidence must cover exactly the three
  current-user HKCU verb keys and prove verified registration, preserved
  registration matched to the installed CLI across upgrade/repair, and absence
  after direct uninstall. The step evidence must come from the current harness
  that also validates the exact settings bytes plus product-created hive-backup
  manifest/payload hashes across upgrade, repair, and uninstall; older
  sentinel-only or shell-less reports are not sufficient.

The evaluator checks report consistency only. It does not execute the MSI,
prove that the VM was reset, or prove that a certificate chain is production
release material. Schema-three shell evidence is limited to the uninstalling
user's current HKCU hive; it is not multi-profile shell-cleanup evidence.
Review the original report, MSI logs, certificate chain, VM restore evidence,
and package provenance before accepting a record.

## Running the evaluator

Validate inputs without writing a report:

```powershell
cargo run -p wcleaner-qualification --bin wcleaner-qualification -- validate `
  --matrix validation/qualification/matrix.json `
  --evidence validation/qualification/evidence-baseline.json
```

Evaluate and publish both report formats:

```powershell
cargo run -p wcleaner-qualification --bin wcleaner-qualification -- evaluate `
  --matrix validation/qualification/matrix.json `
  --evidence validation/qualification/evidence-baseline.json `
  --output-json validation/qualification/report.json `
  --output-markdown docs/cross-version-qualification-report.md `
  --release-revision <git-commit-sha>
```

The evaluator writes the complete JSON and Markdown reports before failing the acceptance gate. This preserves explicit failure evidence instead of hiding partial results. `--no-gate` is only for publishing an intermediate baseline; omit it for a qualification run. A qualification run must supply `--release-revision`; the incomplete baseline deliberately omits it and therefore records the single-release-revision gate as failed rather than pretending to target a commit. `--now-epoch-seconds` exists so committed baseline reports are reproducible.

To refresh the currently incomplete committed baseline byte-for-byte, use the evidence set's generation time and then run the freshness checker:

```powershell
cargo run -p wcleaner-qualification --bin wcleaner-qualification -- evaluate `
  --matrix validation/qualification/matrix.json `
  --evidence validation/qualification/evidence-baseline.json `
  --output-json validation/qualification/report.json `
  --output-markdown docs/cross-version-qualification-report.md `
  --now-epoch-seconds 1797401562 `
  --no-gate
python scripts/check_cross_version_qualification.py
```

Multiple `--evidence` arguments are accepted for organization by platform or lab. Duplicate evidence IDs or duplicate suite/platform records fail closed. The manual local checker validates the one committed baseline evidence set and verifies that both committed reports match a fresh regeneration; it does not treat the incomplete baseline as acceptance.

## Current evidence boundary

The checked-in baseline intentionally preserves the difference between engineering evidence and qualification evidence:

- Legacy Windows evidence is static compile/link/import plus current-host/WOW64 painted-pixel, UIA, rendering-mode, and basic lifecycle evidence from experimental, unintegrated zgx/windows-rs repair prototypes. It is not real legacy OS launch, graphics-driver, signing, installer, or runtime evidence. The current Win7-target 10k-row evidence uses an explicit dev opt-level-1 control in both x64 and i686 forms; the corrected persistent-buffer direct-HWND artifact is now included, and both x64 and i686 records also include release-shaped measurements validated by the committed occlusion-proof visible-rendering harness. Earlier transparent-looking release captures are documented as z-order/occlusion measurement artifacts rather than rendering evidence.
- The 10k-row rendering, checked-tree, picker, Windows Tools, and free-space recovery measurements were made on one persistent Windows Server 2022 x64 validation host. They now map exactly to the Server 2022 platform cell, but they remain partial evidence because the host is not snapshot-reset and the required user/profile, low-disk, offline, reboot, rollback, and failure-injection matrix was not run.
- The free-space disposable-VHD evidence validates margin enforcement, cancellation honesty, shadow-copy limitations, and hard worker-process-kill recovery for synthetic data. It does not cover true power loss, SSD/TRIM behavior, physical removable media, network mappings, or the rest of the required platform matrix.
- No resettable multi-OS VM lab, multi-profile destructive matrix, low-disk matrix, offline matrix, reboot matrix, or full rollback drill has been run for WC-77.
- Several prerequisite feature tracks remain open or partially verified, so their absence in the report is expected and must not be filled with implementation status or unit-test success.

Unit tests, Linux hermetic tests, static analysis, and CI build success are useful regression evidence, but they are not WC-77 platform qualification evidence unless they are part of an exact resettable Windows VM run.

## Privacy and fixture requirements

Evidence files and reports may contain relative source references, suite/platform IDs, counts, timings, and synthetic fixture names. Do not commit real user paths, machine inventories, installed-product lists, browser/profile data, registry exports, signed installer logs, or personal identifiers. Destructive validation remains restricted to resettable Windows VMs and disposable volumes with synthetic data.
