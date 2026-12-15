# Windows apps inventory and operations

## Inventory model

Windows Store, inbox, and preinstalled Appx/MSIX packages are inventoried separately from desktop programs. The primary enumerator is the native `Windows.Management.Deployment.PackageManager` API rather than a desktop-program uninstaller or arbitrary shell command.

`wcleaner-cli windows-apps inventory` emits schema-versioned JSON with these separate sections:

- `support`: Windows major/minor/build evidence plus `ProductName`, `EditionID`, and `InstallationType` when available. `package_manager_supported` requires the Windows 10 PackageManager device-family baseline. `provisioned_packages_supported` requires Windows 10 build 19041 or later because `FindProvisionedPackages` was introduced in Windows 10 version 2004. Unsupported version evidence is explicit rather than being treated as an empty inventory. If the runtime class or interface is absent despite the version evidence, the relevant query is marked `unsupported` or `error` with the HRESULT detail.
- `accounts`: active per-user package registrations queried through `FindPackagesByUserSecurityId` (an empty SID for the current user). The current user is queried without elevation. `--user-sid` may be repeated for explicit accounts; `--all-users` enumerates local profile SIDs. Querying another user's registrations requires sufficient privileges (normally an elevated context). Access denial is recorded on that account as `query.state: "access_denied"` and does not fabricate registrations.
- `provisioned`: machine/provisioned package state from `FindProvisionedPackages`, requested with `--include-provisioned`. This is deliberately separate from active registrations. The query normally requires administrator rights; unsupported OS, access denial, and operational failure are represented in `provisioned.query` instead of being silently treated as an empty machine-wide inventory.
- `families`: package-family summaries grouping active registrations and provisioned package identities. Family rows include per-user registration records, framework/package/bundle identity lists, dependency edges, protected package identities, and identities whose protection evidence is incomplete.
- `warnings`: non-fatal inventory limitations, especially incomplete protection evidence.

A package record models the package full name, family name, architecture, publisher and publisher ID, resource ID, version, install location, framework/resource/bundle/optional/development-mode flags, signature kind, direct dependency package identities, and package status (`status_ok` plus machine-readable `status_details` such as `partially-staged`, `disabled`, or `dependency-issue`).

## Protection evidence

The public WinRT `Windows.ApplicationModel.Package` type does not expose PowerShell's `NonRemovable` property. WCleaner therefore uses fixed-path, fixed-argument, non-interactive `Get-AppxPackage` output only as supplemental protection evidence for that property. PowerShell is no longer the package inventory enumerator. No operator-controlled text is interpolated into that command.

The distinction is explicit in the schema:

- `non_removable_known: true` means Windows evidence for the `non_removable` boolean was observed.
- `non_removable_known: false` means the evidence is unavailable; it does not mean removable.
- Removal/reset validation fails closed when this evidence is absent, and also rejects framework packages, resource packages, SystemApps packages, and packages Windows marks non-removable.
- Family summaries separate positive `protected_package_full_names` from `protection_evidence_incomplete_package_full_names` so read-only inventory does not misrepresent unknown evidence as a positive protection decision.

For multi-account inventory WCleaner first attempts all-user protection evidence and records a warning if only current-user evidence is available. Unknown evidence never authorizes mutation.

## CLI surface

Read-only inventory:

```powershell
wcleaner-cli windows-apps inventory
wcleaner-cli windows-apps inventory --include-provisioned
wcleaner-cli windows-apps inventory --all-users --include-provisioned
wcleaner-cli windows-apps inventory --user-sid <LEFT_SID> --user-sid <RIGHT_SID>
```

Compare active registrations between two accounts:

```powershell
wcleaner-cli windows-apps compare-accounts --left-user-sid <LEFT_SID> --right-user-sid <RIGHT_SID>
```

The comparison is family-based and distinguishes `same_registrations`, `left_only`, `right_only`, and `different` (for example, different package versions in the same family). Comparison fails closed if either account inventory is incomplete or unsupported.

`windows-apps list` remains the current-user compatibility view and now uses the native inventory path. `windows-apps export` retains filtering/paging and writes the expanded package metadata (including family, bundle, optional, architecture, status, and protection-evidence fields) in JSON, TXT, HTML, CSV, or SpreadsheetML XLS with the existing escaping rules.

## Removal and reset scope

Removal uses the native asynchronous `Windows.Management.Deployment.PackageManager` deployment API:

- The default current-user scope calls `RemovePackageAsync` for the exact approved package full name.
- `--all-users` calls `RemovePackageWithOptionsAsync` with `RemovalOptions::RemoveForAllUsers`; it requires Windows 10 version 1809 (build 17763) or later, elevation, and the separate `--confirm-all-users` confirmation. Selecting the scope is not itself confirmation. Exact all-account registration evidence must also be complete before approval; on systems where an unelevated query is denied, run the reviewing CLI in an elevated same-user shell or cancel rather than guessing.
- WCleaner never calls deprovisioning APIs and offers no deprovision confirmation. Provisioned package identity/family state is queried before and after mutation when the OS supports `FindProvisionedPackages`. Results report `verified_unchanged`; when the OS or privileges do not allow that verification, the result carries an explicit warning instead of a silent success claim.
- Package identity/safety metadata is rebound immediately before mutation. Volatile package runtime status fields are not part of that hash. All-user removal requires the exact identity evidence to agree across every successfully enumerated account; incomplete account inventory fails before mutation.
- Current-user removal requires the helper to run as the same user. All-user removal requires an elevated helper running as that same approved user; approval-context elevation as a different administrator is refused rather than silently changing accountability. The typed operation scope must match the approved plan scope, so approval cannot be reused across current-user and all-user removal.
- Removal is not treated as successful until post-operation inventory shows no remaining registration in the approved scope. Unexpected added/removed registrations outside the approved batch fail the item for manual review.
- Batch removal rejects duplicates, orders dependents before dependencies, refuses ambiguous dependency situations, and checks cancellation between packages. Because Windows deployment can also remove dependency packages when no remaining registration depends on them, a batch that would make an unapproved dependency eligible for that cascade fails closed; the exact dependency must be included in the reviewed batch or the operation must be cancelled.
- Deployment evidence includes the API method/options, asynchronous operation id and final status, captured progress callbacks, async/extended HRESULTs in decimal and hex, deployment error text, and activity id when Windows provides them. Per-item success/failure payloads are journaled in SQLite and echoed in machine-readable operation output.
- `--scan-leftovers` after removal is a bounded read-only scan of the exact recorded install locations and never automatically deletes post-removal leftovers. The full scan is printed in operation output; a bounded summary (up to 100 candidates and 100 issues plus counts) is journaled as `evidence:store_app_leftover_scan` and included in CLI JSON history when `--include-targets` is explicit.

### Mixed removal queues

Repeat `--package-full-name` on `windows-apps plan-remove` and `windows-apps remove --approve` for one queue in one account scope. Review each package's dependencies and `skip_reason`. A protected selection or missing protection evidence becomes a review-only `StoreAppPackageSkipped` entry in a multi-package plan. The worker receives removal authorization only for executable entries. A skipped package remains outside the approved dependency set. Single protected selections still fail before opening the database.

Preflight skips are journaled before deployment. A deployment failure such as resources in use (`0x80073D02`) records the HRESULT and allows later packages to proceed through fresh checks. A dependency still required by a failed package is skipped. Transport and verification failures stop execution. Any failed item makes the operation fail with CLI exit 1. Leftover scanning requires every selection to complete.

After restart, `history details --operation-id ID --include-targets` shows each package's target, state and `package_outcome`. For interrupted queues use `recover reconcile`, review `recover plan --operation-id ID`, then use `recover resume --operation-id ID --approve`. Completed, skipped and failed checkpoints are terminal. The resumed totals include earlier outcomes.

Reset is deliberately distinct from removal:

- Reset is current-user only. It deletes current-user app data while leaving the package registration installed; there is no all-user reset scope.
- There is no inbox `Windows.Management.Deployment.PackageManager` reset API. WCleaner therefore uses the supported fixed-path, fixed-argument, non-interactive `Reset-AppxPackage` cmdlet with the package identity passed through the process environment rather than command interpolation. This is not asynchronous deployment progress; output records process lifecycle events, exit code, and bounded stdout/stderr honestly.
- `reset` requires `--approve` and `--confirm-data-loss`. Reset approval uses the distinct `StoreAppPackageReset` target type and cannot be reused as removal approval.
- Reset is not successful if the package disappears, the identity hash changes, or unrelated registrations change. Those outcomes fail for manual review rather than being reported as a normal reset.

`plan-remove` and `plan-reset` are read-only review commands. Their output includes exact identity hashes, account registration evidence, provisioning evidence, required confirmations, batch contents, and protection/dependency failures before elevation.

A read-only searchable zgx Windows apps page continues to show the current-user inventory. It is not an all-user/provisioned package action UI.

## Validation status

Hermetic end-to-end CLI tests use schema-validated synthetic inventory fixtures and cover:

- active registrations separated from provisioned packages;
- two-account comparison outcomes (`same_registrations`, `left_only`, `right_only`, and `different`);
- framework/resource/SystemApps/non-removable protection and fail-closed unknown protection evidence;
- bundle and dependency modeling;
- active inventory separated from unsupported pre-19041 provisioned inventory;
- explicit unsupported-OS state and comparison failing closed;
- incomplete/access-denied account inventory failing comparison closed;
- malformed duplicate fixture identities rejected before package operations;
- reset approval/data-loss confirmation, distinct reset target journaling, and package-remains-installed evidence;
- current-user removal success, asynchronous deployment progress/error-code evidence, read-only leftover scan output, bounded scan evidence in the SQLite journal, and that evidence surfaced in CLI JSON history;
- all-user removal scope confirmation, `RemoveForAllUsers` evidence, account counts before/after, and provisioning verification;
- structured deployment failure HRESULT/error-text/progress payloads in per-item output and failed history state;
- provisioned-family identity changes after removal or reset failing as `store_app_provisioning_changed` rather than success;
- reset operations that remove the package failing as `store_app_reset_removed_package` rather than reset success, reset process failures preserving non-async process evidence, and removal operations that leave the registration behind failing post-operation verification;
- individual protected execution targets failing before fixture execution or database creation;
- unapproved dependency-cascade batches failing closed and explicitly approved dependency batches completing;
- all-user mutation refusing incomplete account inventory, cross-account identity mismatch, and pre-1809 platform evidence before database creation;
- typed-worker rejection when current-user/all-user removal scope does not match the approved plan scope, when reset is attempted inside an all-user approval, and when the helper user differs from the approved user before deployment.

The hidden fixture seam is test-only input. Inventory/list/export/plan commands use it as a static inventory document. Mutation commands additionally require an explicit `operation_simulation` object; the simulated backend mutates only that in-memory fixture model, never PowerShell, `PackageManager`, real package registrations, real user data, or the host package manager. Top-level operation output is marked `fixture_backed_simulation`, and journaled result/error payloads are marked `simulated_fixture_execution`, so fabricated evidence cannot be mistaken for real Windows validation. Tests write only temporary JSON/files and perform no real package, registry, or user-data mutation.

Still requiring a resettable Windows VM or physical Windows validation matrix:

- real `PackageManager.RemovePackageAsync`/`RemovePackageWithOptionsAsync` behavior, including actual progress callbacks, HRESULT/extended-error shapes, in-use packages, reboot interaction, and cancellation behavior;
- real `Reset-AppxPackage` behavior and failure text on supported Windows versions;
- actual two-account native registration queries, including elevated and unelevated access-denied behavior;
- real all-user removal behavior and provisioning preservation for provisioned package families;
- actual unsupported OS/edition behavior rather than fixture-driven state handling;
- `FindProvisionedPackages` coverage and administrator requirements on real machines, especially pre-19041 systems where verification is unavailable;
- completeness of supplemental `NonRemovable` evidence for all-user inventories;
- negative controls proving unrelated registrations/files survive real destructive operations.
