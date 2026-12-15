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

Removal and reset remain intentionally narrower than inventory:

- They operate only on exact current-user package registrations.
- They do not deprovision machine packages, remove other users' registrations, or claim that provisioning changed.
- Typed worker execution re-enumerates the live package immediately before mutation and binds the exact identity/safety metadata hash. Volatile package runtime status fields are not part of that hash.
- `plan-remove` and `plan-reset` are read-only review commands. `remove` requires `--approve`; `reset` additionally requires `--confirm-data-loss`.
- Batch removal is journaled per package, rejects duplicates, orders dependents before dependencies, refuses ambiguous dependency situations, and checks cancellation between packages.
- `--scan-leftovers` after removal is read-only and never automatically deletes post-removal leftovers.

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
- malformed duplicate fixture identities rejected before package operations.

The fixture seam is hidden test-only input to inventory/list/export/plan-remove commands; mutation commands do not accept fixture inventory. Tests write only temporary JSON and perform no real package, registry, or user-data mutation.

Still requiring a resettable Windows VM or physical Windows validation matrix:

- real `PackageManager` behavior and performance on supported Windows 10/11 installations;
- actual two-account native registration queries, including elevated and unelevated access-denied behavior;
- actual unsupported OS/edition behavior rather than fixture-driven state handling;
- `FindProvisionedPackages` coverage and administrator requirements on real machines;
- completeness of supplemental `NonRemovable` evidence for all-user inventories;
- real removal/reset, in-use package, reboot, and negative-control behavior.
