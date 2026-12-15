# Windows apps guide

Windows app inventory uses `Windows.Management.Deployment.PackageManager` and is separate from desktop-program uninstall inventory. Active per-user registrations and provisioned machine packages are different states; neither one should be inferred from the other.

## 1. Inspect inventory and platform support

```powershell
wcleaner-cli windows-apps inventory
wcleaner-cli windows-apps inventory --include-provisioned
wcleaner-cli windows-apps inventory --all-users --include-provisioned
```

The JSON output includes OS version/edition evidence, per-account query states, provisioned-package query state, package families, frameworks, bundles, dependencies, protected package identities, and incomplete protection evidence. Querying another user's active registrations normally requires elevation. Access denial is reported in that account's query state and is not an empty inventory.

`--user-sid` may be repeated when you know the accounts to inspect:

```powershell
wcleaner-cli windows-apps inventory --user-sid <LEFT_SID> --user-sid <RIGHT_SID>
```

For a simple current-user compatibility list:

```powershell
wcleaner-cli windows-apps list
wcleaner-cli windows-apps list --match "*name*"
```

## 2. Compare two accounts

```powershell
wcleaner-cli windows-apps compare-accounts --left-user-sid <LEFT_SID> --right-user-sid <RIGHT_SID>
```

Rows are grouped by package family and report `same_registrations`, `left_only`, `right_only`, or `different`. `different` commonly means both accounts have the family but not the same package full names or versions. Comparison fails closed if either account query is unsupported, denied, or otherwise incomplete.

## 3. Understand protection before planning

Check framework/resource flags, bundle shape, dependency edges, signature kind, install location, non-removable state, SystemApps classification, and whether non-removable evidence is known. `non_removable_known: false` means evidence is unavailable, not that the package is removable. Removal and reset refuse unknown protection evidence.

Use the exact `package_full_name` from inventory. Similar package names are not interchangeable.

## 4. Review removal before approval

```powershell
wcleaner-cli windows-apps plan-remove --package-full-name <EXACT_PACKAGE_FULL_NAME>
wcleaner-cli windows-apps plan-remove --all-users --package-full-name <EXACT_PACKAGE_FULL_NAME>
```

Repeat `--package-full-name` for an intentional batch. The plan is read-only. It binds exact package identity hashes and shows account-registration and provisioned-package evidence. Duplicate, missing, ambiguous, framework, resource, system, Windows-marked non-removable, unknown-protection-evidence, or unsafe dependency-cascade batches fail before elevation.

Current-user removal is the default and uses native `PackageManager.RemovePackageAsync`:

```powershell
wcleaner-cli windows-apps remove --package-full-name <EXACT_PACKAGE_FULL_NAME> --approve --database wcleaner-history.db
```

All-user removal uses `RemovePackageWithOptionsAsync` with `RemoveForAllUsers`. It requires Windows 10 version 1809 (build 17763) or later, elevation, and both `--all-users` and the separate `--confirm-all-users` confirmation:

```powershell
wcleaner-cli windows-apps remove --all-users --confirm-all-users --package-full-name <EXACT_PACKAGE_FULL_NAME> --approve --database wcleaner-history.db
```

Exact all-account inventory must be complete before approval; if an unelevated query is denied, use an elevated same-user shell for review or cancel. WCleaner never deprovisions packages. If provisioned-state verification is available, results compare it before and after removal; if it is unavailable, the result warns instead of silently claiming verification. The typed worker rejects any mismatch between current-user/all-user operation scope and the approved plan scope, and refuses elevation as a different user rather than silently changing accountability.

Add `--scan-leftovers` only when you want a bounded read-only post-removal scan of the exact recorded install locations. It does not automatically delete leftovers. Operation output includes the scan, and a bounded summary is journaled with the operation.

## 5. Understand reset separately

Reset is not removal. It is current-user only and deletes current-user app data while leaving the package and provisioning installed.

```powershell
wcleaner-cli windows-apps plan-reset --package-full-name <EXACT_PACKAGE_FULL_NAME>
wcleaner-cli windows-apps reset --package-full-name <EXACT_PACKAGE_FULL_NAME> --approve --confirm-data-loss --database wcleaner-history.db
```

`--confirm-data-loss` is required because application settings, accounts, caches, saved state, or locally stored app data may be lost. Reset approval uses a distinct target type and cannot be reused as removal approval. There is no inbox `PackageManager` reset API, so execution uses the supported fixed-path, non-interactive `Reset-AppxPackage` cmdlet and records process evidence honestly rather than claiming asynchronous deployment progress.

## 6. Interruption and failure

Batch operations are journaled per package and check cancellation between packages. A batch that stops partway is not a failed batch as a single unit: inspect per-package outcomes before retrying. Removal output includes asynchronous operation state, captured progress events, HRESULT/extended error codes, deployment error text, and activity id when Windows provides them.

```powershell
wcleaner-cli history details --database wcleaner-history.db --operation-id <OPERATION_ID> --include-targets
wcleaner-cli history export --database wcleaner-history.db --output history.json --include-targets
wcleaner-cli recover reconcile --database wcleaner-history.db
```

Do not retry a package merely because removal or reset output is ambiguous. First determine whether the exact package identity remains registered for the intended account scope.

## Current limits

- Real native removal progress/error shapes, reset behavior, two-account queries, provisioned-state preservation, unsupported OS/edition behavior, elevation/access-denied behavior, reboot interaction, in-use packages, and destructive negative controls still require resettable Windows VM validation.
- The desktop page is read-only current-user inventory; it is not an all-user/provisioned package action UI.
- Fixture-driven mutation tests prove the CLI/engine/journal workflow and fail-closed validation with synthetic state; they are not evidence of real Windows deployment behavior.
