# Windows apps guide

Windows app operations are package-identity bound and current-user scoped. They are separate from desktop-program uninstalls and do not use vendor uninstall commands.

## 1. Inventory exact package identities

```powershell
wcleaner-cli windows-apps list
wcleaner-cli windows-apps list --match "*name*"
```

Use the exact `PackageFullName` from inventory. Check framework/resource flags, signature kind, install location, non-removable state, and SystemApps classification before planning anything. Similar package names are not interchangeable.

## 2. Review removal before approval

```powershell
wcleaner-cli windows-apps plan-remove --package-full-name <EXACT_PACKAGE_FULL_NAME>
```

Repeat `--package-full-name` for an intentional batch. The plan is read-only. It binds exact current-user package identity hashes and states that provisioning is unchanged. Duplicate, missing, ambiguous, framework, resource, system, or Windows-marked non-removable packages fail before elevation.

Execute only the reviewed package set:

```powershell
wcleaner-cli windows-apps remove --package-full-name <EXACT_PACKAGE_FULL_NAME> --approve --database wcleaner-history.db
```

Add `--scan-leftovers` only when you want a read-only post-removal scan recorded. It does not automatically delete leftovers.

Removal is current-user only. It does not claim to remove staged/provisioned copies for other users or future accounts.

## 3. Understand reset separately

Reset is not removal. It deletes current-user app data while leaving the package and provisioning installed.

```powershell
wcleaner-cli windows-apps plan-reset --package-full-name <EXACT_PACKAGE_FULL_NAME>
wcleaner-cli windows-apps reset --package-full-name <EXACT_PACKAGE_FULL_NAME> --approve --confirm-data-loss --database wcleaner-history.db
```

`--confirm-data-loss` is required because application settings, accounts, caches, saved state, or locally stored app data may be lost. Reset approval cannot be reused as removal approval.

## 4. Interruption and failure

Batch operations are journaled per package and check cancellation between packages. A batch that stops partway is not a failed batch as a single unit: inspect per-package outcomes before retrying.

```powershell
wcleaner-cli history export --database wcleaner-history.db --output history.json
wcleaner-cli recover reconcile --database wcleaner-history.db
```

Do not retry a package merely because removal or reset output is ambiguous. First determine whether the exact package identity remains installed for the current user.

## Current limits

- All-user registration, staged/provisioned package handling, reboot interaction, negative controls, and real removal/reset behavior still require disposable Windows VM validation.
- The desktop page is read-only for inventory; it is not a complete action UI.
- Reset deployment failures, progress reporting, leftovers, and current/all-user matrix evidence are incomplete.
