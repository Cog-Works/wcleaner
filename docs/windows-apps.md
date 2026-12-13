# Windows apps inventory foundation

Implemented:

- Read-only inventory of Appx/MSIX packages visible to the current user through fixed-path, non-interactive PowerShell `Get-AppxPackage` output.
- Stable package identity, version, publisher, install location, framework/resource flags, signature kind, non-removable flag, and SystemApps classification are emitted as JSON.
- CLI wildcard filtering covers package names and full package identities.

Explicit gaps:

- This is a compatibility adapter, not the final native Windows.Management.Deployment implementation.
- Inventory is current-user only; all-user package staging and per-user installation state are not separated.
- No zgx Windows Apps page, reset/remove operations, protected-package execution policy, leftovers scan, batch flow, or history integration exists yet.
- Removal must remain blocked for non-removable/system/framework packages until a typed operation with package identity revalidation and disposable-VM evidence exists.

A read-only searchable zgx Windows apps page now shows name, package identity, version, and protected/framework metadata with results capped at 200. Removal/reset actions remain absent.
