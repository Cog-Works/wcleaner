# Windows apps inventory foundation

Implemented:

- Read-only inventory of Appx/MSIX packages visible to the current user through fixed-path, non-interactive PowerShell `Get-AppxPackage` output.
- Stable package identity, version, publisher, install location, framework/resource flags, signature kind, non-removable flag, and SystemApps classification are emitted as JSON.
- CLI wildcard filtering covers package names and full package identities.

Explicit gaps:

- This is a compatibility adapter, not the final native Windows.Management.Deployment implementation.
- Inventory is current-user only; all-user package staging and per-user installation state are not separated.
- No zgx Windows Apps reset/remove actions, protected-package execution policy UI, leftovers scan, or batch GUI flow exists yet.
- CLI removal now uses a typed `RemoveStoreAppPackage` operation rather than arbitrary shell execution. It binds each target to a SHA-256 inventory identity, re-enumerates packages in the elevated worker immediately before mutation, rejects non-removable/SystemApps/framework/resource packages, and verifies post-removal absence. Batch removal accepts repeated `--package-full-name` values, rejects duplicates, is journaled per package, and checks Ctrl-C between packages. Removal is current-user only and fails if UAC elevation switches to a different user context.

A read-only searchable zgx Windows apps page now shows name, package identity, version, and protected/framework metadata with results capped at 200. Removal/reset actions remain absent.
Non-mutating CLI evidence: omitting `--approve` exits `3` before inventory or worker launch; a missing exact package with approval exits `4` before worker launch. Real package removal, reboot interaction, all-user/staged package handling, and negative-control validation require a resettable disposable Windows VM and are not claimed here.
`windows-apps remove --scan-leftovers` performs a read-only scan of the removed package install locations after every approved package completes. The scan is journaled only as output context, remains cancellable/read-only, and never automatically deletes post-removal leftovers because there is no interactive post-scan review yet.
`windows-apps plan-remove --package-full-name <exact> [...]` is the read-only batch review companion to removal. It emits exact package identity hashes and explicitly states that provisioning is unchanged; duplicates, missing/ambiguous identities, frameworks, resource/system packages, and Windows-marked non-removable packages fail before elevation. Local negative evidence: the current `1527c705-839a-4832-9118-54d4Bd6a0c89...` package exited `4` because Windows marks it non-removable.
Fixed a latent PowerShell path corruption in the typed package-removal adapter: the executable path is now literally `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`. A repository control-byte guard (`scripts/check_source_control_chars.py`) now runs in CI before format/clippy/tests; local result: `source control bytes ok`.
`windows-apps plan-reset --package-full-name <exact> [...]` now provides read-only reset review before any data-loss mutation exists. It binds exact current-user package identity hashes, states that reset deletes only current-user app data while leaving the package and provisioning installed, checks `Reset-AppxPackage` availability through a fixed PowerShell command, and conservatively rejects protected/non-removable packages. Local negative evidence: the current `1527c705-839a-4832-9118-54d4Bd6a0c89...` package exited `4` before reset planning because Windows marks it non-removable. Actual reset execution and destructive reset-versus-removal validation remain unimplemented/pending disposable VM evidence.
