# Desktop install discovery

Implementation: `crates/windows`

Desktop inventory combines the Windows uninstall registry and Windows Installer product enumeration. Discovery is read-only and must never invoke an installer, uninstaller, repair, or maintenance operation.

## Sources

- Both 64-bit and 32-bit views of `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall`.
- Both 64-bit and 32-bit views of `HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall`.
- `MsiEnumProductsExW` machine context.
- `MsiEnumProductsExW` managed and unmanaged user contexts, preferring all-user enumeration and falling back to the current user when unavailable.
- `MsiGetProductInfoExW` for product name, version, publisher, and install location.

## Identity and merge rules

- MSI product identity is the uppercase product GUID plus account scope and owner SID where applicable.
- Non-MSI registry identity includes the registry path, display name, and registry view.
- Registry and MSI records for the same product and owner merge into one inventory row; complementary metadata is preserved rather than discarded.
- Side-by-side versions remain separate.
- The same product in different user SIDs remains separate.
- Hidden/system-component flags are preserved and never used as deletion evidence by themselves.

## Program details metadata

`inventory details` also returns read-only maintenance metadata from the exact registered uninstall key: display icon, install date/source, publisher help/about/update links, modify path, comments/contact/readme values, `NoModify`/`NoRepair`/`NoRemove`/`WindowsInstaller` flags, registry readability, install-location existence, and reparse-point state. These fields are evidence for enabling or disabling future maintenance actions; they are never executed or trusted as ownership proof.

## Current qualification evidence

On Windows Server 2022 x64, the CLI inventory smoke test returned 112 total exported records, including 107 MSI records. Export is local JSON and contains no telemetry upload. Live Git for Windows detail output on the same platform reported an existing non-redirected install location, a readable exact registry key, publisher help/about links, `NoModify=true`, and no execution of maintenance actions. Fixture equality and repair-negative validation still require the disposable installer lab from WC-04.


Install-listing removal (`inventory remove-list-entry --stable-id <id> --approve`) is a typed privileged maintenance operation distinct from uninstall: the worker revalidates the exact install-entry identity hash and current registry key before mutation, refuses system components, backs up the full uninstall registry key into the protected vault, and only then deletes the key. Program files are never touched and the vendor uninstaller never runs; the journaled output states `does_not_uninstall: true` explicitly. Recovery uses the existing verified registry backup restore. Negative CLI evidence on Windows Server 2022 x64: missing `--approve` exits 3 and an unknown stable ID exits 4 before worker launch. Adapter tests cover identity-change, disappearance, and system-component refusal. Real registry mutation round-trips require disposable VM fixtures; rename editing of `DisplayName` is not yet implemented.


Install-listing rename (`inventory rename --stable-id <id> --new-name <name> --approve`) edits only the registry `DisplayName` value: the worker revalidates the exact install-entry identity hash and current registry key, refuses system components, captures the original `DisplayName`, writes a selective registry-value backup into the protected vault, applies the new value, and re-reads it for verification. No-op renames complete without backup or mutation. Output states `does_not_uninstall: true`; reversal uses the existing selective registry restore, which restores the original value or deletes a value that was absent at backup time. Negative CLI evidence on Windows Server 2022 x64: missing `--approve` exits 3, an empty new name exits 4, and an unknown stable ID exits 4, all before worker launch. Real registry mutation round-trips require disposable VM fixtures.


Program change/repair actions resolve vendor maintenance commands read-only and only spawn them after explicit `--launch` consent. `inventory change --stable-id <id>` requires a registry `ModifyPath`, honors vendor `NoModify`, and validates the command with the same interpreter/absolute-executable policy as uninstall automation. `inventory repair --stable-id <id>` supports Windows Installer packages only, honors `NoRepair`, and builds a fixed `msiexec.exe /f {ProductCode}` repair invocation. Both run unelevated: the vendor program controls its own elevation and maintenance flow, and WCleaner never parses maintenance output as instructions. Windows Server 2022 x64 evidence without launch: Cloudbase-Init change resolved `MsiExec.exe` with exit 0 and nothing spawned, repair resolved `msiexec.exe /f {ED85F19F-…}` with exit 0 and nothing spawned, Git repair was refused as vendor-`NoRepair` with exit 4, and unknown stable IDs exit 4. Actual launched maintenance flows require disposable VM validation.
