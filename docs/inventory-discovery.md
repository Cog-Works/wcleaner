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

## Current qualification evidence

On Windows Server 2022 x64, the CLI inventory smoke test returned 112 total exported records, including 107 MSI records. Export is local JSON and contains no telemetry upload. Fixture equality and repair-negative validation still require the disposable installer lab from WC-04.
