# Desktop install discovery

Implementation: `crates/windows`

Desktop inventory combines the Windows uninstall registry and Windows Installer product enumeration. Discovery is read-only and must never invoke an installer, uninstaller, repair, or maintenance operation.

## Sources

- Both 64-bit and 32-bit views of `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall`.
- Both 64-bit and 32-bit views of `HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall`.
- `MsiEnumProductsExW` machine context.
- `MsiEnumProductsExW` managed and unmanaged user contexts, preferring all-user enumeration and falling back to the current user when unavailable.
- `MsiGetProductInfoExW` for product name, version, publisher, install location, and cached-package (`LocalPackage`) evidence.

## Identity and merge rules

- MSI product identity is the uppercase product GUID plus account scope and owner SID where applicable.
- Non-MSI registry identity includes the registry path, display name, and registry view.
- Registry and MSI records for the same product and owner merge into one inventory row; complementary metadata is preserved rather than discarded.
- `registry_view` is the architecture evidence captured for registry-backed entries (`X64` or `X86`). MSI-only records leave that evidence absent rather than guessing a product architecture that `MsiEnumProductsExW`/`MsiGetProductInfoExW` do not expose.
- `size_bytes` comes from the uninstall registry `EstimatedSize` value. MSI-only records leave size absent rather than inventing a value that `MsiEnumProductsExW`/`MsiGetProductInfoExW` do not expose. Hidden/system-component visibility is likewise registry evidence; MSI-only records default to visible and non-system unless a merged registry record carries those flags.
- The x64 and x86 HKLM uninstall branches are separate architecture-specific registry branches and never merge with each other merely because their logical key suffixes or display metadata match. Shared MSI product identity is stronger evidence and may merge those registrations; the same HKCU registration observed through both views is duplicate evidence and may merge.
- Side-by-side versions remain separate.
- The same product in different user SIDs remains separate.
- Hidden/system-component flags are preserved and never used as deletion evidence by themselves.

## Deterministic discovery fixtures

For hermetic end-to-end tests, `inventory list`, `inventory export`, and `inventory maintenance` accept a hidden `--inventory-fixture <path>` option. The schema-one JSON document contains pre-merge `source_records` tagged as `uninstall_registry` or `msi_product`; MSI records may carry optional `local_package` cached-installer evidence. It is test data, not a production inventory-import format. The loader bounds the input, validates source-specific shape, converts records through the same conversion and merge pipeline used by live discovery, and produces deterministic sorted entries. Fixture mode performs no host registry or Windows Installer enumeration and never executes registered uninstall, repair, or maintenance command strings. Maintenance output uses fixture contexts and cached-package paths; registry maintenance values absent from the schema remain unknown rather than probing same-named host keys.

`apps/cli/tests/desktop_inventory.rs` materializes the WC-04 synthetic lab in a temporary directory and drives the real CLI against that fixture. Coverage includes machine-scope registry/MSI duplicate merging with complementary metadata, product-identical cross-view HKLM duplicate merging, duplicate cross-view HKCU registration merging, distinct x86/x64 HKLM registrations without shared product identity, separate per-user installs of one MSI product, side-by-side versions, hidden/system-component capture and filtering, export count/content, fixture immutability, maintenance-command non-execution, cached-installer presence/absence evidence, unregistered product refusal, exact separation of side-by-side MSI product versions, multi-context ambiguity, and rejection of an unsupported schema before host inventory is read.

## Program details metadata

`inventory details` also returns read-only maintenance metadata from the exact registered uninstall key: display icon, install date/source, publisher help/about/update links, modify path, comments/contact/readme values, `NoModify`/`NoRepair`/`NoRemove`/`WindowsInstaller` flags, registry readability, install-location existence, and reparse-point state. These fields are evidence for enabling or disabling future maintenance actions; they are never executed or trusted as ownership proof.

## Current qualification evidence

On Windows Server 2022 x64, the CLI inventory smoke test returned 112 total exported records, including 107 MSI records. Export is local JSON and contains no telemetry upload. Live Git for Windows detail output on the same platform reported an existing non-redirected install location, a readable exact registry key, publisher help/about links, `NoModify=true`, and no execution of maintenance actions. The deterministic CLI fixture tests cover source-record conversion, merge/separation behavior, architecture-view preservation, filtering, export, and rejection paths without host mutation. They do not prove live Windows Installer behavior: fixture equality against real MSI registrations and repair-negative validation still require the disposable installer lab from WC-04 on a resettable Windows VM.


Install-listing removal (`inventory remove-list-entry --stable-id <id> --approve`) is a typed privileged maintenance operation distinct from uninstall: the worker revalidates the exact install-entry identity hash and current registry key before mutation, refuses system components, backs up the full uninstall registry key into the protected vault, and only then deletes the key. Program files are never touched and the vendor uninstaller never runs; the journaled output states `does_not_uninstall: true` explicitly. Recovery uses the existing verified registry backup restore. Negative CLI evidence on Windows Server 2022 x64: missing `--approve` exits 3 and an unknown stable ID exits 4 before worker launch. Adapter tests cover identity-change, disappearance, and system-component refusal. Real third-party registry mutation round-trips remain disposable-VM evidence.


Install-listing rename (`inventory rename --stable-id <id> --new-name <name> --approve`) edits only the registry `DisplayName` value: the worker revalidates the exact install-entry identity hash and current registry key, refuses system components, captures the original `DisplayName`, writes a selective registry-value backup into the protected vault, applies the new value, and re-reads it for verification. No-op renames complete without backup or mutation. Output states `does_not_uninstall: true`; reversal uses the existing selective registry restore, which restores the original value or deletes a value that was absent at backup time. Negative CLI evidence on Windows Server 2022 x64: missing `--approve` exits 3, an empty new name exits 4, and an unknown stable ID exits 4, all before worker launch. Real registry mutation round-trips require disposable VM fixtures.


`inventory maintenance --stable-id <id>` is a read-only Windows Installer maintenance inspection. It resolves the entry's canonical product code through machine, managed-user, and unmanaged-user MSI enumeration without executing `msiexec`, reports each matching install context and cached `LocalPackage` existence evidence, and classifies change/repair/standard-removal/forced-removal support with explicit reasons. Repair and forced MSI removal are reported as supported only when exactly one install context is resolved; an unregistered product is unsupported, multiple contexts are ambiguous rather than guessed, missing cached-package evidence carries original-media/forced-scan recovery guidance, and a repair/modify `/i` registration is not misreported as a removal command. Windows Server 2022 x64 live evidence: the installed Cloudbase-Init product resolved exactly one machine context with cached package `C:\Windows\Installer\4f5e9.msi` present; its `/I` registration was correctly classified as repair/modify rather than removal, while the explicit repair path remained available. This inspection never mutates installer state, and hiding a listing is never represented as removal.

Program change/repair actions resolve vendor maintenance commands read-only and only spawn them after explicit `--launch` consent. `inventory change --stable-id <id>` requires a registry `ModifyPath`, honors vendor `NoModify`, and validates the command with the same interpreter/absolute-executable policy as uninstall automation. `inventory repair --stable-id <id>` supports Windows Installer packages only, honors `NoRepair`, and builds a fixed `msiexec.exe /f {ProductCode}` repair invocation. Both run unelevated: the vendor program controls its own elevation and maintenance flow, and WCleaner never parses maintenance output as instructions. Windows Server 2022 x64 evidence without launch: Cloudbase-Init change resolved `MsiExec.exe` with exit 0 and nothing spawned, repair resolved `msiexec.exe /f {ED85F19F-…}` with exit 0 and nothing spawned, Git repair was refused as vendor-`NoRepair` with exit 4, and unknown stable IDs exit 4. Actual launched maintenance flows require disposable VM validation.
