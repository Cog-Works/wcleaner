# Windows Setup preview

The **Windows standalone Setup preview** workflow
(`.github/workflows/windows-setup-preview.yml`) builds the current standalone
Setup: an offline x64 **Inno Setup 6.7.3** EXE using the native **Modern Dark**
style and the checked-in Sweep icon. It does not embed the MSI in a WiX Burn
bundle; the earlier Burn-based description was superseded by the Inno preview.

The workflow uses the same versioned Cargo workspace, static CRT, and validated
payload as the MSI build. PR builds verify packaging only and upload a
`pr-preview` artifact; a manual dispatch on protected `main` or a `v*` tag
produces `WCleaner-Inno-Dark-<tag>-Setup-x64-UNSIGNED`. It never installs the
Setup on CI, signs it, creates a GitHub Release, or submits to the Store.

The artifact is an **unsigned lab build**, not a regular release. Do not
distribute the unsigned artifact. `BUILD.json` records the source SHA, version,
reviewed compiler/payload hashes, and final EXE hash.

Production needs an approved public-trust Authenticode provider, secure key
access from an isolated runner, and RFC 3161 timestamping. Sign and verify each
payload PE, the Inno uninstaller, and the outer Setup, then qualify signed clean
install, upgrade, repair and uninstall on disposable supported Windows VMs (no
real cleanup). Microsoft Store MSIX signing cannot sign the standalone EXE.

See [standalone Inno preview](standalone-inno-preview.md) for the MSI-migration
rules, high-contrast behavior, and the disposable-VM acceptance checklist.
