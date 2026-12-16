# Installer lifecycle validation

`msi_lifecycle_test.ps1` is a guarded disposable-VM harness for real MSI
install, upgrade, repair, uninstall, payload-layout, registration, retention,
and orphan-process evidence. It is not run by CI because CI must not install or
remove the product.

Use it only inside a resettable/disposable Windows VM with synthetic data:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File validation/installer/msi_lifecycle_test.ps1 `
  -OlderMsi C:\lab\wcleaner-0.2.0.msi -OlderVersion 0.2.0 `
  -NewerMsi C:\lab\wcleaner-0.2.1.msi -NewerVersion 0.2.1 `
  -ReportPath C:\lab\msi-lifecycle-report.json `
  -ConfirmDisposableVM
```

The harness refuses to run when WCleaner is already registered, the install or
Start Menu directory already exists, the installer registry marker exists, any
`ProgramData\WCleaner` or user-settings state exists, current-user WCleaner
shell verbs already exist, a product process is running, or a prior sentinel
exists. It creates one synthetic `BackupVault` retention sentinel, one valid
non-default synthetic `settings.json`, and one product-generated HKCU
registry-hive backup; registers the real per-user Explorer shell integration;
verifies settings and backup artifacts survive upgrade, repair, and uninstall
by exact content or manifest/payload hash; verifies settings round-trip through
the installed CLI after install, upgrade, and repair; verifies shell verbs stay
present and matched to the installed CLI across upgrade/repair and are absent
after direct uninstall; verifies the Start Menu shortcut target and working
directory while installed; records MSI logs under the report directory;
attempts cleanup uninstall after failures; removes only the exact synthetic
artifacts and shell registrations it created after evidence capture; and writes
a schema-three JSON report. Report paths inside install, machine-data, or
user-settings directories are rejected before any report directory is created.
`-PlanOnly` validates inputs and writes the planned evidence shape without
install, repair, uninstall, registry, or product-data mutation.

Repair intentionally uses `msiexec /fams`: reinstall all files, rewrite
machine-registry entries, and overwrite shortcuts. This is heavier than a
minimal repair because it exercises the complete serviceable ownership surface;
it also requires the source MSI to remain at the original path.

The harness intentionally does not weaken signer, architecture, hash, or
journal checks. Its shell evidence is for the current uninstalling user's HKCU
registration; it does not prove removal of opt-in verbs from every other user
profile. Wrong-signer, tampered-package, interrupted-update, reboot,
multi-profile shell cleanup, production-certificate, architecture-specific, and
legacy-platform evidence still need separate resettable-lab validation.
