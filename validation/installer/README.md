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

The harness refuses to run when WCleaner is already registered or the install
directory already exists. It creates one synthetic `BackupVault` retention
sentinel, verifies it survives upgrade and uninstall, records MSI logs under
the report directory, attempts cleanup uninstall after failures, and writes a
schema-one JSON report. `-PlanOnly` validates inputs and writes the planned
evidence shape without install, repair, uninstall, registry, or product-data
mutation.

The harness intentionally does not weaken signer, architecture, hash, or
journal checks. Wrong-signer, tampered-package, interrupted-update, reboot,
shell-registration, and production-certificate evidence still need separate
resettable-lab validation.
