# Autoruns

Registry startup identity includes the 32-bit/64-bit registry view in the stable ID and exposes it as structured metadata, preventing machine-wide x64/x86 Run/RunOnce entries with identical names from colliding. Inventory also covers startup folders, services, and scheduled tasks read-only. Local Windows Server 2022 x64 evidence: 381 entries, zero duplicate stable IDs.

The CLI now has narrow typed registry `Run`/`RunOnce` workflows:

- `autoruns set-enabled --id ... (--enable|--disable) --approve [--database PATH]` re-resolves exact startup identity and current binary state, backs up only the approved `StartupApproved` value, preserves unknown trailing state bytes, writes only the enable/disable state byte, and treats the desired state as a no-op.
- `autoruns remove --id ... --approve [--database PATH]` re-resolves exact startup identity including the approved enabled state. Registry entries back up only the approved Run value and only the approved StartupApproved state value before mutation, then remove those two values. Startup-folder entries verify that the exact approved file is still a direct child of the approved startup folder, quarantine it into the backup vault with ownership metadata, then remove that single file. Sibling startup entries, files, and registry values are outside the approved backup/mutation scope.
- `autoruns add --name ... --command ... [--machine] [--x86] [--run-once] --approve [--database PATH]` validates the exact Run/RunOnce target before touching the registry, refuses existing or racing values, backs up the approved value's prior absence when the containing key exists, then writes one string value. Rollback deletes that added value without disturbing siblings.
- Services and scheduled tasks are rejected rather than guessed. Service/task mutation and startup-folder addition remain unimplemented.

Selective registry-value rollback writes original state/value data when present or deletes the value when it was absent, preserving sibling values and subkeys. If the entire containing leaf was absent, exact leaf-absence restoration remains a documented gap. Real startup mutation, reboot effect validation, negative-control preservation, and crash-resume restoration were not run on this developer machine and still require disposable VM fixtures.

Local evidence on Windows Server 2022 x64: approval is mandatory for every mutation command, missing startup IDs exit nonzero before creating operations, and worker integration tests prove missing exact registry/startup-folder identities fail before mutation and non-Run-key additions fail before mutation. Successful add/enable/disable/remove round-trips still require disposable VM fixtures.

Startup removal backup preflight now checks exact value existence separately in both Run/RunOnce and StartupApproved keys. An absent StartupApproved value is treated as nothing-to-back-up instead of failing selective backup creation before mutation. Real mutation and restore round-trips still require disposable registry fixtures.
