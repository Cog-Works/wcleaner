# Autoruns

Registry startup identity now includes the 32-bit/64-bit registry view in the stable ID and exposes it as structured metadata. This prevents machine-wide x64 and x86 Run/RunOnce entries with identical names from colliding. Local Windows Server 2022 x64 inventory evidence: 381 entries, zero duplicate stable IDs.

The CLI now has a narrow typed `autoruns set-enabled` workflow for registry `Run`/`RunOnce` entries. The exact startup ID, name, command, source, registry view, and desired state are approved as one plan; the worker re-resolves the entry before mutation, refuses mismatches, backs up the existing `StartupApproved` leaf into the protected vault, revalidates the prior binary state after the backup, writes only the enable/disable state byte while preserving remaining bytes, and treats an already-desired state as a no-op. Unknown `StartupApproved` states remain enabled as before. Non-registry startup locations are rejected rather than guessed.

Local evidence on Windows Server 2022 x64: approval is mandatory, a missing startup ID exits nonzero before creating an operation, and the worker integration test proves a missing exact startup identity fails before mutation. Real startup mutation, reboot effect validation, negative-control preservation, and crash-resume restoration were not run on this developer machine and still require disposable VM fixtures.
