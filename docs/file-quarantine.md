# File quarantine and recovery vault

Implementation anchor: `crates/backup`

The vault currently supports recoverable file and directory quarantine for approved targets. All repository tests use disposable temporary fixtures; destructive operations are not wired to broad machine scans or the CLI.

## Current guarantees

- Backup IDs are restricted to lowercase alphanumeric, hyphen, and underscore characters before vault paths are formed; traversal and malformed IDs are rejected before vault access.

- Sources are copied into a staging area, hashed with SHA-256, verified, committed with a format-versioned manifest, and only then removed from the source location.
- Verification failure or copy failure blocks source deletion.
- Restores verify every backup hash before writing and refuse to replace an existing destination.
- Root links and links inside directory trees are rejected rather than followed.
- Vault/source overlap is rejected before copying.
- Backup manifests validate relative paths so manifest data cannot traverse outside the backup root.
- Backup free-space preflight uses the measured source bytes and stops before copying or source mutation when space is insufficient.
- Repeating quarantine after the source was already removed returns the existing backup identity for the same operation/item key.
- Unicode file names and nested directories round-trip in tests.
- The engine exposes a `QuarantineExecutor` for approved file/directory targets, but no broad product workflow invokes it yet.

The elevated worker wires typed quarantine and restore operations to a fixed vault at `C:\ProgramData\WCleaner\BackupVault`. Before use, the vault DACL is replaced with inheritable full control for SYSTEM and Administrators only; operations fail before backup mutation if protection cannot be applied. Restore operations verify the manifest hash and require the backup operation ID to match the approved operation before restoration.

Owner, primary group, and DACL security descriptors are captured as SDDL for the source root and each backed-up entry. Restore reapplies them after content hashes verify, deepest paths first. Synthetic Windows fixtures round-trip this metadata through quarantine. Inherited/auto-inherited control bits can normalize when reapplied; the effective owner/group/DACL entries are the fidelity target.

Created/accessed/modified timestamps are captured in manifests as Unix seconds plus nanoseconds for the root and every backed-up entry, then restored deepest-first after content hashes verify. Accessed/modified times use `std::fs::set_times`; creation time uses a narrow `SetFileTime` handle on Windows. Synthetic fixture evidence round-trips file modified and creation timestamps within 1 ms. Alternate data streams are detected with `FindFirstStreamW`/`FindNextStreamW` before copying; any non-default stream fails quarantine before source mutation rather than silently producing an incomplete backup. Files with more than one hard link are detected through `GetFileInformationByHandle` and likewise fail before source mutation because copying cannot preserve link identity. Synthetic fixture evidence confirms primary files and hard-link siblings survive unchanged. Alternate-stream/hard-link preservation, cross-volume behavior, and shell Recycle Bin deletion remain gaps. Locked-file behavior is fail-closed: a synthetic Windows file held open with no sharing fails quarantine before source mutation and retains its original bytes.

DeleteApprovedTargets uses the same verified quarantine path for approved file and directory targets and stops later targets after the first mutation failure. Integration tests use disposable synthetic files and vaults.

## Explicit gaps before WC-17 can close

- Alternate-stream/hard-link preservation and shell Recycle Bin deletion are not yet implemented; affected files currently fail quarantine before mutation instead.
- Cross-volume behavior needs disposable-volume fixture evidence.
- Restore currently leaves the backup in the vault for Backup Manager retention/manual purge; selective rollback semantics are WC-18 work.
