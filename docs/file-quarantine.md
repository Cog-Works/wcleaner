# File quarantine and recovery vault

Implementation anchor: `crates/backup`

The vault currently supports recoverable file and directory quarantine for approved targets. All repository tests use disposable temporary fixtures; destructive operations are not wired to broad machine scans or the CLI.

## Current guarantees

- Backup IDs are restricted to lowercase alphanumeric, hyphen, and underscore characters before vault paths are formed; traversal and malformed IDs are rejected before vault access.

- Sources are copied into a collision-resistant staging directory, hashed with SHA-256, verified, committed with a format-versioned manifest, and only then removed from the source location. Stale or unpredictable pre-existing staging content is never recursively deleted to make room; a retry allocates a fresh sibling and preserves the interrupted/partial evidence for explicit review. Incomplete or corrupt copy-backup roots likewise fail closed rather than being implicitly deleted.
- Verification failure or copy failure blocks source deletion.
- Restores verify every backup hash before writing and refuse to replace an existing destination.
- Root links and links inside directory trees are rejected rather than followed. Any reparse point (symlink, junction, mount point) counts as a link, both before copying and in the Recycle Bin fallback.
- Immediately before deleting the source, its live contents are compared with the verified manifest (type, entry set, sizes, SHA-256). A source that changed after staging, including a newer file found on retry after an interrupted operation, is left in place with `source changed since backup`; the existing verified backup is not overwritten.
- Backups and restores never go through a link in any folder of the path. A restore creates each file new, checks that Windows opened it at the approved path, and keeps it open while its contents, attributes, timestamps and permissions are written, so a folder swapped for a junction midway cannot redirect it. Removing the source deletes the exact file that was compared with the backup.
- A machine vault that an account without admin rights prepared beforehand is moved aside as `BackupVault.untrusted-<random>` and never used. Nothing in it is deleted.
- Vault/source overlap is rejected before copying.
- Backup manifests validate relative paths so manifest data cannot traverse outside the backup root.
- Backup free-space preflight uses the measured source bytes and stops before copying or source mutation when space is insufficient.
- Repeating quarantine after the source was already removed returns the existing backup identity for the same operation/item key.
- Unicode file names and nested directories round-trip in tests, including paths longer than `MAX_PATH`. Direct Win32 calls in the backup and security-descriptor adapters use `win32_path_wide`, which adds the `\\?\` (or `\\?\UNC\`) prefix to absolute paths instead of truncating at `MAX_PATH` or lossily converting unpaired UTF-16 surrogates.
- The engine exposes a `QuarantineExecutor` for approved file/directory targets, but no broad product workflow invokes it yet. It uses the same vault-first, Recycle-Bin-fallback path as the worker.

The elevated worker wires typed quarantine and restore operations to a fixed vault at `C:\ProgramData\WCleaner\BackupVault` when it runs with admin rights, and to `%LOCALAPPDATA%\WCleaner\BackupVault` when it doesn't. Before use, the vault DACL is replaced with inheritable full control for SYSTEM and Administrators only; operations fail before backup mutation if protection cannot be applied. Restore operations verify the manifest hash and require the backup operation ID to match the approved operation before restoration.

Owner, primary group, and DACL security descriptors are captured as SDDL for the source root and each backed-up entry. Restore reapplies them after content hashes verify, deepest paths first. Synthetic Windows fixtures round-trip this metadata through quarantine. Inherited/auto-inherited control bits can normalize when reapplied; the effective owner/group/DACL entries are the fidelity target.

Created/accessed/modified timestamps are captured in manifests as Unix seconds plus nanoseconds for the root and every backed-up entry, then restored deepest-first after content hashes verify. Accessed/modified times use `std::fs::set_times`; creation time uses a narrow `SetFileTime` handle on Windows. Synthetic fixture evidence round-trips file modified and creation timestamps within 1 ms. Alternate data streams are detected with `FindFirstStreamW`/`FindNextStreamW` before copying; any non-default stream fails quarantine before source mutation rather than silently producing an incomplete backup. Files with more than one hard link are detected through `GetFileInformationByHandle` and likewise fail before source mutation because copying cannot preserve link identity. Synthetic fixture evidence confirms primary files and hard-link siblings survive unchanged. Locked-file behavior is fail-closed: a synthetic Windows file held open with no sharing fails quarantine before source mutation and retains its original bytes.

## Recycle Bin fallback

`remove_recoverably` always tries the verified vault first. Only when the vault refuses with unsupported metadata (alternate data streams, more than one hard link) and has not touched the source does it hand the item to `RecycleBinIo`. The Windows adapter, `WindowsRecycleBinIo`, moves the item in place with `SHFileOperationW` (`FO_DELETE`, `FOF_ALLOWUNDO | FOF_NO_UI | FOF_WANTNUKEWARNING`), which keeps alternate streams and leaves other hard links intact. The shell can destroy items instead of recycling them, so before calling it the adapter refuses, leaving the item in place:

- network/device paths and paths at or above `MAX_PATH` (the shell API cannot address them);
- volumes that are not fixed local drives, or where `SHQueryRecycleBinW` fails;
- the `NoRecycleFiles` Explorer policy (machine or user), and volumes whose per-user `BitBucket\Volume\{GUID}` policy is missing, has `NukeOnDelete` set, or whose remaining `MaxCapacity` (after current contents) the item does not fit, so recycling never evicts older items;
- reparse points anywhere in the tree, and any item that cannot be opened for `DELETE` with full sharing (locked by another process).

After the shell returns, the adapter requires a new `$I` record in the current user's `$Recycle.Bin\<SID>` whose original path matches and whose `$R` payload exists. `remove_recoverably` additionally requires the source to be gone and, for files, the recorded size to match. The receipt (`original_path`, `recycled_path`, `info_path`, `size_bytes`) and the vault refusal reason are returned as `recycle_bin` in worker and engine output in place of `file_backup_id`. For a hard-linked file only the approved link is recycled; the other links keep the data.

DeleteApprovedTargets uses the same verified quarantine path for approved file and directory targets and stops later targets after the first mutation failure. Integration tests use disposable synthetic files and vaults.

## Explicit gaps before WC-17 can close

- The Recycle Bin fallback, long-path ACL round-trip, junction rejection, and changed-source retry have Windows end-to-end tests (`crates/backup/tests/file_quarantine.rs`, `apps/elevated-worker/tests/file_quarantine.rs`) that still need a native Windows run. The real shell move test is `#[ignore]` and must run on a resettable VM.
- Recycle Bin receipts are reported, not catalogued; Backup Manager cannot list or restore Recycle Bin items, and items too long, too large, or on non-fixed volumes are left in place rather than recycled.
- Alternate streams and hard links are still not preserved inside the vault.
- Cross-volume behavior needs disposable-volume fixture evidence.
- Restore currently leaves the backup in the vault for Backup Manager retention/manual purge; selective rollback semantics are WC-18 work.
