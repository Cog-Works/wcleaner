# Backup Manager foundation

Implemented:

- File and registry backup catalogs enumerate verified manifests separately from corrupt backup IDs. Catalog entries are sorted deterministically.
- File backups support selective restore by vault-relative path. A subset can be restored first and disjoint remainder later; unknown selections fail before any restore output is created. `backup restore-file --preview` verifies the backup and reports destination, selected entry/file/byte counts, and all current conflicts without copying or changing either side.
- Existing root directories are accepted only for explicit selective directory restores. Existing root files and nested target files/links conflict before any selected payload is copied, are never replaced, and all detected file conflicts are returned together through the CLI's structured target/error output rather than stopping at the first conflict.
- Manual purge is typed by validated backup ID and requires explicit CLI confirmation.
- CLI surface: `backup list-files`, `backup list-registry`, `backup list-hives`, `backup create-hives`, `backup storage-info`, `backup operation-details`, `backup recovery-help`, `backup verify-file`, `backup verify-registry`, `backup verify-hives`, `backup rehearse-hives`, `backup restore-file`, `backup restore-registry`, `backup purge-file`, `backup purge-registry`, `backup purge-hives`, and `backup purge-older-than`.
- Registry restoration continues to verify snapshot hash, machine identity, and typed values before mutation.

Explicit gaps:

- No zgx Backup Manager restore/purge actions, retention policy controls, storage settings UI, or typed per-operation vault binding exists yet.
- Full-key registry restoration remains broad by design. Selective registry-value backups restore only approved values and preserve siblings; values absent when backed up are removed if they reappear before restore. The absence-restore behavior is covered by adapter-level tests, while live registry round-trip evidence remains disposable-VM validation.
- Vendor uninstaller changes remain separate and are not represented as reversible backup entries.
- CLI restore runs in the invoking security context. Production rollback should route through the authenticated elevated worker when elevated ownership or ACL restoration is required.
- Recycle Bin fallback items (see [file-quarantine.md](file-quarantine.md)) are reported by receipt only and are not listed, verified, or restored here. Alternate streams are not preserved inside the vault. Offline recovery media guidance remains incomplete.

A read-only zgx Backup Manager catalog page now lists file and registry backups, corrupt backup IDs, operation IDs, source paths, entry counts, registry snapshot hashes, and per-backup verification status computed in the existing background inventory load. Restore/purge actions remain unavailable in the GUI pending confirmation and recovery workflow wiring.

CLI verification commands now expose the same hash/manifest validation used before restore: `backup verify-file` and `backup verify-registry`. They are read-only and fail closed for missing/corrupt/invalid backups.

`backup purge-older-than --days N --confirm` now implements explicit age-based retention for file and registry backup catalogs. Corrupt backup IDs are retained and reported rather than guessed or silently discarded. Omitting `--confirm` was locally verified to fail before vault access or mutation. GUI retention controls remain absent.

Registry backup manifests now distinguish full-key format records from selective value records. Selective rollback restores only approved values, preserves sibling values/subkeys, and removes approved values that were absent at backup time; full-key rollback remains intentionally broad and operation-scoped. Retry creation no longer overwrites an existing verified registry or file backup with partial post-crash state. Registry backup creation preflights the serialized snapshot plus manifest bytes before staging so a low-space denial stops before registry mutation.

Purge commands now accept `--database` (default `%LOCALAPPDATA%\WCleaner\history.db`, with local-file fallback when `LOCALAPPDATA` is unavailable) and scan unfinished operation records for nested backup-ID fields. Age-based purge skips those active recovery backups and reports them as retained; manual purge of one active backup fails before vault mutation. Missing database files mean no known active operations, so operators restoring from a non-default database must pass the correct `--database`; an existing but unreadable/corrupt database fails closed. Unit evidence covers nested payload discovery and shows completing the operation releases the protection.

`backup operation-details` is a read-only Backup Manager/history join: it resolves one exact operation ID through `ReadOnlyStore`, redacts target details unless `--include-targets` is explicit, attaches verified file/registry backup manifests for that operation, and explicitly marks vendor uninstaller changes as not reversible. Missing/corrupt history fails before vault mutation; Windows Server 2022 x64 negative evidence for a missing database exited 4 with structured `target_invalid`.

`backup recovery-help` is read-only recovery guidance. It never creates or migrates the history database, lists unfinished operation IDs/states plus active recovery backup IDs when a valid database exists, and points operators to read-only `recover plan` before approved resume. Windows Server 2022 x64 evidence with a missing database path exited 0 with empty unfinished/active sets and did not create the file. Active-backup discovery now uses `ReadOnlyStore` for purge protection as well, so inspecting recovery state cannot accidentally create the database.

 Vault paths must be absolute non-root leaf paths without `..`, quotes, or control characters; CLI negative evidence for `--vault relative-vault` exited 4 with structured `target_invalid` before vault access.

Restore preview evidence is adapter-level synthetic validation: selecting two restored files with one newer conflict reported exactly that conflict, preserved both current files, counted both selected files/bytes, and copied nothing.

`backup restore-registry --select-value <name>` narrows a full-key backup restore to reviewed values only: values present at backup time are restored, values absent at backup time are deleted if they reappeared, and sibling values outside the selection are untouched.
