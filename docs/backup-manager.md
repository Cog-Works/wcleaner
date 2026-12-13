# Backup Manager foundation

Implemented:

- File and registry backup catalogs enumerate verified manifests separately from corrupt backup IDs. Catalog entries are sorted deterministically.
- File backups support selective restore by vault-relative path. A subset can be restored first and disjoint remainder later; unknown selections fail before any restore output is created.
- Existing root directories are accepted only for explicit selective directory restores. Existing files still conflict and are never replaced.
- Manual purge is typed by validated backup ID and requires explicit CLI confirmation.
- CLI surface: `backup list-files`, `backup list-registry`, `backup restore-file`, `backup restore-registry`, `backup purge-file`, and `backup purge-registry`.
- Registry restoration continues to verify snapshot hash, machine identity, and typed values before mutation.

Explicit gaps:

- No zgx Backup Manager screen, retention policy, storage settings UI, or operation-journal linking exists yet.
- Registry backups restore whole keys only; selective registry value rollback is not implemented.
- Vendor uninstaller changes remain separate and are not represented as reversible backup entries.
- CLI restore runs in the invoking security context. Production rollback should route through the authenticated elevated worker when elevated ownership or ACL restoration is required.
- Active recovery-set protection, expiry behavior, shell Recycle Bin integration, alternate streams, timestamps, and offline recovery media guidance remain incomplete.

A read-only zgx Backup Manager catalog page now lists file and registry backups, corrupt backup IDs, operation IDs, source paths, entry counts, and registry snapshot hashes. Restore/purge actions remain unavailable in the GUI pending confirmation and recovery workflow wiring.

CLI verification commands now expose the same hash/manifest validation used before restore: `backup verify-file` and `backup verify-registry`. They are read-only and fail closed for missing/corrupt/invalid backups.

`backup purge-older-than --days N --confirm` now implements explicit age-based retention for file and registry backup catalogs. Corrupt backup IDs are retained and reported rather than guessed or silently discarded. Omitting `--confirm` was locally verified to fail before vault access or mutation. GUI retention controls remain absent.

Registry backup manifests now distinguish full-key format records from selective value records. Selective rollback restores only approved values and preserves sibling values/subkeys; full-key rollback remains intentionally broad and operation-scoped. Retry creation no longer overwrites an existing verified registry or file backup with partial post-crash state.
