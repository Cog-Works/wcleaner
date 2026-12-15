# Backup verification and retention guide

Use backup verification before restoring or purging anything. Verification is read-only: it checks backup manifests, hashes, and catalog consistency without changing application files, registry data, or the backup vault.

## Inspect available backups

```powershell
wcleaner-cli backup list-files
wcleaner-cli backup list-registry
```

Check the backup identity, operation ID, source path, entry count, and creation time before selecting one. Do not choose a backup only because it is newest.

## Verify before use

```powershell
wcleaner-cli backup verify-file --backup-id <BACKUP_ID>
wcleaner-cli backup verify-registry --backup-id <BACKUP_ID>
```

A backup reported missing, corrupt, or invalid must not be restored. Do not delete it manually: corrupt backups are evidence and may still be needed to understand an interrupted operation.

## Understand retention protection

Backups referenced by unfinished recovery operations or unresolved rollback recovery evidence are protected from manual and age-based purge. If you use a non-default history database, pass the same `--database` path to purge commands so active recovery records can be found. An unreadable database fails closed rather than allowing protected backups to be purged by mistake. Use `wcleaner-cli backup recovery-help` for a read-only list of unfinished operations, protected backup IDs, and the safest next recovery commands.

Age-based retention is explicit:

```powershell
wcleaner-cli backup purge-older-than --days <DAYS> --confirm
```

Omitting `--confirm` fails before vault mutation. Purging removes recovery ability for the selected backups and should be treated as destructive. `wcleaner-cli backup storage-info` reports the effective vault source, catalog counts, corrupt backup counts, vault bytes, and the current read-only retention policy surface before you choose a purge command.

## Current limits

- Vendor uninstaller changes are not reversible through these backups.
- The desktop Backup Manager can restore verified item backups or an operation remainder with two-click confirmation, but desktop purge, retention, and editable storage-settings controls are not implemented yet.
- Restore currently runs in the invoking security context; elevated ACL and ownership restoration still require the production elevated-worker path.
