# Selective restore guide

Use selective restore when a cleanup removed files that should be returned, but you do not want to restore unrelated entries from the same backup.

## In Backup Manager

Search by exact backup ID, original path or operation ID. Check the original path, operation ID and **verified** state on the same row. **Restore item → Confirm item restore** selects the whole backup on that row. Do not choose **Restore operation** for one item; it processes the rest of the operation. If the backup has several files and you need one, use the CLI preview below. Check the restored bytes and make sure an unrelated item wasn't restored.

## Before restoring

1. Open a local shell in the repository or installed CLI environment.
2. List file backups:

   ```powershell
   wcleaner-cli backup list-files
   ```

3. Verify the intended backup before using it:

   ```powershell
   wcleaner-cli backup verify-file --backup-id <BACKUP_ID>
   ```

   Do not restore from a backup reported missing, corrupt, or invalid.

4. Identify the exact vault-relative paths you need. Restore the smallest useful subset first. A broad directory restore can conflict with files that now exist.

## Review operation-scoped rollback first

For leftovers removed by a journaled cleanup operation, prefer the operation-scoped Backup Manager review before using a low-level backup restore command:

```powershell
wcleaner-cli backup rollback-plan --operation-id <OPERATION_ID>
```

The plan is read-only. It separates recoverable file/registry leftover backups from vendor uninstaller or package changes, registry hive disaster-recovery snapshots, Recycle Bin receipts, and copy-only database backups. Repeat `--backup-id <BACKUP_ID>` or `--item-key <ITEM_KEY>` to review a subset. After reviewing the exact operation and conflicts, restore either the incomplete remainder or the reviewed subset:

```powershell
wcleaner-cli backup rollback --operation-id <OPERATION_ID> --confirm
wcleaner-cli backup rollback --operation-id <OPERATION_ID> --backup-id <BACKUP_ID> --confirm
```

Rollback is restart-safe and journals per-backup recovery evidence. It restores missing file entries and missing approved registry values without overwriting changed or vendor/user-recreated current state. Conflicted or unavailable backups remain explicit rather than being treated as successful. Restoring leftovers does not reinstall the program or undo a vendor uninstaller.

## Restore a selected file path directly

Pick the exact `relative_path` from the verified backup manifest, not the absolute path. Use a file, not a directory. A single-file backup may name its vault entry `content`; copy that label only if it is in the verified manifest. Add the same `--vault` used when the backup was made if you used a custom vault.

```powershell
$id = 'BACKUP_ID'
$entry = 'VAULT_RELATIVE_PATH'
wcleaner-cli backup verify-file --backup-id $id
wcleaner-cli backup restore-file --backup-id $id --select $entry --preview
```

Check `read_only: true`, `selected_file_count: 1`, the destination and byte count, `root_conflict: false`, and an empty `conflicts` list. Stop if any check fails. To restore, repeat the same command without `--preview`:

```powershell
wcleaner-cli backup restore-file --backup-id $id --select $entry
```

Do not omit `--select` unless you deliberately want the whole backup. If a current file conflicts, keep it and inspect the failure rather than retrying more broadly.

## Registry rollback caution

Registry rollback is operation-scoped and can affect application or system state. Prefer backups created for selective registry-value rollback when available. Verify the registry backup first:

```powershell
wcleaner-cli backup verify-registry --backup-id <BACKUP_ID>
```

The operation-scoped rollback command is the conservative default because it compares current values, preserves siblings, and reports conflicts. The direct command below is an explicit low-level full-key or reviewed-value restore and can be broader than the operation-scoped workflow:

```powershell
wcleaner-cli backup restore-registry --backup-id <BACKUP_ID>
```

Do not treat registry rollback as a reversal of the vendor uninstaller. Vendor uninstaller file, service, driver, and application-state changes are separate and may remain changed.

## If something fails

- Stop rather than retrying broadly.
- Check the exact error with **Operation history → Help** or `wcleaner-cli topics operation-history --full`.
- Do not delete corrupt backups; they are evidence and are retained rather than silently discarded.
- Do not run repeated restores after changing the target manually unless you understand which state should win.

Current limitation: restoration through the CLI runs in the invoking security context. Elevated ownership or ACL restoration is not yet fully routed through the production elevated-worker flow.
