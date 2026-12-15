# Selective restore guide

Use selective restore when a cleanup removed files that should be returned, but you do not want to restore unrelated entries from the same backup.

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

Use the lower-level file restore command when you intentionally want paths from one verified file backup rather than the operation remainder:

```powershell
wcleaner-cli backup restore-file --backup-id <BACKUP_ID> --select <VAULT_RELATIVE_PATH>
```

Repeat with additional `--select` values or additional commands only after checking the first result. Existing files are not replaced. If a restore reports a conflict, stop and choose a narrower path or manually preserve the current file before retrying.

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
- Check operation history and the exact failure message.
- Do not delete corrupt backups; they are evidence and are retained rather than silently discarded.
- Do not run repeated restores after changing the target manually unless you understand which state should win.

Current limitation: restoration through the CLI runs in the invoking security context. Elevated ownership or ACL restoration is not yet fully routed through the production elevated-worker flow.
