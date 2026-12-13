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

## Restore a selected path

```powershell
wcleaner-cli backup restore-file --backup-id <BACKUP_ID> --select <VAULT_RELATIVE_PATH>
```

Repeat with additional `--select` values or additional commands only after checking the first result. Existing files are not replaced. If a restore reports a conflict, stop and choose a narrower path or manually preserve the current file before retrying.

## Registry rollback caution

Registry rollback is operation-scoped and can affect application or system state. Prefer backups created for selective registry-value rollback when available. Verify the registry backup first:

```powershell
wcleaner-cli backup verify-registry --backup-id <BACKUP_ID>
```

Then use:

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
