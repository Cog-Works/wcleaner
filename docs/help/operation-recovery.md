# Operation history and recovery guide

Operation history is the first place to look after cancellation, failure, reboot, or an unclear result. Do not repeat a destructive command merely because its final state is uncertain.

## 1. Export the same history database

Use the database path used by the original command. The common explicit CLI path is `wcleaner-history.db`, but commands may use another `--database` value.

```powershell
wcleaner-cli history export --database wcleaner-history.db --output history.json
```

Add `--vault <BACKUP_VAULT>` when you need file/registry backup identifiers linked into the export. Add `--include-targets` only when target details are necessary; target JSON can contain sensitive local paths and should be treated as private diagnostic data.

## 2. Read state conservatively

Review operation ID, module, account scope, state, timestamps, item states, backup IDs, and reclaimed-byte summaries. A completed operation does not prove every optional post-action succeeded; inspect item states and the original machine-readable execution output when available.

Failure details may be present in the original command output even when the history export contains only item states. Save important command output before closing the shell. For a privacy-reviewed local support copy, first inspect the complete redacted preview:

```powershell
wcleaner-cli diagnostics export --database wcleaner-history.db --output diagnostics.json
```

The preview command does not write the file. After reviewing every line, repeat it with `--confirm-reviewed` to write the exact reviewed export locally. Do not share it until you are satisfied with the redaction.

## 3. Reconcile before resuming or rolling back

```powershell
wcleaner-cli recover reconcile --database wcleaner-history.db
wcleaner-cli backup recovery-help --database wcleaner-history.db
```

Reconciliation inspects interrupted or restart-pending operations. It does not mean the machine has returned to its pre-operation state. Backup recovery help is read-only and lists unfinished operations, protected recovery backup IDs, and the safest next commands.

For a completed or interrupted leftover cleanup, review rollback separately before deciding whether to resume cleanup or restore leftovers:

```powershell
wcleaner-cli backup rollback-plan --database wcleaner-history.db --operation-id <OPERATION_ID>
```

The rollback plan is read-only. It identifies pending, already-restored, conflicted, and unavailable backups and states that vendor uninstaller or package changes require separate reinstall/recovery. Do not use rollback and cleanup resume as substitutes for each other: resuming an approved cleanup can remove restored leftovers again.

Resume only the exact intended unfinished operation:

```powershell
wcleaner-cli recover resume --database wcleaner-history.db --operation-id <OPERATION_ID> --approve
```

Omitting `--approve` stops before execution. Do not resume multiple operations broadly or guess an ID from the newest timestamp alone.

## 4. Interruption rules

- Ctrl-C is cooperative and cannot always stop an in-flight vendor installer or kernel file operation.
- A cancelled operation is not a successful operation.
- A reboot-required or reboot-pending operation remains incomplete until its recovery path finishes.
- Backup existence does not mean vendor uninstaller behavior can be reversed.
- If output is ambiguous, preserve the database, backups, and console output as evidence before retrying anything.

## Current limits

The desktop history page is read-only and does not yet provide detail drill-down, item journal viewing, export actions, retention controls, or restore/purge linkage. CLI history export requires explicit database paths rather than automatically using the desktop default. Independent usability validation remains incomplete.
