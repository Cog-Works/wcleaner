# Operation history and recovery guide

Operation history is the first place to look after cancellation, failure, reboot, or an unclear result. Do not repeat a destructive command merely because its final state is uncertain.

## 1. Locate the failed operation

Open **Operation history** and search by exact operation ID, module or state. Match the time and scope; a short item preview is not proof every item succeeded.

```powershell
wcleaner-cli history list
$op = 'OPERATION_ID'
wcleaner-cli history details --operation-id $op
wcleaner-cli backup operation-details --operation-id $op
```

If the original command used a custom journal or vault, reuse its exact `--database` or `--vault` where accepted. The default journal is `%LOCALAPPDATA%\WCleaner\history.db`. `--include-targets` can reveal paths or other unredacted evidence: inspect locally and never send raw history.

## 2. Find the recorded failure cause without saving anything

Open **Settings → Support diagnostics → Prepare diagnostic export**. Find the matching operation ID and its `operation-item-failed` entry. Its `message` gives a bounded cause when the operation recorded one, with a short item reference. Choose **Discard** after reading. No export is needed to troubleshoot.

```powershell
wcleaner-cli diagnostics export --output diagnostics.json
```

That CLI preview is also read-only. It covers up to 100 recent operations and 100 item errors. If no cause appears, or you see `history-unavailable` or `omitted-operation-item-errors`, check the original command output and operation details. Absence of a cause is not proof of success. For optional saving, read `wcleaner-cli topics diagnostics --full`.

## 3. Reconcile before resuming or rolling back

```powershell
wcleaner-cli recover reconcile
wcleaner-cli backup recovery-help
```

Reconciliation inspects interrupted or restart-pending operations. It does not mean the machine has returned to its pre-operation state. Backup recovery help is read-only and lists unfinished operations, protected recovery backup IDs, and the safest next commands.

For a completed or interrupted leftover cleanup, review rollback separately before deciding whether to resume cleanup or restore leftovers:

```powershell
wcleaner-cli backup rollback-plan --operation-id $op
```

The rollback plan is read-only. It identifies pending, already-restored, conflicted, and unavailable backups and states that vendor uninstaller or package changes require separate reinstall/recovery. Do not use rollback and cleanup resume as substitutes for each other: resuming an approved cleanup can remove restored leftovers again.

Resume only the exact intended unfinished operation:

```powershell
wcleaner-cli recover resume --operation-id $op --approve
```

Omitting `--approve` stops before execution. Do not resume multiple operations broadly or guess an ID from the newest timestamp alone.

## 4. Interruption rules

- Ctrl-C is cooperative and cannot always stop an in-flight vendor installer or kernel file operation.
- A cancelled operation is not a successful operation.
- A reboot-required or reboot-pending operation remains incomplete until its recovery path finishes.
- Backup existence does not mean vendor uninstaller behavior can be reversed.
- If output is ambiguous, preserve the database, backups, and console output as evidence before retrying anything.

## Current limits

The desktop history list is read-only. Use the CLI for complete operation details. Its history export is not redacted; use reviewed diagnostics for support. A Windows tester must still verify this independently.
