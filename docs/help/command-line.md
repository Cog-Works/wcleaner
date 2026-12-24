# Command-line usage guide

The CLI exposes the same safety model as the product workflows: read-only review first, exact target identity second, explicit approval before mutation, and journaled recovery afterward. It is not a way to bypass policy.

## Start with command help

```powershell
wcleaner-cli --help
wcleaner-cli <COMMAND> --help
wcleaner-cli <COMMAND> <SUBCOMMAND> --help
```

Clap syntax/value errors exit `2` before the workflow starts. Most operational commands print machine-readable JSON; `inventory list` currently prints tab-separated rows. Do not parse human prose as a stable interface.

## Normal workflow shape

1. Use a read-only inventory, scan, plan, or preview command.
2. Preserve the exact stable ID, package name, backup ID, operation ID, or approval fingerprint from that output.
3. Re-read the proposed target set and scope.
4. Run the mutating command with the exact required approval flags.
5. Export history and reconcile unfinished work before retrying after failure or cancellation.

Destructive operations use different approval forms deliberately. Examples include `--approve`, `--approve-automatic-cleanup`, `--approval-fingerprint`, `--confirm-irreversible`, and `--confirm-data-loss`. These are not interchangeable.

## Database and vault paths

Most journaled commands default to `%LOCALAPPDATA%\WCleaner\history.db` when `LOCALAPPDATA` is available, falling back to `wcleaner-history.db`. Backup commands default to `%LOCALAPPDATA%\WCleaner\BackupVault`, and to `C:\ProgramData\WCleaner\BackupVault` in an elevated terminal, because changes that needed admin rights keep their backups there. Pass the same non-default `--database` or `--vault` consistently across execution, history, recovery, restore, and purge commands.

## Stable exit-code classes

| Code | Meaning |
| --- | --- |
| 0 | Success, including an explicitly reported empty/no-op result |
| 1 | Operational failure without a more specific stable class |
| 2 | Command-line syntax/value parsing failure emitted by clap |
| 3 | Required approval or confirmation was not supplied; no operation starts |
| 4 | Target identity is missing, ambiguous, unknown, or unsupported |
| 5 | Execution is blocked by current machine or operation state |
| 6 | Cancelled before mutation or completion, including cancelled elevation |

Nested JSON execution output remains important: scripts should preserve stdout even when the process exit code is nonzero. Not every legacy operational error has a more specific class yet.

## Automation boundary

Automation must still preserve review. Do not generate fingerprints without presenting the exact reviewed target set to a responsible operator. Do not convert exit `3`, `4`, `5`, or `6` into automatic retries; each means the workflow intentionally stopped or remained incomplete.
