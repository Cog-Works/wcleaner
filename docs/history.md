# Operation history and export

Implementation anchors: `wcleaner-storage::operation_history` and `wcleaner-cli history export`

Operation history is rebuilt from the local SQLite operation rows and per-target item rows. It survives process restart and retains failed, interrupted, pending, and terminal states instead of only successful runs.

## Export rules

- `wcleaner-cli history export --database PATH --format json --output FILE` writes JSON using standard escaping.
- `--format txt` writes a line-oriented text representation with backslashes and control characters escaped.
- Target paths and registry keys are omitted by default because they may identify users, products, or private directories. `--include-targets` is an explicit local-only opt-in.
- Failure state is exported without broad payload copying. Sensitive backup data, approval data, and raw plans are not exported.

## Remaining WC-26 work

History does not yet calculate reclaimed-space totals across heterogeneous executors, link backup-manager records, enforce retention, or implement spreadsheet-safe tabular exports. Those features depend on the execution and backup-manager workflows.

`history export --vault PATH` now links verified file and registry backup IDs by operation ID and calculates `reclaimed_bytes` from verified file-backup entry sizes without exporting original paths. The text format includes the same backup IDs and byte total only when links exist. Unit evidence proves a file backup is linked and its byte total is exported. Retention policy and cross-module reference-parity comparison remain open.
CLI history export now uses `ReadOnlyStore::open_existing`, so export cannot create, migrate, checkpoint, or write the history database. Missing/corrupt/unsupported databases fail closed instead of producing a fabricated empty export.
