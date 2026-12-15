# Local storage contract

Schema version: 3  
Implementation: `crates/storage`

WCleaner stores operational state locally in SQLite. Startup is offline-first and does not require an account, network service, or remote license check for core inventory and recovery behavior.

## Stored data

- `operations`: stable operation identity, owning module, account scope, current state, canonical typed plan, and timestamps.
- `operation_items`: one durable row per approved plan target, including pending/in-progress/completed state, original typed target, latest transition payload, and timestamps.
- `journal_entries`: append-only operation and item transitions used for interruption recovery, plus explicitly bounded `evidence:<kind>` records for post-operation evidence such as the read-only Windows-app leftover scan summary.
- `settings`: account-scoped settings. Sensitive consent, approval, or signing material must not be stored as ordinary settings.

Backup payloads belong in a separate protected vault rather than the SQLite database. Exports and diagnostics must omit or redact sensitive values by default.

## Integrity and migration rules

- Opening a database runs `PRAGMA quick_check`; corrupt databases fail closed and are never silently replaced.
- Schema migrations run in one SQLite transaction. Process interruption before commit rolls back partial DDL; restart can rerun the migration.
- Newer unknown schema versions fail closed instead of destroying data.
- Journal mode is WAL and a bounded busy timeout is configured so concurrent readers can observe committed history while one writer commits.
- Application code must journal the approved plan and per-item transition before mutation. Low disk space and backup-space failures stop the operation before mutation.

## Covered tests

The storage test suite covers first-run creation, migration repeatability, interrupted migration rollback and restart, corrupt database fail-closed behavior, account-scoped settings, concurrent readers, offline startup, operation-level transition journaling, per-target pending rows, checkpoint rollback before commit, completed checkpoints surviving restart, and reopening unfinished operations.

## Read-only snapshots

`ReadOnlyStore::open_existing(path)` is the diagnostics/reporting interface. It requires an existing file, opens SQLite with `SQLITE_OPEN_READ_ONLY`, verifies `quick_check` and exact schema version 3, validates required operation tables, and exposes only `operation_history(limit)`, `operation_history_record(operation_id)`, `operation_journal_entries(operation_id)`, and `unfinished_operations()` snapshot reads. It does not create missing databases, run migrations, write, checkpoint, or recover operations. Tests cover missing-database non-creation, snapshot contents, and future-schema rejection without migration.
