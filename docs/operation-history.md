# Operation history UI foundation

Implemented:

- Read-only searchable zgx operation-history page.
- Local SQLite history at `%LOCALAPPDATA%\WCleaner\history.db` when present.
- Operation ID, module, account scope, item count, state, and update timestamp with results capped at 200.

Explicit gaps:

- CLI `--database` defaults to the same `%LOCALAPPDATA%\WCleaner\history.db` path when `LOCALAPPDATA` is available; `--database` remains available for non-default/recovery copies. If `LOCALAPPDATA` is unavailable the CLI falls back to `wcleaner-history.db`.
- zgx export action, filtering by date/state, and restore/purge linkage remain incomplete. Read-only operation rows now include per-state item totals and a bounded item-key/state preview; full arbitrary journal payload drill-down remains absent. Bounded `evidence:*` journal records (currently the Windows-app leftover-scan summary) are included in CLI JSON history only when `--include-targets` is explicit. CLI list/details/export and retention controls exist.
- Empty/missing/corrupt databases currently produce an empty page rather than a diagnostic.
CLI history export now includes persisted per-operation item-state totals (total, failed, unfinished, and counts by exact state), so JSON/TXT exports reproduce failures and pending work after restart. It also attaches matching verified file/registry backup IDs and reclaimed file bytes from the default backup vault unless `--vault` selects another vault. Target details and detailed journal evidence remain omitted unless `--include-targets` is explicit. Unit evidence covers backup-ID linkage, byte totals, and target redaction.

CLI retention control: `history purge-older-than --days N --confirm` deletes only terminal completed/failed/cancelled operations older than the cutoff in one transaction and always retains unfinished recovery states. It refuses missing databases before opening them, and omitting `--confirm` locally exited `3` before touching the database. Unit evidence covers terminal purge, unfinished retention, cascade removal, and post-restart history consistency. GUI retention controls remain absent.

Local CLI evidence: `junk clean --help` shows the default database as `C:\Users\Administrator\AppData\Local\WCleaner\history.db` on Windows Server 2022 x64.

CLI history review now includes read-only `history list` and `history details --operation-id <id>`. Both use `ReadOnlyStore` without creating/migrating/writing the database, reproduce item-state totals after restart, redact target details and evidence payloads unless `--include-targets` is explicit, and attach verified backup IDs/reclaimed bytes from the selected/default vault. Synthetic SQLite evidence on Windows Server 2022 x64: `--limit 1` returned the newest failed operation with `total_items=1`, `failed_items=1`, and no target field; exact details returned the same operation and item count; an unknown operation exited 4 as structured `target_invalid`.
