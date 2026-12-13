# Operation history UI foundation

Implemented:

- Read-only searchable zgx operation-history page.
- Local SQLite history at `%LOCALAPPDATA%\WCleaner\history.db` when present.
- Operation ID, module, account scope, item count, state, and update timestamp with results capped at 200.

Explicit gaps:

- CLI `--database` defaults to the same `%LOCALAPPDATA%\WCleaner\history.db` path when `LOCALAPPDATA` is available; `--database` remains available for non-default/recovery copies. If `LOCALAPPDATA` is unavailable the CLI falls back to `wcleaner-history.db`.
- No detail drill-down, item journal viewer, export action, filtering by date/state, restore/purge linkage, or retention controls exist yet.
- Empty/missing/corrupt databases currently produce an empty page rather than a diagnostic.
Local CLI evidence: `junk clean --help` shows the default database as `C:\Users\Administrator\AppData\Local\WCleaner\history.db` on Windows Server 2022 x64.
