# Operation history UI foundation

Implemented:

- Read-only searchable zgx operation-history page.
- Local SQLite history at `%LOCALAPPDATA%\WCleaner\history.db` when present.
- Operation ID, module, account scope, item count, state, and update timestamp with results capped at 200.

Explicit gaps:

- The CLI still requires explicit database paths rather than sharing this default.
- No detail drill-down, item journal viewer, export action, filtering by date/state, restore/purge linkage, or retention controls exist yet.
- Empty/missing/corrupt databases currently produce an empty page rather than a diagnostic.
