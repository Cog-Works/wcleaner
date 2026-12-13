# Startup Manager foundation

Implemented:

- Read-only enumeration of HKLM/HKCU `Run` and `RunOnce` values in both native and 32-bit registry views.
- StartupApproved decoding marks disabled entries when Microsoft's persisted state byte is present; unknown or absent state conservatively remains enabled.
- Per-user and all-users startup folder entries are enumerated without following nested directories or resolving shortcut targets.
- CLI wildcard search supports names and command text and emits stable synthetic IDs.

Explicit gaps:

- Win32 service inventory is implemented through the Service Control Manager, including binary path and start type. Scheduled task definitions are parsed as data from System32 task XML without executing tasks or expanding XML entities. Drivers, shell extensions, AppInit, Winlogon, image hijack, and other autoruns locations are not yet inventoried.
- Shortcut target parsing, file signatures, publisher metadata, startup impact, last-used timestamps, task principal/run-level filtering, and live task runtime state are not yet implemented.
- Disable/enable/delete operations are intentionally absent until reversible backups, per-location approval, validation, and disposable-VM tests exist.
- A read-only zgx startup inventory page exists; it is capped at 200 rows pending virtualized filtering and reversible mutation workflows.
