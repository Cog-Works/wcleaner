# Startup Manager foundation

Implemented:

- Read-only enumeration of HKLM/HKCU `Run` and `RunOnce` values in both native and 32-bit registry views.
- StartupApproved decoding marks disabled entries when Microsoft's persisted state byte is present; unknown or absent state conservatively remains enabled.
- Per-user and all-users startup folder entries are enumerated without following nested directories or resolving shortcut targets.
- CLI wildcard search supports names and command text and emits stable synthetic IDs.

Explicit gaps:

- Windows services, scheduled tasks, drivers, shell extensions, AppInit, Winlogon, image hijack, and other autoruns locations are not yet inventoried.
- Shortcut target parsing, file signatures, publisher metadata, startup impact, and last-used timestamps are not yet implemented.
- Disable/enable/delete operations are intentionally absent until reversible backups, per-location approval, validation, and disposable-VM tests exist.
- No zgx Startup Manager UI exists yet.
