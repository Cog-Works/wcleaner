# Hunter mode identity foundation

Implemented:

- Read-only visible-window enumeration with window title, HWND, process ID, and full executable path.
- Conservative matching from executable path into inventory install locations, with longest-location ordering, case-insensitive normalization, sibling-prefix protection, duplicate suppression, and ambiguity reporting.
- CLI JSON preview through `wcleaner-cli hunter windows`.

Verified locally on Windows Server 2022 in read-only mode: the running Docker Desktop window resolved to the Docker Desktop inventory entry, while Chrome for Testing and system windows had no false inventory matches.

Explicit gaps:

- No desktop targeting overlay, crosshairs interaction, taskbar/tray icon identification, window/process selection UI, or zgx integration exists yet.
- No uninstall action is exposed from hunter results.
- Matching is install-location based only; it does not yet use shortcuts, uninstaller command paths, product IDs, file version resources, services, or child-process correlation.
- Elevated/protected process paths may be unavailable and are reported as unknown rather than guessed.
