# Hunter mode identity foundation

Implemented:

- Read-only visible-window enumeration with window title, HWND, process ID, and full executable path.
- Conservative matching from executable path into inventory install locations, with longest-location ordering, case-insensitive normalization, sibling-prefix protection, duplicate suppression, and ambiguity reporting.
- CLI JSON preview through `wcleaner-cli hunter windows`.
- Read-only process detail lookup through `wcleaner-cli hunter process-details --pid <pid>`, including executable path, command line, parent PID, creation time, working-set bytes, native creation identity, and best-effort owner. Process IDs are numeric-only input to a fixed PowerShell/CIM query; absent IDs exit as target-invalid before any mutation path.
- Explicit confirmed process close through `wcleaner-cli hunter close --pid <pid> --approve`. The CLI requires a live visible-window match, compares native and WMI executable identity, blocks critical Windows process names, binds approval to PID + executable path + native creation FILETIME, and executes only through the typed elevated operation. The worker revalidates identity using the same process handle immediately before `TerminateProcess`; PID reuse or path/creation changes fail closed. Process close is irreversible and creates no recoverable backup.
- Searchable read-only zgx Hunter page with a 200-row cap.

Verified locally on Windows Server 2022 in read-only mode: the running Docker Desktop window resolved to the Docker Desktop inventory entry, while Chrome for Testing and system windows had no false inventory matches.

Explicit gaps:

- No desktop targeting overlay, crosshairs interaction, or taskbar/tray icon identification exists yet. A read-only searchable zgx Hunter page now lists visible windows, process paths, ambiguity, and inventory matches.
- CLI hunter uninstall action is now available through `hunter uninstall --pid <pid> [--stable-id <id>] --approve`. It re-enumerates live visible windows immediately before execution, rejects missing/ambiguous/changed install matches, then reuses the journaled vendor-uninstall batch path and restore-point preflight. No graphical crosshair action exists yet.
- Matching is install-location based only; it does not yet use shortcuts, uninstaller command paths, product IDs, file version resources, services, or child-process correlation.
- Elevated/protected process paths may be unavailable and are reported as unknown rather than guessed.
Non-mutating CLI evidence: process details for `svchost.exe` PID 960 returned executable path, command line, parent PID, creation time, working set, and `NT AUTHORITY\SYSTEM` owner on Windows Server 2022 x64; absent PID 4000000000 exited `4`. An absent hunter-uninstall pid with approval exits `4` before elevation/mutation, while omitting approval exits `3`. Unit evidence covers ambiguous matches, explicit stable-ID binding, changed target rejection, unique inference, dead-pid rejection, exact PID/path/creation approval binding, critical-process protection, and changed-identity refusal without mutation. An opt-in synthetic-process test terminating only a PowerShell `Start-Sleep` child passed on Windows Server 2022 x64. End-to-end CLI close through UAC and real application close UX remain disposable-VM validation.


Live end-to-end windowed-process evidence (Windows Server 2022 x64): a real Notepad instance with a visible `Untitled - Notepad` window was launched on the test desktop; `hunter windows` inventory resolved its PID and window title; `hunter close` without approval exited 3; with `--approve` the typed elevated operation completed 1 item and an independent PowerShell check verified the process was terminated. This upgrades the prior synthetic-child-process evidence to a real interactive windowed application close path. Critical-system-process protection remains unit-level only by design — provoking it live would risk the host, which is exactly the failure it exists to prevent.
