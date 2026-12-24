# Autorun Manager

Implemented:

- Read-only inventory covers registry `Run`/`RunOnce` entries in machine/current-user and x64/x86 views, startup folders, services, and scheduled tasks. Stable IDs include registry-view/source identity; local Windows Server 2022 x64 evidence showed 382 aggregated entries with 382 unique stable IDs and 283 rows with publisher metadata.
- Service rows include state, start mode, binary, account, process ID, and best-effort executable company metadata. Scheduled-task rows include author metadata. Registry startup rows include best-effort target company metadata. Startup-folder `.lnk` rows resolve the shortcut target before reading version metadata; non-shortcut files such as `desktop.ini` can still lack publishers.
- Deterministic conservative protection metadata marks exact Microsoft security/essential services and Microsoft platform/security tasks. Protected service/task mutation is refused before worker launch or mutation.
- The desktop Startup programs module displays registry/folder startup entries plus separate service and scheduled-task sections.
- Registry startup add/enable/disable/remove are typed privileged operations. Mutations re-resolve exact approved identity and current state, back up only approved values or prior absence, preserve unknown trailing state bytes and siblings, and verify mutation results.
- Startup-folder addition creates a validated per-user `.lnk` through ShellLink without overwrite. Startup-folder removal verifies the exact approved direct-child file and quarantines that file before removal.
- Service add/remove/start-type changes and scheduled-task add/remove/enable/disable are typed privileged operations. Service/task operations revalidate identity and protection, capture original state or definition evidence in the journaled result, apply fixed API/script operations rather than shell interpolation, and verify the final state.
- CLI approval is mandatory for every mutation. Missing approval exits 3; protected or missing exact targets exit 4 before mutation.

Live evidence on Windows Server 2022 Standard x64:

- Read-only `autoruns list` exits 0 and exposes publisher, command, source, status, scope, registry-view, and stable IDs.
- Negative validation independently reproduced: service start-type change without approval exited 3; protected `EventLog` exited 4; missing service exited 4; protected `\Microsoft\Windows\Defender\Scan` exited 4; missing task exited 4.
- Existing disposable-entry lifecycle evidence covers registry startup add/disable/enable/remove, startup-folder shortcut creation/removal, scheduled-task add/disable/remove, and service add/start-type/remove, each with exact reversal and no residue.
- Focused adapter tests pass for startup validation, service validation/state handling, scheduled-task validation/state handling, and shortcut creation/resolution.

Safety and recovery boundaries:

- Registry startup rollback uses selective registry-value backup restoration. Startup-folder rollback restores the quarantined exact file. Service reversal uses journaled binary/start-type evidence; task reversal uses journaled task XML/state evidence. There is not yet a single high-level one-click Autoruns undo command that replays those records automatically.
- A service is registered with its program path in quotes, so Windows cannot start another program such as `C:\Program.exe` instead.
- Task names and folders with `*`, `?`, `[` or `]` are refused, because the Windows task commands read them as patterns that could match another task.
- Service deletion while a service is stopping is honestly reported as `marked_for_deletion` rather than fully deleted.
- Machine-wide startup-folder addition is not supported; the per-user startup folder is required.
- Standard-user interactive UAC denial/prompt behavior, reboot persistence, multi-user isolation, and resettable-VM negative-control repetition remain platform qualification evidence rather than locally repeated destructive tests.
