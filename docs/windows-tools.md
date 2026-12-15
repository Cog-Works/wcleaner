# Windows Tools launcher

Implemented:

- A typed catalog covers the 22 utilities documented for the reference Windows Tools workflow: System Restore, Network Information, Security Center, System Properties, System Information, Netstat, On-Screen Keyboard, Disk Defragmenter, Services, Shared Folders, Group Policy, Windows Components, Malicious Software Removal Tool, Backup and Restore, Task Scheduler, Check Disk, System File Checker, Disk Cleanup, Resource Monitor, DISM, Flush DNS, and DirectX Diagnostics.
- Every catalog row carries a stable ID, executable/construction target, fixed baseline arguments, concise help, manual section, side-effect text, completion caveat, console/UI kind, repair capability, elevation expectation, state-changing classification, and the ten reference platform columns from the manual (Windows 7 through Windows 11 plus Windows Server 2012 R2). Manual typos such as `Network Infromation` and `Fush DNS cache` are normalized only in display/help text; row order, manual sections, and availability cells are preserved.
- Availability is evaluated against the native operating-system architecture and mapped reference platform before launch, while the matrix separately records the running process architecture so WOW64 evidence is not mistaken for a native x86 or x64 result. Unsupported or missing tools remain visible as disabled rows with a reason; they are not hidden or substituted. Literal table annotations that do not fit the ten columns, such as the Group Policy `(Pro)` cell annotation, are preserved as reference-platform notes. Newer server versions use the Server 2012 R2 column only as an explicitly labelled compatibility inference, not as direct per-version evidence.
- The zgx Windows Tools page is searchable, displays availability/side-effect/completion text, disables unavailable rows, surfaces launch and custom-store errors in the module status line, and uses the same engine launch path as the CLI. Its state-changing confirmation defaults to No; cancel means no process starts.
- `wcleaner-cli tools list [--match <pattern>]`, `tools inspect --id <id>`, and `tools launch --id <id> --dry-run` expose the same catalog and exact typed invocation without launching anything.
- Actual launches are journaled in the operation-history database as process-start evidence before the process is started. The journal and JSON output include `repair_completed: false` and the explicit invariant that process launch is not scan, cleanup, repair, restoration, or custom-tool completion. The catalog `changes_system_state` flag is WCleaner's explicit per-tool confirmation policy for potentially mutating workflows; it is neither a complete capability proof nor a claim that process creation itself has already mutated anything.
- Built-in executable and management-console paths are resolved against the real Windows directory through `GetSystemWindowsDirectoryW`, not the mutable `SystemRoot` environment variable or a hard-coded assumption that Windows lives on `C:`. On WOW64, executable resolution uses the documented `Sysnative` view so native x64 evidence and launches are not redirected through `SysWOW64`; paths passed to those native children use the physical `System32` view because `Sysnative` is meaningful only to the WOW64 launcher process. The catalog's fixed relative tool identity and argument shape remain unchanged.
- Catalog tools marked as requiring elevation are brokered through the authenticated elevated worker. This includes tools whose Microsoft-signed executable can auto-elevate; WCleaner does not bypass the typed helper merely because Windows may hide a prompt under some UAC settings. The worker receives only the typed tool ID and typed Check Disk options, re-resolves the fixed executable and baseline arguments from the built-in catalog, and rejects custom tools. There is no elevated arbitrary command, shell, script, or caller-supplied argument-list path.
- Console-backed tools (`ipconfig`, `netstat`, `chkdsk`, `sfc`, and `dism`) are spawned with `CREATE_NEW_CONSOLE` so their output is visible instead of being inherited or lost by the desktop app.
- User-defined custom tools can be added, edited, listed, launched, and removed through `wcleaner-cli tools add|edit|remove`. Custom entries require a validated absolute direct `.exe` path, never use shell parsing, and are treated as state-changing unless marked read-only. They are never brokered through the elevated worker; WCleaner inspects embedded/external application manifests and rejects or disables executables that request or auto-acquire elevation. Removing a custom entry removes only the launcher definition, never the target program.
- `wcleaner-cli tools matrix --output <path>` writes schema version 2. Default matrix generation is non-mutating and launches no tools. Explicit `--probe <id>` (repeatable) or `--probe-all` records per-tool launch success, launch failure, helper failure, or an explicit skip reason in the matrix. Probe launches are journaled in the selected history database. `repair_completions` intentionally remains zero: this workflow does not validate external tool completion.
- Check Disk no longer exposes arbitrary flags. The default typed invocation is read-only and uses the Windows system volume when no drive letter is selected. Repair requires an explicit ASCII drive-letter volume and `--check-disk-mode repair`; bad-sector scan/repair uses `--check-disk-mode repair-scan-bad-sectors`. Mount-point paths and free-form `chkdsk` flags are rejected by the typed launcher.

Useful commands:

```powershell
wcleaner-cli tools list --match "*disk*"
wcleaner-cli tools inspect --id check-disk
wcleaner-cli tools launch --id check-disk --dry-run
wcleaner-cli tools launch --id check-disk --check-disk-volume D: --check-disk-mode repair --confirm-state-change
wcleaner-cli tools matrix --output windows-tools-matrix.json
wcleaner-cli tools matrix --output windows-tools-probe.json --probe network-information --database probe-history.db
```

`--probe-all` is intended for resettable evidence VMs, not routine machines: it opens interactive tools and, when `--confirm-state-change` is also supplied, starts documented maintenance/repair workflows. Each elevation-expected probe can require a separate authenticated-helper consent because launches are individually approved and journaled. Even then, the recorded result is process-start evidence only. Because the export also inventories valid custom rows, treat it as machine-local evidence: use synthetic custom entries in evidence VMs and do not commit or share an export containing real user paths.

## Custom tool store

Custom launches require a verified unelevated process. The engine compares the current tool definition with the reviewed row before it starts the process. If the program, arguments or confirmation policy changed, refresh the inventory and review the new definition.

## Recording evidence

Run the default matrix command on each disposable Windows image before probing. Each requested row records its exact `probe_invocation`, including the selected Check Disk volume, mode, arguments and confirmation requirement. The top-level row retains the baseline catalog arguments. Use separate paths for the export and its history database. The export uses the inventory captured before the first probe. Each launch rechecks availability.

The worker accepts launcher requests only over authenticated IPC for a single machine-scoped Windows Tools target. It checks the elevated identity and approval expiry again after UAC. A different administrator account cannot use the requesting user's approval.

## Custom tool definitions

Custom definitions live in `%LOCALAPPDATA%\WCleaner\windows-tools-custom.json` with schema version 1. `WCLEANER_WINDOWS_TOOLS_CUSTOM_PATH` can redirect that file for hermetic tests. Malformed custom configuration is an explicit error in list/inspect/matrix inventory commands. A built-in launch may still use the fixed built-in catalog, but its result includes an inventory warning rather than silently ignoring the broken configuration. The desktop degrades to built-in rows while displaying the configuration error. Validation rejects relative paths, shell/document associations, wildcard or redirection characters, control characters, duplicate IDs, and collisions with built-in IDs.

Custom tools are user-selected current-user processes that must not request elevation in their application manifest. Manifest inspection is a fail-closed guard, not proof that a program can never elevate through operating-system heuristics, a nested process, or another privileged service. WCleaner validates only the launcher definition, manifest elevation declaration, and process start. It does not know whether the custom tool is safe, whether it changed anything, whether it later self-elevates, or whether it completes.

## Windows Server 2022 x64 matrix evidence

The checked-in snapshot [windows-tools-windows-server-2022-x64.json](windows-tools-windows-server-2022-x64.json) was generated on Windows Server 2022 Standard build 20348 x86_64 with schema version 1. It records all 22 reference rows: 18 `available_not_launched` and 4 `disabled_unavailable` (`system-restore`, `security-center`, `windows-components`, and `backup-restore`). The summary records 9 elevation-expected rows, 6 state-changing rows, zero launch probes, and zero repair completions. This remains useful availability/configuration evidence, but it predates schema version 2, native-architecture detection, probe merging, custom tools, journaled launch outcomes, typed elevated-worker brokering, and the current catalog corrections for direct Windows Features/Security Center entry points and elevation-expecting tools (including auto-elevating signed executables).

The read-only Network Information tool has separately launched successfully on that VM. A schema-version-2 matrix has not yet been regenerated on a real Windows host in this implementation session.

## Explicit gaps / unverified evidence

- Per-tool launch, failure, and skip results across the full reference platform matrix still require resettable Windows VMs. In particular, interactive UAC prompts, worker behavior in an interactive session, and all 22 tool outcomes are not evidenced by Linux cross-compilation.
- Windows client versions and server versions other than the existing Server 2022 snapshot need their own rows. Server 2022 currently maps to the Server 2012 R2 reference column only as a compatibility inference.
- Process-start success is not external-tool completion. No tool-specific completion or repair proof is implemented, and matrix `repair_completions` must remain zero until such proof is separately designed and validated.
- The zgx page lists and launches custom tools but does not yet provide graphical add/edit/delete forms; use the CLI for custom-tool management.
- Custom executable manifest inspection, add/edit/launch behavior, and malformed-store degradation are compile-checked and covered by Windows-only end-to-end tests here, but they still need a real Windows VM run because Linux cannot execute those tests.
- Graphical launch failure presentation is implemented as status text, but its real rendering and accessibility still require interactive Windows validation.
- WOW64 `Sysnative` executable resolution and the physical `System32` paths passed to native children require validation with a 32-bit WCleaner binary on a 64-bit Windows VM; Linux cross-compilation cannot exercise file-system redirection.
- Check Disk supports only drive-letter volumes. Mount-point/reparse-aware workflows are deliberately rejected until separately designed.
- OS-dependent control-panel behavior (including what Security Center/Security and Maintenance opens across Windows 7 through 11) still requires per-version VM validation; file existence alone does not prove that the selected construction opens the intended UI.
