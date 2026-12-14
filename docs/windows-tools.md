# Windows Tools launcher foundation

Implemented:

- A typed catalog covers the 22 utilities documented for the reference Windows Tools workflow: System Restore, Network Information, Security Center, System Properties, System Information, Netstat, On-Screen Keyboard, Disk Defragmenter, Services, Shared Folders, Group Policy, Windows Components, Malicious Software Removal Tool, Backup and Restore, Task Scheduler, Check Disk, System File Checker, Disk Cleanup, Resource Monitor, DISM, Flush DNS, and DirectX Diagnostics.
- CLI list/search reports stable IDs, executable paths, arguments, elevation expectations, state-changing behavior, server availability, and side effects.
- Availability checks verify executable/construction files and mark reference-documented Server exclusions unavailable on Windows Server. Unavailable rows are explicit disabled results rather than hidden tools.
- `wcleaner-cli tools matrix --output <path>` writes a schema-versioned platform matrix containing all 22 rows, platform product/build/architecture, availability counts, per-tool `available`/`platform_result`/`launch_result`/`repair_result`, side effects, elevation expectations, and the rule that process launch is not repair completion. Matrix generation launches no tools.
- State-changing tools require `--confirm-state-change`; launch output explicitly says process launch is not repair completion.
- Console-backed tools (`ipconfig`, `netstat`, `chkdsk`, `sfc`, and `dism`) are spawned with `CREATE_NEW_CONSOLE` so their output is visible instead of being inherited or lost by the desktop app.
- A zgx searchable launcher page exists. Custom user-defined tools do not.

## Windows Server 2022 x64 matrix evidence

The checked-in snapshot [windows-tools-windows-server-2022-x64.json](windows-tools-windows-server-2022-x64.json) was generated on Windows Server 2022 Standard build 20348 x86_64. It records all 22 reference rows: 18 `available_not_launched` and 4 `disabled_unavailable` (`system-restore`, `security-center`, `windows-components`, and `backup-restore`). The summary records 9 elevation-expected rows, 6 state-changing rows, zero launch probes, and zero repair completions. This is an availability/configuration matrix, not evidence that the available tools launch successfully or complete repairs.

The read-only Network Information tool has separately launched successfully on this VM. Per-tool launch evidence, tool completion, elevated-helper brokering, launch failure presentation in the zgx page, and additional OS rows in the platform matrix remain unverified.

Explicit gaps:

- Elevation is not brokered through the authenticated helper; tools requiring elevation may fail or show their own prompt depending on context.
- Check Disk currently exposes the bare tool rather than a safe volume/options workflow.
- No cross-version platform matrix exists yet; Windows client versions and other server versions still need their own rows.
- Matrix generation intentionally launches nothing, so it does not satisfy per-tool launch/completion evidence by itself.
