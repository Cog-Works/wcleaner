# Windows Tools launcher foundation

Implemented:

- A typed catalog covers the 22 utilities documented for the reference Windows Tools workflow: System Restore, Network Information, Security Center, System Properties, System Information, Netstat, On-Screen Keyboard, Disk Defragmenter, Services, Shared Folders, Group Policy, Windows Components, Malicious Software Removal Tool, Backup and Restore, Task Scheduler, Check Disk, System File Checker, Disk Cleanup, Resource Monitor, DISM, Flush DNS, and DirectX Diagnostics.
- CLI list/search reports stable IDs, executable paths, arguments, elevation expectations, state-changing behavior, server availability, and side effects.
- Availability checks verify executable/construction files and mark reference-documented Server exclusions unavailable on Windows Server.
- State-changing tools require `--confirm-state-change`; launch output explicitly says process launch is not repair completion.

Explicit gaps:

- A zgx searchable launcher page exists. Custom user-defined tools do not. State-changing tools are disabled in the GUI pending explicit confirmation.
- Elevation is not brokered through the authenticated helper; tools requiring elevation may fail or show their own prompt depending on context.
- Console-based tools are launched directly rather than wrapped in a persistent console window.
- Tool outcomes, cancellation, and per-OS launch evidence beyond this Windows Server 2022 development VM are not yet recorded.
- Check Disk currently exposes the bare tool rather than a safe volume/options workflow.
