# Windows Tools guide

Windows Tools is a curated launcher for built-in operating-system utilities plus user-defined custom shortcuts. It is not a repair engine: WCleaner starts the selected tool and records process-start evidence, while scan, cleanup, repair, restoration, and completion belong to the external Windows tool.

## 1. Review before launching

```powershell
wcleaner-cli tools list
wcleaner-cli tools list --match "*disk*"
wcleaner-cli tools inspect --id <TOOL_ID>
wcleaner-cli tools launch --id <TOOL_ID> --dry-run
```

Review availability, platform applicability, exact executable and arguments, elevation expectation, side effects, and the completion caveat. `available: false` rows are disabled evidence, not launchable targets. Do not treat a newer or different Windows edition as supported merely because the executable exists; check the matrix result and detail.

The desktop Windows Tools page provides the same searchable inventory. It shows unavailable rows as disabled and reports launch or custom-store errors in the module status line.

## 2. Launch deliberately

```powershell
wcleaner-cli tools launch --id <TOOL_ID>
```

For state-changing invocations, explicit confirmation is required:

```powershell
wcleaner-cli tools launch --id <TOOL_ID> --confirm-state-change
```

Confirmation means only “start this exact process invocation”. It does not approve every later choice inside the Windows tool and does not mean the tool finished its work. The state-changing flag is WCleaner's explicit per-tool confirmation policy for potentially mutating workflows, not a complete capability proof or a claim that launching alone already mutated anything.

Launches are written to the operation-history database before the process starts. Success output contains `repair_completed: false`; that value is deliberate. If process creation or the elevated helper fails, treat the launch as failed or cancelled according to the reported class. Do not infer partial repair.

Some catalog repair or administrative tools require elevation, including signed tools that may auto-elevate under some UAC settings. Those launches are brokered through the authenticated typed worker, which re-resolves the fixed built-in tool target. WCleaner does not provide an arbitrary elevated command shell. Cancelling UAC means no tool process was started by that request.

## 3. Check Disk options

Default Check Disk invocation is read-only and uses the Windows system volume when no drive letter is selected:

```powershell
wcleaner-cli tools launch --id check-disk --dry-run
```

Repair modes require an explicit drive-letter volume and state-change confirmation:

```powershell
wcleaner-cli tools launch --id check-disk --check-disk-volume D: --check-disk-mode repair --confirm-state-change
wcleaner-cli tools launch --id check-disk --check-disk-volume D: --check-disk-mode repair-scan-bad-sectors --confirm-state-change
```

Only ASCII drive-letter volumes are accepted. Mount points and free-form Check Disk flags are rejected in this launcher slice. `repair-scan-bad-sectors` can take a long time and can make the volume busy or unavailable while Windows performs its workflow; use it only on a reviewed volume.

## 4. Platform matrix and launch probes

A normal matrix export is read-only and launches nothing:

```powershell
wcleaner-cli tools matrix --output windows-tools-matrix.json
```

To record explicit launch evidence on a resettable VM, repeat `--probe` for selected built-in IDs or use `--probe-all`:

```powershell
wcleaner-cli tools matrix --output probe.json --database probe-history.db --probe network-information
wcleaner-cli tools matrix --output full-probe.json --database full-probe-history.db --probe-all --confirm-state-change
```

Probe results distinguish process-start success, process-start failure, elevated-helper failure, unavailable tools, and confirmation skips. Matrix `repair_completions` remains zero unless a future separately validated workflow proves completion. `--probe-all` opens interactive tools and may start maintenance/repair workflows when confirmation is supplied. Each elevation-expected probe can require a separate authenticated-helper consent because launches are individually approved and journaled. Do not use it on a production machine merely to generate evidence. Because the export also inventories valid custom rows, use synthetic entries in evidence VMs and do not share an export containing real user paths.

## 5. Custom tools

Run WCleaner unelevated to launch a custom tool. Refresh the inventory after changing a definition so the displayed command matches the launch request.

Custom tools are validated user-defined launcher definitions:

```powershell
wcleaner-cli tools add --id my-tool --name "My Tool" --program "C:\Tools\MyTool.exe" --arg=--mode --arg=safe --read-only
wcleaner-cli tools edit --id my-tool --description "Read-only diagnostic shortcut"
wcleaner-cli tools remove --id my-tool --confirm
```

The program must be an absolute direct `.exe` path. Arguments are passed as exact argv entries with no shell parsing or expansion. Custom tools are never brokered through the elevated helper; executables whose manifests request or auto-acquire elevation are rejected or disabled. They are treated as state-changing unless marked read-only. WCleaner validates only the definition, manifest declaration, and process start; that inspection is a fail-closed guard rather than proof that a program cannot later self-elevate or start another privileged process. It cannot validate what a custom tool does or whether it completes. Deleting a custom entry removes only the launcher definition, not the target program.

The desktop page can search and launch valid custom definitions, but graphical add/edit/delete forms are not implemented yet. Use the CLI for management.

Custom definitions live in `%LOCALAPPDATA%\WCleaner\windows-tools-custom.json` (schema version 1). The file is validated strictly: malformed JSON or invalid definitions are explicit errors in inventory commands instead of being silently ignored. If only the custom inventory is broken, the desktop still shows built-in rows with a configuration warning, and a built-in launch reports that fixed-catalog fallback in its launch result.

## Current limits

- Full per-tool launch evidence across all reference Windows versions still requires resettable Windows VMs.
- Process launch is never proof of scan, cleanup, repair, restoration, or custom-tool completion.
- Server versions newer than 2012 R2 use the documented server column as a compatibility inference until separately evidenced.
- Interactive rendering, UAC behavior, and worker behavior require Windows VM validation.
