# Traced programs guide

The trace library stores normalized installation traces as data. Importing, inspecting, searching, renaming, or exporting an archive never runs commands, scripts, embedded payloads, shell verbs, or automatic launch actions.

## Monitor an installation

Monitoring is different from importing a trace: it really launches the selected installer and the installer really modifies the machine. Use it only in a disposable VM or when you intended to install that program.

In the desktop Tracing logs module:

1. Choose an executable installer or enter its exact path.
2. Select **Start monitored install**.
3. Review the installer/UAC prompts yourself. WCleaner does not approve installer actions for you.
4. If needed, select **Cancel capture**. Cancellation requests that the capture stop honestly; it does not undo changes the installer already made, and a cancelled capture is not reported as a successful trace.

The same product command is available directly:

```powershell
wcleaner-cli trace monitor-installer --installer <EXE> [installer arguments...]
```

Kernel capture requires an administrative capture context. A non-elevated launch uses the authenticated elevated-worker handoff; interactive UAC and Explorer behavior still require Windows desktop validation. The desktop surface currently shows start/cancel/status rather than real-time event progress.

## Manage trace logs

The library lives under `%LOCALAPPDATA%\WCleaner\TraceLibrary` by default. In the desktop module you can:

- search by log id, display name, product id, or version;
- inspect a validated detail preview without executing it;
- import a `.wctrace.json` or `.wctrace.zip` archive;
- export a log as portable JSON/ZIP or as a text/HTML report;
- rename a log;
- set or clear PNG/ICO icon metadata;
- delete a log only after an explicit permanent-delete confirmation;
- start the existing complete-mode traced-uninstall action after a second confirmation.

Deleting a trace log is permanent evidence deletion. It is not a program uninstall and does not create a recovery backup.

Equivalent CLI management commands include:

```powershell
wcleaner-cli trace logs [--query <TEXT>]
wcleaner-cli trace import --archive <ARCHIVE>
wcleaner-cli trace export --log-id <LOG_ID> --output <PATH> [--zip|--text|--html]
wcleaner-cli trace rename --log-id <LOG_ID> --display-name <NAME>
wcleaner-cli trace set-icon --log-id <LOG_ID> --path <PNG_OR_ICO>
wcleaner-cli trace clear-icon --log-id <LOG_ID>
wcleaner-cli trace delete --log-id <LOG_ID> --confirm
```

Without a format flag, `trace export` writes the canonical JSON archive. Text and HTML are reports for people; they are not import formats.

## Archive validation and exchange

Imports are validated before writing. Archives are rejected when malformed, oversized, schema-incompatible, path-unsafe, out-of-scope, replay-inconsistent, unredacted, or in conflict with an existing different log. Reimporting identical content is idempotent; replacing a log ID with different content is refused.

Zip archives contain schema-versioned manifest data, trace JSON, and optional PNG/ICO metadata. Icon bytes are validated as data but are not currently decoded or rendered by the desktop trace module. Any future renderer must use a hardened decoder and resource limits.

Portable scoped placeholders such as `<LOCALAPPDATA>` allow archives to move between different profile roots. Product CLI cross-VM JSON/ZIP evidence exists on Windows Server 2022 x64; cross-Windows-version and interactive signed-in-user exchange evidence remain open validation gaps.

## Treat trace data conservatively

- Trace archives remain untrusted data even after schema validation.
- Redaction is heuristic, not proof that every private path, account identifier, or secret was removed.
- Ownership, account scope, approvals, backups, and recovery must be reapplied before uninstall replay.
- A trace does not prove that every matching file or registry record belongs exclusively to the traced program.
- Keep archives private unless the recipient needs the installation metadata they contain.
- Cancelling capture does not undo installer mutations. Use traced uninstall planning/execution only after inspecting the resulting evidence.

## Current limits

Interactive Windows validation is still required for the desktop file dialogs, zgx rendering, monitored-installer launch through the real UAC path, cancellation timing, Explorer context-menu behavior, and error presentation. Real-time capture progress and pause/resume controls, MSI/package launch coverage, icon rendering, and advanced/custom desktop traced-uninstall selection remain incomplete.
