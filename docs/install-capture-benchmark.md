# Installation capture attribution benchmark

`wcleaner-capture-benchmark` is the WC-06 measurement prototype. It compares file-system snapshot differences with Windows kernel file event tracing against deterministic synthetic install operations. It is measurement infrastructure only; it is not connected to monitored setup, uninstall planning, the product CLI, or workflow execution.

## Implemented

- Versioned comparison model for known install operations and observed capture records.
- Metrics for matched/missed operations, unrelated observations, duplicates, unattributed observations, precision/recall, and installer/child-process/first-launch attribution.
- Snapshot observation conversion from the existing deterministic file-tree differencer.
- Windows Event Tracing capture through the built-in `logman` and `tracerpt` tools using `Microsoft-Windows-Kernel-File` plus `Microsoft-Windows-Kernel-Process`.
- Parsing of tracerpt XML, including trace-header `EventsLost` and `BuffersLost` fields.
- Kernel-registry event parsing primitives for create-key, delete-key, set-value, and delete-value events. Registry paths are normalized into machine/user-hive identities, failed operations are ignored, create-key events require the created-new-key disposition, and set-value events are conservatively reported as modifications because the event does not prove value creation. Open/query/enumerate events are never treated as mutations.
- Conservative incomplete-trace fallback decisions.
- Versioned capture-session state markers: the benchmark writes an active marker before starting ETW and finalizes it only after the trace is stopped, exported, and parsed. Missing, malformed, unsupported, or still-active markers are treated conservatively as interrupted captures requiring snapshot reconciliation.
- Explicit cancellation-marker transitions for measurement captures. `cancel_capture_session_state` changes only active markers to cancelled, never rewrites finalized history, and incomplete capture setup/finalization attempts cancellation before returning an error. A process crash before that update can still leave an active marker, which remains a conservative interrupted capture rather than a successful trace.
- A synthetic benchmark runner that uses the current process as the installer and separate helper processes as child, first-launch, and unrelated-noise writers. The child helper launches a nested grandchild writer to exercise process-tree attribution; the first-launch helper is copied beneath the install root and is classified from its process-start image path rather than a manually seeded role.
- Kernel process-start `ProcessSequenceNumber`/`ParentProcessSequenceNumber` parsing and conservative PID-reuse handling. Multiple distinct starts for one PID, or repeated starts without sequence evidence, remove that PID and its descendants from inferred attribution rather than letting a later process inherit an earlier role. Exact duplicate exports of the same sequence number are not treated as reuse.
- Kernel process-start `ProcessTokenElevationType`/`ProcessTokenIsElevated` parsing. When both parent and child process-start events carry token evidence and the values differ, the child does not inherit the parent's installer/child role; this is a conservative elevated-broker boundary rather than proof of intent.
- Optional ETW buffer configuration for measurement runs. `--etw-buffer-size-kb` maps to logman `-bs`, while paired `--etw-minimum-buffers`/`--etw-maximum-buffers` map to logman `-nb`; unpaired, zero, or inverted counts fail validation before creating the capture root.
- An opt-in `--script-first-launch` measurement mode writes a `.cmd` first-launch script beneath the install root and invokes it through `cmd.exe`. Known script-interpreter images (`cmd.exe`, PowerShell, Windows Script Host, and `mshta.exe`) do not inherit installer/child roles because their command-line target is absent from kernel process events. Because kernel image/parent evidence cannot establish the first-launch role for that mode, the runner marks otherwise complete captures as `attribution-ambiguous` and blocks automatic replay rather than treating structural completeness as role proof.
- An opt-in `--shell-first-launch` measurement mode copies a self-contained synthetic `first-run.exe` beneath the install root and launches it through `explorer.exe`. This measures whether image evidence still classifies a direct executable when the resulting process is outside the installer process tree. It is a shell-brokered measurement, not a claim that every external launcher behaves like Explorer.
- Kernel-event `TimeCreated` parsing plus logical pause-range filtering. `--paused-noise-files N` creates and deletes temporary files only inside a wall-clock pause interval after the normal synthetic workload; events inside that interval are excluded from attribution/observation comparison, while events without timestamps are retained conservatively and counted. This measures timestamped pause-boundary semantics; it does not pause the system-wide ETW session or claim production pause/resume integration.

## Local measurement

The smoke run on Windows Server 2022 x64 used eight expected logical operations: installer-created application directory/two files plus a copied first-launch executable, one child-process file, one nested grandchild-process file, and first-launch-created user directory/file. It also created an unrelated noise directory/file inside the measured root.

| Measurement | Snapshot diff | Kernel file ETW |
| --- | ---: | ---: |
| Expected operations matched | 8/8 | 8/8 |
| Expected operations missed | 0 | 0 |
| Unrelated observations | 2 | 2 |
| Unattributed observations | 10 | 0 |
| Installer operations attributed | 0/4 | 4/4 |
| Child-process operations attributed | 0/2 | 2/2 |
| First-launch operations attributed | 0/2 | 2/2 |

The same small run measured 61 ms baseline versus 58 ms captured wall-clock time, so overhead was below workload noise because copying the helper executable dominated the tiny workload. The trace required 237,568 bytes and produced 1,307 parsed system-wide events for that tiny install.

A scale run with `--bulk-files 500` produced 509 expected logical operations: 500 installer bulk files plus the bulk directory and the eight base role operations. Both methods matched 509/509 operations, ETW attributed installer 505/505, child 2/2, and first launch 2/2, and no events or buffers were lost. Wall-clock time increased from 108 ms without capture to 297 ms during kernel ETW capture (189 ms added). The trace required 1,196,032 bytes and produced 6,622 parsed system-wide events. These numbers are prototype data points on one Windows Server 2022 x64 VM, not production overhead guarantees.

A separate read-only kernel-registry probe used `Microsoft-Windows-Kernel-Registry` while running `reg query` against an existing HKLM value. The exported tracerpt XML parsed successfully as 1,453 events, including 1,230 registry-provider events, with no lost events or buffers. The scoped mutation count was zero as expected because no registry mutation was performed. This validates the real tracerpt registry-event shape only; it is not evidence of registry mutation recall.

The synthetic runner can now include the kernel-registry provider explicitly with `--include-registry`. In one paired 100-file run on the same Windows Server 2022 x64 VM, file/process-only tracing produced 2,365 parsed events and a 434,176-byte ETL; adding registry tracing produced 3,516 parsed events (1,236 registry events) and a 630,784-byte ETL. Both runs matched 109/109 file operations and retained child/first-launch attribution with no lost events or buffers. Wall-clock overhead was 72–73 ms in both runs, so this single small pair does not isolate registry CPU cost; it does show the added system-wide event volume and trace size. No registry mutation was performed.

A post-sequence-parser smoke run with `--bulk-files 1` on the same VM matched 10/10 operations under both methods and retained first-launch 2/2 plus child 2/2 attribution. Its real tracerpt XML contained five kernel process-start events, all with process sequence numbers and no reused PID in that short run. A repeated post-token-parser run also matched 10/10 with full attribution; all five real process-start events carried both token elevation fields (`ProcessTokenElevationType=1`, `ProcessTokenIsElevated=1` in this elevated development context), confirming that the parser consumes the real tracerpt field names.

Three higher-load runs with `--bulk-files 5000` each produced 5,009 expected logical operations. Snapshot matching remained 5,009/5,009 in every run. ETW recall and dropped events varied substantially on the same Windows Server 2022 x64 VM:

| 5,000-file run | ETW matched | Dropped events | Installer attributed | Added wall-clock | ETL bytes | Parsed events | Fallback decision |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| First | 4,918/5,009 | 935 | 4,914/5,005 | 766 ms | 9,920,512 | 54,689 | require snapshot reconciliation |
| Second | 5,009/5,009 | 0 | 5,005/5,005 | 323 ms | 9,617,408 | 54,330 | normalized-trace candidate |
| Third | 4,886/5,009 | 1,270 | 4,882/5,005 | 426 ms | 9,388,032 | 53,206 | require snapshot reconciliation |

Child and first-launch attribution remained 2/2 in all three runs. The second run proves that the workload can complete without loss under favorable conditions, while the first and third prove that loss is repeatable enough that a completeness signal and snapshot reconciliation are mandatory. These are real synthetic measurements on one VM, not production throughput limits.

A fourth 5,000-file run added concurrent file-I/O pressure outside the measured install root: six Python workers continuously rewrote rotating 4 KiB temporary files while both baseline and captured workloads ran. The workers did not write inside the measured root. Snapshot matching remained 5,009/5,009. Baseline wall-clock increased to 6,196 ms and captured wall-clock to 7,114 ms (918 ms added). The system-wide ETL grew to 92,864,512 bytes with 667,216 parsed events and 43,108 dropped events. ETW matched 4,919/5,009 operations and attributed installer operations 4,917/5,005, while child and first-launch attribution fell to 0/2 each because the process-start evidence needed for those roles was lost; the two resulting observations were conservatively unattributed. The report again required snapshot reconciliation. This demonstrates that high concurrent load can degrade not only file-operation recall but also role attribution, and that attribution must degrade conservatively rather than invent ownership.

The same concurrent-load experiment was repeated with `--etw-buffer-size-kb 128 --etw-minimum-buffers 32 --etw-maximum-buffers 512`. Baseline/captured wall-clock was 5,644/6,583 ms (939 ms added), the ETL contained 81,657,856 bytes and 587,412 parsed events, and no events were dropped. Snapshot and ETW both matched 5,009/5,009 operations; installer, child, and first-launch attribution were complete at 5,005/5,005, 2/2, and 2/2. This paired measurement does not prove a production buffer size, but it shows that explicit buffering can materially reduce loss under the same synthetic load and must be part of the WC-50 privilege/resource design.

A pause-boundary smoke run with `--bulk-files 10 --paused-noise-files 3` on the same VM produced 1,504 parsed system-wide events. Every event carried a usable timestamp. The logical pause interval contained 91 kernel events from the temporary create/delete noise and those events were excluded, leaving 1,413 events for comparison. Snapshot and filtered ETW both matched 19/19 operations, first-launch attribution remained 2/2, child attribution remained 2/2, and the capture was complete. This validates timestamp parsing and conservative filtering mechanics only; production pause/resume still needs an explicit capture-state design and real integration evidence.

A small `--script-first-launch` run with tuned buffers and `--bulk-files 1` matched 10/10 operations under both methods with no dropped events. Baseline/captured wall-clock was 12/11 ms on this tiny noisy workload, the trace was 1,048,576 bytes, and tracerpt produced 1,577 parsed events. Installer attribution was 6/6 and ordinary nested-child attribution remained 2/2, but first-launch attribution was 0/2 and the two script-written observations remained unattributed. The real process-start evidence showed `cmd.exe` loaded from `C:\Windows\System32`, outside the install root, with the benchmark installer as parent. Image-path containment therefore did not classify it as first launch, and the conservative script-interpreter rule prevented parentage from silently relabeling its writes as install child activity. The report correctly marked the capture `attribution-ambiguous` and selected `block-automatic-replay`. This is important negative evidence: completeness does not prove role semantics, and production replay must treat script-interpreter or installer-spawned application launches as review boundaries rather than silently relabeling them either install activity or first launch.

A small `--shell-first-launch` run with tuned buffers and `--bulk-files 1` also matched 10/10 operations under both methods with no dropped events. Baseline/captured wall-clock was 237/252 ms because Explorer handoff dominated the tiny workload, the trace was 1,572,864 bytes, and tracerpt produced 5,797 parsed events. Installer attribution was 6/6, ordinary nested-child attribution 2/2, and first-launch attribution 2/2. Real process-start evidence showed the resulting `first-run.exe` process parented by `C:\Windows\explorer.exe`, not by the benchmark installer process tree; the first-run image remained beneath the install root, so image-path evidence still classified it as first launch. The report was `complete` / `normalized-trace-candidate`. This is positive evidence for direct executables launched through the shell, but it does not solve script interpreters, elevated brokers, or cases where the install-root image path is missing/ambiguous.

## Interpretation and capture decision

Snapshot diffing is simple and had complete recall in this controlled scenario, but it cannot distinguish installer, child process, first launch, or unrelated concurrent writes. Every snapshot observation was unattributed.

Kernel file ETW had complete recall and correctly attributed all synthetic roles in the smaller controlled runs, including the nested grandchild through kernel process-start parentage and the first launch through the executable image path beneath the install root. The cost is operational complexity: capture is system-wide, produces far more events than install operations, must be filtered to a controlled scope, and requires exact event semantics. In particular, kernel-file event 12 (`Create`) is an open/create request and must not be treated as proof of file creation; event 30 (`CreateNewFile`) is the useful creation signal in this prototype.

The scale run also shows the cost of broad kernel file tracing: several times the tiny install workload time on this development VM and megabyte-scale system-wide event output. A production design therefore needs bounded buffering, scope filtering before persistence, explicit trace-size/time limits, and cancellation that discards partial traces.

Chosen direction for WC-50 design: use ETW as the primary monitored-install capture mechanism because process attribution is essential, with snapshot reconciliation as the conservative completeness check and fallback. Do not treat either source alone as proof of ownership. The 5,000-file runs demonstrate why this fallback is mandatory: recall can silently drop below completeness, and heavy concurrent load can also remove the process-start evidence needed for role attribution. Missing attribution must remain unattributed or reconciled rather than guessed.

## Incomplete-trace fallback

- Complete trace: eligible for WC-51 normalization as a trace candidate.
- Dropped events, missing capture-finalization state, or missing restart boundary: require snapshot reconciliation; automatic replay remains blocked until reconciliation proves completeness.
- Attribution ambiguity such as script-interpreter first launches: block automatic replay for manual review. Snapshot reconciliation cannot solve this because snapshots contain no process identity.
- Cancelled capture: discard the capture; cancellation must never produce a successful install trace.

## Running the prototype

```powershell
wcleaner-capture-benchmark run-synthetic --root <EMPTY_DIR> --output <REPORT_JSON>
wcleaner-capture-benchmark run-synthetic --root <EMPTY_DIR> --output <REPORT_JSON> --bulk-files 500
wcleaner-capture-benchmark run-synthetic --root <EMPTY_DIR> --output <REPORT_JSON> --bulk-files 5000
wcleaner-capture-benchmark run-synthetic --root <EMPTY_DIR> --output <REPORT_JSON> --include-registry
wcleaner-capture-benchmark run-synthetic --root <EMPTY_DIR> --output <REPORT_JSON> --bulk-files 5000 --etw-buffer-size-kb 128 --etw-minimum-buffers 32 --etw-maximum-buffers 512
wcleaner-capture-benchmark run-synthetic --root <EMPTY_DIR> --output <REPORT_JSON> --bulk-files 1 --script-first-launch --etw-buffer-size-kb 128 --etw-minimum-buffers 32 --etw-maximum-buffers 512
wcleaner-capture-benchmark run-synthetic --root <EMPTY_DIR> --output <REPORT_JSON> --bulk-files 1 --shell-first-launch --etw-buffer-size-kb 128 --etw-minimum-buffers 32 --etw-maximum-buffers 512
wcleaner-capture-benchmark run-synthetic --root <EMPTY_DIR> --output <REPORT_JSON> --bulk-files 10 --paused-noise-files 3
```

The first form defaults to 100 installer bulk files. The root must be absent or empty. The runner creates only fixed synthetic directories beneath it. It starts and stops a uniquely named ETW session, writes a capture session-state JSON marker beside the ETL output, and makes a best-effort session cleanup. ETL/XML output can contain file paths from unrelated system activity because kernel tracing is system-wide; treat those files as sensitive diagnostics and do not commit them.

## Remaining WC-06 gaps

- Registry mutation capture has no mutation-recall measurement and registry observations are not yet part of benchmark ground truth/reports. The parser is conservative: mutation events with unresolved/empty `KeyName`, missing status, failed status, relative paths without a resolvable base, or opened-existing-key dispositions are skipped. Real registry mutation evidence requires a disposable VM because registry mutations must not be tested on this developer machine.
- No real nested installer, reboot/power-loss boundary, or large real installer workload has been measured. Three synthetic 5,000-file runs plus paired concurrent file-I/O runs now exist with varying dropped-event outcomes, but broader CPU/memory pressure variation, production buffer sizing policy, and large real installer evidence are still missing. The recovery marker logic is implemented and smoke-tested, but it is prototype state rather than a production crash-durable journal.
- Wall-clock overhead now has synthetic repeated high-load data points but still needs a real installer fixture corpus before it can guide production limits.
- Event correlation uses kernel process-start parentage and image-path containment for the synthetic first launch. A shell-brokered direct executable outside the installer process tree was still classified correctly from its install-root image path. A measured `.cmd` script launch showed the key ambiguity: installer-spawned script writes could not be distinguished as first launch and are now conservatively unattributed rather than mislabeled install child activity. Token-elevation mismatches now block role inheritance when both sides of the process-start boundary are observed, but real elevated-broker launches, arbitrary non-shell launch brokers, and richer script-interpreter command-line evidence are still unhandled. PID-reuse handling is conservative loss of attribution, not positive identity correlation; production design still needs sequence-aware identity propagation through the full capture pipeline.
- No production capture session, ETW parser, cancellation integration, pause/resume controller, privilege model, or WC-51 normalization integration exists. The cancellation-marker primitive, logical pause filtering, and failure cleanup are prototype measurement behavior only.
