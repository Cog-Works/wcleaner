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
- A synthetic benchmark runner that uses the current process as the installer and separate helper processes as child, first-launch, and unrelated-noise writers. The child helper launches a nested grandchild writer to exercise process-tree attribution; the first-launch helper is copied beneath the install root and is classified from its process-start image path rather than a manually seeded role.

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

## Interpretation and capture decision

Snapshot diffing is simple and had complete recall in this controlled scenario, but it cannot distinguish installer, child process, first launch, or unrelated concurrent writes. Every snapshot observation was unattributed.

Kernel file ETW also had complete recall and correctly attributed all synthetic roles, including the nested grandchild through kernel process-start parentage and the first launch through the executable image path beneath the install root. The cost is operational complexity: capture is system-wide, produces far more events than install operations, must be filtered to a controlled scope, and requires exact event semantics. In particular, kernel-file event 12 (`Create`) is an open/create request and must not be treated as proof of file creation; event 30 (`CreateNewFile`) is the useful creation signal in this prototype.

The scale run also shows the cost of broad kernel file tracing: several times the tiny install workload time on this development VM and megabyte-scale system-wide event output. A production design therefore needs bounded buffering, scope filtering before persistence, explicit trace-size/time limits, and cancellation that discards partial traces.

Chosen direction for WC-50 design: use ETW as the primary monitored-install capture mechanism because process attribution is essential, with snapshot reconciliation as the conservative completeness check and fallback. Do not treat either source alone as proof of ownership.

## Incomplete-trace fallback

- Complete trace: eligible for WC-51 normalization as a trace candidate.
- Dropped events, missing capture-finalization state, or missing restart boundary: require snapshot reconciliation; automatic replay remains blocked until reconciliation proves completeness.
- Cancelled capture: discard the capture; cancellation must never produce a successful install trace.

## Running the prototype

```powershell
wcleaner-capture-benchmark run-synthetic --root <EMPTY_DIR> --output <REPORT_JSON>
wcleaner-capture-benchmark run-synthetic --root <EMPTY_DIR> --output <REPORT_JSON> --bulk-files 500
```

The first form defaults to 100 installer bulk files. The root must be absent or empty. The runner creates only fixed synthetic directories beneath it. It starts and stops a uniquely named ETW session, writes a capture session-state JSON marker beside the ETL output, and makes a best-effort session cleanup. ETL/XML output can contain file paths from unrelated system activity because kernel tracing is system-wide; treat those files as sensitive diagnostics and do not commit them.

## Remaining WC-06 gaps

- Registry mutation capture is not integrated into the synthetic benchmark runner and has no mutation-recall measurement. The parser is conservative: mutation events with unresolved/empty `KeyName`, missing status, failed status, relative paths without a resolvable base, or opened-existing-key dispositions are skipped. Real registry mutation evidence requires a disposable VM because registry mutations must not be tested on this developer machine.
- No real nested installer, reboot/power-loss boundary, large installer workload, or high-load dropped-event run has been measured. The recovery marker logic is implemented and smoke-tested, but it is prototype state rather than a production crash-durable journal.
- Wall-clock overhead now has a synthetic 500-file data point but still needs a real installer fixture corpus and repeated runs before it can guide production limits.
- Event correlation uses kernel process-start parentage and image-path containment for the synthetic first launch, but does not yet distinguish install-phase execution from post-install first launch or handle process-id reuse, elevated broker boundaries, or script interpreters.
- No production capture session, ETW parser, cancellation path, privilege model, or WC-51 normalization integration exists.
