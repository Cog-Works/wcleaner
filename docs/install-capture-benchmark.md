# Installation capture attribution benchmark

`wcleaner-capture-benchmark` is the WC-06 measurement prototype. It compares file-system snapshot differences with Windows kernel file event tracing against deterministic synthetic install operations. It is measurement infrastructure only; it is not connected to monitored setup, uninstall planning, the product CLI, or workflow execution.

## Implemented

- Versioned comparison model for known install operations and observed capture records.
- Metrics for matched/missed operations, unrelated observations, duplicates, unattributed observations, precision/recall, and installer/child-process/first-launch attribution.
- Snapshot observation conversion from the existing deterministic file-tree differencer.
- Windows Event Tracing capture through the built-in `logman` and `tracerpt` tools using `Microsoft-Windows-Kernel-File`.
- Parsing of tracerpt XML, including trace-header `EventsLost` and `BuffersLost` fields.
- Conservative incomplete-trace fallback decisions.
- A synthetic benchmark runner that uses the current process as the installer and separate helper processes as child, first-launch, and unrelated-noise writers.

## Local measurement

The smoke run on Windows Server 2022 x64 used six expected logical operations: installer-created application directory/two files, one child-process file, and first-launch-created user directory/file. It also created an unrelated noise directory/file inside the measured root.

| Measurement | Snapshot diff | Kernel file ETW |
| --- | ---: | ---: |
| Expected operations matched | 6/6 | 6/6 |
| Expected operations missed | 0 | 0 |
| Unrelated observations | 2 | 2 |
| Unattributed observations | 8 | 0 |
| Installer operations attributed | 0/3 | 3/3 |
| Child-process operations attributed | 0/1 | 1/1 |
| First-launch operations attributed | 0/2 | 2/2 |

The same run measured 6 ms baseline versus 6 ms captured wall-clock time for the tiny write set, so wall-clock overhead was below timer/workload noise. The trace still required 139,264 bytes and produced 711 parsed system-wide events for that tiny install. No events or buffers were lost in the run. These numbers are a prototype data point, not a production overhead guarantee.

## Interpretation and capture decision

Snapshot diffing is simple and had complete recall in this controlled scenario, but it cannot distinguish installer, child process, first launch, or unrelated concurrent writes. Every snapshot observation was unattributed.

Kernel file ETW also had complete recall and correctly attributed all synthetic roles. The cost is operational complexity: capture is system-wide, produces far more events than install operations, must be filtered to a controlled scope, and requires exact event semantics. In particular, kernel-file event 12 (`Create`) is an open/create request and must not be treated as proof of file creation; event 30 (`CreateNewFile`) is the useful creation signal in this prototype.

Chosen direction for WC-50 design: use ETW as the primary monitored-install capture mechanism because process attribution is essential, with snapshot reconciliation as the conservative completeness check and fallback. Do not treat either source alone as proof of ownership.

## Incomplete-trace fallback

- Complete trace: eligible for WC-51 normalization as a trace candidate.
- Dropped events or missing restart boundary: require snapshot reconciliation; automatic replay remains blocked until reconciliation proves completeness.
- Cancelled capture: discard the capture; cancellation must never produce a successful install trace.

## Running the prototype

```powershell
wcleaner-capture-benchmark run-synthetic --root <EMPTY_DIR> --output <REPORT_JSON>
```

The root must be absent or empty. The runner creates only fixed synthetic directories beneath it. It starts and stops a uniquely named ETW session and makes a best-effort session cleanup. ETL/XML output can contain file paths from unrelated system activity because kernel tracing is system-wide; treat those files as sensitive diagnostics and do not commit them.

## Remaining WC-06 gaps

- Registry capture is not implemented; the prototype covers kernel file events only.
- No real nested installer, reboot boundary, large installer workload, or high-load dropped-event run has been measured.
- Wall-clock overhead is below noise at the current tiny workload and needs a larger fixture corpus.
- Event correlation does not yet use parent/child process trees or network/knowledge of installer first launch.
- No production capture session, ETW parser, cancellation path, privilege model, or WC-51 normalization integration exists.
