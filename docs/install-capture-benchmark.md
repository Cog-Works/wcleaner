# Installation capture attribution benchmark

`wcleaner-capture-benchmark` is the WC-06 measurement prototype. It compares file-system snapshot differences with Windows kernel file event tracing against deterministic synthetic install operations. It is measurement infrastructure only; it is not connected to monitored setup, uninstall planning, the product CLI, or workflow execution.

## Implemented

- Versioned comparison model for known install operations and observed capture records.
- Metrics for matched/missed operations, unrelated observations, duplicates, unattributed observations, precision/recall, and installer/child-process/first-launch attribution.
- Snapshot observation conversion from the existing deterministic file-tree differencer.
- Windows Event Tracing capture through the built-in `logman` and `tracerpt` tools using `Microsoft-Windows-Kernel-File` plus `Microsoft-Windows-Kernel-Process`.
- Parsing of tracerpt XML, including trace-header `EventsLost` and `BuffersLost` fields.
- Conservative incomplete-trace fallback decisions.
- A synthetic benchmark runner that uses the current process as the installer and separate helper processes as child, first-launch, and unrelated-noise writers. The child helper launches a nested grandchild writer to exercise process-tree attribution.

## Local measurement

The smoke run on Windows Server 2022 x64 used seven expected logical operations: installer-created application directory/two files, one child-process file, one nested grandchild-process file, and first-launch-created user directory/file. It also created an unrelated noise directory/file inside the measured root.

| Measurement | Snapshot diff | Kernel file ETW |
| --- | ---: | ---: |
| Expected operations matched | 7/7 | 7/7 |
| Expected operations missed | 0 | 0 |
| Unrelated observations | 2 | 2 |
| Unattributed observations | 9 | 0 |
| Installer operations attributed | 0/3 | 3/3 |
| Child-process operations attributed | 0/2 | 2/2 |
| First-launch operations attributed | 0/2 | 2/2 |

The same small run measured 10 ms baseline versus 11 ms captured wall-clock time for the tiny write set, so wall-clock overhead was small but within workload noise. The trace required 196,608 bytes and produced 1,027 parsed system-wide events for that tiny install.

A scale run with `--bulk-files 500` produced 508 expected logical operations: 500 installer bulk files plus the bulk directory and the seven base role operations. Both methods matched 508/508 operations, ETW attributed installer 504/504, child 2/2, and first launch 2/2, and no events or buffers were lost. Wall-clock time increased from 47 ms without capture to 218 ms during kernel ETW capture (171 ms added in the second of two runs; the first run added 143 ms). The trace required 1,146,880 bytes and produced about 6,345 parsed system-wide events. These numbers are prototype data points on one Windows Server 2022 x64 VM, not production overhead guarantees.

## Interpretation and capture decision

Snapshot diffing is simple and had complete recall in this controlled scenario, but it cannot distinguish installer, child process, first launch, or unrelated concurrent writes. Every snapshot observation was unattributed.

Kernel file ETW also had complete recall and correctly attributed all synthetic roles, including the nested grandchild through kernel process-start parentage. The cost is operational complexity: capture is system-wide, produces far more events than install operations, must be filtered to a controlled scope, and requires exact event semantics. In particular, kernel-file event 12 (`Create`) is an open/create request and must not be treated as proof of file creation; event 30 (`CreateNewFile`) is the useful creation signal in this prototype.

The scale run also shows the cost of broad kernel file tracing: several times the tiny install workload time on this development VM and megabyte-scale system-wide event output. A production design therefore needs bounded buffering, scope filtering before persistence, explicit trace-size/time limits, and cancellation that discards partial traces.

Chosen direction for WC-50 design: use ETW as the primary monitored-install capture mechanism because process attribution is essential, with snapshot reconciliation as the conservative completeness check and fallback. Do not treat either source alone as proof of ownership.

## Incomplete-trace fallback

- Complete trace: eligible for WC-51 normalization as a trace candidate.
- Dropped events or missing restart boundary: require snapshot reconciliation; automatic replay remains blocked until reconciliation proves completeness.
- Cancelled capture: discard the capture; cancellation must never produce a successful install trace.

## Running the prototype

```powershell
wcleaner-capture-benchmark run-synthetic --root <EMPTY_DIR> --output <REPORT_JSON>
wcleaner-capture-benchmark run-synthetic --root <EMPTY_DIR> --output <REPORT_JSON> --bulk-files 500
```

The first form defaults to 100 installer bulk files. The root must be absent or empty. The runner creates only fixed synthetic directories beneath it. It starts and stops a uniquely named ETW session and makes a best-effort session cleanup. ETL/XML output can contain file paths from unrelated system activity because kernel tracing is system-wide; treat those files as sensitive diagnostics and do not commit them.

## Remaining WC-06 gaps

- Registry capture is not implemented; the prototype covers kernel file events only.
- No real nested installer, reboot boundary, large installer workload, or high-load dropped-event run has been measured.
- Wall-clock overhead now has a synthetic 500-file data point but still needs a real installer fixture corpus and repeated runs before it can guide production limits.
- Event correlation uses kernel process-start parentage for the synthetic nested process, but does not yet handle process-id reuse, elevated broker boundaries, script interpreters, or installer first-launch detection.
- No production capture session, ETW parser, cancellation path, privilege model, or WC-51 normalization integration exists.
