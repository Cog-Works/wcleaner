# Production-independent installation capture

`wcleaner-capture` is the production-independent capture/session/data crate for WC-50. It is intentionally separate from cleanup planning, approval, recovery, and privileged workflow types: captured records are data inputs that a later product integration must treat as untrusted and revalidate against live machine state before any mutation.

## Interface boundary

The crate exposes four groups of functionality:

- ETW session lifecycle through `CaptureSession::start`, `CaptureSession::stop_and_parse`, and `CaptureSession::cancel`.
- Journaled session-state inspection through `capture_session_state_path`, `inspect_capture_session_state`, and `cancel_capture_session_state`.
- tracerpt XML parsing through `parse_tracerpt_xml_detailed`.
- Data-record conversion through `captured_change_records`.

`CapturedChangeRecord` values contain normalized target identity, raw provider task/event-id evidence, operation classification, optional rename source identity, normalized event time, and attribution evidence. Attribution includes the executing process id plus, only when exactly one observed process lifetime matches, the process sequence number, image path, normalized image identity, exact process start/end times, and parent process evidence. Ambiguous, missing, or outside-lifetime evidence is represented explicitly by `CaptureInstanceCorrelation` instead of guessing.

No record is an executable instruction. File paths, registry paths, value names, image paths, and parent relationships are serialized data only.

## Lifecycle and re-entrancy

A capture writes an `Active` session-state marker before starting the ETW trace. A start failure transitions that marker to `Cancelled` because no capture was established. Successful parsing transitions only a still-active marker to `Finalized`; a concurrent or explicit cancellation is never rewritten as finalized. Malformed, missing-schema, or still-active state is reported as `InterruptedRequiresReconciliation`, never as complete.

Capture paths are deliberately single-use. Starting with an existing state, ETL, or XML path fails instead of overwriting evidence. Callers must choose fresh paths or explicitly reconcile/remove the prior artifacts. `CaptureSession::cancel` is explicit, and the path-based cancellation function can be used by another thread/task that knows the state path. Dropping an active session object makes a best-effort ETW stop/delete, but the journal remains interrupted unless cancellation or finalization succeeded.

## Completeness

`CaptureCompleteness` is conservative:

- `complete` only when the capture finalized and tracerpt reported zero lost events/buffers;
- `incomplete` when finalized data has lost events or buffers;
- `restart-boundary-missing` when the journal still looks active or interrupted;
- `cancelled` when cancellation was journaled, even if the exported events happen to contain the operations.

The lost-event and lost-buffer counts are preserved alongside the state.

## Real ETW validation

Validated on Windows Server 2022 x64 with `wcleaner-capture-probe`, which starts a capture, spawns a child copy of itself after ETW starts, and performs synthetic create/write/rename/delete operations in a disposable temporary directory.

Normal run:

- completeness `complete`, zero lost events/buffers;
- 668 parsed events, 5 scoped records, 861,643 XML bytes;
- one `CreateNewFile` create, two correlated `Write` modifications, one `RenamePath` rename with source identity, and one `DeletePath` delete;
- all 5 records had `unique-process-instance` attribution with process id, sequence number, exact start/end times, image path/identity, and parent process evidence.

Cancellation run:

- cancellation was written after child operations while the capture was still active;
- completeness remained `cancelled` and session state remained `cancelled` after stop/export;
- 630 parsed events and 5 scoped records were still available as evidence, but the capture cannot be mistaken for a complete successful capture.

## Current limits

- The crate does not consolidate repeated write events; consumers receive event-level records with stable event indexes and must consolidate according to their workflow.
- Rename/write source correlation uses observed file-object/file-key identity and intentionally omits ambiguous hard-link cases.
- File operation classification is ETW evidence plus conservative task/event mapping. Namespace-cache `NameCreate`/`NameDelete` events are not treated as authoritative file creation/deletion by themselves.
- Registry parsing and records are implemented, but live registry mutation recall has not been validated on the developer machine because real registry mutation tests require a disposable VM.
- Volume normalization maps DOS drive devices such as `\Device\HarddiskVolumeN` to drive-qualified identities where Windows exposes the mapping. Unmapped devices, mount points, and removable-media edge cases require additional VM qualification.
- No product CLI/engine/workflow integration is included here; that remains a separate lane.
