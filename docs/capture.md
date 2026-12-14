# Production-independent installation capture

`wcleaner-capture` is the production-independent capture/session/data crate for WC-50. It is intentionally separate from cleanup planning, approval, recovery, and privileged workflow types: captured records are data inputs that a later product integration must treat as untrusted and revalidate against live machine state before any mutation.

## Interface boundary

The crate exposes these functionality groups:

- ETW session lifecycle through `CaptureSession::start`, `CaptureSession::pause`, `CaptureSession::resume`, `CaptureSession::stop_and_parse`, and `CaptureSession::cancel`.
- Journaled session-state inspection and interrupted-owner recovery through `capture_session_state_path`, `inspect_capture_session_state`, `cancel_capture_session_state`, and `reconcile_interrupted_capture_session`.
- tracerpt XML parsing through `parse_tracerpt_xml_detailed`.
- Data-record conversion through `captured_change_records`, monitor-exclusion filtering through `captured_change_records_with_exclusions`, and combined monitor conversion options through `captured_change_records_with_options`.
- Optional post-capture file hashing through `attach_post_capture_file_hashes`.

`CapturedChangeRecord` values contain normalized target identity, raw provider task/event-id evidence, operation classification, optional rename source identity, normalized event time, free-form metadata, and attribution evidence. Kernel registry tracerpt events normally leave `Task` numeric, so the parser uses the rendered opcode name (`OpenKey`, `SetValueKey`, and similar) as provider-task evidence when the task text is absent or zero. Registry mutation paths are resolved conservatively from explicit `KeyName` data when present, otherwise through successful open/create `KeyObject`/`BaseObject` handle identity observed in the same trace. Relative opens are resolved only when the base object already has a resolved path, and object-to-path identity is dropped when the observed open-handle count returns to zero so a later object-address reuse is not guessed. Mutations whose key object was opened before tracing, was never resolved, or was already closed are omitted rather than guessed. Attribution includes the executing process id plus, only when exactly one observed process lifetime matches, the process sequence number, image path, normalized image identity, exact process start/end times, parent process evidence, and process token elevation type/elevated-state evidence when tracerpt exposes it. Ambiguous, missing, or outside-lifetime evidence is represented explicitly by `CaptureInstanceCorrelation` instead of guessing. When both sides of a parent-child process-start boundary expose token elevation evidence and it differs, the parent chain is treated as unresolved: process-tree inclusion must not cross an observed privilege boundary, and recursive process exclusions must not silently cross it either. Exact parent process-sequence evidence takes precedence over reused-PID lifetime matching, so a token-incompatible exact parent cannot be bypassed by substituting an older compatible instance of the same PID. Missing token evidence is preserved as absent data rather than treated as proof either way.

Pathless file write/rename correlation uses file-key namespace identity plus handle-specific file-object evidence. `SetLinkPath` is a namespace `Create` record for the new hard-link path and adds that path to file-key identity. While multiple names survive for one file key, pathless writes prefer the open handle's file-object path because file-key identity alone cannot prove which link was used; object mappings are still only fallback evidence because addresses can be reused and object close events are intentionally not collected for noise reduction. `NameDelete`/`DeletePath` events remove only the deleted link/name from file-key identity, so deleting one hard-link name does not erase surviving names and a rename does not make pre- and post-rename names permanently ambiguous. Captured file targets are normalized through drive-device mapping and long-name expansion of existing ancestors without resolving the final path as a symbolic link; this lets short `ADMINI~1`-style handle paths compare correctly even when the mutated leaf was deleted before conversion.

Registry operation classification is deliberately asymmetric. A successful `CreateKey` event with new-key disposition (`1`) is key `Create`; an opened-existing disposition is not creation. `SetValueKey` is normally `Modify` because the event does not prove whether that value existed before capture. The one conservative exception is exact lifetime evidence: when the containing key, or an ancestor of it, was verifiably created earlier in the same capture, the first observed write to each value beneath it could not have pre-existed the capture and is classified as `Create`; repeated writes to that same value remain `Modify`. Observed deletion of that created key or an ancestor removes the inference unless a later captured create re-establishes it; an unresolved delete-key event conservatively invalidates all currently inferred key creations because capture cannot prove which key was removed. All other value writes remain `Modify` and require review/revalidation.

Registry scope and exclusion roots accept kernel/normalized forms such as `HKEY_USERS\<sid>` as well as operator-facing `HKCU`/`HKEY_CURRENT_USER` aliases. The aliases are expanded through the current process token SID before identity comparison because kernel capture events identify the current-user hive as `HKEY_USERS\<sid>`; if the SID cannot be resolved the alias remains unmatched rather than guessed.

No record is an executable instruction. File paths, registry paths, value names, image paths, and parent relationships are serialized data only.

## Monitor exclusions

`CaptureRecordExclusions` is an optional record-conversion filter, not an ETW kernel filter. File and registry exclusion roots use normalized exact-or-descendant identity matching, so sibling names sharing a string prefix do not match. A file rename is excluded when either its destination or recoverable source identity is inside an excluded file subtree. Process exclusions accept exact normalized image paths or filename-only image names such as `cmd.exe`; an exact match excludes records attributed to that process and recursively excludes descendants when parent process-id/sequence evidence resolves unambiguously.

Filtering is deliberately conservative. Records with missing process ids, no observed process start, missing event timestamps, outside-lifetime evidence, overlapping lifetimes, or unresolved ancestors are retained rather than guessed into an exclusion. Exclusions also do not change event capture, tracerpt XML content, lost-event accounting, or completeness: the raw ETL/XML artifacts can still contain system-wide events for the excluded process/path. They are a monitor noise/policy control for converted data records, not proof that excluded data was never written to raw capture artifacts. Consumers with privacy requirements must manage raw artifact retention explicitly.

## Process monitor scope options

`CaptureRecordProcessScope` is an optional conversion-time inclusion control for a monitor root process. `root_process_id` identifies the installer/monitor root observed inside the capture, and `include_descendants` chooses between process-only and process-tree monitoring. `captured_change_records_with_options` returns a `CaptureRecordConversion` containing the records plus input/exclusion/process-scope counts and a root-resolution report, so consumers can distinguish filtering from an empty capture.

The implementation is deliberately fail-closed. The root process id must resolve to exactly one observed process-start instance in the capture. If the process started before capture, no start was observed, or PID reuse produced multiple observed instances, conversion returns zero process-scoped records and reports `no-observed-start` or `ambiguous-process-instances` rather than guessing. Descendant inclusion uses the same process sequence/lifetime parent evidence as attribution, including the token-privilege boundary rule above; records with missing process ids, missing observed starts/timestamps, overlapping lifetimes, unresolved parents, or ancestors outside the root tree are excluded from a positive inclusion scope. This is the inverse of exclusion semantics: ambiguous evidence is retained for exclusions because removal must not be guessed, but omitted for positive inclusion because membership must not be guessed.

Like monitor exclusions, process scope is conversion-time filtering only. It does not reduce system-wide ETW collection or remove unrelated events from raw ETL/XML artifacts. Product integrations must surface the conversion report and manage raw artifact retention separately.

`captured_process_instances` exposes every uniquely observed process lifetime as immutable data, including processes that never produced a file or registry mutation. Each instance carries the process id, optional process sequence number, image path and normalized image identity, exact observed start/end times, parent process id/sequence evidence, and token elevation evidence when tracerpt exposes it. This is the capture-layer evidence interface needed for consumers to reason about initial application launch or process trees. It deliberately does not classify a process as installer, first launch, unrelated, or product-owned: those are consumer policy decisions and must revalidate current machine state. Processes already running before capture have no observed start event and therefore produce no instance; PID reuse produces separate instances only when separate starts were observed.

## Post-capture file hash metadata

The metadata key `post_capture_file_sha256` is the WC-53 reconciliation convention for file content at the end of capture. When present, its value must be exactly 64 lowercase ASCII hexadecimal characters encoding the SHA-256 digest of the regular file's bytes. `attach_post_capture_file_hashes` adds it only to file records whose operation is `Create` or whose operation is a `Rename` destination, and only when the target still exists as a regular non-symlink file and can be read. It streams file content rather than loading whole files into memory.

The helper must run immediately after `stop_and_parse` and before the consuming workflow stores or acts on the records. If it is delayed, the digest may describe post-capture user or unrelated-process modification rather than installer output; consumers must therefore treat it as capture evidence, not proof. A missing key means no hash evidence is available (for example because the file was renamed away, deleted, absent, a directory, a symlink, or unreadable) and reconciliation must use the conservative existence/identity fallback. WC-51 trace normalization retains this exact metadata key, and shared normalized-trace validation rejects values that are not canonical lowercase SHA-256 hex.

## Lifecycle and re-entrancy

A capture writes an `Active` session-state marker before starting the ETW trace. A start failure transitions that marker to `Cancelled` because no capture was established. Successful parsing transitions only a still-active marker to `Finalized`; a concurrent or explicit cancellation is never rewritten as finalized. Malformed, missing-schema, still-active, or still-paused state is reported as `InterruptedRequiresReconciliation`, never as complete.

`pause` and `resume` are idempotent while the session remains active. Pause first journals a nanosecond-precision UTC boundary and then stops the active collector; resume starts a new collector segment at `<original>.segment-N.etl` and journals the resume boundary. `stop_and_parse` passes all segments to tracerpt in order. This segmentation is deliberate: restarting the same file-backed collector path did not produce a parseable continuous log in validation, while independent segment files merge correctly. Events are therefore not written to the capture at all while the collector is paused. As a second layer of defense, parsed events whose timestamps fall inside journaled pause intervals are excluded from `CaptureRecording.trace`; the count is exposed as `paused_events_excluded` because stop/start transitions can race buffered system-wide events. A lifecycle transition error fails closed by stopping/deleting the collector and attempting to journal cancellation rather than continuing with inconsistent state.

Pause boundaries are data that consumers must preserve and surface. A finalized paused capture can be `complete` for the active capture intervals, but it is not evidence about what happened while the user intentionally paused monitoring; automatic replay policy must account for that distinction.

Cooperating capture state transitions are serialized through a sibling `<state>.lock` file. Startup holds that lock across the artifact-exists check, initial journal write, and `logman` create attempt so concurrent cooperating starts cannot both pass the freshness check and overwrite one another's journal; cancellation/finalization lock their read-modify-write transitions. Journal updates are written to a same-directory temporary file and then replace the prior state file, so a writer crash cannot expose partially written JSON. This is cooperative local hardening, not protection against non-cooperating local writers or a power-loss durability guarantee.

Capture paths are deliberately single-use. Starting with an existing state, ETL, or XML path fails instead of overwriting evidence. Callers must choose fresh paths or explicitly reconcile/remove the prior artifacts. `CaptureSession::cancel` is explicit, and the path-based cancellation function can be used by another thread/task that knows the state path. Dropping an active session object makes a best-effort ETW stop/delete, but the journal remains interrupted unless cancellation or finalization succeeded.

`reconcile_interrupted_capture_session` is the explicit owner-death/power-loss recovery boundary. For a valid interrupted journal it stops the one journaled ETW session if that kernel session is still running, makes best-effort collector deletion, verifies the session is no longer running, and then journals `Cancelled` so the partial artifacts can never be mistaken for a complete capture. A missing kernel session is accepted because that is the expected post-reboot/power-loss shape. The ETL/XML/state artifacts are preserved for caller-managed forensic inspection or deletion. Malformed journals fail closed without rewriting evidence or guessing which system trace to stop; reconciliation of a terminal journal is an idempotent no-op.

## Completeness

`CaptureCompleteness` is conservative:

- `complete` only when the capture finalized and tracerpt reported zero lost events/buffers;
- `incomplete` when finalized data has lost events or buffers;
- `restart-boundary-missing` when the journal still looks active or interrupted;
- `cancelled` when cancellation was journaled, even if the exported events happen to contain the operations.

The lost-event and lost-buffer counts are preserved alongside the state. Independent tracerpt trace-header loss counts are summed rather than taking a maximum, so multi-segment pause/resume captures cannot underreport loss in one segment.

## Resource limits

`CaptureSessionConfig` carries explicit `CaptureResourceLimits`. The default bound is 128 MiB of exported tracerpt XML and 1,000,000 parsed events; callers can choose different nonzero limits, but zero is rejected before a capture starts. `stop_and_parse` checks the XML byte length before reading it, reads at most the configured byte bound, and rejects event counts above the configured event bound. A resource-limit failure is fail-closed: because finalization is not reached, the journal remains interrupted/restart-boundary-missing rather than complete.

These limits bound capture XML input and in-memory event expansion during parsing. They do not retroactively cap disk already consumed by the active ETL or tracerpt's own conversion working set; callers must still choose capture duration/scope conservatively.

`CaptureBuffering::default()` is an evidence-informed production starting point: 128 KiB ETW buffers with 32 minimum and 512 maximum buffers. This maps to logman `-bs 128 -nb 32 512`. The 32 minimum buffers reserve about 4 MiB before capture; the maximum permits growth to about 64 MiB of buffer capacity under sustained load. The 128/32/512 shape was selected because the WC-06 5,000-file concurrent synthetic measurement completed without event loss using those explicit settings, while default-shaped kernel buffering repeatedly lost events under similar load. This is a loss-reduction policy, not a completeness guarantee: heavy installer or system load can still exhaust buffers, and any nonzero loss remains an incomplete capture. Callers can override any field, or use `CaptureBuffering::system_default()` to leave logman/ETW system defaults unconfigured.

Provider keywords are also minimized to the event families consumed by capture conversion rather than enabling every kernel-provider keyword: file uses `0x1e90` (filename, create/open object naming, write, delete-path, rename/set-link-path, create-new-file), process uses `0x10` (process lifetime), and registry uses `0x7301` (open/create/close key identity plus delete-key/set-value/delete-value mutations). This materially reduces unrelated system noise, ETL/XML size, parsing cost, and diagnostic privacy exposure. It is not machine-scope isolation: raw captures can still contain matching mutation events from unrelated processes anywhere on the system, so consumers must continue to filter scope conservatively and protect raw artifacts.

## Real ETW validation

Validated on Windows Server 2022 x64 with `wcleaner-capture-probe`, which starts a capture, spawns a child copy of itself after ETW starts, and performs synthetic create/write/rename/delete operations in a disposable temporary directory.

Normal run:

- completeness `complete`, zero lost events/buffers;
- 90 parsed events, 7 scoped records, 125,420 XML bytes;
- two `CreateNewFile` creates, three correlated `Write` modifications, one `RenamePath` rename with source identity, and one `DeletePath` delete;
- one remaining created file carried `post_capture_file_sha256` `ef8bfbff5b29225933d6110db9255f052cc8a57d4178abaa669517b5fae97043`, matching the SHA-256 of the probe's persistent content; the renamed-away create and deleted rename destination correctly had no hash;
- all 7 records had `unique-process-instance` attribution with process id, sequence number, exact start/end times, image path/identity, and parent process evidence.

Cancellation run:

- cancellation was written after child operations while the capture was still active;
- completeness remained `cancelled` and session state remained `cancelled` after stop/export;
- 115 parsed events and 7 scoped records were still available as evidence, including one post-capture hash, but the capture cannot be mistaken for a complete successful capture.

Interrupted-owner reconciliation validation on Windows Server 2022 x64 terminated victim probe processes without running `Drop`, leaving valid `Active` journals and partial ETL artifacts:

- with the kernel trace still running after owner termination, `logman query -ets` confirmed the journaled session before reconciliation; `reconcile_interrupted_capture_session` stopped it, left no running session with that name, preserved the partial ETL, and rewrote the journal to terminal `cancelled`;
- after pre-stopping the kernel trace to approximate the post-reboot/power-loss shape, reconciliation accepted the missing kernel session, preserved the partial ETL, and again rewrote the journal to terminal `cancelled`;
- a second reconciliation in both cases was an idempotent `cancelled-discard` no-op;
- no XML existed because parsing never ran, and unit evidence confirms malformed interrupted journals fail closed without rewriting evidence or guessing a trace identity.

This validates owner-process termination and the missing-kernel-session boundary expected after reboot/power loss. It is not evidence that journal or ETL bytes survive actual storage corruption caused by power loss.

Before provider minimization, post-locking/atomic-journal validation on Windows Server 2022 x64 repeated both real probe modes successfully: the normal run finalized as `complete` with zero lost events/buffers, 606 parsed events, 7 scoped records, 1 post-capture hash, and zero pause exclusions; the cancellation run remained `cancelled` with zero lost events/buffers, 734 parsed events, 7 scoped records, 1 post-capture hash, and zero pause exclusions.

Monitor-exclusion validation on Windows Server 2022 x64 used a real ETW probe with the production default buffering policy and three synthetic subtrees:

- completeness `complete`, zero lost events/buffers, status `finalized`, 986 parsed events, and 1,412,642 XML bytes;
- before filtering there were 19 scoped-target records: 7 beneath `process-excluded` from a nested `powershell.exe -> wcleaner-capture-probe.exe` writer chain, 2 beneath the `path-excluded` file, 7 beneath the `included` control subtree, and 3 directory-root creates;
- excluding filename `powershell.exe` plus the `path-excluded` file root removed exactly 10 records: the 7 nested-writer operations, the 2 operations on the excluded file, and the excluded directory-root record itself;
- all 7 included control file operations plus the included directory root remained, including one post-capture hash;
- the pre-created `process-excluded` directory record survived because it was created by the unexcluded parent before the excluded process started, confirming that process exclusion is evidence-based rather than a disguised path filter.

Unit evidence additionally covers file/registry sibling-prefix boundaries, exact process image paths, recursive descendant exclusion, and conservative retention of unattributed records.

Process-scope validation on Windows Server 2022 x64 used a real ETW probe with the production default buffering policy in which `powershell.exe` spawned a probe process that spawned the actual writer beneath `process-scope`, while an unrelated writer concurrently wrote 80 distinct files beneath `outside-scope`:

- completeness `complete`, zero lost events/buffers, 2,045 parsed events, and five observed process instances all carrying token evidence;
- raw process evidence confirmed the exact nested `powershell.exe -> probe supervisor -> writer` chain, and the unrelated writer overlapped the nested writer's lifetime;
- before process-scope filtering there were 409 scoped-target records: 7 nested-writer lifecycle records beneath `process-scope` and 402 unrelated records beneath `outside-scope` (the noise writer's rapid create/two-write/rename/delete lifecycle plus its persistent file);
- process-tree scope rooted at the observed `powershell.exe` process retained exactly the 7 nested-writer records and removed all 402 unrelated concurrent-write records;
- process-only scope rooted at the same process retained zero records and excluded all 409 because PowerShell itself did not directly write the files, confirming that descendant operations are not accidentally included in process-only mode;
- root resolution was `resolved` with exactly one observed root process instance.

This probe validates nested process-tree membership, rapid operation capture under concurrent unrelated-write load, and unrelated-write exclusion at this synthetic scale. It is not a large real-installer throughput benchmark; broader scale/loss measurement remains required.

Unit evidence additionally covers root-only versus tree inclusion, no-observed-root and ambiguous-PID-reuse fail-closed behavior, and exclusion of descendants whose parent evidence is outside the root tree.

Hard-link lifecycle validation on Windows Server 2022 x64 used a disposable capture-probe tree: create/write `hardlink-source.txt`, create `hardlink-link.txt` with `std::fs::hard_link`, append through the link, delete the link, then append through the surviving source. The capture completed with zero lost events/buffers across 79 system-wide events and produced exactly 6 scoped records in order: source create, source modify, `SetLinkPath` link create, link modify, link delete, and post-unlink source modify. The link write was correlated through handle-specific file-object evidence even though the object address had previously been reused, and its short `ADMINI~1` path was expanded through existing ancestors after the link leaf had already been deleted. A normal-file regression probe remained complete with 89 events and the same expected 7-record create/write/rename/delete lifecycle. This validates the synthetic hard-link namespace lifecycle on one VM; it does not prove all multi-name, object-reuse, or filesystem-filter behavior.

Production-buffer validation before keyword minimization on Windows Server 2022 x64 used the product `trace capture-run` path with file/process/registry providers and a synthetic installer that remained alive for about eight seconds after writing. Live `logman` inspection showed the active session using 128 KiB buffers; the completed capture had zero lost events/buffers across 59,740 system-wide events and produced the expected 7 scoped records with 2 post-capture hashes. A separate approximately fifteen-second variant reached 187,764,433 tracerpt XML bytes and correctly failed closed at the configured 134,217,728-byte XML resource limit. Together these probes showed that buffering reduced loss in the measured workload but did not remove the need for provider/scope minimization, bounded capture duration, and XML/ETL resource limits.

Provider-minimization validation on the same platform repeated the approximately fifteen-second product capture with live `logman` inspection confirming file `0x1e90`, process `0x10`, registry `0x7301`, and 128 KiB buffers. The capture completed with zero lost events/buffers across 18,028 system-wide events and still produced the expected 7 scoped records with 2 post-capture hashes instead of exceeding the XML resource limit. A quick mixed file+HKCU capture completed zero-loss with 680 events, 5 automatic file records, 2 review registry records, and 2 hashes. In the production-default probes above, keyword minimization reduced the normal probe from 587 to 90 parsed events and the concurrent process-scope probe from 12,268 to 2,045 parsed events; subsequent file-key lifecycle correlation then recovered the second rapid write modification as well, so these runs capture the full expected synthetic event-level lifecycle. These are paired implementation-validation data points on one VM, not throughput guarantees.

Live registry-mutation recall validation on Windows Server 2022 x64 used the capture probe's disposable `HKCU\Software\WCleanerCaptureProbe\<pid>-<timestamp>` subtree. The probe performed key/value creation, a repeated same-value modification, child key/value creation, value deletion, child-key deletion, and root-key deletion through `reg.exe`; the capture completed with zero lost events/buffers across 1,221 system-wide events and produced exactly 9 scoped records in the expected sequence: root key create, `InstallDir` create, `InstallDir` modify, child key create, `ChildValue` create, `Temporary` create, `Temporary` delete, child key delete, and root key delete. Paths were resolved through open/create key-object identity under `HKEY_USERS\<sid>` even though the operator-facing scope used `HKCU`; querying the root after the probe returned not found, confirming the disposable fixture removed itself. This validates synthetic live registry mutation recall on this VM, not broad real-installer registry behavior or keys opened before tracing.

Pause/resume validation on Windows Server 2022 x64 used a synchronized child process whose lifetime began before the pause and continued after resume:

- completeness `complete`, zero lost events/buffers, status `finalized`, and exactly two journaled lifecycle boundaries (`pause` then `resume`);
- two independent ETL inputs (`capture.etl` and `capture.segment-1.etl`) merged into 263,174 XML bytes and 121 parsed events;
- the before-pause and after-resume target files each produced exactly one `CreateNewFile` and one `Write` record; the synchronized during-pause target produced zero records and zero occurrences in the merged raw XML;
- `paused_events_excluded` was 68, representing conservative removal of unrelated system-wide events in the stop/start boundary transition rather than target operations;
- all four before/after records retained the same `unique-process-instance` attribution (process id 7856, sequence 77627) across the segment boundary, proving process lifetime evidence survived merged input parsing;
- the two surviving created files received post-capture hashes.

## Current limits

- The crate does not consolidate repeated write events; consumers receive event-level records with stable event indexes and must consolidate according to their workflow.
- Hard-link/multi-name correlation is validated only for the synthetic lifecycle above. Writes through surviving multiple names depend on fresh handle-specific file-object evidence; missing open evidence, object-address reuse without a fresh open, nonlocal namespace operations, and filesystem-filter/driver behavior can still force conservative omission.
- File operation classification is ETW evidence plus conservative task/event mapping. Namespace-cache `NameCreate`/`NameDelete` events are not treated as authoritative file creation/deletion by themselves.
- Registry live mutation recall is validated only for the disposable synthetic lifecycle above; broad real-installer registry behavior, keys or values opened before tracing, cross-user hive redirection, and large-scale registry noise remain open.
- Volume normalization maps DOS drive devices such as `\Device\HarddiskVolumeN` to drive-qualified identities where Windows exposes the mapping. Captured file targets expand Windows 8.3 short-name components in existing ancestors without resolving the final path as a symbolic link, while file scope and exclusion roots are canonicalized through their longest existing ancestor, so short forms such as `ADMINI~1` and long forms such as `Administrator` compare as the same directory even when the captured leaf no longer exists. Unmapped devices, mount points, removable-media edge cases, and short aliases inside components that never existed during conversion require additional VM qualification.
- Pause boundaries have nanosecond-precision wall-clock timestamps, but ETW timestamp ordering is still subject to kernel clock granularity and buffered-event ordering. Boundary events are therefore excluded conservatively rather than exact-cut guarantees.
- Pausing reduces active capture and raw paused-interval data, but pause/resume creates additional ETL artifacts and tracerpt input size; resource limits still apply to the merged exported XML.
- Exclusions and process-scope options are conversion-time filters only; they do not prevent raw system-wide ETW artifacts from containing excluded or out-of-scope process/path events. Product deletion/minimization of raw artifacts and user-facing process/exclusion options remain product-lane decisions.
- No product CLI/engine/workflow integration is included here; that remains a separate lane.
