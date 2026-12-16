# Picker action fixture matrix

Consolidated validation evidence for WC-34 picker actions. Except where a row
is explicitly marked as pending current-commit validation, every row was
validated live on this repository's Windows Server 2022 x64 validation
machine against synthetic fixtures; the picker writes a JSON-lines action
log when `WCPICKER_LOG` names a file, so each outcome is machine-checkable
evidence rather than a screenshot claim. These are historical validation
results at the referenced commits, not automatic evidence for later commits.

Build and provenance: validations ran debug-profile builds of
`wcleaner-desktop` (x86_64-pc-windows-msvc) compiled on the validation
machine itself, at the commits referenced in the matrix rows' accompanying
review thread (the cancellation/progress rows at `e69406a` and later). The
harness scripts are Python 3.13 driver scripts committed in this
repository under `validation/picker/` (see its README for fixture setup,
validation hooks, and cleanup): they register the sacrificial uninstall
key, launch the target window, inject physical input, and read the action
log.
This machine is not a resettable VM snapshot — it is the single persistent
validation environment; fixtures are synthetic and self-cleaning by design
rather than snapshot-restored.
Window interaction is driven by real injected input (physical cursor
movement, mouse events, keyboard accelerators) because pointer hit-testing
inside the zgx content area is unreliable on this GPU-less VM; the keyboard
accelerators exercise the same shared action handlers as the buttons.

## Fixture

- Target window: a tkinter utility window titled `WCTargetWindow` running
  from a copied Python distribution inside `C:\WC20Lab\SacrificialApp`, so
  executable-path resolution matches the sacrificial install rather than the
  system Python.
- Registry identity: `HKCU\...\Uninstall\WCSacrificial` with
  `InstallLocation` pointing at the fixture tree — fully reversible, no
  real product is ever mutated.

## Matrix

| Action | Fixture invocation | Expected invariant | Validated outcome |
| --- | --- | --- | --- |
| Drag-resolve | Hold crosshair, drag onto target window, release | Resolves by executable path identity, never window title | Resolved with correct stable identity; ambiguous overlapping installs surface `ambiguous=true` with all candidates; self-resolution refused |
| Open location (L) | Press L on resolved entry | Opens Explorer only if the path still exists | Existing path opens; deleted path is refused as stale |
| Confirmed close (C, two-step) | First C arms, second C confirms | Arm alone never kills; termination uses the typed journaled contract with exact creation-filetime identity; an already-exited process is a stale refusal, never a successful close | Historical: target process terminated only after confirm and recycled-pid same-image identity was refused. Current-commit revalidation is pending because close completion now runs off the picker UI thread and the worker explicitly rejects already-exited targets; `actiontest.py` now fails unless the stale leg logs identity-specific refusal detail without a new false `close_confirm`. |
| Vendor uninstall (U, two-step) | First U arms, second U confirms | Runs the journaled approval-stamped engine path off the UI thread; stale entries refused | Execution state shown while worker runs; journaled operation recorded; stale identity refused before any launch |
| Forced removal scan (F, first step) | Press F on resolved entry | Scan runs on a background thread, UI stays responsive, no mutation before confirm | Fixture byte-identical after arm-only; arm text carries exact count, target-set fingerprint, and concrete bounded target identities (first targets enumerated) |
| Scan cancellation (F during scan) | Press F again mid-scan | Scan cancelled cooperatively; outcome discarded; nothing mutates | On a 26,656-file scan surface: cancel evidence logged, scan never armed, all files intact |
| Forced execution (F confirm) | Press F on armed state | Rescan revalidates the exact target-set fingerprint before any mutation; execution runs off-thread through the approval-stamped journaled engine | 317/317 remnants removed including the registry key; operation journaled `completed`; per-item checkpoints present. Negative controls: fixture intact after arm-only scan; unrelated sentinel file and registry key survive the full run (validated on the small-fixture completion run, operation `picker-forced-removal-8937012b089eefda` journaled `completed`) |
| Execution progress | Observe executing state during a large run | Progress reflects journaled item checkpoints, not faked UI state | State reports completed-of-total read from the operation journal |
| Execution cancellation (F during execution) | Press F mid-execution | Cancellation propagates cooperatively; engine stops at the next item boundary; journal records partial/cancelled, never success | Cancel evidence logged; operation journaled `cancelled` with 70 completed / 2452 pending honestly itemized on a 2522-target run |
| Approval expiry enforcement | Large execution exceeding a fixed 300s window | Worker revalidates approval per item at execution time | Items after expiry correctly rejected as expired (stop-at-first-failure journaled); approval window now scales bounded via `approval_expiration_epoch_seconds` |
| Process details (D) | Press D on resolved entry | Read-only process information; staleness reported | pid/path/user/working-set/command line displayed; exited process reported stale |
| In-app search (S) | Press S on resolved entry | Opens main shell programs module pre-filtered; never network use | Jump validated with the install display name as the query |
| Startup controls (A) | Press A on resolved entry | Opens journaled autoruns module pre-filtered to the install location; read-only in the picker | Jump validated; mutation happens only in that reviewed surface |
| Explorer integration register/unregister | `shell-integration register --approve`, invoke the registered forced-scan command shape against a synthetic exact-path fixture, then `unregister --approve` | Registration is opt-in and approval-gated; removal deletes only WCleaner's exact verb shape, restores the prior shell-menu state, and never changes adjacent or nested foreign handlers | Pending current-commit validation on a resettable Windows VM. Reproducible harness: `validation/picker/shellintegrationtest.py`; opt-in Rust end-to-end test: `shell_integration_round_trip_preserves_foreign_handlers`. Historical pre-hardening evidence is documented in `docs/cli.md`, but exact-shape foreign-content protection still needs a current-commit run. |

## Related WC-33 resolution harnesses

The identity-resolution scripts `shortcuttest.py`, `traytest.py`,
`filedroptest.py`, `trayreturntest.py`, `escapetest.py`, and `multimontest.py` are committed
under `validation/picker/` for the floating-picker scope. They are machine
checkable harnesses, not yet validated outcomes in this matrix: they still
require a Windows run before closure-grade evidence is claimed.
`multimontest.py`
specifically requires two physical monitors with different effective DPI and
exits inconclusive on unsuitable hardware.

## Boundaries

- Multi-monitor/DPI evidence needs hardware this VM does not have. The
  implementation uses physical virtual-screen coordinates and the committed
  mixed-DPI harness is the evidence path, but no positive hardware result is
  claimed here.
- Elevated-window resolution has live integrity-boundary evidence through
  `validation/picker/elevpickertest.py` and commit `713d4aa`: a
  medium-integrity picker survived dragging onto a high-integrity target and
  no unsound title-based match occurred. Independent reruns remain desirable;
  this matrix does not itself revalidate that row.
- Tray-icon resolution currently understands the legacy notification-area
  toolbar shape. Newer/unsupported shell layouts must produce a safe
  unresolved state rather than Explorer attribution; live shell-variant
  evidence remains required.
