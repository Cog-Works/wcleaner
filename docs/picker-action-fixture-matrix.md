# Picker action fixture matrix

Consolidated validation evidence for WC-34 picker actions. Every row was
validated live on the resettable test VM against synthetic fixtures; the
picker writes a JSON-lines action log when `WCPICKER_LOG` names a file, so
each outcome is machine-checkable evidence rather than a screenshot claim.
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
| Confirmed close (C, two-step) | First C arms, second C confirms | Arm alone never kills; termination uses the typed journaled contract with exact creation-filetime identity | Target process terminates only after confirm; recycled-pid same-image identity refused |
| Vendor uninstall (U, two-step) | First U arms, second U confirms | Runs the journaled approval-stamped engine path off the UI thread; stale entries refused | Execution state shown while worker runs; journaled operation recorded; stale identity refused before any launch |
| Forced removal scan (F, first step) | Press F on resolved entry | Scan runs on a background thread, UI stays responsive, no mutation before confirm | Fixture byte-identical after arm-only; arm text carries exact count, target-set fingerprint, and concrete bounded target identities (first targets enumerated) |
| Scan cancellation (F during scan) | Press F again mid-scan | Scan cancelled cooperatively; outcome discarded; nothing mutates | On a 26,656-file scan surface: cancel evidence logged, scan never armed, all files intact |
| Forced execution (F confirm) | Press F on armed state | Rescan revalidates the exact target-set fingerprint before any mutation; execution runs off-thread through the approval-stamped journaled engine | 317/317 remnants removed including the registry key; operation journaled `completed`; per-item checkpoints present |
| Execution progress | Observe executing state during a large run | Progress reflects journaled item checkpoints, not faked UI state | State reports completed-of-total read from the operation journal |
| Execution cancellation (F during execution) | Press F mid-execution | Cancellation propagates cooperatively; engine stops at the next item boundary; journal records partial/cancelled, never success | Cancel evidence logged; operation journaled `cancelled` with 70 completed / 2452 pending honestly itemized on a 2522-target run |
| Approval expiry enforcement | Large execution exceeding a fixed 300s window | Worker revalidates approval per item at execution time | Items after expiry correctly rejected as expired (stop-at-first-failure journaled); approval window now scales bounded via `approval_expiration_epoch_seconds` |
| Process details (D) | Press D on resolved entry | Read-only process information; staleness reported | pid/path/user/working-set/command line displayed; exited process reported stale |
| In-app search (S) | Press S on resolved entry | Opens main shell programs module pre-filtered; never network use | Jump validated with the install display name as the query |
| Startup controls (A) | Press A on resolved entry | Opens journaled autoruns module pre-filtered to the install location; read-only in the picker | Jump validated; mutation happens only in that reviewed surface |

## Boundaries

- Multi-monitor/DPI evidence needs hardware this VM does not have.
- Elevated-window resolution cannot be validated from a medium-integrity
  picker on this elevated VM.
