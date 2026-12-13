# System restore point preflight

Implementation anchors: `wcleaner_windows::create_uninstall_restore_point` and the typed `CreateRestorePoint` elevated-worker operation.

The restore-point adapter uses the supported `SRSetRestorePointW` begin/end nested-system-change sequence with the `APPLICATION_UNINSTALL` type. It truncates nothing silently: descriptions longer than the API's 256 UTF-16 code-unit buffer are rejected, and Unicode descriptions are preserved.

## Current guarantees

- Restore-point creation is exposed only as a typed privileged operation, never as arbitrary elevated command execution.
- Begin and end statuses are returned separately with the sequence number.
- API failure and nonzero status are failures; the worker does not claim protection when the call is disabled, throttled, or otherwise unsuccessful.
- The response currently marks `verified_enumerated: false` because the adapter has not yet enumerated System Restore inventory to prove a new visible restore point exists.

## Explicit gaps before WC-15 can close

- No restore point has been created on this development machine; success, disabled System Protection, repeated/throttled requests, and OS differences require disposable VM evidence.
- Restore-point enumeration/verification is not implemented.
- UAC launch/cancellation integration is not implemented.
- Fallback policy (explicit continue versus stop unattended work) is not yet wired into execution planning.
