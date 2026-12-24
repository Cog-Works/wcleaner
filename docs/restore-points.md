# System restore point preflight

Implementation anchors: `wcleaner_windows::create_uninstall_restore_point_verified`, the typed `CreateRestorePoint` elevated-worker operation, and `wcleaner_engine::execute_vendor_uninstall_with_restore_preflight`.

The restore-point adapter uses the documented `SRSetRestorePointW` begin/end system-change sequence with the `APPLICATION_UNINSTALL` type. It initializes COM security for the System Restore callbacks, loads `srclient.dll` dynamically so server or otherwise unsupported Windows installations fail explicitly, and rejects descriptions that do not fit the API's 256 UTF-16 code-unit buffer rather than truncating them.

## Current guarantees

- Restore-point creation is exposed only as a typed privileged operation, never as arbitrary elevated command execution.
- A successful `SRSetRestorePointW` return is only a request receipt, not proof of protection. Windows may return the previous sequence number with `ERROR_SUCCESS` when restore-point creation is throttled.
- The worker enumerates the read-only WMI `root\default:SystemRestore` inventory before requesting a point and retries enumeration after the request. A point is `verified_new` only when the returned sequence did not exist before and the after-inventory entry exactly matches the requested description, `APPLICATION_UNINSTALL` type, and `BEGIN_SYSTEM_CHANGE` event.
- A sequence already present in the before-inventory is reported as `reused_existing`; an API request that cannot be matched independently is `requested_unverified`. If the before-inventory is unavailable, the request is still attempted as best-effort protection but can never be classified as verified new. Neither reused nor unverified state is reported as newly created protection.
- Disabled System Protection, low disk space, safe mode, timeouts, internal errors, unsupported platforms, and other API failures are fail-closed preflight errors. Failure statuses are taken from `STATEMGRSTATUS.nStatus` when the API provides them.
- Vendor uninstall execution records restore-point evidence in the operation journal before mutation. If preflight fails closed, the operation is journaled as failed with `mutation_started: false` and no vendor uninstall target is executed. A crash before that evidence exists cannot be resumed as vendor execution; because no target has mutated, recovery refuses the ambiguous operation and the caller must start a new uninstall operation.
- In the desktop app a restore point is a choice in the uninstall review, off by default and remembered. Without it none is requested, and the journal says `not_requested` with `protection_created: false`. With it the app requires `verified_new` protection and starts nothing otherwise.
- The default CLI policy requires `verified_new` protection. The CLI `--allow-restore-point-unavailable` flag is the explicit fallback for a caller who has reviewed the risk; it can continue after an honestly reported disabled/failed/reused/unverified preflight, but never after a malformed, internally inconsistent, rejected, or transport-failed worker response. The desktop workflow does not silently apply that fallback.
- Fallback output keeps `protection_created: false` and adds `explicit_fallback: true`, so downstream history does not confuse a requested or reused point with a verified new one.

## Evidence and remaining gaps

Hermetic engine end-to-end tests use scripted worker responses and temporary SQLite journals for successful verification, disabled System Protection, repeated/throttled reuse, failed requests, unverified fallback behavior, boundary rejection/transport failure, and crash-before-preflight recovery. They do not create restore points on the development machine.

No real restore point has been created by this repository on a Windows VM yet. Actual disabled System Protection, 24-hour throttling, WMI visibility timing, server-SKU absence of `srclient.dll`, safe-mode behavior, UAC launch/cancellation, and OS-version differences still require disposable Windows VM evidence. Restore-point enumeration is evidence for creation preflight only; it is not a restore drill and does not prove that Windows can successfully restore the point.
