# Operation contracts and privilege boundaries

Contract version: `2026-12-13.1`  
Implementation anchor: `wcleaner-core` typed records in `crates/core/src/lib.rs`

WCleaner separates discovery, preview, approval, execution, and recovery. GUI and CLI must use the same contracts. No interface accepts or forwards an arbitrary elevated command line, script path, shell fragment, or executable argument list.

## Identity and scope

| Field | Rule |
| --- | --- |
| `OperationPlan.id` | Stable unique operation identifier used in approval, journal, recovery, history, and worker requests. |
| `OperationPlan.module` | Feature module that owns policy; mixed-module plans are not executable as one approval. |
| `OperationPlan.account_scope` | `CurrentUser`, `AllUsers`, or `Machine`. Changing scope is a new plan and invalidates approval. |
| `OperationPlan.targets` | Typed file, directory, registry key/value, or install-entry records only. Parent context visible in review is not implicitly selected. |
| `OperationPlan.requested_by_sid` | Interactive user who requested the plan. Worker execution for another user fails closed. |
| `OperationPlan.fingerprint()` | SHA-256 invalidation fingerprint over the serialized plan. Any target, scope, module, or requesting-user change invalidates prior approval. |
| `Approval` | Short-lived, user-bound approval for exactly one plan fingerprint. It is not reusable after expiry, cancellation, restart, mutation, or scope change. |

## Privilege decision table

| Workflow | Normal UI privilege | Elevated worker allowed | Consent required before mutation | Recovery required before mutation |
| --- | --- | --- | --- | --- |
| Inventory, search, filter, export of non-sensitive metadata | Standard user | No | No | No |
| Open install folder, registry key, publisher link, properties | Standard user shell action | No | No | No |
| Vendor uninstall launch | Standard user first when vendor supports it | Only if the selected vendor operation requires elevation | Yes, after target identity and recovery preflight | Required according to policy; explicit fallback may be interactive-only |
| Registry/file leftover deletion | Never directly in UI | Typed approved target batch only | Yes, item-level or reviewed select-all approval | Per-item backup/quarantine or operation blocked |
| Full registry backup/restore | Never directly in UI | Typed backup/restore operation only | Yes | Verified backup integrity and machine identity |
| File quarantine/restore | Never directly in UI | Typed approved path operation only | Yes for deletion; conflicts reviewed on restore | Verified copy, ACL/hash metadata, original path journal |
| Windows app reset/removal | Supported deployment APIs unelevated when possible | Narrow deployment operation only if required | Yes, with current/all-user scope and data-loss warning | Package state and history journal |
| Autorun add/enable/disable/remove | Standard user for current-user locations only | Narrow typed location operation only if required | Yes | Original value/state snapshot |
| Junk file cleanup | Never directly in UI; a helper with the user's own rights | Never requested; files that Windows protects stay | Yes, exact files with reviewed size and time, then a separate Delete step | None by design: files are deleted for good. Journaled per item; never resumed automatically |
| Browser and history cleanup | Never directly in UI | Only if Windows denies this user the change | Yes, category/item selection | Recoverable removal unless user separately enters irreversible workflow |
| Windows Tools launch | Standard user for tools that do not require elevation | Typed built-in tool ID/options only, re-resolved from the catalog in the worker | Yes for state-changing invocations; UAC consent is separate | Process-start journaled; external tool completion is not recovery or repair evidence |
| Permanent deletion/free-space privacy cleanup | Never as part of routine cleanup | Dedicated typed irreversible operation only | Distinct explicit confirmation after target/media review | Not recoverable by design; interruption temporary-space recovery still required |
| Catalog download/cache/update | Standard user | No | No for download; yes before applying a log to cleanup | Signature, revocation and last-known-good validation |
| Settings import/export | Standard user | No | Import validation prompt | Imported settings cannot carry prior destructive consent |

## Execution contract

1. Discover using read-only adapters.
2. Build a typed `OperationPlan` with evidence and exclusions already applied.
3. Preview target identity, ownership evidence, account scope, protected/skipped items, size, and recovery availability.
4. Obtain a short-lived typed `Approval` from the requesting user.
5. Journal the approved plan before mutation and reserve required backup space.
6. Revalidate target identity and approval fingerprint immediately before each mutating batch.
7. Execute through the narrowest adapter. Use the elevated worker only for operations that cannot be performed safely as the user.
8. Journal per-item checkpoints exactly once. Ambiguous, changed, shared, protected, redirected, or unreadable items are skipped and reported, never guessed.
9. Cancellation leaves an explicit interrupted state. It is never reported as success and never triggers automatic cleanup.
10. Restart recovery resumes only unfinished items and cannot replay completed checkpoints.

## When Windows asks for admin rights

The same helper runs every approved change, with the same approval checks. It starts with the user's own rights unless `plan_needs_admin` finds a target that strictly needs more. That check is read-only: it asks Windows whether this user could make the change.

- No prompt: junk files, files and folders the user can remove and put back, the user's own registry outside the policy keys, their startup entries, browser data, Store apps and own processes.
- Prompt: services, scheduled tasks, machine-wide registry and files, program uninstallers, free-space wipes, traced installers, changes for all users, and anything the check can't prove.

The desktop asks once while its window is open. The first change that needs admin rights starts a standby helper (`crates/windows/src/standby.rs`) behind the Windows prompt. Later changes reuse it:

- It can only start the bundled helper for one operation. It has no other command. Each of those helpers is short-lived and checks the plan, the approval and the targets itself.
- It talks to the window over a local pipe that accepts one connection. The window checks that the process it started is connected. The standby helper checks that the pipe belongs to a program in its own folder, and doesn't let the other side act with its rights.
- It ends when the window closes or crashes. Nothing is stored, so the next start asks again.
- A change that doesn't need admin rights still runs without them.
- It is used only where this user can't change the helper or add files next to it, as in Program Files. From any other folder, such as an unpacked ZIP, Windows asks for every change, because another program could replace the helper after the first prompt.

This is a trade-off the owner chose over a prompt for each change: a program that can already control the WCleaner window could use the rights without a new prompt. The command line keeps asking for each operation.

Backups made without admin rights go to `%LOCALAPPDATA%\WCleaner\BackupVault`. The others stay in `C:\ProgramData\WCleaner\BackupVault`, which only SYSTEM and administrators can open. The helper chooses by the rights it really has. A process with admin rights never uses the user's folder by itself, because any program of that user can write there. Backup Manager lists both when Windows lets it read them.

## Worker boundary

The elevated worker is a short-lived process bound to one requesting user and one approved operation. Its input is a typed `PrivilegedRequest` containing the canonical plan, approval, executing-user SID, and a typed `PrivilegedOperation` such as `CreateRestorePoint`, `BackupRegistryKey`, `QuarantineFile`, or `DeleteApprovedTargets`. Every operation carries the approved operation ID; the authenticated IPC hello separately binds the session to that operation ID, the SHA-256 plan fingerprint, and the requesting-user SID. Validation rejects expired approvals, wrong users, changed or rebound plans, operation-ID mismatches, and file/registry targets outside the approved target set, including a replacement plan whose approval fields were recomputed after approval. Immediately before dispatch the worker validates the typed shape and then revalidates the approval against the worker process token's user SID and the worker's current clock rather than trusting the request's user or timestamp fields. Because validation happens before every item, the approved window is target-count aware: callers use a bounded base-plus-per-target lifetime rather than a fixed five-minute window that large legitimate plans cannot finish. The window remains hard-capped rather than scaling without limit. It has no representation for a command shell and no unauthenticated stdin execution mode, and therefore cannot become a generic elevated execution service.

Worker requests must fail closed when:

- approval is expired, missing, for another operation, or for another user;
- account scope changed after preview;
- target path, registry view, file identity, or package identity changed after approval;
- the operation would mutate outside the approved target set;
- recovery metadata is required but absent or unverified;
- the caller cannot authenticate over the local IPC channel.

## Untrusted data rules

Inventory display names, publisher metadata, install paths, catalog records, browser-extension metadata, and imported trace logs are data. They are never concatenated into shell commands or interpreted as executable instructions. Vendor uninstall commands are launched only through parsed executable/argument representations after ownership and trust checks; maintenance operations supported by Windows Installer use product identity rather than arbitrary command mutation.

Windows Tools uses the same rule with a narrower boundary: privileged requests contain only a validated built-in tool ID plus typed Check Disk volume/mode options. The worker rejects custom tool IDs, reloads the fixed executable/baseline arguments from its own catalog copy, and cannot receive an elevated executable path or free-form argument list. User-defined tools are never sent to the elevated worker; WCleaner validates them as current-user process launches and rejects executables whose application manifests request or auto-acquire elevation. Check Disk repair is limited to explicit drive-letter volumes and the documented `/f` or `/r` mode selected by the typed enum; launch records are process-start evidence, not repair completion.

## Cancellation and restart

Cancellation is a first-class terminal state for the current batch. Already completed item checkpoints remain completed; incomplete items become `Interrupted` or `PendingRestart` as appropriate. Nested cancellation results from a worker or target never mark the item completed, including during restart recovery. Irreversible `JunkFile`, `SecureErasure` and `FreeSpaceWipe` plans are never automatically redispatched by generic resume; they require a fresh reviewed operation with explicit confirmation. A reboot requested by a vendor uninstaller suspends the plan before scanning. On next start, the journal offers continue/postpone/cancel semantics and invalidates approval if any scope or target state changed.

## Storage and privacy

Plans, journal entries, settings, history, and recovery metadata are stored locally in SQLite. Backup payloads live separately in the protected vault. Inventory and traces are never uploaded by default. Inventory file exports default to a minimized, versioned shareable JSON projection; the legacy full `InstallEntry` JSON array requires explicit `--include-private-details` and emits a privacy warning. Exports escape untrusted names in spreadsheet formats.

## Elevated launch boundary

The Windows adapter can launch only the fixed sibling executable `wcleaner-elevated-worker.exe` with the fixed `--ipc <secret-file>` argument shape. The launcher API does not accept an executable path, shell command, script, or caller-controlled argument list. UAC cancellation is mapped to a distinct `ElevatedLaunchError::Cancelled` outcome rather than an execution failure that could be mistaken for completed work. The returned process handle is owned and closed exactly once.

Authenticated IPC uses a loopback-only TCP listener on an ephemeral port. The unelevated caller generates a 256-bit secret with `BCryptGenRandom`, stores it in a per-user temporary file, and starts the worker with that file path. The worker binds `127.0.0.1:0`, writes only the ephemeral port back beside the secret, accepts one loopback connection, deletes the file, requires the protocol-versioned secret/hello, verifies that the worker token user is the hello's requesting user, binds the connection to one operation ID/plan fingerprint/user triple, exits when the client disconnects, and bounds every frame to 8 MiB with whole-message deadlines. The first validated request binds the immutable plan and approval to the session; later requests carry only the typed operation and clock, and the worker re-validates the bound plan/approval before every item. Integration tests exercise wrong-secret rejection, wrong-user hello/request rejection, stale-client-time expiry rejection, rebound-plan rejection, target-type change rejection, bounded-frame/truncation rejection, and correct authenticated typed requests without elevating or mutating the development machine.

The caller waits 35 minutes for operations the worker limits itself, such as vendor uninstallers, and up to seven days for operations whose length depends on data size or an installer, such as free-space wiping. A worker that exits closes the socket and is reported at once. When an exchange ends without a usable answer, the caller reports an unknown outcome and closes the session, so a late reply cannot be read as the answer to another request. A worker report too large for one frame is shortened and marked `response_shortened`; its real status is always kept.

This transport authenticates possession of the per-user session secret; it is not a defense against malware already running as the same user, and loopback TCP does not expose a client SID. The worker opens the secret file once, never through a link, and refuses a file that has another name or holds anything but a secret, so a prepared path cannot make it write to or delete a different file. The worker can verify its own process token against the request, but cannot cryptographically prove which local client connected. Cross-user secrecy therefore still depends on the per-user secret file remaining inaccessible to other users. A named-pipe transport with client impersonation remains the preferred hardening step. UAC cancellation, expiry under a real elevated session, actual multi-user secret isolation, and noninteractive-session behavior still require disposable interactive VM evidence; those paths are not exercised on the development machine.


Restore operations first verify backup integrity and require the backup manifest operation ID to equal the approved privileged operation ID. Backup-producing operations do not run unless the fixed vault can be protected with SYSTEM/Administrators-only inheritable full control.


Vendor uninstall execution is typed to approved install-entry stable IDs, re-resolved from fresh inventory inside the worker rather than accepting client-supplied command text. Launches are suspended until assigned to a process job so completion observation covers descendants; unavailable or incomplete process-tree observation is reported as an unknown outcome, not success. Executable paths are bound to image/publisher trust before launch. The current execution policy is intentionally conservative and fail-closed; it does not make vendor uninstall completion equivalent to cleanup completion.


DeleteApprovedTargets now stages and verifies registry backups for all approved registry targets before any mutation, then executes approved file quarantines and exact registry key/value deletions in order. Install-entry targets are rejected in this operation and must use the separate typed vendor uninstall operation first. A failure stops later targets and reports the completed prefix. `WCLEANER_BACKUP_VAULT` exists only as a local test harness override so integration tests can use disposable vaults; production launchers must not set it.


The contract now has exact per-item registry delete operations in addition to the batch operation. `DeleteRegistryKey` and `DeleteRegistryValue` must exactly match an approved registry target; a value inside a shared key does not authorize deleting its parent key. The engine can connect these operations through the authenticated elevated session so per-item journaling remains outside the worker.
