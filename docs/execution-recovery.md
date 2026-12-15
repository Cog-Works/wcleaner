# Execution and interruption recovery

Implementation anchors: `wcleaner-engine` and `wcleaner-storage`

The execution engine is the shared planning/checkpoint/recovery layer for CLI and GUI callers. Typed destructive executors exist for approved file/registry/startup/browser/vendor operations, while disposable-VM destructive validation remains incomplete.

## Current rules

- An operation starts only after the typed approval validates against the exact plan fingerprint, account scope, requesting user, operation ID, and expiry.
- The approved plan and all planned target rows are committed before execution starts.
- Each target transitions pending → in-progress → completed/failed through journaled SQLite checkpoints.
- Cancellation is checked before the next target; a cancelled operation is never reported as successful.
- Failed targets require review and are not automatically resumed.
- Startup reconciliation marks durable in-progress items interrupted once and marks a running operation interrupted. Executors connected later must be idempotent and must revalidate target identity before retrying because storage cannot prove whether a process crashed immediately before or immediately after an external mutation.
- `wcleaner-cli recover reconcile --database PATH` performs the startup reconciliation pass and prints the recovered operations as JSON.

## Remaining safety gates

The engine does not yet run vendor uninstallers, delete files, alter registry data, or change startup entries. Real executors must first enforce exact approved-target revalidation, backup verification, low-disk preflight, cancellation propagation, account scoping, and the typed elevated-worker boundary.


The engine includes an `ElevatedItemExecutor` that maps exact targets to typed worker operations while retaining per-item checkpoints outside the worker.

The engine now supports approved restart resume: interrupted or pending-restart operations reload their stored plan, require a fresh valid approval, skip completed item checkpoints, retry interrupted/pending items once, and journal cancellation/failure separately. A unit test proves completed items are not executed twice after restart. Executors must remain idempotent; file quarantine already returns the existing verified backup when the source disappeared after a crash.


`recover plan --operation-id <id>` is the read-only review companion to resume. It uses `ReadOnlyStore` without creating/migrating/writing the database and prints the exact journaled plan, current item states, and recomputed plan fingerprint before the operator passes `--approve`. `--database` now defaults to the same `%LOCALAPPDATA%\WCleaner\history.db` path as other recovery commands. Synthetic SQLite evidence on Windows Server 2022 x64: an interrupted one-file plan printed one target with a 64-character fingerprint and `read_only: true`; an unknown operation exited 4 as structured `target_invalid`.

`wcleaner-cli recover resume` now exposes approved restart recovery. It requires `--approve`, reloads the journaled plan, creates a short-lived current-user approval, uses the typed elevated executor, and refuses closed before touching the database when approval is absent. Locally verified: omitting `--approve` fails before opening or mutating the database.

File quarantine execution now treats post-uninstall targets that are already absent as journaled no-ops (`already_absent`) instead of failures. This is intentional for vendor-uninstall cleanup races and remains idempotent; registry/shared targets are unchanged.

Vendor-uninstall operations are deliberately not blindly resumed: if interruption leaves an install entry without a completed checkpoint, resume now fails closed for manual review because the vendor outcome is unknown and rerunning the uninstaller may not be idempotent. The operation remains `interrupted`, no target executes, and ordinary file/registry leftovers still resume idempotently. Unit evidence covers the no-mutation refusal path.

File quarantine retry behavior is now stronger: once a verified backup exists for an operation item, a retry deletes any remaining source using that original backup instead of overwriting the backup with a partial post-crash source. Registry backups follow the same no-overwrite rule. A unit test proves the original file bytes survive a simulated partially mutated retry. This reduces but does not eliminate the need for disposable VM crash-injection proof.

Batch file/registry deletion now prevalidates every approved file/directory target type before creating backups or mutating any item. A file replaced by a directory, a directory replaced by a file, or a symlink causes the batch to fail before mutation. Worker boundary evidence uses a synthetic file whose approved directory type mismatches and proves the file survives. This closes type confusion at validation time but cannot eliminate later filesystem races without stronger OS-level locking.
CLI resume now wires Ctrl-C into interrupted-operation recovery, so cancellation is honored before each remaining journaled target. Already in-flight privileged item execution remains non-interruptible and must complete/fail before the cancellation is observed.
Vendor batch restart resume now has a typed path: after boot-time validation, `recover resume` executes only install-entry targets with no completed checkpoint. Items left `in_progress` or `failed` still fail closed for manual review because their vendor outcome is unknown. New vendor operations record whether they were normal or forced-MSI in checkpoints and operation IDs; legacy operations without that evidence still fail closed. Unit evidence covers a two-entry batch where the first entry requests reboot and resume executes only the second entry. Real reboot sequencing remains disposable-VM evidence.

`backup recovery-help` provides read-only recovery orientation: unfinished operation IDs/states, active backup IDs protected from purge, and exact guidance to review `recover plan` before approved resume. Missing history databases are not created.

## Reviewed leftovers

Desktop approval binds each eligible file or registry leaf to its preview and owner. The worker requires one matching live installation, checks identity again after verified backup and skips ambiguous or changed items. Shared values and items without a verifiable identity stay out of the plan. Restoring a backup cannot reverse a vendor uninstall.

A sharing violation pauses the batch at the locked file. After restarting, inspect `recover plan --operation-id <id>` and use `recover resume --operation-id <id> --approve` for one retry. A second lock or backup failure stops the operation. Cancellation stops after the active item. After crash reconciliation, resume skips completed and skipped items and flags uncertain in-flight outcomes as skipped for manual inspection of the vault.
