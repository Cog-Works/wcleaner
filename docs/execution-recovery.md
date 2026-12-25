# Execution and interruption recovery

Implementation anchors: `wcleaner-engine` and `wcleaner-storage`

The execution engine is the shared planning/checkpoint/recovery layer for CLI and GUI callers. Typed destructive executors exist for approved file/registry/startup/browser/vendor operations, while disposable-VM destructive validation remains incomplete.

## Current rules

- An operation starts only after the typed approval validates against the exact plan fingerprint, account scope, requesting user, operation ID, and expiry.
- The approved plan and all planned target rows are committed before execution starts. Repeating initial execution with the same stable operation ID fails closed instead of starting a duplicate batch; recovery must use the journaled plan.
- Each target transitions pending → in-progress → completed/failed through journaled SQLite checkpoints.
- Cancellation is checked before the next target; a cancelled operation is never reported as successful.
- Failed targets require review and are not automatically resumed.
- Startup reconciliation marks durable in-progress items interrupted once and marks a running operation interrupted. Executors connected later must be idempotent and must revalidate target identity before retrying because storage cannot prove whether a process crashed immediately before or immediately after an external mutation.
- Execution and approved resume hold the same OS cleanup lock as startup reconciliation, so a live batch cannot be reconciled and concurrently resumed underneath its executor.
- Restart resume treats committed `reboot_required` item evidence as a pending restart even when a crash prevented the operation-level pending-restart transition. Cleanup does not continue until boot-time evidence shows that Windows restarted.
- Registry key/value backups preflight the serialized snapshot plus manifest bytes through the configured disk-space probe before creating staging files. A denial returns before registry mutation.
- `wcleaner-cli recover reconcile --database PATH` performs the startup reconciliation pass and prints the recovered operations as JSON.

## Remaining safety gates

Destructive executors are typed and backup-first, but real power-loss, reboot, low-volume, registry transaction, ACL, and locked-file behavior still requires resettable Windows VM evidence. The synthetic crash matrix does not prove SQLite or NTFS behavior under actual power loss.


The engine includes an `ElevatedItemExecutor` that maps exact targets to typed worker operations while retaining per-item checkpoints outside the worker.

The engine now supports approved restart resume: interrupted or pending-restart operations reload their stored plan, require a fresh valid approval, skip completed/skipped terminal checkpoints, preserve failed terminal checkpoints for review instead of redispatching them, retry interrupted/pending items, and journal cancellation/failure separately. Executors must remain idempotent; file quarantine already returns the existing verified backup when the source disappeared after a crash.

Hermetic end-to-end journal-recovery tests drive `execute_plan`, vendor-uninstall execution, `reconcile_startup`, and approved resume against disposable files, typed synthetic vendor targets, and a real SQLite journal. They inject SQLite commit failures and executor crashes around initial execution, failure-checkpoint, cancellation, reconciliation, pending-restart, and approved resume transitions, then verify that restart recovery does not duplicate external mutations or completed checkpoints. The matrix covers both sides of the failed-item checkpoint: a rollback before that checkpoint is retried once, while the window after it preserves the terminal failure without dispatching the item again. A committed cancellation remains terminal, while a rollback before the cancellation checkpoint does not replay the completed item during later approved recovery. A committed vendor `reboot_required` checkpoint also survives a crash before the operation-level pending-restart transition: same-boot resume is refused without dispatching later vendor items, and simulated post-reboot recovery runs only the unstarted item. This is synthetic fault-injection evidence, not real power-loss or reboot proof.


`recover plan --operation-id <id>` is the read-only review companion to resume. It uses `ReadOnlyStore` without creating/migrating/writing the database and prints the exact journaled plan, current item states, and recomputed plan fingerprint before the operator passes `--approve`. `--database` now defaults to the same `%LOCALAPPDATA%\WCleaner\history.db` path as other recovery commands. Synthetic SQLite evidence on Windows Server 2022 x64: an interrupted one-file plan printed one target with a 64-character fingerprint and `read_only: true`; an unknown operation exited 4 as structured `target_invalid`.

`wcleaner-cli recover resume` now exposes approved restart recovery. It requires `--approve`, reloads the journaled plan, validates committed restart/boot evidence before constructing a short-lived current-user approval or connecting the typed elevated executor, and refuses closed before touching the database when approval is absent. Locally verified: omitting `--approve` fails before opening or mutating the database. A same-boot `pending_restart` operation exits 5 as machine-readable `blocked_by_state` before worker launch, with no partial stdout and no durable state transition.

File quarantine execution now treats post-uninstall targets that are already absent as journaled no-ops (`already_absent`) instead of failures. This is intentional for vendor-uninstall cleanup races and remains idempotent; registry/shared targets are unchanged.

Vendor-uninstall operations are deliberately not blindly resumed: if interruption leaves an install entry without a completed checkpoint, resume now fails closed for manual review because the vendor outcome is unknown and rerunning the uninstaller may not be idempotent. The operation remains `interrupted`, no target executes, and ordinary file/registry leftovers still resume idempotently. Unit evidence covers the no-mutation refusal path.

File quarantine retry behavior is now stronger: once a verified backup exists for an operation item, a retry deletes any remaining source using that original backup instead of overwriting the backup with a partial post-crash source. Registry backups follow the same no-overwrite rule. A unit test proves the original file bytes survive a simulated partially mutated retry. This reduces but does not eliminate the need for disposable VM crash-injection proof.

Batch file/registry deletion now prevalidates every approved file/directory target type before creating backups or mutating any item. A file replaced by a directory, a directory replaced by a file, or a symlink causes the batch to fail before mutation. Worker boundary evidence uses a synthetic file whose approved directory type mismatches and proves the file survives. This closes type confusion at validation time but cannot eliminate later filesystem races without stronger OS-level locking.
CLI resume now wires Ctrl-C into interrupted-operation recovery, so cancellation is honored before each remaining journaled target. Already in-flight privileged item execution remains non-interruptible and must complete/fail before the cancellation is observed.
Vendor batch restart resume now has a typed path: after boot-time validation, `recover resume` executes only install-entry targets with no completed checkpoint. `uninstall resume-vendor-batch` uses the same pre-elevation validation. Items left `in_progress` or `failed` still fail closed for manual review because their vendor outcome is unknown. New vendor operations record whether they were normal or forced-MSI in checkpoints and operation IDs; legacy operations without that evidence still fail closed. Unit evidence covers a two-entry batch where the first entry requests reboot and resume executes only the second entry. Windows-gated CLI regression seeds a real SQLite operation whose vendor checkpoint carries `reboot_required` plus the current approximate boot time, then invokes both `uninstall resume-vendor-batch` and `recover resume`: both exit 5 as `blocked_by_state` with the restart-specific message before worker launch, emit no partial stdout, and leave the operation `pending_restart`. A companion fixture records an older simulated boot time and drives `recover resume` through the real CLI/worker IPC: only the remaining approved file target executes, the prior completed checkpoint is not redispatched, a control file survives, and the operation journals `completed`. This is simulated boot-time evidence, not real reboot sequencing; real reboot sequencing remains disposable-VM evidence.

`backup recovery-help` provides read-only recovery orientation: unfinished operation IDs/states, active backup IDs protected from purge, and exact guidance to review `recover plan` before approved resume. Missing history databases are not created.

## Reviewed leftovers

Desktop approval binds each eligible file or registry leaf to its preview and owner. The worker requires one matching live installation, or for a program that is already uninstalled the rules in [ownership-policy.md](ownership-policy.md#leftovers-of-an-uninstalled-program). It checks identity again after verified backup and skips ambiguous or changed items. Shared values and items without a verifiable identity stay out of the plan. Restoring a backup cannot reverse a vendor uninstall.

A sharing violation pauses the batch at the locked file. After restarting, inspect `recover plan --operation-id <id>` and use `recover resume --operation-id <id> --approve` for one retry. A second lock or backup failure stops the operation. A file that Windows refuses to delete is skipped with its reason, and the run goes on. The review names the item that failed, was locked or was skipped first, and why. Read-only files are backed up and removed like any other, and a restore marks them read-only again. Cancellation stops after the active item. After crash reconciliation, resume skips completed and skipped items and flags uncertain in-flight outcomes as skipped for manual inspection of the vault.
