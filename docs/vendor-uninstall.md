# Vendor uninstall command handling

Implementation anchor: `wcleaner_windows::parse_vendor_uninstall_command`

Vendor uninstall strings are parsed with the operating system's `CommandLineToArgvW` semantics rather than whitespace splitting or a shell. This preserves quoted paths containing spaces and gives the execution planner separate program and argument values.

## Current guarantees

- Empty uninstall commands are rejected.
- Quoted executable paths round-trip using Windows command-line parsing rules.
- Windows Installer commands are recognized by executable name.
- MSI uninstall switches (`/x`, `-x`, `/uninstall`) are distinguished from install/repair/modify switches (`/i`, `-i`, `/f`, `-f`).
- Mixed uninstall plus repair/modify switches fail closed as `RepairOrModify`.
- Commands without a recognizable MSI uninstall intent are `Ambiguous`.
- Parsing does not execute the vendor command and does not use `cmd.exe`.

The typed worker operation can resolve approved install-entry targets against a fresh inventory snapshot, reject system components, repair/modify/ambiguous MSI commands, script or DLL interpreters, missing executables, relative non-MSI paths, and missing commands, then run each vendor executable without a shell. The worker assigns the child to a job object where possible and waits for the observed process tree rather than trusting immediate parent exit; exit codes 1641/3010 map to `reboot_required` and 1602/1223 map to cancellation. Execution is bounded by a 30-minute process-tree timeout.

## Validation boundary

- Synthetic fixtures now cover quoted paths, absent commands, detached launchers, cancellation, failure, and reboot return mapping; the WC-20 fixture contract is closed.
- Real third-party vendor uninstallers (MSI/InstallShield/Inno and their reboot/UI variants) still require resettable VM validation.
- Environment-variable expansion, relative executable resolution, and signer/trust policy are not implemented.

The engine now has a journaled vendor-uninstall stage that accepts only install-entry targets, validates approval before mutation, records in-progress/completed/failed checkpoints, and rejects mixed leftover-cleanup targets. Unit tests cover successful journaling and mixed-target rejection without running a real uninstaller. `wcleaner-cli uninstall execute-vendor` exposes that stage behind explicit `--approve`; omitting approval was locally verified to fail before inventory, worker launch, database mutation, or uninstall execution. Post-uninstall leftover scanning/execution still requires separate guided review and is not implied by vendor completion.

`wcleaner-cli uninstall execute` now composes the conservative staged flow: typed vendor uninstall first, post-uninstall file/registry scan second, then a separate journaled automatic-leftover cleanup operation. It requires both `--approve` and `--approve-automatic-cleanup`; both missing-approval paths were locally verified to fail before inventory, worker launch, database mutation, or uninstall execution. Real vendor execution, UAC interaction, reboot outcomes, and negative-control fixture validation remain unverified and must stay limited to disposable VMs.

Vendor exit codes 1641 and 3010 are now mapped to `reboot_required`; the engine journals the vendor item with its evidence but moves the operation to `pending_restart`, and full CLI execution skips automatic cleanup in that state. Cancellation/failing nonzero exits still fail closed. A unit test proves reboot outcomes do not enter the completed state used to gate cleanup; real MSI reboot fixtures remain untested.

Vendor execution paths now attempt typed restore-point creation before the vendor uninstaller starts. A successful API return is not enough: the worker independently enumerates System Restore inventory and the default policy requires a verified new point. Disabled, failed, reused, and unverified preflights stop before vendor mutation and are journaled unless the caller explicitly passes `--allow-restore-point-unavailable`; bypassed protection is reported as absent rather than implied. Real restore-point success/disabled-platform behavior remains unverified on disposable Windows targets.

A vendor reboot-required outcome now records approximate boot-time evidence in the completed checkpoint. `pending_restart` resume validates that the machine boot time changed before allowing cleanup to continue; attempting to resume on the same boot fails closed without mutation. This is approximate (`GetTickCount64`-derived) and still needs disposable VM reboot-cycle validation.

## Forced-removal scan foundation

`wcleaner-cli uninstall forced-scan` is a read-only scan-only foundation for WC-30. It requires exactly one target form: `--exact-name` for a registered install display name or `--path` for an exact executable/folder path, including paths that have no registered uninstaller. Exact-name resolution is case-insensitive and exits 4 when zero or multiple registered entries match; `--bitness` can disambiguate architecture-specific registrations. Exact executable files use low-confidence ownership evidence, while exact user-supplied directories are high-confidence containment roots. Output includes file/registry preview counts, exact automatic target count, machine-readable target identity preview, truncation/cancellation state, `scan_only: true`, and `mutation_enabled: false`. Repeating `--cleanup-target <identity>` in a read-only scan filters the exact automatic target set and emits the SHA-256 approval fingerprint for that selected subset; unknown or ambiguous selections exit target-invalid. `--trace-log-query` optionally performs a read-only lookup in the local trace-log library (`--trace-library` can select an alternate library) and reports matching installation logs without treating log data as executable instructions.

Disposable-path evidence on Windows Server 2022 x64: a synthetic orphan folder containing an executable and temporary data scanned successfully with 4 candidates, 11 reclaimable bytes, 2 automatic cleanup targets, candidate dispositions, and exit 0. A similarly named sibling folder outside the exact selected root was not included in the scan. Hermetic fixture evidence now covers a broken registered application whose uninstaller executable is absent, exact-name ambiguity failing closed across x64/x86 registrations, bitness-filtered resolution, and read-only trace-log lookup returning the matching installation log. Omitting both target forms exits 4 before scanning. Broader profile/AppData orphan discovery, executable-name inference, catalog-service log lookup, and resettable-VM real application fixtures remain unimplemented.

## Forced MSI removal foundation

`wcleaner-cli uninstall execute-vendor --forced-msi` is an explicit typed variant for Windows Installer entries whose registered default action may be repair/modify or whose normal uninstall command is unsuitable. Resolution requires exactly one non-system `InstallKind::Msi` entry with a valid product code, canonicalizes that product code, and generates the supported removal invocation `msiexec.exe /x{PRODUCT-GUID}` rather than reusing a repair/modify command. Fresh inventory revalidation still compares the approved install identity hash before the worker runs anything.

Unit evidence covers repair-action input conversion to `/x`, exact revalidation, non-MSI rejection, missing/malformed product-code rejection, and worker fail-closed behavior for a missing product identity. CLI smoke evidence on Windows Server 2022 x64: a missing stable ID with `--forced-msi --approve` exited 4 before worker launch, and omitting `--approve` exited 3. No real MSI removal, cached-installer missing case, busy-installer case, reboot, or shared-component fixture has been run; those still require disposable VMs.


Vendor worker operations are now scoped to exactly one approved install-entry stable ID. Core request validation rejects a vendor operation whose stable ID is absent from the approved plan, and the worker resolves only that exact target. The engine loops multi-application plans one target at a time, so a completed earlier uninstall is checkpointed before a later target starts and no single worker invocation can silently execute the whole batch. Unit evidence covers exact per-target ordering and completion for a two-application synthetic plan. Real vendor execution validation remains VM-only.

`uninstall execute-vendor` now accepts repeated `--stable-id` values for same-account-scope batch execution. Duplicate IDs and missing/ambiguous IDs fail before restore-point preflight or worker launch; mixed account scopes are rejected because one approval cannot honestly cover both scopes. Local negative-control evidence on Windows Server 2022 x64: omitting `--stable-id` exits `2`, a missing ID exits `4`, and repeating the real Cloudbase-Init stable ID exits `4` before mutation. Multi-target vendor execution remains unverified end-to-end because real vendor uninstall validation requires disposable fixtures.
Ctrl-C cancellation is wired into privileged target deletion and batch vendor stages. Cancellation is checked between targets/stages and before restart persistence; it cannot interrupt an already-running vendor installer or guaranteed-kernel file operation, so in-flight actions are journaled honestly and resume remains required.
`uninstall forced-scan` now emits a SHA-256 `approval_fingerprint` for its exact automatic target set. `uninstall forced-clean` rescans the exact-name or exact-path target without launching a vendor uninstaller, refuses cancelled scans, requires `--approve`, `--approve-automatic-cleanup`, and the reviewed fingerprint, then executes only unchanged automatic targets through journaled backup-before-delete recovery. Synthetic exact-path evidence: a wrong fingerprint exited `3` before mutation; a correct-fingerprint run removed only the exact disposable `BrokenApp` tree in two journaled items while a similarly named `BrokenAppSimilar` negative control survived byte-identically. Resettable-VM real application validation remains required.
Full `uninstall execute` now wires Ctrl-C through the vendor stage, post-uninstall file/registry scans, and automatic cleanup stage. A cancelled post-vendor scan is reported with `cancelled_before_cleanup` and exits before cleanup mutation rather than being treated as a successful empty scan. Registry cancellation is cooperative between keys and cannot interrupt one in-flight registry API call.
Forced scan/cleanup exact-name matching now accepts optional `--bitness x64|x86` filtering against the registered uninstall registry view. Case-insensitive exact-name matching remains ambiguous-fail-closed across bitness when no filter is supplied; unit evidence covers bitness selection.
Exact-path forced scan/cleanup now rejects drive roots, user/profile roots, `Program Files`, `ProgramData`, `Windows`, and symlink/reparse roots before scanning. Local negative evidence: `forced-scan --path C:\Program Files` exited `4` before traversal. Unit evidence covers broad-root rejection and a specific disposable remnant acceptance.
Batch vendor execution now journals each package independently and continues to later install entries after an independent vendor failure. The operation ends `failed` when any item failed, while per-item checkpoint records preserve the exact failed/completed mix. CLI batch and resume output includes an `items` array classifying each target as completed, failed, cancelled, reboot-required, pending, or skipped with stable ID and exit evidence where available. `uninstall pause-batch` requests a durable boundary pause: an in-flight uninstaller is never interrupted, the next item is not started, the operation becomes interrupted with pause evidence, and `resume-vendor-batch` continues exactly the unfinished items after explicit approval (automatically clearing the pause request). `clear-batch-pause` can withdraw an unused request. Reboot-required outcomes still stop the batch before later uninstallers because restart safety supersedes independent continuation. Unit evidence covers independent failure continuation, pause/resume of only pending items, cancellation-skip terminal behavior, quiet-mode reboot resume, and checkpointed forced/quiet mode evidence.

`uninstall execute-vendor` and `plan-vendor-batch` now accept `--prefer-quiet`. Review and elevated-worker revalidation both resolve the documented `QuietUninstallString` first when present, while preserving the normal interactive command path when the flag is absent. If no quiet command exists the reviewed normal uninstall command remains the fallback; failing quiet execution is not blindly retried interactively. Windows Server 2022 x64 read-only evidence on Git 2.47.1: `--prefer-quiet` resolved `C:\Program Files\Git\unins000.exe` with `/SILENT` and `quiet_command: true`; omitting the flag resolved the same program with no arguments and `quiet_command: false`. No uninstaller was launched. Quiet mode is journaled with vendor checkpoints and survives reboot-safe resume; engine unit evidence reran only the unfinished second quiet item after a reboot-required first item.


Quick Uninstall interactive fallback: `uninstall execute-vendor --prefer-quiet --interactive-fallback` first runs documented quiet vendor commands; if any item fails (without cancellation of the batch or a reboot-required stop), the failed install entries are extracted from the journaled operation and re-run in a separate journaled operation without quiet flags so the vendor's interactive flow can complete. Fallback never retries reboot-pending or operator-cancelled batches, runs only entries that actually failed, and is journaled as its own operation with its own restore-point preflight. Worker failure detail carries the vendor exit code, so cancellation-like exits (1602 operator-cancelled, 1223 user-cancelled) are excluded from fallback retry even when `--interactive-fallback` is set. Adapter evidence covers exact failed-stable-ID extraction excluding unrelated non-install targets. Real vendor fallback behavior requires disposable VM fixtures.


## End-to-end live evidence (Windows Server 2022 x64, elevated, synthetic application)

A complete Revo-style pipeline was executed against a synthetic application on this platform. Setup: a synthetic uninstaller executable (compiled for the test, records a marker file when run and exits 0), a registered HKCU uninstall entry `WCleanerFxApp` with uninstall/quiet-uninstall strings, and an install directory with two owned files.

Pipeline evidence (`uninstall execute --approve --approve-automatic-cleanup --intensity advanced`):

1. Vendor stage completed 1 item through the real elevated worker; the marker file proved the synthetic uninstaller process actually executed.
2. The sloppy-vendor case was exercised: the synthetic uninstaller deliberately did not remove its own registry entry, so post-uninstall scanning had real leftovers to find.
3. Post-uninstall scan reported 3 file candidates and 1 registry candidate; automatic selection chose exactly 2 targets: the install directory and the orphaned uninstall registry key.
4. Cleanup completed 2 items with journaled backup-before-delete for both targets.
5. Post-state verified independently: uninstall registry key absent, install directory absent, inventory no longer listing the application.
6. Negative controls survived byte-exact: the uninstaller executable, its pdb, and the marker file adjacent to (outside) the install directory were untouched.
7. Restore round-trip: `backup restore-file` restored the install directory with both files byte-identical; `backup restore-registry` restored the HKCU uninstall key with `DisplayName` verified via PowerShell.

Restore point preflight honestly reported `unavailable` because this Windows Server host lacks the System Restore module (os error 126); the run proceeded only because `--allow-restore-point-unavailable` was explicit. This is correct honest behavior, not a pass.

Still unverified: real vendor uninstallers (MSI/InstallShield/Inno), restart-pending mid-batch resume on a real reboot, standard-user UAC prompt/denial paths, cancellation mid-vendor-run.


## Batch and interactive-fallback evidence (synthetic)

A two-item batch with mixed outcomes was executed live: fixture app B (uninstaller exits 0) completed while fixture app C (uninstaller exits 1602, user-cancel) failed — the batch continued past the failure, reported `completed_items: 1, failed_items: 1`, and the CLI exited 1 with a machine-readable `operational_failure` JSON error. Both synthetic uninstallers proved execution via marker files, and the failure payload carried the exact vendor exit code.

Live testing exposed a real bug: the documented rule "cancellation-like exit codes 1602/1223 are never retried" was not implemented — interactive fallback retried the exit-1602 item. Fixed in `failed_install_stable_ids` (filters payload errors containing `exit code 1602`/`exit code 1223`) with regression-test coverage; post-fix live evidence shows `interactive_fallback: null` for the exit-1602 item and no second uninstaller execution.


## Forced-MSI and ambiguity evidence (RP-060 / RP-076, synthetic)

- RP-060: a fixture uninstall entry with a valid-format but unregistered MSI product code (no installed product, no cached installer) was force-removed. Live testing exposed two real bugs: the forced-MSI invocation never applied quiet mode even with `--prefer-quiet`, so interactive msiexec blocked indefinitely on a modal "Windows Installer" error dialog; and there was no protection against surprise reboots. Forced removal is now always non-interactive by design (`/qn /norestart`) because it is the recovery path for broken uninstallers; interactive MSI removal stays available through the normal vendor path. Post-fix evidence: the same scenario completes in about 1 second with an honest failure carrying the exact Windows Installer exit code 1605 (product not installed), `completed_items: 0, failed_items: 1`, no machine mutation, and no hung msiexec.
- RP-076: a missing stable ID exits 4 (`target_invalid`, "must resolve to exactly one entry, found 0") with machine-readable JSON; an exact-name scan resolving to zero entries likewise exits 4. Ambiguity evidence exposed a real discovery bug: two distinct uninstall keys in the same registry view sharing a display name were merged into one inventory entry. `same_install_record` now never merges distinct same-view key paths (cross-view duplicates of one registration still merge); post-fix, both entries inventory separately with distinct stable IDs and exact-name operations refuse with "must resolve to exactly one entry, found 2", exit 4.


## Install-listing mutation evidence (synthetic, live registry)

A synthetic HKCU uninstall entry completed the listing lifecycle through the real elevated worker: `inventory rename` completed 1 item and PowerShell independently verified the registry `DisplayName` changed to the exact new value; `inventory remove-list-entry` completed 1 item and the key verified absent; `backup restore-registry` brought the key back with the post-rename display name intact, proving backup-before-mutation captured correct state ordering. All fixture keys were removed after evidence collection.

Separately, approval-staleness tamper evidence for junk cleanup was re-confirmed live: modifying the target directory contents after scanning invalidates the SHA-256 approval fingerprint; clean refuses with exit 3 (`approval_required`) naming both expected and actual fingerprints, and every file survives untouched.
