# Junk Files

`junk scan` and `junk clean` share the `wcleaner-junk` preview and target-selection policy. Both commands scan explicit/default roots or named presets, apply the same include patterns, exact/wildcard path exclusions, age filter, protected-format filter, and ownership policy, and then build automatic targets only from regular non-link files with policy-approved evidence. A pattern that matches a directory name does not make that directory a tree-deletion target; only individually eligible regular files are targeted.

`--exclude` values are path exclusions. Exact directory paths exclude their descendants, and `*`/`?` wildcard path patterns are supported for matching directories. Path wildcard matching treats `/` and `\` as separators rather than escape characters. Exclusions are enforced identically in preview and execution and therefore change the approval fingerprint.

`--min-age-days` excludes files whose modification time is unavailable or newer than the requested age before preview totals and automatic target selection. `junk scan` sorts by reclaimable/logical size descending by default, with `--sort path` for path order. Sorting affects display only, not target identity.

Scan output now separates review evidence from executable eligibility:

- `candidates` are matching regular files that survived protected-format and exclusion filtering, including manual-review rows;
- `automatic_candidate_count` is the exact automatic file-target count;
- `manual_review_candidate_count` is visible review-only evidence and is not consent to delete;
- `reclaimable_bytes` is the exact automatic eligible reclaimable byte total (also emitted as `eligible_reclaimable_bytes`);
- `eligible_logical_bytes`, `review_logical_bytes`, and `review_reclaimable_bytes` expose the separate exact automatic and review-only totals;
- `protected_documents_excluded` counts protected personal document/media/archive/database-like names that matched the include pattern but were never eligible.

`junk scan` emits a SHA-256 `approval_fingerprint` over the exact automatic cleanup target serialization, independent of display ordering. Repeatable `--cleanup-target <identity>` values select an exact subset from `target_identity_preview`; unknown or ambiguous selections fail before mutation. `junk clean` rescans with the same options, requires `--approve`, `--approve-automatic-cleanup`, and `--approval-fingerprint`, and exits `3` before worker launch, backup creation, or deletion if the fresh target set differs. Console Ctrl+C marks scans explicitly cancelled; clean exits `6` and never starts mutation after a cancelled scan.

Automatic cleanup executes through the journaled backup-before-delete engine. Synthetic Windows evidence for correct-fingerprint execution, rollback, locked files, protected/unrelated negative controls, and stale-fingerprint refusal is consolidated in `docs/junk-cleaner.md`. Automated portable tests cover the preview policy, and Windows-cfg-gated engine tests cover locked-file failure plus excluded/protected negative controls with synthetic temporary fixtures.

If a reviewed file is in use, the Windows worker refuses it before backup
or removal. Only a matching source preflight refusal (Windows error 32 or
33) lets the queue proceed to the next explicitly approved file. The busy
file remains in place, its journal item and the overall operation remain
failed, and the desktop reports an incomplete cleanup. Close the app using
the file and refresh the scan before reviewing it again. Permission, vault,
backup, transport, identity, or post-mutation failures still stop the queue.
Expand the Junk Files entry in Operation History to see the failure detail.

The ZGX desktop uses the same preview policy. **Review cleanup** freezes
the checked, eligible files in the current filter. The count and size refer
to that subset only, and the review shows every path. **Approve** and then
**Move** are separate buttons in the action bar, so a long list can't push
them out of the window. Neither opening the review nor approving it moves a
file, and Move is not available until a second after approving. Escape goes
back, and a new scan, search or selection takes the approval back. Guided GUI controls for custom patterns, age
limits, and drive or folder selection remain incomplete.

Interrupted cleanup/restart recovery, standard-user UAC prompt/denial behavior, and reference-tool ruleset parity remain unverified. Windows system roots remain review-only under the ownership policy even when a preset scans them. Do not run destructive validation outside resettable Windows VMs or disposable volumes with synthetic data.

## Cleanup receipt on the desktop

After a confirmed job returns, the desktop checks every item against the
approved operation and the recorded result. Each file is an arc of fine dots, colored by its extension: temporary files,
crash dumps, installers or logs. The color never decides what may be cleaned.
Only arcs whose files were verified as moved to the backup vault or Recycle
Bin can turn to dust. Locked or
failed files remain in the ring, unchecked items remain unchanged, and
already-absent files do not count as moved. The receipt distinguishes partial
results from complete cleanup. Its byte total is the size of moved files, not
a claim of disk space reclaimed.

The dots drift up and away for about 3.6 seconds. They are
optional visual feedback, not part of approval or execution. The receipt and
its controls are available immediately, without waiting for the dust to settle.
Reduce motion, Windows reduced-motion and high contrast show the final result
immediately. Filters, navigation away, cancellation, and a new scan cannot
replay old results.
