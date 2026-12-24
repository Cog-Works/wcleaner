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

`junk scan` emits a SHA-256 `approval_fingerprint` over the exact automatic cleanup target serialization, independent of display ordering. Repeatable `--cleanup-target <identity>` values select an exact subset from `target_identity_preview`; unknown or ambiguous selections fail before mutation. `junk clean` rescans with the same options, requires `--approve`, `--approve-automatic-cleanup`, and `--approval-fingerprint`, and exits `3` before worker launch or deletion if the fresh target set differs. Console Ctrl+C marks scans explicitly cancelled; clean exits `6` and never starts mutation after a cancelled scan.

Reviewed junk files are deleted for good. There is no backup and no Recycle Bin copy. Each approved target carries the size and modification time that were reviewed. Immediately before deleting, the worker opens the exact file, checks that no folder on the path is a link and that Windows opened the file at that path, compares size and time, and deletes the object behind that handle. A file that changed after the review stays. Every result is journaled. An interrupted deletion is never resumed by itself; scan and approve again.

Junk cleanup never asks for admin rights. A file that Windows doesn't let this user delete stays in place and is named in the report. To include such files, run the CLI from an elevated terminal.

Older operations used the backup vault and can still be restored from there. Synthetic Windows evidence for correct-fingerprint execution, rollback, locked files, protected/unrelated negative controls, and stale-fingerprint refusal is consolidated in `docs/junk-cleaner.md`. Automated portable tests cover the preview policy, and Windows-cfg-gated engine tests cover locked-file failure plus excluded/protected negative controls with synthetic temporary fixtures.

The worker steps over a reviewed file that is in use (Windows error 32 or
33), that Windows protects (error 5), or that changed after the review. Only
that exact typed refusal, reported before anything was changed, lets the
queue go on to the next approved file. The file remains in place, its journal
item and the overall operation remain failed, and the desktop reports an
incomplete cleanup with the reason. Refresh the scan before reviewing it
again. A link or folder in place of the file, transport failures and unknown
errors still stop the queue.
Expand the Junk Files entry in Operation History to see the failure detail.

The ZGX desktop uses the same preview policy. **Review cleanup** freezes
the checked, eligible files in the current filter. The count and size refer
to that subset only, and the review shows every path. **Approve** and then
**Delete** are separate buttons in the action bar, so a long list can't push
them out of the window. The review says that the files can't be restored.
Neither opening the review nor approving it deletes a file, and Delete is not
available until a second after approving. Escape goes
back, and a new scan, search or selection takes the approval back. Guided GUI controls for custom patterns, age
limits, and drive or folder selection remain incomplete.

Deletion as a standard user on a real PC, and reference-tool ruleset parity remain unverified. Windows system roots remain review-only under the ownership policy even when a preset scans them. Do not run destructive validation outside resettable Windows VMs or disposable volumes with synthetic data.

## Cleanup receipt on the desktop

After a confirmed job returns, the desktop checks every item against the
approved operation and the recorded result. Each file is an arc of fine dots, colored by its extension: temporary files,
crash dumps, installers or logs. The color never decides what may be cleaned.
Only arcs whose files were verified as deleted can turn to dust. Locked or
failed files remain in the ring, unchecked items remain unchanged, and
already-absent files do not count as deleted. The receipt distinguishes partial
results from complete cleanup. Its byte total is the size of the deleted
files. A file whose contents another hard link still keeps counts as 0.

The dots drift up and away for about 3.6 seconds. They are
optional visual feedback, not part of approval or execution. The receipt and
its controls are available immediately, without waiting for the dust to settle.
Reduce motion, Windows reduced-motion and high contrast show the final result
immediately. Filters, navigation away, cancellation, and a new scan cannot
replay old results.

The desktop scans up to 250,000 entries, 16 folders deep, in the Temp folder. It opens only files whose name matches a junk pattern, so a full Temp folder doesn't hide what comes after the first few thousand entries. If the scan does stop early, the page says so in words. A file that could not be deleted starts unticked until the next manual refresh.
