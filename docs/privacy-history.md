# Windows and Office history cleaner foundations

Implemented:

- Read-only Windows category measurement for recent files, automatic/custom jump lists, and Windows error-report storage.
- Read-only Office category measurement for Office Recent and roaming Office metadata when present.
- Shared bounded traversal, no link following, hard-link-aware byte accounting, issue reporting, exact direct-child target fingerprints, and explicit `content_enumerated: true` output.

Verified locally in read-only mode on Windows Server 2022: Windows recent/jump-list categories were measured; the machine had no Office categories, which correctly produced an empty list.

Explicit gaps:

- zgx UI, negative-control proof, locked-file handling, and complete application-running coverage remain incomplete. CLI deletion/consent, exact target selection, operation history, and Office process blocking exist.
- Windows event logs, Prefetch, thumbnail/icon caches, shell bags, activity timeline, typed paths, RunMRU, and Office version-specific registry/file locations are not yet covered.
- Office measurement requires fixture VMs with real supported Office versions before coverage can be claimed.

`windows-history clean --category ... --database ... --approve --approval-fingerprint ...` now deletes one explicitly selected Windows privacy category through the journaled backup-before-delete engine. It fails closed without approval and treats an absent category as a no-op. Locally verified: omitting approval fails before worker launch, database mutation, backup creation, or deletion. Office cleanup is now narrow and category-specific; populated-profile behavior and disposable rollback validation remain open. Real destructive round-trips still require disposable fixtures.

Office scan output is now structured as precise file categories plus `registry_mru_keys` for versioned application `File MRU` keys, with counts only and no value/path content. The overbroad whole-`Microsoft\Office` measurement was removed. On the local Windows Server 2022 machine without Office data, both sets were empty; real installed Office profiles and their cleanup remain unverified.

`office-history clean` now supports `office-recent` (clears directory contents while preserving the container) and `file-mru` (backs up and deletes exact File MRU registry values across discovered Office versions/apps). Both require `--approve` and the category's scan-emitted SHA-256 `--approval-fingerprint`; missing approval or a changed target set fails before worker launch or mutation, and empty local Office data is an explicit `already_clear` no-op. File paths/value contents are not printed. Synthetic Office 16.0 Word File MRU positive/negative-control evidence now exists below; real installed Office profiles, Outlook/parallel-version coverage, cross-user fixtures, and restore validation remain unverified.

Office scans now report running Office process IDs, and cleanup refuses to run when WinWord/Excel/PowerPoint/Outlook/OneNote/Access/Visio/Project processes are present, with a second check immediately before execution. Local evidence: no Office processes were running and the empty cleanup remained `already_clear`; locked-file behavior still needs a populated disposable fixture.

Windows and Office scans now bind exact reviewed target sets to cleanup through SHA-256 approval fingerprints. Windows file categories fingerprint direct-child file/directory targets; Office `office-recent` uses the same file-set binding and `file-mru` fingerprints exact registry key/value targets. `windows-history scan` emitted fingerprints for all three local categories; `office-history scan` enumerated zero local MRU targets and still emitted the deterministic empty-set fingerprint. Wrong-fingerprint negative controls exited `3` before worker launch or mutation for both Windows and Office cleanup. Correct-fingerprint destructive evidence now exists for the selected Windows Recent-file fixture and synthetic Office File MRU fixture below; broader cross-user/restart fixture round-trips remain intentionally unverified.

Windows and Office scans now accept optional `--category` plus repeatable exact `--cleanup-target <identity>` selections. A category-specific read-only scan emits target identity previews and the fingerprint for the selected subset; cleanup rescans and requires every selection to match exactly one current target before mutation. Omitting `--category` with selections exits target-invalid because Windows/Office scans otherwise combine independent target sets. Synthetic APPDATA evidence on Windows Server 2022 x64: two Recent-file targets produced one full-set fingerprint, selecting only `one.lnk` produced one selected target and a different fingerprint, and omitting `--category` exited 4 as structured `target_invalid`. Exact-selection destructive evidence now exists for the Windows Recent-file fixture below; broader Office exact-selection and restart validation remains disposable-fixture-only.

Windows and Office privacy scans now wire the shared Ctrl-C cancellation token into bounded file scanning. Scan JSON includes per-category `cancelled` state and is printed before exit classification, so cancellation produces machine-readable partial evidence followed by exit 6 rather than a false success. Synthetic APPDATA read-only evidence after the change still exited 0 with `cancelled: false` and one approved target. Cancellation cannot stop a single in-flight filesystem metadata operation, only traversal between entries.


## Live selected-target cleanup evidence (Windows Server 2022 x64)

A synthetic `.lnk` fixture seeded into the real per-user `Recent` folder was cleaned through the real elevated worker using exact-target selection: scan with `--category recent-files --cleanup-target <exact identity>` produced the approval fingerprint; clean with the same selection completed exactly 1 item. Post-state verified independently: the fixture was removed while `AutomaticDestinations`, `CustomDestinations`, and `desktop.ini` in the same folder survived untouched — proving selection precision inside a live system directory with real usage noise present.

Negative-path evidence collected in the same session: `--cleanup-target` without `--category` exits 4 (`target_invalid`) because the reviewed target set would be ambiguous.

A synthetic HKCU Office 16.0 Word `File MRU` fixture with two `Item` values plus `Max Display` was scanned as exact registry-value targets and cleaned through the real worker. Cleanup deleted the MRU item values while the containing `File MRU` key structure and sibling `Word\Security` marker survived unchanged. Fixtures were removed afterward.

Still unverified: jump-list content semantics (these fixtures are synthetic files, not real jump-list binary structure), locked-file behavior inside live privacy categories, real installed Office versions/profiles, Outlook/parallel-version coverage, cross-user synthetic histories, missing-Office behavior beyond empty-host no-op evidence, and locked-item behavior.
