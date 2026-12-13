# Windows and Office history cleaner foundations

Implemented:

- Read-only Windows category measurement for recent files, automatic/custom jump lists, and Windows error-report storage.
- Read-only Office category measurement for Office Recent and roaming Office metadata when present.
- Shared bounded traversal, no link following, hard-link-aware byte accounting, issue reporting, and explicit `content_enumerated: false` output.

Verified locally in read-only mode on Windows Server 2022: Windows recent/jump-list categories were measured; the machine had no Office categories, which correctly produced an empty list.

Explicit gaps:

- No deletion/consent workflow, negative-control proof, locked-file handling, application-running checks, zgx UI, or operation-history integration exists yet.
- Windows event logs, Prefetch, thumbnail/icon caches, shell bags, activity timeline, typed paths, RunMRU, and Office version-specific registry/file locations are not yet covered.
- Office measurement requires fixture VMs with real supported Office versions before coverage can be claimed.

`windows-history clean --category ... --database ... --approve` now deletes one explicitly selected Windows privacy category through the journaled backup-before-delete engine. It fails closed without approval and treats an absent category as a no-op. Locally verified: omitting approval fails before worker launch, database mutation, backup creation, or deletion. Office cleanup is now narrow and category-specific; populated-profile behavior and disposable rollback validation remain open. Real destructive round-trips still require disposable fixtures.

Office scan output is now structured as precise file categories plus `registry_mru_keys` for versioned application `File MRU` keys, with counts only and no value/path content. The overbroad whole-`Microsoft\Office` measurement was removed. On the local Windows Server 2022 machine without Office data, both sets were empty; populated Office profiles and cleanup remain unverified.

`office-history clean` now supports `office-recent` (clears directory contents while preserving the container) and `file-mru` (backs up and deletes exact File MRU registry values across discovered Office versions/apps). Both require `--approve`; missing approval fails before worker launch or mutation, and empty local Office data is an explicit `already_clear` no-op. File paths/value contents are not printed. Real populated Office profiles, Outlook/parallel-version coverage, negative controls, and restore validation remain unverified.

Office scans now report running Office process IDs, and cleanup refuses to run when WinWord/Excel/PowerPoint/Outlook/OneNote/Access/Visio/Project processes are present, with a second check immediately before execution. Local evidence: no Office processes were running and the empty cleanup remained `already_clear`; locked-file behavior still needs a populated disposable fixture.
