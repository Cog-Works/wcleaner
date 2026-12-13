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
