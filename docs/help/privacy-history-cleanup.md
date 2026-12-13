# Windows and Office privacy history cleanup guide

Windows and Office history cleanup is category-scoped and fingerprint-bound. Scan first, choose one category deliberately, and do not treat privacy cleanup as general disk cleanup.

## 1. Scan read-only

```powershell
wcleaner-cli windows-history scan
wcleaner-cli office-history scan
```

Windows scan categories currently include:

- `recent-files`
- `automatic-jump-lists`
- `custom-jump-lists`
- `windows-error-reports`

Office scan categories include `office-recent` file data and `file-mru` registry metadata. Office scans report counts and fingerprints without printing file-MRU value contents.

Review issues, truncation, running application process IDs, and target counts. For file categories use that category's nested `approval_fingerprint`; for Office File MRU use the top-level `file_mru_approval_fingerprint`. An empty category is a valid no-op result, not an error.

## 2. Close affected applications

Close Office applications before Office cleanup. The CLI blocks cleanup while supported Office processes are running and checks again before execution, but locked-file behavior still requires populated disposable-fixture validation.

Windows Explorer or other applications may continue writing jump lists and recent-file data while cleanup runs. Cleanup is a point-in-time action, not a privacy mode that prevents future history.

## 3. Clean one reviewed category

```powershell
wcleaner-cli windows-history clean --category recent-files --database wcleaner-history.db --approve --approval-fingerprint <FINGERPRINT>
```

Use the exact category and fingerprint emitted by the same scan. Office examples:

```powershell
wcleaner-cli office-history clean --category office-recent --database wcleaner-history.db --approve --approval-fingerprint <FINGERPRINT>
wcleaner-cli office-history clean --category file-mru --database wcleaner-history.db --approve --approval-fingerprint <FINGERPRINT>
```

`office-recent` clears directory contents while preserving the container. `file-mru` backs up and deletes exact discovered File MRU registry values. A changed target set fails before worker launch or mutation; rescan and review the new fingerprint.

## 4. Understand scope

- Cleaning recent-file history does not delete the underlying documents.
- Cleaning jump lists does not uninstall applications or remove their saved settings.
- Cleaning error reports does not diagnose or fix the errors that produced them.
- Cleaning Office MRU data does not remove cloud document history, SharePoint/OneDrive state, Outlook data, or account-linked activity.
- Registry backup does not make unrelated Office application state reversible.

## Current limits

Windows event logs, Prefetch, thumbnail/icon caches, shell bags, activity timeline, typed paths, RunMRU, and Office version-specific locations are not fully covered. Populated Office profiles, Outlook and parallel-version coverage, negative controls, locked files, and destructive restore validation remain disposable-fixture work.
