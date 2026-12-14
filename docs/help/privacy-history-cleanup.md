# Windows and Office privacy history cleanup guide

Windows and Office history cleanup is current-user scoped, category-scoped, and fingerprint-bound. Scan first, choose one category deliberately, and do not treat privacy cleanup as general disk cleanup or as a way to prevent future history.

## 1. Scan read-only

```powershell
wcleaner-cli windows-history scan
wcleaner-cli office-history scan
```

Windows scan categories currently include:

- `recent-files`
- `automatic-jump-lists`
- `custom-jump-lists`
- `common-dialog-open-save`
- `common-dialog-last-visited`
- `windows-error-reports`
- `windows-temp-files`
- `crash-dumps`

Office scan categories include `office-recent` file data and `file-mru` registry metadata. Office scans inventory supported-version evidence and report counts, account-scoped key identities, installation evidence, and fingerprints without printing File MRU value contents.

Review `present`, `account_scope`, issues, truncation, exclusions, running application process IDs, target counts, and the category-specific `retention_warning`. Registry dialog categories expose a fingerprint only when `approval_available` is true; an incomplete or inaccessible enumeration has no usable approval fingerprint. For file categories use that category's nested `approval_fingerprint`; for Office File MRU use the top-level `file_mru_approval_fingerprint`. An empty or absent category is a valid no-op result, not an error. If Office is not detected, scans report `office_detection_status: "not_detected"` explicitly.

## 2. Choose one category and, optionally, exact entries

Use `--category` to scan one reviewed category. Inside a category, repeatable `--cleanup-target <identity>` can select exact entries from that scan's target identity preview. Do not use `--cleanup-target` without `--category`; the target set would be ambiguous and the CLI rejects it.

Examples:

```powershell
wcleaner-cli windows-history scan --category windows-temp-files
wcleaner-cli windows-history scan --category common-dialog-open-save
wcleaner-cli office-history scan --category file-mru
```

## 3. Close affected applications

Close Office applications before Office cleanup. The CLI blocks cleanup while supported Office processes are running and checks again before execution.

Close installers, browsers, development tools, and other applications before temporary-file cleanup. Windows Explorer or applications may continue writing jump lists, dialog history, and recent-file data while cleanup runs. Locked items are not forced; they fail explicitly and the operation is not reported as successful. Cleanup is a point-in-time action, not a privacy mode that prevents future history.

## 4. Clean one reviewed category

```powershell
wcleaner-cli windows-history clean --category recent-files --database wcleaner-history.db --approve --approval-fingerprint <FINGERPRINT>
```

Use the exact category, optional target selections, and fingerprint emitted by the same scan. Office examples:

```powershell
wcleaner-cli office-history clean --category office-recent --database wcleaner-history.db --approve --approval-fingerprint <FINGERPRINT>
wcleaner-cli office-history clean --category file-mru --database wcleaner-history.db --approve --approval-fingerprint <FINGERPRINT>
```

File-backed categories clear reviewed direct children while preserving the container. `file-mru` backs up and deletes exact supported Office File MRU `Item` values. Non-history values such as `Max Display`, unsupported Office versions, unsupported applications such as Outlook, and unselected categories are not cleanup targets. A changed target set fails before worker launch or mutation; rescan and review the new fingerprint.

## 5. Understand scope

- Cleaning recent-file history does not delete the underlying documents.
- Cleaning jump lists does not uninstall applications or remove their saved settings.
- Cleaning common-dialog history does not delete the files or folders that were opened or saved.
- Cleaning temporary files can remove data that an active installer or application still needs; close applications first and review the target list.
- Cleaning error reports does not diagnose or fix the errors that produced them.
- Cleaning Office MRU data does not remove cloud document history, SharePoint/OneDrive state, Outlook data, account-linked activity, or original documents.
- Registry backup does not make unrelated Office application state reversible.

## Current limits

The cleaner is current-user scoped; it does not load or clean other users' registry hives. Office cleanup currently targets Word, Excel, PowerPoint, and Access File MRU layouts for Office 2007 through the 16.0 release family, with legacy versions inventoried but not cleaned. Real installed Office fixtures, multi-user Windows accounts, restore round-trips, and interactive UAC production cleanup still require disposable Windows VM validation.

Windows event logs, Prefetch, thumbnail/icon caches, shell bags, activity timeline, typed paths, RunMRU, Recycle Bin contents, and network/cloud activity are not covered by these categories.
