# Windows and Office history cleaner

## Implemented scope

Windows and Office privacy-history cleanup is implemented as a read-only scan followed by one explicitly approved, category-scoped cleanup. Both commands are **current-user** operations: they use the current user's `APPDATA`/`LOCALAPPDATA`/`TEMP` paths and the current user's `HKCU` history keys. They do not enumerate or load other users' registry hives.

Windows scan categories are:

| Category | Location | Cleanup behavior |
| --- | --- | --- |
| `recent-files` | `%APPDATA%\Microsoft\Windows\Recent` | Delete reviewed direct-child history entries, preserving the container. |
| `automatic-jump-lists` | `%APPDATA%\Microsoft\Windows\Recent\AutomaticDestinations` | Delete reviewed direct-child jump-list history files, preserving the container. |
| `custom-jump-lists` | `%APPDATA%\Microsoft\Windows\Recent\CustomDestinations` | Delete reviewed direct-child jump-list history files, preserving the container. |
| `common-dialog-open-save` | `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU` and legacy `OpenSaveMRU` | Back up and delete exact registry values in the root and extension subkeys. Keys and extension subkeys remain. |
| `common-dialog-last-visited` | `ComDlg32\LastVisitedPidlMRU`, `LastVisitedPidlMRULegacy`, and `LastVisitedMRU` when present | Back up and delete exact registry values. Keys remain. |
| `windows-error-reports` | `%LOCALAPPDATA%\Microsoft\Windows\WER` | Delete reviewed direct-child report data, preserving the container. |
| `windows-temp-files` | `%TEMP%` | Delete reviewed direct-child temporary files/directories, preserving the container. |
| `crash-dumps` | `%LOCALAPPDATA%\CrashDumps` | Delete reviewed direct-child crash dump files, preserving the container. |

Office scan categories are:

- `office-recent`: `%APPDATA%\Microsoft\Office\Recent` direct-child history entries.
- `file-mru`: exact `Item <number>` values in supported Office `File MRU` registry keys. Configuration values such as `Max Display` are enumerated in diagnostics but are not cleanup targets.

Office File MRU discovery covers direct application keys and account-scoped `User MRU\<account>` / `UserMRU\<account>` keys. Cleanup is deliberately limited to Word, Excel, PowerPoint, and Access for versions whose File MRU layout is in scope:

| Registry version | Office release family | Cleanup status |
| --- | --- | --- |
| 10.0 | Office XP | Inventory only; legacy layout not validated for cleanup. |
| 11.0 | Office 2003 | Inventory only; legacy layout not validated for cleanup. |
| 12.0 | Office 2007 | In scope, pending real-application validation. |
| 14.0 | Office 2010 | In scope, pending real-application validation. |
| 15.0 | Office 2013 | In scope, pending real-application validation. |
| 16.0 | Office 2016/2019/2021/2024/Microsoft 365 | In scope, including account-scoped User MRU discovery, pending real-application validation. |

Office scans also inventory machine-wide installation evidence in both registry views: per-application `InstallRoot` evidence and Click-to-Run `Inventory\Office\16.0` package/product evidence. This inventory distinguishes registry versions and evidence, but it does not claim to distinguish every retail product name inside the shared 16.0 family. Outlook, OneNote, Visio, Project, and legacy-version data can appear in inventory, but their MRU data is outside the cleanup target set unless explicitly listed in the supported application/version scope above. `office_detected` and `office_detection_status` make the missing-Office no-op state explicit.

## Preview, selection, and retention warnings

Scans are read-only and emit structured JSON with category identity, presence, account scope, target counts, exact target identity previews, approval fingerprints, truncation/issue state, exclusions, and category-specific retention warnings. Registry value contents and document paths stored inside those values are not printed.

Registry dialog target enumeration has a hard 20,000-value safety bound. If enumeration is incomplete or inaccessible, the scan reports the issue and emits no usable approval fingerprint; cleanup independently refuses incomplete enumeration. `--max-entries` remains a file traversal/preview bound, not permission to mutate unreviewed registry data.

`--category` selects exactly one category. Repeatable `--cleanup-target <identity>` selects a subset inside that category; using it without `--category` exits as `target_invalid` because the reviewed target set would be ambiguous. Cleanup recomputes the current target set and requires the scan-emitted SHA-256 target-set fingerprint. A wrong or stale fingerprint exits before worker launch or mutation.

File-backed target selection is conservative. `desktop.ini`, symlinks/reparse points, Windows/system locations, user Documents/Desktop/Downloads locations, non-regular filesystem objects, and files with protected user document/media/archive extensions are excluded rather than guessed. A directory that cannot be fully reviewed within the bounded depth/entry limit, contains redirected links, or contains protected document/media data is excluded as a whole. These exclusions are visible in scan output.

Cleanup runs through the journaled engine and typed elevated-worker operations. File targets are backed up and quarantined before removal. Registry values are backed up individually before deletion. Locked or otherwise unavailable items are not forced open or deleted: the item fails, the operation is journaled as failed rather than successful, and later items are not silently represented as completed. Office cleanup is also blocked while known Office application processes are running, with a second check immediately before execution.

For hermetic end-to-end tests, the CLI has a hidden `--registry-fixture-root` test seam. It is constrained to subkeys of `HKCU\Software\WCleaner\Fixtures` and only redirects the registry namespaces used by these privacy scans; it does not accept arbitrary file paths or broaden worker authority.

## Evidence already collected

Previous live Windows Server 2022 x64 evidence remains valid for the narrower original implementation:

- A synthetic `.lnk` fixture in the real per-user Recent folder was selected by exact target identity and cleaned through the real elevated worker. The fixture was removed while `AutomaticDestinations`, `CustomDestinations`, and `desktop.ini` in the same folder survived.
- A synthetic HKCU Office 16.0 Word `File MRU` fixture with two `Item` values plus `Max Display` was scanned and cleaned. The MRU item values were deleted while the containing key structure and a sibling `Word\Security` marker survived.
- Wrong-fingerprint negative controls exited 3 before worker launch or mutation. `--cleanup-target` without `--category` exited 4.
- Scans wire the shared Ctrl-C cancellation token into bounded file scanning and print partial machine-readable state before cancellation classification.

New hermetic end-to-end tests were added in this change:

- `apps/cli/tests/privacy_history.rs` drives the real CLI binary against temporary user-profile trees and constrained synthetic HKCU fixture namespaces. It covers distinct Windows selectors, common-dialog Open/Save and LastVisited scans, exact target selection, missing Office reporting, Office install/version/account inventory, parallel-version and unsupported-version filtering, preservation of non-history `Max Display` values in the target set, protected-document and `desktop.ini` exclusions, sibling-profile scan isolation, retention warnings, valid missing-Office no-op cleanup without worker launch, registry-fixture confinement, and wrong-fingerprint refusal before mutation.
- `apps/elevated-worker/tests/privacy_history.rs` drives the real `execute_plan` engine entry point with the real elevated-worker binary over its authenticated typed IPC protocol. It covers deletion of selected synthetic Office MRU values across direct, account-scoped, and parallel-version keys while unsupported Outlook/legacy values, the unselected `office-recent` category, and a sibling synthetic user namespace survive; selected temporary-file/directory deletion while unselected recent/jump-list/dialog categories, protected documents, shell metadata, sibling-user files, and original documents survive; and a locked executable remaining in place while the engine journals failure rather than success.

On this Linux development host those Windows-only tests were cross-compiled successfully for `x86_64-pc-windows-gnu` with `cargo test --no-run`, but they could not be executed here. They must be run by Windows CI or a Windows VM before being counted as runtime evidence. The valid CLI cleanup path still includes the production ShellExecute/UAC worker launch; the engine tests deliberately use the real worker and protocol without exercising interactive elevation.

## Explicit gaps and non-goals

Still unverified or out of scope:

- Real multi-user Windows accounts and separate `HKEY_USERS` hives. Current tests prove sibling synthetic namespaces/profile trees are not touched, but a multi-user VM is still required for the full cross-user acceptance criterion.
- Real Office-generated File MRU artifacts, real Click-to-Run/MSI combinations, Outlook data semantics, and side-by-side installed Office versions on a VM.
- Runtime execution of the new tests, restore round-trips for the new file/registry backups, and valid production CLI cleanup through an interactive UAC launch.
- Jump-list binary semantics. Synthetic files prove target precision, not interpretation of real jump-list containers.
- Forensic decoding of ComDlg32 binary PIDL data. The cleaner treats values in the dedicated dialog-history keys as history metadata without parsing or displaying their contents.
- RunMRU, typed paths, shell bags, thumbnail/icon caches, activity timeline, event logs, Prefetch, Recycle Bin, and network/cloud activity. These are not silently included in the Office/Windows history categories.
- Cleanup is a point-in-time privacy action, not a prevention or anti-forensics mode. Windows, Office, installers, and applications can recreate history or temporary data after cleanup.
