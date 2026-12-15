# File leftover scanning

Implementation anchor: `wcleaner-scanner`

The file scanner is read-only. It indexes explicitly supplied scan roots and returns typed candidates, ownership/exclusion reasons, logical bytes, reclaimable bytes, and traversal issues. It does not delete, quarantine, or mutate anything.

## Scope controls

- Callers must supply each root with ownership evidence; scanning is not a machine-wide file crawl.
- Hard links are counted once in `reclaimable_bytes`; `logical_bytes` remains per logical file item.
- Junctions, symlinks, and other reparse points are not followed, so traversal cannot escape the approved scan root through a link.
- Overlapping roots are deduplicated by normalized path.
- Depth and entry bounds stop traversal and report `truncated` instead of scanning outside scope.
- Metadata, permission, and file-identity failures are reported as issues; unreadable items are not guessed.

## Root derivation

Inventory install locations become high-confidence roots. Standard current-profile locations are inspected only at their first level by default, and a directory or shortcut becomes a root only for an exact case-insensitive product/publisher name match. Similar names are not automatic roots. The bounded standard locations include per-user AppData, per-user and shared Start Menu Programs locations, per-user Desktop, and shared Public Desktop. `uninstall plan`/`execute` also accept repeatable `--search-location` roots as additional custom locations; they are deduplicated, still use exact first-level product/publisher matching, and missing, file, symlink, junction, or otherwise redirected search locations are skipped rather than traversed and are reported in machine-readable `skipped_search_locations` output. `uninstall plan`/`execute` now accept explicit `--all-user-profiles`; only then does the CLI enumerate local `ProfileList` user roots, scan their `AppData\Roaming`/`AppData\Local` and Start Menu/Desktop first-level matches plus `ProgramData` and Public Desktop, exclude shared/system profiles, and report skipped redirected, linked, unavailable, or non-profile roots in machine-readable JSON. Junction and locked-path behavior is covered by synthetic cfg-gated Windows tests. Unit evidence covers custom-location dedupe/exact-name scanning plus rejection of file, missing, and symlinked search locations. Live read-only Windows Server 2022 evidence also passed a directory symlink as `--search-location`: it appeared in `custom_search_locations`, was reported as skipped because it was not a plain directory/redirected link, and was not traversed.

Forced-removal exact-name fallback uses the same bounded containment model for unregistered remnants: the CLI enumerates only the first level of the standard profile locations, `Program Files`, `Program Files (x86)`, and any repeatable `--search-location` roots. A child becomes a scan root only when its directory/file name, `.exe` stem, or `.lnk` stem exactly matches the requested name. Zero or multiple matches fail closed for review, reparse-point matches are skipped rather than followed, similar names do not become ownership evidence, and a unique matched root is rejected before scanning if it is itself a broad machine/profile root. Executable or shortcut stem matching applies only to files, never directories that merely carry an `.exe`/`.lnk` suffix. The search locations themselves are never recursively scanned.

## Current coverage

The scanner tests cover deterministic ordering, overlapping roots, hard-link logical-byte versus deduplicated reclaimable-byte accounting, custom exclusions, traversal bounds, non-following of junction scan roots and child junctions, explicit non-fatal reporting of locked files, and rejection of shared/service/non-profile roots. Hermetic Unix tests cover the portable equivalents that can run off Windows: symlinked scan roots are rejected without traversing their targets (the redirected-profile root equivalent), symlinked child directories are indexed as links without escaping the scan root, and permission-denied directories/files are reported as scan issues while readable siblings continue to scan. Denied items are absent or have zero reclaimable bytes rather than being guessed, so their issue records are the machine-readable signal that the scan is incomplete. Read-only local evidence: `inventory profile-locations` found eleven scan locations (AppData, Start Menu, Desktop, ProgramData, and Public Desktop locations for Administrator/cloudbase-init/shared scopes) and expanded `%systemroot%` case-insensitively and reported three service-profile paths skipped as outside non-shared Users profile roots; `uninstall plan --stable-id 41e15b26239f2173 --all-user-profiles` emitted `all_user_profiles: true` with eleven locations and completed read-only scanning without file-scan issues. In this machine inventory the candidate count was unchanged because the registered Git install directory already dominates results, so cross-profile fixture evidence remains required. Redirected `ProfileList` registration hives, Windows ACL-denied profile paths, and cross-profile negative controls still require the disposable VM lab from WC-04 before WC-23 can close.

CLI smoke command:

```powershell
cargo run -p wcleaner-cli -- scan files --root C:\path\to\fixture --max-entries 100
```
