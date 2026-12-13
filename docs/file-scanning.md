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

Inventory install locations become high-confidence roots. Standard profile locations are inspected only at their first level, and a directory or shortcut becomes a root only for an exact case-insensitive product/publisher name match. Similar names are not automatic roots. Redirected and denied-path behaviors still require disposable-fixture evidence. Junction and locked-path behavior is covered by synthetic local tests.

## Current coverage

The scanner tests cover deterministic ordering, overlapping roots, hard-link size deduplication, custom exclusions, traversal bounds, non-following of junction scan roots and child junctions, and explicit reporting of locked files. Redirected profiles, denied paths, and cross-profile fixtures still require the disposable VM lab from WC-04 before WC-23 can close.

CLI smoke command:

```powershell
cargo run -p wcleaner-cli -- scan files --root C:\path\to\fixture --max-entries 100
```
