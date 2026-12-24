# Junk cleaner foundation

Implemented:

- Read-only junk scanning over explicit drive/folder roots or default user TEMP plus Windows Temp, with named disposable-location presets for scan and clean: temp, dumps, error-reports, thumbnails, windows-update, and browser-cache (per-profile Chromium/Firefox pure cache stores).
- Conservative default filename patterns: `*.tmp`, `*.dmp`, `*.chk`, and `~*.*`; custom include wildcards, exact and wildcard path exclusions, age filters, bounded traversal depth/entries, cooperative cancellation, no link following, and hard-link-aware reclaimable byte totals inherited from the shared scanner.
- One shared `wcleaner-junk` preview/target-selection policy for CLI and zgx. Only regular non-link files can be automatic targets. Personal document/media/archive/database-like filename formats are hard-excluded even when a broad pattern such as `*` matches them. Manual-review rows remain visible but are outside automatic targets and eligible byte totals.
- JSON preview output separates review totals from exact automatic eligible logical/reclaimable bytes. Size and path ordering are display ordering only; the approval fingerprint remains bound to the exact automatic target serialization, independent of display order.
- CLI deletion requires `--approve`, `--approve-automatic-cleanup`, and the reviewed fingerprint, then executes the exact rescanned file targets through the journaled engine, which deletes them for good without a backup. Empty results are explicit no-ops. The zgx page uses the same filtered automatic target set for its review, approve and delete steps.

## Automated synthetic-fixture coverage

Portable hermetic `wcleaner-junk` tests use generated fixture trees and cover:

- broad `*` matching with exact eligible logical/reclaimable byte totals;
- protected document/media names never entering preview targets;
- matching directory names never becoming directory/tree deletion targets while matching files below them remain individual file targets;
- exact and wildcard path exclusions removing only the excluded items from preview and automatic targets;
- candidates marked as links never becoming eligible even if file-like byte metadata is present;
- size/path sorting, minimum-age filtering, and manual-review visibility without automatic eligibility.

Windows-cfg-gated engine tests use disposable temporary fixtures and cover the execution half of the acceptance criteria: the automatic sibling is deleted without leaving a backup while exact-excluded and protected negative controls survive byte-identically, and a locked `.tmp` file produces one failed item, no false success, no cancellation, and unchanged source bytes. These tests are synthetic and are not run against real user data.

## Live end-to-end evidence (Windows Server 2022 x64, elevated)

This run was made when junk files still went to the backup vault. Permanent
deletion replaced that on 2026-12-24 and is covered by the automated tests above.

Against a synthetic fixture lab (`wcleaner-fixture-lab`) with two junk files and protected/unrelated negative controls:

- `junk scan` read-only identified exactly the two synthetic junk candidates.
- `junk clean --approve --approve-automatic-cleanup --approval-fingerprint <scan fingerprint>` executed through the real elevated worker: `completed_items: 2, failed_items: 0`, both files quarantined into the vault with SHA-256 entries and captured security descriptors.
- Negative controls (`NegativeControls/protected-document.txt` and unrelated fixture files) were byte-identical after execution.
- `backup restore-file` round-tripped the exact original file contents.
- Re-running clean with a stale fingerprint after adding a new matching file failed closed with exit 3 (`approval_required`, "target set changed since review") and no file was touched.
- A locked `.tmp` fixture opened with Windows sharing mode `None` was scanned and then cleaned with explicit approval. The clean reported `completed_items: 0, failed_items: 1`, exited 1 with a machine-readable operational failure, and the worker error carried the honest OS detail "being used by another process (os error 32)". The locked file survived in place.
- A symlink inside the scan root pointing at an outside victim directory was neither followed nor offered as a candidate; the victim file outside the root was unreachable through the link. Only the real file inside the root appeared as a candidate.

Elevated execution succeeded without an interactive UAC prompt because the shell itself was already elevated.

## Explicit gaps

- Permanent deletion as a standard user is not verified on a real PC. It needs no UAC prompt.
- Windows system roots remain review-only under the ownership policy even when a preset scans them; they are visible evidence, not automatic cleanup targets.
- The zgx page has default-pattern review and cleanup execution, but not guided include/exclude/age/drive configuration controls or complete category grouping/history presentation.
- Default patterns are intentionally conservative and are not claimed to match the reference tool's full ruleset. Workflow parity is not claimed.
