# Junk cleaner foundation

Implemented:

- Read-only junk scanning over explicit roots or default user TEMP plus Windows Temp.
- Conservative default filename patterns: `*.tmp`, `*.dmp`, `*.chk`, and `~*.*`.
- Custom wildcard patterns and path exclusions, bounded traversal depth/entries, no link following, hard-link-aware reclaimable byte totals inherited from the shared scanner.
- JSON output includes candidates, per-candidate evidence disposition, issues, truncation, and byte totals.

Verified locally with a disposable `C:\tmp\testjunk.tmp` fixture; the fixture was deleted after the read-only scan.

Explicit gaps:

- CLI deletion now exists behind approval fingerprints, exact target selection, journaled backup-before-delete recovery, cancellation, and protected-document filtering. Synthetic destructive rollback, locked-file, and negative-control evidence exists below; interrupted cleanup/restart recovery, standard-user UAC prompt/denial behavior, and a zgx guided deletion workflow remain incomplete.
- Named disposable-location presets are implemented for scan and clean: temp, dumps, error-reports, thumbnails, windows-update, and browser-cache (per-profile Chromium/Firefox pure cache stores). Size grouping UI, zgx guided review, and complete cleaning history integration remain incomplete. CLI custom roots/patterns, age filters, size/path sorting, exact item selection, and history journaling exist.
- Default patterns are intentionally conservative and are not claimed to match the reference tool's full ruleset.


## Live end-to-end evidence (Windows Server 2022 x64, elevated)

Against a synthetic fixture lab (`wcleaner-fixture-lab`) with two junk files and protected/unrelated negative controls:

- `junk scan` read-only identified exactly the two synthetic junk candidates.
- `junk clean --approve --approve-automatic-cleanup --approval-fingerprint <scan fingerprint>` executed through the real elevated worker: `completed_items: 2, failed_items: 0`, both files quarantined into the vault with SHA-256 entries and captured security descriptors.
- Negative controls (`NegativeControls/protected-document.txt` and unrelated fixture files) were byte-identical after execution.
- `backup restore-file` round-tripped the exact original file contents.
- Negative control: re-running clean with a stale fingerprint after adding a new matching file failed closed with exit 3 (`approval_required`, "target set changed since review") and no file was touched.
- A process-lifetime bug was found and fixed through this evidence: registering the Ctrl-C cancellation token twice in one CLI process previously failed the entire cleanup with `Ctrl-C signal handler already registered`; tokens now share one process-wide handler.

Elevated execution succeeded without an interactive UAC prompt because the shell itself was already elevated; standard-user UAC prompt/denial behavior remains separate evidence.


## Locked-file and link-traversal evidence (synthetic fixtures)

- Locked file: a `.tmp` fixture opened with Windows sharing mode `None` was scanned and then cleaned with explicit approval. The clean reported `completed_items: 0, failed_items: 1`, exited 1 with a machine-readable operational failure, and the worker error carried the honest OS detail "being used by another process (os error 32)". The locked file survived in place — no false success, no partial deletion.
- Link traversal: a symlink inside the scan root pointing at an outside victim directory was neither followed nor offered as a candidate; the victim file outside the root was unreachable through the link (`victim through link included: False`). Only the real file inside the root appeared as a candidate.
