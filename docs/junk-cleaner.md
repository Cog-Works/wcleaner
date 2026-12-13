# Junk cleaner foundation

Implemented:

- Read-only junk scanning over explicit roots or default user TEMP plus Windows Temp.
- Conservative default filename patterns: `*.tmp`, `*.dmp`, `*.chk`, and `~*.*`.
- Custom wildcard patterns and path exclusions, bounded traversal depth/entries, no link following, hard-link-aware reclaimable byte totals inherited from the shared scanner.
- JSON output includes candidates, per-candidate evidence disposition, issues, truncation, and byte totals.

Verified locally with a disposable `C:\tmp\testjunk.tmp` fixture; the fixture was deleted after the read-only scan.

Explicit gaps:

- No deletion workflow is exposed. It requires review selection, protected-path policy, backups/Recycle-Bin behavior, cancellation, journaling, and disposable-volume tests.
- No drive-wide scan presets, browser/application-specific junk categories, age filters, size grouping, zgx UI, or cleaning history integration exists yet.
- Default patterns are intentionally conservative and are not claimed to match the reference tool's full ruleset.
