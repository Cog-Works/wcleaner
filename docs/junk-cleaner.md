# Junk cleaner foundation

Implemented:

- Read-only junk scanning over explicit roots or default user TEMP plus Windows Temp.
- Conservative default filename patterns: `*.tmp`, `*.dmp`, `*.chk`, and `~*.*`.
- Custom wildcard patterns and path exclusions, bounded traversal depth/entries, no link following, hard-link-aware reclaimable byte totals inherited from the shared scanner.
- JSON output includes candidates, per-candidate evidence disposition, issues, truncation, and byte totals.

Verified locally with a disposable `C:\tmp\testjunk.tmp` fixture; the fixture was deleted after the read-only scan.

Explicit gaps:

- CLI deletion now exists behind approval fingerprints, exact target selection, journaled backup-before-delete recovery, cancellation, and protected-document filtering. Destructive rollback, locked-file interruption, and negative-control validation remain disposable-VM work; no zgx guided deletion workflow exists.
- Drive-wide scan presets, browser/application-specific junk categories, size grouping UI, zgx guided review, and complete cleaning history integration remain incomplete. CLI custom roots/patterns, age filters, size/path sorting, exact item selection, and history journaling exist.
- Default patterns are intentionally conservative and are not claimed to match the reference tool's full ruleset.
