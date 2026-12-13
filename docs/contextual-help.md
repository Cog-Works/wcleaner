# Contextual help index

`wcleaner-help` validates the contextual-help metadata used by future CLI and desktop integration. The checked-in index is `docs/help-topics.json`.

## Implemented

- Schema-versioned help topics with stable ids, module names, titles, summaries, repository-relative Markdown documents, keywords, destructive-action markers, elevation markers, and optional CLI command metadata.
- Validation rejects duplicate topic ids, empty metadata, missing keywords, non-Markdown or unsafe document paths, insufficient module coverage, and indexes with no destructive-action guidance.
- Deterministic module lookup and token-based search.
- A repository test verifies every linked document exists.
- Initial index coverage spans inventory, uninstall, leftovers, ownership, backups, selective restore, registry rollback, restore points, recovery, startup recovery, history, tracing, Hunter mode, Windows apps, browser cleanup, privacy history, junk cleanup, startup management, Windows Tools, irreversible erasure, CLI, diagnostics, and licensing.
- Added task-oriented guides for programs inventory/export, file/registry leftover review, ownership exclusions, backup verification/retention, selective restore/registry rollback, restore-point preflight, operation history/recovery, command-line usage, licensing, Windows Tools, startup management, traced program archives, Hunter mode, standard uninstall review/execution, browser extension review, browser privacy cleanup, Windows/Office privacy history, junk cleanup, Windows Apps reset/removal, irreversible actions, startup recovery, and reviewed support diagnostics under `docs/help/`.

## Boundary

This is metadata and documentation only. No zgx contextual-help panel, CLI `help` integration, link rendering, or independent usability test exists yet. Destructive/elevation markers are advisory metadata and do not replace approval or privilege enforcement.
