# Contextual help index

`wcleaner-help` validates the contextual-help metadata shared by the CLI and desktop. The checked-in index is `docs/help-topics.json`.

## Implemented

- Schema-versioned help topics with stable ids, module names, titles, summaries, repository-relative Markdown documents, keywords, destructive-action markers, elevation markers, and optional CLI command metadata.
- Validation rejects duplicate topic ids, empty metadata, missing keywords, non-Markdown or unsafe document paths, insufficient module coverage, and indexes with no destructive-action guidance.
- Deterministic module lookup and token-based search.
- A repository test verifies every linked document exists.
- Initial index coverage spans inventory, uninstall, leftovers, ownership, backups, selective restore, registry rollback, restore points, recovery, startup recovery, history, tracing, Hunter mode, Windows apps, browser cleanup, privacy history, junk cleanup, startup management, Windows Tools, irreversible erasure, CLI, diagnostics, and licensing.
- Added task-oriented guides for programs inventory/export, file/registry leftover review, ownership exclusions, backup verification/retention, selective restore/registry rollback, restore-point preflight, operation history/recovery, command-line usage, licensing, Windows Tools, startup management, traced program archives, Hunter mode, standard uninstall review/execution, browser extension review, browser privacy cleanup, Windows/Office privacy history, junk cleanup, Windows Apps reset/removal, irreversible actions, startup recovery, and reviewed support diagnostics under `docs/help/`.

## Boundary

Desktop **Help** and `wcleaner-cli topics selective-restore --full` use the same offline built-in guides, not files in the current directory. Destructive and elevation markers do not replace safety checks. Independent usability evidence is still required.
