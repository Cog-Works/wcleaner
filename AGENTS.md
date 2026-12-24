# WCleaner contributor instructions

These instructions apply to the entire repository.

## Start here

- Read [README.md](README.md) and the relevant milestone in [PLAN.md](PLAN.md). The goal is workflow parity with installed Revo Uninstaller Pro 5.5.6, not a copy of its UI, code, or proprietary logs.
- Use [GitHub issues](https://github.com/suryavamsi6/wcleaner/issues) for current scope, dependencies, and acceptance criteria. [backlog.tsv](backlog.tsv) is a planning snapshot. `WC-xx` identifiers are not GitHub issue numbers. Use `gh issue view <number>` to check the actual issue.
- Work on the requested issue. If asked to choose, start with an unblocked M0 task. Resolve prerequisites before dependent work. Build and test recovery before enabling destructive operations.
- Inspect the current tree and `git status` first. Keep changes focused and preserve unrelated edits. Do not commit local exports, machine inventories, private traces, backup data, secrets, or signing keys.

## Architecture

- Use Rust and pinned `zeronsh/zgx` for the Windows desktop app. Keep the UI responsive: perform scans and other blocking work off the UI thread, with progress and cancellation.
- Share one planning, approval, execution, and recovery engine between the GUI and CLI. Keep Windows calls behind narrow adapters. Document safety invariants for each `unsafe` block and use owned handles where possible.
- Keep inventory and history in local SQLite. Core workflows must work offline without an account. Never upload inventory or trace data by default.
- Prefer signed static catalog and update bundles. Introduce Laravel and PostgreSQL only if the publishing or licensing requirements in WC-57 justify a service. Treat imported traces and catalog entries as data, never executable instructions.

## Protect the machine

- Discovery and preview are read-only. Keep the UI unelevated. Use an authenticated, short-lived helper for specific approved operations only. The desktop may keep one standby helper with admin rights while its window is open; it can only start that short-lived helper. Never expose arbitrary elevated command execution.
- Show target identity, ownership evidence, account scope, and proposed changes. Invalidate approval when scope changes. Revalidate targets before mutation; skip ambiguous, shared, protected, or redirected items rather than guessing.
- For recoverable cleanup, verify backups and journal actions before changing anything. Stop if required recovery is unavailable. Make retries and restart recovery safe to repeat. Do not imply that restoring leftovers reverses a vendor uninstall.
- Junk files are the exception to backups: approved ones are deleted for good, only while size and time still match the review, and the review says so.
- Ask Windows for admin rights only when a target strictly needs them. The same helper runs with the user's own rights otherwise.
- Keep irreversible operations separate from routine cleanup and require explicit confirmation. Never run real uninstall, registry changes, startup changes, or erasure tests on the developer's machine. Use resettable Windows VMs and disposable volumes with synthetic data.

## Verify and hand off

For planning-only changes, check referenced files and run `git diff --check` (or `git diff --cached --check` for staged changes). Once a Rust workspace exists, run the relevant tests and the following checks from its root:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Keep destructive integration tests opt-in and outside the default test run. Test negative controls as well as intended changes: unrelated files and registry keys must survive, cancellation must not report success, and recoverable changes must round-trip after interruption.

Report the issue ID, changes, checks run, and unverified acceptance criteria. Record Windows version and architecture for platform-specific evidence. Do not claim feature parity or platform support without the evidence required by [PLAN.md](PLAN.md).
