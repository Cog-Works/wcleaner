# WCleaner

WCleaner is an offline-first Windows uninstaller and cleanup suite written in Rust with a pinned [`zeronsh/zgx`](https://github.com/zeronsh/zgx) desktop UI. The target is workflow parity with Revo Uninstaller Pro 5.5.6, measured against reproducible Windows fixtures. The repository contains the bootstrap workspace, safety contracts, a manual-derived parity matrix, inventory, journaling/recovery, catalog/update/capture/tracing implementation slices, and validation harnesses. Destructive workflows are approval-gated and are not release-approved; see `docs/release-readiness.md`.

## Windows x64 setup (test builds)

In a trusted successful Windows CI run, download the **wcleaner-setup-windows-x64**
artifact and unzip it. Compare the SHA-256 of **WCleaner-Setup-x64.msi** with the
run summary. Open that MSI, approve installation, then start **WCleaner** from
the Start menu. The per-machine installer puts the desktop, CLI and elevated
worker together under Program Files; there is no separate Visual C++ runtime
download. Keep the MSI for repairs. Uninstall via Windows Settings → Apps.

These CI previews are **unsigned**, not production updates. A checksum verifies
file integrity, not publisher identity. Do not disable Windows security checks.
Before installing another preview of the same version, uninstall the old preview.
The separate **wcleaner-windows-x64** portable ZIP still requires all three EXEs
together. See [installer lifecycle testing](validation/installer/README.md) for
the opt-in disposable-VM checks.

## Layout

- `apps/desktop` — zgx desktop shell and inventory UI
- `apps/cli` — command-line inventory, export, and fixture commands
- `apps/elevated-worker` — typed-operation worker boundary; no arbitrary elevated command execution
- `crates/core` — shared typed contracts, approval invalidation, ownership and protection policy
- `crates/windows` — narrow Windows adapters, currently uninstall registry and MSI discovery
- `crates/scanner` — bounded read-only file leftover indexing and size accounting
- `crates/junk` — shared junk preview, eligibility, exclusion, sorting, and automatic target policy
- `crates/storage` — SQLite migrations, operation journal, and recovery state
- `crates/fixtures` — resettable synthetic fixture generation
- `crates/qualification` — cross-version qualification evidence schema, evaluator, and report generator
- `crates/parity-audit` — fail-closed release-candidate parity evidence evaluator and report generator
- `docs/parity-matrix.tsv` — versioned Revo Pro 5.5.6 behavioral checklist
- `docs/operation-contracts.md` — privilege, approval, cancellation, and recovery boundaries
- `docs/inventory-discovery.md` — inventory source, identity, merge, and evidence rules
- `docs/ownership-policy.md` — deterministic ownership evidence and exclusion rules
- `docs/file-scanning.md` — bounded traversal, hard-link, and size-accounting rules
- `docs/registry-scanning.md` — registry view, shared-key, and value-matching rules
- `docs/execution-recovery.md` — approval-checked checkpoints, cancellation, and restart recovery
- `docs/file-quarantine.md` — verified file backup, quarantine, and restore boundaries
- `docs/restore-points.md` — typed restore-point preflight and verification gaps
- `docs/vendor-uninstall.md` — vendor uninstall parsing and execution gaps
- `docs/browser-extensions.md` — browser profile and extension inventory boundaries
- `docs/storage.md` — local SQLite integrity, migration, and privacy rules
- `docs/cross-version-qualification.md` — WC-77 platform-matrix evidence rules and publication workflow
- `docs/release-readiness.md` — WC-78 release-candidate decision, known differences, and blocking evidence audit
- `docs/parity-release-audit.md` — WC-78 structured parity evidence rules, traceability report, and publication workflow
- `PLAN.md` — milestone roadmap and release criteria

## Build and test

The toolchain is pinned in `rust-toolchain.toml`.

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --workspace --release --target x86_64-pc-windows-msvc
```

Useful commands:

```powershell
cargo run -p wcleaner-cli -- inventory list
cargo run -p wcleaner-cli -- inventory export --format json --output inventory.json
cargo run -p wcleaner-cli -- fixture create --root C:\path\to\disposable-fixture
cargo run -p wcleaner-desktop
```

Destructive integration tests must remain opt-in and run only on resettable Windows VMs or disposable volumes. Never test real uninstall, registry mutation, startup mutation, free-space cleaning, or permanent deletion on a development machine.

## Desktop walkthrough

Run `cargo run -p wcleaner-desktop -- --fixture-rows=10000` for an isolated,
read-only Programs list. Omit the flag to use real Windows inventory.

- The app opens on Home. Type to find a tool, program or junk file.
- **Ctrl+F** focuses search. **Ctrl+K** opens the actions of a page. **F1** opens offline, contextual help with its own
  search. **Esc** dismisses it. **F5** or **Ctrl+R** refreshes inventory.
- Tick one or more programs to uninstall them from one list. You approve that
  exact list first, and approving starts nothing. Inspect leftover files and registry entries before authorizing
  changes. The Junk Files review lists the exact selected paths. Delete
  removes them for good, without a backup, and the result distinguishes
  deleted files from files already absent.
- Windows asks for admin rights only when a change needs them, such as an
  uninstall or a service. Junk files, browser data and your own startup
  entries don't need them.
- **Settings → Disk surface** previews the chart using sample sizes. **Reduce
  motion** skips transitions without hiding information. Windows' own reduced
  motion preference and high contrast take precedence.

The native desktop embeds the Sweep mark, Geist, Geist Mono, and Lucide
artwork. Geist is the default interface font; an explicit font choice in
**Settings → Appearance** still applies live. Paths and aligned values use
Geist Mono, and Windows-provided dialogs keep their system fonts. See
[asset notices](apps/desktop/src/precision/LICENSE-sweep). No browser, web
fonts, or Pen runtime is needed.

## Roadmap

Start with M0 in [PLAN.md](PLAN.md). Live scope and dependencies are tracked in [GitHub issues](https://github.com/suryavamsi6/wcleaner/issues); [backlog.tsv](backlog.tsv) is the stable planning snapshot. Laravel is optional and must not be introduced unless the signed static catalog/publishing decision in WC-57 requires dynamic service state.
