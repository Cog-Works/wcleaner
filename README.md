# WCleaner

WCleaner is an offline-first Windows uninstaller and cleanup suite written in Rust with a pinned [`zeronsh/zgx`](https://github.com/zeronsh/zgx) desktop UI. The target is workflow parity with Revo Uninstaller Pro 5.5.6, measured against reproducible Windows fixtures. The repository contains the Precision desktop, Windows inventory, journaling/recovery, catalog/update/capture/tracing implementation slices, packaging previews, and validation harnesses. Destructive workflows are approval-gated and are not release-approved; see `docs/release-readiness.md`.

## What is in the app

- **Programs** — real Windows uninstall inventory with filtering, grouping, saved columns, a bounded inspector, and a review queue. Selecting rows is not consent: each vendor uninstall still needs its own fresh confirmation, and leftover file/registry review has a separate scoped approval.
- **Grouped navigation** — **Cleanup** (Junk Files, Browser Cleaner, Extensions), **Uninstall** (Programs, Hunter Mode, Windows Apps), **System** (Autoruns, Windows Tools, Trace Logs), **Safety & Audit** (Backup Manager, Operation History), plus Settings. Several modules are inventory/preview surfaces whose destructive actions remain gated or incomplete as documented in their guides.
- **Precision visual system** — native ZGX rendering with the Sweep mark, dark default, light/dark/system themes, five accent presets, embedded Geist/Geist Mono/Lucide assets, and motion that respects **Reduce motion** and Windows' own motion/contrast preferences.
- **Offline help and diagnostics** — **F1** opens embedded contextual help; Settings exposes local diagnostics export and product-update status. Nothing uploads inventory or trace data by default.

## Windows x64 test builds

These are **unsigned lab previews**, not production updates, and not GitHub
Releases. Only run them on a disposable Windows VM or resettable test machine.
A checksum verifies file integrity, not publisher identity. Do not disable
Windows security checks.

- **MSI preview (CI artifact).** In a trusted successful Windows CI run, download
  the **wcleaner-setup-windows-x64** artifact and unzip it. Compare the SHA-256
  of **WCleaner-Setup-x64.msi** with the run summary. Open that MSI, approve
  installation, then start **WCleaner** from the Start menu. The per-machine
  installer puts the desktop, CLI and elevated worker together under Program
  Files; there is no separate Visual C++ runtime download. Keep the MSI for
  repairs. Uninstall via Windows Settings → Apps. Before installing another
  preview of the same version, uninstall the old preview.
- **Standalone Inno Setup preview.** The **Windows standalone Setup preview**
  workflow builds an offline x64 Inno Setup 6.7.3 EXE with the native Modern
  Dark style and Sweep icon. PR builds verify packaging only; a manually
  dispatched protected-main run (or a `v*` tag) emits the
  `WCleaner-Inno-Dark-…-Setup-x64-UNSIGNED` artifact. The Inno edition rejects
  the legacy MSI updater and does not silently migrate an existing MSI install.
  See [standalone Inno preview](docs/standalone-inno-preview.md) and
  [Windows Setup preview](docs/windows-setup-preview.md).
- **Store-identity MSIX lab candidate.** The **WCleaner Store-identity MSIX
  candidate (lab only)** and **WCleaner Store package (protected main)**
  workflows build the real desktop/CLI/worker under the Store package identity,
  with the same shared `git` tag/version scheme (for example `v1.2.3` → Setup
  `1.2.3` and MSIX `1.2.3.0`). Nothing here signs, certifies, or submits to the
  Store. See [Store packaging](installer/store/README.md) and
  [shared release tags](docs/unified-windows-release.md).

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
- `docs/precision-desktop.md` — Precision ZGX layout, spacing, accent presets, keyboard workflow, and read-only smoke checks
- `docs/zgx-prototype.md` — leftover review and desktop verification boundaries
- `docs/standalone-inno-preview.md` — standalone Inno Setup 6.7.3 preview and MSI-migration rules
- `docs/unified-windows-release.md` — shared release tags for Setup/MSIX, Store submission boundaries, and signing gaps
- `docs/windows-setup-preview.md` — standalone Setup artifact rules and the unsigned-preview boundary
- `docs/help/product-updates.md` — product-update channel and Store-channel behavior
- `validation/` — opt-in VM harnesses (installer lifecycle, accessibility, picker, wipe)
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
read-only Programs list. Omit the flag to use real Windows inventory. Add
`--smoke-test` for a non-interactive smoke check (see
[Precision desktop](docs/precision-desktop.md)).

- **Ctrl+K** focuses search. **F1** opens offline, contextual help with its own
  search. **Esc** dismisses it. **F5** or **Ctrl+R** refreshes inventory.
- **Alt+O** opens Settings (appearance, product updates, diagnostics).
  **Ctrl+Alt+T** opens Trace Logs. **Ctrl+L** opens the monitored-install
  dialog. **Ctrl+U** arms the selected app's vendor uninstall; a second distinct
  activation confirms it.
- Programs selection forms a review queue, not blanket consent to uninstall
  applications. Inspect leftover files and registry entries before authorizing
  changes. **F2** opens leftover review for the inspected record; **F3** switches
  between registry and files, **F4** cycles scope, **F6** intensity, **F7**
  toggles a row, **F8** marks eligible items, **F9** clears, **F10** opens the
  summary, and **Esc** backs out. Approving the summary still does not apply it.
  The Junk Files review lists the exact selected paths; its result distinguishes
  files moved to quarantine from files already absent. Quarantine size is not a
  claim of physical disk space recovered.
- **Settings → Appearance** offers light/dark/system themes, accent presets
  (Orange, Blue, Teal, Violet, Slate), and an explicit font choice; Geist is the
  default interface font and Geist Mono is used for paths and aligned values.
  **Settings → Disk surface** previews the chart using sample sizes. **Reduce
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
