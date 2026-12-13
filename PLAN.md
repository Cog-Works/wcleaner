# WCleaner — Windows uninstaller and cleanup suite

Goal: match the observable workflows of installed Revo Uninstaller Pro 5.5.6. Build original code, UI and installation records. Pro Portable is a separate edition, not a substitute for desktop parity. No parity claim until the evidence below passes.

Architecture: Rust workspace with pinned zeronsh/zgx UI, Windows API adapters, planning engine, SQLite inventory/history and protected local backup storage. Keep UI unelevated; use an on-demand signed helper with authenticated, narrowly scoped requests. Revalidate targets at execution. GUI and CLI share the same policy, preview and journal. Local operations must work offline without accounts. Never upload inventory or personal traces by default.

Backend decision: publish signed, versioned catalog and update bundles via static hosting first. Add Laravel + PostgreSQL, queues and object storage only if multi-editor review, staged releases or license management require dynamic state. Keep signing keys outside the web application. No remote execution.

## M0 — Define parity and prove feasibility
- Turn the manual, options, CLI and release notes into a versioned checklist. Record reference input, expected output, target OS, test ID, owner and evidence for each behavior. Recheck version at release.
- Prototype zgx accessible virtual lists, tree selection, high DPI, keyboard navigation, tray targeting and progress cancellation. Test Rust runtime, rendering and signing on Windows 10/11 x64 first, then 7/8/8.1, x86 and applicable Server editions. Budget compatibility builds or native adapters for gaps; do not silently drop platforms.
- Build resettable VM fixtures with known owned, shared and unrelated files/keys, multiple users and broken installers. Exit: record baseline results and platform blockers before committing estimates.

## M1 — Inventory and recovery first (after M0)
- Discover per-user and machine MSI/EXE entries in both registry views. Deduplicate without merging side-by-side versions. Include updates, system and hidden entries, search, groups, filters, sorting, exports, entry editing, repair/change, properties and location actions.
- Implement restore points, full registry backup and recovery instructions, per-item key backups, Recycle Bin or file vault, retention and selective/full restore. Journal each change; detect low space, unavailable restore services, locked items, reboot and interrupted work. Explain that backing up leftovers cannot reverse a vendor uninstall.
- Exit: inventory matches fixtures. Restore selected and complete cleanup sets after simulated interruption. Block unattended changes when required recovery is unavailable.

## M2 — Standard uninstall MVP (after M1)
- Analyze ownership, run vendor uninstall with visible progress, distinguish cancellation, errors and restart. Offer Safe, Moderate and Advanced scans of registry, files and folders, current or all accounts, with exclusions and evidence per match.
- Review trees separately, preview size and allow item selection. Protect shared dependencies, user documents, system paths and redirected paths. Show per-item results and searchable/exportable history for complete and partial operations across modules.
- Exit: compare identical VM snapshots against the reference. No protected fixture removed, all selected recoverable leftovers restored, no false success on cancellation. This is an MVP, not parity.

## M3 — Advanced removal and desktop integration (after M2)
- Forced removal by name, path or executable, missing uninstallers, orphan cleanup, forced MSI and optional catalog matching. Quick single/batch mode: one recovery checkpoint per queue, supported silent flags, interactive fallback, selective automatic cleanup, retry, skip, pause and reboot resume.
- Add Explorer actions and a draggable Hunter-style picker for windows, desktop shortcuts and tray items. Resolve identity before offering uninstall, forced removal, startup control, process management, properties or folder actions.
- Exit: a mixed queue with one failed app and a restart finishes without replaying successes. Ambiguous targets require review.

## M4 — Windows apps and browser extensions (after M2, parallel with M3)
- Separate Store and preinstalled apps; support reset, individual and quick batch removal, all-user scope, protected-package checks, leftovers and history.
- Group extensions by profile and browser for Chrome, Edge, Firefox, Opera and legacy Internet Explorer where available. Distinguish direct removal from uninstall with scanning; respect managed policies.
- Exit: validate two users, locked browsers, managed extensions and non-removable packages. No changes outside the selected scope.

## M5 — Installation tracing and online logs (start capture prototype in M0; integrate after M2)
- Monitor installation, child processes, first launch and restart boundaries. Correlate file and registry changes with snapshots; flag unrelated activity. Support complete, advanced and custom traced removal with item review.
- Manage, rename, change icon, delete, inspect, export text/HTML and import/export portable logs. Validate imported data and remap machine-specific paths. Never treat logs as executable instructions.
- Build original records in clean VMs. Match version, architecture and locale; offer searchable online logs, local cache, custom cleanup, signed updates and revocation. Start with 25 representative apps, then expand against a published comparison set. Track match coverage and maintenance separately from shipping the client.
- Exit: replay on a second VM, reject altered/incompatible bundles and isolate concurrent unrelated writes. Match or exceed reference coverage and cleanup on the agreed corpus before claiming catalog parity; disclose unmeasured long-tail gaps.

## M6 — Utilities (after M1; integrate with history before release)
- Autorun manager with reversible changes; junk scanner with custom patterns, drive scope and exclusions; searchable Windows tool launcher with availability checks. Compare tool by tool with manual.
- Separate browser, Office and Windows history cleaners with per-category preview and consent. Preserve unrelated profiles and unselected data.
- Include free-space privacy cleanup and permanent file/folder deletion as distinct irreversible workflows. Require separate confirmation, explain SSD and backup limitations, refuse unsupported targets and test only on disposable volumes.
- Exit: verify each tool independently, including cancellation, denied access and preserved negative controls.

## M7 — Release and parity audit (after M3–M6)
- Finish CLI coverage, reports and exit codes, shortcuts, themes, localization, layout and settings import/export, exclusions, help, diagnostics and support. Ship signed installer, upgrades, rollback, self-removal and update checks. If commercial, test trial, online/offline activation, transfer, renewal and continued use of entitled builds.
- Run differential tests across the OS matrix. Track residual owned items, false positives, restore fidelity, duration, memory, accessibility and offline behavior. Publish known differences. Require every checklist row verified, zero protected-item loss in the test corpus, successful recovery drills and no open critical defects. A waiver is a documented gap, not parity.

Planning: estimate after M0. Critical path is recovery → standard uninstall → advanced/traced removal → audit. Start catalog production early; legacy zgx compatibility and catalog breadth are the largest schedule risks.

References: https://www.revouninstaller.com/products/revo-uninstaller-pro/ | https://www.revouninstaller.com/online-manual/ | https://github.com/zeronsh/zgx
