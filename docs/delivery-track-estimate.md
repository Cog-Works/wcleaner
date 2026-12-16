# WC-07 delivery-track estimate

Evidence date: 2026-12-16
Planning baseline: `PLAN.md`, `docs/parity-matrix.tsv`, `docs/m0-feasibility.md`, `docs/install-capture-benchmark.md`, `docs/catalog-benchmark.md`, and current GitHub issue state.

This is a remaining-work estimate, not a release commitment. Ranges assume the safety rules in `AGENTS.md` remain hard requirements: recovery before destructive enablement, resettable disposable fixtures for destructive validation, no inventory/trace upload by default, and no parity claim for unverified rows.

## Evidence baseline

- Parity matrix: 80 rows across 24 modules; 79 are `manual-derived-unverified` and 1 is `manual-conflict-recorded`. None may be treated as reference-verified parity evidence yet.
- zgx accessibility/rendering: visible 10k-row inventory rendering and checked-tree keyboard/UIA evidence now pass at 96 DPI through the default GPU presentation path on the CPU/Dx12 Basic Render Driver; NVDA and keyboard-focus evidence also exist at 96 DPI. Narrator itself, controlled OS-level 100/125/150/200% DPI, mixed-monitor behavior, broader keyboard-only workflow review, real client-hardware rendering, and integrated raster/direct-HWND fallback decisions remain unresolved.
- Legacy/platform evidence: x86 CLI/worker compile and link for `i686-pc-windows-msvc`, and both binaries pass I386 loader/entrypoint and read-only fixture-inventory smoke under WOW64 on the x64 Server host, while x86 core/Windows-adapter test suites also pass under WOW64. The x86 desktop feasibility experiment now passes compile/link plus checked-tree and 10k-row rendering/UIA harnesses under WOW64 when two small upstream zgx patches are applied; the second patch fixes the vendored-wgpu D3D12 pipeline-stream alignment bug, so the experimental D3D11 path is no longer required for the measured runtime path. That experiment is not integrated, and actual 32-bit OS launch/API evidence is still missing. Win7 tier-3 targets have no pinned-toolchain prebuilt std, but a nightly `-Zbuild-std` prototype now compiles/checks the full workspace and links CLI/worker/desktop binaries. Import analysis shows a small linker-level CLI/worker startup-compatibility path, while the static-CRT/delay-load desktop prototype plus the experimental zgx patch series now passes the conservative known-startup-import checker for Windows 7, Windows 8, and Windows 8.1 with zero measured blockers, with DPI, DXGI factory/interface, chain-1, and missing-DirectComposition branches exercised through forced current-host harnesses. A further experimental D3D11 interface patch removes the hard `IDXGIFactory6`/`IDXGISwapChain3` requirements and passes current-host checked-tree/10k-row harnesses, and a chain-1 fallback prototype passes forced current-host checked-tree/10k-row harnesses through plain `IDXGISwapChain1`/`Present`, with factory/interface fallback branches also exercised through forced current-host harnesses. Windows 8/8.1 still require real OS validation. The corrected patch series also links an i686 Win7-target desktop that passes the same conservative import checker for all three profiles and paints under WOW64, but current-host i686 build-std UIA evidence exposed an upstream windows-rs x86 COM out-parameter alignment bug; a temporary write_unaligned prototype makes both ordinary and Win7-target i686 build-std binaries pass checked-tree/UIA harnesses. The repair is not integrated or upstreamed. Desktop still requires zgx/wgpu runtime integration and real OS validation; no Windows 7/8/8.1/Server launch matrix exists. The optional zgx Vulkan fallback now has compile/import evidence as a vendor-driver-dependent legacy adapter, but Vulkan rendering itself is unproven on this VM and a raster or Direct3D 11 non-composition fallback decision remains. Experimental zgx Auto-to-raster and Direct3D 11 direct-HWND bitblt prototypes now have current-host x64 and i686 painted-pixel/UIA evidence after correcting zgx's unconditional no-redirection window surface. The corrected occlusion-proof harness also gives release-shaped evidence for the experimental direct-HWND path: both x64 and i686 Win7-target prototypes pass repeated populated 10k-row runs at approximately 59–60 fps after the persistent-buffer renderer correction. That narrows presentation-performance uncertainty but remains current-host experimental evidence, not legacy OS/driver proof. The remaining legacy cost is concentrated in legacy-patch integration/review and runtime validation now that upstream zgx is the committed dependency (the rebased 14-patch series applies and compiles for x64/i686 upstream zgx, but is not integrated product behavior; current-host product runtime evidence now exists for default GPU/raster/Auto, forced chain-1, experimental D3D11 composition, and direct-HWND bitblt, while Auto post-construction fallback and real legacy OS behavior remain unproven), production acceptance of a nightly custom-std toolchain, resettable per-OS/architecture VM validation, transparent/high-DPI behavior, real-driver performance, and production integration evidence; WCleaner currently forces GPU by default.
- Fixture/lab evidence: deterministic synthetic fixtures exist, but a formally resettable multi-OS VM lab with snapshots, multiple users, reboots, and power-loss injection does not.
- Capture prototype: ETW plus snapshot reconciliation is chosen as the measurement direction, with evidence for process-tree attribution, first-launch/path inference, noise filtering, pause timestamps, volume-aware normalization, and overhead measurements. Real nested installers, registry mutation recall, reboot/power loss, high-load dropped events, production cancellation, and WC-51 normalization remain incomplete.
- Catalog infrastructure: a 56-target comparison corpus (beyond the initial 25) plus signing, offline cache, matching, benchmark, maintenance, and publishing primitives exist. There is still no licensed clean-room capture corpus, independent replay evidence, measured cleanup corpus, or real long-tail coverage.
- CI cost baseline: the Windows job already runs format, clippy, tests, catalog regression, x64 release artifacts, and x86 non-desktop feasibility builds. Resettable VM qualification is not in CI and will dominate validation cost if added.

## Staffing assumptions

Range unit: one engineer-week means one focused engineer for one week. The estimate assumes:

- 1 senior Windows/Rust engineer owning engine, worker, recovery, and installer security.
- 1 Windows integration engineer owning installers, shell integration, browser/profile adapters, tracing, and platform matrix work.
- 1 desktop/accessibility engineer owning zgx, localization, keyboard/Narrator/high-DPI, and review UX.
- 1 QA/fixture engineer owning resettable VMs, fixture generation, differential runs, metrics, and negative controls.
- 0.5 catalog engineer/reviewer for clean-room capture production, replay review, freshness, and withdrawal.
- 0.2 release/security reviewer for signing, update trust, privacy, diagnostics, support, and release decisions.

A smaller team can implement the same scope, but calendar time increases because destructive validation, accessibility validation, catalog review, and platform qualification do not parallelize safely into one person.

## Remaining track ranges

| Track | Remaining engineering range | Critical dependencies | Main evidence still required | Risk owner |
| --- | ---: | --- | --- | --- |
| Recovery and storage hardening | 4–8 engineer-weeks | Existing journal/backup primitives; resettable VMs; low-disk/power-loss fixtures | crash injection around every transition, rollback drills, backup retention, concurrent recovery, restore fidelity metrics | senior Windows/Rust engineer |
| Standard uninstall MVP qualification | 6–10 engineer-weeks | recovery hardening; fixture lab; reference snapshots | identical-snapshot differential runs at Safe/Moderate/Advanced, zero protected loss, cancellation honesty, latency and restore-fidelity report | QA/fixture engineer |
| Advanced/forced removal, batch, picker, shell integration | 8–14 engineer-weeks | MVP qualification; typed worker contract; resettable destructive VM | mixed queue with failure/reboot, exact operation progress, ambiguous-target review, every picker action on resettable VM with negative controls | Windows integration engineer |
| Installation capture and traced uninstall | 12–20 engineer-weeks | WC-06 prototype; production capture session; resettable multi-VM replay lab | real nested installers, registry mutation recall, dropped-event/resource policy, reboot/power loss, cancellation, unrelated-write isolation, second-VM replay | Windows integration engineer |
| Trace library/catalog production and freshness | 10–18 engineer-weeks plus continuing operations | traced uninstall; clean-room licensed corpus; reviewer capacity | 25 initial captures then agreed 56-target corpus, provenance/reviewer/hash/cleanup records, independent replay, refresh/withdrawal service levels | catalog engineer/reviewer |
| Browser, Windows app, privacy, junk, autorun, and utility modules | 8–14 engineer-weeks | M1 recovery/journal; per-module fixture matrices | per-browser/profile before-after evidence, managed-policy cases, multi-user scope, locked targets, negative controls, cancellation and denied-access behavior | Windows integration engineer |
| Desktop personalization, accessibility, and localization | 5–10 engineer-weeks | controlled Windows client VMs; x86 dependency-distribution and upstream/fork patch-maintenance decision | Narrator at 100–200% DPI, high-DPI/mixed-monitor layouts, keyboard-only review/destructive-workflow breadth, localized static/dynamic status breadth, reduced-motion/contrast review, second-display-stack rendering validation | desktop/accessibility engineer |
| CLI, help, diagnostics, and supportability | 3–6 engineer-weeks | stable command surface; operation history | full command matrix, ambiguity/denied-elevation/reboot fixtures, documented exit-code comparison, desktop contextual help, human diagnostic review | senior Windows/Rust engineer |
| Installer, update, rollback, signing, and distribution | 5–9 engineer-weeks | signing material; real installer/update fixtures; rollback design | signed install/upgrade/remove matrix, Authenticode/signature negatives, interrupted-upgrade rollback, settings preservation, offline behavior, self-removal | release/security reviewer |
| Cross-version safety/performance qualification and parity audit | 8–16 engineer-weeks | all feature tracks; resettable OS matrix; licensed reference environment | per-platform metrics, protected-loss zero, rollback completeness, accessibility metrics, legacy-cell decisions, known-difference publication | QA/fixture engineer |

## Calendar estimate and dependencies

With the staffing assumptions above and substantial parallelization, a realistic remaining calendar range is **9–15 months** before a parity release candidate. A constrained one- or two-person effort should expect **18–30+ months**, because the resettable validation matrix, independent catalog review, accessibility validation, and clean-room captures are time-consuming even when implementation is fast. The WC-02 rendering evidence and WC-03 x86 desktop prototype narrow desktop implementation risk but do not materially shorten the calendar critical path, which is still dominated by resettable destructive validation, catalog production, accessibility validation, and cross-platform qualification.

Critical path:

1. Resettable fixture lab and recovery hardening.
2. Standard uninstall MVP qualification.
3. Advanced/forced/traced removal and production capture.
4. Catalog production and independent replay.
5. Cross-platform qualification and parity audit.

Catalog production should start as soon as traced removal can produce validated records, not wait for feature completion. Accessibility and legacy feasibility must also run in parallel because either can force architecture changes that are expensive after feature completion.

## Cost drivers and explicit risks

- **Resettable VM infrastructure** is currently the largest validation blocker. Persistent developer-machine evidence is not sufficient for destructive, reboot, registry-mutation, or multi-user acceptance rows.
- **zgx rendering/accessibility** is partially de-risked but not resolved. Visible x64 rendering, 10k-row performance, checked-tree keyboard interaction, NVDA, localization, and dense-layout evidence now exist at 96 DPI on one Server VM. Raster and direct-HWND fallback prototypes now have corrected current-host painted-pixel evidence, but they remain experimental rather than integrated product behavior. Narrator, controlled high-DPI/mixed-monitor behavior, broader keyboard-only workflow evidence, real client-hardware rendering, and the decision/qualification of the measured x86 integration path remain open.
- **Legacy Windows support** remains economically risky even though a nightly custom-std Win7 prototype now compiles/links. Production use would require a custom/nightly Rust toolchain plus graphics/API validation on real legacy images; the Windows 8/8.1 desktop known-import gap is closed in experimental patches and one D3D11 COM-interface adaptation prototype passes current-host harnesses, though real legacy runtime/graphics behavior remains unproven; unsupported cells must still be explicitly waived rather than silently dropped.
- **Reference comparison** requires licensed Revo installation and controlled identical snapshots. Manual-derived rows are not parity evidence.
- **Catalog breadth** has a long-tail operations cost. Signing/matching infrastructure does not equal coverage; each record needs clean-room capture provenance, review, replay, cleanup measurement, refresh, and withdrawal handling.
- **ETW capture fidelity** can degrade under load or across elevation/shell/script broker transitions. Dropped events must produce conservative incomplete-trace behavior, not hidden data loss.
- **CI cost** will grow materially once x86 artifacts, installer signing validation, multi-architecture builds, and resettable VM integration are added. The current GitHub-hosted CI can preserve compile/regression evidence but cannot by itself prove destructive or reboot behavior.
- **Privacy/support risk** remains because diagnostic redaction is conservative pattern matching, not a formal secret-detection proof.

## Unresolved accessibility and legacy gaps

These gaps must remain explicit in every release decision:

- No second Windows client/hardware display-stack rendering validation; current visible evidence is one Server VM through the CPU/Dx12 Basic Render Driver.
- No Narrator-specific evidence at 100–200% DPI. NVDA speech evidence exists only at 96 DPI and is a partial substitute, not acceptance-equivalent Narrator evidence.
- No keyboard-only end-to-end evidence for leftover review, picker actions, destructive confirmations, or recovery workflows.
- No high-DPI layout/mixed-monitor evidence.
- No integrated x86 desktop build because pinned upstream zgx/wgpu are not pointer-width clean; the measured pinned two-patch repair and D3D12 WOW64 runtime prototype, the measured upstream-upgrade four-repair GPU/raster runtime prototype, and the rebased 14-patch legacy series are not integrated product behavior, and actual 32-bit OS evidence is still absent.
- No actual 32-bit OS launch/API evidence even though x86 CLI/worker binaries compile/link and pass WOW64 loader/entrypoint smoke on the x64 host.
- No Win7 runtime/API/graphics evidence even though compile/link is now proven with a nightly custom-std prototype and a linker-only CLI/worker startup-compatibility prototype exists; prebuilt tier-3 std artifacts remain unavailable for pinned stable Rust 1.100.1, and desktop legacy API adaptation is still unintegrated and unproven on real legacy images despite the experimental Windows 8/8.1 import, D3D11 COM-interface, chain-1 fallback, WinRT-notification-gate, and dynamic-DirectComposition patches.
- No Windows 8/8.1 or Server SKU launch/API/graphics/signing matrix.
- No decision yet on whether unsupported legacy cells are excluded, waived, or carried by a compatibility adapter.

## Use of this estimate

Update this document whenever WC-02, WC-03, WC-04, WC-06, WC-27, WC-52, or WC-77 evidence changes materially. Treat ranges as planning uncertainty, not scope reductions. A documented waiver can narrow supported platforms or catalog claims, but it cannot convert an unverified parity-matrix row into parity.
