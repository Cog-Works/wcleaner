# M0 feasibility notes

Evidence version: `2026-12-16.7`
Host: Windows Server 2022 x64 Devin VM, no attached GPU, Microsoft remote/display-driver environment  
Rust: 1.100.1 (`x86_64-pc-windows-msvc`)  
zgx: `a8acdd717cf6ab8dbc9510875bda1fe337113c69` (0.3.0)

## Current evidence

| Check | Result | Evidence |
| --- | --- | --- |
| Rust/zgx Windows x64 build | Pass | `cargo check`, tests, and release build complete locally. |
| Desktop process startup | Pass at 100% DPI | `wcleaner-desktop.exe` starts, reaches stable geometry, presents painted content, and remains responsive in the fixture measurements below. |
| Accessibility tree | Partial | The smoke inventory node is a `ScrollView` with `size_of_set=10001` and non-empty bounds in the 10k-row fixture. Keyboard focus/order and NVDA speech transactions pass at 96 DPI; Narrator itself and controlled OS DPI remain untested. |
| Visual presentation on this VM | Pass through the default GPU path at 100% DPI | The default presentation path paints the shell through Microsoft Basic Render Driver (`Cpu, Dx12`). The software raster path remains transparent/unpainted on this display stack and is a documented fallback failure. |
| 10k-row virtual list performance | Pass at 100% DPI with visible rendering | `wc02_10k_render_test.ps1`: 151 paced frames over 2.5 s, 60.0 fps, max frame gap 16.67 ms, working set 132.41 MiB before / 132.84 MiB after / 147.31 MiB peak, painted shell palette plus row ink, `size_of_set=10001`. |
| Checked-tree keyboard and rendering | Pass at 100% DPI | `wc02_checked_tree_test.ps1`: 9/9 ordered real-keystroke transitions observed for active-descendant movement, open, child entry, End, typeahead, second open, Home, and two Space checkbox toggles; final painted capture showed the expanded tree and checked boxes. |
| Narrator at 100–200% DPI | Not yet measured | NVDA evidence exists at 96 DPI as a partial substitute, but Narrator itself, controlled 100/125/150/200% OS DPI, and mixed-monitor DPI still require interactive Windows client VMs. |
| x86 (`i686-pc-windows-msvc`) CLI/worker build and x64-host smoke | Pass (compile/link plus WOW64 runtime smoke) | Rust 1.100.1 on Windows Server 2022 x64: x86 `cargo check` and `cargo build` pass for CLI/worker. `scripts/check_x86_wow64_smoke.ps1` verifies both outputs are I386 PE binaries, launches `wcleaner-cli.exe --help` successfully with exit 0, runs a read-only fixture-backed inventory-list workflow that emits the expected JSON entry, and confirms `wcleaner-elevated-worker.exe` reaches its argument validator with the expected usage error. `cargo test -p wcleaner-core -p wcleaner-windows --target i686-pc-windows-msvc` also passes under WOW64: 129 tests passed and one opt-in synthetic-process termination test remained ignored. Together these prove loader/entrypoint execution, core/domain behavior, Windows-adapter behavior, and basic CLI fixture processing under WOW64 on an x64 host; it is still not launch evidence on an actual 32-bit Windows OS. |
| x86 (`i686-pc-windows-msvc`) desktop build and x64-host runtime prototype | Feasible with one upstream patch plus zgx's experimental D3D11 path; **not integrated** | Unmodified pinned zgx still fails x86 compilation at exactly two `SetWindowLongPtrW` type errors. In an isolated experiment, applying `docs/zgx-x86-window-long.patch`, pointing the zgx dependencies at that patched checkout, and enabling zgx's `d3d11` feature made the full workspace `cargo check` and `cargo build -p wcleaner-desktop --target i686-pc-windows-msvc` pass. The resulting I386 binary passed the checked-tree and 10k-row rendering/UIA harnesses under WOW64 with `ZGX_D3D11=1`. The default D3D12 path still fails pipeline creation under WOW64, actual 32-bit Windows remains untested, and the committed dependency pin is unchanged. |
| Win7 MSVC tier-3 targets | **Blocked toolchain** | `rustup target add x86_64-win7-windows-msvc` with pinned Rust 1.100.1 reports no prebuilt artifacts for the low-tier target. Win7 experiments require a deliberate `-Z build-std`/custom-toolchain investigation before any support claim. |
| Legacy Windows 7/8/8.1 and Server matrix | Not yet measured | Requires resettable VM lab. No launch, runtime API, graphics, signing, or OS-SKU evidence exists yet. |


Follow-up evidence `2026-12-13.3`: an opaque light root background was added to the desktop shell and retested with `ZGX_RENDERER` fallback behavior available. The accessibility tree exposed the expected synthetic Operation-history row and search/navigation state, but the client still showed the desktop through the window. This rules out the missing root background as the sole cause on this VM; visible zgx presentation remains blocked pending a supported Windows client/display environment.

Follow-up evidence `2026-12-16.1`: the accessibility harness suite under
`validation/accessibility/` now provides paint-independent evidence that was
absent at the first measurement. All harnesses pass reproducibly on this VM
against the current build and are committed in-repo:

- **Screen-reader transaction**: NVDA 2024.4 (portable, debug speech logging)
  announces the WCleaner window and narrates Programs, Hunter, and Windows
  apps as buttons while focus moves (`uia_screenreader_test.ps1`). This is a
  real screen reader consuming the AccessKit tree through Windows UIA, not a
  simulation; it substitutes for Narrator on this audio-less host.
- **Keyboard navigation**: all 11 navigation modules expose as properly
  named UIA buttons (49 buttons, zero unnamed); UIA InvokePattern navigation
  switches modules with correct content, and injected Ctrl+digit accelerators
  reach the shell keymap (`uia_keyboard_test.ps1`).
- **Tab focus order**: injected Tab walks the navigation in the exact
  canonical order with 10 distinct programmatic focus stops tracked through
  the system-wide focused element (`uia_tabfocus_test.ps1`).
- **Font scaling**: nav button geometry measurably scales 151x34 to 188x54
  at 2.0x font scale in the live shell (`uia_fontscale_test.ps1`). This is
  application font-scale evidence, not OS DPI scaling, which this
  single-display VM cannot vary.
- **German runtime localization and dense layout**: the live shell renders
  German module content with persisted `language=de`, and the dense-layout
  harness requires zero in-viewport horizontal overflow, left-edge clipping,
  or collapsed controls in both languages across all 11 modules
  (`uia_german_test.ps1`, `uia_german_layout_test.ps1`).
- **Settings round-trip through the UI**: invoking Settings -> Deutsch ->
  English through the accessibility tree persists the language change each
  way (`uia_settings_roundtrip_test.ps1`).

Evidence boundaries at that point: visible painted-pixel presentation was
still unproven; Narrator itself, OS-level DPI scaling, and multi-monitor
behavior still required a resettable Windows client VM. These limitations
are partly superseded by the rendering corrections and WC-02 harnesses below.

Follow-up evidence `2026-12-16.2`: pixel-level capture now makes the
presentation defect machine-checkable rather than observational
(`validation/accessibility/pixel_paint_test.ps1`):

- PrintWindow captures of the client area are 95.7% pure black with zero
  pixels matching the shell palette in both the default and the raster
  renderer (`ZGX_RENDERER=raster`).
- Screen-region capture at the window rectangle shows the pixels of
  unrelated windows behind it crisp and undisturbed: the window is
  transparent to its background in the most literal sense.
- Window chrome (non-client title bar) does render, so the failure is
  specific to client-area composition/presentation, not window creation.

Correction `2026-12-16.3` (independent reviewer rerun, locally
reproduced): the universal-impossibility conclusion above is wrong. Only
the software raster path fails to present on this VM. With
`ZGX_RENDERER=gpu` the window paints correctly — screen capture shows the
shell palette covering the client area (content-bg 62.8%, nav-bg 6.2%)
even though the only adapter is the Microsoft Basic Render Driver (CPU,
Dx12); the shader log confirms the first frame is presented by the GPU
path on that adapter. The earlier harness silently forced the raster
renderer when its selector variable was unset, so the "both renderers
fail" claim never actually tested the GPU path.

What stands after the correction:

- The software raster presentation path genuinely does not present on
  this VM (transparent to the background) — a raster-path boundary, not
  a universal one.
- The GPU path presents correctly here through the CPU/Dx12 adapter, so
  painted-pixel evidence IS obtainable on this VM and the harness now
  defaults to it (`pixel_paint_test.ps1` exit 0).
- Text legibility/contrast and visual truncation quality remain open
  evidence questions, but they are now investigable in principle.

Follow-up evidence `2026-12-16.4`: the missing WC-02 visible-rendering
fixtures are now committed and passing as read-only validation harnesses:

- `validation/accessibility/wc02_10k_render_test.ps1` launches the normal
  desktop binary in `--smoke-test --fixture-rows=10000` mode with an
  isolated settings profile and no harness-forced renderer. At system DPI
  96 (100%) it captured the painted window only after the lower content
  region contained row ink. Passing measurements: shell content palette
  65.87%, navigation palette 9.20%, lower-content dark row ink 0.603%,
  151 paced frames, 60.0 fps, maximum frame gap 16.67 ms, memory
  138,846,208 bytes before / 139,288,576 bytes after / 154,464,256 bytes
  peak, non-empty inventory bounds, and virtual accessibility
  `size_of_set=10001`. The captured image visibly shows `10000 of 10000
  entries` and multiple painted fixture rows.
- `validation/accessibility/wc02_checked_tree_test.ps1` launches
  `--fixture-tree`, gives the first tree row genuine input focus, and drives
  real OS-level keystrokes. The fixture journal observed all 9 ordered
  transitions in sequence: first-row selection, Right opening `system-tools`,
  Right entering `tool-0`, End reaching `orphans`, `u` typeahead selecting
  `user-apps`, Right opening `user-apps`, Home returning to `system-tools`,
  and Space checking the System Tools and User Applications checkboxes after
  Tab focus. Windows UIA independently exposed both parent nodes as
  `TreeItem`/Expanded, System Tools as selected, the two exercised checkboxes
  as ToggleState On, and the untouched Drivers checkbox as ToggleState Off.
  The final painted capture had 96.96% opaque fixture background
  and 0.540% dark text/control ink, visibly showing the expanded tree,
  checked boxes, and focus rectangle.

This closes the previous visible 10k-row/checked-tree evidence gap at 100%
DPI. It does not close the WC-02 acceptance criterion by itself: Narrator
itself has not been measured, controlled OS-level 100/125/150/200% DPI is
unavailable on this single-display Server VM, mixed-monitor DPI is untested,
and no second client hardware/display stack has validated renderer fallback.

Follow-up evidence `2026-12-16.7`: the x86 desktop feasibility boundary is
now measured rather than inferred. The experiment used an isolated zgx
checkout at pinned `a8acdd7`; no wcleaner dependency pin or product source
was changed.

- Unmodified pinned zgx x86 compilation fails in exactly two production
  type errors, both in `crates/zgx-desktop/src/popup_window/win32.rs`:
  `SetWindowLongPtrW` receives `isize` at the user-data and owner-window
  call sites, while 32-bit Windows aliases that API to `SetWindowLongW`
  and expects `i32`.
- `docs/zgx-x86-window-long.patch` is the complete compile repair used for
  the experiment: one file, +38/-8, adding a pointer-width-cfg conversion
  helper and wrapping all setter call sites consistently. It applies
  cleanly with `git apply` at the pinned commit.
- Isolated upstream checks with that patch: `cargo check -p zgx-desktop
  --target i686-pc-windows-msvc --locked` passed in 19.14 s,
  `cargo check -p zgx-components --target i686-pc-windows-msvc --locked`
  passed in 8.77 s, and the x64 `zgx-desktop` regression check passed in
  1m19s. `cargo check --tests` for x86 zgx is a separate upstream test
  boundary because zgx's dev-dependencies compile `zgx-module`, which
  deliberately emits `compile_error!("zgx-module reads values by their
  64-bit layout")`; that does not affect the production zgx/zgx-desktop/
  zgx-components path measured here.
- A temporary local-path dependency experiment (not committed) first made
  `cargo check --workspace --target i686-pc-windows-msvc --offline` pass
  in 1m03s. With zgx's `d3d11` feature enabled, `cargo build -p
  wcleaner-desktop --target i686-pc-windows-msvc --offline` passed in
  1m31s. The final output was verified as PE machine `0x14c` (I386), size
  69,560,320 bytes.
- Runtime evidence is renderer-split. With zgx's default D3D12 path, the
  x86 process starts and exposes some UIA structure, but wgpu reports
  `Shader translation error for stage ShaderStages(VERTEX | FRAGMENT): The
  parameter is incorrect. (0x80070057)` and every frame then panics inside
  zgx's contained-error boundary because the `quads` render pipeline is
  invalid. The root cause was not isolated; this is not a passing D3D12
  path.
- With the zgx `d3d11` feature enabled and `ZGX_D3D11=1`, the same minimal
  one-file-pointer-width patch passed both committed harnesses under WOW64
  on this x64 Server host. Checked tree: all 9/9 ordered keyboard
  transitions, correct UIA expansion/selection/toggle states, 1120x720
  painted window, 96.96% fixture background, and 0.540% dark ink. 10k
  inventory: content palette 65.93%, nav palette 9.20%, lower-content ink
  0.676%, 151 paced frames, 60.0 fps, maximum frame gap 16.67 ms, memory
  92,385,280 bytes before / 94,216,192 bytes after / 106,651,648 bytes
  peak, and virtual accessibility `size_of_set=10001`.

Interpretation for WC-03: x86 desktop is no longer blocked by a broad or
unmeasured 32-bit incompatibility. The measured product integration is
small once dependency distribution is decided: upstream or fork the one
zgx pointer-width patch, enable zgx's `d3d11` feature, default
`ZGX_D3D11=1` only for 32-bit builds unless explicitly overridden, and add
x86 desktop compile/link plus WOW64 smoke validation to CI. That is about
0.5–1 engineer-week of implementation/CI work excluding upstream review
latency. It is still not an x86 support claim: the D3D11 path is explicitly
experimental upstream, D3D12 remains failing/uninvestigated on WOW64, zgx's
own x86 test targets are blocked by its 64-bit-only script module, and no
actual 32-bit Windows OS launch/API/graphics/signing evidence exists.

## Implications

- Do not close WC-02 yet solely on the new rendering evidence: 10k-row virtual inventory and checked-tree keyboard rendering are now proven at 96 DPI, but the acceptance criterion still lacks Narrator-specific results and controlled OS-level 100–200%/mixed-DPI evidence.
- Prefer a resettable Windows 10/11 client VM with a real or WARP-capable display stack for the next measurement. Record zgx renderer choice, DPI scale, frame times, memory, and whether Direct3D 12, experimental Direct3D 11, or zgx raster was required.
- Keep the application architecture independent of renderer choice so a native adapter or zgx runtime fallback can be introduced without changing policy, inventory, recovery, or cleanup engines.
- Do not mark x86 desktop or Win7 cells as parity. The x86 non-desktop binaries compile/link and now have WOW64 loader/entrypoint plus read-only fixture-inventory smoke evidence on an x64 host, but they still need launch and API-availability evidence on actual 32-bit Windows images. The x86 desktop prototype shows a feasible one-file upstream repair plus experimental D3D11 adapter path under WOW64, but that prototype is not integrated, D3D12 remains broken there, and actual 32-bit OS evidence is still missing; Win7 requires a custom std/toolchain investigation before even compile evidence is possible.

## Delivery-track estimate

The WC-07 staffing assumptions, remaining ranges, dependency ordering, risk owners, CI cost drivers, and unresolved accessibility/legacy gaps are recorded in [delivery-track-estimate.md](delivery-track-estimate.md). The estimate is a planning baseline and must be revised when fixture-lab, rendering, capture, or platform evidence changes materially.

## Prototype safety note

No destructive operation was run. Read-only registry inventory was tested successfully through the CLI. Synthetic file fixtures were generated only under the repository's ignored `fixtures/generated` directory.
