# M0 feasibility notes

Evidence version: `2026-12-16.41`
Host: Windows Server 2022 x64 Devin VM, no attached GPU, Microsoft remote/display-driver environment  
Rust: 1.100.1 (`x86_64-pc-windows-msvc`)  
zgx: `c968d019a086c375b345ebcec71b0d2d85b5cc93` (0.3.0)

## Current evidence

| Check | Result | Evidence |
| --- | --- | --- |
| Rust/zgx Windows x64 build | Pass | `cargo check`, tests, and release build complete locally. |
| Desktop process startup | Pass at 100% DPI | `wcleaner-desktop.exe` starts, reaches stable geometry, presents painted content, and remains responsive in the fixture measurements below. |
| Accessibility tree | Partial | The smoke inventory node is a `ScrollView` with `size_of_set=10001` and non-empty bounds in the 10k-row fixture. Keyboard focus/order and NVDA speech transactions pass at 96 DPI; Narrator itself and controlled OS DPI remain untested. |
| Visual presentation on this VM | Pass through the default GPU path at 100% DPI; experimental raster/direct prototypes also pass | The default presentation path paints the shell through Microsoft Basic Render Driver (`Cpu, Dx12`). Unmodified zgx raster remains transparent because it unconditionally uses `WS_EX_NOREDIRECTIONBITMAP`; the experimental conditional-surface patch makes explicit raster and Auto GPU-fallback paint. Experimental Direct3D 11 direct-HWND bitblt also paints when DirectComposition is forced missing. |
| 10k-row virtual list performance | Pass at 100% DPI with visible rendering | `wc02_10k_render_test.ps1`: 151 paced frames over 2.5 s, 60.0 fps, max frame gap 16.67 ms, working set 132.41 MiB before / 132.84 MiB after / 147.31 MiB peak, painted shell palette plus row ink, `size_of_set=10001`. |
| Checked-tree keyboard and rendering | Pass at 100% DPI | `wc02_checked_tree_test.ps1`: 9/9 ordered real-keystroke transitions observed for active-descendant movement, open, child entry, End, typeahead, second open, Home, and two Space checkbox toggles; final painted capture showed the expanded tree and checked boxes. |
| Narrator at 100–200% DPI | Not yet measured | NVDA evidence exists at 96 DPI as a partial substitute, but Narrator itself, controlled 100/125/150/200% OS DPI, and mixed-monitor DPI still require interactive Windows client VMs. |
| x86 (`i686-pc-windows-msvc`) CLI/worker build and x64-host smoke | Pass (compile/link plus WOW64 runtime smoke) | Rust 1.100.1 on Windows Server 2022 x64: x86 `cargo check` and `cargo build` pass for CLI/worker. `scripts/check_x86_wow64_smoke.ps1` verifies both outputs are I386 PE binaries, launches `wcleaner-cli.exe --help` successfully with exit 0, runs a read-only fixture-backed inventory-list workflow that emits the expected JSON entry, and confirms `wcleaner-elevated-worker.exe` reaches its argument validator with the expected usage error. `cargo test -p wcleaner-core -p wcleaner-windows --target i686-pc-windows-msvc` also passes under WOW64: 129 tests passed and one opt-in synthetic-process termination test remained ignored. Together these prove loader/entrypoint execution, core/domain behavior, Windows-adapter behavior, and basic CLI fixture processing under WOW64 on an x64 host; it is still not launch evidence on an actual 32-bit Windows OS. |
| x86 (`i686-pc-windows-msvc`) desktop build and x64-host runtime prototype | Feasible with a small upstream zgx/wgpu/windows-rs patch set; **not integrated** | Unmodified pinned zgx still fails x86 compilation at exactly two `SetWindowLongPtrW` type errors. In an isolated experiment, applying `docs/zgx-x86-window-long.patch` and `docs/zgx-x86-d3d12-stream-alignment.patch` to a pinned zgx checkout made the x86 desktop build pass and fixed the default D3D12 pipeline-state-stream failure. The resulting I386 binary passed the checked-tree and 10k-row rendering/UIA harnesses under WOW64 without forcing the experimental D3D11 path. The upstream-upgrade experiment additionally needed the text-layout assertion patch below plus the windows-rs `UiaRect` repair, after which it passed the same current-host harnesses in GPU and raster modes. Actual 32-bit Windows remains untested; the dependency is now upstream `c968d019`, while the x86/windows-rs repairs remain unintegrated patch artifacts. A temporary i686 Win7-target build with the full rebased zgx patch series plus the windows-rs repair now also passes the conservative Win7/8/8.1 import checker and WOW64 raster/D3D11/direct-HWND rendering harnesses, and the opt-level-controlled 10k-row path now reaches 60 fps under WOW64 rather than showing the earlier unoptimized frame-pacing penalty. |
| Win7 MSVC tier-3 targets | Compile/link feasible only with a nightly custom-std prototype; runtime still unproven | Pinned Rust 1.100.1 has no prebuilt artifacts and stable Cargo rejects `-Zbuild-std`. A pinned nightly custom-std experiment compiled the full workspace and linked CLI/worker/desktop binaries for `x86_64-win7-windows-msvc`; the desktop passes current-host checked-tree evidence. Import analysis showed that CLI/worker loader compatibility is much easier than desktop compatibility. After the experimental zgx DPI, DXGI, pointer, WinRT, and dynamic-DirectComposition patch series plus static CRT/WinRT delay-load linker flags, the exact Win7-target desktop prototype now passes the conservative known-startup-import checker for Windows 7, Windows 8, and Windows 8.1: zero measured blockers; after the upstream `c968d019` rebuild the exact desktop shape is 27 ordinary DLLs/459 imports and 3 delay-load DLLs/7 imports. This is loader evidence only, not actual legacy launch/runtime evidence. Experimental raster/Auto-fallback and Direct3D 11 direct-HWND bitblt prototypes now have current-host painted-pixel/UIA evidence on x64 and i686, and the rebased upstream patch series has current-host product runtime evidence, but the series remains experimental rather than integrated product dependency behavior, and real Windows 7 graphics remain unvalidated. |
| Legacy Windows 7/8/8.1 and Server matrix | Static import feasibility measured; runtime still not measured | The delay-load/static-CRT Win7-target desktop prototype now passes the conservative known-import checker for all three legacy profiles after the experimental zgx patch series; CLI/worker also pass the conservative startup-import checker. This is not launch evidence. Forced current-host evidence exercises the DPI, factory/interface, chain-1, and missing-DirectComposition branches, but none of it proves actual legacy COM behavior, throttling, occlusion behavior, signing, installer behavior, or OS SKU coverage. Current-host prototypes now exercise direct-HWND swap-chain creation, basic resize, raster presentation, 10k rows, and UIA, without proving them on real legacy systems. Resettable VM lab evidence remains absent. |


## Legacy target decision matrix

This matrix is the current WC-03 planning decision from the evidence below. It
is not a compatibility claim. “Experimental candidate” means the measured
architecture is plausible enough to justify resettable VM validation, not that
the target should appear in release support notes.

| Target / hardware shape | Toolchain and adapter implication | Current position |
| --- | --- | --- |
| Windows 10/11 x64, ordinary Direct3D 12-capable driver | Stable pinned Rust, pinned zgx, default GPU/DirectComposition path. | Primary supported-track candidate; still needs client VM/matrix validation rather than only Server 2022 evidence. |
| Windows 10/11 x64 with only a software/basic adapter | Default GPU can still present through Microsoft Basic Render Driver; Auto/raster needs the window-surface patch before raster pixels are reliable. | Supported-track candidate, but the Auto/raster integration decision remains open. |
| Windows 8.1 x64, Direct3D 11 driver | Nightly custom-std prototype plus zgx patch series; D3D11 composition path with chain-1/plain-present fallback. | Experimental candidate only. Known-import blockers are zero in the prototype, but actual OS/COM/graphics validation is absent. |
| Windows 8 x64, Direct3D 11 driver | Same as 8.1, additionally constrained to no `IDXGISwapChain2` waitable/dirty-rect optimization. | Experimental candidate only; validation cost is high and current evidence is forced-current-host behavior rather than real COM behavior. |
| Windows 7 SP1 + Platform Update x64, Direct3D 11 driver | Nightly custom-std prototype, static CRT/delay-load flags, zgx patch series, D3D11 direct-HWND `SEQUENTIAL` bitblt adapter. Raster is the fallback for opaque 1x windows. | Experimental candidate only. This is the first plausible GPU architecture for updated Windows 7, but real driver/OS behavior is unproven. |
| Windows 7 SP1 + Platform Update, no usable Direct3D 11 driver | Same toolchain plus raster/GDI fallback; Vulkan only if the vendor supplies a Windows-7-compatible driver/ICD. | Experimental raster fallback only. Vulkan is not a universal adapter and must not be the baseline plan. |
| Unupdated Windows 7 / Windows 7 without Platform Update | DXGI 1.2 and `CreateSwapChainForHwnd` are absent; requires either a separate DXGI 1.1 design or raster-only operation. | Treat as unsupported for the MVP unless requirements explicitly expand scope. Do not spend the direct-HWND adapter effort here yet. |
| Windows 7/8/8.1 x86 OS | All x64 work plus upstream-quality zgx pointer-width patches and the windows-rs `UiaRect` unaligned COM repair. WOW64 evidence passes, but no real 32-bit OS runtime evidence exists. | High-effort experimental candidate, not supported. Upstream integration and real 32-bit OS validation are mandatory before consideration. |
| Windows Server legacy SKUs | API support depends on the corresponding client generation and installed graphics/display stack; Server Core/headless shapes differ materially. | Unsupported until a resettable per-SKU VM matrix exists. Do not infer Server support from Server 2022 host evidence. |

Upstream audit `2026-12-16.29` changes the integration ordering. Upstream
zgx HEAD was `c968d019a086c375b345ebcec71b0d2d85b5cc93` when audited.
Upstream commit `3a53bcc4b` (`A window the raster draws shows on Windows`)
independently fixes the same `WS_EX_NOREDIRECTIONBITMAP` raster defect by
keeping a redirection surface for windows that are raster-first. Therefore
WCleaner should prefer an upstream zgx upgrade or cherry-pick for that
specific repair rather than carrying the local window-surface patch forever.
The upstream design is not identical to the local fallback experiment: it
avoids switching to raster when software-only status is discovered after
window creation, while the local patch keeps a surface for opaque Auto so
the GPU-construction failure fallback can actually paint. That behavioral
tradeoff must be decided explicitly. Upstream HEAD also has substantial
Direct3D 11 renderer work, but its inspected presentation path still uses
`CreateSwapChainForComposition`/`IDXGISwapChain3`/DirectComposition rather
than the Windows 7 direct-HWND bitblt design. Inspected upstream files still
reference `DCompositionCreateDevice2`, `GetDpiForWindow`, and
`GetPointerType`; the hard-coded 8-byte D3D12 pipeline-stream alignment is
still present, so the x86 stream patch remains relevant. The old x86
`SetWindowLongPtrW` call sites were not found in the inspected upstream
window-placement file, suggesting an indirect refactor, but that is not a
compile-pass claim.

The upgrade measurement is now concrete. Temporarily pointing all seven
WCleaner zgx git dependency entries at upstream `c968d019` produced a clean
x64 `cargo check -p wcleaner-desktop` in 1m39s with no WCleaner source
changes, then a clean x64 desktop build in 1m16s. The 67,963,904-byte
experimental binary had SHA-256
`6918bb66b52f7481f046162cd9410ae4231f9457bb7d67fdbc5d92932945d8d1`. On the
current Server 2022 x64 host it passed checked-tree in the default product
GPU mode, explicit raster, and explicit Auto: each run had 9/9 transitions,
exact 1120x720 geometry, 96.96% fixture background, and 0.540% dark ink.
The default 10k-row harness also passed with 151 frames, 60.0 fps, a
16.67 ms maximum frame gap, approximately 124.56/127.57/140.97 MiB
before/after/peak, `size_of_set=10001`, 65.86% content background, 9.20%
navigation background, and 0.667% lower-content dark ink. The experiment
was then reverted; `70143c2` later made `c968d019` the committed pin.

The same upstream revision is not x86-ready. Unmodified i686
`cargo check -p wcleaner-desktop --target i686-pc-windows-msvc` fails in
`zgx-text` on the compile-time assertion `size_of::<Compact>() == 64`.
Experimentally loosening only that performance-layout assertion to `<= 64`
advanced compilation to exactly two `SetWindowLongPtrW`/`isize` type errors
in upstream `popup_window/win32.rs` (lines 476 and 601).

The complete patched i686 upstream boundary is now measured. Applying
`docs/zgx-upstream-x86-text-compact.patch` (a target-conditional form of the
layout assertion), the existing `docs/zgx-x86-window-long.patch` and
`docs/zgx-x86-d3d12-stream-alignment.patch` to upstream zgx, plus
`docs/windows-rs-uia-rect-unaligned-x86.patch` to the windows-rs registry
copy, made the final `cargo build -p wcleaner-desktop --target
i686-pc-windows-msvc` pass in 1m00s. The resulting 64,357,376-byte I386
binary had SHA-256
`304b8d98dbce2e2d7f0cc5e91f509ae1b4d019dc40ce4fd706de7bb28a39af51`. Under
WOW64 it passed checked-tree in both the default product GPU mode and
explicit raster mode: each run had 9/9 transitions, exact 1120x720 geometry,
96.96% fixture background, and 0.540% dark ink. The default 10k-row harness
also passed with 149 frames, 59.6 fps, a 33.33 ms maximum frame gap,
approximately 109.57/111.76/116.17 MiB before/after/peak,
`size_of_set=10001`, 65.81% content background, 9.20% navigation background,
and 0.707% lower-content dark ink. Thus an upstream upgrade removes neither
the x86 repair set nor the windows-rs repair, but once those small repairs
are applied the upstream current-host x86 runtime path is no longer blocked.
This remains WOW64 evidence on Server 2022 x64, not actual 32-bit OS
runtime evidence; the experiment was reverted at the time, and `70143c2` later made
upstream `c968d019` the committed pin without integrating those repairs.

Effort consequence: x64 upstream upgrade compatibility is now measured and
looks low-friction compile/API-wise, but it is still a product-wide desktop
behavior change requiring full regression review. The legacy decision is
therefore (1) choose and validate an upstream zgx upgrade versus a
fork/vendor patch series, (2) upstream or otherwise resolve the zgx x86
layout/pointer-width repairs, the vendored-wgpu D3D12 stream-alignment
repair, and the windows-rs `UiaRect` repair, (3) decide
whether a nightly custom-std toolchain is acceptable for production legacy
builds, and (4) provision resettable Windows 7/8/8.1 x64/x86 client VMs
with real vendor-driver and raster cases. Without those decisions and VMs,
every legacy row remains experimental and unsupported regardless of how
much current-host prototype evidence accumulates.

Follow-up evidence `2026-12-16.32`: `70143c2` re-pinned WCleaner to upstream
zgx `c968d019`, so the upgrade experiment above is now the committed baseline.
The legacy patch artifacts have been rebased onto that baseline rather than
left as a misleading old-pin series:

- `docs/zgx-upstream-x86-text-compact.patch` joined the ordered series for
  the upstream `zgx-text` i686 layout assertion.
- `docs/zgx-legacy-window-surface.patch` now composes with upstream's
  `raster_first` design instead of replacing it blindly: raster-first windows
  keep their surface, while opaque Auto/raster windows and the experimental
  Direct3D 11 path also keep one for fallback/direct-HWND presentation.
- `docs/zgx-legacy-bitblt-hwnd.patch` now compiles whether or not zgx's
  optional `d3d11` feature is enabled by routing the owner test through a
  cfg-aware helper. This fixes the first upstream compile error found in the
  rebased series; without that guard, non-`d3d11` builds referenced the
  cfg-disabled `Owner::D3d11` variant.
- `scripts/check_zgx_legacy_patches.py` now reads the zgx revision from
  `Cargo.toml` instead of hard-coding the old pin. This prevents a stale
  `a8acdd7` Cargo checkout from producing a false green after the upgrade.
  The regenerated manifest validates 14 ordered patches reproducing 17
  hashed paths against Cargo-pinned `c968d019`.
- Compile evidence for the rebased series passed in the upstream checkout:
  `cargo check -p zgx-desktop --target x86_64-pc-windows-msvc` and
  `cargo check -p zgx-desktop --target i686-pc-windows-msvc` both pass with
  all 14 patches applied. The i686 check completed in 48.23s after its
  dependency rebuild.

This is still patch-series compile/reproducibility evidence, not integration
or runtime acceptance. WCleaner does not currently enable zgx-desktop's
optional `d3d11` feature, so the Direct3D 11 direct-HWND branch is compiled
out in the normal product dependency shape even though the patch is now
feature-safe.

Follow-up evidence `2026-12-16.33`: product runtime has now been re-measured
against the new pinned baseline with all 14 patches applied only to the
temporary Cargo checkout. No product source or committed dependency shape was
changed, and all mutations were reverted afterward.

- In the normal committed feature shape, the patched product built in 1m27s.
  The first default-GPU checked-tree invocation hit a transient
  startup-geometry/UIA failure (`fixture-tree window never reached usable
  geometry`) even though a manual probe showed the process alive and DXGI
  presentation frames being produced; the immediate second and third runs
  passed with 9/9 transitions, exact 1120x720 geometry, 96.96% fixture
  background, and 0.540% dark ink. That intermittent failure is not explained
  and remains a regression-watch item rather than evidence of a clean pass.
- In the same normal feature shape, explicit raster and explicit Auto each
  passed checked-tree with the same 9/9, 1120x720, 96.96%, and 0.540%
  results. On this software-only Server host, Auto exercises upstream's
  raster-first selection; it does not exercise the patch's fallback after GPU
  construction failure, which still needs a hardware-present/forced-failure
  fixture.
- Forced `ZGX_DXGI_CHAIN1=1` default-GPU checked-tree also passed with the
  same metrics. The default-GPU 10k-row harness passed with 151 frames,
  60.0 fps, a 16.67 ms maximum frame gap, approximately
  130.45/130.72/145.91 MiB before/after/peak, `size_of_set=10001`, 65.86%
  content background, 9.20% navigation background, and 0.667% lower-content
  dark ink.
- A separate temporary experiment added only `features = ["d3d11"]` to the
  local `zgx-desktop` dependency entry and rebuilt in 1m06s. The
  68,840,960-byte binary had SHA-256
  `3aa6bf6746cbfef51c89606c5fe651e40bb3469cf38789e70dccc888bd19e801`.
  `ZGX_D3D11=1` composition-mode checked-tree passed, and
  `ZGX_D3D11=1 ZGX_DCOMP_MISSING=1` direct-HWND bitblt checked-tree passed;
  both had the same 9/9, 1120x720, 96.96%, and 0.540% results.
- Direct-HWND bitblt also passed the 10k-row harness: 151 frames, 60.0 fps,
  a 16.67 ms maximum frame gap, approximately 101.30/106.30/126.08 MiB
  before/after/peak, `size_of_set=10001`, 65.86% content background, 9.20%
  navigation background, and 0.667% lower-content dark ink.
- The direct-HWND bitblt lifecycle harness passed full opaque occlusion and
  minimize/restore: initial, post-occlusion, and post-restore captures were
  all 1120x720 with 99.004% fixture background and 0.274% dark ink.

This substantially strengthens current-host evidence that the rebased patch
series remains runtime-viable on upstream zgx. It is still not integrated
product behavior: the `d3d11` feature is not enabled in the committed
dependency graph, the patch series is not vendored or upstreamed, Auto's
post-construction fallback branch is unexercised on this software-only host,
the transient startup-geometry failure needs isolation, and actual legacy
OS/32-bit runtime evidence remains absent.

Follow-up evidence `2026-12-16.34`: the Win7-target linker/import matrix has
now been rebuilt against the same upstream `c968d019` baseline and rebased
14-patch series. The experiment again used only temporary mutations: the
patches were applied to the Cargo checkout, `zgx-desktop` temporarily gained
`features = ["d3d11"]`, and static CRT plus WinRT/COM delay-load linker flags
were supplied through `RUSTFLAGS`. Everything was reverted afterward.

- `cargo +nightly build -p wcleaner-desktop -Zbuild-std --target
  x86_64-win7-windows-msvc --locked` passed in 1m23s. The PE machine was
  `0x8664`; the binary was 81,902,592 bytes with SHA-256
  `71007fb04ce13631e8ca5c142c6b8e932d0a7e13a7b53d01c478277e37bd16b6`.
- The conservative known-startup-import checker exited 0 for `win7`,
  `win8`, and `win8.1` on that desktop binary: 27 ordinary DLLs/459 imports,
  3 delay-load DLLs/7 imports, zero findings. `dxgi.dll` carried only
  `CreateDXGIFactory1`; there was no `dcomp.dll` import and no DPI/pointer
  user32 residual. The delay imports were `RoOriginateErrorW`,
  `RoGetActivationFactory`, `RoInitialize`, `CoCreateFreeThreadedMarshaler`,
  `CoIncrementMTAUsage`, `CoTaskMemAlloc`, and `CoTaskMemFree` in the three
  required WinRT/COM DLLs.
- CLI and elevated-worker Win7-target builds then passed in 31.21s using the
  same linker flags. The combined three-binary `win7` checker also exited 0:
  CLI 17 ordinary DLLs/304 imports plus 3 delay DLLs/3 imports; worker 14
  ordinary DLLs/281 imports plus 3 delay DLLs/4 imports; desktop as above.
- On the current Server 2022 host, the Win7-target CLI `--help` still exited
  0 with 913 stdout bytes and the worker reached the expected usage-error
  path with exit 1 and 78 stderr bytes. The Win7-target desktop passed both
  default-GPU and `ZGX_D3D11=1 ZGX_DCOMP_MISSING=1` direct-HWND checked-tree
  runs: each had 9/9 transitions, exact 1120x720 geometry, 96.96% fixture
  background, and 0.540% dark ink.

This keeps the loader feasibility conclusion current after the upstream re-
pin. It still does not prove legacy launch or runtime behavior: the import
checker is conservative rather than a target-image API inventory, delayed
COM/WinRT calls can fail after startup, real Windows 7/8/8.1 D3D11 driver and
Desktop Window Manager behavior is unmeasured, actual OS SKU/signing evidence
is absent, and the patch series plus `d3d11` feature remain unintegrated
experiments.

Follow-up evidence `2026-12-16.35`: the same matrix has now been measured for
`i686-win7-windows-msvc`, closing the upstream-pin gap in the x86 evidence.
The experiment used the full rebased 14-patch zgx series plus the separate
experimental windows-rs `UiaRect` unaligned-write repair, temporary
`zgx-desktop` `features = ["d3d11"]`, nightly `-Zbuild-std`, static CRT, and
the same WinRT/COM delay-load flags. All mutations were reverted afterward.

- Desktop build passed in 1m22s. The PE machine was `0x14c`; the binary was
  78,342,656 bytes with SHA-256
  `b22d3e8e9cda1e81cbc3f0341cc1c3a20231be710ab13e1093ff9e706a33828c`.
- The conservative known-startup-import checker exited 0 for `win7`, `win8`,
  and `win8.1`: 27 ordinary DLLs/457 imports, 3 delay-load DLLs/7 imports,
  zero findings. `dxgi.dll` carried only `CreateDXGIFactory1`; there was no
  `dcomp.dll` import and no DPI/pointer user32 residual. The delay imports
  matched the x64 desktop shape.
- Under WOW64 on the current x64 host, `ZGX_D3D11=1 ZGX_DCOMP_MISSING=1`
  direct-HWND checked-tree passed: 9/9 transitions, exact 1120x720 geometry,
  96.96% fixture background, and 0.540% dark ink. Explicit raster checked-tree
  passed with the same metrics.
- Direct-HWND 10k-row validation passed twice, but with materially worse
  frame pacing than x64: 107 frames/42.8 fps/633.33 ms maximum gap, then
  106 frames/42.4 fps/666.67 ms maximum gap. D3D11 composition and raster
  showed the same general shape (110 frames/44 fps/633.34 ms and 105
  frames/42 fps/650 ms respectively). Every run reached `size_of_set=10001`
  and passed the painted-pixel/content thresholds.

This makes the current x86 runtime boundary sharper: the upstream x86 compile
and UIA correctness blockers are small and measured, but the initial unoptimized i686 10k-row frame
pacing required an optimization control even on the x64 host. It is
still not real 32-bit OS or legacy GPU evidence, and the windows-rs repair
remains an unintegrated experiment.

Follow-up evidence `2026-12-16.36`: the same frame-pacing boundary is not
unique to i686. The x64 `x86_64-win7-windows-msvc` direct-HWND bitblt binary
from evidence `.34` passed the 10k-row harness twice under native x64
execution on the current Server 2022 host, reaching
`size_of_set=10001` and painted-pixel/content thresholds both times. However
it produced only 109 frames at 43.6 fps with a 616.67 ms maximum frame gap,
then 109 frames at 43.6 fps with a 600 ms maximum gap. First-run memory was
approximately 77.14/111.46/130.90 MiB before/after/peak. This contrasts with
the normal current-target x64 patched binary's 151 frames, 60 fps, and
16.67 ms maximum gap in evidence `.33`. The difference therefore correlates
with the Win7 `-Zbuild-std`/static-CRT/target-shape experiment rather than
with i686 alone or with the direct-HWND presenter alone. Rendering/UIA
correctness still passes, but the frame-time cost must be isolated before
legacy runtime performance can be estimated honestly.

Follow-up evidence `2026-12-16.37`: that poor Win7-target frame pacing is
optimization-sensitive, not an inherent direct-HWND or Win7-target rendering
ceiling. Rebuilding the same patched x64 Win7-target desktop experiment with
`CARGO_PROFILE_DEV_OPT_LEVEL=1` (while preserving `-Zbuild-std`, static CRT,
the delay-load linker flags, and the same rebased zgx patch series) produced a
48,760,320-byte binary. It passed the same direct-HWND 10k-row harness twice:
150 frames at 60.0 fps with a 16.67 ms maximum frame gap, then 151 frames at
60.0 fps with a 16.67 ms maximum frame gap; both runs reached
`size_of_set=10001` and passed painted-pixel/content thresholds. First-run
memory was approximately 88.39/93.72/113.21 MiB before/after/peak. Because the
normal current-target unoptimized debug build also reaches 60 fps, this does
not prove which optimized unit is responsible; it does rule out treating the
prior 43.6 fps result as an architecture or presenter performance boundary.
The i686 Win7-target 10k-row measurements need the same opt-level control
before they are interpreted as an x86 performance limitation.

Follow-up evidence `2026-12-16.38`: the i686 control is now measured and the
earlier x86 frame-pacing penalty is likewise not an inherent WOW64/x86
rendering ceiling. Rebuilding the same i686 Win7-target experiment with
`CARGO_PROFILE_DEV_OPT_LEVEL=1` produced a 41,131,008-byte I386 binary with
SHA-256 `1f0e65573b31bd9950f2b59bc4b089a05658dd80a364e62183af914597dae849`.
The conservative Win7 import checker still passed with 27 ordinary DLLs/457
imports and 3 delay-load DLLs/7 imports. Direct-HWND 10k-row validation then
passed twice under WOW64: 149 frames at 59.6 fps with a 33.33 ms maximum
frame gap, then 150 frames at 60.0 fps with a 16.67 ms maximum frame gap.
Both runs reached `size_of_set=10001` and passed painted-pixel/content
thresholds; second-run memory was approximately 74.09/78.36/89.48 MiB
before/after/peak. This removes the measured current-host x86 frame-pacing
concern for the direct-HWND path. The remaining x86 decision points are
upstream patch integration, real 32-bit OS/runtime evidence, driver variation,
signing, installer behavior, and resettable VM qualification rather than a
measured WOW64 rendering-performance deficit. Future legacy runtime evidence
should state and control the optimization profile explicitly.

Follow-up evidence `2026-12-16.39`: the release-shaped x64 direct-HWND
failure has now been separated into a measurement artifact and one real
renderer defect. The dark/transparent-looking captures were not valid proof of
window transparency: `CopyFromScreen` records whatever window is foremost at
those screen coordinates. In an affected run the WCleaner HWND was visible,
uncloaked, unminimized, and did not have `WS_EX_NOREDIRECTIONBITMAP`, while
`WindowFromPoint` at the client-center coordinates returned the overlapping
Chrome root window instead. `ZGX_PRESENT_LOG` also showed successful
direct-HWND `Present` calls. Making the test window `HWND_TOPMOST` made
`WindowFromPoint` return the WCleaner HWND, and the capture then showed the
populated fixture shell. Visual harnesses therefore need explicit
foreground/occlusion control, not only final-capture selection.

The real renderer defect was the bitblt adapter's persistent single-buffer
chain meeting zgx's two-flip-buffer assumptions. DXGI's Windows 7 bitblt model
preserves the writable zero-index back buffer, but the Direct3D 11 renderer
indexed a nonexistent second view for catch-up, panicked, and skipped frames;
the first correction then exposed that no spare surface had been allocated for
in-place scroll copies. `docs/zgx-legacy-bitblt-hwnd.patch` now treats a
one-view chain as persistent: it allocates the scroll spare, performs scroll
copies in place because the target already contains the previously shown
contents, skips second-buffer catch-up, and uses the persistent view for
readbacks/popup backdrops. The ordered artifact series remains 14 patches but
now reproduces 18 hashed paths.

The amended x64 `x86_64-win7-windows-msvc` release prototype built as a
39,127,040-byte `0x8664` binary with SHA-256
`9c35a70c919b0f51ed880f0059188a8115c4876c081e7457a42dc5e469884bee`.
With overlapping Chrome minimized before launch so the frame clock was not
occlusion-paused, the direct-HWND smoke run exited 0 in 6.58 seconds with 151
frames, 60.0 fps, a 16.67 ms maximum frame gap,
`size_of_set=10001`, and approximately 82.54/87.51/108.03 MiB
before/after/peak. This is the first valid release-shaped current-host
rendering/pacing pass for the direct-HWND prototype.

The same amended patch series was also rebuilt into the i686 Win7-target
opt-level-controlled prototype with the temporary windows-rs `UiaRect` repair.
The 41,132,032-byte `0x14c` binary had SHA-256
`6776747f61a151f6680ca99c4478743e3afec08b29d20d34efb387d53747caf9`.
With overlapping Chrome minimized before launch, the WOW64 direct-HWND smoke
run exited 0 in 6.35 seconds with 150 frames, 60.0 fps, a 16.67 ms maximum
frame gap, `size_of_set=10001`, and approximately 71.72/76.86/87.96 MiB
before/after/peak. A separately topmost-pinned capture at 4.9 seconds showed
the populated 10,000-row fixture shell rather than a transparent window. This
extends the persistent-buffer correction to the x86 prototype under WOW64.

Both results remain experimental current-host evidence only: they do not
validate actual Windows 7 behavior or a real 32-bit OS, and the committed
product still neither vendors the patch series nor enables zgx's optional
`d3d11` feature.

Follow-up evidence `2026-12-16.40`: the corrected occlusion-proof 10k-row
harness and startup-inventory loading fix are now on `main` in `2d7b47b`. The
release-shaped x64 Win7-target direct-HWND prototype was rebuilt against that
baseline as a 39,128,576-byte `0x8664` binary with SHA-256
`0253a3fbf763cebf269ae8436c7ecd848e68f1fe573977f9569268f7fb42d90a`.
Without any manual window minimizing or external topmost probe, the committed
harness passed twice: 148 frames at 59.2 fps with a 33.33 ms maximum frame
gap, then 149 frames at 59.6 fps with a 33.33 ms maximum frame gap. Both runs
reached `size_of_set=10001`; first/second memory was approximately
84.56/90.16/109.95 MiB and 84.68/90.36/109.47 MiB before/after/peak. The
occlusion-verified persistence captures were 1120x720 with about 65.89/65.90%
content background, 9.20% navigation background, and 0.839/0.467%
lower-content dark ink; visual inspection shows the populated fixture rows.
This supersedes the manual minimized-Chrome release smoke probe as the
stronger harness-level current-host release-shaped evidence. It remains
experimental and unintegrated, with real legacy OS/driver validation still
absent.

Follow-up evidence `2026-12-16.41`: the same corrected-harness baseline was
repeated for the release-shaped i686 Win7-target direct-HWND prototype under
WOW64. The binary was 32,223,744 bytes, machine `0x14c`, SHA-256
`cbcc61baa9488f79f7e36cd561619bcff663b3c2d2dac8e3be1a3027d0d14270`.
The committed occlusion-proof 10k-row harness passed twice without manual
window control: first 150 frames at 60.0 fps with a 16.67 ms maximum frame
gap, then 149 frames at 59.2 fps with a 33.33 ms maximum frame gap. Both runs
reached `size_of_set=10001`; first/second memory was approximately
70.15/75.55/86.54 MiB and 69.86/75.42/85.98 MiB before/after/peak. The
persistence captures were 1120x720 with about 65.90/66.03% content
background, 9.20% navigation background, and 0.458/0.671% lower-content dark
ink; visual inspection shows populated fixture rows. This removes the
remaining release-shape uncertainty in the i686 direct-HWND comparison on
this host, but remains experimental/unintegrated WOW64 evidence rather than
real 32-bit legacy-OS validation.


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

- With unmodified zgx, the software raster presentation path genuinely does
  not present on this VM (transparent to the background). At that point it
  was misattributed to a display-stack boundary; the later root cause was
  zgx's unconditional `WS_EX_NOREDIRECTIONBITMAP`, described below.
- The GPU path presents correctly here through the CPU/Dx12 adapter, so
  painted-pixel evidence IS obtainable on this VM and the harness now
  defaults to it (`pixel_paint_test.ps1` exit 0).
- Text legibility/contrast and visual truncation quality remain open
  evidence questions, but they are now investigable in principle.

Correction `2026-12-16.23`: the remaining raster-specific boundary in that
summary was itself wrong. `WS_EX_NOREDIRECTIONBITMAP` was the root cause;
with the experimental conditional-surface patch, explicit raster and forced
Auto raster fallback paint correctly on this VM.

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

Follow-up evidence `2026-12-16.8`: the x86 desktop feasibility boundary is
now measured rather than inferred. The experiment used an isolated zgx
checkout at pinned `a8acdd7`; no wcleaner dependency pin or product source
was changed.

- Unmodified pinned zgx x86 compilation fails in exactly two production
  type errors, both in `crates/zgx-desktop/src/popup_window/win32.rs`:
  `SetWindowLongPtrW` receives `isize` at the user-data and owner-window
  call sites, while 32-bit Windows aliases that API to `SetWindowLongW`
  and expects `i32`.
- `docs/zgx-x86-window-long.patch` is the compile repair used for the
  experiment: one file, +38/-8, adding a pointer-width-cfg conversion
  helper and wrapping all setter call sites consistently. It applies
  cleanly with `git apply` at the pinned commit.
- Isolated upstream checks with that patch: `cargo check -p zgx-desktop
  --target i686-pc-windows-msvc --locked` passed in 19.14 s,
  `cargo check -p zgx-components --target i686-pc-windows-msvc --locked`
  passed in 8.77 s, and the x64 `zgx-desktop` regression check passed.
  `cargo check --tests` for x86 zgx is a separate upstream test boundary
  because zgx's dev-dependencies compile `zgx-module`, which deliberately
  emits `compile_error!("zgx-module reads values by their 64-bit layout")`;
  that does not affect the production zgx/zgx-desktop/zgx-components path
  measured here.
- A temporary local-path dependency experiment (not committed) made
  `cargo check --workspace --target i686-pc-windows-msvc --offline` pass
  in 1m03s and linked an x86 desktop executable. The final D3D12 experiment
  output was verified as PE machine `0x14c` (I386), size 68,704,256 bytes.
- The original unmodified-zgx D3D12 runtime failure was reproducible: wgpu
  reported `Shader translation error for stage ShaderStages(VERTEX |
  FRAGMENT): The parameter is incorrect. (0x80070057)` and every frame then
  panicked inside zgx's contained-error boundary because the `quads` render
  pipeline was invalid.
- The root cause is now isolated to wgpu's D3D12 pipeline-state-stream
  encoding on 32-bit Windows. Temporarily bypassing stream creation and
  using the traditional `CreateGraphicsPipelineState` descriptor made the
  x86 process run; more importantly,
  `docs/zgx-x86-d3d12-stream-alignment.patch` preserves the normal stream
  path and fixes its subobject alignment. Upstream hard-codes every
  subobject start to 8-byte alignment. Microsoft's pipeline-state-stream
  contract instead requires the natural word alignment of the system
  (`alignas(void*)`): 8 bytes on x64 but 4 bytes on 32-bit Windows. The patch uses
  `align_of::<*const c_void>()`, is one file/+4/-2, reverse-applies cleanly,
  and leaves x64 layout unchanged because x64 pointer alignment is already 8.
- Shader-model lowering is not a viable substitute: a temporary Shader
  Model 5.0 probe failed because zgx's generated HLSL uses `ConstantBuffer`,
  producing FXC `error X3000: unrecognized identifier 'ConstantBuffer'`.
  That probe was discarded.
- With both zgx patches and zgx's normal D3D12 path, the x86 desktop passed
  both committed harnesses under WOW64 on this x64 Server host without
  `ZGX_D3D11`. Checked tree: all 9/9 ordered keyboard transitions, correct
  UIA expansion/selection/toggle states, 1120x720 painted window, 96.96%
  fixture background, and 0.540% dark ink. 10k inventory: content palette
  65.87%, nav palette 9.20%, lower-content ink 0.603%, 151 paced frames,
  60.0 fps, maximum frame gap 16.67 ms, memory 121,360,384 bytes before /
  122,691,584 bytes after / 127,852,544 bytes peak, and virtual
  accessibility `size_of_set=10001`.
- The x64 upstream regression `cargo check -p zgx-desktop --locked` with
  both patches passed in 44.27 s.
- The earlier experimental zgx D3D11 build also passed both harnesses under
  WOW64, confirming that the remaining failure was specific to D3D12 stream
  encoding rather than general x86 windowing, input, UIA, or text rendering.
  D3D11 remains experimental upstream and is not needed for the measured
  D3D12 integration path.

Interpretation for WC-03: x86 desktop is no longer blocked by a broad or
unmeasured 32-bit incompatibility. The measured product integration is
small once dependency distribution is decided: upstream or fork the two
small zgx patches, add x86 desktop compile/link plus WOW64 smoke validation
to CI, and validate the result on real 32-bit Windows images. That remains
about 0.5–1 engineer-week of implementation/CI work excluding upstream
review latency. It is still not an x86 support claim: zgx's own x86 test
targets are blocked by its 64-bit-only script module, the vendored wgpu
alignment repair needs upstream review and broader D3D12 coverage, and no
actual 32-bit Windows OS launch/API/graphics/signing evidence exists.

Follow-up evidence `2026-12-16.9`: Win7 custom-std compile/link feasibility
is now measured. The pinned stable toolchain remains insufficient by itself:
`cargo +1.100.1 ... -Zbuild-std` fails immediately because `-Z` is accepted
only on nightly Cargo. The experiment therefore used `rustc 1.102.0-nightly
(995a63205 2026-12-14)` / `cargo 1.102.0-nightly (7eba9fe95 2026-12-11)`
with `rust-src`, only in temporary directories; the repository toolchain pin
was not changed.

- The nightly target spec for `x86_64-win7-windows-msvc` is still tier 3,
  uses vendor `win7` with LLVM target `x86_64-pc-windows-msvc`, and declares
  standard-library support for `core`, `alloc`, and `std`.
- Minimal `-Zbuild-std` hello-world probes passed for both Win7 targets:
  x86_64 in 12.69 s (PE machine `0x8664`, 580,096 bytes) and i686 in
  14.55 s (PE machine `0x14c`, 537,600 bytes). Both outputs had PE OS
  version 6.0 and console subsystem 3.
- The complete wcleaner workspace then passed `cargo +nightly check
  --workspace -Zbuild-std --target x86_64-win7-windows-msvc --locked` in
  54.74 s, including zgx, zgx-desktop, wgpu, CLI, worker, and desktop.
- `cargo +nightly build -p wcleaner-cli -p wcleaner-elevated-worker
  -Zbuild-std --target x86_64-win7-windows-msvc --locked` passed in 33.95 s.
  On the current Server 2022 x64 host, the resulting CLI launched `--help`
  with exit 0 (913 stdout bytes) and the worker reached argument validation
  with the expected usage error (exit 1, 78 stderr bytes).
- `cargo +nightly build -p wcleaner-desktop -Zbuild-std --target
  x86_64-win7-windows-msvc --locked` passed in 1m02s. The output was PE
  machine `0x8664`, size 79,157,248 bytes. Run on the current Server 2022
  host (not Windows 7), it passed the committed checked-tree keyboard/UIA/
  painted-pixel harness: 9/9 transitions, 1120x720, 96.96% fixture
  background, and 0.540% dark ink.
- PE import analysis showed that the custom Win7 standard library is doing
  real compatibility work: the normal current-target CLI statically imports
  Windows-8-or-newer `GetSystemTimePreciseAsFileTime`, while the Win7-target
  CLI does not. However the dynamically linked CRT probe still imports
  `VCRUNTIME140.dll` and multiple `api-ms-win-crt-*` DLLs, which are not a
  vanilla Windows 7 inbox runtime. Rebuilding the hello probe with
  `-C target-feature=+crt-static` removed all UCRT/VCRUNTIME imports; its
  remaining imports were only `KERNEL32.dll` and `ntdll.dll`.
- The Win7-target CLI/worker import tables had three directly measured
  startup-relevant imports before linker adaptation:
  `RoGetActivationFactory` and `RoOriginateErrorW` from WinRT API sets
  (minimum Windows 8) plus `CoIncrementMTAUsage` through a `combase.dll`
  import shape whose availability on a target Win7 image must be verified.
  These come from
  the statically linked store-app inventory/windows-crate surface. Because
  the Windows loader resolves ordinary imports before the entry point,
  unused code paths do not make these imports safe on Windows 7.
- A linker-only prototype then rebuilt CLI/worker with
  `-C target-feature=+crt-static`, `delayimp.lib`, and `/DELAYLOAD` for
  `combase.dll`, `api-ms-win-core-winrt-l1-1-0.dll`, and
  `api-ms-win-core-winrt-error-l1-1-0.dll`. The final link passed in 42.01 s
  after adding the required `delayimp.lib` (incremental after the first
  missing-helper link failure, not a clean-build timing). In the resulting ordinary import
  tables there were no UCRT, WinRT API-set, or `combase.dll` entries. On the
  current host the CLI still exited 0 for `--help`, the worker reached its
  usage-error path with exit 1, and `windows-apps list` exited 0 with a
  29,579-byte JSON inventory, proving that the delayed WinRT path still
  works when the host supports it. This is loader evidence only, not proof
  of Windows 7 behavior or proof that every delayed COM path can work there.
- The import evidence is reproducible with the committed dependency-free
  `scripts/check_win7_imports.py`, which parses ordinary and delay-load PE
  import tables directly. Against the experimental CLI/worker, requiring all
  three WinRT/COM delay imports passed: CLI ordinary dlls=17/imports=305,
  delay dlls=3/imports=3; worker ordinary dlls=14/imports=281, delay
  dlls=3/imports=4. Its JSON report showed exactly `RoOriginateErrorW`,
  `RoGetActivationFactory`, and `CoIncrementMTAUsage` in the expected delay
  DLLs. As a negative control, the same checker exited 1 for the ordinary
  current-target CLI and reported ordinary WinRT API-set, `combase.dll`,
  VCRUNTIME/UCRT, and `GetSystemTimePreciseAsFileTime` startup blockers.
  The experimental desktop binary also failed as expected with the measured
  user32/DPI, WinRT, DirectComposition, DXGI, COM, and CRT blockers.
  Qualification remains conservative: `CoIncrementMTAUsage` is treated as
  blocked until target-image availability is proven, and passing this script
  means only that known startup-import blockers are absent. The qualification
  invocation is:

  ```text
  python scripts/check_win7_imports.py --require-delayed combase.dll --require-delayed api-ms-win-core-winrt-l1-1-0.dll --require-delayed api-ms-win-core-winrt-error-l1-1-0.dll <cli> <worker>
  ```
  The script also supports `--os-profile win8` and `--os-profile win8.1` for
  the same conservative known-import measurement.
- Rebuilding the Win7-target desktop with the same static-CRT/delay-load
  linker flags passed in 1m07s. The 79,396,352-byte executable still passed
  the checked-tree harness on the current Server 2022 host: 9/9 transitions,
  1120x720, 96.96% fixture background, and 0.540% dark ink. That proves the
  delay-load mechanism did not break the current-host desktop path. Its
  ordinary import table was reduced to 27 DLLs/443 imports with no measured
  CRT, WinRT API-set, or `combase.dll` entries; the delay table carried
  WinRT plus ordinary COM helpers such as `CoTaskMemAlloc`. On Windows 7,
  desktop COM use means this is not a functional adapter merely because the
  loader import is delayed. On Windows 8/8.1, where WinRT/COM infrastructure
  exists, the residual known ordinary-import blockers are much smaller.
- Profile-aware checker results for that desktop binary were:
  - `win7`: exit 1; measured residual functions `DCompositionCreateDevice`,
    `DCompositionCreateDevice2`, `CreateDXGIFactory2`, `GetDpiForWindow`,
    `GetPointerType`, and `GetSystemMetricsForDpi`.
  - `win8`: exit 1; measured residual functions `CreateDXGIFactory2`,
    `DCompositionCreateDevice2`, `GetDpiForWindow`, and
    `GetSystemMetricsForDpi`.
  - `win8.1`: exit 1; measured residual functions `GetDpiForWindow` and
    `GetSystemMetricsForDpi` only.
  These are known-import residuals, not exhaustive proof that no other API is
  missing. Still, they show that Windows 8.1 desktop loader compatibility is
  plausibly a small zgx DPI-adapter problem, while Windows 8 additionally
  needs a DXGI 1.2/1.3 decision and Windows 7 needs deeper COM/UI/graphics
  adaptation.
- An experimental upstream zgx DPI-compatibility patch is committed as
  `docs/zgx-legacy-dpi-fallback.patch` (312 lines including context). It adds
  a small runtime-resolution helper: `GetDpiForWindow` is used when present,
  then `GetDpiForMonitor`, then the legacy device-context/system fallback;
  `GetSystemMetricsForDpi` likewise falls back to `GetSystemMetrics`. This
  follows the fallback direction already present in vendored winit. Direct
  zgx-desktop imports of those two Windows-10-only functions were removed.
  Example/probe binaries still contain their own direct uses and were not the
  product measurement target.
- The DPI fallback now has forced-branch current-host evidence through
  `ZGX_LEGACY_DPI`. The value `win8.1` hides only the Windows-10 interfaces,
  exercising `GetDpiForMonitor`; any other set value hides that Windows-8.1
  monitor interface too, exercising the device-context/system fallback. With
  the full experimental zgx tree, `cargo check -p zgx-desktop` passed in
  1.24 seconds and the x64 wcleaner desktop rebuilt in 1m16s. Forced
  `win8.1` passed checked-tree 9/9, 1120x720, 96.96%, 0.540% ink and 10k-row
  149 frames, 59.6 fps, 33.33 ms maximum gap, 129.69/129.01/144.49 MiB,
  `size_of_set=10001`. Forced `win7` passed checked-tree 9/9, 1120x720,
  96.96%, 0.540% ink and 10k-row 151 frames, 60.0 fps, 16.67 ms maximum gap,
  117.61/120.50/140.98 MiB, `size_of_set=10001`. Both 10k captures retained
  65.87% content background and 9.20% navigation background. The host DPI
  was 96 throughout, so this validates branch behavior/render stability but
  not scaled, per-monitor, mixed-DPI, or real legacy OS behavior.
- Three more small experimental upstream patches complete the measured
  startup-import prototype:
  - `docs/zgx-legacy-dxgi-factory.patch` (59 lines including context)
    replaces the product library's three zero-flag `CreateDXGIFactory2`
    calls with `CreateDXGIFactory1`; Microsoft documents the former as
    Windows 8.1+ and the latter as Windows 7+. No debug flag was in use.
  - `docs/zgx-legacy-dcomp-factory.patch` (40 lines including context)
    uses base `DCompositionCreateDevice` rather than Windows-8.1-only
    `DCompositionCreateDevice2` in the two product paths that pass no
    rendering device and consume only the base composition-device interface.
  - `docs/zgx-legacy-pointer-fallback.patch` (41 lines including context)
    resolves `GetPointerType` at run time and treats a contact as non-pen
    when the Windows 8 pointer API is absent.
  zgx examples/tests retain direct newer-API uses and were not part of the
  product measurement target.
- A fifth follow-on patch, `docs/zgx-legacy-dxgi-interfaces.patch` (163 lines
  including context), prototypes runtime COM-interface adaptation rather than
  changing the startup-import table. It applies after the DXGI-factory patch.
  The experimental D3D11 adapter keeps the Windows-10 `IDXGIFactory6`
  low-power preference when that interface exists but falls back to base
  `EnumAdapters`; WARP enumeration is attempted through the optional newer
  factory interface, with a direct WARP driver-type fallback when it is
  unavailable. The composition chain is stored as Windows-8.1
  `IDXGISwapChain2`; Windows-10 `IDXGISwapChain3` is required only by the
  D3D12 owner for its back-buffer index, while the D3D11 owner counts
  presents instead. The ordered DXGI-factory/interface patch series dry-run
  applies cleanly to the pinned zgx checkout, and the resulting
  product-library files matched the experiment exactly after ignoring
  line-ending differences.
- A sixth follow-on patch,
  `docs/zgx-legacy-dxgi-chain1-fallback.patch` (174 lines including
  context), applies after the interface patch and prototypes the Windows 8
  presentation fallback. The chain is stored as base `IDXGISwapChain1`;
  `IDXGISwapChain2` is optional. When it exists and the chain was created
  with the waitable-object flag, presentation keeps the Windows-8.1
  `Present1` dirty-rectangle path and frame-latency waitable object; resize
  preserves that flag only when the waitable actually exists. When chain 2
  does not exist, the chain is recreated without the waitable object flag
  and presents through plain `Present`; frame-start throttling then relies
  on the swap chain's default queueing behavior rather than the waitable.
  The D3D12 owner still requires `IDXGISwapChain2` and `IDXGISwapChain3`.
  `ZGX_DXGI_CHAIN1=1` is an explicit test hook that hides the chain-2
  interface so current hosts can exercise the fallback branch. Likewise,
  `ZGX_DXGI_LEGACY=win8.1` hides only the Windows-10 factory interface;
  any other set value hides the Windows-8.1 factory interface too, so current
  hosts can exercise the base `EnumAdapters` and direct-WARP fallback paths.
  The ordered DXGI-factory/interface/chain-1 patch series applies cleanly to
  the pinned checkout, and the resulting files matched the experiment exactly
  after ignoring line-ending differences.
- The DXGI factory/interface fallbacks now have forced-branch current-host
  evidence. `cargo check -p zgx-gpu --features d3d11` passed in 1.28
  seconds, and the x64 wcleaner desktop with the experimental zgx tree and
  compile-time `d3d11` feature rebuilt in 1m10s. With
  `ZGX_D3D11=1 ZGX_DXGI_LEGACY=win8.1` (base `EnumAdapters`, chain-2
  presentation still available), checked-tree passed 9/9, 1120x720, 96.96%,
  0.540% ink; 10k-row passed with 148 frames, 58.8 fps, 33.33 ms maximum
  gap, 98.77/100.91/121.15 MiB before/after/peak, `size_of_set=10001`,
  66.18% content background, and 9.20% navigation background. With
  `ZGX_D3D11=1 ZGX_DXGI_LEGACY=win8 ZGX_DXGI_CHAIN1=1` (base enumeration
  plus plain chain-1 `Present`), checked-tree passed 9/9, 1120x720, 96.96%,
  0.540% ink; 10k-row passed with 146 frames, 58.4 fps, 50 ms maximum gap,
  98.26/100.11/121.53 MiB before/after/peak, `size_of_set=10001`, 66.84%
  content background, and 9.20% navigation background. A further checked-tree
  run adding `WGPU_FORCE_FALLBACK_ADAPTER=1` passed the same 9/9 and pixel
  thresholds while exercising the direct-WARP driver fallback. These are
  branch-level current-host results, not real Windows 8/8.1 COM, adapter,
  swap-chain creation, throttling, occlusion, resize, or rendering evidence.
- A seventh legacy follow-on patch,
  `docs/zgx-legacy-winrt-notify-gate.patch` (59 lines including context),
  addresses the runtime half of the delay-loaded WinRT notification imports.
  Toast notification setup now probes `combase.dll` for `RoInitialize`,
  `RoGetActivationFactory`, `RoOriginateErrorW`, and `CoIncrementMTAUsage`
  before touching any Windows Runtime type. A host without them receives a
  recoverable `NotifyError::Unsupported` instead of a delay-load failure.
  The resulting `zgx-desktop` crate passed `cargo check` in 50.92 seconds,
  and the patch output matched the experiment exactly after ignoring
  line-ending differences. This does not provide notifications on Windows 7
  and does not prove toast behavior on Windows 8/8.1; it only converts an
  otherwise fatal missing-runtime path into explicit feature unavailability.
- An eighth legacy follow-on patch,
  `docs/zgx-legacy-dcomp-dynamic.patch` (235 lines including context),
  removes the remaining measured Windows-8 `DCompositionCreateDevice`
  startup-import dependency from the experimental product path. Both
  zgx-desktop composition users and the zgx-gpu DXGI presentation owner now
  resolve the base factory from `dcomp.dll` at run time. Absence returns a
  recoverable `E_NOTIMPL` error instead of preventing process startup or
  raising a delay-load failure; `ZGX_DCOMP_MISSING=1` is the explicit
  current-host test hook. `cargo check -p zgx-desktop --features d3d11`
  passed in 46.15 seconds. On the exact experimental x64 binary,
  `scripts/check_win7_imports.py --json` found no `dcomp.dll` entry in either
  the ordinary or delay-load import tables. Ordinary dynamic use still
  passed D3D11 checked-tree evidence: 9/9 transitions, 1120x720, 96.96%
  fixture background, and 0.540% dark ink. With `ZGX_DCOMP_MISSING=1`, the
  default D3D12 path logged the recoverable error, fell back to wgpu
  presentation, and passed checked-tree 9/9 plus the same pixel thresholds;
  the 10k-row harness also passed with 151 frames, 60.0 fps, 16.67 ms
  maximum gap, 131.71/136.26/146.60 MiB before/after/peak,
  `size_of_set=10001`, 65.87% content background, and 9.20% navigation
  background. The same forced-missing probe with `ZGX_D3D11=1` exited before
  creating a window with the exact recoverable DirectComposition error,
  because the experimental D3D11 owner has no non-composition presentation
  fallback. Thus Windows 7 startup-import feasibility improves, but Windows
  7 rendering remains architecturally unproven rather than solved.
- Rebuilding the exact Win7-target desktop with the dynamic patch, static
  CRT, WinRT delay-load flags, nightly `-Zbuild-std`, and the experimental
  D3D11 feature passed in 1m39s. The resulting 80,650,240-byte executable
  passed `scripts/check_win7_imports.py` for all three profiles with zero
  known startup-import blockers: `win7` exit 0, `win8` exit 0, and `win8.1`
  exit 0, each reporting 27 ordinary DLLs/455 imports and 3 delay-load
  DLLs/7 imports. Requiring `combase.dll`,
  `api-ms-win-core-winrt-l1-1-0.dll`, and
  `api-ms-win-core-winrt-error-l1-1-0.dll` delay imports also passed. JSON
  inspection found no `dcomp.dll` ordinary or delay-load entry; the delay
  table carried only `RoOriginateErrorW`, `RoGetActivationFactory`,
  `RoInitialize`, and ordinary COM helpers in `combase.dll`. The exact
  binary passed the checked-tree harness on the current Server 2022 host
  both normally and with `ZGX_DCOMP_MISSING=1`: 9/9 transitions, 1120x720,
  96.96% fixture background, and 0.540% dark ink. The forced-missing 10k-row
  harness also passed: 106 frames, 42.4 fps, 666.67 ms maximum frame gap,
  96.31/133.09/148.82 MiB before/after/peak, `size_of_set=10001`, 66.02%
  content background, and 9.20% navigation background. The frame gap shows
  the fallback is expensive/irregular even when functionally correct. These
  are still current-host runs of a Win7-target binary, not execution on a
  legacy OS image.
- The first attempted i686 Win7 build exposed an ordered-patch composition
  defect: the originally generated dynamic-DirectComposition patch also
  reverted the independent x86 `window_long_ptr` adaptations because that
  experiment had been generated from a tree without the x86 patch. The patch
  artifact has now been corrected to touch only its intended
  DirectComposition changes. The ordered series reproduces ten
  `window_long_ptr` uses in `popup_window/win32.rs`, no raw pointer-shaped
  `SetWindowLongPtrW` call remains there, and the hash manifest validates the
  corrected final tree. The checker was also hardened to read pristine `HEAD`
  objects, so local experimental checkout mutation cannot create a false
  baseline.
- With that corrected series, the i686 Win7 desktop link succeeded. The
  77,139,968-byte executable is PE machine `0x14c` and passes the
  conservative startup-import checker for all three profiles: `win7` exit 0,
  `win8` exit 0, and `win8.1` exit 0, each with 27 ordinary DLLs/453 imports
  and 3 delay-load DLLs/7 imports. On the current Server 2022 x64 host it
  launches under WOW64, remains alive and visible for at least eight
  seconds, and paints a legible checked-tree fixture. One captured fixture
  had 83.44% fixture-background pixels and 3.228% dark ink, but its geometry
  was 993x519 rather than the expected 1120x720. Keyboard/UIA validation is
  not evidence yet: the first harness run found no exercised UIA tree items
  or batch checkboxes and observed 0/9 keyboard transitions, while repeated
  runs hit intermittent `AutomationElement.FromHandle` `Unrecognized error`
  failures during geometry observation. Manual probes sometimes obtained an
  initial automation element and then hit the same error. A manual
  Win32-coordinate keyboard probe that corrected the harness's click position
  did reach application state: the tree selected/opened nodes and checked the
  first batch box. Thus core painting and keyboard input already worked; the
  UIA provider/geometry boundary remained unresolved at that point.
- A target/runtime matrix then isolated the UIA failure more precisely:
  - ordinary `i686-pc-windows-msvc` using Rust 1.100.1's prebuilt standard
    library built in 1m21s and passed the checked-tree harness under WOW64
    three consecutive times, each with 9/9 transitions, exact 1120x720
    geometry, 96.96% fixture background, and 0.540% dark ink;
  - an i686 Win7-target build without static CRT or WinRT delay-load flags
    had ordinary UCRT/`combase.dll` imports and still failed with the same
    `AutomationElement.FromHandle` error, ruling out the linker adaptation as
    the cause;
  - even ordinary `i686-pc-windows-msvc` rebuilt with nightly `-Zbuild-std`
    failed the same way, ruling out the win7 vendor adaptations as the sole
    cause.
  The matrix initially isolated the trigger to i686 nightly `-Zbuild-std`
  output (rustc 1.102.0-nightly, 2026-12-14), not generic 32-bit zgx
  compilation, the x86 patch artifacts, static CRT, or WinRT delay-loading.
  Binary hashes for the matrix are recorded in the issue evidence. Follow-up
  root-cause evidence below further refined this: `-Zbuild-std` was exposing
  latent upstream windows-rs undefined behavior through optional unsafe
  precondition checks rather than causing a standard-library runtime
  incompatibility.
- The exact UIA failure is now root-caused. The process aborts in
  windows-rs 0.62.2's generated `IRawElementProviderFragment::BoundingRectangle`
  COM shim at `Windows/Win32/UI/Accessibility/mod.rs:4104`: `ptr::write`
  requires an aligned, non-null `UiaRect` out-pointer. On i686,
  `align_of::<f64>` and `align_of::<UiaRect>` are both 8. Because the
  experimental `write_unaligned` version succeeds, the system-provided
  out-pointer is non-null but not aligned to 8; this is a cross-process COM/UIA
  wire-alignment ABI mismatch on x86. Optimization is irrelevant: dev
  opt-level 1 failed identically before the repair. A two-line experimental
  repair is committed as `docs/windows-rs-uia-rect-unaligned-x86.patch` and
  applies cleanly to the pristine windows-rs source.
- With that temporary windows-rs repair, both failing i686 `-Zbuild-std`
  configurations passed current-host UIA validation. The ordinary
  i686 `-Zbuild-std` binary rebuilt in 1m37 and returned exact
  `242,265,1120,720` bounding rectangles on 8/8 probes, then passed
  checked-tree 9/9 with exact 1120x720 geometry, 96.96% fixture background,
  and 0.540% dark ink. The static-CRT/delay-load i686 Win7-target binary
  rebuilt in 1m05 and returned exact `86,109,1120,720` rectangles on 8/8
  probes, then passed the same checked-tree thresholds and transitions. The
  i686 Win7-target binary also passed the 10k-row harness on its third
  consecutive attempt after two incomplete/flaky attempts: 101 frames, 39.9
  fps, 683.33 ms maximum frame gap, 86.37/110.31/121.94 MiB
  before/after/peak, `size_of_set=10001`, 65.87% content background, 9.20%
  navigation background, and 0.494% lower-content dark ink. The first two
  attempts showed the cost/flakiness of the unoptimized build: one had only
  91 paced frames despite otherwise usable evidence, and one reached 104
  frames but missed the lower-content ink capture. The passing run resolves
  the current-host UIA crash/geometry boundary for the experimental i686
  Win7 target, but it is not integrated, not an upstream fix, and not real
  legacy OS validation. The fact that prebuilt-std binaries do not abort
  does not prove the unaligned write is defined; x86 merely tolerates it when
  optional UB checks are absent.
- zgx already has an optional Windows Vulkan fallback intended for systems
  where Direct3D 12 has no adapter. Measuring it with the experimental
  Win7-target desktop passed the x64 build in 46.42 seconds. The executable
  grew from 80,650,240 to 83,344,384 bytes (+2,694,144), passed the
  conservative startup-import checker for `win7`, `win8`, and `win8.1` with
  the same 27 ordinary DLLs/455 imports and 3 delay-load DLLs/7 imports, and
  had no Vulkan/Vulkan-loader, D3D12, or DirectComposition DLL entry in
  either import table. The same binary passed the current-host checked-tree
  harness normally: 9/9 transitions, 1120x720, 96.96% fixture background,
  and 0.540% dark ink. Forcing `WGPU_BACKEND=vulkan` on this VM exited
  gracefully because the Vulkan loader found no ICD/driver (`vkCreateInstance:
  Found no drivers`), so Vulkan rendering itself remains unproven here. The
  evidence supports Vulkan as an optional legacy adapter only when the GPU
  vendor supplies a Windows-7-compatible Vulkan driver; it is not a universal
  Windows 7 rendering solution and does not remove the need for a raster or
  Direct3D 11 non-composition fallback decision.
- Microsoft's legacy DXGI documentation defines the remaining Direct3D 11
  non-composition design precisely. The [Platform Update for Windows 7](https://learn.microsoft.com/en-us/windows/win32/direct3darticles/platform-update-for-windows-7)
  adds partial Direct3D 11.1/DXGI 1.2 but explicitly not DirectComposition.
  DXGI 1.2 includes [`CreateSwapChainForHwnd`](https://learn.microsoft.com/en-us/windows/win32/api/dxgi1_2/nf-dxgi1_2-idxgifactory2-createswapchainforhwnd),
  so direct-HWND presentation is the plausible GPU path on updated Windows 7.
  However flip presentation is Windows 8+. [`DXGI_SWAP_EFFECT_SEQUENTIAL`](https://learn.microsoft.com/en-us/windows/win32/api/dxgi/ne-dxgi-dxgi_swap_effect)
  is the Windows 7 bitblt model that preserves back-buffer contents, but
  [`IDXGISwapChain::GetBuffer`](https://learn.microsoft.com/en-us/windows/win32/api/dxgi/nf-dxgi-idxgiswapchain-getbuffer)
  says only the zero-index buffer can be written; higher-index buffers are
  read-only. Therefore zgx's current two-buffer flip-owner model cannot be
  reused unchanged. A Windows 7 direct-HWND adapter must either use a single
  persistent writable buffer/current-index-0 model or copy a retained frame
  into the writable buffer each frame. Dirty rectangles can be supplied
  through `Present1` even for bitblt presentation, while scrolling metadata
  requires flip presentation; zgx currently uses plain `Present` whenever
  the Windows 8.1 chain-2 interface is absent, so dirty-rect optimization is
  optional rather than a correctness requirement. Unupdated Windows 7 lacks
  even this DXGI 1.2 path, so either the Platform Update becomes a required
  adapter or a separate DXGI 1.1 fallback is required. This was the concrete
  design boundary before the prototype evidence below.
- An eleventh experimental zgx patch,
  `docs/zgx-auto-raster-fallback.patch`, makes `Auto` renderer selection use
  the software raster when GPU renderer construction itself fails, but only
  for the cases raster can actually draw (opaque 1x windows). Explicit
  `gpu` remains fail-closed. The patch also adds a validation-only
  `ZGX_GPU_UNAVAILABLE` probe. With the x64 Win7-target desktop rebuilt in
  24.71 seconds, explicit `ZGX_RENDERER=gpu` plus the probe exited with
  `GPU availability forced off`, while explicit `ZGX_RENDERER=auto` plus the
  same probe stayed alive and created a visible HWND. Normal `Auto` without
  the probe also stayed alive. At that point this proved fallback selection
  only; painted raster pixels were still absent. The window-surface root
  cause and corrected end-to-end evidence are in the next bullets. WCleaner
  currently forces `gpu` when `ZGX_RENDERER` is unset, so product integration
  remains a separate decision. High-DPI/transparent windows still require a
  non-raster answer.
- The raster presentation failure is now root-caused, and it was not a
  display-stack impossibility. zgx unconditionally creates Windows windows
  with `WS_EX_NOREDIRECTIONBITMAP` so DirectComposition visuals do not have
  an opaque redirection surface underneath. That style also prevents
  softbuffer's legacy GDI raster presentation and direct-HWND swap chains
  from appearing. The measured extended style was `0x00240110` with the
  style and `0x00040110` without it (`0x00200000` is
  `WS_EX_NOREDIRECTIONBITMAP`). `docs/zgx-legacy-window-surface.patch` makes
  the style conditional: transparent windows and explicit GPU windows retain
  the composition optimization, while opaque Auto/raster windows and the
  experimental Direct3D 11 path retain a redirection bitmap for legacy
  presentation. With that correction, explicit raster passed checked-tree on
  the x64 Win7-target binary: 9/9 transitions, exact 1120x720 geometry,
  96.96% fixture background, and 0.540% dark ink. This directly refutes the
  earlier claim that raster cannot paint on this VM.
- The same corrected binary completed the end-to-end `Auto` fallback proof:
  explicit `ZGX_RENDERER=auto` plus `ZGX_GPU_UNAVAILABLE=1` passed
  checked-tree with the same 9/9, 1120x720, 96.96%, and 0.540% evidence.
  Normal `Auto` without the forced failure also passed with the same
  thresholds, so retaining a redirection surface did not regress ordinary
  composition in this fixture. Explicit `gpu` without the experimental
  Direct3D 11 override still retains `WS_EX_NOREDIRECTIONBITMAP` and remains
  fail-closed under the forced GPU failure probe.
- `docs/zgx-legacy-bitblt-hwnd.patch` then prototypes the Windows 7
  direct-HWND Direct3D 11 presentation design. When DirectComposition is
  unavailable and the opaque window is using the experimental Direct3D 11
  owner, it creates a `CreateSwapChainForHwnd` swap chain with
  `DXGI_SWAP_EFFECT_SEQUENTIAL`, one persistent writable buffer, and current
  index 0; composition windows retain the existing two-buffer flip path.
  Chain-2/frame-latency is disabled on the legacy path because
  `SetMaximumFrameLatency` is invalid there, so presentation uses plain
  `Present` and full-window bitblt semantics. With `ZGX_D3D11=1` and forced
  `ZGX_DCOMP_MISSING=1`, the x64 Win7-target binary passed checked-tree on
  the current host: 9/9 transitions, exact 1120x720 geometry, 96.96%
  fixture background, and 0.540% dark ink. This is real painted-pixel
  evidence for the architecture on the current host, not actual Windows 7
  runtime evidence.
- Both legacy rendering paths also passed the 10k-row visible-rendering/UIA
  harness on the current host. Direct-HWND bitblt (`ZGX_D3D11=1` plus forced
  missing DirectComposition) produced 106 frames, 42.4 fps, a 666.67 ms
  maximum frame gap, 76.32/109.05/129.82 MiB before/after/peak,
  `size_of_set=10001`, 66.07% content background, 9.20% navigation
  background, and 0.735% lower-content dark ink. Explicit raster produced
  107 frames, 42.8 fps, a 633.33 ms maximum frame gap, 92.43/123.05/144.86
  MiB before/after/peak, `size_of_set=10001`, 65.59% content background,
  9.20% navigation background, and 0.898% lower-content dark ink. These are
  slower and spikier than the optimized D3D12 path but pass the functional
  thresholds in an unoptimized experimental build. A basic direct-HWND
  resize probe also passed: after `MoveWindow` to 900x600 outer geometry,
  UIA reported 884x561 and the repainted capture had 98.39% fixture
  background plus 0.443% dark ink.
- The same rendering matrix now passes on 32-bit output too. With all 13
  zgx patches plus the temporary windows-rs `UiaRect` repair, the static-CRT/
  delay-load i686 Win7-target desktop rebuilt in 56.55 seconds. The
  77,357,568-byte executable had SHA-256
  `f55391d145d1b1d48e325e2c9387af33273f3614268f020f570a7a61695f56fb`. Under
  WOW64 on the current Server 2022 x64 host, each of these modes passed
  checked-tree with 9/9 transitions, exact 1120x720 geometry, 96.96%
  fixture background, and 0.540% dark ink: explicit raster, Direct3D 11
  direct-HWND bitblt with forced missing DirectComposition, and explicit
  `Auto` with forced GPU unavailability falling back to raster. This is the
  strongest current-host evidence yet for the 32-bit legacy rendering/accessibility
  architecture, while remaining unintegrated and not real legacy OS validation.
- `validation/accessibility/wc03_legacy_window_lifecycle_test.ps1` now
  provides repeatable basic lifecycle evidence for the three experimental
  legacy modes. Against the x64 Win7-target binary on the current host,
  explicit raster, forced Auto GPU-failure-to-raster, and Direct3D 11
  direct-HWND bitblt each survived a full opaque-window occlusion followed
  by minimize/restore. Initial, post-occlusion, and post-restore captures
  all measured 1120x720 geometry, 99.004% fixture background, and 0.274%
  dark ink in each mode. This is basic lifecycle evidence only; it does not
  exercise live resize while occluded, display unplugging, fullscreen, or
  overlapping translucent/composition windows.
- These prototypes narrow but do not eliminate the remaining graphics work:
  actual Windows 7 Platform Update/driver behavior is unvalidated;
  unupdated Windows 7 still lacks DXGI 1.2; transparent and mixed/high-DPI
  windows still need another answer; fullscreen, popups/native views,
  readbacks, power/performance, live occlusion transitions, and real
  application rendering remain unvalidated; and WCleaner still forces `gpu`
  when `ZGX_RENDERER` is unset. The rebased ordered zgx artifact series is now 14
  patches reproducing 18 hashed paths against current pinned `c968d019`.
- `scripts/check_zgx_legacy_patches.py` now makes the ordered artifact
  validation repeatable against the current product pin: it reads the zgx
  revision from `Cargo.toml`, locates a checkout whose `rev-parse HEAD`
  matches that revision, reads pristine files from the checkout's `HEAD`
  objects rather than mutable working-tree files, copies only files touched
  by the patches into a temporary directory, applies all fourteen zgx
  patches in order, and compares the resulting file set byte-for-byte
  through SHA-256 entries in `docs/zgx-legacy-patch-hashes.json`. `git apply`
  is run with `core.autocrlf=false` so hashes cannot depend on host
  line-ending policy. Positive validation passed locally against `c968d019`
  (14 patches, 18 hashed paths). Earlier positive/negative manifest control
  evidence remains valid for the same checking method, but the old 13-patch
  `a8acdd7` output is historical rather than current-pin evidence. The
  checker is wired into CI after Cargo has fetched the dependency. This is a
  reproducibility gate only; compile and runtime evidence remain separate.
- Applying the four startup-import patches and rebuilding the Win7-target
  desktop with the same linker flags passed in 1m40s, plus a 10.03-second
  incremental rebuild after the final pointer patch. The 79,563,264-byte
  executable had 439 ordinary imports. `dxgi.dll` imported only
  `CreateDXGIFactory1`, `dcomp.dll` imported only `DCompositionCreateDevice`,
  and no `GetPointerType` ordinary import remained. Checker results were:
  `win8` exit 0 with no known startup-import blockers, `win8.1` exit 0 with
  no known startup-import blockers, and `win7` exit 1 only for the base
  Windows-8 `DCompositionCreateDevice` import.
- The final patched binary passed the checked-tree harness on the current
  Server 2022 host: 9/9 transitions, 1120x720, 96.96% fixture background,
  and 0.540% dark ink. It also passed the 10k-row harness: 150 frames,
  60.0 fps, 16.67 ms maximum frame gap, 135.30/136.41/152.08 MiB
  before/after/peak, and `size_of_set=10001`. These runs exercised the
  substituted DXGI/DirectComposition factory paths on the current host. The
  DPI and pointer compatibility fallbacks themselves were not exercised by
  those runs because this host has the newer APIs. The DPI fallback later
  gained the forced-branch evidence above; pointer behavior remains unproven
  legacy-runtime behavior.
- A follow-on interface-adaptation experiment then compiled `zgx-gpu` with
  its `d3d11` feature (`cargo check` passed) and built the current x64
  desktop with that feature enabled in 2m08s, plus a 10.02-second incremental
  rebuild of the final interface patch and a 9.31-second incremental rebuild
  of the final chain-1 patch, using `CARGO_PROFILE_DEV_DEBUG=0`. The default
  D3D12 path still passed the checked-tree harness: 9/9 transitions,
  1120x720, 96.96% fixture background, and 0.540% dark ink. With
  `ZGX_D3D11=1`, the first invocation hit the observed startup geometry/UIA
  flake once (993x519, missing tree nodes, 2.18% background); the immediate
  rerun passed the checked-tree harness with the same 9/9, 1120x720, 96.96%,
  and 0.540% results. The D3D11 10k-row harness also passed: 149 frames,
  59.6 fps, 33.33 ms maximum frame gap, 97.38/99.38/120.07 MiB
  before/after/peak, and `size_of_set=10001`. These runs exercised the patched no-`IDXGISwapChain3`
  D3D11 composition path on the current host. They did not exercise the
  legacy `EnumAdapters` fallback because this host has `IDXGIFactory6`.
- The forced chain-1 fallback also passed on the current host with
  `ZGX_D3D11=1 ZGX_DXGI_CHAIN1=1`: checked-tree 9/9 transitions, 1120x720,
  96.96% fixture background, and 0.540% dark ink; 10k-row 151 frames,
  60.0 fps, 16.67 ms maximum frame gap, 97.04/99.41/119.74 MiB
  before/after/peak, and `size_of_set=10001`. This exercised plain
  `IDXGISwapChain1`/`Present`, no dirty-rectangle present optimization, and
  the no-waitable frame-start branch. It did not prove actual Windows 8 COM
  behavior because the host still provides the newer interfaces; the
  environment variable only hides them from this experimental build.
- This still does not make Windows 8/8.1 graphics compatible. The measured
  import table cannot encode COM interface availability or dynamically
  resolved API availability. The interface patch removes the D3D11 path's
  hard `IDXGIFactory6`/`IDXGISwapChain3` requirements in the experiment, and
  the chain-1 patch removes the hard `IDXGISwapChain2`/`Present1` requirement
  for the experimental D3D11 owner. Real Windows 8/8.1 validation is still
  absent, including actual interface availability, swap-chain creation flag
  behavior, throttling, resize/occlusion behavior, and rendering correctness.
  Windows 7 still lacks the DirectComposition architecture used here, and
  the default zgx renderer remains D3D12-centric. The experimental D3D11
  feature is off by default, has no automatic legacy renderer selection, and
  requires real legacy OS validation before it can be treated as a Windows
  8/8.1 renderer.
- Desktop is materially harder than CLI/worker. Before linker adaptation, the
  Win7-target desktop ordinary import table still contained `GetDpiForWindow` and
  `GetSystemMetricsForDpi` (minimum Windows 10 version 1607),
  `GetPointerType` and `DCompositionCreateDevice` (minimum Windows 8),
  `CreateDXGIFactory2` and `DCompositionCreateDevice2` (minimum Windows 8.1), `RoInitialize`,
  `RoGetActivationFactory`, `RoOriginateErrorW`, and `CoIncrementMTAUsage`;
  the linker prototype moved those COM/WinRT imports into the delay table but
  did not solve the remaining user32/DXGI/DirectComposition references.
  `user32.dll` cannot simply be delay-loaded as a whole because the desktop
  also needs ordinary user32 imports at startup. The experimental patches
  above now cover the measured startup imports, but they are unintegrated
  prototypes; desktop still needs renderer/COM runtime adaptation and real
  legacy validation.

Interpretation for WC-03: Win7 is no longer correct to describe as "no
compile evidence possible". Compile and link are technically feasible with a
nightly `-Zbuild-std` toolchain, and current-host smoke execution works.
However this is still not a viable support claim or a small product change.
Production use would require pinning/qualifying a nightly or custom Rust
distribution and CI std build, then proving actual Windows 7 loader imports,
runtime API availability, signing, installer behavior, graphics, and
accessibility on resettable Win7 images. Graphics are a separate adapter
problem because the default zgx GPU path is D3D12-centric and D3D12 is not a
Windows 7 graphics platform; the experimental D3D11 path or another adapter
would need real Win7 evidence. Compile-time success also does not prove that
all statically imported or dynamically resolved APIs exist on Windows 7.
The measured import split is nevertheless important: CLI/worker now have a
small linker-level startup-compatibility prototype, while desktop legacy
support requires real upstream/UI adapter work even before graphics runtime
validation. Static CRT also shifts CRT security servicing from the operating
system/redistributable into the application packaging and patch process, so
it is a deliberate release decision rather than a free compatibility flag.

## Implications

- Do not close WC-02 yet solely on the new rendering evidence: 10k-row virtual inventory and checked-tree keyboard rendering are now proven at 96 DPI, but the acceptance criterion still lacks Narrator-specific results and controlled OS-level 100–200%/mixed-DPI evidence.
- Prefer a resettable Windows 10/11 client VM with a real or WARP-capable display stack for the next measurement. Record zgx renderer choice, DPI scale, frame times, memory, and whether Direct3D 12, experimental Direct3D 11, or zgx raster was required.
- Keep the application architecture independent of renderer choice so a native adapter or zgx runtime fallback can be introduced without changing policy, inventory, recovery, or cleanup engines.
- Do not mark x86 desktop or Win7 cells as parity. The x86 non-desktop binaries compile/link and now have WOW64 loader/entrypoint plus read-only fixture-inventory smoke evidence on an x64 host, but they still need launch and API-availability evidence on actual 32-bit Windows images. The x86 desktop prototype shows a feasible two-patch upstream repair and passing D3D12 WOW64 rendering evidence, but that prototype is not integrated, the vendored-wgpu stream-alignment repair needs upstream/broader validation, and actual 32-bit OS evidence is still missing. Win7 compile/link is now proven only as a nightly custom-std prototype; actual Win7 runtime/API/graphics/signing evidence and a production toolchain decision are still missing.

## Delivery-track estimate

The WC-07 staffing assumptions, remaining ranges, dependency ordering, risk owners, CI cost drivers, and unresolved accessibility/legacy gaps are recorded in [delivery-track-estimate.md](delivery-track-estimate.md). The estimate is a planning baseline and must be revised when fixture-lab, rendering, capture, or platform evidence changes materially.

## Prototype safety note

No destructive operation was run. Read-only registry inventory was tested successfully through the CLI. Synthetic file fixtures were generated only under the repository's ignored `fixtures/generated` directory.
