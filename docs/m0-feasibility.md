# M0 feasibility notes

Evidence version: `2026-12-13.2`  
Host: Windows Server 2022 x64 Devin VM, no attached GPU, Microsoft remote/display-driver environment  
Rust: 1.100.1 (`x86_64-pc-windows-msvc`)  
zgx: `a8acdd717cf6ab8dbc9510875bda1fe337113c69` (0.3.0)

## Current evidence

| Check | Result | Evidence |
| --- | --- | --- |
| Rust/zgx Windows x64 build | Pass | `cargo check`, tests, and release build complete locally. |
| Desktop process startup | Partial | `wcleaner-desktop.exe` starts and remains running. |
| Accessibility tree | Partial | The smoke inventory node is a `ScrollView` with `size_of_set=10000` and non-empty bounds in the 10k-row fixture. Narrator behavior remains untested. |
| Visual presentation on this VM | **Blocked** | zgx reports `raster window made` and `first frame presented`, but the window remains visually blank/transparent and preserves pixels from windows behind it. This may be a VM/display-driver/DirectComposition limitation rather than application logic, but it is not evidence of rendering success. |
| 10k-row virtual list performance | Partial structural measurement | `ZGX_RENDERER=raster ZGX_PROFILE=1 wcleaner-desktop --smoke-test --fixture-rows=10000`: 150 paced frames over 2.5 s, 60.0 fps, max frame gap 16.67 ms, working set 54.1 to 56.1 MiB. This measures scheduling/scene structure while scrolling; because visible presentation is blocked, it is not full rendering evidence. |
| Narrator at 100–200% DPI | Not yet measured | Requires interactive Windows client VMs with controlled DPI. |
| Legacy Windows 7/8/8.1 and Server matrix | Not yet measured | Requires resettable VM lab. |


Follow-up evidence `2026-12-13.3`: an opaque light root background was added to the desktop shell and retested with `ZGX_RENDERER` fallback behavior available. The accessibility tree exposed the expected synthetic Operation-history row and search/navigation state, but the client still showed the desktop through the window. This rules out the missing root background as the sole cause on this VM; visible zgx presentation remains blocked pending a supported Windows client/display environment.

## Implications

- Do not close WC-02 or claim zgx rendering feasibility until a 10k-row virtual inventory and checked tree render visibly with keyboard and screen-reader evidence.
- Prefer a resettable Windows 10/11 client VM with a real or WARP-capable display stack for the next measurement. Record zgx renderer choice, DPI scale, frame times, memory, and whether Direct3D 12, experimental Direct3D 11, or zgx raster was required.
- Keep the application architecture independent of renderer choice so a native adapter or zgx runtime fallback can be introduced without changing policy, inventory, recovery, or cleanup engines.

## Prototype safety note

No destructive operation was run. Read-only registry inventory was tested successfully through the CLI. Synthetic file fixtures were generated only under the repository's ignored `fixtures/generated` directory.
