# M0 feasibility notes

Evidence version: `2026-12-13.1`  
Host: Windows Server 2022 x64 Devin VM, no attached GPU, Microsoft remote/display-driver environment  
Rust: 1.100.1 (`x86_64-pc-windows-msvc`)  
zgx: `a8acdd717cf6ab8dbc9510875bda1fe337113c69` (0.3.0)

## Current evidence

| Check | Result | Evidence |
| --- | --- | --- |
| Rust/zgx Windows x64 build | Pass | `cargo check`, tests, and release build complete locally. |
| Desktop process startup | Partial | `wcleaner-desktop.exe` starts and remains running. |
| Accessibility tree | Partial | UI Automation exposes the window title and composed controls in a minimal zgx hello diagnostic. |
| Visual presentation on this VM | **Blocked** | zgx windows present as black/empty in both Direct3D and software-raster attempts. This may be a VM/display-driver/DirectComposition limitation rather than application logic, but it is not yet evidence of rendering success. |
| 10k-row virtual list performance | Not yet measured | Requires visible rendering or a validated headless rendering probe. |
| Narrator at 100–200% DPI | Not yet measured | Requires interactive Windows client VMs with controlled DPI. |
| Legacy Windows 7/8/8.1 and Server matrix | Not yet measured | Requires resettable VM lab. |

## Implications

- Do not close WC-02 or claim zgx rendering feasibility until a 10k-row virtual inventory and checked tree render visibly with keyboard and screen-reader evidence.
- Prefer a resettable Windows 10/11 client VM with a real or WARP-capable display stack for the next measurement. Record zgx renderer choice, DPI scale, frame times, memory, and whether Direct3D 12, experimental Direct3D 11, or zgx raster was required.
- Keep the application architecture independent of renderer choice so a native adapter or zgx runtime fallback can be introduced without changing policy, inventory, recovery, or cleanup engines.

## Prototype safety note

No destructive operation was run. Read-only registry inventory was tested successfully through the CLI. Synthetic file fixtures were generated only under the repository's ignored `fixtures/generated` directory.
