# zgx desktop prototype evidence

Implemented:

- Interactive module navigation for installed programs, Windows tools, and startup programs.
- Search input rebuilds filtered module content; installed-program rows remain virtualized.
- Windows tools rows show availability and side effects. Read-only/non-mutating tools can be launched; state-changing tools remain disabled pending an explicit confirmation flow.
- Startup rows are read-only and capped at 200 visible results pending virtualized filtering and reversible mutation workflows.

Measured locally on Windows Server 2022 x64 with `ZGX_RENDERER=raster`, debug build, 10,000 fixture rows:

- 149 frames in the 2.5-second paced measurement, 59.2 FPS, maximum frame gap 33.33 ms.
- Memory before 60,354,560 bytes; after 62,328,832 bytes; peak 62,328,832 bytes.
- `inventory-list` exposed accessibility semantics as a ScrollView with `size_of_set` 10,000 and nonzero bounds.

Explicit gaps:

- Visual pixels, high-DPI behavior at 100-200%, keyboard-focus traversal, and Narrator output remain unverified.
- This is a debug build on one Server VM, not a Windows 10/11 x64 release-mode result.
- Interactive rebuild-on-search is acceptable for small module pages but needs measurement with large inventories and retained focus.
