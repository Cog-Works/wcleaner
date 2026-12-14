# zgx desktop prototype evidence

Implemented:

- Interactive module navigation for installed programs, Hunter mode, Windows apps, operation history, browser extensions, Backup Manager, junk files, Windows tools, and startup programs.
- Initial inventory, startup, browser, Windows app, backup, history, and tool discovery are queued in a bounded zgx background worker pool so application startup is not blocked by registry, package, or filesystem scans. Results are applied on the UI thread after the read-only scan completes. A manual Refresh inventory control re-runs the read-only inventory without restarting the application; concurrent refresh requests are ignored while one scan is active. Cancel scan invalidates the active result and cooperatively stops between inventory phases; a phase already inside a Windows enumeration may finish, but partial results are discarded.
- Search input rebuilds filtered module content; installed-program rows remain virtualized.
- Windows tools rows show availability and side effects. Read-only tools launch directly; state-changing tools use a warning confirmation with a safe default before launch.
- Startup rows are read-only and capped at 200 visible results pending virtualized filtering and reversible mutation workflows.

Measured locally on Windows Server 2022 x64, debug build, 10,000 fixture rows after asynchronous inventory population:

- 151 frames in the 2.5-second paced measurement, 60.0 FPS, maximum frame gap 16.67 ms.
- Memory before 62,681,088 bytes; after 63,856,640 bytes; peak 67,567,616 bytes.
- `inventory-list` exposed accessibility semantics as a ScrollView with `size_of_set` 10,000 and nonzero bounds.

Explicit gaps:

- Visual pixels, high-DPI behavior at 100-200%, keyboard-focus traversal, and Narrator output remain unverified.
- This is a debug build on one Server VM, not a Windows 10/11 x64 release-mode result.
- Interactive rebuild-on-search is acceptable for small module pages but needs measurement with large inventories and retained focus. Incremental scan progress is not yet exposed; cancellation is cooperative between inventory phases rather than immediate inside a single Windows enumeration, and refresh currently rebuilds the complete read-only inventory rather than merging changed rows incrementally.
A Junk files page now participates in the same cancellable background inventory load. It scans only the default temp roots with conservative junk patterns, hard-excludes protected document/media/archive formats, sorts by reclaimable size, caps visible rows at 200, and reports automatic eligible bytes/issues/truncation. A two-click cleanup action executes only the exact filtered automatic file target set through the journaled engine; guided GUI include/exclude, age, and drive/folder controls remain absent. A post-change smoke run with 100 fixture program rows completed at 58.8 FPS with the inventory semantics intact; the original 10,000-row measurement above remains the large-inventory evidence.
Operation-history display now uses `ReadOnlyStore::open_existing`; GUI startup/refresh cannot create, migrate, checkpoint, or write the history database while rendering local history.
Programs view now includes an explicit `Export HTML` action using the shared inventory exporter. It writes only user-initiated local exports under `%LOCALAPPDATA%\WCleaner\Exports`, never the repository, and reports the destination or failure in the inventory status line. Post-change smoke evidence: exit 0, 151 frames at 60.0 FPS, maximum frame gap 16.71 ms, inventory accessibility node still present with 112 virtual rows.
