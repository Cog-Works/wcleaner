# Cross-version qualification report

Generated at epoch seconds `1797379200` from matrix `wc77-cross-version-qualification` (WC-77 cross-version safety and performance qualification) and evidence set(s): `committed-baseline-2026-12-16`.

Acceptance ready: **no**.

## Acceptance gates

| Gate | Result | Detail |
| --- | --- | --- |
| All required cells explicit | fail | 14/304 required cells have evidence records |
| All required cells passed | fail | 0/304 required cells pass |
| Zero protected fixture loss | fail | 0 protected fixture loss(es) recorded; this gate is non-vacuous and also requires every required cell to be explicit |
| Complete expected rollback | fail | 0/0 expected rollbacks completed; this gate is non-vacuous and also requires every required cell to be explicit |
| Explicit legacy results | fail | every required legacy cell must have a record, even when blocked or failed |
| Per-platform metrics published | fail | every required metrics-bearing cell must publish at least one positive performance, resource, or scale metric |
| Recovery evidence complete | fail | reboot, cancellation, and failure injection must pass or be explicitly not applicable |
| No cancellation false success | fail | 0 false success(es) recorded; this gate is non-vacuous and also requires every required cell to be explicit |
| No negative-control failure | fail | 0 negative-control failure(s) recorded; this gate is non-vacuous and also requires every required cell to be explicit |

## Platform rollup

| Platform | Family | Legacy | Pass | Partial | Fail | Blocked | Waived | N/A | Missing | Metrics | Protected loss | Rollback |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Windows 7 x86 | client | true | 0 | 1 | 0 | 0 | 0 | 0 | 18 | 14 | 0 | 0/0 |
| Windows 7 x64 | client | true | 0 | 1 | 0 | 0 | 0 | 0 | 18 | 18 | 0 | 0/0 |
| Windows 8 Pro x86 | client | true | 0 | 1 | 0 | 0 | 0 | 0 | 18 | 14 | 0 | 0/0 |
| Windows 8 Pro x64 | client | true | 0 | 1 | 0 | 0 | 0 | 0 | 18 | 5 | 0 | 0/0 |
| Windows 8.1 x86 | client | true | 0 | 1 | 0 | 0 | 0 | 0 | 18 | 14 | 0 | 0/0 |
| Windows 8.1 x64 | client | true | 0 | 1 | 0 | 0 | 0 | 0 | 18 | 5 | 0 | 0/0 |
| Windows 10 x86 | client | false | 0 | 0 | 0 | 0 | 0 | 0 | 19 | 0 | 0 | 0/0 |
| Windows 10 x64 | client | false | 0 | 0 | 0 | 0 | 0 | 0 | 19 | 0 | 0 | 0/0 |
| Windows 11 x64 | client | false | 0 | 0 | 0 | 0 | 0 | 0 | 19 | 0 | 0 | 0/0 |
| Windows Server 2008 R2 x64 | server | true | 0 | 1 | 0 | 0 | 0 | 0 | 18 | 5 | 0 | 0/0 |
| Windows Server 2012 x64 | server | true | 0 | 1 | 0 | 0 | 0 | 0 | 18 | 5 | 0 | 0/0 |
| Windows Server 2012 R2 x64 | server | true | 0 | 1 | 0 | 0 | 0 | 0 | 18 | 5 | 0 | 0/0 |
| Windows Server 2016 x64 | server | false | 0 | 0 | 0 | 0 | 0 | 0 | 19 | 0 | 0 | 0/0 |
| Windows Server 2019 x64 | server | false | 0 | 0 | 0 | 0 | 0 | 0 | 19 | 0 | 0 | 0/0 |
| Windows Server 2022 x64 | server | false | 0 | 5 | 0 | 0 | 0 | 0 | 14 | 33 | 0 | 0/0 |
| Windows Server 2025 x64 | server | false | 0 | 0 | 0 | 0 | 0 | 0 | 19 | 0 | 0 | 0/0 |

## Explicit legacy cell results

Each value is the curated evidence result. A parenthesized relationship such as `surrogate` or `static-target` is explicit qualification evidence but cannot count as a passing exact-platform VM run.

| Suite | Windows 7 x86 | Windows 7 x64 | Windows 8 Pro x86 | Windows 8 Pro x64 | Windows 8.1 x86 | Windows 8.1 x64 | Windows Server 2008 R2 x64 | Windows Server 2012 x64 | Windows Server 2012 R2 x64 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Legacy Windows and Server build feasibility (`wc03-platform-runtime`) | partial (static-target) | partial (static-target) | partial (static-target) | partial (static-target) | partial (static-target) | partial (static-target) | partial (static-target) | partial (static-target) | partial (static-target) |
| Standard uninstall MVP (`wc27-standard-uninstall`) | missing | missing | missing | missing | missing | missing | missing | missing | missing |
| Forced MSI removal and repair failures (`wc31-forced-msi-removal`) | missing | missing | missing | missing | missing | missing | missing | missing | missing |
| Quick Uninstall and durable batch queue (`wc32-quick-uninstall-batch`) | missing | missing | missing | missing | missing | missing | missing | missing | missing |
| Picker actions and Explorer integration (`wc34-picker-explorer`) | missing | missing | missing | missing | missing | missing | missing | missing | missing |
| Batch Windows app removal (`wc42-batch-windows-apps`) | missing | missing | missing | missing | missing | missing | missing | missing | missing |
| Browser extension removal with profile isolation (`wc44-browser-extension-removal`) | missing | missing | missing | missing | missing | missing | missing | missing | missing |
| Complete, advanced, and custom traced uninstall (`wc53-traced-uninstall`) | missing | missing | missing | missing | missing | missing | missing | missing | missing |
| Reversible Autorun Manager (`wc60-autorun-manager`) | missing | missing | missing | missing | missing | missing | missing | missing | missing |
| Configurable junk-file cleanup (`wc61-junk-cleanup`) | missing | missing | missing | missing | missing | missing | missing | missing | missing |
| Searchable Windows Tools launcher (`wc62-windows-tools`) | missing | missing | missing | missing | missing | missing | missing | missing | missing |
| Per-profile browser history cleaner (`wc63-browser-history-cleaner`) | missing | missing | missing | missing | missing | missing | missing | missing | missing |
| Office and Windows history cleaners (`wc64-office-windows-history-cleaner`) | missing | missing | missing | missing | missing | missing | missing | missing | missing |
| Free-space privacy cleanup (`wc65-free-space-privacy-cleanup`) | missing | missing | missing | missing | missing | missing | missing | missing | missing |
| Permanent file and folder deletion (`wc66-permanent-deletion`) | missing | missing | missing | missing | missing | missing | missing | missing | missing |
| CLI operations and exit codes (`wc71-cli-operations`) | missing | missing | missing | missing | missing | missing | missing | missing | missing |
| Desktop personalization and accessibility (`wc72-desktop-accessibility`) | missing | missing | missing | missing | missing | missing | missing | missing | missing |
| Signed installer and self-removal (`wc73-installer-self-removal`) | missing | missing | missing | missing | missing | missing | missing | missing | missing |
| Signed desktop updates and rollback (`wc74-signed-updates-rollback`) | missing | missing | missing | missing | missing | missing | missing | missing | missing |

## Per-platform metrics

### Windows 7 x86

| Suite | Metric | Kind | Value | Unit | Evidence class | Relationship | Evidence |
| --- | --- | --- | ---: | --- | --- | --- | --- |
| Legacy Windows and Server build feasibility | ordinary-dlls | compatibility | 27 | count | static-analysis | static-target | wc03-windows-7-x86-static-imports |
| Legacy Windows and Server build feasibility | ordinary-imports | compatibility | 453 | count | static-analysis | static-target | wc03-windows-7-x86-static-imports |
| Legacy Windows and Server build feasibility | delay-load-dlls | compatibility | 3 | count | static-analysis | static-target | wc03-windows-7-x86-static-imports |
| Legacy Windows and Server build feasibility | delay-load-imports | compatibility | 7 | count | static-analysis | static-target | wc03-windows-7-x86-static-imports |
| Legacy Windows and Server build feasibility | experimental-zgx-patches | compatibility | 13 | count | static-analysis | static-target | wc03-windows-7-x86-static-imports |
| Legacy Windows and Server build feasibility | experimental-desktop-bytes | compatibility | 77357568 | bytes | static-analysis | static-target | wc03-windows-7-x86-static-imports |
| Legacy Windows and Server build feasibility | experimental-wow64-legacy-render-modes-passed | compatibility | 3 | count | static-analysis | static-target | wc03-windows-7-x86-static-imports |
| Legacy Windows and Server build feasibility | experimental-upstream-wow64-desktop-bytes | compatibility | 64357376 | bytes | static-analysis | static-target | wc03-windows-7-x86-static-imports |
| Legacy Windows and Server build feasibility | experimental-upstream-wow64-ten-thousand-row-frames | scale | 149 | count | static-analysis | static-target | wc03-windows-7-x86-static-imports |
| Legacy Windows and Server build feasibility | experimental-upstream-wow64-ten-thousand-row-fps | performance | 59.6 | fps | static-analysis | static-target | wc03-windows-7-x86-static-imports |
| Legacy Windows and Server build feasibility | experimental-upstream-wow64-max-frame-gap-ms | performance | 33.33 | ms | static-analysis | static-target | wc03-windows-7-x86-static-imports |
| Legacy Windows and Server build feasibility | experimental-upstream-wow64-memory-before-mib | resource | 109.57 | MiB | static-analysis | static-target | wc03-windows-7-x86-static-imports |
| Legacy Windows and Server build feasibility | experimental-upstream-wow64-memory-after-mib | resource | 111.76 | MiB | static-analysis | static-target | wc03-windows-7-x86-static-imports |
| Legacy Windows and Server build feasibility | experimental-upstream-wow64-memory-peak-mib | resource | 116.17 | MiB | static-analysis | static-target | wc03-windows-7-x86-static-imports |

### Windows 7 x64

| Suite | Metric | Kind | Value | Unit | Evidence class | Relationship | Evidence |
| --- | --- | --- | ---: | --- | --- | --- | --- |
| Legacy Windows and Server build feasibility | ordinary-dlls | compatibility | 27 | count | static-analysis | static-target | wc03-windows-7-x64-static-imports |
| Legacy Windows and Server build feasibility | ordinary-imports | compatibility | 455 | count | static-analysis | static-target | wc03-windows-7-x64-static-imports |
| Legacy Windows and Server build feasibility | delay-load-dlls | compatibility | 3 | count | static-analysis | static-target | wc03-windows-7-x64-static-imports |
| Legacy Windows and Server build feasibility | delay-load-imports | compatibility | 7 | count | static-analysis | static-target | wc03-windows-7-x64-static-imports |
| Legacy Windows and Server build feasibility | experimental-zgx-patches | compatibility | 13 | count | static-analysis | static-target | wc03-windows-7-x64-static-imports |
| Legacy Windows and Server build feasibility | experimental-current-host-bitblt-frames | scale | 106 | count | static-analysis | static-target | wc03-windows-7-x64-static-imports |
| Legacy Windows and Server build feasibility | experimental-current-host-bitblt-fps | performance | 42.4 | fps | static-analysis | static-target | wc03-windows-7-x64-static-imports |
| Legacy Windows and Server build feasibility | experimental-current-host-bitblt-max-frame-gap-ms | performance | 666.67 | ms | static-analysis | static-target | wc03-windows-7-x64-static-imports |
| Legacy Windows and Server build feasibility | experimental-current-host-bitblt-memory-before-mib | resource | 76.32 | MiB | static-analysis | static-target | wc03-windows-7-x64-static-imports |
| Legacy Windows and Server build feasibility | experimental-current-host-bitblt-memory-after-mib | resource | 109.05 | MiB | static-analysis | static-target | wc03-windows-7-x64-static-imports |
| Legacy Windows and Server build feasibility | experimental-current-host-bitblt-memory-peak-mib | resource | 129.82 | MiB | static-analysis | static-target | wc03-windows-7-x64-static-imports |
| Legacy Windows and Server build feasibility | experimental-current-host-raster-frames | scale | 107 | count | static-analysis | static-target | wc03-windows-7-x64-static-imports |
| Legacy Windows and Server build feasibility | experimental-current-host-raster-fps | performance | 42.8 | fps | static-analysis | static-target | wc03-windows-7-x64-static-imports |
| Legacy Windows and Server build feasibility | experimental-current-host-raster-max-frame-gap-ms | performance | 633.33 | ms | static-analysis | static-target | wc03-windows-7-x64-static-imports |
| Legacy Windows and Server build feasibility | experimental-current-host-raster-memory-before-mib | resource | 92.43 | MiB | static-analysis | static-target | wc03-windows-7-x64-static-imports |
| Legacy Windows and Server build feasibility | experimental-current-host-raster-memory-after-mib | resource | 123.05 | MiB | static-analysis | static-target | wc03-windows-7-x64-static-imports |
| Legacy Windows and Server build feasibility | experimental-current-host-raster-memory-peak-mib | resource | 144.86 | MiB | static-analysis | static-target | wc03-windows-7-x64-static-imports |
| Legacy Windows and Server build feasibility | experimental-current-host-lifecycle-modes-passed | compatibility | 3 | count | static-analysis | static-target | wc03-windows-7-x64-static-imports |

### Windows 8 Pro x86

| Suite | Metric | Kind | Value | Unit | Evidence class | Relationship | Evidence |
| --- | --- | --- | ---: | --- | --- | --- | --- |
| Legacy Windows and Server build feasibility | ordinary-dlls | compatibility | 27 | count | static-analysis | static-target | wc03-windows-8-x86-static-imports |
| Legacy Windows and Server build feasibility | ordinary-imports | compatibility | 453 | count | static-analysis | static-target | wc03-windows-8-x86-static-imports |
| Legacy Windows and Server build feasibility | delay-load-dlls | compatibility | 3 | count | static-analysis | static-target | wc03-windows-8-x86-static-imports |
| Legacy Windows and Server build feasibility | delay-load-imports | compatibility | 7 | count | static-analysis | static-target | wc03-windows-8-x86-static-imports |
| Legacy Windows and Server build feasibility | experimental-zgx-patches | compatibility | 13 | count | static-analysis | static-target | wc03-windows-8-x86-static-imports |
| Legacy Windows and Server build feasibility | experimental-desktop-bytes | compatibility | 77357568 | bytes | static-analysis | static-target | wc03-windows-8-x86-static-imports |
| Legacy Windows and Server build feasibility | experimental-wow64-legacy-render-modes-passed | compatibility | 3 | count | static-analysis | static-target | wc03-windows-8-x86-static-imports |
| Legacy Windows and Server build feasibility | experimental-upstream-wow64-desktop-bytes | compatibility | 64357376 | bytes | static-analysis | static-target | wc03-windows-8-x86-static-imports |
| Legacy Windows and Server build feasibility | experimental-upstream-wow64-ten-thousand-row-frames | scale | 149 | count | static-analysis | static-target | wc03-windows-8-x86-static-imports |
| Legacy Windows and Server build feasibility | experimental-upstream-wow64-ten-thousand-row-fps | performance | 59.6 | fps | static-analysis | static-target | wc03-windows-8-x86-static-imports |
| Legacy Windows and Server build feasibility | experimental-upstream-wow64-max-frame-gap-ms | performance | 33.33 | ms | static-analysis | static-target | wc03-windows-8-x86-static-imports |
| Legacy Windows and Server build feasibility | experimental-upstream-wow64-memory-before-mib | resource | 109.57 | MiB | static-analysis | static-target | wc03-windows-8-x86-static-imports |
| Legacy Windows and Server build feasibility | experimental-upstream-wow64-memory-after-mib | resource | 111.76 | MiB | static-analysis | static-target | wc03-windows-8-x86-static-imports |
| Legacy Windows and Server build feasibility | experimental-upstream-wow64-memory-peak-mib | resource | 116.17 | MiB | static-analysis | static-target | wc03-windows-8-x86-static-imports |

### Windows 8 Pro x64

| Suite | Metric | Kind | Value | Unit | Evidence class | Relationship | Evidence |
| --- | --- | --- | ---: | --- | --- | --- | --- |
| Legacy Windows and Server build feasibility | ordinary-dlls | compatibility | 27 | count | static-analysis | static-target | wc03-windows-8-x64-static-imports |
| Legacy Windows and Server build feasibility | ordinary-imports | compatibility | 455 | count | static-analysis | static-target | wc03-windows-8-x64-static-imports |
| Legacy Windows and Server build feasibility | delay-load-dlls | compatibility | 3 | count | static-analysis | static-target | wc03-windows-8-x64-static-imports |
| Legacy Windows and Server build feasibility | delay-load-imports | compatibility | 7 | count | static-analysis | static-target | wc03-windows-8-x64-static-imports |
| Legacy Windows and Server build feasibility | experimental-zgx-patches | compatibility | 13 | count | static-analysis | static-target | wc03-windows-8-x64-static-imports |

### Windows 8.1 x86

| Suite | Metric | Kind | Value | Unit | Evidence class | Relationship | Evidence |
| --- | --- | --- | ---: | --- | --- | --- | --- |
| Legacy Windows and Server build feasibility | ordinary-dlls | compatibility | 27 | count | static-analysis | static-target | wc03-windows-8-1-x86-static-imports |
| Legacy Windows and Server build feasibility | ordinary-imports | compatibility | 453 | count | static-analysis | static-target | wc03-windows-8-1-x86-static-imports |
| Legacy Windows and Server build feasibility | delay-load-dlls | compatibility | 3 | count | static-analysis | static-target | wc03-windows-8-1-x86-static-imports |
| Legacy Windows and Server build feasibility | delay-load-imports | compatibility | 7 | count | static-analysis | static-target | wc03-windows-8-1-x86-static-imports |
| Legacy Windows and Server build feasibility | experimental-zgx-patches | compatibility | 13 | count | static-analysis | static-target | wc03-windows-8-1-x86-static-imports |
| Legacy Windows and Server build feasibility | experimental-desktop-bytes | compatibility | 77357568 | bytes | static-analysis | static-target | wc03-windows-8-1-x86-static-imports |
| Legacy Windows and Server build feasibility | experimental-wow64-legacy-render-modes-passed | compatibility | 3 | count | static-analysis | static-target | wc03-windows-8-1-x86-static-imports |
| Legacy Windows and Server build feasibility | experimental-upstream-wow64-desktop-bytes | compatibility | 64357376 | bytes | static-analysis | static-target | wc03-windows-8-1-x86-static-imports |
| Legacy Windows and Server build feasibility | experimental-upstream-wow64-ten-thousand-row-frames | scale | 149 | count | static-analysis | static-target | wc03-windows-8-1-x86-static-imports |
| Legacy Windows and Server build feasibility | experimental-upstream-wow64-ten-thousand-row-fps | performance | 59.6 | fps | static-analysis | static-target | wc03-windows-8-1-x86-static-imports |
| Legacy Windows and Server build feasibility | experimental-upstream-wow64-max-frame-gap-ms | performance | 33.33 | ms | static-analysis | static-target | wc03-windows-8-1-x86-static-imports |
| Legacy Windows and Server build feasibility | experimental-upstream-wow64-memory-before-mib | resource | 109.57 | MiB | static-analysis | static-target | wc03-windows-8-1-x86-static-imports |
| Legacy Windows and Server build feasibility | experimental-upstream-wow64-memory-after-mib | resource | 111.76 | MiB | static-analysis | static-target | wc03-windows-8-1-x86-static-imports |
| Legacy Windows and Server build feasibility | experimental-upstream-wow64-memory-peak-mib | resource | 116.17 | MiB | static-analysis | static-target | wc03-windows-8-1-x86-static-imports |

### Windows 8.1 x64

| Suite | Metric | Kind | Value | Unit | Evidence class | Relationship | Evidence |
| --- | --- | --- | ---: | --- | --- | --- | --- |
| Legacy Windows and Server build feasibility | ordinary-dlls | compatibility | 27 | count | static-analysis | static-target | wc03-windows-8-1-x64-static-imports |
| Legacy Windows and Server build feasibility | ordinary-imports | compatibility | 455 | count | static-analysis | static-target | wc03-windows-8-1-x64-static-imports |
| Legacy Windows and Server build feasibility | delay-load-dlls | compatibility | 3 | count | static-analysis | static-target | wc03-windows-8-1-x64-static-imports |
| Legacy Windows and Server build feasibility | delay-load-imports | compatibility | 7 | count | static-analysis | static-target | wc03-windows-8-1-x64-static-imports |
| Legacy Windows and Server build feasibility | experimental-zgx-patches | compatibility | 13 | count | static-analysis | static-target | wc03-windows-8-1-x64-static-imports |

### Windows Server 2008 R2 x64

| Suite | Metric | Kind | Value | Unit | Evidence class | Relationship | Evidence |
| --- | --- | --- | ---: | --- | --- | --- | --- |
| Legacy Windows and Server build feasibility | ordinary-dlls | compatibility | 27 | count | static-analysis | static-target | wc03-server-2008-r2-static-imports |
| Legacy Windows and Server build feasibility | ordinary-imports | compatibility | 455 | count | static-analysis | static-target | wc03-server-2008-r2-static-imports |
| Legacy Windows and Server build feasibility | delay-load-dlls | compatibility | 3 | count | static-analysis | static-target | wc03-server-2008-r2-static-imports |
| Legacy Windows and Server build feasibility | delay-load-imports | compatibility | 7 | count | static-analysis | static-target | wc03-server-2008-r2-static-imports |
| Legacy Windows and Server build feasibility | experimental-zgx-patches | compatibility | 13 | count | static-analysis | static-target | wc03-server-2008-r2-static-imports |

### Windows Server 2012 x64

| Suite | Metric | Kind | Value | Unit | Evidence class | Relationship | Evidence |
| --- | --- | --- | ---: | --- | --- | --- | --- |
| Legacy Windows and Server build feasibility | ordinary-dlls | compatibility | 27 | count | static-analysis | static-target | wc03-server-2012-static-imports |
| Legacy Windows and Server build feasibility | ordinary-imports | compatibility | 455 | count | static-analysis | static-target | wc03-server-2012-static-imports |
| Legacy Windows and Server build feasibility | delay-load-dlls | compatibility | 3 | count | static-analysis | static-target | wc03-server-2012-static-imports |
| Legacy Windows and Server build feasibility | delay-load-imports | compatibility | 7 | count | static-analysis | static-target | wc03-server-2012-static-imports |
| Legacy Windows and Server build feasibility | experimental-zgx-patches | compatibility | 13 | count | static-analysis | static-target | wc03-server-2012-static-imports |

### Windows Server 2012 R2 x64

| Suite | Metric | Kind | Value | Unit | Evidence class | Relationship | Evidence |
| --- | --- | --- | ---: | --- | --- | --- | --- |
| Legacy Windows and Server build feasibility | ordinary-dlls | compatibility | 27 | count | static-analysis | static-target | wc03-server-2012-r2-static-imports |
| Legacy Windows and Server build feasibility | ordinary-imports | compatibility | 455 | count | static-analysis | static-target | wc03-server-2012-r2-static-imports |
| Legacy Windows and Server build feasibility | delay-load-dlls | compatibility | 3 | count | static-analysis | static-target | wc03-server-2012-r2-static-imports |
| Legacy Windows and Server build feasibility | delay-load-imports | compatibility | 7 | count | static-analysis | static-target | wc03-server-2012-r2-static-imports |
| Legacy Windows and Server build feasibility | experimental-zgx-patches | compatibility | 13 | count | static-analysis | static-target | wc03-server-2012-r2-static-imports |

### Windows Server 2022 x64

| Suite | Metric | Kind | Value | Unit | Evidence class | Relationship | Evidence |
| --- | --- | --- | ---: | --- | --- | --- | --- |
| Legacy Windows and Server build feasibility | experimental-upstream-desktop-bytes | compatibility | 67963904 | bytes | persistent-validation-host | exact | wc03-server-2022-upstream-zgx-experiment |
| Legacy Windows and Server build feasibility | experimental-upstream-checked-tree-transitions | scale | 9 | count | persistent-validation-host | exact | wc03-server-2022-upstream-zgx-experiment |
| Legacy Windows and Server build feasibility | experimental-upstream-ten-thousand-row-frames | scale | 151 | count | persistent-validation-host | exact | wc03-server-2022-upstream-zgx-experiment |
| Legacy Windows and Server build feasibility | experimental-upstream-ten-thousand-row-fps | performance | 60 | fps | persistent-validation-host | exact | wc03-server-2022-upstream-zgx-experiment |
| Legacy Windows and Server build feasibility | experimental-upstream-max-frame-gap-ms | performance | 16.67 | ms | persistent-validation-host | exact | wc03-server-2022-upstream-zgx-experiment |
| Legacy Windows and Server build feasibility | experimental-upstream-memory-before-mib | resource | 124.56 | MiB | persistent-validation-host | exact | wc03-server-2022-upstream-zgx-experiment |
| Legacy Windows and Server build feasibility | experimental-upstream-memory-after-mib | resource | 127.57 | MiB | persistent-validation-host | exact | wc03-server-2022-upstream-zgx-experiment |
| Legacy Windows and Server build feasibility | experimental-upstream-memory-peak-mib | resource | 140.97 | MiB | persistent-validation-host | exact | wc03-server-2022-upstream-zgx-experiment |
| Picker actions and Explorer integration | scan-cancellation-surface-files | scale | 26656 | count | persistent-validation-host | exact | wc34-server-2022-picker-actions |
| Picker actions and Explorer integration | forced-removal-completed-targets | scale | 317 | count | persistent-validation-host | exact | wc34-server-2022-picker-actions |
| Picker actions and Explorer integration | execution-cancelled-completed-items | scale | 70 | count | persistent-validation-host | exact | wc34-server-2022-picker-actions |
| Picker actions and Explorer integration | execution-cancelled-pending-items | scale | 2452 | count | persistent-validation-host | exact | wc34-server-2022-picker-actions |
| Picker actions and Explorer integration | execution-surface-items | scale | 2522 | count | persistent-validation-host | exact | wc34-server-2022-picker-actions |
| Searchable Windows Tools launcher | tool-count | scale | 22 | count | persistent-validation-host | exact | wc62-server-2022-tools-availability |
| Searchable Windows Tools launcher | available-tools | scale | 18 | count | persistent-validation-host | exact | wc62-server-2022-tools-availability |
| Searchable Windows Tools launcher | unavailable-tools | scale | 4 | count | persistent-validation-host | exact | wc62-server-2022-tools-availability |
| Searchable Windows Tools launcher | elevation-expected-tools | scale | 9 | count | persistent-validation-host | exact | wc62-server-2022-tools-availability |
| Searchable Windows Tools launcher | state-changing-tools | scale | 6 | count | persistent-validation-host | exact | wc62-server-2022-tools-availability |
| Searchable Windows Tools launcher | launch-probes-attempted | scale | 0 | count | persistent-validation-host | exact | wc62-server-2022-tools-availability |
| Searchable Windows Tools launcher | repair-completions | scale | 0 | count | persistent-validation-host | exact | wc62-server-2022-tools-availability |
| Free-space privacy cleanup | margin-initial-free-bytes | scale | 251891712 | bytes | persistent-validation-host | exact | wc65-server-2022-disposable-volume-recovery |
| Free-space privacy cleanup | margin-bytes-written | scale | 235106304 | bytes | persistent-validation-host | exact | wc65-server-2022-disposable-volume-recovery |
| Free-space privacy cleanup | hardkill-orphan-fill-bytes | scale | 461373440 | bytes | persistent-validation-host | exact | wc65-server-2022-disposable-volume-recovery |
| Free-space privacy cleanup | hardkill-recovered-stale-bytes | scale | 461373440 | bytes | persistent-validation-host | exact | wc65-server-2022-disposable-volume-recovery |
| Free-space privacy cleanup | shadow-copy-test-bytes-written | scale | 67108864 | bytes | persistent-validation-host | exact | wc65-server-2022-disposable-volume-recovery |
| Desktop personalization and accessibility | ten-thousand-row-frames | scale | 151 | count | persistent-validation-host | exact | wc72-server-2022-rendering-accessibility |
| Desktop personalization and accessibility | ten-thousand-row-fps | performance | 60 | fps | persistent-validation-host | exact | wc72-server-2022-rendering-accessibility |
| Desktop personalization and accessibility | max-frame-gap-ms | performance | 16.67 | ms | persistent-validation-host | exact | wc72-server-2022-rendering-accessibility |
| Desktop personalization and accessibility | memory-before-bytes | resource | 138846208 | bytes | persistent-validation-host | exact | wc72-server-2022-rendering-accessibility |
| Desktop personalization and accessibility | memory-after-bytes | resource | 139288576 | bytes | persistent-validation-host | exact | wc72-server-2022-rendering-accessibility |
| Desktop personalization and accessibility | memory-peak-bytes | resource | 154464256 | bytes | persistent-validation-host | exact | wc72-server-2022-rendering-accessibility |
| Desktop personalization and accessibility | virtual-size-of-set | scale | 10001 | count | persistent-validation-host | exact | wc72-server-2022-rendering-accessibility |
| Desktop personalization and accessibility | checked-tree-transitions | scale | 9 | count | persistent-validation-host | exact | wc72-server-2022-rendering-accessibility |


## Detailed cell results and qualification gaps

The gap list is deliberately repetitive: it is the machine-generated checklist a VM run must close before a cell can be marked `pass`.

| Platform | Suite | Result | Evidence | Gaps |
| --- | --- | --- | --- | --- |
| Windows 7 x86 | Legacy Windows and Server build feasibility | partial (static-target) | wc03-windows-7-x86-static-imports | cell result is `partial`; acceptance requires `pass`; evidence class is `static-analysis`, not a reset resettable VM; platform relationship is `static-target`, not an exact target-platform run; environment is not proven as a snapshot-restored resettable VM using synthetic data only; scenario `standard-user` is `not-run`; scenario `multiple-profiles` is `not-run`; scenario `low-disk` is `not-run`; scenario `offline` is `not-run`; scenario `reboot` is `not-run`; scenario `cancellation` is `not-run`; scenario `failure-injection` is `not-run` |
| Windows 7 x86 | Standard uninstall MVP | missing | missing | no evidence record published |
| Windows 7 x86 | Forced MSI removal and repair failures | missing | missing | no evidence record published |
| Windows 7 x86 | Quick Uninstall and durable batch queue | missing | missing | no evidence record published |
| Windows 7 x86 | Picker actions and Explorer integration | missing | missing | no evidence record published |
| Windows 7 x86 | Batch Windows app removal | missing | missing | no evidence record published |
| Windows 7 x86 | Browser extension removal with profile isolation | missing | missing | no evidence record published |
| Windows 7 x86 | Complete, advanced, and custom traced uninstall | missing | missing | no evidence record published |
| Windows 7 x86 | Reversible Autorun Manager | missing | missing | no evidence record published |
| Windows 7 x86 | Configurable junk-file cleanup | missing | missing | no evidence record published |
| Windows 7 x86 | Searchable Windows Tools launcher | missing | missing | no evidence record published |
| Windows 7 x86 | Per-profile browser history cleaner | missing | missing | no evidence record published |
| Windows 7 x86 | Office and Windows history cleaners | missing | missing | no evidence record published |
| Windows 7 x86 | Free-space privacy cleanup | missing | missing | no evidence record published |
| Windows 7 x86 | Permanent file and folder deletion | missing | missing | no evidence record published |
| Windows 7 x86 | CLI operations and exit codes | missing | missing | no evidence record published |
| Windows 7 x86 | Desktop personalization and accessibility | missing | missing | no evidence record published |
| Windows 7 x86 | Signed installer and self-removal | missing | missing | no evidence record published |
| Windows 7 x86 | Signed desktop updates and rollback | missing | missing | no evidence record published |
| Windows 7 x64 | Legacy Windows and Server build feasibility | partial (static-target) | wc03-windows-7-x64-static-imports | cell result is `partial`; acceptance requires `pass`; evidence class is `static-analysis`, not a reset resettable VM; platform relationship is `static-target`, not an exact target-platform run; environment is not proven as a snapshot-restored resettable VM using synthetic data only; scenario `standard-user` is `not-run`; scenario `multiple-profiles` is `not-run`; scenario `low-disk` is `not-run`; scenario `offline` is `not-run`; scenario `reboot` is `not-run`; scenario `cancellation` is `not-run`; scenario `failure-injection` is `not-run` |
| Windows 7 x64 | Standard uninstall MVP | missing | missing | no evidence record published |
| Windows 7 x64 | Forced MSI removal and repair failures | missing | missing | no evidence record published |
| Windows 7 x64 | Quick Uninstall and durable batch queue | missing | missing | no evidence record published |
| Windows 7 x64 | Picker actions and Explorer integration | missing | missing | no evidence record published |
| Windows 7 x64 | Batch Windows app removal | missing | missing | no evidence record published |
| Windows 7 x64 | Browser extension removal with profile isolation | missing | missing | no evidence record published |
| Windows 7 x64 | Complete, advanced, and custom traced uninstall | missing | missing | no evidence record published |
| Windows 7 x64 | Reversible Autorun Manager | missing | missing | no evidence record published |
| Windows 7 x64 | Configurable junk-file cleanup | missing | missing | no evidence record published |
| Windows 7 x64 | Searchable Windows Tools launcher | missing | missing | no evidence record published |
| Windows 7 x64 | Per-profile browser history cleaner | missing | missing | no evidence record published |
| Windows 7 x64 | Office and Windows history cleaners | missing | missing | no evidence record published |
| Windows 7 x64 | Free-space privacy cleanup | missing | missing | no evidence record published |
| Windows 7 x64 | Permanent file and folder deletion | missing | missing | no evidence record published |
| Windows 7 x64 | CLI operations and exit codes | missing | missing | no evidence record published |
| Windows 7 x64 | Desktop personalization and accessibility | missing | missing | no evidence record published |
| Windows 7 x64 | Signed installer and self-removal | missing | missing | no evidence record published |
| Windows 7 x64 | Signed desktop updates and rollback | missing | missing | no evidence record published |
| Windows 8 Pro x86 | Legacy Windows and Server build feasibility | partial (static-target) | wc03-windows-8-x86-static-imports | cell result is `partial`; acceptance requires `pass`; evidence class is `static-analysis`, not a reset resettable VM; platform relationship is `static-target`, not an exact target-platform run; environment is not proven as a snapshot-restored resettable VM using synthetic data only; scenario `standard-user` is `not-run`; scenario `multiple-profiles` is `not-run`; scenario `low-disk` is `not-run`; scenario `offline` is `not-run`; scenario `reboot` is `not-run`; scenario `cancellation` is `not-run`; scenario `failure-injection` is `not-run` |
| Windows 8 Pro x86 | Standard uninstall MVP | missing | missing | no evidence record published |
| Windows 8 Pro x86 | Forced MSI removal and repair failures | missing | missing | no evidence record published |
| Windows 8 Pro x86 | Quick Uninstall and durable batch queue | missing | missing | no evidence record published |
| Windows 8 Pro x86 | Picker actions and Explorer integration | missing | missing | no evidence record published |
| Windows 8 Pro x86 | Batch Windows app removal | missing | missing | no evidence record published |
| Windows 8 Pro x86 | Browser extension removal with profile isolation | missing | missing | no evidence record published |
| Windows 8 Pro x86 | Complete, advanced, and custom traced uninstall | missing | missing | no evidence record published |
| Windows 8 Pro x86 | Reversible Autorun Manager | missing | missing | no evidence record published |
| Windows 8 Pro x86 | Configurable junk-file cleanup | missing | missing | no evidence record published |
| Windows 8 Pro x86 | Searchable Windows Tools launcher | missing | missing | no evidence record published |
| Windows 8 Pro x86 | Per-profile browser history cleaner | missing | missing | no evidence record published |
| Windows 8 Pro x86 | Office and Windows history cleaners | missing | missing | no evidence record published |
| Windows 8 Pro x86 | Free-space privacy cleanup | missing | missing | no evidence record published |
| Windows 8 Pro x86 | Permanent file and folder deletion | missing | missing | no evidence record published |
| Windows 8 Pro x86 | CLI operations and exit codes | missing | missing | no evidence record published |
| Windows 8 Pro x86 | Desktop personalization and accessibility | missing | missing | no evidence record published |
| Windows 8 Pro x86 | Signed installer and self-removal | missing | missing | no evidence record published |
| Windows 8 Pro x86 | Signed desktop updates and rollback | missing | missing | no evidence record published |
| Windows 8 Pro x64 | Legacy Windows and Server build feasibility | partial (static-target) | wc03-windows-8-x64-static-imports | cell result is `partial`; acceptance requires `pass`; evidence class is `static-analysis`, not a reset resettable VM; platform relationship is `static-target`, not an exact target-platform run; environment is not proven as a snapshot-restored resettable VM using synthetic data only; scenario `standard-user` is `not-run`; scenario `multiple-profiles` is `not-run`; scenario `low-disk` is `not-run`; scenario `offline` is `not-run`; scenario `reboot` is `not-run`; scenario `cancellation` is `not-run`; scenario `failure-injection` is `not-run`; no performance, resource, or scale metrics published |
| Windows 8 Pro x64 | Standard uninstall MVP | missing | missing | no evidence record published |
| Windows 8 Pro x64 | Forced MSI removal and repair failures | missing | missing | no evidence record published |
| Windows 8 Pro x64 | Quick Uninstall and durable batch queue | missing | missing | no evidence record published |
| Windows 8 Pro x64 | Picker actions and Explorer integration | missing | missing | no evidence record published |
| Windows 8 Pro x64 | Batch Windows app removal | missing | missing | no evidence record published |
| Windows 8 Pro x64 | Browser extension removal with profile isolation | missing | missing | no evidence record published |
| Windows 8 Pro x64 | Complete, advanced, and custom traced uninstall | missing | missing | no evidence record published |
| Windows 8 Pro x64 | Reversible Autorun Manager | missing | missing | no evidence record published |
| Windows 8 Pro x64 | Configurable junk-file cleanup | missing | missing | no evidence record published |
| Windows 8 Pro x64 | Searchable Windows Tools launcher | missing | missing | no evidence record published |
| Windows 8 Pro x64 | Per-profile browser history cleaner | missing | missing | no evidence record published |
| Windows 8 Pro x64 | Office and Windows history cleaners | missing | missing | no evidence record published |
| Windows 8 Pro x64 | Free-space privacy cleanup | missing | missing | no evidence record published |
| Windows 8 Pro x64 | Permanent file and folder deletion | missing | missing | no evidence record published |
| Windows 8 Pro x64 | CLI operations and exit codes | missing | missing | no evidence record published |
| Windows 8 Pro x64 | Desktop personalization and accessibility | missing | missing | no evidence record published |
| Windows 8 Pro x64 | Signed installer and self-removal | missing | missing | no evidence record published |
| Windows 8 Pro x64 | Signed desktop updates and rollback | missing | missing | no evidence record published |
| Windows 8.1 x86 | Legacy Windows and Server build feasibility | partial (static-target) | wc03-windows-8-1-x86-static-imports | cell result is `partial`; acceptance requires `pass`; evidence class is `static-analysis`, not a reset resettable VM; platform relationship is `static-target`, not an exact target-platform run; environment is not proven as a snapshot-restored resettable VM using synthetic data only; scenario `standard-user` is `not-run`; scenario `multiple-profiles` is `not-run`; scenario `low-disk` is `not-run`; scenario `offline` is `not-run`; scenario `reboot` is `not-run`; scenario `cancellation` is `not-run`; scenario `failure-injection` is `not-run` |
| Windows 8.1 x86 | Standard uninstall MVP | missing | missing | no evidence record published |
| Windows 8.1 x86 | Forced MSI removal and repair failures | missing | missing | no evidence record published |
| Windows 8.1 x86 | Quick Uninstall and durable batch queue | missing | missing | no evidence record published |
| Windows 8.1 x86 | Picker actions and Explorer integration | missing | missing | no evidence record published |
| Windows 8.1 x86 | Batch Windows app removal | missing | missing | no evidence record published |
| Windows 8.1 x86 | Browser extension removal with profile isolation | missing | missing | no evidence record published |
| Windows 8.1 x86 | Complete, advanced, and custom traced uninstall | missing | missing | no evidence record published |
| Windows 8.1 x86 | Reversible Autorun Manager | missing | missing | no evidence record published |
| Windows 8.1 x86 | Configurable junk-file cleanup | missing | missing | no evidence record published |
| Windows 8.1 x86 | Searchable Windows Tools launcher | missing | missing | no evidence record published |
| Windows 8.1 x86 | Per-profile browser history cleaner | missing | missing | no evidence record published |
| Windows 8.1 x86 | Office and Windows history cleaners | missing | missing | no evidence record published |
| Windows 8.1 x86 | Free-space privacy cleanup | missing | missing | no evidence record published |
| Windows 8.1 x86 | Permanent file and folder deletion | missing | missing | no evidence record published |
| Windows 8.1 x86 | CLI operations and exit codes | missing | missing | no evidence record published |
| Windows 8.1 x86 | Desktop personalization and accessibility | missing | missing | no evidence record published |
| Windows 8.1 x86 | Signed installer and self-removal | missing | missing | no evidence record published |
| Windows 8.1 x86 | Signed desktop updates and rollback | missing | missing | no evidence record published |
| Windows 8.1 x64 | Legacy Windows and Server build feasibility | partial (static-target) | wc03-windows-8-1-x64-static-imports | cell result is `partial`; acceptance requires `pass`; evidence class is `static-analysis`, not a reset resettable VM; platform relationship is `static-target`, not an exact target-platform run; environment is not proven as a snapshot-restored resettable VM using synthetic data only; scenario `standard-user` is `not-run`; scenario `multiple-profiles` is `not-run`; scenario `low-disk` is `not-run`; scenario `offline` is `not-run`; scenario `reboot` is `not-run`; scenario `cancellation` is `not-run`; scenario `failure-injection` is `not-run`; no performance, resource, or scale metrics published |
| Windows 8.1 x64 | Standard uninstall MVP | missing | missing | no evidence record published |
| Windows 8.1 x64 | Forced MSI removal and repair failures | missing | missing | no evidence record published |
| Windows 8.1 x64 | Quick Uninstall and durable batch queue | missing | missing | no evidence record published |
| Windows 8.1 x64 | Picker actions and Explorer integration | missing | missing | no evidence record published |
| Windows 8.1 x64 | Batch Windows app removal | missing | missing | no evidence record published |
| Windows 8.1 x64 | Browser extension removal with profile isolation | missing | missing | no evidence record published |
| Windows 8.1 x64 | Complete, advanced, and custom traced uninstall | missing | missing | no evidence record published |
| Windows 8.1 x64 | Reversible Autorun Manager | missing | missing | no evidence record published |
| Windows 8.1 x64 | Configurable junk-file cleanup | missing | missing | no evidence record published |
| Windows 8.1 x64 | Searchable Windows Tools launcher | missing | missing | no evidence record published |
| Windows 8.1 x64 | Per-profile browser history cleaner | missing | missing | no evidence record published |
| Windows 8.1 x64 | Office and Windows history cleaners | missing | missing | no evidence record published |
| Windows 8.1 x64 | Free-space privacy cleanup | missing | missing | no evidence record published |
| Windows 8.1 x64 | Permanent file and folder deletion | missing | missing | no evidence record published |
| Windows 8.1 x64 | CLI operations and exit codes | missing | missing | no evidence record published |
| Windows 8.1 x64 | Desktop personalization and accessibility | missing | missing | no evidence record published |
| Windows 8.1 x64 | Signed installer and self-removal | missing | missing | no evidence record published |
| Windows 8.1 x64 | Signed desktop updates and rollback | missing | missing | no evidence record published |
| Windows 10 x86 | Legacy Windows and Server build feasibility | missing | missing | no evidence record published |
| Windows 10 x86 | Standard uninstall MVP | missing | missing | no evidence record published |
| Windows 10 x86 | Forced MSI removal and repair failures | missing | missing | no evidence record published |
| Windows 10 x86 | Quick Uninstall and durable batch queue | missing | missing | no evidence record published |
| Windows 10 x86 | Picker actions and Explorer integration | missing | missing | no evidence record published |
| Windows 10 x86 | Batch Windows app removal | missing | missing | no evidence record published |
| Windows 10 x86 | Browser extension removal with profile isolation | missing | missing | no evidence record published |
| Windows 10 x86 | Complete, advanced, and custom traced uninstall | missing | missing | no evidence record published |
| Windows 10 x86 | Reversible Autorun Manager | missing | missing | no evidence record published |
| Windows 10 x86 | Configurable junk-file cleanup | missing | missing | no evidence record published |
| Windows 10 x86 | Searchable Windows Tools launcher | missing | missing | no evidence record published |
| Windows 10 x86 | Per-profile browser history cleaner | missing | missing | no evidence record published |
| Windows 10 x86 | Office and Windows history cleaners | missing | missing | no evidence record published |
| Windows 10 x86 | Free-space privacy cleanup | missing | missing | no evidence record published |
| Windows 10 x86 | Permanent file and folder deletion | missing | missing | no evidence record published |
| Windows 10 x86 | CLI operations and exit codes | missing | missing | no evidence record published |
| Windows 10 x86 | Desktop personalization and accessibility | missing | missing | no evidence record published |
| Windows 10 x86 | Signed installer and self-removal | missing | missing | no evidence record published |
| Windows 10 x86 | Signed desktop updates and rollback | missing | missing | no evidence record published |
| Windows 10 x64 | Legacy Windows and Server build feasibility | missing | missing | no evidence record published |
| Windows 10 x64 | Standard uninstall MVP | missing | missing | no evidence record published |
| Windows 10 x64 | Forced MSI removal and repair failures | missing | missing | no evidence record published |
| Windows 10 x64 | Quick Uninstall and durable batch queue | missing | missing | no evidence record published |
| Windows 10 x64 | Picker actions and Explorer integration | missing | missing | no evidence record published |
| Windows 10 x64 | Batch Windows app removal | missing | missing | no evidence record published |
| Windows 10 x64 | Browser extension removal with profile isolation | missing | missing | no evidence record published |
| Windows 10 x64 | Complete, advanced, and custom traced uninstall | missing | missing | no evidence record published |
| Windows 10 x64 | Reversible Autorun Manager | missing | missing | no evidence record published |
| Windows 10 x64 | Configurable junk-file cleanup | missing | missing | no evidence record published |
| Windows 10 x64 | Searchable Windows Tools launcher | missing | missing | no evidence record published |
| Windows 10 x64 | Per-profile browser history cleaner | missing | missing | no evidence record published |
| Windows 10 x64 | Office and Windows history cleaners | missing | missing | no evidence record published |
| Windows 10 x64 | Free-space privacy cleanup | missing | missing | no evidence record published |
| Windows 10 x64 | Permanent file and folder deletion | missing | missing | no evidence record published |
| Windows 10 x64 | CLI operations and exit codes | missing | missing | no evidence record published |
| Windows 10 x64 | Desktop personalization and accessibility | missing | missing | no evidence record published |
| Windows 10 x64 | Signed installer and self-removal | missing | missing | no evidence record published |
| Windows 10 x64 | Signed desktop updates and rollback | missing | missing | no evidence record published |
| Windows 11 x64 | Legacy Windows and Server build feasibility | missing | missing | no evidence record published |
| Windows 11 x64 | Standard uninstall MVP | missing | missing | no evidence record published |
| Windows 11 x64 | Forced MSI removal and repair failures | missing | missing | no evidence record published |
| Windows 11 x64 | Quick Uninstall and durable batch queue | missing | missing | no evidence record published |
| Windows 11 x64 | Picker actions and Explorer integration | missing | missing | no evidence record published |
| Windows 11 x64 | Batch Windows app removal | missing | missing | no evidence record published |
| Windows 11 x64 | Browser extension removal with profile isolation | missing | missing | no evidence record published |
| Windows 11 x64 | Complete, advanced, and custom traced uninstall | missing | missing | no evidence record published |
| Windows 11 x64 | Reversible Autorun Manager | missing | missing | no evidence record published |
| Windows 11 x64 | Configurable junk-file cleanup | missing | missing | no evidence record published |
| Windows 11 x64 | Searchable Windows Tools launcher | missing | missing | no evidence record published |
| Windows 11 x64 | Per-profile browser history cleaner | missing | missing | no evidence record published |
| Windows 11 x64 | Office and Windows history cleaners | missing | missing | no evidence record published |
| Windows 11 x64 | Free-space privacy cleanup | missing | missing | no evidence record published |
| Windows 11 x64 | Permanent file and folder deletion | missing | missing | no evidence record published |
| Windows 11 x64 | CLI operations and exit codes | missing | missing | no evidence record published |
| Windows 11 x64 | Desktop personalization and accessibility | missing | missing | no evidence record published |
| Windows 11 x64 | Signed installer and self-removal | missing | missing | no evidence record published |
| Windows 11 x64 | Signed desktop updates and rollback | missing | missing | no evidence record published |
| Windows Server 2008 R2 x64 | Legacy Windows and Server build feasibility | partial (static-target) | wc03-server-2008-r2-static-imports | cell result is `partial`; acceptance requires `pass`; evidence class is `static-analysis`, not a reset resettable VM; platform relationship is `static-target`, not an exact target-platform run; environment is not proven as a snapshot-restored resettable VM using synthetic data only; scenario `standard-user` is `not-run`; scenario `multiple-profiles` is `not-run`; scenario `low-disk` is `not-run`; scenario `offline` is `not-run`; scenario `reboot` is `not-run`; scenario `cancellation` is `not-run`; scenario `failure-injection` is `not-run`; no performance, resource, or scale metrics published |
| Windows Server 2008 R2 x64 | Standard uninstall MVP | missing | missing | no evidence record published |
| Windows Server 2008 R2 x64 | Forced MSI removal and repair failures | missing | missing | no evidence record published |
| Windows Server 2008 R2 x64 | Quick Uninstall and durable batch queue | missing | missing | no evidence record published |
| Windows Server 2008 R2 x64 | Picker actions and Explorer integration | missing | missing | no evidence record published |
| Windows Server 2008 R2 x64 | Batch Windows app removal | missing | missing | no evidence record published |
| Windows Server 2008 R2 x64 | Browser extension removal with profile isolation | missing | missing | no evidence record published |
| Windows Server 2008 R2 x64 | Complete, advanced, and custom traced uninstall | missing | missing | no evidence record published |
| Windows Server 2008 R2 x64 | Reversible Autorun Manager | missing | missing | no evidence record published |
| Windows Server 2008 R2 x64 | Configurable junk-file cleanup | missing | missing | no evidence record published |
| Windows Server 2008 R2 x64 | Searchable Windows Tools launcher | missing | missing | no evidence record published |
| Windows Server 2008 R2 x64 | Per-profile browser history cleaner | missing | missing | no evidence record published |
| Windows Server 2008 R2 x64 | Office and Windows history cleaners | missing | missing | no evidence record published |
| Windows Server 2008 R2 x64 | Free-space privacy cleanup | missing | missing | no evidence record published |
| Windows Server 2008 R2 x64 | Permanent file and folder deletion | missing | missing | no evidence record published |
| Windows Server 2008 R2 x64 | CLI operations and exit codes | missing | missing | no evidence record published |
| Windows Server 2008 R2 x64 | Desktop personalization and accessibility | missing | missing | no evidence record published |
| Windows Server 2008 R2 x64 | Signed installer and self-removal | missing | missing | no evidence record published |
| Windows Server 2008 R2 x64 | Signed desktop updates and rollback | missing | missing | no evidence record published |
| Windows Server 2012 x64 | Legacy Windows and Server build feasibility | partial (static-target) | wc03-server-2012-static-imports | cell result is `partial`; acceptance requires `pass`; evidence class is `static-analysis`, not a reset resettable VM; platform relationship is `static-target`, not an exact target-platform run; environment is not proven as a snapshot-restored resettable VM using synthetic data only; scenario `standard-user` is `not-run`; scenario `multiple-profiles` is `not-run`; scenario `low-disk` is `not-run`; scenario `offline` is `not-run`; scenario `reboot` is `not-run`; scenario `cancellation` is `not-run`; scenario `failure-injection` is `not-run`; no performance, resource, or scale metrics published |
| Windows Server 2012 x64 | Standard uninstall MVP | missing | missing | no evidence record published |
| Windows Server 2012 x64 | Forced MSI removal and repair failures | missing | missing | no evidence record published |
| Windows Server 2012 x64 | Quick Uninstall and durable batch queue | missing | missing | no evidence record published |
| Windows Server 2012 x64 | Picker actions and Explorer integration | missing | missing | no evidence record published |
| Windows Server 2012 x64 | Batch Windows app removal | missing | missing | no evidence record published |
| Windows Server 2012 x64 | Browser extension removal with profile isolation | missing | missing | no evidence record published |
| Windows Server 2012 x64 | Complete, advanced, and custom traced uninstall | missing | missing | no evidence record published |
| Windows Server 2012 x64 | Reversible Autorun Manager | missing | missing | no evidence record published |
| Windows Server 2012 x64 | Configurable junk-file cleanup | missing | missing | no evidence record published |
| Windows Server 2012 x64 | Searchable Windows Tools launcher | missing | missing | no evidence record published |
| Windows Server 2012 x64 | Per-profile browser history cleaner | missing | missing | no evidence record published |
| Windows Server 2012 x64 | Office and Windows history cleaners | missing | missing | no evidence record published |
| Windows Server 2012 x64 | Free-space privacy cleanup | missing | missing | no evidence record published |
| Windows Server 2012 x64 | Permanent file and folder deletion | missing | missing | no evidence record published |
| Windows Server 2012 x64 | CLI operations and exit codes | missing | missing | no evidence record published |
| Windows Server 2012 x64 | Desktop personalization and accessibility | missing | missing | no evidence record published |
| Windows Server 2012 x64 | Signed installer and self-removal | missing | missing | no evidence record published |
| Windows Server 2012 x64 | Signed desktop updates and rollback | missing | missing | no evidence record published |
| Windows Server 2012 R2 x64 | Legacy Windows and Server build feasibility | partial (static-target) | wc03-server-2012-r2-static-imports | cell result is `partial`; acceptance requires `pass`; evidence class is `static-analysis`, not a reset resettable VM; platform relationship is `static-target`, not an exact target-platform run; environment is not proven as a snapshot-restored resettable VM using synthetic data only; scenario `standard-user` is `not-run`; scenario `multiple-profiles` is `not-run`; scenario `low-disk` is `not-run`; scenario `offline` is `not-run`; scenario `reboot` is `not-run`; scenario `cancellation` is `not-run`; scenario `failure-injection` is `not-run`; no performance, resource, or scale metrics published |
| Windows Server 2012 R2 x64 | Standard uninstall MVP | missing | missing | no evidence record published |
| Windows Server 2012 R2 x64 | Forced MSI removal and repair failures | missing | missing | no evidence record published |
| Windows Server 2012 R2 x64 | Quick Uninstall and durable batch queue | missing | missing | no evidence record published |
| Windows Server 2012 R2 x64 | Picker actions and Explorer integration | missing | missing | no evidence record published |
| Windows Server 2012 R2 x64 | Batch Windows app removal | missing | missing | no evidence record published |
| Windows Server 2012 R2 x64 | Browser extension removal with profile isolation | missing | missing | no evidence record published |
| Windows Server 2012 R2 x64 | Complete, advanced, and custom traced uninstall | missing | missing | no evidence record published |
| Windows Server 2012 R2 x64 | Reversible Autorun Manager | missing | missing | no evidence record published |
| Windows Server 2012 R2 x64 | Configurable junk-file cleanup | missing | missing | no evidence record published |
| Windows Server 2012 R2 x64 | Searchable Windows Tools launcher | missing | missing | no evidence record published |
| Windows Server 2012 R2 x64 | Per-profile browser history cleaner | missing | missing | no evidence record published |
| Windows Server 2012 R2 x64 | Office and Windows history cleaners | missing | missing | no evidence record published |
| Windows Server 2012 R2 x64 | Free-space privacy cleanup | missing | missing | no evidence record published |
| Windows Server 2012 R2 x64 | Permanent file and folder deletion | missing | missing | no evidence record published |
| Windows Server 2012 R2 x64 | CLI operations and exit codes | missing | missing | no evidence record published |
| Windows Server 2012 R2 x64 | Desktop personalization and accessibility | missing | missing | no evidence record published |
| Windows Server 2012 R2 x64 | Signed installer and self-removal | missing | missing | no evidence record published |
| Windows Server 2012 R2 x64 | Signed desktop updates and rollback | missing | missing | no evidence record published |
| Windows Server 2016 x64 | Legacy Windows and Server build feasibility | missing | missing | no evidence record published |
| Windows Server 2016 x64 | Standard uninstall MVP | missing | missing | no evidence record published |
| Windows Server 2016 x64 | Forced MSI removal and repair failures | missing | missing | no evidence record published |
| Windows Server 2016 x64 | Quick Uninstall and durable batch queue | missing | missing | no evidence record published |
| Windows Server 2016 x64 | Picker actions and Explorer integration | missing | missing | no evidence record published |
| Windows Server 2016 x64 | Batch Windows app removal | missing | missing | no evidence record published |
| Windows Server 2016 x64 | Browser extension removal with profile isolation | missing | missing | no evidence record published |
| Windows Server 2016 x64 | Complete, advanced, and custom traced uninstall | missing | missing | no evidence record published |
| Windows Server 2016 x64 | Reversible Autorun Manager | missing | missing | no evidence record published |
| Windows Server 2016 x64 | Configurable junk-file cleanup | missing | missing | no evidence record published |
| Windows Server 2016 x64 | Searchable Windows Tools launcher | missing | missing | no evidence record published |
| Windows Server 2016 x64 | Per-profile browser history cleaner | missing | missing | no evidence record published |
| Windows Server 2016 x64 | Office and Windows history cleaners | missing | missing | no evidence record published |
| Windows Server 2016 x64 | Free-space privacy cleanup | missing | missing | no evidence record published |
| Windows Server 2016 x64 | Permanent file and folder deletion | missing | missing | no evidence record published |
| Windows Server 2016 x64 | CLI operations and exit codes | missing | missing | no evidence record published |
| Windows Server 2016 x64 | Desktop personalization and accessibility | missing | missing | no evidence record published |
| Windows Server 2016 x64 | Signed installer and self-removal | missing | missing | no evidence record published |
| Windows Server 2016 x64 | Signed desktop updates and rollback | missing | missing | no evidence record published |
| Windows Server 2019 x64 | Legacy Windows and Server build feasibility | missing | missing | no evidence record published |
| Windows Server 2019 x64 | Standard uninstall MVP | missing | missing | no evidence record published |
| Windows Server 2019 x64 | Forced MSI removal and repair failures | missing | missing | no evidence record published |
| Windows Server 2019 x64 | Quick Uninstall and durable batch queue | missing | missing | no evidence record published |
| Windows Server 2019 x64 | Picker actions and Explorer integration | missing | missing | no evidence record published |
| Windows Server 2019 x64 | Batch Windows app removal | missing | missing | no evidence record published |
| Windows Server 2019 x64 | Browser extension removal with profile isolation | missing | missing | no evidence record published |
| Windows Server 2019 x64 | Complete, advanced, and custom traced uninstall | missing | missing | no evidence record published |
| Windows Server 2019 x64 | Reversible Autorun Manager | missing | missing | no evidence record published |
| Windows Server 2019 x64 | Configurable junk-file cleanup | missing | missing | no evidence record published |
| Windows Server 2019 x64 | Searchable Windows Tools launcher | missing | missing | no evidence record published |
| Windows Server 2019 x64 | Per-profile browser history cleaner | missing | missing | no evidence record published |
| Windows Server 2019 x64 | Office and Windows history cleaners | missing | missing | no evidence record published |
| Windows Server 2019 x64 | Free-space privacy cleanup | missing | missing | no evidence record published |
| Windows Server 2019 x64 | Permanent file and folder deletion | missing | missing | no evidence record published |
| Windows Server 2019 x64 | CLI operations and exit codes | missing | missing | no evidence record published |
| Windows Server 2019 x64 | Desktop personalization and accessibility | missing | missing | no evidence record published |
| Windows Server 2019 x64 | Signed installer and self-removal | missing | missing | no evidence record published |
| Windows Server 2019 x64 | Signed desktop updates and rollback | missing | missing | no evidence record published |
| Windows Server 2022 x64 | Legacy Windows and Server build feasibility | partial | wc03-server-2022-upstream-zgx-experiment | cell result is `partial`; acceptance requires `pass`; evidence class is `persistent-validation-host`, not a reset resettable VM; environment is not proven as a snapshot-restored resettable VM using synthetic data only; scenario `standard-user` is `not-run`; scenario `multiple-profiles` is `not-run`; scenario `low-disk` is `not-run`; scenario `offline` is `not-run`; scenario `reboot` is `not-run`; scenario `cancellation` is `not-run`; scenario `failure-injection` is `not-run` |
| Windows Server 2022 x64 | Standard uninstall MVP | missing | missing | no evidence record published |
| Windows Server 2022 x64 | Forced MSI removal and repair failures | missing | missing | no evidence record published |
| Windows Server 2022 x64 | Quick Uninstall and durable batch queue | missing | missing | no evidence record published |
| Windows Server 2022 x64 | Picker actions and Explorer integration | partial | wc34-server-2022-picker-actions | cell result is `partial`; acceptance requires `pass`; evidence class is `persistent-validation-host`, not a reset resettable VM; environment is not proven as a snapshot-restored resettable VM using synthetic data only; scenario `standard-user` is `not-run`; scenario `multiple-profiles` is `not-run`; scenario `low-disk` is `not-run`; scenario `offline` is `not-run`; scenario `reboot` is `not-run`; scenario `failure-injection` is `not-run`; suite requires positive rollback evidence |
| Windows Server 2022 x64 | Batch Windows app removal | missing | missing | no evidence record published |
| Windows Server 2022 x64 | Browser extension removal with profile isolation | missing | missing | no evidence record published |
| Windows Server 2022 x64 | Complete, advanced, and custom traced uninstall | missing | missing | no evidence record published |
| Windows Server 2022 x64 | Reversible Autorun Manager | missing | missing | no evidence record published |
| Windows Server 2022 x64 | Configurable junk-file cleanup | missing | missing | no evidence record published |
| Windows Server 2022 x64 | Searchable Windows Tools launcher | partial | wc62-server-2022-tools-availability | cell result is `partial`; acceptance requires `pass`; evidence class is `persistent-validation-host`, not a reset resettable VM; environment is not proven as a snapshot-restored resettable VM using synthetic data only; scenario `standard-user` is `not-run`; scenario `multiple-profiles` is `not-run`; scenario `low-disk` is `not-run`; scenario `offline` is `not-run`; scenario `reboot` is `not-run`; scenario `cancellation` is `not-run`; scenario `failure-injection` is `not-run` |
| Windows Server 2022 x64 | Per-profile browser history cleaner | missing | missing | no evidence record published |
| Windows Server 2022 x64 | Office and Windows history cleaners | missing | missing | no evidence record published |
| Windows Server 2022 x64 | Free-space privacy cleanup | partial | wc65-server-2022-disposable-volume-recovery | cell result is `partial`; acceptance requires `pass`; evidence class is `persistent-validation-host`, not a reset resettable VM; environment is not proven as a snapshot-restored resettable VM using synthetic data only; scenario `standard-user` is `not-run`; scenario `offline` is `not-run`; scenario `reboot` is `not-run` |
| Windows Server 2022 x64 | Permanent file and folder deletion | missing | missing | no evidence record published |
| Windows Server 2022 x64 | CLI operations and exit codes | missing | missing | no evidence record published |
| Windows Server 2022 x64 | Desktop personalization and accessibility | partial | wc72-server-2022-rendering-accessibility | cell result is `partial`; acceptance requires `pass`; evidence class is `persistent-validation-host`, not a reset resettable VM; environment is not proven as a snapshot-restored resettable VM using synthetic data only; scenario `standard-user` is `not-run`; scenario `multiple-profiles` is `not-run`; scenario `low-disk` is `not-run`; scenario `offline` is `not-run`; scenario `reboot` is `not-run`; scenario `cancellation` is `not-run`; scenario `failure-injection` is `not-run` |
| Windows Server 2022 x64 | Signed installer and self-removal | missing | missing | no evidence record published |
| Windows Server 2022 x64 | Signed desktop updates and rollback | missing | missing | no evidence record published |
| Windows Server 2025 x64 | Legacy Windows and Server build feasibility | missing | missing | no evidence record published |
| Windows Server 2025 x64 | Standard uninstall MVP | missing | missing | no evidence record published |
| Windows Server 2025 x64 | Forced MSI removal and repair failures | missing | missing | no evidence record published |
| Windows Server 2025 x64 | Quick Uninstall and durable batch queue | missing | missing | no evidence record published |
| Windows Server 2025 x64 | Picker actions and Explorer integration | missing | missing | no evidence record published |
| Windows Server 2025 x64 | Batch Windows app removal | missing | missing | no evidence record published |
| Windows Server 2025 x64 | Browser extension removal with profile isolation | missing | missing | no evidence record published |
| Windows Server 2025 x64 | Complete, advanced, and custom traced uninstall | missing | missing | no evidence record published |
| Windows Server 2025 x64 | Reversible Autorun Manager | missing | missing | no evidence record published |
| Windows Server 2025 x64 | Configurable junk-file cleanup | missing | missing | no evidence record published |
| Windows Server 2025 x64 | Searchable Windows Tools launcher | missing | missing | no evidence record published |
| Windows Server 2025 x64 | Per-profile browser history cleaner | missing | missing | no evidence record published |
| Windows Server 2025 x64 | Office and Windows history cleaners | missing | missing | no evidence record published |
| Windows Server 2025 x64 | Free-space privacy cleanup | missing | missing | no evidence record published |
| Windows Server 2025 x64 | Permanent file and folder deletion | missing | missing | no evidence record published |
| Windows Server 2025 x64 | CLI operations and exit codes | missing | missing | no evidence record published |
| Windows Server 2025 x64 | Desktop personalization and accessibility | missing | missing | no evidence record published |
| Windows Server 2025 x64 | Signed installer and self-removal | missing | missing | no evidence record published |
| Windows Server 2025 x64 | Signed desktop updates and rollback | missing | missing | no evidence record published |

Scenario states are `pass`, `fail`, `blocked`, `not-run`, or `not-applicable`. A `not-applicable` state is valid only when the evidence record carries an explicit rationale. This report is evidence aggregation, not a parity claim.
