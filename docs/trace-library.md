# Traced programs library and exchange format

`wcleaner-trace-library` implements the data and exchange layer for WC-52. It stores validated WC-51 normalized traces as self-contained `.wctrace.json` archives and can exchange the same validated data as zip-compatible `.wctrace.zip` archives, without executing imported data.

## Implemented

- Schema-versioned trace-log archives containing log metadata plus a complete normalized trace.
- Archive validation before import, using the shared WC-51 normalized-trace contract validator:
  - maximum archive size of 16 MiB;
  - maximum of 100,000 records;
  - supported trace-log and normalized-trace schema versions;
  - safe portable log identifiers;
  - non-empty bounded display names;
  - strictly increasing unique record sequences;
  - portable target shape, including Windows reserved device names, alternate-stream colons, control characters, trailing dot/space components, overlong file/registry components, and root-only or empty-component registry keys;
  - canonical lowercase SHA-256 before-state digests; sorted unique review reasons with objective shared-resource/ownership/before-state/rename target-type and file-shape evidence consistency and exact automatic/review/blocked disposition consistency and replay summaries that exactly match record dispositions;
  - scoped portable file paths with no unmapped scope, absolute path, drive component, backslash, empty component, or parent traversal; nested relative paths use forward slashes, an exact `.` represents the scoped root itself, embedded `.` components remain rejected, and placeholders must be symbolic angle-bracketed labels rather than path-like text;
  - portable registry roots limited to `HKCU`, `HKLM`, user-SID-redacted `HKU` forms, or non-SID custom hive mount names; SID-shaped `HKU` components remain rejected so other users/service hives are not embedded as machine identity;
  - conservative rejection of unredacted user-profile paths, user SIDs, and credential-like assignments.
- Optional embedded PNG or ICO metadata, base64-encoded inside the JSON archive, limited to 256 KiB and validated by image magic bytes.
- Zip-compatible multi-file archives with a schema-versioned `manifest.json`, canonical `trace.json`, and optional separate `icon.png` or `icon.ico`. Exported zip entries are deflate-compressed, and stored or deflate-compressed input can be decoded. Zip import rejects missing/mismatched manifest data, duplicate or unexpected entries, path-like entry names, oversized compressed or uncompressed content, embedded duplicate icons, and invalid icon bytes before applying the same trace-log validation as JSON import.
- Local library operations: import, install, list, search, rename, set/clear icon, delete, and export. List/search summaries expose the trace architecture in addition to identity, version, record counts, and icon state; the schema-one local log format still does not record product locale. Updates write the complete payload to a same-directory write-through temporary file, synchronize it before replacement, use Windows replace-existing/write-through move semantics rather than deleting the old log first, and synchronize the parent directory fail-closed afterward. This is implementation-level crash/power-loss durability ordering, not proof against actual storage corruption or non-cooperating local writers.
- Immutable import behavior: an existing log id cannot be replaced by different content; reimporting identical content is idempotent.
- Pre-release compatibility: archives written when capture-level incompleteness was incorrectly normalized as `Blocked` are migrated in memory at decode time to `RequiresReview` when `CaptureIncomplete` is the only blocking evidence. `RecordIncomplete` remains blocked. The archive bytes are not rewritten by decode; new writes use the current contract.
- Text export and escaped HTML export.
- Portable round-trip between separate library roots using scoped placeholders rather than machine-specific profile roots.
- Product CLI management for listing/searching, importing JSON or zip archives, renaming, setting/clearing icons, deleting behind explicit confirmation, and exporting JSON, zip, text, or HTML.
- A desktop Tracing logs module wired to the same validated library and product-CLI capture boundary: monitored-installer launch with cancellation request, archive import, detail inspection, rename, icon set/clear, JSON/zip/text/HTML export, permanent-delete confirmation, and the existing traced-uninstall entry point. Native dialogs select paths only; archive/icon bytes are read and validated in library operations on background workers, and imported records remain data only.

## Safety boundary

The archive format is data only. It has no command, script, executable payload, shell verb, or automatic launch field. Importing a log only validates and writes that data file in the local library. Future replay/uninstall integration must treat the content as untrusted data and reapply ownership, scope, approval, and recovery policy before any mutation.

Sensitive-content rejection is conservative and heuristic. Producers must still use WC-51 normalization/redaction; importers must not treat archives as proof of safe ownership.

HTML output escapes metadata and trace record rendering. Text and HTML exports are generated locally and are not uploaded.

Icon bytes are validated as data at import, but they are not decoded by this library. A future renderer must still treat them as untrusted image input, use a hardened decoder, and enforce dimension/resource limits before display.

## Operator archive utility

`wcleaner-trace-archive` is a crate-local validation/exchange utility, not the product CLI and not a traced-uninstall integration. It can create a deterministic synthetic exchange fixture, export it, import an archive into another library root, and inspect archive identity:

```powershell
wcleaner-trace-archive create-fixture --library <LIBRARY_DIR> --log-id fixture-exchange-1 --display-name "Fixture Exchange"
wcleaner-trace-archive export --library <LIBRARY_DIR> --log-id fixture-exchange-1 --output trace-export.wctrace.json
wcleaner-trace-archive import --library <OTHER_LIBRARY_DIR> --archive trace-export.wctrace.json
wcleaner-trace-archive inspect --archive trace-export.wctrace.json
wcleaner-trace-archive export-zip --library <LIBRARY_DIR> --log-id fixture-exchange-1 --output trace-export.wctrace.zip
wcleaner-trace-archive import-zip --library <OTHER_LIBRARY_DIR> --archive trace-export.wctrace.zip
wcleaner-trace-archive inspect-zip --archive trace-export.wctrace.zip
```

The fixture is synthetic and contains no machine inventory or private user data. Its normalized records include a `<UserAppData>`-scoped file and an HKCU registry key specifically so exchange exercises profile-independent portable identity rather than only machine-independent registry text.

Two-VM exchange evidence on Windows Server 2022 x64: a zip archive exported from one Devin VM instance was imported through `import-zip` on a second Devin VM instance into `C:\Users\wc52-target-profile\AppData\Roaming\WCleanerTraceLibrary`, inspected with two records and icon metadata intact, and re-exported byte-identically. Both sides reported sha256 `1f8447731811f635574600756ddb542cb10e27db9b0dffa082764d6c687ec1f6` and 1,003-byte zip equality. The imported trace retained the symbolic `<UserAppData>` scope and contained no unredacted `C:\Users\...` identity. Both VMs happened to report the same actual `USERPROFILE` (`C:\Users\Administrator`), so this is real cross-machine evidence into a different profile-shaped library root, but not evidence involving two different machine profiles.

Distinct local-user evidence on Windows Server 2022 x64 closes that profile-shape limitation at the archive layer: the same zip was imported and re-exported by `wcleaner-trace-archive` running as a disposable local Windows account (`wc52275748`) with its real profile loaded at `C:\Users\wc52275748`. Import and export both exited 0, the imported library copy contained 2 records plus icon metadata, the `<UserAppData>` placeholder remained present, no unredacted `C:\Users\Administrator` identity appeared, and the re-exported zip was byte-identical to the source (`cmp` equality, sha256 `1f8447731811f635574600756ddb542cb10e27db9b0dffa082764d6c687ec1f6`). The disposable account and profile were removed afterward. This validates archive exchange across real distinct OS user profiles, but it is not an interactive-desktop or cross-Windows-version workflow.

Product-CLI cross-VM evidence on 2026-12-15 used a live `trace capture-run` archive rather than the crate-local fixture. The source VM captured one disposable file write beneath isolated profile root `C:\Users\Administrator\wc52roundtripA\profileA`, exported schema-one JSON and zip archives, and transferred exactly those bytes to a second Windows Server 2022 x64 VM. The second VM imported the JSON archive under `C:\Users\Administrator\wc52roundtripB\profileB1` and the zip archive under `C:\Users\Administrator\wc52roundtripB\profileB2` using the product `trace import`/`trace logs`/`trace plan-uninstall`/`trace export` commands. Both imports listed `wc52-crossvm-a` with 2 records (1 automatic, 1 review, 0 blocked), produced valid read-only uninstall plans, and re-exported byte-identical archives: JSON sha256 `0b38e34986a78b1a7e5e0a3474cf418ddffafd427e18503f643b56eb8d1e4867` and zip sha256 `3b7c3ace86451cd5996a0adde95a1b062aa2e949e5277e7de3931ed0b170cf24`. No uninstall execution or fixture mutation occurred. This validates product-CLI archive exchange across two real VMs and distinct isolated profile roots; it is not interactive signed-in-user or cross-Windows-version evidence.

## Remaining WC-52 gaps

- The desktop implementation is compile-checked, but it has not been exercised in an interactive Windows desktop session. Native file dialogs, zgx rendering, monitored-installer launch through the real UAC/worker path, cancellation timing, error presentation, and inventory refresh behavior remain unvalidated.
- The desktop monitor surface is start/cancel/status only; it does not yet show real-time capture progress, event counts, or pause/resume controls.
- The per-user Explorer `exefile` verb exists and invokes the product monitored-installer command, but actual Explorer rendering/launch behavior, interactive UAC consent, resettable-VM register/unregister evidence, `.lnk`/MSI-advertised shortcut behavior, and MSI/package monitoring remain unproven.
- Icon metadata and set/clear workflows exist, but icons are not decoded or rendered by the zgx module. Future display must treat them as untrusted image input with a hardened decoder and dimension/resource limits.
- Cross-VM byte-identical zip exchange, product-CLI JSON+zip exchange across two real VMs/distinct isolated profile roots, and same-machine distinct-local-user byte-identical round-trip evidence exist. Cross-Windows-version and interactive signed-in-user exchange evidence remain unproven even though the archive format stores scoped placeholders rather than profile-specific roots.
