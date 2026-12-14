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
  - portable registry roots limited to `HKCU`, `HKLM`, or user-SID-redacted `HKU` forms;
  - conservative rejection of unredacted user-profile paths, user SIDs, and credential-like assignments.
- Optional embedded PNG or ICO metadata, base64-encoded inside the JSON archive, limited to 256 KiB and validated by image magic bytes.
- Zip-compatible multi-file archives with a schema-versioned `manifest.json`, canonical `trace.json`, and optional separate `icon.png` or `icon.ico`. Exported zip entries are deflate-compressed, and stored or deflate-compressed input can be decoded. Zip import rejects missing/mismatched manifest data, duplicate or unexpected entries, path-like entry names, oversized compressed or uncompressed content, embedded duplicate icons, and invalid icon bytes before applying the same trace-log validation as JSON import.
- Local library operations: import, install, list, search, rename, set/clear icon, delete, and export. Updates write a same-directory temporary file and replace the prior log with Windows replace-existing/write-through move semantics rather than deleting the old log first.
- Immutable import behavior: an existing log id cannot be replaced by different content; reimporting identical content is idempotent.
- Pre-release compatibility: archives written when capture-level incompleteness was incorrectly normalized as `Blocked` are migrated in memory at decode time to `RequiresReview` when `CaptureIncomplete` is the only blocking evidence. `RecordIncomplete` remains blocked. The archive bytes are not rewritten by decode; new writes use the current contract.
- Text export and escaped HTML export.
- Portable round-trip between separate library roots using scoped placeholders rather than machine-specific profile roots.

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

The fixture is synthetic and contains no machine inventory or private user data.

## Remaining WC-52 gaps

- Product CLI integration now exists: `trace capture-run` creates library logs from real captures, trace-library management commands import/export/rename/delete logs, and complete/advanced/custom traced-uninstall workflows consume imported or captured logs. The desktop has a read-only Tracing logs module.
- No monitored-setup zgx UI or Explorer context-menu launch workflow exists yet.
- Icon selection/change UI is not implemented; the archive/library metadata primitive is implemented.
- The acceptance round-trip across two real VMs with different profile roots has not been performed; current evidence is a byte-identical archive round trip between separate local library roots plus portable-library tests.
- Zip-compatible multi-file archive primitives and product CLI export/import commands exist, but desktop import/export and icon workflows are absent.
