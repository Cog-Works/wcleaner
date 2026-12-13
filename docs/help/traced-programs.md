# Traced programs guide

The trace library stores normalized installation traces as data. Importing an archive never runs commands, scripts, embedded payloads, shell verbs, or automatic launch actions.

## Understand current product boundaries

The product CLI currently exposes low-level trace snapshot/diff primitives:

```powershell
wcleaner-cli trace snapshot --root <PATH> --output before.json
wcleaner-cli trace snapshot --root <PATH> --output after.json
wcleaner-cli trace diff --before before.json --after after.json
```

Registry variants exist for bounded keys:

```powershell
wcleaner-cli trace registry-snapshot --key <KEY> --output before-registry.json
wcleaner-cli trace registry-diff --before before-registry.json --after after-registry.json
```

These primitives are not the monitored-installer workflow. Real-time capture, start/pause/stop controls, Explorer launch integration, and complete/advanced/custom traced uninstall remain incomplete.

## Validate archive exchange with the operator utility

`wcleaner-trace-archive` is a crate-local exchange utility, not product CLI integration:

```powershell
wcleaner-trace-archive inspect --archive trace-export.wctrace.json
wcleaner-trace-archive inspect-zip --archive trace-export.wctrace.zip
wcleaner-trace-archive import --library <LIBRARY_DIR> --archive trace-export.wctrace.json
wcleaner-trace-archive import-zip --library <LIBRARY_DIR> --archive trace-export.wctrace.zip
```

Imports are validated before writing. Archives are rejected when malformed, oversized, schema-incompatible, path-unsafe, out-of-scope, replay-inconsistent, unredacted, or in conflict with an existing different log. Reimporting identical content is idempotent; replacing a log ID with different content is refused.

Zip archives contain schema-versioned manifest data, trace JSON, and optional PNG/ICO metadata. Icon bytes are validated as data but are not trusted as safe renderer input without a hardened decoder and resource limits.

## Treat trace data conservatively

- Trace archives are untrusted data even after schema validation.
- Redaction is heuristic, not proof that every private path, account identifier, or secret was removed.
- Ownership, account scope, approvals, backups, and recovery must be reapplied before any future uninstall replay.
- A trace does not prove that every matching file or registry record belongs exclusively to the traced program.
- Keep archives private unless the recipient needs the installation metadata they contain.

## Current limits

There is no zgx trace-library UI, icon selection workflow, Explorer monitored-setup command, real two-VM acceptance round trip, or traced-uninstall integration. The validated exchange layer and operator utility exist, but they do not implement the end-user traced-program workflow.
