# Junk file cleanup guide

Junk cleanup is conservative and review-bound. It targets only regular files that match explicit filename patterns and policy-approved automatic evidence. It is not a drive-wide deletion feature.

## 1. Scan read-only first

```powershell
wcleaner-cli junk scan
```

By default the scan covers the current user TEMP location and `C:\Windows\Temp` with conservative patterns: `*.tmp`, `*.dmp`, `*.chk`, and `~*.*`.

Prefer explicit disposable or application-specific roots when reviewing a narrower cleanup:

```powershell
wcleaner-cli junk scan --root "C:\\Path\\To\\Review" --pattern "*.tmp" --min-age-days 7
```

Review the JSON before cleaning:

- `candidates` are matching regular files, not every file under the root;
- `automatic_candidate_count` is the count eligible for the current automatic path;
- manual-review candidates are not consent to delete;
- `approval_fingerprint` binds approval to the exact automatic target set;
- `truncated`, `issues`, or `cancelled` mean the scan is incomplete evidence and must be resolved or rescanned;
- protected user-document names are excluded even if their extension matches a pattern.

Use `--exclude` only for paths you intentionally want to preserve, and understand that exclusions change the fingerprinted target set.

## 2. Clean only the reviewed automatic set

```powershell
wcleaner-cli junk clean --approve --approve-automatic-cleanup --approval-fingerprint <FINGERPRINT> --database wcleaner-history.db
```

When using explicit roots or custom patterns, pass the same roots, patterns, exclusions, depth, entry, and age options to both `junk scan` and `junk clean`. If the target set changed since review, cleanup fails before mutation and must be rescanned.

Both `--approve` and `--approve-automatic-cleanup` are required. Neither flag means “delete every matching file”: only the exact automatic target set represented by the fingerprint is in scope.

## 3. After cleanup

Inspect the machine-readable execution report. A reported success is per target; do not infer that all disk clutter is gone or that application caches will not be recreated.

If the operation is interrupted or reports failure, reconcile the same history database before retrying:

```powershell
wcleaner-cli recover reconcile --database wcleaner-history.db
```

## Current limits

- Cleanup currently uses conservative automatic regular-file targets only; directories, broad drive presets, browser/application-specific categories, and interactive per-file selection are not complete.
- The scan does not follow links and has depth/entry bounds, so a truncated result is not complete evidence.
- Real negative-control and destructive cleanup validation still require disposable volumes. Do not use production data as a test fixture.
