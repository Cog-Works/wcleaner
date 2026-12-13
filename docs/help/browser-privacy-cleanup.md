# Browser privacy cleanup guide

Browser cleanup is profile- and category-scoped. Review the exact browser, profile, category, path set, and fingerprint before approving anything.

## 1. Identify the browser profile

```powershell
wcleaner-cli browser profiles
```

Check the browser name, profile ID, profile root, and whether browser processes are running. Do not infer a profile from its display name alone; use the exact profile ID reported by the scan.

## 2. Scan categories read-only

```powershell
wcleaner-cli browser history-scan
```

The scan is read-only. For each browser/profile/category it reports measured size, issues, truncation state, and an `approval_fingerprint` for the exact reviewed file set. It intentionally does not enumerate browsing content.

Close the browser before cleanup. Running browser processes are deletion blockers because they can recreate or lock files while cleanup runs.

## 3. Clean one reviewed category

```powershell
wcleaner-cli browser clean --browser <BROWSER> --profile-id <PROFILE_ID> --category <CATEGORY> --database wcleaner-history.db --approve --approval-fingerprint <FINGERPRINT>
```

Copy the browser, profile ID, category, and fingerprint from the same scan output. If the file set changes after review, the command exits before worker launch or mutation; rerun the scan and review the new fingerprint.

Only one explicitly selected category is in scope. Sibling profile data and unrelated categories must remain untouched.

## 4. Understand recovery scope

Approved category content is quarantined through the journaled backup/recovery path before deletion. That does not guarantee browser sync behavior: cloud-synced history, cookies, or sessions may return or change independently of local recovery.

If cleanup is interrupted, reconcile and resume the same history database rather than repeating cleanup blindly:

```powershell
wcleaner-cli recover reconcile --database wcleaner-history.db
```

## Current limits

- Chromium and Firefox category layouts are supported only within the documented typed categories.
- Internet Explorer, legacy Edge, Opera-specific variants beyond the Chromium layout, and all-user profile support are incomplete.
- The browser-start race cannot be fully eliminated without browser database locks or supported browser APIs. Closing the browser remains required.
- Real cleanup, locked-database, populated negative-control, sync, and restore round-trip validation still require disposable browser fixtures; do not treat those destructive paths as fully qualified yet.
