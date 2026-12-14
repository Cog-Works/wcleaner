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

Approved category content is quarantined through the journaled backup/recovery path before deletion. Firefox `history` is different because `places.sqlite` also contains bookmarks: the worker copy-backs `places.sqlite`, plus approved companion `favicons.sqlite` when present, before row-level mutation instead of quarantining those databases. That does not guarantee browser sync behavior: cloud-synced history, cookies, or sessions may return or change independently of local recovery.

If cleanup is interrupted, reconcile and resume the same history database rather than repeating cleanup blindly:

```powershell
wcleaner-cli recover reconcile --database wcleaner-history.db
```

## Current limits

- Chromium and Firefox category layouts are supported only within the documented typed categories. Microsoft Edge means Chromium Edge.
- Firefox cache resolves in the parallel local Firefox profile tree rather than the roaming places/cookies profile.
- Opera Stable uses the current roaming `Default` profile layout; cache and code cache resolve in the parallel local Opera cache tree. The older root-level Opera layout is a discovery fallback without equivalent cleanup evidence.
- Internet Explorer, legacy EdgeHTML, Opera GX and other Opera variants, and all-user profile support are not implemented.
- The browser-start race cannot be fully eliminated without browser database locks or supported browser APIs. Closing the browser remains required.
- Firefox row-level cleanup refuses non-empty or ambiguous WAL sidecars. After an abnormal Firefox shutdown, open and close Firefox cleanly, then rescan; shutdown/start races still cannot be fully closed.
- Real browser-generated profiles, WAL/checkpoint states, shutdown/start races, sync, and restore round-trip validation still require disposable browser fixtures; do not treat those destructive paths as fully qualified yet.
