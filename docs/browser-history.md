# Browser history cleaner foundation

Implemented:

- Read-only per-profile category measurement for Chromium history, cookies, cache, code cache, local storage, and session storage; Firefox history, cookies, and cache.
- Bounded traversal with no link following and hard-link-aware reclaimable byte accounting inherited from the shared scanner.
- JSON output identifies browser/profile/category/path/size/issues/truncation and explicitly records that browsing content was not enumerated.
- Per-browser running-process detection using the native process snapshot API; scan output reports browser-running state and process IDs as deletion blockers.

Verified locally against the current user's Edge profile in read-only mode.

Explicit gaps:

- No category consent UI or zgx page exists yet. A narrow CLI deletion workflow now exists, but negative-control fixture proof remains absent. Running browser processes are now detected per browser and reported as deletion blockers in scan output, but no automatic close/kill or lock reconciliation exists.
- Internet Explorer, legacy Edge, Opera-specific variants beyond the Chromium layout, and all-user profile support are incomplete.
- Office and Windows history categories are not covered by this command.

`browser clean --browser ... --profile-id ... --category ... --database ... --approve` now performs one explicitly selected Chromium/Firefox privacy category through the journaled backup-before-delete engine. It fails closed without approval, resolves exactly one current-user profile, blocks while browser processes are running, rechecks immediately before execution, and treats an already absent category as a no-op. Locally verified: omitting `--approve` fails before profile resolution, worker launch, database mutation, or deletion. Real cleanup must be validated only in disposable browser fixtures because it is destructive.
