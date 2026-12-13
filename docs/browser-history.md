# Browser history cleaner foundation

Implemented:

- Read-only per-profile category measurement for Chromium history, cookies, cache, code cache, local storage, and session storage; Firefox history, cookies, and cache.
- Bounded traversal with no link following and hard-link-aware reclaimable byte accounting inherited from the shared scanner.
- JSON output identifies browser/profile/category/path/size/issues/truncation and explicitly records that browsing content was not enumerated.
- Per-browser running-process detection using the native process snapshot API; scan output reports browser-running state and process IDs as deletion blockers.

Verified locally against the current user's Edge profile in read-only mode.

Explicit gaps:

- No category consent UI or zgx page exists yet. A narrow typed CLI deletion workflow now exists, but populated negative-control fixture proof remains absent. Running browser processes are detected per browser and reported as deletion blockers, but the browser-start race cannot be fully closed without browser database locks or supported browser APIs; no automatic close/kill or lock reconciliation exists.
- Internet Explorer, legacy Edge, Opera-specific variants beyond the Chromium layout, and all-user profile support are incomplete.
- Office and Windows history categories are not covered by this command.

`browser clean --browser ... --profile-id ... --category ... --database ... --approve` now performs one explicitly selected Chromium/Firefox privacy category through a typed browser-category privileged operation rather than a loosely scoped file list. The approved target binds browser, profile ID, exact profile root, category, and the exact previewed file/directory set. The worker re-resolves the exact current-user profile before mutation, rejects a changed profile root or changed file set, centralizes browser-specific category mapping, blocks while browser processes are running, rechecks before each file/directory quarantine, backs up only direct children of the selected category container (or the exact category file), and treats already absent/clear categories as no-ops. Sibling profile data and unrelated category paths are outside the approved target.

Local Windows Server 2022 x64 evidence: omitting `--approve` exits 3 before profile resolution, worker launch, database mutation, or deletion; an unsupported Chromium category exits 4 before mutation; worker integration tests prove a missing exact profile fails before mutation. Unit tests cover browser-specific category mapping and direct-child negative-control target expansion. Real cleanup, locked databases, browser-start race closure, restore round-trips, sync behavior, and populated-profile negative controls must still be validated only in disposable browser fixtures because they are destructive.
