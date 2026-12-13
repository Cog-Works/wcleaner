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

`browser history-scan` now emits a SHA-256 `approval_fingerprint` and exact direct-child target count for each browser/profile/category. `browser clean` requires that fingerprint and exits `3` before worker launch or mutation if the rescanned file set differs from the reviewed scan. This binds user consent to the previewed set in addition to the worker's exact `expected_paths` revalidation. Local negative-control evidence: a wrong fingerprint for Edge/Default/history exited `3` before mutation. Correct-fingerprint destructive round-trips, populated negative controls, locked databases, browser-start race closure, and restore validation remain disposable-fixture work.
Direct browser privacy cleanup execution now checks Ctrl-C between approved category targets. This does not interrupt an in-flight file deletion or close a browser that starts during that deletion; the pre-execution browser process race revalidation still applies.

`browser history-scan` now wires the shared Ctrl-C cancellation token into bounded category scanning. Per-category output includes `cancelled`, and operation output is printed before recursive exit classification so cancellation exits 6 rather than reporting a successful partial scan. Synthetic Chrome-profile evidence on Windows Server 2022 x64: a cache category scanned read-only with `cancelled: false` and exited 0. Cancellation cannot stop one in-flight filesystem metadata operation.


## Live per-profile cleanup evidence (Windows Server 2022 x64, synthetic profiles)

- Firefox positive path: a synthetic profile seeded with `places.sqlite` plus control files (`cookies.sqlite`, `cache2` contents, `logins.json`) was scanned and cleaned through the real elevated worker with the scan-bound approval fingerprint. `browser clean --category history` completed 1 item; the history file was removed while cookies, cache contents, and logins survived byte-exact.
- Chromium blocked-state negative evidence: with real Chrome processes running on the machine, `browser clean` against a synthetic Chrome `Profile 9` fixture exited 5 (`blocked_by_state`) listing the exact running process IDs before any mutation; the synthetic History, Cookies, Cache, and Bookmarks files all survived untouched. The running-browser interlock is enforced before elevation, not after.
- Profile discovery note: Chromium discovery intentionally recognizes only `Default`/`Profile N` directory names — a custom-named fixture was correctly invisible until renamed to `Profile 9`, matching real Chromium layout expectations.

Still unverified: real browser SQLite schemas with locked WAL files (the fixtures are plain files), cleaning immediately after real browser shutdown race, and Chromium positive-path execution (blocked here by running real Chrome, which was deliberately not killed because circumventing the protection under test would invalidate the evidence).
