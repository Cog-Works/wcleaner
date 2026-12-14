# Browser history cleaner foundation

Implemented:

- Read-only per-profile category measurement for Chromium history, cookies, cache, code cache, local storage, and session storage; Firefox history, cookies, and cache.
- Bounded traversal with no link following and hard-link-aware reclaimable byte accounting inherited from the shared scanner.
- JSON output identifies browser/profile/category/path/size/issues/truncation and explicitly records that browsing content was not enumerated.
- Per-browser running-process detection using the native process snapshot API; scan output reports browser-running state and process IDs as deletion blockers.

Verified locally against the current user's Edge profile in read-only mode.

Explicit gaps:

- A typed CLI deletion workflow and a desktop Browser cleaner module now exist, and populated synthetic negative-control evidence exists for Firefox and Chromium. Running browser processes are detected per browser and reported as deletion blockers, but the browser-start race cannot be fully closed without browser database locks or supported browser APIs; no automatic close/kill or lock reconciliation exists.
- Internet Explorer, legacy Edge, Opera-specific variants beyond the Chromium layout, and all-user profile support are incomplete.
- Office and Windows history categories are not covered by this command.

`browser clean --browser ... --profile-id ... --category ... --database ... --approve` now performs one explicitly selected Chromium/Firefox privacy category through a typed browser-category privileged operation rather than a loosely scoped file list. The approved target binds browser, profile ID, exact profile root, category, and the exact previewed file/directory set. The worker re-resolves the exact current-user profile before mutation, rejects a changed profile root or changed file set, centralizes browser-specific category mapping, blocks while browser processes are running, rechecks before each file/directory quarantine, backs up only direct children of the selected category container (or the exact category file), and treats already absent/clear categories as no-ops. Sibling profile data and unrelated category paths are outside the approved target.

Local Windows Server 2022 x64 evidence: omitting `--approve` exits 3 before profile resolution, worker launch, database mutation, or deletion; an unsupported Chromium category exits 4 before mutation; worker integration tests prove a missing exact profile fails before mutation. Unit tests cover browser-specific category mapping and direct-child negative-control target expansion. Real browser-generated profiles, browser shutdown/start races, sync behavior, and supported-browser scope coverage still require broader disposable browser fixtures.

`browser history-scan` now emits a SHA-256 `approval_fingerprint` and exact direct-child target count for each browser/profile/category. `browser clean` requires that fingerprint and exits `3` before worker launch or mutation if the rescanned file set differs from the reviewed scan. This binds user consent to the previewed set in addition to the worker's exact `expected_paths` revalidation. Local negative-control evidence: a wrong fingerprint for Edge/Default/history exited `3` before mutation. Scan-bound positive cleanup evidence now exists for the Firefox and Chromium cases below; browser-start race closure, real browser-generated profile formats, and restore validation beyond the Firefox copy-backup round-trip remain fixture work.
Direct browser privacy cleanup execution now checks Ctrl-C between approved category targets. This does not interrupt an in-flight file deletion or close a browser that starts during that deletion; the pre-execution browser process race revalidation still applies.

`browser history-scan` now wires the shared Ctrl-C cancellation token into bounded category scanning. Per-category output includes `cancelled`, and operation output is printed before recursive exit classification so cancellation exits 6 rather than reporting a successful partial scan. Synthetic Chrome-profile evidence on Windows Server 2022 x64: a cache category scanned read-only with `cancelled: false` and exited 0. Cancellation cannot stop one in-flight filesystem metadata operation.


## Live per-profile cleanup evidence (Windows Server 2022 x64, synthetic profiles)

- Firefox row-level positive path: `places.sqlite` stores both history and bookmarks, so history cleanup no longer deletes the whole file. The worker first takes a verified copy-only full-file backup, then in one transaction deletes `moz_historyvisits`/`moz_inputhistory` rows and only `moz_places` rows not referenced by bookmarks or keywords. Synthetic two-profile evidence after `8f27a60`: history visits were zeroed and history-only orphan places removed while bookmarked/keyword-referenced places, `moz_bookmarks` rows, cookies, cache, `logins.json`/`key4.db`, and the sibling profile survived; locked or schema-unexpected databases refused with zero mutation; restoring the copy backup round-tripped the exact pre-cleanup bytes.
- Chromium positive and negative evidence: a seeded synthetic Edge profile was history-cleaned through the real worker; the whole `History` database was removed while `Bookmarks` (including a control bookmark), `Login Data`, and `Network/Cookies` survived byte-identical and a backup copy was written before mutation. Chromium can use whole-file history deletion because those categories live in separate files. A reseeded `History` database held under `BEGIN EXCLUSIVE` failed without mutation. Separately, real running Chrome processes correctly blocked cleanup of a synthetic Chrome profile before any mutation; the synthetic History, Cookies, Cache, and Bookmarks files all survived untouched.
- Profile discovery note: Chromium discovery intentionally recognizes only `Default`/`Profile N` directory names — a custom-named fixture was correctly invisible until renamed to `Profile 9`, matching real Chromium layout expectations.

Still unverified: real browser-generated profiles and WAL/checkpoint states, cleaning immediately after real browser shutdown or during a start race, Firefox/Chrome sync reconciliation, Opera/Chromium-variant and legacy-browser scope decisions, all-user profile behavior, and independent restore UX validation. Chromium support is currently engine-layout evidence, not proof of every Chromium-based browser product.
