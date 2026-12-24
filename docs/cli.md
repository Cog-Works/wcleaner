# CLI inventory and export foundation

Implemented:

- Installed-program inventory listing accepts repeated case-insensitive `--match` wildcard patterns using `*` and `?` against stable IDs, display names, versions, publishers, install locations, uninstall commands, registry keys, and product IDs. Both `/m <pattern>` and `inventory list /m <pattern>` perform name-only matching. They accept `/i` and `/u` aliases that include install-location and uninstall-command columns in legacy tab-separated output, and `/p` as an interactive pager alias; `/help` and `/?` alias `--help` at the top level and after subcommands.
- Inventory export supports JSON, TXT, HTML, CSV and SpreadsheetML `.xls` output. JSON defaults to a minimized, versioned `wcleaner.inventory.shareable` document that omits install paths, registry locations, uninstall commands and account identifiers; pass `--include-private-details` to request the legacy full `InstallEntry` array with an explicit privacy warning. Top-level `/export <path> /all|/traced /txt|/html|/xls` compatibility syntax is translated to the corresponding inventory or trace-log export command. **Compatibility change:** these list exports now require a new filename. Neither the modern command nor a slash alias overwrites existing data.
- `/hunter` is translated to the unelevated picker launch. `/tu <exact trace-log name>` is translated to traced-uninstall execution by exact display-name resolution; ambiguous or absent names fail closed, and WCleaner still requires explicit `--approve` consent before mutation.
- `/mu <exact program name> /path <install path> /mode Safe|Moderate|Advanced /32|/64` is translated to a read-only forced-removal scan after exact inventory-name, path, and bitness cross-checks. It never mutates in reference-compatible form. A WCleaner-specific `--execute` extension translates the same target identity to `forced-clean`, where the fingerprint from scan output plus `--approve` and `--approve-automatic-cleanup` are still required.
- `/wa <exact app name[;exact app name...]>` is translated to read-only Windows-app removal planning by exact package display name. Zero, duplicate, or ambiguous name resolution fails closed. A WCleaner-specific `--execute` extension translates the same batch to removal, but `--approve` and the existing scope confirmations are still required.
- `/be <exact extension name[;exact extension name...]> /ie|/edge|/chrome|/firefox|/opera [profile name]` is translated to read-only browser-extension planning. Exact-name resolution uses the selected browser and either the explicit profile or the default-profile compatibility heuristic; zero, duplicate, or ambiguous matches fail closed. A WCleaner-specific `--execute` extension translates the batch to removal, but `--approve` remains required.
- TXT sanitizes embedded control characters; HTML XML-escapes untrusted values; CSV and SpreadsheetML guard leading `=`, `+`, `-`, and `@` values with an apostrophe even behind initial whitespace, while keeping the literal sign.
- Export rows include name, version, publisher, install location, uninstall command, registry key, product ID, account scope, kind, size, hidden state, and system-component state.
- Add `--include-hidden` for hidden installations. Use `inventory export --include-private-details` only for a private report: this adds registry view, quiet command and owner SID to tabular formats, or writes the legacy full `InstallEntry` JSON array with a warning. `inventory list --format json` remains the legacy full machine-use array and prints the same warning to stderr.
- `trace logs --export txt|html|xls --output <path>` writes summary fields, including architecture and icon presence, without archive payloads. Programs and Tracing logs share the CLI table serializers. The desktop also supports exporting just the visible program columns.

Explicit gaps:

- Traced-program exports exist through `trace export` as portable JSON/ZIP archives or text/HTML reports; format breadth beyond those four remains unproven.
- Wildcard matching covers the installed-inventory string metadata listed above, but not numeric/size fields or traced-program metadata.
- Spreadsheet output is SpreadsheetML XML rather than a binary BIFF `.xls` or modern `.xlsx` package; direct writing has no Microsoft Excel dependency, but real Excel compatibility is untested.
- Paging exists through `--offset`/`--limit`; legacy list output also supports `/p`/`--interactive-page` with an Enter-to-continue prompt. It is not a full console-screen or press-any-key emulator. Machine-readable exit codes are implemented for the categories below but do not yet cover every command-specific failure. Destructive CLI operations remain incomplete.
- `/update /silent` now implements the reference compatibility form through the same signed staged-update trust chain as the explicit product commands; the invocation itself is one-shot destructive consent, unsigned manifests remain refused, missing pinned settings fail closed with machine-readable `blocked_by_state` exit 5, and no-update outcomes are machine-readable without mutation. `/mu`, `/tu`, `/wa`, and `/be` are deliberately safer than the reference syntax: `/mu`/`/wa`/`/be` are scan/plan-only unless the explicit WCleaner `--execute` extension is supplied, and `/tu` missing `--approve` exits 3 instead of uninstalling implicitly. `/be` batch execution groups multiple extensions from one Firefox profile into a typed atomic batch target rather than requiring one-at-a-time removal.
- The public-manual field comparison and missing-Excel evidence are in [cli-field-coverage.md](cli-field-coverage.md). Exact "all details/properties" parity remains unproven because the manual does not publish an export column schema and no licensed reference export sample exists.

## UI settings portability

`settings show` prints the effective validated UI settings document. `settings export <path>` writes that document as schema-versioned JSON for backup or transfer. `settings import <path>` reads and validates the complete schema before writing `%LOCALAPPDATA%\WCleaner\settings.json`; malformed JSON, wrong schema versions, unknown fields, invalid module layouts, malformed update settings, and consent-shaped unknown fields are rejected before the existing settings file is touched. The settings schema intentionally has no approval fingerprint, cleanup-scope, or operation-consent field, so imported preferences can never grant prior consent for a destructive operation.

## Picker launch

`wcleaner-cli picker` launches `wcleaner-desktop.exe --picker` from the same installation directory and returns machine-readable JSON with the desktop path and child process id. Because the picker UI must remain unelevated, the command refuses to inherit an elevated CLI token: a High Mandatory Level probe on Windows Server 2022 x64 exited 5 before execution with machine-readable `blocked_by_state` stderr. A missing desktop executable also exits 5 before elevation/execution and regression coverage proves no partial output. Positive medium-integrity interactive launch remains a manual desktop-validation boundary on this elevated GPU-less VM; the command performs no mutation and does not use the elevated worker.

## Standard uninstall planning


`uninstall plan` and `uninstall forced-scan` now include read-only `catalog_match` evidence from the locally cached signed catalog plus unified `log_suggestions` containing both local trace-library candidates and signed catalog candidates. The evidence is advisory only (`execution_authorized: false`), degrades to `available: false` when no valid trust/cache exists, and carries bounded candidate metadata rather than embedded trace payloads. Registry bitness is not treated as product architecture evidence, so missing architecture/locale dimensions force review rather than exact replay authority. Unregistered exact-name forced scans use the reviewed exact name for suggestions; path-only scans do not infer product identity from path or executable names.

`catalog search --name <display>` is the offline operator search surface over that validated signed cache. Optional `--version`, `--locale`, `--architecture`, and `--product-id` inputs become explicit match dimensions. Output carries bounded candidate summaries, both sides of machine-readable mismatches, missing dimensions, freshness, explanations, cache issues, nearest no-match evidence, the signed index version, and bounded `local_trace_logs` review evidence from the local library (`--trace-library` overrides the default). It never uploads inventory, never embeds normalized trace payloads, and always reports `execution_authorized: false`; missing trust/cache data fails closed rather than inventing matches. Signed synthetic CLI fixtures now cover exact match, two-record ambiguous version review, no-match fallback, stale offline-cache downgrade to review even when dimensions are exact, exact revoked-record refusal, combined local/remote search suggestions, normal and forced-removal suggestion surfacing, and traced-uninstall catalog mismatch explanations before review.

`wcleaner-cli uninstall plan --stable-id <id>` performs a read-only standard-uninstall preview. It resolves exactly one inventory entry, validates the vendor command conservatively, creates an approval fingerprint containing the install identity hash, and summarizes bounded file/registry scan roots without deleting anything. It also derives automatic cleanup target candidates only from policy-approved evidence, suppressing descendants already covered by selected parent directories/keys and counting manual-review items separately. The first 100 automatic targets include stable machine-readable `target_identity_preview` values such as `file:<path>`, `directory:<path>`, `registry-key:<view>:<key>`, and `registry-value:<view>:<key>::<value>`. Inventory list output now starts with the stable ID required by this command.

Typed staged execution exists behind explicit approval and recovery preflight. `uninstall execute` accepts repeatable `--cleanup-target <identity>` selections copied from plan output; every selection must resolve to exactly one fresh automatic post-uninstall candidate or execution fails target-invalid before cleanup mutation. Omitting selection keeps the existing all-automatic-target behavior. Real destructive validation remains limited to disposable VMs; guided GUI review and interactive pause/cancellation are still incomplete.

Inventory list/export now support `--offset` and `--limit` paging and include stable IDs in text/HTML/XLS exports. Locally verified: listing with `--limit 2` returned two rows, a limited TXT export included the `Stable ID` header, `--match '*msiexec*'` matched uninstall-command metadata in 4 rows, and `--match '*docker*'` matched the Docker display name in 1 row. Wildcard matching remains available through repeated `--match` patterns. Fixture/live regression evidence also proves `/m` is strictly name-only (uninstall-command metadata does not match), `/i` and `/u` append the expected columns, `/help`/`/?` produce top-level or scoped subcommand help, `/p` waits for piped input between pages instead of exiting or skipping ahead, `/export ... /all /txt` writes an installed-inventory TXT export, `/export ... /traced /html` writes a traced-program HTML export, and missing dataset/format or conflicting dataset/format flags fail.

Uninstall planning now embeds automatically selected leftover file/registry targets in the proposed operation plan before computing the approval fingerprint, so the previewed approval covers both the vendor uninstall target and the exact proposed cleanup scope. Locally verified with Docker Desktop: one install target plus four automatic cleanup targets were included in the read-only plan. The [desktop leftover review](zgx-prototype.md#leftover-review) supports explicit selection and in-memory approval. CLI exact target selection is implemented. Destructive fixture validation remains VM-only.

`inventory details --stable-id` now returns read-only entry metadata, identity hash, derived file/registry scan roots, and vendor-uninstall resolution when safe. Locally verified against Docker Desktop on Windows Server 2022. Entry editing and maintenance/repair actions remain absent.

File/registry scan, uninstall planning, and staged uninstall execution now accept repeated `--exclude` rules and thread them into ownership/exclusion assessment. Commands were locally checked for argument wiring; exclusion semantics remain conservative and manual-review oriented rather than silent deletion guarantees.

## Exit codes

The CLI now uses stable process exit codes for broad machine-consumable failure classes:

| Code | Meaning |
| --- | --- |
| 0 | Success, including an explicitly reported empty/no-op result |
| 1 | Operational failure without a more specific stable class |
| 2 | Command-line syntax/value parsing failure |
| 3 | Required approval or confirmation was not supplied; no operation starts |
| 4 | Requested target identity is missing, ambiguous, unknown, or unsupported |
| 5 | Execution is blocked by current machine/operation state, such as an active browser/Office process, failed restore-point preflight, invalid/same-boot resume state, or a backup still referenced by unfinished recovery |
| 6 | Cancelled before mutation or completion, including denied/cancelled elevation |

Runtime and syntax failures now write one machine-readable JSON object to stderr with `error.class`, `error.exit_code`, `error.message`, and `error.chain`; syntax errors also carry clap's structured `error.kind`. Successful operation reports remain JSON on stdout. Explicit help/version output intentionally remains human-readable clap text on stdout with exit 0. Local Windows Server 2022 x64 evidence: omitting `--approve` for vendor uninstall or startup state changes exited 3, a missing stable install ID exited 4, an unsupported Chromium privacy category exited 4, an unknown Windows tool ID exited 4, invalid `--limit` input exited 2 as parseable JSON class `syntax_error`, omitting both startup `--enable`/`--disable` exited 2 as parseable JSON class `syntax_error`, and successful inventory listing exited 0. An unknown forced-cleanup selection exited 4 with parseable stderr class `target_invalid`. Uncategorized operational failures remain exit 1 rather than being guessed.



## Browser privacy cleanup

`browser history-scan` previews per-profile privacy categories read-only; `browser clean` executes one approved category through the journaled elevated pipeline with the browser-process-running guard. Firefox cache resolves through the parallel local profile tree rather than the roaming places/cookies profile. Opera Stable resolves the current roaming `Default` profile layout and the parallel local cache tree rather than treating the roaming profile root as cache.

Firefox `history` is row-level, not file deletion: `places.sqlite` stores both history and bookmarks, so the worker first takes verified copy-only full-file backups (`backup list-files` / `backup restore-copy`) of that database and approved companion `favicons.sqlite` when present, then in one immediate transaction deletes `moz_historyvisits`/`moz_inputhistory` rows, history metadata and rows dependent only on removed places, orphaned page/icon rows, and only those `moz_places` rows not referenced by bookmarks or keywords, while resetting surviving-place visit state when those columns exist. A locked, absent, schema-unexpected, or uncheckpointed-WAL database refuses without mutation; after an abnormal Firefox shutdown, open and close Firefox cleanly and rescan before cleanup. Firefox `cookies`/`cache` and all Chromium categories remain whole-file/directory cleanup because those stores hold no bookmark collateral; when whole-file SQLite databases have direct `-wal`, `-shm`, or `-journal` sidecars, those sidecars are part of the reviewed and quarantined set rather than being left behind. Internet Explorer, legacy EdgeHTML, Opera variants outside the Opera Stable Chromium layout, and all-user browser cleanup are unsupported.

## Secure deletion

`secure-delete` is an irreversible permanent-erasure command, separate from recoverable cleanup. Use `--scan-only` first for read-only target review and a SHA-256 approval fingerprint over the exact file/tree content. Review output includes the resolved local drive type. Mutation requires `--confirm-irreversible` plus `--approval-fingerprint`; user-data locations additionally require `--allow-user-data`. Windows system paths, volume roots, redirected/network paths (including reparse-point ancestry and substituted drive aliases), non-canonical drive-relative, dot-segment, alternate-stream, trailing-dot/space, or reserved-device-name paths, unknown/unavailable device types, and unsupported media are rejected before mutation. The worker independently revalidates those boundaries and refuses content/type/tree changes since review. `--passes` accepts 1 through 7. Output states that no recoverable backup exists and that overwriting does not guarantee physical erasure on SSD, flash, copy-on-write, or wear-leveled media. Disposable-fixture evidence on Windows Server 2022 x64: protected Windows roots were refused, content/type changes after scan-only review were refused, symlink/reparse targets were rejected, cancellation before confirmation changed nothing, and one fully confirmed disposable file was irreversibly absent afterward with zero recovery artifacts in `backup list-files`. End-to-end CLI/worker coverage now exercises redirected UNC syntax and unknown/unavailable device rejection without touching a real network device; live mapped-network-drive rejection remains unverified because the prior VM had no such device.

Elevated-helper launch errors now preserve the Windows cancellation distinction through the typed IPC connector. Unit evidence maps a cancelled UAC launch to exit `6`; a missing worker executable or a timeout waiting for worker IPC is classified as exit `5` (`blocked_by_state`) rather than an uncategorized internal failure. CLI integration evidence shows that a confirmed secure-delete review fails closed with the synthetic target and history database unchanged when the sibling worker is unavailable. Additional Windows-gated end-to-end coverage uses the `test-elevated-launch-override` feature, enabled only as a CLI test dev-dependency: `WCLEANER_TEST_ELEVATED_LAUNCH=cancelled` proves the confirmed secure-delete path exits `6` as machine-readable `cancelled` with no partial stdout, target mutation, or history database. Positive operation fixtures use the real ShellExecute worker launch path; because automated validation shells are already elevated/noninteractive, that is IPC/operation evidence rather than interactive UAC evidence. Interactive UAC acceptance/denial and real timeout behavior still require manual/disposable-machine validation because triggering real elevation prompts is intentionally not automated on the development machine.
Ctrl-C cancellation is wired into privileged target deletion and batch vendor stages. Cancellation is checked between targets/stages and before restart persistence; it cannot interrupt an already-running vendor installer or guaranteed-kernel file operation, so in-flight actions are journaled honestly and resume remains required.
`windows-apps inventory` uses native `Windows.Management.Deployment.PackageManager` enumeration and emits schema-versioned JSON separating active per-user registrations from provisioned machine packages. `--user-sid`, `--all-users`, and `--include-provisioned` expose multi-account/provisioned inventory with explicit per-query `unsupported`/`access_denied`/`error` states; `compare-accounts` reports family-level same/left-only/right-only/different active registrations and fails closed on incomplete account evidence. Real native multi-account and unsupported-OS behavior remains Windows-VM validation.
`windows-apps export` writes filtered/paged Store-app inventory in JSON, TXT, HTML, CSV, or SpreadsheetML XLS using the same HTML/control-character/spreadsheet-formula escaping rules as desktop inventory exports. Export rows include package family, bundle/optional/architecture/status, and protection-evidence metadata. Windows Server 2022 x64 read-only evidence exported TXT and XLS files successfully with a wildcard filter and row limit before the native inventory expansion.
`windows-apps remove --package-full-name <exact> [--package-full-name <exact> ...] --approve` executes typed current-user Appx/MSIX removal through the journaled elevated worker using native asynchronous `PackageManager.RemovePackageAsync`. `--all-users` plus the separate `--confirm-all-users` uses `RemovePackageWithOptionsAsync(RemoveForAllUsers)` on Windows build 17763+; the typed worker rejects any operation/plan scope mismatch or elevation as a different user. Package identity and protection/dependency state are rebound before mutation, provisioning is never deprovisioned and is before/after verified when supported, structured progress/HRESULT evidence is journaled, and `--scan-leftovers` adds a bounded read-only post-removal scan of the exact recorded install locations whose bounded summary is journaled. Real deployment evidence remains disposable-VM-only.
`windows-apps reset --package-full-name <exact> --approve --confirm-data-loss` executes the distinct current-user reset target through the journaled worker. Because inbox `PackageManager` has no reset API, execution uses fixed-path non-interactive `Reset-AppxPackage`; the result verifies that the package remains installed and records process evidence rather than claiming async deployment progress. Real reset evidence remains disposable-VM-only.
`hunter uninstall --pid <pid> [--stable-id <id>] --approve` binds a live visible window process to exactly one inventory entry and reuses the typed vendor uninstall pipeline. Ambiguous, dead, or changed targets fail before elevation.
`uninstall forced-clean` implements exact-name/exact-path cleanup without vendor launch, with optional x64/x86 registry-view filtering for exact names. An exact name with no registered install can resolve only a unique first-level exact filesystem remnant in the bounded profile/Program Files search scope; repeatable `--search-location` adds explicit first-level roots, zero/multiple matches fail closed, similar names are not selected, and `--bitness` fails closed because unregistered filesystem remnants carry no registry-view evidence. When exact name and path are both supplied, forced scan/clean cross-checks the path against the resolved inventory install location for registered entries, or requires exact folder/file/containing-folder correspondence for unregistered remnants, and fails closed on absence or mismatch rather than treating them as independent targets. Executable paths conservatively scan their containing folder only when the executable stem exactly matches that folder name. Execution is fingerprint-bound to `forced-scan` output, cancellable before mutation, and journaled through the same recovery engine. Windows-gated hermetic CLI regression coverage now drives the `/mu` exact name/path/mode/bitness scan and then fingerprint-bound `/mu --execute` cleanup through the real CLI plus bundled-worker IPC against synthetic install/profile directories; the reviewed fixture trees are removed while similarly named and user-file negative controls survive byte-identically. This exercises the real worker launch/IPC path but is not interactive UAC evidence. Resettable-VM real application validation remains required.
All remaining privileged CLI execution/resume paths now use the shared Ctrl-C cancellation token rather than a never-cancelled closure. Registry scanning now supports the same cooperative token between registry keys, including post-uninstall, forced-removal, plan, and explicit registry scans. Cancellation cannot interrupt an in-flight registry/file API call, vendor installer, or guaranteed-kernel file operation.
`backup restore-file --preview` is the read-only conflict/size review companion for selective restore; it verifies backup integrity and reports all conflicts before any restore mutation.
`backup rollback-plan --operation-id <id>` is the read-only operation-scoped Backup Manager review. It joins history with verified file/selective-registry backup catalogs, marks rollback state as pending/already-restored/conflicted/unavailable, lists exact conflicts, exposes vendor/package changes as non-reversible reinstall limits, and separately lists disaster-recovery hive backups and copy-only database backups rather than treating them as ordinary selectable leftovers. Repeat `--backup-id <id>` or `--item-key <key>` to review a subset; omit both to review every incomplete recoverable backup.
`backup rollback --operation-id <id> --confirm` executes the reviewed remainder safely. Repeat `--backup-id` or `--item-key` to restore a subset. File rollback restores only missing exact payload entries; byte-identical files are audit-completed without rewriting, and changed/recreated files or registry values are conflicts that are never overwritten. Started, completed, conflicted, and failed/unavailable rollback evidence is journaled per backup so a crash or restart leaves the remainder recoverable. Registry hive snapshots, Recycle Bin fallback receipts, copy-only browser database backups, secure erasure, process termination, vendor uninstaller actions, and Store package changes remain outside reversible leftover rollback and are explicitly reported.
`backup storage-info` read-only reports effective vault path, vault source, catalog counts (including copy-only database backups), corrupt backup counts, vault bytes, and the current storage policy surface. Verified vault backup is the default for recoverable cleanup, Recycle Bin fallback is best-effort only, there is no automatic retention timer, and manual `purge-older-than` protects active recovery sets across file, copy-only, registry-value, and hive catalogs, including backups whose rollback is started, failed, or conflicted after the source operation finishes. `purge-copy` is the typed manual purge companion for copy-only backups. `WCLEANER_BACKUP_VAULT` selects the CLI/desktop catalog vault and is passed explicitly to the elevated worker as a validated typed `--vault` argument; actual UAC cleanup use remains unverified. Relative, root, traversal, quoted, or control-character vault paths fail before access.
`browser profiles` provides the machine-readable browser/profile list used before profile-scoped cleanup or extension review, including running browser process IDs for race/policy decisions.
Operation JSON is printed before failure classification: any nested execution report with `cancelled: true` exits `6`, and any nested nonzero `failed_items` count exits `1`. This preserves machine-readable per-item outcomes on stdout while making batch failure/cancellation visible to scripts.
`uninstall execute`, `uninstall execute-vendor` and `hunter uninstall` stop with `approval_required` when the uninstaller has no digital signature. If you trust the program, add `--allow-unsigned-uninstaller`. It covers only the file as it is at that moment, and never a file whose signature is present but bad.

`uninstall execute-vendor --prefer-quiet` and `plan-vendor-batch --prefer-quiet` use documented quiet uninstall commands when present, including during elevated-worker revalidation; absent quiet metadata keeps the reviewed normal command as the fallback rather than inventing silent switches.
`uninstall plan-vendor-batch --stable-id <id> [--stable-id <id>...] [--forced-msi]` is the read-only batch review companion to `execute-vendor`. It emits exact identities, account scopes, registry views, and resolved invocation data without creating a plan or starting elevation. Duplicate, ambiguous, mixed-scope, missing, or unsafe/unsupported uninstall commands fail before review output. Forced MSI review emits the typed `/x{PRODUCT-GUID} /qn /norestart` invocation using the fixed System32/Sysnative `msiexec.exe` path and never reuses a registered `/i` repair/modify command. Local negative evidence: a batch containing Cloudbase-Init and Docker Desktop failed closed because one command resolved as repair/modify/ambiguous rather than uninstall.
Inventory wildcard matching is Unicode-character based and case-insensitive. `*` matches any sequence and `?` matches one Unicode character; prefix either with a backslash (or escape a trailing backslash) to match it literally. Unit evidence covers Unicode matching plus escaped `*`, `?`, and backslash literals.
The same machine-readable failure classification now applies to secure erasure, startup add/enable/disable/remove, browser/Windows/Office/junk cleanup, and recovery-resume execution reports. A read-only disposable junk scan was rerun after the change and still exited `0` with one automatic candidate.

`history export --format html|xls` produces escaped spreadsheet/HTML tables using the same formula and HTML escaping as inventory export.

`tools list|inspect|launch|matrix` implements the Windows Tools launcher contract. List/search and dry-run are read-only. Actual launches require explicit `--confirm-state-change` for state-changing invocations, are journaled as process-start evidence in the selected history database, and report `repair_completed: false` by design. Elevated catalog tools are brokered only as typed built-in IDs through the authenticated worker; custom user-defined tools are validated through `tools add|edit|remove`, never use the elevated worker, and are rejected when their manifests request or auto-acquire elevation. `tools matrix` is non-mutating unless explicit `--probe`/`--probe-all` launch evidence is requested. Check Disk accepts only typed read-only or explicit drive-letter `/f` or `/r` modes rather than free-form flags.

`autoruns service-set-start-type --name <service> --start-type automatic|manual|disabled --approve` changes a non-protected service start type through the typed elevated worker with original-state capture and post-change verification.

`autoruns task-set-enabled --path <path> --name <name> --enable|--disable --approve` enables or disables a non-protected scheduled task through the typed elevated worker with original-state capture and post-change verification.

`inventory remove-list-entry --stable-id <id> --approve` removes only the registry uninstall listing after identity revalidation and full-key backup; it never uninstalls the program.

`inventory rename --stable-id <id> --new-name <name> --approve` renames only the registry listing DisplayName after identity revalidation, selective backup, and post-write verification; it never modifies the program.

`inventory change`/`inventory repair --stable-id <id> [--launch]` resolve vendor modify/repair commands read-only and only spawn the unelevated vendor flow after explicit `--launch` consent.

`uninstall execute-vendor --prefer-quiet --interactive-fallback` retries only failed batch items interactively in a separate journaled operation; reboot-pending or cancelled batches are never retried.

`autoruns startup-folder-add` creates a validated per-user startup shortcut through the approval/journal pipeline; creation never overwrites an existing shortcut and reversal is deletion of the created `.lnk`.
`autoruns task-add` registers a validated at-logon scheduled task through the approval pipeline; creation never overwrites an existing task and reversal is exact unregistering.
`autoruns service-add` creates a validated Win32 own-process service through the approval pipeline; creation never overwrites an existing service and reversal is exact deletion.
`autoruns service-remove` and `autoruns task-remove` delete exact approved services/tasks after journaling their configuration or definition XML for recovery.
`browser extension-plan` is read-only and reports exact profile/record scope, managed/policy state, running-browser evidence or process-enumeration errors, blockers, and a machine-readable direct-removal versus uninstall-plus-residue-review assessment. It accepts repeated stable IDs or repeated exact `--extension-name` values with optional browser/profile/default-profile scoping; ambiguity fails closed.
`browser extension-remove` removes approved profile-owned Firefox extension metadata with copy backup, atomic extensions.json replacement, exact before/after verification, payload quarantine, separate residue evidence, and machine-readable `verified`/`verified_with_residue`/`uncertain` completion. Batch execution accepts multiple profiles; extensions in the same Firefox profile are grouped into one typed batch target that validates the complete approved ID set, takes one extensions.json copy backup, rewrites all approved records in one atomic replacement, and verifies the exact post-removal file before reporting completion. Distinct profiles remain separate journaled items. Changed metadata, duplicate/unsafe IDs, partial target resolution, managed/policy extensions, running browsers, redirected profiles, uncertain process state, and out-of-profile payloads fail closed or are reported as uncertainty. Chromium removal is refused because Secure Preferences is tamper-signed. Windows-gated hermetic CLI regression coverage drives `/be <name;name> /firefox --execute --approve` through the real CLI/worker IPC against synthetic profiles: two exact default-profile extensions and their payload files are removed in one journaled batch while the unselected extension/payload in that profile and a same-name extension/payload in another profile survive. This exercises the real worker launch/IPC path but is not interactive UAC evidence.


## Shell integration (Explorer context-menu verbs, WC-34 slice)

`wcleaner-cli shell-integration status|register|unregister` manages per-user Explorer context-menu verbs. Registration writes `HKCU\Software\Classes\*\shell\WCleaner.ForcedScan` and the same key under `Directory`, with `MUIVerb` = "Analyze with WCleaner", an icon reference, and a `command` subkey whose default value launches `wcleaner-cli.exe uninstall forced-scan --path "%1"` — a read-only analysis entry point, never a destructive default action. It also writes `HKCU\Software\Classes\exefile\shell\WCleaner.MonitorInstaller`, with `MUIVerb` = "Monitor installation with WCleaner" and command `wcleaner-cli.exe trace monitor-installer --installer "%1"`, so executable installers can enter the broad monitored-capture path directly from Explorer. The verbs share registration/removal safety checks: foreign WCleaner-key owners are refused rather than overwritten, WCleaner-owned registrations update idempotently, and removal verifies every verb absent.

Design decisions:

- Current-user HKCU only, by design unelevated: these verbs are per-user shell preferences, and elevating would write the wrong user context. This is least-privilege-correct rather than worker-routed.
- Registration refuses to overwrite foreign keys not owned by WCleaner (exit 4); unregistration likewise refuses foreign keys, so third-party verbs can never be deleted or replaced.
- WCleaner-owned verb keys are also shape-checked before mutation. Only the exact registered shape — `MUIVerb`/`Icon` plus one `command` subkey with only a default command value — may be updated or removed. Unexpected foreign values or subkeys inside the WCleaner verb cause registration/removal to refuse rather than recursively deleting or overwriting foreign shell data.
- Both mutations verify post-state and are idempotent for WCleaner-owned keys (path updates re-write cleanly).
- A direct full MSI uninstall invokes the installed CLI as `shell-integration unregister --approve` in the uninstalling user's context before payload files are removed. Major-upgrade removal is explicitly excluded so opt-in verbs survive a successful upgrade and continue to match the same installation path. The action is non-vital so a foreign-shape refusal cannot roll back product removal; the lifecycle harness treats surviving verbs as evidence failure. This covers only the uninstalling user's HKCU hive. Opt-in registrations in other user profiles remain a documented multi-profile gap, not silently claimed away.

Live evidence (Windows Server 2022 x64, before the exact-shape hardening): status reported absent before; `register` without `--approve` exited 3; `register --approve` wrote both forced-scan class verbs with post-write verification; reg.exe independently confirmed `MUIVerb`="Analyze with WCleaner" and the exact command line including the `%1` placeholder; invoking the registered command pattern against a fixture directory resolved `target_kind: exact-path` as a read-only scan; a planted foreign key (pointing at notepad) caused both register and unregister to refuse with exit 4 while the foreign key survived untouched; `unregister --approve` removed both verb keys verified absent afterwards — exact reversal with no residue. The newer monitored-installer exefile verb uses the same registration implementation and is unit-tested for exact target classes and quoted command construction, but its registry write/removal has not yet been reverified on a resettable VM.

The committed reproducible end-to-end evidence path is `validation/picker/shellintegrationtest.py` plus the ignored Rust integration test `shell_integration_round_trip_preserves_foreign_handlers` in `apps/cli/tests/shell_integration.rs`. Both are explicitly for a resettable Windows validation machine because they temporarily write real per-user Explorer verbs. They cover approval refusal before mutation, registration, invocation of the registered forced-scan command shape against a synthetic exact-path fixture, preservation of adjacent foreign handlers, refusal to recursively remove foreign nested shell data, verified removal, and post-removal foreign-handler survival. They have not been run on the current commit from this Linux workspace.

Still unverified: actual Explorer shell UX (right-click rendering, icon resolution, monitored-capture progress/failure presentation) requires interactive desktop validation; exact-shape hardened register/unregister evidence on a resettable VM; monitored-installer registry write/removal evidence on a resettable VM; verb placement for `.lnk` shortcuts and MSI-advertised shortcuts; MSI/package monitoring beyond direct executable launch; GUI-first launch rather than CLI scan. Kernel ETW capture requires an administrative capture context. The CLI now routes a non-elevated monitored-installer launch through the authenticated typed worker/UAC handoff described below, but the actual interactive UAC prompt and Explorer end-to-end experience have not been validated on this VM.

## Traced uninstall (WC-53 slice)

`trace logs` lists installed trace logs from the local trace library
(`%LOCALAPPDATA%\WCleaner\TraceLibrary` by default), including trace architecture in machine-readable summaries. `--query <text>` performs a case-insensitive substring search over log id, display name, product id, and version before the same machine-readable list output. `--export txt|html|xls
--output <path>` writes the list through the shared escaping exporters
(verified live in all three formats; `--export` without `--output` exits 4). `trace plan-uninstall
--log-id <id>` is read-only: it decodes and revalidates the versioned log,
shows exactly which records would become deletion targets for the selected
`--mode complete|advanced|custom`, and emits bounded `catalog_match` review
evidence using the log's product/display/version and trace architecture.
Review records carry machine-readable operation and file/registry target
identity so individual custom choices can be reviewed before approval.
`--select <sequence>` may be repeated or comma-separated with `--mode custom`;
without `--select`, custom planning remains read-only review output and implies
no deletion consent. `trace execute-uninstall --log-id <id> --approve`
executes only the deletion targets selected by the mode/sequence rules through
the shared journaled engine (backup before mutation, quarantined recovery
data). Both plan and
execution also accept `--log-name <exact display name>`; exact-name resolution
is case-insensitive but must identify exactly one log. `--database` uses the
standard history default unless explicitly overridden.

Safety semantics:

- Uninstalling removes what the installer created. Default `complete` mode
  executes only `Create` records with `Automatic` disposition; `advanced` and
  exact per-record `custom` selection may execute reviewable `Create` records
  after the mode-specific consent rules below. `Modify`/`Delete`/`Rename`
  records describe pre-existing state and are never automatically reverted.
  They are listed as review records for manual inspection.
- Capture incompleteness is review evidence, not proof that captured records
  are wrong: lost events mean uninstall coverage may be incomplete, so records
  from an incomplete capture are `RequiresReview` rather than automatic and
  are executable only in `advanced`/explicit `custom` review flows. A
  `RecordIncomplete` record is itself unreliable and remains `Blocked`.
- `Blocked` and unresolvable-scope records refuse the whole execution (exit 5)
  rather than guessing. `--select` outside custom mode, unknown sequences, and
  custom-selected records that are not executable `Create` records fail closed
  with exit 4 before mutation.
- Trace records are treated as data, never instructions: scoped paths are
  re-resolved against this machine's own scope roots, relative-path components
  are revalidated (no empty/`.`/`..` segments), and deletion goes through the
  same approval, backup, and journaling pipeline as every other mutation.
- Execution requires `--approve` (exit 3 otherwise). Cross-machine logs keep
  working because placeholders, not absolute capture-machine paths, are
  resolved at execution time. Selected targets execute deepest-first, with
  values/files before containing registry keys/directories at the same depth,
  so child items are backed up before any container mutation can make them
  meaningless.

Live evidence (Windows Server 2022 x64, elevated, synthetic fixture logs):

- Registry-only log: planned correctly, execution without `--approve` exited 3,
  execution with `--approve` deleted the seeded key (journaled, registry backup
  id recorded), and `backup restore-registry` round-tripped the key.
- Mixed file/directory/registry log (4 automatic `Create` records, 1 `Modify`
  review record): all 4 targets completed. Negative controls passed: the
  unrelated file `unrelated-keep.txt` in the same parent directory survived,
  and the review record's pre-existing registry value (`ExistingApp` `Setting`)
  was untouched. File targets were quarantined recoverably, not hard-deleted.
- Unresolvable-scope log (`<CUSTOM>` scope): execution refused wholesale with
  exit 5 (`blocked_by_state`) rather than guessing.
- Mode selection: `--mode custom --select 1` removed only the selected record
  (unselected file, directory, and registry targets survived); custom execution
  without `--select` exits 4, while read-only custom planning without
  `--select` is allowed solely to review selectable record identities.
  `--mode advanced` completed the remaining automatic and
  review-flagged `Create` records — except shared-resource records: broad
  mode consent is not item-specific ownership evidence, so `shared_resource`
  or `SharedModification` records stay review-only in every mode and execute
  only through exact per-record custom `--select`. Default `complete` mode
  executes only `Automatic` records. `Modify`/`Delete`/`Rename` records of
  pre-existing state are never executed in any mode. Regression matrix on a
  fixture with automatic, shared-review, and low-confidence-review creates:
  complete executed 1 (both review records survived), advanced executed 2
  (the non-shared low-confidence create executed while the shared resource
  survived), custom `--select` removed only the explicitly selected record.

- Reconciliation of later modifications (before any mutation): a file whose
  content no longer matches its capture-time `post_capture_file_sha256`
  metadata is treated as user-modified and moved to review, never deleted;
  a traced directory containing files the trace never recorded creating —
  or files reconciled as user-modified — is itself moved to review with
  examples rather than deleting protected data through recursion. Directory
  inspection is part of the mutation safety boundary rather than a best-effort
  listing: it has no shallow-depth hole, and enumeration errors or the
  5,000-entry safety cap produce `directory_enumeration_uncertain` review
  evidence instead of silently treating unseen content as absent. Regression
  coverage proves a user file nested 12 levels deep still protects its traced
  parent directory while an exact traced child does not count as untraced.
  Recursive registry keys use the same ownership boundary: before deletion,
  live descendant keys and values are enumerated up to a 5,000-key cap; any
  unselected/post-install item, enumeration error, or truncation moves the
  registry key to `registry_key_contains_unselected_items` or
  `registry_enumeration_uncertain` review rather than recursively deleting
  unknown or unselected state. Records without hash evidence use
  existence/identity revalidation only — a documented conservative limitation.
  Verified live: an exact-content file was
  deleted, a byte-modified file survived with `content_changed_since_capture`,
  and a directory containing an untraced user file survived with
  `directory_contains_untraced_files` while the traced registry key was
  removed in the same run. Windows-gated hermetic CLI regression now drives
  `trace plan-uninstall` and `/tu` through the real
  CLI/worker IPC against a synthetic library: the unchanged hash-matched file
  is deleted and journaled, the byte-modified file is reconciled to
  `content_changed_since_capture` and survives, and an unrelated control file
  survives. This exercises the real worker launch/IPC path but is not
  interactive UAC evidence.
- Post-execution residue verification: every executed target is re-checked on
  the live machine after the run; `post_execution_residues` lists any that
  still exist (for example locked files deferred for restart), with registry
  verification errors conservatively reported as residues rather than assumed
  gone. Verified live: clean run reported `residue_count: 0`.
- Partial outcomes are machine-readable per item: execution output includes
  `items` with the exact target, journaled state, error payload when failed,
  and recovery `backup_id` when mutation completed. Those backup IDs connect
  directly to the generic read-only `backup rollback-plan` and confirmed
  `backup rollback` workflow. Windows-gated hermetic end-to-end regression
  coverage exercises a locked-file partial traced uninstall, distinct
  completed/failed/review outcomes, and exact file+registry rollback through
  the real CLI/history/vault path.

Real captured installer traces now have live end-to-end evidence in the
capture-run section below. The desktop Tracing logs module now includes validated
trace detail inspection, archive import/export, rename/icon/delete management,
monitored-installer launch/cancellation, and a two-click complete-mode traced
uninstall action. Advanced/custom desktop selection and all interactive Windows
desktop validation remain incomplete.

## Integrated vendor+trace uninstall

`uninstall execute --traced-log <log-id>` combines the two pipelines into the
full Revo-style flow: the vendor uninstaller runs first through the journaled
engine, then post-uninstall cleanup uses the trace log's reconciled automatic
records instead of heuristic leftover scanning. Every traced target is
revalidated against live machine state before mutation: files whose content no
longer matches the capture-time SHA-256 are treated as user-modified and never
automatically deleted, traced targets that are live directories holding files
the trace never recorded are moved to review (never executed), and a notice is
printed whenever reconciliation withdraws targets. Deletion order is
deepest-first so child files/values are quarantined before parent directories
or registry keys. The heuristic scan still runs for reporting, but its
candidates are deliberately not merged into mutation in this slice: they are
only known after the vendor uninstaller has already run, and heuristic
ownership evidence is weaker than trace evidence. `--traced-mode` therefore
controls trace-record execution only; it is not implicit consent to delete
scan-derived guesses.
`--traced-mode complete|advanced` (default complete) selects the evidence
mode; custom per-sequence selection is only expressible through
`trace execute-uninstall`. Verified live on Windows Server
2022 x64 with a real ETW capture of a synthetic installer: vendor uninstall
completed, all four traced install artifacts were removed, and a user-created
file inside the install directory survived (negative control). With the
capture-layer registry creation inference, installer-created registry keys and
values classify as Create/Automatic and are removed automatically too: the
end-to-end verdicts were execute exit 0, install files removed, the created
HKCU key removed, user data preserved. Redacted `<UserSid>` identities in
imported or captured logs are re-resolved to the current session user at
planning time and translated to hkcu shorthand, which is exactly the per-user
hive the worker safety boundary accepts; other users' hives can never be
targeted because resolution only ever substitutes the current user.

## Free-space privacy wipe (WC-65 slice)

`wipe free-space --drive C: --confirm-irreversible [--passes 1-3]
[--max-fill-mb <cap>] [--min-free-mb <margin>] [--allow-removable] [--scan-only]
[--progress]` overwrites currently unallocated volume space by allocating and
zero-filling a temporary file, then removing it. `--scan-only` is the
non-destructive review companion: it probes only the explicitly selected volume,
reports media type, free/total bytes, machine account scope, pass count, caps,
margin, workspace, blocking reasons, proposed changes, and honest limitations,
and creates neither a history database nor a worker operation. It cannot be
combined with `--confirm-irreversible` or `--progress` (exit 4). Safeguards
and honest semantics:

- Fixed volumes only by default; network/CD/RAM-disk/unknown volumes are
  refused (exit 5), removable media require explicit `--allow-removable`.
  Substituted or otherwise redirected DOS-device aliases are not treated as
  volume roots; select the backing fixed or removable volume explicitly.
- A configurable minimum free-space margin (default 1024 MiB) is enforced for
  every write decision; the run refuses to start unless free space is at least
  twice the margin. Concurrent system writes can still change actual free
  space. `--confirm-irreversible` is required (exit 3 otherwise).
- A kernel-named mutex keyed to the normalized volume root admits only one
  live wipe per volume across processes/sessions; concurrent runs are refused
  before workspace recovery or mutation, and crash/power-loss release is exact
  without stale lock-file ownership guessing.
- Cancellation stops between chunks (exit 6). Successful passes flush the
  fill file to the filesystem before removal. A pass is not reported complete
  or cancelled until the fill file it exclusively created has been removed;
  cleanup failure is reported as an operational failure rather than hidden.
  The workspace must be a real directory rather than a link/reparse point and
  is held open without delete sharing while in use to resist replacement; fill
  files are created exclusively without write/delete sharing, and a
  pre-existing object at the fill path is never removed because creation
  failed. Fill files abandoned by hard interruption are recovered on the next
  invocation only when they match this tool's strict canonical
  `WipeFill-<pid>-<pass>.tmp` shape and are plain files. Ambiguous entries are
  skipped and reported rather than guessed. Final output includes
  `workspace_removed` and `workspace_cleanup_error`;
  preservation of ambiguous or foreign workspace entries is explicit rather
  than hidden.
- Output states the honest limitations: no physical erasure guarantee on
  SSD/flash/copy-on-write/wear-leveled media; snapshots, shadow copies,
  backups, and journaling may retain copies; live files are never deleted —
  only unallocated space is overwritten.
- `--progress` opts into newline-delimited JSON events on stdout:
  `wipe_started`, `pass_started`, `pass_progress`, `pass_finished` or
  `pass_failed`, `wipe_finished` or `wipe_failed`, and one final `result` event
  containing the normal result object. The first chunk always emits progress
  and later progress is throttled; the CLI forwards only newline-complete
  events. `estimated_free_bytes` is an estimate because concurrent system
  writes can change volume free space. Without `--progress`, stdout remains
  the single final JSON document. In both output modes the result carries the
  worker's `wipe_failure` detail when a pass cannot complete, and failed items
  remain a non-zero operational outcome rather than success.

Live evidence (Windows Server 2022 x64): earlier C: fixed-volume validation
covered exit 3 without `--confirm-irreversible`, exit 4 for a nonexistent
drive, a 16 MiB capped pass, and recovery of a synthetic stale fill file. A
later disposable 512 MiB virtual NTFS fixed volume validated the acceptance
shape directly: exit 3 without confirmation; low-space exit 5 before mutation;
two passes each wrote exactly 5 MiB for a non-multiple-of-the-8-MiB-chunk cap;
a live file hash remained byte-identical; a synthetic 4 MiB stale fill file
was recovered on the next run; Ctrl-Break exited 6 with the 511,705,088-byte
in-flight fill file removed immediately; and a loopback mapped network drive
was refused with exit 5 without creating the host workspace. Fill-file
cleanup removed the temporary payload; one 4 KiB volume-free-space delta
remained as filesystem metadata noise. Disposable virtual media, VHD files,
network mappings, and mount state were removed after validation. A separate
disposable expandable 3 GiB NTFS volume validated `--progress`: a 2 GiB
capped pass emitted ordered `wipe_started`, `pass_started`, two machine-parseable
`pass_progress` events, `pass_finished`, and one final `result` event with
exactly 2,147,483,648 bytes written; Ctrl-Break emitted progress plus a
cancelled `pass_finished` and `result`, exited 6, and left no workspace/fill
files. The same fixture proved default stdout remains one final JSON object
when `--progress` is absent.

The free-space wipe now executes as a typed journaled elevated-worker
operation instead of direct unjournaled CLI mutation. The approved plan carries
the exact drive, pass count, fill cap, free-space margin, and removable-media
permission; request validation rejects widened caps or wrong modules. The
worker writes bounded newline progress events for the CLI bridge, polls a typed
per-operation cancellation marker between chunks, always removes its fill file,
and reports explicit `cancelled` results. The engine now treats worker-reported
cancellation as an interrupted item plus cancelled operation rather than a
completed success. Disposable 6 GiB expandable NTFS validation on Windows
Server 2022 x64 proved: two 5 MiB capped passes completed one journaled typed
`FreeSpaceWipe` item with the operation `completed`; progress emitted ordered
NDJSON events plus one result; Ctrl-Break after `pass_started` exited 6, stopped
after 411,041,792 bytes, removed every fill file, journaled the item
`interrupted` and operation `cancelled` rather than completed; and the live
negative-control file hash remained unchanged. A separate disposable fixed
512 MiB NTFS run reached the real full-volume margin rather than the test cap:
it wrote 514,498,560 bytes, stopped with `margin-reached`, completed the
journaled operation, and left no fill workspace. Disposable media and mount
state were removed after validation. Separate disposable-volume evidence showed
that a VSS shadow copy retained a deleted control file byte-for-byte after free
space was overwritten, directly validating the honest snapshot limitation.

The worker now creates the operation progress state exclusively and holds that
file handle rather than reopening a replaceable path for every event;
pre-existing state is left intact and fails closed. The
guarded disposable-volume acceptance harness in
`validation/wipe/disposable_volume_safety_test.py` covers scan-only review,
missing confirmation, exact capped passes, live-control preservation, strict
stale-fill recovery, ambiguous-workspace-entry preservation, and
redirected-workspace refusal when run manually on a label-verified disposable
Windows volume. It is not a host test and must never be pointed at production
data.

Remaining WC-65 boundaries: physical removable media, SSD/TRIM behavior, true
machine power loss, and cancellation inside a single very large chunk/write
syscall remain unvalidated; overwriting unallocated space is not an absolute
erasure claim.

## Trace library management

`trace rename --log-id <id> --display-name <name>`, `trace delete --log-id <id>
--confirm` (exit 3 without confirmation), `trace set-icon --log-id <id> --path
<png-or-ico>`, `trace clear-icon --log-id <id>`, `trace export --log-id <id>
--output <path> [--zip|--text|--html]`, and `trace import --archive <path>`
manage the local immutable trace library. With no format flag, `trace export`
writes the canonical JSON archive; `--zip` writes the multi-file zip archive,
while `--text` and `--html` write human-readable reports that are not import
formats. Import chooses zip decoding from a case-insensitive `.zip` suffix and
rejects oversized files before reading them into memory. Machine-readable export
output includes both the legacy `zip` boolean and an explicit `format` value.
Verified live: rename/export/delete/reimport round-trip preserving all 6 records
of a captured log; the new query/text/icon/negative-validation surface is covered
by Windows-targeted end-to-end CLI fixtures but has not been rerun interactively
on a Windows VM in this Linux session.

## Monitored installer launch (WC-50/WC-53 integration slice)

`trace monitor-installer [--log-id <id>] [--display-name <name>]
[--product-id <id>] [--exclude-file-root <dir>]
[--exclude-registry-root <hive\path>] [--exclude-process-name <name>]
[--exclude-process-path <exe>] [--include-process-path <exe>]
--installer <exe> [args...]` is the product-facing monitored-setup entry
point. It generates a collision-resistant `monitor-<millis>-<pid>` log id when
none is supplied, derives the display name from the installer file stem when
none is supplied, and invokes the same capture implementation as
`trace capture-run` with broad capture, installer-process scoping, and
descendant inclusion fixed on. This removes the need for an operator or shell
verb to invent a log id or know install roots in advance. Optional exclusion
filters remain conversion-time noise controls only; raw capture artifacts can
still contain those events. Each `--exclude-process-path` value matches one
exact process image path rather than a name prefix, while repeatable
`--include-process-path` adds exact observed process images, including images
outside the installer tree, to conversion; descendants of those images follow
the fixed descendant-inclusion mode, exclusions win, and records admitted
solely by the inclusion remain review-only evidence. The command itself remains
synchronous and console-bound. The desktop Tracing logs module now launches the
bundled CLI on a background worker and exposes a cancellation request that uses
the durable capture-control path without reporting cancellation as success. That
zgx surface is compile-checked only; it does not yet show real-time capture
progress or pause/resume controls, and interactive Windows desktop/UAC validation
remains missing. Explorer integration still launches the console-bound CLI
directly.

Kernel ETW capture requires an administrative capture context. In an elevated
CLI the capture executes in-process. In a non-elevated CLI (or with the hidden
support/test flag `--use-elevated-worker`) the CLI canonicalizes the installer
and artifact root, hashes the installer, and sends one exact
`RunMonitoredInstallerCapture` typed operation through the existing
authenticated worker IPC flow. The approved data is the full capture spec:
installer path, SHA-256, arguments, artifact root, session name, broad/scope
mode, exclusion filters, exact process include/exclude image paths,
process-scope mode, and descendant inclusion. The worker revalidates the exact
approved spec, canonical path identity, and hash; the capture layer then pins
the installer open with read-only sharing and pins the artifact directory open
without delete sharing while capture and handoff writes occur. A changed
installer, non-canonical/rebound path, reparse-point artifact root, preexisting
handoff, malformed spec, or mismatched typed target fails closed before
launch/mutation. The worker writes a durable schema-one
`monitored-capture.json` handoff; the unelevated parent bounds it at 256 MiB,
checks the schema version, and treats all records as untrusted data before
normalization and immutable trace-library install. The handoff is integrity-
meaningful product evidence, not authorization for later mutation. The actual
interactive UAC prompt has not been validated because this session is already
elevated; the forced worker path was validated end-to-end.

Live validation on Windows Server 2022 x64 used a copied PowerShell executable
and disposable script through `trace monitor-installer`. The generated log id
`monitor-1797261572786-6952` installed successfully after a complete zero-loss
6,095-event capture; the display name was derived as `wcmonfixture`; the
installer process resolved exactly once; and the archive contained the
intended LocalAppData directory/file and redacted `HKEY_USERS\<UserSid>`
registry key/value records. Installer-internal PowerShell script-policy probe
files were also captured as honest process-attributed evidence. A path-shaped
custom log id (`../bad`) was rejected with exit 4 before any capture or
installer launch. The disposable files, key, executable copy, and
trace-library log were removed after evidence capture.

Elevated-worker handoff validation on the same platform used a forced worker
`trace monitor-installer` run of `cmd.exe` writing a disposable LocalAppData
directory/file and a child `reg.exe` HKCU value. The run installed
`monitor-1797264219990-9864` after a complete zero-loss 757-event capture; the
installer process resolved exactly once; output contained 4 records (2
automatic, 2 review), one post-capture file hash, `elevated_worker: true`, and
the worker-handoff conversion note. The archive carried portable
`<LOCALAPPDATA>` identity for the directory/file, redacted
`HKEY_USERS\<UserSid>` registry identity, and distinct exact process
attribution for `cmd.exe` and `reg.exe`. A direct elevated regression run
(`monitor-1797264334945-5432`) also remained complete zero-loss with the same
portable records after installer/artifact pinning. Unit evidence covers exact
approved-spec validation, changed-installer-byte refusal, installer write and
rename denial while pinned, and artifact-directory rename denial while pinned.
This validates the typed worker path and local regression path, not the real
interactive UAC prompt, interactive Explorer UX, a resettable-VM shell verb, or
MSI/package launch coverage.

## Capture-run install tracing (WC-50/WC-53 integration slice)

`trace capture-run --log-id <id> --display-name <name>
[--scope-root <dir> | --broad-capture] [--registry-scope <hive\path>]
[--artifact-root <dir>] [--post-install-capture-seconds <0..=3600>]
[--product-id <id>] [--exclude-file-root <dir>]
[--exclude-registry-root <hive\path>] [--exclude-process-name <name>]
[--exclude-process-path <exe>] [--include-process-path <exe>]
[--scope-process-pid <pid> | --scope-to-installer]
[--scope-include-descendants] --installer <exe> [args...]`
starts a journaled ETW capture session, launches the installer, waits for it,
stops and parses the capture, converts scoped records into a validated
normalized trace (deduplicated, post-capture SHA-256 hashes attached,
non-executable process id/sequence/start-time/image-path attribution metadata
preserved with privacy-scoped image paths), and installs it as an immutable
trace-library log ready for `trace plan-uninstall` / `trace execute-uninstall`.

Conversion honesty rules:

- File records outside `--scope-root` are excluded (counted, never guessed).
  Kernel device paths resolve through the capture-lifetime volume-identity map
  journaled at capture start, observed during the session, and conservatively
  merged with the stop/inactive-boundary mapping — not the machine's parse-time
  mounts. Paths whose device identity was never observed or changed to a
  conflicting mount during capture remain unresolved loss evidence rather than
  being resolved against the wrong volume. Direct network paths normalize
  between kernel `\Device\Mup\`/redirector identity and canonical UNC
  identity, including mapped network-drive redirector/session components;
  records expose the unified canonical UNC identity rather than transient
  drive-letter spelling.
- Created directory targets use post-capture live-state verification for the
  portable `is_dir` bit because kernel file mutation events do not carry a
  reliable final object type. Absent or already-replaced paths remain
  file-shaped rather than guessed as directories.
- Registry records are included only inside `--registry-scope`; `HKCU` is
  translated through the current user SID for kernel-identity matching, and
  hive forms are canonicalized to portable `HKEY_USERS`/SID-redacted form.
  Multiple explicit registry roots currently fail closed rather than silently
  dropping all but the first root; use broad capture for installer-wide
  monitoring.
- `--broad-capture` removes the need to know the install root or registry
  roots before setup starts. It is mutually exclusive with explicit file and
  registry scopes and requires `--scope-to-installer`, so the machine-wide
  conversion input is still restricted to the launched installer process tree
  before records enter the library. Portable file records are retained only
  when their canonical identity is beneath the System32, Windows, Program
  Files, ProgramData, or current-user profile scope mappings; other fixed or
  unmapped locations are counted and excluded rather than embedded as
  machine-specific instructions. Registry records are retained only beneath
  HKLM, the capturing user's SID-redacted hive, or non-SID custom hive mount
  names; other users' and service-shaped SID hives are counted and excluded.
  Broad capture is attribution-based, not a claim that installer-internal
  noise is absent: PowerShell/launcher self-writes and installer-caused
  system-settings mutations are faithfully captured and can be filtered with
  the existing exclusion flags. External brokers or services outside the
  observed process tree remain unresolved capture-coverage gaps.
- `--post-install-capture-seconds` keeps capture active for a bounded
  wall-clock window after installer exit so the operator can launch the
  installed application once. With an explicit `--scope-root`, conversion
  additionally includes processes whose executable image is inside that root.
  With `--broad-capture`, conversion uses a narrower inference boundary: a
  post-install process is included only when its exact executable image was
  created or modified by the installer process tree and the process started
  after the observed installer exit. It does not open the trace to unrelated
  system images merely because they write in or run from the same directory.
  The window is at most 3600 seconds.
- `--artifact-root` chooses the capture artifact directory. While a capture is
  running, `trace pause-capture --artifact-root <dir>` and
  `trace resume-capture --artifact-root <dir>` write exactly one durable
  pause/resume request after validating the active/paused session state.
  `trace cancel-capture --artifact-root <dir>` accepts either active or paused
  state, stops kernel capture, terminates the monitored installer process tree
  where still running, and exits through the machine-readable cancelled class
  rather than producing a successful trace archive. The capture owner consumes
  one request at a time so ETL segment accounting and cancellation state remain
  exact; a second pending request fails instead of overwriting the first.
  Cancellation is not rollback: mutations already completed remain operator
  recovery evidence, and brokers/services outside the monitored process tree
  are outside the termination guarantee.
  If the capture owner dies before finalization, `trace reconcile-capture
  --artifact-root <dir>` reconciles the interrupted journal: it stops only the
  journaled WCleaner-generated ETW session when still running, preserves
  partial artifacts, and marks the capture cancelled/discard rather than
  treating it as a complete trace. Foreign or malformed journal session names
  fail closed without mutation.
- Installer arguments are trailing positional arguments. Put `--installer`
  last; values after it are passed directly to the installer argv without a
  shell, including hyphen-prefixed installer flags.
- Rename destinations convert to created artifacts (correct for uninstall);
  the source path is kept as metadata evidence.
- Exclusions and process scoping are conversion-time filtering only: raw
  capture artifacts remain system-wide. `--scope-process-pid` restricts
  converted records to the installer process tree with fail-closed root
  resolution — an unobserved start or reused pid yields zero scoped records
  with explicit reasons in the output rather than attribution guesses, and
  parent-child inference never crosses an observed token privilege boundary.
  Repeatable `--include-process-path` requires `--scope-to-installer` or
  `--scope-process-pid` and additively monitors exact process images observed
  to start during capture, including images outside the installer tree. It is
  not a wildcard or name-prefix rule. Descendants of included images are
  admitted only when descendant inclusion is enabled, explicit process
  exclusions still win, and an unresolved/ambiguous primary process root stays
  fail-closed. Records admitted solely through this option carry
  `capture_process_include_option=exact-image-path` provenance and normalize as
  low-confidence review items because another concurrent instance of the same
  image cannot be distinguished from the requested process evidence. Process
  inclusion expands only process attribution; it does not weaken the explicit
  file/registry target scope or broad-capture portable-identity filtering.
- Capture completeness propagates: incomplete/cancelled captures mark every
  record with `CaptureIncomplete` and `RequiresReview` through the
  normalization pipeline. This preserves honest coverage semantics while
  keeping accurately captured creation records available to advanced/custom
  review execution; complete-mode automatic execution still refuses them.
  Individually incomplete records remain blocked. Pause gaps are explicit:
  output reports `paused_events_excluded` and conversion notes when pause
  boundaries removed buffered system-wide events.
- Exclusion flags are conversion-time filters only. They omit matching file,
  registry, exact process-image-path, or process-name records from the
  normalized trace, but raw ETL/XML capture artifacts are system-wide and can
  still contain the excluded events; artifact retention remains a
  privacy-sensitive operator decision. Exact path exclusions and inclusions
  accept at most 64 absolute paths each, reject wildcards/control characters,
  and exclusions take precedence over inclusions.

Live evidence (Windows Server 2022 x64, elevated, synthetic Rust installer):
a real kernel ETW capture (1,867 events) of an installer writing two files,
a directory tree, and a registry value produced a validated log with exact
file Creates as automatic targets and write-modify records correctly marked
`MissingBeforeState` review items. `trace execute-uninstall` then removed
every automatic target with zero residues while leaving review-only records
unexecuted. Follow-up capture-layer opcode/disposition fixes made scoped
registry extraction work end to end: the created `HKCU` key and `InstallDir`
value classified as `Create`/`Automatic`, and integrated vendor+trace uninstall
exited 0 with install files removed, the created key removed, and a user-created
file inside the install directory preserved as a negative control.

Broad monitored-installer validation on the same platform used
`--broad-capture --scope-to-installer --scope-include-descendants` with a
synthetic PowerShell installer that wrote disposable files beneath Program
Files, ProgramData, and the current user's LocalAppData; wrote unique HKCU
and HKLM keys; created a child `cmd.exe` file write; and also wrote a
negative-control tree at `C:\WCBroadOutside...` outside every portable scope.
An independent pre-started noise writer wrote ProgramData and HKCU noise
during the same capture. Kernel completeness was `complete` with zero lost
events/buffers across 11,839 events; the installer root pid 9108 resolved
exactly once. The installed archive contained 26 records (14 automatic, 12
review), including all three intended portable file locations, the HKCU key
as `HKEY_USERS\<UserSid>`, the HKLM key, and the child write attributed to
`<SYSTEM32>/cmd.exe` pid 3368. The outside-root tree and independent noise
were absent; exactly 3 records were counted as excluded because they were
outside supported portable scope/machine-independent registry identity. The
archive installed successfully in the trace library, proving validation did
not reject the broad portable output. The three install-root directory records
round-tripped as `is_dir: true` through post-capture live-state verification
while file payloads remained `is_dir: false`. Raw input-wide loss
remained explicit:
8 file and 3 registry mutation events could not be conservatively correlated
or carried no key name. Installer-internal PowerShell profile/cache writes
were also captured, demonstrating that broad capture is faithful
process-attributed evidence rather than a semantic installer-only filter.
The fixture files, registry keys, and library log were removed after evidence
capture. A narrow-scope regression capture in the same build remained
complete with zero loss across 5,076 events and produced the expected 4
records (3 automatic, 1 review) with zero skipped records.

Nested installer validation on the same platform used `trace capture-run
--scope-to-installer --scope-include-descendants` with a synthetic
`cmd.exe -> powershell.exe -> powershell.exe/cmd.exe` installer chain launched
from the elevated CLI validation process (high integrity level) and an
independent pre-started noise writer triggered during the same capture. Kernel
completeness was `complete` with zero lost events/buffers across 14,642 events;
the process-scope root resolved exactly once. The validated log contained 11
records (7 automatic, 4 review): parent, child, and grandchild file creates plus
their event-level modify review records, the synthetic registry key/`InstallDir`,
and the child-created `ChildValue`. The unrelated writer's `noise.txt` existed
inside the scope root after the run but was absent from every normalized record.
Exported attribution metadata distinguished the parent PowerShell writer
(process id 8988, sequence 10788), child PowerShell writer (process id 5324,
sequence 10789), and grandchild `cmd.exe` writer (process id 9464, sequence
10790), each with exact process-start-time evidence and privacy-scoped image
paths such as `<SYSTEM32>/cmd.exe` and
`<SYSTEM32>/windowspowershell/v1.0/powershell.exe`. Input-wide unresolved file
and registry mutation counts remained visible in conversion notes (8 and 5),
and the disposable tree/registry/log fixtures were removed after evidence
capture. This validates synthetic same-token elevated process-tree capture and
unrelated-write exclusion through the product integration; it does not cross a
UAC/service privilege boundary. Real vendor/MSI installer qualification,
privilege-changing installer brokers, reboot/power-loss boundaries, broader
resource tuning, and mounted/removable media qualification remain open.

## Installer package build

`installer/build.ps1` builds the x64 MSI from the explicit locked-lockfile
`x86_64-pc-windows-msvc` release target and requires exactly WiX 6.0.2 so
the open-source-licensed tool version is reproducible and a WiX 7+
commercial-EULA tool is not used silently. Install that tool version with
`dotnet tool install -g wix --version 6.0.2` using the normal NuGet source
configuration. Signed output is the default contract: signing requires an
explicit `-SignCertThumbprint` naming one usable CurrentUser code-signing
certificate. The build never guesses a certificate; unsigned output requires
explicit `-AllowUnsigned` consent and must never be published as an update
artifact. `-TimestampUrl` adds RFC3161 timestamping for production signing.
`-SignCertThumbprint` cannot be combined with `-AllowUnsigned`, and a
timestamp URL without a signing thumbprint is rejected rather than ignored.
Cargo, signing, and WiX exit codes are hard failures; a WiX zero exit without
a non-empty MSI is also a failure rather than a successful build claim. Prior
MSI/WiX outputs are removed before compilation so stale artifacts cannot pass
validation, and a failed production MSI signing attempt removes the unsigned
MSI rather than leaving it as a misleading output. The built MSI is then
inspected read-only for product version, stable UpgradeCode,
the deferred SYSTEM `update complete` custom action, the deferred user-context
`shell-integration unregister --approve` removal action, correct uninstall-only
sequencing before payload file removal, and exactly the three expected
non-empty payload file rows before the MSI itself is signed.
Payload executables are validated as x64 PE images before packaging, and the
pinned certificate is rejected when it lacks a private key or is outside its
validity period. The generated `installer\bin` staging directory is recreated
before each build so stale executables cannot enter validation or packaging.
If that path is a junction or symlink, only the reparse-point link is removed;
recursive deletion never crosses into its target. The stamped WiX source is
removed even when compilation or validation fails. The MSI version is derived
from the numeric three-part workspace crate version.
`python scripts/check_installer_authoring.py` validates these authoring and
failure-propagation invariants in CI, and `python scripts/test_installer_authoring.py`
runs mutation negative controls for unsafe downgrade, ownership, repair,
registry, payload, and broad-removal authoring changes. CI also installs the
pinned WiX tool and builds an unsigned smoke MSI without installing or
publishing it; that is compile evidence only, not resettable-VM
install/upgrade/remove qualification. `validation/installer/msi_lifecycle_test.ps1`
is the guarded disposable-VM harness for the missing real install, upgrade,
repair, removal, registration, backup-retention, and orphan-process evidence.
It requires `-ConfirmDisposableVM`, refuses non-pristine existing
installations, validates settings plus a product-generated registry-hive
backup by exact content and manifest/payload hashes across the lifecycle,
round-trips non-default settings through the installed CLI after install,
upgrade, and repair, registers the real current-user Explorer verbs and
requires them to remain correct across upgrade/repair and be absent after
direct uninstall, verifies Start Menu shortcut shell registration while
installed, and is intentionally not run in CI.

## Update trust chain

`update check`, `update download`, `update apply`, `update recover`,
`update complete`, and `update schedule` implement the self-update workflow
with a fail-closed trust chain. The reference `/update /silent` compatibility
form uses the same trust chain end to end: it requires `update_manifest_url`,
signer thumbprint, pinned verifying key, and key id in validated settings;
verifies the signed manifest; stages exact size/SHA-256 bytes; verifies
Authenticode signer trust immediately before launch; writes the rollback
snapshot/journal; and launches the installer in silent mode. The explicit
`/update /silent` invocation is one-shot destructive consent and does not
enable future unattended updates.
A no-update result is `already_current` or `no_suitable_package` without
mutation. Missing pinned settings or unsigned/untrusted metadata fail closed;
offline use remains unaffected. Regression coverage proves loopback transport
failure is returned as a bounded operational error without partial stdout in
both the manual check and pinned-settings `/update /silent` paths, and that
offline inventory listing still succeeds afterward. Successful launch still
requires the normal installer-invoked completion and restart recovery evidence
before the update can be considered complete:

- Update manifests are ed25519-signed wrappers over the exact manifest bytes.
  Bare unsigned manifests are rejected by default; unattended scheduled checks
  reject them unconditionally. `--allow-unsigned-manifest` exists for
  development only. Producers sign with `update sign-manifest` using a seed
  that must never ship with the client; operators pin the key id and verifying
  key (interactively or in validated settings for scheduled checks).
- Downloads stream to a temporary file. Size and SHA-256 are verified and the
  file is flushed before an atomic rename publishes it as the staged package,
  so a failed download never replaces an earlier one. Nothing is ever executed
  at download time.
- `update apply` requires explicit `--confirm`, re-hashes the staged bytes
  immediately before execution, and verifies the package with the platform
  Authenticode runtime: unsigned, tampered, untrusted, or wrong-signer
  binaries never execute, regardless of what manifest metadata claims.
  The installer that is checked and started is a copy in
  `%PROGRAMDATA%\WCleaner\UpdatePackage`, where only SYSTEM and administrators
  can write. The rollback snapshot lies under the same protection, and anything
  that was in either folder before is removed first.
  Before launch, apply captures a rollback snapshot. Snapshots are recursive and verified: a SHA-256 integrity
  manifest bound into the journal covers every file, and restore fails
  closed on any tampering. Content, timestamps, Win32 attributes, security
  descriptors (raw byte-exact), junctions, and file/directory symlinks all
  round-trip; dead-target links and links with shell-metacharacter paths
  restore exactly through direct reparse-point and CreateSymbolicLinkW
  APIs rather than shell command lines.
- Update journals are HMAC-authenticated with machine-protected key material
  and additionally gated by a machine-scope HKLM marker containing the SHA-256
  fingerprint of the exact key generated by a genuine elevated apply. The
  digest does not reveal the random key; recovery/completion validates the
  marker against the same in-memory key bytes used for HMAC verification and
  rejects first-use or stale preplanted journal+key file pairs even when their HMACs
  are internally consistent. Rollback cleanup accepts only the exact real
  generated snapshot directory and refuses reparse-shaped roots instead of
  following them.
- Desktop startup can display a last-recorded hint from a separate HKLM
  notice containing only the journal key's public fingerprint and a fixed
  status. It never reads the protected journal or key, follows no paths
  from the hint, and offers no restore command. Unreadable, malformed,
  obsolete-generation or absent notices are not shown. Notice maintenance
  follows authenticated journal writes or successful journal removal and is
  best effort: a crash or failed write can leave the hint missing or
  historical. A write failure appears as an optional
  desktop_notice_warning field in otherwise successful CLI JSON and does
  not change recover/complete authority or the outcome.
- Update recovery serializes machine-wide through a global kernel mutex, so
  concurrent recovery attempts across sessions cannot interleave snapshot
  copies/journal deletion; crash death releases the mutex without stale pid
  file recovery.
- `update recover` detects interrupted upgrades on next start and
  `--restore --confirm` restores the snapshot. Restore never writes
  through a link: file-level and ancestor-level reparse links planted
  after the snapshot are removed as link objects before copying, and
  final completeness verification requires every manifest file to exist
  as a real file. Locked files defer to boot-time replacement or deletion
  through MoveFileEx with typed journal entries that complete only when
  the target state is byte-exact or absent; the journal clears and boot
  staging cleans up deterministically once nothing remains deferred.
- Version equality never completes an upgrade: an installer interrupted
  after replacing the executable but before later payload files leaves
  the version string matching with the install incomplete. The completion
  contract is explicit - the final step of a successful update invokes
  `update complete` from the new version, which verifies the running
  version matches the journaled target, writes the completion marker,
  and only then clears the journal.
- `update schedule enable` registers a daily Task Scheduler entry that runs
  `update run-scheduled`, which reads manifest URL, signer thumbprint, and
  pinned key material from validated settings rather than the command line.
  Enabling requires the complete signed-manifest trust configuration:
  `--update-key-id` and `--update-verifying-key` must be supplied unless
  matching values already exist in validated settings. The executable path is
  quoted with the Windows command-line parsing contract so production installs
  beneath `C:\Program Files` are not split at the first space; regression
  coverage also pins quote and trailing-backslash escaping. Checks are disabled
  by default; enabling is the explicit consent record. If task registration
  fails after settings were staged, the prior settings are restored so a
  missing task is never represented as enabled consent.
- Completed manual and scheduled checks write a small schema-versioned,
  informational `%LOCALAPPDATA%\WCleaner\update-check.json` result. It carries
  only the outcome/version metadata plus SHA-256 fingerprints of the exact
  manifest source and pinned verifying key. It is not update authority: the
  desktop hides malformed, stale-schema, stale-clock, disabled, pin-mismatched,
  or different-running-version state. Every download/apply re-fetches and
  re-verifies the signed manifest and package. Cache persistence failure is
  reported in optional
  `update_notice_cache_written` / `update_notice_cache_warning` JSON fields and
  never changes the check outcome. A scheduled check therefore can surface an
  available update in the desktop without downloading or installing anything.
- The desktop Settings surface exposes validated update configuration, an
  explicit `Check now`, daily-check enable/disable controls, download/staging
  review, and separately confirmed install/rollback handoffs. It delegates
  those operations to the sibling CLI through fixed argv vectors, never shell
  command lines. Downloading remains inert. Install and rollback still inherit
  the platform privilege, UAC, restart, signed-installer, and resettable-VM
  evidence boundaries below; in particular this slice does not implement a
  typed elevated update operation or UAC broker, so machine-protected journal
  and installer handoffs can refuse access from the intentionally unelevated
  desktop. The desktop prompt is workflow integration, not proof that those
  platform acceptance criteria are complete.
- Offline use is never affected: every failure is reported, never fatal.

Live evidence (Windows Server 2022 x64): correct-key signed manifests verify
and offer updates; tampered payloads, wrong keys, and unsigned manifests are
all rejected with distinct errors. Unsigned binaries are refused
(`NotSigned`), wrong-signer binaries are refused with both thumbprints in the
error, correct-signer packages pass verification and launch. Snapshot/restore
round-trip verified: 35 files captured, 34 restored with the locked running
image honestly deferred.

`/update /silent` live negative validation on the same platform used the
committed signed HTTPS fixture in `validation/update`. With an isolated
`LOCALAPPDATA` settings profile containing the pinned public verifying key
(not secret material), the product fetched and verified the signed manifest,
selected the newer x64 package, downloaded exactly 3,523 bytes, and staged
SHA-256 `490e7ff2c17e24a54aadc758f1c7d80c1de1a41671b2f22132a91530e9ad864b`.
The payload is deliberately not a validly signed installer, so execution was
refused with `staged package is not validly signed`; stdout stayed empty, no
update journal was created, and no rollback entries appeared. This validates
the silent command's network/manifest/staging/signature ordering without
executing an installer. It is not successful-update, UAC, reboot-completion,
or rollback evidence. Missing pinned settings were separately validated as
machine-readable `blocked_by_state` exit 5 with no partial stdout.
