# WCleaner engineering review — 2026-12-22

**Decision: keep destructive workflows and production updates gated.** Fix recursive selection, irreversible restart consent, copy-restore conflicts and retention before optimizing cleanup throughput. Separately, the Windows desktop resolves **one dependency with a published CVE** even though the current RustSec check passes. No WCleaner exploit or production data loss was demonstrated.

Review host: Windows 10.0.26300 x64. Scope: [45c1c4b](https://github.com/suryavamsi6/wcleaner/tree/45c1c4b1b9544baf70729bc2b8fad9b425de4268), 28 Rust workspace members, 156,344 tracked Rust lines including tests and build code. Risk-based source review, dependency graph and public advisory checks, release/CI review and reanalysis of existing synthetic measurements. Not a line-by-line certification, binary audit or new runtime qualification. Source locations below refer to this revision. No real inventory, registry mutation, vendor launch, elevation, installation or erasure was performed.

**Reading the backlog.** P0 = block the affected operation until safe; P1 = resolve before release or the next performance qualification; P2 = planned improvement. Priorities are engineering decisions, not CVSS scores. Unless labeled measured, findings describe source behavior; performance impact and Windows failure outcomes need the listed tests. Effort: S = localized, M = multiple callers or fixtures, L = new contract, migration or platform validation. IDs below are report IDs, not GitHub issues.

| Order | Owner | Work to schedule | Exit condition |
| --- | --- | --- | --- |
| 1 | Scanner + engine + backup | R0–R3, R5: scope, resume, restore, vendor completion and retention | No irreversible replay, silent overwrite, premature cleanup or lost recovery evidence |
| 2 | Dependencies + release | S1–S2: affected desktop dependency and advisory coverage | Clean resolved versions or documented review; second feed visible in CI |
| 3 | Windows + updates | S3–S5: elevation, IPC and package handoff | Signed, identity-bound operations; explicit refusal paths demonstrated |
| 4 | Privacy + browser | R4, D1–D2: multi-file recovery and export defaults | Crash drill and redaction canaries pass |
| 5 | Desktop + performance | B1 first, then F01–F16 | Same-host before/after evidence with correctness controls |

Related open work: [#26 / WC-27](https://github.com/suryavamsi6/wcleaner/issues/26) for uninstall safety and latency, [#3 / WC-02](https://github.com/suryavamsi6/wcleaner/issues/3) for rendering, [#7 / WC-06](https://github.com/suryavamsi6/wcleaner/issues/7) for capture overhead, [#4 / WC-03](https://github.com/suryavamsi6/wcleaner/issues/4) for legacy builds and [#8 / WC-07](https://github.com/suryavamsi6/wcleaner/issues/8) for sequencing. No issues changed. The [release audit](release-readiness.md) remains authoritative: 0/304 required platform cells passing in its snapshot, no equivalence or production-safety claim.

### Navigation

[Recovery](#recovery-and-data-integrity) · [CVE and supply chain](#security-and-supply-chain) · [Privacy](#data-minimization) · [Measured baseline](#performance-evidence) · [Performance work](#performance-backlog) · [Release](#release-and-maintenance-follow-through) · [Verification](#how-to-close-work-items)

## Recovery and data integrity

### R0 · P0 · Scanner/engine · L — Do not let a recursive parent absorb protected descendants

The strongest evidence is already in `crates/scanner/src/lib.rs:703-773`: a manual-review child sits inside a candidate directory and the test still expects a directory target. `automatic_cleanup_targets` selects candidate directories without proving that all descendants are eligible (`crates/scanner/src/lib.rs:483-558`). It does not consult truncation or scan issues. `crates/core/src/lib.rs:1749-1772` and `crates/core/src/lib.rs:1822-1846` classify exclusions per path; dropping an individual child from the output does not constrain a recursive parent. The standard non-traced CLI and forced-removal paths consume this projection (`apps/cli/src/main.rs:11218-11251`, `apps/cli/src/main.rs:11289-11323`, `apps/desktop/src/main.rs:1241-1273`). The worker uses recoverable removal, which can remove a verified directory tree (`apps/elevated-worker/src/main.rs:669-685`, `crates/backup/src/lib.rs:379-397`, `crates/backup/src/lib.rs:451-461`). **Backup verification is not proof of ownership.** This concerns the automatic projection, not the distinct reviewed-leaf or regular-file-only junk workflow.

**Change:** default to exact eligible leaves. Allow recursive targets only with complete, revalidated subtree coverage and no protected, excluded, shared, unreadable or newly arrived descendants. Propagate incomplete branches upward, including depth cuts and registry exclusions that never enter the candidate list. Preserve registry view in all ancestry decisions. **Accept:** replace the existing parent-only expectation with a negative control for a protected sibling. Cover nested exclusions, partial enumeration, late additions, pre-cancelled scans and depth/entry limits. Assert actual surviving bytes/keys and restoration of selected items in the resettable lab. Do this before optimizing parent selection.

### R1 · P0 · Engine/CLI · M — Separate recovery from consent to repeat irreversible work

- **Evidence:** `apps/cli/src/main.rs:16325-16401` creates a fresh approval from the stored plan with general resume consent. The original wipe flow requires separate irreversible confirmation, media checks and a cancellation bridge (`apps/cli/src/main.rs:16424-16451`, `apps/cli/src/main.rs:16511-16583`). The generic executor maps both erasure target types (`crates/engine/src/lib.rs:1313-1339`); reconciliation marks in-flight work interrupted, and generic resume skips terminal keys but does not exclude those target types (`crates/engine/src/lib.rs:1955-2019`, `crates/engine/src/lib.rs:2049-2110`, `crates/engine/src/lib.rs:2121-2162`). A worker refusal or existing progress file may still stop execution; that is not a consent policy.
- **Second discrepancy:** normal execution honors direct and nested `cancelled` results (`crates/engine/src/lib.rs:1545-1571`); the generic resume `Ok` arm records completion unconditionally. Wipe can return a successful transport response carrying cancellation (`crates/windows/src/lib.rs:5006-5045`). This is a state-machine inconsistency, not a claim that every interrupted wipe can be resumed.
- **Change:** centralize resume eligibility before connection and at engine dispatch. Never automatically redispatch permanent erasure. Separate stale-workspace cleanup from any new irreversible plan. Require fresh media/target review and distinct confirmation for new work. Share terminal-result handling between first run and resume.
- **Accept:** synthetic interrupted, pending and completed targets; generic resume dispatches zero irreversible items, including after reconciliation. Top-level and nested cancellation never produce a completed checkpoint or success exit. Completed siblings remain untouched. Only the guarded [disposable volume harness](../validation/wipe/disposable_volume_safety_test.py) should exercise real media semantics.

### R2 · P0 · Backup · M — Preserve newer data during copy-only restore

`apps/cli/src/main.rs:13689-13701` takes a vault and backup ID. `crates/backup/src/lib.rs:1070-1104` verifies saved bytes, then writes directly to the recorded source path. This is **not** ordinary conflict-aware selective restore. For Firefox the live database can legitimately contain new bookmarks or other changes since cleanup. The [backup contract](backup-manager.md) explicitly excludes these copies from automatic rollback for that reason. A valid old copy does not establish permission to replace current bytes; an interrupted in-place write is also not atomic.

**Change:** default to a new destination or conflict preview. For intentional replacement require current identity/content review, closed database and sidecar checks, a verified safety copy of the current data, durable same-volume staged replacement and a recovery record. Handle related databases as a set. **Accept:** absent, identical, changed, in-use, redirected and low-space fixtures; later bookmarks survive by default. Interrupt at each write boundary and prove either old or new complete bytes are recoverable, never a partial file.

### R3 · P1 · Windows/engine · M — Do not equate launcher exit with observed completion

`apps/elevated-worker/src/main.rs:284-338` starts the child before attaching observation. Both zero active processes and unavailable counts permit a result based on the root exit status. `crates/engine/src/lib.rs:323-400` checks success and outcome, not observation completeness. On timeout the worker requests termination of the direct child. A detached or unobserved vendor workflow may still be active; this is conditional, not evidence of an actual failed uninstall.

**Change:** record a distinct unknown outcome when completion evidence is inadequate; require positive product-specific reconciliation or review before automatic leftovers or retry. Prefer process-tree tracking from creation where supported. **Accept:** synthetic immediate parent exit, late child, unavailable observation, timeout, cancellation and restart; no premature cleanup or replay, and successful observed trees still progress. Use [#26](https://github.com/suryavamsi6/wcleaner/issues/26) snapshots for vendor comparisons.

### R4 · P1 · Browser/backup · L — Qualify Firefox two-file crash consistency

The worker verifies copy backups and checks for a running browser before editing `places.sqlite` and optionally attached `favicons.sqlite` (`apps/elevated-worker/src/main.rs:1600-1654`, `apps/elevated-worker/src/main.rs:2610-2630`, `apps/elevated-worker/src/main.rs:2734-2740`, `apps/elevated-worker/src/main.rs:2936-2947`). An immediate transaction helps with lock conflicts. Rejecting ambiguous WAL sidecars is useful, but is not proof of the effective journal mode. [SQLite’s ATTACH contract](https://www.sqlite.org/lang_attach.html) does not promise cross-file crash atomicity in WAL mode.

**Change:** determine effective modes and test whether the two-file path can enter an unsupported combination. Refuse unqualified combinations or persist and reconcile both preimages as one recoverable unit; never silently switch browser settings. **Accept:** clean shutdown, busy profile, browser restart, rollback journal and WAL fixtures, plus a resettable VM interrupted at commit. Both files agree or recovery explicitly blocks further cleanup; unrelated bookmarks, credentials and other profiles remain unchanged. This is a qualification risk, not observed corruption.

### R5 · P0 · Storage/backup · M — Protect unresolved rollback evidence from retention

**Evidence:** rollback can start after the original cleanup is terminal. Its events are appended to the original operation without changing the parent state or age (`crates/backup/src/manager.rs:1082-1105`, `crates/storage/src/lib.rs:548-578`). History retention deletes old completed/failed/cancelled parents based solely on state and age (`crates/storage/src/lib.rs:829-859`); foreign keys are enabled and journal rows cascade (`crates/storage/src/lib.rs:372-379`, `crates/storage/src/lib.rs:414-420`). Yet the independent backup-retention guard uses those same journal rows to protect in-progress, conflicted and failed rollbacks (`crates/backup/src/manager.rs:264-283`). A missing history file also produces an empty protection set (`apps/cli/src/main.rs:1566-1578`).

**Consequence:** history purge alone does not delete vault bytes. It can remove the evidence that a later, separately confirmed purge needs to retain them. **Change:** check unresolved rollback state transactionally before deleting history, coordinate purge with the existing cleanup lock and fail closed when the relevant recovery index is unavailable. Consider a dedicated durable recovery-reference table independent of cosmetic history. **Accept:** an old completed operation with a recent started, conflicted or failed rollback retains its evidence and backup across both retention paths and reopen. Missing/unreadable history or concurrent rollback cannot silently remove protection. Terminal unrelated records still age out, and resolved rollbacks follow explicit policy.

## Security and supply chain

### S1 · P1 · Desktop dependencies · M — CVE-2026-42199 in `grid 0.18.0`

**Confirmed version match; application reachability unproven.** [GitHub advisory GHSA-38c5-483c-4qqp](https://github.com/advisories/GHSA-38c5-483c-4qqp) / [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-42199) rates the integer overflow in `Grid::expand_rows` **Medium, CVSS 3.1 6.2** (GitHub score). Affected: 0.17.0 through 1.0.0; first patched: **1.0.1**. No claim that application inputs reach the affected operation.

- `Cargo.lock:1505-1508`, `Cargo.lock:5833-5841`, `apps/desktop/Cargo.toml:34-36`: the Windows x64 normal graph includes `wcleaner-desktop → zgx → zgx-taffy 0.9.4 → grid 0.18.0`. Neither CLI nor elevated worker showed `grid` in its Windows x64 normal graph.
- The [pinned ZGX manifest](https://github.com/zeronsh/zgx/blob/c968d019a086c375b345ebcec71b0d2d85b5cc93/vendor/taffy/Cargo.toml#L139-L142) requests `^0.18.0`; a lockfile-only update cannot select 1.0.1. Coordinate an upstream compatible release or reviewed backport, pin the reviewed ZGX revision consistently, and regenerate the lock. Do not suppress the advisory because the current RustSec check is green.
- **Accept:** review the normal Windows graph again, confirm the affected version is absent or a backport is independently documented, and run desktop layout, checked tree, DPI and 10k-row regressions. Revisit legacy patches before claiming x86 support.

### S2 · P1 · CI/release · S — Close the advisory coverage gap

| Check performed | Result and scope |
| --- | --- |
| `cargo deny --locked check advisories sources` with cargo-deny 0.22.3 | Passed with [RustSec database 29d9e4e](https://github.com/RustSec/advisory-db/tree/29d9e4e844651b31bd6068413007e75158cdb6e4). Offline `licenses bans` also passed. No ignored IDs in `deny.toml`. |
| Offline audit-compatible JSON, including `--all-features` | 556 resolved packages, empty vulnerability list; **five distinct unmaintained notices** below. Count IDs once, not repeated JSON records. |
| [GitHub reviewed advisories API](https://docs.github.com/en/rest/security-advisories/global-advisories#list-global-security-advisories), Rust ecosystem, exact public names and versions in batches | 525 registry entries in `Cargo.lock`, one distinct matching GHSA (S1), confirmed individually. Lock has 571 packages including 28 workspace and 18 Git entries. The 15 entries outside the 556-package resolved set were not assumed shipped. |
| Native/build spot checks | `libsqlite3-sys 0.41.0` bundled header reports [SQLite 3.55.0](https://www.sqlite.org/changes.html); not a check of every SQLite CVE. Windows normal graph includes Schannel, not `openssl-sys`. GitHub NuGet advisory queries for `wix` and `WixToolset.Sdk` 6.0.2 returned no match. [Inno 6.7.4](https://jrsoftware.org/files/is6-whatsnew.htm) supersedes the pinned 6.7.3 with compatibility fixes, not a confirmed CVE here. |

| Unmaintained dependency | Windows x64 normal graph | Follow-up |
| --- | --- | --- |
| [`bincode 1.3.3`](https://rustsec.org/advisories/RUSTSEC-2025-0141.html) | Yes, via `zgx-gpu` | Ask upstream for migration plan; verify existing cache compatibility and safe invalidation. |
| [`ttf-parser 0.25.1`](https://rustsec.org/advisories/RUSTSEC-2026-0192.html) | Yes, via `fontdb` and `fontdue` | Track maintained font stack; compare shaping, fallback, memory and layout. |
| [`zvariant 5.15.1`](https://rustsec.org/advisories/RUSTSEC-2026-0370.html), [`zbus_names 4.3.5`](https://rustsec.org/advisories/RUSTSEC-2026-0371.html), [`zvariant_derive 5.15.1`](https://rustsec.org/advisories/RUSTSEC-2026-0372.html) | No; all-target Unix accessibility stack | Track upstream zbus migration; do not classify as Windows runtime CVEs. |

**Change:** retain the existing pinned CI check (`.github/workflows/ci.yml:92-103`). Add a scheduled and dependency-change check against a second reviewed database, ideally joined locally to the lock. Archive advisory IDs, database revisions, dependency paths and target-specific SBOMs. Map renamed Git forks to upstream components; include build tools, installer and native libraries. **Accept:** a regression fixture for S1 is flagged even with a clean RustSec result, fixed versions pass, database unavailability reports incomplete coverage, and maintenance notices are distinct from vulnerabilities. Neither feed proves absence of issues in the pinned Git fork, bundled C, compiler, OS, built artifacts or application code.

### S3 · P1 · Windows · L — Bind launch approval to executable trust

The vendor path refreshes inventory and compares the approved entry hash, rejects ambiguous/system entries and several interpreters, and checks absolute EXE existence (`crates/core/src/lib.rs:54-76`, `crates/windows/src/lib.rs:7658-7742`, `crates/windows/src/lib.rs:7821-7839`, `apps/elevated-worker/src/main.rs:2139-2194`). The hash describes registration metadata, not executable bytes or publisher trust. The [vendor policy](vendor-uninstall.md) identifies signer policy as open. The separate helper launcher resolves a sibling and checks file presence before requesting elevation (`crates/windows/src/lib.rs:7333-7355`); unsigned previews do not provide production publisher assurance.

**Change:** prefer standard-user vendor execution; require explicit policy for elevated vendor identity, trusted location, signing and handling unsigned legacy installers. Bind review to the file actually launched, revalidate immediately and block ambiguous identity. Require production worker provenance and a protected deployment location. **Accept:** in a resettable VM use synthetic approved, changed, unknown-signer and wrong-publisher fixtures, with UAC refusal and account-scope controls. No launch on uncertainty; no command text introduced into the worker API.

### S4 · P1 · Windows/engine · L — Bind IPC to the caller and bound resource use

`crates/windows/src/lib.rs:8249-8348` and `apps/elevated-worker/src/main.rs:2283-2376` implement loopback TCP with a random temporary-file secret, one connection, worker SID and plan binding, accept/read timeouts and line-delimited JSON. The [documented boundary](operation-contracts.md) is secret possession, not an OS-authenticated client token. The line reads have no explicit frame-byte budget; the client response path can wait without a request deadline. A socket read timeout alone does not bound an entire message.

**Change:** use a local-only named pipe with restrictive ACLs and verified client identity; retain session/operation/fingerprint and worker-clock checks. Add length caps, whole-message deadlines and a bounded progress protocol for long operations. Treat lost replies as unknown outcomes, not permission to retry. **Accept:** verify different-user refusal, valid large plans, over-budget/truncated frames, UAC cancellation, disconnect during work and stale approval. No automatic replay, unbounded buffers or stranded worker. Coordinate with F01 below.

### S5 · P1 · Updates · L — Preserve installer type and verified identity through launch

The legacy standalone updater always stages `wcleaner-update-<version>.bin` (`apps/cli/src/main.rs:5112-5171`). Desktop and silent mode pass that path unchanged (`apps/desktop/src/updates.rs:613-646`, `apps/cli/src/main.rs:5356-5377`). Apply selects MSI **only** by `.msi` suffix, otherwise selecting direct execution (`apps/cli/src/main.rs:6260-6295`). Consequently, an MSI using the normal download path cannot select the intended MSI branch. Hash and Authenticode checks precede recursive snapshot/journal work and a later path resolution (`apps/cli/src/main.rs:5827-5896`, `apps/cli/src/main.rs:6205-6266`); maintain verified identity across that interval. Store and Inno editions intentionally disable this path (`crates/windows/src/update_channel.rs:18-24`).

**Change:** bind a supported package kind to signed metadata and validated content, stage inertly, hand off a protected verified object, resolve the system installer explicitly, and recheck the exact launch object after snapshotting. Reject unknown or inconsistent formats. **Accept:** test signed MSI download through desktop and silent dispatch to installer completion on a disposable VM, wrong type/signer, changed staged content, launch failure, interruption and rollback. Inno and Store remain blocked. Do not report successful installation on process spawn.

## Data minimization

### D1 · P1 · Diagnostics · M — Separate schema from redacted data

`crates/diagnostics/src/lib.rs:183-231` copies the machine name into the export, redacts serialized JSON and deserializes it again. `crates/diagnostics/src/lib.rs:583-624` drops literal rules shorter than three bytes and applies substitutions to **keys** and values. A short ASCII host name can survive in `system.machine_name`; a literal overlapping a required field name can change the schema and break preparation. Both surfaces use this path (`apps/cli/src/main.rs:7840-7854`, `apps/desktop/src/support.rs:161-175`). Explicit local review and no-overwrite publication remain valuable; no automatic upload is implied.

**Change:** omit raw machine identity from the export model or replace it structurally. Apply rules to free text, not fixed schema keys or enum tags; handle short identifiers with field-aware rules. Prefer structured failure codes over arbitrary text. Compile fixed regexes once, configured patterns once per export, and count matches during replacement instead of scanning twice (`crates/diagnostics/src/lib.rs:690-729`). **Accept:** synthetic one/two-character hosts, user names overlapping schema words, mixed-case paths, multiline details and secrets. Parseable review, no sensitive canaries, correct counts, bytes exactly match approval and discard leaves no output. Run the [support exercise](../validation/support/README.md).

### D2 · P2 · CLI/exporters · M — Make the private JSON contract unmistakable

The default file export is JSON, which deliberately serializes full `InstallEntry` values before the tabular opt-in is checked (`apps/cli/src/main.rs:2961-2971`, `apps/cli/src/main.rs:3001-3021`, `crates/core/src/lib.rs:34-52`). The same is true for explicit JSON list output. This is [documented](cli.md), **not** an undocumented flag bypass. It conflicts with a reader’s expectation that a default export is shareable. Even standard tables contain installation paths and the normal uninstall command.

**Change:** distinguish machine-use JSON from a minimized, versioned shareable projection. Warn on full exports and use a migration plan rather than silently breaking consumers. **Accept:** fixture canaries for owner SID, both commands and paths; check all formats, escaping, no-clobber and compatibility. Do not call ordinary tabular reports anonymous.

## Performance evidence

### B1 · P1 · Performance/CI · M — Benchmark the candidate, not just a frozen baseline

Recomputed from [Actions run 50234476685](https://github.com/suryavamsi6/wcleaner/actions/runs/50234476685), artifact `17199905383` (`windows-baseline.json`, retention limited). **Binaries were commit `8c8b912cb4fdcb4a3ec374324aaffb3cd94b0c4a`, not the reviewed HEAD**. December 18, Windows Server 2025 build 26100 AMD64, four logical processors. Release x64. All five workloads passed; both synthetic trees were unchanged. Twenty warm process launches each, first launch excluded, nearest-rank p95; peak working set sampled at 10 ms. Process CPU sums across cores.

| Synthetic workload | Wall median / p95 (ms) | CPU median (ms) | Median sampled peak (MiB) |
| --- | ---: | ---: | ---: |
| Catalog, 448 cases | 22.29 / 23.05 | 15.62 | 5.66 |
| Desktop, 1,000 rows | 3273.91 / 3337.62 | 9570.31 | 79.89 |
| Desktop, 10,000 rows | 3343.02 / 3402.63 | 9687.50 | 94.67 |
| Junk, 1,024 files | 83.92 / 84.92 | 78.12 | 11.98 |
| Junk, 8,192 files | 526.92 / 536.41 | 515.62 | 24.28 |

- **Desktop:** both sizes reported median 5.3 FPS, median per-run maximum frame gap 453.12 ms and p95 of those maxima 484.38 ms. The run passed functional smoke checks, not a frame budget. Similar pacing at both sizes argues for profiling renderer/host cost separately from row work. No evidence yet that list sorting caused the scroll result. The older [Server 2022 prototype](m0-feasibility.md) reported 60 paced FPS under different conditions; this is not a controlled regression comparison. Wall includes a 2.5-second exercise, not time to first paint.
- **Junk:** 8× files, about 6.3× median wall and 2.0× sampled peak. This one path does not demonstrate quadratic growth. Separate filesystem cost from JSON output (about 183 kB versus 1.37 MB) before changing traversal. **Catalog:** all 448 answers correct, but these are seven repeated cases, not broad catalog load.
- **Change:** `.github/workflows/windows-perf-baseline.yml:3-16` only triggers on harness/workflow PRs or manual dispatch and pins old source. Keep the immutable reference, add candidate builds and alternate runs on the same machine, toolchain, display adapter and corpus. Record both SHAs, renderer, DPI, first usable Programs rows, search/selection latency, p95 frame gaps, disk bytes, CPU, peak memory and cancellations. Include live-shaped synthetic module data: fixture mode explicitly skips secondary discovery (`apps/desktop/src/main.rs:364-375`). Never collect real inventory in CI.
- **Accept:** publish raw samples and summaries for both revisions, distinguish missing/failed workloads from passes, establish noise over repeated paired runs, and gate only reproducible regressions. Never exchange protected-item safety, backup verification, checkpoint durability or accessibility for speed. [Current workload definitions](../validation/performance/README.md).

## Performance backlog

| Area | Start with | Then |
| --- | --- | --- |
| Desktop | F02 projection, F03 first usable inventory | F07 progress, F16 discovery |
| Cleanup | F01 IPC, F13 scope-aware ancestry | F14 handle and registry budgets, F15 filters |
| Storage | F04 summaries, F05 repeated vault reads | F06 bounded copies, F12 exports |
| Capture/catalog | F08 attribution, F09 XML limits | F10 ranking, F11 trace listing |

### F01 · P1 · Engine/IPC · L — Stop transmitting the whole plan per item

For each reviewed or ordinary target, the executor clones the complete plan into a fresh request (`crates/engine/src/lib.rs:144-158`, `crates/engine/src/lib.rs:1361-1379`). `crates/windows/src/lib.rs:8249-8273` serializes it. The worker deserializes it and checks the plan fingerprint directly and again through approval validation (`apps/elevated-worker/src/main.rs:2231-2267`, `crates/core/src/lib.rs:485-488`, `crates/core/src/lib.rs:527-548`, `crates/core/src/lib.rs:833-844`). For N dispatched items and S plan bytes that is O(N × S) traffic; with fixed-size targets S grows with N. A 1 MiB plan sent 1,000 times alone is about 1,000 MiB, an illustration, not a measurement.

**Change:** bind one immutable validated plan per authenticated session, then send typed item references. Keep per-item authorization, fresh worker clock/SID, exact target identity, expiry, cancellation and before/after durable checkpoints. Require a new binding on restart or scope change. **Accept:** measure request bytes for 10/100/1,000 synthetic items; expect one plan plus linear item messages. Reject wrong-session, duplicate, out-of-range, stale and changed targets; interruption must not replay successes. Design alongside S4.

### F02 · P1 · Desktop · M — Make virtualization cover projection as well as widgets

`apps/desktop/src/main.rs:3874-3906` includes query, status, view and focus inputs in the content selector. Programs rebuilds its projection (`apps/desktop/src/programs.rs:526-552`). Matching entries are cloned and sorted; case conversion, date normalization and formatting happen inside comparisons (`crates/core/src/inventory_view.rs:675-715`, `crates/core/src/inventory_view.rs:752-826`). `visual_inventory_rows` clones rows again **before** mounting the virtual list (`crates/core/src/inventory_view.rs:479-513`, `apps/desktop/src/programs/table.rs:455-482`). The list bounds mounted widgets, not all CPU or allocation work.

**Change:** cache normalized keys per inventory revision, use indices/ranges into a shared snapshot, isolate focus/selection updates from membership and sorting, and invalidate for relevant metadata, comments, time-based flags, filters and groups. **Accept:** 10k equal/missing sizes, rapid typing and 100 focus/selection changes. Record projection counts and input-to-paint p95; focus alone should not re-sort. Preserve stable tie breaks, hidden selections, icon group boundaries, export order and accessibility.

### F03 · P1 · Desktop · M — Publish Programs early and move persistence off the UI thread

Live startup queues background work, but `apps/desktop/src/main.rs:378-459` computes inventory, windows, tools, services/tasks, browser, backup, junk, Store, history, traces and privacy serially before returning one snapshot. A slow secondary source delays unrelated results. Some failures become empty data, notably history (`apps/desktop/src/main.rs:4878-4894`). Completion and preference changes synchronously save state (`apps/desktop/src/main.rs:684-695`, `apps/desktop/src/programs.rs:58-90`, `crates/core/src/inventory_view.rs:978-1010`); fixture mode skips those writes.

**Change:** publish the primary snapshot first, schedule lazy bounded secondary jobs with generation guards, and distinguish empty/unavailable/stale. Coalesce cosmetic saves on one background writer with atomic replacement and visible errors; never defer approval invalidation. **Accept:** delaying a secondary source does not delay Programs readiness; rapid refresh/cancel cannot apply old results, stale data cannot authorize changes, corrupt history is visible, and the last preference survives restart.

### F04 · P1 · Storage · M — Fetch history summaries without full payloads

Both list APIs load a page then query items separately for every operation (`crates/storage/src/lib.rs:264-296`, `crates/storage/src/lib.rs:782-814`). The read-only path includes `target_json` and `payload_json` (`crates/storage/src/lib.rs:149-169`), even when only counts are needed. The 200-operation desktop page can therefore issue 201 list queries before open-time checks. Schema indexes cover items and journal, not the newest-first operations ordering (`crates/storage/src/lib.rs:400-460`).

**Change:** add a page-first summary query with grouped counts and bounded preview, fetch full targets only for detail/explicit export, and share the query across readers. Evaluate `(created_epoch_seconds DESC, id DESC)` with query plans and write cost; use a versioned migration if justified. Keep `quick_check` and transactional checkpoints. **Accept:** 100k operations with skewed item counts, equal timestamps and empty operations. Verify constant round trips, no full payloads for summaries, matching order/counts, read-only behavior and separate open/query timings.

### F05 · P1 · CLI/backup · M — Avoid repeated full-vault verification for a single read

`backup operation-details` calls `attach_backup_links`, lists file/registry backups again and builds a rollback preview (`apps/cli/src/main.rs:13456-13478`, `apps/cli/src/main.rs:4535-4567`, `crates/backup/src/manager.rs:1069-1078`, `crates/backup/src/manager.rs:810-839`). This can enumerate and verify the file catalog three times. Even `history list` attaches links after limiting operations (`apps/cli/src/main.rs:16183-16187`). Verified listing loads each manifest twice (`crates/backup/src/lib.rs:1173-1179`, `crates/backup/src/lib.rs:1213-1218`); the CLI then scans catalogs per operation.

**Change:** share one verified snapshot per read request, group by operation ID once, reuse the manifest returned by verification, and separate metadata-only browsing from verified claims. Filter before expensive verification where the contract permits. Always reverify before mutation. **Accept:** one selected operation among 1,000 unrelated backups; count hashed bytes and manifest reads, preserve corrupt-ID reporting, deterministic links and byte sums. Never count quarantined bytes as physical space freed.

### F06 · P1 · Backup/updates · M — Bound large-file memory without dropping verification

`crates/backup/src/lib.rs:1025-1058` reads a complete copy source before checking for a prior manifest and rereads the published payload to verify it. `crates/backup/src/lib.rs:1085-1090` also materializes bytes during listing. The updater accepts packages up to 2 GiB (`crates/core/src/update.rs:101-112`), buffers the response and reads the whole staged file again at apply (`apps/cli/src/main.rs:5138-5165`, `apps/cli/src/main.rs:5827-5842`). These are size-dependent allocations, not observed out-of-memory incidents.

**Change:** stream copy and digest work through bounded buffers, verify stored bytes independently, and check prior verified copies before unnecessary source reads while retaining identity/overlap checks. Stream apply-time verification. For downloads preserve the [no persistence before verification](cli.md) contract: cap accepted in-memory size to a supported budget or explicitly redesign the trust contract before using unverified disk staging. **Accept:** scale synthetic payloads, track peak private bytes, handle short reads, low space, corruption, retries and interruptions. No source mutation before verification and no failed download published.

### F07 · P1 · Desktop/storage · S — Poll the specific operation, not the newest eight

`apps/desktop/src/picker.rs:941-964` polls roughly every 1.5 seconds. `apps/desktop/src/main.rs:1278-1295` opens the read-only DB, loads eight whole histories, then searches for an ID already known to the caller. Each open runs an integrity check (`crates/storage/src/lib.rs:215-229`). If eight newer operations exist, this lookup can miss the requested one.

**Change:** use one background read-only connection per attempt and query grouped counts by operation ID, ending each snapshot promptly; or publish committed counts from the executor. **Accept:** target older than eight others, 20 polls during checkpointing, one open, bounded reads, monotonic accurate counts and responsive cancellation. Never infer completion from an unavailable journal.

### F08 · P1 · Capture · M — Reuse the captured volume map and index process lifetimes

`crates/capture/src/records.rs:64-73` already selects a volume map. File and registry attribution (`crates/capture/src/records.rs:448`, `crates/capture/src/records.rs:560`) still normalizes a uniquely attributed image using a fresh volume snapshot (`crates/capture/src/processes.rs:117-164`, `crates/capture/src/paths.rs:96-103`, `crates/capture/src/paths.rs:300-326`). This repeats Windows volume enumeration and can mix capture-time and later mount identities. Attribution also scans all instances per event; the next-start search scans the remaining sorted tail per start (`crates/capture/src/processes.rs:74-89`). Worst case O(events × instances + instances²).

**Change:** use the recorded map consistently, normalize each process image once, use adjacent starts in PID order and index PID/time intervals and sequence IDs. Preserve ambiguity and conflicting-map rules. **Accept:** 100k synthetic events with PID reuse, missing times, concurrent unrelated writers and remounts. Volume enumeration must not scale with event count. Compare attribution, lost-event handling, CPU and peak memory against [#7](https://github.com/suryavamsi6/wcleaner/issues/7) controls.

### F09 · P1 · Capture · M — Enforce event limits during XML parsing

The default limits are 128 MiB XML and one million events; the conversion-process memory limit applies to `tracerpt` (`crates/capture/src/types.rs:110-146`). The Rust side reads bounded XML, builds a DOM and a vector, then checks event count (`crates/capture/src/session.rs:297-315`, `crates/capture/src/tracerpt.rs:11-50`). Monitored capture additionally clones the record collection just to attach hashes (`crates/capture/src/monitor.rs:405-425`).

**Change:** check the count before retaining excess events, then move to incremental parsing with one field pass and bounded buffers. Hash records in place. **Accept:** exact limit, limit plus one below byte cap, malformed XML, cancellation and lost buffers. Measure peak memory in the Rust process separately; rejected traces must remain incomplete and never become automatic evidence.

### F10 · P2 · Catalog · M — Score metadata, not full trace copies

`crates/catalog-matching/src/lib.rs:99-106` clones the cache. `crates/catalog-matching/src/lib.rs:488-517` scores records before filtering, and `crates/catalog-matching/src/lib.rs:599-605` clones the record, including its trace, for every candidate. No-match paths can rescore active and revoked lists (`crates/catalog-matching/src/lib.rs:132-151`, `crates/catalog-matching/src/lib.rs:216-231`). The CLI evidence and desktop paths construct matchers (`apps/cli/src/catalog_evidence.rs:86-108`, `apps/desktop/src/main.rs:4657-4675`).

**Change:** share one validated cache snapshot per evaluation, score indices/references, retain nearest and revoked results in the same pass, materialize only returned candidates. **Accept:** vary catalog count and trace payload size independently, including 1k records. Preserve exact, ambiguous, mismatch, stale, revoked, nearest and tie ordering. Scoring allocation should not scale with the bytes of rejected traces. Never cache beyond freshness, signer or revocation changes.

### F11 · P2 · Trace library · M — Decouple listing from archive decoding

`crates/trace-library/src/lib.rs:110-141` reads and validates each archive just to list or search summaries. ZIP import decodes the log, revalidates after icon handling, encodes it, then parses again through ordinary import (`crates/trace-library/src/lib.rs:91-107`, `crates/trace-library/src/lib.rs:217-221`, `crates/trace-library/src/lib.rs:281-297`, `crates/trace-library/src/lib.rs:465-493`).

**Change:** persist a rebuildable, display-only summary index with explicit stale/corrupt states. Revalidate source bytes before use. Introduce an internal validated import path that enforces final size, icon and immutable-ID checks without round-tripping self-produced bytes. **Accept:** 100 large logs, cold/warm list and search, external replacement, duplicate ID, malformed and oversized archives. No repeated payload decode on unchanged warm lists, no new trust in cached metadata.

### F12 · P2 · Exporters · S/M — Stream large reports

Tabular exports create owned rows, clone fields into a cell matrix and assemble the full output string (`apps/cli/src/main.rs:3001-3021`, `crates/exporters/src/lib.rs:32-49`, `crates/exporters/src/lib.rs:104-136`, `crates/exporters/src/lib.rs:216-228`, `crates/exporters/src/lib.rs:299-316`). The list path even clones selected entries before conversion (`apps/cli/src/main.rs:12819-12828`).

**Change:** borrow selected entries and emit escaped cells into a buffered writer backed by the existing create-only publication strategy. **Accept:** 10k long Unicode rows, formula-like values, invalid XML controls, write failure and existing destinations. Compare current output byte-for-byte for unchanged modes and measure peak memory. Preserve D2’s explicit privacy choices.

### F13 · P1 · Scanner · M — Index ancestor coverage by path component and registry view

`crates/scanner/src/lib.rs:483-558` checks each eligible file against a vector of selected directories and registry candidates against a vector of key prefixes. Worst-case cost is files × directories plus registry candidates × selected keys. Registry prefixes omit the view, so a parent in one view can incorrectly suppress a distinct descendant/value in the other. Nested directories themselves are not suppressed by the file check. `apps/cli/src/main.rs:1533-1563` also searches all targets per explicit selection.

**Change after R0:** use normalized component-aware ancestor lookup keyed by namespace, hive and registry view, and a one-pass identity index for explicit selections that preserves ambiguous-match refusal. **Accept:** large sibling sets and deep trees, x86/x64 lookalikes, similar prefixes, duplicate selections and protected descendants. Preserve exact safe target ordering or explicitly invalidate old fingerprints. Measure comparisons and plan time separately from traversal.

### F14 · P1 · Scanner/Windows · M — Budget open handles and registry value work

`crates/scanner/src/lib.rs:77-83` and `crates/scanner/src/lib.rs:150-181` retain a `same_file::Handle` for every distinct successfully identified regular file until return. The locked [Windows implementation](https://docs.rs/crate/same-file/1.0.6/source/src/win.rs) owns the handle for identity stability. CLI junk defaults to 50k entries (`apps/cli/src/main.rs:2178-2210`); desktop forced scan allows 200k. Overlapping roots spend the visit budget before deduplication (`crates/scanner/src/lib.rs:126-148`). The registry budget counts keys, while each key eagerly collects subkeys and decoded or hex-formatted values, even for non-shared branches where only read status is used (`crates/scanner/src/lib.rs:299-365`, `crates/windows/src/lib.rs:2088-2110`).

**Change:** profile peak handles, add a safe handle budget with explicit incomplete accounting, and avoid redundant walks only when evidence and depth coverage are equivalent. Do not replace owned handles with unstable file indices. Separate owned-key readability checks from shared-value matching, stream large value sets with byte/count limits and cancellation, and retain incomplete-branch protection. **Accept:** 1k/8k/50k fixture files, hard links, overlapping roots, access denial, one high-fanout registry key and cancellation mid-key. Report handle high-water, cancellation latency, exact logical/deduplicated totals and visible truncation; never treat missing identity as proof of reclaimable space.

### F15 · P2 · Junk · S — Compile filters once per scan

`crates/junk/src/lib.rs:73-116` applies include patterns to each candidate; `crates/exporters/src/lib.rs:80-102` lowercases, tokenizes and allocates a fresh matching row per attempt. Exclusions renormalize both operands and build character vectors for ancestor matches; age filters request metadata again (`crates/junk/src/lib.rs:136-218`). Both desktop and CLI use the shared preview (`apps/desktop/src/main.rs:4265-4282`, `apps/cli/src/main.rs:15081-15101`).

**Change:** precompile patterns and exclusions separately, reuse scratch space, carry scan-time modification evidence for previews and keep fresh execution checks. **Accept:** compare 1/20/100 patterns on the same trees, including deep paths, Unicode, escaped characters, age boundaries and unavailable timestamps. Candidate order, negative controls, byte totals and approval fingerprints must agree for unchanged scope. Preserve the different backslash semantics for filename and path patterns.

### F16 · P1 · Windows/desktop · M — Reduce inventory work without caching authority

`crates/windows/src/lib.rs:651-675` enumerates registry views and MSI. Deduplication searches a growing vector, then sorting lowercases display names inside comparisons (`crates/windows/src/lib.rs:1692-1758`). For 10k all-distinct inputs the linear search implies 49,995,000 predicate calls, not a measured duration. Live Programs then calls the broad metadata routine per entry (`apps/desktop/src/main.rs:343-358`, `crates/windows/src/lib.rs:1638-1688`). Picker confirmation runs discovery before spawning the execution thread (`apps/desktop/src/picker.rs:1166-1194`).

For reviewed leftovers the cost repeats: `apps/elevated-worker/src/main.rs:470-494` rediscovers inventory for initial ownership and again when the revalidation callback runs (`crates/backup/src/reviewed.rs:268`, `crates/backup/src/reviewed.rs:320`). `crates/core/src/lib.rs:82-128` needs unique ownership, not simply a matching known owner. Discovery can return partial data after logging a failed registry view. **Do not treat a cached owner or incomplete enumeration as proof that no other owner exists.**

**Change:** bucket plausible duplicates by strong identity and fallback fields, preserve first-match ordering and the exact merge predicate, update indexes after enrichment, cache display sort keys and defer unused details. Move picker discovery off the UI thread with stale-result rejection. Profile both ownership checks; maintain live coverage and fail closed when required views are unavailable. Only narrow enumeration if equivalent competing-owner detection is proven. **Accept:** 1k/5k/10k all-distinct and mixed MSI/registry inputs, dual views, side-by-side versions, two accounts, changed or newly ambiguous ownership during backup, denied view and cancellation. Compare exact merged entries, registry reads, UI response and inventory calls per item.

## Release and maintenance follow-through

- **L1 · P1 · Release engineering:** keep previews separate from trusted updates. `installer/build.ps1:133-156` has a signing path; `scripts/release/setup_preview.ps1:31-36` pins the Inno compiler and `.github/workflows/windows-setup-preview.yml:79-108` separates publication. The [v1.2.7 release](https://github.com/suryavamsi6/wcleaner/releases/tag/v1.2.7) was marked an unsigned pre-release, while `website/index.html:64` and `website/index.html:160-164` still described 1.2.5 at review time. Use one reviewed preview descriptor for both structured and visible download information, or omit version-specific examples. Keep explicit unsigned/testing language. For production require timestamped signing of payloads, helper, uninstaller and outer installer; verify signer and bytes, then run the [installer lifecycle](../validation/installer/README.md) and [Inno-specific matrix](standalone-inno-preview.md) on disposable Windows VMs. A checksum is not publisher identity.
- **L2 · P2 · Maintainers:** `apps/cli/src/main.rs` and `crates/windows/src/lib.rs` contain 17,948 and 13,462 lines respectively, including tests. Split by workflow as adjacent findings are fixed, not as a blanket rewrite. First extract update staging/dispatch and shared execution-outcome handling. Keep one approval/recovery policy across desktop and CLI. Bring `operation-contracts.md`’s earlier “unimplemented” statement into agreement with its later worker descriptions and clarify [preview publication](windows-setup-preview.md) versus production distribution. Require behavior tests at both entry points before moving boundaries.

## How to close work items

1. Copy the ID, source references and acceptance paragraph into a focused issue. Record affected product channel, owner, baseline commit, fixture, OS build, architecture and negative controls. Prioritize R0/R1/R2/R5 before any optimization that changes eligibility or recovery, S1/S2 independently, then B1 before performance claims.
2. Reproduce dependency evidence with `cargo deny --locked check advisories sources`, `cargo deny --locked --offline --format json check advisories --audit-compatible-output` and `cargo tree --locked --workspace --target x86_64-pc-windows-msvc -e normal -i grid`. Deduplicate maintenance notices by advisory ID. Check `gh api 'advisories?ecosystem=rust&affects=grid%400.18.0'` independently; repeat for the newly resolved versions. Use `cargo metadata --locked --format-version 1 --filter-platform x86_64-pc-windows-msvc` to locate bundled dependencies without publishing workstation paths.
3. Run narrowly scoped synthetic regressions first. For landing Rust changes follow the [workspace checks](../README.md). Use isolated resettable VMs and disposable volumes for destructive validation, never real developer data. Require before/after controls, interruption and reopen, cancellation with non-success status, and verified restore. Do not upload inventories, journals, private traces or backups as evidence.
4. Report measured changes and unresolved criteria separately. This report changed no executable code. No new app benchmark, build, Rust test suite, network privacy observation, installer lifecycle, destructive fixture or live Windows recovery drill was run for this review. Historical samples and static findings are not release approval.
