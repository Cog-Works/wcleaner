# Browser extension inventory

Implementation anchors: `wcleaner-browser`, `wcleaner_windows::browser_profile_roots_for_current_user`, and `wcleaner-cli browser extensions`.

Inventory is read-only and uses browser metadata files only. It does not enumerate browsing history, cookies, page content, passwords, or other browsing content.

## Current guarantees

- Chromium profile discovery covers `Default` and numbered `Profile N` directories for Chrome and Edge, with deterministic profile ordering and profile-name metadata.
- Opera Stable uses its single roaming profile root; Firefox profiles are discovered beneath the roaming Firefox `Profiles` directory.
- Extension identity includes browser, profile ID, and extension ID, so two same-named profiles do not merge records.
- Chromium inventory parses `Secure Preferences` or `Preferences`, extension state, install location, embedded or on-disk manifests, versions, and `_locales` message names.
- Numeric Chromium policy locations 5 and 6, policy-labeled locations, and default/OEM-installed extensions are marked `managed_or_policy`.
- Firefox inventory parses `extensions.json`, extension type, active/user-disabled state, system state, localized display name, and top-level version.
- Malformed or unavailable metadata is reported as an issue instead of guessed.
- Chromium extension paths containing absolute or parent traversal components are not exposed as scan paths.
- Synthetic tests cover two same-named profiles, repeated extension IDs in isolated profiles, localized names, disabled items, policy/system state, malformed metadata, traversal paths, deterministic discovery, and Firefox version/state handling.

CLI smoke command:

```powershell
cargo run -p wcleaner-cli -- browser extensions
```

## Explicit gaps before WC-43 can close

- Legacy Internet Explorer inventory is not implemented.
- Locked-store behavior is not yet covered by a controlled concurrent-access fixture.
- Source/location semantics need differential validation against real browser releases in the fixture VM lab.
- Removal, running-browser handling, sync reinstall behavior, and profile-isolated mutation belong to WC-44 and are not implemented.

## Removal planning foundation for WC-44

`wcleaner-cli browser extension-plan --stable-id ...` is read-only. It resolves exactly one inventoried extension, reports managed/policy state, running-browser process IDs, the exact profile, preference database file, preference record ID, extension path when safely available, and explicit blockers/uncertainty. Output sets `read_only: true` and `mutation_enabled: false`; other profiles and extensions are explicitly out of scope.

Local Windows Server 2022 x64 evidence: a current Edge extension plan resolved one stable ID without mutation, reported policy control and missing safe path as blockers, and a missing stable ID exited 4. Actual removal, browser-native uninstall brokering, sync reinstall handling, residue review, and before/after fixture validation remain unimplemented.
CLI `browser profiles` now emits read-only machine-readable browser/profile identity, profile root existence, per-profile extension counts, inventory issues, and currently running browser process IDs. Local evidence on Windows Server 2022 found the Edge default profile with 10 extensions and no running browser processes; no profile data was mutated or uploaded.


## Firefox extension removal (WC-44 slice)

`browser extension-remove --stable-id <id> --approve` removes exactly one Firefox extension through the approval/journal pipeline. Scope and guarantees:

- Only Firefox is supported: Chromium Secure Preferences is tamper-signed (HMAC), so direct preference editing is unsafe and Chromium removal remains refused with an explicit error.
- Preconditions enforced before mutation: exactly one inventoried extension, not managed/policy-controlled, Firefox not running, the entry is a profile-owned regular extension (`location: app-profile`, `type: extension`), and extensions.json still matches the SHA-256 captured at approval time.
- Mutation order is backup-first: extensions.json is copy-backed-up into the vault (hash-verified `file-copies` backup), the updated extensions.json is staged and atomically renamed, the removal is verified by re-parsing (target absent, all other extension IDs unchanged), and only then payload candidates (`extensions/<id>.xpi` / `extensions/<id>` inside the exact profile) are quarantined through the standard vault pipeline. Payload paths outside the profile extensions directory are never touched; failures are honestly reported as `payload_warnings` rather than hidden.
- Profile isolation: only the exact approved profile record and its payload paths are in scope. Other profiles, other extensions, and other browsers are verification-checked or out of scope.
- Reversal: restore extensions.json from the copy backup and restore quarantined payload files through the backup manager. Firefox Sync or policy reinstalls are explicitly outside the guarantee.
- Adapter evidence covers exact-removal planning, refusal of system/missing/traversal entries, tamper detection in verification, copy-backup round-trip with idempotency, and tamper detection in stored copies. Real end-to-end removal requires a disposable VM with a Firefox fixture.


## Live removal evidence (Windows Server 2022 x64, synthetic Firefox profile)

A synthetic Firefox profile (`fxtest.default-release`) was fabricated under the real per-user Firefox profiles root with two extensions (target + control) and one theme, each with payload files under `extensions/`. Live execution through the real elevated worker:

- Inventory discovered exactly the two extensions (theme correctly excluded by type).
- `browser extension-remove` on the target completed 1 item: the target entry was removed from `extensions.json`, the control extension and theme entries remained byte-meaningfully intact, the target payload xpi was quarantined into the backup vault, and the control payload survived untouched.
- Fail-closed negative evidence: before the hash-contract fix below, both validation failure (`TargetOutsidePlan`) and content-mismatch failure (`extensions.json changed since approval`) left the profile completely unmodified — no partial mutation on any failure path.

Two real bugs were found and fixed through this evidence: the CLI approval hash and the worker revalidation hash both used the 16-character FNV identity digest instead of the 64-character SHA-256 approval fingerprint, so removal could never pass its own tamper-evidence contract. Both now use `approval_fingerprint`.

Still unverified: real Mozilla-signed Firefox with Sync-reinstall behavior, and any Chromium-family removal (Secure Preferences is HMAC-signed; direct editing remains refused by design).
