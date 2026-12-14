# Browser extension inventory and removal

Implementation anchors: `wcleaner-browser`, `wcleaner_windows::browser_inventory_for_current_user`, and `wcleaner-cli browser extensions`.

Inventory is read-only and uses browser metadata only. It does not enumerate browsing history, cookies, page content, passwords, or other browsing content. File-backed inventory opens only the metadata allowlist (`Secure Preferences`, `Preferences`, `manifest.json`, `messages.json`, and `extensions.json`); tests use a recording reader and decoy `History`, `Cookies`, `places.sqlite`, and `cookies.sqlite` files to catch regressions.

## Inventory guarantees

- Chromium profile discovery covers `Default` and numbered `Profile N` directories for Chrome and Edge, with deterministic profile ordering and profile-name metadata.
- Opera Stable uses its single roaming profile root; Firefox profiles are discovered beneath the roaming Firefox `Profiles` directory. Browsers whose roots are absent are absent from inventory, not errors and not synthetic empty profiles.
- Extension identity includes browser, profile ID, and extension ID, so two same-named profiles do not merge records.
- Chromium inventory parses `Secure Preferences` or `Preferences`, extension state, install location, embedded or on-disk manifests, versions, and `_locales` message names.
- Numeric Chromium policy locations 5 and 6, policy-labeled locations, and default/OEM-installed extensions are marked `managed_or_policy`.
- Firefox inventory parses `extensions.json`, extension type, active/user-disabled state, system state, localized display name, and top-level version.
- Legacy Internet Explorer inventory enumerates only the fixed COM extension registry metadata locations for Browser Helper Objects, toolbars, URL search hooks, Explorer Bars, and IE command extensions. It normalizes CLSIDs, records hive/view source, resolves class display names, interprets the `Ext\Settings` disabled flag, and marks `Policies\Ext\CLSID` entries as managed/policy-controlled. Absent IE keys are not an error. COM server paths are deliberately not exposed as cleanup scan paths.
- Malformed or unavailable metadata is reported as an issue instead of guessed. Structurally wrong containers, malformed embedded or on-disk manifests, malformed locale messages, malformed Firefox addon entries, malformed IE GUIDs/policy values, and unreadable registry keys do not panic or silently produce extension rows.
- Access-denied or locked Chromium/Firefox stores fail with explicit `access denied or locked` issues and produce no extension rows for those profiles.
- Chromium extension paths containing absolute or parent traversal components are not exposed as scan paths.
- Synthetic tests cover Chrome, Edge, Opera and Firefox adapters; legacy IE source/state/policy normalization; two same-named profiles with different IDs/directories; repeated extension IDs in isolated profiles; localized names; disabled items; policy/system state; malformed metadata; locked stores; missing browsers; traversal paths; deterministic discovery; narrow metadata access; and Firefox version/state handling. A Windows-only regression test also holds real exclusive file locks on Chromium and Firefox stores.

CLI smoke command:

```powershell
cargo run -p wcleaner-cli -- browser extensions
```

## Removal workflow separation

`wcleaner-cli browser extension-plan --stable-id ...` remains read-only. It resolves exactly one inventoried extension, reports a machine-readable `removal_assessment`, managed/policy state, running-browser process IDs (or an explicit process-enumeration error), the exact profile, preference database file, preference record ID, extension path when safely available, and explicit blockers/uncertainty. Output sets `read_only: true` and `mutation_enabled: false`; other profiles and extensions are explicitly out of scope.

The assessment separates the two removal shapes instead of conflating them:

- **Direct profile removal**: remove one exact browser-profile extension record and exact in-profile payload candidates. This is implemented only for eligible Firefox extensions.
- **Uninstall plus residue review**: package-backed Edge extensions belong to a Windows-app uninstall workflow followed by separate residue review. Inventory does not yet correlate an Edge extension with a supported package identity or uninstall broker, so this workflow is not implemented.

Chromium-family direct editing (Chrome, Opera, and Chromium Edge) is refused because `Secure Preferences` is tamper-signed/HMAC-protected and there is no supported noninteractive browser-native removal flow in the shared engine. Legacy Internet Explorer removal is also refused pending real IE11 fixture validation. Managed or policy-controlled extensions are refused before mutation for every browser.

Residue review is deliberately separate from direct removal. Firefox removal reports exact residue evidence but does not edit `extension-settings.json`, `extension-preferences.json`, `prefs.js`, startup cache, sync state, or declared payload paths that fail exact in-profile containment validation.

## Firefox direct removal execution

`browser extension-remove --stable-id <id> --approve` removes exactly one eligible Firefox extension through the approval/journal pipeline. Scope and guarantees:

- Preconditions enforced before mutation: exactly one inventoried extension, Firefox browser, not managed/policy-controlled, no running Firefox processes, process enumeration did not fail, the entry is a profile-owned regular extension (`location: app-profile`, `type: extension`), the profile and extensions directory are real unredirected canonical directories, `extensions.json` is a real unredirected file, and `extensions.json` still matches the SHA-256 captured at approval time.
- Mutation order is backup-first: `extensions.json` is copy-backed-up into the protected vault, the verified stored backup bytes must SHA-256-match the approved pre-mutation state, the updated `extensions.json` is staged with create-new semantics (never truncating or following a preexisting staging link) and atomically renamed, and only then payload candidates (`extensions/<id>.xpi`, `extensions/<id>`, and a metadata-declared path only when it is exactly inside that profile's `extensions` directory) are quarantined through the standard verified vault pipeline.
- Payload backup identities are unique per exact payload path, so packed `.xpi` and unpacked directory forms cannot overwrite or reuse each other's backup. Payload paths outside the exact profile extensions directory and link/reparse payloads are never touched.
- Before/after evidence is recorded in the worker result: `extensions.json` SHA-256, extension IDs, target presence, payload presence evidence, running-process counts or enumeration errors, backup IDs, residue scan results, explicit caveats, and reversal instructions.
- Post-mutation verification reparses the actual file and requires exact semantic equality with the approved planned result: the target is absent and every other extension/browser metadata value is unchanged. Any difference is reported as verification failure, not success.
- Completion is machine-readable: `verified` means metadata removal and payload quarantine verified with no required residue review; `verified_with_residue` means the direct removal verified but exact residue references or refused declared payload paths require separate review; `uncertain` means verification, payload quarantine, residue evidence, or browser-running evidence was incomplete or inconsistent. The CLI emits the full worker detail and the desktop result text distinguishes these states instead of simply claiming removal.
- Profile isolation: only the exact approved profile record and its exact payload candidates are in scope. Synthetic fixtures with two same-display-name profiles verify that the unselected profile remains byte-for-byte unchanged; managed/system extension entries and control payloads in the selected profile remain intact.
- Reversal: restore `extensions.json` from the copy backup and restore quarantined payload files through the backup manager. Firefox Sync, extension-store synchronization, and enterprise policy can reinstall an extension and are explicitly outside this local removal guarantee.
- Interruption is fail-closed rather than silently replayed: if a restart interrupts the operation after `extensions.json` has changed, the approval hash no longer matches and a later retry refuses mutation. Recovery uses the verified backups through the backup manager; automatic interrupted-removal resume is not yet claimed.

Hermetic execution tests cover exact profile isolation with two same-display-name profiles, before/after evidence, backup-first ordering, managed-target refusal before mutation, changed-hash refusal before mutation, backup failure and backup-byte mismatch before mutation, traversal IDs, packed plus unpacked payload forms, payload quarantine failure as `uncertain` with backup-based restoration of the original profile tree, post-mutation tampering as `uncertain`, running-browser preflight blocking, browser start during removal as `uncertain`, process-enumeration failure before/after mutation, residue references as a separate `verified_with_residue` outcome, canonical/redirected-profile refusal, redirected `extensions.json` and payload refusal before mutation, staging-link non-truncation, and declared-payload containment.

## Live removal evidence (Windows Server 2022 x64, synthetic Firefox profile)

Earlier live evidence for the first WC-44 slice used a synthetic Firefox profile (`fxtest.default-release`) fabricated under the real per-user Firefox profiles root with two extensions (target + control) and one theme, each with payload files under `extensions/`. Execution through the real elevated worker:

- Inventory discovered exactly the two extensions (theme correctly excluded by type).
- `browser extension-remove` on the target completed 1 item: the target entry was removed from `extensions.json`, the control extension and theme entries remained byte-meaningfully intact, the target payload xpi was quarantined into the backup vault, and the control payload survived untouched.
- Fail-closed negative evidence: before the hash-contract fix, both validation failure (`TargetOutsidePlan`) and content-mismatch failure (`extensions.json changed since approval`) left the profile completely unmodified — no partial mutation on any failure path.

That evidence validated the underlying worker/vault path, but it predates the current shared orchestration, residue review, completion states, canonical-path checks, and desktop/CLI completion reporting. Those additions currently have hermetic and Windows-target compile evidence only and still need a fresh resettable-VM run.

Two real bugs were found and fixed through the earlier evidence: the CLI approval hash and the worker revalidation hash both used the 16-character FNV identity digest instead of the 64-character SHA-256 approval fingerprint. Both now use `approval_fingerprint`.

## Explicit gaps before WC-44 can close

- Real Mozilla-signed Firefox with Sync enabled, enterprise-policy reinstall behavior, real running Firefox processes, locked stores, and browser writes racing removal all require resettable Windows VM validation.
- The current orchestration has not yet been rerun end-to-end on a real Windows VM after moving execution into `wcleaner-browser`; Windows CI is compile/test evidence, not browser behavioral evidence.
- Real junction/redirected-profile behavior, ACL preservation nuances, and canonicalization edge cases need Windows filesystem fixtures.
- Chromium-family removal remains refused by design until a supported browser-native or otherwise integrity-safe flow exists; no HMAC tampering workaround will be implemented.
- Package-backed Edge uninstall plus residue review is not implemented because extension-to-package identity correlation and an approved uninstall broker do not exist yet.
- Legacy IE removal is not implemented; real IE11 registry/COM semantics, indirect resource names, architecture-specific duplicate registration, and removal reversal require fixture validation.
- Automatic resume of a partially applied Firefox extension removal is not claimed. Interruption is journaled and retries fail closed when the approved hash no longer matches; recovery is through verified backups.
- Source/location semantics need differential validation against real browser releases in the fixture VM lab, including legacy IE11 where the OS still provides it.
