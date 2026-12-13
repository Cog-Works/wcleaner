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
