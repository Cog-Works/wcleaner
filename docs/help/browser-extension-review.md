# Browser extension review guide

Browser extension inventory is read-only. It uses browser metadata files and does not enumerate browsing history, cookies, page content, passwords, or other browsing content.

## 1. Review profile identity first

```powershell
wcleaner-cli browser profiles
```

Check browser, exact profile ID, profile root, extension counts, metadata issues, and running browser process IDs. Profile display names can repeat; never treat the display name as unique identity.

## 2. Inventory extensions

```powershell
wcleaner-cli browser extensions
```

Review each extension with its browser, profile ID, extension ID, version, enabled state, source/location, and managed-or-policy state. Two extensions with the same display name or the same extension ID can still be separate records when they belong to isolated profiles.

Metadata problems are evidence, not details to ignore. Malformed preferences, unavailable stores, unsafe extension paths, or ambiguous localization mean removal planning may be blocked.

## 3. Plan one extension before any future removal

```powershell
wcleaner-cli browser extension-plan --stable-id <STABLE_ID>
```

The plan is read-only. It resolves exactly one extension and reports the exact profile, preference database, preference record ID, extension path when safely available, managed/policy state, running-browser process IDs or process-enumeration errors, the direct-removal versus uninstall-plus-residue-review assessment, blockers, and uncertainty.

A managed or policy-controlled extension is not a normal user removal target. Running browsers, sync state, missing safe paths, or malformed metadata are reasons to stop rather than manually edit browser profile files.

## 4. Remove one eligible Firefox extension

```powershell
wcleaner-cli browser extension-remove --stable-id <STABLE_ID> --approve
```

Use this only after reviewing the exact browser, profile ID, extension ID, and managed/policy state. Firefox must stay closed. The operation is limited to one profile-owned regular Firefox extension: it copy-backs-up `extensions.json`, replaces that file atomically, verifies the exact post-removal metadata, and quarantines only exact payload candidates inside that profile's `extensions` directory.

Read the machine-readable completion in the output. `verified` means the direct removal and payload quarantine were verified. `verified_with_residue` means the direct removal was verified but extension settings/preferences or refused declared payload paths need separate residue review. `uncertain` means verification, payload evidence, residue evidence, or browser-running evidence was incomplete; do not treat the removal as successful without reviewing the operation history and backups.

Managed or policy-controlled extensions are never removed by this workflow. Chromium-family removal is refused because `Secure Preferences` is tamper-signed, package-backed Edge uninstall plus residue review is not implemented, and legacy Internet Explorer removal is not implemented. Firefox Sync, extension-store synchronization, or enterprise policy can reinstall an extension outside the local removal guarantee.

Do not treat manually editing `Secure Preferences`, `Preferences`, or Firefox extension metadata as an equivalent supported workflow. Legacy Internet Explorer inventory is also incomplete, and real-browser differential validation still requires fixture VMs.
