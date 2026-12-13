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

The plan is read-only. It resolves exactly one extension and reports the exact profile, preference database, preference record ID, extension path when safely available, managed/policy state, running-browser process IDs, blockers, and uncertainty.

A managed or policy-controlled extension is not a normal user removal target. Running browsers, sync state, missing safe paths, or malformed metadata are reasons to stop rather than manually edit browser profile files.

## Current limits

Removal is not implemented yet. There is no browser-native uninstall broker, sync reinstall handling, residue review, locked-store validation, or destructive rollback evidence. Do not treat editing `Secure Preferences`, `Preferences`, or Firefox extension metadata manually as an equivalent supported workflow.

Legacy Internet Explorer inventory is also incomplete, and real-browser differential validation still requires fixture VMs.
