# File and registry leftover review guide

Leftover scans are read-only evidence gathering. A scan candidate is not automatically safe to delete; ownership, sharing, protection, scope, and truncation decide what can even be considered for automatic cleanup.

## Scan a bounded file root

```powershell
wcleaner-cli scan files --root "C:\\Path\\To\\Review"
```

Use the narrowest credible root first. Adjust intensity deliberately:

- `safe` favors high-confidence ownership evidence;
- `moderate` broadens review;
- `advanced` is for deeper review, not blanket deletion consent.

Control scan bounds and exclusions explicitly:

```powershell
wcleaner-cli scan files --root "C:\\Path\\To\\Review" --intensity moderate --max-depth 8 --max-entries 10000 --exclude "C:\\Path\\To\\Preserve"
```

Review `candidates`, evidence disposition, reclaimable bytes, `issues`, `truncated`, and `cancelled`. A truncated or cancelled scan is incomplete evidence. Manual-review, shared, protected, redirected, or ambiguous items must not be treated as approved cleanup targets.

## Scan a bounded registry key

```powershell
wcleaner-cli scan registry --key "HKCU\\Software\\Vendor\\Product"
wcleaner-cli scan registry --key "HKLM\\Software\\Vendor\\Product" --view x64
```

Use `--view x86` when reviewing a 32-bit registry-view root. Repeat `--match` only when narrowing review terms intentionally, and use `--exclude` for keys that must be preserved. When the root itself is shared, pass `--shared`; the scan then proposes only matching values and does not turn the shared parent or sibling subkeys into key candidates.

An exact key below an already-loaded user hive can be reviewed explicitly, for example `HKU\S-1-5-21-...\Software\Vendor\Product`. This is a per-account opt-in for that exact key only. The scanner does not enumerate accounts, load offline hives, or scan a broad `HKU\<SID>` root, and user-hive scan output is not mutation authority.

Do not interpret a matching vendor or product name as exclusive ownership. Uninstaller keys, shared components, COM registration, services, drivers, and user settings can be shared or required by other software.

## Ownership rules to apply

- Prefer exact install-root and uninstall-entry evidence over name similarity.
- Preserve sibling files, sibling registry values, and negative controls.
- Do not broaden a scan root merely to increase matches.
- Do not clean anything while scan output is truncated, cancelled, ambiguous, or manually excluded.
- Treat descendants of an approved parent as covered by that parent rather than independent additional evidence.

## After an uninstall in the desktop app

Choose **Leftovers** after the uninstaller finishes. The review lists folders and registry keys that carry the exact name of the program, such as its settings, cache and downloaded updates. **Registry keys** and **Files** each show how many items were found.

Nothing is selected in advance. Look through the list first: these folders can hold settings, sign-ins and work that you want to keep. Items that an installed program may use can't be selected. A key with subkeys can be removed after its subkeys are gone, so scan again to finish.

Removed leftovers go to the backup vault first, so they still take up space until the backup is deleted.

## Current limits

Scan output and ownership policy are infrastructure for reviewed cleanup, not proof that every candidate is safe. Real cleanup validation requires disposable files/registry fixtures and negative controls; do not test destructive cleanup on a developer or production machine.
