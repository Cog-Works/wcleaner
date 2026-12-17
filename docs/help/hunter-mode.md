# Hunter mode guide

Hunter mode identifies which installed program owns a visible application window, desktop shortcut, notification-area icon, or dropped file before offering an action. Identification is evidence-based and intentionally conservative; ambiguous or changed targets fail closed. Window titles, shortcut names, file names, and tray labels are display or correlation evidence only, never product identity.

## Use the floating picker

```powershell
wcleaner-cli picker
```

The picker is a small always-on-top unelevated window. Drag its crosshair onto a window, desktop shortcut, or notification-area icon, or drop exactly one file or shortcut onto the picker. Press Escape to close it. When the picker tray-icon preference is enabled, the picker exposes a WCleaner notification-area return icon; clicking it restores the picker after minimization.

Windows and tray-icon owners resolve through their process executable paths. Shortcuts and dropped `.lnk` files resolve through their target paths; other dropped files resolve through the dropped path itself. Those paths are matched only against inventory install locations. Matching is case-insensitive and treats verbatim and 8.3 short-name spellings of the same namespace path as equivalent without following links. Unsupported notification-area shell layouts, dropped multi-file batches, and the picker itself produce a safe unresolved state rather than a guessed target.

## Review live window matches

```powershell
wcleaner-cli hunter windows
```

Review each visible window title, HWND, process ID, executable path, inventory stable ID, and ambiguity information. Matching is currently install-location based only. It does not yet use uninstaller command paths, product IDs, file version resources, services, or child-process correlation.

A missing match means no reliable evidence was found. It does not mean the window is safe to associate manually. Elevated or protected process paths can be unavailable and are reported as unknown rather than guessed.

## Uninstall only after exact identity resolution

```powershell
wcleaner-cli hunter uninstall --pid <PID> --approve --database wcleaner-history.db
```

Use `--stable-id <STABLE_ID>` when reviewing or disambiguating the exact inventory entry. Omitting `--approve` stops before execution. The command re-enumerates live visible windows immediately before execution and rejects missing, ambiguous, changed, or dead targets before reuse of the journaled vendor-uninstall path.

Review the standard uninstall guide before proceeding. Hunter identification does not remove the need for vendor command review, restore-point policy, operation history, or post-uninstall leftover review.

## Interaction boundaries

- The desktop Hunter page is a searchable read-only list with a row cap.
- A window executable or resolved filesystem target under an install location is correlation evidence, not proof that every resource belongs to that program.
- Tray-icon ownership currently understands the legacy notification-area toolbar contract. Other shell layouts, including a bitness mismatch between picker and shell, fail closed rather than attributing the icon to Explorer.
- Real vendor uninstall execution requires disposable VM validation; do not test destructive actions on a developer or production machine.

## If identity is ambiguous

Stop. Do not force a match based on a window title or shortcut label alone. The picker never turns an ambiguous match into a stable product identity for downstream actions. Use read-only inventory details, install locations, process executable paths, and manual OS tools to establish identity, then use the standard inventory/uninstall flow with the exact stable ID if appropriate.
