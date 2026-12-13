# Hunter mode guide

Hunter mode identifies which installed program owns a visible application window before offering an action. Identification is evidence-based and intentionally conservative; ambiguous or changed targets fail closed.

## Review live window matches

```powershell
wcleaner-cli hunter windows
```

Review each visible window title, HWND, process ID, executable path, inventory stable ID, and ambiguity information. Matching is currently install-location based only. It does not yet use shortcuts, uninstaller command paths, product IDs, file version resources, services, or child-process correlation.

A missing match means no reliable evidence was found. It does not mean the window is safe to associate manually. Elevated or protected process paths can be unavailable and are reported as unknown rather than guessed.

## Uninstall only after exact identity resolution

```powershell
wcleaner-cli hunter uninstall --pid <PID> --approve --database wcleaner-history.db
```

Use `--stable-id <STABLE_ID>` when reviewing or disambiguating the exact inventory entry. Omitting `--approve` stops before execution. The command re-enumerates live visible windows immediately before execution and rejects missing, ambiguous, changed, or dead targets before reuse of the journaled vendor-uninstall path.

Review the standard uninstall guide before proceeding. Hunter identification does not remove the need for vendor command review, restore-point policy, operation history, or post-uninstall leftover review.

## Interaction boundaries

- There is no graphical crosshair, overlay, taskbar icon targeting, tray icon identification, or Explorer integration yet.
- The desktop Hunter page is a searchable read-only list with a row cap.
- A window executable under an install location is correlation evidence, not proof that every resource belongs to that program.
- Real vendor uninstall execution requires disposable VM validation; do not test destructive actions on a developer or production machine.

## If identity is ambiguous

Stop. Do not force a match based on window title alone. Use read-only inventory details, install locations, process executable paths, and manual OS tools to establish identity, then use the standard inventory/uninstall flow with the exact stable ID if appropriate.
