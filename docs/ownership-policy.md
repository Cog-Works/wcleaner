# Ownership and exclusion policy

Implementation anchor: `wcleaner_core::assess_candidate`

Leftover scanning must produce a deterministic reason list for every candidate. A candidate is never deletion-approved by this policy alone; it only becomes selectable for review in a typed operation plan.

## Evidence ranking

Evidence confidence is ordered `High > Medium > Low`.

- Product identity and exact install-registry ownership are high-confidence evidence.
- Exact install location and traced change ownership are medium-to-high evidence depending on corroboration.
- Publisher/display-name/path-only matches are lower confidence unless corroborated.
- Similar names are never automatic candidates, even when a display-name match looks strong.

Scan intensity sets the lowest evidence confidence that can become a candidate:

| Intensity | Candidate threshold |
| --- | --- |
| Safe | High |
| Moderate | Medium |
| Advanced | Low |

## Leftovers of an uninstalled program

Implementation anchor: `wcleaner_core::leftovers`

A vendor uninstaller removes the registration that normally proves ownership. The desktop review then looks for the exact name of the removed program instead:

- The name is the display name without its version and build ("Fixture 1.0.3 (x64)" is "Fixture"), also combined with the publisher, and the name of the folder that held the program. Spaces, hyphens and case don't matter. "Fixture Tools" is a different name.
- Files: directly in Roaming, Local, `Local\Programs`, LocalLow, ProgramData, the Program Files folders and the Start Menu, or inside the publisher's folder there. A folder named `<name>-updater` counts too. Temp folders are left to Junk Files.
- Registry: `Software\<name>`, `Software\<publisher>\<name>`, `Software\<product GUID>` and the program's own file type or link type in `Software\Classes`, for this user and the computer.
- These are medium-confidence matches, so the first scan runs at Moderate. Nothing is selected in advance. All changes still need a review, an approval and a verified backup.

The plan names the folder or key each item was found under. Before the backup and again before the deletion, the helper refuses an item when that place can belong to more than one program (`Microsoft`, `Common Files`, `Temp` and similar), when the item is outside it, when the program is registered again, when an installed program has the same name, is by a publisher of that name or is registered inside it, or when the list of installed programs is incomplete. One list may serve items for three seconds. The exact file or key is compared with the review every time.

After an item is removed, folders and keys above it that are empty are removed too, up to the program's own folder or key. Restoring the item creates them again. A key that has subkeys can be selected too. It is removed after its subkeys and only when none is left. Restoring it brings back its values and never touches subkeys that exist again.

Without admin rights Windows does not list what other accounts installed for themselves. That is no gap for an item in the user's own profile folder or their part of the registry, which only their own or the computer's programs can own. Any other item, such as one in ProgramData, is checked by the elevated helper, which sees every account. Any other failure to read the installed programs locks the whole review.

The CLI does not search this way yet. It uses the registered folder and exact display name.

## Hard exclusions and review-only outcomes

These rules run before evidence ranking:

- Custom exclusion roots are `Excluded`, including their children, case-insensitively.
- Windows system roots, user document/data locations, and redirected or ambiguous paths are `ManualReview`.
- Shared dependencies and shared ownership are always `ManualReview`.
- Similar-name-only matches are always `ManualReview`.
- Missing ownership evidence is `ManualReview`.
- Evidence below the selected scan threshold is `ManualReview` with a `BelowThreshold` reason.

The reason list is sorted deterministically for identical inputs. Protected, excluded, ambiguous, shared, redirected, unreadable, or changed items must be skipped from automatic selection rather than guessed.
