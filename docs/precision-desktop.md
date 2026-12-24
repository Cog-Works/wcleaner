# Precision desktop (ZGX)

The desktop renders these screens in Rust using the workspace's pinned ZGX
commit. There is no browser component, mock data source, runtime asset
download or dependency on a design editor.

## Layout

- The window follows the Sunrise design: a halftone sunrise behind one
  floating panel per tool, tabs in the title bar and a floating action bar.
  The backdrop is drawn in Rust (`precision/backdrop.rs`), follows the accent
  color, takes no input and is left out in high contrast. The sun climbs
  behind Home's glass panel and goes down again behind a tool; a window that is
  too low for that keeps it where it is.
- The app opens on **Home**: a search field over the tools, which also finds
  installed programs and junk files. Opening a result only navigates.
  Home greets people by the first name on their Windows account. The name is
  read once per start, on a background thread, and is only shown: never saved,
  logged or sent (`wcleaner_windows::signed_in_first_name`).
  **Settings → Start page** can open a tool instead. A start page saved by an
  earlier version is kept.
- The tabs are Home, Cleanup, Uninstall, System and Safety. The other tools of
  a section are at the right of the panel header, next to that tool's search.
  Labels fold to icons in a narrow window.
- The action bar says what the current step is and holds its main button.
  **Actions** (`Ctrl+K`) lists what else the page offers. Its text is a status,
  never a claim about work that has not been verified.
- Programs shows cards by default, as many in a row as fit. The list keeps
  its columns; a view saved by an earlier version is kept. Trailing columns
  fold away before the side pane moves below. A short workspace scrolls so
  enlarged text can't obscure the list.
- Junk Files keeps the ring in place while the files next to it scroll. The
  ring grows with the window up to 560 points. In a narrow window the files
  move below it.
- `apps/desktop/src/precision.rs` owns all app-level spacing, surfaces, ink,
  borders, actions and type helpers. Use `space::TIGHT` (4) for a label and
  its value, `RELATED` (8) for peer controls, `GROUP` (12) between groups,
  `PANEL` (16) inside cards, `SECTION` (20) for modules, `PAGE` (24) at
  major boundaries and `LARGE` (32) for separated regions. These are
  logical points. One-point separators, glyph extents, radii and the text
  scale are not spacing.
- New settings start dark with the original orange accent. **Settings →
  Appearance → Accent color** offers Orange, Blue, Teal, Violet and Slate.
  Presets apply immediately, persist on restart and follow the selected
  light/dark appearance. Reset defaults restores orange. High contrast
  keeps its own palette and remembers the preference for other themes.
  System follows the OS contrast preference as well as light/dark.
  Destructive confirmation, errors, warnings and success keep their semantic
  colors. Lucide artwork and its license are embedded, including the notice
  in Help.
- Hover, selection, menus and tooltips are neutral gray. Only the accent and the
  semantic states have a hue.
- **Settings → Frosted glass** (`frosted_glass`, on by default) lets a frosted
  copy of the backdrop show through the panel, the tabs, the action bar and
  Home. The copy is a small picture worked out once per window size
  (`backdrop::glass`), not a live blur, so hovering or scrolling on glass costs
  no extra drawing. Only the backdrop may lie behind such a surface. Inside
  them, use `Colors::fill` instead of `rgb`, so that a fill tints the glass
  instead of covering it. Menus and dialogs float over text and stay opaque.
  High contrast and the system's transparency preference turn the glass off.
- Motion lives in `motion.rs`. The highlight of tabs and lists slides
  (`glide`), a page comes in from the side its tab is on, Home and the tools
  dissolve into each other, buttons give a little when pressed, switches
  travel and a new check mark pops. An icon plays a small movement of its own
  once when the pointer reaches its button (`motion/lively.rs`), such as the
  lid of the trash can; every icon in a `press` or `touch` button does. Input never waits for any of it. Reduce
  motion, the system preference and high contrast make every change instant.
- There is no status banner on Home or above a page. How the last operation
  ended is one line in the action bar, with a dismiss button; it goes away with
  the page, and isn't repeated after a page has already shown the result. Home
  only mentions an interrupted update or that it runs as administrator.
  Counts come from the current inventory, not the prototype. Unavailable
  evidence is never replaced with a simulated trust score or success claim.
  The Junk chart covers the observed scan, not the entire Windows volume.

## Working with Programs

Click a program to inspect it in the side pane. Tick the checkbox to choose it
for uninstalling. Inspection and selection are separate: a ticked card has an
accent border, and the side pane then lists what is ticked. The checkbox in the
toolbar operates on **visible** rows and leaves hidden selections alone; hidden
ones are named in the side pane and are not uninstalled. The sliders control
opens saved filters, grouping, columns and the dense list. Export uses a
snapshot of the displayed projection.

### Uninstalling one or several programs

1. **Choose.** Tick programs, then **Review uninstall** (`Ctrl+U`). With
   nothing ticked, the inspected program is used. Up to 100 at a time.
2. **Approve.** The review lists every program, whether its uninstaller runs
   quietly or opens a window, and a warning when the uninstaller is not
   signed. A program whose uninstaller can't be verified is left out, with the
   reason. **Approving starts nothing.** The approval covers this exact list
   and the exact unsigned files in it. Removing a program, searching, leaving
   the page or a new inventory takes it back.
3. **Uninstall.** A separate button, available one second after approving so
   that a double click can't do both. Held keys are ignored. If the
   review's restore point box is ticked, WCleaner creates one verified restore
   point for the whole list first, and nothing starts if Windows can't make it.
   The box is off by default, remembered, and part of the approval.
4. Programs are uninstalled one at a time through the same journaled operation
   as the CLI. One that fails is reported and the next one still runs.
   **Stop after this app** can't take back an uninstaller that has started.
   When Windows asks for a restart, the remaining programs are not started.
5. **Leftovers** opens the leftover review for each uninstalled program in
   turn, with its own scope, selection, approval and apply step.

The vendor step never grants permission for a later file or registry change.
Uninstalling can't be undone by WCleaner, and restoring leftovers does not
reinstall an app.

## Keyboard

`Ctrl+F` focuses the search of the page, `Ctrl+K` opens its actions, `F1` shows
embedded help, and `F5` or `Ctrl+R` refreshes. `Ctrl+Enter` takes the next step
in Junk Files and in an uninstall review; `Esc` goes back. `Alt+O` opens
Settings (including product updates and diagnostics), `Ctrl+Alt+T` opens Trace
Logs, and `Ctrl+L` opens the monitored-install dialog. `F2` opens leftover
review for the program in the side pane. That review traps focus and blocks
navigation and refresh. In it, use `F3` for registry/files, `F4` for scope,
`F6` for intensity, `F7` to toggle a row, `F8` to select everything that can be removed, in both lists, `F9` to
clear, `F10` for summary and `Esc` to back out. Approving the reviewed summary
does not apply it.

## Verification

Run the workspace gates in AGENTS.md. For a read-only smoke check in an
isolated Windows test environment:

```powershell
cargo run --locked -p wcleaner-desktop -- --fixture-rows=10000 --smoke-test
cargo run --locked -p wcleaner-desktop -- --fixture-rows=100000
```

The built-in inventory fixture intentionally exposes Programs only and never
supplies an executor. Check scroll, selection, filtering, sorting, grouping
and focus at standard and compact sizes; the fixture won't launch a vendor
uninstaller. Use a resettable VM with disposable fixtures for platform,
recovery and destructive acceptance. A headless scene capture or cross-build
is not evidence of Windows compositor, UAC, restore or uninstall behavior.
