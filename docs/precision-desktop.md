# Precision desktop (ZGX)

The desktop renders these screens in Rust using the workspace's pinned ZGX
commit. There is no browser component, mock data source, runtime asset
download or dependency on a design editor.

## Layout

- At 1440 × 900 logical points: a 64-point app bar, 236-point grouped
  navigation and a flexible workspace. Programs and Junk Files use the
  available width next to navigation, while text-heavy pages and notices
  retain a reading-width limit. Navigation collapses to icons on narrow
  windows.
- Programs shares extra room between the name, metadata and a bounded
  inspector. As the window shrinks, trailing columns fold away before the
  inspector moves below the table. A short workspace scrolls so enlarged
  text can't obscure the list. Resizing does not change saved columns.
- On ultrawide displays Junk Files groups the chart, scan results and
  actions in three panes. Narrower windows place the actions below the
  results and eventually stack the chart as well. During confirmation, only
  the list of paths scrolls; the decision controls stay in a separate rail.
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
- A real operation, recovery notice or failed refresh may insert a status
  line. Counts come from the current inventory, not the prototype. Unavailable
  evidence is never replaced with a simulated trust score or success claim.
  The Junk chart covers the observed scan, not the entire Windows volume.

## Working with Programs

Click the program name to inspect it. An accent stripe and subtle full-row
tint show the inspected record. A neutral checked-row surface and the
checkbox distinguish bulk selection from inspection. Sub-controls don't
draw a competing hover fill; keyboard focus shows an outline on the current
target. The icon still opens leftovers review. The header checkbox operates
on **visible** rows, leaving hidden selections
alone. Clear removes all checks. With several visible items marked, **Next
selected** in the inspector steps through the queue, wrapping at the end.
The sliders control opens saved filters, grouping, sorting and column options.
Export uses a snapshot of the displayed projection.

Selecting rows is not permission to run a batch. The desktop still requires
a fresh, explicit vendor confirmation for each app. Navigation, filtering,
inventory changes and a different target disarm it. The vendor step does not
silently grant permission for any later file or registry operation. Leftover
review has its own scope, exclusions, selection, itemized summary, expiring
approval and separate apply action. Declined, ambiguous and protected items
must stay unavailable. Restoring leftovers does not reinstall an app.

`Ctrl+K` focuses the filter, `F1` shows embedded help, and `F5` or `Ctrl+R`
refreshes. `Alt+O` opens Settings (including product updates and diagnostics),
`Ctrl+Alt+T` opens Trace Logs, and `Ctrl+L` opens the monitored-install dialog.
`F2` opens leftover review for the same visible record as the inspector.
In Programs, `Ctrl+U` first arms that specific app's vendor uninstall; a second
distinct activation confirms it. Held-key repeats are ignored. The review modal traps
focus and blocks navigation and refresh. Use `F3` for registry/files,
`F4` for scope, `F6` for intensity, `F7` to toggle a row, `F8` to mark
eligible items, `F9` to clear, `F10` for summary and `Esc` to back out.
Approving the reviewed summary does not apply it.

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
