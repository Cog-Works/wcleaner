## Binary freshness requirement

Every harness drives `target/debug/wcleaner-desktop.exe` directly. `cargo test`
and `cargo check` do not refresh that binary — always run
`cargo build -p wcleaner-desktop` before any harness run or the measurements
describe a stale build (this caused a false overflow reproduction during
independent review).

# Accessibility and rendering validation harnesses

Accessibility and rendering evidence for the zgx desktop shell. The
validation machine has no hardware GPU, but the default zgx GPU presentation
path renders through the Microsoft Basic Render Driver (CPU/Dx12). The
software raster presentation path does not paint on this display stack. The
shell also exposes its full AccessKit tree through Windows UI Automation, so
these harnesses validate both visible output and assistive-technology state.

## Synthetic workload boundary

Use the WC-02 harnesses in a disposable interactive session with an isolated
`TEMP` and `TMP` for captures, redirected process output and the tree journal.
They isolate `LOCALAPPDATA` for the launched process. `--fixture-tree` uses the
light fixture before shell setup. `--fixture-rows=10000` runs the normal
Programs renderer with generated entries, empty auxiliary modules, default
settings and no live discovery, update recovery lookup, saved preferences,
catalog lookup, exports or cleanup executor. The row fixture is pinned to
Programs, including refresh and hotkeys. Malformed or conflicting fixture
selectors fail before the app opens. A search value is not a selector.

`--smoke-test` **alone is not synthetic**. The localization and settings tests
also use ordinary app sessions, not the isolated fixture route. Neither
fixture exercises the real updater, worker, inventory adapters or recovery.
Do not use these checks as evidence for those paths or a release decision.

## Status after the Sunrise layout

The shell now has tabs, a Home page and an action bar in place of the side
navigation. `uia_shortcuts_test.ps1` is updated for it but has not been run on
Windows yet. The harnesses that look for the full list of navigation buttons
or sample fixed areas and colors (`uia_keyboard_test.ps1`,
`uia_screenreader_test.ps1`, `uia_fontscale_test.ps1`,
`uia_tabfocus_test.ps1`, `uia_german_test.ps1`, `wc02_10k_render_test.ps1`,
`pixel_theme_test.ps1`) still describe the earlier layout. Update them in a
Windows VM before using them as evidence.

## Harnesses

- `uia_keyboard_test.ps1` — module navigation through the accessibility
  tree: UIA InvokePattern on nav buttons (authoritative; the interface
  assistive technology actually uses) plus best-effort Ctrl+digit injection;
  nav-button naming coverage and zero unnamed interactive controls.
- `uia_shortcuts_test.ps1` — exact accelerator validation through real
  keyboard input in an isolated default-English session: Ctrl+1..Ctrl+0 must
  follow navigation order, the implemented Alt accelerators and Ctrl+Alt+T
  must expose their module titles in UIA, Ctrl+U outside Programs must expose
  the contextual refusal without opening a review, one Ctrl+U activation
  inside Programs must open the uninstall review, and Alt+X must close
  through the normal close path. The script never sends Ctrl+Enter, which
  approves and starts, so no uninstall starts.
- `uia_tabfocus_test.ps1` — Tab focus order: injected Tab keystrokes walk
  programmatic focus through the navigation in canonical order, verified via
  the system-wide UIA focused element after each press.
- `uia_german_test.ps1` — runtime localization: persists `language=de`,
  relaunches, and requires German nav labels in the live tree with no
  English leaks. Writes a complete valid settings document because settings
  parsing is deliberately fail-closed. Restores original settings after.
- `uia_fontscale_test.ps1` — font scaling has measurable layout effect:
  the Programs nav button grows from 151x34 (scale 1.0) to 188x54 (scale
  2.0) in UIA bounding rectangles.
- `uia_screenreader_test.ps1` — real screen-reader transaction: NVDA
  portable runs with debug logging and must narrate the WCleaner window
  plus nav controls as `'<name>', 'button'` speech sequences while the
  user tabs across them.

- `uia_german_layout_test.ps1` — dense-layout validation: zero in-viewport
  horizontal overflow, left-edge clipping, or collapsed controls in both
  English and German across all 11 modules. Waits for real inventory content
  before measuring (empty modules cannot exhibit the defect), compares
  against each run's own window bounds, and names exact offending controls.
- `uia_settings_roundtrip_test.ps1` — broad settings round-trip through the
  UI in an isolated initially empty `LOCALAPPDATA` tree: theme, font scale,
  language, start module, font family, picker density, picker tray preference,
  and module visibility are invoked through their contextual accessible controls and
  verified in `settings.json` each way. Hiding the configured start module is
  a negative validation probe and must leave the document unchanged.
- `uia_diagnostics_test.ps1` — operator-reviewed diagnostics export: review
  text appears after prepare, zero export files exist before confirm
  (the privacy boundary), exactly one redacted export after confirm.
- `uia_update_workflow_test.ps1` — isolated-profile desktop update surface:
  validates the informational scheduled-check startup prompt, accessible
  signed-update inputs/actions, end-to-end delegation of `Check now` to
  the sibling CLI against a loopback refusal endpoint, and end-to-end
  no-op recovery inspection in the isolated `PROGRAMDATA` tree. It verifies
  the failed check mutates neither settings nor the prior notice cache, then
  proves a cache recorded by a different product version no longer renders as
  an update prompt. It never enables a real task, downloads a package, starts
  an installer, or performs rollback.
- `net_zero_test.ps1` — zero network evidence: no TCP connections or UDP
  endpoints for the desktop process after startup or during sustained
  operation. UDP captured while the process is alive.
- `pixel_paint_test.ps1` — painted-pixel capture: screen-region capture at
  the fixture window rectangle must show the default Precision palette. The default GPU path is
  expected to pass on this VM through the CPU/Dx12 adapter; forcing the
  raster path exits 2 for the documented raster presentation boundary.
- `pixel_theme_test.ps1` — live theme repaint evidence in an isolated
  default-dark session: invoking Light, High contrast, and Dark through the
  Settings accessibility controls must repaint the captured shell to each
  exact content/navigation palette. This covers manual live theme changes,
  not OS light/dark flipping or Narrator.
- `wc02_10k_render_test.ps1` — WC-02 10k-row visible-rendering evidence:
  launches `--smoke-test --fixture-rows=10000`, captures the painted window
  after rows load, requires shell palette and central-table light row ink, and
  records frames/fps/max frame gap, memory, inventory bounds, current DPI,
  and virtual accessibility `size_of_set`.
- `wc02_checked_tree_test.ps1` — WC-02 checked-tree keyboard evidence:
  drives `--fixture-tree` with real OS keystrokes, verifies ordered
  active-descendant/open/Home/End/typeahead/checkbox transitions from the
  fixture state journal, independently verifies the resulting UIA tree item
  expansion/selection and checkbox toggle states, and captures the visibly
  painted expanded tree and checked boxes.

## Controlled DPI runs (WC-02 / WC-72)

Set the display scale in a disposable interactive Windows session, then pass
`-ExpectedDpi 96`, `120`, `144`, `168` or `192` for 100%, 125%, 150%, 175%
or 200% to both WC-02 harnesses, one run per scale. This parameter **checks**
the observed scale; it never changes display settings. The render harness
checks the visible and settled frames; the tree harness samples before input
and at capture. Each sample must have the requested effective DPI on a
per-monitor-aware fixture HWND. A [system-aware or unaware window](https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-getdpiforwindow)
can report the system DPI or 96 regardless of monitor, so it cannot qualify.
On older systems missing the APIs, ordinary smoke runs report unavailable
instead of substituting desktop DPI; an explicit scale check fails closed.
This tests sampled windows, not a live mixed-monitor transition or Narrator.
`wc02_window_dpi_test.ps1` checks the policy with synthetic inputs only.

## NVDA prerequisite

`uia_screenreader_test.ps1` expects NVDA 2024.4 portable at
`C:\WC20Lab\nvda\app`. Provisioned on the validation machine from the
official installer (`nvda_2024.4.exe`), whose launcher self-extracts the
portable layout. The machine has no audio device: NVDA still generates
complete speech sequences and logs them at `--log-level=10 --debug-logging`
even though nothing is audible — the evidence is the speech sequence
itself, not playback.

## Known focus caveat

Raw `keybd_event` injection only reaches the shell once the window has
genuine input focus (physical click on the title bar). This is harness
scaffolding, not a product behavior; the picker harness
(`validation/picker/keytest.py`) uses the same technique successfully.
