## Binary freshness requirement

Every harness drives `target/debug/wcleaner-desktop.exe` directly. `cargo test`
and `cargo check` do not refresh that binary — always run
`cargo build -p wcleaner-desktop` before any harness run or the measurements
describe a stale build (this caused a false overflow reproduction during
independent review).

# Accessibility validation harnesses (WC-72)

Paint-independent accessibility evidence for the zgx desktop shell. The
validation machine has no GPU and unreliable painting, but the shell exposes
its full AccessKit tree through Windows UI Automation, so every harness here
validates behavior without depending on visual output.

## Harnesses

- `uia_keyboard_test.ps1` — module navigation through the accessibility
  tree: UIA InvokePattern on nav buttons (authoritative; the interface
  assistive technology actually uses) plus best-effort Ctrl+digit injection;
  nav-button naming coverage and zero unnamed interactive controls.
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
