# Picker validation harnesses

These Python 3.13 driver scripts validate the WC-33 floating-picker identity
surfaces and the WC-34 picker actions end to end against synthetic fixtures on
the validation machine. They are the exact harness referenced by
`docs/picker-action-fixture-matrix.md`; each script is self-contained and
leaves no mutation behind when the fixture is recreated. The WC-33
identity-resolution input-injection scripts opt into
per-monitor-DPI-aware-v2 coordinates before probing windows so their physical
coordinates match the picker under test.

## Environment

- Windows Server 2022 x64 validation machine, `x86_64-pc-windows-msvc` debug
  build of `wcleaner-desktop` at `target/debug/wcleaner-desktop.exe`.
- Python 3.13 on PATH. Scripts use only the standard library plus `ctypes`.
- The desktop binary is built from the exact commit under test
  (`cargo build -p wcleaner-desktop` with `CARGO_PROFILE_DEV_DEBUG=0`).

## Fixture setup

1. Copy a Python 3.13 installation into `C:\WC20Lab\SacrificialApp` as the
   sacrificial install tree for the destructive/action rows. For
   scan-cancellation scale, replicate the tree into `copy1`..`copy7`
   subdirectories (26,656 files total).
2. The action scripts register `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\WCSacrificial`
   with `InstallLocation` in that sacrificial tree. The identity-resolution
   scripts instead register the self-cleaning `WCPickerApp` synthetic key
   pointing at the read-only system Python 3.13 install location; neither
   fixture is a real product mutation.
3. `targetwin.py` semantics: any top-level window titled `WCTargetWindow`
   owned by a process inside the relevant fixture install tree serves as the
   drag target. The harness scripts create one with `ctypes`/tkinter
   themselves; shortcut, tray, file-drop, and multi-monitor rows construct
   their own fixtures explicitly.

## Validation hooks

- `WCPICKER_LOG` — path to a JSON-lines evidence log the picker writes for
  lifecycle readiness, every hunter resolution, and user-visible actions.
  Harnesses distinguish `resolution` values `process`, `path` and
  `unresolved` from lifecycle entries such as `tray_return`.
- `WCDESKTOP_DUMP_TREE` — dump the rendered text tree for smoke assertions.
- `WCDESKTOP_START_MODULE` — force a starting module for module-level smoke.

## Scripts

| Script | Validates |
| --- | --- |
| `pickertest.py` | Drag-resolve against the fixture window; matched identity appears in the log and the harness exits nonzero without it. |
| `shortcuttest.py` | Crosshair drag onto a real desktop `.lnk`; resolution is `path`/`desktop_shortcut` through the shortcut target, never the label. Auto-arrange attribution failure is inconclusive. |
| `traytest.py` | Crosshair drag onto a real notification-area icon owned by the fixture process; expected `process`/`tray_icon` resolution by executable path, or explicit safe-unresolved negative evidence on unsupported shell layouts. |
| `filedroptest.py` | Real shell drag-and-drop of the fixture `.lnk` into the picker; expected `path`/`dropped_file` resolution through the shortcut target. |
| `trayreturntest.py` | Minimize the picker, click the picker’s own tray icon through its documented shell rectangle, and require the real picker window to restore. Overflow-hidden icon geometry is inconclusive. The harness enables the preference only inside an isolated `LOCALAPPDATA` tree. |
| `traypreferencetest.py` | Launch the picker against isolated synthetic settings with `minimize_to_tray` false and true; require `tray_return_disabled` versus `tray_return_ready` lifecycle evidence without touching real user settings. |
| `escapetest.py` | Send real Escape input to the focused picker; process exit is required and the picker-owned tray icon must disappear through lifecycle cleanup. The harness enables the preference only inside an isolated `LOCALAPPDATA` tree. |
| `multimontest.py` | Requires two physical monitors with different effective DPI. Places target windows on both, performs real drags, and requires executable-path resolution spanning distinct monitor coordinate spaces. Exits inconclusive without suitable hardware/scaling. |
| `actiontest.py` | Open-location (L), confirmed close (C x2), details (D), uninstall arm/confirm (U x2) with journaled evidence; stale identity rejection. |
| `ambtest.py` | Ambiguous-resolution safe state: multiple matching installs never auto-execute. |
| `searchtest.py` | In-app search jump (S) opens the programs module pre-filtered by the product display name; never network. |
| `keytest.py` | Flat accelerator key handling reaches the picker even unfocused. |
| `autorunstest.py` | Startup-controls handoff (A) opens the journaled Autorun Manager pre-filtered to the resolved install. |
| `shellintegrationtest.py` | Opt-in Explorer verbs end to end: approval gates, register/unregister through the real CLI, exact-path fixture scan, and foreign-handler preservation including refusal to recursively remove foreign nested shell data. Run only on a resettable Windows validation machine. |
| `forcedfull.py` | Forced removal end to end: F arms a cancellable background scan, the second F confirms the exact target-set fingerprint, execution is journaled and removes all remnants. |
| `canceltest.py` | Scan cancellation (F during scan) is cooperative and non-mutating on the enlarged 26k-file fixture. |
| `cancelrun_exec.py` | Execution cancellation (F during execution) stops at the next item boundary, honestly journaled `cancelled` with completed vs pending counts. |
| `germansettings.py` | German overlay rendering smoke in an isolated `LOCALAPPDATA` tree: settings module semantic labels contain German strings with no English leaks. Flaky on the GPU-less validation VM (documented in the matrix). |

## Cleanup

The fixture is synthetic and self-contained: deleting `C:\WC20Lab` and the
`WCSacrificial`/`WCPickerApp` registry keys restores the machine. Journaled
removals move fixture files into the backup vault, so recreate the fixture
tree before re-running `forcedfull.py`. Harness scripts close pickers through
the window lifecycle where possible so the tray-return icon is removed, then
kill any leftover `wcleaner-desktop.exe` processes only as a fallback.

## Negative controls

`actiontest.py` includes the stale-identity rejection case (resolve the fixture
process, terminate it externally, then attempt the armed action: it must refuse
with identity-specific stale detail and no false success). `ambtest.py` is the
ambiguity negative control.
`canceltest.py` asserts zero mutations after scan cancellation by comparing
fixture file counts before/after.
