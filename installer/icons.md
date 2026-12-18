# Windows icons

The in-app wordmark uses `apps/desktop/src/precision/sweep.svg`. The checked-in
`WCleaner.ico` is its transparent, multi-size Windows rendition. There is no
runtime dependency on an image tool or on an icon file beside the EXE.

Regenerate from the repository root (Inkscape 1.4 and ImageMagick 7.1.1-43):

```sh
inkscape apps/desktop/src/precision/sweep.svg -w 256 -h 256 -o /tmp/wcleaner-sweep.png
magick /tmp/wcleaner-sweep.png -background none -depth 8 \
  -define icon:auto-resize=256,128,64,48,40,32,24,20,16 installer/WCleaner.ico
sha256sum installer/WCleaner.ico
```

Review the output and update the exact asset digest in
`scripts/check_source_control_chars.py` when changing the artwork. Cargo uses
the SDK's `rc.exe` or MinGW's target-prefixed `windres` before linking and
signing all three executables. The desktop and picker set both native window
icons from group 101 when ZGX signals readiness; the picker tray uses the
same resource. The Start Menu shortcut and existing shell verbs inherit their
EXE icons. WiX sets the Installed Apps / Programs and Features icon through
`ARPPRODUCTICON`. The downloaded .msi file itself keeps Windows Installer's
system file-type icon. The standalone Inno Setup EXE uses the same Sweep
icon and its Installed Apps entry and Start Menu shortcut point to the
installed desktop EXE.

## Verification

* `cargo test --workspace` on Windows includes a read-only test against the
  built desktop EXE by index and ID, disposable local ICO tests, and an
  offscreen ZGX test that replaces a row before its icon arrives.
* The MSI checks inspect the icon table and property. The setup payload
  audit walks the actual PE resource trees in the extracted cabinet and
  checks nine sizes in each executable, not just the presence of an ICO.
* On a disposable Windows desktop, verify the taskbar, Alt+Tab, Explorer,
  Start Menu, Installed Apps and picker tray. Compare Details, List, Icons
  and the inspector while filtering and scrolling. Visible programs use
  their registered local EXE, DLL or ICO resource; no install-directory
  crawl, command parsing, association resolution or icon downloads.
  Missing, malformed, redirected, offline, inaccessible and unsupported
  entries keep the initials. Refresh retries inaccessible resources.
  Synthetic inventory fixtures deliberately never read registered files.
