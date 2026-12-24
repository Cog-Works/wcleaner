# Standalone Inno Setup preview

The Windows standalone preview workflow builds an offline x64 payload using
the pinned official Inno Setup 6.7.3 compiler and native `modern dark` style.
Inno forces dark except for its documented high-contrast/accessibility override.
The checked-in Sweep icon brands Setup, Installed Apps and the Start Menu
shortcut. The last page has a "Launch WCleaner" checkbox, which starts the
desktop as the user who opened Setup and not as administrator. A silent install
starts nothing. No Store package or Store release changes are involved.

The compiler installer is pinned to the SHA-256 from the immutable upstream
release. Unmodified Inno Setup vendor notices remain; see the
[Inno Setup 6.7.3 license](https://raw.githubusercontent.com/jrsoftware/issrc/is-6_7_3/license.txt)
and acknowledge Jordan Russell and Martijn Laan. The GitHub build receipt
records reviewed compiler and staged payload hashes, original Git commit,
package version, and final unsigned Setup hash. It does not claim an extraction
or an operating-system install/upgrade test. It never signs or publishes an
unsigned EXE. A future public signing lane must properly sign the three payload
PEs, Inno uninstaller and outer Setup and qualify them on Windows before release.

Existing WiX/MSI installations are not silently removed. Setup checks the MSI
upgrade family and known install marker before writing files. Back up any
needed data first, uninstall the old MSI through Windows Installed Apps, and
then rerun the Inno installer. A managed-path folder with no Inno record
blocks setup rather than overwriting possible leftovers. The legacy MSI
remains for the existing, separately managed MSI updater and its compatibility
CI. The Inno edition rejects the MSI updater regardless of binary location and
shows a link to GitHub Releases for manual signed Setup upgrades when available.
No signed public Inno installer is published as part of this work.

On a disposable Windows 10/11 x64 VM: verify high-contrast behavior separately;
verify that the launch checkbox starts an unelevated desktop; verify
clean install, x64 worker and desktop/CLI payloads, Start Menu, Installed
Apps and uninstaller icon, same-AppId upgrade/silent install/uninstall, downgrade
refusal, manual MSI migration (interactive and silent), preserved user data,
and no helper process restarts or forced reboots. No live cleanup is required.
