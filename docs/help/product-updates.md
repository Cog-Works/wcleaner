# Product updates and rollback guide

WCleaner update metadata is data, never executable instructions. The product uses a signed update manifest, a pinned package-signing certificate thumbprint, exact package size and SHA-256 verification, and Authenticode verification immediately before any installer launch.

## Configure signed updates

Open **Settings > Updates** and enter all four trust settings together:

- the HTTPS update manifest URL;
- the expected package signer certificate thumbprint;
- the update-manifest signing key id;
- the pinned ed25519 manifest verifying key.

Save the settings or choose **Enable daily checks** after entering them. Daily checks are disabled by default. Enabling them is the explicit consent record for a Windows Task Scheduler check. A scheduled task only evaluates the signed manifest and records an informational result; it never downloads or installs a package by itself.

## Check, download, and review

**Check now** evaluates the signed manifest without affecting offline use. A network or signing failure is shown as an update error and does not damage inventory, settings, backups, or other local workflows.

If an update is available, **Download update** fetches the exact package, verifies its size and SHA-256 before persisting it, and stages the file inertly. Nothing executes during download.

Before installation the desktop shows the exact version and package hash again. Confirm only when those values match the update you intended. The CLI re-hashes the staged bytes and verifies the real Authenticode signer immediately before launch, then writes a rollback snapshot and authenticated journal. Installation can close WCleaner or require a restart. The desktop does not currently broker UAC elevation; if the machine-protected handoff is denied, use the documented `wcleaner-cli update apply`/`update recover` workflow with the required platform privileges and preserve the exact error output. Platform elevation/UAC behavior and real signed-installer upgrade evidence remain platform-validation boundaries; do not treat the desktop prompt itself as completed upgrade evidence.

## Recovery after interruption

The startup banner reports a bounded machine-maintained recovery hint, while **Check recovery** asks the CLI to evaluate the authenticated journal. Neither surface treats registry hints as recovery authority. If an upgrade was interrupted, review the state carefully. **Confirm rollback restore** asks the CLI to restore the pre-upgrade snapshot and remove files introduced by the interrupted install. Locked files are completed during a later Windows restart.

Restart Windows when recovery says boot-time replacement or deletion is pending. Do not use rollback as a substitute for reviewing why the upgrade stopped. If recovery cannot access the machine-protected journal or snapshot, use the same `wcleaner-cli update recover` workflow with the required platform privileges and preserve the exact error output.

## Offline and automation boundary

Update failure must never make offline inventory or cleanup unavailable. Scheduled/manual check results cached for the desktop are informational only; they are bound to the exact trust pins and are never install authority. Automation must not bypass the manifest signature, package hash, Authenticode signer, confirmation, journal, rollback, or installer-completion checks.
