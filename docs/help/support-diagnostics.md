# Reviewed support diagnostics guide

Support diagnostics are for troubleshooting failures without automatically sending inventory, traces, credentials, or personal file contents off the machine.

## Privacy rule

A diagnostic export must remain local until you explicitly choose to share it. There is no automatic upload, telemetry endpoint, account linkage, or hidden transmission path in the current diagnostic library.

Before sharing an export:

1. Read the complete redacted JSON preview.
2. Check the redaction counts for paths, machine/user identifiers, emails, security identifiers, and credential-like values.
3. Confirm that the export does not contain raw trace contents, personal document contents, secrets, or unrelated inventory details.
4. Decline or edit out anything you do not want to share. If the export cannot be reviewed completely, do not share it.
5. Keep the local file if it is evidence for an unfinished recovery operation.

## What redaction means

The diagnostic library recursively rewrites credential-like assignments, email addresses, Windows security identifiers, local absolute paths, UNC paths, configured machine names, user names, and user-profile paths before producing review text. This is conservative pattern redaction, not a guarantee that every possible sensitive value is removed. Human review remains mandatory.

## Approval boundary

The implementation binds write approval to the exact reviewed bytes. This prevents integration code from silently changing the export after preparing the preview. It does not prove a person read the preview; CLI and desktop integrations must display it and require explicit confirmation.

## Desktop review workflow

The Settings module includes a Support diagnostics section. Preparing an export displays the complete redacted review text in a scrollable in-app surface; nothing is written or sent at that point. Only the explicit confirmation writes exactly the reviewed bytes to a local file under the application data root (`%LOCALAPPDATA%\WCleaner\exports`). Discarding the review abandons the export entirely. The write confirmation states the local path and that nothing was uploaded.

## Product CLI review workflow

The product CLI can prepare a reviewed local export:

```powershell
wcleaner-cli diagnostics export --output diagnostics.json
```

Without `--confirm-reviewed`, the command prints the complete redacted export and does not write the output file. Read the entire preview first. If it is acceptable, repeat the command with explicit approval:

```powershell
wcleaner-cli diagnostics export --output diagnostics.json --confirm-reviewed
```

The optional `--database <HISTORY_DATABASE>` selects the same operation-history database used by the original command. It is opened through the read-only storage interface and is never created, migrated, written, or checkpointed by diagnostics.

A crate-local `wcleaner-diagnostics-export` validation utility also exists for library testing. It demonstrates typed `EXPORT` confirmation, but it is not the product command users should rely on.

## Current availability

Reviewed diagnostic export is integrated in the product CLI. Desktop contextual/help integration and independent end-to-end usability validation remain incomplete. Redaction is conservative rather than a formal guarantee, so the complete preview must still be reviewed before sharing.
