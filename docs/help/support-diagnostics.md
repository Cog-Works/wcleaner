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

The preview-only command cannot create a file:

```powershell
wcleaner-cli diagnostics export --output diagnostics.json
```

To save a new file, run this directly in a normal terminal:

```powershell
wcleaner-cli diagnostics export --output diagnostics.json --confirm-reviewed
```

Inspect the **fresh** preview and destination, then type `EXPORT` and press Enter. Any other answer or EOF cancels. Piped or redirected streams cannot approve a write. An existing destination, including the history database, is refused. Use a new filename in a private local folder, not a backup, network share or synced directory.

Use `--database` to select the existing journal used for the original operation. The default is the same journal as desktop Operation history. A fresh profile with no default history shows a notice; a bad existing journal or missing explicit journal stops preparation. Diagnostics never creates or repairs the journal.

To find a cause in the desktop, search the preview for the operation ID, read its `operation-item-failed` entry, then choose **Discard**. The same details appear in the CLI preview. The cause is bounded and may be absent if the application did not record it. Do not share original command output or raw history without reviewing it privately.
