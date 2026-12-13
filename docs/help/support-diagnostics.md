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

## Current availability

No product CLI or desktop diagnostic-export command exists yet. The library supports local temporary-file export only, and callers currently supply already summarized diagnostic sections. Do not represent this as a complete support workflow until real operation-history collection, UI/CLI review, and independent tester acceptance are implemented.
