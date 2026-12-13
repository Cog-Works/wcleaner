# Support diagnostics and reviewed export

`wcleaner-diagnostics` provides the first WC-76 support-diagnostics primitive: a schema-versioned local diagnostic export that is redacted before review and can only be written through the library's reviewed-export approval flow.

## Implemented

- Versioned `DiagnosticExport` JSON schema for application identity, operating-system identity, diagnostic sections, operation summaries, errors, and redaction counts.
- Recursive redaction of JSON strings and object keys before the review text is produced. Redaction covers:
  - credential-like assignments such as passwords, tokens, secrets, API keys, and authorization values;
  - email addresses;
  - Windows security identifiers;
  - local absolute paths;
  - UNC network paths;
  - configured machine names;
  - configured user names and user-profile paths.
- A review representation containing the exact redacted JSON and redaction counts.
- A private `ReviewApproval` token derived from the reviewed bytes. `write_approved_export` rejects an approval for different content, so callers cannot silently mutate the export after preparing the review.
- Local temporary-file export writing. The crate has no network or upload functionality.

## Trust and privacy boundary

The approval token proves the same reviewed bytes were passed back to the writer; it does not prove a human read them. Desktop/CLI integration must display the complete review text, require explicit confirmation, and only then pass the approval to the writer.

Redaction is conservative but not a formal guarantee that every possible secret or identifier is removed. Integrations should avoid collecting raw trace contents, inventory payloads, credentials, or personal files in diagnostics. Users must be able to inspect and decline the export before sharing it.

Exports are local files only. There is no automatic upload, telemetry endpoint, account linkage, or hidden transmission path.

## Remaining WC-76 gaps

- No CLI or desktop diagnostic-export command exists yet.
- No contextual help integration exists yet.
- The independent tester acceptance exercise is still missing. Task-oriented irreversible-action, backup/startup-recovery, and diagnostic-review guides now exist, but complete task-oriented documentation for every module is not independently validated.
- Real operation-history collection is not integrated; callers currently supply already summarized diagnostic sections.
