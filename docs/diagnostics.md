# Support diagnostics and reviewed export

`wcleaner-diagnostics` provides the first WC-76 support-diagnostics primitive: a schema-versioned local diagnostic export that is redacted before review and can only be written through the library's reviewed-export approval flow.

## Implemented

- Versioned `DiagnosticExport` JSON schema for application identity, operating-system identity, diagnostic sections, operation summaries, errors, and redaction counts.
- Recursive redaction of JSON strings and object keys before the review text is produced. Redaction covers:
  - credential-like assignments such as passwords, tokens, secrets, API keys, private-key values, and authorization values, including separator-prefixed/suffixed forms such as `client_secret`, `access_token`, `AWS_SECRET_ACCESS_KEY`, and `AZURE_CLIENT_SECRET`; `Bearer`/`Basic` authorization tokens and complete single-line `Digest` authorization parameters; common bare GitHub/AWS/Slack/Google/OpenAI/Stripe/GitLab/npm API-key and JWT-shaped token formats;
  - complete and unterminated PEM private-key blocks;
  - email addresses;
  - Windows security identifiers;
  - local absolute paths with either backslash or forward-slash separators, including double-backslash local paths embedded inside serialized JSON detail strings;
  - UNC network paths, without misclassifying escaped local drive paths as network paths merely because they were embedded in serialized JSON;
  - configured machine names;
  - configured user names and user-profile paths.
- A review representation containing the exact redacted JSON and redaction counts.
- A private `ReviewApproval` token derived from the reviewed bytes. `write_approved_export` rejects an approval for different content, so callers cannot silently mutate the export after preparing the review.
- Durable local publishing without overwrite: sync a randomly named, exclusively created sibling temporary, publish only to a new path, and sync the destination directory. Windows uses write-through and no-replace publication. Existing exports and databases are preserved. The crate has no upload path.
- Read-only operation-history adaptation from existing `OperationHistoryRecord` values. The adapter summarizes operation identity/status/module/scope/timestamps and item-state counts, plus bounded item-state failure references using truncated opaque item keys. For failed, interrupted, or pending-restart items it extracts only top-level string `error`, `reason`, and `message` details from item payload JSON, normalizes control whitespace, and caps each detail at 180 characters. It intentionally does not copy target JSON, arbitrary payload JSON, raw paths, or unbounded item payload details into diagnostics.
- `operation_history_section_from_store(path, limit)` collects those records through `wcleaner_storage::ReadOnlyStore`, adds an unfinished-operation count, propagates fail-closed storage errors, and never creates a missing database.
- Product CLI and desktop identity collection share the narrow Windows host-platform adapter for product name, version/build, and native operating-system architecture. Machine/user redaction literals come from the local `COMPUTERNAME`/`HOSTNAME`, `USERNAME`, `USER`, and `USERPROFILE` environment values; they are inputs to redaction, not extra inventory collection.
- Product CLI integration through `wcleaner-cli diagnostics export`. The command prints the complete redacted review text without writing when `--confirm-reviewed` is absent, requires a normal interactive terminal and a typed `EXPORT` after displaying the current preview when that flag is present, consumes optional read-only history snapshots through `--database`, and does not create, migrate, write, or checkpoint the history database.
- A crate-local `wcleaner-diagnostics-export` utility separately demonstrates a typed-confirmation review workflow for library validation. It is not the product command users should rely on.

## Trust and privacy boundary

The approval token proves the same reviewed bytes were passed back to the writer; it does not prove a human read them. Desktop/CLI integration must display the complete review text, require explicit confirmation, and only then pass the approval to the writer.

Redaction is conservative but not a formal guarantee that every possible secret or identifier is removed. Failure detail strings can contain application-specific information that generic redaction does not recognize. Integrations should avoid collecting raw trace contents, inventory payloads, credentials, or personal files in diagnostics. Users must be able to inspect and decline the export before sharing it.

Exports are local files only. There is no automatic upload, telemetry endpoint, account linkage, or hidden transmission path.

Durable-write ordering reduces the chance of torn diagnostic exports after process or power interruption, but it is not proof against actual power-loss storage corruption, non-cooperating writers, or filesystems/devices that ignore flush semantics.

## Read-only history interface

Diagnostics must not use the initializing read/write `Store::open` path. The storage interface implemented for diagnostics is:

```rust
impl ReadOnlyStore {
    pub fn open_existing(path: impl AsRef<Path>) -> Result<Self, StorageError>;
    pub fn operation_history(&self, limit: usize) -> Result<Vec<OperationHistoryRecord>, StorageError>;
    pub fn unfinished_operations(&self) -> Result<Vec<(String, String)>, StorageError>;
}
```

Error semantics: `open_existing` fails closed when the database is absent, unreadable, corrupt, or has an unsupported schema; it opens SQLite read-only and performs no creation, migrations, writes, checkpointing, or schema repair. Existing structured `StorageError` variants distinguish SQLite/open failures, integrity corruption, and unsupported schema. Snapshot reads return empty vectors when no matching operations exist and do not create or mutate the database as a side effect. Diagnostics propagates these errors rather than substituting an empty or fabricated history.

## Validation gates

The desktop **Settings → Support diagnostics** and the CLI use the same existing history journal as Operation history. A missing default journal has a visible notice; an unreadable or explicitly requested missing journal fails closed. Preparing and writing on desktop use background jobs, and stale review controls cannot write another snapshot. The flag alone cannot save CLI output.

Previous scripted Windows tests exercised the earlier writer, not this confirmation or no-clobber flow. The [independent acceptance protocol](../validation/support/README.md) still requires unassisted Windows restore and failure discovery and complete observation of the offline workflow. Synthetic fixtures are not proof of usability or power-loss durability.
