# Clean-room catalog production pipeline

WC-54 adds `wcleaner-catalog-pipeline`, plus the checked-in target selection in `catalog/target-matrix.json`. The pipeline is the gate between clean-room capture evidence and the signed static catalog format from WC-55.

## Implemented

- A schema-one target matrix with exactly 25 representative application targets spanning archive, browser, communication, developer, document, engineering, finance, gaming, graphics, media, productivity, runtime, security, and system-utility categories. The selection mixes open-source, freeware, commercial, and subscription license models.
- Validation that target IDs are unique and safe, capture variants are unique and non-empty, categories/license models are diverse, and rationale is recorded for every target.
- A schema-one production manifest for catalog records. Each record carries product identity, version, locale, architecture, the embedded WC-51 normalized trace, and provenance.
- Required provenance per record: clean-room VM name/OS/build/architecture/image hash; capture time and variant; pseudonymous reviewer identity; approval state; independent clean-room replay status; cleanup verification status; and SHA-256 evidence references for installer input, raw trace capture, normalized trace, redaction review, replay log, and cleanup report.
- Validation that record/trace/capture/VM architecture agree, version and locale agree, capture precedes review/replay, redaction review is approved, independent replay passes in a separate clean-room VM, and cleanup verification is complete.
- Validation that embedded normalized traces satisfy the shared WC-51 contract before a manifest is accepted: portable scoped paths/placeholders (including Windows-reserved-name, alternate-stream, control-character, trailing dot/space, and length rejection), portable non-root registry keys, sequence ordering, canonical lowercase SHA-256 before-state digests, sorted unique review reasons, objective shared-resource/ownership/before-state/rename target-type and file-shape evidence consistency, exact replay-disposition/summary consistency, bounded records, and conservative identity rejection. Validation that the normalized-trace evidence hash matches the embedded normalized trace. Only hashes are represented in the manifest schema; raw proprietary installers, installer payloads, and capture logs have no representation and are not publishable artifacts.
- Conservative rejection of unredacted user-profile paths, user SIDs, email-like personal identifiers, credential assignments, data URIs, and long embedded base64 payloads anywhere in the target matrix or production manifest.
- Static publishing into `index.json` plus immutable content-addressed bundle objects. Uncompressed objects use `bundles/<sha256>.json`; `--compress-bundle` publishes gzip objects as `bundles/<sha256>.json.gz` with the descriptor compression marker. The signed digest authenticates the exact compressed bytes, while cache validation accepts exactly one gzip member with no trailing bytes and decompresses only within the documented 64 MiB plaintext bound. Publishing sorts records deterministically, validates the resulting WC-55 bundle, carries signed `revoked_record_ids`, signs the index with an offline Ed25519 key, and writes complete payloads through write-through synchronized sibling temporary files and synchronizes parent directories after replacement. This is implementation-level crash/power-loss ordering, not proof against actual storage corruption.
- CLI tools:
  - `wcleaner-catalog-target-matrix --matrix catalog/target-matrix.json`
  - `wcleaner-catalog-keygen --key-id catalog-YYYY --seed-out offline-seed.hex --public-out catalog-public-key.txt`
  - `wcleaner-catalog-publisher --manifest production.json --output static-catalog --signing-key-file offline-seed.hex --key-id catalog-YYYY`
  - add `--compress-bundle` to publish a gzip catalog object. Host the `.json.gz` bytes literally; do not configure a second HTTP gzip content encoding for them.

`wcleaner-catalog-keygen` generates a random 32-byte Ed25519 seed locally, writes it in the publisher-compatible hex format, refuses to overwrite existing key files, and writes a `key-id=verifying-key-hex` public line suitable for controlled trust distribution. The seed is private signing material and must remain offline.

`pinned-at-capture` in the target matrix is a capture-slot placeholder, not a claim that an application was captured. A production manifest must replace it with the exact captured version and evidence hashes.

## Safety and provenance boundaries

- Signing keys must remain offline. Never commit seed files, keys, licensed installers, raw vendor logs, personal capture output, or activation data.
- Reviewer identity is a role or pseudonymous identifier such as `catalog-reviewer-01`, not an email address or personal account.
- Evidence references are SHA-256 digests only. They prove review continuity without redistributing proprietary installers or logs.
- The validator is deliberately conservative and may reject benign text resembling personal identifiers or embedded payloads; publishable catalog data should use scoped placeholders and digest references instead.

## Current gaps

- No licensed applications have been installed or captured, and no real production catalog records exist yet.
- No automated clean-room VM image builder, hypervisor orchestration, installer acquisition process, license-compliance review workflow, or capture runner exists yet.
- Independent replay and cleanup evidence are validated structurally, but the replay executor that produces that evidence remains future work.
- The checked-in 25-target selection is the initial coverage matrix; it is not evidence of application support or parity.
