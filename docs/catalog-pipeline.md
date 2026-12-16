# Clean-room catalog production pipeline

WC-54 adds `wcleaner-catalog-pipeline`, the checked-in target selection in `catalog/target-matrix.json`, and a schema-one production runner. The pipeline is the gate between clean-room capture evidence and the signed static catalog format from WC-55.

## Implemented

- A schema-one target matrix with exactly 25 representative application targets spanning archive, browser, communication, developer, document, engineering, finance, gaming, graphics, media, productivity, runtime, security, and system-utility categories. The selection mixes open-source, freeware, commercial, and subscription license models.
- Validation that target IDs are unique and safe, capture variants are unique and non-empty, categories/license models are diverse, and rationale is recorded for every target.
- A schema-one production manifest for catalog records. Each record carries product identity, version, locale, architecture, the embedded WC-51 normalized trace, and provenance.
- Required provenance per record: clean-room VM name/OS/build/architecture/image hash; capture time and variant; pseudonymous reviewer identity; approval state; independent clean-room replay status; cleanup verification status; and SHA-256 evidence references for installer input, raw trace capture, normalized trace, redaction review, replay log, and cleanup report.
- Validation that record/trace/capture/VM architecture agree, normalized-trace OS product/version/build agree with the VM build, version and locale agree, capture precedes review/replay, redaction review is approved, independent replay passes in a separate clean-room VM, and cleanup verification is complete.
- Validation that embedded normalized traces satisfy the shared WC-51 contract before a manifest is accepted: portable scoped paths/placeholders (including Windows-reserved-name, alternate-stream, control-character, trailing dot/space, and length rejection), portable non-root registry keys, sequence ordering, canonical lowercase SHA-256 before-state digests, sorted unique review reasons, objective shared-resource/ownership/before-state/rename target-type and file-shape evidence consistency, exact replay-disposition/summary consistency, bounded records, and conservative identity rejection. Validation that the normalized-trace evidence hash matches the embedded normalized trace. Only hashes are represented in the manifest schema; raw proprietary installers, installer payloads, and capture logs have no representation and are not publishable artifacts.
- Conservative rejection of unredacted user-profile paths, user SIDs, email-like personal identifiers, credential assignments, data URIs, and long embedded base64 payloads anywhere in the target matrix or production manifest.
- Static publishing into `index.json` plus immutable content-addressed bundle objects. Uncompressed objects use `bundles/<sha256>.json`; `--compress-bundle` publishes gzip objects as `bundles/<sha256>.json.gz` with the descriptor compression marker. The signed digest authenticates the exact compressed bytes, while cache validation accepts exactly one gzip member with no trailing bytes and decompresses only within the documented 64 MiB plaintext bound. Publishing sorts records deterministically, validates the resulting WC-55 bundle, carries signed `revoked_record_ids`, signs the index with an offline Ed25519 key, and writes complete payloads through write-through synchronized sibling temporary files and synchronizes parent directories after replacement. This is implementation-level crash/power-loss ordering, not proof against actual storage corruption.
- Signed catalog records now carry the validated provenance described above in a backwards-compatible optional `provenance` field. Older schema-one bundles without that field remain readable; bundles produced by `wcleaner-catalog-publisher` from a production manifest include it. The field contains pseudonymous review identity, VM/capture/replay/cleanup status, and evidence hashes. It never contains raw installer bytes, raw capture logs, activation data, or report payloads.
- A schema-one production-run orchestrator. It validates exact record/target identity, requires an exact captured application version rather than the matrix's `pinned-at-capture` placeholder, requires matching capture and replay VM build provenance with distinct VM instance IDs, cross-checks the target/locale/architecture slot against the schema-one 25-target matrix, executes the five production stages in order, validates and canonicalizes the normalized trace before review or replay, hashes evidence artifacts, and emits a production manifest plus a schema-one run report.
- Production stage hooks are explicit executable-plus-argv JSON data. They are started without shell interpretation, with stdin/stdout/stderr set to null, a positive timeout, and placeholders substituted as single argv strings. The runner stops at the first failed, timed-out, missing-artifact, malformed-evidence, or invalid-manifest step and does not write a success manifest. It requires a fresh empty workspace, refuses pre-existing manifest/report outputs, and never deletes or resets the workspace itself.
- CLI tools:
  - `wcleaner-catalog-target-matrix --matrix catalog/target-matrix.json`
  - `wcleaner-catalog-keygen --key-id catalog-YYYY --seed-out offline-seed.hex --public-out catalog-public-key.txt`
  - `wcleaner-catalog-production validate-plan --plan production-run.json --matrix catalog/target-matrix.json`
  - `wcleaner-catalog-production run --plan production-run.json --matrix catalog/target-matrix.json --workspace <fresh-empty-run-dir> --manifest-out production.json --report-out production-run-report.json`
  - `wcleaner-catalog-publisher --manifest production.json --output static-catalog --signing-key-file offline-seed.hex --key-id catalog-YYYY`
  - add `--compress-bundle` to publish a gzip catalog object. Host the `.json.gz` bytes literally; do not configure a second HTTP gzip content encoding for them.

`wcleaner-catalog-keygen` generates a random 32-byte Ed25519 seed locally, writes it in the publisher-compatible hex format, refuses to overwrite existing key files, and writes a `key-id=verifying-key-hex` public line suitable for controlled trust distribution. The seed is private signing material and must remain offline.

`pinned-at-capture` in the target matrix is a capture-slot placeholder, not a claim that an application was captured. A production run or production manifest must replace it with the exact captured version and evidence hashes.

## Production-run hook contract

A production run has five ordered stages:

1. `acquire_installer`
2. `capture_installation`
3. `redaction_review`
4. `independent_replay`
5. `cleanup_verification`

Each stage is an operator-supplied executable and argument vector. Zero exit status is the stage gate: acquisition must confirm the licensed input it fetched, capture must produce raw and normalized trace artifacts in the capture VM, redaction review must approve the normalized trace, independent replay must pass in the separate replay VM, and cleanup verification must finish with no residuals. A hook must exit nonzero when its gate is not satisfied. The runner treats these hooks as operator-controlled orchestration; it does not independently prove hypervisor isolation, license compliance, or the internal correctness of a hook.

The runner writes no installer or evidence payload itself. It creates `<workspace>/evidence/` and expects hooks to write these fixed regular files:

- `installer-input.bin`
- `raw-trace.json`
- `normalized-trace.json`
- `redaction-review.json`
- `replay-log.json`
- `cleanup-report.json`

`redaction-review.json`, `replay-log.json`, and `cleanup-report.json` are schema-one JSON attestations bounded to 1 MiB, not merely opaque success files. The runner rejects a zero-exit hook when the attestation is malformed or inconsistent:

- redaction review: `schema_version: 1`, exact planned `reviewer_id`, `approved: true`, and the SHA-256 digest of the canonical normalized trace as `normalized_trace_sha256`
- independent replay: `schema_version: 1`, `independent_clean_room_vm: true`, exact planned `replay_vm_instance_id`, `status: "passed"`, and the same canonical normalized-trace digest
- cleanup verification: `schema_version: 1`, `cleanup_status: "complete"`, `residual_count: 0`, exact planned `replay_vm_instance_id`, and the SHA-256 digest of the validated replay log as `replay_log_sha256`

Installer input and raw capture bytes remain opaque local evidence because their formats are acquisition/capture implementation details. They are hashed but their payloads are never published.

Arguments may contain these placeholders, substituted without shell splitting or evaluation:

| Placeholder | Meaning |
| --- | --- |
| `{workspace}` | fresh run workspace |
| `{installer-input}` | installer evidence path |
| `{raw-trace}` | raw capture evidence path |
| `{normalized-trace}` | normalized trace artifact path |
| `{redaction-review}` | redaction review evidence path |
| `{replay-log}` | replay evidence path |
| `{cleanup-report}` | cleanup evidence path |
| `{capture-vm-instance}` / `{replay-vm-instance}` | distinct capture and replay VM instance identifiers from the plan |
| `{vm-image-sha256}` | reproducible VM image digest shared by the capture and replay build |
| `{reviewer-id}` | pseudonymous reviewer identifier that must be attested |
| `{record-id}` / `{target-id}` | catalog identity values |
| `{version}` / `{locale}` / `{architecture}` | exact capture variant values |

The capture command must use the installer input, receive the capture VM instance and image digest, and produce both trace artifacts. Review must use the normalized trace, receive the reviewer identity, and produce review evidence. Replay must use the normalized trace, receive the replay VM instance and image digest, and produce replay evidence. Cleanup verification must use the replay evidence, receive the replay VM instance, and produce cleanup evidence. After capture, the runner enforces a 64 MiB artifact bound and validates normalized-trace structure, architecture, VM OS identity, completeness, and sensitive-data boundary; canonically serializes it in place; and only then permits review or replay hooks to run. The canonical artifact is what later evidence hashes describe.

The schema-one run report contains run/record IDs, start/completion times, capture/replay VM instance IDs, ordered stage outcomes, exit codes, timeout flags, durations, and evidence hashes. It deliberately omits workspace paths, hook command lines, installer bytes, and report payloads. `--now-epoch-seconds` exists for deterministic tests; production runs should use real time.

## Safety and provenance boundaries

- Signing keys must remain offline. Never commit seed files, keys, licensed installers, raw vendor logs, personal capture output, activation data, or production-run workspaces.
- Reviewer identity is a role or pseudonymous identifier such as `catalog-reviewer-01`, not an email address or personal account.
- Evidence references are SHA-256 digests only. They prove review continuity without redistributing proprietary installers or logs. The normalized-trace evidence digest is the digest of the canonical embedded normalized trace; other evidence digests are hashes of the local artifact files.
- The runner is operator tooling, not a privileged product helper and not a remote execution service. It does not elevate, does not execute catalog data, and does not provide a shell. Hooks are local operator policy and must pin/validate their own hypervisor, installer source, license, VM-reset behavior, and any child processes they start; timeout killing covers only the direct hook process.
- The runner's distinct instance IDs and matching VM build validation are necessary schema-level checks, not proof that a hypervisor actually created independent clean-room machines. Independent replay evidence remains only as trustworthy as the operator hook and its audit artifact.
- The validator is deliberately conservative and may reject benign text resembling personal identifiers or embedded payloads; publishable catalog data should use scoped placeholders and digest references instead.

## Current gaps

- No licensed applications have been installed or captured, and no real production catalog records exist yet.
- No concrete clean-room VM image builder, hypervisor-specific orchestration implementation, installer acquisition workflow, license-compliance review workflow, or production capture/replay executor exists yet. The runner supplies the ordered contract and evidence assembly around such hooks but does not implement those hooks.
- Installer acquisition and raw capture artifacts remain opaque local evidence. Review/replay/cleanup attestations are schema-validated, but the concrete executors that produce them and richer stage-specific diagnostics remain future work.
- The checked-in 25-target selection is the initial coverage matrix; it is not evidence of application support or parity.
