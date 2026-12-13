# Catalog publishing service decision

Decision: do not build a Laravel/PostgreSQL publishing service at this time. WC-57 uses signed static publishing as the catalog distribution mechanism.

## Decision basis

| Requirement | Static publishing assessment | Service implication |
| --- | --- | --- |
| Authenticity and integrity | Ed25519-signed indexes, immutable content-addressed bundles, key rotation, revocation, version checks, and rollback rejection are client-enforced. | No service required for trust. |
| Offline operation | Desktop/core workflows do not require network access. Last-known-good cache remains usable and is explicitly marked stale after expiry. | Service outage cannot block local operation. |
| Review workflow | WC-54 provenance records capture reviewer identity, evidence hashes, redaction approval, independent replay, and cleanup status before signing. Human review can be enforced in repository/CI process. | No runtime role-based service is needed yet. |
| Audit trail | Signed immutable artifacts, content hashes, index versions, git history, and provenance hashes provide an audit chain. | Database audit trails add little at current scale. |
| Entitlements | Core inventory, tracing, catalog matching, and cleanup must remain offline-capable without accounts. No catalog entitlement requirement currently exists. | Laravel entitlements are unjustified. |
| Rollout control | Versioned static channels and signed monotonically increasing indexes can support staged rollout without dynamic application state. | No queue/worker infrastructure is required yet. |
| Operational cost and failure modes | Static object/file hosting has few moving parts and can be mirrored or restored by republishing immutable objects plus an index. | Laravel/PostgreSQL/object storage/queues would add cost and outage surface. |

## Consequences

- Signing remains offline and separate from hosting. Static hosts only distribute bytes and cannot mint trusted catalog entries.
- The publisher emits `index.json` plus immutable `bundles/<sha256>.json`; these files can be hosted by any static file service or mirrored internal file share.
- Clients must validate signatures, expiration, key validity, bundle digests, index rollback, and revocation before planner-facing use.
- Stale cached catalogs may be used offline only as explicitly marked stale data. New stale downloads are rejected.
- If commercial entitlements, per-user rollout, publisher self-service, multi-tenant audit requirements, or interactive review workflows become requirements, this decision must be revisited before building those features.

## Proof drill

The automated drill `static_publish_and_revocation_drill_filters_revoked_records_offline` in `wcleaner-catalog-pipeline` proves the static path:

1. publishes a signed static catalog containing two validated records;
2. installs it into a client cache through the same digest/signature validation path used for downloads;
3. republishes a higher signed index revoking one record;
4. verifies index replacement, immutable bundle reuse, revocation filtering, and disconnected startup from last-known-good cache after expiry with `Stale` freshness.

The drill uses only local static files and no Laravel, PostgreSQL, account, queue, or network service.
