# Signed static catalogs and offline cache

WC-55 adds the `wcleaner-catalog` data-contract and cache library. It is transport-independent: callers may download immutable bytes over any static file transport, but catalog data enters planner-facing cache only after validation.

## Implemented

- Schema-one catalog bundles containing normalized WC-51 trace records with product identity, version, locale, and architecture metadata.
- Ed25519-signed catalog indexes. Signing is an offline operation over the canonical serialized index payload; no signing key or network service is required by the desktop client.
- Key rotation through trusted key identifiers and generation-time validity windows. Unknown keys, generation outside a key's validity window, malformed signatures, and tampered payloads are rejected. Signed bundle descriptors must also have unique bounded bundle IDs, valid 32-byte hex SHA-256 digests, nonzero byte counts, and nonzero record counts before freshness/cache use; this prevents descriptor-controlled path-like digests or empty objects from reaching cache paths.
- Schema-one trusted-key pinning files. Pins contain only public verifying-key hex, key IDs, and validity windows; validation rejects unsupported schemas, empty pin sets, duplicate/unsafe key IDs, malformed keys, and inverted validity windows. `TrustedKeys::try_new` gives callers fail-closed validation rather than silently accepting malformed trust configuration.
- Schema and reader-version checks plus monotonically increasing index versions to reject rollback installs. Index expiration must be strictly after generation time, even when the malformed index is correctly signed.
- Immutable content-addressed bundles. Downloads are byte-count and SHA-256 checked, parsed, shape-validated, written to a temporary sibling file, and then renamed into place so a partially written object never receives the final immutable name. Bundle descriptors declare `none` or `gzip` compression; uncompressed schema-one descriptors remain backward-compatible. Gzip objects are authenticated as the exact compressed bytes before decompression, must match the declared format, must contain exactly one gzip member with no trailing bytes, and decompress only up to a 64 MiB plaintext bound before normal bundle shape validation.
- Record validation before publication/cache use: product identity must be present, and embedded WC-51 normalized traces must pass the same shared structural validation used by trace archives: supported schema, non-empty bounded records, strictly increasing unique sequences, valid portable scoped paths/placeholders, valid portable registry roots, canonical lowercase SHA-256 before-state digests, sorted unique review reasons, objective shared-resource/ownership/before-state/rename target-type and file-shape evidence consistency, exact replay-disposition/summary consistency, and conservative rejection of unredacted user/machine identity. Blocked or incomplete trace records still cannot be published.
- Signed record revocation lists. Revoked records are filtered before planner-facing `CachedCatalog` data is returned.
- Last-known-good offline startup. Cached indexes are revalidated on every load; expired indexes are marked `Stale` rather than silently fresh, while damaged or missing bundles are excluded and reported in `issues`.
- Explicit bounded cache maintenance through `CatalogCache::prune_unused`. The caller chooses how many newest valid signed index versions to retain. Pruning first requires at least one valid signed index, then removes invalid/old signed-index files and immutable bundle objects that no retained index references. It reports retained versions, removed object counts, and removed bytes.

## Trust and privacy boundaries

- The client only needs verifying keys. Signing keys are intended for an offline publishing machine and are represented in tests only as deterministic local seeds.
- Catalog records use normalized WC-51 traces and are deep-validated before entering planner-facing cache data. This rejects malformed portable paths and identity leaks even when a trusted publisher accidentally includes them, but signed provenance and independent replay evidence remain separate trust inputs.
- The cache validates signatures and hashes but does not protect against a local attacker who can delete or deny writes to the cache directory; such damage fails closed or degrades to no catalog data rather than executing attacker input.
- Bundle bytes are data. Imported catalog traces are never interpreted as executable instructions.
- Pruning is explicit library maintenance, not an automatic scheduler or product workflow. It never deletes `.partial` downloads because there is not yet a cross-process update lock that can prove a partial is inactive. It also does not delete corrupt bundle objects still referenced by a retained signed index: those objects remain fail-closed corruption evidence and are reported through cache issues rather than silently replaced. Unexpected non-file or non-cache entries are left untouched.

## Verification coverage

Unit tests cover valid signed installation, compressed-bundle validation, malformed gzip rejection, trailing-garbage and multi-member gzip rejection, tampered signatures, non-positive expiration intervals, damaged/truncated downloads, corrupted cached bundles, revoked records, stale-index rejection for new downloads, stale last-known-good use during disconnected startup, index rollback rejection, generation-time key rotation, trusted-key-store loading, malformed trust-configuration rejection, cache pruning of invalid/old indexes and unreferenced immutable bundles, preservation of active partial downloads and retained last-known-good objects, fail-closed pruning with no valid signed index, and rejection of empty, blocked, malformed-path, inconsistent-summary, or unredacted trace records.

## Explicit gaps

- No update scheduler, publishing pipeline UI, production signing-key ceremony/distribution process, cross-process cache maintenance lock, or planner integration exists yet. The pinning file format exists, but no production root key or distribution channel has been established.
- Catalog provenance, reviewer identity, clean-room VM evidence, and per-application coverage metrics remain WC-54/WC-58 work.
- Atomicity relies on same-directory temporary-file plus rename semantics for immutable content-addressed objects; replacement of mutable index pointers is avoided entirely.
