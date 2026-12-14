# Static catalog transport

`wcleaner-catalog-transport` downloads signed static catalogs into the validated WC-55 offline cache. It provides a library plus an operator update command; no desktop, planner, scheduler, or account integration exists yet.

## Implemented

- HTTP/HTTPS static transport through `ureq` using the operating-system TLS implementation and platform certificate roots. The default transport applies a 30 second deadline independently to DNS resolution, connection/TLS setup, request-header sending, response-header waiting, and each socket read so a silent or stalled mirror fails instead of blocking forever. This is not a total body-transfer deadline: large or deliberately throttled downloads may continue while they are making progress, and byte-range resume remains available after failure.
- Fixed static layout:
  - `<base>/index.json`
  - `<base>/bundles/<sha256>.json` for uncompressed bundles
  - `<base>/bundles/<sha256>.json.gz` for descriptor-declared gzip bundles
- Response size limits: 1 MiB for indexes and 64 MiB per bundle by default, enforced through both declared content length and bytes actually read.
- Rejection of malformed base URLs, unsafe path joins, non-200 responses, oversized responses, malformed JSON, invalid signatures, stale indexes, damaged bundles, digest mismatches, and size mismatches.
- Update ordering that preserves offline usability: the signed index is validated first, every referenced bundle is downloaded and validated into immutable cache storage, and only then is the signed index installed. A failed bundle download therefore cannot replace the last-known-good index. Each update takes the cache's advisory exclusive `catalog-update.lock` before any network use and holds it across ordered mirror fallback/download/install; a concurrent catalog update or cache prune fails closed instead of interleaving writes. The lock is operating-system released if the updater exits, leaving any unauthenticated `.partial` bytes available for later resume or maintenance cleanup.
- Coarse-grained cancellation through `download_and_install_with_cancellation`. The cancellation callback is checked before the index request, after index download, before/after each bundle response, and between streamed bundle chunks. Once cancellation is observed the update returns `TransportError::Cancelled` and never installs the new index; bytes already written remain only as unauthenticated `.partial` resume input. Cancellation cannot interrupt an already blocked synchronous HTTP read; it takes effect between socket reads/chunks and between network objects.
- Object-level reuse and byte-range resumable updates. Before downloading each referenced bundle, the transport validates the existing content-addressed cache object and skips the network request when it already matches the signed descriptor. Corrupt cached objects fail closed instead of being silently overwritten. Incomplete downloads are streamed into a separate `<sha256>.partial` cache object; a later update sends an HTTP `Range` request from the exact partial length, caps the range response at the remaining signed byte count, and appends only those bytes. Servers that ignore the range cause one fresh restart rather than silently mixing bytes. A partial object is never planner-facing catalog data, is validated against the signed size/digest/bundle shape before installation, and is discarded when complete-but-corrupt so it cannot poison future updates. Resume/range semantics apply to the exact compressed object bytes for gzip catalogs, so compressed downloads remain resumable without weakening digest authentication.
- Ordered mirror fallback through `download_and_install_from_mirrors` and its cancellation-aware variant. Mirrors are tried in configured order; a successful report records `source_base_url`; failures are aggregated when no mirror is usable. Cancellation is never treated as a mirror failure and stops the fallback immediately. Partially installed valid bundle objects from a failed mirror are content-addressed cache inputs only and cannot activate an index until a complete signed index/bundle set is validated.
- Optional bandwidth throttling in the concrete `UreqTransport` through `with_bandwidth_limit(bytes_per_second)`. The limiter sleeps between 16 KiB chunks to approximate an average rate while preserving maximum response-size enforcement. A zero value disables throttling. Because downloads are synchronous, the limiter cannot make cancellation interrupt an already blocked socket read.
- Schema-versioned transport configuration through `load_transport_config`. Schema-one files contain ordered mirrors plus optional index/bundle/bandwidth limits; validation rejects unsupported schema versions, empty or duplicate mirrors, invalid mirror URLs, oversized config files, and zero response-size limits. This is a validated configuration source, not scheduler or product integration.
- Rollback protection remains enforced by `CatalogCache::install_signed_index`; disconnected startup continues through `load_last_known_good` with stale data explicitly marked.

## Operator update command

`wcleaner-catalog-update` downloads and installs a signed static catalog. Mirrors and limits may come from explicit arguments or a schema-one config file; explicit `--base-url`/limit arguments take precedence over config values:

```powershell
wcleaner-catalog-update `
  --config catalog-transport.json `
  --cache-dir <CATALOG_CACHE> `
  --trusted-key-store trusted-keys.json

wcleaner-catalog-update `
  --base-url https://example.invalid/catalog `
  --cache-dir <CATALOG_CACHE> `
  --trusted-key-store trusted-keys.json
```

A transport config has the form:

```json
{
  "schema_version": 1,
  "mirrors": [
    "https://primary.example/catalog",
    "https://mirror.example/catalog"
  ],
  "max_index_bytes": 1048576,
  "max_bundle_bytes": 67108864,
  "max_download_bytes_per_second": 0
}
```

`max_download_bytes_per_second` zero disables throttling; the response-size fields must be nonzero when present. The file supplies mirror order but does not schedule updates or prove that the configured mirrors are production-approved distribution endpoints.

The schema-one pinning file has the form:

```json
{
  "schema_version": 1,
  "keys": [
    {
      "key_id": "catalog-2026",
      "verifying_key_hex": "<ed25519-verifying-key-hex>",
      "valid_from_epoch_seconds": 0,
      "valid_until_epoch_seconds": null
    }
  ]
}
```

`--base-url` may be repeated to configure ordered mirrors; the successful source mirror is printed. Exactly one trust source is required: either `--trusted-key-store` or one or more repeated operator-testing `--trusted-key <key-id>=<ed25519-verifying-key-hex>` arguments. Combining or omitting both forms fails closed. Optional limits are `--max-index-bytes`, `--max-bundle-bytes`, `--max-download-bytes-per-second` (zero disables throttling), and deterministic-test `--now-epoch-seconds`. The command prints the installed index version, downloaded/reused bundle counts, index/bundle bytes, source mirror, and cache index path.

Passing trusted keys on the command line is an operator/testing convenience. Production desktop or CLI integration must use deliberately pinned/distributed catalog verification keys and must not let an untrusted caller substitute keys. The pinning-file format is now validated infrastructure, but no production root key ceremony or distribution channel exists yet.

## Trust boundaries

- Transport bytes are untrusted until signature, freshness, key validity, size, digest, bundle-shape, and record validation pass.
- HTTP transport does not need to be trusted for catalog integrity because signatures are verified offline against pinned public keys, but HTTPS is still recommended for availability and metadata privacy.
- The transport never uploads inventory or installed-product data. It only downloads public static catalog objects.
- A `.json.gz` bundle is a gzip-compressed catalog object whose exact compressed bytes are signed. The object must contain exactly one gzip member with no trailing bytes. Static hosting must serve those bytes literally and must not additionally apply HTTP `Content-Encoding: gzip`; transfer recompression would change byte ranges and digest validation.
- Signing keys remain offline and are never part of the transport path.

## Current gaps

- No update scheduler, CDN deployment, production-approved mirror endpoint list, cancellation integration into a product workflow, production key ceremony/distribution channel, or desktop/app-CLI integration exists yet. Cancellation, object-level cache reuse, byte-range resume, mirror fallback, bandwidth throttling, and mirror configuration exist only as library/operator infrastructure.
- Static base URLs are simple HTTP/HTTPS prefixes; no URL-signing, authentication, or private bucket support exists. Private distribution should be a separate decision because catalog authenticity is already signature-based.
- Tests use loopback or scripted HTTP fixtures, including resumed-range response limits, not a real CDN or production catalog.
