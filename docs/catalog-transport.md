# Static catalog transport

`wcleaner-catalog-transport` downloads signed static catalogs into the validated WC-55 offline cache. It is a library only; no CLI, desktop, planner, scheduler, or account integration exists yet.

## Implemented

- HTTP/HTTPS static transport through `ureq` using the operating-system TLS implementation and platform certificate roots.
- Fixed static layout:
  - `<base>/index.json`
  - `<base>/bundles/<sha256>.json`
- Response size limits: 1 MiB for indexes and 64 MiB per bundle by default, enforced through both declared content length and bytes actually read.
- Rejection of malformed base URLs, unsafe path joins, non-200 responses, oversized responses, malformed JSON, invalid signatures, stale indexes, damaged bundles, digest mismatches, and size mismatches.
- Update ordering that preserves offline usability: the signed index is validated first, every referenced bundle is downloaded and validated into immutable cache storage, and only then is the signed index installed. A failed bundle download therefore cannot replace the last-known-good index.
- Rollback protection remains enforced by `CatalogCache::install_signed_index`; disconnected startup continues through `load_last_known_good` with stale data explicitly marked.

## Trust boundaries

- Transport bytes are untrusted until signature, freshness, key validity, size, digest, bundle-shape, and record validation pass.
- HTTP transport does not need to be trusted for catalog integrity because signatures are verified offline against pinned public keys, but HTTPS is still recommended for availability and metadata privacy.
- The transport never uploads inventory or installed-product data. It only downloads public static catalog objects.
- Signing keys remain offline and are never part of the transport path.

## Current gaps

- No update scheduler, CDN configuration, mirror selection, cancellation, resumable downloads, bandwidth policy, or CLI/desktop integration exists yet.
- Static base URLs are simple HTTP/HTTPS prefixes; no URL-signing, authentication, or private bucket support exists. Private distribution should be a separate decision because catalog authenticity is already signature-based.
- Tests use loopback HTTP fixtures, not a real CDN or production catalog.
