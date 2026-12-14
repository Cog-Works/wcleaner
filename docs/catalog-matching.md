# Catalog matching and offline log search

WC-56 adds `wcleaner-catalog-matching`, a local-only matcher over the validated WC-55 cache snapshot. It does not upload inventory, contact a service, execute uninstall logic, or replay trace records.

## Implemented

- Local catalog search/filtering by text, version, locale, and architecture. Multi-word text search is token-based across record ID, product ID, display name, version, and locale, so a query such as `fixture 2` can match the name plus version without requiring one contiguous phrase.
- Unicode-aware display-name normalization. Unicode alphanumeric letters remain significant during exact identity comparison rather than being discarded, preventing names such as `Fixture App` and `Fixture Appé` from collapsing into the same identity. Unicode normalization is still conservative: it does not claim canonical-equivalence folding beyond lowercase alphanumeric preservation.
- Product matching from installed-product identity (`product_id`, display name, version, locale, architecture) to catalog records.
- Conservative deterministic outcomes:
  - `Exact`: display identity matches exactly, version/locale/architecture are present and exact, and any supplied product ID also matches; fuzzy containment can never become exact.
  - `Ambiguous`: identity is incomplete/fuzzy, multiple records fit, or a required version/locale/architecture dimension is unverified.
  - `Mismatched`: similar records exist but supplied product/version/locale/architecture data conflicts; mismatches are machine-readable and must be explained before custom review.
  - `Revoked`: an exact record is revoked and must not be replayed, or no active candidate exists and the best-matching record is revoked.
  - `NoMatch`: no suitable catalog record exists; the recommendation is local tracing or forced-removal review, not silent catalog replay.
- Offline freshness propagation. A stale last-known-good cache can still be inspected offline, but even exact matches are downgraded to review rather than automatic catalog use.
- Cache integrity issues are carried into match reports as explanations.
- The cache now retains validated revoked records separately from active records so the matcher can explain revoked logs instead of silently treating them as absent.

## Safety rules

- No inventory upload or network dependency exists in this crate.
- Fuzzy display-name containment and token overlap are only candidate discovery mechanisms; they never produce an exact replay decision.
- Any product, version, locale, or architecture mismatch blocks silent replay and returns `ReviewMismatchedRecords`.
- An exact revoked record returns `DoNotReplayRevokedRecord` before merely similar active mismatches can obscure the withdrawal. Fuzzy or incomplete revoked records never override active records as exact proof of identity.
- No-match returns `FallbackToLocalTraceOrForcedReview`; it does not guess a neighboring vendor/product record.

## Current gaps

- The matcher is not yet consumed by the CLI, desktop planner, forced-removal flow, or traced-uninstall flow.
- False-positive/false-negative rates have not been benchmarked against a real catalog corpus because no production catalog records exist yet.
- Remote/static catalog transport and update scheduling are outside this crate; it expects an already validated `CachedCatalog`.
