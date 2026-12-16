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


## Product CLI surface

`wcleaner-cli catalog search` performs the same offline match against the validated signed cache. It accepts exact display `--name` plus optional `--version`, `--locale`, `--architecture`, and `--product-id` filters/evidence. Output is machine-readable and bounded: record IDs, product/display identity, version, locale, architecture, score, exact-identity state, mismatch dimensions with both installed and catalog values, missing dimensions, freshness, cache issues, explanations, candidates, nearest no-match candidate, and the signed index version. Normalized trace payloads are never embedded, `execution_authorized` is always false, and a missing/invalid trust store or cache fails closed rather than fabricating matches.

Regression evidence uses locally signed synthetic cache fixtures and proves exact candidate reporting, a version mismatch explaining both installed `2.0` and catalog `1.0`, two-record ambiguous version review, no-match fallback, stale offline-cache downgrade to review even when dimensions are exact, and exact revoked-record refusal; no trace payload crosses the CLI boundary.

## Safety rules

- No inventory upload or network dependency exists in this crate.
- Fuzzy display-name containment and token overlap are only candidate discovery mechanisms; they never produce an exact replay decision.
- Any product, version, locale, or architecture mismatch blocks silent replay and returns `ReviewMismatchedRecords`.
- An exact revoked record returns `DoNotReplayRevokedRecord` before merely similar active mismatches can obscure the withdrawal. Fuzzy or incomplete revoked records never override active records as exact proof of identity.
- No-match returns `FallbackToLocalTraceOrForcedReview`; it does not guess a neighboring vendor/product record.

## Current gaps

- Desktop planner surfacing remains partial, and forced-removal/traced-uninstall flows do not yet consume catalog matches beyond read-only registered-install scan evidence.
- False-positive/false-negative rates have not been benchmarked against a real catalog corpus because no production catalog records exist yet.
- Remote/static catalog transport and update scheduling are outside this crate; it expects an already validated `CachedCatalog`.
