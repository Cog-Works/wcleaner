# Catalog coverage benchmark

`wcleaner-catalog-benchmark` defines the comparison corpus and deterministic reporting primitives used to judge whether catalog matching and cleanup are good enough for parity claims. It is a library only; no scheduler, capture runner, planner, CLI, or desktop integration exists yet.

## Implemented

- `catalog/comparison-corpus.json` defines 56 comparison targets, expanding beyond the initial 25-target production matrix.
- Corpus entries span 12 categories and three tiers: core, extended, and long-tail. Seventeen entries are explicitly long-tail so misses cannot be hidden by common applications alone.
- Each corpus entry carries publisher/category/tier, a rationale, and reference variants with version constraints, locale, architecture, and acquisition channel.
- Corpus validation rejects duplicate or empty targets, duplicate reference variants, undersized corpora, low category diversity, and insufficient long-tail representation.
- `evaluate_matches` compares expected catalog-match outcomes with `CatalogMatcher` results and reports:
  - correct cases;
  - false-positive exact matches;
  - false-negative exact misses;
  - per-version misses and error counts;
  - per-tier misses, including long-tail behavior;
  - the matcher recommendation and explanations for every case.
- `compare_match_reports` reports regressions when a case correct in a baseline report becomes incorrect in a current report.
- `evaluate_cleanup` compares observed residual counts with reference limits and reports pass rate, failures, and per-version cleanup statistics.
- `evaluate_maintenance` deterministically classifies records as current, refresh-due, withdrawal-review, withdraw, or already withdrawn from capture age and consecutive refresh failures.

## Semantics and limits

A false positive is an exact catalog match where the benchmark case did not expect exactness. A false negative is failure to produce an exact match where exactness was expected. These are benchmark metrics, not proof that a given real-world installer was observed.

The checked-in comparison corpus is a target definition. Its `stable-major-pinned-at-capture` constraint is not a pinned installer version and must not be cited as measured application coverage. Real benchmark cases must be derived from licensed, reproducible captures and reviewed cleanup references before parity claims.

The cleanup evaluator consumes externally produced observations. It does not execute installers, vendor uninstallers, catalog replay, or reference cleanup itself.

The maintenance policy evaluator is deterministic decision logic only. It does not schedule jobs, refresh catalogs, publish revocations, or withdraw records by itself.

## Benchmark runner

`wcleaner-catalog-benchmark` now has two operator commands:

```powershell
wcleaner-catalog-benchmark validate-corpus catalog/comparison-corpus.json
```

```powershell
wcleaner-catalog-benchmark evaluate-matches `
  --cache-dir <SIGNED_CATALOG_CACHE> `
  --cases catalog/benchmark-cases.example.json `
  --trusted-key <key-id>=<ed25519-verifying-key-hex> `
  --output benchmark-report.json `
  --baseline previous-report.json
```

`evaluate-matches` loads the last usable signed catalog offline, evaluates the schema-versioned benchmark case set, writes a schema-versioned run report, and compares regressions against either a prior run file or a bare `MatchBenchmarkReport` baseline. `catalog/benchmark-cases.example.json` documents the input format only; it is not measured coverage.

Passing trusted keys on the command line is an operator/testing convenience. Production desktop or CLI integration must use deliberately pinned/distributed catalog verification keys and must not let an untrusted caller substitute keys.

## Remaining WC-58 gaps

- No real comparison benchmark report exists yet because licensed reference installers, exact version pins, reproducible VM capture/replay evidence, and reviewed cleanup observations do not exist.
- No persistent baseline store or CI regression gate exists yet.
- No automated refresh scheduler or withdrawal publisher integration exists yet.
- Long-tail coverage cannot be claimed until exact references are acquired lawfully and measured; the current corpus only ensures that long-tail misses are visible when measurement exists.
