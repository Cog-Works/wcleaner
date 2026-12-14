# Catalog coverage benchmark

`wcleaner-catalog-benchmark` defines the comparison corpus, deterministic reporting primitives, and operator maintenance planner used to judge whether catalog matching and cleanup are good enough for parity claims. No scheduler, capture runner, product planner, CLI, or desktop integration exists yet.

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
- `compare_match_reports` reports regressions when a case correct in a baseline report becomes incorrect in a current report, and reports `missing-current-case` coverage regressions when such a case is absent from the current report instead of silently dropping it from the gate.
- `validate_benchmark_run` rejects empty/corrupt baseline evidence, duplicate cases, inconsistent correctness or false-positive/false-negative flags, aggregate statistics that do not match case rows, malformed regression records, and unsupported run schema versions. `accept-baseline` holds an advisory sibling `<baseline>.lock`, writes through a same-directory temporary file plus replacement, and refuses runs with regressions unless `--allow-regressions` is explicit. The lock serializes cooperating writers but is not a compare-and-swap revision protocol.
- `evaluate_cleanup` compares observed residual counts with reference limits and reports pass rate, failures, and per-version cleanup statistics.
- `evaluate_maintenance` deterministically classifies records as current, refresh-due, withdrawal-review, withdraw, or already withdrawn from capture age and consecutive refresh failures.
- `evaluate_maintenance_plan` derives those states from validated production-manifest capture provenance plus persistent refresh evidence, emits a schema-versioned maintenance plan, and counts each action. A successful refresh moves freshness forward from the original capture to the refresh-success time; refresh evidence that predates the original capture or lies in the future fails closed.
- `apply_maintenance_withdrawals` produces an updated production-manifest copy with only automatic `withdraw` decisions added to `revoked_record_ids`; withdrawal-review decisions remain manual and are not automatically revoked.
- `publish_automatic_maintenance_withdrawals` and the `publish-withdrawals` operator command turn due automatic stale withdrawals into a newly versioned signed static catalog. The operation is idempotent when no automatic withdrawal is due, publishes nothing for withdrawal-review-only decisions, fails closed for a zero expiry interval or checked-timestamp overflow, and uses the existing catalog-pipeline signer so bundles remain ordinary signed static catalog data.
- Schema-versioned `CatalogMaintenanceState` stores per-record consecutive refresh failures, last refresh-attempt time, and last refresh-success time. State validation rejects unsupported schema versions, duplicate/invalid record IDs, and inconsistent success/attempt ordering. Planning consumes both failure counts and success timestamps; explicit one-off failure counts can override persisted counts without discarding a persisted success timestamp. `record-refresh-result` holds an advisory sibling `<state>.lock` across read-modify-write so cooperating concurrent writers fail closed instead of losing each other's evidence, and it publishes updates through a same-directory temporary file plus replacement so a writer crash cannot expose a partially written JSON state file. The temporary payload is write-through/synchronized before replacement and the parent directory is synchronized afterward fail-closed. The lock is cooperative local hardening plus implementation-level crash/power-loss ordering, not protection against non-cooperating local writers or proof against actual storage corruption.
- `catalog/benchmark-cases-ci.json` and `catalog/benchmark-baseline-ci.json` define a deterministic synthetic matcher regression fixture covering exact, ambiguous, mismatched, revoked, and no-match outcomes. `wcleaner-catalog-benchmark-fixture` creates a fresh signed catalog cache with a randomly generated one-run signing key and synthetic normalized traces; it does not fabricate production provenance or claim measured real-installer coverage. `scripts/check_catalog_benchmark_ci.py` rebuilds that fixture in a temporary cache, requires exact baseline/current case coverage, requires every synthetic case to remain correct, and invokes `--fail-on-regression`; the Windows CI workflow runs it after workspace tests.

## Semantics and limits

A false positive is an exact catalog match where the benchmark case did not expect exactness. A false negative is failure to produce an exact match where exactness was expected. These are benchmark metrics, not proof that a given real-world installer was observed.

The checked-in comparison corpus is a target definition. Its `stable-major-pinned-at-capture` constraint is not a pinned installer version and must not be cited as measured application coverage. Real benchmark cases must be derived from licensed, reproducible captures and reviewed cleanup references before parity claims.

The cleanup evaluator consumes externally produced observations. It does not execute installers, vendor uninstallers, catalog replay, or reference cleanup itself.

The maintenance policy evaluator is deterministic decision logic. It does not schedule jobs, execute refresh captures, or withdraw records in a live catalog by itself. The withdrawal publisher is explicit operator-invoked automation over that deterministic plan: it increments the version, refreshes expiry, signs, and publishes only automatic stale withdrawals; it still does not execute refreshes, infer operator approval for withdrawal-review decisions, or run unattended.

## Benchmark runner

`wcleaner-catalog-benchmark` now has these operator commands:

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

`evaluate-matches` loads the last usable signed catalog offline, evaluates the schema-versioned benchmark case set, writes a schema-versioned run report, and compares regressions against either a prior run file or a bare `MatchBenchmarkReport` baseline. With `--fail-on-regression`, the command still writes the complete report first and then exits nonzero when any previously correct case regressed or was omitted from the current case results; without that flag it remains a non-failing operator report. `catalog/benchmark-cases.example.json` documents the input format only; it is not measured coverage.

```powershell
wcleaner-catalog-benchmark accept-baseline `
  --report benchmark-report.json `
  --baseline catalog-match-baseline.json
```

`accept-baseline` validates the complete schema-versioned run before replacing the managed baseline. Runs containing regressions are refused by default so a failed gate cannot silently become the new reference; after operator review, `--allow-regressions` makes that exceptional acceptance explicit in the command output. The baseline file is still a full run report, preserving benchmark rows plus regression evidence for audit.

Passing trusted keys on the command line is an operator/testing convenience. `evaluate-matches` instead accepts exactly one `--trusted-key-store <PATH>` using the schema-one pinning format documented in `docs/catalog-transport.md`; combining or omitting both trust forms fails closed. Production desktop or CLI integration must use deliberately pinned/distributed catalog verification keys and must not let an untrusted caller substitute keys.

## Maintenance planning

```powershell
wcleaner-catalog-benchmark record-refresh-result `
  --state catalog-refresh-state.json `
  --record-id <record-id> `
  --failure `
  --now-epoch-seconds <unix-seconds>

wcleaner-catalog-benchmark plan-maintenance `
  --manifest production-manifest.json `
  --output maintenance-plan.json `
  --updated-manifest production-manifest-withdrawals.json `
  --failure-state catalog-refresh-state.json `
  --refresh-failure <record-id>=<consecutive-failure-count>
```

Use exactly one of `--success` or `--failure` with `record-refresh-result`. A successful result resets the consecutive failure count and records both success and attempt time; failures increment the count. The command validates existing state before updating it, writes deterministic schema-versioned JSON, and rejects backwards timestamps. This is operator tooling, not an automated scheduler: a scheduler does not exist yet.

`plan-maintenance` validates the unsigned production manifest before deriving maintenance state from its replay-approved capture provenance. `--failure-state` supplies persisted refresh evidence: consecutive failure counts and successful refresh timestamps. Repeated `--refresh-failure` values can override those counts for a one-off review. Every final evidence entry must reference a record ID present in that manifest, successful refresh evidence cannot predate the original capture, and future evidence fails closed. The plan is schema-versioned JSON and records the exact freshness policy used. When `--updated-manifest` is supplied, automatic stale withdrawals are written as revoked IDs for a subsequent operator review/versioning/signing/publishing step. The command deliberately does not update scheduler state, increment `index_version`, alter expiry, or publish output.

```powershell
wcleaner-catalog-benchmark publish-withdrawals `
  --manifest production-manifest.json `
  --output published-catalog-root `
  --signing-key-file <offline-ed25519-seed-hex-file> `
  --key-id <catalog-key-id> `
  --compress-bundle `
  --failure-state catalog-refresh-state.json `
  --now-epoch-seconds <unix-seconds> `
  --expires-after-seconds <seconds> `
  --plan-output withdrawal-publish-plan.json `
  --updated-manifest-output production-manifest-withdrawals.json
```

`publish-withdrawals` is the signed withdrawal publication step. It revalidates the unsigned production manifest and refresh evidence, evaluates the same deterministic maintenance policy, and publishes only when at least one automatic stale `withdraw` decision is due. The published index increments `index_version` by one, sets generation time to the supplied/current time, and requires a positive expiry interval. A no-op run emits no catalog objects, preventing empty version churn. Withdrawal-review decisions are reported in the plan but are never automatically revoked. The optional plan/updated-manifest copies are audit handoff files; they are not inputs to the signature. The signing seed file remains operator-controlled secret material and must never be committed or transmitted with catalog output.

## Remaining WC-58 gaps

- No real comparison benchmark report exists yet because licensed reference installers, exact version pins, reproducible VM capture/replay evidence, and reviewed cleanup observations do not exist.
- No CI gate exists yet for a real measured comparison corpus. A deterministic synthetic matcher regression gate now runs in CI, but it only protects matching semantics; it is not measured installer coverage and cannot satisfy the real-corpus acceptance evidence.
- No automated refresh scheduler exists yet. Signed withdrawal publication now exists as explicit operator-invoked automation, but nothing schedules it unattended, executes refresh captures, or updates evidence without operator commands.
- Long-tail coverage cannot be claimed until exact references are acquired lawfully and measured; the current corpus only ensures that long-tail misses are visible when measurement exists.
