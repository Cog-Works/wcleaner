# Catalog coverage benchmark

`wcleaner-catalog-benchmark` defines the comparison corpus, deterministic reporting primitives, maintenance planner, and operator-controlled refresh scheduler used to judge whether catalog matching and cleanup are good enough for parity claims. No production capture runner, product planner, CLI, or desktop integration exists yet.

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
- Schema-versioned cleanup observation sets and cleanup benchmark runs. `evaluate-cleanup` compares observed residual counts with reference limits and reports every case, pass rate, failures, per-version statistics, and per-tier statistics so long-tail cleanup gaps remain visible. `compare_cleanup_reports` reports `passed-to-failed` regressions and `missing-current-case` coverage regressions for cases that passed in the baseline; `--fail-on-regression` writes the complete report before exiting nonzero. The optional `--fail-on-cleanup-failure` gate also writes the complete report before exiting nonzero when any case exceeds its reference residual limit.
- `accept-cleanup-baseline` validates complete schema-versioned cleanup runs, refuses regression-bearing reports unless `--allow-regressions` is explicit, serializes cooperating writers through the same advisory baseline lock, and atomically replaces the managed baseline. `catalog/cleanup-observations.example.json` documents the input format only; it is synthetic and is not measured cleanup coverage.
- `evaluate_maintenance` deterministically classifies records as current, refresh-due, withdrawal-review, withdraw, or already withdrawn from capture age and consecutive refresh failures.
- `evaluate_maintenance_plan` derives those states from validated production-manifest capture provenance plus persistent refresh evidence, emits a schema-versioned maintenance plan, and counts each action. A successful refresh moves freshness forward from the original capture to the refresh-success time; refresh evidence that predates the original capture or lies in the future fails closed.
- `apply_maintenance_withdrawals` produces an updated production-manifest copy with only automatic `withdraw` decisions added to `revoked_record_ids`; withdrawal-review decisions remain manual and are not automatically revoked.
- `publish_automatic_maintenance_withdrawals` and the `publish-withdrawals` operator command turn due automatic stale withdrawals into a newly versioned signed static catalog. The operation is idempotent when no automatic withdrawal is due, publishes nothing for withdrawal-review-only decisions, fails closed for a zero expiry interval or checked-timestamp overflow, and uses the existing catalog-pipeline signer so bundles remain ordinary signed static catalog data.
- `run-maintenance-refresh` evaluates refresh-due records and executes one explicit operator-supplied refresh command per record without shell interpretation. `{record-id}` placeholders in arguments are replaced with validated record IDs; when no placeholder is present the record ID is appended as the final argument. The scheduler records exit-zero refreshes as success and nonzero/timed-out refreshes as failure, persists each result before starting the next record, bounds each command with `--command-timeout-seconds`, supports deterministic record batching with `--max-records`, and can run recurring cycles with `--run-interval-seconds` plus optional `--max-runs`. It writes a bounded schema-versioned JSON report with cumulative counts, the last cycle, and at most the 100 most recent attempts.
- Schema-versioned `CatalogMaintenanceState` stores per-record consecutive refresh failures, last refresh-attempt time, and last refresh-success time. State validation rejects unsupported schema versions, duplicate/invalid record IDs, and inconsistent success/attempt ordering. Planning consumes both failure counts and success timestamps; explicit one-off failure counts can override persisted counts without discarding a persisted success timestamp. `record-refresh-result` holds an advisory sibling `<state>.lock` across read-modify-write so cooperating concurrent writers fail closed instead of losing each other's evidence, and it publishes updates through a same-directory temporary file plus replacement so a writer crash cannot expose a partially written JSON state file. The temporary payload is write-through/synchronized before replacement and the parent directory is synchronized afterward fail-closed. The lock is cooperative local hardening plus implementation-level crash/power-loss ordering, not protection against non-cooperating local writers or proof against actual storage corruption.
- `catalog/benchmark-cases-ci.json` and `catalog/benchmark-baseline-ci.json` define a deterministic synthetic matcher regression fixture covering exact, ambiguous, mismatched, revoked, and no-match outcomes. `wcleaner-catalog-benchmark-fixture` creates a fresh signed catalog cache with a randomly generated one-run signing key and synthetic normalized traces; it does not fabricate production provenance or claim measured real-installer coverage. `scripts/check_catalog_benchmark_ci.py` rebuilds that fixture in a temporary cache, requires exact baseline/current case coverage, requires every synthetic case to remain correct, and invokes `--fail-on-regression`; the Windows CI workflow runs it after workspace tests.

## Semantics and limits

A false positive is an exact catalog match where the benchmark case did not expect exactness. A false negative is failure to produce an exact match where exactness was expected. These are benchmark metrics, not proof that a given real-world installer was observed.

The checked-in comparison corpus is a target definition. Its `stable-major-pinned-at-capture` constraint is not a pinned installer version and must not be cited as measured application coverage. Real benchmark cases must be derived from licensed, reproducible captures and reviewed cleanup references before parity claims.

The cleanup evaluator consumes externally produced observations. It does not execute installers, vendor uninstallers, catalog replay, or reference cleanup itself. `expected_residual_count` is the reviewed reference residual limit for that exact case, not a prediction made by the benchmark crate. Observation files alone are operational input data: they do not prove licensed-installer acquisition, clean-room capture provenance, replay fidelity, or reviewer approval. Those evidence requirements remain part of the production corpus/release process.

The maintenance policy evaluator is deterministic decision logic. It does not itself execute refresh captures or withdraw records in a live catalog. The refresh scheduler is operator-configured automation over that plan: the executable and arguments come only from the operator command line, never from manifest/catalog data, are passed directly to `CreateProcess`-style process creation without a shell, and the catalog record ID is data substituted into those explicit arguments. Exit status is the completion contract: the refresh command must exit zero only after it has produced valid refreshed evidence and must not call `record-refresh-result` itself because the scheduler owns the locked state update. The scheduler holds the maintenance-state lock for its lifetime so cooperating manual state writers fail closed rather than interleaving updates. A timeout kills only the direct child process, not an entire process tree or external VM, and the scheduler report is operational evidence rather than a capture artifact. The withdrawal publisher is explicit operator-invoked automation over the same deterministic plan: it increments the version, refreshes expiry, signs, and publishes only automatic stale withdrawals; it still does not execute refreshes or infer operator approval for withdrawal-review decisions.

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

```powershell
wcleaner-catalog-benchmark evaluate-cleanup `
  --observations cleanup-observations.json `
  --output cleanup-report.json `
  --baseline previous-cleanup-report.json `
  --fail-on-regression `
  --fail-on-cleanup-failure
```

`evaluate-cleanup` validates the schema-versioned observation set, writes a schema-versioned cleanup run report, and can compare it with either a prior run file or a bare `CleanupBenchmarkReport` baseline. The report retains every case result, failure, per-version statistic, and per-tier statistic, including long-tail cleanup outcomes. A regression means a case that passed in the baseline now exceeds its reference residual limit (`passed-to-failed`) or is absent from current coverage (`missing-current-case`); a missing regression never fabricates current residual counts. Both gate flags are optional so the evaluator remains useful as a non-failing operator report, but parity/release automation should use them with real measured inputs rather than the synthetic example.

```powershell
wcleaner-catalog-benchmark accept-cleanup-baseline `
  --report cleanup-report.json `
  --baseline catalog-cleanup-baseline.json
```

`accept-cleanup-baseline` has the same managed-baseline semantics as `accept-baseline`: complete-run validation, refusal of regressions without explicit `--allow-regressions`, an advisory sibling lock, and same-directory temporary-file replacement. The stored baseline remains a full run report so case rows, residual counts, and regression evidence are retained for audit. Baseline acceptance is regression-reference management, not a cleanup-quality certification: a run with already failing cases but no new regressions can still be accepted as the comparison reference, so release/CI gates must separately enforce `--fail-on-cleanup-failure` or inspect the report.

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

Use exactly one of `--success` or `--failure` with `record-refresh-result`. A successful result resets the consecutive failure count and records both success and attempt time; failures increment the count. The command validates existing state before updating it, writes deterministic schema-versioned JSON, and rejects backwards timestamps. This is single-record operator tooling for exceptional/manual evidence correction. `run-maintenance-refresh` is the normal automated path and owns scheduler-driven state updates.

`plan-maintenance` validates the unsigned production manifest before deriving maintenance state from its replay-approved capture provenance. `--failure-state` supplies persisted refresh evidence: consecutive failure counts and successful refresh timestamps. Repeated `--refresh-failure` values can override those counts for a one-off review. Every final evidence entry must reference a record ID present in that manifest, successful refresh evidence cannot predate the original capture, and future evidence fails closed. The plan is schema-versioned JSON and records the exact freshness policy used. When `--updated-manifest` is supplied, automatic stale withdrawals are written as revoked IDs for a subsequent operator review/versioning/signing/publishing step. The command deliberately does not update scheduler state, increment `index_version`, alter expiry, or publish output.


```powershell
wcleaner-catalog-benchmark run-maintenance-refresh `
  --manifest production-manifest.json `
  --state catalog-refresh-state.json `
  --output catalog-refresh-report.json `
  --refresh-after-seconds 604800 `
  --withdraw-after-seconds 2592000 `
  --run-interval-seconds 86400 `
  --command-timeout-seconds 7200 `
  <refresh-command> <args> '{record-id}'
```

`run-maintenance-refresh` can be invoked once by an external job scheduler or run recurring cycles itself. The positional refresh command is mandatory and operator-supplied. Because it uses trailing positional arguments, command flags such as `-NoProfile` are passed to the refresh executable rather than parsed as scheduler options. `{record-id}` substitution never invokes a shell; if no placeholder is used, the validated record ID is appended as one final argv element. Failed refreshes are still recorded and written to the report before the scheduler exits nonzero unless `--allow-refresh-failures` is explicit. `--max-records` deterministically caps each cycle in sorted record-ID order and leaves the remainder due. `--max-runs` is valid only with `--run-interval-seconds`; omitting both executes exactly one cycle. The scheduler validates the production manifest and state every cycle, re-evaluates freshness after each persisted result, and skips records already current or already due for withdrawal rather than inventing capture work.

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

## Scheduler validation evidence

Validated on Windows Server 2022 x64 with a synthetic two-record production manifest and a PowerShell operator hook. This validates scheduler behavior only; it does not fabricate licensed-installer capture evidence.

- First one-shot run attempted `alpha-record` then `zulu-record` in sorted order. `alpha-record` exited 0 and was recorded successful; `zulu-record` exited 2 and was recorded as one consecutive failure. The command still completed both records, wrote the report/state, and `remaining_refresh_due` stayed 1. With `--allow-refresh-failures` the scheduler exited 0; without that flag the same failed-refresh outcome exited 1 after writing the report and state.
- Second one-shot run attempted only `zulu-record`; its hook succeeded, failure count reset to 0, and `remaining_refresh_due` became 0.
- Recurring validation with `--run-interval-seconds 1 --max-runs 2` completed two cycles: the first refreshed both due records, the second found zero due records and attempted no commands. The report showed `cycles_completed: 2`, two successful refreshes, and zero remaining due records.
- Timeout validation used a five-second hook with `--command-timeout-seconds 3`; the direct child was killed at about 3.0 seconds, the attempt reported `outcome: timeout`/`timed_out: true`, and the state recorded one consecutive failure for `slow-record`.
- Placeholder validation wrote exact record IDs from `{record-id}` argv substitution, confirming that refresh execution does not require shell concatenation.

## Remaining WC-58 gaps

- No real comparison benchmark report exists yet because licensed reference installers, exact version pins, reproducible VM capture/replay evidence, and reviewed cleanup observations do not exist.
- No CI gate exists yet for a real measured comparison corpus. A deterministic synthetic matcher regression gate now runs in CI, but it only protects matching semantics; it is not measured installer coverage and cannot satisfy the real-corpus acceptance evidence.
- `wcleaner-parity-audit` now provides the unified release/parity evaluation for exact target-variant coverage across matching and cleanup, but the current audit input has no measured licensed coverage and therefore blocks parity. `evaluate-cleanup` still reports and gates only the externally supplied observations it is given; neither command fabricates corpus coverage or exact licensed reference variants.
- No production refresh capture runner exists yet. `run-maintenance-refresh` can schedule and execute operator-supplied refresh hooks unattended, but the hook that reproducibly captures licensed installer versions in clean-room VMs does not exist. Signed withdrawal publication also remains explicit operator-invoked automation rather than part of an end-to-end production release workflow.
- Long-tail coverage cannot be claimed until exact references are acquired lawfully and measured; the current corpus only ensures that long-tail misses are visible when measurement exists.
