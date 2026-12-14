use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use wcleaner_catalog::{
    CatalogCache, TrustedKey, TrustedKeys, load_trusted_key_store, signing_key_from_seed_hex,
    trusted_key_from_hex,
};
use wcleaner_catalog_benchmark::{
    BENCHMARK_RUN_SCHEMA_VERSION, BenchmarkCaseSet, CatalogMaintenancePolicy,
    CatalogMaintenanceState, ComparisonCorpus, MAINTENANCE_STATE_SCHEMA_VERSION,
    MaintenanceWithdrawalPublishConfig, MatchBenchmarkReport, MatchBenchmarkRun,
    apply_maintenance_withdrawals, compare_match_reports, evaluate_maintenance_plan,
    evaluate_matches, load_maintenance_state, lock_benchmark_baseline, lock_maintenance_state,
    maintenance_failure_counts, maintenance_refresh_evidence,
    publish_automatic_maintenance_withdrawals, record_refresh_result, validate_benchmark_cases,
    validate_benchmark_run, validate_comparison_corpus, write_benchmark_baseline_atomic,
    write_maintenance_state_atomic,
};
use wcleaner_catalog_matching::CatalogMatcher;
use wcleaner_catalog_pipeline::CatalogProductionManifest;

#[derive(Parser)]
#[command(about = "Validate catalog comparison corpora and benchmark signed catalog matching")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    ValidateCorpus {
        corpus: PathBuf,
    },
    PlanMaintenance {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        updated_manifest: Option<PathBuf>,
        #[arg(long, default_value_t = 7 * 24 * 60 * 60)]
        refresh_after_seconds: u64,
        #[arg(long, default_value_t = 30 * 24 * 60 * 60)]
        withdraw_after_seconds: u64,
        #[arg(long, default_value_t = 3)]
        max_consecutive_refresh_failures: u32,
        #[arg(long = "refresh-failure")]
        refresh_failures: Vec<String>,
        #[arg(long)]
        failure_state: Option<PathBuf>,
        #[arg(long)]
        now_epoch_seconds: Option<u64>,
    },
    PublishWithdrawals {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        signing_key_file: PathBuf,
        #[arg(long)]
        key_id: String,
        #[arg(long)]
        compress_bundle: bool,
        #[arg(long)]
        plan_output: Option<PathBuf>,
        #[arg(long)]
        updated_manifest_output: Option<PathBuf>,
        #[arg(long, default_value_t = 7 * 24 * 60 * 60)]
        refresh_after_seconds: u64,
        #[arg(long, default_value_t = 30 * 24 * 60 * 60)]
        withdraw_after_seconds: u64,
        #[arg(long, default_value_t = 3)]
        max_consecutive_refresh_failures: u32,
        #[arg(long)]
        failure_state: Option<PathBuf>,
        #[arg(long)]
        now_epoch_seconds: Option<u64>,
        #[arg(long)]
        expires_after_seconds: u64,
    },
    RecordRefreshResult {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        record_id: String,
        #[arg(long)]
        success: bool,
        #[arg(long)]
        failure: bool,
        #[arg(long)]
        now_epoch_seconds: Option<u64>,
    },
    AcceptBaseline {
        #[arg(long)]
        report: PathBuf,
        #[arg(long)]
        baseline: PathBuf,
        #[arg(long)]
        allow_regressions: bool,
    },
    EvaluateMatches {
        #[arg(long)]
        cache_dir: PathBuf,
        #[arg(long)]
        cases: PathBuf,
        #[arg(long = "trusted-key")]
        trusted_keys: Vec<String>,
        #[arg(long)]
        trusted_key_store: Option<PathBuf>,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        baseline: Option<PathBuf>,
        #[arg(long)]
        fail_on_regression: bool,
        #[arg(long)]
        now_epoch_seconds: Option<u64>,
    },
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Command::ValidateCorpus { corpus } => {
            let corpus: ComparisonCorpus = serde_json::from_slice(&std::fs::read(corpus)?)?;
            validate_comparison_corpus(&corpus)?;
            println!("comparison corpus ok: {} targets", corpus.entries.len());
        }
        Command::PlanMaintenance {
            manifest,
            output,
            updated_manifest,
            refresh_after_seconds,
            withdraw_after_seconds,
            max_consecutive_refresh_failures,
            refresh_failures: refresh_failure_args,
            failure_state,
            now_epoch_seconds,
        } => {
            let manifest: CatalogProductionManifest =
                serde_json::from_slice(&std::fs::read(manifest)?)?;
            let mut refresh_evidence = match failure_state {
                Some(path) => {
                    let state: CatalogMaintenanceState =
                        serde_json::from_slice(&std::fs::read(path)?)?;
                    maintenance_refresh_evidence(&state)?
                }
                None => BTreeMap::new(),
            };
            for (record_id, count) in parse_refresh_failures(&refresh_failure_args)? {
                refresh_evidence
                    .entry(record_id)
                    .or_default()
                    .consecutive_refresh_failures = count;
            }
            let now = now_epoch_seconds.unwrap_or_else(current_epoch_seconds);
            let policy = CatalogMaintenancePolicy {
                refresh_after_seconds,
                withdraw_after_seconds,
                max_consecutive_refresh_failures,
            };
            let plan = evaluate_maintenance_plan(&manifest, &policy, now, &refresh_evidence)?;
            if let Some(parent) = output.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&output, serde_json::to_vec_pretty(&plan)?)?;
            if let Some(updated_manifest) = updated_manifest {
                let updated = apply_maintenance_withdrawals(&manifest, &plan.decisions)?;
                if let Some(parent) = updated_manifest.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(updated_manifest, serde_json::to_vec_pretty(&updated)?)?;
            }
            println!(
                "maintenance plan: {} current, {} refresh due, {} withdrawal review, {} withdraw, {} already withdrawn",
                plan.action_counts.current,
                plan.action_counts.refresh_due,
                plan.action_counts.withdrawal_review,
                plan.action_counts.withdraw,
                plan.action_counts.already_withdrawn
            );
        }
        Command::PublishWithdrawals {
            manifest,
            output,
            signing_key_file,
            key_id,
            compress_bundle,
            plan_output,
            updated_manifest_output,
            refresh_after_seconds,
            withdraw_after_seconds,
            max_consecutive_refresh_failures,
            failure_state,
            now_epoch_seconds,
            expires_after_seconds,
        } => {
            let manifest: CatalogProductionManifest =
                serde_json::from_slice(&std::fs::read(manifest)?)?;
            let refresh_evidence = match failure_state {
                Some(path) => {
                    let state: CatalogMaintenanceState =
                        serde_json::from_slice(&std::fs::read(path)?)?;
                    maintenance_refresh_evidence(&state)?
                }
                None => BTreeMap::new(),
            };
            let now = now_epoch_seconds.unwrap_or_else(current_epoch_seconds);
            let policy = CatalogMaintenancePolicy {
                refresh_after_seconds,
                withdraw_after_seconds,
                max_consecutive_refresh_failures,
            };
            let signing_seed = std::fs::read_to_string(signing_key_file)?;
            let signing_key = signing_key_from_seed_hex(signing_seed.trim())?;
            let outcome = publish_automatic_maintenance_withdrawals(
                &manifest,
                &policy,
                now,
                &refresh_evidence,
                MaintenanceWithdrawalPublishConfig {
                    output_root: &output,
                    key_id: &key_id,
                    signing_key: &signing_key,
                    compress_bundle,
                    expires_after_seconds,
                },
            )?;
            if let Some(path) = plan_output {
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(path, serde_json::to_vec_pretty(&outcome.plan)?)?;
            }
            if let (Some(path), Some(updated)) =
                (updated_manifest_output, &outcome.updated_manifest)
            {
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(path, serde_json::to_vec_pretty(updated)?)?;
            }
            let published = outcome.published.as_ref();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "automatic_withdrawals": outcome.plan.action_counts.withdraw,
                    "withdrawal_review": outcome.plan.action_counts.withdrawal_review,
                    "published": published.is_some(),
                    "index_version": published.map(|result| result.index_version),
                    "bundle_sha256": published.map(|result| result.bundle_sha256.as_str()),
                    "index_path": published.map(|result| result.index_path.display().to_string()),
                    "bundle_path": published.map(|result| result.bundle_path.display().to_string()),
                }))?
            );
        }
        Command::RecordRefreshResult {
            state,
            record_id,
            success,
            failure,
            now_epoch_seconds,
        } => {
            if success == failure {
                return Err("exactly one of --success or --failure is required".into());
            }
            let _state_lock = lock_maintenance_state(&state)?;
            let mut maintenance_state =
                load_maintenance_state(&state)?.unwrap_or(CatalogMaintenanceState {
                    schema_version: MAINTENANCE_STATE_SCHEMA_VERSION,
                    records: Vec::new(),
                });
            let now = now_epoch_seconds.unwrap_or_else(current_epoch_seconds);
            record_refresh_result(&mut maintenance_state, &record_id, success, now)?;
            write_maintenance_state_atomic(&state, &maintenance_state)?;
            let failures = maintenance_failure_counts(&maintenance_state)?;
            println!(
                "refresh state: {} consecutive failures for {}",
                failures.get(&record_id).copied().unwrap_or_default(),
                record_id
            );
        }
        Command::AcceptBaseline {
            report,
            baseline,
            allow_regressions,
        } => {
            if report == baseline {
                return Err(
                    "baseline acceptance requires distinct report and baseline paths".into(),
                );
            }
            let run: MatchBenchmarkRun = serde_json::from_slice(&std::fs::read(report)?)?;
            validate_benchmark_run(&run)?;
            if !run.regressions.is_empty() && !allow_regressions {
                return Err(format!(
                    "refusing to accept {} benchmark regressions into the baseline without --allow-regressions",
                    run.regressions.len()
                )
                .into());
            }
            let _baseline_lock = lock_benchmark_baseline(&baseline)?;
            write_benchmark_baseline_atomic(&baseline, &run)?;
            println!(
                "benchmark baseline accepted: {}/{} correct, {} regressions{}",
                run.benchmark.correct_cases,
                run.benchmark.total_cases,
                run.regressions.len(),
                if allow_regressions && !run.regressions.is_empty() {
                    " explicitly accepted"
                } else {
                    ""
                }
            );
        }
        Command::EvaluateMatches {
            cache_dir,
            cases,
            trusted_keys,
            trusted_key_store,
            output,
            baseline,
            fail_on_regression,
            now_epoch_seconds,
        } => {
            let case_set: BenchmarkCaseSet = serde_json::from_slice(&std::fs::read(cases)?)?;
            validate_benchmark_cases(&case_set)?;
            if trusted_keys.is_empty() == trusted_key_store.is_none() {
                return Err(
                    "exactly one of --trusted-key or --trusted-key-store is required".into(),
                );
            }
            let keys = if let Some(path) = trusted_key_store {
                load_trusted_key_store(path)?
            } else {
                let keys = trusted_keys
                    .iter()
                    .map(|value| parse_trusted_key(value))
                    .collect::<Result<Vec<_>, _>>()?;
                TrustedKeys::try_new(keys)?
            };
            let now = now_epoch_seconds.unwrap_or_else(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|duration| duration.as_secs())
                    .unwrap_or_default()
            });
            let cached = CatalogCache::new(cache_dir).load_last_known_good(&keys, now)?;
            let matcher = CatalogMatcher::from_cached(&cached);
            let benchmark = evaluate_matches(&matcher, &case_set.cases);
            let regressions = baseline
                .map(|path| {
                    let baseline = read_baseline_report(&path)?;
                    Ok::<_, Box<dyn std::error::Error>>(compare_match_reports(
                        &baseline, &benchmark,
                    ))
                })
                .transpose()?
                .unwrap_or_default();
            let run = MatchBenchmarkRun {
                schema_version: BENCHMARK_RUN_SCHEMA_VERSION,
                benchmark,
                regressions,
            };
            if let Some(parent) = output.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(output, serde_json::to_vec_pretty(&run)?)?;
            println!(
                "match benchmark: {}/{} correct, {} regressions",
                run.benchmark.correct_cases,
                run.benchmark.total_cases,
                run.regressions.len()
            );
            if fail_on_regression && !run.regressions.is_empty() {
                return Err(format!(
                    "catalog benchmark regression gate failed: {} regressions",
                    run.regressions.len()
                )
                .into());
            }
        }
    }
    Ok(())
}

fn current_epoch_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

fn read_baseline_report(
    path: &std::path::Path,
) -> Result<MatchBenchmarkReport, Box<dyn std::error::Error>> {
    let bytes = std::fs::read(path)?;
    if let Ok(report) = serde_json::from_slice::<MatchBenchmarkReport>(&bytes) {
        return Ok(report);
    }
    let run: MatchBenchmarkRun = serde_json::from_slice(&bytes)?;
    Ok(run.benchmark)
}

fn parse_trusted_key(value: &str) -> Result<TrustedKey, Box<dyn std::error::Error>> {
    let (key_id, verifying_key_hex) = value
        .split_once('=')
        .ok_or("trusted key must use key-id=hex format")?;
    Ok(trusted_key_from_hex(key_id, verifying_key_hex, 0, None)?)
}

fn parse_refresh_failures(
    values: &[String],
) -> Result<BTreeMap<String, u32>, Box<dyn std::error::Error>> {
    let mut failures = BTreeMap::new();
    for value in values {
        let (record_id, count) = value
            .split_once('=')
            .ok_or("refresh failure must use record-id=count format")?;
        if record_id.trim().is_empty() {
            return Err("refresh failure record id must be non-empty".into());
        }
        failures.insert(record_id.into(), count.parse::<u32>()?);
    }
    Ok(failures)
}
