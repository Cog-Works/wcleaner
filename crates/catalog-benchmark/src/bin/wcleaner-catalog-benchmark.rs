use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use serde::Serialize;
use wcleaner_catalog::{
    CatalogCache, TrustedKey, TrustedKeys, load_trusted_key_store, signing_key_from_seed_hex,
    trusted_key_from_hex,
};
use wcleaner_catalog_benchmark::{
    BENCHMARK_RUN_SCHEMA_VERSION, BenchmarkCaseSet, CLEANUP_BENCHMARK_RUN_SCHEMA_VERSION,
    CatalogMaintenancePolicy, CatalogMaintenanceState, CleanupBenchmarkReport, CleanupBenchmarkRun,
    CleanupObservationSet, ComparisonCorpus, MAINTENANCE_STATE_SCHEMA_VERSION, MaintenanceAction,
    MaintenanceWithdrawalPublishConfig, MatchBenchmarkReport, MatchBenchmarkRun,
    apply_maintenance_withdrawals, compare_cleanup_reports, compare_match_reports,
    evaluate_cleanup, evaluate_maintenance_plan, evaluate_matches, load_maintenance_state,
    lock_benchmark_baseline, lock_maintenance_state, maintenance_failure_counts,
    maintenance_refresh_evidence, publish_automatic_maintenance_withdrawals, record_refresh_result,
    validate_benchmark_cases, validate_benchmark_run, validate_cleanup_benchmark_report,
    validate_cleanup_benchmark_run, validate_cleanup_observation_set, validate_comparison_corpus,
    write_benchmark_baseline_atomic, write_cleanup_benchmark_baseline_atomic,
    write_maintenance_state_atomic,
};
use wcleaner_catalog_matching::CatalogMatcher;
use wcleaner_catalog_pipeline::CatalogProductionManifest;

#[derive(Parser)]
#[command(
    about = "Validate catalog comparison corpora, match and cleanup benchmarks, and catalog maintenance"
)]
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
    RunMaintenanceRefresh {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value_t = 7 * 24 * 60 * 60)]
        refresh_after_seconds: u64,
        #[arg(long, default_value_t = 30 * 24 * 60 * 60)]
        withdraw_after_seconds: u64,
        #[arg(long, default_value_t = 3)]
        max_consecutive_refresh_failures: u32,
        #[arg(long)]
        max_records: Option<usize>,
        #[arg(long)]
        max_runs: Option<u64>,
        #[arg(long)]
        run_interval_seconds: Option<u64>,
        #[arg(long, default_value_t = 60 * 60)]
        command_timeout_seconds: u64,
        #[arg(long)]
        allow_refresh_failures: bool,
        #[arg(long)]
        now_epoch_seconds: Option<u64>,
        #[arg(
            value_name = "REFRESH_COMMAND",
            required = true,
            num_args = 1..,
            trailing_var_arg = true,
            allow_hyphen_values = true
        )]
        refresh_command: Vec<String>,
    },
    AcceptBaseline {
        #[arg(long)]
        report: PathBuf,
        #[arg(long)]
        baseline: PathBuf,
        #[arg(long)]
        allow_regressions: bool,
    },
    AcceptCleanupBaseline {
        #[arg(long)]
        report: PathBuf,
        #[arg(long)]
        baseline: PathBuf,
        #[arg(long)]
        allow_regressions: bool,
    },
    EvaluateCleanup {
        #[arg(long)]
        observations: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        baseline: Option<PathBuf>,
        #[arg(long)]
        fail_on_regression: bool,
        #[arg(long)]
        fail_on_cleanup_failure: bool,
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
        Command::RunMaintenanceRefresh {
            manifest,
            state,
            output,
            refresh_after_seconds,
            withdraw_after_seconds,
            max_consecutive_refresh_failures,
            max_records,
            max_runs,
            run_interval_seconds,
            command_timeout_seconds,
            allow_refresh_failures,
            now_epoch_seconds,
            refresh_command,
        } => {
            let report = run_maintenance_refresh(MaintenanceRefreshSchedule {
                manifest: &manifest,
                state: &state,
                output: &output,
                policy: CatalogMaintenancePolicy {
                    refresh_after_seconds,
                    withdraw_after_seconds,
                    max_consecutive_refresh_failures,
                },
                max_records,
                max_runs,
                run_interval_seconds,
                command_timeout_seconds,
                fixed_now_epoch_seconds: now_epoch_seconds,
                refresh_command: &refresh_command,
            })?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if report.failed_refreshes > 0 && !allow_refresh_failures {
                return Err(format!(
                    "catalog maintenance refresh scheduler observed {} failed refresh(es)",
                    report.failed_refreshes
                )
                .into());
            }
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
        Command::AcceptCleanupBaseline {
            report,
            baseline,
            allow_regressions,
        } => {
            if report == baseline {
                return Err(
                    "cleanup baseline acceptance requires distinct report and baseline paths"
                        .into(),
                );
            }
            let run: CleanupBenchmarkRun = serde_json::from_slice(&std::fs::read(report)?)?;
            validate_cleanup_benchmark_run(&run)?;
            if !run.regressions.is_empty() && !allow_regressions {
                return Err(format!(
                    "refusing to accept {} cleanup benchmark regressions into the baseline without --allow-regressions",
                    run.regressions.len()
                )
                .into());
            }
            let _baseline_lock = lock_benchmark_baseline(&baseline)?;
            write_cleanup_benchmark_baseline_atomic(&baseline, &run)?;
            println!(
                "cleanup benchmark baseline accepted: {}/{} passed, {} regressions{}",
                run.benchmark.passed_cases,
                run.benchmark.total_cases,
                run.regressions.len(),
                if allow_regressions && !run.regressions.is_empty() {
                    " explicitly accepted"
                } else {
                    ""
                }
            );
        }
        Command::EvaluateCleanup {
            observations,
            output,
            baseline,
            fail_on_regression,
            fail_on_cleanup_failure,
        } => {
            let observation_set: CleanupObservationSet =
                serde_json::from_slice(&std::fs::read(observations)?)?;
            validate_cleanup_observation_set(&observation_set)?;
            let benchmark = evaluate_cleanup(&observation_set.observations);
            let regressions = baseline
                .map(|path| {
                    let baseline = read_cleanup_baseline_report(&path)?;
                    validate_cleanup_benchmark_report(&baseline)?;
                    Ok::<_, Box<dyn std::error::Error>>(compare_cleanup_reports(
                        &baseline, &benchmark,
                    ))
                })
                .transpose()?
                .unwrap_or_default();
            let run = CleanupBenchmarkRun {
                schema_version: CLEANUP_BENCHMARK_RUN_SCHEMA_VERSION,
                benchmark,
                regressions,
            };
            if let Some(parent) = output.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(output, serde_json::to_vec_pretty(&run)?)?;
            println!(
                "cleanup benchmark: {}/{} passed, {} regressions",
                run.benchmark.passed_cases,
                run.benchmark.total_cases,
                run.regressions.len()
            );
            if fail_on_cleanup_failure && !run.benchmark.failures.is_empty() {
                return Err(format!(
                    "catalog cleanup benchmark gate failed: {} case(s) exceeded reference residual limits",
                    run.benchmark.failures.len()
                )
                .into());
            }
            if fail_on_regression && !run.regressions.is_empty() {
                return Err(format!(
                    "catalog cleanup benchmark regression gate failed: {} regressions",
                    run.regressions.len()
                )
                .into());
            }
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
            let matcher = CatalogMatcher::from_owned_cached(cached);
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

fn read_cleanup_baseline_report(
    path: &std::path::Path,
) -> Result<CleanupBenchmarkReport, Box<dyn std::error::Error>> {
    let bytes = std::fs::read(path)?;
    if let Ok(report) = serde_json::from_slice::<CleanupBenchmarkReport>(&bytes) {
        return Ok(report);
    }
    let run: CleanupBenchmarkRun = serde_json::from_slice(&bytes)?;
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

const MAINTENANCE_REFRESH_REPORT_SCHEMA_VERSION: u32 = 1;
const RECORD_ID_PLACEHOLDER: &str = "{record-id}";
const MAX_RECENT_REFRESH_ATTEMPTS: usize = 100;

struct MaintenanceRefreshSchedule<'a> {
    manifest: &'a std::path::Path,
    state: &'a std::path::Path,
    output: &'a std::path::Path,
    policy: CatalogMaintenancePolicy,
    max_records: Option<usize>,
    max_runs: Option<u64>,
    run_interval_seconds: Option<u64>,
    command_timeout_seconds: u64,
    fixed_now_epoch_seconds: Option<u64>,
    refresh_command: &'a [String],
}

#[derive(Clone, Serialize)]
struct MaintenanceRefreshAttemptReport {
    record_id: String,
    outcome: &'static str,
    exit_code: Option<i32>,
    timed_out: bool,
    duration_milliseconds: u128,
}

#[derive(Clone, Serialize)]
struct MaintenanceRefreshCycleReport {
    cycle: u64,
    generated_epoch_seconds: u64,
    due_records: usize,
    attempted_records: usize,
    deferred_due_records: usize,
}

#[derive(Serialize)]
struct MaintenanceRefreshSchedulerReport {
    schema_version: u32,
    generated_epoch_seconds: u64,
    cycles_completed: u64,
    attempted_refreshes: usize,
    successful_refreshes: usize,
    failed_refreshes: usize,
    timed_out_refreshes: usize,
    remaining_refresh_due: usize,
    maintenance_failure_counts: BTreeMap<String, u32>,
    last_cycle: Option<MaintenanceRefreshCycleReport>,
    recent_attempts: Vec<MaintenanceRefreshAttemptReport>,
}

fn run_maintenance_refresh(
    schedule: MaintenanceRefreshSchedule<'_>,
) -> Result<MaintenanceRefreshSchedulerReport, Box<dyn std::error::Error>> {
    if schedule.refresh_command.is_empty()
        || schedule
            .refresh_command
            .first()
            .is_some_and(|program| program.trim().is_empty())
    {
        return Err("refresh command executable must be non-empty".into());
    }
    if schedule.command_timeout_seconds == 0 {
        return Err("refresh command timeout must be positive".into());
    }
    if schedule.max_records == Some(0) {
        return Err("maximum refresh records per run must be positive when specified".into());
    }
    if schedule.max_runs == Some(0) {
        return Err("maximum scheduler runs must be positive when specified".into());
    }
    if schedule.run_interval_seconds == Some(0) {
        return Err("scheduler run interval must be positive when specified".into());
    }
    if schedule.run_interval_seconds.is_none() && schedule.max_runs.is_some() {
        return Err("maximum scheduler runs require --run-interval-seconds".into());
    }

    let _state_lock = lock_maintenance_state(schedule.state)?;
    let mut maintenance_state =
        load_maintenance_state(schedule.state)?.unwrap_or(CatalogMaintenanceState {
            schema_version: MAINTENANCE_STATE_SCHEMA_VERSION,
            records: Vec::new(),
        });
    let mut cycles_completed = 0u64;
    let mut attempted_refreshes = 0usize;
    let mut successful_refreshes = 0usize;
    let mut failed_refreshes = 0usize;
    let mut timed_out_refreshes = 0usize;
    let mut recent_attempts: std::collections::VecDeque<MaintenanceRefreshAttemptReport> =
        std::collections::VecDeque::new();

    loop {
        cycles_completed = cycles_completed.saturating_add(1);
        let now = schedule
            .fixed_now_epoch_seconds
            .unwrap_or_else(current_epoch_seconds);
        let manifest: CatalogProductionManifest =
            serde_json::from_slice(&std::fs::read(schedule.manifest)?)?;
        let refresh_evidence = maintenance_refresh_evidence(&maintenance_state)?;
        let plan = evaluate_maintenance_plan(&manifest, &schedule.policy, now, &refresh_evidence)?;
        let mut due_records = plan
            .decisions
            .iter()
            .filter(|decision| decision.action == MaintenanceAction::RefreshDue)
            .map(|decision| decision.record_id.clone())
            .collect::<Vec<_>>();
        due_records.sort();
        let total_due = due_records.len();
        if let Some(max_records) = schedule.max_records {
            due_records.truncate(max_records);
        }
        let cycle = MaintenanceRefreshCycleReport {
            cycle: cycles_completed,
            generated_epoch_seconds: now,
            due_records: total_due,
            attempted_records: due_records.len(),
            deferred_due_records: total_due.saturating_sub(due_records.len()),
        };

        for record_id in due_records {
            let attempt = execute_refresh_command(
                schedule.refresh_command,
                &record_id,
                schedule.command_timeout_seconds,
            )?;
            attempted_refreshes = attempted_refreshes.saturating_add(1);
            if attempt.outcome == "success" {
                successful_refreshes = successful_refreshes.saturating_add(1);
            } else {
                failed_refreshes = failed_refreshes.saturating_add(1);
            }
            if attempt.timed_out {
                timed_out_refreshes = timed_out_refreshes.saturating_add(1);
            }
            let attempt_epoch_seconds = schedule
                .fixed_now_epoch_seconds
                .unwrap_or_else(current_epoch_seconds);
            record_refresh_result(
                &mut maintenance_state,
                &record_id,
                attempt.outcome == "success",
                attempt_epoch_seconds,
            )?;
            write_maintenance_state_atomic(schedule.state, &maintenance_state)?;
            if recent_attempts.len() == MAX_RECENT_REFRESH_ATTEMPTS {
                recent_attempts.pop_front();
            }
            recent_attempts.push_back(attempt);
        }

        let final_evidence = maintenance_refresh_evidence(&maintenance_state)?;
        let final_plan = evaluate_maintenance_plan(
            &manifest,
            &schedule.policy,
            schedule
                .fixed_now_epoch_seconds
                .unwrap_or_else(current_epoch_seconds),
            &final_evidence,
        )?;
        let report = MaintenanceRefreshSchedulerReport {
            schema_version: MAINTENANCE_REFRESH_REPORT_SCHEMA_VERSION,
            generated_epoch_seconds: schedule
                .fixed_now_epoch_seconds
                .unwrap_or_else(current_epoch_seconds),
            cycles_completed,
            attempted_refreshes,
            successful_refreshes,
            failed_refreshes,
            timed_out_refreshes,
            remaining_refresh_due: final_plan.action_counts.refresh_due,
            maintenance_failure_counts: maintenance_failure_counts(&maintenance_state)?,
            last_cycle: Some(cycle),
            recent_attempts: recent_attempts.iter().cloned().collect(),
        };
        write_refresh_scheduler_report(schedule.output, &report)?;

        let Some(interval_seconds) = schedule.run_interval_seconds else {
            return Ok(report);
        };
        if schedule
            .max_runs
            .is_some_and(|max_runs| cycles_completed >= max_runs)
        {
            return Ok(report);
        }
        std::thread::sleep(Duration::from_secs(interval_seconds));
    }
}

fn refresh_command_arguments(
    refresh_command: &[String],
    record_id: &str,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    if refresh_command.len() < 2 {
        return Ok(vec![record_id.to_string()]);
    }
    let mut substituted_record_id = false;
    let mut arguments = Vec::new();
    for argument in &refresh_command[1..] {
        if argument.contains(RECORD_ID_PLACEHOLDER) {
            substituted_record_id = true;
            arguments.push(argument.replace(RECORD_ID_PLACEHOLDER, record_id));
        } else {
            arguments.push(argument.clone());
        }
    }
    if !substituted_record_id {
        arguments.push(record_id.to_string());
    }
    Ok(arguments)
}

fn execute_refresh_command(
    refresh_command: &[String],
    record_id: &str,
    timeout_seconds: u64,
) -> Result<MaintenanceRefreshAttemptReport, Box<dyn std::error::Error>> {
    let program = refresh_command
        .first()
        .ok_or("refresh command executable is required")?;
    let arguments = refresh_command_arguments(refresh_command, record_id)?;
    let started = Instant::now();
    let mut child = std::process::Command::new(program)
        .args(arguments)
        .stdin(std::process::Stdio::null())
        .spawn()?;
    let timeout = Duration::from_secs(timeout_seconds);
    let (status, timed_out) = loop {
        if let Some(status) = child.try_wait()? {
            break (status, false);
        }
        if started.elapsed() >= timeout {
            let _ = child.kill();
            let status = child.wait()?;
            break (status, true);
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    let outcome = if !timed_out && status.success() {
        "success"
    } else if timed_out {
        "timeout"
    } else {
        "failure"
    };
    Ok(MaintenanceRefreshAttemptReport {
        record_id: record_id.to_string(),
        outcome,
        exit_code: status.code(),
        timed_out,
        duration_milliseconds: started.elapsed().as_millis(),
    })
}

fn write_refresh_scheduler_report(
    path: &std::path::Path,
    report: &MaintenanceRefreshSchedulerReport,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, serde_json::to_vec_pretty(report)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refresh_command_arguments_substitute_record_id_without_shell() {
        let command = vec![
            "refresh-tool".to_string(),
            "--record={record-id}".to_string(),
            "--fixed".to_string(),
        ];
        assert_eq!(
            refresh_command_arguments(&command, "alpha-record").unwrap(),
            vec!["--record=alpha-record", "--fixed"]
        );
    }

    #[test]
    fn refresh_command_arguments_append_record_id_when_no_placeholder() {
        let command = vec!["refresh-tool".to_string(), "--fixed".to_string()];
        assert_eq!(
            refresh_command_arguments(&command, "alpha-record").unwrap(),
            vec!["--fixed", "alpha-record"]
        );
    }
}
