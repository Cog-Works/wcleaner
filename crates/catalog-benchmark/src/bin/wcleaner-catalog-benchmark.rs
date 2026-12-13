use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use wcleaner_catalog::{CatalogCache, TrustedKey, TrustedKeys, trusted_key_from_hex};
use wcleaner_catalog_benchmark::{
    BENCHMARK_RUN_SCHEMA_VERSION, BenchmarkCaseSet, ComparisonCorpus, MatchBenchmarkReport,
    MatchBenchmarkRun, compare_match_reports, evaluate_matches, validate_benchmark_cases,
    validate_comparison_corpus,
};
use wcleaner_catalog_matching::CatalogMatcher;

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
    EvaluateMatches {
        #[arg(long)]
        cache_dir: PathBuf,
        #[arg(long)]
        cases: PathBuf,
        #[arg(long = "trusted-key", required = true)]
        trusted_keys: Vec<String>,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        baseline: Option<PathBuf>,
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
        Command::EvaluateMatches {
            cache_dir,
            cases,
            trusted_keys,
            output,
            baseline,
            now_epoch_seconds,
        } => {
            let case_set: BenchmarkCaseSet = serde_json::from_slice(&std::fs::read(cases)?)?;
            validate_benchmark_cases(&case_set)?;
            let keys = trusted_keys
                .iter()
                .map(|value| parse_trusted_key(value))
                .collect::<Result<Vec<_>, _>>()?;
            let keys = TrustedKeys::new(keys);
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
        }
    }
    Ok(())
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
