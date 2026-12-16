use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use serde::de::DeserializeOwned;
use wcleaner_qualification::{
    AcceptanceGates, QualificationEvidenceSet, QualificationMatrix, evaluate_qualification,
    render_markdown_report, validate_evidence_sets,
};

#[derive(Parser)]
#[command(
    about = "Validate and publish WC-77 cross-version safety, recovery, and performance qualification evidence"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Validate {
        #[arg(long)]
        matrix: PathBuf,
        #[arg(long)]
        evidence: Vec<PathBuf>,
    },
    Evaluate {
        #[arg(long)]
        matrix: PathBuf,
        #[arg(long)]
        evidence: Vec<PathBuf>,
        #[arg(long)]
        output_json: PathBuf,
        #[arg(long)]
        output_markdown: Option<PathBuf>,
        #[arg(long)]
        now_epoch_seconds: Option<u64>,
        #[arg(long)]
        release_revision: Option<String>,
        #[arg(long)]
        no_gate: bool,
    },
}

fn read_json<T: DeserializeOwned>(path: &Path, description: &str) -> Result<T> {
    let bytes = std::fs::read(path)
        .with_context(|| format!("read {description} from {}", path.display()))?;
    serde_json::from_slice(&bytes)
        .with_context(|| format!("parse {description} JSON from {}", path.display()))
}

fn write_output(path: &Path, content: &[u8], description: &str) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create {} parent {}", description, parent.display()))?;
    }
    std::fs::write(path, content)
        .with_context(|| format!("write {description} to {}", path.display()))
}

fn load_matrix(path: &Path) -> Result<QualificationMatrix> {
    read_json(path, "qualification matrix")
}

fn load_evidence(paths: &[PathBuf]) -> Result<Vec<QualificationEvidenceSet>> {
    paths
        .iter()
        .map(|path| read_json(path, "qualification evidence set"))
        .collect()
}

fn current_epoch_seconds() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs())
}

fn failed_gates(gates: AcceptanceGates) -> Vec<&'static str> {
    let mut failed = Vec::new();
    if !gates.all_required_cells_explicit {
        failed.push("all-required-cells-explicit");
    }
    if !gates.all_required_cells_passed {
        failed.push("all-required-cells-passed");
    }
    if !gates.single_release_revision {
        failed.push("single-release-revision");
    }
    if !gates.zero_protected_fixture_loss {
        failed.push("zero-protected-fixture-loss");
    }
    if !gates.complete_expected_rollback {
        failed.push("complete-expected-rollback");
    }
    if !gates.explicit_legacy_results {
        failed.push("explicit-legacy-results");
    }
    if !gates.per_platform_metrics_published {
        failed.push("per-platform-metrics-published");
    }
    if !gates.recovery_evidence_complete {
        failed.push("recovery-evidence-complete");
    }
    if !gates.no_cancellation_false_success {
        failed.push("no-cancellation-false-success");
    }
    if !gates.no_negative_control_failures {
        failed.push("no-negative-control-failures");
    }
    failed
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Validate { matrix, evidence } => {
            let matrix = load_matrix(&matrix)?;
            let evidence = load_evidence(&evidence)?;
            validate_evidence_sets(&matrix, &evidence)?;
            let records = evidence.iter().map(|set| set.records.len()).sum::<usize>();
            println!(
                "qualification inputs ok: {} platforms, {} suites, {} scenario dimensions, {} evidence record(s)",
                matrix.platforms.len(),
                matrix.suites.len(),
                matrix.scenario_dimensions.len(),
                records
            );
        }
        Command::Evaluate {
            matrix,
            evidence,
            output_json,
            output_markdown,
            now_epoch_seconds,
            release_revision,
            no_gate,
        } => {
            let matrix = load_matrix(&matrix)?;
            let evidence = load_evidence(&evidence)?;
            let generated = match now_epoch_seconds {
                Some(value) => value,
                None => current_epoch_seconds()?,
            };
            if release_revision
                .as_deref()
                .is_some_and(|value| value.trim().is_empty())
            {
                bail!("--release-revision cannot be empty");
            }
            let report =
                evaluate_qualification(&matrix, &evidence, generated, release_revision.as_deref())?;
            let mut json = serde_json::to_vec_pretty(&report).context("serialize JSON report")?;
            json.push(b'\n');
            write_output(&output_json, &json, "qualification JSON report")?;
            if let Some(path) = output_markdown {
                write_output(
                    &path,
                    render_markdown_report(&report).as_bytes(),
                    "qualification Markdown report",
                )?;
            }
            println!(
                "qualification report: {}/{} cells pass, {}/{} required cells explicit, {} protected loss(es), rollback {}/{}",
                report.summary.pass_cells,
                report.summary.total_cells,
                report.summary.explicit_required_cells,
                report.summary.required_cells,
                report.summary.protected_fixture_losses,
                report.summary.completed_rollbacks,
                report.summary.expected_rollbacks
            );
            if !report.gates.acceptance_ready && !no_gate {
                let failed = failed_gates(report.gates).join(", ");
                bail!("qualification acceptance gate failed after writing the report: {failed}");
            }
        }
    }
    Ok(())
}
