use std::path::PathBuf;

use clap::{Parser, Subcommand};
use wcleaner_parity_audit::{
    ParityClaimStatus, evaluate_files, write_json_report, write_markdown_report,
};

#[derive(Parser)]
#[command(
    name = "wcleaner-parity-audit",
    about = "Evaluate parity evidence and publish a fail-closed release decision"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Evaluate {
        #[arg(long)]
        matrix: PathBuf,
        #[arg(long)]
        input: PathBuf,
        #[arg(long, default_value = ".")]
        repo_root: PathBuf,
        #[arg(long)]
        json_output: Option<PathBuf>,
        #[arg(long)]
        markdown_output: Option<PathBuf>,
        #[arg(long)]
        no_gate: bool,
    },
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Command::Evaluate {
            matrix,
            input,
            repo_root,
            json_output,
            markdown_output,
            no_gate,
        } => {
            if json_output.is_none() && markdown_output.is_none() {
                return Err(
                    "at least one of --json-output or --markdown-output is required".into(),
                );
            }
            let report = evaluate_files(&matrix, &input, &repo_root)?;
            if let Some(path) = json_output {
                write_json_report(&path, &report)?;
            }
            if let Some(path) = markdown_output {
                write_markdown_report(&path, &report)?;
            }
            println!(
                "parity audit {}: release decision {:?}; parity claim {:?}; {} blocker groups",
                report.audit_id,
                report.decision.release_decision,
                report.decision.parity_claim,
                report.decision.blockers.len()
            );
            if !no_gate && report.decision.parity_claim == ParityClaimStatus::Blocked {
                return Err(format!(
                    "parity claim is blocked by {} blocker groups",
                    report.decision.blockers.len()
                )
                .into());
            }
        }
    }
    Ok(())
}
