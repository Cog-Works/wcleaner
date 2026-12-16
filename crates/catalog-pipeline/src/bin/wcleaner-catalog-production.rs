use std::path::PathBuf;

use clap::{Parser, Subcommand};
use wcleaner_catalog_pipeline::{
    CatalogTargetMatrix, ProductionRunPlan, execute_production_run, validate_production_run_plan,
    validate_production_run_target,
};

#[derive(Parser)]
#[command(about = "Run a clean-room catalog production capture pipeline")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    ValidatePlan {
        #[arg(long)]
        plan: PathBuf,
        #[arg(long)]
        matrix: PathBuf,
    },
    Run {
        #[arg(long)]
        plan: PathBuf,
        #[arg(long)]
        matrix: PathBuf,
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long)]
        manifest_out: PathBuf,
        #[arg(long)]
        report_out: PathBuf,
        #[arg(long)]
        now_epoch_seconds: Option<u64>,
    },
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Command::ValidatePlan { plan, matrix } => {
            let (plan, matrix) = load_plan_and_matrix(&plan, matrix)?;
            validate_plan(&plan, &matrix)?;
            println!("production run plan ok: {}", plan.record_id);
        }
        Command::Run {
            plan,
            matrix,
            workspace,
            manifest_out,
            report_out,
            now_epoch_seconds,
        } => {
            let (plan, matrix) = load_plan_and_matrix(&plan, matrix)?;
            validate_plan(&plan, &matrix)?;
            let report = execute_production_run(
                &plan,
                &matrix,
                workspace,
                manifest_out,
                report_out,
                now_epoch_seconds,
            )?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
    }
    Ok(())
}

fn load_plan_and_matrix(
    plan_path: &PathBuf,
    matrix_path: PathBuf,
) -> Result<(ProductionRunPlan, CatalogTargetMatrix), Box<dyn std::error::Error>> {
    let plan: ProductionRunPlan = serde_json::from_slice(&std::fs::read(plan_path)?)?;
    let matrix: CatalogTargetMatrix = serde_json::from_slice(&std::fs::read(matrix_path)?)?;
    Ok((plan, matrix))
}

fn validate_plan(
    plan: &ProductionRunPlan,
    matrix: &CatalogTargetMatrix,
) -> Result<(), Box<dyn std::error::Error>> {
    validate_production_run_plan(plan)?;
    validate_production_run_target(plan, matrix)?;
    Ok(())
}
