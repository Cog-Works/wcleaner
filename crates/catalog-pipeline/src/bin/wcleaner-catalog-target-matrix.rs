use std::path::PathBuf;

use clap::Parser;
use wcleaner_catalog_pipeline::{CatalogTargetMatrix, validate_target_matrix};

#[derive(Parser)]
#[command(about = "Validate the WCleaner catalog target matrix")]
struct Args {
    #[arg(long)]
    matrix: PathBuf,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let matrix: CatalogTargetMatrix = serde_json::from_slice(&std::fs::read(&args.matrix)?)?;
    validate_target_matrix(&matrix)?;
    println!("target matrix ok: {} targets", matrix.targets.len());
    Ok(())
}
