use std::path::PathBuf;

use clap::Parser;
use wcleaner_catalog::signing_key_from_seed_hex;
use wcleaner_catalog_pipeline::{CatalogProductionManifest, publish_static_catalog};

#[derive(Parser)]
#[command(about = "Validate and publish a signed static WCleaner catalog")]
struct Args {
    #[arg(long)]
    manifest: PathBuf,
    #[arg(long)]
    output: PathBuf,
    #[arg(long)]
    signing_key_file: PathBuf,
    #[arg(long)]
    key_id: String,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let manifest: CatalogProductionManifest =
        serde_json::from_slice(&std::fs::read(&args.manifest)?)?;
    let signing_seed = std::fs::read_to_string(&args.signing_key_file)?;
    let signing_key = signing_key_from_seed_hex(signing_seed.trim())?;
    let published = publish_static_catalog(&manifest, &args.output, args.key_id, &signing_key)?;
    println!("{}", serde_json::to_string_pretty(&published)?);
    Ok(())
}
