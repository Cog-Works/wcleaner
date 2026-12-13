use std::path::PathBuf;

use clap::Parser;
use wcleaner_catalog::{generate_signing_seed, signing_key_from_seed_hex};

#[derive(Parser)]
#[command(about = "Generate an offline catalog signing seed and public verification key")]
struct Cli {
    #[arg(long)]
    key_id: String,
    #[arg(long)]
    seed_out: PathBuf,
    #[arg(long)]
    public_out: PathBuf,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    validate_key_id(&cli.key_id)?;
    if cli.seed_out.exists() || cli.public_out.exists() {
        return Err("seed and public key outputs must not already exist".into());
    }
    let seed = generate_signing_seed()?;
    let seed_hex = hex_encode(&seed);
    let signing_key = signing_key_from_seed_hex(&seed_hex)?;
    let public_hex = hex_encode(&signing_key.verifying_key_bytes());
    write_new(&cli.seed_out, format!("{seed_hex}\n").as_bytes())?;
    write_new(
        &cli.public_out,
        format!("{}={}\n", cli.key_id, public_hex).as_bytes(),
    )?;
    println!("public verification key: {}={}", cli.key_id, public_hex);
    println!("private seed written to {}", cli.seed_out.display());
    println!("store the seed offline; do not commit or transmit it");
    Ok(())
}

fn validate_key_id(key_id: &str) -> Result<(), Box<dyn std::error::Error>> {
    if key_id.len() > 128
        || key_id.trim().is_empty()
        || !key_id.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
        })
    {
        return Err(
            "key id must be 1-128 ASCII alphanumeric, dash, underscore, or dot characters".into(),
        );
    }
    Ok(())
}

fn write_new(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    use std::io::Write as _;
    file.write_all(bytes)
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
