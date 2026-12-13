use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Parser;
use wcleaner_catalog::{
    CatalogCache, TrustedKey, TrustedKeys, load_trusted_key_store, trusted_key_from_hex,
};
use wcleaner_catalog_transport::{
    CatalogDownloader, DEFAULT_MAX_BUNDLE_BYTES, DEFAULT_MAX_INDEX_BYTES, UreqTransport,
};

#[derive(Parser)]
#[command(about = "Download a signed static catalog into the validated offline cache")]
struct Cli {
    #[arg(long = "base-url", required = true)]
    base_urls: Vec<String>,
    #[arg(long)]
    cache_dir: PathBuf,
    #[arg(long = "trusted-key")]
    trusted_keys: Vec<String>,
    #[arg(long)]
    trusted_key_store: Option<PathBuf>,
    #[arg(long)]
    now_epoch_seconds: Option<u64>,
    #[arg(long, default_value_t = DEFAULT_MAX_INDEX_BYTES)]
    max_index_bytes: u64,
    #[arg(long, default_value_t = DEFAULT_MAX_BUNDLE_BYTES)]
    max_bundle_bytes: u64,
    #[arg(long, default_value_t = 0)]
    max_download_bytes_per_second: u64,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    if cli.trusted_keys.is_empty() == cli.trusted_key_store.is_none() {
        return Err("exactly one of --trusted-key or --trusted-key-store is required".into());
    }
    let keys = if let Some(path) = cli.trusted_key_store {
        load_trusted_key_store(path)?
    } else {
        let keys = cli
            .trusted_keys
            .iter()
            .map(|value| parse_trusted_key(value))
            .collect::<Result<Vec<_>, _>>()?;
        TrustedKeys::try_new(keys)?
    };
    let now = cli.now_epoch_seconds.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or_default()
    });
    let downloader = CatalogDownloader::new(
        UreqTransport::default().with_bandwidth_limit(cli.max_download_bytes_per_second),
    )
    .with_limits(cli.max_index_bytes, cli.max_bundle_bytes);
    let base_urls = cli.base_urls.iter().map(String::as_str).collect::<Vec<_>>();
    let report = downloader.download_and_install_from_mirrors(
        &base_urls,
        &CatalogCache::new(cli.cache_dir),
        &keys,
        now,
    )?;
    println!(
        "catalog index {} installed: {} bundles downloaded, {} reused, {} index bytes, {} bundle bytes",
        report.index_version,
        report.bundles_installed,
        report.bundles_reused,
        report.index_bytes,
        report.bundle_bytes_downloaded
    );
    println!("source mirror: {}", report.source_base_url);
    println!("index path: {}", report.index_path.display());
    Ok(())
}

fn parse_trusted_key(value: &str) -> Result<TrustedKey, Box<dyn std::error::Error>> {
    let (key_id, verifying_key_hex) = value
        .split_once('=')
        .ok_or("trusted key must use key-id=hex format")?;
    Ok(trusted_key_from_hex(key_id, verifying_key_hex, 0, None)?)
}
