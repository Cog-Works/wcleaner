use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use clap::Parser;
use wcleaner_catalog::{
    CATALOG_SCHEMA_VERSION, CatalogBundle, CatalogCache, CatalogIndexPayload, CatalogRecord,
    TRUSTED_KEY_STORE_SCHEMA_VERSION, TrustedKeyPin, TrustedKeyStore, TrustedKeys,
    generate_signing_seed, sign_index_payload, signing_key_from_seed_hex, trusted_key_from_hex,
};
use wcleaner_core::Confidence;
use wcleaner_tracing::{
    NormalizedOperation, NormalizedTarget, NormalizedTrace, NormalizedTraceRecord,
    ReplayDisposition, ReplaySummary, ScopedPath, TRACE_SCHEMA_VERSION, TraceArchitecture,
    TraceBeforeState, TraceOs, TracePathScope,
};

const KEY_ID: &str = "catalog-benchmark-ci";
const GENERATED_EPOCH_SECONDS: u64 = 100;
const EXPIRES_EPOCH_SECONDS: u64 = 4_000_000_000;

#[derive(Parser)]
#[command(about = "Create a synthetic signed catalog cache for benchmark regression gates")]
struct Args {
    #[arg(long)]
    cache_dir: PathBuf,
    #[arg(long)]
    trust_store: PathBuf,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    if args.cache_dir.exists() && std::fs::read_dir(&args.cache_dir)?.next().is_some() {
        return Err("benchmark fixture cache directory must be empty".into());
    }
    if args.trust_store.exists() {
        return Err("benchmark fixture trust store must not already exist".into());
    }

    let records = vec![
        catalog_record(
            "contoso-widget-1-0-0-en-us-x64",
            "contoso-widget",
            "Contoso Widget",
            "1.0",
            "trace-contoso-widget-1-0",
        ),
        catalog_record(
            "contoso-widget-2-0-0-en-us-x64",
            "contoso-widget",
            "Contoso Widget",
            "2.0",
            "trace-contoso-widget-2-0",
        ),
        catalog_record(
            "legacy-widget-1-0-0-en-us-x64",
            "legacy-widget",
            "Legacy Widget",
            "1.0",
            "trace-legacy-widget-1-0",
        ),
    ];
    let bundle = CatalogBundle {
        schema_version: CATALOG_SCHEMA_VERSION,
        bundle_id: "catalog-benchmark-ci-v1".into(),
        created_epoch_seconds: GENERATED_EPOCH_SECONDS,
        records,
    };

    let cache = CatalogCache::new(&args.cache_dir);
    let descriptor = cache.install_bundle(&bundle)?;
    let seed = generate_signing_seed()?;
    let seed_hex = hex_encode(&seed);
    let signing_key = signing_key_from_seed_hex(&seed_hex)?;
    let verifying_key_hex = hex_encode(&signing_key.verifying_key_bytes());
    let trusted_key = trusted_key_from_hex(KEY_ID, &verifying_key_hex, 0, None)?;
    let keys = TrustedKeys::try_new(vec![trusted_key])?;
    let index = sign_index_payload(
        CatalogIndexPayload {
            schema_version: CATALOG_SCHEMA_VERSION,
            index_version: 1,
            generated_epoch_seconds: GENERATED_EPOCH_SECONDS,
            expires_epoch_seconds: EXPIRES_EPOCH_SECONDS,
            minimum_reader_schema_version: CATALOG_SCHEMA_VERSION,
            bundles: vec![descriptor],
            revoked_record_ids: BTreeSet::from(["legacy-widget-1-0-0-en-us-x64".to_string()]),
        },
        KEY_ID,
        &signing_key,
    )?;
    cache.install_signed_index(&index, &keys, GENERATED_EPOCH_SECONDS + 1)?;

    let store = TrustedKeyStore {
        schema_version: TRUSTED_KEY_STORE_SCHEMA_VERSION,
        keys: vec![TrustedKeyPin {
            key_id: KEY_ID.into(),
            verifying_key_hex,
            valid_from_epoch_seconds: 0,
            valid_until_epoch_seconds: None,
        }],
    };
    if let Some(parent) = args.trust_store.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&args.trust_store, serde_json::to_vec_pretty(&store)?)?;
    println!(
        "benchmark fixture catalog installed: {} records, 1 revoked, trust store {}",
        bundle.records.len(),
        args.trust_store.display()
    );
    Ok(())
}

fn catalog_record(
    record_id: &str,
    product_id: &str,
    display_name: &str,
    version: &str,
    trace_id: &str,
) -> CatalogRecord {
    CatalogRecord {
        record_id: record_id.into(),
        product_id: product_id.into(),
        display_name: display_name.into(),
        version: version.into(),
        locale: "en-US".into(),
        architecture: TraceArchitecture::X64,
        normalized_trace: normalized_trace(trace_id),
        provenance: None,
    }
}

fn normalized_trace(trace_id: &str) -> NormalizedTrace {
    NormalizedTrace {
        schema_version: TRACE_SCHEMA_VERSION,
        trace_id: trace_id.into(),
        architecture: TraceArchitecture::X64,
        os: TraceOs {
            product: "Windows Server 2022".into(),
            version: "10.0".into(),
            build: 20348,
        },
        records: vec![NormalizedTraceRecord {
            sequence: 1,
            operation: NormalizedOperation::Create,
            target: NormalizedTarget::File {
                path: ScopedPath {
                    scope: TracePathScope::ProgramFiles,
                    placeholder: "<PROGRAMFILES>".into(),
                    relative_path: "BenchmarkFixture/app.exe".into(),
                },
                is_dir: false,
            },
            before_state: Some(TraceBeforeState::Absent),
            ownership_confidence: Confidence::High,
            shared_resource: false,
            metadata: BTreeMap::new(),
            disposition: ReplayDisposition::Automatic,
            review_reasons: Vec::new(),
        }],
        replay: ReplaySummary {
            automatic: 1,
            requires_review: 0,
            blocked: 0,
            can_auto_apply: true,
        },
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
