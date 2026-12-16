use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use sha2::Digest as _;
use wcleaner_core::{Confidence, RegistryView};
use wcleaner_trace_library::{
    TRACE_LOG_SCHEMA_VERSION, TraceIconFormat, TraceLibrary, TraceLog, TraceLogIcon,
    decode_trace_log, decode_zip_trace_log,
};
use wcleaner_tracing::{
    NormalizedOperation, NormalizedTarget, NormalizedTrace, NormalizedTraceRecord,
    ReplayDisposition, ReplaySummary, ScopedPath, TRACE_SCHEMA_VERSION, TraceArchitecture,
    TraceBeforeState, TraceOs, TracePathScope,
};

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    CreateFixture {
        #[arg(long)]
        library: PathBuf,
        #[arg(long)]
        log_id: String,
        #[arg(long)]
        display_name: String,
    },
    Export {
        #[arg(long)]
        library: PathBuf,
        #[arg(long)]
        log_id: String,
        #[arg(long)]
        output: PathBuf,
    },
    Import {
        #[arg(long)]
        library: PathBuf,
        #[arg(long)]
        archive: PathBuf,
    },
    ExportZip {
        #[arg(long)]
        library: PathBuf,
        #[arg(long)]
        log_id: String,
        #[arg(long)]
        output: PathBuf,
    },
    ImportZip {
        #[arg(long)]
        library: PathBuf,
        #[arg(long)]
        archive: PathBuf,
    },
    InspectZip {
        #[arg(long)]
        archive: PathBuf,
    },
    Inspect {
        #[arg(long)]
        archive: PathBuf,
    },
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Command::CreateFixture {
            library,
            log_id,
            display_name,
        } => {
            let summary =
                TraceLibrary::new(library).install_log(&fixture_log(&log_id, &display_name))?;
            println!(
                "installed fixture log {} with {} records",
                summary.log_id, summary.record_count
            );
        }
        Command::Export {
            library,
            log_id,
            output,
        } => {
            let bytes = TraceLibrary::new(library).export_archive(&log_id)?;
            std::fs::write(&output, bytes)?;
            println!("exported {log_id} to {}", output.display());
        }
        Command::Import { library, archive } => {
            let bytes = read_archive_bounded(&archive)?;
            let summary = TraceLibrary::new(library).import_archive(&bytes)?;
            println!(
                "imported {} with {} records",
                summary.log_id, summary.record_count
            );
        }
        Command::ExportZip {
            library,
            log_id,
            output,
        } => {
            let bytes = TraceLibrary::new(library).export_zip_archive(&log_id)?;
            std::fs::write(&output, bytes)?;
            println!("exported zip archive {log_id} to {}", output.display());
        }
        Command::ImportZip { library, archive } => {
            let bytes = read_archive_bounded(&archive)?;
            let summary = TraceLibrary::new(library).import_zip_archive(&bytes)?;
            println!(
                "imported zip archive {} with {} records",
                summary.log_id, summary.record_count
            );
        }
        Command::InspectZip { archive } => {
            let bytes = read_archive_bounded(&archive)?;
            let log = decode_zip_trace_log(&bytes)?;
            println!(
                "log={} records={} icon={} sha256={}",
                log.log_id,
                log.normalized_trace.records.len(),
                log.icon.is_some(),
                hex_encode(&sha2::Sha256::digest(&bytes))
            );
        }
        Command::Inspect { archive } => {
            let bytes = read_archive_bounded(&archive)?;
            let log = decode_trace_log(&bytes)?;
            println!(
                "log={} records={} sha256={}",
                log.log_id,
                log.normalized_trace.records.len(),
                hex_encode(&sha2::Sha256::digest(&bytes))
            );
        }
    }
    Ok(())
}

fn read_archive_bounded(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
    let file = std::fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(wcleaner_trace_library::MAX_TRACE_ARCHIVE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn fixture_log(log_id: &str, display_name: &str) -> TraceLog {
    TraceLog {
        schema_version: TRACE_LOG_SCHEMA_VERSION,
        log_id: log_id.into(),
        display_name: display_name.into(),
        product_id: Some("fixture-exchange".into()),
        version: Some("1.0".into()),
        created_epoch_seconds: 100,
        icon: Some(TraceLogIcon {
            format: TraceIconFormat::Png,
            data_base64: "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==".into(),
        }),
        normalized_trace: NormalizedTrace {
            schema_version: TRACE_SCHEMA_VERSION,
            trace_id: format!("trace-{log_id}"),
            architecture: TraceArchitecture::X64,
            os: TraceOs {
                product: "Windows".into(),
                version: "10.0".into(),
                build: 20348,
            },
            records: vec![
                NormalizedTraceRecord {
                    sequence: 1,
                    operation: NormalizedOperation::Create,
                    target: NormalizedTarget::File {
                        path: ScopedPath {
                            scope: TracePathScope::UserAppData,
                            placeholder: "<UserAppData>".into(),
                            relative_path: "WCleanerFixtureExchange/settings.ini".into(),
                        },
                        is_dir: false,
                    },
                    before_state: Some(TraceBeforeState::Absent),
                    ownership_confidence: Confidence::High,
                    shared_resource: false,
                    metadata: BTreeMap::new(),
                    disposition: ReplayDisposition::Automatic,
                    review_reasons: Vec::new(),
                },
                NormalizedTraceRecord {
                    sequence: 2,
                    operation: NormalizedOperation::Create,
                    target: NormalizedTarget::RegistryKey {
                        key_path: "HKCU\\Software\\WCleanerFixtureExchange".into(),
                        view: RegistryView::X64,
                    },
                    before_state: Some(TraceBeforeState::Absent),
                    ownership_confidence: Confidence::High,
                    shared_resource: false,
                    metadata: BTreeMap::new(),
                    disposition: ReplayDisposition::Automatic,
                    review_reasons: Vec::new(),
                },
            ],
            replay: ReplaySummary {
                automatic: 2,
                requires_review: 0,
                blocked: 0,
                can_auto_apply: true,
            },
        },
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
