use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use sha2::{Digest as _, Sha256};
use wcleaner_core::Confidence;
use wcleaner_tracing::{
    NormalizedOperation, NormalizedTarget, NormalizedTrace, NormalizedTraceRecord,
    ReplayDisposition, ReplaySummary, ScopedPath, TRACE_SCHEMA_VERSION, TraceArchitecture,
    TraceBeforeState, TraceOs, TracePathScope,
};

#[derive(Parser)]
#[command(about = "Synthetic hook fixture for catalog production pipeline tests")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    AcquireInstaller {
        #[arg(long)]
        output: PathBuf,
    },
    CaptureInstallation {
        #[arg(long)]
        installer_input: PathBuf,
        #[arg(long)]
        raw_output: PathBuf,
        #[arg(long)]
        normalized_output: PathBuf,
        #[arg(long)]
        vm_instance: Option<String>,
        #[arg(long)]
        vm_image_sha256: Option<String>,
        #[arg(long)]
        invalid_normalized: bool,
    },
    RedactionReview {
        #[arg(long)]
        normalized_trace: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        reviewer_id: Option<String>,
        #[arg(long)]
        inconsistent: bool,
        #[arg(long)]
        fail: bool,
    },
    IndependentReplay {
        #[arg(long)]
        normalized_trace: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        vm_instance: Option<String>,
        #[arg(long)]
        vm_image_sha256: Option<String>,
        #[arg(long)]
        inconsistent: bool,
        #[arg(long)]
        fail: bool,
    },
    CleanupVerification {
        #[arg(long)]
        replay_log: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        vm_instance: Option<String>,
        #[arg(long)]
        inconsistent: bool,
        #[arg(long)]
        fail: bool,
    },
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Command::AcquireInstaller { output } => {
            write_new(&output, b"SYNTHETIC-INSTALLER-PAYLOAD-NOT-EXECUTABLE\n")?;
        }
        Command::CaptureInstallation {
            installer_input,
            raw_output,
            normalized_output,
            vm_instance,
            vm_image_sha256,
            invalid_normalized,
        } => {
            require_vm_instance(vm_instance.as_deref(), "capture-vm-001")?;
            require_vm_image_sha256(vm_image_sha256.as_deref())?;
            let installer = std::fs::read(&installer_input)?;
            if installer != b"SYNTHETIC-INSTALLER-PAYLOAD-NOT-EXECUTABLE\n" {
                return Err("synthetic installer input mismatch".into());
            }
            write_new(
                &raw_output,
                br#"{
  "synthetic": true,
  "marker": "SYNTHETIC-RAW-TRACE-NOT-FOR-PUBLICATION",
  "events": ["create-program-file"]
}
"#,
            )?;
            let mut trace = normalized_trace();
            if invalid_normalized {
                trace.architecture = TraceArchitecture::X86;
            }
            write_new(&normalized_output, &serde_json::to_vec_pretty(&trace)?)?;
        }
        Command::RedactionReview {
            normalized_trace,
            output,
            reviewer_id: reviewer_id_argument,
            inconsistent,
            fail,
        } => {
            require_nonempty(&normalized_trace)?;
            if reviewer_id_argument.as_deref() != Some("catalog-reviewer-01") {
                return Err("reviewer-id placeholder was not substituted".into());
            }
            let reviewer_id = if inconsistent {
                "catalog-reviewer-02"
            } else {
                "catalog-reviewer-01"
            };
            let normalized_trace_sha256 = file_sha256(&normalized_trace)?;
            write_new(
                &output,
                &serde_json::to_vec(&serde_json::json!({
                    "schema_version": 1,
                    "reviewer_id": reviewer_id,
                    "approved": true,
                    "normalized_trace_sha256": normalized_trace_sha256,
                    "synthetic": true,
                }))?,
            )?;
            if fail {
                return Err("synthetic redaction review rejection".into());
            }
        }
        Command::IndependentReplay {
            normalized_trace,
            output,
            vm_instance,
            vm_image_sha256,
            inconsistent,
            fail,
        } => {
            require_vm_instance(vm_instance.as_deref(), "replay-vm-001")?;
            require_vm_image_sha256(vm_image_sha256.as_deref())?;
            require_nonempty(&normalized_trace)?;
            let replay_instance = if inconsistent {
                "capture-vm-001"
            } else {
                "replay-vm-001"
            };
            let normalized_trace_sha256 = file_sha256(&normalized_trace)?;
            write_new(
                &output,
                &serde_json::to_vec(&serde_json::json!({
                    "schema_version": 1,
                    "independent_clean_room_vm": true,
                    "replay_vm_instance_id": replay_instance,
                    "status": "passed",
                    "normalized_trace_sha256": normalized_trace_sha256,
                    "synthetic": true,
                }))?,
            )?;
            if fail {
                return Err("synthetic independent replay failure".into());
            }
        }
        Command::CleanupVerification {
            replay_log,
            output,
            vm_instance,
            inconsistent,
            fail,
        } => {
            require_vm_instance(vm_instance.as_deref(), "replay-vm-001")?;
            require_nonempty(&replay_log)?;
            let residual_count = if inconsistent { 1 } else { 0 };
            let replay_log_sha256 = file_sha256(&replay_log)?;
            write_new(
                &output,
                &serde_json::to_vec(&serde_json::json!({
                    "schema_version": 1,
                    "cleanup_status": "complete",
                    "residual_count": residual_count,
                    "replay_vm_instance_id": "replay-vm-001",
                    "replay_log_sha256": replay_log_sha256,
                    "synthetic": true,
                }))?,
            )?;
            if fail {
                return Err("synthetic cleanup verification failure".into());
            }
        }
    }
    Ok(())
}

fn file_sha256(path: &Path) -> Result<String, Box<dyn std::error::Error>> {
    let digest = Sha256::digest(std::fs::read(path)?);
    Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn require_vm_instance(
    value: Option<&str>,
    expected: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    if value != Some(expected) {
        return Err(format!("vm-instance must be substituted as {expected}").into());
    }
    Ok(())
}

fn require_vm_image_sha256(value: Option<&str>) -> Result<(), Box<dyn std::error::Error>> {
    let expected = "b".repeat(64);
    if value != Some(expected.as_str()) {
        return Err("vm-image-sha256 was not substituted with the planned image digest".into());
    }
    Ok(())
}

fn require_nonempty(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    if std::fs::metadata(path)?.len() == 0 {
        return Err(format!("{} is empty", path.display()).into());
    }
    Ok(())
}

fn write_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn normalized_trace() -> NormalizedTrace {
    NormalizedTrace {
        schema_version: TRACE_SCHEMA_VERSION,
        trace_id: "trace-fixture-production-run".into(),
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
                    placeholder: "<ProgramFiles>".into(),
                    relative_path: "FixtureApp/app.exe".into(),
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
