use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::{
    CAPTURE_VERSION_PLACEHOLDER, CaptureDetails, CaptureVariant, CatalogProductionManifest,
    CatalogProductionRecord, CatalogRecordProvenance, CatalogTargetMatrix, CleanupStatus,
    EvidenceArtifact, EvidenceReference, PIPELINE_SCHEMA_VERSION, PipelineError, ReplayDetails,
    ReplayStatus, ReviewDetails, VmBuild, normalized_trace_sha256, safe_identifier,
    validate_manifest, validate_target_matrix, write_atomic,
};
use wcleaner_catalog::MAX_CATALOG_TRACE_RECORDS;
use wcleaner_tracing::{
    NormalizedTrace, ReplayDisposition, TraceArchitecture, validate_normalized_trace,
};

pub const PRODUCTION_RUN_SCHEMA_VERSION: u32 = 1;
pub const PRODUCTION_RUN_REPORT_SCHEMA_VERSION: u32 = 1;
pub const STAGE_ATTESTATION_SCHEMA_VERSION: u32 = 1;

const MAX_STAGE_ATTESTATION_BYTES: u64 = 1024 * 1024;
const MAX_NORMALIZED_TRACE_ARTIFACT_BYTES: u64 = 64 * 1024 * 1024;

const WORKSPACE_PLACEHOLDER: &str = "{workspace}";
const INSTALLER_INPUT_PLACEHOLDER: &str = "{installer-input}";
const RAW_TRACE_PLACEHOLDER: &str = "{raw-trace}";
const NORMALIZED_TRACE_PLACEHOLDER: &str = "{normalized-trace}";
const REDACTION_REVIEW_PLACEHOLDER: &str = "{redaction-review}";
const REPLAY_LOG_PLACEHOLDER: &str = "{replay-log}";
const CLEANUP_REPORT_PLACEHOLDER: &str = "{cleanup-report}";
const CAPTURE_VM_INSTANCE_PLACEHOLDER: &str = "{capture-vm-instance}";
const REPLAY_VM_INSTANCE_PLACEHOLDER: &str = "{replay-vm-instance}";
const VM_IMAGE_SHA256_PLACEHOLDER: &str = "{vm-image-sha256}";
const REVIEWER_ID_PLACEHOLDER: &str = "{reviewer-id}";
const RECORD_ID_PLACEHOLDER: &str = "{record-id}";
const TARGET_ID_PLACEHOLDER: &str = "{target-id}";
const VERSION_PLACEHOLDER: &str = "{version}";
const LOCALE_PLACEHOLDER: &str = "{locale}";
const ARCHITECTURE_PLACEHOLDER: &str = "{architecture}";

const SUPPORTED_PLACEHOLDERS: &[&str] = &[
    WORKSPACE_PLACEHOLDER,
    INSTALLER_INPUT_PLACEHOLDER,
    RAW_TRACE_PLACEHOLDER,
    NORMALIZED_TRACE_PLACEHOLDER,
    REDACTION_REVIEW_PLACEHOLDER,
    REPLAY_LOG_PLACEHOLDER,
    CLEANUP_REPORT_PLACEHOLDER,
    CAPTURE_VM_INSTANCE_PLACEHOLDER,
    REPLAY_VM_INSTANCE_PLACEHOLDER,
    VM_IMAGE_SHA256_PLACEHOLDER,
    REVIEWER_ID_PLACEHOLDER,
    RECORD_ID_PLACEHOLDER,
    TARGET_ID_PLACEHOLDER,
    VERSION_PLACEHOLDER,
    LOCALE_PLACEHOLDER,
    ARCHITECTURE_PLACEHOLDER,
];

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProductionCommand {
    pub program: String,
    #[serde(default)]
    pub arguments: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProductionStageCommands {
    pub acquire_installer: ProductionCommand,
    pub capture_installation: ProductionCommand,
    pub redaction_review: ProductionCommand,
    pub independent_replay: ProductionCommand,
    pub cleanup_verification: ProductionCommand,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CleanRoomVm {
    pub instance_id: String,
    pub build: VmBuild,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProductionRunPlan {
    pub schema_version: u32,
    pub run_id: String,
    pub corpus_id: String,
    pub index_version: u64,
    pub expires_after_seconds: u64,
    pub target_id: String,
    pub record_id: String,
    pub product_id: String,
    pub display_name: String,
    pub reviewer_id: String,
    pub capture_variant: CaptureVariant,
    pub capture_vm: CleanRoomVm,
    pub replay_vm: CleanRoomVm,
    pub stages: ProductionStageCommands,
    pub command_timeout_seconds: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RedactionReviewAttestation {
    pub schema_version: u32,
    pub reviewer_id: String,
    pub approved: bool,
    pub normalized_trace_sha256: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReplayAttestation {
    pub schema_version: u32,
    pub independent_clean_room_vm: bool,
    pub replay_vm_instance_id: String,
    pub status: ReplayStatus,
    pub normalized_trace_sha256: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CleanupAttestation {
    pub schema_version: u32,
    pub cleanup_status: CleanupStatus,
    pub residual_count: u64,
    pub replay_vm_instance_id: String,
    pub replay_log_sha256: String,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProductionStage {
    AcquireInstaller,
    CaptureInstallation,
    RedactionReview,
    IndependentReplay,
    CleanupVerification,
}

impl ProductionStage {
    fn as_str(self) -> &'static str {
        match self {
            Self::AcquireInstaller => "acquire-installer",
            Self::CaptureInstallation => "capture-installation",
            Self::RedactionReview => "redaction-review",
            Self::IndependentReplay => "independent-replay",
            Self::CleanupVerification => "cleanup-verification",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProductionStageOutcome {
    Succeeded,
    Failed,
    TimedOut,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProductionRunOutcome {
    Completed,
    Failed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProductionRunFailurePhase {
    StageExecution,
    EvidenceValidation,
    ManifestValidation,
    OutputWrite,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProductionStageReport {
    pub stage: ProductionStage,
    pub outcome: ProductionStageOutcome,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub duration_milliseconds: u64,
    pub artifacts: Vec<EvidenceReference>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProductionRunReport {
    pub schema_version: u32,
    pub run_id: String,
    pub record_id: String,
    pub started_epoch_seconds: u64,
    pub completed_epoch_seconds: u64,
    pub outcome: ProductionRunOutcome,
    pub failure_phase: Option<ProductionRunFailurePhase>,
    pub failure_stage: Option<ProductionStage>,
    pub capture_vm_instance_id: String,
    pub replay_vm_instance_id: String,
    pub stages: Vec<ProductionStageReport>,
}

struct RunArtifactPaths {
    installer_input: PathBuf,
    raw_trace: PathBuf,
    normalized_trace: PathBuf,
    redaction_review: PathBuf,
    replay_log: PathBuf,
    cleanup_report: PathBuf,
}

struct StageExecutionFailure {
    report: ProductionStageReport,
    detail: String,
}

pub fn validate_production_run_plan(plan: &ProductionRunPlan) -> Result<(), PipelineError> {
    let invalid = |detail: &str| PipelineError::InvalidProductionRunPlan(detail.into());
    if plan.schema_version != PRODUCTION_RUN_SCHEMA_VERSION {
        return Err(invalid("unsupported production run schema"));
    }
    if !safe_identifier(&plan.run_id)
        || !safe_identifier(&plan.corpus_id)
        || !safe_identifier(&plan.target_id)
        || !safe_identifier(&plan.record_id)
        || !safe_identifier(&plan.reviewer_id)
    {
        return Err(invalid(
            "run, corpus, target, record, and reviewer ids must be safe identifiers",
        ));
    }
    if plan.product_id.trim().is_empty() || plan.display_name.trim().is_empty() {
        return Err(invalid("product identity must be non-empty"));
    }
    if plan.index_version == 0 {
        return Err(invalid("index version must be positive"));
    }
    if plan.expires_after_seconds == 0 {
        return Err(invalid("catalog expiration interval must be positive"));
    }
    if plan.command_timeout_seconds == 0 {
        return Err(invalid("stage command timeout must be positive"));
    }
    if plan.capture_variant.version.trim().is_empty()
        || plan.capture_variant.locale.trim().is_empty()
    {
        return Err(invalid("capture variant requires exact version and locale"));
    }
    if plan.capture_variant.version == CAPTURE_VERSION_PLACEHOLDER {
        return Err(invalid(
            "production captures must record an exact application version",
        ));
    }
    validate_clean_room_vm(&plan.capture_vm, "capture VM")?;
    validate_clean_room_vm(&plan.replay_vm, "replay VM")?;
    if plan.capture_vm.instance_id == plan.replay_vm.instance_id {
        return Err(invalid(
            "capture and replay VM instance identifiers must differ",
        ));
    }
    if plan.capture_vm.build != plan.replay_vm.build {
        return Err(invalid(
            "capture and replay VMs must use the same reproducible VM build",
        ));
    }
    if plan.capture_variant.architecture != plan.capture_vm.build.architecture {
        return Err(invalid(
            "capture variant architecture must match the VM build architecture",
        ));
    }

    validate_stage_command(
        "acquire-installer",
        &plan.stages.acquire_installer,
        &[INSTALLER_INPUT_PLACEHOLDER],
    )?;
    validate_stage_command(
        "capture-installation",
        &plan.stages.capture_installation,
        &[
            INSTALLER_INPUT_PLACEHOLDER,
            RAW_TRACE_PLACEHOLDER,
            NORMALIZED_TRACE_PLACEHOLDER,
            CAPTURE_VM_INSTANCE_PLACEHOLDER,
            VM_IMAGE_SHA256_PLACEHOLDER,
        ],
    )?;
    validate_stage_command(
        "redaction-review",
        &plan.stages.redaction_review,
        &[
            NORMALIZED_TRACE_PLACEHOLDER,
            REDACTION_REVIEW_PLACEHOLDER,
            REVIEWER_ID_PLACEHOLDER,
        ],
    )?;
    validate_stage_command(
        "independent-replay",
        &plan.stages.independent_replay,
        &[
            NORMALIZED_TRACE_PLACEHOLDER,
            REPLAY_LOG_PLACEHOLDER,
            REPLAY_VM_INSTANCE_PLACEHOLDER,
            VM_IMAGE_SHA256_PLACEHOLDER,
        ],
    )?;
    validate_stage_command(
        "cleanup-verification",
        &plan.stages.cleanup_verification,
        &[
            REPLAY_LOG_PLACEHOLDER,
            CLEANUP_REPORT_PLACEHOLDER,
            REPLAY_VM_INSTANCE_PLACEHOLDER,
        ],
    )?;
    wcleaner_catalog::reject_sensitive_json(plan)
        .map_err(PipelineError::InvalidProductionRunPlan)?;
    Ok(())
}

pub fn validate_production_run_target(
    plan: &ProductionRunPlan,
    matrix: &CatalogTargetMatrix,
) -> Result<(), PipelineError> {
    validate_target_matrix(matrix)?;
    let invalid = |detail: &str| PipelineError::InvalidProductionRunPlan(detail.into());
    let Some(target) = matrix
        .targets
        .iter()
        .find(|target| target.target_id == plan.target_id)
    else {
        return Err(invalid(
            "target id is not present in the catalog target matrix",
        ));
    };
    let variant_matches = target.capture_variants.iter().any(|expected| {
        expected.locale == plan.capture_variant.locale
            && expected.architecture == plan.capture_variant.architecture
            && (expected.version == plan.capture_variant.version
                || expected.version == CAPTURE_VERSION_PLACEHOLDER)
    });
    if !variant_matches {
        return Err(invalid(
            "capture variant is not declared for the selected target matrix entry",
        ));
    }
    Ok(())
}

pub fn execute_production_run(
    plan: &ProductionRunPlan,
    matrix: &CatalogTargetMatrix,
    workspace: impl AsRef<Path>,
    manifest_output: impl AsRef<Path>,
    report_output: impl AsRef<Path>,
    fixed_now_epoch_seconds: Option<u64>,
) -> Result<ProductionRunReport, PipelineError> {
    validate_production_run_plan(plan)?;
    validate_production_run_target(plan, matrix)?;
    let workspace = workspace.as_ref();
    let manifest_output = manifest_output.as_ref();
    let report_output = report_output.as_ref();
    if workspace.to_str().is_none() {
        return Err(PipelineError::InvalidProductionRunPlan(
            "production workspace path must be valid UTF-8".into(),
        ));
    }
    if manifest_output == report_output {
        return Err(PipelineError::InvalidProductionRunPlan(
            "manifest and report outputs must be distinct".into(),
        ));
    }
    for output in [manifest_output, report_output] {
        if output.exists() {
            return Err(PipelineError::ProductionRunOutputExists(
                output.display().to_string(),
            ));
        }
    }
    prepare_workspace(workspace)?;
    let artifact_paths = RunArtifactPaths::new(workspace);

    let started_epoch_seconds = now_epoch_seconds(fixed_now_epoch_seconds);
    let mut report = ProductionRunReport {
        schema_version: PRODUCTION_RUN_REPORT_SCHEMA_VERSION,
        run_id: plan.run_id.clone(),
        record_id: plan.record_id.clone(),
        started_epoch_seconds,
        completed_epoch_seconds: started_epoch_seconds,
        outcome: ProductionRunOutcome::Failed,
        failure_phase: None,
        failure_stage: None,
        capture_vm_instance_id: plan.capture_vm.instance_id.clone(),
        replay_vm_instance_id: plan.replay_vm.instance_id.clone(),
        stages: Vec::new(),
    };
    let mut evidence = Vec::new();
    let mut captured_epoch_seconds = started_epoch_seconds;
    let mut reviewed_epoch_seconds = started_epoch_seconds;
    let mut replayed_epoch_seconds = started_epoch_seconds;
    let mut normalized_trace = None;
    let mut canonical_normalized_sha256 = None;
    let mut validated_replay_log_sha256 = None;

    let stage_commands = [
        (
            ProductionStage::AcquireInstaller,
            &plan.stages.acquire_installer,
        ),
        (
            ProductionStage::CaptureInstallation,
            &plan.stages.capture_installation,
        ),
        (
            ProductionStage::RedactionReview,
            &plan.stages.redaction_review,
        ),
        (
            ProductionStage::IndependentReplay,
            &plan.stages.independent_replay,
        ),
        (
            ProductionStage::CleanupVerification,
            &plan.stages.cleanup_verification,
        ),
    ];
    for (stage, command) in stage_commands {
        match execute_stage(plan, stage, command, workspace, &artifact_paths) {
            Ok(stage_report) => {
                if let Err(detail) = validate_stage_attestation(
                    plan,
                    stage,
                    &artifact_paths,
                    canonical_normalized_sha256.as_deref(),
                    validated_replay_log_sha256.as_deref(),
                ) {
                    report.stages.push(stage_report);
                    report.failure_phase = Some(ProductionRunFailurePhase::EvidenceValidation);
                    report.failure_stage = Some(stage);
                    report.completed_epoch_seconds = now_epoch_seconds(fixed_now_epoch_seconds);
                    write_run_report(report_output, &report)?;
                    return Err(PipelineError::ProductionRunStageFailed {
                        stage: stage.as_str().into(),
                        detail,
                    });
                }
                evidence.extend(stage_report.artifacts.clone());
                if stage == ProductionStage::IndependentReplay {
                    validated_replay_log_sha256 = stage_report
                        .artifacts
                        .iter()
                        .find(|reference| reference.artifact == EvidenceArtifact::ReplayLog)
                        .map(|reference| reference.sha256.clone());
                }
                report.stages.push(stage_report);
                let completed = now_epoch_seconds(fixed_now_epoch_seconds);
                match stage {
                    ProductionStage::CaptureInstallation => {
                        captured_epoch_seconds = completed;
                        match load_validated_normalized_trace(
                            plan,
                            &artifact_paths.normalized_trace,
                        )
                        .and_then(|trace| {
                            canonicalize_normalized_trace(&artifact_paths.normalized_trace, trace)
                        }) {
                            Ok((trace, reference)) => {
                                canonical_normalized_sha256 = Some(reference.sha256.clone());
                                replace_normalized_trace_evidence(
                                    &mut report,
                                    &mut evidence,
                                    reference,
                                );
                                normalized_trace = Some(trace);
                            }
                            Err(detail) => {
                                report.failure_phase =
                                    Some(ProductionRunFailurePhase::EvidenceValidation);
                                report.failure_stage = Some(ProductionStage::CaptureInstallation);
                                report.completed_epoch_seconds =
                                    now_epoch_seconds(fixed_now_epoch_seconds);
                                write_run_report(report_output, &report)?;
                                return Err(PipelineError::ProductionRunStageFailed {
                                    stage: ProductionStage::CaptureInstallation.as_str().into(),
                                    detail,
                                });
                            }
                        }
                    }
                    ProductionStage::RedactionReview => reviewed_epoch_seconds = completed,
                    ProductionStage::IndependentReplay => replayed_epoch_seconds = completed,
                    _ => {}
                }
            }
            Err(failure) => {
                let detail = failure.detail;
                report.stages.push(failure.report);
                report.outcome = ProductionRunOutcome::Failed;
                report.failure_phase = Some(ProductionRunFailurePhase::StageExecution);
                report.failure_stage = Some(stage);
                report.completed_epoch_seconds = now_epoch_seconds(fixed_now_epoch_seconds);
                write_run_report(report_output, &report)?;
                return Err(PipelineError::ProductionRunStageFailed {
                    stage: stage.as_str().into(),
                    detail,
                });
            }
        }
    }

    let normalized_trace = normalized_trace.ok_or_else(|| {
        PipelineError::InvalidProductionRunPlan(
            "capture stage did not produce a validated normalized trace".into(),
        )
    })?;
    let generated_epoch_seconds = now_epoch_seconds(fixed_now_epoch_seconds);
    let manifest = match build_manifest(
        plan,
        normalized_trace,
        evidence,
        captured_epoch_seconds,
        reviewed_epoch_seconds,
        replayed_epoch_seconds,
        generated_epoch_seconds,
    ) {
        Ok(manifest) => manifest,
        Err(error) => {
            report.failure_phase = Some(ProductionRunFailurePhase::ManifestValidation);
            report.completed_epoch_seconds = now_epoch_seconds(fixed_now_epoch_seconds);
            write_run_report(report_output, &report)?;
            return Err(error);
        }
    };
    if let Err(error) = validate_manifest(&manifest) {
        report.failure_phase = Some(ProductionRunFailurePhase::ManifestValidation);
        report.completed_epoch_seconds = now_epoch_seconds(fixed_now_epoch_seconds);
        write_run_report(report_output, &report)?;
        return Err(error);
    }
    if let Err(error) = write_atomic(manifest_output, &serde_json::to_vec_pretty(&manifest)?) {
        report.failure_phase = Some(ProductionRunFailurePhase::OutputWrite);
        report.completed_epoch_seconds = now_epoch_seconds(fixed_now_epoch_seconds);
        let _ = write_run_report(report_output, &report);
        return Err(error);
    }

    report.outcome = ProductionRunOutcome::Completed;
    report.completed_epoch_seconds = now_epoch_seconds(fixed_now_epoch_seconds);
    write_run_report(report_output, &report)?;
    Ok(report)
}

fn load_validated_normalized_trace(
    plan: &ProductionRunPlan,
    path: &Path,
) -> Result<NormalizedTrace, String> {
    let metadata = std::fs::metadata(path)
        .map_err(|error| format!("normalized trace artifact could not be read: {error}"))?;
    if metadata.len() > MAX_NORMALIZED_TRACE_ARTIFACT_BYTES {
        return Err("normalized trace artifact exceeds the 64 MiB evidence bound".into());
    }
    let bytes = std::fs::read(path)
        .map_err(|error| format!("normalized trace artifact could not be read: {error}"))?;
    let trace: NormalizedTrace = serde_json::from_slice(&bytes)
        .map_err(|error| format!("normalized trace artifact is not valid JSON: {error}"))?;
    validate_normalized_trace(&trace, MAX_CATALOG_TRACE_RECORDS)
        .map_err(|error| format!("normalized trace artifact is invalid: {error}"))?;
    if trace
        .records
        .iter()
        .any(|record| record.disposition == ReplayDisposition::Blocked)
    {
        return Err("blocked or incomplete trace records cannot enter production review".into());
    }
    if trace.architecture != plan.capture_variant.architecture {
        return Err("normalized trace architecture does not match the capture variant".into());
    }
    if trace.os.product != plan.capture_vm.build.os_product
        || trace.os.version != plan.capture_vm.build.os_version
        || trace.os.build != plan.capture_vm.build.os_build
    {
        return Err("normalized trace OS does not match the clean-room VM build".into());
    }
    wcleaner_catalog::reject_sensitive_json(&trace)
        .map_err(|error| format!("normalized trace contains sensitive data: {error}"))?;
    Ok(trace)
}

fn canonicalize_normalized_trace(
    path: &Path,
    trace: NormalizedTrace,
) -> Result<(NormalizedTrace, EvidenceReference), String> {
    let canonical = serde_json::to_vec(&trace)
        .map_err(|error| format!("normalized trace could not be canonically encoded: {error}"))?;
    write_atomic(path, &canonical)
        .map_err(|error| format!("canonical normalized trace could not be written: {error}"))?;
    let reference = evidence_reference(path, EvidenceArtifact::NormalizedTrace)?;
    Ok((trace, reference))
}

fn replace_normalized_trace_evidence(
    report: &mut ProductionRunReport,
    evidence: &mut [EvidenceReference],
    reference: EvidenceReference,
) {
    for item in evidence.iter_mut() {
        if item.artifact == EvidenceArtifact::NormalizedTrace {
            *item = reference.clone();
        }
    }
    for stage in report.stages.iter_mut().rev() {
        if stage.stage == ProductionStage::CaptureInstallation {
            for item in stage.artifacts.iter_mut() {
                if item.artifact == EvidenceArtifact::NormalizedTrace {
                    *item = reference;
                    return;
                }
            }
        }
    }
}

fn validate_clean_room_vm(vm: &CleanRoomVm, label: &str) -> Result<(), PipelineError> {
    if !safe_identifier(&vm.instance_id) {
        return Err(PipelineError::InvalidProductionRunPlan(format!(
            "{label} instance id must be a safe identifier"
        )));
    }
    if vm.build.name.trim().is_empty()
        || vm.build.os_product.trim().is_empty()
        || vm.build.os_version.trim().is_empty()
        || vm.build.os_build == 0
        || !is_sha256_hex(&vm.build.image_sha256)
    {
        return Err(PipelineError::InvalidProductionRunPlan(format!(
            "{label} build provenance is incomplete"
        )));
    }
    Ok(())
}

fn validate_stage_command(
    stage: &str,
    command: &ProductionCommand,
    required_placeholders: &[&str],
) -> Result<(), PipelineError> {
    let invalid = |detail: String| PipelineError::InvalidProductionRunPlan(detail);
    if command.program.trim().is_empty()
        || command.program.chars().any(char::is_control)
        || command
            .arguments
            .iter()
            .any(|argument| argument.chars().any(char::is_control))
    {
        return Err(invalid(format!(
            "{stage} command must not be empty or contain control characters"
        )));
    }
    for required in required_placeholders {
        if !command
            .arguments
            .iter()
            .any(|argument| argument.contains(required))
        {
            return Err(invalid(format!(
                "{stage} command must pass required placeholder {required}"
            )));
        }
    }
    for text in std::iter::once(&command.program).chain(command.arguments.iter()) {
        validate_placeholders(stage, text)?;
    }
    Ok(())
}

fn validate_placeholders(stage: &str, text: &str) -> Result<(), PipelineError> {
    let mut rest = text;
    while let Some(start) = rest.find('{') {
        let Some(end_offset) = rest[start..].find('}') else {
            return Ok(());
        };
        let end = start + end_offset;
        let token = &rest[start..=end];
        let lowercase_placeholder = token[1..token.len() - 1]
            .chars()
            .all(|character| character.is_ascii_lowercase() || character == '-');
        if lowercase_placeholder && !SUPPORTED_PLACEHOLDERS.contains(&token) {
            return Err(PipelineError::InvalidProductionRunPlan(format!(
                "{stage} command uses unsupported placeholder {token}"
            )));
        }
        rest = &rest[end + 1..];
    }
    Ok(())
}

fn prepare_workspace(workspace: &Path) -> Result<(), PipelineError> {
    if let Ok(metadata) = std::fs::symlink_metadata(workspace) {
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(PipelineError::InvalidProductionRunPlan(
                "production workspace must be a real directory".into(),
            ));
        }
        if std::fs::read_dir(workspace)?.next().is_some() {
            return Err(PipelineError::ProductionRunWorkspaceNotEmpty(
                workspace.display().to_string(),
            ));
        }
    }
    std::fs::create_dir_all(workspace.join("evidence"))?;
    Ok(())
}

impl RunArtifactPaths {
    fn new(workspace: &Path) -> Self {
        let evidence = workspace.join("evidence");
        Self {
            installer_input: evidence.join("installer-input.bin"),
            raw_trace: evidence.join("raw-trace.json"),
            normalized_trace: evidence.join("normalized-trace.json"),
            redaction_review: evidence.join("redaction-review.json"),
            replay_log: evidence.join("replay-log.json"),
            cleanup_report: evidence.join("cleanup-report.json"),
        }
    }

    fn path(&self, artifact: EvidenceArtifact) -> &Path {
        match artifact {
            EvidenceArtifact::InstallerInput => &self.installer_input,
            EvidenceArtifact::RawTraceCapture => &self.raw_trace,
            EvidenceArtifact::NormalizedTrace => &self.normalized_trace,
            EvidenceArtifact::RedactionReview => &self.redaction_review,
            EvidenceArtifact::ReplayLog => &self.replay_log,
            EvidenceArtifact::CleanupReport => &self.cleanup_report,
        }
    }
}

fn execute_stage(
    plan: &ProductionRunPlan,
    stage: ProductionStage,
    command: &ProductionCommand,
    workspace: &Path,
    artifact_paths: &RunArtifactPaths,
) -> Result<ProductionStageReport, StageExecutionFailure> {
    let started = Instant::now();
    let mut report = ProductionStageReport {
        stage,
        outcome: ProductionStageOutcome::Failed,
        exit_code: None,
        timed_out: false,
        duration_milliseconds: 0,
        artifacts: Vec::new(),
    };
    let finish = |report: &mut ProductionStageReport| {
        report.duration_milliseconds = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
    };
    let rendered = render_command(plan, command, workspace, artifact_paths);
    let execution = execute_command(&rendered.0, &rendered.1, plan.command_timeout_seconds);
    let (status, timed_out) = match execution {
        Ok(result) => result,
        Err(detail) => {
            finish(&mut report);
            return Err(StageExecutionFailure { report, detail });
        }
    };
    report.exit_code = status.code();
    report.timed_out = timed_out;
    if timed_out {
        report.outcome = ProductionStageOutcome::TimedOut;
        finish(&mut report);
        return Err(StageExecutionFailure {
            report,
            detail: format!(
                "command timed out after {} seconds",
                plan.command_timeout_seconds
            ),
        });
    }
    if !status.success() {
        finish(&mut report);
        return Err(StageExecutionFailure {
            report,
            detail: format!("command exited with {status}"),
        });
    }

    for &artifact in required_stage_artifacts(stage) {
        match evidence_reference(artifact_paths.path(artifact), artifact) {
            Ok(reference) => report.artifacts.push(reference),
            Err(detail) => {
                finish(&mut report);
                return Err(StageExecutionFailure { report, detail });
            }
        }
    }
    report.outcome = ProductionStageOutcome::Succeeded;
    finish(&mut report);
    Ok(report)
}

fn execute_command(
    program: &str,
    arguments: &[String],
    timeout_seconds: u64,
) -> Result<(std::process::ExitStatus, bool), String> {
    let mut child = Command::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("command could not be started: {error}"))?;
    let started = Instant::now();
    let timeout = Duration::from_secs(timeout_seconds);
    loop {
        if let Some(status) = child
            .try_wait()
            .map_err(|error| format!("command status could not be read: {error}"))?
        {
            return Ok((status, false));
        }
        if started.elapsed() >= timeout {
            let _ = child.kill();
            let status = child
                .wait()
                .map_err(|error| format!("timed-out command could not be reaped: {error}"))?;
            return Ok((status, true));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn validate_stage_attestation(
    plan: &ProductionRunPlan,
    stage: ProductionStage,
    artifact_paths: &RunArtifactPaths,
    canonical_normalized_sha256: Option<&str>,
    validated_replay_log_sha256: Option<&str>,
) -> Result<(), String> {
    match stage {
        ProductionStage::RedactionReview => {
            let attestation: RedactionReviewAttestation =
                read_stage_attestation(&artifact_paths.redaction_review, "redaction review")?;
            if attestation.schema_version != STAGE_ATTESTATION_SCHEMA_VERSION {
                return Err("redaction review attestation schema is unsupported".into());
            }
            if attestation.reviewer_id != plan.reviewer_id {
                return Err("redaction review attestation reviewer does not match the plan".into());
            }
            if !attestation.approved {
                return Err("redaction review attestation is not approved".into());
            }
            let normalized_sha256 = canonical_normalized_sha256
                .ok_or("canonical normalized trace is unavailable for review validation")?;
            if attestation.normalized_trace_sha256 != normalized_sha256 {
                return Err(
                    "redaction review attestation does not reference the canonical normalized trace"
                        .into(),
                );
            }
        }
        ProductionStage::IndependentReplay => {
            let attestation: ReplayAttestation =
                read_stage_attestation(&artifact_paths.replay_log, "independent replay")?;
            if attestation.schema_version != STAGE_ATTESTATION_SCHEMA_VERSION {
                return Err("independent replay attestation schema is unsupported".into());
            }
            if !attestation.independent_clean_room_vm {
                return Err(
                    "independent replay attestation does not use a separate clean-room VM".into(),
                );
            }
            if attestation.replay_vm_instance_id != plan.replay_vm.instance_id {
                return Err(
                    "independent replay attestation VM instance does not match the plan".into(),
                );
            }
            if attestation.status != ReplayStatus::Passed {
                return Err("independent replay attestation did not pass".into());
            }
            let normalized_sha256 = canonical_normalized_sha256
                .ok_or("canonical normalized trace is unavailable for replay validation")?;
            if attestation.normalized_trace_sha256 != normalized_sha256 {
                return Err(
                    "independent replay attestation does not reference the canonical normalized trace"
                        .into(),
                );
            }
        }
        ProductionStage::CleanupVerification => {
            let attestation: CleanupAttestation =
                read_stage_attestation(&artifact_paths.cleanup_report, "cleanup verification")?;
            if attestation.schema_version != STAGE_ATTESTATION_SCHEMA_VERSION {
                return Err("cleanup verification attestation schema is unsupported".into());
            }
            if attestation.cleanup_status != CleanupStatus::Complete {
                return Err("cleanup verification attestation is incomplete".into());
            }
            if attestation.residual_count != 0 {
                return Err("cleanup verification attestation reports residual files".into());
            }
            if attestation.replay_vm_instance_id != plan.replay_vm.instance_id {
                return Err(
                    "cleanup verification attestation VM instance does not match the replay VM"
                        .into(),
                );
            }
            let replay_log_sha256 = validated_replay_log_sha256
                .ok_or("validated replay log is unavailable for cleanup validation")?;
            if attestation.replay_log_sha256 != replay_log_sha256 {
                return Err(
                    "cleanup verification attestation does not reference the validated replay log"
                        .into(),
                );
            }
        }
        ProductionStage::AcquireInstaller | ProductionStage::CaptureInstallation => {}
    }
    Ok(())
}

fn read_stage_attestation<T: for<'de> Deserialize<'de>>(
    path: &Path,
    label: &str,
) -> Result<T, String> {
    let metadata = std::fs::metadata(path)
        .map_err(|error| format!("{label} attestation could not be read: {error}"))?;
    if metadata.len() > MAX_STAGE_ATTESTATION_BYTES {
        return Err(format!(
            "{label} attestation exceeds the 1 MiB evidence bound"
        ));
    }
    let bytes = std::fs::read(path)
        .map_err(|error| format!("{label} attestation could not be read: {error}"))?;
    serde_json::from_slice(&bytes)
        .map_err(|error| format!("{label} attestation is not valid JSON: {error}"))
}

fn required_stage_artifacts(stage: ProductionStage) -> &'static [EvidenceArtifact] {
    match stage {
        ProductionStage::AcquireInstaller => &[EvidenceArtifact::InstallerInput],
        ProductionStage::CaptureInstallation => &[
            EvidenceArtifact::RawTraceCapture,
            EvidenceArtifact::NormalizedTrace,
        ],
        ProductionStage::RedactionReview => &[EvidenceArtifact::RedactionReview],
        ProductionStage::IndependentReplay => &[EvidenceArtifact::ReplayLog],
        ProductionStage::CleanupVerification => &[EvidenceArtifact::CleanupReport],
    }
}

fn evidence_reference(
    path: &Path,
    artifact: EvidenceArtifact,
) -> Result<EvidenceReference, String> {
    let metadata = std::fs::symlink_metadata(path).map_err(|error| {
        format!(
            "required {} evidence artifact is missing: {error}",
            artifact_name(artifact)
        )
    })?;
    if !metadata.file_type().is_file() {
        return Err(format!(
            "required {} evidence artifact is not a regular file",
            artifact_name(artifact)
        ));
    }
    if metadata.len() == 0 {
        return Err(format!(
            "required {} evidence artifact is empty",
            artifact_name(artifact)
        ));
    }
    let sha256 = file_sha256(path).map_err(|error| {
        format!(
            "required {} evidence artifact could not be hashed: {error}",
            artifact_name(artifact)
        )
    })?;
    Ok(EvidenceReference { artifact, sha256 })
}

fn artifact_name(artifact: EvidenceArtifact) -> &'static str {
    match artifact {
        EvidenceArtifact::InstallerInput => "installer input",
        EvidenceArtifact::RawTraceCapture => "raw trace capture",
        EvidenceArtifact::NormalizedTrace => "normalized trace",
        EvidenceArtifact::RedactionReview => "redaction review",
        EvidenceArtifact::ReplayLog => "replay log",
        EvidenceArtifact::CleanupReport => "cleanup report",
    }
}

fn file_sha256(path: &Path) -> std::io::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::default();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

fn render_command(
    plan: &ProductionRunPlan,
    command: &ProductionCommand,
    workspace: &Path,
    artifact_paths: &RunArtifactPaths,
) -> (String, Vec<String>) {
    let mut replacements = BTreeMap::new();
    replacements.insert(WORKSPACE_PLACEHOLDER, path_text(workspace));
    replacements.insert(
        INSTALLER_INPUT_PLACEHOLDER,
        path_text(&artifact_paths.installer_input),
    );
    replacements.insert(RAW_TRACE_PLACEHOLDER, path_text(&artifact_paths.raw_trace));
    replacements.insert(
        NORMALIZED_TRACE_PLACEHOLDER,
        path_text(&artifact_paths.normalized_trace),
    );
    replacements.insert(
        REDACTION_REVIEW_PLACEHOLDER,
        path_text(&artifact_paths.redaction_review),
    );
    replacements.insert(
        REPLAY_LOG_PLACEHOLDER,
        path_text(&artifact_paths.replay_log),
    );
    replacements.insert(
        CLEANUP_REPORT_PLACEHOLDER,
        path_text(&artifact_paths.cleanup_report),
    );
    replacements.insert(
        CAPTURE_VM_INSTANCE_PLACEHOLDER,
        plan.capture_vm.instance_id.clone(),
    );
    replacements.insert(
        REPLAY_VM_INSTANCE_PLACEHOLDER,
        plan.replay_vm.instance_id.clone(),
    );
    replacements.insert(
        VM_IMAGE_SHA256_PLACEHOLDER,
        plan.capture_vm.build.image_sha256.clone(),
    );
    replacements.insert(REVIEWER_ID_PLACEHOLDER, plan.reviewer_id.clone());
    replacements.insert(RECORD_ID_PLACEHOLDER, plan.record_id.clone());
    replacements.insert(TARGET_ID_PLACEHOLDER, plan.target_id.clone());
    replacements.insert(VERSION_PLACEHOLDER, plan.capture_variant.version.clone());
    replacements.insert(LOCALE_PLACEHOLDER, plan.capture_variant.locale.clone());
    replacements.insert(
        ARCHITECTURE_PLACEHOLDER,
        architecture_text(&plan.capture_variant.architecture).into(),
    );
    let program = render_text(&command.program, &replacements);
    let arguments = command
        .arguments
        .iter()
        .map(|argument| render_text(argument, &replacements))
        .collect();
    (program, arguments)
}

fn render_text(input: &str, replacements: &BTreeMap<&str, String>) -> String {
    let mut output = String::new();
    let mut rest = input;
    while let Some(start) = rest.find('{') {
        output.push_str(&rest[..start]);
        let Some(end_offset) = rest[start..].find('}') else {
            output.push_str(&rest[start..]);
            rest = "";
            break;
        };
        let end = start + end_offset;
        let token = &rest[start..=end];
        if let Some(value) = replacements.get(token) {
            output.push_str(value);
        } else {
            output.push_str(token);
        }
        rest = &rest[end + 1..];
    }
    output.push_str(rest);
    output
}

fn path_text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn architecture_text(architecture: &TraceArchitecture) -> &'static str {
    match architecture {
        TraceArchitecture::X86 => "X86",
        TraceArchitecture::X64 => "X64",
        TraceArchitecture::Arm64 => "Arm64",
    }
}

fn build_manifest(
    plan: &ProductionRunPlan,
    normalized_trace: NormalizedTrace,
    evidence: Vec<EvidenceReference>,
    captured_epoch_seconds: u64,
    reviewed_epoch_seconds: u64,
    replayed_epoch_seconds: u64,
    generated_epoch_seconds: u64,
) -> Result<CatalogProductionManifest, PipelineError> {
    let normalized_hash = normalized_trace_sha256(&normalized_trace)?;
    if !evidence.iter().any(|reference| {
        reference.artifact == EvidenceArtifact::NormalizedTrace
            && reference.sha256 == normalized_hash
    }) {
        return Err(PipelineError::InvalidProductionRunPlan(
            "canonical normalized trace evidence does not match the reviewed artifact".into(),
        ));
    }
    let expires_epoch_seconds = generated_epoch_seconds
        .checked_add(plan.expires_after_seconds)
        .ok_or_else(|| {
            PipelineError::InvalidProductionRunPlan("catalog expiration timestamp overflows".into())
        })?;
    Ok(CatalogProductionManifest {
        schema_version: PIPELINE_SCHEMA_VERSION,
        corpus_id: plan.corpus_id.clone(),
        index_version: plan.index_version,
        generated_epoch_seconds,
        expires_epoch_seconds,
        records: vec![CatalogProductionRecord {
            record_id: plan.record_id.clone(),
            target_id: Some(plan.target_id.clone()),
            product_id: plan.product_id.clone(),
            display_name: plan.display_name.clone(),
            version: plan.capture_variant.version.clone(),
            locale: plan.capture_variant.locale.clone(),
            architecture: plan.capture_variant.architecture.clone(),
            normalized_trace,
            provenance: CatalogRecordProvenance {
                vm_build: plan.capture_vm.build.clone(),
                capture: CaptureDetails {
                    captured_epoch_seconds,
                    variant: plan.capture_variant.clone(),
                },
                review: ReviewDetails {
                    reviewer_id: plan.reviewer_id.clone(),
                    reviewed_epoch_seconds,
                    approved: true,
                },
                replay: ReplayDetails {
                    independent_clean_room_vm: true,
                    replayed_epoch_seconds,
                    status: ReplayStatus::Passed,
                    cleanup_status: CleanupStatus::Complete,
                },
                evidence,
            },
        }],
        revoked_record_ids: Default::default(),
    })
}

fn write_run_report(path: &Path, report: &ProductionRunReport) -> Result<(), PipelineError> {
    write_atomic(path, &serde_json::to_vec_pretty(report)?)
}

fn now_epoch_seconds(fixed: Option<u64>) -> u64 {
    fixed.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or_default()
    })
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .chars()
            .all(|character| character.is_ascii_hexdigit() && !character.is_ascii_uppercase())
}
