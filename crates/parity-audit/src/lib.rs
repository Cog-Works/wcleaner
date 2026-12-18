use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use wcleaner_catalog_benchmark::{
    CleanupBenchmarkRun, MatchBenchmarkRun, validate_benchmark_run, validate_cleanup_benchmark_run,
    validate_comparison_corpus,
};
use wcleaner_tracing::TraceArchitecture;

pub const AUDIT_INPUT_SCHEMA_VERSION: u32 = 1;
pub const AUDIT_REPORT_SCHEMA_VERSION: u32 = 1;

const MATRIX_HEADER: [&str; 9] = [
    "test_id",
    "module",
    "reference_version",
    "platform",
    "reproducible_input",
    "expected_result",
    "evidence_state",
    "evidence_source",
    "gap_or_issue",
];

const MATRIX_EVIDENCE_STATES: [&str; 3] = [
    "manual-derived-unverified",
    "manual-conflict-recorded",
    "reference-verified",
];

const REQUIRED_READINESS_AREAS: [ReadinessArea; 6] = [
    ReadinessArea::Dependencies,
    ReadinessArea::Signing,
    ReadinessArea::Privacy,
    ReadinessArea::CatalogBreadth,
    ReadinessArea::Support,
    ReadinessArea::Rollback,
];

#[derive(Debug, Error)]
pub enum AuditError {
    #[error("failed to read {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
    #[error("failed to write {path}: {source}")]
    Write {
        path: String,
        source: std::io::Error,
    },
    #[error("failed to parse JSON in {path}: {source}")]
    Json {
        path: String,
        source: serde_json::Error,
    },
    #[error("failed to serialize report JSON: {0}")]
    Serialize(serde_json::Error),
    #[error("invalid parity matrix: {0}")]
    InvalidMatrix(String),
    #[error("invalid release audit input: {0}")]
    InvalidInput(String),
    #[error("invalid catalog audit evidence: {0}")]
    InvalidCatalog(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParityMatrixRow {
    pub test_id: String,
    pub module: String,
    pub reference_version: String,
    pub platform: String,
    pub reproducible_input: String,
    pub expected_result: String,
    pub evidence_state: String,
    pub evidence_source: String,
    pub gap_or_issue: String,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvidenceInputStatus {
    Verified,
    Unverified,
    Failed,
    Conflict,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReferenceRecheck {
    pub product: String,
    pub version: String,
    pub checked_date: String,
    pub source_url: String,
    pub system_requirements: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParityRowEvidence {
    pub test_id: String,
    pub status: EvidenceInputStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matrix_platform: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_product: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequiredPlatform {
    pub platform: String,
    pub architecture: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PlatformInputStatus {
    Supported,
    Unsupported,
    Unverified,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformResult {
    pub platform: String,
    pub architecture: String,
    pub status: PlatformInputStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DefectStatus {
    Open,
    Resolved,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CriticalDefect {
    pub id: String,
    pub summary: String,
    pub status: DefectStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_ref: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReadinessArea {
    Dependencies,
    Signing,
    Privacy,
    CatalogBreadth,
    Support,
    Rollback,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReadinessStatus {
    Ready,
    Partial,
    NotReady,
    Unverified,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadinessAssessment {
    pub area: ReadinessArea,
    pub status: ReadinessStatus,
    pub evidence_refs: Vec<String>,
    pub notes: String,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CatalogMatchStatus {
    CorrectExact,
    IncorrectMatch,
    FalsePositive,
    Ambiguous,
    Unmeasured,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CatalogCleanupStatus {
    Passed,
    Failed,
    Unmeasured,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogCoverageEntry {
    pub target_id: String,
    pub version_constraint: String,
    pub version: String,
    pub locale: String,
    pub architecture: TraceArchitecture,
    pub match_status: CatalogMatchStatus,
    pub cleanup_status: CatalogCleanupStatus,
    pub evidence_refs: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogAuditInput {
    pub corpus_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_report_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleanup_report_path: Option<String>,
    #[serde(default)]
    pub coverage: Vec<CatalogCoverageEntry>,
    #[serde(default)]
    pub freshness_evidence_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DifferenceClassification {
    IntentionalDifference,
    DocumentedGap,
    Waiver,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DifferenceStatus {
    Accepted,
    Open,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnownDifference {
    pub id: String,
    pub title: String,
    pub classification: DifferenceClassification,
    pub status: DifferenceStatus,
    pub summary: String,
    pub impact: String,
    pub evidence_refs: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseAuditInput {
    pub schema_version: u32,
    pub audit_id: String,
    pub generated_date: String,
    pub reference: ReferenceRecheck,
    pub candidate_version: String,
    pub candidate_label: String,
    #[serde(default)]
    pub row_evidence: Vec<ParityRowEvidence>,
    pub required_platforms: Vec<RequiredPlatform>,
    #[serde(default)]
    pub platform_results: Vec<PlatformResult>,
    pub critical_defects: Vec<CriticalDefect>,
    pub readiness: Vec<ReadinessAssessment>,
    pub catalog: CatalogAuditInput,
    pub known_differences: Vec<KnownDifference>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CapabilityEvidenceStatus {
    ReferenceVerified,
    MissingEvidence,
    Unverified,
    Failed,
    Conflict,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PlatformAuditStatus {
    Supported,
    Unsupported,
    Unverified,
    MissingEvidence,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ParityClaimStatus {
    Approved,
    Blocked,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReleaseDecision {
    ApproveParityReleaseCandidate,
    RejectParityReleaseCandidate,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuditBlockerKind {
    CapabilityEvidence,
    RequiredPlatform,
    CriticalDefect,
    Readiness,
    CatalogBreadth,
    KnownDifference,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AuditBlocker {
    pub kind: AuditBlockerKind,
    pub id: String,
    pub summary: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AuditDecision {
    pub parity_claim: ParityClaimStatus,
    pub release_decision: ReleaseDecision,
    pub blockers: Vec<AuditBlocker>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CapabilityRowAudit {
    pub test_id: String,
    pub module: String,
    pub matrix_platform: String,
    pub matrix_evidence_state: String,
    pub audit_status: CapabilityEvidenceStatus,
    pub evidence_ref: Option<String>,
    pub reference_version: Option<String>,
    pub os_product: Option<String>,
    pub os_version: Option<String>,
    pub architecture: Option<String>,
    pub notes: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ModuleEvidenceSummary {
    pub module: String,
    pub total_rows: usize,
    pub verified_rows: usize,
    pub blocked_rows: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CapabilityAudit {
    pub total_rows: usize,
    pub verified_rows: usize,
    pub blocked_rows: usize,
    pub modules: Vec<ModuleEvidenceSummary>,
    pub rows: Vec<CapabilityRowAudit>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlatformAuditRow {
    pub platform: String,
    pub architecture: String,
    pub status: PlatformAuditStatus,
    pub evidence_ref: Option<String>,
    pub notes: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlatformAudit {
    pub required_cells: usize,
    pub supported_cells: usize,
    pub blocked_cells: usize,
    pub rows: Vec<PlatformAuditRow>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReadinessAuditRow {
    pub area: ReadinessArea,
    pub status: ReadinessStatus,
    pub evidence_refs: Vec<String>,
    pub notes: String,
    pub blocks_parity: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CatalogMatchReportAudit {
    pub path: String,
    pub total_cases: usize,
    pub correct_cases: usize,
    pub incorrect_cases: usize,
    pub false_positives: usize,
    pub false_negatives: usize,
    pub regressions: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CatalogCleanupReportAudit {
    pub path: String,
    pub total_cases: usize,
    pub passed_cases: usize,
    pub failed_cases: usize,
    pub regressions: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CatalogVariantGap {
    pub target_id: String,
    pub version_constraint: String,
    pub locale: String,
    pub architecture: TraceArchitecture,
    pub version: Option<String>,
    pub reason: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CatalogAuditResult {
    pub corpus_path: String,
    pub corpus_target_count: usize,
    pub reference_variant_count: usize,
    pub covered_variant_count: usize,
    pub coverage_entries: usize,
    pub match_report: Option<CatalogMatchReportAudit>,
    pub cleanup_report: Option<CatalogCleanupReportAudit>,
    pub missing_or_incomplete_variants: Vec<CatalogVariantGap>,
    pub failing_coverage_entries: Vec<CatalogVariantGap>,
    pub shortfalls: Vec<String>,
    pub freshness_evidence_refs: Vec<String>,
    pub notes: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ParityAuditReport {
    pub schema_version: u32,
    pub audit_id: String,
    pub generated_date: String,
    pub reference: ReferenceRecheck,
    pub candidate_version: String,
    pub candidate_label: String,
    pub decision: AuditDecision,
    pub capability: CapabilityAudit,
    pub platforms: PlatformAudit,
    pub readiness: Vec<ReadinessAuditRow>,
    pub critical_defects: Vec<CriticalDefect>,
    pub catalog: CatalogAuditResult,
    pub known_differences: Vec<KnownDifference>,
}

pub fn evaluate_files(
    matrix_path: &Path,
    input_path: &Path,
    repo_root: &Path,
) -> Result<ParityAuditReport, AuditError> {
    let matrix_text = read_string(matrix_path)?;
    let matrix = parse_parity_matrix(&matrix_text)?;
    let input: ReleaseAuditInput = read_json(input_path)?;
    evaluate(&matrix, &input, repo_root)
}

pub fn evaluate(
    matrix: &[ParityMatrixRow],
    input: &ReleaseAuditInput,
    repo_root: &Path,
) -> Result<ParityAuditReport, AuditError> {
    validate_input(matrix, input)?;

    let evidence_by_id: BTreeMap<&str, &ParityRowEvidence> = input
        .row_evidence
        .iter()
        .map(|evidence| (evidence.test_id.as_str(), evidence))
        .collect();
    let mut rows = Vec::new();
    let mut module_summaries: BTreeMap<String, ModuleEvidenceSummary> = BTreeMap::new();
    let mut verified_rows = 0usize;

    for row in matrix {
        let evidence = evidence_by_id.get(row.test_id.as_str()).copied();
        let (
            audit_status,
            evidence_ref,
            reference_version,
            os_product,
            os_version,
            architecture,
            notes,
        ) = if row.evidence_state == "manual-conflict-recorded" {
            (
                CapabilityEvidenceStatus::Conflict,
                evidence.and_then(|item| item.evidence_ref.clone()),
                evidence.and_then(|item| item.reference_version.clone()),
                evidence.and_then(|item| item.os_product.clone()),
                evidence.and_then(|item| item.os_version.clone()),
                evidence.and_then(|item| item.architecture.clone()),
                evidence.and_then(|item| item.notes.clone()),
            )
        } else {
            match evidence {
                None => (
                    CapabilityEvidenceStatus::MissingEvidence,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                ),
                Some(item) => {
                    let status = match item.status {
                        EvidenceInputStatus::Verified => {
                            CapabilityEvidenceStatus::ReferenceVerified
                        }
                        EvidenceInputStatus::Unverified => CapabilityEvidenceStatus::Unverified,
                        EvidenceInputStatus::Failed => CapabilityEvidenceStatus::Failed,
                        EvidenceInputStatus::Conflict => CapabilityEvidenceStatus::Conflict,
                    };
                    (
                        status,
                        item.evidence_ref.clone(),
                        item.reference_version.clone(),
                        item.os_product.clone(),
                        item.os_version.clone(),
                        item.architecture.clone(),
                        item.notes.clone(),
                    )
                }
            }
        };
        let verified = audit_status == CapabilityEvidenceStatus::ReferenceVerified;
        verified_rows += usize::from(verified);
        let summary = module_summaries
            .entry(row.module.clone())
            .or_insert_with(|| ModuleEvidenceSummary {
                module: row.module.clone(),
                total_rows: 0,
                verified_rows: 0,
                blocked_rows: 0,
            });
        summary.total_rows += 1;
        summary.verified_rows += usize::from(verified);
        summary.blocked_rows += usize::from(!verified);
        rows.push(CapabilityRowAudit {
            test_id: row.test_id.clone(),
            module: row.module.clone(),
            matrix_platform: row.platform.clone(),
            matrix_evidence_state: row.evidence_state.clone(),
            audit_status,
            evidence_ref,
            reference_version,
            os_product,
            os_version,
            architecture,
            notes,
        });
    }

    let total_rows = matrix.len();
    let blocked_rows = total_rows - verified_rows;
    let capability = CapabilityAudit {
        total_rows,
        verified_rows,
        blocked_rows,
        modules: module_summaries.into_values().collect(),
        rows,
    };

    let platform_results: BTreeMap<(&str, &str), &PlatformResult> = input
        .platform_results
        .iter()
        .map(|result| {
            (
                (result.platform.as_str(), result.architecture.as_str()),
                result,
            )
        })
        .collect();
    let mut platform_rows = Vec::new();
    let mut supported_cells = 0usize;
    for required in &input.required_platforms {
        let result =
            platform_results.get(&(required.platform.as_str(), required.architecture.as_str()));
        let (status, evidence_ref, result_notes) = match result {
            Some(result) => (
                match result.status {
                    PlatformInputStatus::Supported => PlatformAuditStatus::Supported,
                    PlatformInputStatus::Unsupported => PlatformAuditStatus::Unsupported,
                    PlatformInputStatus::Unverified => PlatformAuditStatus::Unverified,
                },
                result.evidence_ref.clone(),
                result.notes.clone(),
            ),
            None => (PlatformAuditStatus::MissingEvidence, None, None),
        };
        supported_cells += usize::from(status == PlatformAuditStatus::Supported);
        platform_rows.push(PlatformAuditRow {
            platform: required.platform.clone(),
            architecture: required.architecture.clone(),
            status,
            evidence_ref,
            notes: result_notes.or_else(|| required.notes.clone()),
        });
    }
    let required_cells = input.required_platforms.len();
    let blocked_cells = required_cells - supported_cells;
    let platforms = PlatformAudit {
        required_cells,
        supported_cells,
        blocked_cells,
        rows: platform_rows,
    };

    let readiness: Vec<ReadinessAuditRow> = input
        .readiness
        .iter()
        .map(|assessment| ReadinessAuditRow {
            area: assessment.area,
            status: assessment.status,
            evidence_refs: assessment.evidence_refs.clone(),
            notes: assessment.notes.clone(),
            blocks_parity: assessment.status != ReadinessStatus::Ready,
        })
        .collect();

    let catalog = evaluate_catalog(&input.catalog, repo_root)?;

    let mut blockers = Vec::new();
    if capability.blocked_rows > 0 {
        blockers.push(AuditBlocker {
            kind: AuditBlockerKind::CapabilityEvidence,
            id: "parity-matrix".into(),
            summary: format!(
                "{} of {} parity rows lack reference-verified evidence",
                capability.blocked_rows, capability.total_rows
            ),
        });
    }
    if platforms.blocked_cells > 0 {
        blockers.push(AuditBlocker {
            kind: AuditBlockerKind::RequiredPlatform,
            id: "required-platforms".into(),
            summary: format!(
                "{} of {} required platform cells are unsupported, unverified, or missing evidence",
                platforms.blocked_cells, platforms.required_cells
            ),
        });
    }
    let open_defects = input
        .critical_defects
        .iter()
        .filter(|defect| defect.status == DefectStatus::Open)
        .count();
    if open_defects > 0 {
        blockers.push(AuditBlocker {
            kind: AuditBlockerKind::CriticalDefect,
            id: "critical-defects".into(),
            summary: format!("{open_defects} unresolved critical defects"),
        });
    }
    for row in &readiness {
        if row.blocks_parity {
            blockers.push(AuditBlocker {
                kind: AuditBlockerKind::Readiness,
                id: readiness_area_name(row.area).into(),
                summary: format!(
                    "readiness area {} is {}; {}",
                    readiness_area_name(row.area),
                    readiness_status_name(row.status),
                    row.notes
                ),
            });
        }
    }
    if !catalog.shortfalls.is_empty() {
        blockers.push(AuditBlocker {
            kind: AuditBlockerKind::CatalogBreadth,
            id: "catalog-breadth".into(),
            summary: format!(
                "catalog breadth has {} shortfalls; first: {}",
                catalog.shortfalls.len(),
                catalog.shortfalls[0]
            ),
        });
    }
    for difference in &input.known_differences {
        let blocks_parity = difference.status == DifferenceStatus::Open
            || difference.classification != DifferenceClassification::IntentionalDifference;
        if blocks_parity {
            blockers.push(AuditBlocker {
                kind: AuditBlockerKind::KnownDifference,
                id: difference.id.clone(),
                summary: format!(
                    "known difference '{}' is {} and {}; documented gaps and waivers are not parity",
                    difference.title,
                    difference_classification_name(difference.classification),
                    difference_status_name(difference.status)
                ),
            });
        }
    }

    let parity_claim = if blockers.is_empty() {
        ParityClaimStatus::Approved
    } else {
        ParityClaimStatus::Blocked
    };
    let release_decision = if blockers.is_empty() {
        ReleaseDecision::ApproveParityReleaseCandidate
    } else {
        ReleaseDecision::RejectParityReleaseCandidate
    };

    Ok(ParityAuditReport {
        schema_version: AUDIT_REPORT_SCHEMA_VERSION,
        audit_id: input.audit_id.clone(),
        generated_date: input.generated_date.clone(),
        reference: input.reference.clone(),
        candidate_version: input.candidate_version.clone(),
        candidate_label: input.candidate_label.clone(),
        decision: AuditDecision {
            parity_claim,
            release_decision,
            blockers,
        },
        capability,
        platforms,
        readiness,
        critical_defects: input.critical_defects.clone(),
        catalog,
        known_differences: input.known_differences.clone(),
    })
}

pub fn parse_parity_matrix(text: &str) -> Result<Vec<ParityMatrixRow>, AuditError> {
    let mut lines = text.lines();
    let Some(header) = lines.next() else {
        return Err(AuditError::InvalidMatrix("matrix is empty".into()));
    };
    let header_columns: Vec<&str> = header.trim_end_matches('\r').split('\t').collect();
    if header_columns != MATRIX_HEADER {
        return Err(AuditError::InvalidMatrix(format!(
            "unexpected header: {header_columns:?}"
        )));
    }

    let mut rows = Vec::new();
    let mut ids = BTreeSet::new();
    for (index, line) in lines.enumerate() {
        let line_number = index + 2;
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let columns: Vec<&str> = line.split('\t').collect();
        if columns.len() != MATRIX_HEADER.len() {
            return Err(AuditError::InvalidMatrix(format!(
                "line {line_number}: expected 9 columns, found {}",
                columns.len()
            )));
        }
        if columns.iter().any(|column| column.trim().is_empty()) {
            return Err(AuditError::InvalidMatrix(format!(
                "line {line_number}: empty column"
            )));
        }
        if !MATRIX_EVIDENCE_STATES.contains(&columns[6]) {
            return Err(AuditError::InvalidMatrix(format!(
                "line {line_number}: unknown evidence state {:?}",
                columns[6]
            )));
        }
        let test_id = columns[0];
        if !valid_test_id(test_id) {
            return Err(AuditError::InvalidMatrix(format!(
                "line {line_number}: invalid test id {test_id:?}"
            )));
        }
        if !ids.insert(test_id.to_string()) {
            return Err(AuditError::InvalidMatrix(format!(
                "line {line_number}: duplicate test id {test_id}"
            )));
        }
        rows.push(ParityMatrixRow {
            test_id: columns[0].into(),
            module: columns[1].into(),
            reference_version: columns[2].into(),
            platform: columns[3].into(),
            reproducible_input: columns[4].into(),
            expected_result: columns[5].into(),
            evidence_state: columns[6].into(),
            evidence_source: columns[7].into(),
            gap_or_issue: columns[8].into(),
        });
    }
    if rows.is_empty() {
        return Err(AuditError::InvalidMatrix(
            "matrix contains no capability rows".into(),
        ));
    }
    Ok(rows)
}

pub fn write_json_report(path: &Path, report: &ParityAuditReport) -> Result<(), AuditError> {
    let mut bytes = serde_json::to_vec_pretty(report).map_err(AuditError::Serialize)?;
    bytes.push(b'\n');
    write_bytes(path, &bytes)
}

pub fn write_markdown_report(path: &Path, report: &ParityAuditReport) -> Result<(), AuditError> {
    write_bytes(path, render_markdown(report).as_bytes())
}

pub fn render_markdown(report: &ParityAuditReport) -> String {
    let mut out = String::new();
    out.push_str("# Parity and release audit\n\n");
    out.push_str("Generated by `wcleaner-parity-audit`; do not edit this file manually.\n\n");
    out.push_str(&format!("- Audit ID: `{}`\n", md(&report.audit_id)));
    out.push_str(&format!(
        "- Generated date: {}\n",
        md(&report.generated_date)
    ));
    out.push_str(&format!(
        "- Candidate: WCleaner `{}` (`{}`)\n",
        md(&report.candidate_version),
        md(&report.candidate_label)
    ));
    out.push_str(&format!(
        "- Reference: {} `{}`, rechecked {} from {}\n",
        md(&report.reference.product),
        md(&report.reference.version),
        md(&report.reference.checked_date),
        md(&report.reference.source_url)
    ));
    out.push_str(&format!(
        "- Reference system requirements: {}\n\n",
        md(&report.reference.system_requirements)
    ));

    out.push_str("## Release decision\n\n");
    match report.decision.release_decision {
        ReleaseDecision::ApproveParityReleaseCandidate => {
            out.push_str("**Decision: approve parity release candidate.**\n\n");
        }
        ReleaseDecision::RejectParityReleaseCandidate => {
            out.push_str("**Decision: reject parity release candidate.**\n\n");
        }
    }
    match report.decision.parity_claim {
        ParityClaimStatus::Approved => {
            out.push_str("**Parity claim: approved.**\n\n");
        }
        ParityClaimStatus::Blocked => {
            out.push_str("**Parity claim: blocked.**\n\n");
        }
    }
    out.push_str(
        "This decision is for a parity release candidate. It is not approval for a separate non-parity or preview release.\n\n",
    );

    out.push_str("## Blocking findings\n\n");
    if report.decision.blockers.is_empty() {
        out.push_str("No blocking findings remain in the audited inputs.\n\n");
    } else {
        for blocker in &report.decision.blockers {
            out.push_str(&format!(
                "- **{}** (`{}`): {}\n",
                blocker_kind_name(blocker.kind),
                md(&blocker.id),
                md(&blocker.summary)
            ));
        }
        out.push('\n');
    }

    out.push_str("## Capability evidence trace\n\n");
    out.push_str(&format!(
        "{} of {} parity rows have reference-verified evidence; {} rows block parity.\n\n",
        report.capability.verified_rows,
        report.capability.total_rows,
        report.capability.blocked_rows
    ));
    out.push_str("| Module | Rows | Reference-verified | Blocked/unverified |\n");
    out.push_str("| --- | ---: | ---: | ---: |\n");
    for module in &report.capability.modules {
        out.push_str(&format!(
            "| {} | {} | {} | {} |\n",
            md(&module.module),
            module.total_rows,
            module.verified_rows,
            module.blocked_rows
        ));
    }
    out.push_str("\n| Row | Module | Matrix platform | Matrix state | Audit status | Evidence |\n");
    out.push_str("| --- | --- | --- | --- | --- | --- |\n");
    for row in &report.capability.rows {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            md(&row.test_id),
            md(&row.module),
            md(&row.matrix_platform),
            md(&row.matrix_evidence_state),
            capability_status_name(row.audit_status),
            md(row.evidence_ref.as_deref().unwrap_or("-"))
        ));
    }
    out.push('\n');

    out.push_str("## Required platform qualification\n\n");
    out.push_str(&format!(
        "{} of {} required platform cells are supported; {} block parity.\n\n",
        report.platforms.supported_cells,
        report.platforms.required_cells,
        report.platforms.blocked_cells
    ));
    out.push_str("| Platform | Architecture | Status | Evidence | Notes |\n");
    out.push_str("| --- | --- | --- | --- | --- |\n");
    for row in &report.platforms.rows {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} |\n",
            md(&row.platform),
            md(&row.architecture),
            platform_status_name(row.status),
            md(row.evidence_ref.as_deref().unwrap_or("-")),
            md(row.notes.as_deref().unwrap_or("-"))
        ));
    }
    out.push('\n');

    out.push_str("## Cross-cutting readiness review\n\n");
    out.push_str("| Area | Status | Evidence | Notes |\n");
    out.push_str("| --- | --- | --- | --- |\n");
    for row in &report.readiness {
        out.push_str(&format!(
            "| {} | {} | {} | {} |\n",
            readiness_area_name(row.area),
            readiness_status_name(row.status),
            md(&row.evidence_refs.join(", ")),
            md(&row.notes)
        ));
    }
    out.push('\n');

    out.push_str("## Catalog breadth and freshness\n\n");
    out.push_str(&format!(
        "The corpus `{}` contains {} targets and {} reference variants. {} variants have positive exact-match and cleanup coverage entries.\n\n",
        md(&report.catalog.corpus_path),
        report.catalog.corpus_target_count,
        report.catalog.reference_variant_count,
        report.catalog.covered_variant_count
    ));
    match &report.catalog.match_report {
        Some(summary) => out.push_str(&format!(
            "Match benchmark `{}`: {}/{} correct, {} false positives, {} false negatives, {} regressions.\n\n",
            md(&summary.path),
            summary.correct_cases,
            summary.total_cases,
            summary.false_positives,
            summary.false_negatives,
            summary.regressions
        )),
        None => out.push_str("Match benchmark: missing.\n\n"),
    }
    match &report.catalog.cleanup_report {
        Some(summary) => out.push_str(&format!(
            "Cleanup benchmark `{}`: {}/{} passed, {} regressions.\n\n",
            md(&summary.path),
            summary.passed_cases,
            summary.total_cases,
            summary.regressions
        )),
        None => out.push_str("Cleanup benchmark: missing.\n\n"),
    }
    if report.catalog.shortfalls.is_empty() {
        out.push_str("No catalog shortfalls remain in the audited inputs.\n\n");
    } else {
        out.push_str("Catalog shortfalls:\n\n");
        for shortfall in &report.catalog.shortfalls {
            out.push_str(&format!("- {}\n", md(shortfall)));
        }
        out.push('\n');
    }
    if !report.catalog.missing_or_incomplete_variants.is_empty() {
        out.push_str(
            "| Target | Version constraint | Locale | Architecture | Measured version | Coverage gap |\n",
        );
        out.push_str("| --- | --- | --- | --- | --- | --- |\n");
        for gap in &report.catalog.missing_or_incomplete_variants {
            out.push_str(&format!(
                "| {} | {} | {} | {:?} | {} | {} |\n",
                md(&gap.target_id),
                md(&gap.version_constraint),
                md(&gap.locale),
                gap.architecture,
                md(gap.version.as_deref().unwrap_or("-")),
                md(&gap.reason)
            ));
        }
        out.push('\n');
    }

    out.push_str("## Critical defects\n\n");
    if report.critical_defects.is_empty() {
        out.push_str("No critical defects are declared in the audit input.\n\n");
    } else {
        out.push_str("| ID | Status | Summary | Evidence |\n");
        out.push_str("| --- | --- | --- | --- |\n");
        for defect in &report.critical_defects {
            out.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                md(&defect.id),
                defect_status_name(defect.status),
                md(&defect.summary),
                md(defect.evidence_ref.as_deref().unwrap_or("-"))
            ));
        }
        out.push('\n');
    }

    out.push_str("## Known differences\n\n");
    if report.known_differences.is_empty() {
        out.push_str("No known differences are declared in the audit input.\n\n");
    } else {
        out.push_str("| ID | Classification | Status | Difference | Impact | Evidence |\n");
        out.push_str("| --- | --- | --- | --- | --- | --- |\n");
        for difference in &report.known_differences {
            out.push_str(&format!(
                "| {} | {} | {} | {}: {} | {} | {} |\n",
                md(&difference.id),
                difference_classification_name(difference.classification),
                difference_status_name(difference.status),
                md(&difference.title),
                md(&difference.summary),
                md(&difference.impact),
                md(&difference.evidence_refs.join(", "))
            ));
        }
        out.push('\n');
    }

    out.push_str("## Audit inputs and limits\n\n");
    out.push_str(
        "Inputs are `docs/parity-matrix.tsv`, the schema-one release audit input, the comparison corpus, and optional benchmark reports named by that input. The audit validates identity, coverage shape, consistency, and fail-closed decision logic. It does not execute Windows VM tests itself and cannot prove the contents of external evidence references; absent, inconsistent, or incomplete evidence is treated as blocking. Manual-derived rows are requirements, not passing evidence.\n",
    );
    out
}

fn evaluate_catalog(
    input: &CatalogAuditInput,
    repo_root: &Path,
) -> Result<CatalogAuditResult, AuditError> {
    let corpus_path = repo_root.join(&input.corpus_path);
    let corpus: wcleaner_catalog_benchmark::ComparisonCorpus = read_json(&corpus_path)?;
    validate_comparison_corpus(&corpus)
        .map_err(|error| AuditError::InvalidCatalog(error.to_string()))?;

    let architecture_rank = |architecture: &wcleaner_tracing::TraceArchitecture| match architecture
    {
        wcleaner_tracing::TraceArchitecture::X86 => 0u8,
        wcleaner_tracing::TraceArchitecture::X64 => 1u8,
        wcleaner_tracing::TraceArchitecture::Arm64 => 2u8,
    };
    let corpus_by_target = corpus
        .entries
        .iter()
        .map(|entry| (entry.target_id.as_str(), entry))
        .collect::<std::collections::HashMap<_, _>>();
    let mut coverage_index =
        std::collections::HashMap::<(&str, &str, &str, u8), Vec<&CatalogCoverageEntry>>::new();
    for coverage in &input.coverage {
        coverage_index
            .entry((
                coverage.target_id.as_str(),
                coverage.version_constraint.as_str(),
                coverage.locale.as_str(),
                architecture_rank(&coverage.architecture),
            ))
            .or_default()
            .push(coverage);
    }

    for coverage in &input.coverage {
        let Some(target) = corpus_by_target.get(coverage.target_id.as_str()) else {
            return Err(AuditError::InvalidCatalog(format!(
                "coverage entry {} references unknown corpus target {}",
                coverage.version, coverage.target_id
            )));
        };
        let matches_variant = target.reference_variants.iter().any(|variant| {
            variant.version_constraint == coverage.version_constraint
                && variant.locale == coverage.locale
                && variant.architecture == coverage.architecture
        });
        if !matches_variant {
            return Err(AuditError::InvalidCatalog(format!(
                "coverage entry {}/{} does not match a corpus reference variant",
                coverage.target_id, coverage.version
            )));
        }
    }

    let mut shortfalls = Vec::new();
    let mut missing_or_incomplete_variants = Vec::new();
    let mut failing_coverage_entries = Vec::new();
    let mut reference_variant_count = 0usize;
    let mut covered_variant_count = 0usize;

    for target in &corpus.entries {
        for variant in &target.reference_variants {
            reference_variant_count += 1;
            let matching: &[&CatalogCoverageEntry] = coverage_index
                .get(&(
                    target.target_id.as_str(),
                    variant.version_constraint.as_str(),
                    variant.locale.as_str(),
                    architecture_rank(&variant.architecture),
                ))
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let positive = matching.iter().any(|coverage| {
                coverage.match_status == CatalogMatchStatus::CorrectExact
                    && coverage.cleanup_status == CatalogCleanupStatus::Passed
            });
            if positive {
                covered_variant_count += 1;
            } else {
                let reason = if matching.is_empty() {
                    "no measured coverage entry for this reference locale/architecture variant"
                        .into()
                } else {
                    format!(
                        "coverage entries do not combine correct exact matching with passed cleanup: {}",
                        matching
                            .iter()
                            .map(|coverage| format!(
                                "{} ({}/{})",
                                coverage.version,
                                catalog_match_status_name(coverage.match_status),
                                catalog_cleanup_status_name(coverage.cleanup_status)
                            ))
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                };
                missing_or_incomplete_variants.push(CatalogVariantGap {
                    target_id: target.target_id.clone(),
                    version_constraint: variant.version_constraint.clone(),
                    locale: variant.locale.clone(),
                    architecture: variant.architecture.clone(),
                    version: None,
                    reason,
                });
            }
        }
    }

    for coverage in &input.coverage {
        let positive = coverage.match_status == CatalogMatchStatus::CorrectExact
            && coverage.cleanup_status == CatalogCleanupStatus::Passed;
        if !positive {
            failing_coverage_entries.push(CatalogVariantGap {
                target_id: coverage.target_id.clone(),
                version_constraint: coverage.version_constraint.clone(),
                locale: coverage.locale.clone(),
                architecture: coverage.architecture.clone(),
                version: Some(coverage.version.clone()),
                reason: format!(
                    "match status {}, cleanup status {}",
                    catalog_match_status_name(coverage.match_status),
                    catalog_cleanup_status_name(coverage.cleanup_status)
                ),
            });
        }
    }

    if !missing_or_incomplete_variants.is_empty() {
        shortfalls.push(format!(
            "{} of {} reference variants lack positive exact-match and cleanup coverage",
            missing_or_incomplete_variants.len(),
            reference_variant_count
        ));
    }
    if !failing_coverage_entries.is_empty() {
        shortfalls.push(format!(
            "{} measured catalog coverage entries are not positive exact-match plus passed cleanup",
            failing_coverage_entries.len()
        ));
    }

    let match_report = match &input.match_report_path {
        Some(path) => {
            let full_path = repo_root.join(path);
            let report: MatchBenchmarkRun = read_json(&full_path)?;
            validate_benchmark_run(&report)
                .map_err(|error| AuditError::InvalidCatalog(error.to_string()))?;
            let incorrect_cases = report.benchmark.total_cases - report.benchmark.correct_cases;
            if incorrect_cases > 0
                || report.benchmark.false_positives > 0
                || report.benchmark.false_negatives > 0
                || !report.regressions.is_empty()
            {
                shortfalls.push(format!(
                    "match benchmark has {incorrect_cases} incorrect cases, {} false positives, {} false negatives, and {} regressions",
                    report.benchmark.false_positives,
                    report.benchmark.false_negatives,
                    report.regressions.len()
                ));
            }
            Some(CatalogMatchReportAudit {
                path: path.clone(),
                total_cases: report.benchmark.total_cases,
                correct_cases: report.benchmark.correct_cases,
                incorrect_cases,
                false_positives: report.benchmark.false_positives,
                false_negatives: report.benchmark.false_negatives,
                regressions: report.regressions.len(),
            })
        }
        None => {
            shortfalls.push("measured catalog match benchmark report is absent".into());
            None
        }
    };

    let cleanup_report = match &input.cleanup_report_path {
        Some(path) => {
            let full_path = repo_root.join(path);
            let report: CleanupBenchmarkRun = read_json(&full_path)?;
            validate_cleanup_benchmark_run(&report)
                .map_err(|error| AuditError::InvalidCatalog(error.to_string()))?;
            let failed_cases = report.benchmark.total_cases - report.benchmark.passed_cases;
            if failed_cases > 0 || !report.regressions.is_empty() {
                shortfalls.push(format!(
                    "cleanup benchmark has {failed_cases} failed cases and {} regressions",
                    report.regressions.len()
                ));
            }
            Some(CatalogCleanupReportAudit {
                path: path.clone(),
                total_cases: report.benchmark.total_cases,
                passed_cases: report.benchmark.passed_cases,
                failed_cases,
                regressions: report.regressions.len(),
            })
        }
        None => {
            shortfalls.push("measured cleanup benchmark report is absent".into());
            None
        }
    };

    if input.freshness_evidence_refs.is_empty() {
        shortfalls.push("catalog freshness and withdrawal evidence is absent".into());
    }

    Ok(CatalogAuditResult {
        corpus_path: input.corpus_path.clone(),
        corpus_target_count: corpus.entries.len(),
        reference_variant_count,
        covered_variant_count,
        coverage_entries: input.coverage.len(),
        match_report,
        cleanup_report,
        missing_or_incomplete_variants,
        failing_coverage_entries,
        shortfalls,
        freshness_evidence_refs: input.freshness_evidence_refs.clone(),
        notes: input.notes.clone(),
    })
}

fn validate_input(matrix: &[ParityMatrixRow], input: &ReleaseAuditInput) -> Result<(), AuditError> {
    let invalid = |detail: String| Err(AuditError::InvalidInput(detail));
    if input.schema_version != AUDIT_INPUT_SCHEMA_VERSION {
        return invalid(format!(
            "unsupported schema version {}; expected {}",
            input.schema_version, AUDIT_INPUT_SCHEMA_VERSION
        ));
    }
    require_text(&input.audit_id, "audit_id")?;
    validate_date(&input.generated_date, "generated_date")?;
    require_text(&input.candidate_version, "candidate_version")?;
    require_text(&input.candidate_label, "candidate_label")?;
    require_text(&input.reference.product, "reference.product")?;
    require_text(&input.reference.version, "reference.version")?;
    validate_date(&input.reference.checked_date, "reference.checked_date")?;
    if !input.reference.source_url.starts_with("https://") {
        return invalid("reference.source_url must be an HTTPS URL".into());
    }
    require_text(
        &input.reference.system_requirements,
        "reference.system_requirements",
    )?;

    let rows_by_id: BTreeMap<&str, &ParityMatrixRow> = matrix
        .iter()
        .map(|row| (row.test_id.as_str(), row))
        .collect();
    for row in matrix {
        if row.reference_version != input.reference.version {
            return invalid(format!(
                "matrix row {} uses reference version {}, but audit rechecked {}",
                row.test_id, row.reference_version, input.reference.version
            ));
        }
    }

    if input.required_platforms.is_empty() {
        return invalid("required_platforms must not be empty".into());
    }
    let mut required_cells = BTreeSet::new();
    for platform in &input.required_platforms {
        require_text(&platform.platform, "required platform")?;
        require_text(&platform.architecture, "required platform architecture")?;
        validate_optional_text(platform.notes.as_ref(), "required platform notes")?;
        if !required_cells.insert((platform.platform.clone(), platform.architecture.clone())) {
            return invalid(format!(
                "duplicate required platform cell {}/{}",
                platform.platform, platform.architecture
            ));
        }
    }

    let mut platform_result_cells = BTreeSet::new();
    for result in &input.platform_results {
        require_text(&result.platform, "platform result platform")?;
        require_text(&result.architecture, "platform result architecture")?;
        validate_optional_text(result.evidence_ref.as_ref(), "platform result evidence")?;
        validate_optional_text(result.notes.as_ref(), "platform result notes")?;
        let key = (result.platform.clone(), result.architecture.clone());
        if !required_cells.contains(&key) {
            return invalid(format!(
                "platform result {}/{} is not a required platform cell",
                result.platform, result.architecture
            ));
        }
        if !platform_result_cells.insert(key) {
            return invalid(format!(
                "duplicate platform result for {}/{}",
                result.platform, result.architecture
            ));
        }
        if result.status == PlatformInputStatus::Supported
            && result
                .evidence_ref
                .as_deref()
                .is_none_or(|value| value.trim().is_empty())
        {
            return invalid(format!(
                "supported platform result {}/{} requires evidence_ref",
                result.platform, result.architecture
            ));
        }
    }

    let mut evidence_ids = BTreeSet::new();
    for evidence in &input.row_evidence {
        require_text(&evidence.test_id, "row evidence test_id")?;
        validate_optional_text(
            evidence.reference_version.as_ref(),
            "row evidence reference_version",
        )?;
        validate_optional_text(
            evidence.matrix_platform.as_ref(),
            "row evidence matrix_platform",
        )?;
        validate_optional_text(evidence.os_product.as_ref(), "row evidence os_product")?;
        validate_optional_text(evidence.os_version.as_ref(), "row evidence os_version")?;
        validate_optional_text(evidence.architecture.as_ref(), "row evidence architecture")?;
        validate_optional_text(evidence.evidence_ref.as_ref(), "row evidence evidence_ref")?;
        validate_optional_text(evidence.notes.as_ref(), "row evidence notes")?;
        let Some(row) = rows_by_id.get(evidence.test_id.as_str()) else {
            return invalid(format!(
                "row evidence references unknown parity row {}",
                evidence.test_id
            ));
        };
        if !evidence_ids.insert(evidence.test_id.clone()) {
            return invalid(format!("duplicate row evidence for {}", evidence.test_id));
        }
        if evidence.status == EvidenceInputStatus::Verified {
            for (value, field) in [
                (&evidence.reference_version, "reference_version"),
                (&evidence.matrix_platform, "matrix_platform"),
                (&evidence.os_product, "os_product"),
                (&evidence.os_version, "os_version"),
                (&evidence.architecture, "architecture"),
                (&evidence.evidence_ref, "evidence_ref"),
            ] {
                if value.as_deref().is_none_or(|item| item.trim().is_empty()) {
                    return invalid(format!(
                        "verified row evidence {} requires {field}",
                        evidence.test_id
                    ));
                }
            }
            if evidence.reference_version.as_deref() != Some(input.reference.version.as_str()) {
                return invalid(format!(
                    "verified row evidence {} uses the wrong reference version",
                    evidence.test_id
                ));
            }
            if evidence.matrix_platform.as_deref() != Some(row.platform.as_str()) {
                return invalid(format!(
                    "verified row evidence {} does not match matrix platform {}",
                    evidence.test_id, row.platform
                ));
            }
        }
    }

    let mut defect_ids = BTreeSet::new();
    for defect in &input.critical_defects {
        require_text(&defect.id, "critical defect id")?;
        require_text(&defect.summary, "critical defect summary")?;
        validate_optional_text(defect.evidence_ref.as_ref(), "critical defect evidence")?;
        if !defect_ids.insert(defect.id.clone()) {
            return invalid(format!("duplicate critical defect {}", defect.id));
        }
        if defect.status == DefectStatus::Resolved
            && defect
                .evidence_ref
                .as_deref()
                .is_none_or(|value| value.trim().is_empty())
        {
            return invalid(format!(
                "resolved critical defect {} requires evidence_ref",
                defect.id
            ));
        }
    }

    let mut readiness_areas = BTreeSet::new();
    for assessment in &input.readiness {
        require_text(&assessment.notes, "readiness notes")?;
        validate_non_empty_refs(&assessment.evidence_refs, "readiness evidence_refs")?;
        if !readiness_areas.insert(assessment.area) {
            return invalid(format!("duplicate readiness area {:?}", assessment.area));
        }
        if assessment.status == ReadinessStatus::Ready && assessment.evidence_refs.is_empty() {
            return invalid(format!(
                "ready readiness area {:?} requires evidence_refs",
                assessment.area
            ));
        }
    }
    for area in REQUIRED_READINESS_AREAS {
        if !readiness_areas.contains(&area) {
            return invalid(format!("missing readiness area {area:?}"));
        }
    }
    if readiness_areas.len() != REQUIRED_READINESS_AREAS.len() {
        return invalid("duplicate readiness areas are present".into());
    }

    validate_repo_relative_path(&input.catalog.corpus_path, "catalog.corpus_path")?;
    if let Some(path) = &input.catalog.match_report_path {
        validate_repo_relative_path(path, "catalog.match_report_path")?;
    }
    if let Some(path) = &input.catalog.cleanup_report_path {
        validate_repo_relative_path(path, "catalog.cleanup_report_path")?;
    }
    validate_non_empty_refs(
        &input.catalog.freshness_evidence_refs,
        "catalog freshness evidence_refs",
    )?;
    validate_optional_text(input.catalog.notes.as_ref(), "catalog notes")?;
    let mut coverage_keys = BTreeSet::new();
    for coverage in &input.catalog.coverage {
        require_text(&coverage.target_id, "catalog coverage target_id")?;
        require_text(
            &coverage.version_constraint,
            "catalog coverage version_constraint",
        )?;
        require_text(&coverage.version, "catalog coverage version")?;
        require_text(&coverage.locale, "catalog coverage locale")?;
        validate_non_empty_refs(&coverage.evidence_refs, "catalog coverage evidence_refs")?;
        if coverage.evidence_refs.is_empty() {
            return invalid(format!(
                "catalog coverage {}/{} requires evidence_refs",
                coverage.target_id, coverage.version
            ));
        }
        let key = format!(
            "{}|{}|{}|{}|{:?}",
            coverage.target_id,
            coverage.version_constraint,
            coverage.version,
            coverage.locale,
            coverage.architecture
        );
        if !coverage_keys.insert(key) {
            return invalid(format!(
                "duplicate catalog coverage entry for {}/{}",
                coverage.target_id, coverage.version
            ));
        }
    }

    let mut difference_ids = BTreeSet::new();
    for difference in &input.known_differences {
        require_text(&difference.id, "known difference id")?;
        require_text(&difference.title, "known difference title")?;
        require_text(&difference.summary, "known difference summary")?;
        require_text(&difference.impact, "known difference impact")?;
        validate_non_empty_refs(&difference.evidence_refs, "known difference evidence_refs")?;
        if difference.evidence_refs.is_empty() {
            return invalid(format!(
                "known difference {} requires evidence_refs",
                difference.id
            ));
        }
        if !difference_ids.insert(difference.id.clone()) {
            return invalid(format!("duplicate known difference {}", difference.id));
        }
    }

    Ok(())
}

fn read_string(path: &Path) -> Result<String, AuditError> {
    fs::read_to_string(path).map_err(|source| AuditError::Read {
        path: display_path(path),
        source,
    })
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, AuditError> {
    let bytes = fs::read(path).map_err(|source| AuditError::Read {
        path: display_path(path),
        source,
    })?;
    serde_json::from_slice(&bytes).map_err(|source| AuditError::Json {
        path: display_path(path),
        source,
    })
}

fn write_bytes(path: &Path, bytes: &[u8]) -> Result<(), AuditError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|source| AuditError::Write {
            path: display_path(parent),
            source,
        })?;
    }
    fs::write(path, bytes).map_err(|source| AuditError::Write {
        path: display_path(path),
        source,
    })
}

fn display_path(path: &Path) -> String {
    path.display().to_string()
}

fn valid_test_id(test_id: &str) -> bool {
    test_id.len() == 6
        && test_id.starts_with("RP-")
        && test_id[3..]
            .chars()
            .all(|character| character.is_ascii_digit())
}

fn validate_date(value: &str, field: &str) -> Result<(), AuditError> {
    let bytes = value.as_bytes();
    let valid_shape = bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| index == 4 || index == 7 || byte.is_ascii_digit());
    if !valid_shape {
        return Err(AuditError::InvalidInput(format!(
            "{field} must use YYYY-MM-DD"
        )));
    }
    let year: u32 = value[0..4].parse().unwrap_or(0);
    let month: u32 = value[5..7].parse().unwrap_or(0);
    let day: u32 = value[8..10].parse().unwrap_or(0);
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    };
    if year == 0 || day == 0 || day > days {
        return Err(AuditError::InvalidInput(format!(
            "{field} must be a real calendar date"
        )));
    }
    Ok(())
}

fn require_text(value: &str, field: &str) -> Result<(), AuditError> {
    if value.trim().is_empty() {
        return Err(AuditError::InvalidInput(format!(
            "{field} must be non-empty"
        )));
    }
    Ok(())
}

fn validate_optional_text(value: Option<&String>, field: &str) -> Result<(), AuditError> {
    if value.is_some_and(|item| item.trim().is_empty()) {
        return Err(AuditError::InvalidInput(format!(
            "{field} must be non-empty when present"
        )));
    }
    Ok(())
}

fn validate_non_empty_refs(values: &[String], field: &str) -> Result<(), AuditError> {
    if values.iter().any(|value| value.trim().is_empty()) {
        return Err(AuditError::InvalidInput(format!(
            "{field} must not contain empty references"
        )));
    }
    Ok(())
}

fn validate_repo_relative_path(value: &str, field: &str) -> Result<(), AuditError> {
    require_text(value, field)?;
    let path = PathBuf::from(value);
    let windows_drive = value.len() >= 2 && value.as_bytes()[1] == b':';
    let has_parent = value.split(['/', '\\']).any(|part| part == "..");
    if path.is_absolute()
        || value.starts_with('/')
        || value.starts_with('\\')
        || windows_drive
        || has_parent
        || value.chars().any(char::is_control)
    {
        return Err(AuditError::InvalidInput(format!(
            "{field} must be a controlled repository-relative path"
        )));
    }
    Ok(())
}

fn md(value: &str) -> String {
    value.replace('|', "\\|").replace(['\r', '\n'], " ")
}

fn capability_status_name(status: CapabilityEvidenceStatus) -> &'static str {
    match status {
        CapabilityEvidenceStatus::ReferenceVerified => "reference-verified",
        CapabilityEvidenceStatus::MissingEvidence => "missing-evidence",
        CapabilityEvidenceStatus::Unverified => "unverified",
        CapabilityEvidenceStatus::Failed => "failed",
        CapabilityEvidenceStatus::Conflict => "conflict",
    }
}

fn platform_status_name(status: PlatformAuditStatus) -> &'static str {
    match status {
        PlatformAuditStatus::Supported => "supported",
        PlatformAuditStatus::Unsupported => "unsupported",
        PlatformAuditStatus::Unverified => "unverified",
        PlatformAuditStatus::MissingEvidence => "missing-evidence",
    }
}

fn readiness_area_name(area: ReadinessArea) -> &'static str {
    match area {
        ReadinessArea::Dependencies => "dependencies",
        ReadinessArea::Signing => "signing",
        ReadinessArea::Privacy => "privacy",
        ReadinessArea::CatalogBreadth => "catalog-breadth",
        ReadinessArea::Support => "support",
        ReadinessArea::Rollback => "rollback",
    }
}

fn readiness_status_name(status: ReadinessStatus) -> &'static str {
    match status {
        ReadinessStatus::Ready => "ready",
        ReadinessStatus::Partial => "partial",
        ReadinessStatus::NotReady => "not-ready",
        ReadinessStatus::Unverified => "unverified",
    }
}

fn catalog_match_status_name(status: CatalogMatchStatus) -> &'static str {
    match status {
        CatalogMatchStatus::CorrectExact => "correct-exact",
        CatalogMatchStatus::IncorrectMatch => "incorrect-match",
        CatalogMatchStatus::FalsePositive => "false-positive",
        CatalogMatchStatus::Ambiguous => "ambiguous",
        CatalogMatchStatus::Unmeasured => "unmeasured",
    }
}

fn catalog_cleanup_status_name(status: CatalogCleanupStatus) -> &'static str {
    match status {
        CatalogCleanupStatus::Passed => "passed",
        CatalogCleanupStatus::Failed => "failed",
        CatalogCleanupStatus::Unmeasured => "unmeasured",
    }
}

fn blocker_kind_name(kind: AuditBlockerKind) -> &'static str {
    match kind {
        AuditBlockerKind::CapabilityEvidence => "capability evidence",
        AuditBlockerKind::RequiredPlatform => "required platform",
        AuditBlockerKind::CriticalDefect => "critical defect",
        AuditBlockerKind::Readiness => "readiness",
        AuditBlockerKind::CatalogBreadth => "catalog breadth",
        AuditBlockerKind::KnownDifference => "known difference",
    }
}

fn defect_status_name(status: DefectStatus) -> &'static str {
    match status {
        DefectStatus::Open => "open",
        DefectStatus::Resolved => "resolved",
    }
}

fn difference_classification_name(classification: DifferenceClassification) -> &'static str {
    match classification {
        DifferenceClassification::IntentionalDifference => "intentional-difference",
        DifferenceClassification::DocumentedGap => "documented-gap",
        DifferenceClassification::Waiver => "waiver",
    }
}

fn difference_status_name(status: DifferenceStatus) -> &'static str {
    match status {
        DifferenceStatus::Accepted => "accepted",
        DifferenceStatus::Open => "open",
    }
}
