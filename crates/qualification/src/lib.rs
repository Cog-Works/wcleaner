use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub mod installer_lifecycle;
pub mod standard_uninstall;
use installer_lifecycle::InstallerLifecycle;
use standard_uninstall::StandardUninstall;

pub const QUALIFICATION_MATRIX_SCHEMA_VERSION: u32 = 1;
pub const QUALIFICATION_EVIDENCE_SCHEMA_VERSION: u32 = 1;
pub const QUALIFICATION_REPORT_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Error)]
pub enum QualificationError {
    #[error("invalid qualification matrix: {0}")]
    Matrix(String),
    #[error("invalid qualification evidence set `{set_id}`: {reason}")]
    Evidence { set_id: String, reason: String },
    #[error("invalid qualification evaluation input: {0}")]
    Evaluation(String),
}

pub type Result<T> = std::result::Result<T, QualificationError>;

fn matrix_error(message: impl Into<String>) -> QualificationError {
    QualificationError::Matrix(message.into())
}

fn evidence_error(
    set_id: &str,
    record_id: Option<&str>,
    message: impl Into<String>,
) -> QualificationError {
    let message = message.into();
    let reason = match record_id {
        Some(record_id) => format!("record `{record_id}`: {message}"),
        None => message,
    };
    QualificationError::Evidence {
        set_id: set_id.into(),
        reason,
    }
}

fn evaluation_error(message: impl Into<String>) -> QualificationError {
    QualificationError::Evaluation(message.into())
}

fn blank(value: &str) -> bool {
    value.trim().is_empty()
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && !value.starts_with('-')
        && !value.ends_with('-')
        && !value.contains("--")
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PlatformFamily {
    Client,
    Server,
}

impl PlatformFamily {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Server => "server",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub enum Architecture {
    #[serde(rename = "x86")]
    X86,
    #[serde(rename = "x64")]
    X64,
}

impl Architecture {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::X64 => "x64",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RollbackExpectation {
    Required,
    NotApplicable,
    IrreversibleByDesign,
}

impl RollbackExpectation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Required => "required",
            Self::NotApplicable => "not-applicable",
            Self::IrreversibleByDesign => "irreversible-by-design",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ScenarioDimension {
    pub id: String,
    pub label: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct QualificationPlatform {
    pub id: String,
    pub label: String,
    pub family: PlatformFamily,
    pub legacy: bool,
    pub required_for_acceptance: bool,
    pub host_architecture: Architecture,
    pub product_name_contains: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_build_number: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_build_number: Option<u64>,
    pub notes: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FeatureSuite {
    pub id: String,
    pub title: String,
    pub wc: String,
    pub github_issue: u32,
    pub destructive: bool,
    pub requires_performance_metrics: bool,
    pub rollback_expectation: RollbackExpectation,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mandatory_scenarios: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct QualificationMatrix {
    pub schema_version: u32,
    pub matrix_id: String,
    pub matrix_name: String,
    pub source: String,
    pub scenario_dimensions: Vec<ScenarioDimension>,
    pub platforms: Vec<QualificationPlatform>,
    pub suites: Vec<FeatureSuite>,
}

pub fn validate_matrix(matrix: &QualificationMatrix) -> Result<()> {
    if matrix.schema_version != QUALIFICATION_MATRIX_SCHEMA_VERSION {
        return Err(matrix_error(format!(
            "unsupported schema version {}; expected {QUALIFICATION_MATRIX_SCHEMA_VERSION}",
            matrix.schema_version
        )));
    }
    if !valid_id(&matrix.matrix_id) {
        return Err(matrix_error(format!(
            "matrix id `{}` is not lowercase kebab-case ASCII",
            matrix.matrix_id
        )));
    }
    if blank(&matrix.matrix_name) {
        return Err(matrix_error("matrix name is empty"));
    }
    if blank(&matrix.source) {
        return Err(matrix_error("matrix source is empty"));
    }
    if matrix.scenario_dimensions.is_empty() {
        return Err(matrix_error("at least one scenario dimension is required"));
    }
    let mut scenario_ids = BTreeSet::new();
    for dimension in &matrix.scenario_dimensions {
        if !valid_id(&dimension.id) {
            return Err(matrix_error(format!(
                "scenario dimension id `{}` is not lowercase kebab-case ASCII",
                dimension.id
            )));
        }
        if blank(&dimension.label) {
            return Err(matrix_error(format!(
                "scenario dimension `{}` has an empty label",
                dimension.id
            )));
        }
        if !scenario_ids.insert(dimension.id.as_str()) {
            return Err(matrix_error(format!(
                "duplicate scenario dimension `{}`",
                dimension.id
            )));
        }
    }

    if matrix.platforms.is_empty() {
        return Err(matrix_error("at least one platform is required"));
    }
    let mut platform_ids = BTreeSet::new();
    for platform in &matrix.platforms {
        if !valid_id(&platform.id) {
            return Err(matrix_error(format!(
                "platform id `{}` is not lowercase kebab-case ASCII",
                platform.id
            )));
        }
        if blank(&platform.label) {
            return Err(matrix_error(format!(
                "platform `{}` has an empty label",
                platform.id
            )));
        }
        if blank(&platform.product_name_contains) {
            return Err(matrix_error(format!(
                "platform `{}` must declare the expected observed product-name substring",
                platform.id
            )));
        }
        if let (Some(minimum), Some(maximum)) =
            (platform.min_build_number, platform.max_build_number)
            && minimum > maximum
        {
            return Err(matrix_error(format!(
                "platform `{}` has min_build_number greater than max_build_number",
                platform.id
            )));
        }
        if blank(&platform.notes) {
            return Err(matrix_error(format!(
                "platform `{}` must carry explicit scope notes",
                platform.id
            )));
        }
        if !platform_ids.insert(platform.id.as_str()) {
            return Err(matrix_error(format!(
                "duplicate platform `{}`",
                platform.id
            )));
        }
    }
    if !matrix.platforms.iter().any(|platform| platform.legacy) {
        return Err(matrix_error(
            "at least one legacy platform cell is required",
        ));
    }
    if !matrix
        .platforms
        .iter()
        .any(|platform| platform.required_for_acceptance)
    {
        return Err(matrix_error(
            "at least one platform must be required for acceptance",
        ));
    }

    if matrix.suites.is_empty() {
        return Err(matrix_error("at least one feature suite is required"));
    }
    let mut suite_ids = BTreeSet::new();
    for suite in &matrix.suites {
        if !valid_id(&suite.id) {
            return Err(matrix_error(format!(
                "suite id `{}` is not lowercase kebab-case ASCII",
                suite.id
            )));
        }
        if blank(&suite.title) {
            return Err(matrix_error(format!(
                "suite `{}` has an empty title",
                suite.id
            )));
        }
        if blank(&suite.wc) || !suite.wc.starts_with("WC-") {
            return Err(matrix_error(format!(
                "suite `{}` must name its WC tracking identifier",
                suite.id
            )));
        }
        if suite.github_issue == 0 {
            return Err(matrix_error(format!(
                "suite `{}` must name its GitHub tracking issue",
                suite.id
            )));
        }
        let mut mandatory_ids = BTreeSet::new();
        for scenario in &suite.mandatory_scenarios {
            if !scenario_ids.contains(scenario.as_str()) {
                return Err(matrix_error(format!(
                    "suite `{}` names unknown mandatory scenario `{}`",
                    suite.id, scenario
                )));
            }
            if !mandatory_ids.insert(scenario.as_str()) {
                return Err(matrix_error(format!(
                    "suite `{}` duplicates mandatory scenario `{}`",
                    suite.id, scenario
                )));
            }
        }
        if !suite_ids.insert(suite.id.as_str()) {
            return Err(matrix_error(format!("duplicate suite `{}`", suite.id)));
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvidenceClass {
    ResettableVm,
    PersistentValidationHost,
    CiRunner,
    DevelopmentHost,
    StaticAnalysis,
    Documentation,
}

impl EvidenceClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ResettableVm => "resettable-vm",
            Self::PersistentValidationHost => "persistent-validation-host",
            Self::CiRunner => "ci-runner",
            Self::DevelopmentHost => "development-host",
            Self::StaticAnalysis => "static-analysis",
            Self::Documentation => "documentation",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PlatformRelationship {
    Exact,
    Wow64,
    Surrogate,
    StaticTarget,
    Inferred,
}

impl PlatformRelationship {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Wow64 => "wow64",
            Self::Surrogate => "surrogate",
            Self::StaticTarget => "static-target",
            Self::Inferred => "inferred",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CellResult {
    Pass,
    Partial,
    Fail,
    Blocked,
    Waived,
    NotApplicable,
}

impl CellResult {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Partial => "partial",
            Self::Fail => "fail",
            Self::Blocked => "blocked",
            Self::Waived => "waived",
            Self::NotApplicable => "not-applicable",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ScenarioState {
    Pass,
    Fail,
    Blocked,
    NotRun,
    NotApplicable,
}

impl ScenarioState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Blocked => "blocked",
            Self::NotRun => "not-run",
            Self::NotApplicable => "not-applicable",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ObservedPlatform {
    pub product_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_number: Option<u64>,
    pub host_architecture: Architecture,
    pub process_architecture: Architecture,
    pub wow64: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EnvironmentEvidence {
    pub resettable_vm: bool,
    pub snapshot_restored: bool,
    pub synthetic_data_only: bool,
    pub destructive_operations: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm_instance_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_id: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MetricKind {
    Performance,
    Resource,
    Scale,
    Compatibility,
    Safety,
    Other,
}

impl MetricKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Performance => "performance",
            Self::Resource => "resource",
            Self::Scale => "scale",
            Self::Compatibility => "compatibility",
            Self::Safety => "safety",
            Self::Other => "other",
        }
    }

    pub fn counts_toward_platform_metrics(self) -> bool {
        matches!(self, Self::Performance | Self::Resource | Self::Scale)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct QualificationMetric {
    pub name: String,
    pub kind: MetricKind,
    pub value: f64,
    pub unit: String,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SafetyEvidence {
    pub protected_fixture_losses: u64,
    pub negative_control_failures: u64,
    pub expected_rollbacks: u64,
    pub completed_rollbacks: u64,
    pub cancellation_false_successes: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EvidenceRecord {
    pub evidence_id: String,
    pub suite_id: String,
    pub platform_id: String,
    pub result: CellResult,
    pub evidence_class: EvidenceClass,
    pub platform_relationship: PlatformRelationship,
    pub observed_at_epoch_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_platform: Option<ObservedPlatform>,
    pub environment: EnvironmentEvidence,
    pub source_refs: Vec<String>,
    pub metrics: Vec<QualificationMetric>,
    pub safety: SafetyEvidence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standard_uninstall: Option<Box<StandardUninstall>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installer_lifecycle: Option<Box<InstallerLifecycle>>,
    pub scenario_coverage: BTreeMap<String, ScenarioState>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub scenario_rationales: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_rationale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tested_revision: Option<String>,
    pub notes: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct QualificationEvidenceSet {
    pub schema_version: u32,
    pub evidence_set_id: String,
    pub title: String,
    pub generated_epoch_seconds: u64,
    pub records: Vec<EvidenceRecord>,
}

fn validate_observed_platform(
    set_id: &str,
    record: &EvidenceRecord,
    platform: &QualificationPlatform,
) -> Result<()> {
    let Some(observed) = &record.observed_platform else {
        if matches!(
            record.platform_relationship,
            PlatformRelationship::Exact
                | PlatformRelationship::Wow64
                | PlatformRelationship::Surrogate
        ) {
            return Err(evidence_error(
                set_id,
                Some(&record.evidence_id),
                "exact, WOW64, and surrogate evidence must identify the observed platform",
            ));
        }
        return Ok(());
    };

    if blank(&observed.product_name) {
        return Err(evidence_error(
            set_id,
            Some(&record.evidence_id),
            "observed platform product name is empty",
        ));
    }
    if observed.host_architecture == Architecture::X86
        && observed.process_architecture == Architecture::X64
    {
        return Err(evidence_error(
            set_id,
            Some(&record.evidence_id),
            "an x64 process cannot run on an x86 host architecture",
        ));
    }
    let expected_wow64 = observed.host_architecture == Architecture::X64
        && observed.process_architecture == Architecture::X86;
    if observed.wow64 != expected_wow64 {
        return Err(evidence_error(
            set_id,
            Some(&record.evidence_id),
            format!(
                "WOW64 flag is inconsistent with {} host / {} process architectures",
                observed.host_architecture.as_str(),
                observed.process_architecture.as_str()
            ),
        ));
    }

    match record.platform_relationship {
        PlatformRelationship::Exact => {
            if observed.host_architecture != platform.host_architecture {
                return Err(evidence_error(
                    set_id,
                    Some(&record.evidence_id),
                    format!(
                        "exact evidence for `{}` cannot use a {} host",
                        platform.id,
                        observed.host_architecture.as_str()
                    ),
                ));
            }
            if observed.process_architecture != platform.host_architecture || observed.wow64 {
                return Err(evidence_error(
                    set_id,
                    Some(&record.evidence_id),
                    "exact evidence must use the native process architecture for the platform cell",
                ));
            }
            if !observed
                .product_name
                .to_ascii_lowercase()
                .contains(&platform.product_name_contains.to_ascii_lowercase())
            {
                return Err(evidence_error(
                    set_id,
                    Some(&record.evidence_id),
                    format!(
                        "exact evidence product `{}` does not match platform expectation `{}`",
                        observed.product_name, platform.product_name_contains
                    ),
                ));
            }
            if let Some(build) = observed.build_number
                && (platform
                    .min_build_number
                    .is_some_and(|minimum| build < minimum)
                    || platform
                        .max_build_number
                        .is_some_and(|maximum| build > maximum))
            {
                return Err(evidence_error(
                    set_id,
                    Some(&record.evidence_id),
                    format!(
                        "exact evidence build {build} is outside the accepted range for platform `{}`",
                        platform.id
                    ),
                ));
            }
        }
        PlatformRelationship::Wow64 => {
            if observed.host_architecture != Architecture::X64
                || observed.process_architecture != Architecture::X86
                || !observed.wow64
            {
                return Err(evidence_error(
                    set_id,
                    Some(&record.evidence_id),
                    "WOW64 evidence must be an x86 process on an x64 host",
                ));
            }
        }
        PlatformRelationship::Surrogate
        | PlatformRelationship::StaticTarget
        | PlatformRelationship::Inferred => {}
    }
    Ok(())
}

fn validate_record(
    matrix: &QualificationMatrix,
    set_id: &str,
    record: &EvidenceRecord,
) -> Result<()> {
    if !valid_id(&record.evidence_id) {
        return Err(evidence_error(
            set_id,
            Some(&record.evidence_id),
            "evidence id is not lowercase kebab-case ASCII",
        ));
    }
    let Some(suite) = matrix
        .suites
        .iter()
        .find(|suite| suite.id == record.suite_id)
    else {
        return Err(evidence_error(
            set_id,
            Some(&record.evidence_id),
            format!("unknown suite `{}`", record.suite_id),
        ));
    };
    let Some(platform) = matrix
        .platforms
        .iter()
        .find(|platform| platform.id == record.platform_id)
    else {
        return Err(evidence_error(
            set_id,
            Some(&record.evidence_id),
            format!("unknown platform `{}`", record.platform_id),
        ));
    };
    if record.observed_at_epoch_seconds == 0 {
        return Err(evidence_error(
            set_id,
            Some(&record.evidence_id),
            "observed_at_epoch_seconds must be positive",
        ));
    }
    if blank(&record.notes) {
        return Err(evidence_error(
            set_id,
            Some(&record.evidence_id),
            "notes must explicitly state the evidence boundary",
        ));
    }
    if record.source_refs.is_empty() || record.source_refs.iter().any(|source| blank(source)) {
        return Err(evidence_error(
            set_id,
            Some(&record.evidence_id),
            "at least one non-empty source reference is required",
        ));
    }
    if matches!(
        record.result,
        CellResult::Blocked | CellResult::Waived | CellResult::NotApplicable
    ) && record.result_rationale.as_deref().is_none_or(blank)
    {
        return Err(evidence_error(
            set_id,
            Some(&record.evidence_id),
            "blocked, waived, and not-applicable results require an explicit rationale",
        ));
    }

    validate_observed_platform(set_id, record, platform)?;

    if record.evidence_class == EvidenceClass::ResettableVm
        && !(record.environment.resettable_vm
            && record.environment.snapshot_restored
            && record.environment.synthetic_data_only)
    {
        return Err(evidence_error(
            set_id,
            Some(&record.evidence_id),
            "resettable-vm evidence must be snapshot-restored and use synthetic data only",
        ));
    }
    if record.evidence_class == EvidenceClass::ResettableVm {
        for (field, value) in [
            (
                "vm_instance_id",
                record.environment.vm_instance_id.as_deref(),
            ),
            ("snapshot_id", record.environment.snapshot_id.as_deref()),
        ] {
            if value.is_none_or(blank) {
                return Err(evidence_error(
                    set_id,
                    Some(&record.evidence_id),
                    format!("resettable-vm evidence requires a non-empty {field}"),
                ));
            }
        }
    }
    if record.evidence_class != EvidenceClass::ResettableVm && record.environment.resettable_vm {
        return Err(evidence_error(
            set_id,
            Some(&record.evidence_id),
            "resettable_vm=true requires evidence_class `resettable-vm`",
        ));
    }

    let mut metric_names = BTreeSet::new();
    for metric in &record.metrics {
        if !valid_id(&metric.name) {
            return Err(evidence_error(
                set_id,
                Some(&record.evidence_id),
                format!(
                    "metric name `{}` is not lowercase kebab-case ASCII",
                    metric.name
                ),
            ));
        }
        if !metric_names.insert(metric.name.as_str()) {
            return Err(evidence_error(
                set_id,
                Some(&record.evidence_id),
                format!("duplicate metric `{}`", metric.name),
            ));
        }
        if !metric.value.is_finite() || metric.value < 0.0 {
            return Err(evidence_error(
                set_id,
                Some(&record.evidence_id),
                format!("metric `{}` must be finite and non-negative", metric.name),
            ));
        }
        if blank(&metric.unit) {
            return Err(evidence_error(
                set_id,
                Some(&record.evidence_id),
                format!("metric `{}` has an empty unit", metric.name),
            ));
        }
    }

    if record.safety.completed_rollbacks > record.safety.expected_rollbacks {
        return Err(evidence_error(
            set_id,
            Some(&record.evidence_id),
            "completed rollbacks cannot exceed expected rollbacks",
        ));
    }

    let expected_dimensions: BTreeSet<&str> = matrix
        .scenario_dimensions
        .iter()
        .map(|dimension| dimension.id.as_str())
        .collect();
    let actual_dimensions: BTreeSet<&str> = record
        .scenario_coverage
        .keys()
        .map(String::as_str)
        .collect();
    if actual_dimensions != expected_dimensions {
        return Err(evidence_error(
            set_id,
            Some(&record.evidence_id),
            format!(
                "scenario coverage must exactly match the matrix dimensions {:?}; got {:?}",
                expected_dimensions, actual_dimensions
            ),
        ));
    }
    for dimension in record.scenario_rationales.keys() {
        if !expected_dimensions.contains(dimension.as_str()) {
            return Err(evidence_error(
                set_id,
                Some(&record.evidence_id),
                format!("scenario rationale names unknown dimension `{dimension}`"),
            ));
        }
    }
    for (dimension, rationale) in &record.scenario_rationales {
        if blank(rationale) {
            return Err(evidence_error(
                set_id,
                Some(&record.evidence_id),
                format!("scenario rationale for `{dimension}` is empty"),
            ));
        }
    }
    for dimension in &matrix.scenario_dimensions {
        if record.scenario_coverage.get(&dimension.id) == Some(&ScenarioState::NotApplicable)
            && !record
                .scenario_rationales
                .get(&dimension.id)
                .is_some_and(|rationale| !blank(rationale))
        {
            return Err(evidence_error(
                set_id,
                Some(&record.evidence_id),
                format!(
                    "scenario `{}` is not-applicable without an explicit rationale",
                    dimension.id
                ),
            ));
        }
    }

    let standard = suite.wc == "WC-27" || suite.id == "wc27-standard-uninstall";
    let installer = suite.wc == "WC-73" || suite.id == "wc73-installer-self-removal";
    if record.result == CellResult::Pass {
        let mut failures = Vec::new();
        if standard && record.standard_uninstall.is_none() {
            failures.push(
                "WC-27 requires paired Safe, Moderate and Advanced standard_uninstall evidence"
                    .into(),
            );
        }
        if installer && record.installer_lifecycle.is_none() {
            failures.push(
                "WC-73 requires signed install, upgrade, repair, removal, and retention installer_lifecycle evidence"
                    .into(),
            );
        }
        if record.evidence_class != EvidenceClass::ResettableVm {
            failures.push(format!(
                "pass evidence must come from a resettable VM, not {}",
                record.evidence_class.as_str()
            ));
        }
        if !(record.environment.resettable_vm
            && record.environment.snapshot_restored
            && record.environment.synthetic_data_only)
        {
            failures.push(
                "pass evidence requires a restored snapshot and synthetic-only data".to_string(),
            );
        }
        if suite.destructive && !record.environment.destructive_operations {
            failures.push(
                "pass evidence for a destructive suite must explicitly record destructive operations in the resettable VM"
                    .to_string(),
            );
        }
        if record.platform_relationship != PlatformRelationship::Exact {
            failures.push(format!(
                "pass evidence must exactly target the platform cell, not {}",
                record.platform_relationship.as_str()
            ));
        }
        if record.observed_platform.is_none() {
            failures.push("pass evidence must identify the observed platform".to_string());
        } else if record
            .observed_platform
            .as_ref()
            .and_then(|observed| observed.build_number)
            .is_none()
        {
            failures.push(
                "pass evidence must identify the observed operating-system build number"
                    .to_string(),
            );
        }
        if record.tested_revision.as_deref().is_none_or(blank) {
            failures.push("pass evidence must identify the tested source revision".to_string());
        }
        for (field, value) in [
            (
                "vm_instance_id",
                record.environment.vm_instance_id.as_deref(),
            ),
            ("snapshot_id", record.environment.snapshot_id.as_deref()),
        ] {
            if value.is_none_or(blank) {
                failures.push(format!("pass evidence requires a non-empty {field}"));
            }
        }
        for dimension in &matrix.scenario_dimensions {
            let mandatory = suite.mandatory_scenarios.contains(&dimension.id);
            match record.scenario_coverage.get(&dimension.id) {
                Some(ScenarioState::Pass) => {}
                Some(ScenarioState::NotApplicable) if mandatory => failures.push(format!(
                    "mandatory scenario `{}` cannot be not-applicable",
                    dimension.id
                )),
                Some(ScenarioState::NotApplicable) => {}
                Some(state) => failures.push(format!(
                    "scenario `{}` is `{}`",
                    dimension.id,
                    state.as_str()
                )),
                None => failures.push(format!("scenario `{}` is missing", dimension.id)),
            }
        }
        if record.safety.protected_fixture_losses != 0 {
            failures.push("pass evidence cannot include protected fixture loss".to_string());
        }
        if record.safety.negative_control_failures != 0 {
            failures.push("pass evidence cannot include negative-control failures".to_string());
        }
        if record.safety.cancellation_false_successes != 0 {
            failures.push("pass evidence cannot include cancellation false successes".to_string());
        }
        if record.safety.completed_rollbacks != record.safety.expected_rollbacks {
            failures.push("pass evidence requires complete expected rollback".to_string());
        }
        match suite.rollback_expectation {
            RollbackExpectation::Required if record.safety.expected_rollbacks == 0 => {
                failures.push(format!(
                    "suite `{}` requires positive rollback evidence",
                    suite.id
                ));
            }
            RollbackExpectation::IrreversibleByDesign if record.safety.expected_rollbacks != 0 => {
                failures.push(format!(
                    "suite `{}` is irreversible by design and must not claim rollback",
                    suite.id
                ));
            }
            _ => {}
        }
        if suite.requires_performance_metrics
            && !record
                .metrics
                .iter()
                .any(|metric| metric.kind.counts_toward_platform_metrics() && metric.value > 0.0)
        {
            failures.push(format!(
                "suite `{}` requires at least one published performance, resource, or scale metric",
                suite.id
            ));
        }
        if !failures.is_empty() {
            return Err(evidence_error(
                set_id,
                Some(&record.evidence_id),
                format!("pass result is inconsistent: {}", failures.join("; ")),
            ));
        }
    }

    if let Some(comparison) = &record.standard_uninstall {
        if !standard {
            return Err(evidence_error(
                set_id,
                Some(&record.evidence_id),
                "standard_uninstall is only valid for WC-27",
            ));
        }
        comparison
            .validate(record)
            .map_err(|reason| evidence_error(set_id, Some(&record.evidence_id), reason))?;
    }
    if let Some(lifecycle) = &record.installer_lifecycle {
        if !installer {
            return Err(evidence_error(
                set_id,
                Some(&record.evidence_id),
                "installer_lifecycle is only valid for WC-73",
            ));
        }
        lifecycle
            .validate(record)
            .map_err(|reason| evidence_error(set_id, Some(&record.evidence_id), reason))?;
    }

    Ok(())
}

pub fn validate_evidence_set(
    matrix: &QualificationMatrix,
    evidence_set: &QualificationEvidenceSet,
) -> Result<()> {
    let set_id = evidence_set.evidence_set_id.as_str();
    if evidence_set.schema_version != QUALIFICATION_EVIDENCE_SCHEMA_VERSION {
        return Err(evidence_error(
            set_id,
            None,
            format!(
                "unsupported schema version {}; expected {QUALIFICATION_EVIDENCE_SCHEMA_VERSION}",
                evidence_set.schema_version
            ),
        ));
    }
    if !valid_id(set_id) {
        return Err(evidence_error(
            set_id,
            None,
            "evidence set id is not lowercase kebab-case ASCII",
        ));
    }
    if blank(&evidence_set.title) {
        return Err(evidence_error(set_id, None, "evidence set title is empty"));
    }
    if evidence_set.generated_epoch_seconds == 0 {
        return Err(evidence_error(
            set_id,
            None,
            "generated_epoch_seconds must be positive",
        ));
    }
    if evidence_set.records.is_empty() {
        return Err(evidence_error(
            set_id,
            None,
            "an evidence set must contain at least one record",
        ));
    }

    let mut evidence_ids = BTreeSet::new();
    let mut cells = BTreeSet::new();
    for record in &evidence_set.records {
        validate_record(matrix, set_id, record)?;
        if !evidence_ids.insert(record.evidence_id.as_str()) {
            return Err(evidence_error(
                set_id,
                Some(&record.evidence_id),
                "duplicate evidence id in the same set",
            ));
        }
        if !cells.insert((record.suite_id.as_str(), record.platform_id.as_str())) {
            return Err(evidence_error(
                set_id,
                Some(&record.evidence_id),
                format!(
                    "duplicate evidence for suite `{}` on platform `{}`; consolidate fragments into one current record",
                    record.suite_id, record.platform_id
                ),
            ));
        }
    }
    Ok(())
}

pub fn validate_evidence_sets(
    matrix: &QualificationMatrix,
    evidence_sets: &[QualificationEvidenceSet],
) -> Result<()> {
    validate_matrix(matrix)?;
    let mut evidence_ids = BTreeSet::new();
    let mut cells = BTreeSet::new();
    let mut set_ids = BTreeSet::new();
    for evidence_set in evidence_sets {
        validate_evidence_set(matrix, evidence_set)?;
        if !set_ids.insert(evidence_set.evidence_set_id.as_str()) {
            return Err(evaluation_error(format!(
                "duplicate evidence set id `{}`",
                evidence_set.evidence_set_id
            )));
        }
        for record in &evidence_set.records {
            if !evidence_ids.insert(record.evidence_id.as_str()) {
                return Err(evaluation_error(format!(
                    "duplicate evidence id `{}` across evidence sets",
                    record.evidence_id
                )));
            }
            if !cells.insert((record.suite_id.as_str(), record.platform_id.as_str())) {
                return Err(evaluation_error(format!(
                    "duplicate evidence for suite `{}` on platform `{}` across evidence sets",
                    record.suite_id, record.platform_id
                )));
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvaluatedCellResult {
    Pass,
    Partial,
    Fail,
    Blocked,
    Waived,
    NotApplicable,
    Missing,
}

impl EvaluatedCellResult {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Partial => "partial",
            Self::Fail => "fail",
            Self::Blocked => "blocked",
            Self::Waived => "waived",
            Self::NotApplicable => "not-applicable",
            Self::Missing => "missing",
        }
    }
}

impl From<CellResult> for EvaluatedCellResult {
    fn from(result: CellResult) -> Self {
        match result {
            CellResult::Pass => Self::Pass,
            CellResult::Partial => Self::Partial,
            CellResult::Fail => Self::Fail,
            CellResult::Blocked => Self::Blocked,
            CellResult::Waived => Self::Waived,
            CellResult::NotApplicable => Self::NotApplicable,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EvaluatedCell {
    pub suite_id: String,
    pub suite_title: String,
    pub platform_id: String,
    pub platform_label: String,
    pub legacy: bool,
    pub required_for_acceptance: bool,
    pub result: EvaluatedCellResult,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_class: Option<EvidenceClass>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_relationship: Option<PlatformRelationship>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_platform: Option<ObservedPlatform>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<EnvironmentEvidence>,
    pub metrics: Vec<QualificationMetric>,
    pub safety: SafetyEvidence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standard_uninstall: Option<Box<StandardUninstall>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installer_lifecycle: Option<Box<InstallerLifecycle>>,
    pub scenario_coverage: BTreeMap<String, ScenarioState>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub scenario_rationales: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_rationale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tested_revision: Option<String>,
    pub notes: String,
    pub source_refs: Vec<String>,
    pub gaps: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PlatformRollup {
    pub platform_id: String,
    pub platform_label: String,
    pub family: PlatformFamily,
    pub legacy: bool,
    pub required_for_acceptance: bool,
    pub total_cells: usize,
    pub pass_cells: usize,
    pub partial_cells: usize,
    pub fail_cells: usize,
    pub blocked_cells: usize,
    pub waived_cells: usize,
    pub not_applicable_cells: usize,
    pub missing_cells: usize,
    pub metric_count: usize,
    pub protected_fixture_losses: u64,
    pub negative_control_failures: u64,
    pub expected_rollbacks: u64,
    pub completed_rollbacks: u64,
    pub cancellation_false_successes: u64,
}

impl PlatformRollup {
    fn new(platform: &QualificationPlatform) -> Self {
        Self {
            platform_id: platform.id.clone(),
            platform_label: platform.label.clone(),
            family: platform.family,
            legacy: platform.legacy,
            required_for_acceptance: platform.required_for_acceptance,
            total_cells: 0,
            pass_cells: 0,
            partial_cells: 0,
            fail_cells: 0,
            blocked_cells: 0,
            waived_cells: 0,
            not_applicable_cells: 0,
            missing_cells: 0,
            metric_count: 0,
            protected_fixture_losses: 0,
            negative_control_failures: 0,
            expected_rollbacks: 0,
            completed_rollbacks: 0,
            cancellation_false_successes: 0,
        }
    }

    fn add(&mut self, cell: &EvaluatedCell) {
        self.total_cells += 1;
        match cell.result {
            EvaluatedCellResult::Pass => self.pass_cells += 1,
            EvaluatedCellResult::Partial => self.partial_cells += 1,
            EvaluatedCellResult::Fail => self.fail_cells += 1,
            EvaluatedCellResult::Blocked => self.blocked_cells += 1,
            EvaluatedCellResult::Waived => self.waived_cells += 1,
            EvaluatedCellResult::NotApplicable => self.not_applicable_cells += 1,
            EvaluatedCellResult::Missing => self.missing_cells += 1,
        }
        self.metric_count += cell.metrics.len();
        self.protected_fixture_losses += cell.safety.protected_fixture_losses;
        self.negative_control_failures += cell.safety.negative_control_failures;
        self.expected_rollbacks += cell.safety.expected_rollbacks;
        self.completed_rollbacks += cell.safety.completed_rollbacks;
        self.cancellation_false_successes += cell.safety.cancellation_false_successes;
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct QualificationSummary {
    pub total_cells: usize,
    pub required_cells: usize,
    pub legacy_required_cells: usize,
    pub explicit_required_cells: usize,
    pub missing_required_cells: usize,
    pub pass_required_cells: usize,
    pub pass_cells: usize,
    pub partial_cells: usize,
    pub fail_cells: usize,
    pub blocked_cells: usize,
    pub waived_cells: usize,
    pub not_applicable_cells: usize,
    pub missing_cells: usize,
    pub protected_fixture_losses: u64,
    pub negative_control_failures: u64,
    pub expected_rollbacks: u64,
    pub completed_rollbacks: u64,
    pub cancellation_false_successes: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct AcceptanceGates {
    pub all_required_cells_explicit: bool,
    pub all_required_cells_passed: bool,
    pub single_release_revision: bool,
    pub zero_protected_fixture_loss: bool,
    pub complete_expected_rollback: bool,
    pub explicit_legacy_results: bool,
    pub per_platform_metrics_published: bool,
    pub recovery_evidence_complete: bool,
    pub no_cancellation_false_success: bool,
    pub no_negative_control_failures: bool,
    pub acceptance_ready: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct QualificationReport {
    pub schema_version: u32,
    pub matrix_id: String,
    pub matrix_name: String,
    pub generated_epoch_seconds: u64,
    pub release_revision: Option<String>,
    pub evidence_set_ids: Vec<String>,
    pub summary: QualificationSummary,
    pub gates: AcceptanceGates,
    pub platforms: Vec<PlatformRollup>,
    pub cells: Vec<EvaluatedCell>,
}

fn evidence_gaps(
    matrix: &QualificationMatrix,
    suite: &FeatureSuite,
    record: &EvidenceRecord,
    release_revision: Option<&str>,
) -> Vec<String> {
    let mut gaps = Vec::new();
    if record.result != CellResult::Pass {
        gaps.push(format!(
            "cell result is `{}`; acceptance requires `pass`",
            record.result.as_str()
        ));
    }
    if record.evidence_class != EvidenceClass::ResettableVm {
        gaps.push(format!(
            "evidence class is `{}`, not a reset resettable VM",
            record.evidence_class.as_str()
        ));
    }
    if record.platform_relationship != PlatformRelationship::Exact {
        gaps.push(format!(
            "platform relationship is `{}`, not an exact target-platform run",
            record.platform_relationship.as_str()
        ));
    }
    if !(record.environment.resettable_vm
        && record.environment.snapshot_restored
        && record.environment.synthetic_data_only)
    {
        gaps.push(
            "environment is not proven as a snapshot-restored resettable VM using synthetic data only"
                .to_string(),
        );
    }
    for dimension in &matrix.scenario_dimensions {
        let mandatory = suite.mandatory_scenarios.contains(&dimension.id);
        match record.scenario_coverage.get(&dimension.id) {
            Some(ScenarioState::Pass) => {}
            Some(ScenarioState::NotApplicable) if mandatory => gaps.push(format!(
                "mandatory scenario `{}` cannot be not-applicable",
                dimension.id
            )),
            Some(ScenarioState::NotApplicable) => {}
            Some(state) => gaps.push(format!(
                "scenario `{}` is `{}`",
                dimension.id,
                state.as_str()
            )),
            None => gaps.push(format!("scenario `{}` is missing", dimension.id)),
        }
    }
    if record.result == CellResult::Pass {
        match release_revision {
            Some(expected) if record.tested_revision.as_deref() != Some(expected) => {
                gaps.push(format!(
                    "tested revision `{}` does not match target release revision `{expected}`",
                    record.tested_revision.as_deref().unwrap_or("missing")
                ));
            }
            None => gaps.push("no target release revision supplied".to_string()),
            _ => {}
        }
    }
    if record.safety.protected_fixture_losses != 0 {
        gaps.push(format!(
            "{} protected fixture loss(es) recorded",
            record.safety.protected_fixture_losses
        ));
    }
    if record.safety.negative_control_failures != 0 {
        gaps.push(format!(
            "{} negative-control failure(s) recorded",
            record.safety.negative_control_failures
        ));
    }
    if record.safety.cancellation_false_successes != 0 {
        gaps.push(format!(
            "{} cancellation false success(es) recorded",
            record.safety.cancellation_false_successes
        ));
    }
    if record.safety.completed_rollbacks != record.safety.expected_rollbacks {
        gaps.push(format!(
            "rollback completion is {}/{}",
            record.safety.completed_rollbacks, record.safety.expected_rollbacks
        ));
    }
    if suite.rollback_expectation == RollbackExpectation::Required
        && record.safety.expected_rollbacks == 0
    {
        gaps.push("suite requires positive rollback evidence".to_string());
    }
    if suite.rollback_expectation == RollbackExpectation::IrreversibleByDesign
        && record.safety.expected_rollbacks != 0
    {
        gaps.push("irreversible suite must not claim rollback evidence".to_string());
    }
    if suite.requires_performance_metrics
        && !record
            .metrics
            .iter()
            .any(|metric| metric.kind.counts_toward_platform_metrics() && metric.value > 0.0)
    {
        gaps.push("no performance, resource, or scale metrics published".to_string());
    }
    gaps
}

pub fn evaluate_qualification(
    matrix: &QualificationMatrix,
    evidence_sets: &[QualificationEvidenceSet],
    generated_epoch_seconds: u64,
    release_revision: Option<&str>,
) -> Result<QualificationReport> {
    validate_evidence_sets(matrix, evidence_sets)?;

    let mut by_cell = BTreeMap::new();
    for evidence_set in evidence_sets {
        for record in &evidence_set.records {
            by_cell.insert(
                (record.suite_id.as_str(), record.platform_id.as_str()),
                record,
            );
        }
    }

    let mut cells = Vec::new();
    let mut platforms = Vec::new();
    for platform in &matrix.platforms {
        let mut rollup = PlatformRollup::new(platform);
        for suite in &matrix.suites {
            let cell = if let Some(record) = by_cell.get(&(suite.id.as_str(), platform.id.as_str()))
            {
                EvaluatedCell {
                    suite_id: suite.id.clone(),
                    suite_title: suite.title.clone(),
                    platform_id: platform.id.clone(),
                    platform_label: platform.label.clone(),
                    legacy: platform.legacy,
                    required_for_acceptance: platform.required_for_acceptance,
                    result: record.result.into(),
                    evidence_id: Some(record.evidence_id.clone()),
                    evidence_class: Some(record.evidence_class),
                    platform_relationship: Some(record.platform_relationship),
                    observed_platform: record.observed_platform.clone(),
                    environment: Some(record.environment.clone()),
                    metrics: record.metrics.clone(),
                    safety: record.safety,
                    standard_uninstall: record.standard_uninstall.clone(),
                    installer_lifecycle: record.installer_lifecycle.clone(),
                    scenario_coverage: record.scenario_coverage.clone(),
                    scenario_rationales: record.scenario_rationales.clone(),
                    result_rationale: record.result_rationale.clone(),
                    tested_revision: record.tested_revision.clone(),
                    notes: record.notes.clone(),
                    source_refs: record.source_refs.clone(),
                    gaps: evidence_gaps(matrix, suite, record, release_revision),
                }
            } else {
                EvaluatedCell {
                    suite_id: suite.id.clone(),
                    suite_title: suite.title.clone(),
                    platform_id: platform.id.clone(),
                    platform_label: platform.label.clone(),
                    legacy: platform.legacy,
                    required_for_acceptance: platform.required_for_acceptance,
                    result: EvaluatedCellResult::Missing,
                    evidence_id: None,
                    evidence_class: None,
                    platform_relationship: None,
                    observed_platform: None,
                    environment: None,
                    metrics: Vec::new(),
                    safety: SafetyEvidence::default(),
                    standard_uninstall: None,
                    installer_lifecycle: None,
                    scenario_coverage: matrix
                        .scenario_dimensions
                        .iter()
                        .map(|dimension| (dimension.id.clone(), ScenarioState::NotRun))
                        .collect(),
                    scenario_rationales: BTreeMap::new(),
                    result_rationale: None,
                    tested_revision: None,
                    notes: "No evidence record has been published for this cell.".to_string(),
                    source_refs: Vec::new(),
                    gaps: vec!["no evidence record published".to_string()],
                }
            };
            rollup.add(&cell);
            cells.push(cell);
        }
        platforms.push(rollup);
    }

    let mut summary = QualificationSummary {
        total_cells: cells.len(),
        ..QualificationSummary::default()
    };
    for cell in &cells {
        if cell.required_for_acceptance {
            summary.required_cells += 1;
            if cell.legacy {
                summary.legacy_required_cells += 1;
            }
            if cell.result == EvaluatedCellResult::Missing {
                summary.missing_required_cells += 1;
            } else {
                summary.explicit_required_cells += 1;
            }
            if cell.result == EvaluatedCellResult::Pass {
                summary.pass_required_cells += 1;
            }
        }
        match cell.result {
            EvaluatedCellResult::Pass => summary.pass_cells += 1,
            EvaluatedCellResult::Partial => summary.partial_cells += 1,
            EvaluatedCellResult::Fail => summary.fail_cells += 1,
            EvaluatedCellResult::Blocked => summary.blocked_cells += 1,
            EvaluatedCellResult::Waived => summary.waived_cells += 1,
            EvaluatedCellResult::NotApplicable => summary.not_applicable_cells += 1,
            EvaluatedCellResult::Missing => summary.missing_cells += 1,
        }
        summary.protected_fixture_losses += cell.safety.protected_fixture_losses;
        summary.negative_control_failures += cell.safety.negative_control_failures;
        summary.expected_rollbacks += cell.safety.expected_rollbacks;
        summary.completed_rollbacks += cell.safety.completed_rollbacks;
        summary.cancellation_false_successes += cell.safety.cancellation_false_successes;
    }

    let required_cells = cells
        .iter()
        .filter(|cell| cell.required_for_acceptance)
        .collect::<Vec<_>>();
    let all_required_cells_explicit = required_cells
        .iter()
        .all(|cell| cell.result != EvaluatedCellResult::Missing);
    let all_required_cells_passed = required_cells
        .iter()
        .all(|cell| cell.result == EvaluatedCellResult::Pass);
    let explicit_legacy_results = cells
        .iter()
        .filter(|cell| cell.legacy)
        .all(|cell| cell.result != EvaluatedCellResult::Missing);
    let per_platform_metrics_published = required_cells.iter().all(|cell| {
        let requires_metrics = matrix
            .suites
            .iter()
            .find(|suite| suite.id == cell.suite_id)
            .is_some_and(|suite| suite.requires_performance_metrics);
        !requires_metrics
            || cell
                .metrics
                .iter()
                .any(|metric| metric.kind.counts_toward_platform_metrics() && metric.value > 0.0)
    });
    let recovery_dimensions = ["reboot", "cancellation", "failure-injection"];
    let recovery_evidence_complete = required_cells.iter().all(|cell| {
        let mandatory = matrix
            .suites
            .iter()
            .find(|suite| suite.id == cell.suite_id)
            .map(|suite| suite.mandatory_scenarios.as_slice())
            .unwrap_or(&[]);
        recovery_dimensions.iter().all(|dimension| {
            !matrix
                .scenario_dimensions
                .iter()
                .any(|candidate| candidate.id == *dimension)
                || if mandatory.iter().any(|scenario| scenario == dimension) {
                    cell.scenario_coverage.get(*dimension) == Some(&ScenarioState::Pass)
                } else {
                    matches!(
                        cell.scenario_coverage.get(*dimension),
                        Some(ScenarioState::Pass | ScenarioState::NotApplicable)
                    )
                }
        })
    });

    let single_release_revision = release_revision.is_some_and(|expected| {
        required_cells
            .iter()
            .filter(|cell| cell.result == EvaluatedCellResult::Pass)
            .all(|cell| cell.tested_revision.as_deref() == Some(expected))
    });
    let zero_protected_fixture_loss =
        all_required_cells_explicit && summary.protected_fixture_losses == 0;
    let complete_expected_rollback = all_required_cells_explicit
        && summary.expected_rollbacks > 0
        && summary.completed_rollbacks == summary.expected_rollbacks;
    let no_cancellation_false_success =
        all_required_cells_explicit && summary.cancellation_false_successes == 0;
    let no_negative_control_failures =
        all_required_cells_explicit && summary.negative_control_failures == 0;
    let acceptance_ready = all_required_cells_explicit
        && all_required_cells_passed
        && single_release_revision
        && zero_protected_fixture_loss
        && complete_expected_rollback
        && explicit_legacy_results
        && per_platform_metrics_published
        && recovery_evidence_complete
        && no_cancellation_false_success
        && no_negative_control_failures;

    Ok(QualificationReport {
        schema_version: QUALIFICATION_REPORT_SCHEMA_VERSION,
        matrix_id: matrix.matrix_id.clone(),
        matrix_name: matrix.matrix_name.clone(),
        generated_epoch_seconds,
        release_revision: release_revision.map(str::to_string),
        evidence_set_ids: evidence_sets
            .iter()
            .map(|set| set.evidence_set_id.clone())
            .collect(),
        summary,
        gates: AcceptanceGates {
            all_required_cells_explicit,
            all_required_cells_passed,
            single_release_revision,
            zero_protected_fixture_loss,
            complete_expected_rollback,
            explicit_legacy_results,
            per_platform_metrics_published,
            recovery_evidence_complete,
            no_cancellation_false_success,
            no_negative_control_failures,
            acceptance_ready,
        },
        platforms,
        cells,
    })
}

fn markdown_escape(value: &str) -> String {
    value.replace('|', "\\|").replace(['\r', '\n'], " ")
}

fn metric_value(value: f64) -> String {
    if value.fract() == 0.0 {
        format!("{value:.0}")
    } else {
        let mut rendered = format!("{value:.3}");
        while rendered.ends_with('0') {
            rendered.pop();
        }
        if rendered.ends_with('.') {
            rendered.pop();
        }
        rendered
    }
}

fn gate_status(value: bool) -> &'static str {
    if value { "pass" } else { "fail" }
}

fn result_label(cell: &EvaluatedCell) -> String {
    let mut label = cell.result.as_str().to_string();
    if let Some(relationship) = cell.platform_relationship
        && relationship != PlatformRelationship::Exact
    {
        label.push_str(&format!(" ({})", relationship.as_str()));
    }
    label
}

pub fn render_markdown_report(report: &QualificationReport) -> String {
    let mut output = String::new();
    writeln!(output, "# Cross-version qualification report").expect("write markdown");
    writeln!(output).expect("write markdown");
    writeln!(
        output,
        "Generated at epoch seconds `{}` from matrix `{}` ({}) and evidence set(s): {}.",
        report.generated_epoch_seconds,
        markdown_escape(&report.matrix_id),
        markdown_escape(&report.matrix_name),
        if report.evidence_set_ids.is_empty() {
            "none".to_string()
        } else {
            report
                .evidence_set_ids
                .iter()
                .map(|id| format!("`{id}`"))
                .collect::<Vec<_>>()
                .join(", ")
        }
    )
    .expect("write markdown");
    writeln!(
        output,
        "\nAcceptance ready: **{}**.",
        if report.gates.acceptance_ready {
            "yes"
        } else {
            "no"
        }
    )
    .expect("write markdown");

    writeln!(output, "\n## Acceptance gates\n").expect("write markdown");
    writeln!(output, "| Gate | Result | Detail |").expect("write markdown");
    writeln!(output, "| --- | --- | --- |").expect("write markdown");
    let gates = [
        (
            "All required cells explicit",
            report.gates.all_required_cells_explicit,
            format!(
                "{}/{} required cells have evidence records",
                report.summary.explicit_required_cells, report.summary.required_cells
            ),
        ),
        (
            "All required cells passed",
            report.gates.all_required_cells_passed,
            format!(
                "{}/{} required cells pass",
                report.summary.pass_required_cells, report.summary.required_cells
            ),
        ),
        (
            "Single release revision",
            report.gates.single_release_revision,
            match report.release_revision.as_deref() {
                Some(revision) => format!(
                    "all required passing cells must test target release revision `{revision}`"
                ),
                None => "no target release revision was supplied".to_string(),
            },
        ),
        (
            "Zero protected fixture loss",
            report.gates.zero_protected_fixture_loss,
            format!(
                "{} protected fixture loss(es) recorded; this gate is non-vacuous and also requires every required cell to be explicit",
                report.summary.protected_fixture_losses
            ),
        ),
        (
            "Complete expected rollback",
            report.gates.complete_expected_rollback,
            format!(
                "{}/{} expected rollbacks completed; this gate is non-vacuous and also requires every required cell to be explicit",
                report.summary.completed_rollbacks, report.summary.expected_rollbacks
            ),
        ),
        (
            "Explicit legacy results",
            report.gates.explicit_legacy_results,
            "every legacy cell retained in the matrix must have a record, even when optional, blocked, waived, or failed"
                .to_string(),
        ),
        (
            "Per-platform metrics published",
            report.gates.per_platform_metrics_published,
            "every required metrics-bearing cell must publish at least one positive performance, resource, or scale metric".to_string(),
        ),
        (
            "Recovery evidence complete",
            report.gates.recovery_evidence_complete,
            "reboot, cancellation, and failure injection must pass or be explicitly not applicable unless mandatory for the suite"
                .to_string(),
        ),
        (
            "No cancellation false success",
            report.gates.no_cancellation_false_success,
            format!(
                "{} false success(es) recorded; this gate is non-vacuous and also requires every required cell to be explicit",
                report.summary.cancellation_false_successes
            ),
        ),
        (
            "No negative-control failure",
            report.gates.no_negative_control_failures,
            format!(
                "{} negative-control failure(s) recorded; this gate is non-vacuous and also requires every required cell to be explicit",
                report.summary.negative_control_failures
            ),
        ),
    ];
    for (name, passed, detail) in gates {
        writeln!(
            output,
            "| {} | {} | {} |",
            name,
            gate_status(passed),
            markdown_escape(&detail)
        )
        .expect("write markdown");
    }

    writeln!(output, "\n## Platform rollup\n").expect("write markdown");
    writeln!(
        output,
        "| Platform | Family | Legacy | Pass | Partial | Fail | Blocked | Waived | N/A | Missing | Metrics | Protected loss | Rollback |"
    )
    .expect("write markdown");
    writeln!(
        output,
        "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |"
    )
    .expect("write markdown");
    for platform in &report.platforms {
        writeln!(
            output,
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {}/{} |",
            markdown_escape(&platform.platform_label),
            platform.family.as_str(),
            platform.legacy,
            platform.pass_cells,
            platform.partial_cells,
            platform.fail_cells,
            platform.blocked_cells,
            platform.waived_cells,
            platform.not_applicable_cells,
            platform.missing_cells,
            platform.metric_count,
            platform.protected_fixture_losses,
            platform.completed_rollbacks,
            platform.expected_rollbacks
        )
        .expect("write markdown");
    }

    let legacy_platforms = report
        .platforms
        .iter()
        .filter(|platform| platform.legacy)
        .collect::<Vec<_>>();
    if !legacy_platforms.is_empty() {
        writeln!(output, "\n## Explicit legacy cell results\n").expect("write markdown");
        writeln!(
            output,
            "Each value is the curated evidence result. A parenthesized relationship such as `surrogate` or `static-target` is explicit qualification evidence but cannot count as a passing exact-platform VM run.\n"
        )
        .expect("write markdown");
        write!(output, "| Suite |").expect("write markdown");
        for platform in &legacy_platforms {
            write!(output, " {} |", markdown_escape(&platform.platform_label))
                .expect("write markdown");
        }
        writeln!(output).expect("write markdown");
        write!(output, "| --- |").expect("write markdown");
        for _ in &legacy_platforms {
            write!(output, " --- |").expect("write markdown");
        }
        writeln!(output).expect("write markdown");

        let mut suite_order = Vec::new();
        for cell in &report.cells {
            if !suite_order.contains(&cell.suite_id) {
                suite_order.push(cell.suite_id.clone());
            }
        }
        for suite_id in suite_order {
            let suite_title = report
                .cells
                .iter()
                .find(|cell| cell.suite_id == suite_id)
                .map(|cell| cell.suite_title.as_str())
                .unwrap_or(suite_id.as_str());
            write!(
                output,
                "| {} |",
                markdown_escape(&format!("{suite_title} (`{suite_id}`)"))
            )
            .expect("write markdown");
            for platform in &legacy_platforms {
                let cell = report.cells.iter().find(|cell| {
                    cell.suite_id == suite_id && cell.platform_id == platform.platform_id
                });
                let value = cell
                    .map(result_label)
                    .unwrap_or_else(|| "missing".to_string());
                write!(output, " {} |", markdown_escape(&value)).expect("write markdown");
            }
            writeln!(output).expect("write markdown");
        }
    }

    for cell in &report.cells {
        if let Some(comparison) = &cell.standard_uninstall {
            comparison.render(&cell.platform_label, &mut output);
        }
        if let Some(lifecycle) = &cell.installer_lifecycle {
            lifecycle.render(&cell.platform_label, &mut output);
        }
    }

    writeln!(output, "\n## Per-platform metrics\n").expect("write markdown");
    let mut any_metrics = false;
    for platform in &report.platforms {
        let cells_with_metrics = report
            .cells
            .iter()
            .filter(|cell| cell.platform_id == platform.platform_id && !cell.metrics.is_empty())
            .collect::<Vec<_>>();
        if cells_with_metrics.is_empty() {
            continue;
        }
        any_metrics = true;
        writeln!(
            output,
            "### {}\n",
            markdown_escape(&platform.platform_label)
        )
        .expect("write markdown");
        writeln!(
            output,
            "| Suite | Metric | Kind | Value | Unit | Evidence class | Relationship | Evidence |"
        )
        .expect("write markdown");
        writeln!(output, "| --- | --- | --- | ---: | --- | --- | --- | --- |")
            .expect("write markdown");
        for cell in cells_with_metrics {
            for metric in &cell.metrics {
                writeln!(
                    output,
                    "| {} | {} | {} | {} | {} | {} | {} | {} |",
                    markdown_escape(&cell.suite_title),
                    markdown_escape(&metric.name),
                    metric.kind.as_str(),
                    metric_value(metric.value),
                    markdown_escape(&metric.unit),
                    cell.evidence_class
                        .map(|class| class.as_str())
                        .unwrap_or("missing"),
                    cell.platform_relationship
                        .map(|relationship| relationship.as_str())
                        .unwrap_or("missing"),
                    markdown_escape(cell.evidence_id.as_deref().unwrap_or("missing"))
                )
                .expect("write markdown");
            }
        }
        writeln!(output).expect("write markdown");
    }
    if !any_metrics {
        writeln!(output, "No metrics have been published.\n").expect("write markdown");
    }

    writeln!(
        output,
        "\n## Detailed cell results and qualification gaps\n"
    )
    .expect("write markdown");
    writeln!(
        output,
        "The gap list is deliberately repetitive: it is the machine-generated checklist a VM run must close before a cell can be marked `pass`.\n"
    )
    .expect("write markdown");
    writeln!(output, "| Platform | Suite | Result | Evidence | Gaps |").expect("write markdown");
    writeln!(output, "| --- | --- | --- | --- | --- |").expect("write markdown");
    for cell in &report.cells {
        writeln!(
            output,
            "| {} | {} | {} | {} | {} |",
            markdown_escape(&cell.platform_label),
            markdown_escape(&cell.suite_title),
            markdown_escape(&result_label(cell)),
            markdown_escape(cell.evidence_id.as_deref().unwrap_or("missing")),
            markdown_escape(&cell.gaps.join("; "))
        )
        .expect("write markdown");
    }

    writeln!(
        output,
        "\nScenario states are `pass`, `fail`, `blocked`, `not-run`, or `not-applicable`. A `not-applicable` state is valid only when the evidence record carries an explicit rationale. This report is evidence aggregation, not a parity claim."
    )
    .expect("write markdown");
    output
}
