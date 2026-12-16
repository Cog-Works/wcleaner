use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use fs2::FileExt as _;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use wcleaner_catalog::CatalogSigningKey;
use wcleaner_catalog_matching::{
    CatalogMatchOutcome, CatalogMatcher, InstalledProgramQuery, MatchRecommendation,
};
use wcleaner_catalog_pipeline::{
    CatalogProductionManifest, PublishedStaticCatalog, publish_static_catalog_with_compression,
    validate_manifest,
};
use wcleaner_tracing::TraceArchitecture;

pub const COMPARISON_CORPUS_SCHEMA_VERSION: u32 = 1;
pub const BENCHMARK_CASE_SET_SCHEMA_VERSION: u32 = 1;
pub const BENCHMARK_RUN_SCHEMA_VERSION: u32 = 1;
pub const CLEANUP_OBSERVATION_SET_SCHEMA_VERSION: u32 = 1;
pub const CLEANUP_BENCHMARK_RUN_SCHEMA_VERSION: u32 = 1;
pub const MAINTENANCE_PLAN_SCHEMA_VERSION: u32 = 1;
pub const MAINTENANCE_STATE_SCHEMA_VERSION: u32 = 1;
pub const REQUIRED_COMPARISON_TARGET_COUNT: usize = 50;
pub const MINIMUM_LONG_TAIL_TARGETS: usize = 10;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CorpusTier {
    Core,
    Extended,
    LongTail,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AcquisitionChannel {
    VendorArchive,
    VendorCdn,
    MicrosoftStore,
    ManualLicense,
    PackageManager,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReferenceVariant {
    pub version_constraint: String,
    pub locale: String,
    pub architecture: TraceArchitecture,
    pub acquisition_channel: AcquisitionChannel,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ComparisonTarget {
    pub target_id: String,
    pub product_name: String,
    pub publisher: String,
    pub category: String,
    pub tier: CorpusTier,
    pub reference_variants: Vec<ReferenceVariant>,
    pub rationale: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ComparisonCorpus {
    pub schema_version: u32,
    pub corpus_id: String,
    pub generated_epoch_seconds: u64,
    pub entries: Vec<ComparisonTarget>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MatchOutcomeKind {
    Exact,
    Ambiguous,
    Mismatched,
    Revoked,
    NoMatch,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkCase {
    pub case_id: String,
    pub target_id: String,
    pub tier: CorpusTier,
    pub query: InstalledProgramQuery,
    pub expected: MatchOutcomeKind,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkCaseSet {
    pub schema_version: u32,
    pub cases: Vec<BenchmarkCase>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MatchBenchmarkRun {
    pub schema_version: u32,
    pub benchmark: MatchBenchmarkReport,
    pub regressions: Vec<BenchmarkRegression>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MatchCaseResult {
    pub case_id: String,
    pub target_id: String,
    pub tier: CorpusTier,
    pub version: String,
    pub expected: MatchOutcomeKind,
    pub actual: MatchOutcomeKind,
    pub correct: bool,
    pub false_positive: bool,
    pub false_negative: bool,
    pub recommendation: MatchRecommendation,
    pub explanations: Vec<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct MatchVersionStats {
    pub version: String,
    pub total: usize,
    pub correct: usize,
    pub misses: usize,
    pub false_positives: usize,
    pub false_negatives: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MatchTierStats {
    pub tier: CorpusTier,
    pub total: usize,
    pub correct: usize,
    pub misses: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MatchBenchmarkReport {
    pub total_cases: usize,
    pub correct_cases: usize,
    pub false_positives: usize,
    pub false_negatives: usize,
    pub cases: Vec<MatchCaseResult>,
    pub per_version: Vec<MatchVersionStats>,
    pub per_tier: Vec<MatchTierStats>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BenchmarkRegressionKind {
    OutcomeChanged,
    MissingCurrentCase,
}

fn default_regression_kind() -> BenchmarkRegressionKind {
    BenchmarkRegressionKind::OutcomeChanged
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkRegression {
    pub case_id: String,
    pub target_id: String,
    pub version: String,
    #[serde(default = "default_regression_kind")]
    pub kind: BenchmarkRegressionKind,
    pub baseline_actual: MatchOutcomeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_actual: Option<MatchOutcomeKind>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CleanupObservationSet {
    pub schema_version: u32,
    pub observations: Vec<CleanupObservation>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CleanupObservation {
    pub case_id: String,
    pub target_id: String,
    pub tier: CorpusTier,
    pub version: String,
    pub expected_residual_count: usize,
    pub actual_residual_count: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CleanupCaseResult {
    pub case_id: String,
    pub target_id: String,
    pub tier: CorpusTier,
    pub version: String,
    pub expected_residual_count: usize,
    pub actual_residual_count: usize,
    pub passed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CleanupFailure {
    pub case_id: String,
    pub target_id: String,
    pub version: String,
    pub expected_residual_count: usize,
    pub actual_residual_count: usize,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CleanupVersionStats {
    pub version: String,
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CleanupTierStats {
    pub tier: CorpusTier,
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CleanupRegressionKind {
    PassedToFailed,
    MissingCurrentCase,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CleanupBenchmarkRegression {
    pub case_id: String,
    pub target_id: String,
    pub version: String,
    pub kind: CleanupRegressionKind,
    pub baseline_expected_residual_count: usize,
    pub baseline_actual_residual_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_expected_residual_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_actual_residual_count: Option<usize>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CleanupBenchmarkReport {
    pub total_cases: usize,
    pub passed_cases: usize,
    pub pass_rate_basis_points: u32,
    pub cases: Vec<CleanupCaseResult>,
    pub failures: Vec<CleanupFailure>,
    pub per_version: Vec<CleanupVersionStats>,
    pub per_tier: Vec<CleanupTierStats>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CleanupBenchmarkRun {
    pub schema_version: u32,
    pub benchmark: CleanupBenchmarkReport,
    pub regressions: Vec<CleanupBenchmarkRegression>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CatalogMaintenancePolicy {
    pub refresh_after_seconds: u64,
    pub withdraw_after_seconds: u64,
    pub max_consecutive_refresh_failures: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CatalogRecordMaintenanceState {
    pub record_id: String,
    pub last_successful_capture_epoch_seconds: u64,
    pub consecutive_refresh_failures: u32,
    pub withdrawn: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MaintenanceAction {
    Current,
    RefreshDue,
    WithdrawalReview,
    Withdraw,
    AlreadyWithdrawn,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MaintenanceDecision {
    pub record_id: String,
    pub action: MaintenanceAction,
    pub reason: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct MaintenanceActionCounts {
    pub current: usize,
    pub refresh_due: usize,
    pub withdrawal_review: usize,
    pub withdraw: usize,
    pub already_withdrawn: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CatalogMaintenancePlan {
    pub schema_version: u32,
    pub generated_epoch_seconds: u64,
    pub policy: CatalogMaintenancePolicy,
    pub decisions: Vec<MaintenanceDecision>,
    pub action_counts: MaintenanceActionCounts,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CatalogRefreshEvidence {
    pub consecutive_refresh_failures: u32,
    pub last_success_epoch_seconds: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CatalogRecordRefreshState {
    pub record_id: String,
    pub consecutive_refresh_failures: u32,
    pub last_attempt_epoch_seconds: Option<u64>,
    pub last_success_epoch_seconds: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CatalogMaintenanceState {
    pub schema_version: u32,
    pub records: Vec<CatalogRecordRefreshState>,
}

pub struct CatalogMaintenanceStateLock {
    file: File,
}

pub struct MaintenanceWithdrawalPublishConfig<'a> {
    pub output_root: &'a Path,
    pub key_id: &'a str,
    pub signing_key: &'a CatalogSigningKey,
    pub compress_bundle: bool,
    pub expires_after_seconds: u64,
}

#[derive(Debug)]
pub struct MaintenanceWithdrawalPublishOutcome {
    pub plan: CatalogMaintenancePlan,
    pub updated_manifest: Option<CatalogProductionManifest>,
    pub published: Option<PublishedStaticCatalog>,
}

impl Drop for CatalogMaintenanceStateLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

pub struct CatalogBenchmarkBaselineLock {
    file: File,
}

impl Drop for CatalogBenchmarkBaselineLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

#[derive(Debug, Error)]
pub enum BenchmarkError {
    #[error("invalid comparison corpus: {0}")]
    InvalidCorpus(String),
    #[error("invalid benchmark case set: {0}")]
    InvalidBenchmarkCases(String),
    #[error("invalid benchmark run: {0}")]
    InvalidBenchmarkRun(String),
    #[error("invalid cleanup observation set: {0}")]
    InvalidCleanupObservations(String),
    #[error("invalid cleanup benchmark run: {0}")]
    InvalidCleanupBenchmarkRun(String),
    #[error("invalid catalog maintenance policy: {0}")]
    InvalidMaintenancePolicy(String),
    #[error("invalid catalog maintenance input: {0}")]
    InvalidMaintenanceInput(String),
    #[error("catalog maintenance state update is already in progress")]
    MaintenanceStateUpdateInProgress,
    #[error("catalog benchmark baseline update is already in progress")]
    BenchmarkBaselineUpdateInProgress,
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Pipeline(#[from] wcleaner_catalog_pipeline::PipelineError),
}

pub fn validate_comparison_corpus(corpus: &ComparisonCorpus) -> Result<(), BenchmarkError> {
    let invalid = |detail: &str| BenchmarkError::InvalidCorpus(detail.into());
    if corpus.schema_version != COMPARISON_CORPUS_SCHEMA_VERSION {
        return Err(invalid("unsupported comparison corpus schema"));
    }
    if corpus.corpus_id.trim().is_empty() {
        return Err(invalid("corpus id must be non-empty"));
    }
    if corpus.entries.len() < REQUIRED_COMPARISON_TARGET_COUNT {
        return Err(invalid(
            "comparison corpus must contain at least 50 targets",
        ));
    }
    let mut ids = BTreeSet::new();
    let mut categories = BTreeSet::new();
    let mut long_tail = 0usize;
    for entry in &corpus.entries {
        if !ids.insert(entry.target_id.clone()) {
            return Err(invalid("duplicate comparison target id"));
        }
        if entry.target_id.trim().is_empty()
            || entry.product_name.trim().is_empty()
            || entry.publisher.trim().is_empty()
            || entry.category.trim().is_empty()
            || entry.rationale.trim().is_empty()
        {
            return Err(invalid(
                "comparison target identity and rationale must be non-empty",
            ));
        }
        if entry.reference_variants.is_empty() {
            return Err(invalid("comparison target requires reference variants"));
        }
        categories.insert(entry.category.clone());
        if entry.tier == CorpusTier::LongTail {
            long_tail += 1;
        }
        let mut variants = BTreeSet::new();
        for variant in &entry.reference_variants {
            if variant.version_constraint.trim().is_empty() || variant.locale.trim().is_empty() {
                return Err(invalid(
                    "reference variants require version constraint and locale",
                ));
            }
            variants.insert(format!(
                "{}|{}|{:?}|{:?}",
                variant.version_constraint,
                variant.locale,
                variant.architecture,
                variant.acquisition_channel
            ));
        }
        if variants.len() != entry.reference_variants.len() {
            return Err(invalid("reference variants must be unique"));
        }
    }
    if long_tail < MINIMUM_LONG_TAIL_TARGETS {
        return Err(invalid(
            "comparison corpus requires at least ten long-tail targets",
        ));
    }
    if categories.len() < 8 {
        return Err(invalid(
            "comparison corpus must span at least eight categories",
        ));
    }
    Ok(())
}

pub fn validate_benchmark_cases(case_set: &BenchmarkCaseSet) -> Result<(), BenchmarkError> {
    if case_set.schema_version != BENCHMARK_CASE_SET_SCHEMA_VERSION {
        return Err(BenchmarkError::InvalidBenchmarkCases(
            "unsupported benchmark case-set schema".into(),
        ));
    }
    if case_set.cases.is_empty() {
        return Err(BenchmarkError::InvalidBenchmarkCases(
            "benchmark case set must not be empty".into(),
        ));
    }
    let mut ids = BTreeSet::new();
    for case in &case_set.cases {
        if case.case_id.trim().is_empty()
            || case.target_id.trim().is_empty()
            || case.query.display_name.trim().is_empty()
        {
            return Err(BenchmarkError::InvalidBenchmarkCases(
                "benchmark cases require case id, target id, and display name".into(),
            ));
        }
        if !ids.insert(case.case_id.clone()) {
            return Err(BenchmarkError::InvalidBenchmarkCases(
                "duplicate benchmark case id".into(),
            ));
        }
    }
    Ok(())
}

pub fn validate_match_benchmark_report(
    report: &MatchBenchmarkReport,
) -> Result<(), BenchmarkError> {
    let invalid = |detail: &str| BenchmarkError::InvalidBenchmarkRun(detail.into());
    if report.cases.is_empty() {
        return Err(invalid(
            "benchmark baseline must contain at least one case; empty coverage cannot be accepted",
        ));
    }
    let mut case_ids = BTreeSet::new();
    for case in &report.cases {
        if case.case_id.trim().is_empty()
            || case.target_id.trim().is_empty()
            || case.version.trim().is_empty()
        {
            return Err(invalid(
                "benchmark cases require case id, target id, and version evidence",
            ));
        }
        if !case_ids.insert(case.case_id.clone()) {
            return Err(invalid("duplicate benchmark result case id"));
        }
        if case.correct != (case.expected == case.actual) {
            return Err(invalid(
                "benchmark case correctness disagrees with its outcomes",
            ));
        }
        if case.false_positive
            != (case.actual == MatchOutcomeKind::Exact && case.expected != MatchOutcomeKind::Exact)
        {
            return Err(invalid(
                "benchmark case false-positive flag disagrees with its outcomes",
            ));
        }
        if case.false_negative
            != (case.expected == MatchOutcomeKind::Exact && case.actual != MatchOutcomeKind::Exact)
        {
            return Err(invalid(
                "benchmark case false-negative flag disagrees with its outcomes",
            ));
        }
    }
    if summarize_match_results(report.cases.clone()) != *report {
        return Err(invalid(
            "benchmark totals or per-version/per-tier statistics do not match case results",
        ));
    }
    Ok(())
}

pub fn validate_benchmark_run(run: &MatchBenchmarkRun) -> Result<(), BenchmarkError> {
    let invalid = |detail: &str| BenchmarkError::InvalidBenchmarkRun(detail.into());
    if run.schema_version != BENCHMARK_RUN_SCHEMA_VERSION {
        return Err(invalid("unsupported benchmark run schema"));
    }
    validate_match_benchmark_report(&run.benchmark)?;
    let mut regression_ids = BTreeSet::new();
    for regression in &run.regressions {
        if regression.case_id.trim().is_empty()
            || regression.target_id.trim().is_empty()
            || regression.version.trim().is_empty()
        {
            return Err(invalid(
                "benchmark regressions require case id, target id, and version evidence",
            ));
        }
        if !regression_ids.insert(regression.case_id.clone()) {
            return Err(invalid("duplicate benchmark regression case id"));
        }
        match regression.kind {
            BenchmarkRegressionKind::MissingCurrentCase => {
                if regression.current_actual.is_some() {
                    return Err(invalid(
                        "missing-current-case regressions must not invent a current outcome",
                    ));
                }
            }
            BenchmarkRegressionKind::OutcomeChanged => {
                if regression.current_actual.is_none()
                    || regression.current_actual == Some(regression.baseline_actual)
                {
                    return Err(invalid(
                        "outcome-changed regressions require a different current outcome",
                    ));
                }
            }
        }
    }
    Ok(())
}

pub fn validate_cleanup_observation_set(
    observation_set: &CleanupObservationSet,
) -> Result<(), BenchmarkError> {
    let invalid = |detail: &str| BenchmarkError::InvalidCleanupObservations(detail.into());
    if observation_set.schema_version != CLEANUP_OBSERVATION_SET_SCHEMA_VERSION {
        return Err(invalid("unsupported cleanup observation-set schema"));
    }
    if observation_set.observations.is_empty() {
        return Err(invalid(
            "cleanup observation set must not be empty; empty coverage cannot be measured",
        ));
    }
    let mut case_ids = BTreeSet::new();
    for observation in &observation_set.observations {
        if observation.case_id.trim().is_empty()
            || observation.target_id.trim().is_empty()
            || observation.version.trim().is_empty()
        {
            return Err(invalid(
                "cleanup observations require case id, target id, and exact version evidence",
            ));
        }
        if !case_ids.insert(observation.case_id.clone()) {
            return Err(invalid("duplicate cleanup case id"));
        }
    }
    Ok(())
}

pub fn validate_cleanup_benchmark_report(
    report: &CleanupBenchmarkReport,
) -> Result<(), BenchmarkError> {
    let invalid = |detail: &str| BenchmarkError::InvalidCleanupBenchmarkRun(detail.into());
    if report.cases.is_empty() {
        return Err(invalid(
            "cleanup benchmark coverage must contain at least one case; empty coverage cannot be accepted",
        ));
    }
    let mut case_ids = BTreeSet::new();
    for case in &report.cases {
        if case.case_id.trim().is_empty()
            || case.target_id.trim().is_empty()
            || case.version.trim().is_empty()
        {
            return Err(invalid(
                "cleanup benchmark cases require case id, target id, and version evidence",
            ));
        }
        if !case_ids.insert(case.case_id.clone()) {
            return Err(invalid("duplicate cleanup benchmark result case id"));
        }
        if case.passed != (case.actual_residual_count <= case.expected_residual_count) {
            return Err(invalid(
                "cleanup benchmark case pass flag disagrees with its residual counts",
            ));
        }
    }
    if summarize_cleanup_results(report.cases.clone()) != *report {
        return Err(invalid(
            "cleanup benchmark totals, failures, or per-version/per-tier statistics do not match case results",
        ));
    }
    Ok(())
}

pub fn validate_cleanup_benchmark_run(run: &CleanupBenchmarkRun) -> Result<(), BenchmarkError> {
    let invalid = |detail: &str| BenchmarkError::InvalidCleanupBenchmarkRun(detail.into());
    if run.schema_version != CLEANUP_BENCHMARK_RUN_SCHEMA_VERSION {
        return Err(invalid("unsupported cleanup benchmark run schema"));
    }
    validate_cleanup_benchmark_report(&run.benchmark)?;
    let mut regression_ids = BTreeSet::new();
    for regression in &run.regressions {
        if regression.case_id.trim().is_empty()
            || regression.target_id.trim().is_empty()
            || regression.version.trim().is_empty()
        {
            return Err(invalid(
                "cleanup benchmark regressions require case id, target id, and version evidence",
            ));
        }
        if !regression_ids.insert(regression.case_id.clone()) {
            return Err(invalid("duplicate cleanup benchmark regression case id"));
        }
        if regression.baseline_actual_residual_count > regression.baseline_expected_residual_count {
            return Err(invalid(
                "cleanup benchmark regressions must start from a passed baseline case",
            ));
        }
        let current_case = run
            .benchmark
            .cases
            .iter()
            .find(|case| case.case_id == regression.case_id);
        match regression.kind {
            CleanupRegressionKind::MissingCurrentCase => {
                if regression.current_expected_residual_count.is_some()
                    || regression.current_actual_residual_count.is_some()
                {
                    return Err(invalid(
                        "missing-current-case cleanup regressions must not invent current residual counts",
                    ));
                }
                if current_case.is_some() {
                    return Err(invalid(
                        "missing-current-case cleanup regressions cannot reference a present current case",
                    ));
                }
            }
            CleanupRegressionKind::PassedToFailed => {
                let (Some(current_expected), Some(current_actual)) = (
                    regression.current_expected_residual_count,
                    regression.current_actual_residual_count,
                ) else {
                    return Err(invalid(
                        "passed-to-failed cleanup regressions require current residual counts",
                    ));
                };
                if current_actual <= current_expected {
                    return Err(invalid(
                        "passed-to-failed cleanup regressions require a failing current case",
                    ));
                }
                let Some(current_case) = current_case else {
                    return Err(invalid(
                        "passed-to-failed cleanup regressions require a present current case",
                    ));
                };
                if current_case.target_id != regression.target_id
                    || current_case.version != regression.version
                    || current_case.expected_residual_count != current_expected
                    || current_case.actual_residual_count != current_actual
                {
                    return Err(invalid(
                        "passed-to-failed cleanup regressions must match the current case evidence",
                    ));
                }
            }
        }
    }
    Ok(())
}

pub fn evaluate_matches(matcher: &CatalogMatcher, cases: &[BenchmarkCase]) -> MatchBenchmarkReport {
    let mut results = Vec::new();
    for case in cases {
        let report = matcher.match_program(&case.query);
        let actual = outcome_kind(&report.outcome);
        let correct = actual == case.expected;
        let false_positive =
            actual == MatchOutcomeKind::Exact && case.expected != MatchOutcomeKind::Exact;
        let false_negative =
            case.expected == MatchOutcomeKind::Exact && actual != MatchOutcomeKind::Exact;
        results.push(MatchCaseResult {
            case_id: case.case_id.clone(),
            target_id: case.target_id.clone(),
            tier: case.tier,
            version: case
                .query
                .version
                .clone()
                .unwrap_or_else(|| "<missing>".into()),
            expected: case.expected,
            actual,
            correct,
            false_positive,
            false_negative,
            recommendation: report.recommendation,
            explanations: report.explanations,
        });
    }
    summarize_match_results(results)
}

pub fn compare_match_reports(
    baseline: &MatchBenchmarkReport,
    current: &MatchBenchmarkReport,
) -> Vec<BenchmarkRegression> {
    let current_by_id = current
        .cases
        .iter()
        .map(|case| (case.case_id.as_str(), case))
        .collect::<BTreeMap<_, _>>();
    baseline
        .cases
        .iter()
        .filter(|baseline_case| baseline_case.correct)
        .filter_map(|baseline_case| {
            let Some(current_case) = current_by_id.get(baseline_case.case_id.as_str()) else {
                return Some(BenchmarkRegression {
                    case_id: baseline_case.case_id.clone(),
                    target_id: baseline_case.target_id.clone(),
                    version: baseline_case.version.clone(),
                    kind: BenchmarkRegressionKind::MissingCurrentCase,
                    baseline_actual: baseline_case.actual,
                    current_actual: None,
                });
            };
            (!current_case.correct).then(|| BenchmarkRegression {
                case_id: baseline_case.case_id.clone(),
                target_id: baseline_case.target_id.clone(),
                version: baseline_case.version.clone(),
                kind: BenchmarkRegressionKind::OutcomeChanged,
                baseline_actual: baseline_case.actual,
                current_actual: Some(current_case.actual),
            })
        })
        .collect()
}

pub fn evaluate_cleanup(observations: &[CleanupObservation]) -> CleanupBenchmarkReport {
    let results = observations
        .iter()
        .map(|observation| CleanupCaseResult {
            case_id: observation.case_id.clone(),
            target_id: observation.target_id.clone(),
            tier: observation.tier,
            version: observation.version.clone(),
            expected_residual_count: observation.expected_residual_count,
            actual_residual_count: observation.actual_residual_count,
            passed: observation.actual_residual_count <= observation.expected_residual_count,
        })
        .collect();
    summarize_cleanup_results(results)
}

pub fn compare_cleanup_reports(
    baseline: &CleanupBenchmarkReport,
    current: &CleanupBenchmarkReport,
) -> Vec<CleanupBenchmarkRegression> {
    let current_by_id = current
        .cases
        .iter()
        .map(|case| (case.case_id.as_str(), case))
        .collect::<BTreeMap<_, _>>();
    baseline
        .cases
        .iter()
        .filter(|baseline_case| baseline_case.passed)
        .filter_map(|baseline_case| {
            let Some(current_case) = current_by_id.get(baseline_case.case_id.as_str()) else {
                return Some(CleanupBenchmarkRegression {
                    case_id: baseline_case.case_id.clone(),
                    target_id: baseline_case.target_id.clone(),
                    version: baseline_case.version.clone(),
                    kind: CleanupRegressionKind::MissingCurrentCase,
                    baseline_expected_residual_count: baseline_case.expected_residual_count,
                    baseline_actual_residual_count: baseline_case.actual_residual_count,
                    current_expected_residual_count: None,
                    current_actual_residual_count: None,
                });
            };
            (!current_case.passed).then(|| CleanupBenchmarkRegression {
                case_id: baseline_case.case_id.clone(),
                target_id: baseline_case.target_id.clone(),
                version: baseline_case.version.clone(),
                kind: CleanupRegressionKind::PassedToFailed,
                baseline_expected_residual_count: baseline_case.expected_residual_count,
                baseline_actual_residual_count: baseline_case.actual_residual_count,
                current_expected_residual_count: Some(current_case.expected_residual_count),
                current_actual_residual_count: Some(current_case.actual_residual_count),
            })
        })
        .collect()
}

pub fn evaluate_maintenance(
    state: &CatalogRecordMaintenanceState,
    policy: &CatalogMaintenancePolicy,
    now_epoch_seconds: u64,
) -> Result<MaintenanceDecision, BenchmarkError> {
    if policy.refresh_after_seconds == 0
        || policy.withdraw_after_seconds == 0
        || policy.withdraw_after_seconds <= policy.refresh_after_seconds
    {
        return Err(BenchmarkError::InvalidMaintenancePolicy(
            "refresh and withdrawal intervals must be positive and withdrawal must exceed refresh"
                .into(),
        ));
    }
    if state.withdrawn {
        return Ok(MaintenanceDecision {
            record_id: state.record_id.clone(),
            action: MaintenanceAction::AlreadyWithdrawn,
            reason: "record is already withdrawn".into(),
        });
    }
    let age = now_epoch_seconds.saturating_sub(state.last_successful_capture_epoch_seconds);
    let (action, reason) = if age >= policy.withdraw_after_seconds {
        (
            MaintenanceAction::Withdraw,
            "record exceeded the unverified withdrawal age".into(),
        )
    } else if state.consecutive_refresh_failures >= policy.max_consecutive_refresh_failures
        && policy.max_consecutive_refresh_failures != 0
    {
        (
            MaintenanceAction::WithdrawalReview,
            "repeated refresh failures require withdrawal review".into(),
        )
    } else if age >= policy.refresh_after_seconds {
        (
            MaintenanceAction::RefreshDue,
            "record capture age reached the refresh interval".into(),
        )
    } else {
        (
            MaintenanceAction::Current,
            "record remains within the verified freshness interval".into(),
        )
    };
    Ok(MaintenanceDecision {
        record_id: state.record_id.clone(),
        action,
        reason,
    })
}

pub fn maintenance_states_from_manifest(
    manifest: &CatalogProductionManifest,
    refresh_evidence: &BTreeMap<String, CatalogRefreshEvidence>,
) -> Result<Vec<CatalogRecordMaintenanceState>, BenchmarkError> {
    validate_manifest(manifest).map_err(|error| {
        BenchmarkError::InvalidMaintenanceInput(format!("production manifest is invalid: {error}"))
    })?;
    let record_ids = manifest
        .records
        .iter()
        .map(|record| record.record_id.as_str())
        .collect::<BTreeSet<_>>();
    if let Some(unknown) = refresh_evidence
        .keys()
        .find(|record_id| !record_ids.contains(record_id.as_str()))
    {
        return Err(BenchmarkError::InvalidMaintenanceInput(format!(
            "refresh evidence references unknown record `{unknown}`"
        )));
    }
    manifest
        .records
        .iter()
        .map(|record| {
            let evidence = refresh_evidence
                .get(&record.record_id)
                .copied()
                .unwrap_or_default();
            let captured_epoch_seconds = record.provenance.capture.captured_epoch_seconds;
            if evidence
                .last_success_epoch_seconds
                .is_some_and(|success| success < captured_epoch_seconds)
            {
                return Err(BenchmarkError::InvalidMaintenanceInput(format!(
                    "refresh success for `{}` predates its original capture",
                    record.record_id
                )));
            }
            Ok(CatalogRecordMaintenanceState {
                record_id: record.record_id.clone(),
                last_successful_capture_epoch_seconds: evidence
                    .last_success_epoch_seconds
                    .unwrap_or(captured_epoch_seconds),
                consecutive_refresh_failures: evidence.consecutive_refresh_failures,
                withdrawn: manifest.revoked_record_ids.contains(&record.record_id),
            })
        })
        .collect()
}

pub fn evaluate_maintenance_plan(
    manifest: &CatalogProductionManifest,
    policy: &CatalogMaintenancePolicy,
    now_epoch_seconds: u64,
    refresh_evidence: &BTreeMap<String, CatalogRefreshEvidence>,
) -> Result<CatalogMaintenancePlan, BenchmarkError> {
    let states = maintenance_states_from_manifest(manifest, refresh_evidence)?;
    let mut decisions = Vec::new();
    let mut action_counts = MaintenanceActionCounts::default();
    for state in &states {
        if state.last_successful_capture_epoch_seconds > now_epoch_seconds {
            return Err(BenchmarkError::InvalidMaintenanceInput(format!(
                "record `{}` has capture or refresh evidence from the future",
                state.record_id
            )));
        }
        let decision = evaluate_maintenance(state, policy, now_epoch_seconds)?;
        match decision.action {
            MaintenanceAction::Current => action_counts.current += 1,
            MaintenanceAction::RefreshDue => action_counts.refresh_due += 1,
            MaintenanceAction::WithdrawalReview => action_counts.withdrawal_review += 1,
            MaintenanceAction::Withdraw => action_counts.withdraw += 1,
            MaintenanceAction::AlreadyWithdrawn => action_counts.already_withdrawn += 1,
        }
        decisions.push(decision);
    }
    Ok(CatalogMaintenancePlan {
        schema_version: MAINTENANCE_PLAN_SCHEMA_VERSION,
        generated_epoch_seconds: now_epoch_seconds,
        policy: policy.clone(),
        decisions,
        action_counts,
    })
}

pub fn validate_maintenance_state(state: &CatalogMaintenanceState) -> Result<(), BenchmarkError> {
    let invalid = |detail: &str| BenchmarkError::InvalidMaintenanceInput(detail.into());
    if state.schema_version != MAINTENANCE_STATE_SCHEMA_VERSION {
        return Err(invalid("unsupported catalog maintenance state schema"));
    }
    let mut ids = BTreeSet::new();
    for record in &state.records {
        if !valid_maintenance_record_id(&record.record_id) {
            return Err(invalid("maintenance state contains an invalid record id"));
        }
        if !ids.insert(record.record_id.clone()) {
            return Err(invalid("maintenance state contains a duplicate record id"));
        }
        if let (Some(success), Some(attempt)) = (
            record.last_success_epoch_seconds,
            record.last_attempt_epoch_seconds,
        ) && success > attempt
        {
            return Err(invalid(
                "maintenance state has a successful refresh after its last attempt",
            ));
        }
    }
    Ok(())
}

pub fn lock_maintenance_state(
    path: impl AsRef<Path>,
) -> Result<CatalogMaintenanceStateLock, BenchmarkError> {
    let path = path.as_ref();
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(maintenance_state_lock_path(path))?;
    file.try_lock_exclusive().map_err(|error| {
        let contended = fs2::lock_contended_error();
        if error.kind() == contended.kind() && error.raw_os_error() == contended.raw_os_error() {
            BenchmarkError::MaintenanceStateUpdateInProgress
        } else {
            BenchmarkError::Io(error)
        }
    })?;
    Ok(CatalogMaintenanceStateLock { file })
}

pub fn lock_benchmark_baseline(
    path: impl AsRef<Path>,
) -> Result<CatalogBenchmarkBaselineLock, BenchmarkError> {
    let path = path.as_ref();
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(maintenance_state_lock_path(path))?;
    file.try_lock_exclusive().map_err(|error| {
        let contended = fs2::lock_contended_error();
        if error.kind() == contended.kind() && error.raw_os_error() == contended.raw_os_error() {
            BenchmarkError::BenchmarkBaselineUpdateInProgress
        } else {
            BenchmarkError::Io(error)
        }
    })?;
    Ok(CatalogBenchmarkBaselineLock { file })
}

pub fn write_benchmark_baseline_atomic(
    path: impl AsRef<Path>,
    run: &MatchBenchmarkRun,
) -> Result<(), BenchmarkError> {
    validate_benchmark_run(run)?;
    write_atomic(path.as_ref(), &serde_json::to_vec_pretty(run)?).map_err(BenchmarkError::Io)
}

pub fn write_cleanup_benchmark_baseline_atomic(
    path: impl AsRef<Path>,
    run: &CleanupBenchmarkRun,
) -> Result<(), BenchmarkError> {
    validate_cleanup_benchmark_run(run)?;
    write_atomic(path.as_ref(), &serde_json::to_vec_pretty(run)?).map_err(BenchmarkError::Io)
}

pub fn load_maintenance_state(
    path: impl AsRef<Path>,
) -> Result<Option<CatalogMaintenanceState>, BenchmarkError> {
    let path = path.as_ref();
    if !path.exists() {
        return Ok(None);
    }
    let state: CatalogMaintenanceState = serde_json::from_slice(&std::fs::read(path)?)?;
    validate_maintenance_state(&state)?;
    Ok(Some(state))
}

pub fn write_maintenance_state_atomic(
    path: impl AsRef<Path>,
    state: &CatalogMaintenanceState,
) -> Result<(), BenchmarkError> {
    validate_maintenance_state(state)?;
    write_atomic(path.as_ref(), &serde_json::to_vec_pretty(state)?).map_err(BenchmarkError::Io)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("catalog-maintenance-state");
    let temporary = path.with_file_name(format!("{file_name}.tmp-{}", std::process::id()));
    write_durable_file(&temporary, bytes)?;
    match replace_temporary_file(&temporary, path) {
        Ok(()) => sync_parent_directory(path),
        Err(error) => {
            let _ = std::fs::remove_file(&temporary);
            Err(error)
        }
    }
}

fn write_durable_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_WRITE_THROUGH;
        options.custom_flags(FILE_FLAG_WRITE_THROUGH);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn sync_parent_directory(path: &Path) -> std::io::Result<()> {
    let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    else {
        return Ok(());
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
        let directory = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(parent)?;
        directory.sync_all()
    }
    #[cfg(not(windows))]
    {
        std::fs::File::open(parent)?.sync_all()
    }
}

#[cfg(windows)]
fn replace_temporary_file(temporary: &Path, path: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;

    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };

    fn wide(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain(Some(0)).collect()
    }

    let source = wide(temporary);
    let destination = wide(path);
    // SAFETY: both pointers reference null-terminated UTF-16 buffers that live for the call.
    // Same-directory replacement uses the documented replace-existing and write-through flags.
    let moved = unsafe {
        MoveFileExW(
            source.as_ptr(),
            destination.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if moved == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
fn replace_temporary_file(temporary: &Path, path: &Path) -> std::io::Result<()> {
    std::fs::rename(temporary, path)
}

fn maintenance_state_lock_path(path: &Path) -> PathBuf {
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("catalog-maintenance-state");
    path.with_file_name(format!("{file_name}.lock"))
}

pub fn maintenance_refresh_evidence(
    state: &CatalogMaintenanceState,
) -> Result<BTreeMap<String, CatalogRefreshEvidence>, BenchmarkError> {
    validate_maintenance_state(state)?;
    Ok(state
        .records
        .iter()
        .map(|record| {
            (
                record.record_id.clone(),
                CatalogRefreshEvidence {
                    consecutive_refresh_failures: record.consecutive_refresh_failures,
                    last_success_epoch_seconds: record.last_success_epoch_seconds,
                },
            )
        })
        .collect())
}

pub fn maintenance_failure_counts(
    state: &CatalogMaintenanceState,
) -> Result<BTreeMap<String, u32>, BenchmarkError> {
    validate_maintenance_state(state)?;
    Ok(state
        .records
        .iter()
        .map(|record| {
            (
                record.record_id.clone(),
                record.consecutive_refresh_failures,
            )
        })
        .collect())
}

pub fn record_refresh_result(
    state: &mut CatalogMaintenanceState,
    record_id: &str,
    succeeded: bool,
    now_epoch_seconds: u64,
) -> Result<(), BenchmarkError> {
    validate_maintenance_state(state)?;
    if !valid_maintenance_record_id(record_id) {
        return Err(BenchmarkError::InvalidMaintenanceInput(
            "refresh result record id is invalid".into(),
        ));
    }
    if let Some(existing) = state
        .records
        .iter()
        .find(|record| record.record_id == record_id)
        && existing
            .last_attempt_epoch_seconds
            .is_some_and(|last_attempt| now_epoch_seconds < last_attempt)
    {
        return Err(BenchmarkError::InvalidMaintenanceInput(
            "refresh result timestamp moves backwards".into(),
        ));
    }
    let index = state
        .records
        .iter()
        .position(|record| record.record_id == record_id);
    let record = match index {
        Some(index) => &mut state.records[index],
        None => {
            state.records.push(CatalogRecordRefreshState {
                record_id: record_id.into(),
                consecutive_refresh_failures: 0,
                last_attempt_epoch_seconds: None,
                last_success_epoch_seconds: None,
            });
            state.records.last_mut().expect("record was just pushed")
        }
    };
    if succeeded {
        record.consecutive_refresh_failures = 0;
        record.last_success_epoch_seconds = Some(now_epoch_seconds);
    } else {
        record.consecutive_refresh_failures = record.consecutive_refresh_failures.saturating_add(1);
    }
    record.last_attempt_epoch_seconds = Some(now_epoch_seconds);
    state
        .records
        .sort_by(|left, right| left.record_id.cmp(&right.record_id));
    validate_maintenance_state(state)
}

fn valid_maintenance_record_id(record_id: &str) -> bool {
    !record_id.is_empty()
        && record_id.len() <= 200
        && record_id.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
        })
}

pub fn apply_maintenance_withdrawals(
    manifest: &CatalogProductionManifest,
    decisions: &[MaintenanceDecision],
) -> Result<CatalogProductionManifest, BenchmarkError> {
    let record_ids = manifest
        .records
        .iter()
        .map(|record| record.record_id.as_str())
        .collect::<BTreeSet<_>>();
    let mut updated = manifest.clone();
    for decision in decisions {
        if decision.action == MaintenanceAction::Withdraw {
            if !record_ids.contains(decision.record_id.as_str()) {
                return Err(BenchmarkError::InvalidMaintenanceInput(format!(
                    "withdrawal decision references unknown record `{}`",
                    decision.record_id
                )));
            }
            updated
                .revoked_record_ids
                .insert(decision.record_id.clone());
        }
    }
    validate_manifest(&updated).map_err(|error| {
        BenchmarkError::InvalidMaintenanceInput(format!(
            "updated withdrawal manifest is invalid: {error}"
        ))
    })?;
    Ok(updated)
}

/// Publish only automatic age-based withdrawals as a newly versioned signed
/// static catalog. Withdrawal-review decisions remain manual and never reach
/// the signed output through this function. When no automatic withdrawal is
/// due the operation is an idempotent no-op: it returns the evaluated plan but
/// emits no manifest or catalog objects.
pub fn publish_automatic_maintenance_withdrawals(
    manifest: &CatalogProductionManifest,
    policy: &CatalogMaintenancePolicy,
    now_epoch_seconds: u64,
    refresh_evidence: &BTreeMap<String, CatalogRefreshEvidence>,
    config: MaintenanceWithdrawalPublishConfig<'_>,
) -> Result<MaintenanceWithdrawalPublishOutcome, BenchmarkError> {
    if config.expires_after_seconds == 0 {
        return Err(BenchmarkError::InvalidMaintenancePolicy(
            "published withdrawal catalog expiry interval must be positive".into(),
        ));
    }
    let plan = evaluate_maintenance_plan(manifest, policy, now_epoch_seconds, refresh_evidence)?;
    if plan.action_counts.withdraw == 0 {
        return Ok(MaintenanceWithdrawalPublishOutcome {
            plan,
            updated_manifest: None,
            published: None,
        });
    }

    let mut updated = apply_maintenance_withdrawals(manifest, &plan.decisions)?;
    updated.index_version = updated.index_version.checked_add(1).ok_or_else(|| {
        BenchmarkError::InvalidMaintenanceInput(
            "withdrawal publication index version overflows".into(),
        )
    })?;
    updated.generated_epoch_seconds = now_epoch_seconds;
    updated.expires_epoch_seconds = now_epoch_seconds
        .checked_add(config.expires_after_seconds)
        .ok_or_else(|| {
            BenchmarkError::InvalidMaintenanceInput(
                "withdrawal publication expiry timestamp overflows".into(),
            )
        })?;
    validate_manifest(&updated)?;
    let published = publish_static_catalog_with_compression(
        &updated,
        config.output_root,
        config.key_id,
        config.signing_key,
        config.compress_bundle,
    )?;
    Ok(MaintenanceWithdrawalPublishOutcome {
        plan,
        updated_manifest: Some(updated),
        published: Some(published),
    })
}

pub fn outcome_kind(outcome: &CatalogMatchOutcome) -> MatchOutcomeKind {
    match outcome {
        CatalogMatchOutcome::Exact { .. } => MatchOutcomeKind::Exact,
        CatalogMatchOutcome::Ambiguous { .. } => MatchOutcomeKind::Ambiguous,
        CatalogMatchOutcome::Mismatched { .. } => MatchOutcomeKind::Mismatched,
        CatalogMatchOutcome::Revoked { .. } => MatchOutcomeKind::Revoked,
        CatalogMatchOutcome::NoMatch { .. } => MatchOutcomeKind::NoMatch,
    }
}

fn summarize_match_results(results: Vec<MatchCaseResult>) -> MatchBenchmarkReport {
    let correct_cases = results.iter().filter(|case| case.correct).count();
    let false_positives = results.iter().filter(|case| case.false_positive).count();
    let false_negatives = results.iter().filter(|case| case.false_negative).count();
    let mut per_version: BTreeMap<String, MatchVersionStats> = BTreeMap::new();
    let mut per_tier: BTreeMap<CorpusTier, MatchTierStats> = BTreeMap::new();
    for case in &results {
        let version_stats =
            per_version
                .entry(case.version.clone())
                .or_insert_with(|| MatchVersionStats {
                    version: case.version.clone(),
                    ..MatchVersionStats::default()
                });
        version_stats.total += 1;
        version_stats.correct += usize::from(case.correct);
        version_stats.misses += usize::from(!case.correct);
        version_stats.false_positives += usize::from(case.false_positive);
        version_stats.false_negatives += usize::from(case.false_negative);

        let tier_stats = per_tier.entry(case.tier).or_insert_with(|| MatchTierStats {
            tier: case.tier,
            total: 0,
            correct: 0,
            misses: 0,
        });
        tier_stats.total += 1;
        tier_stats.correct += usize::from(case.correct);
        tier_stats.misses += usize::from(!case.correct);
    }
    MatchBenchmarkReport {
        total_cases: results.len(),
        correct_cases,
        false_positives,
        false_negatives,
        cases: results,
        per_version: per_version.into_values().collect(),
        per_tier: per_tier.into_values().collect(),
    }
}

fn summarize_cleanup_results(results: Vec<CleanupCaseResult>) -> CleanupBenchmarkReport {
    let passed_cases = results.iter().filter(|case| case.passed).count();
    let failures = results
        .iter()
        .filter(|case| !case.passed)
        .map(|case| CleanupFailure {
            case_id: case.case_id.clone(),
            target_id: case.target_id.clone(),
            version: case.version.clone(),
            expected_residual_count: case.expected_residual_count,
            actual_residual_count: case.actual_residual_count,
        })
        .collect();
    let mut per_version: BTreeMap<String, CleanupVersionStats> = BTreeMap::new();
    let mut per_tier: BTreeMap<CorpusTier, CleanupTierStats> = BTreeMap::new();
    for case in &results {
        let version_stats =
            per_version
                .entry(case.version.clone())
                .or_insert_with(|| CleanupVersionStats {
                    version: case.version.clone(),
                    ..CleanupVersionStats::default()
                });
        version_stats.total += 1;
        version_stats.passed += usize::from(case.passed);
        version_stats.failed += usize::from(!case.passed);

        let tier_stats = per_tier
            .entry(case.tier)
            .or_insert_with(|| CleanupTierStats {
                tier: case.tier,
                total: 0,
                passed: 0,
                failed: 0,
            });
        tier_stats.total += 1;
        tier_stats.passed += usize::from(case.passed);
        tier_stats.failed += usize::from(!case.passed);
    }
    let total_cases = results.len();
    CleanupBenchmarkReport {
        total_cases,
        passed_cases,
        pass_rate_basis_points: if total_cases == 0 {
            0
        } else {
            ((passed_cases as u64 * 10_000) / total_cases as u64) as u32
        },
        cases: results,
        failures,
        per_version: per_version.into_values().collect(),
        per_tier: per_tier.into_values().collect(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use tempfile::tempdir;
    use wcleaner_catalog::{
        CachedCatalog, CatalogFreshness, CatalogRecord, signing_key_from_seed_hex,
    };
    use wcleaner_catalog_pipeline::{
        CaptureDetails, CaptureVariant, CatalogProductionManifest, CatalogProductionRecord,
        CatalogRecordProvenance, CleanupStatus, EvidenceArtifact, EvidenceReference,
        PIPELINE_SCHEMA_VERSION, ReplayDetails, ReplayStatus, ReviewDetails, VmBuild,
        normalized_trace_sha256,
    };
    use wcleaner_core::{Confidence, RegistryView};
    use wcleaner_tracing::{
        NormalizedOperation, NormalizedTarget, NormalizedTrace, NormalizedTraceRecord,
        ReplayDisposition, ReplaySummary, TRACE_SCHEMA_VERSION, TraceArchitecture,
        TraceBeforeState, TraceOs,
    };

    use super::*;

    fn record(product_id: &str, display_name: &str, version: &str) -> CatalogRecord {
        CatalogRecord {
            record_id: format!("{product_id}-{version}"),
            product_id: product_id.into(),
            display_name: display_name.into(),
            version: version.into(),
            locale: "en-US".into(),
            architecture: TraceArchitecture::X64,
            normalized_trace: NormalizedTrace {
                schema_version: TRACE_SCHEMA_VERSION,
                trace_id: format!("trace-{product_id}-{version}"),
                architecture: TraceArchitecture::X64,
                os: TraceOs {
                    product: "Windows Server 2022".into(),
                    version: "10.0".into(),
                    build: 20348,
                },
                records: vec![NormalizedTraceRecord {
                    sequence: 1,
                    operation: NormalizedOperation::Create,
                    target: NormalizedTarget::RegistryKey {
                        key_path: "HKCU\\Software\\Contoso\\Widget".into(),
                        view: RegistryView::X64,
                    },
                    before_state: Some(TraceBeforeState::Absent),
                    ownership_confidence: Confidence::High,
                    shared_resource: false,
                    metadata: Default::default(),
                    disposition: ReplayDisposition::Automatic,
                    review_reasons: Vec::new(),
                }],
                replay: ReplaySummary {
                    automatic: 1,
                    requires_review: 0,
                    blocked: 0,
                    can_auto_apply: true,
                },
            },
            provenance: None,
        }
    }

    fn make_matcher(records: Vec<CatalogRecord>) -> CatalogMatcher {
        CatalogMatcher::from_cached(&CachedCatalog {
            index_version: 1,
            freshness: CatalogFreshness::Fresh,
            records,
            revoked_records: Vec::new(),
            revoked_record_ids: BTreeSet::new(),
            issues: Vec::new(),
        })
    }

    fn query() -> InstalledProgramQuery {
        InstalledProgramQuery {
            product_id: Some("contoso-widget".into()),
            display_name: "Contoso Widget".into(),
            version: Some("1.0".into()),
            locale: Some("en-US".into()),
            architecture: Some(TraceArchitecture::X64),
        }
    }

    fn case(
        case_id: &str,
        expected: MatchOutcomeKind,
        query: InstalledProgramQuery,
    ) -> BenchmarkCase {
        BenchmarkCase {
            case_id: case_id.into(),
            target_id: "contoso-widget".into(),
            tier: CorpusTier::Core,
            query,
            expected,
        }
    }

    fn production_manifest(captured_epoch_seconds: u64) -> CatalogProductionManifest {
        let catalog_record = record("contoso-widget", "Contoso Widget", "1.0");
        let normalized_trace = catalog_record.normalized_trace.clone();
        let evidence = [
            EvidenceArtifact::InstallerInput,
            EvidenceArtifact::RawTraceCapture,
            EvidenceArtifact::RedactionReview,
            EvidenceArtifact::ReplayLog,
            EvidenceArtifact::CleanupReport,
        ]
        .into_iter()
        .map(|artifact| EvidenceReference {
            artifact,
            sha256: "a".repeat(64),
        })
        .chain([EvidenceReference {
            artifact: EvidenceArtifact::NormalizedTrace,
            sha256: normalized_trace_sha256(&normalized_trace).unwrap(),
        }])
        .collect();
        CatalogProductionManifest {
            schema_version: PIPELINE_SCHEMA_VERSION,
            corpus_id: "catalog-fixture".into(),
            index_version: 1,
            generated_epoch_seconds: captured_epoch_seconds + 100,
            expires_epoch_seconds: captured_epoch_seconds + 200,
            records: vec![CatalogProductionRecord {
                record_id: catalog_record.record_id.clone(),
                target_id: Some("contoso-widget".into()),
                product_id: catalog_record.product_id,
                display_name: catalog_record.display_name,
                version: catalog_record.version.clone(),
                locale: catalog_record.locale,
                architecture: catalog_record.architecture,
                normalized_trace,
                provenance: CatalogRecordProvenance {
                    vm_build: VmBuild {
                        name: "wc-catalog-win2022-x64-base".into(),
                        os_product: "Windows Server 2022".into(),
                        os_version: "10.0".into(),
                        os_build: 20348,
                        architecture: TraceArchitecture::X64,
                        image_sha256: "b".repeat(64),
                    },
                    capture: CaptureDetails {
                        captured_epoch_seconds,
                        variant: CaptureVariant {
                            version: catalog_record.version,
                            locale: "en-US".into(),
                            architecture: TraceArchitecture::X64,
                        },
                    },
                    review: ReviewDetails {
                        reviewer_id: "catalog-reviewer-01".into(),
                        reviewed_epoch_seconds: captured_epoch_seconds + 10,
                        approved: true,
                    },
                    replay: ReplayDetails {
                        independent_clean_room_vm: true,
                        replayed_epoch_seconds: captured_epoch_seconds + 20,
                        status: ReplayStatus::Passed,
                        cleanup_status: CleanupStatus::Complete,
                    },
                    evidence,
                },
            }],
            revoked_record_ids: BTreeSet::new(),
        }
    }

    fn maintenance_policy() -> CatalogMaintenancePolicy {
        CatalogMaintenancePolicy {
            refresh_after_seconds: 7 * 24 * 60 * 60,
            withdraw_after_seconds: 30 * 24 * 60 * 60,
            max_consecutive_refresh_failures: 3,
        }
    }

    #[test]
    fn maintenance_plan_uses_capture_age_failures_and_withdrawals() {
        let manifest = production_manifest(100);
        let policy = maintenance_policy();
        let withdraw_now = 100 + 31 * 24 * 60 * 60;
        let plan =
            evaluate_maintenance_plan(&manifest, &policy, withdraw_now, &BTreeMap::new()).unwrap();
        assert_eq!(plan.action_counts.withdraw, 1);
        let updated = apply_maintenance_withdrawals(&manifest, &plan.decisions).unwrap();
        assert!(updated.revoked_record_ids.contains("contoso-widget-1.0"));

        let mut failures = BTreeMap::new();
        failures.insert(
            "contoso-widget-1.0".to_string(),
            CatalogRefreshEvidence {
                consecutive_refresh_failures: 3,
                last_success_epoch_seconds: None,
            },
        );
        let review_plan = evaluate_maintenance_plan(&manifest, &policy, 200, &failures).unwrap();
        assert_eq!(review_plan.action_counts.withdrawal_review, 1);
        assert!(updated.revoked_record_ids.contains("contoso-widget-1.0"));
    }

    #[test]
    fn automatic_withdrawal_publishing_versions_signs_and_stays_noop_without_withdrawals() {
        let temp = tempdir().unwrap();
        let output = temp.path().join("published");
        let signing_key = signing_key_from_seed_hex(&"09".repeat(32)).unwrap();
        let config = MaintenanceWithdrawalPublishConfig {
            output_root: &output,
            key_id: "catalog-test",
            signing_key: &signing_key,
            compress_bundle: true,
            expires_after_seconds: 400,
        };
        let manifest = production_manifest(100);
        let policy = maintenance_policy();
        let withdraw_now = 100 + 31 * 24 * 60 * 60;
        let outcome = publish_automatic_maintenance_withdrawals(
            &manifest,
            &policy,
            withdraw_now,
            &BTreeMap::new(),
            config,
        )
        .unwrap();
        assert_eq!(outcome.plan.action_counts.withdraw, 1);
        let updated = outcome.updated_manifest.expect("withdrawal manifest");
        assert_eq!(updated.index_version, 2);
        assert_eq!(updated.generated_epoch_seconds, withdraw_now);
        assert_eq!(updated.expires_epoch_seconds, withdraw_now + 400);
        assert!(updated.revoked_record_ids.contains("contoso-widget-1.0"));
        let published = outcome.published.expect("signed catalog");
        assert_eq!(published.index_version, 2);
        let index: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&published.index_path).unwrap()).unwrap();
        assert_eq!(index["payload"]["index_version"], 2);
        assert_eq!(
            index["payload"]["revoked_record_ids"],
            serde_json::json!(["contoso-widget-1.0"])
        );
        assert!(index["signature_hex"].as_str().unwrap().len() > 32);
        assert!(published.bundle_path.is_file());

        let no_output = temp.path().join("noop");
        let noop = publish_automatic_maintenance_withdrawals(
            &manifest,
            &policy,
            200,
            &BTreeMap::new(),
            MaintenanceWithdrawalPublishConfig {
                output_root: &no_output,
                key_id: "catalog-test",
                signing_key: &signing_key,
                compress_bundle: false,
                expires_after_seconds: 400,
            },
        )
        .unwrap();
        assert_eq!(noop.plan.action_counts.withdraw, 0);
        assert!(noop.updated_manifest.is_none());
        assert!(noop.published.is_none());
        assert!(!no_output.exists());
    }

    #[test]
    fn withdrawal_review_never_autopublishes_and_zero_expiry_fails_closed() {
        let temp = tempdir().unwrap();
        let signing_key = signing_key_from_seed_hex(&"09".repeat(32)).unwrap();
        let manifest = production_manifest(100);
        let policy = maintenance_policy();
        let mut evidence = BTreeMap::new();
        evidence.insert(
            "contoso-widget-1.0".to_string(),
            CatalogRefreshEvidence {
                consecutive_refresh_failures: 3,
                last_success_epoch_seconds: None,
            },
        );
        let output = temp.path().join("review-only");
        let outcome = publish_automatic_maintenance_withdrawals(
            &manifest,
            &policy,
            200,
            &evidence,
            MaintenanceWithdrawalPublishConfig {
                output_root: &output,
                key_id: "catalog-test",
                signing_key: &signing_key,
                compress_bundle: false,
                expires_after_seconds: 400,
            },
        )
        .unwrap();
        assert_eq!(outcome.plan.action_counts.withdrawal_review, 1);
        assert!(outcome.published.is_none());
        assert!(!output.exists());

        let error = publish_automatic_maintenance_withdrawals(
            &manifest,
            &policy,
            100 + 31 * 24 * 60 * 60,
            &BTreeMap::new(),
            MaintenanceWithdrawalPublishConfig {
                output_root: &output,
                key_id: "catalog-test",
                signing_key: &signing_key,
                compress_bundle: false,
                expires_after_seconds: 0,
            },
        )
        .unwrap_err();
        assert!(matches!(error, BenchmarkError::InvalidMaintenancePolicy(_)));
    }

    #[test]
    fn maintenance_plan_uses_successful_refresh_evidence_and_rejects_impossible_times() {
        let manifest = production_manifest(100);
        let policy = maintenance_policy();
        let refresh_success = 100 + 6 * 24 * 60 * 60;
        let now = 100 + 8 * 24 * 60 * 60;
        let mut state = CatalogMaintenanceState {
            schema_version: MAINTENANCE_STATE_SCHEMA_VERSION,
            records: Vec::new(),
        };
        record_refresh_result(&mut state, "contoso-widget-1.0", true, refresh_success).unwrap();
        let evidence = maintenance_refresh_evidence(&state).unwrap();
        let plan = evaluate_maintenance_plan(&manifest, &policy, now, &evidence).unwrap();
        assert_eq!(plan.action_counts.current, 1);
        assert_eq!(plan.action_counts.refresh_due, 0);

        let mut pre_capture = BTreeMap::new();
        pre_capture.insert(
            "contoso-widget-1.0".to_string(),
            CatalogRefreshEvidence {
                consecutive_refresh_failures: 0,
                last_success_epoch_seconds: Some(99),
            },
        );
        assert!(
            evaluate_maintenance_plan(&manifest, &policy, now, &pre_capture).is_err(),
            "refresh evidence cannot predate the original capture"
        );

        let mut future = BTreeMap::new();
        future.insert(
            "contoso-widget-1.0".to_string(),
            CatalogRefreshEvidence {
                consecutive_refresh_failures: 0,
                last_success_epoch_seconds: Some(now + 1),
            },
        );
        assert!(
            evaluate_maintenance_plan(&manifest, &policy, now, &future).is_err(),
            "future refresh evidence must fail closed"
        );
    }

    #[test]
    fn maintenance_plan_rejects_unknown_refresh_failure_records() {
        let manifest = production_manifest(100);
        let mut failures = BTreeMap::new();
        failures.insert(
            "missing-record".to_string(),
            CatalogRefreshEvidence {
                consecutive_refresh_failures: 1,
                last_success_epoch_seconds: None,
            },
        );
        assert!(
            evaluate_maintenance_plan(&manifest, &maintenance_policy(), 200, &failures).is_err()
        );
    }

    #[test]
    fn checked_in_comparison_corpus_expands_beyond_initial_targets() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../catalog/comparison-corpus.json");
        let corpus: ComparisonCorpus =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        validate_comparison_corpus(&corpus).unwrap();
        assert_eq!(corpus.entries.len(), 56);
        assert!(
            corpus
                .entries
                .iter()
                .filter(|entry| entry.tier == CorpusTier::LongTail)
                .count()
                >= MINIMUM_LONG_TAIL_TARGETS
        );
    }

    #[test]
    fn match_benchmark_reports_per_version_false_positives_and_negatives() {
        let matcher = make_matcher(vec![record("contoso-widget", "Contoso Widget", "1.0")]);
        let mut missing_query = query();
        missing_query.product_id = Some("other-product".into());
        missing_query.display_name = "Other Product".into();
        missing_query.version = Some("2.0".into());
        let report = evaluate_matches(
            &matcher,
            &[
                case("exact", MatchOutcomeKind::Exact, query()),
                case("miss", MatchOutcomeKind::NoMatch, missing_query),
                case("false-positive", MatchOutcomeKind::NoMatch, query()),
            ],
        );
        assert_eq!(report.total_cases, 3);
        assert_eq!(report.correct_cases, 2);
        assert_eq!(report.false_positives, 1);
        assert_eq!(report.false_negatives, 0);
        let version = report
            .per_version
            .iter()
            .find(|stats| stats.version == "1.0")
            .unwrap();
        assert_eq!(version.total, 2);
        assert_eq!(version.misses, 1);
        assert_eq!(version.false_positives, 1);
    }

    #[test]
    fn regressions_are_reported_when_a_previously_correct_case_misses() {
        let matcher = make_matcher(vec![record("contoso-widget", "Contoso Widget", "1.0")]);
        let cases = vec![case("exact", MatchOutcomeKind::Exact, query())];
        let baseline = evaluate_matches(&matcher, &cases);
        let empty_matcher = make_matcher(Vec::new());
        let current = evaluate_matches(&empty_matcher, &cases);
        let regressions = compare_match_reports(&baseline, &current);
        assert_eq!(regressions.len(), 1);
        assert_eq!(regressions[0].case_id, "exact");
        assert_eq!(regressions[0].baseline_actual, MatchOutcomeKind::Exact);
        assert_eq!(regressions[0].kind, BenchmarkRegressionKind::OutcomeChanged);
        assert_eq!(
            regressions[0].current_actual,
            Some(MatchOutcomeKind::NoMatch)
        );
        assert_eq!(current.false_negatives, 1);
    }

    #[test]
    fn dropping_a_previously_correct_case_is_an_explicit_regression() {
        let matcher = make_matcher(vec![record("contoso-widget", "Contoso Widget", "1.0")]);
        let cases = vec![case("exact", MatchOutcomeKind::Exact, query())];
        let baseline = evaluate_matches(&matcher, &cases);
        let current = evaluate_matches(&matcher, &[]);
        let regressions = compare_match_reports(&baseline, &current);
        assert_eq!(regressions.len(), 1);
        assert_eq!(regressions[0].case_id, "exact");
        assert_eq!(
            regressions[0].kind,
            BenchmarkRegressionKind::MissingCurrentCase
        );
        assert_eq!(regressions[0].current_actual, None);
        let serialized = serde_json::to_value(&regressions[0]).unwrap();
        assert!(
            !serialized
                .as_object()
                .unwrap()
                .contains_key("current_actual")
        );

        let legacy: BenchmarkRegression = serde_json::from_value(serde_json::json!({
            "case_id": "exact",
            "target_id": "contoso-widget",
            "version": "1.0",
            "baseline_actual": "exact",
            "current_actual": "no-match"
        }))
        .unwrap();
        assert_eq!(legacy.kind, BenchmarkRegressionKind::OutcomeChanged);
        assert_eq!(legacy.current_actual, Some(MatchOutcomeKind::NoMatch));
    }

    #[test]
    fn cleanup_benchmark_compares_residuals_to_reference() {
        let report = evaluate_cleanup(&[
            CleanupObservation {
                case_id: "pass".into(),
                target_id: "contoso-widget".into(),
                tier: CorpusTier::Core,
                version: "1.0".into(),
                expected_residual_count: 2,
                actual_residual_count: 1,
            },
            CleanupObservation {
                case_id: "fail".into(),
                target_id: "contoso-widget".into(),
                tier: CorpusTier::Core,
                version: "1.1".into(),
                expected_residual_count: 0,
                actual_residual_count: 3,
            },
        ]);
        assert_eq!(report.total_cases, 2);
        assert_eq!(report.passed_cases, 1);
        assert_eq!(report.pass_rate_basis_points, 5_000);
        assert_eq!(report.failures.len(), 1);
        assert_eq!(report.failures[0].case_id, "fail");
    }

    #[test]
    fn maintenance_policy_schedules_refresh_review_and_withdrawal() {
        let policy = CatalogMaintenancePolicy {
            refresh_after_seconds: 100,
            withdraw_after_seconds: 500,
            max_consecutive_refresh_failures: 2,
        };
        let state = |age, failures| CatalogRecordMaintenanceState {
            record_id: "record".into(),
            last_successful_capture_epoch_seconds: 1_000u64 - age,
            consecutive_refresh_failures: failures,
            withdrawn: false,
        };
        assert_eq!(
            evaluate_maintenance(&state(50, 0), &policy, 1_000)
                .unwrap()
                .action,
            MaintenanceAction::Current
        );
        assert_eq!(
            evaluate_maintenance(&state(150, 0), &policy, 1_000)
                .unwrap()
                .action,
            MaintenanceAction::RefreshDue
        );
        assert_eq!(
            evaluate_maintenance(&state(150, 2), &policy, 1_000)
                .unwrap()
                .action,
            MaintenanceAction::WithdrawalReview
        );
        assert_eq!(
            evaluate_maintenance(&state(500, 0), &policy, 1_000)
                .unwrap()
                .action,
            MaintenanceAction::Withdraw
        );
    }

    #[test]
    fn refresh_state_tracks_failures_and_success_resets() {
        let mut state = CatalogMaintenanceState {
            schema_version: MAINTENANCE_STATE_SCHEMA_VERSION,
            records: Vec::new(),
        };
        record_refresh_result(&mut state, "record-b", false, 100).unwrap();
        record_refresh_result(&mut state, "record-a", false, 110).unwrap();
        record_refresh_result(&mut state, "record-b", false, 120).unwrap();
        let counts = maintenance_failure_counts(&state).unwrap();
        assert_eq!(counts.get("record-b"), Some(&2));
        assert_eq!(counts.get("record-a"), Some(&1));
        assert_eq!(state.records[0].record_id, "record-a");
        assert_eq!(state.records[1].record_id, "record-b");
        record_refresh_result(&mut state, "record-b", true, 130).unwrap();
        let counts = maintenance_failure_counts(&state).unwrap();
        assert_eq!(counts.get("record-b"), Some(&0));
        let record = state
            .records
            .iter()
            .find(|record| record.record_id == "record-b")
            .unwrap();
        assert_eq!(record.last_success_epoch_seconds, Some(130));
        assert_eq!(record.last_attempt_epoch_seconds, Some(130));
    }

    #[test]
    fn refresh_state_rejects_duplicate_records_and_backward_time() {
        let mut state = CatalogMaintenanceState {
            schema_version: MAINTENANCE_STATE_SCHEMA_VERSION,
            records: vec![
                CatalogRecordRefreshState {
                    record_id: "record".into(),
                    consecutive_refresh_failures: 0,
                    last_attempt_epoch_seconds: None,
                    last_success_epoch_seconds: None,
                },
                CatalogRecordRefreshState {
                    record_id: "record".into(),
                    consecutive_refresh_failures: 0,
                    last_attempt_epoch_seconds: None,
                    last_success_epoch_seconds: None,
                },
            ],
        };
        assert!(validate_maintenance_state(&state).is_err());
        state.records.pop();
        record_refresh_result(&mut state, "record", false, 100).unwrap();
        assert!(record_refresh_result(&mut state, "record", false, 99).is_err());
        assert!(record_refresh_result(&mut state, "bad id", false, 100).is_err());
    }

    #[test]
    fn benchmark_baseline_is_validated_locked_and_atomically_replaced() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("match-baseline.json");
        let matcher = make_matcher(vec![record("contoso-widget", "Contoso Widget", "1.0")]);
        let benchmark =
            evaluate_matches(&matcher, &[case("exact", MatchOutcomeKind::Exact, query())]);
        let run = MatchBenchmarkRun {
            schema_version: BENCHMARK_RUN_SCHEMA_VERSION,
            benchmark,
            regressions: Vec::new(),
        };
        validate_benchmark_run(&run).unwrap();

        let lock = lock_benchmark_baseline(&path).unwrap();
        assert!(matches!(
            lock_benchmark_baseline(&path),
            Err(BenchmarkError::BenchmarkBaselineUpdateInProgress)
        ));
        write_benchmark_baseline_atomic(&path, &run).unwrap();
        let written: MatchBenchmarkRun =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(written, run);
        assert!(
            !std::fs::read_dir(directory.path())
                .unwrap()
                .filter_map(Result::ok)
                .any(|entry| entry.file_name().to_string_lossy().contains(".tmp-")),
            "atomic replacement must not leave temporary baseline files"
        );
        drop(lock);
        assert!(lock_benchmark_baseline(&path).is_ok());

        let mut corrupt = run.clone();
        corrupt.benchmark.correct_cases = 0;
        assert!(write_benchmark_baseline_atomic(&path, &corrupt).is_err());
        let preserved: MatchBenchmarkRun =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(preserved, run);

        let mut empty = run.clone();
        empty.benchmark = evaluate_matches(&matcher, &[]);
        assert!(validate_benchmark_run(&empty).is_err());

        let mut invalid_regression = run.clone();
        invalid_regression.regressions = vec![BenchmarkRegression {
            case_id: "exact".into(),
            target_id: "contoso-widget".into(),
            version: "1.0".into(),
            kind: BenchmarkRegressionKind::MissingCurrentCase,
            baseline_actual: MatchOutcomeKind::Exact,
            current_actual: Some(MatchOutcomeKind::NoMatch),
        }];
        assert!(validate_benchmark_run(&invalid_regression).is_err());
    }

    #[test]
    fn maintenance_state_update_is_locked_and_atomically_replaced() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("refresh-state.json");
        let lock = lock_maintenance_state(&path).unwrap();
        assert!(matches!(
            lock_maintenance_state(&path),
            Err(BenchmarkError::MaintenanceStateUpdateInProgress)
        ));

        let mut state = CatalogMaintenanceState {
            schema_version: MAINTENANCE_STATE_SCHEMA_VERSION,
            records: Vec::new(),
        };
        record_refresh_result(&mut state, "record-a", false, 100).unwrap();
        write_maintenance_state_atomic(&path, &state).unwrap();
        record_refresh_result(&mut state, "record-a", false, 110).unwrap();
        write_maintenance_state_atomic(&path, &state).unwrap();

        let loaded = load_maintenance_state(&path).unwrap().unwrap();
        let record = &loaded.records[0];
        assert_eq!(record.consecutive_refresh_failures, 2);
        assert_eq!(record.last_attempt_epoch_seconds, Some(110));
        assert!(maintenance_state_lock_path(&path).exists());
        assert!(
            !std::fs::read_dir(directory.path())
                .unwrap()
                .filter_map(Result::ok)
                .any(|entry| entry.file_name().to_string_lossy().contains(".tmp-")),
            "atomic replacement must not leave temporary state files"
        );
        drop(lock);
        assert!(lock_maintenance_state(&path).is_ok());
    }
}
