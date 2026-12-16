use serde::{Deserialize, Serialize};
use wcleaner_catalog::{CachedCatalog, CatalogFreshness, CatalogRecord};
use wcleaner_trace_library::{TraceLibrary, TraceLibraryError, TraceLogSummary};
use wcleaner_tracing::TraceArchitecture;

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct InstalledProgramQuery {
    pub product_id: Option<String>,
    pub display_name: String,
    pub version: Option<String>,
    pub locale: Option<String>,
    pub architecture: Option<TraceArchitecture>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CatalogFilter {
    pub text: Option<String>,
    pub version: Option<String>,
    pub locale: Option<String>,
    pub architecture: Option<TraceArchitecture>,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub enum MatchDimension {
    Version,
    Locale,
    Architecture,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum MatchMismatch {
    ProductId {
        installed: String,
        catalog: String,
    },
    DisplayName {
        installed: String,
        catalog: String,
    },
    Version {
        installed: String,
        catalog: String,
    },
    Locale {
        installed: String,
        catalog: String,
    },
    Architecture {
        installed: TraceArchitecture,
        catalog: TraceArchitecture,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CatalogCandidate {
    pub record: CatalogRecord,
    pub score: u32,
    pub identity_exact: bool,
    pub mismatches: Vec<MatchMismatch>,
    pub missing_dimensions: Vec<MatchDimension>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum CatalogMatchOutcome {
    Exact { candidate: CatalogCandidate },
    Ambiguous { candidates: Vec<CatalogCandidate> },
    Mismatched { candidates: Vec<CatalogCandidate> },
    Revoked { candidate: CatalogCandidate },
    NoMatch { nearest: Option<CatalogCandidate> },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum MatchRecommendation {
    UseCatalogTrace,
    ReviewCatalogCandidates,
    ReviewMismatchedRecords,
    DoNotReplayRevokedRecord,
    FallbackToLocalTraceOrForcedReview,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CatalogMatchReport {
    pub outcome: CatalogMatchOutcome,
    pub recommendation: MatchRecommendation,
    pub freshness: CatalogFreshness,
    pub cache_issues: Vec<String>,
    pub explanations: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct CatalogMatcher {
    records: Vec<CatalogRecord>,
    revoked_records: Vec<CatalogRecord>,
    freshness: CatalogFreshness,
    cache_issues: Vec<String>,
}

impl CatalogMatcher {
    pub fn from_cached(cached: &CachedCatalog) -> Self {
        Self {
            records: cached.records.clone(),
            revoked_records: cached.revoked_records.clone(),
            freshness: cached.freshness,
            cache_issues: cached.issues.clone(),
        }
    }

    pub fn search<'a>(&'a self, filter: &CatalogFilter) -> Vec<&'a CatalogRecord> {
        let mut records = self
            .records
            .iter()
            .filter(|record| {
                text_matches(filter.text.as_deref(), record)
                    && filter
                        .version
                        .as_deref()
                        .is_none_or(|version| version.eq_ignore_ascii_case(&record.version))
                    && filter
                        .locale
                        .as_deref()
                        .is_none_or(|locale| locale.eq_ignore_ascii_case(&record.locale))
                    && filter
                        .architecture
                        .as_ref()
                        .is_none_or(|architecture| architecture == &record.architecture)
            })
            .collect::<Vec<_>>();
        records.sort_by(|left, right| left.record_id.cmp(&right.record_id));
        records
    }

    pub fn match_program(&self, query: &InstalledProgramQuery) -> CatalogMatchReport {
        let active = ranked_candidates(query, &self.records);
        let exact = active
            .iter()
            .filter(|candidate| {
                candidate.identity_exact
                    && candidate.mismatches.is_empty()
                    && candidate.missing_dimensions.is_empty()
            })
            .cloned()
            .collect::<Vec<_>>();
        let exact_revoked = ranked_candidates(query, &self.revoked_records)
            .into_iter()
            .filter(|candidate| {
                candidate.identity_exact
                    && candidate.mismatches.is_empty()
                    && candidate.missing_dimensions.is_empty()
            })
            .collect::<Vec<_>>();
        let mut explanations = Vec::new();
        if self.freshness == CatalogFreshness::Stale {
            explanations.push(
                "catalog cache is stale; use requires review even when the record matches".into(),
            );
        }
        for issue in &self.cache_issues {
            explanations.push(format!("catalog cache issue: {issue}"));
        }

        let (outcome, mut recommendation) = if exact.len() == 1 {
            explanations.push(
                "product identity, version, locale, and architecture all match exactly".into(),
            );
            (
                CatalogMatchOutcome::Exact {
                    candidate: exact[0].clone(),
                },
                MatchRecommendation::UseCatalogTrace,
            )
        } else if exact.len() > 1 {
            explanations
                .push("multiple catalog records satisfy every supplied exact dimension".into());
            (
                CatalogMatchOutcome::Ambiguous { candidates: exact },
                MatchRecommendation::ReviewCatalogCandidates,
            )
        } else if let Some(candidate) = exact_revoked.first() {
            explanations.push(
                "an exact catalog record was revoked and must not be replayed, even when other active records are similar"
                    .into(),
            );
            (
                CatalogMatchOutcome::Revoked {
                    candidate: candidate.clone(),
                },
                MatchRecommendation::DoNotReplayRevokedRecord,
            )
        } else if !active.is_empty() {
            let unverified = active
                .iter()
                .filter(|candidate| candidate.mismatches.is_empty())
                .cloned()
                .collect::<Vec<_>>();
            if !unverified.is_empty() {
                explanations.push(
                    "identity is fuzzy/incomplete or at least one version, locale, or architecture dimension is unverified or ambiguous"
                        .into(),
                );
                (
                    CatalogMatchOutcome::Ambiguous {
                        candidates: unverified,
                    },
                    MatchRecommendation::ReviewCatalogCandidates,
                )
            } else {
                explanations.push(
                    "similar catalog records exist, but at least one supplied dimension mismatches; replay is not allowed silently"
                        .into(),
                );
                (
                    CatalogMatchOutcome::Mismatched { candidates: active },
                    MatchRecommendation::ReviewMismatchedRecords,
                )
            }
        } else {
            let revoked = ranked_candidates(query, &self.revoked_records);
            if let Some(candidate) = revoked.first() {
                explanations.push(
                    "the best matching catalog record was revoked and must not be replayed".into(),
                );
                (
                    CatalogMatchOutcome::Revoked {
                        candidate: candidate.clone(),
                    },
                    MatchRecommendation::DoNotReplayRevokedRecord,
                )
            } else {
                let nearest = nearest_candidate(query, &self.records);
                explanations.push(
                    "no catalog record matches the installed product; use local tracing or forced-removal review instead"
                        .into(),
                );
                (
                    CatalogMatchOutcome::NoMatch { nearest },
                    MatchRecommendation::FallbackToLocalTraceOrForcedReview,
                )
            }
        };

        if self.freshness == CatalogFreshness::Stale
            && recommendation == MatchRecommendation::UseCatalogTrace
        {
            recommendation = MatchRecommendation::ReviewCatalogCandidates;
        }
        CatalogMatchReport {
            outcome,
            recommendation,
            freshness: self.freshness,
            cache_issues: self.cache_issues.clone(),
            explanations,
        }
    }
}

pub const MAX_LOCAL_LOG_CANDIDATES: usize = 20;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum LocalLogMismatch {
    ProductId {
        installed: String,
        log: String,
    },
    DisplayName {
        installed: String,
        log: String,
    },
    Version {
        installed: String,
        log: String,
    },
    Architecture {
        installed: TraceArchitecture,
        log: TraceArchitecture,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LocalLogCandidate {
    pub summary: TraceLogSummary,
    pub score: u32,
    pub identity_exact: bool,
    pub mismatches: Vec<LocalLogMismatch>,
    pub missing_dimensions: Vec<MatchDimension>,
    pub review_notes: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LocalLogMatchReport {
    pub match_count: usize,
    pub exact_identity_count: usize,
    pub mismatch_count: usize,
    pub truncated: bool,
    pub candidates: Vec<LocalLogCandidate>,
    pub explanations: Vec<String>,
}

/// Match an installed program against locally captured/imported trace logs.
/// The result is review evidence only: local logs are data, and fuzzy identity
/// never authorizes replay or cleanup by itself.
pub fn match_local_trace_library(
    library: &TraceLibrary,
    query: &InstalledProgramQuery,
) -> Result<LocalLogMatchReport, TraceLibraryError> {
    let summaries = library.list()?;
    let mut candidates = summaries
        .iter()
        .filter_map(|summary| score_local_log_candidate(query, summary))
        .collect::<Vec<_>>();
    candidates.sort_by(|left, right| {
        right
            .score
            .cmp(&left.score)
            .then_with(|| left.summary.display_name.cmp(&right.summary.display_name))
            .then_with(|| left.summary.log_id.cmp(&right.summary.log_id))
    });
    let match_count = candidates.len();
    let exact_identity_count = candidates
        .iter()
        .filter(|candidate| candidate.identity_exact)
        .count();
    let mismatch_count = candidates
        .iter()
        .filter(|candidate| !candidate.mismatches.is_empty())
        .count();
    let truncated = match_count > MAX_LOCAL_LOG_CANDIDATES;
    candidates.truncate(MAX_LOCAL_LOG_CANDIDATES);

    let mut explanations = Vec::new();
    if match_count == 0 {
        explanations.push(
            "no local trace log matches the target identity; catalog review or forced-removal scanning remains necessary"
                .into(),
        );
    } else {
        explanations.push(
            "local trace log suggestions are advisory data; review exact identity, version, architecture, locale, ownership, and capture completeness before cleanup"
                .into(),
        );
    }
    explanations.push(
        "the local trace-log format does not record product locale, so locale remains unverified for local candidates"
            .into(),
    );
    if truncated {
        explanations.push(format!(
            "local trace log suggestions were bounded to {MAX_LOCAL_LOG_CANDIDATES} of {match_count} matches"
        ));
    }
    Ok(LocalLogMatchReport {
        match_count,
        exact_identity_count,
        mismatch_count,
        truncated,
        candidates,
        explanations,
    })
}

fn score_local_log_candidate(
    query: &InstalledProgramQuery,
    summary: &TraceLogSummary,
) -> Option<LocalLogCandidate> {
    let query_name = normalize_text(&query.display_name);
    let log_name = normalize_text(&summary.display_name);
    let display_exact = !query_name.is_empty() && query_name == log_name;
    let query_product_id = query
        .product_id
        .as_deref()
        .filter(|value| !value.trim().is_empty());
    let log_product_id = summary
        .product_id
        .as_deref()
        .filter(|value| !value.trim().is_empty());
    let product_exact = match (query_product_id, log_product_id) {
        (Some(query_id), Some(log_id)) => query_id.eq_ignore_ascii_case(log_id),
        _ => false,
    };

    let mut score = 0u32;
    if display_exact {
        score += 100;
    } else {
        let containment = query_name.len() >= 4
            && log_name.len() >= 4
            && (query_name.contains(&log_name) || log_name.contains(&query_name));
        if containment {
            score += 60;
        } else {
            score += token_overlap_score(&query_name, &log_name);
        }
    }
    if product_exact {
        score += 60;
    }
    if score < 40 {
        return None;
    }

    let identity_exact = display_exact;
    let mut mismatches = Vec::new();
    let mut missing_dimensions = Vec::new();
    let mut review_notes = Vec::new();
    if !identity_exact {
        review_notes.push(
            "display identity is fuzzy or partial; this log is a review candidate only".into(),
        );
    }
    if let Some(query_id) = query_product_id {
        match log_product_id {
            Some(log_id) if !query_id.eq_ignore_ascii_case(log_id) => {
                mismatches.push(LocalLogMismatch::ProductId {
                    installed: query_id.into(),
                    log: log_id.into(),
                });
            }
            None => review_notes.push(
                "the target product ID cannot be verified because this local log does not record one"
                    .into(),
            ),
            _ => {}
        }
    }
    if product_exact && !display_exact {
        mismatches.push(LocalLogMismatch::DisplayName {
            installed: query.display_name.clone(),
            log: summary.display_name.clone(),
        });
    }

    match (
        query
            .version
            .as_deref()
            .filter(|value| !value.trim().is_empty()),
        summary
            .version
            .as_deref()
            .filter(|value| !value.trim().is_empty()),
    ) {
        (Some(installed), Some(log)) if installed.eq_ignore_ascii_case(log) => {}
        (Some(installed), Some(log)) => mismatches.push(LocalLogMismatch::Version {
            installed: installed.into(),
            log: log.into(),
        }),
        (Some(_), None) => {
            missing_dimensions.push(MatchDimension::Version);
            review_notes.push(
                "the local log does not record a version, so version compatibility is unverified"
                    .into(),
            );
        }
        (None, _) => {
            missing_dimensions.push(MatchDimension::Version);
            review_notes.push(
                "the target version is unavailable, so local-log version compatibility is unverified"
                    .into(),
            );
        }
    }

    match &query.architecture {
        Some(architecture) if architecture == &summary.architecture => {}
        Some(architecture) => mismatches.push(LocalLogMismatch::Architecture {
            installed: architecture.clone(),
            log: summary.architecture.clone(),
        }),
        None => {
            missing_dimensions.push(MatchDimension::Architecture);
            review_notes.push(
                "the target architecture is unavailable, so local-log architecture compatibility is unverified"
                    .into(),
            );
        }
    }
    missing_dimensions.push(MatchDimension::Locale);

    Some(LocalLogCandidate {
        summary: summary.clone(),
        score,
        identity_exact,
        mismatches,
        missing_dimensions,
        review_notes,
    })
}

fn ranked_candidates(
    query: &InstalledProgramQuery,
    records: &[CatalogRecord],
) -> Vec<CatalogCandidate> {
    let mut candidates = records
        .iter()
        .map(|record| score_candidate(query, record))
        .filter(|candidate| candidate.score >= 60)
        .collect::<Vec<_>>();
    candidates.sort_by(|left, right| {
        right
            .score
            .cmp(&left.score)
            .then_with(|| left.record.record_id.cmp(&right.record.record_id))
    });
    candidates
}

fn nearest_candidate(
    query: &InstalledProgramQuery,
    records: &[CatalogRecord],
) -> Option<CatalogCandidate> {
    records
        .iter()
        .map(|record| score_candidate(query, record))
        .filter(|candidate| candidate.score > 0)
        .max_by(|left, right| {
            left.score
                .cmp(&right.score)
                .then_with(|| right.record.record_id.cmp(&left.record.record_id))
        })
}

fn score_candidate(query: &InstalledProgramQuery, record: &CatalogRecord) -> CatalogCandidate {
    let mut score = 0;
    let mut mismatches = Vec::new();
    let mut missing_dimensions = Vec::new();
    let query_name = normalize_text(&query.display_name);
    let record_name = normalize_text(&record.display_name);
    let display_exact = !query_name.is_empty() && query_name == record_name;

    if let Some(product_id) = query
        .product_id
        .as_deref()
        .filter(|value| !value.trim().is_empty())
    {
        if product_id.eq_ignore_ascii_case(&record.product_id) {
            score += 100;
        } else {
            mismatches.push(MatchMismatch::ProductId {
                installed: product_id.into(),
                catalog: record.product_id.clone(),
            });
        }
    }
    if display_exact {
        score += 100;
    } else {
        let containment = query_name.len() >= 4
            && record_name.len() >= 4
            && (query_name.contains(&record_name) || record_name.contains(&query_name));
        if containment {
            score += 60;
        } else {
            score += token_overlap_score(&query_name, &record_name);
        }
        if query
            .product_id
            .as_deref()
            .is_some_and(|product_id| product_id.eq_ignore_ascii_case(&record.product_id))
        {
            mismatches.push(MatchMismatch::DisplayName {
                installed: query.display_name.clone(),
                catalog: record.display_name.clone(),
            });
        }
    }

    match query
        .version
        .as_deref()
        .filter(|value| !value.trim().is_empty())
    {
        Some(version) if version.eq_ignore_ascii_case(&record.version) => score += 30,
        Some(version) => mismatches.push(MatchMismatch::Version {
            installed: version.into(),
            catalog: record.version.clone(),
        }),
        None => missing_dimensions.push(MatchDimension::Version),
    }
    match query
        .locale
        .as_deref()
        .filter(|value| !value.trim().is_empty())
    {
        Some(locale) if locale.eq_ignore_ascii_case(&record.locale) => score += 10,
        Some(locale) => mismatches.push(MatchMismatch::Locale {
            installed: locale.into(),
            catalog: record.locale.clone(),
        }),
        None => missing_dimensions.push(MatchDimension::Locale),
    }
    match &query.architecture {
        Some(architecture) if architecture == &record.architecture => score += 10,
        Some(architecture) => mismatches.push(MatchMismatch::Architecture {
            installed: architecture.clone(),
            catalog: record.architecture.clone(),
        }),
        None => missing_dimensions.push(MatchDimension::Architecture),
    }

    CatalogCandidate {
        record: record.clone(),
        score,
        identity_exact: display_exact,
        mismatches,
        missing_dimensions,
    }
}

fn text_matches(text: Option<&str>, record: &CatalogRecord) -> bool {
    let Some(text) = text.filter(|text| !text.trim().is_empty()) else {
        return true;
    };
    let needle = normalize_text(text);
    let fields = [
        &record.record_id,
        &record.product_id,
        &record.display_name,
        &record.version,
        &record.locale,
    ];
    needle.split_whitespace().all(|token| {
        fields
            .iter()
            .any(|value| normalize_text(value).contains(token))
    })
}

fn normalize_text(value: &str) -> String {
    let mut normalized = String::with_capacity(value.len());
    for character in value.chars() {
        if character.is_alphanumeric() {
            normalized.extend(character.to_lowercase());
        } else {
            normalized.push(' ');
        }
    }
    normalized.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn token_overlap_score(query: &str, candidate: &str) -> u32 {
    let query_tokens = query
        .split_whitespace()
        .filter(|token| token.len() >= 2)
        .collect::<std::collections::BTreeSet<_>>();
    if query_tokens.is_empty() {
        return 0;
    }
    let candidate_tokens = candidate
        .split_whitespace()
        .filter(|token| token.len() >= 2)
        .collect::<std::collections::BTreeSet<_>>();
    let overlap = query_tokens.intersection(&candidate_tokens).count() as u32;
    (overlap * 40) / (query_tokens.len() as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    use wcleaner_catalog::CatalogFreshness;
    use wcleaner_core::Confidence;
    use wcleaner_tracing::{
        NormalizedOperation, NormalizedTarget, NormalizedTrace, NormalizedTraceRecord,
        ReplayDisposition, ReplaySummary, ScopedPath, TraceBeforeState, TraceOs, TracePathScope,
    };

    fn record(record_id: &str, version: &str) -> CatalogRecord {
        CatalogRecord {
            record_id: record_id.into(),
            product_id: "{FIXTURE}".into(),
            display_name: "Fixture App".into(),
            version: version.into(),
            locale: "en-US".into(),
            architecture: TraceArchitecture::X64,
            normalized_trace: NormalizedTrace {
                schema_version: 1,
                trace_id: format!("trace-{record_id}"),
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
                            relative_path: "Fixture/app.exe".into(),
                        },
                        is_dir: false,
                    },
                    before_state: Some(TraceBeforeState::Absent),
                    ownership_confidence: Confidence::High,
                    shared_resource: false,
                    metadata: BTreeMap::new(),
                    disposition: ReplayDisposition::Automatic,
                    review_reasons: vec![],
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

    fn query(version: Option<&str>) -> InstalledProgramQuery {
        InstalledProgramQuery {
            product_id: Some("{FIXTURE}".into()),
            display_name: "Fixture App".into(),
            version: version.map(str::to_string),
            locale: Some("en-US".into()),
            architecture: Some(TraceArchitecture::X64),
        }
    }

    fn matcher(
        records: Vec<CatalogRecord>,
        revoked_records: Vec<CatalogRecord>,
        freshness: CatalogFreshness,
    ) -> CatalogMatcher {
        CatalogMatcher::from_cached(&CachedCatalog {
            index_version: 1,
            freshness,
            records,
            revoked_records,
            revoked_record_ids: BTreeSet::new(),
            issues: vec![],
        })
    }

    #[test]
    fn exact_match_uses_catalog_trace() {
        let matcher = matcher(
            vec![record("fixture-1", "1.0.0")],
            vec![],
            CatalogFreshness::Fresh,
        );
        let report = matcher.match_program(&query(Some("1.0.0")));
        assert!(matches!(report.outcome, CatalogMatchOutcome::Exact { .. }));
        assert_eq!(report.recommendation, MatchRecommendation::UseCatalogTrace);
    }

    #[test]
    fn unicode_letters_are_significant_in_exact_identity() {
        let mut localized = record("fixture-unicode", "1.0.0");
        localized.display_name = "Fixture Appé".into();
        let matcher = matcher(vec![localized], vec![], CatalogFreshness::Fresh);
        let mut localized_query = query(Some("1.0.0"));
        localized_query.display_name = "Fixture Appé".into();
        let exact = matcher.match_program(&localized_query);
        assert!(matches!(exact.outcome, CatalogMatchOutcome::Exact { .. }));

        let mut ascii_stem_query = query(Some("1.0.0"));
        ascii_stem_query.display_name = "Fixture App".into();
        let report = matcher.match_program(&ascii_stem_query);
        assert!(!matches!(report.outcome, CatalogMatchOutcome::Exact { .. }));
        assert_ne!(report.recommendation, MatchRecommendation::UseCatalogTrace);
    }

    #[test]
    fn fuzzy_display_containment_is_never_an_exact_replay_match() {
        let matcher = matcher(
            vec![record("fixture-1", "1.0.0")],
            vec![],
            CatalogFreshness::Fresh,
        );
        let mut partial = query(Some("1.0.0"));
        partial.display_name = "Fixture".into();
        let report = matcher.match_program(&partial);
        assert!(!matches!(report.outcome, CatalogMatchOutcome::Exact { .. }));
        assert_ne!(report.recommendation, MatchRecommendation::UseCatalogTrace);
    }

    #[test]
    fn missing_version_with_multiple_records_is_ambiguous() {
        let matcher = matcher(
            vec![record("fixture-1", "1.0.0"), record("fixture-2", "2.0.0")],
            vec![],
            CatalogFreshness::Fresh,
        );
        let report = matcher.match_program(&query(None));
        assert!(matches!(
            report.outcome,
            CatalogMatchOutcome::Ambiguous { .. }
        ));
        assert_eq!(
            report.recommendation,
            MatchRecommendation::ReviewCatalogCandidates
        );
    }

    #[test]
    fn version_mismatch_requires_review_and_is_not_replayed() {
        let matcher = matcher(
            vec![record("fixture-1", "1.0.0")],
            vec![],
            CatalogFreshness::Fresh,
        );
        let report = matcher.match_program(&query(Some("2.0.0")));
        assert!(matches!(
            report.outcome,
            CatalogMatchOutcome::Mismatched { .. }
        ));
        assert_eq!(
            report.recommendation,
            MatchRecommendation::ReviewMismatchedRecords
        );
    }

    #[test]
    fn locale_and_architecture_mismatches_are_explained() {
        let matcher = matcher(
            vec![record("fixture-1", "1.0.0")],
            vec![],
            CatalogFreshness::Fresh,
        );
        let mut mismatched = query(Some("1.0.0"));
        mismatched.locale = Some("fr-FR".into());
        mismatched.architecture = Some(TraceArchitecture::Arm64);
        let report = matcher.match_program(&mismatched);
        let CatalogMatchOutcome::Mismatched { candidates } = report.outcome else {
            panic!("expected mismatched outcome");
        };
        assert!(
            candidates[0]
                .mismatches
                .iter()
                .any(|mismatch| matches!(mismatch, MatchMismatch::Locale { .. }))
        );
        assert!(
            candidates[0]
                .mismatches
                .iter()
                .any(|mismatch| matches!(mismatch, MatchMismatch::Architecture { .. }))
        );
    }

    #[test]
    fn no_match_falls_back_without_inventory_upload() {
        let matcher = matcher(
            vec![record("fixture-1", "1.0.0")],
            vec![],
            CatalogFreshness::Fresh,
        );
        let mut unknown = query(Some("1.0.0"));
        unknown.product_id = Some("{OTHER}".into());
        unknown.display_name = "Different Product".into();
        let report = matcher.match_program(&unknown);
        assert!(matches!(
            report.outcome,
            CatalogMatchOutcome::NoMatch { .. }
        ));
        assert_eq!(
            report.recommendation,
            MatchRecommendation::FallbackToLocalTraceOrForcedReview
        );
    }

    #[test]
    fn stale_offline_cache_is_explicitly_marked_for_review() {
        let matcher = matcher(
            vec![record("fixture-1", "1.0.0")],
            vec![],
            CatalogFreshness::Stale,
        );
        let report = matcher.match_program(&query(Some("1.0.0")));
        assert!(matches!(report.outcome, CatalogMatchOutcome::Exact { .. }));
        assert_eq!(report.freshness, CatalogFreshness::Stale);
        assert_eq!(
            report.recommendation,
            MatchRecommendation::ReviewCatalogCandidates
        );
    }

    #[test]
    fn revoked_record_is_explained_and_not_replayed() {
        let revoked = record("fixture-revoked", "1.0.0");
        let matcher = matcher(vec![], vec![revoked], CatalogFreshness::Fresh);
        let report = matcher.match_program(&query(Some("1.0.0")));
        assert!(matches!(
            report.outcome,
            CatalogMatchOutcome::Revoked { .. }
        ));
        assert_eq!(
            report.recommendation,
            MatchRecommendation::DoNotReplayRevokedRecord
        );
    }

    #[test]
    fn exact_revoked_record_outranks_similar_mismatched_active_records() {
        let active = record("fixture-active", "2.0.0");
        let revoked = record("fixture-revoked", "1.0.0");
        let matcher = matcher(vec![active], vec![revoked], CatalogFreshness::Fresh);
        let report = matcher.match_program(&query(Some("1.0.0")));
        let CatalogMatchOutcome::Revoked { candidate } = report.outcome else {
            panic!("expected revoked outcome");
        };
        assert_eq!(candidate.record.record_id, "fixture-revoked");
        assert_eq!(
            report.recommendation,
            MatchRecommendation::DoNotReplayRevokedRecord
        );
    }

    #[test]
    fn search_filters_local_catalog_records() {
        let matcher = matcher(
            vec![record("fixture-1", "1.0.0"), record("fixture-2", "2.0.0")],
            vec![],
            CatalogFreshness::Fresh,
        );
        let results = matcher.search(&CatalogFilter {
            text: Some("fixture".into()),
            version: Some("2.0.0".into()),
            locale: Some("en-US".into()),
            architecture: Some(TraceArchitecture::X64),
        });
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].record_id, "fixture-2");
    }

    #[test]
    fn search_tokens_can_match_across_name_and_version_fields() {
        let matcher = matcher(
            vec![record("fixture-1", "1.0.0"), record("fixture-2", "2.0.0")],
            vec![],
            CatalogFreshness::Fresh,
        );
        let results = matcher.search(&CatalogFilter {
            text: Some("fixture 2".into()),
            ..CatalogFilter::default()
        });
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].record_id, "fixture-2");
    }
}
