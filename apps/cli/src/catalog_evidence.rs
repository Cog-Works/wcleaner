//! Offline catalog and local trace-log evidence for read-only uninstall planning.
//!
//! The reports are advisory review metadata only: they never authorize catalog
//! replay and never fail a plan merely because the cache, trust store, or local
//! log library is absent or corrupt.

fn candidate_summary(candidate: &wcleaner_catalog_matching::CatalogCandidate) -> serde_json::Value {
    serde_json::json!({
        "record_id": candidate.record.record_id,
        "product_id": candidate.record.product_id,
        "display_name": candidate.record.display_name,
        "version": candidate.record.version,
        "locale": candidate.record.locale,
        "architecture": candidate.record.architecture,
        "score": candidate.score,
        "identity_exact": candidate.identity_exact,
        "mismatches": candidate.mismatches,
        "missing_dimensions": candidate.missing_dimensions,
    })
}

pub(crate) fn match_summary(
    report: &wcleaner_catalog_matching::CatalogMatchReport,
) -> serde_json::Value {
    use wcleaner_catalog_matching::CatalogMatchOutcome;
    let (outcome, candidates, nearest) = match &report.outcome {
        CatalogMatchOutcome::Exact { candidate } => {
            ("exact", vec![candidate_summary(candidate)], None)
        }
        CatalogMatchOutcome::Ambiguous { candidates } => (
            "ambiguous",
            candidates.iter().map(candidate_summary).collect(),
            None,
        ),
        CatalogMatchOutcome::Mismatched { candidates } => (
            "mismatched",
            candidates.iter().map(candidate_summary).collect(),
            None,
        ),
        CatalogMatchOutcome::Revoked { candidate } => {
            ("revoked", vec![candidate_summary(candidate)], None)
        }
        CatalogMatchOutcome::NoMatch { nearest } => (
            "no-match",
            Vec::new(),
            nearest.as_ref().map(candidate_summary),
        ),
    };
    serde_json::json!({
        "outcome": outcome,
        "recommendation": report.recommendation,
        "freshness": report.freshness,
        "candidates": candidates,
        "nearest": nearest,
        "cache_issues": report.cache_issues,
        "explanations": report.explanations,
    })
}

pub(crate) fn query_for_entry(
    entry: &wcleaner_core::InstallEntry,
) -> wcleaner_catalog_matching::InstalledProgramQuery {
    wcleaner_catalog_matching::InstalledProgramQuery {
        product_id: None,
        display_name: entry.display_name.clone(),
        version: entry.version.clone(),
        locale: None,
        architecture: None,
    }
}

fn unavailable_catalog_match(
    query: Option<&wcleaner_catalog_matching::InstalledProgramQuery>,
    reason: String,
) -> serde_json::Value {
    serde_json::json!({
        "available": false,
        "read_only": true,
        "execution_authorized": false,
        "reason": reason,
        "query": query,
        "note": "catalog evidence is advisory only; local tracing or forced review remains required",
    })
}

pub(crate) fn for_query(
    query: &wcleaner_catalog_matching::InstalledProgramQuery,
    trust_path: &std::path::Path,
    cache_root: &std::path::Path,
) -> serde_json::Value {
    let loaded = (|| -> Result<wcleaner_catalog::CachedCatalog, String> {
        let keys = wcleaner_catalog::load_trusted_key_store(trust_path)
            .map_err(|error| format!("trust store unavailable: {error}"))?;
        let cache = wcleaner_catalog::CatalogCache::new(cache_root);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        cache
            .load_last_known_good(&keys, now)
            .map_err(|error| format!("signed cache unavailable: {error}"))
    })();
    match loaded {
        Ok(cached) => {
            let matcher = wcleaner_catalog_matching::CatalogMatcher::from_owned_cached(cached);
            let report = matcher.match_program(query);
            serde_json::json!({
                "available": true,
                "read_only": true,
                "execution_authorized": false,
                "query": query,
                // Architecture is marked as supplied only when target evidence
                // carries it. Inventory registry view is evidence about the
                // registration view, not proof of product architecture.
                "architecture_evidence": if query.architecture.is_some() {
                    "supplied-by-target-evidence"
                } else {
                    "unavailable"
                },
                "report": match_summary(&report),
            })
        }
        Err(reason) => unavailable_catalog_match(Some(query), reason),
    }
}

fn unavailable_local_logs(reason: String) -> serde_json::Value {
    serde_json::json!({
        "available": false,
        "read_only": true,
        "execution_authorized": false,
        "reason": reason,
        "note": "local trace-log evidence is advisory only; absence or corruption must not be treated as a cleanup authorization",
    })
}

pub(crate) fn local_logs_for_query(
    library_root: &std::path::Path,
    query: &wcleaner_catalog_matching::InstalledProgramQuery,
) -> serde_json::Value {
    let library = wcleaner_trace_library::TraceLibrary::new(library_root.to_path_buf());
    match wcleaner_catalog_matching::match_local_trace_library(&library, query) {
        Ok(report) => serde_json::json!({
            "available": true,
            "read_only": true,
            "execution_authorized": false,
            "library": library_root,
            "match_count": report.match_count,
            "exact_identity_count": report.exact_identity_count,
            "mismatch_count": report.mismatch_count,
            "truncated": report.truncated,
            "candidates": report.candidates,
            "explanations": report.explanations,
        }),
        Err(error) => unavailable_local_logs(format!("trace library unavailable: {error}")),
    }
}

pub(crate) fn combined_for_query(
    library_root: &std::path::Path,
    query: &wcleaner_catalog_matching::InstalledProgramQuery,
    trust_path: &std::path::Path,
    cache_root: &std::path::Path,
    identity_source: &str,
) -> serde_json::Value {
    let local_trace_logs = local_logs_for_query(library_root, query);
    let catalog_match = for_query(query, trust_path, cache_root);
    serde_json::json!({
        "read_only": true,
        "execution_authorized": false,
        "query": query,
        "identity_source": identity_source,
        "local_trace_logs": local_trace_logs,
        "catalog_match": catalog_match,
        "review_note": "local and remote log suggestions are evidence for review only; version, locale, architecture, ownership, capture completeness, freshness, and revocation state must be reviewed before custom cleanup",
    })
}

pub(crate) fn combined_for_optional_query(
    library_root: &std::path::Path,
    query: Option<&wcleaner_catalog_matching::InstalledProgramQuery>,
    trust_path: &std::path::Path,
    cache_root: &std::path::Path,
    identity_source: &str,
) -> serde_json::Value {
    if let Some(query) = query {
        return combined_for_query(library_root, query, trust_path, cache_root, identity_source);
    }
    serde_json::json!({
        "read_only": true,
        "execution_authorized": false,
        "query": serde_json::Value::Null,
        "identity_source": identity_source,
        "local_trace_logs": unavailable_local_logs(
            "target display identity is unavailable, so no local trace-log query was made".into()
        ),
        "catalog_match": unavailable_catalog_match(
            None,
            "target display identity is unavailable, so no catalog query was made".into(),
        ),
        "review_note": "a path-only forced-removal target does not prove product identity; rerun with an exact reviewed name before consulting log suggestions",
    })
}
