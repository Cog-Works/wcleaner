//! Offline catalog-match evidence for read-only uninstall planning.
//!
//! The report is advisory review metadata only: it never authorizes catalog
//! replay and never fails a plan merely because the cache or trust store is
//! absent or corrupt.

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

pub fn for_entry(
    entry: &wcleaner_core::InstallEntry,
    trust_path: &std::path::Path,
    cache_root: &std::path::Path,
) -> serde_json::Value {
    let query = wcleaner_catalog_matching::InstalledProgramQuery {
        product_id: None,
        display_name: entry.display_name.clone(),
        version: entry.version.clone(),
        locale: None,
        architecture: None,
    };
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
            let matcher = wcleaner_catalog_matching::CatalogMatcher::from_cached(&cached);
            let report = matcher.match_program(&query);
            serde_json::json!({
                "available": true,
                "read_only": true,
                "execution_authorized": false,
                "query": query,
                // Inventory registry view is evidence about the registration
                // view, not proof of product architecture, so no architecture
                // dimension is fabricated here.
                "architecture_evidence": "unavailable",
                "report": match_summary(&report),
            })
        }
        Err(reason) => serde_json::json!({
            "available": false,
            "read_only": true,
            "execution_authorized": false,
            "reason": reason,
            "query": query,
            "note": "catalog evidence is advisory only; local tracing or forced review remains required",
        }),
    }
}
