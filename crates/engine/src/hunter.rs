//! Shared hunter-mode target binding.

//! Hunter-mode target binding shared by the CLI and desktop app. A live
//! window process id must resolve to exactly one inventory identity; ambiguous
//! or unmatched targets are hard errors, never guesses.

/// Bind a live window pid to exactly one stable install id. Returns the id and
/// the matching window identities. An explicit approved stable id must match
/// the live evidence exactly - stale consent never executes.
pub fn resolve_hunter_stable_id(
    windows: &[wcleaner_windows::HunterWindowIdentity],
    pid: u32,
    stable_id: Option<&str>,
) -> Result<(String, Vec<wcleaner_windows::HunterWindowIdentity>), String> {
    let matching_windows = windows
        .iter()
        .filter(|window| window.process_id == pid)
        .cloned()
        .collect::<Vec<_>>();
    if matching_windows.is_empty() {
        return Err(format!(
            "hunter process id does not identify a live visible window: {pid}"
        ));
    }
    let mut matched_ids = matching_windows
        .iter()
        .flat_map(|window| {
            window
                .install_matches
                .iter()
                .map(|install| install.stable_id.clone())
        })
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    matched_ids.sort();
    if let Some(expected) = stable_id {
        if matched_ids.iter().any(|candidate| candidate == expected) {
            return Ok((expected.to_string(), matching_windows));
        }
        return Err(format!(
            "live hunter target does not match approved stable install ID {expected}; matched {}",
            matched_ids.join(", ")
        ));
    }
    if matched_ids.len() != 1 {
        return Err(format!(
            "hunter target is ambiguous or unmatched; expected exactly one install match, found {}",
            matched_ids.len()
        ));
    }
    Ok((matched_ids[0].clone(), matching_windows))
}
