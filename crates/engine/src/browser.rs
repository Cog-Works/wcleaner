//! Shared browser privacy cleanup planning.

//! Browser privacy cleanup planning shared by the CLI and the desktop app.
//! Planning is read-only: it resolves exactly one profile, proves the browser
//! is not running, expands the approved category path into file targets, and
//! binds the plan to that exact file set. Mutation happens only through the
//! journaled elevated pipeline after caller-side consent.

/// Read-only plan for one browser privacy category cleanup. Returns the plan
/// plus the expanded preview targets so callers can bind consent/fingerprint
/// to the exact same set. Browser-running and ambiguous-profile states are
/// hard errors, never skipped items.
pub fn plan_browser_category_cleanup(
    browser: &str,
    profile_id: &str,
    category: &str,
    operation_prefix: &str,
    now_epoch_seconds: u64,
) -> Result<
    (
        wcleaner_core::OperationPlan,
        Vec<wcleaner_core::CleanupTarget>,
    ),
    String,
> {
    let roots = wcleaner_windows::browser_profile_roots_for_current_user();
    let matches = roots
        .iter()
        .filter(|root| {
            format!("{:?}", root.browser).eq_ignore_ascii_case(browser)
                && root.profile_id == profile_id
        })
        .collect::<Vec<_>>();
    if matches.len() != 1 {
        return Err(format!(
            "browser/profile must resolve to exactly one profile, found {}",
            matches.len()
        ));
    }
    let root = matches[0];
    let running = wcleaner_windows::browser_processes_running(&root.browser);
    if !running.is_empty() {
        return Err(format!(
            "browser cleanup is blocked while browser processes are running: {:?}",
            running
                .iter()
                .map(|process| process.process_id)
                .collect::<Vec<_>>()
        ));
    }
    let relative =
        wcleaner_windows::browser_privacy_category_relative_path(&root.browser, category)?;
    let path = root.root.join(relative);
    if !path.exists() {
        return Err("category path is already absent; nothing to clean".to_string());
    }
    let user_sid = wcleaner_windows::current_user_sid()
        .ok_or_else(|| "current user SID unavailable".to_string())?;
    let preview_targets = wcleaner_windows::cleanup_targets_for_path(&path)?;
    if preview_targets.is_empty() {
        return Err("category is already clear; nothing to clean".to_string());
    }
    let plan = wcleaner_core::OperationPlan {
        id: format!(
            "{operation_prefix}-{}",
            wcleaner_core::stable_hex_digest(
                format!("{browser}|{profile_id}|{category}|{now_epoch_seconds}").as_bytes()
            )
        ),
        module: wcleaner_core::Module::BrowserHistory,
        account_scope: wcleaner_core::AccountScope::CurrentUser,
        scan_intensity: Some(wcleaner_core::ScanIntensity::Safe),
        targets: vec![
            wcleaner_core::CleanupTarget::BrowserProfileCategoryCleanup {
                browser: format!("{:?}", root.browser),
                profile_id: root.profile_id.clone(),
                profile_root: root.root.display().to_string(),
                category: category.to_string(),
                expected_paths: preview_targets
                    .iter()
                    .map(|target| match target {
                        wcleaner_core::CleanupTarget::File { path }
                        | wcleaner_core::CleanupTarget::Directory { path } => path.clone(),
                        _ => String::new(),
                    })
                    .collect(),
            },
        ],
        requested_by_sid: user_sid,
        created_epoch_seconds: now_epoch_seconds,
    };
    Ok((plan, preview_targets))
}
