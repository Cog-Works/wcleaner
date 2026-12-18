//! Traced-uninstall planning and reconciliation shared by the CLI and the
//! desktop app. Trace records are data, never executable instructions: every
//! candidate is revalidated against live machine state before it can become a
//! deletion target, and only installer-created state is ever automatic.

use std::path::PathBuf;

pub fn trace_scope_root(scope: &wcleaner_tracing::TracePathScope) -> Option<PathBuf> {
    use wcleaner_tracing::TracePathScope;
    match scope {
        TracePathScope::ProgramFiles => std::env::var_os("ProgramFiles").map(PathBuf::from),
        TracePathScope::ProgramFilesX86 => std::env::var_os("ProgramFiles(x86)").map(PathBuf::from),
        TracePathScope::ProgramData => std::env::var_os("ProgramData").map(PathBuf::from),
        TracePathScope::UserProfile => std::env::var_os("USERPROFILE").map(PathBuf::from),
        TracePathScope::UserAppData => std::env::var_os("APPDATA").map(PathBuf::from),
        TracePathScope::UserLocalAppData => std::env::var_os("LOCALAPPDATA").map(PathBuf::from),
        TracePathScope::Windows => std::env::var_os("SystemRoot").map(PathBuf::from),
        TracePathScope::System => {
            std::env::var_os("SystemRoot").map(|root| PathBuf::from(root).join("System32"))
        }
        TracePathScope::Other | TracePathScope::Unmapped => None,
    }
}

pub fn sha256_file_hex(path: &std::path::Path) -> Option<String> {
    use sha2::Digest;
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = sha2::Sha256::default();
    let mut buffer = [0u8; 65536];
    loop {
        use std::io::Read;
        let read = file.read(&mut buffer).ok()?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Some(wcleaner_core::hex_lower(&hasher.finalize()))
}

#[derive(Clone)]
struct UntracedDirectoryScan {
    untraced: Vec<String>,
    errors: Vec<String>,
    truncated: bool,
}

/// Inspect a candidate directory before any recursive deletion. Unlike a
/// convenience file listing, this scan is part of the mutation safety
/// boundary: enumeration errors or resource-cap truncation are evidence of
/// unknown content and must make the target review-only. WalkDir does not
/// follow directory symlinks unless configured to do so, and this code leaves
/// that default intact.
fn scan_directory_for_untraced_files(
    root: &std::path::Path,
    traced_files: &std::collections::HashSet<String>,
    protected_files: &std::collections::HashSet<String>,
) -> UntracedDirectoryScan {
    const MAX_SCAN_ENTRIES: usize = 5000;
    let mut untraced = Vec::new();
    let mut errors = Vec::new();
    let mut truncated = false;
    for (scanned_entries, entry) in walkdir::WalkDir::new(root).into_iter().enumerate() {
        if scanned_entries >= MAX_SCAN_ENTRIES {
            errors.push(format!(
                "directory enumeration exceeded the {MAX_SCAN_ENTRIES}-entry safety cap"
            ));
            truncated = true;
            break;
        }
        match entry {
            Ok(entry) => {
                if entry.file_type().is_file() {
                    let text = entry.path().display().to_string().to_lowercase();
                    if !traced_files.contains(&text) || protected_files.contains(&text) {
                        if untraced.len() < 8 {
                            untraced.push(entry.path().display().to_string());
                        }
                        if untraced.len() >= 8 {
                            break;
                        }
                    }
                }
            }
            Err(error) => errors.push(format!(
                "{}: {error}",
                error
                    .path()
                    .map(|path| path.display().to_string())
                    .unwrap_or_else(|| root.display().to_string())
            )),
        }
    }
    UntracedDirectoryScan {
        untraced,
        errors,
        truncated,
    }
}

fn untraced_directory_review(path: &str, scan: UntracedDirectoryScan) -> serde_json::Value {
    let certain_untraced = !scan.untraced.is_empty();
    serde_json::json!({
        "target": path,
        "reason": if certain_untraced {
            "directory_contains_untraced_files"
        } else {
            "directory_enumeration_uncertain"
        },
        "detail": if certain_untraced {
            "directory holds files the trace never recorded creating or content reconciled as user-modified; manual review required rather than deleting protected data"
        } else {
            "directory contents could not be enumerated completely; manual review required rather than recursively deleting unknown data"
        },
        "untraced_examples": scan.untraced,
        "enumeration_errors": scan.errors,
        "enumeration_truncated": scan.truncated,
    })
}

#[derive(Clone, Default)]
struct RegistryDirectEnumeration {
    values: Vec<String>,
    subkeys: Vec<String>,
    errors: Vec<String>,
}

struct UntracedRegistryScan {
    untraced: Vec<String>,
    errors: Vec<String>,
    truncated: bool,
}

fn normalize_registry_key_identity(key_path: &str) -> String {
    key_path
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase()
}

fn registry_view_identity(view: &wcleaner_core::RegistryView) -> &'static str {
    match view {
        wcleaner_core::RegistryView::X64 => "x64",
        wcleaner_core::RegistryView::X86 => "x86",
    }
}

fn registry_key_identity(view: &wcleaner_core::RegistryView, key_path: &str) -> String {
    format!(
        "{}:{}",
        registry_view_identity(view),
        normalize_registry_key_identity(key_path)
    )
}

fn registry_value_identity(
    view: &wcleaner_core::RegistryView,
    key_path: &str,
    value_name: &str,
) -> String {
    format!(
        "{}::{}",
        registry_key_identity(view, key_path),
        value_name.to_lowercase()
    )
}

fn enumerate_registry_key_direct(
    view: &wcleaner_core::RegistryView,
    key_path: &str,
) -> RegistryDirectEnumeration {
    let mut errors = Vec::new();
    match wcleaner_windows::registry_key_contents_if_present(view, key_path) {
        Ok(Some(contents)) => {
            let values = match contents.values {
                Ok(values) => values,
                Err(error) => {
                    errors.push(format!("{key_path}: values unavailable: {error}"));
                    Vec::new()
                }
            };
            let subkeys = match contents.subkeys {
                Ok(subkeys) => subkeys,
                Err(error) => {
                    errors.push(format!("{key_path}: subkeys unavailable: {error}"));
                    Vec::new()
                }
            };
            RegistryDirectEnumeration {
                values,
                subkeys,
                errors,
            }
        }
        Ok(None) => RegistryDirectEnumeration::default(),
        Err(error) => {
            errors.push(format!("{key_path}: values unavailable: {error}"));
            errors.push(format!("{key_path}: subkeys unavailable: {error}"));
            RegistryDirectEnumeration {
                errors,
                ..RegistryDirectEnumeration::default()
            }
        }
    }
}

fn direct_registry_enumeration_cached(
    cache: &mut std::collections::HashMap<String, std::rc::Rc<RegistryDirectEnumeration>>,
    view: &wcleaner_core::RegistryView,
    key_path: &str,
) -> std::rc::Rc<RegistryDirectEnumeration> {
    let identity = registry_key_identity(view, key_path);
    if let Some(cached) = cache.get(&identity) {
        return std::rc::Rc::clone(cached);
    }
    let direct = std::rc::Rc::new(enumerate_registry_key_direct(view, key_path));
    cache.insert(identity, std::rc::Rc::clone(&direct));
    direct
}

/// Inspect a candidate registry key before recursive deletion. Every live
/// descendant key/value must itself be one of the approved trace targets:
/// otherwise deleting the parent would silently remove unselected or
/// post-install user state. Enumeration is fail-closed because inaccessible or
/// truncated registry content is unknown data, not proof of ownership.
fn scan_registry_key_for_unselected_items(
    root: &str,
    view: &wcleaner_core::RegistryView,
    selected_keys: &std::collections::HashSet<String>,
    selected_values: &std::collections::HashSet<String>,
    enumeration_cache: &mut std::collections::HashMap<
        String,
        std::rc::Rc<RegistryDirectEnumeration>,
    >,
) -> UntracedRegistryScan {
    const MAX_SCAN_KEYS: usize = 5000;
    let mut untraced = Vec::new();
    let mut errors = Vec::new();
    let mut truncated = false;
    let mut scanned_keys = 0usize;
    let mut visited = std::collections::HashSet::new();
    let mut pending = vec![normalize_registry_key_identity(root)];
    while let Some(key_path) = pending.pop() {
        if scanned_keys >= MAX_SCAN_KEYS {
            errors.push(format!(
                "registry enumeration exceeded the {MAX_SCAN_KEYS}-key safety cap"
            ));
            truncated = true;
            break;
        }
        let identity = registry_key_identity(view, &key_path);
        if !visited.insert(identity) {
            continue;
        }
        scanned_keys += 1;
        let direct = direct_registry_enumeration_cached(enumeration_cache, view, &key_path);
        errors.extend(direct.errors.iter().cloned());
        let key_identity = registry_key_identity(view, &key_path);
        for value_name in &direct.values {
            let value_identity = format!("{key_identity}::{}", value_name.to_lowercase());
            if !selected_values.contains(&value_identity) && untraced.len() < 8 {
                untraced.push(format!("{key_path}::{value_name}"));
            }
        }
        for subkey in &direct.subkeys {
            let child = format!("{}\\{}", key_path.trim_end_matches('\\'), subkey);
            if !selected_keys.contains(&registry_key_identity(view, &child)) && untraced.len() < 8 {
                untraced.push(child.clone());
            }
            pending.push(child);
        }
        if untraced.len() >= 8 {
            break;
        }
    }
    UntracedRegistryScan {
        untraced,
        errors,
        truncated,
    }
}

fn untraced_registry_review(path: &str, scan: UntracedRegistryScan) -> serde_json::Value {
    let certain_untraced = !scan.untraced.is_empty();
    serde_json::json!({
        "target": path,
        "reason": if certain_untraced {
            "registry_key_contains_unselected_items"
        } else {
            "registry_enumeration_uncertain"
        },
        "detail": if certain_untraced {
            "registry key holds values or subkeys that are not selected trace deletion targets; manual review required rather than recursively deleting unselected data"
        } else {
            "registry key contents could not be enumerated completely; manual review required rather than recursively deleting unknown data"
        },
        "untraced_examples": scan.untraced,
        "enumeration_errors": scan.errors,
        "enumeration_truncated": scan.truncated,
    })
}

fn traced_target_path_text(target: &wcleaner_core::CleanupTarget) -> &str {
    match target {
        wcleaner_core::CleanupTarget::File { path }
        | wcleaner_core::CleanupTarget::Directory { path } => path,
        wcleaner_core::CleanupTarget::RegistryKey { path, .. } => path,
        wcleaner_core::CleanupTarget::RegistryValue { key_path, .. } => key_path,
        _ => "",
    }
}

/// Order traced mutations so children and values are backed up/deleted before
/// any containing directory or registry key. The sort is stable within equal
/// depth/rank buckets; registry values rank before keys at the same path depth
/// because deleting the key would otherwise make the value item meaningless.
pub fn sort_traced_targets_deepest_first(targets: &mut [wcleaner_core::CleanupTarget]) {
    targets.sort_by_key(|target| {
        let depth = traced_target_path_text(target).matches(['\\', '/']).count();
        let container_rank = match target {
            wcleaner_core::CleanupTarget::File { .. }
            | wcleaner_core::CleanupTarget::RegistryValue { .. } => 0,
            wcleaner_core::CleanupTarget::Directory { .. }
            | wcleaner_core::CleanupTarget::RegistryKey { .. } => 1,
            _ => 2,
        };
        (std::cmp::Reverse(depth), container_rank)
    });
}

/// Revalidate traced deletion candidates against live machine state. Records
/// are data, never instructions: a file whose capture-time SHA-256 no longer
/// matches was modified after the install (by the user or an updater) and is
/// never automatically deleted; a traced directory containing files the trace
/// never created is moved to review rather than deleting unknown user data.
/// Records without hash evidence fall back to existence/identity checks only,
/// a documented conservative limitation.
pub fn reconcile_traced_targets(
    targets: &[wcleaner_core::CleanupTarget],
    records: &[serde_json::Value],
) -> (Vec<wcleaner_core::CleanupTarget>, Vec<serde_json::Value>) {
    use std::collections::HashSet;
    let traced_files: HashSet<String> = targets
        .iter()
        .filter_map(|target| match target {
            wcleaner_core::CleanupTarget::File { path } => Some(path.to_lowercase()),
            _ => None,
        })
        .collect();
    let selected_registry_keys: HashSet<String> = targets
        .iter()
        .filter_map(|target| match target {
            wcleaner_core::CleanupTarget::RegistryKey { path, view } => {
                Some(registry_key_identity(view, path))
            }
            _ => None,
        })
        .collect();
    let selected_registry_values: HashSet<String> = targets
        .iter()
        .filter_map(|target| match target {
            wcleaner_core::CleanupTarget::RegistryValue {
                key_path,
                value_name,
                view,
            } => Some(registry_value_identity(view, key_path, value_name)),
            _ => None,
        })
        .collect();
    let mut registry_enumeration_cache = std::collections::HashMap::new();
    // Pre-pass: files whose content no longer matches the capture-time hash
    // (or cannot be read) reconcile into review and must never be deleted -
    // including silently through recursive deletion of a parent directory
    // target. Their paths are protective content for every enclosing
    // directory check below.
    let mut protected_files: HashSet<String> = HashSet::new();
    let mut file_hash_cache: std::collections::HashMap<usize, Option<String>> =
        std::collections::HashMap::new();
    for (index, target) in targets.iter().enumerate() {
        let record = records.get(index);
        if let wcleaner_core::CleanupTarget::File { path } = target {
            let capture_hash = record
                .and_then(|entry| entry.get("post_capture_file_sha256"))
                .and_then(|value| value.as_str());
            if let Some(expected) = capture_hash {
                let path_buf = std::path::Path::new(path);
                if path_buf.is_file() {
                    let actual = sha256_file_hex(path_buf);
                    let mismatched = match &actual {
                        Some(actual) => !actual.eq_ignore_ascii_case(expected),
                        None => true,
                    };
                    if mismatched {
                        protected_files.insert(path.to_lowercase());
                    }
                    file_hash_cache.insert(index, actual);
                }
            }
        }
    }
    let mut directory_scan_cache: std::collections::HashMap<String, UntracedDirectoryScan> =
        std::collections::HashMap::new();
    let mut kept = Vec::new();
    let mut reviews = Vec::new();
    for (index, target) in targets.iter().enumerate() {
        let record = records.get(index);
        match target {
            wcleaner_core::CleanupTarget::File { path } => {
                let capture_hash = record
                    .and_then(|entry| entry.get("post_capture_file_sha256"))
                    .and_then(|value| value.as_str());
                if let Some(expected) = capture_hash {
                    let path_buf = std::path::Path::new(path);
                    if path_buf.exists() {
                        let actual = match file_hash_cache.get(&index) {
                            Some(cached) => cached.clone(),
                            None => sha256_file_hex(path_buf),
                        };
                        match actual {
                            Some(actual) if actual.eq_ignore_ascii_case(expected) => {
                                kept.push(target.clone())
                            }
                            Some(_) => reviews.push(serde_json::json!({
                                "target": path,
                                "reason": "content_changed_since_capture",
                                "detail": "file content no longer matches the capture-time SHA-256; treated as user-modified and never automatically deleted",
                            })),
                            None => reviews.push(serde_json::json!({
                                "target": path,
                                "reason": "content_unreadable_at_execution",
                                "detail": "capture-time hash exists but the file cannot be read now; never guessing",
                            })),
                        }
                    } else {
                        // Already absent: deletion is idempotently complete.
                        kept.push(target.clone());
                    }
                } else {
                    let path_buf = std::path::Path::new(path);
                    if path_buf.is_dir() {
                        // Capture records do not always distinguish directories
                        // from files; a traced "file" target that is a live
                        // directory must be held to directory semantics so
                        // untraced user data inside it is never deleted.
                        let cache_key = path.to_lowercase();
                        let scan = if let Some(cached) = directory_scan_cache.get(&cache_key) {
                            cached.clone()
                        } else {
                            let scan = scan_directory_for_untraced_files(
                                path_buf,
                                &traced_files,
                                &protected_files,
                            );
                            directory_scan_cache.insert(cache_key, scan.clone());
                            scan
                        };
                        if scan.untraced.is_empty() && scan.errors.is_empty() {
                            kept.push(target.clone());
                        } else {
                            reviews.push(untraced_directory_review(path, scan));
                        }
                    } else {
                        kept.push(target.clone());
                    }
                }
            }
            wcleaner_core::CleanupTarget::Directory { path } => {
                let root = std::path::Path::new(path);
                let scan = if root.is_dir() {
                    let cache_key = path.to_lowercase();
                    if let Some(cached) = directory_scan_cache.get(&cache_key) {
                        cached.clone()
                    } else {
                        let scan = scan_directory_for_untraced_files(
                            root,
                            &traced_files,
                            &protected_files,
                        );
                        directory_scan_cache.insert(cache_key, scan.clone());
                        scan
                    }
                } else {
                    UntracedDirectoryScan {
                        untraced: Vec::new(),
                        errors: Vec::new(),
                        truncated: false,
                    }
                };
                if scan.untraced.is_empty() && scan.errors.is_empty() {
                    kept.push(target.clone());
                } else {
                    reviews.push(untraced_directory_review(path, scan));
                }
            }
            wcleaner_core::CleanupTarget::RegistryKey { path, view } => {
                let scan = scan_registry_key_for_unselected_items(
                    path,
                    view,
                    &selected_registry_keys,
                    &selected_registry_values,
                    &mut registry_enumeration_cache,
                );
                if scan.untraced.is_empty() && scan.errors.is_empty() {
                    kept.push(target.clone());
                } else {
                    reviews.push(untraced_registry_review(path, scan));
                }
            }
            _ => kept.push(target.clone()),
        }
    }
    (kept, reviews)
}

pub struct TracedUninstallPlan {
    pub deletion_targets: Vec<wcleaner_core::CleanupTarget>,
    pub automatic_records: Vec<serde_json::Value>,
    pub review_records: Vec<serde_json::Value>,
    pub blocked_records: Vec<serde_json::Value>,
    pub unresolvable_records: Vec<serde_json::Value>,
}

fn normalized_operation_name(operation: &wcleaner_tracing::NormalizedOperation) -> &'static str {
    match operation {
        wcleaner_tracing::NormalizedOperation::Create => "create",
        wcleaner_tracing::NormalizedOperation::Modify => "modify",
        wcleaner_tracing::NormalizedOperation::Delete => "delete",
        wcleaner_tracing::NormalizedOperation::Rename { .. } => "rename",
    }
}

fn normalized_target_identity(target: &wcleaner_tracing::NormalizedTarget) -> serde_json::Value {
    match target {
        wcleaner_tracing::NormalizedTarget::File { path, is_dir } => serde_json::json!({
            "kind": if *is_dir { "directory" } else { "file" },
            "scope": format!("{:?}", path.scope),
            "placeholder": path.placeholder,
            "relative_path": path.relative_path,
            "is_dir": is_dir,
        }),
        wcleaner_tracing::NormalizedTarget::RegistryKey { key_path, view } => serde_json::json!({
            "kind": "registry_key",
            "key_path": key_path,
            "view": format!("{view:?}"),
        }),
        wcleaner_tracing::NormalizedTarget::RegistryValue {
            key_path,
            value_name,
            view,
        } => serde_json::json!({
            "kind": "registry_value",
            "key_path": key_path,
            "value_name": value_name,
            "view": format!("{view:?}"),
        }),
    }
}

fn replace_user_sid_identity(identity: &str, sid: &str) -> String {
    let mut result = identity.to_string();
    for form in ["<UserSid>", "<usersid>", "<USERSID>"] {
        result = result.replace(form, sid);
    }
    // The worker's registry safety boundary accepts only hkcu/hklm shorthand
    // roots. A redacted per-user record resolved to this user's own SID is
    // exactly the hkcu hive, so translate rather than weakening validation.
    // SIDs of other users never appear here: resolution only ever substitutes
    // the current session user.
    let hku_prefix = format!("hkey_users\\{sid}\\").to_lowercase();
    if result.to_lowercase().starts_with(&hku_prefix) {
        let rest = &result[hku_prefix.len()..];
        result = format!("hkcu\\{rest}");
    }
    result
}

/// Redacted trace logs store the capturing user's SID as `<UserSid>` so the
/// log is portable data, never machine-specific instructions. Before a
/// registry record can become a deletion target on this machine the placeholder
/// must be re-resolved to a concrete SID: the capture's own user_sid when the
/// log carries it, falling back to the current user.
pub fn unredact_registry_identity(identity: &str, capture_user_sid: Option<&str>) -> String {
    let sid = capture_user_sid
        .map(str::to_string)
        .or_else(wcleaner_windows::current_user_sid);
    let Some(sid) = sid else {
        return identity.to_string();
    };
    replace_user_sid_identity(identity, &sid)
}

pub fn plan_traced_uninstall(
    log: &wcleaner_trace_library::TraceLog,
    mode: &str,
    select: &[u64],
) -> TracedUninstallPlan {
    use wcleaner_tracing::{NormalizedOperation, NormalizedTarget, ReplayDisposition};
    let mut plan = TracedUninstallPlan {
        deletion_targets: Vec::new(),
        automatic_records: Vec::new(),
        review_records: Vec::new(),
        blocked_records: Vec::new(),
        unresolvable_records: Vec::new(),
    };
    let selected_sequences: std::collections::HashSet<u64> = select.iter().copied().collect();
    let current_user_sid = wcleaner_windows::current_user_sid();
    for record in &log.normalized_trace.records {
        let base = serde_json::json!({
            "sequence": record.sequence,
            "operation": normalized_operation_name(&record.operation),
            "target": normalized_target_identity(&record.target),
            "ownership_confidence": format!("{:?}", record.ownership_confidence),
            "shared_resource": record.shared_resource,
            "review_reasons": record.review_reasons.iter().map(|reason| format!("{reason:?}")).collect::<Vec<_>>(),
            "custom_selectable": record.operation == wcleaner_tracing::NormalizedOperation::Create
                && record.disposition != wcleaner_tracing::ReplayDisposition::Blocked,
        });
        if record.disposition == ReplayDisposition::Blocked {
            plan.blocked_records.push(base);
            continue;
        }
        // Only Create records are auto-removable: uninstalling means removing what
        // the installer created. Modify/Delete/Rename records describe changes to
        // pre-existing state whose restoration is never automatic.
        if record.operation != NormalizedOperation::Create {
            let mut entry = base;
            entry["reason"] = serde_json::json!(
                "modify/delete/rename records affect pre-existing state and are never automatically reverted"
            );
            plan.review_records.push(entry);
            continue;
        }
        let sequence_selected = selected_sequences.contains(&record.sequence);
        let selected = if mode == "custom" {
            sequence_selected
        } else {
            true
        };
        let include_review_creates = mode == "advanced" || mode == "custom";
        // Shared-resource records are never executed on broad mode consent:
        // AGENTS.md requires shared items to be skipped rather than guessed,
        // and a mode flag is not item-specific ownership evidence. Only an
        // exact per-record custom selection can execute one, because that is
        // the user pointing at the individual record with its shared-resource
        // review reason visible in the plan output.
        let shared = record.shared_resource
            || record
                .review_reasons
                .iter()
                .any(|reason| matches!(reason, wcleaner_tracing::ReviewReason::SharedModification));
        let explicitly_selected = !select.is_empty() && sequence_selected;
        if shared && !(mode == "custom" && explicitly_selected) {
            let mut entry = base;
            entry["reason"] = serde_json::json!(
                "shared-resource record preserved in every mode except exact per-record custom selection"
            );
            plan.review_records.push(entry);
            continue;
        }
        if record.disposition != ReplayDisposition::Automatic {
            if !(include_review_creates && selected) {
                plan.review_records.push(base);
                continue;
            }
        } else if mode == "custom" && !selected {
            // Custom mode executes only explicitly selected records; unselected
            // automatic records are listed as review output, never executed.
            plan.review_records.push(base);
            continue;
        }
        match &record.target {
            NormalizedTarget::File { path, is_dir } => {
                let Some(root) = trace_scope_root(&path.scope) else {
                    let mut entry = base;
                    entry["reason"] = serde_json::json!(
                        "path scope does not resolve on this machine; record is data-only and never guessed"
                    );
                    plan.unresolvable_records.push(entry);
                    continue;
                };
                if path.relative_path.trim().is_empty()
                    || path.relative_path.split('/').any(|component| {
                        component.is_empty() || component == "." || component == ".."
                    })
                {
                    let mut entry = base;
                    entry["reason"] =
                        serde_json::json!("relative path failed revalidation on this machine");
                    plan.blocked_records.push(entry);
                    continue;
                }
                let mut resolved = root.clone();
                for component in path.relative_path.split('/') {
                    resolved = resolved.join(component);
                }
                let resolved_text = resolved.display().to_string();
                if *is_dir {
                    plan.deletion_targets
                        .push(wcleaner_core::CleanupTarget::Directory {
                            path: resolved_text.clone(),
                        });
                } else {
                    plan.deletion_targets
                        .push(wcleaner_core::CleanupTarget::File {
                            path: resolved_text.clone(),
                        });
                }
                let mut entry = base;
                entry["resolved_path"] = serde_json::json!(resolved_text);
                entry["is_dir"] = serde_json::json!(is_dir);
                if let Some(hash) = record.metadata.get("post_capture_file_sha256") {
                    entry["post_capture_file_sha256"] = serde_json::json!(hash);
                }
                plan.automatic_records.push(entry);
            }
            NormalizedTarget::RegistryKey { key_path, view } => {
                // Trace libraries are per-user, so a redacted `<UserSid>`
                // component resolves to the user running this uninstall.
                let resolved_key = match current_user_sid.as_deref() {
                    Some(sid) => replace_user_sid_identity(key_path, sid),
                    None => key_path.to_string(),
                };
                plan.deletion_targets
                    .push(wcleaner_core::CleanupTarget::RegistryKey {
                        path: resolved_key.clone(),
                        view: view.clone(),
                    });
                let mut entry = base;
                entry["key_path"] = serde_json::json!(resolved_key);
                plan.automatic_records.push(entry);
            }
            NormalizedTarget::RegistryValue {
                key_path,
                value_name,
                view,
            } => {
                let resolved_key = match current_user_sid.as_deref() {
                    Some(sid) => replace_user_sid_identity(key_path, sid),
                    None => key_path.to_string(),
                };
                plan.deletion_targets
                    .push(wcleaner_core::CleanupTarget::RegistryValue {
                        key_path: resolved_key.clone(),
                        value_name: value_name.clone(),
                        view: view.clone(),
                    });
                let mut entry = base;
                entry["key_path"] = serde_json::json!(resolved_key);
                entry["value_name"] = serde_json::json!(value_name);
                plan.automatic_records.push(entry);
            }
        }
    }
    plan
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deeply_nested_untraced_file_forces_directory_review() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("traced-root");
        let mut nested = root.clone();
        for component in 0..12 {
            nested = nested.join(format!("level-{component}"));
        }
        std::fs::create_dir_all(&nested).unwrap();
        let user_file = nested.join("user-data.txt");
        std::fs::write(&user_file, b"post-install user data").unwrap();
        let root_text = root.display().to_string();
        let targets = vec![wcleaner_core::CleanupTarget::Directory {
            path: root_text.clone(),
        }];
        let records = vec![serde_json::json!({})];

        let (kept, reviews) = reconcile_traced_targets(&targets, &records);

        assert!(
            kept.is_empty(),
            "deep untraced content must block execution"
        );
        assert_eq!(reviews.len(), 1);
        assert_eq!(
            reviews[0]["reason"].as_str(),
            Some("directory_contains_untraced_files")
        );
        assert_eq!(
            reviews[0]["untraced_examples"][0].as_str(),
            Some(user_file.display().to_string().as_str())
        );
        assert!(
            reviews[0]["enumeration_errors"]
                .as_array()
                .is_some_and(Vec::is_empty)
        );
    }

    #[test]
    fn exact_traced_file_inside_directory_does_not_count_as_untraced() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("traced-root");
        std::fs::create_dir_all(&root).unwrap();
        let traced_file = root.join("created-by-installer.txt");
        std::fs::write(&traced_file, b"installer bytes").unwrap();
        let root_text = root.display().to_string();
        let file_text = traced_file.display().to_string();
        let targets = vec![
            wcleaner_core::CleanupTarget::File {
                path: file_text.clone(),
            },
            wcleaner_core::CleanupTarget::Directory {
                path: root_text.clone(),
            },
        ];
        let records = vec![serde_json::json!({}), serde_json::json!({})];

        let (kept, reviews) = reconcile_traced_targets(&targets, &records);

        assert_eq!(kept.len(), 2);
        assert!(
            reviews.is_empty(),
            "traced child alone must not review its parent: {reviews:?}"
        );
    }
}
