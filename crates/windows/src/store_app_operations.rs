use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use windows::Management::Deployment::{
    DeploymentProgress, DeploymentProgressState, DeploymentResult, PackageManager, RemovalOptions,
};
use windows::core::HSTRING;
use windows_future::{AsyncOperationProgressHandler, AsyncStatus};

use crate::store_app_inventory::{
    StoreAppAccountInventory, StoreAppInventory, StoreAppInventoryQuery, StoreAppPlatformSupport,
    StoreAppQueryState, discover_store_app_inventory, load_store_app_inventory_fixture,
};
use crate::{
    StoreAppEntry, store_app_identity_sha256, validate_store_app_removable_with_inventory,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreAppRemovalScope {
    CurrentUser,
    AllUsers,
}

impl StoreAppRemovalScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CurrentUser => "current_user",
            Self::AllUsers => "all_users",
        }
    }

    pub fn is_all_users(self) -> bool {
        matches!(self, Self::AllUsers)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StoreAppErrorCode {
    pub value: i32,
    pub hex: String,
}

fn error_code(value: i32) -> StoreAppErrorCode {
    StoreAppErrorCode {
        value,
        hex: format!("0x{:08X}", value as u32),
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StoreAppDeploymentProgressEvent {
    pub state: String,
    pub state_value: Option<i32>,
    pub percentage: Option<u32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StoreAppDeploymentEvidence {
    pub method: String,
    pub asynchronous: bool,
    pub progress_source: String,
    pub progress: Vec<StoreAppDeploymentProgressEvent>,
    pub progress_truncated: bool,
    pub progress_callback_error: Option<String>,
    pub async_operation_id: Option<u32>,
    pub final_async_status: Option<String>,
    pub async_error_code: Option<StoreAppErrorCode>,
    pub extended_error_code: Option<StoreAppErrorCode>,
    pub error_text: Option<String>,
    pub activity_id: Option<String>,
    pub process_exit_code: Option<i32>,
    pub stdout: Option<String>,
    pub stderr: Option<String>,
}

impl StoreAppDeploymentEvidence {
    fn new(method: impl Into<String>, asynchronous: bool, progress_source: &str) -> Self {
        Self {
            method: method.into(),
            asynchronous,
            progress_source: progress_source.into(),
            progress: Vec::new(),
            progress_truncated: false,
            progress_callback_error: None,
            async_operation_id: None,
            final_async_status: None,
            async_error_code: None,
            extended_error_code: None,
            error_text: None,
            activity_id: None,
            process_exit_code: None,
            stdout: None,
            stderr: None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoreAppDeploymentFailure {
    pub stage: String,
    pub message: String,
    pub evidence: Box<StoreAppDeploymentEvidence>,
}

pub trait StoreAppOperationBackend {
    fn inventory(&mut self, query: &StoreAppInventoryQuery) -> Result<StoreAppInventory, String>;
    fn reset_available(&mut self) -> bool;
    fn remove_deployment(
        &mut self,
        package_full_name: &str,
        scope: StoreAppRemovalScope,
    ) -> Result<StoreAppDeploymentEvidence, StoreAppDeploymentFailure>;
    fn reset_deployment(
        &mut self,
        package_full_name: &str,
    ) -> Result<StoreAppDeploymentEvidence, StoreAppDeploymentFailure>;
}

pub struct NativeStoreAppOperationBackend;

fn store_app_operation_error_json(
    kind: &str,
    message: impl Into<String>,
    deployment: Option<&StoreAppDeploymentEvidence>,
    details: serde_json::Value,
) -> String {
    debug_assert!(kind.starts_with("store_app_"));
    let message = message.into();
    let mut value = serde_json::json!({
        "kind": kind,
        "message": message,
    });
    if let Some(deployment) = deployment {
        value["deployment"] = serde_json::to_value(deployment).unwrap_or_default();
    }
    if !details.is_null() {
        value["details"] = details;
    }
    serde_json::to_string(&value).unwrap_or(message)
}

pub fn parse_store_app_operation_error(error: &str) -> Option<serde_json::Value> {
    let value = serde_json::from_str::<serde_json::Value>(error).ok()?;
    let kind = value.get("kind").and_then(serde_json::Value::as_str)?;
    kind.starts_with("store_app_").then_some(value)
}

fn invalid_store_app_operation(
    kind: &str,
    message: impl Into<String>,
    details: serde_json::Value,
) -> String {
    store_app_operation_error_json(kind, message, None, details)
}

fn deployment_operation_error(
    kind: &str,
    failure: StoreAppDeploymentFailure,
    details: serde_json::Value,
) -> String {
    let StoreAppDeploymentFailure {
        stage,
        message,
        evidence,
    } = failure;
    let mut details = details;
    if let Some(object) = details.as_object_mut() {
        object.insert("stage".into(), serde_json::json!(stage));
    }
    store_app_operation_error_json(kind, message, Some(evidence.as_ref()), details)
}

#[derive(Clone)]
struct ScopedStoreAppRegistration {
    user_security_id: String,
    package: StoreAppEntry,
}

struct ScopedStoreAppInventory {
    inventory: StoreAppInventory,
    registrations: Vec<ScopedStoreAppRegistration>,
}

fn account_query_error(account: &StoreAppAccountInventory) -> String {
    format!(
        "package registration query for account {} is {}: {}",
        account.user_security_id,
        serde_json::to_value(&account.query.state)
            .ok()
            .and_then(|value| value.as_str().map(str::to_string))
            .unwrap_or_else(|| "not ok".into()),
        account.query.detail.as_deref().unwrap_or("unknown error")
    )
}

fn scoped_registrations(
    inventory: &StoreAppInventory,
    scope: StoreAppRemovalScope,
) -> Result<Vec<ScopedStoreAppRegistration>, String> {
    if !inventory.support.package_manager_supported {
        return Err(invalid_store_app_operation(
            "store_app_platform_unsupported",
            inventory.support.detail.clone(),
            serde_json::json!({
                "windows_major": inventory.support.windows_major,
                "windows_minor": inventory.support.windows_minor,
                "windows_build": inventory.support.windows_build,
            }),
        ));
    }

    let mut registrations = Vec::new();
    match scope {
        StoreAppRemovalScope::CurrentUser => {
            let account = inventory
                .accounts
                .iter()
                .find(|account| account.current_user)
                .or_else(|| {
                    inventory
                        .current_user_security_id
                        .as_deref()
                        .and_then(|current| {
                            inventory.accounts.iter().find(|account| {
                                account.user_security_id.eq_ignore_ascii_case(current)
                            })
                        })
                })
                .ok_or_else(|| {
                    invalid_store_app_operation(
                        "store_app_inventory_incomplete",
                        "inventory does not contain the current-user account",
                        serde_json::json!({"account_scope": scope.as_str()}),
                    )
                })?;
            if account.query.state != StoreAppQueryState::Ok {
                return Err(invalid_store_app_operation(
                    "store_app_inventory_incomplete",
                    account_query_error(account),
                    serde_json::json!({"account_scope": scope.as_str()}),
                ));
            }
            registrations.extend(account.registrations.iter().map(|package| {
                ScopedStoreAppRegistration {
                    user_security_id: account.user_security_id.clone(),
                    package: package.clone(),
                }
            }));
        }
        StoreAppRemovalScope::AllUsers => {
            if inventory.accounts.is_empty() {
                return Err(invalid_store_app_operation(
                    "store_app_inventory_incomplete",
                    "all-user inventory contains no account registration queries",
                    serde_json::json!({"account_scope": scope.as_str()}),
                ));
            }
            let incomplete = inventory
                .accounts
                .iter()
                .filter(|account| account.query.state != StoreAppQueryState::Ok)
                .map(account_query_error)
                .collect::<Vec<_>>();
            if !incomplete.is_empty() {
                return Err(invalid_store_app_operation(
                    "store_app_inventory_incomplete",
                    format!(
                        "all-user package registration inventory is incomplete; mutation refused before changing any registration: {}",
                        incomplete.join("; ")
                    ),
                    serde_json::json!({
                        "account_scope": scope.as_str(),
                        "incomplete_accounts": incomplete,
                    }),
                ));
            }
            for account in &inventory.accounts {
                registrations.extend(account.registrations.iter().map(|package| {
                    ScopedStoreAppRegistration {
                        user_security_id: account.user_security_id.clone(),
                        package: package.clone(),
                    }
                }));
            }
        }
    }
    Ok(registrations)
}

fn load_scoped_inventory(
    backend: &mut dyn StoreAppOperationBackend,
    scope: StoreAppRemovalScope,
) -> Result<ScopedStoreAppInventory, String> {
    let query = StoreAppInventoryQuery {
        user_sids: Vec::new(),
        all_users: scope.is_all_users(),
        include_provisioned: true,
    };
    let inventory = backend.inventory(&query).map_err(|error| {
        invalid_store_app_operation(
            "store_app_inventory_incomplete",
            format!("package inventory failed before mutation: {error}"),
            serde_json::json!({"account_scope": scope.as_str()}),
        )
    })?;
    let registrations = scoped_registrations(&inventory, scope)?;
    Ok(ScopedStoreAppInventory {
        inventory,
        registrations,
    })
}

pub fn store_app_all_user_removal_supported(support: &StoreAppPlatformSupport) -> bool {
    match (support.windows_major, support.windows_build) {
        (Some(major), Some(build)) => major > 10 || (major == 10 && build >= 17763),
        _ => false,
    }
}

fn ensure_all_user_removal_supported(inventory: &StoreAppInventory) -> Result<(), String> {
    if store_app_all_user_removal_supported(&inventory.support) {
        return Ok(());
    }
    Err(invalid_store_app_operation(
        "store_app_scope_unsupported",
        format!(
            "all-user package removal requires Windows 10 version 1809 (build 17763) or later; {}",
            inventory.support.detail
        ),
        serde_json::json!({
            "windows_major": inventory.support.windows_major,
            "windows_minor": inventory.support.windows_minor,
            "windows_build": inventory.support.windows_build,
        }),
    ))
}

fn matching_registrations<'a>(
    registrations: &'a [ScopedStoreAppRegistration],
    package_full_name: &str,
) -> Vec<&'a ScopedStoreAppRegistration> {
    registrations
        .iter()
        .filter(|registration| registration.package.package_full_name == package_full_name)
        .collect()
}

fn registration_sids(matches: &[&ScopedStoreAppRegistration]) -> Vec<String> {
    let mut sids = matches
        .iter()
        .map(|registration| registration.user_security_id.clone())
        .collect::<Vec<_>>();
    sids.sort();
    sids.dedup();
    sids
}

fn validate_matching_identity(
    matches: &[&ScopedStoreAppRegistration],
    package_full_name: &str,
    expected_identity_sha256: &str,
    scope: StoreAppRemovalScope,
) -> Result<StoreAppEntry, String> {
    let representative = matches
        .first()
        .map(|registration| registration.package.clone())
        .ok_or_else(|| {
            invalid_store_app_operation(
                "store_app_target_invalid",
                "internal package matching produced no representative registration",
                serde_json::json!({"package_full_name": package_full_name}),
            )
        })?;
    let mismatches = matches
        .iter()
        .filter(|registration| {
            store_app_identity_sha256(&registration.package) != expected_identity_sha256
        })
        .map(|registration| registration.user_security_id.clone())
        .collect::<Vec<_>>();
    if !mismatches.is_empty() {
        let message = if matches.iter().all(|registration| {
            store_app_identity_sha256(&registration.package) != expected_identity_sha256
        }) {
            "store app package identity changed since approval; mutation was not started"
        } else {
            "store app package identity evidence differs across accounts; mutation was not started"
        };
        return Err(invalid_store_app_operation(
            "store_app_identity_changed",
            message,
            serde_json::json!({
                "package_full_name": package_full_name,
                "account_scope": scope.as_str(),
                "mismatched_user_sids": mismatches,
            }),
        ));
    }
    Ok(representative)
}

#[derive(Clone)]
struct StoreAppProvisioningSnapshot {
    query_state: StoreAppQueryState,
    query_detail: Option<String>,
    exact_package_provisioned: Option<bool>,
    package_family_provisioned: Option<bool>,
    package_family_provisioned_full_names: Option<Vec<String>>,
}

fn provisioning_snapshot(
    inventory: &StoreAppInventory,
    package: &StoreAppEntry,
) -> StoreAppProvisioningSnapshot {
    let query_state = inventory.provisioned.query.state.clone();
    let exact_package_provisioned = (query_state == StoreAppQueryState::Ok).then(|| {
        inventory.provisioned.packages.iter().any(|provisioned| {
            provisioned
                .package_full_name
                .eq_ignore_ascii_case(&package.package_full_name)
        })
    });
    let package_family_provisioned_full_names =
        (query_state == StoreAppQueryState::Ok).then(|| {
            let mut names = inventory
                .provisioned
                .packages
                .iter()
                .filter(|provisioned| {
                    provisioned
                        .package_family_name
                        .eq_ignore_ascii_case(&package.package_family_name)
                })
                .map(|provisioned| provisioned.package_full_name.clone())
                .collect::<Vec<_>>();
            names.sort();
            names.dedup();
            names
        });
    let package_family_provisioned = package_family_provisioned_full_names
        .as_ref()
        .map(|names| !names.is_empty());
    StoreAppProvisioningSnapshot {
        query_state,
        query_detail: inventory.provisioned.query.detail.clone(),
        exact_package_provisioned,
        package_family_provisioned,
        package_family_provisioned_full_names,
    }
}

fn provisioning_output(
    before: &StoreAppProvisioningSnapshot,
    after: &StoreAppProvisioningSnapshot,
) -> (serde_json::Value, Option<bool>, Vec<String>) {
    let comparable = before.query_state == StoreAppQueryState::Ok
        && after.query_state == StoreAppQueryState::Ok
        && before.exact_package_provisioned.is_some()
        && after.exact_package_provisioned.is_some()
        && before.package_family_provisioned.is_some()
        && after.package_family_provisioned.is_some()
        && before.package_family_provisioned_full_names.is_some()
        && after.package_family_provisioned_full_names.is_some();
    let unchanged = comparable.then_some(
        before.exact_package_provisioned == after.exact_package_provisioned
            && before.package_family_provisioned == after.package_family_provisioned
            && before.package_family_provisioned_full_names
                == after.package_family_provisioned_full_names,
    );
    let mut warnings = Vec::new();
    if unchanged != Some(true) {
        warnings.push(
            "provisioned-package state could not be verified before and after the operation; WCleaner never requests deprovisioning"
                .to_string(),
        );
    }
    if before.package_family_provisioned == Some(true) {
        warnings.push(
            "package family is provisioned; removal does not deprovision it and Windows may offer or register it again for users"
                .to_string(),
        );
    }
    (
        serde_json::json!({
            "deprovision_requested": false,
            "wcleaner_never_deprovisions": true,
            "query_state_before": before.query_state,
            "query_state_after": after.query_state,
            "query_detail_before": before.query_detail,
            "query_detail_after": after.query_detail,
            "exact_package_provisioned_before": before.exact_package_provisioned,
            "exact_package_provisioned_after": after.exact_package_provisioned,
            "package_family_provisioned_before": before.package_family_provisioned,
            "package_family_provisioned_after": after.package_family_provisioned,
            "package_family_provisioned_full_names_before": before.package_family_provisioned_full_names,
            "package_family_provisioned_full_names_after": after.package_family_provisioned_full_names,
            "verified_unchanged": unchanged == Some(true),
            "verification": if comparable { "before_after_query" } else { "unavailable" },
        }),
        unchanged,
        warnings,
    )
}

fn dependency_cascade_risks(
    entries: &[StoreAppEntry],
    approved_batch_package_full_names: &[String],
) -> Vec<(String, String)> {
    let approved = approved_batch_package_full_names
        .iter()
        .map(|package| package.to_ascii_lowercase())
        .collect::<std::collections::BTreeSet<_>>();
    let mut risks = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for package_name in approved_batch_package_full_names {
        let Some(package) = entries
            .iter()
            .find(|entry| entry.package_full_name == *package_name)
        else {
            continue;
        };
        for dependency in &package.dependencies {
            if approved.contains(&dependency.to_ascii_lowercase()) {
                continue;
            }
            let dependency_registered = entries
                .iter()
                .any(|entry| entry.package_full_name == *dependency);
            if !dependency_registered {
                continue;
            }
            let remaining_dependent = entries.iter().any(|candidate| {
                candidate.package_full_name != *dependency
                    && !approved.contains(&candidate.package_full_name.to_ascii_lowercase())
                    && candidate
                        .dependencies
                        .iter()
                        .any(|candidate_dependency| candidate_dependency == dependency)
            });
            if !remaining_dependent && seen.insert((package_name.clone(), dependency.clone())) {
                risks.push((package_name.clone(), dependency.clone()));
            }
        }
    }
    risks
}

pub fn validate_store_app_removal_batch_closure(
    entries: &[StoreAppEntry],
    approved_batch_package_full_names: &[String],
) -> Result<(), String> {
    let risks = dependency_cascade_risks(entries, approved_batch_package_full_names);
    if risks.is_empty() {
        return Ok(());
    }
    let risks = risks
        .iter()
        .map(|(package, dependency)| format!("{package} -> unapproved dependency {dependency}"))
        .collect::<Vec<_>>()
        .join("; ");
    Err(format!(
        "Windows package removal can also remove dependency packages when no remaining registration depends on them; this batch would risk removing an unapproved dependency, so the affected package removal was not started. Include the exact dependency package in the approved batch or cancel the operation: {risks}"
    ))
}

fn validate_no_dependency_cascade(
    entries: &[StoreAppEntry],
    approved_batch_package_full_names: &[String],
    scope: StoreAppRemovalScope,
) -> Result<(), String> {
    let risks = dependency_cascade_risks(entries, approved_batch_package_full_names);
    if let Err(message) =
        validate_store_app_removal_batch_closure(entries, approved_batch_package_full_names)
    {
        return Err(invalid_store_app_operation(
            "store_app_dependency_cascade_risk",
            message,
            serde_json::json!({
                "account_scope": scope.as_str(),
                "dependency_cascade_risks": risks.iter().map(|(package, dependency)| serde_json::json!({
                    "package_full_name": package,
                    "unapproved_dependency_package_full_name": dependency,
                })).collect::<Vec<_>>(),
            }),
        ));
    }
    Ok(())
}

fn registration_keys(
    registrations: &[ScopedStoreAppRegistration],
) -> std::collections::BTreeSet<(String, String)> {
    registrations
        .iter()
        .map(|registration| {
            (
                registration.user_security_id.clone(),
                registration.package.package_full_name.clone(),
            )
        })
        .collect()
}

fn unexpected_registration_changes(
    before: &[ScopedStoreAppRegistration],
    after: &[ScopedStoreAppRegistration],
    approved_batch_package_full_names: &[String],
) -> (Vec<serde_json::Value>, Vec<serde_json::Value>) {
    let before = registration_keys(before);
    let after = registration_keys(after);
    let approved = approved_batch_package_full_names
        .iter()
        .map(|package| package.to_ascii_lowercase())
        .collect::<std::collections::BTreeSet<_>>();
    let removed = before
        .difference(&after)
        .filter(|(_, package)| !approved.contains(&package.to_ascii_lowercase()))
        .map(|(sid, package)| {
            serde_json::json!({
                "user_security_id": sid,
                "package_full_name": package,
            })
        })
        .collect::<Vec<_>>();
    let added = after
        .difference(&before)
        .map(|(sid, package)| {
            serde_json::json!({
                "user_security_id": sid,
                "package_full_name": package,
            })
        })
        .collect::<Vec<_>>();
    (removed, added)
}

pub fn remove_store_app_package_with_backend(
    backend: &mut dyn StoreAppOperationBackend,
    package_full_name: &str,
    expected_identity_sha256: &str,
    scope: StoreAppRemovalScope,
    approved_batch_package_full_names: &[String],
) -> Result<serde_json::Value, String> {
    if package_full_name.trim().is_empty() || package_full_name.chars().any(char::is_control) {
        return Err(invalid_store_app_operation(
            "store_app_target_invalid",
            "package full name is empty or contains control characters",
            serde_json::json!({"operation": "remove"}),
        ));
    }
    let before = load_scoped_inventory(backend, scope)?;
    if scope.is_all_users() {
        ensure_all_user_removal_supported(&before.inventory)?;
    }
    let matches = matching_registrations(&before.registrations, package_full_name);
    if matches.is_empty() {
        return Ok(serde_json::json!({
            "package_full_name": package_full_name,
            "status": "already_absent",
            "operation_kind": "remove",
            "account_scope": scope.as_str(),
            "registered_user_sids_before": [],
            "registered_user_sids_after": [],
            "registered_accounts_before": 0,
            "registered_accounts_after": 0,
            "deployment": serde_json::Value::Null,
            "provisioning": {
                "deprovision_requested": false,
                "wcleaner_never_deprovisions": true,
                "verification": "not_needed_no_registration",
            },
        }));
    }
    let before_sids = registration_sids(&matches);
    let representative =
        validate_matching_identity(&matches, package_full_name, expected_identity_sha256, scope)?;
    let validation_entries = before
        .registrations
        .iter()
        .map(|registration| registration.package.clone())
        .collect::<Vec<_>>();
    validate_store_app_removable_with_inventory(&representative, &validation_entries).map_err(
        |error| {
            invalid_store_app_operation(
                "store_app_protected_target",
                format!("{package_full_name}: {error}"),
                serde_json::json!({
                    "package_full_name": package_full_name,
                    "account_scope": scope.as_str(),
                }),
            )
        },
    )?;
    validate_no_dependency_cascade(
        &validation_entries,
        approved_batch_package_full_names,
        scope,
    )?;
    let provisioning_before = provisioning_snapshot(&before.inventory, &representative);

    let evidence = backend
        .remove_deployment(package_full_name, scope)
        .map_err(|failure| {
            deployment_operation_error(
                "store_app_deployment_failure",
                failure,
                serde_json::json!({
                    "operation": "remove",
                    "package_full_name": package_full_name,
                    "account_scope": scope.as_str(),
                }),
            )
        })?;

    let after = load_scoped_inventory(backend, scope).map_err(|error| {
        store_app_operation_error_json(
            "store_app_post_operation_verification_failed",
            format!(
                "package removal post-operation inventory failed; manual review required: {error}"
            ),
            Some(&evidence),
            serde_json::json!({
                "operation": "remove",
                "package_full_name": package_full_name,
                "account_scope": scope.as_str(),
            }),
        )
    })?;
    let after_matches = matching_registrations(&after.registrations, package_full_name);
    let after_sids = registration_sids(&after_matches);
    if !after_matches.is_empty() {
        return Err(store_app_operation_error_json(
            "store_app_post_operation_verification_failed",
            "package registration still exists after the deployment operation reported success; manual review required",
            Some(&evidence),
            serde_json::json!({
                "operation": "remove",
                "package_full_name": package_full_name,
                "account_scope": scope.as_str(),
                "remaining_user_sids": after_sids,
            }),
        ));
    }
    let (unexpected_removed, unexpected_added) = unexpected_registration_changes(
        &before.registrations,
        &after.registrations,
        approved_batch_package_full_names,
    );
    if !unexpected_removed.is_empty() || !unexpected_added.is_empty() {
        return Err(store_app_operation_error_json(
            "store_app_unexpected_registration_change",
            "package registration inventory changed outside the approved batch during removal; manual review required",
            Some(&evidence),
            serde_json::json!({
                "operation": "remove",
                "package_full_name": package_full_name,
                "account_scope": scope.as_str(),
                "unexpected_removed_registrations": unexpected_removed,
                "unexpected_added_registrations": unexpected_added,
            }),
        ));
    }
    let provisioning_after = provisioning_snapshot(&after.inventory, &representative);
    let (provisioning, provisioning_unchanged, warnings) =
        provisioning_output(&provisioning_before, &provisioning_after);
    if provisioning_unchanged == Some(false) {
        return Err(store_app_operation_error_json(
            "store_app_provisioning_changed",
            "provisioned package state changed during removal even though WCleaner never requests deprovisioning; manual review required",
            Some(&evidence),
            serde_json::json!({
                "operation": "remove",
                "package_full_name": package_full_name,
                "account_scope": scope.as_str(),
                "provisioning": provisioning,
            }),
        ));
    }

    Ok(serde_json::json!({
        "package_full_name": package_full_name,
        "status": "removed",
        "operation_kind": "remove",
        "account_scope": scope.as_str(),
        "identity_verified_before_removal": true,
        "protected_target_revalidated": true,
        "dependency_state_revalidated": true,
        "unchanged_unrelated_registrations_verified": true,
        "registered_user_sids_before": before_sids,
        "registered_user_sids_after": after_sids,
        "registered_accounts_before": before_sids.len(),
        "registered_accounts_after": after_sids.len(),
        "approved_batch_package_full_names": approved_batch_package_full_names,
        "removal_options": {
            "remove_for_all_users": scope.is_all_users(),
            "value": if scope.is_all_users() { 524_288_u32 } else { 0_u32 },
        },
        "deployment": evidence,
        "provisioning": provisioning,
        "warnings": warnings,
    }))
}

pub fn reset_store_app_package_with_backend(
    backend: &mut dyn StoreAppOperationBackend,
    package_full_name: &str,
    expected_identity_sha256: &str,
) -> Result<serde_json::Value, String> {
    if !backend.reset_available() {
        return Err(invalid_store_app_operation(
            "store_app_reset_unsupported",
            "Reset-AppxPackage is unavailable on this Windows installation",
            serde_json::json!({"operation": "reset"}),
        ));
    }
    let before = load_scoped_inventory(backend, StoreAppRemovalScope::CurrentUser)?;
    let matches = matching_registrations(&before.registrations, package_full_name);
    if matches.is_empty() {
        return Err(invalid_store_app_operation(
            "store_app_target_invalid",
            "store app package is absent; reset cannot verify an installed target",
            serde_json::json!({
                "operation": "reset",
                "package_full_name": package_full_name,
            }),
        ));
    }
    let representative = validate_matching_identity(
        &matches,
        package_full_name,
        expected_identity_sha256,
        StoreAppRemovalScope::CurrentUser,
    )?;
    crate::validate_store_app_removable(&representative).map_err(|error| {
        invalid_store_app_operation(
            "store_app_protected_target",
            format!("{package_full_name}: {error}"),
            serde_json::json!({
                "operation": "reset",
                "package_full_name": package_full_name,
            }),
        )
    })?;
    let provisioning_before = provisioning_snapshot(&before.inventory, &representative);

    let evidence = backend
        .reset_deployment(package_full_name)
        .map_err(|failure| {
            deployment_operation_error(
                "store_app_deployment_failure",
                failure,
                serde_json::json!({
                    "operation": "reset",
                    "package_full_name": package_full_name,
                    "account_scope": "current_user",
                }),
            )
        })?;

    let after =
        load_scoped_inventory(backend, StoreAppRemovalScope::CurrentUser).map_err(|error| {
            store_app_operation_error_json(
                "store_app_post_operation_verification_failed",
                format!(
                    "package reset post-operation inventory failed; manual review required: {error}"
                ),
                Some(&evidence),
                serde_json::json!({
                    "operation": "reset",
                    "package_full_name": package_full_name,
                }),
            )
        })?;
    let after_matches = matching_registrations(&after.registrations, package_full_name);
    if after_matches.is_empty() {
        return Err(store_app_operation_error_json(
            "store_app_reset_removed_package",
            "package is absent after reset; reset unexpectedly behaved like removal and requires manual review",
            Some(&evidence),
            serde_json::json!({
                "operation": "reset",
                "package_full_name": package_full_name,
            }),
        ));
    }
    let after_representative = validate_matching_identity(
        &after_matches,
        package_full_name,
        expected_identity_sha256,
        StoreAppRemovalScope::CurrentUser,
    )
    .map_err(|error| {
        if let Some(mut value) = parse_store_app_operation_error(&error) {
            value["kind"] = serde_json::json!("store_app_post_operation_verification_failed");
            value["message"] =
                serde_json::json!("package identity changed during reset; manual review required");
            value["deployment"] = serde_json::to_value(evidence.clone()).unwrap_or_default();
            return serde_json::to_string(&value).unwrap_or(error);
        }
        error
    })?;
    let (unexpected_removed, unexpected_added) =
        unexpected_registration_changes(&before.registrations, &after.registrations, &[]);
    if !unexpected_removed.is_empty() || !unexpected_added.is_empty() {
        return Err(store_app_operation_error_json(
            "store_app_unexpected_registration_change",
            "package registration inventory changed during reset even though reset must leave registrations installed; manual review required",
            Some(&evidence),
            serde_json::json!({
                "operation": "reset",
                "package_full_name": package_full_name,
                "unexpected_removed_registrations": unexpected_removed,
                "unexpected_added_registrations": unexpected_added,
            }),
        ));
    }
    let provisioning_after = provisioning_snapshot(&after.inventory, &after_representative);
    let (provisioning, provisioning_unchanged, warnings) =
        provisioning_output(&provisioning_before, &provisioning_after);
    if provisioning_unchanged == Some(false) {
        return Err(store_app_operation_error_json(
            "store_app_provisioning_changed",
            "provisioned package state changed during reset even though WCleaner never requests deprovisioning; manual review required",
            Some(&evidence),
            serde_json::json!({
                "operation": "reset",
                "package_full_name": package_full_name,
                "provisioning": provisioning,
            }),
        ));
    }

    Ok(serde_json::json!({
        "package_full_name": package_full_name,
        "status": "reset",
        "operation_kind": "reset",
        "account_scope": "current_user",
        "identity_verified_before_reset": true,
        "protected_target_revalidated": true,
        "package_remains_installed": true,
        "unchanged_unrelated_registrations_verified": true,
        "deployment": evidence,
        "provisioning": provisioning,
        "data_loss": "current-user app data was reset",
        "warnings": warnings,
    }))
}

fn deployment_failure(
    stage: &str,
    message: impl Into<String>,
    evidence: StoreAppDeploymentEvidence,
) -> StoreAppDeploymentFailure {
    StoreAppDeploymentFailure {
        stage: stage.into(),
        message: message.into(),
        evidence: Box::new(evidence),
    }
}

fn deployment_progress_event(progress: DeploymentProgress) -> StoreAppDeploymentProgressEvent {
    let state = if progress.state == DeploymentProgressState::Queued {
        "queued"
    } else if progress.state == DeploymentProgressState::Processing {
        "processing"
    } else {
        "unknown"
    };
    StoreAppDeploymentProgressEvent {
        state: state.into(),
        state_value: Some(progress.state.0),
        percentage: Some(progress.percentage),
    }
}

fn async_status_name(status: AsyncStatus) -> String {
    if status == AsyncStatus::Started {
        "started".into()
    } else if status == AsyncStatus::Completed {
        "completed".into()
    } else if status == AsyncStatus::Canceled {
        "canceled".into()
    } else if status == AsyncStatus::Error {
        "error".into()
    } else {
        format!("unknown-{}", status.0)
    }
}

const MAX_DEPLOYMENT_PROGRESS_EVENTS: usize = 256;
const MAX_DEPLOYMENT_TEXT_CHARS: usize = 4096;

fn capped_deployment_text(text: String) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.chars().take(MAX_DEPLOYMENT_TEXT_CHARS).collect())
}

fn native_remove_deployment(
    package_full_name: &str,
    scope: StoreAppRemovalScope,
) -> Result<StoreAppDeploymentEvidence, StoreAppDeploymentFailure> {
    let method = if scope.is_all_users() {
        "Windows.Management.Deployment.PackageManager.RemovePackageWithOptionsAsync(RemoveForAllUsers)"
    } else {
        "Windows.Management.Deployment.PackageManager.RemovePackageAsync"
    };
    let mut evidence =
        StoreAppDeploymentEvidence::new(method, true, "deployment_progress_callback");
    let manager = PackageManager::new().map_err(|error| {
        evidence.async_error_code = Some(error_code(error.code().0));
        deployment_failure(
            "package_manager_activation",
            format!(
                "PackageManager activation failed: {} ({})",
                error.message(),
                evidence
                    .async_error_code
                    .as_ref()
                    .map(|code| code.hex.as_str())
                    .unwrap_or("unknown-hresult")
            ),
            evidence.clone(),
        )
    })?;
    let package = HSTRING::from(package_full_name);
    let operation = if scope.is_all_users() {
        manager.RemovePackageWithOptionsAsync(&package, RemovalOptions::RemoveForAllUsers)
    } else {
        manager.RemovePackageAsync(&package)
    }
    .map_err(|error| {
        evidence.async_error_code = Some(error_code(error.code().0));
        deployment_failure(
            "deployment_start",
            format!(
                "package removal deployment operation failed to start: {} ({})",
                error.message(),
                evidence
                    .async_error_code
                    .as_ref()
                    .map(|code| code.hex.as_str())
                    .unwrap_or("unknown-hresult")
            ),
            evidence.clone(),
        )
    })?;

    evidence.async_operation_id = operation.Id().ok();
    let progress_events = Arc::new(Mutex::new(Vec::new()));
    let progress_truncated = Arc::new(AtomicBool::new(false));
    let callback_events = Arc::clone(&progress_events);
    let callback_truncated = Arc::clone(&progress_truncated);
    let progress_handler =
        AsyncOperationProgressHandler::<DeploymentResult, DeploymentProgress>::new(
            move |_, progress| {
                if let Some(progress) = progress.cloned()
                    && let Ok(mut events) = callback_events.lock()
                {
                    if events.len() < MAX_DEPLOYMENT_PROGRESS_EVENTS {
                        events.push(deployment_progress_event(progress));
                    } else {
                        callback_truncated.store(true, Ordering::Relaxed);
                    }
                }
                Ok(())
            },
        );
    if let Err(error) = operation.SetProgress(&progress_handler) {
        evidence.progress_callback_error = Some(format!(
            "progress callback registration failed: {} (0x{:08X})",
            error.message(),
            error.code().0 as u32
        ));
    }

    let result = operation.join();
    evidence.progress = progress_events
        .lock()
        .map(|events| events.clone())
        .unwrap_or_default();
    evidence.progress_truncated = progress_truncated.load(Ordering::Relaxed);
    evidence.final_async_status = operation.Status().ok().map(async_status_name);
    evidence.async_error_code = operation.ErrorCode().ok().map(|code| error_code(code.0));

    let result = result.map_err(|error| {
        if evidence.async_error_code.is_none() {
            evidence.async_error_code = Some(error_code(error.code().0));
        }
        deployment_failure(
            "deployment_async_completion",
            format!(
                "package removal deployment operation failed: {} ({})",
                error.message(),
                evidence
                    .async_error_code
                    .as_ref()
                    .map(|code| code.hex.as_str())
                    .unwrap_or("unknown-hresult")
            ),
            evidence.clone(),
        )
    })?;

    let extended = result.ExtendedErrorCode().map_err(|error| {
        evidence.async_error_code = Some(error_code(error.code().0));
        deployment_failure(
            "deployment_result_query",
            format!(
                "deployment result error code unavailable: {} (0x{:08X})",
                error.message(),
                error.code().0 as u32
            ),
            evidence.clone(),
        )
    })?;
    evidence.extended_error_code = Some(error_code(extended.0));
    evidence.error_text = result
        .ErrorText()
        .ok()
        .and_then(|text| capped_deployment_text(text.to_string_lossy()));
    evidence.activity_id = result
        .ActivityId()
        .ok()
        .map(|activity| format!("{activity:?}"));
    if !extended.is_ok() {
        let message = format!(
            "package removal deployment failed with extended error {}: {}",
            evidence
                .extended_error_code
                .as_ref()
                .map(|code| code.hex.as_str())
                .unwrap_or("unknown-hresult"),
            evidence
                .error_text
                .as_deref()
                .unwrap_or("no deployment error text")
        );
        return Err(deployment_failure("deployment_result", message, evidence));
    }
    Ok(evidence)
}

fn reset_lifecycle_event(state: &str) -> StoreAppDeploymentProgressEvent {
    StoreAppDeploymentProgressEvent {
        state: state.into(),
        state_value: None,
        percentage: None,
    }
}

fn capped_process_output(bytes: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(bytes).trim().to_string();
    if text.is_empty() {
        return None;
    }
    Some(text.chars().take(4096).collect())
}

fn native_reset_deployment(
    package_full_name: &str,
) -> Result<StoreAppDeploymentEvidence, StoreAppDeploymentFailure> {
    let mut evidence = StoreAppDeploymentEvidence::new(
        "Reset-AppxPackage fixed-command supported reset",
        false,
        "process_lifecycle",
    );
    evidence.progress.push(reset_lifecycle_event("started"));
    let output = std::process::Command::new(
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
    )
    .args([
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "$package = $env:WCLEANER_STORE_APP_PACKAGE; if ([string]::IsNullOrWhiteSpace($package)) { Write-Error 'missing approved package identity'; exit 2 }; try { Reset-AppxPackage -Package $package -ErrorAction Stop } catch { Write-Error $_; exit 1 }",
    ])
    .env("WCLEANER_STORE_APP_PACKAGE", package_full_name)
    .output();
    let output = output.map_err(|error| {
        evidence
            .progress
            .push(reset_lifecycle_event("start_failed"));
        deployment_failure(
            "reset_process_start",
            format!("failed to start PowerShell package reset: {error}"),
            evidence.clone(),
        )
    })?;
    evidence.process_exit_code = output.status.code();
    evidence.stdout = capped_process_output(&output.stdout);
    evidence.stderr = capped_process_output(&output.stderr);
    if !output.status.success() {
        evidence.progress.push(reset_lifecycle_event("failed"));
        return Err(deployment_failure(
            "reset_process_exit",
            format!(
                "PowerShell package reset failed with exit code {}: {}",
                output
                    .status
                    .code()
                    .map(|code| code.to_string())
                    .unwrap_or_else(|| "unavailable".into()),
                evidence.stderr.as_deref().unwrap_or("no stderr")
            ),
            evidence,
        ));
    }
    evidence.progress.push(reset_lifecycle_event("completed"));
    Ok(evidence)
}

pub fn reset_appx_package_available() -> bool {
    std::process::Command::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "if (Get-Command Reset-AppxPackage -ErrorAction SilentlyContinue) { exit 0 } else { exit 1 }",
        ])
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

impl StoreAppOperationBackend for NativeStoreAppOperationBackend {
    fn inventory(&mut self, query: &StoreAppInventoryQuery) -> Result<StoreAppInventory, String> {
        discover_store_app_inventory(query)
    }

    fn reset_available(&mut self) -> bool {
        reset_appx_package_available()
    }

    fn remove_deployment(
        &mut self,
        package_full_name: &str,
        scope: StoreAppRemovalScope,
    ) -> Result<StoreAppDeploymentEvidence, StoreAppDeploymentFailure> {
        native_remove_deployment(package_full_name, scope)
    }

    fn reset_deployment(
        &mut self,
        package_full_name: &str,
    ) -> Result<StoreAppDeploymentEvidence, StoreAppDeploymentFailure> {
        native_reset_deployment(package_full_name)
    }
}

pub fn remove_store_app_package(
    package_full_name: &str,
    expected_identity_sha256: &str,
    scope: StoreAppRemovalScope,
    approved_batch_package_full_names: &[String],
) -> Result<serde_json::Value, String> {
    let mut backend = NativeStoreAppOperationBackend;
    remove_store_app_package_with_backend(
        &mut backend,
        package_full_name,
        expected_identity_sha256,
        scope,
        approved_batch_package_full_names,
    )
}

pub fn reset_store_app_package(
    package_full_name: &str,
    expected_identity_sha256: &str,
) -> Result<serde_json::Value, String> {
    let mut backend = NativeStoreAppOperationBackend;
    reset_store_app_package_with_backend(&mut backend, package_full_name, expected_identity_sha256)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum StoreAppSimulatedOutcome {
    Success,
    DeploymentFailure,
    StartFailure,
    PostOperationRegression,
    ResetRemovedPackage,
    ProvisioningChanged,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoreAppSimulatedOperation {
    outcome: StoreAppSimulatedOutcome,
    #[serde(default)]
    progress: Vec<StoreAppDeploymentProgressEvent>,
    #[serde(default)]
    async_operation_id: Option<u32>,
    #[serde(default)]
    final_async_status: Option<String>,
    #[serde(default)]
    async_error_code: Option<i32>,
    #[serde(default)]
    extended_error_code: Option<i32>,
    #[serde(default)]
    error_text: Option<String>,
    #[serde(default)]
    activity_id: Option<String>,
    #[serde(default)]
    process_exit_code: Option<i32>,
    #[serde(default)]
    stdout: Option<String>,
    #[serde(default)]
    stderr: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoreAppOperationSimulation {
    #[serde(default = "simulation_schema_version")]
    schema_version: u32,
    #[serde(default = "default_reset_available")]
    reset_available: bool,
    #[serde(default)]
    remove: BTreeMap<String, StoreAppSimulatedOperation>,
    #[serde(default)]
    reset: BTreeMap<String, StoreAppSimulatedOperation>,
}

fn simulation_schema_version() -> u32 {
    1
}

fn default_reset_available() -> bool {
    true
}

#[derive(Deserialize)]
struct StoreAppOperationFixtureDocument {
    #[serde(default)]
    operation_simulation: Option<StoreAppOperationSimulation>,
}

#[derive(Clone)]
pub struct StoreAppOperationSimulator {
    inventory: StoreAppInventory,
    simulation: StoreAppOperationSimulation,
}

impl StoreAppOperationSimulator {
    pub fn load(path: &std::path::Path) -> Result<Self, String> {
        let inventory = load_store_app_inventory_fixture(path)?;
        let bytes = std::fs::read(path).map_err(|error| {
            format!(
                "failed to read store app operation fixture {}: {error}",
                path.display()
            )
        })?;
        let document: StoreAppOperationFixtureDocument = serde_json::from_slice(&bytes)
            .map_err(|error| format!("invalid store app operation fixture JSON: {error}"))?;
        let simulation = document.operation_simulation.ok_or_else(|| {
            "store app operation fixture is missing the operation_simulation object".to_string()
        })?;
        if simulation.schema_version != 1 {
            return Err(format!(
                "unsupported store app operation fixture schema {}; expected 1",
                simulation.schema_version
            ));
        }
        validate_simulation(&inventory, &simulation)?;
        Ok(Self {
            inventory,
            simulation,
        })
    }

    pub fn load_optional(path: &std::path::Path) -> Result<Option<Self>, String> {
        let bytes = std::fs::read(path).map_err(|error| {
            format!(
                "failed to read store app operation fixture {}: {error}",
                path.display()
            )
        })?;
        let document: StoreAppOperationFixtureDocument = serde_json::from_slice(&bytes)
            .map_err(|error| format!("invalid store app operation fixture JSON: {error}"))?;
        if document.operation_simulation.is_none() {
            return Ok(None);
        }
        Self::load(path).map(Some)
    }

    pub fn inventory_snapshot(&self) -> &StoreAppInventory {
        &self.inventory
    }

    pub fn reset_is_available(&self) -> bool {
        self.simulation.reset_available
    }

    fn remove_simulated_registration(
        &mut self,
        package_full_name: &str,
        scope: StoreAppRemovalScope,
    ) {
        for account in &mut self.inventory.accounts {
            if scope == StoreAppRemovalScope::CurrentUser && !account.current_user {
                continue;
            }
            account
                .registrations
                .retain(|package| package.package_full_name != package_full_name);
        }
    }

    fn simulate_provisioning_change(&mut self, package_full_name: &str) {
        let Some(package) = self
            .inventory
            .accounts
            .iter()
            .flat_map(|account| account.registrations.iter())
            .chain(self.inventory.provisioned.packages.iter())
            .find(|package| package.package_full_name == package_full_name)
            .cloned()
        else {
            return;
        };
        let family_provisioned = self
            .inventory
            .provisioned
            .packages
            .iter()
            .any(|provisioned| {
                provisioned
                    .package_family_name
                    .eq_ignore_ascii_case(&package.package_family_name)
            });
        if family_provisioned {
            self.inventory.provisioned.packages.retain(|provisioned| {
                !provisioned
                    .package_family_name
                    .eq_ignore_ascii_case(&package.package_family_name)
            });
        } else {
            self.inventory.provisioned.packages.push(package);
        }
    }

    fn simulated_behavior(
        behaviors: &BTreeMap<String, StoreAppSimulatedOperation>,
        package_full_name: &str,
        kind: &str,
    ) -> Result<StoreAppSimulatedOperation, StoreAppDeploymentFailure> {
        behaviors
            .get(package_full_name)
            .cloned()
            .ok_or_else(|| StoreAppDeploymentFailure {
                stage: "fixture_configuration".into(),
                message: format!(
                    "store app operation fixture has no {kind} behavior for {package_full_name}"
                ),
                evidence: Box::new(StoreAppDeploymentEvidence::new(
                    "fixture-json",
                    false,
                    "fixture_configuration",
                )),
            })
    }

    fn simulated_remove_evidence(
        behavior: &StoreAppSimulatedOperation,
        scope: StoreAppRemovalScope,
    ) -> StoreAppDeploymentEvidence {
        let method = if scope.is_all_users() {
            "Windows.Management.Deployment.PackageManager.RemovePackageWithOptionsAsync(RemoveForAllUsers)"
        } else {
            "Windows.Management.Deployment.PackageManager.RemovePackageAsync"
        };
        let mut evidence =
            StoreAppDeploymentEvidence::new(method, true, "fixture deployment_progress_callback");
        evidence.progress = behavior.progress.clone();
        if evidence.progress.len() > MAX_DEPLOYMENT_PROGRESS_EVENTS {
            evidence.progress.truncate(MAX_DEPLOYMENT_PROGRESS_EVENTS);
            evidence.progress_truncated = true;
        }
        if evidence.progress.is_empty() {
            evidence.progress = vec![
                StoreAppDeploymentProgressEvent {
                    state: "queued".into(),
                    state_value: Some(0),
                    percentage: Some(0),
                },
                StoreAppDeploymentProgressEvent {
                    state: "processing".into(),
                    state_value: Some(1),
                    percentage: Some(50),
                },
            ];
        }
        evidence.async_operation_id = behavior.async_operation_id.or(Some(1));
        evidence.async_error_code = behavior.async_error_code.map(error_code);
        evidence.extended_error_code = behavior.extended_error_code.map(error_code);
        evidence.error_text = behavior.error_text.clone();
        evidence.activity_id = behavior.activity_id.clone();
        evidence.process_exit_code = behavior.process_exit_code;
        evidence.stdout = behavior.stdout.clone();
        evidence.stderr = behavior.stderr.clone();
        evidence
    }

    fn simulated_reset_evidence(
        behavior: &StoreAppSimulatedOperation,
    ) -> StoreAppDeploymentEvidence {
        let mut evidence = StoreAppDeploymentEvidence::new(
            "Reset-AppxPackage fixed-command supported reset",
            false,
            "fixture process_lifecycle",
        );
        evidence.progress = behavior.progress.clone();
        if evidence.progress.len() > MAX_DEPLOYMENT_PROGRESS_EVENTS {
            evidence.progress.truncate(MAX_DEPLOYMENT_PROGRESS_EVENTS);
            evidence.progress_truncated = true;
        }
        if evidence.progress.is_empty() {
            evidence.progress = vec![
                reset_lifecycle_event("started"),
                reset_lifecycle_event("completed"),
            ];
        }
        evidence.process_exit_code = behavior.process_exit_code;
        evidence.stdout = behavior.stdout.clone();
        evidence.stderr = behavior.stderr.clone();
        evidence.error_text = behavior.error_text.clone();
        evidence
    }
}

fn validate_simulation(
    inventory: &StoreAppInventory,
    simulation: &StoreAppOperationSimulation,
) -> Result<(), String> {
    fn validate_key(key: &str, kind: &str) -> Result<(), String> {
        if key.trim().is_empty() || key.chars().any(char::is_control) {
            return Err(format!("operation fixture {kind} package key is invalid"));
        }
        Ok(())
    }
    for (package, behavior) in &simulation.remove {
        validate_key(package, "remove")?;
        if matches!(
            behavior.outcome,
            StoreAppSimulatedOutcome::ResetRemovedPackage
        ) {
            return Err(format!(
                "operation fixture remove behavior for {package} uses a reset-only outcome"
            ));
        }
        if behavior
            .progress
            .iter()
            .any(|event| event.percentage > Some(100))
        {
            return Err(format!(
                "operation fixture remove behavior for {package} has progress above 100 percent"
            ));
        }
    }
    for (package, behavior) in &simulation.reset {
        validate_key(package, "reset")?;
        if matches!(
            behavior.outcome,
            StoreAppSimulatedOutcome::PostOperationRegression
        ) {
            return Err(format!(
                "operation fixture reset behavior for {package} uses a removal-only outcome"
            ));
        }
        if behavior
            .progress
            .iter()
            .any(|event| event.percentage > Some(100))
        {
            return Err(format!(
                "operation fixture reset behavior for {package} has progress above 100 percent"
            ));
        }
    }
    for package in simulation.remove.keys().chain(simulation.reset.keys()) {
        let registered = inventory.accounts.iter().any(|account| {
            account
                .registrations
                .iter()
                .any(|entry| entry.package_full_name == *package)
        });
        if !registered {
            return Err(format!(
                "operation fixture behavior for {package} does not match any fixture registration"
            ));
        }
    }
    Ok(())
}

impl StoreAppOperationBackend for StoreAppOperationSimulator {
    fn inventory(&mut self, _query: &StoreAppInventoryQuery) -> Result<StoreAppInventory, String> {
        Ok(self.inventory.clone())
    }

    fn reset_available(&mut self) -> bool {
        self.simulation.reset_available
    }

    fn remove_deployment(
        &mut self,
        package_full_name: &str,
        scope: StoreAppRemovalScope,
    ) -> Result<StoreAppDeploymentEvidence, StoreAppDeploymentFailure> {
        let behavior =
            Self::simulated_behavior(&self.simulation.remove, package_full_name, "remove")?;
        let mut evidence = Self::simulated_remove_evidence(&behavior, scope);
        match behavior.outcome {
            StoreAppSimulatedOutcome::Success
            | StoreAppSimulatedOutcome::PostOperationRegression
            | StoreAppSimulatedOutcome::ProvisioningChanged => {
                evidence.final_async_status = behavior
                    .final_async_status
                    .clone()
                    .or_else(|| Some("completed".into()));
                if evidence.extended_error_code.is_none() {
                    evidence.extended_error_code = Some(error_code(0));
                }
                if behavior.outcome == StoreAppSimulatedOutcome::ProvisioningChanged {
                    self.simulate_provisioning_change(package_full_name);
                }
                if matches!(
                    behavior.outcome,
                    StoreAppSimulatedOutcome::Success
                        | StoreAppSimulatedOutcome::ProvisioningChanged
                ) {
                    self.remove_simulated_registration(package_full_name, scope);
                }
                Ok(evidence)
            }
            StoreAppSimulatedOutcome::DeploymentFailure => {
                evidence.final_async_status = behavior
                    .final_async_status
                    .clone()
                    .or_else(|| Some("error".into()));
                if evidence.async_error_code.is_none() {
                    evidence.async_error_code = Some(error_code(0x8007_3CFA_u32 as i32));
                }
                if evidence.extended_error_code.is_none() {
                    evidence.extended_error_code = Some(error_code(0x8007_3CFA_u32 as i32));
                }
                Err(StoreAppDeploymentFailure {
                    stage: "deployment_result".into(),
                    message: behavior
                        .error_text
                        .clone()
                        .unwrap_or_else(|| "simulated package removal deployment failure".into()),
                    evidence: Box::new(evidence),
                })
            }
            StoreAppSimulatedOutcome::StartFailure => {
                evidence.final_async_status = behavior
                    .final_async_status
                    .clone()
                    .or_else(|| Some("not_started".into()));
                if evidence.async_error_code.is_none() {
                    evidence.async_error_code = Some(error_code(0x8007_0005_u32 as i32));
                }
                Err(StoreAppDeploymentFailure {
                    stage: "deployment_start".into(),
                    message: behavior.error_text.clone().unwrap_or_else(|| {
                        "simulated package removal deployment start failure".into()
                    }),
                    evidence: Box::new(evidence),
                })
            }
            StoreAppSimulatedOutcome::ResetRemovedPackage => {
                unreachable!("fixture validation rejects reset-only outcomes in removal behavior")
            }
        }
    }

    fn reset_deployment(
        &mut self,
        package_full_name: &str,
    ) -> Result<StoreAppDeploymentEvidence, StoreAppDeploymentFailure> {
        let behavior =
            Self::simulated_behavior(&self.simulation.reset, package_full_name, "reset")?;
        let mut evidence = Self::simulated_reset_evidence(&behavior);
        match behavior.outcome {
            StoreAppSimulatedOutcome::Success | StoreAppSimulatedOutcome::ProvisioningChanged => {
                if evidence.process_exit_code.is_none() {
                    evidence.process_exit_code = Some(0);
                }
                if behavior.outcome == StoreAppSimulatedOutcome::ProvisioningChanged {
                    self.simulate_provisioning_change(package_full_name);
                }
                Ok(evidence)
            }
            StoreAppSimulatedOutcome::ResetRemovedPackage => {
                if evidence.process_exit_code.is_none() {
                    evidence.process_exit_code = Some(0);
                }
                self.remove_simulated_registration(
                    package_full_name,
                    StoreAppRemovalScope::CurrentUser,
                );
                Ok(evidence)
            }
            StoreAppSimulatedOutcome::DeploymentFailure => {
                if evidence.process_exit_code.is_none() {
                    evidence.process_exit_code = Some(1);
                }
                if evidence.stderr.is_none() {
                    evidence.stderr = behavior
                        .error_text
                        .clone()
                        .or_else(|| Some("simulated package reset failure".into()));
                }
                Err(StoreAppDeploymentFailure {
                    stage: "reset_process_exit".into(),
                    message: behavior
                        .error_text
                        .clone()
                        .unwrap_or_else(|| "simulated package reset deployment failure".into()),
                    evidence: Box::new(evidence),
                })
            }
            StoreAppSimulatedOutcome::StartFailure => {
                if evidence.process_exit_code.is_none() {
                    evidence.process_exit_code = Some(1);
                }
                Err(StoreAppDeploymentFailure {
                    stage: "reset_process_start".into(),
                    message: behavior
                        .error_text
                        .clone()
                        .unwrap_or_else(|| "simulated package reset start failure".into()),
                    evidence: Box::new(evidence),
                })
            }
            StoreAppSimulatedOutcome::PostOperationRegression => {
                unreachable!("fixture validation rejects removal-only outcomes in reset behavior")
            }
        }
    }
}
