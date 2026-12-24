use std::collections::{BTreeMap, BTreeSet};

use windows::Management::Deployment::PackageManager;
use windows::core::HSTRING;

use crate::{StoreAppEntry, current_user_sid, os_version, parse_store_apps_json};

pub const STORE_APP_INVENTORY_SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreAppQueryState {
    Ok,
    Unsupported,
    AccessDenied,
    Error,
    NotRequested,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct StoreAppQueryOutcome {
    pub state: StoreAppQueryState,
    pub detail: Option<String>,
}

impl StoreAppQueryOutcome {
    pub fn ok() -> Self {
        Self {
            state: StoreAppQueryState::Ok,
            detail: None,
        }
    }

    pub fn not_requested(detail: impl Into<String>) -> Self {
        Self {
            state: StoreAppQueryState::NotRequested,
            detail: Some(detail.into()),
        }
    }

    fn unsupported(detail: impl Into<String>) -> Self {
        Self {
            state: StoreAppQueryState::Unsupported,
            detail: Some(detail.into()),
        }
    }

    fn access_denied(detail: impl Into<String>) -> Self {
        Self {
            state: StoreAppQueryState::AccessDenied,
            detail: Some(detail.into()),
        }
    }

    fn error(detail: impl Into<String>) -> Self {
        Self {
            state: StoreAppQueryState::Error,
            detail: Some(detail.into()),
        }
    }
}

impl Default for StoreAppQueryOutcome {
    fn default() -> Self {
        Self::not_requested("query was not run")
    }
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct StoreAppPlatformSupport {
    pub windows_major: Option<u32>,
    pub windows_minor: Option<u32>,
    pub windows_build: Option<u32>,
    pub product_name: Option<String>,
    pub edition_id: Option<String>,
    pub installation_type: Option<String>,
    pub package_manager_supported: bool,
    pub provisioned_packages_supported: bool,
    pub detail: String,
}

impl Default for StoreAppPlatformSupport {
    fn default() -> Self {
        Self {
            windows_major: None,
            windows_minor: None,
            windows_build: None,
            product_name: None,
            edition_id: None,
            installation_type: None,
            package_manager_supported: false,
            provisioned_packages_supported: false,
            detail:
                "Windows version evidence is unavailable; PackageManager inventory is unsupported"
                    .into(),
        }
    }
}

fn current_version_metadata_value(name: &str) -> Option<String> {
    windows_registry::LOCAL_MACHINE
        .open(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
        .and_then(|key| key.get_string(name))
        .ok()
        .filter(|value| !value.trim().is_empty())
}

pub fn store_app_platform_support() -> StoreAppPlatformSupport {
    let version = os_version();
    let package_manager_supported = version.is_some_and(|version| version.major >= 10);
    let provisioned_packages_supported = version.is_some_and(|version| {
        version.major > 10 || (version.major == 10 && version.build >= 19041)
    });
    let detail = match version {
        Some(version) if package_manager_supported && provisioned_packages_supported => format!(
            "Windows {}.{}.{} supports PackageManager active and provisioned package inventory",
            version.major, version.minor, version.build
        ),
        Some(version) if package_manager_supported => format!(
            "Windows {}.{}.{} supports PackageManager active package inventory; provisioned package inventory requires Windows 10 build 19041 or later",
            version.major, version.minor, version.build
        ),
        Some(version) => format!(
            "Windows {}.{}.{} is unsupported for this PackageManager inventory; Windows 10 build 10240 or later is required",
            version.major, version.minor, version.build
        ),
        None => "Windows version evidence is unavailable; PackageManager inventory is unsupported"
            .into(),
    };
    StoreAppPlatformSupport {
        windows_major: version.map(|version| version.major),
        windows_minor: version.map(|version| version.minor),
        windows_build: version.map(|version| version.build),
        product_name: current_version_metadata_value("ProductName"),
        edition_id: current_version_metadata_value("EditionID"),
        installation_type: current_version_metadata_value("InstallationType"),
        package_manager_supported,
        provisioned_packages_supported,
        detail,
    }
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct StoreAppAccountInventory {
    pub user_security_id: String,
    pub current_user: bool,
    #[serde(default)]
    pub query: StoreAppQueryOutcome,
    #[serde(default)]
    pub registrations: Vec<StoreAppEntry>,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct StoreAppProvisionedInventory {
    #[serde(default)]
    pub query: StoreAppQueryOutcome,
    #[serde(default)]
    pub packages: Vec<StoreAppEntry>,
}

impl Default for StoreAppProvisionedInventory {
    fn default() -> Self {
        Self {
            query: StoreAppQueryOutcome::not_requested(
                "provisioned package inventory was not requested",
            ),
            packages: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct StoreAppFamilyRegistration {
    pub user_security_id: String,
    pub current_user: bool,
    pub package_full_name: String,
    pub status_ok: Option<bool>,
    pub status_details: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct StoreAppDependencyEdge {
    pub user_security_id: String,
    pub package_full_name: String,
    pub dependency_package_full_name: String,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct StoreAppFamilySummary {
    pub name: String,
    pub package_family_name: String,
    pub publisher: String,
    pub package_full_names: Vec<String>,
    pub active_registrations: Vec<StoreAppFamilyRegistration>,
    pub provisioned_package_full_names: Vec<String>,
    pub framework_package_full_names: Vec<String>,
    pub bundle_package_full_names: Vec<String>,
    pub protected_package_full_names: Vec<String>,
    pub protection_evidence_incomplete_package_full_names: Vec<String>,
    pub dependency_edges: Vec<StoreAppDependencyEdge>,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct StoreAppInventory {
    pub schema_version: u32,
    pub source: String,
    pub support: StoreAppPlatformSupport,
    pub current_user_security_id: Option<String>,
    pub accounts: Vec<StoreAppAccountInventory>,
    pub provisioned: StoreAppProvisionedInventory,
    pub families: Vec<StoreAppFamilySummary>,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct StoreAppInventoryQuery {
    pub user_sids: Vec<String>,
    pub all_users: bool,
    pub include_provisioned: bool,
}

impl StoreAppInventoryQuery {
    pub fn current_user() -> Self {
        Self::default()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreAppAccountComparisonRelationship {
    SameRegistrations,
    LeftOnly,
    RightOnly,
    Different,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct StoreAppAccountComparisonRow {
    pub package_family_name: String,
    pub left_package_full_names: Vec<String>,
    pub right_package_full_names: Vec<String>,
    pub shared_package_full_names: Vec<String>,
    pub only_left_package_full_names: Vec<String>,
    pub only_right_package_full_names: Vec<String>,
    pub relationship: StoreAppAccountComparisonRelationship,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct StoreAppAccountComparison {
    pub left_user_security_id: String,
    pub right_user_security_id: String,
    pub rows: Vec<StoreAppAccountComparisonRow>,
    pub same_family_count: usize,
    pub left_only_family_count: usize,
    pub right_only_family_count: usize,
    pub different_family_count: usize,
}

pub fn is_valid_store_app_user_sid(sid: &str) -> bool {
    if sid.len() < 5 || sid.len() > 184 || !sid.is_ascii() {
        return false;
    }
    if sid.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return false;
    }
    let parts = sid.split('-').collect::<Vec<_>>();
    parts.len() >= 3
        && parts[0].eq_ignore_ascii_case("s")
        && parts[1] == "1"
        && parts[2..]
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

fn push_unique(values: &mut Vec<String>, value: String) {
    if !value.is_empty() && !values.iter().any(|existing| existing == &value) {
        values.push(value);
    }
}

fn identity_text_valid(value: &str) -> bool {
    !value.trim().is_empty() && !value.chars().any(char::is_control)
}

fn validate_package_shape(package: &StoreAppEntry, context: &str) -> Result<(), String> {
    if !identity_text_valid(&package.package_full_name) {
        return Err(format!(
            "{context}: package full name is empty or contains control characters"
        ));
    }
    if !identity_text_valid(&package.package_family_name) {
        return Err(format!(
            "{context}: package family name is empty or contains control characters"
        ));
    }
    if package
        .dependencies
        .iter()
        .any(|dependency| !identity_text_valid(dependency))
    {
        return Err(format!(
            "{context}: dependency identity is empty or contains control characters"
        ));
    }
    Ok(())
}

fn validate_inventory_shape(
    accounts: &[StoreAppAccountInventory],
    provisioned: &StoreAppProvisionedInventory,
) -> Result<(), String> {
    if accounts
        .iter()
        .filter(|account| account.current_user)
        .count()
        > 1
    {
        return Err("inventory contains more than one current-user account".into());
    }
    let mut seen_accounts = BTreeSet::new();
    for account in accounts {
        if !is_valid_store_app_user_sid(&account.user_security_id) {
            return Err(format!(
                "inventory account SID is invalid: {}",
                account.user_security_id
            ));
        }
        if !seen_accounts.insert(account.user_security_id.to_ascii_uppercase()) {
            return Err(format!(
                "inventory account SID is duplicated: {}",
                account.user_security_id
            ));
        }
        if account.query.state != StoreAppQueryState::Ok && !account.registrations.is_empty() {
            return Err(format!(
                "inventory account {} has registrations attached to an unsuccessful query",
                account.user_security_id
            ));
        }
        let mut seen_packages = BTreeSet::new();
        for package in &account.registrations {
            validate_package_shape(package, "active registration")?;
            if !seen_packages.insert(package.package_full_name.to_ascii_lowercase()) {
                return Err(format!(
                    "inventory account {} has duplicate active registration {}",
                    account.user_security_id, package.package_full_name
                ));
            }
        }
    }
    if provisioned.query.state != StoreAppQueryState::Ok && !provisioned.packages.is_empty() {
        return Err("provisioned packages are attached to an unsuccessful query".into());
    }
    let mut seen_provisioned = BTreeSet::new();
    for package in &provisioned.packages {
        validate_package_shape(package, "provisioned package")?;
        if !seen_provisioned.insert(package.package_full_name.to_ascii_lowercase()) {
            return Err(format!(
                "provisioned package identity is duplicated: {}",
                package.package_full_name
            ));
        }
    }
    Ok(())
}

#[derive(Default)]
struct FamilyAccumulator {
    name: String,
    package_family_name: String,
    publisher: String,
    package_full_names: Vec<String>,
    active_registrations: Vec<StoreAppFamilyRegistration>,
    provisioned_package_full_names: Vec<String>,
    framework_package_full_names: Vec<String>,
    bundle_package_full_names: Vec<String>,
    protected_package_full_names: Vec<String>,
    protection_evidence_incomplete_package_full_names: Vec<String>,
    dependency_edges: Vec<StoreAppDependencyEdge>,
}

fn observe_family_package(
    family: &mut FamilyAccumulator,
    package: &StoreAppEntry,
    provisioned: bool,
) {
    if family.name.is_empty() {
        family.name = package.name.clone();
    }
    if family.package_family_name.is_empty() {
        family.package_family_name = package.package_family_name.clone();
    }
    if family.publisher.is_empty() {
        family.publisher = package.publisher.clone();
    }
    push_unique(
        &mut family.package_full_names,
        package.package_full_name.clone(),
    );
    if package.framework {
        push_unique(
            &mut family.framework_package_full_names,
            package.package_full_name.clone(),
        );
    }
    if package.bundle {
        push_unique(
            &mut family.bundle_package_full_names,
            package.package_full_name.clone(),
        );
    }
    if !package.non_removable_known {
        push_unique(
            &mut family.protection_evidence_incomplete_package_full_names,
            package.package_full_name.clone(),
        );
    }
    if (package.non_removable_known && package.non_removable)
        || package.system_app
        || package.framework
        || package.resource_package
    {
        push_unique(
            &mut family.protected_package_full_names,
            package.package_full_name.clone(),
        );
    }
    if provisioned {
        push_unique(
            &mut family.provisioned_package_full_names,
            package.package_full_name.clone(),
        );
    }
}

pub fn summarize_store_app_families(inventory: &StoreAppInventory) -> Vec<StoreAppFamilySummary> {
    let mut families = BTreeMap::<String, FamilyAccumulator>::new();
    for account in &inventory.accounts {
        if account.query.state != StoreAppQueryState::Ok {
            continue;
        }
        for package in &account.registrations {
            let key = package.package_family_name.to_ascii_lowercase();
            let family = families.entry(key).or_default();
            observe_family_package(family, package, false);
            let registration = StoreAppFamilyRegistration {
                user_security_id: account.user_security_id.clone(),
                current_user: account.current_user,
                package_full_name: package.package_full_name.clone(),
                status_ok: package.status_ok,
                status_details: package.status_details.clone(),
            };
            if !family.active_registrations.contains(&registration) {
                family.active_registrations.push(registration);
            }
            for dependency in &package.dependencies {
                let edge = StoreAppDependencyEdge {
                    user_security_id: account.user_security_id.clone(),
                    package_full_name: package.package_full_name.clone(),
                    dependency_package_full_name: dependency.clone(),
                };
                if !family.dependency_edges.contains(&edge) {
                    family.dependency_edges.push(edge);
                }
            }
        }
    }
    if inventory.provisioned.query.state == StoreAppQueryState::Ok {
        for package in &inventory.provisioned.packages {
            let key = package.package_family_name.to_ascii_lowercase();
            let family = families.entry(key).or_default();
            observe_family_package(family, package, true);
        }
    }

    families
        .into_values()
        .map(|mut family| {
            family.package_full_names.sort();
            family.active_registrations.sort_by(|left, right| {
                left.user_security_id
                    .cmp(&right.user_security_id)
                    .then_with(|| {
                        left.package_full_name
                            .to_ascii_lowercase()
                            .cmp(&right.package_full_name.to_ascii_lowercase())
                    })
            });
            family.provisioned_package_full_names.sort();
            family.framework_package_full_names.sort();
            family.bundle_package_full_names.sort();
            family.protected_package_full_names.sort();
            family
                .protection_evidence_incomplete_package_full_names
                .sort();
            family.dependency_edges.sort_by(|left, right| {
                left.user_security_id
                    .cmp(&right.user_security_id)
                    .then_with(|| left.package_full_name.cmp(&right.package_full_name))
                    .then_with(|| {
                        left.dependency_package_full_name
                            .cmp(&right.dependency_package_full_name)
                    })
            });
            StoreAppFamilySummary {
                name: family.name,
                package_family_name: family.package_family_name,
                publisher: family.publisher,
                package_full_names: family.package_full_names,
                active_registrations: family.active_registrations,
                provisioned_package_full_names: family.provisioned_package_full_names,
                framework_package_full_names: family.framework_package_full_names,
                bundle_package_full_names: family.bundle_package_full_names,
                protected_package_full_names: family.protected_package_full_names,
                protection_evidence_incomplete_package_full_names: family
                    .protection_evidence_incomplete_package_full_names,
                dependency_edges: family.dependency_edges,
            }
        })
        .collect()
}

fn assemble_store_app_inventory(
    source: &str,
    support: StoreAppPlatformSupport,
    current_user_security_id: Option<String>,
    mut accounts: Vec<StoreAppAccountInventory>,
    provisioned: StoreAppProvisionedInventory,
    warnings: Vec<String>,
) -> Result<StoreAppInventory, String> {
    accounts.sort_by(|left, right| {
        right
            .current_user
            .cmp(&left.current_user)
            .then_with(|| left.user_security_id.cmp(&right.user_security_id))
    });
    validate_inventory_shape(&accounts, &provisioned)?;
    let mut inventory = StoreAppInventory {
        schema_version: STORE_APP_INVENTORY_SCHEMA_VERSION,
        source: source.into(),
        support,
        current_user_security_id,
        accounts,
        provisioned,
        families: Vec::new(),
        warnings,
    };
    inventory.families = summarize_store_app_families(&inventory);
    Ok(inventory)
}

fn package_status_details(
    package: &windows::ApplicationModel::Package,
) -> (Option<bool>, Vec<String>) {
    let Ok(status) = package.Status() else {
        return (None, vec!["status-unavailable".into()]);
    };
    let mut details = Vec::new();
    for (enabled, label) in [
        (status.NotAvailable().unwrap_or(false), "not-available"),
        (status.PackageOffline().unwrap_or(false), "package-offline"),
        (status.DataOffline().unwrap_or(false), "data-offline"),
        (status.Disabled().unwrap_or(false), "disabled"),
        (
            status.NeedsRemediation().unwrap_or(false),
            "needs-remediation",
        ),
        (status.LicenseIssue().unwrap_or(false), "license-issue"),
        (status.Modified().unwrap_or(false), "modified"),
        (status.Tampered().unwrap_or(false), "tampered"),
        (
            status.DependencyIssue().unwrap_or(false),
            "dependency-issue",
        ),
        (status.Servicing().unwrap_or(false), "servicing"),
        (
            status.DeploymentInProgress().unwrap_or(false),
            "deployment-in-progress",
        ),
        (
            status.IsPartiallyStaged().unwrap_or(false),
            "partially-staged",
        ),
    ] {
        if enabled {
            details.push(label.into());
        }
    }
    (status.VerifyIsOK().ok(), details)
}

fn package_snapshot_from_winrt(
    package: &windows::ApplicationModel::Package,
) -> Result<StoreAppEntry, String> {
    let id = package
        .Id()
        .map_err(|error| format!("package identity unavailable: {}", error.message()))?;
    let package_full_name = id
        .FullName()
        .map(|value| value.to_string_lossy())
        .unwrap_or_default();
    let package_family_name = id
        .FamilyName()
        .map(|value| value.to_string_lossy())
        .unwrap_or_default();
    if package_full_name.trim().is_empty() || package_family_name.trim().is_empty() {
        return Err("package identity returned an empty full or family name".into());
    }
    let version = id
        .Version()
        .map(|version| {
            format!(
                "{}.{}.{}.{}",
                version.Major, version.Minor, version.Build, version.Revision
            )
        })
        .unwrap_or_default();
    let architecture = id
        .Architecture()
        .map(|architecture| match architecture.0 {
            0 => "x86".into(),
            5 => "arm".into(),
            9 => "x64".into(),
            11 => "neutral".into(),
            12 => "arm64".into(),
            14 => "x86-on-arm64".into(),
            65535 => "unknown".into(),
            other => format!("unknown-{other}"),
        })
        .unwrap_or_else(|_| "unknown".into());
    let install_location = package
        .InstalledPath()
        .ok()
        .map(|value| value.to_string_lossy())
        .filter(|value| !value.is_empty())
        .or_else(|| {
            package
                .InstalledLocation()
                .ok()
                .and_then(|folder| folder.Path().ok())
                .map(|value| value.to_string_lossy())
                .filter(|value| !value.is_empty())
        });
    let system_app = install_location
        .as_deref()
        .map(crate::is_system_apps_install_path)
        .unwrap_or(false);
    let framework = package.IsFramework().map_err(|error| {
        format!(
            "framework protection evidence unavailable: {}",
            error.message()
        )
    })?;
    let resource_package = package.IsResourcePackage().map_err(|error| {
        format!(
            "resource protection evidence unavailable: {}",
            error.message()
        )
    })?;
    let dependency_objects = package
        .Dependencies()
        .map_err(|error| format!("dependency evidence unavailable: {}", error.message()))?;
    let mut dependencies = Vec::new();
    for dependency in dependency_objects {
        let full_name = dependency
            .Id()
            .and_then(|id| id.FullName())
            .map(|value| value.to_string_lossy())
            .map_err(|error| format!("dependency identity unavailable: {}", error.message()))?;
        if full_name.is_empty() {
            return Err("dependency identity returned an empty full name".into());
        }
        dependencies.push(full_name);
    }
    dependencies.sort();
    dependencies.dedup();
    let (status_ok, status_details) = package_status_details(package);
    Ok(StoreAppEntry {
        name: id
            .Name()
            .map(|value| value.to_string_lossy())
            .unwrap_or_default(),
        display_name: package
            .DisplayName()
            .map(|value| value.to_string_lossy())
            .ok()
            .filter(|name| !name.starts_with("ms-resource:"))
            .unwrap_or_default(),
        package_full_name,
        version,
        publisher: id
            .Publisher()
            .map(|value| value.to_string_lossy())
            .unwrap_or_default(),
        install_location,
        framework,
        resource_package,
        non_removable: false,
        system_app,
        signature_kind: package
            .SignatureKind()
            .ok()
            .and_then(|kind| u32::try_from(kind.0).ok())
            .unwrap_or_default(),
        dependencies,
        package_family_name,
        architecture,
        publisher_id: id
            .PublisherId()
            .map(|value| value.to_string_lossy())
            .unwrap_or_default(),
        resource_id: id
            .ResourceId()
            .map(|value| value.to_string_lossy())
            .unwrap_or_default(),
        bundle: package.IsBundle().unwrap_or(false),
        optional: package.IsOptional().unwrap_or(false),
        development_mode: package.IsDevelopmentMode().unwrap_or(false),
        status_ok,
        status_details,
        non_removable_known: false,
    })
}

fn collect_winrt_packages(
    iterable: windows_collections::IIterable<windows::ApplicationModel::Package>,
) -> windows::core::Result<Vec<windows::ApplicationModel::Package>> {
    let iterator = iterable.First()?;
    let mut packages = Vec::new();
    loop {
        if !iterator.HasCurrent()? {
            break;
        }
        packages.push(iterator.Current()?);
        let _ = iterator.MoveNext()?;
    }
    Ok(packages)
}

fn package_manager_error_outcome(error: &windows::core::Error) -> StoreAppQueryOutcome {
    const E_ACCESSDENIED: i32 = -2147024891;
    const E_NOINTERFACE: i32 = -2147467262;
    const REGDB_E_CLASSNOTREG: i32 = -2147221164;
    let detail = format!("{} (0x{:08x})", error.message(), error.code().0 as u32);
    match error.code().0 {
        E_ACCESSDENIED => StoreAppQueryOutcome::access_denied(detail),
        E_NOINTERFACE | REGDB_E_CLASSNOTREG => StoreAppQueryOutcome::unsupported(detail),
        _ => StoreAppQueryOutcome::error(detail),
    }
}

fn snapshots_from_packages(
    packages: Vec<windows::ApplicationModel::Package>,
) -> Result<Vec<StoreAppEntry>, StoreAppQueryOutcome> {
    let mut snapshots = Vec::new();
    for package in packages {
        let full_name = package
            .Id()
            .and_then(|id| id.FullName())
            .map(|value| value.to_string_lossy())
            .unwrap_or_else(|_| "<identity unavailable>".into());
        let snapshot = package_snapshot_from_winrt(&package)
            .map_err(|error| StoreAppQueryOutcome::error(format!("{full_name}: {error}")))?;
        snapshots.push(snapshot);
    }
    snapshots.sort_by(|left, right| {
        left.name
            .to_lowercase()
            .cmp(&right.name.to_lowercase())
            .then_with(|| left.package_full_name.cmp(&right.package_full_name))
    });
    let mut seen = BTreeSet::new();
    snapshots.retain(|package| seen.insert(package.package_full_name.to_ascii_lowercase()));
    Ok(snapshots)
}

fn query_account_registrations(
    manager: &PackageManager,
    user_security_id: &str,
    current_user: bool,
) -> Result<Vec<StoreAppEntry>, StoreAppQueryOutcome> {
    let sid = if current_user {
        HSTRING::default()
    } else {
        HSTRING::from(user_security_id)
    };
    let iterable = manager.FindPackagesByUserSecurityId(&sid);
    let iterable = iterable.map_err(|error| package_manager_error_outcome(&error))?;
    let packages =
        collect_winrt_packages(iterable).map_err(|error| package_manager_error_outcome(&error))?;
    snapshots_from_packages(packages)
}

fn query_provisioned_packages(
    manager: &PackageManager,
) -> Result<Vec<StoreAppEntry>, StoreAppQueryOutcome> {
    let vector = manager
        .FindProvisionedPackages()
        .map_err(|error| package_manager_error_outcome(&error))?;
    let size = vector
        .Size()
        .map_err(|error| package_manager_error_outcome(&error))?;
    let mut packages = Vec::new();
    for index in 0..size {
        packages.push(
            vector
                .GetAt(index)
                .map_err(|error| package_manager_error_outcome(&error))?,
        );
    }
    snapshots_from_packages(packages)
}

#[derive(Default)]
struct ProtectionMetadata {
    non_removable: bool,
    install_location: Option<String>,
}

fn protection_metadata_map(entries: &[StoreAppEntry]) -> BTreeMap<String, ProtectionMetadata> {
    let mut metadata = BTreeMap::<String, ProtectionMetadata>::new();
    for entry in entries {
        if !entry.non_removable_known {
            continue;
        }
        let key = entry.package_full_name.to_ascii_lowercase();
        let current = metadata.entry(key).or_default();
        current.non_removable |= entry.non_removable;
        if current.install_location.is_none() {
            current.install_location = entry.install_location.clone();
        }
    }
    metadata
}

fn protection_metadata_from_entries(
    entries: &[StoreAppEntry],
    scope: &str,
    warnings: &mut Vec<String>,
) -> BTreeMap<String, ProtectionMetadata> {
    if entries.is_empty() {
        warnings.push(format!(
            "{scope} non-removable package evidence returned no package entries"
        ));
    } else {
        let missing = entries
            .iter()
            .filter(|entry| !entry.non_removable_known)
            .count();
        if missing > 0 {
            warnings.push(format!(
                "{scope} non-removable package evidence is missing the NonRemovable boolean for {missing} of {} entries",
                entries.len()
            ));
        }
    }
    protection_metadata_map(entries)
}

fn apply_protection_metadata(
    packages: &mut [StoreAppEntry],
    metadata: &BTreeMap<String, ProtectionMetadata>,
) {
    for package in packages {
        if let Some(evidence) = metadata.get(&package.package_full_name.to_ascii_lowercase()) {
            package.non_removable = evidence.non_removable;
            package.non_removable_known = true;
            if package.install_location.is_none() {
                package.install_location = evidence.install_location.clone();
                package.system_app = evidence
                    .install_location
                    .as_deref()
                    .map(crate::is_system_apps_install_path)
                    .unwrap_or(false);
            }
        }
    }
}

fn discover_powershell_protection_metadata(all_users: bool) -> Result<Vec<StoreAppEntry>, String> {
    let query = if all_users {
        r#"[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; Get-AppxPackage -AllUsers | Select-Object Name,PackageFullName,Version,Publisher,InstallLocation,IsFramework,IsResourcePackage,SignatureKind,NonRemovable,@{Name='Dependencies';Expression={@($_.Dependencies | ForEach-Object { $_.PackageFullName })}} | ConvertTo-Json -Compress -Depth 4"#
    } else {
        r#"[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; Get-AppxPackage | Select-Object Name,PackageFullName,Version,Publisher,InstallLocation,IsFramework,IsResourcePackage,SignatureKind,NonRemovable,@{Name='Dependencies';Expression={@($_.Dependencies | ForEach-Object { $_.PackageFullName })}} | ConvertTo-Json -Compress -Depth 4"#
    };
    let output = crate::background_powershell::output(query, &[]).map_err(|error| {
        format!("failed to start PowerShell package protection inventory: {error}")
    })?;
    if !output.status.success() {
        return Err(format!(
            "PowerShell package protection inventory failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    parse_store_apps_json(&output.stdout)
}

fn collect_protection_metadata(
    all_users: bool,
    warnings: &mut Vec<String>,
) -> BTreeMap<String, ProtectionMetadata> {
    match discover_powershell_protection_metadata(all_users) {
        Ok(entries) => {
            let scope = if all_users {
                "all-user"
            } else {
                "current-user"
            };
            return protection_metadata_from_entries(&entries, scope, warnings);
        }
        Err(error) => {
            if all_users {
                warnings.push(format!(
                    "all-user non-removable package evidence unavailable: {error}; retrying current-user evidence"
                ));
                match discover_powershell_protection_metadata(false) {
                    Ok(entries) => {
                        warnings.push(
                            "non-removable evidence is complete only for packages registered to the current user"
                                .into(),
                        );
                        return protection_metadata_from_entries(
                            &entries,
                            "current-user",
                            warnings,
                        );
                    }
                    Err(current_error) => {
                        warnings.push(format!(
                            "current-user non-removable package evidence unavailable: {current_error}"
                        ));
                    }
                }
            } else {
                warnings.push(format!(
                    "non-removable package evidence unavailable: {error}"
                ));
            }
        }
    }
    BTreeMap::new()
}

pub fn local_profile_user_sids() -> Vec<String> {
    let Ok(profile_list) = windows_registry::LOCAL_MACHINE
        .open(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList")
    else {
        return Vec::new();
    };
    let mut sids = profile_list
        .keys()
        .map(|keys| {
            keys.filter(|sid| is_valid_store_app_user_sid(sid))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    sids.sort_by_key(|sid| sid.to_ascii_uppercase());
    sids.dedup_by(|left, right| left.eq_ignore_ascii_case(right));
    sids
}

fn requested_user_sids(
    query: &StoreAppInventoryQuery,
    current_user_security_id: Option<&str>,
) -> Result<Vec<String>, String> {
    let mut requested = Vec::new();
    for sid in &query.user_sids {
        if !is_valid_store_app_user_sid(sid) {
            return Err(format!(
                "invalid user security id for package inventory: {sid}"
            ));
        }
        if !requested
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(sid))
        {
            requested.push(sid.clone());
        }
    }
    if query.all_users {
        for sid in local_profile_user_sids() {
            if !requested
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(&sid))
            {
                requested.push(sid);
            }
        }
    }
    if requested.is_empty() {
        if let Some(current) = current_user_security_id {
            requested.push(current.to_string());
        } else {
            return Err("current user SID unavailable for package inventory".into());
        }
    } else if query.all_users
        && let Some(current) = current_user_security_id
        && !requested
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(current))
    {
        requested.insert(0, current.to_string());
    }
    Ok(requested)
}

fn unsupported_inventory(
    support: StoreAppPlatformSupport,
    current_user_security_id: Option<String>,
    requested: Vec<String>,
    include_provisioned: bool,
    warnings: Vec<String>,
) -> Result<StoreAppInventory, String> {
    let accounts = requested
        .iter()
        .map(|sid| StoreAppAccountInventory {
            user_security_id: sid.clone(),
            current_user: current_user_security_id
                .as_deref()
                .is_some_and(|current| current.eq_ignore_ascii_case(sid)),
            query: StoreAppQueryOutcome::unsupported(support.detail.clone()),
            registrations: Vec::new(),
        })
        .collect::<Vec<_>>();
    let provisioned = StoreAppProvisionedInventory {
        query: if include_provisioned {
            StoreAppQueryOutcome::unsupported(support.detail.clone())
        } else {
            StoreAppQueryOutcome::not_requested("provisioned package inventory was not requested")
        },
        packages: Vec::new(),
    };
    assemble_store_app_inventory(
        "windows.management.deployment.packagemanager",
        support,
        current_user_security_id,
        accounts,
        provisioned,
        warnings,
    )
}

pub fn discover_store_app_inventory(
    query: &StoreAppInventoryQuery,
) -> Result<StoreAppInventory, String> {
    let support = store_app_platform_support();
    let current_sid = current_user_sid();
    let requested = requested_user_sids(query, current_sid.as_deref())?;
    let mut warnings = Vec::new();
    if query.all_users {
        warnings.push(
            "all-user package queries require administrative rights for accounts other than the caller; failed account queries are reported per account"
                .into(),
        );
    }
    if !support.package_manager_supported {
        return unsupported_inventory(
            support,
            current_sid,
            requested,
            query.include_provisioned,
            warnings,
        );
    }

    let manager = match PackageManager::new() {
        Ok(manager) => manager,
        Err(error) => {
            let outcome = package_manager_error_outcome(&error);
            let accounts = requested
                .iter()
                .map(|sid| StoreAppAccountInventory {
                    user_security_id: sid.clone(),
                    current_user: current_sid
                        .as_deref()
                        .is_some_and(|current| current.eq_ignore_ascii_case(sid)),
                    query: outcome.clone(),
                    registrations: Vec::new(),
                })
                .collect::<Vec<_>>();
            let provisioned = StoreAppProvisionedInventory {
                query: if query.include_provisioned {
                    outcome
                } else {
                    StoreAppQueryOutcome::not_requested(
                        "provisioned package inventory was not requested",
                    )
                },
                packages: Vec::new(),
            };
            return assemble_store_app_inventory(
                "windows.management.deployment.packagemanager",
                support,
                current_sid,
                accounts,
                provisioned,
                warnings,
            );
        }
    };

    let metadata = collect_protection_metadata(
        query.all_users
            || requested.iter().any(|sid| {
                current_sid
                    .as_deref()
                    .is_none_or(|current| !current.eq_ignore_ascii_case(sid))
            }),
        &mut warnings,
    );
    let mut accounts = Vec::new();
    for sid in requested {
        let current_user = current_sid
            .as_deref()
            .is_some_and(|current| current.eq_ignore_ascii_case(&sid));
        let (query_outcome, mut registrations) =
            match query_account_registrations(&manager, &sid, current_user) {
                Ok(registrations) => (StoreAppQueryOutcome::ok(), registrations),
                Err(outcome) => (outcome, Vec::new()),
            };
        apply_protection_metadata(&mut registrations, &metadata);
        accounts.push(StoreAppAccountInventory {
            user_security_id: sid,
            current_user,
            query: query_outcome,
            registrations,
        });
    }

    let provisioned = if query.include_provisioned {
        if !support.provisioned_packages_supported {
            StoreAppProvisionedInventory {
                query: StoreAppQueryOutcome::unsupported(support.detail.clone()),
                packages: Vec::new(),
            }
        } else {
            match query_provisioned_packages(&manager) {
                Ok(mut packages) => {
                    apply_protection_metadata(&mut packages, &metadata);
                    StoreAppProvisionedInventory {
                        query: StoreAppQueryOutcome::ok(),
                        packages,
                    }
                }
                Err(outcome) => StoreAppProvisionedInventory {
                    query: outcome,
                    packages: Vec::new(),
                },
            }
        }
    } else {
        StoreAppProvisionedInventory::default()
    };

    assemble_store_app_inventory(
        "windows.management.deployment.packagemanager",
        support,
        current_sid,
        accounts,
        provisioned,
        warnings,
    )
}

pub fn current_user_store_app_entries(
    inventory: &StoreAppInventory,
) -> Result<Vec<StoreAppEntry>, String> {
    if !inventory.support.package_manager_supported {
        return Err(inventory.support.detail.clone());
    }
    let account = inventory
        .accounts
        .iter()
        .find(|account| account.current_user)
        .or_else(|| {
            inventory
                .current_user_security_id
                .as_deref()
                .and_then(|current| {
                    inventory
                        .accounts
                        .iter()
                        .find(|account| account.user_security_id.eq_ignore_ascii_case(current))
                })
        })
        .ok_or_else(|| "inventory does not contain the current-user account".to_string())?;
    if account.query.state != StoreAppQueryState::Ok {
        return Err(format!(
            "current-user package registration query failed: {}",
            account.query.detail.as_deref().unwrap_or("unknown error")
        ));
    }
    Ok(account.registrations.clone())
}

pub fn discover_store_apps() -> Result<Vec<StoreAppEntry>, String> {
    let inventory = discover_store_app_inventory(&StoreAppInventoryQuery::current_user())?;
    current_user_store_app_entries(&inventory)
}

#[derive(serde::Deserialize)]
struct StoreAppInventoryFixtureDocument {
    #[serde(default = "fixture_schema_version")]
    schema_version: u32,
    #[serde(default)]
    support: StoreAppPlatformSupport,
    #[serde(default)]
    current_user_security_id: Option<String>,
    #[serde(default)]
    accounts: Vec<StoreAppAccountInventory>,
    #[serde(default)]
    provisioned: StoreAppProvisionedInventory,
}

fn fixture_schema_version() -> u32 {
    STORE_APP_INVENTORY_SCHEMA_VERSION
}

pub fn load_store_app_inventory_fixture(
    path: &std::path::Path,
) -> Result<StoreAppInventory, String> {
    let bytes = std::fs::read(path).map_err(|error| {
        format!(
            "failed to read store app inventory fixture {}: {error}",
            path.display()
        )
    })?;
    let document: StoreAppInventoryFixtureDocument = serde_json::from_slice(&bytes)
        .map_err(|error| format!("invalid store app inventory fixture JSON: {error}"))?;
    if document.schema_version != STORE_APP_INVENTORY_SCHEMA_VERSION {
        return Err(format!(
            "unsupported store app inventory fixture schema {}; expected {}",
            document.schema_version, STORE_APP_INVENTORY_SCHEMA_VERSION
        ));
    }
    assemble_store_app_inventory(
        "fixture-json",
        document.support,
        document.current_user_security_id,
        document.accounts,
        document.provisioned,
        Vec::new(),
    )
}

fn account_family_map(
    account: &StoreAppAccountInventory,
) -> BTreeMap<String, (String, BTreeSet<String>)> {
    let mut families = BTreeMap::<String, (String, BTreeSet<String>)>::new();
    for package in &account.registrations {
        let entry = families
            .entry(package.package_family_name.to_ascii_lowercase())
            .or_insert_with(|| (package.package_family_name.clone(), BTreeSet::new()));
        entry.1.insert(package.package_full_name.clone());
    }
    families
}

pub fn compare_store_app_account_registrations(
    inventory: &StoreAppInventory,
    left_user_security_id: &str,
    right_user_security_id: &str,
) -> Result<StoreAppAccountComparison, String> {
    if !inventory.support.package_manager_supported {
        return Err(inventory.support.detail.clone());
    }
    let left = inventory
        .accounts
        .iter()
        .find(|account| {
            account
                .user_security_id
                .eq_ignore_ascii_case(left_user_security_id)
        })
        .ok_or_else(|| format!("left account is absent from inventory: {left_user_security_id}"))?;
    let right = inventory
        .accounts
        .iter()
        .find(|account| {
            account
                .user_security_id
                .eq_ignore_ascii_case(right_user_security_id)
        })
        .ok_or_else(|| {
            format!("right account is absent from inventory: {right_user_security_id}")
        })?;
    for account in [left, right] {
        if account.query.state != StoreAppQueryState::Ok {
            return Err(format!(
                "account {} registration inventory is incomplete: {}",
                account.user_security_id,
                account.query.detail.as_deref().unwrap_or("unknown error")
            ));
        }
    }

    let left_families = account_family_map(left);
    let right_families = account_family_map(right);
    let family_names = left_families
        .keys()
        .chain(right_families.keys())
        .cloned()
        .collect::<BTreeSet<_>>();
    let mut rows = Vec::new();
    for family in family_names {
        let left_packages = left_families
            .get(&family)
            .map(|(_display, packages)| packages.clone())
            .unwrap_or_default()
            .into_iter()
            .collect::<Vec<_>>();
        let right_packages = right_families
            .get(&family)
            .map(|(_display, packages)| packages.clone())
            .unwrap_or_default()
            .into_iter()
            .collect::<Vec<_>>();
        let display_family = left_families
            .get(&family)
            .or_else(|| right_families.get(&family))
            .map(|(display, _packages)| display.clone())
            .unwrap_or(family);
        let shared = left_packages
            .iter()
            .filter(|package| right_packages.contains(package))
            .cloned()
            .collect::<Vec<_>>();
        let only_left = left_packages
            .iter()
            .filter(|package| !right_packages.contains(package))
            .cloned()
            .collect::<Vec<_>>();
        let only_right = right_packages
            .iter()
            .filter(|package| !left_packages.contains(package))
            .cloned()
            .collect::<Vec<_>>();
        let relationship = if left_packages.is_empty() {
            StoreAppAccountComparisonRelationship::RightOnly
        } else if right_packages.is_empty() {
            StoreAppAccountComparisonRelationship::LeftOnly
        } else if left_packages == right_packages {
            StoreAppAccountComparisonRelationship::SameRegistrations
        } else {
            StoreAppAccountComparisonRelationship::Different
        };
        rows.push(StoreAppAccountComparisonRow {
            package_family_name: display_family,
            left_package_full_names: left_packages,
            right_package_full_names: right_packages,
            shared_package_full_names: shared,
            only_left_package_full_names: only_left,
            only_right_package_full_names: only_right,
            relationship,
        });
    }
    let same_family_count = rows
        .iter()
        .filter(|row| row.relationship == StoreAppAccountComparisonRelationship::SameRegistrations)
        .count();
    let left_only_family_count = rows
        .iter()
        .filter(|row| row.relationship == StoreAppAccountComparisonRelationship::LeftOnly)
        .count();
    let right_only_family_count = rows
        .iter()
        .filter(|row| row.relationship == StoreAppAccountComparisonRelationship::RightOnly)
        .count();
    let different_family_count = rows
        .iter()
        .filter(|row| row.relationship == StoreAppAccountComparisonRelationship::Different)
        .count();
    Ok(StoreAppAccountComparison {
        left_user_security_id: left.user_security_id.clone(),
        right_user_security_id: right.user_security_id.clone(),
        rows,
        same_family_count,
        left_only_family_count,
        right_only_family_count,
        different_family_count,
    })
}
