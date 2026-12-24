pub mod inventory_view;
pub mod junk;
pub mod leftovers;
pub mod resources;
pub mod restore_point;
pub mod settings;
pub mod update;
pub mod windows_tools;
use serde::{Deserialize, Serialize};

pub type OperationId = String;
pub type StableInstallId = String;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AccountScope {
    CurrentUser,
    AllUsers,
    Machine,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum RegistryView {
    X64,
    X86,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum InstallKind {
    Msi,
    Exe,
    Store,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InstallEntry {
    pub stable_id: StableInstallId,
    pub display_name: String,
    pub version: Option<String>,
    pub publisher: Option<String>,
    pub install_location: Option<String>,
    pub uninstall_command: Option<String>,
    pub quiet_uninstall_command: Option<String>,
    pub registry_key: Option<String>,
    pub product_id: Option<String>,
    pub owner_sid: Option<String>,
    pub registry_view: Option<RegistryView>,
    pub account_scope: AccountScope,
    pub kind: InstallKind,
    pub size_bytes: Option<u64>,
    pub system_component: bool,
    pub hidden: bool,
}

pub fn install_entry_identity_hash(entry: &InstallEntry) -> String {
    let identity = serde_json::json!({
        "stable_id": entry.stable_id,
        "display_name": entry.display_name,
        "version": entry.version,
        "publisher": entry.publisher,
        "install_location": entry.install_location,
        "uninstall_command": entry.uninstall_command,
        "quiet_uninstall_command": entry.quiet_uninstall_command,
        "registry_key": entry.registry_key,
        "product_id": entry.product_id,
        "owner_sid": entry.owner_sid,
        "registry_view": entry.registry_view,
        "account_scope": entry.account_scope,
        "kind": entry.kind,
        "size_bytes": entry.size_bytes,
        "system_component": entry.system_component,
        "hidden": entry.hidden,
    });
    approval_fingerprint(
        serde_json::to_string(&identity)
            .unwrap_or_default()
            .as_bytes(),
    )
}

/// Require an exclusive live registration, or for a program that is already
/// uninstalled the rules in [`leftovers::uninstalled_owner_matches`], even for items selected in Advanced mode.
/// Display-name matches in profile folders and shared Run keys are insufficient.
pub fn reviewed_owner_matches(
    plan: &OperationPlan,
    target: &CleanupTarget,
    entries: &[InstallEntry],
) -> bool {
    let CleanupTarget::ReviewedLeftover {
        owner_sha256,
        source,
        uninstalled_root,
    } = target
    else {
        return false;
    };
    if uninstalled_root.is_some() {
        return leftovers::uninstalled_owner_matches(target, entries);
    }
    let mut owners = entries.iter().filter(|entry| {
        let (path, root) = match source {
            ReviewedSource::File { path, .. } => (path, entry.install_location.as_deref()),
            ReviewedSource::RegistryKey { path, view, .. }
                if *view == entry.registry_view.clone().unwrap_or(RegistryView::X64) =>
            {
                (path, entry.registry_key.as_deref())
            }
            _ => return false,
        };
        let Some(root) = root else { return false };
        let root = normalize_path(root);
        let path = normalize_path(path);
        !root.is_empty() && (path == root || path.starts_with(&(root + "\\")))
    });
    let Some(entry) = owners.next() else {
        return false;
    };
    if owners.next().is_some()
        || entry.system_component
        || entry.hidden
        || entry
            .owner_sid
            .as_ref()
            .is_some_and(|sid| sid != &plan.requested_by_sid)
        || (plan.account_scope != AccountScope::AllUsers
            && plan.account_scope != entry.account_scope)
        || install_entry_identity_hash(entry) != *owner_sha256
    {
        return false;
    }
    match source {
        ReviewedSource::File { path, .. } => {
            let root = normalize_path(entry.install_location.as_deref().unwrap_or_default());
            // User-writable uninstall records cannot establish ownership for
            // elevated file removal outside the registration itself.
            entry.account_scope == AccountScope::Machine
                && root.split('\\').count() >= 3
                && !path.split('\\').any(|part| matches!(part, "." | ".."))
                && evaluate_path(path, &[]) == PathDisposition::Candidate
        }
        ReviewedSource::RegistryKey { path, .. } => {
            evaluate_path(path, &[]) == PathDisposition::Candidate
        }
    }
}

pub fn install_entry_cleanup_target(entry: &InstallEntry) -> CleanupTarget {
    install_entry_target_allowing_unsigned(entry, None)
}

/// The install-entry target, with the user's consent to run the unsigned
/// uninstaller that has this SHA-256.
pub fn install_entry_target_allowing_unsigned(
    entry: &InstallEntry,
    unsigned_sha256: Option<String>,
) -> CleanupTarget {
    CleanupTarget::InstallEntry {
        stable_id: entry.stable_id.clone(),
        expected_identity_sha256: install_entry_identity_hash(entry),
        approved_unsigned_sha256: unsigned_sha256,
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Module {
    DesktopUninstall,
    HunterMode,
    ForcedRemoval,
    WindowsApps,
    BrowserExtensions,
    TracedPrograms,
    Autoruns,
    JunkFiles,
    BrowserHistory,
    OfficeHistory,
    WindowsHistory,
    PermanentErasure,
    WindowsTools,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ScanIntensity {
    Safe,
    Moderate,
    Advanced,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MonitoredInstallerCaptureSpec {
    pub program: String,
    pub program_sha256: String,
    pub arguments: Vec<String>,
    pub artifact_root: String,
    pub session_name: String,
    pub broad_capture: bool,
    pub scope_root: Option<String>,
    pub registry_scope: Option<String>,
    pub exclude_file_root: Vec<String>,
    pub exclude_registry_root: Vec<String>,
    pub exclude_process_name: Vec<String>,
    #[serde(default)]
    pub exclude_process_path: Vec<String>,
    #[serde(default)]
    pub include_process_path: Vec<String>,
    pub scope_process_pid: Option<u32>,
    pub scope_to_installer: bool,
    pub include_descendants: bool,
    /// Wall-clock seconds to keep capture active after installer exit so the
    /// operator can launch the installed application once. Zero disables the
    /// continuation window; values above one hour are invalid.
    #[serde(default)]
    pub post_install_capture_seconds: u64,
}

impl MonitoredInstallerCaptureSpec {
    pub fn has_valid_shape(&self) -> bool {
        fn valid_text(value: &str, max_len: usize) -> bool {
            !value.is_empty()
                && value.len() <= max_len
                && !value.chars().any(|character| {
                    character.is_control() || matches!(character, '"' | '*' | '?' | '<' | '>' | '|')
                })
        }
        fn valid_argument(value: &str) -> bool {
            value.len() <= 4096 && !value.chars().any(|character| character.is_control())
        }
        fn valid_absolute_path(value: &str, max_len: usize) -> bool {
            if !valid_text(value, max_len) || value.len() < 3 {
                return false;
            }
            let bytes = value.as_bytes();
            let drive_absolute = bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && matches!(bytes[2], b'\\' | b'/');
            let unc_absolute = value.starts_with(r"\\");
            drive_absolute || unc_absolute
        }
        valid_absolute_path(&self.program, 1024)
            && self.program_sha256.len() == 64
            && self
                .program_sha256
                .chars()
                .all(|character| character.is_ascii_hexdigit())
            && self.arguments.len() <= 64
            && self
                .arguments
                .iter()
                .all(|argument| valid_argument(argument))
            && valid_absolute_path(&self.artifact_root, 1024)
            && valid_text(&self.session_name, 128)
            && self.session_name.chars().all(|character| {
                character.is_ascii_alphanumeric() || matches!(character, '-' | '_')
            })
            && self
                .scope_root
                .as_deref()
                .is_none_or(|value| valid_absolute_path(value, 1024))
            && self
                .registry_scope
                .as_deref()
                .is_none_or(|value| valid_text(value, 1024))
            && self.exclude_file_root.len() <= 64
            && self
                .exclude_file_root
                .iter()
                .all(|value| valid_absolute_path(value, 1024))
            && self.exclude_registry_root.len() <= 64
            && self
                .exclude_registry_root
                .iter()
                .all(|value| valid_text(value, 1024))
            && self.exclude_process_name.len() <= 64
            && self
                .exclude_process_name
                .iter()
                .all(|value| valid_text(value, 256))
            && self.exclude_process_path.len() <= 64
            && self
                .exclude_process_path
                .iter()
                .all(|value| valid_absolute_path(value, 1024))
            && self.include_process_path.len() <= 64
            && self
                .include_process_path
                .iter()
                .all(|value| valid_absolute_path(value, 1024))
            && self.post_install_capture_seconds <= 3600
    }
}

pub fn sha256_file_hex(path: &std::path::Path) -> Option<String> {
    use sha2::Digest as _;

    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = sha2::Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = std::io::Read::read(&mut file, &mut buffer).ok()?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Some(hex_lower(&hasher.finalize()))
}

/// Lowercase hexadecimal encoding without a per-byte allocation.
pub fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(DIGITS[(byte >> 4) as usize] as char);
        encoded.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    encoded
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ReviewedSource {
    File {
        path: String,
        file_id: String,
        sha256: String,
    },
    RegistryKey {
        path: String,
        view: RegistryView,
        sha256: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum CleanupTarget {
    ReviewedLeftover {
        owner_sha256: String,
        source: ReviewedSource,
        /// Set when the program is no longer registered: the folder or key the
        /// item was found under. See [`leftovers`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        uninstalled_root: Option<String>,
    },
    RegistryKey {
        path: String,
        view: RegistryView,
    },
    RegistryValue {
        key_path: String,
        value_name: String,
        view: RegistryView,
    },
    File {
        path: String,
    },
    Directory {
        path: String,
    },
    /// A reviewed junk file that is deleted for good, without a backup. The
    /// size and time are what the reviewer saw. A file that changed since is
    /// left in place.
    JunkFile {
        path: String,
        size_bytes: u64,
        #[serde(default)]
        modified_unix_seconds: Option<u64>,
    },
    StartupEntry {
        startup_id: String,
        name: String,
        command: String,
        source: String,
        registry_view: RegistryView,
        enabled: bool,
    },
    StartupEntryAddition {
        name: String,
        command: String,
        source: String,
        registry_view: RegistryView,
    },
    StartupEntryRemoval {
        startup_id: String,
        name: String,
        command: String,
        source: String,
        registry_view: RegistryView,
        expected_enabled: bool,
    },
    StartupFolderEntryRemoval {
        startup_id: String,
        name: String,
        command: String,
        source: String,
        expected_enabled: bool,
    },
    ServiceStartType {
        service_name: String,
        desired_start_type: u32,
    },
    StartupFolderEntryAddition {
        name: String,
        link_path: String,
        target_path: String,
        arguments: String,
    },
    ScheduledTaskAddition {
        task_path: String,
        task_name: String,
        action_program: String,
        action_arguments: String,
    },
    ServiceAddition {
        service_name: String,
        display_name: String,
        binary_path: String,
        desired_start_type: u32,
    },
    ScheduledTaskRemoval {
        task_path: String,
        task_name: String,
    },
    ServiceRemoval {
        service_name: String,
    },
    FirefoxExtensionRemoval {
        browser: String,
        profile_id: String,
        profile_root: String,
        extension_id: String,
        expected_extensions_json_sha256: String,
    },
    FirefoxExtensionBatchRemoval {
        browser: String,
        profile_id: String,
        profile_root: String,
        extension_ids: Vec<String>,
        expected_extensions_json_sha256: String,
    },
    ScheduledTaskState {
        task_path: String,
        task_name: String,
        desired_enabled: bool,
    },
    InstallListingRemoval {
        stable_id: StableInstallId,
        expected_identity_sha256: String,
        registry_key: String,
        view: RegistryView,
    },
    InstallListingRename {
        stable_id: StableInstallId,
        expected_identity_sha256: String,
        registry_key: String,
        view: RegistryView,
        new_display_name: String,
    },
    BrowserProfileCategoryCleanup {
        browser: String,
        profile_id: String,
        profile_root: String,
        category: String,
        expected_paths: Vec<String>,
    },
    SecureErasure {
        path: String,
        passes: u8,
        allow_user_data: bool,
        expected_fingerprint: String,
    },
    FreeSpaceWipe {
        drive: String,
        passes: u32,
        max_fill_bytes: Option<u64>,
        min_free_bytes: u64,
        allow_removable: bool,
    },
    ProcessTermination {
        process_id: u32,
        executable_path: String,
        creation_filetime: u64,
    },
    WindowsToolLaunch {
        spec: windows_tools::WindowsToolLaunchSpec,
    },
    MonitoredInstallerCapture {
        spec: MonitoredInstallerCaptureSpec,
    },
    InstallEntry {
        stable_id: StableInstallId,
        expected_identity_sha256: String,
        /// SHA-256 of an unsigned vendor uninstaller that the user was warned
        /// about and chose to run. It allows only a file with no signature
        /// and exactly this content; bad signatures stay refused.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approved_unsigned_sha256: Option<String>,
    },
    StoreAppPackage {
        package_full_name: String,
        expected_identity_sha256: String,
    },
    /// Review-only batch entry. Never grants removal or dependency cascade consent.
    StoreAppPackageSkipped {
        package_full_name: String,
        expected_identity_sha256: String,
        reason: String,
    },
    StoreAppPackageReset {
        package_full_name: String,
        expected_identity_sha256: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OperationPlan {
    pub id: OperationId,
    pub module: Module,
    pub account_scope: AccountScope,
    pub scan_intensity: Option<ScanIntensity>,
    pub targets: Vec<CleanupTarget>,
    pub requested_by_sid: String,
    pub created_epoch_seconds: u64,
}

impl OperationPlan {
    pub fn fingerprint(&self) -> String {
        let encoded = serde_json::to_string(self).unwrap_or_default();
        approval_fingerprint(encoded.as_bytes())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Approval {
    pub operation_id: OperationId,
    pub plan_fingerprint: String,
    pub account_scope: AccountScope,
    pub granted_by_sid: String,
    pub expires_epoch_seconds: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ApprovalError {
    Expired,
    WrongOperation,
    WrongScope,
    WrongUser,
    ChangedPlan,
}

/// Bounded approval lifetime for typed multi-target execution.
///
/// The worker deliberately revalidates expiry before every privileged item
/// against its own clock. A fixed five-minute approval therefore makes large
/// approved target sets impossible to complete even though every item remains
/// inside the exact approved plan. Scale the window with the approved target
/// count, but keep a hard upper bound instead of letting huge scans create an
/// effectively permanent credential.
pub fn approval_expiration_epoch_seconds(now_epoch_seconds: u64, target_count: usize) -> u64 {
    const BASE_SECONDS: u64 = 300;
    const PER_TARGET_SECONDS: u64 = 5;
    const MAX_WINDOW_SECONDS: u64 = 6 * 60 * 60;
    let target_count = u64::try_from(target_count).unwrap_or(u64::MAX);
    let window = BASE_SECONDS.saturating_add(target_count.saturating_mul(PER_TARGET_SECONDS));
    now_epoch_seconds.saturating_add(window.min(MAX_WINDOW_SECONDS))
}

impl Approval {
    pub fn validate(
        &self,
        plan: &OperationPlan,
        executing_user_sid: &str,
        now_epoch_seconds: u64,
    ) -> Result<(), ApprovalError> {
        if now_epoch_seconds >= self.expires_epoch_seconds {
            return Err(ApprovalError::Expired);
        }
        if self.operation_id != plan.id {
            return Err(ApprovalError::WrongOperation);
        }
        if self.account_scope != plan.account_scope {
            return Err(ApprovalError::WrongScope);
        }
        if self.granted_by_sid != executing_user_sid || self.granted_by_sid != plan.requested_by_sid
        {
            return Err(ApprovalError::WrongUser);
        }
        if self.plan_fingerprint != plan.fingerprint() {
            return Err(ApprovalError::ChangedPlan);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PrivilegedSessionHello {
    pub protocol_version: u32,
    pub operation_id: OperationId,
    pub plan_fingerprint: String,
    pub requesting_user_sid: String,
    pub session_secret: String,
}

pub const PRIVILEGED_IPC_PROTOCOL_VERSION: u32 = 3;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum PrivilegedOperation {
    ApplyReviewedLeftover {
        operation_id: OperationId,
        index: usize,
    },
    CreateRestorePoint {
        operation_id: OperationId,
    },
    BackupRegistryKey {
        operation_id: OperationId,
        key_path: String,
        view: RegistryView,
    },
    RestoreRegistryKey {
        operation_id: OperationId,
        backup_id: String,
    },
    BackupRegistryHives {
        operation_id: OperationId,
        hives: Vec<String>,
    },
    RehearseRegistryHiveRecovery {
        operation_id: OperationId,
        backup_id: String,
        rehearsal_root: String,
    },
    QuarantineFile {
        operation_id: OperationId,
        path: String,
    },
    DeleteJunkFile {
        operation_id: OperationId,
        path: String,
        size_bytes: u64,
        #[serde(default)]
        modified_unix_seconds: Option<u64>,
    },
    RestoreQuarantinedFile {
        operation_id: OperationId,
        backup_id: String,
    },
    DeleteRegistryKey {
        operation_id: OperationId,
        key_path: String,
        view: RegistryView,
    },
    DeleteRegistryValue {
        operation_id: OperationId,
        key_path: String,
        value_name: String,
        view: RegistryView,
    },
    DeleteApprovedTargets {
        operation_id: OperationId,
    },
    SetStartupEntryEnabled {
        operation_id: OperationId,
        startup_id: String,
        name: String,
        command: String,
        source: String,
        registry_view: RegistryView,
        enabled: bool,
    },
    AddStartupEntry {
        operation_id: OperationId,
        name: String,
        command: String,
        source: String,
        registry_view: RegistryView,
    },
    RemoveStartupEntry {
        operation_id: OperationId,
        startup_id: String,
        name: String,
        command: String,
        source: String,
        registry_view: RegistryView,
        expected_enabled: bool,
    },
    RemoveStartupFolderEntry {
        operation_id: OperationId,
        startup_id: String,
        name: String,
        command: String,
        source: String,
        expected_enabled: bool,
    },
    SetServiceStartType {
        operation_id: OperationId,
        service_name: String,
        desired_start_type: u32,
    },
    CreateStartupFolderShortcut {
        operation_id: OperationId,
        name: String,
        link_path: String,
        target_path: String,
        arguments: String,
    },
    CreateScheduledTask {
        operation_id: OperationId,
        task_path: String,
        task_name: String,
        action_program: String,
        action_arguments: String,
    },
    CreateService {
        operation_id: OperationId,
        service_name: String,
        display_name: String,
        binary_path: String,
        desired_start_type: u32,
    },
    RemoveScheduledTask {
        operation_id: OperationId,
        task_path: String,
        task_name: String,
    },
    RemoveService {
        operation_id: OperationId,
        service_name: String,
    },
    RemoveFirefoxExtension {
        operation_id: OperationId,
        profile_root: String,
        extension_id: String,
        expected_extensions_json_sha256: String,
    },
    RemoveFirefoxExtensionBatch {
        operation_id: OperationId,
        profile_root: String,
        extension_ids: Vec<String>,
        expected_extensions_json_sha256: String,
    },
    SetScheduledTaskEnabled {
        operation_id: OperationId,
        task_path: String,
        task_name: String,
        desired_enabled: bool,
    },
    RemoveInstallListing {
        operation_id: OperationId,
        stable_id: StableInstallId,
        expected_identity_sha256: String,
        registry_key: String,
        view: RegistryView,
    },
    RenameInstallListing {
        operation_id: OperationId,
        stable_id: StableInstallId,
        expected_identity_sha256: String,
        registry_key: String,
        view: RegistryView,
        new_display_name: String,
    },
    CleanBrowserProfileCategory {
        operation_id: OperationId,
        browser: String,
        profile_id: String,
        profile_root: String,
        category: String,
        expected_paths: Vec<String>,
    },
    SecurelyDeletePath {
        operation_id: OperationId,
        path: String,
        passes: u8,
        allow_user_data: bool,
        expected_fingerprint: String,
    },
    WipeFreeSpace {
        operation_id: OperationId,
        drive: String,
        passes: u32,
        max_fill_bytes: Option<u64>,
        min_free_bytes: u64,
        allow_removable: bool,
    },
    TerminateProcess {
        operation_id: OperationId,
        process_id: u32,
        expected_executable_path: String,
        expected_creation_filetime: u64,
    },
    LaunchWindowsTool {
        operation_id: OperationId,
        spec: windows_tools::WindowsToolLaunchSpec,
    },
    RunMonitoredInstallerCapture {
        operation_id: OperationId,
        spec: MonitoredInstallerCaptureSpec,
    },
    RunVendorUninstaller {
        operation_id: OperationId,
        stable_id: String,
        prefer_quiet: bool,
    },
    RunForcedMsiUninstaller {
        operation_id: OperationId,
        stable_id: String,
    },
    RemoveStoreAppPackage {
        operation_id: OperationId,
        package_full_name: String,
        expected_identity_sha256: String,
        all_users: bool,
    },
    ResetStoreAppPackage {
        operation_id: OperationId,
        package_full_name: String,
        expected_identity_sha256: String,
    },
}

impl PrivilegedOperation {
    pub fn operation_id(&self) -> &str {
        match self {
            Self::ApplyReviewedLeftover { operation_id, .. }
            | Self::CreateRestorePoint { operation_id }
            | Self::BackupRegistryKey { operation_id, .. }
            | Self::RestoreRegistryKey { operation_id, .. }
            | Self::BackupRegistryHives { operation_id, .. }
            | Self::RehearseRegistryHiveRecovery { operation_id, .. }
            | Self::QuarantineFile { operation_id, .. }
            | Self::DeleteJunkFile { operation_id, .. }
            | Self::RestoreQuarantinedFile { operation_id, .. }
            | Self::DeleteRegistryKey { operation_id, .. }
            | Self::DeleteRegistryValue { operation_id, .. }
            | Self::DeleteApprovedTargets { operation_id }
            | Self::SetStartupEntryEnabled { operation_id, .. }
            | Self::AddStartupEntry { operation_id, .. }
            | Self::RemoveStartupEntry { operation_id, .. }
            | Self::RemoveStartupFolderEntry { operation_id, .. }
            | Self::SetServiceStartType { operation_id, .. }
            | Self::CreateStartupFolderShortcut { operation_id, .. }
            | Self::CreateScheduledTask { operation_id, .. }
            | Self::CreateService { operation_id, .. }
            | Self::RemoveScheduledTask { operation_id, .. }
            | Self::RemoveService { operation_id, .. }
            | Self::RemoveFirefoxExtension { operation_id, .. }
            | Self::RemoveFirefoxExtensionBatch { operation_id, .. }
            | Self::SetScheduledTaskEnabled { operation_id, .. }
            | Self::RemoveInstallListing { operation_id, .. }
            | Self::RenameInstallListing { operation_id, .. }
            | Self::CleanBrowserProfileCategory { operation_id, .. }
            | Self::LaunchWindowsTool { operation_id, .. }
            | Self::SecurelyDeletePath { operation_id, .. }
            | Self::WipeFreeSpace { operation_id, .. }
            | Self::TerminateProcess { operation_id, .. }
            | Self::RunMonitoredInstallerCapture { operation_id, .. }
            | Self::RunVendorUninstaller { operation_id, .. }
            | Self::RunForcedMsiUninstaller { operation_id, .. }
            | Self::RemoveStoreAppPackage { operation_id, .. }
            | Self::ResetStoreAppPackage { operation_id, .. } => operation_id,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PrivilegedRequest {
    pub plan: OperationPlan,
    pub approval: Approval,
    pub operation: PrivilegedOperation,
    pub executing_user_sid: String,
    pub now_epoch_seconds: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PrivilegedRequestError {
    Approval(ApprovalError),
    OperationMismatch,
    ScopeMismatch,
    TargetOutsidePlan,
}

pub fn validate_privileged_request(
    request: &PrivilegedRequest,
) -> Result<(), PrivilegedRequestError> {
    request
        .approval
        .validate(
            &request.plan,
            &request.executing_user_sid,
            request.now_epoch_seconds,
        )
        .map_err(PrivilegedRequestError::Approval)?;
    if request.operation.operation_id() != request.plan.id {
        return Err(PrivilegedRequestError::OperationMismatch);
    }
    match &request.operation {
        PrivilegedOperation::ApplyReviewedLeftover { index, .. } => {
            if request.plan.module != Module::DesktopUninstall
                || !matches!(
                    request.plan.targets.get(*index),
                    Some(CleanupTarget::ReviewedLeftover { .. })
                )
            {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
        }
        PrivilegedOperation::BackupRegistryKey { key_path, view, .. } => {
            let approved = request.plan.targets.iter().any(|target| {
                matches!(
                    target,
                    CleanupTarget::RegistryKey { path, view: approved_view }
                        if path.eq_ignore_ascii_case(key_path) && approved_view == view
                )
            });
            if !approved {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
        }
        PrivilegedOperation::QuarantineFile { path, .. }
            if request.plan.module == Module::JunkFiles =>
        {
            // A junk scan authorizes individual leaves, never a tree that
            // subsequently appeared at (or under) one of those paths.
            if !request.plan.targets.iter().any(|target| {
                matches!(target, CleanupTarget::File { path: approved } if path == approved)
            }) {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
        }
        PrivilegedOperation::DeleteJunkFile {
            path,
            size_bytes,
            modified_unix_seconds,
            ..
        } => {
            // There is no undo, so nothing short of the exact reviewed file
            // is accepted, and never a personal document.
            let name = path.rsplit(['/', '\\']).next().unwrap_or_default();
            let approved = request.plan.module == Module::JunkFiles
                && !name.is_empty()
                && !is_protected_user_document_name(name)
                && request.plan.targets.iter().any(|target| {
                    matches!(
                        target,
                        CleanupTarget::JunkFile {
                            path: approved,
                            size_bytes: approved_size,
                            modified_unix_seconds: approved_time,
                        } if approved == path
                            && approved_size == size_bytes
                            && approved_time == modified_unix_seconds
                    )
                });
            if !approved {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
        }
        PrivilegedOperation::QuarantineFile { path, .. } => {
            let normalized = normalize_path(path);
            let approved = request.plan.targets.iter().any(|target| match target {
                CleanupTarget::File { path: approved }
                | CleanupTarget::Directory { path: approved } => {
                    let approved = normalize_path(approved);
                    path_is_within_normalized(&normalized, &approved)
                }
                _ => false,
            });
            if !approved {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
        }
        PrivilegedOperation::DeleteRegistryKey { key_path, view, .. } => {
            let approved = request.plan.targets.iter().any(|target| {
                matches!(
                    target,
                    CleanupTarget::RegistryKey { path, view: approved_view }
                        if path.eq_ignore_ascii_case(key_path) && approved_view == view
                )
            });
            if !approved {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
        }
        PrivilegedOperation::DeleteRegistryValue {
            key_path,
            value_name,
            view,
            ..
        } => {
            let approved = request.plan.targets.iter().any(|target| {
                matches!(
                    target,
                    CleanupTarget::RegistryValue {
                        key_path: approved_key,
                        value_name: approved_value,
                        view: approved_view
                    }
                        if approved_key.eq_ignore_ascii_case(key_path)
                            && approved_value == value_name
                            && approved_view == view
                )
            });
            if !approved {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
        }
        PrivilegedOperation::RenameInstallListing {
            stable_id,
            expected_identity_sha256,
            registry_key,
            view,
            new_display_name,
            ..
        } => {
            if new_display_name.is_empty()
                || new_display_name.len() > 1024
                || new_display_name
                    .chars()
                    .any(|character| character.is_control())
            {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
            let approved = request.plan.targets.iter().any(|target| {
                matches!(
                    target,
                    CleanupTarget::InstallListingRename {
                        stable_id: approved_id,
                        expected_identity_sha256: approved_hash,
                        registry_key: approved_key,
                        view: approved_view,
                        new_display_name: approved_name
                    } if approved_id == stable_id
                        && approved_hash == expected_identity_sha256
                        && approved_key.eq_ignore_ascii_case(registry_key)
                        && approved_view == view
                        && approved_name == new_display_name
                )
            });
            if !approved {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
        }
        PrivilegedOperation::RemoveInstallListing {
            stable_id,
            expected_identity_sha256,
            registry_key,
            view,
            ..
        } => {
            let approved = request.plan.targets.iter().any(|target| {
                matches!(
                    target,
                    CleanupTarget::InstallListingRemoval {
                        stable_id: approved_id,
                        expected_identity_sha256: approved_hash,
                        registry_key: approved_key,
                        view: approved_view
                    } if approved_id == stable_id
                        && approved_hash == expected_identity_sha256
                        && approved_key.eq_ignore_ascii_case(registry_key)
                        && approved_view == view
                )
            });
            if !approved {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
        }
        PrivilegedOperation::SetScheduledTaskEnabled {
            task_path,
            task_name,
            desired_enabled,
            ..
        } => {
            if task_path.is_empty()
                || task_name.is_empty()
                || task_path.len() > 512
                || task_name.len() > 512
                || task_path.chars().any(|character| character.is_control())
                || task_name.chars().any(|character| character.is_control())
                || task_name.contains(['/', '\\'])
            {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
            let approved = request.plan.targets.iter().any(|target| {
                matches!(
                    target,
                    CleanupTarget::ScheduledTaskState {
                        task_path: approved_path,
                        task_name: approved_name,
                        desired_enabled: approved_enabled
                    } if approved_path.eq_ignore_ascii_case(task_path)
                        && approved_name == task_name
                        && approved_enabled == desired_enabled
                )
            });
            if !approved {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
        }
        PrivilegedOperation::SetServiceStartType {
            service_name,
            desired_start_type,
            ..
        } => {
            if service_name.is_empty()
                || service_name.len() > 256
                || service_name
                    .chars()
                    .any(|character| character.is_control() || matches!(character, '/' | '\\'))
                || !matches!(desired_start_type, 2..=4)
            {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
            let approved = request.plan.targets.iter().any(|target| {
                matches!(
                    target,
                    CleanupTarget::ServiceStartType {
                        service_name: approved_name,
                        desired_start_type: approved_type
                    } if approved_name.eq_ignore_ascii_case(service_name)
                        && approved_type == desired_start_type
                )
            });
            if !approved {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
        }
        PrivilegedOperation::CreateStartupFolderShortcut {
            name,
            link_path,
            target_path,
            arguments,
            ..
        } => {
            let valid = !name.is_empty()
                && name.len() <= 128
                && !name
                    .chars()
                    .any(|character| character.is_control() || matches!(character, '/' | '\\'))
                && !link_path.is_empty()
                && link_path.len() <= 1024
                && !link_path.chars().any(|character| character.is_control())
                && link_path.to_ascii_lowercase().ends_with(".lnk")
                && !target_path.is_empty()
                && target_path.len() <= 1024
                && !target_path.chars().any(|character| character.is_control())
                && arguments.len() <= 1024
                && !arguments.chars().any(|character| character.is_control());
            if !valid {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
            let approved = request.plan.targets.iter().any(|target| {
                matches!(
                    target,
                    CleanupTarget::StartupFolderEntryAddition {
                        name: approved_name,
                        link_path: approved_link,
                        target_path: approved_target,
                        arguments: approved_arguments
                    } if approved_name == name
                        && approved_link.eq_ignore_ascii_case(link_path)
                        && approved_target.eq_ignore_ascii_case(target_path)
                        && approved_arguments == arguments
                )
            });
            if !approved {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
        }
        PrivilegedOperation::CreateScheduledTask {
            task_path,
            task_name,
            action_program,
            action_arguments,
            ..
        } => {
            let valid = !task_path.is_empty()
                && task_path.len() <= 512
                && !task_path.chars().any(|character| character.is_control())
                && !task_name.is_empty()
                && task_name.len() <= 512
                && !task_name
                    .chars()
                    .any(|character| character.is_control() || matches!(character, '/' | '\\'))
                && !action_program.is_empty()
                && action_program.len() <= 1024
                && !action_program
                    .chars()
                    .any(|character| character.is_control())
                && action_arguments.len() <= 1024
                && !action_arguments
                    .chars()
                    .any(|character| character.is_control());
            if !valid {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
            let approved = request.plan.targets.iter().any(|target| {
                matches!(
                    target,
                    CleanupTarget::ScheduledTaskAddition {
                        task_path: approved_path,
                        task_name: approved_name,
                        action_program: approved_program,
                        action_arguments: approved_arguments
                    } if approved_path == task_path
                        && approved_name == task_name
                        && approved_program.eq_ignore_ascii_case(action_program)
                        && approved_arguments == action_arguments
                )
            });
            if !approved {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
        }
        PrivilegedOperation::CreateService {
            service_name,
            display_name,
            binary_path,
            desired_start_type,
            ..
        } => {
            let valid = !service_name.is_empty()
                && service_name.len() <= 256
                && !service_name
                    .chars()
                    .any(|character| character.is_control() || matches!(character, '/' | '\\'))
                && !display_name.is_empty()
                && display_name.len() <= 256
                && !display_name.chars().any(|character| character.is_control())
                && !binary_path.is_empty()
                && binary_path.len() <= 1024
                && !binary_path.chars().any(|character| character.is_control())
                && matches!(desired_start_type, 2..=4);
            if !valid {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
            let approved = request.plan.targets.iter().any(|target| {
                matches!(
                    target,
                    CleanupTarget::ServiceAddition {
                        service_name: approved_name,
                        display_name: approved_display,
                        binary_path: approved_binary,
                        desired_start_type: approved_type
                    } if approved_name.eq_ignore_ascii_case(service_name)
                        && approved_display == display_name
                        && approved_binary.eq_ignore_ascii_case(binary_path)
                        && approved_type == desired_start_type
                )
            });
            if !approved {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
        }
        PrivilegedOperation::RemoveScheduledTask {
            task_path,
            task_name,
            ..
        } => {
            let approved = request.plan.targets.iter().any(|target| {
                matches!(
                    target,
                    CleanupTarget::ScheduledTaskRemoval {
                        task_path: approved_path,
                        task_name: approved_name
                    } if approved_path == task_path && approved_name == task_name
                )
            });
            if !approved {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
        }
        PrivilegedOperation::RemoveService { service_name, .. } => {
            if service_name.is_empty()
                || service_name.len() > 256
                || service_name
                    .chars()
                    .any(|character| character.is_control() || matches!(character, '/' | '\\'))
            {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
            let approved = request.plan.targets.iter().any(|target| {
                matches!(
                    target,
                    CleanupTarget::ServiceRemoval {
                        service_name: approved_name
                    } if approved_name.eq_ignore_ascii_case(service_name)
                )
            });
            if !approved {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
        }
        PrivilegedOperation::RemoveFirefoxExtension {
            profile_root,
            extension_id,
            expected_extensions_json_sha256,
            ..
        } => {
            let valid = !profile_root.is_empty()
                && profile_root.len() <= 1024
                && !profile_root.chars().any(|c| c.is_control())
                && !extension_id.is_empty()
                && extension_id.len() <= 256
                && !matches!(extension_id.as_str(), "." | "..")
                && !extension_id
                    .chars()
                    .any(|c| c.is_control() || matches!(c, '/' | '\\'))
                && expected_extensions_json_sha256.len() == 64
                && expected_extensions_json_sha256
                    .chars()
                    .all(|c| c.is_ascii_hexdigit());
            if !valid {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
            let approved = request.plan.targets.iter().any(|target| {
                matches!(
                    target,
                    CleanupTarget::FirefoxExtensionRemoval {
                        profile_id: _,
                        browser: _,
                        profile_root: approved_root,
                        extension_id: approved_id,
                        expected_extensions_json_sha256: approved_hash
                    } if approved_root.eq_ignore_ascii_case(profile_root)
                        && approved_id == extension_id
                        && approved_hash == expected_extensions_json_sha256
                )
            });
            if !approved {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
        }
        PrivilegedOperation::RemoveFirefoxExtensionBatch {
            profile_root,
            extension_ids,
            expected_extensions_json_sha256,
            ..
        } => {
            let valid_id = |extension_id: &String| {
                !extension_id.is_empty()
                    && extension_id.len() <= 256
                    && !matches!(extension_id.as_str(), "." | "..")
                    && !extension_id
                        .chars()
                        .any(|c| c.is_control() || matches!(c, '/' | '\\'))
            };
            let unique_ids = extension_ids
                .iter()
                .collect::<std::collections::BTreeSet<_>>();
            let valid = !profile_root.is_empty()
                && profile_root.len() <= 1024
                && !profile_root.chars().any(|c| c.is_control())
                && !extension_ids.is_empty()
                && extension_ids.len() <= 256
                && unique_ids.len() == extension_ids.len()
                && extension_ids.iter().all(valid_id)
                && expected_extensions_json_sha256.len() == 64
                && expected_extensions_json_sha256
                    .chars()
                    .all(|c| c.is_ascii_hexdigit());
            if !valid {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
            let approved = request.plan.targets.iter().any(|target| {
                matches!(
                    target,
                    CleanupTarget::FirefoxExtensionBatchRemoval {
                        profile_id: _,
                        browser: _,
                        profile_root: approved_root,
                        extension_ids: approved_ids,
                        expected_extensions_json_sha256: approved_hash
                    } if approved_root.eq_ignore_ascii_case(profile_root)
                        && approved_ids == extension_ids
                        && approved_hash == expected_extensions_json_sha256
                )
            });
            if !approved {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
        }
        PrivilegedOperation::SetStartupEntryEnabled {
            startup_id,
            name,
            command,
            source,
            registry_view,
            enabled,
            ..
        } => {
            let approved = request.plan.targets.iter().any(|target| {
                matches!(
                    target,
                    CleanupTarget::StartupEntry {
                        startup_id: approved_id,
                        name: approved_name,
                        command: approved_command,
                        source: approved_source,
                        registry_view: approved_view,
                        enabled: approved_enabled
                    }
                        if approved_id == startup_id
                            && approved_name == name
                            && approved_command == command
                            && approved_source == source
                            && approved_view == registry_view
                            && approved_enabled == enabled
                )
            });
            if !approved {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
        }
        PrivilegedOperation::AddStartupEntry {
            name,
            command,
            source,
            registry_view,
            ..
        } => {
            let approved = request.plan.targets.iter().any(|target| {
                matches!(
                    target,
                    CleanupTarget::StartupEntryAddition {
                        name: approved_name,
                        command: approved_command,
                        source: approved_source,
                        registry_view: approved_view
                    }
                        if approved_name == name
                            && approved_command == command
                            && approved_source == source
                            && approved_view == registry_view
                )
            });
            if !approved {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
        }
        PrivilegedOperation::RemoveStartupEntry {
            startup_id,
            name,
            command,
            source,
            registry_view,
            expected_enabled,
            ..
        } => {
            let approved = request.plan.targets.iter().any(|target| {
                matches!(
                    target,
                    CleanupTarget::StartupEntryRemoval {
                        startup_id: approved_id,
                        name: approved_name,
                        command: approved_command,
                        source: approved_source,
                        registry_view: approved_view,
                        expected_enabled: approved_enabled
                    }
                        if approved_id == startup_id
                            && approved_name == name
                            && approved_command == command
                            && approved_source == source
                            && approved_view == registry_view
                            && approved_enabled == expected_enabled
                )
            });
            if !approved {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
        }
        PrivilegedOperation::RemoveStartupFolderEntry {
            startup_id,
            name,
            command,
            source,
            expected_enabled,
            ..
        } => {
            let approved = request.plan.targets.iter().any(|target| {
                matches!(
                    target,
                    CleanupTarget::StartupFolderEntryRemoval {
                        startup_id: approved_id,
                        name: approved_name,
                        command: approved_command,
                        source: approved_source,
                        expected_enabled: approved_enabled
                    }
                        if approved_id == startup_id
                            && approved_name == name
                            && approved_command == command
                            && approved_source == source
                            && approved_enabled == expected_enabled
                )
            });
            if !approved {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
        }
        PrivilegedOperation::SecurelyDeletePath {
            path,
            passes,
            allow_user_data,
            expected_fingerprint,
            ..
        } => {
            let approved = request.plan.targets.iter().any(|target| {
                matches!(
                    target,
                    CleanupTarget::SecureErasure {
                        path: approved_path,
                        passes: approved_passes,
                        allow_user_data: approved_user_data,
                        expected_fingerprint: approved_fingerprint,
                    }
                        if approved_path == path
                            && approved_passes == passes
                            && approved_user_data == allow_user_data
                            && approved_fingerprint == expected_fingerprint
                )
            });
            if !approved {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
        }
        PrivilegedOperation::WipeFreeSpace {
            drive,
            passes,
            max_fill_bytes,
            min_free_bytes,
            allow_removable,
            ..
        } => {
            let approved = request.plan.module == Module::PermanentErasure
                && request.plan.targets.iter().any(|target| {
                    matches!(
                        target,
                        CleanupTarget::FreeSpaceWipe {
                            drive: approved_drive,
                            passes: approved_passes,
                            max_fill_bytes: approved_cap,
                            min_free_bytes: approved_margin,
                            allow_removable: approved_removable,
                        } if approved_drive.eq_ignore_ascii_case(drive)
                            && approved_passes == passes
                            && approved_cap == max_fill_bytes
                            && approved_margin == min_free_bytes
                            && approved_removable == allow_removable
                    )
                });
            if !approved || !(1..=3).contains(passes) || *min_free_bytes == 0 {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
        }
        PrivilegedOperation::CleanBrowserProfileCategory {
            browser,
            profile_id,
            profile_root,
            category,
            expected_paths,
            ..
        } => {
            let approved = request.plan.targets.iter().any(|target| {
                matches!(
                    target,
                    CleanupTarget::BrowserProfileCategoryCleanup {
                        browser: approved_browser,
                        profile_id: approved_profile_id,
                        profile_root: approved_profile_root,
                        category: approved_category,
                        expected_paths: approved_paths
                    }
                        if approved_browser == browser
                            && approved_profile_id == profile_id
                            && approved_profile_root == profile_root
                            && approved_category == category
                            && approved_paths == expected_paths
                )
            });
            if !approved {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
        }
        PrivilegedOperation::TerminateProcess {
            process_id,
            expected_executable_path,
            expected_creation_filetime,
            ..
        } => {
            let approved = request.plan.targets.iter().any(|target| {
                matches!(
                    target,
                    CleanupTarget::ProcessTermination {
                        process_id: approved_pid,
                        executable_path: approved_path,
                        creation_filetime: approved_creation
                    }
                        if approved_pid == process_id
                            && approved_path == expected_executable_path
                            && approved_creation == expected_creation_filetime
                )
            });
            if !approved {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
        }
        PrivilegedOperation::RemoveStoreAppPackage {
            package_full_name,
            expected_identity_sha256,
            all_users,
            ..
        } => {
            let scope_matches = if *all_users {
                request.plan.account_scope == AccountScope::AllUsers
            } else {
                request.plan.account_scope == AccountScope::CurrentUser
            };
            if !scope_matches {
                return Err(PrivilegedRequestError::ScopeMismatch);
            }
            let approved = request.plan.targets.iter().any(|target| {
                matches!(
                    target,
                    CleanupTarget::StoreAppPackage {
                        package_full_name: approved_package,
                        expected_identity_sha256: approved_identity,
                    }
                        if approved_package == package_full_name
                            && approved_identity == expected_identity_sha256
                )
            });
            if !approved {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
        }
        PrivilegedOperation::ResetStoreAppPackage {
            package_full_name,
            expected_identity_sha256,
            ..
        } => {
            if request.plan.account_scope != AccountScope::CurrentUser {
                return Err(PrivilegedRequestError::ScopeMismatch);
            }
            let approved = request.plan.targets.iter().any(|target| {
                matches!(
                    target,
                    CleanupTarget::StoreAppPackageReset {
                        package_full_name: approved_package,
                        expected_identity_sha256: approved_identity,
                    }
                        if approved_package == package_full_name
                            && approved_identity == expected_identity_sha256
                )
            });
            if !approved {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
        }
        PrivilegedOperation::RunVendorUninstaller { stable_id, .. }
        | PrivilegedOperation::RunForcedMsiUninstaller { stable_id, .. } => {
            let approved = request.plan.targets.iter().any(|target| {
                matches!(
                    target,
                    CleanupTarget::InstallEntry {
                        stable_id: approved_stable_id,
                        ..
                    }
                        if approved_stable_id == stable_id
                )
            });
            if !approved {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
        }
        PrivilegedOperation::LaunchWindowsTool { spec, .. } => {
            let catalog_tool = windows_tools::builtin_windows_tools_catalog()
                .iter()
                .find(|tool| tool.id == spec.tool_id);
            if request.plan.module != Module::WindowsTools
                || request.plan.account_scope != AccountScope::Machine
                || request.plan.targets.len() != 1
                || !spec.has_valid_shape()
                || catalog_tool
                    .as_ref()
                    .is_none_or(|tool| !tool.requires_elevation)
            {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
            let approved = request.plan.targets.iter().any(|target| {
                matches!(
                    target,
                    CleanupTarget::WindowsToolLaunch {
                        spec: approved_spec
                    } if approved_spec == spec
                )
            });
            if !approved {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
        }
        PrivilegedOperation::RunMonitoredInstallerCapture { spec, .. } => {
            let approved = spec.has_valid_shape()
                && request.plan.targets.iter().any(|target| {
                    matches!(
                        target,
                        CleanupTarget::MonitoredInstallerCapture {
                            spec: approved_spec
                        } if approved_spec == spec
                    )
                });
            if !approved {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
        }
        PrivilegedOperation::RehearseRegistryHiveRecovery { rehearsal_root, .. } => {
            let trimmed_root = rehearsal_root.trim();
            let approved = !trimmed_root.is_empty()
                && request.plan.targets.iter().any(|target| {
                    matches!(
                        target,
                        CleanupTarget::RegistryKey { path, .. }
                            if path.trim().eq_ignore_ascii_case(trimmed_root)
                    )
                });
            if !approved {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
        }
        PrivilegedOperation::CreateRestorePoint { .. }
        | PrivilegedOperation::RestoreRegistryKey { .. }
        | PrivilegedOperation::BackupRegistryHives { .. }
        | PrivilegedOperation::RestoreQuarantinedFile { .. }
        | PrivilegedOperation::DeleteApprovedTargets { .. } => {}
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum EvidenceKind {
    ProductId,
    InstallPath,
    Publisher,
    DisplayName,
    SharedOwnership,
    TracedChange,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OwnershipEvidence {
    pub kind: EvidenceKind,
    pub detail: String,
    pub confidence: Confidence,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub enum Confidence {
    Low,
    Medium,
    High,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProtectionReason {
    WindowsRoot,
    UserDocuments,
    RedirectedPath,
    AmbiguousOwnership,
    SharedDependency,
    CustomExclusion,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PathDisposition {
    ReviewOnly(ProtectionReason),
    Candidate,
}

pub fn is_protected_user_document_name(name: &str) -> bool {
    let Some(extension) = std::path::Path::new(name)
        .extension()
        .map(|extension| extension.to_string_lossy().to_ascii_lowercase())
    else {
        return false;
    };
    matches!(
        extension.as_str(),
        "doc"
            | "docx"
            | "xls"
            | "xlsx"
            | "xlsm"
            | "ppt"
            | "pptx"
            | "odt"
            | "ods"
            | "odp"
            | "pdf"
            | "txt"
            | "rtf"
            | "jpg"
            | "jpeg"
            | "png"
            | "gif"
            | "bmp"
            | "tif"
            | "tiff"
            | "heic"
            | "mp3"
            | "wav"
            | "flac"
            | "mp4"
            | "mov"
            | "avi"
            | "zip"
            | "7z"
            | "rar"
            | "eml"
            | "msg"
            | "db"
            | "sqlite"
    )
}

pub fn evaluate_path(path: &str, custom_exclusions: &[String]) -> PathDisposition {
    let normalized = normalize_path(path);
    if custom_exclusions.is_empty() {
        return evaluate_path_normalized(&normalized, &[]);
    }
    let normalized_exclusions = normalize_exclusions(custom_exclusions);
    evaluate_path_normalized(&normalized, &normalized_exclusions)
}

/// Normalize an exclusion list once per scan so per-candidate checks do not
/// re-normalize and reallocate the same loop-invariant strings.
pub fn normalize_exclusions(exclusions: &[String]) -> Vec<String> {
    let mut normalized = exclusions
        .iter()
        .map(|entry| normalize_path(entry))
        .collect::<Vec<_>>();
    normalized.sort();
    normalized.dedup();
    normalized
}

/// True when the normalized path equals the normalized exclusion or sits
/// strictly below it on a backslash boundary.
pub fn path_is_within_normalized(normalized: &str, exclusion: &str) -> bool {
    normalized == exclusion
        || (normalized.len() > exclusion.len()
            && normalized.starts_with(exclusion)
            && normalized.as_bytes()[exclusion.len()] == b'\\')
}

/// Path policy for a path already processed by [`normalize_path`] and an
/// exclusion list already processed by [`normalize_exclusions`].
pub fn evaluate_path_normalized(
    normalized: &str,
    normalized_exclusions: &[String],
) -> PathDisposition {
    if normalized_exclusions
        .iter()
        .any(|exclusion| path_is_within_normalized(normalized, exclusion))
    {
        return PathDisposition::ReviewOnly(ProtectionReason::CustomExclusion);
    }
    if normalized.contains("\\documents\\")
        || normalized.ends_with("\\documents")
        || normalized.contains("\\desktop\\")
        || normalized.contains("\\downloads\\")
    {
        return PathDisposition::ReviewOnly(ProtectionReason::UserDocuments);
    }
    if normalized == "c:\\windows" || normalized.starts_with("c:\\windows\\") {
        return PathDisposition::ReviewOnly(ProtectionReason::WindowsRoot);
    }
    if normalized.contains("\\\\") || normalized.starts_with("\\") {
        return PathDisposition::ReviewOnly(ProtectionReason::RedirectedPath);
    }
    PathDisposition::Candidate
}

pub fn normalize_path(path: &str) -> String {
    let mut normalized = String::with_capacity(path.len());
    for character in path.chars() {
        if character == '/' {
            normalized.push('\\');
        } else {
            normalized.push(character.to_ascii_lowercase());
        }
    }
    while normalized.ends_with('\\') {
        normalized.pop();
    }
    normalized
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum CandidateDisposition {
    Candidate,
    ManualReview,
    Excluded,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum CandidateReason {
    ProtectedRoot,
    UserData,
    RedirectedPath,
    CustomExclusion,
    SharedDependency,
    SimilarNameOnly,
    NoOwnershipEvidence,
    BelowThreshold {
        highest: Confidence,
    },
    Evidence {
        kind: EvidenceKind,
        confidence: Confidence,
        detail: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CandidateAssessment {
    pub disposition: CandidateDisposition,
    pub reasons: Vec<CandidateReason>,
}

impl ScanIntensity {
    pub fn evidence_threshold(&self) -> Confidence {
        match self {
            Self::Safe => Confidence::High,
            Self::Moderate => Confidence::Medium,
            Self::Advanced => Confidence::Low,
        }
    }
}

pub fn assess_candidate(
    path: &str,
    evidence: &[OwnershipEvidence],
    intensity: &ScanIntensity,
    similar_name_only: bool,
    shared_dependency: bool,
    custom_exclusions: &[String],
) -> CandidateAssessment {
    let normalized = normalize_path(path);
    if custom_exclusions.is_empty() {
        return assess_candidate_normalized(
            &normalized,
            evidence,
            intensity,
            similar_name_only,
            shared_dependency,
            &[],
        );
    }
    let normalized_exclusions = normalize_exclusions(custom_exclusions);
    assess_candidate_normalized(
        &normalized,
        evidence,
        intensity,
        similar_name_only,
        shared_dependency,
        &normalized_exclusions,
    )
}

/// Assessment variant for a path already processed by [`normalize_path`] and
/// an exclusion list already processed by [`normalize_exclusions`].
pub fn assess_candidate_normalized(
    normalized: &str,
    evidence: &[OwnershipEvidence],
    intensity: &ScanIntensity,
    similar_name_only: bool,
    shared_dependency: bool,
    normalized_exclusions: &[String],
) -> CandidateAssessment {
    assess_path_normalized(normalized, normalized_exclusions, || {
        assess_ownership(evidence, intensity, similar_name_only, shared_dependency)
    })
}

/// [`assess_candidate_normalized`] with the answer of [`assess_ownership`]
/// already known, for scans that ask about many paths below one root.
pub fn assess_path_normalized(
    normalized: &str,
    normalized_exclusions: &[String],
    ownership: impl FnOnce() -> CandidateAssessment,
) -> CandidateAssessment {
    if let PathDisposition::ReviewOnly(reason) =
        evaluate_path_normalized(normalized, normalized_exclusions)
    {
        let reason = match reason {
            ProtectionReason::WindowsRoot => CandidateReason::ProtectedRoot,
            ProtectionReason::UserDocuments => CandidateReason::UserData,
            ProtectionReason::RedirectedPath => CandidateReason::RedirectedPath,
            ProtectionReason::CustomExclusion => CandidateReason::CustomExclusion,
            ProtectionReason::AmbiguousOwnership => CandidateReason::NoOwnershipEvidence,
            ProtectionReason::SharedDependency => CandidateReason::SharedDependency,
        };
        let disposition = if reason == CandidateReason::CustomExclusion {
            CandidateDisposition::Excluded
        } else {
            CandidateDisposition::ManualReview
        };
        return CandidateAssessment {
            disposition,
            reasons: vec![reason],
        };
    }
    ownership()
}

/// The part of an assessment that doesn't depend on the path. It is the same
/// for everything below one scan root whose path isn't protected or excluded.
pub fn assess_ownership(
    evidence: &[OwnershipEvidence],
    intensity: &ScanIntensity,
    similar_name_only: bool,
    shared_dependency: bool,
) -> CandidateAssessment {
    if shared_dependency {
        return CandidateAssessment {
            disposition: CandidateDisposition::ManualReview,
            reasons: vec![CandidateReason::SharedDependency],
        };
    }
    if similar_name_only {
        return CandidateAssessment {
            disposition: CandidateDisposition::ManualReview,
            reasons: vec![CandidateReason::SimilarNameOnly],
        };
    }
    if evidence.is_empty() {
        return CandidateAssessment {
            disposition: CandidateDisposition::ManualReview,
            reasons: vec![CandidateReason::NoOwnershipEvidence],
        };
    }

    let highest = evidence
        .iter()
        .map(|item| item.confidence)
        .max()
        .unwrap_or(Confidence::Low);
    let mut ordered = evidence.iter().collect::<Vec<_>>();
    ordered.sort_by_cached_key(|item| {
        (
            std::cmp::Reverse(item.confidence),
            format!("{:?}", item.kind),
            item.detail.clone(),
        )
    });
    let mut reasons = ordered
        .iter()
        .map(|item| CandidateReason::Evidence {
            kind: item.kind.clone(),
            confidence: item.confidence,
            detail: item.detail.clone(),
        })
        .collect::<Vec<_>>();
    if highest < intensity.evidence_threshold() {
        reasons.push(CandidateReason::BelowThreshold { highest });
        return CandidateAssessment {
            disposition: CandidateDisposition::ManualReview,
            reasons,
        };
    }
    CandidateAssessment {
        disposition: CandidateDisposition::Candidate,
        reasons,
    }
}

/// Canonical fingerprint of a cleanup target set: the exact contract a
/// reviewer approves. Shared by the CLI forced-cleanup workflow and the
/// picker's journaled forced removal so a target set changed after review
/// can never execute under the original approval.
/// Short human-meaningful identity of one cleanup target for operator
/// review: the concrete path or key the mutation would touch.
pub fn cleanup_target_identity(target: &CleanupTarget) -> String {
    match target {
        CleanupTarget::ReviewedLeftover { source, .. } => format!("leftover: {source:?}"),
        CleanupTarget::RegistryKey { path, .. } => format!("registry key: {path}"),
        CleanupTarget::RegistryValue {
            key_path,
            value_name,
            ..
        } => format!("registry value: {key_path}\\{value_name}"),
        CleanupTarget::File { path } => format!("file: {path}"),
        CleanupTarget::JunkFile { path, .. } => format!("junk file, deleted for good: {path}"),
        CleanupTarget::Directory { path } => format!("directory: {path}"),
        CleanupTarget::StartupEntry { name, command, .. } => format!("startup {name}: {command}"),
        other => format!("{other:?}"),
    }
}

pub fn cleanup_target_set_fingerprint(targets: &[CleanupTarget]) -> String {
    let mut encoded = targets
        .iter()
        .map(|target| serde_json::to_string(target).unwrap_or_default())
        .collect::<Vec<_>>();
    encoded.sort();
    let mut hasher = sha2::Sha256::default();
    for (index, item) in encoded.iter().enumerate() {
        if index > 0 {
            sha2::Digest::update(&mut hasher, b"\n");
        }
        sha2::Digest::update(&mut hasher, item.as_bytes());
    }
    hex_lower(&sha2::Digest::finalize(hasher))
}

pub fn approval_fingerprint(bytes: &[u8]) -> String {
    let mut hasher = sha2::Sha256::default();
    sha2::Digest::update(&mut hasher, bytes);
    hex_lower(&sha2::Digest::finalize(hasher))
}

pub fn stable_hex_digest(bytes: &[u8]) -> String {
    // FNV-1a is suitable for non-security identity helpers only. Approval
    // fingerprints use SHA-256 because they invalidate consent.
    let mut hash = 0xcbf29ce484222325u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{hash:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(scope: AccountScope) -> OperationPlan {
        OperationPlan {
            id: "op-1".into(),
            module: Module::DesktopUninstall,
            account_scope: scope,
            scan_intensity: Some(ScanIntensity::Safe),
            targets: vec![CleanupTarget::File {
                path: r"C:\Program Files\Fixture\app.exe".into(),
            }],
            requested_by_sid: "S-1-5-user".into(),
            created_epoch_seconds: 10,
        }
    }

    #[test]
    fn unsigned_consent_is_optional_in_stored_targets_and_part_of_the_approval() {
        let stored = r#"{"InstallEntry":{"stable_id":"app","expected_identity_sha256":"id"}}"#;
        let target: CleanupTarget = serde_json::from_str(stored).unwrap();
        // Plans stored by earlier versions keep their fingerprints.
        assert_eq!(serde_json::to_string(&target).unwrap(), stored);

        let plan = |approved: Option<&str>| OperationPlan {
            id: "op".into(),
            module: Module::DesktopUninstall,
            account_scope: AccountScope::Machine,
            scan_intensity: None,
            targets: vec![CleanupTarget::InstallEntry {
                stable_id: "app".into(),
                expected_identity_sha256: "id".into(),
                approved_unsigned_sha256: approved.map(str::to_owned),
            }],
            requested_by_sid: "S-1-5-18".into(),
            created_epoch_seconds: 1,
        };
        assert_ne!(plan(None).fingerprint(), plan(Some("a")).fingerprint());
        assert_ne!(plan(Some("a")).fingerprint(), plan(Some("b")).fingerprint());
    }

    #[test]
    fn approval_expiration_scales_with_targets_but_stays_bounded() {
        assert_eq!(approval_expiration_epoch_seconds(1_000, 0), 1_300);
        assert_eq!(approval_expiration_epoch_seconds(1_000, 1), 1_305);
        assert_eq!(approval_expiration_epoch_seconds(1_000, 317), 2_885);
        assert_eq!(
            approval_expiration_epoch_seconds(1_000, 1_000_000),
            1_000 + 6 * 60 * 60
        );
        assert_eq!(
            approval_expiration_epoch_seconds(u64::MAX, usize::MAX),
            u64::MAX
        );
    }

    #[test]
    fn approval_rejects_changed_scope_and_plan() {
        let plan = plan(AccountScope::CurrentUser);
        let approval = Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: AccountScope::CurrentUser,
            granted_by_sid: "S-1-5-user".into(),
            expires_epoch_seconds: 100,
        };
        approval.validate(&plan, "S-1-5-user", 20).unwrap();

        let mut changed = plan.clone();
        changed.account_scope = AccountScope::AllUsers;
        assert_eq!(
            approval.validate(&changed, "S-1-5-user", 20),
            Err(ApprovalError::WrongScope)
        );

        let mut mutated = plan.clone();
        mutated.targets.push(CleanupTarget::Directory {
            path: r"C:\Program Files\Fixture".into(),
        });
        assert_eq!(
            approval.validate(&mutated, "S-1-5-user", 20),
            Err(ApprovalError::ChangedPlan)
        );
    }

    fn request_for(
        plan: &OperationPlan,
        operation: PrivilegedOperation,
        expires_epoch_seconds: u64,
    ) -> PrivilegedRequest {
        PrivilegedRequest {
            plan: plan.clone(),
            approval: Approval {
                operation_id: plan.id.clone(),
                plan_fingerprint: plan.fingerprint(),
                account_scope: plan.account_scope.clone(),
                granted_by_sid: plan.requested_by_sid.clone(),
                expires_epoch_seconds,
            },
            operation,
            executing_user_sid: plan.requested_by_sid.clone(),
            now_epoch_seconds: 20,
        }
    }

    #[test]
    fn privileged_request_accepts_exact_approved_file() {
        let plan = plan(AccountScope::Machine);
        let request = request_for(
            &plan,
            PrivilegedOperation::QuarantineFile {
                operation_id: plan.id.clone(),
                path: r"C:\Program Files\Fixture\app.exe".into(),
            },
            100,
        );
        validate_privileged_request(&request).unwrap();
    }

    #[test]
    fn junk_quarantine_requires_exact_individually_approved_files() {
        let mut plan = plan(AccountScope::CurrentUser);
        plan.module = Module::JunkFiles;
        let path = r"C:\Temp\single.tmp";
        plan.targets = vec![CleanupTarget::File { path: path.into() }];
        let check = |plan: &OperationPlan, path: &str| {
            validate_privileged_request(&request_for(
                plan,
                PrivilegedOperation::QuarantineFile {
                    operation_id: plan.id.clone(),
                    path: path.into(),
                },
                100,
            ))
        };
        assert_eq!(check(&plan, path), Ok(()));
        assert_eq!(
            check(&plan, r"C:\Temp\single.tmp\other.tmp"),
            Err(PrivilegedRequestError::TargetOutsidePlan)
        );
        plan.targets = vec![CleanupTarget::Directory { path: path.into() }];
        assert_eq!(
            check(&plan, path),
            Err(PrivilegedRequestError::TargetOutsidePlan)
        );
    }

    #[test]
    fn junk_deletion_accepts_only_the_exact_reviewed_file() {
        let mut plan = plan(AccountScope::CurrentUser);
        plan.module = Module::JunkFiles;
        let target = |path: &str| CleanupTarget::JunkFile {
            path: path.into(),
            size_bytes: 5,
            modified_unix_seconds: Some(6),
        };
        let path = r"C:\Temp\single.tmp";
        plan.targets = vec![target(path)];
        let check = |plan: &OperationPlan, path: &str, size_bytes, time| {
            validate_privileged_request(&request_for(
                plan,
                PrivilegedOperation::DeleteJunkFile {
                    operation_id: plan.id.clone(),
                    path: path.into(),
                    size_bytes,
                    modified_unix_seconds: time,
                },
                100,
            ))
        };
        let refused = Err(PrivilegedRequestError::TargetOutsidePlan);
        assert_eq!(check(&plan, path, 5, Some(6)), Ok(()));
        assert_eq!(check(&plan, path, 4, Some(6)), refused);
        assert_eq!(check(&plan, path, 5, None), refused);
        assert_eq!(
            check(&plan, r"C:\Temp\single.tmp\other.tmp", 5, Some(6)),
            refused
        );
        for other in [
            CleanupTarget::File { path: path.into() },
            CleanupTarget::Directory { path: path.into() },
        ] {
            plan.targets = vec![other];
            assert_eq!(check(&plan, path, 5, Some(6)), refused);
        }
        let document = r"C:\Temp\report.docx";
        plan.targets = vec![target(document)];
        assert_eq!(check(&plan, document, 5, Some(6)), refused);
        plan.targets = vec![target(path)];
        plan.module = Module::DesktopUninstall;
        assert_eq!(check(&plan, path, 5, Some(6)), refused);
    }

    #[test]
    fn privileged_request_rejects_expired_wrong_user_and_changed_plan() {
        let plan = plan(AccountScope::Machine);
        let operation = PrivilegedOperation::DeleteApprovedTargets {
            operation_id: plan.id.clone(),
        };

        let expired = request_for(&plan, operation.clone(), 20);
        assert_eq!(
            validate_privileged_request(&expired),
            Err(PrivilegedRequestError::Approval(ApprovalError::Expired))
        );

        let mut wrong_user = request_for(&plan, operation.clone(), 100);
        wrong_user.executing_user_sid = "S-1-5-other-user".into();
        assert_eq!(
            validate_privileged_request(&wrong_user),
            Err(PrivilegedRequestError::Approval(ApprovalError::WrongUser))
        );

        let mut changed = request_for(&plan, operation, 100);
        changed.plan.targets.push(CleanupTarget::File {
            path: r"C:\Program Files\Fixture\other.exe".into(),
        });
        assert_eq!(
            validate_privileged_request(&changed),
            Err(PrivilegedRequestError::Approval(ApprovalError::ChangedPlan))
        );
    }

    #[test]
    fn exact_registry_delete_operations_must_match_approved_targets() {
        let mut plan = plan(AccountScope::Machine);
        plan.targets = vec![CleanupTarget::RegistryValue {
            key_path: r"HKCU\Software\Vendor".into(),
            value_name: "Owned".into(),
            view: RegistryView::X64,
        }];
        let valid = request_for(
            &plan,
            PrivilegedOperation::DeleteRegistryValue {
                operation_id: plan.id.clone(),
                key_path: r"HKCU\Software\Vendor".into(),
                value_name: "Owned".into(),
                view: RegistryView::X64,
            },
            100,
        );
        validate_privileged_request(&valid).unwrap();

        let invalid = request_for(
            &plan,
            PrivilegedOperation::DeleteRegistryKey {
                operation_id: plan.id.clone(),
                key_path: r"HKCU\Software\Vendor".into(),
                view: RegistryView::X64,
            },
            100,
        );
        assert_eq!(
            validate_privileged_request(&invalid),
            Err(PrivilegedRequestError::TargetOutsidePlan)
        );
    }

    #[test]
    fn scheduled_task_operation_requires_exact_approved_task() {
        let mut plan = plan(AccountScope::Machine);
        plan.module = Module::Autoruns;
        plan.targets = vec![CleanupTarget::ScheduledTaskState {
            task_path: r"\Fixture\".into(),
            task_name: "FixtureTask".into(),
            desired_enabled: false,
        }];
        let valid = request_for(
            &plan,
            PrivilegedOperation::SetScheduledTaskEnabled {
                operation_id: plan.id.clone(),
                task_path: r"\Fixture\".into(),
                task_name: "FixtureTask".into(),
                desired_enabled: false,
            },
            100,
        );
        validate_privileged_request(&valid).unwrap();

        let wrong_state = request_for(
            &plan,
            PrivilegedOperation::SetScheduledTaskEnabled {
                operation_id: plan.id.clone(),
                task_path: r"\Fixture\".into(),
                task_name: "FixtureTask".into(),
                desired_enabled: true,
            },
            100,
        );
        assert_eq!(
            validate_privileged_request(&wrong_state),
            Err(PrivilegedRequestError::TargetOutsidePlan)
        );

        let invalid_name = request_for(
            &plan,
            PrivilegedOperation::SetScheduledTaskEnabled {
                operation_id: plan.id.clone(),
                task_path: r"\Fixture\".into(),
                task_name: "bad/name".into(),
                desired_enabled: false,
            },
            100,
        );
        assert_eq!(
            validate_privileged_request(&invalid_name),
            Err(PrivilegedRequestError::TargetOutsidePlan)
        );
    }

    #[test]
    fn service_start_type_operation_requires_exact_approved_user_controllable_target() {
        let mut plan = plan(AccountScope::Machine);
        plan.module = Module::Autoruns;
        plan.targets = vec![CleanupTarget::ServiceStartType {
            service_name: "FixtureSvc".into(),
            desired_start_type: 4,
        }];
        let valid = request_for(
            &plan,
            PrivilegedOperation::SetServiceStartType {
                operation_id: plan.id.clone(),
                service_name: "fixturesvc".into(),
                desired_start_type: 4,
            },
            100,
        );
        validate_privileged_request(&valid).unwrap();

        for start_type in [0u32, 1, 5, 99] {
            let invalid = request_for(
                &plan,
                PrivilegedOperation::SetServiceStartType {
                    operation_id: plan.id.clone(),
                    service_name: "FixtureSvc".into(),
                    desired_start_type: start_type,
                },
                100,
            );
            assert_eq!(
                validate_privileged_request(&invalid),
                Err(PrivilegedRequestError::TargetOutsidePlan)
            );
        }

        let wrong_service = request_for(
            &plan,
            PrivilegedOperation::SetServiceStartType {
                operation_id: plan.id.clone(),
                service_name: "OtherSvc".into(),
                desired_start_type: 4,
            },
            100,
        );
        assert_eq!(
            validate_privileged_request(&wrong_service),
            Err(PrivilegedRequestError::TargetOutsidePlan)
        );
    }

    #[test]
    fn scheduled_task_addition_requires_exact_approved_identity() {
        let mut plan = plan(AccountScope::Machine);
        plan.module = Module::Autoruns;
        plan.targets = vec![CleanupTarget::ScheduledTaskAddition {
            task_path: "\\".into(),
            task_name: "FixtureTask".into(),
            action_program: "C:\\Fixture\\fixture.exe".into(),
            action_arguments: "--run".into(),
        }];
        let valid = request_for(
            &plan,
            PrivilegedOperation::CreateScheduledTask {
                operation_id: plan.id.clone(),
                task_path: "\\".into(),
                task_name: "FixtureTask".into(),
                action_program: "C:\\Fixture\\fixture.exe".into(),
                action_arguments: "--run".into(),
            },
            100,
        );
        validate_privileged_request(&valid).unwrap();

        for (name, program) in [
            ("OtherTask", "C:\\Fixture\\fixture.exe"),
            ("FixtureTask", "C:\\Fixture\\other.exe"),
        ] {
            let invalid = request_for(
                &plan,
                PrivilegedOperation::CreateScheduledTask {
                    operation_id: plan.id.clone(),
                    task_path: "\\".into(),
                    task_name: name.into(),
                    action_program: program.into(),
                    action_arguments: "--run".into(),
                },
                100,
            );
            assert_eq!(
                validate_privileged_request(&invalid),
                Err(PrivilegedRequestError::TargetOutsidePlan)
            );
        }

        let control = request_for(
            &plan,
            PrivilegedOperation::CreateScheduledTask {
                operation_id: plan.id.clone(),
                task_path: "\\".into(),
                task_name: "FixtureTask".into(),
                action_program: "C:\\Fixture\\fixture.exe".into(),
                action_arguments: format!("bad{}", char::from(7u8)),
            },
            100,
        );
        assert_eq!(
            validate_privileged_request(&control),
            Err(PrivilegedRequestError::TargetOutsidePlan)
        );
    }

    #[test]
    fn startup_state_operation_requires_exact_approved_entry() {
        let mut plan = plan(AccountScope::Machine);
        plan.module = Module::Autoruns;
        plan.targets = vec![CleanupTarget::StartupEntry {
            startup_id: "startup-1".into(),
            name: "Fixture".into(),
            command: r"C:\Fixture\fixture.exe".into(),
            source: r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run".into(),
            registry_view: RegistryView::X64,
            enabled: false,
        }];
        let valid = request_for(
            &plan,
            PrivilegedOperation::SetStartupEntryEnabled {
                operation_id: plan.id.clone(),
                startup_id: "startup-1".into(),
                name: "Fixture".into(),
                command: r"C:\Fixture\fixture.exe".into(),
                source: r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run".into(),
                registry_view: RegistryView::X64,
                enabled: false,
            },
            100,
        );
        validate_privileged_request(&valid).unwrap();

        let invalid = request_for(
            &plan,
            PrivilegedOperation::SetStartupEntryEnabled {
                operation_id: plan.id.clone(),
                startup_id: "startup-1".into(),
                name: "Fixture".into(),
                command: r"C:\Fixture\fixture.exe".into(),
                source: r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run".into(),
                registry_view: RegistryView::X64,
                enabled: true,
            },
            100,
        );
        assert_eq!(
            validate_privileged_request(&invalid),
            Err(PrivilegedRequestError::TargetOutsidePlan)
        );
    }

    #[test]
    fn startup_addition_requires_exact_approved_target() {
        let mut plan = plan(AccountScope::CurrentUser);
        plan.module = Module::Autoruns;
        plan.targets = vec![CleanupTarget::StartupEntryAddition {
            name: "Fixture".into(),
            command: r"C:\Fixture\fixture.exe".into(),
            source: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into(),
            registry_view: RegistryView::X64,
        }];
        let valid = request_for(
            &plan,
            PrivilegedOperation::AddStartupEntry {
                operation_id: plan.id.clone(),
                name: "Fixture".into(),
                command: r"C:\Fixture\fixture.exe".into(),
                source: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into(),
                registry_view: RegistryView::X64,
            },
            100,
        );
        validate_privileged_request(&valid).unwrap();
        let invalid = request_for(
            &plan,
            PrivilegedOperation::AddStartupEntry {
                operation_id: plan.id.clone(),
                name: "Fixture".into(),
                command: r"C:\Fixture\other.exe".into(),
                source: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into(),
                registry_view: RegistryView::X64,
            },
            100,
        );
        assert_eq!(
            validate_privileged_request(&invalid),
            Err(PrivilegedRequestError::TargetOutsidePlan)
        );
    }

    #[test]
    fn startup_removal_requires_exact_approved_entry_and_state() {
        let mut plan = plan(AccountScope::Machine);
        plan.module = Module::Autoruns;
        plan.targets = vec![CleanupTarget::StartupEntryRemoval {
            startup_id: "startup-1".into(),
            name: "Fixture".into(),
            command: r"C:\Fixture\fixture.exe".into(),
            source: r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run".into(),
            registry_view: RegistryView::X64,
            expected_enabled: true,
        }];
        let valid = request_for(
            &plan,
            PrivilegedOperation::RemoveStartupEntry {
                operation_id: plan.id.clone(),
                startup_id: "startup-1".into(),
                name: "Fixture".into(),
                command: r"C:\Fixture\fixture.exe".into(),
                source: r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run".into(),
                registry_view: RegistryView::X64,
                expected_enabled: true,
            },
            100,
        );
        validate_privileged_request(&valid).unwrap();
        let invalid = request_for(
            &plan,
            PrivilegedOperation::RemoveStartupEntry {
                operation_id: plan.id.clone(),
                startup_id: "startup-1".into(),
                name: "Fixture".into(),
                command: r"C:\Fixture\fixture.exe".into(),
                source: r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run".into(),
                registry_view: RegistryView::X64,
                expected_enabled: false,
            },
            100,
        );
        assert_eq!(
            validate_privileged_request(&invalid),
            Err(PrivilegedRequestError::TargetOutsidePlan)
        );
    }

    #[test]
    fn startup_folder_removal_requires_exact_approved_entry_and_state() {
        let mut plan = plan(AccountScope::CurrentUser);
        plan.module = Module::Autoruns;
        plan.targets = vec![CleanupTarget::StartupFolderEntryRemoval {
            startup_id: "startup-folder-1".into(),
            name: "Fixture".into(),
            command: r"C:\Users\Fixture\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\Fixture.lnk".into(),
            source: r"startup-folder:C:\Users\Fixture\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup".into(),
            expected_enabled: true,
        }];
        let valid = request_for(
            &plan,
            PrivilegedOperation::RemoveStartupFolderEntry {
                operation_id: plan.id.clone(),
                startup_id: "startup-folder-1".into(),
                name: "Fixture".into(),
                command: r"C:\Users\Fixture\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\Fixture.lnk".into(),
                source: r"startup-folder:C:\Users\Fixture\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup".into(),
                expected_enabled: true,
            },
            100,
        );
        validate_privileged_request(&valid).unwrap();
        let invalid = request_for(
            &plan,
            PrivilegedOperation::RemoveStartupFolderEntry {
                operation_id: plan.id.clone(),
                startup_id: "startup-folder-1".into(),
                name: "Fixture".into(),
                command: r"C:\Users\Fixture\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\Other.lnk".into(),
                source: r"startup-folder:C:\Users\Fixture\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup".into(),
                expected_enabled: true,
            },
            100,
        );
        assert_eq!(
            validate_privileged_request(&invalid),
            Err(PrivilegedRequestError::TargetOutsidePlan)
        );
    }

    fn monitored_capture_spec() -> MonitoredInstallerCaptureSpec {
        MonitoredInstallerCaptureSpec {
            program: r"C:\Fixtures\setup.exe".into(),
            program_sha256: "a".repeat(64),
            arguments: vec!["/quiet".into()],
            artifact_root: r"C:\Users\Fixture\AppData\Local\Temp\wc-capture".into(),
            session_name: "wcleaner-test".into(),
            broad_capture: true,
            scope_root: None,
            registry_scope: None,
            exclude_file_root: vec![],
            exclude_registry_root: vec![],
            exclude_process_name: vec![],
            exclude_process_path: vec![],
            include_process_path: vec![],
            scope_process_pid: None,
            scope_to_installer: true,
            include_descendants: true,
            post_install_capture_seconds: 0,
        }
    }

    #[test]
    fn monitored_capture_requires_exact_approved_spec() {
        let spec = monitored_capture_spec();
        let mut plan = plan(AccountScope::CurrentUser);
        plan.targets = vec![CleanupTarget::MonitoredInstallerCapture { spec: spec.clone() }];
        let valid = request_for(
            &plan,
            PrivilegedOperation::RunMonitoredInstallerCapture {
                operation_id: plan.id.clone(),
                spec: spec.clone(),
            },
            100,
        );
        validate_privileged_request(&valid).unwrap();

        let mut changed = spec.clone();
        changed.arguments.push("/unexpected".into());
        let invalid = request_for(
            &plan,
            PrivilegedOperation::RunMonitoredInstallerCapture {
                operation_id: plan.id.clone(),
                spec: changed,
            },
            100,
        );
        assert_eq!(
            validate_privileged_request(&invalid),
            Err(PrivilegedRequestError::TargetOutsidePlan)
        );

        let mut malformed = spec;
        malformed.program_sha256 = "not-a-sha256".into();
        let mut malformed_plan = plan.clone();
        malformed_plan.targets = vec![CleanupTarget::MonitoredInstallerCapture {
            spec: malformed.clone(),
        }];
        let malformed_request = request_for(
            &malformed_plan,
            PrivilegedOperation::RunMonitoredInstallerCapture {
                operation_id: malformed_plan.id.clone(),
                spec: malformed,
            },
            100,
        );
        assert_eq!(
            validate_privileged_request(&malformed_request),
            Err(PrivilegedRequestError::TargetOutsidePlan)
        );
    }

    #[test]
    fn monitored_capture_rejects_unbounded_post_install_window() {
        let mut spec = monitored_capture_spec();
        spec.post_install_capture_seconds = 3601;
        assert!(!spec.has_valid_shape());
        spec.post_install_capture_seconds = 3600;
        assert!(spec.has_valid_shape());
    }

    #[test]
    fn secure_erasure_requires_exact_approved_irreversible_target() {
        let mut plan = plan(AccountScope::CurrentUser);
        plan.targets = vec![CleanupTarget::SecureErasure {
            path: "fixture.bin".into(),
            passes: 1,
            allow_user_data: false,
            expected_fingerprint: "fingerprint".into(),
        }];
        let valid = request_for(
            &plan,
            PrivilegedOperation::SecurelyDeletePath {
                operation_id: plan.id.clone(),
                path: "fixture.bin".into(),
                passes: 1,
                allow_user_data: false,
                expected_fingerprint: "fingerprint".into(),
            },
            100,
        );
        validate_privileged_request(&valid).unwrap();
        let invalid = request_for(
            &plan,
            PrivilegedOperation::SecurelyDeletePath {
                operation_id: plan.id.clone(),
                path: "fixture.bin".into(),
                passes: 3,
                allow_user_data: false,
                expected_fingerprint: "fingerprint".into(),
            },
            100,
        );
        assert_eq!(
            validate_privileged_request(&invalid),
            Err(PrivilegedRequestError::TargetOutsidePlan)
        );
        let fingerprint_mismatch = request_for(
            &plan,
            PrivilegedOperation::SecurelyDeletePath {
                operation_id: plan.id.clone(),
                path: "fixture.bin".into(),
                passes: 1,
                allow_user_data: false,
                expected_fingerprint: "changed".into(),
            },
            100,
        );
        assert_eq!(
            validate_privileged_request(&fingerprint_mismatch),
            Err(PrivilegedRequestError::TargetOutsidePlan)
        );
    }

    #[test]
    fn free_space_wipe_requires_exact_permanent_erasure_target() {
        let mut plan = plan(AccountScope::Machine);
        plan.module = Module::PermanentErasure;
        plan.targets = vec![CleanupTarget::FreeSpaceWipe {
            drive: "D:".into(),
            passes: 1,
            max_fill_bytes: Some(1024),
            min_free_bytes: 4096,
            allow_removable: false,
        }];
        let valid = request_for(
            &plan,
            PrivilegedOperation::WipeFreeSpace {
                operation_id: plan.id.clone(),
                drive: "D:".into(),
                passes: 1,
                max_fill_bytes: Some(1024),
                min_free_bytes: 4096,
                allow_removable: false,
            },
            100,
        );
        validate_privileged_request(&valid).unwrap();

        let widened = request_for(
            &plan,
            PrivilegedOperation::WipeFreeSpace {
                operation_id: plan.id.clone(),
                drive: "D:".into(),
                passes: 1,
                max_fill_bytes: Some(2048),
                min_free_bytes: 4096,
                allow_removable: false,
            },
            100,
        );
        assert_eq!(
            validate_privileged_request(&widened),
            Err(PrivilegedRequestError::TargetOutsidePlan)
        );

        let mut wrong_module_plan = plan.clone();
        wrong_module_plan.module = Module::DesktopUninstall;
        let wrong_module = request_for(
            &wrong_module_plan,
            PrivilegedOperation::WipeFreeSpace {
                operation_id: wrong_module_plan.id.clone(),
                drive: "D:".into(),
                passes: 1,
                max_fill_bytes: Some(1024),
                min_free_bytes: 4096,
                allow_removable: false,
            },
            100,
        );
        assert_eq!(
            validate_privileged_request(&wrong_module),
            Err(PrivilegedRequestError::TargetOutsidePlan)
        );
    }

    #[test]
    fn firefox_extension_removal_requires_exact_approved_extension_and_safe_id() {
        let hash = "a".repeat(64);
        let mut plan = plan(AccountScope::CurrentUser);
        plan.module = Module::BrowserExtensions;
        plan.targets = vec![CleanupTarget::FirefoxExtensionRemoval {
            browser: "firefox".into(),
            profile_id: "profile-one".into(),
            profile_root: r"C:\Users\Fixture\Firefox\Profiles\profile-one".into(),
            extension_id: "remove@example.com".into(),
            expected_extensions_json_sha256: hash.clone(),
        }];
        let operation = PrivilegedOperation::RemoveFirefoxExtension {
            operation_id: plan.id.clone(),
            profile_root: r"C:\Users\Fixture\Firefox\Profiles\profile-one".into(),
            extension_id: "remove@example.com".into(),
            expected_extensions_json_sha256: hash,
        };
        validate_privileged_request(&request_for(&plan, operation.clone(), 100)).unwrap();

        let mut wrong_profile = operation.clone();
        if let PrivilegedOperation::RemoveFirefoxExtension { profile_root, .. } = &mut wrong_profile
        {
            *profile_root = r"C:\Users\Fixture\Firefox\Profiles\profile-two".into();
        }
        assert_eq!(
            validate_privileged_request(&request_for(&plan, wrong_profile, 100)),
            Err(PrivilegedRequestError::TargetOutsidePlan)
        );

        let mut wrong_hash = operation.clone();
        if let PrivilegedOperation::RemoveFirefoxExtension {
            expected_extensions_json_sha256,
            ..
        } = &mut wrong_hash
        {
            *expected_extensions_json_sha256 = "b".repeat(64);
        }
        assert_eq!(
            validate_privileged_request(&request_for(&plan, wrong_hash, 100)),
            Err(PrivilegedRequestError::TargetOutsidePlan)
        );

        let mut traversal = operation;
        if let PrivilegedOperation::RemoveFirefoxExtension { extension_id, .. } = &mut traversal {
            *extension_id = "..".into();
        }
        assert_eq!(
            validate_privileged_request(&request_for(&plan, traversal, 100)),
            Err(PrivilegedRequestError::TargetOutsidePlan)
        );
    }

    #[test]
    fn firefox_extension_batch_requires_exact_approved_id_set_and_safe_ids() {
        let hash = "a".repeat(64);
        let ids = vec!["one@example.com".to_string(), "two@example.com".to_string()];
        let mut plan = plan(AccountScope::CurrentUser);
        plan.module = Module::BrowserExtensions;
        plan.targets = vec![CleanupTarget::FirefoxExtensionBatchRemoval {
            browser: "firefox".into(),
            profile_id: "profile-one".into(),
            profile_root: r"C:\Users\Fixture\Firefox\Profiles\profile-one".into(),
            extension_ids: ids.clone(),
            expected_extensions_json_sha256: hash.clone(),
        }];
        let operation = PrivilegedOperation::RemoveFirefoxExtensionBatch {
            operation_id: plan.id.clone(),
            profile_root: r"C:\Users\Fixture\Firefox\Profiles\profile-one".into(),
            extension_ids: ids,
            expected_extensions_json_sha256: hash,
        };
        validate_privileged_request(&request_for(&plan, operation.clone(), 100)).unwrap();

        let mut missing_id = operation.clone();
        if let PrivilegedOperation::RemoveFirefoxExtensionBatch { extension_ids, .. } =
            &mut missing_id
        {
            extension_ids.pop();
        }
        assert_eq!(
            validate_privileged_request(&request_for(&plan, missing_id, 100)),
            Err(PrivilegedRequestError::TargetOutsidePlan)
        );

        let mut wrong_hash = operation.clone();
        if let PrivilegedOperation::RemoveFirefoxExtensionBatch {
            expected_extensions_json_sha256,
            ..
        } = &mut wrong_hash
        {
            *expected_extensions_json_sha256 = "b".repeat(64);
        }
        assert_eq!(
            validate_privileged_request(&request_for(&plan, wrong_hash, 100)),
            Err(PrivilegedRequestError::TargetOutsidePlan)
        );

        let mut traversal = operation.clone();
        if let PrivilegedOperation::RemoveFirefoxExtensionBatch { extension_ids, .. } =
            &mut traversal
        {
            extension_ids[0] = "..".into();
        }
        assert_eq!(
            validate_privileged_request(&request_for(&plan, traversal, 100)),
            Err(PrivilegedRequestError::TargetOutsidePlan)
        );

        let mut duplicate = operation;
        if let PrivilegedOperation::RemoveFirefoxExtensionBatch { extension_ids, .. } =
            &mut duplicate
        {
            extension_ids[1] = extension_ids[0].clone();
        }
        assert_eq!(
            validate_privileged_request(&request_for(&plan, duplicate, 100)),
            Err(PrivilegedRequestError::TargetOutsidePlan)
        );
    }

    #[test]
    fn browser_category_cleanup_requires_exact_approved_target() {
        let mut plan = plan(AccountScope::CurrentUser);
        plan.module = Module::BrowserHistory;
        plan.targets = vec![CleanupTarget::BrowserProfileCategoryCleanup {
            browser: "Edge".into(),
            profile_id: "Default".into(),
            profile_root: r"C:\Users\Fixture\Edge".into(),
            category: "cache".into(),
            expected_paths: vec![r"C:\Users\Fixture\Edge\Cache\item".into()],
        }];
        let valid = request_for(
            &plan,
            PrivilegedOperation::CleanBrowserProfileCategory {
                operation_id: plan.id.clone(),
                browser: "Edge".into(),
                profile_id: "Default".into(),
                profile_root: r"C:\Users\Fixture\Edge".into(),
                category: "cache".into(),
                expected_paths: vec![r"C:\Users\Fixture\Edge\Cache\item".into()],
            },
            100,
        );
        validate_privileged_request(&valid).unwrap();
        let invalid = request_for(
            &plan,
            PrivilegedOperation::CleanBrowserProfileCategory {
                operation_id: plan.id.clone(),
                browser: "Edge".into(),
                profile_id: "Default".into(),
                profile_root: r"C:\Users\Fixture\Edge".into(),
                category: "cookies".into(),
                expected_paths: vec![r"C:\Users\Fixture\Edge\Cache\item".into()],
            },
            100,
        );
        assert_eq!(
            validate_privileged_request(&invalid),
            Err(PrivilegedRequestError::TargetOutsidePlan)
        );
    }

    #[test]
    fn vendor_uninstall_requires_an_install_entry_target() {
        let plan = plan(AccountScope::Machine);
        let request = request_for(
            &plan,
            PrivilegedOperation::RunVendorUninstaller {
                operation_id: plan.id.clone(),
                stable_id: "fixture".into(),
                prefer_quiet: false,
            },
            100,
        );
        assert_eq!(
            validate_privileged_request(&request),
            Err(PrivilegedRequestError::TargetOutsidePlan)
        );

        let mut install_plan = plan.clone();
        install_plan.targets = vec![CleanupTarget::InstallEntry {
            stable_id: "fixture".into(),
            expected_identity_sha256: "test-identity".into(),
            approved_unsigned_sha256: None,
        }];
        let valid = request_for(
            &install_plan,
            PrivilegedOperation::RunVendorUninstaller {
                operation_id: install_plan.id.clone(),
                stable_id: "fixture".into(),
                prefer_quiet: false,
            },
            100,
        );
        validate_privileged_request(&valid).unwrap();
        let forced_valid = request_for(
            &install_plan,
            PrivilegedOperation::RunForcedMsiUninstaller {
                operation_id: install_plan.id.clone(),
                stable_id: "fixture".into(),
            },
            100,
        );
        validate_privileged_request(&forced_valid).unwrap();
        let mismatched = request_for(
            &install_plan,
            PrivilegedOperation::RunVendorUninstaller {
                operation_id: install_plan.id.clone(),
                stable_id: "other-fixture".into(),
                prefer_quiet: false,
            },
            100,
        );
        assert_eq!(
            validate_privileged_request(&mismatched),
            Err(PrivilegedRequestError::TargetOutsidePlan)
        );
    }

    #[test]
    fn privileged_request_binds_process_close_to_pid_path_and_creation_identity() {
        let mut plan = plan(AccountScope::CurrentUser);
        plan.module = Module::HunterMode;
        plan.targets = vec![CleanupTarget::ProcessTermination {
            process_id: 1234,
            executable_path: r"C:\Tools\fixture.exe".into(),
            creation_filetime: 99,
        }];
        let valid = request_for(
            &plan,
            PrivilegedOperation::TerminateProcess {
                operation_id: plan.id.clone(),
                process_id: 1234,
                expected_executable_path: r"C:\Tools\fixture.exe".into(),
                expected_creation_filetime: 99,
            },
            100,
        );
        validate_privileged_request(&valid).unwrap();
        for operation in [
            PrivilegedOperation::TerminateProcess {
                operation_id: plan.id.clone(),
                process_id: 1235,
                expected_executable_path: r"C:\Tools\fixture.exe".into(),
                expected_creation_filetime: 99,
            },
            PrivilegedOperation::TerminateProcess {
                operation_id: plan.id.clone(),
                process_id: 1234,
                expected_executable_path: r"C:\Tools\fixture.exe".into(),
                expected_creation_filetime: 100,
            },
        ] {
            let request = request_for(&plan, operation, 100);
            assert_eq!(
                validate_privileged_request(&request),
                Err(PrivilegedRequestError::TargetOutsidePlan)
            );
        }
    }

    #[test]
    fn privileged_request_binds_store_app_removal_to_exact_package_identity() {
        let mut plan = plan(AccountScope::CurrentUser);
        plan.module = Module::WindowsApps;
        plan.targets = vec![CleanupTarget::StoreAppPackage {
            package_full_name: "Fixture_1.0.0.0_x64__abc".into(),
            expected_identity_sha256: "identity".into(),
        }];
        let valid = request_for(
            &plan,
            PrivilegedOperation::RemoveStoreAppPackage {
                operation_id: plan.id.clone(),
                package_full_name: "Fixture_1.0.0.0_x64__abc".into(),
                expected_identity_sha256: "identity".into(),
                all_users: false,
            },
            100,
        );
        validate_privileged_request(&valid).unwrap();
        let changed_identity = request_for(
            &plan,
            PrivilegedOperation::RemoveStoreAppPackage {
                operation_id: plan.id.clone(),
                package_full_name: "Fixture_1.0.0.0_x64__abc".into(),
                expected_identity_sha256: "changed".into(),
                all_users: false,
            },
            100,
        );
        assert_eq!(
            validate_privileged_request(&changed_identity),
            Err(PrivilegedRequestError::TargetOutsidePlan)
        );
    }

    #[test]
    fn privileged_request_separates_store_app_reset_from_removal_approval() {
        let mut plan = plan(AccountScope::CurrentUser);
        plan.module = Module::WindowsApps;
        plan.targets = vec![CleanupTarget::StoreAppPackageReset {
            package_full_name: "Fixture_1.0.0.0_x64__abc".into(),
            expected_identity_sha256: "identity".into(),
        }];
        let valid = request_for(
            &plan,
            PrivilegedOperation::ResetStoreAppPackage {
                operation_id: plan.id.clone(),
                package_full_name: "Fixture_1.0.0.0_x64__abc".into(),
                expected_identity_sha256: "identity".into(),
            },
            100,
        );
        validate_privileged_request(&valid).unwrap();
        let removal_instead = request_for(
            &plan,
            PrivilegedOperation::RemoveStoreAppPackage {
                operation_id: plan.id.clone(),
                package_full_name: "Fixture_1.0.0.0_x64__abc".into(),
                expected_identity_sha256: "identity".into(),
                all_users: false,
            },
            100,
        );
        assert_eq!(
            validate_privileged_request(&removal_instead),
            Err(PrivilegedRequestError::TargetOutsidePlan)
        );
    }

    #[test]
    fn privileged_request_rejects_operation_mismatch_and_unapproved_target() {
        let plan = plan(AccountScope::Machine);
        let mismatched = request_for(
            &plan,
            PrivilegedOperation::DeleteApprovedTargets {
                operation_id: "other-operation".into(),
            },
            100,
        );
        assert_eq!(
            validate_privileged_request(&mismatched),
            Err(PrivilegedRequestError::OperationMismatch)
        );

        let outside = request_for(
            &plan,
            PrivilegedOperation::QuarantineFile {
                operation_id: plan.id.clone(),
                path: r"C:\Windows\System32\driver.sys".into(),
            },
            100,
        );
        assert_eq!(
            validate_privileged_request(&outside),
            Err(PrivilegedRequestError::TargetOutsidePlan)
        );
    }

    #[test]
    fn protected_document_name_policy_covers_personal_formats() {
        for name in [
            "Report.docx",
            "budget.XLSX",
            "photo.jpg",
            "archive.zip",
            "notes.txt",
        ] {
            assert!(is_protected_user_document_name(name));
        }
        for name in ["crash.dmp", "scratch.tmp", "app.log", "no-extension"] {
            assert!(!is_protected_user_document_name(name));
        }
    }

    #[test]
    fn ownership_policy_ranks_evidence_deterministically() {
        let evidence = vec![
            OwnershipEvidence {
                kind: EvidenceKind::DisplayName,
                detail: "same display name".into(),
                confidence: Confidence::Low,
            },
            OwnershipEvidence {
                kind: EvidenceKind::ProductId,
                detail: "product guid".into(),
                confidence: Confidence::High,
            },
        ];
        let first = assess_candidate(
            r"C:\Program Files\Fixture\config.ini",
            &evidence,
            &ScanIntensity::Safe,
            false,
            false,
            &[],
        );
        let second = assess_candidate(
            r"C:\Program Files\Fixture\config.ini",
            &evidence,
            &ScanIntensity::Safe,
            false,
            false,
            &[],
        );
        assert_eq!(first, second);
        assert_eq!(first.disposition, CandidateDisposition::Candidate);
        assert!(!first.reasons.is_empty());
    }

    #[test]
    fn ownership_policy_never_auto_selects_shared_or_excluded_items() {
        let strong = vec![OwnershipEvidence {
            kind: EvidenceKind::ProductId,
            detail: "product guid".into(),
            confidence: Confidence::High,
        }];
        let shared = assess_candidate(
            r"C:\Program Files\Common Files\shared.dll",
            &strong,
            &ScanIntensity::Advanced,
            false,
            true,
            &[],
        );
        assert_eq!(shared.disposition, CandidateDisposition::ManualReview);
        assert_eq!(shared.reasons, vec![CandidateReason::SharedDependency]);

        let excluded = assess_candidate(
            r"C:\Program Files\Fixture\file.dll",
            &strong,
            &ScanIntensity::Advanced,
            false,
            false,
            &[r"C:\Program Files\Fixture".into()],
        );
        assert_eq!(excluded.disposition, CandidateDisposition::Excluded);
        assert_eq!(excluded.reasons, vec![CandidateReason::CustomExclusion]);
    }

    #[test]
    fn ownership_policy_applies_scan_thresholds() {
        let medium = vec![OwnershipEvidence {
            kind: EvidenceKind::InstallPath,
            detail: "install directory".into(),
            confidence: Confidence::Medium,
        }];
        let safe = assess_candidate(
            r"C:\Program Files\Fixture\file.dll",
            &medium,
            &ScanIntensity::Safe,
            false,
            false,
            &[],
        );
        assert_eq!(safe.disposition, CandidateDisposition::ManualReview);
        assert!(matches!(
            safe.reasons.last(),
            Some(CandidateReason::BelowThreshold {
                highest: Confidence::Medium
            })
        ));
        let moderate = assess_candidate(
            r"C:\Program Files\Fixture\file.dll",
            &medium,
            &ScanIntensity::Moderate,
            false,
            false,
            &[],
        );
        assert_eq!(moderate.disposition, CandidateDisposition::Candidate);
    }

    #[test]
    fn similar_names_require_manual_review() {
        let strong = vec![OwnershipEvidence {
            kind: EvidenceKind::DisplayName,
            detail: "similar display name".into(),
            confidence: Confidence::High,
        }];
        let assessment = assess_candidate(
            r"C:\Program Files\FixtureCopy\file.dll",
            &strong,
            &ScanIntensity::Advanced,
            true,
            false,
            &[],
        );
        assert_eq!(assessment.disposition, CandidateDisposition::ManualReview);
        assert_eq!(assessment.reasons, vec![CandidateReason::SimilarNameOnly]);
    }

    #[test]
    fn protected_roots_are_review_only() {
        assert_eq!(
            evaluate_path(r"C:\Windows\System32\driver.sys", &[]),
            PathDisposition::ReviewOnly(ProtectionReason::WindowsRoot)
        );
        assert_eq!(
            evaluate_path(r"C:\Users\Ada\Documents\important.txt", &[]),
            PathDisposition::ReviewOnly(ProtectionReason::UserDocuments)
        );
        assert_eq!(
            evaluate_path(r"C:\Program Files\Fixture\ leftover.dll", &[]),
            PathDisposition::Candidate
        );
    }

    #[test]
    fn custom_exclusion_matches_children_case_insensitively() {
        assert_eq!(
            evaluate_path(
                r"c:\program files\fixture\file.dll",
                &[r"C:\Program Files\Fixture".into()]
            ),
            PathDisposition::ReviewOnly(ProtectionReason::CustomExclusion)
        );
    }
}
