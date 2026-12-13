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

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Module {
    DesktopUninstall,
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
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ScanIntensity {
    Safe,
    Moderate,
    Advanced,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum CleanupTarget {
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
    InstallEntry {
        stable_id: StableInstallId,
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
        stable_hex_digest(encoded.as_bytes())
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
pub enum PrivilegedOperation {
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
    QuarantineFile {
        operation_id: OperationId,
        path: String,
    },
    RestoreQuarantinedFile {
        operation_id: OperationId,
        backup_id: String,
    },
    DeleteApprovedTargets {
        operation_id: OperationId,
    },
    RunVendorUninstaller {
        operation_id: OperationId,
    },
}

impl PrivilegedOperation {
    pub fn operation_id(&self) -> &str {
        match self {
            Self::CreateRestorePoint { operation_id }
            | Self::BackupRegistryKey { operation_id, .. }
            | Self::RestoreRegistryKey { operation_id, .. }
            | Self::QuarantineFile { operation_id, .. }
            | Self::RestoreQuarantinedFile { operation_id, .. }
            | Self::DeleteApprovedTargets { operation_id }
            | Self::RunVendorUninstaller { operation_id } => operation_id,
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
        PrivilegedOperation::QuarantineFile { path, .. } => {
            let normalized = normalize_path(path);
            let approved = request.plan.targets.iter().any(|target| match target {
                CleanupTarget::File { path: approved }
                | CleanupTarget::Directory { path: approved } => {
                    let approved = normalize_path(approved);
                    normalized == approved || normalized.starts_with(&(approved + "\\"))
                }
                _ => false,
            });
            if !approved {
                return Err(PrivilegedRequestError::TargetOutsidePlan);
            }
        }
        PrivilegedOperation::CreateRestorePoint { .. }
        | PrivilegedOperation::RestoreRegistryKey { .. }
        | PrivilegedOperation::RestoreQuarantinedFile { .. }
        | PrivilegedOperation::DeleteApprovedTargets { .. }
        | PrivilegedOperation::RunVendorUninstaller { .. } => {}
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

pub fn evaluate_path(path: &str, custom_exclusions: &[String]) -> PathDisposition {
    let normalized = normalize_path(path);
    if custom_exclusions
        .iter()
        .map(|entry| normalize_path(entry))
        .any(|exclusion| normalized == exclusion || normalized.starts_with(&(exclusion + "\\")))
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
    path.replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

pub fn stable_hex_digest(bytes: &[u8]) -> String {
    // FNV-1a is sufficient for plan invalidation fingerprints; it is not a
    // security boundary and avoids pulling a hashing dependency into core.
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
