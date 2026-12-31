//! Store-only capability reduction. The standalone distribution is unchanged.
use wcleaner_core::{CleanupTarget, OperationPlan, PrivilegedOperation};

pub const fn store_channel() -> bool {
    cfg!(feature = "store-channel")
}

const RESTRICTED: &str = "This operation is not available in the Microsoft Store edition. Use Windows' own tools or the standalone WCleaner edition.";

pub fn validate_store_plan(plan: &OperationPlan) -> Result<(), String> {
    if store_channel()
        && plan.targets.iter().any(|target| {
            matches!(
                target,
                CleanupTarget::ServiceAddition { .. }
                    | CleanupTarget::ScheduledTaskAddition { .. }
                    | CleanupTarget::StartupEntryAddition { .. }
                    | CleanupTarget::StartupFolderEntryAddition { .. }
                    | CleanupTarget::MonitoredInstallerCapture { .. }
                    | CleanupTarget::WindowsToolLaunch { .. }
                    | CleanupTarget::InstallEntry {
                        approved_unsigned_sha256: Some(_),
                        ..
                    }
            )
        })
    {
        return Err(RESTRICTED.into());
    }
    Ok(())
}

pub fn validate_store_operation(operation: &PrivilegedOperation) -> Result<(), String> {
    if store_channel()
        && matches!(
            operation,
            PrivilegedOperation::CreateService { .. }
                | PrivilegedOperation::CreateScheduledTask { .. }
                | PrivilegedOperation::AddStartupEntry { .. }
                | PrivilegedOperation::CreateStartupFolderShortcut { .. }
                | PrivilegedOperation::RunMonitoredInstallerCapture { .. }
                | PrivilegedOperation::LaunchWindowsTool { .. }
        )
    {
        return Err(RESTRICTED.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use wcleaner_core::{AccountScope, Module};

    #[test]
    fn store_policy_blocks_new_service_and_allows_reviewed_file_quarantine() {
        let service = PrivilegedOperation::CreateService {
            operation_id: "op".into(),
            service_name: "fixture".into(),
            display_name: "fixture".into(),
            binary_path: r"C:\Fixture\app.exe".into(),
            desired_start_type: 2,
        };
        let file = PrivilegedOperation::QuarantineFile {
            operation_id: "op".into(),
            path: r"C:\Fixture\app.dat".into(),
        };
        assert_eq!(validate_store_operation(&service).is_err(), store_channel());
        assert!(validate_store_operation(&file).is_ok());
        let mut plan = OperationPlan {
            id: "op".into(),
            module: Module::JunkFiles,
            account_scope: AccountScope::Machine,
            scan_intensity: None,
            targets: vec![CleanupTarget::ServiceAddition {
                service_name: "fixture".into(),
                display_name: "fixture".into(),
                binary_path: r"C:\Fixture\app.exe".into(),
                desired_start_type: 2,
            }],
            requested_by_sid: "fixture".into(),
            created_epoch_seconds: 1,
        };
        assert_eq!(validate_store_plan(&plan).is_err(), store_channel());
        plan.targets = vec![CleanupTarget::File {
            path: r"C:\Fixture\app.dat".into(),
        }];
        assert!(validate_store_plan(&plan).is_ok());
    }

    #[test]
    fn store_policy_refuses_unsigned_vendor_override() {
        let hash = "a".repeat(64);
        let binding = crate::VendorExecutableBinding {
            canonical_path: r"C:\Fixture\uninstall.exe".into(),
            sha256: hash.clone(),
            signature_status: "NotSigned".into(),
            signer_thumbprint: None,
            volume_serial_number: 1,
            file_index_high: 0,
            file_index_low: 1,
            size_bytes: 1,
        };
        assert_eq!(
            crate::validate_vendor_executable_trust(&binding, Some(&hash)).is_err(),
            store_channel()
        );
    }

    #[test]
    fn store_policy_blocks_standby_entrypoint() {
        if store_channel() {
            crate::ask_for_admin_once();
            assert!(!crate::standby::asks_once());
            assert!(
                crate::serve_standby("fixture", None)
                    .unwrap_err()
                    .contains("disabled")
            );
        }
    }
}
