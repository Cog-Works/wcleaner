use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DistributionModel {
    MitFreeDistribution,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FeatureArea {
    CoreOfflineWorkflows,
    BackupAndRecovery,
    CatalogDownloads,
    ApplicationUpdates,
    SupportDiagnostics,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LicenseServiceState {
    NotRequired,
    Reachable,
    Outage,
    MissingLicense,
    ExpiredLicense,
    ValidCommercialLicense,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LicensingPolicy {
    pub distribution_model: DistributionModel,
    pub activation_required: bool,
    pub core_offline_workflows_gated: bool,
    pub recovery_gated: bool,
    pub updates_gated: bool,
    pub diagnostics_gated: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EntitlementDecision {
    pub feature: FeatureArea,
    pub service_state: LicenseServiceState,
    pub allowed: bool,
    pub reason: String,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum LicensingError {
    #[error("licensing policy violates the free offline distribution invariant")]
    InvalidPolicy,
}

pub fn licensing_policy() -> LicensingPolicy {
    LicensingPolicy {
        distribution_model: DistributionModel::MitFreeDistribution,
        activation_required: false,
        core_offline_workflows_gated: false,
        recovery_gated: false,
        updates_gated: false,
        diagnostics_gated: false,
    }
}

pub fn validate_policy(policy: &LicensingPolicy) -> Result<(), LicensingError> {
    if policy.distribution_model == DistributionModel::MitFreeDistribution
        && !policy.activation_required
        && !policy.core_offline_workflows_gated
        && !policy.recovery_gated
        && !policy.updates_gated
        && !policy.diagnostics_gated
    {
        Ok(())
    } else {
        Err(LicensingError::InvalidPolicy)
    }
}

pub fn evaluate_entitlement(
    policy: &LicensingPolicy,
    feature: FeatureArea,
    service_state: LicenseServiceState,
) -> Result<EntitlementDecision, LicensingError> {
    validate_policy(policy)?;
    Ok(EntitlementDecision {
        feature,
        service_state,
        allowed: true,
        reason: "MIT free distribution does not gate this feature on activation, expiration, or license-service availability".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn free_distribution_policy_is_valid() {
        validate_policy(&licensing_policy()).unwrap();
    }

    #[test]
    fn gated_free_distribution_policy_is_rejected() {
        let mut policy = licensing_policy();
        policy.updates_gated = true;
        assert_eq!(validate_policy(&policy), Err(LicensingError::InvalidPolicy));
    }

    #[test]
    fn expired_or_missing_license_never_locks_updates_or_offline_recovery() {
        let policy = licensing_policy();
        for state in [
            LicenseServiceState::MissingLicense,
            LicenseServiceState::ExpiredLicense,
        ] {
            for feature in [
                FeatureArea::ApplicationUpdates,
                FeatureArea::CatalogDownloads,
                FeatureArea::BackupAndRecovery,
                FeatureArea::CoreOfflineWorkflows,
            ] {
                let decision = evaluate_entitlement(&policy, feature, state).unwrap();
                assert!(decision.allowed);
            }
        }
    }

    #[test]
    fn license_service_outage_never_locks_offline_features() {
        let policy = licensing_policy();
        for feature in [
            FeatureArea::CoreOfflineWorkflows,
            FeatureArea::BackupAndRecovery,
            FeatureArea::CatalogDownloads,
            FeatureArea::ApplicationUpdates,
            FeatureArea::SupportDiagnostics,
        ] {
            let decision =
                evaluate_entitlement(&policy, feature, LicenseServiceState::Outage).unwrap();
            assert!(decision.allowed);
        }
    }
}
