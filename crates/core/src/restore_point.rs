use serde::{Deserialize, Serialize};

pub const APPLICATION_UNINSTALL_RESTORE_POINT_TYPE: u32 = 1;
pub const BEGIN_SYSTEM_CHANGE_EVENT_TYPE: u32 = 100;

pub const ERROR_BAD_ENVIRONMENT_STATUS: u32 = 10;
pub const ERROR_INVALID_DATA_STATUS: u32 = 13;
pub const ERROR_DISK_FULL_STATUS: u32 = 112;
pub const ERROR_SERVICE_DISABLED_STATUS: u32 = 1058;
pub const ERROR_INTERNAL_ERROR_STATUS: u32 = 1359;
pub const ERROR_TIMEOUT_STATUS: u32 = 1460;
pub const ERROR_MOD_NOT_FOUND_OS_ERROR: u32 = 126;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RestorePointInventoryEntry {
    pub description: String,
    pub restore_point_type: u32,
    pub event_type: u32,
    pub sequence_number: u32,
    pub creation_time: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RestorePointApiReceipt {
    pub sequence_number: i64,
    pub begin_status: u32,
    pub end_status: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestorePointRequestStatus {
    VerifiedNew,
    ReusedExisting,
    RequestedUnverified,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestorePointFailureKind {
    Disabled,
    LowDisk,
    Timeout,
    SafeMode,
    InvalidData,
    Internal,
    UnsupportedOs,
    Unknown,
}

impl std::fmt::Display for RestorePointFailureKind {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Disabled => "system restore disabled",
            Self::LowDisk => "insufficient disk space for system restore",
            Self::Timeout => "system restore timed out",
            Self::SafeMode => "system restore unavailable in safe mode",
            Self::InvalidData => "system restore rejected invalid data",
            Self::Internal => "system restore internal error",
            Self::UnsupportedOs => "system restore unsupported on this operating system",
            Self::Unknown => "unknown system restore failure",
        })
    }
}

pub fn classify_restore_point_status(status: u32) -> RestorePointFailureKind {
    match status {
        ERROR_SERVICE_DISABLED_STATUS => RestorePointFailureKind::Disabled,
        ERROR_DISK_FULL_STATUS => RestorePointFailureKind::LowDisk,
        ERROR_TIMEOUT_STATUS => RestorePointFailureKind::Timeout,
        ERROR_BAD_ENVIRONMENT_STATUS => RestorePointFailureKind::SafeMode,
        ERROR_INVALID_DATA_STATUS => RestorePointFailureKind::InvalidData,
        ERROR_INTERNAL_ERROR_STATUS => RestorePointFailureKind::Internal,
        _ => RestorePointFailureKind::Unknown,
    }
}

pub fn classify_restore_point_os_error(error: u32) -> RestorePointFailureKind {
    if error == ERROR_MOD_NOT_FOUND_OS_ERROR {
        RestorePointFailureKind::UnsupportedOs
    } else {
        RestorePointFailureKind::Unknown
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RestorePointCreationReport {
    pub status: RestorePointRequestStatus,
    pub protection_created: bool,
    pub verified_enumerated: bool,
    pub sequence_number: i64,
    pub begin_status: u32,
    pub end_status: u32,
    pub description: String,
    pub sequence_existed_before: Option<bool>,
    pub exact_match_after: bool,
    pub matched_description: bool,
    pub matched_restore_point_type: bool,
    pub matched_event_type: bool,
    pub before_count: Option<u64>,
    pub after_count: Option<u64>,
    pub enumeration_attempts: u32,
    pub enumeration_error: Option<String>,
}

/// Compare the API-returned sequence with independent System Restore inventory.
///
/// Windows can report ERROR_SUCCESS while silently reusing a restore point
/// created inside the throttling window. A sequence that existed before the
/// request is therefore never accepted as new protection, even when the API
/// call itself succeeded. If either inventory snapshot is unavailable the
/// request remains explicitly unverified rather than being treated as protection.
pub fn assess_restore_point_creation(
    description: &str,
    receipt: RestorePointApiReceipt,
    before: Option<&[RestorePointInventoryEntry]>,
    after: Option<&[RestorePointInventoryEntry]>,
    enumeration_attempts: u32,
    enumeration_error: Option<String>,
) -> RestorePointCreationReport {
    let sequence_existed_before = before.map(|entries| {
        entries
            .iter()
            .any(|entry| i64::from(entry.sequence_number) == receipt.sequence_number)
    });
    let after_match = after.and_then(|entries| {
        entries
            .iter()
            .find(|entry| i64::from(entry.sequence_number) == receipt.sequence_number)
    });
    let matched_description = after_match.is_some_and(|entry| entry.description == description);
    let matched_restore_point_type = after_match
        .is_some_and(|entry| entry.restore_point_type == APPLICATION_UNINSTALL_RESTORE_POINT_TYPE);
    let matched_event_type =
        after_match.is_some_and(|entry| entry.event_type == BEGIN_SYSTEM_CHANGE_EVENT_TYPE);
    let exact_match_after = after_match.is_some()
        && matched_description
        && matched_restore_point_type
        && matched_event_type;

    let status = if sequence_existed_before == Some(true) {
        RestorePointRequestStatus::ReusedExisting
    } else if sequence_existed_before == Some(false) && exact_match_after {
        RestorePointRequestStatus::VerifiedNew
    } else {
        RestorePointRequestStatus::RequestedUnverified
    };
    let protection_created = status == RestorePointRequestStatus::VerifiedNew;

    RestorePointCreationReport {
        status,
        protection_created,
        verified_enumerated: protection_created,
        sequence_number: receipt.sequence_number,
        begin_status: receipt.begin_status,
        end_status: receipt.end_status,
        description: description.into(),
        sequence_existed_before,
        exact_match_after,
        matched_description,
        matched_restore_point_type,
        matched_event_type,
        before_count: before.map(|entries| entries.len() as u64),
        after_count: after.map(|entries| entries.len() as u64),
        enumeration_attempts,
        enumeration_error,
    }
}
