//! Production-independent Windows installation-capture primitives.
//!
//! Captured changes are data records containing normalized file/registry identities
//! and process-attribution evidence. The crate deliberately has no dependency on
//! cleanup planning, approval, or privileged-operation workflow types.

mod error;
mod hashes;
mod monitor;
mod paths;
mod processes;
mod records;
mod session;
mod time;
mod tracerpt;
mod types;

pub use error::CaptureError;
pub use hashes::{POST_CAPTURE_FILE_SHA256_METADATA_KEY, attach_post_capture_file_hashes};
pub use monitor::{
    CAPTURE_CONTROL_FILE_NAME, MonitoredInstallerCaptureRequest, capture_monitored_installer,
};
pub use paths::{
    canonical_file_identity, canonical_file_identity_with_volume_map, normalize_path_identity,
    normalize_path_identity_with_volume_map, registry_path_identity, registry_scope_identity,
    relative_path_identity, relative_path_identity_with_volume_map, snapshot_volume_device_map,
};
pub use processes::captured_process_instances;
pub use records::{
    captured_change_records, captured_change_records_with_exclusions,
    captured_change_records_with_options,
};
#[cfg(feature = "test-capture-etw-override")]
pub use session::TEST_CAPTURE_ETW_STATE_ENV;
pub use session::{
    CaptureSession, cancel_capture_session_state, capture_session_state_path,
    inspect_capture_session_state, reconcile_interrupted_capture_session,
};
pub use time::normalized_capture_system_time;
pub use tracerpt::{
    parse_tracerpt_xml, parse_tracerpt_xml_detailed, parse_tracerpt_xml_detailed_with_limit,
};
pub use types::{
    CAPTURE_PROCESS_INCLUDE_METADATA_KEY, CAPTURE_SESSION_STATE_SCHEMA_VERSION, CaptureAttribution,
    CaptureBuffering, CaptureCompleteness, CaptureCompletenessState, CaptureEvent,
    CaptureInstanceCorrelation, CaptureOperation, CaptureProcessInclusionReport,
    CaptureProcessRootResolution, CaptureProcessScopeReport, CaptureProvider,
    CaptureRecordConversion, CaptureRecordConversionOptions, CaptureRecordExclusions,
    CaptureRecordProcessOptions, CaptureRecordProcessScope, CaptureRecordScope, CaptureRecording,
    CaptureResourceLimits, CaptureSessionConfig, CaptureSessionLifecycleEvent,
    CaptureSessionLifecycleKind, CaptureSessionRecovery, CaptureSessionState, CaptureSessionStatus,
    CapturedChangeRecord, CapturedProcessInstance, CapturedTarget, KERNEL_FILE_PROVIDER,
    KERNEL_PROCESS_PROVIDER, KERNEL_REGISTRY_PROVIDER,
    MONITORED_INSTALLER_CAPTURE_BUNDLE_SCHEMA_VERSION, MonitoredInstallerCaptureBundle,
    ParsedCaptureTrace, ProcessInstanceEvidence,
};
