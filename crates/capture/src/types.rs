use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

pub const KERNEL_FILE_PROVIDER: &str = "Microsoft-Windows-Kernel-File";
pub const KERNEL_PROCESS_PROVIDER: &str = "Microsoft-Windows-Kernel-Process";
pub const KERNEL_REGISTRY_PROVIDER: &str = "Microsoft-Windows-Kernel-Registry";
pub const CAPTURE_SESSION_STATE_SCHEMA_VERSION: u32 = 1;

pub const CAPTURE_PROCESS_INCLUDE_METADATA_KEY: &str = "capture_process_include_option";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CaptureOperation {
    Create,
    Modify,
    Rename,
    Delete,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CaptureEvent {
    pub provider: String,
    pub event_id: u32,
    pub system_time: Option<String>,
    pub process_id: Option<u32>,
    pub thread_id: Option<u32>,
    pub task: String,
    pub file_name: Option<String>,
    pub file_key: Option<String>,
    pub file_object: Option<String>,
    pub subject_process_id: Option<u32>,
    pub parent_process_id: Option<u32>,
    pub process_sequence_number: Option<u64>,
    pub parent_process_sequence_number: Option<u64>,
    pub process_create_time: Option<String>,
    pub process_exit_time: Option<String>,
    pub process_token_elevation_type: Option<u32>,
    pub process_token_is_elevated: Option<bool>,
    pub image_name: Option<String>,
    pub status: Option<u32>,
    pub disposition: Option<u32>,
    pub key_object: Option<String>,
    pub base_object: Option<String>,
    pub base_name: Option<String>,
    pub relative_name: Option<String>,
    pub key_name: Option<String>,
    pub value_name: Option<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ParsedCaptureTrace {
    pub events: Vec<CaptureEvent>,
    pub events_lost: u64,
    pub buffers_lost: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CaptureCompletenessState {
    Complete,
    Incomplete,
    RestartBoundaryMissing,
    Cancelled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CaptureCompleteness {
    pub state: CaptureCompletenessState,
    pub events_lost: u64,
    pub buffers_lost: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CaptureBuffering {
    pub buffer_size_kb: Option<u32>,
    pub minimum_buffers: Option<u32>,
    pub maximum_buffers: Option<u32>,
}

impl CaptureBuffering {
    pub const PRODUCTION_DEFAULT_BUFFER_SIZE_KB: u32 = 128;
    pub const PRODUCTION_DEFAULT_MINIMUM_BUFFERS: u32 = 32;
    pub const PRODUCTION_DEFAULT_MAXIMUM_BUFFERS: u32 = 512;

    pub fn system_default() -> Self {
        Self {
            buffer_size_kb: None,
            minimum_buffers: None,
            maximum_buffers: None,
        }
    }
}

impl Default for CaptureBuffering {
    fn default() -> Self {
        Self {
            buffer_size_kb: Some(Self::PRODUCTION_DEFAULT_BUFFER_SIZE_KB),
            minimum_buffers: Some(Self::PRODUCTION_DEFAULT_MINIMUM_BUFFERS),
            maximum_buffers: Some(Self::PRODUCTION_DEFAULT_MAXIMUM_BUFFERS),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CaptureResourceLimits {
    /// Maximum converted tracerpt XML bytes read into memory.
    pub maximum_xml_bytes: u64,
    /// Maximum parsed events retained in memory.
    pub maximum_events: usize,
    /// Maximum combined on-disk bytes across active ETL segments before the
    /// capture is stopped and journalled as resource-limited/cancelled.
    #[serde(default = "default_maximum_etl_bytes")]
    pub maximum_etl_bytes: u64,
    /// Maximum tracerpt conversion-process working-set bytes. This bounds the
    /// conversion process itself rather than only the XML artifact it emits.
    #[serde(default = "default_maximum_conversion_working_set_bytes")]
    pub maximum_conversion_working_set_bytes: u64,
    /// Maximum wall-clock time tracerpt may spend converting before the capture
    /// is stopped and journalled as resource-limited/cancelled.
    #[serde(default = "default_maximum_conversion_milliseconds")]
    pub maximum_conversion_milliseconds: u64,
}

fn default_maximum_etl_bytes() -> u64 {
    512 * 1024 * 1024
}

fn default_maximum_conversion_working_set_bytes() -> u64 {
    512 * 1024 * 1024
}

fn default_maximum_conversion_milliseconds() -> u64 {
    15 * 60 * 1000
}

impl Default for CaptureResourceLimits {
    fn default() -> Self {
        Self {
            maximum_xml_bytes: 128 * 1024 * 1024,
            maximum_events: 1_000_000,
            maximum_etl_bytes: default_maximum_etl_bytes(),
            maximum_conversion_working_set_bytes: default_maximum_conversion_working_set_bytes(),
            maximum_conversion_milliseconds: default_maximum_conversion_milliseconds(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CaptureProvider {
    File,
    Process,
    Registry,
}

impl CaptureProvider {
    pub fn provider_name(self) -> &'static str {
        match self {
            Self::File => KERNEL_FILE_PROVIDER,
            Self::Process => KERNEL_PROCESS_PROVIDER,
            Self::Registry => KERNEL_REGISTRY_PROVIDER,
        }
    }

    pub(crate) fn provider_keywords(self) -> u64 {
        match self {
            // FileName is required for file-key/path identity correlation;
            // Create exposes object-to-path names, while Write/Delete/Rename/
            // CreateNewFile are the mutation evidence consumed by records.rs.
            // The broader FileIO/OperationEnd keywords add cleanup/query/read/
            // operation-end noise that the conservative correlator does not use.
            Self::File => 0x0000_0000_0000_1e90,
            // Process start/stop events carry process lifetime, image, parent,
            // sequence, and token evidence. Thread/image-load/priority/job
            // events are not consumed and dominate unrelated system noise.
            Self::Process => 0x0000_0000_0000_0010,
            // Open/Create/Close maintain key-object identity; DeleteKey,
            // SetValue, and DeleteValue are the mutation evidence consumed by
            // records.rs. Query/enumerate/security/flush events are read-only
            // or unsupported noise for install capture.
            Self::Registry => 0x0000_0000_0000_7301,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CaptureSessionConfig {
    pub session_name: String,
    pub etl_path: PathBuf,
    pub xml_path: PathBuf,
    pub providers: Vec<CaptureProvider>,
    pub buffering: CaptureBuffering,
    #[serde(default)]
    pub resource_limits: CaptureResourceLimits,
}

impl CaptureSessionConfig {
    pub fn file_system(
        session_name: impl Into<String>,
        etl_path: impl Into<PathBuf>,
        xml_path: impl Into<PathBuf>,
    ) -> Self {
        Self {
            session_name: session_name.into(),
            etl_path: etl_path.into(),
            xml_path: xml_path.into(),
            providers: vec![CaptureProvider::File, CaptureProvider::Process],
            buffering: CaptureBuffering::default(),
            resource_limits: CaptureResourceLimits::default(),
        }
    }

    pub fn file_system_and_registry(
        session_name: impl Into<String>,
        etl_path: impl Into<PathBuf>,
        xml_path: impl Into<PathBuf>,
    ) -> Self {
        let mut config = Self::file_system(session_name, etl_path, xml_path);
        config.providers.push(CaptureProvider::Registry);
        config
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CaptureSessionStatus {
    Active,
    Paused,
    Finalized,
    Cancelled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CaptureSessionLifecycleKind {
    Pause,
    Resume,
    /// Terminal event recorded by the resource watchdog when active ETL
    /// artifacts exceed their configured bound. This is data evidence only;
    /// it never authorizes conversion of the partial capture.
    ResourceLimit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CaptureSessionLifecycleEvent {
    pub kind: CaptureSessionLifecycleKind,
    pub epoch_nanoseconds: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CaptureSessionState {
    pub schema_version: u32,
    pub session_name: String,
    pub owner_process_id: u32,
    pub started_epoch_seconds: u64,
    pub status: CaptureSessionStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lifecycle_events: Vec<CaptureSessionLifecycleEvent>,
    /// Kernel-device to namespace mount identity captured before trace start.
    /// Conversion must use this snapshot rather than the machine's parse-time
    /// mounts because captured volumes may be detached or remounted first.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub volume_device_map: BTreeMap<String, String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CaptureSessionRecovery {
    NoState,
    Finalized,
    InterruptedRequiresReconciliation,
    CancelledDiscard,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CaptureVolumeIdentityConflict {
    pub device: String,
    #[serde(alias = "capture_start_mount")]
    pub first_mount: String,
    #[serde(alias = "capture_stop_mount")]
    pub conflicting_mount: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CaptureRecording {
    pub trace: ParsedCaptureTrace,
    pub completeness: CaptureCompleteness,
    pub session_state: CaptureSessionState,
    /// Kernel-device to namespace mount identity conservative across the
    /// capture lifetime. Devices remounted to a conflicting namespace identity
    /// are omitted and reported in `volume_device_map_conflicts` rather than
    /// guessed. Pass this through conversion options when converting
    /// `trace.events`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub volume_device_map: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volume_device_map_conflicts: Vec<CaptureVolumeIdentityConflict>,
    pub trace_bytes: u64,
    pub paused_events_excluded: usize,
}

impl CaptureRecording {
    pub fn record_conversion_options(&self) -> CaptureRecordConversionOptions {
        CaptureRecordConversionOptions {
            volume_device_map: Some(self.volume_device_map.clone()),
            ..CaptureRecordConversionOptions::default()
        }
    }
}

pub const MONITORED_INSTALLER_CAPTURE_BUNDLE_SCHEMA_VERSION: u32 = 1;

/// Serializable handoff from the elevated capture worker back to the
/// unelevated product process. The records remain untrusted capture data;
/// product validation/normalization happens after deserialization.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MonitoredInstallerCaptureBundle {
    pub schema_version: u32,
    pub completeness: CaptureCompleteness,
    pub session_state: CaptureSessionState,
    pub capture_events: usize,
    pub trace_bytes: u64,
    pub paused_events_excluded: usize,
    pub conversion: CaptureRecordConversion,
    pub hashed_file_records: usize,
    pub installer_process_id: u32,
    pub installer_exit_code: Option<i32>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CaptureInstanceCorrelation {
    MissingProcessId,
    NoObservedStart,
    UniqueProcessInstance,
    MissingEventTimestamp,
    OutsideObservedLifetimes,
    AmbiguousOverlappingLifetimes,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CapturedProcessInstance {
    pub process_id: u32,
    pub sequence_number: Option<u64>,
    pub image_path: Option<String>,
    pub image_identity: Option<String>,
    pub started_system_time: String,
    pub ended_system_time: Option<String>,
    pub parent_process_id: Option<u32>,
    pub parent_sequence_number: Option<u64>,
    pub process_token_elevation_type: Option<u32>,
    pub process_token_is_elevated: Option<bool>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProcessInstanceEvidence {
    pub sequence_number: Option<u64>,
    pub image_path: Option<String>,
    pub image_identity: Option<String>,
    pub started_system_time: String,
    pub ended_system_time: Option<String>,
    pub parent_process_id: Option<u32>,
    pub parent_sequence_number: Option<u64>,
    pub process_token_elevation_type: Option<u32>,
    pub process_token_is_elevated: Option<bool>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CaptureAttribution {
    pub process_id: Option<u32>,
    pub correlation: CaptureInstanceCorrelation,
    pub process_instance: Option<ProcessInstanceEvidence>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CapturedTarget {
    File {
        normalized_path: String,
        scoped_relative_path: Option<String>,
    },
    RegistryKey {
        normalized_key_path: String,
        scoped_relative_path: Option<String>,
    },
    RegistryValue {
        normalized_key_path: String,
        value_name: String,
        scoped_relative_path: Option<String>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CapturedChangeRecord {
    pub event_index: usize,
    pub provider_event_id: u32,
    pub provider_task: String,
    pub operation: CaptureOperation,
    pub target: CapturedTarget,
    pub system_time: Option<String>,
    pub source_normalized_path: Option<String>,
    pub attribution: CaptureAttribution,
    pub metadata: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CaptureRecordScope {
    pub file_root: Option<PathBuf>,
    pub registry_root: Option<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CaptureRecordProcessOptions {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include_image_paths: Vec<PathBuf>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CaptureProcessInclusionReport {
    pub configured_image_paths: usize,
    pub matched_process_instances: usize,
    pub matching_records: usize,
    pub additional_scoped_records: usize,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CaptureRecordExclusions {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub file_roots: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub registry_roots: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub process_image_paths: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub process_image_names: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CaptureRecordProcessScope {
    pub root_process_id: u32,
    pub include_descendants: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CaptureProcessRootResolution {
    Resolved,
    NoObservedStart,
    AmbiguousProcessInstances,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CaptureProcessScopeReport {
    pub root_process_id: u32,
    pub include_descendants: bool,
    pub resolution: CaptureProcessRootResolution,
    pub observed_root_instances: usize,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CaptureRecordConversionOptions {
    #[serde(default)]
    pub exclusions: CaptureRecordExclusions,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_scope: Option<CaptureRecordProcessScope>,
    /// Capture-time kernel-device to namespace mount identity. When absent,
    /// conversion conservatively uses the machine's current mounts; callers
    /// converting a `CaptureRecording` should always pass its snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_device_map: Option<BTreeMap<String, String>>,
    /// Also include processes whose executable image is inside the requested
    /// file scope. This is deliberately separate from installer ancestry: it
    /// captures a first post-install application launch without weakening the
    /// default installer-process-tree boundary.
    #[serde(default)]
    pub include_post_install_processes: bool,
    #[serde(default)]
    pub process_options: CaptureRecordProcessOptions,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CaptureRecordConversion {
    pub records: Vec<CapturedChangeRecord>,
    pub input_records: usize,
    pub exclusion_filtered_records: usize,
    pub process_scope_excluded_records: usize,
    /// Successful registry mutation events whose target key path could not be
    /// resolved conservatively. Because the path is unknown, this count is
    /// input-wide and cannot prove whether the mutation belonged to the
    /// requested scope; nonzero means scoped recall may be incomplete even
    /// when kernel capture completeness is complete.
    #[serde(default)]
    pub unresolved_registry_mutation_events: usize,
    /// File mutation events whose namespace identity could not be resolved
    /// conservatively, either because pathless object/file-key correlation was
    /// unavailable or because a kernel device path never mapped to a user
    /// namespace. This count is input-wide and cannot prove scope membership;
    /// nonzero means scoped file recall may be incomplete even when kernel
    /// capture completeness is complete.
    #[serde(default)]
    pub unresolved_file_mutation_events: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_scope: Option<CaptureProcessScopeReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_inclusions: Option<CaptureProcessInclusionReport>,
}
