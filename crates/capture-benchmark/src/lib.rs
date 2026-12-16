use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use wcleaner_scanner::{
    FileSystemSnapshot, FileSystemSnapshotDiff, diff_file_snapshots, snapshot_file_tree,
};

pub const CAPTURE_BENCHMARK_SCHEMA_VERSION: u32 = 1;
pub const KERNEL_FILE_PROVIDER: &str = "Microsoft-Windows-Kernel-File";
pub const KERNEL_PROCESS_PROVIDER: &str = "Microsoft-Windows-Kernel-Process";
pub const KERNEL_REGISTRY_PROVIDER: &str = "Microsoft-Windows-Kernel-Registry";
pub const CAPTURE_SESSION_STATE_SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CaptureMethod {
    SnapshotDiff,
    WindowsEventTracing,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CaptureTargetKind {
    File,
    RegistryKey,
    RegistryValue,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CaptureOperation {
    Create,
    Modify,
    Rename,
    Delete,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProcessRole {
    Installer,
    ChildProcess,
    FirstLaunch,
    Unrelated,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct KnownInstallOperation {
    pub operation_id: String,
    pub target_kind: CaptureTargetKind,
    pub relative_path: String,
    pub operation: CaptureOperation,
    pub process_role: ProcessRole,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CaptureObservation {
    pub method: CaptureMethod,
    pub target_kind: CaptureTargetKind,
    pub observed_path: String,
    pub operation: CaptureOperation,
    pub process_id: Option<u32>,
    pub process_role: ProcessRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_path: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TraceCompleteness {
    Complete,
    EventsDropped { dropped_events: u64 },
    RestartBoundaryMissing,
    AttributionAmbiguous,
    Cancelled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IncompleteTraceFallback {
    NormalizedTraceCandidate,
    RequireSnapshotReconciliation,
    BlockAutomaticReplay,
    DiscardCapture,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CaptureEvaluation {
    pub expected_operations: usize,
    pub matched_operations: usize,
    pub missed_operations: usize,
    pub unrelated_observations: usize,
    pub duplicate_observations: usize,
    pub unattributed_observations: usize,
    pub installer_expected: usize,
    pub installer_attributed: usize,
    pub child_process_expected: usize,
    pub child_process_attributed: usize,
    pub first_launch_expected: usize,
    pub first_launch_attributed: usize,
    pub recall_milli: u64,
    pub precision_milli: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CaptureMethodReport {
    pub method: CaptureMethod,
    pub observations: usize,
    pub evaluation: CaptureEvaluation,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CaptureOverhead {
    pub baseline_wall_clock_millis: u128,
    pub captured_wall_clock_millis: u128,
    pub added_wall_clock_millis: u128,
    pub trace_bytes: u64,
    #[serde(default)]
    pub xml_bytes: u64,
    #[serde(default)]
    pub capture_lifecycle_wall_clock_millis: u128,
    #[serde(default)]
    pub capture_control_and_export_millis: u128,
    pub parsed_events: usize,
    pub registry_events: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CaptureBenchmarkReport {
    pub schema_version: u32,
    pub snapshot: CaptureMethodReport,
    pub event_tracing: CaptureMethodReport,
    pub overhead: CaptureOverhead,
    pub completeness: TraceCompleteness,
    pub fallback: IncompleteTraceFallback,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause_measurement: Option<CapturePauseMeasurement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclusion_measurement: Option<CaptureExclusionMeasurement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifecycle_measurement: Option<CaptureLifecycleMeasurement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub concurrent_noise_measurement: Option<ConcurrentNoiseMeasurement>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ConcurrentNoiseMeasurement {
    pub noise_processes: usize,
    pub noise_process_start_events: usize,
    pub noise_file_observations: usize,
    pub unknown_noise_observations: usize,
    pub unrelated_noise_observations: usize,
    pub install_attributed_noise_observations: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CaptureLifecycleMeasurement {
    pub lifecycle_file_sets: usize,
    pub final_state_operations: usize,
    pub event_rename_observations: usize,
    pub event_renames_with_sources: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CaptureExclusionMeasurement {
    pub excluded_paths: usize,
    pub kernel_events_in_excluded_paths: usize,
    pub kernel_events_after_filtering: usize,
    pub snapshot_observations_in_excluded_paths: usize,
    pub snapshot_observations_after_filtering: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CapturePauseMeasurement {
    pub paused_ranges: usize,
    pub kernel_events_in_paused_ranges: usize,
    pub kernel_events_missing_timestamps: usize,
    pub kernel_events_after_filtering: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapturePauseRange {
    pub started_system_time: String,
    pub ended_system_time: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct KernelFileEvent {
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

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ProcessRoleEvidence {
    pub process_roles: BTreeMap<u32, ProcessRole>,
    pub instance_roles: BTreeMap<(u32, u64), ProcessRole>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ParsedKernelTrace {
    pub events: Vec<KernelFileEvent>,
    pub events_lost: u64,
    pub buffers_lost: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CaptureSessionStatus {
    Active,
    Finalized,
    Cancelled,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct KernelCaptureBuffering {
    pub buffer_size_kb: Option<u32>,
    pub minimum_buffers: Option<u32>,
    pub maximum_buffers: Option<u32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CaptureSessionState {
    pub schema_version: u32,
    pub session_name: String,
    pub owner_process_id: u32,
    pub started_epoch_seconds: u64,
    pub status: CaptureSessionStatus,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CaptureSessionRecovery {
    NoState,
    Finalized,
    InterruptedRequiresSnapshotReconciliation,
    CancelledDiscard,
}

#[derive(Debug, Error)]
pub enum CaptureBenchmarkError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("invalid capture benchmark input: {0}")]
    InvalidInput(String),
    #[error("capture command `{command}` failed: {stderr}")]
    Command { command: String, stderr: String },
    #[error("tracerpt XML could not be parsed: {0}")]
    Xml(String),
}

pub fn incomplete_trace_fallback(completeness: TraceCompleteness) -> IncompleteTraceFallback {
    match completeness {
        TraceCompleteness::Complete => IncompleteTraceFallback::NormalizedTraceCandidate,
        TraceCompleteness::EventsDropped { .. } | TraceCompleteness::RestartBoundaryMissing => {
            IncompleteTraceFallback::RequireSnapshotReconciliation
        }
        TraceCompleteness::AttributionAmbiguous => IncompleteTraceFallback::BlockAutomaticReplay,
        TraceCompleteness::Cancelled => IncompleteTraceFallback::DiscardCapture,
    }
}

pub fn evaluate_capture(
    ground_truth: &[KnownInstallOperation],
    observations: &[CaptureObservation],
) -> CaptureEvaluation {
    let mut used = vec![false; observations.len()];
    let mut evaluation = CaptureEvaluation {
        expected_operations: ground_truth.len(),
        unattributed_observations: observations
            .iter()
            .filter(|observation| observation.process_role == ProcessRole::Unknown)
            .count(),
        ..CaptureEvaluation::default()
    };

    for expected in ground_truth {
        match expected.process_role {
            ProcessRole::Installer => evaluation.installer_expected += 1,
            ProcessRole::ChildProcess => evaluation.child_process_expected += 1,
            ProcessRole::FirstLaunch => evaluation.first_launch_expected += 1,
            _ => {}
        }
        let matched_index = observations
            .iter()
            .enumerate()
            .find(|(index, observation)| {
                !used[*index]
                    && observation.target_kind == expected.target_kind
                    && observation.operation == expected.operation
                    && paths_match(&expected.relative_path, &observation.observed_path)
            });
        if let Some((index, observation)) = matched_index {
            used[index] = true;
            evaluation.matched_operations += 1;
            if observation.process_role == expected.process_role {
                match expected.process_role {
                    ProcessRole::Installer => evaluation.installer_attributed += 1,
                    ProcessRole::ChildProcess => evaluation.child_process_attributed += 1,
                    ProcessRole::FirstLaunch => evaluation.first_launch_attributed += 1,
                    _ => {}
                }
            }
        }
    }
    evaluation.missed_operations = evaluation.expected_operations - evaluation.matched_operations;
    let duplicate_keys = observations
        .iter()
        .map(|observation| {
            (
                normalize_path_identity(&observation.observed_path),
                observation.operation,
                observation.process_role,
            )
        })
        .fold(BTreeMap::new(), |mut counts, key| {
            *counts.entry(key).or_insert(0usize) += 1;
            counts
        });
    evaluation.duplicate_observations = duplicate_keys
        .values()
        .map(|count| count.saturating_sub(1))
        .sum();
    evaluation.unrelated_observations = used
        .iter()
        .enumerate()
        .filter(|(index, was_used)| !*was_used && !is_duplicate_of_prior(observations, *index))
        .count();
    if evaluation.expected_operations > 0 {
        evaluation.recall_milli =
            (evaluation.matched_operations as u64 * 1000) / evaluation.expected_operations as u64;
    }
    let positive_observations = evaluation.matched_operations + evaluation.unrelated_observations;
    if positive_observations > 0 {
        evaluation.precision_milli =
            (evaluation.matched_operations as u64 * 1000) / positive_observations as u64;
    }
    evaluation
}

pub fn snapshot_observations(diff: &FileSystemSnapshotDiff) -> Vec<CaptureObservation> {
    let mut observations = Vec::new();
    for path in &diff.added {
        observations.push(snapshot_observation(path, CaptureOperation::Create));
    }
    for path in &diff.modified {
        observations.push(snapshot_observation(path, CaptureOperation::Modify));
    }
    for path in &diff.removed {
        observations.push(snapshot_observation(path, CaptureOperation::Delete));
    }
    observations
}

pub fn final_state_observations(observations: &[CaptureObservation]) -> Vec<CaptureObservation> {
    let mut expanded = Vec::with_capacity(observations.len());
    for observation in observations {
        if observation.target_kind != CaptureTargetKind::File
            || observation.operation != CaptureOperation::Rename
        {
            expanded.push(observation.clone());
            continue;
        }
        let mut destination_create = observation.clone();
        destination_create.operation = CaptureOperation::Create;
        destination_create.source_path = None;
        expanded.push(destination_create);
        if let Some(source_path) = &observation.source_path {
            let mut source_delete = observation.clone();
            source_delete.operation = CaptureOperation::Delete;
            source_delete.observed_path = source_path.clone();
            source_delete.source_path = None;
            expanded.push(source_delete);
        }
    }
    expanded
}

fn correlated_kernel_file_name(
    event: &KernelFileEvent,
    names_by_file_object: &BTreeMap<String, String>,
    names_by_file_key: &BTreeMap<String, BTreeSet<String>>,
) -> Option<String> {
    event
        .file_object
        .as_deref()
        .and_then(|file_object| names_by_file_object.get(file_object))
        .or_else(|| {
            event
                .file_key
                .as_deref()
                .and_then(|file_key| names_by_file_key.get(file_key))
                .filter(|names| names.len() == 1)
                .and_then(|names| names.iter().next())
        })
        .cloned()
}

struct ProcessInstanceLifetime {
    process_id: u32,
    started_system_time: String,
    ended_system_time: Option<String>,
    role: Option<ProcessRole>,
}

fn process_instance_lifetimes(
    events: &[KernelFileEvent],
    instance_roles: &BTreeMap<(u32, u64), ProcessRole>,
) -> Vec<ProcessInstanceLifetime> {
    let mut starts = Vec::new();
    let mut stops = BTreeMap::new();
    let mut seen_start_instances = BTreeSet::new();
    for (event_index, event) in events.iter().enumerate() {
        if event.provider != KERNEL_PROCESS_PROVIDER || !matches!(event.event_id, 1 | 2) {
            continue;
        }
        let Some(process_id) = event.subject_process_id else {
            continue;
        };
        let exact_process_time = match event.event_id {
            1 => event
                .process_create_time
                .as_deref()
                .and_then(normalized_capture_system_time),
            2 => event
                .process_exit_time
                .as_deref()
                .and_then(normalized_capture_system_time),
            _ => None,
        };
        let Some(system_time) = exact_process_time.or_else(|| {
            event
                .system_time
                .as_deref()
                .and_then(normalized_capture_system_time)
        }) else {
            continue;
        };
        if event.event_id == 1 {
            if event
                .process_sequence_number
                .is_some_and(|sequence| !seen_start_instances.insert((process_id, sequence)))
            {
                continue;
            }
            starts.push((
                process_id,
                event.process_sequence_number,
                system_time,
                event_index,
            ));
        } else if let Some(sequence) = event.process_sequence_number {
            stops.entry((process_id, sequence)).or_insert(system_time);
        }
    }
    starts.sort_by_key(|(process_id, _, system_time, event_index)| {
        (*process_id, system_time.clone(), *event_index)
    });
    let mut lifetimes = Vec::new();
    for (index, (process_id, sequence, started_system_time, _)) in starts.iter().enumerate() {
        let next_start = starts[index + 1..]
            .iter()
            .find(|(next_process_id, _, _, _)| next_process_id == process_id)
            .map(|(_, _, next_started, _)| next_started);
        let stopped = sequence.and_then(|sequence| stops.get(&(*process_id, sequence)));
        let ended_system_time = match (stopped, next_start) {
            (Some(stopped), Some(next_started)) => Some(stopped.min(next_started)),
            (Some(stopped), None) => Some(stopped),
            (None, Some(next_started)) => Some(next_started),
            (None, None) => None,
        };
        if ended_system_time.is_some_and(|ended| ended < started_system_time) {
            continue;
        }
        lifetimes.push(ProcessInstanceLifetime {
            process_id: *process_id,
            started_system_time: started_system_time.clone(),
            ended_system_time: ended_system_time.cloned(),
            role: sequence
                .and_then(|sequence| instance_roles.get(&(*process_id, sequence)).copied()),
        });
    }
    lifetimes
}

fn kernel_event_process_role(
    event: &KernelFileEvent,
    role_evidence: &ProcessRoleEvidence,
    lifetimes: &[ProcessInstanceLifetime],
) -> ProcessRole {
    let Some(process_id) = event.process_id else {
        return ProcessRole::Unknown;
    };
    let process_lifetimes = lifetimes
        .iter()
        .filter(|lifetime| lifetime.process_id == process_id)
        .collect::<Vec<_>>();
    if process_lifetimes.is_empty() {
        return role_evidence
            .process_roles
            .get(&process_id)
            .copied()
            .unwrap_or(ProcessRole::Unknown);
    }
    let Some(system_time) = event
        .system_time
        .as_deref()
        .and_then(normalized_capture_system_time)
    else {
        return ProcessRole::Unknown;
    };
    let matching = process_lifetimes
        .iter()
        .filter(|lifetime| {
            lifetime.started_system_time.as_str() <= system_time.as_str()
                && lifetime
                    .ended_system_time
                    .as_deref()
                    .is_none_or(|stopped| system_time.as_str() <= stopped)
        })
        .collect::<Vec<_>>();
    if matching.len() == 1 {
        matching[0].role.unwrap_or(ProcessRole::Unknown)
    } else {
        ProcessRole::Unknown
    }
}

pub fn kernel_file_observations(
    events: &[KernelFileEvent],
    process_roles: &BTreeMap<u32, ProcessRole>,
    root: &Path,
) -> Vec<CaptureObservation> {
    let role_evidence = ProcessRoleEvidence {
        process_roles: process_roles.clone(),
        instance_roles: BTreeMap::new(),
    };
    kernel_file_observations_with_evidence(events, &role_evidence, root)
}

pub fn kernel_file_observations_with_evidence(
    events: &[KernelFileEvent],
    role_evidence: &ProcessRoleEvidence,
    root: &Path,
) -> Vec<CaptureObservation> {
    let root_identity = normalize_path_identity(&root.display().to_string());
    let lifetimes = process_instance_lifetimes(events, &role_evidence.instance_roles);
    let mut seen = BTreeSet::new();
    let mut observations = Vec::new();
    let mut names_by_file_key: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut names_by_file_object = BTreeMap::new();
    for event in events {
        let correlated_name =
            correlated_kernel_file_name(event, &names_by_file_object, &names_by_file_key);
        let rename_source = (event.task == "RenamePath")
            .then_some(correlated_name.clone())
            .flatten();
        if let (Some(file_object), Some(file_name)) = (&event.file_object, &event.file_name) {
            names_by_file_object.insert(file_object.clone(), file_name.clone());
        }
        if let (Some(file_key), Some(file_name)) = (&event.file_key, &event.file_name) {
            names_by_file_key
                .entry(file_key.clone())
                .or_default()
                .insert(file_name.clone());
        }

        let Some(operation) = kernel_file_operation(event) else {
            continue;
        };
        let write_name = (event.task == "Write" && event.file_name.is_none())
            .then_some(correlated_name)
            .flatten();
        let file_name = event.file_name.as_deref().or(write_name.as_deref());
        let Some(file_name) = file_name else {
            continue;
        };
        let Some(relative_path) = relative_event_path(file_name, &root_identity) else {
            continue;
        };
        if relative_path.is_empty() {
            continue;
        }
        let role = kernel_event_process_role(event, role_evidence, &lifetimes);
        let key = (relative_path.clone(), operation, role);
        if !seen.insert(key) {
            continue;
        }
        // Importing a file from another root does not delete a matching
        // relative path inside this one. Only expand scoped source names.
        let source_path = rename_source
            .and_then(|source| relative_event_path(&source, &root_identity))
            .filter(|relative| !relative.is_empty());
        observations.push(CaptureObservation {
            method: CaptureMethod::WindowsEventTracing,
            target_kind: CaptureTargetKind::File,
            observed_path: relative_path,
            operation,
            process_id: event.process_id,
            process_role: role,
            source_path,
        });
    }
    observations
}

pub fn registry_path_identity(path: &str) -> String {
    let mut identity = path.trim().replace('/', "\\").to_lowercase();
    while identity.contains("\\\\") {
        identity = identity.replace("\\\\", "\\");
    }
    identity = identity.trim_end_matches('\\').to_string();
    for (prefix, replacement) in [
        ("\\registry\\machine\\", "hklm\\"),
        ("\\registry\\machine", "hklm"),
        ("\\registry\\user\\", "hkusers\\"),
        ("\\registry\\user", "hkusers"),
        ("hkey_local_machine\\", "hklm\\"),
        ("hkey_local_machine", "hklm"),
        ("hkey_users\\", "hkusers\\"),
        ("hkey_users", "hkusers"),
    ] {
        if identity == replacement {
            return replacement.trim_end_matches('\\').to_string();
        }
        if let Some(rest) = identity.strip_prefix(prefix) {
            return format!("{}{}", replacement, rest);
        }
    }
    identity
}

pub fn kernel_registry_observations(
    events: &[KernelFileEvent],
    process_roles: &BTreeMap<u32, ProcessRole>,
    root_key: &str,
) -> Vec<CaptureObservation> {
    let role_evidence = ProcessRoleEvidence {
        process_roles: process_roles.clone(),
        instance_roles: BTreeMap::new(),
    };
    kernel_registry_observations_with_evidence(events, &role_evidence, root_key)
}

pub fn kernel_registry_observations_with_evidence(
    events: &[KernelFileEvent],
    role_evidence: &ProcessRoleEvidence,
    root_key: &str,
) -> Vec<CaptureObservation> {
    let lifetimes = process_instance_lifetimes(events, &role_evidence.instance_roles);
    let registry_event_positions = events
        .iter()
        .enumerate()
        .filter(|(_, event)| event.provider == KERNEL_REGISTRY_PROVIDER)
        .map(|(index, _)| index)
        .collect::<Vec<_>>();
    let capture_events = registry_event_positions
        .iter()
        .map(|index| capture_event_from_kernel_event(&events[*index]))
        .collect::<Vec<_>>();
    let records = wcleaner_capture::captured_change_records(
        &capture_events,
        &wcleaner_capture::CaptureRecordScope {
            file_root: None,
            registry_root: Some(root_key.to_string()),
        },
    );
    let mut seen = BTreeSet::new();
    let mut observations = Vec::new();
    for record in records {
        let Some(event_index) = registry_event_positions.get(record.event_index) else {
            continue;
        };
        let event = &events[*event_index];
        let (target_kind, relative_path) = match &record.target {
            wcleaner_capture::CapturedTarget::RegistryKey {
                scoped_relative_path: Some(relative_path),
                ..
            } if !relative_path.is_empty() => {
                (CaptureTargetKind::RegistryKey, relative_path.clone())
            }
            wcleaner_capture::CapturedTarget::RegistryValue {
                scoped_relative_path: Some(relative_path),
                value_name,
                ..
            } => {
                let value_name = value_name.to_lowercase();
                let relative_path = if relative_path.is_empty() {
                    value_name
                } else {
                    format!("{relative_path}\\{value_name}")
                };
                (CaptureTargetKind::RegistryValue, relative_path)
            }
            _ => continue,
        };
        let operation = match record.operation {
            wcleaner_capture::CaptureOperation::Create => CaptureOperation::Create,
            wcleaner_capture::CaptureOperation::Modify => CaptureOperation::Modify,
            wcleaner_capture::CaptureOperation::Rename => CaptureOperation::Rename,
            wcleaner_capture::CaptureOperation::Delete => CaptureOperation::Delete,
        };
        let role = kernel_event_process_role(event, role_evidence, &lifetimes);
        let key = (target_kind, relative_path.clone(), operation, role);
        if !seen.insert(key) {
            continue;
        }
        observations.push(CaptureObservation {
            method: CaptureMethod::WindowsEventTracing,
            target_kind,
            observed_path: relative_path,
            operation,
            process_id: event.process_id,
            process_role: role,
            source_path: None,
        });
    }
    observations
}

pub fn process_ids_with_reuse(events: &[KernelFileEvent]) -> BTreeSet<u32> {
    let mut starts: BTreeMap<u32, Vec<Option<u64>>> = BTreeMap::new();
    for event in events {
        if event.provider != KERNEL_PROCESS_PROVIDER || event.event_id != 1 {
            continue;
        }
        let Some(subject) = event.subject_process_id else {
            continue;
        };
        starts
            .entry(subject)
            .or_default()
            .push(event.process_sequence_number);
    }
    starts
        .into_iter()
        .filter_map(|(process_id, sequences)| {
            let unique_sequences = sequences.iter().flatten().copied().collect::<BTreeSet<_>>();
            (sequences.len() > 1
                && (unique_sequences.len() > 1 || sequences.iter().any(Option::is_none)))
            .then_some(process_id)
        })
        .collect()
}

pub fn infer_process_role_evidence(
    events: &[KernelFileEvent],
    seed_roles: &BTreeMap<u32, ProcessRole>,
    install_root: &Path,
) -> ProcessRoleEvidence {
    let root_identity = normalize_path_identity(&install_root.display().to_string());
    let reused_process_ids = process_ids_with_reuse(events);
    let mut process_starts = BTreeMap::new();
    let mut sequence_process_starts = BTreeMap::new();
    for event in events {
        if event.provider != KERNEL_PROCESS_PROVIDER || event.event_id != 1 {
            continue;
        }
        let Some(subject) = event.subject_process_id else {
            continue;
        };
        if !reused_process_ids.contains(&subject) {
            process_starts.entry(subject).or_insert(event);
        }
        if let Some(sequence) = event.process_sequence_number {
            sequence_process_starts
                .entry((subject, sequence))
                .or_insert(event);
        }
    }
    let script_evidence_process_ids = script_evidence_process_ids(events, &root_identity);
    let mut roles = seed_roles
        .iter()
        .filter(|(process_id, _)| !reused_process_ids.contains(*process_id))
        .map(|(process_id, role)| (*process_id, *role))
        .collect::<BTreeMap<_, _>>();
    let mut instance_roles = BTreeMap::new();
    for event in events {
        if event.provider != KERNEL_PROCESS_PROVIDER || event.event_id != 1 {
            continue;
        }
        let (Some(subject), Some(sequence)) =
            (event.subject_process_id, event.process_sequence_number)
        else {
            continue;
        };
        if let Some(role) = roles.get(&subject) {
            instance_roles.entry((subject, sequence)).or_insert(*role);
        }
    }
    let mut changed = true;
    while changed {
        changed = false;
        for event in events {
            if event.provider != KERNEL_PROCESS_PROVIDER || event.event_id != 1 {
                continue;
            }
            let (Some(subject), Some(parent)) = (event.subject_process_id, event.parent_process_id)
            else {
                continue;
            };
            let subject_instance = event
                .process_sequence_number
                .map(|sequence| (subject, sequence));
            if roles.contains_key(&subject)
                || subject_instance.is_some_and(|instance| instance_roles.contains_key(&instance))
            {
                continue;
            }
            let parent_start = event
                .parent_process_sequence_number
                .and_then(|sequence| sequence_process_starts.get(&(parent, sequence)).copied())
                .or_else(|| {
                    (!reused_process_ids.contains(&parent))
                        .then(|| process_starts.get(&parent).copied())
                        .flatten()
                });
            if parent_start
                .is_some_and(|parent_start| process_token_privilege_differs(event, parent_start))
            {
                continue;
            }
            let image_is_installed = event
                .image_name
                .as_deref()
                .and_then(|image| relative_event_path(image, &root_identity))
                .is_some_and(|relative| !relative.is_empty());
            let image_is_script_interpreter = event
                .image_name
                .as_deref()
                .is_some_and(is_script_interpreter_image);
            let parent_role = event
                .parent_process_sequence_number
                .and_then(|sequence| instance_roles.get(&(parent, sequence)).copied())
                .or_else(|| {
                    (!reused_process_ids.contains(&parent))
                        .then(|| roles.get(&parent).copied())
                        .flatten()
                });
            let inferred = if image_is_installed
                || (image_is_script_interpreter && script_evidence_process_ids.contains(&subject))
            {
                Some(ProcessRole::FirstLaunch)
            } else {
                parent_role.map(|parent_role| match parent_role {
                    ProcessRole::Installer => ProcessRole::ChildProcess,
                    other => other,
                })
            };
            let Some(role) = inferred else {
                continue;
            };
            let mut added = false;
            if let Some(instance) = subject_instance {
                added |= instance_roles.insert(instance, role).is_none();
            }
            if !reused_process_ids.contains(&subject) && !roles.contains_key(&subject) {
                roles.insert(subject, role);
                added = true;
            }
            changed |= added;
        }
    }
    ProcessRoleEvidence {
        process_roles: roles,
        instance_roles,
    }
}

pub fn infer_process_roles(
    events: &[KernelFileEvent],
    seed_roles: &BTreeMap<u32, ProcessRole>,
    install_root: &Path,
) -> BTreeMap<u32, ProcessRole> {
    infer_process_role_evidence(events, seed_roles, install_root).process_roles
}

fn script_evidence_process_ids(events: &[KernelFileEvent], root_identity: &str) -> BTreeSet<u32> {
    events
        .iter()
        .filter(|event| event.provider == KERNEL_FILE_PROVIDER && matches!(event.event_id, 10 | 12))
        .filter_map(|event| {
            let file_name = event.file_name.as_deref()?;
            if !is_script_file_path(file_name)
                || relative_event_path(file_name, root_identity)
                    .is_none_or(|relative| relative.is_empty())
            {
                return None;
            }
            event.process_id
        })
        .collect()
}

fn is_script_file_path(path: &str) -> bool {
    let normalized = path.replace('/', "\\");
    let file_name = normalized
        .trim_end_matches('\\')
        .rsplit('\\')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let Some((_, extension)) = file_name.rsplit_once('.') else {
        return false;
    };
    matches!(
        extension,
        "cmd" | "bat" | "ps1" | "vbs" | "vbe" | "js" | "jse" | "wsf" | "wsh" | "hta"
    )
}

fn process_token_privilege_differs(
    subject_start: &KernelFileEvent,
    parent_start: &KernelFileEvent,
) -> bool {
    (subject_start.process_token_elevation_type.is_some()
        && parent_start.process_token_elevation_type.is_some()
        && subject_start.process_token_elevation_type != parent_start.process_token_elevation_type)
        || (subject_start.process_token_is_elevated.is_some()
            && parent_start.process_token_is_elevated.is_some()
            && subject_start.process_token_is_elevated != parent_start.process_token_is_elevated)
}

fn is_script_interpreter_image(image_name: &str) -> bool {
    let file_name = image_name
        .replace('/', "\\")
        .rsplit('\\')
        .next()
        .unwrap_or(image_name)
        .to_ascii_lowercase();
    matches!(
        file_name.as_str(),
        "cmd.exe" | "powershell.exe" | "pwsh.exe" | "wscript.exe" | "cscript.exe" | "mshta.exe"
    )
}

pub fn parse_tracerpt_xml(xml: &str) -> Result<Vec<KernelFileEvent>, CaptureBenchmarkError> {
    Ok(parse_tracerpt_xml_detailed(xml)?.events)
}

pub fn parse_tracerpt_xml_detailed(xml: &str) -> Result<ParsedKernelTrace, CaptureBenchmarkError> {
    let parsed = wcleaner_capture::parse_tracerpt_xml_detailed(xml)
        .map_err(|error| CaptureBenchmarkError::Xml(error.to_string()))?;
    Ok(ParsedKernelTrace {
        events: parsed
            .events
            .iter()
            .map(kernel_event_from_capture_event)
            .collect(),
        events_lost: parsed.events_lost,
        buffers_lost: parsed.buffers_lost,
    })
}

fn kernel_event_from_capture_event(event: &wcleaner_capture::CaptureEvent) -> KernelFileEvent {
    KernelFileEvent {
        provider: event.provider.clone(),
        event_id: event.event_id,
        system_time: event.system_time.clone(),
        process_id: event.process_id,
        thread_id: event.thread_id,
        task: event.task.clone(),
        file_name: event.file_name.clone(),
        file_key: event.file_key.clone(),
        file_object: event.file_object.clone(),
        subject_process_id: event.subject_process_id,
        parent_process_id: event.parent_process_id,
        process_sequence_number: event.process_sequence_number,
        parent_process_sequence_number: event.parent_process_sequence_number,
        process_create_time: event.process_create_time.clone(),
        process_exit_time: event.process_exit_time.clone(),
        process_token_elevation_type: event.process_token_elevation_type,
        process_token_is_elevated: event.process_token_is_elevated,
        image_name: event.image_name.clone(),
        status: event.status,
        disposition: event.disposition,
        key_object: event.key_object.clone(),
        base_object: event.base_object.clone(),
        base_name: event.base_name.clone(),
        relative_name: event.relative_name.clone(),
        key_name: event.key_name.clone(),
        value_name: event.value_name.clone(),
    }
}

fn capture_event_from_kernel_event(event: &KernelFileEvent) -> wcleaner_capture::CaptureEvent {
    wcleaner_capture::CaptureEvent {
        provider: event.provider.clone(),
        event_id: event.event_id,
        system_time: event.system_time.clone(),
        process_id: event.process_id,
        thread_id: event.thread_id,
        task: event.task.clone(),
        file_name: event.file_name.clone(),
        file_key: event.file_key.clone(),
        file_object: event.file_object.clone(),
        subject_process_id: event.subject_process_id,
        parent_process_id: event.parent_process_id,
        process_sequence_number: event.process_sequence_number,
        parent_process_sequence_number: event.parent_process_sequence_number,
        process_create_time: event.process_create_time.clone(),
        process_exit_time: event.process_exit_time.clone(),
        process_token_elevation_type: event.process_token_elevation_type,
        process_token_is_elevated: event.process_token_is_elevated,
        image_name: event.image_name.clone(),
        status: event.status,
        disposition: event.disposition,
        key_object: event.key_object.clone(),
        base_object: event.base_object.clone(),
        base_name: event.base_name.clone(),
        relative_name: event.relative_name.clone(),
        key_name: event.key_name.clone(),
        value_name: event.value_name.clone(),
    }
}

pub fn capture_session_state_path(etl_path: &Path) -> PathBuf {
    etl_path.with_extension("session-state.json")
}

pub fn write_capture_session_state(
    path: &Path,
    state: &CaptureSessionState,
) -> Result<(), CaptureBenchmarkError> {
    if state.schema_version != CAPTURE_SESSION_STATE_SCHEMA_VERSION
        || state.session_name.trim().is_empty()
    {
        return Err(CaptureBenchmarkError::InvalidInput(
            "capture session state has an unsupported schema or empty session name".into(),
        ));
    }
    validate_session_name(&state.session_name)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, serde_json::to_vec_pretty(state)?)?;
    Ok(())
}

pub fn inspect_capture_session_state(
    path: &Path,
) -> Result<CaptureSessionRecovery, CaptureBenchmarkError> {
    if !path.exists() {
        return Ok(CaptureSessionRecovery::NoState);
    }
    let state: CaptureSessionState = match serde_json::from_slice(&std::fs::read(path)?) {
        Ok(state) => state,
        Err(_) => return Ok(CaptureSessionRecovery::InterruptedRequiresSnapshotReconciliation),
    };
    if state.schema_version != CAPTURE_SESSION_STATE_SCHEMA_VERSION
        || state.session_name.trim().is_empty()
    {
        return Ok(CaptureSessionRecovery::InterruptedRequiresSnapshotReconciliation);
    }
    Ok(match state.status {
        CaptureSessionStatus::Active => {
            CaptureSessionRecovery::InterruptedRequiresSnapshotReconciliation
        }
        CaptureSessionStatus::Finalized => CaptureSessionRecovery::Finalized,
        CaptureSessionStatus::Cancelled => CaptureSessionRecovery::CancelledDiscard,
    })
}

pub fn cancel_capture_session_state(path: &Path) -> Result<bool, CaptureBenchmarkError> {
    if !path.exists() {
        return Ok(false);
    }
    let mut state: CaptureSessionState = serde_json::from_slice(&std::fs::read(path)?)?;
    if state.schema_version != CAPTURE_SESSION_STATE_SCHEMA_VERSION
        || state.session_name.trim().is_empty()
    {
        return Err(CaptureBenchmarkError::InvalidInput(
            "capture session state has an unsupported schema or empty session name".into(),
        ));
    }
    if state.status != CaptureSessionStatus::Active {
        return Ok(false);
    }
    state.status = CaptureSessionStatus::Cancelled;
    write_capture_session_state(path, &state)?;
    Ok(true)
}

fn finalize_capture_session_state(path: &Path) -> Result<(), CaptureBenchmarkError> {
    let mut state: CaptureSessionState = serde_json::from_slice(&std::fs::read(path)?)?;
    if state.schema_version != CAPTURE_SESSION_STATE_SCHEMA_VERSION
        || state.session_name.trim().is_empty()
    {
        return Err(CaptureBenchmarkError::InvalidInput(
            "capture session state has an unsupported schema or empty session name".into(),
        ));
    }
    if state.status != CaptureSessionStatus::Active {
        return Ok(());
    }
    state.status = CaptureSessionStatus::Finalized;
    write_capture_session_state(path, &state)
}

pub fn validate_kernel_capture_buffering(
    buffering: &KernelCaptureBuffering,
) -> Result<(), CaptureBenchmarkError> {
    if buffering.buffer_size_kb == Some(0) {
        return Err(CaptureBenchmarkError::InvalidInput(
            "ETW buffer size must be greater than zero".into(),
        ));
    }
    if buffering.minimum_buffers.is_none() != buffering.maximum_buffers.is_none() {
        return Err(CaptureBenchmarkError::InvalidInput(
            "ETW minimum and maximum buffer counts must be configured together".into(),
        ));
    }
    if let (Some(minimum), Some(maximum)) = (buffering.minimum_buffers, buffering.maximum_buffers)
        && (minimum == 0 || maximum < minimum)
    {
        return Err(CaptureBenchmarkError::InvalidInput(
            "ETW buffer counts must be nonzero and maximum must be at least minimum".into(),
        ));
    }
    Ok(())
}

pub fn capture_kernel_file_events<T, F>(
    session_name: &str,
    etl_path: &Path,
    xml_path: &Path,
    operation: F,
) -> Result<(T, ParsedKernelTrace), CaptureBenchmarkError>
where
    F: FnOnce() -> Result<T, CaptureBenchmarkError>,
{
    capture_kernel_file_events_with_buffering(
        session_name,
        etl_path,
        xml_path,
        KernelCaptureBuffering::default(),
        operation,
    )
}

pub fn capture_kernel_file_events_with_buffering<T, F>(
    session_name: &str,
    etl_path: &Path,
    xml_path: &Path,
    buffering: KernelCaptureBuffering,
    operation: F,
) -> Result<(T, ParsedKernelTrace), CaptureBenchmarkError>
where
    F: FnOnce() -> Result<T, CaptureBenchmarkError>,
{
    let state_path = capture_session_state_path(etl_path);
    capture_kernel_events_with_state(
        session_name,
        etl_path,
        xml_path,
        &state_path,
        &[KERNEL_FILE_PROVIDER, KERNEL_PROCESS_PROVIDER],
        buffering,
        operation,
    )
}

pub fn capture_kernel_file_and_registry_events<T, F>(
    session_name: &str,
    etl_path: &Path,
    xml_path: &Path,
    operation: F,
) -> Result<(T, ParsedKernelTrace), CaptureBenchmarkError>
where
    F: FnOnce() -> Result<T, CaptureBenchmarkError>,
{
    capture_kernel_file_and_registry_events_with_buffering(
        session_name,
        etl_path,
        xml_path,
        KernelCaptureBuffering::default(),
        operation,
    )
}

pub fn capture_kernel_file_and_registry_events_with_buffering<T, F>(
    session_name: &str,
    etl_path: &Path,
    xml_path: &Path,
    buffering: KernelCaptureBuffering,
    operation: F,
) -> Result<(T, ParsedKernelTrace), CaptureBenchmarkError>
where
    F: FnOnce() -> Result<T, CaptureBenchmarkError>,
{
    let state_path = capture_session_state_path(etl_path);
    capture_kernel_events_with_state(
        session_name,
        etl_path,
        xml_path,
        &state_path,
        &[
            KERNEL_FILE_PROVIDER,
            KERNEL_PROCESS_PROVIDER,
            KERNEL_REGISTRY_PROVIDER,
        ],
        buffering,
        operation,
    )
}

pub fn capture_kernel_file_events_with_state<T, F>(
    session_name: &str,
    etl_path: &Path,
    xml_path: &Path,
    state_path: &Path,
    operation: F,
) -> Result<(T, ParsedKernelTrace), CaptureBenchmarkError>
where
    F: FnOnce() -> Result<T, CaptureBenchmarkError>,
{
    capture_kernel_events_with_state(
        session_name,
        etl_path,
        xml_path,
        state_path,
        &[KERNEL_FILE_PROVIDER, KERNEL_PROCESS_PROVIDER],
        KernelCaptureBuffering::default(),
        operation,
    )
}

fn capture_kernel_events_with_state<T, F>(
    session_name: &str,
    etl_path: &Path,
    xml_path: &Path,
    state_path: &Path,
    providers: &[&str],
    buffering: KernelCaptureBuffering,
    operation: F,
) -> Result<(T, ParsedKernelTrace), CaptureBenchmarkError>
where
    F: FnOnce() -> Result<T, CaptureBenchmarkError>,
{
    validate_session_name(session_name)?;
    validate_kernel_capture_buffering(&buffering)?;
    if let Some(parent) = etl_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if let Some(parent) = xml_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let providers_path = etl_path.with_extension("providers.txt");
    std::fs::write(
        &providers_path,
        providers
            .iter()
            .map(|provider| format!("{provider}\n"))
            .collect::<String>(),
    )?;
    write_capture_session_state(
        state_path,
        &CaptureSessionState {
            schema_version: CAPTURE_SESSION_STATE_SCHEMA_VERSION,
            session_name: session_name.into(),
            owner_process_id: std::process::id(),
            started_epoch_seconds: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or_default(),
            status: CaptureSessionStatus::Active,
        },
    )?;
    let mut create_args = vec![
        "create".to_string(),
        "trace".to_string(),
        session_name.to_string(),
        "-pf".to_string(),
        providers_path.display().to_string(),
        "-o".to_string(),
        etl_path.display().to_string(),
    ];
    if let Some(buffer_size) = buffering.buffer_size_kb {
        create_args.push("-bs".into());
        create_args.push(buffer_size.to_string());
    }
    if let (Some(minimum), Some(maximum)) = (buffering.minimum_buffers, buffering.maximum_buffers) {
        create_args.push("-nb".into());
        create_args.push(minimum.to_string());
        create_args.push(maximum.to_string());
    }
    create_args.push("-ets".into());
    let create_arg_refs = create_args.iter().map(String::as_str).collect::<Vec<_>>();
    let create_result = run_command("logman", &create_arg_refs);
    let _ = std::fs::remove_file(&providers_path);
    if let Err(error) = create_result {
        let _ = cancel_capture_session_state(state_path);
        return Err(error);
    }
    let operation_result = operation();
    let stop_result = run_command("logman", &["stop", session_name, "-ets"]);
    let _ = run_command("logman", &["delete", session_name]);
    let capture_result = (|| -> Result<(T, ParsedKernelTrace), CaptureBenchmarkError> {
        let operation_output = operation_result?;
        stop_result?;
        run_command(
            "tracerpt",
            &[
                &etl_path.display().to_string(),
                "-o",
                &xml_path.display().to_string(),
                "-of",
                "XML",
                "-lr",
                "-y",
            ],
        )?;
        let xml = std::fs::read_to_string(xml_path)?;
        let parsed = parse_tracerpt_xml_detailed(&xml)?;
        finalize_capture_session_state(state_path)?;
        Ok((operation_output, parsed))
    })();
    if capture_result.is_err() {
        let _ = cancel_capture_session_state(state_path);
    }
    capture_result
}

pub fn synthetic_ground_truth() -> Vec<KnownInstallOperation> {
    [
        (
            "installer-create-app-dir",
            r"app",
            CaptureOperation::Create,
            ProcessRole::Installer,
        ),
        (
            "installer-create-app",
            r"app\app.exe",
            CaptureOperation::Create,
            ProcessRole::Installer,
        ),
        (
            "installer-write-config",
            r"app\config.ini",
            CaptureOperation::Create,
            ProcessRole::Installer,
        ),
        (
            "installer-copy-first-run",
            r"app\first-run.exe",
            CaptureOperation::Create,
            ProcessRole::Installer,
        ),
        (
            "child-write-state",
            r"app\child-state.dat",
            CaptureOperation::Create,
            ProcessRole::ChildProcess,
        ),
        (
            "grandchild-write-state",
            r"app\grandchild-state.dat",
            CaptureOperation::Create,
            ProcessRole::ChildProcess,
        ),
        (
            "first-create-user-dir",
            r"user",
            CaptureOperation::Create,
            ProcessRole::FirstLaunch,
        ),
        (
            "first-write-user-data",
            r"user\first-run.dat",
            CaptureOperation::Create,
            ProcessRole::FirstLaunch,
        ),
    ]
    .into_iter()
    .map(
        |(operation_id, relative_path, operation, process_role)| KnownInstallOperation {
            operation_id: operation_id.into(),
            target_kind: CaptureTargetKind::File,
            relative_path: relative_path.into(),
            operation,
            process_role,
        },
    )
    .collect()
}

pub fn synthetic_ground_truth_with_bulk(bulk_files: usize) -> Vec<KnownInstallOperation> {
    synthetic_ground_truth_with_bulk_mode(bulk_files, false)
}

pub fn synthetic_ground_truth_with_bulk_mode(
    bulk_files: usize,
    script_first_launch: bool,
) -> Vec<KnownInstallOperation> {
    synthetic_ground_truth_with_bulk_mode_and_lifecycle(bulk_files, script_first_launch, 0)
}

pub fn synthetic_ground_truth_with_bulk_mode_and_lifecycle(
    bulk_files: usize,
    script_first_launch: bool,
    lifecycle_file_sets: usize,
) -> Vec<KnownInstallOperation> {
    let mut operations = synthetic_ground_truth();
    if script_first_launch {
        for operation in &mut operations {
            if operation.relative_path == r"app\first-run.exe" {
                operation.operation_id = "installer-create-first-run-script".into();
                operation.relative_path = r"app\first-run.cmd".into();
            }
        }
    }
    if bulk_files > 0 {
        operations.push(KnownInstallOperation {
            operation_id: "installer-create-bulk-dir".into(),
            target_kind: CaptureTargetKind::File,
            relative_path: r"bulk".into(),
            operation: CaptureOperation::Create,
            process_role: ProcessRole::Installer,
        });
        operations.extend((0..bulk_files).map(|index| KnownInstallOperation {
            operation_id: format!("installer-write-bulk-{index:03}"),
            target_kind: CaptureTargetKind::File,
            relative_path: format!(r"bulk\bulk-{index:03}.dat"),
            operation: CaptureOperation::Create,
            process_role: ProcessRole::Installer,
        }));
    }
    for index in 0..lifecycle_file_sets {
        // A rename is a final-state source deletion plus destination creation.
        for (operation_id, relative_path, operation) in [
            (
                format!("installer-modify-seed-{index:03}"),
                format!(r"seed\modified-{index:03}.dat"),
                CaptureOperation::Modify,
            ),
            (
                format!("installer-delete-seed-{index:03}"),
                format!(r"seed\deleted-{index:03}.dat"),
                CaptureOperation::Delete,
            ),
            (
                format!("installer-delete-rename-source-{index:03}"),
                format!(r"seed\rename-before-{index:03}.dat"),
                CaptureOperation::Delete,
            ),
            (
                format!("installer-create-rename-destination-{index:03}"),
                format!(r"seed\rename-after-{index:03}.dat"),
                CaptureOperation::Create,
            ),
        ] {
            operations.push(KnownInstallOperation {
                operation_id,
                target_kind: CaptureTargetKind::File,
                relative_path,
                operation,
                process_role: ProcessRole::Installer,
            });
        }
    }
    operations
}

pub struct CaptureComparisonInput<'a> {
    pub pause_ranges: &'a [CapturePauseRange],
    pub excluded_paths: &'a [PathBuf],
    pub root: &'a Path,
    pub ground_truth: &'a [KnownInstallOperation],
    pub events: &'a [KernelFileEvent],
    pub process_roles: &'a BTreeMap<u32, ProcessRole>,
    pub baseline_wall_clock_millis: u128,
    pub captured_wall_clock_millis: u128,
    pub trace_bytes: u64,
    pub xml_bytes: u64,
    pub capture_lifecycle_wall_clock_millis: u128,
    pub completeness: TraceCompleteness,
    pub before_snapshot: Option<&'a FileSystemSnapshot>,
    pub lifecycle_file_sets: usize,
}

pub fn compare_snapshot_with_events(input: CaptureComparisonInput<'_>) -> CaptureBenchmarkReport {
    let after = snapshot_file_tree(input.root, 100_000);
    let empty = FileSystemSnapshot::default();
    let before = input.before_snapshot.unwrap_or(&empty);
    let diff = diff_file_snapshots(before, &after);
    let unfiltered_snapshot_observations = snapshot_observations(&diff);
    let snapshot_excluded_count = unfiltered_snapshot_observations
        .iter()
        .filter(|observation| {
            path_is_excluded_observation(
                &observation.observed_path,
                input.root,
                input.excluded_paths,
            )
        })
        .count();
    let snapshot_observations = unfiltered_snapshot_observations
        .into_iter()
        .filter(|observation| {
            !path_is_excluded_observation(
                &observation.observed_path,
                input.root,
                input.excluded_paths,
            )
        })
        .collect::<Vec<_>>();
    let mut exclusion_filtered_events = Vec::new();
    let mut excluded_event_count = 0usize;
    if !input.excluded_paths.is_empty() {
        for event in input.events {
            if event_is_in_excluded_path(event, input.excluded_paths) {
                excluded_event_count += 1;
            } else {
                exclusion_filtered_events.push(event.clone());
            }
        }
    }
    let events_before_pause = if input.excluded_paths.is_empty() {
        input.events
    } else {
        exclusion_filtered_events.as_slice()
    };
    let exclusion_measurement =
        (!input.excluded_paths.is_empty()).then_some(CaptureExclusionMeasurement {
            excluded_paths: input.excluded_paths.len(),
            kernel_events_in_excluded_paths: excluded_event_count,
            kernel_events_after_filtering: events_before_pause.len(),
            snapshot_observations_in_excluded_paths: snapshot_excluded_count,
            snapshot_observations_after_filtering: snapshot_observations.len(),
        });
    let mut filtered_events = Vec::new();
    let mut paused_event_count = 0usize;
    let mut missing_timestamp_count = 0usize;
    if !input.pause_ranges.is_empty() {
        for event in events_before_pause {
            if event.system_time.is_none() {
                missing_timestamp_count += 1;
                filtered_events.push(event.clone());
            } else if event_is_in_pause_range(event, input.pause_ranges) {
                paused_event_count += 1;
            } else {
                filtered_events.push(event.clone());
            }
        }
    }
    let events = if input.pause_ranges.is_empty() {
        events_before_pause
    } else {
        filtered_events.as_slice()
    };
    let pause_measurement = (!input.pause_ranges.is_empty()).then_some(CapturePauseMeasurement {
        paused_ranges: input.pause_ranges.len(),
        kernel_events_in_paused_ranges: paused_event_count,
        kernel_events_missing_timestamps: missing_timestamp_count,
        kernel_events_after_filtering: events.len(),
    });
    let role_evidence = infer_process_role_evidence(events, input.process_roles, input.root);
    let event_observations =
        kernel_file_observations_with_evidence(events, &role_evidence, input.root);
    let concurrent_noise_measurement =
        concurrent_noise_measurement(events, &event_observations, input.root);
    let event_final_state_observations = final_state_observations(&event_observations);
    let lifecycle_measurement =
        (input.lifecycle_file_sets > 0).then_some(CaptureLifecycleMeasurement {
            lifecycle_file_sets: input.lifecycle_file_sets,
            final_state_operations: input.lifecycle_file_sets.saturating_mul(4),
            event_rename_observations: event_observations
                .iter()
                .filter(|observation| observation.operation == CaptureOperation::Rename)
                .count(),
            event_renames_with_sources: event_observations
                .iter()
                .filter(|observation| {
                    observation.operation == CaptureOperation::Rename
                        && observation.source_path.is_some()
                })
                .count(),
        });
    let snapshot_evaluation = evaluate_capture(input.ground_truth, &snapshot_observations);
    let event_evaluation = evaluate_capture(input.ground_truth, &event_final_state_observations);
    // A finalized ETW session with zero reported drops can still omit known work
    // or misidentify its author. Never promote those measurements to candidates.
    // Retain cancellation, restart and drop handling from the session itself.
    let completeness = if input.completeness == TraceCompleteness::Complete
        && (event_evaluation.missed_operations > 0
            || event_evaluation.installer_attributed < event_evaluation.installer_expected
            || event_evaluation.child_process_attributed < event_evaluation.child_process_expected
            || event_evaluation.first_launch_attributed < event_evaluation.first_launch_expected
            || concurrent_noise_measurement
                .as_ref()
                .is_some_and(|noise| noise.install_attributed_noise_observations > 0))
    {
        TraceCompleteness::AttributionAmbiguous
    } else {
        input.completeness
    };
    CaptureBenchmarkReport {
        schema_version: CAPTURE_BENCHMARK_SCHEMA_VERSION,
        snapshot: CaptureMethodReport {
            method: CaptureMethod::SnapshotDiff,
            observations: snapshot_observations.len(),
            evaluation: snapshot_evaluation,
        },
        event_tracing: CaptureMethodReport {
            method: CaptureMethod::WindowsEventTracing,
            observations: event_final_state_observations.len(),
            evaluation: event_evaluation,
        },
        overhead: CaptureOverhead {
            baseline_wall_clock_millis: input.baseline_wall_clock_millis,
            captured_wall_clock_millis: input.captured_wall_clock_millis,
            added_wall_clock_millis: input
                .captured_wall_clock_millis
                .saturating_sub(input.baseline_wall_clock_millis),
            trace_bytes: input.trace_bytes,
            xml_bytes: input.xml_bytes,
            capture_lifecycle_wall_clock_millis: input.capture_lifecycle_wall_clock_millis,
            capture_control_and_export_millis: input
                .capture_lifecycle_wall_clock_millis
                .saturating_sub(input.captured_wall_clock_millis),
            parsed_events: input.events.len(),
            registry_events: input
                .events
                .iter()
                .filter(|event| event.provider == KERNEL_REGISTRY_PROVIDER)
                .count(),
        },
        completeness,
        fallback: incomplete_trace_fallback(completeness),
        pause_measurement,
        exclusion_measurement,
        lifecycle_measurement,
        concurrent_noise_measurement,
    }
}

fn concurrent_noise_measurement(
    events: &[KernelFileEvent],
    observations: &[CaptureObservation],
    root: &Path,
) -> Option<ConcurrentNoiseMeasurement> {
    let root_identity = normalize_path_identity(&root.display().to_string());
    let noise_process_ids = events
        .iter()
        .filter(|event| event_targets_synthetic_noise(event, &root_identity))
        .filter_map(|event| event.process_id)
        .collect::<BTreeSet<_>>();
    if noise_process_ids.is_empty() {
        return None;
    }
    let noise_process_start_events = events
        .iter()
        .filter(|event| {
            event.provider == KERNEL_PROCESS_PROVIDER
                && event.event_id == 1
                && event
                    .subject_process_id
                    .is_some_and(|process_id| noise_process_ids.contains(&process_id))
        })
        .count();
    let noise_observations = observations
        .iter()
        .filter(|observation| {
            is_synthetic_noise_path(&observation.observed_path)
                && observation
                    .process_id
                    .is_some_and(|process_id| noise_process_ids.contains(&process_id))
        })
        .collect::<Vec<_>>();
    Some(ConcurrentNoiseMeasurement {
        noise_processes: noise_process_ids.len(),
        noise_process_start_events,
        noise_file_observations: noise_observations.len(),
        unknown_noise_observations: noise_observations
            .iter()
            .filter(|observation| observation.process_role == ProcessRole::Unknown)
            .count(),
        unrelated_noise_observations: noise_observations
            .iter()
            .filter(|observation| observation.process_role == ProcessRole::Unrelated)
            .count(),
        install_attributed_noise_observations: noise_observations
            .iter()
            .filter(|observation| {
                matches!(
                    observation.process_role,
                    ProcessRole::Installer | ProcessRole::ChildProcess | ProcessRole::FirstLaunch
                )
            })
            .count(),
    })
}

fn event_targets_synthetic_noise(event: &KernelFileEvent, root_identity: &str) -> bool {
    event.provider == KERNEL_FILE_PROVIDER
        && event
            .file_name
            .as_deref()
            .and_then(|file_name| relative_event_path(file_name, root_identity))
            .is_some_and(|relative| is_synthetic_noise_path(&relative))
}

fn is_synthetic_noise_path(relative: &str) -> bool {
    let normalized = normalize_path_identity(relative);
    normalized == "noise" || normalized.starts_with("noise\\")
}

fn event_is_in_excluded_path(event: &KernelFileEvent, excluded_paths: &[PathBuf]) -> bool {
    event
        .file_name
        .as_deref()
        .is_some_and(|file_name| path_is_excluded(file_name, excluded_paths))
}

fn path_is_excluded(file_name: &str, excluded_paths: &[PathBuf]) -> bool {
    let event_path = normalize_path_identity(file_name);
    excluded_paths.iter().any(|path| {
        let excluded = normalize_path_identity(&path.display().to_string());
        let excluded = excluded.trim_end_matches('\\');
        !excluded.is_empty()
            && (event_path == excluded
                || event_path
                    .strip_prefix(excluded)
                    .is_some_and(|suffix| suffix.starts_with('\\')))
    })
}

fn path_is_excluded_observation(
    observed_path: &str,
    root: &Path,
    excluded_paths: &[PathBuf],
) -> bool {
    let observed = normalize_path_identity(observed_path);
    let root_identity = normalize_path_identity(&root.display().to_string());
    excluded_paths.iter().any(|path| {
        let excluded = normalize_path_identity(&path.display().to_string());
        let Some(relative_exclusion) = relative_event_path(&excluded, &root_identity) else {
            return false;
        };
        relative_exclusion.is_empty()
            || observed == relative_exclusion
            || observed
                .strip_prefix(&relative_exclusion)
                .is_some_and(|suffix| suffix.starts_with('\\'))
    })
}

fn normalized_capture_system_time(value: &str) -> Option<String> {
    if value.len() < 19 || value.as_bytes().get(10) != Some(&b'T') {
        return None;
    }
    let date_time = &value[..19];
    let rest = &value[19..];
    let fraction = if let Some(fraction) = rest.strip_suffix("+00:00") {
        fraction.strip_prefix('.')?
    } else {
        rest.strip_suffix('Z')?.strip_prefix('.')?
    };
    if fraction.is_empty()
        || fraction.len() > 9
        || !fraction.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let mut normalized_fraction = fraction.to_string();
    while normalized_fraction.len() < 9 {
        normalized_fraction.push('0');
    }
    Some(format!("{date_time}.{normalized_fraction}+00:00"))
}

fn event_is_in_pause_range(event: &KernelFileEvent, ranges: &[CapturePauseRange]) -> bool {
    let Some(system_time) = event
        .system_time
        .as_deref()
        .and_then(normalized_capture_system_time)
    else {
        return false;
    };
    ranges.iter().any(|range| {
        let Some(started) = normalized_capture_system_time(&range.started_system_time) else {
            return false;
        };
        let Some(ended) = normalized_capture_system_time(&range.ended_system_time) else {
            return false;
        };
        started.as_str() <= system_time.as_str() && system_time.as_str() <= ended.as_str()
    })
}

pub fn format_capture_system_time(time: SystemTime) -> String {
    let duration = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let total_seconds = duration.as_secs() as i64;
    let nanoseconds = duration.subsec_nanos();
    let days = total_seconds.div_euclid(86_400);
    let seconds_of_day = total_seconds.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    if month <= 2 {
        year += 1;
    }
    let hour = seconds_of_day / 3_600;
    let minute = seconds_of_day % 3_600 / 60;
    let second = seconds_of_day % 60;
    format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{nanoseconds:09}+00:00"
    )
}

pub fn measure_wall_clock<T, F>(operation: F) -> (u128, Result<T, CaptureBenchmarkError>)
where
    F: FnOnce() -> Result<T, CaptureBenchmarkError>,
{
    let started = Instant::now();
    let result = operation();
    (started.elapsed().as_millis(), result)
}

fn snapshot_observation(path: &str, operation: CaptureOperation) -> CaptureObservation {
    CaptureObservation {
        method: CaptureMethod::SnapshotDiff,
        target_kind: CaptureTargetKind::File,
        observed_path: path.into(),
        operation,
        process_id: None,
        process_role: ProcessRole::Unknown,
        source_path: None,
    }
}

fn kernel_file_operation(event: &KernelFileEvent) -> Option<CaptureOperation> {
    match (event.event_id, event.task.as_str()) {
        (30, _) => Some(CaptureOperation::Create),
        (16, _) | (17, _) => Some(CaptureOperation::Modify),
        (_, "Rename") | (_, "RenamePath") => Some(CaptureOperation::Rename),
        (_, "Delete") | (_, "DeleteFile") | (_, "DeletePath") => Some(CaptureOperation::Delete),
        _ => None,
    }
}

fn is_duplicate_of_prior(observations: &[CaptureObservation], index: usize) -> bool {
    let current = &observations[index];
    observations[..index].iter().any(|prior| {
        prior.operation == current.operation
            && prior.process_role == current.process_role
            && paths_match(&prior.observed_path, &current.observed_path)
    })
}

fn paths_match(expected: &str, observed: &str) -> bool {
    // Snapshot and scoped ETW paths are relative. An unrelated nested path
    // ending in the same components is not a match. Legacy absolute trace
    // observations may carry a full device/drive prefix.
    let absolute = observed.starts_with(['\\', '/'])
        || (observed.as_bytes().get(1) == Some(&b':')
            && matches!(observed.as_bytes().get(2), Some(b'\\' | b'/')));
    let expected = normalize_path_identity(expected);
    let observed = normalize_path_identity(observed);
    expected == observed
        || (absolute && !expected.is_empty() && observed.ends_with(&format!("\\{expected}")))
}

fn relative_event_path(path: &str, root_identity: &str) -> Option<String> {
    let normalized = normalize_path_identity(path);
    if normalized == root_identity {
        return Some(String::new());
    }
    normalized
        .strip_prefix(root_identity)
        .and_then(|rest| rest.strip_prefix('\\'))
        .map(str::to_string)
}

fn volume_device_map() -> &'static BTreeMap<String, String> {
    static MAP: OnceLock<BTreeMap<String, String>> = OnceLock::new();
    MAP.get_or_init(build_volume_device_map)
}

#[cfg(windows)]
fn build_volume_device_map() -> BTreeMap<String, String> {
    use windows_sys::Win32::Storage::FileSystem::{GetLogicalDrives, QueryDosDeviceW};

    let mut result = BTreeMap::new();
    // SAFETY: GetLogicalDrives has no pointer inputs and returns a bit mask.
    let drives = unsafe { GetLogicalDrives() };
    for index in 0..26u32 {
        if drives & (1 << index) == 0 {
            continue;
        }
        let letter = (b'A' + index as u8) as char;
        let drive = format!("{letter}:");
        let drive_wide = drive.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
        let mut target = vec![0u16; 1024];
        // SAFETY: `drive_wide` is a valid null-terminated input string and
        // `target` is a valid writable buffer for the supplied element count.
        let length = unsafe { QueryDosDeviceW(drive_wide.as_ptr(), target.as_mut_ptr(), 1024) };
        if length == 0 || length as usize > target.len() {
            continue;
        }
        let raw = &target[..length as usize];
        let end = raw.iter().position(|unit| *unit == 0).unwrap_or(raw.len());
        let device = String::from_utf16_lossy(&raw[..end])
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        if !device.is_empty() {
            result.insert(device, format!("{}:", letter.to_ascii_lowercase()));
        }
    }
    result
}

#[cfg(not(windows))]
fn build_volume_device_map() -> BTreeMap<String, String> {
    BTreeMap::new()
}

fn normalize_path_identity(path: &str) -> String {
    let mut normalized = path.replace('/', "\\").to_ascii_lowercase();
    if let Some(rest) = normalized.strip_prefix("\\\\?\\") {
        normalized = rest.to_string();
    }
    if normalized.starts_with("\\device\\harddiskvolume") {
        for (device, drive) in volume_device_map() {
            let Some(rest) = normalized.strip_prefix(device) else {
                continue;
            };
            if rest.is_empty() || rest.starts_with('\\') {
                normalized = format!("{drive}{rest}");
                break;
            }
        }
    }
    normalized.trim_matches('\\').to_string()
}

fn validate_session_name(session_name: &str) -> Result<(), CaptureBenchmarkError> {
    if session_name.len() > 64
        || session_name.is_empty()
        || !session_name
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
    {
        return Err(CaptureBenchmarkError::InvalidInput(
            "ETW session name must be 1-64 ASCII alphanumeric, dash, or underscore characters"
                .into(),
        ));
    }
    Ok(())
}

fn run_command(program: &str, args: &[&str]) -> Result<(), CaptureBenchmarkError> {
    let output = Command::new(program).args(args).output()?;
    if output.status.success() {
        return Ok(());
    }
    Err(CaptureBenchmarkError::Command {
        command: format!("{program} {}", args.join(" ")),
        stderr: String::from_utf8_lossy(&output.stderr).trim().into(),
    })
}

pub fn synthetic_paths(root: &Path) -> (PathBuf, PathBuf) {
    (root.join("capture.etl"), root.join("capture-events.xml"))
}

#[cfg(test)]
mod tests {
    use super::*;

    // The synthetic XML names a device, not the host's C: drive. Device
    // numbers are machine-specific and unmapped devices must stay distinct.
    fn fixture_device_root() -> &'static Path {
        Path::new(r"\Device\HarddiskVolume3\Fixture")
    }

    fn truth() -> Vec<KnownInstallOperation> {
        vec![
            KnownInstallOperation {
                operation_id: "install".into(),
                target_kind: CaptureTargetKind::File,
                relative_path: r"app\app.exe".into(),
                operation: CaptureOperation::Create,
                process_role: ProcessRole::Installer,
            },
            KnownInstallOperation {
                operation_id: "first".into(),
                target_kind: CaptureTargetKind::File,
                relative_path: r"user\first.dat".into(),
                operation: CaptureOperation::Create,
                process_role: ProcessRole::FirstLaunch,
            },
        ]
    }

    #[test]
    fn evaluation_counts_missed_unrelated_duplicates_and_role_attribution() {
        let observations = vec![
            CaptureObservation {
                method: CaptureMethod::WindowsEventTracing,
                target_kind: CaptureTargetKind::File,
                observed_path: r"\Device\HarddiskVolume3\Fixture\app\app.exe".into(),
                operation: CaptureOperation::Create,
                process_id: Some(1),
                process_role: ProcessRole::Installer,
                source_path: None,
            },
            CaptureObservation {
                method: CaptureMethod::WindowsEventTracing,
                target_kind: CaptureTargetKind::File,
                observed_path: r"noise\background.tmp".into(),
                operation: CaptureOperation::Create,
                process_id: Some(2),
                process_role: ProcessRole::Unrelated,
                source_path: None,
            },
        ];
        let evaluation = evaluate_capture(&truth(), &observations);
        assert_eq!(evaluation.matched_operations, 1);
        assert_eq!(evaluation.missed_operations, 1);
        assert_eq!(evaluation.unrelated_observations, 1);
        assert_eq!(evaluation.first_launch_expected, 1);
        assert_eq!(evaluation.first_launch_attributed, 0);
        assert_eq!(evaluation.recall_milli, 500);
    }

    #[test]
    fn zero_drops_do_not_override_missing_roles_or_misattributed_noise() {
        let directory = tempfile::tempdir().unwrap();
        let create = |relative: &str, pid| KernelFileEvent {
            provider: KERNEL_FILE_PROVIDER.into(),
            event_id: 30,
            process_id: Some(pid),
            file_name: Some(directory.path().join(relative).display().to_string()),
            ..KernelFileEvent::default()
        };
        let mut expected = truth();
        expected.push(KnownInstallOperation {
            operation_id: "child".into(),
            target_kind: CaptureTargetKind::File,
            relative_path: "app/child-state.dat".into(),
            operation: CaptureOperation::Create,
            process_role: ProcessRole::ChildProcess,
        });
        let roles = BTreeMap::from([
            (1, ProcessRole::Installer),
            (2, ProcessRole::FirstLaunch),
            (3, ProcessRole::ChildProcess),
        ]);
        let measure = |events: &[KernelFileEvent], completeness| {
            compare_snapshot_with_events(CaptureComparisonInput {
                pause_ranges: &[],
                excluded_paths: &[],
                root: directory.path(),
                ground_truth: &expected,
                events,
                process_roles: &roles,
                baseline_wall_clock_millis: 0,
                captured_wall_clock_millis: 0,
                trace_bytes: 0,
                xml_bytes: 0,
                capture_lifecycle_wall_clock_millis: 0,
                completeness,
                before_snapshot: None,
                lifecycle_file_sets: 0,
            })
        };
        let events = [
            create("app/app.exe", 1),
            create("user/first.dat", 2),
            create("app/child-state.dat", 3),
            create("noise/background.tmp", 4),
            // Merely inspecting a noise file must not turn the installer's
            // unrelated writes to the application directory into noise.
            KernelFileEvent {
                event_id: 12,
                task: "Create".into(),
                ..create("noise/background.tmp", 1)
            },
        ];
        let control = measure(&events, TraceCompleteness::Complete);
        assert_eq!(control.event_tracing.evaluation.matched_operations, 3);
        assert_eq!(control.event_tracing.evaluation.unrelated_observations, 1);
        assert_eq!(
            control.fallback,
            IncompleteTraceFallback::NormalizedTraceCandidate
        );
        for (index, replacement) in [
            (0, create("other/app/app.exe", 1)),
            (0, create("app/app.exe", 4)),
            (1, create("user/first.dat", 3)),
            (2, create("app/child-state.dat", 1)),
            (3, create("noise/background.tmp", 1)),
        ] {
            let mut changed = events.clone();
            changed[index] = replacement;
            let report = measure(&changed, TraceCompleteness::Complete);
            assert_eq!(report.completeness, TraceCompleteness::AttributionAmbiguous);
            assert_eq!(
                report.fallback,
                IncompleteTraceFallback::BlockAutomaticReplay
            );
        }
        for status in [
            TraceCompleteness::Cancelled,
            TraceCompleteness::RestartBoundaryMissing,
            TraceCompleteness::EventsDropped { dropped_events: 7 },
        ] {
            let report = measure(&[], status);
            assert_eq!(report.completeness, status);
            assert_eq!(report.fallback, incomplete_trace_fallback(status));
        }
    }

    #[test]
    fn external_rename_source_cannot_satisfy_a_matching_in_scope_delete() {
        let root = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let events = [
            KernelFileEvent {
                provider: KERNEL_FILE_PROVIDER.into(),
                event_id: 12,
                file_object: Some("file".into()),
                file_name: Some(other.path().join("seed/before.txt").display().to_string()),
                ..KernelFileEvent::default()
            },
            KernelFileEvent {
                provider: KERNEL_FILE_PROVIDER.into(),
                event_id: 27,
                task: "RenamePath".into(),
                process_id: Some(1),
                file_object: Some("file".into()),
                file_name: Some(root.path().join("seed/after.txt").display().to_string()),
                ..KernelFileEvent::default()
            },
        ];
        let expected = [
            ("seed/before.txt", CaptureOperation::Delete),
            ("seed/after.txt", CaptureOperation::Create),
        ]
        .map(|(name, operation)| KnownInstallOperation {
            operation_id: name.into(),
            target_kind: CaptureTargetKind::File,
            relative_path: name.into(),
            operation,
            process_role: ProcessRole::Installer,
        });
        let report = compare_snapshot_with_events(CaptureComparisonInput {
            pause_ranges: &[],
            excluded_paths: &[],
            root: root.path(),
            ground_truth: &expected,
            events: &events,
            process_roles: &BTreeMap::from([(1, ProcessRole::Installer)]),
            baseline_wall_clock_millis: 0,
            captured_wall_clock_millis: 0,
            trace_bytes: 0,
            xml_bytes: 0,
            capture_lifecycle_wall_clock_millis: 0,
            completeness: TraceCompleteness::Complete,
            before_snapshot: None,
            lifecycle_file_sets: 1,
        });
        assert_eq!(report.event_tracing.evaluation.matched_operations, 1);
        assert_eq!(report.event_tracing.evaluation.missed_operations, 1);
        assert_eq!(
            report
                .lifecycle_measurement
                .unwrap()
                .event_renames_with_sources,
            0
        );
        assert_eq!(
            report.fallback,
            IncompleteTraceFallback::BlockAutomaticReplay
        );
    }

    #[test]
    fn concurrent_noise_measurement_separates_noise_attribution_roles() {
        let root = Path::new(r"C:\Fixture");
        let events = vec![KernelFileEvent {
            provider: KERNEL_FILE_PROVIDER.into(),
            process_id: Some(77),
            file_name: Some(r"C:\Fixture\noise\background.tmp".into()),
            ..KernelFileEvent::default()
        }];
        let observation = |process_id, process_role| CaptureObservation {
            method: CaptureMethod::WindowsEventTracing,
            target_kind: CaptureTargetKind::File,
            observed_path: r"noise\background.tmp".into(),
            operation: CaptureOperation::Create,
            process_id: Some(process_id),
            process_role,
            source_path: None,
        };
        let observations = vec![
            observation(77, ProcessRole::Unknown),
            observation(77, ProcessRole::Unrelated),
            observation(77, ProcessRole::ChildProcess),
            observation(78, ProcessRole::Installer),
        ];
        let measurement = concurrent_noise_measurement(&events, &observations, root).unwrap();
        assert_eq!(measurement.noise_processes, 1);
        assert_eq!(measurement.noise_process_start_events, 0);
        assert_eq!(measurement.noise_file_observations, 3);
        assert_eq!(measurement.unknown_noise_observations, 1);
        assert_eq!(measurement.unrelated_noise_observations, 1);
        assert_eq!(measurement.install_attributed_noise_observations, 1);
    }

    #[test]
    fn concurrent_noise_measurement_counts_in_trace_process_start() {
        let root = Path::new(r"C:\Fixture");
        let events = vec![
            KernelFileEvent {
                provider: KERNEL_FILE_PROVIDER.into(),
                process_id: Some(77),
                file_name: Some(r"C:\Fixture\noise\background.tmp".into()),
                ..KernelFileEvent::default()
            },
            KernelFileEvent {
                provider: KERNEL_PROCESS_PROVIDER.into(),
                event_id: 1,
                subject_process_id: Some(77),
                parent_process_id: Some(66),
                ..KernelFileEvent::default()
            },
        ];
        let observations = vec![CaptureObservation {
            method: CaptureMethod::WindowsEventTracing,
            target_kind: CaptureTargetKind::File,
            observed_path: r"noise\background.tmp".into(),
            operation: CaptureOperation::Create,
            process_id: Some(77),
            process_role: ProcessRole::Unknown,
            source_path: None,
        }];
        let measurement = concurrent_noise_measurement(&events, &observations, root).unwrap();
        assert_eq!(measurement.noise_processes, 1);
        assert_eq!(measurement.noise_process_start_events, 1);
        assert_eq!(measurement.unknown_noise_observations, 1);
        assert_eq!(measurement.install_attributed_noise_observations, 0);
    }

    #[test]
    fn lifecycle_ground_truth_uses_final_state_rename_effects() {
        let truth = synthetic_ground_truth_with_bulk_mode_and_lifecycle(0, false, 1);
        for (relative_path, operation) in [
            (r"seed\modified-000.dat", CaptureOperation::Modify),
            (r"seed\deleted-000.dat", CaptureOperation::Delete),
            (r"seed\rename-before-000.dat", CaptureOperation::Delete),
            (r"seed\rename-after-000.dat", CaptureOperation::Create),
        ] {
            assert!(truth.iter().any(|expected| {
                expected.relative_path == relative_path
                    && expected.operation == operation
                    && expected.process_role == ProcessRole::Installer
            }));
        }
        assert_eq!(
            truth
                .iter()
                .filter(|operation| operation.relative_path.starts_with(r"seed\"))
                .count(),
            4
        );
    }

    #[test]
    fn final_state_expansion_uses_rename_source_when_unambiguous() {
        let truth = vec![
            KnownInstallOperation {
                operation_id: "delete-source".into(),
                target_kind: CaptureTargetKind::File,
                relative_path: r"seed\before.txt".into(),
                operation: CaptureOperation::Delete,
                process_role: ProcessRole::Installer,
            },
            KnownInstallOperation {
                operation_id: "create-destination".into(),
                target_kind: CaptureTargetKind::File,
                relative_path: r"seed\after.txt".into(),
                operation: CaptureOperation::Create,
                process_role: ProcessRole::Installer,
            },
        ];
        let rename = CaptureObservation {
            method: CaptureMethod::WindowsEventTracing,
            target_kind: CaptureTargetKind::File,
            observed_path: r"seed\after.txt".into(),
            operation: CaptureOperation::Rename,
            process_id: Some(1),
            process_role: ProcessRole::Installer,
            source_path: Some(r"seed\before.txt".into()),
        };
        let evaluation = evaluate_capture(&truth, &final_state_observations(&[rename]));
        assert_eq!(evaluation.matched_operations, 2);
        assert_eq!(evaluation.missed_operations, 0);
        assert_eq!(evaluation.installer_attributed, 2);
    }

    #[test]
    fn final_state_expansion_without_rename_source_matches_only_destination() {
        let truth = vec![
            KnownInstallOperation {
                operation_id: "delete-source".into(),
                target_kind: CaptureTargetKind::File,
                relative_path: r"seed\before.txt".into(),
                operation: CaptureOperation::Delete,
                process_role: ProcessRole::Installer,
            },
            KnownInstallOperation {
                operation_id: "create-destination".into(),
                target_kind: CaptureTargetKind::File,
                relative_path: r"seed\after.txt".into(),
                operation: CaptureOperation::Create,
                process_role: ProcessRole::Installer,
            },
        ];
        let rename = CaptureObservation {
            method: CaptureMethod::WindowsEventTracing,
            target_kind: CaptureTargetKind::File,
            observed_path: r"seed\after.txt".into(),
            operation: CaptureOperation::Rename,
            process_id: Some(1),
            process_role: ProcessRole::Installer,
            source_path: None,
        };
        let evaluation = evaluate_capture(&truth, &final_state_observations(&[rename]));
        assert_eq!(evaluation.matched_operations, 1);
        assert_eq!(evaluation.missed_operations, 1);
    }

    #[test]
    fn before_snapshot_suppresses_preexisting_files_and_reports_modifications() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("unchanged.txt"), b"same").unwrap();
        std::fs::write(directory.path().join("modified.txt"), b"before").unwrap();
        let before = snapshot_file_tree(directory.path(), 100);
        std::fs::write(directory.path().join("modified.txt"), b"afterwards").unwrap();
        let truth = vec![KnownInstallOperation {
            operation_id: "modify".into(),
            target_kind: CaptureTargetKind::File,
            relative_path: "modified.txt".into(),
            operation: CaptureOperation::Modify,
            process_role: ProcessRole::Installer,
        }];
        let roles = BTreeMap::new();
        let report = compare_snapshot_with_events(CaptureComparisonInput {
            pause_ranges: &[],
            excluded_paths: &[],
            root: directory.path(),
            ground_truth: &truth,
            events: &[],
            process_roles: &roles,
            baseline_wall_clock_millis: 10,
            captured_wall_clock_millis: 30,
            trace_bytes: 1,
            xml_bytes: 2,
            capture_lifecycle_wall_clock_millis: 80,
            completeness: TraceCompleteness::Complete,
            before_snapshot: Some(&before),
            lifecycle_file_sets: 0,
        });
        assert_eq!(report.snapshot.observations, 1);
        assert_eq!(report.snapshot.evaluation.matched_operations, 1);
        assert_eq!(report.snapshot.evaluation.missed_operations, 0);
        assert_eq!(report.event_tracing.evaluation.missed_operations, 1);
        assert_eq!(report.completeness, TraceCompleteness::AttributionAmbiguous);
        assert_eq!(
            report.fallback,
            IncompleteTraceFallback::BlockAutomaticReplay
        );
        assert_eq!(report.overhead.added_wall_clock_millis, 20);
        assert_eq!(report.overhead.xml_bytes, 2);
        assert_eq!(report.overhead.capture_lifecycle_wall_clock_millis, 80);
        assert_eq!(report.overhead.capture_control_and_export_millis, 50);
    }

    #[test]
    fn script_ground_truth_uses_script_first_launch_path() {
        let truth = synthetic_ground_truth_with_bulk_mode(1, true);
        assert!(
            truth
                .iter()
                .any(|operation| operation.relative_path == r"app\first-run.cmd")
        );
        assert!(
            !truth
                .iter()
                .any(|operation| operation.relative_path == r"app\first-run.exe")
        );
    }

    #[test]
    fn capture_buffering_validation_requires_paired_nonzero_counts() {
        validate_kernel_capture_buffering(&KernelCaptureBuffering::default()).unwrap();
        validate_kernel_capture_buffering(&KernelCaptureBuffering {
            buffer_size_kb: Some(64),
            minimum_buffers: Some(16),
            maximum_buffers: Some(256),
        })
        .unwrap();
        assert!(
            validate_kernel_capture_buffering(&KernelCaptureBuffering {
                buffer_size_kb: Some(0),
                ..KernelCaptureBuffering::default()
            })
            .is_err()
        );
        assert!(
            validate_kernel_capture_buffering(&KernelCaptureBuffering {
                minimum_buffers: Some(16),
                ..KernelCaptureBuffering::default()
            })
            .is_err()
        );
        assert!(
            validate_kernel_capture_buffering(&KernelCaptureBuffering {
                minimum_buffers: Some(32),
                maximum_buffers: Some(16),
                ..KernelCaptureBuffering::default()
            })
            .is_err()
        );
    }

    #[test]
    fn incomplete_traces_have_conservative_fallbacks() {
        assert_eq!(
            incomplete_trace_fallback(TraceCompleteness::Complete),
            IncompleteTraceFallback::NormalizedTraceCandidate
        );
        assert_eq!(
            incomplete_trace_fallback(TraceCompleteness::EventsDropped { dropped_events: 3 }),
            IncompleteTraceFallback::RequireSnapshotReconciliation
        );
        assert_eq!(
            incomplete_trace_fallback(TraceCompleteness::RestartBoundaryMissing),
            IncompleteTraceFallback::RequireSnapshotReconciliation
        );
        assert_eq!(
            incomplete_trace_fallback(TraceCompleteness::AttributionAmbiguous),
            IncompleteTraceFallback::BlockAutomaticReplay
        );
        assert_eq!(
            incomplete_trace_fallback(TraceCompleteness::Cancelled),
            IncompleteTraceFallback::DiscardCapture
        );
    }

    #[test]
    fn tracerpt_xml_extracts_kernel_file_events() {
        let xml = r##"<Events><Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>12</EventID><Task>12</Task><Execution ProcessID="42" ThreadID="84" /></System><EventData><Data Name="FileName">\Device\HarddiskVolume3\Fixture\app.exe</Data></EventData><RenderingInfo><Task>Create</Task></RenderingInfo></Event></Events>"##;
        let events = parse_tracerpt_xml(xml).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_id, 12);
        assert_eq!(events[0].process_id, Some(42));
        assert_eq!(events[0].task, "Create");
        assert!(events[0].file_name.as_deref().unwrap().ends_with("app.exe"));
    }

    #[test]
    fn tracerpt_xml_extracts_real_rename_and_delete_path_events() {
        let xml = r##"<Events>
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>12</EventID><Task>12</Task><Execution ProcessID="42" ThreadID="84" /></System><EventData><Data Name="FileObject">0xABC</Data><Data Name="FileName">\Device\HarddiskVolume3\Fixture\before.txt</Data></EventData><RenderingInfo><Task>Create</Task></RenderingInfo></Event>
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>10</EventID><Task>10</Task><Execution ProcessID="42" ThreadID="84" /></System><EventData><Data Name="FileKey">0xKEY</Data><Data Name="FileName">\Device\HarddiskVolume3\Fixture\before.txt</Data></EventData><RenderingInfo><Task>NameCreate</Task></RenderingInfo></Event>
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>27</EventID><Task>27</Task><Execution ProcessID="42" ThreadID="84" /></System><EventData><Data Name="FileObject">0xABC</Data><Data Name="FileKey">0xKEY</Data><Data Name="FilePath">\Device\HarddiskVolume3\Fixture\renamed.txt</Data></EventData><RenderingInfo><Task>RenamePath</Task></RenderingInfo></Event>
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>26</EventID><Task>26</Task><Execution ProcessID="42" ThreadID="84" /></System><EventData><Data Name="FilePath">\Device\HarddiskVolume3\Fixture\deleted.txt</Data></EventData><RenderingInfo><Task>DeletePath</Task></RenderingInfo></Event>
        </Events>"##;
        let events = parse_tracerpt_xml(xml).unwrap();
        assert_eq!(events.len(), 4);
        assert_eq!(events[2].task, "RenamePath");
        assert_eq!(events[3].task, "DeletePath");
        assert_eq!(events[2].file_key.as_deref(), Some("0xKEY"));
        assert_eq!(events[2].file_object.as_deref(), Some("0xABC"));
        assert!(
            events[2]
                .file_name
                .as_deref()
                .unwrap()
                .ends_with("renamed.txt")
        );
        assert!(
            events[3]
                .file_name
                .as_deref()
                .unwrap()
                .ends_with("deleted.txt")
        );

        let roles = BTreeMap::from([(42, ProcessRole::Installer)]);
        let observations = kernel_file_observations(
            &events,
            &roles,
            Path::new(r"\Device\HarddiskVolume3\Fixture"),
        );
        assert_eq!(observations.len(), 2);
        assert!(observations.iter().any(|observation| {
            observation.operation == CaptureOperation::Rename
                && observation.observed_path == "renamed.txt"
                && observation.source_path.as_deref() == Some("before.txt")
                && observation.process_role == ProcessRole::Installer
        }));
        assert!(observations.iter().any(|observation| {
            observation.operation == CaptureOperation::Delete
                && observation.observed_path == "deleted.txt"
                && observation.process_role == ProcessRole::Installer
        }));
    }

    #[test]
    fn kernel_file_scope_requires_a_path_boundary() {
        let event = |file_name: &str| KernelFileEvent {
            provider: KERNEL_FILE_PROVIDER.into(),
            event_id: 30,
            process_id: Some(42),
            task: "CreateNewFile".into(),
            file_name: Some(file_name.into()),
            ..KernelFileEvent::default()
        };
        let events = vec![
            event(r"\Device\HarddiskVolume3\Fixture\inside.txt"),
            event(r"\Device\HarddiskVolume3\Fixture2\sibling.txt"),
        ];
        let observations = kernel_file_observations(
            &events,
            &BTreeMap::from([(42, ProcessRole::Installer)]),
            Path::new(r"\Device\HarddiskVolume3\Fixture"),
        );
        assert_eq!(observations.len(), 1);
        assert_eq!(observations[0].observed_path, "inside.txt");
    }

    #[test]
    fn ambiguous_file_key_names_do_not_guess_rename_sources() {
        let name_event = |file_name: &str| KernelFileEvent {
            provider: KERNEL_FILE_PROVIDER.into(),
            event_id: 10,
            process_id: Some(42),
            task: "NameCreate".into(),
            file_name: Some(file_name.into()),
            file_key: Some("0xKEY".into()),
            ..KernelFileEvent::default()
        };
        let events = vec![
            name_event(r"\Device\HarddiskVolume3\Fixture\before-one.txt"),
            name_event(r"\Device\HarddiskVolume3\Fixture\before-two.txt"),
            KernelFileEvent {
                provider: KERNEL_FILE_PROVIDER.into(),
                event_id: 27,
                process_id: Some(42),
                task: "RenamePath".into(),
                file_name: Some(r"\Device\HarddiskVolume3\Fixture\renamed.txt".into()),
                file_key: Some("0xKEY".into()),
                ..KernelFileEvent::default()
            },
        ];
        let observations = kernel_file_observations(
            &events,
            &BTreeMap::from([(42, ProcessRole::Installer)]),
            Path::new(r"\Device\HarddiskVolume3\Fixture"),
        );
        assert_eq!(observations.len(), 1);
        assert_eq!(observations[0].operation, CaptureOperation::Rename);
        assert_eq!(observations[0].source_path, None);
    }

    #[test]
    fn file_object_identity_resolves_pathless_writes() {
        let events = vec![
            KernelFileEvent {
                provider: KERNEL_FILE_PROVIDER.into(),
                event_id: 12,
                process_id: Some(42),
                task: "Create".into(),
                file_name: Some(r"\Device\HarddiskVolume3\Fixture\modified.txt".into()),
                file_object: Some("0xABC".into()),
                file_key: Some("0xKEY".into()),
                ..KernelFileEvent::default()
            },
            KernelFileEvent {
                provider: KERNEL_FILE_PROVIDER.into(),
                event_id: 16,
                process_id: Some(42),
                task: "Write".into(),
                file_name: None,
                file_object: Some("0xABC".into()),
                file_key: Some("0xKEY".into()),
                ..KernelFileEvent::default()
            },
        ];
        let observations = kernel_file_observations(
            &events,
            &BTreeMap::from([(42, ProcessRole::Installer)]),
            Path::new(r"\Device\HarddiskVolume3\Fixture"),
        );
        assert_eq!(observations.len(), 1);
        assert_eq!(observations[0].operation, CaptureOperation::Modify);
        assert_eq!(observations[0].observed_path, "modified.txt");
        assert_eq!(observations[0].process_role, ProcessRole::Installer);
    }

    #[test]
    fn ambiguous_file_key_names_do_not_guess_write_paths() {
        let name_event = |file_name: &str| KernelFileEvent {
            provider: KERNEL_FILE_PROVIDER.into(),
            event_id: 10,
            process_id: Some(42),
            task: "NameCreate".into(),
            file_name: Some(file_name.into()),
            file_key: Some("0xKEY".into()),
            ..KernelFileEvent::default()
        };
        let events = vec![
            name_event(r"\Device\HarddiskVolume3\Fixture\before-one.txt"),
            name_event(r"\Device\HarddiskVolume3\Fixture\before-two.txt"),
            KernelFileEvent {
                provider: KERNEL_FILE_PROVIDER.into(),
                event_id: 16,
                process_id: Some(42),
                task: "Write".into(),
                file_name: None,
                file_key: Some("0xKEY".into()),
                ..KernelFileEvent::default()
            },
        ];
        let observations = kernel_file_observations(
            &events,
            &BTreeMap::from([(42, ProcessRole::Installer)]),
            Path::new(r"\Device\HarddiskVolume3\Fixture"),
        );
        assert!(observations.is_empty());
    }

    #[test]
    fn kernel_events_are_mapped_deduplicated_and_role_attributed() {
        let events = vec![
            KernelFileEvent {
                event_id: 30,
                process_id: Some(42),
                thread_id: Some(1),
                provider: KERNEL_FILE_PROVIDER.into(),
                subject_process_id: None,
                parent_process_id: None,
                image_name: None,
                task: "Create".into(),
                file_name: Some(r"\Device\HarddiskVolume3\Fixture\app.exe".into()),
                ..KernelFileEvent::default()
            },
            KernelFileEvent {
                event_id: 30,
                process_id: Some(42),
                thread_id: Some(1),
                provider: KERNEL_FILE_PROVIDER.into(),
                subject_process_id: None,
                parent_process_id: None,
                image_name: None,
                task: "Create".into(),
                file_name: Some(r"\Device\HarddiskVolume3\Fixture\app.exe".into()),
                ..KernelFileEvent::default()
            },
            KernelFileEvent {
                event_id: 22,
                process_id: Some(42),
                thread_id: Some(1),
                provider: KERNEL_FILE_PROVIDER.into(),
                subject_process_id: None,
                parent_process_id: None,
                image_name: None,
                task: "QueryInformation".into(),
                file_name: Some(r"\Device\HarddiskVolume3\Fixture\app.exe".into()),
                ..KernelFileEvent::default()
            },
        ];
        let roles = BTreeMap::from([(42, ProcessRole::Installer)]);
        let observations = kernel_file_observations(&events, &roles, fixture_device_root());
        assert_eq!(observations.len(), 1);
        assert_eq!(observations[0].operation, CaptureOperation::Create);
        assert_eq!(observations[0].process_role, ProcessRole::Installer);
    }

    #[test]
    fn kernel_file_deduplication_preserves_distinct_operations_on_one_path() {
        let event = |event_id, task: &str| KernelFileEvent {
            event_id,
            process_id: Some(42),
            thread_id: Some(1),
            provider: KERNEL_FILE_PROVIDER.into(),
            task: task.into(),
            file_name: Some(r"\Device\HarddiskVolume3\Fixture\app.exe".into()),
            ..KernelFileEvent::default()
        };
        let events = vec![event(30, "CreateNewFile"), event(16, "Write")];
        let roles = BTreeMap::from([(42, ProcessRole::Installer)]);
        let observations = kernel_file_observations(&events, &roles, fixture_device_root());
        assert_eq!(observations.len(), 2);
        assert!(
            observations
                .iter()
                .any(|observation| observation.operation == CaptureOperation::Create)
        );
        assert!(
            observations
                .iter()
                .any(|observation| observation.operation == CaptureOperation::Modify)
        );
    }

    #[test]
    fn tracerpt_header_extracts_event_and_buffer_loss() {
        let xml = r##"<Events><Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>0</EventID></System><EventData><Data Name="EventsLost">       2</Data><Data Name="BuffersLost">       1</Data></EventData></Event></Events>"##;
        let parsed = parse_tracerpt_xml_detailed(xml).unwrap();
        assert_eq!(parsed.events_lost, 2);
        assert_eq!(parsed.buffers_lost, 1);
    }

    #[test]
    fn bulk_ground_truth_includes_directory_and_each_file() {
        let truth = synthetic_ground_truth_with_bulk(2);
        assert_eq!(truth.len(), 11);
        assert!(
            truth
                .iter()
                .any(|operation| operation.relative_path == r"bulk\bulk-001.dat")
        );
    }

    #[test]
    fn process_start_events_infer_descendant_roles() {
        let process_start = |subject, parent, image_name: &str| KernelFileEvent {
            provider: KERNEL_PROCESS_PROVIDER.into(),
            event_id: 1,
            process_id: Some(parent),
            thread_id: Some(1),
            task: "ProcessStart".into(),
            file_name: None,
            subject_process_id: Some(subject),
            parent_process_id: Some(parent),
            image_name: Some(image_name.into()),
            ..KernelFileEvent::default()
        };
        let events = vec![
            process_start(42, 1, r"\Device\HarddiskVolume3\Windows\helper.exe"),
            process_start(43, 42, r"\Device\HarddiskVolume3\Windows\helper.exe"),
            process_start(44, 1, r"\Device\HarddiskVolume3\Fixture\app\first-run.exe"),
        ];
        let roles = infer_process_roles(
            &events,
            &BTreeMap::from([(1, ProcessRole::Installer), (42, ProcessRole::ChildProcess)]),
            fixture_device_root(),
        );
        assert_eq!(roles.get(&43), Some(&ProcessRole::ChildProcess));
        assert_eq!(roles.get(&44), Some(&ProcessRole::FirstLaunch));
    }

    #[test]
    fn script_interpreters_use_script_evidence_or_inherit_child_roles() {
        let process_events = vec![
            KernelFileEvent {
                provider: KERNEL_PROCESS_PROVIDER.into(),
                event_id: 1,
                subject_process_id: Some(42),
                parent_process_id: Some(1),
                image_name: Some(r"\Device\HarddiskVolume3\Windows\System32\cmd.exe".into()),
                ..KernelFileEvent::default()
            },
            KernelFileEvent {
                provider: KERNEL_PROCESS_PROVIDER.into(),
                event_id: 1,
                subject_process_id: Some(43),
                parent_process_id: Some(42),
                image_name: Some(r"\Device\HarddiskVolume3\Windows\helper.exe".into()),
                ..KernelFileEvent::default()
            },
        ];
        let roles = infer_process_roles(
            &process_events,
            &BTreeMap::from([(1, ProcessRole::Installer)]),
            fixture_device_root(),
        );
        assert_eq!(roles.get(&42), Some(&ProcessRole::ChildProcess));
        assert_eq!(roles.get(&43), Some(&ProcessRole::ChildProcess));

        let mut events = process_events;
        events[0].parent_process_id = Some(99);
        events.insert(
            0,
            KernelFileEvent {
                provider: KERNEL_FILE_PROVIDER.into(),
                event_id: 12,
                process_id: Some(42),
                file_name: Some(r"\Device\HarddiskVolume3\Fixture\app\first-run.cmd".into()),
                ..KernelFileEvent::default()
            },
        );
        let roles = infer_process_roles(
            &events,
            &BTreeMap::from([(1, ProcessRole::Installer)]),
            fixture_device_root(),
        );
        assert_eq!(roles.get(&42), Some(&ProcessRole::FirstLaunch));
        assert_eq!(roles.get(&43), Some(&ProcessRole::FirstLaunch));
    }

    #[test]
    fn token_elevation_mismatch_blocks_role_inheritance() {
        let process_start = |subject, parent, elevation_type, elevated| KernelFileEvent {
            provider: KERNEL_PROCESS_PROVIDER.into(),
            event_id: 1,
            subject_process_id: Some(subject),
            parent_process_id: Some(parent),
            process_token_elevation_type: Some(elevation_type),
            process_token_is_elevated: Some(elevated),
            image_name: Some(r"\Device\HarddiskVolume3\Windows\helper.exe".into()),
            ..KernelFileEvent::default()
        };
        let events = vec![
            process_start(1, 0, 3, false),
            process_start(42, 1, 2, true),
            process_start(43, 1, 3, false),
            process_start(44, 42, 3, false),
        ];
        let roles = infer_process_roles(
            &events,
            &BTreeMap::from([(1, ProcessRole::Installer)]),
            fixture_device_root(),
        );
        assert!(!roles.contains_key(&42));
        assert_eq!(roles.get(&43), Some(&ProcessRole::ChildProcess));
        assert!(!roles.contains_key(&44));
    }

    #[test]
    fn tracerpt_xml_extracts_process_sequence_numbers() {
        let xml = r##"<Events><Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Kernel-Process" /><EventID>1</EventID><Execution ProcessID="1" ThreadID="84" /></System><EventData><Data Name="ProcessID">       42</Data><Data Name="ParentProcessID">       1</Data><Data Name="ProcessSequenceNumber">       700</Data><Data Name="ParentProcessSequenceNumber">       100</Data><Data Name="CreateTime">2026-01-01T00:00:01.500000000Z</Data><Data Name="ProcessTokenElevationType">       2</Data><Data Name="ProcessTokenIsElevated">       1</Data><Data Name="ImageName">\Device\HarddiskVolume3\Fixture\app.exe</Data></EventData></Event><Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Kernel-Process" /><EventID>2</EventID><Execution ProcessID="1" ThreadID="84" /></System><EventData><Data Name="ProcessID">       42</Data><Data Name="ProcessSequenceNumber">       700</Data><Data Name="CreateTime">2026-01-01T00:00:01.500000000Z</Data><Data Name="ExitTime">2026-01-01T00:00:02.500000000Z</Data></EventData></Event></Events>"##;
        let events = parse_tracerpt_xml(xml).unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].subject_process_id, Some(42));
        assert_eq!(events[0].parent_process_id, Some(1));
        assert_eq!(events[0].process_sequence_number, Some(700));
        assert_eq!(events[0].parent_process_sequence_number, Some(100));
        assert_eq!(
            events[0].process_create_time.as_deref(),
            Some("2026-01-01T00:00:01.500000000Z")
        );
        assert_eq!(
            events[1].process_exit_time.as_deref(),
            Some("2026-01-01T00:00:02.500000000Z")
        );
        assert_eq!(events[0].process_token_elevation_type, Some(2));
        assert_eq!(events[0].process_token_is_elevated, Some(true));
    }

    #[test]
    fn reused_process_ids_do_not_inherit_or_propagate_roles() {
        let process_start = |subject, parent, sequence| KernelFileEvent {
            provider: KERNEL_PROCESS_PROVIDER.into(),
            event_id: 1,
            process_id: Some(parent),
            thread_id: Some(1),
            task: "ProcessStart".into(),
            file_name: None,
            subject_process_id: Some(subject),
            parent_process_id: Some(parent),
            process_sequence_number: sequence,
            image_name: Some(r"\Device\HarddiskVolume3\Windows\helper.exe".into()),
            ..KernelFileEvent::default()
        };
        let events = vec![
            process_start(42, 1, Some(700)),
            process_start(42, 1, Some(701)),
            process_start(43, 42, Some(702)),
        ];
        assert!(process_ids_with_reuse(&events).contains(&42));
        assert!(!process_ids_with_reuse(&events).contains(&43));
        let roles = infer_process_roles(
            &events,
            &BTreeMap::from([(1, ProcessRole::Installer), (42, ProcessRole::Installer)]),
            fixture_device_root(),
        );
        assert_eq!(roles.get(&1), Some(&ProcessRole::Installer));
        assert!(!roles.contains_key(&42));
        assert!(!roles.contains_key(&43));
    }

    #[test]
    fn exact_parent_sequence_propagates_through_reused_intermediate_pid() {
        let process_start = |subject, parent, sequence, parent_sequence| KernelFileEvent {
            provider: KERNEL_PROCESS_PROVIDER.into(),
            event_id: 1,
            subject_process_id: Some(subject),
            parent_process_id: Some(parent),
            process_sequence_number: sequence,
            parent_process_sequence_number: parent_sequence,
            image_name: Some(r"\Device\HarddiskVolume3\Windows\helper.exe".into()),
            ..KernelFileEvent::default()
        };
        let events = vec![
            process_start(42, 1, Some(700), Some(100)),
            process_start(42, 99, Some(701), Some(900)),
            process_start(43, 42, Some(702), Some(700)),
            process_start(44, 42, Some(703), Some(701)),
        ];
        assert!(process_ids_with_reuse(&events).contains(&42));
        let roles = infer_process_roles(
            &events,
            &BTreeMap::from([(1, ProcessRole::Installer)]),
            fixture_device_root(),
        );
        assert!(!roles.contains_key(&42));
        assert_eq!(roles.get(&43), Some(&ProcessRole::ChildProcess));
        assert!(!roles.contains_key(&44));
    }

    #[test]
    fn file_events_use_process_instance_lifetimes_for_reused_pids() {
        let process_start =
            |subject, parent, sequence, parent_sequence, time: &str| KernelFileEvent {
                provider: KERNEL_PROCESS_PROVIDER.into(),
                event_id: 1,
                system_time: Some(time.into()),
                subject_process_id: Some(subject),
                parent_process_id: Some(parent),
                process_sequence_number: sequence,
                parent_process_sequence_number: parent_sequence,
                image_name: Some(r"\Device\HarddiskVolume3\Windows\helper.exe".into()),
                ..KernelFileEvent::default()
            };
        let process_stop = |subject, sequence, time: &str| KernelFileEvent {
            provider: KERNEL_PROCESS_PROVIDER.into(),
            event_id: 2,
            system_time: Some(time.into()),
            subject_process_id: Some(subject),
            process_sequence_number: sequence,
            ..KernelFileEvent::default()
        };
        let file_create = |path: &str, time: &str| KernelFileEvent {
            provider: KERNEL_FILE_PROVIDER.into(),
            event_id: 30,
            system_time: Some(time.into()),
            process_id: Some(42),
            task: "CreateNewFile".into(),
            file_name: Some(path.into()),
            ..KernelFileEvent::default()
        };
        let events = vec![
            process_start(
                42,
                1,
                Some(700),
                Some(100),
                "2026-01-01T00:00:01.000000000+00:00",
            ),
            process_stop(42, Some(700), "2026-01-01T00:00:03.000000000+00:00"),
            process_start(
                42,
                99,
                Some(701),
                Some(900),
                "2026-01-01T00:00:04.000000000+00:00",
            ),
            file_create(
                r"\Device\HarddiskVolume3\Fixture\app\before-reuse.dat",
                "2026-01-01T00:00:02.000000000+00:00",
            ),
            file_create(
                r"\Device\HarddiskVolume3\Fixture\app\after-reuse.dat",
                "2026-01-01T00:00:05.000000000+00:00",
            ),
            file_create(
                r"\Device\HarddiskVolume3\Fixture\app\after-stop.dat",
                "2026-01-01T00:00:03.500000000+00:00",
            ),
        ];
        let role_evidence = infer_process_role_evidence(
            &events,
            &BTreeMap::from([(1, ProcessRole::Installer)]),
            fixture_device_root(),
        );
        assert!(!role_evidence.process_roles.contains_key(&42));
        let observations =
            kernel_file_observations_with_evidence(&events, &role_evidence, fixture_device_root());
        let role_for = |path: &str| {
            observations
                .iter()
                .find(|observation| observation.observed_path == path)
                .map(|observation| observation.process_role)
        };
        assert_eq!(
            role_for(r"app\before-reuse.dat"),
            Some(ProcessRole::ChildProcess)
        );
        assert_eq!(role_for(r"app\after-reuse.dat"), Some(ProcessRole::Unknown));
        assert_eq!(role_for(r"app\after-stop.dat"), Some(ProcessRole::Unknown));
    }

    #[test]
    fn exact_process_times_bound_instance_lifetimes() {
        let process_start = KernelFileEvent {
            provider: KERNEL_PROCESS_PROVIDER.into(),
            event_id: 1,
            system_time: Some("2026-01-01T00:00:01.000000000+00:00".into()),
            subject_process_id: Some(42),
            parent_process_id: Some(1),
            process_sequence_number: Some(700),
            parent_process_sequence_number: Some(100),
            process_create_time: Some("2026-01-01T00:00:01.500000000Z".into()),
            image_name: Some(r"\Device\HarddiskVolume3\Windows\helper.exe".into()),
            ..KernelFileEvent::default()
        };
        let process_stop = KernelFileEvent {
            provider: KERNEL_PROCESS_PROVIDER.into(),
            event_id: 2,
            system_time: Some("2026-01-01T00:00:03.000000000+00:00".into()),
            subject_process_id: Some(42),
            process_sequence_number: Some(700),
            process_exit_time: Some("2026-01-01T00:00:02.500000000Z".into()),
            ..KernelFileEvent::default()
        };
        let file_create = |path: &str, time: &str| KernelFileEvent {
            provider: KERNEL_FILE_PROVIDER.into(),
            event_id: 30,
            system_time: Some(time.into()),
            process_id: Some(42),
            task: "CreateNewFile".into(),
            file_name: Some(path.into()),
            ..KernelFileEvent::default()
        };
        let events = vec![
            process_start,
            process_stop,
            file_create(
                r"\Device\HarddiskVolume3\Fixture\app\before-exact-start.dat",
                "2026-01-01T00:00:01.250000000+00:00",
            ),
            file_create(
                r"\Device\HarddiskVolume3\Fixture\app\inside-lifetime.dat",
                "2026-01-01T00:00:02.000000000+00:00",
            ),
            file_create(
                r"\Device\HarddiskVolume3\Fixture\app\after-exact-stop.dat",
                "2026-01-01T00:00:02.750000000+00:00",
            ),
        ];
        let role_evidence = infer_process_role_evidence(
            &events,
            &BTreeMap::from([(1, ProcessRole::Installer)]),
            fixture_device_root(),
        );
        let observations =
            kernel_file_observations_with_evidence(&events, &role_evidence, fixture_device_root());
        let role_for = |path: &str| {
            observations
                .iter()
                .find(|observation| observation.observed_path == path)
                .map(|observation| observation.process_role)
        };
        assert_eq!(
            role_for(r"app\before-exact-start.dat"),
            Some(ProcessRole::Unknown)
        );
        assert_eq!(
            role_for(r"app\inside-lifetime.dat"),
            Some(ProcessRole::ChildProcess)
        );
        assert_eq!(
            role_for(r"app\after-exact-stop.dat"),
            Some(ProcessRole::Unknown)
        );
    }

    #[test]
    fn registry_events_use_process_instance_lifetimes_for_reused_pids() {
        let process_start =
            |subject, parent, sequence, parent_sequence, time: &str| KernelFileEvent {
                provider: KERNEL_PROCESS_PROVIDER.into(),
                event_id: 1,
                system_time: Some(time.into()),
                subject_process_id: Some(subject),
                parent_process_id: Some(parent),
                process_sequence_number: sequence,
                parent_process_sequence_number: parent_sequence,
                image_name: Some(r"\Device\HarddiskVolume3\Windows\helper.exe".into()),
                ..KernelFileEvent::default()
            };
        let process_stop = |subject, sequence, time: &str| KernelFileEvent {
            provider: KERNEL_PROCESS_PROVIDER.into(),
            event_id: 2,
            system_time: Some(time.into()),
            subject_process_id: Some(subject),
            process_sequence_number: sequence,
            ..KernelFileEvent::default()
        };
        let registry_write = |value_name: &str, time: &str| KernelFileEvent {
            provider: KERNEL_REGISTRY_PROVIDER.into(),
            event_id: 5,
            system_time: Some(time.into()),
            process_id: Some(42),
            status: Some(0),
            key_name: Some(r"\Registry\Machine\Software\WCleanerBench\NewKey".into()),
            value_name: Some(value_name.into()),
            ..KernelFileEvent::default()
        };
        let events = vec![
            process_start(
                42,
                1,
                Some(700),
                Some(100),
                "2026-01-01T00:00:01.000000000+00:00",
            ),
            process_stop(42, Some(700), "2026-01-01T00:00:03.000000000+00:00"),
            process_start(
                42,
                99,
                Some(701),
                Some(900),
                "2026-01-01T00:00:04.000000000+00:00",
            ),
            registry_write("InsideLifetime", "2026-01-01T00:00:02.000000000+00:00"),
            registry_write("AfterStop", "2026-01-01T00:00:03.500000000+00:00"),
            registry_write("AfterReuse", "2026-01-01T00:00:05.000000000+00:00"),
        ];
        let role_evidence = infer_process_role_evidence(
            &events,
            &BTreeMap::from([(1, ProcessRole::Installer)]),
            fixture_device_root(),
        );
        let observations = kernel_registry_observations_with_evidence(
            &events,
            &role_evidence,
            r"HKLM\Software\WCleanerBench",
        );
        let role_for = |path: &str| {
            observations
                .iter()
                .find(|observation| observation.observed_path == path)
                .map(|observation| observation.process_role)
        };
        assert_eq!(
            role_for(r"newkey\insidelifetime"),
            Some(ProcessRole::ChildProcess)
        );
        assert_eq!(role_for(r"newkey\afterstop"), Some(ProcessRole::Unknown));
        assert_eq!(role_for(r"newkey\afterreuse"), Some(ProcessRole::Unknown));
    }

    #[test]
    fn next_process_start_bounds_lifetime_when_stop_is_missing() {
        let process_start = |sequence, time: &str| KernelFileEvent {
            provider: KERNEL_PROCESS_PROVIDER.into(),
            event_id: 1,
            system_time: Some(time.into()),
            subject_process_id: Some(42),
            parent_process_id: Some(1),
            process_sequence_number: sequence,
            ..KernelFileEvent::default()
        };
        let events = vec![
            process_start(Some(700), "2026-01-01T00:00:01.000000000+00:00"),
            process_start(Some(701), "2026-01-01T00:00:03.000000000+00:00"),
        ];
        let lifetimes = process_instance_lifetimes(&events, &BTreeMap::new());
        assert_eq!(lifetimes.len(), 2);
        assert_eq!(
            lifetimes[0].ended_system_time.as_deref(),
            Some("2026-01-01T00:00:03.000000000+00:00")
        );
        assert_eq!(lifetimes[1].ended_system_time, None);
    }

    #[test]
    fn file_events_before_process_start_do_not_use_later_instance_role() {
        let process_start = KernelFileEvent {
            provider: KERNEL_PROCESS_PROVIDER.into(),
            event_id: 1,
            system_time: Some("2026-01-01T00:00:02.000000000+00:00".into()),
            subject_process_id: Some(42),
            parent_process_id: Some(1),
            process_sequence_number: Some(700),
            parent_process_sequence_number: Some(100),
            image_name: Some(r"\Device\HarddiskVolume3\Windows\helper.exe".into()),
            ..KernelFileEvent::default()
        };
        let file_create = |path: &str, time: &str| KernelFileEvent {
            provider: KERNEL_FILE_PROVIDER.into(),
            event_id: 30,
            system_time: Some(time.into()),
            process_id: Some(42),
            task: "CreateNewFile".into(),
            file_name: Some(path.into()),
            ..KernelFileEvent::default()
        };
        let events = vec![
            file_create(
                r"\Device\HarddiskVolume3\Fixture\app\too-early.dat",
                "2026-01-01T00:00:01.000000000+00:00",
            ),
            process_start,
            file_create(
                r"\Device\HarddiskVolume3\Fixture\app\inside-lifetime.dat",
                "2026-01-01T00:00:03.000000000+00:00",
            ),
        ];
        let role_evidence = infer_process_role_evidence(
            &events,
            &BTreeMap::from([(1, ProcessRole::Installer)]),
            fixture_device_root(),
        );
        let observations =
            kernel_file_observations_with_evidence(&events, &role_evidence, fixture_device_root());
        let role_for = |path: &str| {
            observations
                .iter()
                .find(|observation| observation.observed_path == path)
                .map(|observation| observation.process_role)
        };
        assert_eq!(role_for(r"app\too-early.dat"), Some(ProcessRole::Unknown));
        assert_eq!(
            role_for(r"app\inside-lifetime.dat"),
            Some(ProcessRole::ChildProcess)
        );
    }

    #[test]
    fn duplicated_process_start_export_with_same_sequence_is_not_reuse() {
        let event = KernelFileEvent {
            provider: KERNEL_PROCESS_PROVIDER.into(),
            event_id: 1,
            system_time: Some("2026-01-01T00:00:01.000000000+00:00".into()),
            subject_process_id: Some(42),
            parent_process_id: Some(1),
            process_sequence_number: Some(700),
            ..KernelFileEvent::default()
        };
        let events = vec![event.clone(), event];
        assert!(!process_ids_with_reuse(&events).contains(&42));
        assert_eq!(
            process_instance_lifetimes(&events, &BTreeMap::new()).len(),
            1
        );
    }

    #[test]
    fn tracerpt_xml_extracts_registry_mutation_fields() {
        let xml = r##"<Events><Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Kernel-Registry" /><EventID>1</EventID><Task>0</Task><Opcode>32</Opcode><Execution ProcessID="42" ThreadID="84" /></System><EventData><Data Name="KeyObject">0xFFFFAAAABBBBCCCC</Data><Data Name="Status">0x0</Data><Data Name="Disposition">       1</Data><Data Name="BaseName"></Data><Data Name="RelativeName">\Registry\Machine\Software\WCleanerBench\NewKey</Data></EventData><RenderingInfo><Opcode>CreateKey</Opcode></RenderingInfo></Event></Events>"##;
        let events = parse_tracerpt_xml(xml).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].provider, KERNEL_REGISTRY_PROVIDER);
        assert_eq!(events[0].task, "CreateKey");
        assert_eq!(events[0].status, Some(0));
        assert_eq!(events[0].disposition, Some(1));
        assert_eq!(events[0].key_object.as_deref(), Some("0xffffaaaabbbbcccc"));
        assert_eq!(
            events[0].relative_name.as_deref(),
            Some(r"\Registry\Machine\Software\WCleanerBench\NewKey")
        );
    }

    #[test]
    fn registry_mutations_are_conservatively_scoped_and_attributed() {
        let registry_event =
            |event_id,
             status,
             disposition,
             key_name: Option<&str>,
             value_name: Option<&str>,
             relative_name: Option<&str>| KernelFileEvent {
                provider: KERNEL_REGISTRY_PROVIDER.into(),
                event_id,
                process_id: Some(42),
                thread_id: Some(1),
                task: "Registry".into(),
                status: Some(status),
                disposition,
                key_name: key_name.map(str::to_string),
                value_name: value_name.map(str::to_string),
                relative_name: relative_name.map(str::to_string),
                ..KernelFileEvent::default()
            };
        let events = vec![
            registry_event(
                1,
                0,
                Some(1),
                None,
                None,
                Some(r"\Registry\Machine\Software\WCleanerBench\NewKey"),
            ),
            registry_event(
                1,
                0,
                Some(2),
                None,
                None,
                Some(r"\Registry\Machine\Software\WCleanerBench\ExistingKey"),
            ),
            registry_event(
                1,
                0xc0000034,
                Some(1),
                None,
                None,
                Some(r"\Registry\Machine\Software\WCleanerBench\FailedKey"),
            ),
            registry_event(
                5,
                0,
                None,
                Some(r"\Registry\Machine\Software\WCleanerBench\NewKey"),
                Some("InstalledValue"),
                None,
            ),
            registry_event(
                5,
                0,
                None,
                Some(r"\Registry\Machine\Software\WCleanerBench\ExistingKey"),
                Some("UpdatedValue"),
                None,
            ),
            registry_event(
                6,
                0,
                None,
                Some(r"\Registry\Machine\Software\WCleanerBench\NewKey"),
                Some("ObsoleteValue"),
                None,
            ),
            registry_event(
                7,
                0,
                None,
                Some(r"\Registry\Machine\Software\WCleanerBench\NewKey"),
                Some("ReadOnlyValue"),
                None,
            ),
        ];
        let roles = BTreeMap::from([(42, ProcessRole::Installer)]);
        let observations =
            kernel_registry_observations(&events, &roles, r"HKLM\Software\WCleanerBench");
        assert_eq!(observations.len(), 4);
        assert!(observations.iter().any(|observation| {
            observation.target_kind == CaptureTargetKind::RegistryKey
                && observation.operation == CaptureOperation::Create
                && observation.observed_path == "newkey"
                && observation.process_role == ProcessRole::Installer
        }));
        assert!(observations.iter().any(|observation| {
            observation.target_kind == CaptureTargetKind::RegistryValue
                && observation.operation == CaptureOperation::Create
                && observation.observed_path == "newkey\\installedvalue"
        }));
        assert!(observations.iter().any(|observation| {
            observation.target_kind == CaptureTargetKind::RegistryValue
                && observation.operation == CaptureOperation::Modify
                && observation.observed_path == "existingkey\\updatedvalue"
        }));
        assert!(observations.iter().any(|observation| {
            observation.target_kind == CaptureTargetKind::RegistryValue
                && observation.operation == CaptureOperation::Delete
                && observation.observed_path == "newkey\\obsoletevalue"
        }));
    }

    #[test]
    fn registry_key_object_correlation_reaches_scoped_value_observations() {
        let open =
            |key_object: &str, base_object: Option<&str>, relative_name: &str| KernelFileEvent {
                provider: KERNEL_REGISTRY_PROVIDER.into(),
                event_id: 2,
                process_id: Some(42),
                status: Some(0),
                disposition: Some(0),
                key_object: Some(key_object.into()),
                base_object: base_object.map(str::to_string),
                base_name: Some(String::new()),
                relative_name: Some(relative_name.into()),
                ..KernelFileEvent::default()
            };
        let events = vec![
            open("0xffffroot", None, r"\REGISTRY\MACHINE\Software"),
            open("0xffffbench", Some("0xffffroot"), "WCleanerBench"),
            KernelFileEvent {
                provider: KERNEL_REGISTRY_PROVIDER.into(),
                event_id: 5,
                process_id: Some(42),
                status: Some(0),
                key_object: Some("0xffffbench".into()),
                key_name: Some(String::new()),
                value_name: Some("InstallDir".into()),
                ..KernelFileEvent::default()
            },
        ];
        let roles = BTreeMap::from([(42, ProcessRole::Installer)]);
        let observations =
            kernel_registry_observations(&events, &roles, r"HKLM\Software\WCleanerBench");
        assert_eq!(observations.len(), 1);
        assert_eq!(observations[0].observed_path, "installdir");
        assert_eq!(observations[0].operation, CaptureOperation::Modify);
        assert_eq!(observations[0].process_role, ProcessRole::Installer);
    }

    #[test]
    fn file_path_identity_handles_canonical_extended_and_device_paths() {
        assert_eq!(
            normalize_path_identity(r"\\?\C:\Users\Administrator\Fixture"),
            r"c:\users\administrator\fixture"
        );
        assert_eq!(
            normalize_path_identity(r"users\administrator\fixture"),
            r"users\administrator\fixture"
        );
        if let Some((device, drive)) = volume_device_map()
            .iter()
            .find(|(_, drive)| drive.as_str() == "c:")
        {
            assert_eq!(drive, "c:");
            assert_eq!(
                normalize_path_identity(&format!(r"{device}\Users\Administrator\Fixture")),
                r"c:\users\administrator\fixture"
            );
        }
        assert_ne!(
            normalize_path_identity(r"\Device\HarddiskVolume999\Users\Administrator\Fixture"),
            r"c:\users\administrator\fixture"
        );
    }

    #[test]
    fn registry_paths_are_normalized_to_machine_or_user_hive_identities() {
        assert_eq!(
            registry_path_identity(r"\Registry\Machine\Software\Example"),
            "hklm\\software\\example"
        );
        assert_eq!(
            registry_path_identity(r"HKEY_LOCAL_MACHINE\Software\Example"),
            "hklm\\software\\example"
        );
        assert_eq!(
            registry_path_identity(r"\Registry\User\S-1-5-18\Software\Example"),
            "hkusers\\s-1-5-18\\software\\example"
        );
    }

    #[test]
    fn capture_session_state_distinguishes_finalized_active_cancelled_and_missing() {
        let directory = tempfile::tempdir().unwrap();
        let state_path = directory.path().join("capture.session-state.json");
        assert_eq!(
            inspect_capture_session_state(&state_path).unwrap(),
            CaptureSessionRecovery::NoState
        );
        let mut state = CaptureSessionState {
            schema_version: CAPTURE_SESSION_STATE_SCHEMA_VERSION,
            session_name: "wc-capture-test".into(),
            owner_process_id: 1,
            started_epoch_seconds: 10,
            status: CaptureSessionStatus::Active,
        };
        write_capture_session_state(&state_path, &state).unwrap();
        assert_eq!(
            inspect_capture_session_state(&state_path).unwrap(),
            CaptureSessionRecovery::InterruptedRequiresSnapshotReconciliation
        );
        state.status = CaptureSessionStatus::Finalized;
        write_capture_session_state(&state_path, &state).unwrap();
        assert_eq!(
            inspect_capture_session_state(&state_path).unwrap(),
            CaptureSessionRecovery::Finalized
        );
        state.status = CaptureSessionStatus::Cancelled;
        write_capture_session_state(&state_path, &state).unwrap();
        assert_eq!(
            inspect_capture_session_state(&state_path).unwrap(),
            CaptureSessionRecovery::CancelledDiscard
        );
        state.schema_version = 99;
        assert!(write_capture_session_state(&state_path, &state).is_err());
        std::fs::write(&state_path, b"partial-json").unwrap();
        assert_eq!(
            inspect_capture_session_state(&state_path).unwrap(),
            CaptureSessionRecovery::InterruptedRequiresSnapshotReconciliation
        );
    }

    #[test]
    fn capture_finalization_preserves_cancelled_state() {
        let directory = tempfile::tempdir().unwrap();
        let state_path = directory.path().join("capture.session-state.json");
        let mut state = CaptureSessionState {
            schema_version: CAPTURE_SESSION_STATE_SCHEMA_VERSION,
            session_name: "wc-capture-test".into(),
            owner_process_id: 1,
            started_epoch_seconds: 10,
            status: CaptureSessionStatus::Active,
        };
        write_capture_session_state(&state_path, &state).unwrap();
        finalize_capture_session_state(&state_path).unwrap();
        assert_eq!(
            inspect_capture_session_state(&state_path).unwrap(),
            CaptureSessionRecovery::Finalized
        );

        state.status = CaptureSessionStatus::Cancelled;
        write_capture_session_state(&state_path, &state).unwrap();
        let cancelled_bytes = std::fs::read(&state_path).unwrap();
        finalize_capture_session_state(&state_path).unwrap();
        assert_eq!(std::fs::read(&state_path).unwrap(), cancelled_bytes);
        assert_eq!(
            inspect_capture_session_state(&state_path).unwrap(),
            CaptureSessionRecovery::CancelledDiscard
        );
    }

    #[test]
    fn capture_system_time_formats_unix_epoch_and_pause_filters_are_inclusive() {
        assert_eq!(
            format_capture_system_time(UNIX_EPOCH),
            "1970-01-01T00:00:00.000000000+00:00"
        );
        assert_eq!(
            format_capture_system_time(UNIX_EPOCH + std::time::Duration::from_secs(1_704_067_200)),
            "2024-01-01T00:00:00.000000000+00:00"
        );
        assert_eq!(
            normalized_capture_system_time("2026-01-01T00:00:01.5Z").as_deref(),
            Some("2026-01-01T00:00:01.500000000+00:00")
        );
        let range = CapturePauseRange {
            started_system_time: "2026-01-01T00:00:01.000000000+00:00".into(),
            ended_system_time: "2026-01-01T00:00:02.000000000+00:00".into(),
        };
        let inside = KernelFileEvent {
            system_time: Some("2026-01-01T00:00:01.500000000+00:00".into()),
            ..KernelFileEvent::default()
        };
        let outside = KernelFileEvent {
            system_time: Some("2026-01-01T00:00:02.000000001+00:00".into()),
            ..KernelFileEvent::default()
        };
        assert!(event_is_in_pause_range(
            &inside,
            std::slice::from_ref(&range)
        ));
        assert!(!event_is_in_pause_range(&outside, &[range]));
    }

    #[test]
    fn excluded_paths_filter_file_events_without_path_prefix_confusion() {
        let directory = tempfile::tempdir().unwrap();
        let excluded = directory.path().join("excluded-noise");
        let inside_event = KernelFileEvent {
            provider: KERNEL_FILE_PROVIDER.into(),
            event_id: 30,
            process_id: Some(42),
            task: "Create".into(),
            file_name: Some(excluded.join("one.dat").display().to_string()),
            ..KernelFileEvent::default()
        };
        let sibling_event = KernelFileEvent {
            file_name: Some(
                directory
                    .path()
                    .join("excluded-noise-other")
                    .join("one.dat")
                    .display()
                    .to_string(),
            ),
            ..inside_event.clone()
        };
        let process_event = KernelFileEvent {
            provider: KERNEL_PROCESS_PROVIDER.into(),
            event_id: 1,
            file_name: None,
            ..inside_event.clone()
        };
        std::fs::create_dir_all(&excluded).unwrap();
        std::fs::write(excluded.join("one.dat"), b"excluded").unwrap();
        let sibling_dir = directory.path().join("excluded-noise-other");
        std::fs::create_dir_all(&sibling_dir).unwrap();
        std::fs::write(sibling_dir.join("one.dat"), b"sibling").unwrap();
        let excluded_paths = vec![excluded];
        let roles = BTreeMap::new();
        let events = vec![inside_event, sibling_event, process_event];
        let report = compare_snapshot_with_events(CaptureComparisonInput {
            pause_ranges: &[],
            excluded_paths: &excluded_paths,
            root: directory.path(),
            ground_truth: &[],
            events: &events,
            process_roles: &roles,
            baseline_wall_clock_millis: 0,
            captured_wall_clock_millis: 0,
            trace_bytes: 0,
            xml_bytes: 0,
            capture_lifecycle_wall_clock_millis: 0,
            completeness: TraceCompleteness::Complete,
            before_snapshot: None,
            lifecycle_file_sets: 0,
        });
        let measurement = report.exclusion_measurement.unwrap();
        assert_eq!(measurement.kernel_events_in_excluded_paths, 1);
        assert_eq!(measurement.kernel_events_after_filtering, 2);
        assert_eq!(measurement.snapshot_observations_in_excluded_paths, 2);
        assert_eq!(measurement.snapshot_observations_after_filtering, 2);
        assert_eq!(report.snapshot.observations, 2);
    }

    #[test]
    fn paused_kernel_events_are_excluded_from_event_comparison() {
        let directory = tempfile::tempdir().unwrap();
        let paused_event = KernelFileEvent {
            provider: KERNEL_FILE_PROVIDER.into(),
            event_id: 30,
            system_time: Some("2026-01-01T00:00:01.500000000+00:00".into()),
            process_id: Some(42),
            task: "Create".into(),
            file_name: Some(directory.path().join("paused.dat").display().to_string()),
            ..KernelFileEvent::default()
        };
        let ranges = vec![CapturePauseRange {
            started_system_time: "2026-01-01T00:00:01.000000000+00:00".into(),
            ended_system_time: "2026-01-01T00:00:02.000000000+00:00".into(),
        }];
        let roles = BTreeMap::new();
        let report = compare_snapshot_with_events(CaptureComparisonInput {
            pause_ranges: &ranges,
            excluded_paths: &[],
            root: directory.path(),
            ground_truth: &[],
            events: &[paused_event],
            process_roles: &roles,
            baseline_wall_clock_millis: 0,
            captured_wall_clock_millis: 0,
            trace_bytes: 0,
            xml_bytes: 0,
            capture_lifecycle_wall_clock_millis: 0,
            completeness: TraceCompleteness::Complete,
            before_snapshot: None,
            lifecycle_file_sets: 0,
        });
        let measurement = report.pause_measurement.unwrap();
        assert_eq!(measurement.kernel_events_in_paused_ranges, 1);
        assert_eq!(measurement.kernel_events_missing_timestamps, 0);
        assert_eq!(measurement.kernel_events_after_filtering, 0);
        assert_eq!(report.event_tracing.observations, 0);
    }

    #[test]
    fn cancel_capture_session_state_only_transitions_active_sessions() {
        let directory = tempfile::tempdir().unwrap();
        let state_path = directory.path().join("capture.session-state.json");
        assert!(!cancel_capture_session_state(&state_path).unwrap());
        let mut state = CaptureSessionState {
            schema_version: CAPTURE_SESSION_STATE_SCHEMA_VERSION,
            session_name: "wc-capture-test".into(),
            owner_process_id: 1,
            started_epoch_seconds: 10,
            status: CaptureSessionStatus::Active,
        };
        write_capture_session_state(&state_path, &state).unwrap();
        assert!(cancel_capture_session_state(&state_path).unwrap());
        assert_eq!(
            inspect_capture_session_state(&state_path).unwrap(),
            CaptureSessionRecovery::CancelledDiscard
        );
        assert!(!cancel_capture_session_state(&state_path).unwrap());
        state.status = CaptureSessionStatus::Finalized;
        write_capture_session_state(&state_path, &state).unwrap();
        assert!(!cancel_capture_session_state(&state_path).unwrap());
        assert_eq!(
            inspect_capture_session_state(&state_path).unwrap(),
            CaptureSessionRecovery::Finalized
        );
    }
}
