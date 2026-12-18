use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fs2::FileExt as _;

use crate::error::CaptureError;
use crate::paths::snapshot_volume_device_map;
use crate::time::capture_system_time_epoch_nanoseconds;
use crate::tracerpt::parse_tracerpt_xml_detailed;
use crate::types::{
    CAPTURE_SESSION_STATE_SCHEMA_VERSION, CaptureBuffering, CaptureCompleteness,
    CaptureCompletenessState, CaptureProvider, CaptureRecording, CaptureResourceLimits,
    CaptureSessionConfig, CaptureSessionLifecycleEvent, CaptureSessionLifecycleKind,
    CaptureSessionRecovery, CaptureSessionState, CaptureSessionStatus,
    CaptureVolumeIdentityConflict,
};

#[cfg(feature = "test-capture-etw-override")]
pub const TEST_CAPTURE_ETW_STATE_ENV: &str = "WCLEANER_TEST_CAPTURE_ETW_STATE";

pub struct CaptureSession {
    config: CaptureSessionConfig,
    state_path: PathBuf,
    active: bool,
    paused: bool,
    etl_paths: Vec<PathBuf>,
    inactive_boundary_volume_map: Option<BTreeMap<String, String>>,
    volume_observer: Option<VolumeIdentityObserver>,
    resource_watchdog: Option<CaptureResourceWatchdog>,
}

impl CaptureSession {
    pub fn start(config: CaptureSessionConfig) -> Result<Self, CaptureError> {
        validate_capture_config(&config)?;
        let state_path = capture_session_state_path(&config.etl_path);
        let _state_lock = lock_capture_session_state(&state_path)?;
        if state_path.exists() || config.etl_path.exists() || config.xml_path.exists() {
            return Err(CaptureError::InvalidInput(
                "capture paths already exist; choose fresh paths or reconcile the prior capture"
                    .into(),
            ));
        }
        if let Some(parent) = config.etl_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if let Some(parent) = config.xml_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let initial_volume_device_map = snapshot_volume_device_map();
        write_capture_session_state(
            &state_path,
            &CaptureSessionState {
                schema_version: CAPTURE_SESSION_STATE_SCHEMA_VERSION,
                session_name: config.session_name.clone(),
                owner_process_id: std::process::id(),
                started_epoch_seconds: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|duration| duration.as_secs())
                    .unwrap_or_default(),
                status: CaptureSessionStatus::Active,
                lifecycle_events: Vec::new(),
                volume_device_map: initial_volume_device_map.clone(),
            },
        )?;

        let volume_observer = match VolumeIdentityObserver::start(initial_volume_device_map) {
            Ok(observer) => observer,
            Err(error) => {
                let _ = cancel_capture_session_state_unlocked(&state_path);
                return Err(error.into());
            }
        };
        if let Err(error) = create_trace_session(&config, &config.etl_path) {
            let _ = cancel_capture_session_state_unlocked(&state_path);
            return Err(error);
        }
        let resource_watchdog = match CaptureResourceWatchdog::start(
            config.session_name.clone(),
            state_path.clone(),
            config.etl_path.clone(),
            config.resource_limits.maximum_etl_bytes,
        ) {
            Ok(watchdog) => watchdog,
            Err(error) => {
                let _ = run_command("logman", &["stop", &config.session_name, "-ets"]);
                let _ = run_command("logman", &["delete", &config.session_name]);
                let _ = cancel_capture_session_state_unlocked(&state_path);
                return Err(error.into());
            }
        };
        let etl_paths = vec![config.etl_path.clone()];
        Ok(Self {
            config,
            state_path,
            active: true,
            paused: false,
            etl_paths,
            inactive_boundary_volume_map: None,
            volume_observer: Some(volume_observer),
            resource_watchdog: Some(resource_watchdog),
        })
    }

    pub fn config(&self) -> &CaptureSessionConfig {
        &self.config
    }

    pub fn state_path(&self) -> &Path {
        &self.state_path
    }

    pub fn pause(&mut self) -> Result<(), CaptureError> {
        if !self.active {
            return Err(CaptureError::InvalidInput(
                "capture session is no longer active".into(),
            ));
        }
        if self.paused {
            return Ok(());
        }
        if let Err(error) = pause_capture_session(&self.config.session_name, &self.state_path) {
            self.fail_closed_after_lifecycle_error();
            return Err(error);
        }
        self.inactive_boundary_volume_map = Some(snapshot_volume_device_map());
        self.paused = true;
        Ok(())
    }

    pub fn resume(&mut self) -> Result<(), CaptureError> {
        if !self.active {
            return Err(CaptureError::InvalidInput(
                "capture session is no longer active".into(),
            ));
        }
        if !self.paused {
            return Ok(());
        }
        let next_path = capture_segment_etl_path(&self.config.etl_path, self.etl_paths.len());
        if let Err(error) = resume_capture_session(&self.config, &self.state_path, &next_path) {
            self.fail_closed_after_lifecycle_error();
            return Err(error);
        }
        self.etl_paths.push(next_path);
        self.paused = false;
        self.inactive_boundary_volume_map = None;
        Ok(())
    }

    fn resource_limit_triggered(&self) -> bool {
        read_capture_session_state(&self.state_path)
            .ok()
            .is_some_and(|state| {
                state.status == CaptureSessionStatus::Cancelled
                    && state.lifecycle_events.last().is_some_and(|event| {
                        event.kind == CaptureSessionLifecycleKind::ResourceLimit
                    })
            })
    }

    fn resource_limit_exceeded(&self) -> bool {
        self.resource_limit_triggered()
            || capture_etl_bytes(&self.config.etl_path)
                >= self.config.resource_limits.maximum_etl_bytes
    }

    fn resource_limit_error(&self) -> CaptureError {
        CaptureError::ResourceLimit(format!(
            "capture exceeded the configured ETL byte limit of {}; partial artifacts are preserved and the capture is cancelled",
            self.config.resource_limits.maximum_etl_bytes
        ))
    }

    fn fail_closed_after_lifecycle_error(&mut self) {
        if let Some(watchdog) = self.resource_watchdog.take() {
            watchdog.finish();
        }
        let _ = run_command("logman", &["stop", &self.config.session_name, "-ets"]);
        let _ = run_command("logman", &["delete", &self.config.session_name]);
        let _ = cancel_capture_session_state(&self.state_path);
        self.active = false;
        self.paused = false;
    }

    fn cancel_in_place(&mut self) -> Result<(), CaptureError> {
        if let Some(watchdog) = self.resource_watchdog.take() {
            watchdog.finish();
        }
        let cancel_result = cancel_capture_session_state(&self.state_path);
        let stop_result = if self.paused {
            Ok(())
        } else {
            run_command("logman", &["stop", &self.config.session_name, "-ets"])
        };
        let _ = run_command("logman", &["delete", &self.config.session_name]);
        if stop_result.is_ok() {
            self.active = false;
            self.paused = false;
        }
        cancel_result?;
        if !matches!(
            inspect_capture_session_state(&self.state_path)?,
            CaptureSessionRecovery::CancelledDiscard
        ) {
            return Err(CaptureError::InvalidInput(
                "capture cancellation did not leave a cancelled journal state".into(),
            ));
        }
        stop_result
    }

    pub fn cancel(mut self) -> Result<(), CaptureError> {
        self.cancel_in_place()
    }

    #[cfg(windows)]
    pub(crate) fn cancel_from_control_request(&mut self) -> Result<(), CaptureError> {
        self.cancel_in_place()
    }

    pub fn stop_and_parse(mut self) -> Result<CaptureRecording, CaptureError> {
        if !self.active {
            return Err(CaptureError::InvalidInput(
                "capture session is no longer active".into(),
            ));
        }
        let stop_result = if !self.paused {
            run_command("logman", &["stop", &self.config.session_name, "-ets"])
        } else {
            Ok(())
        };
        if let Some(watchdog) = self.resource_watchdog.take() {
            watchdog.finish();
        }
        if let Err(error) = stop_result {
            if self.resource_limit_exceeded() {
                if !self.resource_limit_triggered() {
                    cancel_capture_session_state_resource_limit(&self.state_path);
                }
                self.active = false;
                self.paused = false;
                return Err(self.resource_limit_error());
            }
            return Err(error);
        }
        if self.resource_limit_exceeded() {
            if !self.resource_limit_triggered() {
                cancel_capture_session_state_resource_limit(&self.state_path);
            }
            self.active = false;
            self.paused = false;
            return Err(self.resource_limit_error());
        }
        let boundary_volume_map = if !self.paused {
            Some(snapshot_volume_device_map())
        } else {
            self.inactive_boundary_volume_map.clone()
        };
        let mut volume_merge_state = self
            .volume_observer
            .take()
            .map(VolumeIdentityObserver::finish)
            .unwrap_or_default();
        let _ = run_command("logman", &["delete", &self.config.session_name]);
        self.active = false;
        self.paused = false;
        let etl_args = self
            .etl_paths
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>();
        let xml_arg = self.config.xml_path.display().to_string();
        let mut tracerpt_args = etl_args.iter().map(String::as_str).collect::<Vec<_>>();
        tracerpt_args.extend(["-o", &xml_arg, "-of", "XML", "-lr", "-y"]);
        if let Err(error) = run_command_with_conversion_output_limit(
            "tracerpt",
            &tracerpt_args,
            self.config
                .resource_limits
                .maximum_conversion_working_set_bytes,
            self.config.resource_limits.maximum_conversion_milliseconds,
            &self.config.xml_path,
            self.config.resource_limits.maximum_xml_bytes,
        ) {
            cancel_state_for_resource_limit(&self.state_path, &error);
            return Err(error);
        }
        let xml = match read_bounded_xml(
            &self.config.xml_path,
            self.config.resource_limits.maximum_xml_bytes,
        ) {
            Ok(xml) => xml,
            Err(error) => {
                cancel_state_for_resource_limit(&self.state_path, &error);
                return Err(error);
            }
        };
        let trace_bytes = xml.len() as u64;
        let mut trace = parse_tracerpt_xml_detailed(&xml)?;
        if trace.events.len() > self.config.resource_limits.maximum_events {
            let error = CaptureError::ResourceLimit(format!(
                "tracerpt XML contains {} events, exceeding the configured limit of {}",
                trace.events.len(),
                self.config.resource_limits.maximum_events
            ));
            cancel_state_for_resource_limit(&self.state_path, &error);
            return Err(error);
        }
        finalize_capture_session_state(&self.state_path)?;
        let session_state = read_capture_session_state(&self.state_path)?;
        let paused_events_excluded = exclude_paused_events(&mut trace.events, &session_state);
        let completeness = capture_completeness(&session_state, &trace);
        let capture_stop_volume_map =
            boundary_volume_map.unwrap_or_else(snapshot_volume_device_map);
        absorb_volume_identity_snapshot(&mut volume_merge_state, &capture_stop_volume_map);
        let volume_device_map = volume_merge_state.merged;
        let volume_device_map_conflicts = volume_merge_state.conflicts;
        Ok(CaptureRecording {
            trace,
            completeness,
            session_state,
            volume_device_map,
            volume_device_map_conflicts,
            trace_bytes,
            paused_events_excluded,
        })
    }
}

impl Drop for CaptureSession {
    fn drop(&mut self) {
        if let Some(watchdog) = self.resource_watchdog.take() {
            watchdog.finish();
        }
        if self.active {
            let _ = run_command("logman", &["stop", &self.config.session_name, "-ets"]);
            let _ = run_command("logman", &["delete", &self.config.session_name]);
        }
    }
}

fn capture_segment_etl_path(base: &Path, segment_index: usize) -> PathBuf {
    if segment_index == 0 {
        return base.to_path_buf();
    }
    let stem = base
        .file_stem()
        .map(std::ffi::OsStr::to_os_string)
        .unwrap_or_else(|| std::ffi::OsString::from("capture"));
    let mut file_name = stem;
    file_name.push(format!(".segment-{segment_index}"));
    if let Some(extension) = base.extension() {
        file_name.push(".");
        file_name.push(extension);
    }
    base.with_file_name(file_name)
}

fn create_trace_session(
    config: &CaptureSessionConfig,
    etl_path: &Path,
) -> Result<(), CaptureError> {
    if etl_path.exists() {
        return Err(CaptureError::InvalidInput(format!(
            "capture segment path already exists: {}",
            etl_path.display()
        )));
    }
    if let Some(parent) = etl_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let providers_path = etl_path.with_extension("providers.txt");
    let providers = config
        .providers
        .iter()
        .map(|provider| {
            format!(
                "{} 0x{:x}\n",
                provider.provider_name(),
                provider.provider_keywords()
            )
        })
        .collect::<String>();
    std::fs::write(&providers_path, providers)?;
    let mut create_args = vec![
        "create".to_string(),
        "trace".to_string(),
        config.session_name.clone(),
        "-pf".to_string(),
        providers_path.display().to_string(),
        "-o".to_string(),
        etl_path.display().to_string(),
    ];
    if let Some(buffer_size) = config.buffering.buffer_size_kb {
        create_args.push("-bs".into());
        create_args.push(buffer_size.to_string());
    }
    if let (Some(minimum), Some(maximum)) = (
        config.buffering.minimum_buffers,
        config.buffering.maximum_buffers,
    ) {
        create_args.push("-nb".into());
        create_args.push(minimum.to_string());
        create_args.push(maximum.to_string());
    }
    create_args.push("-max".into());
    create_args.push(
        capture_logman_maximum_megabytes(config.resource_limits.maximum_etl_bytes).to_string(),
    );
    create_args.push("-ets".into());
    let create_arg_refs = create_args.iter().map(String::as_str).collect::<Vec<_>>();
    let create_result = run_command("logman", &create_arg_refs);
    let _ = std::fs::remove_file(&providers_path);
    create_result
}

fn capture_logman_maximum_megabytes(maximum_bytes: u64) -> u64 {
    maximum_bytes.div_ceil(1024 * 1024).max(1)
}

pub fn capture_session_state_path(etl_path: &Path) -> PathBuf {
    etl_path.with_extension("session-state.json")
}

pub fn inspect_capture_session_state(path: &Path) -> Result<CaptureSessionRecovery, CaptureError> {
    if !path.exists() {
        return Ok(CaptureSessionRecovery::NoState);
    }
    let state: CaptureSessionState = match serde_json::from_slice(&std::fs::read(path)?) {
        Ok(state) => state,
        Err(_) => return Ok(CaptureSessionRecovery::InterruptedRequiresReconciliation),
    };
    if validate_capture_session_state(&state).is_err() {
        return Ok(CaptureSessionRecovery::InterruptedRequiresReconciliation);
    }
    Ok(match state.status {
        CaptureSessionStatus::Active | CaptureSessionStatus::Paused => {
            CaptureSessionRecovery::InterruptedRequiresReconciliation
        }
        CaptureSessionStatus::Finalized => CaptureSessionRecovery::Finalized,
        CaptureSessionStatus::Cancelled => CaptureSessionRecovery::CancelledDiscard,
    })
}

#[cfg(feature = "test-capture-etw-override")]
const TEST_CAPTURE_ETW_STATE_SCHEMA_VERSION: u32 = 1;

#[cfg(feature = "test-capture-etw-override")]
#[derive(serde::Deserialize, serde::Serialize)]
struct TestCaptureEtwState {
    schema_version: u32,
    #[serde(default)]
    running_sessions: BTreeSet<String>,
}

#[cfg(feature = "test-capture-etw-override")]
fn test_capture_etw_state_path() -> Option<PathBuf> {
    let value = std::env::var_os(TEST_CAPTURE_ETW_STATE_ENV)?;
    if value.as_os_str().is_empty() {
        None
    } else {
        Some(PathBuf::from(value))
    }
}

#[cfg(feature = "test-capture-etw-override")]
fn read_test_capture_etw_state(path: &Path) -> Result<TestCaptureEtwState, CaptureError> {
    let bytes = std::fs::read(path).map_err(|error| {
        CaptureError::InvalidInput(format!(
            "test capture ETW fixture {} cannot be read: {error}",
            path.display()
        ))
    })?;
    let state: TestCaptureEtwState = serde_json::from_slice(&bytes).map_err(|error| {
        CaptureError::InvalidInput(format!(
            "test capture ETW fixture {} is malformed: {error}",
            path.display()
        ))
    })?;
    if state.schema_version != TEST_CAPTURE_ETW_STATE_SCHEMA_VERSION {
        return Err(CaptureError::InvalidInput(format!(
            "test capture ETW fixture {} has an unsupported schema version",
            path.display()
        )));
    }
    for session_name in &state.running_sessions {
        validate_session_name(session_name).map_err(|error| {
            CaptureError::InvalidInput(format!(
                "test capture ETW fixture {} contains an invalid session name: {error}",
                path.display()
            ))
        })?;
    }
    Ok(state)
}

#[cfg(feature = "test-capture-etw-override")]
fn write_test_capture_etw_state(
    path: &Path,
    state: &TestCaptureEtwState,
) -> Result<(), CaptureError> {
    write_atomic(path, &serde_json::to_vec_pretty(state)?).map_err(|error| {
        CaptureError::InvalidInput(format!(
            "test capture ETW fixture {} cannot be written: {error}",
            path.display()
        ))
    })?;
    Ok(())
}

#[cfg(feature = "test-capture-etw-override")]
fn test_logman_command_error(args: &[&str], stderr: &str) -> CaptureError {
    CaptureError::Command {
        command: format!("logman {}", args.join(" ")),
        stderr: stderr.into(),
    }
}

#[cfg(feature = "test-capture-etw-override")]
fn run_test_logman_command(path: &Path, args: &[&str]) -> Result<(), CaptureError> {
    match args {
        ["query", "-ets"] => {
            read_test_capture_etw_state(path)?;
            Ok(())
        }
        ["stop", session_name, "-ets"] => {
            let mut state = read_test_capture_etw_state(path)?;
            if !state.running_sessions.remove(*session_name) {
                return Err(test_logman_command_error(
                    args,
                    "test ETW session is not running",
                ));
            }
            write_test_capture_etw_state(path, &state)
        }
        ["delete", _session_name] => {
            read_test_capture_etw_state(path)?;
            Err(test_logman_command_error(
                args,
                "test ETW collector definition was not found",
            ))
        }
        _ => Err(test_logman_command_error(
            args,
            "unsupported test capture ETW fixture command",
        )),
    }
}

/// Reconcile a capture whose owner died before cancellation or finalization.
///
/// A valid interrupted journal names exactly one ETW session. Reconciliation
/// stops/deletes only that session when it is still running, then marks the
/// capture cancelled/discard. Partial ETL/XML artifacts are preserved for the
/// caller, but they can never be represented as a complete capture. Missing
/// kernel sessions are expected after reboot/power loss and are not an error.
/// Malformed journals do not carry trustworthy session identity and therefore
/// fail closed instead of guessing which system trace to stop.
pub fn reconcile_interrupted_capture_session(
    path: &Path,
) -> Result<CaptureSessionRecovery, CaptureError> {
    let initial = inspect_capture_session_state(path)?;
    if initial != CaptureSessionRecovery::InterruptedRequiresReconciliation {
        return Ok(initial);
    }
    let _state_lock = lock_capture_session_state(path)?;
    let state = read_capture_session_state(path).map_err(|error| {
        CaptureError::InvalidInput(format!(
            "interrupted capture journal is malformed; not guessing a trace session to reconcile: {error}"
        ))
    })?;
    if !matches!(
        state.status,
        CaptureSessionStatus::Active | CaptureSessionStatus::Paused
    ) {
        return inspect_capture_session_state(path);
    }

    let was_running = trace_session_running(&state.session_name)?;
    if was_running
        && let Err(error) = run_command("logman", &["stop", &state.session_name, "-ets"])
        && trace_session_running(&state.session_name)?
    {
        return Err(error);
    }
    // `-ets` traces are usually non-persistent, so delete can legitimately
    // report that no collector definition exists after the stop. Deletion is
    // best-effort cleanup; the fail-closed boundary is that the kernel trace
    // is no longer running.
    let _ = run_command("logman", &["delete", &state.session_name]);
    if trace_session_running(&state.session_name)? {
        return Err(CaptureError::InvalidInput(format!(
            "interrupted capture trace session {} is still running after reconciliation",
            state.session_name
        )));
    }
    cancel_capture_session_state_unlocked(path)?;
    inspect_capture_session_state(path)
}

fn trace_session_running(session_name: &str) -> Result<bool, CaptureError> {
    #[cfg(feature = "test-capture-etw-override")]
    if let Some(path) = test_capture_etw_state_path() {
        return read_test_capture_etw_state(&path)
            .map(|state| state.running_sessions.contains(session_name));
    }

    let output = Command::new("logman").args(["query", "-ets"]).output()?;
    if !output.status.success() {
        return Err(CaptureError::Command {
            command: "logman query -ets".into(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().into(),
        });
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(stdout.lines().any(|line| {
        line.split_whitespace()
            .next()
            .is_some_and(|name| name == session_name)
    }))
}

fn current_epoch_nanoseconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos().min(u128::from(u64::MAX)) as u64)
        .unwrap_or_default()
}

fn pause_capture_session(session_name: &str, path: &Path) -> Result<(), CaptureError> {
    let _state_lock = lock_capture_session_state(path)?;
    let mut state = read_capture_session_state(path)?;
    match state.status {
        CaptureSessionStatus::Paused => return Ok(()),
        CaptureSessionStatus::Active => {}
        CaptureSessionStatus::Finalized | CaptureSessionStatus::Cancelled => {
            return Err(CaptureError::InvalidInput(
                "cannot pause a terminal capture session".into(),
            ));
        }
    }
    state.status = CaptureSessionStatus::Paused;
    state.lifecycle_events.push(CaptureSessionLifecycleEvent {
        kind: CaptureSessionLifecycleKind::Pause,
        epoch_nanoseconds: current_epoch_nanoseconds(),
    });
    write_capture_session_state(path, &state)?;
    run_command("logman", &["stop", session_name, "-ets"])?;
    let _ = run_command("logman", &["delete", session_name]);
    Ok(())
}

fn resume_capture_session(
    config: &CaptureSessionConfig,
    path: &Path,
    next_etl_path: &Path,
) -> Result<(), CaptureError> {
    let _state_lock = lock_capture_session_state(path)?;
    let mut state = read_capture_session_state(path)?;
    match state.status {
        CaptureSessionStatus::Active => return Ok(()),
        CaptureSessionStatus::Paused => {}
        CaptureSessionStatus::Finalized | CaptureSessionStatus::Cancelled => {
            return Err(CaptureError::InvalidInput(
                "cannot resume a terminal capture session".into(),
            ));
        }
    }
    let resume_epoch_nanoseconds = current_epoch_nanoseconds();
    create_trace_session(config, next_etl_path)?;
    state.status = CaptureSessionStatus::Active;
    state.lifecycle_events.push(CaptureSessionLifecycleEvent {
        kind: CaptureSessionLifecycleKind::Resume,
        epoch_nanoseconds: resume_epoch_nanoseconds,
    });
    write_capture_session_state(path, &state)
}

pub fn cancel_capture_session_state(path: &Path) -> Result<bool, CaptureError> {
    if !path.exists() {
        return Ok(false);
    }
    let _state_lock = lock_capture_session_state(path)?;
    cancel_capture_session_state_unlocked(path)
}

fn cancel_capture_session_state_unlocked(path: &Path) -> Result<bool, CaptureError> {
    if !path.exists() {
        return Ok(false);
    }
    let mut state = read_capture_session_state(path)?;
    if !matches!(
        state.status,
        CaptureSessionStatus::Active | CaptureSessionStatus::Paused
    ) {
        return Ok(false);
    }
    state.status = CaptureSessionStatus::Cancelled;
    write_capture_session_state(path, &state)?;
    Ok(true)
}

#[derive(Clone, Default)]
struct VolumeIdentityMergeState {
    merged: BTreeMap<String, String>,
    conflicts: Vec<CaptureVolumeIdentityConflict>,
    conflicted_devices: BTreeSet<String>,
}

fn absorb_volume_identity_snapshot(
    state: &mut VolumeIdentityMergeState,
    snapshot: &BTreeMap<String, String>,
) {
    for (device, mount) in snapshot {
        if state.conflicted_devices.contains(device) {
            continue;
        }
        match state.merged.get(device) {
            None => {
                // A volume observed at any point during the capture remains a
                // candidate after detachment. Device identity, not continued
                // presence at stop time, is what conversion needs.
                state.merged.insert(device.clone(), mount.clone());
            }
            Some(existing) if existing == mount => {}
            Some(existing) => {
                // One device with conflicting namespace identities during the
                // capture cannot be represented by one unambiguous conversion
                // path. Remove it so device paths remain unresolved loss
                // evidence instead of being attributed through a guessed mount.
                let first_mount = existing.clone();
                state.merged.remove(device);
                state.conflicted_devices.insert(device.clone());
                state.conflicts.push(CaptureVolumeIdentityConflict {
                    device: device.clone(),
                    first_mount,
                    conflicting_mount: mount.clone(),
                });
            }
        }
    }
}

#[cfg(test)]
fn merge_volume_identity_snapshots(
    capture_start: &BTreeMap<String, String>,
    capture_stop: &BTreeMap<String, String>,
) -> (BTreeMap<String, String>, Vec<CaptureVolumeIdentityConflict>) {
    let mut state = VolumeIdentityMergeState::default();
    absorb_volume_identity_snapshot(&mut state, capture_start);
    absorb_volume_identity_snapshot(&mut state, capture_stop);
    (state.merged, state.conflicts)
}

struct CaptureResourceWatchdog {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl CaptureResourceWatchdog {
    fn start(
        session_name: String,
        state_path: PathBuf,
        base_etl_path: PathBuf,
        maximum_etl_bytes: u64,
    ) -> std::io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let handle = std::thread::Builder::new()
            .name("wcleaner-capture-resource-watchdog".into())
            .spawn(move || {
                while !thread_stop.load(Ordering::Relaxed) {
                    if capture_etl_bytes(&base_etl_path) >= maximum_etl_bytes {
                        cancel_capture_session_state_resource_limit(&state_path);
                        let _ = run_command("logman", &["stop", &session_name, "-ets"]);
                        let _ = run_command("logman", &["delete", &session_name]);
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            })?;
        Ok(Self {
            stop,
            handle: Some(handle),
        })
    }

    fn finish(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for CaptureResourceWatchdog {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn capture_etl_bytes(base: &Path) -> u64 {
    let mut total = std::fs::metadata(base)
        .map(|metadata| metadata.len())
        .unwrap_or(0);
    for segment_index in 1..1024 {
        let segment = capture_segment_etl_path(base, segment_index);
        let Ok(metadata) = std::fs::metadata(segment) else {
            break;
        };
        total = total.saturating_add(metadata.len());
    }
    total
}

fn cancel_state_for_resource_limit(path: &Path, error: &CaptureError) {
    if matches!(error, CaptureError::ResourceLimit(_)) {
        cancel_capture_session_state_resource_limit(path);
    }
}

fn cancel_capture_session_state_resource_limit(path: &Path) {
    let _ = (|| -> Result<(), CaptureError> {
        let _state_lock = lock_capture_session_state(path)?;
        let mut state = read_capture_session_state(path)?;
        if !matches!(
            state.status,
            CaptureSessionStatus::Active | CaptureSessionStatus::Paused
        ) {
            return Ok(());
        }
        state.lifecycle_events.push(CaptureSessionLifecycleEvent {
            kind: CaptureSessionLifecycleKind::ResourceLimit,
            epoch_nanoseconds: current_epoch_nanoseconds(),
        });
        state.status = CaptureSessionStatus::Cancelled;
        write_capture_session_state(path, &state)
    })();
}

struct VolumeIdentityObserver {
    stop: Arc<AtomicBool>,
    state: Arc<Mutex<VolumeIdentityMergeState>>,
    handle: Option<JoinHandle<()>>,
}

impl VolumeIdentityObserver {
    fn start(initial: BTreeMap<String, String>) -> std::io::Result<Self> {
        let mut initial_state = VolumeIdentityMergeState::default();
        absorb_volume_identity_snapshot(&mut initial_state, &initial);
        let stop = Arc::new(AtomicBool::new(false));
        let state = Arc::new(Mutex::new(initial_state));
        let thread_stop = Arc::clone(&stop);
        let thread_state = Arc::clone(&state);
        let handle = std::thread::Builder::new()
            .name("wcleaner-volume-identity-observer".into())
            .spawn(move || {
                while !thread_stop.load(Ordering::Relaxed) {
                    let snapshot = snapshot_volume_device_map();
                    let mut guard = thread_state
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    absorb_volume_identity_snapshot(&mut guard, &snapshot);
                    drop(guard);
                    std::thread::sleep(Duration::from_millis(1000));
                }
            })?;
        Ok(Self {
            stop,
            state,
            handle: Some(handle),
        })
    }

    fn finish(mut self) -> VolumeIdentityMergeState {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take()
            && handle.join().is_err()
        {
            // A panicked observer still leaves its last successfully merged
            // state behind; conversion remains conservative through conflicts.
        }
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

impl Drop for VolumeIdentityObserver {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn finalize_capture_session_state(path: &Path) -> Result<(), CaptureError> {
    let _state_lock = lock_capture_session_state(path)?;
    let mut state = read_capture_session_state(path)?;
    if !matches!(
        state.status,
        CaptureSessionStatus::Active | CaptureSessionStatus::Paused
    ) {
        return Ok(());
    }
    state.status = CaptureSessionStatus::Finalized;
    write_capture_session_state(path, &state)
}

fn read_capture_session_state(path: &Path) -> Result<CaptureSessionState, CaptureError> {
    let state: CaptureSessionState = serde_json::from_slice(&std::fs::read(path)?)?;
    validate_capture_session_state(&state)?;
    Ok(state)
}

fn write_capture_session_state(
    path: &Path,
    state: &CaptureSessionState,
) -> Result<(), CaptureError> {
    validate_capture_session_state(state)?;
    write_atomic(path, &serde_json::to_vec_pretty(state)?)?;
    Ok(())
}

fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("capture-session-state");
    let temporary = path.with_file_name(format!("{file_name}.tmp-{}", std::process::id()));
    write_durable_file(&temporary, bytes)?;
    match replace_temporary_file(&temporary, path) {
        Ok(()) => sync_parent_directory(path),
        Err(error) => {
            let _ = std::fs::remove_file(&temporary);
            Err(error)
        }
    }
}

fn write_durable_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_WRITE_THROUGH;
        options.custom_flags(FILE_FLAG_WRITE_THROUGH);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn sync_parent_directory(path: &Path) -> std::io::Result<()> {
    let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    else {
        return Ok(());
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
        let directory = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(parent)?;
        directory.sync_all()
    }
    #[cfg(not(windows))]
    {
        std::fs::File::open(parent)?.sync_all()
    }
}

#[cfg(windows)]
fn replace_temporary_file(temporary: &Path, path: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;

    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };

    fn wide(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain(Some(0)).collect()
    }

    let source = wide(temporary);
    let destination = wide(path);
    // SAFETY: both pointers reference null-terminated UTF-16 buffers that live for the call.
    // Same-directory replacement uses the documented replace-existing and write-through flags.
    let moved = unsafe {
        MoveFileExW(
            source.as_ptr(),
            destination.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if moved == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
fn replace_temporary_file(temporary: &Path, path: &Path) -> std::io::Result<()> {
    std::fs::rename(temporary, path)
}

fn lock_capture_session_state(path: &Path) -> Result<std::fs::File, CaptureError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(capture_session_state_lock_path(path))?;
    file.lock_exclusive()?;
    Ok(file)
}

fn capture_session_state_lock_path(path: &Path) -> PathBuf {
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("capture-session-state");
    path.with_file_name(format!("{file_name}.lock"))
}

fn validate_capture_session_state(state: &CaptureSessionState) -> Result<(), CaptureError> {
    if state.schema_version != CAPTURE_SESSION_STATE_SCHEMA_VERSION
        || state.session_name.trim().is_empty()
    {
        return Err(CaptureError::InvalidInput(
            "capture session state has an unsupported schema or empty session name".into(),
        ));
    }
    validate_session_name(&state.session_name)?;
    let mut expected_kind = CaptureSessionLifecycleKind::Pause;
    let mut previous_epoch_nanoseconds = state.started_epoch_seconds.saturating_mul(1_000_000_000);
    for (index, event) in state.lifecycle_events.iter().enumerate() {
        if event.epoch_nanoseconds < previous_epoch_nanoseconds {
            return Err(CaptureError::InvalidInput(
                "capture lifecycle events must be in nondecreasing time order".into(),
            ));
        }
        previous_epoch_nanoseconds = event.epoch_nanoseconds;
        if event.kind == CaptureSessionLifecycleKind::ResourceLimit {
            if index + 1 != state.lifecycle_events.len()
                || state.status != CaptureSessionStatus::Cancelled
            {
                return Err(CaptureError::InvalidInput(
                    "resource-limit lifecycle events must be terminal cancellation evidence".into(),
                ));
            }
            break;
        }
        if event.kind != expected_kind {
            return Err(CaptureError::InvalidInput(
                "capture lifecycle events must alternate pause/resume in nondecreasing time order"
                    .into(),
            ));
        }
        expected_kind = match expected_kind {
            CaptureSessionLifecycleKind::Pause => CaptureSessionLifecycleKind::Resume,
            CaptureSessionLifecycleKind::Resume => CaptureSessionLifecycleKind::Pause,
            CaptureSessionLifecycleKind::ResourceLimit => unreachable!(),
        };
    }
    let ends_paused = state
        .lifecycle_events
        .last()
        .is_some_and(|event| event.kind == CaptureSessionLifecycleKind::Pause);
    match state.status {
        CaptureSessionStatus::Active if ends_paused => Err(CaptureError::InvalidInput(
            "active capture state cannot end with an unpaired pause".into(),
        )),
        CaptureSessionStatus::Paused if !ends_paused => Err(CaptureError::InvalidInput(
            "paused capture state must end with a pause lifecycle event".into(),
        )),
        _ => Ok(()),
    }
}

fn exclude_paused_events(
    events: &mut Vec<crate::types::CaptureEvent>,
    state: &CaptureSessionState,
) -> usize {
    let mut intervals = Vec::new();
    let mut pause_start = None;
    for event in &state.lifecycle_events {
        match event.kind {
            CaptureSessionLifecycleKind::Pause => pause_start = Some(event.epoch_nanoseconds),
            CaptureSessionLifecycleKind::Resume => {
                if let Some(start) = pause_start.take() {
                    intervals.push((start, Some(event.epoch_nanoseconds)));
                }
            }
            CaptureSessionLifecycleKind::ResourceLimit => {}
        }
    }
    if let Some(start) = pause_start {
        intervals.push((start, None));
    }
    if intervals.is_empty() {
        return 0;
    }
    let original_len = events.len();
    events.retain(|event| {
        let Some(timestamp) = event
            .system_time
            .as_deref()
            .and_then(capture_system_time_epoch_nanoseconds)
        else {
            return true;
        };
        !intervals
            .iter()
            .any(|(start, end)| timestamp >= *start && end.is_none_or(|end| timestamp < end))
    });
    original_len - events.len()
}

fn capture_completeness(
    state: &CaptureSessionState,
    trace: &crate::types::ParsedCaptureTrace,
) -> CaptureCompleteness {
    let incomplete = trace.events_lost != 0 || trace.buffers_lost != 0;
    let state = match state.status {
        CaptureSessionStatus::Cancelled => CaptureCompletenessState::Cancelled,
        CaptureSessionStatus::Active | CaptureSessionStatus::Paused => {
            CaptureCompletenessState::RestartBoundaryMissing
        }
        CaptureSessionStatus::Finalized if incomplete => CaptureCompletenessState::Incomplete,
        CaptureSessionStatus::Finalized => CaptureCompletenessState::Complete,
    };
    CaptureCompleteness {
        state,
        events_lost: trace.events_lost,
        buffers_lost: trace.buffers_lost,
    }
}

fn validate_capture_config(config: &CaptureSessionConfig) -> Result<(), CaptureError> {
    validate_session_name(&config.session_name)?;
    validate_capture_buffering(&config.buffering)?;
    validate_capture_resource_limits(&config.resource_limits)?;
    if config.providers.is_empty() {
        return Err(CaptureError::InvalidInput(
            "at least one ETW provider is required".into(),
        ));
    }
    let unique = config.providers.iter().copied().collect::<BTreeSet<_>>();
    if unique.len() != config.providers.len() {
        return Err(CaptureError::InvalidInput(
            "ETW providers must not contain duplicates".into(),
        ));
    }
    let captures_mutations = config
        .providers
        .iter()
        .any(|provider| matches!(provider, CaptureProvider::File | CaptureProvider::Registry));
    if captures_mutations && !unique.contains(&CaptureProvider::Process) {
        return Err(CaptureError::InvalidInput(
            "file or registry capture requires the process provider for attribution evidence"
                .into(),
        ));
    }
    if config.etl_path == config.xml_path {
        return Err(CaptureError::InvalidInput(
            "ETL and XML capture paths must differ".into(),
        ));
    }
    Ok(())
}

fn validate_capture_resource_limits(limits: &CaptureResourceLimits) -> Result<(), CaptureError> {
    if limits.maximum_xml_bytes == 0
        || limits.maximum_events == 0
        || limits.maximum_etl_bytes == 0
        || limits.maximum_conversion_working_set_bytes == 0
        || limits.maximum_conversion_milliseconds == 0
    {
        return Err(CaptureError::InvalidInput(
            "capture XML byte, event, ETL byte, conversion working-set, and conversion time resource limits must be greater than zero"
                .into(),
        ));
    }
    Ok(())
}

fn read_bounded_xml(path: &Path, maximum_bytes: u64) -> Result<String, CaptureError> {
    let file_size = std::fs::metadata(path)?.len();
    if file_size > maximum_bytes {
        return Err(CaptureError::ResourceLimit(format!(
            "tracerpt XML is {file_size} bytes, exceeding the configured limit of {maximum_bytes} bytes"
        )));
    }
    let mut xml = String::new();
    std::fs::File::open(path)?
        .take(maximum_bytes.saturating_add(1))
        .read_to_string(&mut xml)?;
    if xml.len() as u64 > maximum_bytes {
        return Err(CaptureError::ResourceLimit(format!(
            "tracerpt XML exceeded the configured limit of {maximum_bytes} bytes while reading"
        )));
    }
    Ok(xml)
}

fn validate_capture_buffering(buffering: &CaptureBuffering) -> Result<(), CaptureError> {
    if buffering.buffer_size_kb == Some(0) {
        return Err(CaptureError::InvalidInput(
            "ETW buffer size must be greater than zero".into(),
        ));
    }
    if buffering.minimum_buffers.is_none() != buffering.maximum_buffers.is_none() {
        return Err(CaptureError::InvalidInput(
            "ETW minimum and maximum buffer counts must be configured together".into(),
        ));
    }
    if let (Some(minimum), Some(maximum)) = (buffering.minimum_buffers, buffering.maximum_buffers)
        && (minimum == 0 || maximum < minimum)
    {
        return Err(CaptureError::InvalidInput(
            "ETW buffer counts must be nonzero and maximum must be at least minimum".into(),
        ));
    }
    Ok(())
}

fn validate_session_name(session_name: &str) -> Result<(), CaptureError> {
    if session_name.len() > 64
        || session_name.is_empty()
        || !session_name
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
    {
        return Err(CaptureError::InvalidInput(
            "ETW session name must be 1-64 ASCII alphanumeric, dash, or underscore characters"
                .into(),
        ));
    }
    Ok(())
}

fn run_command(program: &str, args: &[&str]) -> Result<(), CaptureError> {
    #[cfg(feature = "test-capture-etw-override")]
    if program == "logman"
        && let Some(path) = test_capture_etw_state_path()
    {
        return run_test_logman_command(&path, args);
    }

    let output = Command::new(program).args(args).output()?;
    if output.status.success() {
        return Ok(());
    }
    Err(CaptureError::Command {
        command: format!("{program} {}", args.join(" ")),
        stderr: String::from_utf8_lossy(&output.stderr).trim().into(),
    })
}

#[cfg(all(test, windows))]
fn run_command_with_working_set_limit(
    program: &str,
    args: &[&str],
    maximum_working_set_bytes: u64,
) -> Result<(), CaptureError> {
    run_command_with_working_set_limit_inner(
        program,
        args,
        maximum_working_set_bytes,
        u64::MAX,
        &[],
        None,
    )
}

fn run_command_with_conversion_output_limit(
    program: &str,
    args: &[&str],
    maximum_working_set_bytes: u64,
    maximum_conversion_milliseconds: u64,
    output_path: &Path,
    maximum_output_bytes: u64,
) -> Result<(), CaptureError> {
    run_command_with_working_set_limit_inner(
        program,
        args,
        maximum_working_set_bytes,
        maximum_conversion_milliseconds,
        &[],
        Some((output_path, maximum_output_bytes)),
    )
}

const CONVERSION_PIPE_RETAINED_BYTES: usize = 64 * 1024;

fn spawn_bounded_pipe_reader(
    mut pipe: impl Read + Send + 'static,
    exceeded: Arc<AtomicBool>,
) -> JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut retained = Vec::new();
        let mut total_bytes = 0usize;
        let mut chunk = [0u8; 8192];
        loop {
            let read = match pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(read) => read,
                Err(_) => break,
            };
            total_bytes = total_bytes.saturating_add(read);
            if total_bytes > CONVERSION_PIPE_RETAINED_BYTES {
                exceeded.store(true, Ordering::SeqCst);
            }
            let remaining = CONVERSION_PIPE_RETAINED_BYTES.saturating_sub(retained.len());
            if remaining > 0 {
                retained.extend_from_slice(&chunk[..read.min(remaining)]);
            }
        }
        retained
    })
}

fn run_command_with_working_set_limit_inner(
    program: &str,
    args: &[&str],
    maximum_working_set_bytes: u64,
    maximum_conversion_milliseconds: u64,
    environment: &[(&str, &str)],
    output_limit: Option<(&Path, u64)>,
) -> Result<(), CaptureError> {
    #[cfg(windows)]
    let conversion_job = ConversionWorkingSetJob::create(maximum_working_set_bytes)?;
    let mut command_builder = Command::new(program);
    command_builder
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, value) in environment {
        command_builder.env(key, value);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        use windows_sys::Win32::System::Threading::CREATE_SUSPENDED;

        command_builder.creation_flags(CREATE_SUSPENDED);
    }
    let mut child = command_builder.spawn()?;
    #[cfg(windows)]
    if let Err(error) = conversion_job.assign_child(&child) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }
    #[cfg(windows)]
    if let Err(error) = resume_suspended_child_main_thread(child.id()) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| std::io::Error::other("child stdout pipe unavailable"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| std::io::Error::other("child stderr pipe unavailable"))?;
    let pipe_limit_exceeded = Arc::new(AtomicBool::new(false));
    let stdout_reader = spawn_bounded_pipe_reader(stdout, pipe_limit_exceeded.clone());
    let stderr_reader = spawn_bounded_pipe_reader(stderr, pipe_limit_exceeded.clone());
    let command = format!("{program} {}", args.join(" "));
    let started = std::time::Instant::now();
    let maximum_conversion_duration = Duration::from_millis(maximum_conversion_milliseconds);
    loop {
        if started.elapsed() >= maximum_conversion_duration {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdout_reader.join();
            let _ = stderr_reader.join();
            return Err(CaptureError::ResourceLimit(format!(
                "{command} exceeded the configured conversion time limit of {maximum_conversion_milliseconds} ms"
            )));
        }
        #[cfg(windows)]
        if conversion_job.memory_limit_signaled() {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdout_reader.join();
            let _ = stderr_reader.join();
            return Err(CaptureError::ResourceLimit(format!(
                "{command} exceeded the OS-enforced conversion memory limit of {maximum_working_set_bytes} bytes"
            )));
        }
        if pipe_limit_exceeded.load(Ordering::SeqCst) {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdout_reader.join();
            let _ = stderr_reader.join();
            return Err(CaptureError::ResourceLimit(format!(
                "{command} exceeded the conversion diagnostic output limit of {CONVERSION_PIPE_RETAINED_BYTES} bytes per pipe"
            )));
        }
        if let Some((output_path, maximum_output_bytes)) = output_limit {
            match std::fs::metadata(output_path) {
                Ok(metadata) if metadata.len() > maximum_output_bytes => {
                    let output_bytes = metadata.len();
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_reader.join();
                    let _ = stderr_reader.join();
                    return Err(CaptureError::ResourceLimit(format!(
                        "{command} produced {output_bytes} bytes of conversion output, exceeding the configured XML limit of {maximum_output_bytes} bytes"
                    )));
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_reader.join();
                    let _ = stderr_reader.join();
                    return Err(error.into());
                }
            }
        }
        if let Some(status) = child.try_wait()? {
            #[cfg(windows)]
            let os_memory_limit_exceeded = conversion_job.memory_limit_signaled();
            #[cfg(not(windows))]
            let os_memory_limit_exceeded = false;
            let _ = stdout_reader.join();
            let stderr_bytes = stderr_reader.join().unwrap_or_default();
            if os_memory_limit_exceeded {
                return Err(CaptureError::ResourceLimit(format!(
                    "{command} exceeded the OS-enforced conversion memory limit of {maximum_working_set_bytes} bytes"
                )));
            }
            if status.success() {
                return Ok(());
            }
            return Err(CaptureError::Command {
                command,
                stderr: String::from_utf8_lossy(&stderr_bytes).trim().into(),
            });
        }
        match process_working_set_bytes(child.id()) {
            Some(working_set) if working_set >= maximum_working_set_bytes => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                return Err(CaptureError::ResourceLimit(format!(
                    "{command} used {working_set} bytes of working-set memory, exceeding the configured conversion limit of {maximum_working_set_bytes} bytes"
                )));
            }
            Some(_) => {}
            None => {
                if child.try_wait()?.is_some() {
                    continue;
                }
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                return Err(CaptureError::ResourceLimit(format!(
                    "{command} working-set memory could not be observed; conversion was stopped fail-closed"
                )));
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(windows)]
fn resume_suspended_child_main_thread(process_id: u32) -> Result<(), CaptureError> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
    };
    use windows_sys::Win32::System::Threading::{OpenThread, ResumeThread, THREAD_SUSPEND_RESUME};

    // SAFETY: every Windows handle opened here is closed before returning.
    // `entry` is valid writable THREADENTRY32 storage whose dwSize field is
    // initialized as required by the Toolhelp API.
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error().into());
        }
        let mut entry = THREADENTRY32::default();
        entry.dwSize = std::mem::size_of_val(&entry) as u32;
        let mut thread_id = None;
        if Thread32First(snapshot, &mut entry) != 0 {
            loop {
                if entry.th32OwnerProcessID == process_id {
                    thread_id = Some(entry.th32ThreadID);
                    break;
                }
                if Thread32Next(snapshot, &mut entry) == 0 {
                    break;
                }
            }
        }
        let _ = CloseHandle(snapshot);
        let Some(thread_id) = thread_id else {
            return Err(
                std::io::Error::other("suspended conversion child thread not found").into(),
            );
        };
        let thread = OpenThread(THREAD_SUSPEND_RESUME, 0, thread_id);
        if thread.is_null() {
            return Err(std::io::Error::last_os_error().into());
        }
        let previous_suspend_count = ResumeThread(thread);
        let resume_error = (previous_suspend_count == u32::MAX).then(std::io::Error::last_os_error);
        let _ = CloseHandle(thread);
        if let Some(error) = resume_error {
            return Err(error.into());
        }
    }
    Ok(())
}

#[cfg(windows)]
struct ConversionWorkingSetJob {
    handle: windows_sys::Win32::Foundation::HANDLE,
    completion_port: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
impl ConversionWorkingSetJob {
    fn create(maximum_working_set_bytes: u64) -> Result<Self, CaptureError> {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::IO::CreateIoCompletionPort;
        use windows_sys::Win32::System::JobObjects::{
            CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
            JOB_OBJECT_LIMIT_WORKINGSET, JOBOBJECT_ASSOCIATE_COMPLETION_PORT,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectAssociateCompletionPortInformation,
            JobObjectExtendedLimitInformation, SetInformationJobObject,
        };

        let maximum_working_set = usize::try_from(maximum_working_set_bytes)
            .unwrap_or(usize::MAX)
            .max(1024 * 1024);
        // SAFETY: the job object and completion port created here are either
        // configured and owned by the returned RAII wrapper or closed before
        // returning the error. All information structures are valid for the
        // exact size passed to SetInformationJobObject.
        unsafe {
            let handle = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if handle.is_null() {
                return Err(std::io::Error::last_os_error().into());
            }
            let completion_port =
                CreateIoCompletionPort(INVALID_HANDLE_VALUE, std::ptr::null_mut(), 0, 1);
            if completion_port.is_null() {
                let error = std::io::Error::last_os_error();
                let _ = CloseHandle(handle);
                return Err(error.into());
            }
            let association = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
                CompletionKey: std::ptr::null_mut(),
                CompletionPort: completion_port,
            };
            if SetInformationJobObject(
                handle,
                JobObjectAssociateCompletionPortInformation,
                (&association as *const JOBOBJECT_ASSOCIATE_COMPLETION_PORT).cast(),
                std::mem::size_of_val(&association) as u32,
            ) == 0
            {
                let error = std::io::Error::last_os_error();
                let _ = CloseHandle(completion_port);
                let _ = CloseHandle(handle);
                return Err(error.into());
            }
            let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_WORKINGSET
                | JOB_OBJECT_LIMIT_PROCESS_MEMORY
                | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            // Windows rejects zero or very small working-set minima. The
            // one-MiB floor does not weaken enforcement for useful
            // capture limits; stricter sub-MiB test limits remain enforced by
            // the polling watchdog even though the OS object cannot express
            // them exactly.
            info.BasicLimitInformation.MinimumWorkingSetSize = 1024 * 1024;
            info.BasicLimitInformation.MaximumWorkingSetSize = maximum_working_set;
            info.ProcessMemoryLimit = maximum_working_set;
            if SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of_val(&info) as u32,
            ) == 0
            {
                let error = std::io::Error::last_os_error();
                let _ = CloseHandle(completion_port);
                let _ = CloseHandle(handle);
                return Err(error.into());
            }
            Ok(Self {
                handle,
                completion_port,
            })
        }
    }

    fn assign_child(&self, child: &std::process::Child) -> Result<(), CaptureError> {
        use std::os::windows::io::{AsHandle, AsRawHandle};
        use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;

        let process = child.as_handle().as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
        // SAFETY: both handles are valid for the duration of this call. The
        // child handle is borrowed from the live Child and is not closed here;
        // the job remains owned by self.
        unsafe {
            if AssignProcessToJobObject(self.handle, process) == 0 {
                return Err(std::io::Error::last_os_error().into());
            }
        }
        Ok(())
    }

    fn memory_limit_signaled(&self) -> bool {
        use windows_sys::Win32::System::IO::{GetQueuedCompletionStatus, OVERLAPPED};

        const JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT: u32 = 9;

        let mut signaled = false;
        loop {
            let mut message = 0u32;
            let mut completion_key = 0usize;
            let mut overlapped: *mut OVERLAPPED = std::ptr::null_mut();
            // SAFETY: the completion port is owned by self and all output
            // pointers reference valid local storage for the duration of the
            // nonblocking query.
            let result = unsafe {
                GetQueuedCompletionStatus(
                    self.completion_port,
                    &mut message,
                    &mut completion_key,
                    &mut overlapped,
                    0,
                )
            };
            if result == 0 {
                return signaled;
            }
            if message == JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT {
                signaled = true;
            }
        }
    }
}

#[cfg(windows)]
impl Drop for ConversionWorkingSetJob {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::CloseHandle;
        // SAFETY: self owns both handles and drops each exactly once.
        unsafe {
            let _ = CloseHandle(self.completion_port);
            let _ = CloseHandle(self.handle);
        }
    }
}

#[cfg(windows)]
fn process_working_set_bytes(process_id: u32) -> Option<u64> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::ProcessStatus::{
        GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

    // SAFETY: the process handle opened here is queried and closed within
    // this scope. `counters` is a valid writable PROCESS_MEMORY_COUNTERS
    // whose cb field matches its size.
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, process_id);
        if process.is_null() {
            return None;
        }
        let mut counters = PROCESS_MEMORY_COUNTERS::default();
        counters.cb = std::mem::size_of_val(&counters) as u32;
        let result = GetProcessMemoryInfo(process, &mut counters, counters.cb);
        let _ = CloseHandle(process);
        (result != 0).then_some(counters.WorkingSetSize as u64)
    }
}

#[cfg(not(windows))]
fn process_working_set_bytes(_process_id: u32) -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn late_inserted_volume_identity_is_added_at_capture_stop() {
        let start = BTreeMap::from([(r"\device\harddiskvolume1".to_string(), "c:".to_string())]);
        let stop = BTreeMap::from([
            (r"\device\harddiskvolume1".to_string(), "c:".to_string()),
            (
                r"\device\harddiskvolume9".to_string(),
                r"c:\mounts\late".to_string(),
            ),
        ]);
        let (merged, conflicts) = merge_volume_identity_snapshots(&start, &stop);
        assert!(conflicts.is_empty());
        assert_eq!(
            merged.get(r"\device\harddiskvolume9"),
            Some(&r"c:\mounts\late".to_string())
        );
    }

    #[test]
    fn remounted_volume_identity_conflict_is_removed_and_reported() {
        let start = BTreeMap::from([(
            r"\device\harddiskvolume9".to_string(),
            r"c:\mounts\before".to_string(),
        )]);
        let stop = BTreeMap::from([(
            r"\device\harddiskvolume9".to_string(),
            r"c:\mounts\after".to_string(),
        )]);
        let (merged, conflicts) = merge_volume_identity_snapshots(&start, &stop);
        assert!(!merged.contains_key(r"\device\harddiskvolume9"));
        assert_eq!(
            conflicts,
            vec![CaptureVolumeIdentityConflict {
                device: r"\device\harddiskvolume9".to_string(),
                first_mount: r"c:\mounts\before".to_string(),
                conflicting_mount: r"c:\mounts\after".to_string(),
            }]
        );
    }

    #[test]
    fn transient_volume_identity_is_retained_after_detach_before_stop() {
        let start = BTreeMap::from([(r"\device\harddiskvolume1".to_string(), "c:".to_string())]);
        let transient = BTreeMap::from([
            (r"\device\harddiskvolume1".to_string(), "c:".to_string()),
            (
                r"\device\harddiskvolume9".to_string(),
                r"c:\mounts\transient".to_string(),
            ),
        ]);
        let stop = BTreeMap::from([(r"\device\harddiskvolume1".to_string(), "c:".to_string())]);
        let mut state = VolumeIdentityMergeState::default();
        for snapshot in [&start, &transient, &stop] {
            absorb_volume_identity_snapshot(&mut state, snapshot);
        }
        assert!(state.conflicts.is_empty());
        assert_eq!(
            state.merged.get(r"\device\harddiskvolume9"),
            Some(&r"c:\mounts\transient".to_string())
        );
    }

    #[test]
    fn conflicting_transient_volume_identity_is_reported_once() {
        let first = BTreeMap::from([(
            r"\device\harddiskvolume9".to_string(),
            r"c:\mounts\first".to_string(),
        )]);
        let second = BTreeMap::from([(
            r"\device\harddiskvolume9".to_string(),
            r"c:\mounts\second".to_string(),
        )]);
        let mut state = VolumeIdentityMergeState::default();
        for snapshot in [&first, &second, &first, &second] {
            absorb_volume_identity_snapshot(&mut state, snapshot);
        }
        assert!(!state.merged.contains_key(r"\device\harddiskvolume9"));
        assert_eq!(state.conflicts.len(), 1);
        assert_eq!(state.conflicts[0].first_mount, r"c:\mounts\first");
        assert_eq!(state.conflicts[0].conflicting_mount, r"c:\mounts\second");
    }

    #[test]
    fn production_buffering_defaults_are_bounded_and_valid() {
        let buffering = CaptureBuffering::default();
        assert_eq!(buffering.buffer_size_kb, Some(128));
        assert_eq!(buffering.minimum_buffers, Some(32));
        assert_eq!(buffering.maximum_buffers, Some(512));
        validate_capture_buffering(&buffering).expect("production buffering defaults");
    }

    #[test]
    fn capture_provider_keywords_are_minimized_to_consumed_event_families() {
        assert_eq!(CaptureProvider::File.provider_keywords(), 0x1e90);
        assert_eq!(CaptureProvider::Process.provider_keywords(), 0x10);
        assert_eq!(CaptureProvider::Registry.provider_keywords(), 0x7301);
    }

    #[test]
    fn system_buffering_can_be_selected_explicitly() {
        let buffering = CaptureBuffering::system_default();
        assert_eq!(buffering.buffer_size_kb, None);
        assert_eq!(buffering.minimum_buffers, None);
        assert_eq!(buffering.maximum_buffers, None);
        validate_capture_buffering(&buffering).expect("system buffering defaults");
    }

    #[test]
    fn cancellation_is_not_rewritten_as_finalized() {
        let temporary = tempfile::tempdir().unwrap();
        let state_path = temporary.path().join("capture.session-state.json");
        write_capture_session_state(
            &state_path,
            &CaptureSessionState {
                schema_version: CAPTURE_SESSION_STATE_SCHEMA_VERSION,
                session_name: "wc-test".into(),
                owner_process_id: 1,
                started_epoch_seconds: 1,
                status: CaptureSessionStatus::Active,
                lifecycle_events: Vec::new(),
                volume_device_map: Default::default(),
            },
        )
        .unwrap();
        assert!(cancel_capture_session_state(&state_path).unwrap());
        finalize_capture_session_state(&state_path).unwrap();
        assert_eq!(
            inspect_capture_session_state(&state_path).unwrap(),
            CaptureSessionRecovery::CancelledDiscard
        );
        assert!(capture_session_state_lock_path(&state_path).exists());
        assert!(
            !std::fs::read_dir(temporary.path())
                .unwrap()
                .filter_map(Result::ok)
                .any(|entry| entry.file_name().to_string_lossy().contains(".tmp-")),
            "state replacement must not leave temporary journal files"
        );
    }

    #[test]
    fn concurrent_cancel_and_finalize_transitions_leave_valid_terminal_state() {
        let temporary = tempfile::tempdir().unwrap();
        let state_path = temporary.path().join("capture.session-state.json");
        write_capture_session_state(
            &state_path,
            &CaptureSessionState {
                schema_version: CAPTURE_SESSION_STATE_SCHEMA_VERSION,
                session_name: "wc-test".into(),
                owner_process_id: 1,
                started_epoch_seconds: 1,
                status: CaptureSessionStatus::Active,
                lifecycle_events: Vec::new(),
                volume_device_map: Default::default(),
            },
        )
        .unwrap();
        let mut threads = Vec::new();
        for _ in 0..4 {
            let path = state_path.clone();
            threads.push(std::thread::spawn(move || {
                cancel_capture_session_state(&path).map(|_| ())
            }));
            let path = state_path.clone();
            threads.push(std::thread::spawn(move || {
                finalize_capture_session_state(&path)
            }));
        }
        for thread in threads {
            thread.join().unwrap().unwrap();
        }
        let recovery = inspect_capture_session_state(&state_path).unwrap();
        assert!(matches!(
            recovery,
            CaptureSessionRecovery::CancelledDiscard | CaptureSessionRecovery::Finalized
        ));
    }

    #[test]
    fn paused_state_can_cancel_or_finalize_without_losing_lifecycle_boundaries() {
        let temporary = tempfile::tempdir().unwrap();
        let state_path = temporary.path().join("capture.session-state.json");
        let paused_state = CaptureSessionState {
            schema_version: CAPTURE_SESSION_STATE_SCHEMA_VERSION,
            session_name: "wc-test".into(),
            owner_process_id: 1,
            started_epoch_seconds: 10,
            status: CaptureSessionStatus::Paused,
            volume_device_map: Default::default(),
            lifecycle_events: vec![
                CaptureSessionLifecycleEvent {
                    kind: CaptureSessionLifecycleKind::Pause,
                    epoch_nanoseconds: 11_000_000_000,
                },
                CaptureSessionLifecycleEvent {
                    kind: CaptureSessionLifecycleKind::Resume,
                    epoch_nanoseconds: 12_000_000_000,
                },
                CaptureSessionLifecycleEvent {
                    kind: CaptureSessionLifecycleKind::Pause,
                    epoch_nanoseconds: 13_000_000_000,
                },
            ],
        };
        write_capture_session_state(&state_path, &paused_state).unwrap();
        finalize_capture_session_state(&state_path).unwrap();
        let finalized = read_capture_session_state(&state_path).unwrap();
        assert_eq!(finalized.status, CaptureSessionStatus::Finalized);
        assert_eq!(finalized.lifecycle_events.len(), 3);

        write_capture_session_state(&state_path, &paused_state).unwrap();
        assert!(cancel_capture_session_state(&state_path).unwrap());
        let cancelled = read_capture_session_state(&state_path).unwrap();
        assert_eq!(cancelled.status, CaptureSessionStatus::Cancelled);
        assert_eq!(cancelled.lifecycle_events.len(), 3);
    }

    #[test]
    fn paused_intervals_exclude_timestamped_events_conservatively() {
        let state = CaptureSessionState {
            schema_version: CAPTURE_SESSION_STATE_SCHEMA_VERSION,
            session_name: "wc-test".into(),
            owner_process_id: 1,
            started_epoch_seconds: 0,
            status: CaptureSessionStatus::Finalized,
            volume_device_map: Default::default(),
            lifecycle_events: vec![
                CaptureSessionLifecycleEvent {
                    kind: CaptureSessionLifecycleKind::Pause,
                    epoch_nanoseconds: 100,
                },
                CaptureSessionLifecycleEvent {
                    kind: CaptureSessionLifecycleKind::Resume,
                    epoch_nanoseconds: 200,
                },
                CaptureSessionLifecycleEvent {
                    kind: CaptureSessionLifecycleKind::Pause,
                    epoch_nanoseconds: 300,
                },
            ],
        };
        let event = |fraction: &str| crate::types::CaptureEvent {
            system_time: Some(format!("1970-01-01T00:00:00.{fraction}+00:00")),
            ..Default::default()
        };
        let mut events = vec![
            event("000000050"),
            event("000000100"),
            event("000000150"),
            event("000000200"),
            event("000000250"),
            event("000000350"),
            crate::types::CaptureEvent::default(),
        ];
        assert_eq!(exclude_paused_events(&mut events, &state), 3);
        let retained = events
            .iter()
            .filter_map(|event| event.system_time.as_deref())
            .collect::<Vec<_>>();
        assert_eq!(
            retained,
            vec![
                "1970-01-01T00:00:00.000000050+00:00",
                "1970-01-01T00:00:00.000000200+00:00",
                "1970-01-01T00:00:00.000000250+00:00",
            ]
        );
        assert!(events.iter().any(|event| event.system_time.is_none()));
    }

    #[test]
    fn malformed_lifecycle_boundaries_are_interrupted_not_complete() {
        let temporary = tempfile::tempdir().unwrap();
        let state_path = temporary.path().join("capture.session-state.json");
        let mut state = CaptureSessionState {
            schema_version: CAPTURE_SESSION_STATE_SCHEMA_VERSION,
            session_name: "wc-test".into(),
            owner_process_id: 1,
            started_epoch_seconds: 10,
            status: CaptureSessionStatus::Finalized,
            volume_device_map: Default::default(),
            lifecycle_events: vec![CaptureSessionLifecycleEvent {
                kind: CaptureSessionLifecycleKind::Resume,
                epoch_nanoseconds: 11_000_000_000,
            }],
        };
        write_capture_session_state(&state_path, &state).unwrap_err();
        state.lifecycle_events = vec![
            CaptureSessionLifecycleEvent {
                kind: CaptureSessionLifecycleKind::Pause,
                epoch_nanoseconds: 11_000_000_000,
            },
            CaptureSessionLifecycleEvent {
                kind: CaptureSessionLifecycleKind::Pause,
                epoch_nanoseconds: 12_000_000_000,
            },
        ];
        write_capture_session_state(&state_path, &state).unwrap_err();
        state.status = CaptureSessionStatus::Active;
        state.lifecycle_events.pop();
        std::fs::write(&state_path, serde_json::to_vec_pretty(&state).unwrap()).unwrap();
        assert_eq!(
            inspect_capture_session_state(&state_path).unwrap(),
            CaptureSessionRecovery::InterruptedRequiresReconciliation
        );
    }

    #[test]
    fn malformed_interrupted_state_fails_closed_without_rewriting_evidence() {
        let temporary = tempfile::tempdir().unwrap();
        let state_path = temporary.path().join("capture.session-state.json");
        std::fs::write(&state_path, "not-json").unwrap();
        let error = reconcile_interrupted_capture_session(&state_path).unwrap_err();
        assert!(matches!(error, CaptureError::InvalidInput(_)));
        assert_eq!(std::fs::read_to_string(&state_path).unwrap(), "not-json");
        assert_eq!(
            inspect_capture_session_state(&state_path).unwrap(),
            CaptureSessionRecovery::InterruptedRequiresReconciliation
        );
    }

    #[test]
    fn malformed_or_active_state_is_interrupted_not_complete() {
        let temporary = tempfile::tempdir().unwrap();
        let state_path = temporary.path().join("capture.session-state.json");
        std::fs::write(&state_path, "not-json").unwrap();
        assert_eq!(
            inspect_capture_session_state(&state_path).unwrap(),
            CaptureSessionRecovery::InterruptedRequiresReconciliation
        );
    }

    #[test]
    fn existing_capture_artifacts_block_reentrant_start() {
        let temporary = tempfile::tempdir().unwrap();
        let etl_path = temporary.path().join("capture.etl");
        std::fs::write(capture_session_state_path(&etl_path), "prior-state").unwrap();
        let config = CaptureSessionConfig::file_system(
            "wc-test",
            &etl_path,
            temporary.path().join("capture.xml"),
        );
        assert!(matches!(
            CaptureSession::start(config),
            Err(CaptureError::InvalidInput(message)) if message.contains("already exist")
        ));
    }

    #[test]
    fn mutation_capture_requires_process_evidence() {
        let temporary = tempfile::tempdir().unwrap();
        let mut config = CaptureSessionConfig::file_system(
            "wc-test",
            temporary.path().join("capture.etl"),
            temporary.path().join("capture.xml"),
        );
        config
            .providers
            .retain(|provider| *provider != CaptureProvider::Process);
        assert!(matches!(
            validate_capture_config(&config),
            Err(CaptureError::InvalidInput(message)) if message.contains("process provider")
        ));
    }

    #[test]
    fn zero_resource_limits_fail_closed_before_capture_starts() {
        let temporary = tempfile::tempdir().unwrap();
        let mut config = CaptureSessionConfig::file_system(
            "wc-test",
            temporary.path().join("capture.etl"),
            temporary.path().join("capture.xml"),
        );
        config.resource_limits.maximum_xml_bytes = 0;
        assert!(matches!(
            validate_capture_config(&config),
            Err(CaptureError::InvalidInput(message)) if message.contains("resource limits")
        ));
        config.resource_limits.maximum_xml_bytes = 1;
        config.resource_limits.maximum_events = 0;
        assert!(matches!(
            validate_capture_config(&config),
            Err(CaptureError::InvalidInput(message)) if message.contains("resource limits")
        ));
        config.resource_limits.maximum_events = 1;
        config.resource_limits.maximum_etl_bytes = 0;
        assert!(matches!(
            validate_capture_config(&config),
            Err(CaptureError::InvalidInput(message)) if message.contains("resource limits")
        ));
        config.resource_limits.maximum_etl_bytes = 1;
        config.resource_limits.maximum_conversion_working_set_bytes = 0;
        assert!(matches!(
            validate_capture_config(&config),
            Err(CaptureError::InvalidInput(message)) if message.contains("resource limits")
        ));
        config.resource_limits.maximum_conversion_working_set_bytes = 1;
        config.resource_limits.maximum_conversion_milliseconds = 0;
        assert!(matches!(
            validate_capture_config(&config),
            Err(CaptureError::InvalidInput(message)) if message.contains("resource limits")
        ));
    }

    #[test]
    fn legacy_resource_limit_json_uses_bounded_etl_default() {
        let limits: CaptureResourceLimits =
            serde_json::from_str(r#"{"maximum_xml_bytes":1024,"maximum_events":10}"#).unwrap();
        assert_eq!(limits.maximum_xml_bytes, 1024);
        assert_eq!(limits.maximum_events, 10);
        assert_eq!(limits.maximum_etl_bytes, 512 * 1024 * 1024);
        assert_eq!(
            limits.maximum_conversion_working_set_bytes,
            512 * 1024 * 1024
        );
        assert_eq!(limits.maximum_conversion_milliseconds, 15 * 60 * 1000);
    }

    #[cfg(windows)]
    #[test]
    fn conversion_working_set_limit_stops_a_running_child() {
        let error = run_command_with_working_set_limit("cmd", &["/c", "timeout", "/t", "5"], 1)
            .unwrap_err();
        assert!(matches!(error, CaptureError::ResourceLimit(_)));
        run_command_with_working_set_limit("cmd", &["/c", "exit", "0"], u64::MAX).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn conversion_time_limit_stops_a_running_child() {
        let error = run_command_with_working_set_limit_inner(
            "cmd",
            &["/c", "timeout", "/t", "5"],
            u64::MAX,
            1,
            &[],
            None,
        )
        .unwrap_err();
        assert!(
            matches!(error, CaptureError::ResourceLimit(message) if message.contains("conversion time limit"))
        );
    }

    #[cfg(windows)]
    #[test]
    fn conversion_memory_eater_helper() {
        if std::env::var_os("WCLEANER_CONVERSION_MEMORY_EATER").is_none() {
            return;
        }
        let mut chunks = Vec::new();
        for _ in 0..64 {
            chunks.push(Vec::<u8>::with_capacity(1024 * 1024));
            thread::sleep(Duration::from_millis(5));
        }
        std::hint::black_box(&chunks);
        thread::sleep(Duration::from_secs(5));
    }

    #[cfg(windows)]
    #[test]
    fn conversion_pipe_writer_helper() {
        if std::env::var_os("WCLEANER_CONVERSION_PIPE_WRITER").is_none() {
            return;
        }
        let chunk = [b'x'; 8192];
        let mut stderr = std::io::stderr();
        for _ in 0..20 {
            stderr.write_all(&chunk).unwrap();
        }
    }

    #[cfg(windows)]
    #[test]
    fn conversion_pipe_output_is_bounded() {
        let executable = std::env::current_exe().unwrap();
        let program = executable.to_str().unwrap();
        let error = run_command_with_working_set_limit_inner(
            program,
            &[
                "session::tests::conversion_pipe_writer_helper",
                "--exact",
                "--nocapture",
            ],
            u64::MAX,
            u64::MAX,
            &[("WCLEANER_CONVERSION_PIPE_WRITER", "1")],
            None,
        )
        .unwrap_err();
        assert!(
            matches!(error, CaptureError::ResourceLimit(message) if message.contains("diagnostic output"))
        );
    }

    #[cfg(windows)]
    #[test]
    fn conversion_output_writer_helper() {
        let Some(output_path) = std::env::var_os("WCLEANER_CONVERSION_OUTPUT_WRITER") else {
            return;
        };
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(output_path)
            .unwrap();
        use std::io::Write as _;
        for _ in 0..64 {
            file.write_all(&[7u8; 1024]).unwrap();
            // Stay slower than the monitor polling interval so full-suite
            // scheduling load cannot let the helper finish before the output
            // limiter observes the violation.
            thread::sleep(Duration::from_millis(25));
        }
    }

    #[cfg(windows)]
    #[test]
    fn conversion_output_growth_is_stopped_during_conversion() {
        let temporary = tempfile::tempdir().unwrap();
        let output_path = temporary.path().join("conversion.xml");
        let executable = std::env::current_exe().unwrap();
        let program = executable.to_str().unwrap();
        let output_path_text = output_path.to_str().unwrap().to_string();
        let error = run_command_with_working_set_limit_inner(
            program,
            &[
                "session::tests::conversion_output_writer_helper",
                "--exact",
                "--nocapture",
            ],
            u64::MAX,
            u64::MAX,
            &[("WCLEANER_CONVERSION_OUTPUT_WRITER", &output_path_text)],
            Some((&output_path, 4096)),
        )
        .unwrap_err();
        assert!(
            matches!(&error, CaptureError::ResourceLimit(message) if message.contains("conversion output")),
            "unexpected error: {error:?}"
        );
        let final_len = std::fs::metadata(&output_path).unwrap().len();
        assert!(final_len > 4096);
        assert!(final_len < 20 * 1024);
    }

    #[cfg(windows)]
    #[test]
    fn conversion_job_object_reports_hard_memory_limit() {
        let executable = std::env::current_exe().unwrap();
        let program = executable.to_str().unwrap();
        let error = run_command_with_working_set_limit_inner(
            program,
            &[
                "session::tests::conversion_memory_eater_helper",
                "--exact",
                "--nocapture",
            ],
            16 * 1024 * 1024,
            u64::MAX,
            &[("WCLEANER_CONVERSION_MEMORY_EATER", "1")],
            None,
        )
        .unwrap_err();
        assert!(
            matches!(&error, CaptureError::ResourceLimit(message) if message.contains("OS-enforced")),
            "unexpected error: {error:?}"
        );
    }

    #[test]
    fn etl_byte_accounting_includes_numbered_pause_segments() {
        let temporary = tempfile::tempdir().unwrap();
        let base = temporary.path().join("capture.etl");
        std::fs::write(&base, b"1234").unwrap();
        std::fs::write(capture_segment_etl_path(&base, 1), b"123").unwrap();
        std::fs::write(capture_segment_etl_path(&base, 2), b"12").unwrap();
        assert_eq!(capture_etl_bytes(&base), 9);
    }

    #[test]
    fn logman_maximum_megabytes_rounds_up_with_a_one_mb_floor() {
        assert_eq!(capture_logman_maximum_megabytes(1), 1);
        assert_eq!(capture_logman_maximum_megabytes(512 * 1024 * 1024), 512);
        assert_eq!(capture_logman_maximum_megabytes(512 * 1024 * 1024 + 1), 513);
    }

    #[test]
    fn resource_limit_lifecycle_is_valid_only_as_terminal_cancellation() {
        let base = CaptureSessionState {
            schema_version: CAPTURE_SESSION_STATE_SCHEMA_VERSION,
            session_name: "wc-test".into(),
            owner_process_id: 1,
            started_epoch_seconds: 10,
            status: CaptureSessionStatus::Cancelled,
            volume_device_map: Default::default(),
            lifecycle_events: vec![CaptureSessionLifecycleEvent {
                kind: CaptureSessionLifecycleKind::ResourceLimit,
                epoch_nanoseconds: 11_000_000_000,
            }],
        };
        validate_capture_session_state(&base).unwrap();

        let mut active = base.clone();
        active.status = CaptureSessionStatus::Active;
        validate_capture_session_state(&active).unwrap_err();

        let mut trailing = base.clone();
        trailing
            .lifecycle_events
            .push(CaptureSessionLifecycleEvent {
                kind: CaptureSessionLifecycleKind::Pause,
                epoch_nanoseconds: 12_000_000_000,
            });
        validate_capture_session_state(&trailing).unwrap_err();
    }

    #[test]
    fn bounded_xml_reader_rejects_oversized_input_without_reading_it_all() {
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().join("capture.xml");
        std::fs::write(&path, "123456789").unwrap();
        assert!(matches!(
            read_bounded_xml(&path, 8),
            Err(CaptureError::ResourceLimit(message)) if message.contains("9 bytes")
        ));
        assert_eq!(read_bounded_xml(&path, 9).unwrap(), "123456789");
    }
}
