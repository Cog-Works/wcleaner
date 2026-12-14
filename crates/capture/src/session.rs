use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use fs2::FileExt as _;

use crate::error::CaptureError;
use crate::tracerpt::parse_tracerpt_xml_detailed;
use crate::types::{
    CAPTURE_SESSION_STATE_SCHEMA_VERSION, CaptureBuffering, CaptureCompleteness,
    CaptureCompletenessState, CaptureProvider, CaptureRecording, CaptureResourceLimits,
    CaptureSessionConfig, CaptureSessionRecovery, CaptureSessionState, CaptureSessionStatus,
};

pub struct CaptureSession {
    config: CaptureSessionConfig,
    state_path: PathBuf,
    active: bool,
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
        let providers_path = config.etl_path.with_extension("providers.txt");
        let providers = config
            .providers
            .iter()
            .map(|provider| format!("{}\n", provider.provider_name()))
            .collect::<String>();
        std::fs::write(&providers_path, providers)?;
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
            },
        )?;

        let mut create_args = vec![
            "create".to_string(),
            "trace".to_string(),
            config.session_name.clone(),
            "-pf".to_string(),
            providers_path.display().to_string(),
            "-o".to_string(),
            config.etl_path.display().to_string(),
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
        create_args.push("-ets".into());
        let create_arg_refs = create_args.iter().map(String::as_str).collect::<Vec<_>>();
        let create_result = run_command("logman", &create_arg_refs);
        let _ = std::fs::remove_file(&providers_path);
        if let Err(error) = create_result {
            let _ = cancel_capture_session_state_unlocked(&state_path);
            return Err(error);
        }
        Ok(Self {
            config,
            state_path,
            active: true,
        })
    }

    pub fn config(&self) -> &CaptureSessionConfig {
        &self.config
    }

    pub fn state_path(&self) -> &Path {
        &self.state_path
    }

    pub fn cancel(mut self) -> Result<(), CaptureError> {
        let cancel_result = cancel_capture_session_state(&self.state_path);
        let stop_result = run_command("logman", &["stop", &self.config.session_name, "-ets"]);
        let _ = run_command("logman", &["delete", &self.config.session_name]);
        if stop_result.is_ok() {
            self.active = false;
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

    pub fn stop_and_parse(mut self) -> Result<CaptureRecording, CaptureError> {
        if !self.active {
            return Err(CaptureError::InvalidInput(
                "capture session is no longer active".into(),
            ));
        }
        run_command("logman", &["stop", &self.config.session_name, "-ets"])?;
        let _ = run_command("logman", &["delete", &self.config.session_name]);
        self.active = false;
        run_command(
            "tracerpt",
            &[
                &self.config.etl_path.display().to_string(),
                "-o",
                &self.config.xml_path.display().to_string(),
                "-of",
                "XML",
                "-lr",
                "-y",
            ],
        )?;
        let xml = read_bounded_xml(
            &self.config.xml_path,
            self.config.resource_limits.maximum_xml_bytes,
        )?;
        let trace_bytes = xml.len() as u64;
        let trace = parse_tracerpt_xml_detailed(&xml)?;
        if trace.events.len() > self.config.resource_limits.maximum_events {
            return Err(CaptureError::ResourceLimit(format!(
                "tracerpt XML contains {} events, exceeding the configured limit of {}",
                trace.events.len(),
                self.config.resource_limits.maximum_events
            )));
        }
        finalize_capture_session_state(&self.state_path)?;
        let session_state = read_capture_session_state(&self.state_path)?;
        let completeness = capture_completeness(&session_state, &trace);
        Ok(CaptureRecording {
            trace,
            completeness,
            session_state,
            trace_bytes,
        })
    }
}

impl Drop for CaptureSession {
    fn drop(&mut self) {
        if self.active {
            let _ = run_command("logman", &["stop", &self.config.session_name, "-ets"]);
            let _ = run_command("logman", &["delete", &self.config.session_name]);
        }
    }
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
    if state.schema_version != CAPTURE_SESSION_STATE_SCHEMA_VERSION
        || state.session_name.trim().is_empty()
    {
        return Ok(CaptureSessionRecovery::InterruptedRequiresReconciliation);
    }
    Ok(match state.status {
        CaptureSessionStatus::Active => CaptureSessionRecovery::InterruptedRequiresReconciliation,
        CaptureSessionStatus::Finalized => CaptureSessionRecovery::Finalized,
        CaptureSessionStatus::Cancelled => CaptureSessionRecovery::CancelledDiscard,
    })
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
    if state.status != CaptureSessionStatus::Active {
        return Ok(false);
    }
    state.status = CaptureSessionStatus::Cancelled;
    write_capture_session_state(path, &state)?;
    Ok(true)
}

fn finalize_capture_session_state(path: &Path) -> Result<(), CaptureError> {
    let _state_lock = lock_capture_session_state(path)?;
    let mut state = read_capture_session_state(path)?;
    if state.status != CaptureSessionStatus::Active {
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
    std::fs::write(&temporary, bytes)?;
    match replace_temporary_file(&temporary, path) {
        Ok(()) => Ok(()),
        Err(error) => {
            let _ = std::fs::remove_file(&temporary);
            Err(error)
        }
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
    validate_session_name(&state.session_name)
}

fn capture_completeness(
    state: &CaptureSessionState,
    trace: &crate::types::ParsedCaptureTrace,
) -> CaptureCompleteness {
    let incomplete = trace.events_lost != 0 || trace.buffers_lost != 0;
    let state = match state.status {
        CaptureSessionStatus::Cancelled => CaptureCompletenessState::Cancelled,
        CaptureSessionStatus::Active => CaptureCompletenessState::RestartBoundaryMissing,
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
    if limits.maximum_xml_bytes == 0 || limits.maximum_events == 0 {
        return Err(CaptureError::InvalidInput(
            "capture XML byte and event resource limits must be greater than zero".into(),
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
    let output = Command::new(program).args(args).output()?;
    if output.status.success() {
        return Ok(());
    }
    Err(CaptureError::Command {
        command: format!("{program} {}", args.join(" ")),
        stderr: String::from_utf8_lossy(&output.stderr).trim().into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
