use std::path::PathBuf;

use crate::error::CaptureError;
#[cfg(windows)]
use crate::hashes::attach_post_capture_file_hashes;
#[cfg(windows)]
use crate::records::captured_change_records_with_options;
#[cfg(windows)]
use crate::session::CaptureSession;
#[cfg(windows)]
use crate::types::{
    CaptureRecordConversionOptions, CaptureRecordProcessScope, CaptureRecordScope,
    CaptureSessionConfig, MONITORED_INSTALLER_CAPTURE_BUNDLE_SCHEMA_VERSION,
};
use crate::types::{
    CaptureRecordExclusions, CaptureRecordProcessOptions, MonitoredInstallerCaptureBundle,
};

#[cfg(windows)]
struct PinnedProgramFile(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl PinnedProgramFile {
    fn open(path: &std::path::Path) -> Result<Self, CaptureError> {
        use std::os::windows::ffi::OsStrExt as _;
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING,
        };

        let wide = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        // SAFETY: `wide` is a live NUL-terminated UTF-16 buffer. On success the
        // returned handle is owned by `PinnedProgramFile` and closed in Drop.
        // FILE_SHARE_READ deliberately omits write/delete sharing so the exact
        // approved image cannot be modified or replaced while pinned.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_GENERIC_READ,
                FILE_SHARE_READ,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            let error = std::io::Error::last_os_error();
            return Err(CaptureError::InvalidInput(format!(
                "monitored installer could not be pinned against modification: {error}"
            )));
        }
        Ok(Self(handle))
    }

    fn sha256_hex(&self) -> Result<String, CaptureError> {
        use sha2::Digest as _;
        use std::io::Read as _;
        use std::os::windows::io::FromRawHandle as _;

        // SAFETY: this constructs a temporary view of the owned pinned handle.
        // ManuallyDrop prevents a double close; Drop remains responsible for it.
        let mut file =
            std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_handle(self.0) });
        let mut hasher = sha2::Sha256::new();
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let read = file.read(&mut buffer).map_err(|error| {
                CaptureError::InvalidInput(format!(
                    "monitored installer pinned hash read failed: {error}"
                ))
            })?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
        Ok(hasher
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect())
    }
}

#[cfg(windows)]
impl Drop for PinnedProgramFile {
    fn drop(&mut self) {
        // SAFETY: this handle is owned by the pinned file and is closed once.
        unsafe {
            let _ = windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MonitoredInstallerCaptureRequest {
    pub program: PathBuf,
    pub expected_program_sha256: Option<String>,
    pub arguments: Vec<String>,
    pub artifact_root: PathBuf,
    pub session_name: String,
    pub broad_capture: bool,
    pub scope_root: Option<PathBuf>,
    pub registry_scope: Option<String>,
    pub exclusions: CaptureRecordExclusions,
    pub process_options: CaptureRecordProcessOptions,
    pub scope_process_pid: Option<u32>,
    pub scope_to_installer: bool,
    pub include_descendants: bool,
    pub post_install_capture_seconds: u64,
}

#[cfg(windows)]
struct PinnedArtifactDirectory(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl PinnedArtifactDirectory {
    fn open(path: &std::path::Path) -> Result<Self, CaptureError> {
        use std::os::windows::ffi::OsStrExt as _;
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_SHARE_READ, FILE_SHARE_WRITE,
            GetFileInformationByHandle, OPEN_EXISTING,
        };

        let wide = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        // SAFETY: `wide` is a live NUL-terminated UTF-16 buffer. On success the
        // directory handle is owned by this guard and closed exactly once in Drop.
        // Omitting delete sharing prevents the approved artifact directory from
        // being renamed or replaced while capture artifacts are written.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            let error = std::io::Error::last_os_error();
            return Err(CaptureError::InvalidInput(format!(
                "capture artifact root could not be pinned against replacement: {error}"
            )));
        }
        let pinned = Self(handle);
        let mut info =
            windows_sys::Win32::Storage::FileSystem::BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: `pinned.0` is a live file handle and `info` is valid writable memory.
        let queried = unsafe { GetFileInformationByHandle(pinned.0, &mut info) };
        if queried == 0 {
            let error = std::io::Error::last_os_error();
            return Err(CaptureError::InvalidInput(format!(
                "capture artifact root identity query failed: {error}"
            )));
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(CaptureError::InvalidInput(
                "capture artifact root must be a real directory, not a reparse point".into(),
            ));
        }
        Ok(pinned)
    }
}

#[cfg(windows)]
impl Drop for PinnedArtifactDirectory {
    fn drop(&mut self) {
        // SAFETY: this directory handle is owned by the guard and closed once.
        unsafe {
            let _ = windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

#[cfg(windows)]
fn write_monitored_capture_bundle(
    artifact_root: &std::path::Path,
    bundle: &MonitoredInstallerCaptureBundle,
) -> Result<(), CaptureError> {
    use std::io::Write as _;

    let final_path = artifact_root.join("monitored-capture.json");
    let temp_path = artifact_root.join("monitored-capture.json.tmp");
    let encoded = serde_json::to_vec(bundle).map_err(|error| {
        CaptureError::InvalidInput(format!(
            "failed to encode monitored capture handoff: {error}"
        ))
    })?;
    {
        let mut file = std::fs::File::create(&temp_path).map_err(|error| {
            CaptureError::InvalidInput(format!(
                "failed to create monitored capture handoff: {error}"
            ))
        })?;
        file.write_all(&encoded).map_err(|error| {
            CaptureError::InvalidInput(format!(
                "failed to write monitored capture handoff: {error}"
            ))
        })?;
        file.sync_all().map_err(|error| {
            CaptureError::InvalidInput(format!(
                "failed to flush monitored capture handoff: {error}"
            ))
        })?;
    }
    std::fs::rename(&temp_path, &final_path).map_err(|error| {
        CaptureError::InvalidInput(format!(
            "failed to finalize monitored capture handoff: {error}"
        ))
    })?;
    Ok(())
}

/// Capture one launched installer process tree and return serialized evidence
/// ready for product-side validation/normalization. This function performs no
/// product approval or trace-library work and treats all captured data as
/// untrusted evidence.
pub const CAPTURE_CONTROL_FILE_NAME: &str = "capture-control.request";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg(windows)]
enum CaptureControlOutcome {
    None,
    Applied,
    Cancelled,
}

#[cfg(windows)]
fn process_capture_control_request(
    artifact_root: &std::path::Path,
    session: &mut CaptureSession,
) -> Result<CaptureControlOutcome, CaptureError> {
    let path = artifact_root.join(CAPTURE_CONTROL_FILE_NAME);
    if !path.exists() {
        return Ok(CaptureControlOutcome::None);
    }
    let request = std::fs::read_to_string(&path)?;
    // Consume exactly one request before acting on it. A failing pause/resume/cancel
    // must fail the capture honestly rather than being retried into repeated
    // lifecycle mutations.
    let _ = std::fs::remove_file(&path);
    match request.trim() {
        "pause" => session.pause().map(|_| CaptureControlOutcome::Applied),
        "resume" => session.resume().map(|_| CaptureControlOutcome::Applied),
        "cancel" => {
            session.cancel_from_control_request()?;
            Ok(CaptureControlOutcome::Cancelled)
        }
        _ => Err(CaptureError::InvalidInput(
            "capture control request is malformed; expected exactly pause, resume, or cancel"
                .into(),
        )),
    }
}

#[cfg(windows)]
fn terminate_installer_process_tree(installer_pid: u32) -> Result<(), CaptureError> {
    let output = std::process::Command::new("taskkill")
        .args(["/PID", &installer_pid.to_string(), "/T", "/F"])
        .output()?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let detail = if stderr.is_empty() { stdout } else { stderr };
    // The installer may already have exited naturally before a post-install
    // cancellation is consumed. That is not a cancellation failure: the kernel
    // capture has already stopped and no further installer writes can occur in
    // that process.
    if output.status.code() == Some(128)
        || detail.contains("not found")
        || detail.contains("no running instance")
    {
        return Ok(());
    }
    Err(CaptureError::InvalidInput(format!(
        "capture cancellation stopped kernel tracing but could not terminate the monitored installer process tree: {detail}"
    )))
}

#[cfg(windows)]
fn capture_cancelled_error() -> CaptureError {
    CaptureError::Cancelled(
        "operator requested cancellation; kernel capture was stopped, the monitored installer process tree was terminated where still running, partial artifacts were preserved, and no successful trace archive was produced"
            .into(),
    )
}

#[cfg(windows)]
pub fn capture_monitored_installer(
    request: &MonitoredInstallerCaptureRequest,
) -> Result<MonitoredInstallerCaptureBundle, CaptureError> {
    let config = CaptureSessionConfig::file_system_and_registry(
        request.session_name.clone(),
        request.artifact_root.join("capture.etl"),
        request.artifact_root.join("capture.xml"),
    );
    let pinned_program = PinnedProgramFile::open(&request.program)?;
    if let Some(expected) = &request.expected_program_sha256 {
        let actual = pinned_program.sha256_hex()?;
        if !actual.eq_ignore_ascii_case(expected) {
            return Err(CaptureError::InvalidInput(
                "monitored installer bytes changed after approval; capture refused before launch"
                    .to_string(),
            ));
        }
    }
    let pinned_artifact_root = PinnedArtifactDirectory::open(&request.artifact_root)?;
    let mut session = CaptureSession::start(config)?;
    let child = std::process::Command::new(&request.program)
        .args(&request.arguments)
        .spawn();
    drop(pinned_program);
    let installer_pid = match child {
        Ok(ref child) => child.id(),
        Err(error) => {
            drop(session);
            return Err(CaptureError::InvalidInput(format!(
                "monitored installer failed to launch: {error}"
            )));
        }
    };
    let mut child = child.map_err(|error| {
        CaptureError::InvalidInput(format!("monitored installer failed to launch: {error}"))
    })?;
    let mut installer_exit_code = None;
    let mut installer_exit_time = None::<std::time::Instant>;
    loop {
        if process_capture_control_request(&request.artifact_root, &mut session)?
            == CaptureControlOutcome::Cancelled
        {
            terminate_installer_process_tree(installer_pid)?;
            return Err(capture_cancelled_error());
        }
        if installer_exit_code.is_none() {
            match child.try_wait() {
                Ok(Some(status)) => {
                    installer_exit_code = Some(status.code());
                    installer_exit_time = Some(std::time::Instant::now());
                }
                Ok(None) => {}
                Err(error) => {
                    return Err(CaptureError::InvalidInput(format!(
                        "monitored installer wait failed: {error}"
                    )));
                }
            }
        }
        if let Some(exit_time) = installer_exit_time
            && exit_time.elapsed().as_secs() >= request.post_install_capture_seconds
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let installer_exit_code = installer_exit_code.flatten();
    if process_capture_control_request(&request.artifact_root, &mut session)?
        == CaptureControlOutcome::Cancelled
    {
        terminate_installer_process_tree(installer_pid)?;
        return Err(capture_cancelled_error());
    }
    let recording = session.stop_and_parse()?;

    let registry_root = if request.broad_capture {
        None
    } else {
        request
            .registry_scope
            .as_deref()
            .map(crate::paths::registry_scope_identity)
    };
    let scope = CaptureRecordScope {
        file_root: if request.broad_capture {
            None
        } else {
            request.scope_root.clone()
        },
        registry_root,
    };
    let effective_scope_pid = if request.scope_to_installer {
        Some(installer_pid)
    } else {
        request.scope_process_pid
    };
    let process_scope = effective_scope_pid.map(|root_process_id| CaptureRecordProcessScope {
        root_process_id,
        include_descendants: request.include_descendants,
    });
    let conversion = captured_change_records_with_options(
        &recording.trace.events,
        &scope,
        &CaptureRecordConversionOptions {
            exclusions: request.exclusions.clone(),
            process_scope,
            include_post_install_processes: request.post_install_capture_seconds > 0,
            process_options: request.process_options.clone(),
            ..recording.record_conversion_options()
        },
    );
    let mut records = conversion.records.clone();
    let hashed_file_records = attach_post_capture_file_hashes(&mut records);
    let conversion = crate::types::CaptureRecordConversion {
        records,
        ..conversion
    };
    let bundle = MonitoredInstallerCaptureBundle {
        schema_version: MONITORED_INSTALLER_CAPTURE_BUNDLE_SCHEMA_VERSION,
        completeness: recording.completeness,
        session_state: recording.session_state,
        capture_events: recording.trace.events.len(),
        trace_bytes: recording.trace_bytes,
        paused_events_excluded: recording.paused_events_excluded,
        conversion,
        hashed_file_records,
        installer_process_id: installer_pid,
        installer_exit_code,
    };
    write_monitored_capture_bundle(&request.artifact_root, &bundle)?;
    drop(pinned_artifact_root);
    Ok(bundle)
}

#[cfg(not(windows))]
pub fn capture_monitored_installer(
    request: &MonitoredInstallerCaptureRequest,
) -> Result<MonitoredInstallerCaptureBundle, CaptureError> {
    let _ = request;
    Err(CaptureError::InvalidInput(
        "monitored installer capture requires Windows ETW".into(),
    ))
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn monitored_capture_rejects_changed_installer_hash_before_launch() {
        let temporary = tempfile::tempdir().unwrap();
        let program = temporary.path().join("not-an-executable.exe");
        let artifact_root = temporary.path().join("artifacts");
        std::fs::create_dir(&artifact_root).unwrap();
        std::fs::write(&program, b"approved").unwrap();
        let approved_hash = {
            use sha2::Digest as _;
            sha2::Sha256::digest(b"approved")
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect()
        };
        std::fs::write(&program, b"tampered").unwrap();
        let request = MonitoredInstallerCaptureRequest {
            program,
            expected_program_sha256: Some(approved_hash),
            arguments: vec![],
            artifact_root,
            session_name: "wcleaner-capture-test".into(),
            broad_capture: true,
            scope_root: None,
            registry_scope: None,
            exclusions: CaptureRecordExclusions::default(),
            process_options: CaptureRecordProcessOptions::default(),
            scope_process_pid: None,
            scope_to_installer: true,
            include_descendants: true,
            post_install_capture_seconds: 0,
        };
        let error = capture_monitored_installer(&request).unwrap_err();
        assert!(
            error.to_string().contains("changed after approval"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn installer_pin_prevents_write_and_rename_until_released() {
        let temporary = tempfile::tempdir().unwrap();
        let program = temporary.path().join("installer.exe");
        let moved = temporary.path().join("installer-moved.exe");
        std::fs::write(&program, b"approved").unwrap();
        let pin = PinnedProgramFile::open(&program).unwrap();
        assert_eq!(pin.sha256_hex().unwrap().len(), 64);
        assert!(
            std::fs::write(&program, b"tampered").is_err(),
            "pinned installer unexpectedly writable"
        );
        assert!(
            std::fs::rename(&program, &moved).is_err(),
            "pinned installer unexpectedly renamed"
        );
        drop(pin);
        std::fs::write(&program, b"tampered").unwrap();
    }

    #[test]
    fn artifact_directory_pin_prevents_rename_until_released() {
        let temporary = tempfile::tempdir().unwrap();
        let pinned_path = temporary.path().join("artifacts");
        let moved_path = temporary.path().join("artifacts-moved");
        std::fs::create_dir(&pinned_path).unwrap();
        let pin = PinnedArtifactDirectory::open(&pinned_path).unwrap();
        assert!(
            std::fs::rename(&pinned_path, &moved_path).is_err(),
            "pinned artifact directory unexpectedly renamed"
        );
        drop(pin);
        std::fs::rename(&pinned_path, &moved_path).unwrap();
    }
}
