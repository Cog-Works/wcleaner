// The release worker speaks authenticated IPC, not a terminal UI. This
// affects console allocation only; ShellExecuteEx("runas") still prompts.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use anyhow::Context;
use std::io::BufReader;
use std::net::{TcpListener, TcpStream};
use wcleaner_core::{
    CleanupTarget, PRIVILEGED_IPC_PROTOCOL_VERSION, PrivilegedOperation, PrivilegedRequest,
    PrivilegedSessionHello, validate_privileged_request,
};

struct WorkerDiskSpaceProbe;

impl wcleaner_backup::DiskSpaceProbe for WorkerDiskSpaceProbe {
    fn ensure_free_space(
        &self,
        vault: &std::path::Path,
        required_bytes: u64,
    ) -> Result<(), String> {
        wcleaner_windows::ensure_free_space(vault, required_bytes)
            .map_err(|error| error.to_string())?;
        Ok(())
    }
}

struct WorkerFirefoxExtensionRemovalDelegate<'a> {
    vault: &'a std::path::Path,
    operation_id: &'a str,
    backup_target: &'a CleanupTarget,
    now_epoch_seconds: u64,
}

impl wcleaner_browser::FirefoxExtensionRemovalDelegate
    for WorkerFirefoxExtensionRemovalDelegate<'_>
{
    fn backup_extensions_json(
        &mut self,
        path: &std::path::Path,
    ) -> Result<wcleaner_browser::FirefoxExtensionJsonBackup, String> {
        let backup = wcleaner_backup::backup_file_copy(
            path,
            self.vault,
            self.operation_id,
            self.backup_target,
            self.now_epoch_seconds,
        )
        .map_err(|error| format!("extensions.json backup failed before mutation: {error}"))?;
        let contents = wcleaner_backup::read_file_copy_backup(self.vault, &backup.backup_id)
            .map_err(|error| {
                format!("extensions.json backup verification failed before mutation: {error}")
            })?;
        Ok(wcleaner_browser::FirefoxExtensionJsonBackup {
            backup_id: backup.backup_id,
            contents,
        })
    }

    fn quarantine_payload(&mut self, path: &std::path::Path) -> Result<String, String> {
        let payload_target = firefox_payload_backup_target(path);
        wcleaner_backup::quarantine_path_with_security(
            path,
            self.vault,
            self.operation_id,
            &payload_target,
            self.now_epoch_seconds,
            &WorkerDiskSpaceProbe,
            Some(&wcleaner_windows::WindowsSecurityMetadataIo),
        )
        .map(|manifest| manifest.backup_id)
        .map_err(|error| error.to_string())
    }

    fn running_firefox_processes(&mut self) -> Result<usize, String> {
        wcleaner_windows::try_browser_processes_running(&wcleaner_browser::BrowserKind::Firefox)
            .map(|processes| processes.len())
    }
}

fn recoverable_removal_context<'a>(
    vault: &'a std::path::Path,
    operation_id: &'a str,
    now_epoch_seconds: u64,
    security_io: &'a wcleaner_windows::WindowsSecurityMetadataIo,
) -> wcleaner_backup::RecoverableRemovalContext<'a> {
    wcleaner_backup::RecoverableRemovalContext {
        vault,
        operation_id,
        now_epoch_seconds,
        disk_space_probe: &WorkerDiskSpaceProbe,
        security_io: Some(security_io),
        recycle_bin: Some(&wcleaner_windows::WindowsRecycleBinIo),
    }
}

static BACKUP_VAULT_OVERRIDE: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

fn backup_vault_path() -> std::path::PathBuf {
    if wcleaner_windows::store_channel() {
        return wcleaner_windows::default_backup_vault();
    }
    if let Some(path) = BACKUP_VAULT_OVERRIDE.get() {
        return path.clone();
    }
    if let Some(path) = std::env::var_os("WCLEANER_BACKUP_VAULT") {
        return std::path::PathBuf::from(path);
    }
    // A helper without admin rights can't use the protected machine vault,
    // and one with admin rights must not trust the folder of a user.
    wcleaner_windows::default_backup_vault()
}

fn file_target_for_path(path: &str) -> CleanupTarget {
    if std::path::Path::new(path).is_dir() {
        CleanupTarget::Directory { path: path.into() }
    } else {
        CleanupTarget::File { path: path.into() }
    }
}

fn firefox_payload_backup_target(path: &std::path::Path) -> CleanupTarget {
    CleanupTarget::File {
        path: path.display().to_string(),
    }
}

struct JobProcessObservation {
    handle: windows::Win32::Foundation::HANDLE,
    active_processes: Option<u32>,
    mode: &'static str,
    failed: bool,
}

impl Drop for JobProcessObservation {
    fn drop(&mut self) {
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(self.handle);
        }
    }
}

fn create_vendor_job() -> Option<windows::Win32::Foundation::HANDLE> {
    use windows::Win32::System::JobObjects::{
        CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JobObjectExtendedLimitInformation, SetInformationJobObject,
    };
    use windows::core::PCWSTR;

    // SAFETY: `CreateJobObjectW` returns an owned job handle or an error.
    // The handle is either closed on the configuration error path below or
    // transferred to the caller inside `JobProcessObservation`/job guard.
    unsafe {
        let job = CreateJobObjectW(None, PCWSTR::null()).ok()?;
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let configured = SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const core::ffi::c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        if configured.is_err() {
            let _ = windows::Win32::Foundation::CloseHandle(job);
            return None;
        }
        Some(job)
    }
}

enum JobAttachOutcome {
    Attached,
    AssignmentFailed,
}

fn assign_child_to_job(
    job: windows::Win32::Foundation::HANDLE,
    pid: u32,
) -> Result<JobAttachOutcome, String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::JobObjects::AssignProcessToJobObject;
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_QUOTA, PROCESS_SUSPEND_RESUME,
        PROCESS_TERMINATE,
    };

    // SAFETY: the process handle is opened for the exact access rights used
    // below and closed before returning; the suspended child remains owned by
    // the caller's `Child` value.
    unsafe {
        let process = OpenProcess(
            PROCESS_SET_QUOTA
                | PROCESS_TERMINATE
                | PROCESS_SUSPEND_RESUME
                | PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            pid,
        )
        .map_err(|error| format!("OpenProcess failed: {error}"))?;
        let assigned = AssignProcessToJobObject(job, process);
        let resumed = resume_suspended_process(process);
        let _ = CloseHandle(process);
        resumed?;
        match assigned {
            Ok(()) => Ok(JobAttachOutcome::Attached),
            Err(_) => Ok(JobAttachOutcome::AssignmentFailed),
        }
    }
}

fn resume_suspended_process(process: windows::Win32::Foundation::HANDLE) -> Result<(), String> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetModuleHandleW(module_name: *const u16) -> *mut core::ffi::c_void;
        fn GetProcAddress(
            module: *mut core::ffi::c_void,
            proc_name: *const u8,
        ) -> *mut core::ffi::c_void;
    }
    type NtResumeProcess = unsafe extern "system" fn(windows::Win32::Foundation::HANDLE) -> i32;

    let module_name = "ntdll.dll\0".encode_utf16().collect::<Vec<_>>();
    // SAFETY: both names are static null-terminated strings; GetModuleHandleW
    // returns the loaded module base without transferring ownership, and the
    // resolved entry point matches NtResumeProcess(HANDLE) -> NTSTATUS.
    unsafe {
        let module = GetModuleHandleW(module_name.as_ptr());
        if module.is_null() {
            return Err("ntdll.dll is unavailable".into());
        }
        let symbol = GetProcAddress(module, c"NtResumeProcess".as_ptr().cast());
        if symbol.is_null() {
            return Err("NtResumeProcess is unavailable".into());
        }
        let resume: NtResumeProcess = std::mem::transmute(symbol);
        let status = resume(process);
        if status != 0 {
            return Err(format!("NtResumeProcess failed with NTSTATUS {status:#x}"));
        }
    }
    Ok(())
}

impl JobProcessObservation {
    fn new(handle: windows::Win32::Foundation::HANDLE) -> Self {
        Self {
            handle,
            active_processes: None,
            mode: "job-object",
            failed: false,
        }
    }

    fn refresh_active_processes(&mut self) {
        use windows::Win32::System::JobObjects::{
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JobObjectBasicAccountingInformation,
            QueryInformationJobObject,
        };

        if self.failed {
            self.active_processes = None;
            return;
        }
        let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        // SAFETY: `self.handle` is an open job handle owned by this
        // observation and `info` is valid writable storage of the exact size
        // passed to the query.
        let result = unsafe {
            QueryInformationJobObject(
                Some(self.handle),
                JobObjectBasicAccountingInformation,
                &mut info as *mut _ as *mut core::ffi::c_void,
                std::mem::size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                None,
            )
        };
        match result {
            Ok(()) => self.active_processes = Some(info.ActiveProcesses),
            Err(_) => {
                // A single failed accounting query makes the observation
                // incomplete for the rest of this invocation. Never fall back
                // to the root exit code alone.
                self.failed = true;
                self.active_processes = None;
            }
        }
    }

    fn terminate(&self) {
        use windows::Win32::System::JobObjects::TerminateJobObject;
        // SAFETY: `self.handle` owns the job until drop and termination is a
        // best-effort stop of all processes assigned to that job.
        let _ = unsafe { TerminateJobObject(self.handle, 1) };
    }
}

fn spawn_vendor_child(
    invocation: &wcleaner_windows::VendorUninstallInvocation,
    observe_process_tree: bool,
) -> Result<(std::process::Child, Option<JobProcessObservation>), String> {
    use std::os::windows::process::CommandExt as _;

    // Held until this returns: nobody can swap the program before it starts.
    let _pinned = wcleaner_windows::revalidate_vendor_uninstall_invocation(invocation)?;
    let job = observe_process_tree.then(create_vendor_job).flatten();
    let mut command = std::process::Command::new(&invocation.program);
    command
        .args(&invocation.arguments)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    const CREATE_SUSPENDED: u32 = 0x0000_0004;
    if job.is_some() {
        command.creation_flags(CREATE_SUSPENDED);
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            if let Some(job_handle) = job {
                // SAFETY: the job handle was created above and has not yet
                // been transferred into an observation wrapper.
                unsafe {
                    let _ = windows::Win32::Foundation::CloseHandle(job_handle);
                }
            }
            return Err(format!("failed to start vendor uninstaller: {error}"));
        }
    };
    let Some(job_handle) = job else {
        return Ok((child, None));
    };
    match assign_child_to_job(job_handle, child.id()) {
        Ok(JobAttachOutcome::Attached) => Ok((child, Some(JobProcessObservation::new(job_handle)))),
        Ok(JobAttachOutcome::AssignmentFailed) => {
            // The child was resumed without an effective job assignment; it
            // may run, but completion cannot be observed and will be reported
            // as an explicit unknown outcome.
            // SAFETY: the job handle is owned here and is not used after this
            // close; the child was not assigned to the job.
            unsafe {
                let _ = windows::Win32::Foundation::CloseHandle(job_handle);
            }
            Ok((child, None))
        }
        Err(error) => {
            // The suspended child could not be resumed; never leave it alive.
            // SAFETY: the job handle is owned here; closing it cannot kill an
            // unassigned child, which is terminated immediately below.
            unsafe {
                let _ = windows::Win32::Foundation::CloseHandle(job_handle);
            }
            let _ = child.kill();
            let _ = child.wait();
            Err(format!(
                "failed to establish vendor process-tree observation before launch: {error}"
            ))
        }
    }
}

fn windows_installer_exit_detail(exit_code: Option<i32>) -> Option<(&'static str, &'static str)> {
    match exit_code {
        Some(1602) => Some((
            "windows installer operation cancelled by the user",
            "no removal success is implied; review the unchanged target before retrying",
        )),
        Some(1603) => Some((
            "windows installer fatal error during maintenance",
            "collect the vendor/MSI log and use the documented repair or forced-scan recovery path after review",
        )),
        Some(1605) => Some((
            "windows installer product is not currently installed in the resolved context",
            "refresh inventory and resolve the exact machine/user product context; hiding the listing is not removal",
        )),
        Some(1618) => Some((
            "another windows installer operation is busy",
            "wait for the active installer to finish or reboot-recover it, then retry; do not start a parallel removal",
        )),
        Some(1619) => Some((
            "windows installer package could not be opened",
            "the cached installer may be missing or unreadable; use original vendor media or a reviewed forced-scan recovery path",
        )),
        Some(1620) => Some((
            "windows installer package is invalid or unsupported",
            "obtain a valid vendor package; do not treat hiding the listing as successful removal",
        )),
        Some(1638) => Some((
            "another version of the windows installer product is installed",
            "resolve the exact product version/context before maintenance or removal",
        )),
        Some(1641) | Some(3010) => Some((
            "windows installer requires a restart",
            "restart before continuing cleanup; the journaled operation remains pending rather than complete",
        )),
        _ => None,
    }
}

fn msi_enumeration_issue_summary(issue: &wcleaner_windows::MsiEnumerationIssue) -> String {
    let context = match issue.context {
        wcleaner_windows::MsiInstallContext::Machine => "machine",
        wcleaner_windows::MsiInstallContext::UserManaged => "user-managed",
        wcleaner_windows::MsiInstallContext::UserUnmanaged => "user-unmanaged",
    };
    let user_scope = match issue.user_scope {
        wcleaner_windows::MsiEnumerationUserScope::Machine => "machine",
        wcleaner_windows::MsiEnumerationUserScope::AllUsers => "all-users",
        wcleaner_windows::MsiEnumerationUserScope::CurrentUser => "current-user",
    };
    format!("{context}/{user_scope} Windows status {}", issue.status)
}

fn validate_forced_msi_installation_context(
    invocation: &wcleaner_windows::VendorUninstallInvocation,
) -> Result<(), String> {
    let product_code = invocation.msi_product_code.as_deref().ok_or_else(|| {
        "forced MSI invocation is missing canonical product-code evidence".to_string()
    })?;
    let inspection = wcleaner_windows::inspect_msi_product_installations(product_code)
        .map_err(|error| error.to_string())?;
    if !inspection.enumeration_complete {
        let detail = inspection
            .enumeration_issues
            .iter()
            .map(msi_enumeration_issue_summary)
            .collect::<Vec<_>>()
            .join("; ");
        return Err(format!(
            "forced MSI removal refused: Windows Installer context enumeration for product code {product_code} is incomplete ({detail}); exact context-specific execution is required instead of guessing machine/user context; retry with sufficient privilege for cross-user evidence or service the exact owning user context"
        ));
    }
    match inspection.installations.as_slice() {
        [] => Err(format!(
            "forced MSI removal refused: product code {product_code} is not enumerated in any install context; hiding or removing the listing is not uninstallation; use original vendor media or a reviewed forced-scan recovery path instead"
        )),
        [installation] => match installation.context {
            wcleaner_windows::MsiInstallContext::Machine => Ok(()),
            wcleaner_windows::MsiInstallContext::UserManaged
            | wcleaner_windows::MsiInstallContext::UserUnmanaged => {
                let current_user_sid = wcleaner_windows::current_user_sid().ok_or_else(|| {
                    "forced MSI removal refused: current user SID is unavailable for context validation"
                        .to_string()
                })?;
                if wcleaner_windows::msi_installation_matches_execution_user(
                    installation,
                    Some(current_user_sid.as_str()),
                ) {
                    Ok(())
                } else {
                    Err(format!(
                        "forced MSI removal refused: product code {product_code} resolves to a different user's install context; use a vendor-supported path in that user's context instead of guessing"
                    ))
                }
            }
        },
        _ => Err(format!(
            "forced MSI removal refused: product code {product_code} resolves to {} install contexts; resolve the exact machine/owning-user context instead of guessing",
            inspection.installations.len()
        )),
    }
}

#[derive(Clone, Copy)]
struct VendorObservationPolicy {
    observe_process_tree: bool,
    timeout: std::time::Duration,
    poll_interval: std::time::Duration,
}

impl Default for VendorObservationPolicy {
    fn default() -> Self {
        Self {
            observe_process_tree: true,
            timeout: std::time::Duration::from_secs(30 * 60),
            poll_interval: std::time::Duration::from_millis(500),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ProcessTreeState {
    Complete,
    Active(u32),
    Unavailable,
}

fn process_tree_state(observation: Option<&JobProcessObservation>) -> ProcessTreeState {
    match observation {
        Some(job) if !job.failed => match job.active_processes {
            Some(0) => ProcessTreeState::Complete,
            Some(active) => ProcessTreeState::Active(active),
            None => ProcessTreeState::Unavailable,
        },
        _ => ProcessTreeState::Unavailable,
    }
}

fn vendor_result_json(
    invocation: &wcleaner_windows::VendorUninstallInvocation,
    status: std::process::ExitStatus,
    observation: Option<&JobProcessObservation>,
    outcome: &str,
    success: Option<bool>,
    unknown_reason: Option<&str>,
) -> serde_json::Value {
    let exit_code = status.code();
    let installer_detail = invocation
        .windows_installer
        .then(|| windows_installer_exit_detail(exit_code))
        .flatten();
    let mut result = serde_json::json!({
        "stable_id": invocation.stable_id,
        "display_name": invocation.display_name,
        "exit_code": exit_code,
        "success": success,
        "outcome": outcome,
        "windows_installer": invocation.windows_installer,
        "windows_installer_error": installer_detail.map(|detail| detail.0),
        "windows_installer_recovery": installer_detail.map(|detail| detail.1),
        "quiet_command": invocation.quiet_command,
        "process_tree_observation": observation.map(|job| job.mode).unwrap_or("unavailable"),
        "process_tree_complete": outcome != "unknown",
        "active_processes_remaining": observation.and_then(|job| job.active_processes),
    });
    if let Some(reason) = unknown_reason
        && let Some(object) = result.as_object_mut()
    {
        object.insert("unknown_reason".into(), serde_json::json!(reason));
    }
    result
}

fn observed_vendor_result(
    invocation: &wcleaner_windows::VendorUninstallInvocation,
    status: std::process::ExitStatus,
    observation: Option<&JobProcessObservation>,
) -> serde_json::Value {
    let exit_code = status.code();
    let reboot_required = matches!(exit_code, Some(1641) | Some(3010));
    let cancelled = matches!(exit_code, Some(1602) | Some(1223));
    let outcome = if reboot_required {
        "reboot_required"
    } else if cancelled {
        "cancelled"
    } else if status.success() {
        "completed"
    } else {
        "failed"
    };
    vendor_result_json(
        invocation,
        status,
        observation,
        outcome,
        Some(status.success() || reboot_required),
        None,
    )
}

fn run_vendor_invocation(
    invocation: &wcleaner_windows::VendorUninstallInvocation,
) -> Result<serde_json::Value, String> {
    run_vendor_invocation_with_policy(invocation, VendorObservationPolicy::default())
}

fn run_vendor_invocation_with_policy(
    invocation: &wcleaner_windows::VendorUninstallInvocation,
    policy: VendorObservationPolicy,
) -> Result<serde_json::Value, String> {
    let (mut child, mut job) = spawn_vendor_child(invocation, policy.observe_process_tree)?;
    let deadline = std::time::Instant::now() + policy.timeout;
    loop {
        if let Some(job) = &mut job {
            job.refresh_active_processes();
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                if let Some(job) = &mut job {
                    job.refresh_active_processes();
                }
                match process_tree_state(job.as_ref()) {
                    ProcessTreeState::Complete => {
                        return Ok(observed_vendor_result(invocation, status, job.as_ref()));
                    }
                    ProcessTreeState::Active(_) => {
                        // The root launcher exited but descendants are still
                        // alive in the observed tree. Keep waiting until the
                        // whole tree exits or the timeout fires.
                    }
                    ProcessTreeState::Unavailable => {
                        return Ok(vendor_result_json(
                            invocation,
                            status,
                            job.as_ref(),
                            "unknown",
                            None,
                            Some(
                                "process-tree completion could not be observed; the launcher exit code alone is not completion evidence",
                            ),
                        ));
                    }
                }
            }
            Ok(None) => {}
            Err(error) => {
                return Err(format!("failed while waiting for uninstaller: {error}"));
            }
        }
        if std::time::Instant::now() >= deadline {
            if let Some(job) = &job {
                job.terminate();
            }
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "vendor uninstaller process tree timed out after {} seconds; termination was requested and completion is unknown",
                policy.timeout.as_secs()
            ));
        }
        std::thread::sleep(policy.poll_interval);
    }
}

fn mark_vendor_uninstall_not_removed(result: &mut serde_json::Value, detail: String) {
    result["success"] = serde_json::json!(false);
    result["outcome"] = serde_json::json!("failed");
    result["removal_verified"] = serde_json::json!(false);
    result["detail"] = serde_json::json!(detail);
}

fn apply_vendor_removal_verification(
    result: &mut serde_json::Value,
    stable_id: &str,
    inventory: Result<Vec<wcleaner_core::InstallEntry>, String>,
) {
    let completed = result.get("success").and_then(serde_json::Value::as_bool) == Some(true)
        && result.get("outcome").and_then(serde_json::Value::as_str) == Some("completed");
    if !completed {
        return;
    }
    match inventory {
        Ok(entries) if !entries.iter().any(|entry| entry.stable_id == stable_id) => {
            result["removal_verified"] = serde_json::json!(true);
        }
        Ok(_) => mark_vendor_uninstall_not_removed(
            result,
            "vendor uninstaller exited successfully, but the approved program is still registered; cancellation or incomplete removal is not reported as completed"
                .into(),
        ),
        Err(error) => mark_vendor_uninstall_not_removed(
            result,
            format!(
                "vendor uninstaller exited successfully, but removal could not be verified because inventory revalidation failed: {error}"
            ),
        ),
    }
}

fn confirm_vendor_uninstall_removed(result: &mut serde_json::Value, stable_id: &str) {
    let completed = result.get("success").and_then(serde_json::Value::as_bool) == Some(true)
        && result.get("outcome").and_then(serde_json::Value::as_str) == Some("completed");
    if !completed {
        return;
    }
    let mut inventory =
        wcleaner_windows::discover_desktop_installs().map_err(|error| error.to_string());
    for attempt in 0..4 {
        if let Ok(entries) = &inventory
            && !entries.iter().any(|entry| entry.stable_id == stable_id)
        {
            break;
        }
        if attempt == 3 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
        inventory =
            wcleaner_windows::discover_desktop_installs().map_err(|error| error.to_string());
    }
    apply_vendor_removal_verification(result, stable_id, inventory);
}

fn normalized_path_text(path: &std::path::Path) -> String {
    path.display()
        .to_string()
        .replace('/', "\\")
        .trim_start_matches(r"\\?\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

fn paths_equal_ignore_case(left: &std::path::Path, right: &std::path::Path) -> bool {
    normalized_path_text(left) == normalized_path_text(right)
}

fn run_monitored_installer_capture(
    spec: &wcleaner_core::MonitoredInstallerCaptureSpec,
) -> Result<serde_json::Value, String> {
    if !spec.has_valid_shape() {
        return Err("monitored installer capture specification is malformed".into());
    }
    let requested_program = std::path::PathBuf::from(&spec.program);
    let canonical_program = std::fs::canonicalize(&requested_program)
        .map_err(|error| format!("monitored installer path cannot be resolved: {error}"))?;
    if !canonical_program.is_file() {
        return Err("monitored installer path is not a file".into());
    }
    if !paths_equal_ignore_case(&canonical_program, &requested_program) {
        return Err(
            "monitored installer path is not canonical; approval cannot be rebound through links"
                .into(),
        );
    }
    let actual_hash = wcleaner_core::sha256_file_hex(&canonical_program)
        .ok_or_else(|| "monitored installer hash could not be read".to_string())?;
    if !actual_hash.eq_ignore_ascii_case(&spec.program_sha256) {
        return Err(
            "monitored installer bytes changed after approval; capture refused before launch"
                .into(),
        );
    }

    let requested_artifact_root = std::path::PathBuf::from(&spec.artifact_root);
    let canonical_artifact_root = std::fs::canonicalize(&requested_artifact_root)
        .map_err(|error| format!("capture artifact root cannot be resolved: {error}"))?;
    if !canonical_artifact_root.is_dir() {
        return Err("capture artifact root is not a directory".into());
    }
    if !paths_equal_ignore_case(&canonical_artifact_root, &requested_artifact_root) {
        return Err("capture artifact root is not canonical".into());
    }
    if canonical_artifact_root
        .join("monitored-capture.json")
        .exists()
    {
        return Err(
            "monitored capture handoff already exists; choose a fresh artifact root".into(),
        );
    }

    let capture_request = wcleaner_capture::MonitoredInstallerCaptureRequest {
        program: canonical_program,
        expected_program_sha256: Some(spec.program_sha256.clone()),
        arguments: spec.arguments.clone(),
        artifact_root: std::path::PathBuf::from(spec.artifact_root.clone()),
        session_name: spec.session_name.clone(),
        broad_capture: spec.broad_capture,
        scope_root: spec.scope_root.as_ref().map(std::path::PathBuf::from),
        registry_scope: spec.registry_scope.clone(),
        exclusions: wcleaner_capture::CaptureRecordExclusions {
            file_roots: spec
                .exclude_file_root
                .iter()
                .map(std::path::PathBuf::from)
                .collect(),
            registry_roots: spec.exclude_registry_root.clone(),
            process_image_paths: spec
                .exclude_process_path
                .iter()
                .map(std::path::PathBuf::from)
                .collect(),
            process_image_names: spec.exclude_process_name.clone(),
        },
        process_options: wcleaner_capture::CaptureRecordProcessOptions {
            include_image_paths: spec
                .include_process_path
                .iter()
                .map(std::path::PathBuf::from)
                .collect(),
        },
        scope_process_pid: spec.scope_process_pid,
        scope_to_installer: spec.scope_to_installer,
        include_descendants: spec.include_descendants,
        post_install_capture_seconds: spec.post_install_capture_seconds,
    };
    let bundle = wcleaner_capture::capture_monitored_installer(&capture_request)
        .map_err(|error| format!("monitored installer capture failed: {error}"))?;
    let handoff_path = canonical_artifact_root.join("monitored-capture.json");
    if !handoff_path.is_file() {
        return Err("monitored installer capture completed without its durable handoff".into());
    }
    Ok(serde_json::json!({
        "monitored_installer_capture": {
            "handoff_path": handoff_path.display().to_string(),
            "capture_events": bundle.capture_events,
            "record_count": bundle.conversion.records.len(),
            "installer_process_id": bundle.installer_process_id,
            "installer_exit_code": bundle.installer_exit_code,
        }
    }))
}

fn reviewed_leftover_owner_is_current(
    plan: &wcleaner_core::OperationPlan,
    target: &CleanupTarget,
    discovery: &wcleaner_windows::DesktopInstallDiscovery,
) -> bool {
    discovery.covers(target)
        && wcleaner_core::reviewed_owner_matches(plan, target, &discovery.entries)
}

/// Whether the approved item may be removed now. A live program is looked up
/// again every time. For a program that is gone, one look at the installed
/// programs may serve the items of the next few seconds, because a full lookup
/// twice for each small file would take minutes. The exact file or key is still
/// compared with the review each time.
fn leftover_owner_allows(plan: &wcleaner_core::OperationPlan, target: &CleanupTarget) -> bool {
    use std::time::{Duration, Instant};
    static RECENT: std::sync::Mutex<Option<(Instant, wcleaner_windows::DesktopInstallDiscovery)>> =
        std::sync::Mutex::new(None);
    let discover = wcleaner_windows::discover_desktop_installs_with_evidence;
    if !matches!(
        target,
        CleanupTarget::ReviewedLeftover {
            uninstalled_root: Some(_),
            ..
        }
    ) {
        return discover()
            .is_ok_and(|found| reviewed_leftover_owner_is_current(plan, target, &found));
    }
    let mut recent = RECENT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if recent
        .as_ref()
        .is_none_or(|(at, _)| at.elapsed() > Duration::from_secs(3))
    {
        *recent = discover().ok().map(|found| (Instant::now(), found));
    }
    recent
        .as_ref()
        .is_some_and(|(_, found)| reviewed_leftover_owner_is_current(plan, target, found))
}

fn apply_reviewed_leftover(
    request: &PrivilegedRequest,
    index: usize,
    vault: &std::path::Path,
) -> Result<serde_json::Value, String> {
    use wcleaner_backup::reviewed::{Outcome, Recovery};
    let target = request.plan.targets.get(index).ok_or("unapproved item")?;
    let sid = wcleaner_windows::current_user_sid().ok_or("user unavailable")?;
    let validate = || {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_secs();
        request
            .approval
            .validate(&request.plan, &sid, now)
            .map_err(|e| format!("invalid approval: {e:?}"))?;
        Ok::<_, String>(now)
    };
    let now = validate()?;
    // Ownership is checked before the backup and again immediately before the
    // deletion. Incomplete enumeration is no proof of exclusive ownership.
    let owned = || leftover_owner_allows(&request.plan, target);
    let outcome = if owned() {
        Recovery {
            vault,
            operation_id: &request.plan.id,
            now,
            space: &WorkerDiskSpaceProbe,
            security: Some(&wcleaner_windows::WindowsSecurityMetadataIo),
            registry: &wcleaner_windows::WindowsRegistryBackupIo::default(),
        }
        .apply(
            target,
            || {
                let still_owned = owned();
                validate()?;
                Ok(still_owned)
            },
            |source| {
                let deleted = wcleaner_windows::delete_reviewed_registry_leaf(source)?;
                if deleted
                    && let CleanupTarget::ReviewedLeftover {
                        uninstalled_root: Some(root),
                        ..
                    } = target
                {
                    wcleaner_windows::delete_empty_registry_parents(
                        source,
                        root,
                        &request.plan.targets,
                    );
                }
                Ok(deleted)
            },
        )?
    } else {
        Outcome::Skipped {
            reason: "ownership changed or ambiguous".into(),
        }
    };
    serde_json::to_value(outcome).map_err(|e| e.to_string())
}

fn execute_typed_operation(request: &PrivilegedRequest) -> serde_json::Value {
    if let Err(detail) = wcleaner_windows::validate_store_plan(&request.plan)
        .and_then(|()| wcleaner_windows::validate_store_operation(&request.operation))
    {
        return serde_json::json!({"status": "failed", "operation": request.operation, "detail": detail});
    }
    let vault = backup_vault_path();
    let needs_vault = matches!(
        request.operation,
        PrivilegedOperation::ApplyReviewedLeftover { .. }
            | PrivilegedOperation::BackupRegistryKey { .. }
            | PrivilegedOperation::RestoreRegistryKey { .. }
            | PrivilegedOperation::BackupRegistryHives { .. }
            | PrivilegedOperation::RehearseRegistryHiveRecovery { .. }
            | PrivilegedOperation::QuarantineFile { .. }
            | PrivilegedOperation::RestoreQuarantinedFile { .. }
            | PrivilegedOperation::DeleteRegistryKey { .. }
            | PrivilegedOperation::DeleteRegistryValue { .. }
            | PrivilegedOperation::DeleteApprovedTargets { .. }
            | PrivilegedOperation::SetStartupEntryEnabled { .. }
            | PrivilegedOperation::AddStartupEntry { .. }
            | PrivilegedOperation::RemoveStartupEntry { .. }
            | PrivilegedOperation::RemoveStartupFolderEntry { .. }
            | PrivilegedOperation::CleanBrowserProfileCategory { .. }
            | PrivilegedOperation::RemoveFirefoxExtension { .. }
            | PrivilegedOperation::RemoveFirefoxExtensionBatch { .. }
            | PrivilegedOperation::RemoveInstallListing { .. }
            | PrivilegedOperation::RenameInstallListing { .. }
    );
    if needs_vault && let Err(error) = wcleaner_windows::ensure_backup_vault(&vault) {
        return serde_json::json!({
            "status": "failed",
            "operation": request.operation,
            "detail": format!("backup vault protection failed: {error}")
        });
    }
    let security_io = wcleaner_windows::WindowsSecurityMetadataIo;
    let result = match &request.operation {
        PrivilegedOperation::ApplyReviewedLeftover { index, .. } => {
            apply_reviewed_leftover(request, *index, &vault)
        }
        PrivilegedOperation::CreateRestorePoint { operation_id } => {
            wcleaner_windows::create_uninstall_restore_point_verified(&format!(
                "WCleaner operation {operation_id}"
            ))
            .map(|report| serde_json::json!({"restore_point": report}))
            .map_err(|error| error.to_string())
        }
        PrivilegedOperation::BackupRegistryKey {
            operation_id,
            key_path,
            view,
        } => {
            let io = wcleaner_windows::WindowsRegistryBackupIo::default();
            wcleaner_backup::registry::backup_registry_key(
                &io,
                view,
                key_path,
                wcleaner_backup::registry::RegistryBackupContext {
                    vault: &vault,
                    operation_id,
                    now_epoch_seconds: request.now_epoch_seconds,
                    disk_space_probe: &WorkerDiskSpaceProbe,
                },
            )
            .map(|manifest| serde_json::json!({"registry_backup": manifest}))
            .map_err(|error| error.to_string())
        }
        PrivilegedOperation::RestoreRegistryKey {
            operation_id,
            backup_id,
        } => {
            let verification = wcleaner_backup::registry::verify_registry_backup(&vault, backup_id)
                .map_err(|error| error.to_string())
                .and_then(|manifest| {
                    if manifest.operation_id == *operation_id {
                        Ok(())
                    } else {
                        Err("registry backup belongs to a different operation".to_string())
                    }
                });
            verification.and_then(|()| {
                let mut io = wcleaner_windows::WindowsRegistryBackupIo::default();
                wcleaner_backup::registry::restore_registry_backup(&mut io, &vault, backup_id)
                    .map(|snapshot| serde_json::json!({"restored_registry_key": snapshot.key_path}))
                    .map_err(|error| error.to_string())
            })
        }
        PrivilegedOperation::BackupRegistryHives {
            operation_id,
            hives,
        } => {
            let io = wcleaner_windows::WindowsRegistryHiveIo;
            wcleaner_backup::registry::resolve_registry_hive_targets(hives)
                .and_then(|targets| {
                    wcleaner_backup::registry::backup_registry_hives(
                        &io,
                        &targets,
                        wcleaner_backup::registry::RegistryHiveBackupKind::Full,
                        wcleaner_backup::registry::RegistryBackupContext {
                            vault: &vault,
                            operation_id,
                            now_epoch_seconds: request.now_epoch_seconds,
                            disk_space_probe: &WorkerDiskSpaceProbe,
                        },
                    )
                })
                .map(|manifest| serde_json::json!({"registry_hive_backup": manifest}))
                .map_err(|error| error.to_string())
        }
        PrivilegedOperation::RehearseRegistryHiveRecovery {
            operation_id,
            backup_id,
            rehearsal_root,
        } => {
            let verification =
                wcleaner_backup::registry::verify_registry_hive_backup(&vault, backup_id)
                    .map_err(|error| error.to_string())
                    .and_then(|manifest| {
                        if manifest.operation_id == *operation_id {
                            Ok(())
                        } else {
                            Err("registry hive backup belongs to a different operation".to_string())
                        }
                    });
            verification.and_then(|()| {
                let mut io = wcleaner_windows::WindowsRegistryHiveIo;
                wcleaner_backup::registry::rehearse_registry_hive_recovery(
                    &mut io,
                    &vault,
                    backup_id,
                    rehearsal_root,
                )
                .map(|report| serde_json::json!({"registry_hive_rehearsal": report}))
                .map_err(|error| error.to_string())
            })
        }
        PrivilegedOperation::QuarantineFile { operation_id, path } => {
            let source = std::path::Path::new(path);
            let junk = request.plan.module == wcleaner_core::Module::JunkFiles;
            let preflight = if junk {
                wcleaner_backup::preflight_junk_file(source)
            } else {
                std::fs::symlink_metadata(source).map(|_| ()).map_err(Into::into)
            };
            let absent = match preflight {
                Ok(()) => false,
                Err(wcleaner_backup::BackupError::Io(error))
                    if error.kind() == std::io::ErrorKind::NotFound => true,
                Err(error) => {
                    if junk
                        && let wcleaner_backup::BackupError::Io(io) = &error
                        && let Some(kind) =
                            io.raw_os_error().and_then(wcleaner_core::junk::Refusal::from_os_error)
                        && let Some(refusal) =
                            wcleaner_core::junk::refuse(&request.operation, kind)
                    {
                        return refusal;
                    }
                    return serde_json::json!({
                        "status": "failed",
                        "operation": request.operation,
                        "detail": format!("File preflight failed: {error}")
                    });
                }
            };
            if absent {
                Ok(serde_json::json!({
                    "file_backup": {
                        "status": "already_absent",
                        "path": path,
                    }
                }))
            } else {
                let target = if junk {
                    CleanupTarget::File { path: path.clone() }
                } else {
                    file_target_for_path(path)
                };
                wcleaner_backup::remove_recoverably(
                    source,
                    &target,
                    recoverable_removal_context(
                        &vault,
                        operation_id,
                        request.now_epoch_seconds,
                        &security_io,
                    ),
                )
                .map(|removal| match removal {
                    wcleaner_backup::RecoverableRemoval::Vault { manifest } => {
                        serde_json::json!({"file_backup": manifest})
                    }
                    recycled => serde_json::json!({"recycle_bin": recycled}),
                })
                .map_err(|error| error.to_string())
            }
        }
        PrivilegedOperation::DeleteJunkFile { .. } => {
            return wcleaner_backup::junk_delete::respond(&request.operation);
        }
        PrivilegedOperation::RestoreQuarantinedFile {
            operation_id,
            backup_id,
        } => {
            let verification = wcleaner_backup::verify_backup(&vault, backup_id)
                .map_err(|error| error.to_string())
                .and_then(|manifest| {
                    if manifest.operation_id == *operation_id {
                        Ok(())
                    } else {
                        Err("file backup belongs to a different operation".to_string())
                    }
                });
            verification.and_then(|()| {
                wcleaner_backup::restore_backup_with_security(
                    &vault,
                    backup_id,
                    None,
                    Some(&security_io),
                )
                .map(|manifest| serde_json::json!({"restored_file_backup": manifest.backup_id}))
                .map_err(|error| error.to_string())
            })
        }
        PrivilegedOperation::DeleteRegistryKey {
            operation_id,
            key_path,
            view,
        } => match wcleaner_windows::registry_key_exists(view, key_path) {
            Ok(false) => Ok(serde_json::json!({
                "registry_delete": {
                    "status": "already_absent",
                    "key_path": key_path,
                }
            })),
            Err(error) => Err(format!(
                "registry target revalidation failed before mutation: {error}"
            )),
            Ok(true) => {
                let registry_io = wcleaner_windows::WindowsRegistryBackupIo::default();
                wcleaner_backup::registry::backup_registry_key(
                    &registry_io,
                    view,
                    key_path,
                    wcleaner_backup::registry::RegistryBackupContext {
                        vault: &vault,
                        operation_id,
                        now_epoch_seconds: request.now_epoch_seconds,
                        disk_space_probe: &WorkerDiskSpaceProbe,
                    },
                )
                .map_err(|error| error.to_string())
                .and_then(|manifest| {
                    wcleaner_windows::delete_registry_key(view, key_path)
                        .map(|()| serde_json::json!({"registry_backup_id": manifest.backup_id}))
                        .map_err(|error| error.to_string())
                })
            }
        },
        PrivilegedOperation::DeleteRegistryValue {
            operation_id,
            key_path,
            value_name,
            view,
        } => match wcleaner_windows::registry_key_exists(view, key_path) {
            Ok(false) => Ok(serde_json::json!({
                "registry_delete": {
                    "status": "already_absent",
                    "key_path": key_path,
                    "value_name": value_name,
                }
            })),
            Err(error) => Err(format!(
                "registry target revalidation failed before mutation: {error}"
            )),
            Ok(true) => match wcleaner_windows::registry_value_exists(view, key_path, value_name) {
                Ok(false) => Ok(serde_json::json!({
                    "registry_delete": {
                        "status": "already_absent",
                        "key_path": key_path,
                        "value_name": value_name,
                    }
                })),
                Err(error) => Err(format!(
                    "registry value revalidation failed before mutation: {error}"
                )),
                Ok(true) => {
                    let registry_io = wcleaner_windows::WindowsRegistryBackupIo::default();
                    wcleaner_backup::registry::backup_registry_values(
                        &registry_io,
                        view,
                        key_path,
                        std::slice::from_ref(value_name),
                        wcleaner_backup::registry::RegistryBackupContext {
                            vault: &vault,
                            operation_id,
                            now_epoch_seconds: request.now_epoch_seconds,
                            disk_space_probe: &WorkerDiskSpaceProbe,
                        },
                    )
                    .map_err(|error| error.to_string())
                    .and_then(|manifest| {
                        wcleaner_windows::delete_registry_value(view, key_path, value_name)
                            .map(|()| serde_json::json!({"registry_backup_id": manifest.backup_id}))
                            .map_err(|error| error.to_string())
                    })
                }
            },
        },
        PrivilegedOperation::DeleteApprovedTargets { operation_id } => {
            if request
                .plan
                .targets
                .iter()
                .any(|target| matches!(target,
                    CleanupTarget::InstallEntry { .. } | CleanupTarget::ReviewedLeftover { .. }
                ))
            {
                return serde_json::json!({
                    "status": "failed",
                    "operation": request.operation,
                    "detail": "install entries require the typed vendor uninstall operation before leftover deletion"
                });
            }

            for target in &request.plan.targets {
                let (path, expects_directory) = match target {
                    CleanupTarget::File { path } => (path, false),
                    CleanupTarget::Directory { path } => (path, true),
                    _ => continue,
                };
                let target_path = std::path::Path::new(path);
                if !target_path.exists() {
                    continue;
                }
                let metadata = match std::fs::symlink_metadata(target_path) {
                    Ok(metadata) => metadata,
                    Err(error) => {
                        return serde_json::json!({
                            "status": "failed",
                            "operation": request.operation,
                            "detail": format!("file target revalidation failed before mutation: {error}")
                        });
                    }
                };
                let type_matches = if expects_directory {
                    metadata.is_dir()
                } else {
                    metadata.is_file()
                };
                if metadata.file_type().is_symlink() || !type_matches {
                    return serde_json::json!({
                        "status": "failed",
                        "operation": request.operation,
                        "detail": format!("file target type changed since approval before mutation: {path}")
                    });
                }
            }

            let registry_io = wcleaner_windows::WindowsRegistryBackupIo::default();
            let mut full_key_backups = std::collections::BTreeSet::new();
            let mut selected_value_backups: std::collections::BTreeMap<
                (String, String),
                std::collections::BTreeSet<String>,
            > = std::collections::BTreeMap::new();
            for target in &request.plan.targets {
                match target {
                    CleanupTarget::RegistryKey { path, view } => {
                        let backup_key = (path.to_ascii_lowercase(), format!("{view:?}"));
                        full_key_backups.insert(backup_key.clone());
                        selected_value_backups.remove(&backup_key);
                    }
                    CleanupTarget::RegistryValue {
                        key_path,
                        value_name,
                        view,
                    } => {
                        let backup_key = (key_path.to_ascii_lowercase(), format!("{view:?}"));
                        if !full_key_backups.contains(&backup_key) {
                            selected_value_backups
                                .entry(backup_key)
                                .or_default()
                                .insert(value_name.clone());
                        }
                    }
                    _ => {}
                }
            }
            let backup_keys = full_key_backups
                .iter()
                .cloned()
                .chain(selected_value_backups.keys().cloned())
                .collect::<std::collections::BTreeSet<_>>();
            let mut registry_backups = std::collections::BTreeMap::new();
            for backup_key in backup_keys {
                let Some((key_path_original, view)) =
                    request.plan.targets.iter().find_map(|target| match target {
                        CleanupTarget::RegistryKey { path, view }
                            if (path.to_ascii_lowercase(), format!("{view:?}")) == backup_key =>
                        {
                            Some((path.as_str(), view))
                        }
                        CleanupTarget::RegistryValue { key_path, view, .. }
                            if (key_path.to_ascii_lowercase(), format!("{view:?}"))
                                == backup_key =>
                        {
                            Some((key_path.as_str(), view))
                        }
                        _ => None,
                    })
                else {
                    continue;
                };
                match wcleaner_windows::registry_key_exists(view, key_path_original) {
                    Ok(true) => {}
                    Ok(false) => {
                        registry_backups.insert(backup_key.clone(), "already_absent".to_string());
                        continue;
                    }
                    Err(error) => {
                        return serde_json::json!({
                            "status": "failed",
                            "operation": request.operation,
                            "detail": format!("registry target revalidation failed before mutation: {error}")
                        });
                    }
                }
                let backup = if full_key_backups.contains(&backup_key) {
                    wcleaner_backup::registry::backup_registry_key(
                        &registry_io,
                        view,
                        key_path_original,
                        wcleaner_backup::registry::RegistryBackupContext {
                            vault: &vault,
                            operation_id,
                            now_epoch_seconds: request.now_epoch_seconds,
                            disk_space_probe: &WorkerDiskSpaceProbe,
                        },
                    )
                } else {
                    let wanted = selected_value_backups
                        .get(&backup_key)
                        .cloned()
                        .unwrap_or_default();
                    let mut existing = Vec::new();
                    for value_name in wanted {
                        match wcleaner_windows::registry_value_exists(
                            view,
                            key_path_original,
                            &value_name,
                        ) {
                            Ok(true) => existing.push(value_name),
                            Ok(false) => {}
                            Err(error) => {
                                return serde_json::json!({
                                    "status": "failed",
                                    "operation": request.operation,
                                    "detail": format!("registry value revalidation failed before mutation: {error}")
                                });
                            }
                        }
                    }
                    if existing.is_empty() {
                        registry_backups.insert(backup_key.clone(), "already_absent".to_string());
                        continue;
                    }
                    wcleaner_backup::registry::backup_registry_values(
                        &registry_io,
                        view,
                        key_path_original,
                        &existing,
                        wcleaner_backup::registry::RegistryBackupContext {
                            vault: &vault,
                            operation_id,
                            now_epoch_seconds: request.now_epoch_seconds,
                            disk_space_probe: &WorkerDiskSpaceProbe,
                        },
                    )
                };
                match backup {
                    Ok(manifest) => {
                        registry_backups.insert(backup_key, manifest.backup_id);
                    }
                    Err(error) => {
                        return serde_json::json!({
                            "status": "failed",
                            "operation": request.operation,
                            "detail": format!("registry backup failed before mutation: {error}")
                        });
                    }
                }
            }
            let mut results = Vec::new();
            for target in &request.plan.targets {
                let item = match target {
                    CleanupTarget::File { path } | CleanupTarget::Directory { path } => {
                        if !std::path::Path::new(path).exists() {
                            Ok(serde_json::json!({
                                "target": target,
                                "file_backup": {
                                    "status": "already_absent",
                                    "path": path,
                                }
                            }))
                        } else {
                            wcleaner_backup::remove_recoverably(
                                std::path::Path::new(path),
                                target,
                                recoverable_removal_context(
                                    &vault,
                                    operation_id,
                                    request.now_epoch_seconds,
                                    &security_io,
                                ),
                            )
                            .map(|removal| match removal {
                                wcleaner_backup::RecoverableRemoval::Vault { manifest } => {
                                    serde_json::json!({
                                        "target": target,
                                        "file_backup_id": manifest.backup_id
                                    })
                                }
                                recycled => serde_json::json!({
                                    "target": target,
                                    "recycle_bin": recycled
                                }),
                            })
                            .map_err(|error| error.to_string())
                        }
                    }
                    CleanupTarget::JunkFile { .. } => Err(
                        "junk files are deleted one at a time, never as part of a batch with backups"
                            .to_string(),
                    ),
                    CleanupTarget::RegistryKey { path, view } => {
                        let backup_key = (path.to_ascii_lowercase(), format!("{view:?}"));
                        wcleaner_windows::delete_registry_key(view, path)
                            .map(|()| {
                                serde_json::json!({
                                    "target": target,
                                    "registry_backup_id": registry_backups.get(&backup_key)
                                })
                            })
                            .map_err(|error| error.to_string())
                    }
                    CleanupTarget::RegistryValue {
                        key_path,
                        value_name,
                        view,
                    } => {
                        let backup_key = (key_path.to_ascii_lowercase(), format!("{view:?}"));
                        wcleaner_windows::delete_registry_value(view, key_path, value_name)
                            .map(|()| {
                                serde_json::json!({
                                    "target": target,
                                    "registry_backup_id": registry_backups.get(&backup_key)
                                })
                            })
                            .map_err(|error| error.to_string())
                    }
                    CleanupTarget::StartupEntry { .. }
                    | CleanupTarget::StartupEntryAddition { .. }
                    | CleanupTarget::StartupEntryRemoval { .. }
                    | CleanupTarget::StartupFolderEntryRemoval { .. }
                    | CleanupTarget::ServiceStartType { .. }
                    | CleanupTarget::StartupFolderEntryAddition { .. }
                    | CleanupTarget::ScheduledTaskAddition { .. }
                    | CleanupTarget::ServiceAddition { .. }
                    | CleanupTarget::ScheduledTaskRemoval { .. }
                    | CleanupTarget::ServiceRemoval { .. }
                    | CleanupTarget::FirefoxExtensionRemoval { .. }
                    | CleanupTarget::FirefoxExtensionBatchRemoval { .. }
                    | CleanupTarget::ScheduledTaskState { .. }
                    | CleanupTarget::InstallListingRemoval { .. }
                    | CleanupTarget::InstallListingRename { .. }
                    | CleanupTarget::BrowserProfileCategoryCleanup { .. }
                    | CleanupTarget::MonitoredInstallerCapture { .. }
                    | CleanupTarget::SecureErasure { .. }
                    | CleanupTarget::FreeSpaceWipe { .. } => {
                        Err("startup entries require typed startup state operations".into())
                    }
                    CleanupTarget::WindowsToolLaunch { .. } => {
                        Err("Windows tool launches require the typed launcher operation".into())
                    }
                    CleanupTarget::ProcessTermination { .. } => {
                        Err("process termination requires the typed termination operation".into())
                    }
                    CleanupTarget::StoreAppPackageSkipped { .. } => {
                        Err("skipped packages cannot be executed".into())
                    }
                    CleanupTarget::StoreAppPackage { .. } => {
                        Err("store app packages require the typed removal operation".into())
                    }
                    CleanupTarget::StoreAppPackageReset { .. } => {
                        Err("store app package resets require the typed reset operation".into())
                    }
                    CleanupTarget::ReviewedLeftover { .. }
                    | CleanupTarget::InstallEntry { .. } => unreachable!(),
                };
                match item {
                    Ok(item) => results.push(item),
                    Err(error) => {
                        return serde_json::json!({
                            "status": "failed",
                            "operation": request.operation,
                            "detail": format!("mutation stopped after {} completed target(s): {error}", results.len()),
                            "completed_targets": results
                        });
                    }
                }
            }
            let registry_backup_results = registry_backups
                .into_iter()
                .map(|((key_path, view), backup_id)| {
                    serde_json::json!({
                        "key_path": key_path,
                        "view": view,
                        "backup_id": backup_id,
                    })
                })
                .collect::<Vec<_>>();
            Ok(serde_json::json!({
                "completed_targets": results,
                "registry_backups": registry_backup_results
            }))
        }
        PrivilegedOperation::SetStartupEntryEnabled {
            operation_id,
            startup_id,
            name,
            command,
            source,
            registry_view,
            enabled,
        } => (|| -> Result<serde_json::Value, String> {
            let target = wcleaner_windows::resolve_startup_state_target(
                startup_id,
                name,
                command,
                source,
                registry_view,
            )?;
            let registry_backup_id = match wcleaner_windows::registry_key_exists(
                registry_view,
                &target.approved_key_path,
            ) {
                Ok(true) => {
                    let registry_io = wcleaner_windows::WindowsRegistryBackupIo::default();
                    Some(
                        wcleaner_backup::registry::backup_registry_values(
                            &registry_io,
                            registry_view,
                            &target.approved_key_path,
                            std::slice::from_ref(&target.name),
                            wcleaner_backup::registry::RegistryBackupContext {
                                vault: &vault,
                                operation_id,
                                now_epoch_seconds: request.now_epoch_seconds,
                                disk_space_probe: &WorkerDiskSpaceProbe,
                            },
                        )
                        .map_err(|error| error.to_string())?
                        .backup_id,
                    )
                }
                Ok(false) => None,
                Err(error) => {
                    return Err(format!(
                        "StartupApproved revalidation failed before mutation: {error}"
                    ));
                }
            };
            let mut result = wcleaner_windows::apply_startup_state_target(&target, *enabled)?;
            if let Some(object) = result.as_object_mut() {
                object.insert(
                    "registry_backup_id".into(),
                    serde_json::json!(registry_backup_id),
                );
                object.insert("startup_id".into(), serde_json::json!(target.startup_id));
            }
            Ok(result)
        })(),
        PrivilegedOperation::AddStartupEntry {
            operation_id,
            name,
            command,
            source,
            registry_view,
        } => (|| -> Result<serde_json::Value, String> {
            wcleaner_windows::validate_registry_startup_addition(source, name, command)?;
            let registry_backup_id =
                match wcleaner_windows::registry_key_exists(registry_view, source) {
                    Ok(true) => {
                        let registry_io = wcleaner_windows::WindowsRegistryBackupIo::default();
                        Some(
                            wcleaner_backup::registry::backup_registry_values(
                                &registry_io,
                                registry_view,
                                source,
                                std::slice::from_ref(name),
                                wcleaner_backup::registry::RegistryBackupContext {
                                    vault: &vault,
                                    operation_id,
                                    now_epoch_seconds: request.now_epoch_seconds,
                                    disk_space_probe: &WorkerDiskSpaceProbe,
                                },
                            )
                            .map_err(|error| error.to_string())?
                            .backup_id,
                        )
                    }
                    Ok(false) => None,
                    Err(error) => {
                        return Err(format!(
                            "startup registry revalidation failed before addition: {error}"
                        ));
                    }
                };
            wcleaner_windows::write_registry_startup_entry(registry_view, source, name, command)?;
            Ok(serde_json::json!({
                "added": true,
                "name": name,
                "source": source,
                "registry_backup_id": registry_backup_id,
            }))
        })(),
        PrivilegedOperation::RemoveStartupFolderEntry {
            operation_id,
            startup_id,
            name,
            command,
            source,
            expected_enabled,
        } => (|| -> Result<serde_json::Value, String> {
            let entry =
                wcleaner_windows::resolve_startup_folder_entry(startup_id, name, command, source)?;
            if entry.enabled != *expected_enabled {
                return Err("startup folder entry state changed since approval".into());
            }
            let path = std::path::Path::new(&entry.command);
            if !path.exists() {
                return Ok(serde_json::json!({
                    "removed": false,
                    "status": "already_absent",
                    "path": entry.command,
                }));
            }
            let target = CleanupTarget::StartupFolderEntryRemoval {
                startup_id: startup_id.clone(),
                name: name.clone(),
                command: command.clone(),
                source: source.clone(),
                expected_enabled: *expected_enabled,
            };
            let manifest = wcleaner_backup::quarantine_path_with_security(
                path,
                &vault,
                operation_id,
                &target,
                request.now_epoch_seconds,
                &WorkerDiskSpaceProbe,
                Some(&security_io),
            )
            .map_err(|error| error.to_string())?;
            Ok(serde_json::json!({
                "removed": true,
                "path": entry.command,
                "file_backup_id": manifest.backup_id,
            }))
        })(),
        PrivilegedOperation::RemoveStartupEntry {
            operation_id,
            startup_id,
            name,
            command,
            source,
            registry_view,
            expected_enabled,
        } => (|| -> Result<serde_json::Value, String> {
            let target = wcleaner_windows::resolve_startup_state_target(
                startup_id,
                name,
                command,
                source,
                registry_view,
            )?;
            if target.currently_enabled != *expected_enabled {
                return Err("startup enabled state changed since approval; removal refused".into());
            }
            let registry_io = wcleaner_windows::WindowsRegistryBackupIo::default();
            let backup_value = |key_path: &str| -> Result<Option<String>, String> {
                match (
                    wcleaner_windows::registry_key_exists(registry_view, key_path),
                    wcleaner_windows::registry_value_exists(registry_view, key_path, &target.name),
                ) {
                    (Ok(true), Ok(true)) => Ok(Some(
                        wcleaner_backup::registry::backup_registry_values(
                            &registry_io,
                            registry_view,
                            key_path,
                            std::slice::from_ref(&target.name),
                            wcleaner_backup::registry::RegistryBackupContext {
                                vault: &vault,
                                operation_id,
                                now_epoch_seconds: request.now_epoch_seconds,
                                disk_space_probe: &WorkerDiskSpaceProbe,
                            },
                        )
                        .map_err(|error| error.to_string())?
                        .backup_id,
                    )),
                    (Ok(_), Ok(false)) => Ok(None),
                    (Ok(false), Ok(_)) => Ok(None),
                    (Err(error), _) | (_, Err(error)) => Err(format!(
                        "startup registry revalidation failed before removal: {error}"
                    )),
                }
            };
            let run_backup_id = backup_value(&target.source)?;
            let startup_approved_backup_id = backup_value(&target.approved_key_path)?;
            wcleaner_windows::delete_registry_value(registry_view, &target.source, &target.name)
                .map_err(|error| error.to_string())?;
            wcleaner_windows::delete_registry_value(
                registry_view,
                &target.approved_key_path,
                &target.name,
            )
            .map_err(|error| error.to_string())?;
            Ok(serde_json::json!({
                "removed": true,
                "startup_id": target.startup_id,
                "run_backup_id": run_backup_id,
                "startup_approved_backup_id": startup_approved_backup_id,
            }))
        })(),
        PrivilegedOperation::SecurelyDeletePath {
            path,
            passes,
            allow_user_data,
            expected_fingerprint,
            ..
        } => (|| -> Result<serde_json::Value, String> {
            wcleaner_windows::validate_secure_erasure_target(path, *allow_user_data)
                .map_err(|error| error.to_string())?;
            let target_path = std::path::Path::new(path);
            if wcleaner_windows::secure_erasure_target_is_absent(target_path)
                .map_err(|error| error.to_string())?
            {
                return Ok(serde_json::json!({
                    "status_detail": "already_absent",
                    "path": path,
                    "irreversible": true,
                }));
            }
            let preview = wcleaner_backup::inspect_secure_erasure_target(
                target_path,
                *passes,
                *allow_user_data,
            )
            .map_err(|error| error.to_string())?;
            if preview.fingerprint != *expected_fingerprint {
                return Err(
                    "secure erasure target changed since approval; mutation refused".into(),
                );
            }
            let report = wcleaner_backup::securely_delete_path(target_path, *passes)
                .map_err(|error| error.to_string())?;
            Ok(serde_json::json!({
                "erasure": report,
                "irreversible": true,
                "recoverable_backup_created": false,
                "physical_erasure_guaranteed": false,
            }))
        })(),
        PrivilegedOperation::WipeFreeSpace {
            operation_id,
            drive,
            passes,
            max_fill_bytes,
            min_free_bytes,
            allow_removable,
        } => (|| -> Result<serde_json::Value, String> {
            let (cancel_path, progress_path) =
                wcleaner_windows::free_space_wipe_state_paths(operation_id);
            use std::os::windows::fs::OpenOptionsExt;
            let mut progress_file = std::fs::OpenOptions::new()
                .append(true)
                .create_new(true)
                .share_mode(windows::Win32::Storage::FileSystem::FILE_SHARE_READ.0)
                .open(&progress_path)
                .map_err(|error| {
                    format!("cannot create free-space progress state exclusively: {error}")
                })?;
            let mut emit_progress = |event: serde_json::Value| {
                use std::io::Write;
                let _ = writeln!(progress_file, "{event}");
                let _ = progress_file.flush();
            };
            let mut should_cancel = || cancel_path.exists();
            let options = wcleaner_windows::FreeSpaceWipeOptions {
                drive: drive.clone(),
                passes: *passes,
                max_fill_bytes: *max_fill_bytes,
                min_free_bytes: *min_free_bytes,
                allow_removable: *allow_removable,
            };
            let mut report = match wcleaner_windows::wipe_free_space_volume(
                &options,
                &mut emit_progress,
                &mut should_cancel,
            ) {
                Ok(report) => report,
                Err(error) => {
                    emit_progress(serde_json::json!({
                        "type": "wipe_failed",
                        "error": error.clone(),
                    }));
                    return Err(error);
                }
            };
            report["irreversible_for_previously_deleted_data"] = serde_json::json!(true);
            report["recoverable_backup_created"] = serde_json::json!(false);
            report["physical_erasure_guaranteed"] = serde_json::json!(false);
            report["journaled_worker_operation"] = serde_json::json!(true);
            emit_progress(serde_json::json!({
                "type": "wipe_finished",
                "cancelled": report.get("cancelled").and_then(serde_json::Value::as_bool).unwrap_or(false),
                "report": report.clone(),
            }));
            drop(emit_progress);
            drop(progress_file);
            Ok(report)
        })(),
        PrivilegedOperation::TerminateProcess {
            process_id,
            expected_executable_path,
            expected_creation_filetime,
            ..
        } => {
            if wcleaner_windows::process_is_critical_system(expected_executable_path) {
                Err("critical Windows process termination is protected".to_string())
            } else {
                match wcleaner_windows::terminate_process_if_identity_matches(
                    *process_id,
                    expected_executable_path,
                    *expected_creation_filetime,
                ) {
                    Ok(wcleaner_windows::ProcessTerminationStatus::Terminated) => {
                        Ok(serde_json::json!({
                            "process_termination": wcleaner_windows::ProcessTerminationStatus::Terminated,
                            "process_id": process_id,
                            "irreversible": true,
                            "recoverable_backup_created": false,
                        }))
                    }
                    Ok(wcleaner_windows::ProcessTerminationStatus::AlreadyExited) => Err(
                        "termination target already exited before execution; stale process identity"
                            .to_string(),
                    ),
                    Err(error) => Err(error.to_string()),
                }
            }
        }
        PrivilegedOperation::CleanBrowserProfileCategory {
            operation_id,
            browser,
            profile_id,
            profile_root,
            category,
            expected_paths,
        } => (|| -> Result<serde_json::Value, String> {
            let resolved = wcleaner_windows::resolve_browser_privacy_target(
                browser,
                profile_id,
                profile_root,
                category,
            )?;
            let running = wcleaner_windows::browser_processes_running(&resolved.profile.browser);
            if !running.is_empty() {
                return Err(format!(
                    "browser cleanup is blocked while browser processes are running: {:?}",
                    running
                        .iter()
                        .map(|process| process.process_id)
                        .collect::<Vec<_>>()
                ));
            }
            if !resolved.category_path.exists() {
                return Ok(serde_json::json!({
                    "status_detail": "already_absent",
                    "path": resolved.category_path,
                }));
            }
            let cleanup_targets = wcleaner_windows::browser_privacy_category_cleanup_targets(
                &resolved.profile,
                category,
                &resolved.category_path,
            )?;
            let mut actual_paths = cleanup_targets
                .iter()
                .map(|target| match target {
                    CleanupTarget::File { path } | CleanupTarget::Directory { path } => {
                        wcleaner_core::normalize_path(path)
                    }
                    _ => String::new(),
                })
                .collect::<Vec<_>>();
            actual_paths.sort();
            let mut approved_paths = expected_paths
                .iter()
                .map(|path| wcleaner_core::normalize_path(path))
                .collect::<Vec<_>>();
            approved_paths.sort();
            if actual_paths != approved_paths {
                return Err(
                    "browser cleanup file set changed since approval; mutation refused".into(),
                );
            }
            if cleanup_targets.is_empty() {
                return Ok(serde_json::json!({
                    "status_detail": "already_clear",
                    "path": resolved.category_path,
                }));
            }
            let is_firefox_history = matches!(
                resolved.profile.browser,
                wcleaner_browser::BrowserKind::Firefox
            ) && category == "history";
            if is_firefox_history {
                // Firefox stores both history and bookmarks in places.sqlite.
                // Deleting the whole file would destroy bookmarks, so cleanup
                // must be row-level: back up the complete original files first,
                // then delete only history rows inside one transaction. Any place
                // still referenced by bookmarks or keywords is preserved. Modern
                // Firefox also stores page/icon relations in favicons.sqlite;
                // when present, that approved companion database is cleaned in
                // the same transaction instead of being left with history URLs.
                let mut places_target = None;
                let mut places_path = None;
                let mut favicons_target = None;
                let mut favicons_path = None;
                for target in &cleanup_targets {
                    let CleanupTarget::File { path } = target else {
                        return Err(
                            "Firefox history cleanup target is not a database file".into(),
                        );
                    };
                    let file_name = std::path::Path::new(path)
                        .file_name()
                        .map(|name| name.to_string_lossy().to_ascii_lowercase());
                    match file_name.as_deref() {
                        Some("places.sqlite") if places_path.is_none() => {
                            places_target = Some(target);
                            places_path = Some(path.clone());
                        }
                        Some("favicons.sqlite") if favicons_path.is_none() => {
                            favicons_target = Some(target);
                            favicons_path = Some(path.clone());
                        }
                        _ => {
                            return Err(
                                "Firefox history cleanup file set must contain only places.sqlite and optionally favicons.sqlite; mutation refused"
                                    .into(),
                            )
                        }
                    }
                }
                let (Some(places_target), Some(places_path)) = (places_target, places_path)
                else {
                    return Err(
                        "Firefox history cleanup target must include places.sqlite; mutation refused"
                            .into(),
                    );
                };
                let mut database_paths = vec![&places_path];
                if let Some(favicons_path) = &favicons_path {
                    database_paths.push(favicons_path);
                }
                for database_path in database_paths {
                    let metadata = std::fs::symlink_metadata(database_path)
                        .map_err(|error| format!("Firefox database metadata failed: {error}"))?;
                    if metadata.file_type().is_symlink() {
                        return Err(
                            "Firefox row-level cleanup refuses linked database paths; mutation refused"
                                .into(),
                        );
                    }
                    if !metadata.is_file() {
                        return Err(
                            "Firefox row-level cleanup target is not a database file; mutation refused"
                                .into(),
                        );
                    }
                }
                if let Some(favicons_path) = &favicons_path {
                    let same_profile = std::path::Path::new(favicons_path)
                        .parent()
                        .map(|parent| {
                            wcleaner_core::normalize_path(&parent.to_string_lossy())
                                == wcleaner_core::normalize_path(
                                    &resolved.profile.root.to_string_lossy(),
                                )
                        })
                        .unwrap_or(false);
                    if !same_profile {
                        return Err(
                            "Firefox favicons.sqlite is outside the approved profile root; mutation refused"
                                .into(),
                        );
                    }
                }
                let places_copy = wcleaner_backup::backup_file_copy(
                    std::path::Path::new(&places_path),
                    &vault,
                    operation_id,
                    places_target,
                    request.now_epoch_seconds,
                )
                .map_err(|error| {
                    format!("full-file backup failed; no rows were mutated: {error}")
                })?;
                let favicons_copy = match (&favicons_path, favicons_target) {
                    (Some(favicons_path), Some(favicons_target)) => Some(
                        wcleaner_backup::backup_file_copy(
                            std::path::Path::new(favicons_path),
                            &vault,
                            operation_id,
                            favicons_target,
                            request.now_epoch_seconds,
                        )
                        .map_err(|error| {
                            format!(
                                "favicons.sqlite full-file backup failed; no rows were mutated: {error}"
                            )
                        })?,
                    ),
                    _ => None,
                };
                let running =
                    wcleaner_windows::browser_processes_running(&resolved.profile.browser);
                if !running.is_empty() {
                    return Err(format!(
                        "browser process started before Firefox row-level cleanup; backup was created but no rows were mutated: {:?}",
                        running
                            .iter()
                            .map(|process| process.process_id)
                            .collect::<Vec<_>>()
                    ));
                }
                let outcome = clean_firefox_places_history_rows(
                    std::path::Path::new(&places_path),
                    favicons_path.as_deref().map(std::path::Path::new),
                )?;
                let mut completed_targets = vec![serde_json::json!({
                    "path": places_path,
                    "file_backup_id": places_copy.backup_id,
                    "row_level": true,
                })];
                if let (Some(favicons_path), Some(favicons_copy)) =
                    (&favicons_path, &favicons_copy)
                {
                    completed_targets.push(serde_json::json!({
                        "path": favicons_path,
                        "file_backup_id": favicons_copy.backup_id,
                        "row_level": true,
                    }));
                }
                return Ok(serde_json::json!({
                    "browser": format!("{:?}", resolved.profile.browser),
                    "profile_id": resolved.profile.profile_id,
                    "category": category,
                    "category_path": resolved.category_path,
                    "row_level": true,
                    "bookmarks_preserved": true,
                    "visits_deleted": outcome.visits_deleted,
                    "orphan_places_deleted": outcome.orphan_places_deleted,
                    "input_history_deleted": outcome.input_history_deleted,
                    "metadata_rows_deleted": outcome.metadata_rows_deleted,
                    "dependent_rows_deleted": outcome.dependent_rows_deleted,
                    "orphan_origins_deleted": outcome.orphan_origins_deleted,
                    "favicon_rows_deleted": outcome.favicon_rows_deleted,
                    "file_backup_id": places_copy.backup_id,
                    "favicons_backup_id": favicons_copy.map(|copy| copy.backup_id),
                    "completed_targets": completed_targets,
                }));
            }
            let mut results = Vec::new();
            for target in cleanup_targets {
                let path = match &target {
                    CleanupTarget::File { path } | CleanupTarget::Directory { path } => {
                        path.clone()
                    }
                    _ => return Err("browser cleanup expansion produced a non-file target".into()),
                };
                if !std::path::Path::new(&path).exists() {
                    results.push(serde_json::json!({
                        "path": path,
                        "file_backup": { "status": "already_absent" }
                    }));
                    continue;
                }
                let running =
                    wcleaner_windows::browser_processes_running(&resolved.profile.browser);
                if !running.is_empty() {
                    return Err(format!(
                        "browser process started during cleanup after {} completed target(s); mutation stopped; completed backup records: {}",
                        results.len(),
                        serde_json::to_string(&results).unwrap_or_else(|_| "unavailable".into())
                    ));
                }
                let manifest = wcleaner_backup::quarantine_path_with_security(
                    std::path::Path::new(&path),
                    &vault,
                    operation_id,
                    &target,
                    request.now_epoch_seconds,
                    &WorkerDiskSpaceProbe,
                    Some(&security_io),
                )
                .map_err(|error| error.to_string())?;
                results.push(serde_json::json!({
                    "path": path,
                    "file_backup_id": manifest.backup_id,
                }));
            }
            Ok(serde_json::json!({
                "browser": format!("{:?}", resolved.profile.browser),
                "profile_id": resolved.profile.profile_id,
                "category": category,
                "category_path": resolved.category_path,
                "completed_targets": results,
            }))
        })(),
        PrivilegedOperation::ResetStoreAppPackage {
            package_full_name,
            expected_identity_sha256,
            ..
        } => {
            let current_sid = wcleaner_windows::current_user_sid()
                .ok_or_else(|| "elevated worker user SID unavailable".to_string());
            current_sid.and_then(|current_sid| {
                if current_sid != request.executing_user_sid {
                    return Err(
                        "store app reset requires the elevated helper to run as the same user; approval-context elevation is not supported"
                            .to_string(),
                    );
                }
                wcleaner_windows::reset_store_app_package(
                    package_full_name,
                    expected_identity_sha256,
                )
            })
        }
        PrivilegedOperation::RemoveStoreAppPackage {
            package_full_name,
            expected_identity_sha256,
            all_users,
            ..
        } => {
            let approved_batch = request
                .plan
                .targets
                .iter()
                .filter_map(|target| match target {
                    CleanupTarget::StoreAppPackage {
                        package_full_name,
                        ..
                    } => Some(package_full_name.clone()),
                    _ => None,
                })
                .collect::<Vec<_>>();
            if *all_users {
                let current_sid = wcleaner_windows::current_user_sid()
                    .ok_or_else(|| "elevated worker user SID unavailable".to_string());
                current_sid.and_then(|current_sid| {
                    if current_sid != request.executing_user_sid {
                        return Err(
                            "all-user store app removal requires the elevated helper to run as the same user; approval-context elevation is not supported"
                                .to_string(),
                        );
                    }
                    if wcleaner_windows::current_process_is_elevated() != Some(true) {
                        return Err(
                            "all-user store app removal requires an elevated helper process"
                                .to_string(),
                        );
                    }
                    wcleaner_windows::remove_store_app_package(
                        package_full_name,
                        expected_identity_sha256,
                        wcleaner_windows::StoreAppRemovalScope::AllUsers,
                        &approved_batch,
                    )
                })
            } else {
                let current_sid = wcleaner_windows::current_user_sid()
                    .ok_or_else(|| "elevated worker user SID unavailable".to_string());
                current_sid.and_then(|current_sid| {
                    if current_sid != request.executing_user_sid {
                        return Err(
                            "current-user store app removal requires the elevated helper to run as the same user; approval-context elevation is not supported"
                                .to_string(),
                        );
                    }
                    wcleaner_windows::remove_store_app_package(
                        package_full_name,
                        expected_identity_sha256,
                        wcleaner_windows::StoreAppRemovalScope::CurrentUser,
                        &approved_batch,
                    )
                })
            }
        }
        PrivilegedOperation::RenameInstallListing {
            operation_id,
            stable_id,
            expected_identity_sha256,
            registry_key,
            view,
            new_display_name,
        } => {
            wcleaner_windows::discover_desktop_installs()
                .map_err(|error| error.to_string())
                .and_then(|entries| {
                    wcleaner_windows::revalidate_install_listing_entry(
                        &entries,
                        stable_id,
                        expected_identity_sha256,
                    )
                })
                .and_then(|entry| {
                    let current_key = entry.registry_key.clone().unwrap_or_default();
                    if !current_key.eq_ignore_ascii_case(registry_key) {
                        return Err(format!(
                            "install listing registry key changed since approval; rename refused (approved {registry_key}, current {current_key})"
                        ));
                    }
                    let registry_io = wcleaner_windows::WindowsRegistryBackupIo::default();
                    let original_display_name = wcleaner_windows::read_registry_string_value(
                        view,
                        registry_key,
                        "DisplayName",
                    )
                    .map_err(|error| format!("original DisplayName read failed: {error}"))?
                    .ok_or_else(|| {
                        "install listing has no DisplayName value; rename refused".to_string()
                    })?;
                    if original_display_name == *new_display_name {
                        return Ok(serde_json::json!({
                            "install_listing_rename": {
                                "stable_id": stable_id,
                                "registry_key": registry_key,
                                "changed": false,
                                "status": "already_in_desired_state",
                            }
                        }));
                    }
                    let manifest = wcleaner_backup::registry::backup_registry_values(
                        &registry_io,
                        view,
                        registry_key,
                        &["DisplayName".to_string()],
                        wcleaner_backup::registry::RegistryBackupContext {
                            vault: &vault,
                            operation_id,
                            now_epoch_seconds: request.now_epoch_seconds,
                            disk_space_probe: &WorkerDiskSpaceProbe,
                        },
                    )
                    .map_err(|error| format!("registry backup failed before rename: {error}"))?;
                    wcleaner_windows::write_registry_string_value(
                        view,
                        registry_key,
                        "DisplayName",
                        new_display_name,
                    )
                    .map_err(|error| {
                        format!("rename failed after backup {}: {error}", manifest.backup_id)
                    })?;
                    let verified = wcleaner_windows::read_registry_string_value(
                        view,
                        registry_key,
                        "DisplayName",
                    )
                    .map_err(|error| format!("post-rename verification read failed: {error}"))?;
                    if verified.as_deref() != Some(new_display_name.as_str()) {
                        return Err(format!(
                            "rename verification failed: expected {new_display_name}, observed {verified:?}; backup {} holds the original value",
                            manifest.backup_id
                        ));
                    }
                    Ok(serde_json::json!({
                        "install_listing_rename": {
                            "stable_id": stable_id,
                            "registry_key": registry_key,
                            "original_display_name": original_display_name,
                            "new_display_name": new_display_name,
                            "registry_backup_id": manifest.backup_id,
                            "identity_revalidated": true,
                            "verified": true,
                            "changed": true,
                            "does_not_uninstall": true,
                        }
                    }))
                })
        }
        PrivilegedOperation::RemoveInstallListing {
            operation_id,
            stable_id,
            expected_identity_sha256,
            registry_key,
            view,
        } => {
            wcleaner_windows::discover_desktop_installs()
                .map_err(|error| error.to_string())
                .and_then(|entries| {
                    wcleaner_windows::revalidate_install_listing_entry(
                        &entries,
                        stable_id,
                        expected_identity_sha256,
                    )
                })
                .and_then(|entry| {
                    let current_key = entry.registry_key.clone().unwrap_or_default();
                    if !current_key.eq_ignore_ascii_case(registry_key) {
                        return Err(format!(
                            "install listing registry key changed since approval; removal refused (approved {registry_key}, current {current_key})"
                        ));
                    }
                    let registry_io = wcleaner_windows::WindowsRegistryBackupIo::default();
                    let manifest = wcleaner_backup::registry::backup_registry_key(
                        &registry_io,
                        view,
                        registry_key,
                        wcleaner_backup::registry::RegistryBackupContext {
                            vault: &vault,
                            operation_id,
                            now_epoch_seconds: request.now_epoch_seconds,
                            disk_space_probe: &WorkerDiskSpaceProbe,
                        },
                    )
                    .map_err(|error| format!("registry backup failed before listing removal: {error}"))?;
                    wcleaner_windows::delete_registry_key(view, registry_key)
                        .map_err(|error| format!("listing removal failed after backup {}: {error}", manifest.backup_id))?;
                    Ok(serde_json::json!({
                        "install_listing_removal": {
                            "stable_id": stable_id,
                            "registry_key": registry_key,
                            "registry_backup_id": manifest.backup_id,
                            "identity_revalidated": true,
                            "restorable": true,
                            "does_not_uninstall": true,
                        }
                    }))
                })
        }
        PrivilegedOperation::SetScheduledTaskEnabled {
            task_path,
            task_name,
            desired_enabled,
            ..
        } => {
            let mut io = wcleaner_windows::WindowsScheduledTaskIo;
            wcleaner_windows::change_scheduled_task_enabled(
                &mut io,
                task_path,
                task_name,
                *desired_enabled,
            )
            .map(|result| serde_json::json!({"scheduled_task_state": result}))
        }
        PrivilegedOperation::SetServiceStartType {
            service_name,
            desired_start_type,
            ..
        } => {
            let mut io = wcleaner_windows::WindowsServiceConfigIo;
            wcleaner_windows::change_service_start_type(&mut io, service_name, *desired_start_type)
                .map(|result| serde_json::json!({"service_start_type": result}))
        }
        PrivilegedOperation::CreateStartupFolderShortcut {
            name,
            link_path,
            target_path,
            arguments,
            ..
        } => (|| {
            wcleaner_windows::valid_startup_link_name(name)?;
            let expected_link = std::path::Path::new(link_path)
                .file_name()
                .and_then(|file| file.to_str())
                .map(|file| file.to_ascii_lowercase());
            let expected_name = format!("{}.lnk", name.to_ascii_lowercase());
            if expected_link.as_deref() != Some(expected_name.as_str()) {
                return Err(
                    "shortcut file name must be the approved startup item name plus .lnk".into(),
                );
            }
            wcleaner_windows::create_shortcut_link(link_path, target_path, arguments).map(|()| {
                serde_json::json!({
                    "startup_folder_addition": {
                        "name": name,
                        "link_path": link_path,
                        "target_path": target_path,
                        "reversal": "delete the created shortcut file to reverse this addition"
                    }
                })
            })
        })(),
        PrivilegedOperation::CreateScheduledTask {
            task_path,
            task_name,
            action_program,
            action_arguments,
            ..
        } => wcleaner_windows::create_scheduled_task_logon(
            task_path,
            task_name,
            action_program,
            action_arguments,
        )
        .map(|result| serde_json::json!({"scheduled_task_addition": result})),
        PrivilegedOperation::CreateService {
            service_name,
            display_name,
            binary_path,
            desired_start_type,
            ..
        } => wcleaner_windows::create_service(
            service_name,
            display_name,
            binary_path,
            *desired_start_type,
        )
        .map(|result| serde_json::json!({"service_addition": result})),
        PrivilegedOperation::RemoveScheduledTask {
            task_path,
            task_name,
            ..
        } => wcleaner_windows::remove_scheduled_task(task_path, task_name)
            .map(|result| serde_json::json!({"scheduled_task_removal": result})),
        PrivilegedOperation::RemoveService { service_name, .. } => {
            wcleaner_windows::remove_service(service_name)
                .map(|result| serde_json::json!({"service_removal": result}))
        }
        PrivilegedOperation::RemoveFirefoxExtension {
            operation_id,
            profile_root,
            extension_id,
            expected_extensions_json_sha256,
        } => (|| -> Result<serde_json::Value, String> {
            let backup_target = request
                .plan
                .targets
                .iter()
                .find(|target| {
                    matches!(
                        target,
                        CleanupTarget::FirefoxExtensionRemoval {
                            profile_root: approved_root,
                            extension_id: approved_id,
                            expected_extensions_json_sha256: approved_hash,
                            ..
                        } if approved_root.eq_ignore_ascii_case(profile_root)
                            && approved_id == extension_id
                            && approved_hash == expected_extensions_json_sha256
                    )
                })
                .ok_or_else(|| {
                    "approved firefox extension target is missing from the operation plan".to_string()
                })?;
            let mut delegate = WorkerFirefoxExtensionRemovalDelegate {
                vault: &vault,
                operation_id,
                backup_target,
                now_epoch_seconds: request.now_epoch_seconds,
            };
            let execution = wcleaner_browser::execute_firefox_extension_removal(
                std::path::Path::new(profile_root),
                extension_id,
                expected_extensions_json_sha256,
                &mut delegate,
            )?;
            Ok(serde_json::json!({
                "firefox_extension_removal": execution
            }))
        })(),
        PrivilegedOperation::RemoveFirefoxExtensionBatch {
            operation_id,
            profile_root,
            extension_ids,
            expected_extensions_json_sha256,
        } => (|| -> Result<serde_json::Value, String> {
            let backup_target = request
                .plan
                .targets
                .iter()
                .find(|target| {
                    matches!(
                        target,
                        CleanupTarget::FirefoxExtensionBatchRemoval {
                            profile_root: approved_root,
                            extension_ids: approved_ids,
                            expected_extensions_json_sha256: approved_hash,
                            ..
                        } if approved_root.eq_ignore_ascii_case(profile_root)
                            && approved_ids == extension_ids
                            && approved_hash == expected_extensions_json_sha256
                    )
                })
                .ok_or_else(|| {
                    "approved firefox extension batch target is missing from the operation plan".to_string()
                })?;
            let mut delegate = WorkerFirefoxExtensionRemovalDelegate {
                vault: &vault,
                operation_id,
                backup_target,
                now_epoch_seconds: request.now_epoch_seconds,
            };
            let execution = wcleaner_browser::execute_firefox_extension_batch_removal(
                std::path::Path::new(profile_root),
                extension_ids,
                expected_extensions_json_sha256,
                &mut delegate,
            )?;
            Ok(serde_json::json!({
                "firefox_extension_batch_removal": execution
            }))
        })(),
        PrivilegedOperation::LaunchWindowsTool { spec, .. } => {
            // UAC may have delayed execution or selected a different user.
            // Recheck the approval against this worker's token and clock.
            (|| {
                if wcleaner_windows::current_process_is_elevated() != Some(true) {
                    return Err("Windows tool launch requires an elevated worker".into());
                }
                let sid = wcleaner_windows::current_user_sid()
                    .ok_or_else(|| "worker user SID unavailable".to_string())?;
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_err(|error| error.to_string())?
                    .as_secs();
                request.approval.validate(&request.plan, &sid, now)
                    .map_err(|error| format!("Windows tool approval rejected: {error:?}"))?;
                wcleaner_windows::launch_windows_tool_from_privileged_spec(spec)
            })()
        }
        PrivilegedOperation::RunMonitoredInstallerCapture { spec, .. } => {
            run_monitored_installer_capture(spec)
        }
        PrivilegedOperation::RunVendorUninstaller { stable_id, .. }
        | PrivilegedOperation::RunForcedMsiUninstaller { stable_id, .. } => {
            let prefer_quiet = match &request.operation {
                PrivilegedOperation::RunVendorUninstaller { prefer_quiet, .. } => *prefer_quiet,
                _ => false,
            };
            let install_targets = request
                .plan
                .targets
                .iter()
                .filter_map(|target| match target {
                    CleanupTarget::InstallEntry {
                        stable_id: approved_stable_id,
                        expected_identity_sha256,
                        ..
                    } if approved_stable_id == stable_id => {
                        Some((approved_stable_id.clone(), expected_identity_sha256.clone()))
                    }
                    _ => None,
                })
                .collect::<std::collections::BTreeSet<_>>();
            let forced_msi = matches!(
                request.operation,
                PrivilegedOperation::RunForcedMsiUninstaller { .. }
            );
            let resolution = wcleaner_windows::discover_desktop_installs()
                .map_err(|error| error.to_string())
                .and_then(|entries| {
                    let targets = install_targets.into_iter().collect::<Vec<_>>();
                    if forced_msi {
                        wcleaner_windows::resolve_revalidated_forced_msi_uninstall_invocations(
                            &entries, &targets,
                        )
                    } else {
                        if prefer_quiet {
                            wcleaner_windows::resolve_revalidated_vendor_uninstall_invocations_preferring_quiet(
                                &entries,
                                &targets,
                            )
                        } else {
                            wcleaner_windows::resolve_revalidated_vendor_uninstall_invocations(
                                &entries,
                                &targets,
                            )
                        }
                    }
                    .map_err(|error| error.to_string())
                });
            resolution.and_then(|invocations| {
                let mut results = Vec::new();
                let mut stopped_after_failure = false;
                for mut invocation in invocations {
                    // Consent to an unsigned uninstaller comes only from the
                    // approved plan, never from fresh resolution.
                    invocation.approved_unsigned_sha256 =
                        request.plan.targets.iter().find_map(|target| match target {
                            CleanupTarget::InstallEntry {
                                stable_id,
                                approved_unsigned_sha256,
                                ..
                            } if *stable_id == invocation.stable_id => {
                                approved_unsigned_sha256.clone()
                            }
                            _ => None,
                        });
                    if forced_msi || (wcleaner_windows::store_channel() && invocation.windows_installer) {
                        validate_forced_msi_installation_context(&invocation)?;
                    }
                    let mut result = run_vendor_invocation(&invocation)?;
                    confirm_vendor_uninstall_removed(&mut result, &invocation.stable_id);
                    let succeeded = result
                        .get("success")
                        .and_then(serde_json::Value::as_bool)
                        == Some(true);
                    results.push(result);
                    if !succeeded {
                        // Failure, cancellation, restart, and unknown all stop
                        // the batch; only an observed success may continue.
                        stopped_after_failure = true;
                        break;
                    }
                }
                Ok(serde_json::json!({
                    "vendor_uninstallers": results,
                    "stopped_after_failure": stopped_after_failure
                }))
            })
        }
    };
    match result {
        Ok(payload) => serde_json::json!({
            "status": "completed",
            "operation": request.operation,
            "result": payload
        }),
        Err(error) => serde_json::json!({
            "status": "failed",
            "operation": request.operation,
            "detail": error
        }),
    }
}

struct IpcSessionBinding {
    operation_id: String,
    plan_fingerprint: String,
    requesting_user_sid: String,
    bound_plan: Option<wcleaner_core::OperationPlan>,
    bound_approval: Option<wcleaner_core::Approval>,
}

struct BoundPrivilegedRequest {
    operation: PrivilegedOperation,
    executing_user_sid: String,
    now_epoch_seconds: u64,
}

fn parse_bound_privileged_request(
    value: serde_json::Value,
) -> Result<BoundPrivilegedRequest, String> {
    let object = value
        .as_object()
        .ok_or_else(|| "bound request must be a JSON object".to_string())?;
    let operation: PrivilegedOperation = serde_json::from_value(
        object
            .get("operation")
            .cloned()
            .ok_or_else(|| "bound request is missing operation".to_string())?,
    )
    .map_err(|error| format!("invalid bound operation: {error}"))?;
    let executing_user_sid = object
        .get("executing_user_sid")
        .and_then(serde_json::Value::as_str)
        .filter(|sid| !sid.is_empty())
        .ok_or_else(|| "bound request is missing executing_user_sid".to_string())?
        .to_string();
    let now_epoch_seconds = object
        .get("now_epoch_seconds")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| "bound request is missing now_epoch_seconds".to_string())?;
    Ok(BoundPrivilegedRequest {
        operation,
        executing_user_sid,
        now_epoch_seconds,
    })
}

fn validate_worker_execution_context(request: &PrivilegedRequest) -> Result<(), String> {
    let worker_sid = wcleaner_windows::current_user_sid()
        .ok_or_else(|| "worker user SID unavailable at execution".to_string())?;
    if worker_sid != request.executing_user_sid {
        return Err("worker user SID does not match the executing user in the request".into());
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| error.to_string())?
        .as_secs();
    request
        .approval
        .validate(&request.plan, &worker_sid, now)
        .map_err(|error| format!("execution-time approval validation failed: {error:?}"))
}

fn response_for_line(line: &str, binding: &mut IpcSessionBinding) -> serde_json::Value {
    let value = match serde_json::from_str::<serde_json::Value>(line) {
        Ok(value) => value,
        Err(error) => {
            return serde_json::json!({
                "status": "rejected",
                "detail": format!("invalid typed privileged request: {error}")
            });
        }
    };
    let has_plan = value.get("plan").is_some();
    let has_approval = value.get("approval").is_some();
    let request = if has_plan && has_approval {
        let request = match serde_json::from_value::<PrivilegedRequest>(value) {
            Ok(request) => request,
            Err(error) => {
                return serde_json::json!({
                    "status": "rejected",
                    "detail": format!("invalid typed privileged request: {error}")
                });
            }
        };
        if binding.operation_id != request.operation.operation_id()
            || binding.operation_id != request.plan.id
            || binding.plan_fingerprint != request.approval.plan_fingerprint
            || binding.plan_fingerprint != request.plan.fingerprint()
            || binding.requesting_user_sid != request.executing_user_sid
            || binding.requesting_user_sid != request.plan.requested_by_sid
        {
            return serde_json::json!({
                "status": "rejected",
                "detail": "privileged operation is outside this authenticated session"
            });
        }
        if let (Some(bound_plan), Some(bound_approval)) =
            (&binding.bound_plan, &binding.bound_approval)
            && (&request.plan != bound_plan || &request.approval != bound_approval)
        {
            return serde_json::json!({
                "status": "rejected",
                "detail": "privileged request changed the immutable session plan binding"
            });
        }
        request
    } else if !has_plan && !has_approval {
        let (Some(plan), Some(approval)) = (&binding.bound_plan, &binding.bound_approval) else {
            return serde_json::json!({
                "status": "rejected",
                "detail": "privileged request omitted the plan before the session was bound"
            });
        };
        let bound = match parse_bound_privileged_request(value) {
            Ok(bound) => bound,
            Err(error) => {
                return serde_json::json!({
                    "status": "rejected",
                    "detail": format!("invalid bound privileged request: {error}")
                });
            }
        };
        if binding.operation_id != bound.operation.operation_id()
            || binding.requesting_user_sid != bound.executing_user_sid
        {
            return serde_json::json!({
                "status": "rejected",
                "detail": "privileged operation is outside this authenticated session"
            });
        }
        PrivilegedRequest {
            plan: plan.clone(),
            approval: approval.clone(),
            operation: bound.operation,
            executing_user_sid: bound.executing_user_sid,
            now_epoch_seconds: bound.now_epoch_seconds,
        }
    } else {
        return serde_json::json!({
            "status": "rejected",
            "detail": "privileged request must carry both plan and approval or bind to an existing session plan"
        });
    };
    match validate_privileged_request(&request) {
        Ok(()) => match validate_worker_execution_context(&request) {
            Ok(()) => {
                if binding.bound_plan.is_none() {
                    binding.bound_plan = Some(request.plan.clone());
                    binding.bound_approval = Some(request.approval.clone());
                }
                execute_typed_operation(&request)
            }
            Err(error) => serde_json::json!({
                "status": "rejected",
                "detail": format!("privileged request failed execution-time validation: {error}")
            }),
        },
        Err(error) => serde_json::json!({
            "status": "rejected",
            "detail": format!("privileged request failed validation: {error:?}")
        }),
    }
}

const IPC_HANDSHAKE_FRAME_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
const IPC_REQUEST_FRAME_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);
const IPC_RESPONSE_FRAME_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Shortens long lists and strings so a finished operation's outcome still
/// fits in one frame. Object keys and scalar values, including `status`,
/// backup ids and `cancelled`, are kept.
fn shorten_ipc_value(value: &serde_json::Value, max_items: usize) -> serde_json::Value {
    const MAX_STRING_CHARS: usize = 4096;
    match value {
        serde_json::Value::Array(items) => items
            .iter()
            .take(max_items)
            .map(|item| shorten_ipc_value(item, max_items))
            .collect(),
        serde_json::Value::Object(object) => object
            .iter()
            .map(|(key, item)| (key.clone(), shorten_ipc_value(item, max_items)))
            .collect::<serde_json::Map<_, _>>()
            .into(),
        serde_json::Value::String(text) => text
            .chars()
            .take(MAX_STRING_CHARS)
            .collect::<String>()
            .into(),
        other => other.clone(),
    }
}

/// Encodes a response within the frame limit. The operation has already run by
/// now, so an oversized report must keep its real status: answering "rejected"
/// would record completed changes as if nothing had happened.
fn bounded_ipc_response(value: &serde_json::Value, max_bytes: usize) -> anyhow::Result<String> {
    let line = serde_json::to_string(value).context("failed to encode IPC response")?;
    if line.len() <= max_bytes {
        return Ok(line);
    }
    for max_items in [1000, 100, 10, 0] {
        let mut shortened = shorten_ipc_value(value, max_items);
        if let Some(object) = shortened.as_object_mut() {
            object.insert("response_shortened".into(), true.into());
        }
        let line = serde_json::to_string(&shortened).context("failed to encode IPC response")?;
        if line.len() <= max_bytes {
            return Ok(line);
        }
    }
    let mut minimal = serde_json::json!({
        "status": value.get("status").cloned().unwrap_or(serde_json::Value::Null),
        "detail": "the operation finished, but its report exceeded the IPC frame limit and was omitted",
        "response_shortened": true,
    });
    for pointer in ["/cancelled", "/result/cancelled"] {
        if value.pointer(pointer) == Some(&serde_json::Value::Bool(true)) {
            minimal["cancelled"] = true.into();
        }
    }
    Ok(minimal.to_string())
}

fn write_ipc_response(
    writer: &mut TcpStream,
    value: &serde_json::Value,
    deadline: std::time::Instant,
) -> anyhow::Result<()> {
    let line = bounded_ipc_response(value, wcleaner_windows::IPC_MAX_FRAME_BYTES)?;
    wcleaner_windows::write_bounded_ipc_line(
        writer,
        &line,
        wcleaner_windows::IPC_MAX_FRAME_BYTES,
        deadline,
    )
    .map_err(|error| anyhow::anyhow!(error.to_string()))
}

fn handle_ipc_connection(stream: TcpStream, expected_secret: &str) -> anyhow::Result<()> {
    use wcleaner_windows::ElevatedIpcFrameError;

    stream
        .set_nonblocking(false)
        .context("failed to configure IPC stream")?;
    let peer = stream
        .peer_addr()
        .context("failed to identify IPC client")?;
    if !peer.ip().is_loopback() {
        anyhow::bail!("IPC client was not loopback");
    }
    let mut writer = stream.try_clone()?;
    let mut reader = BufReader::new(stream);

    let hello_deadline = std::time::Instant::now() + IPC_HANDSHAKE_FRAME_TIMEOUT;
    let hello_line = match wcleaner_windows::read_bounded_ipc_line(
        &mut reader,
        wcleaner_windows::IPC_MAX_FRAME_BYTES,
        hello_deadline,
    ) {
        Ok(Some(line)) => line,
        Ok(None) => anyhow::bail!("IPC client disconnected before the session hello"),
        Err(error) => {
            let _ = write_ipc_response(
                &mut writer,
                &serde_json::json!({
                    "status": "rejected",
                    "detail": "IPC session hello was incomplete or exceeded bounds"
                }),
                std::time::Instant::now() + std::time::Duration::from_secs(5),
            );
            anyhow::bail!("failed to read IPC session hello: {error}");
        }
    };
    let hello = serde_json::from_str::<PrivilegedSessionHello>(&hello_line).ok();
    let worker_user_sid = wcleaner_windows::current_user_sid();
    let authenticated = hello.as_ref().is_some_and(|hello| {
        hello.protocol_version == PRIVILEGED_IPC_PROTOCOL_VERSION
            && !hello.operation_id.is_empty()
            && hello.plan_fingerprint.len() == 64
            && hello
                .plan_fingerprint
                .chars()
                .all(|character| character.is_ascii_hexdigit())
            && !hello.requesting_user_sid.is_empty()
            && worker_user_sid.as_deref() == Some(hello.requesting_user_sid.as_str())
            && hello.session_secret == expected_secret
    });
    if !authenticated {
        write_ipc_response(
            &mut writer,
            &serde_json::json!({
                "status": "rejected",
                "detail": "IPC session authentication failed"
            }),
            std::time::Instant::now() + std::time::Duration::from_secs(5),
        )?;
        anyhow::bail!("IPC session authentication failed");
    }
    let hello = hello.expect("authenticated hello was present");
    let mut binding = IpcSessionBinding {
        operation_id: hello.operation_id,
        plan_fingerprint: hello.plan_fingerprint,
        requesting_user_sid: hello.requesting_user_sid,
        bound_plan: None,
        bound_approval: None,
    };
    write_ipc_response(
        &mut writer,
        &serde_json::json!({"status":"ready"}),
        std::time::Instant::now() + std::time::Duration::from_secs(5),
    )?;

    loop {
        let deadline = std::time::Instant::now() + IPC_REQUEST_FRAME_TIMEOUT;
        let line = match wcleaner_windows::read_bounded_ipc_line(
            &mut reader,
            wcleaner_windows::IPC_MAX_FRAME_BYTES,
            deadline,
        ) {
            Ok(Some(line)) => line,
            Ok(None) => return Ok(()),
            Err(ElevatedIpcFrameError::Truncated) => {
                anyhow::bail!("IPC request frame was truncated before its line terminator");
            }
            Err(error) => {
                let _ = write_ipc_response(
                    &mut writer,
                    &serde_json::json!({
                        "status": "rejected",
                        "detail": format!("IPC request frame rejected: {error}")
                    }),
                    std::time::Instant::now() + std::time::Duration::from_secs(5),
                );
                return Err(anyhow::anyhow!("IPC request frame rejected: {error}"));
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        let response = response_for_line(&line, &mut binding);
        write_ipc_response(
            &mut writer,
            &response,
            std::time::Instant::now() + IPC_RESPONSE_FRAME_TIMEOUT,
        )?;
    }
}

/// The file that carries the session secret here and the port back.
///
/// It lies in a folder of the user, and this process may have admin rights. So
/// the file is opened once, never through a link, and must hold a secret and
/// nothing else before it is written to or deleted.
struct SecretFile {
    file: std::fs::File,
    secret: String,
}

impl SecretFile {
    fn open(path: &std::path::Path) -> anyhow::Result<Self> {
        use std::io::Read as _;
        use std::os::windows::{fs::OpenOptionsExt as _, io::AsRawHandle as _};
        use windows::Win32::{
            Foundation::{GENERIC_READ, GENERIC_WRITE, HANDLE},
            Storage::FileSystem::{
                BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_DIRECTORY,
                FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
                GetFileInformationByHandle,
            },
        };

        let mut file = std::fs::OpenOptions::new()
            .access_mode(GENERIC_READ.0 | GENERIC_WRITE.0 | DELETE.0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(path)
            .context("failed to open IPC secret")?;
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: `file` owns a live handle and `info` is writable for the call.
        unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }
            .context("failed to identify IPC secret")?;
        if info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT.0 | FILE_ATTRIBUTE_DIRECTORY.0)
            != 0
            || info.nNumberOfLinks != 1
        {
            anyhow::bail!("IPC secret must be a regular file with one name");
        }
        let mut contents = String::new();
        (&mut file)
            .take(256)
            .read_to_string(&mut contents)
            .context("failed to read IPC secret")?;
        let secret = contents.trim_end_matches(['\r', '\n']);
        if !(32..=128).contains(&secret.len())
            || !secret
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            anyhow::bail!("IPC secret is absent, too short, or not a secret");
        }
        let secret = secret.to_string();
        Ok(Self { file, secret })
    }

    fn publish_port(&mut self, port: u16) -> std::io::Result<()> {
        use std::io::{Seek as _, Write as _};
        self.file.rewind()?;
        self.file
            .write_all(format!("{}\n{port}\n", self.secret).as_bytes())
    }
}

impl Drop for SecretFile {
    fn drop(&mut self) {
        use std::os::windows::io::AsRawHandle as _;
        use windows::Win32::{
            Foundation::HANDLE,
            Storage::FileSystem::{
                FILE_DISPOSITION_INFO, FileDispositionInfo, SetFileInformationByHandle,
            },
        };
        let delete = FILE_DISPOSITION_INFO { DeleteFile: true };
        // SAFETY: `file` owns a live handle with DELETE access, and `delete` is
        // the structure that FileDispositionInfo names, for the whole call.
        let _ = unsafe {
            SetFileInformationByHandle(
                HANDLE(self.file.as_raw_handle()),
                FileDispositionInfo,
                (&raw const delete).cast(),
                std::mem::size_of_val(&delete) as u32,
            )
        };
    }
}

fn serve_authenticated_ipc(secret_path: &std::path::Path) -> anyhow::Result<()> {
    let mut secret_file = SecretFile::open(secret_path)?;
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .context("failed to bind loopback IPC listener")?;
    let port = listener.local_addr()?.port();
    secret_file
        .publish_port(port)
        .context("failed to publish IPC port")?;

    listener
        .set_nonblocking(true)
        .context("failed to configure IPC listener")?;
    let accept_deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let (stream, peer) = loop {
        match listener.accept() {
            Ok(accepted) => break accepted,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if std::time::Instant::now() >= accept_deadline {
                    anyhow::bail!("timed out waiting for IPC client");
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(error) => return Err(error).context("failed to accept loopback IPC client"),
        }
    };
    if !peer.ip().is_loopback() {
        anyhow::bail!("IPC client was not loopback");
    }
    // The client has read it. The secret need not stay on disk any longer.
    let expected_secret = secret_file.secret.clone();
    drop(secret_file);
    handle_ipc_connection(stream, &expected_secret)
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let args = std::env::args().collect::<Vec<_>>();
    if wcleaner_windows::store_channel() && (args.len() != 3 || args[1] != "--ipc") {
        anyhow::bail!(
            "Store edition worker accepts only a single authenticated --ipc session; standby and custom vault paths are disabled"
        );
    }
    if args.len() == 3 && args[1] == "--ipc" {
        wcleaner_backup::validate_backup_vault_path(&backup_vault_path())
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        return serve_authenticated_ipc(std::path::Path::new(&args[2]));
    }
    if args.len() == 5 && args[1] == "--ipc" && args[3] == "--vault" {
        let vault = std::path::PathBuf::from(&args[4]);
        wcleaner_backup::validate_backup_vault_path(&vault)
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        BACKUP_VAULT_OVERRIDE
            .set(vault)
            .map_err(|_| anyhow::anyhow!("backup vault override initialized twice"))?;
        return serve_authenticated_ipc(std::path::Path::new(&args[2]));
    }
    if args.len() >= 3 && args[1] == "--standby" {
        let vault = match &args[3..] {
            [] => None,
            [flag, vault] if flag == "--vault" => Some(std::path::PathBuf::from(vault)),
            _ => anyhow::bail!("unexpected standby arguments"),
        };
        if let Some(vault) = &vault {
            wcleaner_backup::validate_backup_vault_path(vault)
                .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        }
        return wcleaner_windows::serve_standby(&args[2], vault.as_deref())
            .map_err(|error| anyhow::anyhow!(error));
    }
    anyhow::bail!(
        "usage: wcleaner-elevated-worker --ipc SECRET_FILE | --standby PIPE [--vault VAULT_PATH]"
    );
}

/// Row-level Firefox history cleanup inside places.sqlite, with the approved
/// favicons.sqlite companion attached when present. Bookmarks and
/// keyword-referenced places are preserved; only visit rows, dependent history
/// rows, orphaned page/icon rows, and places no longer referenced by any user
/// data are deleted. The databases are opened with a bounded busy timeout; a
/// locked or schema-unexpected database is a refusal, never a partial mutation
/// (the transaction rolls back).
struct FirefoxPlacesCleanupOutcome {
    visits_deleted: u64,
    orphan_places_deleted: u64,
    input_history_deleted: u64,
    metadata_rows_deleted: u64,
    dependent_rows_deleted: u64,
    orphan_origins_deleted: u64,
    favicon_rows_deleted: u64,
}

fn sqlite_table_names(
    connection: &rusqlite::Connection,
    schema: Option<&str>,
) -> Result<Vec<String>, String> {
    let sql = match schema {
        Some(schema) => format!("SELECT name FROM {schema}.sqlite_master WHERE type = 'table'"),
        None => "SELECT name FROM sqlite_master WHERE type = 'table'".to_string(),
    };
    let mut statement = connection.prepare(&sql).map_err(|error| {
        format!(
            "{} schema read failed; no rows mutated: {error}",
            if schema.is_some() {
                "favicons.sqlite"
            } else {
                "places.sqlite"
            }
        )
    })?;
    let rows = statement
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|error| {
            format!(
                "{} schema query failed; no rows mutated: {error}",
                if schema.is_some() {
                    "favicons.sqlite"
                } else {
                    "places.sqlite"
                }
            )
        })?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|error| {
        format!(
            "{} schema row failed; no rows mutated: {error}",
            if schema.is_some() {
                "favicons.sqlite"
            } else {
                "places.sqlite"
            }
        )
    })
}

fn places_table_columns(
    connection: &rusqlite::Connection,
    schema: Option<&str>,
    table: &str,
) -> Result<std::collections::BTreeSet<String>, String> {
    let escaped_table = table.replace('"', "\"\"");
    let pragma = match schema {
        Some(schema) => format!("PRAGMA {schema}.table_info(\"{escaped_table}\")"),
        None => format!("PRAGMA table_info(\"{escaped_table}\")"),
    };
    let mut statement = connection.prepare(&pragma).map_err(|error| {
        format!(
            "{} schema read failed; no rows mutated: {error}",
            if schema.is_some() {
                "favicons.sqlite"
            } else {
                "places.sqlite"
            }
        )
    })?;
    let rows = statement
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(|error| {
            format!(
                "{} schema query failed; no rows mutated: {error}",
                if schema.is_some() {
                    "favicons.sqlite"
                } else {
                    "places.sqlite"
                }
            )
        })?;
    let mut columns = std::collections::BTreeSet::new();
    for row in rows {
        columns.insert(row.map_err(|error| {
            format!(
                "{} schema row failed; no rows mutated: {error}",
                if schema.is_some() {
                    "favicons.sqlite"
                } else {
                    "places.sqlite"
                }
            )
        })?);
    }
    Ok(columns)
}

fn require_places_columns(
    columns_by_table: &std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
    database_name: &str,
    table: &str,
    required: &[&str],
) -> Result<(), String> {
    let Some(columns) = columns_by_table.get(table) else {
        return Err(format!(
            "{database_name} schema is unexpected (missing {table}); row-level cleanup refused"
        ));
    };
    for column in required {
        if !columns.contains(*column) {
            return Err(format!(
                "{database_name} schema is unexpected ({table} missing {column}); row-level cleanup refused"
            ));
        }
    }
    Ok(())
}

fn url_host_and_port(url: &str) -> &str {
    let bytes = url.as_bytes();
    let mut start = 0usize;
    for index in 0..bytes.len().min(64) {
        if bytes[index] == b':' {
            start = if index + 2 < bytes.len()
                && bytes[index + 1] == b'/'
                && bytes[index + 2] == b'/'
            {
                index + 3
            } else {
                index + 1
            };
            break;
        }
    }
    let mut host_start = start;
    let mut end = bytes.len();
    for (index, byte) in bytes.iter().enumerate().skip(start) {
        if matches!(byte, b'/' | b'?' | b'#') {
            end = index;
            break;
        }
        if *byte == b'@' {
            host_start = index + 1;
        }
    }
    &url[host_start..end]
}

fn fixed_root_icon_host(icon_url: &str) -> &str {
    let host = url_host_and_port(icon_url);
    host.strip_prefix("www.").unwrap_or(host)
}

fn delete_unreferenced_root_icons(
    transaction: &rusqlite::Transaction<'_>,
    schema: &str,
    surviving_hosts: &std::collections::BTreeSet<String>,
    label: &str,
) -> Result<u64, String> {
    let rows = {
        let mut statement = transaction
            .prepare(&format!(
                "SELECT id, icon_url FROM {schema}.moz_icons WHERE root != 0 AND NOT EXISTS (SELECT 1 FROM {schema}.moz_icons_to_pages WHERE {schema}.moz_icons_to_pages.icon_id = {schema}.moz_icons.id)"
            ))
            .map_err(|error| format!("{label} query failed: {error}"))?;
        statement
            .query_map([], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|error| format!("{label} query failed: {error}"))?
            .collect::<Result<Vec<_>, rusqlite::Error>>()
            .map_err(|error| format!("{label} query failed: {error}"))?
    };
    let mut statement = transaction
        .prepare(&format!("DELETE FROM {schema}.moz_icons WHERE id = ?1"))
        .map_err(|error| format!("{label} failed: {error}"))?;
    let mut deleted = 0u64;
    for (id, icon_url) in rows {
        let fixed_host = fixed_root_icon_host(&icon_url);
        let www_host = format!("www.{fixed_host}");
        if !surviving_hosts.contains(fixed_host) && !surviving_hosts.contains(&www_host) {
            deleted += statement
                .execute([id])
                .map_err(|error| format!("{label} failed: {error}"))? as u64;
        }
    }
    Ok(deleted)
}

fn execute_places_count(
    transaction: &rusqlite::Transaction<'_>,
    sql: &str,
    label: &str,
) -> Result<u64, String> {
    transaction
        .execute(sql, [])
        .map(|count| count as u64)
        .map_err(|error| format!("{label} failed; transaction rolled back: {error}"))
}

fn sqlite_companion_sidecar_exists(path: &std::path::Path) -> bool {
    let file_name = path.file_name().and_then(|name| name.to_str());
    let Some(file_name) = file_name else {
        return false;
    };
    let parent = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    ["-wal", "-journal"]
        .iter()
        .any(|suffix| parent.join(format!("{file_name}{suffix}")).exists())
}

fn set_sqlite_journal_mode(
    connection: &rusqlite::Connection,
    schema: &str,
    mode: &str,
) -> Result<(), String> {
    let actual: String = connection
        .query_row(&format!("PRAGMA {schema}.journal_mode={mode}"), [], |row| {
            row.get(0)
        })
        .map_err(|error| error.to_string())?;
    if actual.eq_ignore_ascii_case(mode) {
        Ok(())
    } else {
        Err(format!("journal mode stayed {actual}"))
    }
}

/// Holds the Firefox databases in rollback-journal mode for one transaction
/// and returns them to WAL when dropped. Firefox also selects WAL itself each
/// time it opens them, so a failed return is harmless.
struct FirefoxRollbackJournal<'connection> {
    connection: &'connection rusqlite::Connection,
    restore_wal: Vec<&'static str>,
}

impl Drop for FirefoxRollbackJournal<'_> {
    fn drop(&mut self) {
        for schema in &self.restore_wal {
            let _ = set_sqlite_journal_mode(self.connection, schema, "wal");
        }
    }
}

/// Make one transaction across places.sqlite and favicons.sqlite atomic across
/// a crash. SQLite guarantees that only with rollback journals, through a
/// super-journal; in WAL mode, which Firefox uses, each file commits on its
/// own. So checkpoint both files and switch them to rollback journals first.
fn require_multifile_crash_atomic_journal<'connection>(
    connection: &'connection rusqlite::Connection,
    places_path: &std::path::Path,
    favicons_path: Option<&std::path::Path>,
) -> Result<Option<FirefoxRollbackJournal<'connection>>, String> {
    let Some(favicons_path) = favicons_path else {
        return Ok(None);
    };
    // Take and release the write lock on both files, so that a file in use
    // elsewhere is a refusal before either file changes.
    connection
        .execute_batch("BEGIN IMMEDIATE; ROLLBACK")
        .map_err(|error| {
            format!(
                "Firefox databases are in use; close Firefox and retry; no rows mutated: {error}"
            )
        })?;
    let mut journal = FirefoxRollbackJournal {
        connection,
        restore_wal: Vec::new(),
    };
    for (schema, name) in [("main", "places.sqlite"), ("favicons", "favicons.sqlite")] {
        let mode: String = connection
            .query_row(&format!("PRAGMA {schema}.journal_mode"), [], |row| {
                row.get(0)
            })
            .map_err(|error| {
                format!("{name} journal mode unavailable; no rows mutated: {error}")
            })?;
        if mode.eq_ignore_ascii_case("wal") {
            set_sqlite_journal_mode(connection, schema, "delete").map_err(|error| {
                format!("{name} could not leave WAL mode; close Firefox and retry; no rows mutated: {error}")
            })?;
            journal.restore_wal.push(schema);
        } else if !["delete", "truncate", "persist"]
            .iter()
            .any(|durable| mode.eq_ignore_ascii_case(durable))
        {
            return Err(format!(
                "Firefox multi-file cleanup refused: {name} uses journal mode {mode}, which cannot recover from a crash; no rows mutated"
            ));
        }
    }
    if sqlite_companion_sidecar_exists(places_path)
        || sqlite_companion_sidecar_exists(favicons_path)
    {
        return Err(
            "Firefox multi-file cleanup refused: a SQLite WAL/journal sidecar exists beside places.sqlite or favicons.sqlite; open and close Firefox cleanly before retrying; no rows mutated"
                .into(),
        );
    }
    Ok(Some(journal))
}

fn clean_firefox_places_history_rows(
    database_path: &std::path::Path,
    favicons_database_path: Option<&std::path::Path>,
) -> Result<FirefoxPlacesCleanupOutcome, String> {
    let mut connection = rusqlite::Connection::open(database_path)
        .map_err(|error| format!("places.sqlite open failed; no rows mutated: {error}"))?;
    connection
        .busy_timeout(std::time::Duration::from_secs(3))
        .map_err(|error| format!("places.sqlite busy timeout setup failed: {error}"))?;
    connection.set_transaction_behavior(rusqlite::TransactionBehavior::Immediate);
    if let Some(favicons_path) = favicons_database_path {
        let favicons_path = favicons_path
            .to_str()
            .ok_or_else(|| "favicons.sqlite path is not Unicode; cleanup refused".to_string())?;
        let escaped_path = favicons_path.replace('\'', "''");
        connection
            .execute_batch(&format!("ATTACH DATABASE '{escaped_path}' AS favicons"))
            .map_err(|error| format!("favicons.sqlite attach failed; no rows mutated: {error}"))?;
    }
    let tables = sqlite_table_names(&connection, None)?;
    for required in ["moz_places", "moz_historyvisits", "moz_bookmarks"] {
        if !tables.iter().any(|table| table == required) {
            return Err(format!(
                "places.sqlite schema is unexpected (missing {required}); row-level cleanup refused"
            ));
        }
    }
    let mut columns_by_table = std::collections::BTreeMap::new();
    for table in &tables {
        columns_by_table.insert(
            table.clone(),
            places_table_columns(&connection, None, table)?,
        );
    }
    for (table, required) in [
        ("moz_places", &["id", "url"][..]),
        ("moz_historyvisits", &["id", "place_id"][..]),
        ("moz_bookmarks", &["fk"][..]),
    ] {
        require_places_columns(&columns_by_table, "places.sqlite", table, required)?;
    }
    for (table, required) in [
        ("moz_inputhistory", &["place_id"][..]),
        ("moz_keywords", &["place_id"][..]),
        ("moz_historyvisits_extra", &["visit_id"][..]),
        ("moz_places_metadata", &["place_id"][..]),
        ("moz_places_metadata_search_queries", &["id"][..]),
        ("moz_annos", &["place_id"][..]),
        ("moz_places_extra", &["place_id"][..]),
        ("moz_newtab_shortcuts_interaction", &["place_id"][..]),
        ("moz_origins", &["id", "prefix", "host"][..]),
        ("moz_pages_w_icons", &["id", "page_url"][..]),
        ("moz_icons_to_pages", &["page_id", "icon_id"][..]),
        ("moz_icons", &["id", "root", "icon_url"][..]),
    ] {
        if columns_by_table.contains_key(table) {
            require_places_columns(&columns_by_table, "places.sqlite", table, required)?;
        }
    }
    if columns_by_table.contains_key("moz_origins") {
        require_places_columns(
            &columns_by_table,
            "places.sqlite",
            "moz_places",
            &["origin_id"],
        )?;
    }
    let icon_table_count = ["moz_pages_w_icons", "moz_icons_to_pages", "moz_icons"]
        .iter()
        .filter(|table| columns_by_table.contains_key(**table))
        .count();
    if icon_table_count != 0 && icon_table_count != 3 {
        return Err(
            "places.sqlite schema is unexpected (incomplete icon tables); row-level cleanup refused"
                .into(),
        );
    }
    if icon_table_count == 3 && !columns_by_table.contains_key("moz_origins") {
        return Err(
            "places.sqlite schema is unexpected (icon tables without origins); row-level cleanup refused"
                .into(),
        );
    }
    if columns_by_table.contains_key("moz_places_metadata_search_queries")
        && !columns_by_table.contains_key("moz_places_metadata")
    {
        return Err(
            "places.sqlite schema is unexpected (metadata search queries without metadata); row-level cleanup refused"
                .into(),
        );
    }

    let favicons_columns_by_table = if favicons_database_path.is_some() {
        let favicons_tables = sqlite_table_names(&connection, Some("favicons"))?;
        for required in ["moz_pages_w_icons", "moz_icons_to_pages", "moz_icons"] {
            if !favicons_tables.iter().any(|table| table == required) {
                return Err(format!(
                    "favicons.sqlite schema is unexpected (missing {required}); row-level cleanup refused"
                ));
            }
        }
        let mut favicons_columns_by_table = std::collections::BTreeMap::new();
        for table in &favicons_tables {
            favicons_columns_by_table.insert(
                table.clone(),
                places_table_columns(&connection, Some("favicons"), table)?,
            );
        }
        for (table, required) in [
            ("moz_pages_w_icons", &["id", "page_url"][..]),
            ("moz_icons_to_pages", &["page_id", "icon_id"][..]),
            ("moz_icons", &["id", "root", "icon_url"][..]),
        ] {
            require_places_columns(
                &favicons_columns_by_table,
                "favicons.sqlite",
                table,
                required,
            )?;
        }
        Some(favicons_columns_by_table)
    } else {
        None
    };
    let favicons_enabled = favicons_columns_by_table.is_some();
    // Declared before the transaction, so it is dropped after it ends.
    let _rollback_journal =
        require_multifile_crash_atomic_journal(&connection, database_path, favicons_database_path)?;

    let transaction = connection.unchecked_transaction().map_err(|error| {
        format!("Firefox database transaction failed; no rows mutated: {error}")
    })?;
    let mut dependent_rows_deleted = 0u64;
    let metadata_rows_deleted = if columns_by_table.contains_key("moz_places_metadata") {
        execute_places_count(
            &transaction,
            "DELETE FROM moz_places_metadata",
            "places metadata deletion",
        )?
    } else {
        0
    };
    if columns_by_table.contains_key("moz_places_metadata_search_queries") {
        dependent_rows_deleted += execute_places_count(
            &transaction,
            "DELETE FROM moz_places_metadata_search_queries",
            "metadata search query deletion",
        )?;
    }
    if columns_by_table.contains_key("moz_historyvisits_extra") {
        dependent_rows_deleted += execute_places_count(
            &transaction,
            "DELETE FROM moz_historyvisits_extra",
            "history visit metadata deletion",
        )?;
    }
    let visits_deleted = execute_places_count(
        &transaction,
        "DELETE FROM moz_historyvisits",
        "history visit deletion",
    )?;
    let mut exclusions = vec!["SELECT fk FROM moz_bookmarks WHERE fk IS NOT NULL".to_string()];
    if columns_by_table.contains_key("moz_keywords") {
        exclusions.push("SELECT place_id FROM moz_keywords WHERE place_id IS NOT NULL".to_string());
    }
    let delete_sql = format!(
        "DELETE FROM moz_places WHERE id NOT IN ({})",
        exclusions.join(") AND id NOT IN (")
    );
    let orphan_places_deleted =
        execute_places_count(&transaction, &delete_sql, "orphan place deletion")?;
    let mut surviving_place_updates = Vec::new();
    if columns_by_table["moz_places"].contains("visit_count") {
        surviving_place_updates.push("visit_count = 0");
    }
    if columns_by_table["moz_places"].contains("last_visit_date") {
        surviving_place_updates.push("last_visit_date = NULL");
    }
    if columns_by_table["moz_places"].contains("recalc_frecency") {
        surviving_place_updates.push("recalc_frecency = 1");
    }
    if columns_by_table["moz_places"].contains("recalc_alt_frecency") {
        surviving_place_updates.push("recalc_alt_frecency = 1");
    }
    if !surviving_place_updates.is_empty() {
        execute_places_count(
            &transaction,
            &format!(
                "UPDATE moz_places SET {}",
                surviving_place_updates.join(", ")
            ),
            "surviving place visit-state reset",
        )?;
    }
    let input_history_deleted = if columns_by_table.contains_key("moz_inputhistory") {
        execute_places_count(
            &transaction,
            "DELETE FROM moz_inputhistory WHERE NOT EXISTS (SELECT 1 FROM moz_places WHERE moz_places.id = moz_inputhistory.place_id)",
            "orphan input history deletion",
        )?
    } else {
        0
    };
    if columns_by_table.contains_key("moz_annos") {
        dependent_rows_deleted += execute_places_count(
            &transaction,
            "DELETE FROM moz_annos WHERE NOT EXISTS (SELECT 1 FROM moz_places WHERE moz_places.id = moz_annos.place_id)",
            "orphan place annotation deletion",
        )?;
    }
    if columns_by_table.contains_key("moz_places_extra") {
        dependent_rows_deleted += execute_places_count(
            &transaction,
            "DELETE FROM moz_places_extra WHERE NOT EXISTS (SELECT 1 FROM moz_places WHERE moz_places.id = moz_places_extra.place_id)",
            "orphan place metadata deletion",
        )?;
    }
    if columns_by_table.contains_key("moz_newtab_shortcuts_interaction") {
        dependent_rows_deleted += execute_places_count(
            &transaction,
            "DELETE FROM moz_newtab_shortcuts_interaction WHERE NOT EXISTS (SELECT 1 FROM moz_places WHERE moz_places.id = moz_newtab_shortcuts_interaction.place_id)",
            "orphan newtab interaction deletion",
        )?;
    }
    for table in ["moz_newtab_story_click", "moz_newtab_story_impression"] {
        if columns_by_table.contains_key(table) {
            dependent_rows_deleted += execute_places_count(
                &transaction,
                &format!("DELETE FROM {table}"),
                "newtab story interaction deletion",
            )?;
        }
    }
    if icon_table_count == 3 {
        let use_page_hash = columns_by_table["moz_places"].contains("url_hash")
            && columns_by_table["moz_pages_w_icons"].contains("page_url_hash");
        let orphan_pages_sql = if use_page_hash {
            "DELETE FROM moz_pages_w_icons WHERE page_url_hash NOT IN (SELECT url_hash FROM moz_places)"
        } else {
            "DELETE FROM moz_pages_w_icons WHERE NOT EXISTS (SELECT 1 FROM moz_places WHERE moz_places.url = moz_pages_w_icons.page_url)"
        };
        dependent_rows_deleted +=
            execute_places_count(&transaction, orphan_pages_sql, "orphan icon page deletion")?;
        dependent_rows_deleted += execute_places_count(
            &transaction,
            "DELETE FROM moz_icons_to_pages WHERE NOT EXISTS (SELECT 1 FROM moz_pages_w_icons WHERE moz_pages_w_icons.id = moz_icons_to_pages.page_id)",
            "orphan icon mapping deletion",
        )?;
        dependent_rows_deleted += execute_places_count(
            &transaction,
            "DELETE FROM moz_icons WHERE root = 0 AND NOT EXISTS (SELECT 1 FROM moz_icons_to_pages WHERE moz_icons_to_pages.icon_id = moz_icons.id)",
            "orphan icon deletion",
        )?;
    }
    let mut favicon_rows_deleted = 0u64;
    if favicons_enabled {
        let favicons_columns = favicons_columns_by_table
            .as_ref()
            .expect("favicons schema is present when favicon cleanup is enabled");
        let use_page_hash = columns_by_table["moz_places"].contains("url_hash")
            && favicons_columns["moz_pages_w_icons"].contains("page_url_hash");
        let orphan_pages_sql = if use_page_hash {
            "DELETE FROM favicons.moz_pages_w_icons WHERE page_url_hash NOT IN (SELECT url_hash FROM main.moz_places)"
        } else {
            "DELETE FROM favicons.moz_pages_w_icons WHERE NOT EXISTS (SELECT 1 FROM main.moz_places WHERE main.moz_places.url = favicons.moz_pages_w_icons.page_url)"
        };
        favicon_rows_deleted += execute_places_count(
            &transaction,
            orphan_pages_sql,
            "orphan favicon page deletion",
        )?;
        favicon_rows_deleted += execute_places_count(
            &transaction,
            "DELETE FROM favicons.moz_icons_to_pages WHERE NOT EXISTS (SELECT 1 FROM favicons.moz_pages_w_icons WHERE favicons.moz_pages_w_icons.id = favicons.moz_icons_to_pages.page_id)",
            "orphan favicon mapping deletion",
        )?;
        favicon_rows_deleted += execute_places_count(
            &transaction,
            "DELETE FROM favicons.moz_icons WHERE root = 0 AND NOT EXISTS (SELECT 1 FROM favicons.moz_icons_to_pages WHERE favicons.moz_icons_to_pages.icon_id = favicons.moz_icons.id)",
            "orphan favicon deletion",
        )?;
    }
    let orphan_origins_deleted = if columns_by_table.contains_key("moz_origins") {
        let deleted = execute_places_count(
            &transaction,
            "DELETE FROM moz_origins WHERE NOT EXISTS (SELECT 1 FROM moz_places WHERE moz_places.origin_id = moz_origins.id)",
            "orphan origin deletion",
        )?;
        let mut surviving_origin_updates = Vec::new();
        if columns_by_table["moz_origins"].contains("recalc_frecency") {
            surviving_origin_updates.push("recalc_frecency = 1");
        }
        if columns_by_table["moz_origins"].contains("recalc_alt_frecency") {
            surviving_origin_updates.push("recalc_alt_frecency = 1");
        }
        if !surviving_origin_updates.is_empty() {
            execute_places_count(
                &transaction,
                &format!(
                    "UPDATE moz_origins SET {}",
                    surviving_origin_updates.join(", ")
                ),
                "surviving origin frecency invalidation",
            )?;
        }
        deleted
    } else {
        0
    };
    let surviving_origin_hosts = if columns_by_table.contains_key("moz_origins") {
        let mut statement = transaction
            .prepare("SELECT host FROM moz_origins")
            .map_err(|error| format!("surviving origin query failed: {error}"))?;
        statement
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|error| format!("surviving origin query failed: {error}"))?
            .collect::<Result<std::collections::BTreeSet<_>, rusqlite::Error>>()
            .map_err(|error| format!("surviving origin query failed: {error}"))?
    } else {
        std::collections::BTreeSet::new()
    };
    if icon_table_count == 3 {
        dependent_rows_deleted += delete_unreferenced_root_icons(
            &transaction,
            "main",
            &surviving_origin_hosts,
            "orphan root icon deletion",
        )?;
    }
    if favicons_enabled {
        favicon_rows_deleted += delete_unreferenced_root_icons(
            &transaction,
            "favicons",
            &surviving_origin_hosts,
            "orphan root favicon deletion",
        )?;
    }
    transaction
        .commit()
        .map_err(|error| format!("places.sqlite commit failed: {error}"))?;
    Ok(FirefoxPlacesCleanupOutcome {
        visits_deleted,
        orphan_places_deleted,
        input_history_deleted,
        metadata_rows_deleted,
        dependent_rows_deleted,
        orphan_origins_deleted,
        favicon_rows_deleted,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canonical_test_path(path: &std::path::Path) -> std::path::PathBuf {
        let canonical = std::fs::canonicalize(path).unwrap();
        let text = canonical.display().to_string();
        std::path::PathBuf::from(text.strip_prefix(r"\\?\").unwrap_or(&text))
    }

    fn valid_spec(
        program: &std::path::Path,
        artifact_root: &std::path::Path,
    ) -> wcleaner_core::MonitoredInstallerCaptureSpec {
        let program = canonical_test_path(program);
        let artifact_root = canonical_test_path(artifact_root);
        wcleaner_core::MonitoredInstallerCaptureSpec {
            program: program.display().to_string(),
            program_sha256: wcleaner_core::sha256_file_hex(&program).unwrap(),
            arguments: vec!["/c".into()],
            artifact_root: artifact_root.display().to_string(),
            session_name: "wcleaner-worker-test".into(),
            broad_capture: true,
            scope_root: None,
            registry_scope: None,
            exclude_file_root: vec![],
            exclude_registry_root: vec![],
            exclude_process_name: vec![],
            exclude_process_path: vec![],
            include_process_path: vec![],
            scope_process_pid: None,
            scope_to_installer: true,
            include_descendants: true,
            post_install_capture_seconds: 0,
        }
    }

    #[test]
    fn secret_file_accepts_only_a_secret_and_never_touches_anything_else() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("session.secret");
        let secret = "a".repeat(64);

        for other in [
            "short",
            "[settings]\nimportant = true, and long enough to pass\n",
        ] {
            std::fs::write(&path, other).unwrap();
            assert!(SecretFile::open(&path).is_err());
            assert_eq!(std::fs::read_to_string(&path).unwrap(), other);
        }
        std::fs::write(&path, format!("{secret}\n")).unwrap();
        let second = temp.path().join("second name");
        std::fs::hard_link(&path, &second).unwrap();
        assert!(SecretFile::open(&path).is_err());
        std::fs::remove_file(&second).unwrap();

        let mut file = SecretFile::open(&path).unwrap();
        file.publish_port(4321).unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            format!("{secret}\n4321\n")
        );
        drop(file);
        assert!(!path.exists());
    }

    #[test]
    fn monitored_capture_rejects_installer_bytes_changed_after_approval() {
        let unique = format!(
            "wc-worker-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let root = std::env::temp_dir().join(unique);
        let artifact_root = root.join("artifacts");
        std::fs::create_dir_all(&artifact_root).unwrap();
        let program = root.join("fixture-installer.exe");
        std::fs::write(&program, b"approved bytes").unwrap();
        let spec = valid_spec(&program, &artifact_root);
        std::fs::write(&program, b"tampered bytes").unwrap();

        let error = run_monitored_installer_capture(&spec).unwrap_err();
        assert!(
            error.contains("changed after approval"),
            "unexpected error: {error}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn firefox_payload_backup_targets_do_not_share_backup_identity() {
        let temp = tempfile::tempdir().unwrap();
        let extensions = temp.path().join("extensions");
        std::fs::create_dir_all(&extensions).unwrap();
        let packed = extensions.join("remove@example.com.xpi");
        std::fs::write(&packed, b"packed").unwrap();
        let unpacked = extensions.join("remove@example.com");
        std::fs::create_dir_all(&unpacked).unwrap();

        let packed_target = firefox_payload_backup_target(&packed);
        let unpacked_target = firefox_payload_backup_target(&unpacked);
        assert_ne!(
            wcleaner_storage::operation_item_key(&packed_target).unwrap(),
            wcleaner_storage::operation_item_key(&unpacked_target).unwrap()
        );
        std::fs::remove_dir_all(&unpacked).unwrap();
        assert_eq!(
            wcleaner_storage::operation_item_key(&unpacked_target).unwrap(),
            wcleaner_storage::operation_item_key(&firefox_payload_backup_target(&unpacked))
                .unwrap()
        );
    }

    #[test]
    fn normalized_path_comparison_accepts_canonical_verbatim_identity() {
        assert_eq!(
            normalized_path_text(std::path::Path::new(r"\\?\C:\Foo\Bar\")),
            normalized_path_text(std::path::Path::new(r"C:\foo\bar"))
        );
    }

    fn powershell_invocation(script: &str) -> wcleaner_windows::VendorUninstallInvocation {
        let root = std::env::var_os("SystemRoot")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"));
        let program = root
            .join("System32")
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe")
            .display()
            .to_string();
        let executable = wcleaner_windows::bind_vendor_executable(&program)
            .expect("test fixture powershell should satisfy vendor trust policy");
        wcleaner_windows::VendorUninstallInvocation {
            stable_id: "fixture-vendor".into(),
            display_name: "Fixture Vendor".into(),
            program,
            arguments: vec![
                "-NoProfile".into(),
                "-NonInteractive".into(),
                "-Command".into(),
                script.into(),
            ],
            windows_installer: false,
            msi_product_code: None,
            quiet_command: false,
            executable,
            approved_unsigned_sha256: None,
        }
    }

    #[test]
    fn vendor_invocation_waits_for_detached_process_tree() {
        let invocation = powershell_invocation(
            "Start-Process -FilePath 'powershell.exe' -ArgumentList '-NoProfile','-Command','Start-Sleep -Seconds 3' -WindowStyle Hidden; exit 0",
        );
        let started = std::time::Instant::now();
        let result = run_vendor_invocation(&invocation).unwrap();
        let elapsed = started.elapsed();
        assert_eq!(
            result.get("outcome").and_then(serde_json::Value::as_str),
            Some("completed")
        );
        assert_eq!(
            result
                .get("process_tree_observation")
                .and_then(serde_json::Value::as_str),
            Some("job-object")
        );
        assert_eq!(
            result
                .get("process_tree_complete")
                .and_then(serde_json::Value::as_bool),
            Some(true)
        );
        assert_eq!(
            result
                .get("active_processes_remaining")
                .and_then(serde_json::Value::as_u64),
            Some(0)
        );
        assert!(
            elapsed >= std::time::Duration::from_millis(2400),
            "detached process tree was not awaited: elapsed {elapsed:?}"
        );
    }

    #[test]
    fn vendor_invocation_without_observation_reports_unknown_not_success() {
        let policy = VendorObservationPolicy {
            observe_process_tree: false,
            timeout: std::time::Duration::from_secs(10),
            poll_interval: std::time::Duration::from_millis(50),
        };
        let result =
            run_vendor_invocation_with_policy(&powershell_invocation("exit 0"), policy).unwrap();
        assert_eq!(
            result.get("outcome").and_then(serde_json::Value::as_str),
            Some("unknown")
        );
        assert_eq!(
            result.get("success").and_then(serde_json::Value::as_bool),
            None,
            "unavailable observation must not claim success: {result}"
        );
        assert_eq!(
            result
                .get("process_tree_complete")
                .and_then(serde_json::Value::as_bool),
            Some(false)
        );
        assert_eq!(
            result
                .get("process_tree_observation")
                .and_then(serde_json::Value::as_str),
            Some("unavailable")
        );

        let mut reboot = powershell_invocation("exit 3010");
        reboot.windows_installer = true;
        let reboot_result = run_vendor_invocation_with_policy(&reboot, policy).unwrap();
        assert_eq!(
            reboot_result
                .get("outcome")
                .and_then(serde_json::Value::as_str),
            Some("unknown")
        );
        assert_eq!(
            reboot_result
                .get("success")
                .and_then(serde_json::Value::as_bool),
            None
        );
    }

    #[test]
    fn vendor_invocation_timeout_reports_unknown_and_terminates_tree() {
        let policy = VendorObservationPolicy {
            observe_process_tree: true,
            timeout: std::time::Duration::from_millis(500),
            poll_interval: std::time::Duration::from_millis(50),
        };
        let invocation = powershell_invocation("Start-Sleep -Seconds 30; exit 0");
        let started = std::time::Instant::now();
        let error = run_vendor_invocation_with_policy(&invocation, policy).unwrap_err();
        assert!(error.contains("timed out"), "unexpected error: {error}");
        assert!(
            error.contains("completion is unknown"),
            "unexpected error: {error}"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "timeout did not bound the wait: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn reviewed_leftover_ownership_requires_complete_discovery() {
        let sid = "S-1-5-21-review-fixture";
        let install_root = r"C:\Program Files\FixtureApp";
        let entry = wcleaner_core::InstallEntry {
            stable_id: "fixture-owner".into(),
            display_name: "Fixture App".into(),
            version: Some("1.0".into()),
            publisher: Some("Fixture Corp".into()),
            install_location: Some(install_root.into()),
            uninstall_command: None,
            quiet_uninstall_command: None,
            registry_key: None,
            product_id: None,
            owner_sid: None,
            registry_view: None,
            account_scope: wcleaner_core::AccountScope::Machine,
            kind: wcleaner_core::InstallKind::Exe,
            size_bytes: None,
            system_component: false,
            hidden: false,
        };
        let target = CleanupTarget::ReviewedLeftover {
            owner_sha256: wcleaner_core::install_entry_identity_hash(&entry),
            source: wcleaner_core::ReviewedSource::File {
                path: format!(r"{install_root}\leftover.dat"),
                file_id: "fixture-file-id".into(),
                sha256: "0".repeat(64),
            },
            uninstalled_root: None,
        };
        let plan = wcleaner_core::OperationPlan {
            id: "fixture-operation".into(),
            module: wcleaner_core::Module::DesktopUninstall,
            account_scope: wcleaner_core::AccountScope::Machine,
            scan_intensity: None,
            targets: vec![target.clone()],
            requested_by_sid: sid.into(),
            created_epoch_seconds: 1,
        };
        let complete = wcleaner_windows::DesktopInstallDiscovery {
            entries: vec![entry.clone()],
            issues: Vec::new(),
            other_accounts_unread: false,
        };
        assert!(reviewed_leftover_owner_is_current(
            &plan, &target, &complete
        ));

        let incomplete = wcleaner_windows::DesktopInstallDiscovery {
            entries: vec![entry.clone()],
            issues: vec!["uninstall registry view unavailable".into()],
            other_accounts_unread: false,
        };
        assert!(
            !reviewed_leftover_owner_is_current(&plan, &target, &incomplete),
            "incomplete discovery must not prove exclusive ownership"
        );

        let competing = wcleaner_windows::DesktopInstallDiscovery {
            entries: vec![entry.clone(), entry],
            issues: Vec::new(),
            other_accounts_unread: false,
        };
        assert!(
            !reviewed_leftover_owner_is_current(&plan, &target, &competing),
            "multiple matching owners must fail closed"
        );
    }

    fn ipc_test_server(secret: &str) -> (TcpStream, std::thread::JoinHandle<anyhow::Result<()>>) {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let expected_secret = secret.to_string();
        let handle = std::thread::spawn(move || {
            let (stream, _) = listener.accept()?;
            handle_ipc_connection(stream, &expected_secret)
        });
        let stream = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        (stream, handle)
    }

    fn ipc_test_hello(secret: &str) -> wcleaner_core::PrivilegedSessionHello {
        wcleaner_core::PrivilegedSessionHello {
            protocol_version: PRIVILEGED_IPC_PROTOCOL_VERSION,
            operation_id: "ipc-fixture-operation".into(),
            plan_fingerprint: "a".repeat(64),
            requesting_user_sid: wcleaner_windows::current_user_sid().unwrap(),
            session_secret: secret.into(),
        }
    }

    #[test]
    fn oversized_ipc_response_keeps_the_finished_outcome() {
        let small = serde_json::json!({"status": "completed", "result": {"items": [1, 2]}});
        assert_eq!(
            bounded_ipc_response(&small, 4096).unwrap(),
            small.to_string()
        );

        let entries = (0..5000)
            .map(|index| serde_json::json!({"path": format!("C:/fixture/{index}")}))
            .collect::<Vec<_>>();
        let large = serde_json::json!({
            "status": "completed",
            "result": {"file_backup": {"backup_id": "backup-1", "entries": entries}},
        });
        let line = bounded_ipc_response(&large, 4096).unwrap();
        assert!(line.len() <= 4096);
        let value: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value["status"], "completed");
        assert_eq!(value["response_shortened"], true);
        assert_eq!(value["result"]["file_backup"]["backup_id"], "backup-1");

        let wide = (0..500)
            .map(|index| (format!("key-{index}"), serde_json::json!("x".repeat(50))))
            .collect::<serde_json::Map<_, _>>();
        let failed = serde_json::json!({
            "status": "failed", "result": {"cancelled": true, "wide": wide},
        });
        let line = bounded_ipc_response(&failed, 1024).unwrap();
        assert!(line.len() <= 1024);
        let value: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value["status"], "failed");
        assert_eq!(value["cancelled"], true);
    }

    #[test]
    fn ipc_server_rejects_bad_secret_and_malformed_requests() {
        use std::io::{BufReader, Write as _};

        let secret = "f".repeat(64);
        let (mut stream, handle) = ipc_test_server(&secret);
        let wrong_hello = ipc_test_hello(&"0".repeat(64));
        wcleaner_windows::write_bounded_ipc_line(
            &mut stream,
            &serde_json::to_string(&wrong_hello).unwrap(),
            wcleaner_windows::IPC_MAX_FRAME_BYTES,
            std::time::Instant::now() + std::time::Duration::from_secs(5),
        )
        .unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let rejection = wcleaner_windows::read_bounded_ipc_line(
            &mut reader,
            wcleaner_windows::IPC_MAX_FRAME_BYTES,
            std::time::Instant::now() + std::time::Duration::from_secs(5),
        )
        .unwrap()
        .unwrap();
        let rejection: serde_json::Value = serde_json::from_str(&rejection).unwrap();
        assert_eq!(rejection["status"], "rejected");
        let error = handle.join().unwrap().unwrap_err().to_string();
        assert!(error.contains("authentication failed"), "{error}");

        let (mut stream, handle) = ipc_test_server(&secret);
        let hello = ipc_test_hello(&secret);
        wcleaner_windows::write_bounded_ipc_line(
            &mut stream,
            &serde_json::to_string(&hello).unwrap(),
            wcleaner_windows::IPC_MAX_FRAME_BYTES,
            std::time::Instant::now() + std::time::Duration::from_secs(5),
        )
        .unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let ready = wcleaner_windows::read_bounded_ipc_line(
            &mut reader,
            wcleaner_windows::IPC_MAX_FRAME_BYTES,
            std::time::Instant::now() + std::time::Duration::from_secs(5),
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&ready).unwrap()["status"],
            "ready"
        );
        stream.write_all(b"not-json\n").unwrap();
        stream.flush().unwrap();
        let response = wcleaner_windows::read_bounded_ipc_line(
            &mut reader,
            wcleaner_windows::IPC_MAX_FRAME_BYTES,
            std::time::Instant::now() + std::time::Duration::from_secs(5),
        )
        .unwrap()
        .unwrap();
        let response: serde_json::Value = serde_json::from_str(&response).unwrap();
        assert_eq!(response["status"], "rejected");
        stream.write_all(br#"{"plan":"#).unwrap();
        stream.flush().unwrap();
        let _ = stream.shutdown(std::net::Shutdown::Both);
        let error = handle.join().unwrap().unwrap_err().to_string();
        assert!(error.contains("truncated"), "{error}");
    }

    #[test]
    fn windows_installer_exit_codes_carry_recovery_meaning() {
        for (exit_code, outcome, success, installer_error, recovery_evidence) in [
            (
                1618,
                "failed",
                false,
                "another windows installer operation is busy",
                "wait for the active installer",
            ),
            (
                1602,
                "cancelled",
                false,
                "windows installer operation cancelled by the user",
                "no removal success is implied",
            ),
            (
                1603,
                "failed",
                false,
                "windows installer fatal error during maintenance",
                "vendor/MSI log",
            ),
            (
                3010,
                "reboot_required",
                true,
                "windows installer requires a restart",
                "restart before continuing cleanup",
            ),
            (
                1605,
                "failed",
                false,
                "windows installer product is not currently installed in the resolved context",
                "hiding the listing is not removal",
            ),
        ] {
            let mut invocation = powershell_invocation(&format!("exit {exit_code}"));
            invocation.windows_installer = true;
            let started = std::time::Instant::now();
            let result = run_vendor_invocation(&invocation).unwrap();
            assert_eq!(
                result.get("outcome").and_then(serde_json::Value::as_str),
                Some(outcome),
                "unexpected outcome for exit {exit_code}: {result}"
            );
            assert_eq!(
                result.get("success").and_then(serde_json::Value::as_bool),
                Some(success),
                "unexpected success evidence for exit {exit_code}: {result}"
            );
            assert_eq!(
                result
                    .get("windows_installer_error")
                    .and_then(serde_json::Value::as_str),
                Some(installer_error),
                "unexpected installer error evidence for exit {exit_code}: {result}"
            );
            assert!(
                result
                    .get("windows_installer_recovery")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|hint| hint.contains(recovery_evidence)),
                "missing installer recovery evidence for exit {exit_code}: {result}"
            );
            assert!(
                started.elapsed() < std::time::Duration::from_secs(10),
                "exited installer fixture took too long for exit {exit_code}: {:?}",
                started.elapsed()
            );
        }
    }

    fn firefox_pair_fixture(
        directory: &std::path::Path,
        mode: &str,
    ) -> (rusqlite::Connection, std::path::PathBuf, std::path::PathBuf) {
        let places = directory.join("places.sqlite");
        let favicons = directory.join("favicons.sqlite");
        for path in [&places, &favicons] {
            let connection = rusqlite::Connection::open(path).unwrap();
            set_sqlite_journal_mode(&connection, "main", mode).unwrap();
            connection
                .execute_batch("CREATE TABLE fixture(id INTEGER); INSERT INTO fixture VALUES (1);")
                .unwrap();
        }
        let connection = rusqlite::Connection::open(&places).unwrap();
        connection
            .execute(
                "ATTACH DATABASE ?1 AS favicons",
                [favicons.to_str().unwrap()],
            )
            .unwrap();
        (connection, places, favicons)
    }

    fn firefox_journal_modes(connection: &rusqlite::Connection) -> [String; 2] {
        ["main", "favicons"].map(|schema| {
            connection
                .query_row(&format!("PRAGMA {schema}.journal_mode"), [], |row| {
                    row.get(0)
                })
                .unwrap()
        })
    }

    #[test]
    fn firefox_multifile_wal_uses_a_rollback_journal_then_returns_to_wal() {
        let temp = tempfile::tempdir().unwrap();
        let (connection, places, favicons) = firefox_pair_fixture(temp.path(), "wal");
        assert_eq!(firefox_journal_modes(&connection), ["wal", "wal"]);
        let journal =
            require_multifile_crash_atomic_journal(&connection, &places, Some(&favicons)).unwrap();
        assert_eq!(firefox_journal_modes(&connection), ["delete", "delete"]);
        connection
            .execute_batch("BEGIN; DELETE FROM main.fixture; DELETE FROM favicons.fixture; COMMIT;")
            .unwrap();
        drop(journal);
        assert_eq!(firefox_journal_modes(&connection), ["wal", "wal"]);
    }

    #[test]
    fn firefox_multifile_rollback_journal_is_kept() {
        let temp = tempfile::tempdir().unwrap();
        let (connection, places, favicons) = firefox_pair_fixture(temp.path(), "delete");
        drop(
            require_multifile_crash_atomic_journal(&connection, &places, Some(&favicons)).unwrap(),
        );
        assert_eq!(firefox_journal_modes(&connection), ["delete", "delete"]);
    }

    #[test]
    fn firefox_multifile_database_in_use_is_refused_unchanged() {
        let temp = tempfile::tempdir().unwrap();
        let (connection, places, favicons) = firefox_pair_fixture(temp.path(), "wal");
        connection
            .busy_timeout(std::time::Duration::from_millis(10))
            .unwrap();
        // An open reader blocks leaving WAL mode; a writer blocks earlier.
        for hold in ["BEGIN; SELECT * FROM fixture;", "BEGIN IMMEDIATE;"] {
            let other = rusqlite::Connection::open(&favicons).unwrap();
            other.execute_batch(hold).unwrap();
            let error =
                require_multifile_crash_atomic_journal(&connection, &places, Some(&favicons))
                    .err()
                    .expect("a database in use must be refused");
            assert!(error.contains("no rows mutated"), "{error}");
            assert_eq!(firefox_journal_modes(&connection), ["wal", "wal"]);
        }
    }

    #[test]
    fn vendor_invocation_maps_reboot_and_cancellation_exit_codes() {
        let reboot = run_vendor_invocation(&powershell_invocation("exit 3010")).unwrap();
        assert_eq!(
            reboot.get("outcome").and_then(serde_json::Value::as_str),
            Some("reboot_required")
        );
        assert_eq!(
            reboot.get("success").and_then(serde_json::Value::as_bool),
            Some(true)
        );
        let cancelled = run_vendor_invocation(&powershell_invocation("exit 1602")).unwrap();
        assert_eq!(
            cancelled.get("outcome").and_then(serde_json::Value::as_str),
            Some("cancelled")
        );
        assert_eq!(
            cancelled
                .get("success")
                .and_then(serde_json::Value::as_bool),
            Some(false)
        );
    }

    fn fixture_install_entry(stable_id: &str) -> wcleaner_core::InstallEntry {
        wcleaner_core::InstallEntry {
            stable_id: stable_id.into(),
            display_name: "Fixture Program".into(),
            version: None,
            publisher: None,
            install_location: None,
            uninstall_command: None,
            quiet_uninstall_command: None,
            registry_key: None,
            product_id: None,
            owner_sid: None,
            registry_view: None,
            account_scope: wcleaner_core::AccountScope::CurrentUser,
            kind: wcleaner_core::InstallKind::Unknown,
            size_bytes: None,
            system_component: false,
            hidden: false,
        }
    }

    #[test]
    fn successful_exit_is_not_removal_when_the_program_stays_registered() {
        let mut cancelled_wizard = serde_json::json!({
            "success": true,
            "outcome": "completed",
            "exit_code": 0
        });
        apply_vendor_removal_verification(
            &mut cancelled_wizard,
            "target-app",
            Ok(vec![fixture_install_entry("target-app")]),
        );
        assert_eq!(
            cancelled_wizard
                .get("success")
                .and_then(serde_json::Value::as_bool),
            Some(false)
        );
        assert_eq!(
            cancelled_wizard
                .get("outcome")
                .and_then(serde_json::Value::as_str),
            Some("failed")
        );
        assert_eq!(
            cancelled_wizard
                .get("removal_verified")
                .and_then(serde_json::Value::as_bool),
            Some(false)
        );
        assert!(
            cancelled_wizard
                .get("detail")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|detail| detail.contains("still registered"))
        );

        let mut removed = serde_json::json!({
            "success": true,
            "outcome": "completed",
            "exit_code": 0
        });
        apply_vendor_removal_verification(
            &mut removed,
            "target-app",
            Ok(vec![fixture_install_entry("other-app")]),
        );
        assert_eq!(
            removed.get("success").and_then(serde_json::Value::as_bool),
            Some(true)
        );
        assert_eq!(
            removed
                .get("removal_verified")
                .and_then(serde_json::Value::as_bool),
            Some(true)
        );

        let mut cancelled = serde_json::json!({
            "success": false,
            "outcome": "cancelled",
            "exit_code": 1602
        });
        apply_vendor_removal_verification(
            &mut cancelled,
            "target-app",
            Ok(vec![fixture_install_entry("target-app")]),
        );
        assert_eq!(
            cancelled.get("outcome").and_then(serde_json::Value::as_str),
            Some("cancelled")
        );

        let mut unverifiable = serde_json::json!({
            "success": true,
            "outcome": "completed",
            "exit_code": 0
        });
        apply_vendor_removal_verification(
            &mut unverifiable,
            "target-app",
            Err("registry discovery failed".into()),
        );
        assert_eq!(
            unverifiable
                .get("outcome")
                .and_then(serde_json::Value::as_str),
            Some("failed")
        );
        assert!(
            unverifiable
                .get("detail")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|detail| detail.contains("could not be verified"))
        );
    }
}
