//! Fixed internal PowerShell adapters only. Interactive Tools, vendor
//! uninstallers and the worker's UAC prompt use their own launch paths.
use std::ffi::OsString;
use std::io;
use std::os::windows::{ffi::OsStringExt, process::CommandExt};
use std::path::PathBuf;
use std::process::{Command, Output};
use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

pub(super) fn output(script: &str, environment: &[(&str, &str)]) -> io::Result<Output> {
    // Don't search PATH or the working directory for a script interpreter.
    let mut directory = [0u16; 260];
    // SAFETY: the API receives a writable, correctly sized slice and doesn't
    // retain the buffer. Success returns the length without the terminator.
    let length = unsafe { GetSystemDirectoryW(Some(&mut directory)) } as usize;
    if length == 0 {
        return Err(io::Error::last_os_error());
    }
    if length >= directory.len() {
        return Err(io::Error::other(
            "Windows system directory exceeds MAX_PATH",
        ));
    }
    let system = PathBuf::from(OsString::from_wide(&directory[..length]));
    // Redirecting pipes and -NonInteractive alone still allocate a console
    // when the GUI parent doesn't have one. Keep stdout, stderr and exit code.
    Command::new(system.join(r"WindowsPowerShell\v1.0\powershell.exe"))
        .creation_flags(CREATE_NO_WINDOW)
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        // A PowerShell 7 parent exports its own module path, which stops Windows
        // PowerShell from loading built-in modules. Unset, it uses its default.
        .env_remove("PSModulePath")
        .envs(environment.iter().copied())
        .output()
}

#[test]
fn inventory_child_has_no_visible_console_and_still_returns_json() {
    // Exercise the same path as live service/task discovery, not a fixture
    // that skips querying PowerShell. No actual machine data is collected.
    let value = super::run_readonly_powershell_json(
        r#"$ErrorActionPreference = 'Stop'
        Add-Type -Name Probe -Namespace WCleaner -MemberDefinition '[DllImport("kernel32.dll")] public static extern IntPtr GetConsoleWindow();
        [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hwnd);'
        @{ visible = [WCleaner.Probe]::IsWindowVisible([WCleaner.Probe]::GetConsoleWindow()) } | ConvertTo-Json -Compress"#,
        "console regression probe",
    )
    .expect("inventory adapter should return the probe's JSON");
    assert_eq!(value["visible"], false);
}

#[test]
fn background_failures_keep_diagnostics_and_exit_code() {
    let result = output(
        "[Console]::Error.WriteLine($env:WCLEANER_PROBE); exit 7",
        &[("WCLEANER_PROBE", "synthetic failure")],
    )
    .expect("launch synthetic adapter");
    assert_eq!(result.status.code(), Some(7));
    assert_eq!(
        String::from_utf8_lossy(&result.stderr).trim(),
        "synthetic failure"
    );
}
