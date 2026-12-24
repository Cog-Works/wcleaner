//! What the setup window needs from Windows. The window itself never has
//! admin rights: it starts one installer, which Windows asks about.
use super::{ElevatedLaunchError, registry_wide, wide_string};
use std::path::{Path, PathBuf};
use windows_registry::LOCAL_MACHINE;
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_CANCELLED, GetLastError, HANDLE, WAIT_OBJECT_0},
    Globalization::GetUserDefaultUILanguage,
    System::{
        Com::CoTaskMemFree,
        LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories},
        Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject},
    },
    UI::Shell::{
        FOLDERID_ProgramFiles, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
        SHGetKnownFolderPath, ShellExecuteExW,
    },
};

/// The record that Inno Setup keeps, for the `AppId` in `installer/setup.iss`.
const INNO_RECORD: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{F4E915AD-BAAB-451A-8D23-2FAC6484DB01}_is1";

/// Setup runs from wherever it was downloaded to. Libraries that are loaded
/// later must come from Windows and not from beside it.
pub fn load_libraries_from_windows_only() -> bool {
    // SAFETY: takes flags only, and affects only this process.
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) != 0 }
}

/// Whether Windows itself is shown in German.
pub fn windows_speaks_german() -> bool {
    const LANG_GERMAN: u16 = 0x07;
    // SAFETY: takes and changes nothing. The low ten bits are the language.
    unsafe { GetUserDefaultUILanguage() & 0x3ff == LANG_GERMAN }
}

/// Where setup installs WCleaner for everyone on this PC.
pub fn installation_folder() -> Option<PathBuf> {
    let mut path = std::ptr::null_mut();
    // SAFETY: the folder id is a constant and `path` is a live output pointer.
    // No token means the current user. The result is null-terminated.
    let status =
        unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, std::ptr::null_mut(), &mut path) };
    let folder = (status >= 0 && !path.is_null()).then(|| {
        // SAFETY: `path` is a null-terminated string until it is freed below;
        // the scan stops at its terminator.
        let units = (0..)
            .map(|at| unsafe { *path.add(at) })
            .take_while(|unit| *unit != 0)
            .collect::<Vec<_>>();
        wide_string(&units)
    });
    // SAFETY: SHGetKnownFolderPath asks for this even when it failed, and
    // CoTaskMemFree accepts null.
    unsafe { CoTaskMemFree(path.cast()) };
    Some(PathBuf::from(folder??).join("WCleaner"))
}

/// The version that a setup like this one installed before.
pub fn installed_setup_version() -> Option<String> {
    let version = LOCAL_MACHINE
        .open(INNO_RECORD)
        .ok()?
        .get_string("DisplayVersion")
        .ok()?;
    (!version.is_empty()).then_some(version)
}

/// Whether the older Windows Installer edition is there. Setup never removes it.
pub fn msi_edition_installed() -> bool {
    LOCAL_MACHINE
        .open(r"Software\WCleaner")
        .is_ok_and(|key| key.get_type("installed").is_ok())
}

/// A started installer.
#[derive(Debug)]
pub struct InstallerProcess(HANDLE);

// SAFETY: a process handle isn't tied to a thread, and this is its only owner.
unsafe impl Send for InstallerProcess {}

impl InstallerProcess {
    /// Waits until it ends and returns its exit code. Blocks: never call this
    /// on the UI thread.
    pub fn wait(self) -> Option<u32> {
        let mut code = 0;
        // SAFETY: the handle is owned by `self`, which outlives both calls, and
        // `code` is a live output pointer.
        unsafe {
            (WaitForSingleObject(self.0, INFINITE) == WAIT_OBJECT_0
                && GetExitCodeProcess(self.0, &mut code) != 0)
                .then_some(code)
        }
    }
}

impl Drop for InstallerProcess {
    fn drop(&mut self) {
        // SAFETY: returned by ShellExecuteExW and closed exactly once here.
        unsafe { CloseHandle(self.0) };
    }
}

/// Starts exactly this installer with admin rights. Windows shows its prompt
/// first. The caller keeps the file from being changed in the meantime.
pub fn launch_installer(
    installer: &Path,
    parameters: &str,
) -> Result<InstallerProcess, ElevatedLaunchError> {
    let verb = registry_wide("runas");
    let file = registry_wide(&installer.to_string_lossy());
    let parameters = registry_wide(parameters);
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: verb.as_ptr(),
        lpFile: file.as_ptr(),
        lpParameters: parameters.as_ptr(),
        nShow: 1,
        ..Default::default()
    };
    // SAFETY: `info` is correctly sized, and its null-terminated strings
    // outlive the call. The returned process handle is owned by the result.
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        // SAFETY: read directly after the failure, before another call.
        let error = unsafe { GetLastError() };
        return Err(if error == ERROR_CANCELLED {
            ElevatedLaunchError::Cancelled
        } else {
            ElevatedLaunchError::Failed(std::io::Error::from_raw_os_error(error as i32).to_string())
        });
    }
    if info.hProcess.is_null() {
        return Err(ElevatedLaunchError::Failed(
            "Windows started the installer without a way to follow it".into(),
        ));
    }
    Ok(InstallerProcess(info.hProcess))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_installs_into_program_files_and_reads_the_record_of_its_own_installer() {
        let folder = installation_folder().unwrap();
        assert!(folder.is_absolute());
        assert_eq!(folder.file_name().unwrap(), "WCleaner");
        let script = include_str!("../../../installer/setup.iss");
        let id = INNO_RECORD.rsplit('\\').next().unwrap();
        let line = format!("AppId={{{}", id.trim_end_matches("_is1"));
        // By line: a checkout on Windows ends them differently.
        assert!(script.lines().any(|found| found == line));
    }
}
