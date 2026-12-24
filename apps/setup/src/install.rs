//! Finds out what is on this PC, and runs the installer that is embedded in
//! this program. Files, registry record, uninstaller and every check before
//! them are the installer's (`installer/setup.iss`); nothing is done twice.
use std::{
    io::{Read, Write},
    os::windows::fs::OpenOptionsExt,
    path::PathBuf,
};
use wcleaner_windows::ElevatedLaunchError;

static INSTALLER: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/inner-setup.exe"));
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
const DESKTOP: &str = "wcleaner-desktop.exe";

/// The installer without its own pages. It never restarts Windows.
pub const QUIET: &str = "/SP- /VERYSILENT /SUPPRESSMSGBOXES /NORESTART";

/// What is on this PC before setup changes anything.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Found {
    Nothing,
    Same,
    Older(String),
    Newer(String),
    /// The Windows Installer edition, which has to be removed by its owner.
    OtherEdition,
    /// WCleaner is open, so its files can't be replaced.
    Running,
    /// This build has no installer inside.
    NoInstaller,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Installed,
    /// Somebody said no when Windows asked, or canceled the installer.
    Declined,
    /// The installer found something that it doesn't touch.
    Refused,
    Failed(String),
}

fn parts(version: &str) -> Option<Vec<u32>> {
    version.split('.').map(|part| part.parse().ok()).collect()
}

fn compare(installed: Option<String>) -> Found {
    let Some(installed) = installed else {
        return Found::Nothing;
    };
    match (parts(&installed), parts(VERSION)) {
        (Some(there), Some(here)) if there < here => Found::Older(installed),
        (Some(there), Some(here)) if there == here => Found::Same,
        // The installer refuses a version that it can't read, too.
        _ => Found::Newer(installed),
    }
}

/// Reads only. The installer checks all of it again.
pub fn look() -> Found {
    if INSTALLER.is_empty() {
        return Found::NoInstaller;
    }
    if wcleaner_windows::msi_edition_installed() {
        return Found::OtherEdition;
    }
    match compare(wcleaner_windows::installed_setup_version()) {
        Found::Newer(version) => Found::Newer(version),
        _ if running() => Found::Running,
        found => found,
    }
}

fn running() -> bool {
    let Some(folder) = wcleaner_windows::installation_folder() else {
        return false;
    };
    let folder = format!("{}\\", folder.display()).to_lowercase();
    wcleaner_windows::enumerate_running_processes()
        .iter()
        .any(|process| match &process.executable_path {
            Some(path) => path.to_lowercase().starts_with(&folder),
            // Windows doesn't say where another person's programs are.
            None => process.executable_name.eq_ignore_ascii_case(DESKTOP),
        })
}

fn meaning(code: Option<u32>) -> Outcome {
    // https://jrsoftware.org/ishelp/topic_setupexitcodes.htm
    match code {
        Some(0) => Outcome::Installed,
        Some(2 | 5) => Outcome::Declined,
        Some(7 | 8) => Outcome::Refused,
        Some(code) => Outcome::Failed(format!("code {code}")),
        None => Outcome::Failed("no exit code".into()),
    }
}

/// Runs the installer and waits for it. Never call this on the UI thread.
pub fn run(parameters: &str) -> Outcome {
    match start(parameters) {
        Ok(Outcome::Installed) if !installed() => {
            Outcome::Failed("WCleaner isn't where it should be".into())
        }
        Ok(outcome) => outcome,
        Err(error) => Outcome::Failed(error.to_string()),
    }
}

fn installed() -> bool {
    compare(wcleaner_windows::installed_setup_version()) == Found::Same
        && desktop().is_some_and(|path| path.is_file())
}

fn start(parameters: &str) -> std::io::Result<Outcome> {
    // Another program of this user could write to the temporary folder too.
    // From here until the installer has ended this handle keeps the file from
    // being changed, renamed or deleted, and what gets admin rights is
    // compared with what is embedded here.
    const SHARE_READ: u32 = 1;
    let folder = tempfile::Builder::new()
        .prefix("wcleaner-setup-")
        .tempdir()?;
    let path = folder
        .path()
        .join(format!("WCleaner-{VERSION}-installer.exe"));
    let mut file = std::fs::File::create_new(&path)?;
    file.write_all(INSTALLER)?;
    file.sync_all()?;
    drop(file);
    let mut held = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(SHARE_READ)
        .open(&path)?;
    let mut written = Vec::with_capacity(INSTALLER.len());
    Read::by_ref(&mut held)
        .take(INSTALLER.len() as u64 + 1)
        .read_to_end(&mut written)?;
    if written != INSTALLER {
        return Err(std::io::Error::other("the installer was changed"));
    }
    drop(written);
    let outcome = match wcleaner_windows::launch_installer(&path, parameters) {
        Ok(installer) => meaning(installer.wait()),
        Err(ElevatedLaunchError::Cancelled) => Outcome::Declined,
        Err(ElevatedLaunchError::Failed(error)) => Outcome::Failed(error),
        Err(ElevatedLaunchError::WorkerMissing(path)) => {
            Outcome::Failed(path.display().to_string())
        }
    };
    drop(held);
    Ok(outcome)
}

fn desktop() -> Option<PathBuf> {
    Some(wcleaner_windows::installation_folder()?.join(DESKTOP))
}

/// Starts WCleaner without admin rights, also when setup itself has them.
pub fn launch() -> std::io::Result<()> {
    let desktop = desktop().ok_or(std::io::ErrorKind::NotFound)?;
    let mut command = if wcleaner_windows::current_process_is_elevated() == Some(true) {
        let windows = std::env::var_os("SystemRoot").ok_or(std::io::ErrorKind::NotFound)?;
        let mut explorer = std::process::Command::new(PathBuf::from(windows).join("explorer.exe"));
        explorer.arg(&desktop);
        explorer
    } else {
        std::process::Command::new(&desktop)
    };
    if let Some(folder) = desktop.parent() {
        command.current_dir(folder);
    }
    command.spawn().map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_compared_as_numbers() {
        assert_eq!(compare(None), Found::Nothing);
        assert_eq!(compare(Some(VERSION.into())), Found::Same);
        assert_eq!(compare(Some("1.2.7".into())), Found::Older("1.2.7".into()));
        for newer in ["999.0.0", "999.10.0", "what is this"] {
            assert_eq!(compare(Some(newer.into())), Found::Newer(newer.into()));
        }
        assert!(parts("1.10.0") > parts("1.9.9"));
    }

    #[test]
    fn only_a_clean_exit_counts_as_installed() {
        assert_eq!(meaning(Some(0)), Outcome::Installed);
        assert_eq!(meaning(Some(5)), Outcome::Declined);
        assert_eq!(meaning(Some(7)), Outcome::Refused);
        for code in [Some(1), Some(3), Some(4), Some(6), Some(259), None] {
            assert!(matches!(meaning(code), Outcome::Failed(_)), "{code:?}");
        }
    }

    #[test]
    fn a_build_without_an_installer_offers_nothing() {
        if INSTALLER.is_empty() {
            assert_eq!(look(), Found::NoInstaller);
        }
    }
}
