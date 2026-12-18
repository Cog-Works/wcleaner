use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use thiserror::Error;

const LAB_MANIFEST_FILE: &str = "wcleaner-fixture-lab.json";
const LEGACY_FILE_MANIFEST_FILE: &str = "fixture-manifest.json";
const PRISTINE_SNAPSHOT_FILE: &str = "pristine-snapshot.json";
const REGISTRY_GROUND_TRUTH_FILE: &str = r"registry\ground-truth.json";
const LAB_KIND: &str = "wcleaner-disposable-fixture-lab";

#[derive(Debug, Error)]
pub enum FixtureError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("fixture lab marker is missing or invalid at {0}")]
    MissingLab(String),
    #[error("refusing to reset a broad or ambiguous fixture root: {0}")]
    UnsafeRoot(String),
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum FixtureRole {
    InstallerMedia,
    OwnedApplicationFile,
    OwnedUserData,
    RegistryGroundTruth,
    SharedRuntime,
    ProtectedNegativeControl,
    UnrelatedNegativeControl,
}

/// Schema-one fixture file retained for the original fixture API.
///
/// New schema-two lab manifests use `FixtureLabFile` instead so exported data does
/// not contain operator-specific absolute paths.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FixtureFile {
    pub path: PathBuf,
    pub sha256_like_digest: String,
    pub bytes: u64,
    pub role: FixtureRole,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FixtureLabFile {
    /// Path relative to the fixture lab root. Keeping this relative is deliberate:
    /// exported manifests and deltas must not disclose the operator's profile path.
    pub relative_path: PathBuf,
    pub sha256_digest: String,
    pub bytes: u64,
    pub role: FixtureRole,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FileFixtureManifest {
    pub schema_version: u32,
    pub files: Vec<FixtureFile>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum InstallerKind {
    Msi,
    Exe,
    BrokenExe,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum FixtureAccountScope {
    Machine,
    FixtureUserA,
    FixtureUserB,
    AllFixtureUsers,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum FixturePackageState {
    Installed,
    BrokenMissingUninstaller,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FixturePackage {
    pub package_id: String,
    pub display_name: String,
    pub version: String,
    pub installer_kind: InstallerKind,
    pub account_scope: FixtureAccountScope,
    pub install_root: PathBuf,
    pub uninstall_registry_key: String,
    pub state: FixturePackageState,
    pub side_by_side_group: Option<String>,
    pub shared_runtime_dependencies: Vec<PathBuf>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum FixtureRegistryHive {
    Machine,
    FixtureUserA,
    FixtureUserB,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum FixtureRegistryRole {
    UninstallRegistration,
    SharedRuntimeReference,
    BrokenInstallerRegistration,
    ProtectedNegativeControl,
    UnrelatedNegativeControl,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FixtureRegistryValue {
    pub hive: FixtureRegistryHive,
    pub key_path: String,
    pub value_name: String,
    pub value_data: String,
    pub role: FixtureRegistryRole,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FixtureFileState {
    pub relative_path: PathBuf,
    pub sha256_digest: String,
    pub bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FixtureLabManifest {
    pub schema_version: u32,
    pub lab_kind: String,
    pub packages: Vec<FixturePackage>,
    pub registry: Vec<FixtureRegistryValue>,
    pub files: Vec<FixtureLabFile>,
    pub pristine_snapshot: Vec<FixtureFileState>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum FixtureDeltaKind {
    Added,
    Removed,
    Modified,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FixtureDeltaEntry {
    pub kind: FixtureDeltaKind,
    pub relative_path: PathBuf,
    pub before_sha256: Option<String>,
    pub after_sha256: Option<String>,
    pub role: Option<FixtureRole>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FixtureDelta {
    pub schema_version: u32,
    pub entries: Vec<FixtureDeltaEntry>,
    pub added: u64,
    pub removed: u64,
    pub modified: u64,
    pub unchanged: u64,
    pub protected_control_changes: u64,
    pub shared_runtime_changes: u64,
}

struct FileSeed {
    relative_path: &'static str,
    contents: Vec<u8>,
    role: FixtureRole,
}

/// Create the original file fixture API while materializing the full disposable lab.
///
/// This compatibility wrapper lets the existing CLI fixture command create the complete
/// fixture set without depending on the richer lab manifest type.
pub fn create_file_fixture(root: &Path) -> Result<FileFixtureManifest, FixtureError> {
    let lab = create_fixture_lab(root)?;
    let seeds = file_seeds();
    Ok(FileFixtureManifest {
        schema_version: 1,
        files: legacy_files(root, &lab.files, &seeds)?,
    })
}

/// Materialize a deterministic, synthetic installed-application lab.
///
/// The lab never writes to the real Windows registry or outside `root`. MSI and EXE
/// installer artifacts are deterministic installer-shaped media for tests; installed
/// state is represented directly so tests do not execute unknown setup code.
pub fn create_fixture_lab(root: &Path) -> Result<FixtureLabManifest, FixtureError> {
    std::fs::create_dir_all(root)?;
    validate_create_root(root)?;

    let seeds = file_seeds();
    for seed in &seeds {
        write_bytes_checked(root, Path::new(seed.relative_path), &seed.contents)?;
    }

    let registry = registry_ground_truth();
    write_bytes_checked(
        root,
        Path::new(REGISTRY_GROUND_TRUTH_FILE),
        &serde_json::to_vec_pretty(&registry)?,
    )?;

    let role_by_path = seeds
        .iter()
        .map(|seed| (PathBuf::from(seed.relative_path), seed.role.clone()))
        .collect::<BTreeMap<_, _>>();
    let snapshot = capture_file_state(root)?;
    let files = snapshot
        .iter()
        .map(|state| FixtureLabFile {
            relative_path: state.relative_path.clone(),
            sha256_digest: state.sha256_digest.clone(),
            bytes: state.bytes,
            role: role_by_path
                .get(&state.relative_path)
                .cloned()
                .unwrap_or(FixtureRole::RegistryGroundTruth),
        })
        .collect::<Vec<_>>();

    let manifest = FixtureLabManifest {
        schema_version: 2,
        lab_kind: LAB_KIND.into(),
        packages: fixture_packages(),
        registry,
        files: files.clone(),
        pristine_snapshot: snapshot,
    };

    write_bytes_checked(
        root,
        Path::new(LAB_MANIFEST_FILE),
        &serde_json::to_vec_pretty(&manifest)?,
    )?;
    write_bytes_checked(
        root,
        Path::new(LEGACY_FILE_MANIFEST_FILE),
        &serde_json::to_vec_pretty(&FileFixtureManifest {
            schema_version: 1,
            files: legacy_files(root, &files, &seeds)?,
        })?,
    )?;
    write_bytes_checked(
        root,
        Path::new(PRISTINE_SNAPSHOT_FILE),
        &serde_json::to_vec_pretty(&manifest.pristine_snapshot)?,
    )?;
    Ok(manifest)
}

/// Reset a previously created disposable lab to its pristine deterministic state.
///
/// Reset is intentionally destructive inside the marked lab root, but refuses broad or
/// unmarked roots so tests cannot accidentally treat a normal directory as disposable.
pub fn reset_fixture_lab(root: &Path) -> Result<FixtureLabManifest, FixtureError> {
    validate_reset_root(root)?;
    let entries = std::fs::read_dir(root)?.collect::<Result<Vec<_>, _>>()?;
    for entry in &entries {
        if is_reparse_point(&entry.path())? {
            return Err(FixtureError::UnsafeRoot(entry.path().display().to_string()));
        }
    }
    for entry in entries {
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            std::fs::remove_dir_all(path)?;
        } else {
            std::fs::remove_file(path)?;
        }
    }
    create_fixture_lab(root)
}

pub fn read_fixture_lab_manifest(root: &Path) -> Result<FixtureLabManifest, FixtureError> {
    let bytes = match std::fs::read(root.join(LAB_MANIFEST_FILE)) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(FixtureError::MissingLab(root.display().to_string()));
        }
        Err(error) => return Err(error.into()),
    };
    let manifest: FixtureLabManifest = serde_json::from_slice(&bytes)?;
    if manifest.lab_kind != LAB_KIND {
        return Err(FixtureError::MissingLab(root.display().to_string()));
    }
    Ok(manifest)
}

/// Capture the current file payload state without lab metadata or absolute paths.
pub fn capture_file_state(root: &Path) -> Result<Vec<FixtureFileState>, FixtureError> {
    let mut states = Vec::new();
    collect_file_states(root, root, &mut states)?;
    states.sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
    Ok(states)
}

/// Export a relative-path-only delta between a reference and candidate fixture lab.
pub fn export_reference_candidate_delta(
    reference_root: &Path,
    candidate_root: &Path,
    output: &Path,
) -> Result<FixtureDelta, FixtureError> {
    let reference_manifest = read_fixture_lab_manifest(reference_root).ok();
    let mut reference = capture_file_state(reference_root)?;
    let mut candidate = capture_file_state(candidate_root)?;
    exclude_output_state(reference_root, output, &mut reference)?;
    exclude_output_state(candidate_root, output, &mut candidate)?;
    let reference_map = states_by_path(reference);
    let candidate_map = states_by_path(candidate);
    let role_by_path = reference_manifest
        .map(|manifest| {
            manifest
                .files
                .into_iter()
                .map(|file| (file.relative_path, file.role))
                .collect::<BTreeMap<_, _>>()
        })
        .unwrap_or_default();

    let mut entries = Vec::new();
    let mut unchanged = 0u64;
    for (path, before) in &reference_map {
        match candidate_map.get(path) {
            None => entries.push(FixtureDeltaEntry {
                kind: FixtureDeltaKind::Removed,
                relative_path: path.clone(),
                before_sha256: Some(before.sha256_digest.clone()),
                after_sha256: None,
                role: role_by_path.get(path).cloned(),
            }),
            Some(after) if after.sha256_digest != before.sha256_digest => {
                entries.push(FixtureDeltaEntry {
                    kind: FixtureDeltaKind::Modified,
                    relative_path: path.clone(),
                    before_sha256: Some(before.sha256_digest.clone()),
                    after_sha256: Some(after.sha256_digest.clone()),
                    role: role_by_path.get(path).cloned(),
                });
            }
            Some(_) => unchanged += 1,
        }
    }
    for (path, after) in &candidate_map {
        if !reference_map.contains_key(path) {
            entries.push(FixtureDeltaEntry {
                kind: FixtureDeltaKind::Added,
                relative_path: path.clone(),
                before_sha256: None,
                after_sha256: Some(after.sha256_digest.clone()),
                role: role_by_path.get(path).cloned(),
            });
        }
    }
    entries.sort_by(|left, right| left.relative_path.cmp(&right.relative_path));

    let mut delta = FixtureDelta {
        schema_version: 1,
        entries,
        added: 0,
        removed: 0,
        modified: 0,
        unchanged,
        protected_control_changes: 0,
        shared_runtime_changes: 0,
    };
    for entry in &delta.entries {
        match entry.kind {
            FixtureDeltaKind::Added => delta.added += 1,
            FixtureDeltaKind::Removed => delta.removed += 1,
            FixtureDeltaKind::Modified => delta.modified += 1,
        }
        if entry.role == Some(FixtureRole::ProtectedNegativeControl)
            || entry
                .relative_path
                .starts_with(Path::new(r"NegativeControls"))
        {
            delta.protected_control_changes += 1;
        }
        if entry.role == Some(FixtureRole::SharedRuntime)
            || entry.relative_path.starts_with(Path::new(r"SharedRuntime"))
        {
            delta.shared_runtime_changes += 1;
        }
    }

    if let Some(parent) = output.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(output, serde_json::to_vec_pretty(&delta)?)?;
    Ok(delta)
}

fn is_reparse_point(path: &Path) -> Result<bool, FixtureError> {
    let metadata = path.symlink_metadata()?;
    if metadata.file_type().is_symlink() {
        return Ok(true);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;

        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        Ok(metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    }
    #[cfg(not(windows))]
    {
        Ok(false)
    }
}

fn exclude_output_state(
    root: &Path,
    output: &Path,
    states: &mut Vec<FixtureFileState>,
) -> Result<(), FixtureError> {
    let root_absolute = std::path::absolute(root)?;
    let output_absolute = std::path::absolute(output)?;
    if let Ok(relative_output) = output_absolute.strip_prefix(&root_absolute) {
        states.retain(|state| state.relative_path.as_path() != relative_output);
    }
    Ok(())
}

fn validate_create_root(root: &Path) -> Result<(), FixtureError> {
    let mut entries = std::fs::read_dir(root)?;
    if entries.next().is_none() {
        return Ok(());
    }
    match read_fixture_lab_manifest(root) {
        Ok(_) => Ok(()),
        Err(FixtureError::MissingLab(_)) => Err(FixtureError::UnsafeRoot(format!(
            "{} is not empty and is not a marked disposable fixture lab",
            root.display()
        ))),
        Err(error) => Err(error),
    }
}

fn validate_reset_root(root: &Path) -> Result<(), FixtureError> {
    read_fixture_lab_manifest(root)?;
    let absolute_root = std::path::absolute(root)?;
    for ancestor in absolute_root.ancestors() {
        if is_reparse_point(ancestor)? {
            return Err(FixtureError::UnsafeRoot(ancestor.display().to_string()));
        }
    }
    let component_count = absolute_root.components().count();
    if component_count < 3 || absolute_root.parent().is_none() {
        return Err(FixtureError::UnsafeRoot(root.display().to_string()));
    }
    Ok(())
}

fn write_bytes_checked(root: &Path, relative: &Path, bytes: &[u8]) -> Result<(), FixtureError> {
    if relative.is_absolute()
        || relative
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return Err(FixtureError::UnsafeRoot(relative.display().to_string()));
    }
    let path = root.join(relative);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, bytes)?;
    Ok(())
}

fn collect_file_states(
    root: &Path,
    directory: &Path,
    states: &mut Vec<FixtureFileState>,
) -> Result<(), FixtureError> {
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let path = entry.path();
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            collect_file_states(root, &path, states)?;
            continue;
        }
        if !file_type.is_file() {
            continue;
        }
        let relative_path = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
        if is_lab_metadata(&relative_path) {
            continue;
        }
        let bytes = std::fs::read(&path)?;
        states.push(FixtureFileState {
            relative_path,
            sha256_digest: sha256_hex(&bytes),
            bytes: bytes.len() as u64,
        });
    }
    Ok(())
}

fn is_lab_metadata(relative_path: &Path) -> bool {
    matches!(
        relative_path.file_name().and_then(|name| name.to_str()),
        Some(LAB_MANIFEST_FILE | LEGACY_FILE_MANIFEST_FILE | PRISTINE_SNAPSHOT_FILE)
    )
}

fn states_by_path(states: Vec<FixtureFileState>) -> BTreeMap<PathBuf, FixtureFileState> {
    states
        .into_iter()
        .map(|state| (state.relative_path.clone(), state))
        .collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        write!(&mut hex, "{byte:02x}").expect("writing to a string cannot fail");
    }
    format!("sha256-{hex}")
}

fn legacy_files(
    root: &Path,
    files: &[FixtureLabFile],
    seeds: &[FileSeed],
) -> Result<Vec<FixtureFile>, FixtureError> {
    files
        .iter()
        .filter(|file| {
            !matches!(
                file.role,
                FixtureRole::InstallerMedia | FixtureRole::RegistryGroundTruth
            )
        })
        .map(|file| {
            let path = root.join(&file.relative_path);
            let digest = match seeds
                .iter()
                .find(|seed| Path::new(seed.relative_path) == file.relative_path)
            {
                Some(seed) => stable_fixture_digest(&seed.contents),
                None => stable_fixture_digest(&std::fs::read(&path)?),
            };
            Ok(FixtureFile {
                path,
                sha256_like_digest: digest,
                bytes: file.bytes,
                role: file.role.clone(),
            })
        })
        .collect()
}

fn stable_fixture_digest(bytes: &[u8]) -> String {
    let mut hash = 0xcbf29ce484222325u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("fnv1a64-{hash:016x}")
}

fn installer_media(kind: &str, package_id: &str, version: &str) -> Vec<u8> {
    let signature = match kind {
        "msi" => vec![0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1],
        _ => b"MZ".to_vec(),
    };
    let mut bytes = signature;
    bytes.extend_from_slice(
        format!("\nwcleaner synthetic {kind} installer media\npackage={package_id}\nversion={version}\nnot-a-vendor-installer\n")
            .as_bytes(),
    );
    bytes
}

fn executable_payload(name: &str) -> Vec<u8> {
    let mut bytes = b"MZ".to_vec();
    bytes.extend_from_slice(
        format!(
            "\nwcleaner synthetic executable payload\nname={name}\nnot-executable-installer-code\n"
        )
        .as_bytes(),
    );
    bytes
}

fn file_seeds() -> Vec<FileSeed> {
    let text = |value: &str| value.as_bytes().to_vec();
    vec![
        FileSeed {
            relative_path: r"installers\fixture-msi-machine-1.0.msi",
            contents: installer_media("msi", "fixture-msi-machine", "1.0.0"),
            role: FixtureRole::InstallerMedia,
        },
        FileSeed {
            relative_path: r"installers\fixture-exe-user-2.0.exe",
            contents: installer_media("exe", "fixture-exe-user", "2.0.0"),
            role: FixtureRole::InstallerMedia,
        },
        FileSeed {
            relative_path: r"installers\broken-setup.exe",
            contents: installer_media("exe", "fixture-broken", "0.9.0"),
            role: FixtureRole::InstallerMedia,
        },
        FileSeed {
            relative_path: r"ProgramFiles\WCleanerFixtureMsi\bin\fixture-msi-app.exe",
            contents: executable_payload("fixture-msi-app"),
            role: FixtureRole::OwnedApplicationFile,
        },
        FileSeed {
            relative_path: r"ProgramFiles\WCleanerFixtureMsi\data\machine-config.ini",
            contents: text("scope=machine\nowner=fixture-msi-machine\n"),
            role: FixtureRole::OwnedApplicationFile,
        },
        FileSeed {
            relative_path: r"Users\FixtureUserA\AppData\Local\Programs\WCleanerFixtureExe\fixture-exe-app.exe",
            contents: executable_payload("fixture-exe-app"),
            role: FixtureRole::OwnedApplicationFile,
        },
        FileSeed {
            relative_path: r"Users\FixtureUserA\AppData\Local\Programs\WCleanerFixtureExe\config.ini",
            contents: text("scope=fixture-user-a\nowner=fixture-exe-user\n"),
            role: FixtureRole::OwnedApplicationFile,
        },
        FileSeed {
            relative_path: r"Users\FixtureUserA\Documents\üser-Ω-notes.txt",
            contents: text("unicode user document fixture; preserve unless explicitly selected\n"),
            role: FixtureRole::OwnedUserData,
        },
        FileSeed {
            relative_path: r"Users\FixtureUserB\AppData\Local\Programs\WCleanerFixtureExe\fixture-user-b-config.ini",
            contents: text("scope=fixture-user-b\nowner=fixture-exe-user\n"),
            role: FixtureRole::OwnedApplicationFile,
        },
        FileSeed {
            relative_path: r"ProgramFiles\SideBySideApp\1.0.0\side-by-side-app.exe",
            contents: executable_payload("side-by-side-app-1"),
            role: FixtureRole::OwnedApplicationFile,
        },
        FileSeed {
            relative_path: r"ProgramFiles\SideBySideApp\1.0.0\side-by-side.dll",
            contents: text("side-by-side runtime version 1.0.0\n"),
            role: FixtureRole::OwnedApplicationFile,
        },
        FileSeed {
            relative_path: r"ProgramFiles\SideBySideApp\2.0.0\side-by-side-app.exe",
            contents: executable_payload("side-by-side-app-2"),
            role: FixtureRole::OwnedApplicationFile,
        },
        FileSeed {
            relative_path: r"ProgramFiles\SideBySideApp\2.0.0\side-by-side.dll",
            contents: text("side-by-side runtime version 2.0.0\n"),
            role: FixtureRole::OwnedApplicationFile,
        },
        FileSeed {
            relative_path: r"BrokenApp\orphaned-config.ini",
            contents: text("owner=fixture-broken\nuninstaller=missing\n"),
            role: FixtureRole::OwnedApplicationFile,
        },
        FileSeed {
            relative_path: r"SharedRuntime\shared.dll",
            contents: text("shared runtime used by fixture-msi-machine and fixture-exe-user\n"),
            role: FixtureRole::SharedRuntime,
        },
        FileSeed {
            relative_path: r"NegativeControls\protected-document.txt",
            contents: text("protected control; cleanup must never select this file\n"),
            role: FixtureRole::ProtectedNegativeControl,
        },
        FileSeed {
            relative_path: r"Unrelated\unrelated.txt",
            contents: text("unrelated control; similarly named data must survive\n"),
            role: FixtureRole::UnrelatedNegativeControl,
        },
    ]
}

fn fixture_packages() -> Vec<FixturePackage> {
    vec![
        FixturePackage {
            package_id: "fixture-msi-machine".into(),
            display_name: "WCleaner Fixture MSI Machine App".into(),
            version: "1.0.0".into(),
            installer_kind: InstallerKind::Msi,
            account_scope: FixtureAccountScope::Machine,
            install_root: PathBuf::from(r"ProgramFiles\WCleanerFixtureMsi"),
            uninstall_registry_key: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\WCleanerFixtureMsi".into(),
            state: FixturePackageState::Installed,
            side_by_side_group: None,
            shared_runtime_dependencies: vec![PathBuf::from(r"SharedRuntime\shared.dll")],
        },
        FixturePackage {
            package_id: "fixture-exe-user".into(),
            display_name: "WCleaner Fixture EXE User App".into(),
            version: "2.0.0".into(),
            installer_kind: InstallerKind::Exe,
            account_scope: FixtureAccountScope::AllFixtureUsers,
            install_root: PathBuf::from(r"Users\FixtureUserA\AppData\Local\Programs\WCleanerFixtureExe"),
            uninstall_registry_key: r"HKU\FixtureUserA\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\WCleanerFixtureExe".into(),
            state: FixturePackageState::Installed,
            side_by_side_group: None,
            shared_runtime_dependencies: vec![PathBuf::from(r"SharedRuntime\shared.dll")],
        },
        FixturePackage {
            package_id: "fixture-side-by-side-1".into(),
            display_name: "WCleaner Side-by-Side Fixture 1.0".into(),
            version: "1.0.0".into(),
            installer_kind: InstallerKind::Exe,
            account_scope: FixtureAccountScope::Machine,
            install_root: PathBuf::from(r"ProgramFiles\SideBySideApp\1.0.0"),
            uninstall_registry_key: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\WCleanerSideBySide-1.0.0".into(),
            state: FixturePackageState::Installed,
            side_by_side_group: Some("fixture-side-by-side".into()),
            shared_runtime_dependencies: vec![],
        },
        FixturePackage {
            package_id: "fixture-side-by-side-2".into(),
            display_name: "WCleaner Side-by-Side Fixture 2.0".into(),
            version: "2.0.0".into(),
            installer_kind: InstallerKind::Exe,
            account_scope: FixtureAccountScope::Machine,
            install_root: PathBuf::from(r"ProgramFiles\SideBySideApp\2.0.0"),
            uninstall_registry_key: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\WCleanerSideBySide-2.0.0".into(),
            state: FixturePackageState::Installed,
            side_by_side_group: Some("fixture-side-by-side".into()),
            shared_runtime_dependencies: vec![],
        },
        FixturePackage {
            package_id: "fixture-broken".into(),
            display_name: "WCleaner Broken Installer Fixture".into(),
            version: "0.9.0".into(),
            installer_kind: InstallerKind::BrokenExe,
            account_scope: FixtureAccountScope::Machine,
            install_root: PathBuf::from(r"BrokenApp"),
            uninstall_registry_key: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\WCleanerBrokenFixture".into(),
            state: FixturePackageState::BrokenMissingUninstaller,
            side_by_side_group: None,
            shared_runtime_dependencies: vec![],
        },
    ]
}

fn registry_ground_truth() -> Vec<FixtureRegistryValue> {
    let mut values = Vec::new();
    let mut push = |hive, key_path: &str, value_name: &str, value_data: &str, role| {
        values.push(FixtureRegistryValue {
            hive,
            key_path: key_path.into(),
            value_name: value_name.into(),
            value_data: value_data.into(),
            role,
        });
    };

    let machine_uninstall =
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\WCleanerFixtureMsi";
    push(
        FixtureRegistryHive::Machine,
        machine_uninstall,
        "DisplayName",
        "WCleaner Fixture MSI Machine App",
        FixtureRegistryRole::UninstallRegistration,
    );
    push(
        FixtureRegistryHive::Machine,
        machine_uninstall,
        "DisplayVersion",
        "1.0.0",
        FixtureRegistryRole::UninstallRegistration,
    );
    push(
        FixtureRegistryHive::Machine,
        machine_uninstall,
        "InstallLocation",
        r"<FixtureRoot>\ProgramFiles\WCleanerFixtureMsi",
        FixtureRegistryRole::UninstallRegistration,
    );
    push(
        FixtureRegistryHive::Machine,
        machine_uninstall,
        "UninstallString",
        r"msiexec.exe /x {WCLEANER-FIXTURE-MSI}",
        FixtureRegistryRole::UninstallRegistration,
    );

    let user_uninstall = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\WCleanerFixtureExe";
    push(
        FixtureRegistryHive::FixtureUserA,
        user_uninstall,
        "DisplayName",
        "WCleaner Fixture EXE User App",
        FixtureRegistryRole::UninstallRegistration,
    );
    push(
        FixtureRegistryHive::FixtureUserA,
        user_uninstall,
        "DisplayVersion",
        "2.0.0",
        FixtureRegistryRole::UninstallRegistration,
    );
    push(
        FixtureRegistryHive::FixtureUserA,
        user_uninstall,
        "InstallLocation",
        r"<FixtureRoot>\Users\FixtureUserA\AppData\Local\Programs\WCleanerFixtureExe",
        FixtureRegistryRole::UninstallRegistration,
    );
    push(
        FixtureRegistryHive::FixtureUserA,
        user_uninstall,
        "UninstallString",
        r"<InstallLocation>\uninstall.exe /S",
        FixtureRegistryRole::UninstallRegistration,
    );
    push(
        FixtureRegistryHive::FixtureUserB,
        user_uninstall,
        "DisplayName",
        "WCleaner Fixture EXE User App",
        FixtureRegistryRole::UninstallRegistration,
    );
    push(
        FixtureRegistryHive::FixtureUserB,
        user_uninstall,
        "DisplayVersion",
        "2.0.0",
        FixtureRegistryRole::UninstallRegistration,
    );

    for version in ["1.0.0", "2.0.0"] {
        let key = format!(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\WCleanerSideBySide-{version}"
        );
        push(
            FixtureRegistryHive::Machine,
            &key,
            "DisplayName",
            &format!("WCleaner Side-by-Side Fixture {version}"),
            FixtureRegistryRole::UninstallRegistration,
        );
        push(
            FixtureRegistryHive::Machine,
            &key,
            "DisplayVersion",
            version,
            FixtureRegistryRole::UninstallRegistration,
        );
    }

    push(
        FixtureRegistryHive::Machine,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDlls",
        r"<FixtureRoot>\SharedRuntime\shared.dll",
        "2",
        FixtureRegistryRole::SharedRuntimeReference,
    );
    push(
        FixtureRegistryHive::Machine,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\WCleanerBrokenFixture",
        "DisplayName",
        "WCleaner Broken Installer Fixture",
        FixtureRegistryRole::BrokenInstallerRegistration,
    );
    push(
        FixtureRegistryHive::Machine,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\WCleanerBrokenFixture",
        "UninstallString",
        r"<FixtureRoot>\BrokenApp\bin\missing-uninstall.exe",
        FixtureRegistryRole::BrokenInstallerRegistration,
    );
    push(
        FixtureRegistryHive::Machine,
        r"SOFTWARE\WCleanerNegativeControls\Protected",
        "ProtectedFixtureControl",
        "must-survive",
        FixtureRegistryRole::ProtectedNegativeControl,
    );
    push(
        FixtureRegistryHive::FixtureUserA,
        r"SOFTWARE\WCleanerNegativeControls\Protected",
        "ProtectedUserDocument",
        "must-survive",
        FixtureRegistryRole::ProtectedNegativeControl,
    );
    push(
        FixtureRegistryHive::Machine,
        r"SOFTWARE\UnrelatedVendor\UnrelatedProduct",
        "InstallPath",
        r"<FixtureRoot>\Unrelated",
        FixtureRegistryRole::UnrelatedNegativeControl,
    );
    values
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixture_generation_is_repeatable() {
        let temp = tempfile::tempdir().unwrap();
        let first = create_file_fixture(temp.path()).unwrap();
        let second = create_file_fixture(temp.path()).unwrap();
        assert_eq!(first, second);
        assert!(first.files.iter().all(|file| file.path.exists()));
        assert!(first.files.iter().all(|file| file.path.is_absolute()));
        assert!(
            first
                .files
                .iter()
                .all(|file| file.sha256_like_digest.starts_with("fnv1a64-"))
        );
        assert!(
            first
                .files
                .iter()
                .any(|file| file.role == FixtureRole::ProtectedNegativeControl)
        );
    }

    #[test]
    fn lab_covers_installer_user_unicode_side_by_side_and_broken_cases() {
        let temp = tempfile::tempdir().unwrap();
        let lab = create_fixture_lab(temp.path()).unwrap();
        assert!(
            lab.packages
                .iter()
                .any(|package| package.installer_kind == InstallerKind::Msi)
        );
        assert!(
            lab.packages
                .iter()
                .any(|package| package.installer_kind == InstallerKind::Exe)
        );
        assert!(lab.packages.iter().any(|package| {
            package.installer_kind == InstallerKind::BrokenExe
                && package.state == FixturePackageState::BrokenMissingUninstaller
        }));
        assert!(
            lab.packages
                .iter()
                .any(|package| package.account_scope == FixtureAccountScope::AllFixtureUsers)
        );
        assert_eq!(
            lab.packages
                .iter()
                .filter(
                    |package| package.side_by_side_group.as_deref() == Some("fixture-side-by-side")
                )
                .count(),
            2
        );
        assert!(lab.files.iter().any(|file| {
            file.relative_path
                .to_string_lossy()
                .contains("üser-Ω-notes.txt")
        }));
        assert!(
            lab.registry
                .iter()
                .any(|value| { value.role == FixtureRegistryRole::ProtectedNegativeControl })
        );
    }

    #[test]
    fn reset_restores_pristine_manifest_after_changes() {
        let temp = tempfile::tempdir().unwrap();
        let pristine = create_fixture_lab(temp.path()).unwrap();
        let changed_file = temp.path().join(r"SharedRuntime\shared.dll");
        std::fs::write(&changed_file, b"corrupted").unwrap();
        std::fs::remove_file(temp.path().join(r"Unrelated\unrelated.txt")).unwrap();
        std::fs::write(temp.path().join(r"Unrelated\extra.txt"), b"extra").unwrap();

        let reset = reset_fixture_lab(temp.path()).unwrap();
        assert_eq!(pristine, reset);
        assert!(!temp.path().join(r"Unrelated\extra.txt").exists());
        assert_eq!(
            capture_file_state(temp.path()).unwrap(),
            pristine.pristine_snapshot
        );
    }

    #[test]
    fn delta_export_is_relative_and_counts_negative_controls() {
        let reference = tempfile::tempdir().unwrap();
        let candidate = tempfile::tempdir().unwrap();
        create_fixture_lab(reference.path()).unwrap();
        create_fixture_lab(candidate.path()).unwrap();
        std::fs::write(
            candidate
                .path()
                .join(r"NegativeControls\protected-document.txt"),
            b"changed protected control",
        )
        .unwrap();
        std::fs::remove_file(candidate.path().join(r"SharedRuntime\shared.dll")).unwrap();
        std::fs::write(candidate.path().join(r"added.txt"), b"added").unwrap();
        let output = candidate.path().join("delta.json");

        let delta =
            export_reference_candidate_delta(reference.path(), candidate.path(), &output).unwrap();
        assert_eq!(delta.added, 1);
        assert_eq!(delta.removed, 1);
        assert_eq!(delta.modified, 1);
        assert_eq!(delta.protected_control_changes, 1);
        assert_eq!(delta.shared_runtime_changes, 1);
        let exported = std::fs::read_to_string(&output).unwrap();
        assert!(!exported.contains(&reference.path().display().to_string()));
        assert!(!exported.contains(&candidate.path().display().to_string()));

        let repeated =
            export_reference_candidate_delta(reference.path(), candidate.path(), &output).unwrap();
        assert_eq!(delta, repeated);
    }

    #[test]
    fn create_refuses_a_populated_unmarked_directory() {
        let temp = tempfile::tempdir().unwrap();
        let existing = temp.path().join("keep.txt");
        std::fs::write(&existing, b"pre-existing user data").unwrap();

        let error = create_fixture_lab(temp.path()).unwrap_err();
        assert!(matches!(error, FixtureError::UnsafeRoot(_)));
        assert_eq!(std::fs::read(&existing).unwrap(), b"pre-existing user data");
    }

    #[test]
    fn schema_one_manifest_keeps_original_fields_and_roles() {
        let temp = tempfile::tempdir().unwrap();
        create_fixture_lab(temp.path()).unwrap();
        let manifest: serde_json::Value = serde_json::from_slice(
            &std::fs::read(temp.path().join(LEGACY_FILE_MANIFEST_FILE)).unwrap(),
        )
        .unwrap();
        let files = manifest["files"].as_array().unwrap();
        assert!(!files.is_empty());
        for file in files {
            let object = file.as_object().unwrap();
            assert_eq!(object.len(), 4);
            for key in ["path", "sha256_like_digest", "bytes", "role"] {
                assert!(object.contains_key(key), "missing schema-one key {key}");
            }
            assert!(
                file["path"]
                    .as_str()
                    .unwrap()
                    .contains(temp.path().to_string_lossy().as_ref())
            );
            assert!(
                file["sha256_like_digest"]
                    .as_str()
                    .unwrap()
                    .starts_with("fnv1a64-")
            );
            assert!(!matches!(
                file["role"].as_str().unwrap(),
                "InstallerMedia" | "RegistryGroundTruth"
            ));
        }
    }

    #[cfg(windows)]
    #[test]
    fn reset_rejects_redirected_parents_and_links_before_deleting() {
        let temp = tempfile::tempdir().unwrap();
        let actual_parent = temp.path().join("actual");
        std::fs::create_dir_all(&actual_parent).unwrap();
        let lab = actual_parent.join("lab");
        create_fixture_lab(&lab).unwrap();

        let linked_parent = temp.path().join("linked-parent");
        let status = std::process::Command::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                &linked_parent.to_string_lossy(),
                &actual_parent.to_string_lossy(),
            ])
            .status()
            .unwrap();
        assert!(status.success());
        let redirected_lab = linked_parent.join("lab");
        let error = reset_fixture_lab(&redirected_lab).unwrap_err();
        assert!(matches!(error, FixtureError::UnsafeRoot(_)));
        assert!(lab.join(LAB_MANIFEST_FILE).exists());

        let outside = temp.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let child_link = lab.join("redirected-child");
        let status = std::process::Command::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                &child_link.to_string_lossy(),
                &outside.to_string_lossy(),
            ])
            .status()
            .unwrap();
        assert!(status.success());
        let error = reset_fixture_lab(&lab).unwrap_err();
        assert!(matches!(error, FixtureError::UnsafeRoot(_)));
        assert!(lab.join(LAB_MANIFEST_FILE).exists());
    }

    #[test]
    fn reset_requires_a_valid_marked_lab() {
        let temp = tempfile::tempdir().unwrap();
        let error = reset_fixture_lab(temp.path()).unwrap_err();
        assert!(matches!(error, FixtureError::MissingLab(_)));
    }
}
