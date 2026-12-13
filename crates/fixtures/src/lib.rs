use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum FixtureError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FixtureFile {
    pub path: PathBuf,
    pub sha256_like_digest: String,
    pub bytes: u64,
    pub role: FixtureRole,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum FixtureRole {
    OwnedApplicationFile,
    OwnedUserData,
    SharedRuntime,
    ProtectedNegativeControl,
    UnrelatedNegativeControl,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FileFixtureManifest {
    pub schema_version: u32,
    pub files: Vec<FixtureFile>,
}

pub fn create_file_fixture(root: &Path) -> Result<FileFixtureManifest, FixtureError> {
    let files = [
        (
            r"OwnedApp\bin\fixture-app.exe",
            b"wcleaner owned executable fixture".as_slice(),
            FixtureRole::OwnedApplicationFile,
        ),
        (
            r"OwnedApp\data\user-created.txt",
            b"user data must survive cleanup unless explicitly selected".as_slice(),
            FixtureRole::OwnedUserData,
        ),
        (
            r"SharedRuntime\shared.dll",
            b"shared runtime negative fixture".as_slice(),
            FixtureRole::SharedRuntime,
        ),
        (
            r"NegativeControls\protected-document.txt",
            b"protected control".as_slice(),
            FixtureRole::ProtectedNegativeControl,
        ),
        (
            r"Unrelated\unrelated.txt",
            b"unrelated control".as_slice(),
            FixtureRole::UnrelatedNegativeControl,
        ),
    ];
    let mut manifest = FileFixtureManifest {
        schema_version: 1,
        files: Vec::new(),
    };
    for (relative, bytes, role) in files {
        let path = root.join(relative);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, bytes)?;
        manifest.files.push(FixtureFile {
            path,
            sha256_like_digest: stable_fixture_digest(bytes),
            bytes: bytes.len() as u64,
            role,
        });
    }
    std::fs::write(
        root.join("fixture-manifest.json"),
        serde_json::to_vec_pretty(&manifest)?,
    )?;
    Ok(manifest)
}

fn stable_fixture_digest(bytes: &[u8]) -> String {
    let mut hash = 0xcbf29ce484222325u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("fnv1a64-{hash:016x}")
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
        assert!(
            first
                .files
                .iter()
                .any(|file| file.role == FixtureRole::ProtectedNegativeControl)
        );
    }
}
