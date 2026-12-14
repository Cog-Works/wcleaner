//! Update manifest schema and validation (WC-74).
//!
//! Update metadata is data, never executable instructions: packages are
//! validated by architecture, version ordering, signer pinning, size and
//! SHA-256 before any download or install decision. Update checks must never
//! affect offline use of the product.

use serde::Deserialize;
use serde::Serialize;

pub const UPDATE_MANIFEST_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct UpdateManifest {
    pub schema_version: u32,

    pub product: String,

    pub channel: String,

    pub packages: Vec<UpdatePackage>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct UpdatePackage {
    pub version: String,

    pub architecture: String,

    pub url: String,

    pub size_bytes: u64,

    pub sha256: String,

    pub signer_thumbprint: String,

    pub minimum_os_build: u32,

    pub release_notes_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum UpdateCheckOutcome {
    UpdateAvailable {
        version: String,
        size_bytes: u64,
        release_notes_url: Option<String>,
    },
    AlreadyCurrent {
        current_version: String,
    },
    NoSuitablePackage,
}

/// Parse and structurally validate a manifest. Returns an error string
/// describing the first violation; never panics on untrusted input.
pub fn parse_update_manifest(text: &str) -> Result<UpdateManifest, String> {
    if text.len() > 1024 * 1024 {
        return Err("update manifest exceeds the one-megabyte binding".into());
    }
    let manifest: UpdateManifest =
        serde_json::from_str(text).map_err(|error| format!("invalid update manifest: {error}"))?;
    if manifest.schema_version != UPDATE_MANIFEST_SCHEMA_VERSION {
        return Err(format!(
            "unsupported update manifest schema version {}",
            manifest.schema_version
        ));
    }
    if manifest.product.trim().is_empty() || manifest.product != "wcleaner" {
        return Err("update manifest product identity mismatch".into());
    }
    if manifest.channel.trim().is_empty() || manifest.channel.len() > 32 {
        return Err("update manifest channel is empty or unreasonably long".into());
    }
    if manifest.packages.len() > 64 {
        return Err("update manifest package count exceeds the binding".into());
    }
    for package in &manifest.packages {
        validate_package(package)?;
    }
    Ok(manifest)
}

fn validate_package(package: &UpdatePackage) -> Result<(), String> {
    parse_version(&package.version).ok_or_else(|| {
        format!(
            "package version {} is not numeric dotted form",
            package.version
        )
    })?;
    if package.architecture != "x64" && package.architecture != "arm64" {
        return Err(format!(
            "package architecture {} is not a supported architecture token",
            package.architecture
        ));
    }
    if !package.url.starts_with("https://") {
        return Err("package url must use https".into());
    }
    if package.url.len() > 2048 {
        return Err("package url exceeds the length binding".into());
    }
    if package.size_bytes == 0 || package.size_bytes > 2 * 1024 * 1024 * 1024 {
        return Err("package size is zero or exceeds the two-gigabyte binding".into());
    }
    if package.sha256.len() != 64
        || !package
            .sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        return Err("package sha256 is not canonical lowercase hex".into());
    }
    if package.signer_thumbprint.len() != 40
        || !package
            .signer_thumbprint
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return Err("package signer thumbprint is not a 40-character hex sha1".into());
    }
    if let Some(notes) = &package.release_notes_url
        && !notes.starts_with("https://")
    {
        return Err("release notes url must use https".into());
    }
    Ok(())
}

/// Numeric dotted version comparison: each component must be digits only.
/// Returns None if either side is not numeric dotted form.
pub fn parse_version(version: &str) -> Option<Vec<u64>> {
    let parts: Option<Vec<u64>> = version
        .split('.')
        .map(|part| {
            if part.is_empty() || part.len() > 9 || !part.bytes().all(|b| b.is_ascii_digit()) {
                None
            } else {
                part.parse::<u64>().ok()
            }
        })
        .collect();
    parts.filter(|parts| !parts.is_empty() && parts.len() <= 6)
}

pub fn compare_versions(left: &[u64], right: &[u64]) -> std::cmp::Ordering {
    let width = left.len().max(right.len());
    for index in 0..width {
        let a = left.get(index).copied().unwrap_or(0);
        let b = right.get(index).copied().unwrap_or(0);
        match a.cmp(&b) {
            std::cmp::Ordering::Equal => {}
            order => return order,
        }
    }
    std::cmp::Ordering::Equal
}

/// Select the newest strictly-newer package matching the running
/// architecture, signer pin, and OS build. Never returns a downgrade.
pub fn evaluate_update(
    manifest: &UpdateManifest,
    current_version: &str,
    architecture: &str,
    signer_thumbprint: &str,
    os_build: u32,
) -> Result<UpdateCheckOutcome, String> {
    let current = parse_version(current_version)
        .ok_or_else(|| format!("running version {current_version} is not numeric dotted form"))?;
    let signer = signer_thumbprint.to_ascii_lowercase();
    let mut best: Option<(&UpdatePackage, Vec<u64>)> = None;
    for package in &manifest.packages {
        if package.architecture != architecture {
            continue;
        }
        if package.signer_thumbprint.to_ascii_lowercase() != signer {
            continue;
        }
        if package.minimum_os_build > os_build {
            continue;
        }
        let Some(version) = parse_version(&package.version) else {
            continue;
        };
        if compare_versions(&version, &current) != std::cmp::Ordering::Greater {
            continue;
        }
        let replace = match &best {
            None => true,
            Some((_, best_version)) => {
                compare_versions(&version, best_version) == std::cmp::Ordering::Greater
            }
        };
        if replace {
            best = Some((package, version));
        }
    }
    Ok(match best {
        Some((package, _)) => UpdateCheckOutcome::UpdateAvailable {
            version: package.version.clone(),
            size_bytes: package.size_bytes,
            release_notes_url: package.release_notes_url.clone(),
        },
        None => {
            if manifest.packages.iter().any(|package| {
                package.architecture == architecture
                    && package.signer_thumbprint.eq_ignore_ascii_case(&signer)
            }) {
                UpdateCheckOutcome::AlreadyCurrent {
                    current_version: current_version.to_string(),
                }
            } else {
                UpdateCheckOutcome::NoSuitablePackage
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn package(version: &str) -> UpdatePackage {
        UpdatePackage {
            version: version.into(),
            architecture: "x64".into(),
            url: "https://updates.example.com/pkg.msi".into(),
            size_bytes: 42_000_000,
            sha256: "a".repeat(64),
            signer_thumbprint: "b".repeat(40),
            minimum_os_build: 10240,
            release_notes_url: None,
        }
    }

    fn manifest(packages: Vec<UpdatePackage>) -> String {
        serde_json::to_string(&UpdateManifest {
            schema_version: UPDATE_MANIFEST_SCHEMA_VERSION,
            product: "wcleaner".into(),
            channel: "stable".into(),
            packages,
        })
        .unwrap()
    }

    #[test]
    fn valid_manifest_round_trips() {
        let text = manifest(vec![package("1.2.0")]);
        let parsed = parse_update_manifest(&text).unwrap();
        assert_eq!(parsed.packages.len(), 1);
    }

    #[test]
    fn rejects_http_urls_and_bad_hashes() {
        let mut insecure = package("1.2.0");
        insecure.url = "http://updates.example.com/pkg.msi".into();
        assert!(parse_update_manifest(&manifest(vec![insecure])).is_err());
        let mut bad_hash = package("1.2.0");
        bad_hash.sha256 = "zz".into();
        assert!(parse_update_manifest(&manifest(vec![bad_hash])).is_err());
    }

    #[test]
    fn rejects_unknown_fields_and_wrong_product() {
        let text = manifest(vec![package("1.2.0")]);
        let injected = text.replace(
            "\"product\":\"wcleaner\"",
            "\"product\":\"wcleaner\",\"approval\":true",
        );
        assert!(parse_update_manifest(&injected).is_err());
        let wrong = text.replace("\"product\":\"wcleaner\"", "\"product\":\"other\"");
        assert!(parse_update_manifest(&wrong).is_err());
    }

    #[test]
    fn version_comparison_is_numeric_and_padded() {
        assert_eq!(
            compare_versions(
                &parse_version("1.10.0").unwrap(),
                &parse_version("1.9.0").unwrap()
            ),
            std::cmp::Ordering::Greater
        );
        assert_eq!(
            compare_versions(
                &parse_version("1.2").unwrap(),
                &parse_version("1.2.0").unwrap()
            ),
            std::cmp::Ordering::Equal
        );
        assert!(parse_version("1.2-beta").is_none());
        assert!(parse_version("").is_none());
    }

    #[test]
    fn evaluate_selects_newest_matching_signer_and_architecture() {
        let mut wrong_signer = package("9.9.9");
        wrong_signer.signer_thumbprint = "c".repeat(40);
        let mut wrong_arch = package("9.9.8");
        wrong_arch.architecture = "arm64".into();
        let text = manifest(vec![
            package("1.1.0"),
            package("1.3.0"),
            wrong_signer,
            wrong_arch,
        ]);
        let parsed = parse_update_manifest(&text).unwrap();
        let outcome = evaluate_update(&parsed, "1.2.0", "x64", &"b".repeat(40), 19045).unwrap();
        assert_eq!(
            outcome,
            UpdateCheckOutcome::UpdateAvailable {
                version: "1.3.0".into(),
                size_bytes: 42_000_000,
                release_notes_url: None,
            }
        );
    }

    #[test]
    fn evaluate_never_offers_downgrade_or_wrong_os() {
        let mut future_os = package("9.9.9");
        future_os.minimum_os_build = 99999;
        let parsed = parse_update_manifest(&manifest(vec![future_os])).unwrap();
        let outcome = evaluate_update(&parsed, "1.0.0", "x64", &"b".repeat(40), 19045).unwrap();
        assert_eq!(
            outcome,
            UpdateCheckOutcome::AlreadyCurrent {
                current_version: "1.0.0".into()
            }
        );
        let parsed = parse_update_manifest(&manifest(vec![package("0.9.0")])).unwrap();
        let outcome = evaluate_update(&parsed, "1.0.0", "x64", &"b".repeat(40), 19045).unwrap();
        assert!(matches!(outcome, UpdateCheckOutcome::AlreadyCurrent { .. }));
    }

    #[test]
    fn evaluate_reports_no_suitable_package() {
        let mut wrong_signer = package("9.9.9");
        wrong_signer.signer_thumbprint = "c".repeat(40);
        let parsed = parse_update_manifest(&manifest(vec![wrong_signer])).unwrap();
        let outcome = evaluate_update(&parsed, "1.0.0", "x64", &"b".repeat(40), 19045).unwrap();
        assert_eq!(outcome, UpdateCheckOutcome::NoSuitablePackage);
    }
}

/// Signed wrapper for an update manifest. The signature covers the exact
/// bytes of `manifest_json`, so no canonicalization ambiguity exists: what
/// the producer signed is byte-identical to what the client verifies.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedUpdateManifest {
    pub schema_version: u32,
    /// Exact update manifest JSON bytes as a string. This is the signed
    /// content; it must itself parse as a valid update manifest.
    pub manifest_json: String,
    /// Key identifier the operator pins in their trust configuration.
    pub key_id: String,
    /// ed25519 signature over the UTF-8 bytes of manifest_json, lowercase hex.
    pub signature_hex: String,
}

pub const SIGNED_UPDATE_MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Sign a manifest document. Producer-side tooling; the signing key must
/// never ship with the client or live in the web application.
pub fn sign_update_manifest(
    manifest_json: &str,
    key_id: &str,
    signing_seed_hex: &str,
) -> Result<SignedUpdateManifest, String> {
    use ring::signature::KeyPair as _;
    // The payload must be a valid manifest before it is ever signed: a
    // producer typo must not become a validly signed invalid artifact.
    parse_update_manifest(manifest_json)?;
    let seed = decode_hex(signing_seed_hex)?;
    let seed: [u8; 32] = seed
        .try_into()
        .map_err(|bytes: Vec<u8>| format!("signing seed must be 32 bytes, got {}", bytes.len()))?;
    let key_pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(&seed)
        .map_err(|_| "invalid ed25519 signing seed".to_string())?;
    let _ = key_pair.public_key();
    if key_id.is_empty()
        || key_id.len() > 64
        || !key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err("key id must be 1..=64 ascii alphanumeric or hyphen characters".into());
    }
    let signature = key_pair.sign(manifest_json.as_bytes());
    Ok(SignedUpdateManifest {
        schema_version: SIGNED_UPDATE_MANIFEST_SCHEMA_VERSION,
        manifest_json: manifest_json.to_string(),
        key_id: key_id.to_string(),
        signature_hex: encode_hex(signature.as_ref()),
    })
}

/// Derive the verifying key (public key hex) for a signing seed, so operators
/// can pin it in client trust configuration.
pub fn update_verifying_key_hex(signing_seed_hex: &str) -> Result<String, String> {
    use ring::signature::KeyPair as _;
    let seed = decode_hex(signing_seed_hex)?;
    let seed: [u8; 32] = seed
        .try_into()
        .map_err(|bytes: Vec<u8>| format!("signing seed must be 32 bytes, got {}", bytes.len()))?;
    let key_pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(&seed)
        .map_err(|_| "invalid ed25519 signing seed".to_string())?;
    Ok(encode_hex(key_pair.public_key().as_ref()))
}

/// Verify a signed update manifest against a pinned verifying key. Fails
/// closed: any structural, key-id, or signature mismatch rejects the entire
/// document; there is no partial trust.
pub fn verify_signed_update_manifest(
    signed_json: &str,
    expected_key_id: &str,
    verifying_key_hex: &str,
) -> Result<UpdateManifest, String> {
    if signed_json.len() > 1024 * 1024 {
        return Err("signed update manifest exceeds 1 MiB".into());
    }
    let signed: SignedUpdateManifest = serde_json::from_str(signed_json)
        .map_err(|error| format!("invalid signed update manifest json: {error}"))?;
    if signed.schema_version != SIGNED_UPDATE_MANIFEST_SCHEMA_VERSION {
        return Err(format!(
            "unsupported signed update manifest schema version {}",
            signed.schema_version
        ));
    }
    if signed.key_id != expected_key_id {
        return Err(format!(
            "update manifest signed by unknown key {:?}",
            signed.key_id
        ));
    }
    let verifying_bytes = decode_hex(verifying_key_hex)?;
    let signature_bytes = decode_hex(&signed.signature_hex)?;
    let public_key =
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, verifying_bytes);
    public_key
        .verify(signed.manifest_json.as_bytes(), &signature_bytes)
        .map_err(|_| "update manifest signature verification failed".to_string())?;
    parse_update_manifest(&signed.manifest_json)
}

/// True when the document looks like a signed wrapper rather than a bare
/// manifest. Detection only; verification is the exclusive trust decision.
pub fn is_signed_update_manifest(document: &str) -> bool {
    document.contains("\"manifest_json\"") && document.contains("\"signature_hex\"")
}

fn decode_hex(value: &str) -> Result<Vec<u8>, String> {
    let value = value.trim();
    if !value.len().is_multiple_of(2) || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid hex encoding".into());
    }
    Ok((0..value.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&value[index..index + 2], 16).unwrap())
        .collect())
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Desktop/CLI shared startup notice for interrupted upgrade recovery.
/// Pure logic: reads the update journal and classifies what the operator
/// must be told. Returns None when no recovery state exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateRecoveryNotice {
    /// An interrupted upgrade was detected but no restore has run yet.
    InterruptedUpgrade { version: String },
    /// Restore ran but a locked file (typically the running image) is
    /// outstanding; replacement is scheduled at boot.
    RestartPending {
        version: String,
        boot_scheduled: bool,
    },
}

pub fn update_journal_path_for(base: &std::path::Path) -> std::path::PathBuf {
    base.join("WCleaner").join("update-journal.json")
}

pub fn update_recovery_notice(journal_path: &std::path::Path) -> Option<UpdateRecoveryNotice> {
    let text = std::fs::read_to_string(journal_path).ok()?;
    let journal: serde_json::Value = serde_json::from_str(&text).ok()?;
    let version = journal
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    match journal.get("state").and_then(|v| v.as_str()) {
        Some("restore_deferred") => {
            let boot_scheduled = journal
                .get("pending_boot_replacements")
                .and_then(|v| v.as_array())
                .map(|arr| !arr.is_empty())
                .unwrap_or(false);
            Some(UpdateRecoveryNotice::RestartPending {
                version,
                boot_scheduled,
            })
        }
        Some(_) => Some(UpdateRecoveryNotice::InterruptedUpgrade { version }),
        None => None,
    }
}
