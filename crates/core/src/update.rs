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
    fn nibble(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }
    let value = value.trim();
    let bytes = value.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err("invalid hex encoding".into());
    }
    let mut decoded = Vec::with_capacity(bytes.len() / 2);
    let (pairs, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err("invalid hex encoding".into());
    }
    for pair in pairs {
        let high = nibble(pair[0]).ok_or("invalid hex encoding")?;
        let low = nibble(pair[1]).ok_or("invalid hex encoding")?;
        decoded.push((high << 4) | low);
    }
    Ok(decoded)
}

fn encode_hex(bytes: &[u8]) -> String {
    crate::hex_lower(bytes)
}

/// Bounded, informational record of the newest completed update check. This
/// cache is never update authority: download/apply always re-fetch, re-verify,
/// and re-evaluate the signed manifest and package. It exists so a scheduled
/// background check can leave an offline-visible result for the desktop shell.
pub const UPDATE_CHECK_CACHE_SCHEMA_VERSION: u32 = 1;
pub const UPDATE_CHECK_CACHE_FILE_NAME: &str = "update-check.json";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UpdateCheckCacheOutcome {
    UpdateAvailable,
    AlreadyCurrent,
    NoSuitablePackage,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct UpdateCheckCache {
    pub schema_version: u32,
    pub outcome: UpdateCheckCacheOutcome,
    pub current_version: String,
    pub version: Option<String>,
    pub size_bytes: Option<u64>,
    pub release_notes_url: Option<String>,
    /// SHA-256 of the exact manifest source string. Storing a fingerprint
    /// avoids turning a local developer manifest path into durable state.
    pub manifest_fingerprint: String,
    pub signer_thumbprint: String,
    pub update_key_id: String,
    /// SHA-256 of the normalized lowercase ed25519 verifying key hex used for
    /// the check, or empty for explicitly development-only unsigned checks.
    pub verifying_key_fingerprint: String,
    pub checked_epoch_seconds: u64,
}

pub fn update_source_fingerprint(source: &str) -> String {
    update_pin_fingerprint(source)
}

pub fn update_pin_fingerprint(value: &str) -> String {
    use sha2::Digest as _;
    encode_hex(sha2::Sha256::digest(value.as_bytes()).as_slice())
}

fn valid_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

impl UpdateCheckCache {
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != UPDATE_CHECK_CACHE_SCHEMA_VERSION {
            return Err(format!(
                "unsupported update check cache schema version {}",
                self.schema_version
            ));
        }
        if parse_version(&self.current_version).is_none() {
            return Err("update check cache current version is not numeric dotted form".into());
        }
        if !valid_lower_hex(&self.manifest_fingerprint, 64) {
            return Err(
                "update check cache manifest fingerprint is not lowercase sha256 hex".into(),
            );
        }
        if self.signer_thumbprint.len() != 40
            || !self
                .signer_thumbprint
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(
                "update check cache signer thumbprint is not a 40-character hex sha1".into(),
            );
        }
        if !self.update_key_id.is_empty()
            && (self.update_key_id.len() > 64
                || !self
                    .update_key_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        {
            return Err("update check cache key id is malformed".into());
        }
        if !self.verifying_key_fingerprint.is_empty()
            && !valid_lower_hex(&self.verifying_key_fingerprint, 64)
        {
            return Err(
                "update check cache verifying key fingerprint is not lowercase sha256 hex".into(),
            );
        }
        match self.outcome {
            UpdateCheckCacheOutcome::UpdateAvailable => {
                let version = self
                    .version
                    .as_deref()
                    .ok_or_else(|| "available update cache is missing version".to_string())?;
                let Some(candidate) = parse_version(version) else {
                    return Err("available update cache version is not numeric dotted form".into());
                };
                let current = parse_version(&self.current_version).ok_or_else(|| {
                    "update check cache current version is not numeric dotted form".to_string()
                })?;
                if compare_versions(&candidate, &current) != std::cmp::Ordering::Greater {
                    return Err(
                        "available update cache version is not newer than its current version"
                            .into(),
                    );
                }
                let size = self
                    .size_bytes
                    .ok_or_else(|| "available update cache is missing size".to_string())?;
                if size == 0 || size > 2 * 1024 * 1024 * 1024 {
                    return Err("available update cache size is outside the package binding".into());
                }
                if let Some(notes) = &self.release_notes_url
                    && (!notes.starts_with("https://") || notes.len() > 2048)
                {
                    return Err(
                        "available update cache release notes url is not bounded https".into(),
                    );
                }
            }
            UpdateCheckCacheOutcome::AlreadyCurrent
            | UpdateCheckCacheOutcome::NoSuitablePackage => {
                if self.version.is_some()
                    || self.size_bytes.is_some()
                    || self.release_notes_url.is_some()
                {
                    return Err("non-available update cache carries package details".into());
                }
            }
        }
        Ok(())
    }

    /// True only when the informational check was produced with the exact
    /// manifest source, package signer pin, and manifest key id currently
    /// configured by the operator. A changed trust configuration invalidates
    /// the prompt even though the cache remains harmless local data.
    pub fn matches_pins(
        &self,
        source: &str,
        signer_thumbprint: &str,
        key_id: &str,
        verifying_key: &str,
    ) -> bool {
        let verifying_key_fingerprint = if verifying_key.is_empty() {
            String::new()
        } else {
            update_pin_fingerprint(&verifying_key.to_ascii_lowercase())
        };
        self.manifest_fingerprint == update_source_fingerprint(source)
            && self
                .signer_thumbprint
                .eq_ignore_ascii_case(signer_thumbprint)
            && self.update_key_id == key_id
            && self.verifying_key_fingerprint == verifying_key_fingerprint
    }
}

pub fn update_check_cache_path() -> Option<std::path::PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|base| {
        std::path::Path::new(&base)
            .join("WCleaner")
            .join(UPDATE_CHECK_CACHE_FILE_NAME)
    })
}

/// Persist the informational cache. Replacement is best-effort rather than a
/// transaction because a missing or corrupt cache only hides a prompt; it can
/// never authorize, download, or install an update by itself.
pub fn save_update_check_cache(cache: &UpdateCheckCache) -> Result<(), String> {
    cache.validate()?;
    let path = update_check_cache_path().ok_or("LOCALAPPDATA is unavailable")?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    let document = serde_json::to_string_pretty(cache).map_err(|error| error.to_string())?;
    let temporary = path.with_file_name(format!(
        ".{}.tmp-{}",
        UPDATE_CHECK_CACHE_FILE_NAME,
        std::process::id()
    ));
    std::fs::write(&temporary, document).map_err(|error| error.to_string())?;
    // `rename` replaces an existing regular file atomically on supported
    // Windows filesystems. Never delete the prior cache first: a failed rename
    // must leave the last completed informational check intact.
    std::fs::rename(&temporary, &path).map_err(|error| {
        let _ = std::fs::remove_file(&temporary);
        error.to_string()
    })
}

/// Load a valid informational cache. Missing, oversized, malformed, stale-schema,
/// or internally inconsistent data is hidden rather than partially trusted.
pub fn load_update_check_cache() -> Option<UpdateCheckCache> {
    let path = update_check_cache_path()?;
    let bytes = std::fs::read(path).ok()?;
    if bytes.len() > 64 * 1024 {
        return None;
    }
    let cache: UpdateCheckCache = serde_json::from_slice(&bytes).ok()?;
    cache.validate().ok()?;
    Some(cache)
}

/// Small, read-only projection of authenticated update events. The desktop
/// neither reads the journal/key nor treats this hint as recovery authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateRecoveryNotice {
    ApplyStarted,
    RestoreDeferred,
    RestartScheduled,
}

pub const UPDATE_JOURNAL_FINGERPRINT_MARKER: &str = "UpdateJournalKeyFingerprint";
pub const UPDATE_RECOVERY_NOTICE_MARKER: &str = "UpdateRecoveryNotice";

impl UpdateRecoveryNotice {
    pub fn after_deferred_restore(boot_replacements: bool, boot_deletions: bool) -> Self {
        if boot_replacements || boot_deletions {
            Self::RestartScheduled
        } else {
            Self::RestoreDeferred
        }
    }

    pub fn message_key(self) -> &'static str {
        match self {
            Self::ApplyStarted => "status.update-recovery-recorded",
            Self::RestoreDeferred => "status.update-rollback-manual",
            Self::RestartScheduled => "status.update-rollback-boot",
        }
    }
}

fn valid_recovery_fingerprint(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// An empty value clears the hint without widening the registry delete surface.
fn encode_update_recovery_notice(
    generation: &str,
    notice: Option<UpdateRecoveryNotice>,
) -> Option<String> {
    if !valid_recovery_fingerprint(generation) {
        return None;
    }
    let tag = match notice {
        Some(UpdateRecoveryNotice::ApplyStarted) => "apply_started",
        Some(UpdateRecoveryNotice::RestoreDeferred) => "restore_deferred",
        Some(UpdateRecoveryNotice::RestartScheduled) => "restart_scheduled",
        None => return Some(String::new()),
    };
    Some(format!("{generation}:{tag}"))
}

/// Publish only a bounded hint tied to the current generation. Do not try a
/// write if provenance is stale or unreadable. The stores are not transactional:
/// a newer apply can interleave, and the UI may miss the hint or see old status.
pub fn publish_update_recovery_notice(
    generation: &str,
    notice: Option<UpdateRecoveryNotice>,
    read: impl FnOnce(&str) -> Result<Option<String>, String>,
    write: impl FnOnce(&str, &str) -> Result<(), String>,
) -> Result<(), String> {
    let encoded = encode_update_recovery_notice(generation, notice)
        .ok_or_else(|| "invalid recovery notice generation".to_owned())?;
    if read(UPDATE_JOURNAL_FINGERPRINT_MARKER)?.as_deref() != Some(generation) {
        return Err("update journal generation changed; desktop notice not changed".into());
    }
    write(UPDATE_RECOVERY_NOTICE_MARKER, &encoded)
}

/// Refuse missing, unreadable, stale or malformed marker data. The registry
/// adapter supplies only the product's two fixed machine-scoped values.
pub fn read_update_recovery_notice<E>(
    read: impl Fn(&str) -> Result<Option<String>, E>,
) -> Option<UpdateRecoveryNotice> {
    let marker = read(UPDATE_RECOVERY_NOTICE_MARKER).ok()??;
    let (generation, tag) = marker.split_once(':')?;
    let current_generation = read(UPDATE_JOURNAL_FINGERPRINT_MARKER).ok()??;
    if !valid_recovery_fingerprint(generation) || current_generation != generation {
        return None;
    }
    match tag {
        "apply_started" => Some(UpdateRecoveryNotice::ApplyStarted),
        "restore_deferred" => Some(UpdateRecoveryNotice::RestoreDeferred),
        "restart_scheduled" => Some(UpdateRecoveryNotice::RestartScheduled),
        _ => None,
    }
}

#[cfg(test)]
mod recovery_notice_tests {
    use super::*;

    const CURRENT: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const OLD: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

    fn notice(
        marker: Result<Option<&str>, ()>,
        generation: Result<Option<&str>, ()>,
    ) -> Option<UpdateRecoveryNotice> {
        read_update_recovery_notice(|name| match name {
            UPDATE_RECOVERY_NOTICE_MARKER => marker.map(|value| value.map(str::to_owned)),
            UPDATE_JOURNAL_FINGERPRINT_MARKER => generation.map(|value| value.map(str::to_owned)),
            _ => panic!("unexpected marker"),
        })
    }

    #[test]
    fn fixed_statuses_are_projected_and_an_empty_marker_is_cleared() {
        for state in [
            UpdateRecoveryNotice::ApplyStarted,
            UpdateRecoveryNotice::RestoreDeferred,
            UpdateRecoveryNotice::RestartScheduled,
        ] {
            let encoded = encode_update_recovery_notice(CURRENT, Some(state)).unwrap();
            assert_eq!(notice(Ok(Some(&encoded)), Ok(Some(CURRENT))), Some(state));
            assert!(encoded.len() < 128);
        }
        let cleared = encode_update_recovery_notice(CURRENT, None).unwrap();
        assert!(cleared.is_empty());
        assert_eq!(notice(Ok(Some(&cleared)), Ok(Some(CURRENT))), None);
    }

    #[test]
    fn rejects_stale_missing_and_unreadable_markers() {
        let encoded =
            encode_update_recovery_notice(CURRENT, Some(UpdateRecoveryNotice::ApplyStarted))
                .unwrap();
        assert_eq!(notice(Ok(Some(&encoded)), Ok(Some(OLD))), None);
        assert_eq!(notice(Ok(Some(&encoded)), Ok(None)), None);
        assert_eq!(notice(Ok(Some(&encoded)), Err(())), None);
        assert_eq!(notice(Ok(None), Ok(Some(CURRENT))), None);
        assert_eq!(notice(Err(()), Ok(Some(CURRENT))), None);
    }

    #[test]
    fn rejects_plaintext_arbitrary_tags_and_bad_generations() {
        for raw in [
            r#"{"state":"apply_started","version":"999"}"#.to_owned(),
            format!("{CURRENT}:upgrade_completed"),
            format!("{CURRENT}:restart_scheduled:extra"),
            format!("{CURRENT}:restore_deferred\n"),
            "bad:apply_started".to_owned(),
        ] {
            assert_eq!(notice(Ok(Some(&raw)), Ok(Some(CURRENT))), None);
        }
        assert_eq!(encode_update_recovery_notice("bad", None), None);
        assert_eq!(
            encode_update_recovery_notice(
                &CURRENT.to_ascii_uppercase(),
                Some(UpdateRecoveryNotice::ApplyStarted)
            ),
            None
        );
    }

    #[test]
    fn clearing_requires_current_readable_generation_and_reports_write_failure() {
        for provenance in [Ok(Some(OLD)), Ok(None), Err("cannot read provenance")] {
            assert!(
                publish_update_recovery_notice(
                    CURRENT,
                    None,
                    |key| {
                        assert_eq!(key, UPDATE_JOURNAL_FINGERPRINT_MARKER);
                        provenance
                            .map(|value| value.map(str::to_owned))
                            .map_err(str::to_owned)
                    },
                    |_, _| panic!("must not write on missing, stale, or unreadable provenance"),
                )
                .is_err()
            );
        }
        let result = publish_update_recovery_notice(
            CURRENT,
            None,
            |_| Ok(Some(CURRENT.to_owned())),
            |key, value| {
                assert_eq!(key, UPDATE_RECOVERY_NOTICE_MARKER);
                assert!(value.is_empty());
                Err("write failed".to_owned())
            },
        );
        assert_eq!(result, Err("write failed".to_owned()));
    }

    #[test]
    fn scheduled_deletion_alone_is_enough_for_the_restart_hint() {
        for (replacements, deletions) in [(true, false), (false, true), (true, true)] {
            assert_eq!(
                UpdateRecoveryNotice::after_deferred_restore(replacements, deletions),
                UpdateRecoveryNotice::RestartScheduled
            );
        }
        assert_eq!(
            UpdateRecoveryNotice::after_deferred_restore(false, false),
            UpdateRecoveryNotice::RestoreDeferred
        );
    }
}
