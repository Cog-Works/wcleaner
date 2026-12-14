use std::collections::BTreeSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use wcleaner_catalog::{
    BundleDescriptor, CATALOG_SCHEMA_VERSION, CatalogBundle, CatalogIndexPayload, CatalogRecord,
    CatalogSigningKey, MAX_CATALOG_TRACE_RECORDS, SignedCatalogIndex, descriptor_for_bundle_bytes,
    encode_bundle_compressed, sign_index_payload, validate_bundle,
};
use wcleaner_tracing::{NormalizedTrace, TraceArchitecture, validate_normalized_trace};

pub const PIPELINE_SCHEMA_VERSION: u32 = 1;
pub const REQUIRED_TARGET_COUNT: usize = 25;

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LicenseModel {
    Commercial,
    Subscription,
    Freeware,
    OpenSource,
    Trial,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CaptureVariant {
    pub version: String,
    pub locale: String,
    pub architecture: TraceArchitecture,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CatalogTarget {
    pub target_id: String,
    pub product_name: String,
    pub publisher: String,
    pub category: String,
    pub license_model: LicenseModel,
    pub capture_variants: Vec<CaptureVariant>,
    pub rationale: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CatalogTargetMatrix {
    pub schema_version: u32,
    pub targets: Vec<CatalogTarget>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvidenceArtifact {
    InstallerInput,
    RawTraceCapture,
    NormalizedTrace,
    RedactionReview,
    ReplayLog,
    CleanupReport,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EvidenceReference {
    pub artifact: EvidenceArtifact,
    pub sha256: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VmBuild {
    pub name: String,
    pub os_product: String,
    pub os_version: String,
    pub os_build: u32,
    pub architecture: TraceArchitecture,
    pub image_sha256: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CaptureDetails {
    pub captured_epoch_seconds: u64,
    pub variant: CaptureVariant,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReviewDetails {
    pub reviewer_id: String,
    pub reviewed_epoch_seconds: u64,
    pub approved: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReplayStatus {
    Passed,
    Failed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CleanupStatus {
    Complete,
    ResidualsFound,
    Failed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReplayDetails {
    pub independent_clean_room_vm: bool,
    pub replayed_epoch_seconds: u64,
    pub status: ReplayStatus,
    pub cleanup_status: CleanupStatus,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CatalogRecordProvenance {
    pub vm_build: VmBuild,
    pub capture: CaptureDetails,
    pub review: ReviewDetails,
    pub replay: ReplayDetails,
    pub evidence: Vec<EvidenceReference>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CatalogProductionRecord {
    pub record_id: String,
    pub target_id: Option<String>,
    pub product_id: String,
    pub display_name: String,
    pub version: String,
    pub locale: String,
    pub architecture: TraceArchitecture,
    pub normalized_trace: NormalizedTrace,
    pub provenance: CatalogRecordProvenance,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CatalogProductionManifest {
    pub schema_version: u32,
    pub corpus_id: String,
    pub index_version: u64,
    pub generated_epoch_seconds: u64,
    pub expires_epoch_seconds: u64,
    pub records: Vec<CatalogProductionRecord>,
    #[serde(default)]
    pub revoked_record_ids: BTreeSet<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PublishedStaticCatalog {
    pub index_version: u64,
    pub bundle_id: String,
    pub bundle_sha256: String,
    pub record_count: usize,
    pub index_path: PathBuf,
    pub bundle_path: PathBuf,
}

#[derive(Debug, Error)]
pub enum PipelineError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Catalog(#[from] wcleaner_catalog::CatalogError),
    #[error("invalid production manifest: {0}")]
    InvalidManifest(String),
    #[error("invalid catalog target matrix: {0}")]
    InvalidTargetMatrix(String),
    #[error("invalid catalog production record {record_id}: {detail}")]
    InvalidRecord { record_id: String, detail: String },
    #[error("immutable catalog object already exists with different content: {0}")]
    ImmutableConflict(String),
}

pub fn validate_target_matrix(matrix: &CatalogTargetMatrix) -> Result<(), PipelineError> {
    let invalid = |detail: &str| PipelineError::InvalidTargetMatrix(detail.to_string());
    if matrix.schema_version != PIPELINE_SCHEMA_VERSION {
        return Err(invalid("unsupported target matrix schema"));
    }
    if matrix.targets.len() != REQUIRED_TARGET_COUNT {
        return Err(invalid("target matrix must contain exactly 25 targets"));
    }
    let mut target_ids = BTreeSet::new();
    let mut categories = BTreeSet::new();
    let mut license_models = BTreeSet::new();
    for target in &matrix.targets {
        if !target_ids.insert(target.target_id.clone()) {
            return Err(invalid("duplicate target id"));
        }
        if !safe_identifier(&target.target_id)
            || target.product_name.trim().is_empty()
            || target.publisher.trim().is_empty()
            || target.category.trim().is_empty()
            || target.rationale.trim().is_empty()
        {
            return Err(invalid("target identity and rationale must be non-empty"));
        }
        categories.insert(target.category.clone());
        license_models.insert(target.license_model.clone());
        let mut variants = BTreeSet::new();
        for variant in &target.capture_variants {
            if variant.version.trim().is_empty() || variant.locale.trim().is_empty() {
                return Err(invalid("capture variants require version and locale"));
            }
            variants.insert(format!(
                "{}|{}|{:?}",
                variant.version, variant.locale, variant.architecture
            ));
        }
        if variants.is_empty() || variants.len() != target.capture_variants.len() {
            return Err(invalid("capture variants must be present and unique"));
        }
    }
    if categories.len() < 5 {
        return Err(invalid("target matrix must span at least five categories"));
    }
    if license_models.len() < 2 {
        return Err(invalid("target matrix must span multiple license models"));
    }
    reject_sensitive_json(matrix).map_err(PipelineError::InvalidTargetMatrix)?;
    Ok(())
}

pub fn validate_manifest(manifest: &CatalogProductionManifest) -> Result<(), PipelineError> {
    if manifest.schema_version != PIPELINE_SCHEMA_VERSION {
        return Err(PipelineError::InvalidManifest(
            "unsupported production manifest schema".into(),
        ));
    }
    if manifest.corpus_id.trim().is_empty() || !safe_identifier(&manifest.corpus_id) {
        return Err(PipelineError::InvalidManifest(
            "corpus id must be a non-empty safe identifier".into(),
        ));
    }
    if manifest.index_version == 0 {
        return Err(PipelineError::InvalidManifest(
            "index version must be positive".into(),
        ));
    }
    if manifest.expires_epoch_seconds <= manifest.generated_epoch_seconds {
        return Err(PipelineError::InvalidManifest(
            "index expiration must be after generation time".into(),
        ));
    }
    if manifest.records.is_empty() {
        return Err(PipelineError::InvalidManifest(
            "production manifest contains no records".into(),
        ));
    }
    if manifest
        .revoked_record_ids
        .iter()
        .any(|record_id| !safe_identifier(record_id))
    {
        return Err(PipelineError::InvalidManifest(
            "revoked record ids must be safe identifiers".into(),
        ));
    }
    let mut record_ids = BTreeSet::new();
    for record in &manifest.records {
        if !record_ids.insert(record.record_id.clone()) {
            return Err(PipelineError::InvalidManifest(
                "duplicate catalog record id".into(),
            ));
        }
        validate_record(record)?;
    }
    reject_sensitive_json(manifest).map_err(PipelineError::InvalidManifest)?;
    Ok(())
}

pub fn validate_record(record: &CatalogProductionRecord) -> Result<(), PipelineError> {
    let invalid = |detail: &str| PipelineError::InvalidRecord {
        record_id: record.record_id.clone(),
        detail: detail.into(),
    };
    if !safe_identifier(&record.record_id)
        || record.product_id.trim().is_empty()
        || record.display_name.trim().is_empty()
        || record.version.trim().is_empty()
        || record.locale.trim().is_empty()
    {
        return Err(invalid(
            "record and product identity fields must be non-empty",
        ));
    }
    if let Some(target_id) = &record.target_id
        && !safe_identifier(target_id)
    {
        return Err(invalid("target id must be a safe identifier"));
    }
    let provenance = &record.provenance;
    if record.architecture != record.normalized_trace.architecture
        || record.architecture != provenance.capture.variant.architecture
        || record.architecture != provenance.vm_build.architecture
    {
        return Err(invalid(
            "record, trace, capture variant, and VM architectures must match",
        ));
    }
    if record.version != provenance.capture.variant.version
        || record.locale != provenance.capture.variant.locale
    {
        return Err(invalid(
            "record version and locale must match the capture variant",
        ));
    }
    if provenance.vm_build.name.trim().is_empty()
        || provenance.vm_build.os_product.trim().is_empty()
        || provenance.vm_build.os_version.trim().is_empty()
        || !is_sha256_hex(&provenance.vm_build.image_sha256)
    {
        return Err(invalid("VM build provenance is incomplete"));
    }
    if provenance.review.reviewer_id.trim().is_empty()
        || !safe_identifier(&provenance.review.reviewer_id)
    {
        return Err(invalid(
            "reviewer identity must be a role or pseudonymous id",
        ));
    }
    if !provenance.review.approved {
        return Err(invalid("redaction review is not approved"));
    }
    if !provenance.replay.independent_clean_room_vm {
        return Err(invalid(
            "independent replay did not use a separate clean-room VM",
        ));
    }
    if provenance.replay.status != ReplayStatus::Passed {
        return Err(invalid("independent replay did not pass"));
    }
    if provenance.replay.cleanup_status != CleanupStatus::Complete {
        return Err(invalid("cleanup verification is incomplete"));
    }
    if provenance.capture.captured_epoch_seconds > provenance.review.reviewed_epoch_seconds
        || provenance.capture.captured_epoch_seconds > provenance.replay.replayed_epoch_seconds
    {
        return Err(invalid(
            "capture, review, and replay timestamps are inconsistent",
        ));
    }

    let required = [
        EvidenceArtifact::InstallerInput,
        EvidenceArtifact::RawTraceCapture,
        EvidenceArtifact::NormalizedTrace,
        EvidenceArtifact::RedactionReview,
        EvidenceArtifact::ReplayLog,
        EvidenceArtifact::CleanupReport,
    ];
    let mut seen = BTreeSet::new();
    for evidence in &provenance.evidence {
        if !seen.insert(evidence.artifact) {
            return Err(invalid("duplicate evidence artifact"));
        }
        if !is_sha256_hex(&evidence.sha256) {
            return Err(invalid("evidence references must be SHA-256 hex digests"));
        }
    }
    for artifact in required {
        if !seen.contains(&artifact) {
            return Err(invalid("required provenance evidence is missing"));
        }
    }
    validate_normalized_trace(&record.normalized_trace, MAX_CATALOG_TRACE_RECORDS).map_err(
        |error| PipelineError::InvalidRecord {
            record_id: record.record_id.clone(),
            detail: error.to_string(),
        },
    )?;
    let normalized_hash = provenance
        .evidence
        .iter()
        .find(|evidence| evidence.artifact == EvidenceArtifact::NormalizedTrace)
        .expect("required evidence checked")
        .sha256
        .clone();
    if normalized_hash != normalized_trace_sha256(&record.normalized_trace)? {
        return Err(invalid(
            "normalized trace evidence hash does not match the embedded trace",
        ));
    }
    reject_sensitive_json(record).map_err(|detail| PipelineError::InvalidRecord {
        record_id: record.record_id.clone(),
        detail,
    })?;
    Ok(())
}

pub fn normalized_trace_sha256(trace: &NormalizedTrace) -> Result<String, PipelineError> {
    Ok(sha256_hex(&serde_json::to_vec(trace)?))
}

pub fn publish_static_catalog(
    manifest: &CatalogProductionManifest,
    output_root: impl AsRef<Path>,
    key_id: impl Into<String>,
    signing_key: &CatalogSigningKey,
) -> Result<PublishedStaticCatalog, PipelineError> {
    publish_static_catalog_with_compression(manifest, output_root, key_id, signing_key, false)
}

pub fn publish_static_catalog_with_compression(
    manifest: &CatalogProductionManifest,
    output_root: impl AsRef<Path>,
    key_id: impl Into<String>,
    signing_key: &CatalogSigningKey,
    compress_bundle: bool,
) -> Result<PublishedStaticCatalog, PipelineError> {
    validate_manifest(manifest)?;
    let mut records = manifest
        .records
        .iter()
        .map(|record| CatalogRecord {
            record_id: record.record_id.clone(),
            product_id: record.product_id.clone(),
            display_name: record.display_name.clone(),
            version: record.version.clone(),
            locale: record.locale.clone(),
            architecture: record.architecture.clone(),
            normalized_trace: record.normalized_trace.clone(),
        })
        .collect::<Vec<_>>();
    records.sort_by(|left, right| left.record_id.cmp(&right.record_id));
    let bundle_id = format!(
        "catalog-{}",
        &sha256_hex(&serde_json::to_vec(&records)?)[..16]
    );
    let bundle = CatalogBundle {
        schema_version: CATALOG_SCHEMA_VERSION,
        bundle_id,
        created_epoch_seconds: manifest.generated_epoch_seconds,
        records,
    };
    validate_bundle(&bundle)?;
    let bundle_bytes = if compress_bundle {
        encode_bundle_compressed(&bundle)?
    } else {
        serde_json::to_vec_pretty(&bundle)?
    };
    let descriptor = descriptor_for_bundle_bytes(&bundle.bundle_id, &bundle_bytes)?;
    let index = sign_index_payload(
        CatalogIndexPayload {
            schema_version: CATALOG_SCHEMA_VERSION,
            index_version: manifest.index_version,
            generated_epoch_seconds: manifest.generated_epoch_seconds,
            expires_epoch_seconds: manifest.expires_epoch_seconds,
            minimum_reader_schema_version: CATALOG_SCHEMA_VERSION,
            bundles: vec![descriptor.clone()],
            revoked_record_ids: manifest.revoked_record_ids.clone(),
        },
        key_id,
        signing_key,
    )?;
    write_signed_index(
        output_root.as_ref(),
        &index,
        &bundle,
        &bundle_bytes,
        &descriptor,
    )
}

fn write_signed_index(
    output_root: &Path,
    index: &SignedCatalogIndex,
    bundle: &CatalogBundle,
    bundle_bytes: &[u8],
    descriptor: &BundleDescriptor,
) -> Result<PublishedStaticCatalog, PipelineError> {
    let bundle_path = output_root
        .join("bundles")
        .join(descriptor.object_file_name());
    write_immutable(&bundle_path, bundle_bytes)?;
    let index_bytes = serde_json::to_vec_pretty(index)?;
    let index_path = output_root.join("index.json");
    write_atomic(&index_path, &index_bytes)?;
    Ok(PublishedStaticCatalog {
        index_version: index.payload.index_version,
        bundle_id: bundle.bundle_id.clone(),
        bundle_sha256: descriptor.sha256.clone(),
        record_count: bundle.records.len(),
        index_path,
        bundle_path,
    })
}

fn write_immutable(path: &Path, bytes: &[u8]) -> Result<(), PipelineError> {
    if path.exists() {
        if std::fs::read(path)? == bytes {
            return Ok(());
        }
        return Err(PipelineError::ImmutableConflict(path.display().to_string()));
    }
    write_atomic(path, bytes)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), PipelineError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("catalog-object");
    let temporary = path.with_file_name(format!("{file_name}.tmp-{}", std::process::id()));
    write_durable_file(&temporary, bytes)?;
    match std::fs::rename(&temporary, path) {
        Ok(()) => {
            sync_parent_directory(path)?;
            Ok(())
        }
        Err(error) => {
            let _ = std::fs::remove_file(&temporary);
            Err(error.into())
        }
    }
}

fn write_durable_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_WRITE_THROUGH;
        options.custom_flags(FILE_FLAG_WRITE_THROUGH);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn sync_parent_directory(path: &Path) -> std::io::Result<()> {
    let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    else {
        return Ok(());
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
        let directory = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(parent)?;
        directory.sync_all()
    }
    #[cfg(not(windows))]
    {
        std::fs::File::open(parent)?.sync_all()
    }
}

fn reject_sensitive_json<T: Serialize>(value: &T) -> Result<(), String> {
    let value = serde_json::to_value(value).map_err(|error| error.to_string())?;
    reject_sensitive_value(&value)
}

fn reject_sensitive_value(value: &serde_json::Value) -> Result<(), String> {
    match value {
        serde_json::Value::String(text) => reject_sensitive_text(text),
        serde_json::Value::Array(values) => {
            for value in values {
                reject_sensitive_value(value)?;
            }
            Ok(())
        }
        serde_json::Value::Object(values) => {
            for (key, value) in values {
                reject_sensitive_text(key)?;
                reject_sensitive_value(value)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn reject_sensitive_text(text: &str) -> Result<(), String> {
    let lower = text.to_ascii_lowercase();
    if contains_unredacted_user_profile(&lower) {
        return Err("unredacted user profile path".into());
    }
    if lower.contains("s-1-5-21-") {
        return Err("unredacted user security identifier".into());
    }
    if [
        "password=",
        "passphrase=",
        "token=",
        "api_key=",
        "apikey=",
        "secret=",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
    {
        return Err("possible credential material".into());
    }
    if lower.contains("data:") && lower.contains(";base64,") {
        return Err("embedded base64 payload".into());
    }
    if contains_email(&lower) {
        return Err("email address or personal identifier".into());
    }
    if contains_long_base64_token(text) {
        return Err("embedded base64 payload".into());
    }
    Ok(())
}

fn contains_unredacted_user_profile(lower: &str) -> bool {
    let normalized = lower.replace('/', "\\");
    let bytes = normalized.as_bytes();
    bytes.iter().enumerate().any(|(index, _)| {
        index + 10 <= bytes.len()
            && bytes[index].is_ascii_lowercase()
            && bytes[index + 1] == b':'
            && bytes[index + 2..].starts_with(b"\\users\\")
    })
}

fn contains_email(lower: &str) -> bool {
    lower
        .split(|character: char| {
            character.is_whitespace() || matches!(character, '"' | '\'' | '<' | '>' | ',' | ';')
        })
        .any(|token| {
            let token = token.trim_matches(|character: char| {
                matches!(character, '(' | ')' | '[' | ']' | '{' | '}' | '.' | ':')
            });
            let Some((local, domain)) = token.split_once('@') else {
                return false;
            };
            !local.is_empty()
                && domain.contains('.')
                && domain.chars().all(|character| {
                    character.is_ascii_alphanumeric() || matches!(character, '.' | '-')
                })
        })
}

fn contains_long_base64_token(text: &str) -> bool {
    text.split(|character: char| {
        !(character.is_ascii_alphanumeric() || matches!(character, '+' | '/' | '='))
    })
    .any(|token| token.len() > 256)
}

fn safe_identifier(value: &str) -> bool {
    !value.trim().is_empty()
        && value.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
        })
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .chars()
            .all(|character| character.is_ascii_hexdigit() && !character.is_ascii_uppercase())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    use wcleaner_catalog::{
        CatalogCache, CatalogFreshness, StalePolicy, TrustedKeys, signing_key_from_seed_hex,
        trusted_key_from_hex, validate_index,
    };
    use wcleaner_core::Confidence;
    use wcleaner_tracing::{
        NormalizedOperation, NormalizedTarget, NormalizedTraceRecord, ReplayDisposition,
        ReplaySummary, ScopedPath, TraceBeforeState, TraceOs, TracePathScope,
    };

    fn encode_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn signing_key() -> CatalogSigningKey {
        signing_key_from_seed_hex(&encode_hex(&[9u8; 32])).unwrap()
    }

    fn trusted_keys() -> TrustedKeys {
        let verifying = signing_key().verifying_key_bytes();
        TrustedKeys::new(vec![
            trusted_key_from_hex("catalog-2026", &encode_hex(&verifying), 0, None).unwrap(),
        ])
    }

    fn refresh_normalized_trace_evidence(record: &mut CatalogProductionRecord) {
        let sha256 = normalized_trace_sha256(&record.normalized_trace).unwrap();
        record
            .provenance
            .evidence
            .iter_mut()
            .find(|evidence| evidence.artifact == EvidenceArtifact::NormalizedTrace)
            .unwrap()
            .sha256 = sha256;
    }

    fn install_static_output(
        root: &Path,
        cache: &CatalogCache,
        keys: &TrustedKeys,
        now_epoch_seconds: u64,
    ) {
        let index: SignedCatalogIndex =
            serde_json::from_slice(&std::fs::read(root.join("index.json")).unwrap()).unwrap();
        for descriptor in &index.payload.bundles {
            let bytes = std::fs::read(
                root.join("bundles")
                    .join(format!("{}.json", descriptor.sha256)),
            )
            .unwrap();
            cache.install_bundle_download(descriptor, &bytes).unwrap();
        }
        cache
            .install_signed_index(&index, keys, now_epoch_seconds)
            .unwrap();
    }

    fn normalized_trace() -> NormalizedTrace {
        NormalizedTrace {
            schema_version: 1,
            trace_id: "trace-fixture".into(),
            architecture: TraceArchitecture::X64,
            os: TraceOs {
                product: "Windows Server 2022".into(),
                version: "10.0".into(),
                build: 20348,
            },
            records: vec![NormalizedTraceRecord {
                sequence: 1,
                operation: NormalizedOperation::Create,
                target: NormalizedTarget::File {
                    path: ScopedPath {
                        scope: TracePathScope::ProgramFiles,
                        placeholder: "<ProgramFiles>".into(),
                        relative_path: "Fixture/app.exe".into(),
                    },
                    is_dir: false,
                },
                before_state: Some(TraceBeforeState::Absent),
                ownership_confidence: Confidence::High,
                shared_resource: false,
                metadata: BTreeMap::new(),
                disposition: ReplayDisposition::Automatic,
                review_reasons: vec![],
            }],
            replay: ReplaySummary {
                automatic: 1,
                requires_review: 0,
                blocked: 0,
                can_auto_apply: true,
            },
        }
    }

    fn evidence(normalized_trace: &NormalizedTrace) -> Vec<EvidenceReference> {
        [
            EvidenceArtifact::InstallerInput,
            EvidenceArtifact::RawTraceCapture,
            EvidenceArtifact::RedactionReview,
            EvidenceArtifact::ReplayLog,
            EvidenceArtifact::CleanupReport,
        ]
        .into_iter()
        .map(|artifact| EvidenceReference {
            artifact,
            sha256: "a".repeat(64),
        })
        .chain([EvidenceReference {
            artifact: EvidenceArtifact::NormalizedTrace,
            sha256: normalized_trace_sha256(normalized_trace).unwrap(),
        }])
        .collect()
    }

    fn production_record() -> CatalogProductionRecord {
        let normalized_trace = normalized_trace();
        CatalogProductionRecord {
            record_id: "fixture-1-0-0-en-us-x64".into(),
            target_id: Some("fixture-app".into()),
            product_id: "{FIXTURE}".into(),
            display_name: "Fixture App".into(),
            version: "1.0.0".into(),
            locale: "en-US".into(),
            architecture: TraceArchitecture::X64,
            normalized_trace: normalized_trace.clone(),
            provenance: CatalogRecordProvenance {
                vm_build: VmBuild {
                    name: "wc-catalog-win2022-x64-base".into(),
                    os_product: "Windows Server 2022".into(),
                    os_version: "10.0".into(),
                    os_build: 20348,
                    architecture: TraceArchitecture::X64,
                    image_sha256: "b".repeat(64),
                },
                capture: CaptureDetails {
                    captured_epoch_seconds: 100,
                    variant: CaptureVariant {
                        version: "1.0.0".into(),
                        locale: "en-US".into(),
                        architecture: TraceArchitecture::X64,
                    },
                },
                review: ReviewDetails {
                    reviewer_id: "catalog-reviewer-01".into(),
                    reviewed_epoch_seconds: 110,
                    approved: true,
                },
                replay: ReplayDetails {
                    independent_clean_room_vm: true,
                    replayed_epoch_seconds: 120,
                    status: ReplayStatus::Passed,
                    cleanup_status: CleanupStatus::Complete,
                },
                evidence: evidence(&normalized_trace),
            },
        }
    }

    fn manifest(records: Vec<CatalogProductionRecord>) -> CatalogProductionManifest {
        CatalogProductionManifest {
            schema_version: PIPELINE_SCHEMA_VERSION,
            corpus_id: "catalog-fixture".into(),
            index_version: 1,
            generated_epoch_seconds: 200,
            expires_epoch_seconds: 400,
            records,
            revoked_record_ids: BTreeSet::new(),
        }
    }

    #[test]
    fn valid_manifest_publishes_signed_static_catalog() {
        let temp = tempfile::tempdir().unwrap();
        let key = signing_key();
        let published = publish_static_catalog(
            &manifest(vec![production_record()]),
            temp.path(),
            "catalog-2026",
            &key,
        )
        .unwrap();
        assert!(published.index_path.is_file());
        assert!(published.bundle_path.is_file());
        assert_eq!(published.record_count, 1);
        let index: SignedCatalogIndex =
            serde_json::from_slice(&std::fs::read(&published.index_path).unwrap()).unwrap();
        let verifying = key.verifying_key_bytes();
        let keys = TrustedKeys::new(vec![
            trusted_key_from_hex("catalog-2026", &encode_hex(&verifying), 0, None).unwrap(),
        ]);
        let validated = validate_index(&index, &keys, 250, StalePolicy::Reject).unwrap();
        assert_eq!(validated.payload.bundles[0].sha256, published.bundle_sha256);
    }

    #[test]
    fn compressed_manifest_bundle_publishes_and_loads_offline() {
        let temp = tempfile::tempdir().unwrap();
        let key = signing_key();
        let published = publish_static_catalog_with_compression(
            &manifest(vec![production_record()]),
            temp.path(),
            "catalog-2026",
            &key,
            true,
        )
        .unwrap();
        let bundle_bytes = std::fs::read(&published.bundle_path).unwrap();
        assert!(bundle_bytes.starts_with(&[0x1f, 0x8b]));
        let index: SignedCatalogIndex =
            serde_json::from_slice(&std::fs::read(&published.index_path).unwrap()).unwrap();
        let verifying = key.verifying_key_bytes();
        let keys = TrustedKeys::new(vec![
            trusted_key_from_hex("catalog-2026", &encode_hex(&verifying), 0, None).unwrap(),
        ]);
        let cache_temp = tempfile::tempdir().unwrap();
        let cache = CatalogCache::new(cache_temp.path());
        cache
            .install_bundle_download(&index.payload.bundles[0], &bundle_bytes)
            .unwrap();
        cache.install_signed_index(&index, &keys, 250).unwrap();
        let cached = cache.load_last_known_good(&keys, 250).unwrap();
        assert_eq!(cached.records.len(), 1);
    }

    #[test]
    fn republishing_replaces_the_index_but_reuses_identical_immutable_bundles() {
        let temp = tempfile::tempdir().unwrap();
        let key = signing_key();
        let first_manifest = manifest(vec![production_record()]);
        let first =
            publish_static_catalog(&first_manifest, temp.path(), "catalog-2026", &key).unwrap();
        let mut second_manifest = first_manifest.clone();
        second_manifest.index_version = 2;
        let second =
            publish_static_catalog(&second_manifest, temp.path(), "catalog-2026", &key).unwrap();
        assert_eq!(first.bundle_path, second.bundle_path);
        assert!(second.index_path.is_file());
    }

    #[test]
    fn static_publish_and_revocation_drill_filters_revoked_records_offline() {
        let publish_temp = tempfile::tempdir().unwrap();
        let cache_temp = tempfile::tempdir().unwrap();
        let key = signing_key();
        let keys = trusted_keys();
        let cache = CatalogCache::new(cache_temp.path());

        let first = production_record();
        let mut second = production_record();
        second.record_id = "fixture-1-0-0-en-us-x64-second".into();
        second.normalized_trace.trace_id = "trace-fixture-second".into();
        refresh_normalized_trace_evidence(&mut second);

        let initial_manifest = manifest(vec![first.clone(), second.clone()]);
        publish_static_catalog(&initial_manifest, publish_temp.path(), "catalog-2026", &key)
            .unwrap();
        install_static_output(publish_temp.path(), &cache, &keys, 250);
        let cached = cache.load_last_known_good(&keys, 250).unwrap();
        assert_eq!(cached.records.len(), 2);

        let mut revoked_manifest = initial_manifest;
        revoked_manifest.index_version = 2;
        revoked_manifest.generated_epoch_seconds = 210;
        revoked_manifest.expires_epoch_seconds = 410;
        revoked_manifest
            .revoked_record_ids
            .insert(second.record_id.clone());
        publish_static_catalog(&revoked_manifest, publish_temp.path(), "catalog-2026", &key)
            .unwrap();
        install_static_output(publish_temp.path(), &cache, &keys, 260);

        let disconnected = cache.load_last_known_good(&keys, 450).unwrap();
        assert_eq!(disconnected.freshness, CatalogFreshness::Stale);
        assert_eq!(disconnected.records.len(), 1);
        assert_eq!(disconnected.records[0].record_id, first.record_id);
        assert!(
            disconnected
                .records
                .iter()
                .all(|record| record.record_id != second.record_id)
        );
    }

    #[test]
    fn failed_or_unapproved_replay_evidence_is_rejected() {
        let mut record = production_record();
        record.provenance.replay.cleanup_status = CleanupStatus::ResidualsFound;
        assert!(matches!(
            validate_record(&record),
            Err(PipelineError::InvalidRecord { .. })
        ));
        let mut record = production_record();
        record.provenance.review.approved = false;
        assert!(matches!(
            validate_record(&record),
            Err(PipelineError::InvalidRecord { .. })
        ));
    }

    #[test]
    fn missing_or_mismatched_normalized_trace_evidence_is_rejected() {
        let mut record = production_record();
        record
            .provenance
            .evidence
            .retain(|evidence| evidence.artifact != EvidenceArtifact::CleanupReport);
        assert!(matches!(
            validate_record(&record),
            Err(PipelineError::InvalidRecord { .. })
        ));

        let mut record = production_record();
        record
            .provenance
            .evidence
            .iter_mut()
            .find(|evidence| evidence.artifact == EvidenceArtifact::NormalizedTrace)
            .unwrap()
            .sha256 = "c".repeat(64);
        assert!(matches!(
            validate_record(&record),
            Err(PipelineError::InvalidRecord { .. })
        ));
    }

    #[test]
    fn malformed_normalized_trace_is_rejected_before_publication() {
        let mut record = production_record();
        let NormalizedTarget::File { path, .. } = &mut record.normalized_trace.records[0].target
        else {
            panic!("fixture target must be a file");
        };
        path.relative_path = r"Fixture\app.exe".into();
        refresh_normalized_trace_evidence(&mut record);
        assert!(matches!(
            validate_record(&record),
            Err(PipelineError::InvalidRecord { .. })
        ));
        assert!(matches!(
            validate_manifest(&manifest(vec![record])),
            Err(PipelineError::InvalidRecord { .. })
        ));
    }

    #[test]
    fn personal_identifiers_and_embedded_payloads_are_rejected() {
        let mut record = production_record();
        record.normalized_trace.records[0]
            .metadata
            .insert("operator".into(), "ada@example.com".into());
        assert!(matches!(
            validate_record(&record),
            Err(PipelineError::InvalidRecord { .. })
        ));

        let mut record = production_record();
        record.normalized_trace.records[0].metadata.insert(
            "payload".into(),
            "data:application/octet-stream;base64,AAAA".into(),
        );
        assert!(matches!(
            validate_record(&record),
            Err(PipelineError::InvalidRecord { .. })
        ));

        let mut record = production_record();
        record.normalized_trace.records[0]
            .metadata
            .insert("operator_home".into(), r"C:\Users\Ada".into());
        assert!(matches!(
            validate_record(&record),
            Err(PipelineError::InvalidRecord { .. })
        ));
    }

    #[test]
    fn checked_in_target_matrix_is_valid() {
        let matrix: CatalogTargetMatrix =
            serde_json::from_str(include_str!("../../../catalog/target-matrix.json")).unwrap();
        validate_target_matrix(&matrix).unwrap();
    }

    #[test]
    fn target_matrix_requires_twenty_five_diverse_targets() {
        let targets = (0..REQUIRED_TARGET_COUNT)
            .map(|index| CatalogTarget {
                target_id: format!("target-{index}"),
                product_name: format!("Target {index}"),
                publisher: "Fixture Publisher".into(),
                category: format!("category-{}", index % 5),
                license_model: if index % 2 == 0 {
                    LicenseModel::OpenSource
                } else {
                    LicenseModel::Commercial
                },
                capture_variants: vec![CaptureVariant {
                    version: "1.0.0".into(),
                    locale: "en-US".into(),
                    architecture: TraceArchitecture::X64,
                }],
                rationale: "represents a common installer family".into(),
            })
            .collect();
        let matrix = CatalogTargetMatrix {
            schema_version: PIPELINE_SCHEMA_VERSION,
            targets,
        };
        validate_target_matrix(&matrix).unwrap();
        let mut short = matrix.clone();
        short.targets.pop();
        assert!(matches!(
            validate_target_matrix(&short),
            Err(PipelineError::InvalidTargetMatrix(_))
        ));
    }
}
