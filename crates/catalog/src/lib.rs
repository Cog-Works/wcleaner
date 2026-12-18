use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

use flate2::Compression;
use flate2::bufread::GzDecoder;
use flate2::write::GzEncoder;
use fs2::FileExt as _;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use sha2::Digest as _;
use thiserror::Error;
use wcleaner_tracing::{
    NormalizedTrace, ReplayDisposition, TRACE_SCHEMA_VERSION, TraceArchitecture,
    validate_normalized_trace,
};

pub const CATALOG_SCHEMA_VERSION: u32 = 1;
pub const TRUSTED_KEY_STORE_SCHEMA_VERSION: u32 = 1;
pub const MAX_DECOMPRESSED_BUNDLE_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_CATALOG_TRACE_RECORDS: usize = 100_000;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CaptureVariant {
    pub version: String,
    pub locale: String,
    pub architecture: TraceArchitecture,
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
pub struct CatalogRecord {
    pub record_id: String,
    pub product_id: String,
    pub display_name: String,
    pub version: String,
    pub locale: String,
    pub architecture: TraceArchitecture,
    pub normalized_trace: NormalizedTrace,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<CatalogRecordProvenance>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CatalogBundle {
    pub schema_version: u32,
    pub bundle_id: String,
    pub created_epoch_seconds: u64,
    pub records: Vec<CatalogRecord>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BundleCompression {
    #[default]
    None,
    Gzip,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BundleDescriptor {
    pub bundle_id: String,
    pub sha256: String,
    pub bytes: u64,
    pub record_count: usize,
    #[serde(default)]
    pub compression: BundleCompression,
}

impl BundleDescriptor {
    pub fn object_file_name(&self) -> String {
        let extension = match self.compression {
            BundleCompression::None => "json",
            BundleCompression::Gzip => "json.gz",
        };
        format!("{}.{extension}", self.sha256)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CatalogIndexPayload {
    pub schema_version: u32,
    pub index_version: u64,
    pub generated_epoch_seconds: u64,
    pub expires_epoch_seconds: u64,
    pub minimum_reader_schema_version: u32,
    pub bundles: Vec<BundleDescriptor>,
    pub revoked_record_ids: BTreeSet<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SignedCatalogIndex {
    pub payload: CatalogIndexPayload,
    pub key_id: String,
    pub signature_hex: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum CatalogFreshness {
    Fresh,
    Stale,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StalePolicy {
    Reject,
    AllowMarked,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedIndex {
    pub payload: CatalogIndexPayload,
    pub freshness: CatalogFreshness,
}

pub struct CatalogSigningKey {
    key_pair: Ed25519KeyPair,
}

impl CatalogSigningKey {
    pub fn verifying_key_bytes(&self) -> Vec<u8> {
        self.key_pair.public_key().as_ref().to_vec()
    }
}

#[derive(Clone, Debug)]
pub struct TrustedKey {
    pub key_id: String,
    pub verifying_key: Vec<u8>,
    pub valid_from_epoch_seconds: u64,
    pub valid_until_epoch_seconds: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TrustedKeyPin {
    pub key_id: String,
    pub verifying_key_hex: String,
    pub valid_from_epoch_seconds: u64,
    pub valid_until_epoch_seconds: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TrustedKeyStore {
    pub schema_version: u32,
    pub keys: Vec<TrustedKeyPin>,
}

#[derive(Clone, Debug, Default)]
pub struct TrustedKeys {
    keys: Vec<TrustedKey>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CachePruneReport {
    pub retained_index_versions: Vec<u64>,
    pub removed_index_files: usize,
    pub removed_bundle_objects: usize,
    #[serde(default)]
    pub removed_partial_downloads: usize,
    pub removed_bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CachedCatalog {
    pub index_version: u64,
    pub freshness: CatalogFreshness,
    pub records: Vec<CatalogRecord>,
    pub revoked_records: Vec<CatalogRecord>,
    pub revoked_record_ids: BTreeSet<String>,
    pub issues: Vec<String>,
}

#[derive(Debug, Error)]
pub enum CatalogError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("invalid hex in {field}")]
    InvalidHex { field: &'static str },
    #[error("invalid {field} length: expected {expected}, got {actual}")]
    InvalidLength {
        field: &'static str,
        expected: usize,
        actual: usize,
    },
    #[error("unsupported catalog schema version {0}")]
    UnsupportedSchemaVersion(u32),
    #[error("catalog requires reader schema {required}, current schema is {current}")]
    UnsupportedReaderVersion { required: u32, current: u32 },
    #[error("unknown or untrusted catalog key {0}")]
    UnknownKeyId(String),
    #[error("catalog key {key_id} was not valid at generation time {generated_at}")]
    KeyNotValidAtGeneration { key_id: String, generated_at: u64 },
    #[error("catalog index signature verification failed")]
    InvalidSignature,
    #[error("catalog index expired at {expired_at}; now is {now}")]
    StaleIndex { expired_at: u64, now: u64 },
    #[error("catalog index rollback: cached version {cached}, candidate version {candidate}")]
    IndexRollback { cached: u64, candidate: u64 },
    #[error("invalid catalog index: {0}")]
    InvalidCatalogIndex(String),
    #[error("bundle digest mismatch for {bundle_id}")]
    BundleDigestMismatch { bundle_id: String },
    #[error("catalog bundle compression failed: {0}")]
    BundleCompressionFailed(String),
    #[error("catalog bundle {bundle_id} is invalid gzip data")]
    BundleCompressionInvalid { bundle_id: String },
    #[error("compressed catalog bundle {bundle_id} exceeds {max_bytes} bytes after decompression")]
    BundleDecompressedTooLarge { bundle_id: String, max_bytes: usize },
    #[error("bundle size mismatch for {bundle_id}")]
    BundleSizeMismatch { bundle_id: String },
    #[error("bundle descriptor does not match payload for {bundle_id}")]
    BundleDescriptorMismatch { bundle_id: String },
    #[error("invalid catalog record {record_id}: {detail}")]
    InvalidCatalogRecord { record_id: String, detail: String },
    #[error("immutable cache object already exists with different content: {0}")]
    ImmutableConflict(String),
    #[error("no usable signed catalog index is cached")]
    NoUsableIndex,
    #[error("catalog signing key generation failed")]
    KeyGeneration,
    #[error("invalid catalog trust configuration: {0}")]
    InvalidTrustConfiguration(String),
    #[error("invalid catalog cache maintenance input: {0}")]
    InvalidCacheMaintenance(String),
    #[error("catalog cache update is already in progress")]
    CacheUpdateInProgress,
}

impl TrustedKeys {
    pub fn new(keys: Vec<TrustedKey>) -> Self {
        Self { keys }
    }

    pub fn try_new(keys: Vec<TrustedKey>) -> Result<Self, CatalogError> {
        validate_trusted_keys(&keys)?;
        Ok(Self { keys })
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    fn for_index(&self, key_id: &str, generated_at: u64) -> Result<&TrustedKey, CatalogError> {
        let key = self
            .keys
            .iter()
            .find(|key| key.key_id == key_id)
            .ok_or_else(|| CatalogError::UnknownKeyId(key_id.to_string()))?;
        if generated_at < key.valid_from_epoch_seconds
            || key
                .valid_until_epoch_seconds
                .is_some_and(|until| generated_at > until)
        {
            return Err(CatalogError::KeyNotValidAtGeneration {
                key_id: key_id.to_string(),
                generated_at,
            });
        }
        Ok(key)
    }
}

pub fn trusted_key_from_hex(
    key_id: impl Into<String>,
    verifying_key_hex: &str,
    valid_from_epoch_seconds: u64,
    valid_until_epoch_seconds: Option<u64>,
) -> Result<TrustedKey, CatalogError> {
    let bytes = decode_hex(verifying_key_hex, "verifying key")?;
    let bytes: [u8; 32] =
        bytes
            .try_into()
            .map_err(|bytes: Vec<u8>| CatalogError::InvalidLength {
                field: "verifying key",
                expected: 32,
                actual: bytes.len(),
            })?;
    let verifying_key = bytes.to_vec();
    Ok(TrustedKey {
        key_id: key_id.into(),
        verifying_key,
        valid_from_epoch_seconds,
        valid_until_epoch_seconds,
    })
}

pub fn trusted_keys_from_store(store: &TrustedKeyStore) -> Result<TrustedKeys, CatalogError> {
    if store.schema_version != TRUSTED_KEY_STORE_SCHEMA_VERSION {
        return Err(CatalogError::InvalidTrustConfiguration(
            "unsupported trusted key store schema".into(),
        ));
    }
    let keys = store
        .keys
        .iter()
        .map(|pin| {
            trusted_key_from_hex(
                pin.key_id.clone(),
                &pin.verifying_key_hex,
                pin.valid_from_epoch_seconds,
                pin.valid_until_epoch_seconds,
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    TrustedKeys::try_new(keys)
}

pub fn load_trusted_key_store(path: impl AsRef<Path>) -> Result<TrustedKeys, CatalogError> {
    let store: TrustedKeyStore = serde_json::from_slice(&std::fs::read(path)?)?;
    trusted_keys_from_store(&store)
}

fn validate_trusted_keys(keys: &[TrustedKey]) -> Result<(), CatalogError> {
    let invalid = |detail: &str| CatalogError::InvalidTrustConfiguration(detail.into());
    if keys.is_empty() {
        return Err(invalid("at least one trusted key pin is required"));
    }
    let mut key_ids = BTreeSet::new();
    for key in keys {
        if !valid_trusted_key_id(&key.key_id) {
            return Err(invalid(
                "trusted key id is empty or contains unsafe characters",
            ));
        }
        if !key_ids.insert(key.key_id.clone()) {
            return Err(invalid("duplicate trusted key id"));
        }
        if key.verifying_key.len() != 32 {
            return Err(invalid("trusted verifying key must be 32 bytes"));
        }
        if key
            .valid_until_epoch_seconds
            .is_some_and(|until| until <= key.valid_from_epoch_seconds)
        {
            return Err(invalid(
                "trusted key expiration must be after its validity start",
            ));
        }
    }
    Ok(())
}

fn valid_trusted_key_id(key_id: &str) -> bool {
    !key_id.is_empty()
        && key_id.len() <= 100
        && key_id.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
        })
}

pub fn generate_signing_seed() -> Result<[u8; 32], CatalogError> {
    let mut seed = [0u8; 32];
    SystemRandom::new()
        .fill(&mut seed)
        .map_err(|_| CatalogError::KeyGeneration)?;
    Ok(seed)
}

pub fn signing_key_from_seed_hex(seed_hex: &str) -> Result<CatalogSigningKey, CatalogError> {
    let bytes = decode_hex(seed_hex, "signing seed")?;
    let bytes: [u8; 32] =
        bytes
            .try_into()
            .map_err(|bytes: Vec<u8>| CatalogError::InvalidLength {
                field: "signing seed",
                expected: 32,
                actual: bytes.len(),
            })?;
    let key_pair =
        Ed25519KeyPair::from_seed_unchecked(&bytes).map_err(|_| CatalogError::InvalidHex {
            field: "signing seed",
        })?;
    Ok(CatalogSigningKey { key_pair })
}

pub fn canonical_index_payload(payload: &CatalogIndexPayload) -> Result<Vec<u8>, CatalogError> {
    canonical_json_bytes(payload)
}

fn canonical_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, CatalogError> {
    let value = serde_json::to_value(value)?;
    let mut output = Vec::new();
    write_canonical_json_value(&value, &mut output)?;
    Ok(output)
}

fn write_canonical_json_value(
    value: &serde_json::Value,
    output: &mut Vec<u8>,
) -> Result<(), CatalogError> {
    match value {
        serde_json::Value::Null => output.extend_from_slice(b"null"),
        serde_json::Value::Bool(value) => output.extend_from_slice(value.to_string().as_bytes()),
        serde_json::Value::Number(value) => output.extend_from_slice(value.to_string().as_bytes()),
        serde_json::Value::String(value) => {
            output.extend_from_slice(serde_json::to_string(value)?.as_bytes());
        }
        serde_json::Value::Array(values) => {
            output.push(b'[');
            for (index, value) in values.iter().enumerate() {
                if index != 0 {
                    output.push(b',');
                }
                write_canonical_json_value(value, output)?;
            }
            output.push(b']');
        }
        serde_json::Value::Object(values) => {
            output.push(b'{');
            let mut entries = values.iter().collect::<Vec<_>>();
            entries.sort_by_key(|(left, _)| *left);
            for (index, (key, value)) in entries.into_iter().enumerate() {
                if index != 0 {
                    output.push(b',');
                }
                output.extend_from_slice(serde_json::to_string(key)?.as_bytes());
                output.push(b':');
                write_canonical_json_value(value, output)?;
            }
            output.push(b'}');
        }
    }
    Ok(())
}

pub fn sign_index_payload(
    payload: CatalogIndexPayload,
    key_id: impl Into<String>,
    signing_key: &CatalogSigningKey,
) -> Result<SignedCatalogIndex, CatalogError> {
    let signature = signing_key
        .key_pair
        .sign(&canonical_index_payload(&payload)?);
    Ok(SignedCatalogIndex {
        payload,
        key_id: key_id.into(),
        signature_hex: encode_hex(signature.as_ref()),
    })
}

pub fn validate_index(
    index: &SignedCatalogIndex,
    keys: &TrustedKeys,
    now_epoch_seconds: u64,
    stale_policy: StalePolicy,
) -> Result<ValidatedIndex, CatalogError> {
    let payload = &index.payload;
    if payload.schema_version != CATALOG_SCHEMA_VERSION {
        return Err(CatalogError::UnsupportedSchemaVersion(
            payload.schema_version,
        ));
    }
    if payload.minimum_reader_schema_version > CATALOG_SCHEMA_VERSION {
        return Err(CatalogError::UnsupportedReaderVersion {
            required: payload.minimum_reader_schema_version,
            current: CATALOG_SCHEMA_VERSION,
        });
    }
    if payload.expires_epoch_seconds <= payload.generated_epoch_seconds {
        return Err(CatalogError::InvalidCatalogIndex(
            "index expiration must be after its generation time".into(),
        ));
    }
    if payload
        .revoked_record_ids
        .iter()
        .any(|record_id| !valid_catalog_record_id(record_id))
    {
        return Err(CatalogError::InvalidCatalogIndex(
            "revoked record ids must be safe catalog record identifiers".into(),
        ));
    }
    let key = keys.for_index(&index.key_id, payload.generated_epoch_seconds)?;
    let signature_bytes = decode_hex(&index.signature_hex, "signature")?;
    let signature_bytes: [u8; 64] =
        signature_bytes
            .try_into()
            .map_err(|bytes: Vec<u8>| CatalogError::InvalidLength {
                field: "signature",
                expected: 64,
                actual: bytes.len(),
            })?;
    UnparsedPublicKey::new(&ED25519, &key.verifying_key)
        .verify(&canonical_index_payload(payload)?, &signature_bytes)
        .map_err(|_| CatalogError::InvalidSignature)?;
    let mut bundle_ids = BTreeSet::new();
    let mut bundle_digests = BTreeSet::new();
    for descriptor in &payload.bundles {
        let digest = decode_hex(&descriptor.sha256, "bundle sha256")?;
        if descriptor.bundle_id.trim().is_empty()
            || descriptor.bundle_id.len() > 200
            || descriptor
                .bundle_id
                .chars()
                .any(|character| character.is_control() || matches!(character, '/' | '\\'))
            || digest.len() != 32
            || descriptor.bytes == 0
            || descriptor.record_count == 0
            || !bundle_ids.insert(descriptor.bundle_id.clone())
            || !bundle_digests.insert(descriptor.sha256.clone())
        {
            return Err(CatalogError::BundleDescriptorMismatch {
                bundle_id: descriptor.bundle_id.clone(),
            });
        }
    }
    let freshness = if now_epoch_seconds > payload.expires_epoch_seconds {
        CatalogFreshness::Stale
    } else {
        CatalogFreshness::Fresh
    };
    if freshness == CatalogFreshness::Stale && stale_policy == StalePolicy::Reject {
        return Err(CatalogError::StaleIndex {
            expired_at: payload.expires_epoch_seconds,
            now: now_epoch_seconds,
        });
    }
    Ok(ValidatedIndex {
        payload: payload.clone(),
        freshness,
    })
}

pub fn encode_bundle(bundle: &CatalogBundle) -> Result<Vec<u8>, CatalogError> {
    if bundle.schema_version != CATALOG_SCHEMA_VERSION {
        return Err(CatalogError::UnsupportedSchemaVersion(
            bundle.schema_version,
        ));
    }
    Ok(serde_json::to_vec(bundle)?)
}

pub fn encode_bundle_compressed(bundle: &CatalogBundle) -> Result<Vec<u8>, CatalogError> {
    let plain = encode_bundle(bundle)?;
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(&plain)
        .map_err(|error| CatalogError::BundleCompressionFailed(error.to_string()))?;
    encoder
        .finish()
        .map_err(|error| CatalogError::BundleCompressionFailed(error.to_string()))
}

pub fn bundle_payload_bytes<'a>(
    bytes: &'a [u8],
    bundle_id: &str,
    compression: BundleCompression,
) -> Result<Cow<'a, [u8]>, CatalogError> {
    let gzip_bytes = bytes.starts_with(&[0x1f, 0x8b]);
    let compressed = compression == BundleCompression::Gzip;
    if compressed != gzip_bytes {
        return Err(CatalogError::BundleDescriptorMismatch {
            bundle_id: bundle_id.into(),
        });
    }
    if !compressed {
        return Ok(Cow::Borrowed(bytes));
    }
    let mut output = Vec::new();
    let decoder = GzDecoder::new(bytes);
    let mut limited = decoder.take(MAX_DECOMPRESSED_BUNDLE_BYTES as u64 + 1);
    limited
        .read_to_end(&mut output)
        .map_err(|_| CatalogError::BundleCompressionInvalid {
            bundle_id: bundle_id.into(),
        })?;
    let decoder = limited.into_inner();
    if !decoder.into_inner().is_empty() {
        return Err(CatalogError::BundleCompressionInvalid {
            bundle_id: bundle_id.into(),
        });
    }
    if output.len() > MAX_DECOMPRESSED_BUNDLE_BYTES {
        return Err(CatalogError::BundleDecompressedTooLarge {
            bundle_id: bundle_id.into(),
            max_bytes: MAX_DECOMPRESSED_BUNDLE_BYTES,
        });
    }
    Ok(Cow::Owned(output))
}

pub fn descriptor_for_bundle_bytes(
    bundle_id: &str,
    bytes: &[u8],
) -> Result<BundleDescriptor, CatalogError> {
    let compression = if bytes.starts_with(&[0x1f, 0x8b]) {
        BundleCompression::Gzip
    } else {
        BundleCompression::None
    };
    let payload = bundle_payload_bytes(bytes, bundle_id, compression)?;
    let bundle: CatalogBundle = serde_json::from_slice(&payload)?;
    validate_bundle_shape(&bundle, bundle_id, payload.len())?;
    Ok(BundleDescriptor {
        bundle_id: bundle_id.to_string(),
        sha256: sha256_hex(bytes),
        bytes: bytes.len() as u64,
        record_count: bundle.records.len(),
        compression,
    })
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = sha2::Sha256::default();
    hasher.update(bytes);
    encode_hex(&hasher.finalize())
}

pub fn normalized_trace_sha256(trace: &NormalizedTrace) -> Result<String, CatalogError> {
    Ok(sha256_hex(&serde_json::to_vec(trace)?))
}

pub struct CatalogUpdateLock {
    file: File,
}

impl Drop for CatalogUpdateLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

pub struct CatalogCache {
    root: PathBuf,
}

impl CatalogCache {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn lock_update(&self) -> Result<CatalogUpdateLock, CatalogError> {
        std::fs::create_dir_all(&self.root)?;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.root.join("catalog-update.lock"))?;
        file.try_lock_exclusive().map_err(|error| {
            let contended = fs2::lock_contended_error();
            if error.kind() == contended.kind() && error.raw_os_error() == contended.raw_os_error()
            {
                CatalogError::CacheUpdateInProgress
            } else {
                CatalogError::Io(error)
            }
        })?;
        Ok(CatalogUpdateLock { file })
    }

    pub fn install_bundle(&self, bundle: &CatalogBundle) -> Result<BundleDescriptor, CatalogError> {
        let bytes = encode_bundle(bundle)?;
        let descriptor = descriptor_for_bundle_bytes(&bundle.bundle_id, &bytes)?;
        self.install_bundle_download(&descriptor, &bytes)?;
        Ok(descriptor)
    }

    pub fn install_bundle_download(
        &self,
        descriptor: &BundleDescriptor,
        bytes: &[u8],
    ) -> Result<PathBuf, CatalogError> {
        validate_downloaded_bundle(descriptor, bytes)?;
        let path = self.bundle_path(&descriptor.sha256);
        write_immutable(&path, bytes)?;
        Ok(path)
    }

    pub fn cached_bundle_download_is_valid(
        &self,
        descriptor: &BundleDescriptor,
    ) -> Result<bool, CatalogError> {
        let path = self.bundle_path(&descriptor.sha256);
        let metadata = match std::fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        if metadata.len() != descriptor.bytes {
            return Err(CatalogError::BundleSizeMismatch {
                bundle_id: descriptor.bundle_id.clone(),
            });
        }
        // Reuse only needs proof the immutable object is byte-identical to
        // the signed descriptor; semantic validation happens when loading.
        let mut file = File::open(&path)?;
        let mut hasher = sha2::Sha256::default();
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let read = file.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
        if encode_hex(&hasher.finalize()) != descriptor.sha256 {
            return Err(CatalogError::BundleDigestMismatch {
                bundle_id: descriptor.bundle_id.clone(),
            });
        }
        Ok(true)
    }

    pub fn install_signed_index(
        &self,
        index: &SignedCatalogIndex,
        keys: &TrustedKeys,
        now_epoch_seconds: u64,
    ) -> Result<PathBuf, CatalogError> {
        validate_index(index, keys, now_epoch_seconds, StalePolicy::Reject)?;
        if let Some(cached) = self.highest_cached_index_version()?
            && index.payload.index_version <= cached
        {
            return Err(CatalogError::IndexRollback {
                cached,
                candidate: index.payload.index_version,
            });
        }
        let bytes = serde_json::to_vec(index)?;
        let digest = sha256_hex(&bytes);
        let path = self.index_path(index.payload.index_version, &digest);
        write_immutable(&path, &bytes)?;
        Ok(path)
    }

    pub fn load_last_known_good(
        &self,
        keys: &TrustedKeys,
        now_epoch_seconds: u64,
    ) -> Result<CachedCatalog, CatalogError> {
        let mut candidates = Vec::new();
        let index_dir = self.root.join("indexes");
        if index_dir.is_dir() {
            for entry in std::fs::read_dir(index_dir)? {
                let path = entry?.path();
                if path
                    .extension()
                    .is_some_and(|extension| extension == "json")
                {
                    candidates.push(path);
                }
            }
        }
        candidates.sort();
        let mut usable = Vec::new();
        for path in candidates {
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            let Ok(index) = serde_json::from_slice::<SignedCatalogIndex>(&bytes) else {
                continue;
            };
            if let Ok(validated) =
                validate_index(&index, keys, now_epoch_seconds, StalePolicy::AllowMarked)
            {
                usable.push(validated);
            }
        }
        usable.sort_by_key(|validated| validated.payload.index_version);
        let Some(index) = usable.pop() else {
            return Err(CatalogError::NoUsableIndex);
        };

        let mut records = Vec::new();
        let mut revoked_records = Vec::new();
        let mut seen_record_ids = BTreeSet::new();
        let mut issues = Vec::new();
        for descriptor in &index.payload.bundles {
            match self.load_validated_bundle(descriptor) {
                Ok(bundle) => {
                    for record in bundle.records {
                        if !seen_record_ids.insert(record.record_id.clone()) {
                            return Err(CatalogError::InvalidCatalogIndex(format!(
                                "duplicate catalog record id across bundles: {}",
                                record.record_id
                            )));
                        }
                        if index.payload.revoked_record_ids.contains(&record.record_id) {
                            revoked_records.push(record);
                        } else {
                            records.push(record);
                        }
                    }
                }
                Err(error) => issues.push(format!("{}: {error}", descriptor.bundle_id)),
            }
        }
        records.sort_by(|left, right| left.record_id.cmp(&right.record_id));
        revoked_records.sort_by(|left, right| left.record_id.cmp(&right.record_id));
        Ok(CachedCatalog {
            index_version: index.payload.index_version,
            freshness: index.freshness,
            records,
            revoked_records,
            revoked_record_ids: index.payload.revoked_record_ids.clone(),
            issues,
        })
    }

    fn load_validated_bundle(
        &self,
        descriptor: &BundleDescriptor,
    ) -> Result<CatalogBundle, CatalogError> {
        let bytes = std::fs::read(self.bundle_path(&descriptor.sha256))?;
        parse_validated_bundle(descriptor, &bytes)
    }

    fn highest_cached_index_version(&self) -> Result<Option<u64>, CatalogError> {
        let index_dir = self.root.join("indexes");
        if !index_dir.is_dir() {
            return Ok(None);
        }
        let mut highest = None;
        for entry in std::fs::read_dir(index_dir)? {
            let path = entry?.path();
            if path
                .extension()
                .is_some_and(|extension| extension == "json")
                && let Ok(bytes) = std::fs::read(&path)
                && let Ok(index) = serde_json::from_slice::<SignedCatalogIndex>(&bytes)
            {
                highest = highest.max(Some(index.payload.index_version));
            }
        }
        Ok(highest)
    }

    pub fn prune_unused(
        &self,
        keys: &TrustedKeys,
        now_epoch_seconds: u64,
        retained_index_versions: usize,
    ) -> Result<CachePruneReport, CatalogError> {
        if retained_index_versions == 0 {
            return Err(CatalogError::InvalidCacheMaintenance(
                "at least one signed index version must be retained".into(),
            ));
        }
        let _update_lock = self.lock_update()?;
        let index_dir = self.root.join("indexes");
        let mut valid_indexes = Vec::new();
        let mut invalid_index_paths = Vec::new();
        if index_dir.is_dir() {
            for entry in std::fs::read_dir(&index_dir)? {
                let entry = entry?;
                let path = entry.path();
                if !entry.file_type()?.is_file()
                    || !path
                        .extension()
                        .is_some_and(|extension| extension == "json")
                {
                    continue;
                }
                let parsed = std::fs::read(&path)
                    .ok()
                    .and_then(|bytes| serde_json::from_slice::<SignedCatalogIndex>(&bytes).ok())
                    .and_then(|index| {
                        validate_index(&index, keys, now_epoch_seconds, StalePolicy::AllowMarked)
                            .ok()
                    });
                match parsed {
                    Some(validated) => valid_indexes.push((path, validated)),
                    None => invalid_index_paths.push(path),
                }
            }
        }
        if valid_indexes.is_empty() {
            return Err(CatalogError::NoUsableIndex);
        }
        valid_indexes.sort_by_key(|(_, validated)| validated.payload.index_version);
        let retained_versions = valid_indexes
            .iter()
            .rev()
            .map(|(_, validated)| validated.payload.index_version)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .rev()
            .take(retained_index_versions)
            .collect::<BTreeSet<_>>();
        let mut referenced_bundle_digests = BTreeSet::new();
        for (_, validated) in &valid_indexes {
            if retained_versions.contains(&validated.payload.index_version) {
                for descriptor in &validated.payload.bundles {
                    referenced_bundle_digests.insert(descriptor.sha256.clone());
                }
            }
        }

        let mut report = CachePruneReport {
            retained_index_versions: retained_versions.iter().copied().collect(),
            removed_index_files: 0,
            removed_bundle_objects: 0,
            removed_partial_downloads: 0,
            removed_bytes: 0,
        };
        let mut index_paths_to_remove = invalid_index_paths;
        index_paths_to_remove.extend(
            valid_indexes
                .iter()
                .filter(|(_, validated)| {
                    !retained_versions.contains(&validated.payload.index_version)
                })
                .map(|(path, _)| path.clone()),
        );
        for path in index_paths_to_remove {
            report.removed_bytes += std::fs::metadata(&path).map(|metadata| metadata.len())?;
            std::fs::remove_file(path)?;
            report.removed_index_files += 1;
        }

        let bundle_dir = self.root.join("bundles");
        if bundle_dir.is_dir() {
            for entry in std::fs::read_dir(bundle_dir)? {
                let entry = entry?;
                let path = entry.path();
                let is_bundle = path
                    .extension()
                    .is_some_and(|extension| extension == "bundle");
                let is_partial = path
                    .extension()
                    .is_some_and(|extension| extension == "partial");
                if !entry.file_type()?.is_file() || (!is_bundle && !is_partial) {
                    continue;
                }
                if is_partial {
                    report.removed_bytes +=
                        std::fs::metadata(&path).map(|metadata| metadata.len())?;
                    std::fs::remove_file(path)?;
                    report.removed_partial_downloads += 1;
                    continue;
                }
                let digest = path
                    .file_stem()
                    .and_then(|stem| stem.to_str())
                    .unwrap_or_default();
                if !referenced_bundle_digests.contains(digest) {
                    report.removed_bytes +=
                        std::fs::metadata(&path).map(|metadata| metadata.len())?;
                    std::fs::remove_file(path)?;
                    report.removed_bundle_objects += 1;
                }
            }
        }
        Ok(report)
    }

    pub fn partial_bundle_path(&self, descriptor: &BundleDescriptor) -> PathBuf {
        self.root
            .join("bundles")
            .join(format!("{}.partial", descriptor.sha256))
    }

    fn bundle_path(&self, sha256: &str) -> PathBuf {
        self.root.join("bundles").join(format!("{sha256}.bundle"))
    }

    fn index_path(&self, version: u64, digest: &str) -> PathBuf {
        self.root
            .join("indexes")
            .join(format!("catalog-v{version}-{digest}.json"))
    }
}

fn parse_validated_bundle(
    descriptor: &BundleDescriptor,
    bytes: &[u8],
) -> Result<CatalogBundle, CatalogError> {
    if bytes.len() as u64 != descriptor.bytes {
        return Err(CatalogError::BundleSizeMismatch {
            bundle_id: descriptor.bundle_id.clone(),
        });
    }
    if sha256_hex(bytes) != descriptor.sha256 {
        return Err(CatalogError::BundleDigestMismatch {
            bundle_id: descriptor.bundle_id.clone(),
        });
    }
    let payload = bundle_payload_bytes(bytes, &descriptor.bundle_id, descriptor.compression)?;
    let bundle: CatalogBundle = serde_json::from_slice(&payload)?;
    validate_bundle_shape(&bundle, &descriptor.bundle_id, payload.len())?;
    if bundle.records.len() != descriptor.record_count {
        return Err(CatalogError::BundleDescriptorMismatch {
            bundle_id: descriptor.bundle_id.clone(),
        });
    }
    Ok(bundle)
}

fn validate_downloaded_bundle(
    descriptor: &BundleDescriptor,
    bytes: &[u8],
) -> Result<(), CatalogError> {
    parse_validated_bundle(descriptor, bytes).map(|_| ())
}

pub fn validate_bundle(bundle: &CatalogBundle) -> Result<(), CatalogError> {
    if bundle.schema_version != CATALOG_SCHEMA_VERSION {
        return Err(CatalogError::UnsupportedSchemaVersion(
            bundle.schema_version,
        ));
    }
    if bundle.bundle_id.trim().is_empty() {
        return Err(CatalogError::BundleDescriptorMismatch {
            bundle_id: bundle.bundle_id.clone(),
        });
    }
    let mut ids = BTreeSet::new();
    for record in &bundle.records {
        if record.record_id.trim().is_empty() || !ids.insert(record.record_id.clone()) {
            return Err(CatalogError::BundleDescriptorMismatch {
                bundle_id: bundle.bundle_id.clone(),
            });
        }
        validate_catalog_record(record)?;
    }
    Ok(())
}

fn validate_bundle_shape(
    bundle: &CatalogBundle,
    expected_bundle_id: &str,
    byte_len: usize,
) -> Result<(), CatalogError> {
    validate_bundle(bundle)?;
    if bundle.bundle_id != expected_bundle_id || byte_len == 0 {
        return Err(CatalogError::BundleDescriptorMismatch {
            bundle_id: expected_bundle_id.to_string(),
        });
    }
    Ok(())
}

fn valid_catalog_record_id(record_id: &str) -> bool {
    !record_id.trim().is_empty()
        && record_id.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
        })
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .chars()
            .all(|character| character.is_ascii_hexdigit() && !character.is_ascii_uppercase())
}

pub fn reject_sensitive_json<T: Serialize>(value: &T) -> Result<(), String> {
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
    let bytes = lower.as_bytes();
    bytes.iter().enumerate().any(|(index, _)| {
        index + 9 <= bytes.len()
            && bytes[index].is_ascii_lowercase()
            && bytes[index + 1] == b':'
            && matches!(bytes[index + 2], b'\\' | b'/')
            && &bytes[index + 3..index + 8] == b"users"
            && matches!(bytes[index + 8], b'\\' | b'/')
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

fn validate_catalog_provenance(
    record: &CatalogRecord,
    provenance: &CatalogRecordProvenance,
) -> Result<(), String> {
    if record.version != provenance.capture.variant.version
        || record.locale != provenance.capture.variant.locale
        || record.architecture != provenance.capture.variant.architecture
        || record.architecture != provenance.vm_build.architecture
    {
        return Err(
            "record, capture variant, and VM version/locale/architecture must match".into(),
        );
    }
    if record.normalized_trace.os.product != provenance.vm_build.os_product
        || record.normalized_trace.os.version != provenance.vm_build.os_version
        || record.normalized_trace.os.build != provenance.vm_build.os_build
    {
        return Err(
            "normalized trace OS product, version, and build must match the VM build".into(),
        );
    }
    if provenance.vm_build.name.trim().is_empty()
        || provenance.vm_build.os_product.trim().is_empty()
        || provenance.vm_build.os_version.trim().is_empty()
        || provenance.vm_build.os_build == 0
        || !is_sha256_hex(&provenance.vm_build.image_sha256)
    {
        return Err("VM build provenance is incomplete".into());
    }
    if provenance.review.reviewer_id.trim().is_empty()
        || !valid_catalog_record_id(&provenance.review.reviewer_id)
    {
        return Err("reviewer identity must be a role or pseudonymous id".into());
    }
    if !provenance.review.approved {
        return Err("redaction review is not approved".into());
    }
    if !provenance.replay.independent_clean_room_vm {
        return Err("independent replay did not use a separate clean-room VM".into());
    }
    if provenance.replay.status != ReplayStatus::Passed {
        return Err("independent replay did not pass".into());
    }
    if provenance.replay.cleanup_status != CleanupStatus::Complete {
        return Err("cleanup verification is incomplete".into());
    }
    if provenance.capture.captured_epoch_seconds > provenance.review.reviewed_epoch_seconds
        || provenance.capture.captured_epoch_seconds > provenance.replay.replayed_epoch_seconds
    {
        return Err("capture, review, and replay timestamps are inconsistent".into());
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
            return Err("duplicate evidence artifact".into());
        }
        if !is_sha256_hex(&evidence.sha256) {
            return Err("evidence references must be SHA-256 hex digests".into());
        }
    }
    for artifact in required {
        if !seen.contains(&artifact) {
            return Err("required provenance evidence is missing".into());
        }
    }
    let normalized_evidence = provenance
        .evidence
        .iter()
        .find(|evidence| evidence.artifact == EvidenceArtifact::NormalizedTrace)
        .ok_or("required provenance evidence is missing")?;
    let normalized_hash = normalized_trace_sha256(&record.normalized_trace)
        .map_err(|error| format!("normalized trace cannot be hashed: {error}"))?;
    if normalized_evidence.sha256 != normalized_hash {
        return Err("normalized trace evidence hash does not match the embedded trace".into());
    }
    Ok(())
}

fn validate_catalog_record(record: &CatalogRecord) -> Result<(), CatalogError> {
    let invalid = |detail: &str| CatalogError::InvalidCatalogRecord {
        record_id: record.record_id.clone(),
        detail: detail.to_string(),
    };
    if !valid_catalog_record_id(&record.record_id) {
        return Err(invalid(
            "record id must use ASCII alphanumeric, dash, underscore, or dot characters",
        ));
    }
    if record.product_id.trim().is_empty()
        || record.display_name.trim().is_empty()
        || record.version.trim().is_empty()
        || record.locale.trim().is_empty()
    {
        return Err(invalid("product identity fields must be non-empty"));
    }
    let trace = &record.normalized_trace;
    if trace.schema_version != TRACE_SCHEMA_VERSION {
        return Err(invalid("normalized trace schema is unsupported"));
    }
    if trace.trace_id.trim().is_empty() || trace.records.is_empty() {
        return Err(invalid("normalized trace is empty"));
    }
    validate_normalized_trace(trace, MAX_CATALOG_TRACE_RECORDS)
        .map_err(|error| invalid(&error.to_string()))?;
    if trace
        .records
        .iter()
        .any(|record| record.disposition == ReplayDisposition::Blocked)
    {
        return Err(invalid(
            "blocked or incomplete trace records cannot be published",
        ));
    }
    if record.architecture != trace.architecture {
        return Err(invalid(
            "record and normalized trace architectures must match",
        ));
    }
    if let Some(provenance) = &record.provenance {
        validate_catalog_provenance(record, provenance).map_err(|detail| invalid(&detail))?;
    }
    reject_sensitive_json(record).map_err(|detail| invalid(&detail))?;
    Ok(())
}

fn write_immutable(path: &Path, bytes: &[u8]) -> Result<(), CatalogError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if path.exists() {
        if std::fs::read(path)? == bytes {
            return Ok(());
        }
        return Err(CatalogError::ImmutableConflict(path.display().to_string()));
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
            if path.exists() && std::fs::read(path)? == bytes {
                sync_parent_directory(path)?;
                Ok(())
            } else {
                Err(error.into())
            }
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

fn encode_hex(bytes: &[u8]) -> String {
    wcleaner_core::hex_lower(bytes)
}

fn decode_hex(value: &str, field: &'static str) -> Result<Vec<u8>, CatalogError> {
    if !value.len().is_multiple_of(2) {
        return Err(CatalogError::InvalidHex { field });
    }
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let pair = std::str::from_utf8(pair).map_err(|_| CatalogError::InvalidHex { field })?;
            u8::from_str_radix(pair, 16).map_err(|_| CatalogError::InvalidHex { field })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    use wcleaner_core::Confidence;
    use wcleaner_tracing::{
        NormalizedOperation, NormalizedTarget, NormalizedTraceRecord, ReplaySummary, ScopedPath,
        TraceArchitecture, TraceBeforeState, TraceOs, TracePathScope,
    };

    fn signing_key() -> CatalogSigningKey {
        signing_key_from_seed_hex(&encode_hex(&[7u8; 32])).unwrap()
    }

    fn trusted_keys() -> TrustedKeys {
        let verifying = signing_key().verifying_key_bytes();
        TrustedKeys::new(vec![
            trusted_key_from_hex("catalog-2026", &encode_hex(&verifying), 0, None).unwrap(),
        ])
    }

    fn record(record_id: &str) -> CatalogRecord {
        CatalogRecord {
            record_id: record_id.into(),
            product_id: "{FIXTURE}".into(),
            display_name: "Fixture App".into(),
            version: "1.0.0".into(),
            locale: "en-US".into(),
            architecture: TraceArchitecture::X64,
            normalized_trace: NormalizedTrace {
                schema_version: 1,
                trace_id: format!("trace-{record_id}"),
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
            },
            provenance: None,
        }
    }

    fn bundle(records: Vec<CatalogRecord>) -> CatalogBundle {
        CatalogBundle {
            schema_version: CATALOG_SCHEMA_VERSION,
            bundle_id: "bundle-fixture".into(),
            created_epoch_seconds: 100,
            records,
        }
    }

    fn signed_index(
        version: u64,
        expires: u64,
        descriptors: Vec<BundleDescriptor>,
        revoked: BTreeSet<String>,
    ) -> SignedCatalogIndex {
        sign_index_payload(
            CatalogIndexPayload {
                schema_version: CATALOG_SCHEMA_VERSION,
                index_version: version,
                generated_epoch_seconds: 100,
                expires_epoch_seconds: expires,
                minimum_reader_schema_version: CATALOG_SCHEMA_VERSION,
                bundles: descriptors,
                revoked_record_ids: revoked,
            },
            "catalog-2026",
            &signing_key(),
        )
        .unwrap()
    }

    #[test]
    fn cache_pruning_removes_only_unreferenced_objects_and_preserves_last_known_good() {
        let temp = tempfile::tempdir().unwrap();
        let cache = CatalogCache::new(temp.path());
        let old_descriptor = cache
            .install_bundle(&bundle(vec![record("record-a")]))
            .unwrap();
        let old_index_path = cache
            .install_signed_index(
                &signed_index(1, 200, vec![old_descriptor.clone()], BTreeSet::new()),
                &trusted_keys(),
                150,
            )
            .unwrap();
        let current_descriptor = cache
            .install_bundle(&bundle(vec![record("record-a"), record("record-b")]))
            .unwrap();
        let current_index_path = cache
            .install_signed_index(
                &signed_index(2, 300, vec![current_descriptor.clone()], BTreeSet::new()),
                &trusted_keys(),
                150,
            )
            .unwrap();
        let invalid_index_path = temp.path().join("indexes").join("invalid.json");
        std::fs::write(&invalid_index_path, b"not-json").unwrap();
        let orphan_path = temp
            .path()
            .join("bundles")
            .join(format!("{}.bundle", "0".repeat(64)));
        std::fs::write(&orphan_path, b"orphan").unwrap();
        let partial_path = cache.partial_bundle_path(&current_descriptor);
        std::fs::write(&partial_path, b"active partial download").unwrap();

        let report = cache.prune_unused(&trusted_keys(), 150, 1).unwrap();
        assert_eq!(report.retained_index_versions, vec![2]);
        assert_eq!(report.removed_index_files, 2);
        assert_eq!(report.removed_bundle_objects, 2);
        assert_eq!(report.removed_partial_downloads, 1);
        assert!(report.removed_bytes > 0);
        assert!(!old_index_path.exists());
        assert!(!invalid_index_path.exists());
        assert!(!orphan_path.exists());
        assert!(
            !temp
                .path()
                .join("bundles")
                .join(format!("{}.bundle", old_descriptor.sha256))
                .exists()
        );
        assert!(current_index_path.exists());
        assert!(
            temp.path()
                .join("bundles")
                .join(format!("{}.bundle", current_descriptor.sha256))
                .exists()
        );
        assert!(!partial_path.exists());
        assert_eq!(
            cache
                .load_last_known_good(&trusted_keys(), 150)
                .unwrap()
                .index_version,
            2
        );
    }

    #[test]
    fn catalog_update_lock_blocks_concurrent_update_and_prune_until_released() {
        let temp = tempfile::tempdir().unwrap();
        let cache = CatalogCache::new(temp.path());
        let lock = cache.lock_update().unwrap();
        assert!(matches!(
            cache.lock_update(),
            Err(CatalogError::CacheUpdateInProgress)
        ));
        assert!(matches!(
            cache.prune_unused(&trusted_keys(), 150, 1),
            Err(CatalogError::CacheUpdateInProgress)
        ));
        drop(lock);
        assert!(cache.lock_update().is_ok());
        assert!(matches!(
            cache.prune_unused(&trusted_keys(), 150, 1),
            Err(CatalogError::NoUsableIndex)
        ));
    }

    #[test]
    fn cache_pruning_fails_closed_without_a_valid_signed_index() {
        let temp = tempfile::tempdir().unwrap();
        let cache = CatalogCache::new(temp.path());
        let invalid_index_path = temp.path().join("indexes").join("invalid.json");
        std::fs::create_dir_all(invalid_index_path.parent().unwrap()).unwrap();
        std::fs::write(&invalid_index_path, b"not-json").unwrap();
        let orphan_path = temp
            .path()
            .join("bundles")
            .join(format!("{}.bundle", "0".repeat(64)));
        std::fs::create_dir_all(orphan_path.parent().unwrap()).unwrap();
        std::fs::write(&orphan_path, b"orphan").unwrap();
        assert!(matches!(
            cache.prune_unused(&trusted_keys(), 150, 0),
            Err(CatalogError::InvalidCacheMaintenance(_))
        ));
        assert!(matches!(
            cache.prune_unused(&trusted_keys(), 150, 1),
            Err(CatalogError::NoUsableIndex)
        ));
        assert!(invalid_index_path.exists());
        assert!(orphan_path.exists());
    }

    #[test]
    fn signed_index_validates_and_tampering_is_rejected() {
        let temp = tempfile::tempdir().unwrap();
        let cache = CatalogCache::new(temp.path());
        let descriptor = cache
            .install_bundle(&bundle(vec![record("record-a")]))
            .unwrap();
        let index = signed_index(1, 200, vec![descriptor], BTreeSet::new());
        cache
            .install_signed_index(&index, &trusted_keys(), 150)
            .unwrap();
        let cached = cache.load_last_known_good(&trusted_keys(), 150).unwrap();
        assert_eq!(cached.index_version, 1);
        assert_eq!(cached.freshness, CatalogFreshness::Fresh);
        assert_eq!(cached.records.len(), 1);

        let mut tampered = index;
        tampered.payload.expires_epoch_seconds = 999;
        assert!(matches!(
            validate_index(&tampered, &trusted_keys(), 150, StalePolicy::Reject),
            Err(CatalogError::InvalidSignature)
        ));
    }

    #[test]
    fn signed_index_rejects_non_positive_expiration_interval() {
        let temp = tempfile::tempdir().unwrap();
        let cache = CatalogCache::new(temp.path());
        let descriptor = cache
            .install_bundle(&bundle(vec![record("record-a")]))
            .unwrap();
        for expires in [99, 100] {
            let index = signed_index(1, expires, vec![descriptor.clone()], BTreeSet::new());
            assert!(matches!(
                validate_index(&index, &trusted_keys(), 50, StalePolicy::Reject),
                Err(CatalogError::InvalidCatalogIndex(_))
            ));
        }
    }

    #[test]
    fn signed_index_rejects_invalid_bundle_descriptor_digest() {
        let temp = tempfile::tempdir().unwrap();
        let cache = CatalogCache::new(temp.path());
        let mut descriptor = cache
            .install_bundle(&bundle(vec![record("record-a")]))
            .unwrap();
        descriptor.sha256 = "../not-a-hex-digest".into();
        let index = signed_index(1, 200, vec![descriptor], BTreeSet::new());
        assert!(matches!(
            validate_index(&index, &trusted_keys(), 150, StalePolicy::Reject),
            Err(CatalogError::InvalidHex { .. } | CatalogError::BundleDescriptorMismatch { .. })
        ));
    }

    #[test]
    fn compressed_bundles_validate_and_invalid_gzip_is_rejected() {
        let temp = tempfile::tempdir().unwrap();
        let cache = CatalogCache::new(temp.path());
        let bundle = bundle(vec![record("record-a")]);
        let compressed = encode_bundle_compressed(&bundle).unwrap();
        assert!(compressed.starts_with(&[0x1f, 0x8b]));
        let descriptor = descriptor_for_bundle_bytes(&bundle.bundle_id, &compressed).unwrap();
        cache
            .install_bundle_download(&descriptor, &compressed)
            .unwrap();
        assert!(cache.cached_bundle_download_is_valid(&descriptor).unwrap());

        let invalid = vec![0x1f, 0x8b, 0];
        let mut invalid_descriptor = descriptor.clone();
        invalid_descriptor.bytes = invalid.len() as u64;
        invalid_descriptor.sha256 = sha256_hex(&invalid);
        assert!(matches!(
            cache.install_bundle_download(&invalid_descriptor, &invalid),
            Err(CatalogError::BundleCompressionInvalid { .. })
        ));

        let mut trailing = compressed.clone();
        trailing.extend_from_slice(b"trailing-garbage");
        let mut trailing_descriptor = descriptor.clone();
        trailing_descriptor.bytes = trailing.len() as u64;
        trailing_descriptor.sha256 = sha256_hex(&trailing);
        assert!(matches!(
            cache.install_bundle_download(&trailing_descriptor, &trailing),
            Err(CatalogError::BundleCompressionInvalid { .. })
        ));

        let mut multi_member = compressed.clone();
        multi_member.extend_from_slice(&compressed);
        let mut multi_descriptor = descriptor.clone();
        multi_descriptor.bytes = multi_member.len() as u64;
        multi_descriptor.sha256 = sha256_hex(&multi_member);
        assert!(matches!(
            cache.install_bundle_download(&multi_descriptor, &multi_member),
            Err(CatalogError::BundleCompressionInvalid { .. })
        ));
    }

    #[test]
    fn damaged_download_and_corrupt_cache_do_not_enter_planner_data() {
        let temp = tempfile::tempdir().unwrap();
        let cache = CatalogCache::new(temp.path());
        let bytes = encode_bundle(&bundle(vec![record("record-a")])).unwrap();
        let descriptor = descriptor_for_bundle_bytes("bundle-fixture", &bytes).unwrap();
        assert!(matches!(
            cache.install_bundle_download(&descriptor, &bytes[..bytes.len() - 1]),
            Err(CatalogError::BundleSizeMismatch { .. })
        ));
        let mut damaged = bytes.clone();
        damaged[0] ^= 1;
        assert!(matches!(
            cache.install_bundle_download(&descriptor, &damaged),
            Err(CatalogError::BundleSizeMismatch { .. })
                | Err(CatalogError::BundleDigestMismatch { .. })
        ));

        cache.install_bundle_download(&descriptor, &bytes).unwrap();
        assert!(cache.cached_bundle_download_is_valid(&descriptor).unwrap());
        let index = signed_index(1, 200, vec![descriptor.clone()], BTreeSet::new());
        cache
            .install_signed_index(&index, &trusted_keys(), 150)
            .unwrap();
        let path = temp
            .path()
            .join("bundles")
            .join(format!("{}.bundle", descriptor.sha256));
        std::fs::write(&path, b"corrupt").unwrap();
        assert!(cache.cached_bundle_download_is_valid(&descriptor).is_err());
        let cached = cache.load_last_known_good(&trusted_keys(), 150).unwrap();
        assert!(cached.records.is_empty());
        assert_eq!(cached.issues.len(), 1);
    }

    #[test]
    fn revoked_records_are_filtered_and_stale_cache_is_marked_for_disconnected_startup() {
        let temp = tempfile::tempdir().unwrap();
        let cache = CatalogCache::new(temp.path());
        let descriptor = cache
            .install_bundle(&bundle(vec![record("record-a"), record("record-b")]))
            .unwrap();
        let index = signed_index(
            1,
            200,
            vec![descriptor],
            BTreeSet::from(["record-b".to_string()]),
        );
        cache
            .install_signed_index(&index, &trusted_keys(), 150)
            .unwrap();
        let cached = cache.load_last_known_good(&trusted_keys(), 250).unwrap();
        assert_eq!(cached.freshness, CatalogFreshness::Stale);
        assert_eq!(cached.records.len(), 1);
        assert_eq!(cached.records[0].record_id, "record-a");
    }

    #[test]
    fn stale_index_is_rejected_for_download_and_rollback_is_rejected() {
        let temp = tempfile::tempdir().unwrap();
        let cache = CatalogCache::new(temp.path());
        let descriptor = cache
            .install_bundle(&bundle(vec![record("record-a")]))
            .unwrap();
        let stale = signed_index(1, 120, vec![descriptor.clone()], BTreeSet::new());
        assert!(matches!(
            cache.install_signed_index(&stale, &trusted_keys(), 150),
            Err(CatalogError::StaleIndex { .. })
        ));
        cache
            .install_signed_index(
                &signed_index(2, 300, vec![descriptor.clone()], BTreeSet::new()),
                &trusted_keys(),
                150,
            )
            .unwrap();
        assert!(matches!(
            cache.install_signed_index(
                &signed_index(1, 300, vec![descriptor], BTreeSet::new()),
                &trusted_keys(),
                150
            ),
            Err(CatalogError::IndexRollback { .. })
        ));
    }

    #[test]
    fn incomplete_or_empty_trace_records_are_not_publishable() {
        let mut invalid = record("record-incomplete");
        invalid.normalized_trace.records[0].disposition = ReplayDisposition::Blocked;
        invalid.normalized_trace.replay = ReplaySummary {
            automatic: 0,
            requires_review: 0,
            blocked: 1,
            can_auto_apply: false,
        };
        let bytes = encode_bundle(&bundle(vec![invalid])).unwrap();
        assert!(matches!(
            descriptor_for_bundle_bytes("bundle-fixture", &bytes),
            Err(CatalogError::InvalidCatalogRecord { .. })
        ));

        let mut empty = record("record-empty");
        empty.normalized_trace.records.clear();
        let bytes = encode_bundle(&bundle(vec![empty])).unwrap();
        assert!(matches!(
            descriptor_for_bundle_bytes("bundle-fixture", &bytes),
            Err(CatalogError::InvalidCatalogRecord { .. })
        ));
    }

    #[test]
    fn catalog_record_and_revoked_ids_must_be_safe_identifiers() {
        let mut invalid = record("record bad");
        invalid.display_name = "Fixture App".into();
        let bytes = encode_bundle(&bundle(vec![invalid])).unwrap();
        assert!(matches!(
            descriptor_for_bundle_bytes("bundle-fixture", &bytes),
            Err(CatalogError::InvalidCatalogRecord { .. })
        ));

        let temp = tempfile::tempdir().unwrap();
        let cache = CatalogCache::new(temp.path());
        let descriptor = cache
            .install_bundle(&bundle(vec![record("record-a")]))
            .unwrap();
        let index = signed_index(
            1,
            200,
            vec![descriptor],
            BTreeSet::from(["revoked bad".to_string()]),
        );
        assert!(matches!(
            cache.install_signed_index(&index, &trusted_keys(), 150),
            Err(CatalogError::InvalidCatalogIndex(_))
        ));
    }

    #[test]
    fn duplicate_record_ids_across_bundles_fail_closed() {
        let temp = tempfile::tempdir().unwrap();
        let cache = CatalogCache::new(temp.path());
        let mut first_bundle = bundle(vec![record("record-shared")]);
        first_bundle.bundle_id = "bundle-first".into();
        let first_descriptor = cache.install_bundle(&first_bundle).unwrap();
        let mut duplicate = record("record-shared");
        duplicate.display_name = "Conflicting Fixture App".into();
        let mut second_bundle = bundle(vec![duplicate]);
        second_bundle.bundle_id = "bundle-second".into();
        let second_descriptor = cache.install_bundle(&second_bundle).unwrap();
        cache
            .install_signed_index(
                &signed_index(
                    1,
                    200,
                    vec![first_descriptor, second_descriptor],
                    BTreeSet::new(),
                ),
                &trusted_keys(),
                150,
            )
            .unwrap();
        assert!(matches!(
            cache.load_last_known_good(&trusted_keys(), 150),
            Err(CatalogError::InvalidCatalogIndex(message))
                if message.contains("duplicate catalog record id")
        ));
    }

    #[test]
    fn normalized_trace_contract_is_enforced_for_catalog_records() {
        let mut invalid_path = record("record-invalid-path");
        let NormalizedTarget::File { path, .. } =
            &mut invalid_path.normalized_trace.records[0].target
        else {
            panic!("fixture target must be a file");
        };
        path.relative_path = r"Fixture\app.exe".into();
        let bytes = encode_bundle(&bundle(vec![invalid_path])).unwrap();
        assert!(matches!(
            descriptor_for_bundle_bytes("bundle-fixture", &bytes),
            Err(CatalogError::InvalidCatalogRecord { .. })
        ));

        let mut invalid_summary = record("record-invalid-summary");
        invalid_summary.normalized_trace.replay.automatic = 0;
        let bytes = encode_bundle(&bundle(vec![invalid_summary])).unwrap();
        assert!(matches!(
            descriptor_for_bundle_bytes("bundle-fixture", &bytes),
            Err(CatalogError::InvalidCatalogRecord { .. })
        ));

        let mut unredacted = record("record-unredacted");
        unredacted.normalized_trace.records[0]
            .metadata
            .insert("profile".into(), "C:/Users/FixtureUser/AppData".into());
        let bytes = encode_bundle(&bundle(vec![unredacted])).unwrap();
        assert!(matches!(
            descriptor_for_bundle_bytes("bundle-fixture", &bytes),
            Err(CatalogError::InvalidCatalogRecord { .. })
        ));
    }

    #[test]
    fn trusted_key_store_loads_validated_pins() {
        let key = signing_key();
        let store = TrustedKeyStore {
            schema_version: TRUSTED_KEY_STORE_SCHEMA_VERSION,
            keys: vec![TrustedKeyPin {
                key_id: "catalog-2026".into(),
                verifying_key_hex: encode_hex(&key.verifying_key_bytes()),
                valid_from_epoch_seconds: 10,
                valid_until_epoch_seconds: Some(200),
            }],
        };
        let keys = trusted_keys_from_store(&store).unwrap();
        assert_eq!(keys.len(), 1);
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("trusted-keys.json");
        std::fs::write(&path, serde_json::to_vec_pretty(&store).unwrap()).unwrap();
        assert_eq!(load_trusted_key_store(&path).unwrap().len(), 1);
    }

    #[test]
    fn trusted_key_store_rejects_empty_duplicates_and_invalid_windows() {
        let verifying_key_hex = encode_hex(&signing_key().verifying_key_bytes());
        let pin = |key_id: &str, valid_from, valid_until| TrustedKeyPin {
            key_id: key_id.into(),
            verifying_key_hex: verifying_key_hex.clone(),
            valid_from_epoch_seconds: valid_from,
            valid_until_epoch_seconds: valid_until,
        };
        for store in [
            TrustedKeyStore {
                schema_version: TRUSTED_KEY_STORE_SCHEMA_VERSION,
                keys: vec![],
            },
            TrustedKeyStore {
                schema_version: TRUSTED_KEY_STORE_SCHEMA_VERSION,
                keys: vec![pin("key", 0, None), pin("key", 10, None)],
            },
            TrustedKeyStore {
                schema_version: TRUSTED_KEY_STORE_SCHEMA_VERSION,
                keys: vec![pin("key", 10, Some(10))],
            },
            TrustedKeyStore {
                schema_version: TRUSTED_KEY_STORE_SCHEMA_VERSION,
                keys: vec![pin("bad key", 0, None)],
            },
            TrustedKeyStore {
                schema_version: 99,
                keys: vec![pin("key", 0, None)],
            },
        ] {
            assert!(trusted_keys_from_store(&store).is_err());
        }
    }

    #[test]
    fn key_rotation_uses_generation_time_validity() {
        let first = signing_key();
        let second = signing_key_from_seed_hex(&encode_hex(&[8u8; 32])).unwrap();
        let keys = TrustedKeys::new(vec![
            trusted_key_from_hex(
                "old-key",
                &encode_hex(&first.verifying_key_bytes()),
                0,
                Some(150),
            )
            .unwrap(),
            trusted_key_from_hex(
                "new-key",
                &encode_hex(&second.verifying_key_bytes()),
                151,
                None,
            )
            .unwrap(),
        ]);
        let payload = CatalogIndexPayload {
            schema_version: CATALOG_SCHEMA_VERSION,
            index_version: 1,
            generated_epoch_seconds: 160,
            expires_epoch_seconds: 500,
            minimum_reader_schema_version: CATALOG_SCHEMA_VERSION,
            bundles: vec![],
            revoked_record_ids: BTreeSet::new(),
        };
        let rotated = sign_index_payload(payload, "new-key", &second).unwrap();
        assert!(
            validate_index(&rotated, &keys, 200, StalePolicy::Reject)
                .unwrap()
                .freshness
                == CatalogFreshness::Fresh
        );
        assert!(matches!(
            validate_index(
                &sign_index_payload(rotated.payload.clone(), "old-key", &first).unwrap(),
                &keys,
                200,
                StalePolicy::Reject
            ),
            Err(CatalogError::KeyNotValidAtGeneration { .. })
        ));
    }
}
