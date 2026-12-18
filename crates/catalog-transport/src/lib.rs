use std::io::{Read as _, Write as _};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use wcleaner_catalog::{
    BundleDescriptor, CatalogCache, CatalogError, SignedCatalogIndex, StalePolicy, TrustedKeys,
    validate_index,
};

pub const DEFAULT_MAX_INDEX_BYTES: u64 = 1024 * 1024;
pub const DEFAULT_MAX_BUNDLE_BYTES: u64 = 64 * 1024 * 1024;
pub const TRANSPORT_CONFIG_SCHEMA_VERSION: u32 = 1;
pub const MAX_TRANSPORT_CONFIG_BYTES: usize = 64 * 1024;
pub const DEFAULT_NETWORK_PHASE_TIMEOUT_SECONDS: u64 = 30;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CatalogTransportConfig {
    pub schema_version: u32,
    pub mirrors: Vec<String>,
    pub max_index_bytes: Option<u64>,
    pub max_bundle_bytes: Option<u64>,
    pub max_download_bytes_per_second: Option<u64>,
}

pub fn validate_transport_config(config: &CatalogTransportConfig) -> Result<(), TransportError> {
    if config.schema_version != TRANSPORT_CONFIG_SCHEMA_VERSION {
        return Err(TransportError::InvalidTransportConfig(
            "unsupported schema version".into(),
        ));
    }
    if config.mirrors.is_empty() {
        return Err(TransportError::InvalidTransportConfig(
            "at least one mirror is required".into(),
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for mirror in &config.mirrors {
        let normalized = validate_base_url(mirror)?;
        if !seen.insert(normalized) {
            return Err(TransportError::InvalidTransportConfig(
                "duplicate mirror".into(),
            ));
        }
    }
    if config.max_index_bytes == Some(0) || config.max_bundle_bytes == Some(0) {
        return Err(TransportError::InvalidTransportConfig(
            "response limits must be nonzero".into(),
        ));
    }
    Ok(())
}

pub fn load_transport_config(
    path: impl AsRef<std::path::Path>,
) -> Result<CatalogTransportConfig, TransportError> {
    let bytes = std::fs::read(path)?;
    if bytes.len() > MAX_TRANSPORT_CONFIG_BYTES {
        return Err(TransportError::InvalidTransportConfig(
            "configuration file is too large".into(),
        ));
    }
    let config: CatalogTransportConfig = serde_json::from_slice(&bytes)?;
    validate_transport_config(&config)?;
    Ok(config)
}

pub trait StaticTransport {
    fn download(
        &self,
        url: &str,
        max_bytes: u64,
        resume_from: u64,
        sink: &mut dyn FnMut(&[u8]) -> Result<(), TransportError>,
    ) -> Result<DownloadOutcome, TransportError>;

    fn get(&self, url: &str, max_bytes: u64) -> Result<Vec<u8>, TransportError> {
        let mut bytes = Vec::new();
        self.download(url, max_bytes, 0, &mut |chunk| {
            bytes.extend_from_slice(chunk);
            Ok(())
        })?;
        Ok(bytes)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DownloadOutcome {
    pub resumed: bool,
    pub response_bytes: u64,
}

#[derive(Clone)]
pub struct UreqTransport {
    agent: ureq::Agent,
    max_bytes_per_second: Option<u64>,
}

impl UreqTransport {
    pub fn new(agent: ureq::Agent) -> Self {
        Self {
            agent,
            max_bytes_per_second: None,
        }
    }

    pub fn with_network_phase_timeout(timeout: Duration) -> Self {
        let tls_config = ureq::tls::TlsConfig::builder()
            .provider(ureq::tls::TlsProvider::NativeTls)
            .root_certs(ureq::tls::RootCerts::PlatformVerifier)
            .build();
        Self {
            agent: ureq::Agent::config_builder()
                .tls_config(tls_config)
                .timeout_resolve(Some(timeout))
                .timeout_connect(Some(timeout))
                .timeout_send_request(Some(timeout))
                .timeout_recv_response(Some(timeout))
                .timeout_per_read(Some(timeout))
                .build()
                .new_agent(),
            max_bytes_per_second: None,
        }
    }

    pub fn with_bandwidth_limit(mut self, bytes_per_second: u64) -> Self {
        self.max_bytes_per_second = (bytes_per_second != 0).then_some(bytes_per_second);
        self
    }
}

impl Default for UreqTransport {
    fn default() -> Self {
        Self::with_network_phase_timeout(Duration::from_secs(DEFAULT_NETWORK_PHASE_TIMEOUT_SECONDS))
    }
}

impl StaticTransport for UreqTransport {
    fn download(
        &self,
        url: &str,
        max_bytes: u64,
        resume_from: u64,
        sink: &mut dyn FnMut(&[u8]) -> Result<(), TransportError>,
    ) -> Result<DownloadOutcome, TransportError> {
        let mut request = self.agent.get(url);
        if resume_from != 0 {
            request = request.header("Range", format!("bytes={resume_from}-"));
        }
        let mut response = request.call()?;
        let status = response.status().as_u16();
        let expected_status = if resume_from == 0 { 200 } else { 206 };
        if resume_from != 0 && status == 200 {
            return Err(TransportError::RangeRequestIgnored { url: url.into() });
        }
        if status != expected_status {
            return Err(TransportError::HttpStatus {
                url: url.into(),
                status,
            });
        }
        if let Some(content_length) = response.body_mut().content_length()
            && content_length > max_bytes
        {
            return Err(TransportError::ResponseTooLarge {
                url: url.into(),
                max_bytes,
            });
        }
        let mut response_bytes = 0u64;
        let mut reader = response
            .body_mut()
            .as_reader()
            .take(max_bytes.saturating_add(1));
        let started = Instant::now();
        let mut chunk = [0u8; 16 * 1024];
        loop {
            let read = reader.read(&mut chunk)?;
            if read == 0 {
                break;
            }
            response_bytes = response_bytes.saturating_add(read as u64);
            sink(&chunk[..read])?;
            if let Some(rate) = self.max_bytes_per_second {
                let expected = Duration::from_secs_f64(response_bytes as f64 / rate as f64);
                let elapsed = started.elapsed();
                if expected > elapsed {
                    std::thread::sleep(expected - elapsed);
                }
            }
        }
        if response_bytes > max_bytes {
            return Err(TransportError::ResponseTooLarge {
                url: url.into(),
                max_bytes,
            });
        }
        Ok(DownloadOutcome {
            resumed: resume_from != 0,
            response_bytes,
        })
    }
}

pub struct CatalogDownloader<T> {
    transport: T,
    max_index_bytes: u64,
    max_bundle_bytes: u64,
}

impl<T: StaticTransport> CatalogDownloader<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            max_index_bytes: DEFAULT_MAX_INDEX_BYTES,
            max_bundle_bytes: DEFAULT_MAX_BUNDLE_BYTES,
        }
    }

    pub fn with_limits(mut self, max_index_bytes: u64, max_bundle_bytes: u64) -> Self {
        self.max_index_bytes = max_index_bytes;
        self.max_bundle_bytes = max_bundle_bytes;
        self
    }

    pub fn download_and_install_from_mirrors(
        &self,
        base_urls: &[&str],
        cache: &CatalogCache,
        keys: &TrustedKeys,
        now_epoch_seconds: u64,
    ) -> Result<CatalogDownloadReport, TransportError> {
        self.download_and_install_from_mirrors_with_cancellation(
            base_urls,
            cache,
            keys,
            now_epoch_seconds,
            || false,
        )
    }

    pub fn download_and_install_from_mirrors_with_cancellation(
        &self,
        base_urls: &[&str],
        cache: &CatalogCache,
        keys: &TrustedKeys,
        now_epoch_seconds: u64,
        mut should_cancel: impl FnMut() -> bool,
    ) -> Result<CatalogDownloadReport, TransportError> {
        if should_cancel() {
            return Err(TransportError::Cancelled);
        }
        if base_urls.is_empty() {
            return Err(TransportError::InvalidBaseUrl(
                "at least one catalog mirror is required".into(),
            ));
        }
        let _update_lock = cache.lock_update()?;
        let mut failures = Vec::new();
        for base_url in base_urls {
            match self.download_and_install_locked(
                base_url,
                cache,
                keys,
                now_epoch_seconds,
                &mut should_cancel,
            ) {
                Ok(report) => return Ok(report),
                Err(TransportError::Cancelled) => return Err(TransportError::Cancelled),
                Err(error) => failures.push(format!("{base_url}: {error}")),
            }
        }
        Err(TransportError::NoUsableMirror(failures))
    }

    pub fn download_and_install(
        &self,
        base_url: &str,
        cache: &CatalogCache,
        keys: &TrustedKeys,
        now_epoch_seconds: u64,
    ) -> Result<CatalogDownloadReport, TransportError> {
        self.download_and_install_with_cancellation(
            base_url,
            cache,
            keys,
            now_epoch_seconds,
            || false,
        )
    }

    pub fn download_and_install_with_cancellation(
        &self,
        base_url: &str,
        cache: &CatalogCache,
        keys: &TrustedKeys,
        now_epoch_seconds: u64,
        mut should_cancel: impl FnMut() -> bool,
    ) -> Result<CatalogDownloadReport, TransportError> {
        if should_cancel() {
            return Err(TransportError::Cancelled);
        }
        let _update_lock = cache.lock_update()?;
        self.download_and_install_locked(
            base_url,
            cache,
            keys,
            now_epoch_seconds,
            &mut should_cancel,
        )
    }

    fn download_and_install_locked(
        &self,
        base_url: &str,
        cache: &CatalogCache,
        keys: &TrustedKeys,
        now_epoch_seconds: u64,
        should_cancel: &mut impl FnMut() -> bool,
    ) -> Result<CatalogDownloadReport, TransportError> {
        let base_url = validate_base_url(base_url)?;
        let index_url = join_static_url(&base_url, "index.json")?;
        let index_bytes = self.transport.get(&index_url, self.max_index_bytes)?;
        if should_cancel() {
            return Err(TransportError::Cancelled);
        }
        let index: SignedCatalogIndex = serde_json::from_slice(&index_bytes)?;
        validate_index(&index, keys, now_epoch_seconds, StalePolicy::Reject)?;

        let mut bundles_installed = 0usize;
        let mut bundles_reused = 0usize;
        let mut bundle_bytes_downloaded = 0u64;
        for descriptor in &index.payload.bundles {
            if should_cancel() {
                return Err(TransportError::Cancelled);
            }
            if cache.cached_bundle_download_is_valid(descriptor)? {
                bundles_reused += 1;
                continue;
            }
            let response_bytes =
                self.download_bundle_resumable(&base_url, descriptor, cache, should_cancel)?;
            bundle_bytes_downloaded = bundle_bytes_downloaded.saturating_add(response_bytes);
            bundles_installed += 1;
        }
        if should_cancel() {
            return Err(TransportError::Cancelled);
        }
        let index_path = cache.install_signed_index(&index, keys, now_epoch_seconds)?;
        Ok(CatalogDownloadReport {
            index_version: index.payload.index_version,
            bundles_installed,
            bundles_reused,
            index_bytes: index_bytes.len() as u64,
            bundle_bytes_downloaded,
            source_base_url: base_url,
            index_path,
        })
    }

    fn download_bundle_resumable(
        &self,
        base_url: &str,
        descriptor: &BundleDescriptor,
        cache: &CatalogCache,
        should_cancel: &mut impl FnMut() -> bool,
    ) -> Result<u64, TransportError> {
        if descriptor.bytes > self.max_bundle_bytes {
            return Err(TransportError::ResponseTooLarge {
                url: format!("bundle {}", descriptor.bundle_id),
                max_bytes: self.max_bundle_bytes,
            });
        }
        let bundle_url = join_static_url(
            base_url,
            &format!("bundles/{}", descriptor.object_file_name()),
        )?;
        let partial_path = cache.partial_bundle_path(descriptor);
        let mut partial_len = match std::fs::metadata(&partial_path) {
            Ok(metadata) => metadata.len(),
            Err(_) => 0,
        };
        if partial_len > descriptor.bytes {
            let _ = std::fs::remove_file(&partial_path);
            partial_len = 0;
        }
        if partial_len == descriptor.bytes && partial_len > 0 {
            let bytes = std::fs::read(&partial_path)?;
            if cache.install_bundle_download(descriptor, &bytes).is_ok() {
                let _ = std::fs::remove_file(&partial_path);
                return Ok(0);
            }
            let _ = std::fs::remove_file(&partial_path);
            partial_len = 0;
        }
        if let Some(parent) = partial_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let mut response_bytes = 0u64;
        let mut restarted = false;
        loop {
            let resume_from = partial_len;
            let mut total_bytes = resume_from;
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&partial_path)?;
            let remaining_bytes = descriptor.bytes.saturating_sub(resume_from);
            let result =
                self.transport
                    .download(&bundle_url, remaining_bytes, resume_from, &mut |chunk| {
                        if should_cancel() {
                            return Err(TransportError::Cancelled);
                        }
                        total_bytes = total_bytes.saturating_add(chunk.len() as u64);
                        if total_bytes > descriptor.bytes {
                            return Err(TransportError::ResponseTooLarge {
                                url: bundle_url.clone(),
                                max_bytes: descriptor.bytes,
                            });
                        }
                        file.write_all(chunk)?;
                        Ok(())
                    });
            let outcome = match result {
                Err(TransportError::RangeRequestIgnored { .. })
                    if resume_from != 0 && !restarted =>
                {
                    drop(file);
                    partial_len = 0;
                    std::fs::OpenOptions::new()
                        .create(true)
                        .write(true)
                        .truncate(true)
                        .open(&partial_path)?;
                    restarted = true;
                    continue;
                }
                result => result?,
            };
            response_bytes = response_bytes.saturating_add(outcome.response_bytes);
            file.sync_all()?;
            drop(file);
            break;
        }

        if should_cancel() {
            return Err(TransportError::Cancelled);
        }
        let bytes = std::fs::read(&partial_path)?;
        if bytes.len() as u64 != descriptor.bytes {
            return Err(TransportError::IncompleteDownload {
                url: bundle_url,
                expected_bytes: descriptor.bytes,
                actual_bytes: bytes.len() as u64,
            });
        }
        let install_result = cache.install_bundle_download(descriptor, &bytes);
        let corrupt_download = matches!(
            &install_result,
            Err(CatalogError::BundleDigestMismatch { .. } | CatalogError::BundleSizeMismatch { .. })
        );
        if install_result.is_ok() || corrupt_download {
            let _ = std::fs::remove_file(&partial_path);
        }
        install_result?;
        Ok(response_bytes)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CatalogDownloadReport {
    pub index_version: u64,
    pub bundles_installed: usize,
    pub bundles_reused: usize,
    pub index_bytes: u64,
    pub bundle_bytes_downloaded: u64,
    pub source_base_url: String,
    pub index_path: PathBuf,
}

#[derive(Debug, Error)]
pub enum TransportError {
    #[error(transparent)]
    Http(#[from] ureq::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Catalog(#[from] CatalogError),
    #[error("static catalog URL is invalid: {0}")]
    InvalidBaseUrl(String),
    #[error("static catalog transport configuration is invalid: {0}")]
    InvalidTransportConfig(String),
    #[error("static catalog endpoint {url} returned HTTP {status}")]
    HttpStatus { url: String, status: u16 },
    #[error("static catalog response from {url} exceeds {max_bytes} bytes")]
    ResponseTooLarge { url: String, max_bytes: u64 },
    #[error("static catalog endpoint ignored the resume range for {url}")]
    RangeRequestIgnored { url: String },
    #[error("static catalog download from {url} ended at {actual_bytes} of {expected_bytes} bytes")]
    IncompleteDownload {
        url: String,
        expected_bytes: u64,
        actual_bytes: u64,
    },
    #[error("static catalog download was cancelled")]
    Cancelled,
    #[error("no catalog mirror was usable: {}", .0.join("; "))]
    NoUsableMirror(Vec<String>),
}

fn validate_base_url(base_url: &str) -> Result<String, TransportError> {
    let trimmed = base_url.trim().trim_end_matches('/');
    if trimmed.is_empty()
        || !(trimmed.starts_with("https://") || trimmed.starts_with("http://"))
        || trimmed
            .chars()
            .any(|character| character.is_whitespace() || matches!(character, '?' | '#'))
    {
        return Err(TransportError::InvalidBaseUrl(base_url.into()));
    }
    Ok(trimmed.to_string())
}

fn join_static_url(base_url: &str, path: &str) -> Result<String, TransportError> {
    if path.starts_with('/') || path.contains("..") || path.contains('\\') {
        return Err(TransportError::InvalidBaseUrl(format!(
            "unsafe static catalog path {path}"
        )));
    }
    Ok(format!("{base_url}/{path}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;

    use sha2::Digest as _;
    use wcleaner_catalog::{
        BundleDescriptor, CATALOG_SCHEMA_VERSION, CatalogBundle, CatalogError, CatalogIndexPayload,
        CatalogRecord, descriptor_for_bundle_bytes, encode_bundle_compressed, sign_index_payload,
        signing_key_from_seed_hex, trusted_key_from_hex,
    };
    use wcleaner_core::Confidence;
    use wcleaner_tracing::{
        NormalizedOperation, NormalizedTarget, NormalizedTrace, NormalizedTraceRecord,
        ReplayDisposition, ReplaySummary, ScopedPath, TraceArchitecture, TraceBeforeState, TraceOs,
        TracePathScope,
    };

    fn encode_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn signing_key() -> wcleaner_catalog::CatalogSigningKey {
        signing_key_from_seed_hex(&encode_hex(&[11u8; 32])).unwrap()
    }

    fn trusted_keys() -> TrustedKeys {
        let verifying = signing_key().verifying_key_bytes();
        TrustedKeys::new(vec![
            trusted_key_from_hex("catalog-2026", &encode_hex(&verifying), 0, None).unwrap(),
        ])
    }

    fn record() -> CatalogRecord {
        CatalogRecord {
            record_id: "fixture-1".into(),
            product_id: "{FIXTURE}".into(),
            display_name: "Fixture App".into(),
            version: "1.0.0".into(),
            locale: "en-US".into(),
            architecture: TraceArchitecture::X64,
            normalized_trace: NormalizedTrace {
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
            },
            provenance: None,
        }
    }

    fn fixture_bundle() -> CatalogBundle {
        CatalogBundle {
            schema_version: CATALOG_SCHEMA_VERSION,
            bundle_id: "bundle-fixture".into(),
            created_epoch_seconds: 100,
            records: vec![record()],
        }
    }

    fn bundle_bytes() -> (Vec<u8>, BundleDescriptor) {
        let bundle = fixture_bundle();
        let bytes = serde_json::to_vec_pretty(&bundle).unwrap();
        let digest = sha2::Sha256::digest(&bytes);
        (
            bytes,
            BundleDescriptor {
                bundle_id: bundle.bundle_id,
                sha256: encode_hex(&digest),
                bytes: 0,
                record_count: 1,
                compression: wcleaner_catalog::BundleCompression::None,
            },
        )
    }

    fn signed_index(
        descriptor: &BundleDescriptor,
        expires_epoch_seconds: u64,
    ) -> SignedCatalogIndex {
        sign_index_payload(
            CatalogIndexPayload {
                schema_version: CATALOG_SCHEMA_VERSION,
                index_version: 1,
                generated_epoch_seconds: 100,
                expires_epoch_seconds,
                minimum_reader_schema_version: CATALOG_SCHEMA_VERSION,
                bundles: vec![descriptor.clone()],
                revoked_record_ids: BTreeSet::new(),
            },
            "catalog-2026",
            &signing_key(),
        )
        .unwrap()
    }

    fn start_server(routes: Vec<(String, Vec<u8>)>, expected_connections: usize) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        thread::spawn(move || {
            for _ in 0..expected_connections {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                let mut request_bytes = Vec::new();
                let mut chunk = [0u8; 1024];
                while let Ok(read) = stream.read(&mut chunk) {
                    if read == 0 {
                        break;
                    }
                    request_bytes.extend_from_slice(&chunk[..read]);
                    if request_bytes.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                }
                let request = String::from_utf8_lossy(&request_bytes);
                let path = request
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/");
                let route = routes.iter().find(|(route, _)| route == path);
                let (status, reason, body) = if let Some((_, body)) = route {
                    (200, "OK", body.clone())
                } else {
                    (404, "Not Found", b"not found".to_vec())
                };
                let headers = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\nContent-Type: application/octet-stream\r\n\r\n",
                    body.len()
                );
                stream.write_all(headers.as_bytes()).unwrap();
                stream.write_all(&body).unwrap();
            }
        });
        format!("http://{address}")
    }

    struct ScriptedTransport {
        responses: BTreeMap<String, Vec<u8>>,
        calls: Arc<Mutex<Vec<String>>>,
        cancel_flag: Option<Arc<AtomicBool>>,
    }

    impl StaticTransport for ScriptedTransport {
        fn download(
            &self,
            url: &str,
            max_bytes: u64,
            resume_from: u64,
            sink: &mut dyn FnMut(&[u8]) -> Result<(), TransportError>,
        ) -> Result<DownloadOutcome, TransportError> {
            self.calls.lock().unwrap().push(if resume_from == 0 {
                url.into()
            } else {
                format!("{url}#range={resume_from}:max={max_bytes}")
            });
            let mut bytes =
                self.responses
                    .get(url)
                    .cloned()
                    .ok_or_else(|| TransportError::HttpStatus {
                        url: url.into(),
                        status: 404,
                    })?;
            if resume_from as usize > bytes.len() {
                return Err(TransportError::HttpStatus {
                    url: url.into(),
                    status: 416,
                });
            }
            let bytes = bytes.split_off(resume_from as usize);
            if bytes.len() as u64 > max_bytes {
                return Err(TransportError::ResponseTooLarge {
                    url: url.into(),
                    max_bytes,
                });
            }
            if url.contains("/bundles/")
                && let Some(flag) = &self.cancel_flag
            {
                flag.store(true, Ordering::SeqCst);
            }
            let response_bytes = bytes.len() as u64;
            for chunk in bytes.chunks(4096) {
                sink(chunk)?;
            }
            Ok(DownloadOutcome {
                resumed: resume_from != 0,
                response_bytes,
            })
        }
    }

    struct ChunkedCancellationTransport {
        index_bytes: Vec<u8>,
        chunks: Vec<Vec<u8>>,
        cancel_flag: Arc<AtomicBool>,
    }

    impl StaticTransport for ChunkedCancellationTransport {
        fn download(
            &self,
            url: &str,
            _max_bytes: u64,
            resume_from: u64,
            sink: &mut dyn FnMut(&[u8]) -> Result<(), TransportError>,
        ) -> Result<DownloadOutcome, TransportError> {
            assert_eq!(resume_from, 0);
            if url.ends_with("/index.json") {
                sink(&self.index_bytes)?;
                return Ok(DownloadOutcome {
                    resumed: false,
                    response_bytes: self.index_bytes.len() as u64,
                });
            }
            let mut response_bytes = 0;
            for (index, chunk) in self.chunks.iter().enumerate() {
                sink(chunk)?;
                response_bytes += chunk.len() as u64;
                if index == 0 {
                    self.cancel_flag.store(true, Ordering::SeqCst);
                }
            }
            Ok(DownloadOutcome {
                resumed: false,
                response_bytes,
            })
        }
    }

    #[test]
    fn cancellation_during_bundle_chunks_preserves_resumable_partial() {
        let first = vec![1u8; 4096];
        let second = vec![2u8; 4096];
        let mut complete = first.clone();
        complete.extend_from_slice(&second);
        let descriptor = BundleDescriptor {
            bundle_id: "chunked-cancel".into(),
            sha256: encode_hex(&sha2::Sha256::digest(&complete)),
            bytes: complete.len() as u64,
            record_count: 1,
            compression: wcleaner_catalog::BundleCompression::None,
        };
        let index = signed_index(&descriptor, 400);
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let transport = ChunkedCancellationTransport {
            index_bytes: serde_json::to_vec(&index).unwrap(),
            chunks: vec![first.clone(), second],
            cancel_flag: cancel_flag.clone(),
        };
        let temp = tempfile::tempdir().unwrap();
        let cache = CatalogCache::new(temp.path());
        let result = CatalogDownloader::new(transport).download_and_install_with_cancellation(
            "http://catalog.test",
            &cache,
            &trusted_keys(),
            150,
            || cancel_flag.load(Ordering::SeqCst),
        );
        assert!(matches!(result, Err(TransportError::Cancelled)));
        assert_eq!(
            std::fs::read(cache.partial_bundle_path(&descriptor)).unwrap(),
            first
        );
        assert!(!temp.path().join("indexes").exists());
    }

    #[test]
    fn transport_config_loads_ordered_mirrors_and_rejects_invalid_shapes() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("catalog-transport.json");
        std::fs::write(
            &path,
            serde_json::json!({
                "schema_version": 1,
                "mirrors": ["https://primary.example/catalog", "https://mirror.example/catalog"],
                "max_index_bytes": 2048,
                "max_bundle_bytes": 4096,
                "max_download_bytes_per_second": 1024
            })
            .to_string(),
        )
        .unwrap();
        let config = load_transport_config(&path).unwrap();
        assert_eq!(config.mirrors.len(), 2);
        assert_eq!(config.max_index_bytes, Some(2048));

        let mut duplicate = config.clone();
        duplicate.mirrors = vec![
            "https://primary.example/catalog".into(),
            "https://primary.example/catalog/".into(),
        ];
        assert!(matches!(
            validate_transport_config(&duplicate),
            Err(TransportError::InvalidTransportConfig(_))
        ));
        let mut empty = config.clone();
        empty.mirrors.clear();
        assert!(matches!(
            validate_transport_config(&empty),
            Err(TransportError::InvalidTransportConfig(_))
        ));
        let mut zero_limit = config;
        zero_limit.max_bundle_bytes = Some(0);
        assert!(matches!(
            validate_transport_config(&zero_limit),
            Err(TransportError::InvalidTransportConfig(_))
        ));
    }

    #[test]
    fn ureq_bandwidth_limit_throttles_loopback_downloads() {
        let body = vec![42u8; 32 * 1024];
        let base_url = start_server(vec![("/object".into(), body.clone())], 1);
        let transport = UreqTransport::default().with_bandwidth_limit(32 * 1024);
        let started = std::time::Instant::now();
        let downloaded = transport
            .get(&format!("{base_url}/object"), body.len() as u64)
            .unwrap();
        assert_eq!(downloaded, body);
        assert!(started.elapsed() >= std::time::Duration::from_millis(750));
    }

    #[test]
    fn ureq_network_timeout_bounds_stalled_response() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        thread::spawn(move || {
            if let Ok((_stream, _)) = listener.accept() {
                thread::sleep(Duration::from_secs(3));
            }
        });
        let transport = UreqTransport::with_network_phase_timeout(Duration::from_millis(200));
        let started = std::time::Instant::now();
        let result = transport.get(&format!("http://{address}/stalled"), 1024);
        let elapsed = started.elapsed();
        assert!(matches!(
            result,
            Err(TransportError::Http(ureq::Error::Timeout(_)))
        ));
        assert!(elapsed >= Duration::from_millis(100));
        assert!(elapsed < Duration::from_secs(2));
    }

    #[test]
    fn active_update_lock_prevents_network_download() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let transport = ScriptedTransport {
            responses: BTreeMap::new(),
            calls: calls.clone(),
            cancel_flag: None,
        };
        let temp = tempfile::tempdir().unwrap();
        let cache = CatalogCache::new(temp.path());
        let _lock = cache.lock_update().unwrap();
        let result = CatalogDownloader::new(transport).download_and_install(
            "http://catalog.test",
            &cache,
            &trusted_keys(),
            150,
        );
        assert!(matches!(
            result,
            Err(TransportError::Catalog(CatalogError::CacheUpdateInProgress))
        ));
        assert!(calls.lock().unwrap().is_empty());
        assert!(!temp.path().join("indexes").exists());
    }

    #[test]
    fn cancellation_before_download_performs_no_network_or_cache_install() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let transport = ScriptedTransport {
            responses: BTreeMap::new(),
            calls: calls.clone(),
            cancel_flag: None,
        };
        let temp = tempfile::tempdir().unwrap();
        let result = CatalogDownloader::new(transport).download_and_install_with_cancellation(
            "http://catalog.test",
            &CatalogCache::new(temp.path()),
            &trusted_keys(),
            150,
            || true,
        );
        assert!(matches!(result, Err(TransportError::Cancelled)));
        assert!(calls.lock().unwrap().is_empty());
        assert!(!temp.path().join("indexes").exists());
    }

    #[test]
    fn cancellation_after_bundle_response_prevents_index_install() {
        let (bytes, mut descriptor) = bundle_bytes();
        descriptor.bytes = bytes.len() as u64;
        let index = signed_index(&descriptor, 400);
        let base_url = "http://catalog.test";
        let bundle_url = format!("{base_url}/bundles/{}", descriptor.object_file_name());
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(Mutex::new(Vec::new()));
        let transport = ScriptedTransport {
            responses: BTreeMap::from([
                (
                    format!("{base_url}/index.json"),
                    serde_json::to_vec(&index).unwrap(),
                ),
                (bundle_url, bytes),
            ]),
            calls: calls.clone(),
            cancel_flag: Some(cancel_flag.clone()),
        };
        let temp = tempfile::tempdir().unwrap();
        let result = CatalogDownloader::new(transport).download_and_install_with_cancellation(
            base_url,
            &CatalogCache::new(temp.path()),
            &trusted_keys(),
            150,
            || cancel_flag.load(Ordering::SeqCst),
        );
        assert!(matches!(result, Err(TransportError::Cancelled)));
        assert_eq!(calls.lock().unwrap().len(), 2);
        assert!(!temp.path().join("indexes").exists());
    }

    #[test]
    fn interrupted_bundle_download_resumes_from_partial_response() {
        let (bytes, mut descriptor) = bundle_bytes();
        descriptor.bytes = bytes.len() as u64;
        let index_bytes = serde_json::to_vec(&signed_index(&descriptor, 400)).unwrap();
        let base_url = "http://catalog.test";
        let bundle_url = format!("{base_url}/bundles/{}", descriptor.object_file_name());
        let split = bytes.len() / 2;
        let calls = Arc::new(Mutex::new(Vec::new()));
        let first_transport = ScriptedTransport {
            responses: BTreeMap::from([
                (format!("{base_url}/index.json"), index_bytes.clone()),
                (bundle_url.clone(), bytes[..split].to_vec()),
            ]),
            calls: calls.clone(),
            cancel_flag: None,
        };
        let temp = tempfile::tempdir().unwrap();
        let cache = CatalogCache::new(temp.path());
        let partial_path = cache.partial_bundle_path(&descriptor);
        let first = CatalogDownloader::new(first_transport).download_and_install(
            base_url,
            &cache,
            &trusted_keys(),
            150,
        );
        assert!(matches!(
            first,
            Err(TransportError::IncompleteDownload { .. })
        ));
        assert_eq!(std::fs::read(&partial_path).unwrap(), bytes[..split]);
        assert!(!temp.path().join("indexes").exists());

        let second_transport = ScriptedTransport {
            responses: BTreeMap::from([
                (format!("{base_url}/index.json"), index_bytes),
                (bundle_url.clone(), bytes.clone()),
            ]),
            calls: calls.clone(),
            cancel_flag: None,
        };
        let report = CatalogDownloader::new(second_transport)
            .download_and_install(base_url, &cache, &trusted_keys(), 150)
            .unwrap();
        assert_eq!(report.bundles_installed, 1);
        assert_eq!(report.bundle_bytes_downloaded, (bytes.len() - split) as u64);
        assert!(cache.cached_bundle_download_is_valid(&descriptor).unwrap());
        assert!(!partial_path.exists());
        assert_eq!(
            calls.lock().unwrap().last().unwrap(),
            &format!("{bundle_url}#range={split}:max={}", bytes.len() - split)
        );
    }

    #[test]
    fn ignored_range_restarts_partial_download_once() {
        struct RangeIgnoringTransport {
            responses: BTreeMap<String, Vec<u8>>,
        }

        impl StaticTransport for RangeIgnoringTransport {
            fn download(
                &self,
                url: &str,
                _max_bytes: u64,
                resume_from: u64,
                sink: &mut dyn FnMut(&[u8]) -> Result<(), TransportError>,
            ) -> Result<DownloadOutcome, TransportError> {
                if resume_from != 0 {
                    return Err(TransportError::RangeRequestIgnored { url: url.into() });
                }
                let bytes = self.responses.get(url).unwrap().clone();
                let response_bytes = bytes.len() as u64;
                sink(&bytes)?;
                Ok(DownloadOutcome {
                    resumed: false,
                    response_bytes,
                })
            }
        }

        let (bytes, mut descriptor) = bundle_bytes();
        descriptor.bytes = bytes.len() as u64;
        let index = signed_index(&descriptor, 400);
        let base_url = "http://catalog.test";
        let bundle_url = format!("{base_url}/bundles/{}", descriptor.object_file_name());
        let temp = tempfile::tempdir().unwrap();
        let cache = CatalogCache::new(temp.path());
        let partial_path = cache.partial_bundle_path(&descriptor);
        std::fs::create_dir_all(partial_path.parent().unwrap()).unwrap();
        let split = bytes.len() / 2;
        std::fs::write(&partial_path, &bytes[..split]).unwrap();
        let transport = RangeIgnoringTransport {
            responses: BTreeMap::from([
                (
                    format!("{base_url}/index.json"),
                    serde_json::to_vec(&index).unwrap(),
                ),
                (bundle_url, bytes.clone()),
            ]),
        };
        let report = CatalogDownloader::new(transport)
            .download_and_install(base_url, &cache, &trusted_keys(), 150)
            .unwrap();
        assert_eq!(report.bundle_bytes_downloaded, bytes.len() as u64);
        assert!(cache.cached_bundle_download_is_valid(&descriptor).unwrap());
        assert!(!partial_path.exists());
    }

    #[test]
    fn valid_cached_bundle_is_reused_without_download() {
        let (bytes, mut descriptor) = bundle_bytes();
        descriptor.bytes = bytes.len() as u64;
        let index = signed_index(&descriptor, 400);
        let base_url = "http://catalog.test";
        let calls = Arc::new(Mutex::new(Vec::new()));
        let transport = ScriptedTransport {
            responses: BTreeMap::from([(
                format!("{base_url}/index.json"),
                serde_json::to_vec(&index).unwrap(),
            )]),
            calls: calls.clone(),
            cancel_flag: None,
        };
        let temp = tempfile::tempdir().unwrap();
        let cache = CatalogCache::new(temp.path());
        cache.install_bundle_download(&descriptor, &bytes).unwrap();
        let report = CatalogDownloader::new(transport)
            .download_and_install(base_url, &cache, &trusted_keys(), 150)
            .unwrap();
        assert_eq!(report.bundles_installed, 0);
        assert_eq!(report.bundles_reused, 1);
        assert_eq!(report.bundle_bytes_downloaded, 0);
        assert_eq!(calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn mirrors_are_tried_in_order_and_success_reports_source() {
        let (bytes, mut descriptor) = bundle_bytes();
        descriptor.bytes = bytes.len() as u64;
        let index = signed_index(&descriptor, 400);
        let good_url = "http://good.test";
        let calls = Arc::new(Mutex::new(Vec::new()));
        let transport = ScriptedTransport {
            responses: BTreeMap::from([
                (
                    format!("{good_url}/index.json"),
                    serde_json::to_vec(&index).unwrap(),
                ),
                (
                    format!("{good_url}/bundles/{}", descriptor.object_file_name()),
                    bytes,
                ),
            ]),
            calls: calls.clone(),
            cancel_flag: None,
        };
        let temp = tempfile::tempdir().unwrap();
        let cache = CatalogCache::new(temp.path());
        let report = CatalogDownloader::new(transport)
            .download_and_install_from_mirrors(
                &["http://bad.test", good_url],
                &cache,
                &trusted_keys(),
                150,
            )
            .unwrap();
        assert_eq!(report.source_base_url, good_url);
        assert_eq!(report.bundles_installed, 1);
        assert_eq!(
            calls.lock().unwrap()[0],
            "http://bad.test/index.json".to_string()
        );
    }

    #[test]
    fn cancellation_does_not_fall_over_to_another_mirror() {
        let (bytes, mut descriptor) = bundle_bytes();
        descriptor.bytes = bytes.len() as u64;
        let index = signed_index(&descriptor, 400);
        let good_url = "http://good.test";
        let cancel_flag = Arc::new(AtomicBool::new(true));
        let transport = ScriptedTransport {
            responses: BTreeMap::from([
                (
                    format!("{good_url}/index.json"),
                    serde_json::to_vec(&index).unwrap(),
                ),
                (
                    format!("{good_url}/bundles/{}", descriptor.object_file_name()),
                    bytes,
                ),
            ]),
            calls: Arc::new(Mutex::new(Vec::new())),
            cancel_flag: Some(cancel_flag),
        };
        let temp = tempfile::tempdir().unwrap();
        let cache = CatalogCache::new(temp.path());
        assert!(matches!(
            CatalogDownloader::new(transport).download_and_install_from_mirrors_with_cancellation(
                &["http://bad.test", good_url],
                &cache,
                &trusted_keys(),
                150,
                || true,
            ),
            Err(TransportError::Cancelled)
        ));
    }

    #[test]
    fn signed_static_catalog_download_populates_offline_cache() {
        let (bytes, mut descriptor) = bundle_bytes();
        descriptor.bytes = bytes.len() as u64;
        let index = signed_index(&descriptor, 400);
        let index_bytes = serde_json::to_vec(&index).unwrap();
        let base_url = start_server(
            vec![
                ("/index.json".into(), index_bytes),
                (format!("/bundles/{}", descriptor.object_file_name()), bytes),
            ],
            2,
        );
        let temp = tempfile::tempdir().unwrap();
        let cache = CatalogCache::new(temp.path());
        let downloader = CatalogDownloader::new(UreqTransport::default());
        let report = downloader
            .download_and_install(&base_url, &cache, &trusted_keys(), 250)
            .unwrap();
        assert_eq!(report.index_version, 1);
        assert_eq!(report.bundles_installed, 1);
        let cached = cache.load_last_known_good(&trusted_keys(), 250).unwrap();
        assert_eq!(cached.records.len(), 1);
    }

    #[test]
    fn compressed_signed_bundle_download_populates_offline_cache() {
        let bytes = encode_bundle_compressed(&fixture_bundle()).unwrap();
        assert!(bytes.starts_with(&[0x1f, 0x8b]));
        let descriptor = descriptor_for_bundle_bytes("bundle-fixture", &bytes).unwrap();
        let index = signed_index(&descriptor, 400);
        let index_bytes = serde_json::to_vec(&index).unwrap();
        let base_url = start_server(
            vec![
                ("/index.json".into(), index_bytes),
                (format!("/bundles/{}", descriptor.object_file_name()), bytes),
            ],
            2,
        );
        let temp = tempfile::tempdir().unwrap();
        let cache = CatalogCache::new(temp.path());
        let downloader = CatalogDownloader::new(UreqTransport::default());
        let report = downloader
            .download_and_install(&base_url, &cache, &trusted_keys(), 250)
            .unwrap();
        assert_eq!(report.bundles_installed, 1);
        let cached = cache.load_last_known_good(&trusted_keys(), 250).unwrap();
        assert_eq!(cached.records.len(), 1);
        assert_eq!(cached.records[0].record_id, "fixture-1");
    }

    #[test]
    fn damaged_bundle_does_not_install_index_or_replace_offline_cache() {
        let (mut bytes, mut descriptor) = bundle_bytes();
        descriptor.bytes = bytes.len() as u64;
        bytes[0] ^= 1;
        let index = signed_index(&descriptor, 400);
        let index_bytes = serde_json::to_vec(&index).unwrap();
        let base_url = start_server(
            vec![
                ("/index.json".into(), index_bytes),
                (format!("/bundles/{}", descriptor.object_file_name()), bytes),
            ],
            2,
        );
        let temp = tempfile::tempdir().unwrap();
        let cache = CatalogCache::new(temp.path());
        let downloader = CatalogDownloader::new(UreqTransport::default());
        assert!(matches!(
            downloader.download_and_install(&base_url, &cache, &trusted_keys(), 250),
            Err(TransportError::Catalog(
                CatalogError::BundleDigestMismatch { .. } | CatalogError::BundleSizeMismatch { .. }
            ))
        ));
        assert!(matches!(
            cache.load_last_known_good(&trusted_keys(), 250),
            Err(CatalogError::NoUsableIndex)
        ));
    }

    #[test]
    fn stale_index_is_rejected_before_bundle_download() {
        let (bytes, mut descriptor) = bundle_bytes();
        descriptor.bytes = bytes.len() as u64;
        let index = signed_index(&descriptor, 120);
        let index_bytes = serde_json::to_vec(&index).unwrap();
        let base_url = start_server(vec![("/index.json".into(), index_bytes)], 1);
        let temp = tempfile::tempdir().unwrap();
        let cache = CatalogCache::new(temp.path());
        let downloader = CatalogDownloader::new(UreqTransport::default());
        assert!(matches!(
            downloader.download_and_install(&base_url, &cache, &trusted_keys(), 250),
            Err(TransportError::Catalog(CatalogError::StaleIndex { .. }))
        ));
    }

    #[test]
    fn oversized_index_is_rejected() {
        let base_url = start_server(vec![("/index.json".into(), vec![b' '; 64])], 1);
        let temp = tempfile::tempdir().unwrap();
        let cache = CatalogCache::new(temp.path());
        let downloader = CatalogDownloader::new(UreqTransport::default()).with_limits(8, 1024);
        assert!(matches!(
            downloader.download_and_install(&base_url, &cache, &trusted_keys(), 250),
            Err(TransportError::ResponseTooLarge { .. })
        ));
    }
}
