use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::types::{CaptureOperation, CapturedChangeRecord, CapturedTarget};

pub const POST_CAPTURE_FILE_SHA256_METADATA_KEY: &str = "post_capture_file_sha256";

pub fn attach_post_capture_file_hashes(records: &mut [CapturedChangeRecord]) -> usize {
    let mut hashes_by_path = BTreeMap::<String, Option<String>>::new();
    let mut attached = 0;
    for record in records {
        if !matches!(
            record.operation,
            CaptureOperation::Create | CaptureOperation::Rename
        ) || record
            .metadata
            .contains_key(POST_CAPTURE_FILE_SHA256_METADATA_KEY)
        {
            continue;
        }
        let CapturedTarget::File {
            normalized_path, ..
        } = &record.target
        else {
            continue;
        };
        let hash = hashes_by_path
            .entry(normalized_path.clone())
            .or_insert_with(|| sha256_file(Path::new(normalized_path)))
            .clone();
        if let Some(hash) = hash {
            record
                .metadata
                .insert(POST_CAPTURE_FILE_SHA256_METADATA_KEY.into(), hash);
            attached += 1;
        }
    }
    attached
}

fn sha256_file(path: &Path) -> Option<String> {
    let metadata = std::fs::symlink_metadata(path).ok()?;
    if !metadata.file_type().is_file() {
        return None;
    }
    let mut file = File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer).ok()?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Some(hex_lower(&hasher.finalize()))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::captured_change_records;
    use crate::types::{CaptureEvent, CaptureRecordScope, KERNEL_FILE_PROVIDER};

    #[cfg(windows)]
    #[test]
    fn create_file_hash_is_canonical_post_capture_sha256() {
        let temporary = tempfile::tempdir().unwrap();
        let file_path = temporary.path().join("created.txt");
        std::fs::write(&file_path, b"post-install-content").unwrap();
        let events = vec![CaptureEvent {
            provider: KERNEL_FILE_PROVIDER.into(),
            event_id: 30,
            task: "CreateNewFile".into(),
            file_name: Some(file_path.display().to_string()),
            ..CaptureEvent::default()
        }];
        let mut records = captured_change_records(&events, &CaptureRecordScope::default());
        assert_eq!(attach_post_capture_file_hashes(&mut records), 1);
        let hash = records[0]
            .metadata
            .get(POST_CAPTURE_FILE_SHA256_METADATA_KEY)
            .unwrap();
        assert_eq!(hash.len(), 64);
        assert!(
            hash.bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        );
        assert_eq!(hash, &hex_lower(&Sha256::digest(b"post-install-content")));
    }

    #[test]
    fn missing_and_non_create_file_records_do_not_gain_hashes() {
        let temporary = tempfile::tempdir().unwrap();
        let missing_path = temporary.path().join("missing.txt");
        let events = vec![
            CaptureEvent {
                provider: KERNEL_FILE_PROVIDER.into(),
                event_id: 30,
                task: "CreateNewFile".into(),
                file_name: Some(missing_path.display().to_string()),
                ..CaptureEvent::default()
            },
            CaptureEvent {
                provider: KERNEL_FILE_PROVIDER.into(),
                event_id: 16,
                task: "Write".into(),
                file_name: Some(missing_path.display().to_string()),
                ..CaptureEvent::default()
            },
        ];
        let mut records = captured_change_records(&events, &CaptureRecordScope::default());
        assert_eq!(attach_post_capture_file_hashes(&mut records), 0);
        assert!(records.iter().all(|record| {
            !record
                .metadata
                .contains_key(POST_CAPTURE_FILE_SHA256_METADATA_KEY)
        }));
    }
}
