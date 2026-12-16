use std::collections::BTreeMap;

use wcleaner_core::{Confidence, RegistryView};
use wcleaner_tracing::{
    CaptureCompleteness, PathScopeMapping, ReplayDisposition, ReviewReason, TRACE_SCHEMA_VERSION,
    TraceArchitecture, TraceBeforeState, TraceCapture, TraceOperation, TraceOs, TracePathScope,
    TraceRecord, TraceTarget, normalize_trace, validate_normalized_trace,
};

#[test]
fn process_include_provenance_survives_normalization_as_review_only_evidence() {
    let capture = TraceCapture {
        schema_version: TRACE_SCHEMA_VERSION,
        trace_id: "trace-process-include-fixture".into(),
        architecture: TraceArchitecture::X64,
        os: TraceOs {
            product: "Windows Server 2022".into(),
            version: "10.0".into(),
            build: 20348,
        },
        completeness: CaptureCompleteness::Complete,
        path_scopes: vec![PathScopeMapping {
            placeholder: "<PROGRAMFILES>".into(),
            root: r"C:\Program Files".into(),
            scope: TracePathScope::ProgramFiles,
        }],
        user_sid: None,
        records: vec![TraceRecord {
            sequence: 1,
            operation: TraceOperation::Create,
            target: TraceTarget::File {
                path: r"C:\Program Files\Fixture\broker-written.txt".into(),
                is_dir: false,
            },
            before_state: Some(TraceBeforeState::Absent),
            ownership_confidence: Confidence::Low,
            shared_resource: false,
            complete: true,
            metadata: BTreeMap::from([
                (
                    "capture_process_include_option".into(),
                    "exact-image-path".into(),
                ),
                ("attribution_process_id".into(), "300".into()),
            ]),
        }],
    };

    let normalized = normalize_trace(&capture).unwrap();
    assert_eq!(
        normalized.records[0].disposition,
        ReplayDisposition::RequiresReview
    );
    assert!(
        normalized.records[0]
            .review_reasons
            .contains(&ReviewReason::LowOwnershipConfidence)
    );
    assert_eq!(
        normalized.records[0]
            .metadata
            .get("capture_process_include_option")
            .map(String::as_str),
        Some("exact-image-path")
    );
    validate_normalized_trace(&normalized, 10).unwrap();

    let mut malformed = normalized.clone();
    malformed.records[0]
        .metadata
        .insert("capture_process_include_option".into(), "trusted".into());
    assert!(validate_normalized_trace(&malformed, 10).is_err());
}

#[test]
fn registry_review_evidence_remains_non_executable_data() {
    let capture = TraceCapture {
        schema_version: TRACE_SCHEMA_VERSION,
        trace_id: "trace-process-include-registry-fixture".into(),
        architecture: TraceArchitecture::X64,
        os: TraceOs {
            product: "Windows Server 2022".into(),
            version: "10.0".into(),
            build: 20348,
        },
        completeness: CaptureCompleteness::Complete,
        path_scopes: vec![],
        user_sid: None,
        records: vec![TraceRecord {
            sequence: 1,
            operation: TraceOperation::Create,
            target: TraceTarget::RegistryKey {
                key_path: r"HKLM\Software\Fixture".into(),
                view: RegistryView::X64,
            },
            before_state: Some(TraceBeforeState::Absent),
            ownership_confidence: Confidence::Low,
            shared_resource: false,
            complete: true,
            metadata: BTreeMap::from([(
                "capture_process_include_option".into(),
                "exact-image-path".into(),
            )]),
        }],
    };

    let normalized = normalize_trace(&capture).unwrap();
    assert_eq!(
        normalized.records[0].disposition,
        ReplayDisposition::RequiresReview
    );
    validate_normalized_trace(&normalized, 10).unwrap();
}
