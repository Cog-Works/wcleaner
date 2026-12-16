use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use wcleaner_capture::{
    CAPTURE_PROCESS_INCLUDE_METADATA_KEY, CaptureProcessRootResolution, CaptureRecordConversion,
    CaptureRecordConversionOptions, CaptureRecordExclusions, CaptureRecordProcessOptions,
    CaptureRecordProcessScope, CaptureRecordScope, CapturedTarget,
    captured_change_records_with_options, parse_tracerpt_xml_detailed,
};

fn volume_map() -> BTreeMap<String, String> {
    BTreeMap::from([(r"\device\harddiskvolume3".to_string(), "c:".to_string())])
}

fn process_start(
    pid: u32,
    sequence: u64,
    parent_pid: u32,
    parent_sequence: u64,
    image: &str,
    time: &str,
) -> String {
    format!(
        r#"<Event><System><Provider Name="Microsoft-Windows-Kernel-Process"/><EventID>1</EventID><TimeCreated SystemTime="{time}"/><Execution ProcessID="999" ThreadID="1"/><Task>1</Task></System><RenderingInfo><Task>ProcessStart</Task></RenderingInfo><EventData><Data Name="ProcessID">{pid}</Data><Data Name="ParentProcessID">{parent_pid}</Data><Data Name="ProcessSequenceNumber">{sequence}</Data><Data Name="ParentProcessSequenceNumber">{parent_sequence}</Data><Data Name="CreateTime">{time}</Data><Data Name="ImageName">{image}</Data></EventData></Event>"#
    )
}

fn file_create(pid: u32, path: &str, time: &str) -> String {
    format!(
        r#"<Event><System><Provider Name="Microsoft-Windows-Kernel-File"/><EventID>30</EventID><TimeCreated SystemTime="{time}"/><Execution ProcessID="{pid}" ThreadID="7"/><Task>30</Task></System><RenderingInfo><Task>CreateNewFile</Task></RenderingInfo><EventData><Data Name="FileName">{path}</Data></EventData></Event>"#
    )
}

fn registry_set_value(pid: u32, key: &str, value: &str, time: &str) -> String {
    format!(
        r#"<Event><System><Provider Name="Microsoft-Windows-Kernel-Registry"/><EventID>5</EventID><TimeCreated SystemTime="{time}"/><Execution ProcessID="{pid}" ThreadID="7"/><Task>0</Task></System><RenderingInfo><Opcode>SetValueKey</Opcode></RenderingInfo><EventData><Data Name="KeyName">{key}</Data><Data Name="ValueName">{value}</Data><Data Name="Status">0x0</Data></EventData></Event>"#
    )
}

fn synthetic_trace_xml() -> String {
    let events = [
        process_start(
            100,
            1,
            999,
            90,
            r"\Device\HarddiskVolume3\wc-fixture\setup.exe",
            "2026-12-13T20:30:20.1000000+00:00",
        ),
        process_start(
            200,
            2,
            100,
            1,
            r"\Device\HarddiskVolume3\wc-fixture\helper.exe",
            "2026-12-13T20:30:21.1000000+00:00",
        ),
        process_start(
            300,
            3,
            999,
            90,
            r"\Device\HarddiskVolume3\Windows\System32\msiexec.exe",
            "2026-12-13T20:30:22.1000000+00:00",
        ),
        process_start(
            400,
            4,
            300,
            3,
            r"\Device\HarddiskVolume3\wc-fixture\broker-child.exe",
            "2026-12-13T20:30:23.1000000+00:00",
        ),
        process_start(
            500,
            5,
            999,
            90,
            r"\Device\HarddiskVolume3\wc-fixture\noise.exe",
            "2026-12-13T20:30:24.1000000+00:00",
        ),
        file_create(
            100,
            r"\Device\HarddiskVolume3\wc-fixture\installer.txt",
            "2026-12-13T20:30:25.1000000+00:00",
        ),
        file_create(
            200,
            r"\Device\HarddiskVolume3\wc-fixture\child.txt",
            "2026-12-13T20:30:26.1000000+00:00",
        ),
        file_create(
            300,
            r"\Device\HarddiskVolume3\wc-fixture\broker.txt",
            "2026-12-13T20:30:27.1000000+00:00",
        ),
        file_create(
            400,
            r"\Device\HarddiskVolume3\wc-fixture\broker-child.txt",
            "2026-12-13T20:30:28.1000000+00:00",
        ),
        file_create(
            500,
            r"\Device\HarddiskVolume3\wc-fixture\noise.txt",
            "2026-12-13T20:30:29.1000000+00:00",
        ),
        registry_set_value(
            300,
            r"\REGISTRY\MACHINE\Software\WcFixture",
            "BrokerValue",
            "2026-12-13T20:30:30.1000000+00:00",
        ),
        registry_set_value(
            500,
            r"\REGISTRY\MACHINE\Software\WcFixture",
            "NoiseValue",
            "2026-12-13T20:30:31.1000000+00:00",
        ),
    ];
    format!("<Events>{}</Events>", events.concat())
}

fn parsed_events() -> Vec<wcleaner_capture::CaptureEvent> {
    let temporary = tempfile::tempdir().unwrap();
    let artifact = temporary.path().join("capture.xml");
    std::fs::write(&artifact, synthetic_trace_xml()).unwrap();
    let xml = std::fs::read_to_string(&artifact).unwrap();
    parse_tracerpt_xml_detailed(&xml).unwrap().events
}

fn convert(
    events: &[wcleaner_capture::CaptureEvent],
    include_descendants: bool,
) -> CaptureRecordConversion {
    captured_change_records_with_options(
        events,
        &CaptureRecordScope::default(),
        &CaptureRecordConversionOptions {
            process_scope: Some(CaptureRecordProcessScope {
                root_process_id: 100,
                include_descendants,
            }),
            volume_device_map: Some(volume_map()),
            process_options: CaptureRecordProcessOptions {
                include_image_paths: vec![PathBuf::from(r"C:\Windows\System32\msiexec.exe")],
            },
            ..CaptureRecordConversionOptions::default()
        },
    )
}

fn file_targets(conversion: &CaptureRecordConversion) -> BTreeSet<String> {
    conversion
        .records
        .iter()
        .filter_map(|record| match &record.target {
            CapturedTarget::File {
                normalized_path, ..
            } => Some(normalized_path.clone()),
            _ => None,
        })
        .collect()
}

fn registry_value_targets(conversion: &CaptureRecordConversion) -> BTreeSet<String> {
    conversion
        .records
        .iter()
        .filter_map(|record| match &record.target {
            CapturedTarget::RegistryValue {
                normalized_key_path,
                value_name,
                ..
            } => Some(format!("{normalized_key_path}\\{value_name}")),
            _ => None,
        })
        .collect()
}

#[test]
fn parsed_trace_process_include_option_admits_exact_broker_tree_and_marks_it_review_only() {
    let events = parsed_events();
    let conversion = convert(&events, true);

    assert_eq!(
        file_targets(&conversion),
        BTreeSet::from([
            r"c:\wc-fixture\installer.txt".to_string(),
            r"c:\wc-fixture\child.txt".to_string(),
            r"c:\wc-fixture\broker.txt".to_string(),
            r"c:\wc-fixture\broker-child.txt".to_string(),
        ])
    );
    assert_eq!(
        registry_value_targets(&conversion),
        BTreeSet::from([r"hklm\software\wcfixture\BrokerValue".to_string(),])
    );
    let report = conversion.process_inclusions.unwrap();
    assert_eq!(report.configured_image_paths, 1);
    assert_eq!(report.matched_process_instances, 1);
    assert_eq!(report.matching_records, 3);
    assert_eq!(report.additional_scoped_records, 3);
    for record in &conversion.records {
        let CapturedTarget::File {
            normalized_path, ..
        } = &record.target
        else {
            continue;
        };
        let marked = record
            .metadata
            .contains_key(CAPTURE_PROCESS_INCLUDE_METADATA_KEY);
        assert_eq!(
            marked,
            normalized_path.contains("broker"),
            "unexpected process-option provenance marking for {normalized_path}"
        );
    }
    for record in &conversion.records {
        let CapturedTarget::RegistryValue { value_name, .. } = &record.target else {
            continue;
        };
        assert_eq!(
            record
                .metadata
                .contains_key(CAPTURE_PROCESS_INCLUDE_METADATA_KEY),
            value_name == "BrokerValue",
            "unexpected process-option provenance marking for registry value {value_name}"
        );
    }
}

#[test]
fn parsed_trace_process_include_respects_descendant_mode_exclusions_and_root_failure() {
    let events = parsed_events();

    let process_only = convert(&events, false);
    assert_eq!(
        file_targets(&process_only),
        BTreeSet::from([
            r"c:\wc-fixture\installer.txt".to_string(),
            r"c:\wc-fixture\broker.txt".to_string(),
        ])
    );
    assert_eq!(
        registry_value_targets(&process_only),
        BTreeSet::from([r"hklm\software\wcfixture\BrokerValue".to_string(),])
    );
    let report = process_only.process_inclusions.unwrap();
    assert_eq!(report.matching_records, 2);
    assert_eq!(report.additional_scoped_records, 2);

    let excluded_descendant = captured_change_records_with_options(
        &events,
        &CaptureRecordScope::default(),
        &CaptureRecordConversionOptions {
            exclusions: CaptureRecordExclusions {
                process_image_paths: vec![PathBuf::from(r"C:\wc-fixture\broker-child.exe")],
                ..CaptureRecordExclusions::default()
            },
            process_scope: Some(CaptureRecordProcessScope {
                root_process_id: 100,
                include_descendants: true,
            }),
            volume_device_map: Some(volume_map()),
            process_options: CaptureRecordProcessOptions {
                include_image_paths: vec![PathBuf::from(r"C:\Windows\System32\msiexec.exe")],
            },
            ..CaptureRecordConversionOptions::default()
        },
    );
    assert_eq!(
        file_targets(&excluded_descendant),
        BTreeSet::from([
            r"c:\wc-fixture\installer.txt".to_string(),
            r"c:\wc-fixture\child.txt".to_string(),
            r"c:\wc-fixture\broker.txt".to_string(),
        ])
    );

    let excluded_included_root = captured_change_records_with_options(
        &events,
        &CaptureRecordScope::default(),
        &CaptureRecordConversionOptions {
            exclusions: CaptureRecordExclusions {
                process_image_paths: vec![PathBuf::from(r"C:\Windows\System32\msiexec.exe")],
                ..CaptureRecordExclusions::default()
            },
            process_scope: Some(CaptureRecordProcessScope {
                root_process_id: 100,
                include_descendants: true,
            }),
            volume_device_map: Some(volume_map()),
            process_options: CaptureRecordProcessOptions {
                include_image_paths: vec![PathBuf::from(r"C:\Windows\System32\msiexec.exe")],
            },
            ..CaptureRecordConversionOptions::default()
        },
    );
    assert_eq!(
        file_targets(&excluded_included_root),
        BTreeSet::from([
            r"c:\wc-fixture\installer.txt".to_string(),
            r"c:\wc-fixture\child.txt".to_string(),
        ])
    );
    assert!(registry_value_targets(&excluded_included_root).is_empty());
    let report = excluded_included_root.process_inclusions.unwrap();
    assert_eq!(report.matched_process_instances, 1);
    assert_eq!(report.matching_records, 0);
    assert_eq!(report.additional_scoped_records, 0);

    let missing_root = captured_change_records_with_options(
        &events,
        &CaptureRecordScope::default(),
        &CaptureRecordConversionOptions {
            process_scope: Some(CaptureRecordProcessScope {
                root_process_id: 999,
                include_descendants: true,
            }),
            volume_device_map: Some(volume_map()),
            process_options: CaptureRecordProcessOptions {
                include_image_paths: vec![PathBuf::from(r"C:\Windows\System32\msiexec.exe")],
            },
            ..CaptureRecordConversionOptions::default()
        },
    );
    assert!(missing_root.records.is_empty());
    assert_eq!(
        missing_root.process_scope.unwrap().resolution,
        CaptureProcessRootResolution::NoObservedStart
    );
    let report = missing_root.process_inclusions.unwrap();
    assert_eq!(report.matched_process_instances, 1);
    assert_eq!(report.matching_records, 0);
    assert_eq!(report.additional_scoped_records, 0);
}
