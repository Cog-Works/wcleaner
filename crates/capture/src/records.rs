use std::collections::{BTreeMap, BTreeSet};

use crate::paths::{
    normalize_path_identity, registry_path_identity, relative_path_identity, strip_registry_root,
};
use crate::processes::ProcessInstanceTable;
use crate::time::normalized_capture_system_time;
use crate::types::{
    CaptureEvent, CaptureOperation, CaptureRecordScope, CapturedChangeRecord, CapturedTarget,
    KERNEL_FILE_PROVIDER, KERNEL_REGISTRY_PROVIDER,
};

pub fn captured_change_records(
    events: &[CaptureEvent],
    scope: &CaptureRecordScope,
) -> Vec<CapturedChangeRecord> {
    let process_instances = ProcessInstanceTable::from_events(events);
    let file_root_identity = scope
        .file_root
        .as_ref()
        .map(|root| normalize_path_identity(&root.display().to_string()));
    let registry_root_identity = scope.registry_root.as_deref().map(registry_path_identity);
    let mut records = Vec::new();
    let mut names_by_file_key: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut names_by_file_object = BTreeMap::new();

    for (event_index, event) in events.iter().enumerate() {
        if event.provider == KERNEL_FILE_PROVIDER {
            let correlated_name =
                correlated_kernel_file_name(event, &names_by_file_object, &names_by_file_key);
            let rename_source = (event.task == "RenamePath")
                .then_some(correlated_name.clone())
                .flatten();
            if let (Some(file_object), Some(file_name)) = (&event.file_object, &event.file_name) {
                names_by_file_object.insert(file_object.clone(), file_name.clone());
            }
            if let (Some(file_key), Some(file_name)) = (&event.file_key, &event.file_name) {
                names_by_file_key
                    .entry(file_key.clone())
                    .or_default()
                    .insert(file_name.clone());
            }

            let Some(operation) = file_operation(event) else {
                continue;
            };
            let write_name = (event.task == "Write" && event.file_name.is_none())
                .then_some(correlated_name)
                .flatten();
            let Some(file_name) = event.file_name.as_deref().or(write_name.as_deref()) else {
                continue;
            };
            let normalized_path = normalize_path_identity(file_name);
            let scoped_relative_path = match &file_root_identity {
                Some(root_identity) => {
                    let Some(relative) = relative_path_identity(file_name, root_identity) else {
                        continue;
                    };
                    Some(relative)
                }
                None => None,
            };
            records.push(CapturedChangeRecord {
                event_index,
                provider_event_id: event.event_id,
                provider_task: event.task.clone(),
                operation,
                target: CapturedTarget::File {
                    normalized_path,
                    scoped_relative_path,
                },
                system_time: event
                    .system_time
                    .as_deref()
                    .and_then(normalized_capture_system_time),
                source_normalized_path: rename_source.as_deref().map(normalize_path_identity),
                attribution: process_instances.attribution(event),
                metadata: BTreeMap::new(),
            });
        } else if event.provider == KERNEL_REGISTRY_PROVIDER {
            if event.status != Some(0) {
                continue;
            }
            let Some((operation, key_path, value_name)) = registry_mutation(event) else {
                continue;
            };
            let normalized_key_path = registry_path_identity(&key_path);
            let scoped_relative_path = match &registry_root_identity {
                Some(root_identity) => {
                    let Some(relative) = strip_registry_root(&normalized_key_path, root_identity)
                    else {
                        continue;
                    };
                    Some(relative)
                }
                None => None,
            };
            let target = if let Some(value_name) = value_name {
                CapturedTarget::RegistryValue {
                    normalized_key_path,
                    value_name,
                    scoped_relative_path,
                }
            } else {
                CapturedTarget::RegistryKey {
                    normalized_key_path,
                    scoped_relative_path,
                }
            };
            records.push(CapturedChangeRecord {
                event_index,
                provider_event_id: event.event_id,
                provider_task: event.task.clone(),
                operation,
                target,
                system_time: event
                    .system_time
                    .as_deref()
                    .and_then(normalized_capture_system_time),
                source_normalized_path: None,
                attribution: process_instances.attribution(event),
                metadata: BTreeMap::new(),
            });
        }
    }
    records
}

fn correlated_kernel_file_name(
    event: &CaptureEvent,
    names_by_file_object: &BTreeMap<String, String>,
    names_by_file_key: &BTreeMap<String, BTreeSet<String>>,
) -> Option<String> {
    event
        .file_object
        .as_deref()
        .and_then(|file_object| names_by_file_object.get(file_object))
        .or_else(|| {
            event
                .file_key
                .as_deref()
                .and_then(|file_key| names_by_file_key.get(file_key))
                .filter(|names| names.len() == 1)
                .and_then(|names| names.iter().next())
        })
        .cloned()
}

fn file_operation(event: &CaptureEvent) -> Option<CaptureOperation> {
    match (event.event_id, event.task.as_str()) {
        (_, "Rename") | (_, "RenamePath") => Some(CaptureOperation::Rename),
        (_, "Delete") | (_, "DeleteFile") | (_, "DeletePath") => Some(CaptureOperation::Delete),
        (30, _) => Some(CaptureOperation::Create),
        (16, _) | (17, _) => Some(CaptureOperation::Modify),
        _ => None,
    }
}

fn registry_mutation(event: &CaptureEvent) -> Option<(CaptureOperation, String, Option<String>)> {
    match event.event_id {
        1 => {
            if event.disposition != Some(1) {
                return None;
            }
            registry_create_key_path(event).map(|path| (CaptureOperation::Create, path, None))
        }
        3 => event
            .key_name
            .as_ref()
            .filter(|key| !key.trim().is_empty())
            .map(|key| (CaptureOperation::Delete, key.clone(), None)),
        5 => registry_value_parts(event)
            .map(|(key, value)| (CaptureOperation::Modify, key, Some(value))),
        6 => registry_value_parts(event)
            .map(|(key, value)| (CaptureOperation::Delete, key, Some(value))),
        _ => None,
    }
}

fn registry_create_key_path(event: &CaptureEvent) -> Option<String> {
    let relative = event.relative_name.as_deref()?.trim();
    if relative.is_empty() {
        return None;
    }
    if relative.to_lowercase().starts_with("\\registry\\") {
        return Some(relative.to_string());
    }
    let base = event.base_name.as_deref()?.trim();
    if base.is_empty() {
        return None;
    }
    Some(format!(
        "{}\\{}",
        base.trim_end_matches('\\'),
        relative.trim_start_matches('\\')
    ))
}

fn registry_value_parts(event: &CaptureEvent) -> Option<(String, String)> {
    let key = event.key_name.as_deref()?.trim();
    if key.is_empty() {
        return None;
    }
    let value = event.value_name.as_deref().unwrap_or("").trim();
    let value = if value.is_empty() { "(Default)" } else { value };
    Some((key.trim_end_matches('\\').to_string(), value.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{CaptureInstanceCorrelation, KERNEL_PROCESS_PROVIDER};
    use std::path::PathBuf;

    fn process_start() -> CaptureEvent {
        CaptureEvent {
            provider: KERNEL_PROCESS_PROVIDER.into(),
            event_id: 1,
            system_time: Some("2026-12-13T20:30:20.2+00:00".into()),
            subject_process_id: Some(42),
            parent_process_id: Some(7),
            process_sequence_number: Some(9),
            parent_process_sequence_number: Some(1),
            process_create_time: Some("2026-12-13T20:30:20.1+00:00".into()),
            image_name: Some(r"C:\Fixture\app.exe".into()),
            ..CaptureEvent::default()
        }
    }

    #[test]
    fn file_records_expose_normalized_identity_and_process_evidence() {
        let events = vec![
            process_start(),
            CaptureEvent {
                provider: KERNEL_FILE_PROVIDER.into(),
                event_id: 30,
                system_time: Some("2026-12-13T20:30:25Z".into()),
                process_id: Some(42),
                task: "Create".into(),
                file_name: Some(r"C:\Fixture\Sub\file.txt".into()),
                ..CaptureEvent::default()
            },
        ];
        let records = captured_change_records(
            &events,
            &CaptureRecordScope {
                file_root: Some(PathBuf::from(r"C:\Fixture")),
                registry_root: None,
            },
        );
        assert_eq!(records.len(), 1);
        let record = &records[0];
        assert_eq!(record.operation, CaptureOperation::Create);
        assert_eq!(
            record.target,
            CapturedTarget::File {
                normalized_path: r"c:\fixture\sub\file.txt".into(),
                scoped_relative_path: Some(r"sub\file.txt".into()),
            }
        );
        assert_eq!(
            record.attribution.correlation,
            CaptureInstanceCorrelation::UniqueProcessInstance
        );
        let instance = record.attribution.process_instance.as_ref().unwrap();
        assert_eq!(instance.sequence_number, Some(9));
        assert_eq!(
            instance.image_identity.as_deref(),
            Some(r"c:\fixture\app.exe")
        );
        assert_eq!(
            instance.started_system_time,
            "2026-12-13T20:30:20.100000000+00:00"
        );
    }

    #[test]
    fn scope_matching_does_not_confuse_sibling_prefixes() {
        let events = vec![CaptureEvent {
            provider: KERNEL_FILE_PROVIDER.into(),
            event_id: 30,
            task: "Create".into(),
            file_name: Some(r"C:\Fixture2\file.txt".into()),
            ..CaptureEvent::default()
        }];
        assert!(
            captured_change_records(
                &events,
                &CaptureRecordScope {
                    file_root: Some(PathBuf::from(r"C:\Fixture")),
                    registry_root: None,
                },
            )
            .is_empty()
        );
    }

    #[test]
    fn rename_recovers_source_only_from_unambiguous_identity() {
        let events = vec![
            CaptureEvent {
                provider: KERNEL_FILE_PROVIDER.into(),
                event_id: 12,
                task: "Create".into(),
                file_name: Some(r"C:\Fixture\before.txt".into()),
                file_object: Some("obj".into()),
                file_key: Some("key".into()),
                ..CaptureEvent::default()
            },
            CaptureEvent {
                provider: KERNEL_FILE_PROVIDER.into(),
                event_id: 27,
                task: "RenamePath".into(),
                file_name: Some(r"C:\Fixture\after.txt".into()),
                file_object: Some("obj".into()),
                file_key: Some("key".into()),
                ..CaptureEvent::default()
            },
        ];
        let records = captured_change_records(&events, &CaptureRecordScope::default());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].operation, CaptureOperation::Rename);
        assert_eq!(
            records[0].source_normalized_path.as_deref(),
            Some(r"c:\fixture\before.txt")
        );
    }

    #[test]
    fn pathless_write_uses_unambiguous_file_identity() {
        let events = vec![
            CaptureEvent {
                provider: KERNEL_FILE_PROVIDER.into(),
                event_id: 12,
                task: "Create".into(),
                file_name: Some(r"C:\Fixture\file.txt".into()),
                file_object: Some("obj".into()),
                file_key: Some("key".into()),
                ..CaptureEvent::default()
            },
            CaptureEvent {
                provider: KERNEL_FILE_PROVIDER.into(),
                event_id: 16,
                task: "Write".into(),
                file_object: Some("obj".into()),
                file_key: Some("key".into()),
                ..CaptureEvent::default()
            },
        ];
        let records = captured_change_records(&events, &CaptureRecordScope::default());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].operation, CaptureOperation::Modify);
        assert_eq!(
            records[0].target,
            CapturedTarget::File {
                normalized_path: r"c:\fixture\file.txt".into(),
                scoped_relative_path: None,
            }
        );
    }

    #[test]
    fn registry_values_are_data_records_not_executable_instructions() {
        let events = vec![CaptureEvent {
            provider: KERNEL_REGISTRY_PROVIDER.into(),
            event_id: 5,
            status: Some(0),
            process_id: Some(42),
            key_name: Some(r"\Registry\Machine\Software\Fixture".into()),
            value_name: Some("InstallDir".into()),
            ..CaptureEvent::default()
        }];
        let records = captured_change_records(
            &events,
            &CaptureRecordScope {
                file_root: None,
                registry_root: Some(r"HKLM\Software".into()),
            },
        );
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].target,
            CapturedTarget::RegistryValue {
                normalized_key_path: r"hklm\software\fixture".into(),
                value_name: "InstallDir".into(),
                scoped_relative_path: Some("fixture".into()),
            }
        );
    }
}
